#!/usr/bin/env python3
"""Incremental SpannerCG sync + index completeness audit (BFMC-Recomp).

Safe default workflow after small source edits:

    python tools/scripts/spannercg_sync.py

What it does:
  1. Refuses to run while a fresh `.spannercg/spannercg.lock` exists (a
     concurrent sync would otherwise silently do zero work).
  2. Runs the incremental `spannercg sync <repo> --scip <scip-python.scip>`
     command. It never runs a full re-index, never drops the repository and
     never passes --no-scip-guard.
  3. Parses the sync outcome instead of trusting exit code 0 alone.
  4. Warns when Python files under tools/scripts are newer than the SCIP
     artifact (`--regen-scip` rebuilds it first).
  5. Runs audit_index.py (version, accounting, errors, size_exceeded,
     zero-node files and SHA-256 freshness) and prints its INCOMPLETE banner
     when the graph must not be trusted.

Exit codes: 0 = synced/up-to-date and audit OK; 1 = audit INCOMPLETE;
2 = sync/operational failure (lock, bad output, missing files).

Full re-index is deliberately manual (excludes changed, npm upgrade,
extraction version change or corrupt DB):
    spannercg drop-repo bfmc-recomp --yes
    spannercg index . --scip .spannercg/scip/scip-python.scip --store-source
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

STALE_LOCK_SECONDS = 120
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
DEFAULT_NODE_PATHS = [r"C:\Program Files\nodejs\node.exe"]


def _strip_ansi(text: str) -> str:
    text = ANSI_RE.sub("", text.replace("\r", "\n"))
    return "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)


def _tail_lines(text: str, limit: int = 20) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if len(line) > 300:
            line = line[:297] + "..."
        if not out or out[-1] != line:
            out.append(line)
    return out[-limit:]


def _default_codegraph_js() -> Path:
    env = os.environ.get("SPANNERCG_CODEGRAPH_JS")
    if env:
        return Path(env)
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return (
        Path(appdata)
        / "npm"
        / "node_modules"
        / "@google-cloud"
        / "spannercg"
        / "dist"
        / "bin"
        / "codegraph.js"
    )


def _find_node() -> str | None:
    env = os.environ.get("SPANNERCG_NODE")
    if env and Path(env).is_file():
        return env
    found = shutil.which("node")
    if found:
        return found
    for candidate in DEFAULT_NODE_PATHS:
        if Path(candidate).is_file():
            return candidate
    return None


def _find_scip_python_js() -> Path | None:
    env = os.environ.get("SPANNERCG_SCIP_PYTHON_JS")
    candidates = []
    if env:
        candidates.append(Path(env))
    candidates += [
        Path.home() / "spannercg-tools" / "scip-python" / "node_modules"
        / "@sourcegraph" / "scip-python" / "index.js",
        Path.home() / "spannercg-tools" / "scip-python" / "index.js",
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def check_lock(lock_path: Path) -> dict:
    info = {"path": str(lock_path), "present": False, "stale": False,
            "active": False, "pid": None, "age_seconds": None}
    if not lock_path.exists():
        return info
    info["present"] = True
    try:
        age = max(0.0, time.time() - lock_path.stat().st_mtime)
        info["age_seconds"] = round(age, 1)
        info["stale"] = age >= STALE_LOCK_SECONDS
        info["active"] = not info["stale"]
    except OSError:
        info["active"] = True
    try:
        info["pid"] = lock_path.read_text(encoding="utf-8", errors="replace").strip()[:64]
    except OSError:
        pass
    return info


def scip_status(project: Path, scip_path: Path) -> dict:
    scripts = project / "tools" / "scripts"
    newer: list[str] = []
    checked = 0
    if scip_path.is_file() and scripts.is_dir():
        scip_mtime = scip_path.stat().st_mtime
        for py in scripts.rglob("*.py"):
            checked += 1
            try:
                if py.stat().st_mtime > scip_mtime + 1.0:
                    newer.append(py.relative_to(project).as_posix())
            except OSError:
                pass
    newer.sort()
    fresh = scip_path.is_file() and not newer
    return {
        "path": str(scip_path),
        "present": scip_path.is_file(),
        "mtime": dt.datetime.fromtimestamp(scip_path.stat().st_mtime).isoformat(timespec="seconds")
        if scip_path.is_file() else None,
        "python_files_checked": checked,
        "newer_python_count": len(newer),
        "newer_python_sample": newer[:10],
        "fresh": fresh,
    }


def regen_scip(project: Path, scip_path: Path, node: str, timeout: int) -> dict:
    index_js = _find_scip_python_js()
    if index_js is None:
        return {"ok": False, "error": "scip-python indexer not found "
                "(set SPANNERCG_SCIP_PYTHON_JS to its index.js; see "
                "C:\\Users\\boxde\\spannercg-tools\\scip-python)"}
    scip_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = scip_path.with_name(scip_path.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    cmd = [node, str(index_js), "index", "--cwd", str(project),
           "--target-only", "tools/scripts", "--project-name", "bfmc-recomp",
           "--output", str(tmp), "--show-progress-rate-limit", "10"]
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=str(project), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "error": f"scip-python timed out after {timeout}s",
                "duration_seconds": round(time.monotonic() - started, 1)}
    cleaned = _strip_ansi(proc.stdout or "")
    if proc.returncode != 0 or not tmp.is_file() or tmp.stat().st_size == 0:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "returncode": proc.returncode,
                "error": "scip-python failed",
                "excerpt": _tail_lines(cleaned, 10),
                "duration_seconds": round(time.monotonic() - started, 1)}
    os.replace(tmp, scip_path)
    return {"ok": True, "returncode": 0, "indexer": str(index_js),
            "duration_seconds": round(time.monotonic() - started, 1)}


def parse_sync_output(output: str) -> dict:
    summary: dict = {
        "outcome": "unknown", "changed_files": None, "added": None,
        "modified": None, "removed": None, "symbols_updated": None,
        "warnings": [],
    }
    for line in output.splitlines():
        if "Could not update the remote" in line:
            summary["warnings"].append(line.strip()[:500])
    if "Failed to sync" in output:
        summary["outcome"] = "failed"
        return summary
    m = re.search(r"Synced\s+([0-9][0-9,]*)\s+changed files?", output)
    if m:
        summary["outcome"] = "synced"
        summary["changed_files"] = int(m.group(1).replace(",", ""))
        for key in ("added", "modified", "removed"):
            km = re.search(rf"([0-9][0-9,]*)\s+{key}\b", output)
            if km:
                summary[key] = int(km.group(1).replace(",", ""))
        sm = re.search(r"([0-9][0-9,]*)\s+symbols?\s+updated", output)
        if sm:
            summary["symbols_updated"] = int(sm.group(1).replace(",", ""))
        return summary
    if "Already up to date" in output:
        summary["outcome"] = "noop"
        summary["changed_files"] = 0
        return summary
    if "Refusing to update" in output:
        summary["outcome"] = "refused"
    return summary


def _load_audit_module():
    path = Path(__file__).resolve().with_name("audit_index.py")
    if not path.is_file():
        raise FileNotFoundError(f"audit_index.py not found next to wrapper: {path}")
    spec = importlib.util.spec_from_file_location("audit_index", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Incremental SpannerCG sync (SCIP-guarded) + completeness audit",
        epilog="Never runs a full re-index. Use --status-only to audit without syncing; "
               "use --regen-scip when Python files under tools/scripts changed.",
    )
    root = Path(__file__).resolve().parents[2]
    ap.add_argument("--project", default=str(root), help="repository root")
    ap.add_argument("--scip", help="SCIP index path (default: <repo>/.spannercg/scip/scip-python.scip)")
    ap.add_argument("--status-only", action="store_true", help="only audit current index and freshness; no sync")
    ap.add_argument("--dry-run", action="store_true", help="show planned sync command and current audit; change nothing")
    ap.add_argument("--regen-scip", action="store_true", help="regenerate the Python SCIP index before syncing")
    ap.add_argument("--no-disk-check", action="store_true", help="audit: skip on-disk SHA-256 freshness check")
    ap.add_argument("--timeout", type=int, default=600, help="sync timeout in seconds (default 600)")
    ap.add_argument("--regen-timeout", type=int, default=300, help="scip-python timeout in seconds (default 300)")
    ap.add_argument("--json", dest="json_path", help="write combined sync + audit JSON report here")
    args = ap.parse_args()

    project = Path(args.project).resolve()
    db_path = project / ".spannercg" / "spannercg.db"
    lock_path = project / ".spannercg" / "spannercg.lock"
    scip_path = Path(args.scip).resolve() if args.scip else project / ".spannercg" / "scip" / "scip-python.scip"
    codegraph_js = _default_codegraph_js()
    node = _find_node()

    report: dict = {
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "project": str(project),
        "db": str(db_path),
        "mode": "status-only" if args.status_only else ("dry-run" if args.dry_run else "sync"),
        "errors": [],
        "sync": {"attempted": False},
        "scip": {},
        "lock": {},
        "audit": None,
        "exit_code": 2,
    }

    print(f"SpannerCG incremental workflow - {project}")

    ops_error = False
    regen_info = None
    if not db_path.is_file():
        report["errors"].append(f"index database not found: {db_path} (run a full manual index)")
        ops_error = True
    if not args.status_only and not args.dry_run:
        if node is None:
            report["errors"].append("node executable not found (set SPANNERCG_NODE)")
            ops_error = True
        if not codegraph_js.is_file():
            report["errors"].append(f"codegraph.js not found: {codegraph_js} (set SPANNERCG_CODEGRAPH_JS)")
            ops_error = True
        if not scip_path.is_file():
            report["errors"].append(f"SCIP index not found: {scip_path}")
            ops_error = True

    if not ops_error and not args.status_only and not args.dry_run and args.regen_scip:
        if scip_status(project, scip_path)["newer_python_count"] > 0 or args.regen_scip:
            regen_info = regen_scip(project, scip_path, node, args.regen_timeout)
            report["sync"]["regen_scip"] = regen_info
            if regen_info.get("ok"):
                print(f"SCIP regenerated: {scip_path} ({regen_info['duration_seconds']}s)")
            else:
                report["errors"].append("SCIP regeneration failed: "
                                        + regen_info.get("error", "unknown"))
                if regen_info.get("excerpt"):
                    report["errors"].append(" | ".join(regen_info["excerpt"][-3:]))
                ops_error = True
    elif args.regen_scip and args.status_only:
        report["errors"].append("--regen-scip cannot be combined with --status-only")
        ops_error = True

    report["scip"] = scip_status(project, scip_path)
    s = report["scip"]
    if s["fresh"]:
        print(f"SCIP: OK ({s['python_files_checked']} Python files checked, 0 newer than artifact)")
    else:
        print(f"SCIP: STALE - {s['newer_python_count']} Python file(s) newer than "
              f"{scip_path.name}: {', '.join(s['newer_python_sample'])}"
              + (" (run with --regen-scip)" if not args.status_only else ""))

    lock = check_lock(lock_path)
    report["lock"] = lock
    if not lock["present"]:
        print("Lock: none")
    elif lock["active"]:
        print(f"Lock: ACTIVE pid={lock['pid']} age={lock['age_seconds']}s -> refusing concurrent sync")
    else:
        print(f"Lock: stale pid={lock['pid']} age={lock['age_seconds']}s (sync may reclaim it)")

    sync_error = None
    if args.status_only:
        print("Sync: skipped (--status-only)")
    elif args.dry_run:
        cmd = [node or "node", str(codegraph_js), "sync", str(project), "--scip", str(scip_path)]
        print("Dry run - would execute: " + subprocess.list2cmdline(cmd))
    elif ops_error:
        sync_error = "preconditions failed"
    elif lock["active"]:
        sync_error = (f"fresh lock held by pid={lock['pid']} age={lock['age_seconds']}s; "
                      "another sync/daemon is updating the index - retry when free")
    else:
        if lock["present"] and lock["stale"]:
            report["sync"]["stale_lock_present"] = True
        cmd = [node, str(codegraph_js), "sync", str(project), "--scip", str(scip_path)]
        env = dict(os.environ)
        env.setdefault("NO_COLOR", "1")
        started = time.monotonic()
        try:
            proc = subprocess.run(cmd, cwd=str(project), env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  encoding="utf-8", errors="replace", timeout=args.timeout)
            raw = proc.stdout or ""
            rc = proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            raw = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            rc = None
            timed_out = True
        duration = round(time.monotonic() - started, 2)
        cleaned = _strip_ansi(raw)
        parsed = parse_sync_output(cleaned)
        report["sync"].update({
            "attempted": True,
            "command": cmd,
            "returncode": rc,
            "duration_seconds": duration,
            **parsed,
        })
        if timed_out:
            sync_error = f"sync timed out after {args.timeout}s"
        elif rc != 0:
            sync_error = f"sync exited with code {rc}"
        elif parsed["outcome"] == "unknown":
            sync_error = ("sync exited 0 but printed no recognizable outcome "
                          "(possible silent lock contention / zero-shape return)")
        elif parsed["outcome"] in ("failed", "refused"):
            sync_error = f"sync reported {parsed['outcome']} despite exit code 0"
        elif parsed["outcome"] == "noop":
            print(f"Sync: already up to date ({duration}s)")
        else:
            print(f"Sync: {parsed['changed_files']} changed file(s) in {duration}s "
                  f"(+{parsed['added'] or 0} ~{parsed['modified'] or 0} -{parsed['removed'] or 0}, "
                  f"{parsed['symbols_updated'] or 0} symbols updated)")
        for warning in parsed["warnings"]:
            print("Sync warning (non-fatal): " + warning)
            report["errors"].append("sync warning: " + warning)
        if sync_error:
            report["sync"]["output_excerpt"] = _tail_lines(cleaned, 20)
            print(f"SYNC FAILED: {sync_error}")
            for line in report["sync"]["output_excerpt"]:
                print("  | " + line)

    if sync_error:
        report["errors"].append(sync_error)
        ops_error = True

    audit_rc = 0
    try:
        audit_mod = _load_audit_module()
        audit_report = audit_mod.audit(str(db_path), project_root=str(project),
                                       check_disk=not args.no_disk_check)
        report["audit"] = audit_report
        print("")
        audit_mod.print_text(audit_report)
        audit_rc = 0 if audit_report["complete"] else 1
    except Exception as exc:  # noqa: BLE001 - audit failure must be reported, not crash
        print(f"AUDIT FAILED: {exc}")
        report["errors"].append(f"audit failed: {exc}")
        audit_rc = 2
        ops_error = True

    if ops_error:
        exit_code = 2
    elif audit_rc == 1:
        exit_code = 1
    else:
        exit_code = 0
    report["exit_code"] = exit_code

    if exit_code == 1:
        print("")
        print("INDEX NOT RELIABLE - do not use graph results as complete evidence until fixed.")
    elif exit_code == 2:
        print("")
        print("INDEX NOT UPDATED - sync/audit did not complete; graph state is not current:")
        for err in report["errors"]:
            print("  - " + err)
    if args.json_path:
        out = Path(args.json_path)
        if not out.is_absolute():
            out = project / out
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
            print(f"Report: {out}")
        except OSError as exc:
            print(f"failed to write JSON report: {exc}", file=sys.stderr)
            return 2
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
