#!/usr/bin/env python3
"""Report completeness and freshness of a local SpannerCG SQLite index.

Surfaces every file with node_count == 0, every stored file error/warning
(including size_exceeded), orphaned nodes, incomplete metadata/accounting,
indexed-version mismatches, and files whose on-disk content no longer matches
the indexed content_hash. Exits 1 when the index is incomplete or stale, so it
can be used as a post-sync check before trusting SpannerCG results.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sqlite3
import sys
from collections import Counter
from pathlib import Path


def _parse_errors(raw, path):
    """Return errors parsed from a files.errors JSON payload."""
    if raw is None or raw == "":
        return []
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
    except Exception as exc:  # malformed payload is itself a completeness problem
        return [{
            "path": path,
            "severity": "error",
            "code": "invalid_error_payload",
            "message": f"Cannot parse files.errors JSON: {exc}",
        }]
    if parsed is None:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return [{
            "path": path,
            "severity": "error",
            "code": "invalid_error_payload",
            "message": f"files.errors is not a list: {type(parsed).__name__}",
        }]
    out = []
    for item in parsed:
        if not isinstance(item, dict):
            out.append({
                "path": path,
                "severity": "error",
                "code": "invalid_error_payload",
                "message": f"error entry is not an object: {item!r}",
            })
            continue
        code = item.get("code") or "unknown"
        severity = item.get("severity") or (
            "warning" if code in ("size_exceeded", "path_too_long") else "error"
        )
        out.append({
            "path": path,
            "severity": severity,
            "code": code,
            "message": item.get("message") or "",
        })
    return out


def _installed_spannercg_version():
    """Version of the installed extractor, or None when it cannot be located."""
    candidates = []
    env_pkg = os.environ.get("SPANNERCG_PACKAGE_JSON")
    if env_pkg:
        candidates.append(Path(env_pkg))
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(
            Path(appdata) / "npm" / "node_modules" / "@google-cloud" / "spannercg" / "package.json"
        )
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as fh:
                return str(json.load(fh).get("version") or "") or None
        except Exception:
            continue
    return None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def audit(db_path: str, project_root: str | None = None, check_disk: bool = True) -> dict:
    if not os.path.isfile(db_path):
        raise FileNotFoundError(db_path)
    root = Path(project_root).resolve() if project_root else Path(db_path).resolve().parent.parent
    # Read-only URI without immutable=1 so a live WAL is still honoured.
    uri = "file:" + Path(db_path).resolve().as_posix() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=15)
    try:
        try:
            metadata = {
                str(k): v
                for k, v in con.execute("SELECT key, value FROM project_metadata")
            }
        except sqlite3.Error as exc:
            metadata = {"_error": f"project_metadata unreadable: {exc}"}

        files = con.execute(
            "SELECT path, language, size, node_count, errors, indexed_at, content_hash "
            "FROM files ORDER BY path"
        ).fetchall()
        node_total = con.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        edge_total = con.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
        nodes_by_kind = dict(
            con.execute("SELECT kind, COUNT(*) FROM nodes GROUP BY kind ORDER BY kind")
        )
        edges_by_kind = {
            f"{kind}/{prov or ''}": count
            for kind, prov, count in con.execute(
                "SELECT kind, COALESCE(provenance, ''), COUNT(*) FROM edges "
                "GROUP BY kind, provenance ORDER BY kind, provenance"
            )
        }
        unresolved_total = con.execute(
            "SELECT COUNT(*) FROM unresolved_refs"
        ).fetchone()[0]
        orphan_nodes = con.execute(
            "SELECT COUNT(*) FROM nodes n LEFT JOIN files f ON f.path = n.file_path "
            "WHERE f.path IS NULL"
        ).fetchone()[0]
        try:
            scip_defs = con.execute("SELECT COUNT(*) FROM scip_defs").fetchone()[0]
            scip_refs = con.execute("SELECT COUNT(*) FROM scip_ext_refs").fetchone()[0]
        except sqlite3.Error:
            scip_defs = scip_refs = None
    finally:
        con.close()

    errors = []
    warnings = []
    zero_node_files = []
    size_exceeded = []
    stale_files = []
    totals = {
        "files": len(files),
        "files_with_nodes": 0,
        "files_zero_nodes": 0,
        "files_with_errors": 0,
        "files_with_warnings": 0,
        "stored_node_count_sum": 0,
        "nodes_table_rows": node_total,
        "edge_table_rows": edge_total,
        "unresolved_refs": unresolved_total,
        "orphan_nodes": orphan_nodes,
        "stale_files": 0,
        "scip_defs": scip_defs,
        "scip_ext_refs": scip_refs,
    }
    for path, language, size, node_count, raw_errors, indexed_at, content_hash in files:
        node_count = int(node_count or 0)
        totals["stored_node_count_sum"] += node_count
        if node_count > 0:
            totals["files_with_nodes"] += 1
        entry_errors = _parse_errors(raw_errors, path)
        file_errors = [e for e in entry_errors if e["severity"] == "error"]
        file_warnings = [e for e in entry_errors if e["severity"] != "error"]
        for e in entry_errors:
            e["size"] = size
            e["language"] = language
            e["node_count"] = node_count
        if file_errors:
            totals["files_with_errors"] += 1
            errors.extend(file_errors)
        if file_warnings:
            totals["files_with_warnings"] += 1
            warnings.extend(file_warnings)
        if node_count == 0:
            totals["files_zero_nodes"] += 1
            zero_node_files.append({
                "path": path,
                "language": language,
                "size": size,
                "node_count": node_count,
                "error_codes": [e["code"] for e in entry_errors],
                "messages": [e["message"] for e in entry_errors],
                "indexed_at": indexed_at,
            })
        for e in file_warnings:
            if e["code"] == "size_exceeded":
                size_exceeded.append(e)
        if check_disk:
            disk_path = root / Path(path)
            if not disk_path.is_file():
                stale_files.append({
                    "path": path,
                    "reason": "missing_on_disk",
                    "message": "indexed file no longer exists; run sync",
                })
            elif content_hash:
                if _sha256_file(disk_path) != content_hash:
                    stale_files.append({
                        "path": path,
                        "reason": "changed_on_disk",
                        "message": "file content differs from index; run sync",
                    })
    totals["stale_files"] = len(stale_files)

    errors_by_code = Counter(e["code"] for e in errors)
    warnings_by_code = Counter(w["code"] for w in warnings)

    metadata_error = metadata.get("_error")
    index_state = metadata.get("index_state")
    discovered = _as_int(metadata.get("index_files_discovered"))
    accounted = _as_int(metadata.get("index_files_accounted"))
    accounting_ok = (
        discovered == len(files) and accounted == len(files)
    )
    metadata_ok = metadata_error is None and index_state == "complete" and accounting_ok

    indexed_version = metadata.get("indexed_with_version")
    installed_version = _installed_spannercg_version()
    version_ok = not installed_version or indexed_version == installed_version

    complete = (
        metadata_ok
        and version_ok
        and not errors
        and not warnings
        and not zero_node_files
        and orphan_nodes == 0
        and not stale_files
    )
    reasons = []
    if metadata_error or index_state != "complete":
        reasons.append(f"index_state={index_state!r}")
    if not accounting_ok:
        reasons.append(
            f"accounting mismatch: discovered={discovered}, accounted={accounted}, files={len(files)}"
        )
    if not version_ok:
        reasons.append(f"indexed_with_version={indexed_version} != installed={installed_version}")
    if errors:
        reasons.append(f"{len(errors)} file error(s)")
    if warnings:
        reasons.append(f"{len(warnings)} file warning(s)")
    if zero_node_files:
        reasons.append(f"{len(zero_node_files)} zero-node file(s)")
    if orphan_nodes:
        reasons.append(f"{orphan_nodes} orphan node(s)")
    if stale_files:
        reasons.append(f"{len(stale_files)} stale file(s)")
    return {
        "db": str(Path(db_path).resolve()),
        "project": str(root),
        "audited_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "complete": complete,
        "reasons": reasons,
        "metadata": metadata,
        "metadata_ok": metadata_ok,
        "accounting_ok": accounting_ok,
        "installed_version": installed_version,
        "indexed_version": indexed_version,
        "version_ok": version_ok,
        "disk_checked": bool(check_disk),
        "stale_files": stale_files,
        "totals": totals,
        "errors_by_code": dict(sorted(errors_by_code.items())),
        "warnings_by_code": dict(sorted(warnings_by_code.items())),
        "errors": errors,
        "warnings": warnings,
        "size_exceeded": size_exceeded,
        "zero_node_files": zero_node_files,
        "nodes_by_kind": nodes_by_kind,
        "edges_by_kind": edges_by_kind,
    }


def print_text(report: dict) -> None:
    t = report["totals"]
    if not report["complete"]:
        print("INDEX INCOMPLETE - SpannerCG results are NOT reliable for this repository.")
        print("Reasons: " + "; ".join(report["reasons"]))
        print("Do not use graph queries as complete evidence until sync/re-index succeeds.")
    print(f"DB: {report['db']}")
    print(
        "Index state: {} (version {}, extraction {})".format(
            report["metadata"].get("index_state"),
            report["metadata"].get("indexed_with_version"),
            report["metadata"].get("indexed_with_extraction_version"),
        )
    )
    if report.get("installed_version") is not None:
        print(
            "Version check: indexed {} / installed {} -> {}".format(
                report.get("indexed_version"),
                report.get("installed_version"),
                "OK" if report["version_ok"] else "MISMATCH",
            )
        )
    print(
        f"Files: {t['files']} total, {t['files_with_nodes']} with nodes, "
        f"{t['files_zero_nodes']} zero-node, {t['files_with_errors']} with errors, "
        f"{t['files_with_warnings']} with warnings"
    )
    print(
        f"Graph: {t['nodes_table_rows']} nodes, {t['edge_table_rows']} edges, "
        f"{t['unresolved_refs']} unresolved refs, {t['orphan_nodes']} orphan nodes"
    )
    if t.get("scip_defs") is not None:
        print(f"SCIP: {t['scip_defs']} defs, {t['scip_ext_refs']} ext_refs")
    if report.get("disk_checked"):
        print(f"Freshness: {t.get('stale_files', 0)} stale file(s) vs on-disk SHA-256")
    print(f"Verdict: {'OK' if report['complete'] else 'INCOMPLETE'}")
    if report["errors"]:
        print(f"\nErrors ({len(report['errors'])}) - DO NOT TRUST these files:")
        for e in report["errors"]:
            print(
                f"  [{e['code']}] {e['path']} ({e.get('size')} B, "
                f"nodes={e.get('node_count')}): {e['message']}"
            )
    if report["warnings"]:
        print(f"\nWarnings ({len(report['warnings'])}) - DO NOT TRUST these files:")
        for w in report["warnings"]:
            print(
                f"  [{w['code']}] {w['path']} ({w.get('size')} B, "
                f"nodes={w.get('node_count')}): {w['message']}"
            )
    if report["size_exceeded"]:
        print(f"\nsize_exceeded ({len(report['size_exceeded'])}) - DO NOT TRUST these files:")
        for w in report["size_exceeded"]:
            print(f"  {w['path']} ({w.get('size')} B): {w['message']}")
    if report["zero_node_files"]:
        print(f"\nnode_count = 0 ({len(report['zero_node_files'])}) - DO NOT TRUST these files:")
        for z in report["zero_node_files"]:
            print(
                f"  {z['path']} ({z.get('size')} B, {z.get('language')}) "
                f"errors={z['error_codes'] or 'NONE (silent drop)'}"
            )
    if report.get("stale_files"):
        print(f"\nStale vs disk ({len(report['stale_files'])}) - run spannercg_sync.py:")
        for s in report["stale_files"]:
            print(f"  [{s['reason']}] {s['path']}: {s['message']}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--project", default=".", help="repository root")
    ap.add_argument("--db", help="explicit path to spannercg.db")
    ap.add_argument("--json", dest="json_path", help="write full JSON report here")
    ap.add_argument(
        "--no-disk-check",
        action="store_true",
        help="skip SHA-256 freshness check against files on disk",
    )
    args = ap.parse_args()
    db = args.db or os.path.join(args.project, ".spannercg", "spannercg.db")
    try:
        report = audit(db, project_root=args.project, check_disk=not args.no_disk_check)
    except Exception as exc:
        print(f"audit failed: {exc}", file=sys.stderr)
        return 2
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
    print_text(report)
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
