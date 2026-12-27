#!/usr/bin/env python3
"""Check that a game/build session left no machine-wide state behind.

Run this after the game exits (or after a long agent session) when Windows feels
sluggish. With no flags it verifies the two things the game runtime itself can
leave in the OS:

  * a live bf2mc_recomp.exe process (a hung render thread hides nothing: the
    window is force-closed by Windows, but a stalled process itself remains);
  * the system timer resolution: the runtime asks for 1 ms while it runs (guest
    1 kHz KeTickCount) and must release it on every exit path.

`--hygiene` audits session leftovers from the tooling around the project instead:
stale `git fsmonitor` daemons, MSVC `vctip.exe` telemetry helpers, orphaned
project Python scripts, a `python -` interpreter whose parent died and any
process holding an implausible handle count. A detached `python -c` is reported
as a note for a human because it may be an intentional daemon; `--reap`
terminates only the proven-safe classes (fsmonitor, vctip, orphaned project
stdin Python) and re-scans; the agent's `tgrep.exe` / `tgrep-shared` cache is
reported with a manual hint because deleting it while the agent is live is not
safe.

Background applications also request timer resolutions, so the absolute value
is not a reliable verdict. Record a baseline right after boot with
`--record`, then run the game and check: the tool fails only when the value got
lower than the baseline (our request leaked) or a runtime process remained.
Use `--strict` to additionally reject any value below `--min-resolution-ms`.

usage: python tools/scripts/health.py --record      # after boot, before play
       python tools/scripts/health.py               # after the game exits
       python tools/scripts/health.py --strict [--min-resolution-ms 10]
       python tools/scripts/health.py --hygiene [--reap] [--json]

exit: 0 clean, 1 leaked/leftover state, 2 input/tool error.
"""
import argparse
import ctypes
import json
import os
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BASELINE = REPO_ROOT / "assets" / "health_baseline.json"
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
HIGH_HANDLE_THRESHOLD = 100_000
TGREP_CACHE_WARN_BYTES = 512 * 1024 * 1024
REAPABLE_CLASSES = {"git-fsmonitor", "msvc-telemetry", "project-python-orphan",
                    "inline-python-orphan"}

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def snapshot_processes():
    """All live processes as dicts; the parent id is needed for orphan checks."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot in (None, INVALID_HANDLE_VALUE):
        raise OSError(ctypes.get_last_error(), "CreateToolhelp32Snapshot failed")
    found = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    ok = kernel32.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    try:
        while ok:
            found.append({"pid": entry.th32ProcessID, "ppid": entry.th32ParentProcessID,
                          "threads": entry.cntThreads, "exe": entry.szExeFile})
            ok = kernel32.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(snapshot))
    return found


def find_processes(name):
    return [{"pid": p["pid"], "threads": p["threads"]}
            for p in snapshot_processes() if p["exe"].lower() == name.lower()]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer", ctypes.c_void_p),
    ]


def _open_process(pid, access=PROCESS_QUERY_LIMITED_INFORMATION):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    handle = kernel32.OpenProcess(access, False, pid)
    return handle if handle else None


def _close_handle(handle):
    ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(ctypes.c_void_p(handle))


def command_line(pid):
    """Full command line via NtQueryInformationProcess(ProcessCommandLineInformation)."""
    handle = _open_process(pid)
    if not handle:
        return ""
    try:
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtQueryInformationProcess.restype = ctypes.c_int32
        ntdll.NtQueryInformationProcess.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong)]
        needed = ctypes.c_ulong(0)
        status = ntdll.NtQueryInformationProcess(handle, 60, None, 0, ctypes.byref(needed))
        if (status & 0xFFFFFFFF) != 0xC0000004 or needed.value == 0:
            return ""
        buffer = ctypes.create_string_buffer(needed.value)
        status = ntdll.NtQueryInformationProcess(handle, 60, buffer, needed.value,
                                                  ctypes.byref(needed))
        if status != 0:
            return ""
        text = UNICODE_STRING.from_buffer(buffer)
        if not text.Buffer or not text.Length:
            return ""
        return ctypes.wstring_at(text.Buffer, text.Length // 2)
    finally:
        _close_handle(handle)


def handle_count(pid):
    handle = _open_process(pid)
    if not handle:
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        count = ctypes.c_uint32()
        if kernel32.GetProcessHandleCount(ctypes.c_void_p(handle), ctypes.byref(count)):
            return count.value
        return None
    finally:
        _close_handle(handle)


def terminate_pid(pid):
    handle = _open_process(pid, PROCESS_TERMINATE)
    if not handle:
        return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        return bool(kernel32.TerminateProcess(ctypes.c_void_p(handle), 1))
    finally:
        _close_handle(handle)


def _python_args(cmd, exe_name):
    match = re.search(re.escape(exe_name) + r'"?\s*(.*)$', cmd, re.IGNORECASE)
    return match.group(1).strip() if match else cmd.strip()


def _is_inline_python(args):
    tokens = args.split()
    return bool(tokens) and tokens[0].lower() in ("-", "-c")


def _dir_size(path):
    total = 0
    count = 0
    try:
        stack = [path]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                                count += 1
                        except OSError:
                            continue
            except OSError:
                continue
    except OSError:
        pass
    return total, count


def scan_hygiene(repo_root=REPO_ROOT):
    """Classify session leftovers; returns (findings, tools)."""
    procs = snapshot_processes()
    by_pid = {p["pid"]: p for p in procs}
    repo_text = str(repo_root).lower()
    repo_slash = repo_text.replace("\\", "/")
    findings = []
    for proc in sorted(procs, key=lambda p: (p["exe"].lower(), p["pid"])):
        exe = proc["exe"].lower()
        pid = proc["pid"]
        ppid = proc["ppid"]
        parent = by_pid.get(ppid)
        parent_alive = ppid in by_pid
        handles = handle_count(pid)
        cmd = ""
        cls = None
        reason = ""
        if exe in ("git.exe", "vctip.exe", "python.exe", "pythonw.exe", "tgrep.exe"):
            cmd = command_line(pid)
            low = cmd.lower()
            if exe == "git.exe" and "fsmonitor--daemon" in low:
                cls = "git-fsmonitor"
                reason = "stale per-repo fsmonitor daemon; git restarts one on demand"
            elif exe == "vctip.exe":
                cls = "msvc-telemetry"
                reason = "MSVC cl.exe telemetry helper left after a build"
            elif exe in ("python.exe", "pythonw.exe"):
                if (repo_text in low or repo_slash in low
                        or "tools\\scripts" in low or "tools/scripts" in low
                        or "tools\\scratch" in low or "tools/scratch" in low):
                    if not parent_alive:
                        cls = "project-python-orphan"
                        reason = f"project script survives dead parent pid={ppid}"
                elif _is_inline_python(_python_args(cmd, exe)):
                    tokens = _python_args(cmd, exe).split()
                    if not parent_alive and tokens and tokens[0] == "-":
                        cls = "inline-python-orphan"
                        reason = (f"stdin python interpreter survives dead parent pid={ppid} "
                                  f"(cannot receive input)")
                    elif not parent_alive and tokens and tokens[0].lower() == "-c":
                        cls = "inline-python-detached"
                        reason = (f"python -c outlived its parent pid={ppid}; inspect before "
                                  f"killing (report only)")
            if exe == "tgrep.exe" and cls is None:
                cls = "agent-tgrep"
                reason = "agent CLI tgrep process (report only; its cache is regenerable)"
        if cls is not None:
            findings.append({
                "class": cls, "pid": pid, "ppid": ppid, "exe": proc["exe"],
                "handles": handles, "threads": proc["threads"],
                "reapable": cls in REAPABLE_CLASSES, "reason": reason,
                "command": cmd[:240],
            })
        elif handles is not None and handles >= HIGH_HANDLE_THRESHOLD:
            findings.append({
                "class": "high-handles", "pid": pid, "ppid": ppid, "exe": proc["exe"],
                "handles": handles, "threads": proc["threads"], "reapable": False,
                "reason": f"process holds {handles} handles (threshold "
                          f"{HIGH_HANDLE_THRESHOLD}); inspect before killing",
                "command": command_line(pid)[:240],
            })
    local = os.environ.get("LOCALAPPDATA", "")
    cache_path = pathlib.Path(local) / "copilot" / "tgrep-shared" if local else None
    cache_bytes, cache_files = _dir_size(cache_path) if cache_path and cache_path.exists() \
        else (0, 0)
    tools = {"tgrep_cache_path": str(cache_path) if cache_path else None,
             "tgrep_cache_bytes": cache_bytes, "tgrep_cache_files": cache_files}
    return findings, tools


def hygiene_main(args, report):
    findings, tools = scan_hygiene()
    reaped = []
    if args.reap:
        for item in findings:
            if item["reapable"]:
                if terminate_pid(item["pid"]):
                    reaped.append(item)
        if reaped:
            import time
            time.sleep(0.3)
            findings, tools = scan_hygiene()
    leftovers = [f for f in findings if f["reapable"]]
    cache_bytes = tools.get("tgrep_cache_bytes", 0)
    cache_warn = cache_bytes >= TGREP_CACHE_WARN_BYTES
    hygiene = {
        "reaped": [{"class": f["class"], "pid": f["pid"], "exe": f["exe"]} for f in reaped],
        "findings": findings,
        "tgrep_cache_path": tools.get("tgrep_cache_path"),
        "tgrep_cache_bytes": cache_bytes,
        "tgrep_cache_files": tools.get("tgrep_cache_files", 0),
    }
    if args.json:
        report["hygiene"] = hygiene
        report["clean"] = report["clean"] and not leftovers
        report["problems"] = list(report["problems"]) + [
            f"{f['class']} pid={f['pid']} {f['exe']} ({f['reason']})" for f in leftovers]
        print(json.dumps(report, indent=2))
    else:
        print(f"hygiene: {len(findings)} finding(s), {len(reaped)} reaped")
        for item in findings:
            tag = "LEFT" if item["reapable"] else "NOTE"
            print(f"{tag}  [{item['class']}] pid={item['pid']} ppid={item['ppid']} "
                  f"exe={item['exe']} handles={item['handles']} :: {item['reason']}")
            if item.get("command"):
                print(f"      cmd: {item['command']}")
        if cache_bytes:
            level = "WARN" if cache_warn else "info"
            print(f"{level}  agent tgrep-shared cache: {cache_bytes / (1024 * 1024):.1f} MB "
                  f"in {tools.get('tgrep_cache_files', 0)} files at "
                  f"{tools.get('tgrep_cache_path')}")
            if cache_warn:
                print("      regenerable: close Copilot CLI/agent, stop tgrep.exe, "
                      "then remove the tgrep-shared folder")
        verdict = "PASS" if not leftovers and report["clean"] else "FAIL"
        print("RESULT " + verdict)
    return 0 if not leftovers and report["clean"] else 1


def timer_resolution_100ns():
    ntdll = ctypes.WinDLL("ntdll")
    minimum = ctypes.c_ulong()
    maximum = ctypes.c_ulong()
    current = ctypes.c_ulong()
    ntstatus = ntdll.NtQueryTimerResolution(
        ctypes.byref(minimum), ctypes.byref(maximum), ctypes.byref(current))
    if ntstatus < 0:
        raise OSError(ntstatus & 0xFFFFFFFF, "NtQueryTimerResolution failed")
    return current.value


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exe", default="bf2mc_recomp.exe", help="runtime image name")
    ap.add_argument("--record", action="store_true",
                    help="save the current state as the clean baseline")
    ap.add_argument("--baseline", default=str(DEFAULT_BASELINE),
                    help=f"baseline file (default: {DEFAULT_BASELINE})")
    ap.add_argument("--min-resolution-ms", type=float, default=10.0,
                    help="--strict threshold in ms (default 10)")
    ap.add_argument("--strict", action="store_true",
                    help="also fail when the absolute resolution is below the threshold")
    ap.add_argument("--hygiene", action="store_true",
                    help="audit session leftovers (fsmonitor, vctip, orphaned/inline "
                         "python, high-handle processes, agent tgrep cache)")
    ap.add_argument("--reap", action="store_true",
                    help="with --hygiene: terminate proven-safe leftovers and re-scan")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.reap:
        args.hygiene = True

    try:
        processes = find_processes(args.exe)
        current = timer_resolution_100ns()
    except OSError as exc:
        print(f"health: {exc}", file=sys.stderr)
        return 2
    current_ms = current / 10000.0
    baseline_path = pathlib.Path(args.baseline)

    if args.record:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps({"timer_resolution_100ns": current,
                                             "timer_resolution_ms": round(current_ms, 3),
                                             "processes": processes}, indent=2),
                                 encoding="utf-8")
        print(f"baseline recorded: {current_ms:.3f} ms -> {baseline_path}")
        return 0

    baseline = None
    if baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            baseline = None

    problems = []
    for proc in processes:
        problems.append(f"process {args.exe} pid={proc['pid']} threads={proc['threads']}")
    baseline_ns = baseline.get("timer_resolution_100ns") if baseline else None
    if baseline_ns is not None:
        if current < baseline_ns:
            problems.append(
                f"timer resolution {current_ms:.3f} ms is lower than the baseline "
                f"{baseline_ns / 10000.0:.3f} ms (a request leaked)")
    elif args.strict and current_ms < args.min_resolution_ms:
        problems.append(f"timer resolution {current_ms:.3f} ms (< {args.min_resolution_ms} ms)")

    report = {
        "exe": args.exe,
        "processes": processes,
        "timer_resolution_ms": round(current_ms, 3),
        "baseline_ms": None if baseline_ns is None else round(baseline_ns / 10000.0, 3),
        "clean": not problems,
        "problems": problems,
    }
    if args.hygiene:
        return hygiene_main(args, report)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        source = ("baseline %.3f ms" % (baseline_ns / 10000.0)) if baseline_ns is not None \
            else "no baseline (run --record after boot)"
        print(f"timer resolution: {current_ms:.3f} ms, {source}")
        print(f"{args.exe} processes: {len(processes)}")
        for line in problems:
            print(f"LEAK  {line}")
        print("RESULT " + ("PASS" if not problems else "FAIL"))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
