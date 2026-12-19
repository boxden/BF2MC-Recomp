#!/usr/bin/env python3
"""Check that a game/build session left no machine-wide state behind.

Run this after the game exits (or after a build) when Windows feels sluggish.
It verifies the two things this project can leave in the OS:

  * a live bf2mc_recomp.exe process (a hung render thread hides nothing: the
    window is force-closed by Windows, but a stalled process itself remains);
  * the system timer resolution: the runtime asks for 1 ms while it runs (guest
    1 kHz KeTickCount) and must release it on every exit path.

Background applications also request timer resolutions, so the absolute value
is not a reliable verdict. Record a baseline right after boot with
`--record`, then run the game and check: the tool fails only when the value got
lower than the baseline (our request leaked) or a runtime process remained.
Use `--strict` to additionally reject any value below `--min-resolution-ms`.

usage: python tools/scripts/health.py --record      # after boot, before play
       python tools/scripts/health.py               # after the game exits
       python tools/scripts/health.py --strict [--min-resolution-ms 10]

exit: 0 clean, 1 leaked state, 2 input/tool error.
"""
import argparse
import ctypes
import json
import pathlib
import sys

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
DEFAULT_BASELINE = pathlib.Path(__file__).resolve().parents[2] / "assets" / "health_baseline.json"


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


def find_processes(name):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot in (None, INVALID_HANDLE_VALUE):
        raise OSError(ctypes.get_last_error(), "CreateToolhelp32Snapshot failed")
    found = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    ok = kernel32.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    while ok:
        if entry.szExeFile.lower() == name.lower():
            found.append({"pid": entry.th32ProcessID, "threads": entry.cntThreads})
        ok = kernel32.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    kernel32.CloseHandle(ctypes.c_void_p(snapshot))
    return found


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
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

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
