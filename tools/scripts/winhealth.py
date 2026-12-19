#!/usr/bin/env python3
"""Machine-wide resource monitor for long BF2MC-Recomp sessions.

`health.py` answers one question after the game exits: did the runtime leave a
process or timer-resolution request behind?  This tool answers the other one:
does a build, a gate or a whole wave leave Windows progressively slower?

It samples the OS counters that a long compile/test loop can move --

  RAM / commit / paged + nonpaged pool   (GlobalMemoryStatusEx, GetPerformanceInfo)
  CPU total and project CPU               (GetSystemTimes, per-process GetProcessTimes)
  Processor Queue Length, disk busy/queue/latency (PDH English counters)
  process, thread and handle counts       (GetPerformanceInfo + Toolhelp32)
  per-process memory, handles, threads    (K32GetProcessMemoryInfo, GetProcessHandleCount)
  command line of project processes       (NtQueryInformationProcess)
  %TEMP% / build / assets size            (walked before and after the command)

-- and records them as a time series (JSON + CSV), before/during/after a
wrapped command (`run`).  It never kills or rewrites anything; it only reads.

`run` flags what the OS still holds after the command exits: project processes
that were not alive before it started and are still alive after the grace
window (`--after`), and resource growth from baseline to that final sample.
`--strict` turns any finding into exit status 1.  The default thresholds are
deliberately about *persistent* leftovers (commit or handle growth after the
command), not about the transient peak of a build, which is reported but never
flagged.  Machine-wide defaults leave room for unrelated desktop drift; the
project leftovers and project growth are held to tight thresholds.

usage:
  python tools/scripts/winhealth.py sample
  python tools/scripts/winhealth.py run --out assets/logs/winhealth.json \
      --after 15 -- python tools/scripts/cycle.py gate --no-build
  python tools/scripts/winhealth.py report assets/logs/winhealth.json [--json]
  python tools/scripts/winhealth.py --self-test

exit: run returns the child's exit code (1 if --strict found leftovers/growth
and the child exited 0); 2 tool error.
"""
import argparse
import csv
import ctypes
import ctypes.wintypes as wintypes
import datetime
import json
import os
import pathlib
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------------------------------
# Win32 bindings
# ---------------------------------------------------------------------------------------
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259


class FILETIME(ctypes.Structure):
    _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

    def ticks(self):
        return (self.hi << 32) | self.lo

    def unix(self):
        # FILETIME is 100 ns ticks since 1601-01-01.
        return self.ticks() / 1e7 - 11644473600.0


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t), ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t), ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t), ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t), ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t), ("HandleCount", wintypes.DWORD),
        ("ProcessCount", wintypes.DWORD), ("ThreadCount", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                ("Buffer", ctypes.c_void_p)]


kernel32.GetSystemTimes.argtypes = [ctypes.POINTER(FILETIME)] * 3
kernel32.GetSystemTimes.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
kernel32.GetProcessTimes.restype = wintypes.BOOL
kernel32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetProcessHandleCount.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.K32GetProcessMemoryInfo.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX), wintypes.DWORD]
kernel32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
kernel32.K32GetPerformanceInfo.argtypes = [
    ctypes.POINTER(PERFORMANCE_INFORMATION), wintypes.DWORD]
kernel32.K32GetPerformanceInfo.restype = wintypes.BOOL
ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long

# ---------------------------------------------------------------------------------------
# Process taxonomy
# ---------------------------------------------------------------------------------------
# Every toolchain binary is treated as project-related because MSBuild's reused worker
# nodes carry no path on their command line (`MSBuild.exe /nodemode:1`).  Everything else
# is matched by command line against the repository root or `tools/scripts`, so normal
# desktop/python/unrelated processes stay out of the totals.
TOOL_GROUPS = {
    "cmake.exe": "cmake", "msbuild.exe": "msbuild", "cl.exe": "cl", "link.exe": "link",
    "lib.exe": "lib", "mspdbsrv.exe": "mspdbsrv", "vctip.exe": "vctip",
    "trackedvctool.exe": "vctip", "rc.exe": "rc", "cvtres.exe": "cvtres",
    "bf2mc_recomp.exe": "exe", "ninja.exe": "ninja",
}
SHELL_NAMES = {"cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe"}
OTHER_MATCH_NAMES = {"python.exe", "pythonw.exe", "py.exe", "git.exe"} | SHELL_NAMES
# conhost.exe is the console helper Windows spawns for every console tool; counting it
# adds noise without identifying a leak, so it is deliberately not part of the totals.
SKIP_NAMES = {"conhost.exe", "system", "registry", "memcompression", "tgrep.exe"}
GROUPS = ("cmake", "msbuild", "cl", "link", "lib", "mspdbsrv", "vctip", "exe",
          "python", "shell", "git", "ninja", "other")
SERIES_FIELDS = [
    "t", "timestamp", "ram_total_mb", "ram_used_mb", "ram_avail_mb",
    "commit_mb", "commit_limit_mb", "commit_pct", "pool_paged_mb", "pool_nonpaged_mb",
    "system_processes", "system_threads", "system_handles",
    "cpu_pct", "proj_cpu_pct", "proc_queue", "disk_busy_pct",
    "disk_read_ms", "disk_write_ms", "disk_queue",
    "proj_procs", "proj_threads", "proj_handles", "proj_private_mb", "proj_ws_mb",
    "n_cmake", "n_msbuild", "n_cl", "n_link", "n_mspdbsrv", "n_vctip", "n_exe",
    "n_python", "n_other",
]
PEAK_KEYS = ("ram_used_mb", "commit_mb", "pool_paged_mb", "pool_nonpaged_mb",
             "system_processes", "system_threads", "system_handles",
             "cpu_pct", "proj_cpu_pct", "proc_queue", "disk_busy_pct", "disk_read_ms",
             "disk_write_ms", "disk_queue", "proj_procs", "proj_threads", "proj_handles",
             "proj_private_mb", "proj_ws_mb")
GROWTH_KEYS = ("ram_used_mb", "commit_mb", "pool_paged_mb", "pool_nonpaged_mb",
               "system_handles", "system_threads", "system_processes",
               "proj_procs", "proj_threads", "proj_handles", "proj_private_mb",
               "proj_ws_mb")


def group_for(exe_name, cmdline, root_needle):
    lname = exe_name.lower()
    if lname in SKIP_NAMES:
        return None
    g = TOOL_GROUPS.get(lname)
    if g:
        return g
    norm = cmdline.replace("/", "\\").lower() if cmdline else ""
    match = root_needle in norm or "tools\\scripts" in norm
    if match:
        if lname in ("python.exe", "pythonw.exe", "py.exe"):
            return "python"
        if lname in SHELL_NAMES:
            return "shell"
        if lname == "git.exe":
            return "git"
        return "other"
    return None


# ---------------------------------------------------------------------------------------
# PDH counters (processor queue + disk), English paths work on any locale
# ---------------------------------------------------------------------------------------
class PdhCounters:
    COUNTERS = {
        "proc_queue": r"\System\Processor Queue Length",
        "disk_busy_pct": r"\PhysicalDisk(_Total)\% Disk Time",
        "disk_read_ms": r"\PhysicalDisk(_Total)\Avg. Disk sec/Read",
        "disk_write_ms": r"\PhysicalDisk(_Total)\Avg. Disk sec/Write",
        "disk_queue": r"\PhysicalDisk(_Total)\Current Disk Queue Length",
    }

    class VALUE(ctypes.Structure):
        _fields_ = [("CStatus", wintypes.DWORD), ("doubleValue", ctypes.c_double)]

    def __init__(self):
        self.pdh = ctypes.WinDLL("pdh")
        self.pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_size_t,
                                           ctypes.POINTER(wintypes.HANDLE)]
        self.pdh.PdhOpenQueryW.restype = ctypes.c_long
        self.pdh.PdhAddEnglishCounterW.argtypes = [
            wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_size_t,
            ctypes.POINTER(wintypes.HANDLE)]
        self.pdh.PdhAddEnglishCounterW.restype = ctypes.c_long
        self.pdh.PdhCollectQueryData.argtypes = [wintypes.HANDLE]
        self.pdh.PdhCollectQueryData.restype = ctypes.c_long
        self.pdh.PdhGetFormattedCounterValue.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(self.VALUE)]
        self.pdh.PdhGetFormattedCounterValue.restype = ctypes.c_long
        self.pdh.PdhCloseQuery.argtypes = [wintypes.HANDLE]
        self.query = wintypes.HANDLE()
        self.counters = {}
        self.available = False
        if self.pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.query)) != 0:
            return
        for key, path in self.COUNTERS.items():
            handle = wintypes.HANDLE()
            if self.pdh.PdhAddEnglishCounterW(self.query, path, 0,
                                              ctypes.byref(handle)) == 0:
                self.counters[key] = handle
        if self.counters:
            self.pdh.PdhCollectQueryData(self.query)
            self.available = True

    def read(self):
        result = {key: None for key in self.COUNTERS}
        if not self.available:
            return result
        if self.pdh.PdhCollectQueryData(self.query) != 0:
            return result
        for key, handle in self.counters.items():
            value = self.VALUE()
            status = self.pdh.PdhGetFormattedCounterValue(
                handle, 0x00000200, None, ctypes.byref(value))  # PDH_FMT_DOUBLE
            if status == 0 and value.CStatus == 0:
                number = float(value.doubleValue)
                if key in ("disk_read_ms", "disk_write_ms"):
                    number *= 1000.0
                result[key] = round(number, 3)
        return result

    def close(self):
        if self.available:
            self.pdh.PdhCloseQuery(self.query)
            self.available = False


def read_cmdline(handle):
    """Full command line of a process handle, or '' when unavailable."""
    class Needed(ctypes.Structure):
        pass
    size = wintypes.ULONG(0)
    status = ntdll.NtQueryInformationProcess(handle, 60, None, 0, ctypes.byref(size))
    if size.value == 0 or size.value > 65536:
        return ""
    buffer = ctypes.create_string_buffer(size.value)
    status = ntdll.NtQueryInformationProcess(handle, 60, buffer, size.value,
                                             ctypes.byref(size))
    if status != 0:
        return ""
    us = UNICODE_STRING.from_buffer(buffer)
    if not us.Buffer or us.Length == 0:
        return ""
    return ctypes.wstring_at(us.Buffer, us.Length // 2)


def system_times():
    idle, kern, user = FILETIME(), FILETIME(), FILETIME()
    kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user))
    return idle.ticks(), (kern.ticks() + user.ticks())


def snapshot_processes(cmd_cache, root_needle, self_pid):
    """Every project process right now, with pid, parent, memory, handles, CPU."""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), "CreateToolhelp32Snapshot failed")
    found = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            pid = entry.th32ProcessID
            if pid != self_pid:
                name = entry.szExeFile
                lname = name.lower()
                handle = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if handle:
                    try:
                        created, exited, kernel, user = (FILETIME(), FILETIME(),
                                                         FILETIME(), FILETIME())
                        if not kernel32.GetProcessTimes(handle, ctypes.byref(created),
                                                        ctypes.byref(exited),
                                                        ctypes.byref(kernel),
                                                        ctypes.byref(user)):
                            created_ticks = 0
                            cpu_s = 0.0
                        else:
                            created_ticks = created.ticks()
                            cpu_s = (kernel.ticks() + user.ticks()) / 1e7
                        cached = cmd_cache.get(pid)
                        if cached is None or cached[0] != created_ticks:
                            cmdline = read_cmdline(handle)
                            cmd_cache[pid] = (created_ticks, cmdline)
                        else:
                            cmdline = cached[1]
                        group = group_for(lname, cmdline, root_needle)
                        if group is not None:
                            mem = PROCESS_MEMORY_COUNTERS_EX()
                            mem.cb = ctypes.sizeof(mem)
                            private_b = ws_b = 0
                            if kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(mem),
                                                                mem.cb):
                                private_b = mem.PrivateUsage
                                ws_b = mem.WorkingSetSize
                            handles = wintypes.DWORD(0)
                            if not kernel32.GetProcessHandleCount(
                                    handle, ctypes.byref(handles)):
                                handles = wintypes.DWORD(0)
                            found.append({
                                "pid": pid, "ppid": entry.th32ParentProcessID,
                                "name": name, "group": group,
                                "cmdline": cmdline[:300],
                                "created": round(created_ticks / 1e7, 3),
                                "threads": entry.cntThreads, "handles": handles.value,
                                "private_mb": round(private_b / 1048576.0, 2),
                                "ws_mb": round(ws_b / 1048576.0, 2),
                                "cpu_s": round(cpu_s, 3),
                            })
                        else:
                            # keep cache bounded: non-project processes rarely change
                            pass
                    finally:
                        kernel32.CloseHandle(handle)
            more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return found


def scan_path(path):
    path = pathlib.Path(path)
    if not path.exists():
        return {"path": str(path), "files": 0, "mb": 0.0}
    files = 0
    total = 0
    for base, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.path.getsize(os.path.join(base, name))
                files += 1
            except OSError:
                pass
    return {"path": str(path), "files": files, "mb": round(total / 1048576.0, 2)}


def scan_dirs(project_root):
    project_root = pathlib.Path(project_root)
    temp = os.environ.get("TEMP") or os.environ.get("TMP")
    out = {}
    if temp:
        out["temp"] = scan_path(temp)
    out["build"] = scan_path(project_root / "build")
    out["assets"] = scan_path(project_root / "assets")
    return out


# ---------------------------------------------------------------------------------------
# Monitor
# ---------------------------------------------------------------------------------------
class Monitor:
    def __init__(self, interval, project_root):
        self.interval = max(0.1, float(interval))
        self.project_root = pathlib.Path(project_root)
        self.root_needle = str(self.project_root).replace("/", "\\").lower()
        self.self_pid = os.getpid()
        self.pdh = PdhCounters()
        self.cmd_cache = {}
        self.lock = threading.Lock()
        self.rows = []
        self.history = {}
        self.stop_event = threading.Event()
        self.thread = None
        self.t0 = time.monotonic()
        self.prev_sys = None
        self.prev_cpu = {}
        self.prev_proj_cpu = {}
        self.last_row = None

    def now_t(self):
        return time.monotonic() - self.t0

    def _system_raw(self):
        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(mem)
        kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
        perf = PERFORMANCE_INFORMATION()
        perf.cb = ctypes.sizeof(perf)
        kernel32.K32GetPerformanceInfo(ctypes.byref(perf), perf.cb)
        page = perf.PageSize or 4096
        idle, total = system_times()
        return mem, perf, page, (idle, total)

    def sample(self):
        """Take one full sample; returns (row, project_processes)."""
        t = self.now_t()
        mem, perf, page, times = self._system_raw()
        pdh = self.pdh.read()
        procs = snapshot_processes(self.cmd_cache, self.root_needle, self.self_pid)
        idle, total = times
        cpu_pct = None
        if self.prev_sys is not None:
            d_idle = idle - self.prev_sys[0]
            d_total = total - self.prev_sys[1]
            if d_total > 0:
                cpu_pct = round(100.0 * max(0, d_total - d_idle) / d_total, 1)
        self.prev_sys = times

        # System CPU counters tick at 100 ns; project CPU comes from per-process deltas.
        dt = t - (self.last_row["t"] if self.last_row else 0.0)
        curr_proj_cpu = {p["pid"]: p["cpu_s"] for p in procs}
        delta_cpu = 0.0
        if self.prev_proj_cpu and dt > 0:
            for pid, value in curr_proj_cpu.items():
                delta_cpu += max(0.0, value - self.prev_proj_cpu.get(pid, 0.0))
            for pid, value in self.prev_proj_cpu.items():
                if pid not in curr_proj_cpu:
                    delta_cpu += 0.0
        proj_cpu_pct = None
        if dt > 0 and self.last_row is not None:
            ncpu = os.cpu_count() or 1
            proj_cpu_pct = round(100.0 * delta_cpu / dt / ncpu, 1)
        self.prev_proj_cpu = curr_proj_cpu

        page_mb = page / 1048576.0
        proj_private = sum(p["private_mb"] for p in procs)
        proj_ws = sum(p["ws_mb"] for p in procs)
        proj_threads = sum(p["threads"] for p in procs)
        proj_handles = sum(p["handles"] for p in procs)
        counts = {g: 0 for g in GROUPS}
        for p in procs:
            counts[p["group"]] = counts.get(p["group"], 0) + 1
        row = {
            "t": round(t, 3),
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "ram_total_mb": round(mem.ullTotalPhys / 1048576.0, 1),
            "ram_used_mb": round((mem.ullTotalPhys - mem.ullAvailPhys) / 1048576.0, 1),
            "ram_avail_mb": round(mem.ullAvailPhys / 1048576.0, 1),
            "commit_mb": round(mem.ullTotalPageFile / 1048576.0 -
                               mem.ullAvailPageFile / 1048576.0, 1),
            "commit_limit_mb": round(mem.ullTotalPageFile / 1048576.0, 1),
            "commit_pct": round(100.0 * (1 - mem.ullAvailPageFile /
                                         max(1, mem.ullTotalPageFile)), 1),
            "pool_paged_mb": round(perf.KernelPaged * page_mb, 1),
            "pool_nonpaged_mb": round(perf.KernelNonpaged * page_mb, 1),
            "system_processes": int(perf.ProcessCount),
            "system_threads": int(perf.ThreadCount),
            "system_handles": int(perf.HandleCount),
            "cpu_pct": cpu_pct,
            "proj_cpu_pct": proj_cpu_pct,
            "proc_queue": pdh["proc_queue"],
            "disk_busy_pct": pdh["disk_busy_pct"],
            "disk_read_ms": pdh["disk_read_ms"],
            "disk_write_ms": pdh["disk_write_ms"],
            "disk_queue": pdh["disk_queue"],
            "proj_procs": len(procs),
            "proj_threads": proj_threads,
            "proj_handles": proj_handles,
            "proj_private_mb": round(proj_private, 1),
            "proj_ws_mb": round(proj_ws, 1),
            "n_cmake": counts.get("cmake", 0),
            "n_msbuild": counts.get("msbuild", 0),
            "n_cl": counts.get("cl", 0),
            "n_link": counts.get("link", 0),
            "n_mspdbsrv": counts.get("mspdbsrv", 0),
            "n_vctip": counts.get("vctip", 0),
            "n_exe": counts.get("exe", 0),
            "n_python": counts.get("python", 0),
            "n_other": counts.get("other", 0),
        }
        self._record_history(t, procs)
        self.last_row = row
        return row, procs

    def _record_history(self, t, procs):
        for p in procs:
            key = p["pid"]
            h = self.history.get(key)
            if h is not None and h["created"] != p["created"]:
                h = None
            if h is None:
                h = {
                    "pid": p["pid"], "ppid": p["ppid"], "name": p["name"],
                    "group": p["group"], "cmdline": p["cmdline"],
                    "created": p["created"], "first_t": t, "last_t": t,
                    "samples": 0,
                    "first_private_mb": p["private_mb"], "last_private_mb": p["private_mb"],
                    "peak_private_mb": p["private_mb"],
                    "first_ws_mb": p["ws_mb"], "last_ws_mb": p["ws_mb"],
                    "peak_ws_mb": p["ws_mb"],
                    "first_handles": p["handles"], "last_handles": p["handles"],
                    "peak_handles": p["handles"],
                    "first_threads": p["threads"], "last_threads": p["threads"],
                    "peak_threads": p["threads"],
                    "series": [],
                }
                self.history[key] = h
            h["last_t"] = t
            h["samples"] += 1
            h["last_private_mb"] = p["private_mb"]
            h["peak_private_mb"] = max(h["peak_private_mb"], p["private_mb"])
            h["last_ws_mb"] = p["ws_mb"]
            h["peak_ws_mb"] = max(h["peak_ws_mb"], p["ws_mb"])
            h["last_handles"] = p["handles"]
            h["peak_handles"] = max(h["peak_handles"], p["handles"])
            h["last_threads"] = p["threads"]
            h["peak_threads"] = max(h["peak_threads"], p["threads"])
            h["series"].append([round(t, 3), p["private_mb"], p["handles"],
                                p["threads"], p["ws_mb"]])

    def take(self):
        row, procs = self.sample()
        with self.lock:
            self.rows.append(row)
        return row, procs

    def _loop(self):
        while not self.stop_event.wait(self.interval):
            try:
                self.take()
            except Exception:
                # A monitoring sample must never kill the wrapped build.
                pass

    def start(self):
        self.t0 = time.monotonic()
        row, procs = self.take()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return row, procs

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=5)
        row, procs = self.sample()
        with self.lock:
            self.rows.append(row)
        self.pdh.close()
        return row, procs


# ---------------------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------------------
def linear_slope(rows, key, t_from=None, t_to=None):
    """Least-squares slope of `key` in units per minute, or None with < 2 points."""
    points = []
    for row in rows:
        value = row.get(key)
        t = row.get("t", 0.0)
        if value is None:
            continue
        if t_from is not None and t < t_from:
            continue
        if t_to is not None and t > t_to:
            continue
        points.append((t, float(value)))
    if len(points) < 2:
        return None
    t_base = points[0][0]
    xs = [(t - t_base) / 60.0 for t, _ in points]
    ys = [v for _, v in points]
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    denom = sum((x - mx) ** 2 for x in xs)
    if denom == 0:
        return None
    return round(sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / denom, 2)


def summarize_series(rows):
    out = {}
    for key in PEAK_KEYS:
        values = [r[key] for r in rows if r.get(key) is not None]
        if not values:
            out[key] = {"baseline": None, "peak": None, "end": None}
            continue
        out[key] = {
            "baseline": rows[0].get(key) if rows and rows[0].get(key) is not None else values[0],
            "peak": max(values),
            "end": rows[-1].get(key) if rows and rows[-1].get(key) is not None else values[-1],
        }
    return out


def build_report(rows, history, baseline_procs, final_procs, command, rc, wall_s,
                 cmd_start_t, cmd_end_t, temp_before, temp_after, args, project_root):
    ncpu = os.cpu_count() or 1
    summary = summarize_series(rows)
    during = [r for r in rows if cmd_start_t <= r["t"] <= cmd_end_t]
    post = [r for r in rows if r["t"] >= cmd_end_t]
    baseline_ids = {(p["pid"], p["created"]) for p in baseline_procs}
    final_ids = {(p["pid"], p["created"]) for p in final_procs}
    leftovers = [p for p in final_procs if (p["pid"], p["created"]) not in baseline_ids]

    slopes = {}
    for key in GROWTH_KEYS + ("cpu_pct", "proj_cpu_pct", "disk_read_ms", "disk_write_ms"):
        slopes[key] = {
            "during_per_min": linear_slope(during, key),
            "post_per_min": linear_slope(post, key) if len(post) >= 3 else None,
        }

    growth = {}
    for key in GROWTH_KEYS:
        base = rows[0].get(key) if rows else None
        end = rows[-1].get(key) if rows else None
        growth[key] = None if base is None or end is None else round(end - base, 2)

    # Processes that were alive at or after command exit and did not exist before it.
    post_lingering = []
    for h in history.values():
        if h["last_t"] < cmd_end_t:
            continue
        if (h["pid"], h["created"]) in baseline_ids:
            continue
        post_lingering.append({
            "pid": h["pid"], "ppid": h["ppid"], "name": h["name"],
            "group": h["group"], "cmdline": h["cmdline"],
            "first_t": round(h["first_t"], 2), "last_t": round(h["last_t"], 2),
            "alive_at_end": (h["pid"], h["created"]) in final_ids,
            "after_exit_s": round(h["last_t"] - cmd_end_t, 2),
            "peak_private_mb": h["peak_private_mb"], "last_private_mb": h["last_private_mb"],
            "peak_ws_mb": h["peak_ws_mb"], "peak_handles": h["peak_handles"],
            "peak_threads": h["peak_threads"],
        })
    post_lingering.sort(key=lambda p: (not p["alive_at_end"], -p["last_t"]))

    # Growth of a process alive in the post-command window (from its own series).
    growing = []
    for h in history.values():
        if h["last_t"] < cmd_end_t or len(h["series"]) < 3:
            continue
        pts = [(s[0], s[1]) for s in h["series"] if s[0] >= cmd_end_t]
        if len(pts) < 3:
            continue
        xs = [(t - pts[0][0]) / 60.0 for t, _ in pts]
        ys = [v for _, v in pts]
        mx = sum(xs) / len(xs)
        my = sum(ys) / len(ys)
        denom = sum((x - mx) ** 2 for x in xs)
        if denom == 0:
            continue
        slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / denom
        if slope > args.max_proc_growth_mb_per_min:
            growing.append({
                "pid": h["pid"], "name": h["name"], "group": h["group"],
                "private_mb_slope_per_min": round(slope, 2),
                "last_private_mb": h["last_private_mb"],
                "peak_private_mb": h["peak_private_mb"],
            })
    growing.sort(key=lambda g: -g["private_mb_slope_per_min"])

    cmd_end_rows = [r for r in rows if r["t"] <= cmd_end_t]
    cmd_end_row = cmd_end_rows[-1] if cmd_end_rows else (rows[0] if rows else {})
    growth_at_cmd_end = {}
    for key in GROWTH_KEYS:
        base = rows[0].get(key) if rows else None
        end = cmd_end_row.get(key) if cmd_end_row else None
        growth_at_cmd_end[key] = None if base is None or end is None else round(end - base, 2)
    post_has_project = any((r.get("proj_procs") or 0) > 0 for r in post)
    project_alive_at_final = bool(rows and (rows[-1].get("proj_procs") or 0) > 0)

    findings = []
    ambient = []
    problem_leftovers = [p for p in leftovers if p["name"].lower() not in ("conhost.exe",)]
    if problem_leftovers:
        by_name = {}
        for p in problem_leftovers:
            entry = by_name.setdefault(p["name"], {"count": 0, "private_mb": 0.0,
                                                    "handles": 0, "pids": []})
            entry["count"] += 1
            entry["private_mb"] = round(entry["private_mb"] + p["private_mb"], 1)
            entry["handles"] += p["handles"]
            entry["pids"].append(p["pid"])
        for name, entry in sorted(by_name.items(), key=lambda kv: -kv[1]["private_mb"]):
            findings.append(
                f"{entry['count']} x {name} still alive after command exit "
                f"(pids {entry['pids'][:8]}, {entry['private_mb']:.1f} MB private, "
                f"{entry['handles']} handles)")

    def check_global(key, label, value, threshold, unit):
        if value is None or value <= threshold:
            return
        ended_with_project = (project_alive_at_final or post_has_project
                              or growth_at_cmd_end.get(key) is not None
                              and growth_at_cmd_end[key] > threshold)
        text = (f"{label} changed {value:+.1f} {unit} vs baseline "
                f"(threshold {threshold} {unit})")
        if ended_with_project:
            findings.append(text)
        else:
            ambient.append(text + " after every project process had exited; "
                                "attributed to ambient desktop activity")

    check_global("commit_mb", "commit charge", growth.get("commit_mb"),
                 args.max_commit_growth_mb, "MB")
    check_global("system_handles", "system handle count", growth.get("system_handles"),
                 args.max_handle_growth, "handles")
    for key, label, threshold in (
            ("commit_mb", "commit charge", args.max_post_commit_slope_mb_per_min),
            ("system_handles", "system handles", args.max_post_handle_slope_per_min),
            ("proj_private_mb", "project private memory", args.max_post_proj_slope_mb_per_min),
            ("proj_handles", "project handles", args.max_post_proj_handles_per_min)):
        slope = slopes[key]["post_per_min"]
        if slope is None or slope <= threshold:
            continue
        text = (f"{label} still growing after command exit: {slope:+.1f}/min "
                f"(threshold {threshold}/min)")
        if key in ("commit_mb", "system_handles") and not (post_has_project
                                                           or project_alive_at_final):
            ambient.append(text + " with no project process alive; ambient desktop activity")
        else:
            findings.append(text)
    for item in growing[:5]:
        findings.append(
            f"process {item['name']} pid={item['pid']} private memory grows "
            f"{item['private_mb_slope_per_min']:+.1f} MB/min after command exit "
            f"(now {item['last_private_mb']:.1f} MB)")

    temp = None
    if temp_before is not None and temp_after is not None:
        temp = {}
        for key in temp_before:
            temp[key] = {
                "before_mb": temp_before[key]["mb"],
                "after_mb": temp_after[key]["mb"],
                "delta_mb": round(temp_after[key]["mb"] - temp_before[key]["mb"], 2),
                "before_files": temp_before[key]["files"],
                "after_files": temp_after[key]["files"],
                "delta_files": temp_after[key]["files"] - temp_before[key]["files"],
            }

    report = {
        "tool": "winhealth.py",
        "version": 1,
        "when": datetime.datetime.now().isoformat(timespec="seconds"),
        "project_root": str(project_root),
        "cpu_count": ncpu,
        "command": command,
        "returncode": rc,
        "wall_s": round(wall_s, 3),
        "cmd_start_t": round(cmd_start_t, 3),
        "cmd_end_t": round(cmd_end_t, 3),
        "baseline_t": rows[0]["t"] if rows else None,
        "final_t": rows[-1]["t"] if rows else None,
        "samples": len(rows),
        "summary": summary,
        "growth_baseline_to_end": growth,
        "growth_baseline_to_cmd_end": growth_at_cmd_end,
        "slopes_per_min": slopes,
        "leftovers_after_grace": leftovers,
        "processes_after_exit": post_lingering,
        "growing_processes": growing,
        "temp": temp,
        "findings": findings,
        "ambient_findings": ambient,
        "clean": not findings,
        "thresholds": {
            "max_commit_growth_mb": args.max_commit_growth_mb,
            "max_handle_growth": args.max_handle_growth,
            "max_post_commit_slope_mb_per_min": args.max_post_commit_slope_mb_per_min,
            "max_post_handle_slope_per_min": args.max_post_handle_slope_per_min,
            "max_post_proj_slope_mb_per_min": args.max_post_proj_slope_mb_per_min,
            "max_post_proj_handles_per_min": args.max_post_proj_handles_per_min,
            "max_proc_growth_mb_per_min": args.max_proc_growth_mb_per_min,
        },
    }
    return report


def human_report(report):
    lines = []
    lines.append(f"winhealth: {' '.join(report['command'])}")
    lines.append(f"  exit={report['returncode']} wall={report['wall_s']:.2f}s "
                 f"samples={report['samples']} after={report['final_t'] - report['cmd_end_t']:.1f}s")
    s = report["summary"]
    def val(key, field):
        v = s.get(key, {}).get(field)
        return "n/a" if v is None else (f"{v:.1f}" if isinstance(v, float) else str(v))
    lines.append(
        f"  RAM used    {val('ram_used_mb','baseline')} -> peak {val('ram_used_mb','peak')} "
        f"-> end {val('ram_used_mb','end')} MB; commit "
        f"{val('commit_mb','baseline')} -> peak {val('commit_mb','peak')} -> end "
        f"{val('commit_mb','end')} MB")
    lines.append(
        f"  pool paged/nonpaged peak {val('pool_paged_mb','peak')}/"
        f"{val('pool_nonpaged_mb','peak')} MB; CPU peak {val('cpu_pct','peak')}% "
        f"(project {val('proj_cpu_pct','peak')}%); disk read/write peak "
        f"{val('disk_read_ms','peak')}/{val('disk_write_ms','peak')} ms, "
        f"busy {val('disk_busy_pct','peak')}%")
    lines.append(
        f"  processes {val('system_processes','baseline')} -> peak "
        f"{val('system_processes','peak')} -> end {val('system_processes','end')}; "
        f"threads peak {val('system_threads','peak')}; handles "
        f"{val('system_handles','baseline')} -> peak {val('system_handles','peak')} "
        f"-> end {val('system_handles','end')}")
    lines.append(
        f"  project     procs peak {val('proj_procs','peak')}, private peak "
        f"{val('proj_private_mb','peak')} MB, handles peak {val('proj_handles','peak')}, "
        f"end procs {val('proj_procs','end')} / private {val('proj_private_mb','end')} MB")
    growth = report["growth_baseline_to_end"]
    parts = [f"{k}={v:+.1f}" for k, v in growth.items()
             if isinstance(v, (int, float)) and abs(v) >= 0.1]
    if parts:
        lines.append("  baseline->end: " + ", ".join(parts))
    post = report["processes_after_exit"]
    alive = [p for p in post if p["alive_at_end"]]
    if not post:
        lines.append("  after exit: no project processes from the command remained")
    else:
        names = {}
        for p in post:
            entry = names.setdefault(p["name"], [0, 0])
            entry[0] += 1
            entry[1] += 1 if p["alive_at_end"] else 0
        text = ", ".join(f"{name} x{total} (alive {alive_n})"
                         for name, (total, alive_n) in sorted(names.items()))
        lines.append(f"  after exit: {len(post)} project process(es) observed: {text}")
    if report.get("temp"):
        bits = []
        for name, t in report["temp"].items():
            bits.append(f"{name} {t['delta_mb']:+.1f} MB/{t['delta_files']:+d} files")
        lines.append("  temp growth: " + "; ".join(bits))
    for line in report.get("ambient_findings", []):
        lines.append("  NOTE ambient " + line)
    if report["findings"]:
        for line in report["findings"]:
            lines.append("  FINDING " + line)
        lines.append("  RESULT FAIL")
    else:
        extra = (f" ({len(report.get('ambient_findings', []))} ambient desktop note(s))"
                 if report.get("ambient_findings") else "")
        lines.append(f"  RESULT PASS (no project-attributable leftover or growth{extra})")
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------
# CSV / JSON output
# ---------------------------------------------------------------------------------------
def write_csv(path, rows):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=SERIES_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row.get(k) is None else row.get(k))
                             for k in SERIES_FIELDS})


def write_json(path, payload):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=1)


# ---------------------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------------------
def add_threshold_args(ap):
    # System-wide commit/handles also move with unrelated desktop activity (browser tabs,
    # Defender, background updates), so the machine-wide thresholds are deliberately loose;
    # the strict checks are the project leftovers and their own growth.  Tighten these on a
    # quiet machine with the flags if you want to catch a smaller system-wide drift.
    ap.add_argument("--max-commit-growth-mb", type=float, default=1024.0,
                    help="flag final commit charge above baseline by more than this (MB)")
    ap.add_argument("--max-handle-growth", type=float, default=5000.0,
                    help="flag final system handle count above baseline by more than this")
    ap.add_argument("--max-post-commit-slope-mb-per-min", type=float, default=1024.0,
                    help="flag commit still growing this fast after the command exits")
    ap.add_argument("--max-post-handle-slope-per-min", type=float, default=5000.0,
                    help="flag handles still growing this fast after the command exits")
    ap.add_argument("--max-post-proj-slope-mb-per-min", type=float, default=32.0,
                    help="flag project private memory growing this fast after exit")
    ap.add_argument("--max-post-proj-handles-per-min", type=float, default=200.0,
                    help="flag project handles growing this fast after exit")
    ap.add_argument("--max-proc-growth-mb-per-min", type=float, default=8.0,
                    help="flag one leftover process whose private memory grows this fast")


def cmd_sample(args):
    monitor = Monitor(1.0, args.project_root)
    try:
        row, procs = monitor.sample()
    finally:
        monitor.pdh.close()
    payload = {"row": row, "project_processes": procs}
    print(json.dumps(payload, indent=1))
    return 0


def cmd_run(args):
    command = list(args.command or [])
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("winhealth: no command after --", file=sys.stderr)
        return 2
    monitor = Monitor(args.interval, args.project_root)
    temp_before = scan_dirs(args.project_root) if args.temp_scan else None
    _row0, baseline_raw = monitor.start()
    baseline_procs = list(baseline_raw)
    if args.before > 0:
        time.sleep(args.before)
    child = None
    interrupted = False
    cmd_start_t = monitor.now_t()
    start_wall = time.perf_counter()
    try:
        child = subprocess.Popen(command)
        rc = child.wait()
        wall_s = time.perf_counter() - start_wall
        cmd_end_t = monitor.now_t()
    except OSError as exc:
        monitor.stop()
        print(f"winhealth: cannot start command: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        interrupted = True
        if child is not None and child.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(child.pid)],
                               capture_output=True)
            else:
                child.terminate()
            try:
                child.wait(timeout=10)
            except Exception:
                pass
        rc = child.returncode if child is not None and child.returncode is not None else 130
        cmd_end_t = monitor.now_t()
        wall_s = cmd_end_t - cmd_start_t
    if not interrupted and args.after > 0:
        # Sleep in short slices so Ctrl+C still stops promptly.
        deadline = time.monotonic() + args.after
        while time.monotonic() < deadline:
            time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
    _final_row, final_procs = monitor.stop()
    rows = list(monitor.rows)
    temp_after = scan_dirs(args.project_root) if args.temp_scan else None
    report = build_report(rows, monitor.history, baseline_procs, final_procs,
                          command, rc, wall_s, cmd_start_t, cmd_end_t,
                          temp_before, temp_after, args, args.project_root)
    payload = {"report": report, "series": rows,
               "process_history": list(monitor.history.values())}
    if args.out:
        write_json(args.out, payload)
    if args.csv:
        write_csv(args.csv, rows)
    elif args.out and not args.no_csv:
        write_csv(pathlib.Path(args.out).with_suffix(".csv"), rows)
    if args.json:
        print(json.dumps(payload, indent=1))
    else:
        print(human_report(report))
        if args.out:
            print(f"  saved: {args.out}" +
                  (f", {pathlib.Path(args.out).with_suffix('.csv')}"
                   if not args.no_csv else ""))
    if args.strict and not report["clean"]:
        return 1 if rc == 0 else rc
    return rc


def cmd_report(args):
    payload = json.loads(pathlib.Path(args.file).read_text(encoding="utf-8"))
    report = payload.get("report", payload)
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print(human_report(report))
    return 0 if report.get("clean", True) or not args.strict else 1


# ---------------------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------------------
def self_test():
    failures = []
    # 1. linear slope: 100 + 60 per minute -> slope 60
    rows = [{"t": float(i), "x": 100.0 + 60.0 * i / 60.0} for i in range(11)]
    slope = linear_slope(rows, "x")
    if slope is None or abs(slope - 60.0) > 0.01:
        failures.append(f"linear_slope expected 60, got {slope}")
    # 2. flat series -> 0
    flat = [{"t": float(i), "x": 5.0} for i in range(5)]
    if abs(linear_slope(flat, "x") or 0.0) > 1e-9:
        failures.append("linear_slope flat expected 0")
    # 3. synthetic leak report: leftover process with growing private memory
    class Args:
        max_commit_growth_mb = 256.0
        max_handle_growth = 2000.0
        max_post_commit_slope_mb_per_min = 128.0
        max_post_handle_slope_per_min = 1000.0
        max_post_proj_slope_mb_per_min = 32.0
        max_post_proj_handles_per_min = 200.0
        max_proc_growth_mb_per_min = 8.0
    series = []
    for i in range(10):
        t = float(i)
        series.append({
            "t": t, "ram_used_mb": 1000.0 + i * 2.0, "commit_mb": 2000.0 + i * 10.0,
            "pool_paged_mb": 100.0, "pool_nonpaged_mb": 50.0,
            "system_handles": 50000.0 + i * 10, "system_threads": 3000.0,
            "system_processes": 300.0, "proj_procs": 1.0, "proj_threads": 10.0,
            "proj_handles": 100.0 + i * 5, "proj_private_mb": 100.0 + i * 10.0,
            "proj_ws_mb": 80.0 + i * 5.0, "cpu_pct": 5.0, "proj_cpu_pct": 1.0,
            "disk_read_ms": 0.5, "disk_write_ms": 0.2,
        })
    history = {999: {
        "pid": 999, "ppid": 1, "name": "msbuild.exe", "group": "msbuild",
        "cmdline": "msbuild", "created": 1.0, "first_t": 0.0, "last_t": 9.0,
        "samples": 10, "first_private_mb": 100.0, "last_private_mb": 190.0,
        "peak_private_mb": 190.0, "first_ws_mb": 80.0, "last_ws_mb": 125.0,
        "peak_ws_mb": 125.0, "first_handles": 100, "last_handles": 145,
        "peak_handles": 145, "first_threads": 10, "last_threads": 10,
        "peak_threads": 10,
        "series": [[float(i), 100.0 + i * 10.0, 100 + i * 5, 10, 80.0 + i * 5.0]
                   for i in range(10)],
    }}
    leftover = [{"pid": 999, "ppid": 1, "name": "msbuild.exe", "group": "msbuild",
                 "cmdline": "msbuild", "created": 1.0, "private_mb": 190.0,
                 "threads": 10, "handles": 145, "ws_mb": 125.0}]
    report = build_report(series, history, [], leftover, ["x"], 0, 5.0, 1.0, 5.0,
                          None, None, Args(), ROOT)
    if report["clean"]:
        failures.append("synthetic leftover+growth run was reported clean")
    if not any("msbuild.exe" in f for f in report["findings"]):
        failures.append("synthetic report did not name msbuild.exe leftover")
    if not any("grows" in f for f in report["findings"]):
        failures.append("synthetic report did not flag growing leftover process")
    # 4. clean synthetic run -> clean
    flat_series = [dict(r, proj_procs=0.0, proj_private_mb=0.0, proj_handles=0.0,
                        commit_mb=2000.0, system_handles=50000.0, proj_ws_mb=0.0)
                   for r in series]
    clean = build_report(flat_series, {}, [], [], ["x"], 0, 5.0, 1.0, 5.0,
                         None, None, Args(), ROOT)
    if not clean["clean"]:
        failures.append("clean synthetic run reported findings: " + repr(clean["findings"]))
    # 4b. machine-wide growth seen only after all project processes exited is ambient
    amb_series = []
    for i in range(10):
        amb_series.append({
            "t": float(i), "ram_used_mb": 1000.0, "commit_mb": 2000.0 if i <= 2 else 2500.0,
            "pool_paged_mb": 100.0, "pool_nonpaged_mb": 50.0,
            "system_handles": 50000.0 + (0 if i <= 2 else 3000),
            "system_threads": 3000.0, "system_processes": 300.0,
            "proj_procs": 0.0, "proj_threads": 0.0, "proj_handles": 0.0,
            "proj_private_mb": 0.0, "proj_ws_mb": 0.0, "cpu_pct": 1.0,
            "proj_cpu_pct": 0.0, "disk_read_ms": 0.5, "disk_write_ms": 0.2,
        })
    amb = build_report(amb_series, {}, [], [], ["x"], 0, 9.0, 0.0, 2.0,
                       None, None, Args(), ROOT)
    if not amb["clean"] or len(amb["ambient_findings"]) < 2:
        failures.append("ambient desktop growth after exit was not separated: "
                        + repr(amb["findings"]) + " / " + repr(amb["ambient_findings"]))
    # 4c. same magnitude accumulated during the command is project-attributable
    own_series = [dict(r, proj_procs=1.0 if r["t"] <= 2 else 0.0)
                  for r in amb_series]
    own_series = [dict(r, commit_mb=2000.0 + 200.0 * min(r["t"], 2.0),
                       system_handles=50000.0 + 2000.0 * min(r["t"], 2.0))
                  for r in own_series]
    own = build_report(own_series, {}, [], [], ["x"], 0, 9.0, 0.0, 2.0,
                       None, None, Args(), ROOT)
    if own["clean"]:
        failures.append("growth accumulated during project activity was called ambient")
    # 5. live sample sanity
    monitor = Monitor(1.0, ROOT)
    try:
        row, _procs = monitor.sample()
    finally:
        monitor.pdh.close()
    for key in ("ram_total_mb", "ram_used_mb", "commit_mb", "system_processes",
                "system_threads", "system_handles", "proj_procs"):
        if row.get(key) is None:
            failures.append(f"live sample missing {key}")
    if not (0 < row["ram_used_mb"] <= row["ram_total_mb"]):
        failures.append(f"live ram_used_mb out of range: {row['ram_used_mb']}")
    if row["system_processes"] < 10:
        failures.append("live process count implausibly small")
    if row["system_handles"] < 1000:
        failures.append("live handle count implausibly small")
    if failures:
        print("winhealth self-test: FAIL")
        for line in failures:
            print("  " + line)
        return 1
    print("winhealth self-test: PASS")
    return 0


def cmd_selftest(_args):
    return self_test()


def build_parser():
    parser = argparse.ArgumentParser(
        description="Sample Windows resources before/during/after a BF2MC-Recomp command.",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    parser.add_argument("--self-test", action="store_true",
                        help="run internal checks and one live sample")
    parser.add_argument("--project-root", default=str(ROOT),
                        help="repository root used to recognise project processes")
    sub = parser.add_subparsers(dest="action")
    sub.add_parser("sample", help="print one JSON sample of system + project processes")
    run = sub.add_parser("run", help="monitor a command before, during and after")
    run.add_argument("--out", help="JSON report output path")
    run.add_argument("--csv", help="CSV time-series output path (default: out with .csv)")
    run.add_argument("--no-csv", action="store_true",
                     help="do not write a CSV next to --out")
    run.add_argument("--json", action="store_true",
                     help="print the full JSON payload to stdout")
    run.add_argument("--interval", type=float, default=1.0,
                     help="sampling interval in seconds (default 1.0)")
    run.add_argument("--before", type=float, default=1.0,
                     help="seconds of baseline sampling before starting the command")
    run.add_argument("--after", type=float, default=5.0,
                     help="seconds to keep sampling after the command exits")
    run.add_argument("--strict", action="store_true",
                     help="exit 1 when leftovers or growth findings are present")
    run.add_argument("--no-temp-scan", dest="temp_scan", action="store_false",
                     help="skip the TEMP/build/assets walk before and after")
    add_threshold_args(run)
    run.add_argument("command", nargs=argparse.REMAINDER,
                     help="command to monitor (after --)")
    rep = sub.add_parser("report", help="print the summary of a saved JSON report")
    rep.add_argument("file")
    rep.add_argument("--json", action="store_true")
    rep.add_argument("--strict", action="store_true")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "self_test", False):
        return cmd_selftest(args)
    if args.action == "sample":
        return cmd_sample(args)
    if args.action == "run":
        return cmd_run(args)
    if args.action == "report":
        return cmd_report(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
