"""Wall clock and CPU accounting for one command -- the measurement harness behind
`source_code/06_recomp/perf-baseline.md`.

`cycle.py gate --timing` says how long each stage took; this says how many cores it
burned.  The difference is the whole question of parallelism: a stage that takes 48 s
of wall clock on 0.02 cores is a serial bottleneck, and a stage that takes 12 s on
1.00 core is a single-threaded stage that 16 threads cannot improve.

Usage:
    python tools/scripts/bench.py --label cold-build -- cmake --build build -j 16
    python tools/scripts/bench.py --label check -- python tools/scripts/recomp.py check

The command runs through Popen unchanged; the JSON line goes to stdout and the
command's own output is left alone (redirect it if you do not want it).

What is measured
----------------
* ``wall_s``      -- perf_counter around the child.
* ``job_cpu_s``   -- user+kernel time of the whole process *tree*, from a job object
  (``JOBOBJECT_BASIC_ACCOUNTING_INFORMATION``).  This survives MSBuild's node reuse
  only when the build is asked for ``/nodeReuse:false``: with reuse enabled the
  compile work happens in MSBuild worker processes that predate the job, and the
  number silently collapses to the time cmake itself needed.  Every number in the
  baseline was taken with ``/nodeReuse:false`` for exactly that reason.
* ``sys_busy_cores`` -- machine-wide busy cores from ``GetSystemTimes`` delta,
  sampled every 250 ms.  This one is contaminated by anything else on the box
  (another agent's build in its own worktree), so it is a cross-check, not the
  measurement: the machine idles at ~2.2 busy cores in this project's sessions.
"""

import ctypes
import json
import subprocess
import sys
import threading
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class FILETIME(ctypes.Structure):
    _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

    def ticks(self):
        return (self.hi << 32) | self.lo


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_longlong),
        ("TotalKernelTime", ctypes.c_longlong),
        ("ThisPeriodTotalUserTime", ctypes.c_longlong),
        ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
        ("TotalPageFaultCount", wintypes.DWORD),
        ("TotalProcesses", wintypes.DWORD),
        ("ActiveProcesses", wintypes.DWORD),
        ("TotalTerminatedProcesses", wintypes.DWORD),
    ]


def system_times():
    idle, kern, user = FILETIME(), FILETIME(), FILETIME()
    k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user))
    return idle.ticks(), kern.ticks() + user.ticks()


class Sampler(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.done = threading.Event()
        self.samples = []

    def run(self):
        while not self.done.is_set():
            self.samples.append(system_times())
            self.done.wait(0.25)

    def delta(self):
        if len(self.samples) < 2:
            return 0.0, 0.0
        idle0, total0 = self.samples[0]
        idle1, total1 = self.samples[-1]
        return (idle1 - idle0) / 1e7, (total1 - total0) / 1e7


HELP = """usage: bench.py [--label NAME] -- <command...>

Report wall clock and process-tree CPU for one command.

  --label NAME   name printed in the JSON line (default: run)
  --             everything after this is the command

Example:
  python tools/scripts/bench.py --label cold-build -- cmake --build build -j 16"""


def main():
    argv = sys.argv[1:]
    if "-h" in argv or "--help" in argv:
        print(HELP)
        return 0
    label = "run"
    if "--label" in argv:
        at = argv.index("--label")
        label = argv[at + 1]
        del argv[at:at + 2]
    if "--" not in argv:
        print(HELP, file=sys.stderr)
        return 2
    cmd = argv[argv.index("--") + 1:]
    if not cmd:
        print("bench: no command after --", file=sys.stderr)
        return 2
    ncpu = 16

    job = k32.CreateJobObjectW(None, None)
    sampler = Sampler()
    sampler.start()
    start = time.perf_counter()
    child = subprocess.Popen(cmd)
    if job:
        k32.AssignProcessToJobObject(job, wintypes.HANDLE(child._handle))
    rc = child.wait()
    wall = time.perf_counter() - start
    sampler.done.set()
    sampler.join()

    job_cpu = None
    if job:
        info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        written = wintypes.DWORD(0)
        if k32.QueryInformationJobObject(job, 1, ctypes.byref(info), ctypes.sizeof(info),
                                         ctypes.byref(written)):
            job_cpu = (info.TotalUserTime + info.TotalKernelTime) / 1e7
        k32.CloseHandle(wintypes.HANDLE(job))

    idle, total = sampler.delta()
    busy = total - idle
    print(json.dumps({
        "label": label,
        "rc": rc,
        "wall_s": round(wall, 2),
        "job_cpu_s": None if job_cpu is None else round(job_cpu, 2),
        "job_cores": None if job_cpu is None else round(job_cpu / wall, 2),
        "sys_busy_cores": round(busy / wall, 2),
        "sys_pct": round(100.0 * busy / (wall * ncpu), 1),
    }))
    return rc


if __name__ == "__main__":
    sys.exit(main())
