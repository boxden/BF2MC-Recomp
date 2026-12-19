#!/usr/bin/env python3
"""Measure build time of this project's two CMake targets, A/B, interleaved.

Why this exists: `source_code/06_recomp/build-cost.md` quotes build timings, and a timing
taken once is a rumour -- a shared machine drifts by more than most of the changes being
argued about. Every quoted row therefore comes from alternating runs of two configured build
trees (A, B, A, B, ...) with the raw rows kept in a CSV, so the medians are comparable and
the spread is visible.

    python tools/scripts/bench_build.py pairs --tree-a build/bench-plain \
                                            --tree-b build/bench-pch \
                                            --metric full --rounds 3

    python tools/scripts/bench_build.py run --tree build --metric diff --label after

Metrics:
  full   delete every object and PCH of both targets, then build `bf2mc_recomp` -- the
         number a wave of new translations pays
  diff   touch every stand translation unit and rebuild -- the stand's worst case, a
         regenerated stand or a change to `diff_stand.h`
  shard  touch one comparator translation unit (`diff_stand_0.cpp`, or `diff.cpp`
         when the stand is still monolithic) and rebuild -- the wave's common case,
         and the only metric comparable across shard counts
  func   touch one small reconstruction translation unit and rebuild `bf2mc_funcs`

The metrics are separate questions: `full` is dominated by 1257 small translation units,
`diff`/`shard` by the stand, and `func` by the link. A change can win one and lose another.
Nothing here decides whether a change is good; it only reports numbers.

Every row also carries the build's CPU seconds, its average parallelism (CPU seconds over
wall seconds, so 8.0 means eight cores busy) and the peak working set of the compilers.
Those come from `Sampler`, a polling thread over the Win32 process table, because MSBuild
reports task durations rather than CPU and a task waiting on a core looks as expensive as
one using it. The columns are appended to the CSV, so older rows leave them blank.
"""
import argparse
import ctypes
import ctypes.wintypes as wintypes
import glob
import os
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_RESULTS = os.path.join(ROOT, "assets", "logs", "bench-build.csv")
FUNC_PROBE = os.path.join("src", "recomp", "functions", "list_incsize.cpp")
# The stand is split (tools/scripts/standsplit.py), so a "the stand changed" rebuild is
# the union: touching only `diff.cpp` would rebuild the core and leave the five files
# that actually hold the comparators alone. Every existing stand TU is touched.
DIFF_PROBES = (
    os.path.join("src", "recomp", "diff", name) for name in (
        "diff.cpp", "diff_patch.cpp",
        "diff_stand_0.cpp", "diff_stand_1.cpp", "diff_stand_2.cpp", "diff_stand_3.cpp",
        "diff_stand_4.cpp", "diff_stand_5.cpp", "diff_stand_6.cpp", "diff_stand_7.cpp",
    )
)
# The `shard` metric is the wave's common case -- one comparator group changed -- so it
# touches exactly one comparator TU: the first shard when the stand is split, the
# monolith when it is not. It is the only metric that is comparable across shard counts.
SHARD_PROBE = os.path.join("src", "recomp", "diff", "diff_stand_0.cpp")
SHOW = ("label", "metric", "tree", "seconds", "exit", "deleted", "warnings",
        "cpu_seconds", "parallelism", "peak_rss_mb")
METRICS = ("full", "diff", "shard", "func")
# The compilers, not MSBuild: MSBuild's own CPU is scheduling overhead, and the link is
# a single-threaded tail whose share is the interesting part of a sharded build.
COMPILERS = {"cl.exe", "c1xx.dll", "link.exe", "msbuild.exe", "c2.dll", "vctip.exe"}
SAMPLES_PER_SECOND = 5


def tree_path(name):
    """Resolve a tree argument: absolute, or relative to the repository root."""
    path = name if os.path.isabs(name) else os.path.join(ROOT, name)
    if not os.path.isfile(os.path.join(path, "CMakeCache.txt")):
        raise SystemExit(f"[bench] {name}: not a configured CMake build tree (no "
                         f"CMakeCache.txt) -- configure it first with "
                         f"`cmake -S <source> -B {name} -A Win32`")
    return path


def source_dir(tree):
    """The source directory a build tree was configured from."""
    for line in open(os.path.join(tree, "CMakeCache.txt"), encoding="utf-8", errors="replace"):
        if line.startswith("CMAKE_HOME_DIRECTORY:"):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"[bench] {tree}: CMakeCache.txt names no source directory")


def delete_objects(tree):
    """Every object and PCH of both targets -- what a `full` run has to rebuild."""
    count = 0
    for project in ("bf2mc_funcs", "bf2mc_recomp"):
        directory = os.path.join(tree, project + ".dir", "Release")
        for pattern in ("*.obj", "*.pch"):
            for name in glob.glob(os.path.join(directory, pattern)):
                os.remove(name)
                count += 1
    return count


def prepare(tree, metric):
    """Touch or delete what the metric wants rebuilt, and return (target, deleted)."""
    source = source_dir(tree)
    if metric == "full":
        return "bf2mc_recomp", delete_objects(tree)
    if metric in ("diff", "shard"):
        wanted = DIFF_PROBES if metric == "diff" else (SHARD_PROBE,)
        touched = [os.path.join(source, part) for part in wanted
                   if os.path.isfile(os.path.join(source, part))]
        if metric == "shard" and not touched:      # monolith: the one TU is the shard
            touched = [os.path.join(source, "src", "recomp", "diff", "diff.cpp")]
        touched = [path for path in touched if os.path.isfile(path)]
        if not touched:
            raise SystemExit(f"[bench] {tree}: no stand translation unit in {source}")
        for path in touched:
            os.utime(path)
        return "bf2mc_recomp", 0
    probe = os.path.join(source, FUNC_PROBE)
    if not os.path.isfile(probe):
        raise SystemExit(f"[bench] {tree}: {probe} does not exist in its source tree")
    os.utime(probe)
    return "bf2mc_funcs", 0


class Sampler:
    """Average parallelism and peak memory of a build, from a polling thread.

    `python -m timeit` cannot answer "are the cores busy", and MSBuild reports task
    durations rather than CPU: a task that waits on a core looks as expensive as one
    that uses it. So the compilers are read directly -- kernel+user CPU from
    `GetProcessTimes`, working set from `K32GetProcessMemoryInfo` -- and summed over the
    interval. A process that exits between two samples contributes its last reading, so
    the totals are low by at most one interval per process (~0.2 s of CPU each).

    `parallelism` is total CPU seconds over wall seconds: 1.0 means one core saturated,
    8.0 means eight, and it is the number that says whether a shard count is worth more.
    """

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    class ENTRY(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    class FILETIME(ctypes.Structure):
        _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

    class MEMORY(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                    ("PrivateUsage", ctypes.c_size_t)]

    def __init__(self):
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.finished = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.seen = {}          # pid -> last CPU seconds
        self.peak_bytes = 0
        self.started_at = time.time()

    def _cpu(self, pid):
        """Kernel+user CPU seconds of one process, or None when it is gone."""
        handle = self.kernel32.OpenProcess(self.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            created, exited = self.FILETIME(), self.FILETIME()
            kernel, user = self.FILETIME(), self.FILETIME()
            if not self.kernel32.GetProcessTimes(handle, ctypes.byref(created),
                                                ctypes.byref(exited), ctypes.byref(kernel),
                                                ctypes.byref(user)):
                return None
            return ((kernel.high << 32 | kernel.low) + (user.high << 32 | user.low)) / 1e7
        finally:
            self.kernel32.CloseHandle(handle)

    def _memory(self, pid):
        handle = self.kernel32.OpenProcess(self.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return 0
        try:
            counters = self.MEMORY()
            counters.cb = ctypes.sizeof(counters)
            if not self.kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters),
                                                         counters.cb):
                return 0
            return counters.WorkingSetSize
        finally:
            self.kernel32.CloseHandle(handle)

    def _sample(self):
        snapshot = self.kernel32.CreateToolhelp32Snapshot(self.TH32CS_SNAPPROCESS, 0)
        if snapshot in (-1, 0):
            return
        total = 0
        try:
            entry = self.ENTRY()
            entry.dwSize = ctypes.sizeof(entry)
            more = self.kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
            while more:
                if entry.szExeFile.lower() in COMPILERS:
                    cpu = self._cpu(entry.th32ProcessID)
                    if cpu is not None:
                        self.seen[entry.th32ProcessID] = cpu
                        self.peak_bytes = max(self.peak_bytes,
                                              self._memory(entry.th32ProcessID))
                more = self.kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            self.kernel32.CloseHandle(snapshot)
        for pid in list(self.seen):
            total += self.seen[pid]
        return total

    def _loop(self):
        while not self.finished.wait(1.0 / SAMPLES_PER_SECOND):
            self._sample()

    def start(self):
        self.started_at = time.time()
        self.thread.start()
        return self

    def stop(self):
        self.finished.set()
        self.thread.join(timeout=2)
        cpu = self._sample() or 0.0
        wall = time.time() - self.started_at
        return {"cpu_seconds": round(cpu, 1),
                "parallelism": round(cpu / wall, 2) if wall > 0 else 0.0,
                "peak_rss_mb": round(self.peak_bytes / (1024 * 1024))}


def build(tree, metric, label, results, sample=True):
    target, deleted = prepare(tree, metric)
    log = os.path.join(tree, f"bench-{label}-{metric}.log")
    watcher = Sampler() if sample else None
    if watcher:
        watcher.start()
    start = time.time()
    proc = subprocess.run(["cmake", "--build", tree, "--config", "Release",
                           "--target", target],
                          capture_output=True, text=True, errors="replace")
    elapsed = time.time() - start
    measured = watcher.stop() if watcher else {}
    with open(log, "w", encoding="utf-8") as handle:
        handle.write(proc.stdout + "\n---STDERR---\n" + proc.stderr)
    output = proc.stdout + proc.stderr
    row = {"label": label, "metric": metric, "tree": os.path.basename(tree),
           "seconds": round(elapsed, 2), "exit": proc.returncode, "deleted": deleted,
           "warnings": sum(1 for line in output.splitlines() if "warning C" in line)}
    row.update(measured)
    print(f"RESULT {row['label']},{row['metric']},{row['tree']},{row['seconds']:.2f},"
          f"{row['exit']},{row['deleted']},{row['warnings']}"
          + (f",{row['cpu_seconds']},{row['parallelism']},{row['peak_rss_mb']}"
             if measured else ""), flush=True)
    if results:
        new = not os.path.exists(results)
        os.makedirs(os.path.dirname(results), exist_ok=True)
        with open(results, "a", encoding="utf-8") as handle:
            if new:
                handle.write(",".join(SHOW) + "\n")
            handle.write(",".join("" if row.get(key) is None else str(row[key])
                                  for key in SHOW) + "\n")
    return row


def report(rows, a, b):
    """min/median per side, the paired deltas, and whether any run failed."""
    if not rows:
        return 1
    failed = [row for row in rows if row["exit"] != 0]
    for side in (a, b):
        times = sorted(row["seconds"] for row in rows if row["tree"] == os.path.basename(side))
        if times:
            median = times[len(times) // 2] if len(times) % 2 else \
                (times[len(times) // 2 - 1] + times[len(times) // 2]) / 2
            print(f"[bench] {os.path.basename(side):<16} n={len(times)} min={times[0]:.2f}s "
                  f"median={median:.2f}s max={times[-1]:.2f}s")
    for index in range(0, len(rows) - 1, 2):
        left, right = rows[index], rows[index + 1]
        if left["tree"] == right["tree"]:
            continue
        print(f"[bench] pair {index // 2 + 1}: {left['tree']} {left['seconds']:.2f}s vs "
              f"{right['tree']} {right['seconds']:.2f}s  "
              f"{(right['seconds'] - left['seconds']) / left['seconds'] * 100:+.1f}% (B vs A)")
    if failed:
        print(f"[bench] FAIL: {len(failed)} run(s) exited non-zero; their seconds mean nothing")
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Measure build time, interleaved A/B, and keep the raw rows in a CSV.",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    one = sub.add_parser("run", help="one measured build")
    one.add_argument("--tree", required=True, help="configured build tree")
    one.add_argument("--metric", required=True, choices=METRICS)
    one.add_argument("--label", required=True, help="name this side, e.g. plain or pch")
    one.add_argument("--results", default=DEFAULT_RESULTS, help="CSV to append (empty: none)")
    one.add_argument("--no-sample", action="store_true",
                     help="skip the CPU/memory sampler (the row keeps only seconds)")

    pair = sub.add_parser("pairs", help="alternating A/B builds, so drift cancels")
    pair.add_argument("--tree-a", required=True, help="baseline build tree")
    pair.add_argument("--tree-b", required=True, help="candidate build tree")
    pair.add_argument("--metric", required=True, choices=METRICS)
    pair.add_argument("--rounds", type=int, default=3, help="A/B rounds (default 3)")
    pair.add_argument("--results", default=DEFAULT_RESULTS, help="CSV to append (empty: none)")

    args = parser.parse_args()
    if args.command == "run":
        tree = tree_path(args.tree)
        row = build(tree, args.metric, args.label, args.results, not args.no_sample)
        return 0 if row["exit"] == 0 else 1

    tree_a, tree_b = tree_path(args.tree_a), tree_path(args.tree_b)
    # Two trees configured from different sources measure different code, not two variants
    # of one, so the comparison would be meaningless without saying so first.
    if source_dir(tree_a) != source_dir(tree_b):
        raise SystemExit(f"[bench] {args.tree_a} was configured from {source_dir(tree_a)} but "
                         f"{args.tree_b} from {source_dir(tree_b)} -- point both at one "
                         f"source snapshot")
    rows = []
    for _round in range(args.rounds):
        rows.append(build(tree_a, args.metric, "a-" + os.path.basename(tree_a), args.results))
        rows.append(build(tree_b, args.metric, "b-" + os.path.basename(tree_b), args.results))
    return report(rows, tree_a, tree_b)


if __name__ == "__main__":
    sys.exit(main())
