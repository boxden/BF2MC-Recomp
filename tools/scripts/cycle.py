#!/usr/bin/env python3
"""One front end for the "decompilation -> code" cycle (AGENTS.md §7).

The loop has seven mechanical steps that used to be a handful of hand commands: picking the
next target, copying the listing, pulling the facts a body needs out of it, wiring a new
reconstruction into the build, running the acceptance gate, proving the stand can actually
fail, and collecting the numbers that go into EVIDENCE.md, TODO.md and progress.json.
`cycle.py` does those.

  next      rank untranslated guest functions by value (callers, no outgoing calls, size)
  listing   the .asm.txt as comment lines, plus the epilogue and whether ECX is read
  digest    facts from the bytes: what is written where, which register holds `self`, the
            stack arguments, the call targets (and whether they are translated), the
            immediates, the labels, and the instructions that need care
  scaffold  fetch the listing and wire a new translation into header, registry, CMake
  gate      the static preflight (when a build is due), then build, recomp.py check,
            recomp.py diff, probes, stand arrays, per-group cases, image, English-only, the
            figures quoted in EVIDENCE/README and progress; the stages that do not depend on
            each other run beside each other, and every line is printed in its fixed order
  mutate    apply a textual mutation, rebuild, run the stand, revert, report the count;
            `--sweep` generates the mutations from the body instead of naming them
  sync      recompute the numbers the bookkeeping needs (and optionally write progress.json)

Nothing here replaces the two things that need a human: writing the 1:1 body and designing
the differential fixture. `scaffold` stops after the mechanical wiring and prints what is
still missing; `digest` reports what the bytes say, never what they mean; `gate` reports a
missing stand group, a probe without a translation, an empty group or a drifted figure by
name instead of letting the stand abort with a count mismatch.

Usage:
  python tools/scripts/cycle.py next --limit 10
  python tools/scripts/cycle.py listing 0x00107530
  python tools/scripts/cycle.py digest 0x00107530
  python tools/scripts/cycle.py scaffold 0x00105510 --name RCF_Obj_Foo --ns obj --ev EV-0344
  python tools/scripts/cycle.py gate
  python tools/scripts/cycle.py mutate 0x003554E0 --mutation "0x18u=>0x1Cu"
  python tools/scripts/cycle.py mutate 0x003554E0 --from-file build/mutations.txt
  python tools/scripts/cycle.py mutate 0x003554E0 --sweep-only
  python tools/scripts/cycle.py sync            # print
  python tools/scripts/cycle.py sync --write    # update progress.json + re-render

Exit codes: 0 clean, 1 a check failed, 2 usage or environment error.
"""

import argparse
import concurrent.futures
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "tools" / "scripts"
SRC = ROOT / "src"
FUNC_DIR = ROOT / "src" / "recomp" / "functions"
DIFF_CPP = ROOT / "src" / "recomp" / "diff" / "diff.cpp"
# The stand is the directory, not one file: a sharded stand keeps the comparators in
# `diff_stand_N.cpp` and the row structs, the member tables and the probe helpers in
# `diff_stand.h`. A family table installs its probes at run time, so `stand_groups()` finds its
# rows only through the cast spelling, and those rows live in the header.
STAND_CPP = sorted((ROOT / "src" / "recomp" / "diff").glob("*.cpp")) + sorted(
    (ROOT / "src" / "recomp" / "diff").glob("diff_stand*.h"))
REGISTRY = FUNC_DIR / "registry.cpp"
CMAKE = ROOT / "CMakeLists.txt"
FUNCS_CSV = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "functions_sp.csv"
CALLS_CSV = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "calls_sp.csv"
XBE = ROOT / "game" / "Default.xbe"
_XBE_IMAGES = {}
PROGRESS_JSON = ROOT / "source_code" / "06_recomp" / "progress.json"
EVIDENCE = ROOT / "source_code" / "00_index" / "EVIDENCE.md"
DECOMP_DIR = ROOT / "source_code" / "07_kuna" / "decomp"
LEGACY_DECOMP_DIR = ROOT / "source_code" / "02_ghidra" / "decomp"
DECOMP_DIRS = (DECOMP_DIR, LEGACY_DECOMP_DIR)
# One build tree per gate. Two `cmake --build` runs on the same tree interleave MSBuild over
# shared intermediates and the loser fails with a lock (MSB6003), which is the sort of red that
# costs a rollback for nothing; the same lock is why a `/fleet` wave and the parent could not
# gate at the same time. `BFMC_BUILD_DIR` gives each caller its own tree, so a gate is a gate
# again. The default keeps every existing command and ledger unchanged.
BUILD_DIR = Path(os.environ.get("BFMC_BUILD_DIR") or (ROOT / "build")).absolute()
EXE = BUILD_DIR / "Release" / "bf2mc_recomp.exe"
LOG_DIR = ROOT / "assets" / "logs"
SWEEP_LOCK = LOG_DIR / ".sweep.pid"
# A `mutate` that is *killed* cannot run its `finally`: piping its output through a
# `Select-Object -First N` closes the pipe, PowerShell terminates the child, and the tree keeps
# whichever mutation was compiled in. That happened to `tree_stepiterator.cpp` (`+0x2D` became
# `+0x31`, then a "clean" baseline measured it). The bytes of the translation are evidence, so
# the pristine copy goes to disk *before* the first edit and `build()` restores from it -- every
# path that measures a body compiles it first. This also covers the untracked case, where no
# `git diff` can flag the stray edit at all.
MUTATE_GUARD = LOG_DIR / ".mutate-guard"
# Set while this process' own `mutate` holds the guard, so its builds do not restore the very
# mutation they are measuring. A crashed run leaves it False in the *next* process.
MUTATE_IN_FLIGHT = False

sys.path.insert(0, str(SCRIPTS))

MANIFEST_RE = re.compile(r"//\s*RC-MANIFEST:\s*name=(?P<name>\S+)\s+va=(?P<va>0x[0-9a-fA-F]+)\s+size=(?P<size>[0-9]+)\s+ev=(?P<ev>\S+)")

# Which header owns a namespace. Keeping this table explicit means `scaffold` never
# guesses: an unknown namespace is a usage error, not a silent edit in the wrong file.
NS_HEADER = {
    "call": "call.h",
    "crt": "crt.h",
    "ctype": "ctype.h",
    "d3d": "d3d.h",
    "draftpool": "draftpool.h",
    "fsm": "fsm.h",
    "hash": "hash.h",
    "hmap": "hmap.h",
    "leafdrafts": "leafdrafts.h",
    "list": "list.h",
    "loc": "loc.h",
    "mathx": "mathx.h",
    "mem": "mem.h",
    "node": "node.h",
    "obj": "obj.h",
    "prop": "prop.h",
    "refcnt": "refcnt.h",
    "state": "state.h",
    "stl": "stl.h",
    "str": "str.h",
    "strflags": "strflags.h",
    "strmap": "strmap.h",
    "table": "table.h",
    "tree": "tree.h",
    "xgrph": "xgrph.h",
}


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


# A stand that hangs is itself a result: an infinite loop is what a wrong loop condition or a
# wrong stride produces, and it must be reported instead of blocking the cycle forever.
STAND_TIMEOUT = 300

# `preflight` walks 1254 sources and 1254 listings; a hang there must not stall the gate.
PREFLIGHT_TIMEOUT = 180

# `gate --timing` writes this to stderr, so stdout stays exactly the gate's own log. A name is
# inserted in declaration order by `_submit` and filled in when the stage finishes, so the
# table does not depend on which thread happens to finish first.
_TIMINGS = {}


@contextlib.contextmanager
def stage(name: str):
    started = time.perf_counter()
    try:
        yield
    finally:
        _TIMINGS[name] = time.perf_counter() - started


def _submit(pool, name: str, fn, *args, **kwargs):
    """Runs `fn` in `pool`, timed under `name` (registered here, so the table keeps its order)."""
    _TIMINGS.setdefault(name, None)

    def wrapped():
        with stage(name):
            return fn(*args, **kwargs)

    return pool.submit(wrapped)


def run(cmd, **kwargs):
    kwargs.setdefault("encoding", "utf-8")
    kwargs.setdefault("errors", "replace")
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kwargs)


def py(script: str, *args: str, timeout=None):
    return run([sys.executable, str(SCRIPTS / script), *args], timeout=timeout)


def kill_tree(pid: int) -> None:
    """Kills `pid` and its descendants.

    `subprocess.run(timeout=...)` kills only the front end: the stand is a grandchild that
    keeps running and keeps the inherited pipe open, so the following wait for EOF blocks
    for as long as the hung stand lives. A mutation that sent the translation into the
    guest throw path once cost 38 minutes that way (EV-0433), reported as a timeout only
    after the process was killed by hand.
    """
    if pid <= 0:
        return
    if os.name == "nt":
        # `/T` walks the child tree, which is the only way to reach the stand: the front end
        # is still alive here, so its descendants are still reachable through it.
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                       capture_output=True, cwd=ROOT)
        return
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def run_diff(timeout=STAND_TIMEOUT):
    """Runs the differential stand; returns (stdout, exit) where exit may be "timeout".

    A non-zero exit usually means the front end refused to run at all (a stale exe, a live
    sweep). Its reason is on stderr, and a caller that only reads stdout then sees "0 cases"
    as if the stand had been green -- so the reason is echoed here instead of dropped.
    """
    env = dict(os.environ)
    # The child times out later than this function so the outer kill_tree is the one that
    # returns ("", "timeout") with the public contract every caller already expects.
    env["BFMC_DIFF_TIMEOUT"] = str(int(timeout) + 30)
    proc = subprocess.Popen(
        [sys.executable, str(SCRIPTS / "recomp.py"), "diff"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=(os.name != "nt"), env=env,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_tree(proc.pid)
        # The killed process keeps the pipe open until its children are gone, so the second
        # wait is bounded too -- a timeout that blocks is what this function must not do.
        try:
            proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            pass
        return "", "timeout"
    if proc.returncode != 0 and stderr:
        sys.stderr.write(stderr if stderr.endswith("\n") else stderr + "\n")
        sys.stderr.flush()
    return stdout, proc.returncode


def pid_alive(pid: int) -> bool:
    """True when `pid` is still running, so a stale lock file cannot block the cycle forever."""
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def sweep_owner():
    """Pid of the `accel.py sweep` that currently owns `src/recomp/functions`, or None."""
    try:
        pid = int(SWEEP_LOCK.read_text(encoding="utf-8").strip() or "0")
    except (OSError, ValueError):
        return None
    return pid if pid_alive(pid) else None


SWEEP_ENV = "RECOMP_SWEEP_OWNER"


def sweep_env_owner() -> int:
    """Pid this process claims the sweep lock for, inherited by everything it spawns.

    The lock refuses a stand run because a sweep rewrites the bodies underneath it -- but the
    sweep measures through the same `recomp.py diff` front end, so the guard refused the
    sweep's own baseline: it read zero cases and attributed nothing (EV-0412).
    """
    try:
        return int(os.environ.get(SWEEP_ENV) or 0)
    except ValueError:
        return 0


@contextlib.contextmanager
def sweep_lock():
    """A sweep rewrites bodies in place, so a stand run against it measures mutations.

    Two sweeps at once are worse: they restore each other's edits and leave the tree holding
    whichever mutation was in flight. One pid file keeps both situations visible instead of
    turning them into a flaky red stand that takes an afternoon to disprove.
    """
    active = sweep_owner()
    if active and active != os.getpid():
        raise RuntimeError(f"an `accel.py sweep` (pid {active}) is already mutating the tree")
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    SWEEP_LOCK.write_text(f"{os.getpid()}\n", encoding="utf-8")
    previous = os.environ.get(SWEEP_ENV)
    os.environ[SWEEP_ENV] = str(os.getpid())
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(SWEEP_ENV, None)
        else:
            os.environ[SWEEP_ENV] = previous
        try:
            if int(SWEEP_LOCK.read_text(encoding="utf-8").strip() or "0") == os.getpid():
                SWEEP_LOCK.unlink()
        except (OSError, ValueError):
            pass


def write_mutate_guard(path: Path, original: bytes) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    MUTATE_GUARD.write_bytes(rel(path).encode("utf-8") + b"\n" + original)
    global MUTATE_IN_FLIGHT
    MUTATE_IN_FLIGHT = True


def clear_mutate_guard() -> None:
    global MUTATE_IN_FLIGHT
    MUTATE_IN_FLIGHT = False
    try:
        MUTATE_GUARD.unlink()
    except OSError:
        pass


def recover_mutate_guard() -> bool:
    """Restore a translation a killed `mutate` left edited, before anything measures it.

    Nothing here can trap a `TerminateProcess`, which is what a closed output pipe becomes on
    Windows, so the honest answer is a copy on disk and a check at every entry point that reads
    a body. Returns True when it had to restore something.
    """
    # A `mutate` legitimately holds the guard while its own sweep runs, and every one of its
    # builds goes through `build()`: restoring there would undo the mutation being measured.
    if MUTATE_IN_FLIGHT:
        return False
    try:
        blob = MUTATE_GUARD.read_bytes()
    except OSError:
        return False
    head, _, rest = blob.partition(b"\n")
    path = ROOT / head.decode("utf-8", "replace")
    current = path.read_bytes() if path.is_file() else b""
    clear_mutate_guard()
    if not path.is_file() or current == rest:
        return False
    # Say what is being discarded: a legitimate edit made between the crash and this run would
    # be lost otherwise, and silence about it is how an evidence file stops being evidence.
    print(f"[cycle] recovered  {rel(path)} was left edited by an interrupted `mutate`; restored "
          f"{len(rest)} byte(s) over {len(current)}", file=sys.stderr)
    for number, (was, now) in enumerate(zip(current.splitlines(), rest.splitlines()), start=1):
        if was != now:
            print(f"[cycle]            line {number}: dropped {was.decode('utf-8', 'replace').strip()!r}",
                  file=sys.stderr)
    path.write_bytes(rest)
    bump(path)
    return True


def cxx_files():
    return sorted(FUNC_DIR.glob("*.cpp"))


SIZE_RE = re.compile(r"//\s*RC-MANIFEST:.*?size=(?P<size>\d+)")


def manifest_size(path: Path) -> int:
    m = SIZE_RE.search(path.read_text(encoding="utf-8"))
    return int(m.group("size")) if m else 0


def parse_manifest(path: Path):
    text = path.read_text(encoding="utf-8")
    m = MANIFEST_RE.search(text)
    if m is None:
        return None
    return {"path": path, "name": m.group("name"), "va": int(m.group("va"), 0),
            "size": int(m.group("size")), "ev": m.group("ev")}


def translations():
    """Every reconstruction: VA -> {name, path}."""
    table = {}
    for path in cxx_files():
        info = parse_manifest(path)
        if info:
            table[info["va"]] = info
    return table


def find_translation(needle: str):
    """Resolve a VA or a symbol to its translation file."""
    table = translations()
    if needle.lower().startswith("0x"):
        va = int(needle, 0)
        if va in table:
            return table[va]
        raise SystemExit(f"cycle: {needle} is not a translated function")
    for info in table.values():
        if info["name"] == needle:
            return info
    raise SystemExit(f"cycle: no reconstruction named {needle}")


def read_csv(path: Path):
    rows = []
    if not path.exists():
        return rows
    with io.open(path, encoding="utf-8") as f:
        header = f.readline().strip().split(",")
        for line in f:
            parts = line.rstrip("\n").split(",")
            if len(parts) >= len(header):
                rows.append(dict(zip(header, parts)))
    return rows


def _positive_env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise SystemExit(f"cycle: {name} must be a positive integer, got {raw!r}") from exc
    if value <= 0:
        raise SystemExit(f"cycle: {name} must be a positive integer, got {raw!r}")
    return value


def _available_memory_mb():
    """(available physical RAM MB, available commit MB), or (None, None) off Windows."""
    if os.name != "nt":
        return None, None
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None, None
    return status.ullAvailPhys // (1024 * 1024), status.ullAvailPageFile // (1024 * 1024)


# Resource budget for a build (source_code/06_recomp/perf-baseline.md). One tree runs at most
# BUILD_JOBS_MAX compilers, fewer when physical RAM or commit charge is already tight, and the
# reserve is what keeps the desktop responsive instead of letting the build page the shell out.
# BFMC_BUILD_JOBS overrides the derived count (a positive integer).
BUILD_JOBS_MAX = 8
BUILD_RESERVE_RAM_MB = 1536
BUILD_RESERVE_COMMIT_MB = 2048
BUILD_RAM_PER_JOB_MB = 256
BUILD_COMMIT_PER_JOB_MB = 384


def choose_build_jobs() -> int:
    """Pick a compiler job count that leaves Windows responsive (BFMC_BUILD_JOBS overrides)."""
    cpu_cap = max(1, min(os.cpu_count() or 1, BUILD_JOBS_MAX))
    explicit = os.environ.get("BFMC_BUILD_JOBS")
    if explicit is not None and explicit.strip():
        return _positive_env_int("BFMC_BUILD_JOBS", cpu_cap)
    avail_ram, avail_commit = _available_memory_mb()
    if avail_ram is None:
        return cpu_cap
    ram_jobs = max(1, (avail_ram - BUILD_RESERVE_RAM_MB) // BUILD_RAM_PER_JOB_MB)
    commit_jobs = max(1, (avail_commit - BUILD_RESERVE_COMMIT_MB) // BUILD_COMMIT_PER_JOB_MB)
    jobs = max(1, min(cpu_cap, ram_jobs, commit_jobs))
    print(f"[cycle] build: budget {jobs} job(s) (cap {cpu_cap}; "
          f"avail RAM {avail_ram} MB, commit {avail_commit} MB)")
    return jobs


def _vctip_pids():
    """PIDs of running vctip.exe (Visual Studio telemetry helper)."""
    if os.name != "nt":
        return set()
    try:
        proc = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq vctip.exe", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return set()
    pids = set()
    for line in proc.stdout.splitlines():
        cols = [c.strip().strip('"') for c in line.split(",")]
        if len(cols) >= 2 and cols[0].lower() == "vctip.exe":
            try:
                pids.add(int(cols[1]))
            except ValueError:
                pass
    return pids


def _terminate_new_vctip(before):
    """Terminate only the telemetry helper PIDs that appeared during our build.

    cl.exe launches vctip.exe unconditionally when .NET Framework 4 Client is present;
    the helper has no environment opt-out and lingers idle for over a minute after the
    compiler exits. A pre-existing daemon (from the owner's own Visual Studio work) is
    left alone; only a PID absent from the pre-build snapshot is stopped.
    """
    if os.name != "nt":
        return []
    fresh = sorted(_vctip_pids() - set(before))
    if not fresh:
        return []
    import ctypes

    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.TerminateProcess.restype = ctypes.c_int
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.WaitForSingleObject.restype = ctypes.c_uint32
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    stopped = []
    for pid in fresh:
        handle = kernel32.OpenProcess(0x0001 | 0x00100000, False, pid)
        if not handle:
            continue
        try:
            if kernel32.TerminateProcess(handle, 0):
                kernel32.WaitForSingleObject(handle, 2000)
                stopped.append(pid)
        finally:
            kernel32.CloseHandle(handle)
    return stopped


def build(verbose=False, expect: str = ""):
    """Builds Release. With `expect`, also reports whether that source was recompiled.

    The check matters for mutation testing: MSBuild decides by timestamp, and a file
    written in the same second as the previous build can be skipped, which silently
    turns a mutation into a measurement of the *previous* binary.

    Two costs are cut for the verify loop and neither changes the build result:
    BFMC_SKIP_EXPORT=1 makes the POST_BUILD publication hook return immediately (a gate
    checks the exe, it does not publish), and `-j N` / `/p:CL_MPCount=N` bounds compiler
    jobs by choose_build_jobs(). MSBuild node reuse is turned off (`/nodeReuse:false`,
    MSBUILDDISABLENODEREUSE=1) so no `MSBuild.exe` worker node outlives the command and
    slowly accumulates handles/private memory over a long session. `cl.exe` also launches
    the Visual Studio telemetry helper `vctip.exe`, which has no environment opt-out and
    idles for more than a minute after the compiler exits; the helper is reaped only when
    its PID appeared during this build, so a pre-existing daemon is never touched. The
    measured ledger is source_code/06_recomp/build-cost.md.
    """
    # Every path that measures a body compiles it first, and a killed `mutate` leaves the body
    # edited: recovering here is what makes the guard reach `gate`, `mutate`, `compile` and
    # `accel.py stand` instead of only the two entry points that remember to ask.
    recover_mutate_guard()
    jobs = choose_build_jobs()
    print(f"[cycle] build: cmake --build {BUILD_DIR.name} --config Release -j {jobs} "
          f"-- /nodeReuse:false /p:CL_MPCount={jobs}")
    env = dict(os.environ)
    env.setdefault("BFMC_SKIP_EXPORT", "1")
    env["MSBUILDDISABLENODEREUSE"] = "1"
    vctip_before = _vctip_pids()
    try:
        proc = run(["cmake", "--build", str(BUILD_DIR), "--config", "Release", "-j", str(jobs),
                    "--", "/nodeReuse:false", f"/p:CL_MPCount={jobs}"], env=env)
    finally:
        stopped = _terminate_new_vctip(vctip_before)
        if stopped:
            print(f"[cycle] build: reaped vctip.exe pid(s) {stopped} spawned by this build")
    ok = proc.returncode == 0
    errors = [l for l in proc.stdout.splitlines() if re.search(r"\berror\b", l)]
    # The last round's error lines, so a caller can tell a rejected mutation (which must not be
    # retried: the same bytes cannot compile) from an MSBuild file lock (MSB6003, transient).
    build.last_errors = errors
    if verbose or not ok:
        for line in errors[:20]:
            print("   " + line.strip())
    if not ok:
        unused = [l.strip() for l in proc.stdout.splitlines()
                  if "C4100" in l or "C4189" in l]
        if unused:
            print(f"   hint: the mutation leaves something unused, and /W4 /WX turns that into "
                  f"an error — mutate the expression instead of removing the only use:")
            for line in unused[:4]:
                print("   " + line)
    recompiled = None
    if expect:
        # A word boundary matters: the source itself may be named after the message, and
        # "crt_setlasterror.cpp" contains "error" as a substring of its own name.
        recompiled = any(expect in line and not re.search(r"\berror\b", line)
                         for line in proc.stdout.splitlines())
    print(f"[cycle] build: {'PASS' if ok else 'FAIL'}"
          + ("" if recompiled is None else
             f", {expect} {'recompiled' if recompiled else 'NOT recompiled'}"))
    return ok and recompiled is not False


# ---------------------------------------------------------------------------------------
# next
# ---------------------------------------------------------------------------------------
# Bodies that cannot become a 1:1 C++ translation because the *ABI* is not expressible, and that
# a caller-count ranking therefore keeps proposing forever. The SEH chain is the guest's own
# `FS:[0]`, while the stand runs the translation on the host stack: installing a guest
# registration record there is not a translation of the body but a replacement of the runtime, so
# EVIDENCE.md (EV-0274) recorded `0x0017C674` (`_EH_prolog`) and `0x0017A2E8` (`__SEH_prolog`) as
# deliberately not taken. The detector keeps the next cycle from re-proposing them and their
# siblings (`__SEH_epilog` at `0x0017A323`, which only *restores* the chain), which no prose can do.
#
# Every form a 32-bit `FS:[0]` access takes: the accumulator gets a whole-byte opcode, the other
# registers share a `mod=00, rm=101` group with a zero displacement. `FS:[0x2C]` and the other TLS
# slots are different offsets and stay transparent to this test, which is what keeps it precise.
SEH_READ_RE = re.compile(rb"\x64(?:\xa1\x00\x00\x00\x00"
                         rb"|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]\x00\x00\x00\x00)")
SEH_WRITE_RE = re.compile(rb"\x64(?:\xa3\x00\x00\x00\x00"
                          rb"|\x89[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]\x00\x00\x00\x00)")


def load_image():
    """The mapped image, or None: a missing `game/` must not break a ranking command.

    One parse per `(path, size, mtime_ns)` for the whole process: `gate` asks for the header
    twice (the ranking helpers and `gate_image`) and each `next`/`digest` asks again, and the
    XBE parse is not free. The key makes an image that was rebuilt between two calls re-read.
    """
    if not XBE.exists():
        return None
    try:
        st = XBE.stat()
    except OSError:
        return None
    key = (str(XBE), st.st_size, st.st_mtime_ns)
    if key in _XBE_IMAGES:
        return _XBE_IMAGES[key]
    try:
        import xbe as xbe_module

        image = xbe_module.Xbe(str(XBE))
    except (OSError, ValueError, AssertionError):
        return None
    _XBE_IMAGES[key] = image
    return image


_CAPSTONE = None


def _decoder():
    """capstone's x86-32 handle, or None when the module is not installed."""
    global _CAPSTONE
    if _CAPSTONE is None:
        try:
            import capstone
        except ImportError:
            _CAPSTONE = ()
            return None
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = False
        _CAPSTONE = (md,)
    return _CAPSTONE[0] if _CAPSTONE else None


def epilogue_missing(raw: bytes, va: int):
    """True when the recorded body has no `ret` and does not end on a transfer, else False/None.

    The legacy census ends a function at a `call` it believes cannot return, so such a body stops at a
    call with no epilogue of its own: `0x00352710` is `std::vector<T>::_Xlength()` -- 101 B
    that finish on `e8 d5 89 e2 ff` = `call 0x0017B14A`, the C++ raise wrapper whose own last
    instruction reaches `RaiseException` at `0x00011B6C`. The real function continues past
    `va + size`, so the words it pops and the ECX it takes are outside the listing: there is
    no ABI to write, and `brief`/`next`/`queue` must not offer the body. `pick` calls the same
    shape `no-ret`; this is the shared rule the ranking commands were missing.

    A body whose **last** instruction is `jmp` is a different animal -- `pick`'s `tail-jmp`, a
    forwarder whose convention is the target's -- and is left alone here. `jmp` is therefore
    tested on the last instruction only: an internal branch (a loop, a tail of a switch) is not
    an epilogue and does not carry an ABI, and testing it anywhere is the 323-body hole this
    rule closed (measured: 38 refusals over the whole CSV with the loose test, 361 with this
    one, and the 323 difference is exactly the bodies that hold a `jmp` and no `ret`). A
    missing capstone returns None rather than a guess.
    """
    md = _decoder()
    if md is None:
        return None
    last = None
    for insn in md.disasm(bytes(raw), va):
        if insn.mnemonic.startswith("ret"):
            return False
        last = insn
    return last is not None and last.mnemonic != "jmp"


EPILOGUE_MISSING_WHY = ("has no epilogue of its own (the listing is cut at a call that does "
                        "not return)")


def nonportable(va: int, size: int, image):
    """A reason when the body's ABI cannot be written in C++, else None."""
    if image is None or size <= 0:
        return None
    try:
        offset = image.va_to_off(va)
    except (ValueError, AssertionError):
        return None
    raw = image.data[offset:offset + size]
    if SEH_WRITE_RE.search(raw):
        return "rewrites the SEH chain (FS:[0])"
    if SEH_READ_RE.search(raw):
        return "reads the SEH chain (FS:[0])"
    if epilogue_missing(raw, va):
        return EPILOGUE_MISSING_WHY
    return None


def cmd_next(args) -> int:
    done = set(translations())
    rows = read_csv(FUNCS_CSV)
    if not rows:
        print(f"cycle: {rel(FUNCS_CSV)} is missing (legacy census is read-only evidence; "
          "restore it from git)", file=sys.stderr)
        return 2
    reached = {}
    if args.reached:
        for row in read_csv(args.reached):
            try:
                va = int(row.get("va") or row.get("addr") or "0", 0)
            except ValueError:
                continue
            reached[va] = int(row.get("hits") or row.get("count") or 0)

    picks = []
    image = None if args.allow_nonportable else load_image()
    refused = []
    for row in rows:
        try:
            va = int(row["addr"], 0)
            size = int(row["size_bytes"])
            calls = int(row["call_sites"])
            callers = int(row["caller_sites"])
        except (KeyError, ValueError):
            continue
        if va in done:
            continue
        if size < args.min_size or size > args.max_size:
            continue
        if calls > args.max_calls or callers < args.min_callers:
            continue
        reason = nonportable(va, size, image)
        if reason:
            refused.append((va, size, calls, callers, reason))
            continue
        # Value: many callers, few outgoing edges, small body. The weights are a
        # heuristic for "cheap to translate and hot in the game", nothing more.
        score = callers * 10 - calls * 25 - size / 8.0
        if reached and va in reached:
            score += min(reached[va], 500000) / 500.0
        picks.append((score, va, size, calls, callers, row.get("name", "")))
    picks.sort(reverse=True)
    if not picks:
        print("cycle: no candidate matches the filters")
        return 0
    print(f"{'score':>8} {'va':>10} {'size':>5} {'calls':>5} {'callers':>7}  name")
    for score, va, size, calls, callers, name in picks[:args.limit]:
        print(f"{score:8.1f} {va:#010x} {size:5d} {calls:5d} {callers:7d}  {name}")
    if refused:
        refused.sort(key=lambda r: -r[3])
        print(f"\n{len(refused)} candidate(s) refused: their ABI cannot be written in C++ "
              f"(see EVIDENCE.md EV-0274)")
        for va, size, calls, callers, reason in refused[:5]:
            print(f"  {va:#010x} {size:5d} B {callers:7d} caller(s)  {reason}")
        if len(refused) > 5:
            print(f"  ... {len(refused) - 5} more (--allow-nonportable lists them in the ranking)")
    if args.reached:
        print(f"\n(reached column from {args.reached}; {len(reached)} addresses)")
    return 0


# ---------------------------------------------------------------------------------------
# scaffold
# ---------------------------------------------------------------------------------------
def insert_after(text: str, anchor: str, addition: str):
    """Insert `addition` right after the line that contains `anchor`."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if anchor in line:
            lines.insert(i + 1, addition)
            return "\n".join(lines), True
    return text, False


LISTING_RE = re.compile(r"^(?P<addr>[0-9a-fA-F]{8})\s+(?P<bytes>[0-9a-fA-F]+)\s+(?P<insn>\S.*)$")


_BLOB_CACHE = {}
_DECOMP_INDEX = {}


def _decomp_token(path: Path):
    """The directory's mtime: the key that makes the listing index self-invalidating."""
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


def _decomp_tokens():
    return tuple(_decomp_token(path) for path in DECOMP_DIRS)


def _decomp_stems(path: Path, token):
    """`entry=0x...` -> blob stem for one blob directory, built once per directory state.

    Looking the entry up per VA made a 1254-function sweep read every `.meta.txt` 1254 times,
    which is where 4.5 s of `accel.py preflight` went. A `decomp.py fetch` adds a file, so the
    directory mtime changes and the next call rebuilds the index; nothing else invalidates it.
    """
    hit = _DECOMP_INDEX.get(path)
    if hit is not None and hit[0] == token:
        return hit[1]
    stems = {}
    if path.is_dir():
        for meta in path.glob("*.meta.txt"):
            try:
                text = meta.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for entry in re.finditer(r"entry=0x([0-9a-fA-F]+)", text):
                stems.setdefault(int(entry.group(1), 16), meta.name[:-len(".meta.txt")])
    _DECOMP_INDEX[path] = (token, stems)
    return stems


def _locate_blob(va: int):
    """(directory, stem) that owns the blob for `va`, primary Kuna tree first."""
    tokens = _decomp_tokens()
    hit = _BLOB_CACHE.get(va)
    if hit is not None and hit[0] == tokens:
        return hit[1]
    found = None
    for path, token in zip(DECOMP_DIRS, tokens):
        # A directory is searched as a whole before the next one: the primary Kuna tree must
        # win even when its blob carries a renamed stem and the legacy tree has FUN_<va>.
        if (path / f"FUN_{va:08x}.meta.txt").exists():
            found = (path, f"FUN_{va:08x}")
            break
        stem = _decomp_stems(path, token).get(va)
        if stem and (path / f"{stem}.meta.txt").exists():
            found = (path, stem)
            break
    _BLOB_CACHE[va] = (tokens, found)
    return found


def blob_stem(va: int):
    """The blob stem for a VA. Legacy blobs may carry a mangled Ghidra-derived name
    (`__0exception__QAE_XZ`), so the entry is looked up in the `.meta.txt` files."""
    found = _locate_blob(va)
    return found[1] if found else None


def blob_file(va: int, suffix: str) -> Path:
    """Path of a blob companion file (`suffix` includes the leading dot)."""
    found = _locate_blob(va)
    if found:
        return found[0] / f"{found[1]}{suffix}"
    return DECOMP_DIR / f"FUN_{va:08x}{suffix}"


def listing_path(va: int) -> Path:
    return blob_file(va, ".asm.txt")


def meta_path(va: int) -> Path:
    return blob_file(va, ".meta.txt")


def listing_ready(va: int) -> bool:
    return listing_path(va).exists()


def compaction(insn: str) -> str:
    """Squeezes the disassembler's spelling into the one used in the comments.

    Pure formatting: `dword ptr [ECX + 0x18]` becomes `[ECX+0x18]`. Nothing here decides
    anything about the instruction, so the result can go into a comment safely.
    """
    text = insn.strip()
    for prefix in ("dword ptr ", "word ptr ", "byte ptr ", "qword ptr ",
                   "float ptr ", "double ptr "):
        text = text.replace(prefix, "")
    text = re.sub(r"\s*\+\s*", "+", text)
    text = re.sub(r"\[\s*", "[", text)
    text = re.sub(r"\s*\]", "]", text)
    return text


def listing_block(va: int):
    """The `.asm.txt` as comment lines in the project's style, plus an ABI hint."""
    path = listing_path(va)
    if not path.exists():
        py("decomp.py", "fetch", f"{va:#010x}")
        path = listing_path(va)
    if not path.exists():
        return None, None
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = LISTING_RE.match(line)
        if not m:
            continue
        entries.append((m.group("addr").upper(), compaction(m.group("insn"))))
    if not entries:
        return None, None
    lines = ["//"]
    for addr, insn in entries:
        lines.append(f"//  {addr}  {insn}")
    lines.append("//")
    # The convention is decided by the epilogue and by whether the body reads ECX, both of
    # which the bytes answer; the hint only saves looking, it does not choose.
    epilogue = next((insn for _a, insn in reversed(entries)
                     if insn.startswith("RET") or insn.startswith("JMP")), "")
    uses_ecx = any("ECX" in insn for _a, insn in entries)
    return "\n".join(lines), (epilogue, uses_ecx)


def cmd_listing(args) -> int:
    va = int(args.addr, 0)
    block, hint = listing_block(va)
    if block is None:
        print(f"cycle: no listing for {va:#010x}", file=sys.stderr)
        return 1
    print(block)
    if hint:
        epilogue, uses_ecx = hint
        print(f"// epilogue `{epilogue}`, body reads ECX: {'yes' if uses_ecx else 'no'}"
              f" -> pick the Abi from the epilogue (AGENTS.md §7.1.4)")
    return 0


# ---------------------------------------------------------------------------------------
# digest
# ---------------------------------------------------------------------------------------
RAW_RE = re.compile(r"^(?P<addr>[0-9a-fA-F]{8})\s+(?P<bytes>[0-9a-fA-F]+)\s+(?P<insn>\S.*)$")
BRACKET_RE = re.compile(r"\[([^\]]*)\]")
IMM_RE = re.compile(r"(?<![0-9a-fA-Fx])0x([0-9a-fA-F]+)")

# Operand widths as the disassembler spells them, in the order the check must run ("dword ptr"
# contains no "word ptr" substring, but "qword ptr" does, hence the explicit pairs).
WIDTHS = [("qword ptr ", "uint64_t"), ("dword ptr ", "uint32_t"), ("word ptr ", "uint16_t"),
          ("byte ptr ", "uint8_t"), ("float ptr ", "float"), ("double ptr ", "double")]

# Instructions whose first operand is read, not written. Everything else with a memory operand
# in the first position is treated as a write; an unlisted one-operand form is reported as `?`
# rather than guessed.
READS_FIRST = {"CMP", "TEST", "PUSH", "CALL", "JMP", "DIV", "IDIV", "MUL", "IMUL", "FLD",
               "FCOM", "FCOMP", "FUCOM", "BT", "SETcc"}
WRITES_ONE = {"INC", "DEC", "NEG", "NOT", "FSTP", "FST", "FISTP", "FIST", "FSTCW", "FLDCW",
              "FNSTCW"}
READS_ONE = {"PUSH", "CALL", "JMP", "DIV", "IDIV", "MUL", "FLD", "FSQRT", "FCHS", "FABS",
             "FXCH"}
WATCH = {
    "DIV": "faults on a zero divisor or a quotient overflow (C0000094) — the stand must not "
           "enter that case unless the original does too",
    "IDIV": "faults on a zero divisor or a quotient overflow (C0000094)",
    "REP": "string instruction: direction flag and the count in ECX both matter",
    "LOOP": "the count lives in ECX, which is also the `this` slot in a thiscall",
    "FLD": "x87: intermediate results are 80-bit, so a host `float` may round differently",
    "FMUL": "x87: intermediate results are 80-bit",
    "FADD": "x87: intermediate results are 80-bit",
    "FSUB": "x87: intermediate results are 80-bit",
    "FDIV": "x87: intermediate results are 80-bit",
    "FADDP": "x87: pops st(0); the stack order is part of the behaviour",
    "FSQRT": "x87: the result is rounded to 80-bit, then to the destination width",
    "CPUID": "clobbers EAX/EBX/ECX/EDX",
    "RDTSC": "not deterministic",
    "INT3": "breakpoint",
    "LOCK": "atomic claim about the following instruction",
}


def parse_listing(va: int):
    path = listing_path(va)
    if not path.exists():
        py("decomp.py", "fetch", f"{va:#010x}")
        path = listing_path(va)
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = RAW_RE.match(line)
        if m:
            rows.append((int(m.group("addr"), 16), m.group("insn").strip()))
    return rows


def function_sizes():
    return {int(r["addr"], 0): int(r["size_bytes"]) for r in read_csv(FUNCS_CSV)
            if r.get("addr", "").startswith("0x")}


def split_operands(text: str):
    """Splits `MOV [EAX+EDX*0x4],byte ptr [ECX]` on the top-level comma."""
    depth = 0
    out = []
    cur = ""
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur)
    return [o.strip() for o in out]


def width_of(text: str) -> str:
    for needle, name in WIDTHS:
        if needle in text:
            return name
    return "u32"


def digest_rows(va: int):
    """Facts a body needs, each one read off the bytes rather than inferred."""
    rows = parse_listing(va)
    sizes = function_sizes()
    known = translations()
    epilogue = next((insn for _a, insn in reversed(rows) if insn.startswith("RET")), "")
    epilogue_m = re.search(r"RET 0x([0-9a-f]+)", epilogue)
    stack_args = int(epilogue_m.group(1), 16) // 4 if epilogue_m else 0
    snapshots = tracked_roles(rows, stack_args)
    frame_pointer = len(rows) > 1 and rows[0][1].startswith("PUSH EBP")         and rows[1][1].startswith("MOV EBP,ESP")
    writes = []
    reads = []
    calls = []
    labels = []
    constants = []
    watch = []
    immediates = {}
    for (addr, insn), roles in zip(rows, snapshots):
        mnemonic = insn.split()[0].upper()
        if mnemonic in WATCH:
            watch.append((addr, mnemonic, WATCH[mnemonic]))
        if " ptr " in insn and mnemonic not in ("LEA",):
            pass  # width is carried with each memory operand below
        direct_call = re.search(r"CALL 0x([0-9a-f]{4,8})", insn)
        if direct_call:
            calls.append((addr, int(direct_call.group(1), 16), "direct"))
        elif "CALL " in insn and "[" in insn:
            calls.append((addr, None, "indirect"))
        operands = split_operands(insn[len(mnemonic):].strip())
        for index, operand in enumerate(operands):
            for _bracket in BRACKET_RE.findall(operand):
                role, kind = operand_role(operand, mnemonic, index, len(operands) == 1, roles,
                                          frame_pointer)
                if len(operands) == 1:
                    direction = "write" if mnemonic in WRITES_ONE else (
                        "read" if mnemonic in READS_ONE else "?")
                else:
                    direction = "read" if (index == 0 and mnemonic in READS_FIRST) or index > 0 \
                        else "write"
                entry = (role, kind, width_of(insn), direction, mnemonic, addr)
                (writes if direction == "write" else reads).append(entry)
        is_branch = mnemonic.startswith("J") or mnemonic in ("LOOP", "LOOPE", "LOOPNE")
        for token in IMM_RE.findall(insn):
            value = int(token, 16)
            # Immediates inside brackets are displacements, already reported above; an
            # immediate of a jump is a label in this function, not a constant.
            if value < 0x00010000:
                continue
            if is_branch:
                labels.append((addr, value))
            elif mnemonic != "CALL":
                immediates[value] = addr
    for value, addr in sorted(immediates.items()):
        if value in sizes:
            note = f"function entry, {sizes[value]} B"
            if value in known:
                note += f", translated as {known[value]['name']}"
            else:
                note += ", not translated"
        else:
            owner = next((start for start, size in sizes.items()
                          if start <= value < start + size), None)
            if owner is not None:
                note = f"code inside {owner:#010x} (a label or a jump-table entry)"
            else:
                note = "image data"
        constants.append((addr, value, note))
    return rows, writes, reads, calls, constants, watch, labels


def cmd_digest(args) -> int:
    va = int(args.addr, 0)
    rows, writes, reads, calls, constants, watch, labels = digest_rows(va)
    if not rows:
        print(f"cycle: no listing for {va:#010x}", file=sys.stderr)
        return 1
    print(f"[digest] {va:#010x} — {len(rows)} instruction(s)")
    epilogue = next((insn for _a, insn in reversed(rows)
                     if insn.startswith("RET")), "")
    # One classifier, not two: `digest` used to answer `kCdecl` for every body without ECX,
    # which is wrong for the `ret 4n` family (the callee pops, so the Abi is `kStdcall` and a
    # plain jump is the whole adapter). `guest_signature` already decides this from the bytes.
    signature = guest_signature(va)
    calling, _types, stack_args, uses_ecx, _notes = signature
    abi = {"__stdcall": "kStdcall",
           "__cdecl": "kCdecl"}.get(calling, f"kThiscall{stack_args}")
    print(f"  abi        `{epilogue or '?'}` , ECX read: {'yes' if uses_ecx else 'no'}"
          f"  -> {abi} (stack args {stack_args})")
    def summarize(entries):
        """One row per (role, width): a 231-instruction function is unreadable otherwise."""
        groups = {}
        for role, _kind, width, _d, mnemonic, addr in entries:
            key = (role, width)
            entry = groups.setdefault(key, {"count": 0, "mnemonics": set(), "first": addr})
            entry["count"] += 1
            entry["mnemonics"].add(mnemonic)
            entry["first"] = min(entry["first"], addr)
        return groups

    for title, entries in (("writes", writes), ("reads", reads)):
        groups = summarize(entries)
        if not groups:
            continue
        print(f"  {title}")
        for (role, width), entry in groups.items():
            mnemonics = ", ".join(sorted(entry["mnemonics"]))
            times = f"  x{entry['count']}" if entry["count"] > 1 else ""
            print(f"    {role:<16} {width:<9} {mnemonics:<16} {entry['first']:08X}{times}")
    if calls:
        print("  calls")
        # Both lookups are per-call facts but the tables are per-file: read them once,
        # otherwise a body with twenty calls re-parses every manifest twenty times.
        translated_table = translations()
        sizes = function_sizes()
        for addr, target, kind in calls:
            if target is None:
                print(f"    {addr:08X}  indirect — a vtable slot or a function pointer")
                continue
            translated = translated_table.get(target)
            label = f"{target:#010x}"
            if target in sizes:
                label += f" ({sizes[target]} B)"
            if translated:
                label += f" -> {translated['name']}"
            print(f"    {addr:08X}  {label}")
    if labels:
        distinct = sorted({value for _addr, value in labels})
        print(f"  labels     {', '.join(f'{v:#010x}' for v in distinct)}"
              f"  (branch targets inside this function)")
    if constants:
        print("  immediates")
        for addr, value, note in constants:
            print(f"    {addr:08X}  0x{value:08x}  {note}")
    if watch:
        print("  watch")
        for addr, mnemonic, why in watch:
            print(f"    {addr:08X}  {mnemonic:<8} {why}")
    return 0


REGS = ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI")
# Writing a sub-register (`MOV CL,[EDX]`, `XOR AL,AL`) overwrites the parent, so the tracker has
# to see it: `RCF_Hash_Crc32Init11` zeroes ECX and then uses `[ECX*4+table]` as a table index.
SUB_REGS = {"EAX": "EAX", "AX": "EAX", "AL": "EAX", "AH": "EAX",
            "EBX": "EBX", "BX": "EBX", "BL": "EBX", "BH": "EBX",
            "ECX": "ECX", "CX": "ECX", "CL": "ECX", "CH": "ECX",
            "EDX": "EDX", "DX": "EDX", "DL": "EDX", "DH": "EDX",
            "ESI": "ESI", "SI": "ESI", "EDI": "EDI", "DI": "EDI"}


def parent_reg(name: str):
    return SUB_REGS.get(name.strip().upper())


def tracked_roles(rows, stack_args):
    """Which register holds what, instruction by instruction.

    The listing addresses the object through a copy of ECX far more often than through ECX
    itself (`MOV ESI,ECX` then `[ESI+0x8]`), and the stack arguments through a register too,
    so a digest that only knows ECX reports `[esi+0x8]` as an unknown pointer. This tracks just
    enough: MOV between registers, MOV out of the argument slots, LEA, POP, XCHG, and a CALL
    clobbering EAX/ECX/EDX. A register the tracker does not know stays unknown rather than
    guessed.
    """
    roles = {"ECX": "self"}
    snapshots = []
    for _addr, insn in rows:
        mnemonic = insn.split()[0].upper()
        operands = split_operands(insn[len(mnemonic):].strip())
        snapshots.append(dict(roles))
        if mnemonic == "CALL":
            for reg in ("EAX", "ECX", "EDX"):
                roles.pop(reg, None)
            continue
        if mnemonic in ("MOV", "MOVSX", "MOVZX") and len(operands) == 2:
            dest, src = operands[0].strip(), operands[1].strip()
            if parent_reg(dest):
                dest = parent_reg(dest)
                if src.upper() in roles:
                    roles[dest] = roles[src.upper()]
                elif src.startswith("["):
                    role, _kind = operand_role(src, mnemonic, 1, False, roles)
                    if _kind == "stack-argument":
                        roles[dest] = role
                    else:
                        roles.pop(dest, None)
                else:
                    roles.pop(dest, None)
            continue
        if mnemonic == "LEA" and len(operands) == 2:
            dest = parent_reg(operands[0])
            interior = operands[1].strip()
            if dest in REGS:
                base = interior.strip("[]").split("+")[0].split("-")[0].strip().upper()
                if base in roles:
                    disp_m = re.search(r"([+-])\s*0x([0-9a-fA-F]+)", interior)
                    if disp_m and disp_m.group(1) == "+":
                        roles[dest] = f"{roles[base]}+{int(disp_m.group(2), 16):#x}"
                    elif disp_m:
                        roles[dest] = f"{roles[base]}-{int(disp_m.group(2), 16):#x}"
                    else:
                        roles[dest] = roles[base]
                else:
                    roles.pop(dest, None)
            continue
        if mnemonic in ("POP", "INC", "DEC", "NEG", "NOT") and len(operands) == 1:
            dest = parent_reg(operands[0])
            if dest:
                roles.pop(dest, None)
            continue
        if mnemonic == "XCHG" and len(operands) == 2:
            a, b = parent_reg(operands[0]), parent_reg(operands[1])
            if a in REGS and b in REGS:
                roles[a], roles[b] = roles.get(b), roles.get(a)
                roles = {k: v for k, v in roles.items() if v is not None}
            continue
        # Anything else that writes a register — including a sub-register — drops its role.
        if operands and mnemonic not in READS_FIRST and mnemonic not in READS_ONE:
            dest = parent_reg(operands[0])
            if dest:
                roles.pop(dest, None)
    return snapshots


def operand_role(operand: str, mnemonic: str, index: int, single: bool, roles,
                 frame_pointer=False):
    """`[ECX+0x18]`, `[ESI+0x4]` (ESI = ECX), `[EBP+0x8]` -> a role string and a kind."""
    bracket = operand.strip()
    for prefix, _width in WIDTHS:
        bracket = bracket.replace(prefix, "")
    while bracket.startswith("[") and bracket.endswith("]"):
        bracket = bracket[1:-1].strip()
    if "*" in bracket:
        # A scaled index (`[ECX+EAX*0x4]`) is an element access; the role is the shape itself.
        return re.sub(r"\s+", "", bracket).lower(), "computed"
    disp = 0
    disp_m = re.search(r"([+-])\s*0x([0-9a-fA-F]+)", bracket)
    base = bracket.split("+")[0].split("-")[0].strip().upper()
    if disp_m and disp_m.group(1) == "+":
        disp = int(disp_m.group(2), 16)
    elif disp_m:
        disp = -int(disp_m.group(2), 16)
    if base in roles:
        role = roles[base]
        return (f"{role}+{disp:#x}" if disp else role), ("self" if role == "self" else "derived")
    if base and not re.search(r"[A-Za-z]", base):
        # `[0x003c9548]`: an absolute guest address, no register involved.
        return f"{base}", "absolute"
    if base == "EBP" and disp < 0:
        return f"[ebp{disp:+#x}]", "frame-local" if frame_pointer else "computed"
    if base == "EBP" and disp == 0x4:
        return "[ebp+0x4]", "return-address"
    if base == "EBP" and disp >= 0x8 and (disp - 0x8) % 4 == 0:
        return f"arg{(disp - 0x8) // 4 + 1}", "stack-argument"
    if base == "ESP":
        return f"esp+{disp:#x}", "frame"
    return f"{base.lower()}{'' if disp == 0 else f'+{disp:#x}'}", "computed"


def default_proto(name: str, va: int) -> str:
    """The header line the bytes justify, so `scaffold` does not hand out a wrong one.

    The generic `uint32_t __fastcall f(uint32_t self_va)` was written for bodies that read
    ECX, and a body that does not read ECX must not be declared that way: the patched guest
    call pushes its arguments, so a `__fastcall` prototype whose argument never arrives in
    ECX is a defect the build cannot see. Convention and arity come from `guest_signature`
    (the epilogue plus the `[ebp+8]` reads); the types stay `uint32_t`, which is what the pool
    of mechanical bodies carries.
    """
    signature = guest_signature(va)
    if signature is None:
        return f"uint32_t __fastcall {name}(uint32_t self_va);"
    calling, _types, stack_args, _uses_ecx, _notes = signature
    if calling == "__fastcall":
        return f"uint32_t __fastcall {name}(uint32_t self_va);"
    params = ", ".join(f"uint32_t arg{index + 1}" for index in range(stack_args))
    return f"uint32_t {calling} {name}({params});"


def header_proto(proto: str, name: str, va: int) -> str:
    """The prototype exactly as `scaffold` writes it into the namespace header.

    `scaffold` pastes this line raw into `src/recomp/functions/<ns>.h`, so it must be a
    complete declaration: `--proto` is typed by hand and an unterminated one produced a
    C2144 one Release build later, while `default_proto` already ends with the `;`. The
    whitespace is collapsed because the line is inserted into the middle of a declaration
    block, and a trailing `//` comment keeps its `;` in front of it.
    """
    text = " ".join((proto or default_proto(name, va)).split())
    code, sep, comment = text.partition("//")
    code = code.rstrip()
    if not code.endswith(";"):
        code += ";"
    return f"{code}  {sep}{comment}" if sep else code


def retrying_write(path, text, attempts=6, delay=0.35):
    """`Path.write_text` with a retry.

    A bulk crop rewrites the same shared header and registry hundreds of times in a few
    minutes, and a scanner that has the file open for a moment makes the open fail with
    `OSError: [Errno 22] Invalid argument` — a transient, not a defect in the text. The
    body file has already been written by then, so losing the write means an unregistered
    translation, one failed `check` and a whole extra build to repair one body.
    """
    for attempt in range(attempts):
        try:
            path.write_text(text, encoding="utf-8")
            return
        except OSError:
            if attempt + 1 == attempts:
                raise
            time.sleep(delay * (attempt + 1))


def retrying_write_bytes(path, payload, attempts=6, delay=0.35):
    """`Path.write_bytes` with the same retry, for the CRLF-preserving writers.

    `EVIDENCE.md` and `TODO.md` are patched with a round-tripped byte payload, so they need the
    binary form of `retrying_write`: a book loop of 306 members rewrites both 306 times.
    """
    for attempt in range(attempts):
        try:
            path.write_bytes(payload)
            return
        except OSError:
            if attempt + 1 == attempts:
                raise
            time.sleep(delay * (attempt + 1))


def cmd_scaffold(args) -> int:
    ns = args.ns
    if ns not in NS_HEADER:
        print(f"cycle: unknown namespace {ns!r}; known: {', '.join(sorted(NS_HEADER))}",
              file=sys.stderr)
        return 2
    ns_dir = ns if ns == "mathx" else ns  # the namespace in sources is rc::<ns>
    # EV-8228: Effect declarations grow once per wave; keep them out of the precompiled obj.h.
    header_name = NS_HEADER[ns]
    if ns == "obj" and args.name.startswith("RCF_Obj_Effect"):
        header_name = "obj_effects.h"
    header = FUNC_DIR / header_name
    va = int(args.addr, 0)
    ev = args.ev

    if va in translations():
        print(f"cycle: {args.addr} is already translated", file=sys.stderr)
        return 1

    # 1. listing + byte skeleton (recomp.py owns the byte record and its asserts)
    stem = args.file or args.name.lower().replace("rcf_", "")
    cpp = FUNC_DIR / f"{stem}.cpp"
    new_cmd = ["new", f"{va:#010x}", "--name", args.name, "--ns", f"rc::{ns_dir}", "--ev", ev]
    if args.file:
        new_cmd += ["--file", args.file]
    proc = py("recomp.py", *new_cmd)
    print(proc.stdout.strip() or proc.stderr.strip())
    if proc.returncode != 0:
        return proc.returncode
    if not cpp.exists():
        cpp = FUNC_DIR / f"{args.name.lower().replace('rcf_', '')}.cpp"

    # The generated skeleton embeds the bytes with its own namespace/header include;
    # align the include with the header this namespace owns.
    text = cpp.read_text(encoding="utf-8")
    decl = f'#include "recomp/functions/{header_name}"'
    if decl not in text:
        if ns == "obj" and header_name == "obj_effects.h" and '#include "recomp/functions/obj.h"' in text:
            text = text.replace('#include "recomp/functions/obj.h"', decl, 1)
        else:
            text = text.replace("#include \"recomp/recomp.h\"",
                                f"{decl}\n\n#include \"recomp/recomp.h\"", 1)
        retrying_write(cpp, text)

    # 1b. kInfo, when the epilogue has already been read. Its Abi cannot be guessed from
    # the C++ shape, so without --abi the tool leaves it to the author instead of
    # writing a plausible-looking wrong one.
    if args.abi:
        text = cpp.read_text(encoding="utf-8")
        arr_m = re.search(r"inline constexpr uint8_t (\w+)\[\]", text)
        crc_m = re.search(r"== 0x([0-9a-f]{8})u,", text)
        if arr_m and crc_m and f"const Function {args.info}" not in text:
            arr = arr_m.group(1)
            crc = crc_m.group(1)
            info_block = (
                f"\nconst Function {args.info}{{\n"
                f"    \"{args.name}\", {va:#010x}u, static_cast<uint32_t>(sizeof {arr}),\n"
                f"    rc::crc32({arr}, sizeof {arr}), \"{ev}\", Abi::{args.abi}}};\n")
            text = text.replace("\n// RC-MANIFEST:", info_block + "\n// RC-MANIFEST:", 1)
            retrying_write(cpp, text)
            added_kinfo = True
        else:
            added_kinfo = False
    else:
        added_kinfo = False

    # 1c. The listing as comment lines, so the body is written next to the instructions it
    # reproduces rather than in another window.
    hint = None
    if not args.no_listing:
        block, hint = listing_block(va)
        if block:
            text = cpp.read_text(encoding="utf-8")
            text = text.replace("\n// TODO(translate)", "\n" + block + "\n// TODO(translate)", 1)
            retrying_write(cpp, text)

    # 2. header: prototype + extern kInfo
    header_text = header.read_text(encoding="utf-8")
    proto = header_proto(args.proto, args.name, va)
    if not args.proto:
        print(f"[cycle] prototype from the bytes: {proto}")
    extern = f"extern const Function {args.info};"
    added = []
    if extern not in header_text:
        anchor = "extern const Function kInfo"
        lines = header_text.split("\n")
        last = max((i for i, l in enumerate(lines) if l.startswith(anchor)), default=None)
        if last is None:
            print(f"cycle: {rel(header)} has no `extern const Function` block to extend",
                  file=sys.stderr)
            return 1
        # A prototype is only present when the name is followed by its own `(`: a bare
        # substring test would treat RCF_Foo_GetField10 as declared by RCF_Foo_GetField100.
        declared = f"{args.name}(" in header_text
        if not declared:
            lines[last:last] = [f"// {va:#010x} — {args.summary or 'translated 1:1 (see the .cpp).'}",
                                proto, ""]
            added.append("prototype")
        lines.insert(last + 2 if not declared else last + 1, extern)
        retrying_write(header, "\n".join(lines))
        added.append("extern")

    # 3. registry: one line at the end of `kFunctions` (never the heap-diagnostic table)
    reg = REGISTRY.read_text(encoding="utf-8")
    pair = (f"    {{&{ns}::{args.info},\n"
            f"     reinterpret_cast<void*>(&{ns}::{args.name})}},")
    if pair not in reg:
        start = reg.find("const Entry kFunctions[] = {")
        end = reg.find("\n};", start) if start >= 0 else -1
        if start < 0 or end < 0:
            print(f"cycle: cannot find the kFunctions table in {rel(REGISTRY)}", file=sys.stderr)
            return 1
        reg = reg[:end] + "\n" + pair + reg[end:]
        retrying_write(REGISTRY, reg)
        added.append("registry")

    # 4. CMakeLists: the translation file
    cmake = CMAKE.read_text(encoding="utf-8")
    entry = f"  src/recomp/functions/{cpp.name}"
    if entry not in cmake:
        lines = cmake.split("\n")
        anchor_idx = [i for i, l in enumerate(lines) if l.startswith("  src/recomp/functions/")]
        if anchor_idx:
            lines.insert(anchor_idx[-1] + 1, entry)
            retrying_write(CMAKE, "\n".join(lines))
            added.append("cmake")

    print(f"[cycle] scaffold {args.name} ({va:#010x}) -> {rel(cpp)}")
    print(f"[cycle] wired: {', '.join(added) if added else 'nothing (already wired)'}"
          + (", kInfo" if added_kinfo else ""))
    if hint:
        print(f"[cycle] epilogue `{hint[0]}`, body reads ECX: {'yes' if hint[1] else 'no'}"
              f" — the Abi follows the epilogue, not the shape")
    print("[cycle] still manual:")
    if not added_kinfo:
        print(f"           1. kInfo       const Function {args.info}{{...}} with the Abi from the "
              f"epilogue (pass --abi to generate it)")
        print(f"           2. body        {rel(cpp)} under the RC-MANIFEST line")
        print(f"           3. stand       Compare<Name> in {rel(DIFF_CPP)} + &<name>_totals + names[]")
        print(f"           4. probe       {{0x{va:08x}u, \"{args.name}\", [&]{{ ... }}}} in VerifyPatchLayer")
        print(f"           5. evidence    section {ev} in {rel(EVIDENCE)} + TODO.md + progress.json")
        return 0
    print(f"           1. body        {rel(cpp)} under the RC-MANIFEST line")
    print(f"           2. stand       Compare<Name> in {rel(DIFF_CPP)} + &<name>_totals + names[]")
    print(f"           3. probe       {{0x{va:08x}u, \"{args.name}\", [&]{{ ... }}}} in VerifyPatchLayer")
    print(f"           4. evidence    section {ev} in {rel(EVIDENCE)} + TODO.md + progress.json")
    return 0


def guest_signature(va: int):
    """The call shape from the bytes, not from the C++ source.

    A `naked` translation has an empty parameter list even when the guest function takes
    arguments (it reads them off the stack the caller built), so the source is the wrong place
    to learn the shape. The epilogue and the first use of ECX say it directly.
    """
    rows = parse_listing(va)
    if not rows:
        return None
    epilogue = next((insn for _a, insn in reversed(rows) if insn.startswith("RET")), "")
    notes = []
    # `RET n` means the callee pops n bytes; a bare `RET` means the caller does, and the
    # argument count then comes from the highest `[EBP+...]` the body reads.
    pops = 0
    m = re.search(r"RET 0x([0-9a-f]+)", epilogue)
    if m:
        pops = int(m.group(1), 16) // 4
    frame_args = 0
    for _addr, insn in rows:
        for operand in split_operands(insn.split(None, 1)[1] if " " in insn else ""):
            inner = operand[operand.find("["):operand.find("]")] if "[" in operand else ""
            disp_m = re.search(r"EBP\s*\+\s*0x([0-9a-fA-F]+)", inner)
            if disp_m:
                disp = int(disp_m.group(1), 16)
                # Kuna prints a negative frame offset as an unsigned 32-bit displacement
                # (`[EBP + 0xffffff7c]`), which is below EBP, not argument word 1,073,741,824.
                if 0x8 <= disp < 0x80000000 and (disp - 0x8) % 4 == 0:
                    frame_args = max(frame_args, (disp - 0x8) // 4 + 1)
    stack_args = pops or frame_args
    # ECX is an object pointer if the body *uses* the value — as a memory base (`[ECX+0x8]`),
    # as a copy (`MOV EBX,ECX`), or by forwarding it into a recursive call. Pushing it to
    # preserve it across a call does not count: `__alloca_probe` pushes ECX and is `__cdecl`.
    # The copies matter more often than ECX itself, so this reuses the role tracker.
    uses_ecx = False
    for (_addr, insn), roles in zip(rows, tracked_roles(rows, stack_args)):
        parts = insn.split(None, 1)
        mnemonic = parts[0].upper()
        if mnemonic in ("PUSH", "POP"):
            continue
        operands = split_operands(parts[1]) if len(parts) > 1 else []
        # The destination of a plain store is not a use of the incoming value, and neither is a
        # bare mention of that same register (`XOR ECX,ECX`). A bracketed use still reads the old
        # value (`MOV EAX,[EAX+4]`), so only the bare form is skipped.
        writes_dest = bool(operands) and mnemonic not in READS_FIRST and mnemonic not in READS_ONE
        dest_reg = parent_reg(operands[0]) if writes_dest else None
        for index, operand in enumerate(operands):
            if index == 0 and dest_reg:
                continue
            if dest_reg and operand.strip().upper() == dest_reg:
                continue
            for token in re.findall(r"(?:EAX|EBX|ECX|EDX|ESI|EDI)", operand.upper()):
                role = roles.get(token)
                if role == "self" or (role or "").startswith("self+"):
                    uses_ecx = True
                    break
            if uses_ecx:
                break
        if uses_ecx:
            break
    if uses_ecx:
        calling = "__fastcall"
        types = ["uint32_t"] * (stack_args + 1)  # ECX plus the stack words
        if stack_args:
            notes.append(f"`{epilogue}` with ECX: the object goes in ECX and {stack_args} stack "
                         f"word(s) are popped by the callee — call the original through "
                         f"{thiscall_entry(stack_args)}, not a plain cast")
    elif pops:
        calling = "__stdcall"
        types = ["uint32_t"] * stack_args
        notes.append(f"`{epilogue}` without ECX: the callee pops {stack_args} word(s), so a "
                     f"`__stdcall` cast matches")
    else:
        calling = "__cdecl"
        types = ["uint32_t"] * stack_args
        if stack_args:
            notes.append(f"bare `{epilogue}`: the caller pops {stack_args} word(s) read from "
                         f"`[EBP+0x8]` upwards, so a `__cdecl` cast matches")
    return calling, types, stack_args, uses_ecx, notes


def thiscall_entry(stack_args: int, va: str = "va") -> str:
    """How a guest thiscall body with `stack_args` stack words is entered from C++.

    One function, two readers — the `guest_signature` note and the `stand_templates` call —
    because they drifted once already: the template asked for `MakeThiscall2Caller`, which
    never existed, and a wrong adapter costs a Release build per translation instead of
    failing the command that printed it. `guest_thiscallN(va)` returns `ThiscallNEntry`, which
    *is* `ThiscallNFn`, so it is passed without a cast; `N == 1` is the only case where the
    pointer type is `__fastcall` and the runtime entry is not, so the hand-made frame builder
    is the one that fits.
    """
    if stack_args == 1:
        return f"reinterpret_cast<Thiscall1Fn>(MakeThiscall1Caller({va}))"
    return f"guest_thiscall{stack_args}({va})"


def stand_pointer_type(calling, types, stack_args):
    """The C++ type the original bytes are called through, from the bytes alone.

    A `__fastcall` body that pops `n` stack words is thiscall: ECX carries the object and the
    frame has to be built, because a plain cast would push the arguments after the return
    address the guest function never expects. `guest_thiscallN(va)` does that (and already
    answers `ThiscallNFn`); one stack word is the exception, where the entry is `__cdecl` and
    `MakeThiscall1Caller` supplies the frame the `__fastcall` pointer type expects.
    """
    if calling == "__fastcall" and stack_args:
        return f"Thiscall{stack_args}Fn"
    pointer = ", ".join(types) if types else "void"
    return f"uint32_t({calling}*)({pointer})"


def stand_pointer_param(pointer, name="original"):
    """`uint32_t(__stdcall*)(uint32_t)` -> `uint32_t(__stdcall* original)(uint32_t)`.

    A pointer type is a `reinterpret_cast<>` argument, never a declarator, and pasting it in
    front of a name (`uint32_t(__stdcall*)(uint32_t) original`) is a C2143 in every comparator
    the template starts. The name goes inside the parentheses, where the language wants it; a
    `ThiscallNFn` alias has no `*` and simply takes the name.
    """
    head, sep, tail = pointer.partition("*")
    return f"{head}* {name}{tail}" if sep else f"{pointer} {name}"


def stand_totals_name(group):
    """`RCF_Obj_ClearField0C` -> `obj_clear_field0c_totals`: the totals row names the group.

    Deriving it from the group keeps the hand-written style (`obj_clear_field0c`) instead of
    mashing the name together (`objclearfield0c`), and keeps `stand` and `accel.py wire`
    agreeing on one spelling.
    """
    base = group[len("RCF_"):] if group.startswith("RCF_") else group
    snake = re.sub(r"(?<=[a-z])(?=[A-Z][a-z])", "_", base).lower()
    return (snake or "group") + "_totals"


def stand_templates(info, group=None, probe=None):
    """The texts a stand needs, derived from the bytes (`stand` prints them, `accel` wires them).

    One function, two consumers: the printed template and the inserted template cannot drift
    apart, which is the usual way a hand-copied totals row ends up with the wrong cast.
    """
    signature = guest_signature(info["va"])
    if signature is None:
        return None
    calling, types, stack_args, uses_ecx, notes = signature
    stem = info["name"]
    short = stem.replace("RCF_", "").replace("_", "")
    group = group or stem
    probe = probe or stem
    totals = stand_totals_name(group)
    pointer = stand_pointer_type(calling, types, stack_args)
    derived = ("Thiscall%d" % stack_args if calling == "__fastcall"
               else "Stdcall" if calling == "__stdcall" else "Cdecl")
    path = info.get("path")
    recorded = re.search(r"Abi::k(\w+)", path.read_text(encoding="utf-8")) if path else None
    if calling == "__fastcall" and stack_args:
        call = thiscall_entry(stack_args, f"0x{info['va']:08X}u")
    else:
        call = (f"reinterpret_cast<{pointer}>(static_cast<uintptr_t>(0x{info['va']:08X}u))")
    comparator = f"""Totals Compare{short}({stand_pointer_param(pointer)}) {{
  Totals totals;
  // One case per shape of the input. Compare what the function writes, never an address: the
  // two sides run on different VAs (AGENTS.md §7.2). Fill with a per-word pattern so a store
  // at the wrong offset cannot pass, and keep every pointer field valid so a wrong offset runs
  // to completion and is reported instead of faulting the whole stand (EV-0342).
  return totals;
}}"""
    totals_row = f"""  const Totals {totals} = Compare{short}(
      {call});"""
    probe_row = f"""      {{0x{info['va']:08X}u, "{probe}",
       [&] {{
         // Answer a tag sequence, not an address: the value has to be the same before and
         // after the installation.
         return 0u;
       }}}},"""
    return {"calling": calling, "types": types, "stack_args": stack_args, "uses_ecx": uses_ecx,
            "notes": notes, "derived": derived,
            "recorded": recorded.group(1) if recorded else None,
            "comparator_name": f"Compare{short}", "comparator": comparator,
            "totals": totals, "totals_row": totals_row, "group": group, "probe": probe,
            "probe_row": probe_row}


def cmd_stand(args) -> int:
    info = find_translation(args.target)
    tpl = stand_templates(info, group=args.group, probe=args.probe)
    if tpl is None:
        print(f"cycle: no listing for {info['va']:#010x}", file=sys.stderr)
        return 1
    print(f"[cycle] stand for {info['name']} ({info['va']:#010x}), {info['ev']}, "
          f"{info['size']} B")
    print(f"        guest shape: {tpl['calling']} with {tpl['stack_args']} stack word(s)"
          f"{' and ECX' if tpl['uses_ecx'] else ''}")
    if tpl["recorded"]:
        agreed = tpl["recorded"] == tpl["derived"]
        print(f"        kInfo says Abi::k{tpl['recorded']}, the bytes say {tpl['derived']}"
              f"{' — agree' if agreed else ' — a body that never uses ECX calls the same code '
                 'either way, but check which convention the call sites expect'}")
    for note in tpl["notes"]:
        print(f"        note: {note}")
    print("        print-only: this command never edits diff.cpp.\n")
    print("1. the comparator, next to the other Compare* functions:")
    print()
    print(tpl["comparator"])
    print("\n2. the totals and the two parallel arrays (`all[]` and `names[]` are indexed\n"
          "   together, so the entry goes at the same position in both):")
    print()
    print(tpl["totals_row"])
    print(f"// all[]:     &{tpl['totals']},")
    print(f'// names[]:   "{tpl["group"]}",')
    print("\n3. the patch-layer probe (one per patchable function; `gate` counts them):")
    print()
    print(tpl["probe_row"])
    print("\n4. after the edits: `cycle.py gate` (probes, cases, arrays, docs) and\n"
          "   `cycle.py mutate <VA> --sweep-only` (can the fixture see a defect at all).")
    return 0


# ---------------------------------------------------------------------------------------
# recorded verdicts
# ---------------------------------------------------------------------------------------
# A wave runs the same three expensive checks over the same finished tree more than once:
# `gate` runs `recomp.py check` (12 s), `recomp.py diff` (8 s) and `accel.py preflight` (36 s)
# before the documents exist, `accel.py book` runs check, diff and preflight again to fill the
# README, and the gate that follows `book` runs all three a third time. That is ~56 s of
# single-core work repeated inside one ~187 s wave, and only the *first* run of a wave is
# allowed to be wrong -- `book` is what appends the EV sections that make `check` pass.
#
# So the gate can persist what it verified, and the next caller may use it. The record holds
# verdicts and their numbers, never the way they were obtained, and it is guarded by a digest
# of the files the verdicts were computed from. A consumer re-derives that digest first; on
# any doubt -- no file, a corrupt file, an unknown format, one changed byte -- it drops the
# whole record and runs the checks itself. A partially reused set of verdicts is a weaker
# stand than a fresh one, so there is no partial reuse and no "close enough" digest.
#
# What the digest covers: every `*.cpp`/`*.h` under `src/` (the stand, the translations, the
# registries), `CMakeLists.txt`, the evidence index, the README and `progress.json` the
# figures are compared against, both Ghidra CSVs, and every `tools/scripts/*.py`. It covers
# *more* than the three checks read, deliberately: a file that turns out to influence a
# verdict and is not in the manifest would let a stale PASS through, and the cost of the
# extra files is a few tens of milliseconds.
#
# Two inputs cannot be hashed. `game/Default.xbe` is 700 MB and is compared by (size,
# mtime_ns), the same residual limitation the publication hook documents (perf-baseline §18):
# a rewrite that keeps both is invisible here. The exe *is* hashed (~4 MB) but only for the
# post-build comparison -- see `gate_record_useful`.
GATE_RESULT_FORMAT = "bf2mc-gate-result/1"
GATE_DIGEST_ALGO = "sha256-manifest/1"
GATE_RESULT_REL = "assets/logs/gate-result.json"
GATE_RESULT = LOG_DIR / "gate-result.json"
# The two bookkeeping files `book` rewrites. They are named here because the *direction* of
# reuse matters: `book` edits them, so a record taken before `book` no longer describes the
# tree after it, while a record taken by `book` still describes the tree the next gate sees.
GATE_BOOKKEEPING = ("source_code/00_index/EVIDENCE.md", "README.md",
                    "source_code/06_recomp/progress.json")


def sha256_file(path: Path) -> str:
    """sha256 of one file, streamed: the manifest is 36 MB across ~3900 files."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def gate_inputs():
    """Every file the recorded verdicts are computed from, in a stable order."""
    paths = [p for p in sorted(SRC.rglob("*"))
             if p.is_file() and p.suffix in (".cpp", ".h", ".hpp", ".inl")]
    paths += [CMAKE, EVIDENCE, ROOT / "README.md", PROGRESS_JSON, FUNCS_CSV, CALLS_CSV]
    paths += sorted(SCRIPTS.glob("*.py"))
    seen, unique = set(), []
    for path in paths:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def gate_digest(exe: bool = True):
    """The guard of a recorded verdict: two digests and the manifest behind them.

    `sources` covers the files and the image stamp. `value` adds the exe content, so it is the
    one a *finished* tree is compared with. The split exists because `preflight` is judged
    before the build (see `gate_record_useful`) and the exe is what the build rewrites.
    """
    files, total = {}, 0
    for path in gate_inputs():
        try:
            files[rel(path)] = sha256_file(path)
            total += path.stat().st_size
        except OSError:
            files[rel(path)] = "unreadable"
    try:
        info = XBE.stat()
        image = {"size": info.st_size, "mtime_ns": info.st_mtime_ns}
    except OSError:
        image = {"size": -1, "mtime_ns": -1}
    sources = hashlib.sha256()
    for name in sorted(files):
        sources.update(f"{name}\t{files[name]}\n".encode())
    sources.update(f"image\t{image['size']}\t{image['mtime_ns']}\n".encode())
    sources = sources.hexdigest()
    exe_sha = sha256_file(EXE) if exe and EXE.exists() else ("-" if exe else None)
    value = sources
    if exe:
        value = hashlib.sha256(f"{sources}\t{exe_sha}\n".encode()).hexdigest()
    return {"algo": GATE_DIGEST_ALGO, "value": value, "sources": sources, "files": files,
            "image": image, "exe": exe_sha, "bytes": total}


def gate_drift(old, new, exe: bool = True, limit: int = 3) -> str:
    """Name *what* changed between two digests: a refusal nobody can act on is not a check."""
    old_files = old.get("files") or {}
    new_files = new.get("files") or {}
    changed = {name for name in new_files if old_files.get(name) != new_files[name]}
    changed |= {name for name in old_files if name not in new_files}
    notes = []
    for name in sorted(changed)[:limit]:
        if name not in new_files:
            notes.append(f"gone {name}")
        elif name not in old_files:
            notes.append(f"new {name}")
        else:
            notes.append(f"edited {name}")
    if len(changed) > limit:
        notes.append(f"and {len(changed) - limit} more source(s)")
    if (old.get("image") or {}) != new.get("image"):
        notes.append("game/Default.xbe (size/mtime)")
    if old.get("bytes") != new.get("bytes"):
        notes.append(f"manifest {old.get('bytes')} -> {new.get('bytes')} bytes")
    if exe and old.get("exe") != new.get("exe"):
        notes.append(f"{rel(EXE)} content")
    return ", ".join(notes) or "no named difference"


def gate_commit():
    """The commit the record was taken at. Informational: never part of the validation."""
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                             capture_output=True, text=True, timeout=10)
        if out.returncode != 0:
            return None
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def write_gate_result(destination, checks: dict, carry=(), proven=None):
    """Write the record atomically: a reader sees the old file or the new one, never half.

    `os.replace` is atomic within a volume, so a gate killed mid-write cannot leave a
    truncated JSON that a later `book` would have to parse and repair. The temp name carries
    the pid, so two gates in two build trees cannot collide over it.

    A verdict only describes the tree its digest hashed, and this function hashes *after* the
    caller's writes, so two mechanisms keep that honest:

    - `proven` maps a block to the digest it was measured on when the caller did not measure
      it on the post-write tree (a verdict `book` reused from a record it read before its own
      edits). The block is dropped when that digest is not the one written, so a record never
      claims a verdict for a tree nobody checked.
    - `carry` names verdicts the caller did not produce at all but that the *previous* record
      proved. When the caller's writes changed nothing, the tree sits on exactly the digest
      that record hashed -- the same proof the reuse path trusts -- so those verdicts are lent
      forward instead of being dropped, and a no-op `book` no longer throws away a
      `check`/`diff` pair the next `sync` would have to recompute.
    """
    path = Path(destination) if destination else GATE_RESULT
    digest = gate_digest()
    checks = dict(checks)
    proven = dict(proven or {})
    if carry:
        previous, _ = read_gate_result(path)
        if previous is not None:
            old = previous["digest"]
            # Equal `value` already implies equal sources and exe; the sources comparison is
            # belt and braces against a digest that hashes but means something else.
            if old.get("value") == digest["value"] and old.get("sources") == digest["sources"]:
                for name in carry:
                    block = previous.get("checks", {}).get(name)
                    if (name not in checks and isinstance(block, dict)
                            and block.get("ok") is True):
                        checks[name] = block
                        proven[name] = old["value"]
    for name, value in proven.items():
        if name in checks and value != digest["value"]:
            del checks[name]
    record = {"format": GATE_RESULT_FORMAT, "tool": "cycle.py",
              "when": datetime.datetime.now(datetime.timezone.utc)
                             .replace(microsecond=0).isoformat(),
              "commit": gate_commit(), "digest": digest,
              "checks": {name: block for name, block in checks.items()}}
    present = [block for block in record["checks"].values() if isinstance(block, dict)]
    record["verdict"] = ("pass" if present and all(b.get("ok") is True for b in present)
                         else "fail")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(record, handle, indent=1)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()
    return path, record


def recorded_stats(block: dict) -> dict:
    """The `parse_diff_output` shape, rebuilt from a recorded `diff` verdict.

    The gate reads the stand's output and the bookkeeping reads the same numbers, so a
    consumer that reuses a verdict must see exactly the shape the other one produces --
    including `empty_groups`, which is the only per-group fact the gate uses. The per-group
    table itself is not stored (it is ~2 MB of text for no consumer), so `groups` is empty
    and `empty_groups` carries the only derived fact.
    """
    return {"cases": block.get("cases"), "mismatches": block.get("mismatches"),
            "installed": block.get("installed"), "patchable": block.get("patchable"),
            "passed": block.get("passed"), "fault": None, "exit": block.get("exit"),
            "groups": {}, "groups_total": block.get("groups_total"),
            "empty_groups": list(block.get("empty_groups") or [])}


def read_gate_result(path=None):
    """The record and why it was refused: `(record|None, reason)`.

    Nothing here trusts the file: a missing file, a truncated write, a hand-edited digest and
    a record from a future version of this script are four different refusals, and all four
    lead the caller to the ordinary run.
    """
    target = Path(path) if path else GATE_RESULT
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, f"no recorded result at {rel(target)}"
    except OSError as exc:
        return None, f"cannot read {rel(target)} ({exc})"
    try:
        record = json.loads(raw)
    except ValueError as exc:
        return None, f"{rel(target)} is not valid JSON ({exc})"
    if not isinstance(record, dict):
        return None, f"{rel(target)} is not a JSON object"
    if record.get("format") != GATE_RESULT_FORMAT:
        return None, (f"{rel(target)} has format {record.get('format')!r}, this cycle.py "
                      f"writes {GATE_RESULT_FORMAT!r}")
    digest = record.get("digest")
    if not isinstance(digest, dict) or digest.get("algo") != GATE_DIGEST_ALGO:
        return None, f"{rel(target)} carries no {GATE_DIGEST_ALGO} digest"
    if not isinstance(digest.get("value"), str) or not isinstance(digest.get("sources"), str) \
            or not isinstance(digest.get("files"), dict):
        return None, f"{rel(target)} carries a malformed digest"
    image = digest.get("image")
    if image is not None and not (isinstance(image, dict) and isinstance(image.get("size"), int)
                                  and isinstance(image.get("mtime_ns"), int)):
        return None, f"{rel(target)} carries a malformed image stamp"
    if digest.get("bytes") is not None and not isinstance(digest.get("bytes"), int):
        return None, f"{rel(target)} carries a malformed manifest size"
    incoherent = digest_incoherence(digest)
    if incoherent:
        return None, f"{rel(target)} is a corrupt record: {incoherent}"
    return record, ""


def digest_incoherence(digest: dict) -> str:
    """Why a digest does not hash back to the manifest it carries, or `""`.

    Every field is one hash of the fields beside it, so the record can be re-derived from
    itself without touching the disk. That is what makes a hand-edited or half-written record
    a *refusal* rather than a weaker check: a verdict is only worth reading if the digest
    that selected it still describes the manifest printed next to it. `bytes` is the one
    exception -- it counts on-disk sizes and cannot be recomputed from hashes -- so it stays a
    label for the refusal message and never an input to a decision.
    """
    files = digest.get("files") or {}
    image = digest.get("image") or {}
    sources = hashlib.sha256()
    for name in sorted(files):
        if not isinstance(files[name], str):
            return "a `files` entry is not a hash"
        sources.update(f"{name}\t{files[name]}\n".encode())
    sources.update(f"image\t{image.get('size')}\t{image.get('mtime_ns')}\n".encode())
    if digest.get("sources") != sources.hexdigest():
        return "its `sources` hash does not match the manifest it carries"
    exe = digest.get("exe")
    if exe is None:
        if digest.get("value") != digest.get("sources"):
            return "its `value` hash is not its `sources` hash, and it recorded no exe"
    elif digest.get("value") != hashlib.sha256(
            f"{digest['sources']}\t{exe}\n".encode()).hexdigest():
        return "its `value` hash does not match its `sources` and `exe`"
    return ""


def stage_contradiction(name: str, block: dict) -> str:
    """Why a recorded PASS disagrees with its own numbers, or `""`.

    The digest proves *which tree* a verdict was reached on; it cannot prove the verdict itself
    is well formed. A record written by a broken tool, or edited by hand, can say `ok: True`
    next to `passed: False` or a non-zero mismatch count, and spending that would silently
    accept a failing stand. Every predicate here is "the numbers this stage publishes must
    agree with the PASS it recorded", so a well-formed record can never trip it.
    """
    if name == "diff":
        if block.get("passed") is False:
            return "`ok` is true but `passed` is false"
        if block.get("mismatches") not in (None, 0):
            return f"`ok` is true but {block['mismatches']} mismatch(es) were recorded"
        if block.get("exit") not in (None, 0):
            return f"`ok` is true but the run exited {block['exit']}"
        empty = block.get("empty_groups")
        if empty:
            return f"`ok` is true but {len(empty)} family group(s) ran no case"
        # The counts below are what `sync` and `book` publish into README and `progress.json`,
        # so a record that carries nonsense there would rewrite the documented figures with
        # nonsense. These are relations a real stand always satisfies, never a guess.
        cases = block.get("cases")
        if cases is not None and not (isinstance(cases, int) and cases > 0):
            return f"`ok` is true but `cases` is {cases!r}, not a positive count"
        installed, patchable = block.get("installed"), block.get("patchable")
        for label, value in (("installed", installed), ("patchable", patchable)):
            if value is not None and not (isinstance(value, int) and value >= 0):
                return f"`ok` is true but `{label}` is {value!r}, not a count"
        if isinstance(installed, int) and isinstance(patchable, int) and installed > patchable:
            return f"`ok` is true but {installed} probe(s) were installed of {patchable} patchable"
    elif name == "check":
        functions = block.get("functions")
        if functions == 0:
            return "`ok` is true but no function was checked"
        if functions is not None and not (isinstance(functions, int) and functions > 0):
            return f"`ok` is true but `functions` is {functions!r}, not a positive count"
    return ""


def gate_record_useful(path=None, needs=("check", "diff"), exe: bool = True):
    """The recorded verdicts if they describe *this* tree, else `(None, why)`.

    `needs` names the verdicts the caller cannot do without, and each must be a recorded
    PASS: a record that only carries `diff` cannot release a caller that asks for `check`.
    `exe=False` compares the source manifest alone, which is the honest comparison for
    `preflight` -- the gate runs it *before* the build, and the only preflight row that looks
    at the exe is the stale-exe row the gate drops anyway (`PREFLIGHT_OWN_ROWS`). Every other
    consumer compares the full digest, so an exe the sources do not explain is a refusal.
    """
    record, why = read_gate_result(path)
    if record is None:
        return None, why
    recorded = record["digest"]
    current = gate_digest(exe=exe)
    key = "value" if exe else "sources"
    # The digest has already been hashed back to its own manifest (see
    # `digest_incoherence`), so a disagreement here can only mean the tree itself moved.
    if recorded.get(key) != current.get(key):
        return None, "the tree changed since the record: " + gate_drift(recorded, current, exe)
    for name in needs:
        block = (record.get("checks") or {}).get(name)
        if not isinstance(block, dict):
            return None, f"the record carries no `{name}` verdict (that stage never ran)"
        if block.get("ok") is not True:
            return None, f"the recorded `{name}` verdict is a FAIL"
        contradiction = stage_contradiction(name, block)
        if contradiction:
            return None, f"the recorded `{name}` verdict contradicts itself: {contradiction}"
    return record, ""


def announce(message: str) -> None:
    """Report a reuse or its refusal on stderr, so the gate's stdout log keeps its shape."""
    print(f"[cycle] record: {message}", file=sys.stderr)
    sys.stderr.flush()


# ---------------------------------------------------------------------------------------
# gate
# ---------------------------------------------------------------------------------------
def stand_groups():
    """Function entries of the stand: VA -> symbol.

    Two tables name a function: the patch-layer probe list (`{0x00064F10u, "RCF_…", [] {`) and
    a family table, whose rows carry the translation as a cast (`{0x00064F10u,
    reinterpret_cast<uintptr_t>(&rc::obj::RCF_…),`). A family rows' symbol is the tail of the
    cast path, so both forms collapse to the same VA -> name mapping and a family member is not
    reported as having no probe.
    """
    # The probe table is not required to live in `diff.cpp`: the stand is the directory, and
    # a split that moves the probe into `probes_core.cpp` must not read as "no probe at all".
    text = "\n".join(path.read_text(encoding="utf-8") for path in STAND_CPP if path.exists())
    groups = {int(m.group(1), 16): m.group(2)
              for m in re.finditer(r"\{\s*0x([0-9a-fA-F]{8})u,\s*\"([^\"]+)\"", text)}
    for m in re.finditer(
            r"\{\s*0x([0-9a-fA-F]{8})u,\s*reinterpret_cast<uintptr_t>\(&([\w:]+)\)", text):
        groups.setdefault(int(m.group(1), 16), m.group(2).rsplit("::", 1)[-1])
    return groups


def stand_group_labels():
    """The labels `names[]` prints: a name here means the report carries a row for it."""
    text = DIFF_CPP.read_text(encoding="utf-8")
    names = re.search(r"const char\* names\[\]\s*=\s*\{(?P<body>.*?)\};", text, re.S)
    return set(re.findall(r'"([^"]+)"', names.group("body"))) if names else set()


def stand_totals_names():
    text = DIFF_CPP.read_text(encoding="utf-8")
    names = re.search(r"const char\* names\[\]\s*=\s*\{(?P<body>.*?)\};", text, re.S)
    return len(re.findall(r'"[^"]+"', names.group("body"))) if names else 0


def parse_diff_output(stdout: str, exit_code: int = 0):
    cases = 0
    mismatches = 0
    groups = {}
    installed = patchable = None
    for line in stdout.splitlines():
        m = re.search(r"\[diff\]\s+(\S.*?)\s+(\d+) cases, (\d+) mismatch", line)
        if m:
            groups[m.group(1).strip()] = (int(m.group(2)), int(m.group(3)))
            cases += int(m.group(2))
            mismatches += int(m.group(3))
            continue
        m = re.search(r"patch layer: installed (\d+)/(\d+) patchable", line)
        if m:
            installed, patchable = int(m.group(1)), int(m.group(2))
    passed = "PASS: original bytes and C++ agree on every case" in stdout
    return {"cases": cases, "mismatches": mismatches, "groups": groups,
            "groups_total": len(groups),
            # A group with no case is never printed, so it cannot be read back from this
            # output; the gate computes it from `groups` and a record carries it forward.
            "empty_groups": [name for name, (count, _m) in groups.items() if count == 0],
            "installed": installed, "patchable": patchable, "passed": passed,
            # EV-5334: the stand's VEH writes `[veh] at <addr>` where the SEH filter used
            # to write `FAULT`, and only the VEH dispatch survives the image being mapped
            # over this module (EV-0415).
            "fault": "FAULT" in stdout or "[veh] at " in stdout, "exit": exit_code}


def stand_arrays():
    """(entries in `all[]`, names in `names[]`).

    The two arrays are indexed together in the report loop, so a name missing at the end is
    not cosmetic: the loop reads past the array.
    """
    text = DIFF_CPP.read_text(encoding="utf-8")
    entries = -1
    start = text.find("const Totals* all[] = {")
    if start >= 0:
        stop = text.find("};", start)
        if stop >= 0:
            entries = text[start:stop].count("&")
    names = -1
    start = text.find("const char* names[]")
    if start >= 0:
        start = text.find("{", start)
        stop = text.find("};", start) if start >= 0 else -1
        if start >= 0 and stop >= 0:
            names = len(re.findall('"[^"]+"', text[start:stop]))
    return entries, names


# label, kind, pattern. `kind` says what the numbers mean, so the comparison never has to
# guess from the label: functions are one number, the patch layer is a pair, cases are one.
EVIDENCE_TAIL_PATTERNS = (
    ("evidence functions", "functions", "([0-9]+)/([0-9]+) in `recomp[.]py check`"),
    ("evidence cases", "cases", "([0-9 ]+?) differential cases"),
    ("evidence patch layer", "patch", "patch layer ([0-9]+)/([0-9]+)"),
)

README_PATTERNS = (
    ("README functions", "functions", "([0-9]+) guest functions are recompiled"),
    ("README cases", "cases", "differential stand runs ([0-9 ]+) cases"),
    ("README patch layer", "patch", "installs ([0-9]+)/([0-9]+) patchable functions"),
    ("README recomp_check", "functions", "[|] `recomp_check` [|] ([0-9]+)/([0-9]+) [|]"),
)

README_DIFF_ROW = ("[|] `recomp_diff` [|] PASS [|] ([0-9 ]+) differential cases, "
                   "([0-9]+) mismatches; the patch layer installs ([0-9]+)/([0-9]+) [|]")


def as_number(text: str) -> int:
    """`39 289` is one number written with a thin space; the parser must not care."""
    cleaned = text.replace(" ", "").replace(chr(0xA0), "").replace(chr(0x202F), "")
    return int(cleaned)


def claim_from(label, kind, match):
    if kind == "cases":
        return label, kind, as_number(match.group(1))
    if kind == "patch":
        return label, kind, (int(match.group(1)), int(match.group(2)))
    if kind == "functions":
        # A bare count (`126 guest functions`) and a `126/126` pair are both accepted; the
        # pair must be self-consistent, the bare count must equal the number of functions.
        if match.lastindex and match.lastindex >= 2:
            return label, kind, (int(match.group(1)), int(match.group(2)))
        return label, kind, (int(match.group(1)), int(match.group(1)))
    return label, kind, None


def doc_claims():
    """The figures EVIDENCE.md (last section) and README.md quote, in reading order."""
    claims = []
    evidence = EVIDENCE.read_text(encoding="utf-8")
    marker = chr(10) + "## EV-"
    starts = []
    position = evidence.find(marker)
    while position >= 0:
        starts.append(position)
        position = evidence.find(marker, position + 1)
    tail = evidence[starts[-1]:] if starts else evidence
    for label, kind, pattern in EVIDENCE_TAIL_PATTERNS:
        m = re.search(pattern, tail)
        if m:
            claims.append(claim_from(label, kind, m))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for label, kind, pattern in README_PATTERNS:
        m = re.search(pattern, readme)
        if m:
            claims.append(claim_from(label, kind, m))
    m = re.search(README_DIFF_ROW, readme)
    if m:
        claims.append(("README recomp_diff cases", "cases", as_number(m.group(1))))
        claims.append(("README recomp_diff patch", "patch",
                       (int(m.group(3)), int(m.group(4)))))
    return claims


def gate_docs(measured) -> tuple:
    """Hand-written figures against the run: a summary that drifts is a summary that lies."""
    ok = True
    lines = []
    seen = 0
    expected_by_kind = {
        "functions": (measured["functions"], measured["functions"]),
        "cases": measured["cases"],
        "patch": (measured["installed"], measured["patchable"]),
    }
    for label, kind, value in doc_claims():
        seen += 1
        expected = expected_by_kind[kind]
        if value != expected:
            ok = False
            lines.append(f"FAIL  docs       {label}: says {value}, measured {expected}")
    if ok:
        lines.append(f"PASS  docs       {seen} quoted figure(s) match the run "
                     f"({measured['functions']}/{measured['functions']}, "
                     f"{measured['cases']} cases, "
                     f"{measured['installed']}/{measured['patchable']})")
    return ok, lines


def gate_image() -> tuple:
    """The image must be the one the byte records were derived from, and untouched."""
    if not XBE.exists():
        return False, ["FAIL  image      game/Default.xbe is missing"]
    xbe = load_image()  # tools/scripts/xbe.py owns the header field offsets
    if xbe is None:
        return False, ["FAIL  image      game/Default.xbe is unreadable"]
    dirty = run(["git", "status", "--short", "game/"]).stdout.strip()
    ok = not dirty and xbe.pe_size == 0x4D5020 and xbe.pe_base == 0x00010C00
    return ok, [f"{'PASS' if ok else 'FAIL'}  image      pe_base {xbe.pe_base:#010x} "
                f"pe_size {xbe.pe_size:#x}{'' if not dirty else ' | game/ is dirty'}"]


def gate_english() -> tuple:
    files = run(["git", "ls-files"]).stdout.split()
    suffix = (".md", ".cpp", ".h", ".hpp", ".py", ".txt", ".json", ".bat", ".ps1",
              ".css", ".html", ".svg")
    total = 0
    offenders = []
    for name in files:
        if not name.endswith(suffix):
            continue
        path = ROOT / name
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        n = sum(1 for c in text if "\u0400" <= c <= "\u04ff")
        if n:
            offenders.append((n, name))
            total += n
    ok = total == 0
    lines = [f"{'PASS' if ok else 'FAIL'}  english    {total} Cyrillic character(s) "
             f"in tracked text"]
    for n, name in offenders[:5]:
        lines.append(f"      {n:6d}  {name}")
    return ok, lines


def pending_source():
    """The newest file that a Release build would have to compile, or None when nothing is.

    `build_pending` is the yes/no form of this; the gate wants the name as well, because when
    a build that was due leaves the exe untouched, that name is what a human has to look at.
    """
    try:
        newest = EXE.stat().st_mtime_ns
    except OSError:
        return CMAKE
    pending = [path for path in SRC.rglob("*")
               if path.suffix in (".cpp", ".h") and path.stat().st_mtime_ns > newest]
    if CMAKE.stat().st_mtime_ns > newest:
        pending.append(CMAKE)
    return max(pending, key=lambda path: path.stat().st_mtime_ns) if pending else None


def exe_stamp():
    """The exe as `(mtime_ns, size)`, or None while it does not exist.

    `gate` compares this around the build: MSBuild decides by timestamp, so a source written
    in the same second as the previous build can be skipped (`build`'s docstring) and
    `cmake --build` still exits 0. A relink always rewrites the file, so an unchanged stamp
    after a build that was due means the link never happened.
    """
    try:
        stat = EXE.stat()
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size


def build_pending() -> bool:
    """Whether a Release build would very likely have to compile something.

    This is not a decision -- `build` is, and it stays the gate's only word on the tree. It
    only answers whether the static `preflight` is worth starting beside the compiler: while
    MSBuild works, that scan is free; with nothing to compile, it would be the most expensive
    stage of a gate that has nothing to compile.
    """
    return pending_source() is not None


# Rows of `accel.py preflight` whose verdict the gate reaches better on its own: its
# `recomp-check` row runs `recomp.py check`, which refuses an exe older than the sources --
# the exact state every pending build is in, so that row cannot pass before a build. The
# gate's own `check` line runs the same check on the exe the build produced, so the row is
# dropped from the abort decision instead of turning a pending build into a static FAIL.
PREFLIGHT_OWN_ROWS = ("recomp-check",)


def preflight_warnings(stdout: str):
    """The `n` of a trailing `PASS (n warning(s))` line, else None.

    `accel.py preflight` prints its own counts; the gate does not re-derive them, so a
    consumer of the recorded verdict reads this number instead of assuming zero.
    """
    for line in reversed(stdout.splitlines()):
        if not line.strip():
            continue
        match = re.search(r"\((\d+)\s+warning", line)
        return int(match.group(1)) if match else None
    return None


def _preflight_failures(stdout: str):
    """The FAIL rows of a preflight report as `[(name, [row, notes...])]`."""
    rows = []
    current = None
    for line in stdout.splitlines():
        head = re.match(r"^(PASS|FAIL|WARN)\s+(\S+)", line)
        if head:
            current = None
            if head.group(1) == "FAIL":
                current = (head.group(2), [line.rstrip()])
                rows.append(current)
            continue
        if current is not None and line.startswith("      "):
            current[1].append(line.rstrip())
    return rows


def gate_preflight():
    """The static filter `accel.py preflight` runs: (ok, lines, strict, warnings).

    It reproduces the recurring gate failures -- a probe that is not registered, an `all[]`
    entry without a totals definition, a `kOrig` array that no longer matches the image, a
    stand fixture on the wrong ABI -- from the sources alone, so a defect is named instead of
    showing up as a mismatch count. It is a filter, not the acceptance decision (`cycle.py
    gate` stays that), so only a real preflight FAIL counts: a warning, a crash, a timeout or
    a missing helper is reported on stderr and the gate goes on. Warnings must never block a
    run that the real gate would accept.

    `strict` says whether this verdict is also `accel.py book`'s: book asks the same command
    in-process and passes only when it reports no FAIL row at all, which is exactly exit 0.
    The gate is weaker by design -- it drops the stale-exe row a pending build explains
    (`PREFLIGHT_OWN_ROWS`) -- and a weaker PASS must never be recorded as a stronger one, so
    the two strengths travel with the verdict instead of being re-derived by each caller.

    It is submitted beside the build, never in front of the stand: it costs about as much as
    the stand (~8 s against ~8 s), so behind the compiler it is free and in front of the
    stand it would be the critical path. A FAIL is printed before the rest of the log, so a
    static defect is named instead of showing up as a mismatch count.

    `warnings` is the count from its own `PASS (n warning(s))` line, or None when that line
    was not printed. It is carried because it is the only part of `accel.py book`'s preflight
    row that the exit code does not imply: a consumer that reuses this verdict has to print
    the same row, and guessing the count would make a reused report differ from a live one.
    """
    command = [sys.executable, str(SCRIPTS / "accel.py"), "preflight"]
    # The gate owns the `recomp.py check` verdict, so it declares itself a strict caller and
    # `accel.py preflight` refuses `--no-check` outright under BFMC_PREFLIGHT_STRICT=1. The
    # argv above never carries the flag either; this is the second lock, and it is the one
    # that survives a future edit of that line.
    env = dict(os.environ, BFMC_PREFLIGHT_STRICT="1")
    try:
        proc = subprocess.Popen(command, cwd=ROOT, text=True, encoding="utf-8",
                                errors="replace", stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env,
                                start_new_session=(os.name != "nt"))
        try:
            stdout, stderr = proc.communicate(timeout=PREFLIGHT_TIMEOUT)
        except subprocess.TimeoutExpired:
            kill_tree(proc.pid)
            try:
                proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                pass
            print(f"[cycle] preflight: no answer within {PREFLIGHT_TIMEOUT}s; continuing",
                  file=sys.stderr)
            return True, [], False, None
    except OSError as exc:
        print(f"[cycle] preflight: not available ({exc}); continuing", file=sys.stderr)
        return True, [], False, None
    if stderr.strip():
        # Its own diagnostics (a traceback, a missing tool) belong to the operator, not to the
        # gate log, which keeps the shape it always had.
        sys.stderr.write(stderr if stderr.endswith("\n") else stderr + "\n")
        sys.stderr.flush()
    if proc.returncode == 0:
        # includes `PASS (n warning(s))`: warnings are advisory by design
        return True, [], True, preflight_warnings(stdout)
    if proc.returncode != 1:
        print(f"[cycle] preflight: exited {proc.returncode}; continuing", file=sys.stderr)
        return True, [], False, None
    # Exit 1 is the only hard FAIL. `--strict` is deliberately not passed: its warnings are
    # advisory and must not become this abort.
    failures = _preflight_failures(stdout)
    if not failures:
        return False, [l.rstrip() for l in stdout.splitlines() if l.strip()], False, None
    hard = [(name, rows) for name, rows in failures
            if not any(name.startswith(own) for own in PREFLIGHT_OWN_ROWS)]
    if not hard:
        print("[cycle] preflight: only its stale-exe row failed, which a pending build "
              "explains; the gate's `check` line judges that", file=sys.stderr)
        return True, [], False, None
    return False, [line for _name, rows in hard for line in rows], False, None


def gate_probes():
    """The static half of the probe check, computed while the stand runs: (ok, lines, arrays).

    None of it reads the stand's stdout: the groups, the registered translations and the
    totals names are three reads of finished sources, so they cost nothing next to the stand.
    The `cases`/`stand` lines need the two array lengths too, so they are returned here.
    """
    groups = stand_groups()
    # One read of the manifests for the whole check: `translations()` parses every
    # reconstruction header, and asking it once per group made the gate quadratic
    # (1176 calls x 1235 files) instead of linear. It must stay a fresh read here --
    # a cache would hide the file `scaffold` wrote earlier in the same process.
    known = translations()
    # A function shorter than 5 bytes cannot take a `jmp rel32`, so the patch layer
    # never installs it and there is nothing for a probe to call; those are judged by
    # the stand alone and must not be reported as missing.
    patchable = {va for va, info in known.items() if manifest_size(info["path"]) >= 5}
    missing_group = [f"0x{va:08x} {info['name']}" for va, info in known.items()
                     if va in patchable and va not in groups]
    stray_group = [f"0x{va:08x} {name}" for va, name in groups.items() if va not in known]
    totals_names = stand_totals_names()
    entries, names = stand_arrays()
    ok = not missing_group and not stray_group
    lines = [f"{'PASS' if ok else 'FAIL'}  probes     "
             f"{len(groups)} probe(s) for {len(known)} translation(s), "
             f"{totals_names} totals name(s)"]
    for line in missing_group[:10]:
        lines.append(f"      missing probe: {line}")
    for line in stray_group[:10]:
        lines.append(f"      probe without translation: {line}")
    return ok, lines, (entries, names)


def cmd_gate(args) -> int:
    # A gate is the acceptance decision, so it must never measure a body that a killed
    # `mutate` left edited -- that would validate a translation nobody wrote.
    recover_mutate_guard()
    # Every stage that provably does not depend on another one now runs beside it. Every line
    # is still printed from here, in the order it has always had, because this log is read by
    # humans and diffed between runs.
    started = time.perf_counter()
    _TIMINGS.clear()
    results = []
    gate_jobs = _positive_env_int("BFMC_GATE_JOBS", 6)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=gate_jobs)
    try:
        # These three never look at the build output, so they run while it runs.
        image_future = _submit(pool, "image", gate_image)
        english_future = _submit(pool, "english", gate_english)
        progress_future = _submit(pool, "progress", py, "progress.py", "--check")

        # The static filter runs beside the compiler, where it is free. It is only started
        # when a build is pending: that is the only state in which `preflight` can fail on
        # its stale-exe row, and the only state in which its ~8 s scan is not the critical
        # path of a gate that has nothing to build anyway.
        #
        # `--from-gate` inserts a recorded verdict in its place. The digest is compared
        # against the *sources* only: this decision is taken before the build, and the one
        # preflight row that reads the exe is the stale-exe row the gate drops anyway.
        due = pending_source() if not args.no_build else None
        stale = due is not None
        preflight_ok, preflight_strict, warnings = None, None, None
        preflight_lines = []
        preflight_future = None
        if args.from_gate is not False:
            recorded, why = gate_record_useful(args.from_gate, ("preflight",), exe=False)
            if recorded is None:
                announce(f"preflight not reused: {why}")
            else:
                block = recorded["checks"]["preflight"]
                preflight_ok, preflight_strict = True, bool(block.get("strict"))
                warnings = block.get("warnings")
                announce(f"preflight reused: PASS for this source manifest, recorded "
                         f"{recorded.get('when')} at commit {recorded.get('commit')} "
                         f"(strict={preflight_strict})")
        if preflight_future is None and preflight_ok is None and stale:
            preflight_future = _submit(pool, "preflight", gate_preflight)

        if not args.no_build:
            before = exe_stamp()
            with stage("build"):
                build_ok = build(verbose=args.verbose)
            results.append(("build", build_ok))
            if not build_ok:
                print("\n[cycle] gate: FAIL (build)")
                return 1
            # A build that was due must produce a new binary. `cmake --build` exits 0 without
            # relinking when MSBuild skips a source written in the same second as the previous
            # build (`build`'s docstring), and `recomp.py`'s stale guard cannot see that window
            # either (its slack is one second), so without this line the stand would run the
            # previous binary and a stale verdict would pass in silence.
            if stale and exe_stamp() == before:
                print(f"FAIL  build      cmake --build exited 0 but {rel(EXE)} was not rebuilt, "
                      f"although {rel(due)} is newer than it")
                print("      the stand below would measure the previous binary; rebuild by hand "
                      "and rerun the gate")
                print("\n[cycle] gate: FAIL (build)")
                return 1

        # The stand, `recomp.py check` and the probe scan read finished artefacts only, so
        # all three start after the build and run beside each other. `--from-gate` takes the
        # two that a previous run already measured on this exact tree (sources and exe) out
        # of the pool; `probes` is static and cheap, and stays live so the stand is always
        # read by this run.
        reuse = None
        if args.from_gate is not False:
            reuse, why = gate_record_useful(args.from_gate, ("check", "diff"))
            if reuse is None:
                announce(f"check and diff not reused: {why}")
            else:
                announce(f"check ({reuse['checks']['check'].get('functions')} "
                         f"reconstruction(s)) and diff ({reuse['checks']['diff'].get('cases')} "
                         f"cases) reused from the record of {reuse.get('when')} at commit "
                         f"{reuse.get('commit')}")
        diff_future = None
        check_future = None
        if reuse is None:
            diff_future = _submit(pool, "diff", run_diff) if EXE.exists() else None
            check_future = _submit(pool, "check", py, "recomp.py", "check")
        probe_future = _submit(pool, "probes", gate_probes) if EXE.exists() else None

        # The static verdict is read here and not in front of the stand: a source-level
        # defect is still named before any other line is printed, and the scan costs
        # nothing while the compiler and the stand work -- it only has to be paid in
        # full when the build was cheap enough to finish first.
        if preflight_future is not None:
            preflight_ok, preflight_lines, preflight_strict, warnings = preflight_future.result()
        if preflight_ok is False:
            results.append(("preflight", preflight_ok))
            print(f"FAIL  preflight  accel.py preflight reports "
                  f"{len(preflight_lines)} line(s) of static defect")
            for line in preflight_lines[:40]:
                print("      " + line)
            bad = [name for name, ok in results if not ok]
            print()
            print(f"[cycle] gate: FAIL ({', '.join(bad)})")
            return 1

        diff_ok = False
        stats = None
        stdout = ""
        exit_code = None
        if reuse is not None:
            stats = recorded_stats(reuse["checks"]["diff"])
            exit_code = stats["exit"]
        elif diff_future is not None:
            stdout, exit_code = diff_future.result()
            stats = parse_diff_output(stdout, exit_code)

        if reuse is not None:
            passed = int(reuse["checks"]["check"].get("functions") or 0)
            failed = []
            check_ok = True  # `gate_record_useful` refuses a block that is not ok
        else:
            check = check_future.result()
            tail = [l for l in check.stdout.strip().splitlines() if l.strip()]
            passed = sum(1 for l in tail if l.startswith("PASS "))
            failed = [l for l in tail if l.startswith("FAIL ")]
            check_ok = check.returncode == 0
        print(f"{'PASS' if check_ok else 'FAIL'}  check      "
              f"{passed} reconstruction(s) byte for byte")
        for line in failed[:10]:
            print("      " + line.strip())
        results.append(("check", check_ok))

        if stats is None:
            print(f"FAIL  diff       {rel(EXE)} is missing")
        else:
            diff_ok = exit_code == 0 and stats["passed"] and stats["mismatches"] == 0
            suffix = " (did not terminate)" if stats["exit"] == "timeout" else ""
            print(f"{'PASS' if diff_ok else 'FAIL'}  diff       {stats['cases']} cases, "
                  f"{stats['mismatches']} mismatch(es), "
                  f"patch layer {stats['installed']}/{stats['patchable']}{suffix}")
            if not diff_ok:
                for line in stdout.splitlines():
                    if "MISMATCH" in line or "FAIL" in line or "FAULT" in line:
                        print("      " + line.strip())

            # The stand cannot see a function it has no group for, and a group without a
            # totals entry is never printed; both are static facts, so report them here
            # instead of letting the run abort on a probe-count mismatch.
            probes_ok, probe_lines, arrays = False, [], stand_arrays()
            if probe_future is not None:
                probes_ok, probe_lines, arrays = probe_future.result()
            for line in probe_lines:
                print(line)
            if stats["exit"] == "timeout":
                print(f"      the stand did not terminate within {STAND_TIMEOUT}s")
            elif stats["exit"] not in (0, None) and diff_ok is False and stats["cases"] == 0:
                print(f"      the stand exited {stats['exit']} before printing any group")
            results.append(("probes", probes_ok))
        results.append(("diff", diff_ok))

        empty = list(stats["empty_groups"]) if stats else []
        print(f"{'PASS' if not empty else 'FAIL'}  cases      every group ran at least one case")
        entries, names = arrays if stats is not None else stand_arrays()
        stand_ok = entries == names and entries > 0
        print(f"{'PASS' if stand_ok else 'FAIL'}  stand      all[] has {entries} entr(ies), "
              f"names[] has {names}; both are indexed together")
        for name in empty[:10]:
            print(f"      group with 0 cases: {name} (the fixture compares nothing)")
        results.append(("cases", not empty))
        results.append(("stand", stand_ok))
        if not stand_ok:
            print("      the report loop reads names[i] for every all[i]: "
                  "the two must be equal")

        image_ok, image_lines = image_future.result()
        for line in image_lines:
            print(line)
        results.append(("image", image_ok))

        english_ok, english_lines = english_future.result()
        for line in english_lines:
            print(line)
        results.append(("english", english_ok))

        if stats is not None:
            docs_ok, docs_lines = gate_docs({"functions": passed, "cases": stats["cases"],
                                             "installed": stats["installed"],
                                             "patchable": stats["patchable"]})
            for line in docs_lines:
                print(line)
            results.append(("docs", docs_ok))

        prog = progress_future.result()
        prog_ok = prog.returncode == 0
        summary = [l for l in prog.stdout.strip().splitlines() if l.strip()][-1:]
        print(f"{'PASS' if prog_ok else 'FAIL'}  progress   {summary[0] if summary else ''}")
        if not prog_ok:
            for line in prog.stdout.splitlines():
                if line.startswith("FAIL"):
                    print("      " + line.strip())
        results.append(("progress", prog_ok))

        # `--record` keeps the three verdicts that a later `book`/`sync` would otherwise buy
        # again with ~60 s of single-core work. It is written after everything that could
        # change the tree (the build above all) and its digest is recomputed here, so it can
        # only ever describe the state this run actually judged.
        if args.record is not False:
            written, recorded = write_gate_result(args.record, {
                "check": {"ok": check_ok, "functions": passed},
                "diff": None if stats is None else {
                    "ok": diff_ok, "cases": stats["cases"],
                    "mismatches": stats["mismatches"], "installed": stats["installed"],
                    "patchable": stats["patchable"], "passed": stats["passed"],
                    "exit": stats["exit"], "groups_total": stats["groups_total"],
                    "empty_groups": stats["empty_groups"]},
                "preflight": None if preflight_ok is None else {
                    "ok": preflight_ok, "strict": bool(preflight_strict),
                    "warnings": warnings}})
            announce(f"recorded {recorded['verdict']} verdicts in {rel(written)} "
                     f"(digest {recorded['digest']['value'][:12]})")

        bad = [name for name, ok in results if not ok]
        print()
        if bad:
            print(f"[cycle] gate: FAIL ({', '.join(bad)})")
            return 1
        print("[cycle] gate: PASS")
        return 0
    finally:
        # A stage that was started and never printed must not hold the process open and must
        # not change the verdict: the gate reports what it printed. Cancel queued stages and
        # join the running ones before returning -- waiting=False left the interpreter alive
        # (and its child stand/preflight processes running) after an early FAIL.
        pool.shutdown(wait=True, cancel_futures=True)
        if getattr(args, "timing", False):
            report_timings(time.perf_counter() - started)


def report_timings(total: float) -> None:
    """`gate --timing`: the per-stage cost, on stderr so stdout stays the gate's own log."""
    print(f"[cycle] timing: total {total:.2f}s", file=sys.stderr)
    for name, seconds in _TIMINGS.items():
        if seconds is not None:
            print(f"[cycle] timing:   {name:<10} {seconds:6.2f}s", file=sys.stderr)
    sys.stderr.flush()


# ---------------------------------------------------------------------------------------
# mutate
# ---------------------------------------------------------------------------------------


def bump(path: Path):
    """Make sure the next build cannot reuse the object file of `path`.

    MSBuild decides by timestamp, so two cases quietly measure the *previous* binary: a write
    inside the same second as the previous build, and a timestamp pushed into the future by an
    earlier bump (MSBuild ignores a source dated after the clock). Moving the mtime forward
    only creates the second case, so the file is dated back to the present and the stale object
    files are dropped instead — that is idempotent and cannot drift into the future.
    """
    when = time.time()
    os.utime(path, (when, when))
    for obj in BUILD_DIR.rglob(f"{path.stem}.obj"):
        try:
            obj.unlink()
        except OSError:
            # MSBuild's node reuse can still hold the object file open for a moment; the
            # source timestamp above has already moved, so a locked object costs a recompile,
            # not a measurement. Dying here ended the whole batch sweep with a
            # `PermissionError` on `obj_effect00121610.obj` (EV-0411).
            pass


def strip_trailing_comment(line: str) -> str:
    """The code part of one line: everything before a `//` that is outside a literal.

    The sweep's anchors are resolved against this text, never against the raw line, because a
    trailing comment is as unmeasurable as a whole comment line: the `if (p == end) {  // CMP
    ...` form put ` == ` in the *code* and again in the comment, and the flip whose anchor was
    the comment measured nothing (EV-0434). Quotes are honoured so a `"http://"` or `'/'`
    operand is not mistaken for a comment, and an escape keeps its escaped character.
    """
    out = []
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            out.append(char)
            if char == "\\" and index + 1 < len(line):
                out.append(line[index + 1])
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'":
            quote = char
            out.append(char)
            index += 1
            continue
        if line.startswith("//", index):
            break
        out.append(char)
        index += 1
    return "".join(out).rstrip()


def sweep_mutations(path: Path, whole: str):
    """Mutations derived from the body itself: every offset, constant and answer.

    The point is not to be exhaustive but to find a fixture that cannot see a change at all.
    Each candidate is only used when its anchor is unique in the code, so a sweep never
    touches the byte record or a comment by accident.

    Comments are excluded before anything is derived. The evidence block quotes the listing,
    so `[EBP+0x8]` there produced a candidate labelled `+0x8 -> +0xc` whose only real effect
    was rewriting a comment line: the stand saw no change, and a body with a correct
    translation read as BLIND (00121190, EV-0411). A mutated comment cannot be measured, so
    it must not exist. `strip_trailing_comment` extends the rule to the `code;  // listing`
    form the bodies use for their per-line evidence: the anchor is looked up in the code part
    only, while the snippet written back to the file is the raw line, so it still occurs
    literally (EV-0434).

    Every row also carries the file line it mutates: the label used to print a bare `(line)`
    when the anchor had to be widened, so two rows on similar statements were
    indistinguishable in the report and in the batch sweep's attribution.
    """
    try:
        start = whole.index("RC-MANIFEST")
    except ValueError:
        return [], ["no RC-MANIFEST line"]
    # 1-based line of the first body line, so a row can name the line a human has to read.
    base = whole.count(chr(10), 0, start) + 1
    body = whole[start:]
    raw_lines = []
    line_numbers = []
    for offset, line in enumerate(body.split(chr(10))):
        if line.lstrip().startswith("//"):
            continue
        raw_lines.append(line)
        line_numbers.append(base + offset)
    code_lines = [strip_trailing_comment(line) for line in raw_lines]
    code = chr(10).join(code_lines)
    # `draftbody` writes locals such as `flag_f1` that are assigned from guest memory but never
    # read again. An operand on their assignment line cannot change behaviour, so a sweep that
    # picks it first reports EQUIVALENT and spends a full build cycle for nothing (00310a15,
    # 003a08db, EV-5472). A local is dead here only when every line assigning it is an
    # assignment and the name appears nowhere outside those left-hand sides.
    dead_line_idxs = set()
    assign_re = re.compile(
        r"^\s*(?:(?:const\s+)?[A-Za-z_]\w*(?:::\w+)*(?:\s*<[^<>]*>)?\s*\**\s+)?"
        r"([A-Za-z_]\w*)\s*=(?!=)\s*(.*)$")
    assign_sites = {}
    for index, line in enumerate(code_lines):
        match = assign_re.match(line)
        if match:
            assign_sites.setdefault(match.group(1), {})[index] = match.group(2)
    for name, by_line in assign_sites.items():
        word = re.compile(r"\b" + re.escape(name) + r"\b")
        if any(word.search(rhs) for rhs in by_line.values()):
            continue
        if any(word.search(line) for index, line in enumerate(code_lines)
               if index not in by_line):
            continue
        dead_line_idxs.update(by_line)
    items = []
    skipped = []

    def widen(index: int, old: str, new: str):
        """The smallest run of code lines around `index` that occurs once in the file.

        The run must contain `old` exactly once, so the replacement still changes the one
        operand it is named after, and the surrounding lines are what make it unique: a body
        with three `return 0;` statements has no unique line for any of them, but
        `-= 1u` + `return 0` is unambiguous and is the mutation the sweep means.
        """
        for span in range(1, 5):
            for start in range(max(0, index - span + 1), index + 1):
                snippet = chr(10).join(code_lines[start:start + span])
                if snippet.count(old) != 1:
                    continue
                # The anchor must also be unique in the *raw* text, or `replace` would rewrite
                # a trailing comment of an earlier line in the snippet instead.
                raw = chr(10).join(raw_lines[start:start + span])
                if raw.count(old) != 1:
                    continue
                if whole.count(raw) == 1:
                    return raw, raw.replace(old, new, 1)
        return None

    def add(label: str, old: str, new: str, only=None):
        if old == new or old not in code:
            return
        emitted = 0
        for index, line in enumerate(code_lines):
            if index in dead_line_idxs or old not in line:
                continue
            if only is not None and not only(line):
                continue
            if whole.count(old) == 1:
                # Unique in the file, so the bare anchor is unambiguous and reads well.
                found = (old, new)
            else:
                # The anchor also occurs in a comment or the byte record, so it is widened to
                # a code snippet that is unique in the file: `cycle.py mutate` replaces the
                # first *byte* match, so a bare ` == ` would rewrite a listing line, and
                # `cmd_mutate` refused it as unmeasurable instead (00121190, EV-0411).
                found = widen(index, old, new)
            if found is None:
                continue
            anchor, mutated = found
            # Two candidates may share one anchor when the widened snippet is the same line:
            # the guest-address move and the `==` flip both land on 0016969b's `if (...)`.
            # What must not repeat is the *mutation*.
            if any(anchor == existing and mutated == changed for _l, existing, changed in items):
                continue
            items.append((f"{label} (line {line_numbers[index]})" if anchor != old else label,
                          anchor, mutated))
            emitted += 1
        if emitted == 0:
            skipped.append((label, f"anchor appears {code.count(old)} time(s) in code, "
                                   f"{whole.count(old)} time(s) in the file, no unique snippet"))

    # The suffix is optional: a C++ body writes `+ 0x18u`, an inline-asm body writes
    # `[ecx + 0x18]`, and both are the same operand. Leaving the `u` out of the pattern made
    # every naked translation read as BLIND to the sweep (EV-0406) while its stand was fine.
    for literal, suffix in sorted({(m.group(1), m.group(2)) for m in
                                   re.finditer(r"\+\s*0x([0-9a-fA-F]+)(u?)\b", code)}):
        value = int(literal, 16)
        add(f"offset +0x{literal} -> +0x{value + 4:x}",
            f"+ 0x{literal}{suffix}", f"+ 0x{value + 4:x}{suffix}")
    for literal in sorted({m.group(1) for m in re.finditer(r"= 0x([0-9a-fA-F]{4,8})u;", code)}):
        value = int(literal, 16)
        # `0xffffffff` is a common "all ones" immediate, and +4 pushes it past 32 bits: the
        # mutant then reads `0x100000003u`, which MSVC truncates (C4309) and /WX turns into a
        # build failure. A mutation that cannot compile measures nothing, so an all-ones
        # constant is moved down instead of up (000dccb0, EV-0412).
        moved = value - 4 if value + 4 > 0xFFFFFFFF else value + 4
        add(f"constant 0x{literal} -> 0x{moved:x}", f"= 0x{literal}u;", f"= 0x{moved:x}u;")
    # A rotation or a byte pick has no offset, constant or comparison of its own -- its whole
    # answer is the shift amount -- so a body like `003c12cb` (four byte lanes assembled) used
    # to yield no candidate at all and read as BLIND (EV-0412). Shifting by four moves the
    # lane; the count stays under 32 so the mutant always compiles.
    for operator, literal in sorted({(m.group(1), m.group(2)) for m in
                                     re.finditer(r"(<<|>>) (\d+)\b", code)}):
        value = int(literal)
        moved = value + 4 if value <= 27 else value - 4
        add(f"shift {operator} {literal} -> {operator} {moved}",
            f"{operator} {literal}", f"{operator} {moved}")
    # A store of zero has no hex digits for the loop above and a field at +0x0 has no offset, so
    # `guest::ref<uint32_t>(self_va) = 0u;` used to leave the sweep with nothing to mutate and the
    # body read as BLIND while its stand was fine. `0u -> 4u` is a change any grid that reads the
    # stored word back has to see. Only a guest store is a candidate: `draftbody.py` writes
    # `uint32_t eax = 0u;` as a dead initialiser before the real assignment (0x002f8273, EV-5472),
    # and mutating that declaration produced a guaranteed-equivalent row that cost a full build.
    if any("guest::" in line and re.search(r"=\s*0u;", line) for line in code_lines):
        add("constant 0 -> 4", "= 0u;", "= 4u;", only=lambda line: "guest::" in line)
    # A body that only reaches guest memory by address (`guest::ref<T>(0x…u) = value;`,
    # `return guest::dword(0x…);`) has no offset, constant, stride or comparison to mutate, so
    # without this loop a sweep finds nothing to prove a stand against. The address is the
    # operand: moving it by one dword must change the result.
    for call in sorted({m.group(0) for m in
                        re.finditer(r"guest::\w+(?:<[^<>]*>)?\(\s*0x[0-9a-fA-F]+u?\s*\)", code)}):
        digits = re.search(r"0x([0-9a-fA-F]+)", call).group(1)
        value = (int(digits, 16) + 4) & 0xFFFFFFFF
        shifted = f"0x{value:0{len(digits)}x}"
        add(f"guest address {call.strip()} -> {shifted}",
            call, call.replace(f"0x{digits}", shifted, 1))
    strides = {(m.group(1), m.group(2))
               for m in re.finditer(r"(\+=|-=)\s*(\d+);", code)}
    for operator, literal in sorted(strides):
        value = int(literal)
        add(f"stride {operator} {literal} -> {value + 4}",
            f"{operator} {literal};", f"{operator} {value + 4};")
    for operator, flipped in ((" != ", " == "), (" == ", " != "), (" <= ", " < "),
                              (" >= ", " > "), (" < ", " <= "), (" > ", " >= ")):
        # A flipped comparison can make the original loop forever; the run then hits the
        # timeout, which is reported as caught rather than as a hung tool.
        if operator in code:
            add(f"condition {operator.strip()} -> {flipped.strip()}", operator, flipped)
    for expression in sorted({m.group(1) for m in re.finditer(r"return ([^;\n]+);", code)}):
        if any(f"return {expression};" in line and "EAX is never written" in line
               for line in whole.splitlines()):
            # A body that writes no answer pins EAX to 0 because the original's answer is the
            # caller's own residue; the stand deliberately does not compare EAX there, so the
            # `+1` would read as EQUIVALENT and say nothing about the fixture (EV-0651).
            skipped.append((f"answer {expression}",
                            "the residue pin is not the contract: EAX is not compared"))
            continue
        # `return 0;` would leave the operands of the answer unused, and /W4 /WX rejects that,
        # so the answer is shifted instead: every use stays alive and the value still differs.
        add(f"answer {expression} -> +1", f"return {expression};", f"return ({expression}) + 1u;")
    # The answer is the contract every stand compares, so test it before an operand that may
    # sit on a line the body does not use; a stable sort keeps the long-standing order within
    # each group. Mutations are still tried until one is caught, so this only sets the first
    # candidate of a `--max-sweep 1` run (and the cheapest caught row when several apply).
    items.sort(key=lambda row: 0 if row[0].startswith("answer ") else 1)
    return items, skipped


def read_mutations(args):
    """Mutation lines are `old=>new`, or free text inside --from-file."""
    specs = list(args.mutation or [])
    if args.from_file:
        path = Path(args.from_file)
        if not path.is_absolute():
            path = ROOT / path
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            specs.append(line)
    return specs


def split_mutation(spec: str, original: bytes):
    """Resolves `old=>new` against the bytes on disk.

    `=>` is not a safe separator when the *new* text starts with `>`: in
    `>> 2) & 1u=>> 1) & 1u` the separator is `=` and `new` is `>> 1) & 1u`, so a naive
    `split("=>")` returns `new = "> 1) & 1u"` — one `>` short — and `(field > 1) & 1u`
    answers the same as the original, which reads as EQUIVALENT instead of as a measurement
    of the intended change.

    The two spellings are told apart at the separator itself: `=>>` means the new text keeps
    the `>` (`=>> 1) & 1u`), while `=>x` means the `>` is the separator (`=>0x1Cu` is
    `0x1Cu`). Reading the whole tail after `=` for both spellings is what turned
    `0x0017B41Cu=>0x0017B420u` into `>0x0017B420u` and measured a compile error instead of
    the mutation. Every `=` is still a candidate separator and the one whose left side occurs
    exactly once in the translation wins (longest first); the plain `=>` split stays the
    fallback, so specs whose left side repeats keep working.
    """
    best = None
    for index, char in enumerate(spec):
        if char != "=" or index == 0:
            continue
        left, tail = spec[:index], spec[index + 1:]
        if tail.startswith(">>"):
            right = tail            # `=>>` — the new text starts with `>`
        elif tail.startswith(">"):
            right = tail[1:]        # `=>` — the `>` is the separator
        else:
            right = tail            # `=` — written without the arrow
        if original.count(left.encode("utf-8")) == 1:
            if best is None or len(left) > len(best[0]):
                best = (left, right)
    if best is not None:
        return best[0], best[1].replace("\\n", "\n")
    if "=>" in spec:
        left, right = spec.split("=>", 1)
        return left, right.replace("\\n", "\n")
    raise SystemExit(f"cycle: mutation {spec!r} is not `old=>new`")


def cmd_mutate(args) -> int:
    info = find_translation(args.target)
    path = info["path"]
    # Before anything is read: a killed run of this function leaves the body edited, and the
    # "pristine" copy below would otherwise become the mutation.
    recover_mutate_guard()
    # Bytes, not text: the revert has to restore the file exactly, and a round trip
    # through str would rewrite the line endings of the whole file.
    original = path.read_bytes()
    mutations = [(spec, *split_mutation(spec, original)) for spec in read_mutations(args)]
    if args.sweep or args.sweep_only:
        generated, skipped = sweep_mutations(path, original.decode("utf-8", "replace"))
        if args.sweep_only:
            mutations = []
        print(f"[cycle] sweep: {len(generated)} candidate mutation(s) from the body")
        for label, _old, _new in generated:
            print(f"           {label}")
        for label, why in skipped:
            print(f"           skipped: {label} ({why})")
        existing = {old for _l, old, _n in mutations}
        generated = [row for row in generated if row[1] not in existing]
        if args.max_sweep and len(generated) > args.max_sweep:
            print(f"[cycle] sweep: capped at {args.max_sweep} mutation(s); "
                  f"{len(generated) - args.max_sweep} not measured (raise --max-sweep)")
            generated = generated[:args.max_sweep]
        mutations += generated
    if not mutations:
        print("cycle: no mutations given (--mutation old=>new, or --from-file)", file=sys.stderr)
        return 2
    # A body under `PATCH_LEN` bytes is never installed, so it has no probe entry — but the
    # comparison still prints a row for it, and `--sweep-only` is how such a body is proven.
    if info["va"] not in stand_groups() and info["name"] not in stand_group_labels():
        print(f"cycle: {info['name']} ({info['va']:#010x}) has neither a patch-layer probe nor a "
              f"row in {rel(DIFF_CPP)}; its stand group may never run, so a mutation would not be "
              f"measured", file=sys.stderr)
        return 2

    print(f"[cycle] mutate {info['name']} ({info['va']:#010x}) in {rel(path)}")
    # The copy that survives this process being killed, which a `finally` does not.
    write_mutate_guard(path, original)
    # A leftover edit from an interrupted session would be measured as if it were the
    # translation, so say it out loud instead of reporting deltas against unknown code.
    dirty = run(["git", "diff", "--name-only", "--", rel(path)]).stdout.strip()
    if dirty:
        print(f"[cycle] warning    {rel(path)} differs from HEAD; the baseline measures the "
              f"working tree, not the committed translation")
    # Baseline: the same run on the pristine sources. Measuring a delta rather than an
    # absolute keeps the report honest when other groups are red for an unrelated reason.
    # A previous mutation session leaves the *binary* mutated while the sources are clean,
    # so the baseline is only meaningful after a build.
    build()
    baseline_stdout, baseline_exit = run_diff(timeout=args.timeout)
    baseline = parse_diff_output(baseline_stdout, baseline_exit)
    print(f"[cycle] baseline   {baseline['cases']} cases, {baseline['mismatches']} mismatch(es)"
          f"{'' if baseline['mismatches'] == 0 else '  (the stand is already red)'}")
    rows = []
    try:
        for label, old, new in mutations:
            anchor = old.encode("utf-8")
            count = original.count(anchor)
            if count != 1:
                rows.append((label, None, f"anchor appears {count} time(s)"))
                continue
            path.write_bytes(original.replace(anchor, new.encode("utf-8"), 1))
            bump(path)
            if not build(expect=path.name):
                rows.append((label, None, "build failed or did not recompile"))
                path.write_bytes(original)
                bump(path)
                continue
            stdout, exit_code = run_diff(timeout=args.timeout)
            stats = parse_diff_output(stdout, exit_code)
            red = [name for name, (_cases, mism) in stats["groups"].items() if mism]
            if stats["fault"]:
                # The stand aborts at the first fault, so a crash is a caught mutation even
                # though no group line was printed for it.
                rows.append((label, "fault", "the stand aborted on a fault"))
            elif stats["cases"] == 0:
                # No group line at all: the run ended before the comparison. With a green
                # baseline a non-zero exit means the mutation changed behaviour that far, so
                # it is caught — but the report names the exit code rather than a count.
                if stats["exit"] == "timeout":
                    rows.append((label, "fault", "the stand did not terminate"))
                elif stats["exit"] != 0:
                    rows.append((label, "fault", f"the run ended with exit {stats['exit']} "
                                                 f"before printing a group"))
                else:
                    rows.append((label, None, "the stand printed no group at all"))
            else:
                rows.append((label, stats["mismatches"] - baseline["mismatches"],
                             ", ".join(red[:2])))
            path.write_bytes(original)
            bump(path)
    finally:
        # The repository must come back exactly as it was: the bytes of the
        # translation are evidence, so a half-reverted mutation is a defect.
        path.write_bytes(original)
        bump(path)
        clear_mutate_guard()
        # And prove it instead of assuming it: an interrupted run once left `0xE1` where the
        # body says `0xE0`, and an untracked translation has no `git diff` to catch that.
        if path.read_bytes() != original:
            print(f"[cycle] ERROR      {rel(path)} did not revert; restore it by hand before "
                  f"anything else measures this body", file=sys.stderr)
        # Same for the binary: leaving the last mutation compiled in would make the
        # next `gate`, and the next baseline, measure code that is no longer on disk.
        build(expect=path.name)

    print()
    print(f"{'mismatches':>10}  {'verdict':<13} mutation  [group]")
    for label, count, note in rows:
        if count is None:
            verdict = "NOT MEASURED"
            shown = "     -"
        elif count == "fault":
            verdict = "caught"
            shown = "     fault"
        elif count > 0:
            verdict = "caught"
            shown = f"{count:10d}"
        else:
            verdict = "EQUIVALENT?"
            shown = f"{count:10d}"
        groups_seen = f"  [{note}]" if note else ""
        print(f"{shown}  {verdict:<13} {label}{groups_seen}")
    print()
    unmeasured = [r for r in rows if r[1] is None]
    equivalent = [r for r in rows if r[1] == 0]
    if unmeasured:
        print("[cycle] mutate: FAIL — some mutations could not be measured")
        return 1
    if equivalent:
        print("[cycle] mutate: review the 0-mismatch rows by hand — either the mutation is "
              "equivalent (state it in EVIDENCE.md) or the fixture cannot see it")
        return 0
    print("[cycle] mutate: PASS — every mutation was caught by the stand")
    return 0


# ---------------------------------------------------------------------------------------
# sync
# ---------------------------------------------------------------------------------------
def collect_numbers(from_gate=False):
    """The bookkeeping numbers, taken from the recorded gate verdicts when they describe
    this tree.

    `recomp.py check` and `recomp.py diff` are exactly what `gate --record` already judged on
    this manifest, and neither can disagree with itself on unchanged inputs, so a matching
    record replaces ~20 s of single-core work with a digest comparison (~0.3 s). Any mismatch,
    a missing record or a verdict that is not a PASS falls back to the ordinary run --
    `gate_record_useful` does the deciding, so there is only one answer to "is this record
    still true" in the project (`AGENTS.md` §1 requires the check itself, and this is the same
    check, measured once).
    """
    reuse = None
    if from_gate is not False:
        reuse, why = gate_record_useful(from_gate, ("check", "diff"))
        if reuse is None:
            announce(f"check and diff not reused: {why}")
        else:
            announce(f"check ({reuse['checks']['check'].get('functions')} reconstruction(s)) "
                     f"and diff ({reuse['checks']['diff'].get('cases')} cases) reused from the "
                     f"record of {reuse.get('when')} at commit {reuse.get('commit')}")
    if reuse is not None:
        passed = int(reuse["checks"]["check"].get("functions") or 0)
        check_ok = True
        stats = recorded_stats(reuse["checks"]["diff"])
    else:
        check = py("recomp.py", "check")
        passed = sum(1 for l in check.stdout.splitlines() if l.startswith("PASS "))
        check_ok = check.returncode == 0
        diff_stdout, diff_exit = run_diff()
        stats = parse_diff_output(diff_stdout, diff_exit)
    evidence = EVIDENCE.read_text(encoding="utf-8")
    evs = sorted(set(re.findall(r"EV-\d{4}", evidence)))
    return {
        "functions": passed,
        "check_ok": check_ok,
        "cases": stats["cases"],
        "mismatches": stats["mismatches"],
        "installed": stats["installed"],
        "patchable": stats["patchable"],
        # A function shorter than the 5 bytes of `jmp rel32` is never installed, so it is
        # missing from the patchable count rather than from the installed one.
        "unpatchable": (passed - stats["patchable"])
        if stats["patchable"] is not None else None,
        "evidence": len(evs),
        "last_evidence": evs[-1] if evs else "",
        "diff_ok": stats["passed"],
    }


def cmd_sync(args) -> int:
    n = collect_numbers(getattr(args, "from_gate", False))
    print(f"functions        {n['functions']}{'' if n['check_ok'] else '  (check FAILED)'}")
    print(f"diff cases       {n['cases']}  mismatches {n['mismatches']}"
          f"{'' if n['diff_ok'] else '  (stand FAILED)'}")
    print(f"patch layer      {n['installed']}/{n['patchable']}"
          f"  too short for jmp rel32: {n['unpatchable']}")
    print(f"evidence         {n['evidence']} unique ids, last {n['last_evidence']}")
    if not (n["check_ok"] and n["diff_ok"] and n["mismatches"] == 0):
        print("\n[cycle] sync: refusing to write — the gate is not green")
        return 1
    if not args.write:
        print("\n[cycle] sync: dry run (pass --write to update progress.json and re-render)")
        return 0

    data = json.loads(PROGRESS_JSON.read_text(encoding="utf-8"))
    data["evidence"]["unique"] = n["evidence"]
    data["evidence"]["last"] = n["last_evidence"]
    # A crop member that the stand took back keeps the id it was scaffolded under and leaves a
    # hole, and `progress.py --check` recomputes those holes from EVIDENCE.md, so an
    # unconditional `[]` here turns every dropped member into a FAIL that nothing can fix.
    ids = sorted({int(value) for value in re.findall(r"EV-(\d{4})",
                                                     EVIDENCE.read_text(encoding="utf-8"))})
    data["evidence"]["missing"] = [f"EV-{value:04d}"
                                   for value in range(ids[0], ids[-1] + 1)
                                   if value not in ids] if ids else []
    data["evidence_unique"] = n["evidence"]
    data["last_evidence"] = n["last_evidence"]
    data["updated"] = datetime.date.today().isoformat()
    head = gate_commit()
    if head:
        data["commit"] = head
    for gate in data.get("gates", []):
        if gate["name"] == "recomp_check":
            gate["result"] = f"{n['functions']}/{n['functions']}"
            gate["note"] = (f"{n['functions']} reconstructions: bytes = game/Default.xbe, "
                            f"CRC in static_assert; {n['functions']}/{n['functions']} PASS")
        elif gate["name"] == "recomp_diff":
            gate["note"] = (f"original vs C++: {n['mismatches']} mismatches, "
                            f"{n['cases']} cases ({n['functions']} functions); patch layer "
                            f"{n['installed']}/{n['patchable']} "
                            f"({n['unpatchable']} four-byte getters are too short to patch)")
    PROGRESS_JSON.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n",
                             encoding="utf-8")
    render = py("progress.py", "--render")
    print(render.stdout.strip().splitlines()[-1] if render.stdout.strip() else "")
    check = py("progress.py", "--check")
    ok = check.returncode == 0
    print(f"[cycle] sync: progress.json updated, progress.py --check "
          f"{'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def add_record_args(parser, record: bool = True) -> None:
    """The recorded-verdict switches, spelled the same way on every command.

    `nargs="?"` with `const=None` and `default=False` keeps the three cases apart with no
    second flag: absent (`False`), present with no value (`None` = the default path under
    `assets/logs/`), present with a path (that path). A `default=None` would have made
    "not requested" unreachable, and a store_true would have hidden the path case.

    `record=False` is the consumer-only form: `sync` is never a verdict worth handing to a
    later run, so it only reads one, and a flag that silently did nothing would be a trap.
    """
    if record:
        parser.add_argument("--record", nargs="?", const=None, default=False, metavar="PATH",
                            help=f"save this run's verdicts to PATH (default: {GATE_RESULT_REL})")
    parser.add_argument("--from-gate", nargs="?", const=None, default=False, metavar="PATH",
                        help="reuse a verdict recorded on this same tree instead of re-running "
                             "that stage (default: the recorded path); any mismatch is a refusal")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("next", help="rank untranslated functions by value")
    n.add_argument("--limit", type=int, default=15)
    n.add_argument("--min-size", type=int, default=8)
    n.add_argument("--max-size", type=int, default=64)
    n.add_argument("--max-calls", type=int, default=0,
                   help="outgoing call sites allowed (default 0: leaves)")
    n.add_argument("--min-callers", type=int, default=1)
    n.add_argument("--reached", help="optional CSV with a `va` column and execution counts")
    n.add_argument("--allow-nonportable", action="store_true",
                   help="also rank bodies whose ABI cannot be written in C++ (SEH chain)")
    n.set_defaults(func=cmd_next)

    s = sub.add_parser("scaffold", help="fetch the listing and wire a new translation")
    s.add_argument("addr")
    s.add_argument("--name", required=True)
    s.add_argument("--ns", required=True, help=f"one of: {', '.join(sorted(NS_HEADER))}")
    s.add_argument("--ev", required=True)
    s.add_argument("--info", help="kInfo symbol (default: kInfo from --name)")
    s.add_argument("--file", help=".cpp stem (default: from --name)")
    s.add_argument("--proto", help="prototype for the header (default: __fastcall self)")
    s.add_argument("--abi", help="write the kInfo block with this Abi (kCdecl, kThiscall0..10, kStdcall)")
    s.add_argument("--summary", help="one-line comment above the prototype")
    s.add_argument("--no-listing", action="store_true",
                   help="do not embed the .asm.txt as comment lines")
    s.set_defaults(func=cmd_scaffold)

    l = sub.add_parser("listing", help="print the .asm.txt as comment lines + the Abi hint")
    l.add_argument("addr")
    l.set_defaults(func=cmd_listing)

    d = sub.add_parser("digest", help="facts from the bytes: roles, widths, calls, constants")
    d.add_argument("addr")
    d.set_defaults(func=cmd_digest)

    t = sub.add_parser("stand", help="print the four stand snippets for a translation")
    t.add_argument("target", help="VA or symbol of a translated function")
    t.add_argument("--group", help="label used in all[]/names[] (default: the symbol)")
    t.add_argument("--probe", help="label used in the patch-layer probe (default: the symbol)")
    t.set_defaults(func=cmd_stand)

    g = sub.add_parser("gate", help="build and run every acceptance check")
    g.add_argument("--no-build", action="store_true")
    g.add_argument("--verbose", action="store_true")
    g.add_argument("--timing", action="store_true",
                   help="print the per-stage cost on stderr (stdout stays the gate's log)")
    add_record_args(g)
    g.set_defaults(func=cmd_gate)

    m = sub.add_parser("mutate", help="measure whether the stand can see a mutation")
    m.add_argument("target", help="VA or symbol of a translated function")
    m.add_argument("--mutation", action="append", metavar="OLD=>NEW")
    m.add_argument("--from-file", help="file with one `old=>new` per line")
    m.add_argument("--sweep", action="store_true",
                   help="also mutate every offset, constant and answer found in the body")
    m.add_argument("--sweep-only", action="store_true",
                   help="only the generated mutations")
    m.add_argument("--max-sweep", type=int, default=24,
                   help="cap on generated mutations, each costs a build (default 24)")
    m.add_argument("--timeout", type=int, default=STAND_TIMEOUT,
                   help=f"seconds before a stand run counts as non-terminating "
                        f"(default {STAND_TIMEOUT})")
    m.set_defaults(func=cmd_mutate)

    y = sub.add_parser("sync", help="recompute the bookkeeping numbers")
    y.add_argument("--write", action="store_true",
                   help="update progress.json and re-render the progress page")
    add_record_args(y, record=False)
    y.set_defaults(func=cmd_sync)

    args = ap.parse_args()
    if args.cmd == "scaffold" and not args.info:
        args.info = "kInfo" + args.name.replace("RCF_", "").replace("_", "")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
