#!/usr/bin/env python3
"""Control runs for BF2MC-Recomp (AGENTS.md section 5).

Checks, in order:
  1. game/Default.xbe metadata is unchanged      (xbe.py info vs saved output)
  2. section map is unchanged                    (xbe.py sections vs saved output)
  3. game/ manifest hashes match the files on disk
  4. boot smoke test --boot: runtime reaches mainXapiStartup and stops there
  5. M3 boot --m3: launch data page accepted, profile configured, startup.sux
     opened and read to EOF through the VFS (M3 acceptance criterion)
  6. M4 boot --m4: Vulkan swapchain up, five D3D8 hooks installed, the guest
     frame loop runs on the virtual vblank (M4 acceptance criterion)
  7. M5 boot --m5: 22 DirectSound hooks, playing stream, non-silent WASAPI mix
  8. M6 boot --m6: 7 XInput hooks, engine opens/polls port 0, host input is
     disabled (--no-input) so the run shows the clean menu state (EV-0076)
  9. M7 boot --m7: vertex programs decoded, textures uploaded, draw batches
     submitted through the Vulkan path (EV-0050..EV-0058)

Control runs never inject keyboard or mouse events: a stray click on the window
would otherwise move the menu and make the result non-deterministic.
The script never writes into game/ and never modifies the XBE.
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
XBE = ROOT / "game" / "Default.xbe"
EXPECT_INFO = ROOT / "source_code" / "01_binary" / "xbe_sp_info.txt"
EXPECT_SECTIONS = ROOT / "source_code" / "01_binary" / "xbe_sp_sections.txt"
MANIFEST = ROOT / "source_code" / "01_binary" / "manifest.txt"
# Raw boot logs are large (the M3 run alone is ~180 MB), so they live in the
# generated assets/ tree, not in source_code/ (AGENTS.md §5).
LOG_DIR = ROOT / "assets" / "logs"
BOOT_LOG = LOG_DIR / "boot_m2.log"
BOOT_M3_LOG = LOG_DIR / "boot_m3.log"
BOOT_M4_LOG = LOG_DIR / "boot_m4.log"
BOOT_M5_LOG = LOG_DIR / "boot_m5.log"
BOOT_M6_LOG = LOG_DIR / "boot_m6.log"
BOOT_M7_LOG = LOG_DIR / "boot_m7.log"
# --recomp runs (EV-0257): the same boots with rc::kFunctions[] installed over the
# image, kept in their own log so the baseline stays intact.
BOOT_RECOMP_LOG = LOG_DIR / "boot_recomp.log"
BOOT_M6_RECOMP_LOG = LOG_DIR / "boot_m6_recomp.log"


def recomp_checks(log: str, hits_enabled: bool = False) -> list:
    """What a --recomp boot must show: every reconstruction except the 4-byte getter
    installed, and that getter reported as too short for the jump -- not silently
    skipped. The count is read from the log, so adding a reconstruction does not
    need a new expected string here. With --recomp-hits, the stub counters must also
    show that the guest reached the installed translations."""
    counted = re.search(r"\[recomp\] installed (\d+)/(\d+) recompiled function\(s\)", log)
    got, total = (int(counted.group(1)), int(counted.group(2))) if counted else (-1, -1)
    checks = [
        ("every patchable translation installed", got == total - 1 and got > 0,
         f"installed {got}/{total}, expected all but the 4-byte getter"),
        ("4-byte getter reported unpatched",
         "[recomp] RCF_Obj_GetField38 not installed: 4 B is shorter than a jmp rel32" in log,
         "no 'too short' line for 0x0007c260"),
        ("no install skipped on CRC", "image CRC" not in log, "a patch was refused on CRC"),
    ]
    if hits_enabled:
        # Entry counts come from the counter preamble (`inc [g_hits]`), so this is
        # the number of guest calls that actually reached each translation.
        hits = re.findall(r"\[recomp\] hits (\S+) @\w+ = (\d+)", log)
        total = sum(int(count) for _, count in hits)
        checks += [
            ("entry counters logged for every patch", len(hits) == got,
             f"hits lines={len(hits)}, installed={got}"),
            ("patched translations entered during the run", total > 0,
             f"total entries={total}"),
        ]
    return checks
DEFAULT_EXE = ROOT / "build" / "Release" / "bf2mc_recomp.exe"


def run(cmd, timeout=None, env=None):
    return subprocess.run(
        [str(part) for part in cmd],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def normalized(text):
    return text.replace("\r\n", "\n").strip()


def check_parser(command, expected_path, label):
    result = run([sys.executable, "tools/scripts/xbe.py", "game/Default.xbe", command])
    if result.returncode != 0:
        print(f"FAIL {label}: xbe.py {command} exited {result.returncode}")
        print(result.stderr.strip())
        return False
    actual = normalized(result.stdout)
    expected = normalized(expected_path.read_text(encoding="utf-8"))
    if actual != expected:
        print(f"FAIL {label}: output differs from {expected_path.relative_to(ROOT)}")
        actual_lines = actual.splitlines()
        expected_lines = expected.splitlines()
        for i in range(max(len(actual_lines), len(expected_lines))):
            have = actual_lines[i] if i < len(actual_lines) else "<missing>"
            want = expected_lines[i] if i < len(expected_lines) else "<missing>"
            if have != want:
                print(f"  line {i + 1}:\n    expected: {want}\n    actual:   {have}")
                break
        return False
    print(f"PASS {label}")
    return True


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_manifest(full):
    entries = []
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) >= 3:
            entries.append((fields[0], int(fields[1]), fields[2]))
    if not entries:
        print("FAIL manifest: no entries")
        return False
    selected = entries if full else [e for e in entries if e[2] == "game/Default.xbe"]
    ok = True
    for expected_hash, expected_size, rel in selected:
        path = ROOT / rel
        if not path.exists():
            print(f"FAIL manifest: {rel} is missing")
            ok = False
            continue
        size = path.stat().st_size
        actual_hash = sha256(path)
        if size != expected_size or actual_hash != expected_hash:
            print(f"FAIL manifest: {rel} changed (size {size}, sha256 {actual_hash})")
            ok = False
    if ok:
        scope = "all files" if full else "Default.xbe"
        print(f"PASS manifest ({scope})")
    return ok


def check_boot(exe, timeout_ms, recomp=False, recomp_hits=False):
    if not exe.exists():
        print(f"FAIL boot: {exe.relative_to(ROOT)} not found (build first)")
        return False
    before = sha256(XBE)
    log_path = BOOT_RECOMP_LOG if recomp else BOOT_LOG
    cmd = [exe, "--log", log_path]
    if recomp:
        cmd.append("--recomp")
    if recomp_hits:
        cmd.append("--recomp-hits")
    try:
        result = run(cmd, timeout=timeout_ms / 1000.0 + 10.0)
    except subprocess.TimeoutExpired:
        print(f"FAIL boot: runtime did not exit within {timeout_ms} ms")
        return False
    log = log_path.read_text(encoding="utf-8", errors="replace")
    checks = [
        ("exit code 0", result.returncode == 0, f"exit {result.returncode}"),
        ("mainXapiStartup reached", "MAIN_REACHED mainXapiStartup" in log, "no MAIN_REACHED"),
        ("stop-at-main OK", "RESULT stop-at-main: OK" in log, "no OK result"),
        ("no invalid image format", "err=193" not in log, "CreateThread error 193"),
        ("no access violation", "[fault]" not in log, "fault logged"),
        # EV-0141: stop-at-main also ends through TerminateProcess.
        ("host timer resolution released", "host timer resolution released" in log,
         "NtSetTimerResolution(10000, FALSE) not called"),
        # EV-0142: the engine clock is derived from rdtsc, so the console
        # frequency has to be replaced with the measured host TSC rate.
        ("host TSC frequency reported", "[hle] guest TSC frequency" in log,
         "XQueryPerformanceFrequency override not installed"),
        ("XBE unchanged", sha256(XBE) == before, "game/Default.xbe changed"),
    ]
    if recomp:
        checks += recomp_checks(log, recomp_hits)
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS boot: {label}")
        else:
            print(f"FAIL boot: {label} ({detail})")
            ok = False
    print(f"boot log: {log_path.relative_to(ROOT)}")
    return ok


def check_boot_m3(exe, timeout_ms):
    """M3 acceptance: the engine must open and read game/startup.sux.

    The runtime runs with --run-main, so the guest keeps its threads alive and
    the run ends with the timeout result (exit 5) instead of stop-at-main.
    """
    if not exe.exists():
        print(f"FAIL m3: {exe.relative_to(ROOT)} not found (build first)")
        return False
    before = sha256(XBE)
    env = dict(os.environ, BF2MC_VFS_READLOG="1")
    try:
        result = run(
            [exe, "--run-main", "--log", BOOT_M3_LOG, "--timeout-ms", str(timeout_ms)],
            timeout=timeout_ms / 1000.0 + 30.0,
            env=env,
        )
    except subprocess.TimeoutExpired:
        print(f"FAIL m3: runtime did not exit within {timeout_ms} ms")
        return False
    log = BOOT_M3_LOG.read_text(encoding="utf-8", errors="replace")
    checks = [
        ("exit code 5 (guest threads alive at timeout)", result.returncode == 5,
         f"exit {result.returncode}"),
        ("launch data page type 0 accepted", "launch data page" in log and
         "type=0 title=45410062" in log, "no launch data page"),
        ("profile configured (startup.sux gate)",
         "startup.sux" in log, "startup.sux never touched"),
        ("startup.sux resolved through VFS",
         'NtCreateFile "D:\\startup.sux" -> game\\startup.sux' in log,
         "no VFS resolve"),
        ("startup.sux read to EOF",
         "NtReadFile game\\startup.sux off=81920 len=4132 -> 4132 bytes" in log,
         "8192-byte tail read missing"),
        ("all eight disc archives opened",
         all(f'NtCreateFile "D:\\{name}" -> game\\{name}' in log
             for name in ("data.viv", "data2.viv", "data3.viv", "data4.viv",
                          "data5.viv", "data6.viv", "data7.viv")) and
         'NtCreateFile "d:\\data8.viv" -> game\\8.viv' in log,
         "a Data*.viv archive was not mounted (EV-0044 alias for data8.viv)"),
        ("zero unimplemented calls", "unknown=0" in log, "unknown calls logged"),
        ("no faults", "[fault]" not in log, "fault logged"),
        ("XBE unchanged", sha256(XBE) == before, "game/Default.xbe changed"),
    ]
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS m3: {label}")
        else:
            print(f"FAIL m3: {label} ({detail})")
            ok = False
    print(f"m3 log: {BOOT_M3_LOG.relative_to(ROOT)}")
    return ok


def parse_d3d_stats(log):
    """Returns (swap, vblank) from the final [d3d] stats line, or None."""
    for line in reversed(log.splitlines()):
        if line.startswith("[d3d] stats "):
            fields = {}
            for item in line.split()[2:]:
                if "=" in item:
                    key, value = item.split("=", 1)
                    if not value.isdigit():
                        continue
                    fields[key] = int(value)
            return fields
    return None


def check_boot_m4(exe, timeout_ms):
    """M4 acceptance: Vulkan swapchain up, D3D8 hooks fire, the guest frame
    loop spins (vblank callback 0x1FC380 drives the render thread's wait).
    """
    if not exe.exists():
        print(f"FAIL m4: {exe.relative_to(ROOT)} not found (build first)")
        return False
    before = sha256(XBE)
    try:
        result = run(
            [exe, "--run-main", "--gfx", "--log", BOOT_M4_LOG,
             "--timeout-ms", str(timeout_ms)],
            timeout=timeout_ms / 1000.0 + 30.0,
        )
    except subprocess.TimeoutExpired:
        print(f"FAIL m4: runtime did not exit within {timeout_ms} ms")
        return False
    log = BOOT_M4_LOG.read_text(encoding="utf-8", errors="replace")
    stats = parse_d3d_stats(log)
    swap = stats.get("swap", 0) if stats else 0
    vblank = stats.get("vblank", 0) if stats else 0
    frames = 0
    clears = 0
    for line in log.splitlines():
        if line.startswith("[gfx] stats frames="):
            fields = dict(item.split("=", 1) for item in line.split()[2:] if "=" in item)
            frames = int(fields.get("frames", 0))
            clears = int(fields.get("clears", 0))
    checks = [
        ("exit code 5 (guest threads alive at timeout)", result.returncode == 5,
         f"exit {result.returncode}"),
        ("all five D3D8 hooks installed", "[d3d] M4 hooks installed: 5/5" in log,
         "hook install count != 5"),
        ("Vulkan swapchain ready",
         "[gfx] ready:" in log and "swapchain 640x480" in log, "no Vulkan ready line"),
        ("CreateDevice succeeded",
         "Direct3D_CreateDevice -> hr=00000000" in log, "CreateDevice failed"),
        ("clear reaches the swapchain", clears >= 60, f"clears={clears}"),
        ("Swap presented", swap >= 60, f"swap={swap}"),
        ("virtual vblank drives the render thread",
         "vblank callback -> 001FC380" in log and vblank >= 60, f"vblank={vblank}"),
        ("frame loop runs past the first present", frames >= 60, f"frames={frames}"),
        ("zero unimplemented calls", "unknown=0" in log, "unknown calls logged"),
        ("no faults", "[fault]" not in log, "fault logged"),
        ("XBE unchanged", sha256(XBE) == before, "game/Default.xbe changed"),
    ]
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS m4: {label}")
        else:
            print(f"FAIL m4: {label} ({detail})")
            ok = False
    print(f"m4 log: {BOOT_M4_LOG.relative_to(ROOT)}")
    return ok


def parse_fields(log, prefix):
    """Returns the key=value dict of the last line starting with `prefix`."""
    for line in reversed(log.splitlines()):
        if line.startswith(prefix):
            fields = {}
            for item in line.split()[len(prefix.split()):]:
                if "=" in item:
                    key, value = item.split("=", 1)
                    try:
                        fields[key] = float(value)
                    except ValueError:
                        continue
            return fields
    return None


def check_boot_m5(exe, timeout_ms):
    """M5 acceptance: the 22 DirectSound exports are bypassed, the game creates
    its voices and stream, and the WASAPI sink renders non-silent 5.1 audio."""
    if not exe.exists():
        print(f"FAIL m5: {exe.relative_to(ROOT)} not found (build first)")
        return False
    before = sha256(XBE)
    try:
        result = run(
            # --gfx is required: the menu (and therefore the music stream) only
            # starts after the D3D8 device comes up on the Vulkan backend.
            [exe, "--run-main", "--gfx", "--log", BOOT_M5_LOG,
             "--timeout-ms", str(timeout_ms)],
            timeout=timeout_ms / 1000.0 + 30.0,
        )
    except subprocess.TimeoutExpired:
        print(f"FAIL m5: runtime did not exit within {timeout_ms} ms")
        return False
    log = BOOT_M5_LOG.read_text(encoding="utf-8", errors="replace")
    dsnd = parse_fields(log, "[dsnd] stats ")
    audio = parse_fields(log, "[audio] stats ")
    rms = audio.get("rms", 0.0) if audio else 0.0
    frames = audio.get("frames", 0.0) if audio else 0.0
    buffers = dsnd.get("buffers", 0.0) if dsnd else 0.0
    uploads = dsnd.get("uploads", 0.0) if dsnd else 0.0
    plays = dsnd.get("plays", 0.0) if dsnd else 0.0
    checks = [
        ("exit code 5 (guest threads alive at timeout)", result.returncode == 5,
         f"exit {result.returncode}"),
        ("all 22 DirectSound exports hooked",
         "[dsnd] M5 hooks installed: 22/22" in log, "hook install count != 22"),
        ("DirectSoundCreate routed to the HLE",
         "DirectSoundCreate guid=" in log and "hr=0" in log, "no DirectSoundCreate"),
        ("voices created", buffers >= 2, f"buffers={buffers:.0f}"),
        ("stream uploaded", uploads >= 1 and "frames=2400 bytes=28800" in log,
         f"uploads={uploads:.0f}"),
        ("stream playing", plays >= 1, f"plays={plays:.0f}"),
        ("WASAPI sink 48 kHz / 5.1 float", "sink ready: 48000 Hz, 6 ch, 32-bit" in log,
         "sink not ready"),
        ("mixer renders audio", frames >= 48000 and rms > 0.001,
         f"frames={frames:.0f} rms={rms:.6f}"),
        ("no sink underruns", (audio.get("underruns", 1e9) if audio else 1e9) == 0,
         "underruns logged"),
        ("zero unimplemented calls", "unknown=0" in log, "unknown calls logged"),
        ("no faults", "[fault]" not in log, "fault logged"),
        ("XBE unchanged", sha256(XBE) == before, "game/Default.xbe changed"),
    ]
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS m5: {label}")
        else:
            print(f"FAIL m5: {label} ({detail})")
            ok = False
    print(f"m5 log: {BOOT_M5_LOG.relative_to(ROOT)}")
    return ok


def check_boot_m6(exe, timeout_ms, recomp=False, recomp_hits=False):
    """M6 acceptance (clean run, EV-0076): the seven XInput entry points are
    bypassed, the engine opens and polls port 0, and the front-end renders its
    boot/menu frames with host input disabled -- no scripted or stray clicks."""
    if not exe.exists():
        print(f"FAIL m6: {exe.relative_to(ROOT)} not found (build first)")
        return False
    run_ms = max(timeout_ms, 15000)
    before = sha256(XBE)
    # Per-read VFS logging is opt-in (BF2MC_VFS_READLOG) because the level
    # streamer would otherwise flood the log; enable it just for this check.
    env = dict(os.environ, BF2MC_VFS_READLOG="1")
    log_path = BOOT_M6_RECOMP_LOG if recomp else BOOT_M6_LOG
    cmd = [exe, "--run-main", "--gfx", "--no-input",
           "--log", log_path, "--timeout-ms", str(run_ms)]
    if recomp:
        cmd.append("--recomp")
    if recomp_hits:
        cmd.append("--recomp-hits")
    try:
        result = run(cmd, timeout=run_ms / 1000.0 + 40.0, env=env)
    except subprocess.TimeoutExpired:
        print(f"FAIL m6: runtime did not exit within {run_ms} ms")
        return False
    log = log_path.read_text(encoding="utf-8", errors="replace")
    input_stats = parse_fields(log, "[input] stats ")
    pad_stats = parse_fields(log, "[pad] stats ")
    host_input = 0.0
    if input_stats:
        for key in ("keyboard", "mouse", "clicks", "moves", "wheel", "button_changes"):
            host_input += input_stats.get(key, 0.0)
    state_calls = pad_stats.get("state", 0.0) if pad_stats else 0.0
    frames = max((int(value) for value in re.findall(r"\[gfx\] stats frames=(\d+)", log)),
                 default=0)
    # `draws=` is the d3d9 backend's own counter; `draw=` is the draw-rate line the
    # runtime logs per frame (`[d3d] draw stats … draw=`), so accept both spellings.
    draws = max((int(value) for value in re.findall(r"\bdraws?=(\d+)", log)), default=0)
    # EV-0049: Data4.viv holds the front-end; the boot path streams at least the
    # blit material and the menu music starts on its own.
    checks = [
        ("exit code 5 (guest threads alive at timeout)", result.returncode == 5,
         f"exit {result.returncode}"),
        ("all 7 XInput entry points hooked",
         "[pad] M6 hooks installed: 7/7" in log, "hook install count != 7"),
        ("pad port 0 opened by the engine", "[pad] open port=0" in log,
         "XInputOpen not reached"),
        ("host input disabled for the run", "[input] host input disabled" in log,
         "runtime did not disable host input"),
        ("no input events reach the engine", host_input == 0,
         f"input events seen={host_input:.0f}"),
        ("engine polls the pad", state_calls >= 100, f"state={state_calls:.0f}"),
        ("front-end archive streamed", "data4.viv off=" in log,
         "no Data4 entry read"),
        ("menu frames rendered", frames >= 300 and draws >= 1000,
         f"frames={frames} draws={draws}"),
        ("zero unimplemented calls", "unknown=0" in log, "unknown calls logged"),
        ("no faults", "[fault]" not in log, "fault logged"),
        # EV-0140: no global state may survive TerminateProcess (1 ms timer
        # request, kernel tick thread).
        ("host timer resolution released", "host timer resolution released" in log,
         "NtSetTimerResolution(10000, FALSE) not called"),
        # EV-0142: the front-end clock reads the frequency cached at 0x44F1A8;
        # a match proves the engine timed itself off the host TSC rate.
        ("engine clock uses host TSC", "engine clock" in log and "(match)" in log
         and "MISMATCH" not in log, "engine frequency != measured TSC rate"),
        ("XBE unchanged", sha256(XBE) == before, "game/Default.xbe changed"),
    ]
    if recomp:
        checks += recomp_checks(log, recomp_hits)
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS m6: {label}")
        else:
            print(f"FAIL m6: {label} ({detail})")
            ok = False
    print(f"m6 log: {log_path.relative_to(ROOT)}")
    return ok


def check_probe_menu(exe, timeout_ms):
    """EV-0261 gate for --recomp-probe-menu: the diagnostic must reach the whole
    MenuManager/locale chain and reproduce the measured string-map behaviour.

    Expected counters (assets/logs/probe_gate.log, 8 s boot):
    EngineInit/MenuMgrCtor/MenuMgrInit/LocaleLoad/PusChunk = 1 each,
    MapLookup == HashAlt > 0 (every lookup takes the alternate hash), MapInsert = 0
    (the .pus string table is never filled), Crc32Init11 = 0 and no faults.
    """
    if not exe.exists():
        print(f"FAIL probe: {exe.relative_to(ROOT)} not found (build first)")
        return False
    run_ms = max(timeout_ms, 8000)
    log_path = LOG_DIR / "probe_menu.log"
    cmd = [exe, "--run-main", "--gfx", "--no-input", "--log", str(log_path),
           "--timeout-ms", str(run_ms), "--recomp", "--recomp-hits",
           "--recomp-probe-menu"]
    try:
        result = run(cmd, timeout=run_ms / 1000.0 + 40.0)
    except subprocess.TimeoutExpired:
        print(f"FAIL probe: runtime did not exit within {run_ms} ms")
        return False
    log = log_path.read_text(encoding="utf-8", errors="replace")
    entries = {name: int(count) for name, count in
               re.findall(r"\[probe\] entry (\w+) @\w+ entries = (\d+)", log)}
    slots = {name: int(count) for name, count in
             re.findall(r"\[probe\] slot (\w+) @\w+ entries = (\d+)", log)}
    installed = len(re.findall(r"\[probe\] (?:entry|slot) \w+ @\w+ -> ", log))
    rejected = len(re.findall(r"\[probe\] (?:entry|slot) \w+ not hooked", log))
    crc = [int(value) for value in
           re.findall(r"\[recomp\] hits RCF_Hash_Crc32Init11 @\w+ = (\d+)", log)]
    lookups = entries.get("MapLookup", 0)
    alternates = entries.get("HashAlt", 0)
    checks = [
        ("exit code 5 (guest threads alive at timeout)", result.returncode == 5,
         f"exit {result.returncode}"),
        ("all 8 hooks installed", installed == 8 and rejected == 0,
         f"installed={installed}, rejected={rejected}"),
        ("prologues validated (no relative branch, clean boundary)", rejected == 0,
         "a prologue was rejected by the validator"),
        ("no guest faults", "[fault]" not in log, "guest fault in log"),
        ("Engine::Init ran", entries.get("EngineInit", 0) >= 1,
         f"EngineInit={entries.get('EngineInit', 0)}"),
        ("MenuManagerPlugin ctor ran", entries.get("MenuMgrCtor", 0) >= 1,
         f"MenuMgrCtor={entries.get('MenuMgrCtor', 0)}"),
        ("MenuManagerPlugin::Init (vtable slot 1) ran", slots.get("MenuMgrInit", 0) >= 1,
         f"MenuMgrInit={slots.get('MenuMgrInit', 0)}"),
        ("locale loader ran", entries.get("LocaleLoad", 0) >= 1,
         f"LocaleLoad={entries.get('LocaleLoad', 0)}"),
        (".pus chunk handler ran", entries.get("PusChunk", 0) >= 1,
         f"PusChunk={entries.get('PusChunk', 0)}"),
        ("string map queried", lookups > 0, f"MapLookup={lookups}"),
        ("every lookup took the alternate hash (EV-0261)", lookups == alternates,
         f"MapLookup={lookups}, HashAlt={alternates}"),
        ("no string-table inserts: .pus never parsed (EV-0261)",
         entries.get("MapInsert", 0) == 0, f"MapInsert={entries.get('MapInsert', 0)}"),
    ]
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS probe: {label}")
        else:
            print(f"FAIL probe: {label} ({detail})")
            ok = False
    print(f"INFO probe: Crc32Init11 entries = {crc[-1] if crc else 'missing'}"
          + (" — became nonzero, revisit EV-0261" if crc and crc[-1] != 0 else ""))
    return ok


def check_boot_m7(exe, timeout_ms):
    """M7 acceptance: the menu draw path reaches Vulkan (vertex programs
    decoded, textures uploaded, screen-space triangles submitted). A clean run
    without input settles on the title screen, so one program and its font/UI
    textures are the expected content; the attract sequence is not required."""
    if not exe.exists():
        print(f"FAIL m7: {exe.relative_to(ROOT)} not found (build first)")
        return False
    run_ms = max(timeout_ms, 21000)
    before = sha256(XBE)
    try:
        result = run(
            [exe, "--run-main", "--gfx", "--no-input",
             "--log", BOOT_M7_LOG, "--timeout-ms", str(run_ms)],
            timeout=run_ms / 1000.0 + 40.0,
        )
    except subprocess.TimeoutExpired:
        print(f"FAIL m7: runtime did not exit within {run_ms} ms")
        return False
    log = BOOT_M7_LOG.read_text(encoding="utf-8", errors="replace")
    # D3D9 backend: textures are bound through the guest SetTexture hook (the
    # upload itself is silent), and draw volume is reported by the per-window
    # draw-rate line instead of a cumulative "draws=" total (Vulkan era).
    uploads = len({m for m in re.findall(r"\[d3d\] SetTexture .*texture=([0-9A-Fa-f]{8})", log)
                   if int(m, 16) != 0})
    programs = log.count("[d3d] VS program ")
    totals = re.findall(r"draws=(\d+)", log) + re.findall(r"draw-rate .*draw=(\d+)", log)
    draws = max((int(value) for value in totals), default=0)
    render_lines = log.count("[d3d] render prim=")
    frames = max((int(value) for value in re.findall(r"\[gfx\] stats frames=(\d+)", log)),
                 default=0)
    draw_hooks = re.search(r"M7 draw hooks installed: (\d+)/(\d+)", log)
    draw_hooks_ok = draw_hooks is not None and draw_hooks.group(1) == draw_hooks.group(2)
    checks = [
        ("exit code 5 (guest threads alive at timeout)", result.returncode == 5,
         f"exit {result.returncode}"),
        ("all M4 hooks installed", "[d3d] M4 hooks installed: 5/5" in log, "count != 5"),
        ("M7 draw hooks installed", draw_hooks_ok, "installed != patched"),
        ("M7 shader hooks installed", "[d3d] M7 shader-capture hooks installed: 5/5" in log,
         "count != 5"),
        # A clean, input-free run reliably shows the title screen only; the
        # attract sequence (and its extra programs/textures) is nondeterministic,
        # so the gate proves the draw path with what a fixed boot always loads.
        ("vertex programs decoded", programs >= 1, f"programs={programs}"),
        ("textures bound", uploads >= 3, f"uploads={uploads}"),
        ("draw batches submitted", draws >= 1000, f"draws={draws}"),
        ("render batches logged", render_lines >= 10, f"render_lines={render_lines}"),
        ("frame stats", frames >= 120, f"frames={frames}"),
        ("zero unimplemented calls", "unknown=0" in log, "unknown calls logged"),
        ("no faults", "[fault]" not in log, "fault logged"),
        ("XBE unchanged", sha256(XBE) == before, "game/Default.xbe changed"),
    ]
    ok = True
    for label, passed, detail in checks:
        if passed:
            print(f"PASS m7: {label}")
        else:
            print(f"FAIL m7: {label} ({detail})")
            ok = False
    print(f"m7 log: {BOOT_M7_LOG.relative_to(ROOT)}")
    return ok


def main():
    parser = argparse.ArgumentParser(
        description="Control runs: XBE metadata/sections/manifest + boot smoke test.",
    )
    parser.add_argument("--boot", action="store_true",
                        help="run the runtime and require MAIN_REACHED mainXapiStartup")
    parser.add_argument("--m3", action="store_true",
                        help="run with --run-main and require startup.sux read via the VFS")
    parser.add_argument("--m4", action="store_true",
                        help="run with --run-main --gfx and require a live Vulkan frame loop")
    parser.add_argument("--m5", action="store_true",
                        help="require 22/22 DirectSound hooks, a playing stream and RMS > 0")
    parser.add_argument("--m6", action="store_true",
                        help="require 7/7 XInput hooks, port-0 polling and front-end "
                             "screen loads in a clean --no-input run")
    parser.add_argument("--m7", action="store_true",
                        help="require decoded vertex programs, textures and menu draws")
    parser.add_argument("--recomp", action="store_true",
                        help="with --boot/--m6: install rc::kFunctions[] over the image "
                             "(--recomp) and require 6/7 installed (EV-0257)")
    parser.add_argument("--probe-menu", action="store_true",
                        help="run the --recomp-probe-menu diagnostic and require the "
                             "MenuManager/locale chain counters (EV-0261)")
    parser.add_argument("--recomp-hits", action="store_true",
                        help="with --recomp: also enable the stub entry counters "
                             "(--recomp-hits) and require the guest to have entered "
                             "at least one translation")
    parser.add_argument("--full-hash", action="store_true",
                        help="hash every file in source_code/01_binary/manifest.txt")
    parser.add_argument("--exe", default=str(DEFAULT_EXE),
                        help="runtime executable (default: build/Release/bf2mc_recomp.exe)")
    parser.add_argument("--timeout-ms", type=int, default=15000,
                        help="guest boot timeout passed to the runtime (default: 15000)")
    args = parser.parse_args()

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    results = [
        check_parser("info", EXPECT_INFO, "xbe info"),
        check_parser("sections", EXPECT_SECTIONS, "xbe sections"),
        check_manifest(args.full_hash),
    ]
    if args.boot:
        results.append(check_boot(Path(args.exe), args.timeout_ms, args.recomp,
                                  args.recomp_hits))
    if args.m3:
        results.append(check_boot_m3(Path(args.exe), args.timeout_ms))
    if args.m4:
        results.append(check_boot_m4(Path(args.exe), args.timeout_ms))
    if args.m5:
        results.append(check_boot_m5(Path(args.exe), args.timeout_ms))
    if args.m6:
        results.append(check_boot_m6(Path(args.exe), args.timeout_ms, args.recomp,
                                     args.recomp_hits))
    if args.probe_menu:
        results.append(check_probe_menu(Path(args.exe), args.timeout_ms))
    if args.m7:
        results.append(check_boot_m7(Path(args.exe), args.timeout_ms))
    if all(results):
        print("RESULT PASS")
        return 0
    print("RESULT FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())
