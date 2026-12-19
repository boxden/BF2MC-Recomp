#!/usr/bin/env python3
"""Validate every pixel combiner program shipped with the game offline.

Scans the game files for 240-byte D3DPixelShaderDef structures (count dword
with only the MUX_MSB / UNIQUE_C0 / UNIQUE_C1 flag bits, legal texture modes
and legal combiner register numbers), extracts them, and runs
build/ps_check.exe on each: xps::translate (the real translator) followed by
D3DCompile ps_3_0. No game process is involved.

usage: python tools/scripts/ps_corpus.py [--game DIR] [--out DIR]
                                         [--checker EXE] [--build]

exit: 0 all programs translate + compile, 1 any failure, 2 harness missing,
      3 build failed.
"""
import argparse
import hashlib
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ps_validate import compile_ps, load_d3dcompile  # noqa: E402

PROGRAM_SIZE = 240
COMBINER_COUNT_OFFSET = 0xD4
TEXTURE_MODES_OFFSET = 0xD8
GLOBAL_FLAGS_OFFSET = 0xEC
FINAL_INPUTS = (0x20, 0x24)
STAGE_INPUT_BASES = (0x00, 0x88)
STAGE_OUTPUT_BASES = (0x68, 0xB4)

INPUT_REGISTERS = frozenset({0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15})
WRITE_REGISTERS = frozenset({0, 4, 5, 8, 9, 10, 11, 12, 13})
MAX_TEXTURE_MODE = 0x12
# PS_GLOBALFLAGS_TEXMODE_ADJUST is bit 8; everything above the final-combiner
# constant nibbles is reserved and zero in every compiler output.
GLOBAL_FLAGS_MASK = 0x1FF
# The XDK compiler sets PS_COMBINERCOUNT MUX_MSB | UNIQUE_C0 | UNIQUE_C1 in
# every one of the 30 shipped programs captured from the running game (count
# dwords 0x11101..0x11108).  Without this fingerprint the archives' long runs
# of 0/1 dwords decode as degenerate but structurally legal combiner programs.
COMBINER_FLAGS = 0x11100


COUNT_WORDS = frozenset(COMBINER_FLAGS | count for count in range(1, 9))

COUNT_PATTERN = re.compile(
    b"|".join(re.escape(word.to_bytes(4, "little")) for word in sorted(COUNT_WORDS)))


def u32(data, offset):
    return int.from_bytes(data[offset:offset + 4], "little")


def valid_program(data, offset):
    if offset < 0 or offset + PROGRAM_SIZE > len(data):
        return False
    word = u32(data, offset + COMBINER_COUNT_OFFSET)
    if word not in COUNT_WORDS:
        return False
    stages = word & 0x0F
    modes = u32(data, offset + TEXTURE_MODES_OFFSET)
    if modes >> 20:
        return False
    if u32(data, offset + GLOBAL_FLAGS_OFFSET) & ~GLOBAL_FLAGS_MASK:
        return False
    if u32(data, offset + FINAL_INPUTS[0]) == 0:
        return False
    if any(((modes >> (5 * stage)) & 0x1F) > MAX_TEXTURE_MODE for stage in range(4)):
        return False
    for base in FINAL_INPUTS:
        word = u32(data, offset + base)
        for index in range(4):
            if ((word >> (8 * index)) & 0x0F) not in INPUT_REGISTERS:
                return False
    for stage in range(stages):
        for base in STAGE_INPUT_BASES:
            word = u32(data, offset + base + 4 * stage)
            for index in range(4):
                if ((word >> (8 * index)) & 0x0F) not in INPUT_REGISTERS:
                    return False
        for base in STAGE_OUTPUT_BASES:
            word = u32(data, offset + base + 4 * stage)
            if word >> 20:
                return False
            if (word & 0x0F) not in WRITE_REGISTERS or ((word >> 4) & 0x0F) not in WRITE_REGISTERS:
                return False
    return True


def scan(paths):
    programs = {}
    for path in paths:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for match in COUNT_PATTERN.finditer(data):
            offset = match.start() - COMBINER_COUNT_OFFSET
            if offset < 0:
                continue
            if not valid_program(data, offset):
                continue
            program = data[offset:offset + PROGRAM_SIZE]
            programs.setdefault(hashlib.sha1(program).hexdigest(), program)
    return programs


def find_vcvars():
    vswhere = pathlib.Path("C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe")
    if not vswhere.exists():
        return None
    result = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"],
        capture_output=True, text=True)
    root = pathlib.Path(result.stdout.strip())
    vcvars = root / "VC/Auxiliary/Build/vcvars32.bat"
    return vcvars if vcvars.exists() else None


def build_harness(checker):
    vcvars = find_vcvars()
    if vcvars is None:
        print("cannot find vcvars32.bat; build tools/scripts/ps_check.cpp manually")
        return False
    root = pathlib.Path(__file__).resolve().parents[2]
    script = root / "build/ps_check_build.bat"
    script.write_text(
        '@echo off\r\n'
        'call "%s" >nul\r\n'
        'cd /d "%s"\r\n'
        "cl /nologo /std:c++20 /EHsc /O2 /I src /Fe:%s /Fo:build\\ ^\r\n"
        "  tools\\scripts\\ps_check.cpp src\\platform\\gfx\\xps.cpp\r\n"
        % (vcvars, root, checker))
    return subprocess.run(["cmd", "/c", str(script)], cwd=root).returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--game", default="game", help="game directory (read only)")
    parser.add_argument("--out", default="assets/logs/psdef", help="program output directory")
    parser.add_argument("--checker", default="build/ps_check.exe", help="translator harness")
    parser.add_argument("--build", action="store_true", help="build the harness with MSVC first")
    args = parser.parse_args()

    checker = pathlib.Path(args.checker)
    if args.build:
        if not build_harness(checker):
            return 3
    if not checker.exists():
        print("harness missing: run with --build")
        return 2

    root = pathlib.Path(args.game)
    if not root.exists():
        raise SystemExit("game directory not found: %s" % root)
    programs = scan(p for p in root.rglob("*") if p.is_file())
    if not programs:
        print("no pixel combiner programs found")
        return 1

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.bin"):
        stale.unlink()

    dll, compile_fn = load_d3dcompile()
    failures = 0
    runs = 0

    def dims_variants(program):
        # EV-0208: DOT_* stages keep their program mode in 0x1E70 and the fetch
        # shape follows the bound texture, so compile every dimension branch a
        # program can see: derived, explicit 2D, and cube for the modes that
        # accept a cube map.
        modes = int.from_bytes(program[0xD8:0xDC], "little")
        cube = 0
        for stage in range(4):
            if (modes >> (5 * stage)) & 0x1F in (3, 12, 14):
                cube |= 1 << (2 * stage)
        return [None, 0, cube]

    for digest, program in sorted(programs.items()):
        path = out / ("ps_%s.bin" % digest[:8])
        path.write_bytes(program)
        args = []
        for dims in dims_variants(program):
            if dims is not None and dims in args:
                continue
            args.append(dims)
        for dims in args:
            command = [str(checker), str(path)]
            if dims is not None:
                command += ["FFFFFFFF", "0", "%X" % dims]
            runs += 1
            run = subprocess.run(command, capture_output=True)
            label = path.name + ("" if dims is None else " dims=%X" % dims)
            if run.returncode != 0:
                failures += 1
                print("FAIL translate %s: %s" % (label, run.stderr.decode(errors="replace").strip()))
                continue
            hr, message = compile_ps(compile_fn, run.stdout)
            if hr != 0:
                failures += 1
                print("FAIL compile %s: hr=%08X %s" % (label, hr, message.decode(errors="replace")))

    runtime = pathlib.Path(__file__).resolve().parents[2] / "assets/logs/psdump"
    if runtime.exists():
        dumps = {}
        for path in runtime.glob("*.bin"):
            data = path.read_bytes()
            dumps.setdefault(hashlib.sha1(data).hexdigest(), data)
        exact = near = 0
        for dump in dumps.values():
            diff = min(sum(a != b for a, b in zip(program, dump)) for program in programs.values())
            if diff == 0:
                exact += 1
            elif diff <= 8:
                # The loaded object carries the driver's per-bind adjustments.
                near += 1
        print("%d/%d runtime dumps match a static program exactly, %d more within 8 bytes, "
              "%d have no static twin" % (exact, len(dumps), near, len(dumps) - exact - near))

    print("%d/%d programs translate + compile (%d runs)" % (len(programs), len(programs), runs)
          if failures == 0 else "%d failures in %d runs" % (failures, runs))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
