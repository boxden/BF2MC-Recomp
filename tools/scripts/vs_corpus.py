#!/usr/bin/env python3
"""Validate every vertex program blob shipped with the game offline.

Scans the game files for NV2A vertex program blobs (header 0x2078 followed by
count FINAL-terminated tokens), extracts them, and runs build/vs_check.exe on
each: xvs::translate (the real translator) + D3DAssemble (d3dcompiler_47.dll).
No game process is involved.

usage: python tools/scripts/vs_corpus.py [--game DIR] [--out DIR]
                                         [--checker EXE] [--build] [--verbose]

exit: 0 all blobs translate + assemble, 1 any failure, 2 harness missing,
      3 build failed.
"""
import argparse
import hashlib
import pathlib
import struct
import subprocess
import sys

SIGNATURE = 0x2078


def validate(data, offset):
    if offset + 8 > len(data):
        return 0
    header = struct.unpack_from("<I", data, offset)[0]
    if (header & 0xFFFF) != SIGNATURE:
        return 0
    count = header >> 16
    if count < 1 or count > 512:
        return 0
    if offset + 4 + 16 * count > len(data):
        return 0
    writes_position = False
    for t in range(count):
        w = struct.unpack_from("<4I", data, offset + 4 + 16 * t)
        if ((w[1] >> 21) & 0xF) > 21 or ((w[1] >> 25) & 7) > 7:
            return 0
        types = ((w[2] >> 26) & 3, (w[2] >> 11) & 3, (w[3] >> 28) & 3)
        if any(tp > 3 for tp in types):
            return 0
        if (w[3] >> 11) & 1 and (w[3] >> 3) & 0xFF == 0 and (w[3] >> 12) & 0xF:
            writes_position = True
        final = w[3] & 1
        if t < count - 1 and final:
            return 0
        if t == count - 1 and not final:
            return 0
    return count if writes_position else 0


def scan(paths):
    blobs = {}
    for path in paths:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        i = data.find(b"\x78\x20")
        while i != -1:
            count = validate(data, i)
            if count:
                blob = data[i:i + 4 + 16 * count]
                digest = hashlib.sha1(blob).hexdigest()
                blobs.setdefault(digest, (count, blob))
            i = data.find(b"\x78\x20", i + 2)
    return blobs


def game_files(game_dir):
    root = pathlib.Path(game_dir)
    if not root.exists():
        raise SystemExit("game directory not found: %s" % root)
    return [p for p in root.rglob("*") if p.is_file()]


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
        print("cannot find vcvars32.bat; build tools/scripts/vs_check.cpp manually")
        return False
    root = pathlib.Path(__file__).resolve().parents[2]
    script = root / "build/vs_check_build.bat"
    script.write_text(
        '@echo off\r\n'
        'call "%s" >nul\r\n'
        'cd /d "%s"\r\n'
        "cl /nologo /std:c++20 /EHsc /O2 /I src /Fe:%s /Fo:build\\ ^\r\n"
        "  tools\\scripts\\vs_check.cpp src\\runtime\\hle\\xvs.cpp /link d3dcompiler.lib\r\n"
        % (vcvars, root, checker))
    return subprocess.run(["cmd", "/c", str(script)], cwd=root).returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--game", default="game", help="game directory (read only)")
    parser.add_argument("--out", default="assets/logs/vsblob", help="blob output directory")
    parser.add_argument("--checker", default="build/vs_check.exe", help="translator harness")
    parser.add_argument("--build", action="store_true", help="build the harness with MSVC first")
    parser.add_argument("--verbose", action="store_true", help="print every failing blob path")
    args = parser.parse_args()

    checker = pathlib.Path(args.checker)
    if args.build:
        if not build_harness(checker):
            return 3
    if not checker.exists():
        print("harness missing: run with --build")
        return 2

    blobs = scan(game_files(args.game))
    if not blobs:
        print("no vertex program blobs found")
        return 1

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.bin"):
        stale.unlink()

    failures = []
    total_tokens = 0
    for digest, (count, blob) in sorted(blobs.items(), key=lambda kv: (-kv[1][0], kv[0])):
        path = out / ("vs_%03d_%s.bin" % (count, digest[:8]))
        path.write_bytes(blob)
        total_tokens += count
        result = subprocess.run([str(checker), str(path)], capture_output=True, text=True)
        if result.returncode != 0:
            failures.append((path, result.stderr.strip()))

    for path, error in failures:
        print("FAIL %s\n  %s" % (path.name, error.replace("\n", "\n  ")))
    print("%d/%d blobs translate + assemble (%d tokens)"
          % (len(blobs) - len(failures), len(blobs), total_tokens))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
