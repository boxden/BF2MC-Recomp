#!/usr/bin/env python3
"""Compile the Vulkan shader sources and embed them into blit_spv.h.

Usage:
  build_shaders.py [--glslang PATH]

glslang is resolved from --glslang, the GLSLANG environment variable, PATH,
or tools/scratch/glslang/bin/{glslangValidator,glslang}.exe. The checked-in
.blit_spv.h is regenerated with tools/scripts/spirv_header.py.
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHADERS = ROOT / "src" / "platform" / "gfx" / "shaders"
HEADER = SHADERS / "blit_spv.h"
MODULES = [("BlitVert", "blit.vert"), ("BlitFrag", "blit.frag")]


def find_glslang(explicit: str | None) -> str | None:
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("GLSLANG"):
        candidates.append(os.environ["GLSLANG"])
    for name in ("glslangValidator", "glslang"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for name in ("glslangValidator.exe", "glslang.exe"):
        local = ROOT / "tools" / "scratch" / "glslang" / "bin" / name
        if local.exists():
            candidates.append(str(local))
    return candidates[0] if candidates else None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--glslang", help="path to glslangValidator/glslang")
    args = parser.parse_args(argv)
    tool = find_glslang(args.glslang)
    if tool is None:
        print("glslang not found; pass --glslang or set GLSLANG", file=sys.stderr)
        return 1

    embedded = []
    for name, source in MODULES:
        src = SHADERS / source
        out = src.with_suffix(src.suffix + ".spv")
        cmd = [tool, "-V", "--target-env", "vulkan1.3", "-o", str(out), str(src)]
        print(" ".join(cmd))
        result = subprocess.run(cmd)
        if result.returncode != 0:
            print(f"shader compile failed: {source}", file=sys.stderr)
            return result.returncode
        embedded.append(f"{name}={out}")

    cmd = [sys.executable, str(ROOT / "tools" / "scripts" / "spirv_header.py"),
           str(HEADER), *embedded]
    print(" ".join(cmd))
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
