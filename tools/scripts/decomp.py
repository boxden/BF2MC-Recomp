#!/usr/bin/env python3
"""Decompilation half of the recomp cycle (EV-0245).

Runs Ghidra headless over the read-only SP project and stores, per guest
function, a self-contained blob in source_code/02_ghidra/decomp/:

    <ghidra_name>.c         decompiled C
    <ghidra_name>.asm.txt   linear disassembly (capstone-equivalent listing)
    <ghidra_name>.meta.txt  name/entry/size/sha256 + the exact machine bytes

The meta bytes are the ground truth: the C++ reconstruction embeds the same
array and asserts its CRC-32 at compile time, and `recomp.py check` compares it
with game/Default.xbe byte for byte.

Usage:
  python tools/scripts/decomp.py fetch 0x107530 0xfd850
  python tools/scripts/decomp.py fetch --name cache 0x107530 --out build/blobs
  python tools/scripts/decomp.py list
  python tools/scripts/decomp.py show 0x107530

Environment:
  BF2MC_GHIDRA   Ghidra install root (default D:/PortableApps/ghidra_12.2_PUBLIC)
  BF2MC_PROJECT  Ghidra project directory (default tools/ghidra/project)
  BF2MC_PROGRAM  program name inside the project (default Default.xbe)
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DECOMP_DIR = ROOT / "source_code" / "02_ghidra" / "decomp"
GHIDRA = Path(os.environ.get("BF2MC_GHIDRA", r"D:/PortableApps/ghidra_12.2_PUBLIC"))
PROJECT = Path(os.environ.get("BF2MC_PROJECT", str(ROOT / "tools" / "ghidra" / "project")))
PROGRAM = os.environ.get("BF2MC_PROGRAM", "Default.xbe")


def blob_dir(out: str | None) -> Path:
    return Path(out) if out else DECOMP_DIR


def run_headless(addrs, out: Path, analysis: bool = False) -> int:
    headless = GHIDRA / "support" / "analyzeHeadless.bat"
    if not headless.exists():
        print(f"error: {headless} not found (set BF2MC_GHIDRA)", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["BF2MC_DECOMP_ADDRS"] = ",".join(f"0x{a:08x}" for a in addrs)
    env["BF2MC_BLOB_DIR"] = str(out)
    cmd = [
        str(headless), str(PROJECT), "bf2mc",
        "-process", PROGRAM,
        "-readOnly",
        "-scriptPath", str(ROOT / "tools" / "ghidra" / "scripts"),
        "-postScript", "FunctionBlob.java",
    ]
    if not analysis:
        cmd.insert(5, "-noanalysis")
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    for line in (proc.stdout or "").splitlines():
        if any(tag in line for tag in ("BLOB_", "ERROR", "FAIL")):
            print(line.strip())
    if proc.returncode != 0:
        print(proc.stderr[-2000:], file=sys.stderr)
    return proc.returncode


def read_meta(path: Path) -> dict:
    meta = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k] = v
    return meta


def iter_blobs(directory: Path):
    for meta_path in sorted(directory.glob("*.meta.txt")):
        yield meta_path, read_meta(meta_path)


def cmd_fetch(args) -> int:
    out = blob_dir(args.out)
    addrs = [int(a, 0) for a in args.addr]
    rc = run_headless(addrs, out)
    if rc != 0:
        return rc
    for meta_path, meta in iter_blobs(out):
        va = int(meta["entry"], 0)
        if va in addrs:
            print(f"{meta_path.stem.replace('.meta', ''):<28} va={meta['entry']} "
                  f"size={meta['size']:>5} sha256={meta['sha256'][:16]}…")
    return normalize_names(out, addrs)


def normalize_names(out: Path, addrs) -> int:
    """Name every blob `FUN_<va>`, whatever symbol the guest gave it.

    `FunctionBlob.java` names the blob after the procedure, which is `FUN_<va>` for the bodies
    Ghidra has no symbol for but a decorated C++ name for the ones that do:
    `0x000fd5f0` arrived as `??0COleUILinkInfo@@QAE@PAVCOleDocument@@@Z` and its files were
    named after the mangles. The consumer (`accel.blob_ready`) looks the listing up by address,
    so such a blob was never ready: every later fetch paid the JVM again and wrote a second
    copy. The symbol survives where it matters -- `name=` in the meta and the asm's own header.
    """
    renamed = 0
    for meta_path, meta in iter_blobs(out):
        va = int(meta["entry"], 0)
        if va not in addrs:
            continue
        stem = meta_path.name[: -len(".meta.txt")]
        target = f"FUN_{va:08x}"
        if stem == target or (out / f"{target}.meta.txt").exists():
            continue
        for suffix in (".meta.txt", ".asm.txt", ".c"):
            source = out / f"{stem}{suffix}"
            if source.exists():
                source.rename(out / f"{target}{suffix}")
        renamed += 1
    if renamed:
        print(f"renamed {renamed} blob(s) to FUN_<va>, the name the listing is looked up by")
    return 0


def cmd_list(args) -> int:
    out = blob_dir(args.out)
    rows = list(iter_blobs(out))
    if not rows:
        print(f"no blobs in {out}")
        return 0
    print(f"{'name':<32} {'va':>10} {'size':>6}  sha256")
    for meta_path, meta in rows:
        name = meta_path.name.replace(".meta.txt", "")
        print(f"{name:<32} {meta['entry']:>10} {meta['size']:>6}  {meta['sha256'][:32]}…")
    print(f"\n{len(rows)} blob(s) in {out}")
    return 0


def cmd_show(args) -> int:
    va = int(args.addr, 0)
    out = blob_dir(args.out)
    for meta_path, meta in iter_blobs(out):
        if int(meta["entry"], 0) == va:
            name = meta_path.name.replace(".meta.txt", "")
            for suffix in (".meta.txt", ".asm.txt", ".c"):
                p = out / f"{name}{suffix}"
                print(f"----- {p} -----")
                print(p.read_text(encoding="utf-8"))
            return 0
    print(f"no blob for {va:#x}; run `decomp.py fetch {va:#x}`", file=sys.stderr)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("fetch", help="decompile addresses into blobs")
    f.add_argument("addr", nargs="+")
    f.add_argument("--out", help="output directory (default source_code/02_ghidra/decomp)")
    f.set_defaults(func=cmd_fetch)

    l = sub.add_parser("list", help="list cached blobs")
    l.add_argument("--out")
    l.set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="print a cached blob")
    s.add_argument("addr")
    s.add_argument("--out")
    s.set_defaults(func=cmd_show)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
