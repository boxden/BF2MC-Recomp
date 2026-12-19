#!/usr/bin/env python3
"""Regenerates the code-map exports from the read-only Ghidra project (EV-0017).

Runs `ExportMaps.java` headless and writes into
`source_code/02_ghidra/ghidra_raw/`: `functions_<tag>.csv` (per-function size,
instruction count, call-site counts), `calls_<tag>.csv` (direct call graph),
`hot_callees`, `thunks`, `sections`, `libcalls`.

`call_sites` is the number of call instructions inside the function's body
(direct and indirect), so `call_sites == 0` is exactly a leaf; `caller_sites` is
the number of distinct functions that call it.

Environment:
  BF2MC_GHIDRA   Ghidra install root (default D:/PortableApps/ghidra_12.2_PUBLIC)
  BF2MC_PROJECT  Ghidra project directory (default tools/ghidra/project)
  BF2MC_PROGRAM  program name inside the project (default Default.xbe)

Usage:
  python tools/scripts/maps.py
  python tools/scripts/maps.py --tag mp --out source_code/02_ghidra/ghidra_raw
  python tools/scripts/maps.py --analysis      # let Ghidra re-analyze first
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GHIDRA = Path(os.environ.get("BF2MC_GHIDRA", r"D:/PortableApps/ghidra_12.2_PUBLIC"))
PROJECT = Path(os.environ.get("BF2MC_PROJECT", str(ROOT / "tools" / "ghidra" / "project")))
PROGRAM = os.environ.get("BF2MC_PROGRAM", "Default.xbe")
DEFAULT_OUT = ROOT / "source_code" / "02_ghidra" / "ghidra_raw"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="output directory for the CSVs")
    ap.add_argument("--tag", default="sp", help="file suffix, e.g. sp or mp")
    ap.add_argument("--analysis", action="store_true", help="run Ghidra analysis first")
    args = ap.parse_args()

    headless = GHIDRA / "support" / "analyzeHeadless.bat"
    if not headless.exists():
        print(f"error: {headless} not found (set BF2MC_GHIDRA)", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["BF2MC_OUT"] = str(out)
    env["BF2MC_TAG"] = args.tag
    cmd = [
        str(headless), str(PROJECT), "bf2mc",
        "-process", PROGRAM,
        "-readOnly",
        "-scriptPath", str(ROOT / "tools" / "ghidra" / "scripts"),
        "-postScript", "ExportMaps.java",
    ]
    if not args.analysis:
        cmd.insert(5, "-noanalysis")

    print(f"running ExportMaps.java -> {out} (tag={args.tag})")
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    for line in (proc.stdout or "").splitlines():
        if any(tag in line for tag in ("functions:", "edges:", "ERROR", "FAIL")):
            print(line.strip())
    if proc.returncode != 0:
        print((proc.stderr or "")[-2000:], file=sys.stderr)
        print(f"error: analyzeHeadless exited {proc.returncode}", file=sys.stderr)
        return proc.returncode
    print(f"wrote functions_{args.tag}.csv, calls_{args.tag}.csv and the rest in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
