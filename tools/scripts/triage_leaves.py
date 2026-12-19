#!/usr/bin/env python3
"""List untranslated functions that are leaves: no relative CALL inside their bytes.

A leaf has no callees, so a translation only has to reproduce the field arithmetic and
memory accesses; these are the cheapest byte-for-byte wins. The tool reads the XBE
directly (tools/scripts/xbe.py), scans each function range for `E8 rel32` / `E9 rel32`
whose target lies elsewhere (a tail jump to the CRT is still flagged separately), and
prints the candidates sorted by call_sites.

Usage:
  python tools/scripts/triage_leaves.py [--min-calls N] [--max-size N] [--limit N]
                                        [--calls-mask any|none]
Exit code 0 on success, 2 on bad arguments.
"""
import argparse
import csv
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import xbe as xbe_mod  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))


def translated_vas():
    done = set()
    folder = os.path.join(ROOT, "src", "recomp", "functions")
    for name in os.listdir(folder):
        if not name.endswith(".cpp"):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            text = f.read()
        for m in re.finditer(r"const Function k\w+\{[^;]*?0x([0-9a-fA-F]{8})u", text, re.S):
            done.add(int(m.group(1), 16))
    return done


def rel_targets(code, va):
    """Offsets of E8/E9 rel32 sites and their absolute targets."""
    out = []
    i = 0
    while i + 4 < len(code):
        if code[i] in (0xE8, 0xE9):
            rel = int.from_bytes(code[i + 1:i + 5], "little", signed=True)
            if -0x10000000 < rel < 0x10000000:
                out.append((i, code[i], va + i + 5 + rel))
        i += 1
    out2 = []
    for off, op, target in out:
        if va <= target < va + len(code):
            continue  # a local branch, not a call out
        out2.append((off, op, target))
    return out2


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xbe", default=os.path.join(ROOT, "game", "Default.xbe"))
    ap.add_argument("--csv", default=os.path.join(
        ROOT, "source_code", "02_ghidra", "ghidra_raw", "functions_sp.csv"))
    ap.add_argument("--min-calls", type=int, default=1)
    ap.add_argument("--max-size", type=int, default=400)
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--calls-mask", choices=("any", "none"), default="any",
                    help="filter on indirect_call_sites: any value or only zero")
    args = ap.parse_args()
    if args.limit <= 0 or args.max_size < 5 or args.min_calls < 0:
        ap.error("limit/max-size/min-calls out of range")

    image = xbe_mod.Xbe(args.xbe)
    done = translated_vas()
    rows = list(csv.DictReader(open(args.csv, encoding="utf-8-sig")))
    picked = []
    for r in rows:
        va = int(r["addr"], 16)
        size = int(r["size_bytes"])
        calls = int(r["call_sites"])
        indirect = int(r["indirect_call_sites"])
        if va in done or size < 5 or size > args.max_size or calls < args.min_calls:
            continue
        if args.calls_mask == "none" and indirect != 0:
            continue
        code = image.read_va(va, size)
        targets = rel_targets(code, va)
        if any(op == 0xE8 for _, op, _ in targets):
            continue
        tails = [t for _, op, t in targets if op == 0xE9]
        picked.append((calls, size, va, tails, r["name"]))
    picked.sort(key=lambda t: (-t[0], t[1]))
    print(f"{len(picked)} leaf candidates (no in-body CALL), showing {min(args.limit, len(picked))}")
    for calls, size, va, tails, name in picked[:args.limit]:
        tail = f" tail->{tails[0]:08X}" if tails else ""
        print(f"{va:08X} size={size:4} calls={calls:4}{tail} {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
