#!/usr/bin/env python3
"""Find loader code for a resource string in an XBE (reference scan + disasm).

XBE images expose no usable relocation table to the host, so a reference to a
string/structure is found by scanning the loaded image for the 4-byte
little-endian guest VA of that string.  Disassembly around a hit uses capstone.

Read-only: never writes into the image.

Usage:
  python tools/scripts/xref.py game/Default.xbe --grep "\\.lnd"          # locate strings
  python tools/scripts/xref.py game/Default.xbe --grep RXIM --only .rdata
  python tools/scripts/xref.py game/Default.xbe 0x3fa028 --ctx 20       # who references it
"""
import argparse
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from xbe import Xbe  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except ImportError:  # pragma: no cover
    Cs = None

EXECUTABLE = 0x4


def find_strings(xbe, needle, only=None, max_count=60, min_len=4):
    pat = re.compile(needle)
    hits = []
    for va, text in xbe.strings(min_len=min_len, sections=only):
        if pat.search(text):
            sec = xbe.section_for_va(va)["name"]
            hits.append((va, sec, text))
            if len(hits) >= max_count:
                break
    return hits


def find_refs(xbe, target_va, only=None):
    pattern = struct.pack("<I", target_va)
    refs = []
    for s in xbe.sections:
        if only and s["name"] not in only:
            continue
        blob = xbe.data[s["file_offset"]:s["file_offset"] + s["file_size"]]
        pos = blob.find(pattern)
        while pos >= 0:
            refs.append((s["va"] + pos, s["name"], bool(s["flags"] & EXECUTABLE)))
            pos = blob.find(pattern, pos + 1)
    return refs


def disasm(xbe, va, before, after):
    if Cs is None:
        return ["capstone not installed"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    start = va - before
    try:
        blob = xbe.read_va(start, before + after)
    except Exception as exc:
        return [f"read_va failed: {exc}"]
    lines = []
    for ins in md.disasm(blob, start):
        mark = " <== " if ins.address <= va < ins.address + ins.size else "     "
        lines.append(f"{mark}{ins.address:08x}  {ins.mnemonic:7s} {ins.op_str}")
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("xbe")
    ap.add_argument("targets", nargs="*", help="guest VA(s) to find references for (0x...)")
    ap.add_argument("--grep", help="regex to locate strings in the image (case-sensitive)")
    ap.add_argument("--only", action="append", help="restrict to section name (repeatable)")
    ap.add_argument("--ctx", type=int, default=16, help="disasm window in bytes each side")
    ap.add_argument("--max", type=int, default=60)
    ap.add_argument("--no-disasm", action="store_true")
    args = ap.parse_args(argv)

    xbe = Xbe(args.xbe)
    print(f"# {args.xbe}: base {xbe.base:#x} image {xbe.size_image:#x} sections {len(xbe.sections)}")

    if args.grep:
        hits = find_strings(xbe, args.grep, args.only, args.max)
        for va, sec, text in hits:
            print(f"str {va:08x} [{sec:9s}] {text!r}")
        print(f"# {len(hits)} match(es)")
        return 0

    for raw in args.targets:
        target = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
        refs = find_refs(xbe, target, args.only)
        print(f"\n== refs to {target:08x}: {len(refs)} occurrence(s)")
        for va, sec, is_code in refs:
            print(f"  {va:08x} [{sec:9s}] {'CODE' if is_code else 'data'}")
        if args.no_disasm:
            continue
        for va, sec, is_code in refs:
            if not is_code:
                continue
            print(f"  --- context at {va:08x} ---")
            for line in disasm(xbe, va, args.ctx, args.ctx):
                print("    " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
