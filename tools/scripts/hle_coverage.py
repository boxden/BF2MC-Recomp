#!/usr/bin/env python3
"""Check Xbox kernel import coverage against the runtime HLE dispatch.

Reads the kernel thunk table of the XBE (the loader binds these ordinals) and
compares it with the two resolution tables:
  - function ordinals: ``case 0xNN:`` in src/runtime/kernel_hle_dispatch.cpp
  - data ordinals:     ``case 0xNN:`` in DataVa() (kernel_hle_guestdata.cpp)
Every imported ordinal that neither table covers is reported, so a newly used
kernel API fails the gate instead of stopping at runtime. A kind mismatch
(function resolved only through DataVa, or data through the dispatch) is
reported as well.

usage: python tools/scripts/hle_coverage.py [--xbe game/Default.xbe]
                                            [--dispatch src/runtime/kernel_hle_dispatch.cpp]
                                            [--guestdata src/runtime/kernel_hle_guestdata.cpp]
                                            [--json]

exit: 0 all imported ordinals resolved, 1 any missing/mismatched, 2 input error.
"""
import argparse
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from xbe import Xbe  # noqa: E402


def imported_ordinals(xbe):
    table = xbe.kernel_thunk_va
    if table == 0:
        raise ValueError("no kernel thunk table")
    ordinals = []
    va = table
    while True:
        off = xbe.va_to_off(va)
        if off is None:
            break
        raw = xbe.u32(off)
        if raw == 0:
            break
        ordinals.append(raw & 0x7FFFFFFF)
        va += 4
    return ordinals


def resolved_ordinals(path):
    pattern = re.compile(r"case\s+0x([0-9A-Fa-f]+)\s*:")
    return {int(m.group(1), 16) for m in pattern.finditer(path.read_text(encoding="utf-8"))}


def load_names(path):
    names = {}
    if not path.is_file():
        return names
    pattern = re.compile(
        r"\{\s*0x([0-9A-Fa-f]+)\s*,\s*\"([^\"]+)\"\s*,\s*KernelKind::(\w+)\s*\}")
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = pattern.search(line)
        if m:
            names[int(m.group(1), 16)] = (m.group(2), m.group(3).lower())
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xbe", default="game/Default.xbe")
    ap.add_argument("--dispatch", default="src/runtime/kernel_hle_dispatch.cpp")
    ap.add_argument("--guestdata", default="src/runtime/kernel_hle_guestdata.cpp")
    ap.add_argument("--names", default="src/runtime/kernel_names.inc")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        xbe = Xbe(args.xbe)
        used = imported_ordinals(xbe)
    except (OSError, ValueError) as exc:
        print(f"hle_coverage: {exc}", file=sys.stderr)
        return 2
    dispatch = pathlib.Path(args.dispatch)
    guestdata = pathlib.Path(args.guestdata)
    for path in (dispatch, guestdata):
        if not path.is_file():
            print(f"hle_coverage: {path} not found", file=sys.stderr)
            return 2
    functions = resolved_ordinals(dispatch)
    data = resolved_ordinals(guestdata)
    names = load_names(pathlib.Path(args.names))

    used_set = set(used)
    missing = sorted(used_set - functions - data)
    mismatched = []
    for ordinal in sorted(used_set & (functions | data)):
        expected = names.get(ordinal, ("", ""))[1]
        in_dispatch = ordinal in functions
        in_data = ordinal in data
        if expected == "data" and in_dispatch and not in_data:
            mismatched.append((ordinal, "data ordinal resolved only by dispatch"))
        elif expected == "fn" and in_data and not in_dispatch:
            mismatched.append((ordinal, "function ordinal resolved only by DataVa"))
    rows = [{"ordinal": o, "name": names.get(o, ("", ""))[0],
             "kind": names.get(o, ("", ""))[1]} for o in missing]
    if args.json:
        print(json.dumps({"imported": len(used_set),
                          "resolved": len(used_set & (functions | data)),
                          "missing": rows,
                          "mismatched": [{"ordinal": o, "reason": r}
                                         for o, r in mismatched]}, indent=2))
    else:
        for r in rows:
            print(f"UNRESOLVED 0x{r['ordinal']:02X} {r['name']} ({r['kind'] or 'unnamed'})")
        for ordinal, reason in mismatched:
            name = names.get(ordinal, ("", ""))[0]
            print(f"MISMATCH   0x{ordinal:02X} {name}: {reason}")
        print(f"{len(used_set)} kernel ordinal(s) imported, "
              f"{len(used_set & (functions | data))} resolved "
              f"({len(used_set & functions)} function, "
              f"{len(used_set & (data - functions))} data), "
              f"{len(missing)} unresolved, {len(mismatched)} mismatched")
    return 0 if not missing and not mismatched else 1


if __name__ == "__main__":
    sys.exit(main())
