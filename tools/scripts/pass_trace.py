#!/usr/bin/env python3
"""Summarize BF2MC_PASS_TRACE=1 dumps from a runtime log.

Each dump starts with `[pass] frame=N draws=D seq=S uniq=U total=T` followed by
one line per ordered pass transition:
    #NN tgt=TTTTTTTT/WxH ps=PPPPPPPP vs=VVVVVVVV gpu|sw  xK
`xK` is the number of draws with that key in the traced frame; a key repeats in
the sequence when the guest alternates passes, so sum unique keys (== total),
not sequence lines.
"""
import argparse
import re
import sys

HEADER = re.compile(
    r"\[pass\] frame=(\d+) draws=(\d+) seq=(\d+) uniq=(\d+)(?: total=(\d+))?")
ENTRY = re.compile(
    r"\s+#\d+ tgt=([0-9A-F]+)/(\d+)x(\d+) ps=([0-9A-F]+) vs=([0-9A-F]+) (gpu|sw)\s+x(\d+)")


def parse(path):
    dumps = []
    current = None
    for line in open(path, encoding="utf-8", errors="replace"):
        m = HEADER.search(line)
        if m:
            current = {
                "frame": int(m.group(1)),
                "draws": int(m.group(2)),
                "seq": int(m.group(3)),
                "uniq": int(m.group(4)),
                "total": int(m.group(5)) if m.group(5) else None,
                "keys": {},
                "order": [],
            }
            dumps.append(current)
            continue
        m = ENTRY.match(line)
        if m and current is not None:
            key = (m.group(1), int(m.group(2)), int(m.group(3)),
                   m.group(4), m.group(5), m.group(6))
            current["keys"][key] = int(m.group(7))
            current["order"].append(key)
    return dumps


def show(dump, limit, show_seq):
    total = dump["total"]
    if total is None:
        total = sum(dump["keys"].values())
    print(f'frame={dump["frame"]} draws={dump["draws"]} seq={dump["seq"]} '
          f'uniq={dump["uniq"]} total={total}')
    rows = sorted(dump["keys"].items(), key=lambda kv: (kv[0][0], kv[0][3], kv[0][4]))
    if limit:
        rows = rows[:limit]
    for (tgt, w, h, ps, vs, kind), count in rows:
        print(f"  tgt={tgt}/{w}x{h} ps={ps} vs={vs} {kind} x{count}")
    if show_seq:
        print("  order:", " -> ".join(
            f"{t}/{k}" for t, _, _, _, _, k in dump["order"][:show_seq]))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", help="runtime log with BF2MC_PASS_TRACE=1 dumps")
    parser.add_argument("--frame", type=int, help="only this frame number")
    parser.add_argument("--last", action="store_true", help="only the last dump")
    parser.add_argument("--limit", type=int, default=0,
                        help="max keys per dump (0 = all)")
    parser.add_argument("--order", type=int, default=0, metavar="N",
                        help="also print the first N sequence entries")
    args = parser.parse_args()

    dumps = parse(args.log)
    if not dumps:
        print("no [pass] dumps found", file=sys.stderr)
        return 1
    if args.frame is not None:
        dumps = [d for d in dumps if d["frame"] == args.frame]
        if not dumps:
            print(f"frame {args.frame} not found", file=sys.stderr)
            return 1
    if args.last:
        dumps = dumps[-1:]
    for dump in dumps:
        show(dump, args.limit, args.order)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
