#!/usr/bin/env python3
"""Summarise the BF2MC game-state FSM from a play log.

Reads `[mission] gamestate -> <state> (<name>) obj=<va>` transitions emitted by
mission::ProbeState. New builds append `held=<ms>` (time the previous state was
current); for older logs the duration is derived from the `[t=<ms>]` stamp.

Exit codes: 0 = parsed, 1 = no transitions found / bad input, 2 = usage error.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import OrderedDict

GAMESTATE_RE = re.compile(
    r"\[mission\] gamestate -> (?P<state>\d+) \((?P<name>[^)]*)\)"
    r"(?: obj=(?P<obj>[0-9A-Fa-f]+))?"
)
TIME_RE = re.compile(r"\[t=(?P<ms>\d+)ms\]")
HELD_RE = re.compile(r"held=(?P<held>\d+)ms")


def parse(path: str) -> list[dict]:
    rows: list[dict] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, 1):
            match = GAMESTATE_RE.search(line)
            if not match:
                continue
            t = TIME_RE.search(line)
            h = HELD_RE.search(line)
            rows.append(
                {
                    "line": line_no,
                    "t": int(t.group("ms")) if t else None,
                    "state": int(match.group("state")),
                    "name": match.group("name"),
                    "obj": match.group("obj"),
                    "held": int(h.group("held")) if h else None,
                }
            )
    # Older logs lack held=; use the delta between successive transition stamps.
    prev_t = None
    for row in rows:
        if row["held"] is None and row["t"] is not None and prev_t is not None:
            row["held"] = row["t"] - prev_t
        if row["t"] is not None:
            prev_t = row["t"]
    return rows


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Summarise FSM state transitions and per-state hold time.",
        epilog="Read-only: prints a table, never writes the log.",
    )
    ap.add_argument("logs", nargs="+", help="play log file(s)")
    ap.add_argument(
        "--stall-ms",
        type=int,
        default=5000,
        help="flag transitions held at least this long (default: 5000)",
    )
    ap.add_argument(
        "--no-transitions", action="store_true", help="only print the per-state summary"
    )
    args = ap.parse_args(argv)

    total = 0
    for path in args.logs:
        try:
            rows = parse(path)
        except OSError as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            continue
        if not rows:
            print(f"{path}: no [mission] gamestate transitions", file=sys.stderr)
            continue
        total += len(rows)
        print(f"== {path} ({len(rows)} transitions)")
        # `held=` on transition i is the time the previous state was current, so
        # build intervals [enter_i, enter_{i+1}) and attribute them to state i.
        intervals: list[dict] = []
        for i, r in enumerate(rows):
            duration = None
            if i + 1 < len(rows):
                nxt = rows[i + 1]
                if nxt["held"] is not None:
                    duration = nxt["held"]
                elif r["t"] is not None and nxt["t"] is not None:
                    duration = nxt["t"] - r["t"]
            intervals.append({**r, "duration": duration})
        if not args.no_transitions:
            print(f"{'enter_ms':>9}  {'st':>3}  {'name':<14} {'for_ms':>9}  obj")
            for r in intervals:
                t = "-" if r["t"] is None else str(r["t"])
                dur = "-" if r["duration"] is None else str(r["duration"])
                flag = ""
                if r["duration"] is not None and r["duration"] >= args.stall_ms:
                    flag = "  <-- stall"
                print(f"{t:>9}  {r['state']:>3}  {r['name']:<14} {dur:>9}  {r['obj'] or '-'}{flag}")
        summary: "OrderedDict[tuple[int, str], dict]" = OrderedDict()
        for r in intervals:
            key = (r["state"], r["name"])
            entry = summary.setdefault(key, {"visits": 0, "total": 0, "max": 0})
            entry["visits"] += 1
            if r["duration"] is not None:
                entry["total"] += r["duration"]
                entry["max"] = max(entry["max"], r["duration"])
        print(f"{'st':>3}  {'name':<14} {'visits':>6} {'total_ms':>9} {'max_ms':>8}")
        for (state, name), entry in summary.items():
            print(
                f"{state:>3}  {name:<14} {entry['visits']:>6}"
                f" {entry['total']:>9} {entry['max']:>8}"
            )
        print()
    return 0 if total else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
