#!/usr/bin/env python3
"""Attribute guest log lines to the FSM state active at that moment.

Reads one or more bf2mc_recomp logs (read-only), tracks the last
"[mission] gamestate -> N" marker, and prints the lines matching a
substring for a chosen state. --diff compares two logs and prints
set differences of normalized lines.

Exit codes: 0 ok, 1 no matching lines, 2 usage/read error.
"""
import argparse
import re
import sys

STATE_RE = re.compile(r"gamestate -> (\d+)")


def load(path, state, needle):
    entries = []
    current = None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = STATE_RE.search(line)
                if match:
                    current = int(match.group(1))
                    continue
                if current == state and needle in line:
                    entries.append(normalize(line))
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(2)
    return entries


def normalize(line):
    line = re.sub(r"\[t=\d+ms\]", "", line)
    line = re.sub(r"handle=[0-9A-F]+", "handle=*", line)
    return line.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=int, required=True)
    parser.add_argument("--match", default="", help="substring filter")
    parser.add_argument("--diff", action="store_true", help="diff the two logs")
    parser.add_argument("logs", nargs="+")
    args = parser.parse_args()
    if args.diff and len(args.logs) != 2:
        parser.error("--diff needs exactly two logs")

    results = [load(path, args.state, args.match) for path in args.logs]
    if not args.diff:
        for path, entries in zip(args.logs, results):
            print(f"== {path}: {len(entries)} line(s) in state {args.state}")
            for entry in entries:
                print(entry)
        return 0 if any(results) else 1

    left, right = (set(items) for items in results)
    print(f"== only in {args.logs[0]} ({len(left - right)})")
    for entry in sorted(left - right):
        print(entry)
    print(f"== only in {args.logs[1]} ({len(right - left)})")
    for entry in sorted(right - left):
        print(entry)
    print(f"== common {len(left & right)}")
    return 0 if left or right else 1


if __name__ == "__main__":
    sys.exit(main())
