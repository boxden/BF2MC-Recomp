#!/usr/bin/env python3
r"""Node-name hashes and the SP front-end node graph.

Engine evidence (Default.xbe, source_code/02_ghidra/decomp/apt_sp.c):
  * `FUN_000fcab0` @ 0x000FCAB0 — string hash used as the UI node/command ID:
        h = 0x12d39be
        while (*s) h = h * 0x1F ^ ord(*s), s += 1
        return (h >> 16) ^ (h << 16)          # 32-bit, rol-16 of the low word
  * `FUN_001c76c0` @ 0x001C76C0 — `currentNode->id == hash`, with the current
    node singleton in `DAT_0042fa20` (+4 = active flag, +8 = node id).
  * `FUN_001dae40` @ 0x001DAE40 — hashes a script command name and returns the
    numeric command index consumed by the dispatcher `FUN_001dc460` @ 0x001DC460.

Graph source: `border\Menus\fe_last.txt` (EV-0049), extracted by `tools/scripts/cat.py`.

Usage:
    python tools/scripts/apt_hash.py nodes            # node id/name/screen table
    python tools/scripts/apt_hash.py hash <name>...   # engine hash of a name
    python tools/scripts/apt_hash.py crack <hextoken>...  # reverse hashes against a corpus
"""
from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FE_GRAPH = ROOT / "assets/iso_archives/Data4/border/Menus/fe_last.txt"
STRINGS = ROOT / "source_code/02_ghidra/ghidra_raw/strings_sp.txt"

SEED = 0x12D39BE
MASK = 0xFFFFFFFF


def engine_hash(name: str) -> int:
    h = SEED
    for byte in name.encode("latin-1", "replace"):
        if byte == 0:
            break
        h = ((h * 0x1F) ^ byte) & MASK
    return ((h >> 16) | (h << 16)) & MASK


def parse_graph(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    nodes, cur = [], None
    for line in text.splitlines():
        m = re.match(r"\[(\w+)\]\s*(.*)", line.strip())
        if not m:
            continue
        tag, rest = m.group(1), m.group(2).strip().strip('"')
        if tag == "NODEID":
            cur = {"id": len(nodes), "name": rest, "parent": "", "option": None,
                   "screen": "", "popup": False}
            nodes.append(cur)
        elif cur is not None:
            if tag == "PARENT":
                cur["parent"] = rest
            elif tag == "OPTION":
                cur["option"] = rest
            elif tag == "SCREEN":
                cur["screen"] = rest
            elif tag == "POPUP":
                cur["popup"] = True
            elif tag == "NODE_END":
                cur = None
    return nodes


def corpus() -> list[str]:
    names = [n["name"] for n in parse_graph(FE_GRAPH)] if FE_GRAPH.exists() else []
    if STRINGS.exists():
        for line in STRINGS.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and len(parts[1]) <= 48:
                names.append(parts[1])
    return names


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=["nodes", "hash", "crack"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--graph", default=str(FE_GRAPH))
    a = ap.parse_args()

    if a.mode == "nodes":
        nodes = parse_graph(Path(a.graph))
        for n in nodes:
            print(f"{engine_hash(n['name']):08x}  {n['name']:38} parent={n['parent']:34}"
                  f" opt={n['option']}{' POPUP' if n['popup'] else ''}  {n['screen']}")
        print(f"\n{len(nodes)} nodes", file=sys.stderr)
        return 0
    if a.mode == "hash":
        for name in a.args:
            print(f"{engine_hash(name):08x}  {name}")
        return 0
    want = {int(t, 16) for t in a.args}
    for name in corpus():
        h = engine_hash(name)
        if h in want:
            print(f"{h:08x}  {name}")
            want.discard(h)
    for h in sorted(want):
        print(f"{h:08x}  <unknown>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
