"""Histogram of the untranslated pool: what is left, and in what shape.

`accel.py census` groups the pool by skeleton but only prints groups of 40 or more,
which answers "which family is next" and says nothing about the long tail. The tail is
where the remaining work actually is, so this walks *every* untranslated body and
reports how the pool is distributed:

* how many bodies sit in skeleton groups of >=40, 10..39, 4..9 and 1..3 (family lanes
  scale with the first bucket only);
* the size and call-count histogram of the whole tail (a leaf emitter covers the left
  side of that histogram, nothing else does);
* the structural refusals (`indirect-jmp`, `jump-table`, `fs:[`, x87, `loop`/`rep`),
  counted once per body, mutually exclusive in this order;
* for the largest fully-simple bucket, the skeleton itself, so a writer can be aimed.

Everything is decoded from `game/Default.xbe` (read-only) and the committed code map,
so the numbers are reproducible; nothing is written except with `--write`.

    python tools/scripts/poolsurvey.py
    python tools/scripts/poolsurvey.py --buckets      # skeleton histograms
    python tools/scripts/poolsurvey.py --write        # assets/logs/poolsurvey.md
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cycle
import decodecache
import xbe as X

MANIFEST = re.compile(r"// RC-MANIFEST: name=(\S+) va=0x([0-9a-fA-F]+) size=(\d+) ev=(\S+)")
HEX = re.compile(r"0x[0-9a-f]+")

X87 = {"fadd", "faddp", "fchs", "fdiv", "fdivp", "fdivr", "fild", "fistp", "fisttp",
       "fld", "fld1", "fldz", "fmul", "fmulp", "fstp", "fsub", "fsubp", "fsubr"}
REP = {"rep", "repe", "repne", "repnz", "repz", "loop", "loope", "loopne", "loopnz"}
TAIL = {"jmp", "call", "ret"}


def translated() -> dict[int, str]:
    out: dict[int, str] = {}
    for path in Path("src/recomp/functions").glob("*.cpp"):
        for match in MANIFEST.finditer(path.read_text(encoding="utf-8", errors="ignore")):
            out[int(match.group(2), 16)] = match.group(4)
    return out


def skeleton(ins: list) -> tuple[str, ...]:
    if len(ins) > 60:
        return tuple(i.mnemonic for i in ins)
    return tuple(f"{i.mnemonic} {HEX.sub('?', i.op_str)}" for i in ins)


def refusal(ins: list, indirect: int) -> str | None:
    if any("fs:" in i.op_str or "gs:" in i.op_str for i in ins):
        return "teb"
    if indirect:
        return "indirect"
    if any(i.mnemonic in X87 for i in ins):
        return "x87"
    if any(i.mnemonic in REP or "rep " in i.op_str for i in ins):
        return "rep"
    return None


def peel(ins: list) -> list:
    """The body without its frame: push ebp / mov ebp,esp / sub esp,N / leave / pop / ret."""
    body = list(ins)
    drop = {"ret", "leave"}
    while body and (body[-1].mnemonic in drop
                    or (body[-1].mnemonic == "pop" and body[-1].op_str == "ebp")):
        body.pop()
    while body and (body[0].mnemonic == "nop"
                    or (body[0].mnemonic == "push" and body[0].op_str == "ebp")
                    or (body[0].mnemonic == "mov" and body[0].op_str.replace(" ", "")
                        == "ebp,esp")
                    or (body[0].mnemonic == "sub" and body[0].op_str.startswith("esp, "))):
        body.pop(0)
    return body


def classify(ins: list) -> tuple[str, str]:
    """(class, skeleton leaf) of one body, from its instructions alone."""
    body = peel(ins)
    if not body:
        return "empty", ""
    mnemonics = [i.mnemonic for i in body]
    call = "call" in mnemonics
    branch = any(m.startswith("j") and m != "jmp" for m in mnemonics) or "jmp" in mnemonics
    reads = any("[0x" in i.op_str.split(", ", 1)[1] for i in body if ", " in i.op_str)
    writes = any("[0x" in i.op_str.split(", ", 1)[0] and
                 i.op_str.split(", ", 1)[0].rstrip().endswith("]") for i in body)
    computed = any("[" in i.op_str and not re.match(r"^\[0x[0-9a-f]{8}\]", i.op_str)
                   and "[0x" not in i.op_str for i in body)
    stack = any("esp" in i.op_str or "ebp" in i.op_str for i in body)
    if call and branch:
        name = "call+branch"
    elif call:
        name = "call"
    elif branch:
        name = "branch"
    elif computed:
        name = "computed"
    elif writes and reads:
        name = "get+set"
    elif writes:
        name = "set"
    elif reads:
        name = "get"
    elif stack:
        name = "stack"
    else:
        name = "pure"
    leaf = " ".join(mnemonics)
    return name, leaf


def survey() -> dict:
    image = X.Xbe(str(cycle.XBE))
    rows = {int(r["addr"], 0): int(r["size_bytes"])
            for r in cycle.read_csv(cycle.FUNCS_CSV)}
    done = translated()
    pool = {va: size for va, size in rows.items() if va not in done}

    groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
    refusals: Counter[str] = Counter()
    sizes: Counter[int] = Counter()
    calls: Counter[int] = Counter()
    leaves: Counter[int] = Counter()          # size bucket of clean leaf bodies
    clean: list[tuple[int, int]] = []         # (size, va) of bodies no rule refuses
    undecoded: list[int] = []
    shapes: dict[str, Counter] = defaultdict(Counter)   # class -> skeleton -> bodies
    shape_size: dict[str, int] = defaultdict(int)       # class -> bodies

    for va, size in pool.items():
        off = image.va_to_off(va)
        raw = bytes(image.data[off:off + size])
        ins = decodecache.text(va, raw)
        if not ins:
            undecoded.append(va)
            continue
        groups[skeleton(ins)].append(va)
        indirect = sum(1 for i in ins
                       if i.mnemonic in ("call", "jmp") and "[" in i.op_str)
        why = refusal(ins, indirect)
        buckets = (0, 16, 24, 32, 48, 64, 96, 128, 192, 256, 10 ** 9)
        sizes[next(b for b in buckets[1:] if size <= b)] += 1
        calls[min(sum(1 for i in ins if i.mnemonic == "call"), 8)] += 1
        if why:
            refusals[why] += 1
            continue
        clean.append((size, va))
        name, leaf = classify(ins)
        shapes[name][leaf] += 1
        shape_size[name] += 1
        if not any(i.mnemonic == "call" for i in ins):
            leaves[next(b for b in buckets[1:] if size <= b)] += 1

    return {
        "pool": pool, "done": len(done), "rows": len(rows), "groups": groups,
        "refusals": refusals, "sizes": sizes, "calls": calls, "leaves": leaves,
        "clean": clean, "undecoded": undecoded, "shapes": shapes,
        "shape_size": shape_size,
    }


def lines_for(data: dict, buckets: bool) -> list[str]:
    groups, pool = data["groups"], data["pool"]
    bands = Counter()
    for members in groups.values():
        count = len(members)
        bands["40+" if count >= 40 else "10-39" if count >= 10
              else "4-9" if count >= 4 else "1-3"] += count
    out = [
        "# Untranslated pool survey",
        "",
        f"{len(pool)} untranslated bodies out of {data['rows']} mapped "
        f"({data['done']} translated).",
        "",
        "## Where the bodies live (bodies, by skeleton group size)",
        "",
        "| group size | bodies | share |",
        "|---|---:|---:|",
    ]
    for band in ("40+", "10-39", "4-9", "1-3"):
        share = 100.0 * bands[band] / len(pool) if pool else 0.0
        out.append(f"| {band} | {bands[band]} | {share:.1f} % |")
    out += ["", "## Structural refusals (bodies)", "",
            f"| rule | bodies |", "|---|---:|"]
    for why, count in data["refusals"].most_common():
        out.append(f"| {why} | {count} |")
    out += [f"| none (candidate) | {len(data['clean'])} |"]
    if data["undecoded"]:
        out.append(f"| undecoded | {len(data['undecoded'])} |")
    out += ["", "## Candidate bodies by size (no refusal)", "",
            "| <= size | bodies |", "|---|---:|"]
    for size, count in sorted(data["sizes"].items()):
        if size > 4096:
            continue
        out.append(f"| {size} | {count} |")
    out += ["", "## Calls per body (whole pool, capped at 8)", "",
            "| calls | bodies |", "|---|---:|"]
    for count, bodies in sorted(data["calls"].items()):
        out.append(f"| {count} | {bodies} |")
    out += ["", "## Clean leaf bodies by size (no call at all)", "",
            "| <= size | bodies |", "|---|---:|"]
    for size, count in sorted(data["leaves"].items()):
        out.append(f"| {size} | {count} |")
    shapes = data["shapes"]
    if shapes:
        out += ["", "## Candidate bodies by shape class", "",
                "A class says what the body touches: `get`/`set` absolute globals, `computed`",
                "memory through a pointer, `branch`, `call`. `skeletons` is the number of",
                "distinct mnemonic sequences in the class; `in >=5` counts the bodies whose",
                "skeleton has at least five members, i.e. the part a pattern library can cover",
                "one writer at a time.", "",
                "| class | bodies | skeletons | in >=5 | in 2-4 | alone |",
                "|---|---:|---:|---:|---:|---:|"]
        for name, count in sorted(shapes.items(), key=lambda kv: -data["shape_size"][kv[0]]):
            members = shapes[name]
            big = sum(n for n in members.values() if n >= 5)
            mid = sum(n for n in members.values() if 2 <= n < 5)
            alone = sum(n for n in members.values() if n == 1)
            out.append(f"| {name} | {data['shape_size'][name]} | {len(members)} | "
                       f"{big} | {mid} | {alone} |")
        out += ["", "## The largest single-shape patterns", "",
                "| class | bodies | mnemonics |", "|---|---:|---|"]
        flat = [(n, name, leaf) for name, members in shapes.items()
                for leaf, n in members.items()]
        for n, name, leaf in sorted(flat, reverse=True)[:20]:
            out.append(f"| {name} | {n} | `{leaf[:88]}` |")
    if buckets:
        out += ["", "## Largest skeleton groups", "",
                "| bodies | first VA | skeleton (first 3 instructions) |", "|---|---|---|"]
        ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))[:25]
        for key, members in ranked:
            head = " ; ".join(key[:3]).replace("|", "\\|")[:88]
            out.append(f"| {len(members)} | `0x{min(members):08x}` | `{head}` |")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--buckets", action="store_true",
                        help="also print the 25 largest skeleton groups")
    parser.add_argument("--write", action="store_true",
                        help="write assets/logs/poolsurvey.md")
    args = parser.parse_args()

    data = survey()
    lines = lines_for(data, args.buckets)
    text = "\n".join(lines)
    print(text)
    if args.write:
        out = Path("assets/logs/poolsurvey.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        cycle.retrying_write(out, text + "\n")
        print(f"\n[poolsurvey] wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
