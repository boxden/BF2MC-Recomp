"""How much of the long tail folds into one shape once registers and constants vary.

`accel.py census` groups the pool by the exact instruction text, and `poolsurvey.py` showed
what that grouping implies: 74.9% of the untranslated bodies sit in groups of one to three,
so a family lane keyed on the exact text can never reach them. But the exact text keeps the
register allocation, the displacement and the immediate of every body, and those are exactly
the parts a generator varies. This tool measures the looser question: how many bodies share a
shape once registers, displacements and immediates are folded into their *kind*?

Two keys are reported, both computed after the frame is peeled:

* ``tight``  - mnemonic plus operand kinds, displacements and immediates folded, but ``esp``
  and ``ebp`` still told apart from the general registers (a body that touches its own frame
  translates differently from one that does not);
* ``loose``  - the same, except that a memory operand loses its base register entirely, so
  ``[eax+4]`` and ``[ecx+8]`` become one kind. A family that folds this far needs the
  generator to carry the base register as a parameter, which is what the existing lanes do.

The number that matters is the last table: of the bodies whose exact skeleton is a group of
one to three, how many land in a folded group of four or more. Nothing is written except
with ``--write``.

    python tools/scripts/tailfold.py
    python tools/scripts/tailfold.py --top 40
    python tools/scripts/tailfold.py --write        # assets/logs/tailfold.md
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import decodecache
import poolsurvey
import workers

M32 = re.compile(r"^\[([^\]]*)\]$")

_IMAGE = None


def _image():
    """The mapped image, opened once per process: a worker cannot receive it through a pipe."""
    global _IMAGE
    if _IMAGE is None:
        _IMAGE = poolsurvey.X.Xbe(str(poolsurvey.cycle.XBE))
    return _IMAGE


def folds_for(va: int, size: int) -> tuple[str, str] | None:
    """One body's two folded keys, or None when the frame peels to nothing.

    A pure function of the bytes at `va`, which is why `measure` may drain it through the pool.
    """
    image = _image()
    offset = image.va_to_off(va)
    ins = poolsurvey.peel(decodecache.text(va, bytes(image.data[offset:offset + size])))
    if not ins:
        return None
    return fold(ins, False), fold(ins, True)


def _fold_one(task):
    """The pool's unit of work for `measure`: a body's two keys as strings, never a list."""
    size, va = task
    pair = folds_for(va, size)
    return None if pair is None else (va, pair[0], pair[1])


def kind(op: str, fold_base: bool) -> str:
    """One operand folded to its kind: R register, S stack, M memory, I immediate."""
    text = op.strip()
    if M32.match(text) is None:
        if text.startswith("0x") or re.fullmatch(r"-?\d+", text):
            return "I"
        if text in ("esp", "ebp"):
            return "S"
        return "R"
    inner = M32.match(text).group(1).replace(" ", "")
    if inner.startswith("0x") and "+" not in inner and "-" not in inner:
        return "M0"                       # an absolute global
    if fold_base:
        return "M"
    for name in ("esp", "ebp"):
        if name in inner:
            return "S"
    return "M"


def fold(ins: list, fold_base: bool) -> str:
    out = []
    for i in ins:
        ops = [o for o in i.op_str.split(", ") if o] if i.op_str else []
        out.append(f"{i.mnemonic} {' '.join(kind(o, fold_base) for o in ops)}".strip())
    return "|".join(out)


def measure(top: int, workers_count=None) -> dict:
    data = poolsurvey.survey()

    exact_pool = data["groups"]
    clean_va = {va for _size, va in data["clean"]}
    exact = {key: [va for va in members if va in clean_va]
             for key, members in exact_pool.items()}
    tight: dict[str, list[int]] = defaultdict(list)
    loose: dict[str, list[int]] = defaultdict(list)
    answers = workers.run("tailfold:_fold_one",
                          [(data["pool"][va], va) for _size, va in data["clean"]],
                          workers=workers_count)
    for answer in answers:
        if answer is None:
            continue
        va, tight_key, loose_key = answer
        tight[tight_key].append(va)
        loose[loose_key].append(va)

    def bands(groups: dict[str, list[int]]) -> Counter[int]:
        out: Counter[int] = Counter()
        for members in groups.values():
            n = len(members)
            out["1" if n == 1 else "2-3" if n <= 3 else "4-9" if n <= 9
                else "10-39" if n <= 39 else "40+"] += n
        return out

    tail = [va for members in exact.values() if len(members) <= 3 for va in members]
    tail_tight = {va for va, members in tight.items() for va in members if len(members) >= 4}
    tail_tight_hits = sum(1 for va in tail if va in tail_tight)
    tail_loose = {va for va, members in loose.items() for va in members if len(members) >= 4}
    tail_loose_hits = sum(1 for va in tail if va in tail_loose)

    return {
        "clean": len(data["clean"]),
        "exact": len(exact),
        "tight": tight,
        "loose": loose,
        "bands_exact": bands(exact),
        "bands_tight": bands(tight),
        "bands_loose": bands(loose),
        "tail": len(tail),
        "tail_tight": tail_tight_hits,
        "tail_loose": tail_loose_hits,
        "top": sorted(loose.items(), key=lambda kv: -len(kv[1]))[:top],
    }


def lines_for(data: dict) -> list[str]:
    out = [f"# Tail fold survey", "",
           f"{data['clean']} clean candidate bodies; "
           f"{data['exact']} distinct exact skeletons.", ""]
    for name in ("exact", "tight", "loose"):
        bands = data["bands_" + name]
        out.append(f"## {name.capitalize()} groups (bodies)")
        out.append("")
        out.append("| group size | bodies |")
        out.append("|---|---:|")
        for band in ("40+", "10-39", "4-9", "2-3", "1"):
            out.append(f"| {band} | {bands.get(band, 0)} |")
        out.append("")
    out.append("## The tail, folded")
    out.append("")
    out.append("| measure | bodies |")
    out.append("|---|---:|")
    out.append(f"| bodies in an exact group of 1-3 | {data['tail']} |")
    out.append(f"| ... that reach a tight group of 4+ | {data['tail_tight']} |")
    out.append(f"| ... that reach a loose group of 4+ | {data['tail_loose']} |")
    out.append("")
    out.append("## Largest loose groups")
    out.append("")
    out.append("| bodies | first VA | key |")
    out.append("|---:|---|---|")
    for key, members in data["top"]:
        out.append(f"| {len(members)} | `0x{min(members):08x}` | "
                   f"`{key[:72]}{'...' if len(key) > 72 else ''}` |")
    out.append("")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--top", type=int, default=25, help="loose groups to list (default 25)")
    ap.add_argument("--write", action="store_true", help="write assets/logs/tailfold.md")
    ap.add_argument("--out", default="assets/logs/tailfold.md", help="report path")
    ap.add_argument("--workers", type=int, default=None,
                    help="processes for the per-body fold (default: min(CPUs, 8); 1 = serial)")
    args = ap.parse_args()

    data = measure(args.top, args.workers)
    print("\n".join(lines_for(data)))
    if args.write:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines_for(data)) + "\n", encoding="utf-8", newline="\n")
        print(f"\n[tailfold] wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
