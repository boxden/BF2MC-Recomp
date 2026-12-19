#!/usr/bin/env python3
"""lane_icall.py -- measure the `call dword ptr [abs-slot]` lane (AGENTS.md 7).

The pool of untranslated bodies is full of indirect calls, and `accel.py pick` refuses the whole
group for one reason: "indirect call, needs a logger stub". The reason is one word too wide. The
operand tells the shapes apart, and each shape needs a different fixture:

  * `call dword ptr [0x00AAAAAA]` -- the target is the dword the absolute address names. For the
    `.rdata` import slots that dword holds `0x8000NNNN`, the XBE ordinal marker the loader replaces
    with the thunk it builds, so the target exists only at runtime and the body must call through
    the slot without naming a callee. A fixture swaps a recorder into the slot on both sides of
    the stand, and the honest comparison is the body's own contract: how many words it pushed,
    which words, and whether the callee's answer came back unchanged
    (`RunSlotCallCase` in `src/recomp/diff/diff_internal.h`, EV-4279).
  * `call dword ptr [reg+disp]` / `call dword ptr [reg]` -- a vtable or object slot the body
    loaded. The lane's `lane_thunks.py`, `lane_vd.py` and the RWX logger stubs own those.
  * `call dword ptr [reg*4+abs]` -- a jump table; `accel.py pick` refuses it for its own reason.

This script measures only the first shape. `census` counts the pool, splits it by the operand of
the first indirect call, and asks the drafter (`draftbody.py`) which all-absolute members draft to
zero TODO now that `call [abs-slot]` has a rule. `list` prints the members with the slot, the
dword the image holds there, the direct call-site count and the house ABI classifier's answer, so
a batch can be chosen from the bytes instead of from a count in a report.

The land itself stays manual on purpose: a body is a translation (§7.1), a comparator plus a probe
(§7.6), a dossier (§7.7) and a gate, and the four members of EV-4280..EV-4283 were landed by
repeating the EV-4279 recipe. This script does not scaffold, write or book anything.

Usage:
    python tools/scripts/lane_icall.py census
    python tools/scripts/lane_icall.py list --limit 20
"""

import argparse
import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accel  # noqa: E402
import cycle  # noqa: E402
import draftbody  # noqa: E402
import xbe  # noqa: E402

ROOT = cycle.ROOT
IMAGE = ROOT / "game" / "Default.xbe"
MAX_SIZE = 192  # the pool `accel.py pick` sees


def image():
    return xbe.Xbe(str(IMAGE))


def md():
    cap = accel.disassembler()
    if not cap:
        raise SystemExit("lane_icall: capstone is not installed")
    return cap


def section_of(img, va):
    """`(name, file offset)` of the VA, or `(name, None)` when it is not file-backed."""
    section = img.section_for_va(va)
    if section is None:
        return None, None
    relative = va - section["va"]
    if relative < section["file_size"]:
        return section["name"], section["file_offset"] + relative
    return section["name"], None


def image_dword(img, va):
    """The dword the file holds at the VA, or `None` when the section's tail is zero-filled."""
    section = img.section_for_va(va)
    if section is None or va - section["va"] >= section["file_size"]:
        return None
    offset = img.va_to_off(va)
    return hex(int.from_bytes(bytes(img.data[offset:offset + 4]), "little"))


def indirect_calls(img, cap, va, size):
    """The body's `call` instructions whose operand is memory, as `(kind, disp, addr, text)`.

    `kind` is `abs`, `indexed`, `[eax+disp]`, `[eax]`, ... -- the register comes from the
    operand, not from the opcode's text, so a base-and-disp form is never read wrong.
    """
    offset = img.va_to_off(va)
    found = []
    for insn in cap[0].disasm(bytes(img.data[offset:offset + size]), va):
        if insn.mnemonic != "call" or not insn.operands:
            continue
        operand = insn.operands[0]
        if operand.type != cap[5]:
            continue
        mem = operand.mem
        if mem.base == 0 and mem.index == 0:
            found.append(("abs", mem.disp & 0xFFFFFFFF, insn.address, insn.op_str))
        elif mem.index != 0:
            found.append(("indexed", mem.disp & 0xFFFFFFFF, insn.address, insn.op_str))
        else:
            base = cap[0].reg_name(mem.base)
            kind = f"[{base}+disp]" if mem.disp else f"[{base}]"
            found.append((kind, mem.disp, insn.address, insn.op_str))
    return found


def direct_sites(img, va):
    """Count the `E8 rel32` instructions in `.text` that name the VA."""
    text = next(s for s in img.sections if s["name"] == ".text")
    base = text["va"]
    data = bytes(img.data[text["file_offset"]:text["file_offset"] + text["file_size"]])
    hits = []
    position = data.find(b"\xe8")
    while position >= 0:
        if position + 5 <= len(data):
            delta = int.from_bytes(data[position + 1:position + 5], "little", signed=True)
            if (base + position + 5 + delta) & 0xFFFFFFFF == va:
                hits.append(base + position)
        position = data.find(b"\xe8", position + 1)
    return hits


def abi_label(va):
    """The house classifier's `(pops, ECX live)` shape as an `Abi::` name."""
    shape = accel.guest_self_shape(va)
    if shape is None:
        return "?"
    pops, live = shape
    if not live:
        return "kCdecl"
    if pops == 0:
        return "kThiscall0"
    return f"kThiscall{pops // 4}"


def pool(img, known):
    """The untranslated bodies of the size `accel.py pick` looks at."""
    rows = cycle.read_csv(cycle.FUNCS_CSV)
    out = []
    for row in rows:
        va = int(row["addr"], 16)
        size = int(row["size_bytes"])
        if va in known or size > MAX_SIZE:
            continue
        try:
            img.va_to_off(va)
        except (ValueError, AssertionError):
            continue
        out.append((va, size))
    return out


def census(args):
    img = image()
    known = cycle.translations()
    bodies = pool(img, known)
    print(f"[icall] untranslated bodies of at most {MAX_SIZE} B: {len(bodies)}")
    first = collections.Counter()
    kinds = collections.Counter()
    every_abs = []
    for va, size in bodies:
        calls = indirect_calls(img, md(), va, size)
        if not calls:
            continue
        kinds["bodies with an indirect call"] += 1
        first[calls[0][0]] += 1
        if {call[0] for call in calls} == {"abs"}:
            every_abs.append((va, size, calls))
    print(f"[icall] {kinds['bodies with an indirect call']} of them have an indirect call")
    print("[icall] first indirect call, by operand:")
    for shape, count in first.most_common():
        print(f"    {count:5d}  {shape}")
    print(f"[icall] bodies whose every indirect call is [abs]: {len(every_abs)}")
    slots = collections.Counter(call[1] for _va, _size, calls in every_abs for call in calls)
    print(f"[icall] distinct slots they name: {len(slots)}")
    for slot, count in slots.most_common(args.slots):
        name, offset = section_of(img, slot)
        held = image_dword(img, slot) or "zero-filled"
        where = f"{name} @ {offset:#x}" if offset is not None else f"{name} (not file-backed)"
        print(f"    {count:5d}  [{slot:#010x}] = {held}  {where}")
    cap = md()
    clean, refused = [], collections.Counter()
    for va, size, calls in every_abs:
        draft = draftbody.draft(va, cap)
        if draft is None:
            refused["the drafter has no rule for this body"] += 1
        elif draft.todos:
            refused[draftbody.why(draft.todos[0])] += 1
        else:
            clean.append((va, size, calls))
    print(f"[icall] of those, the drafter writes a zero-TODO body for {len(clean)}")
    for why, count in refused.most_common():
        print(f"    {count:5d}  {why}")
    return 0


def image_dword(img, va):
    """The dword the file holds at the VA, or `None` when the section's tail is zero-filled."""
    section = img.section_for_va(va)
    if section is None or va - section["va"] >= section["file_size"]:
        return None
    offset = img.va_to_off(va)
    return hex(int.from_bytes(bytes(img.data[offset:offset + 4]), "little"))


def listing(args):
    img = image()
    known = cycle.translations()
    cap = md()
    rows = []
    for va, size in pool(img, known):
        calls = indirect_calls(img, cap, va, size)
        if not calls or {call[0] for call in calls} != {"abs"}:
            continue
        draft = draftbody.draft(va, cap)
        if draft is None or draft.todos:
            if not args.refused:
                continue
            why = "no draft" if draft is None else draftbody.why(draft.todos[0])
        else:
            why = ""
        if len({call[1] for call in calls}) != 1:
            continue
        slot = calls[0][1]
        rows.append((va, size, slot, len(calls), len(direct_sites(img, va)),
                     abi_label(va), why))
    rows.sort(key=lambda row: (-row[4], row[0]))
    print(f"[icall] {len(rows)} all-absolute member(s)"
          + (", refused included" if args.refused else ", zero-TODO only"))
    print(f"{'VA':>10} {'size':>5} {'slot':>12} {'dword':>12} {'n':>2} {'sites':>5} "
          f"{'abi':>10}  draft")
    for va, size, slot, count, sites, abi, why in rows[:args.limit]:
        held = image_dword(img, slot) or "zero-filled"
        print(f"{va:#010x} {size:5d} [{slot:#010x}] {held:>12} "
              f"{count:2d} {sites:5d} {abi:>10}  {why}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Measure the `call dword ptr [abs-slot]` population (AGENTS.md 7).")
    sub = parser.add_subparsers(dest="command", required=True)
    size = sub.add_parser("census", help="count the pool, split the operand shapes, draft them")
    size.add_argument("--slots", type=int, default=12, help="how many slots to spell out")
    size.set_defaults(run=census)
    size = sub.add_parser("list", help="the all-absolute members with their bytes' facts")
    size.add_argument("--limit", type=int, default=25)
    size.add_argument("--refused", action="store_true",
                      help="include the members the drafter refuses, with the first TODO")
    size.set_defaults(run=listing)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
