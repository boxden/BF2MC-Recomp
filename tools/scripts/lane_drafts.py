#!/usr/bin/env python3
"""Bulk-land the tiny leaf bodies `draftbody.py` already drafts with no TODO left.

The 1:1 cycle (AGENTS.md §7) costs a listing, a scaffold, a body, an ABI read from the epilogue,
a registration, a comparator, a probe, two documents and a gate per function. For a body that is
`mov eax,[ecx+0x38]; ret` that price is almost all overhead, and the pool holds over a thousand
of them: `draftbody.py` drafts 3285 untranslated bodies with no TODO at all, 1234 of those are
10-40 bytes, and most are object getters and setters.

This lane is the mechanical half of that cycle and nothing else. A per-body *recipe* reads the
instructions, maps the body onto one shared fixture in `src/recomp/diff/diff.cpp` (EV-2779),
writes the dossier, and hands the batch to `accel.ssewave_place` -- which is the part that
scaffolds, writes the body, wires the five places in `diff.cpp`, builds once for the whole batch
and lets `recomp.py diff` decide. The ABI is never invented: it comes from `Draft.words` (the
epilogue) and `Draft.ecx_live`, and a body whose epilogue does not resolve is refused.

The lane is deliberately a *refuser*. A recipe is admitted only when the shared fixture can state
what the body does without a guess: the answer must be read from a block the fixture itself
plants, per side (AGENTS.md §7.2), and the body must not touch a stack word a fixture cannot
supply, jump, call or write through a pointer the fixture has not planted. Everything else leaves
a reason in the refusal histogram -- that histogram is the lane's TODO list.

    python tools/scripts/lane_drafts.py plan --min-size 10 --max-size 40
    python tools/scripts/lane_drafts.py apply --batch 8 --book
    python tools/scripts/lane_drafts.py plan --only 0x53cc0,0x53cd0 --rehearse
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import accel as A
import cycle
import draftbody as DB
import poolsurvey

NS = "leafdrafts"
HEADER = cycle.FUNC_DIR / f"{NS}.h"
EVIDENCE = cycle.ROOT / "source_code" / "00_index" / "EVIDENCE.md"
PATCH_LEN = A.PATCH_LEN
# The shared fixtures that make the lane possible (diff.cpp): EV-2779 states the load forms and
# EV-2780 the store form, and every body this lane lands is admitted by one of them.
FIXTURE_EV = 2779
STORE_FIXTURE_EV = 2780
ABS_FIXTURE_EV = 2799
ABS_STORE_FIXTURE_EV = 2805
FIRST_FREE_EV = 2781
MAX_EV = 3278
# The XBE `flags` bit that makes a section's dwords plantable (xbe.py `sections`, `xbe.py info`).
WRITABLE = 0x00000001
DEFAULT_NS = NS


# ---------------------------------------------------------------------------------------
# the recipe: what the bytes say, and whether one shared fixture can state it
# ---------------------------------------------------------------------------------------
INSN_RE = re.compile(r"^(?P<va>[0-9A-F]{6,8})\s+(?P<text>.+)$")
# Capstone prints a displacement below ten as a bare digit (`[ecx + 4]`) and everything else in
# hex (`[ecx + 0x38]`), so the pattern takes both spellings and always reads them as hex: the
# bare form only ever covers 0..9, where the two bases agree.
DISP = r"(?:0x[0-9a-f]+|[0-9])"
LOAD_RE = re.compile(r"^(?P<mnem>mov|movzx|movsx) (?P<dst>[a-z0-9]+), "
                     r"(?P<size>byte|word|dword) ptr "
                     rf"\[(?P<base>[a-z]+)(?: (?P<op>[-+]) (?P<disp>{DISP}))?\]$")
STORE_RE = re.compile(r"^mov (?P<size>byte|word|dword) ptr "
                      rf"\[(?P<base>[a-z]+)(?: (?P<op>[-+]) (?P<disp>{DISP}))?\], "
                      r"(?P<src>[a-z0-9]+)$")
# The receiver-less form: the object is named by an absolute guest VA instead of by ECX. Only a
# dword load into EAX counts -- anything else (a store, a narrowed load, a second absolute operand)
# is a different shape and stays refused.
ABS_LOAD_RE = re.compile(r"^mov (?P<dst>eax), dword ptr \[(?P<root>0x[0-9a-f]+)\]$")
# The writer form of the same family: no receiver and no load at all, just a constant table being
# filled in place (`mov dword ptr [0x451ffc],0x15cf15`). An immediate source and a register source
# are the two spellings; the register has to have been written first, which `classify_abs_store`
# checks, because a body that stores the caller's residue cannot be stated by any fixture.
ABS_STORE_RE = re.compile(r"^mov (?P<size>byte|word|dword) ptr \[(?P<slot>0x[0-9a-f]+)\], "
                          r"(?P<src>eax|0x[0-9a-f]+)$")
ABS_IMM_EAX_RE = re.compile(r"^mov (?P<dst>eax), (?P<imm>0x[0-9a-f]+)$")
# (mnemonic, destination) -> SubDwordWidth. A `mov` to a 32-bit register is the plain value; a
# `mov` to `al`/`ax` is the narrow form that keeps the rest of EAX; `movzx`/`movsx` write all of it.
NARROW = {
    ("mov", "al", "byte"): "kByte",
    ("mov", "ax", "word"): "kWord",
    ("movzx", "eax", "byte"): "kByteZero",
    ("movzx", "eax", "word"): "kWordZero",
    ("movsx", "eax", "byte"): "kByteSigned",
    ("movsx", "eax", "word"): "kWordSigned",
}
KIND_HELPER = {
    "get-dword": "CompareObjGetFieldDword",
    "child-dword": "CompareObjLoadChildDword",
    "store-arg-dword": "CompareObjStoreArgDword",
    "abs-child-dword": "CompareAbsRootChildDword",
    "abs-store-span": "CompareAbsStoreSpan",
}
WIDTH_HELPER = "CompareObjLoadChildSubDword"
# The comparator's first parameter is the *translation*'s pointer type for that convention: the
# same shape as the body, so the stand can call both sides through one name. A receiver-less body
# takes nothing at all, so its comparator takes an alias of `uint32_t(__cdecl*)()` instead of one
# of the derived signatures.
POINTER = {"kThiscall0": "Field38Fn", "kThiscall1": "Thiscall1Fn", "kCdecl": "AbsSlotFn"}
# Refusal reasons are histogram keys: one spelling per class, so the count means something.
REFUSALS = {}


def refuse(reason):
    REFUSALS[reason] = REFUSALS.get(reason, 0) + 1
    return None, reason


def refuse_shapes(draft):
    """The four shape conditions that used to share one histogram key, named one by one.

    They were one string ("an alias, a label, an XMM lane or a pushed argument") for four
    unrelated reasons, and 4 101 of the 6 191 candidates in the 10-96 B window landed on it.
    A histogram that cannot tell a `call` from an in-body jump cannot name the next rule, so
    each condition gets its own key: `alias` is a `call` (the draft emitted a function type),
    `label` is a jump target inside the body, `float` is an XMM lane or a float compare, and
    `push` is a word the body pushed and never popped.
    """
    if draft.aliases:
        return refuse(f"the body calls a callee ({len(draft.aliases)} signature(s))")
    if draft.labels:
        return refuse(f"the body jumps to {len(draft.labels)} label(s) inside itself")
    if draft.f32 or draft.flag_float:
        return refuse("the body touches an XMM lane or compares floats")
    if draft.pushed:
        return refuse("the body pushes a word it never pops")
    return None, None


def decode(draft):
    """[(va, text)] for the listing, lower-cased, or a refusal."""
    out = []
    for raw in draft.listing:
        m = INSN_RE.match(raw.strip())
        if m is None:
            return refuse(f"unreadable listing line {raw.strip()[:40]!r}")
        out.append((m.group("va"), " ".join(m.group("text").split()).lower()))
    if not out:
        return refuse("the listing is empty")
    return out, None


def parse_load(text):
    m = LOAD_RE.match(text)
    if m is None:
        return None
    disp = 0
    if m.group("disp"):
        disp = int(m.group("disp"), 16)
        if m.group("op") == "-":
            disp = -disp
    return {"mnem": m.group("mnem"), "dst": m.group("dst"), "size": m.group("size"),
            "base": m.group("base"), "disp": disp}


def parse_store(text):
    m = STORE_RE.match(text)
    if m is None:
        return None
    disp = 0
    if m.group("disp"):
        disp = int(m.group("disp"), 16)
        if m.group("op") == "-":
            disp = -disp
    return {"mnem": "mov", "src": m.group("src"), "size": m.group("size"),
            "base": m.group("base"), "disp": disp}


def strip_frame(decoded):
    """The listing without the four instructions of the frame, which the body does not execute.

    `push ebp` / `mov ebp, esp` / ... / `pop ebp` / `ret N` exists only so the body can name its
    own stack argument at `[ebp + 8]`. The fixture's adapter (`MakeThiscall1Caller`) is what
    supplies that word: it pushes the argument register and calls the guest body, whose `ret 4`
    drops it again. So the recipe reads the *body*, not the frame.
    """
    if len(decoded) >= 2 and (decoded[0][1], decoded[1][1]) == ("push ebp", "mov ebp, esp"):
        if len(decoded) < 3 or decoded[-2][1] != "pop ebp":
            return None
        return decoded[2:-2] + decoded[-1:]
    return decoded


def classify(draft):
    """(recipe, None) when one shared fixture states this body, (None, reason) otherwise."""
    if draft.todos:
        return refuse(f"the draft leaves a TODO ({len(draft.todos)})")
    if draft.words is None:
        return refuse("the epilogue does not resolve")
    if draft.size is not None and draft.size < PATCH_LEN:
        # A body under `jmp rel32` is never installed, so it has no patch-layer probe and the
        # stand cannot measure it: `CompareLeafDrafts*` would call the original twice.
        return refuse(f"{draft.size} B is shorter than a `jmp rel32`, so it is never patched")
    if not draft.ecx_live:
        # Nothing reads ECX, so the receiver has to be named some other way: an absolute guest VA
        # (`mov eax,[0x438ab4]`), which is the one form a fixture can plant. Everything else in
        # this family keeps the aggregate refusal, because the reason a body reaches this point
        # without a receiver is not a per-body decision.
        if draft.aliases or draft.labels or draft.f32 or draft.flag_float or draft.pushed:
            ignored, problem = refuse_shapes(draft)
            return None, problem
        if draft.regs - {"eax"}:
            return refuse(f"the body writes {sorted(draft.regs - {'eax'})} and never reads ECX")
        if draft.words:
            return refuse(f"the callee pops {draft.words} stack word(s) without a receiver")
        if draft.frame or draft.args:
            return refuse("the body carries a frame or reads a stack argument")
        decoded, problem = decode(draft)
        if decoded is None:
            return None, problem
        body = strip_frame(decoded)
        if body is None:
            return refuse("the body opens a frame it does not close")
        recipe, problem = classify_abs(draft, body)
        if recipe is not None:
            return recipe, None
        store_recipe, store_problem = classify_abs_store(draft, body)
        if store_recipe is not None:
            return store_recipe, None
        return refuse(problem or store_problem
                      or "ECX is never read, so there is no receiver")
    if draft.aliases or draft.labels or draft.f32 or draft.flag_float or draft.pushed:
        ignored, problem = refuse_shapes(draft)
        return None, problem
    if draft.regs - {"eax", "ecx"}:
        return refuse(f"the body also writes {sorted(draft.regs - {'eax', 'ecx'})}")
    decoded, problem = decode(draft)
    if decoded is None:
        return None, problem
    body = strip_frame(decoded)
    if body is None:
        return refuse("the body opens a frame it does not close")
    if draft.words == 1:
        return classify_store_arg(draft, body)
    if draft.words:
        return refuse(f"the callee pops {draft.words} stack word(s)")
    if draft.frame or draft.args:
        return refuse("the body carries a frame or reads a stack argument")
    if body[-1][1] != "ret":
        return refuse(f"the body ends with `{body[-1][1][:24]}`, not a plain `ret`")
    steps = body[:-1]
    if not steps:
        return refuse("the body is a bare `ret`")
    if len(steps) > 2:
        return refuse(f"{len(steps)} instructions before `ret`")
    first = parse_load(steps[0][1])
    if first is None:
        return refuse(f"the first instruction is not a load: `{steps[0][1][:32]}`")
    if first["base"] != "ecx" or first["size"] != "dword":
        return refuse(f"the first load is `[{first['base']}]` of a {first['size']}")
    if first["mnem"] != "mov" or first["dst"] != "eax":
        return refuse(f"the first load targets `{first['dst']}` through `{first['mnem']}`")
    if first["disp"] % 4:
        return refuse(f"the field at {first['disp']:#x} is not word aligned")
    if first["disp"] >= 0x10000:
        return refuse(f"the field at {first['disp']:#x} is out of range")
    if len(steps) == 1:
        return {"kind": "get-dword", "self": first["disp"], "child": None,
                "width": None, "store": None, "writes_ecx": False}, None
    second = parse_load(steps[1][1])
    if second is None:
        return refuse(f"the second instruction is not a load: `{steps[1][1][:32]}`")
    if second["base"] != "eax":
        return refuse(f"the second load reads `[{second['base']}]`, not the child in EAX")
    if second["disp"] < 0:
        return refuse("the child field has a negative displacement")
    if second["disp"] >= 0x10000:
        return refuse(f"the child field at {second['disp']:#x} is out of range")
    if second["size"] == "dword":
        if second["mnem"] != "mov" or second["dst"] != "eax":
            return refuse(f"the child load is `{second['mnem']} {second['dst']}, dword`")
        if second["disp"] % 4:
            return refuse(f"the child dword at {second['disp']:#x} is not word aligned")
        return {"kind": "child-dword", "self": first["disp"], "child": second["disp"],
                "width": None, "store": None, "writes_ecx": False}, None
    width = NARROW.get((second["mnem"], second["dst"], second["size"]))
    if width is None:
        return refuse(f"the child load is `{second['mnem']} {second['dst']}, {second['size']}`")
    return {"kind": "child-narrow", "self": first["disp"], "child": second["disp"],
            "width": width, "store": None, "writes_ecx": False}, None


def classify_store_arg(draft, body):
    """`mov eax,[ecx+D]; mov ecx,[ebp+8]; mov [ecx],eax; ret 4` -- the field into the argument.

    `CompareObjStoreArgDword` (EV-2780) states this: the receiver's field is planted per side and
    the caller's argument block is planted per side, so the contract is "the word the argument
    points at holds the field", which is a statement about two *values* and never about an
    address.
    """
    if body[-1][1] != "ret 4":
        return refuse(f"a body that pops one word ends with `{body[-1][1][:24]}`, not `ret 4`")
    if draft.args != {8: 4}:
        return refuse(f"the body pops a word but reads {sorted(draft.args)}")
    steps = body[:-1]
    if len(steps) != 3:
        return refuse(f"{len(steps)} instruction(s) before `ret 4`")
    read = parse_load(steps[0][1])
    if read is None or read["mnem"] != "mov":
        return refuse(f"the first instruction is not a load: `{steps[0][1][:32]}`")
    if read["base"] != "ecx" or read["size"] != "dword":
        return refuse(f"the receiver field is `{steps[0][1][:32]}`")
    if read["disp"] < 0 or read["disp"] % 4 or read["disp"] >= 0x10000:
        return refuse(f"the field at {read['disp']:#x} is not a word-aligned offset")
    arg = parse_load(steps[1][1])
    if arg is None or arg["mnem"] != "mov":
        return refuse(f"the second instruction is not a load: `{steps[1][1][:32]}`")
    if arg["base"] != "ebp" or arg["disp"] != 8 or arg["size"] != "dword":
        return refuse(f"the argument is not read as `dword ptr [ebp + 8]`: `{steps[1][1][:32]}`")
    store = parse_store(steps[2][1])
    if store is None:
        return refuse(f"the third instruction is not a store: `{steps[2][1][:32]}`")
    if store["size"] != "dword":
        return refuse(f"the store is {store['size']}-wide")
    if store["base"] != arg["dst"]:
        return refuse(f"the store goes through `{store['base']}`, not the stack argument")
    if store["src"] != read["dst"]:
        return refuse(f"the store writes `{store['src']}`, not the field just loaded")
    if store["disp"] < 0 or store["disp"] % 4 or store["disp"] >= 0x10000:
        return refuse(f"the store at {store['disp']:#x} is not a word-aligned offset")
    if arg["dst"] == read["dst"]:
        return refuse("the field and the argument share one register")
    return {"kind": "store-arg-dword", "self": read["disp"], "child": None,
            "width": None, "store": store["disp"], "writes_ecx": arg["dst"] == "ecx"}, None


# ---------------------------------------------------------------------------------------
# the receiver-less form
# ---------------------------------------------------------------------------------------
def abs_slot_problem(root):
    """Why the dword at `root` cannot honestly be planted, or "" when it can.

    The gate is the XBE section's WRITABLE flag and not `guest::range_writable`: the whole user
    space is "in range", so that test admits every operand. `mov eax,[0x3c80e8]` reads `.rdata`
    (flags 0x6), whose dwords are constants the engine reads -- planting one would edit a constant
    table, and a body that *stored* there would edit it permanently. `.text` (0x16) is worse.
    """
    section = A.guest_image().section_for_va(root)
    if section is None:
        return f"the absolute operand {root:#x} is in no section of the image"
    if not section["flags"] & WRITABLE:
        return (f"the absolute operand {root:#x} is in `{section['name']}`, which the image marks "
                f"read-only (flags {section['flags']:#04x}), so planting it would edit the image")
    if root + 4 > section["va"] + section["vsize"]:
        return (f"the absolute operand {root:#x} runs past the end of `{section['name']}`")
    return ""


def classify_abs(draft, body):
    """`mov eax,[abs]; mov eax,[eax+child]; ret` -- the object named by an absolute VA, no ECX.

    ANSWERS (recipe, None), or (None, reason) when this *is* the receiver-less shape but the
    fixture cannot state it, or (None, None) when the shape is something else, so `classify` keeps
    its aggregate refusal for the rest of the family.

    `CompareAbsRootChildDword` (EV-2799) states it: `AbsoluteSlot` plants the tag in the image
    dword, restores it, and re-reads it after each side; the child block is per side, so the answer
    is a value the two sides read from different blocks and no address is ever compared.
    """
    if not body or body[-1][1] != "ret":
        return None, None
    steps = body[:-1]
    if not steps:
        return None, None
    root_load = ABS_LOAD_RE.match(steps[0][1])
    if root_load is None:
        return None, None
    root = int(root_load.group("root"), 16)
    if len(steps) == 1:
        return refuse(f"the body answers the absolute slot {root:#x} itself, with no field read "
                      f"in between: no fixture here plants a bare slot")
    if len(steps) > 2:
        return refuse(f"{len(steps)} instructions from an absolute slot")
    first = parse_load(steps[1][1])
    if first is None:
        return refuse(f"the second instruction is not a load: `{steps[1][1][:32]}`")
    if first["base"] != "eax":
        return refuse(f"the second load reads `[{first['base']}]`, not the object in EAX")
    if first["mnem"] != "mov" or first["dst"] != "eax" or first["size"] != "dword":
        return refuse(f"the field load is `{first['mnem']} {first['dst']}, {first['size']}`")
    if first["disp"] < 0 or first["disp"] % 4 or first["disp"] >= 0x10000:
        return refuse(f"the field at {first['disp']:#x} is not a word-aligned offset")
    problem = abs_slot_problem(root)
    if problem:
        return refuse(problem)
    return {"kind": "abs-child-dword", "root": root, "self": 0, "child": first["disp"],
            "width": None, "store": None, "writes_ecx": False}, None


# How many dwords of the span on each side of the slots the fixture plants, so a store that moved
# one word off still lands inside the compared region and shows up as a mismatch.
GUARD_WORDS = 8

# How many stores one body may make and still be stated by one span. The limit is a fixture bound,
# not a reading of the bytes: every extra store is one more planted word per side and one more
# word in the capture, so the only cost is cases. 32 keeps a switch dispatch table (27 entries at
# `0x002ff771`) inside one span, which is the largest writer the pool holds.
MAX_STORES = 32


def abs_span_problem(first, last):
    """Why the slot span `first..last` cannot honestly be planted, or "" when it can.

    The same gate as `abs_slot_problem`, applied to both ends: a span has to be inside *one*
    writable section, because the fixture records, plants and restores it as one range, and a
    range that walked out of `.data` would plant dwords the section map does not cover.
    """
    problem = abs_slot_problem(first)
    if problem:
        return problem
    problem = abs_slot_problem(last)
    if problem:
        return problem
    head = A.guest_image().section_for_va(first)
    tail = A.guest_image().section_for_va(last)
    if (head["name"], head["va"]) != (tail["name"], tail["va"]):
        return (f"the slots {first:#x}..{last:#x} cross from `{head['name']}` into "
                f"`{tail['name']}`, so the span is not one writable range")
    return ""


def classify_abs_store(draft, body):
    """`mov [abs],imm` xN; `ret` -- a constant table written in place, with no receiver at all.

    ANSWERS (recipe, None), or (None, reason) when this *is* the writer shape but the fixture
    cannot state it, or (None, None) when the shape is something else.

    `CompareAbsStoreSpan` (EV-2805) states it: the span is the slot range plus `GUARD_WORDS` on
    each side, planted word by word with a per-index value, run once per side with the plant
    repeated in between, and the two captures compared word by word. That is the only fixture
    shape available here -- there is one copy of the memory the body writes -- so the span is also
    recorded and restored, and the comparator states the restore as a contract per case.
    """
    if not body or body[-1][1] != "ret":
        return None, None
    steps = body[:-1]
    if not steps:
        return None, None
    answer = None
    first_step = 0
    imm = ABS_IMM_EAX_RE.match(steps[0][1])
    if imm is not None:
        # `mov eax,0x17f5ac` -- the only form here whose EAX is defined, so the only one whose
        # answer the stand may compare.
        answer = int(imm.group("imm"), 16)
        first_step = 1
        if first_step == len(steps):
            return None, None
    stores = []
    for _va, text in steps[first_step:]:
        m = ABS_STORE_RE.match(text)
        if m is None:
            return None, None
        stores.append((int(m.group("slot"), 16), m.group("size"), m.group("src")))
    if len(stores) > MAX_STORES:
        return refuse(f"{len(stores)} absolute stores in one body, past the fixture's "
                      f"{MAX_STORES}-store limit")
    writes_eax = answer is not None
    for slot, size, src in stores:
        if size != "dword":
            return refuse(f"the store to {slot:#x} is {size}-wide, not a dword")
        if slot % 4:
            return refuse(f"the slot {slot:#x} is not word aligned")
        if src == "eax" and not writes_eax:
            return refuse(f"the body stores EAX into {slot:#x} without ever writing it: the two "
                          f"sides would store their caller's own residue")
    slots = [slot for slot, _size, _src in stores]
    first, last = min(slots), max(slots)
    problem = abs_span_problem(first, last)
    if problem:
        return refuse(problem)
    section = A.guest_image().section_for_va(first)
    low = max(section["va"], first - GUARD_WORDS * 4) & ~3
    high = min(section["va"] + section["vsize"] - 4, last + GUARD_WORDS * 4) & ~3
    span_words = (high - low) // 4 + 1
    if span_words > 0x100:
        return refuse(f"the slots {first:#x}..{last:#x} span {span_words} dwords, past the "
                      f"fixture's limit")
    return {"kind": "abs-store-span", "root": low, "span": low, "span_words": span_words,
            "first_slot": first, "last_slot": last, "answer": answer,
            "slots": [[(slot - low) // 4, src] for slot, _size, src in stores],
            "stores": stores, "self": 0, "child": None, "width": None, "store": None,
            "writes_ecx": False}, None


# ---------------------------------------------------------------------------------------
# the text the lane writes: body, comparator, probe, mutation rows, prose
# ---------------------------------------------------------------------------------------
def transformed_lines(draft):
    """`draft.lines` in the house style: the receiver named `self_va`, one `// instruction` each.

    ECX means two different things in one body of the store form: the receiver at the top
    (`mov eax,[ecx+4]`) and the caller's argument after `mov ecx,[ebp+8]`. So the substitution
    runs until the first line that *assigns* ECX and stops there, instead of renaming the store
    into the receiver.
    """
    asm = {}
    for raw in draft.listing:
        m = INSN_RE.match(raw.strip())
        if m:
            asm[m.group("va")] = " ".join(m.group("text").split())
    out, ecx_written = [], False
    for code, tag in draft.lines:
        if re.match(r"^ecx\s*=[^=]", code):
            ecx_written = True
        if not ecx_written:
            code = re.sub(r"\becx\b", "self_va", code)
        note = asm.get(tag)
        out.append(f"{code}  // {note}" if note else code)
    return out


def body_decls(draft, recipe):
    """The locals the rendered lines assign to -- `draftbody.render_file`'s list, written here.

    `render_file` skips ECX whenever `ecx_live`, because for its own shapes ECX is only ever the
    `self` parameter. In the store form the body also *writes* ECX, and then it is a local holding
    the argument, so it needs its declaration.
    """
    if recipe["kind"] == "abs-store-span" and recipe["answer"] is None:
        # A void writer has no result, so it has no locals either: the drafter's `eax` is only the
        # residue a `return eax;` would invent.
        return []
    kept = []
    for name in sorted(draft.regs):
        if name == "ecx" and not recipe["writes_ecx"]:
            continue
        kept.append(f"uint32_t {name} = 0u;")
    return kept


def body_lines(draft, recipe):
    """The body `accel.write_body` inserts: the locals, then the statements."""
    lines = transformed_lines(draft)
    if recipe["kind"] == "abs-store-span" and recipe["answer"] is None:
        # The original defines no EAX here, so the body must not return one.
        return ["return;" if line.startswith("return eax;") else line for line in lines]
    return body_decls(draft, recipe) + lines


def block_size(offset):
    """A `Scratch` big enough for `offset`'s dword and the sentinel the fixture plants above it."""
    return max(0x40, -(-(offset + 8) // 0x10) * 0x10)


def block_sizes(recipe):
    if recipe["kind"] == "store-arg-dword":
        return block_size(recipe["self"]), block_size(recipe["store"])
    if recipe["kind"] == "abs-child-dword":
        # The receiver is the image itself, so only the child block is a `Scratch`.
        return block_size(0), block_size(recipe["child"])
    if recipe["kind"] == "abs-store-span":
        # Nothing is a `Scratch` here either: both sides write the one image span.
        return 0, 0
    return block_size(recipe["self"]), block_size(recipe["child"] if recipe["child"] is not None
                                                  else 0)


def summary_line(recipe):
    if recipe["kind"] == "get-dword":
        return f"the dword at +{recipe['self']:#x} of the object in ECX"
    if recipe["kind"] == "store-arg-dword":
        return (f"the dword at +{recipe['self']:#x} of the object in ECX, stored into the word "
                f"at +{recipe['store']:#x} of the object the caller's stack argument points at")
    if recipe["kind"] == "abs-child-dword":
        return (f"the dword at +{recipe['child']:#x} of the object the dword at "
                f"{recipe['root']:#x} points at")
    if recipe["kind"] == "abs-store-span":
        return (f"the {len(recipe['stores'])} constant dwords written into {recipe['first_slot']:#x}"
                f"..{recipe['last_slot']:#x}")
    if recipe["kind"] == "child-dword":
        return (f"the dword at +{recipe['child']:#x} of the object the field at "
                f"+{recipe['self']:#x} points at")
    return (f"the {recipe['width'][1:].lower().replace('zero', '').replace('signed', '')}"
            f" field at +{recipe['child']:#x} of the object the field at "
            f"+{recipe['self']:#x} points at")


def comparator_text(dossier):
    recipe, name, ev = dossier["recipe"], dossier["name"], dossier["ev"]
    self_size, child_size = block_sizes(recipe)
    if recipe["kind"] == "abs-child-dword":
        # The receiver is not a block at all: the operand is an image VA, so the fixture plants it,
        # reads it back inside the scope and restores it when the scope closes.
        head = (f"// EV-{ev:04d} -- {dossier['va']:#010x}: {dossier['asm']}\n"
                f"// {summary_line(recipe)}. The operand is an absolute VA, so both sides run "
                f"against the same slot: the\n"
                f"// fixture plants it, re-reads it after each side and restores the image dword "
                f"(AGENTS.md §7.2); the child\n"
                f"// block is per side, and EV-{ABS_FIXTURE_EV} states the cases.\n")
        call = (f"  return CompareAbsRootChildDword(original, &rc::{NS}::{name},\n"
                f"                                  \"{name}\", {recipe['root']:#x}u, "
                f"{recipe['child']:#x}u, {child_size:#x}u);\n")
        pointer = POINTER.get(dossier["abi"], "Field38Fn")
        return f"{head}Totals {dossier['short']}({pointer} original) {{\n{call}}}\n"
    if recipe["kind"] == "abs-store-span":
        # The two overloads of `CompareAbsStoreSpan` differ only in the callee's prototype: a body
        # that writes EAX has an answer to compare, one that does not must be called through the
        # `void` pointer or the stand would compare two residues.
        fn = "AbsSlotFn" if recipe["answer"] is not None else "AbsSpanStoreFn"
        writes = "".join(f"//   [{slot:#x}] <- {src}\n"
                         for slot, _size, src in recipe["stores"])
        head = (f"// EV-{ev:04d} -- {dossier['va']:#010x}: {dossier['asm']}\n"
                f"// {summary_line(recipe)[:1].upper()}{summary_line(recipe)[1:]}.\n"
                f"// Both sides write the one image span, so the fixture plants it per case and "
                f"restores it after each\n"
                f"// side; the comparison is over the planted span plus {GUARD_WORDS} dwords of "
                f"guard on each side, word by\n"
                f"// word, and never over a per-side address (AGENTS.md §7.2). EV-"
                f"{ABS_STORE_FIXTURE_EV} states the cases.\n"
                f"{writes}")
        call = (f"  return CompareAbsStoreSpan(original, &rc::{NS}::{name},\n"
                f"                            \"{name}\", 0x{recipe['span']:X}u, "
                f"0x{recipe['span_words']:X}u);\n")
        return f"{head}Totals {dossier['short']}({fn} original) {{\n{call}}}\n"
    head = (f"// EV-{ev:04d} -- {dossier['va']:#010x}: {dossier['asm']}\n"
            f"// {summary_line(recipe)}. The fixture plants the pointer per side (AGENTS.md "
            f"§7.2), so the two sides never share a block; EV-{FIXTURE_EV} states the cases.\n")
    if recipe["kind"] == "get-dword":
        call = (f"  return CompareObjGetFieldDword(original, &rc::{NS}::{name},\n"
                f"                                  \"{name}\", {recipe['self']:#x}u, "
                f"{self_size:#x}u);\n")
    elif recipe["kind"] == "child-dword":
        call = (f"  return CompareObjLoadChildDword(original, &rc::{NS}::{name},\n"
                f"                                 \"{name}\", {recipe['self']:#x}u, "
                f"{recipe['child']:#x}u,\n"
                f"                                 {self_size:#x}u, {child_size:#x}u);\n")
    elif recipe["kind"] == "child-narrow":
        call = (f"  return CompareObjLoadChildSubDword(original, &rc::{NS}::{name},\n"
                f"                                    \"{name}\", {recipe['self']:#x}u, "
                f"{recipe['child']:#x}u,\n"
                f"                                    {self_size:#x}u, {child_size:#x}u,\n"
                f"                                    SubDwordWidth::{recipe['width']});\n")
    else:
        head = (f"// EV-{ev:04d} -- {dossier['va']:#010x}: {dossier['asm']}\n"
                f"// {summary_line(recipe)}. The receiver and the argument are separate blocks on "
                f"each side (AGENTS.md\n"
                f"// §7.2), both planted before the call and both read back after it; "
                f"EV-{STORE_FIXTURE_EV} states the cases.\n")
        call = (f"  return CompareObjStoreArgDword(original, &rc::{NS}::{name},\n"
                f"                                  \"{name}\", {recipe['self']:#x}u, "
                f"{recipe['store']:#x}u,\n"
                f"                                  {self_size:#x}u, {child_size:#x}u);\n")
    pointer = POINTER.get(dossier["abi"], "Field38Fn")
    return f"{head}Totals {dossier['short']}({pointer} original) {{\n{call}}}\n"


WIDTH_PLANT = {
    # width -> (bytes to plant, expected answer for a given child VA)
    "kByte": ([0x74], lambda va: (va & 0xFFFFFF00) | 0x74),
    "kWord": ([0x74, 0xA2], lambda va: (va & 0xFFFF0000) | 0xA274),
    "kByteZero": ([0x74], lambda va: 0x74),
    "kWordZero": ([0x74, 0xA2], lambda va: 0xA274),
    "kByteSigned": ([0x80], lambda va: 0xFFFFFF80),
    "kWordSigned": ([0x00, 0x80], lambda va: 0xFFFF8000),
}
WIDTH_KEEP = {"kByte": 0xFFFFFF00, "kWord": 0xFFFF0000}


def noise(seed, word):
    return (seed ^ (word * 0x01010101)) & 0xFFFFFFFF


def imm(value):
    """How `draftbody` renders a displacement: bare below ten, hex above it."""
    if value < 0:
        return f"static_cast<uint32_t>({value})"
    return f"{value}u" if value <= 9 else f"0x{value:X}u"


def tail_lines(checks, indent):
    """`return (c0 ? b0 : 0u) + (c1 ? b1 : 0u);` over the rows, one contract per line."""
    out = [f"{indent}return ({checks[0][1]} ? {checks[0][0]:#x}u : 0u)"]
    for shift, condition in checks[1:]:
        out.append(f"{indent}       + ({condition} ? {shift:#x}u : 0u)")
    out[-1] += ";"
    return out


def probe_store_text(dossier):
    """The store form's row: one receiver block and one argument block per call, a tag per value."""
    recipe, name, va = dossier["recipe"], dossier["name"], dossier["va"]
    self_off, store_off = recipe["self"], recipe["store"]
    self_size, arg_size = block_sizes(recipe)
    self_word, store_word = self_off // 4, store_off // 4
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             f"         Scratch self({self_size:#x});",
             f"         Scratch arg({arg_size:#x});",
             "         for (size_t i = 0; i < self.words.size(); ++i) {",
             "           self.words[i] = 0x5A5A5A5Au ^ (static_cast<uint32_t>(i) * "
             "0x01010101u);",
             "         }",
             "         for (size_t i = 0; i < arg.words.size(); ++i) {",
             "           arg.words[i] = 0x6B6B6B6Bu ^ (static_cast<uint32_t>(i) * "
             "0x01010101u);",
             "         }",
             f"         self.words[{self_off:#x} / 4] = 0x003CA274u;",
             f"         const uint32_t got = guest_thiscall1(0x{va:08X}u)(self.va, arg.va);"]
    checks = [(0x10, f"arg.words[{store_off:#x} / 4] == 0x003CA274u"),
              (0x100, "got == 0x003CA274u"),
              (0x1000, f"self.words[{self_off:#x} / 4] == 0x003CA274u")]
    if store_word + 1 < arg_size // 4:
        checks.append((0x10000, f"arg.words[{(store_off + 4):#x} / 4] == "
                                f"{noise(0x6B6B6B6B, store_word + 1):#010x}u"))
    if self_word + 1 < self_size // 4:
        checks.append((0x100000, f"self.words[{(self_off + 4):#x} / 4] == "
                                 f"{noise(0x5A5A5A5A, self_word + 1):#010x}u"))
    lines += tail_lines(checks, "         ")
    lines.append("       }},")
    return "\n".join(lines) + "\n"


def probe_text(dossier):
    """One row of the patch-layer table: a tag, never an address.

    The fixture is the comparator's, cut down to one case, and every contract answers a bit of a
    small integer. The two calls the patch layer makes see *different* blocks, so a tag containing
    a VA would differ between them with no defect behind it.
    """
    if dossier["recipe"]["kind"] == "store-arg-dword":
        return probe_store_text(dossier)
    if dossier["recipe"]["kind"] == "abs-child-dword":
        return probe_abs_text(dossier)
    if dossier["recipe"]["kind"] == "abs-store-span":
        return probe_abs_store_text(dossier)
    recipe, name, va = dossier["recipe"], dossier["name"], dossier["va"]
    self_off, child_off = recipe["self"], recipe["child"]
    self_size, child_size = block_sizes(recipe)
    child_planted = (WIDTH_PLANT[recipe["width"]][0] if recipe["kind"] == "child-narrow"
                     else [0x74, 0xA2, 0x3C, 0x00])
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             f"         Scratch self({self_size:#x});"]
    if child_off is not None:
        lines.append(f"         Scratch child({child_size:#x});")
    lines += ["         for (size_t i = 0; i < self.words.size(); ++i) {",
              "           self.words[i] = 0x5A5A5A5Au ^ (static_cast<uint32_t>(i) * "
              "0x01010101u);",
              "         }"]
    if child_off is not None:
        lines += ["         for (size_t i = 0; i < child.words.size(); ++i) {",
                  "           child.words[i] = 0x6B6B6B6Bu ^ (static_cast<uint32_t>(i) * "
                  "0x01010101u);",
                  "         }"]
        for index, byte in enumerate(child_planted):
            lines.append(f"         child.bytes()[{child_off + index:#x}] = {byte:#04x}u;")
        lines.append(f"         self.at({self_off:#x}u) = child.va;")
    else:
        lines.append(f"         self.words[{self_off // 4}] = 0x003CA274u;")
    lines.append(f"         const uint32_t got = reinterpret_cast<Field38Fn>("
                 f"static_cast<uintptr_t>(0x{va:08X}u))(self.va);")
    checks = []
    if child_off is None:
        checks.append((0x10, "got == 0x003CA274u"))
        checks.append((0x8000, f"self.words[{self_off:#x} / 4] == 0x003CA274u"))
        for shift, neighbour in ((0x1, self_off // 4 - 1), (0x100, self_off // 4 + 1)):
            if 0 <= neighbour < self_size // 4:
                checks.append((shift, f"self.words[{neighbour:#x} / 4] == "
                                      f"{noise(0x5A5A5A5A, neighbour):#010x}u"))
    else:
        if recipe["kind"] == "child-dword":
            checks.append((0x10, "got == 0x003CA274u"))
        else:
            # A narrowed read hands back the child's own address with the low bytes replaced,
            # and a probe must not carry an address in its tag (the lambda allocates its own
            # block on each call). `got ^ child.va` cancels the pointer and leaves only the
            # bits the body replaced, so the condition holds for any block.
            keep = WIDTH_KEEP.get(recipe["width"], 0)
            answer = WIDTH_PLANT[recipe["width"]][1](0)
            checks.append((0x10, f"(got ^ child.va) == "
                                 f"({answer:#x}u ^ (child.va & {~keep & 0xFFFFFFFF:#x}u))"))
        for index, byte in enumerate(child_planted):
            checks.append((1 << index,
                           f"child.bytes()[{child_off + index:#x}] == {byte:#04x}u"))
        checks.append((0x8000, f"self.words[{self_off:#x} / 4] == child.va"))
    lines += tail_lines(checks, "         ")
    lines.append("       }},")
    return "\n".join(lines) + "\n"


def probe_abs_text(dossier):
    """The receiver-less row: plant the image slot for one call, take it back, answer a tag.

    The lambda runs twice (before and after the installation) on two *different* child blocks, so
    the tag cannot contain a VA: `got` is the planted dword, and `slot_now == child.va` is a
    statement about one call's own block.
    """
    recipe, name, va = dossier["recipe"], dossier["name"], dossier["va"]
    root, child = recipe["root"], recipe["child"]
    child_size = block_sizes(recipe)[1]
    word = child // 4
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             f"         Scratch child({child_size:#x});",
             "         for (size_t i = 0; i < child.words.size(); ++i) {",
             "           child.words[i] = 0x6B6B6B6Bu ^ (static_cast<uint32_t>(i) * "
             "0x01010101u);",
             "         }",
             f"         child.words[{word:#x}] = 0x003CA274u;",
             f"         const uint32_t root_before = guest::ref<uint32_t>({root:#x}u);",
             "         uint32_t got = 0;",
             "         uint32_t slot_now = 0;",
             "         {",
             f"           AbsoluteSlot slot({root:#x}u, child.va);",
             f"           got = reinterpret_cast<AbsSlotFn>("
             f"static_cast<uintptr_t>(0x{va:08X}u))();",
             "           slot_now = slot.current();",
             "         }",
             f"         const uint32_t root_after = guest::ref<uint32_t>({root:#x}u);"]
    checks = [(0x10, "got == 0x003CA274u"),
              (0x100, "slot_now == child.va"),
              (0x1000, "root_after == root_before"),
              (0x10000, f"child.words[{word:#x}] == 0x003CA274u")]
    if word + 1 < child_size // 4:
        checks.append((0x100000, f"child.words[{word + 1:#x}] == "
                                 f"{noise(0x6B6B6B6B, word + 1):#010x}u"))
    lines += tail_lines(checks, "         ")
    lines.append("       }},")
    return "\n".join(lines) + "\n"


def probe_abs_store_text(dossier):
    """The constant-table writer's row: one plant, one call, a digest of the span as the tag.

    The span is twenty-odd dwords, so this row cannot pack one flag bit per word the way the
    pointer forms do. The tag is an ordered fold of the captured words (FNV-1a), which is
    comparable across the two calls the patch layer makes because the plant is deterministic and
    the body writes constants: nothing the fold reads depends on an address. `AbsoluteSpan`
    restores the image when the lambda returns, so the stand's end-of-run image CRC still sees the
    original bytes.
    """
    recipe, name, va = dossier["recipe"], dossier["name"], dossier["va"]
    if recipe["answer"] is not None:
        fn = "AbsSlotFn"
        call = (f"         const uint32_t got = reinterpret_cast<{fn}>("
                f"static_cast<uintptr_t>(0x{va:08X}u))();")
    else:
        fn = "AbsSpanStoreFn"
        call = (f"         reinterpret_cast<{fn}>("
                f"static_cast<uintptr_t>(0x{va:08X}u))();")
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             f"         AbsoluteSpan span(0x{recipe['span']:X}u, "
             f"0x{recipe['span_words']:X}u);",
             "         span.plant(0x5A5A5A5Au, 1u);",
             call,
             "         std::vector<uint32_t> have;",
             "         span.capture(have);",
             "         uint32_t tag = 0x811C9DC5u;"]
    if recipe["answer"] is not None:
        lines.append("         tag = (tag ^ got) * 0x01000193u;")
    lines += ["         for (uint32_t word : have) {",
              "           tag = (tag ^ word) * 0x01000193u;",
              "         }",
              "         return tag;",
              "       }},"]
    return "\n".join(lines) + "\n"


def mutation_text(dossier):
    """Three `old=>new` rows that the fixture has to see: the field, the store, its width."""
    recipe = dossier["recipe"]
    if recipe["kind"] == "store-arg-dword":
        return store_mutation_text(dossier)
    if recipe["kind"] == "abs-child-dword":
        return abs_mutation_text(dossier)
    if dossier["recipe"]["kind"] == "abs-store-span":
        return abs_store_mutation_text(dossier)
    rows = []
    self_disp = recipe["self"]
    rows.append((f"field +{self_disp:#x}",
                 f"guest::ref<uint32_t>(self_va + {imm(self_disp)})",
                 f"guest::ref<uint32_t>(self_va + {imm(self_disp + 4)})"))
    if recipe["child"] is None:
        rows.append(("width dword->byte",
                     f"guest::ref<uint32_t>(self_va + {imm(self_disp)})",
                     f"guest::ref<uint8_t>(self_va + {imm(self_disp)})"))
    else:
        child = recipe["child"]
        rows.append((f"child +{child:#x}",
                     f"+ {imm(child)}",
                     f"+ {imm(child + 4)}"))
    rows.append(("answer +1", "return eax;", "return eax + 1u;"))
    return "".join(f"{old}=>{new}\n" for _label, old, new in rows)


STORE_LINE_RE = re.compile(r"^guest::ref<(?P<width>uint\d+_t)>\((?P<base>.+?)\) = "
                           r"(?P<src>[^;]+);$")


def store_mutation_text(dossier):
    """The three rows that prove `CompareObjStoreArgDword` can fail, on the store form's own terms.

    Field offset: the receiver field moves, so the stored word holds a neighbour's noise.
    Store offset: the argument word moves, so the word the fixture reads back is untouched.
    Width: the store becomes a byte, so the three bytes above it keep their noise.
    """
    recipe = dossier["recipe"]
    self_off, store_off = recipe["self"], recipe["store"]
    store_line, base, src = None, None, None
    for line in dossier["body"]:
        # The rendered line carries the instruction as a trailing comment; the anchor is the
        # code alone, because that is what `cycle.py mutate` rewrites.
        code = line.split("  // ")[0].strip()
        match = STORE_LINE_RE.match(code)
        if match is not None:
            store_line, base, src = code, match.group("base"), match.group("src")
            break
    if store_line is None:
        return ""
    rows = [
        (f"field +{self_off:#x}",
         f"self_va + {imm(self_off)}",
         f"self_va + {imm(self_off + 4)}"),
        (f"store +{store_off:#x}",
         store_line,
         f"guest::ref<uint32_t>({base} + {imm(store_off + 4)}) = {src};"),
        ("width dword->byte",
         store_line,
         f"guest::ref<uint8_t>({base}) = static_cast<uint8_t>({src});"),
    ]
    return "".join(f"{old}=>{new}\n" for _label, old, new in rows)


def abs_mutation_text(dossier):
    """The three rows that prove `CompareAbsRootChildDword` can fail, on its own terms.

    Child offset: the field load moves one word up, so EAX is the complement word the fixture
    planted there and not the value. Width: the dword load becomes a byte, so the answer keeps only
    the low byte of the planted value. Answer: the body adds one, so the value is off by one. The
    absolute operand itself is *not* a row: moving it names a different slot of the image, whose
    content the fixture never planted, so the row would test the image and not the fixture.
    """
    recipe = dossier["recipe"]
    child = recipe["child"]
    load = None
    for line in dossier["body"]:
        code = line.split("  // ")[0].strip()
        if re.search(r"guest::ref<uint32_t>\(eax(?: \+ 0x[0-9a-f]+u)?\)", code):
            load = code
            break
    if load is None:
        return ""
    # A child at `+0` is rendered as `guest::ref<uint32_t>(eax)`, with no displacement to move.
    base = f"eax + {imm(child)}" if child else "eax)"
    moved = f"eax + {imm(child + 4)}" if child else "eax + 0x4u)"
    rows = [
        (f"child +{child:#x}", base, moved),
        ("width dword->byte",
         load,
         load.replace("guest::ref<uint32_t>(eax", "guest::ref<uint8_t>(eax", 1)),
        ("answer +1", "return eax;", "return eax + 1u;"),
    ]
    return "".join(f"{old}=>{new}\n" for _label, old, new in rows)


def store_line(slot, src):
    """How `draftbody` renders one constant store, because the mutation rows edit that text."""
    value = src if src == "eax" else f"0x{int(src, 16):X}u"
    return f"guest::ref<uint32_t>(0x{slot:X}u) = {value};"


def abs_store_mutation_text(dossier):
    """Four rows that prove `CompareAbsStoreSpan` can fail, on the writer's own terms.

    Slot: the first store moves one word up, so the word it should have written keeps its planted
    sentinel. Value: the second store writes a different constant. Drop: the second store
    disappears. Width: the second store becomes a byte, so the three bytes above it keep theirs.
    The absolute operand itself is still not a row -- moving a whole table names different slots
    of the image, and an unplanted word there tests the image, not the fixture.
    """
    recipe = dossier["recipe"]
    stores = [(slot, src) for slot, _size, src in recipe["stores"]]
    first_slot, first_src = stores[0]
    second_slot, second_src = stores[min(1, len(stores) - 1)]
    second = store_line(second_slot, second_src)
    if second_src == "eax":
        changed = store_line(second_slot, "eax + 1u")
        low = "static_cast<uint8_t>(eax)"
    else:
        changed = store_line(second_slot, f"0x{int(second_src, 16) + 1:X}")
        low = f"0x{int(second_src, 16) & 0xFF:X}u"
    rows = [
        (f"slot +{first_slot:#x}",
         store_line(first_slot, first_src),
         store_line(first_slot + 4, first_src)),
        (f"value [{second_slot:#x}]", second, changed),
        ("drop a store", second, "(void)0;"),
        ("width dword->byte", second,
         f"guest::ref<uint8_t>(0x{second_slot:X}u) = {low};"),
    ]
    return "".join(f"{old}=>{new}\n" for _label, old, new in rows)


def evidence_text(dossier):
    recipe, va, name, ev = dossier["recipe"], dossier["va"], dossier["name"], dossier["ev"]
    self_off = recipe["self"]
    asm = dossier["asm"]
    abi = dossier["abi"]
    width = recipe["width"]
    if recipe["kind"] == "get-dword":
        what = (f"`{asm}` -- reads the 32-bit field at `+{self_off:#x}` of the object in ECX and "
                f"answers it. Nothing else: no branch, no call, no store, and `ret` with no "
                f"operand.")
        traps = (f"Zero. The load writes all of EAX, so the answer does not depend on what the "
                 f"caller left in it, and the field is word aligned, so one `guest::ref<uint32_t>` "
                 f"is the whole body.")
        stand = (f"`CompareObjGetFieldDword` (shared, EV-2779): six values in six variants, six "
                 f"contracts each (`want == have`, `want == value`, `have == value`, and both "
                 f"blocks unmoved), so a load from the wrong offset, a wider or narrower load and "
                 f"a body that stores instead of loading are all visible.")
    elif recipe["kind"] == "child-dword":
        what = (f"`{asm}` -- reads the pointer at `+{self_off:#x}` of the object in ECX, then the "
                f"32-bit field at `+{recipe['child']:#x}` of the object it points at, and answers "
                f"that. Two loads, one level of indirection, `ret` with no operand.")
        traps = (f"The answer lives in a block the object *points at*, so the fixture has to plant "
                 f"the pointer itself, per side: one shared block would make the two sides read "
                 f"each other's memory and compare an absolute address (AGENTS.md §7.2). Every "
                 f"other word of both blocks carries a per-word pattern, so a load from a "
                 f"neighbouring offset answers that pattern instead of the planted value.")
        stand = (f"`CompareObjLoadChildDword` (shared, EV-2779): three variants by four values, "
                 f"each side on its own `self`/`child` pair with `self.at({self_off:#x})` planted "
                 f"to that side's child, and six contracts per case -- `want == value`, `have == "
                 f"value` and both blocks unmoved on both sides.")
    elif recipe["kind"] == "abs-child-dword":
        what = (f"`{asm}` -- reads the dword at the absolute guest address `{recipe['root']:#x}` "
                f"into EAX, then the 32-bit field at `+{recipe['child']:#x}` of the object that "
                f"dword points at, and answers that. No receiver register at all: the object is "
                f"named by a fixed address, and `ret` pops nothing.")
        traps = (f"Both sides run in the same process against the same mapped image, so an "
                 f"absolute operand is the *same address* on both sides -- the one case where the "
                 f"fixture may not give each side its own object (AGENTS.md §7.2). `AbsoluteSlot` "
                 f"records the image dword, plants that side's child VA, and puts the original "
                 f"back when the scope closes; the comparator re-reads the slot after each side "
                 f"and refuses the case if the dword did not come back, because a leftover tag "
                 f"would change the next case and the image CRC `recomp.py diff` compares. The "
                 f"slot itself is admitted only when the XBE marks its section writable: "
                 f"`{recipe['root']:#x}` is in `{A.guest_image().section_for_va(recipe['root'])['name']}` "
                 f"(flags {A.guest_image().section_for_va(recipe['root'])['flags']:#04x}), and a "
                 f"`mov eax,[0x3c80e8]` on `.rdata` is refused by name instead -- planting a "
                 f"constant table is not state, it is editing the image.")
        stand = (f"`CompareAbsRootChildDword` (shared, EV-{ABS_FIXTURE_EV}): three variants by "
                 f"four values, the image slot planted per call and restored per call, the child "
                 f"block per side, and seven contracts per case -- `want == value`, `have == "
                 f"value`, both slots held that side's own child, the image dword came back, and "
                 f"neither child block moved. The word above the field is the complement of the "
                 f"field, so a load one word too high answers a value that cannot be `value`.")
    elif recipe["kind"] == "abs-store-span":
        slots = recipe["stores"]
        steps = asm.split(" ; ")
        if len(steps) > 9:
            # A switch table is 27 stores; quoting the whole listing in the prose makes the
            # section unreadable and adds nothing the body file and the listing do not already say.
            brief = " ; ".join(steps[:8]) + (f" ; ... ({len(steps) - 9} further store(s)) ; ret")
            table = (f"the span is written by {len(slots)} stores in the order the bytes make "
                     f"them, every slot and every value in the body file and in the listing")
        else:
            brief = asm
            table = ", ".join(f"`[{slot:#x}] <- {src}`" for slot, _sz, src in slots)
        what = (f"`{brief}` -- writes the `{recipe['first_slot']:#x}..{recipe['last_slot']:#x}` "
                f"table of constant dwords in place: {table}. No read, no receiver, no branch; "
                f"{'EAX is set to the first constant and answers it' if recipe['answer'] is not None else 'EAX is never written, so the body answers nothing'}"
                f" and `ret` pops nothing.")
        traps = (f"The body stores into the *image*, not into a block a fixture allocated: "
                 f"`{recipe['first_slot']:#x}` is in "
                 f"`{A.guest_image().section_for_va(recipe['first_slot'])['name']}` "
                 f"(flags {A.guest_image().section_for_va(recipe['first_slot'])['flags']:#04x}), "
                 f"the same address on both sides and the same bytes on both runs, so the two "
                 f"sides are serialised over one span instead of given one each (AGENTS.md §7.2). "
                 f"`AbsoluteSpan` records every word of the span before the first plant and puts "
                 f"them back when the scope closes, and the span is planted again between the two "
                 f"calls so the second side starts from the bytes the first one started from -- "
                 f"without that replay the second side would be measured on the first side's "
                 f"output and a body that writes nothing would pass. Every word carries its own "
                 f"planted value and the span is {GUARD_WORDS} dwords wider at each end than the "
                 f"slots, so a store that moved one word keeps the intended word at its sentinel "
                 f"and shows as a word-by-word mismatch rather than a fault (EV-5281). The "
                 f"restore is a contract per case and not an assumption: the span is re-read "
                 f"after it and compared with the recorded words, because a leftover tag would "
                 f"change the next case and the image CRC the stand compares at the end. A "
                 f"store body whose slots are in `.rdata` is refused by name instead -- planting "
                 f"a constant table is editing the image, not state.")
        stand = (f"`CompareAbsStoreSpan` (shared, EV-{ABS_STORE_FIXTURE_EV}): three variants by "
                 f"three seeds, each case planting the span, running the original, capturing, "
                 f"planting again, running the translation, capturing and restoring. Contracts: "
                 f"every word of the span and of both guards equal between the sides"
                 f"{', the answer equal on both sides' if recipe['answer'] is not None else ''}, "
                 f"and the span restored word for word. The comparison is over values only -- "
                 f"these bodies store constants, so no per-side address ever enters it.")
    elif recipe["kind"] == "store-arg-dword":
        what = (f"`{asm}` -- reads the 32-bit field at `+{self_off:#x}` of the object in ECX into "
                f"EAX, takes the caller's stack argument (`[ebp + 8]`) into ECX, and stores EAX "
                f"into the word at `+{recipe['store']:#x}` of the object that argument points "
                f"at. A field copy: the receiver is the *source*, the argument the destination, "
                f"and the answer left in EAX is the value that was copied.")
        traps = (f"The frame is real but empty: `push ebp` / `mov ebp, esp` / `pop ebp` exists "
                 f"only so the argument can be named at `[ebp + 8]`, so the fixture supplies that "
                 f"word the way a caller does -- the `guest_thiscall1` stub pushes the argument "
                 f"register and the body's `ret 4` drops it again. The store goes through a "
                 f"pointer the fixture does *not* allocate, so both blocks are planted per side "
                 f"and only one word of the argument block is a contract: the destination word. "
                 f"EAX is deliberately not one: it holds the copied value only by accident of "
                 f"register allocation, and pinning it would turn a coincidence into a "
                 f"requirement.")
        stand = (f"`CompareObjStoreArgDword` (shared, EV-2780): three variants by four values, "
                 f"each side on its own receiver/argument pair, with the receiver's field planted "
                 f"per side and six contracts per case -- the stored word equals the planted field "
                 f"on both sides, neither receiver block moved, and every other word of both "
                 f"argument blocks unchanged.")
    else:
        keep = width == "kByte"
        what = (f"`{asm}` -- reads the pointer at `+{self_off:#x}` of the object in ECX, then the "
                f"{'byte' if keep or width in ('kByteZero', 'kByteSigned') else 'word'} at "
                f"`+{recipe['child']:#x}` of the object it points at, and answers it in EAX.")
        if width == "kByte" or width == "kWord":
            traps = (f"The narrow load writes only {'AL' if width == 'kByte' else 'AX'}: the rest "
                     f"of EAX keeps the child pointer the previous instruction put there, so the "
                     f"answer is an address with a field spliced into its low "
                     f"{'byte' if width == 'kByte' else 'word'}. That is a *per-side* statement, "
                     f"which is why the fixture computes it from that side's own child VA and "
                     f"never compares the two answers with each other. It also means the recipe "
                     f"only admits a body that writes EAX in full first -- with no preceding "
                     f"32-bit load, the answer would be the caller's own residue and no fixture "
                     f"could state it.")
        else:
            sign = "sign" if width.endswith("Signed") else "zero"
            traps = (f"`{asm.split(';')[0]}` {sign}-extends into all of EAX, so unlike the `mov "
                     f"al` form the answer contains no address and the whole value is the "
                     f"contract. The {sign} extension is the part a wrong fixture misses: an "
                     f"unsigned read of `0x80` answers `0x80`, not `0xFFFFFF80`.")
        stand = (f"`CompareObjLoadChildSubDword(..., SubDwordWidth::{width})` (shared, EV-2779): "
                 f"three variants by five values, each side on its own blocks, with the expectation "
                 f"computed from that side's child VA -- `(child.va & keep) | answer` -- and six "
                 f"contracts per case.")
    store = recipe["kind"] == "store-arg-dword"
    receiverless = recipe["kind"] in ("abs-child-dword", "abs-store-span")
    writer = recipe["kind"] == "abs-store-span"
    epilogue = ("`ret 4`, so the body is `__thiscall` with ECX as the receiver and one stack word"
                if store else
                "`ret` with no operand, ECX is never read, so the body is `__cdecl` with no "
                "parameters at all"
                if receiverless else
                "`ret` with no operand, so the body is `__thiscall` with nothing but ECX as the "
                "receiver and no stack arguments")
    rows = ("the slot of one store, the value of another, one store dropped and the width of "
            "another.\n" if writer else
            "the field offset, the store offset and the store width.\n" if store else
            "the child offset, the load width and the answer.\n" if receiverless else
            "the field offset, the load width (or the child offset) and the answer.\n")
    return (
        f"## EV-{ev:04d} -- {va:#010x}: {summary_line(recipe)}\n"
        f"\n"
        f"**What it does.** {what}\n"
        f"\n"
        f"**Evidence.** The listing (`assets/logs/accel/{va:08x}/FUN_{va:08X}.asm.txt`) is the "
        f"instruction sequence quoted above and ends in {epilogue}: `Abi::{abi}`. "
        f"`draftbody.py` drafts it with no TODO left, and the lane's recipe (`{recipe['kind']}`) "
        f"re-read the same listing, so the fixture and the body come from one source.\n"
        f"\n"
        f"**Traps.** {traps}\n"
        f"\n"
        f"**Stand.** {stand} The probe answers a tag, not a value: the two calls the patch layer "
        f"makes see different blocks, so anything containing a VA would differ with no defect "
        f"behind it. `cycle.py mutate` proves the fixture can fail on the rows in "
        f"`assets/logs/accel/{va:08x}/mutate.txt` -- {rows}"
    )


def todo_text(dossier):
    fixture = {  # the shared comparator each recipe's stand rests on
        "store-arg-dword": STORE_FIXTURE_EV,
        "abs-child-dword": ABS_FIXTURE_EV,
        "abs-store-span": ABS_STORE_FIXTURE_EV,
    }.get(dossier["recipe"]["kind"], FIXTURE_EV)
    return (f"- [x] EV-{dossier['ev']:04d} -- {dossier['va']:#010x} `{dossier['name']}` "
            f"({dossier['size']} B, {dossier['recipe']['kind']}): landed by "
            f"`lane_drafts.py`; stand `{dossier['helper']}` (EV-{fixture}).\n")


# ---------------------------------------------------------------------------------------
# planning
# ---------------------------------------------------------------------------------------
def translated():
    return cycle.translations()


def select(args, cap=None):
    """(members, refusals) over the pool, sorted by size then VA."""
    known = translated()
    only = {int(item, 16) for item in (args.only or "").split(",") if item.strip()}
    if args.redraft:
        if not only:
            raise SystemExit("lane: --redraft needs --only, the members it regenerates the "
                             "dossier of")
        pool = sorted((known[va]["size"], va) for va in only if va in known)
        for va in sorted(only - set(known)):
            print(f"[lane] {va:#010x} is not landed: drop --redraft to plan it", file=sys.stderr)
    else:
        pool = sorted((size, va) for size, va in poolsurvey.survey()["clean"]
                      if args.min_size <= size <= args.max_size and va not in known)
        if only:
            pool = [(size, va) for size, va in pool if va in only]
            for va in sorted(only - {va for _s, va in pool}):
                print(f"[lane] {va:#010x} is not in the {args.min_size}-{args.max_size} B pool"
                      f"{' or is already translated' if va in known else ''}", file=sys.stderr)
    members, refused = [], []
    for size, va in pool:
        draft = DB.draft(va, cap)
        if draft is None:
            refused.append((va, size, "the drafter has no listing for it"))
            continue
        recipe, problem = classify(draft)
        if recipe is None:
            refused.append((va, size, problem))
            continue
        members.append({"va": va, "size": size, "draft": draft, "recipe": recipe})
    if args.limit:
        members = members[:args.limit]
    return members, refused


def plan_members(members, refused, args):
    print(f"[lane] pool {args.min_size}-{args.max_size} B, untranslated, "
          f"{len(members) + len(refused)} candidate(s)")
    for member in members:
        recipe = member["recipe"]
        width = f" {recipe['width']}" if recipe["width"] else ""
        print(f"       {member['va']:#010x}  {member['size']:>3} B  {recipe['kind']}{width}"
              f"  self=+{recipe['self']:#x}"
              + (f" child=+{recipe['child']:#x}" if recipe.get("child") is not None else "")
              + (f" root={recipe['root']:#x}" if recipe.get("root") is not None else "")
              + (f" span={recipe['span']:#x}+{recipe['span_words']:#x}"
                 f"/{len(recipe['stores'])} slots" if recipe["kind"] == "abs-store-span" else ""))
    print(f"[lane] coverable: {len(members)} of {len(members) + len(refused)} candidate(s)")
    if refused:
        counts = {}
        for _va, _size, reason in refused:
            counts[reason] = counts.get(reason, 0) + 1
        print(f"[lane] refused: {len(refused)}")
        for reason, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
            print(f"       {count:>5}  {reason}")
    return members


def dossiers(members, args):
    """The dossier per member: the numbers the stand, the prose and the mutation rows need."""
    known = translated()
    start = (args.ev_first if args.ev_first
             else max(list(A.ssewave_existing_ids())
                      + [FIXTURE_EV, STORE_FIXTURE_EV, ABS_FIXTURE_EV]) + 1)
    out = []
    for index, member in enumerate(members):
        va, recipe, draft = member["va"], member["recipe"], member["draft"]
        ev = start + index
        if ev > MAX_EV:
            print(f"[lane] EV-{ev:04d} is past EV-{MAX_EV}: the batch stops at "
                  f"{len(out)} member(s)", file=sys.stderr)
            break
        name = f"RCF_LeafDrafts_{va:08X}"
        short = f"CompareLeafDrafts{va:08X}"
        info = f"kInfoLeafDrafts{va:08X}"
        asm = " ; ".join(" ".join(raw.strip().split()[1:]) for raw in draft.listing)
        dossier = {
            "va": va, "ev": ev, "name": name, "short": short, "info": info, "ns": args.ns,
            "size": draft.size if draft.size is not None else member["size"],
            "recipe": recipe, "asm": asm.replace(" ; ret", " ; ret"),
            # The convention comes from the epilogue and nothing else (AGENTS.md §7.1.4): `ret`
            # pops nothing, `ret 4` pops one word, and `classify` has already refused every body
            # whose epilogue did not resolve.
            "abi": (f"kCdecl" if recipe["kind"] in ("abs-child-dword", "abs-store-span")
                    else f"kThiscall{draft.words}"),
            "helper": (KIND_HELPER.get(recipe["kind"]) or WIDTH_HELPER),
        }
        dossier["body"] = body_lines(draft, recipe)
        if recipe["kind"] == "abs-child-dword":
            # No receiver register, no stack word: the epilogue is a bare `ret` and ECX is never
            # read, so the only convention the bytes support is a parameterless `__cdecl`.
            dossier["proto"] = f"uint32_t __cdecl {name}();"
        elif recipe["kind"] == "abs-store-span":
            # Same epilogue, and the writer's answer exists only when the body itself writes EAX:
            # a `uint32_t` prototype over a body that never touches EAX would declare a result the
            # original does not define.
            dossier["proto"] = (f"uint32_t __cdecl {name}();" if recipe["answer"] is not None
                                else f"void __cdecl {name}();")
        else:
            params = ", ".join(["uint32_t self_va"]
                               + [f"uint32_t arg{index}" for index in range(1, draft.words + 1)])
            dossier["proto"] = f"uint32_t __fastcall {name}({params});"
        dossier["decl"] = dossier["proto"]
        dossier["summary"] = (f"`{asm}` -- {summary_line(recipe)}, read by the byte recipe of "
                              f"`lane_drafts.py`.")
        if va in known and not args.redraft:
            continue
        if va in known:
            # A redraft re-reads the bytes of a body the lane already landed: the EV comes back
            # from its own `RC-MANIFEST` line, because the texts must keep the id they were
            # committed under.
            dossier["ev"] = int(known[va]["ev"].split("-")[-1], 10)
        out.append(dossier)
    return out


# ---------------------------------------------------------------------------------------
# header bookkeeping
# ---------------------------------------------------------------------------------------
def ensure_header(dossier):
    """The declaration and the `extern kInfo` line, before `scaffold` looks for its anchor."""
    text = HEADER.read_text(encoding="utf-8")
    if f"extern const Function {dossier['info']};" in text:
        return
    anchor = "}  // namespace rc::leafdrafts"
    if anchor not in text:
        print(f"[lane] {HEADER.name} has no `{anchor}` to extend", file=sys.stderr)
        return
    block = (f"// {dossier['va']:#010x} — {summary_line(dossier['recipe'])} (`{dossier['asm']}`).\n"
             f"{dossier['proto']}\n"
             f"extern const Function {dossier['info']};\n\n")
    text = text.replace(anchor, block + anchor, 1)
    cycle.retrying_write(HEADER, text)


def prune_header():
    """Drop an `extern` whose definition never reached a translation file."""
    text = HEADER.read_text(encoding="utf-8")
    defined = "\n".join(path.read_text(encoding="utf-8", errors="replace")
                        for path in sorted(cycle.FUNC_DIR.glob("*.cpp")))
    lines = text.split("\n")
    kept, dropped = [], []
    for index, line in enumerate(lines):
        m = re.match(r"^extern const Function (\w+);$", line)
        if m and f"const Function {m.group(1)}{{" not in defined.replace(" ", " "):
            dropped.append(m.group(1))
            # The prototype is the line directly above, and the `// VA — …` line above that.
            while kept and (kept[-1].startswith("uint32_t __fastcall ") or
                            kept[-1].startswith("uint32_t __cdecl ") or
                            kept[-1].startswith("void __cdecl ") or
                            kept[-1].startswith("// ") or not kept[-1].strip()):
                kept.pop()
            kept.append("")
            continue
        kept.append(line)
    if dropped:
        text = "\n".join(kept)
        text = re.sub(r"\n{3,}", "\n\n", text)
        cycle.retrying_write(HEADER, text)
        print(f"[lane] header pruned: {', '.join(dropped)}")
    return dropped


def annotate(dossier):
    """The prose that makes the body readable in place, above its `RC-MANIFEST` line."""
    info = translated().get(dossier["va"])
    if info is None:
        return
    path = Path(info["path"])
    text = path.read_text(encoding="utf-8")
    marker = "// RC-MANIFEST:"
    if marker not in text or f"EV-{dossier['ev']:04d} --" in text:
        return
    summary = summary_line(dossier["recipe"])
    store = dossier["recipe"]["kind"] == "store-arg-dword"
    receiverless = dossier["recipe"]["kind"] == "abs-child-dword"
    writer = dossier["recipe"]["kind"] == "abs-store-span"
    widths = ("the same load and store widths" if store else "the same load width")
    abi = ("`__thiscall` with ECX as the source and one stack word, `ret 4`" if store else
           f"`__cdecl`, ECX never read, no parameter and plain `ret`, on the absolute slot "
           f"`{dossier['recipe']['root']:#x}`" if receiverless else
           f"`__cdecl`, ECX never read, no parameter and plain `ret`, on the absolute span "
           f"`{dossier['recipe']['span']:#x}` ({dossier['recipe']['span_words']:#x} dwords)"
           if writer else
           "`__thiscall` with nothing but ECX, plain `ret`")
    note = (f"// EV-{dossier['ev']:04d} -- `{dossier['asm']}`.\n"
            f"//\n"
            f"// {summary[:1].upper()}{summary[1:]}, answered exactly as the guest does it:\n"
            f"// {widths}, the same order, and no branch the original does not take.\n"
            f"// {abi} (EV-{dossier['ev']:04d}).\n")
    text = text.replace(marker, note + marker, 1)
    cycle.retrying_write(path, text)


# ---------------------------------------------------------------------------------------
# apply
# ---------------------------------------------------------------------------------------
def write_dossier(dossier):
    """The audit trail every lane leaves: body, comparator, probe, prose, mutation rows."""
    work = A.WORK / f"{dossier['va']:08x}"
    work.mkdir(parents=True, exist_ok=True)
    (work / "body.cpp").write_text("\n".join(dossier["body"]) + "\n", encoding="utf-8")
    (work / "comparator.cpp").write_text(comparator_text(dossier), encoding="utf-8")
    (work / "probe.cpp").write_text(probe_text(dossier), encoding="utf-8")
    (work / "mutate.txt").write_text(mutation_text(dossier), encoding="utf-8")
    (work / "evidence.md").write_text(evidence_text(dossier), encoding="utf-8")
    (work / "todo.md").write_text(todo_text(dossier), encoding="utf-8")
    return work


def rehearse(items):
    return A.ssewave_rehearse(items, label="lane", comparator_fn=comparator_text,
                              probe_fn=probe_text)


def apply_batch(items, args):
    before = len(translated())
    placed = A.ssewave_place(items, book=args.book, label="lane",
                             comparator_fn=comparator_text, probe_fn=probe_text)
    for item in items:
        if placed and any(member["va"] == item["dossier"]["va"] for member in placed):
            annotate(item["dossier"])
    return placed, len(translated()) - before


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="lane_drafts.py",
        description="Bulk-land the tiny leaf bodies `draftbody.py` drafts with no TODO.",
        epilog="The lane refuses what one shared fixture cannot state and prints why; the "
               "refusal histogram is its TODO list.")
    parser.add_argument("action", nargs="?", default="plan", choices=["plan", "apply"],
                        help="plan (default): select and classify; apply: land the batch")
    parser.add_argument("--min-size", type=int, default=10, help="smallest body, in bytes (10)")
    parser.add_argument("--max-size", type=int, default=40, help="largest body, in bytes (40)")
    parser.add_argument("--limit", type=int, default=0, help="stop after N coverable members")
    parser.add_argument("--only", default="", help="comma-separated VAs to restrict the pool to")
    parser.add_argument("--ev-first", type=int, default=0,
                        help=f"first EV id to use (default: one past the highest allocated; "
                             f"never past EV-{MAX_EV:04d})")
    parser.add_argument("--ns", default=DEFAULT_NS, help=f"namespace ({DEFAULT_NS})")
    parser.add_argument("--batch", type=int, default=8,
                        help="members per scaffold/build/diff pass (8)")
    parser.add_argument("--apply", action="store_true", help="same as the `apply` action")
    parser.add_argument("--rehearse", action="store_true",
                        help="chain the wire insertions in memory and stop: nothing is written")
    parser.add_argument("--redraft", action="store_true",
                        help="with --only: regenerate the dossier texts of members already "
                             "landed (their EV is read back from the body)")
    parser.add_argument("--book", action="store_true",
                        help="hand the finished evidence/todo texts to `accel.py book`")
    args = parser.parse_args(argv)
    if args.apply:
        args.action = "apply"
    if args.batch < 1:
        parser.error("--batch must be at least 1")

    cap = DB.A.disassembler()
    members, refused = select(args, cap)
    plan_members(members, refused, args)
    if not members:
        print("[lane] nothing to do")
        return 1 if refused else 0
    dossiers_ = dossiers(members, args)
    if not dossiers_:
        print("[lane] nothing to do")
        return 0
    items = [{"dossier": dossier} for dossier in dossiers_]
    for item in items:
        write_dossier(item["dossier"])
    print(f"[lane] {len(items)} member(s), EV-{items[0]['dossier']['ev']:04d}.."
          f"EV-{items[-1]['dossier']['ev']:04d}, dossiers under "
          f"{A.WORK.relative_to(cycle.ROOT)}")
    if args.action == "plan":
        if args.rehearse:
            return rehearse(items)
        print("[lane] plan only: nothing written outside the dossiers (pass `apply`)")
        return 0
    if args.rehearse:
        return rehearse(items)
    landed, added = 0, 0
    for start in range(0, len(items), args.batch):
        chunk = items[start:start + args.batch]
        for item in chunk:
            ensure_header(item["dossier"])
        placed, count = apply_batch(chunk, args)
        landed += len(placed or [])
        added += count
    prune_header()
    print(f"[lane] {landed} body/bodies placed, {added} translation(s) newly registered")
    return 0 if landed == len(items) else 1


if __name__ == "__main__":
    sys.exit(main())
