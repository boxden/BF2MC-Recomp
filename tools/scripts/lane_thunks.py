#!/usr/bin/env python3
"""lane_thunks.py -- the absolute-slot virtual-dispatch thunk lane (AGENTS.md 7).

The largest untranslated group in the pool is one fifteen-byte body:

    55           push ebp
    8B EC        mov  ebp, esp
    8B 0D <s>    mov  ecx, dword ptr [<global slot>]     ; the singleton, 79 distinct slots
    8B 01        mov  eax, dword ptr [ecx]               ; its vtable
    5D           pop  ebp
    FF 60 <d>    jmp  dword ptr [eax + <disp>]           ; tail jump, 10 distinct slots

An eighteen-byte form carries the same displacement as a dword (`FF A0 <d32>`). `accel.py
census`/`pick` refuse the whole group ("indirect-jmp", "jump-table"), which is right for a
body-translation lane and wrong here: the body is a virtual dispatch, `singleton->vfn_k(args...)`,
and AGENTS.md 7.2 already sanctions the stand it needs ("dynamic vtable calls through an RWX page
with logger stubs"). This lane builds that stand and writes the bodies.

What the bytes fix, and what they do not:

  * the singleton is read from a fixed dword, its vtable from `[object+0]`, and control leaves
    through `[vtable + disp]` with `ECX = object` and the caller's frame untouched;
  * every one of the 79 slots lies in the zero-filled tail of `.data`, so the object, the table
    and the class exist only at runtime and no class may be named;
  * 488 of 489 bodies have no direct call site at all (the one exception is 0x000479E0): they are
    reached through pointer tables, so the arity is not derivable from a caller.

The arity therefore stays out of the translation, exactly as `RCF_Obj_CallSlotDC569A0` (EV-0342)
and `RCF_Obj_DispatchSlot1` (EV-0369) already do it: a naked transcription ending in the tail
jump, declared `Abi::kThiscall0`, "the arity belongs to the caller".

`--dry-run` (the default) writes nothing. `--apply` refuses until the stand helper exists in
`src/recomp/diff/diff_internal.h`; `--print-header` prints that helper, which is the one piece
this lane cannot supply itself without editing a shared file.
"""

import argparse
import collections
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accel  # noqa: E402
import cycle  # noqa: E402
import xbe  # noqa: E402

ROOT = cycle.ROOT
IMAGE = ROOT / "game" / "Default.xbe"
# `--book` runs `accel.ssewave_book`, which reads `assets/logs/accel/<va>/evidence.md`; a dossier
# written anywhere else is silently not booked (no prose, no EV section, and `preflight` then fails
# on every body of the batch). The lane therefore writes where every other lane's `book` looks.
WORK = accel.WORK
HEADER = ROOT / "src" / "recomp" / "diff" / "diff_internal.h"

SHAPE = "55 8B EC | 8B 0D <slot32> | 8B 01 | 5D | FF 60 <disp8> | FF A0 <disp32>"
MEMBER_SIZES = (15, 18)
MAX_SIZE = 24
MAX_DISP = 0x400  # the fixture's table is a `Scratch(disp + 8)`; 0x400 words is already 4 KiB

# The two fields that vary are wildcards; `re.DOTALL` lets the slot bytes be 0x0A on purpose.
MASK15 = re.compile(rb"\x55\x8B\xEC\x8B\x0D....\x8B\x01\x5D\xFF\x60.", re.DOTALL)
MASK18 = re.compile(rb"\x55\x8B\xEC\x8B\x0D....\x8B\x01\x5D\xFF\xA0....", re.DOTALL)
PREFIX = re.compile(rb"\x55\x8B\xEC\x8B\x0D", re.DOTALL)

_IMAGE = None
_MD = None


def image():
    global _IMAGE
    if _IMAGE is None:
        _IMAGE = xbe.Xbe(str(IMAGE))
    return _IMAGE


def md():
    global _MD
    if _MD is None:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        _MD = Cs(CS_ARCH_X86, CS_MODE_32)
        _MD.detail = False
    return _MD


def section_of(va):
    """The section a VA falls in, or None. The BSS tail is inside `vsize` and past `file_size`."""
    for section in image().sections:
        if section["va"] <= va < section["va"] + section["vsize"]:
            return section
    return None


def image_dword(va):
    """The dword the image holds at `va`, or None where the image has no bytes (BSS tail)."""
    try:
        offset = image().va_to_off(va)
    except ValueError:
        return None
    return image().u32(offset)


def code_section(va):
    for section in image().sections:
        if (section["name"] == ".text" and section["va"] <= va
                < section["va"] + section["vsize"]):
            return section
    return None


def pool_rows():
    """`va -> size_bytes` for every function the pool's facts list."""
    rows = {}
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        rows[int(row["addr"], 16)] = int(row["size_bytes"])
    return rows


# --------------------------------------------------------------------------- membership


def classify(va, size):
    """The six instructions the bytes hold, or `(None, code, detail)`.

    Read twice on purpose: the wildcard mask says "this is the shape", Capstone says "and here are
    the two fields", and a disagreement is a refusal rather than a guess.
    """
    if size not in MEMBER_SIZES:
        # Only a body that opens with `PUSH EBP; MOV EBP,ESP; MOV ECX,[abs]` is even nearby; every
        # other function in the pool has nothing to do with the lane.
        if size > MAX_SIZE or size < 8:
            return None, None, None
        offset = image().va_to_off(va)
        if not PREFIX.match(image().data[offset:offset + 5]):
            return None, None, None
        return None, "near-shape", f"{size} B opens like a member but has another length"
    section = code_section(va)
    if section is None:
        return None, "outside .text", f"{va:#010x} is in another section"
    offset = image().va_to_off(va)
    raw = image().data[offset:offset + size]
    if len(raw) != size:
        return None, "not file-backed", f"only {len(raw)} of {size} bytes are in the image"
    pattern = MASK15 if size == 15 else MASK18
    if not pattern.match(raw):
        return None, None, None  # not the shape at all; not a refusal, just not a member
    insns = list(md().disasm(raw, va))
    if len(insns) != 6 or sum(insn.size for insn in insns) != size:
        return None, "decode", (f"Capstone finds {len(insns)} instruction(s) over "
                                f"{sum(insn.size for insn in insns)} of {size} B")
    slot_match = re.search(r"\[(0x[0-9a-f]+)\]", insns[2].op_str)
    disp_match = re.search(r"\[eax \+ ([^\] ]+)\]", insns[5].op_str)
    if slot_match is None or disp_match is None:
        return None, "decode", "Capstone names no slot or no displacement"
    slot = int(slot_match.group(1), 16)
    disp = int(disp_match.group(1), 0)
    # The mask already fixed the encoding; Capstone only has to agree with it.
    masked_slot = int.from_bytes(raw[5:9], "little")
    if masked_slot != slot:
        return None, "disagreement", (f"the mask reads slot {masked_slot:#010x}, Capstone "
                                     f"{slot:#010x}")
    masked_disp = raw[14] if size == 15 else int.from_bytes(raw[14:18], "little")
    if masked_disp != disp:
        return None, "disagreement", (f"the mask encodes +{masked_disp:#x}, Capstone +{disp:#x}")
    return {"va": va, "size": size, "slot": slot, "disp": disp, "index": disp // 4,
            "raw": raw, "insns": insns}, None, None


def scan():
    """(members, refused, orphans, hits): the family, what looked like it and is not, what the
    facts list does not call a function start, and how many wildcard hits there were."""
    rows = pool_rows()
    known = cycle.translations()
    members, refused = [], []
    for va, size in sorted(rows.items()):
        if size < 8 or size > MAX_SIZE:
            continue
        spec, code, detail = classify(va, size)
        if spec is None:
            if code is not None:  # `None` code means "not the shape at all", not a refusal
                refused.append((va, code, detail))
            continue
        if va in known:
            refused.append((va, "already translated", known[va]["name"]))
            continue
        section = section_of(spec["slot"])
        if section is None:
            refused.append((va, "slot unmapped", f"slot {spec['slot']:#010x}"))
            continue
        if spec["disp"] < 4 or spec["disp"] % 4:
            refused.append((va, "unaligned slot", f"displacement {spec['disp']:#x}"))
            continue
        if spec["index"] > MAX_DISP // 4:
            refused.append((va, "table too large", f"displacement {spec['disp']:#x}"))
            continue
        members.append(spec)
    # The independent check: the same wildcard over the whole section, so a member the facts list
    # does not call a function start cannot hide inside another body.
    orphans = []
    text = next(s for s in image().sections if s["name"] == ".text")
    base, span = text["va"], text["file_offset"]
    body = image().data[span:span + text["file_size"]]
    starts = set(rows)
    hits = 0
    for va, name in known.items():
        starts.add(va)
    for pattern in (MASK15, MASK18):
        for found in pattern.finditer(body):
            hits += 1
            va = base + found.start()
            if va not in starts:
                orphans.append(va)
    return members, refused, sorted(set(orphans)), hits


# --------------------------------------------------------------------------- the parameter table


def timetable(members):
    per_slot = collections.Counter(spec["slot"] for spec in members)
    per_disp = collections.Counter(spec["disp"] for spec in members)
    pairs = {(spec["slot"], spec["disp"]) for spec in members}
    return {
        "members": len(members),
        "slots": len(per_slot),
        "disps": len(per_disp),
        "pairs": len(pairs),
        "per_slot": sorted(per_slot.items()),
        "per_disp": sorted(per_disp.items()),
        "sizes": collections.Counter(spec["size"] for spec in members),
        "slot_zero": sum(1 for spec in members if image_dword(spec["slot"]) in (0, None)),
        "slot_bss": sum(1 for spec in members if image_dword(spec["slot"]) is None),
    }


# --------------------------------------------------------------------------- the body


def thunk_name(spec):
    return f"RCF_Obj_ThunkVd{spec['slot']:06X}{spec['disp']:X}"


def thunk_proto(name):
    return f"uint32_t {name}();"


def thunk_decl(name, spec):
    return (f"uint32_t {name}();  // defined naked; only its address is taken "
            f"({spec['slot']:#010x} + {spec['disp']:#x})")


def thunk_body(spec):
    """The six instructions, one line each, address in `ds:` the way the house writes it."""
    columns = [
        ("push ebp", "PUSH EBP"),
        ("mov  ebp, esp", "MOV EBP,ESP"),
        (f"mov  ecx, dword ptr ds:[{spec['slot']:06X}h]", f"MOV ECX,[{spec['slot']:#010x}]"),
        ("mov  eax, dword ptr [ecx]", "MOV EAX,[ECX]"),
        ("pop  ebp", "POP EBP"),
        (f"jmp  dword ptr [eax + {spec['disp']:X}h]", f"JMP [EAX+{spec['disp']:#x}]"),
    ]
    return [f"{code:<42}; {note}" for code, note in columns]


def thunk_summary(spec, ev):
    return (f"EV-{ev:04d} -- `{thunk_name(spec)}` (`{spec['va']:#010x}`): the singleton at "
            f"`[{spec['slot']:#010x}]`, its vtable, and slot {spec['index']} "
            f"(`+{spec['disp']:#x}`). Six instructions, no frame of its own: the target returns "
            f"to the caller.")


# --------------------------------------------------------------------------- the stand text


def thunk_comparator(spec, ev):
    name, short = thunk_name(spec), thunk_name(spec).replace("RCF_", "").replace("_", "")
    label = f"thunk-vd-{spec['slot']:06x}-{spec['disp']:x}"
    return (
        f"// EV-{ev:04d} -- `{name}`, `{spec['va']:#010x}`, {spec['size']} B: the singleton at\n"
        f"// `[{spec['slot']:#010x}]`, its table at `[object]`, slot {spec['index']} "
        f"(`+{spec['disp']:#x}`). A\n"
        f"// tail jump, so the target answers the fixture's caller directly and `ECX` is the object\n"
        f"// the slot held. Every other slot of the planted table answers the opposite tag.\n"
        f"Totals Compare{short}(ThunkVdFn original) {{\n"
        f"  const ThunkVdFn translated = reinterpret_cast<ThunkVdFn>(&obj::{name});\n"
        f"  return RunThunkVdPair(original, translated, {spec['slot']:#010x}u, "
        f"{spec['disp']:#x}u, \"{label}\");\n"
        f"}}\n")
 
 
def thunk_probe(spec, ev):
    return (
        f"      // EV-{ev:04d} -- the probe writes nothing to guest state: it plants the slot, the\n"
        f"      // object and the table, runs the two-word case through the VA and folds the answer,\n"
        f"      // the transfer count, the receiver tag and the two recorded words into one number,\n"
        f"      // which has to be identical before and after the patch layer installs the\n"
        f"      // translation and contains no address of this process.\n"
        f"      {{0x{spec['va']:08X}u, \"{thunk_name(spec)}\",\n"
        f"       [&] {{\n"
        f"         return ThunkVdProbeRow(0x{spec['va']:08X}u, {spec['slot']:#010x}u, "
        f"{spec['disp']:#x}u);\n"
        f"       }}}},\n")


def thunk_tpl(spec):
    """The three texts `wire_text` reads off `cycle.stand_templates`, built without a listing.

    A thunk has no `RET` and never reads `[ebp+8]`, so `guest_signature` derives a shape from an
    absence and `stand_templates` refuses it; the shape here is the tail jump itself.
    """
    short = thunk_name(spec).replace("RCF_", "").replace("_", "")
    totals = cycle.stand_totals_name(thunk_name(spec))
    return {"comparator_name": f"Compare{short}", "totals": totals,
            "totals_row": (f"  const Totals {totals} = Compare{short}(\n"
                           f"      reinterpret_cast<ThunkVdFn>("
                           f"static_cast<uintptr_t>(0x{spec['va']:08X}u)));"),
            "group": thunk_name(spec), "calling": "__fastcall", "types": ["uint32_t"],
            "stack_args": 0, "uses_ecx": True}


def thunk_evidence(spec, ev, table):
    """`evidence.md`: the `## EV-XXXX` section `accel.py book --target` appends."""
    slot_value = image_dword(spec["slot"])
    where = ("the zero-filled tail of `.data`, so the object and its table exist only at runtime"
             if slot_value is None else f"the image value {slot_value:#010x}")
    lines = [
        f"## EV-{ev:04d} - `{thunk_name(spec)}` ({spec['va']:#010x})",
        "",
        f"**What it does.** Loads the singleton out of the global dword at `{spec['slot']:#010x}`, "
        f"loads its",
        f"table pointer from `[object+0]`, restores `EBP` and leaves through slot "
        f"{spec['index']} of that table,",
        f"`JMP dword ptr [EAX+{spec['disp']:#x}]`. There is no call and no frame: the target "
        f"returns to the",
        f"original caller with the original return address and with `ECX` holding the singleton. "
        f"{spec['size']} bytes,",
        f"6 instructions, one of the {table['members']} members of this shape "
        f"({table['slots']} distinct slots,",
        f"{table['disps']} distinct displacements, {table['pairs']} distinct "
        f"`(slot, displacement)` pairs).",
        "",
        f"**Listing** (`python tools/scripts/decomp.py fetch {spec['va']:#010x}`, blob",
        f"`{cycle.listing_path(spec['va']).relative_to(cycle.ROOT).as_posix()}` (Kuna; legacy "
        f"blobs under `source_code/02_ghidra/decomp/` are read-only evidence), `size={spec['size']}`):",
        "",
        "```",
        *[f"{insn.address:08X}  {insn.bytes.hex(' '):<17} {insn.mnemonic.upper():<6} "
          f"{insn.op_str}" for insn in spec["insns"]],
        "```",
        "",
        "**Where the chain goes.** The slot holds "
        f"{'nothing in the image' if slot_value is None else f'{slot_value:#010x}'}"
        f" -- it lies in {where}.",
        "The object, its table and the class are therefore runtime-only: the bytes prove the "
        "*transfer*,",
        f"not who receives it. Slot index `disp / 4 = {spec['index']}` is the only thing about the "
        f"callee the",
        "body fixes, and `disp` is not a jump table of a switch -- it is one fixed dword offset.",
        "",
        "**ABI.** A tail jump, so there is no epilogue to read a `RET n` from and the body never",
        "pops the caller's words: the translation is naked, declared `Abi::kThiscall0`, and the",
        "arity belongs to the caller -- the same form as `RCF_Obj_DispatchSlot1` (EV-0369) and",
        "`RCF_Obj_CallSlotDC569A0` (EV-0342). 488 of the 489 members are never called directly at",
        "all, because they are reached through pointer tables. The one that is, `0x000479e0`, has",
        "two sites, `0x0002beab` and `0x0002c06c`; both `push 0` twice and set `ECX` immediately",
        "before the call, and the body then reloads `ECX` from its own slot, so the caller's `ECX`",
        "is dead and the two words are the callee's. That is why the stand runs a bare case and a",
        "two-word case rather than assuming one.",
        "",
        f"**Stand** (`Compare{thunk_name(spec).replace('RCF_', '').replace('_', '')}`). "
        f"`RunThunkVdPair` plants a `Scratch`",
        "object whose first dword is a `Scratch` table of `disp + 8` bytes, fills every entry "
        "with",
        "`SlotDCProbeAlt` and puts `SlotDCProbe` at the index the instruction names, then swaps the "
        "*absolute*",
        f"slot `{spec['slot']:#010x}` to that object with `teb_stand::SlotSwap` (restored on "
        "destruction) and",
        "enters both sides -- the original bytes and the translation -- with a bare call and with "
        "two pushed",
        "words. Both recorders store `ECX`, the transfer count and `[esp+4]`/`[esp+8]`; the "
        "expectation is",
        "computed per side from that side's own object, never address to address (AGENTS.md 7.2). "
        "A jump to",
        "any other slot answers `~marker`, so a displacement read wrong is a mismatch and not a "
        "pass.",
        "",
    ]
    return "\n".join(lines)


def thunk_todo(spec, ev):
    """`todo.md`: the entry `accel.py book --target` inserts into TODO.md."""
    return "\n".join([
        f"- [x] EV-{ev:04d} -- `{thunk_name(spec)}` (`{spec['va']:#010x}`, {spec['size']} B): a "
        f"virtual-dispatch thunk",
        f"  through the singleton at `{spec['slot']:#010x}`, slot {spec['index']} "
        f"(`+{spec['disp']:#x}`). Naked tail jump,",
        "  `Abi::kThiscall0`; the receiver is runtime-only (the slot is zero in the image), so the "
        "class stays",
        "  unnamed. TODO: name the class once a writer of the slot is translated; till then the "
        "name stays",
        "  neutral.",
        ""])


def thunk_mutate(spec):
    """Three `old=>new` rows, one per way the body could be wrong."""
    slot, disp = spec["slot"], spec["disp"]
    return "\n".join([
        f"mov  ecx, dword ptr ds:[{slot:06X}h]=>mov  ecx, dword ptr ds:[{slot + 4:06X}h]",
        f"jmp  dword ptr [eax + {disp:X}h]=>jmp  dword ptr [eax + {disp + 4:X}h]",
        "pop  ebp=>nop",
        ""])


# --------------------------------------------------------------------------- the dossier


def dossier_for(spec, ns, name, ev, table):
    return {"va": spec["va"], "size": spec["size"], "spec": spec, "ns": ns, "name": name,
            "ev": ev, "proto": thunk_proto(name), "decl": thunk_decl(name, spec),
            "summary": thunk_summary(spec, ev), "body": thunk_body(spec), "abi": "kThiscall0",
            "table": table}


def write_dossier(dossier, work, dry_run):
    """The six files, written and re-read. (problems, ok)."""
    spec = dossier["spec"]
    texts = {
        "body.cpp": thunk_body_text(dossier),
        "comparator.cpp": thunk_comparator(spec, dossier["ev"]),
        "probe.cpp": thunk_probe(spec, dossier["ev"]),
        "evidence.md": thunk_evidence(spec, dossier["ev"], dossier["table"]),
        "todo.md": thunk_todo(spec, dossier["ev"]),
        "mutate.txt": thunk_mutate(spec),
    }
    problems = verify_dossier(dossier, texts)
    if problems:
        return problems, False
    if not dry_run:
        work.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            (work / name).write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
        for name, text in texts.items():
            if (work / name).read_bytes().decode("utf-8") != text.replace("\r\n", "\n"):
                problems.append(f"{name} did not round-trip to disk")
    return problems, not problems


def thunk_body_text(dossier):
    """The exact text `accel.write_body(..., naked=True)` puts in place of the scaffold's TODO."""
    lines = [f"__declspec(naked) {dossier['proto'][:-1]} {{", "  __asm {"]
    lines += [f"    {line}" for line in dossier["body"]]
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def verify_dossier(dossier, texts):
    """Every check the dossier has to pass before it is reported written."""
    spec, name = dossier["spec"], dossier["name"]
    short = name.replace("RCF_", "").replace("_", "")
    body, comparator, probe = texts["body.cpp"], texts["comparator.cpp"], texts["probe.cpp"]
    problems = []
    if f"__declspec(naked) {dossier['proto'][:-1]} {{" not in body:
        problems.append("body.cpp is not a naked definition of the stated prototype")
    for line in dossier["body"]:
        if len(line) > 96:
            problems.append(f"a body line is {len(line)} columns: `{line[:60]}`")
        if line.lstrip().startswith("mov  ecx, dword ptr [") and "ds:[" not in line:
            problems.append(f"the absolute operand is not spelled `ds:`: `{line[:60]}`")
    joined = "\n".join(f"    {line}" for line in dossier["body"])
    if joined not in body:
        problems.append("body.cpp does not carry the body lines unchanged")
    if f"&obj::{name}" not in comparator:
        problems.append("the comparator does not enter the translation by its own symbol")
    if accel.comparator_param(comparator) != "ThunkVdFn":
        problems.append("the comparator's first parameter is not the alias `wire` rewrites")
    if accel.comparator_name(comparator) != f"Compare{short}":
        problems.append(f"the comparator is not named `Compare{short}`")
    if f"{spec['slot']:#010x}u" not in comparator or f"{spec['disp']:#x}u" not in comparator:
        problems.append("the comparator does not name the slot and the displacement")
    if "reinterpret_cast<" in comparator and "ThunkVdFn" not in comparator:
        problems.append("the comparator casts to something other than the lane's alias")
    entry = accel.PROBE_ENTRY.search(probe)
    if entry is None:
        problems.append("the probe is not a `{0xVA, \"name\", ...}` entry")
    elif int(entry.group(1), 16) != spec["va"]:
        problems.append(f"the probe names {int(entry.group(1), 16):#010x}")
    elif entry.group(2) != name:
        problems.append(f"the probe names `{entry.group(2)}`, not `{name}`")
    if "ThunkVdProbeRow(" not in probe:
        problems.append("the probe does not fold through the lane's row helper")
    problems.extend(accel.ssewave_code_line_problems("comparator.cpp", comparator))
    problems.extend(accel.ssewave_code_line_problems("probe.cpp", probe))
    return problems


# --------------------------------------------------------------------------- the missing header

HEADER_PATCH = '''// The absolute-slot virtual-dispatch thunks (the family `tools/scripts/lane_thunks.py` builds, 489
// bodies): `MOV ECX,[slot]` picks the singleton out of a global dword, `MOV EAX,[ECX]` its table,
// and `JMP [EAX+disp]` leaves through one slot with the caller's frame untouched. Every one of the
// 79 slots lies in the zero-filled tail of `.data`, so the object and the table exist only at
// runtime and the fixture owns the slot as well as the table. The recorder is the `SlotDC` one
// (`SlotDCProbe`/`SlotDCProbeAlt`, which already store ECX, [esp+4] and [esp+8], and the naked
// `RunSlotDCArgs1`/`RunSlotDCArgs2` that push the caller's words and pop them again after the tail
// jump came back).
using ThunkVdFn = SlotDCFn;  // ECX-only at the entry; the body loads its own singleton
struct ThunkVdResult {
  uint32_t ret;
  uint32_t calls;
  uint32_t this_tag;  // 1: ECX was the object the slot held
  uint32_t arg0;      // the caller's first stack word; only comparable for a framed case
  uint32_t arg1;
};
inline ThunkVdResult RunThunkVd(ThunkVdFn fn, uint32_t slot, uint32_t disp, uint32_t marker,
                                int nargs, uint32_t arg0, uint32_t arg1) {
  Scratch object(0x10);
  Scratch vtable(disp + 8u);
  for (size_t i = 0; i < object.words.size(); ++i) {
    object.words[i] = 0xC3C3C3C3u ^ static_cast<uint32_t>(i);
  }
  // Every entry answers `~marker`, so a jump to any slot but the one the instruction names is a
  // mismatch instead of a pass by luck or a fault.
  for (size_t i = 0; i < vtable.words.size(); ++i) {
    vtable.words[i] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&SlotDCProbeAlt));
  }
  object.at(0) = vtable.va;
  vtable.at(disp) = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&SlotDCProbe));
  // The slot is a dword of the mapped data section, restored by the swap whatever happens.
  const teb_stand::SlotSwap planted(
      slot, reinterpret_cast<const void*>(static_cast<uintptr_t>(object.va)));
  g_slotdc_marker = marker;
  g_slotdc_calls = 0;
  g_slotdc_this = 0;
  g_slotdc_arg0 = 0u;
  g_slotdc_arg1 = 0u;
  uint32_t ret;
  if (nargs == 0) {
    ret = fn(0u);  // the thunk overwrites ECX, so the receiver argument is irrelevant
  } else if (nargs == 1) {
    ret = reinterpret_cast<uint32_t(__cdecl*)(ThunkVdFn, uint32_t, uint32_t)>(&RunSlotDCArgs1)(
        fn, 0u, arg0);
  } else {
    ret = reinterpret_cast<uint32_t(__cdecl*)(ThunkVdFn, uint32_t, uint32_t, uint32_t)>(
        &RunSlotDCArgs2)(fn, 0u, arg0, arg1);
  }
  return ThunkVdResult{ret, g_slotdc_calls, g_slotdc_this == object.va ? 1u : 0u, g_slotdc_arg0,
                       g_slotdc_arg1};
}
inline Totals RunThunkVdPair(ThunkVdFn original, ThunkVdFn translated, uint32_t slot,
                             uint32_t disp, const char* label) {
  static const struct {
    const char* name;
    int nargs;
    uint32_t arg0;
    uint32_t arg1;
  } cases[] = {
      {"bare", 0, 0x11111111u, 0x22222222u},
      {"two-words", 2, 0x11111111u, 0x22222222u},
  };
  Totals totals;
  for (const auto& c : cases) {
    ++totals.cases;
    const uint32_t marker = 0x7A000001u + static_cast<uint32_t>(totals.cases);
    const ThunkVdResult want = RunThunkVd(original, slot, disp, marker, c.nargs, c.arg0, c.arg1);
    const ThunkVdResult have =
        RunThunkVd(translated, slot, disp, marker, c.nargs, c.arg0, c.arg1);
    // `bare` runs on the C++ caller's own frame, so its two words are the callee's return address
    // and whatever the caller had pushed: an address, which is not comparable (AGENTS.md 7.2).
    // Only a case that pushes its own words compares them, and then against the planted values.
    const bool words = c.nargs > 0;
    const bool broken = want.ret != marker || want.calls != 1u || want.this_tag != 1u ||
                        (words && (want.arg0 != c.arg0 || want.arg1 != c.arg1));
    if (broken || want.ret != have.ret || want.calls != have.calls ||
        want.this_tag != have.this_tag ||
        (words && (want.arg0 != have.arg0 || want.arg1 != have.arg1))) {
      ++totals.mismatches;
      if (totals.mismatches <= kMaxPrint) {
        char text[192];
        const int used = std::snprintf(
            text, sizeof(text), "%s %s slot=%08X disp=%X want calls=%u this=%u"
            " have calls=%u this=%u",
            label, c.name, slot, disp, want.calls, want.this_tag, have.calls, have.this_tag);
        if (words && used > 0 && static_cast<size_t>(used) < sizeof(text)) {
          std::snprintf(text + used, sizeof(text) - static_cast<size_t>(used),
                        " want words=%08X/%08X have words=%08X/%08X", want.arg0, want.arg1,
                        have.arg0, have.arg1);
        }
        PrintMismatch("thunk-vd", text, want.ret, have.ret);
      }
    }
  }
  return totals;
}
inline uint32_t ThunkVdProbeRow(uint32_t va, uint32_t slot, uint32_t disp) {
  // Pointer-independent (AGENTS.md 7.2): the case pushes its own two words, so neither the answer
  // nor the recorded words are an address of this process, and the same number has to come out
  // before and after the patch layer installs the translation.
  const ThunkVdFn fn = reinterpret_cast<ThunkVdFn>(static_cast<uintptr_t>(va));
  const ThunkVdResult r = RunThunkVd(fn, slot, disp, 0x5A5A0001u, 2, 0x11111111u, 0x22222222u);
  return r.ret ^ (r.calls << 8) ^ (r.this_tag << 16) ^ r.arg0 ^ r.arg1;
}
'''


def header_report():
    text = HEADER.read_text(encoding="utf-8") if HEADER.exists() else ""
    have = {name: (name in text) for name in ("SlotDCProbe", "SlotDCProbeAlt", "RunSlotDCArgs1",
                                              "RunSlotDCArgs2", "SlotDCFn")}
    planted = "RunThunkVdPair" in text
    lines = len([line for line in HEADER_PATCH.splitlines() if line.strip()])
    return have, planted, lines


# --------------------------------------------------------------------------- the batch


def rewire(members, original, known, comparator_fn, probe_fn):
    """`diff.cpp` rebuilt from `original` with the rows of `members` that can be wired."""
    text, wired, failed = original, [], []
    for member in members:
        dossier = member["dossier"]
        info = known.get(dossier["va"])
        if info is None:
            failed.append((dossier["va"], "the manifest disappeared"))
            continue
        tpl = thunk_tpl(dossier["spec"])
        candidate, problems = accel.wire_text(text, info, tpl, comparator_fn(dossier),
                                              probe_fn(dossier), tpl["totals"], tpl["group"])
        if problems:
            failed.append((dossier["va"], "; ".join(problems)))
            continue
        text = candidate
        wired.append(dict(member, tpl=tpl, info=info))
    return text, wired, failed


def rehearse(items):
    """Chain `wire_text` over the batch against the live `diff.cpp`, in memory only."""
    text, wired, refused = accel.read_text(accel.DIFF_CPP), [], []
    for item in items:
        dossier = item["dossier"]
        info = {"va": dossier["va"], "name": dossier["name"], "size": dossier["size"]}
        tpl = thunk_tpl(dossier["spec"])
        candidate, problems = accel.wire_text(text, info, tpl, thunk_comparator(dossier["spec"],
                                                                                dossier["ev"]),
                                              thunk_probe(dossier["spec"], dossier["ev"]),
                                              tpl["totals"], tpl["group"])
        if candidate is None:
            refused.append((dossier["va"], "; ".join(problems)))
            continue
        text = candidate
        wired.append(dossier["va"])
    for va, why in refused:
        print(f"[lane_thunks] {va:#010x} would be refused by the wire: {why}", file=sys.stderr)
    grew = len(text) - len(accel.read_text(accel.DIFF_CPP))
    print(f"[lane_thunks] rehearsal: {len(wired)} of {len(items)} member(s) reach the stand, "
          f"{grew} byte(s) of text, nothing written")
    return 0 if not refused else 1


def place(items, book=False):
    """Scaffold, fill, wire and stand a batch: one `diff.cpp` write and one build."""
    known = cycle.translations()
    original = accel.read_text(accel.DIFF_CPP)
    members, failed = [], []
    for item in items:
        dossier = item["dossier"]
        if dossier["va"] in known:
            print(f"[lane_thunks] {dossier['va']:#010x} is already translated")
            continue
        proc = accel.run_tool("cycle.py", "scaffold", f"{dossier['va']:#010x}",
                              "--name", dossier["name"], "--ns", dossier["ns"],
                              "--ev", f"EV-{dossier['ev']:04d}", "--abi", dossier["abi"],
                              "--proto", dossier["decl"], "--summary", dossier["summary"])
        if proc.returncode != 0:
            print(f"[lane_thunks] scaffold {dossier['va']:#010x} failed:\n"
                  f"{proc.stdout}{proc.stderr}")
            failed.append((dossier["va"], "scaffold"))
            continue
        path, decl = accel.write_body(dossier["va"], dossier["proto"], dossier["body"],
                                      naked=True)
        if path is None:
            print(f"[lane_thunks] body {dossier['va']:#010x} failed: {decl}")
            failed.append((dossier["va"], "body"))
            continue
        members.append({"va": dossier["va"], "name": dossier["name"], "dossier": dossier})
        print(f"[lane_thunks] body {dossier['va']:#010x}: {Path(path).name} -> {decl}")
    if not members:
        print("[lane_thunks] nothing placed")
        return None
    # `rewire` hands the whole member to the row builders; the builders need `spec` and `ev`.
    text, survivors, problems = rewire(
        members, original, cycle.translations(),
        lambda dossier: thunk_comparator(dossier["spec"], dossier["ev"]),
        lambda dossier: thunk_probe(dossier["spec"], dossier["ev"]))
    for va, why in problems:
        print(f"[lane_thunks] {va:#010x} cannot be wired: {why}", file=sys.stderr)
    if not survivors:
        accel.write_text(accel.DIFF_CPP, original)
        print("[lane_thunks] no member reached the stand")
        return None
    accel.write_text(accel.DIFF_CPP, text)
    for attempt in range(3):
        if not cycle.build():
            return accel.ssewave_rollback(survivors, original, "lane_thunks", "the build failed")
        # `run_tool` drops the stand's stderr, and the stand's own reasons -- a stale exe, a
        # live sweep, a body it refused to run -- go there. A batch then died with "exit 2"
        # and an empty tail. `cycle.run_diff` echoes the reason and bounds a hung stand.
        out, status = cycle.run_diff()
        if status == 0:
            break
        culprits = {line.split()[1] for line in out.splitlines()
                    if line.strip().startswith("MISMATCH ") and len(line.split()) > 3}
        named = [member for member in survivors if member["name"] in culprits]
        if not named:
            print(f"[lane_thunks] recomp.py diff failed (exit {status}) and named no "
                  f"body:\n--- tail ---\n{out[-2500:]}", file=sys.stderr)
            return accel.ssewave_rollback(survivors, original, "lane_thunks",
                                          "the stand died without naming a body")
        if attempt == 2:
            return accel.ssewave_rollback(survivors, original, "lane_thunks",
                                          "three rebuilds each named a body to take back")
        for member in named:
            details, removed = accel.ssewave_unscaffold(member["va"], member["name"],
                                                        member["dossier"]["ns"])
            for detail in details:
                print(f"[lane_thunks] unscaffold {member['va']:#010x}: {detail}",
                      file=sys.stderr)
            print(f"[lane_thunks] took back {member['name']} ({member['va']:#010x}): "
                  f"{', '.join(removed) or 'nothing removed'}")
            failed.append((member["va"], "diff"))
        gone = {member["name"] for member in named}
        text, survivors, again = rewire([member for member in survivors
                                         if member["name"] not in gone], original,
                                        cycle.translations(), thunk_comparator, thunk_probe)
        failed += again
        accel.write_text(accel.DIFF_CPP, text)
    if book:
        for member in survivors:
            accel.ssewave_book(member["va"])
        numbers = accel.sync_numbers(write=True)
        if numbers:
            accel.apply_figures(numbers, False)
    for member in survivors:
        print(f"[lane_thunks] placed {member['va']:#010x} {member['name']}")
    print(f"[lane_thunks] {len(survivors)} placed and standing, {len(failed)} failed")
    return survivors


# --------------------------------------------------------------------------- the plan


def plan(members, refused, orphans, hits, table, args, ev_first):
    print(f"[lane_thunks] shape: {SHAPE}")
    print(f"[lane_thunks]   wildcard hits in .text: {hits}, at a function start: {hits - len(orphans)}")
    if orphans:
        print(f"[lane_thunks]   {len(orphans)} hit(s) inside another body, not a member: "
              f"{', '.join(f'{va:#010x}' for va in orphans[:6])}")
    print(f"[lane_thunks]   members: {table['members']} "
          f"({', '.join(f'{count} x {size} B' for size, count in sorted(table['sizes'].items()))})")
    print(f"[lane_thunks]   distinct slots: {table['slots']}, members per slot: "
          f"{', '.join(f'{count} x {count_slots}' for count_slots, count in
                       collections.Counter(count for _slot, count in table['per_slot']).items())}")
    print(f"[lane_thunks]   distinct displacements: {table['disps']}: "
          f"{', '.join(f'+{disp:#x} ({count})' for disp, count in table['per_disp'])}")
    print(f"[lane_thunks]   distinct (slot, displacement) pairs: {table['pairs']} "
          f"({'unique names' if table['pairs'] == table['members'] else 'COLLISION'})")
    print(f"[lane_thunks]   slot value in the image: zero or absent for {table['slot_zero']} of "
          f"{table['members']} ({table['slot_bss']} unreadable: BSS tail)")
    by_reason = collections.Counter(code for _va, code, _detail in refused)
    if by_reason:
        print(f"[lane_thunks] {len(refused)} body(ies) that looked like a member and are not:")
        for code, count in sorted(by_reason.items(), key=lambda item: -item[1]):
            detail = [detail for _va, reason, detail in refused if reason == code][:3]
            print(f"[lane_thunks]   {count:>4} x {code}: {'; '.join(detail)}")
    have, planted, lines = header_report()
    missing = [name for name, present in have.items() if not present]
    print(f"[lane_thunks] stand helper: {'present' if planted else 'MISSING'} in "
          f"{HEADER.relative_to(ROOT)}")
    print(f"[lane_thunks]   reuses {', '.join(sorted(n for n in have if have[n])) or 'nothing'}")
    if missing:
        print(f"[lane_thunks]   missing: {', '.join(missing)}")
    print(f"[lane_thunks]   the lane's own addition is {lines} non-blank line(s): "
          f"`--print-header`")
    print(f"[lane_thunks] EV block: EV-{ev_first:04d}..EV-{ev_first + len(members) - 1:04d}")
    if len(members) != table["members"]:
        print(f"[lane_thunks] batch: {len(members)} of {table['members']} member(s)")
    print(f"[lane_thunks] plan: {len(members)} member(s) would be placed")
    for spec in members[:args.head]:
        print(f"[lane_thunks]   {spec['va']:#010x} {spec['size']:>3} B  slot "
              f"{spec['slot']:#010x}  +{spec['disp']:#05x}  k={spec['index']:<3} "
              f"{thunk_name(spec)}")
    if len(members) > args.head:
        print(f"[lane_thunks]   ... and {len(members) - args.head} more")


def cmd_lane_thunks(args):
    dry_run = not args.apply  # `--dry-run` is the default; the flag is accepted for symmetry
    members, refused, orphans, hits = scan()
    only = {int(item.strip(), 16) for item in (args.only or "").split(",") if item.strip()}
    if only:
        members = [spec for spec in members if spec["va"] in only]
        for va in sorted(only - {spec["va"] for spec in members}):
            print(f"[lane_thunks] {va:#010x} is not a member the scan found", file=sys.stderr)
    table = timetable(members)
    if args.print_header:
        print(HEADER_PATCH)
    existing = accel.ssewave_existing_ids()
    ev_first = args.ev_first
    if ev_first is None:
        ev_first = (max(existing) + 1) if existing else 1
    truncated = 0
    if args.limit is not None and len(members) > args.limit:
        truncated = len(members) - args.limit
        members = members[:args.limit]
    if truncated:
        print(f"[lane_thunks] --limit holds back {truncated} member(s)")
    taken = sorted(set(range(ev_first, ev_first + len(members))) & existing)
    if taken:
        print(f"[lane_thunks] EV-{taken[0]:04d} is already in EVIDENCE.md: "
              f"`--ev-first {max(existing) + 1}` is the first free id", file=sys.stderr)
        return 2
    plan(members, refused, orphans, hits, table, args, ev_first)
    items, problems = [], 0
    for index, spec in enumerate(members):
        dossier = dossier_for(spec, args.ns, thunk_name(spec), ev_first + index, table)
        work = WORK / f"{spec['va']:08x}"
        found, ok = write_dossier(dossier, work, dry_run)
        if not ok:
            problems += 1
            for problem in found:
                print(f"[lane_thunks] {spec['va']:#010x}: {problem}", file=sys.stderr)
            continue
        items.append({"dossier": dossier, "size": spec["size"]})
    print(f"[lane_thunks] dossiers: {len(items)} of {len(members)} pass their own check"
          f"{'' if dry_run else f' and are written to {WORK.relative_to(ROOT)}/<va>/'}")
    if problems:
        return 1
    if args.rehearse:
        return rehearse(items)
    if not args.apply:
        print("[lane_thunks] dry run: nothing scaffolded (add --apply)")
        return 0
    _have, planted, _lines = header_report()
    if not planted:
        print("[lane_thunks] `--apply` refuses: `RunThunkVdPair` is not in "
              f"{HEADER.relative_to(ROOT)}, and this lane may not edit a shared file. Paste "
              "`--print-header` there first (one block, after `namespace teb_stand` closes), then "
              "run `--rehearse`, then `--apply`.", file=sys.stderr)
        return 2
    survivors = place(items, book=args.book)
    if survivors is None:
        print("[lane_thunks] the batch stopped before a clean stand: read the lines above",
              file=sys.stderr)
        return 1
    print(f"[lane_thunks] {len(survivors)} body(ies) placed and standing. Next: `cycle.py gate`, "
          f"then one commit, then the next batch")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", default=True,
                        help="write the dossiers, change nothing (the default)")
    parser.add_argument("--apply", action="store_true",
                        help="scaffold, fill, wire and stand the selected bodies")
    parser.add_argument("--limit", type=int, help="cap the batch at N members")
    parser.add_argument("--only", help="comma-separated VAs, hex, instead of the whole family")
    parser.add_argument("--ns", default="obj", help="the namespace the bodies go into")
    parser.add_argument("--ev-first", type=int, help="the first EV id the block claims")
    parser.add_argument("--book", action="store_true", help="book each survivor after the stand")
    parser.add_argument("--rehearse", action="store_true",
                        help="chain the wire over the live diff.cpp in memory")
    parser.add_argument("--print-header", action="store_true",
                        help="print the stand helper this lane cannot write itself")
    parser.add_argument("--head", type=int, default=10, help="rows of the plan to print")
    args = parser.parse_args(argv)
    return cmd_lane_thunks(args)


if __name__ == "__main__":
    sys.exit(main())
