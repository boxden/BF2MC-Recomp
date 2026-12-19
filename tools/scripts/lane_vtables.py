#!/usr/bin/env python3
"""lane_vtables -- the three vtable-immediate construction crops (AGENTS.md §7).

The three crops in this lane are one shape: a body allocates a fixed-size block through
`RCF_Crt_Alloc(0x000fc570)`, plants its class's vtable at `[block]`, fills the fields after it
from the arguments (or from a source block), and answers the block. They differ only in the
vtable immediate, the allocation size and how many words are copied -- which is why 185 bodies
cost one generator, three scans and one Release build per crop.

    k  0x002b2830, 58 B, 70 bodies: an 8-byte *pair* block, the only one that calls out
       (`RCF_Obj_SetPair16`, EV-0274); `__stdcall`, two arguments.
    l  0x000b2a60, 82 B, 68 bodies: a 0x1c-byte block, the triad `+4/+8/+0xc` zeroed, two
       words copied to `+0x14/+0x18`; `__cdecl`, one argument (a source block).
    j  0x000b2690, 79 B, 47 bodies: a 0x24-byte block, the triad zeroed, four words copied to
       `+0x14..+0x20`; `__cdecl`, one argument (a source block).

Why this lane exists instead of `accel.py wavef`: `wave_scan` validates against `WAVE_FAMILIES`
(`f` and `a`) and *refuses* a crop in which any right-shape body differs from the pilot, while L
has three 82-byte bodies that differ in the allocation immediate and J has two 79-byte bodies
that permute the copy order on purpose. Those are rejected siblings, not a defect, so the census
here counts and names them and asserts them against the table instead of dropping them.
Everything else -- the dossier, the body writer, `wire_text`, the one-build transaction, the
rollback, the bookkeeping -- is `accel.py`'s own code, called as a module.

The stand's honesty (§7.2): each side allocates its own block from the same heap, the comparison
is over the words the body writes and the values it was handed, never over an address or a
delta, and a field the original never writes is named in a comment so that a later reader cannot
mistake its absence for an oversight. L and J each contain a write through a null block on the
allocation-failure path; the arm is transcribed 1:1 and left unexercised, because
`RCF_Crt_Alloc` cannot answer 0 (`0x000fd460` reports through `0x004389b4` and never returns,
EV-0270) and the translation's allocator call is a direct C++ call with no swappable slot
through which the arm could be forced symmetrically. That is the `kHeapDiagnosticFunctions`
treatment, not a masked branch.

Usage:
    python tools/scripts/lane_vtables.py --family k                  # dry run, the default
    python tools/scripts/lane_vtables.py --family all                # the census of the three
    python tools/scripts/lane_vtables.py --family k --limit 1 --rehearse
    python tools/scripts/lane_vtables.py --family k --ev-first 517 --apply --book

`--apply` scaffolds, fills and wires every selected member into one `diff.cpp` write, builds
once, takes back what `recomp.py diff` names and books the survivors (`accel.ssewave_place`).
`--rehearse` chains the same wire over the live text in memory and writes nothing.
"""
from __future__ import annotations

import argparse
import re
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accel  # noqa: E402  -- the sibling module, imported after the path is set
import cycle  # noqa: E402

LANE = "lane_vtables"
PATCH_LEN = accel.PATCH_LEN
LOG_DIR = cycle.ROOT / "assets" / "logs" / "accel"

# The three crops. `hits` is what this lane's own scan measured; `scout` is what the
# reconnaissance claimed before the tree moved, kept beside it so that a drift between the two is
# visible instead of being re-derived from memory. `imm_at` is the byte offset of the vtable
# immediate inside the body and is per family -- it is not derivable from the shared prefix.
FAMILIES = {
    "k": {
        "key": "k",
        "headline": "an 8-byte pair block whose head is the vtable",
        "shape": "pair",
        "pilot": 0x002B2830,
        "size": 58,
        "imm_at": 0x23,
        "alloc": 0x8,
        "calls": ((5, 0x000FC570), (16, 0x001B44E0)),
        "params": ("first", "second"),
        "case_fields": ("first", "second"),
        "calling": "__stdcall",
        "abi": "kStdcall",
        "pops": 2,
        "zeroed": (),
        "sources": (),
        "targets": (),
        "callee": 0x001B44E0,
        "callee_note": "`RCF_Obj_SetPair16` (EV-0274), which stores two 16-bit halves",
        "cases": (("small", "0x1u", "0x2u"),
                  ("tag", "0x13572468u", "0x9ABCDEF0u"),
                  ("high half only", "0xFFFF0000u", "0xAAAA0000u"),
                  ("all ones", "0xFFFFFFFFu", "0xFFFFFFFFu")),
        "probe_words": ((0x0, 4), (0x4, 2), (0x6, 2)),
        "probe_args": "0x13572468u, 0x9ABCDEF0u",
        "hits": 70,
        "scout": 70,
        "rejects": {"count": 0, "offsets": set()},
        "siblings": {},
        "null_note": (
            "The only failure arm is `test esi,esi; je` *before* the vtable store, so it answers "
            "0 and writes nothing: there is no unreachable write to document."),
        "unwritten": None,
        "mutations": (
            ("{imm}u=>{imm_alt}u", "the vtable word: the stand compares it on both sides"),
            ("SetPair16(block + 4u, first, second)=>SetPair16(block + 4u, second, first)",
             "the pair order: three of the four cases distinguish a swap"),
            ("SetPair16(block + 4u, first, second)=>SetPair16(block + 8u, first, second)",
             "the pair offset: a store past the 8-byte block"),
        ),
    },
    "l": {
        "key": "l",
        "headline": "a 0x1c-byte block whose head is the vtable",
        "shape": "copy",
        "arm": "fail_block",
        "pilot": 0x000B2A60,
        "size": 82,
        "imm_at": 0x2D,
        "alloc": 0x1C,
        "calls": ((4, 0x000FC570),),
        "params": ("src_va",),
        "case_fields": ("first", "second"),
        "calling": "__cdecl",
        "abi": "kCdecl",
        "pops": 1,
        "zeroed": (0x4, 0x8, 0xC),
        "sources": (0x4, 0x8),
        "targets": (0x14, 0x18),
        "callee": None,
        "callee_note": None,
        "cases": (("tag", "0x13572468u", "0x9ABCDEF0u"),
                  ("reversed", "0x9ABCDEF0u", "0x13572468u")),
        "probe_words": ((0x0, 4), (0x4, 4), (0x8, 4), (0xC, 4), (0x14, 4), (0x18, 4)),
        "probe_args": "src.va",
        "hits": 68,
        "scout": 68,
        "rejects": {"count": 3, "offsets": {0x6}},
        "siblings": {},
        "null_note": (
            "The allocation-failure arm (`je 0x2c`) reloads `[EBP+0x8]`, sets EAX to 0 with "
            "`XOR EAX,EAX` and stores the two source words through it at `+0x14` and `+0x18` -- "
            "two writes through a null block. `RCF_Crt_Alloc` cannot answer 0 (`0x000fd460` "
            "prints the out-of-memory report through `0x004389b4` and never returns, EV-0270) and "
            "the translation's allocator call is a direct C++ call with no swappable slot, so the "
            "arm cannot be forced on both sides symmetrically. It is transcribed 1:1, never "
            "reached, and excluded from the stand -- the `kHeapDiagnosticFunctions` treatment "
            "(AGENTS.md §7.2), not a masked branch."),
        "unwritten": (
            "`+0x10` is written by neither side: the block is 0x1c bytes and `RCF_Crt_Alloc` does "
            "not zero it (EV-0269), so a comparison there would compare two unrelated heap words."),
        "mutations": (
            ("{imm}u=>{imm_alt}u", "the vtable word"),
            ("guest::ref<uint32_t>(block + 0x8u) = 0u;=>guest::ref<uint32_t>(block + 0x8u) = 4u;",
             "the zeroed triad: one word left at the heap's own content"),
            ("guest::ref<uint32_t>(block + 0x14u) = guest::ref<uint32_t>(src_va + 0x4u);"
             "=>guest::ref<uint32_t>(block + 0x14u) = guest::ref<uint32_t>(src_va + 0x8u);",
             "the copy source: the two cases carry distinct words"),
            ("guest::ref<uint32_t>(block + 0x18u)=>guest::ref<uint32_t>(block + 0x1cu)",
             "the copy target: a store the comparator never reads"),
        ),
    },
    "j": {
        "key": "j",
        "headline": "a 0x24-byte block whose head is the vtable",
        "shape": "copy",
        "arm": "shared",
        "pilot": 0x000B2690,
        "size": 79,
        "imm_at": 0x2A,
        "alloc": 0x24,
        "calls": ((4, 0x000FC570),),
        "params": ("src_va",),
        "case_fields": ("first", "second", "third", "fourth"),
        "calling": "__cdecl",
        "abi": "kCdecl",
        "pops": 1,
        "zeroed": (0x4, 0x8, 0xC),
        "sources": (0x4, 0x8, 0xC, 0x10),
        "targets": (0x14, 0x18, 0x1C, 0x20),
        "callee": None,
        "callee_note": None,
        "cases": (("tag", "0x13572468u", "0x9ABCDEF0u", "0x0BADF00Du", "0xFEEDFACEu"),
                  ("reversed", "0x9ABCDEF0u", "0x13572468u", "0xFEEDFACEu", "0x0BADF00Du")),
        "probe_words": ((0x0, 4), (0x4, 4), (0x8, 4), (0xC, 4), (0x14, 4), (0x18, 4),
                        (0x1C, 4), (0x20, 4)),
        "probe_args": "src.va",
        "hits": 47,
        "scout": 49,
        "rejects": {"count": 2, "offsets": None},
        "siblings": {
            0x000B4AC0: "a permuted sibling: it copies the four source words in the order "
                        "+0x1c, +0x20, +0x14, +0x18 instead of +0x14..+0x20",
            0x000B64E0: "the same copy-order permutation as 0x000b4ac0",
        },
        "null_note": (
            "The four copies at `+0x14..+0x20` are shared by both arms and unconditional in the "
            "bytes: `je 0x1d` skips only the triad and the vtable store to `XOR EAX,EAX`, and EAX "
            "is then 0 through the copies, so the failure path writes four words through a null "
            "block. `RCF_Crt_Alloc` cannot answer 0 (EV-0270: the out-of-memory report never "
            "returns) and the translation's allocator call has no swappable slot, so the arm is "
            "transcribed 1:1, never reached, and excluded from the stand -- the "
            "`kHeapDiagnosticFunctions` treatment (AGENTS.md §7.2)."),
        "unwritten": None,
        "mutations": (
            ("{imm}u=>{imm_alt}u", "the vtable word"),
            ("guest::ref<uint32_t>(block + 0x20u) = guest::ref<uint32_t>(src_va + 0x10u);"
             "=>guest::ref<uint32_t>(block + 0x20u) = guest::ref<uint32_t>(src_va + 0xcu);",
             "the fourth copy source: the cases carry distinct words"),
            ("guest::ref<uint32_t>(block + 0x1cu)=>guest::ref<uint32_t>(block + 0x20u)",
             "the third copy target: a store the comparator never reads"),
            ("guest::ref<uint32_t>(block + 0xcu) = 0u;=>guest::ref<uint32_t>(block + 0xcu) = 3u;",
             "the zeroed triad"),
        ),
    },
}


def lane_spec(key):
    """The family, or a stop: the key is a table entry, never a guess."""
    spec = FAMILIES.get(key)
    if spec is None:
        raise SystemExit(f"{LANE}: `{key}` is not a family ({', '.join(FAMILIES)})")
    return spec


# ---------------------------------------------------------------- the census (bytes, not a list)

def lane_scan(key):
    """`(specs, census, error)`: every member of the family, with its own immediate.

    The discipline is `accel.wave_scan`'s -- the CSV's `size_bytes` is the prefilter, the decoded
    shape is the recogniser, and the family claim ("only the immediate and the displacements
    vary") is measured byte for byte rather than inferred from a folded shape, which cannot see a
    re-encoded constant. Two facts are asserted instead of trusted: one distinct immediate per
    member, and the hit count against this lane's own measurement.

    The difference is the census. A body of the right size and shape whose bytes differ *outside*
    that window is a sibling of another family (L's three extra 82-byte bodies carry a different
    `push 0x1c`, J's two extra 79-byte bodies permute the copy order). They are named, counted
    and asserted against the table -- never silently dropped, because the same test is what would
    hide a genuine member whose body drifted.
    """
    spec = lane_spec(key)
    pilot = accel.wave_decode(spec["pilot"])
    if not pilot:
        return None, None, f"the pilot {spec['pilot']:#010x} is not mapped as a function"
    total = sum(insn.size for insn in pilot)
    if total != spec["size"]:
        return None, None, (f"the pilot decodes to {total} bytes, not {spec['size']}: the table "
                            f"and the image disagree")
    wanted = accel.wave_shape(pilot)
    if wanted is None:
        return None, None, "the pilot's branches do not land inside the pilot"
    if accel.wave_calls(pilot) != spec["calls"]:
        return None, None, (f"the pilot calls {accel.wave_calls(pilot)}, the table records "
                            f"{spec['calls']}")
    at = spec["imm_at"]
    may_differ = set(range(at, at + 4)) | accel.wave_relative_bytes(pilot)
    try:
        pilot_raw = accel.wave_body_bytes(spec["pilot"], spec["size"])
    except (ValueError, AssertionError) as error:
        return None, None, f"the pilot is not in the image: {error}"

    census = {"of_size": 0, "other_shape": 0, "members": 0, "rejects": [], "unmapped": 0,
              "translated": 0}
    specs, rejects = [], []
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        try:
            va, size = int(row["addr"], 0), int(row["size_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
        if size != spec["size"]:
            continue
        census["of_size"] += 1
        insns = accel.wave_decode(va)
        if not insns or accel.wave_shape(insns) != wanted or \
                accel.wave_calls(insns) != spec["calls"]:
            census["other_shape"] += 1
            continue
        try:
            raw = accel.wave_body_bytes(va, size)
        except (ValueError, AssertionError):
            # A body at the end of the image: it cannot be compared, so it is neither a member
            # nor a sibling -- it is counted so that the totals add up.
            census["unmapped"] += 1
            continue
        differing = [index for index in range(size) if raw[index] != pilot_raw[index]]
        outside = [index for index in differing if index not in may_differ]
        item = {"va": va, "size": size, "raw": raw, "differing": differing,
                "immediate": int.from_bytes(raw[at:at + 4], "little")}
        if outside:
            rejects.append(dict(item, outside=outside))
            continue
        specs.append(item)
    specs.sort(key=lambda item: item["va"])
    rejects.sort(key=lambda item: item["va"])
    census["members"] = len(specs)
    census["rejects"] = [(item["va"], item["outside"]) for item in rejects]
    counted = len(specs) + len(rejects) + census["other_shape"] + census["unmapped"]
    if counted != census["of_size"]:
        return None, census, (f"the census does not add up: {census['of_size']} body(ies) of "
                              f"{spec['size']} B, {counted} accounted for")

    # The siblings are a claim about the image, so they are asserted, not described.
    expected = spec["rejects"]
    if len(rejects) != expected["count"]:
        detail = "; ".join(f"{item['va']:#010x} differs at "
                           f"{', '.join(f'+0x{index:02x}' for index in item['outside'][:6])}"
                           for item in rejects[:4])
        return None, census, (f"{len(rejects)} body(ies) of this size and shape are not this "
                              f"family's bytes, the table records {expected['count']}: {detail}")
    if expected["offsets"] is not None:
        for item in rejects:
            if set(item["outside"]) != expected["offsets"]:
                return None, census, (
                    f"{item['va']:#010x} differs at "
                    f"{', '.join(f'+0x{index:02x}' for index in item['outside'][:6])}, not at "
                    f"the recorded "
                    f"{', '.join(f'+0x{index:02x}' for index in sorted(expected['offsets']))}")
    for va, why in spec["siblings"].items():
        if not any(item["va"] == va for item in rejects):
            return None, census, (f"the recorded sibling {va:#010x} is not among the rejects: "
                                  f"{why}")
    if len(specs) != spec["hits"]:
        return None, census, (f"{len(specs)} site(s) of the family in the image, the table "
                              f"records {spec['hits']} (the scout said {spec['scout']}): "
                              f"refusing a crop that is not the family")
    if len({item["immediate"] for item in specs}) != len(specs):
        return None, census, (f"the {len(specs)} members share fewer immediates than there are "
                              f"bodies, so the parameter table is not one value per member")
    known = cycle.translations()
    translated = [item for item in specs if item["va"] in known]
    census["translated"] = len(translated)
    specs = [item for item in specs if item["va"] not in known]
    return specs, census, None


# ---------------------------------------------------------------------------- the parameter table

def lane_row(spec, item):
    """One row of the parameter table: what a reader needs to check a member by hand."""
    zeroed = " ".join(f"+0x{off:x}" for off in spec["zeroed"]) or "-"
    copied = " ".join(f"+0x{target:x}=+0x{source:x}"
                      for source, target in zip(spec["sources"], spec["targets"])) or "-"
    answer = "block" if spec["shape"] == "pair" else "block"
    return [f"0x{item['va']:08X}", str(item["size"]), f"0x{item['immediate']:08X}",
            f"0x{spec['alloc']:x}", spec["abi"], str(spec["pops"]), zeroed, copied, answer]


def lane_table(spec, specs):
    """The parameter table, aligned. The pilot is marked with `*`."""
    head = ["VA", "size", "imm", "alloc", "ABI", "pops", "zeroed", "copied", "answer"]
    rows = [head] + [lane_row(spec, item) for item in specs]
    widths = [max(len(row[column]) for row in rows) for column in range(len(head))]
    out = []
    for row in rows:
        cells = [cell.ljust(widths[column]) for column, cell in enumerate(row)]
        mark = "*" if row[0] == f"0x{spec['pilot']:08X}" else " "
        out.append(mark + " " + "  ".join(cells).rstrip())
    return out


# ------------------------------------------------------------------------------------ the dossier

def lane_pointer(spec):
    """The C++ function-pointer type, spelled as `cycle.stand_pointer_type` derives it."""
    return f"uint32_t({spec['calling']}*)({', '.join('uint32_t' for _ in spec['params'])})"


def lane_param(spec):
    """The same type as a *declarator*: the name goes inside the pointer parentheses.

    `uint32_t(__stdcall*)(uint32_t, uint32_t)` is a type-id and compiles as a cast, but as a
    parameter declaration it is not a declarator at all -- MSVC answers C2143/C2059 on the
    convention and then C2064 on every totals row that calls it. The house form puts the name
    where the type names its pointer (`Totals CompareSecurityCookie(void(__fastcall* original)
    (uint32_t))`).
    """
    return (f"uint32_t({spec['calling']}* original)"
            f"({', '.join('uint32_t' for _ in spec['params'])})")


def lane_names(item):
    """The name this lane gives a member: the class's vtable, as `RCF_Obj_Construct3D83C8` does.

    The 70 (68, 47) bodies of a crop are one constructor for one class each and differ only in
    the vtable they plant, so the vtable is the only part of the name that tells them apart --
    which is exactly the house convention (`RCF_Obj_SetVtable3F0B6C`, `RCF_Obj_Construct3D83C8`).
    The VA stays in `kInfo` and in the header comment.
    """
    return "obj", f"RCF_Obj_Construct{item['immediate']:06X}"


def lane_dossier(key, item, ev):
    """Everything the four writers and `ssewave_place` need for one member."""
    spec = lane_spec(key)
    ns, name = lane_names(item)
    proto = (f"uint32_t {spec['calling']} {name}("
             + ", ".join(f"uint32_t {param}" for param in spec["params"]) + ")")
    totals = cycle.stand_totals_name(name)
    if spec["shape"] == "pair":
        tail = "`RCF_Obj_SetPair16` into `+4`"
    else:
        tail = (f"{len(spec['targets'])} word(s) copied to `+0x{spec['targets'][0]:x}`.."
                f"`+0x{spec['targets'][-1]:x}`")
    return {
        "family": key,
        "kind": LANE,
        "va": item["va"],
        "size": item["size"],
        "ev": ev,
        "ns": ns,
        "name": name,
        "proto": proto,
        "abi": spec["abi"],
        "decl": (f"{proto};  // 0x{item['va']:08X}, {item['size']} B, "
                 f"vtable 0x{item['immediate']:08X}"),
        "pointer": lane_pointer(spec),
        "totals": totals,
        "cname": accel.ssewave_comparator_name(name),
        "stem": totals[:-len("_totals")],
        "immediate": item["immediate"],
        "vtable": f"{item['immediate']:06X}",
        "summary": (f"EV-{ev:04d} -- {spec['headline']} `0x{item['immediate']:08X}`: "
                    f"`RCF_Crt_Alloc(0x{spec['alloc']:x})` then {tail}"),
        "body": lane_body(spec, item),
    }


# ----------------------------------------------------------------------------------------- body

def lane_body(spec, item):
    """The 1:1 body, one line per source instruction group, no guard against the impossible.

    §7.3 forbids "improving" the original: the null write that L and J reach only when the
    allocator fails stays in the transcription (it is what the bytes do) and is documented in the
    EV text instead of being guarded away. `RCF_Crt_Alloc` does not zero the block (EV-0269), so
    every field the original leaves alone is left alone here too.
    """
    imm = f"0x{item['immediate']:08X}u"
    alloc = f"0x{spec['alloc']:x}u"
    lines = [
        f"// `push 0x0; push 0x{spec['alloc']:x}; call 0x000fc570` -- a {spec['alloc']:#x}-byte",
        f"// block from the CRT allocator, which does not zero it (EV-0269) and is the only call",
        f"// here that can answer 0.",
        f"const uint32_t block = crt::RCF_Crt_Alloc({alloc}, 0u);",
    ]
    if spec["shape"] == "pair":
        return lines + [
            "if (block == 0u) {  // test esi,esi; je -> xor eax,eax; pop esi; pop ebp; ret 8",
            "  return 0u;",
            "}",
            f"guest::ref<uint32_t>(block) = {imm};  // mov dword ptr [esi],imm32",
            "// `lea ecx,[esi+4]` with `push [ebp+0xc]; push [ebp+8]`: the pair starts at `+4`",
            "// and the first stack argument lands first (`RCF_Obj_SetPair16`, EV-0274).",
            f"obj::RCF_Obj_SetPair16(block + 4u, {', '.join(spec['params'])});",
            "return block;  // mov eax,esi -- the block is the answer, 0 only on failure",
        ]
    if spec["arm"] == "fail_block":
        lines += [
            "if (block == 0u) {  // test eax,eax; je -> the failure arm below",
            "  // The original's failure arm: `mov ecx,[ebp+8]; mov edx,[ecx+4]; xor eax,eax;",
            "  // mov [eax+0x14],edx; mov ecx,[ecx+8]; mov [eax+0x18],ecx`. Both stores go",
            "  // through the block the allocator is supposed to have answered -- null here,",
            "  // because that is the only way into the arm -- so they are transcribed as",
            "  // such and fault on both sides. No fixture can reach them: 0x000fd460 reports",
            "  // through 0x004389b4 and never returns (EV-0270). Unreachable, not masked:",
            "  // the stand documents the arm instead of exercising it (AGENTS.md §7.2).",
            f"  guest::ref<uint32_t>(0x{spec['targets'][0]:x}u) = "
            f"guest::ref<uint32_t>(src_va + 0x{spec['sources'][0]:x}u);",
            f"  guest::ref<uint32_t>(0x{spec['targets'][1]:x}u) = "
            f"guest::ref<uint32_t>(src_va + 0x{spec['sources'][1]:x}u);",
            "  return 0u;  // xor eax,eax; pop ebp; ret",
            "}",
        ]
        for off in spec["zeroed"]:
            lines.append(f"guest::ref<uint32_t>(block + 0x{off:x}u) = 0u;  "
                         f"// c7 40 {off:02x} 00 00 00 00")
        lines.append(f"guest::ref<uint32_t>(block) = {imm};  // c7 00 imm32 -- the class vtable")
        for source, target in zip(spec["sources"], spec["targets"]):
            lines.append(f"guest::ref<uint32_t>(block + 0x{target:x}u) = "
                         f"guest::ref<uint32_t>(src_va + 0x{source:x}u);")
        lines.append("return block;  // pop ebp; ret -- `+0x10` is never written")
        return lines
    # J: the triad and the vtable are guarded, the four copies are shared and unconditional.
    lines.append("if (block != 0u) {  // test eax,eax; je 0x1d -> xor eax,eax; jmp to the copies")
    for off in spec["zeroed"]:
        lines.append(f"  guest::ref<uint32_t>(block + 0x{off:x}u) = 0u;")
    lines.append(f"  guest::ref<uint32_t>(block) = {imm};")
    lines += [
        "}",
        "// The copies below are shared by both arms and unconditional in the bytes, so on the",
        "// failure path EAX is 0 (`xor eax,eax`) and they write through it. Unreachable -- the",
        "// allocator reports and never returns (EV-0270) -- and documented, not masked",
        "// (AGENTS.md §7.2). EAX still holds the block at the join, so `block` is the answer.",
    ]
    for source, target in zip(spec["sources"], spec["targets"]):
        lines.append(f"guest::ref<uint32_t>(block + 0x{target:x}u) = "
                     f"guest::ref<uint32_t>(src_va + 0x{source:x}u);")
    lines.append("return block;  // pop ebp; ret -- 0 on the failure path, the block otherwise")
    return lines


# ------------------------------------------------------------------------------------ the stand

def lane_comparator(dossier):
    """`CompareX`: two live blocks, the words the body writes, never an address.

    Every fixture value is chosen so that a wrong store cannot pass by coincidence: the cases
    carry distinct words, and the pair family's `high half only` case proves that the 16-bit
    helper drops what it drops. Each side allocates and frees its own block (§7.2), and a field
    the original never writes is named in a comment instead of compared.
    """
    spec = lane_spec(dossier["family"])
    cname, imm = dossier["cname"], f"0x{dossier['immediate']:08X}u"
    fields = spec["case_fields"]
    lines = [
        f"Totals {cname}({lane_param(spec)}) {{",
        "  Totals totals;",
        "  EnsureGuestHeap();",
        "  GuestTebScope teb_scope;",
        "  // One case per shape of the input; compare the words the body writes against the",
        "  // values it was handed, never an address or a delta: the two sides run on different",
        "  // VAs (AGENTS.md §7.2).",
        "  struct Case {",
        "    const char* label;",
    ]
    lines += [f"    uint32_t {field};" for field in fields]
    lines += ["  };", "  const Case cases[] = {"]
    lines += ['      {"' + '", "'.join(case_[:1]) + '", ' + ", ".join(case_[1:]) + "},"
              for case_ in spec["cases"]]
    lines += ["  };"]
    if spec["shape"] == "pair":
        args = f"c.{fields[0]}, c.{fields[1]}"
        lines += [
            "  for (const Case& c : cases) {",
            "    // Each side allocates its own block from the same heap, so the two allocations",
            "    // never alias and neither side frees the other's memory.",
            f"    const uint32_t want = original({args});",
            f"    const uint32_t have = obj::{dossier['name']}({args});",
            '    ExpectContract(totals, "pair allocated", c.label, want != 0u && have != 0u);',
            "    if (want == 0u || have == 0u) {",
            "      continue;  // keep the report a mismatch instead of a fault",
            "    }",
            "    const bool vtable =",
            f"        guest::ref<uint32_t>(want) == {imm} &&",
            f"        guest::ref<uint32_t>(have) == {imm};",
            '    ExpectContract(totals, "vtable word", c.label, vtable);',
            "    // `RCF_Obj_SetPair16` stores two 16-bit halves, so the upper half of each",
            "    // argument is dropped and `[ebp+8]` lands first: the `high half only` case is",
            "    // what proves both, and three of the four cases distinguish a swapped pair.",
            "    const bool low =",
            f"        guest::ref<uint16_t>(want + 0x4u) == static_cast<uint16_t>(c.{fields[0]}) &&",
            f"        guest::ref<uint16_t>(have + 0x4u) == static_cast<uint16_t>(c.{fields[0]});",
            '    ExpectContract(totals, "pair low half", c.label, low);',
            "    const bool high =",
            f"        guest::ref<uint16_t>(want + 0x6u) == static_cast<uint16_t>(c.{fields[1]}) &&",
            f"        guest::ref<uint16_t>(have + 0x6u) == static_cast<uint16_t>(c.{fields[1]});",
            '    ExpectContract(totals, "pair high half", c.label, high);',
            "    crt::RCF_Crt_Free(want);",
            "    crt::RCF_Crt_Free(have);",
            "  }",
        ]
    else:
        span = max(spec["sources"]) + 0x10
        lines += [
            "  struct Field {",
            "    const char* label;",
            "    size_t offset;",
            "    uint32_t expected;",
            "  };",
            "  for (const Case& c : cases) {",
            f"    Scratch src(0x{span:x});  // {span // 4} word(s) the fixture owns",
            "    for (uint32_t& word : src.words) {",
            "      word = 0xA5A5A5A5u;  // a word the body must neither copy nor write",
            "    }",
        ]
        for field, source in zip(fields, spec["sources"]):
            lines.append(f"    src.at(0x{source:x}u) = c.{field};")
        lines += ["    const Field fields[] = {",
                  f'        {{"vtable word", 0x0u, {imm}}},']
        lines += [f'        {{"zeroed +0x{off:x}", 0x{off:x}u, 0u}},'
                  for off in spec["zeroed"]]
        lines += [f'        {{"copied +0x{target:x}", 0x{target:x}u, '
                  f'src.at(0x{source:x}u)}},'
                  for source, target in zip(spec["sources"], spec["targets"])]
        lines.append("    };")
        if spec["unwritten"]:
            lines += ["    // A field neither side writes is named here and left out of the",
                      "    // comparison instead of being compared blind:"]
            lines += [f"    // {chunk}" for chunk in textwrap.wrap(spec["unwritten"], 88)]
        lines += [
            "    const uint32_t want = original(src.va);",
            f"    const uint32_t have = obj::{dossier['name']}(src.va);",
            '    ExpectContract(totals, "block allocated", c.label, want != 0u && have != 0u);',
            "    if (want == 0u || have == 0u) {",
            "      continue;  // keep the report a mismatch instead of a fault",
            "    }",
            "    for (const Field& f : fields) {",
            "      const bool ok = guest::ref<uint32_t>(want + f.offset) == f.expected &&",
            "                      guest::ref<uint32_t>(have + f.offset) == f.expected;",
            "      ExpectContract(totals, f.label, c.label, ok);",
            "    }",
            "    // The source comes back untouched: neither arm writes its head, and the words",
            "    // the body never reads keep the pattern the fixture seeded.",
            "    const bool untouched = src.at(0x0u) == 0xA5A5A5A5u;",
            '    ExpectContract(totals, "source untouched", c.label, untouched);',
            "    crt::RCF_Crt_Free(want);",
            "    crt::RCF_Crt_Free(have);",
            "  }",
        ]
    lines += ["  return totals;", "}"]
    return "\n".join(lines) + "\n"


def lane_probe(dossier):
    """The probe row: enter the guest VA through its own ABI and fold what the body writes.

    `VerifyPatchLayer` runs this before and after installing the jump, so the call has to go
    through the *original* address -- calling the translation by name would answer the same tag
    whether the patch landed or not. The fold is order-sensitive (`(tag ^ word) * prime`),
    because a plain XOR cannot see a swap of two words, and it carries contents only.
    """
    spec = lane_spec(dossier["family"])
    lines = [
        f'      {{0x{dossier["va"]:08X}u, "{dossier["name"]}",',
        "       [&] {",
        "         // Answer a tag sequence, not an address: the words this body writes have to",
        "         // fold to the same value before and after the installation, in order.",
        "         EnsureGuestHeap();",
        "         GuestTebScope teb_scope;",
    ]
    if spec["shape"] == "pair":
        args = spec["probe_args"]
    else:
        span = max(spec["sources"]) + 0x10
        lines += [f"         Scratch src(0x{span:x});",
                  "         for (uint32_t& word : src.words) {",
                  "           word = 0xCDCDCDCDu;",
                  "         }"]
        lines += [f"         src.at(0x{source:x}u) = 0x{0x11111111 * (index + 1):08X}u;"
                  for index, source in enumerate(spec["sources"])]
        args = "src.va"
    lines += [
        f"         const uint32_t block = reinterpret_cast<{dossier['pointer']}>(",
        f"             static_cast<uintptr_t>(0x{dossier['va']:08X}u))({args});",
        "         if (block == 0u) {",
        "           return 0u;",
        "         }",
        "         uint32_t tag = 0x811C9DC5u;",
    ]
    for off, width in spec["probe_words"]:
        cast = {2: "uint16_t", 4: "uint32_t"}[width]
        ref = f"guest::ref<{cast}>(block + 0x{off:x}u)" if off else f"guest::ref<{cast}>(block)"
        lines.append(f"         tag = (tag ^ {ref}) * 0x01000193u;")
    lines += ["         crt::RCF_Crt_Free(block);",
              "         return tag;",
              "       }},"]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------- the documents (§7.7 prose)

def lane_evidence(dossier):
    """`## EV-XXXX` -- what it does, the evidence from the listing, the traps."""
    spec = lane_spec(dossier["family"])
    imm = f"0x{dossier['immediate']:08X}"
    outbound = [f"`CALL 0x{target:08x}`" for _index, target in spec["calls"]
                if target != 0x000FC570]
    lines = [
        f"## EV-{dossier['ev']:04d} -- `{dossier['name']}`: {spec['headline']} `{imm}`",
        "",
        f"`0x{dossier['va']:08x}` is one of the {spec['hits']} bodies of the {spec['size']}-byte",
        "construction family, and the membership is measured from the bytes rather than copied",
        f"from a list: outside the immediate at `+0x{spec['imm_at']:02x}` and the displacements of",
        "the calls and the branch, every body of the crop is byte-identical to this one and each",
        "carries its own distinct vtable immediate. The body calls out to "
        + (", ".join(outbound) if outbound else "nothing") + ".",
        "",
    ]
    if spec["shape"] == "pair":
        lines += [
            "`PUSH 0x0; PUSH 0x8; CALL 0x000fc570` takes an 8-byte block from `RCF_Crt_Alloc`,",
            "which does not zero it (EV-0269); `MOV [ESI],imm32` plants the class's vtable and",
            "`LEA ECX,[ESI+4]` with `PUSH [EBP+0xc]; PUSH [EBP+8]` fills the pair from the two",
            "arguments in order through `RCF_Obj_SetPair16` (EV-0274). That helper stores two",
            "16-bit halves, so the upper half of each argument is dropped -- the stand's `high",
            "half only` case is what proves it. The answer is the block, `0` only on failure, and",
            "that arm jumps before the vtable store, so it writes nothing.",
        ]
    else:
        sources = ", ".join(f"`[src+0x{off:x}]`" for off in spec["sources"])
        targets = ", ".join(f"`+0x{off:x}`" for off in spec["targets"])
        lines += [
            f"`PUSH 0x0; PUSH 0x{spec['alloc']:x}; CALL 0x000fc570` takes a {spec['alloc']:#x}-",
            "byte block from `RCF_Crt_Alloc`, which does not zero it (EV-0269); the triad",
            "`+4/+8/+0xc` is cleared, `MOV [EAX],imm32` plants the class's vtable, and the words",
            f"{sources} are copied to {targets}. The answer is the block.",
        ]
    contracts = (3 if spec["shape"] == "pair"
                 else len(spec["zeroed"]) + len(spec["targets"]) + 2)
    if spec["shape"] == "pair":
        lines += [
            "",
            "The stand allocates a block per side from the same heap, compares the vtable word",
            "and the two 16-bit halves against the arguments the fixture handed in -- never an",
            "address or a delta -- and frees each side through `RCF_Crt_Free` (AGENTS.md §7.2).",
        ]
    else:
        lines += [
            "",
            "The stand allocates a block per side from the same heap, compares the vtable word,",
            "the cleared words and the copied words against the values the fixture handed in --",
            "never an address or a delta -- and frees each side through `RCF_Crt_Free`",
            "(AGENTS.md §7.2).",
        ]
    if spec["unwritten"]:
        lines.append(spec["unwritten"])
    lines += [
        spec["null_note"],
        f"`{dossier['cname']}`, {len(spec['cases'])} case(s) x {contracts} contract(s), plus the",
        f"free of both blocks; the probe `{dossier['name']}` in `VerifyPatchLayer` folds the",
        "words this body writes before and after the installation.",
        "",
    ]
    return "\n".join(lines)


def lane_todo(dossier):
    """The `- [x] EV-XXXX` line `insert_todo` places above the newest completed entry."""
    spec = lane_spec(dossier["family"])
    fill = ("fill `+4` through `RCF_Obj_SetPair16`" if spec["shape"] == "pair"
            else f"copy {len(spec['targets'])} source word(s) to "
                 f"`+0x{spec['targets'][0]:x}`..`+0x{spec['targets'][-1]:x}`")
    return "\n".join([
        f"- [x] EV-{dossier['ev']:04d} -- `{dossier['name']}` (`0x{dossier['va']:08x}`, "
        f"{dossier['size']} B), one of the",
        f"  {spec['hits']} `{spec['calling']}` construction bodies of the {spec['size']}-byte "
        f"crop: allocate {spec['alloc']:#x} bytes",
        f"  from `RCF_Crt_Alloc`, plant the vtable `0x{dossier['immediate']:08X}`, {fill};",
        f"  stand `{dossier['cname']}` with a live probe.",
        "",
    ])


def lane_mutate(dossier):
    """The `mutate` rows for this body, each left side checked to occur once in the body."""
    spec = lane_spec(dossier["family"])
    text = "\n".join(dossier["body"])
    imm = f"0x{dossier['immediate']:08X}"
    alt = f"0x{dossier['immediate'] ^ 1:08X}"
    rows, problems = [], []
    for template, why in spec["mutations"]:
        left, _, right = template.replace("{imm}", imm).partition("=>")
        right = right.replace("{imm_alt}", alt)
        if not right:
            problems.append(f"the mutation `{left[:60]}` has no `=>`")
            continue
        count = text.count(left)
        if count != 1:
            problems.append(f"the mutation `{left[:60]}` occurs {count}x in the body, so it "
                            f"cannot be measured")
            continue
        rows.append((left, right, why))
    return rows, problems


def lane_files(dossier):
    """The seven files this lane hands a reviewer, by name."""
    rows, problems = lane_mutate(dossier)
    return {"body.cpp": "\n".join(dossier["body"]) + "\n",
            "comparator.cpp": lane_comparator(dossier),
            "probe.cpp": lane_probe(dossier),
            "evidence.md": lane_evidence(dossier),
            "todo.md": lane_todo(dossier),
            "plan.txt": "\n".join(lane_table(lane_spec(dossier["family"]), [dossier])) + "\n",
            "mutate.txt": "".join(f"{left}=>{right}\n" for left, right, _why in rows)
            + "".join(f"# not measurable: {problem}\n" for problem in problems)}


def lane_self_check(dossier):
    """`accel.py`'s own static checks, so a dry run proves the text instead of printing it."""
    problems = []
    files = lane_files(dossier)
    for name in ("body.cpp", "comparator.cpp", "probe.cpp"):
        problems += accel.ssewave_code_line_problems(f"{dossier['va']:#010x}/{name}",
                                                     files[name])
    comparator = files["comparator.cpp"]
    name = accel.comparator_name(comparator)
    if name != dossier["cname"]:
        problems.append(f"the comparator defines `{name}`, not `{dossier['cname']}`")
    if len(accel.comparator_params(comparator)) != 1:
        problems.append("the comparator does not take exactly one parameter, so the totals row "
                        "would be entered through an alias")
    entry = accel.PROBE_ENTRY.search(files["probe.cpp"])
    if entry is None:
        problems.append('the probe is not a `{0xVA, "name", ...}` entry')
    elif int(entry.group(1), 16) != dossier["va"] or entry.group(2) != dossier["name"]:
        problems.append(f"the probe row is keyed on {entry.group(1)}/{entry.group(2)}")
    elif files["probe.cpp"][:1] not in " \t":
        problems.append("the probe row starts at column 0 while the table is indented")
    if not files["evidence.md"].startswith(f"## EV-{dossier['ev']:04d}"):
        problems.append("the evidence does not start with `## EV-XXXX`")
    if not files["todo.md"].startswith(f"- [x] EV-{dossier['ev']:04d}"):
        problems.append("the todo does not start with `- [x] EV-XXXX`")
    problems += lane_mutate(dossier)[1]
    return problems


def lane_write(dossier, write):
    """Writes the seven files beside the dossier; a dry run returns them unwritten."""
    directory = LOG_DIR / f"{dossier['va']:08x}"
    files = lane_files(dossier)
    if write:
        directory.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (directory / name).write_text(text, encoding="utf-8")
    return directory, files


# --------------------------------------------------------------------------------------------- CLI

def lane_ids(specs, first):
    """Consecutive EV ids over the selected members, so `--limit` keeps a contiguous block."""
    return {item["va"]: first + index for index, item in enumerate(specs)}


def lane_next_ev():
    """The first unused `EV-` number, read from the registry instead of guessed."""
    used = {int(match.group(1)) for match in
            re.finditer(r"\bEV-(\d{4})\b", cycle.EVIDENCE.read_text(encoding="utf-8"))}
    return max(used) + 1 if used else 1


def lane_select(args, key):
    """`(specs, census, error)` after `--only` and `--limit`."""
    specs, census, error = lane_scan(key)
    if error:
        return None, census, error
    if args.only:
        wanted = {int(token, 0) for token in re.split(r"[,\s]+", args.only) if token}
        selected = [item for item in specs if item["va"] in wanted]
        missing = wanted - {item["va"] for item in selected}
        if missing:
            return None, census, ("not a member of this family: "
                                  + ", ".join(f"{va:#010x}" for va in sorted(missing)))
        specs = selected
    if args.limit is not None:
        specs = specs[:args.limit]
    if not specs:
        return None, census, "nothing selected"
    return specs, census, None


def lane_census(spec, specs, census):
    """The census block both modes print: what the image holds and what was refused."""
    print(f"[{LANE}] scan  : {census['members']} member(s), "
          f"{len({item['immediate'] for item in specs})} distinct immediate(s) "
          f"0x{min(item['immediate'] for item in specs):08X}.."
          f"0x{max(item['immediate'] for item in specs):08X}")
    print(f"[{LANE}] census: {census['of_size']} body(ies) of {spec['size']} B -- "
          f"{census['members']} member(s), {census['other_shape']} of another shape, "
          f"{len(census['rejects'])} rejected sibling(s), {census['unmapped']} unmapped, "
          f"{census['translated']} already translated")
    for va, outside in census["rejects"]:
        detail = ", ".join(f"+0x{index:02x}" for index in outside[:8])
        if len(outside) > 8:
            detail += f" (+{len(outside) - 8} more)"
        why = f": {spec['siblings'][va]}" if va in spec["siblings"] else ""
        print(f"[{LANE}] reject: 0x{va:08X} differs at {detail}{why}")


def lane_report(args, key):
    """The dry run: the census, the parameter table, the texts and their static checks."""
    spec = lane_spec(key)
    specs, census, error = lane_select(args, key)
    print(f"[{LANE}] family `{key}` -- {spec['headline']}")
    print(f"[{LANE}] pilot 0x{spec['pilot']:08X}: {spec['size']} B, immediate at "
          f"+0x{spec['imm_at']:02x}, allocates {spec['alloc']:#x}, "
          f"{len(spec['calls']) - 1} call(s) besides the allocator")
    print(f"[{LANE}] ABI from the bytes: "
          f"`{'ret ' + str(spec['pops'] * 4) if spec['pops'] else 'ret'}` -> {spec['abi']}, "
          f"{spec['pops']} stack word(s), {lane_pointer(spec)}")
    if error:
        print(f"[{LANE}] {error}", file=sys.stderr)
        return 2
    lane_census(spec, specs, census)
    ev_first = args.ev_first if args.ev_first is not None else lane_next_ev()
    ids = lane_ids(specs, ev_first)
    print(f"[{LANE}] EV     : EV-{ev_first:04d}..EV-{ev_first + len(specs) - 1:04d} "
          f"({len(specs)}), the next unused id in the registry is EV-{lane_next_ev():04d}")
    print(f"[{LANE}] parameter table ({len(specs)} member(s), `*` = the pilot):")
    for line in lane_table(spec, specs):
        print(f"  {line}")
    problems, dossiers = [], []
    for item in specs:
        dossier = lane_dossier(key, item, ids[item["va"]])
        dossiers.append(dossier)
        problems += lane_self_check(dossier)
    first = dossiers[0]
    print(f"[{LANE}] texts  : body {len(first['body'])} line(s), comparator "
          f"{len(lane_comparator(first).splitlines())}, probe "
          f"{len(lane_probe(first).splitlines())}, evidence "
          f"{len(lane_evidence(first).splitlines())} (member 0x{first['va']:08X})")
    if problems:
        for problem in problems[:20]:
            print(f"[{LANE}] FAIL {problem}", file=sys.stderr)
        return 1
    print(f"[{LANE}] self-check: {len(dossiers)} member(s) clean -- "
          f"`ssewave_code_line_problems` on the body, the comparator and the probe; the "
          f"comparator name and its single parameter; the probe entry; both document headers; "
          f"one measurable `mutate` row per anchor")
    print(f"[{LANE}] dry run: {len(specs)} member(s) planned, nothing written to src/, "
          f"CMakeLists.txt or diff.cpp -- `--apply` places them in one Release build")
    return 0


def lane_batch(args, key):
    """`--apply` / `--rehearse`: the same dossier, handed to `accel.py`'s transaction."""
    spec = lane_spec(key)
    specs, census, error = lane_select(args, key)
    print(f"[{LANE}] family `{key}` -- {spec['headline']}")
    if error:
        print(f"[{LANE}] {error}", file=sys.stderr)
        return 2
    lane_census(spec, specs, census)
    ev_first = args.ev_first if args.ev_first is not None else lane_next_ev()
    ids = lane_ids(specs, ev_first)
    registry = cycle.REGISTRY.read_text(encoding="utf-8")
    dossiers, problems = [], []
    for item in specs:
        dossier = lane_dossier(key, item, ids[item["va"]])
        if re.search(rf"\b{dossier['name']}\b", registry):
            problems.append(f"{dossier['name']} is already registered: the vtable "
                            f"0x{item['immediate']:08X} is taken by another translation")
        dossiers.append(dossier)
    if problems:
        for problem in problems[:10]:
            print(f"[{LANE}] {problem}", file=sys.stderr)
        return 1
    items = [{"dossier": dossier, "size": dossier["size"]} for dossier in dossiers]
    for dossier in dossiers:
        directory, _files = lane_write(dossier, True)
        print(f"[{LANE}] dossier {directory}")
    print(f"[{LANE}] batch  : EV-{ev_first:04d}..EV-{ev_first + len(specs) - 1:04d}, "
          f"{len(items)} member(s), pilot 0x{spec['pilot']:08X}")
    if args.rehearse:
        return accel.ssewave_rehearse(items, LANE, lane_comparator, lane_probe)
    survivors = accel.ssewave_place(items, book=args.book, label=LANE,
                                    comparator_fn=lane_comparator, probe_fn=lane_probe)
    return 0 if survivors else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="lane_vtables",
        description="The three vtable-immediate construction crops of AGENTS.md §7: scan the "
                    "membership from the image bytes, print the parameter table, and place the "
                    "crop in one Release build.")
    parser.add_argument("--family", required=True,
                        help="`k` (0x002b2830, 70 bodies), `l` (0x000b2a60, 68), `j` "
                             "(0x000b2690, 47), or `all` for the dry run of the three")
    parser.add_argument("--dry-run", action="store_true", default=None,
                        help="scan, print the census and the texts, write nothing (the default)")
    parser.add_argument("--limit", type=int, default=None,
                        help="select at most N members, in VA order")
    parser.add_argument("--only", default=None,
                        help="only these VAs, comma-separated (`0x002b2830,0x2b2830`)")
    parser.add_argument("--ev-first", type=int, default=None,
                        help="the first EV number for this batch (default: the first unused one)")
    parser.add_argument("--apply", action="store_true",
                        help="scaffold, fill, wire and stand the selection in one batch")
    parser.add_argument("--book", action="store_true",
                        help="with --apply: book each survivor and update the figures once")
    parser.add_argument("--rehearse", action="store_true",
                        help="chain `wire_text` over the live diff.cpp in memory, write nothing")
    args = parser.parse_args(argv)

    if args.apply and args.rehearse:
        parser.error("--apply and --rehearse are two different transactions; pick one")
    if args.apply and args.dry_run:
        parser.error("--apply writes the tree; --dry-run writes nothing")
    if args.book and not args.apply:
        parser.error("--book is the last step of --apply: the prose is written for the bodies "
                     "that stood, so there is nothing to book without it")
    keys = list(FAMILIES) if args.family == "all" else [args.family]
    for key in keys:
        if key not in FAMILIES:
            parser.error(f"`{key}` is not a family ({', '.join(FAMILIES)}, all)")
    if len(keys) > 1 and (args.apply or args.rehearse):
        parser.error("one crop is one Release build: `--family all` is the census, `--apply` "
                     "takes one family at a time")
    status = 0
    for key in keys:
        if args.apply or args.rehearse:
            status = max(status, lane_batch(args, key))
        else:
            status = max(status, lane_report(args, key))
    if len(keys) > 1:
        print(f"[{LANE}] `all`: {len(keys)} families censused, nothing written")
    return status


if __name__ == "__main__":
    sys.exit(main())
