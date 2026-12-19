#!/usr/bin/env python3
"""fuzzstand — the fixture census for a generated differential comparator.

The stand is the floor of the translation cycle: every accepted body needs a comparator
that runs the recorded bytes and the C++ translation on the *same* state and compares the
answer. Today that state is authored per body or per family, so the cost does not fall with
the size of the pool. This tool measures the population a *generated* case table could
carry: it decodes every untranslated body, decides which memory a fixture would have to
supply, and groups the bodies by that answer.

It writes nothing into `src/`. A census row is a plan, never evidence.

Usage:
  python tools/scripts/fuzzstand.py --census [--limit N]
  python tools/scripts/fuzzstand.py --emit 0x00053cc0 [--cases 8]

Classes (a body belongs to the widest class its operands need):
  object   every memory operand is `[ecx+disp]` (the object the caller passes in ECX) or a
           local `[ebp-disp]`; one random-filled block is enough to drive and compare it
  args     also reads `[ebp+8..]` / `[esp+4..]`: the fixture must plant an argument block
  globals  also touches an absolute address: the fixture must snapshot and restore it
  unsafe   dereferences a register the body computed itself, or has any operand class a
           generated fixture cannot close honestly

Exit code 0 on success, 1 when a requested VA is outside the pool, 2 on bad arguments.
"""

from __future__ import annotations

import argparse
import random
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import accel  # noqa: E402  (the pool, the image and the decoder live there)
import cycle  # noqa: E402
import draftbody  # noqa: E402  (the ECX liveness rule must be the drafter's own)

# Refusals whose fixture is not a register/byte question at all: a generated case table
# cannot make them honest, so they are counted apart instead of being promised away.
HARD_FACTS = ("calls", "indirect_jmp", "jump_table", "x87", "teb", "rep", "interrupt",
              "thunk")

# Every sub-register folds back onto the 32-bit register it lives in, so a write to `al`
# counts as a write to `eax` when the body later uses `eax` as an address.
REG32 = {}
for _full, _subs in (("eax", ("al", "ah", "ax")), ("ebx", ("bl", "bh", "bx")),
                     ("ecx", ("cl", "ch", "cx")), ("edx", ("dl", "dh", "dx")),
                     ("esi", ("si",)), ("edi", ("di",)), ("ebp", ("bp",)),
                     ("esp", ("sp",))):
    REG32[_full] = _full
    for _sub in _subs:
        REG32[_sub] = _full


def pool():
    """(va, size) of every untranslated body, the same pool `pick` decodes."""
    known = cycle.translations()
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        va = int(row["addr"], 16)
        if va in known:
            continue
        try:
            size = int(row["size_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
        yield va, size


def memory_class(insn, reg_name):
    """One memory operand's class: what the fixture has to plant for it."""
    operand = insn.operands[-1]
    base = operand.mem.base
    index = operand.mem.index
    if index:
        return "unsafe"                      # `[ecx+eax*4]` is computed, not a field
    if base == 0:
        return "globals"                     # absolute address in the image
    name = (reg_name(base) or "").lower()
    disp = operand.mem.disp
    if name in ("ebp", "esp"):
        if name == "ebp":
            return "args" if disp >= 8 else "local"
        return "args" if disp >= 4 else "local"
    if name == "ecx":
        return "object"
    return "unsafe"


def classify(va, raw):
    """(class, facts, insns) for one body, or (None, reason, insns)."""
    cap = accel.disassembler()
    if not cap:
        return None, "no capstone", []
    md, grp_int, grp_jump, grp_ret, op_imm, op_mem = cap
    try:
        from capstone.x86 import X86_OP_REG
    except ImportError:
        return None, "no capstone", []
    facts = accel.body_facts(raw, va)
    if facts is None:
        return None, "no capstone", []
    for fact in HARD_FACTS:
        if facts.get(fact):
            return None, fact, []
    if not facts.get("ret"):
        return None, "no-ret", []
    if facts["insns"] <= 1:
        return None, "stub", []
    if facts["covered"] < len(raw):
        return None, "partial", []

    insns = list(md.disasm(raw, va))
    classes = set()
    written = set()
    for insn in insns:
        # A base register the body wrote itself is a computed pointer, not the caller's
        # object: `mov ecx,[esp+4] ; mov [ecx],eax` writes through an argument. The frame
        # registers are the exception -- `push ebp ; mov ebp,esp` is the frame, not a value.
        for operand in insn.operands:
            if operand.type != op_mem or not operand.mem.base:
                continue
            base = (insn.reg_name(operand.mem.base) or "").lower()
            if base not in ("ebp", "esp") and base in written:
                return None, "unsafe", insns
        if insn.operands and insn.operands[0].type == X86_OP_REG:
            # A partial write (`al`, `ax`) still makes the register a computed value, so
            # every sub-register folds back onto its 32-bit name.
            written.add(REG32.get((insn.reg_name(insn.operands[0].reg) or "").lower(), ""))
        if not insn.operands:
            continue
        for operand in insn.operands:
            if operand.type != op_mem:
                continue
            if "fs:" in insn.op_str or "gs:" in insn.op_str:
                return None, "teb", insns
            classes.add(memory_class(insn, insn.reg_name))
    if "unsafe" in classes:
        return None, "unsafe", insns
    for name in ("globals", "args", "object"):
        if name in classes:
            return name, facts, insns
    return "object", facts, insns               # no memory at all: a pure register body


def census(limit):
    counts = Counter()
    bytes_of = Counter()
    members = {"object": [], "args": [], "globals": []}
    skeletons = Counter()
    examples = {}
    for va, size in pool():
        _shape, raw = accel.decode_body(va)
        if not raw:
            counts["unmapped"] += 1
            continue
        name, facts, insns = classify(va, raw)
        if name is None:
            counts[facts] += 1                 # `facts` is the refusal reason here
            continue
        counts[name] += 1
        bytes_of[name] += size
        members[name].append(size)
        skeleton = " ".join(insn.mnemonic for insn in insns)[:70]
        skeletons[(name, skeleton)] += 1
        examples.setdefault(name, va)
    total = sum(counts.values())
    print(f"[fuzzstand] {total} untranslated bodies, "
          f"{counts['object'] + counts['args'] + counts['globals']} carry a generated fixture")
    print()
    print("  class      bodies     bytes   median  example")
    for name in ("object", "args", "globals"):
        sizes = sorted(members[name])
        median = sizes[len(sizes) // 2] if sizes else 0
        print(f"  {name:8s} {counts[name]:8d} {bytes_of[name]:9d}  {median:6d}  "
              f"{examples.get(name, 0):#010x}")
    print("  refused by a fact the fixture cannot supply:")
    for name, count in counts.most_common():
        if name in ("object", "args", "globals"):
            continue
        print(f"  {name:12s} {count:8d}")
    print()
    print("  largest skeletons inside the generated-fixture class")
    for (name, skeleton), count in skeletons.most_common(12):
        print(f"  {count:5d}  {name:7s}  {skeleton}")
    return 0


def call_census(limit):
    """What the ~15 000 call bodies need from a stand: a callee, a convention, an arity.

    A call body's stand is not a register/byte question: both sides must call the same
    callee on the same state. The census names, per callee, whether it is already
    translated, whether it reads ECX (`self`), and how many stack words its epilogue pops --
    that tuple is the shared part of the fixture, so bodies sharing it are one class.
    """
    cap = accel.disassembler()
    if not cap:
        return 2
    md, grp_int, grp_jump, grp_ret, op_imm, op_mem = cap
    translated = cycle.translations()
    abi_cache = {}

    def callee_abi(target):
        if target in abi_cache:
            return abi_cache[target]
        _shape, raw = accel.decode_body(target)
        answer = {"known": False, "translated": target in translated, "ecx": False,
                  "words": None, "thunk": accel.kernel_call_target(target)}
        if raw:
            insns = list(md.disasm(raw, target))
            if insns:
                answer["known"] = True
                answer["ecx"] = draftbody.self_in_ecx(insns, md)
                for insn in insns:
                    if insn.mnemonic in ("ret", "retf"):
                        answer["words"] = (int(insn.operands[0].imm) // 4
                                           if insn.operands and
                                           insn.operands[0].type == op_imm else 0)
                        break
        abi_cache[target] = answer
        return answer

    bodies = 0
    all_translated = 0
    some_untranslated = 0
    indirect_only = 0
    single_t = 0
    single_u = 0
    multi_t = 0
    single_i = 0
    forwarders = 0
    rows = []
    signatures = Counter()
    bytes_of = Counter()
    sizes_of = {}
    examples = {}
    callees = Counter()
    for va, size in pool():
        _shape, raw = accel.decode_body(va)
        if not raw:
            continue
        facts = accel.body_facts(raw, va)
        if facts is None or not facts.get("indirect_call") and not _has_direct_call(raw, va, md):
            continue
        bodies += 1
        insns = list(md.disasm(raw, va))
        signature = []
        pushed_targets = set()
        pushes = 0
        for insn in insns:
            if insn.mnemonic == "push":
                pushes += 1
            elif insn.mnemonic == "call" and insn.operands:
                if insn.operands[0].type == op_imm:
                    target = int(insn.operands[0].imm)
                    abi = callee_abi(target)
                    words = abi["words"] if abi["words"] is not None else pushes
                    signature.append(f"{'T' if abi['translated'] else 'U'}"
                                     f"{'t' if abi['ecx'] else 'c'}"
                                     f"{'' if not abi['thunk'] else 'x'}{words}")
                    pushed_targets.add(target)
                else:
                    signature.append("I")
                pushes = 0
            elif insn.mnemonic in ("ret", "retf"):
                pushes = 0
        for target in pushed_targets:
            callees[target] += 1
        if not signature:
            continue                     # an indirect call the sweep did not reach
        key = "; ".join(signature)
        signatures[key] += 1
        bytes_of[key] += size
        sizes_of.setdefault(key, []).append(size)
        examples.setdefault(key, va)
        if "I" in key:
            indirect_only += 1
        elif all(token.startswith("T") for token in signature):
            all_translated += 1
        else:
            some_untranslated += 1
        if len(signature) == 1:
            if signature[0] == "I":
                single_i += 1
            elif signature[0].startswith("T"):
                single_t += 1
                # A constant-argument forwarder has no input of its own: it reads no stack
                # slot, takes nothing in ECX and pushes only immediates. That is exactly the
                # shape `CompareNoInputWindow` covers, so it is worth counting separately.
                reads_stack = any("[esp" in insn.op_str or "[ebp" in insn.op_str
                                  for insn in insns)
                reads_ecx = any("ecx" in insn.op_str and insn.mnemonic != "pop"
                                for insn in insns)
                if not reads_stack and not reads_ecx:
                    forwarders += 1
                rows.append((size, va, pushed_targets.pop() if pushed_targets else 0))
            else:
                single_u += 1
        elif all(token.startswith("T") for token in signature):
            multi_t += 1
    print(f"[fuzzstand] {bodies} untranslated bodies with a call: "
          f"{all_translated} call only translated targets, {some_untranslated} reach an "
          f"untranslated target, {indirect_only} call through a slot")
    print(f"  one direct call, target translated: {single_t};  one call, target not: "
          f"{single_u};  one indirect call: {single_i};  several calls, all translated: "
          f"{multi_t}")
    print(f"  of the {single_t} single-call bodies, {forwarders} are constant-argument "
          f"forwarders (no stack or ECX input) -- the shape CompareNoInputWindow covers")
    print()
    print("  the class a single-call comparator can take today, smallest first:")
    print("  va         size  callee      callee signature")
    for size, va, target in sorted(rows)[:limit]:
        abi = callee_abi(target)
        words = abi["words"] if abi["words"] is not None else 0
        print(f"  {va:#010x}  {size:4d}  {target:#010x}  "
              f"{'T' if abi['translated'] else 'U'}"
              f"{'t' if abi['ecx'] else 'c'}"
              f"{'' if not abi['thunk'] else 'x'}{words}")
    print()
    print("  bodies     bytes  median  example    callee signature (T/U translated, "
          "t/c ECX, x thunk, n stack words)")
    for key, count in signatures.most_common(limit):
        sizes = sorted(sizes_of[key])
        median = sizes[len(sizes) // 2]
        print(f"  {count:6d} {bytes_of[key]:9d}  {median:6d}  {examples[key]:#010x}  {key}")
    print()
    print(f"  {len(signatures)} distinct callee signatures over {bodies} bodies")
    print()
    print("  the unit that pays is the callee, not the signature: one translated callee")
    print("  carries every one of its untranslated callers")
    print("  callers  callee      translated  ECX  stack words  example caller")
    for target, count in callees.most_common(limit):
        abi = callee_abi(target)
        print(f"  {count:7d}  {target:#010x}  {'yes' if abi['translated'] else ' - ':>9s}  "
              f"{'t' if abi['ecx'] else 'c':>3s}  {str(abi['words']):>11s}")
    return 0


def _forwarder_shape(insns, op_imm, op_mem):
    """The pushed words of `push <imm|abs>; call imm; pop*; ret`, or None.

    That is the class `CompareNoInputWindow` covers: no input of its own, one direct call,
    nothing read from the stack or ECX. A pushed word is either an immediate (the value is in
    the bytes) or one absolute dword (the fixture must plant it); anything else returns None.
    """
    pushes = []
    seen_call = False
    for insn in insns:
        if insn.mnemonic == "push":
            if seen_call or not insn.operands:
                return None
            operand = insn.operands[0]
            if operand.type == op_imm:
                pushes.append(("imm", int(operand.imm) & 0xFFFFFFFF))
            elif operand.type == op_mem and not operand.mem.base and not operand.mem.index:
                pushes.append(("abs", operand.mem.disp & 0xFFFFFFFF))
            else:
                return None
        elif insn.mnemonic == "call":
            if seen_call or not insn.operands or insn.operands[0].type != op_imm:
                return None
            seen_call = True
        elif insn.mnemonic == "pop":
            if not seen_call:
                return None
        elif insn.mnemonic in ("ret", "retf"):
            pass
        else:
            return None
    if not seen_call or not any(insn.mnemonic in ("ret", "retf") for insn in insns):
        return None
    return pushes


def _callee_global_store(target, md, op_mem):
    """(address, width, value-is-argument) when the callee is one absolute store, else None."""
    _shape, raw = accel.decode_body(target)
    if not raw:
        return None
    insns = list(md.disasm(raw, target))
    if not insns or any(insn.mnemonic in ("call", "jmp") for insn in insns):
        return None
    stores = []
    for insn in insns:
        for index, operand in enumerate(insn.operands):
            if operand.type != op_mem or operand.mem.base or operand.mem.index:
                continue
            if index == 0:
                stores.append((operand.mem.disp & 0xFFFFFFFF, operand.size, insn))
    if len(stores) != 1:
        return None
    address, width, store = stores[0]
    value_is_arg = any(op.type == 1 for op in store.operands[1:])
    return address, width, value_is_arg


def forwarder_census(limit):
    """The constant-argument forwarders whose callee is one absolute global store.

    Those are the bodies `CompareNoInputWindow` takes straight: the window is the callee's
    global, the pushed word (if any) is the value, and the callee is a leaf. A forwarder
    whose callee calls further or writes several places is not in this list.
    """
    cap = accel.disassembler()
    if not cap:
        return 2
    md, grp_int, grp_jump, grp_ret, op_imm, op_mem = cap
    translated = cycle.translations()
    rows = []
    skipped = Counter()
    for va, size in pool():
        _shape, raw = accel.decode_body(va)
        if not raw:
            continue
        insns = list(md.disasm(raw, va))
        pushes = _forwarder_shape(insns, op_imm, op_mem)
        if pushes is None:
            continue
        call = next(insn for insn in insns if insn.mnemonic == "call")
        target = int(call.operands[0].imm) & 0xFFFFFFFF
        if target not in translated:
            skipped["callee untranslated"] += 1
            continue
        store = _callee_global_store(target, md, op_mem)
        if store is None:
            skipped["callee is not one absolute store"] += 1
            continue
        address, width, value_is_arg = store
        has_imm = any(kind == "imm" for kind, _value in pushes)
        if value_is_arg and not has_imm:
            skipped["callee reads an argument the body never pushes as a value"] += 1
            continue
        rows.append((size, va, target, pushes, address, width, value_is_arg))
    print(f"[fuzzstand] {len(rows)} constant-argument forwarder(s) onto a translated callee "
          f"that is one absolute global store -- the CompareNoInputWindow queue")
    for reason, count in skipped.most_common():
        print(f"  {count:4d} skipped: {reason}")
    print()
    print("  va         size  callee      global      w  value   pushed")
    for size, va, target, pushes, address, width, value_is_arg in sorted(rows)[:limit]:
        pushed = ",".join(f"0x{value:x}" if kind == "imm" else f"[0x{value:x}]"
                          for kind, value in pushes) or "-"
        print(f"  {va:#010x}  {size:4d}  {target:#010x}  {address:#010x}  {width:d}  "
              f"{'arg' if value_is_arg else 'const':5s}  {pushed}")
    return 0


def emit(va, cases):
    _shape, raw = accel.decode_body(va)
    _shape, raw = accel.decode_body(va)
    if not raw:
        print(f"[fuzzstand] {va:#010x} is not mapped", file=sys.stderr)
        return 1
    name, facts, insns = classify(va, raw)
    if name is None:
        print(f"[fuzzstand] {va:#010x} refused: {facts}", file=sys.stderr)
        return 1
    print(f"[fuzzstand] {va:#010x} {len(raw)} B, class {name}, "
          f"{facts['insns']} insn, {facts['calls']} call(s)")
    for insn in insns:
        print(f"  {insn.address:#010x}  {insn.mnemonic} {insn.op_str}")
    # Deterministic, seeded by the VA: the table is data the comparator commits, so the
    # gate stays reproducible and a reviewer can regenerate it byte for byte. Both sides
    # fill their own block from the *same* seed -- a case is one state, not two.
    rng = random.Random(0xF0227A5D ^ va)
    print(f"  // one seed per case: each side fills its own block from the same seed")
    print(f"  static constexpr uint32_t kCaseSeed[{cases}] = {{")
    print("    " + ", ".join(f"0x{rng.getrandbits(32):08x}u" for _ in range(cases)))
    print("  };")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--census", action="store_true",
                        help="classify the whole untranslated pool")
    parser.add_argument("--calls", action="store_true",
                        help="classify the call bodies by callee signature")
    parser.add_argument("--forwarders", action="store_true",
                        help="list constant-argument forwarders onto a one-store callee")
    parser.add_argument("--emit", metavar="VA", help="print one body's generated case table")
    parser.add_argument("--cases", type=int, default=8, help="words per side (default 8)")
    parser.add_argument("--limit", type=int, default=12, help="skeleton rows to print")
    args = parser.parse_args(argv)
    if args.forwarders:
        return forwarder_census(args.limit)
    if args.calls:
        return call_census(args.limit)
    if args.emit:
        return emit(int(args.emit, 16), args.cases)
    if args.census:
        return census(args.limit)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
