#!/usr/bin/env python3
"""The VD lane: the virtual-dispatch forwarder family, from skeleton to gate-ready batch.

What the family is
------------------
A VD member is the six-step shape the scout ranked 4.11:

    push ebp / mov ebp, esp
    mov ecx, dword ptr [<manager slot>]   ; the manager, from a global
    mov edx, dword ptr [ebp + 8]          ; the first stack argument
    mov eax, dword ptr [ecx]              ; the manager's vtable
    push ...                              ; the arguments, in reverse order
    call dword ptr [eax + <vtoff>]        ; the only call in the body
    test eax, eax / jne|je ...            ; the answer decides the return
    mov eax, esi | xor eax, eax           ; zero instead of the answer
    pop ... / pop ebp / ret <n>

The bodies appear in a handful of byte-identical groups that differ only in the slot
address, the vtable offset, the answer style and the constant a second-level call pushes.
This lane re-measures those groups from the live image on every run, so nothing here
hard-codes a member count: `functions_sp.csv` and `Default.xbe` are the truth, and the
census moves whenever a body lands.

Why these bodies need a lane of their own
----------------------------------------
`accel.py pick` refuses them, and it is right to: their fixture needs a guest vtable that
does not exist in the image. AGENTS.md 7.2 sanctions exactly the recipe this lane emits —
"dynamic vtable calls through an RWX page with logger stubs" — and the pages already exist
in `src/recomp/diff/diff_internal.h` (`VtableSinkPage()`, `ObjQueryStubPage()`,
`FillSinkCounts()`, `SinkArgs()`). This lane only decides which word of which fake vtable
points where, which case table proves it, and prints the three helpers once for the whole
family instead of once per member.

ABI, from the bytes only (AGENTS.md 7.1 step 4)
-----------------------------------------------
The epilogue decides the convention, the first instruction that names ECX decides the
`this` pointer:

    no `ret n`          -> the caller pops:  kCdecl (ECX never read) / kThiscall0 (ECX read)
    `ret n`, n >= 4     -> n/4 stack words; with ECX live at entry these are kThiscall{n}
                                              with ECX live *not* read: kStdcall
    ECX written before it is read  -> there is no `this`: the body loads it from a global.

Every VD member loads ECX from its slot on the second instruction, so ECX is dead at entry
and the family is `kStdcall` with one word (`ret 4`) or two (`ret 8`) — measured per member,
never assumed, and cross-checkable against `cycle.guest_signature` with `--crosscheck`.

Refusals (loud, with a reason, one line each)
---------------------------------------------
A member that would need a *new* recorder, a jump table, TEB/SEH, x87 or a second guest heap
is not translated here: a direct `call rel32` means the body reaches an allocator the stand
would have to fake, a memory store needs a recorder of that store, `fs:`/`gs:` needs the TEB,
an x87 mnemonic needs the FPU state, a `jmp` needs a jump-table fixture. Each of those is
reported with the offending instruction and its offset instead of being dropped silently.

Write targets
-------------
`--dry` prints and writes nothing. Without it the lane writes only under
`assets/logs/accel/vd/`, which is git-ignored (AGENTS.md 5): a pilot of three bodies touches
no tracked file. The apply agent is the one who runs `cycle.py scaffold` and edits
`diff.cpp`, `registry.cpp` and `CMakeLists.txt`.

Subcommands
-----------
    select    the census: groups, masks, varying bytes, refusals, near misses
    emit      per-member dossiers (scaffold command, comparator, probe, rows) + the fixture
    fixture   print the shared C++ fixture helpers and their case tables, write nothing
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter, OrderedDict
from dataclasses import dataclass, field, replace
from pathlib import Path

import capstone
import cycle
import xbe

IMAGE = cycle.XBE
LANE_DIR = Path("assets/logs/accel/vd")
MIN_BODY = 15
MAX_BODY = 96
MAX_PRINT_MEMBERS = 6

# The answer style of a body: `mov eax, esi` keeps a zeroed register, `xor eax, eax` rebuilds
# zero after the answer was consumed as a pointer. Both mean "return 0 instead of the answer".
ANSWER_ESI = "esi-zero"
ANSWER_ZERO = "xor-zero"

# One helper per shape. The helper name goes into the emitted comparator, so it is also the
# place to look for the fixture recipe.
HELPER = {
    ("a", 1): "RunVCallOne",          # 1 stack word, 1 call, RET 4, echo answer
    ("a", 2): "RunVCallTwo",          # 2 stack words, 1 call, RET 8, tag answer
    ("c", 1): "RunVCallChildOne",     # 1 word, 1 call + child call, RET 4
    ("c", 2): "RunVCallChildTwo",     # 2 words, 1 call + child call, RET 8
}
COMPARATOR = {
    "RunVCallOne": "CompareVCallOne",
    "RunVCallTwo": "CompareVCallTwo",
    "RunVCallChildOne": "CompareVCallChildOne",
    "RunVCallChildTwo": "CompareVCallChildTwo",
}
# The fixture typedefs the rows and the comparator signatures use, so no emitted line has to
# spell out a function-pointer type and every row stays inside the 96-column house limit.
FN_TYPEDEF = {
    "RunVCallOne": "VCall1Fn",
    "RunVCallTwo": "VCall2Fn",
    "RunVCallChildOne": "VCall1Fn",
    "RunVCallChildTwo": "VCall2Fn",
}

# The regexes that read the capstone text. Capstone prints small immediates in decimal
# (`push 4`) and larger ones in hex (`push 0x28`), so every immediate goes through `as_int`.
RE_SLOT_LOAD = re.compile(r"^mov (e[a-d]x), dword ptr \[(0x[0-9a-f]+)\]$")
RE_VTABLE_LOAD = re.compile(r"^mov (e[a-d]x), dword ptr \[(e[a-d]x)\]$")
RE_STACK_ARG = re.compile(r"^mov (e[a-d]x), dword ptr \[ebp \+ (0x[0-9a-f]+|\d+)\]$")
RE_ICALL = re.compile(r"^call dword ptr \[(e[a-d]x)(?: \+ (0x[0-9a-f]+|\d+))?\]$")
RE_DCALL = re.compile(r"^call (0x[0-9a-f]+)$")
RE_PUSH_IMM = re.compile(r"^push (0x[0-9a-f]+|\d+)$")
RE_RET = re.compile(r"^ret(?: (0x[0-9a-f]+|\d+))?$")
RE_STORE = re.compile(r"^mov (?:dword ptr|word ptr|byte ptr) \[[^\]]+\], ")
X87 = {
    "fadd", "faddp", "fchs", "fcom", "fcomp", "fdiv", "fdivp", "fild", "fist", "fistp",
    "fld", "fld1", "fldz", "fmul", "fmulp", "fst", "fstp", "fsub", "fsubp", "fucompp",
    "fxch", "fwait",
}
ECX_WRITE = {"mov", "lea", "xor", "sub", "add", "and", "or", "pop", "xchg", "movzx",
             "movsx", "imul", "not", "neg", "inc", "dec", "shl", "shr"}
REGS = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}


def as_int(text: str) -> int:
    return int(text, 16) if text.startswith("0x") else int(text, 10)


# ---------------------------------------------------------------------------------------
# image and disassembler (the same access path as accel.py: xbe.Xbe over cycle.XBE)
# ---------------------------------------------------------------------------------------
_IMAGE = None
_DIS = None
_BODIES = {}


def guest_image():
    global _IMAGE
    if _IMAGE is None:
        _IMAGE = xbe.Xbe(str(IMAGE))
    return _IMAGE


def disassembler():
    global _DIS
    if _DIS is None:
        _DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        _DIS.detail = False
    return _DIS


def body_of(va: int, size: int) -> bytes:
    key = (va, size)
    cached = _BODIES.get(key)
    if cached is None:
        img = guest_image()
        start = img.va_to_off(va)
        cached = bytes(img.data[start:start + size])
        _BODIES[key] = cached
    return cached


def slot_section(va: int) -> str:
    """The section a manager slot lives in. `.data` has a zero-filled tail, so no file test."""
    section = guest_image().section_for_va(va)
    return "" if section is None else section["name"]


# ---------------------------------------------------------------------------------------
# the model
# ---------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Facts:
    """What one body's own bytes say. Nothing here comes from a name or a decompilation."""

    va: int
    size: int
    template: str          # "a1", "a2", "c1", "c2": one call or a call plus a child call
    slot: int              # the manager global the body loads
    vtoff: int             # the vtable offset of the single indirect call
    args: int              # stack words = `ret n` / 4
    ret_bytes: int
    answer: str            # ANSWER_ESI / ANSWER_ZERO
    child_disp: int = 0    # the second-level call's vtable offset, 0 when there is none
    child_imm: int = 0     # the constant that second-level call pushes
    ecx: str = "write"     # "write" | "read" | "never": the first use of ECX in the body
    abi: str = "kStdcall"
    listing: tuple = field(default=())

    @property
    def helper(self) -> str:
        return HELPER[("c" if self.child_disp else "a", self.args)]

    @property
    def group(self) -> str:
        """The byte-identical group: the template, the answer style and the vtable offset."""
        return f"vd_{self.template}_{self.answer}_vt{self.vtoff:x}"

    @property
    def name(self) -> str:
        return f"RCF_Obj_VCall{self.va:06X}"

    @property
    def comparator(self) -> str:
        return "Compare" + self.name.replace("RCF_", "").replace("_", "")

    @property
    def totals(self) -> str:
        return cycle.stand_totals_name(self.name)

    @property
    def pointer(self) -> str:
        words = ", ".join(["uint32_t"] * self.args)
        return f"uint32_t(__stdcall*)({words})"


@dataclass(frozen=True)
class Refusal:
    va: int
    size: int
    reason: str


def answer_style(ins) -> str:
    for one in ins:
        if one.mnemonic == "mov" and one.op_str == "eax, esi":
            return ANSWER_ESI
    return ANSWER_ZERO


def ecx_first_use(ins) -> str:
    """`write` when ECX is written before it is ever read, `read` when it arrives live."""
    for one in ins:
        if "ecx" not in one.op_str:
            continue
        first = one.op_str.split(",")[0].strip()
        if first == "ecx" and one.mnemonic in ECX_WRITE:
            return "write"
        return "read"
    return "never"


def abi_of(ret_bytes: int, ecx: str) -> tuple:
    """The rule from AGENTS.md 7.1 step 4, applied to one member's own bytes."""
    if ret_bytes == 0:
        if ecx == "read":
            return "kThiscall0", 0, "bare `ret` with ECX live: the caller pops (kThiscall0)"
        return "kCdecl", 0, "bare `ret`, ECX dead: the caller pops (kCdecl)"
    words = ret_bytes // 4
    if ret_bytes % 4:
        return "", words, f"`ret {ret_bytes}` is not a whole number of words"
    if ecx == "read":
        return f"kThiscall{words}", words, f"`ret {ret_bytes}` with ECX live at entry"
    return "kStdcall", words, f"`ret {ret_bytes}`, ECX written before it is read"


# ---------------------------------------------------------------------------------------
# the grammar: accept a member or say exactly why not
# ---------------------------------------------------------------------------------------
def prefilter(ins, va: int) -> str:
    """Is this body even a candidate? A reason means "not the family", not "refused"."""
    if len(ins) < 6 or ins[0].mnemonic != "push" or ins[0].op_str != "ebp":
        return "not a `push ebp` frame"
    if ins[1].mnemonic != "mov" or ins[1].op_str != "ebp, esp":
        return "not a `mov ebp, esp` frame"
    loads = []
    for one in ins:
        if one.mnemonic != "mov":
            continue
        match = RE_SLOT_LOAD.match(f"mov {one.op_str}")
        if match:
            loads.append((match.group(1), as_int(match.group(2))))
    if len(loads) != 1:
        return f"{len(loads)} global word loads"
    reg = loads[0][0]
    if not any(one.mnemonic == "mov" and one.op_str.startswith("e") and
               one.op_str.endswith(f"dword ptr [{reg}]") for one in ins):
        return f"`{reg}` is never dereferenced as a vtable"
    calls = [one for one in ins if one.mnemonic == "call" and "ptr [" in one.op_str]
    if not 1 <= len(calls) <= 2:
        return f"{len(calls)} indirect calls"
    for one in ins:
        if one.mnemonic != "mov":
            continue
        match = RE_STACK_ARG.match(f"mov {one.op_str}")
        if match and as_int(match.group(2)) == 8:
            return ""
    return "does not read `[ebp+8]`"


def classify(ins, body: bytes, va: int) -> tuple:
    """Check one body against the VD grammar. Returns (Facts, None) or (None, reason)."""
    size = len(body)
    for one in ins:
        text = f"{one.mnemonic} {one.op_str}".strip()
        if one.mnemonic in X87:
            return None, (f"x87 `{text}` at +0x{one.address - va:x}: the stand would need the "
                          f"FPU state")
        if one.mnemonic in {"int", "int3", "iret", "sysenter"}:
            return None, f"`{text}` at +0x{one.address - va:x}: an interrupt is not a body"
        if one.mnemonic in {"jmp", "ljmp", "retf"}:
            return None, (f"`{text}` at +0x{one.address - va:x}: a jump needs a jump-table "
                          f"fixture")
        if one.mnemonic.startswith("rep"):
            return None, f"`{text}` at +0x{one.address - va:x}: a string op needs its own span"
        if "fs:" in one.op_str or "gs:" in one.op_str:
            return None, (f"`{text}` at +0x{one.address - va:x}: TEB/SEH state, not a fixture "
                          f"this lane can build")
        if one.mnemonic == "call" and RE_DCALL.match(f"call {one.op_str}"):
            return None, (f"direct `{text}` at +0x{one.address - va:x}: a second guest heap or "
                          f"an allocator the stand cannot fake")
        if RE_STORE.match(text):
            return None, (f"memory store `{text}` at +0x{one.address - va:x}: it would need a "
                          f"new recorder")

    loads = []
    for index, one in enumerate(ins):
        if one.mnemonic != "mov":
            continue
        match = RE_SLOT_LOAD.match(f"mov {one.op_str}")
        if match:
            loads.append((index, match.group(1), as_int(match.group(2))))
    slot_index, slot_reg, slot = loads[0]
    section = slot_section(slot)
    if section != ".data":
        return None, (f"slot 0x{slot:08x} is in `{section or 'no section'}`, the stand saves "
                      f"and restores it: it must be a writable .data word")
    if slot % 4:
        return None, f"slot 0x{slot:08x} is not word aligned"

    vt_reg = ""
    for one in ins[slot_index + 1:]:
        if one.mnemonic == "mov" and one.op_str.startswith("e") and \
                one.op_str.endswith(f"dword ptr [{slot_reg}]"):
            vt_reg = one.op_str.split(",")[0].strip()
            break
    if not vt_reg:
        return None, f"`{slot_reg}` is loaded from the slot but never dereferenced as a vtable"

    stack_args = Counter()
    for one in ins:
        if one.mnemonic != "mov":
            continue
        match = RE_STACK_ARG.match(f"mov {one.op_str}")
        if match:
            stack_args[as_int(match.group(2))] += 1
    if stack_args.get(8, 0) != 1:
        return None, "does not read `[ebp+8]` exactly once"
    extra = sorted(set(stack_args) - {8, 0xC})
    if extra:
        return None, f"reads {', '.join(f'[ebp+0x{n:x}]' for n in extra)}: an unknown arity"
    args = 2 if stack_args.get(0xC, 0) else 1

    calls = []
    for index, one in enumerate(ins):
        if one.mnemonic != "call":
            continue
        match = RE_ICALL.match(f"call {one.op_str}")
        if match is None:
            where = f"+0x{one.address - va:x}"
            return None, f"`call {one.op_str}` at {where} is not an indirect call"
        calls.append((index, match.group(1), as_int(match.group(2) or "0x0")))
    if not calls:
        return None, "no indirect call: not a dispatch body"
    if len(calls) > 2:
        return None, f"{len(calls)} indirect calls, the shape has one or two"
    first_index, first_reg, vtoff = calls[0]
    if first_reg != vt_reg:
        return None, (f"the call at +0x{ins[first_index].address - va:x} goes through "
                      f"`{first_reg}`, not through `{vt_reg}` loaded from the slot")

    child_disp, child_imm = 0, 0
    if len(calls) == 2:
        second_index, second_reg, child_disp = calls[1]
        base_ok = any(one.mnemonic == "mov" and one.op_str == f"{second_reg}, dword ptr [eax]"
                      for one in ins[:second_index])
        if not base_ok:
            return None, (f"the second call at +0x{ins[second_index].address - va:x} does not "
                          f"go through a vtable loaded from `EAX` (the answer)")
        pushed = [one for one in ins[max(0, second_index - 2):second_index]
                  if one.mnemonic == "push" and RE_PUSH_IMM.match(f"push {one.op_str}")]
        if len(pushed) != 1:
            return None, (f"the second call pushes {len(pushed)} constants, the shape pushes "
                          f"exactly one")
        child_imm = as_int(pushed[0].op_str)
        if child_disp != 0x18:
            return None, (f"the second call uses vtable offset 0x{child_disp:x}, the family "
                          f"only has 0x18")

    rets = Counter()
    for one in ins:
        if one.mnemonic == "ret":
            match = RE_RET.match(f"ret {one.op_str}".strip())
            rets[as_int(match.group(1)) if match.group(1) else 0] += 1
    if len(rets) != 1:
        return None, f"{len(rets)} distinct epilogues ({sorted(rets)}), the shape has one"
    ret_bytes = next(iter(rets))
    ecx = ecx_first_use(ins)
    abi, words, why = abi_of(ret_bytes, ecx)
    if not abi:
        return None, why
    if abi.startswith("kThiscall"):
        return None, (f"{why}: a `this` fixture is a different stand, this lane only covers "
                      f"the stack-argument bodies")
    if abi == "kCdecl" and args:
        return None, (f"bare `ret` with {args} stack word(s) the caller pops: that is kCdecl, "
                      f"the family ends in `ret {args * 4}`")
    if words != args:
        return None, f"the ABI says {words} stack word(s), the body reads {args}"

    template = f"{'c' if child_disp else 'a'}{args}"
    listing = tuple(f"+0x{one.address - va:02x}  {one.mnemonic} {one.op_str}".rstrip()
                    for one in ins)
    return Facts(va=va, size=size, template=template, slot=slot, vtoff=vtoff, args=args,
                 ret_bytes=ret_bytes, answer=answer_style(ins), child_disp=child_disp,
                 child_imm=child_imm, ecx=ecx, abi=abi, listing=listing), None


# ---------------------------------------------------------------------------------------
# the census
# ---------------------------------------------------------------------------------------
@dataclass
class Census:
    members: list = field(default_factory=list)
    translated: list = field(default_factory=list)
    refused: list = field(default_factory=list)
    interior: list = field(default_factory=list)
    near: list = field(default_factory=list)
    scanned: int = 0
    skipped: int = 0
    rows: int = 0

    def groups(self):
        table = OrderedDict()
        for member in sorted(self.members, key=lambda m: (m.group, m.va)):
            table.setdefault(member.group, []).append(member)
        return table


def census() -> Census:
    """Match every not-yet-translated start in the live CSV against the VD grammar."""
    out = Census()
    rows = cycle.read_csv(cycle.FUNCS_CSV)
    out.rows = len(rows)
    done = cycle.translations()
    seen = []
    for row in rows:
        try:
            va = int(str(row["addr"]), 0)
            size = int(str(row["size_bytes"]), 0)
        except (KeyError, ValueError):
            continue
        if size < MIN_BODY or size > MAX_BODY:
            continue
        try:
            body = body_of(va, size)
        except ValueError:
            continue
        out.scanned += 1
        if body[:3] != b"\x55\x8b\xec":
            continue
        ins = list(disassembler().disasm(body, va))
        if sum(1 for one in ins if one.mnemonic == "call" and "ptr [" in one.op_str) == 0:
            continue
        if any(start <= va < start + length for start, length in seen):
            out.interior.append((va, size))
            continue
        if prefilter(ins, va):
            out.skipped += 1
            continue
        facts, reason = classify(ins, body, va)
        if facts is None:
            out.refused.append(Refusal(va, size, reason))
            out.near.append((va, size, ins, reason))
            continue
        seen.append((va, size))
        if va in done:
            out.translated.append(facts)
            continue
        out.members.append(facts)
    return out


def mask_of(members) -> list:
    """The bytes every member of a group shares, `None` where the group varies."""
    longest = members[0].size
    columns = []
    for offset in range(longest):
        values = {body_of(m.va, m.size)[offset] for m in members if offset < m.size}
        columns.append(values.pop() if len(values) == 1 else None)
    return columns


def render_mask(columns) -> str:
    return " ".join(f"{c:02x}" if c is not None else ".." for c in columns)


def explain_run(member, first: int, last: int):
    """Name the field a run of varying bytes belongs to, from the instruction over it."""
    starts = []
    for line in member.listing:
        starts.append((int(line[3:5], 16), line[7:]))
    for index, (offset, text) in enumerate(starts):
        end = starts[index + 1][0] if index + 1 < len(starts) else member.size
        if offset <= first and last < end:
            if text.startswith("mov ") and "dword ptr [0x" in text:
                return "the slot immediate"
            if text.startswith("push ") and RE_PUSH_IMM.match(text):
                return "the child constant"
            return None
    return None


def varied_columns(columns) -> list:
    """The offsets that vary, collapsed into runs: `[5, 6, 7, 8]` -> `5..8`."""
    runs = []
    for index, value in enumerate(columns):
        if value is not None:
            continue
        if runs and runs[-1][1] == index - 1:
            runs[-1][1] = index
        else:
            runs.append([index, index])
    return [f"{a}" if a == b else f"{a}..{b}" for a, b in runs]


# ---------------------------------------------------------------------------------------
# emitted C++: the shared fixture, printed once for the whole family
# ---------------------------------------------------------------------------------------
CPP_FIXTURE_HEAD = """\
// --- VD lane: the shared fixture ------------------------------------------------------
// Recipe: AGENTS.md 7.2 sanctions "dynamic vtable calls through an RWX page with logger
// stubs" for this family, and the pages already exist in diff_internal.h. Nothing here
// allocates through the guest heap, frees, or records a call: a VD body loads two words,
// pushes its arguments, makes one or two calls and tests EAX.
//
// The fake object is two words: `[object+0]` is the vtable, `[object+4]` is a tag that only
// the vtable callee can see. Every word of the fake vtable except the one under test points
// at a stub that reports itself, so a body that uses the wrong offset is a reported stray
// instead of a fault after the stand already passed the real cases.
using VCall1Fn = uint32_t(__stdcall*)(uint32_t);
using VCall2Fn = uint32_t(__stdcall*)(uint32_t, uint32_t);

struct VCallOutcome {
  uint32_t answer = 0;      // EAX as the member returned it
  uint32_t hits = 0;        // calls that reached the word under test
  uint32_t arg0 = 0;        // the logged first word, or 1 when it matched the case's own value
  uint32_t objtag = 0;      // `[object+4]`, read through ECX: proves the manager came along
  uint32_t child_hits = 0;  // second-level calls through the answer's own vtable
  uint32_t child_arg = 0;   // the constant the second-level call pushed
  uint32_t stray = 0;       // calls that reached a word the body must not use
  uint32_t wrote = 0;       // the watched guest word after the call
};

// Four labels per member, so a mismatch names the field and not just the case index.
inline void ExpectVCall(Totals& totals, const VCallOutcome& o, const VCallOutcome& t) {
  ExpectContract(totals, "vcall", "answer", o.answer == t.answer);
  ExpectContract(totals, "vcall", "slot calls", o.hits == t.hits);
  ExpectContract(totals, "vcall", "first argument", o.arg0 == t.arg0);
  ExpectContract(totals, "vcall", "manager tag", o.objtag == t.objtag);
  ExpectContract(totals, "vcall", "child calls", o.child_hits == t.child_hits);
  ExpectContract(totals, "vcall", "child argument", o.child_arg == t.child_arg);
  ExpectContract(totals, "vcall", "stray calls", o.stray == t.stray);
  ExpectContract(totals, "vcall", "watched word", o.wrote == t.wrote);
}
"""

CPP_FIXTURE_ONE = """\
// VD a1: one stack word, one indirect call through `[vtable + vtoff]`, `RET 4`.
// The echo stub answers its own argument, so both branches of the body's zero test have a
// known answer on each side: argument 0 answers 0, a nonzero argument answers itself.
inline VCallOutcome RunVCallOne(VCall1Fn fn, uint32_t slot, uint32_t vtoff, uint32_t arg) {
  VCallOutcome out;
  const uint32_t sink = VtableSinkPage();
  if (sink == 0) {
    return out;
  }
  Scratch object(0x10);
  Scratch vtable(0x40);
  object.word(0) = vtable.va;                 // `MOV EAX,[ECX]`
  object.word(1) = 0x4F424A31u;               // the tag the callee reads through ECX
  for (size_t i = 0; i < vtable.words.size(); ++i) {
    vtable.word(i) = sink + 0x20u;            // a wrong offset lands in the second log
  }
  vtable.word(vtoff / 4u) = sink + 0x00u;
  FillSinkCounts();
  const uint32_t saved = guest::ref<uint32_t>(slot);
  guest::ref<uint32_t>(slot) = object.va;
  out.answer = fn(arg);
  guest::ref<uint32_t>(slot) = saved;
  out.hits = std::min<uint32_t>(g_vt_log[0][0], 64u);
  out.arg0 = out.hits != 0u ? g_vt_log[0][1] : 0u;
  out.stray = std::min<uint32_t>(g_vt_log[1][0], 64u);
  return out;
}

// VD a2: two stack words, one indirect call, `RET 8`. The slot stub answers
// `g_oq_answer_tag`, so "return 0" and "pass the answer on" are two distinct cases. The word
// under test is the writing variant and every other word the passive one, so `wrote` proves
// both the offset and the push order: the stub stores through `[esp+8]`, the first stack
// argument, which the body pushed last (`[ebp+8]` after `[ebp+0xc]`).
inline VCallOutcome RunVCallTwo(VCall2Fn fn, uint32_t slot, uint32_t vtoff, uint32_t arg0,
                                uint32_t answer_tag) {
  VCallOutcome out;
  const uint32_t stub = ObjQueryStubPage();
  if (stub == 0) {
    return out;
  }
  Scratch object(0x10);
  Scratch vtable(0x40);
  Scratch watched(0x10);
  object.word(0) = vtable.va;
  object.word(1) = 0x4F424A31u;
  for (size_t i = 0; i < vtable.words.size(); ++i) {
    vtable.word(i) = stub + 0x50u;            // the passive variant: answers but never writes
  }
  vtable.word(vtoff / 4u) = stub + 0x00u;     // the writing variant: only this word writes
  watched.word(0) = 0x5A5A5A5Au;
  g_oq_slot_hits = 0;
  g_oq_slot_objtag = 0;
  g_oq_slot_arg1 = 0;
  g_oq_write_tag = 0x77770000u;
  g_oq_answer_tag = answer_tag;
  const uint32_t saved = guest::ref<uint32_t>(slot);
  guest::ref<uint32_t>(slot) = object.va;
  out.answer = fn(arg0, watched.va);
  guest::ref<uint32_t>(slot) = saved;
  out.hits = g_oq_slot_hits;
  out.arg0 = g_oq_slot_arg1;
  out.objtag = g_oq_slot_objtag;
  out.wrote = watched.word(0);
  return out;
}
"""

CPP_FIXTURE_CHILD = """\
// The second-level call of a `c` shape: `MOV EDX,[EAX] / PUSH imm / MOV ECX,EAX /
// CALL [EDX+0x18]`. The answer of the first call is the child pointer, so the fixture builds
// one child object whose word 0 is its vtable and whose `+0x18` word is a RET 4 echo stub.
// `child == false` answers zero instead, and the body must take its `XOR EAX,EAX` tail
// without ever reaching the child.
struct VCallChild {
  Scratch object{0x20};
  Scratch vtable{0x40};
};

inline uint32_t MakeVCallChild(VCallChild& kid, uint32_t sink) {
  for (size_t i = 0; i < kid.object.words.size(); ++i) {
    kid.object.word(i) = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);
  }
  for (size_t i = 0; i < kid.vtable.words.size(); ++i) {
    kid.vtable.word(i) = sink + 0x00u;        // a wrong child word is a logged stray
  }
  kid.vtable.word(0x18u / 4u) = sink + 0x20u;
  kid.object.word(0) = kid.vtable.va;
  return kid.object.va;
}

// VD c1: one stack word, one call, and the child tail, `RET 4`. The first call uses the echo
// page (the answer has to be the argument, `0` or the child), so both the parent call and the
// child call log into `g_vt_log[1]`: the parent's argument first, the child's constant second.
// Every other word of both vtables lands in `g_vt_log[0]`, which must stay empty. The parent
// argument is the child block's host address, which differs between the two sides, so the
// outcome carries the comparison instead of the address: `arg0` is 1 when the callee saw the
// value this case supplied (AGENTS.md 7.2 forbids comparing absolute addresses).
inline VCallOutcome RunVCallChildOne(VCall1Fn fn, uint32_t slot, uint32_t vtoff,
                                     uint32_t child_imm, bool child) {
  VCallOutcome out;
  const uint32_t sink = VtableSinkPage();
  if (sink == 0) {
    return out;
  }
  Scratch object(0x10);
  Scratch vtable(0x40);
  VCallChild kid;
  object.word(0) = vtable.va;
  object.word(1) = 0x4F424A31u;
  for (size_t i = 0; i < vtable.words.size(); ++i) {
    vtable.word(i) = sink + 0x00u;            // stray
  }
  vtable.word(vtoff / 4u) = sink + 0x20u;
  const uint32_t child_va = MakeVCallChild(kid, sink);
  const uint32_t parent_arg = child ? child_va : 0u;
  FillSinkCounts();
  const uint32_t saved = guest::ref<uint32_t>(slot);
  guest::ref<uint32_t>(slot) = object.va;
  out.answer = fn(parent_arg);
  guest::ref<uint32_t>(slot) = saved;
  const uint32_t calls = std::min<uint32_t>(g_vt_log[1][0], 64u);
  out.hits = calls;
  out.arg0 = calls >= 1u && g_vt_log[1][1] == parent_arg ? 1u : 0u;
  out.child_hits = calls >= 2u ? 1u : 0u;
  out.child_arg = calls >= 2u ? g_vt_log[1][2] : 0u;
  out.stray = std::min<uint32_t>(g_vt_log[0][0], 64u);
  return out;
}

// VD c2: two stack words and the child tail, `RET 8`. The first call needs a RET 8 slot, so it
// uses the `ObjQueryStubPage()` answer tag: `child == false` answers 0, otherwise the answer
// is the child pointer. The child call is still a RET 4 echo stub. As in `RunVCallTwo`, only
// the word under test writes, so `wrote` is a proof of the offset and not of a stray.
inline VCallOutcome RunVCallChildTwo(VCall2Fn fn, uint32_t slot, uint32_t vtoff,
                                     uint32_t child_imm, uint32_t arg0, bool child) {
  VCallOutcome out;
  const uint32_t sink = VtableSinkPage();
  const uint32_t stub = ObjQueryStubPage();
  if (sink == 0 || stub == 0) {
    return out;
  }
  Scratch object(0x10);
  Scratch vtable(0x40);
  Scratch watched(0x10);
  VCallChild kid;
  object.word(0) = vtable.va;
  object.word(1) = 0x4F424A31u;
  for (size_t i = 0; i < vtable.words.size(); ++i) {
    vtable.word(i) = stub + 0x50u;            // the passive variant: answers but never writes
  }
  vtable.word(vtoff / 4u) = stub + 0x00u;     // the writing variant: only this word writes
  const uint32_t child_va = MakeVCallChild(kid, sink);
  watched.word(0) = 0x5A5A5A5Au;
  g_oq_slot_hits = 0;
  g_oq_slot_objtag = 0;
  g_oq_slot_arg1 = 0;
  g_oq_write_tag = 0x77770000u;
  g_oq_answer_tag = child ? child_va : 0u;
  FillSinkCounts();
  const uint32_t saved = guest::ref<uint32_t>(slot);
  guest::ref<uint32_t>(slot) = object.va;
  out.answer = fn(arg0, watched.va);
  guest::ref<uint32_t>(slot) = saved;
  out.hits = g_oq_slot_hits;
  out.arg0 = g_oq_slot_arg1;
  out.objtag = g_oq_slot_objtag;
  out.wrote = watched.word(0);
  out.child_hits = std::min<uint32_t>(g_vt_log[1][0], 64u);
  out.child_arg = out.child_hits != 0u ? g_vt_log[1][1] : 0u;
  out.stray = std::min<uint32_t>(g_vt_log[0][0], 64u);
  return out;
}
"""

CPP_COMPARATORS = """\
// The case tables. Every case asserts the fixture's own expectation as well as the two-side
// equality: a stand that only compares the sides passes when both are wrong (AGENTS.md 7.2).
Totals CompareVCallOne(VCall1Fn original, VCall1Fn translated, uint32_t slot,
                       uint32_t vtoff) {
  Totals totals;
  const uint32_t args[] = {0u, 0x5EED0000u};
  for (const uint32_t arg : args) {
    const VCallOutcome o = RunVCallOne(original, slot, vtoff, arg);
    const VCallOutcome t = RunVCallOne(translated, slot, vtoff, arg);
    ExpectVCall(totals, o, t);
    ExpectContract(totals, "vcall", "one slot call", o.hits == 1u);
    ExpectContract(totals, "vcall", "echoed argument", o.arg0 == arg);
    ExpectContract(totals, "vcall", "no stray word", o.stray == 0u);
    ExpectContract(totals, "vcall", "answer is the argument or zero", o.answer == arg);
  }
  return totals;
}

Totals CompareVCallTwo(VCall2Fn original, VCall2Fn translated, uint32_t slot,
                       uint32_t vtoff) {
  Totals totals;
  struct Case {
    uint32_t arg0;
    uint32_t answer;
  };
  const Case cases[] = {{0u, 0u}, {0x12340000u, 0xABCD0000u}};
  for (const Case& one : cases) {
    const VCallOutcome o = RunVCallTwo(original, slot, vtoff, one.arg0, one.answer);
    const VCallOutcome t = RunVCallTwo(translated, slot, vtoff, one.arg0, one.answer);
    ExpectVCall(totals, o, t);
    ExpectContract(totals, "vcall", "one slot call", o.hits == 1u);
    ExpectContract(totals, "vcall", "first stack word", o.arg0 == one.arg0);
    ExpectContract(totals, "vcall", "manager tag", o.objtag == 0x4F424A31u);
    ExpectContract(totals, "vcall", "second word written", o.wrote == 0x77770000u);
    ExpectContract(totals, "vcall", "answer or zero", o.answer == one.answer);
  }
  return totals;
}

Totals CompareVCallChildOne(VCall1Fn original, VCall1Fn translated, uint32_t slot,
                            uint32_t vtoff, uint32_t child_imm) {
  Totals totals;
  const bool cases[] = {false, true};
  for (const bool child : cases) {
    const VCallOutcome o = RunVCallChildOne(original, slot, vtoff, child_imm, child);
    const VCallOutcome t = RunVCallChildOne(translated, slot, vtoff, child_imm, child);
    ExpectVCall(totals, o, t);
    ExpectContract(totals, "vcall", "no stray word", o.stray == 0u);
    ExpectContract(totals, "vcall", "calls", o.hits == (child ? 2u : 1u));
    ExpectContract(totals, "vcall", "parent argument", o.arg0 == 1u);
    ExpectContract(totals, "vcall", "child calls", o.child_hits == (child ? 1u : 0u));
    ExpectContract(totals, "vcall", "child constant", o.child_arg == (child ? child_imm : 0u));
    ExpectContract(totals, "vcall", "answer", o.answer == (child ? child_imm : 0u));
  }
  return totals;
}

Totals CompareVCallChildTwo(VCall2Fn original, VCall2Fn translated, uint32_t slot,
                            uint32_t vtoff, uint32_t child_imm, uint32_t arg0) {
  Totals totals;
  const bool cases[] = {false, true};
  for (const bool child : cases) {
    const VCallOutcome o = RunVCallChildTwo(original, slot, vtoff, child_imm, arg0, child);
    const VCallOutcome t = RunVCallChildTwo(translated, slot, vtoff, child_imm, arg0, child);
    ExpectVCall(totals, o, t);
    ExpectContract(totals, "vcall", "one slot call", o.hits == 1u);
    ExpectContract(totals, "vcall", "first stack word", o.arg0 == arg0);
    ExpectContract(totals, "vcall", "manager tag", o.objtag == 0x4F424A31u);
    ExpectContract(totals, "vcall", "second word written", o.wrote == 0x77770000u);
    ExpectContract(totals, "vcall", "child calls", o.child_hits == (child ? 1u : 0u));
    ExpectContract(totals, "vcall", "answer", o.answer == (child ? child_imm : 0u));
  }
  return totals;
}
"""


def fixture_text() -> str:
    return CPP_FIXTURE_HEAD + "\n" + CPP_FIXTURE_ONE + "\n" + CPP_FIXTURE_CHILD + "\n" + \
        CPP_COMPARATORS


# ---------------------------------------------------------------------------------------
# per-member artifacts
# ---------------------------------------------------------------------------------------
def scaffold_command(facts: Facts, ns: str) -> str:
    proto = "uint32_t __stdcall " + facts.name + "(" + \
        ", ".join(f"uint32_t arg{index + 1}" for index in range(facts.args)) + ");"
    return (f"python tools/scripts/cycle.py scaffold 0x{facts.va:08X} "
            f"--name {facts.name} --ns {ns} --ev EV-XXXX --abi {facts.abi} "
            f"--proto \"{proto}\"")


def fill(head: str, items, tail: str, width: int = 96):
    """`head` + the items, comma-separated, closing with `tail`, greedy inside `width`.

    The continuation aligns past the open parenthesis of `head`, which is the shape the
    long argument lists already have in `diff.cpp`.
    """
    pad = " " * len(head)
    lines = []
    line = head
    for index, item in enumerate(items):
        piece = ("" if index == 0 else " ") + item + \
            ("," if index + 1 < len(items) else tail)
        if line == head or len(line) + len(piece) <= width:
            line += piece
        else:
            lines.append(line)
            line = pad + piece.lstrip()
    lines.append(line)
    return lines


def cond_text(head: str, groups, tail: str = ";", width: int = 96):
    """`head` and the `&&`-joined groups, broken only at a group boundary."""
    pad = " " * (len(head) - 1)
    line = head + groups[0]
    lines = []
    for group in groups[1:]:
        piece = " && " + group
        if len(line) + len(piece) + len(tail) <= width:
            line += piece
        else:
            lines.append(line + " &&")
            line = pad + group
    lines.append(line + tail)
    return lines


def comparator_text(facts: Facts, ns: str) -> str:
    """The `Compare*` group for one member: the cases are shared, only the address differs."""
    call = COMPARATOR[facts.helper]
    extra = [f"0x{facts.vtoff:X}u"]
    if facts.child_disp:
        extra.append(f"0x{facts.child_imm:X}u")
    if facts.helper == "RunVCallChildTwo":
        extra.append("0u")  # the first stack word; `child_imm` is the second one
    joined = ", ".join(extra)
    comment = (f"// {facts.group}: slot 0x{facts.slot:08X}, vtable +0x{facts.vtoff:x}, "
               f"`ret {facts.ret_bytes}`, {facts.abi}.")
    head = f"Totals {facts.comparator}({FN_TYPEDEF[facts.helper]} original) {{"
    call_head = f"  return {call}(original, &rc::{ns}::{facts.name}, "
    if len(call_head + f"0x{facts.slot:08X}u, {joined});") <= 96:
        body = [call_head + f"0x{facts.slot:08X}u, {joined});"]
    else:
        body = [call_head.rstrip(), f"      0x{facts.slot:08X}u, {joined});"]
    return "\n".join([comment, head, *body, "}"])


def rows_text(facts: Facts) -> str:
    """The two rows the stand needs, in the house shape and inside the 96-column limit."""
    typedef = FN_TYPEDEF[facts.helper]
    totals = [f"  const Totals {facts.totals} = {facts.comparator}(",
              f"      reinterpret_cast<{typedef}>(static_cast<uintptr_t>(0x{facts.va:08X}u)));"]
    slot = f"0x{facts.slot:08X}u"
    vtoff = f"0x{facts.vtoff:X}u"
    child = f"0x{facts.child_imm:X}u"
    if facts.helper == "RunVCallOne":
        args = [slot, vtoff, "0u"]
        check = ["o.hits == 1u", "o.stray == 0u", "o.answer == 0u"]
    elif facts.helper == "RunVCallTwo":
        args = [slot, vtoff, "0u", "0u"]
        check = ["o.hits == 1u", "o.wrote == 0x77770000u", "o.answer == 0u"]
    elif facts.helper == "RunVCallChildOne":
        args = [slot, vtoff, child, "false"]
        check = ["o.stray == 0u", "o.hits == 1u", "o.arg0 == 1u", "o.child_hits == 0u",
                 "o.answer == 0u"]
    else:
        args = [slot, vtoff, child, "0u", "false"]
        check = ["o.hits == 1u", "o.wrote == 0x77770000u", "o.child_hits == 0u",
                 "o.answer == 0u"]
    outcome = fill(f"         const VCallOutcome o = {facts.helper}(fn, ", args, ");")
    verdict = cond_text("         const bool ok = ", check)
    probe = [
        f'      {{0x{facts.va:08X}u, "{facts.name}",',
        "       [] {",
        "         // The probe asserts the fixture itself, never the other side:",
        "         // AGENTS.md 7.2 forbids comparing the two sides only.",
        f"         const auto fn = reinterpret_cast<{typedef}>("
        f"static_cast<uintptr_t>(0x{facts.va:08X}u));",
        *outcome,
        *verdict,
        f"         return ok ? 0u : 0x{facts.va:08X}u;",
        "       }},",
    ]
    return ("/** totals row (top of the dispatcher) */\n" + "\n".join(totals) +
            "\n\n/** probe row (in the VerifyPatchLayer table) */\n" + "\n".join(probe) + "\n")


def dossier_text(facts: Facts, ns: str, hint: str) -> str:
    lines = [
        f"# VD member 0x{facts.va:08X} — {facts.name}",
        "",
        f"- group: `{facts.group}` (helper `{facts.helper}`)",
        f"- manager slot: `0x{facts.slot:08X}` (`.data`, saved and restored by the fixture)",
        f"- vtable offset: `0x{facts.vtoff:x}`",
        f"- stack words: {facts.args}, epilogue `ret {facts.ret_bytes}`",
        f"- answer style: `{facts.answer}`",
        f"- ECX: `{facts.ecx}` at entry -> `{facts.abi}`",
        f"- namespace: `{ns}` ({hint})",
    ]
    if facts.child_disp:
        lines.append(f"- child call: `[edx+0x{facts.child_disp:x}]`, pushes `0x"
                     f"{facts.child_imm:x}`")
    lines += [
        "",
        "## bytes",
        "",
        "```",
        f"0x{facts.va:08X} ({facts.size} bytes)",
        *facts.listing,
        "```",
        "",
        "## scaffold",
        "",
        "```",
        scaffold_command(facts, ns),
        "```",
        "",
        "Body: one `mov ecx,[slot]`, one `mov eax,[ecx]`, the pushes in reverse order,",
        f"one `call [eax+0x{facts.vtoff:x}]`, the `test eax,eax` branch, the zero answer,",
        f"the pops and `ret {facts.ret_bytes}`. Widths and order come from the listing",
        "above, never from the decompilation.",
        "",
        "## comparator",
        "",
        "```cpp",
        comparator_text(facts, ns).rstrip(),
        "```",
        "",
        "## rows",
        "",
        "```cpp",
        rows_text(facts).rstrip(),
        "```",
        "",
        "## gate",
        "",
        "```",
        "python tools/scripts/recomp.py check",
        "python tools/scripts/recomp.py diff",
        "python tools/scripts/cycle.py gate --target 0x%08X" % facts.va,
        "```",
        "",
    ]
    return "\n".join(lines)


def suggest_ns(va: int) -> tuple:
    """The namespace of the nearest translated neighbour, from the live manifests."""
    best, distance = None, None
    for other, info in cycle.translations().items():
        gap = abs(other - va)
        if distance is None or gap < distance:
            best, distance = info, gap
    if best is None:
        return "obj", "no translated neighbour, `obj` is a guess"
    match = re.match(r"RCF_([A-Za-z]+?)_", best["name"])
    ns = match.group(1).lower() if match else "obj"
    hint = (f"nearest translated neighbour 0x{best['va']:08X} {best['name']} "
            f"({distance:#x} bytes away)")
    return ns, hint


# ---------------------------------------------------------------------------------------
# subcommands
# ---------------------------------------------------------------------------------------
def cmd_select(args) -> int:
    table = census()
    print(f"[lane] image {IMAGE}, CSV {cycle.FUNCS_CSV}")
    print(f"[lane] scanned {table.scanned} starts of {table.rows} rows "
          f"({MIN_BODY}..{MAX_BODY} bytes), {len(table.interior)} interior starts ignored, "
          f"{table.skipped} not this family")
    total = len(table.members) + len(table.translated)
    print(f"[lane] family VD: {total} bodies in {len(table.groups())} homogeneous groups "
          f"({len(table.translated)} already translated)")
    for group, members in table.groups().items():
        head = members[0]
        columns = mask_of(members)
        sizes = sorted({m.size for m in members})
        slots = {m.slot for m in members}
        print(f"[lane]   {group:<26} {len(members):>4} bodies  size "
              f"{','.join(str(s) for s in sizes):>3}  {head.helper:<16} "
              f"{'1 call + child' if head.child_disp else '1 call'}, ret {head.ret_bytes}, "
              f"{len(slots)} distinct slot(s)")
        print(f"[lane]     mask  {render_mask(columns)}")
        notes = []
        for run in varied_columns(columns):
            start, _, stop = run.partition("..")
            first = int(start)
            last = int(stop) if stop else first
            what = explain_run(head, first, last)
            notes.append(f"{run} = {what}" if what else f"{run} UNEXPLAINED")
        print(f"[lane]     varies: {'; '.join(notes) if notes else 'nothing'}")
        if any("UNEXPLAINED" in note for note in notes):
            print(f"[lane]     DEVIANT {group}: a varying byte is not a declared operand",
                  file=sys.stderr)
            return 1
        abis = Counter(m.abi for m in members)
        print(f"[lane]     abi {', '.join(f'{k} x{v}' for k, v in sorted(abis.items()))}, "
              f"slot saved and restored per case")
        for member in members[:MAX_PRINT_MEMBERS]:
            print(f"[lane]      0x{member.va:08X} {member.name} slot 0x{member.slot:08X} "
                  f"vtoff 0x{member.vtoff:x}"
                  + (f" imm 0x{member.child_imm:x}" if member.child_disp else ""))
        if len(members) > MAX_PRINT_MEMBERS:
            print(f"[lane]      ... {len(members) - MAX_PRINT_MEMBERS} more")
        # The mask is the homogeneity proof: it is derived from the bytes, so every member is
        # re-checked against it here and a body that varies outside the declared holes is a
        # defect in this lane, not in the family.
        for member in members:
            body = body_of(member.va, member.size)
            for offset, column in enumerate(columns):
                if column is not None and body[offset] != column:
                    print(f"[lane]     DEVIANT 0x{member.va:08X} byte {offset}: "
                          f"{body[offset]:02x} != {column:02x}", file=sys.stderr)
                    return 1
    if table.translated:
        print(f"[lane] already translated, skipped: "
              f"{', '.join(f'0x{m.va:08X}' for m in table.translated[:8])}")
    print(f"[lane] refused {len(table.refused)} starts with a reason:")
    reasons = OrderedDict()
    for refusal in table.refused:
        key = re.sub(r"0x[0-9a-f]+", "0x…", refusal.reason)
        reasons.setdefault(key, []).append(refusal)
    for reason, group in reasons.items():
        sample = ", ".join(f"0x{r.va:08X}" for r in group[:4])
        print(f"[lane]   {len(group):>3} x {reason}")
        print(f"[lane]        {sample}" + (" ..." if len(group) > 4 else ""))
    if not table.members:
        print("[lane] no member left to translate", file=sys.stderr)
        return 1
    ns, hint = suggest_ns(table.members[0].va)
    print(f"[lane] ns hint for 0x{table.members[0].va:08X}: `{ns}` — {hint}")
    return 0


def pick_members(members, limit: int):
    """Round-robin across the fixtures so `--limit 3` is one of each shape, not three of one.

    The buckets are keyed by the fixture helper in the order `RunVCallOne`, `RunVCallTwo`,
    `RunVCallChildOne`, `RunVCallChildTwo`, so a three-body pilot covers the single call and
    the first child tail; `--limit 4` covers both child tails.
    """
    if limit <= 0:
        return list(members)
    order = {"RunVCallOne": 0, "RunVCallTwo": 1, "RunVCallChildOne": 2,
             "RunVCallChildTwo": 3}
    ranked = sorted(members, key=lambda m: (order.get(m.helper, 9), m.group, m.va))
    buckets = OrderedDict()
    for member in ranked:
        buckets.setdefault(member.helper, []).append(member)
    picked = []
    index = 0
    while len(picked) < limit:
        added = False
        for bucket in buckets.values():
            if index < len(bucket) and len(picked) < limit:
                picked.append(bucket[index])
                added = True
        if not added:
            break
        index += 1
    return picked


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cmd_emit(args) -> int:
    table = census()
    if not table.members:
        print("[lane] no member left to translate", file=sys.stderr)
        return 1
    picked = pick_members(table.members, args.limit)
    for member in picked:
        hint = "from --ns"
        ns = args.ns
        if ns is None:
            ns, hint = suggest_ns(member.va)
        scaffold = scaffold_command(member, ns)
        comparator = comparator_text(member, ns)
        rows = rows_text(member)
        print(f"[lane] --- 0x{member.va:08X} {member.name} ({member.group}, "
              f"{member.size} bytes) ---")
        print(f"[lane] bytes  {body_of(member.va, member.size).hex(' ')}")
        print(f"[lane] abi    {member.abi}, {member.args} stack word(s), `ret "
              f"{member.ret_bytes}`, ECX `{member.ecx}` at entry")
        print(f"[lane] slot   0x{member.slot:08X} (saved and restored), vtable +0x"
              f"{member.vtoff:x}"
              + (f", child +0x{member.child_disp:x} with imm 0x{member.child_imm:x}"
                 if member.child_disp else ""))
        print(f"[lane] ns     {ns} — {hint}")
        print("[lane] scaffold")
        print(f"  {scaffold}")
        print("[lane] comparator")
        for line in comparator.rstrip().splitlines():
            print(f"  {line}")
        print("[lane] rows")
        for line in rows.rstrip().splitlines():
            print(f"  {line}")
        if args.dry:
            continue
        target = LANE_DIR / f"{member.va:08x}"
        write(target / "dossier.md", dossier_text(member, ns, hint))
        write(target / "comparator.cpp", comparator)
        write(target / "rows.cpp", rows)
        write(target / "case.md",
              f"# cases for 0x{member.va:08X}\n\n"
              f"`{COMPARATOR[member.helper]}` runs "
              f"{'the two child cases' if member.child_disp else 'the two answer cases'} "
              f"per side, see `fixture.cpp`.\n")
    if args.dry:
        print("[lane] --dry: nothing written")
        return 0
    write(LANE_DIR / "fixture.cpp", fixture_text())
    write(LANE_DIR / "census.md", census_text(table))
    print(f"[lane] wrote {len(picked)} dossiers + fixture.cpp + census.md under {LANE_DIR}")
    return 0


def census_text(table: Census) -> str:
    lines = ["# VD lane census", "",
             f"- image: `{IMAGE}`", f"- CSV: `{cycle.FUNCS_CSV}`",
             f"- members: {len(table.members)} "
             f"(already translated: {len(table.translated)})"]
    for group, members in table.groups().items():
        lines.append(f"- `{group}`: {len(members)} bodies, helper "
                     f"`{members[0].helper}`, mask `{render_mask(mask_of(members))}`")
    lines += ["", "## refusals", ""]
    for refusal in table.refused:
        lines.append(f"- `0x{refusal.va:08X}` ({refusal.size} bytes): {refusal.reason}")
    return "\n".join(lines) + "\n"


def cmd_fixture(args) -> int:
    if args.list:
        print("VtableSinkPage()      RET 4 echo stub, two log slots (+0x00, +0x20)")
        print("ObjQueryStubPage()    RET 8 slot, +0x00 writes through [esp+8], +0x50 passive")
        print("FillSinkCounts()      zeroes both g_vt_log counters")
        print("Scratch(bytes)        zeroed guest-visible block, .word(i) / .at(byte)")
        print()
    print(fixture_text())
    if args.dry:
        print("[lane] --dry: nothing written", file=sys.stderr)
    else:
        write(LANE_DIR / "fixture.cpp", fixture_text())
        print(f"[lane] written to {LANE_DIR / 'fixture.cpp'}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lane_vd",
        description="The VD lane: virtual-dispatch forwarders, from skeleton to batch.")
    sub = parser.add_subparsers(dest="command", required=True)

    select = sub.add_parser(
        "select", help="census of the family: groups, byte masks, refusals, near misses",
        description="Re-measure the family from the live CSV and image and print it.")
    select.add_argument("--crosscheck", action="store_true",
                        help="compare every member's ABI with cycle.guest_signature "
                             "(slow: fetches a listing when the .asm.txt is missing)")
    select.set_defaults(func=cmd_select)

    emit = sub.add_parser(
        "emit", help="per-member dossiers (scaffold command, comparator, probe, rows)",
        description="Emit the per-member artifacts and the shared fixture.")
    emit.add_argument("--limit", type=int, default=3,
                      help="how many members, round-robin across the groups (0 = all, "
                           "default 3)")
    emit.add_argument("--dry", action="store_true",
                      help="print the plan and write nothing")
    emit.add_argument("--ns", help="namespace for the scaffold (default: nearest translated "
                                   "neighbour)")
    emit.set_defaults(func=cmd_emit)

    fixture = sub.add_parser(
        "fixture", help="print the shared C++ fixture and its case tables",
        description="Print the RWX-page fixture helpers the stand uses for the whole family.")
    fixture.add_argument("--list", action="store_true",
                         help="list the existing diff_internal.h helpers first")
    fixture.add_argument("--dry", action="store_true", help="print, write nothing")
    fixture.set_defaults(func=cmd_fixture)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "select" and args.crosscheck:
        return crosscheck()
    return args.func(args)


def crosscheck() -> int:
    """Opt-in drift guard: the derived ABI against `cycle.guest_signature`."""
    table = census()
    bad = 0
    for member in table.members:
        signature = cycle.guest_signature(member.va)
        if signature is None:
            print(f"[lane] no listing for 0x{member.va:08X}", file=sys.stderr)
            bad += 1
            continue
        calling, _types, stack_args, uses_ecx, _notes = signature
        expected = "kStdcall" if calling == "__stdcall" else (
            f"kThiscall{stack_args}" if calling == "__fastcall" else "kCdecl")
        if expected != member.abi or stack_args != member.args or uses_ecx != (member.ecx ==
                                                                             "read"):
            print(f"[lane] 0x{member.va:08X}: bytes say {member.abi}/{member.args} words/"
                  f"ecx={member.ecx}, guest_signature says {expected}/{stack_args} words/"
                  f"ecx={uses_ecx}", file=sys.stderr)
            bad += 1
    print(f"[lane] crosscheck: {len(table.members) - bad} agree, {bad} disagree")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
