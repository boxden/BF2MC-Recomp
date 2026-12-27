"""Per-body C++ draft for the bodies no family lane can reach.

`accel.py shape` answers a recognised house pattern: it writes the body, the fixture and three
`mutate` rows, and only ~10 % of the pool sits in a group large enough for that. `tailfold.py`
measured why the rest cannot be reached the same way: folding registers, displacements and
immediates brings 537 of 8237 small-group bodies into a group of four or more, so the tail has no
family behind it and speed there has to come from making *one body* cheaper to finish.

This is that: for any VA it reads the bytes and writes the mechanical half of a §7.3 body -- the
register model, the frame slots, the argument order, the addressing, the call adapters -- one C++
line per instruction, with the listing above it. It never guesses an operation it does not know:
an instruction outside its table, a `lea` of a frame block, a conditional jump whose flags are
older than the last compare, an indirect transfer, or a call whose epilogue does not resolve all
become an explicit `TODO` in the output, and the count is printed with the draft.

The output is a draft, not a translation. It goes to `assets/logs/drafts/` (never into
`src/recomp/`), it opens with a banner that says so, and nobody registers it: `recomp.py new`
still writes the `kOrig` array, the `static_assert` and the `kInfo` row, and `cycle.py gate` is
still the only acceptance decision.

    python tools/scripts/draftbody.py 0x002ce760
    python tools/scripts/draftbody.py 0x002ce760 --write     # assets/logs/drafts/
    python tools/scripts/draftbody.py --stats                # how much of the pool it covers
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accel as A
import cycle
import workers as W

_FUNC_SIZES = None


def function_sizes():
    """Every function start the analysis knows, from the same CSV the cycle reads."""
    global _FUNC_SIZES
    if _FUNC_SIZES is None:
        _FUNC_SIZES = {int(r["addr"], 0): int(r["size_bytes"])
                       for r in cycle.read_csv(cycle.FUNCS_CSV)
                       if r.get("addr", "").startswith("0x")}
    return _FUNC_SIZES

INT = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t"}
OP_MEM = 3                      # capstone's X86_OP_MEM
OP_IMM = 2                      # capstone's X86_OP_IMM
OP_REG = 1                      # capstone's X86_OP_REG
REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
SUB8 = {"al": ("eax", 0), "bl": ("ebx", 0), "cl": ("ecx", 0), "dl": ("edx", 0),
        "ah": ("eax", 8), "bh": ("ebx", 8), "ch": ("ecx", 8), "dh": ("edx", 8),
        "sil": ("esi", 0), "dil": ("edi", 0)}
SUB16 = {"ax": "eax", "bx": "ebx", "cx": "ecx", "dx": "edx", "si": "esi", "di": "edi"}
# A push of one of these is the body saving a caller's register, not an argument: it is
# restored by the matching `pop` and it never counts towards a callee's stack words. Keeping
# the two on one list made an argument slice eat the save, and a `pop` of *any* register then
# drained whatever happened to be on top -- 2 324 of the 2 886 `pop` refusals in the pool.
SAVED_REGS = ("ebx", "esi", "edi")
JCC = {"je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
       "jb": "<", "jnae": "<", "jbe": "<=", "jna": "<=", "ja": ">", "jnbe": ">",
       "jae": ">=", "jnb": ">=", "jl": "<", "jnge": "<", "jle": "<=", "jng": "<=",
       "jg": ">", "jnle": ">", "jge": ">=", "jnl": ">="}
SIGNED = {"jl", "jnge", "jle", "jng", "jg", "jnle", "jge", "jnl"}
# After arithmetic only the result's own ZF and SF survive: carry and overflow come from the
# operand pair, not from the value, so a `jb` there is not the sum's comparison.
NARROW_JCC = {"je", "jz", "jne", "jnz", "js", "jns"}
NARROW_SETCC = {"sete", "setz", "setne", "setnz", "sets", "setns"}
SETCC = {"sete": "==", "setz": "==", "setne": "!=", "setnz": "!=", "setb": "<", "setbe": "<=",
         "seta": ">", "setae": ">=", "setl": "<", "setle": "<=", "setg": ">", "setge": ">="}
SIGNED_SETCC = {"setl", "setle", "setg", "setge"}  # SF/OF after a compare, not CF
# The string instructions: a byte, a word or a dword through ES:[EDI] and [ESI]. The width
# comes from the mnemonic alone, so neither the transfer nor the pointer step is a decision.
# `repe`/`repne` over cmps/scas are a different animal -- they leave the flags of their last
# iteration, which this draft has no value for.
STRING_OPS = {"movsb": 1, "movsw": 2, "movsd": 4, "stosb": 1, "stosw": 2, "stosd": 4}
REP_PREFIXES = ("rep", "repe", "repne")
# Instructions the frame owns: they produce no line, but the listing keeps them so the push
# order and the `ret n` stay visible in the draft.
SILENT = {"nop", "leave", "int3", "cld", "std", "push ebp", "push ebp\x00", "pop ebp"}
# SSE scalar single-precision: the float lane of the XMM file. Sizes are four bytes and the
# values are IEEE singles, so the draft holds them as `float` and reaches them through
# `guest::ref<float>`.
SS_ARITH = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/",
            "minss": None, "maxss": None}
# comiss/ucomiss set CF/ZF/PF, and the C comparison operators already answer the same
# questions for NaN: every ordered relation is false, so the negated forms are the
# unordered-true branches.
FJCC = {"ja": "({a} > {b})", "jnbe": "({a} > {b})",
        "jae": "({a} >= {b})", "jnb": "({a} >= {b})",
        "jb": "!({a} >= {b})", "jnae": "!({a} >= {b})",
        "jbe": "!({a} > {b})", "jna": "!({a} > {b})",
        "je": "!({a} != {b})", "jz": "!({a} != {b})",
        "jne": "({a} != {b})", "jnz": "({a} != {b})",
        "jp": "(isnan({a}) || isnan({b}))", "jpe": "(isnan({a}) || isnan({b}))",
        "jnp": "(!isnan({a}) && !isnan({b}))", "jpo": "(!isnan({a}) && !isnan({b}))"}


def classify_abi(raw, callee=False):
    """Map the CFG-derived ABI record onto the conventions the runtime can call.

    `raw` is `accel.guest_abi(va)` or None when the CFG cannot prove an epilogue. A
    convention this runtime has no adapter for is returned as `kind == "unsupported"` with
    the reason kept: the draft marks it in a TODO instead of guessing or silently zeroing an
    incoming register. See `recomp.h` (Abi) and `guest_call.cpp` (stubs) for the contracts.

    `callee=True` is for a call site whose EAX result is dead: a callee flagged `eax` only
    because one path returns the caller's residue (a guarded forwarder whose null path
    skips the tail call) does not need an adapter for that residue -- the call's return
    value is dropped by the caller before it is read. Any other incoming register, or a
    live EAX, stays unsupported.
    """
    if raw is None:
        return None
    model = dict(raw)
    pops = raw.get("pops")
    stack_args = raw.get("stack_args")
    # The stack walk is only needed to infer an arity when the body is caller-clean
    # (`ret` without an immediate): there, indexed/unknown ESP accesses mean the
    # number of argument words is unproven.  A nonzero `ret N` (and a single N on
    # every return path) proves the callee-popped word count even if the frame walk
    # later lost ESP across an indirect call.
    if raw.get("stack_fail") and not (pops and pops > 0 and stack_args == pops):
        model.update(kind="unsupported",
                     reason=f"stack contract unproven (stack_fail, pops={pops}, "
                            f"stack_words={raw.get('stack_words')})")
        return model
    extra = [r for r in ("eax", "ebx", "esi", "edi", "ebp") if raw.get(r)]
    if callee and extra == ["eax"]:
        extra = []
    if extra:
        model.update(kind="unsupported", reason=f"reads incoming {', '.join(extra)}")
        return model
    ecx = bool(raw.get("ecx"))
    edx = bool(raw.get("edx"))
    if ecx:
        if edx:
            if pops == 0 and stack_args == 1:
                model["kind"] = "fastcall1"
            elif pops == 0 and stack_args == 0:
                model["kind"] = "fastcall0"
            elif pops and pops >= 2 and stack_args == pops:
                # MSVC fastcall member: ECX = self, EDX = first argument, `pops` stack
                # words the callee pops itself (`ret 4N`) -- EV-7065.
                if pops <= 10:
                    model["kind"] = "fastcallN"
                else:
                    model.update(kind="unsupported",
                                 reason=f"fastcall pops {pops} words: runtime adapters "
                                        "cover only 2..10")
            else:
                model.update(kind="unsupported",
                             reason=f"ECX+EDX hybrid (pops={pops}, stack_args={stack_args}): "
                                    "no runtime adapter")
        else:
            if pops == 0 and stack_args == 0:
                model["kind"] = "thiscall0"
            elif pops and pops > 0 and stack_args == pops:
                if pops <= 10:
                    model["kind"] = "thiscallN"
                else:
                    model.update(kind="unsupported",
                                 reason=f"thiscall pops {pops} words: runtime adapters "
                                        "cover only 0..10")
            else:
                model.update(kind="unsupported",
                             reason=f"ECX caller-clean/hybrid (pops={pops}, "
                                    f"stack_args={stack_args})")
        return model
    if edx:
        if pops == 0 and stack_args == 0:
            model["kind"] = "fastcall0"
        else:
            model.update(kind="unsupported",
                         reason="EDX-only incoming argument: no runtime adapter")
        return model
    if pops == 0:
        model["kind"] = "cdecl"
    elif pops and pops > 0 and stack_args == pops:
        model["kind"] = "stdcall"
    else:
        model.update(kind="unsupported",
                     reason=f"stack caller-clean/stdcall hybrid (pops={pops}, "
                            f"stack_args={stack_args})")
    return model


_TRANSLATED_ABI = None


def _proto_arity(proto):
    """Number of parameters in a translation prototype, or None when it cannot be read."""
    if "(" not in proto or ")" not in proto:
        return None
    inside = proto[proto.index("(") + 1:proto.rindex(")")].strip()
    if not inside or inside == "void":
        return 0
    depth, count = 0, 1
    for ch in inside:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count


def translated_abi_model(target):
    """The contract the runtime already exposes for a translated callee, or None.

    A translated function's `Abi::k...` in its `kInfo` is the contract its stub and the
    patch layer implement -- e.g. 0x00288c40 is `kThiscall2` although its own null path
    returns the caller's EAX residue (EV-0437): the translation answers 0 there. A call
    site must follow the translated contract, not the raw CFG heuristic that flags the
    residue as an incoming argument. `stack_args` is the words the caller pushes: the
    `pops` of a callee-popped convention, the prototype arity for cdecl.
    """
    global _TRANSLATED_ABI
    if _TRANSLATED_ABI is None:
        table = {}
        try:
            rows = A.translation_index()
        except Exception:
            rows = []
        for row in rows:
            table[row["va"]] = row
        _TRANSLATED_ABI = table
    row = _TRANSLATED_ABI.get(target)
    if not row:
        return None
    abi = row.get("abi") or ""
    m = re.fullmatch(r"k(Cdecl|Stdcall|Thiscall(\d*)|Fastcall(\d*))", abi)
    if not m:
        return None
    kind = re.sub(r"\d+$", "", m.group(1)).lower()
    n = int(m.group(2) or m.group(3)) if (m.group(2), m.group(3)) != (None, None) else None
    model = dict(kind="unsupported", reason=f"translated Abi::{abi}", pops=0,
                 stack_args=0, ecx=False, edx=False, eax=False, ebx=False, esi=False,
                 edi=False, ebp=False)
    if kind == "cdecl":
        arity = _proto_arity(row.get("proto") or "")
        if arity is None:
            return None
        model.update(kind="cdecl", stack_args=arity)
        return model
    if kind == "stdcall":
        if n is None or n == 0:
            return None
        model.update(kind="stdcall", pops=n, stack_args=n)
        return model
    if kind == "thiscall":
        if n is None:
            return None
        if n == 0:
            model.update(kind="thiscall0", ecx=True)
        elif n <= 10:
            model.update(kind="thiscallN", ecx=True, pops=n, stack_args=n)
        else:
            return None
        return model
    # fastcall
    if n == 0:
        model.update(kind="fastcall0", edx=True)
    elif n == 1:
        model.update(kind="fastcall1", ecx=True, edx=True, stack_args=1)
    elif 2 <= n <= 10:
        model.update(kind="fastcallN", ecx=True, edx=True, pops=n, stack_args=n)
    else:
        return None
    return model


def abi_need(model):
    """Stack words a supported call to `model` takes from the caller's run."""
    kind = model["kind"]
    if kind == "thiscall0":
        return 0
    if kind == "fastcall1":
        return 1
    if kind == "fastcall0":
        return 0
    if kind == "cdecl":
        return model.get("stack_args") or 0
    return model.get("pops") or 0


def mask_width(expr, size):
    if size == 1:
        return f"({expr} & 0xFFu)"
    if size == 2:
        return f"({expr} & 0xFFFFu)"
    return expr


def signed_width(expr, size):
    if size == 1:
        return f"static_cast<int32_t>(static_cast<int8_t>({expr}))"
    if size == 2:
        return f"static_cast<int32_t>(static_cast<int16_t>({expr}))"
    return f"static_cast<int32_t>({expr})"


class Draft:
    def __init__(self, va):
        self.va = va
        self.lines: list[tuple[str, str]] = []      # (code, tag); code "" is comment-only
        self.todos: list[str] = []
        self.listing: list[str] = []
        self.aliases: list[str] = []
        self.frame: dict[int, str] = {}            # slot -> the C type it is written as
        self.frame_defined: dict[int, int] = {}    # slot -> bytes actually written (partial writes leave stack residue above)
        self.args: dict[int, int] = {}
        self.regs: set[str] = set()
        # Registers the body itself assigns. `regs` also records reads, so a body that
        # only reads its incoming ECX looks the same as one that builds a new ECX for a
        # tail callee; only the latter must reach the callee through the ECX adapter.
        self.written: set[str] = set()
        self.f32: set[str] = set()                 # XMM lanes held as `float`
        self.flag_float = False                    # the live flags are a float compare
        self.labels: dict[int, str] = {}
        self.pushed: list[str] = []                # the words this body's `push`es left there
        self.capture: set[int] = set()             # pushes whose word must be bound there
        self.push_temps: list[str] = []            # the temps those pushes fill
        self.argbase = None                        # where the pending argument run starts
        self.homeslot_seen = False                 # the first `push ecx` of a body is its ECX home slot
        self.local_pushes: set[int] = set()        # extra prologue `push ecx` stack reservations
        self.homeslot_open = False                 # that home slot is still on the stack (its `pop` closes it)
        self.homeslot_pending = None               # (tag, line index, spill key) while the home slot may be an argument
        self.last_call = None                      # the target of the last resolved call
        self.calls: list[dict] = []                # resolved call sites: target, kind, ABI words
        self.frame_va = False                      # the frame block is addressed, so it is guest
        self.frame_span = 0                        # its size, the lowest point EBP reached
        self.frame_why = ""                        # why it is *not* a frame block
        self.arg_block = False                     # caller argument slots are handed out by address
        self.arg_block_words = 0                   # its size in dwords, covering every access
        self.ebp_value = False                     # EBP is a value register here, not a frame
        self.ebp_written = False                   # EBP is rewritten and neither model names it
        self.saves: list[str] = []                 # callee-saved registers this body pushed
        self.saves_restored: set[str] = set()      # those a `pop` has already closed
        self.flag_value = None                     # the 32-bit result the live flags came from
        self.flag_temps: list[str] = []            # locals that snapshot compare/arithmetic operands
        self._flag_seq = 0
        self.wide_temps: list[str] = []            # locals for the EDX:EAX half of a call result
        self._wide_seq = 0
        self.flag_size = 4                         # operand width of the live compare (1, 2 or 4)
        self.df = False                            # the direction flag, clear at an entry point
        self.flag = None
        self._flag_narrow = False                  # the flags are arithmetic, not a compare
        self.zero: set[str] = set()                # registers known to hold 0
        self.sign = None                           # ("eax","edx") right after `cdq`
        self.ended = False                         # a branch out already returned
        self.ecx_live = False
        self.edx_in = False
        self.incoming_extra: tuple[str, ...] = ()
        self.stack_args = None
        self.raw_abi = None
        self.model = None
        self.esp = 0                               # ESP relative to its entry value, bytes
        self.words = None
        self.size = None
        self.end = None
        self.insns: list = []                      # the whole body, for the look-ahead a
                                                   # `call [slot]` needs to find its cleanup
        self.addr_map: dict[int, object] = {}      # address -> decoded instruction
        self.pending: dict[int, list[tuple]] = {}  # branch-target -> incoming stack snapshots
        self.can_fallthrough = True                # the previous listing instruction can fall here
        self.linear_reachable = True               # the linear cursor has a real predecessor
        self.no_epilogue = False                   # no `ret`/`jmp` inside the recorded size

    def stack_snapshot(self):
        """The stack state a forward branch carries to its target."""
        return (tuple(self.pushed), self.argbase, tuple(self.saves),
                frozenset(self.saves_restored), self.esp, self.homeslot_open,
                self.homeslot_pending)

    def epilogue_leaf(self, address):
        """True when the code from `address` only pops plain registers and returns."""
        for x in self.insns:
            if x.address < address:
                continue
            if x.mnemonic == "pop" and "[" not in x.op_str:
                continue
            return x.mnemonic.startswith("ret")
        return False

    def restore_stack(self, state, saved_restored=None):
        pushed, argbase, saves, restored, esp, homeslot_open, homeslot_pending = state
        self.pushed = list(pushed)
        self.argbase = argbase
        self.saves = list(saves)
        self.saves_restored = set(restored if saved_restored is None else saved_restored)
        self.esp = esp
        self.homeslot_open = homeslot_open
        self.homeslot_pending = homeslot_pending

    def record_edge(self, target):
        if target in self.addr_map:
            self.pending.setdefault(target, []).append(self.stack_snapshot())

    def enter_block(self, insn, tag):
        """Merge pending branch edges (and fallthrough) before rendering a target.

        Forward-only blocks let the linear renderer be corrected at each label: without
        this, a `push` on one path leaked into the `pop` of another. The saved-register
        restore set is accumulated rather than compared because two paths can reach the
        same epilogue having closed different saves.
        """
        incoming = self.pending.pop(insn.address, None)
        if incoming is None:
            return
        if self.can_fallthrough and self.linear_reachable:
            incoming.append(self.stack_snapshot())
        first = incoming[0]
        if any(s[0] != first[0] or s[1] != first[1] or s[2] != first[2]
               or s[4] != first[4] or s[5] != first[5] or s[6] != first[6]
               for s in incoming[1:]):
            if self.epilogue_leaf(insn.address):
                # The block only restores saved registers and returns: the incoming edges
                # already emitted their own assignments to the value registers. Prefer the
                # edge with the fewest unhanded stack words so the pop pairing and `ret`
                # check still see a coherent run.
                def leftover(s):
                    return max(0, len(s[0]) - (s[1] if s[1] is not None else len(s[0])))

                best = min(incoming, key=leftover)
                self.restore_stack(best, set().union(*(s[3] for s in incoming)))
                self.linear_reachable = True
                return
            self.todo(f"join at {tag}: stack state differs across branches", tag)
        restored = set().union(*(s[3] for s in incoming))
        self.restore_stack(first, restored)
        self.linear_reachable = True

    # `flag` holds the live condition as (subject, compared-to). Only a `cmp`/`test` can
    # answer every conditional mnemonic; arithmetic answers just ZF and SF, so it says so
    # through `narrow()` and the jump/set handlers refuse the rest instead of guessing.
    @property
    def flag(self):
        return self._flag

    @flag.setter
    def flag(self, value):
        self._flag = value
        self._flag_narrow = False
        self.flag_value = None
        self.flag_size = 4

    def flag_temp(self, value, tag=""):
        self._flag_seq += 1
        name = f"flag_f{self._flag_seq}"
        self.flag_temps.append(name)
        self.line(f"{name} = {value};", tag)
        return name

    def narrow(self, value, tag="", size=4):
        temp = self.flag_temp(value, tag)
        self._flag = (temp, "0u")
        self._flag_narrow = True
        self.flag_value = temp
        self.flag_float = False
        self.flag_size = size

    @property
    def flag_narrow(self):
        return self._flag_narrow

    # Two facts the EDX:EAX forms need: which registers hold a constant zero (`xor edx,edx`
    # was just seen), and whether EDX holds the sign extension of EAX (`cdq`). Both are
    # dropped by any write to the register they name, so they can only be as old as the
    # last instruction that touched it.
    def clobber(self, name):
        self.zero.discard(name)
        if self.sign and name in self.sign:
            self.sign = None

    def forget_volatile(self):
        self.zero.difference_update(("eax", "ecx", "edx"))
        self.sign = None
        self._flag = None
        self._flag_narrow = False
        self.flag_value = None
        self.flag_size = 4

    def line(self, code, tag=""):
        self.lines.append((code, tag))

    def todo(self, text, tag=""):
        self.lines.append((f"// TODO: {text}", tag))
        self.todos.append(text)

    def slot(self, disp):
        return f"v_{abs(disp):x}"

    def value_regs(self):
        """The registers the draft names as values.

        EBP joins them only on a body that rewrites it: there it holds an object pointer, so
        `[ebp - n]` is a guest field like `[ebx - n]` and EBP itself is a `uint32_t`. Anywhere
        else EBP is the frame pointer and `[ebp ...]` is a slot, never a value.
        """
        return REGS + ("ebp",) if self.ebp_value else REGS

    def frame_off(self, disp):
        """Where `[ebp + disp]` starts inside the frame block (`disp` is negative)."""
        return self.frame_span + disp

    def slot_access(self, disp, kind):
        """The name to read or write in `[ebp - n]`, with the member the access needs.

        A slot that receives a `movss` and is later read as a word (or the reverse) has two
        honest types at once, so the declaration becomes a union and the access names the
        member. Whether a slot ends up a union is only known when the body is finished --
        the last instruction decides -- so every access carries its member here and
        `render_file` strips it again for the slots that stayed one-typed.
        """
        return f"{self.slot(disp)}.{'f' if kind == 'float' else 'u'}"

    def arg(self, disp):
        # [ebp] is the saved frame pointer and [ebp+4] the return address, so the first
        # stack argument lives at [ebp+8]: the index is the displacement over four, minus one.
        return f"arg{max(1, disp // 4 - 1)}"

    def label(self, target):
        if target not in self.labels:
            self.labels[target] = f"L_{target:08X}"
        return self.labels[target]


class Drafter:
    def __init__(self, cap):
        self.cap = cap
        (self.md, self.grp_int, self.grp_jump, self.grp_ret,
         self.op_imm, self.op_mem) = cap

    def name(self, insn, index=0):
        return self.md.reg_name(insn.operands[index].reg)

    def read(self, d, insn, index=0):
        op = insn.operands[index]
        if op.type == self.op_imm:
            return self.imm(op.imm)
        if op.type == 1:
            name = self.name(insn, index)
            if name in d.value_regs():
                d.regs.add(name)
                return name
            if name in SUB8:
                base, shift = SUB8[name]
                d.regs.add(base)
                return f"(({base} >> 8) & 0xFFu)" if shift else f"({base} & 0xFFu)"
            if name in SUB16:
                base = SUB16[name]
                d.regs.add(base)
                return f"({base} & 0xFFFFu)"
            return None
        if op.type == self.op_mem:
            return self.mem(d, insn, index, op.size)
        return None

    @staticmethod
    def imm(value):
        if value < 0:
            return f"static_cast<uint32_t>({value})"
        return f"{value}u" if value <= 9 else f"0x{value:X}u"

    def mem(self, d, insn, index, size, typ=None, store=False):
        op = insn.operands[index]
        typ = typ or INT.get(size, "uint32_t")
        base = self.md.reg_name(op.mem.base) if op.mem.base else ""
        index_reg = self.md.reg_name(op.mem.index) if op.mem.index else ""
        disp = op.mem.disp
        if base in ("fs", "gs"):
            return None
        if base == "ebp" and d.ebp_written:
            return None                                # EBP holds what frame_plan could not name
        if base == "ebp" and not d.ebp_value:
            if disp >= 8 and d.arg_block:
                if index_reg:
                    return None                # an indexed argument access has no fixed block bounds
                need = (disp - 8 + size + 3) // 4
                if need > d.arg_block_words:
                    d.arg_block_words = need
                d.args.setdefault(disp, size)
                return f"guest::ref<{typ}>(arg_block_va + {self.imm(disp - 8)})"
            if disp < 0 and d.frame_va:
                # The body hands the block out by address, so the slot is guest memory: the
                # access names its own width and type, which is exactly what the bytes do
                # (`0x001074d0` reads a word back out of the block a callee just filled).
                parts = [f"frame_block + {self.imm(d.frame_off(disp))}"]
                if index_reg:
                    if index_reg not in d.value_regs():
                        return None
                    d.regs.add(index_reg)
                    parts.append(f"{index_reg} * {op.mem.scale}u" if op.mem.scale > 1
                                 else index_reg)
                return f"guest::ref<{typ}>({' + '.join(parts)})"
            if disp < 0:
                if index_reg:
                    # `[ebp + reg*scale - n]` is an indexed local array, not one slot: the
                    # draft has no local array model and a fixed slot would read the wrong
                    # element (`0x003c124d` picks v2[arg2]). Leave it to a drafter.
                    return None
                # The slot is declared with what is stored in it: a `movss [ebp-0x14],xmm0`
                # writes a float, and calling the slot `uint32_t` made the draft assign the
                # float to an integer -- a silently wrong line on a body with no TODO
                # (`0x000b7e20`). Integer writes of different widths keep the widest, so a
                # byte store followed by a word read stays compilable and lossless; a slot
                # used both as a float and as an integer has no honest single type.
                kind = "float" if typ == "float" else "int"
                seen = d.frame.get(disp)
                if seen is None:
                    d.frame[disp] = (kind, size)
                elif seen[0] != kind and seen[0] != "union":
                    d.frame[disp] = ("union", max(size, seen[1]))
                elif seen[0] == "union":
                    d.frame[disp] = ("union", max(size, seen[1]))
                elif size > seen[1]:
                    d.frame[disp] = (seen[0], size)
                if store:
                    d.frame_defined[disp] = max(d.frame_defined.get(disp, 0), size)
                else:
                    defined = d.frame_defined.get(disp, 0)
                    if 0 < defined < size:
                        d.todo(f"read of {size} B from frame slot [ebp{disp:+d}] at {insn.address:X} "
                               f"after only {defined} B of it was written: the upper bytes are stack residue",
                               f"{insn.address:X}")
                return d.slot_access(disp, kind)
            # [ebp+disp] above 8 may be sub-word or straddle two words; the draft
            # keeps the caller's words separately, so the read extracts the bytes
            # from the word(s) it actually covers instead of masking the word base.
            # EV-8203: 0x15ad9c read `[ebp+9]` as `arg1 & 0xFFu`.
            lo = disp // 4 * 4
            off = disp - lo
            need_words = (off + size + 3) // 4
            for k in range(need_words):
                d.args.setdefault(lo + 4 * k, 4)
            if need_words > 2 or size > 4:
                return None
            value = d.arg(lo)
            if store:
                return value if off == 0 else None
            if need_words == 1:
                if off == 0:
                    return mask_width(value, size)
                return f"(({value} >> {8 * off}u) & {self.imm((1 << (8 * size)) - 1)})"
            if size == 4 and need_words == 2:
                low = f"({value} >> {8 * off}u)"
                high = f"({d.arg(lo + 4)} << {8 * (4 - off)}u)"
                return f"(({low} | {high}) & 0xFFFFFFFFu)"
            return None
        if base == "esp":
            # `[esp + k]` is entry-relative `k + esp`: every push, pop, `add esp` and
            # resolved call moves the pointer, so the offset has to be tracked or a
            # frameless body that reads its arguments from the stack (`0x00011e70`) has
            # no source at all. The word at entry-relative 0 is the return address, and
            # writing the slot would only change this side's local copy of an argument.
            if d.esp is None:
                return None
            rel = disp + d.esp
            if d.arg_block and rel > 0:
                if rel % 4:
                    return None
                need = (rel - 4 + size + 3) // 4
                if need > d.arg_block_words:
                    d.arg_block_words = need
                d.args.setdefault(rel + 4, size)
                return f"guest::ref<{typ}>(arg_block_va + {self.imm(rel - 4)})"
            if not store and rel % 4 and rel > 0:
                # An unaligned dword read straddling two argument words: the stand hands
                # the words separately, so the value is the high half of the lower word
                # packed with the low half of the next (`mov eax,[esp+0xa]` reads arg3's
                # top bytes and arg2's low bytes at 0x00183e8a, then masks to 0x7ff8
                # anyway, so only the packed bytes matter). Widths and offsets are the
                # member's own stack words; a word the signature does not carry makes
                # `arg(rel+4)` a name gen_simple refuses, so this stays honest.
                lo = rel // 4 * 4            # entry offset of the lower word
                if lo == 0:
                    return None              # straddles the return address: not modelled
                lo_arg = lo + 4
                hi_arg = lo_arg + 4
                d.args.setdefault(lo_arg, size)
                d.args.setdefault(hi_arg, size)
                shift = rel - lo
                mask = (1 << (8 * size)) - 1 if size else 0xFFFFFFFF
                return (f"((({d.arg(lo_arg)} >> {8 * shift}u) | "
                        f"({d.arg(hi_arg)} << {8 * (4 - shift)}u)) & {self.imm(mask)})" \
                        if size == 4 else None)
            if rel % 4:
                return None
            if store:
                if rel <= 0:
                    # Writing a word at or below the tracked stack top is the body's own
                    # spill slot (`mov [esp], eax` after `sub esp,4`): model it as
                    # a typed local keyed by that entry-relative offset.
                    kind = "float" if typ == "float" else "int"
                    key = 0x8000 - rel
                    seen = d.frame.get(key)
                    if seen is None:
                        d.frame[key] = (kind, size)
                    elif seen[0] != kind and seen[0] != "union":
                        d.frame[key] = ("union", max(size, seen[1]))
                    elif seen[0] == "union":
                        d.frame[key] = ("union", max(size, seen[1]))
                    elif size > seen[1]:
                        d.frame[key] = (seen[0], size)
                    d.frame_defined[key] = max(d.frame_defined.get(key, 0), size)
                    return d.slot_access(key, kind)
                # A positive entry-relative offset is a caller-argument slot: a
                # store there aliases the argument name, not a private spill
                # (`mov [esp+0x10], esi` while esi/edi are pushed writes arg2,
                # and a later `movzx eax, byte [esp+0xc]` after the pops reads it).
                # Falling through to the argument branch below keeps that alias.
            if rel == 0:
                # Entry-relative zero is the return address; it has no source name.
                return None
            if rel > 0:
                d.args.setdefault(rel + 4, size)
                value = d.arg(rel + 4)
                return value if store else mask_width(value, size)
            # A read at or below the current top: the spill local written above.
            # Reading a slot that was never stored is an uninitialised local, not a
            # zero: refuse it instead of emitting a reference to an undeclared name.
            key = 0x8000 - rel
            if key not in d.frame:
                return None
            kind = "float" if typ == "float" else "int"
            defined = d.frame_defined.get(key, 0)
            if 0 < defined < size:
                d.todo(f"read of {size} B from stack spill [esp+{rel}] at {insn.address:X} "
                       f"after only {defined} B of it was written: the upper bytes are stack residue",
                       f"{insn.address:X}")
            return d.slot_access(key, kind)
        parts = []
        if base:
            if base not in d.value_regs():
                return None
            d.regs.add(base)
            parts.append(base)
        if index_reg:
            if index_reg not in d.value_regs():
                return None
            d.regs.add(index_reg)
            parts.append(f"{index_reg} * {op.mem.scale}u" if op.mem.scale > 1 else index_reg)
        if not parts:
            return f"guest::ref<{typ}>({self.imm(disp)})" if disp else None
        if disp:
            parts.append(self.imm(disp) if disp > 0 else f"- {self.imm(-disp)}")
        expr = parts[0]
        for part in parts[1:]:
            expr = f"{expr} {part}" if part.startswith("- ") else f"{expr} + {part}"
        return f"guest::ref<{typ}>({expr})"

    def address(self, d, insn, index):
        """The *address* of a memory operand, as integer arithmetic over guest VAs.

        A guest pointer is a 32-bit VA here, so `lea eax,[eax+ecx*4+8]` is plain uint32
        arithmetic and needs no object. Only the two stack bases are unrepresentable: an
        `[ebp-...]` slot is a C++ local (not guest addressable) and `[esp+...]` is the
        caller's own frame. A body whose frame block *is* handed out by address allocates it
        as guest memory, so there `[ebp - n]` is addressable after all.
        """
        op = insn.operands[index]
        if op.type != self.op_mem:
            return None
        base = self.md.reg_name(op.mem.base) if op.mem.base else ""
        index_reg = self.md.reg_name(op.mem.index) if op.mem.index else ""
        disp = op.mem.disp
        if base in ("fs", "gs", "esp"):
            return None
        if base == "ebp" and d.ebp_written:
            return None                                # EBP holds what frame_plan could not name
        if base == "ebp" and not d.ebp_value:
            if d.arg_block and disp >= 8 and not index_reg:
                return f"arg_block_va + {self.imm(disp - 8)}"
            if d.frame_va and disp < 0:
                parts = [f"frame_block + {self.imm(d.frame_off(disp))}"]
                if index_reg:
                    if index_reg not in d.value_regs():
                        return None
                    d.regs.add(index_reg)
                    parts.append(f"{index_reg} * {op.mem.scale}u" if op.mem.scale > 1
                                 else index_reg)
                return " + ".join(parts)
            return None
        parts = []
        if base:
            if base not in d.value_regs():
                return None
            d.regs.add(base)
            parts.append(base)
        if index_reg:
            if index_reg not in d.value_regs():
                return None
            d.regs.add(index_reg)
            parts.append(f"{index_reg} * {op.mem.scale}u" if op.mem.scale > 1 else index_reg)
        if not parts:
            return self.imm(disp) if disp else None
        if disp:
            parts.append(self.imm(disp) if disp > 0 else f"- {self.imm(-disp)}")
        expr = parts[0]
        for part in parts[1:]:
            expr = f"{expr} {part}" if part.startswith("- ") else f"{expr} + {part}"
        return expr

    def write(self, d, insn, value):
        op = insn.operands[0]
        if op.type == 1:
            name = self.name(insn, 0)
            if name in d.value_regs():
                d.regs.add(name)
                d.written.add(name)
                d.clobber(name)
                return f"{name} = {value};"
            if name in SUB8:
                base, shift = SUB8[name]
                d.regs.add(base)
                d.written.add(base)
                d.clobber(base)
                mask = "0xFFFF00FFu" if shift else "0xFFFFFF00u"
                shift_expr = f" << 8" if shift else ""
                return f"{base} = ({base} & {mask}) | (({value} & 0xFFu){shift_expr});"
            if name in SUB16:
                base = SUB16[name]
                d.regs.add(base)
                d.written.add(base)
                d.clobber(base)
                return f"{base} = ({base} & 0xFFFF0000u) | ({value} & 0xFFFFu);"
            return None
        if op.type == self.op_mem:
            target = self.mem(d, insn, 0, op.size, store=True)
            return f"{target} = {value};" if target else None
        return None

    def freg(self, d, insn, index=0):
        name = self.name(insn, index)
        d.f32.add(name)
        return name

    def fval(self, d, insn, index=0):
        """Read a single-precision source: an XMM lane or a guest float slot."""
        op = insn.operands[index]
        if op.type == 1:
            if not self.name(insn, index).startswith("xmm"):
                return None
            return self.freg(d, insn, index)
        if op.type == self.op_mem:
            value = self.mem(d, insn, index, 4, typ="float")
            if value is None:
                return None
            if value.startswith("guest::ref<float>") or value.endswith(".f"):
                return value
            # A stack word is carried as `uint32_t argN`: `movss` moves the raw bits, the
            # numeric uint32->float conversion would change the bit pattern (and warns).
            return f"std::bit_cast<float>({value})"
        return None

    def fstore(self, d, insn, value):
        """Write a single-precision destination: an XMM lane or a guest float slot."""
        op = insn.operands[0]
        if op.type == 1:
            if not self.name(insn, 0).startswith("xmm"):
                return None
            d.f32.add(self.name(insn, 0))
            return f"{self.name(insn, 0)} = {value};"
        if op.type == self.op_mem:
            target = self.mem(d, insn, 0, 4, typ="float", store=True)
            if not target:
                return None
            if target.startswith("guest::ref<float>") or target.endswith(".f"):
                return f"{target} = {value};"
            return f"{target} = std::bit_cast<uint32_t>({value});"
        return None


def ecx_is_input(insn, md):
    """Does this instruction read ECX before writing it?

    A store into ECX is not a read by itself, but the same instruction usually needs the
    incoming value to compute it: `mov ecx,[ecx+8]` writes ECX and reads it, and
    `lea ecx,[ecx+4]` derives `self`. Only a store whose every other operand and whose
    address avoid ECX is a pure write, so the source side is examined first.
    """
    def mentions_ecx(op):
        if op.type == 1:
            return md.reg_name(op.reg) in ("ecx", "cx", "cl", "ch")
        if op.type == 3:
            return ((op.mem.base and md.reg_name(op.mem.base) == "ecx") or
                    (op.mem.index and md.reg_name(op.mem.index) == "ecx"))
        return False

    names = [md.reg_name(o.reg) if o.type == 1 else None for o in insn.operands]
    ecx_family = ("ecx", "cx", "cl", "ch")
    if any(mentions_ecx(op) for op in insn.operands[1:]):
        return True                        # the value is read to compute the result
    if names and names[0] in ecx_family:
        if insn.mnemonic == "push":
            return False                       # `push ecx` saves the register; it does not read it
        if insn.mnemonic == "pop":
            return None                        # a pop into ECX overwrites it (`pop ecx` after `add ecx,4`)
        if insn.mnemonic in ("xor", "sub") and len(names) > 1 and names[1] == names[0]:
            return None                    # `xor ecx,ecx`: a zeroing idiom, not a read
        pure = insn.mnemonic in ("mov", "lea", "movzx", "movsx", "movsxd", "pop", "setne",
                                 "sete", "imul")
        if pure and names[0] == "ecx":
            return None                    # written, not read
        return True                        # `add ecx,4` after a read, and every sub-register
                                           # write merges into the incoming ECX
    if any(mentions_ecx(op) for op in insn.operands):
        return True                        # a store through `[ecx+…]` reads `self`
    return False


def self_in_ecx(insns, md):
    written = False
    for insn in insns:
        state = ecx_is_input(insn, md)
        if state is None:
            written = True
        elif state and not written:
            return True
    return False


def lea_refusal(d, dr, insn):
    """Why the address of this `lea` source has no line, in the bytes' own terms.

    Every remaining refusal is a slot of a frame the draft cannot name: its own (a
    `[ebp - n]` the body never hands out, so the draft keeps it a C++ local) or its caller's
    (`[ebp + 8]` is a parameter the draft holds apart from any block, and `[esp + k]` is the
    caller's own frame). "Plant the object, take its guest VA" named none of them.
    """
    op = insn.operands[1]
    if op.type != OP_MEM:
        return "the source is not an address"
    base = dr.md.reg_name(op.mem.base) if op.mem.base else ""
    index_reg = dr.md.reg_name(op.mem.index) if op.mem.index else ""
    if index_reg in ("ebp", "esp"):
        return (f"the index is {index_reg.upper()}, which the draft holds as a frame pointer, "
                f"not as a value")
    if base == "ebp":
        if op.mem.disp < 0:
            return d.frame_why or "the address of a frame slot the body never hands out"
        if op.mem.disp < 8:
            return ("the address of the saved frame pointer and the return address, neither of "
                    "which the draft models")
        if d.arg_block and not index_reg:
            return None
        if index_reg:
            return ("the address of an indexed caller argument slot, whose bounds the draft "
                    "cannot fix")
        return (f"the address of a caller's argument slot, which the draft holds as the "
                f"separate parameter {d.arg(op.mem.disp)}")
    if base == "esp":
        if d.esp is not None and op.mem.disp + d.esp < 0:
            return ("the address of a slot in this body's own stack frame, which the draft "
                    "keeps as C++ locals, not as a guest block")
        return "the address of a slot in the caller's own frame, which this body does not own"
    if base and base not in REGS:
        return f"the base is {base.upper()}, which the draft holds as a frame pointer, not a value"
    return "the address of an object this body has not planted"


def frame_plan(insns, md):
    """Is `[ebp - n]` a frame block the body hands out by address? -> (is_block, size, why)

    A `lea eax,[ebp - 0x24]` hands out the address of a stack slot, and the draft's frame
    slots are C++ locals -- not guest addressable, so the slot could only be reached by
    casting a host address into a guest `va`, which identity-mapped memory makes compile
    without being one. The honest model is a block the draft allocates itself and addresses
    as guest memory (AGENTS.md §7.2: the translation allocates through `RCF_Crt_Malloc`, the
    original through `0x000FD460`), so the slot at `[ebp - n]` becomes
    `guest::ref<T>(frame_block + (size - n))` and the `lea` becomes that same address.

    It is a frame block only while EBP is the frame pointer. A body that writes EBP
    (`lea ebp,[edi + edi*2]` after `push ebp`, `0x00366a40`) uses it as a value register, and
    then `[ebp - n]` are fields of the object EBP holds: not a frame slot, and nothing the
    block model may claim.
    """
    sized = 0
    addressed = False
    for insn in insns:
        ops = insn.operands
        if ops and ops[0].type == 1 and md.reg_name(ops[0].reg) == "ebp":
            prologue = (insn.mnemonic in ("pop", "push")
                        or (insn.mnemonic == "mov" and len(ops) > 1 and ops[1].type == 1
                            and md.reg_name(ops[1].reg) == "esp"))
            if not prologue:
                return False, 0, "EBP is rewritten here, so its `[ebp - n]` are object fields"
        for index, op in enumerate(ops):
            if op.type != OP_MEM or not op.mem.base:
                continue
            if md.reg_name(op.mem.base) != "ebp" or op.mem.disp >= 0:
                continue
            low = -op.mem.disp
            if op.size > 4:
                low += op.size - 4             # a wider store reaches below the slot's start
            sized = max(sized, low)
            if insn.mnemonic == "lea" and index == 1:
                addressed = True
    if not addressed:
        return False, 0, ""
    return True, (sized + 3) & ~3, ""


def arg_block_plan(insns, md, d):
    """Do the bytes hand out the address of a caller argument slot? -> dword count, or 0.

    A `lea r,[ebp + 8]` yields the address of `arg1`. Every other `[ebp + disp]` is a fixed
    parameter the draft keeps as an independent C++ value, so the pointer could not reach the
    argument it names unless the slots live in a block. The model is opt-in per body: when a
    supported `lea` names a slot the slots become a guest-addressable local block of the
    words the body's argument accesses need. Indexed forms stay refused until their bounds
    are known, and a non-frame EBP never activates it.
    """
    def reg_name(reg):
        return md.reg_name(reg) if reg else ""

    addressed = False
    for insn in insns:
        if insn.mnemonic != "lea" or len(insn.operands) < 2:
            continue
        op = insn.operands[1]
        if op.type != OP_MEM or not op.mem.base:
            continue
        if reg_name(op.mem.base) != "ebp" or op.mem.disp < 8:
            continue
        if op.mem.index:
            continue
        addressed = True
        break
    if not addressed:
        return 0
    words = 0
    for insn in insns:
        for op in insn.operands:
            if op.type != OP_MEM or not op.mem.base:
                continue
            if reg_name(op.mem.base) != "ebp" or op.mem.disp < 8:
                continue
            if op.mem.index:
                continue
            size = op.size if op.size else 4
            if size > 8:
                continue
            words = max(words, (op.mem.disp - 8 + size + 3) // 4)
            d.args.setdefault(op.mem.disp, size)
        if insn.mnemonic == "lea" and len(insn.operands) > 1:
            op = insn.operands[1]
            if (op.type == OP_MEM and op.mem.base
                    and reg_name(op.mem.base) == "ebp" and op.mem.disp >= 8
                    and not op.mem.index):
                words = max(words, (op.mem.disp - 8 + 4 + 3) // 4)
                d.args.setdefault(op.mem.disp, 4)
    return max(words, 1)


def ebp_write(insn, md):
    """The instruction's own write to EBP, or None.

    `push ebp`/`pop ebp` are the save and its restore, `cmp`/`test`/`push` only read it, and
    `mov ebp, esp` is the frame prologue: none of them makes EBP a value.
    """
    ops = insn.operands
    if not ops or ops[0].type != 1 or md.reg_name(ops[0].reg) != "ebp":
        return None
    if insn.mnemonic in ("push", "pop", "cmp", "test"):
        return None
    if insn.mnemonic == "mov" and len(ops) > 1 and ops[1].type == 1 \
            and md.reg_name(ops[1].reg) == "esp":
        return None
    return insn


def ebp_write_why(insn, md):
    """Why this write to EBP has no value-model line, or "" when it has one."""
    tag = f"{insn.address:06X}"
    ops = insn.operands
    text = insn.op_str
    src = ops[1] if len(ops) > 1 else None
    if insn.mnemonic == "mov" and src is not None:
        if src.type == 1:
            name = md.reg_name(src.reg)
            if name == "esp":
                return (f"`mov ebp, esp` at {tag} opens a second frame, which this draft "
                        f"keeps as C++ locals, not as a guest block")
            return ""
        if src.type == OP_MEM:
            base = md.reg_name(src.mem.base) if src.mem.base else ""
            index = md.reg_name(src.mem.index) if src.mem.index else ""
            if base in ("esp", "ebp") or index in ("esp", "ebp"):
                return (f"`{insn.mnemonic} {insn.op_str}` at {tag} loads a value off the stack, so the "
                        f"pointer it holds is the caller's, not a guest object")
            return ""
        return ""
    if insn.mnemonic == "lea" and src is not None and src.type == OP_MEM:
        base = md.reg_name(src.mem.base) if src.mem.base else ""
        index = md.reg_name(src.mem.index) if src.mem.index else ""
        if base == "esp" or index == "esp":
            return (f"`{insn.mnemonic} {insn.op_str}` at {tag} makes EBP a pointer into the stack frame "
                    f"(`lea ebp,[esp - 0x74]` is the prologue form), which needs the frame "
                    f"block, not a value")
        if base == "ebp" or index == "ebp":
            return (f"`{insn.mnemonic} {insn.op_str}` at {tag} derives the new EBP from the old one, which "
                    f"is the caller's frame pointer there")
        return ""
    if insn.mnemonic in ("add", "sub") and src is not None and src.type == OP_IMM:
        return ""
    if insn.mnemonic in ("inc", "dec") and len(ops) == 1:
        return ""
    if insn.mnemonic in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "sal",
                         "neg", "not"):
        return ""
    return (f"`{insn.mnemonic} {text}` at {tag} writes EBP in a way this draft has no value "
            f"line for")


def ebp_plan(insns, md):
    """Is EBP a plain value register in this body? -> (ok, why)

    A body that writes EBP (`mov ebp, ecx`, `lea ebp, [esi + 0xc]`, `mov ebp, [esp + 0x10]`,
    `0x0033b60b`) has no frame pointer any more: its `[ebp - n]` and `[ebp + n]` are fields of
    the object EBP holds, which is the `guest::ref<T>(base + disp)` the drafter already emits
    for `ebx`/`esi`/`edi`. Naming them `v_XX` locals and `argN` parameters -- what the frame
    model does -- is a wrong line with no TODO on it (`0x00159a98` read the return address as
    `arg30`), so the model is all or nothing: every write to EBP has to be a value the draft
    can name, nothing may read EBP as a frame pointer before the first write, and nothing may
    read it after `pop ebp` puts the caller's frame pointer back.
    """
    wrote = False
    restored = False
    for insn in insns:
        for op in insn.operands:
            if op.type != OP_MEM or not op.mem.base:
                continue
            base = md.reg_name(op.mem.base)
            index = md.reg_name(op.mem.index) if op.mem.index else ""
            if base != "ebp" and index != "ebp":
                continue
            if not wrote:
                return False, (f"`{insn.mnemonic} {insn.op_str}` at {insn.address:06X} reads "
                               f"EBP before the body rewrites it, so EBP is the frame pointer "
                               f"there")
            if restored:
                return False, (f"`{insn.mnemonic} {insn.op_str}` at {insn.address:06X} reads "
                               f"EBP after `pop ebp` restored the caller's frame pointer")
        if insn.mnemonic == "pop" and insn.op_str.replace(" ", "") == "ebp":
            restored = True
            continue
        if insn.mnemonic == "mov" and insn.op_str.replace(" ", "") == "ebp,esp" and wrote:
            return False, (f"`mov ebp, esp` at {insn.address:06X} re-points EBP at the stack "
                           f"after it had already become a value: the frame comes back")
        write = ebp_write(insn, md)
        if write is None:
            continue
        why = ebp_write_why(write, md)
        if why:
            return False, why
        wrote = True
    return (True, "") if wrote else (False, "")


REG_PARENT = {**{r: r for r in REGS}, "ebp": "ebp", "esp": "esp", "al": "eax", "ah": "eax",
              "ax": "eax", "bl": "ebx", "bh": "ebx", "bx": "ebx", "cl": "ecx", "ch": "ecx",
              "cx": "ecx", "dl": "edx", "dh": "edx", "dx": "edx", "si": "esi", "di": "edi",
              "bp": "ebp", "sp": "esp"}


def parent_reg(name):
    return REG_PARENT.get(name, name)


def pushed_regs(text):
    """Every 32-bit register an operand text names, sub-registers widened to their parent."""
    return {REG_PARENT[n] for n in re.findall(r"\b[a-z]{2,4}\b", text) if n in REG_PARENT}


def bracket(text):
    """The `[...]` of an operand text: `dword ptr [ecx + 0x18]` -> `[ecx + 0x18]`."""
    start = text.find("[")
    end = text.find("]", start)
    return text[start:end + 1] if start >= 0 and end > start else ""


# Instructions whose first operand is not written: compares, stores to the stack, string
# moves, and the ones whose write this function spells out separately (`mul`, `cdq`).
NO_DEST_WRITE = {"cmp", "test", "push", "call", "jmp", "ret", "retn", "nop", "int3", "hlt",
                 "cld", "std", "leave", "scasb", "scasd", "scasw", "movsb", "movsd", "movsw",
                 "lodsb", "lodsd", "lodsw", "stosb", "stosd", "stosw", "cmpsb", "cmpsd",
                 "cmpsw", "bt", "out", "in"}


def insn_writes(insn, md):
    """The 32-bit registers this instruction overwrites."""
    ops = insn.operands
    mnemonic = insn.mnemonic
    out = set()
    half = mnemonic in ("mul", "div") or (mnemonic in ("imul", "idiv") and len(ops) < 2)
    if half:
        out |= {"eax", "edx"}                      # EDX:EAX is one register pair there
    if mnemonic in ("cdq", "cwd"):
        out.add("edx")
    if mnemonic.startswith("j") or mnemonic in NO_DEST_WRITE:
        return out
    if ops and ops[0].type == 1 and not (half and len(ops) == 1):
        out.add(parent_reg(md.reg_name(ops[0].reg)))
    if mnemonic in ("xchg", "xadd") and len(ops) > 1 and ops[1].type == 1:
        out.add(parent_reg(md.reg_name(ops[1].reg)))
    return out


MEM_NO_WRITE = NO_DEST_WRITE | {"cmp", "test", "bt", "imul", "mul", "div", "idiv", "cdq",
                                "cwd", "pusha", "pushad"}


def push_capture(insns, md):
    """The `push`es whose word has to be bound where it is pushed -> {address}.

    A `push` only grows the `d.pushed` list; the value is rendered at the *call*, so a
    register (or a slot) the body rewrites in between is handed over at its late value:
    `push eax; mov eax,[ecx+0x18]; push eax; call` passed the second load twice
    (`0x0017a40e`, and 1270 more bodies with no TODO on them). The dword on the stack is the
    value at the `push`, so it needs a temp there -- but only where the text can go stale: a
    constant, a register nobody touches before the word leaves the stack, or a word that is
    never consumed at all (the ECX home slot a `push ecx` reserves for the debugger, which
    `0x0039efd9` initialises through `[ebp - 4]` and `leave` throws away) renders the same
    either way and keeps today's line.
    """
    addrs = set()
    for i, insn in enumerate(insns):
        if insn.mnemonic != "push" or not insn.operands:
            continue
        op = insn.operands[0]
        if op.type == OP_IMM:
            continue                               # a constant: the same value at the call
        regs = pushed_regs(insn.op_str)
        space = bracket(insn.op_str) if op.type == OP_MEM else ""
        if not regs and not space:
            continue
        depth = 1                                 # words above this one on the stack
        wrote = False
        seen_call = False
        for later in insns[i + 1:]:
            nxt = later.mnemonic
            ops = later.operands
            if nxt == "push":
                depth += 1                        # a word above, not this one
                continue
            if nxt.startswith("ret") or nxt in ("leave",):
                break                             # `leave` drops the frame: never consumed
            if nxt == "call":
                seen_call = True
                if depth >= 1 and wrote:
                    addrs.add(insn.address)       # delivered to this call as an argument
                    break
                if depth >= 1 and regs & {"eax", "ecx", "edx"}:
                    # A call between the push and the word's consumer clobbers the volatile
                    # register the word names: `push eax; call 0x1a5700; mov ecx,eax;
                    # call 0x1a4e10` (0x001a8c80) passed the helper's return value where the
                    # original passed the pushed word. A word this call itself takes as an
                    # argument is read before the clobber; only a word the call leaves on
                    # the stack below its own arguments needs the binding at the push.
                    target = ops[0].imm & 0xFFFFFFFF \
                        if ops and ops[0].type == OP_IMM else None
                    written = None
                    leaves = False
                    if target is not None:
                        tm = classify_abi(A.guest_abi(target))
                        if tm is not None and tm["kind"] != "unsupported":
                            written = abi_need(tm)
                            # A cdecl callee pops nothing, so every pending word stays on
                            # the stack after it returns and a later call (or pop) can read
                            # the word again. Its volatile register is clobbered by this
                            # very call, so the word has to be bound at the push even when
                            # this call itself consumes it as an argument (`0x00150ac0`:
                            # `push edx; call vsprintf; push eax; call fmt` reused the
                            # stale stack word as the second call's argument).
                            leaves = tm["kind"] == "cdecl" and (tm.get("pops") or 0) == 0
                    if written is None or depth > written or leaves:
                        addrs.add(insn.address)
                        break
                continue
            if nxt == "pop":
                depth -= 1
                if depth <= 0:
                    if wrote or (seen_call and regs & {"eax", "ecx", "edx"}):
                        # the pop loads the pushed word itself; a call between push and
                        # pop clobbers the volatile registers it names, so the word must
                        # be bound at the push (`push eax; call …; neg al; pop ecx`)
                        addrs.add(insn.address)
                    break
                continue
            if nxt in ("add", "sub") and ops and ops[0].type == 1 \
                    and md.reg_name(ops[0].reg) == "esp" and len(ops) > 1 \
                    and ops[1].type == OP_IMM:
                step = (ops[1].imm & 0xFFFFFFFF) // 4
                if nxt == "sub":
                    depth += step
                else:
                    depth -= step
                    if depth <= 0:
                        if wrote:
                            addrs.add(insn.address)
                        break
                continue
            if nxt in ("add", "sub") and ops and ops[0].type == 1 \
                    and md.reg_name(ops[0].reg) == "esp":
                break                             # `add esp,ecx`: the depth is a value
            if nxt == "mov" and ops and ops[0].type == 1 \
                    and md.reg_name(ops[0].reg) == "esp":
                break                             # `mov esp,ebp` drops the frame: never used
            if regs & insn_writes(later, md):
                wrote = True
            elif space and ops and ops[0].type == OP_MEM and bracket(later.op_str) == space \
                    and nxt not in MEM_NO_WRITE and not nxt.startswith("j"):
                wrote = True
    return addrs


def eax_return_mask(insns, md):
    """Bits of EAX this body itself writes on every path reaching `ret`.

    A body that only writes AL (`xor al,al`, `mov al,[ecx+2]`, `sete al`) leaves
    the upper 24 bits as caller residue, and a body that never touches EAX (a
    void update such as `inc byte [ecx+0x29]`) defines none of its return
    register: the original's upper bytes are whatever the previous call left
    behind (EV-0372, EV-9835). A full-width write defines all 32 bits. The mask
    is the intersection of the per-`ret` defined-bit masks over the CFG;
    0xFFFFFFFF when the body has no `ret` of its own (a tail jump).
    """
    if not insns:
        return 0
    by_addr = {i.address: i for i in insns}

    def is_ret(insn):
        return insn.mnemonic.startswith("ret")

    def succs(insn):
        m = insn.mnemonic
        nxt = insn.address + insn.size
        if is_ret(insn):
            return ()
        ops = insn.operands
        if m.startswith("jmp"):
            if ops and ops[0].type == 2:
                t = ops[0].imm & 0xFFFFFFFF
                return (t,) if t in by_addr else ()
            return ()
        out = []
        if ops and ops[0].type == 2 and (m.startswith("j") or m.startswith("loop")):
            t = ops[0].imm & 0xFFFFFFFF
            if t in by_addr:
                out.append(t)
        if nxt in by_addr:
            out.append(nxt)
        return tuple(out)

    def transfer(insn, mask):
        m = insn.mnemonic
        if m in ("cdq", "cwd"):
            return mask                           # writes EDX only
        if m == "cwde":
            return 0xFFFFFFFF
        if m == "cbw":
            return (mask & 0xFFFF0000) | 0xFFFF
        _, writes = insn.regs_access()
        names = {md.reg_name(r) for r in writes}
        if "eax" in names:
            return 0xFFFFFFFF
        if "ax" in names:
            return (mask & 0xFFFF0000) | 0xFFFF
        if "al" in names:
            return (mask & 0xFFFFFF00) | 0xFF
        if "ah" in names:
            return (mask & 0xFFFF00FF) | 0xFF00
        return mask

    states = {insns[0].address: 0}
    changed = True
    while changed:
        changed = False
        for insn in insns:
            cur = states.get(insn.address)
            if cur is None:
                continue
            out = transfer(insn, cur)
            for nxt in succs(insn):
                old = states.get(nxt)
                new = out if old is None else (old & out)
                if old is None or new != old:
                    states[nxt] = new
                    changed = True
    masks = [states[i.address] for i in insns
             if is_ret(i) and states.get(i.address) is not None]
    if not masks:
        return 0xFFFFFFFF
    result = 0xFFFFFFFF
    for m in masks:
        result &= m
    return result


def draft(va, cap=None):
    cap = cap or A.disassembler()
    if not cap:
        raise SystemExit("[draftbody] capstone is required: pip install capstone")
    md = cap[0]
    row = A.function_row(va)
    d = Draft(va)
    d.size = int(row["size_bytes"]) if row else None
    img = A.guest_image()
    recorded_body = bytes(img.read_va(va, d.size or 400))
    raw = recorded_body
    insns = list(md.disasm(raw, va))
    if not insns:
        raise SystemExit(f"[draftbody] {va:#010x} does not decode")
    d.raw_abi = A.guest_abi(va)
    # The legacy census can stop a function at a call believed never to return.  When the CFG
    # walk proved an epilogue past the recorded size, adopt that extent only if the
    # reachable instruction map matches a straight decode of those exact bytes and the
    # extended body really ends in an epilogue.  Int3/__break and unresolved tails have no
    # ABI model and are never expanded.
    if d.size and d.raw_abi:
        cfg_end = int(d.raw_abi.get("body_end") or 0)
        reach_addrs = tuple(d.raw_abi.get("reach_addrs") or ())
        if cfg_end > va + d.size and (
                cycle.epilogue_missing(recorded_body, va)
                or not any(a in function_sizes() for a in reach_addrs if a >= va + d.size)):
            ext = bytes(img.read_va(va, cfg_end - va))
            ext_insns = list(md.disasm(ext, va))
            reach_set = set(reach_addrs)
            # Dead alignment padding (e.g. `lea ecx,[ecx]` after an unconditional jump)
            # decodes linearly but is not part of the CFG. Keep only instructions the CFG
            # reached, and require the straight decode to land on every one of them at the
            # same address; otherwise this is not the extended body.
            reach_insns = [insn for insn in ext_insns if insn.address in reach_set]
            h = 2166136261
            for insn in reach_insns:
                h = ((h ^ insn.address) * 16777619) & 0xFFFFFFFF
            if reach_insns \
                    and tuple(insn.address for insn in reach_insns) == reach_addrs \
                    and len(reach_insns) == d.raw_abi.get("reach_count") \
                    and h == d.raw_abi.get("reach_hash") \
                    and reach_insns[-1].address + reach_insns[-1].size == cfg_end \
                    and not cycle.epilogue_missing(ext, va):
                recorded_body = ext
                raw = ext
                insns = reach_insns
                d.size = cfg_end - va
    d.model = classify_abi(d.raw_abi)
    if d.model is not None:
        d.words = d.model.get("pops")
        d.ecx_live = bool(d.model.get("ecx"))
        d.edx_in = bool(d.model.get("edx"))
        d.incoming_extra = tuple(r for r in ("eax", "ebx", "esi", "edi", "ebp")
                                 if d.model.get(r))
        d.stack_args = d.model.get("stack_args")
        if d.model["kind"] == "unsupported":
            d.todo(f"ABI: {d.model['reason']}")
    else:
        shape = A.guest_self_shape(va)
        if shape is not None:
            d.words, d.ecx_live = shape
        else:
            words = A.entry_epilogue(va)
            d.words = words[0] if words else None
            d.ecx_live = self_in_ecx(insns, md)
    d.end = va + d.size if d.size else None
    d.capture = push_capture(insns, md)
    d.frame_va, d.frame_span, d.frame_why = frame_plan(insns, md)
    if d.frame_why.startswith("EBP is rewritten"):
        d.ebp_written = True
        # EBP is not the frame pointer there. Before refusing the whole body, ask whether it
        # is a value register instead: `[ebp - n]` are then object fields and EBP is a local.
        d.ebp_value, why = ebp_plan(insns, md)
        if d.ebp_value:
            d.ebp_written = False
        d.frame_why = "" if d.ebp_value else (why or d.frame_why)
    if not d.ebp_value and not d.ebp_written:
        d.arg_block_words = arg_block_plan(insns, md, d)
        d.arg_block = d.arg_block_words > 0
    d.insns = insns
    d.ret_mask = eax_return_mask(insns, md)
    d.addr_map = {insn.address: insn for insn in insns}
    d.local_pushes = leading_local_pushes(insns)
    # The legacy census ends a body at a call it believes cannot return, so the recorded size can stop
    # before the epilogue: `0x00352710` is `vector<T>::_Xlength()`, 101 B that finish on the
    # call into the C++ raise wrapper. The words it pops and the ECX it takes are past
    # `va + size`, so the ABI is not in the bytes and no draft may claim one.
    # The test reads the whole recorded body, never the preview slice above: `min(size, 512)`
    # cuts the `ret` off every body larger than 512 B, so the preview would report about 200
    # bodies that do end in an epilogue (measured: 260 flagged against 42 on the full size).
    body = raw if (d.size or 0) <= len(raw) else bytes(A.guest_image().read_va(va, d.size))
    d.no_epilogue = bool(cycle.epilogue_missing(body, va))
    if d.no_epilogue:
        d.todo(f"no epilogue inside the recorded {d.size} B: the listing stops on a call that "
               f"does not return, so the frame this body pops is past {va + (d.size or 0):#010x} "
               f"and the ABI below is invented (AGENTS.md §7.4).")
    adapters = {target: (pops, ecx) for target, pops, ecx in A.call_adapters(raw, va, cap)}
    dr = Drafter(cap)
    for insn in insns:
        d.listing.append(f"{insn.address:06X}  {insn.mnemonic} {insn.op_str}".rstrip())
        d.enter_block(insn, f"{insn.address:06X}")
        d.can_fallthrough = True
        render(d, dr, insn, adapters)
        if insn.mnemonic in ("jmp", "ret", "int3", "ud2", "hlt"):
            d.can_fallthrough = False
            d.linear_reachable = False
        # An unconditional tail branch ends one path, not the listing: the blocks laid out
        # after it (the epilogue a conditional branch targets, for instance) still belong to
        # the body and must be rendered or their labels dangle.
    return d


def leading_local_pushes(insns):
    """Addresses of repeated prologue `push ecx` words that reserve stack locals.

    The leading `push ecx` is the ECX home slot handled by `homeslot_*`. When more
    `push ecx` instructions follow it while the frame is still being set up, those words
    lie below the saved registers and cannot become call arguments: the compiler is using
    `push ecx` as a compact `sub esp,4`. They stay stack slots read through EBP and dropped
    by `leave`/epilogue `pop ecx` (`0x158e6a`). MSVC may initialise one of those slots
    between the reservations and the callee-save pushes (`and dword ptr [ebp-4],0` in
    `0x3b8be1`), so the reservation run is defined by the repeated leading `push ecx`
    itself, not by an immediately following save push.
    """
    i = 0
    while i < len(insns):
        insn = insns[i]
        text = insn.op_str.replace(" ", "")
        if (insn.mnemonic == "push" and text == "ebp") or \
                (insn.mnemonic == "mov" and text == "ebp,esp"):
            i += 1
            continue
        break
    pushes = []
    while i < len(insns) and insns[i].mnemonic == "push" \
            and insns[i].op_str.replace(" ", "") == "ecx":
        pushes.append(insns[i].address)
        i += 1
    if len(pushes) >= 2:
        return set(pushes[1:])
    return set()


def render(d, dr, insn, adapters):
    md = dr.md
    mnemonic = insn.mnemonic
    ops = insn.operands
    tag = f"{insn.address:06X}"
    text = insn.op_str.replace(" ", "")

    if mnemonic == "nop":
        return
    if mnemonic in ("int3", "ud2", "hlt"):
        # A guest trap is a real instruction, not padding that falls through to the next
        # statement: the draft emits the host trap and tells the compiler the path never
        # continues (no fabricated return, and no C4715 for the dead branch).
        if mnemonic == "int3":
            d.line("__debugbreak();", tag)
        elif mnemonic == "ud2":
            d.line("__ud2();", tag)
        else:
            d.line("__debugbreak();  // hlt: privileged halt", tag)
        d.line("__assume(0);", tag)
        return
    if mnemonic in ("cld", "std"):
        # The direction flag decides the sign of a `movs`/`stos` pointer step, and these two
        # are its only writers: it is clear at entry, so the state is always known.
        d.df = mnemonic == "std"
        return
    if mnemonic in ("leave", "pusha", "popa") or (
            mnemonic == "lea" and text.startswith("esp,") and text != "esp,[esp]"):
        d.esp = None                               # ESP no longer follows its entry value
        return
    if mnemonic == "lea" and text == "esp,[esp]":
        return                                     # 7-byte alignment NOP, ESP is unchanged
    if mnemonic == "push":
        pre_push_esp = d.esp
        if text != "ebp":
            d.esp = None if d.esp is None else d.esp - 4
        if text == "ebp":
            return
        if text in SAVED_REGS and text not in d.saves and text not in d.saves_restored:
            # Only the first push of a callee-saved register is the frame's own save: a
            # second push of a register that is still saved is an outgoing argument, which
            # is what `push esi; push esi; call` in a thiscall body does. A register whose
            # save a `pop` on another return path already closed was also saved by this
            # frame; a later `push esi` on the surviving path is an argument (`0x18273`).
            d.saves.append(text)
            return
        if text == "ecx" and not d.homeslot_seen and not d.pushed and d.argbase is None \
            and not d.lines:
            # The ECX home slot: the first push of the body, before any work, spills `this`
            # into `[ebp-4]` (MSVC thiscall allocates it even when ECX is overwritten later).
            # It is never an argument to a later call (`0x0039ecee` pushes it, then pushes four
            # real words and calls a thiscall4 callee); the matching `pop ecx` closes it
            # (`0x0036fce0` pushes, spills into `[esp]`, pops). A later `push ecx` after work
            # has begun is an argument (`0x002df400` advances ECX and pushes the result).
            d.homeslot_seen = True
            d.homeslot_open = True
            d.homeslot_pending = (tag, len(d.lines),
                                  0x8000 - d.esp if d.esp is not None else None)
            return
        if insn.address in d.local_pushes:
            # MSVC reserves extra 4-byte locals in the prologue with repeated `push ecx`
            # before the callee-saved registers. Those words sit below the saves, so no call
            # can consume them as arguments: `0x158e6a` writes `[ebp-8]` and `[ebp-4]` and
            # closes both with `leave`. Counting them as pending arguments shifted every later
            # call and hid the epilogue's callee-saved pops.
            return
        # x86 `push [esp + k]` reads its operand before ESP is decremented. The tracked
        # top is already post-push here, so evaluate the memory operand at the pre-push
        # ESP and then restore the delta for the emitted instruction.
        post_push_esp = d.esp
        d.esp = pre_push_esp
        value = dr.read(d, insn, 0)
        d.esp = post_push_esp
        if value is not None and insn.address in d.capture:
            # The dword on the stack is the value *here*: the body rewrites what this text
            # names before the word leaves the stack, so passing the text at the `call` would
            # pass the later value (`0x0017a40e` pushed two loads and called with one twice).
            name = f"pushed_{len(d.push_temps) + 1}"
            d.push_temps.append(name)
            d.line(f"{name} = {value};", tag)
            value = name
        if d.argbase is None:
            d.argbase = len(d.pushed)              # this push opens a new argument run
        d.pushed.append(None if value is None else value)
        return
    if mnemonic == "pop":
        d.esp = None if d.esp is None else d.esp + 4
        if text == "ebp":
            return
        if not d.pushed and d.saves and d.saves[-1] == text:
            d.saves.pop()
            d.saves_restored.add(text)
            return
        if not d.pushed and text in d.saves:
            d.saves.remove(text)                   # restored out of LIFO order, still its own
            return
        if not d.pushed and text in SAVED_REGS and text in d.saves_restored:
            # The two `pop esi` of a body that returns on two paths: the first one already
            # closed the save, the second belongs to the other branch of the same join.
            return
        if d.homeslot_open and text == "ecx" and not d.pushed:
            # The matching pop of the ECX home slot: it restores the caller's ECX, which the
            # draft does not model as a value, so there is no line and no TODO.
            d.homeslot_open = False
            d.homeslot_pending = None
            return
        if not d.pushed:
            d.todo(f"pop at {tag} takes a word from the caller's stack", tag)
            return
        # A `pop` of a callee-saved register while an outgoing word is still pending takes
        # that word from the stack, not the frame slot below it: `push 3; pop edi` is a load
        # into EDI (0x00167ff0) and leaves the prologue's saved EDI on the stack. The same
        # applies when the frame's own save/restore already closed and the body is cleaning
        # up a word it pushed itself (e.g. `push esi; call __thiscall; pop esi` where the
        # push never entered `saves` because the register was already saved). The value is
        # that pushed word; load it.
        if text in SAVED_REGS:
            value = d.pushed.pop()
            if d.argbase is not None and d.argbase >= len(d.pushed):
                d.argbase = None
            if value is None:
                d.todo(f"pop {insn.op_str} at {tag}: source not modelled", tag)
                return
            line = dr.write(d, insn, value)
            if line is None:
                d.todo(f"pop {insn.op_str} at {tag}: destination not modelled", tag)
            else:
                d.line(line, tag)
            return

        # The word this `pop` takes is the last one a `push` put there, and it lands in the
        # register: `push 0x10; pop ecx` is the body's own way to load ECX (`0x0038497c`),
        # and leaving the register unwritten dropped the count of every `rep stosd`.
        #
        # A word *below* the pending argument run was left by a call whose callee popped
        # nothing (`__cdecl`): it is still on the stack and this `pop` is the body cleaning
        # it up (`push 0; push 0; call; pop ecx; pop ecx` at 0x0017cab3). The draft kept the
        # list, so the pop is a register load -- but the value is the text it had at the
        # `push`, so a word that names a register the call clobbered cannot be reused.
        orphan = d.argbase is None or len(d.pushed) - 1 < d.argbase
        value = d.pushed.pop()
        if d.argbase is not None and d.argbase >= len(d.pushed):
            d.argbase = None
        if value is None:
            d.todo(f"pop {insn.op_str} at {tag}: source not modelled", tag)
            return
        if orphan:
            # A captured word (`pushed_N`) was bound at the push, so the call cannot stale
            # it: `push eax; call …; pop ecx` where the push was captured (`0x002f7db0`).
            stale = [] if re.search(r"\bpushed_\d+\b", value or "") else \
                [r for r in ("eax", "ecx", "edx") if re.search(rf"\b{r}\b", value)]
            if stale:
                d.todo(f"pop {insn.op_str} at {tag}: the word was pushed before the call at "
                       f"{d.last_call or '?'}, which clobbers {'/'.join(r.upper() for r in stale)}",
                       tag)
                return
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"pop {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        return
    if mnemonic in ("add", "sub") and text.startswith("esp,"):
        # The caller cleaning up its own argument words (`call` pops nothing) is the other way
        # a pushed word leaves the stack, and the list has to follow it or every cdecl call
        # with `add esp, 8` looks like an argument the body forgot to consume.
        if mnemonic == "add" and len(ops) > 1 and ops[1].type == dr.op_imm:
            words = (ops[1].imm & 0xFFFFFFFF) // 4
            if words:
                d.pushed = d.pushed[:max(len(d.pushed) - words, 0)]
                if d.argbase is not None and d.argbase >= len(d.pushed):
                    d.argbase = None
            if d.esp is not None:
                d.esp += words * 4
        elif mnemonic == "sub" and len(ops) > 1 and ops[1].type == dr.op_imm:
            if d.esp is not None:
                d.esp -= (ops[1].imm & 0xFFFFFFFF)
        else:
            d.esp = None                           # `add esp,ecx`: the pointer is a value
        return                                     # this side's own pop, modelled by the call
    if mnemonic == "mov" and text == "ebp,esp":
        return
    if mnemonic == "mov" and text == "esp,ebp":
        d.esp = None
        return
    if mnemonic in ("cmp", "test"):
        left = dr.read(d, insn, 0)
        right = dr.read(d, insn, 1)
        if left is None or right is None:
            d.flag = None
            d.flag_float = False
            d.todo(f"{mnemonic} at {tag} over an operand the drafter cannot model", tag)
        else:
            width = getattr(ops[0], "size", 4) or 4
            left = mask_width(left, width)
            right = mask_width(right, width)
            same = left == right
            d.flag_float = False
            if mnemonic == "cmp":
                lt = d.flag_temp(left, tag)
                rt = d.flag_temp(right, tag)
                d.flag = (lt, rt)
                d.flag_size = width
                d.flag_value = f"({lt} - {rt})"    # SF is the sign of the difference
            elif same:
                lt = d.flag_temp(left, tag)
                d.flag = (lt, "0u")             # `test eax,eax` asks whether EAX is zero
                d.flag_size = width
                d.flag_value = lt
            else:
                both = d.flag_temp(f"({left} & {right})", tag)
                d.flag = (both, "0u")
                d.flag_size = width
                d.flag_value = both
        return
    if mnemonic == "jmp":
        target = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == dr.op_imm else None
        if target is None:
            d.todo(f"indirect jump at {tag}: the stand needs an RWX page", tag)
        elif d.end is not None and not (d.va <= target < d.end):
            branch_out(d, dr, insn, adapters, tag)
        else:
            after = branch_pop_target(d, dr, target, tag) if d.pushed else None
            if after is not None:
                target = after
            elif d.pushed:
                d.todo(f"jmp at {tag}: {len(d.pushed)} pushed word(s) cross the branch to "
                       f"{target:#010x}", tag)
            d.record_edge(target)
            d.line(f"goto {d.label(target)};", tag)
            leaves(d, target, tag)
        return
    if mnemonic in JCC or mnemonic in ("js", "jns"):
        target = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == dr.op_imm else None
        if target is not None and d.flag is not None and d.flag_narrow \
                and mnemonic not in NARROW_JCC:
            d.todo(f"{mnemonic} at {tag}: the carry/overflow flag after arithmetic is not "
                   "modelled", tag)
            if d.end is None or d.va <= target < d.end:
                d.line(f"// if (/* flags */) goto {d.label(target)};", tag)
            d.flag = None
            return
        if target is None or d.flag is None:
            d.todo(f"{mnemonic} at {tag}: the flags are older than the last compare", tag)
            if target is not None and (d.end is None or d.va <= target < d.end):
                d.line(f"// if (/* flags */) goto {d.label(target)};", tag)
            d.flag = None
            return
        left, right = d.flag
        if d.flag_float:
            template = FJCC.get(mnemonic)
            if template is None:
                d.todo(f"{mnemonic} at {tag}: a float compare has no ordered form for it", tag)
                d.flag = None
                d.flag_float = False
                return
            condition = template.format(a=left, b=right)
            d.record_edge(target)
            if not conditional_tail_call(d, target, condition, tag):
                if d.end is None or d.va <= target < d.end:
                    d.line(f"if ({condition}) goto {d.label(target)};", tag)
                leaves(d, target, tag)
            d.flag = None
            d.flag_float = False
            return
        if mnemonic in ("js", "jns"):
            # SF is the sign of the value the flags came from, not of the left operand: after
            # `test eax,eax` that is EAX, after `cmp a,b` it is `a - b`, and after arithmetic
            # it is the stored result. `flag_value` carries whichever it is.
            value = d.flag_value if d.flag_value is not None else left
            sign = "< 0" if mnemonic == "js" else ">= 0"
            condition = f"({signed_width(value, d.flag_size)} {sign})"
        else:
            if mnemonic in SIGNED:
                left = signed_width(left, d.flag_size)
                right = signed_width(right, d.flag_size)
            condition = f"({left} {JCC[mnemonic]} {right})"
        d.record_edge(target)
        if not conditional_tail_call(d, target, condition, tag):
            if d.end is None or d.va <= target < d.end:
                d.line(f"if {condition} goto {d.label(target)};", tag)
            leaves(d, target, tag)
        d.flag = None
        return
    if mnemonic in ("jecxz", "jcxz", "loop", "loope", "loopne"):
        d.todo(f"{mnemonic} at {tag}: the count register is not modelled", tag)
        return
    if mnemonic == "ret":
        d.regs.add("eax")                          # every one of these returns in EAX
        d.line("return eax;", tag)
        # Only the words of a push run the body never handed to a call are unconsumed: the
        # ones a `__cdecl` callee left behind sit under them and are the caller's to clean.
        pending = len(d.pushed) - (d.argbase if d.argbase is not None else len(d.pushed))
        if d.words is not None and pending > d.words:
            d.todo(f"{pending - d.words} pushed word(s) are never consumed before {tag}", tag)
        return
    if mnemonic == "call":
        call(d, dr, insn, adapters, tag)
        return
    if mnemonic in ("mov", "movzx", "movsx", "movsxd"):
        value = dr.read(d, insn, 1)
        if value is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: source not modelled", tag)
            return
        want, got = insn.operands[0].size, insn.operands[1].size
        if want > got and mnemonic == "movzx":
            value = f"static_cast<uint32_t>(static_cast<uint{got * 8}_t>({value}))"
        elif want > got and mnemonic in ("movsx", "movsxd"):
            value = f"static_cast<uint32_t>(static_cast<int32_t>(static_cast<int{got * 8}_t>({value})))"
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        if mnemonic == "mov" and value == "0u" and ops[0].type == 1:
            d.zero.add(dr.name(insn, 0))
        return
    if mnemonic == "lea":
        dst = insn.op_str.split(",")[0].strip()
        src = insn.op_str.split(",", 1)[1].strip()
        if src.startswith("["):
            src = src[1:-1]
        address = dr.address(d, insn, 1)
        if address is None:
            d.todo(f"lea {dst},[{src}] at {tag}: {lea_refusal(d, dr, insn)}", tag)
        else:
            line = dr.write(d, insn, address)
            if line is None:
                d.todo(f"lea {dst},[{src}] at {tag}: destination not modelled", tag)
            else:
                d.line(line, tag)
        return
    if mnemonic in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "sal",
                    "inc", "dec", "neg", "not"):
        left = dr.read(d, insn, 0)
        if left is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
            d.flag = None
            return
        right = dr.read(d, insn, 1) if len(ops) > 1 else "1u"
        if right is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: source not modelled", tag)
            d.flag = None
            return
        if mnemonic == "inc":
            value = f"{left} + 1u"
        elif mnemonic == "dec":
            value = f"{left} - 1u"
        elif mnemonic == "neg":
            value = f"0u - {left}"
        elif mnemonic == "not":
            value = f"~{left}"
        elif mnemonic in ("add", "sub", "and", "or", "xor"):
            if mnemonic == "xor" and left == right:
                value = "0u"                          # the compiler's own zeroing idiom
            else:
                op = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}[mnemonic]
                value = f"{left} {op} {right}"
        else:
            shift = "<<" if mnemonic in ("shl", "sal") else ">>"
            if mnemonic == "sar":
                # Arithmetic shift keeps the sign bit of the destination width; the draft's
                # values are uint32_t, so shift through the signed type of that width or
                # `sar edx,0x1f` becomes a logical shift (`0x33f4c0` sign-extends EDX here).
                signed = {1: "int8_t", 2: "int16_t", 4: "int32_t"}.get(getattr(ops[0], "size", 4))
                if signed is None:
                    value = f"{left} >> ({right} & 0x1Fu)"
                else:
                    value = (f"static_cast<uint32_t>(static_cast<{signed}>({left})"
                             f" >> ({right} & 0x1Fu))")
            else:
                value = f"{left} {shift} ({right} & 0x1Fu)"
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
            d.flag = None
        else:
            d.line(line, tag)
            if mnemonic in ("sub", "xor") and left == right and ops[0].type == 1:
                d.zero.add(dr.name(insn, 0))       # `xor edx,edx` and `sub edx,edx`
            if mnemonic in ("add", "sub", "and", "or", "xor", "inc", "dec", "neg") \
                    and getattr(ops[0], "size", 4) == 4:
                d.narrow(left, tag)                # ZF and SF are the stored result's own
                if mnemonic == "neg":
                    d._flag = (d.flag_value, "0u")
                    d._flag_narrow = True
            elif mnemonic == "neg":
                # A byte `neg al` before `sbb eax,eax` (`0x002f7db0`): CF is (low byte != 0).
                if getattr(ops[0], "size", 4) == 1:
                    d.narrow(f"({left} & 0xFFu)", tag, size=1)
                else:
                    d.flag = None
            elif mnemonic != "not":                # `not` leaves the flags alone
                d.flag = None
        return
    if mnemonic in SETCC:
        if mnemonic in ("sets", "setns") and not d.flag_narrow:
            d.todo(f"{mnemonic} at {tag}: the sign flag of a compare is not modelled", tag)
            return
        if d.flag_narrow and mnemonic not in NARROW_SETCC:
            d.todo(f"{mnemonic} at {tag}: the carry flag after arithmetic is not modelled", tag)
            return
        if d.flag is None:
            d.todo(f"{mnemonic} at {tag}: the flags are older than the last compare", tag)
            return
        if mnemonic in ("sets", "setns"):
            sign = "< 0" if mnemonic == "sets" else ">= 0"
            value = f"({signed_width(d.flag[0], d.flag_size)} {sign}) ? 1u : 0u"
        elif mnemonic in SIGNED_SETCC:
            value = (f"({signed_width(d.flag[0], d.flag_size)} {SETCC[mnemonic]} "
                     f"{signed_width(d.flag[1], d.flag_size)}) ? 1u : 0u")
        else:
            value = f"({d.flag[0]} {SETCC[mnemonic]} {d.flag[1]}) ? 1u : 0u"
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"{mnemonic} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        return
    if mnemonic in ("bsf", "bsr") and len(ops) == 2:
        source = dr.read(d, insn, 1)
        if source is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: source not modelled", tag)
            d.flag = None
            return
        if mnemonic == "bsf":
            value = (f"({source} & 0x1u) ? 0u : ({source} & 0x2u) ? 1u : "
                     f"({source} & 0x4u) ? 2u : ({source} & 0x8u) ? 3u : "
                     f"({source} & 0x10u) ? 4u : ({source} & 0x20u) ? 5u : "
                     f"({source} & 0x40u) ? 6u : ({source} & 0x80u) ? 7u : "
                     f"({source} & 0x100u) ? 8u : ({source} & 0x200u) ? 9u : "
                     f"({source} & 0x400u) ? 10u : ({source} & 0x800u) ? 11u : "
                     f"({source} & 0x1000u) ? 12u : ({source} & 0x2000u) ? 13u : "
                     f"({source} & 0x4000u) ? 14u : ({source} & 0x8000u) ? 15u : "
                     f"({source} & 0x10000u) ? 16u : ({source} & 0x20000u) ? 17u : "
                     f"({source} & 0x40000u) ? 18u : ({source} & 0x80000u) ? 19u : "
                     f"({source} & 0x100000u) ? 20u : ({source} & 0x200000u) ? 21u : "
                     f"({source} & 0x400000u) ? 22u : ({source} & 0x800000u) ? 23u : "
                     f"({source} & 0x1000000u) ? 24u : ({source} & 0x2000000u) ? 25u : "
                     f"({source} & 0x4000000u) ? 26u : ({source} & 0x8000000u) ? 27u : "
                     f"({source} & 0x10000000u) ? 28u : ({source} & 0x20000000u) ? 29u : "
                     f"({source} & 0x40000000u) ? 30u : 31u")
        else:
            value = (f"({source} & 0x80000000u) ? 31u : ({source} & 0x40000000u) ? 30u : "
                     f"({source} & 0x20000000u) ? 29u : ({source} & 0x10000000u) ? 28u : "
                     f"({source} & 0x8000000u) ? 27u : ({source} & 0x4000000u) ? 26u : "
                     f"({source} & 0x2000000u) ? 25u : ({source} & 0x1000000u) ? 24u : "
                     f"({source} & 0x800000u) ? 23u : ({source} & 0x400000u) ? 22u : "
                     f"({source} & 0x200000u) ? 21u : ({source} & 0x100000u) ? 20u : "
                     f"({source} & 0x80000u) ? 19u : ({source} & 0x40000u) ? 18u : "
                     f"({source} & 0x20000u) ? 17u : ({source} & 0x10000u) ? 16u : "
                     f"({source} & 0x8000u) ? 15u : ({source} & 0x4000u) ? 14u : "
                     f"({source} & 0x2000u) ? 13u : ({source} & 0x1000u) ? 12u : "
                     f"({source} & 0x800u) ? 11u : ({source} & 0x400u) ? 10u : "
                     f"({source} & 0x200u) ? 9u : ({source} & 0x100u) ? 8u : "
                     f"({source} & 0x80u) ? 7u : ({source} & 0x40u) ? 6u : "
                     f"({source} & 0x20u) ? 5u : ({source} & 0x10u) ? 4u : "
                     f"({source} & 0x8u) ? 3u : ({source} & 0x4u) ? 2u : "
                     f"({source} & 0x2u) ? 1u : 0u")
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
            d.narrow(dr.name(insn, 0), tag)
        return
    if mnemonic in ("shld", "shrd") and len(ops) == 3:
        dst = dr.read(d, insn, 0)
        src = dr.read(d, insn, 1)
        cnt = dr.read(d, insn, 2)
        if dst is None or src is None or cnt is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: operand not modelled", tag)
            d.flag = None
            return
        dst_name = dr.name(insn, 0)
        if mnemonic == "shld":
            value = f"(({dst} << ({cnt} & 0x1Fu)) | ({src} >> (32u - ({cnt} & 0x1Fu))))"
        else:
            value = f"(({dst} >> ({cnt} & 0x1Fu)) | ({src} << (32u - ({cnt} & 0x1Fu))))"
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
            d.flag = None
        else:
            d.line(line, tag)
            d.regs.add(dst_name)
            d.written.add(dst_name)
            d.narrow(dst_name, tag)
        return
    if mnemonic == "imul" and len(ops) >= 2:
        # The two- and three-operand forms keep the low 32 bits and set only OF/CF, which
        # nothing here reads: `imul dst, src` is `dst *= src` and `imul dst, src, imm` is
        # `dst = src * imm`. The one-operand form is the EDX:EAX widening below.
        source = dr.read(d, insn, 1)
        scale = dr.read(d, insn, 2) if len(ops) > 2 else None
        if source is None or (len(ops) > 2 and scale is None):
            d.todo(f"imul {insn.op_str} at {tag}: source not modelled", tag)
            d.flag = None
            return
        value = f"{source} * {scale}" if scale else source
        if len(ops) == 2:
            left = dr.read(d, insn, 0)
            if left is None:
                d.todo(f"imul {insn.op_str} at {tag}: destination not modelled", tag)
                d.flag = None
                return
            value = f"{left} * {source}"
            source = left
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"imul {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        d.flag = None
        return
    if mnemonic == "cwde":
        d.regs.add("eax")
        d.clobber("eax")
        d.line("eax = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(eax)));",
               tag)
        d.flag = None
        return
    if mnemonic == "cdq":
        d.regs.update(("eax", "edx"))
        d.zero.discard("edx")
        d.sign = ("eax", "edx")
        d.line("edx = (eax & 0x80000000u) ? 0xFFFFFFFFu : 0u;", tag)
        d.flag = None
        return
    if mnemonic in ("div", "idiv") and len(ops) == 1:
        # EDX:EAX divided by r/m32. The quotient goes to EAX and the remainder to EDX, so
        # the draft only reproduces it when the high half is known: zero after a `xor
        # edx,edx` for `div`, the sign of EAX after a `cdq` for `idiv`. A divide by zero
        # and the INT_MIN/-1 overflow fault in the original and in C++ alike.
        source = dr.read(d, insn, 0)
        if source is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: divisor not modelled", tag)
            d.flag = None
            return
        signed = mnemonic == "idiv"
        if signed and d.sign != ("eax", "edx"):
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: EDX does not hold the sign of EAX", tag)
            d.flag = None
            return
        if not signed and "edx" not in d.zero:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: the high half of the dividend is "
                   f"not known to be zero", tag)
            d.flag = None
            return
        cast = "static_cast<int32_t>" if signed else "static_cast<uint32_t>"
        back = "static_cast<uint32_t>" if signed else ""
        wide = "int32_t" if signed else "uint32_t"
        d.regs.update(("eax", "edx"))
        d.line(f"{{ const {wide} dividend = {cast}(eax);\n"
               f"    const {wide} divisor = {cast}({source});\n"
               f"    edx = {back}(dividend % divisor);\n"
               f"    eax = {back}(dividend / divisor); }}", tag)
        d.zero.difference_update(("eax", "edx"))
        d.sign = None
        d.flag = None
        return
    if mnemonic in ("mul", "imul") and len(ops) == 1:
        # The widening forms: EDX:EAX is the full double-width product. `mul` is unsigned
        # and one-operand `imul` signed, and both set CF/OF from whether the high half
        # carries information -- OF/CF are not modelled, so a later conditional jump sees
        # `d.flag = None` and refuses rather than testing a stale compare.
        source = dr.read(d, insn, 0)
        if source is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: source not modelled", tag)
            d.flag = None
            return
        signed = mnemonic == "imul"
        wide = "int64_t" if signed else "uint64_t"
        left = ("static_cast<int64_t>(static_cast<int32_t>(eax))" if signed
                else "static_cast<uint64_t>(eax)")
        right = (f"static_cast<int64_t>(static_cast<int32_t>({source}))" if signed
                 else f"static_cast<uint64_t>({source})")
        high = ("static_cast<uint32_t>(static_cast<uint64_t>(product) >> 32)" if signed
                else "static_cast<uint32_t>(product >> 32)")
        d.regs.update(("eax", "edx"))
        d.zero.difference_update(("eax", "edx"))
        d.sign = None
        d.line(f"{{ const {wide} product = {left} * {right};\n"
               f"    eax = static_cast<uint32_t>(product);\n"
               f"    edx = {high}; }}", tag)
        d.flag = None
        return
    if mnemonic == "cwd":
        # `cwd` is the 16-bit `cdq`: DX becomes the sign of AX and the upper half of EDX is
        # left alone, which is the same partial write a 16-bit store emits.
        d.regs.update(("eax", "edx"))
        d.zero.discard("edx")
        d.sign = None
        d.line("edx = (edx & 0xFFFF0000u) | ((eax & 0x8000u) ? 0xFFFFu : 0u);", tag)
        d.flag = None
        return
    if mnemonic == "sbb" and len(ops) == 2 and dr.name(insn, 0) == dr.name(insn, 1) \
       and dr.name(insn, 0) in d.value_regs():
        # `sbb eax, eax` after a compare is the mask idiom: result is 0 when
        # CF clear, -1 when CF set. The live `flag` here is the compare's
        # (subject, compared-to), so CF is (subject < compared-to) unsigned.
        if d.flag is None or d.flag_float:
            d.todo(f"sbb {insn.op_str} at {tag}: EDX:EAX or a flag the draft omits", tag)
            d.flag = None
            return
        reg = dr.name(insn, 0)
        subj, against = d.flag
        # `sbb reg,reg` keeps a value carried in the register's own low byte when the
        # live flag came from a byte `neg` (`0x002f7db0`): the mask is the carry, so
        # the result is 0 or -1, not the comparison of such a truncated subject.
        inner = f"{subj} < {against}" if not d.flag_narrow else f"{subj} != {against}"
        d.line(f"{reg} = ({inner}) ? 0xFFFFFFFFu : 0u;", tag)
        d.regs.add(reg)
        d.written.add(reg)
        d.clobber(reg)
        d.narrow(reg, tag)
        return
    if mnemonic in ("cwde", "cbw", "imul", "mul", "div", "idiv",
                    "adc", "sbb", "rol", "ror", "rcl", "rcr", "xchg", "cmpxchg", "bt"):
        d.todo(f"{mnemonic} {insn.op_str} at {tag}: EDX:EAX or a flag the draft omits", tag)
        d.flag = None
        return
    if mnemonic == "movss" or mnemonic in SS_ARITH or mnemonic == "sqrtss":
        sse_single(d, dr, insn, tag)
        return
    if mnemonic == "movaps":
        lane_copy(d, dr, insn, tag)
        return
    if mnemonic in ("comiss", "ucomiss"):
        left = dr.fval(d, insn, 0)
        right = dr.fval(d, insn, 1)
        if left is None or right is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: operand not modelled", tag)
            d.flag = None
            d.flag_float = False
        else:
            d.flag = (left, right)
            d.flag_float = True
        return
    if mnemonic == "cvtsi2ss":
        src = dr.read(d, insn, 1)
        dst = dr.freg(d, insn, 0) if insn.operands[0].type == 1 else None
        if src is None or dst is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: operand not modelled", tag)
        else:
            d.line(f"{dst} = static_cast<float>(static_cast<int32_t>({src}));", tag)
        return
    if mnemonic == "cvttss2si":
        src = dr.fval(d, insn, 1)
        if src is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: operand not modelled", tag)
            return
        value = f"static_cast<uint32_t>(static_cast<int32_t>({src}))"
        line = dr.write(d, insn, value)
        if line is None:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        return
    if mnemonic in ("xorps", "pxor", "subps", "andps", "orps") and text.count(",") == 1:
        left, right = [part.strip() for part in insn.op_str.split(",", 1)]
        if left == right and mnemonic in ("xorps", "pxor"):
            dst = left
            if dst.startswith("xmm"):
                d.f32.add(dst)
                d.line(f"{dst} = 0.0f;", tag)          # the compiler's own zeroing idiom
            else:
                d.todo(f"{mnemonic} {insn.op_str} at {tag}: the block it clears is not modelled",
                       tag)
        else:
            d.todo(f"{mnemonic} {insn.op_str} at {tag}: a packed vector op the draft omits", tag)
        return
    if mnemonic.startswith("cmov"):
        conditional_move(d, dr, insn, tag)
        return
    if mnemonic.split(" ")[-1] in STRING_OPS or mnemonic.split(" ")[0] in REP_PREFIXES:
        string(d, dr, insn, tag)
        return
    d.todo(f"{mnemonic} {insn.op_str} at {tag}: no rule in the drafter", tag)


def inline_shared_tail(d, dr, adapters, target, tag):
    """Inline a straight-line shared continuation reached by `jmp target`.

    The wrapper's own instructions before the jump already established the frame, saved
    registers and pushed words; rendering the continuation in the same Draft keeps that
    exact state instead of inventing a fresh call with a different stack frame. Only a
    single straight-line block ending in `ret N` whose pop count matches this body's ABI
    model is accepted; branches, loops, traps and epilogues that disagree stay TODO.
    """
    try:
        blob = bytes(A.guest_image().read_va(target, 512))
    except Exception:
        return False
    insns = list(dr.md.disasm(blob, target))
    if not insns:
        return False
    block = []
    for insn in insns:
        name = insn.mnemonic
        if name.startswith("j") or name.startswith("loop") \
                or name in ("int3", "int", "int1", "into", "ud2", "hlt", "iret", "iretd",
                            "syscall", "sysenter", "sysexit", "sysret"):
            return False
        block.append(insn)
        if name == "ret":
            break
        if len(block) >= 64 or insn.address + insn.size - target >= 256:
            return False
    if not block or block[-1].mnemonic != "ret":
        return False
    imm = block[-1].operands[0].imm if block[-1].operands else 0
    pops_t = (imm & 0xFFFFFFFF) // 4 if imm else 0
    if d.words is None or pops_t != d.words:
        return False
    end_t = block[-1].address + block[-1].size - target
    raw_t = blob[:end_t]
    adapters_t = dict(adapters)
    try:
        adapters_t.update({t: (p, e) for t, p, e in A.call_adapters(raw_t, target, dr.cap)})
    except Exception:
        pass
    for insn in block:
        d.listing.append(f"{insn.address:06X}  {insn.mnemonic} {insn.op_str}".rstrip())
        render(d, dr, insn, adapters_t)
    d.ended = True
    return True


def branch_out(d, dr, insn, adapters, tag):
    """A `jmp` out of the body: a tail call when it lands on another function's entry.

    The compiler unwinds what it saved before such a jump, and the callee returns straight
    to this body's own caller, so the honest draft is `return <callee>(args)`. A target the
    analysis does not list as a function start is a shared block in the middle of another
    body, and a word count the callee does not pop means the frame is not the one this draft
    modelled: both keep the old TODO instead of inventing a call nobody can verify.
    """
    target = insn.operands[0].imm & 0xFFFFFFFF
    if target not in function_sizes():
        if inline_shared_tail(d, dr, adapters, target, tag):
            return
        d.todo(f"branch to {target:#010x} leaves the body: the shared block needs a label", tag)
        return
    raw_t = A.guest_abi(target)
    if raw_t is None:
        # Legacy fallback: the CFG cannot prove an epilogue, keep the old `entry_epilogue`
        # reasoning rather than inventing a convention.
        answer = adapters.get(target)
        shape = A.guest_self_shape(target)
        own = A.entry_epilogue(target)
        pops = own[0] if own else (shape[0] if shape else None)
        callee_ecx = answer[1] if answer else (shape[1] if shape else False)
        # The body may write ECX itself before the jump (`mov ecx, imm; jmp target`):
        # the register the body built reaches the callee, so the tail call has to pass
        # it through guest_thiscall even when the callee's own shape did not show a read.
        if "ecx" in d.written:
            callee_ecx = True
        if pops is None:
            d.todo(f"branch to {target:#010x} leaves the body: the callee's epilogue does not "
                   f"resolve", tag)
            return
        if d.words is not None and pops != d.words:
            d.todo(f"branch to {target:#010x} leaves the body: the callee pops {pops} word(s), "
                   f"this body pops {d.words}", tag)
            return
        if d.words is None:
            d.words = pops
        if d.saves:
            d.todo(f"branch to {target:#010x} leaves the body with {len(d.saves)} register(s) "
                   f"still saved", tag)
            return
        args = list(reversed(d.pushed))
        if None in args or len(args) > pops:
            d.todo(f"branch to {target:#010x} leaves the body: the callee pops {pops} word(s), "
                   f"this body pushed {len(args)}", tag)
            return
        arity = max(d.words if d.words is not None else 4,
                    max(d.args) // 4 - 1 if d.args else 0,
                    d.arg_block_words if d.arg_block else 0)
        missing = pops - len(args)
        if missing > arity:
            d.todo(f"branch to {target:#010x} leaves the body: the callee pops {pops} word(s), "
                   f"this body pushed {len(args)} and takes {arity}", tag)
            return
        args += [f"guest::ref<uint32_t>(arg_block_va + {(i - 1) * 4}u)"
                 if d.arg_block else f"arg{i}" for i in range(1, missing + 1)]
        if callee_ecx:
            if pops == 0 and args and "ecx" in d.written:
                d.todo(f"branch to {target:#010x} leaves the body: cdecl target takes "
                       f"{len(args)} stack word(s) and the body builds ECX; no adapter "
                       f"passes ECX with caller-popped arguments", tag)
                return
            if "ecx" not in d.regs:
                d.ecx_live = True
            d.line(f"return rc::guest_thiscall{pops}({target:#010x}u)(ecx"
                   + "".join(f", {a}" for a in args) + ");", tag)
        else:
            alias = f"Fn_{target:08X}"
            conv = "__stdcall" if pops else "__cdecl"
            words = ", ".join(["uint32_t"] * len(args)) if args else "void"
            d.aliases.append(f"using {alias} = uint32_t({conv}*)({words});")
            cast = f"reinterpret_cast<{alias}>(static_cast<uintptr_t>({target:#010x}u))"
            d.line(f"return {cast}({', '.join(args)});" if args else f"return {cast}();", tag)
        d.ended = True
        return
    tm = classify_abi(raw_t)
    if tm["kind"] == "unsupported":
        d.todo(f"branch to {target:#010x} leaves the body: callee ABI unsupported: "
               f"{tm['reason']}", tag)
        return
    kind = tm["kind"]
    pops = tm.get("pops")
    callee_ecx = bool(tm.get("ecx"))
    callee_edx = bool(tm.get("edx"))
    if kind in ("cdecl", "stdcall") and "ecx" in d.written:
        # The body builds ECX for the tail callee (`mov ecx, <obj>; jmp target`).
        # When the callee's own shape missed that read, a raw cdecl/stdcall call
        # would drop ECX; route it through the ECX adapter that matches its pops.
        if kind == "cdecl" and (tm.get("stack_args") or 0) > 0:
            d.todo(f"branch to {target:#010x} leaves the body: cdecl target takes "
                   f"{tm.get('stack_args')} stack word(s) and the body builds ECX; no "
                   f"adapter passes ECX with caller-popped arguments", tag)
            return
        tm = dict(tm)
        tm["kind"] = f"thiscall{pops}" if pops else "thiscall0"
        tm["ecx"] = True
        tm["stack_args"] = pops
        kind = tm["kind"]
        callee_ecx = True
    need = abi_need(tm)
    if pops is None:
        d.todo(f"branch to {target:#010x} leaves the body: the callee's epilogue does not "
               f"resolve", tag)
        return
    if d.words is not None and pops != d.words:
        d.todo(f"branch to {target:#010x} leaves the body: the callee pops {pops} word(s), "
               f"this body pops {d.words}", tag)
        return
    if d.model is not None and d.model["kind"] == "unsupported":
        d.todo(f"branch to {target:#010x} leaves the body: this body's ABI is unsupported "
               f"({d.model['reason']})", tag)
        return
    if d.model is None:
        # A body whose own CFG did not resolve adopts its tail target's arity and register
        # requirements (EV-0439), keeping the old entry-epilogue fallback for its stack.
        d.words = pops
        d.stack_args = tm.get("stack_args") if kind in ("cdecl", "fastcall1") else need
        if kind == "fastcallN":
            d.model = dict(tm)
        if callee_ecx and "ecx" not in d.regs:
            d.ecx_live = True
        if callee_edx:
            d.edx_in = True
    else:
        own_kind = d.model["kind"]
        own_stack = d.stack_args if d.stack_args is not None else 0
        if kind == "fastcall1":
            if own_stack > 1:
                d.todo(f"branch to {target:#010x} leaves the body: this body takes "
                       f"{own_stack} stack word(s), the callee is kFastcall1 (one stack "
                       f"argument)", tag)
                return
            supplies_ecx = callee_ecx and "ecx" in d.regs
            supplies_edx = callee_edx and "edx" in d.regs
            if supplies_ecx and supplies_edx:
                # The body builds both registers the callee reads; the caller-facing ABI
                # stays the body's own (a wrapper around a fastcall target is not itself
                # fastcall).
                pass
            elif supplies_ecx or supplies_edx:
                d.todo(f"branch to {target:#010x} leaves the body: fastcall target needs "
                       f"incoming ECX/EDX the wrapper only partly supplies", tag)
                return
            else:
                d.model = dict(tm)
                d.words = pops
                d.ecx_live = True
                d.edx_in = True
                d.stack_args = 1
        elif kind == "fastcallN":
            supplies_ecx = callee_ecx and "ecx" in d.regs
            supplies_edx = callee_edx and "edx" in d.regs
            if supplies_ecx and supplies_edx:
                # The wrapper builds both registers the callee reads; the caller-facing
                # ABI stays the wrapper's own.
                pass
            elif supplies_ecx or supplies_edx:
                d.todo(f"branch to {target:#010x} leaves the body: fastcall target needs "
                       f"incoming ECX/EDX the wrapper only partly supplies", tag)
                return
            else:
                # A forwarding wrapper takes on the callee's fastcall shape: ECX=self,
                # EDX=first argument and the same `pops` stack words (EV-7065).
                d.model = dict(tm)
                d.words = pops
                d.ecx_live = True
                d.edx_in = True
                d.stack_args = pops
        elif kind == "fastcall0":
            supplies_ecx = callee_ecx and "ecx" in d.regs
            supplies_edx = callee_edx and "edx" in d.regs
            if (callee_ecx and supplies_ecx) and (callee_edx and supplies_edx):
                pass
            elif supplies_ecx or supplies_edx:
                d.todo(f"branch to {target:#010x} leaves the body: fastcall0 target needs "
                       f"incoming ECX/EDX the wrapper only partly supplies", tag)
                return
            else:
                # A pure forwarding wrapper takes on the callee's register convention,
                # keeping whichever incoming registers its own body already read.
                was_ecx = d.ecx_live
                was_edx = d.edx_in
                d.model = dict(tm)
                d.words = 0
                d.ecx_live = bool(was_ecx or callee_ecx)
                d.edx_in = bool(was_edx or callee_edx)
                d.stack_args = 0
        elif kind in ("thiscall0", "thiscallN"):
            supplies_ecx = callee_ecx and "ecx" in d.regs
            if supplies_ecx:
                # The wrapper writes ECX itself (e.g. `mov ecx, [global]; jmp thiscall`):
                # the tail call still uses guest_thiscall, but the wrapper's caller does
                # not pass ECX, so the model stays the wrapper's own.
                pass
            elif callee_ecx and own_kind == "cdecl":
                if own_stack > 0:
                    d.todo(f"branch to {target:#010x} leaves the body: this body is cdecl "
                           f"with {own_stack} stack word(s), the callee is {kind}", tag)
                    return
                d.model = dict(tm)
                d.words = pops
                d.stack_args = tm.get("stack_args")
                d.ecx_live = True
            elif callee_ecx and own_kind == "stdcall":
                d.model = dict(tm)
                d.words = pops
                d.stack_args = tm.get("stack_args")
                d.ecx_live = True
            else:
                if callee_ecx and "ecx" not in d.regs:
                    d.ecx_live = True
        elif kind == "cdecl":
            if own_kind == "cdecl":
                d.stack_args = max(own_stack, need)
            elif own_kind in ("thiscall0", "thiscallN") and need > 0:
                d.todo(f"branch to {target:#010x} leaves the body: this body is {own_kind} "
                       f"and the callee is cdecl with {need} stack word(s)", tag)
                return
        # stdcall target: pops already matched, own convention stands.
    if callee_ecx and "ecx" not in d.regs:
        d.ecx_live = True
    if callee_edx and "edx" not in d.regs:
        d.edx_in = True
    if d.saves:
        d.todo(f"branch to {target:#010x} leaves the body with {len(d.saves)} register(s) "
               f"still saved", tag)
        return
    args = list(reversed(d.pushed))
    if None in args or len(args) > need:
        d.todo(f"branch to {target:#010x} leaves the body: the callee takes {need} word(s), "
               f"this body pushed {len(args)}", tag)
        return
    arity = max(d.words if d.words is not None else 0,
                d.stack_args if d.stack_args is not None else 0,
                max(d.args) // 4 - 1 if d.args else 0,
                d.arg_block_words if d.arg_block else 0)
    missing = need - len(args)
    if missing > arity:
        d.todo(f"branch to {target:#010x} leaves the body: the callee takes {need} word(s), "
               f"this body pushed {len(args)} and takes {arity}", tag)
        return
    args += [f"guest::ref<uint32_t>(arg_block_va + {(i - 1) * 4}u)"
             if d.arg_block else f"arg{i}" for i in range(1, missing + 1)]
    if kind == "thiscall0":
        d.line(f"return rc::guest_thiscall0({target:#010x}u)(ecx);", tag)
    elif kind == "thiscallN":
        d.line(f"return rc::guest_thiscall{pops}({target:#010x}u)(ecx"
               + "".join(f", {a}" for a in args) + ");", tag)
    elif kind == "fastcall1":
        d.line(f"return rc::guest_fastcall1({target:#010x}u)(ecx, edx, {args[0]});", tag)
    elif kind == "fastcall0":
        ecx_arg = "ecx" if (d.ecx_live or "ecx" in d.regs) else "0u"
        edx_arg = "edx" if (d.edx_in or "edx" in d.regs) else "0u"
        d.line(f"return rc::guest_fastcall0({target:#010x}u)({ecx_arg}, {edx_arg});", tag)
    elif kind == "fastcallN":
        d.line(f"return rc::guest_fastcall{pops}({target:#010x}u)(ecx, edx"
               + "".join(f", {a}" for a in args) + ");", tag)
    else:
        alias = f"Fn_{target:08X}"
        conv = "__stdcall" if kind == "stdcall" else "__cdecl"
        words = ", ".join(["uint32_t"] * len(args)) if args else "void"
        d.aliases.append(f"using {alias} = uint32_t({conv}*)({words});")
        cast = f"reinterpret_cast<{alias}>(static_cast<uintptr_t>({target:#010x}u))"
        d.line(f"return {cast}({', '.join(args)});" if args else f"return {cast}();", tag)
    d.ended = True


def conditional_move(d, dr, insn, tag):
    """`cmovcc dst,src`: the same condition a `jcc` asks, choosing between two values.

    Unlike a branch this leaves the flags alone, so `d.flag` stays live for the next test.
    """
    mnemonic = insn.mnemonic
    cc = "j" + mnemonic[4:]
    source = dr.read(d, insn, 1)
    target = dr.read(d, insn, 0)
    if source is None or target is None:
        d.todo(f"{mnemonic} {insn.op_str} at {tag}: source not modelled", tag)
        return
    if d.flag is None:
        d.todo(f"{mnemonic} at {tag}: the flags are older than the last compare", tag)
        return
    if d.flag_float:
        d.todo(f"{mnemonic} at {tag}: a float compare has no ordered form for it", tag)
        return
    if d.flag_narrow and cc not in NARROW_JCC:
        d.todo(f"{mnemonic} at {tag}: the carry/overflow flag after arithmetic is not "
               "modelled", tag)
        return
    left, right = d.flag
    if cc in ("js", "jns"):
        value = d.flag_value if d.flag_value is not None else left
        sign = "< 0" if cc == "js" else ">= 0"
        condition = f"({signed_width(value, d.flag_size)} {sign})"
    elif cc in ("jp", "jnp", "jpe", "jpo"):
        d.todo(f"{mnemonic} at {tag}: the parity flag is the low byte's parity, which this "
               "draft has no one-line form for", tag)
        return
    elif cc in JCC:
        if cc in SIGNED:
            left = signed_width(left, d.flag_size)
            right = signed_width(right, d.flag_size)
        condition = f"({left} {JCC[cc]} {right})"
    else:
        d.todo(f"{mnemonic} at {tag}: the flag it tests is not modelled", tag)
        return
    line = dr.write(d, insn, f"{condition} ? {source} : {target}")
    if line is None:
        d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
    else:
        d.line(line, tag)


def string(d, dr, insn, tag):
    """`movs`/`stos`, bare or under a `rep` prefix, spelled as the loop they are.

    DS and ES are flat here, exactly as `Drafter.mem` already treats every segment that is not
    `fs`/`gs`: a segment base is not part of this model. The direction flag is clear at an entry
    point -- the x86 ABI's own promise -- and only `cld`/`std` change it, so the sign of the
    pointer step is known rather than assumed. `rep`/`repe`/`repne` over cmps/scas are refused
    here: their last iteration leaves flags this draft has no value for.
    """
    words = insn.mnemonic.split(" ")
    repeat = words[0] in REP_PREFIXES
    name = words[-1]
    size = STRING_OPS.get(name)
    if size is None:
        d.todo(f"{insn.mnemonic} {insn.op_str} at {tag}: a compare/scatter leaves the flags "
               "of its last iteration", tag)
        return
    if insn.operands[0].type != dr.op_mem:
        d.todo(f"{insn.mnemonic} {insn.op_str} at {tag}: the scalar double form is not modelled",
               tag)
        return
    body = []
    if name.startswith("stos"):
        value = dr.read(d, insn, 1)
        if value is None:
            d.todo(f"{insn.mnemonic} {insn.op_str} at {tag}: source not modelled", tag)
            return
        store = dr.mem(d, insn, 0, size, store=True)
        if store is None:
            d.todo(f"{insn.mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
            return
        body.append(f"{store} = {value};")
        pointers = ("edi",)
    else:
        load = dr.mem(d, insn, 1, size)
        store = dr.mem(d, insn, 0, size, store=True)
        if load is None or store is None:
            d.todo(f"{insn.mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
            return
        body.append(f"{store} = {load};")
        pointers = ("esi", "edi")
    step = "-" if d.df else "+"
    for pointer in pointers:
        body.append(f"{pointer} = {pointer} {step} {size}u;")
    if not repeat:
        for code in body:
            d.line(code, tag)
        return
    d.regs.add("ecx")
    d.written.add("ecx")
    d.line("while (ecx != 0u) {", tag)
    for code in body:
        d.line(f"    {code}", tag)
    d.line("    ecx = ecx - 1u;", tag)
    d.line("}", tag)


def lane_copy(d, dr, insn, tag):
    """`movaps` between two XMM registers: a copy of the one lane this model holds.

    The model keeps one `float` per XMM register -- its low single lane, which is what `movss`
    and every scalar arithmetic step already read and write. A register-to-register `movaps`
    is, in that model, a copy of the modelled value; the upper lanes are state the draft never
    reads and never writes. A memory operand is a real 16-byte transfer and is refused, and a
    body that moves the upper lanes out with `movlps`/`movhps`/`movq`/`movups` keeps its own
    TODO, because those stay refused.
    """
    if len(insn.operands) != 2 or insn.operands[0].type != 1 or insn.operands[1].type != 1:
        d.todo(f"{insn.mnemonic} {insn.op_str} at {tag}: a 16-byte memory transfer the draft "
               "omits", tag)
        return
    d.line(f"{dr.freg(d, insn, 0)} = {dr.freg(d, insn, 1)};", tag)


def conditional_tail_call(d, target, condition, tag):
    """A conditional branch to another function entry is a conditional tail call.

    Only the direct-forwarding shape is accepted: the wrapper's own frame is untouched
    (`esp` at entry, nothing pushed or saved), both sides are plain `cdecl` functions with
    no incoming register contract, and the target reads no more stack words than the
    wrapper received. Under those conditions the branch path can return the target's
    result directly with the wrapper's own arguments, and the fallthrough path stays
    exactly as drafted. The function's caller-facing ABI is not rewritten.
    """
    if d.end is None or d.va <= target < d.end or target not in function_sizes():
        return False
    if d.esp != 0 or d.pushed or d.saves or d.frame or d.arg_block:
        return False
    if d.homeslot_open or d.capture or d.push_temps or d.local_pushes:
        return False
    if not d.model or d.model.get("kind") != "cdecl" or d.model.get("pops") != 0:
        return False
    raw = A.guest_abi(target)
    if not raw:
        return False
    tm = classify_abi(raw)
    if tm.get("kind") != "cdecl" or tm.get("pops") != 0 or tm.get("stack_fail"):
        return False
    if any(tm.get(k) for k in ("ecx", "edx", "eax", "ebx", "esi", "edi", "ebp")):
        return False
    if tm.get("ret_ebp") is not None:
        return False
    need = int(tm.get("stack_args") or 0)
    if need > int(d.stack_args or 0):
        return False
    alias = f"Fn_{target:08X}"
    conv = "__cdecl"
    words = ", ".join(["uint32_t"] * need) if need else "void"
    decl = f"using {alias} = uint32_t({conv}*)({words});"
    if decl not in d.aliases:
        d.aliases.append(decl)
    cast = f"reinterpret_cast<{alias}>(static_cast<uintptr_t>({target:#010x}u))"
    call = f"{cast}({', '.join(f'arg{i}' for i in range(1, need + 1))})" if need else f"{cast}()"
    d.line(f"if ({condition}) return {call};", tag)
    return True


def branch_pop_target(d, dr, target, tag):
    """Resolve `PUSH value; JMP t` where `t` starts with `POP reg`.

    The compiler emits a one-word value move through the stack across a branch: the push
    happens on one path, the shared `pop reg` consumes it. Rendering the pop at its listing
    address would let the other path's stack state (and control flow) mix with it, so the
    assignment is emitted at the jump and the branch is retargeted after the pop. Returns
    the address after the pop, or None when the target is not a plain pop the drafter owns.
    """
    insn = d.addr_map.get(target)
    if insn is None or insn.mnemonic != "pop" or len(insn.operands) != 1:
        return None
    if insn.operands[0].type != OP_REG:
        return None
    text = insn.op_str.replace(" ", "")
    if text in ("esp", "ebp"):
        return None
    after = target + insn.size
    if after not in d.addr_map:
        return None
    old_esp = d.esp
    old_argbase = d.argbase
    orphan = d.argbase is None or len(d.pushed) - 1 < d.argbase
    value = d.pushed.pop()
    if d.argbase is not None and d.argbase >= len(d.pushed):
        d.argbase = None
    if value is None:
        d.pushed.append(value)
        d.argbase = old_argbase
        return None
    if orphan:
        stale = [] if re.search(r"\bpushed_\d+\b", value or "") else \
            [r for r in ("eax", "ecx", "edx") if re.search(rf"\b{r}\b", value)]
        if stale:
            d.pushed.append(value)
            d.argbase = old_argbase
            return None
    line = dr.write(d, insn, value)
    if line is None:
        d.pushed.append(value)
        d.argbase = old_argbase
        d.esp = old_esp
        return None
    if d.esp is not None:
        d.esp += 4
    d.line(line, tag)
    return after


def leaves(d, target, tag):
    """A branch out of the body lands in a block this draft does not own."""
    if d.end is not None and not (d.va <= target < d.end):
        d.todo(f"branch to {target:#010x} leaves the body: the shared block needs a label", tag)


def sse_single(d, dr, insn, tag):
    """One scalar single-precision instruction: a move, an arithmetic step or a square root."""
    mnemonic = insn.mnemonic
    if mnemonic == "movss":
        src = dr.fval(d, insn, 1)
        if src is None:
            d.todo(f"movss {insn.op_str} at {tag}: source not modelled", tag)
            return
        line = dr.fstore(d, insn, src)
        if line is None:
            d.todo(f"movss {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        return
    if mnemonic == "sqrtss":
        src = dr.fval(d, insn, 1)
        if src is None:
            d.todo(f"sqrtss {insn.op_str} at {tag}: operand not modelled", tag)
            return
        line = dr.fstore(d, insn, f"sqrtf({src})")
        if line is None:
            d.todo(f"sqrtss {insn.op_str} at {tag}: destination not modelled", tag)
        else:
            d.line(line, tag)
        return
    left = dr.fval(d, insn, 0)
    right = dr.fval(d, insn, 1)
    if left is None or right is None:
        d.todo(f"{mnemonic} {insn.op_str} at {tag}: operand not modelled", tag)
        return
    if mnemonic in SS_ARITH and SS_ARITH[mnemonic]:
        value = f"{left} {SS_ARITH[mnemonic]} {right}"
    else:
        # `minss`/`maxss` are not C operators and their NaN rule is the operand-level one the
        # instruction specifies, so the draft states the call and leaves the choice visible.
        fn = "fminf" if mnemonic == "minss" else "fmaxf"
        value = f"{fn}({left}, {right})"
    line = dr.fstore(d, insn, value)
    if line is None:
        d.todo(f"{mnemonic} {insn.op_str} at {tag}: destination not modelled", tag)
    else:
        d.line(line, tag)


KERNEL_SLOT_BASE = 0x003C7F80
KERNEL_SLOT_COUNT = 127
# source_code/01_binary/xbe_sp_thunks.txt: the kernel thunk table is 127 dwords at
# 0x003C7F80; these slots are kernel imports, called with the stdcall convention (the callee
# pops its stack arguments), like every already-translated slot call in src/recomp/functions.


def is_kernel_slot(slot):
    offset = slot - KERNEL_SLOT_BASE
    return 0 <= offset < 4 * KERNEL_SLOT_COUNT and offset % 4 == 0


def after_call_cleanup(d, insn):
    """How many stack words the body removes itself after a `call [slot]`.

    The slot holds an address the image does not name, so the callee's convention is not in
    the bytes of the call -- it is in what the body does next. This walks every reachable
    control-flow path from the instruction after the call and tracks ESP words relative to
    the instant the slot call returned (with the callee assumed to pop nothing): `push` /
    `sub esp` lower it, `add esp` / cleanup `pop` raise it, a nested direct call raises it by
    the words its proven epilogue pops, and a `ret` ends the path. A nested `call [kernel
    slot]` is stdcall and pops the pending argument words pushed for it; a `push` of a saved
    register (EBX/ESI/EDI/EBP not already saved on this path) is a save, not an argument.
    Epilogue restores of the saved registers and EBP are ignored, and a frame restore
    (`mov esp, ebp` / `leave`) drops whatever is left of the tracked stack. The answer is the
    single depth every path reaches at `ret`, or None when any path is unknown or the depths
    disagree. `0` means the callee popped everything; `n` means the body itself cleans `n`
    words.
    """
    by_addr = getattr(d, "addr_map", None)
    if not by_addr:
        return None
    start = insn.address + insn.size
    nxt = by_addr.get(start)
    if nxt is None:
        return None
    save_regs = set(SAVED_REGS) | {"ebp"}
    # state: (addr, depth, stack, gen); stack entries are (kind, reg, gen) where kind is
    # "save" (callee-saved register pushed) or "val" (argument/pending word).
    worklist = [(start, 0, (), 0)]
    seen = set()
    results = set()
    while worklist:
        addr, depth, stack, gen = worklist.pop()
        key = (addr, depth, stack, gen)
        if key in seen:
            continue
        seen.add(key)
        if abs(depth) > 64 or len(stack) > 64:
            return None
        step = by_addr.get(addr)
        if step is None:
            return None
        mnemonic = step.mnemonic
        op_str = step.op_str.replace(" ", "")
        if mnemonic == "ret":
            results.add(depth)
            continue

        def emit(target, nd=depth, nstack=stack, ngen=gen):
            if target not in by_addr:
                return False
            succs.append((target, nd, nstack, ngen))
            return True

        succs = []
        if mnemonic == "jmp":
            if not stack:
                # A tail jump leaves the body with nothing pending on the stack: the path
                # ends here for the purpose of tracking the call's argument words.
                if step.operands and step.operands[0].type == OP_IMM:
                    target = step.operands[0].imm & 0xFFFFFFFF
                    if target in by_addr:
                        if not emit(target):
                            return None
                    else:
                        results.add(depth)
                else:
                    results.add(depth)
            elif not step.operands or step.operands[0].type != OP_IMM:
                return None
            else:
                target = step.operands[0].imm & 0xFFFFFFFF
                if not emit(target):
                    return None
        elif mnemonic.startswith("j") or mnemonic.startswith("loop"):
            if step.operands and step.operands[0].type == OP_IMM:
                target = step.operands[0].imm & 0xFFFFFFFF
                if not emit(target):
                    return None
            else:
                return None
            if not emit(addr + step.size):
                return None
        elif mnemonic == "call":
            ops = step.operands
            if not ops:
                return None
            if ops[0].type == OP_IMM:
                target = ops[0].imm & 0xFFFFFFFF
                raw_t = A.guest_abi(target)
                tm = classify_abi(raw_t) if raw_t is not None else None
                pops = None
                if tm is not None and tm.get("kind") != "unsupported":
                    pops = int(tm.get("pops") or 0)
                elif raw_t is not None:
                    # The stack walk only needs the callee's epilogue `ret N`, which is
                    # independent of the incoming-register convention that may make the
                    # callee uncallable as an adapter. `classify_abi` accepts `pops` when
                    # `ret N` proves it and the frame walk did not fail on an unproven stack.
                    rp = int(raw_t.get("pops") or 0)
                    if not raw_t.get("stack_fail") or (
                            rp > 0 and raw_t.get("stack_args") == rp):
                        pops = rp
                if pops is None:
                    return None
                depth += pops
                # Consume the trailing argument words of this call's run (same generation);
                # caller-cleaned words stay on the tracked stack under the next run.
                if pops:
                    kept = list(stack)
                    taken = 0
                    while kept and taken < pops and kept[-1][0] == "val" \
                            and kept[-1][2] == gen:
                        kept.pop()
                        taken += 1
                    stack = tuple(kept)
                gen += 1
                if not emit(addr + step.size):
                    return None
            else:
                if ops[0].type == OP_REG or (ops[0].type == OP_MEM
                                             and (ops[0].mem.base != 0 or ops[0].mem.index != 0)):
                    # Indirect call to a runtime address (a vtable slot or a register). The
                    # callee's epilogue is not in the bytes, but the body's own next stack
                    # instruction is: an immediate `add esp,4n` or a `pop r` right after the
                    # call is the caller cleaning the arguments; anything else leaves the
                    # trailing argument words to the callee (the VC++ thiscall shape).
                    follow = by_addr.get(addr + step.size)
                    caller_cleans = follow is not None and (
                        (follow.mnemonic == "add"
                         and follow.op_str.replace(" ", "").startswith("esp,"))
                        or follow.mnemonic == "pop")
                    if not caller_cleans:
                        kept = list(stack)
                        taken = 0
                        while kept and kept[-1][0] == "val" and kept[-1][2] == gen:
                            kept.pop()
                            taken += 1
                        stack = tuple(kept)
                        depth += taken
                    gen += 1
                    if not emit(addr + step.size):
                        return None
                else:
                    # Absolute dword slot: only the kernel thunk table has a proven convention
                    # (stdcall: the callee pops every argument pushed since the last call). A
                    # slot in `.data` has no evidence here and stays unknown.
                    if ops[0].type != OP_MEM or ops[0].mem.base != 0 or ops[0].mem.index != 0:
                        return None
                    slot = ops[0].mem.disp & 0xFFFFFFFF
                    if slot == 0x0042ED98:
                        # The default release hook (EV-0302): a caller-cleaned `__cdecl`
                        # function; its argument words stay on the stack until `add esp`/`pop`.
                        gen += 1
                        if not emit(addr + step.size):
                            return None
                    elif not is_kernel_slot(slot):
                        return None
                    else:
                        kept = list(stack)
                        taken = 0
                        while kept and kept[-1][0] == "val" and kept[-1][2] == gen:
                            kept.pop()
                            taken += 1
                        stack = tuple(kept)
                        depth += taken
                        gen += 1
                        if not emit(addr + step.size):
                            return None
        else:
            if mnemonic == "push":
                depth -= 1
                op = step.operands[0] if step.operands else None
                reg = step.op_str.strip() if op is not None and op.type == OP_REG else None
                already = any(k == "save" and r == reg for k, r, _ in stack)
                if reg in save_regs and not already:
                    stack = stack + (("save", reg, gen),)
                else:
                    stack = stack + (("val", "", gen),)
            elif mnemonic == "pop":
                reg = op_str
                if stack:
                    stack = stack[:-1]
                    depth += 1
                elif reg not in save_regs:
                    depth += 1
            elif mnemonic in ("leave", "mov") and (
                    mnemonic == "leave" or op_str == "esp,ebp"):
                # Frame restore discards whatever post-call words the body left pending.
                depth += len(stack)
                stack = ()
            elif mnemonic == "add" and op_str.startswith("esp,"):
                if len(step.operands) > 1 and step.operands[1].type == OP_IMM:
                    amount = step.operands[1].imm
                    if amount % 4:
                        return None
                    words = amount // 4
                    depth += words
                    stack = stack[:-words] if words < len(stack) else ()
                else:
                    return None
            elif mnemonic == "sub" and op_str.startswith("esp,"):
                if len(step.operands) > 1 and step.operands[1].type == OP_IMM:
                    amount = step.operands[1].imm
                    if amount % 4:
                        return None
                    words = amount // 4
                    depth -= words
                    stack = stack + (("val", "", gen),) * words
                else:
                    return None
            elif mnemonic == "lea" and op_str in ("esp,[esp]", "esp,[esp+0]"):
                pass             # alignment `lea esp,[esp]`: a no-op, not a frame restore
            elif mnemonic in ("mov", "lea", "xchg") and op_str.startswith("esp,"):
                return None
            elif mnemonic in ("pusha", "pushad", "popa", "popad", "pushfd", "pushf",
                              "popfd", "popf", "enter", "bound", "hlt", "ud2", "int3"):
                return None
            if mnemonic in ("jmp", "ret"):
                continue
            if not emit(addr + step.size):
                return None
        for target, nd, nstack, ngen in succs:
            worklist.append((target, nd, nstack, ngen))
    if len(results) != 1:
        return None
    return next(iter(results))


def call_result(d, expr, tag):
    """Assign an x86 EDX:EAX call result and expose both halves to the body."""
    d._wide_seq += 1
    name = f"call_res_{d._wide_seq}"
    d.wide_temps.append(name)
    d.regs.update(("eax", "edx"))
    d.line(f"{name} = {expr};", tag)
    d.line(f"eax = static_cast<uint32_t>({name});", tag)
    d.line(f"edx = static_cast<uint32_t>({name} >> 32);", tag)


def slot_call(d, dr, insn, tag):
    """`call dword ptr [slot]`: the target is read out of a guest dword, not named.

    The draft keeps the indirection (the translation must read the same slot at run time) and
    only has to name the callee's convention, which `after_call_cleanup` takes from the
    body's own cleanup. The stand then owns the slot: it writes its own recorder into that
    dword on both sides, so the target never has to be known (AGENTS.md §7.2).
    """
    slot = insn.operands[0].mem.disp & 0xFFFFFFFF
    start = d.argbase if d.argbase is not None else len(d.pushed)
    if None in d.pushed[start:]:
        d.todo(f"call [{slot:#010x}] at {tag}: a pushed word is not modelled", tag)
        del d.pushed[start:]
        d.argbase = None
        d.esp = None
        return
    args = list(reversed(d.pushed[start:]))
    removed = after_call_cleanup(d, insn)
    if removed is None:
        d.todo(f"call [{slot:#010x}] at {tag}: the body's cleanup does not say who pops the "
               f"{len(args)} word(s)", tag)
        del d.pushed[start:]
        d.argbase = None
        d.esp = None
        return
    if removed == len(args):
        pops = 0                 # the body's own `add esp,4n` is the caller's cleanup
    elif removed == 0:
        pops = len(args)         # nothing here removes them: the callee's `ret 4n` does
    else:
        d.todo(f"call [{slot:#010x}] at {tag}: the cleanup removes {removed} of the "
               f"{len(args)} word(s) this body pushed", tag)
        del d.pushed[start:]
        d.argbase = None
        d.esp = None
        return
    if pops == 0:
        # The words stay on the guest stack until the body's own `add esp` / `pop` removes
        # them, exactly like a `__cdecl` direct call.
        pass
    else:
        del d.pushed[start:]
        d.argbase = None
        if d.esp is not None:
            d.esp += 4 * pops
    alias = f"Fn_slot_{slot:08X}"
    arg_types = ", ".join(["uint32_t"] * len(args)) if args else "void"
    declaration = (f"using {alias} = uint64_t("
                   f"{'__stdcall' if pops else '__cdecl'}*)({arg_types});")
    if declaration not in d.aliases:
        d.aliases.append(declaration)
    cast = (f"reinterpret_cast<{alias}>("
            f"static_cast<uintptr_t>(guest::ref<uint32_t>(0x{slot:08X}u)))")
    call_expr = f"{cast}({', '.join(args)})" if args else f"{cast}()"
    call_result(d, call_expr, tag)


def indirect_call(d, dr, insn, tag):
    """`call dword ptr [base+disp]`, `call dword ptr [base+index*scale+disp]` or `call reg`.

    The target is a runtime value (usually a vtable slot read through `guest::ref`), so the
    translation keeps the indirection and names the convention from the body's own cleanup,
    exactly like `slot_call`. The call itself goes through `rc::guest_thiscallN` when the
    callee pops its stack words and ECX carries the receiver; a caller-cleaned call keeps the
    wide `uint64_t` result through a per-site alias cast.
    """
    op = insn.operands[0]
    if op.type == OP_REG:
        target_expr = insn.reg_name(op.reg)
        shape = f"reg:{target_expr}"
    else:
        target_expr = dr.mem(d, insn, 0, 4, "uint32_t")
        if target_expr is None:
            d.todo(f"indirect call at {tag}: the target memory operand is not modelled", tag)
            d.pushed.clear()
            d.argbase = None
            d.esp = None
            return
        shape = f"mem:{insn.op_str.replace(' ', '')}"
    start = d.argbase if d.argbase is not None else len(d.pushed)
    if None in d.pushed[start:]:
        d.todo(f"indirect call [{shape}] at {tag}: a pushed word is not modelled", tag)
        del d.pushed[start:]
        d.argbase = None
        d.esp = None
        return
    args = list(reversed(d.pushed[start:]))
    removed = after_call_cleanup(d, insn)
    if removed is None:
        d.todo(f"indirect call [{shape}] at {tag}: the body's cleanup does not say who pops "
               f"the {len(args)} word(s)", tag)
        del d.pushed[start:]
        d.argbase = None
        d.esp = None
        return
    if removed == len(args):
        pops = 0                 # the body's own `add esp,4n` is the caller's cleanup
    elif removed == 0:
        pops = len(args)         # nothing here removes them: the callee's `ret 4n` does
    else:
        d.todo(f"indirect call [{shape}] at {tag}: the cleanup removes {removed} of the "
               f"{len(args)} word(s) this body pushed", tag)
        del d.pushed[start:]
        d.argbase = None
        d.esp = None
        return
    if pops:
        del d.pushed[start:]
        d.argbase = None
        if d.esp is not None:
            d.esp += 4 * pops
    have_ecx = d.ecx_live or "ecx" in d.regs
    if pops <= 10 and have_ecx and (pops or not args):
        # `pops == len(args)` with words: a thiscallN callee.  No words at all with ECX
        # live: a thiscall0 callee.  Words the caller cleans are not thiscall.
        d.regs.add("eax")
        d.last_call = f"indirect[{shape}]"
        d.calls.append({
            "target": None, "kind": f"icall_thiscall{pops}", "pops": pops,
            "arg_words": len(args), "arg_exprs": list(args), "ecx": True, "edx": False,
        })
        d.line(f"eax = rc::guest_thiscall{pops}({target_expr})(ecx"
               + "".join(f", {a}" for a in args) + ");", tag)
        return
    if pops > 10 and have_ecx:
        d.todo(f"indirect call [{shape}] at {tag}: pops {pops} words, runtime adapters cover "
               f"only 0..10", tag)
        return
    alias = f"Fn_icall_{tag}"
    arg_types = ", ".join(["uint32_t"] * len(args)) if args else "void"
    declaration = (f"using {alias} = uint64_t("
                   f"{'__stdcall' if pops else '__cdecl'}*)({arg_types});")
    if declaration not in d.aliases:
        d.aliases.append(declaration)
    cast = f"reinterpret_cast<{alias}>(static_cast<uintptr_t>({target_expr}))"
    call_expr = f"{cast}({', '.join(args)})" if args else f"{cast}()"
    d.last_call = f"indirect[{shape}]"
    d.calls.append({
        "target": None, "kind": "icall_stdcall" if pops else "icall_cdecl", "pops": pops,
        "arg_words": len(args), "arg_exprs": list(args), "ecx": False, "edx": False,
    })
    call_result(d, call_expr, tag)


def materialize_homeslot(d, tag):
    """Promote the deferred `push ecx` to a real argument word.

    The first `push ecx` is usually MSVC's home slot, kept below the frame and never passed
    to a callee. It is still a pushed word when a call's `ret n` is one word deeper than the
    words this body pushed after it (`0x0030f61c`, `0x003b8843`): the word sits under the
    other arguments and is the callee's last stack argument. Bind `self` at the push point
    (ECX may be rewritten later), unless the body itself overwrote `[esp]` first, in which
    case the frame slot already holds the word the call consumes.
    """
    pending = d.homeslot_pending
    key = pending[2] if pending is not None else None
    if key is not None and key in d.frame:
        kind, width = d.frame[key]
        if width != 4:
            return None
        if kind == "float":
            # The body wrote a float over the home slot and the call still consumes the
            # 32-bit word: the declaration must become a union so the argument keeps the
            # raw bit pattern instead of converting the float numerically.
            d.frame[key] = ("union", width)
        value = d.slot_access(key, "int")
    else:
        name = f"pushed_{len(d.push_temps) + 1}"
        d.push_temps.append(name)
        index, push_tag = (pending[1], pending[0]) if pending is not None else (len(d.lines), tag)
        d.lines.insert(min(index, len(d.lines)), (f"{name} = ecx;", push_tag))
        value = name
    d.homeslot_open = False
    d.homeslot_pending = None
    return value


EAX_READ_NAMES = ("eax", "ax", "al", "ah")


def eax_dead_after(d, addr):
    """True when no path from `addr` reads the call's EAX result before redefining it."""
    by_addr = {insn.address: insn for insn in d.insns}
    if addr not in by_addr:
        return False
    succ = {}
    use = {}
    defines = {}
    for insn in d.insns:
        a = insn.address
        out = []
        m = insn.mnemonic.lower()
        nxt = a + insn.size
        if m.startswith("ret") or m in ("int", "int3", "ud2", "hlt"):
            pass
        elif m == "jmp":
            if insn.operands and insn.operands[0].type == OP_IMM:
                target = insn.operands[0].imm & 0xFFFFFFFF
                if target in by_addr:
                    out.append(target)
                else:
                    out.append(None)            # leaves the body, EAX observable
        elif m.startswith("j") or m.startswith("loop"):
            if insn.operands and insn.operands[0].type == OP_IMM:
                target = insn.operands[0].imm & 0xFFFFFFFF
                if target in by_addr:
                    out.append(target)
            if nxt in by_addr:
                out.append(nxt)
            else:
                out.append(None)
        else:
            if nxt in by_addr:
                out.append(nxt)
            else:
                out.append(None)
        succ[a] = out
        try:
            reads, writes = insn.regs_access()
            rn = {insn.reg_name(x) for x in reads}
            wn = {insn.reg_name(x) for x in writes}
        except Exception:
            return False
        use[a] = any(n in rn for n in EAX_READ_NAMES)
        defines[a] = "eax" in wn and not any(n in wn for n in ("ax", "al", "ah"))
    live_in = {a: True for a in by_addr}
    changed = True
    while changed:
        changed = False
        for a in reversed(list(by_addr)):
            live_out = any(live_in.get(s, True) for s in succ[a]) if succ[a] else True
            live = use[a] or (live_out and not defines[a])
            if live != live_in[a]:
                live_in[a] = live
                changed = True
    for s in succ.get(addr, []):
        if s is None or live_in.get(s, True):
            return False
    return bool(succ.get(addr))


def call(d, dr, insn, adapters, tag):
    ops = insn.operands
    d.forget_volatile()                              # a call clobbers EAX, ECX and EDX
    if ops and ops[0].type == dr.op_mem and ops[0].mem.base == 0 and ops[0].mem.index == 0:
        return slot_call(d, dr, insn, tag)
    target = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == dr.op_imm else None
    if target is None:
        if ops and (ops[0].type == dr.op_mem or ops[0].type == OP_REG):
            return indirect_call(d, dr, insn, tag)
        d.todo(f"indirect call at {tag}: the stand needs a logger stub", tag)
        d.pushed.clear()
        d.esp = None
        return
    raw_t = A.guest_abi(target)
    tr_t = translated_abi_model(target)
    tm = None
    if raw_t is None:
        tm = tr_t
    else:
        raw_m = classify_abi(raw_t)
        if raw_m["kind"] != "unsupported":
            tm = tr_t if tr_t is not None else raw_m
        elif tr_t is not None and raw_t.get("eax") \
                and not any(raw_t.get(k) for k in ("ebx", "esi", "edi", "ebp")) \
                and eax_dead_after(d, insn.address):
            # A translated callee whose own null path returns the caller's EAX residue
            # (EV-0437) is called through the ABI its translation registered -- valid only
            # when the caller drops the result before reading EAX.
            tm = tr_t
        else:
            passthrough_eax = bool(raw_t.get("eax")
                                   and eax_dead_after(d, insn.address))
            tm = classify_abi(raw_t, callee=passthrough_eax)
    legacy_cdecl = False
    if raw_t is None:
        # No CFG epilogue at all: fall back to the legacy adapter table so a body that the
        # old drafter could call is not lost; the model checks below still guard the shape.
        pops, callee_ecx = adapters.get(target, (None, None))
        if pops is None:
            d.todo(f"call {target:#010x} at {tag}: its epilogue does not resolve "
                   f"({len(d.pushed)} word(s) pushed)", tag)
            d.pushed.clear()
            d.esp = None
            return
        if callee_ecx:
            kind = "thiscall0" if pops == 0 else "thiscallN"
            tm = {"kind": kind, "pops": pops, "ecx": True, "stack_args": pops}
        elif pops:
            tm = {"kind": "stdcall", "pops": pops, "ecx": False, "stack_args": pops}
        else:
            legacy_cdecl = True
            tm = {"kind": "cdecl", "pops": 0, "ecx": False, "stack_args": None}
    elif tm["kind"] == "unsupported":
        d.todo(f"call {target:#010x} at {tag}: callee ABI unsupported: {tm['reason']}", tag)
        d.pushed.clear()
        d.argbase = None
        d.esp = None
        return
    kind = tm["kind"]
    pops = tm.get("pops") or 0
    # The run starts where the first `push` after the previous call put its word: the words
    # under it were left behind by a callee that pops nothing, and they are not this call's
    # arguments. Without the run there are no arguments at all, which is what the count
    # check below then reports instead of passing the leftovers off as arguments.
    start = d.argbase if d.argbase is not None else len(d.pushed)
    if None in d.pushed[start:]:
        d.todo(f"call {target:#010x} at {tag}: a pushed word is not modelled", tag)
        d.pushed.clear()
        d.argbase = None
        d.esp = None
        return
    if legacy_cdecl:
        args = list(reversed(d.pushed[start:]))
        del d.pushed[start:]
        d.argbase = None
        d.last_call = f"{target:#010x}"
        d.pushed.extend(reversed(args))
    else:
        need = abi_need(tm)
        if need and d.homeslot_open and d.homeslot_pending is not None \
                and len(d.pushed[start:]) == need - 1 and (d.argbase is not None or not d.pushed):
            value = materialize_homeslot(d, tag)
            if value is not None:
                d.pushed.insert(start, value)
                d.argbase = start
        run = d.pushed[start:]
        d.last_call = f"{target:#010x}"
        if kind in ("thiscall0", "cdecl", "fastcall0", "fastcall1"):
            # These callees pop nothing from the guest caller's stack. The pending run
            # stays on it (and `argbase` stays at its first word) across an intervening
            # helper call, until the body's own `add esp` / `pop` cleans it up.
            pass
        else:
            d.argbase = None
        if kind in ("thiscall0", "fastcall0"):
            args = []
        elif kind == "fastcall1":
            if len(run) < need:
                d.todo(f"call {target:#010x} at {tag}: fastcall1 takes {need} stack word(s), "
                       f"this body pushed {len(run)} -- push depth unreconciled", tag)
                return
            args = [run[-1]]
        elif kind == "cdecl":
            if len(run) < need:
                d.todo(f"call {target:#010x} at {tag}: cdecl takes {need} stack word(s), "
                       f"this body pushed {len(run)} -- push depth unreconciled", tag)
                return
            args = list(reversed(run[-need:])) if need else []
        else:  # thiscallN / stdcall / fastcallN: the callee pops the top `pops` words itself
            if pops > 10 and kind == "thiscallN":
                d.todo(f"call {target:#010x} at {tag}: thiscall pops {pops} words, runtime "
                       f"adapters cover only 0..10", tag)
                return
            if pops > 10 and kind == "fastcallN":
                d.todo(f"call {target:#010x} at {tag}: fastcall pops {pops} words, runtime "
                       f"adapters cover only 2..10", tag)
                return
            all_args = list(reversed(run))
            del d.pushed[start:]
            if d.esp is not None:
                # The call's own `push`es are on `d.esp` already; the words the callee pops
                # in `ret n` come back off here. The return address is pushed and popped by
                # the call itself, so it is a net zero.
                d.esp += 4 * pops
            if len(all_args) < pops:
                # The callee pops words this body never pushed: they belong to the caller above.
                d.todo(f"call {target:#010x} at {tag}: the callee pops {pops} word(s), this "
                       f"body pushed {len(all_args)} -- push depth unreconciled", tag)
                return
            spare = all_args[pops:]
            args = all_args[:pops]
            if spare:
                # The words sit under the arguments: the callee's `ret n` never touches them
                # and the body cleans them with its own `add esp`, so the call takes only the
                # top `pops`. The ECX home slot below the frame also sits here on purpose:
                # the first `push ecx` in 0x003a12b8 is that slot, the callee's two words are
                # the top two, and `leave` drops the slot again, so the spare is reconciled
                # the moment the home slot is open. Any other spare word is still a TODO.
                if d.homeslot_open and len(spare) <= 1 and len(args) == pops:
                    pass
                else:
                    d.todo(f"call {target:#010x} at {tag}: {len(spare)} spare word(s) under "
                           f"the {pops} the callee pops -- push depth unreconciled, check what "
                           f"pushed them", tag)
            if spare:
                d.pushed.extend(reversed(spare))
            # cdecl/fastcall1/thiscall0 leave the pending run on the caller's stack for its
            # own `pop`/`add esp` cleanup; thiscallN/stdcall popped `pops` of it above.
    d.calls.append({
        "target": target, "kind": kind, "pops": pops,
        "arg_words": len(args) if kind not in ("thiscall0", "fastcall0") else 0,
        "arg_exprs": list(args) if kind not in ("thiscall0", "fastcall0") else [],
        "ecx": kind in ("thiscall0", "thiscallN", "fastcall0", "fastcall1", "fastcallN"),
        "edx": kind in ("fastcall0", "fastcall1", "fastcallN"),
    })
    if kind == "thiscall0":
        if not (d.ecx_live or "ecx" in d.regs):
            d.todo(f"call {target:#010x} at {tag}: thiscall0 callee needs ECX, this body "
                   f"never defines it", tag)
            return
        d.regs.add("eax")
        d.line(f"eax = rc::guest_thiscall0({target:#010x}u)(ecx);", tag)
        return
    if kind == "fastcall1":
        if not (d.ecx_live or "ecx" in d.regs) or not (d.edx_in or "edx" in d.regs):
            d.todo(f"call {target:#010x} at {tag}: fastcall1 callee needs ECX and EDX, this "
                   f"body does not define both", tag)
            return
        d.regs.add("eax")
        d.line(f"eax = rc::guest_fastcall1({target:#010x}u)(ecx, edx, {args[0]});", tag)
        return
    if kind == "fastcall0":
        need_ecx = bool(tm.get("ecx"))
        need_edx = bool(tm.get("edx"))
        have_ecx = bool(d.ecx_live or "ecx" in d.regs)
        have_edx = bool(d.edx_in or "edx" in d.regs)
        if (need_ecx and not have_ecx) or (need_edx and not have_edx):
            d.todo(f"call {target:#010x} at {tag}: fastcall0 callee needs ECX/EDX, this "
                   f"body does not define them", tag)
            return
        ecx_arg = "ecx" if have_ecx else "0u"
        edx_arg = "edx" if have_edx else "0u"
        d.regs.add("eax")
        d.line(f"eax = rc::guest_fastcall0({target:#010x}u)({ecx_arg}, {edx_arg});", tag)
        return
    if kind == "fastcallN":
        if not (d.ecx_live or "ecx" in d.regs) or not (d.edx_in or "edx" in d.regs):
            d.todo(f"call {target:#010x} at {tag}: fastcall{pops} callee needs ECX and EDX, "
                   f"this body does not define both", tag)
            return
        d.regs.add("eax")
        d.line(f"eax = rc::guest_fastcall{pops}({target:#010x}u)(ecx, edx"
               + "".join(f", {a}" for a in args) + ");", tag)
        return
    if kind == "thiscallN":
        if not (d.ecx_live or "ecx" in d.regs):
            d.todo(f"call {target:#010x} at {tag}: thiscall callee needs ECX, this body "
                   f"never defines it", tag)
            return
        # The convention and the arity are the *callee's*: this body may never read ECX and
        # still hand a `__thiscall` callee the object it loaded into it (`0x002b3400`).
        d.regs.add("eax")
        d.line(f"eax = rc::guest_thiscall{pops}({target:#010x}u)(ecx"
               + "".join(f", {a}" for a in args) + ");", tag)
        return
    call_args = ", ".join(args)
    alias = f"Fn_{target:08X}"
    # A callee that pops nothing is `__cdecl` and the caller cleans; one that pops its words
    # in `ret n` is `__stdcall`, and casting it `__cdecl` pops the same dword twice.
    conv = "__stdcall" if pops else "__cdecl"
    words = ", ".join(["uint32_t"] * len(args)) if args else "void"
    declaration = f"using {alias} = uint64_t({conv}*)({words});"
    if declaration not in d.aliases:      # one alias covers every call to the same callee
        d.aliases.append(declaration)
    cast = f"reinterpret_cast<{alias}>(static_cast<uintptr_t>({target:#010x}u))"
    call_expr = f"{cast}({call_args})" if args else f"{cast}()"
    call_result(d, call_expr, tag)


def abi_line(d):
    model = d.model
    if model is not None:
        kind = model["kind"]
        if kind == "unsupported":
            return f"// ABI: unsupported -- {model['reason']}"
        if kind == "thiscall0":
            return "// ABI: kThiscall0 -- bare `ret`, ECX read before written"
        if kind == "thiscallN":
            pops = model.get("pops") or 0
            return f"// ABI: kThiscall{pops} -- `ret {pops * 4}`, ECX read before written"
        if kind == "stdcall":
            pops = model.get("pops") or 0
            return f"// ABI: kStdcall{pops} -- `ret {pops * 4}`, ECX never read"
        if kind == "cdecl":
            sa = model.get("stack_args") or 0
            return f"// ABI: kCdecl -- bare `ret`, ECX never read, {sa} stack word(s)"
        if kind == "fastcall1":
            return ("// ABI: kFastcall1 -- bare `ret`, ECX=self, EDX=arg, "
                    "1 stack word (caller cleans)")
        if kind == "fastcall0":
            return "// ABI: kFastcall0 -- bare `ret`, ECX=self, EDX=arg, no stack word"
        if kind == "fastcallN":
            pops = model.get("pops") or 0
            return (f"// ABI: kFastcall{pops} -- `ret {pops * 4}`, ECX=self, EDX=arg, "
                    f"{pops} stack word(s) (callee cleans)")
    if d.words is None:
        return "// ABI: unresolved -- the epilogue does not reach one `ret n` (AGENTS.md §7.4)"
    if d.words and d.ecx_live:
        return f"// ABI: kThiscall{d.words} -- `ret {d.words * 4}`, ECX read before written"
    if d.words:
        return f"// ABI: kStdcall{d.words} -- `ret {d.words * 4}`, ECX never read"
    if d.ecx_live:
        return "// ABI: kThiscall0 -- bare `ret`, ECX read before written"
    return "// ABI: kCdecl -- bare `ret`, ECX never read"


def convention(d):
    # The epilogue and ECX decided this. `self` in a register is `__fastcall`, but only
    # while nothing is left on the stack that the callee pops: `kThiscall0` (ECX alone) and
    # `kThiscall1` (ECX + EDX, `patch.cpp` moves the guest's single stack word into EDX).
    # From `kThiscall2` up the stub is `EmitStackArgsStub`, which re-pushes `self` and every
    # argument and calls a plain `__cdecl`, and `guest_call.h` spells `Thiscall2Entry` the
    # same way -- so a two-word `__thiscall` translated as `__fastcall` reads garbage in
    # EDX, calls the stack-shifted third parameter and writes through a wild `self`
    # (`0x0021b110`, EV-5319: execute fault at the fixture's first argument). A body whose
    # own `ret n` pops words and never reads ECX is `__stdcall`, whose stub is a direct
    # jump; everything else is the caller's `__cdecl`.
    #
    # kFastcall1 is the exception: ECX is `self`, EDX is the first argument and the one
    # stack word is the third parameter, so its translation is plain `__cdecl(self, a, b)`
    # (`recomp.h`, `PatchTarget::kFastcall1`, `Fastcall1Entry`).
    if d.model is not None and d.model["kind"] in ("fastcall1", "fastcallN"):
        return "__cdecl"
    if d.model is not None and d.model["kind"] == "fastcall0":
        return "__fastcall"
    if d.ecx_live:
        # `self` stays a register parameter only while the callee has nothing to pop.
        return "__fastcall" if d.words is None or d.words <= 1 else "__cdecl"
    return "__stdcall" if d.words else "__cdecl"


def unmember(d, code):
    """Drop the `.u`/`.f` a slot access carries when the slot stayed one-typed.

    `mem` writes every frame access with its member because whether a slot needs a union is
    only known once the body is finished. A plain slot is a `uint32_t`, a `uint8_t` or a
    `float` variable, so the member has nothing to select and is removed here.
    """
    def fix(match):
        name, member = match.group(1), match.group(2)
        disp = int(name[2:], 16)
        entry = d.frame.get(-disp)
        if entry is None:
            # An `[esp]` spill slot (`0x8000 - rel` key): the frame key is the positive
            # spill key itself, not its negation. Its magnitude can be below 0x8000.
            entry = d.frame.get(disp)
        if entry is None or entry[0] == "union":
            return match.group(0)
        if entry[0] == "float":
            return name if member == "f" else f"{name} /* a float slot read as a word */"
        return name if member == "u" else f"{name} /* a word slot read as a float */"

    return re.sub(r"\b(v_[0-9a-f]+)\.([fu])\b", fix, code)


def render_file(d):
    model = d.model
    if model is not None:
        kind = model["kind"]
        if kind == "thiscall0":
            arity = 0
        elif kind == "fastcall1":
            arity = 1                       # the single stack word is arg1
        elif kind == "fastcall0":
            arity = 0
        elif kind in ("thiscallN", "stdcall", "fastcallN"):
            arity = model.get("pops") or 0
        elif kind == "cdecl":
            arity = model.get("stack_args") or 0
        else:
            arity = d.words if d.words is not None else 4
    else:
        arity = d.words if d.words is not None else 4
    if d.args:
        # A cdecl body may read words its caller pushed and its own `ret` never pops
        # (`0x002b3400` reads `[ebp+8]` under a bare `ret`), so the parameter list has to
        # cover the highest dropped word, not just the `ret n` count.
        arity = max(arity, max(d.args) // 4 - 1)
    if d.stack_args:
        arity = max(arity, d.stack_args)
    if d.arg_block:
        # A lea'd argument slot may be used for a wider or unaligned access than any one
        # direct read names; the block is every word the caller's frame carries.
        arity = max(arity, d.arg_block_words)
    params = []
    force_fastcall0 = d.model is not None and d.model["kind"] == "fastcall0"
    if d.ecx_live or force_fastcall0:
        params.append("uint32_t self")
    if d.edx_in or force_fastcall0:
        params.append("uint32_t arg_edx")
    for reg in d.incoming_extra:
        params.append(f"uint32_t arg_{reg}")
    params += [f"uint32_t arg{i}" for i in range(1, arity + 1)]
    mapped = set(d.incoming_extra)
    if d.ecx_live:
        mapped.add("ecx")
    if d.edx_in:
        mapped.add("edx")
    out = [
        f"// DRAFT -- guest function {d.va:#010x}, from tools/scripts/draftbody.py.",
        "// Not a translation. Generated from the bytes alone, registered by nobody, and no",
        "// substitute for the listing: finish it against `decomp.py fetch` and gate it with",
        "// `cycle.py gate` (AGENTS.md §7.1). Every TODO below is a decision the bytes do not",
        "// make on their own.",
        "",
        abi_line(d),
        f"// size: {d.size if d.size is not None else '?'} B, "
        f"{len(d.listing)} instruction(s), {len(d.todos)} TODO(s)",
        "",
        "// listing",
    ]
    out += [f"//   {line}" for line in d.listing]
    out += ["", f"uint32_t {convention(d)} RCF_Draft_" + f"{d.va:08X}" + "("]
    body = ", ".join(params)
    out.append(f"    {body}) {{" if body else ") {")
    for name in sorted(d.regs):
        if name in mapped:
            continue                      # incoming register parameter, not a local
        if name in d.f32:
            continue                      # declared as a float lane below
        out.append(f"    uint32_t {name} = 0u;")
    dead = set()
    for name in d.push_temps:
        # A capture whose consuming `call` is itself refused leaves a binding nobody reads:
        # drop both the declaration and the assignment rather than show a value that went
        # nowhere. The refusal that ate the call stays, with its TODO.
        uses = sum(len(re.findall(rf"\b{name}\b", code)) for code, _ in d.lines)
        uses += sum(len(re.findall(rf"\b{name}\b", alias)) for alias in d.aliases)
        if uses <= 1:
            dead.add(name)
    for name in d.push_temps:
        if name in dead:
            continue
        # The word a `push` put on the stack, bound where it was pushed: the body rewrites
        # the register or the slot before the word is used, so the call needs the old value.
        out.append(f"    uint32_t {name} = 0u;")
    for name in d.flag_temps:
        out.append(f"    uint32_t {name} = 0u;")
    for name in d.wide_temps:
        out.append(f"    uint64_t {name} = 0;")
    for name in sorted(d.f32):
        out.append(f"    float {name} = 0.0f;")
    for disp in sorted(d.frame, reverse=True):
        kind, width = d.frame[disp]
        if kind == "union":
            ctype = f"union {{ {INT.get(width, 'uint32_t')} u; float f; }}"
            out.append(f"    {ctype} {d.slot(disp)} = {{}};")
        else:
            ctype = "float" if kind == "float" else INT.get(width, "uint32_t")
            out.append(f"    {ctype} {d.slot(disp)} = 0;")
    if d.frame_va:
        out += [
            f"    // `[ebp - n]` is handed out by address, so the frame block is guest memory the",
            f"    // draft allocates itself (AGENTS.md §7.2) instead of a C++ local -- {d.frame_span}"
            f" B, uninitialised",
            "    // exactly as the stack slot it replaces, and freed before every return.",
            f"    uint32_t frame_block = rc::crt::RCF_Crt_Malloc(0x{d.frame_span:X}u);",
        ]
    if d.arg_block:
        init = ", ".join(f"arg{i}" for i in range(1, arity + 1))
        out += [
            f"    // `[ebp + 8]` is handed out by address, so the caller's argument slots live in",
            f"    // one guest-addressable block, initialised in the caller's order.",
            f"    uint32_t arg_block[{arity}] = {{ {init} }};",
            f"    uint32_t arg_block_va = "
            f"static_cast<uint32_t>(reinterpret_cast<uintptr_t>(arg_block));",
        ]
    else:
        for arg in range(1, arity + 1):
            if (arg + 1) * 4 not in d.args:     # arg1 sits at [ebp+8], arg2 at [ebp+12]
                out.append(f"    (void)arg{arg};")
    if force_fastcall0 and not d.ecx_live:
        out.append("    (void)self;")
    if d.ecx_live:
        out.append("    // ECX is read before it is written: it is `self`, thiscall.")
    if d.edx_in:
        out.append("    // EDX is read before it is written: it is `arg_edx`, incoming fastcall arg.")
    for alias in d.aliases:
        out.append(f"    {alias}")
    out.append("")
    freed = False
    labels = sorted(d.labels)
    last_addr = -1
    for code, tag in d.lines:
        addr = int(tag, 16) if tag and all(c in "0123456789ABCDEF" for c in tag) else None
        if addr is not None and addr >= last_addr:
            # Emit every jump target up to this instruction in listing order: a target whose
            # instruction has no code line of its own (a no-op the drafter dropped) still
            # needs its label before the next emitted statement.
            while labels and labels[0] <= addr:
                out.append(f"{d.labels[labels.pop(0)]}:")
            last_addr = addr
        if code:
            if d.ecx_live:
                code = re.sub(r"\becx\b", "self", code)
            if d.edx_in:
                code = re.sub(r"\bedx\b", "arg_edx", code)
            for reg in d.incoming_extra:
                code = re.sub(rf"\b{reg}\b", f"arg_{reg}", code)
        if code:
            if any(code.startswith(f"{name} = ") for name in dead):
                continue
            if d.frame_va and code.startswith("return "):
                out.append("    rc::crt::RCF_Crt_Free(frame_block);")
                freed = True
            out.append(f"    {unmember(d, code)}  // {tag}")
        elif tag:
            out.append("")
    for addr in labels:
        out.append(f"{d.labels[addr]}:")
    if d.frame_va and not freed:
        out.append("    rc::crt::RCF_Crt_Free(frame_block);")
    out.append("}")
    return out


WHY = [
    ("ABI: ", "unsupported ABI (full CFG model)"),
    ("indirect jump", "indirect jump (needs an RWX page)"),
    ("indirect call", "indirect call (needs a logger stub)"),
    ("does not resolve", "call with an unresolved epilogue"),
    ("a pushed word is not modelled", "call arity from pushed words"),
    ("lea ", "lea of a frame block or an object"),
    ("the word was pushed before the call", "pop of a word a call clobbered"),
    ("pop at", "pop from the caller's stack"),
    ("never consumed", "pushed word left on the stack"),
    ("flags are older", "flags already clobbered"),
    ("count register", "rep/movs count register"),
    ("of its last iteration", "rep string compare/scatter: the last iteration's flags"),
    ("parity flag", "parity flag (PF), which no line spells out"),
    ("scalar double form", "scalar double (an XMM double lane)"),
    ("the flag it tests", "a condition outside the jump table"),
    ("EDX:EAX", "mul/div EDX:EAX"),
    ("destination not modelled", "destination operand"),
    ("source not modelled", "source operand"),
    ("no rule in the drafter", "no rule for the mnemonic"),
]


def why(text):
    for needle, label in WHY:
        if needle in text:
            return label
    return "other"


def _stats_one(item):
    """One body's contribution to `--stats`, as scalars so nothing large crosses a pipe.

    `draft()` is a pure function of the body's bytes, so this is the same answer the serial
    loop computes; what comes back is only the counts and the TODO texts, never the `Draft`.
    """
    _size, va = item
    try:
        d = draft(va, A.disassembler())
    except SystemExit:
        return (va, "failed", 0, (), False)
    return (va, "ok", len(d.todos), tuple(d.todos), bool(d.no_epilogue))


def stats(with_why=False, workers=None):
    import poolsurvey

    data = poolsurvey.survey()
    clean = sorted(data["clean"])
    total = len(clean)
    # The reduce runs in `clean` order, which is the order the serial loop used, so a tie in
    # `sorted(kinds, key=...)` keeps the same label and the table is byte-identical.
    answers = W.run("draftbody:_stats_one", clean, workers=workers, refuse_exit=True)
    zero = 0
    epilogue = 0
    hist = {}
    kinds = {}
    bodies = {}
    failures = 0
    for va, status, ntodos, todos, no_epilogue in answers:
        if status == "failed":
            failures += 1
            continue
        hist[ntodos] = hist.get(ntodos, 0) + 1
        for text in todos:
            label = why(text)
            kinds[label] = kinds.get(label, 0) + 1
            bodies.setdefault(label, set()).add(va)
        if not ntodos:
            zero += 1
        if no_epilogue:
            epilogue += 1
    pct = 100.0 * zero / total if total else 0.0
    out = ["# Drafter coverage", "",
           f"{total} clean candidate bodies; {zero} draft with no TODO ({pct:.1f} %).", "",
           "| TODO lines | bodies |", "|---:|---:|"]
    for key in sorted(hist):
        out.append(f"| {key}{'+' if key == max(hist) else ''} | {hist[key]} |")
    if epilogue:
        out += ["", f"{epilogue} of those {total} stop before their epilogue: the listing ends on "
                    f"a call that does not return, so no draft of them can be decision-free."]
    if failures:
        out += ["", f"{failures} body/bodies do not decode at all."]
    if with_why:
        out += ["", "| what blocks a draft | bodies | TODO lines |", "|---|---:|---:|"]
        for label in sorted(kinds, key=lambda k: -len(bodies[k])):
            out.append(f"| {label} | {len(bodies[label])} | {kinds[label]} |")
    out.append("")
    return out


def shape_of(insns):
    """Instruction-shape key of a body: registers kept, immediates and displacements wildcarded.

    Call and branch targets are wildcarded too, because a lane's members differ exactly in the
    absolute slots, the callee rel32s and the vtable immediates they name. The frame size of a
    `ret N` stays: it is the convention, not a value.
    """
    import capstone.x86 as X

    key = []
    for insn in insns:
        parts = []
        for op in insn.operands:
            if op.type == X.X86_OP_REG:
                parts.append(insn.reg_name(op.reg))
            elif op.type == X.X86_OP_IMM:
                parts.append(str(op.imm) if insn.mnemonic == "ret" else "?")
            elif op.type == X.X86_OP_MEM:
                base = insn.reg_name(op.mem.base) if op.mem.base else ""
                index = insn.reg_name(op.mem.index) if op.mem.index else ""
                parts.append(f"[{base}+{index}*{op.mem.scale}]")
            else:
                parts.append("?")
        key.append(insn.mnemonic + (" " + ",".join(parts) if parts else ""))
    return "|".join(key)


def family(va):
    """Every clean candidate body that has the same instruction shape as `va`."""
    import poolsurvey

    cap = A.disassembler()
    if not cap:
        raise SystemExit("[draftbody] capstone is required: pip install capstone")
    md = cap[0]
    data = poolsurvey.survey()
    clean = data["clean"]

    def bodies(target):
        row = A.function_row(target)
        size = int(row["size_bytes"]) if row else 0
        raw = bytes(A.guest_image().read_va(target, min(size or 400, 512)))
        return list(md.disasm(raw, target))

    want = shape_of(bodies(va))
    members = []
    for size, target in sorted(clean):
        if shape_of(bodies(target)) == want:
            members.append((size, target))
    out = [f"# Family of {va:#010x}", "",
           f"{len(members)} clean bodies share the shape; "
           f"{len({s for s, _ in members})} distinct sizes.", "",
           "| VA | bytes |", "|---|---:|"]
    for size, target in members:
        out.append(f"| {target:#010x} | {size} |")
    out.append("")
    return out


def _batch_one(item):
    """Is this body a decision-free draft? A predicate only, so the pool pays no transfer.

    The parent ranks the answers and renders the winners itself; `draft()` is pure, so that
    second pass over at most `count` bodies is the same computation the serial loop did.
    """
    size, va = item
    try:
        d = draft(va, A.disassembler())
    except SystemExit:
        return None
    if d.todos or size < 16 or len(d.listing) < 6:
        return None                       # a real body, not a one-instruction stub
    return (size, va)


def batch(count, out, workers=None):
    """Write the smallest drafts the drafter can finish alone: a lane's starting set."""
    import poolsurvey

    data = poolsurvey.survey()
    plan = W.run("draftbody:_batch_one", sorted(data["clean"]), workers=workers,
                 refuse_exit=True)
    rows = [row for row in plan if row is not None]
    # `imap` returns in submission order, so this sort sees the same input either way and the
    # written set is identical however many workers ran.
    rows.sort()
    out.mkdir(parents=True, exist_ok=True)
    cap = A.disassembler()
    for size, va in rows[:count]:
        d = draft(va, cap)
        path = out / f"{va:08x}.cpp"
        path.write_text("\n".join(render_file(d)) + "\n", encoding="utf-8", newline="\n")
        print(f"{va:#010x} {size:4d} B  {path}")
    print(f"[draftbody] {count} of {len(rows)} decision-free bodies")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("va", nargs="?", help="guest VA of the function to draft")
    ap.add_argument("--write", action="store_true", help="write the draft under assets/logs/drafts")
    ap.add_argument("--out", default="assets/logs/drafts", help="draft directory")
    ap.add_argument("--stats", action="store_true", help="measure the drafter over the clean pool")
    ap.add_argument("--why", action="store_true", help="with --stats: what blocks each draft")
    ap.add_argument("--batch", type=int, default=0,
                    help="write the N smallest drafts that need no decision at all")
    ap.add_argument("--workers", type=int, default=None,
                    help="processes for --stats/--batch (default: min(CPUs, 8); 1 = serial)")
    args = ap.parse_args()

    if args.stats:
        print("\n".join(stats(args.why, args.workers)))
        return 0
    if args.batch:
        return batch(args.batch, Path(args.out), args.workers)
    if not args.va:
        ap.error("a VA, or --stats")
    va = int(args.va, 0)
    d = draft(va)
    text = "\n".join(render_file(d))
    if args.write:
        path = Path(args.out) / f"{va:08x}.cpp"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8", newline="\n")
        print(f"[draftbody] wrote {path} ({len(d.todos)} TODO)")
        return 0
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
