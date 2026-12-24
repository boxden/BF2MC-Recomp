"""Generate simple, direct-call bodies 1:1 from machine code (EV-5296 onward).
Selection is narrow on purpose: untranslated bodies the common Effect stand
can carry (see accel.effect_member), at least 5 B so the patch layer can
probe them, no x87/SSE float state, a draftbody translation with zero
TODOs, and constants that fit the stand's replay slots. A body may call
further guest functions when every call is direct to an address inside
the image: both sides of the stand then run the original callee on the
same fixture, so the comparison stays honest. An indirect call, a slot
call, a frame dereference or a member whose `ecx_live` disagrees with the
stand's convention is refused, and every refusal is printed as a tally,
never guessed past.
The body text comes from draftbody.py (one C++ line per machine
instruction). This script only makes mechanical changes: parameter names
(`self` -> `self_va`), unsigned literals for guest addresses, and labels
for `goto L_<addr>` targets that draftbody emits without definitions
(a target instruction folded into a compare+jcc has no line of its own, so
the label goes before the first line whose address reaches it).
Placement reuses the project's own machinery: cycle.py scaffold for the
skeleton, accel.write_body for the definition, accel.place_effect_rows
for the Effect stand rows. Verification is that stand: original bytes vs
translation on identical planted blocks, return compared under the
member mask, whole self block compared. No expected value comes from
this generator.
Usage:
  python tools/scripts/gen_simple.py --ev EV-XXXX --count 12
  python tools/scripts/gen_simple.py --ev EV-XXXX --va 0x0030f529
  python tools/scripts/gen_simple.py --dry-run --count 12
`--ev` is the first id of a series, not one id for the batch: body i takes
`EV-<base+i>`, because `kInfo`, the EVIDENCE.md section and `progress.py`
all key on one id per translated function.
After a real run: write assets/logs/accel/<va>/evidence.md + todo.md per
body, then `accel.py book` and one `cycle.py gate` (AGENTS.md section 7).
"""
import argparse
import pathlib
import re
import subprocess
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import accel as A
import cycle
import draftbody as D
ROOT = A.ROOT
NS = "obj"
PATCH_LEN = 5
def run(args):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True)
def stack_params(call):
    """Stack words in the signature: kThiscall1/kStdcall1/kCdecl1 carry one."""
    for prefix in ("kThiscall", "kStdcall", "kCdecl"):
        if call.startswith(prefix):
            return int(call[len(prefix):])
    return 0
def address_tags(lines):
    """(index, address) for each body line carrying its `// <HEX>` tag."""
    out = []
    for i, line in enumerate(lines):
        m = re.search(r"//\s*([0-9A-F]+)\s*$", line)
        if m:
            out.append((i, int(m.group(1), 16)))
    return out
def insert_labels(cleaned):
    """Define draftbody's `goto L_<ADDR8>` targets before their first line."""
    join = "\n".join(cleaned)
    defined = set(re.findall(r"^\s*(L_[0-9A-Fa-f]{8})\s*:", join, re.M))
    targets = sorted({int(x, 16) for x in re.findall(
        r"\bL_([0-9A-Fa-f]{8})\b", join)
        if f"L_{int(x, 16):08X}" not in defined
        and f"L_{int(x, 16):08X}" not in {d.upper() for d in defined}})
    if not targets:
        return cleaned
    at = {}
    for index, addr in address_tags(cleaned):
        at.setdefault(addr, index)
    # A folded target has no line of its own: use the next tagged line.
    tagged = sorted(at.items(), key=lambda kv: kv[1])
    out = []
    ti = 0
    for line in cleaned:
        m = re.search(r"//\s*([0-9A-F]+)\s*$", line)
        if m:
            tagv = int(m.group(1), 16)
            while ti < len(targets) and targets[ti] <= tagv:
                out.append(f"    L_{targets[ti]:08X}: ;")
                ti += 1
        out.append(line)
    while ti < len(targets):
        out.append(f"    L_{targets[ti]:08X}: ;")
        ti += 1
    return out
FLOAT_DECL_RE = re.compile(
    r"^(?:float xmm\d+ = 0\.0f;"
    r"|float v_[0-9A-Fa-f]+ = 0;"
    r"|union \{ uint32_t u; float f; \} v_[0-9A-Fa-f]+ = \{\};)$")
FLOAT_SAFE_RE = re.compile(
    r"^(?:xmm\d+ = 0\.0f;"
    r"|xmm\d+ = arg\d+;"
    r"|xmm\d+ = guest::ref<float>\([^;]+\);"
    r"|guest::ref<float>\([^;]+\) = xmm\d+;"
    r"|v_[0-9A-Fa-f]+ = xmm\d+;"
    r"|xmm\d+ = v_[0-9A-Fa-f]+;"
    r"|v_[0-9A-Fa-f]+\.f = xmm\d+;"
    r"|xmm\d+ = v_[0-9A-Fa-f]+\.f;"
    r"|[A-Za-z_][A-Za-z0-9_]* = v_[0-9A-Fa-f]+\.u;"
    r"|v_[0-9A-Fa-f]+\.u = arg\d+;)$")
# Scalar SSE arithmetic and compares that draftbody already emits from the listing
# (EV-XXXX float closure): a value is an XMM lane, a float frame slot, or a
# `guest::ref<float>` read. Anything else is still refused as unsupported float state.
_FLOAT_EXPR = (r"(?:xmm\d+|v_[0-9A-Fa-f]+(?:\.[fF])?|"
               r"guest::ref<float>\([^;]+\))")
_FLOAT_OP = r"(?:>=|<=|==|!=|>|<)"
FLOAT_COPY_RE = re.compile(r"^xmm\d+ = xmm\d+;$")
FLOAT_OP_RE = re.compile(
    rf"^xmm\d+ = {_FLOAT_EXPR} [+*/-] {_FLOAT_EXPR};$")
FLOAT_CMP_RE = re.compile(
    rf"^if \((?:\(|!\(){_FLOAT_EXPR} {_FLOAT_OP} {_FLOAT_EXPR}\)\) goto L_[0-9A-F]+;$")
FLOAT_CAST_RE = re.compile(
    r"^xmm\d+ = static_cast<float>\(static_cast<int32_t>\("
    r"(?:[A-Za-z_][A-Za-z0-9_]*|guest::ref<uint32_t>\([^;]+\))\)\);$")
def float_line_safe(code):
    return bool(FLOAT_DECL_RE.match(code) or FLOAT_SAFE_RE.match(code)
                or FLOAT_COPY_RE.match(code) or FLOAT_OP_RE.match(code)
                or FLOAT_CMP_RE.match(code) or FLOAT_CAST_RE.match(code))
def float_arg_unions(cleaned):
    """Spell stack argument words used as floats as union bit copies: the stack word
    is bits, never an integer to convert to float numerically. Covers moves both ways
    and arguments read as arithmetic or compare operands. Returns new lines with the
    unions declared up front."""
    unions = {}
    out = []
    for line in cleaned:
        m = re.match(r"^(xmm\d+) = (arg\d+);(\s*(?://.*)?)$", line.strip())
        if m:
            xmm, arg, tail = m.group(1), m.group(2), m.group(3)
            if xmm not in unions:
                unions[xmm] = f"v_{0x100 + len(unions):X}"
            v = unions[xmm]
            out.append(f"{v}.u = {arg};{tail}")
            out.append(f"{xmm} = {v}.f;")
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*) = (xmm\d+);(\s*(?://.*)?)$",
                     line.strip())
        if m and not m.group(1).startswith(("xmm", "v_")):
            dest, xmm, tail = m.group(1), m.group(2), m.group(3)
            if xmm not in unions:
                unions[xmm] = f"v_{0x100 + len(unions):X}"
            v = unions[xmm]
            out.append(f"{v}.f = {xmm};{tail}")
            out.append(f"{dest} = {v}.u;")
            continue
        m = re.match(rf"^(.+?) (arg\d+)(\)\) goto L_[0-9A-F]+;)(\s*(?://.*)?)$",
                     line.strip())
        if m and m.group(1).startswith(("if ((xmm", "if (!(xmm")) and \
                re.search(r"xmm\d+ (?:>=|<=|==|!=|>|<)$", m.group(1)):
            head, arg, rest, tail = m.groups()
            key = ("arg", arg)
            if key not in unions:
                unions[key] = f"v_{0x100 + len(unions):X}"
            v = unions[key]
            out.append(f"{v}.u = {arg};")
            out.append(f"{head} {v}.f{rest}{tail}")
            continue
        m = re.match(rf"^(xmm\d+ = xmm\d+ [+*/-] )(arg\d+)(;\s*(?://.*)?)$",
                     line.strip())
        if m:
            head, arg, tail = m.groups()
            key = ("arg", arg)
            if key not in unions:
                unions[key] = f"v_{0x100 + len(unions):X}"
            v = unions[key]
            out.append(f"{v}.u = {arg};")
            out.append(f"{head}{v}.f{tail}")
            continue
        out.append(line)
    if unions:
        decls = [f"union {{ uint32_t u; float f; }} {v} = {{}};"
                 for v in unions.values()]
        out = decls + out
    return out
def body_lines(member, draft):
    """Body lines (no signature) from a zero-TODO draft, or (None, why)."""
    rendered = D.render_file(draft)
    sigs = [i for i, line in enumerate(rendered) if "RCF_Draft_" in line]
    if not sigs:
        return None, "no signature in draft"
    j = sigs[0]
    while j < len(rendered) and not rendered[j].rstrip().endswith(") {"):
        j += 1
    if j >= len(rendered):
        return None, "no signature brace in draft"
    body = rendered[j + 1:-1]
    while body and not body[-1].strip():
        body.pop()
    cleaned = []
    for line in body:
        text = line.strip()
        if text.startswith("// ECX is read"):
            continue
        if text.startswith("// TODO"):
            return None, "TODO leaked into body"
        cleaned.append(re.sub(r"\bself\b", "self_va", line).rstrip())
    cleaned = [re.sub(r"static_cast<uint32_t>\((-?\d+)\)",
                      lambda m: f"0x{int(m.group(1)) & 0xFFFFFFFF:08X}u", l)
               for l in cleaned]
    cleaned = [l for l in cleaned if "RCF_Draft_" not in l]
    cleaned = insert_labels(cleaned)
    cleaned = float_arg_unions(cleaned)
    text = "\n".join(cleaned)
    if ("frame_block" in text or "RCF_Crt_Malloc" in text) and not member.get("direct_va"):
        return None, "frame block guest malloc"
    for line in cleaned:
        code = re.sub(r"\s*//.*$", "", line).strip()
        if "xmm" in code or "float " in code:
            if not float_line_safe(code):
                return None, "unsupported float state"
    written = set()
    for line in cleaned:
        code = re.sub(r"\s*//.*$", "", line).strip()
        if not code or code.startswith(("uint32_t ", "int32_t ", "uint16_t ",
                                       "int16_t ", "uint8_t ", "int8_t ",
                                       "float ", "double ", "union ", "struct ")):
            # draftbody initializes every frame slot it declares (`v_4 = 0;`), so a
            # declared-with-initializer local is defined before any later use.
            for name in re.findall(r"\b(v_[0-9A-Fa-f]+)\s*=(?!=)", code):
                written.add(name)
            continue
        m = re.match(r"^(v_[0-9A-Fa-f]+)(?:\.[A-Za-z]+)?\s*=(?!=)", code)
        if m:
            written.add(m.group(1))
            code = code[m.end():]
        for name in re.findall(r"\bv_[0-9A-Fa-f]+\b", code):
            if name not in written:
                return None, "reads uninitialized frame slot"
    if "goto" in text and not re.search(r"^\s*L_[0-9A-F]+:", text, re.M):
        return None, "goto without label"
    return cleaned, ""
def refusal(member, known):
    """Why the stand/member cannot carry this body, or None to draft it."""
    va = member["va"]
    if va in known:
        return "translated"
    patched = A.hle_patches.why_overlap(va, member["size"])
    if patched:
        return patched
    if member["size"] < PATCH_LEN:
        return "too short for the 5-byte patch"
    if member.get("imms_dropped"):
        return "constants beyond stand slots"
    if A.effect_row(member) is None:
        return "no stand row"
    # The draft may read a stack word the signature does not carry
    # (0x001882d8 reads [esp+4] under kThiscall0): refuse before scaffolding.
    if member.get("reads", 0) > stack_params(member["call"]):
        return "stack word beyond signature"
    direct_va = member.get("direct_va")
    direct_specs = member.get("direct_targets") or (
        [{"target": direct_va, "kind": member.get("direct_kind"),
          "pops": member.get("direct_pops"), "args": member.get("direct_args"),
          "ecx": member.get("direct_ecx"), "edx": member.get("direct_edx")}]
        if direct_va else [])
    direct_target_set = {int(spec["target"]) for spec in direct_specs}
    if direct_va:
        # A translated target stays callable: DirectCallScope's CodeSwap writes the recorder
        # jump over the 5-byte entry on both passes and restores the patch-layer jump on exit,
        # so the target body (original or translated) never runs. EV-6418.
        for target in sorted(direct_target_set):
            if target < 0x10000 or target >= 0x20000000:
                return f"direct target {target:#010x} is outside the image"
    # The stand compares EAX under the member mask, so the return of a
    # call must be decided inside the callee. When the body's last action
    # before `ret` is a call to a callee that never writes EAX
    # (0x00172a33 adds 0xc to ECX and calls 0x0016ef5f, which only stores
    # through ECX), the return is the caller's residue and the two sides
    # differ. Accepted 0x00213670 also advances ECX, but its callee
    # 0x0021b110 loads EAX, so it stays.
    # A direct call is compared with the same original callee on both sides, so the callee
    # must itself be light for the fixture: no TEB thread state, no x87, no division, no
    # kernel import through the IAT, and no call through a slot. The check walks the direct
    # callee graph to a small depth and refuses the first heavy callee it finds
    # (0x0017cb32 calls 0x0017f622, which reads FS:[0x24] and calls KeBugCheck).
    cap = A.disassembler()
    if cap:
        md, _gi, _gj, _grp_ret, op_imm, op_mem = cap
        # Last-call rule (see above): if the body's final action before
        # `ret` is a call, that callee must write the EAX family. The
        # residue is harmless when the body itself writes EAX after the
        # call (0x0016f10d calls 0x0016efff then zeroes EAX), so only the
        # tail call matters. Scan the whole callee by its recorded size.
        _eax = {"eax", "ax", "al", "ah"}
        def _writes_eax(_addr):
            _row = A.function_row(_addr)
            _span = int(_row["size_bytes"]) if _row else 512
            _craw = bytes(A.guest_image().read_va(_addr, _span))
            return any(
                _ci.operands and _ci.operands[0].type == 1
                and md.reg_name(_ci.operands[0].reg) in _eax
                and _ci.mnemonic not in ("cmp", "test", "push")
                for _ci in md.disasm(_craw, _addr))
        def _fully_writes_eax(_addr):
            # First full-width EAX write before any call or ret.
            _row = A.function_row(_addr)
            _span = int(_row["size_bytes"]) if _row else 512
            _craw = bytes(A.guest_image().read_va(_addr, _span))
            for _ci in md.disasm(_craw, _addr):
                if _ci.mnemonic in ("ret", "call"):
                    return False
                if _ci.operands and _ci.operands[0].type == 1 \
                   and md.reg_name(_ci.operands[0].reg) == "eax" \
                   and _ci.mnemonic not in ("cmp", "test", "push"):
                    return True
            return False
        try:
            _raw = bytes(A.guest_image().read_va(va, member["size"]))
            _ins = list(md.disasm(_raw, va))
            if direct_va:
                # The recorder counts every execution of the call. Without a validated
                # acyclic forward-only CFG (`direct_dynamic` in effect_member) a branch can
                # skip or repeat a call, so only a straight-line single-return body is
                # guaranteed to execute each static call exactly once. A dynamic member is
                # compared on observed counts by the stand; stale rows without that proof
                # still take this refusal.
                _dynamic = bool(member.get("direct_dynamic"))
                if not _dynamic and any(_ix.mnemonic.startswith("j") or _ix.mnemonic in
                                        ("loop", "loope", "loopne", "jecxz", "jcxz")
                                        for _ix in _ins):
                    return "direct call under branch"
                if not _dynamic and sum(1 for _ix in _ins
                                        if _ix.mnemonic in ("ret", "retf")) != 1:
                    return "direct call body with multiple returns"
            _last_call = None
            for _i, _in in enumerate(_ins):
                if _in.mnemonic == "call" and _in.operands and _in.operands[0].type == op_imm:
                    _rest = _ins[_i + 1:]
                    if all(_r.mnemonic in ("pop", "mov", "ret") for _r in _rest):
                        _after = [_r for _r in _rest if _r.mnemonic == "mov"
                                  and _r.operands and _r.operands[0].type == 1
                                  and md.reg_name(_r.operands[0].reg) in _eax]
                        if not (_after and md.reg_name(_after[0].operands[0].reg) == "eax"):
                            _last_call = _in.operands[0].imm & 0xFFFFFFFF
                        if not direct_va and _last_call is not None and not _writes_eax(_last_call):
                            return f"last callee {_last_call:#010x} leaves EAX (caller residue)"
        except Exception:
            pass
        # Pointer-step loop rule: a call inside a backward/forward loop
        # whose step registers are compared against a bound register
        # (0x00066de0 steps ESI/EDI by 0xb4 until ESI meets EBX) walks
        # pointers the stand cannot plant as a matching pair. Refuse a
        # body whose call sits inside a conditional backward jump and
        # whose step (add/sub of esi/edi) is bounded by a cmp of the
        # stepped register against another register.
        try:
            _txts = [t for _a, t in (member.get("insns") or [])]
            _joined = " ".join(_txts)
            _has_step = any(s in _joined for s in ("add esi,", "add edi,", "sub esi,", "sub edi,"))
            _has_cmp_reg = bool(re.search(r"cmp (esi|edi), (ebx|esi|edi|edx|ecx|eax)\b", _joined))
            _has_back = any(re.search(r"\b(jne|je|jnz|jz|jb|jae|jbe|ja|jl|jge|jle|jg)\s+0x[0-9a-f]+", t) for t in _txts)
            if _has_step and _has_cmp_reg and _has_back and "call" in _joined \
                    and not (member.get("arg_loop_start") is not None
                             and member.get("arg_loop_step")):
                return "pointer stepped in call loop"
        except Exception:
            pass
        # Loop-with-call rule (EV-5300): a conditional backward branch whose
        # span contains a direct call loops on stand-planted arguments, and
        # the guest args (e.g. 0x0010d550's pointer pair, 0x0030debc's
        # callee answer) can keep the loop alive forever -- the original
        # side never returns, so no case finishes and diff hangs instead of
        # naming the body. Refuse any call inside a backward-branch span;
        # call-free loops still draft (they end on arithmetic alone).
        try:
            _raw2 = bytes(A.guest_image().read_va(va, member["size"]))
            _ins2 = list(md.disasm(_raw2, va))
            _calls = [(_ix.address) for _ix in _ins2
                      if _ix.mnemonic == "call" and _ix.operands
                      and _ix.operands[0].type == op_imm]
            for _ix in _ins2:
                if _ix.mnemonic.startswith("j") and _ix.mnemonic not in ("jmp",) \
                        and _ix.operands and _ix.operands[0].type == op_imm:
                    _tgt = _ix.operands[0].imm & 0xFFFFFFFF
                    if _tgt < _ix.address and any(
                            _tgt <= _c <= _ix.address for _c in _calls) \
                            and not (member.get("arg_loop_start") is not None
                                     and member.get("arg_loop_step")):
                        return "call inside conditional loop (stand args may not terminate)"
        except Exception:
            pass
        # Windows the stand plants for THIS body: an absolute store inside one of
        # them is compared; a store anywhere else is shared state the two sides
        # cannot each own, so the second side reads the first side's write.
        windows = set(member.get("windows") or [])
        seen, frontier = set(), [va]
        for _depth in range(1 if direct_va else 5):
            nxt = []
            for cur in frontier:
                if cur in seen:
                    continue
                seen.add(cur)
                # Scan the whole callee by its recorded size, not to the
                # first `ret`: 0x0018bac4 has an early `ret` on one path and
                # its indirect calls (0x0018baf2, 0x0018bb11) sit after it.
                if cur == va:
                    span = member["size"]
                else:
                    crow = A.function_row(cur)
                    try:
                        span = int(crow["size_bytes"]) if crow else 512
                    except (TypeError, ValueError):
                        span = 512
                try:
                    raw = bytes(A.guest_image().read_va(cur, span))
                except Exception:
                    continue
                try:
                    _cur_insns = list(md.disasm(raw, cur))
                except Exception:
                    continue
                _cur_nonzero_divs = A.effect_nonzero_divisors(_cur_insns, cur, span)
                for insn in _cur_insns:
                    if cur != va:
                        # A callee that stores to an absolute address the stand
                        # does not plant (0x003144e4 -> 0x00313728 writes
                        # 0x498fa4/0x498fa8) mutates shared image state: both
                        # sides run the same bytes against the same dword, so
                        # the comparison sees the first side's write.
                        for operand in insn.operands:
                            if operand.type == op_mem and not operand.mem.base \
                               and not operand.mem.index \
                               and operand.access & 0x2:
                                addr = operand.mem.disp & 0xFFFFFFFF
                                if addr not in windows:
                                    return (f"callee writes absolute {addr:#010x} "
                                            f"outside windows at {cur:#010x}")
                        # CRT registration/free helpers (_atexit/XMemFree and
                        # friends) keep their own table in the image; calling
                        # them once per side changes the second side's answer.
                        row = A.function_row(cur)
                        cname = row["name"] if row else ""
                        if cname.startswith(("_", "XMem", "XPhysical", "Local",
                                            "Heap", "Kernel", "Nt", "Rtl")) \
                           or "atexit" in cname or "onexit" in cname:
                            return f"callee is CRT/heap {cname} at {cur:#010x}"
                    if "fs:" in insn.op_str or "gs:" in insn.op_str:
                        return f"callee reads thread state at {cur:#010x}"
                    if insn.mnemonic in ("div", "idiv") and insn.address not in _cur_nonzero_divs:
                        return f"callee divides at {cur:#010x}"
                    if insn.mnemonic in ("int", "into", "sysenter", "syscall"):
                        return f"callee traps at {cur:#010x}"
                    # Direct bodies own their float state: draftbody renders the
                    # `xorps`/`movss` patterns and body_lines accepts only the
                    # safe ones. A callee still may not touch XMM.
                    if cur != va and ("xmm" in insn.op_str
                                      or insn.mnemonic.startswith("movss")):
                        return f"callee uses float state at {cur:#010x}"
                    if insn.mnemonic.startswith("f") and insn.address - cur < len(raw) and raw[insn.address - cur] in range(0xD8, 0xE0):
                        return f"callee uses x87 at {cur:#010x}"
                    if insn.mnemonic == "call":
                        if not insn.operands or insn.operands[0].type != cap[4]:
                            return f"callee calls indirectly at {cur:#010x}"
                        target = insn.operands[0].imm
                        if 0x10000000 <= target < 0x20000000:
                            return f"callee is outside the image at {cur:#010x}"
                        if direct_va:
                            if (target & 0xFFFFFFFF) not in direct_target_set:
                                return (f"direct body calls unexpected "
                                        f"{target & 0xFFFFFFFF:#010x}")
                            continue
                        # A translated callee is installed as a patch stub in
                        # the guest image, and the direct-call form reaches
                        # the VA, not the C++ body: the original side runs
                        # the guest bytes while the translated side runs the
                        # stub's host code (0x00026540 -> 0x0002a0b0, the
                        # naked EV-0415 body, returned 0x0002A001 where the
                        # original kept the caller's upper EAX bits).
                        if (target & 0xFFFFFFFF) in known \
                           and not _fully_writes_eax(target & 0xFFFFFFFF):
                            return f"callee is translated at {cur:#010x}"
                        nxt.append(target)
                    if insn.mnemonic == "jmp" and cur != va:
                        # A tail jump out of a callee (0x00288c60 jmp
                        # 0x003439a0) leaves the call frame unbalanced for
                        # the stand; it is not a call the graph can follow.
                        # An unconditional jump whose target stays inside the
                        # callee's own span is ordinary control flow inside the
                        # callee (0x00017fe0 jumps 0x17ff3->0x17ff8 within its
                        # 241 B), so only a jump that leaves the span is refused.
                        _inside = bool(insn.operands) and insn.operands[0].type == cap[4] \
                            and cur <= insn.operands[0].imm < cur + span
                        if not _inside:
                            return f"callee tail-jumps at {cur:#010x}"
            frontier = nxt
            if not frontier:
                break
    return None
def draft_text(va, member):
    """(body_lines, why) for one member; why is '' on success."""
    try:
        draft = D.draft(va)
    except SystemExit:
        return None, "no draft"
    if draft.todos:
        return None, f"draft TODO {len(draft.todos)}"
    if draft.frame_va and not member.get("direct_va"):
        return None, "frame va"
    indirect = False
    for line in draft.listing:
        parts = line.split(None, 2)
        if len(parts) >= 2 and parts[1] == "call":
            rest = parts[2] if len(parts) > 2 else ""
            if not re.fullmatch(r"0x[0-9A-Fa-f]+", rest.strip()):
                indirect = True
                break
    if indirect:
        return None, "call not direct"
    if draft.ecx_live != member["call"].startswith("kThiscall"):
        return None, f"ecx_live={draft.ecx_live} member={member['call']}"
    lines, why = body_lines(member, draft)
    if lines is None:
        return None, why
    text = "\n".join(lines)
    for m in re.finditer(r"guest::ref<[^>]+>\(0x([0-9A-Fa-f]+)u\)", text):
        if int(m.group(1), 16) >= 0x10000000:
            return None, "absolute ref not planted"
    if "static_cast<uint32_t>(-" in text:
        return None, "signed cast leftover"
    # The draft may use a parameter name or a guest register the signature
    # does not carry: `arg1` under kCdecl0 (0x0030bdc2 pushes its own stack
    # word and reads it back as an argument) or an entry `ecx` that is never
    # written first (0x0027aea0 forwards the caller's ECX into a thiscall).
    # Neither is a local, so both must be refused before scaffolding.
    proto = A.effect_proto(member["call"], member["name"])
    for token in sorted(set(re.findall(r"\barg_[a-z]+\b", text))):
        if token == "arg_block":
            continue  # draft-local argument copy, not a parameter name
        declared = re.search(rf"\b{token}\s*[,)]", proto) is not None
        if not declared:
            return None, f"undeclared {token}"
    direct_va = member.get("direct_va")
    direct_specs = member.get("direct_targets") or (
        [{"target": direct_va, "kind": member.get("direct_kind"),
          "pops": member.get("direct_pops"), "args": member.get("direct_args"),
          "ecx": member.get("direct_ecx"), "edx": member.get("direct_edx")}]
        if direct_va else [])
    direct_by_target = {int(spec["target"]): spec for spec in direct_specs}
    if direct_va:
        want_calls = int(member.get("direct_calls", 1))
        if len(draft.calls) != want_calls:
            return None, f"direct draft calls={len(draft.calls)} stand={want_calls}"
        called_targets = []
        for call_meta in draft.calls:
            target = call_meta.get("target")
            spec = direct_by_target.get(int(target)) if target is not None else None
            if spec is None:
                return None, f"direct draft target={target!r} not in stand targets"
            for key, got, want in (
                    ("kind", call_meta.get("kind"), spec["kind"]),
                    ("pops", int(call_meta.get("pops", -1)), int(spec["pops"])),
                    ("arg_words", int(call_meta.get("arg_words", -1)),
                     int(spec["args"])),
                    ("ecx", bool(call_meta.get("ecx")), bool(spec["ecx"])),
                    ("edx", bool(call_meta.get("edx")), bool(spec["edx"]))):
                if got != want:
                    return None, (f"direct draft {key}={got!r} stand={want!r} "
                                  f"for target {int(target):#010x}")
            if len(call_meta.get("arg_exprs") or []) != int(call_meta.get("arg_words", -1)):
                return None, "direct draft arg expressions mismatch"
            called_targets.append(int(target))
        if set(called_targets) != set(direct_by_target):
            return None, "direct draft called targets differ from stand targets"
        for target in sorted(direct_by_target):
            if f"{target:#010x}" not in text:
                return None, f"direct draft call target {target:#010x} missing from body"
    # A raw `Fn_<VA>` cast carries no ECX. Such a call is right only when the
    # callee never reads ECX; when the drafter chose this form for an ECX-live
    # callee (guest_self_shape says dead, the callee's own call forwards ECX),
    # the translation enters it with garbage in ECX and the stand must fail.
    fns = sorted({int(m, 16) for m in re.findall(r"Fn_([0-9A-Fa-f]{8})\b", text)})
    if direct_va:
        # The recorder replaces the targets on both sides, so their bodies
        # never run and their own shape/callee demands are not the question. The
        # draft's rendered calls must still name the admitted targets only.
        raw_targets = sorted(target for target, spec in direct_by_target.items()
                             if spec["kind"] in ("cdecl", "stdcall"))
        if fns != raw_targets:
            return None, "direct draft raw Fn target mismatch"
    for target in ([] if direct_va else fns):
        shape = A.guest_self_shape(target)
        if shape is None:
            return None, f"callee {target:#010x} unresolved"
        pops, uses_ecx = shape
        if uses_ecx:
            return None, f"raw Fn call to ECX-live callee {target:#010x}"
        # A byte-inspecting classifier miss is still possible for a `ret 0`
        # callee that overwrites ECX, then calls another ECX-live callee.
        nested = A.callee_demands(target, A.disassembler())
        if nested is not None and nested["calls"]:
            inner = set()
            image = A.guest_image()
            cap = A.disassembler()
            raw_insns = list(cap[0].disasm(bytes(image.read_va(target, 400)), target))
            for insn in raw_insns:
                if insn.mnemonic == "ret":
                    break
                if insn.mnemonic == "call" and insn.operands and insn.operands[0].type == cap[4]:
                    inner.add(insn.operands[0].imm & 0xFFFFFFFF)
            for sub in inner:
                sub_shape = A.guest_self_shape(sub)
                if sub_shape is not None and sub_shape[1]:
                    return None, f"raw Fn call forwards ECX via {target:#010x}"
    local_ecx = re.search(r"uint32_t ecx\b", text) or re.search(r"uint32_t self_va\b", proto)
    if not local_ecx:
        # ECX is written first by the draft's own first use in these bodies
        # a read before any write means the caller's ECX is an input. The
        # then-unused local declaration proves nothing either way, so scan
        # the uses in order.
        for line in lines:
            stripped = re.sub(r"//.*$", "", line)
            if "ecx" not in stripped and "CL" not in stripped:
                continue
            if re.match(r"\s*uint32_t ecx\b", stripped):
                local_ecx = True
            elif re.search(r"\becx\b", stripped):
                lhs = stripped.split("=", 1)[0] if "=" in stripped else ""
                if re.search(r"\becx\b", lhs) and "==" not in stripped.split("=", 1)[0]:
                    local_ecx = True
                else:
                    return None, "ecx read before write"
            if local_ecx:
                break
    return lines, ""
def pick_members(count, only_vas=None, direct=False):
    """(picked, skipped_tally): picked is [(va, member, lines)]."""
    if only_vas:
        members = []
        for va in only_vas:
            member, err = A.effect_member(va, allow_calls=True, direct=direct)
            if member is None:
                print(f"[gen] {va:#010x} refused: {err}")
                continue
            members.append(member)
    else:
        scanned, err = (A.effect_queue(direct=True) if direct
                        else A.effect_scan(allow_calls=True))
        if err:
            print(f"[gen] effect scan error: {err}")
            return None, None
        members, refused = scanned
        members = sorted(members,
                         key=lambda m: (-m.get("callers", 0), m["size"], m["va"]))
        mode = "direct calls recorded" if direct else "direct calls allowed"
        print(f"[gen] effect pool ({mode}): {len(members)} members; "
              f"refused tally: {dict(sorted(refused.items(), key=lambda kv: -kv[1])[:8])}")
    known = cycle.translations()
    picked, skipped = [], {}
    for member in members:
        if len(picked) >= count:
            break
        why = refusal(member, known)
        if why is None:
            lines, why = draft_text(member["va"], member)
            if lines is not None:
                picked.append((member["va"], member, lines))
                print(f"[gen] pick {member['va']:#010x} {member['name']} "
                      f"{member['call']} {member['size']}B "
                      f"calls={member.get('calls', 0)} "
                      f"mask={member['ret_mask']:#010x} win={member['windows']}")
                continue
        skipped[why] = skipped.get(why, 0) + 1
    print(f"[gen] skipped: {skipped}")
    return picked, skipped
def rollback_scaffold(name, va):
    """Undo a scaffold whose body or stand row did not survive.

    Delegates to `accel.rollback_effect_scaffold` so every caller rolls back the same five
    places (cpp, header, registry, CMake, stand row) with the same CRLF-safe, idempotent
    code.  In particular a comparator row must never be dropped while its probe stays
    registered: `VerifyPatchLayer` then reports one probe short for every dropped row.
    """
    removed = A.rollback_effect_scaffold(name, va, NS)
    if not removed:
        print(f"[gen] rollback no-op for {name} ({va:#010x})")
def ev_series(ev, count):
    """`--ev EV-5320 --count 3` -> `EV-5320`, `EV-5321`, `EV-5322`.

    Every body owns one evidence id: `kInfo` carries it, `EVIDENCE.md` keys its section by it
    and `progress.py` counts unique ids. A batch that shared one id documented N bodies under
    one heading and counted one id for N translations, so the id is allocated per member here
    (in pick order, so a member that fails later leaves a gap rather than a duplicate).
    """
    match = re.fullmatch(r"(?:EV-)?(\d+)", ev.strip(), re.I)
    if not match:
        raise SystemExit(f"[gen] --ev {ev!r} is not an EV id (EV-1234 or 1234)")
    base = int(match.group(1))
    ids = [f"EV-{base + index:04d}" for index in range(count)]
    return ids


def generate(picked, ev):
    """Scaffold + write bodies + place stand rows. ([survivors], [failed])"""
    if A.prefetch_listings([va for va, _m, _l in picked], "gen") != 0:
        return None, [(va, "prefetch") for va, _m, _l in picked]
    evs = ev_series(ev, len(picked))
    print(f"[gen] evidence ids: {evs[0]}..{evs[-1]} ({len(evs)} body(ies))")
    placed, failed = [], []
    for index, (va, member, lines) in enumerate(picked):
        name, call = member["name"], member["call"]
        member_ev = evs[index]
        proto = A.effect_proto(call, name)
        out_lines = [l.rstrip() for l in lines if l.strip()]
        out_lines = A.silence_unused_parameters(proto, out_lines)
        proc = run([sys.executable, "tools/scripts/cycle.py", "scaffold",
                    f"{va:#010x}", "--name", name, "--ns", NS, "--ev", member_ev,
                    "--abi", A.EFFECT_ABI[call], "--proto", proto])
        if proc.returncode != 0:
            print(f"[gen] scaffold {va:#010x} failed:\n"
                  f"{proc.stdout[-1200:]}{proc.stderr[-1200:]}")
            failed.append((va, "scaffold"))
            continue
        path, decl = A.write_body(va, proto, out_lines)
        if path is None:
            print(f"[gen] body {va:#010x} failed: {decl}")
            rollback_scaffold(name, va)
            failed.append((va, "body"))
            continue
        placed.append({**member, "proto": proto})
        print(f"[gen] body {va:#010x}: {pathlib.Path(path).name} -> {decl} "
              f"({member_ev})")
    if not placed:
        return None, failed
    survivors = A.place_effect_rows(placed, failed, "gen")
    if survivors is None:
        for member in placed:
            rollback_scaffold(member["name"], member["va"])
        return None, failed
    by_va = {m["va"]: m for m in placed}
    survived = {m["va"] for m in survivors}
    for va, _why in list(failed):
        if va in by_va and va not in survived:
            rollback_scaffold(by_va[va]["name"], va)
    return survivors, failed
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ev", help="EV id the scaffold points at (required unless --dry-run)")
    ap.add_argument("--count", type=int, default=12, help="bodies to take (default 12)")
    ap.add_argument("--va", action="append", type=lambda s: int(s, 0),
                    help="VA to consider, repeatable; default: the Effect queue")
    ap.add_argument("--dry-run", action="store_true",
                    help="select and print only; write nothing")
    ap.add_argument("--direct", action="store_true",
                    help="select single-direct-call bodies with the stand call recorder")
    args = ap.parse_args(argv)
    if not args.dry_run and not args.ev:
        ap.error("--ev is required unless --dry-run")
    if args.count < 1:
        ap.error("--count must be at least 1")
    picked, _skipped = pick_members(args.count, args.va, args.direct)
    if picked is None:
        return 2
    if not picked:
        print("[gen] nothing picked")
        return 1
    if args.dry_run:
        print(f"[gen] dry run: {len(picked)} body(ies) selected, nothing written")
        return 0
    survivors, failed = generate(picked, args.ev)
    if survivors is None:
        print("[gen] placement failed")
        return 1
    print(f"[gen] placed {len(survivors)}: "
          + ", ".join(f"{s['va']:#010x}" for s in survivors))
    seed = ROOT / "assets/logs/gen_simple_vas.txt"
    seed.parent.mkdir(parents=True, exist_ok=True)
    seed.write_text("\n".join(f"{s['va']:#010x}" for s in survivors) + "\n")
    print(f"[gen] seed: {seed}")
    print("[gen] next: evidence.md + todo.md per body, then accel.py book "
          "and one cycle.py gate")
    return 0 if not failed else 1
if __name__ == "__main__":
    raise SystemExit(main())
