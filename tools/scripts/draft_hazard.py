#!/usr/bin/env python3
# EV-8203 -- see source_code/00_index/EVIDENCE.md (## EV-8203).
"""Static hazard filter for Effect drafts (EV-8203).

Refuses a zero-TODO `draftbody` draft that would make the differential stand compare
non-deterministic state: reads an uninitialised/non-deterministic register, local or
frame slot, folds a per-call address into guest memory, branches on a value the draft
never wrote, or returns/passes such a value.  It runs BEFORE the ~23 minute build and
gate of a wave (draftwave.scan_one), so a speculative draft costs no build.

The analysis is a forward dataflow over the rendered draft lines (`uint32_t reg = 0u;`
placeholders are not trusted; only values the draft itself writes become deterministic).
The `draft_hazard.py` modules were calibrated against every accepted member of
assets/logs/plan_effect2.json: every refusal was checked against the body listing and
the DirectCallProbe stub (which plants one tag dword per host-masked pointer argument).
"""
import re

"""Static hazard filter for Effect drafts (EV-8203) - value/state lattice."""

TYPE_SIZE = {
    "uint8_t": 1, "uint16_t": 2, "uint32_t": 4, "uint64_t": 8,
    "int8_t": 1, "int16_t": 2, "int32_t": 4, "int64_t": 8,
    "float": 4, "double": 8, "bool": 1, "size_t": 4, "uintptr_t": 4,
    "intptr_t": 4,
}


def maskw(w):
    return (1 << w) - 1


class Val:
    __slots__ = ("width", "det", "valk", "val", "ptr", "signed")

    def __init__(self, width=32, det=0, valk=0, val=0, ptr=None, signed=False):
        self.width = width
        m = maskw(width)
        self.det = det & m
        self.valk = valk & m
        self.val = val & self.valk
        self.ptr = ptr
        self.signed = signed

    def copy(self):
        return Val(self.width, self.det, self.valk, self.val, self.ptr, self.signed)

    def key(self):
        return (self.width, self.det, self.valk, self.val, self.ptr, self.signed)

    def __eq__(self, o):
        return isinstance(o, Val) and self.key() == o.key()

    def __repr__(self):
        return "Val(%d,%x,%x,%x,%r)" % (self.width, self.det, self.valk, self.val, self.ptr)


def clean(width=32, valk=0, val=0):
    return Val(width, maskw(width), valk, val, None, False)


def uninit(width=32, signed=False):
    return Val(width, 0, 0, 0, None, signed)


class State:
    __slots__ = ("vars", "widths", "f_det", "f_valk", "f_val", "frame_size",
                 "a_det", "a_valk", "a_val", "arg_size", "freed")

    def __init__(self):
        self.vars = {}
        self.widths = {}
        self.f_det = self.f_valk = self.f_val = 0
        self.frame_size = None
        self.a_det = self.a_valk = self.a_val = 0
        self.arg_size = None
        self.freed = False

    def copy(self):
        s = State()
        s.vars = {k: v.copy() for k, v in self.vars.items()}
        s.widths = dict(self.widths)
        s.f_det, s.f_valk, s.f_val = self.f_det, self.f_valk, self.f_val
        s.frame_size = self.frame_size
        s.a_det, s.a_valk, s.a_val = self.a_det, self.a_valk, self.a_val
        s.arg_size = self.arg_size
        s.freed = self.freed
        return s

    def key(self):
        return (tuple(sorted((k, v.key()) for k, v in self.vars.items())),
                tuple(sorted(self.widths.items())),
                self.f_det, self.f_valk, self.f_val,
                self.frame_size, self.a_det, self.a_valk, self.a_val,
                self.arg_size, self.freed)

    def __eq__(self, o):
        return isinstance(o, State) and self.key() == o.key()


def join_ptr(a, b):
    if a == b:
        return a
    if a is None and b is None:
        return None
    if a and b and a[0] == b[0] and a[0] in ("frame", "arg", "tag"):
        return (a[0], None)
    return ("mixed", None)


def join_val(a, b):
    if a is None or b is None:
        w = (a or b).width
        return uninit(w)
    w = max(a.width, b.width)
    ma = maskw(a.width)
    mb = maskw(b.width)
    det = a.det & b.det
    valk = (a.valk & b.valk) & ~(a.val ^ b.val)
    if a.width != w:
        valk &= ma
    if b.width != w:
        valk &= mb
    ptr = join_ptr(a.ptr, b.ptr)
    return Val(w, det, valk, a.val & valk, ptr, a.signed and b.signed)


def join_state(a, b):
    if a is None:
        return b.copy()
    if b is None:
        return a.copy()
    s = State()
    names = set(a.vars) | set(b.vars)
    for k in names:
        s.vars[k] = join_val(a.vars.get(k), b.vars.get(k))
    s.widths = dict(a.widths)
    s.f_det = a.f_det & b.f_det
    s.f_valk = a.f_valk & b.f_valk & ~(a.f_val ^ b.f_val)
    s.f_val = a.f_val & s.f_valk
    s.frame_size = a.frame_size if a.frame_size == b.frame_size else None
    s.a_det = a.a_det & b.a_det
    s.a_valk = a.a_valk & b.a_valk & ~(a.a_val ^ b.a_val)
    s.a_val = a.a_val & s.a_valk
    s.arg_size = a.arg_size if a.arg_size == b.arg_size else None
    s.freed = a.freed or b.freed
    return s


def read_bits(bits_det, bits_valk, bits_val, off, size):
    base = off * 8
    n = size * 8
    m = maskw(n)
    return Val(n, (bits_det >> base) & m, (bits_valk >> base) & m,
               (bits_val >> base) & m)


def write_bits(st, kind, off, size, det, valk, val):
    base = off * 8
    n = size * 8
    m = maskw(n) << base
    det = (det & maskw(n)) << base
    valk = (valk & maskw(n)) << base
    val = (val & maskw(n)) << base
    if kind == "f":
        st.f_det = (st.f_det & ~m) | det
        st.f_valk = (st.f_valk & ~m) | valk
        st.f_val = (st.f_val & ~m) | (val & valk)
    else:
        st.a_det = (st.a_det & ~m) | det
        st.a_valk = (st.a_valk & ~m) | valk
        st.a_val = (st.a_val & ~m) | (val & valk)


"""Static hazard filter for Effect drafts (EV-8203) - expression parser."""

TOK = re.compile(
    r"\s*(?:"
    r"(0[xX][0-9A-Fa-f]+[uUlL]*|\d+\.\d*(?:[eE][+-]?\d+)?[fFlL]?|\d+[uUlL]*)"
    r"|([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)"
    r"|(<<|>>|<=|>=|==|!=|&&|\|\||->|\+\+|--|[+\-*/%&|^~!<>=?:(),.\[\]{}])"
    r")"
)


def lex(s):
    out = []
    i = 0
    while i < len(s):
        if s[i].isspace():
            i += 1
            continue
        m = TOK.match(s, i)
        if not m:
            raise ValueError("lex %r at %d" % (s[i:i + 20], i))
        if m.group(1) is not None:
            out.append(("num", m.group(1)))
        elif m.group(2) is not None:
            out.append(("id", m.group(2)))
        else:
            out.append(("op", m.group(3)))
        i = m.end()
    return out


def const_val(tok):
    t = tok.lower()
    if "x" in t:
        return int(t.rstrip("ul"), 16)
    return int(t.rstrip("ul"), 10)


class Parser:
    PREC = [("||", 1), ("&&", 2), ("|", 3), ("^", 4), ("&", 5),
            ("==", 6), ("!=", 6), ("<", 7), ("<=", 7), (">", 7), (">=", 7),
            ("<<", 8), (">>", 8), ("+", 9), ("-", 9), ("*", 10), ("/", 10),
            ("%", 10)]

    def __init__(self, an, st, text, idx):
        self.an = an
        self.st = st
        self.idx = idx
        self.t = lex(text)
        self.i = 0

    def peek(self, k=0):
        j = self.i + k
        return self.t[j] if j < len(self.t) else None

    def take(self):
        t = self.peek()
        if t is None:
            raise ValueError("eof")
        self.i += 1
        return t

    def accept(self, op):
        t = self.peek()
        if t and t[0] == "op" and t[1] == op:
            self.i += 1
            return True
        return False

    def expect(self, op):
        if not self.accept(op):
            raise ValueError("expected %r got %r" % (op, self.peek()))

    def parse(self):
        v = self.parse_expr()
        if self.i != len(self.t):
            raise ValueError("trailing %r" % (self.t[self.i:],))
        return v

    def parse_expr(self):
        c = self.parse_binary(0)
        if self.accept("?"):
            a = self.parse_expr()
            self.expect(":")
            b = self.parse_expr()
            return self.ternary(c, a, b)
        return c

    def prec_of(self, tok):
        if tok and tok[0] == "op":
            for op, p in self.PREC:
                if op == tok[1]:
                    return p
        return None

    def parse_binary(self, minp):
        left = self.parse_unary()
        while True:
            tok = self.peek()
            if not tok:
                break
            p = self.prec_of(tok)
            if p is None or p < minp:
                break
            op = self.take()[1]
            right = self.parse_binary(p + 1)
            left = self.binary(op, left, right)
        return left

    def parse_unary(self):
        tok = self.peek()
        if tok and tok[0] == "op" and tok[1] in ("!", "~", "-", "+"):
            op = self.take()[1]
            v = self.parse_unary()
            return self.unary(op, v)
        if tok and tok[0] == "op" and tok[1] == "&":
            self.take()
            raise ValueError("address-of unsupported")
        return self.parse_primary()

    def parse_args_paren(self):
        self.expect("(")
        args = []
        if self.accept(")"):
            return args
        while True:
            args.append(self.parse_expr())
            if self.accept(")"):
                return args
            self.expect(",")

    def parse_template(self):
        self.expect("<")
        parts = []
        depth = 1
        while True:
            t = self.take()
            if t[0] == "op" and t[1] == "<":
                depth += 1
            elif t[0] == "op" and t[1] == ">":
                depth -= 1
                if depth == 0:
                    return " ".join(parts).replace(" *", "*").replace("* ", "*")
            elif t[0] == "op" and t[1] == ">>":
                depth -= 2
                if depth <= 0:
                    return " ".join(parts)
            parts.append(t[1])

    def parse_primary(self):
        tok = self.peek()
        if tok is None:
            raise ValueError("eof primary")
        if tok[0] == "num":
            self.take()
            txt = tok[1]
            low = txt.lower()
            if "." in low or low.endswith("f"):
                return clean(32, 0, 0)
            v = const_val(txt)
            w = 64 if v > 0xFFFFFFFF or low.endswith("ll") or low.endswith("l") and v > 0x7FFFFFFF else 32
            if low.endswith("ul") or low.endswith("ull") and v > 0xFFFFFFFF:
                w = 64
            signed = not low.endswith("u") and not low.endswith("l") and v <= 0x7FFFFFFF
            return Val(w, maskw(w), maskw(w), v & maskw(w), None, signed)
        if tok[0] == "op" and tok[1] == "(":
            self.take()
            v = self.parse_expr()
            self.expect(")")
            return self.postfix(v)
        if tok[0] != "id":
            raise ValueError("unexpected %r" % (tok,))
        name = self.take()[1]
        if name in ("static_cast", "reinterpret_cast", "const_cast"):
            typ = self.parse_template()
            self.expect("(")
            inner = self.parse_expr()
            self.expect(")")
            if self.accept("("):
                args = []
                if not self.accept(")"):
                    while True:
                        args.append(self.parse_expr())
                        if self.accept(")"):
                            break
                        self.expect(",")
                if not typ.startswith("Fn_"):
                    raise ValueError("call through non-alias cast")
                va = None
                if (inner.det & 0xFFFFFFFF) == 0xFFFFFFFF and (inner.valk & 0xFFFFFFFF) == 0xFFFFFFFF:
                    va = inner.val & 0xFFFFFFFF
                alias = self.an.alias_conv.get(typ)
                if va is None:
                    self.an.hazard(self.idx, "draft calls an unknown direct target")
                    return clean(64, 0, 0)
                return self.an.direct_call(va, alias, args, self.idx, self.st)
            return self.an.cast_val(inner, typ)
        if name == "guest::ref":
            typ = self.parse_template()
            self.expect("(")
            addr = self.parse_expr()
            self.expect(")")
            return self.an.load_ref(addr, typ, self.st, self.idx)
        if name.startswith("rc::guest_"):
            va_v = self.parse_args_paren()
            args = self.parse_args_paren()
            va = None
            if len(va_v) == 1:
                x = va_v[0]
                if (x.det & 0xFFFFFFFF) == 0xFFFFFFFF and (x.valk & 0xFFFFFFFF) == 0xFFFFFFFF:
                    va = x.val & 0xFFFFFFFF
            if va is None:
                self.an.hazard(self.idx, "draft calls an unknown direct target")
                return clean(32, 0, 0)
            notation = name[len("rc::guest_"):]
            return self.an.direct_call(va, notation, args, self.idx, self.st)
        if name == "rc::crt::RCF_Crt_Free":
            args = self.parse_args_paren()
            return self.an.free_call(args, self.idx, self.st)
        if name == "rc::crt::RCF_Crt_Malloc":
            self.parse_args_paren()
            return Val(32, 0, 0, 0, ("frame", 0), False)
        if self.peek() and self.peek()[0] == "op" and self.peek()[1] == "(":
            self.parse_args_paren()
            self.an.hazard(self.idx, "draft calls an unsupported helper %s" % name)
            return clean(32, 0, 0)
        if name in ("true", "false"):
            v = 1 if name == "true" else 0
            return Val(32, maskw(32), maskw(32), v, None, False)
        v = self.an.read_var(name, self.st)
        return self.postfix(v)

    def postfix(self, v):
        while True:
            tok = self.peek()
            if tok and tok[0] == "op" and tok[1] == ".":
                self.take()
                m = self.take()
                if m[0] != "id":
                    raise ValueError("member")
                continue
            if tok and tok[0] == "op" and tok[1] == "[":
                self.take()
                idxv = self.parse_expr()
                self.expect("]")
                if idxv.det == maskw(idxv.width) and idxv.valk == maskw(idxv.width):
                    v = clean(32, 0, 0)
                else:
                    self.an.hazard(self.idx, "draft indexes an array with an uninitialised index")
                    v = clean(32, 0, 0)
                continue
            break
        return v

    def ternary(self, c, a, b):
        w = max(a.width, b.width)
        a = self.an.resize(a, w)
        b = self.an.resize(b, w)
        cond_det = (c.det & maskw(c.width)) == maskw(c.width)
        cond_known = cond_det and (c.valk & maskw(c.width)) == maskw(c.width)
        if cond_known:
            if (c.val & maskw(c.width)) != 0:
                return a
            return b
        if cond_det:
            det = a.det & b.det
            valk = a.valk & b.valk & ~(a.val ^ b.val)
            val = a.val & valk
            ptr = None
            if a.ptr == b.ptr:
                ptr = a.ptr
            elif a.ptr or b.ptr:
                ptr = self.an.join_ptr(a.ptr, b.ptr)
            return Val(w, det, valk, val, ptr, a.signed and b.signed)
        same = a.det & b.det & a.valk & b.valk & ~(a.val ^ b.val)
        ptr = a.ptr if a.ptr == b.ptr else None
        return Val(w, same, same, a.val & same, ptr, a.signed and b.signed)

    def unary(self, op, v):
        w = v.width
        m = maskw(w)
        if op == "+":
            return v.copy()
        if op == "-":
            return self.an.neg(v)
        if op == "~":
            return Val(w, v.det, v.valk, (~v.val) & m & v.valk, v.ptr, v.signed)
        if op == "!":
            det = (v.det & m) == m
            known = det and (v.valk & m) == m
            if known:
                r = 0 if (v.val & m) != 0 else 1
                return Val(w, m, m, r, None, False)
            if det:
                return Val(w, m, m & ~1, 0, None, False)
            return uninit(w)
        raise ValueError(op)

    def binary(self, op, a, b):
        an = self.an
        w = max(a.width, b.width)
        if a.width != w:
            a = an.resize(a, w)
        if b.width != w:
            b = an.resize(b, w)
        if op in ("+", "-", "*", "/", "%") and (a.ptr or b.ptr):
            return an.ptr_arith(op, a, b, w)
        if op in ("&", "|", "^"):
            return an.bitwise(op, a, b, w)
        if op in ("+", "-"):
            return an.addsub(op, a, b, w)
        if op == "*":
            return an.mul(a, b, w)
        if op in ("/", "%"):
            return an.divmod(op, a, b, w)
        if op in ("<<", ">>"):
            return an.shift(op, a, b, w)
        if op in ("==", "!=", "<", "<=", ">", ">="):
            return an.compare(op, a, b, w)
        if op in ("&&", "||"):
            return an.logical(op, a, b, w)
        raise ValueError(op)


"""Static hazard filter for Effect drafts (EV-8203) - analyzer."""

SYNTH = re.compile(r"^(?:0[uUlL]*|0\.0[fF]?|0[xX]0+[uUlL]*|\{\s*\})$")
DECL_RE = re.compile(
    r"^(?:const\s+)?(uint8_t|uint16_t|uint32_t|uint64_t|int8_t|int16_t|int32_t|int64_t|"
    r"float|double|bool|size_t|uintptr_t|intptr_t)\s+([A-Za-z_]\w*)\s*"
    r"(\[\s*([^\]]*)\s*\])?\s*(?:=\s*(.*))?$"
)
UNION_RE = re.compile(r"^union\b.*?\}\s*([A-Za-z_]\w*)\s*=\s*\{\s*\}$")


def find_top_assign(t):
    depth = 0
    for i, c in enumerate(t):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "=" and depth == 0:
            prev = t[i - 1] if i > 0 else ""
            nxt = t[i + 1] if i + 1 < len(t) else ""
            if prev in "=<>!" or nxt == "=":
                continue
            return i
    return None


class Analyzer:
    def __init__(self, member):
        self.member = member
        self.ret_mask = int(member.get("ret_mask") or 0)
        self.targets = {}
        for d in member.get("direct_targets") or []:
            try:
                self.targets[int(d.get("target"))] = d
            except Exception:
                pass
        self.alias_conv = {}
        self.hazards = {}
        self.join_ptr = join_ptr

    def hazard(self, idx, msg):
        if idx not in self.hazards:
            self.hazards[idx] = msg

    def read_var(self, name, st):
        if name in st.vars:
            return st.vars[name].copy()
        return clean(st.widths.get(name, 32), 0, 0)

    def resize(self, v, w):
        if v.width == w:
            return v.copy()
        if w < v.width:
            m = maskw(w)
            return Val(w, v.det & m, v.valk & m, v.val & m, v.ptr, False)
        if v.ptr is not None:
            return Val(w, 0, 0, 0, v.ptr, False)
        low = maskw(v.width)
        high = maskw(w) ^ low
        det = v.det
        valk = v.valk
        val = v.val
        if not v.signed:
            det |= high
            valk |= high
        else:
            sign_bit = 1 << (v.width - 1)
            if v.det & sign_bit:
                if v.valk & sign_bit:
                    det |= high
                    valk |= high
                    if v.val & sign_bit:
                        val |= high
                else:
                    det |= high
        return Val(w, det, valk, val & valk, None, v.signed)

    def cast_val(self, v, typ):
        typ = typ.strip()
        signed = (typ.startswith("int") and not typ.startswith("intptr")) or typ == "intptr_t"
        if typ in ("float", "double"):
            w = 32 if typ == "float" else 64
            if v.ptr is not None:
                return Val(w, 0, 0, 0, v.ptr, False)
            m = maskw(min(v.width, w))
            det = maskw(w) if (v.det & m) == m else 0
            return Val(w, det, 0, 0, None, False)
        w = TYPE_SIZE.get(typ, 4) * 8
        r = self.resize(v, w)
        r.signed = signed
        return r

    def _signed(self, v):
        m = maskw(v.width)
        x = v.val & m
        if v.signed and x & (1 << (v.width - 1)):
            return x - (1 << v.width)
        return x

    def ptr_arith(self, op, a, b, w):
        if op in ("+", "-") and a.ptr is not None and b.ptr is None:
            if b.det == maskw(b.width) and b.valk == maskw(b.width):
                delta = self._signed(b) if op == "+" else -self._signed(b)
                if a.ptr[0] in ("frame", "arg", "tag") and isinstance(a.ptr[1], int):
                    return Val(32, 0, 0, 0, (a.ptr[0], a.ptr[1] + delta), False)
            if a.ptr[0] == "tag":
                return Val(32, 0, 0, 0, ("tag", None), False)
        if op == "-" and a.ptr is not None and b.ptr is None:
            return Val(32, 0, 0, 0, (a.ptr[0], None), False)
        if op == "+":
            if a.ptr is not None and b.ptr is None:
                ptr, offv = a.ptr, b
            elif b.ptr is not None and a.ptr is None:
                ptr, offv = b.ptr, a
            else:
                return Val(32, 0, 0, 0, ("mixed", None), False)
            if offv.det == maskw(offv.width) and offv.valk == maskw(offv.width):
                if ptr[0] in ("frame", "arg", "tag") and isinstance(ptr[1], int):
                    return Val(32, 0, 0, 0, (ptr[0], ptr[1] + self._signed(offv)), False)
                return Val(32, 0, 0, 0, (ptr[0], None), False)
            if ptr[0] == "tag":
                return Val(32, 0, 0, 0, ("tag", None), False)
            return Val(32, 0, 0, 0, (ptr[0], None), False)
        return Val(32, 0, 0, 0, ("mixed", None), False)

    @staticmethod
    def _strip_tag(v):
        if v.ptr is not None and v.ptr[0] == "tag":
            return Val(v.width, v.det, v.valk, v.val, None, v.signed)
        return v

    @staticmethod
    def is_tag_addr(v):
        if v.ptr is not None:
            return v.ptr[0] == "tag"
        if v.width < 32:
            return False
        if (v.det & 0xFFFFFFFF) != 0xFFFFFFFF or (v.valk & 0xFFFFFFFF) != 0xFFFFFFFF:
            return False
        return (v.val & 0xFFFF0000) == 0x5A5A0000

    def bitwise(self, op, a, b, w):
        m = maskw(w)
        a = self._strip_tag(a)
        b = self._strip_tag(b)
        if a.ptr is not None or b.ptr is not None:
            if op == "&":
                other = b if a.ptr is not None else a
                if other.ptr is None and other.det == m and other.valk == m:
                    if (other.val & m) == 0:
                        return Val(w, m, m, 0, None, False)
                    if (other.val & m) == m:
                        return Val(w, 0, 0, 0, a.ptr if a.ptr is not None else b.ptr, False)
            if op == "|":
                other = b if a.ptr is not None else a
                if other.ptr is None and other.det == m and other.valk == m and (other.val & m) == 0:
                    return Val(w, 0, 0, 0, a.ptr if a.ptr is not None else b.ptr, False)
            if a.ptr is not None:
                a = Val(w, 0, 0, 0, None, a.signed)
            if b.ptr is not None:
                b = Val(w, 0, 0, 0, None, b.signed)
        out = vk = vv = 0
        for i in range(w):
            bit = 1 << i
            da = 1 if a.det & bit else 0
            db = 1 if b.det & bit else 0
            ka = 1 if a.valk & bit else 0
            kb = 1 if b.valk & bit else 0
            va = 1 if a.val & bit else 0
            vb = 1 if b.val & bit else 0
            if op == "&":
                if (ka and not va) or (kb and not vb):
                    out |= bit
                    vk |= bit
                    continue
            elif op == "|":
                if (ka and va) or (kb and vb):
                    out |= bit
                    vk |= bit
                    vv |= bit
                    continue
            if da and db:
                out |= bit
                pa = (va,) if ka else (0, 1)
                pb = (vb,) if kb else (0, 1)
                if op == "&":
                    vals = set(x & y for x in pa for y in pb)
                elif op == "|":
                    vals = set(x | y for x in pa for y in pb)
                else:
                    vals = set(x ^ y for x in pa for y in pb)
                if len(vals) == 1:
                    vk |= bit
                    if next(iter(vals)):
                        vv |= bit
        return Val(w, out, vk, vv, None, False)

    def addsub(self, op, a, b, w):
        out = vk = vv = 0
        cdet, ck, cv = 1, 1, 1 if op == "-" else 0
        for i in range(w):
            bit = 1 << i
            da = 1 if a.det & bit else 0
            ka = 1 if a.valk & bit else 0
            va = 1 if a.val & bit else 0
            db = 1 if b.det & bit else 0
            kb = 1 if b.valk & bit else 0
            vb = 1 if b.val & bit else 0
            if op == "-":
                vb = 1 - vb
            pa = (va,) if ka else (0, 1)
            pb = (vb,) if kb else (0, 1)
            pc = (cv,) if ck else (0, 1)
            sums = set()
            carries = set()
            for x in pa:
                for y in pb:
                    for c in pc:
                        s = x + y + c
                        sums.add(s & 1)
                        carries.add(1 if s >= 2 else 0)
            all_det = da and db and cdet
            if len(sums) == 1:
                out |= bit
                vk |= bit
                if next(iter(sums)):
                    vv |= bit
            elif all_det:
                out |= bit
            if all_det:
                cdet = 1
                if len(carries) == 1:
                    ck = 1
                    cv = next(iter(carries))
                else:
                    ck = 0
                    cv = 0
            else:
                cdet = 0
                ck = 0
                cv = 0
        return Val(w, out, vk, vv, None, a.signed and b.signed)

    def neg(self, v):
        w = v.width
        m = maskw(w)
        v = self._strip_tag(v)
        if v.det == m and v.valk == m:
            return Val(w, m, m, (-v.val) & m, None, v.signed)
        if v.det == m:
            return Val(w, m, 0, 0, None, v.signed)
        return uninit(w, v.signed)

    def mul(self, a, b, w):
        m = maskw(w)
        a = self._strip_tag(a)
        b = self._strip_tag(b)
        if a.ptr or b.ptr:
            return Val(w, 0, 0, 0, ("mixed", None), False)
        if a.det == m and b.det == m:
            if a.valk == m and b.valk == m:
                return Val(w, m, m, (a.val * b.val) & m, None, a.signed and b.signed)
            return Val(w, m, 0, 0, None, a.signed and b.signed)
        return uninit(w, a.signed and b.signed)

    def divmod(self, op, a, b, w):
        m = maskw(w)
        a = self._strip_tag(a)
        b = self._strip_tag(b)
        if a.ptr or b.ptr:
            return Val(w, 0, 0, 0, ("mixed", None), False)
        if a.det == m and b.det == m and (b.valk != m or (b.val & m) != 0):
            if a.valk == m and b.valk == m:
                if a.signed or b.signed:
                    x = self._signed(a)
                    y = self._signed(b)
                    if y == 0:
                        return uninit(w, True)
                    q = int(x / y) if op == "/" else x - int(x / y) * y
                else:
                    x = a.val & m
                    y = b.val & m
                    if y == 0:
                        return uninit(w)
                    q = x // y if op == "/" else x % y
                return Val(w, m, m, q & m, None, a.signed or b.signed)
            return Val(w, m, 0, 0, None, a.signed or b.signed)
        return uninit(w, a.signed or b.signed)

    def shift(self, op, a, b, w):
        m = maskw(w)
        a = self._strip_tag(a)
        b = self._strip_tag(b)
        if a.ptr or b.ptr:
            return Val(w, 0, 0, 0, ("mixed", None), False)
        if not (b.det == m):
            return uninit(w)
        if b.valk != m:
            if a.det == m:
                return Val(w, m, 0, 0, None, a.signed)
            return uninit(w, a.signed)
        sh = self._signed(b) if b.signed else (b.val & m)
        if sh < 0 or sh >= w:
            return Val(w, 0, 0, 0, None, a.signed)
        if op == "<<":
            low = (1 << sh) - 1 if sh > 0 else 0
            det = ((a.det << sh) & m) | low
            valk = ((a.valk << sh) & m) | low
            return Val(w, det, valk, (a.val << sh) & m & valk, None, a.signed)
        if a.signed:
            high = m ^ ((1 << (w - sh)) - 1) if sh > 0 else 0
            sign_bit = 1 << (w - 1)
            det = ((a.det >> sh) & m) | (high if a.det & sign_bit else 0)
            valk = ((a.valk >> sh) & m) | (high if a.valk & sign_bit else 0)
            val = ((a.val >> sh) & m) & valk
            if (a.valk & sign_bit) and (a.val & sign_bit):
                val |= high
            return Val(w, det, valk, val & valk, None, a.signed)
        high = m ^ ((1 << (w - sh)) - 1) if sh > 0 else 0
        det = ((a.det >> sh) & m) | high
        valk = ((a.valk >> sh) & m) | high
        return Val(w, det, valk, ((a.val >> sh) & m) & valk, None, a.signed)

    def compare(self, op, a, b, w):
        m = maskw(w)
        a = self._strip_tag(a)
        b = self._strip_tag(b)
        if a.ptr or b.ptr:
            if op in ("==", "!=") and a.ptr is not None and a.ptr == b.ptr:
                return Val(32, maskw(32), maskw(32), 1 if op == "==" else 0, None, False)
            return Val(32, 0, 0, 0, None, False)
        if a.det == m and b.det == m:
            high_known = maskw(32) ^ 1
            if a.valk == m and b.valk == m:
                if a.signed or b.signed:
                    x, y = self._signed(a), self._signed(b)
                else:
                    x, y = a.val & m, b.val & m
                r = {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y,
                     ">": x > y, ">=": x >= y}[op]
                return Val(32, maskw(32), maskw(32), 1 if r else 0, None, False)
            return Val(32, maskw(32), high_known, 0, None, False)
        return Val(32, 0, 0, 0, None, False)

    def logical(self, op, a, b, w):
        da = (a.det & maskw(a.width)) == maskw(a.width)
        db = (b.det & maskw(b.width)) == maskw(b.width)
        ka = da and (a.valk & maskw(a.width)) == maskw(a.width)
        kb = db and (b.valk & maskw(b.width)) == maskw(b.width)
        if op == "&&":
            if ka and (a.val & maskw(a.width)) == 0:
                return Val(32, maskw(32), maskw(32), 0, None, False)
            if kb and (b.val & maskw(b.width)) == 0:
                return Val(32, maskw(32), maskw(32), 0, None, False)
            if ka and kb:
                return Val(32, maskw(32), maskw(32), 1, None, False)
        else:
            if ka and (a.val & maskw(a.width)) != 0:
                return Val(32, maskw(32), maskw(32), 1, None, False)
            if kb and (b.val & maskw(b.width)) != 0:
                return Val(32, maskw(32), maskw(32), 1, None, False)
            if ka and kb:
                return Val(32, maskw(32), maskw(32), 0, None, False)
        if da and db:
            return Val(32, maskw(32), maskw(32) ^ 1, 0, None, False)
        return uninit(32)

    def load_ref(self, addr, typ, st, idx):
        size = TYPE_SIZE.get(typ.strip(), 4)
        if self.is_tag_addr(addr):
            self.hazard(idx, "draft dereferences the host tag the stub wrote into a caller argument")
            return clean(size * 8, 0, 0)
        if addr.ptr is not None:
            kind, off = addr.ptr if len(addr.ptr) == 2 else (addr.ptr[0], None)
            if kind in ("frame", "arg") and isinstance(off, int) and off >= 0:
                if kind == "frame":
                    if st.freed:
                        self.hazard(idx, "draft reads freed frame memory")
                        return clean(size * 8, 0, 0)
                    if st.frame_size is not None and off + size > st.frame_size:
                        self.hazard(idx, "draft reads beyond the frame allocation")
                        return clean(size * 8, 0, 0)
                    v = read_bits(st.f_det, st.f_valk, st.f_val, off, size)
                else:
                    if st.arg_size is not None and off + size > st.arg_size:
                        self.hazard(idx, "draft reads beyond the argument block")
                        return clean(size * 8, 0, 0)
                    v = read_bits(st.a_det, st.a_valk, st.a_val, off, size)
                if self.is_tag_addr(v):
                    v.ptr = ("tag", v.val & 0xFFFF)
                return v
            if kind in ("frame", "arg"):
                self.hazard(idx, "draft loads through a dynamic %s address" % kind)
            else:
                self.hazard(idx, "draft loads through a mixed/unknown frame address")
            return clean(size * 8, 0, 0)
        if (addr.det & 0xFFFFFFFF) != 0xFFFFFFFF:
            self.hazard(idx, "draft dereferences an uninitialised or non-deterministic address")
            return clean(size * 8, 0, 0)
        return clean(size * 8, 0, 0)

    def store_ref(self, addr, rhs, size, st, idx):
        szmask = maskw(size * 8)
        if self.is_tag_addr(addr):
            self.hazard(idx, "draft stores through the host tag the stub wrote into a caller argument")
            return
        if rhs.ptr is not None and rhs.ptr[0] != "tag":
            # EV-8203: even a private frame/arg slot is an escape -- the slot is passed to a
            # callee (0x0012ba10 stores arg_block_va+0x10 into frame+8 and hands it to
            # Fn_0012AE10) and the callee's write through it is invisible to this analysis.
            self.hazard(idx, "draft stores a per-call block address into guest memory")
        if addr.ptr is not None:
            kind, off = addr.ptr if len(addr.ptr) == 2 else (addr.ptr[0], None)
            if kind in ("frame", "arg") and isinstance(off, int) and off >= 0:
                if kind == "frame":
                    if st.freed:
                        self.hazard(idx, "draft writes freed frame memory")
                        return
                    if st.frame_size is not None and off + size > st.frame_size:
                        self.hazard(idx, "draft writes beyond the frame allocation")
                        return
                    write_bits(st, "f", off, size, rhs.det, rhs.valk, rhs.val)
                    return
                if st.arg_size is not None and off + size > st.arg_size:
                    self.hazard(idx, "draft writes beyond the argument block")
                    return
                write_bits(st, "a", off, size, rhs.det, rhs.valk, rhs.val)
                return
            if kind in ("frame", "arg"):
                self.hazard(idx, "draft stores through a dynamic %s address" % kind)
            else:
                self.hazard(idx, "draft stores through a mixed/unknown frame address")
            return
        if (addr.det & 0xFFFFFFFF) != 0xFFFFFFFF:
            self.hazard(idx, "draft stores through an uninitialised or non-deterministic address")
            return
        if (rhs.det & szmask) != szmask:
            self.hazard(idx, "draft stores an uninitialised or non-deterministic value to guest memory")

    def free_call(self, args, idx, st):
        if not args:
            self.hazard(idx, "draft frees without an argument")
            return clean(32, 0, 0)
        v = args[0]
        if v.ptr == ("frame", 0):
            st.freed = True
        elif v.ptr is not None and v.ptr[0] in ("frame", "arg"):
            self.hazard(idx, "draft frees a non-base frame address")
        elif (v.det & 0xFFFFFFFF) != 0xFFFFFFFF:
            self.hazard(idx, "draft frees an uninitialised pointer")
        else:
            self.hazard(idx, "draft frees a non-frame pointer")
        return clean(32, 0, 0)

    def direct_call(self, va, conv, args, idx, st):
        desc = self.targets.get(int(va))
        if desc is None:
            self.hazard(idx, "draft calls an unknown direct target")
            return clean(32, 0, 0)
        kind = desc.get("kind") or conv or ""
        n_args = desc.get("args")
        try:
            n_args = int(n_args)
        except Exception:
            n_args = None
        hm = desc.get("host_mask") or 0
        try:
            hm = int(hm)
        except Exception:
            hm = 0
        chk_ecx = bool(desc.get("ecx"))
        chk_edx = bool(desc.get("edx"))
        is_this = kind.startswith("thiscall")
        is_fast = kind.startswith("fastcall")
        reg = {}
        if is_this:
            if args:
                reg["ecx"] = args[0]
            stack = args[1:]
        elif is_fast:
            if args:
                reg["ecx"] = args[0]
            if len(args) > 1:
                reg["edx"] = args[1]
            stack = args[2:]
        else:
            stack = list(args)
        if n_args is not None and len(stack) != n_args:
            self.hazard(idx, "draft call argument count does not match its descriptor")
        for rn, chk in (("ecx", chk_ecx), ("edx", chk_edx)):
            if rn in reg and chk:
                v = reg[rn]
                if v.ptr is not None and v.ptr[0] in ("frame", "arg"):
                    self.hazard(idx, "draft passes a frame address in checked %s" % rn)
                elif (v.det & 0xFFFFFFFF) != 0xFFFFFFFF:
                    self.hazard(idx, "draft passes an uninitialised value in checked %s" % rn)
        for k, v in enumerate(stack):
            masked = bool((hm >> k) & 1)
            is_private_ptr = v.ptr is not None and v.ptr[0] in ("frame", "arg")
            if masked:
                if is_private_ptr:
                    kindp, off = v.ptr if len(v.ptr) == 2 else (v.ptr[0], None)
                    if kindp in ("frame", "arg") and isinstance(off, int) and off >= 0:
                        if kindp == "frame":
                            if st.freed:
                                self.hazard(idx, "draft passes freed frame memory to a host-tagged argument")
                            elif st.frame_size is not None and off + 4 > st.frame_size:
                                self.hazard(idx, "draft passes frame memory beyond the allocation to a call")
                            else:
                                tag = (0x5A5A0000 | k) & 0xFFFFFFFF
                                write_bits(st, "f", off, 4, 0xFFFFFFFF, 0xFFFFFFFF, tag)
                        else:
                            if st.arg_size is None:
                                self.hazard(idx, "draft passes an argument block of unknown size to a host-tagged argument")
                            elif off + 4 > st.arg_size:
                                self.hazard(idx, "draft passes the argument block beyond the allocation to a call")
                            else:
                                tag = (0x5A5A0000 | k) & 0xFFFFFFFF
                                write_bits(st, "a", off, 4, 0xFFFFFFFF, 0xFFFFFFFF, tag)
                    elif kindp in ("frame", "arg"):
                        self.hazard(idx, "draft passes a dynamic %s address to a host-tagged argument" % kindp)
                    else:
                        self.hazard(idx, "draft passes a mixed address to a host-tagged argument")
                elif self.is_tag_addr(v):
                    self.hazard(idx, "draft passes the host tag as the address of a host-tagged argument")
                elif (v.det & 0xFFFFFFFF) != 0xFFFFFFFF:
                    self.hazard(idx, "draft passes an uninitialised value to a host-tagged argument")
            else:
                if is_private_ptr:
                    self.hazard(idx, "draft passes a frame address to a non-masked argument slot %d" % k)
                elif n_args is not None and k < n_args and (v.det & 0xFFFFFFFF) != 0xFFFFFFFF:
                    self.hazard(idx, "draft passes an uninitialised value to a compared argument slot %d" % k)
        if kind in ("cdecl", "stdcall") or conv in ("cdecl", "stdcall", "__cdecl", "__stdcall"):
            return clean(64, 0, 0)
        return clean(32, 0, 0)

    def eval_sub(self, text, st, idx):
        try:
            return Parser(self, st, text, idx).parse()
        except Exception as e:
            self.hazard(idx, "draft expression could not be analysed: %s" % str(e)[:80])
            return clean(32, 0, 0)

    def exec_stmt(self, text, st, idx):
        t = text.strip()
        if not t or t.startswith("using ") or re.match(r"^\(void\)\s*[A-Za-z_]\w*$", t):
            return
        m = UNION_RE.match(t)
        if m:
            name = m.group(1)
            st.vars[name] = uninit(32)
            st.widths[name] = 32
            return
        if "union" in t and "{" in t and "}" in t and "=" in t:
            m = re.search(r"\}\s*([A-Za-z_]\w*)\s*=", t)
            if m:
                name = m.group(1)
                st.vars[name] = uninit(32)
                st.widths[name] = 32
                return
        if re.search(r"\bframe_block\s*=\s*rc::crt::RCF_Crt_Malloc\s*\(", t):
            m = re.search(r"RCF_Crt_Malloc\s*\(\s*([^)]+?)\s*\)", t)
            sz = None
            if m:
                try:
                    sz = int(re.sub(r"[uUlL]+$", "", m.group(1).strip()), 0)
                except Exception:
                    sz = None
            st.vars["frame_block"] = Val(32, 0, 0, 0, ("frame", 0), False)
            st.widths["frame_block"] = 32
            st.frame_size = sz
            return
        m = re.search(r"\barg_block\s*\[\s*(\d+)\s*\]\s*=", t)
        if m:
            n = int(m.group(1))
            el = 4
            for typ, size in (("uint8_t", 1), ("uint16_t", 2), ("uint32_t", 4)):
                if typ in t:
                    el = size
                    break
            st.arg_size = n * el
            bits = st.arg_size * 8
            st.a_det = maskw(bits)
            st.a_valk = 0
            st.a_val = 0
            return
        if re.search(r"\barg_block_va\s*=", t):
            st.vars["arg_block_va"] = Val(32, 0, 0, 0, ("arg", 0), False)
            st.widths["arg_block_va"] = 32
            return
        m = DECL_RE.match(t)
        if m:
            typ, name, arr, _, init = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
            if arr:
                return
            width = TYPE_SIZE.get(typ, 4) * 8
            signed = typ.startswith("int")
            st.widths[name] = width
            if init is None or SYNTH.match(init.strip()):
                st.vars[name] = uninit(width, signed)
            else:
                v = self.eval_sub(init, st, idx)
                v = self.resize(v, width)
                v.signed = signed
                st.vars[name] = v
            return
        a = find_top_assign(t)
        if a is not None:
            lhs = t[:a].strip()
            rhs_text = t[a + 1:].strip()
            if lhs.startswith("guest::ref"):
                m = re.match(r"^guest::ref\s*<\s*([A-Za-z0-9_]+)\s*>\s*\((.*)\)$", lhs)
                if not m:
                    self.hazard(idx, "draft assignment has an unsupported lvalue")
                    return
                typ = m.group(1)
                size = TYPE_SIZE.get(typ, 4)
                addr = self.eval_sub(m.group(2), st, idx)
                rhs = self.eval_sub(rhs_text, st, idx)
                self.store_ref(addr, rhs, size, st, idx)
                return
            if re.match(r"^[A-Za-z_]\w*\.[A-Za-z_]\w*$", lhs):
                root = lhs.split(".")[0]
                rhs = self.eval_sub(rhs_text, st, idx)
                w = st.widths.get(root, 32)
                st.vars[root] = self.resize(rhs, w)
                st.widths[root] = w
                return
            if re.match(r"^[A-Za-z_]\w*$", lhs):
                rhs = self.eval_sub(rhs_text, st, idx)
                w = st.widths.get(lhs, 32)
                st.vars[lhs] = self.resize(rhs, w)
                st.widths[lhs] = w
                return
            self.hazard(idx, "draft assignment has an unsupported lvalue")
            return
        self.eval_sub(t, st, idx)

    def exec_return(self, text, st, idx):
        expr = text[len("return"):].strip()
        if not expr:
            return
        v = self.eval_sub(expr, st, idx)
        if self.ret_mask == 0:
            return
        if v.ptr is not None and v.ptr[0] in ("frame", "arg"):
            self.hazard(idx, "draft returns a frame address")
            return
        need = self.ret_mask & 0xFFFFFFFF
        if (v.det & 0xFFFFFFFF) & need != need:
            self.hazard(idx, "draft returns an uninitialised or non-deterministic value")


"""Static hazard filter for Effect drafts (EV-8203) - line parsing and dataflow."""


def paren_content(s, start):
    depth = 0
    for i in range(start, len(s)):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                return s[start + 1:i], i + 1
    raise ValueError("unbalanced parens")


def find_top_assign(t):
    depth = 0
    for i, c in enumerate(t):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "=" and depth == 0:
            prev = t[i - 1] if i > 0 else ""
            nxt = t[i + 1] if i + 1 < len(t) else ""
            if prev in "=<>!" or nxt == "=":
                continue
            return i
    return None


def split_statements(text, out):
    s = text.strip()
    if not s:
        return
    if s.startswith("{") and not s.startswith("union"):
        s = s[1:].strip()
    if s.endswith("}") and not s.startswith("union"):
        s = s[:-1].strip()
    if not s:
        return
    if "union" in s and "{" in s:
        out.append(s.rstrip(";").strip())
        return
    for part in s.split(";"):
        p = part.strip()
        if p:
            out.append(p)


def classify_statement(s, tokens):
    m = re.match(r"^([A-Za-z_]\w*)\s*:$", s)
    if m:
        tokens.append(("label", m.group(1)))
        return
    if s.startswith("if"):
        m = re.match(r"^if\s*\(", s)
        if m:
            cond, end = paren_content(s, m.end() - 1)
            rest = s[end:].strip()
            mg = re.match(r"^goto\s+([A-Za-z_]\w*)$", rest)
            if mg:
                tokens.append(("ifgoto", cond.strip(), mg.group(1)))
                return
        tokens.append(("stmt", s))
        return
    m = re.match(r"^goto\s+([A-Za-z_]\w*)$", s)
    if m:
        tokens.append(("goto", m.group(1)))
        return
    m = re.match(r"^return\b(.*)$", s)
    if m:
        tokens.append(("return", "return" + m.group(1)))
        return
    tokens.append(("stmt", s))


def parse_lines(lines):
    phys = []
    for l in lines:
        for seg in l.split("\n"):
            seg = seg.split("//")[0].strip()
            if seg:
                phys.append(seg)
    tokens = []
    counter = [0]

    def parse_block(i, stop_on_brace=False):
        while i < len(phys):
            raw = phys[i]
            if raw.startswith("while"):
                m = re.match(r"^while\s*\(", raw)
                if m:
                    cond, end = paren_content(raw, m.end() - 1)
                    rest = raw[end:].strip()
                    if rest.endswith("{"):
                        counter[0] += 1
                        start = "__while_start_%d" % counter[0]
                        end_l = "__while_end_%d" % counter[0]
                        tokens.append(("label", start))
                        tokens.append(("ifgoto", "!(" + cond.strip() + ")", end_l))
                        i, _ = parse_block(i + 1, True)
                        tokens.append(("goto", start))
                        tokens.append(("label", end_l))
                        continue
            if raw == "}" or raw.startswith("}"):
                if stop_on_brace:
                    return i + 1, True
                i += 1
                continue
            parts = []
            split_statements(raw, parts)
            for p in parts:
                classify_statement(p, tokens)
            i += 1
        return i, False

    parse_block(0, False)
    return tokens


def analyze(self, lines):
    insts = parse_lines(lines)
    for l in lines:
        for seg in l.split("//")[0].split("\n"):
            m = re.search(r"using\s+(Fn_[0-9A-Fa-f]+)\s*=\s*uint64_t\(\s*__(cdecl|stdcall)\s*\*\)", seg)
            if m:
                self.alias_conv[m.group(1)] = m.group(2)
    if not insts:
        return None
    label_pos = {}
    for i, tok in enumerate(insts):
        if tok[0] == "label":
            label_pos[tok[1]] = i
    states = {0: State()}
    work = [0]
    inq = {0}
    steps = 0

    def push(j):
        if j not in inq:
            work.append(j)
            inq.add(j)

    def add_edge(target_i, s):
        if target_i is None or target_i < 0 or target_i >= len(insts):
            return
        if target_i in states:
            merged = join_state(states[target_i], s)
            if merged != states[target_i]:
                states[target_i] = merged
                push(target_i)
        else:
            states[target_i] = s.copy()
            push(target_i)

    while work:
        i = work.pop()
        inq.discard(i)
        steps += 1
        if steps > 50000:
            self.hazard(i, "draft control flow did not converge")
            break
        st = states[i].copy()
        tok = insts[i]
        kind = tok[0]
        if kind == "stmt":
            self.exec_stmt(tok[1], st, i)
            if i + 1 < len(insts):
                add_edge(i + 1, st)
        elif kind == "label":
            if i + 1 < len(insts):
                add_edge(i + 1, st)
        elif kind == "return":
            self.exec_return(tok[1], st, i)
        elif kind == "goto":
            j = label_pos.get(tok[1])
            if j is None:
                self.hazard(i, "draft jumps to an unknown label")
            else:
                add_edge(j, st)
        elif kind == "ifgoto":
            cond = self.eval_sub(tok[1], st, i)
            m = (1 << cond.width) - 1
            det = (cond.det & m) == m
            j = label_pos.get(tok[2])
            if not det:
                self.hazard(i, "draft branches on an uninitialised or non-deterministic value")
                if j is not None:
                    add_edge(j, st)
                if i + 1 < len(insts):
                    add_edge(i + 1, st)
                continue
            if j is None:
                self.hazard(i, "draft jumps to an unknown label")
                continue
            known = (cond.valk & m) == m
            if known:
                if (cond.val & m) != 0:
                    add_edge(j, st)
                else:
                    if i + 1 < len(insts):
                        add_edge(i + 1, st)
            else:
                add_edge(j, st.copy())
                if i + 1 < len(insts):
                    add_edge(i + 1, st)
        else:
            self.hazard(i, "draft contains an unparsed statement")
    if self.hazards:
        return self.hazards[min(self.hazards)]
    return None


Analyzer.analyze = analyze


def control_flow_cycle(lines):
    """True when the draft's control-flow graph contains a cycle (a loop).

    A zeroed fixture does not bound a loop (20DB20 spins forever on arg1 == 0), so the
    stand must refuse it instead of hanging on the first run (EV-8253)."""
    insts = parse_lines(lines or [])
    n = len(insts)
    if not n:
        return False
    label_pos = {}
    for i, tok in enumerate(insts):
        if tok[0] == "label":
            label_pos[tok[1]] = i
    succ = [[] for _ in range(n)]
    for i, tok in enumerate(insts):
        k = tok[0]
        if k in ("stmt", "label"):
            if i + 1 < n:
                succ[i].append(i + 1)
        elif k == "goto":
            j = label_pos.get(tok[1])
            if j is not None:
                succ[i].append(j)
        elif k == "ifgoto":
            j = label_pos.get(tok[2])
            if j is not None:
                succ[i].append(j)
            if i + 1 < n:
                succ[i].append(i + 1)
    seen = [False] * n
    stack = [0]
    while stack:
        i = stack.pop()
        if seen[i]:
            continue
        seen[i] = True
        stack.extend(succ[i])
    reachable = sum(seen)
    indeg = [0] * n
    for i in range(n):
        if not seen[i]:
            continue
        for j in succ[i]:
            if seen[j]:
                indeg[j] += 1
    queue = [i for i in range(n) if seen[i] and indeg[i] == 0]
    done = 0
    while queue:
        i = queue.pop()
        done += 1
        for j in succ[i]:
            if seen[j]:
                indeg[j] -= 1
                if indeg[j] == 0:
                    queue.append(j)
    return done < reachable


_LOOP_MAX_UNROLL = 64


def unroll_bounded_loops(lines, limit=_LOOP_MAX_UNROLL):
    """Expand a counted `while (x != 0u)` whose counter is set to a small constant.

    draftbody renders `rep movsd/stosd` as a decrement-to-zero loop.  A zero fixture
    cannot bound a loop whose counter comes from memory or an argument, but a loop
    whose counter is assigned a literal right above it runs that many iterations on
    every side, so the draft can be unrolled and analysed as straight-line code.
    Returns (new_lines, unrolled_count); any loop that is not proven bounded is left
    in place for control_flow_cycle() to refuse.
    """
    out = []
    unrolled = 0
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        clean = raw.split("//")[0].strip()
        m = re.match(r"^while\s*\(([^)]*)\)\s*\{$", clean)
        if not m:
            out.append(raw)
            i += 1
            continue
        cond = m.group(1).strip()
        cm = re.match(r"^([A-Za-z_]\w*)\s*!=\s*0u$", cond)
        if not cm:
            out.append(raw)
            i += 1
            continue
        var = cm.group(1)
        prev = []
        j = i + 1
        closed = False
        while j < n:
            cj = lines[j].split("//")[0].strip()
            if cj.startswith("}"):
                closed = True
                break
            if "{" in cj or "while" in cj or "for" in cj or "goto" in cj:
                break
            prev.append(cj)
            j += 1
        if not closed:
            out.append(raw)
            i += 1
            continue
        before = "\n".join(x.split("//")[0] for x in lines[:i])
        inits = list(re.finditer(
            r"\b%s\s*=\s*(0x[0-9A-Fa-f]+|\d+)u\s*;" % re.escape(var), before))
        body = "\n".join(prev)
        steps = list(re.finditer(
            r"\b%s\s*=\s*%s\s*-\s*1u\s*;" % (re.escape(var), re.escape(var)), body))
        writes = list(re.finditer(r"\b%s\s*=" % re.escape(var), body))
        if inits and len(steps) == 1 and len(writes) == 1 and writes[0].start() == steps[0].start():
            count = int(inits[-1].group(1), 0)
            if 1 <= count <= limit:
                for _ in range(count):
                    out.extend(prev)
                unrolled += 1
                i = j + 1
                continue
        out.append(raw)
        i += 1
    return out, unrolled


def effect_draft_hazard(lines, member):
    expanded, _count = unroll_bounded_loops(lines or [])
    why = Analyzer(member or {}).analyze(expanded)
    if why:
        return why
    if control_flow_cycle(expanded):
        return "draft contains a loop; the zero fixture does not bound it"
    return None
