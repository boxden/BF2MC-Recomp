#!/usr/bin/env python3
"""One decode per (address, body bytes), shared by every analytic command.

`poolsurvey`, `tailfold`, `accel` and `draftbody` all walk the same 18 023 untranslated
bodies (1 140 450 instructions) and all start from `md.disasm(raw, va)`;
`source_code/06_recomp/perf-baseline.md` measured that repeated decode at ~46 s per
full-pool run. This module is the one place that decode happens, so the second consumer of
a body pays a lookup instead of a decode.

Two tiers, because the fields are not free. Over that pool capstone charges ~7.0 s for the
decode plus `mnemonic`/`op_str`, and ~22.2 s if `groups`, `operands`, `prefix`, `bytes` and
`regs_access()` are read too, so a single eager projection would make the text-only
consumers (`poolsurvey`, `tailfold`, `accel.skeleton`) *slower* than no cache at all:

  text tier   address, size, mnemonic, op_str
  full tier   the above + groups, operands, prefix, bytes, regs_access

`text()` and `full()` return different classes, so a text-tier object raises AttributeError
if anything reaches for `.operands`; a silently empty operand list would be a wrong answer,
and this module has no right to give one.

Rebuilding either projection from stored bytes costs far less than asking capstone again
(measured over the whole pool: text 7.69 s -> 0.73 s, full 27.97 s -> 3.97 s). Every value
in an entry was read from capstone at fill time -- nothing is reconstructed from a spec
table -- so a cached decode equals an uncached decode by construction. What is *not* stored
is capstone's own `CsInsn`, because it is a ctypes view that cannot be serialised; `verify`
re-decodes body by body and compares every field to prove the substitution, including
`len()`.

The key is (format version, capstone version, VA, blake2b-128 of the exact bytes decoded).
VA has to be in the key: `md.disasm(raw, va)` bakes the address into `insn.address` and
into every absolute target in `op_str`, and the same bytes are decoded at more than one
address (a shared tail, a 640-byte window and a 320-byte window over one body). Format or
capstone version changes are a plain miss, because a different capstone lays instructions
out differently. When a body's bytes change, its old entry is dropped from the span file on
the next store, so one edited function invalidates one entry and nothing else.

Storage is one file per 4 KB address span, not one file per body: `assets/cache/decode/v1/
<tier>/<span:06x>.bin` (`assets/` is git-ignored, this is a run artefact). Measured, one
file per body cost 19 s of `open()`/`stat()` per whole-pool pass on Windows -- more than the
decode the cache exists to avoid -- while the ~950 span files cost about a second to read or
write and a span file parses in a few milliseconds. Entries inside a span are written in
(sorted VA, digest) order and every integer is little-endian, so the bytes are deterministic
for a given capstone.

Each file is written to a per-process temp name and `os.replace`d into place, so a reader
sees either no file or a complete one: two processes may share the tree without a lock, a
killed process leaves no partial file that a reader would accept, and its orphaned temp
files are reported by `stats` and removed by `purge`. A file is refused whole -- and
rewritten -- when its magic, format, tier, capstone version, entry count, record lengths or
trailer do not check out. The per-entry digest is a key, not a checksum: it identifies the
bytes the entry was built from, so a body that changed is a miss instead of a silently
stale answer, and nothing here claims to detect a bit flip inside otherwise well-formed
records -- `verify` is the tool that does, by re-decoding and comparing every field.

Nothing here classifies, generates or interprets: the cache holds decode output only, and
every consumer keeps its own analysis on top of it. A body's `shape`, `facts` or `skeleton`
verdict is not decode output and is never stored here.

    python tools/scripts/decodecache.py stats
    python tools/scripts/decodecache.py fill --tier text
    python tools/scripts/decodecache.py verify --tier full
    python tools/scripts/decodecache.py bench
    python tools/scripts/decodecache.py purge

Environment:
    BFMC_DECODE_CACHE=0|off     disable the cache entirely (the A/B control run)
    BFMC_DECODE_CACHE=1|on      cache on, default tree (the same as unset)
    BFMC_DECODE_CACHE=<dir>     use another tree
    BFMC_DECODE_MEMO=<n>        spans kept parsed in memory (0 = none, default 256)
"""
from __future__ import annotations

import argparse
import atexit
import collections
import hashlib
import os
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

FORMAT = 1
TEXT = "t"
FULL = "f"
TIERS = {TEXT: "text", FULL: "full"}
MAGIC = b"DCC1"
TRAILER = b"DCCZ"
DEFAULT_MEMO = 256

# A span file starts with a fixed header so a reader can reject a stale file before
# parsing one record.
#   magic, format, tier, version-string length, entry count
_BHEAD = struct.Struct("<4sBBBI")
#   va, blake2b-128 of the body bytes, instruction count -- then that many records
_ENTRY = struct.Struct("<I16sI")

SPAN = 0x1000                            # bytes of address space per span file


class TextInsn:
    """The two fields a survey needs: what it is, and how it is spelled."""
    __slots__ = ("address", "size", "mnemonic", "op_str")

    def __init__(self, address, size, mnemonic, op_str):
        self.address = address
        self.size = size
        self.mnemonic = mnemonic
        self.op_str = op_str

    def __repr__(self):
        return "<%s %s>" % (self.mnemonic, self.op_str)


class Mem:
    __slots__ = ("base", "index", "scale", "disp")

    def __init__(self, base, index, scale, disp):
        self.base = base
        self.index = index
        self.scale = scale
        self.disp = disp

    def __repr__(self):
        return "<mem %d %d %d %d>" % (self.base, self.index, self.scale, self.disp)


class Op:
    __slots__ = ("type", "size", "access", "reg", "imm", "mem")

    def __init__(self, type, size, access, reg, imm, mem):
        self.type = type
        self.size = size
        self.access = access
        self.reg = reg
        self.imm = imm
        self.mem = mem

    def __repr__(self):
        return "<op %d %s>" % (self.type, self.mem or self.imm)


class Insn(TextInsn):
    """The full projection: everything `accel` and `draftbody` read, plus `regs_access()`."""
    __slots__ = ("groups", "operands", "prefix", "bytes", "_reads", "_writes")

    def __init__(self, address, size, mnemonic, op_str,
                 groups, operands, prefix, raw, reads, writes):
        TextInsn.__init__(self, address, size, mnemonic, op_str)
        self.groups = groups
        self.operands = operands
        self.prefix = prefix
        self.bytes = raw
        self._reads = reads
        self._writes = writes

    def group(self, gid):
        return gid in self.groups

    def reg_name(self, reg):
        """The register's spelling, as `CsInsn.reg_name` returns it.

        Names come from the one capstone handle `_capstone()` builds (a table lookup, no
        disassembly) and are memoised in `_REG_NAMES`, because the recognisers call this on
        nearly every operand of every body in the pool.
        """
        try:
            return _REG_NAMES[reg]
        except KeyError:
            name = _capstone().reg_name(reg) or ""
            _REG_NAMES[reg] = name
            return name

    def regs_access(self):
        """(reads, writes) as capstone reported them at fill time."""
        return list(self._reads), list(self._writes)


_CAP = None
_VERSION = None
_REG_NAMES = {}


def _capstone():
    global _CAP
    if _CAP is None:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        _CAP = md
    return _CAP


def version():
    """The capstone version the entries are keyed to."""
    global _VERSION
    if _VERSION is None:
        try:
            import capstone
            _VERSION = str(getattr(capstone, "__version__", "unknown"))
        except ImportError:      # pragma: no cover - capstone is a hard dependency
            _VERSION = "missing"
    return _VERSION


def _digest(raw):
    return hashlib.blake2b(raw, digest_size=16).digest()


_ROOT = None


_OFF_WORDS = ("0", "off", "no", "false", "disable", "disabled")
_ON_WORDS = ("1", "on", "yes", "true", "enable", "enabled")


def _root():
    global _ROOT
    if _ROOT is None:
        setting = os.environ.get("BFMC_DECODE_CACHE", "").strip()
        # "1"/"on"/"true" mean "cache on, default tree"; anything else is a path. Without
        # this, BFMC_DECODE_CACHE=1 silently wrote a cache tree into ./1 beside the repo.
        if setting and setting.lower() not in _OFF_WORDS and setting.lower() not in _ON_WORDS:
            path = Path(setting)
            _ROOT = path if path.is_absolute() else ROOT / path
        else:
            _ROOT = ROOT / "assets" / "cache" / "decode" / ("v%d" % FORMAT)
    return _ROOT


def enabled():
    setting = os.environ.get("BFMC_DECODE_CACHE", "").strip().lower()
    return setting not in _OFF_WORDS


def _memo_capacity():
    try:
        return max(0, int(os.environ.get("BFMC_DECODE_MEMO", DEFAULT_MEMO)))
    except ValueError:
        return DEFAULT_MEMO


_STATS = collections.Counter()
# (tier, span) -> {"map": {(va, digest): insns}, "dirty": bool}; the parsed spans are also
# the write buffer, so a body decodes once per process and each span is written once.
_BUCKETS: collections.OrderedDict = collections.OrderedDict()

# capstone's x86 operand kinds, stable across capstone 4 and 5 (`verify` would catch drift).
_OP_IMM = 2
_OP_MEM = 3


def reset_stats():
    _STATS.clear()


def stats():
    data = dict(_STATS)
    data["buckets"] = len(_BUCKETS)
    data["buckets_pending"] = sum(1 for r in _BUCKETS.values() if r["dirty"])
    data["memo_capacity"] = _memo_capacity()
    data["enabled"] = enabled()
    data["root"] = str(_root())
    data["capstone"] = version()
    data["format"] = FORMAT
    return data


# ---------------------------------------------------------------------------
# encoding: deterministic, little-endian, no floats, one record per instruction
# ---------------------------------------------------------------------------

_OP = struct.Struct("<BBBBI")            # type, size, access, flags, reg
_IMM = struct.Struct("<q")
_MEM = struct.Struct("<IIiq")            # base, index, scale, disp
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")


def _encode(insns, tier, out):
    """Append the records for one body to `out` and return how many were written."""
    count = 0
    for insn in insns:
        mn = insn.mnemonic.encode("ascii", "replace")
        op = insn.op_str.encode("ascii", "replace")
        if len(mn) > 255 or len(op) > 65535:      # not reachable; refuse rather than truncate
            raise ValueError("instruction text too long")
        out += _U32.pack(insn.address)
        out.append(insn.size)
        out.append(len(mn))
        out += mn
        out += _U16.pack(len(op))
        out += op
        if tier != FULL:
            count += 1
            continue
        groups = insn.groups
        out.append(len(groups))
        for gid in groups:
            out += _U16.pack(gid & 0xFFFF)
        prefix = insn.prefix
        out.append(len(prefix))
        out += bytes(prefix)
        raw = insn.bytes
        if len(raw) > 255:
            raise ValueError("instruction bytes too long")
        out.append(len(raw))
        out += raw
        ops = insn.operands
        out.append(len(ops))
        for o in ops:
            # An immediate is the only operand kind whose `.imm` is meaningful, and `mem` is
            # only set on a memory operand, so both are written only when present.
            mem = o.mem if o.type == _OP_MEM else None
            flags = (1 if o.type == _OP_IMM else 0) | (2 if mem is not None else 0)
            out += _OP.pack(o.type & 0xFF, o.size & 0xFF, getattr(o, "access", 0) & 0xFF,
                            flags, o.reg & 0xFFFFFFFF)
            if flags & 1:
                out += _IMM.pack(int(o.imm))
            if flags & 2:
                out += _MEM.pack(mem.base & 0xFFFFFFFF, mem.index & 0xFFFFFFFF,
                                 int(mem.scale), int(mem.disp))
        reads, writes = insn._reads, insn._writes
        out.append(len(reads))
        for r in reads:
            out += _U32.pack(r & 0xFFFFFFFF)
        out.append(len(writes))
        for w in writes:
            out += _U32.pack(w & 0xFFFFFFFF)
        count += 1
    return count


def _decode(blob, pos, count, tier):
    """Parse `count` records starting at `pos`; return (instructions, end offset).

    A short read or a malformed record raises ValueError, and the caller drops the whole
    span: a partly decoded body is a wrong answer, not a partial one.
    """
    out = []
    try:
        if tier != FULL:
            for _ in range(count):
                address = _U32.unpack_from(blob, pos)[0]
                size = blob[pos + 4]
                ln = blob[pos + 5]
                mn = blob[pos + 6:pos + 6 + ln].decode("ascii", "replace")
                q = pos + 6 + ln
                ol = _U16.unpack_from(blob, q)[0]
                op = blob[q + 2:q + 2 + ol].decode("ascii", "replace")
                pos = q + 2 + ol
                out.append(TextInsn(address, size, mn, op))
            return tuple(out), pos
        for _ in range(count):
            address = _U32.unpack_from(blob, pos)[0]
            size = blob[pos + 4]
            ln = blob[pos + 5]
            mn = blob[pos + 6:pos + 6 + ln].decode("ascii", "replace")
            q = pos + 6 + ln
            ol = _U16.unpack_from(blob, q)[0]
            op = blob[q + 2:q + 2 + ol].decode("ascii", "replace")
            pos = q + 2 + ol
            gl = blob[pos]
            pos += 1
            groups = tuple(_U16.unpack_from(blob, pos + 2 * i)[0] for i in range(gl))
            pos += 2 * gl
            pl = blob[pos]
            prefix = blob[pos + 1:pos + 1 + pl]
            pos += 1 + pl
            bl = blob[pos]
            raw = blob[pos + 1:pos + 1 + bl]
            pos += 1 + bl
            nl = blob[pos]
            pos += 1
            operands = []
            for _ in range(nl):
                ot, osz, oacc, flags, reg = _OP.unpack_from(blob, pos)
                pos += _OP.size
                imm = 0
                if flags & 1:
                    imm = _IMM.unpack_from(blob, pos)[0]
                    pos += _IMM.size
                mem = None
                if flags & 2:
                    mb, mi, ms, md = _MEM.unpack_from(blob, pos)
                    pos += _MEM.size
                    mem = Mem(mb, mi, ms, md)
                operands.append(Op(ot, osz, oacc, reg, imm, mem))
            rl = blob[pos]
            pos += 1
            reads = tuple(_U32.unpack_from(blob, pos + 4 * i)[0] for i in range(rl))
            pos += 4 * rl
            wl = blob[pos]
            pos += 1
            writes = tuple(_U32.unpack_from(blob, pos + 4 * i)[0] for i in range(wl))
            pos += 4 * wl
            out.append(Insn(address, size, mn, op, groups, operands, prefix, raw,
                            reads, writes))
        return tuple(out), pos
    except (IndexError, struct.error) as exc:
        raise ValueError(str(exc))


# ---------------------------------------------------------------------------
# projection
# ---------------------------------------------------------------------------

def _project(raw, va, tier):
    md = _capstone()
    if tier != FULL:
        return tuple(TextInsn(i.address, i.size, i.mnemonic, i.op_str)
                     for i in md.disasm(raw, va))
    out = []
    for i in md.disasm(raw, va):
        # Every field is read once here and copied into our own objects, so a warm run never
        # touches the ctypes view. `imm` and `mem` are only meaningful for their own operand
        # kind -- capstone otherwise returns whatever the union holds (a register operand's
        # `.imm` is its register id) -- so they are normalised to 0/None and the round-trip
        # through the file gives back exactly what a fresh decode gives.
        operands = []
        for o in i.operands:
            mem = None
            if o.type == _OP_MEM:
                m = o.mem
                mem = Mem(m.base, m.index, m.scale, m.disp)
            operands.append(Op(o.type, o.size, o.access, o.reg,
                               int(o.imm) if o.type == _OP_IMM else 0, mem))
        body = bytes(i.bytes)
        reads, writes = i.regs_access()
        out.append(Insn(i.address, i.size, i.mnemonic, i.op_str,
                        tuple(i.groups), operands, tuple(i.prefix), body,
                        tuple(reads), tuple(writes)))
    return tuple(out)


# ---------------------------------------------------------------------------
# the cache itself: one file per address span
# ---------------------------------------------------------------------------

def _span_of(va):
    return va // SPAN


def _span_path(tier, span):
    return _root() / TIERS[tier] / ("%06x.bin" % span)


def _parse_span(blob, tier):
    """{(va, digest): instructions} from one span file, or None if it cannot be trusted."""
    if len(blob) < _BHEAD.size + len(TRAILER) or blob[-len(TRAILER):] != TRAILER:
        return None
    magic, fmt, tchar, verlen, entries = _BHEAD.unpack_from(blob, 0)
    if magic != MAGIC or fmt != FORMAT or tchar != ord(tier):
        return None
    if blob[_BHEAD.size:_BHEAD.size + verlen].decode("ascii", "replace") != version():
        return None
    pos = _BHEAD.size + verlen
    end = len(blob) - len(TRAILER)
    out = {}
    try:
        for _ in range(entries):
            if pos + _ENTRY.size > end:
                return None
            va, dig, count = _ENTRY.unpack_from(blob, pos)
            pos += _ENTRY.size
            try:
                insns, pos = _decode(blob, pos, count, tier)
            except ValueError:
                return None
            out[(va, dig)] = insns
    except struct.error:
        return None
    # A span whose records do not fill the file exactly is truncated or corrupt; refuse the
    # whole file rather than trust the entries that happened to parse.
    if pos != end:
        return None
    return out


def _write_span(tier, span, mapping):
    ver = version().encode("ascii", "replace")[:255]
    out = bytearray(_BHEAD.pack(MAGIC, FORMAT, ord(tier), len(ver), len(mapping)))
    out += ver
    try:
        for key in sorted(mapping):
            insns = mapping[key]
            body = bytearray()
            count = _encode(insns, tier, body)
            if count != len(insns):
                _STATS["store_refused"] += 1
                return False
            out += _ENTRY.pack(key[0], key[1], count)
            out += body
    except (ValueError, struct.error):
        _STATS["store_refused"] += 1
        return False
    out += TRAILER
    path = _span_path(tier, span)
    tmp = path.with_name("%s.%d.tmp" % (path.name, os.getpid()))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "wb") as fh:
            fh.write(out)
        os.replace(tmp, path)
    except OSError:
        _STATS["store_fail"] += 1
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    _STATS["spans_written"] += 1
    _STATS["written_bytes"] += len(out)
    return True


def _read_span(tier, span):
    try:
        blob = _span_path(tier, span).read_bytes()
    except OSError:
        return None
    _STATS["spans_read"] += 1
    _STATS["read_bytes"] += len(blob)
    parsed = _parse_span(blob, tier)
    if parsed is None:
        _STATS["corrupt"] += 1
    return parsed


def _flush_span(key, record):
    if not record["dirty"]:
        return
    tier, span = key
    # Merge with whatever another process may have written meanwhile: a span file is atomic,
    # so what is on disk is a complete older view and its entries are still valid.
    merged = dict(_read_span(tier, span) or {})
    merged.update(record["map"])
    if _write_span(tier, span, merged):
        record["map"] = merged
        record["dirty"] = False
    else:
        _STATS["flush_fail"] += 1


def flush():
    """Write every span this process dirtied. Registered as an `atexit` hook."""
    for key, record in list(_BUCKETS.items()):
        _flush_span(key, record)


def _span(tier, va):
    key = (tier, _span_of(va))
    record = _BUCKETS.get(key)
    if record is not None:
        _BUCKETS.move_to_end(key)
        return record
    record = {"map": _read_span(tier, key[1]) or {}, "dirty": False}
    _BUCKETS[key] = record
    capacity = _memo_capacity()
    while capacity and len(_BUCKETS) > capacity:
        old_key, old = _BUCKETS.popitem(last=False)
        _flush_span(old_key, old)
    return record


def forget(tier=None):
    """Drop parsed spans from memory (flushing first) so a later read comes from the files."""
    flush()
    if tier is None:
        _BUCKETS.clear()
        return
    for key in [k for k in _BUCKETS if k[0] == tier]:
        del _BUCKETS[key]


def _get(tier, va, raw):
    if not enabled():
        _STATS["off"] += 1
        return _project(raw, va, tier)
    raw = bytes(raw)
    dig = _digest(raw)
    record = _span(tier, va)
    key = (va, dig)
    hit = record["map"].get(key)
    if hit is not None:
        _STATS["hit"] += 1
        _STATS["hit_insns"] += len(hit)
        return hit
    _STATS["miss"] += 1
    started = time.perf_counter()
    insns = _project(raw, va, tier)
    _STATS["fill_insns"] += len(insns)
    _STATS["fill_s"] += time.perf_counter() - started
    # One entry per address: a body whose bytes changed replaces its old record, so an edited
    # function invalidates exactly itself.
    for old in [k for k in record["map"] if k[0] == va]:
        del record["map"][old]
    record["map"][key] = insns
    record["dirty"] = True
    return insns


def text(va, raw):
    """Decode `raw` at `va` for consumers that read only `mnemonic`/`op_str`."""
    return _get(TEXT, va, raw)


def full(va, raw):
    """Decode `raw` at `va` with groups, operands, prefix, bytes and `regs_access()`."""
    return _get(FULL, va, raw)


def purge(progress=False, tier=None):
    """Remove one tier's files, or the whole tree when `tier` is None.

    A `verify --tier full` must not destroy a warm `text` tree, so the tier-scoped form
    removes only that subtree; the whole-tree form also sweeps temp files left by a killed
    process.
    """
    if tier is None:
        _BUCKETS.clear()
        target = _root()
    else:
        for key in [k for k in _BUCKETS if k[0] == tier]:
            del _BUCKETS[key]
        target = _root() / TIERS[tier]
    if not target.exists():
        return 0, 0
    removed = files = 0
    for path in sorted(target.rglob("*"), key=lambda p: len(str(p)), reverse=True):
        try:
            if path.is_file():
                files += 1
                removed += path.stat().st_size
                path.unlink()
            else:
                path.rmdir()
        except OSError:
            pass
    if progress:
        print("[decodecache] purged %d file(s), %.1f MB" % (files, removed / 1e6))
    return files, removed


def size():
    """(files, bytes, orphan temp files) of the tree on disk."""
    root = _root()
    files = total = orphan = 0
    if not root.exists():
        return 0, 0, 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        files += 1
        try:
            total += path.stat().st_size
        except OSError:
            pass
        if path.name.endswith(".tmp"):
            orphan += 1
    return files, total, orphan


atexit.register(flush)


# ---------------------------------------------------------------------------
# CLI: the pool the analytic commands walk, for fill/verify/bench only
# ---------------------------------------------------------------------------

def pool(translated_out=True):
    """(va, raw) for every body the analytic commands decode, in address order."""
    import cycle
    import xbe as X
    image = X.Xbe(str(cycle.XBE))
    done = cycle.translations() if translated_out else {}
    out = []
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        va = int(row["addr"], 0)
        if translated_out and va in done:
            continue
        size_bytes = int(row["size_bytes"])
        if size_bytes <= 0:
            continue
        try:
            off = image.va_to_off(va)
        except (ValueError, AssertionError):
            continue
        out.append((va, bytes(image.data[off:off + size_bytes])))
    return out


def _fields(insn):
    yield insn.address, insn.size, insn.mnemonic, insn.op_str
    if isinstance(insn, Insn):
        yield tuple(insn.groups), tuple(insn.prefix), bytes(insn.bytes)
        yield tuple((o.type, o.size, o.access, o.reg, o.imm,
                     None if o.mem is None else (o.mem.base, o.mem.index,
                                                 o.mem.scale, o.mem.disp))
                    for o in insn.operands)
        yield tuple(insn.regs_access()[0]), tuple(insn.regs_access()[1])


def cmd_stats(args):
    data = stats()
    files, total, orphan = size()
    order = ["enabled", "root", "format", "capstone", "buckets", "buckets_pending",
             "memo_capacity", "hit", "hit_insns", "miss", "off", "corrupt",
             "spans_read", "spans_written", "flush_fail", "fill_insns", "fill_s",
             "store_refused", "store_fail", "read_bytes", "written_bytes"]
    for key in order:
        print("%-16s %s" % (key, data.get(key, "-")))
    print("%-16s %d" % ("files", files))
    print("%-16s %.1f MB" % ("on disk", total / 1e6))
    print("%-16s %d" % ("orphan tmp", orphan))


def cmd_purge(args):
    tier = None if args.tier is None else (FULL if args.tier == "full" else TEXT)
    purge(progress=True, tier=tier)


def cmd_fill(args):
    rows = pool(translated_out=not args.all)
    tier = FULL if args.tier == "full" else TEXT
    started = time.perf_counter()
    insns = 0
    for va, raw in rows:
        insns += len(_get(tier, va, raw))
    flush()
    elapsed = time.perf_counter() - started
    files, total, _ = size()
    data = stats()
    print("[decodecache] filled %s tier: %d bodies, %d insns, %.1f s, %.1f MB, %d files"
          % (args.tier, len(rows), insns, elapsed, total / 1e6, files))
    print("             %d hit, %d miss (%d insns decoded in %.1f s), %d span(s) written"
          % (data.get("hit", 0), data.get("miss", 0), data.get("fill_insns", 0),
             data.get("fill_s", 0), data.get("spans_written", 0)))


def cmd_verify(args):
    """Re-decode uncached and compare every field that came back from the file.

    Two passes, because the interesting claim is about the *files*: the first fills and
    flushes, then the memo is dropped so the second pass must read the span files back.
    Bodies are compared one at a time so a whole-pool verify stays inside a few hundred MB.
    """
    rows = pool(translated_out=not args.all)
    if args.limit:
        rows = rows[:args.limit]
    tier = FULL if args.tier == "full" else TEXT
    purge(tier=tier)                         # prove the files this run writes, not an older tree
    reset_stats()
    for va, raw in rows:
        _get(tier, va, raw)
    fill = stats()
    flush()
    forget()                                 # prove the files, not the in-memory copy
    reset_stats()

    bad = compared = insns = 0
    for va, raw in rows:
        want = _project(raw, va, tier)
        cached = _get(tier, va, raw)
        compared += 1
        if len(cached) != len(want):
            print("[verify] %08x: %d cached instruction(s), %d decoded"
                  % (va, len(cached), len(want)))
            bad += 1
            continue
        for a, b in zip(cached, want):
            insns += 1
            if tuple(_fields(a)) != tuple(_fields(b)):
                print("[verify] %08x @%08x: %r != %r"
                      % (va, a.address, tuple(_fields(a)), tuple(_fields(b))))
                bad += 1
                break
    reread = stats()
    print("[verify] %s tier: %d bodies, %d instructions, %d mismatch(es)"
          % (args.tier, compared, insns, bad))
    print("         fill: %d miss; reread: %d hit %d miss, %d corrupted span(s)"
          % (fill.get("miss", 0), reread.get("hit", 0), reread.get("miss", 0),
             reread.get("corrupt", 0)))
    return 1 if bad else 0


def cmd_bench(args):
    rows = pool(translated_out=not args.all)
    print("[bench] pool: %d bodies" % len(rows))
    for tier in (TEXT, FULL):
        purge()
        reset_stats()
        started = time.perf_counter()
        for va, raw in rows:
            _get(tier, va, raw)
        flush()
        t_cold = time.perf_counter() - started
        files, total, _ = size()
        reset_stats()
        _BUCKETS.clear()
        started = time.perf_counter()
        insns = 0
        for va, raw in rows:
            insns += len(_get(tier, va, raw))
        t_warm = time.perf_counter() - started
        data = stats()
        print("[bench] %-4s cold %6.2f s  warm %6.2f s  %d insns  %.1f MB %d files"
              % (TIERS[tier], t_cold, t_warm, insns, total / 1e6, files))
        print("        warm: %d hit %d miss %d corrupted span(s)"
              % (data.get("hit", 0), data.get("miss", 0), data.get("corrupt", 0)))
    purge()


def cmd_scenario(args):
    """Measure the four states the cache has to justify, one after another.

    cold (files purged) / warm (files present) / one body edited / decoder version bumped.
    Each pass reports what it cost, how many bodies were really decoded, how many were
    served from the files, and the share of the miss path that was capstone itself
    (    `fill_s`) versus serialisation and I/O. That tier is purged afterwards.
    """
    rows = pool(translated_out=not args.all)
    tier = FULL if args.tier == "full" else TEXT
    global _VERSION
    saved_version = version()

    def pass_(label, bodies):
        reset_stats()
        started = time.perf_counter()
        insns = 0
        for va, raw in bodies:
            insns += len(_get(tier, va, raw))
        flush()
        elapsed = time.perf_counter() - started
        data = stats()
        files, total, _ = size()
        print("[scenario] %-14s %6.2f s  %6d hit %5d miss %5d corrupt  "
              "%7d insns  %6.1f MB  %4d file(s)"
              % (label, elapsed, data.get("hit", 0), data.get("miss", 0),
                 data.get("corrupt", 0), insns, total / 1e6, files))
        print("           %-14s capstone %6.2f s of the miss path (%d insns), "
              "%.2f s serialisation+I/O" % ("", data.get("fill_s", 0.0),
                                            data.get("fill_insns", 0),
                                            elapsed - data.get("fill_s", 0.0)))
        return elapsed

    print("[scenario] tier %s, pool %d bodies, capstone %s, format %d"
          % (TIERS[tier], len(rows), saved_version, FORMAT))
    purge(tier=tier)
    cold = pass_("cold", rows)
    forget(tier)
    warm = pass_("warm", rows)
    forget(tier)

    edited = list(rows)
    index = len(edited) // 2
    va, raw = edited[index]
    edited[index] = (va, raw + b"\x90")
    print("[scenario] edited one body: %08x, %d -> %d bytes"
          % (va, len(raw), len(raw) + 1))
    pass_("one body edited", edited)
    forget(tier)
    pass_("edited again", edited)          # proves the edit is now the cached entry

    _VERSION = "scenario-bump"
    forget(tier)
    try:
        pass_("decoder bumped", rows)
    finally:
        _VERSION = saved_version
    purge(tier=tier)
    print("[scenario] cold %.2f s, warm %.2f s, speedup %.2fx"
          % (cold, warm, cold / warm if warm else 0.0))


def main(argv=None):
    ap = argparse.ArgumentParser(description="shared decode cache (one decode per body)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("stats",
                   help="hit/miss counters and on-disk size").set_defaults(func=cmd_stats)
    purge_p = sub.add_parser("purge", help="delete the cache tree (or one tier)")
    purge_p.set_defaults(func=cmd_purge)
    purge_p.add_argument("--tier", choices=("text", "full"), default=None,
                         help="delete only this tier (default: the whole tree)")
    fill = sub.add_parser("fill", help="decode and store the whole pool")
    fill.add_argument("--tier", choices=("text", "full"), default="text")
    fill.add_argument("--all", action="store_true", help="include translated bodies")
    fill.set_defaults(func=cmd_fill)
    verify = sub.add_parser("verify", help="compare every cached field with a fresh decode")
    verify.add_argument("--tier", choices=("text", "full"), default="text")
    verify.add_argument("--limit", type=int, default=0)
    verify.add_argument("--all", action="store_true")
    verify.set_defaults(func=cmd_verify)
    bench = sub.add_parser("bench", help="cold versus warm over the whole pool")
    bench.add_argument("--all", action="store_true")
    bench.set_defaults(func=cmd_bench)
    scen = sub.add_parser("scenario",
                          help="cold/warm/edited/decoder-bump in one measured run")
    scen.add_argument("--tier", choices=("text", "full"), default="full")
    scen.add_argument("--all", action="store_true")
    scen.set_defaults(func=cmd_scenario)
    args = ap.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
