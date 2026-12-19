#!/usr/bin/env python3
"""PUS1 (.pus) + .hdt localised string reader for BF2MC (EV-0103).

`.pus` is a Huffman-packed stream of menu/localisation strings; the string *names*
live in the sibling `language.hdt`.  Loader chain (SP Default.xbe):

    FUN_0001f270  singleton init, path "Border/Menus/Locale/", default "english"
    FUN_000ffbf0  loads language.hdt + Border/Menus/Locale/<lang>.pus
    FUN_000ffdf0  PUS1 parser (vtable slot+4 of NoMe_MenuManagerPlugin)
    FUN_00107c40  builds the 1024-entry fast-decode table from the tree
    FUN_00107d30  one symbol per call: table hit, else walk the tree bit by bit
    FUN_000ffd30 / FUN_00107bd0  bit reader: 32-bit little-endian words, MSB first
    FUN_00107980 / FUN_001075c0  name -> hash table (hash h=0x11, tolower, CRC-ish)

Container
---------
    +0x00  "PUS1"
    +0x04  u32 bit_count      significant bits of the payload; body*8 - bit_count
                              is a spare of 0..27 bits (18/18 shipped files)
    +0x08  u32[255]           Huffman tree, 255 internal nodes
    +0x404 payload            the packed string stream (= 8 + 255*4, the offset
                              the loader hard-codes as `pcVar4 + 0x404`)

Tree: node `i` reaches its 0-child at `i + 1 + low16(node)` and its 1-child at
`i + 1 + high16(node)`; an index >= 255 is a leaf with `symbol = index - 255`.
The alphabet is the 256 byte values and symbol 0 terminates a string.  The two
skip words of every node sum so that all 510 u16 halves add up to 65025, i.e. the
tree is normalised to a full 256-leaf tree; code lengths run 3..23 bits and
satisfy Kraft with equality.

Bit order: the reader loads word `payload[(bit_pos >> 5) * 4 .. +4]` little
endian and consumes it from its MSB, so stream bit `p` is
`payload[(p >> 5) * 4 + 3 - ((p >> 3) & 3)] >> (7 - (p & 7)) & 1`.

`language.hdt` has no header: NUL-terminated ASCII names packed back to back
(SP 524 names / 7505 B, MP 1150 / 19646 B).  The loader inserts each name into a
hash table with the value `bit_offset_of_its_string * 4 | (language_slot + 1)`,
so names and strings are paired by decode order - the strings are decoded in the
exact order of the names, one after another, with no length field.

Usage:
  python tools/scripts/pus.py info assets/mp_locale/Border/Menus/Locale/english.pus \
      --hdt assets/mp_locale/Border/Menus/Locale/language.hdt
  python tools/scripts/pus.py decode <lang.pus> --hdt <language.hdt> --limit 40
  python tools/scripts/pus.py decode <lang.pus> --hdt <language.hdt> --format tsv --out assets/pus
  python tools/scripts/pus.py names <language.hdt> [--grep SID_]
  python tools/scripts/pus.py hash <name>            # FUN_001075c0 value
  python tools/scripts/pus.py verify game/Data4.viv game/bf2mc_mp/Data.ark
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"PUS1"
MODEL_OFF = 8
N_INTERNAL = 255
PAYLOAD_OFF = MODEL_OFF + N_INTERNAL * 4  # 0x404 - the literal in FUN_000ffdf0
MAX_CODE_BITS = 24


class PusError(Exception):
    pass


class BitStream:
    """FUN_000ffd30 + FUN_00107bd0: LE u32 words, bits taken from the MSB."""

    __slots__ = ("buf", "pos")

    def __init__(self, buf, pos=0):
        self.buf = buf
        self.pos = pos

    def bit(self):
        w, k = self.pos >> 5, self.pos & 31
        try:
            b = (self.buf[w * 4 + 3 - (k >> 3)] >> (7 - (k & 7))) & 1
        except IndexError:
            raise PusError(f"read past end of payload at bit {self.pos}") from None
        self.pos += 1
        return b


def tree_codes(model):
    """symbol -> (code, depth) by walking the 255 internal nodes."""
    out = {}
    stack = [(0, 0, 0)]
    while stack:
        i, code, depth = stack.pop()
        if i >= N_INTERNAL:
            sym = i - N_INTERNAL
            if sym > 255:
                raise PusError(f"leaf index {i} -> symbol {sym} out of range")
            if sym in out:
                raise PusError(f"symbol {sym} reached twice")
            out[sym] = (code, depth)
            continue
        if MODEL_OFF + i * 4 + 4 > len(model):
            raise PusError("tree runs past the model")
        lo, hi = struct.unpack_from("<2H", model, MODEL_OFF + i * 4)
        stack.append((i + 1 + lo, code, depth + 1))
        stack.append((i + 1 + hi, code | (1 << depth), depth + 1))
    return out


class Pus:
    def __init__(self, blob, name="<pus>"):
        self.name = name
        self.blob = blob
        if len(blob) < PAYLOAD_OFF:
            raise PusError(f"{name}: {len(blob)} bytes, shorter than the tree")
        if blob[:4] != MAGIC:
            raise PusError(f"{name}: magic {blob[:4]!r} != {MAGIC!r}")
        self.bit_count = struct.unpack_from("<I", blob, 4)[0]
        self.model = blob
        self.payload = blob[PAYLOAD_OFF:]
        spare = len(self.payload) * 8 - self.bit_count
        if not 0 <= spare <= 27:
            raise PusError(f"{name}: payload {len(self.payload)} B vs bit_count "
                           f"{self.bit_count} -> spare {spare} out of [0..27]")
        self.codes = tree_codes(self.model)
        self.skip_sum = sum(struct.unpack_from(f"<{N_INTERNAL * 2}H", self.model, MODEL_OFF))
        self.max_depth = max(d for _, d in self.codes.values())

    def summary(self):
        return (f"{self.name}: {len(self.blob)} B, bit_count={self.bit_count} "
                f"payload={len(self.payload)} B spare={len(self.payload) * 8 - self.bit_count} "
                f"leaves={len(self.codes)} maxlen={self.max_depth} skipsum={self.skip_sum}")

    def decode(self, stop_after=None):
        """Strings in stream order plus the bit offset each one starts at.

        The loader keeps that offset in the name hash table as `bit * 4 | lang + 1`
        and seeks with `FUN_000ffd30(payload, bit)` (word = bit >> 5), so the pair
        (offset, string) is exactly what a lazy single-string lookup needs.
        """
        bits = BitStream(self.payload)
        out, offsets = [], []
        while bits.pos < self.bit_count:
            if stop_after is not None and len(out) >= stop_after:
                break
            offsets.append(bits.pos)
            chars = bytearray()
            while True:
                if bits.pos >= self.bit_count:
                    raise PusError(f"{self.name}: string #{len(out)} runs past "
                                   f"bit_count at bit {bits.pos}")
                i = 0
                while i < N_INTERNAL:
                    lo, hi = struct.unpack_from("<2H", self.model, MODEL_OFF + i * 4)
                    i = i + 1 + (hi if bits.bit() else lo)
                sym = i - N_INTERNAL
                if sym == 0:
                    break
                chars.append(sym)
            out.append(bytes(chars))
        return out, offsets, bits.pos


def parse_hdt(blob):
    """language.hdt: bare run of NUL-terminated ASCII names, no header."""
    parts = blob.split(b"\0")
    tail = parts.pop()
    if tail:
        raise PusError(f"{len(tail)} bytes after the last NUL - unterminated tail")
    return [p.decode("ascii", "replace") for p in parts]


def load_hdt(path):
    return parse_hdt(Path(path).read_bytes())


def name_hash(name):
    """FUN_001075c0: h = 0x11, per char h = h>>8 ^ table[(tolower(c) ^ h) & 0xff]."""
    h = 0x11
    for c in name.encode("ascii", "ignore"):
        h = h >> 8 ^ _HASH_TABLE[(to_lower(c) ^ h) & 0xFF]
    return h


def to_lower(b):
    return b + 0x20 if 0x41 <= b <= 0x5A else b


_HASH_TABLE = None  # DAT_003d6c08, loaded lazily from the XBE with --hash-table


def _decode_pair(strings, names, encoding):
    rows = []
    for i, raw in enumerate(strings):
        name = names[i] if i < len(names) else None
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
        rows.append((name, text, raw))
    return rows


def cmd_info(args):
    pus = Pus(Path(args.src).read_bytes(), args.src)
    print(pus.summary())
    print(f"  payload starts {PAYLOAD_OFF:#x}, model {MODEL_OFF:#x}+{N_INTERNAL * 4:#x}")
    depths = sorted((d, s) for s, (c, d) in pus.codes.items())
    hist = {}
    for d, _ in depths:
        hist[d] = hist.get(d, 0) + 1
    print("  code length histogram:", ", ".join(f"{d}b:{n}" for d, n in sorted(hist.items())))
    kraft = sum(2 ** (24 - d) for d, _ in depths)
    print(f"  Kraft sum (2^24 window): {kraft} {'(exact)' if kraft == 1 << 24 else '(MISMATCH)'}")
    short = sorted(s for _, s in depths)[:12]
    printable = [s for s in range(256) if 32 <= s < 127 and s in pus.codes]
    print(f"  alphabet: {len(pus.codes)} symbols, {len(printable)} printable ASCII, "
          f"shortest {short}")
    if args.hdt:
        names = load_hdt(args.hdt)
        strings, offsets, used = pus.decode()
        print(f"  .hdt: {len(names)} names, .pus decoded {len(strings)} strings, "
              f"bits used {used}/{pus.bit_count}")
        if len(names) != len(strings):
            print(f"  NOTE name/string count differs: {len(names)} vs {len(strings)}")


def cmd_decode(args):
    pus = Pus(Path(args.src).read_bytes(), args.src)
    strings, offsets, used = pus.decode(args.limit)
    names = load_hdt(args.hdt) if args.hdt else []
    rows = _decode_pair(strings, names, args.encoding)
    print(f"# {pus.summary()}")
    print(f"# decoded {len(strings)} strings, {used}/{pus.bit_count} bits")
    if args.format == "tsv":
        print("name\tbit_offset\ttext")
        for i, (name, text, _) in enumerate(rows):
            print(f"{name or ''}\t{offsets[i]}\t{text!r}")
    elif args.format == "json":
        import json
        payload = [{"index": i, "name": r[0], "bit": offsets[i], "text": r[1]}
                   for i, r in enumerate(rows)]
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        width = max((len(r[0]) for r in rows if r[0]), default=0)
        for i, (name, text, raw) in enumerate(rows):
            if args.grep and args.grep.lower() not in (text + (name or "")).lower():
                continue
            if args.show_hex and any(c > 0x7E or c < 0x09 for c in raw):
                text = f"{text!r} [{raw.hex()}]"
            print(f"{(name or f'#{i}'):<{width}}  {text}")
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = Path(args.src).stem
        dst = out_dir / f"{stem}.txt"
        with dst.open("w", encoding="utf-8", newline="\n") as fh:
            for name, text, _ in rows:
                fh.write(f"{name or ''}\t{text}\n")
        print(f"# wrote {dst}")


def cmd_names(args):
    names = load_hdt(args.src)
    for i, n in enumerate(names):
        if args.grep and args.grep.lower() not in n.lower():
            continue
        print(f"{i:5d}  {n}")
    print(f"# {len(names)} names")


def cmd_hash(args):
    global _HASH_TABLE
    if _HASH_TABLE is None:
        _HASH_TABLE = load_hash_table(args.table)
    for name in args.names:
        print(f"{name}\t{name_hash(name):#010x}")


def load_hash_table(path):
    blob = Path(path).read_bytes()
    return list(struct.unpack_from(f"<{len(blob) // 4}I", blob, 0))


def _iter_blobs(path):
    """Yield (name, blob) for every .pus/.hdt below a file, dir, .ark or .viv."""
    path = Path(path)
    if path.is_file() and path.suffix.lower() in (".pus", ".hdt"):
        yield path.name, path.read_bytes()
        return
    if path.is_dir():
        for item in sorted(list(path.rglob("*.pus")) + list(path.rglob("*.hdt"))):
            yield str(item), item.read_bytes()
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if path.suffix.lower() == ".ark":
        from ark import Ark
        archive = Ark(path)
        pairs = ((e.name, archive.read(e)) for e in archive.entries)
    elif path.suffix.lower() == ".viv":
        from viv import Big4
        archive = Big4(path)
        pairs = ((e.name, archive.data[e.offset:e.end]) for e in archive.entries)
    else:
        raise PusError(f"{path}: not a .pus/.hdt file, directory, .ark or .viv archive")
    for name, blob in pairs:
        if name.lower().endswith((".pus", ".hdt")):
            yield name, blob


def cmd_verify(args):
    failed = pus_n = hdt_n = 0
    for source in args.sources:
        for name, blob in _iter_blobs(source):
            if name.lower().endswith(".hdt"):
                hdt_n += 1
                try:
                    names = parse_hdt(blob)
                except PusError as error:
                    print(f"FAIL {name}: {error}")
                    failed += 1
                    continue
                empty = sum(1 for n in names if not n)
                print(f"OK   {name}: {len(blob)} B, {len(names)} names"
                      + (f", {empty} empty" if empty else ""))
                continue
            pus_n += 1
            try:
                pus = Pus(blob, name)
            except (PusError, struct.error) as error:
                print(f"FAIL {name}: {error}")
                failed += 1
                continue
            problems = []
            if pus.skip_sum != 65025:
                problems.append(f"skip sum {pus.skip_sum} != 65025")
            if len(pus.codes) != 256:
                problems.append(f"{len(pus.codes)} leaves, expected 256")
            if 0 not in pus.codes:
                problems.append("no terminator symbol 0")
            try:
                strings, offsets, used = pus.decode()
            except PusError as error:
                problems.append(str(error))
                strings = []
                used = -1
            else:
                if used > pus.bit_count:
                    problems.append(f"consumed {used} > bit_count {pus.bit_count}")
            if problems:
                failed += 1
                print(f"FAIL {name}: " + "; ".join(problems))
            else:
                hi = sum(1 for s in strings if any(c > 0x7F for c in s))
                print(f"OK   {pus.summary()} strings={len(strings)} bits={used} "
                      f"high-byte={hi}")
    print(f"# {pus_n} .pus + {hdt_n} .hdt seen, {failed} failed")
    sys.exit(1 if failed else 0)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="See the module docstring for the format spec.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("info", help="header, tree and Kraft stats")
    s.add_argument("src")
    s.add_argument("--hdt", help="language.hdt to pair with the strings")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("decode", help="decode the string stream")
    s.add_argument("src")
    s.add_argument("--hdt", help="language.hdt with the string names")
    s.add_argument("--limit", type=int)
    s.add_argument("--grep")
    s.add_argument("--format", choices=("text", "tsv", "json"), default="text")
    s.add_argument("--encoding", default="cp1252")
    s.add_argument("--show-hex", action="store_true", help="hexdump non-ASCII strings")
    s.add_argument("--out", help="directory to write <lang>.txt into")
    s.set_defaults(func=cmd_decode)

    s = sub.add_parser("names", help="list language.hdt entries")
    s.add_argument("src")
    s.add_argument("--grep")
    s.set_defaults(func=cmd_names)

    s = sub.add_parser("hash", help="FUN_001075c0 name hash")
    s.add_argument("names", nargs="+")
    s.add_argument("--table", default="assets/pus/DAT_003d6c08.bin")
    s.set_defaults(func=cmd_hash)

    s = sub.add_parser("verify", help="parse+decode every .pus/.hdt in files, dirs, .ark, .viv")
    s.add_argument("sources", nargs="+")
    s.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    try:
        args.func(args)
    except (PusError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
