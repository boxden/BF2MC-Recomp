#!/usr/bin/env python3
"""Localisation (.loc) reader for BF2MC (EV-0101).

Two containers share the .loc extension; both hold UTF-16LE string tables.

UCOL — 12 of the 13 shipped files (LangSelect/LangSelectF/Ingame/LS*/subtitles)
-----------------------------------------------------------------------------
    +0x00  "UCOL"                FUN_001074f0 compares 0x4c4f4355
    +0x04  u32 payload_size      == file_size - 8 (12/12)
    +0x08  u32 count
    +0x0C  index: count x {u32 key, u32 offset}
    +12+8*count  string pool: NUL-terminated UTF-16LE, packed back to back, the
                 last one ends exactly at EOF

`offset` is absolute from the start of the loaded buffer = the start of the
file; FUN_00107530 returns `blob + offset`.  The index is sorted by key (the
loader binary-searches it); pool order follows insertion, so offsets are sorted
in the UI files and scattered in the RComms subtitle files.

Keys: FUN_000fd850 turns a 7-character message code into the u32 that
FUN_00107530 searches for:

    key = (c0 - 0x40) * 0x2000000 + (c1 - 0x40) * 0x100000
          + int(c2c3) * 0x800 + int(c4c5c6)

so "CP01000" = 0x07000800 and LangSelect key 0x02100001 = "AA00001".  That
formula reproduces every key of the 10 UI files (1618 rows each, 52 code
prefixes); the two RComms subtitle files keep opaque 32-bit ids instead
(1404/1420 of them fall outside the letter range) - they are looked up by id.

LOCH — Localisation\\Memcard.loc (2904 bytes)
--------------------------------------------
    chunk chain: {u32 magic, u32 chunk_len} with chunk_len counting from the
    magic, so the next chunk sits at chunk_start + chunk_len.  Memcard.loc is
    LOCH(0x14) + LOCI(0x80) + LOCL(0xac4) and the chain ends at EOF.

    LOCH body   u32 count + count x {u32 key, u32 absolute file offset}
                (count 1, key 1, offset 0x94 -> the LOCL chunk)
    LOCI body   u32 0x1c, u32 0, u32 1, then (len-20)/4 u32 words whose meaning
                is not measured yet - reported raw (OQ-17)
    LOCL body   u32 flags(0), u32 count, count x u32 offsets measured from the
                chunk's magic; strings are UTF-16LE with a padding NUL after the
                terminator, and the last one ends at the chunk end

    FUN_00028c60 ("Error in LoadMessageFile: file %s not found!") reads the
    whole file into FUN_000fc570(size, 0), FUN_00028de0 calls it with
    "Localisation\\Memcard.loc" and pulls strings through FUN_000fd850("CP01000").

Loader evidence (SP Default.xbe):
    FUN_001074f0  UCOL magic check + wrapper
    FUN_00107530  binary search: u32 key -> char16* (0 when absent)
    FUN_000fd850  7-char code -> key (guards on length == 7)
    FUN_000fdc70  Localisation\\{LangSelect,LangSelectF,Ingame,LSSpanish,LSDutch,
                  LSGerman,LSItalian,LSSwedish}.loc
    FUN_000fda90  Localisation\\RComms\\{Nato,China}\\subtitles.loc
    FUN_00028c60 / FUN_00028de0  Localisation\\Memcard.loc (LOCH)

Usage:
  python tools/scripts/loc.py info assets/localisation/localisation/LangSelect.loc
  python tools/scripts/loc.py get <src> --code CP01000
  python tools/scripts/loc.py dump <src> --filter Xbox
  python tools/scripts/loc.py verify game/Data5.viv game/8.viv game/bf2mc_mp/Data.ark
"""
import argparse
import struct
import sys
from pathlib import Path

UCOL = b"UCOL"
LOCH_TAGS = (b"LOCH", b"LOCI", b"LOCL")


class LocError(Exception):
    pass


def decode_key(key):
    """7-char message code for a UI .loc key, or None for an opaque id."""
    head, rem = divmod(key, 0x2000000)
    second, rem = divmod(rem, 0x100000)
    group, row = divmod(rem, 0x800)
    if 1 <= head <= 26 and 1 <= second <= 26 and group <= 99 and row <= 999:
        return f"{chr(0x40 + head)}{chr(0x40 + second)}{group:02d}{row:03d}"
    return None


def encode_key(code):
    if len(code) != 7 or not code[:2].isalpha() or not code[2:].isdigit():
        raise LocError(f"{code!r} is not a 7-char message code like CP01000")
    return ((ord(code[0]) - 0x40) * 0x2000000 + (ord(code[1]) - 0x40) * 0x100000
            + int(code[2:4]) * 0x800 + int(code[4:7]))


def _utf16_at(blob, offset):
    units = []
    while offset + 1 < len(blob):
        unit, = struct.unpack_from("<H", blob, offset)
        if unit == 0:
            return "".join(map(chr, units))
        units.append(unit)
        offset += 2
    raise LocError(f"unterminated UTF-16 string at {offset:#x}")


class Loc:
    """UCOL string table."""

    kind = "UCOL"

    def __init__(self, blob, name=""):
        self.blob = blob
        self.name = name
        if len(blob) < 12:
            raise LocError(f"{name}: {len(blob)} bytes, too small for UCOL")
        if blob[:4] != UCOL:
            raise LocError(f"{name}: magic {blob[:4]!r} != UCOL")
        self.payload_size, self.count = struct.unpack_from("<II", blob, 4)
        self.index_end = 12 + self.count * 8
        pairs = struct.unpack_from(f"<{self.count * 2}I", blob, 12) if self.count else ()
        self.keys = list(pairs[0::2])
        self.offsets = list(pairs[1::2])

    def string_at(self, offset):
        return _utf16_at(self.blob, offset)

    def problems(self):
        out = []
        if 8 + self.payload_size != len(self.blob):
            out.append(f"size field 8+{self.payload_size} != file {len(self.blob)}")
        if self.index_end > len(self.blob):
            out.append(f"index of {self.count} entries ends at {self.index_end:#x}, "
                       f"past EOF {len(self.blob):#x}")
            return out
        if self.offsets and min(self.offsets) != self.index_end:
            out.append(f"pool starts at {min(self.offsets):#x}, index ends at "
                       f"{self.index_end:#x}")
        if any(b < a for a, b in zip(self.keys, self.keys[1:])):
            out.append("keys are not non-decreasing (loader binary-searches them)")
        if len(set(self.offsets)) != len(self.offsets):
            out.append("duplicate offsets in the index")
        for key, offset in zip(self.keys, self.offsets):
            if not self.index_end <= offset < len(self.blob):
                out.append(f"key {key:#x} offset {offset:#x} outside the pool")
                break
            try:
                text = self.string_at(offset)
            except (LocError, UnicodeDecodeError) as error:
                out.append(f"key {key:#x} at {offset:#x}: {error}")
                break
            if offset + 2 * len(text) + 2 > len(self.blob):
                out.append(f"key {key:#x} at {offset:#x}: string runs past EOF")
                break
        return out

    def get(self, key):
        low, high = 0, len(self.keys) - 1
        while low <= high:
            mid = (low + high) // 2
            if self.keys[mid] == key:
                return self.string_at(self.offsets[mid])
            if self.keys[mid] < key:
                low = mid + 1
            else:
                high = mid - 1
        return None

    def entries(self):
        for key, offset in zip(self.keys, self.offsets):
            yield key, self.string_at(offset)

    def summary(self):
        coded = sum(1 for key in self.keys if decode_key(key))
        return (f"{self.name}: UCOL {self.count} entries, pool {self.index_end:#x}.."
                f"{len(self.blob):#x}, {coded}/{self.count} keys decode as 7-char codes")


class MessagePack:
    """LOCH chunk chain (Localisation\\Memcard.loc)."""

    kind = "LOCH"

    def __init__(self, blob, name=""):
        self.blob = blob
        self.name = name
        if len(blob) < 8 or blob[:4] != b"LOCH":
            raise LocError(f"{name}: magic {blob[:4]!r} != LOCH")
        self.chunks = []
        pos = 0
        while pos + 8 <= len(blob):
            tag, length = struct.unpack_from("<II", blob, pos)
            if length < 8 or pos + length > len(blob):
                raise LocError(f"{name}: chunk {tag!r} at {pos:#x} claims {length} bytes, "
                               f"only {len(blob) - pos} left")
            self.chunks.append((blob[pos:pos + 4].decode("latin1", "replace"), pos, length))
            pos += length
        if pos != len(blob):
            raise LocError(f"{name}: {len(blob) - pos} trailing bytes after the chunk chain")
        self.index = self._read_index()
        self.strings = self._read_strings()

    def _read_index(self):
        tag, start, length = self.chunks[0]
        count, = struct.unpack_from("<I", self.blob, start + 8)
        if length != 12 + 8 * count:
            raise LocError(f"{self.name}: LOCH length {length} != 12 + 8*{count}")
        pairs = struct.unpack_from(f"<{count * 2}I", self.blob, start + 12)
        return list(zip(pairs[0::2], pairs[1::2]))

    def _chunk(self, tag):
        for name, start, length in self.chunks:
            if name == tag:
                return start, length
        raise LocError(f"{self.name}: no {tag} chunk")

    def _read_strings(self):
        start, length = self._chunk("LOCL")
        flags, count = struct.unpack_from("<II", self.blob, start + 8)
        offs = list(struct.unpack_from(f"<{count}I", self.blob, start + 16))
        out = []
        for index, offset in enumerate(offs):
            end = start + (offs[index + 1] if index + 1 < count else length)
            position = start + offset
            if not start + 16 + 4 * count <= position < end <= start + length:
                raise LocError(f"{self.name}: LOCL offset {offset:#x} outside the pool")
            text = _utf16_at(self.blob, position)
            if position + 2 * len(text) + 2 > end:
                raise LocError(f"{self.name}: LOCL string {index} overruns its slot")
            out.append((index, text))
        return out

    def problems(self):
        out = []
        for key, offset in self.index:
            if not any(start == offset for _, start, _ in self.chunks):
                out.append(f"LOCH entry {key} points at {offset:#x}, not a chunk start")
        if self.chunks[1][0] != "LOCI":
            out.append(f"second chunk is {self.chunks[1][0]!r}, expected LOCI")
        if self.chunks[2][0] != "LOCL":
            out.append(f"third chunk is {self.chunks[2][0]!r}, expected LOCL")
        if len(self.chunks) != 3:
            out.append(f"{len(self.chunks)} chunks, expected LOCH+LOCI+LOCL")
        return out

    def get(self, key):
        return None

    def entries(self):
        return iter(self.strings)

    def summary(self):
        tags = "+".join(f"{tag}@{start:#x}({length})" for tag, start, length in self.chunks)
        return (f"{self.name}: LOCH {len(self.index)} index entries, "
                f"{len(self.strings)} strings, chunks {tags}")


def open_loc(blob, name=""):
    if blob[:4] == UCOL:
        return Loc(blob, name)
    if blob[:4] == b"LOCH":
        return MessagePack(blob, name)
    raise LocError(f"{name}: magic {blob[:4]!r} is neither UCOL nor LOCH")


def cmd_info(args):
    loc = _load(args.source)
    print(loc.summary())
    print(f"  file size   {len(loc.blob)}")
    if isinstance(loc, Loc):
        coded = [decode_key(k) for k in loc.keys[:5]]
        print(f"  payload_size {loc.payload_size}  count {loc.count}  index "
              f"{12:#x}..{loc.index_end:#x}")
        print(f"  first keys   {[hex(k) for k in loc.keys[:5]]} -> {coded}")
        prefixes = {decode_key(k)[:2] for k in loc.keys if decode_key(k)}
        print(f"  code prefix  {len(prefixes)} two-letter groups")
    else:
        body = loc.blob[loc._chunk('LOCI')[0] + 8:loc._chunk('LOCI')[0] + loc._chunk('LOCI')[1]]
        words = struct.unpack_from(f"<{len(body) // 4}I", body, 0)
        print(f"  LOCH index   {list(loc.index)}")
        print(f"  LOCI words   {[hex(w) for w in words[:6]]} ... ({len(words)} u32, "
              f"semantics = OQ-17)")
        for index, text in loc.strings[:5]:
            print(f"    [{index}] {text!r}")
    problems = loc.problems()
    if problems:
        print("  PROBLEMS:")
        for problem in problems:
            print("    -", problem)
        return 1
    print("  structure   OK (offsets, ordering and UTF-16 pool all consistent)")
    return 0


def cmd_get(args):
    loc = _load(args.source)
    key = args.key if args.key is not None else (
        encode_key(args.code) if args.code else None)
    if key is None:
        needle = args.text.lower()
        hits = [(k, t) for k, t in loc.entries() if needle in t.lower()]
        for k, text in hits[:args.limit]:
            code = decode_key(k) if isinstance(k, int) else ""
            print(f"{k:#010x}  {code or '-':8s} {text}")
        if len(hits) > args.limit:
            print(f"  ... {len(hits) - args.limit} more")
        return 0
    value = loc.get(key)
    if value is None:
        print(f"key {key:#x} not present")
        return 1
    print(f"{key:#010x}  {decode_key(key) or '-':8s} {value}")
    return 0


def cmd_dump(args):
    loc = _load(args.source)
    written = 0
    for key, text in loc.entries():
        if args.filter and args.filter.lower() not in text.lower():
            continue
        code = decode_key(key) if isinstance(key, int) else ""
        print(f"{key:#010x}\t{code or '-'}\t{text}")
        written += 1
        if args.limit and written >= args.limit:
            break
    return 0


def _iter_blobs(path, entry=None):
    path = Path(path)
    if path.is_file() and path.suffix.lower() == ".loc":
        yield path.name, path.read_bytes()
        return
    if path.is_dir():
        for item in sorted(path.rglob("*.loc")):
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
        raise LocError(f"{path}: not a .loc file, directory, .ark or .viv archive")
    for name, blob in pairs:
        if not name.lower().endswith(".loc"):
            continue
        if entry and entry.lower() not in name.lower().replace("\\", "/"):
            continue
        yield name, blob


def _load(source):
    path = Path(source)
    if path.suffix.lower() in (".ark", ".viv") or path.is_dir():
        for name, blob in _iter_blobs(path):
            return open_loc(blob, name)
        raise LocError(f"{source}: no .loc entry")
    return open_loc(path.read_bytes(), path.name)


def cmd_verify(args):
    failed = total = entries = 0
    for source in args.sources:
        for name, blob in _iter_blobs(source, args.entry):
            total += 1
            try:
                loc = open_loc(blob, name)
                problems = loc.problems()
            except (LocError, struct.error) as error:
                print(f"FAIL {name}: {error}")
                failed += 1
                continue
            entries += loc.count if isinstance(loc, Loc) else len(loc.strings)
            if problems:
                failed += 1
                print(f"FAIL {name}: " + "; ".join(problems[:4]))
            else:
                print(f"OK   {loc.summary()}")
    state = "PASS" if failed == 0 else "FAIL"
    print(f"{state}: {total - failed}/{total} .loc files, {entries} strings resolved")
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    info = sub.add_parser("info", help="header, index and consistency report")
    info.add_argument("source")
    get = sub.add_parser("get", help="resolve a key/code or search the text")
    get.add_argument("source")
    get.add_argument("--key", type=lambda x: int(x, 0))
    get.add_argument("--code", help="7-char message code, e.g. CP01000")
    get.add_argument("--text", default="")
    get.add_argument("--limit", type=int, default=40)
    dump = sub.add_parser("dump", help="key<TAB>code<TAB>string list")
    dump.add_argument("source")
    dump.add_argument("--filter")
    dump.add_argument("--limit", type=int, default=0)
    verify = sub.add_parser("verify", help="walk files/archives and check every entry")
    verify.add_argument("sources", nargs="+")
    verify.add_argument("--entry", help="archive entry name substring")
    args = parser.parse_args(argv)
    handlers = {"info": cmd_info, "get": cmd_get, "dump": cmd_dump,
                "verify": cmd_verify}
    try:
        return handlers[args.command](args)
    except (LocError, struct.error, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
