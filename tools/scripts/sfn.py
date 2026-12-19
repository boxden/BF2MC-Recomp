#!/usr/bin/env python3
"""GameFont (.sfn) reader for BF2MC (EV-0102).

Corpus: 7 files, all in `game/Data4.viv` under `border\\Menus\\Textures\\EAFont\\`:
Copper20 (162 glyphs, 16 B, atlas 256x128), Copper32 (37, 12 B, 128x128),
Japan16 (1388, 16 B, 1024x512), Japan20 (70, 12 B, 256x128), Univer14 (158, 12 B,
128x128), Univer18 (158, 12 B, 256x128), Univer24 (162, 16 B, 256x128).
Verified byte-for-byte on 7/7, 2135 glyph records.

Container
---------
    +0x00   ASCII  "GameFont <Name>" + spaces + 0d 0a      line_end = 0x14 or 0x20
    +line_end  u32 block_size      == file_size - (line_end + 4)   (7/7)
    +line_end+4  "FntS"            46 6e 74 53
    +line_end+8  u32 field_8       low u16 = field_0x12 + 0x120 (7/7), high u16 in {1,2,0x20}
    +line_end+12 u16 field_0xc      0x19e in 6/7, 0x19f in Japan16
    +line_end+14 payload            (called P below; all offsets in the table are P-relative)

Payload header (P-relative)
---------------------------
    +0x00  u16 glyph_count          records fill the table exactly (7/7)
    +0x02  u16 field_02             8 (Copper20, Univer24) or 9
    +0x04  u16 record_size - 3      13 -> 16-byte records, 9 -> 12-byte records (7/7)
    +0x06  u16 0
    +0x08  u16 field_08             0x30d..0x917, unidentified
    +0x0a  u16 0x80                 constant 128 in 7/7
    +0x0e  u16 tail_start           == 0x76 + count*record_size + 0xa in the 6 files that have
                                    a tail; 0 in Japan20, whose tail is empty
    +0x10  u16 0
    +0x12  u16 field_12             > payload size, see field_8 note
    +0x14  u16 0
    +0x16  u16 0xffff               sentinel pair
    +0x18  u16 0xffff
    +0x1a  u16 nominal height        20/32/16/20/14/16/20.  Not a hard bound: U+007C is one
                                     pixel taller in Copper20/Japan16/Univer14/18/24, and
                                     Univer18/Univer24 report 16/20 for sizes 18/24.
    +0x1c  u32 0
    +0x20  u32 0
    +0x24  u16 0x3f80, +0x26 u16 = field_12 - 0x20   (7/7)
    +0x28  u16 0,  +0x2a u16 0x7f
    +0x2c  u32 0
    +0x2e..+0x39  four little-endian floats (byte-packed, so they sit on odd offsets):
                  1.0, 1.0, 1/atlas_width, 1/atlas_height.  atlas_width/height are exact
                  powers of two and equal next_pow2 of the biggest glyph extent
                  max(x+w)/max(y+h) in 7/7: Copper20 256x128, Copper32 128x128,
                  Japan16 1024x512, Japan20 256x128, Univer14 128x128, Univer18 256x128,
                  Univer24 256x128.
    +0x3e  u32 1 in 7/7 (its low half is what reads as the u16 0x0001 at +0x3e)
    +0x40..+0x6f             zero in 7/7
    +0x70  u32 0, +0x74 u16 0 - the glyph table starts at P+0x76

Glyph record (strictly ascending codepoints, first = U+0020 except Japan20 which
begins at U+4E01 and holds 70 CJK glyphs only)
----------------------------------------------
    +0x0  u16 codepoint
    +0x2  u8  bitmap width          0 for U+0020 (the only zero-width glyph, together with h=0)
    +0x3  u8  bitmap height
    +0x4  u16 atlas x               into the sibling XETQ atlas EAFont/<Name>.sux
    +0x6  u16 atlas y               (DXT5, 1 mip, pitch = width; dims match the header
                                    floats on 7/7)
    +0x8  u8  advance               only in the 12-byte record; always 0 in the 16-byte one
    +0x9  i8  x bearing             FUN_001bb5b0: pen_x -= (char)(rec + 9) * scale
    +0xa  i8  y offset              -19..2 across the corpus
    +0xb  u8  flags                 observed 0,2,3,4,5,12,13,14,16,24,30 -> a 0x1f bitmask
    +0xc  u16 kern group index      16-byte only: index of the first tail entry of this
                                    glyph's kerning group, 0 when the glyph has no group
                                    (or owns the group that starts at index 0)
    +0xe  u16 advance               16-byte only; FUN_001ba740 reads the advance at rec + 0xe

Tail = kerning group table (starts right after the last record)
---------------------------------------------------------------
    +0x0  u16 entry_count   +0x2  u16 0, then entry_count x 4 bytes of
    { u8 zero, u8 zero, u8 zero, u8 group_letter }.  The consecutive entries of one group
    share their letter byte and the runs are, in file order:
        Copper20/Copper32 (32): A F L P R T V W Y
        Japan16          (75): F L P T V W Y r v w y
        Univer14/18/24  (106): F L P T V W Y r v w y
        Japan20          (0): no tail, payload ends on the last record
    Checked on all three 16-byte-record files: every non-zero record+0xc points at the first
    entry of a run and that entry's letter equals the record's own codepoint (18/18 hits).
    The per-family tables are byte-identical between sizes, so the grouping is size
    independent.  The three leading zero bytes would be where the partner glyph and the
    pair amount live; they are zero in every entry of every file, so no kerning values are
    actually populated in this corpus - OQ-19.

Loader evidence (SP Default.xbe)
--------------------------------
    FUN_00030f10  picks Border/Menus/Textures/EAFont/Japan16.sfn when *(DAT_004389b4+0x1c)==9,
                  otherwise Univer24.sfn + Copper20.sfn; strings at 0x003ca508/0x003ca534/
                  0x003ca560, xrefs 0x00030fba and 0x00030ff9
    "EAFont/%s.tga" at 0x003f0cfc   a TGA path exists, but no .tga entry occurs in any
                  Data*.viv or 8.viv; the atlas actually shipped next to each .sfn is the
                  sibling EAFont/<Name>.sux (XETQ, DXT5, 1 mip, pitch = width)
    "GameFont" at 0x003f0cf0       RTTI/type name (FUN_00018410, FUN_0002b7de0 registration)
    FUN_001ba350  glyph lookup: index = codepoint - 0x20 (clamped), table = *(u32*)(font+0x14)
                  + font, record size = 12 or 16 selected by bit 0x40000 of *(u32*)(font+0xc),
                  bounds from *(u16*)(font+0xa)
    FUN_001ba740  next glyph of a UTF-16 run: advance = *(u16*)(record + 0xe), handles
                  \\n (0x0a), \\r\\n (0x0d), escape codes (table at 0x0042f7a0, 12-byte rows)
    FUN_001bb5b0  word wrap / line layout, scale = *(float*)(font+0x38), line height =
                  (float)*(int*)(font+0x24) * *(float*)(font+0x3c)
    FUN_001bb240  emits the glyphs of one line from the run buffer built by FUN_001bb5b0
                  (6-byte nodes: `u8 len @+2`, `u8 last @+3`, `u16 advance @+4`); the
                  advance is taken from that buffer, and nothing in the measured path
                  (FUN_001ba350/001ba740/001bb5b0/001bb240) reads record +0xc or the tail -
                  consistent with the all-zero pair bytes in the files
    FUN_001ba4a0  font slots: array at DAT_004622b0, 0x114 bytes per font, count DAT_00462300
    NOTE: the byte sequence "FntS" does not occur anywhere in Default.xbe, so the tag is not
    validated by the game; the reader is offset-driven (RTTI-serialized "GameFont" object).

Usage:
  python tools/scripts/sfn.py info game/Data4.viv
  python tools/scripts/sfn.py glyphs game/Data4.viv --char A
  python tools/scripts/sfn.py dump game/Data4.viv --filter 0x20..
  python tools/scripts/sfn.py verify game/Data4.viv
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"FntS"
HEADER_TAG = b"GameFont "
TABLE_OFF = 0x76
RECORD_SIZES = (12, 16)


def _is_pow2(value):
    return value > 0 and value & (value - 1) == 0


def _next_pow2(value):
    out = 1
    while out < value:
        out *= 2
    return out


class SfnError(Exception):
    pass


class Glyph:
    __slots__ = ("cp", "w", "h", "x", "y", "bearing", "yoff", "flags", "kern", "advance")

    def __init__(self, cp, w, h, x, y, bearing, yoff, flags, kern, advance):
        self.cp = cp
        self.w = w
        self.h = h
        self.x = x
        self.y = y
        self.bearing = bearing
        self.yoff = yoff
        self.flags = flags
        self.kern = kern
        self.advance = advance

    def as_row(self):
        return (f"{self.cp:#06x} {chr(self.cp) if 0x20 <= self.cp < 0x7f else '?':>3} "
                f"w={self.w:<3} h={self.h:<3} x={self.x:<5} y={self.y:<5} "
                f"adv={self.advance:<3} xb={self.bearing:<3} yo={self.yoff:<4} "
                f"fl={self.flags} kern={self.kern if self.kern is not None else '-'}")


class Sfn:
    def __init__(self, blob, name=""):
        self.blob = blob
        self.name = name
        if len(blob) < 0x20:
            raise SfnError(f"{name}: {len(blob)} bytes, too small for a .sfn")
        if not blob.startswith(HEADER_TAG):
            raise SfnError(f"{name}: line does not start with {HEADER_TAG!r}")
        end = blob.find(b"\r\n")
        if end < 0 or end > 0x40:
            raise SfnError(f"{name}: no 0d 0a terminated class line in the first 0x40 bytes")
        self.line = blob[:end].decode("latin1")
        self.font_name = blob[len(HEADER_TAG):end].decode("latin1").strip()
        self.line_end = end + 2
        self.block_size = struct.unpack_from("<I", blob, self.line_end)[0]
        tag_at = self.line_end + 4
        if blob[tag_at:tag_at + 4] != MAGIC:
            raise SfnError(f"{name}: tag at {tag_at:#x} is {blob[tag_at:tag_at + 4]!r}, "
                           f"expected {MAGIC!r}")
        self.field_8 = struct.unpack_from("<I", blob, tag_at + 4)[0]
        self.field_0c = struct.unpack_from("<H", blob, tag_at + 8)[0]
        self.pos = tag_at + 10
        self.p = blob[self.pos:]
        if len(self.p) < TABLE_OFF:
            raise SfnError(f"{name}: payload {len(self.p)} bytes, shorter than the table base")
        self.count = struct.unpack_from("<H", self.p, 0)[0]
        self.field_02 = struct.unpack_from("<H", self.p, 2)[0]
        self.field_04 = struct.unpack_from("<H", self.p, 4)[0]
        self.record_size = self.field_04 + 3
        self.field_08 = struct.unpack_from("<H", self.p, 8)[0]
        self.field_0a = struct.unpack_from("<H", self.p, 0xa)[0]
        self.tail_start = struct.unpack_from("<H", self.p, 0xe)[0]
        self.field_12 = struct.unpack_from("<H", self.p, 0x12)[0]
        self.field_26 = struct.unpack_from("<H", self.p, 0x26)[0]
        self.height = struct.unpack_from("<H", self.p, 0x1a)[0]
        self.floats = struct.unpack_from("<4f", self.p, 0x2e)
        self.atlas_size = tuple(int(round(1.0 / v)) if v > 0 else 0 for v in self.floats[2:])
        self.glyphs = self._read_glyphs() if self.record_size in RECORD_SIZES else []
        self.tail = self._read_tail()

    def _read_glyphs(self):
        out = []
        size = self.record_size
        for i in range(self.count):
            off = TABLE_OFF + i * size
            if off + size > len(self.p):
                break
            cp, w, h = struct.unpack_from("<HBB", self.p, off)
            x, y = struct.unpack_from("<HH", self.p, off + 4)
            bearing = struct.unpack_from("<b", self.p, off + 9)[0]
            yoff = struct.unpack_from("<b", self.p, off + 10)[0]
            flags = self.p[off + 11]
            if size == 16:
                kern = struct.unpack_from("<H", self.p, off + 12)[0]
                advance = struct.unpack_from("<H", self.p, off + 14)[0]
            else:
                kern = None
                advance = self.p[off + 8]
            out.append(Glyph(cp, w, h, x, y, bearing, yoff, flags, kern, advance))
        return out

    def _read_tail(self):
        self.table_end = TABLE_OFF + self.count * self.record_size
        self.groups = []
        if self.record_size not in RECORD_SIZES or self.table_end + 4 > len(self.p):
            return []
        entries = struct.unpack_from("<H", self.p, self.table_end)[0]
        for i in range(entries):
            at = self.table_end + 4 + i * 4
            if at + 4 > len(self.p):
                break
            raw = self.p[at:at + 4]
            self.groups.append((raw[:3], raw[3]))
        return [letter for _zeros, letter in self.groups]

    def problems(self):
        out = []
        if self.line_end + 4 + self.block_size != len(self.blob):
            out.append(f"block_size {self.line_end}+4+{self.block_size} != file {len(self.blob)}")
        if self.record_size not in RECORD_SIZES:
            out.append(f"record size field {self.field_04} -> {self.record_size}, "
                       f"expected 12 or 16")
            return out
        table_end = TABLE_OFF + self.count * self.record_size
        if table_end > len(self.p):
            out.append(f"table of {self.count} x {self.record_size} ends at {table_end:#x}, "
                       f"payload is {len(self.p):#x}")
        if self.tail_start and self.tail_start != table_end + 0xa:
            out.append(f"tail_start field {self.tail_start:#x} != table end +0xa "
                       f"({table_end + 0xa:#x})")
        if len(self.glyphs) != self.count:
            out.append(f"{len(self.glyphs)} of {self.count} records decoded")
        field_count = (struct.unpack_from("<H", self.p, table_end)[0]
                       if table_end + 4 <= len(self.p) else 0)
        if len(self.groups) != field_count:
            out.append(f"tail count field {field_count} != {len(self.groups)} entries read")
        runs = {}
        for i, letter in enumerate(self.tail):
            if letter not in runs:
                runs[letter] = i
        prev = -1
        for g in self.glyphs:
            if g.cp <= prev:
                out.append(f"codepoints not strictly ascending at {g.cp:#x}")
                break
            prev = g.cp
            if (g.w == 0) != (g.h == 0):
                out.append(f"glyph {g.cp:#x} has width {g.w} but height {g.h}")
                break
            if g.kern:
                if g.kern >= len(self.tail):
                    out.append(f"glyph {g.cp:#x} kern index {g.kern} is past the "
                               f"{len(self.tail)} tail entries")
                elif runs.get(self.tail[g.kern]) != g.kern:
                    out.append(f"glyph {g.cp:#x} kern index {g.kern} is not the start of "
                               f"its group")
                elif self.tail[g.kern] != g.cp:
                    out.append(f"glyph {g.cp:#x} kern group {g.kern} is tagged "
                               f"{chr(self.tail[g.kern])!r}")
        for zeros, _letter in self.groups:
            if zeros != b"\0\0\0":
                out.append(f"tail entry carries data in the zero bytes: {zeros.hex()}")
                break
        if self.glyphs:
            extent_x = max(g.x + g.w for g in self.glyphs)
            extent_y = max(g.y + g.h for g in self.glyphs)
            for axis, (size, extent) in enumerate((
                    (self.atlas_size[0], extent_x), (self.atlas_size[1], extent_y))):
                if not _is_pow2(size):
                    out.append(f"atlas {('width', 'height')[axis]} field {self.floats[2 + axis]:#g} "
                               f"is not 1/2^n")
                elif _next_pow2(extent) != size:
                    out.append(f"atlas {('width', 'height')[axis]} {size} != next power of two "
                               f"of glyph extent {extent}")
        if self.field_8 & 0xffff != self.field_12 + 0x120:
            out.append(f"field_8 low half {self.field_8 & 0xffff:#x} != field_12 "
                       f"{self.field_12:#x} + 0x120")
        if self.field_26 != self.field_12 - 0x20:
            out.append(f"field_26 {self.field_26:#x} != field_12 {self.field_12:#x} - 0x20")
        if self.field_0a != 0x80:
            out.append(f"field_0a {self.field_0a:#x} != 0x80")
        expect_tail = len(self.p) - table_end
        if expect_tail >= 4 and struct.unpack_from("<H", self.p, table_end)[0] * 4 + 4 != expect_tail:
            out.append(f"tail is {expect_tail} bytes, count field implies "
                       f"{struct.unpack_from('<H', self.p, table_end)[0] * 4 + 4}")
        return out

    def summary(self):
        letters = "".join(chr(v) for v in dict.fromkeys(self.tail))
        return (f"{self.font_name}: {self.count} glyphs, record {self.record_size} B, "
                f"nominal height {self.height}, atlas {self.atlas_size[0]}x{self.atlas_size[1]}, "
                f"tail {len(self.tail)} group entries [{letters}]")


def _iter_blobs(path):
    path = Path(path)
    if path.is_file() and path.suffix.lower() == ".sfn":
        yield path.name, path.read_bytes()
        return
    if path.is_dir():
        for item in sorted(path.rglob("*.sfn")):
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
        raise SfnError(f"{path}: not a .sfn file, directory, .ark or .viv archive")
    for name, blob in pairs:
        if name.lower().endswith(".sfn"):
            yield name, blob


def _load(source):
    path = Path(source)
    if path.suffix.lower() in (".ark", ".viv") or path.is_dir():
        for name, blob in _iter_blobs(path):
            return Sfn(blob, name)
        raise SfnError(f"{source}: no .sfn entry")
    return Sfn(Path(source).read_bytes(), Path(source).name)


def cmd_info(args):
    sfn = _load(args.source)
    print(sfn.name)
    print(f"  class line    {sfn.line!r}  (0d0a at {sfn.line_end - 2:#x})")
    print(f"  file size     {len(sfn.blob)}")
    print(f"  block         tag 'FntS' at {sfn.line_end + 4:#x}, size {sfn.block_size}, "
          f"payload from {sfn.pos:#x}")
    print("  header        " + " ".join(
        f"{off:02x}:{struct.unpack_from('<H', sfn.p, off)[0]:#x}"
        for off in (0, 2, 4, 8, 0xa, 0xe, 0x12, 0x1a, 0x24, 0x26, 0x2a)))
    print("  floats        payload+0x2e: " + " ".join(f"{v:g}" for v in sfn.floats) +
          f"  -> atlas {sfn.atlas_size[0]}x{sfn.atlas_size[1]}")
    print(f"  records       {sfn.count} x {sfn.record_size} B at payload+{TABLE_OFF:#x}, "
          f"codepoints {sfn.glyphs[0].cp:#x}..{sfn.glyphs[-1].cp:#x}")
    print(f"  tail          {len(sfn.tail)} x 4 B at payload+{TABLE_OFF + sfn.count * sfn.record_size:#x}")
    if sfn.record_size == 16:
        owned = [(chr(g.cp), g.kern) for g in sfn.glyphs if g.kern]
        print(f"  kern groups   {len(owned)} glyphs point into the tail: " +
              " ".join(f"{c}@{i}" for c, i in owned))
    problems = sfn.problems()
    if problems:
        print("  PROBLEMS:")
        for problem in problems:
            print("    -", problem)
        return 1
    print("  structure     OK (block size, record stride, table/tail arithmetic)")
    return 0


def cmd_glyphs(args):
    sfn = _load(args.source)
    shown = 0
    for g in sfn.glyphs:
        if args.cp is not None and g.cp != args.cp:
            continue
        if args.char and chr(g.cp) != args.char:
            continue
        print(g.as_row())
        shown += 1
        if args.limit and shown >= args.limit:
            break
    if not shown:
        print("no glyph matched")
        return 1
    return 0


def cmd_dump(args):
    sfn = _load(args.source)
    print(sfn.as_row_header() if hasattr(sfn, "as_row_header") else "# " + sfn.summary())
    for g in sfn.glyphs:
        print(g.as_row())
    runs = []
    for letter in sfn.tail:
        if not runs or runs[-1][0] != letter:
            runs.append([letter, 0])
        runs[-1][1] += 1
    print("# tail groups: " + " ".join(f"{chr(c)}x{n}" for c, n in runs))
    return 0


def cmd_verify(args):
    failed = total = glyphs = 0
    for source in args.sources:
        for name, blob in _iter_blobs(source):
            total += 1
            try:
                sfn = Sfn(blob, name)
            except (SfnError, struct.error) as error:
                print(f"FAIL {name}: {error}")
                failed += 1
                continue
            problems = sfn.problems()
            glyphs += len(sfn.glyphs)
            if problems:
                failed += 1
                print(f"FAIL {name}: " + "; ".join(problems[:4]))
            else:
                print(f"OK   {name}: {sfn.summary()}, "
                      f"table {TABLE_OFF:#x}..{TABLE_OFF + sfn.count * sfn.record_size:#x}")
    print(f"{'PASS' if failed == 0 else 'FAIL'}: {total - failed}/{total} .sfn files, "
          f"{glyphs} glyph records")
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    info = sub.add_parser("info", help="container, header and consistency report")
    info.add_argument("source")
    glyphs = sub.add_parser("glyphs", help="glyph metric rows")
    glyphs.add_argument("source")
    glyphs.add_argument("--cp", type=lambda x: int(x, 0))
    glyphs.add_argument("--char")
    glyphs.add_argument("--limit", type=int, default=0)
    dump = sub.add_parser("dump", help="every record plus the tail table")
    dump.add_argument("source")
    verify = sub.add_parser("verify", help="walk files/archives and check every file")
    verify.add_argument("sources", nargs="+")
    args = parser.parse_args(argv)
    handlers = {"info": cmd_info, "glyphs": cmd_glyphs, "dump": cmd_dump,
                "verify": cmd_verify}
    try:
        return handlers[args.command](args)
    except (SfnError, struct.error, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
