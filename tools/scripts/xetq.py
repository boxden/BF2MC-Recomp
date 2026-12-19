#!/usr/bin/env python3
"""XETQ (.sux) texture reader/decoder for BF2MC.

Format (verified on all 1,340 XETQ blobs in the shipped archives; EV-0088):

    +0x00  char[4]  "XETQ"
    +0x04  u32 LE   (width << 16) | version          version = 1 (BIG4/VIV) or 2 (ARK)
    +0x08  u32 LE   (pitch << 16)                    pitch = bytes per stored row
    +0x0C  u32 LE   (height << 16)
    +0x10  u32 LE   (levels << 16)                   1..7, largest mip first
    +0x14  u32 LE   (format << 16)                   see FORMATS below
    +0x18  u32 LE   flags                            observed: 0, 0x10000, 0x2000000,
                                                     0x2010000, 0x2050000, 0x3010000
    +0x1C  u32 LE   flag (0/1), always equal to +0x20
    +0x20  u32 LE   flag (0/1), always equal to +0x1C
    +0x24           payload (version 1)
    +0x25           one extra byte (version 2, values 0/1/2), then payload

    payload = concatenated mip levels, largest first:
        level i is max(1, width >> i) x max(1, height >> i)
        size  = level_pixels * bits_per_pixel / 8, rounded up to whole DXT blocks
    The stored dimensions come from width and height; pitch only records the row
    stride (pitch == width * bpp / 8 for every file).

FORMATS (format id -> NV2A surface format, confirmed by decoding):
    3   SZ_Y8      8 bpp, z-order swizzled, single channel (luminance)
    7   DXT1       4 bpp, linear, 8-byte blocks
    9   DXT5       8 bpp, linear, 16-byte blocks
    10  SZ_A8Y8    16 bpp, z-order swizzled, byte 0 = luminance, byte 1 = alpha

Swizzled formats are Morton/z-order permuted per mip: the byte at linear
(x, y) lives at offset ox|oy where the x and y bits are interleaved (x gets the
lowest bit). DXT levels are stored linearly, block row by block row.

Usage:
  python tools/scripts/xetq.py info game/Data.viv border\\Menus\\Textures\\Hud.sux
  python tools/scripts/xetq.py info game/Data4.viv Hud.sux
  python tools/scripts/xetq.py extract game/Data.viv Hud.sux assets/xetq_out
  python tools/scripts/xetq.py extract game/bf2mc_mp/Data.ark Flags.sux assets/xetq_out --mip 1
  python tools/scripts/xetq.py verify game/*.viv game/bf2mc_mp/Data.ark
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"XETQ"
HEADER_SIZE = 0x24

FORMATS = {
    3: ("SZ_Y8", 8, True, "y8"),
    7: ("DXT1", 4, False, "dxt1"),
    9: ("DXT5", 8, False, "dxt5"),
    10: ("SZ_A8Y8", 16, True, "a8y8"),
}


class XetqError(Exception):
    pass


def _swizzle_masks(width, height):
    x = 0
    y = 0
    bit = 1
    mask_bit = 1
    while True:
        done = True
        if bit < width:
            x |= mask_bit
            mask_bit <<= 1
            done = False
        if bit < height:
            y |= mask_bit
            mask_bit <<= 1
            done = False
        bit <<= 1
        if done:
            return x, y


def deswizzle(source, width, height, bpp):
    """Reorder a Morton/z-order surface into linear rows (x bits are lowest)."""
    mask_x, mask_y = _swizzle_masks(width, height)
    out = bytearray(width * height * bpp)
    off_y = 0
    for y in range(height):
        off_x = 0
        dst = y * width * bpp
        for x in range(width):
            src = (off_y + off_x) * bpp
            out[dst:dst + bpp] = source[src:src + bpp]
            dst += bpp
            off_x = (off_x - mask_x) & mask_x
        off_y = (off_y - mask_y) & mask_y
    return bytes(out)


def mip_size(width, height, levels):
    """(w, h, bytes) per mip level for a format-independent pixel size."""
    out = []
    for i in range(levels):
        w = max(1, width >> i)
        h = max(1, height >> i)
        out.append((w, h))
    return out


def level_bytes(kind, width, height):
    if kind == "dxt1":
        return ((width + 3) // 4) * ((height + 3) // 4) * 8
    if kind == "dxt5":
        return ((width + 3) // 4) * ((height + 3) // 4) * 16
    if kind == "y8":
        return width * height
    if kind == "a8y8":
        return width * height * 2
    raise XetqError(f"unknown kind {kind}")


class Xetq:
    def __init__(self, blob, name="<memory>"):
        if len(blob) < HEADER_SIZE:
            raise XetqError(f"{name}: truncated header ({len(blob)} bytes)")
        if blob[:4] != MAGIC:
            raise XetqError(f"{name}: not an XETQ texture (magic {blob[:4]!r})")
        self.name = name
        self.blob = blob
        fields = struct.unpack_from("<8I", blob, 4)
        self.version = fields[0] & 0xFFFF
        self.width = fields[0] >> 16
        self.pitch = fields[1] >> 16
        self.height = fields[2] >> 16
        self.levels = fields[3] >> 16
        self.format_id = fields[4] >> 16
        self.flags = fields[5]
        self.flag_a = fields[6]
        self.flag_b = fields[7]
        if self.version not in (1, 2):
            raise XetqError(f"{name}: unknown version {self.version}")
        self.payload_offset = 0x23 + self.version
        self.variant_byte = blob[HEADER_SIZE] if self.version == 2 else None
        if self.format_id not in FORMATS:
            raise XetqError(f"{name}: unknown format id {self.format_id}")
        self.format_name, self.bits_per_pixel, self.swizzled, self.kind = FORMATS[self.format_id]
        if self.width == 0 or self.height == 0:
            raise XetqError(f"{name}: zero dimension {self.width}x{self.height}")
        if self.levels == 0:
            raise XetqError(f"{name}: zero mip levels")
        self.mips = []
        offset = self.payload_offset
        for index, (w, h) in enumerate(mip_size(self.width, self.height, self.levels)):
            size = level_bytes(self.kind, w, h)
            end = offset + size
            if end > len(blob):
                raise XetqError(
                    f"{name}: mip {index} ends at {end:#x} past file end {len(blob):#x}")
            self.mips.append((w, h, offset, size))
            offset = end
        self.expected_size = offset

    def problems(self):
        out = []
        if self.version == 2 and self.variant_byte not in (0, 1, 2):
            out.append(f"unexpected version-2 byte {self.variant_byte}")
        if self.pitch != self.width * self.bits_per_pixel // 8:
            out.append(f"pitch {self.pitch} != width*bpp/8 "
                       f"{self.width * self.bits_per_pixel // 8}")
        if self.flag_a != self.flag_b:
            out.append(f"flags +0x1C ({self.flag_a}) and +0x20 ({self.flag_b}) differ")
        if self.expected_size != len(self.blob):
            out.append(f"payload ends at {self.expected_size:#x}, file is {len(self.blob):#x}")
        if self.levels > 16:
            out.append(f"implausible mip count {self.levels}")
        for index, (w, h, _o, _s) in enumerate(self.mips):
            expect_w = max(1, self.width >> index)
            expect_h = max(1, self.height >> index)
            if (w, h) != (expect_w, expect_h):
                out.append(f"mip {index} is {w}x{h}, expected {expect_w}x{expect_h}")
        return out

    def linear_level(self, index):
        """Return linear RGBA8 bytes for one mip level."""
        w, h, offset, size = self.mips[index]
        data = self.blob[offset:offset + size]
        if self.kind in ("y8", "a8y8"):
            if self.swizzled:
                data = deswizzle(data, w, h, 1 if self.kind == "y8" else 2)
            return _rgba_from_linear(data, w, h, self.kind)
        if self.kind in ("dxt1", "dxt5"):
            return _decode_dxt(data, w, h, self.kind == "dxt5")
        raise XetqError(f"{self.name}: unsupported kind {self.kind}")


def _rgba_from_linear(data, width, height, kind):
    out = bytearray(width * height * 4)
    if kind == "y8":
        for i in range(width * height):
            value = data[i]
            out[i * 4:i * 4 + 4] = bytes((value, value, value, 255))
    else:
        for i in range(width * height):
            lum = data[i * 2]
            alpha = data[i * 2 + 1]
            out[i * 4:i * 4 + 4] = bytes((lum, lum, lum, alpha))
    return bytes(out)


def _rgb565(value):
    r = (value >> 11) & 0x1F
    g = (value >> 5) & 0x3F
    b = value & 0x1F
    return ((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2))


def _color_palette(c0, c1, dxt5):
    p0 = _rgb565(c0)
    p1 = _rgb565(c1)
    if c0 > c1 or dxt5:
        palette = [
            p0,
            p1,
            tuple((2 * p0[i] + p1[i]) // 3 for i in range(3)),
            tuple((p0[i] + 2 * p1[i]) // 3 for i in range(3)),
        ]
        return palette, False
    palette = [
        p0,
        p1,
        tuple((p0[i] + p1[i]) // 2 for i in range(3)),
        (0, 0, 0),
    ]
    return palette, True


def _alpha_palette(a0, a1):
    if a0 > a1:
        return [a0, a1] + [((7 - i) * a0 + i * a1) // 7 for i in range(1, 7)]
    return [a0, a1] + [((5 - i) * a0 + i * a1) // 5 for i in range(1, 5)] + [0, 255]


def _decode_dxt(data, width, height, dxt5):
    out = bytearray(width * height * 4)
    block_size = 16 if dxt5 else 8
    pos = 0
    for by in range(0, height, 4):
        for bx in range(0, width, 4):
            block = data[pos:pos + block_size]
            pos += block_size
            if dxt5:
                alpha0 = block[0]
                alpha1 = block[1]
                alpha_bits = int.from_bytes(block[2:8], "little")
                color = block[8:16]
                alphas = _alpha_palette(alpha0, alpha1)
            else:
                color = block
                alphas = None
            c0, c1 = struct.unpack_from("<HH", color, 0)
            indices = struct.unpack_from("<I", color, 4)[0]
            palette, transparent = _color_palette(c0, c1, dxt5)
            for i in range(4):
                for j in range(4):
                    x = bx + j
                    y = by + i
                    if x >= width or y >= height:
                        continue
                    index = (indices >> (2 * (i * 4 + j))) & 3
                    r, g, b = palette[index]
                    if dxt5:
                        a = alphas[(alpha_bits >> (3 * (i * 4 + j))) & 7]
                    else:
                        a = 0 if (transparent and index == 3) else 255
                    dst = (y * width + x) * 4
                    out[dst:dst + 4] = bytes((r, g, b, a))
    return bytes(out)


def _iter_blobs(path):
    """Yield (name, bytes) for a .sux file or every entry of a BIG4/ARK archive."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".sux":
        yield path.name, path.read_bytes()
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if suffix == ".ark":
        from ark import Ark
        arc = Ark(path)
        for entry in arc.entries:
            if entry.name.lower().endswith(".sux") and entry.size:
                yield entry.name, arc.read(entry)
        return
    if suffix == ".viv":
        from viv import Big4
        arc = Big4(path)
        for entry in arc.entries:
            if entry.name.lower().endswith(".sux"):
                yield entry.name, arc.data[entry.offset:entry.end]
        return
    raise XetqError(f"{path}: expected .sux, .viv or .ark")


def _find_entry(path, needle):
    needle = needle.lower().replace("\\", "/")
    for name, blob in _iter_blobs(path):
        if needle in name.lower().replace("\\", "/"):
            return name, blob
    return None, None


def cmd_info(args):
    path = Path(args.source)
    if path.suffix.lower() == ".sux":
        name, blob = path.name, path.read_bytes()
    else:
        name, blob = _find_entry(path, args.entry)
        if blob is None:
            raise SystemExit(f"no .sux entry matching {args.entry!r} in {path}")
    tex = Xetq(blob, name)
    print(f"entry          {tex.name}")
    print(f"size           {len(blob)} bytes")
    print(f"version        {tex.version}" + (f" (byte before payload = {tex.variant_byte})"
                                            if tex.version == 2 else ""))
    print(f"dimensions     {tex.width}x{tex.height}, {tex.levels} mip level(s)")
    print(f"pitch          {tex.pitch} bytes/row")
    print(f"format         {tex.format_id} = {tex.format_name} "
          f"({tex.bits_per_pixel} bpp, {'swizzled' if tex.swizzled else 'linear'})")
    print(f"flags          +0x18={tex.flags:#010x} +0x1C={tex.flag_a} +0x20={tex.flag_b}")
    print(f"payload        starts 0x{tex.payload_offset:X}")
    for index, (w, h, offset, size) in enumerate(tex.mips):
        print(f"  mip {index}       {w}x{h} at 0x{offset:X}, {size} bytes")
    problems = tex.problems()
    print(f"structure      {'OK' if not problems else 'PROBLEMS'}")
    for problem in problems:
        print(f"  - {problem}")
    return 0 if not problems else 1


def cmd_extract(args):
    path = Path(args.source)
    if path.suffix.lower() == ".sux":
        name, blob = path.name, path.read_bytes()
    else:
        name, blob = _find_entry(path, args.entry)
        if blob is None:
            raise SystemExit(f"no .sux entry matching {args.entry!r} in {path}")
    tex = Xetq(blob, name)
    if args.mip < 0 or args.mip >= tex.levels:
        raise SystemExit(f"mip {args.mip} out of range 0..{tex.levels - 1}")
    width, height, _offset, _size = tex.mips[args.mip]
    rgba = tex.linear_level(args.mip)
    try:
        from PIL import Image
    except ImportError:
        raise SystemExit("Pillow is required for extract (pip install pillow)")
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    target = out / (Path(name.replace("\\", "/")).stem + f"_mip{args.mip}.png")
    Image.frombytes("RGBA", (width, height), rgba).save(target)
    print(f"{name} mip {args.mip} {width}x{height} {tex.format_name} -> {target}")
    return 0


def cmd_verify(args):
    failed = 0
    total = 0
    skipped = 0
    by_format = {}
    by_version = {}
    for source in args.sources:
        try:
            for name, blob in _iter_blobs(source):
                if blob[:4] != MAGIC:
                    skipped += 1
                    continue
                total += 1
                try:
                    tex = Xetq(blob, name)
                except XetqError as error:
                    print(f"FAIL {error}")
                    failed += 1
                    continue
                problems = tex.problems()
                by_format[tex.format_name] = by_format.get(tex.format_name, 0) + 1
                by_version[tex.version] = by_version.get(tex.version, 0) + 1
                if problems:
                    failed += 1
                    print(f"FAIL {name}")
                    for problem in problems:
                        print(f"  - {problem}")
        except XetqError as error:
            print(f"FAIL {error}")
            failed += 1
    state = "PASS" if failed == 0 else "FAIL"
    print(f"{state}: {total - failed}/{total} XETQ textures OK, {skipped} non-XETQ .sux skipped")
    print(f"formats {by_format}")
    print(f"versions {by_version}")
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="XETQ (.sux) texture reader/decoder for BF2MC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Usage:", 1)[1],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="header, mip table and invariants")
    p_info.add_argument("source", help=".sux file, .viv archive or .ark archive")
    p_info.add_argument("entry", nargs="?", help="entry name substring when source is an archive")
    p_info.set_defaults(func=cmd_info)

    p_extract = sub.add_parser("extract", help="decode one mip level to PNG")
    p_extract.add_argument("source")
    p_extract.add_argument("entry")
    p_extract.add_argument("output")
    p_extract.add_argument("--mip", type=int, default=0)
    p_extract.set_defaults(func=cmd_extract)

    p_verify = sub.add_parser("verify", help="check every texture in the given sources")
    p_verify.add_argument("sources", nargs="+")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    if args.command == "info" and args.entry is None and Path(args.source).suffix.lower() != ".sux":
        parser.error("info on an archive needs an entry substring")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
