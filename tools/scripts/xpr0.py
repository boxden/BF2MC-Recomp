#!/usr/bin/env python3
"""XPR0 (.xpr) resource-pack reader for BF2MC (EV-0091).

    +0x00  char[4]  "XPR0"
    +0x04  u32 LE   total file size
    +0x08  u32 LE   header size (rounded up to 0x800)
    +0x0C           resources[]; each entry is 0x14 bytes:
                      u32 type    bits 0..15 ref_count, 16..18 type (4 = texture)
                      u32 data    offset relative to header_size
                      u32 unknown always 0
                      u32 gpu     NV097_SET_TEXTURE_FORMAT value (textures)
                      u32 size    non-power-of-2 dimensions (0 for pow2)
                    terminated by u32 0xFFFFFFFF
                    header padded with 0xAD to header_size
    header_size..   resource data

    Texture gpu word (NV097_SET_TEXTURE_FORMAT):
      bits 0..3 dma, 4..7 dimensions, 8..15 format, 16..19 levels,
      20..23 log2(width), 24..27 log2(height), 28..31 log2(depth)
    Non-pow2 size word: bits 0..11 width-1, 12..23 height-1, 24..31 depth-1.

The three shipped textures in media/dlcustom.xpr are DXT3, 1024x512, one mip,
stored linearly (block row by block row; a Morton-block ordering decodes worse).
DXT data is stored without the 0x800 header prefix (offset relative to header).

Usage:
  python tools/scripts/xpr0.py info game/media/dlcustom.xpr
  python tools/scripts/xpr0.py extract game/media/dlcustom.xpr assets/xpr_out
  python tools/scripts/xpr0.py verify game/media/dlcustom.xpr
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"XPR0"
PAD = 0xAD
RESOURCE_TEXTURE = 4

FORMATS = {
    0x02: ("A1R5G5B5", 16, None),
    0x03: ("X1R5G5B5", 16, None),
    0x04: ("A4R4G4B4", 16, None),
    0x05: ("R5G6B5", 16, None),
    0x06: ("A8R8G8B8", 32, None),
    0x07: ("X8R8G8B8", 32, None),
    0x0B: ("I8_A8R8G8B8", 32, None),
    0x0C: ("L_DXT1_A1R5G5B5", 4, "dxt1"),
    0x0E: ("L_DXT23_A8R8G8B8", 8, "dxt3"),
    0x0F: ("L_DXT45_A8R8G8B8", 8, "dxt5"),
    0x11: ("LU_IMAGE_R5G6B5", 16, None),
    0x12: ("LU_IMAGE_A8R8G8B8", 32, None),
    0x19: ("A8", 8, None),
    0x1E: ("LU_IMAGE_X8R8G8B8", 32, None),
    0x30: ("LU_IMAGE_DEPTH_Y16_FIXED", 16, None),
    0x3A: ("A8B8G8R8", 32, None),
    0x3F: ("LU_IMAGE_A8B8G8R8", 32, None),
}


class XprError(Exception):
    pass


def _level_bytes(kind, bpp, width, height):
    if kind == "dxt1":
        return ((width + 3) // 4) * ((height + 3) // 4) * 8
    if kind in ("dxt3", "dxt5"):
        return ((width + 3) // 4) * ((height + 3) // 4) * 16
    return (width * height * bpp + 7) // 8


class Resource:
    def __init__(self, offset):
        self.header_offset = offset
        self.type_word = 0
        self.data = 0
        self.unknown = 0
        self.gpu = 0
        self.size_word = 0

    @property
    def type(self):
        return (self.type_word >> 16) & 7

    @property
    def ref_count(self):
        return self.type_word & 0xFFFF


class Texture:
    def __init__(self, resource):
        self.resource = resource
        self.dma = resource.gpu & 0xF
        self.dimensions = (resource.gpu >> 4) & 0xF
        self.format_id = (resource.gpu >> 8) & 0xFF
        self.levels = (resource.gpu >> 16) & 0xF
        self.width_log2 = (resource.gpu >> 20) & 0xF
        self.height_log2 = (resource.gpu >> 24) & 0xF
        self.depth_log2 = (resource.gpu >> 28) & 0xF
        if self.format_id not in FORMATS:
            raise XprError(f"unknown texture format 0x{self.format_id:02x}")
        self.format_name, self.bpp, self.kind = FORMATS[self.format_id]
        if self.width_log2 or self.height_log2 or self.depth_log2:
            self.width = 1 << self.width_log2
            self.height = 1 << self.height_log2
            self.depth = 1 << self.depth_log2
            self.non_pow2 = False
        else:
            word = resource.size_word
            self.width = (word & 0xFFF) + 1
            self.height = ((word >> 12) & 0xFFF) + 1
            self.depth = ((word >> 24) & 0xFF) + 1
            self.non_pow2 = True
        if not self.levels:
            raise XprError("texture has zero mip levels")

    @property
    def packed(self):
        return self.kind is not None

    def mip_sizes(self):
        out = []
        for i in range(self.levels):
            w = max(1, self.width >> i)
            h = max(1, self.height >> i)
            out.append((w, h, _level_bytes(self.kind, self.bpp, w, h)))
        return out

    @property
    def data_size(self):
        size = sum(s for _w, _h, s in self.mip_sizes())
        if self.depth > 1:
            size *= self.depth
        return size


class Xpr:
    def __init__(self, blob, name="<memory>"):
        if len(blob) < 16 or blob[:4] != MAGIC:
            raise XprError(f"{name}: not an XPR0 file")
        self.blob = blob
        self.name = name
        self.total_size = struct.unpack_from("<I", blob, 4)[0]
        self.header_size = struct.unpack_from("<I", blob, 8)[0]
        if self.header_size < 16 or self.header_size > len(blob):
            raise XprError(f"{name}: invalid header size {self.header_size:#x}")
        self.resources = []
        pos = 0x0C
        while True:
            if pos + 4 > self.header_size:
                raise XprError(f"{name}: resource list not terminated")
            word = struct.unpack_from("<I", blob, pos)[0]
            if word == 0xFFFFFFFF:
                self.terminator = pos
                break
            if pos + 20 > self.header_size:
                raise XprError(f"{name}: truncated resource header at {pos:#x}")
            res = Resource(pos)
            res.type_word, res.data, res.unknown, res.gpu, res.size_word = \
                struct.unpack_from("<5I", blob, pos)
            self.resources.append(res)
            pos += 20
        self.textures = [Texture(r) for r in self.resources if r.type == RESOURCE_TEXTURE]

    def problems(self):
        out = []
        if self.total_size != len(self.blob):
            out.append(f"total size {self.total_size} != file size {len(self.blob)}")
        for i, res in enumerate(self.resources):
            start = self.header_size + res.data
            if start > len(self.blob):
                out.append(f"resource {i}: data offset {res.data:#x} escapes the file")
                continue
            if res.type == RESOURCE_TEXTURE:
                try:
                    tex = Texture(res)
                except XprError as exc:
                    out.append(f"resource {i}: {exc}")
                    continue
                if start + tex.data_size > len(self.blob):
                    out.append(f"resource {i}: texture data ends at "
                               f"{start + tex.data_size:#x} past file end")
        for i, tex in enumerate(self.textures):
            if tex.data_size == 0:
                out.append(f"texture {i}: empty data")
        return out


def _rgb565(value):
    r = (value >> 11) & 0x1F
    g = (value >> 5) & 0x3F
    b = value & 0x1F
    return ((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2))


def _color_palette(c0, c1, force_four):
    p0 = _rgb565(c0)
    p1 = _rgb565(c1)
    if c0 > c1 or force_four:
        return [p0, p1,
                tuple((2 * p0[i] + p1[i]) // 3 for i in range(3)),
                tuple((p0[i] + 2 * p1[i]) // 3 for i in range(3))]
    return [p0, p1, tuple((p0[i] + p1[i]) // 2 for i in range(3)), (0, 0, 0)]


def _decode_dxt(data, width, height, kind):
    out = bytearray(width * height * 4)
    block = {"dxt1": 8, "dxt3": 16, "dxt5": 16}[kind]
    pos = 0
    for by in range(0, height, 4):
        for bx in range(0, width, 4):
            blk = data[pos:pos + block]
            pos += block
            alphas = None
            if kind == "dxt3":
                alpha = int.from_bytes(blk[:8], "little")
                color = blk[8:16]
            elif kind == "dxt5":
                a0, a1 = blk[0], blk[1]
                alpha = int.from_bytes(blk[2:8], "little")
                color = blk[8:16]
                if a0 > a1:
                    alphas = [a0, a1] + [((7 - k) * a0 + k * a1) // 7
                                         for k in range(1, 7)]
                else:
                    alphas = [a0, a1] + [((5 - k) * a0 + k * a1) // 5
                                         for k in range(1, 5)] + [0, 255]
            else:
                alpha = 0
                color = blk
            c0, c1 = struct.unpack_from("<HH", color, 0)
            indices = struct.unpack_from("<I", color, 4)[0]
            palette = _color_palette(c0, c1, kind != "dxt1")
            for i in range(4):
                for j in range(4):
                    x = bx + j
                    y = by + i
                    if x >= width or y >= height:
                        continue
                    n = i * 4 + j
                    index = (indices >> (2 * n)) & 3
                    r, g, b = palette[index]
                    if kind == "dxt3":
                        a = ((alpha >> (4 * n)) & 0xF) * 17
                    elif kind == "dxt5":
                        a = alphas[(alpha >> (3 * n)) & 7]
                    elif kind == "dxt1":
                        a = 0 if (c0 <= c1 and index == 3) else 255
                    else:
                        a = 255
                    dst = (y * width + x) * 4
                    out[dst:dst + 4] = bytes((r, g, b, a))
    return bytes(out)


def _write_png(path, rgba, width, height):
    from PIL import Image
    Image.frombytes("RGBA", (width, height), rgba).save(path)


def _load(path):
    path = Path(path)
    blob = path.read_bytes()
    if blob[:4] != MAGIC:
        raise SystemExit(f"{path}: not an XPR0 file")
    return Xpr(blob, path.name)


def cmd_info(args):
    xpr = _load(args.source)
    print(f"file           {xpr.name}")
    print(f"size           {len(xpr.blob)} bytes")
    print(f"header         {xpr.header_size} bytes ({xpr.header_size // 0x800} x 0x800)")
    print(f"resources      {len(xpr.resources)} ({len(xpr.textures)} textures)")
    for i, res in enumerate(xpr.resources):
        if res.type == RESOURCE_TEXTURE:
            tex = Texture(res)
            dims = f"{tex.width}x{tex.height}"
            if tex.depth > 1:
                dims += f"x{tex.depth}"
            print(f"  tex {i:<2}       {dims}, {tex.levels} mip, format "
                  f"0x{tex.format_id:02x} {tex.format_name}, "
                  f"data +{res.data:#x}, {tex.data_size} bytes")
        else:
            print(f"  res {i:<2}       type {res.type}, data +{res.data:#x}")
    issues = xpr.problems()
    print(f"structure      {'OK' if not issues else 'PROBLEMS'}")
    for issue in issues:
        print(f"  - {issue}")


def cmd_extract(args):
    xpr = _load(args.source)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    wrangled = 0
    for i, res in enumerate(xpr.resources):
        if res.type != RESOURCE_TEXTURE:
            continue
        tex = Texture(res)
        start = xpr.header_size + res.data
        data = xpr.blob[start:start + tex.data_size]
        stem = f"{Path(xpr.name).stem}_tex{i}_{tex.width}x{tex.height}"
        if tex.kind:
            rgba = _decode_dxt(data, tex.width, tex.height, tex.kind)
            _write_png(out / f"{stem}.png", rgba, tex.width, tex.height)
            wrangled += 1
        else:
            (out / f"{stem}.raw").write_bytes(data)
        print(f"tex {i}: {stem} ({tex.format_name})")
    if not wrangled:
        print("no DXT textures decoded; raw data written")
    print(f"output         {out}")


def cmd_verify(args):
    total = 0
    ok = 0
    for path in args.sources:
        xpr = _load(path)
        total += 1
        issues = xpr.problems()
        if issues:
            print(f"FAIL {path}")
            for issue in issues:
                print(f"  - {issue}")
        else:
            ok += 1
            print(f"PASS {path}: {len(xpr.resources)} resources, "
                  f"{len(xpr.textures)} textures")
    print(f"{'PASS' if ok == total else 'FAIL'}: {ok}/{total} XPR0 files OK")
    return 0 if ok == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="XPR0 resource pack reader")
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info")
    p_info.add_argument("source")
    p_info.set_defaults(func=cmd_info)
    p_extract = sub.add_parser("extract")
    p_extract.add_argument("source")
    p_extract.add_argument("output")
    p_extract.set_defaults(func=cmd_extract)
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("sources", nargs="+")
    p_verify.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
