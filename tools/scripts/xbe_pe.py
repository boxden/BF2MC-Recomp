#!/usr/bin/env python3
"""Rebuild a flat XBE load image as a PE32 that Ghidra/REA can open.

The guest runs at fixed VA base 0x10000 (EV-0001). Ghidra's ghidra-xbe loader
handles the XBE directly, but REA's Ghidra provider only admits PE files, so
this emits a minimal PE32 that maps the flat image so that Ghidra addresses
equal guest VAs:

    ImageBase = guest_base - 0x1000          (0xF000)
    section VirtualAddress = 0x1000          (first page after headers)
    section raw data = flat image offset 0   (guest VA 0x10000)

Then guest VA V -> RVA V-0xF000 -> flat[V-0x10000], and Ghidra displays
ImageBase+RVA == V. Every evidence address in source_code/ maps 1:1.

Usage: xbe_pe.py game/Default.xbe build/default.pe
"""

import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0] if "/" in __file__ else ".")
from xbe import Xbe  # noqa: E402


def align(v, a):
    return (v + a - 1) & ~(a - 1)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    xbe_path, out_path = sys.argv[1], sys.argv[2]
    xbe = Xbe(xbe_path)

    image = bytearray(xbe.size_image)
    hdr = min(xbe.size_headers, len(xbe.data), len(image))
    image[0:hdr] = xbe.data[0:hdr]
    for s in xbe.sections:
        off = s["va"] - xbe.base
        n = min(s["file_size"], len(image) - off)
        if n > 0:
            image[off:off + n] = xbe.data[s["file_offset"]:s["file_offset"] + n]

    file_align = 0x200
    sect_align = 0x1000
    image_base = xbe.base - sect_align          # 0xF000
    sect_rva = sect_align                        # 0x1000
    raw_ptr = align(0x40 + 4 + 20 + 0xE0 + 40, file_align)
    size_image = align(sect_rva + len(image), sect_align)

    out = bytearray(raw_ptr + align(len(image), file_align))

    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x40)
    out[0x40:0x44] = b"PE\0\0"

    coff = 0x44
    struct.pack_into("<HHIIIHH", out, coff,
                     0x014C, 1, 0, 0, 0, 0xE0, 0x010F)

    opt = coff + 20
    struct.pack_into("<HBBIIIIII", out, opt,
                     0x10B, 0, 0,
                     align(len(image), sect_align), 0, 0,
                     xbe.entry - image_base,           # AddressOfEntryPoint (RVA)
                     sect_rva,                         # BaseOfCode
                     0)                                # BaseOfData
    struct.pack_into("<III", out, opt + 28,
                     image_base, sect_align, file_align)
    struct.pack_into("<HHHHHH", out, opt + 40,
                     4, 0, 0, 0, 4, 0)                 # versions
    struct.pack_into("<IIII", out, opt + 52,
                     0, size_image, raw_ptr, 0)        # Win32Ver, SizeOfImage,
                                                       # SizeOfHeaders, CheckSum
    struct.pack_into("<HH", out, opt + 68, 3, 0x8140)   # Subsystem, DllChars
    struct.pack_into("<IIII", out, opt + 72,
                     0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", out, opt + 88, 0, 16)      # LoaderFlags, NumDirs
    # 16 data directories (128 bytes) remain zero.

    sect = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", out, sect,
                     b".xbf2mc\0",          # Name
                     len(image),            # VirtualSize
                     sect_rva,              # VirtualAddress (RVA)
                     align(len(image), file_align),  # SizeOfRawData
                     raw_ptr,               # PointerToRawData
                     0, 0,                  # PtrReloc, PtrLineNum
                     0, 0,                  # counts
                     0xE0000060)            # Characteristics RWX

    out[raw_ptr:raw_ptr + len(image)] = image

    with open(out_path, "wb") as f:
        f.write(out)
    print(f"wrote {out_path}: {len(out)} bytes, image {len(image)}, "
          f"guest base 0x{xbe.base:08x} entry 0x{xbe.entry:08x} "
          f"(imagebase 0x{image_base:08x})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
