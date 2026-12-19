#!/usr/bin/env python3
"""Decode a dumped D3DPixelShaderDef (240 bytes) into combiner fields.

Mirrors src/platform/gfx/xps.cpp Decode()/Run() exactly so the raw guest
program can be audited against the generated HLSL byte for byte.

Usage: python tools/scripts/psd_decode.py ps_2103E5C0.bin [more.bin ...]
"""
import struct
import sys

REG = {0x00: "ZERO", 0x01: "C0", 0x02: "C1", 0x03: "FOG", 0x04: "V0",
       0x05: "V1", 0x08: "T0", 0x09: "T1", 0x0A: "T2", 0x0B: "T3",
       0x0C: "R0", 0x0D: "R1", 0x0E: "SUM", 0x0F: "PROD"}
MAP = ["sat", "1-sat", "2sat-1", "1-2sat", "sat-.5", ".5-sat", "raw", "-raw"]
OUTMODE = ["id", "-0.5", "*2", "*2-0.5", "*4", "?", "*0.5", "-0.5?"]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def inbyte(w, i):
    return (w >> (8 * (3 - i))) & 0xFF


def fmt_input(byte):
    reg = byte & 0x0F
    alpha = "a" if byte & 0x10 else ""
    mapping = (byte >> 5) & 0x07
    m = MAP[mapping] if mapping < len(MAP) else f"m{mapping}"
    return f"{REG.get(reg, hex(reg))}{alpha}:{m}"


def fmt_out(w):
    parts = []
    parts.append(f"CD->{REG.get(w & 0xF, hex(w & 0xF))}{'(dot)' if (w >> 12) & 1 else ''}")
    parts.append(f"AB->{REG.get((w >> 4) & 0xF, hex((w >> 4) & 0xF))}{'(dot)' if (w >> 13) & 1 else ''}")
    parts.append(f"MUX->{REG.get((w >> 8) & 0xF, hex((w >> 8) & 0xF))}{' sel' if (w >> 14) & 1 else ''}")
    mode = (w >> 15) & 0x07
    parts.append(f"mode={OUTMODE[mode] if mode < len(OUTMODE) else mode}")
    if (w >> 18) & 1:
        parts.append("cd.b2a")
    if (w >> 19) & 1:
        parts.append("ab.b2a")
    return " ".join(parts)


def decode(path):
    b = open(path, "rb").read()
    assert len(b) == 240, f"{path}: {len(b)} bytes, expected 240"
    count = u32(b, 0xD4)
    n = count & 0x0F
    mux_msb = bool(count & 0x00100000)
    print(f"== {path}  stages={n} mux_msb={mux_msb} combiner_count_raw=0x{count:08X}")
    print(f"   C0map=0x{u32(b, 0xE4):08X} C1map=0x{u32(b, 0xE8):08X} "
          f"FinalConst=0x{u32(b, 0xEC):08X}")
    modes = u32(b, 0xD8)
    tm = [(modes >> (5 * i)) & 0x1F for i in range(4)]
    print(f"   tex_modes={tm}")
    for s in range(n):
        ri = u32(b, 0x88 + s * 4)
        ai = u32(b, 0x00 + s * 4)
        ro = u32(b, 0xB4 + s * 4)
        ao = u32(b, 0x68 + s * 4)
        print(f"  stage{s} RGB in=[{fmt_input(inbyte(ri,0))} {fmt_input(inbyte(ri,1))} "
              f"{fmt_input(inbyte(ri,2))} {fmt_input(inbyte(ri,3))}]")
        print(f"          out: {fmt_out(ro)}")
        print(f"          A in=[{fmt_input(inbyte(ai,0))} {fmt_input(inbyte(ai,1))} "
              f"{fmt_input(inbyte(ai,2))} {fmt_input(inbyte(ai,3))}]")
        print(f"          out: {fmt_out(ao)}")
    abcd = u32(b, 0x20)
    efg = u32(b, 0x24)
    if abcd or efg:
        flags = efg & 0xFF
        print(f"  FINAL ABCD=0x{abcd:08X} EFG=0x{efg:08X} "
              f"flags: clamp_sum={bool(flags & 0x80)} comp_v1={bool(flags & 0x40)} "
              f"comp_r0={bool(flags & 0x20)}")
        words = [("A", abcd, 0), ("B", abcd, 1), ("C", abcd, 2), ("D", abcd, 3),
                 ("E", efg, 0), ("F", efg, 1), ("G", efg, 2)]
        # EFG packs E,F,G in low 3 bytes? decoder reads indices 0..2 of the
        # dword MSB-first like ABCD - mirror xps.cpp exactly.
        for name, word, idx in [("A", abcd, 0), ("B", abcd, 1), ("C", abcd, 2),
                                ("D", abcd, 3), ("E", efg, 0), ("F", efg, 1),
                                ("G", efg, 2)]:
            print(f"    {name} = {fmt_input(inbyte(word, idx))}")
    print()


for p in sys.argv[1:]:
    decode(p)
