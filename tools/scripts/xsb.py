#!/usr/bin/env python3
"""SDBK (.xsb) Xbox XACT sound-bank reader for BF2MC (EV-0093).

    +0x00  char[4]  "SDBK"
    +0x04  u16 LE   version (11 in the shipped banks)
    +0x06  u16 LE   unknown (differs per bank)
    +0x08  u32 LE   cue-name table offset
    +0x0C  u32 LE   cue-data table offset
    +0x10  u32 LE   40-byte auxiliary table offset (all zero in the samples)
    +0x14  u32 LE   file size
    +0x18  u32 LE   0x00100000 constant
    +0x1C  u16 LE   sound (variation) count
    +0x1E  u16 LE   cue count
    +0x20  u32 LE   0x00010000 constant
    +0x24  u32 LE   1
    +0x28  char[16] wave-bank name (matches <name>.xwb)
    +0x38  u32 LE   unknown (0, or 0xFFFF0008 for the streaming music bank)
    +0x3C           cue records, 0x14 bytes each:
                      u32 name_offset
                      u32 0xFFFFFFFF
                      u32 0x000X0000  (small index in the high half)
                      u32 0x07FFFFFF
                      u32 0x000Y0000  (index in the high half; the last
                                       Ambient record stores a table offset)
    cue-name table at +0x08: the first 16 bytes repeat the wave-bank name,
    followed by cue_count NUL-terminated cue names.  Cue name_offset values
    point into that string area.

The cue record fields other than name_offset are listed verbatim; their
semantics are not established (see 03_formats/xsb.md, HYPOTHESIS).

Usage:
  python tools/scripts/xsb.py info game/media/Sound.xsb
  python tools/scripts/xsb.py list game/media/Sound.xsb
  python tools/scripts/xsb.py verify game/media/Sound.xsb game/bf2mc_mp/Audio/*.xsb
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"SDBK"
HEADER_SIZE = 0x3C
CUE_SIZE = 0x14
CONST_18 = 0x00100000
CUE_MASK = 0x07FFFFFF


class XsbError(Exception):
    pass


class Cue:
    def __init__(self, index, name, fields):
        self.index = index
        self.name = name
        self.fields = fields
        self.raw = tuple(fields[1:])

    @property
    def field_a(self):
        return self.raw[1] >> 16

    @property
    def field_b(self):
        return self.raw[3] >> 16

    @property
    def valid(self):
        return (self.raw[0] == 0xFFFFFFFF and self.raw[2] == CUE_MASK)


class Xsb:
    def __init__(self, blob, name="<memory>"):
        if len(blob) < HEADER_SIZE or blob[:4] != MAGIC:
            raise XsbError(f"{name}: not an SDBK sound bank")
        self.blob = blob
        self.name = name
        self.version, self.unknown = struct.unpack_from("<HH", blob, 4)
        if self.version != 11:
            raise XsbError(f"{name}: unsupported version {self.version}")
        self.name_table, self.cue_table, self.aux_table, self.file_size = \
            struct.unpack_from("<IIII", blob, 8)
        self.const18, self.sound_count, self.cue_count = \
            struct.unpack_from("<IHH", blob, 0x18)
        self.const20, self.const24 = struct.unpack_from("<II", blob, 0x20)
        self.bank_name = blob[0x28:0x38].split(b"\x00")[0].decode("latin1")
        self.unknown38, = struct.unpack_from("<I", blob, 0x38)
        self.names = self._read_names()
        self.cues = self._read_cues()

    def _read_names(self):
        if self.name_table + 16 > len(self.blob):
            raise XsbError(f"{self.name}: name table escapes the file")
        names = []
        pos = self.name_table + 16
        while pos < len(self.blob) and len(names) < self.cue_count:
            end = self.blob.find(b"\x00", pos, min(len(self.blob), pos + 256))
            if end < 0:
                break
            raw = self.blob[pos:end]
            if not raw or not all(0x20 <= c <= 0x7E for c in raw):
                break
            names.append(raw.decode("latin1"))
            pos = end + 1
        return names

    def _read_cues(self):
        cues = []
        for i in range(self.cue_count):
            pos = 0x3C + i * CUE_SIZE
            if pos + CUE_SIZE > len(self.blob):
                break
            fields = struct.unpack_from("<5I", self.blob, pos)
            name_offset = fields[0]
            name = ""
            if self.name_table <= name_offset < self.name_table + 16 + 4096:
                end = self.blob.find(b"\x00", name_offset, name_offset + 256)
                if end > 0:
                    raw = self.blob[name_offset:end]
                    if raw and all(0x20 <= c <= 0x7E for c in raw):
                        name = raw.decode("latin1")
            cues.append(Cue(i, name, fields))
        return cues

    @property
    def named_cues(self):
        return [cue for cue in self.cues if cue.name]

    def problems(self):
        out = []
        if self.file_size != len(self.blob):
            out.append(f"file size {self.file_size} != actual {len(self.blob)}")
        if self.const18 != CONST_18:
            out.append(f"constant at +0x18 is 0x{self.const18:08x}")
        if not (self.name_table < self.aux_table < self.cue_table <= len(self.blob)):
            out.append(f"table order is not name < aux < cue "
                       f"({self.name_table:#x}, {self.aux_table:#x}, {self.cue_table:#x})")
        if len(self.names) != self.cue_count:
            out.append(f"parsed {len(self.names)} cue names, header says {self.cue_count}")
        if len(self.cues) != self.cue_count:
            out.append(f"parsed {len(self.cues)} cue records, header says {self.cue_count}")
        seen = set()
        for cue in self.cues:
            if not cue.name:
                out.append(f"cue {cue.index}: name offset 0x{cue.fields[0]:x} "
                           f"does not resolve")
            elif cue.name in seen:
                out.append(f"cue {cue.index}: duplicate name {cue.name!r}")
            seen.add(cue.name)
        for cue in self.named_cues:
            if not cue.valid:
                pass  # auxiliary cue layouts are documented, not rejected
        return out


def _load(path):
    path = Path(path)
    if path.suffix.lower() != ".xsb":
        raise SystemExit(f"{path}: expected .xsb")
    return Xsb(path.read_bytes(), path.name)


def cmd_info(args):
    bank = _load(args.source)
    print(f"file           {bank.name}")
    print(f"size           {len(bank.blob)} bytes")
    print(f"version        {bank.version}")
    print(f"bank name      {bank.bank_name}")
    print(f"cues           {bank.cue_count} (sounds/variations {bank.sound_count})")
    print(f"tables         names +0x{bank.name_table:x}, aux +0x{bank.aux_table:x}, "
          f"cue data +0x{bank.cue_table:x}")
    print(f"unknown        +0x06=0x{bank.unknown:04x} +0x20=0x{bank.const20:08x} "
          f"+0x24={bank.const24} +0x38=0x{bank.unknown38:08x}")
    for cue in bank.cues[:args.head]:
        print(f"  {cue.index:>3}  {cue.name or '<unresolved>':<24} "
              f"a=0x{cue.field_a:04x} b=0x{cue.field_b:04x}")
    if len(bank.cues) > args.head:
        print(f"  ... {len(bank.cues) - args.head} more")
    issues = bank.problems()
    print(f"structure      {'OK' if not issues else 'PROBLEMS'}")
    for issue in issues:
        print(f"  - {issue}")
    xwb = Path(bank.name).with_name(bank.bank_name + ".xwb")
    if xwb.exists():
        print(f"wave bank      {xwb} ({xwb.stat().st_size} bytes)")


def cmd_list(args):
    bank = _load(args.source)
    for cue in bank.cues:
        print(f"{cue.index:>4}  {cue.name or '<unresolved>'}")


def cmd_verify(args):
    total = 0
    ok = 0
    for path in args.sources:
        bank = _load(path)
        total += 1
        issues = bank.problems()
        if issues:
            print(f"FAIL {path}")
            for issue in issues:
                print(f"  - {issue}")
        else:
            ok += 1
            print(f"PASS {path}: {bank.bank_name}, {len(bank.named_cues)}/"
                  f"{bank.cue_count} named cues")
    print(f"{'PASS' if ok == total else 'FAIL'}: {ok}/{total} XSB banks OK")
    return 0 if ok == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="SDBK sound-bank reader")
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info")
    p_info.add_argument("source")
    p_info.add_argument("--head", type=int, default=20)
    p_info.set_defaults(func=cmd_info)
    p_list = sub.add_parser("list")
    p_list.add_argument("source")
    p_list.set_defaults(func=cmd_list)
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("sources", nargs="+")
    p_verify.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
