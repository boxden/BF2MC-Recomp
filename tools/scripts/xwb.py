#!/usr/bin/env python3
"""WBND (.xwb) Xbox XACT wave-bank reader for BF2MC (EV-0092).

    +0x00  char[4]  "WBND"
    +0x04  u32 LE   version (3 in the shipped banks)
    +0x08  4 x { u32 offset, u32 length }      segments:
              0 = bank metadata, 1 = entry metadata,
              2 = entry names, 3 = wave data
    +0x28  WAVEBANKDATA:
              u32 flags            bit0 streaming, 0x20000 compact,
                                   0x10000 entry names
              u32 entry_count
              char bank_name[16]
              u32 entry_meta_size
              u32 entry_name_size
              u32 alignment
              u32 compact_format   (only when the compact flag is set)
    entry metadata at segments[1], entry_count records of entry_meta_size bytes:
      normal (>= 16): u32 flags, u32 format, u32 play_offset, u32 play_length,
                      u32 loop_offset, u32 loop_length   (tail fields optional)
      compact (4):    u32 packed; offset = (packed & 0x1FFFFF) * alignment,
                      the real length is next_offset - offset (last entry:
                      data length - offset); (packed >> 21) & 0x7FF is the
                      stored deviation length.
    format word (versions 2+): codec bits 0..1, channels bits 2..4,
      rate bits 5..22, align bits 23..30, 16-bit flag bit 31.
      codec 0 = PCM, 1 = Xbox ADPCM (0x69), 2 = XMA, 3 = WMA.

Wave data is stored in segment 3, each entry at segment3.offset + play_offset.
Extraction writes WAV files: PCM entries are copied, Xbox ADPCM (format tag
0x69) is decoded to PCM16 with `adpcm.py` - tag 0x69 has no Windows codec, so a
compressed WAV is not playable on the host. XMA/WMA entries keep their raw body.

Usage:
  python tools/scripts/xwb.py info game/media/Wave.xwb
  python tools/scripts/xwb.py extract game/media/Wave.xwb assets/xwb_out
  python tools/scripts/xwb.py verify game/*.xwb game/bf2mc_mp/Audio/*.xwb
"""
import argparse
import struct
import sys
from pathlib import Path

import adpcm as adpcmmod

MAGIC = b"WBND"
SEGMENTS = 4
FLAG_STREAMING = 0x00000001
FLAG_ENTRY_NAMES = 0x00010000
FLAG_COMPACT = 0x00020000
FLAG_SYNC_DISABLED = 0x00040000

CODECS = {0: "PCM", 1: "Xbox ADPCM", 2: "XMA", 3: "WMA"}
ADPCM_BLOCK = adpcmmod.BLOCK
ADPCM_SAMPLES = adpcmmod.SAMPLES_PER_BLOCK


class XwbError(Exception):
    pass


def decode_format(word):
    codec = word & 3
    channels = (word >> 2) & 7
    rate = (word >> 5) & 0x3FFFF
    align = (word >> 23) & 0xFF
    wide = (word >> 31) & 1
    return codec, channels, rate, align, wide


class Entry:
    def __init__(self, index):
        self.index = index
        self.flags = 0
        self.format_word = 0
        self.offset = 0
        self.length = 0
        self.loop_offset = 0
        self.loop_length = 0
        self.deviation = 0
        self.compact = False

    @property
    def codec(self):
        return self.format_word & 3

    @property
    def channels(self):
        return (self.format_word >> 2) & 7

    @property
    def rate(self):
        return (self.format_word >> 5) & 0x3FFFF

    @property
    def bits(self):
        return 16 if (self.format_word >> 31) & 1 else (4 if self.codec == 1 else 8)

    @property
    def block_align(self):
        if self.codec == 1:
            return ADPCM_BLOCK * max(1, self.channels)
        return max(1, self.channels) * max(1, self.bits) // 8

    def seconds(self):
        if self.codec == 0:
            return self.length / self.block_align / self.rate if self.rate else 0.0
        if self.codec == 1:
            blocks = self.length / self.block_align
            return blocks * ADPCM_SAMPLES / self.rate if self.rate else 0.0
        return 0.0


class Xwb:
    def __init__(self, blob, name="<memory>"):
        if len(blob) < 0x38 or blob[:4] != MAGIC:
            raise XwbError(f"{name}: not a WBND wave bank")
        self.blob = blob
        self.name = name
        self.version = struct.unpack_from("<I", blob, 4)[0]
        if self.version < 2:
            raise XwbError(f"{name}: unsupported version {self.version}")
        self.segments = []
        pos = 8
        for _ in range(SEGMENTS):
            if pos + 8 > len(blob):
                raise XwbError(f"{name}: truncated segment table")
            self.segments.append(struct.unpack_from("<II", blob, pos))
            pos += 8
        if self.version >= 42:
            pos += 4
        self.data_pos = pos
        self.flags, self.entry_count = struct.unpack_from("<II", blob, pos)
        self.bank_name = blob[pos + 8:pos + 24].split(b"\x00")[0].decode("latin1")
        self.entry_meta_size, self.entry_name_size, self.alignment = \
            struct.unpack_from("<III", blob, pos + 24)
        pos += 36
        self.compact_format = None
        if self.flags & FLAG_COMPACT:
            self.compact_format, = struct.unpack_from("<I", blob, pos)
            pos += 4
        self.meta_offset, self.meta_length = self.segments[1]
        self.name_offset, self.name_length = self.segments[2]
        self.data_offset, self.data_length = self.segments[3]
        if self.data_offset == 0:
            self.data_offset = self.meta_offset + self.meta_length
        self.entries = self._read_entries()

    def _read_entries(self):
        count = self.entry_count
        size = self.entry_meta_size
        base = self.meta_offset
        if self.meta_length and self.meta_length != count * size:
            raise XwbError(f"{self.name}: entry table is "
                           f"{self.meta_length} bytes, expected {count * size}")
        entries = []
        for i in range(count):
            pos = base + i * size
            if pos + size > len(self.blob):
                raise XwbError(f"{self.name}: entry {i} escapes the file")
            entry = Entry(i)
            if self.flags & FLAG_COMPACT and size == 4:
                packed, = struct.unpack_from("<I", self.blob, pos)
                entry.compact = True
                entry.format_word = self.compact_format
                entry.offset = (packed & 0x1FFFFF) * self.alignment
                entry.deviation = (packed >> 21) & 0x7FF
            else:
                fields = struct.unpack_from("<%dI" % (size // 4), self.blob, pos)
                entry.flags = fields[0]
                entry.format_word = fields[1]
                entry.offset = fields[2]
                entry.length = fields[3]
                if size >= 24:
                    entry.loop_offset = fields[4]
                    entry.loop_length = fields[5]
            entries.append(entry)
        if self.flags & FLAG_COMPACT:
            for i, entry in enumerate(entries):
                if i + 1 < len(entries):
                    entry.length = entries[i + 1].offset - entry.offset
                else:
                    entry.length = self.data_length - entry.offset
        return entries

    def wave_bytes(self, entry):
        start = self.data_offset + entry.offset
        return self.blob[start:start + entry.length]

    def problems(self):
        out = []
        for i, (offset, length) in enumerate(self.segments):
            if offset + length > len(self.blob):
                out.append(f"segment {i} ends at {offset + length:#x} past file end")
        if self.entry_count and not self.entry_meta_size:
            out.append("zero entry metadata size")
        if self.entry_meta_size % 4:
            out.append(f"entry metadata size {self.entry_meta_size} is not a multiple of 4")
        if self.alignment and self.alignment & (self.alignment - 1):
            out.append(f"alignment {self.alignment} is not a power of two")
        previous = -1
        for entry in self.entries:
            if entry.offset < previous:
                out.append(f"entry {entry.index}: offset goes backwards")
            if entry.offset + entry.length > self.data_length:
                out.append(f"entry {entry.index}: data ends at "
                           f"{entry.offset + entry.length:#x} past data length")
            codec = entry.codec
            if codec not in CODECS:
                out.append(f"entry {entry.index}: unknown codec {codec}")
            elif entry.channels not in (1, 2):
                out.append(f"entry {entry.index}: {entry.channels} channels")
            elif entry.rate not in (8000, 11025, 22050, 32000, 44100, 48000):
                out.append(f"entry {entry.index}: unusual rate {entry.rate}")
            previous = entry.offset
        return out


def _pcm16(data):
    usable = len(data) - (len(data) % 2)
    return data[:usable]


def _wav_header(entry, data_length, decoded):
    channels = max(1, entry.channels)
    rate = entry.rate or 44100
    if decoded or entry.codec == 0:
        bits = 16
        block = channels * 2
        fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * block, block, bits)
        return b"RIFF" + struct.pack("<I", 36 + data_length) + b"WAVEfmt " + \
            struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", data_length)
    bits = entry.bits
    block = entry.block_align
    avg = rate * block // ADPCM_SAMPLES if entry.codec == 1 else rate * block
    fmt = struct.pack("<HHIIHH", 0x69 if entry.codec == 1 else entry.codec,
                      channels, rate, avg, block, bits)
    extra = struct.pack("<H", 2) + struct.pack("<H", ADPCM_SAMPLES) if entry.codec == 1 else b""
    body = fmt + extra
    return b"RIFF" + struct.pack("<I", 4 + 8 + len(body) + 8 + data_length) + \
        b"WAVEfmt " + struct.pack("<I", len(body)) + body + \
        b"data" + struct.pack("<I", data_length)


def _load(path):
    path = Path(path)
    if path.suffix.lower() != ".xwb":
        raise SystemExit(f"{path}: expected .xwb")
    return Xwb(path.read_bytes(), path.name)


def cmd_info(args):
    bank = _load(args.source)
    flag_names = []
    for bit, label in ((FLAG_STREAMING, "streaming"), (FLAG_ENTRY_NAMES, "entry-names"),
                       (FLAG_COMPACT, "compact"), (FLAG_SYNC_DISABLED, "sync-disabled")):
        if bank.flags & bit:
            flag_names.append(label)
    print(f"file           {bank.name}")
    print(f"size           {len(bank.blob)} bytes")
    print(f"version        {bank.version}")
    print(f"bank name      {bank.bank_name}")
    print(f"flags          0x{bank.flags:08x} ({', '.join(flag_names) or 'none'})")
    print(f"entries        {bank.entry_count}")
    print(f"entry size     {bank.entry_meta_size} bytes"
          + (f", compact format 0x{bank.compact_format:08x}"
             if bank.compact_format is not None else ""))
    print(f"alignment      {bank.alignment}")
    print(f"data segment   +0x{bank.data_offset:x}, {bank.data_length} bytes")
    codecs = {}
    total_seconds = 0.0
    for entry in bank.entries:
        codecs[CODECS.get(entry.codec, f"codec{entry.codec}")] = \
            codecs.get(CODECS.get(entry.codec, f"codec{entry.codec}"), 0) + 1
        total_seconds += entry.seconds()
    print(f"codecs         {codecs}")
    print(f"duration       {total_seconds:.2f} s")
    for entry in bank.entries[:args.head]:
        print(f"  {entry.index:>4}  {entry.rate:>6} Hz  {entry.channels} ch  "
              f"{CODECS.get(entry.codec, entry.codec):<10} "
              f"+0x{entry.offset:08x} {entry.length:>8} B  {entry.seconds():6.2f} s")
    if len(bank.entries) > args.head:
        print(f"  ... {len(bank.entries) - args.head} more")
    issues = bank.problems()
    print(f"structure      {'OK' if not issues else 'PROBLEMS'}")
    for issue in issues:
        print(f"  - {issue}")


def cmd_extract(args):
    bank = _load(args.source)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    for entry in bank.entries:
        data = bank.wave_bytes(entry)
        decoded = entry.codec in (0, 1)
        if entry.codec == 0:
            data = _pcm16(data)
        elif entry.codec == 1:
            data = adpcmmod.decode(data, channels=max(1, entry.channels))
        codec = CODECS.get(entry.codec, str(entry.codec)).replace(" ", "")
        stem = f"{Path(bank.name).stem}_{entry.index:03d}_{entry.rate}_{entry.channels}ch_{codec}"
        path = out / f"{stem}.wav"
        path.write_bytes(_wav_header(entry, len(data), decoded) + data)
    print(f"output         {out} ({len(bank.entries)} waves)")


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
            print(f"PASS {path}: {bank.bank_name}, {bank.entry_count} entries, "
                  f"{bank.data_length} data bytes")
    print(f"{'PASS' if ok == total else 'FAIL'}: {ok}/{total} XWB banks OK")
    return 0 if ok == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="WBND wave-bank reader")
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info")
    p_info.add_argument("source")
    p_info.add_argument("--head", type=int, default=10)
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
