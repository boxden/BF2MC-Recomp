#!/usr/bin/env python3
"""`.sdt` sound banks (BNKl v5) and dialogue banks (chunk tables) — EV-0104.

The `.sdt` extension covers two unrelated containers.

BNKl — 47 files (`Data4.viv` ``Audio\\*.sdt`` + `8.viv` ``Localisation\\RComms\\Emotes.sdt``)
---------------------------------------------------------------------------------------
    +0x00  "BNKl"
    +0x04  u16 version = 5                     (47/47)
    +0x06  u16 sound_count
    +0x08  u32 data_start  = align16(end of the record area)   (46/47)
    +0x0C  u32 tail_offset (0 = no tail section; Emotes.sdt only)
    +0x10  u32 0
    +0x14  u32 sound_count      offsets relative to 0x14; record i sits at
                                0x14 + tbl[i] + 4*i
    records: "PT" + u16 7 + TLV atom stream (see mad_asf.md §3) terminated by 0xFF,
             then zero padding to a 4-byte boundary (32 or 36 bytes in total)
    [data_start, tail_offset)   audio payload, Xbox ADPCM; atom 0x88 is the
                                absolute file offset of each sound
    [tail_offset, EOF)          tail section whose size equals `data_start`
                                (46/47); the last sound of a file may live here,
                                so its span ends at 0x88 offset + ADPCM bytes
                                (14 records across 12 banks), not at tail_offset

TLV atoms (`id:len:value`, values big-endian, 0xFC padding, 0xFD/0xFE separators):
    0x80 = 3, 0x85 = sample count, 0x84 = sample rate, 0x8C = flags (0x0400),
    0xA0 = codec (0x14 normally, 0x0A in Emotes.sdt), 0x88 = u32 data offset,
    0x86/0x87 = loop start/end sample (557 records), and on 38 stereo records
    0x82 = 2 channels, 0x89 = second channel's data offset (offset2-offset1 ==
    36*ceil(samples/64)), 0x9C/0x9D = per-channel u16 fields.

Chunk table — 25 files (`8.viv` ``Localisation\\RComms\\Z*.sdt``, `Data6/7.viv` ``RComms.sdt``)
-------------------------------------------------------------------------------------
    +0x00  u32 entry_count
    +0x04  entry_count x {u32 chunk_offset, u32 duration_ms}
    then SCHl/SCCl/SCDl chunks (mad_asf.md §3), the first one at 0x200.
    duration_ms == samples * 1000 / rate (floor) — 6163/6163 entries (diff 0..1 ms).

Usage:
  python tools/scripts/sdt.py info game/Data4.viv
  python tools/scripts/sdt.py records assets/sdt_probe/Audio/Gui.sdt --limit 20
  python tools/scripts/sdt.py records <rcomms.sdt> --limit 10
  python tools/scripts/sdt.py audio <bnkl.sdt> --index 7 --out assets/sdt_out/sfx.wav --wav
  python tools/scripts/sdt.py extract <bnkl.sdt> assets/sdt_out
  python tools/scripts/sdt.py verify game/Data4.viv game/Data6.viv game/Data7.viv game/8.viv

`extract` writes one file per sound: codec 0x14 becomes a playable PCM16 WAV
(`adpcm.py`), anything else - a bank the layout of which is still unknown, e.g.
codec 0x0A in `Emotes.sdt` - keeps the raw blocks in a `.raw` file.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import adpcm as adpcmmod

BNKL = b"BNKl"
XBOX_ADPCM = 0x14
CHUNK_TAGS = (b"SCHl", b"SCCl", b"SCDl", b"SCEl", b"MADk", b"MADe", b"MADm", b"SCEl")


class SdtError(Exception):
    pass


def align16(x):
    return (x + 0xF) & ~0xF


def atoms(blob, pos, limit):
    """PT TLV stream: (id, value|None) pairs plus the end offset; raises on truncation."""
    out = []
    while pos < limit:
        atom_id = blob[pos]
        if atom_id == 0xFF:
            return out, pos + 1
        if atom_id in (0xFC, 0xFD, 0xFE):
            out.append((atom_id, None))
            pos += 1
            continue
        if pos + 1 >= limit:
            raise SdtError(f"atom {atom_id:#04x} at {pos:#x} has no length byte")
        length = blob[pos + 1]
        pos += 2
        if length == 0xFF:
            length = struct.unpack_from(">I", blob, pos)[0]
            pos += 4
        if pos + length > limit:
            raise SdtError(f"atom {atom_id:#04x} at {pos:#x} runs past the record")
        out.append((atom_id, blob[pos:pos + length]))
        pos += length
    raise SdtError(f"TLV stream not terminated before {limit:#x}")


def be(value):
    return int.from_bytes(value, "big")


def parse_atoms(items):
    values = {atom_id: value for atom_id, value in items if value is not None}
    rec = {
        "codec": be(values[0xA0]) if 0xA0 in values else None,
        "rate": be(values[0x84]) if 0x84 in values else None,
        "samples": be(values[0x85]) if 0x85 in values else None,
        "flags": be(values[0x8C]) if 0x8C in values else None,
        "offset": be(values[0x88]) if 0x88 in values and len(values[0x88]) == 4 else None,
        "loop_start": be(values[0x86]) if 0x86 in values else None,
        "loop_end": be(values[0x87]) if 0x87 in values else None,
        "channels": be(values[0x82]) if 0x82 in values else None,
        "offset2": be(values[0x89]) if 0x89 in values and len(values[0x89]) == 4 else None,
        "atoms": [atom_id for atom_id, _ in items],
    }
    return rec


class Sdt:
    """Common view over both flavours."""

    def __init__(self, blob, name="<sdt>"):
        self.name = name
        self.blob = blob
        if blob[:4] == BNKL:
            self.kind = "bnkl"
            self._parse_bnkl()
        else:
            self.kind = "chunk"
            self._parse_chunk()

    # -- BNKl ----------------------------------------------------------
    def _parse_bnkl(self):
        if len(self.blob) < 0x18:
            raise SdtError(f"{self.name}: {len(self.blob)} bytes, shorter than the header")
        self.version, self.count = struct.unpack_from("<2H", self.blob, 4)
        self.data_start, self.tail_offset, self.reserved = struct.unpack_from("<3I", self.blob, 8)
        if self.version != 5:
            raise SdtError(f"{self.name}: BNKl version {self.version}, expected 5")
        if 0x14 + 4 * self.count > len(self.blob):
            raise SdtError(f"{self.name}: offset table ({self.count}) past EOF")
        self.table = list(struct.unpack_from(f"<{self.count}I", self.blob, 0x14))
        self.records = []
        limit_end = self.tail_offset or len(self.blob)
        record_end = 0
        for i, base in enumerate(self.table):
            pos = 0x14 + base + 4 * i
            if self.blob[pos:pos + 2] != b"PT":
                raise SdtError(f"{self.name}: record {i} at {pos:#x} has no PT tag")
            if i + 1 < self.count:
                limit = 0x14 + self.table[i + 1] + 4 * (i + 1)
            else:
                limit = limit_end
            items, end = atoms(self.blob, pos + 4, min(limit, len(self.blob)))
            record_end = max(record_end, end)
            rec = parse_atoms(items)
            rec.update(index=i, start=pos, end=end)
            self.records.append(rec)
        self.records_end = record_end
        self.data_begin = align16(record_end)
        self.data_end = limit_end
        for i, rec in enumerate(self.records):
            rec["size"] = (self.records[i + 1]["start"] if i + 1 < self.count else self.data_begin) \
                - rec["start"]

    @staticmethod
    def adpcm_size(rec):
        """Payload bytes: 36-byte blocks of 64 samples per channel."""
        if not rec["samples"]:
            return None
        block = 36 * ((rec["samples"] + 63) // 64)
        return block * (rec["channels"] or 1)

    def sound_span(self, index):
        """[offset, next higher offset) in the file, clipped to EOF.

        The last sound of a bank can live in the tail section past `data_end`,
        so the fallback bound is EOF, tightened to the ADPCM byte count when
        the sample table lets us compute it (drops trailing alignment padding).
        """
        rec = self.records[index]
        if rec["offset"] is None:
            return None
        higher = sorted(r["offset"] for r in self.records
                        if r["offset"] is not None and r["offset"] > rec["offset"])
        if higher:
            end = higher[0]
        else:
            end = len(self.blob)
            expected = self.adpcm_size(rec)
            if expected:
                end = min(end, rec["offset"] + expected)
        return rec["offset"], min(end, len(self.blob))

    def sound_payload(self, index):
        """Raw sound bytes of a BNKl record, or None when it has no offset."""
        span = self.sound_span(index)
        if span is None:
            return None
        start, end = span
        return self.blob[start:end]

    def sound_wav(self, index):
        """Playable PCM16 WAV for a record, or None plus the reason why not.

        Codec 0x14 is Xbox ADPCM: 36-byte blocks of 65 samples. Mono records are
        one block stream; the 38 stereo records store the two channels back to
        back (`0x89` marks the start of the second one), so each half is decoded
        as mono and interleaved.
        """
        rec = self.records[index]
        payload = self.sound_payload(index)
        if payload is None:
            return None, "no data offset"
        if rec["codec"] != XBOX_ADPCM:
            return None, f"codec {rec['codec']:#x} is not Xbox ADPCM"
        if not rec["rate"]:
            return None, "no sample rate"
        channels = rec["channels"] or 1
        if channels == 2 and rec["offset2"]:
            half = rec["offset2"] - rec["offset"]
            pcm = adpcmmod.decode_planar([payload[:half], payload[half:2 * half]])
        else:
            pcm = adpcmmod.decode(payload, channels=channels)
        return adpcmmod.pcm_wav(pcm, rec["rate"], channels), None

    def summary(self):
        if self.kind == "bnkl":
            tail = "none" if not self.tail_offset else f"{self.tail_offset:#x}"
            return (f"{self.name}: BNKl v{self.version}, {self.count} records, "
                    f"records end {self.records_end:#x} (data at {self.data_begin:#x}, "
                    f"header data_start {self.data_start:#x}), tail {tail}, "
                    f"size {len(self.blob)}")
        return f"{self.name}: chunk table, {self.count} entries, size {len(self.blob)}"

    # -- chunk table ---------------------------------------------------
    def _parse_chunk(self):
        if len(self.blob) < 4:
            raise SdtError(f"{self.name}: {len(self.blob)} bytes")
        self.count = struct.unpack_from("<I", self.blob, 0)[0]
        if 4 + 8 * self.count > len(self.blob):
            raise SdtError(f"{self.name}: table of {self.count} entries past EOF")
        self.entries = []
        for i in range(self.count):
            offset, duration_ms = struct.unpack_from("<2I", self.blob, 4 + 8 * i)
            self.entries.append({"index": i, "offset": offset, "duration_ms": duration_ms})
        self.records = self.entries

    def entry_atoms(self, index):
        entry = self.entries[index]
        pos = entry["offset"]
        if self.blob[pos:pos + 4] != b"SCHl":
            raise SdtError(f"{self.name}: entry {index} at {pos:#x} is not an SCHl chunk")
        items, _ = atoms(self.blob, pos + 12, min(len(self.blob), pos + 0x200))
        return items


def iter_sdt(sources, entry=None):
    for source in sources:
        path = Path(source)
        if path.is_file() and path.suffix.lower() == ".sdt":
            yield path.name, path.read_bytes()
            continue
        if path.is_dir():
            for item in sorted(path.rglob("*.sdt")):
                yield str(item), item.read_bytes()
            continue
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
            raise SdtError(f"{source}: not a .sdt file, directory, .ark or .viv archive")
        for name, blob in pairs:
            if not name.lower().endswith(".sdt"):
                continue
            if entry and entry.lower() not in name.lower():
                continue
            yield name, blob


def cmd_info(args):
    for source in args.sources:
        for name, blob in iter_sdt([source], args.entry):
            try:
                sdt = Sdt(blob, name)
            except SdtError as error:
                print(f"FAIL {error}")
                continue
            print(sdt.summary())
            if sdt.kind == "bnkl":
                codecs = sorted({r["codec"] for r in sdt.records})
                rates = sorted({r["rate"] for r in sdt.records})
                samples = sum(r["samples"] or 0 for r in sdt.records)
                print(f"  data [{sdt.data_begin:#x}, {sdt.data_end:#x}) = "
                      f"{sdt.data_end - sdt.data_begin} B, samples {samples}, "
                      f"codecs {[hex(c) for c in codecs if c is not None]}, rates {rates}")
                if sdt.tail_offset:
                    print(f"  tail size {len(blob) - sdt.tail_offset} == data_start "
                          f"{sdt.data_start} ({len(blob) - sdt.tail_offset == sdt.data_start})")
            else:
                print(f"  offsets {sdt.entries[0]['offset']:#x}..{sdt.entries[-1]['offset']:#x}, "
                      f"duration {sum(e['duration_ms'] for e in sdt.entries)} ms")


def cmd_records(args):
    sdt = Sdt(Path(args.src).read_bytes(), args.src)
    if sdt.kind == "bnkl":
        print(f"# {sdt.summary()}")
        header = "idx   at      len  codec  rate  samples  flags   offset   loop      atoms"
        print(header)
        for rec in sdt.records[:args.limit]:
            loop = ""
            if rec["loop_start"] is not None or rec["loop_end"] is not None:
                loop = f"{rec['loop_start']}..{rec['loop_end']}"
            print(f"{rec['index']:4d} {rec['start']:#7x} {rec['size']:5d} "
                  f"{rec['codec']:#6x} {rec['rate'] or 0:6d} {rec['samples'] or 0:8d} "
                  f"{rec['flags'] or 0:#6x} {rec['offset'] or 0:#8x} {loop:9s} "
                  f"{' '.join(f'{a:02x}' for a in rec['atoms'])}")
    else:
        print(f"# {sdt.summary()}")
        print("idx   offset   duration_ms  rate  samples  codec")
        for entry in sdt.entries[:args.limit]:
            try:
                rec = parse_atoms(sdt.entry_atoms(entry["index"]))
            except SdtError as error:
                print(f"{entry['index']:4d} {entry['offset']:#8x} ERROR {error}")
                continue
            print(f"{entry['index']:4d} {entry['offset']:#8x} {entry['duration_ms']:10d} "
                  f"{rec['rate'] or 0:6d} {rec['samples'] or 0:8d} {rec['codec'] or 0:#6x}")


def cmd_audio(args):
    sdt = Sdt(Path(args.src).read_bytes(), args.src)
    if sdt.kind != "bnkl":
        raise SdtError("audio extraction is only defined for BNKl banks")
    rec = sdt.records[args.index]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if args.wav:
        blob, reason = sdt.sound_wav(args.index)
        if blob is None:
            raise SdtError(f"record {args.index}: {reason}")
        out.write_bytes(blob)
        fields = adpcmmod.wav_fields(blob)
        print(f"record {args.index}: PCM16 {fields['samples']} samples @ {rec['rate']} Hz, "
              f"{fields['channels']} ch, {fields['bytes']} B -> {out}")
        return
    span = sdt.sound_span(args.index)
    if span is None:
        raise SdtError(f"record {args.index} has no 0x88 offset")
    start, end = span
    out.write_bytes(sdt.blob[start:end])
    print(f"record {args.index}: {start:#x}..{end:#x} ({end - start} B), "
          f"{rec['samples']} samples @ {rec['rate']} Hz, codec {rec['codec']:#x} -> {out}")


def cmd_extract(args):
    sdt = Sdt(Path(args.src).read_bytes(), args.src)
    if sdt.kind != "bnkl":
        raise SdtError("extract writes sound banks only; chunk tables use `chunks`")
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"source": sdt.name, "kind": "bnkl", "records": []}
    waves = raws = 0
    for rec in sdt.records:
        blob, reason = sdt.sound_wav(rec["index"])
        kind = "wav" if blob is not None else "raw"
        name = f"{rec['index']:05d}.{kind}"
        if blob is None:
            blob = sdt.sound_payload(rec["index"])
            if blob is None:
                manifest["records"].append({"index": rec["index"], "skipped": True,
                                            "reason": reason})
                continue
        else:
            reason = None
        (out / name).write_bytes(blob)
        manifest["records"].append({
            "index": rec["index"], "file": name, "kind": kind, "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(), "reason": reason,
            "samples": rec["samples"], "rate": rec["rate"],
            "channels": rec["channels"] or 1, "codec": rec["codec"],
            "loop_start": rec["loop_start"], "loop_end": rec["loop_end"]})
        waves += kind == "wav"
        raws += kind == "raw"
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                       encoding="utf-8")
    print(f"output         {out} ({waves} WAV, {raws} raw)")


def cmd_verify(args):
    failed = banks = entries = 0
    for source in args.sources:
        for name, blob in iter_sdt([source], args.entry):
            try:
                sdt = Sdt(blob, name)
            except SdtError as error:
                print(f"FAIL {name}: {error}")
                failed += 1
                continue
            problems = []
            if sdt.kind == "bnkl":
                banks += 1
                if sdt.reserved != 0:
                    problems.append(f"reserved {sdt.reserved:#x} != 0")
                if sdt.tail_offset:
                    if sdt.data_start != sdt.data_begin:
                        problems.append(f"data_start {sdt.data_start:#x} != "
                                        f"align16(records end) {sdt.data_begin:#x}")
                    tail = len(blob) - sdt.tail_offset
                    if tail != sdt.data_start:
                        problems.append(f"tail size {tail} != data_start {sdt.data_start}")
                elif sdt.data_start != len(blob):
                    problems.append(f"no tail but data_start {sdt.data_start:#x} "
                                    f"!= size {len(blob):#x}")
                for rec in sdt.records:
                    if rec["offset"] is None:
                        problems.append(f"record {rec['index']} has no 0x88 offset")
                        break
                    if not (sdt.data_begin <= rec["offset"] < len(blob)):
                        problems.append(f"record {rec['index']} offset {rec['offset']:#x} "
                                        f"outside the data area")
                        break
                    if rec["samples"] is None or rec["rate"] is None:
                        problems.append(f"record {rec['index']} lacks samples/rate")
                        break
                for rec in sdt.records:
                    span = sdt.sound_span(rec["index"])
                    if span is None:
                        continue
                    if span[1] <= span[0]:
                        problems.append(f"record {rec['index']} at {rec['offset']:#x} has an "
                                        f"empty span (EOF {len(blob):#x})")
                        break
                    expected = sdt.adpcm_size(rec)
                    if rec["codec"] == 0x14 and expected and span[1] - span[0] < expected:
                        problems.append(f"record {rec['index']} span "
                                        f"{span[1] - span[0]} < {expected} ADPCM bytes")
                        break
                # 36-byte ADPCM blocks: 64 samples per block
                ratios = []
                for rec in sdt.records:
                    span = sdt.sound_span(rec["index"])
                    if span and rec["samples"]:
                        ratios.append((span[1] - span[0]) / rec["samples"])
                if ratios:
                    ratio = sorted(ratios)[len(ratios) // 2]
                    if not 0.5 <= ratio <= 1.2:
                        problems.append(f"median bytes/sample {ratio:.3f} out of range")
            else:
                entries += 1
                chunked = 0
                for entry in sdt.entries:
                    pos = entry["offset"]
                    if blob[pos:pos + 4] != b"SCHl":
                        problems.append(f"entry {entry['index']} at {pos:#x} is not SCHl")
                        break
                    rec = parse_atoms(sdt.entry_atoms(entry["index"]))
                    if rec["samples"] is None or rec["rate"] is None:
                        problems.append(f"entry {entry['index']} lacks samples/rate")
                        break
                    expected = rec["samples"] * 1000 // rec["rate"]
                    if abs(entry["duration_ms"] - expected) > 2:
                        problems.append(f"entry {entry['index']} duration "
                                        f"{entry['duration_ms']} != {expected}")
                        break
                    chunked += 1
                if chunked != sdt.count:
                    problems.append(f"only {chunked}/{sdt.count} entries verified")
            if problems:
                failed += 1
                print(f"FAIL {name}: " + "; ".join(problems))
            elif args.verbose:
                print(f"OK   {sdt.summary()}")
    print(f"# {banks} BNKl banks + {entries} chunk-table banks, {failed} failed")
    return 1 if failed else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="See the module docstring for the format spec.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("info", help="header and geometry per file")
    s.add_argument("sources", nargs="+")
    s.add_argument("--entry", help="substring filter on the archive entry name")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("records", help="per-sound records / table entries")
    s.add_argument("src")
    s.add_argument("--limit", type=int, default=40)
    s.set_defaults(func=cmd_records)

    s = sub.add_parser("audio", help="write one BNKl sound (raw blocks or --wav)")
    s.add_argument("src")
    s.add_argument("--index", type=int, required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--wav", action="store_true",
                   help="decode Xbox ADPCM to a playable PCM16 WAV")
    s.set_defaults(func=cmd_audio)

    s = sub.add_parser("extract", help="write every BNKl sound of a bank")
    s.add_argument("src")
    s.add_argument("output")
    s.set_defaults(func=cmd_extract)

    s = sub.add_parser("verify", help="check every .sdt in files, dirs, .ark, .viv")
    s.add_argument("sources", nargs="+")
    s.add_argument("--entry")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    try:
        return args.func(args) or 0
    except (SdtError, OSError, struct.error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
