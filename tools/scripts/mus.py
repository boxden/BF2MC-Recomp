#!/usr/bin/env python3
"""`.mus` music streams and hotswap beds (EV-0113).

    16 files: `Data[2-4]/border/Levels/*/Music.mus`, `.../HSwapStr.mus`,
    `.../HSwapB0.mus`.

    +0x000  u32 header word (differs per file; not CRC32/Adler32/FNV/sum of
            the body — meaning not identified)
    +0x004  zero up to +0x100 (16/16 files)
    +0x100  body: either an embedded "BNKl" bank (4 x HSwapB0.mus) or a
            sequence of chunk groups, each starting on a 0x80 boundary

Chunk group (5 998 groups: 2 998 GSTR + 3 000 PT)
------------------------------------------------
    "SCHl" u32 size, payload:
        GSTR: "GSTR" u32 0x40000001, then TLV atoms (the `mad.py` stream)
        PT:   "PT" u16 7,           then the same TLV atoms
        atoms: 0x85 samples, 0x82 channels, 0x84 sample rate, 0xA0 codec,
               0x8C flags, 0x06/0x05/0x13 misc; 0xFF terminates
    "SCCl" u32 12, u32 count       (big-endian for GSTR, little-endian for PT)
    count x "SCDl" u32 size, block:
        GSTR: u32 samples (BE), u32 channel_offset[channels] (BE), data
        PT:   u32 samples (LE), u32 0 (LE), data (single interleaved stream)
    "SCEl" u32 8                    end marker
    zero padding to the next 0x80 boundary

GSTR blocks store one data slice per channel (offsets[0] = 0, strictly
increasing, offsets[-1] <= data size); PT blocks (codec 0x17, 44.1 kHz) carry
one interleaved stream even though the header says channels = 2.

GSTR slices are the SCDl codec 0x0A bitstream in its streaming framing (EV-0117):
`ceil(samples / 28)` groups of 15 bytes - 61 for a `0xEE` escape - and no 4-byte
predictor state, which instead continues from the previous block of the same
channel. `mad.py` uses the same bitstream with a per-block state header. Every
one of the 132 822 GSTR slices in the corpus parses exactly under that rule
(0..1 trailing zero pad bytes), and the predictor state is what the engine keeps
in the decoder object, so `extract` writes GSTR groups as playable PCM16 WAV.
PT bodies are MPEG-1 Layer III granule records (EV-0118); `ptl3.py` rebuilds the
same samples and `extract` writes those groups as WAV too, with the raw PCM
records the blocks carry spliced over the reconstruction where the console plays
them.

The embedded BNKl bank (HSwapB0.mus, codec 0x0A, 4-5 sounds) is parsed with
`sdt.py` relative to the start of the body; its records do not follow the SCDl
block law (EV-0116) and stay `.raw`.

Corpus (2026-11-01): 16 files / 5 998 groups / 186 401 SCDl blocks /
579 007 948 data bytes; every group chain consumes its file exactly, all
padding is zero, every block sample sum equals the SCHl 0x85 atom.

Usage:
  python tools/scripts/mus.py info assets/iso_archives/Data4/border/Levels/Zone_03b/Music.mus
  python tools/scripts/mus.py dump <file> --limit 20
  python tools/scripts/mus.py extract <file> assets/mus_out
  python tools/scripts/mus.py verify <file-or-dir> [...]
"""
import argparse
import array
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adpcm as adpcmmod
import mad
import scdl as scdlmod
import sdt

BNKL = b"BNKl"
CHUNK_TAGS = (b"SCHl", b"SCCl", b"SCDl", b"SCEl")
BODY = 0x100
ALIGN = 0x80


class MusError(Exception):
    pass


def align80(value):
    return (value + ALIGN - 1) & ~(ALIGN - 1)


class Block:
    """One SCDl chunk: sample count, channel offsets and its data slices."""

    def __init__(self, blob, offset, size, layout, channels):
        self.blob = blob
        self.offset = offset
        self.size = size
        self.end = offset + size
        self.layout = layout
        if layout == "GSTR":
            if size < 12 + 4 * channels:
                raise MusError(f"SCDl at {offset:#x}: size {size} < header")
            self.sample_count = struct.unpack_from(">I", blob, offset + 8)[0]
            self.offsets = [struct.unpack_from(">I", blob, offset + 12 + 4 * i)[0]
                            for i in range(channels)]
            self.data_offset = offset + 12 + 4 * channels
        else:
            if size < 16:
                raise MusError(f"SCDl at {offset:#x}: size {size} < header")
            self.sample_count = struct.unpack_from("<I", blob, offset + 8)[0]
            self.offsets = [struct.unpack_from("<I", blob, offset + 12)[0]]
            self.data_offset = offset + 16
        self.data_size = self.end - self.data_offset

    def slices(self):
        base = self.data_offset
        if len(self.offsets) == 1:
            return [(base + self.offsets[0], base + self.data_size)]
        out = []
        for i, start in enumerate(self.offsets):
            end = self.offsets[i + 1] if i + 1 < len(self.offsets) else self.data_size
            out.append((base + start, base + end))
        return out

    def problems(self, index):
        out = []
        if self.offsets[0] != 0:
            out.append(f"block {index}: first offset {self.offsets[0]} != 0")
        for i in range(len(self.offsets) - 1):
            if self.offsets[i] >= self.offsets[i + 1]:
                out.append(f"block {index}: offsets not increasing {self.offsets}")
                break
        if self.offsets[-1] > self.data_size:
            out.append(f"block {index}: last offset {self.offsets[-1]} > "
                       f"data {self.data_size}")
        for start, end in self.slices():
            if end <= start:
                out.append(f"block {index}: empty slice")
                break
        if self.layout == "GSTR":
            out.extend(self.framing_problems(index))
        return out

    def framing_problems(self, index):
        """Codec 0x0A streaming law: exactly ceil(samples/28) groups of 15 bytes
        (61 for a 0xEE escape), then 0..1 zero pad bytes, no state header."""
        out = []
        need = -(-self.sample_count // scdlmod.GROUP_SAMPLES)
        for channel, (start, end) in enumerate(self.slices()):
            blob = self.blob[start:end]
            try:
                groups, _, pos = scdlmod.scan_groups(blob, self.sample_count)
            except scdlmod.ScdlError as error:
                out.append(f"block {index} ch{channel}: {error}")
                continue
            if groups != need:
                out.append(f"block {index} ch{channel}: {groups} groups != {need}")
            elif pos != len(blob) and not (pos + 1 == len(blob) and blob[pos] == 0):
                out.append(f"block {index} ch{channel}: {len(blob) - pos} "
                           f"trailing bytes after {groups} groups")
        return out


class Group:
    def __init__(self, blob, index, offset, schl_size, layout, atoms, blocks,
                 raw_end, pad):
        self.blob = blob
        self.index = index
        self.offset = offset
        self.schl_size = schl_size
        self.layout = layout
        self.atoms = atoms
        self.blocks = blocks
        self.raw_end = raw_end
        self.pad = pad
        values = {a.id: a.value for a in atoms if a.value is not None}
        self.channels = values.get(0x82) or 1
        self.sample_rate = values.get(0x84) or 0
        self.samples = values.get(0x85) or 0
        self.codec = values.get(0xA0)
        self.flags = values.get(0x8C)
        self.stream_count = len(blocks[0].offsets) if blocks else 0
        self.data_bytes = sum(b.data_size for b in blocks)
        self.interleaved = layout == "PT"

    @property
    def end(self):
        return self.raw_end + self.pad

    def stream_bytes(self, channel):
        out = bytearray()
        for block in self.blocks:
            start, end = block.slices()[channel]
            out += self.blob[start:end]
        return bytes(out)

    def stream_size(self, channel):
        return sum(end - start for start, end in
                   (block.slices()[channel] for block in self.blocks))

    @property
    def sample_total(self):
        return sum(block.sample_count for block in self.blocks)

    @property
    def audio_channels(self):
        """Channels of the WAV: one GSTR slice per channel, one PT stream channel."""
        return self.channels if self.layout == "PT" else self.stream_count

    @property
    def wav_bytes(self):
        """Size of the PCM16 WAV that audio_wav() writes for this group."""
        return 44 + 2 * self.audio_channels * self.sample_total

    def audio_wav(self):
        """Playable PCM16 WAV of this group.

        GSTR: the SCDl slices decoded as one continuous stream per channel
        (codec 0x0A without its per-block state header).
        PT: the MPEG-1 Layer III reconstruction of codec 0x17 with the raw PCM
        records spliced over it, cut to the blocks' sample counts behind the
        1105-sample priming the engine discards (EV-0118).
        """
        if not self.sample_rate:
            raise MusError(f"group {self.index}: no sample rate")
        if self.layout == "PT":
            import ptl3 as ptl3mod
            stream, problems = ptl3mod.group_pcm16(self, ptl3mod.default_tables())
            if problems:
                raise MusError(f"group {self.index}: " + "; ".join(problems[:3]))
            if len(stream) != self.sample_total:
                raise MusError(f"group {self.index}: decoded {len(stream)} "
                               f"samples, blocks say {self.sample_total}")
            if stream.shape[1] != self.audio_channels:
                raise MusError(f"group {self.index}: decoded {stream.shape[1]} "
                               f"channels, atom says {self.audio_channels}")
            return adpcmmod.pcm_wav(ptl3mod.pcm16_bytes(stream), self.sample_rate,
                                    stream.shape[1])
        if self.layout != "GSTR":
            raise MusError(f"group {self.index}: layout {self.layout}, codec "
                           f"{self.codec if self.codec is not None else '?'}: "
                           f"no decoder")
        sides = []
        for channel in range(self.stream_count):
            state = (0.0, 0.0)
            side = array.array("f")
            for block in self.blocks:
                start, end = block.slices()[channel]
                values, state, _ = scdlmod.decode_stream(self.blob[start:end],
                                                         block.sample_count, state)
                side.extend(values)
            if len(side) != self.sample_total:
                raise MusError(f"group {self.index} ch{channel}: decoded "
                               f"{len(side)} samples, blocks say {self.sample_total}")
            sides.append(side)
        return adpcmmod.pcm_wav(scdlmod.interleave(sides), self.sample_rate,
                                self.stream_count)

    def problems(self):
        out = []
        total = self.sample_total
        if total != self.samples:
            out.append(f"samples {total} != SCHl total {self.samples}")
        if not self.blocks:
            out.append("group has no SCDl blocks")
        for i, block in enumerate(self.blocks):
            out.extend(block.problems(i))
        if self.layout == "PT":
            out.extend(self.pt_framing_problems())
        if self.pad and any(self.blob[self.raw_end:self.raw_end + self.pad]):
            out.append(f"nonzero padding after SCEl at {self.raw_end:#x}")
        return out

    def pt_framing_problems(self):
        """PT (codec 0x17) granule law: section 2.4 of `03_formats/mus.md` (EV-0118)."""
        import pt
        out = []
        last = len(self.blocks) - 1
        for i, block in enumerate(self.blocks):
            blob = self.blob[block.data_offset:block.data_offset + block.data_size]
            role = "first" if i == 0 else "last" if i == last else "middle"
            _records, problems = pt.block_law(blob, self.channels,
                                              block.sample_count, role, i)
            out.extend(f"block {i}: {p}" for p in problems)
        return out

    def summary(self):
        return (f"{self.index:5d} {self.offset:#9x} {self.layout:4s} "
                f"codec {self.codec if self.codec is not None else '-':>4} "
                f"{self.channels} ch {self.sample_rate:5d} Hz "
                f"{self.samples:9d} samples {len(self.blocks):4d} blocks")


class Mus:
    def __init__(self, blob, name="<memory>"):
        if len(blob) < BODY + 4:
            raise MusError(f"{name}: {len(blob)} bytes, shorter than the 0x100 body")
        self.blob = blob
        self.name = name
        self.header_word = struct.unpack_from("<I", blob, 0)[0]
        self.header_zero = blob[4:BODY] == b"\x00" * (BODY - 4)
        self._problems = []
        body = blob[BODY:]
        if body[:4] == BNKL:
            self.kind = "bnkl"
            self.bank = sdt.Sdt(body, name)
            self.groups = []
        else:
            self.kind = "groups"
            self.bank = None
            self.groups = []
            self._parse_groups()

    def _parse_groups(self):
        blob = self.blob
        pos = BODY
        while pos < len(blob):
            start = pos
            if blob[pos:pos + 4] != b"SCHl":
                raise MusError(f"{self.name}: expected SCHl at {pos:#x}")
            if pos + 8 > len(blob):
                raise MusError(f"{self.name}: truncated SCHl at {pos:#x}")
            schl_size = struct.unpack_from("<I", blob, pos + 4)[0]
            if schl_size < 12 or pos + schl_size > len(blob):
                raise MusError(f"{self.name}: bad SCHl size {schl_size} at {pos:#x}")
            payload = pos + 8
            if blob[payload:payload + 4] == b"GSTR":
                layout = "GSTR"
                atom_start = payload + 8
            elif blob[payload:payload + 2] == b"PT":
                layout = "PT"
                atom_start = payload + 4
            else:
                raise MusError(f"{self.name}: unknown SCHl layout at {pos:#x} "
                               f"{blob[payload:payload + 4]!r}")
            try:
                atoms = mad.parse_atoms(blob, atom_start, pos + schl_size)
            except mad.MadError as error:
                raise MusError(f"{self.name}: group {len(self.groups)}: {error}")
            values = {a.id: a.value for a in atoms if a.value is not None}
            channels = values.get(0x82) or 1
            pos += schl_size
            if blob[pos:pos + 4] != b"SCCl":
                raise MusError(f"{self.name}: expected SCCl at {pos:#x}")
            sccl_size = struct.unpack_from("<I", blob, pos + 4)[0]
            if sccl_size < 12 or pos + sccl_size > len(blob):
                raise MusError(f"{self.name}: bad SCCl size {sccl_size} at {pos:#x}")
            raw = blob[pos + 8:pos + 12]
            count = int.from_bytes(raw, "big") if layout == "GSTR" else \
                struct.unpack("<I", raw)[0]
            pos += sccl_size
            blocks = []
            for _ in range(count):
                if blob[pos:pos + 4] != b"SCDl":
                    raise MusError(f"{self.name}: group {len(self.groups)}: expected "
                                   f"SCDl at {pos:#x}, found {blob[pos:pos + 4]!r}")
                block_size = struct.unpack_from("<I", blob, pos + 4)[0]
                if block_size < 16 or pos + block_size > len(blob):
                    raise MusError(f"{self.name}: bad SCDl size {block_size} at "
                                   f"{pos:#x}")
                blocks.append(Block(blob, pos, block_size, layout, channels))
                pos += block_size
            if blob[pos:pos + 4] != b"SCEl":
                raise MusError(f"{self.name}: group {len(self.groups)}: expected "
                               f"SCEl at {pos:#x}, found {blob[pos:pos + 4]!r}")
            scel_size = struct.unpack_from("<I", blob, pos + 4)[0]
            if scel_size != 8:
                raise MusError(f"{self.name}: SCEl size {scel_size} at {pos:#x}")
            pos += scel_size
            raw_end = pos
            end = align80(pos)
            if end > len(blob):
                raise MusError(f"{self.name}: group {len(self.groups)} padding "
                               f"runs past EOF ({raw_end:#x} -> {end:#x})")
            group = Group(blob, len(self.groups), start, schl_size, layout, atoms,
                          blocks, raw_end, end - raw_end)
            self.groups.append(group)
            pos = end
        if pos != len(blob):
            raise MusError(f"{self.name}: groups end at {pos:#x}, file {len(blob):#x}")

    def problems(self):
        out = list(self._problems)
        if not self.header_zero:
            out.append("header bytes 0x04..0x100 are not zero")
        if self.kind == "bnkl":
            if self.bank.kind != "bnkl":
                out.append("body is not a BNKl bank")
                return out
            for rec in self.bank.records:
                span = self.bank.sound_span(rec["index"])
                if span is None or span[1] <= span[0]:
                    out.append(f"record {rec['index']}: empty span")
                if rec["samples"] is None or rec["rate"] is None:
                    out.append(f"record {rec['index']}: no samples/rate")
        else:
            for group in self.groups:
                out.extend(f"group {group.index}: {item}"
                           for item in group.problems())
        return out

    def group_count(self):
        return len(self.groups)

    def block_count(self):
        return sum(len(group.blocks) for group in self.groups)

    def data_bytes(self):
        if self.kind == "bnkl":
            return sum(self.bank.sound_span(r["index"])[1] -
                       self.bank.sound_span(r["index"])[0] for r in self.bank.records)
        return sum(group.data_bytes for group in self.groups)

    @staticmethod
    def stream_name(group, channel):
        suffix = f"_ch{channel}" if group.stream_count > 1 else ""
        return f"groups/{group.index:05d}{suffix}.bin"

    def outputs(self):
        """Yield one dict per extracted file: kind, name, size and source.

        Every group becomes a playable PCM16 WAV - GSTR through the SCDl
        decoder, PT through the Layer III backend (EV-0118); BNKl records stay
        raw.
        """
        if self.kind == "bnkl":
            for rec in self.bank.records:
                span = self.bank.sound_span(rec["index"])
                if span is None:
                    continue
                yield {"kind": "record", "name": f"records/{rec['index']:05d}.raw",
                       "size": span[1] - span[0], "record": rec, "span": span}
            return
        for group in self.groups:
            if group.layout in ("GSTR", "PT"):
                yield {"kind": "wav", "name": f"groups/{group.index:05d}.wav",
                       "size": group.wav_bytes, "group": group}
            else:
                yield {"kind": "stream", "name": self.stream_name(group, 0),
                       "size": group.stream_size(0), "group": group, "channel": 0}

    def summary(self):
        if self.kind == "bnkl":
            return (f"{self.name}: header {self.header_word:#010x}, embedded "
                    f"BNKl v{self.bank.version}, {self.bank.count} records, "
                    f"{len(self.blob)} bytes")
        layouts = {group.layout for group in self.groups}
        return (f"{self.name}: header {self.header_word:#010x}, "
                f"{len(self.groups)} groups ({'/'.join(sorted(layouts))}), "
                f"{self.block_count()} blocks, {self.data_bytes()} data bytes, "
                f"{len(self.blob)} bytes")


def iter_mus(sources):
    for source in sources:
        path = Path(source)
        if path.is_file() and path.suffix.lower() == ".mus":
            yield path.name, path.read_bytes()
            continue
        if path.is_dir():
            for item in sorted(path.rglob("*.mus")):
                yield str(item), item.read_bytes()
            continue
        suffix = path.suffix.lower()
        if suffix in (".viv", ".ark"):
            if suffix == ".viv":
                from viv import Big4
                archive = Big4(path)
                pairs = ((e.name, archive.data[e.offset:e.end]) for e in archive.entries)
            else:
                from ark import Ark
                archive = Ark(path)
                pairs = ((e.name, archive.read(e)) for e in archive.entries)
            for name, blob in pairs:
                if name.lower().endswith(".mus"):
                    yield name, blob
            continue
        raise MusError(f"{source}: not a .mus file, directory, .viv or .ark")


def cmd_info(args):
    for source in args.sources:
        for name, blob in iter_mus([source]):
            try:
                mus = Mus(blob, name)
            except (MusError, sdt.SdtError) as error:
                print(f"FAIL {error}")
                continue
            print(mus.summary())
            if mus.kind == "bnkl":
                rates = sorted({r["rate"] for r in mus.bank.records})
                print(f"  codecs {sorted({r['codec'] for r in mus.bank.records})}, "
                      f"rates {rates}, samples "
                      f"{sum(r['samples'] or 0 for r in mus.bank.records)}")
            else:
                rates = sorted({g.sample_rate for g in mus.groups})
                samples = sum(g.samples for g in mus.groups)
                print(f"  rates {rates}, samples {samples}, "
                      f"layouts {sorted({g.layout for g in mus.groups})}")
                print(f"  coverage {mus.groups[-1].end:#x} == {len(blob):#x} "
                      f"({mus.groups[-1].end == len(blob)})")
            issues = mus.problems()
            print(f"  structure {'OK' if not issues else 'PROBLEMS'}")
            for issue in issues[:10]:
                print(f"    - {issue}")


def cmd_dump(args):
    mus = Mus(Path(args.src).read_bytes(), args.src)
    if mus.kind != "groups":
        raise MusError("dump is only defined for group streams")
    print(f"# {mus.summary()}")
    header = ("idx      at     start layout codec ch   rate   samples blocks")
    print(header)
    for group in mus.groups[:args.limit]:
        print(f"{group.index:5d} {group.offset:#9x} {group.raw_end - group.offset:9d} "
              f"{group.layout:6s} {str(group.codec if group.codec is not None else '-'):>5s} "
              f"{group.channels:2d} {group.sample_rate:6d} {group.samples:9d} "
              f"{len(group.blocks):6d}")
    if args.blocks:
        for group in mus.groups[:args.limit]:
            for index, block in enumerate(group.blocks):
                print(f"  g{group.index:04d} b{index:04d} {block.offset:#9x} "
                      f"{block.size:6d} {block.sample_count:6d} {block.offsets}")


def cmd_extract(args):
    mus = Mus(Path(args.src).read_bytes(), args.src)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"source": mus.name, "size": len(mus.blob),
                "header_word": mus.header_word, "kind": mus.kind}
    wavs = streams = records = 0
    written = 0
    if mus.kind == "bnkl":
        manifest["bnkl"] = {"version": mus.bank.version, "records": []}
    else:
        manifest["groups"] = [
            {"index": group.index, "offset": group.offset,
             "raw_end": group.raw_end, "end": group.end,
             "layout": group.layout, "codec": group.codec,
             "channels": group.channels, "output": None,
             "sample_rate": group.sample_rate, "samples": group.samples,
             "interleaved": group.interleaved, "blocks": len(group.blocks)}
            for group in mus.groups]
    for item in mus.outputs():
        if item["kind"] == "record":
            rec = item["record"]
            start, end = item["span"]
            data = mus.bank.blob[start:end]
            manifest["bnkl"]["records"].append({
                "index": rec["index"], "file": item["name"], "size": len(data),
                "samples": rec["samples"], "rate": rec["rate"],
                "channels": rec["channels"], "codec": rec["codec"],
                "sha256": hashlib.sha256(data).hexdigest()})
            records += 1
        else:
            group = item["group"]
            if item["kind"] == "wav":
                data = group.audio_wav()
                wavs += 1
            else:
                data = group.stream_bytes(item["channel"])
                streams += 1
            entry = {"file": item["name"], "kind": item["kind"],
                     "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            if item["kind"] == "stream":
                entry["channel"] = item["channel"]
            if manifest["groups"][group.index]["output"] is not None:
                raise MusError(f"group {group.index}: two outputs planned")
            manifest["groups"][group.index]["output"] = entry
        target = out / item["name"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written += len(data)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                       encoding="utf-8")
    print(f"groups         {len(mus.groups)}")
    print(f"wav            {wavs}")
    print(f"raw streams    {streams}")
    print(f"records        {records}")
    print(f"bytes          {written}")
    print(f"output         {out}")


def cmd_verify(args):
    total = 0
    failed = 0
    for source in args.sources:
        for name, blob in iter_mus([source]):
            total += 1
            try:
                mus = Mus(blob, name)
                issues = mus.problems()
            except (MusError, sdt.SdtError) as error:
                print(f"FAIL {error}")
                failed += 1
                continue
            if issues:
                failed += 1
                print(f"FAIL {name}")
                for issue in issues[:12]:
                    print(f"  - {issue}")
            elif args.verbose:
                print(f"OK   {mus.summary()}")
    print(f"{'PASS' if not failed else 'FAIL'}: {total - failed}/{total} .mus files OK")
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="See the module docstring for the format spec.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="header, group and block counts")
    p_info.add_argument("sources", nargs="+")
    p_info.set_defaults(func=cmd_info)

    p_dump = sub.add_parser("dump", help="per-group table (and optionally blocks)")
    p_dump.add_argument("src")
    p_dump.add_argument("--limit", type=int, default=40)
    p_dump.add_argument("--blocks", action="store_true")
    p_dump.set_defaults(func=cmd_dump)

    p_extract = sub.add_parser("extract", help="write per-group streams + manifest")
    p_extract.add_argument("src")
    p_extract.add_argument("output")
    p_extract.set_defaults(func=cmd_extract)

    p_verify = sub.add_parser("verify", help="check every .mus in files, dirs, .viv, .ark")
    p_verify.add_argument("sources", nargs="+")
    p_verify.add_argument("-v", "--verbose", action="store_true")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    try:
        return args.func(args) or 0
    except (MusError, sdt.SdtError, OSError, struct.error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
