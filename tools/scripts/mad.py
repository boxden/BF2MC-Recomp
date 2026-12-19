#!/usr/bin/env python3
"""EA MAD/ASF media container reader for BF2MC (EV-0095).

Both .mad and .asf use the same chunk stream. A chunk is a 4-byte magic and a
u32 size that includes the 8-byte header.

Video chunks (frames):
    +0x00  char[4]  "MADk" (I), "MADm" (P), "MADe" (B)
    +0x04  u32 LE  chunk size (8 + payload)
    +0x08  u32 LE  reserved (0)
    +0x0C  u32 LE  frame duration in 1/65535 ms (0x215DE0 -> 33.37 ms, 29.97 fps)
    +0x10  u16 LE  width
    +0x12  u16 LE  height
    +0x14  u8      codec version (2)
    +0x15  u8      quality / quantizer (passed to the decoder)
    +0x16  u16 LE  frame type: 1 = I ("MADk"), 0 = P ("MADm"), 2 = B ("MADe")
    +0x18          codec payload

Audio chunks:
    SCHl  stream header. Payload begins with "PT" (or "GSTR"); after the 4-byte
          prefix comes a TLV atom stream (only for "PT"):
            u8 id, u8 len, len bytes value (big-endian), 0xFC padding skip,
            0xFF = end, 0xFD/0xFE = separator, len 0xFF = u32 BE extended length
          Atoms: 0x82 channels, 0x84 sample rate, 0x85 total samples,
                 0x8C flags, 0xA0 codec field; 0x00/0x06/0x0B unknown.
    SCCl  u32 count of following SCDl chunks.
    SCDl  audio block:
            +0x08 u32 sample count
            +0x0C u32 channel offsets[channels] (relative to +0x0C+4*channels)
            data  per-channel compressed blocks
          Chunk size = 12 + 4*channels + sum(block sizes).
          Each channel block (codec 0x0A, see scdl.py):
            +0x00 i16 LE x[n-1], +0x02 i16 LE x[n-2]   linear-prediction state
            +0x04 groups of 15 bytes: 1 header (hi nibble = coefficient index,
                  lo nibble = residual row) + 14 bytes of two 4-bit residuals
                  = 28 samples; 0xEE starts a 61-byte raw big-endian int16 group
            size = 4 + 15 * ceil(samples / 28), padded to a 4-byte boundary
          Measured over all 96 720 channel blocks of the corpus.  `problems()`
          asserts that law; a stream that used escape groups would break it and
          is worth investigating rather than silently accepting (none of the
          corpus files emits one).
    SCEl  end marker, empty (size 8).

The engine parses these chunks in Default.xbe: FUN_001b055c dispatches
SCHl/SCDl/SCEl, FUN_002f6bd5/6dd6 dispatch MADk/MADm/MADe
("MAD_CODEC_INTERNAL::CreateIorP/CreateB"), and FUN_002f6c37 computes
fps = 1000 / (field * 1/65535). Audio reaches scdl's decoder through
FUN_0015eddb -> FUN_0015eaa2 -> FUN_0015f5f8 -> FUN_0015d6fb (codec byte),
which picks slot 5 == FUN_00167632 for codec 10.

`extract` writes audio as a playable PCM16 WAV (audio/stream.wav) and video
frames as raw elementary chunks.

Usage:
  python tools/scripts/mad.py info assets/viv_probe/Localisation/act_1_briefing.mad
  python tools/scripts/mad.py info assets/viv_probe/Localisation/act_1_briefing.asf
  python tools/scripts/mad.py extract assets/viv_probe/Localisation/EAbrand.mad assets/mad_out
  python tools/scripts/mad.py verify assets/viv_probe/Localisation/*.mad assets/viv_probe/Localisation/*.asf
"""
import argparse
import json
import shutil
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adpcm as adpcmmod
import scdl as scdlmod

VIDEO_TYPES = {
    b"MADk": ("I", 1),
    b"MADm": ("P", 0),
    b"MADe": ("B", 2),
}
AUDIO_MAGICS = {b"SCHl", b"SCCl", b"SCDl", b"SCEl"}
MASK23 = 0x7FFFFF


class MadError(Exception):
    pass


class Chunk:
    def __init__(self, blob, offset):
        self.offset = offset
        self.magic = blob[offset:offset + 4]
        self.size = struct.unpack_from("<I", blob, offset + 4)[0]

    @property
    def end(self):
        return self.offset + self.size

    @property
    def payload_offset(self):
        return self.offset + 8


class Atom:
    def __init__(self, offset, atom_id, length, value):
        self.offset = offset
        self.id = atom_id
        self.length = length
        self.value = value


def parse_atoms(blob, start, end):
    atoms = []
    pos = start
    while pos < end:
        while pos < end and blob[pos] == 0xFC:
            pos += 1
        if pos >= end:
            break
        atom_id = blob[pos]
        pos += 1
        if atom_id == 0xFF:
            break
        if atom_id in (0xFD, 0xFE):
            atoms.append(Atom(pos - 1, atom_id, 0, None))
            continue
        if pos >= end:
            raise MadError(f"atom at {pos - 1:#x}: missing length")
        length = blob[pos]
        if length == 0xFF:
            if pos + 5 > end:
                raise MadError(f"atom 0x{atom_id:02x}: truncated extended length")
            length = int.from_bytes(blob[pos + 1:pos + 5], "big")
            pos += 5
        else:
            pos += 1
        if pos + length > end:
            raise MadError(f"atom 0x{atom_id:02x} at {pos:#x}: length {length} "
                           f"past chunk end")
        raw = blob[pos:pos + length]
        value = int.from_bytes(raw, "big") if length <= 4 else raw
        atoms.append(Atom(pos - 1, atom_id, length, value))
        pos += length
    return atoms


class VideoFrame:
    def __init__(self, blob, chunk):
        self.chunk = chunk
        self.kind, self.expected_type = VIDEO_TYPES[chunk.magic]
        if chunk.size < 24:
            raise MadError(f"video chunk at {chunk.offset:#x} is too small")
        (self.reserved, self.duration_field, self.width, self.height,
         self.codec_version, self.quality, self.frame_type) = \
            struct.unpack_from("<IIHHBBH", blob, chunk.offset + 8)
        self.payload = blob[chunk.offset + 24:chunk.end]

    @property
    def fps(self):
        return 1000.0 * 65535.0 / self.duration_field if self.duration_field else 0.0

    @property
    def duration_ms(self):
        return self.duration_field / 65535.0


class AudioHeader:
    def __init__(self, blob, chunk):
        self.chunk = chunk
        payload = chunk.payload_offset
        self.layout = "PT" if blob[payload:payload + 2] == b"PT" else \
                      "GSTR" if blob[payload:payload + 4] == b"GSTR" else "unknown"
        self.atoms = []
        self.channels = 0
        self.sample_rate = 0
        self.total_samples = 0
        self.flags = 0
        self.codec_field = 0
        self.unknown = {}
        if self.layout == "PT":
            self.atoms = parse_atoms(blob, payload + 4, chunk.end)
            for atom in self.atoms:
                if atom.id == 0x82:
                    self.channels = atom.value
                elif atom.id == 0x84:
                    self.sample_rate = atom.value
                elif atom.id == 0x85:
                    self.total_samples = atom.value
                elif atom.id == 0x8C:
                    self.flags = atom.value
                elif atom.id == 0xA0:
                    self.codec_field = atom.value
                elif atom.id not in (0xFD, 0xFE):
                    self.unknown[atom.id] = atom.value


class AudioBlock:
    def __init__(self, blob, chunk, channels):
        if channels <= 0:
            raise MadError(f"audio block at {chunk.offset:#x}: no channel count")
        self.chunk = chunk
        self.sample_count = struct.unpack_from("<I", blob, chunk.offset + 8)[0]
        table = chunk.offset + 12
        self.offsets = [struct.unpack_from("<I", blob, table + 4 * i)[0]
                        for i in range(channels)]
        data_start = table + 4 * channels
        data_end = chunk.end
        self.blocks = []
        for i, off in enumerate(self.offsets):
            end = self.offsets[i + 1] if i + 1 < len(self.offsets) else data_end - data_start
            if end < off:
                raise MadError(f"audio block at {chunk.offset:#x}: channel {i} "
                               f"offset {off} > {end}")
            self.blocks.append(blob[data_start + off:data_start + end])

    def sizes(self, data_size):
        """Byte size of each channel block; the last one absorbs chunk padding."""
        return [self.offsets[i + 1] - self.offsets[i] if i + 1 < len(self.offsets)
                else data_size - self.offsets[i] for i in range(len(self.offsets))]


class Mad:
    def __init__(self, blob, name="<memory>"):
        self.blob = blob
        self.name = name
        self.chunks = []
        self.video = []
        self.schl = None
        self.sccl_count = None
        self.scdl = []
        self.scel = []
        self._scan()

    def _scan(self):
        blob = self.blob
        pos = 0
        while pos < len(blob):
            if pos + 8 > len(blob):
                raise MadError(f"{self.name}: trailing {len(blob) - pos} bytes")
            chunk = Chunk(blob, pos)
            if chunk.size < 8 or chunk.end > len(blob):
                raise MadError(f"{self.name}: bad chunk at {pos:#x}, size {chunk.size}")
            self.chunks.append(chunk)
            if chunk.magic in VIDEO_TYPES:
                self.video.append(VideoFrame(blob, chunk))
            elif chunk.magic == b"SCHl":
                if self.schl is not None:
                    raise MadError(f"{self.name}: duplicate SCHl")
                self.schl = AudioHeader(blob, chunk)
            elif chunk.magic == b"SCCl":
                self.sccl_count = struct.unpack_from("<I", blob, chunk.offset + 8)[0]
            elif chunk.magic == b"SCDl":
                self.scdl.append(chunk)
            elif chunk.magic == b"SCEl":
                self.scel.append(chunk)
            else:
                raise MadError(f"{self.name}: unknown chunk {chunk.magic!r} "
                               f"at {pos:#x}")
            pos = chunk.end

    @property
    def has_video(self):
        return bool(self.video)

    @property
    def has_audio(self):
        return self.schl is not None or bool(self.scdl)

    @property
    def audio_blocks(self):
        channels = self.schl.channels if self.schl else 0
        return [AudioBlock(self.blob, chunk, channels) for chunk in self.scdl]

    @property
    def total_samples(self):
        return sum(b.sample_count for b in self.audio_blocks)

    @property
    def video_fps(self):
        return self.video[0].fps if self.video else 0.0

    @property
    def video_duration_ms(self):
        return sum(frame.duration_ms for frame in self.video)

    @property
    def audio_duration_ms(self):
        if not self.schl or not self.schl.sample_rate:
            return 0.0
        return self.total_samples * 1000.0 / self.schl.sample_rate

    def audio_wav(self):
        """Decode the SCDl stream into a playable PCM16 WAV (see scdl.py)."""
        if not self.scdl:
            raise MadError("no SCDl blocks")
        if self.schl is None:
            raise MadError("audio blocks without SCHl header")
        if self.schl.codec_field != scdlmod.CODEC_ID:
            raise MadError(f"codec {self.schl.codec_field:#04x} has no decoder")
        pcm = scdlmod.decode_blocks(self.audio_blocks, self.schl.channels)
        return adpcmmod.pcm_wav(pcm, self.schl.sample_rate, self.schl.channels)

    def problems(self):
        out = []
        if not self.chunks:
            out.append("no chunks")
            return out
        if not self.has_video and not self.has_audio:
            out.append("no media streams")
        if self.scel:
            if self.scel[-1] is not self.chunks[-1]:
                out.append("SCEl is not the last chunk")
            if len(self.scel) > 1:
                out.append("multiple SCEl chunks")
        if self.has_video:
            first = self.video[0]
            for i, frame in enumerate(self.video):
                if frame.frame_type != frame.expected_type:
                    out.append(f"frame {i}: magic {frame.chunk.magic!r} says type "
                               f"{frame.expected_type}, header says {frame.frame_type}")
                if (frame.width, frame.height) != (first.width, first.height):
                    out.append(f"frame {i}: dimensions differ from the first frame")
                if frame.duration_field != first.duration_field:
                    out.append(f"frame {i}: duration field differs")
                if frame.codec_version != first.codec_version:
                    out.append(f"frame {i}: codec version differs")
                if not frame.payload:
                    out.append(f"frame {i}: empty payload")
        if self.has_audio:
            if self.schl is None:
                out.append("audio blocks without SCHl header")
            else:
                if self.schl.layout != "PT":
                    out.append(f"unsupported SCHl layout {self.schl.layout}")
                if self.schl.channels <= 0:
                    out.append("SCHl: zero channels")
                if self.schl.sample_rate <= 0:
                    out.append("SCHl: zero sample rate")
                if self.schl.channels and self.schl.channels > 8:
                    out.append(f"SCHl: implausible channel count {self.schl.channels}")
            if self.sccl_count is None:
                out.append("missing SCCl chunk")
            elif self.sccl_count != len(self.scdl):
                out.append(f"SCCl says {self.sccl_count} blocks, found {len(self.scdl)}")
            if not self.scdl:
                out.append("no SCDl blocks")
            else:
                total = 0
                for i, block in enumerate(self.audio_blocks):
                    total += block.sample_count
                    if block.sample_count == 0:
                        out.append(f"audio block {i}: zero samples")
                    if block.offsets and block.offsets[0] != 0:
                        out.append(f"audio block {i}: first offset is "
                                   f"{block.offsets[0]}, expected 0")
                    data_size = block.chunk.end - (block.chunk.offset + 12
                                                   + 4 * len(block.offsets))
                    last = block.offsets[-1]
                    if last > data_size:
                        out.append(f"audio block {i}: last offset {last} > data {data_size}")
                    if self.schl and self.schl.codec_field == scdlmod.CODEC_ID:
                        need = scdlmod.expected_bytes(block.sample_count)
                        for channel, size in enumerate(block.sizes(data_size)):
                            if not need <= size <= need + 3:
                                out.append(f"audio block {i} ch{channel}: size {size} "
                                           f"!= codec 0x0A law {need} (+pad)")
                if self.schl and self.schl.total_samples:
                    if total != self.schl.total_samples:
                        out.append(f"audio samples sum {total} != SCHl total "
                                   f"{self.schl.total_samples}")
                if self.has_video:
                    # Block/frame counts are not 1:1: 9 files carry 1-2 trailing
                    # SCDl blocks after the last video frame (SCEl still last).
                    if self.video and self.schl and self.schl.sample_rate:
                        v = self.video_duration_ms
                        a = self.audio_duration_ms
                        if abs(v - a) > max(self.video[0].duration_ms * 1.5, 1.0):
                            out.append(f"video duration {v:.1f} ms != audio "
                                       f"{a:.1f} ms")
        return out


def _load(path):
    path = Path(path)
    if path.suffix.lower() not in (".mad", ".asf"):
        raise SystemExit(f"{path}: expected .mad or .asf")
    return Mad(path.read_bytes(), path.name)


def _fmt_duration(ms):
    sec = ms / 1000.0
    return f"{sec:.3f} s ({int(sec // 60)}:{sec % 60:06.3f})"


def _describe(x):
    parts = []
    if x.has_video:
        first = x.video[0]
        kinds = {"I": 0, "P": 0, "B": 0}
        for frame in x.video:
            kinds[frame.kind] += 1
        parts.append(f"{first.width}x{first.height} {first.fps:.3f} fps, "
                     f"{len(x.video)} frames "
                     f"(I {kinds['I']} / P {kinds['P']} / B {kinds['B']})")
    if x.has_audio:
        hdr = x.schl
        parts.append(f"audio {hdr.sample_rate} Hz, {hdr.channels} ch, "
                     f"{x.total_samples} samples")
    return "; ".join(parts)


def cmd_info(args):
    media = _load(args.source)
    print(f"file           {media.name}")
    print(f"size           {len(media.blob)} bytes")
    print(f"streams        {'video ' if media.has_video else ''}"
          f"{'audio' if media.has_audio else ''}".strip())
    print(f"chunks         {len(media.chunks)}")
    if media.has_video:
        first = media.video[0]
        print(f"video          {first.width}x{first.height}, {first.fps:.3f} fps "
              f"(field {first.duration_field:#x}), codec version "
              f"{first.codec_version}, quality byte {first.quality:#x}")
        kinds = {"I": 0, "P": 0, "B": 0}
        for frame in media.video:
            kinds[frame.kind] += 1
        print(f"frames         {len(media.video)} (I {kinds['I']} / P {kinds['P']} "
              f"/ B {kinds['B']}), {_fmt_duration(media.video_duration_ms)}")
    if media.has_audio:
        hdr = media.schl
        print(f"audio header   layout={hdr.layout}, {hdr.sample_rate} Hz, "
              f"{hdr.channels} ch, total {hdr.total_samples} samples, "
              f"flags 0x{hdr.flags:x}, codec field {hdr.codec_field}")
        if hdr.unknown:
            unknown = ", ".join(f"0x{k:02x}=0x{v:x}" for k, v in hdr.unknown.items())
            print(f"audio atoms    {unknown}")
        blocks = media.audio_blocks
        sizes = sorted({len(b.blocks[0]) for b in blocks if b.blocks})
        print(f"audio blocks   {len(blocks)} x {blocks[0].sample_count} samples"
              f" (channel block {sizes[0]} bytes), "
              f"{_fmt_duration(media.audio_duration_ms)}")
    issues = media.problems()
    print(f"structure      {'OK' if not issues else 'PROBLEMS'}")
    for issue in issues:
        print(f"  - {issue}")


def cmd_extract(args):
    media = _load(args.source)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"source": media.name, "size": len(media.blob), "frames": [],
                "audio": []}
    frame_dir = out / "frames"
    audio_dir = out / "audio"
    for i, frame in enumerate(media.video):
        frame_dir.mkdir(exist_ok=True)
        name = f"{i:05d}_{frame.kind}.bin"
        (frame_dir / name).write_bytes(frame.payload)
        manifest["frames"].append({
            "index": i, "kind": frame.kind, "size": len(frame.payload),
            "width": frame.width, "height": frame.height,
            "quality": frame.quality, "duration_ms": frame.duration_ms,
            "file": f"frames/{name}",
        })
    if media.scdl:
        if audio_dir.is_dir():
            shutil.rmtree(audio_dir)
        audio_dir.mkdir(parents=True, exist_ok=True)
        header = media.schl
        entry = {"kind": "wav", "codec": header.codec_field if header else None,
                 "channels": header.channels if header else 0,
                 "sample_rate": header.sample_rate if header else 0,
                 "samples": media.total_samples, "blocks": len(media.scdl),
                 "files": []}
        try:
            wav = media.audio_wav()
        except (MadError, scdlmod.ScdlError) as error:
            entry["status"] = f"not decoded: {error}"
        else:
            (audio_dir / "stream.wav").write_bytes(wav)
            entry["files"].append({"file": "audio/stream.wav", "size": len(wav)})
            entry["status"] = "ok"
        manifest["audio"].append(entry)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"frames         {len(media.video)}")
    for entry in manifest["audio"]:
        print(f"audio          {entry['samples']} samples "
              f"({entry['blocks']} blocks, codec {entry['codec']}) -> "
              f"{entry['status']}")
    print(f"output         {out}")


def _companion(media, path):
    suffix = ".asf" if Path(path).suffix.lower() == ".mad" else ".mad"
    sibling = Path(path).with_suffix(suffix)
    if sibling.is_file():
        return Mad(sibling.read_bytes(), sibling.name)
    return None


def cmd_verify(args):
    total = 0
    ok = 0
    for path in args.sources:
        media = _load(path)
        total += 1
        issues = media.problems()
        other = _companion(media, path)
        if other is not None:
            if media.has_video and not media.has_audio:
                if len(other.scdl) != len(media.video):
                    issues.append(f"companion {other.name}: {len(other.scdl)} audio "
                                  f"blocks vs {len(media.video)} frames")
                elif media.video and other.schl and other.schl.sample_rate:
                    if abs(media.video_duration_ms - other.audio_duration_ms) > \
                            max(media.video[0].duration_ms * 1.5, 1.0):
                        issues.append(f"companion {other.name}: duration mismatch")
        if issues:
            print(f"FAIL {path}")
            for issue in issues:
                print(f"  - {issue}")
        else:
            ok += 1
            print(f"PASS {path}: {_describe(media)}")
    print(f"{'PASS' if ok == total else 'FAIL'}: {ok}/{total} MAD/ASF files OK")
    return 0 if ok == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="EA MAD/ASF container reader")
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
