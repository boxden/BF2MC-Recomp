#!/usr/bin/env python3
"""XMV (Xbox Media Video) demuxer for BF2MC (EV-0094).

    +0x00  u32 LE  next packet size (redundant copy of the first packet's field)
    +0x04  u32 LE  end offset of the first packet (packet 0 spans header_end..this)
    +0x08  u32 LE  max packet size
    +0x0C  char[4] "xobX" ("Xbox" stored little-endian)
    +0x10  u32 LE  version (2 or 4)
    +0x14  u32 LE  video width
    +0x18  u32 LE  video height
    +0x1C  u32 LE  declared video duration (ms)
    +0x20  u16 LE  audio track count
    +0x22  u16 LE  padding
    +0x24           audio tracks[count], 12 bytes each:
                      u16 compression, u16 channels, u32 sample_rate,
                      u16 bits_per_sample, u16 flags

Each packet:
    +0x00  u32 LE  next packet size
    +0x04  u32 LE  video word:
                      bits 0..22  data size,
                      bits 23..30 frame count,
                      bit 31      has extradata
    +0x08  u32 LE  unused/reserved (FFmpeg ignores it)
    +0x0C           audio sizes[track_count], u32 each (bits 0..22)
    data            4-byte extradata (first packet, bit 31 set), then
                    frame_count video frames, then audio data.
Video frame: u32 header, size = (header & 0x1FFFF) * 4 + 4, timestamp =
header >> 17 (ms); the frame body follows the header and the WMV2 bitstream
is stored little-endian.

Audio data starts after the full video data area and is split into frame_count
slices of data_size / frame_count bytes, rounded down to 36 * channels; the last
slice of a track takes whatever bytes are left.

Packet 0 starts at header end; its size is first_packet_end - header_end.
Every following size comes from the previous packet's first u32.

Extract writes host-playable artifacts:
  video.avi          RIFF AVI, 'WMV2' handler, frames as 00dc chunks with every
                     4-byte word reversed (the bitstream is stored little-endian),
                     the packet-0 extradata re-packed into the 4-byte BIEXT field
  audio/trackNN.wav  PCM16 WAV for tracks whose compression tag is PCM (1)
  frames/, audio/    raw per-frame / per-packet dumps, only with --raw

Usage:
  python tools/scripts/xmv.py info game/bf2mc_mp/Video/attract.xmv
  python tools/scripts/xmv.py extract game/bf2mc_mp/Video/attract.xmv assets/xmv_out
  python tools/scripts/xmv.py verify game/bf2mc_mp/Video/*.xmv
"""
import argparse
import json
import struct
import sys
from pathlib import Path

import adpcm as adpcmmod

MAGIC = b"xobX"
MIN_HEADER = 0x24
TRACK_SIZE = 12
BLOCK_ALIGN = 36
PCM16 = 1


class XmvError(Exception):
    pass


class AudioTrack:
    def __init__(self, blob, offset):
        (self.compression, self.channels, self.sample_rate,
         self.bits_per_sample, self.flags) = struct.unpack_from("<HHIHH", blob, offset)

    @property
    def block_align(self):
        return BLOCK_ALIGN * self.channels

    @property
    def pcm(self):
        """The compression field is a WAV format tag; tag 1 is signed 16-bit PCM."""
        return self.compression == PCM16 and self.bits_per_sample == 16


def swap_words(data):
    """Reverse every 4-byte word: XMV stores the WMV2 bitstream little-endian."""
    out = bytearray(data)
    for i in range(0, len(out) - 3, 4):
        out[i:i + 4] = bytes(reversed(out[i:i + 4]))
    return bytes(out)


def wmv2_extradata(raw4):
    """Re-pack the XMV extradata DWORD into the 4-byte WMV2 header the decoder
    expects (the reference demuxer's bit shuffle, written big-endian).

    Verified against libavformat on both corpus files: tag 0x75 -> 00 00 AC 80,
    tag 0xBD -> 00 00 BD 00.
    """
    word = int.from_bytes(raw4, "little")
    packed = (((word & 1) << 15) | (((word >> 1) & 1) << 14) | (((word >> 2) & 1) << 13)
              | (((word >> 3) & 1) << 12) | (((word >> 4) & 1) << 11)
              | (((word >> 5) & 1) << 10) | (((word >> 6) & 7) << 7))
    return struct.pack(">I", packed)


class Packet:
    def __init__(self, offset, size):
        self.offset = offset
        self.size = size
        self.next_size = 0
        self.video_word = 0
        self.video_extra_word = 0
        self.audio_sizes = []
        self.video_data_size = 0
        self.video_data_offset = 0
        self.frame_count = 0
        self.frame_sizes = []
        self.frame_timestamps = []
        self.frame_keys = []
        self.video_padding = 0
        self.audio_data_offset = 0
        self.audio_data_size = 0
        self.has_extradata = False

    @property
    def end(self):
        return self.offset + self.size

    @property
    def empty_frames(self):
        return sum(1 for size in self.frame_sizes if size == 8)


class Xmv:
    def __init__(self, blob, name="<memory>"):
        if len(blob) < MIN_HEADER or blob[12:16] != MAGIC:
            raise XmvError(f"{name}: not an XMV file")
        self.blob = blob
        self.name = name
        self.next_packet_size = struct.unpack_from("<I", blob, 0)[0]
        self.first_packet_end = struct.unpack_from("<I", blob, 4)[0]
        self.max_packet_size = struct.unpack_from("<I", blob, 8)[0]
        self.version, self.width, self.height, self.duration = \
            struct.unpack_from("<IIII", blob, 16)
        self.audio_track_count, self.padding = struct.unpack_from("<HH", blob, 32)
        if self.version not in (2, 4):
            raise XmvError(f"{name}: unsupported version {self.version}")
        if self.audio_track_count > 16:
            raise XmvError(f"{name}: implausible audio track count {self.audio_track_count}")
        self.header_size = MIN_HEADER + TRACK_SIZE * self.audio_track_count
        if self.header_size > len(blob):
            raise XmvError(f"{name}: truncated header")
        self.tracks = [AudioTrack(blob, MIN_HEADER + TRACK_SIZE * i)
                       for i in range(self.audio_track_count)]
        self.packets = []
        self._walk()

    def _walk(self):
        blob = self.blob
        pos = self.header_size
        size = self.first_packet_end - pos
        if size <= 0:
            raise XmvError(f"{self.name}: first packet size {size}")
        total_frames = 0
        total_timestamp = 0
        while True:
            if pos + 12 + 4 * self.audio_track_count > len(blob):
                raise XmvError(f"{self.name}: packet header at {pos:#x} past EOF")
            if size < 12 + 4 * self.audio_track_count:
                raise XmvError(f"{self.name}: packet at {pos:#x} too small ({size})")
            pkt = Packet(pos, size)
            pkt.next_size = struct.unpack_from("<I", blob, pos)[0]
            pkt.video_word = struct.unpack_from("<I", blob, pos + 4)[0]
            pkt.video_extra_word = struct.unpack_from("<I", blob, pos + 8)[0]
            pkt.has_extradata = bool((pkt.video_word >> 31) & 1)
            pkt.frame_count = (pkt.video_word >> 23) & 0xFF
            video_size = pkt.video_word & 0x7FFFFF
            audio_off = pos + 12
            pkt.audio_sizes = [struct.unpack_from("<I", blob, audio_off + 4 * i)[0] & 0x7FFFFF
                               for i in range(self.audio_track_count)]
            data_off = pos + 12 + 4 * self.audio_track_count
            # Each audio track's 4-byte size overlaps the video area by 4 bytes
            # (observed by FFmpeg; required for correct audio).
            video_size -= 4 * self.audio_track_count
            if video_size < 0:
                raise XmvError(f"{self.name}: packet at {pos:#x}: video size underflow")
            frame_count = pkt.frame_count
            audio_only = frame_count == 0 and video_size == 0
            if frame_count == 0:
                frame_count = 1
            if pkt.has_extradata and video_size > 0:
                data_off += 4
                video_size -= 4
            if video_size < 0:
                raise XmvError(f"{self.name}: packet at {pos:#x}: extradata underflow")
            pkt.video_data_size = video_size
            pkt.video_data_offset = data_off
            pkt.frame_count = frame_count
            cursor = data_off
            remaining = video_size
            for _ in range(0 if audio_only else frame_count):
                if remaining < 4:
                    raise XmvError(f"{self.name}: packet at {pos:#x}: truncated frame header")
                header = struct.unpack_from("<I", blob, cursor)[0]
                frame_size = (header & 0x1FFFF) * 4 + 4
                if frame_size + 4 > remaining:
                    raise XmvError(f"{self.name}: packet at {pos:#x}: frame {frame_size} "
                                   f"exceeds remaining {remaining}")
                payload = blob[cursor + 4:cursor + 4 + frame_size]
                pkt.frame_sizes.append(frame_size)
                pkt.frame_timestamps.append(header >> 17)
                # the key flag is read from the swapped bitstream, i.e. raw byte 3
                first = payload[3] if len(payload) >= 4 else payload[0]
                pkt.frame_keys.append(bool(payload) and not (first & 0x80))
                cursor += 4 + frame_size
                remaining -= 4 + frame_size
            pkt.video_padding = remaining
            pkt.audio_data_offset = cursor + remaining
            audio_end = pkt.audio_data_offset
            for audio_size in pkt.audio_sizes:
                audio_end += audio_size
            if audio_end > pkt.end:
                raise XmvError(f"{self.name}: packet at {pos:#x}: audio data "
                               f"ends at {audio_end:#x} past packet end {pkt.end:#x}")
            pkt.audio_data_size = sum(pkt.audio_sizes)
            total_frames += len(pkt.frame_sizes)
            total_timestamp += sum(pkt.frame_timestamps)
            self.packets.append(pkt)
            if pkt.next_size == 0:
                break
            pos = pkt.end
            size = pkt.next_size
            if pos >= len(blob):
                raise XmvError(f"{self.name}: packet chain leaves the file")
        self.end = self.packets[-1].end
        self.total_frames = total_frames
        self.total_timestamp = total_timestamp

    def frame_payloads(self):
        """Yield (packet, frame, timestamp, key, payload) for every video frame."""
        for packet_index, pkt in enumerate(self.packets):
            cursor = pkt.video_data_offset
            for frame_index, size in enumerate(pkt.frame_sizes):
                header = struct.unpack_from("<I", self.blob, cursor)[0]
                yield (packet_index, frame_index, pkt.frame_timestamps[frame_index],
                       pkt.frame_keys[frame_index],
                       self.blob[cursor + 4:cursor + 4 + size])
                cursor += 4 + size

    def audio_slices(self):
        """Yield (packet, track, payload) for every per-packet audio slice."""
        for packet_index, pkt in enumerate(self.packets):
            cursor = pkt.audio_data_offset
            for track, size in enumerate(pkt.audio_sizes):
                yield packet_index, track, self.blob[cursor:cursor + size]
                cursor += size

    def track_slices(self, pkt, track):
        """Split one packet's audio for `track` into per-frame slices: every frame
        but the last takes a whole number of 36*channels blocks, the last frame
        takes whatever bytes remain."""
        size = pkt.audio_sizes[track]
        if not size:
            return []
        base = pkt.audio_data_offset + sum(pkt.audio_sizes[:track])
        count = max(1, len(pkt.frame_sizes))
        block = self.tracks[track].block_align
        step = size // count // block * block
        slices = []
        used = 0
        for index in range(count):
            take = size - used if index == count - 1 else min(step, size - used)
            slices.append(self.blob[base + used:base + used + take])
            used += take
        return slices

    @property
    def extradata(self):
        """The 4-byte WMV2 header re-packed for a host decoder, or None."""
        pkt = self.packets[0]
        if not (pkt.has_extradata and pkt.video_data_size):
            return None
        return wmv2_extradata(self.blob[pkt.video_data_offset - 4:pkt.video_data_offset])

    @property
    def total_audio_bytes(self):
        return sum(p.audio_data_size for p in self.packets)

    @property
    def empty_frames(self):
        return sum(p.empty_frames for p in self.packets)

    @property
    def computed_fps(self):
        return self.total_frames / (self.total_timestamp / 1000) if self.total_timestamp else 0.0

    def problems(self):
        out = []
        if self.first_packet_end > len(self.blob):
            out.append(f"first packet end {self.first_packet_end:#x} past EOF")
        if self.end != len(self.blob):
            out.append(f"packet chain ends at {self.end:#x}, file size {len(self.blob):#x}")
        if self.max_packet_size < self.first_packet_end - self.header_size:
            out.append("max packet size is smaller than the first packet")
        for i, pkt in enumerate(self.packets):
            if pkt.end > len(self.blob):
                out.append(f"packet {i}: ends at {pkt.end:#x} past EOF")
                break
            if pkt.video_data_offset + pkt.video_data_size > pkt.end:
                out.append(f"packet {i}: video area ends past packet end")
            if pkt.audio_sizes and not pkt.frame_count:
                out.append(f"packet {i}: audio without video frames")
            for t, track in enumerate(self.tracks):
                if pkt.audio_sizes and pkt.frame_count:
                    frame = pkt.audio_sizes[t] // pkt.frame_count
                    frame -= frame % track.block_align
                    if frame == 0 and pkt.audio_sizes[t]:
                        out.append(f"packet {i}: audio track {t} slice smaller than block")
        for i, pkt in enumerate(self.packets):
            if pkt.next_size and i + 1 < len(self.packets):
                if self.packets[i + 1].offset != pkt.end:
                    out.append(f"packet {i}: next offset does not follow the size")
        return out


def _load(path):
    path = Path(path)
    if path.suffix.lower() != ".xmv":
        raise SystemExit(f"{path}: expected .xmv")
    return Xmv(path.read_bytes(), path.name)


def _fmt_duration(ms):
    sec = ms / 1000.0
    return f"{sec:.3f} s ({int(sec // 60)}:{sec % 60:06.3f})"


def cmd_info(args):
    xmv = _load(args.source)
    print(f"file           {xmv.name}")
    print(f"size           {len(xmv.blob)} bytes")
    print(f"version        {xmv.version}")
    print(f"video          {xmv.width}x{xmv.height}, declared {xmv.duration} ms "
          f"({_fmt_duration(xmv.duration)})")
    print(f"header         {xmv.header_size} bytes, {xmv.audio_track_count} audio track(s)")
    for i, track in enumerate(xmv.tracks):
        print(f"  track {i}       tag={track.compression} channels={track.channels} "
              f"rate={track.sample_rate} bits={track.bits_per_sample} "
              f"flags=0x{track.flags:04x} block_align={track.block_align}")
    print(f"packets        {len(xmv.packets)}, max packet {xmv.max_packet_size}")
    print(f"frames         {xmv.total_frames} ({xmv.empty_frames} empty), "
          f"timestamps {xmv.total_timestamp} ms")
    print(f"computed       {xmv.computed_fps:.3f} fps, "
          f"{_fmt_duration(xmv.total_timestamp)}")
    print(f"audio          {xmv.total_audio_bytes} bytes")
    padding = sum(p.video_padding for p in xmv.packets)
    print(f"video padding  {padding} bytes")
    issues = xmv.problems()
    print(f"structure      {'OK' if not issues else 'PROBLEMS'}")
    for issue in issues:
        print(f"  - {issue}")


def _riff(fourcc, payload):
    pad = b"\x00" if len(payload) & 1 else b""
    return fourcc + struct.pack("<I", len(payload)) + payload + pad


def _list(fourcc, payload):
    return _riff(b"LIST", fourcc + payload)


AVIF_HASINDEX = 0x00000010
AVIF_ISINTERLEAVED = 0x00010000
AVIIF_KEYFRAME = 0x00000010
PCM_BLOCK_ALIGN = 2  # bytes per mono sample of 16-bit PCM


def build_avi(xmv):
    """Remux into a RIFF AVI: WMV2 frames as 00dc chunks (every 4-byte word
    reversed) and each PCM track as NNwb chunks, plus the idx1 index.

    Returns (bytes, stats)."""
    pcm = [index for index, track in enumerate(xmv.tracks) if track.pcm]
    movi = bytearray()
    index = []
    video_chunks = 0
    video_bytes = 0
    keyframes = 0
    max_chunk = 0
    audio_chunks = {track: 0 for track in pcm}
    audio_bytes = {track: 0 for track in pcm}

    def emit(fourcc, data, flags):
        offset = len(movi)
        movi.extend(_riff(fourcc, data))
        index.append((fourcc, flags, offset, len(data)))

    frames = {}
    for packet_index, _frame, _timestamp, key, payload in xmv.frame_payloads():
        frames.setdefault(packet_index, []).append((swap_words(payload), key))
    for packet_index, pkt in enumerate(xmv.packets):
        packets_frames = frames.get(packet_index, [])
        slices = {track: xmv.track_slices(pkt, track) for track in pcm}
        count = max([len(packets_frames)] + [len(part) for part in slices.values()] + [1])
        for number in range(count):
            if number < len(packets_frames):
                data, key = packets_frames[number]
                emit(b"00dc", data, AVIIF_KEYFRAME if key else 0)
                video_chunks += 1
                video_bytes += len(data)
                keyframes += key
                max_chunk = max(max_chunk, len(data) + 8)
            for position, track in enumerate(pcm):
                if number < len(slices[track]):
                    data = slices[track][number]
                    emit(f"{position + 1:02d}wb".encode("ascii"), data, AVIIF_KEYFRAME)
                    audio_chunks[track] += 1
                    audio_bytes[track] += len(data)
                    max_chunk = max(max_chunk, len(data) + 8)
    if not video_chunks:
        return None, {"frames": 0}

    microsec = round(xmv.total_timestamp * 1000 / video_chunks) or 33333
    byte_rate = round(len(movi) * 1000 / max(1, xmv.total_timestamp))
    strl_video = _list(b"strl", _riff(b"strh", struct.pack(
        "<4s4sIHHIIIIIIII4i", b"vids", b"WMV2", 0, 0, 0, 0,
        microsec, 1000000, 0, video_chunks, max_chunk, 0xFFFFFFFF, 0,
        0, 0, xmv.width, xmv.height)) + _riff(b"strf", struct.pack(
        "<IiiHH4sIIIIi", 40, xmv.width, xmv.height, 1, 24, b"WMV2",
        video_bytes, 0, 0, 0, 0) + (xmv.extradata or b"\x00" * 4)))
    strl_audio = []
    for track in pcm:
        info = xmv.tracks[track]
        align = PCM_BLOCK_ALIGN * info.channels
        strl_audio.append(_list(b"strl", _riff(b"strh", struct.pack(
            "<4s4sIHHIIIIIIII4i", b"auds", b"\x00" * 4, 0, 0, 0, 0,
            align, info.sample_rate * align, 0, audio_bytes[track] // align,
            max_chunk, 0xFFFFFFFF, 0, 0, 0, 0, 0)) + _riff(b"strf", struct.pack(
            "<HHIIHHH", PCM16, info.channels, info.sample_rate,
            info.sample_rate * align, align, 16, 0))))
    avih = _riff(b"avih", struct.pack(
        "<IIIIIIIIIIIIII", 56, microsec, byte_rate, 2048,
        AVIF_HASINDEX | AVIF_ISINTERLEAVED, video_chunks, 1 + len(pcm),
        max_chunk, xmv.width, xmv.height, 0, 0, 0, 0))
    body = b"AVI " + _list(b"hdrl", avih + strl_video + b"".join(strl_audio)) \
        + _list(b"movi", bytes(movi)) \
        + _riff(b"idx1", b"".join(struct.pack("<4sIIi", *entry) for entry in index))
    stats = {"frames": video_chunks, "keyframes": keyframes, "video_bytes": video_bytes,
             "chunks": len(index), "audio": {track: (audio_chunks[track], audio_bytes[track])
                                             for track in pcm}}
    return b"RIFF" + struct.pack("<I", len(body)) + body, stats


def _riff_children(data, start, end):
    out = []
    offset = start
    while offset + 8 <= end:
        fourcc = data[offset:offset + 4]
        size = struct.unpack_from("<I", data, offset + 4)[0]
        out.append((fourcc, size, offset))
        offset += 8 + size + (size & 1)
    return out


def avi_stats(data):
    """Read back a RIFF AVI: (strl streams, movi chunks, idx1 entries)."""
    if data[:4] != b"RIFF" or data[8:12] != b"AVI ":
        raise ValueError("not a RIFF AVI")
    hdrl = movi = idx1 = None
    for fourcc, size, offset in _riff_children(data, 12, len(data)):
        list_type = data[offset + 8:offset + 12]
        if fourcc == b"LIST" and list_type == b"hdrl":
            hdrl = (size, offset)
        elif fourcc == b"LIST" and list_type == b"movi":
            movi = (size, offset)
        elif fourcc == b"idx1":
            idx1 = (size, offset)
    if hdrl is None or movi is None or idx1 is None:
        raise ValueError("missing hdrl/movi/idx1")
    streams = sum(1 for child in _riff_children(data, hdrl[1] + 12, hdrl[1] + 8 + hdrl[0])
                  if child[0] == b"LIST" and data[child[2] + 8:child[2] + 12] == b"strl")
    chunks = len(_riff_children(data, movi[1] + 12, movi[1] + 8 + movi[0]))
    return streams, chunks, idx1[0] // 16


def cmd_extract(args):
    xmv = _load(args.source)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"source": xmv.name, "size": len(xmv.blob),
                "width": xmv.width, "height": xmv.height,
                "extradata": (xmv.extradata.hex() if xmv.extradata else None),
                "video": None, "audio": [], "frames": [], "audio_raw": []}
    avi, stats = build_avi(xmv)
    (out / "video.avi").write_bytes(avi)
    manifest["video"] = {"file": "video.avi", "size": len(avi),
                         "frames": stats["frames"], "keyframes": stats["keyframes"],
                         "chunks": stats["chunks"], "video_bytes": stats["video_bytes"],
                         "audio_chunks": sum(count for count, _
                                             in stats["audio"].values())}
    for index, track in enumerate(xmv.tracks):
        data = b"".join(payload for _packet, other, payload in xmv.audio_slices()
                        if other == index)
        entry = {"track": index, "tag": track.compression, "channels": track.channels,
                 "rate": track.sample_rate, "bits": track.bits_per_sample, "bytes": len(data)}
        if track.pcm:
            audio_dir = out / "audio"
            audio_dir.mkdir(exist_ok=True)
            wav = adpcmmod.pcm_wav(data, track.sample_rate, track.channels)
            (audio_dir / f"track{index:02d}.wav").write_bytes(wav)
            entry.update(kind="wav", file=f"audio/track{index:02d}.wav", size=len(wav))
        else:
            entry.update(kind=None,
                         reason=f"compression tag {track.compression} is not PCM16")
        manifest["audio"].append(entry)
    if args.raw:
        frame_dir = out / "frames"
        frame_dir.mkdir(exist_ok=True)
        for index, (packet, frame, timestamp, key, payload) in enumerate(
                xmv.frame_payloads()):
            name = (f"{index:05d}_p{packet:03d}_f{frame:03d}_{timestamp}ms_"
                    f"{'k' if key else 'i'}.bin")
            (frame_dir / name).write_bytes(payload)
            manifest["frames"].append({"index": index, "packet": packet, "frame": frame,
                                       "timestamp": timestamp, "key": key,
                                       "size": len(payload), "file": f"frames/{name}"})
        for packet, track, payload in xmv.audio_slices():
            target = out / "audio" / f"track{track:02d}" / f"{packet:05d}.bin"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            manifest["audio_raw"].append({"packet": packet, "track": track,
                                          "size": len(payload),
                                          "file": str(target.relative_to(out)).replace("\\", "/")})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                       encoding="utf-8")
    print(f"video          {manifest['video'] or 'no video frames'}")
    for entry in manifest["audio"]:
        print(f"audio track {entry['track']:02d}    {entry.get('file') or entry['reason']}")
    if args.raw:
        print(f"raw frames     {len(manifest['frames'])} ({xmv.empty_frames} empty)")
        print(f"raw slices     {len(manifest['audio_raw'])}")
    print(f"output         {out}")


def cmd_verify(args):
    total = 0
    ok = 0
    for path in args.sources:
        xmv = _load(path)
        total += 1
        issues = xmv.problems()
        if issues:
            print(f"FAIL {path}")
            for issue in issues:
                print(f"  - {issue}")
        else:
            ok += 1
            print(f"PASS {path}: {xmv.width}x{xmv.height}, {len(xmv.packets)} packets, "
                  f"{xmv.total_frames} frames, {xmv.audio_track_count} audio track(s)")
    print(f"{'PASS' if ok == total else 'FAIL'}: {ok}/{total} XMV files OK")
    return 0 if ok == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="XMV demuxer")
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info")
    p_info.add_argument("source")
    p_info.set_defaults(func=cmd_info)
    p_extract = sub.add_parser("extract")
    p_extract.add_argument("source")
    p_extract.add_argument("output")
    p_extract.add_argument("--raw", action="store_true",
                           help="also dump every frame and audio slice as .bin")
    p_extract.set_defaults(func=cmd_extract)
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("sources", nargs="+")
    p_verify.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
