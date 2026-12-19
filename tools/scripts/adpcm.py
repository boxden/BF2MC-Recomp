#!/usr/bin/env python3
"""Xbox ADPCM (WAVE_FORMAT 0x69) decoder and PCM16 WAV writer.

One block is 36 bytes per channel:

    mono   (block align 36)  int16 prediction, int16 step index, then 32
                            nibble bytes -> 1 + 64 samples per block
    stereo (block align 72)  both channel headers first (2 x (int16 prediction
                            + int16 step index)), then 64 nibble bytes in
                            4-byte runs alternating between channels: a run is
                            8 samples, so one block carries 65 samples per
                            channel

The tables and the nibble order (low nibble first) are the ones the guest
decoder uses - `src/runtime/hle/dsound.cpp DecodeAdpcm` (EV-0047) implements
the mono case, which is also the per-channel case of every other layout here.

Usage from other tools:

    import adpcm
    pcm = adpcm.decode(data, channels=2)         # one stream, block align 72
    pcm = adpcm.decode(data, channels=2, planar=True)   # BNKl: 2 mono streams
    blob = adpcm.pcm_wav(pcm, rate=22050, channels=1)
"""
import struct

BLOCK = 36
SAMPLES_PER_BLOCK = 65

STEP_TABLE = (
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41,
    45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209,
    230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876,
    963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024,
    3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086,
    29794, 32767)

INDEX_TABLE = (-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8)


def _clamp(value):
    return -32768 if value < -32768 else (32767 if value > 32767 else value)


def _header(data, position):
    """(prediction, step index) of one channel at `position`."""
    sample, index = struct.unpack_from("<hh", data, position)
    return sample, min(88, max(0, index))


def _expand(data, start, count, state, out):
    """Append `count` decoded samples reading nibbles from `start`."""
    sample, index = state["sample"], state["index"]
    for position in range(count):
        byte = data[start + (position >> 1)]
        code = byte & 0x0F if not position & 1 else byte >> 4
        step = STEP_TABLE[index]
        delta = step >> 3
        if code & 1:
            delta += step >> 2
        if code & 2:
            delta += step >> 1
        if code & 4:
            delta += step
        sample = _clamp(sample - delta if code & 8 else sample + delta)
        index = min(88, max(0, index + INDEX_TABLE[code]))
        out.append(sample)
    state["sample"], state["index"] = sample, index


def _pack(samples):
    return struct.pack("<%dh" % len(samples), *samples) if samples else b""


def block_count(data, channels=1):
    return len(data) // (BLOCK * channels)


def decode_mono(data):
    """Channel-planar/mono stream: 36-byte blocks -> PCM16 LE."""
    out = []
    for position in range(0, len(data) - BLOCK + 1, BLOCK):
        state = dict(zip(("sample", "index"), _header(data, position)))
        out.append(state["sample"])
        _expand(data, position + 4, 64, state, out)
    return _pack(out)


def decode_stereo(data):
    """Block-align-72 stream (XMV tracks, stereo waves) -> interleaved PCM16 LE."""
    out = []
    for position in range(0, len(data) - 2 * BLOCK + 1, 2 * BLOCK):
        left = dict(zip(("sample", "index"), _header(data, position)))
        right = dict(zip(("sample", "index"), _header(data, position + 4)))
        left_pcm = [left["sample"]]
        right_pcm = [right["sample"]]
        for run in range(8):
            base = position + 8 + run * 8
            _expand(data, base, 8, left, left_pcm)
            _expand(data, base + 4, 8, right, right_pcm)
        for index in range(SAMPLES_PER_BLOCK):
            out.append(left_pcm[index])
            out.append(right_pcm[index])
    return _pack(out)


def decode_planar(channels_data):
    """One mono stream per channel (BNKl stores channels back to back)."""
    streams = [decode_mono(data) for data in channels_data]
    if len(streams) == 1:
        return streams[0]
    out = []
    for index in range(min(len(stream) for stream in streams) // 2):
        for stream in streams:
            start = index * 2
            out.append(stream[start:start + 2])
    return b"".join(out)


def decode(data, channels=1, planar=False):
    if channels <= 1:
        return decode_mono(data)
    if planar:
        size = len(data) // channels
        return decode_planar([data[side * size:(side + 1) * size]
                              for side in range(channels)])
    return decode_stereo(data)


def pcm_wav(pcm, rate, channels=1, bits=16):
    """Canonical 44-byte RIFF/WAVE header + PCM body - opens everywhere."""
    block = channels * bits // 8
    fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * block, block, bits)
    return (b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt "
            + struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", len(pcm))
            + pcm)


def wav_fields(data):
    """Read back a canonical PCM WAV written by pcm_wav.

    Returns the header fields, or None when the blob is not a PCM16 RIFF/WAVE
    file whose chunk sizes add up.
    """
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE" \
            or data[12:16] != b"fmt " or data[36:40] != b"data":
        return None
    tag, channels, rate, _, _, bits = struct.unpack_from("<HHIIHH", data, 20)
    riff_size = struct.unpack_from("<I", data, 4)[0]
    body = struct.unpack_from("<I", data, 40)[0]
    if tag != 1 or bits != 16 or len(data) != 44 + body or riff_size != 36 + body:
        return None
    return {"channels": channels, "rate": rate, "bits": bits, "bytes": body,
            "samples": body // (channels * bits // 8)}

