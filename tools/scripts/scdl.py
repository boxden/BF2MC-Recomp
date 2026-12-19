#!/usr/bin/env python3
"""SCDl audio codec (SCHl atom 0xA0 == 10) - two-tap linear-predictive ADPCM.

This is the codec every BF2MC .mad/.asf audio stream uses (all 96 720 channel
blocks of the corpus are 2 ch / 44.1 kHz / codec 10) and the one the guest
selects for codec byte 10.

Evidence (all addresses are VA in Default.xbe):
  FUN_0015d6fb  @0x0015d6fb  codec byte -> decoder slot: 8->0, 10->1, 4->2,
                             0x16->3, 0x10->4, 0x17->5; slot = 3*index + mode.
  FUN_00162124  @0x00162124  writes _DAT_00451fd4 = FUN_00167632 (codec 10,
                             mode 2 == "one packet per call"), ctx size 0x54.
  FUN_00167632  @0x00167632  ctor; method slot 0 = FUN_00167524.
  FUN_00167524  @0x00167524  per packet: 2 int16 LE = LP state, then the body
                             is handed to FUN_0016930e(ptr, words*4, words).
  FUN_0016930e  @0x0016930e  stores input ptr at obj+0xa0, count at obj+0x94.
  FUN_001694f5  @0x001694f5  output: whole multiples of 0x1c = 28 samples per
                             call, remainder decoded into a 28-sample scratch
                             buffer and truncated -> 28 samples per group.
  FUN_00169400  @0x00169400  the group loop; see the assembly notes below.
  FUN_00169383  @0x00169383  0xEE escape: raw big-endian int16 PCM.
  .data 0x0042a618 / 0x0042a628  prediction coefficients (4 pairs).
  .data 0x0042a638                 16x16 residual reconstruction table.

Group framing, from FUN_00169400:
    0016942b  movzx eax, byte [edi]     ; group header
    0016945b  shr   eax, 4              ; -> coefficient index (hi nibble)
    00169461  and   ebx, 0xf ; shl 6    ; -> residual row * 64 bytes (lo nibble)
    00169467  add   edi, 1
    00169471  add   edi, 0xe            ; 1 header + 14 residual bytes = 15
    00169474  add   ebp, 0x70           ; 28 floats out
    00169477  mulss xmm4, [eax*4 + 0x42a618]   ; x[n-1] * a1
    00169486  mulss xmm3, [eax*4 + 0x42a628]   ; x[n-2] * a2
    0016948f  addss xmm4, [ebx + (v >> 4)*4 + 0x42a638]
    00169498  mulss xmm2, [eax*4 + 0x42a628]
    001694b5  mulss xmm4, [eax*4 + 0x42a618]   ; second sample uses (v & 0xf)
    001694d6  jl    (14 iterations)            ; high nibble then low nibble

Corpus-verified size law: channel block = 4 + 15 * ceil(samples / 28), padded to
the container's 4-byte alignment (0 or 1 spare bytes, measured over every block).

.mus GSTR slices are the same bitstream without the 4-byte state header: a slice is
ceil(samples / 28) groups plus 0..1 zero pad bytes, and the predictor state carries
over from the previous slice (all 132 822 GSTR slices parse exactly; 5 996 of them
start with 0xEE escape groups and 5 920 more contain one, which the MAD corpus never
shows). Guest side: FUN_001676b9 @0x001676b9 is the streaming variant of the packet
decoder - it positions the input at (samples / 28) * 0xf and keeps the predictor
state in the context between calls. EV-0117.

The coefficient index never exceeds 3 in the corpus (histogram 0..3 over
2 191 812 groups), so the two coefficient tables hold four entries each; the
overlapping .data bytes beyond that are the first residual row, not coefficients.

Usage:
  python tools/scripts/scdl.py --help
  python tools/scripts/scdl.py check assets/iso_archives/8/Localisation/act_1_briefing.asf
"""
import argparse
import array
import math
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adpcm as adpcmmod

GROUP_BYTES = 15
GROUP_SAMPLES = 28
ESCAPE_MAGIC = 0xEE
ESCAPE_BYTES = 1 + 4 + GROUP_SAMPLES * 2
STATE_BYTES = 4
CODEC_ID = 10

# .data 0x0042a618 and 0x0042a628: (a1 for x[n-1], a2 for x[n-2]).
COEFFICIENTS = ((0.0, 0.0), (0.9375, 0.0), (1.796875, -0.8125), (1.53125, -0.859375))

# .data 0x0042a638, 16 rows x 16 floats, verbatim from the image.
RESIDUALS = (
    (0, 4096, 8192, 12288, 16384, 20480, 24576, 28672,
     -32768, -28672, -24576, -20480, -16384, -12288, -8192, -4096),
    (0, 2048, 4096, 6144, 8192, 10240, 12288, 14336,
     -16384, -14336, -12288, -10240, -8192, -6144, -4096, -2048),
    (0, 1024, 2048, 3072, 4096, 5120, 6144, 7168,
     -8192, -7168, -6144, -5120, -4096, -3072, -2048, -1024),
    (0, 512, 1024, 1536, 2048, 2560, 3072, 3584,
     -4096, -3584, -3072, -2560, -2048, -1536, -1024, -512),
    (0, 256, 512, 768, 1024, 1280, 1536, 1792,
     -2048, -1792, -1536, -1280, -1024, -768, -512, -256),
    (0, 128, 256, 384, 512, 640, 768, 896,
     -1024, -896, -768, -640, -512, -384, -256, -128),
    (0, 64, 128, 192, 256, 320, 384, 448,
     -512, -448, -384, -320, -256, -192, -128, -64),
    (0, 32, 64, 96, 128, 160, 192, 224,
     -256, -224, -192, -160, -128, -96, -64, -32),
    (0, 16, 32, 48, 64, 80, 96, 112,
     -128, -112, -96, -80, -64, -48, -32, -16),
    (0, 8, 16, 24, 32, 40, 48, 56,
     -64, -56, -48, -40, -32, -24, -16, -8),
    (0, 4, 8, 12, 16, 20, 24, 28,
     -32, -28, -24, -20, -16, -12, -8, -4),
    (0, 2, 4, 6, 8, 10, 12, 14,
     -16, -14, -12, -10, -8, -6, -4, -2),
    (0, 1, 2, 3, 4, 5, 6, 7,
     -8, -7, -6, -5, -4, -3, -2, -1),
    (0,) * 16, (0,) * 16, (0,) * 16,
)


class ScdlError(Exception):
    pass


def expected_bytes(samples):
    """Channel block size for `samples` (without the container's align pad)."""
    return STATE_BYTES + GROUP_BYTES * -(-samples // GROUP_SAMPLES)


def decode_channel(blob, samples, state=None):
    """Decode one MAD/ASF channel block.

    With `state` None the block starts with its 4-byte LP header (two int16 LE:
    x[n-1], x[n-2]) exactly as FUN_00167524 reads it; pass `state` to continue a
    stream whose header was consumed elsewhere.
    Returns (float samples in int16 scale, end state).
    """
    if samples < 0:
        raise ScdlError(f"negative sample count {samples}")
    if state is None:
        if len(blob) < STATE_BYTES:
            raise ScdlError(f"channel block shorter than its {STATE_BYTES}-byte state")
        prev, older = struct.unpack_from("<2h", blob, 0)
        pos = STATE_BYTES
    else:
        prev, older = float(state[0]), float(state[1])
        pos = 0
    values, end_state, _ = decode_groups(blob, samples, pos, prev, older)
    return values, end_state


def scan_groups(blob, samples, pos=0):
    """Walk the group framing without decoding: 15 bytes per 28 samples, 61 for a
    0xEE escape. Returns (groups, escapes, offset past the last group)."""
    groups = escapes = 0
    while groups * GROUP_SAMPLES < samples and pos < len(blob):
        if blob[pos] == ESCAPE_MAGIC:
            if pos + ESCAPE_BYTES > len(blob):
                raise ScdlError(f"escape group at {pos} needs {ESCAPE_BYTES} bytes, "
                                f"block has {len(blob) - pos}")
            pos += ESCAPE_BYTES
            escapes += 1
        else:
            if pos + GROUP_BYTES > len(blob):
                raise ScdlError(f"group at {pos} needs {GROUP_BYTES} bytes, "
                                f"block has {len(blob) - pos}")
            pos += GROUP_BYTES
        groups += 1
    return groups, escapes, pos


def decode_groups(blob, samples, pos, prev, older):
    """Run the group loop (FUN_00169400) over `blob` from `pos`.

    Groups are 15 bytes (header + 14 residual bytes = 28 samples) or the 61-byte
    0xEE escape group (FUN_00169383: two BE int16 new predictor state, then 28 BE
    int16 raw samples). Stops after `samples` values or when the blob runs out.
    Returns (values, (prev, older), byte offset just past the last group).
    """
    out = array.array("f")
    while len(out) < samples and pos < len(blob):
        header = blob[pos]
        if header == ESCAPE_MAGIC:
            if pos + ESCAPE_BYTES > len(blob):
                raise ScdlError(f"escape group at {pos} needs {ESCAPE_BYTES} bytes, "
                                f"block has {len(blob) - pos}")
            prev = struct.unpack_from(">h", blob, pos + 1)[0]
            older = struct.unpack_from(">h", blob, pos + 3)[0]
            for i in range(GROUP_SAMPLES):
                out.append(float(struct.unpack_from(">h", blob, pos + 5 + 2 * i)[0]))
            pos += ESCAPE_BYTES
            continue
        index = header >> 4
        if index >= len(COEFFICIENTS):
            raise ScdlError(f"coefficient index {index} out of range at {pos}")
        a1, a2 = COEFFICIENTS[index]
        row = RESIDUALS[header & 0xF]
        if pos + GROUP_BYTES > len(blob):
            raise ScdlError(f"group at {pos} needs {GROUP_BYTES} bytes, "
                            f"block has {len(blob) - pos}")
        for i in range(pos + 1, pos + GROUP_BYTES):
            byte = blob[i]
            near = prev * a1 + older * a2 + row[byte >> 4]
            far = near * a1 + prev * a2 + row[byte & 0xF]
            out.append(near)
            out.append(far)
            prev, older = far, near
        pos += GROUP_BYTES
    if pos > len(blob):
        raise ScdlError("group ran past the end of the channel block")
    return out[:samples], (prev, older), pos


def decode_stream(blob, samples, state):
    """Decode one slice of a headerless channel stream (.mus GSTR framing).

    These slices carry no per-block LP state: it continues from the previous
    slice, so `state` is mandatory. Returns (values, end state, bytes consumed);
    the container may append 0..1 zero pad bytes after the last group.
    """
    if samples < 0:
        raise ScdlError(f"negative sample count {samples}")
    return decode_groups(blob, samples, 0, float(state[0]), float(state[1]))


def interleave(sides):
    """Clamp per-channel float streams (int16 scale) to one interleaved PCM16 LE buffer."""
    frames = array.array("h")
    for frame in zip(*sides):
        for value in frame:
            frames.append(max(-32768, min(32767, int(round(value)))))
    return frames.tobytes()


def decode_blocks(blocks, channels):
    """Decode SCDl blocks (mad.AudioBlock) -> interleaved PCM16 LE bytes.

    `blocks` is an iterable of objects exposing `.sample_count` and `.blocks`
    (one compressed channel block per channel, in channel order).
    """
    if channels < 1 or channels > 8:
        raise ScdlError(f"unsupported channel count {channels}")
    blocks = list(blocks)
    sides = []
    for channel in range(channels):
        side = array.array("f")
        for block in blocks:
            if len(block.blocks) < channels:
                raise ScdlError(f"block at {block.chunk.offset:#x} has "
                                f"{len(block.blocks)} channels, header says {channels}")
            side.extend(decode_channel(block.blocks[channel], block.sample_count)[0])
        sides.append(side)
    return interleave(sides)


def analyze(values):
    """Objective decode-quality report: level plus lag-1 autocorrelation."""
    n = len(values)
    if n < 2:
        return {"samples": n, "rms": 0.0, "peak": 0, "lag1": 0.0}
    mean = sum(values) / n
    ac1 = sum((values[i] - mean) * (values[i - 1] - mean) for i in range(1, n))
    var = sum((v - mean) ** 2 for v in values)
    return {"samples": n,
            "rms": round(math.sqrt(sum((v - mean) ** 2 for v in values) / n), 1),
            "peak": int(max(max(values), -min(values))),
            "lag1": round(ac1 / var, 4) if var else 0.0}


def cmd_check(args):
    import mad as madmod

    media = madmod.Mad(Path(args.source).read_bytes(), args.source)
    hdr = media.schl
    if hdr is None:
        raise ScdlError("no SCHl stream header")
    if hdr.codec_field != CODEC_ID:
        raise ScdlError(f"codec {hdr.codec_field:#02x} has no decoder here "
                        f"(only {CODEC_ID})")
    if hdr.layout != "PT":
        raise ScdlError(f"SCHl layout {hdr.layout}: no atom stream to read")
    total = sum(block.sample_count for block in media.audio_blocks)
    pcm = decode_blocks(media.audio_blocks, hdr.channels)
    wav = adpcmmod.pcm_wav(pcm, hdr.sample_rate, hdr.channels)
    print(f"source         {args.source}")
    print(f"stream         codec {hdr.codec_field}, {hdr.channels} ch, "
          f"{hdr.sample_rate} Hz, {total} samples ({total / hdr.sample_rate:.2f} s)")
    print(f"decoded        {len(pcm) // (2 * hdr.channels)} samples per channel, "
          f"{len(pcm)} bytes PCM16")
    print(f"wav            {len(wav)} bytes")
    report = analyze(array.array("h", pcm))
    print(f"level          rms={report['rms']} peak={report['peak']} "
          f"lag1 autocorrelation={report['lag1']}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="SCDl (codec 0x0A) LP-ADPCM decoder")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="decode a MAD/ASF audio stream and report it")
    check.add_argument("source")
    check.set_defaults(func=cmd_check)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
