#!/usr/bin/env python3
"""PT audio codec (`.mus` `SCHl` atom `0xA0 == 0x17`) - MPEG-1 Layer III granules.

PT is the engine's own framing of Layer III: one record per granule, no bit
reservoir, plus raw PCM records that store the 100 samples at each end of a clip
(the samples right after the priming trim and the samples the clip is cut on).
Every one of the 119 990 PT blocks of the 3 PT files parses under the law below,
and the sample accounting closes exactly on 119 690 of them; the remaining 300
are short by design (see "Sample accounting") (EV-0118).

Block body (little-endian SCDl header, data at +0x10)
----------------------------------------------------
    primer  4 B   sync word 98 B4 FF BF; the byte order alternates with the
                  block index (even blocks BE, odd blocks LE, so the first
                  block of every group is BE) - 116 990 flips, 0 exceptions
    record*       until the body runs out
    pad      0..3 zero bytes, so `data_size` stays a multiple of 4

Granule record (MSB-first fields, one record = 576 samples per channel):

    +0x00  u8   0x00 marker
    +0x01  u8   compact frame header  AA BB CC DD
                   AA = (h >> 6) & 3  version  -> 3 == MPEG-1 (576 per granule)
                   BB = (h >> 4) & 3  frequency index (0 == 44.1 kHz)
                   CC = (h >> 2) & 3  channels   (1 == stereo, 3 == mono)
                   DD =  h       & 3  -> decoder `obj+0x44`, quant selector
    +0x02  u1   granule index (0 or 1)
    +0x02  u8   scfsi, 4 bits per channel - only when the index is 1
    ...         per channel: part2_3_length (12 bits) + side info (47 bits)
    ...         main data: part2_3_length[0] + part2_3_length[1] bits
    pad         zero bits to the next byte boundary

Raw PCM record:

    +0x00  u8    0xEE marker
    +0x01  u16 BE position   counted backwards from the last granule boundary
    +0x03  u16 BE count      samples per channel
    +0x05  count x channels big-endian int16   (length 5 + count*channels*2)

    A record patches the block output at sample `granules_so_far * 576 - position`;
    the records of one block always form a single contiguous 100-sample window.

Evidence (addresses are VA in Default.xbe):
  FUN_00161199  @0x00161199  configure - consumes exactly this 8-bit header:
                             AA -> version flags, BB -> frequency table 0x3e0318,
                             CC -> channel count, DD -> `obj+0x44`, layer := 3.
  FUN_0016300a  @0x0016300a  layer 3 capacity = channels * 0x900 bytes
                             = 576 samples per channel per granule.
  FUN_0016159e  @0x0016159e  decode one frame: read(8) header, read(1) granule
                             index, then the side-info parser.
  FUN_00160441  @0x00160441  side info; the MPEG-1 branch (`obj+0x3b == 0`) reads
                             4 scfsi bits per channel only for the second granule,
                             then per channel 12 bits part2_3_length plus inline
                             groups of 22 and 25 bits = 47 bits.
  FUN_00160356  @0x00160356  the MSB-first bit reader (accumulator `obj+0x30`,
                             bits available `obj+0x34`, cursor `obj+0x24`, refill
                             8 bits at a time in FUN_00160327).
  FUN_00161664  @0x00161664  driver; on `*cursor == 0xEE` it reads a BE u16
                             position and a BE u16 count and writes count sample
                             pairs at `output + (576 - position)` (second channel
                             at +0x240 floats); on buffer exhaustion it primes a
                             fresh group with 0x451 = 1105 samples.
  FUN_00160b34  @0x00160b34  consumer of `obj+0x44`; only values 1 and 3 take a
                             different scalefactor path and the corpus uses
                             neither (measured D = 0 and 2 only).

Sample accounting, measured on the whole PT corpus:
    first block of a group   sample_count = granules * 576 - 1105   (3 000/3 000;
                             always 6 granules, and its PCM window starts at 1105,
                             so it replaces the first 100 samples the clip keeps)
    middle blocks            sample_count = granules * 576          (113 990/113 990;
                             never carry a PCM record)
    last block with a PCM    sample_count = end of that PCM window  (2 700/3 000)
    last block without one   sample_count <  granules * 576         (300/3 000, all
                             4 granules, short by 801..1 143 samples)
    sum of block sample_count == the group's 0x85 atom (mus.py verify)

Usage:
  python tools/scripts/pt.py check game/Data3.viv
  python tools/scripts/pt.py stats assets/iso_archives/Data3/border/Levels/Zone_03a/Music.mus
  python tools/scripts/pt.py records <file.mus> <group> <block>
"""
import argparse
import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mus as musmod  # noqa: E402

PRIMER = bytes.fromhex("98b4ffbf")
PRIMERS = (PRIMER, PRIMER[::-1])
PRIMING_SAMPLES = 1105          # FUN_00161664 primes a group with 0x451
SAMPLES_PER_GRANULE = 576
PCM_WINDOW_SAMPLES = 100        # every PCM window measured in the corpus
SIDE_INFO_BITS = 47             # FUN_00160441 MPEG-1 branch: 22 + 25 per channel
MARKER_GRANULE = 0x00
MARKER_PCM = 0xEE


class BitReader:
    """MSB-first bit cursor with a zero tail, so reads at the end still work."""

    def __init__(self, data, extra=8):
        self.size = len(data)
        self.n_bits = len(data) * 8
        self.value = int.from_bytes(data + b"\0" * extra, "big")
        self.total = self.n_bits + extra * 8

    def at(self, pos, width):
        return (self.value >> (self.total - pos - width)) & ((1 << width) - 1)


class Granule:
    """One granule record: 576 samples per channel."""

    kind = "granule"

    def __init__(self, start, header, index, scfsi, part23, main_bits, end):
        self.start = start              # byte offset of the marker
        self.header = header            # AA BB CC DD
        self.index = index              # 0 or 1
        self.scfsi = scfsi              # 4 bits per channel, only when index == 1
        self.part23 = part23            # part2_3_length per channel, bits
        self.main_bits = main_bits      # main data length, bits
        self.end = end                  # byte offset after the record

    version = property(lambda self: (self.header >> 6) & 3)
    freq_index = property(lambda self: (self.header >> 4) & 3)
    channel_field = property(lambda self: (self.header >> 2) & 3)
    quant = property(lambda self: self.header & 3)
    bytes = property(lambda self: self.end - self.start)


class PcmWindow:
    """One raw PCM record; `window` is its first sample index in the block."""

    kind = "pcm"

    def __init__(self, start, position, count, end, window):
        self.start = start
        self.position = position        # backwards from the granule boundary
        self.count = count              # samples per channel
        self.end = end
        self.window = window            # block-relative index of the first sample

    bytes = property(lambda self: self.end - self.start)


def parse_block(data, channels):
    """Walk one PT body. Returns (records, stop_byte, stop_reason)."""
    br = BitReader(data)
    pos = 32                                  # primer
    records = []
    granules = 0
    while pos < br.n_bits:
        marker = br.at(pos, 8)
        if marker == MARKER_PCM:
            offset = br.at(pos + 8, 16)
            count = br.at(pos + 24, 16)
            end = pos + 40 + count * channels * 16
            if end > br.n_bits:
                return records, pos // 8, "pcm record runs past the body"
            window = granules * SAMPLES_PER_GRANULE - offset
            records.append(PcmWindow(pos // 8, offset, count, end // 8, window))
            pos = end
        elif marker == MARKER_GRANULE:
            header = br.at(pos + 8, 8)
            if (header >> 6) & 3 != 3:
                return records, pos // 8, "header is not MPEG-1"
            if ((header >> 2) & 3) == 3:
                return records, pos // 8, "mono record"
            index = br.at(pos + 16, 1)
            cursor = pos + 17 + (8 if index else 0)
            scfsi = ([br.at(pos + 17 + 4 * ch, 4) for ch in range(channels)]
                     if index else [0] * channels)
            part23 = []
            for _ in range(channels):
                part23.append(br.at(cursor, 12))
                cursor += 12 + SIDE_INFO_BITS
            main = sum(part23)
            cursor += main
            end = cursor + (-cursor & 7)
            if end > br.n_bits:
                return records, pos // 8, "granule record runs past the body"
            records.append(Granule(pos // 8, header, index, scfsi, part23,
                                   main, end // 8))
            granules += 1
            pos = end
        else:
            return records, pos // 8, "bad marker %02x" % marker
    return records, br.n_bits // 8, "ok"


def tail_is_padding(data, stop):
    return (data[stop:] == b"\0" * (len(data) - stop)
            and len(data) == (stop + 3) & ~3)


def pcm_records(records):
    return [r for r in records if r.kind == "pcm"]


def window_span(records):
    """The block's PCM window as (first sample, one past last), "gap", or None."""
    windows = pcm_records(records)
    if not windows:
        return None
    for a, b in zip(windows, windows[1:]):
        if a.window + a.count != b.window:
            return "gap"
    return windows[0].window, windows[-1].window + windows[-1].count


def block_law(data, channels, sample_count, role, index=None):
    """Check the framing + accounting law for one PT body.

    `role` is "first", "middle" or "last" inside the group and `index` is the
    block index (needed for the primer byte-order parity).
    Returns (records, problems); no problems means the block satisfies the law.
    """
    problems = []
    if len(data) % 4:
        return [], ["data_size %d is not a multiple of 4" % len(data)]
    if data[:4] not in PRIMERS:
        return [], ["primer is %s, not %s/%s"
                    % (data[:4].hex(), PRIMERS[0].hex(), PRIMERS[1].hex())]
    if index is not None and (data[:4] == PRIMERS[0]) != (index % 2 == 0):
        problems.append("primer byte order does not match block index %d" % index)
    records, stop, why = parse_block(data, channels)
    if why != "ok" and not tail_is_padding(data, stop):
        return records, ["%s at byte %d of %d" % (why, stop, len(data))]
    granules = sum(1 for r in records if r.kind == "granule")
    capacity = granules * SAMPLES_PER_GRANULE
    span = window_span(records)
    if span == "gap":
        problems.append("pcm records are not one contiguous window")
        span = None
    if span:
        first, end = span
        counts = [r.count for r in pcm_records(records)]
        if sum(counts) != PCM_WINDOW_SAMPLES:
            problems.append("pcm window holds %d samples, not %d: %s"
                            % (sum(counts), PCM_WINDOW_SAMPLES, counts))
        if first < 0 or end > capacity:
            problems.append("pcm window [%d, %d) outside the block [0, %d)"
                            % (first, end, capacity))
    if role == "first":
        if sample_count != capacity - PRIMING_SAMPLES:
            problems.append("first block: %d samples != %d granules * 576 - %d"
                            % (sample_count, granules, PRIMING_SAMPLES))
        if span and span[0] != PRIMING_SAMPLES:
            problems.append("first block: pcm window starts at %d, expected the "
                            "priming boundary %d" % (span[0], PRIMING_SAMPLES))
    elif span:
        if sample_count != span[1]:
            problems.append("last block: %d samples != end of pcm window %d"
                            % (sample_count, span[1]))
    elif role == "middle":
        if sample_count != capacity:
            problems.append("middle block: %d samples != %d granules * 576"
                            % (sample_count, granules))
    elif sample_count > capacity:
        problems.append("tail block: %d samples > %d granules * 576"
                        % (sample_count, granules))
    return records, problems


def pt_blocks(mus):
    """Yield (group index, group, block index, role, channels, body, block)."""
    for gi, group in enumerate(mus.groups):
        if group.codec != 0x17:
            continue
        channels = group.channels or 2
        for bi, block in enumerate(group.blocks):
            data = block.blob[block.data_offset:block.data_offset + block.data_size]
            role = "first" if bi == 0 else \
                "last" if bi == len(group.blocks) - 1 else "middle"
            yield gi, group, bi, role, channels, data, block


def main_check(args):
    stats = collections.Counter()
    fails = []
    for name, blob in musmod.iter_mus(args.sources):
        mus = musmod.Mus(blob, name)
        stats["groups"] += sum(1 for g in mus.groups if g.codec == 0x17)
        for gi, _group, bi, role, channels, data, block in pt_blocks(mus):
            stats["blocks"] += 1
            _records, problems = block_law(data, channels, block.sample_count,
                                           role, bi)
            if problems:
                stats["fail"] += 1
                if len(fails) < 20:
                    fails.append("%s g%d b%d (%s): %s"
                                 % (name, gi, bi, role, "; ".join(problems)))
                continue
            stats["pass " + role] += 1
            stats["pass"] += 1
    print("PT groups: %d   blocks: %d   pass: %d   fail: %d"
          % (stats["groups"], stats["blocks"], stats["pass"], stats["fail"]))
    for role in ("first", "middle", "last"):
        print("  %s blocks OK: %d" % (role, stats["pass " + role]))
    for line in fails:
        print("FAIL", line)
    return 1 if stats["fail"] else 0


def main_stats(args):
    stats = collections.Counter()
    primers = collections.Counter()
    headers = collections.Counter()
    quant = collections.Counter()
    granules_hist = collections.Counter()
    short_hist = collections.Counter()
    window_hist = collections.Counter()
    for name, blob in musmod.iter_mus(args.sources):
        mus = musmod.Mus(blob, name)
        for _gi, _group, _bi, role, channels, data, block in pt_blocks(mus):
            stats["blocks"] += 1
            primers[data[:4].hex()] += 1
            records, stop, why = parse_block(data, channels)
            stats["stop: " + ("body" if why == "ok" or tail_is_padding(data, stop)
                              else "FAIL " + why)] += 1
            n_gran = sum(1 for r in records if r.kind == "granule")
            granules_hist[(role, n_gran)] += 1
            for rec in records:
                if rec.kind == "granule":
                    headers["%02x" % rec.header] += 1
                    quant[rec.quant] += 1
                else:
                    window_hist[(role, rec.count)] += 1
            span = window_span(records)
            if span and span != "gap":
                stats["pcm windows in %s blocks" % role] += 1
            elif role == "last":
                short_hist[n_gran * SAMPLES_PER_GRANULE - block.sample_count] += 1
    print("blocks:", stats["blocks"])
    for key, value in sorted(stats.items()):
        if key != "blocks":
            print("  %s: %d" % (key, value))
    print("primers:", primers.most_common())
    print("frame headers:", headers.most_common())
    print("quant field D:", quant.most_common())
    print("granules per block:", sorted(granules_hist.items()))
    print("pcm record sizes (role, samples):", window_hist.most_common(6))
    short = sorted(short_hist.items())
    print("last blocks without a pcm window: %d, shortfall %s..%s"
          % (sum(v for _k, v in short), short[0][0] if short else "-",
             short[-1][0] if short else "-"))


def main_records(args):
    path = Path(args.file)
    mus = musmod.Mus(path.read_bytes(), str(path))
    group = mus.groups[args.group]
    if group.codec != 0x17:
        print("%s g%d is %s, not PT" % (path.name, args.group, group.layout))
        return 1
    block = group.blocks[args.block]
    channels = group.channels or 2
    data = block.blob[block.data_offset:block.data_offset + block.data_size]
    role = "first" if args.block == 0 else \
        "last" if args.block == len(group.blocks) - 1 else "middle"
    print("%s g%d b%d (%s of %d): codec=0x%02x ch=%d rate=%d samples=%d body=%d B "
          "primer=%s" % (path.name, args.group, args.block, role,
                         len(group.blocks), group.codec, channels,
                         group.sample_rate, block.sample_count, len(data),
                         data[:4].hex()))
    records, problems = block_law(data, channels, block.sample_count, role,
                                  args.block)
    _records, stop, why = parse_block(data, channels)
    granules = 0
    for rec in records:
        if rec.kind == "granule":
            granules += 1
            print("  granule @%4d len=%4d hdr=%02x v=%d f=%d c=%d D=%d gr=%d "
                  "scfsi=%s p23=%s main=%4d bits"
                  % (rec.start, rec.bytes, rec.header, rec.version,
                     rec.freq_index, rec.channel_field, rec.quant, rec.index,
                     rec.scfsi, rec.part23, rec.main_bits))
        else:
            print("  pcm     @%4d len=%4d position=%3d count=%3d -> block samples "
                  "[%d, %d)" % (rec.start, rec.bytes, rec.position, rec.count,
                                rec.window, rec.window + rec.count))
    span = window_span(records)
    stop_desc = "zero padding" if why != "ok" and tail_is_padding(data, stop) else why
    print("  stop @%d (%s), %d granules = %d samples/ch%s"
          % (stop, stop_desc, granules, granules * SAMPLES_PER_GRANULE,
             "" if not span or span == "gap"
             else ", pcm window [%d, %d)" % span))
    print("  law: %s" % ("OK" if not problems else "; ".join(problems)))
    return 0 if not problems else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="PT (codec 0x17) MPEG-1 Layer III granule framing (EV-0118)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check", help="verify the framing law on every PT block")
    p.add_argument("sources", nargs="+", help=".mus file, directory, .viv or .ark")
    p.set_defaults(func=main_check)
    p = sub.add_parser("stats", help="print the measured PT corpus statistics")
    p.add_argument("sources", nargs="+")
    p.set_defaults(func=main_stats)
    p = sub.add_parser("records", help="dump the records of one PT block")
    p.add_argument("file")
    p.add_argument("group", type=int)
    p.add_argument("block", type=int)
    p.set_defaults(func=main_records)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
