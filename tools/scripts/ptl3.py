#!/usr/bin/env python3
"""PT (codec 0x17) Layer III backend - tables and bit walk read from Default.xbe.

The record framing is documented in pt.py (EV-0118); this module is the backend
behind it.  Every table comes out of the guest image, so the decoder cannot drift
from what the console does.  Addresses are VA in Default.xbe, the functions that
use them are listed in source_code/02_ghidra/decomp/pt_*.c.

One granule record, MSB-first (EV-0118):

    u8 marker 0x00 | u8 compact header AA/BB/CC/DD | u1 granule index
    per channel, only when the index is 1: 4 bits of scfsi (one per group)
    per channel: 12 part2_3_length, 22 bits (big_values 9, global_gain 8,
                 scalefac_compress 4, window_switching_flag 1), 25 bits:
        long  : block_type is folded into the flag, so the chunk is
                table_select 5+5+5, region0_count 4, region1_count 3,
                preflag 1, scalefac_scale 1, count1_table_select 1
        short : block_type 2, mixed_block_flag 1, table_select 5+5,
                subblock_gain 3+3+3, preflag, scalefac_scale, count1_select
                (region0 := 8 for block_type 2 without mixing else 7,
                 region1 := 20 - region0 - FUN_00160441 @0x160441)
    per channel, in order: scalefactors, then main data.  part2_3_length is the
    budget of that pair - FUN_00161400 measures the cursor *before* the
    scalefactors and hands it to FUN_00160df5, which must not run past it.

Scalefactors (FUN_0016072c @0x16072c, the MPEG-1 branch used by this corpus) live
in a 63-slot u16 array per channel that survives across records:

    long   : slots 0..20 as groups of 6,5,5,5; widths A[sc] for the first two
             groups and B[sc] for the last two (0x3e0348 / 0x3e0358); a set scfsi
             bit keeps the previous granule's group; slots 21,22 = 0
    short  : 12 columns x 3 rows from slot 23 with stride 13; columns 0..5 use
             A[sc], 6..11 use B[sc]; slots 35, 48, 61 = 0
    mixed  : 8 long slots of A[sc], then columns 3..11 of the short grid
             (3 columns of A[sc], 6 of B[sc])
    FUN_001603a1 @0x1603a1 reads n bits and returns 0 for n == 0, so a width of 0
    costs nothing.

Main data (FUN_00160df5 @0x160df5): big_values pairs decoded with the engine's own
threaded trees at 0x3ea3f8 (negative node -k: bit 0 goes to the next node, bit 1
skips k of them; a non-negative leaf is (x<<4)|y), linbits from 0x3ea478 and one
sign bit per non-zero value; then groups of 4 coefficients of magnitude iscale
from the tail table 0x3ea498 (6-bit peek) or 0x3ea518 (4-bit peek), chosen by the
count1_table_select bit, until the budget is spent.  iscale[g] is the float at
0x3e07c4 - 4*g = 2**(g/4 - 52.5) and ico[n] at 0x3e07c8 is n**(4/3); the
scalefactor multipliers that FUN_00163295 @0x163295 looks up are the same ramp
(stride 8, so 2**(-index/2)).

Usage:
  python tools/scripts/ptl3.py budget game/Data3.viv
  python tools/scripts/ptl3.py windows assets/iso_archives/Data3/border/Levels/Zone_03a/Music.mus
  python tools/scripts/ptl3.py verify  <file.mus> --group 0
"""
import argparse
import collections
import math
import struct
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mus as musmod  # noqa: E402
import pt as ptmod  # noqa: E402
from xbe import Xbe  # noqa: E402

XBE_PATH = Path("game/Default.xbe")

# VA of every table the granule decoder reads (EV-0118)
VA_WIDTH_A = 0x003E0348          # 16 B  group 0/1 widths      (FUN_0016072c)
VA_WIDTH_B = 0x003E0358          # 16 B  group 2/3 widths      (FUN_0016072c)
VA_PREFLAT = 0x003E03B0          # 23 B  preflat offsets       (FUN_00163295)
VA_ISCALE0 = 0x003E07C4          # iscale[g] = float at VA_ISCALE0 - 4*g
VA_ICO = 0x003E07C8              # ico[n] = n ** (4/3)
VA_SFB = 0x003E8808              # 6 rows x 23 int16 band boundaries
VA_TREES = 0x003EA3F8            # 32 pointers to the huffman trees
VA_LINBITS = 0x003EA478          # 32 B  linbits per tree
VA_COUNT1_PTR = 0x003EA538       # long / short tail table
VA_COUNT1_SHIFT = 0x003EA53E     # 32 - peek bits, one per tail table

ISCALE_ENTRIES = 256
ICO_ENTRIES = 8208               # 0xf + (2 ** 13 - 1) is the largest index used
SFB_ROWS = 6                     # rows 0..5; MPEG-1 uses 3 + the frequency field
SFB_LONG = 23                    # int16 long boundaries, 46 B
SFB_SHORT = 14                   # u8 short boundaries, 14 B (60 B row = FUN_00163295's 0x3c)
SF_SLOTS = 63
COEFFS = 576
SBLIMIT = 32
SSLIMIT = 18
BANK_ROW = 0x110                 # floats per synthesis bank row (mpg123 frame.c: real_buffs stride)
BANK_ROWS = 2                    # the two rows one channel uses, indexed by the bo parity

# The synthesis stages are the MPEG-1 Layer III ones the engine carries; the
# tables here are the analytic sets of init_layer3.h plus the 512-tap window of
# tabinit.c.  The guest runs the same maths twice over: float stages - the MS
# butterfly of FUN_001643e4 @0x1643e4 uses DAT_003e8d4c = 0.7071067690849304 -
# and an MMX fixed-point polyphase bank: FUN_00166565 @0x166565 pmaddwd's the
# int16 window taps at 0x3ea9a8 with >>13 and packssdw, and the FUN_00165bdc
# @0x165bdc it calls pmaddwd's Q14 coefficients (DAT_00429f28..DAT_00429fa0, all
# <= 16384) with >>14.  This module stays in float, so its samples agree with the
# engine's own stored windows in position exactly, and in amplitude to a median
# gain of 0.9752 and 1.6 % of the window rms measured over 19587 window channels
# of the corpus; see source_code/03_formats/pt.md (EV-0118/0119).

# intwinbase[] of tabinit.c: 257 entries, the last one reached by the i=256
# iteration of the window builder below.
INTWINBASE = (
    0, -1, -1, -1, -1, -1, -1, -2, -2, -2, -2, -3, -3, -4, -4, -5, -5, -6,
    -7, -7, -8, -9, -10, -11, -13, -14, -16, -17, -19, -21, -24, -26, -29,
    -31, -35, -38, -41, -45, -49, -53, -58, -63, -68, -73, -79, -85, -91,
    -97, -104, -111, -117, -125, -132, -139, -147, -154, -161, -169, -176,
    -183, -190, -196, -202, -208, -213, -218, -222, -225, -227, -228, -228,
    -227, -224, -221, -215, -208, -200, -189, -177, -163, -146, -127, -106,
    -83, -57, -29, 2, 36, 72, 111, 153, 197, 244, 294, 347, 401, 459, 519,
    581, 645, 711, 779, 848, 919, 991, 1064, 1137, 1210, 1283, 1356, 1428,
    1498, 1567, 1634, 1698, 1759, 1817, 1870, 1919, 1962, 2001, 2032, 2057,
    2075, 2085, 2087, 2080, 2063, 2037, 2000, 1952, 1893, 1822, 1739, 1644,
    1535, 1414, 1280, 1131, 970, 794, 605, 402, 185, -45, -288, -545, -814,
    -1095, -1388, -1692, -2006, -2330, -2663, -3004, -3351, -3705, -4063,
    -4425, -4788, -5153, -5517, -5879, -6237, -6589, -6935, -7271, -7597,
    -7910, -8209, -8491, -8755, -8998, -9219, -9416, -9585, -9727, -9838,
    -9916, -9959, -9966, -9935, -9863, -9750, -9592, -9389, -9139, -8840,
    -8492, -8092, -7640, -7134, -6574, -5959, -5288, -4561, -3776, -2935,
    -2037, -1082, -70, 998, 2122, 3300, 4533, 5818, 7154, 8540, 9975, 11455,
    12980, 14548, 16155, 17799, 19478, 21189, 22929, 24694, 26482, 28289,
    30112, 31947, 33791, 35640, 37489, 39336, 41176, 43006, 44821, 46617,
    48390, 50137, 51853, 53534, 55178, 56778, 58333, 59838, 61289, 62684,
    64019, 65290, 66494, 67629, 68692, 69679, 70590, 71420, 72169, 72835,
    73415, 73908, 74313, 74630, 74856, 74992, 75038)

AA_CS = []
AA_CA = []
for _c in (-0.6, -0.535, -0.33, -0.185, -0.095, -0.041, -0.0142, -0.0037):
    _sq = math.sqrt(1.0 + _c * _c)
    AA_CS.append(1.0 / _sq)
    AA_CA.append(_c / _sq)


def _make_win():
    """win[0..3] of INT123_init_layer3; row 2 is the 12-tap short window."""
    win = [[0.0] * 36 for _ in range(4)]
    for i in range(18):
        win[0][i] = win[1][i] = (0.5 * math.sin(math.pi / 72.0 * (2 * i + 1))
                                 / math.cos(math.pi * (2 * i + 19) / 72.0))
        win[0][i + 18] = win[3][i + 18] = (
            0.5 * math.sin(math.pi / 72.0 * (2 * (i + 18) + 1))
            / math.cos(math.pi * (2 * (i + 18) + 19) / 72.0))
    for i in range(6):
        win[1][i + 18] = 0.5 / math.cos(math.pi * (2 * (i + 18) + 19) / 72.0)
        win[3][i + 12] = 0.5 / math.cos(math.pi * (2 * (i + 12) + 19) / 72.0)
        win[1][i + 24] = (0.5 * math.sin(math.pi / 24.0 * (2 * i + 13))
                          / math.cos(math.pi * (2 * (i + 24) + 19) / 72.0))
        win[1][i + 30] = win[3][i] = 0.0
        win[3][i + 6] = (0.5 * math.sin(math.pi / 24.0 * (2 * i + 1))
                         / math.cos(math.pi * (2 * (i + 6) + 19) / 72.0))
    for i in range(12):
        win[2][i] = (0.5 * math.sin(math.pi / 24.0 * (2 * i + 1))
                     / math.cos(math.pi * (2 * i + 7) / 24.0))
    return win


WIN = _make_win()
# win1[j][i] = -win[j][i] on odd i, lengths {36, 36, 12, 36}
WIN1 = [[(w[i] if not (i & 1) else -w[i]) for i in range(12 if j == 2 else 36)]
        for j, w in enumerate(WIN)]

COS9 = [math.cos(math.pi / 9.0), math.cos(5.0 * math.pi / 9.0),
        math.cos(7.0 * math.pi / 9.0)]
COS18 = [math.cos(math.pi / 18.0), math.cos(11.0 * math.pi / 18.0),
         math.cos(13.0 * math.pi / 18.0)]
TFCOS36 = [0.5 / math.cos(math.pi * (2 * i + 1) / 36.0) for i in range(9)]
TFCOS12 = [0.5 / math.cos(math.pi * (2 * i + 1) / 12.0) for i in range(3)]
COS6_1 = math.cos(math.pi / 6.0)
COS6_2 = math.cos(2.0 * math.pi / 6.0)
ZERO_22 = [0] * 22                 # pretab_choice[0] of III_dequantize_sample
# INT123_init_costabs: cos64[16], cos32[8], cos16[4], cos8[2], cos4[1]
PNTS = [[1.0 / (2.0 * math.cos(math.pi * (2 * k + 1) / (64 >> i)))
         for k in range(16 >> i)] for i in range(5)]


def make_decwin(outscale=1.0):
    """INT123_make_decode_tables: the 544-entry window the polyphase bank reads."""
    dec = [0.0] * (512 + 32)
    scale = -0.5 * outscale
    idx = 0
    for i in range(512):
        j = i if i < 256 else 512 - i
        if idx < 528:
            dec[idx] = dec[idx + 16] = INTWINBASE[j] * scale
        if i % 32 == 31:
            idx -= 1023
        if i % 64 == 63:
            scale = -scale
        idx += 32
    return dec


DECWIN = make_decwin()


class OutOfBody(Exception):
    """The bit walk left the reader window - the record being parsed is already broken."""


class BandRow:
    """One row of the band table at 0x3e8808 (60 B), with the derived limits and maps.

    The long boundaries are 23 int16 (0..576) and the short ones 14 u8 counted per
    window (0..192); the three windows of a short band interleave in the coefficient
    line, so every short boundary is multiplied by three to get the flat position the
    hybrid and the limits work in.  FUN_00163295 @0x163295 switches after band 8 on
    the MPEG-1 rows and after band 6 on the others, which is where a mixed block's
    long part stops.

    A short band holds its own per-window count in the coefficient line, so a map
    record carries `pairs = per-window width / 2` and the flat cursor steps by the
    tripled width - `i += 6 * pairs` in mpg123's words (init_layer3.h:146-174),
    where bandInfo[].shortDiff is per window while shortIdx is already times three.
    """

    def __init__(self, long_idx, short_per_window, mpeg1):
        self.long_idx = long_idx
        self.short_idx = [3 * v for v in short_per_window]
        self.switch_idx = 8 if mpeg1 else 6
        long_diff = [self.long_idx[i + 1] - self.long_idx[i] for i in range(22)]
        win_diff = [short_per_window[i + 1] - short_per_window[i] for i in range(13)]
        # III_get_side_info/INT123_init_layer3_stuff: the subband a band ends in
        self.long_limit = [min((v - 1 + 8) // 18 + 1, SBLIMIT) for v in self.long_idx]
        self.short_limit = [min((v - 1) // 18 + 1, SBLIMIT) for v in self.short_idx]
        # the (pairs, flat, lwin, cb) records of mpg123's map[j][0..2]
        self.long_map = [(long_diff[cb] // 2, cb) for cb in range(22)]
        mixed, i = [], 0
        for cb in range(self.switch_idx):
            mixed.append((long_diff[cb] // 2, i, 3, cb))
            i += long_diff[cb]
        for cb in range(3, 13):
            pairs = win_diff[cb] // 2
            for lwin in range(3):
                mixed.append((pairs, i + lwin, lwin, cb))
            i += 6 * pairs
        self.mixed_map = mixed
        pure, i = [], 0
        for cb in range(13):
            pairs = win_diff[cb] // 2
            for lwin in range(3):
                pure.append((pairs, i + lwin, lwin, cb))
            i += 6 * pairs
        self.short_map = pure


class Tables:
    """The decoder tables, lifted verbatim out of the guest image."""

    def __init__(self, xbe_path=XBE_PATH):
        x = Xbe(str(xbe_path))
        self.width_a = list(x.read_va(VA_WIDTH_A, 16))
        self.width_b = list(x.read_va(VA_WIDTH_B, 16))
        self.preflat = list(x.read_va(VA_PREFLAT, 23))
        base = VA_ISCALE0 - 4 * (ISCALE_ENTRIES - 1)
        floats = struct.unpack("<%df" % ISCALE_ENTRIES, x.read_va(base, 4 * ISCALE_ENTRIES))
        self.iscale = list(reversed(floats))         # address falls as gain grows
        self.ico = list(struct.unpack(
            "<%df" % ICO_ENTRIES, x.read_va(VA_ICO, 4 * ICO_ENTRIES)))
        self.sfb = []
        for r in range(SFB_ROWS):
            raw = x.read_va(VA_SFB + r * (2 * SFB_LONG + SFB_SHORT),
                            2 * SFB_LONG + SFB_SHORT)
            self.sfb.append(BandRow(list(struct.unpack("<%dh" % SFB_LONG,
                                                       raw[:2 * SFB_LONG])),
                                    list(raw[2 * SFB_LONG:]), r >= 3))
        ptrs = struct.unpack("<32I", x.read_va(VA_TREES, 128))
        self.linbits = list(x.read_va(VA_LINBITS, 32))
        distinct = sorted({p for p in ptrs if p})
        end = {p: (distinct[i + 1] if i + 1 < len(distinct) else VA_TREES)
               for i, p in enumerate(distinct)}
        self.trees = []
        for p in ptrs:
            if not p:
                self.trees.append(None)               # tables 0, 4, 14: no symbols
                continue
            n = (end[p] - p) // 2
            self.trees.append(struct.unpack("<%dh" % n, x.read_va(p, 2 * n)))
        # FUN_00160df5 indexes both arrays with a stride of 8 bytes:
        #   &PTR_DAT_003ea538[count1_select * 2]  -> u32 at +0 and +8
        #   (&DAT_003ea53e[count1_select * 8]) & 0x1f
        c1_block = x.read_va(VA_COUNT1_PTR, 16)
        c1_ptr = struct.unpack("<II", c1_block[0:4] + c1_block[8:12])
        shifts = list(x.read_va(VA_COUNT1_SHIFT, 16))
        self.count1 = []
        for i, va in enumerate(c1_ptr):
            peek = 32 - shifts[i * 8]
            rows = 1 << peek
            body = x.read_va(va, 2 * rows)
            self.count1.append((peek, [(body[2 * r] & 0xF, body[2 * r + 1])
                                       for r in range(rows)]))

    def region_bounds(self, freq_row, si):
        """(region1 start, region2 start) as coefficient indices - local_8/local_c."""
        if si.block_type == 2:
            return 36, COEFFS
        row = self.sfb[freq_row].long_idx
        if si.region0 + si.region1 + 2 > 22:
            return row[si.region0 + 1], COEFFS
        return row[si.region0 + 1], row[si.region0 + si.region1 + 2]


class SideInfo:
    """Side info of one granule/channel, named like the engine's fields."""

    __slots__ = ("part23", "big_values", "global_gain", "compress", "ws",
                 "block_type", "mixed", "sel", "region0", "region1",
                 "preflat", "scale", "tail", "subgain", "sf_bits", "stuff_bits",
                 "tail_rewind", "huff_over", "maxb")

    def __str__(self):
        kind = ("long" if self.block_type == 0 else
                "short" if not self.mixed else "mixed")
        return ("p23=%-4d big=%-4d gain=%-3d sc=%-2d %s bt=%d sel=%s r=%d/%d "
                "pfl=%d scale=%d c1=%d sub=%s sfbits=%d stuff=%d rewind=%d "
                "ho=%d"
                % (self.part23, self.big_values, self.global_gain, self.compress,
                   kind, self.block_type, list(self.sel), self.region0, self.region1, self.preflat,
                   self.scale, self.tail, list(self.subgain), self.sf_bits,
                   self.stuff_bits, self.tail_rewind, self.huff_over))


def read_side_info(br, pos, index, channels):
    """FUN_00160441 @0x160441, MPEG-1 branch: (list of SideInfo, scfsi, new pos)."""
    scfsi = []
    for _ch in range(channels):
        if index:
            scfsi.append([br.at(pos + bit, 1) for bit in range(4)])
            pos += 4
        else:
            scfsi.append([0] * 4)
    out = []
    for _ch in range(channels):
        si = SideInfo()
        si.stuff_bits = 0
        si.tail_rewind = 0
        si.huff_over = 0
        si.sf_bits = 0
        si.maxb = 0
        si.part23 = br.at(pos, 12)
        pos += 12
        chunk = br.at(pos, 22)
        si.big_values = (chunk >> 13) & 0x1FF
        si.global_gain = (chunk >> 5) & 0xFF
        si.compress = (chunk >> 1) & 0xF
        si.ws = chunk & 1
        pos += 22
        chunk = br.at(pos, 25)
        pos += 25
        # The trailing three bits land at struct+0x13, +0x14 and +0x0f
        # (FUN_00160441): the pretab flag read by FUN_00163295, the
        # scalefac_scale shift, and the count1 table index of FUN_00160df5.
        si.preflat = (chunk >> 2) & 1
        si.scale = (chunk >> 1) & 1
        si.tail = chunk & 1
        if si.ws:
            si.block_type = (chunk >> 23) & 3
            si.mixed = (chunk >> 22) & 1
            si.sel = ((chunk >> 17) & 0x1F, (chunk >> 12) & 0x1F, 0)
            si.subgain = ((chunk >> 9) & 7, (chunk >> 6) & 7, (chunk >> 3) & 7)
            if not si.block_type:
                return None, ["window_switching with block_type 0 "
                              "(FUN_00160441 aborts the frame)"], pos
            # FUN_00160441: the short block has the regions fixed
            si.region0 = 8 if (si.block_type == 2 and not si.mixed) else 7
            si.region1 = 20 - si.region0
        else:
            si.block_type = 0
            si.mixed = 0
            si.sel = ((chunk >> 20) & 0x1F, (chunk >> 15) & 0x1F, (chunk >> 10) & 0x1F)
            si.subgain = (0, 0, 0)
            si.region0 = (chunk >> 6) & 0xF
            si.region1 = (chunk >> 3) & 7
        out.append(si)
    return out, scfsi, pos


def read_scalefactors(br, pos, si, tables, sf, scfsi, reuse):
    """FUN_0016072c @0x16072c: fill the channel's 63-slot array, return new pos."""
    wa = tables.width_a[si.compress]
    wb = tables.width_b[si.compress]
    bits = 0
    if not si.ws or si.block_type != 2:
        base = 0
        groups = ((6, wa), (5, wa), (5, wb), (5, wb))
        for g, (count, width) in enumerate(groups):
            if reuse and scfsi[g]:
                base += count
                continue
            for k in range(count):
                sf[base + k] = br.at(pos, width) if width else 0
                pos += width
                bits += width
            base += count
        sf[21] = 0
        sf[22] = 0
        si.sf_bits = bits
        return pos
    if not si.mixed:
        for k in range(12):
            width = wa if k < 6 else wb
            for r in range(3):
                sf[23 + r * 13 + k] = br.at(pos, width) if width else 0
                pos += width
                bits += width
    else:
        for k in range(8):
            sf[k] = br.at(pos, wa) if wa else 0
            pos += wa
            bits += wa
        for c in range(3):
            for r in range(3):
                sf[26 + r * 13 + c] = br.at(pos, wa) if wa else 0
                pos += wa
                bits += wa
        for c in range(6):
            for r in range(3):
                sf[29 + r * 13 + c] = br.at(pos, wb) if wb else 0
                pos += wb
                bits += wb
    sf[35] = 0
    sf[48] = 0
    sf[61] = 0
    si.sf_bits = bits
    return pos


def _bits(br, pos, width):
    """Read width bits; a walk that leaves the reader window is already broken."""
    if pos + width > br.total:
        raise OutOfBody(pos)
    return br.at(pos, width)


def _gain(iscale, base, t):
    """2**((base - t - 210)/4): the guest reads this as iscale[base - t].

    The ramp table covers indices 0..255 (0x3e07c4 down to 0x3e03c4); outside it
    the value is evaluated directly, which is what the engine's own wider gainpow2
    array would give.  Every PT record measured so far stays inside the table.
    """
    g = base - t
    if 0 <= g < ISCALE_ENTRIES:
        return iscale[g]
    return 2.0 ** ((g - 210) * 0.25)


def _decode_pair(br, pos, table_no, tables):
    """One big-values pair: (new pos, x, y, sign of x, sign of y)."""
    tree = tables.trees[table_no]
    if tree is None:
        return pos, 0, 0, 0, 0
    node = 0
    while True:
        if node >= len(tree):
            raise OutOfBody(pos)
        v = tree[node]
        if v >= 0:
            break
        node += 1
        if _bits(br, pos, 1):
            node -= v                  # v is negative: skip -v nodes
        pos += 1
    x, y = v >> 4, v & 0xF
    lin = tables.linbits[table_no]
    if x == 0xF and lin:
        x = 0xF + _bits(br, pos, lin)
        pos += lin
    sx = _bits(br, pos, 1) if x else 0
    pos += 1 if x else 0
    if y == 0xF and lin:
        y = 0xF + _bits(br, pos, lin)
        pos += lin
    sy = _bits(br, pos, 1) if y else 0
    pos += 1 if y else 0
    return pos, x, y, sx, sy


def decode_main_data(br, pos, si, tables, freq_row, budget, xr=None, sf=None,
                     ms_stereo=False):
    """FUN_00160df5 @0x160df5 and III_dequantize_sample: bits -> 576 coefficients.

    big_values pairs are read unconditionally - the budget only drives the count1
    tail loop.  Afterwards the cursor is forced back onto the budget (FUN_001603b2
    unreads an overshoot, FUN_00160356 eats stuff bits) and the engine drops the
    last group, so the coefficients from end index - 4 are part of the zero fill.

    With `xr` (576 zeros) and `sf` (the channel's 63 scalefactor slots) the walk
    also lays out the MDCT coefficients the way III_dequantize_sample does: the
    band map of the block's own row decides the flat coefficient position, so a
    short block writes every third slot and the three windows interleave.  si.maxb
    receives the subband limit the hybrid stage stops at.
    """
    problems = []
    row = tables.sfb[freq_row]
    # Every long/short decision in the engine is the same test
    # (FUN_00160df5, FUN_0016072c, FUN_00163295: `ws == 0 || block_type != 2`),
    # so a transition block (block_type 1 or 3) uses the long map even though it
    # has the window-switching flag set.
    short = si.block_type == 2
    r1, r2 = tables.region_bounds(freq_row, si)
    if 2 * si.big_values > COEFFS:
        return pos, 0, ["big_values %d needs %d coefficients"
                        % (si.big_values, 2 * si.big_values)]
    pairs = si.big_values
    if pairs <= r1 // 2:
        l = [pairs, 0, 0]
    elif pairs <= r2 // 2:
        l = [r1 // 2, pairs - r1 // 2, 0]
    else:
        l = [r1 // 2, (r2 - r1) // 2, pairs - r2 // 2]

    gain_base = si.global_gain - (2 if ms_stereo else 0)
    shift = 1 + si.scale
    iscale = tables.iscale
    ico = tables.ico
    preflat = tables.preflat if si.preflat else ZERO_22
    if short:
        m = iter(row.mixed_map if si.mixed else row.short_map)
        mx = [2, 2, 2, -1] if si.mixed else [-1, -1, -1, -1]
    else:
        m = iter(row.long_map)
        mx = [-1, -1, -1, -1]
    mc = 0
    flat = 0
    step = 1
    cb = 0
    lwin = 3
    idx = 0
    v = 1.0

    def load(rec):
        """Band load of III_dequantize_sample: (mc, flat, cb, lwin, gain, step).

        `flat` is None on the pure-long map: there the write cursor simply runs
        through the coefficient line (xrpnt++), while a short or mixed band names
        its own interleaved start position.
        """
        if not short:
            cnt, band = rec
            return (cnt, None, band, 3,
                    _gain(iscale, gain_base, (sf[band] + preflat[band]) << shift), 1)
        cnt, start, band_lwin, band = rec
        if band_lwin == 3:
            return (cnt, start, band, 3,
                    _gain(iscale, gain_base, sf[band] << shift), 1)
        return (cnt, start, band, band_lwin,
                _gain(iscale, gain_base,
                      (sf[23 + 13 * band_lwin + band] << shift)
                      + 8 * si.subgain[band_lwin]), 3)

    def nxt():
        """Next band load, or None once the 576-line map is walked through.

        FUN_00160df5 has no l3 counter: a granule with an odd big_values can start
        one tail group more than the 288 pairs of the map hold.  The engine keeps
        writing past its coefficient line - the next channel's dequant overwrites
        every position anyway - so the walk continues with the last band's gain
        and the coefficients outside 0..575 are dropped here.
        """
        try:
            return load(next(m))
        except StopIteration:
            return None

    for i in range(2 if short else 3):
        table_no = si.sel[i]
        for _p in range(l[i]):
            if not mc:
                got = nxt()
                if got is not None:
                    mc, pos_flat, cb, lwin, v, step = got
                    if pos_flat is not None:
                        flat = pos_flat
            pos, x, y, sx, sy = _decode_pair(br, pos, table_no, tables)
            if x:
                mx[lwin] = cb
                if xr is not None and flat < COEFFS:
                    xr[flat] = -ico[x] * v if sx else ico[x] * v
            flat += step
            if y:
                mx[lwin] = cb
                if xr is not None and flat < COEFFS:
                    xr[flat] = -ico[y] * v if sy else ico[y] * v
            flat += step
            mc -= 1
            idx += 2
    si.huff_over = max(0, pos - budget)
    peek, rows = tables.count1[si.tail]
    # FUN_00160df5 bounds the tail only by the budget and by the coefficient
    # cursor (0x23f), not by mpg123's l3 counter.
    while pos < budget and idx <= COEFFS - 1:
        symbol, length = rows[_bits(br, pos, peek)]
        pos += length
        p = pos
        for i in range(4):
            if not (i & 1):
                if not mc:
                    got = nxt()
                    if got is not None:
                        mc, pos_flat, cb, lwin, v, step = got
                        if pos_flat is not None:
                            flat = pos_flat
                mc -= 1
            if symbol & (0x8 >> i):
                if xr is not None and p < budget and flat < COEFFS:
                    mx[lwin] = cb
                    xr[flat] = -v if br.at(p, 1) else v
                p += 1
            flat += step
        pos = p
        idx += 4
    if pos != budget:
        if pos > budget:
            si.tail_rewind = pos - budget   # FUN_001603b2 unreads the overshoot
        else:
            si.stuff_bits = budget - pos    # FUN_00160356 eats the stuff bits
        idx -= 4                            # the engine drops the last group
    if xr is not None:
        if short:
            rmax = max(mx[0], mx[1], mx[2]) + 1
            si.maxb = row.short_limit[rmax] if rmax else row.long_limit[mx[3] + 1]
        else:
            si.maxb = row.long_limit[mx[3] + 1]
    return budget, idx, problems


def decode_record(data, rec, tables, channels, sf_state, xr=None, ms_stereo=None):
    """Walk one granule record.  Returns (side info list, end pos, problems).

    `xr` is an optional list of per-channel 576-float coefficient buffers that
    receives the dequantized line of every channel, `ms_stereo` the matching
    mid/side flag (PT keeps it in bit 1 of the compact header's DD byte, EV-0118).
    """
    problems = []
    br = ptmod.BitReader(data, extra=16)
    pos = rec.start * 8 + 16                 # marker + compact header
    index = br.at(pos, 1)
    pos += 1
    freq_row = 3 + rec.freq_index            # FUN_00162e53: obj+0x3c for MPEG-1
    if freq_row >= len(tables.sfb):
        return [], pos, ["frequency field %d -> band row %d, outside the table"
                            % (rec.freq_index, freq_row)]
    sis, scfsi, pos = read_side_info(br, pos, index, channels)
    if sis is None:
        return [], pos, scfsi
    for ch in range(channels):
        si = sis[ch]
        start = pos
        pos = read_scalefactors(br, pos, si, tables, sf_state[ch], scfsi[ch],
                                bool(index))
        try:
            pos, _idx, errs = decode_main_data(
                br, pos, si, tables, freq_row, start + si.part23,
                xr=None if xr is None else xr[ch], sf=sf_state[ch],
                ms_stereo=bool(rec.quant & 2) if ms_stereo is None else ms_stereo[ch])
        except OutOfBody as exc:
            return sis, pos, problems + [
                "ch%d read past the end of the block at bit %d (budget %d)"
                % (ch, exc.args[0], start + si.part23)]
        problems += ["ch%d: %s" % (ch, e) for e in errs]
    return sis, pos, problems


# ---------------------------------------------------------------------------
# Synthesis: the float reference of the guest's fixed-point stages
#
# The console runs the same MPEG-1 Layer III synthesis in fixed point:
# FUN_0016584c @0x16584c converts the hybrid filterbank floats to int16 with
# DAT_003e8e68 = 16384.0, FUN_001656f4 @0x1656f4 negates the taps it selects in
# every 72-float row of the buffer (DAT_003c995c = -1.0), and FUN_00166565
# @0x166565 is the MMX polyphase bank over the int16 window tables at 0x3ea5a8
# (reversed taps) and 0x3ea9a8 (forward taps) with >>13 accumulators and packssdw
# saturation.  Reading that bank against synth.h shows the tap geometry is the
# textbook one, so the float chain below is the same arithmetic without the
# intermediate quantization; the measured 100-sample PCM windows of the corpus
# are the check (ptl3.py verify).
#
# The three cores are transcribed from mpg123 1.33.7 (layer3.c:1304 INT123_dct36,
# layer3.c:1595 dct12, dct64.c:22 INT123_dct64) and then probed with unit vectors
# to get the matrices the runtime uses: a stage that is linear in its inputs is a
# matrix, and probing keeps the butterfly code out of the hot path.
# ---------------------------------------------------------------------------

def _dct36(inp, prev, w):
    """INT123_dct36: 18 coefficients -> (18 output samples, 18 stored halves)."""
    a = list(inp)
    for i in range(17, 0, -1):
        a[i] += a[i - 1]
    for i in range(17, 2, -2):
        a[i] += a[i - 2]
    tmp = [0.0] * 18
    t0 = COS6_2 * (a[8] + a[16] - a[4])
    t1 = COS6_2 * a[12]
    t3 = a[0]
    t2 = t3 - t1 - t1
    tmp[1] = tmp[7] = t2 - t0
    tmp[4] = t2 + t0 + t0
    t3 += t1
    t2 = COS6_1 * (a[10] + a[14] - a[2])
    tmp[1] -= t2
    tmp[7] += t2
    t0 = COS9[0] * (a[4] + a[8])
    t1 = COS9[1] * (a[8] - a[16])
    t2 = COS9[2] * (a[4] + a[16])
    tmp[2] = tmp[6] = t3 - t0 - t2
    tmp[0] = tmp[8] = t3 + t0 + t1
    tmp[3] = tmp[5] = t3 - t1 + t2
    t1 = COS18[0] * (a[2] + a[10])
    t2 = COS18[1] * (a[10] - a[14])
    t3 = COS6_1 * a[6]
    t0 = t1 + t2 + t3
    tmp[0] += t0
    tmp[8] -= t0
    t2 -= t3
    t1 -= t3
    t3 = COS18[2] * (a[2] + a[14])
    t1 += t3
    tmp[3] += t1
    tmp[5] -= t1
    t2 -= t3
    tmp[2] += t2
    tmp[6] -= t2
    # the odd half, with the tfcos36 twiddles folded in
    t1 = COS6_2 * a[13]
    t2 = COS6_2 * (a[9] + a[17] - a[5])
    t3 = a[1] + t1
    t4 = a[1] - t1 - t1
    t5 = t4 - t2
    tmp[13] = (t4 + t2 + t2) * TFCOS36[17 - 13]
    t0 = COS9[0] * (a[5] + a[9])
    t1 = COS9[1] * (a[9] - a[17])
    t2 = COS9[2] * (a[5] + a[17])
    t6 = t3 - t0 - t2
    t0 += t3 + t1
    t3 += t2 - t1
    t2 = COS18[0] * (a[3] + a[11])
    t4 = COS18[1] * (a[11] - a[15])
    t7 = COS6_1 * a[7]
    t1 = t2 + t4 + t7
    tmp[17] = (t0 + t1) * TFCOS36[17 - 17]
    tmp[9] = (t0 - t1) * TFCOS36[17 - 9]
    t1 = COS18[2] * (a[3] + a[15])
    t2 += t1 - t7
    tmp[14] = (t3 + t2) * TFCOS36[17 - 14]
    t0 = COS6_1 * (a[11] + a[15] - a[3])
    tmp[12] = (t3 - t2) * TFCOS36[17 - 12]
    t4 -= t1 + t7
    tmp[16] = (t5 - t0) * TFCOS36[17 - 16]
    tmp[10] = (t5 + t0) * TFCOS36[17 - 10]
    tmp[15] = (t6 + t4) * TFCOS36[17 - 15]
    tmp[11] = (t6 - t4) * TFCOS36[17 - 11]
    front = [0.0] * 18
    store = [0.0] * 18
    for v in range(9):
        s = tmp[v] + tmp[17 - v]
        store[9 + v] = s * w[27 + v]
        store[8 - v] = s * w[26 - v]
        d = tmp[v] - tmp[17 - v]
        front[8 - v] = prev[8 - v] + d * w[8 - v]
        front[9 + v] = prev[9 + v] + d * w[9 + v]
    return front, store


def _dct12(inp, prev, wi):
    """dct12: the 18 slots of a short block subband (3 windows of 6)."""
    front = list(prev)
    store = [0.0] * 18
    for g in range(3):
        # DCT12_PART1, statement for statement: each line assigns the raw input
        # and adds it to the one above, so the sums use the values before them.
        in5 = inp[15 + g] + inp[12 + g]
        in4 = inp[12 + g] + inp[9 + g]
        in3 = inp[9 + g] + inp[6 + g]
        in2 = inp[6 + g] + inp[3 + g]
        in1 = inp[3 + g] + inp[g]
        in0 = inp[g]
        in5 += in3
        in3 += in1
        in2 *= COS6_1
        in3 *= COS6_1
        tmp1 = in0 - in4
        tmp2 = (in1 - in5) * TFCOS12[1]
        tmp0 = tmp1 + tmp2
        tmp1 -= tmp2
        if g == 0:
            front[16] += tmp0 * wi[10]
            front[13] += tmp0 * wi[7]
            front[7] += tmp1 * wi[1]
            front[10] += tmp1 * wi[4]
        elif g == 1:
            store[4] = tmp0 * wi[10]
            store[1] = tmp0 * wi[7]
            front[13] += tmp1 * wi[1]
            front[16] += tmp1 * wi[4]
        else:
            for k in range(12, 18):
                store[k] = 0.0
            store[10] = tmp0 * wi[10]
            store[7] = tmp0 * wi[7]
            store[1] += tmp1 * wi[1]
            store[4] += tmp1 * wi[4]
        in0 += in4 * COS6_2
        in4 = in0 + in2
        in0 -= in2
        in1 += in5 * COS6_2
        in5 = (in1 + in3) * TFCOS12[0]
        in1 = (in1 - in3) * TFCOS12[2]
        in3 = in4 + in5
        in4 -= in5
        in2 = in0 + in1
        in0 -= in1
        if g == 0:
            front[17] += in2 * wi[11]
            front[12] += in2 * wi[6]
            front[14] += in3 * wi[8]
            front[15] += in3 * wi[9]
            front[6] += in0 * wi[0]
            front[11] += in0 * wi[5]
            front[8] += in4 * wi[2]
            front[9] += in4 * wi[3]
        elif g == 1:
            store[5] = in2 * wi[11]
            store[0] = in2 * wi[6]
            store[2] = in3 * wi[8]
            store[3] = in3 * wi[9]
            front[12] += in0 * wi[0]
            front[17] += in0 * wi[5]
            front[14] += in4 * wi[2]
            front[15] += in4 * wi[3]
        else:
            store[11] = in2 * wi[11]
            store[6] = in2 * wi[6]
            store[8] = in3 * wi[8]
            store[9] = in3 * wi[9]
            store[0] += in0 * wi[0]
            store[5] += in0 * wi[5]
            store[2] += in4 * wi[2]
            store[3] += in4 * wi[3]
    return front, store


_DCT64_OUT0 = ((1, None), (30, 17), (14, None), (22, 30), (6, None), (26, 22),
               (10, None), (18, 26), (2, None), (28, 18), (12, None), (20, 28),
               (4, None), (24, 20), (8, None), (16, 24), (0, None))
_DCT64_OUT1 = ((1, None), (17, 25), (9, None), (25, 21), (5, None), (21, 29),
               (13, None), (29, 19), (3, None), (19, 27), (11, None), (27, 23),
               (7, None), (23, 31), (15, None), (31, None))


def _dct64(s):
    """INT123_dct64: 32 band values -> the 17 + 16 values the bank scatters."""
    b = [0.0] * 64
    for k in range(16):
        b[k] = s[k] + s[31 - k]
    for k in range(16):
        b[16 + k] = (s[15 - k] - s[16 + k]) * PNTS[0][15 - k]
    for k in range(8):
        b[32 + k] = b[k] + b[15 - k]
    for k in range(8):
        b[40 + k] = (b[7 - k] - b[8 + k]) * PNTS[1][7 - k]
    for k in range(8):
        b[48 + k] = b[16 + k] + b[31 - k]
    for k in range(8):
        b[56 + k] = (b[24 + k] - b[23 - k]) * PNTS[1][7 - k]
    for j, base in enumerate((32, 48)):
        v = b[base:base + 16]
        o = 16 * j
        for k in range(4):
            b[o + k] = v[k] + v[7 - k]
        for m in range(4):
            b[o + 4 + m] = (v[3 - m] - v[4 + m]) * PNTS[2][3 - m]
        for k in range(4):
            b[o + 8 + k] = v[8 + k] + v[15 - k]
        for m in range(4):
            b[o + 12 + m] = (v[12 + m] - v[11 - m]) * PNTS[2][3 - m]
    for j in range(4):
        v = b[8 * j:8 * j + 8]
        o = 32 + 8 * j
        b[o] = v[0] + v[3]
        b[o + 1] = v[1] + v[2]
        b[o + 2] = (v[1] - v[2]) * PNTS[3][1]
        b[o + 3] = (v[0] - v[3]) * PNTS[3][0]
        b[o + 4] = v[4] + v[7]
        b[o + 5] = v[5] + v[6]
        b[o + 6] = (v[6] - v[5]) * PNTS[3][1]
        b[o + 7] = (v[7] - v[4]) * PNTS[3][0]
    for j in range(8):
        w0, w1, w2, w3 = b[32 + 4 * j:36 + 4 * j]
        o = 4 * j
        b[o] = w0 + w1
        b[o + 1] = (w0 - w1) * PNTS[4][0]
        b[o + 2] = w2 + w3
        b[o + 3] = (w3 - w2) * PNTS[4][0]
    for k in range(8):
        b[4 * k + 2] += b[4 * k + 3]
    for j in range(4):
        o = 8 * j
        b[o + 4] += b[o + 6]
        b[o + 6] += b[o + 5]
        b[o + 5] += b[o + 7]
    for j in range(2):
        o = 16 * j
        b[o + 8] += b[o + 12]
        b[o + 12] += b[o + 10]
        b[o + 10] += b[o + 14]
        b[o + 14] += b[o + 9]
        b[o + 9] += b[o + 13]
        b[o + 13] += b[o + 11]
        b[o + 11] += b[o + 15]
    out = [b[i] if j is None else b[i] + b[j] for i, j in _DCT64_OUT0]
    out += [b[i] if j is None else b[i] + b[j] for i, j in _DCT64_OUT1]
    return out


def _probe(core, window, n_in):
    """Unit-vector probe of a transcribed core -> (output, stored) matrices."""
    front = np.zeros((18, n_in))
    store = np.zeros((18, n_in))
    zero = [0.0] * 18
    for k in range(n_in):
        unit = [0.0] * n_in
        unit[k] = 1.0
        f, s = core(unit, zero, window)
        front[:, k] = f
        store[:, k] = s
    return front, store


def _make_hybrid_matrices():
    """Long kinds by block_type, then the short kind.

    III_hybrid (layer3.c:1758) picks win[bt]/win1[bt] for the long transform, so
    the transition types 1 ("start") and 3 ("stop") need matrices of their own;
    bt == 2 goes through dct12 with win[2]/win1[2] instead.  Slot 2 of the long
    list is therefore never used.
    """
    long_m = [None] * 4
    for bt in (0, 1, 3):
        fe, be = _probe(_dct36, WIN[bt], 18)
        fo, bo = _probe(_dct36, WIN1[bt], 18)
        long_m[bt] = (fe, be, fo, bo)
    fe, be = _probe(_dct12, WIN[2], 18)
    fo, bo = _probe(_dct12, WIN1[2], 18)
    return long_m, (fe, be, fo, bo)


LONG_M, SHORT_M = _make_hybrid_matrices()


def _make_dct64_matrix():
    d = np.zeros((33, 32))
    for k in range(32):
        unit = [0.0] * 32
        unit[k] = 1.0
        d[:, k] = _dct64(unit)
    return d


DCT64 = _make_dct64_matrix()


def _make_taps():
    """(32, 272) window matrices of the polyphase bank, one per odd bo1."""
    dw = np.asarray(DECWIN)
    signs = np.tile(np.resize((-1.0) ** np.arange(16), 16), (16, 1))
    taps = np.zeros((16, 32, BANK_ROW))
    for bo1 in range(16):
        t = taps[bo1]
        base = 16 - bo1
        for i in range(16):
            t[i, 16 * i:16 * i + 16] = dw[base + 32 * i:base + 32 * i + 16] * signs[i]
        for k in range(8):
            t[16, 256 + 2 * k] = dw[528 - bo1 + 2 * k]
        for m in range(15):
            row = 240 - 16 * m
            t[17 + m, row:row + 16] = -dw[495 + bo1 - 32 * m:479 + bo1 - 32 * m:-1]
    return taps


TAPS = _make_taps()
IDX17 = 16 * np.arange(17)
IDX16 = 16 * np.arange(16)
AA = (np.asarray(AA_CS), np.asarray(AA_CA))


def _antialias(x, si):
    """III_antialias (layer3.c:1235) on the (32,18) coefficient view.

    The butterflies of one band pair touch the upper slots 10..17 and the lower
    slots 0..7, and no slot takes part in two pairs, so the whole chain is one
    independent set of rotations and runs band-wise instead of the C loop.
    """
    if si.ws and si.block_type == 2:
        if not si.mixed:
            return
        sblim = 1
    else:
        sblim = si.maxb - 1
    if sblim < 1:
        return
    cs, ca = AA
    up = x[0:sblim, 17:9:-1]
    lo = x[1:sblim + 1, 0:8]
    new_up = up * cs - lo * ca
    x[1:sblim + 1, 0:8] = lo * cs + up * ca
    x[0:sblim, 17:9:-1] = new_up


def _hybrid(x, si, prev, cur, out):
    """III_hybrid (layer3.c:1732): bands to the (18,32) time-domain block.

    Bands above si.maxb hold nothing but zeros, and a zero input leaves the
    output at the previous block's value and stores a zero - which is exactly
    mpg123's tail copy/zero loop - so the pair pass simply runs over all 32.
    """
    p = prev.reshape(SBLIMIT, SSLIMIT)
    c = cur.reshape(SBLIMIT, SSLIMIT)
    short = bool(si.block_type == 2)
    start = 0
    if short and si.mixed:
        fe, be, fo, bo = LONG_M[0]
        out[:, 0] = p[0] + fe @ x[0]
        c[0] = be @ x[0]
        out[:, 1] = p[1] + fo @ x[1]
        c[1] = bo @ x[1]
        start = 2
    if short:
        fe, be, fo, bo = SHORT_M
    else:
        fe, be, fo, bo = LONG_M[si.block_type]
    even = slice(start, SBLIMIT, 2)
    odd = slice(start + 1, SBLIMIT, 2)
    out[:, even] = (p[even] + x[even] @ fe.T).T
    c[even] = x[even] @ be.T
    out[:, odd] = (p[odd] + x[odd] @ fo.T).T
    c[odd] = x[odd] @ bo.T


class Synth:
    """The hybrid and the 32-band polyphase bank of one running PT decode.

    State follows the engine: the two hybrid blocks and the buffer row parity
    per channel (blc), and one shared bank cursor bo that steps down once per
    granule sample block - the console keeps it at obj+0x38 per channel, the
    reference in fr->bo, and both count down only on the left channel.
    """

    def __init__(self, channels=2, bo=0):
        self.channels = channels
        self.bo = bo
        self.buffs = [np.zeros((BANK_ROWS, BANK_ROW)) for _ in range(channels)]
        self.blocks = [np.zeros((BANK_ROWS, COEFFS)) for _ in range(channels)]
        self.blc = [0] * channels

    def _step(self, band, ch):
        v = DCT64 @ band
        buf = self.buffs[ch]
        bo = self.bo
        if bo & 1:
            buf[1][((bo + 1) & 0xF) + IDX17] = v[:17]
            buf[0][bo + IDX16] = v[17:]
            return TAPS[bo] @ buf[0]
        buf[0][bo + IDX17] = v[:17]
        buf[1][bo + 1 + IDX16] = v[17:]
        return TAPS[bo + 1] @ buf[1]

    def granule(self, xr, sis, ms_stereo=False):
        """One granule: (32,18) coefficient arrays per channel -> (576, channels)."""
        n = self.channels
        if n > 1:
            if sis[1].maxb > sis[0].maxb:
                sis[0].maxb = sis[1].maxb
            else:
                sis[1].maxb = sis[0].maxb
            if ms_stereo:
                lim = SSLIMIT * sis[0].maxb
                flat = [a.reshape(COEFFS) for a in xr]
                mid = flat[0][:lim].copy()
                side = flat[1][:lim].copy()
                flat[0][:lim] = mid + side
                flat[1][:lim] = mid - side
        ts = []
        for ch in range(n):
            prev = self.blocks[ch][self.blc[ch]]
            self.blc[ch] = 1 - self.blc[ch]
            cur = self.blocks[ch][self.blc[ch]]
            _antialias(xr[ch], sis[ch])
            out = np.zeros((SSLIMIT, SBLIMIT))
            _hybrid(xr[ch], sis[ch], prev, cur, out)
            ts.append(out)
        res = np.empty((COEFFS, n))
        for ss in range(SSLIMIT):
            self.bo = (self.bo - 1) & 0xF
            for ch in range(n):
                res[ss * SBLIMIT:(ss + 1) * SBLIMIT, ch] = self._step(ts[ch][ss], ch)
        return res


def decode_block(data, records, tables, channels, sf_state, synth, ms_stereo=True):
    """Decode every granule record of one PT body; (granules*576, channels) floats."""
    granules = sum(1 for r in records if r.kind == "granule")
    stream = np.empty((granules * ptmod.SAMPLES_PER_GRANULE, channels))
    problems = []
    at = 0
    for rec in records:
        if rec.kind != "granule":
            continue
        if rec.quant & 1:
            problems.append("gr%d: intensity stereo (quant & 1) is not implemented"
                            % rec.index)
        xr = [[0.0] * COEFFS for _ in range(channels)]
        sis, _pos, errs = decode_record(data, rec, tables, channels, sf_state, xr=xr)
        problems += errs
        coef = [np.asarray(b).reshape(SBLIMIT, SSLIMIT) for b in xr]
        stream[at:at + COEFFS] = synth.granule(
            coef, sis, ms_stereo and channels > 1 and bool(rec.quant & 2))
        at += COEFFS
    return stream, problems


_DEFAULT_TABLES = None


def default_tables():
    """One Tables per process - the image is constant, the read is not."""
    global _DEFAULT_TABLES
    if _DEFAULT_TABLES is None:
        _DEFAULT_TABLES = Tables()
    return _DEFAULT_TABLES


def pcm_window(data, rec, channels):
    """The stored int16 samples of one PCM record as a (count, channels) array."""
    body = data[rec.start + 5:rec.end]
    return np.frombuffer(body, dtype=">i2").reshape(rec.count, channels).astype(np.int64)


def apply_pcm_windows(stream, data, records, channels):
    """Lay the stored PCM records over the reconstruction of one PT body.

    FUN_00161664 @0x161664 keeps a single-granule float buffer: FUN_0016123b
    @0x16123b sizes it at `channels * 0x900` bytes, so 576 frames per channel
    with the right channel at +0x240 floats.  After the buffer is produced the
    driver looks at the *next* record, and when its marker is 0xEE it writes the
    stored big-endian int16 as floats at buffer frame `576 - offset` and skips
    `channels * count * 2 + 5` bytes.  That frame is block index
    `granules * 576 - offset`, exactly PcmWindow.window, so the console plays
    the stored samples for those spans instead of its own reconstruction
    (EV-0118, source_code/02_ghidra/decomp/pt_driver.c:70-108).
    """
    problems = []
    for rec in records:
        if rec.kind != "pcm":
            continue
        ref = pcm_window(data, rec, channels)
        if rec.window < 0 or rec.window + len(ref) > len(stream):
            problems.append("pcm window [%d, %d) outside the block's %d frames"
                            % (rec.window, rec.window + len(ref), len(stream)))
            continue
        stream[rec.window:rec.window + len(ref)] = ref
    return problems


def _walk_group(group, tables, bo=0, ms_stereo=True, splice=False):
    """Decode every block of one PT group in one running synthesis.

    Returns (stream, checks, problems) with `stream` the raw reconstruction of
    the whole group (granules * 576 frames per block, no priming cut applied)
    and `checks` the PCM windows as (frame index into stream, int16 samples).
    The blocks share one Synth because the console keeps the filterbank state
    across a group, while the scalefactor state is per block - a PT block is one
    independent MPEG frame run (EV-0118).
    """
    if group.codec != 0x17:
        raise musmod.MusError("group %d is codec 0x%02x, not PT"
                              % (group.index, group.codec))
    channels = group.channels or 2
    synth = Synth(channels, bo)
    pieces = []
    checks = []
    problems = []
    base = 0
    for rec_block in group.blocks:
        data = rec_block.blob[rec_block.data_offset:
                              rec_block.data_offset + rec_block.data_size]
        records, stop, why = ptmod.parse_block(data, channels)
        if why != "ok" and not ptmod.tail_is_padding(data, stop):
            problems.append("block parse stopped: %s" % why)
        sf_state = [[0] * SF_SLOTS for _ in range(channels)]
        stream, errs = decode_block(data, records, tables, channels, sf_state,
                                    synth, ms_stereo)
        problems += errs
        if splice:
            problems += apply_pcm_windows(stream, data, records, channels)
        for rec in records:
            if rec.kind == "pcm":
                checks.append((base + rec.window, pcm_window(data, rec, channels)))
        pieces.append(stream)
        base += len(stream)
    return (np.concatenate(pieces) if pieces else np.zeros((0, channels)),
            checks, problems)


def group_pcm16(group, tables, bo=0, ms_stereo=True, splice=True):
    """The audio one PT group plays, as (frames, channels) floats at int16 scale."""
    stream, _checks, problems = _walk_group(group, tables, bo, ms_stereo, splice)
    keep = sum(b.sample_count for b in group.blocks)
    end = ptmod.PRIMING_SAMPLES + keep
    if end > len(stream):
        problems.append("group wants %d samples past the priming, stream has %d"
                        % (keep, len(stream) - ptmod.PRIMING_SAMPLES))
        end = len(stream)
    return stream[ptmod.PRIMING_SAMPLES:end], problems


def pcm16_bytes(stream):
    """(frames, channels) floats at int16 scale -> interleaved PCM16 LE bytes.

    Same clamp as `scdl.interleave`, in one numpy pass: a group is 137 000
    frames and the corpus is 355 million samples, which a Python loop over does
    not finish.
    """
    return np.clip(np.rint(stream), -32768.0, 32767.0).astype("<i2").tobytes()


def group_windows(group, tables, bo=0, ms_stereo=True):
    """Fit the synthesis of one PT group against its stored PCM windows.

    Every PCM record holds the console's own int16 output for a stretch of the
    group, at a position given relative to its granule count (EV-0118), so the
    predicted frames are stream[sum(capacity of earlier blocks) + window:].
    One least-squares scale is fitted over all windows of the group at once;
    the residuals are reported both raw and after rounding, which tells whether
    the chain is exact or only close.
    """
    stream, checks, problems = _walk_group(group, tables, bo, ms_stereo)
    pairs = []
    for at, ref in checks:
        if at + len(ref) > len(stream):
            problems.append("window at %d+%d runs past the stream (%d)"
                            % (at, len(ref), len(stream)))
            continue
        pairs.append((stream[at:at + len(ref)], ref))
    if not pairs:
        return None, problems
    num = sum(float((p * r).sum()) for p, r in pairs)
    den = sum(float((p * p).sum()) for p, r in pairs)
    scale = num / den
    raw = [(p * scale - r) for p, r in pairs]
    return {
        "scale": scale,
        "windows": len(pairs),
        "samples": sum(len(r) for _p, r in pairs),
        "max_raw": max(float(np.abs(d).max()) for d in raw),
        "mean_raw": sum(float(np.abs(d).mean()) for d in raw) / len(raw),
        "max_round": max(float(np.abs(np.rint(p * scale) - r).max())
                         for p, r in pairs),
        "max_unit": max(float(np.abs(p - r).max()) for p, r in pairs),
    }, problems


def window_rows(group, tables):
    """Per-window-channel agreement of one PT group with the console's samples.

    One row per (window, channel): (rms of the stored samples, the least-squares
    gain of ours against them, median |ours - gain*ref| over that rms, and the
    worst single-sample residual at gain 1).  Rows with a quieter window than 8
    units are dropped: their residual is dominated by the int16 rounding of the
    stored value, not by the reconstruction.
    """
    stream, checks, _problems = _walk_group(group, tables)
    rows = []
    for at, ref in checks:
        if at + len(ref) > len(stream):
            continue
        ours = stream[at:at + len(ref)]
        for ch in range(ref.shape[1]):
            r, o = ref[:, ch], ours[:, ch]
            rms = float(np.sqrt((r ** 2).mean()))
            if rms < 8.0:
                continue
            gain = float((o @ r) / (r @ r))
            rows.append((rms, gain, float(np.median(np.abs(o - gain * r))) / rms,
                         float(np.abs(o - r).max())))
    return rows


def main_verify(args):
    tables = default_tables()
    mus = musmod.Mus(Path(args.file).read_bytes(), args.file)
    print("%s: %d PT groups"
          % (args.file, sum(1 for g in mus.groups if g.codec == 0x17)))
    for index in args.group:
        group = mus.groups[index]
        granules = sum(1 for b in group.blocks
                       for r in ptmod.parse_block(
                           b.blob[b.data_offset:b.data_offset + b.data_size],
                           group.channels or 2)[0] if r.kind == "granule")
        print("group %d: %d blocks, %d granules" % (index, len(group.blocks),
                                                    granules))
        results = []
        for ms in (True, False):
            for bo in range(16):
                stats, problems = group_windows(group, tables, bo, ms)
                if stats is None:
                    print("  ms=%d bo=%-2d no PCM window%s"
                          % (ms, bo, ": " + "; ".join(problems) if problems else ""))
                    continue
                results.append((stats["max_round"], ms, bo, stats, problems))
        for max_round, ms, bo, stats, problems in sorted(results)[:6]:
            print("  ms=%d bo=%-2d scale=%.6f max|err| raw=%.3f mean=%.4f "
                  "round=%.3f unit=%.3f  windows=%d samples=%d"
                  % (ms, bo, stats["scale"], stats["max_raw"], stats["mean_raw"],
                     max_round, stats["max_unit"], stats["windows"],
                     stats["samples"]))
            if problems:
                print("     problems: %s" % "; ".join(problems[:4]))
    return 0


BANDS = ((0, 200), (200, 1000), (1000, 4000), (4000, 12000), (12000, None))


def main_windows(args):
    """Report how the reconstruction tracks the PCM windows over a corpus.

    The windows are the console's own samples, so they are the only ground truth
    inside the files.  Their level spread is wide (a group start is loud, a tail
    is near silence), so the numbers are bucketed by window rms; what matters is
    that the residual stays a small share of the level everywhere and that the
    fitted gain does not wander with it.
    """
    tables = default_tables()
    rows = []
    groups = with_windows = 0
    for name, blob in musmod.iter_mus(args.sources):
        mus = musmod.Mus(blob, name)
        for group in mus.groups:
            if group.codec != 0x17:
                continue
            groups += 1
            got = window_rows(group, tables)
            if got:
                with_windows += 1
                rows += got
            if args.groups and groups >= args.groups:
                print("PT groups checked: %d (--groups)" % groups)
                return report_windows(rows, groups, with_windows, args.tolerance)
    return report_windows(rows, groups, with_windows, args.tolerance)


def report_windows(rows, groups, with_windows, tolerance):
    if not rows:
        print("no PCM window above the quiet floor in %d PT groups" % groups)
        return 1
    a = np.array(rows)
    print("PT groups %d, %d with windows, %d window channels measured "
          "(windows quieter than 8 rms skipped)" % (groups, with_windows, len(a)))
    for lo, hi in BANDS:
        sel = (a[:, 0] >= lo) & (np.ones(len(a), bool) if hi is None
                                 else a[:, 0] < hi)
        if not sel.any():
            continue
        s = a[sel]
        print("  rms %6.0f..%-7s n=%-6d gain med=%.4f p5=%.4f p95=%.4f  "
              "resid/rms med=%.4f p90=%.4f  max|d| med=%.0f p95=%.0f"
              % (lo, "-" if hi is None else "%.0f" % hi, sel.sum(),
                 np.median(s[:, 1]), np.percentile(s[:, 1], 5),
                 np.percentile(s[:, 1], 95), np.median(s[:, 2]),
                 np.percentile(s[:, 2], 90), np.median(s[:, 3]),
                 np.percentile(s[:, 3], 95)))
    over = float((a[:, 2] > tolerance).mean())
    print("overall: resid/rms med=%.4f  gain med=%.4f  %.1f%% of windows over "
          "tolerance %.2f" % (np.median(a[:, 2]), np.median(a[:, 1]),
                              100.0 * over, tolerance))
    for row in a[np.argsort(-a[:, 2])][:5]:
        print("   worst: rms=%.0f gain=%.4f resid/rms=%.4f max|d|=%.0f" % tuple(row))
    return 1 if over > 0.1 else 0


def main_budget(args):
    tables = default_tables()
    print("iscale[0]=%r iscale[210]=%r iscale[255]=%r ico[8191]=%r"
          % (tables.iscale[0], tables.iscale[210], tables.iscale[255],
             tables.ico[8191]))
    print("width_a=%s" % (tables.width_a,))
    print("width_b=%s" % (tables.width_b,))
    print("count1: peek=%d rows=%d / peek=%d rows=%d"
          % (tables.count1[0][0], len(tables.count1[0][1]),
             tables.count1[1][0], len(tables.count1[1][1])))
    print("tree nodes: %s" % [len(t) if t else 0 for t in tables.trees])
    stats = collections.Counter()
    kinds = collections.Counter()
    sel_hist = collections.Counter()
    stuff = collections.Counter()
    rew = collections.Counter()
    rates = collections.Counter()
    band_rows = collections.Counter()
    worst = []
    shown = 0
    for name, blob in musmod.iter_mus(args.sources):
        mus = musmod.Mus(blob, name)
        for _gi, group, _bi, _role, channels, data, _block in ptmod.pt_blocks(mus):
            records, _stop, why = ptmod.parse_block(data, channels)
            if why != "ok" and not ptmod.tail_is_padding(data, _stop):
                continue
            rates[(group.sample_rate, group.channels)] += 1
            sf_state = [[0] * SF_SLOTS for _ in range(channels)]
            for rec in records:
                if rec.kind != "granule":
                    continue
                sis, pos, problems = decode_record(data, rec, tables, channels,
                                                   sf_state)
                stats["granules"] += 1
                for si in sis:
                    band_rows["freq field %d -> band row %d"
                              % (rec.freq_index, 3 + rec.freq_index)] += 1
                    kinds["long%d%s" % (si.block_type,
                                        "m" if si.mixed else "")] += 1
                    sel_hist.update(si.sel)
                    stuff[min(si.stuff_bits // 32 * 32, 512)] += 1
                    rew[min(si.tail_rewind // 4 * 4, 32)] += 1
                    stats["huffman past budget"] += int(si.huff_over > 0)
                    stats["tail rewind"] += int(si.tail_rewind > 0)
                    stats["stuff bits"] += int(si.stuff_bits > 0)
                if problems:
                    stats["fail"] += 1
                    if len(worst) < 12:
                        worst.append("%s g%d b%d gr%d: %s | %s"
                                     % (name, _gi, _bi, rec.index,
                                        "; ".join(problems), sis[0] if sis else ""))
                elif shown < args.show and args.show_records:
                    shown += 1
                    print("record", rec.index, *("  " + str(s) for s in sis))
                if pos + (-pos & 7) != rec.end * 8:
                    stats["end != framing"] += 1
    print("granules: %d   failed: %d   end != framing: %d"
          % (stats["granules"], stats["fail"], stats["end != framing"]))
    print("group rate x channels: %s" % sorted(rates.items()))
    print("band rows: %s" % sorted(band_rows.items()))
    print("block kinds: %s" % sorted(kinds.items()))
    print("huffman tables used: %s" % sorted(sel_hist.items()))
    print("stuff bits per channel (bucketed): %s" % sorted(stuff.items()))
    print("tail overshoot bits (bucketed): %s" % sorted(rew.items()))
    print("channels: huffman past budget %d, tail rewind %d, stuff bits %d"
          % (stats["huffman past budget"], stats["tail rewind"],
             stats["stuff bits"]))
    for line in worst:
        print("FAIL", line)
    return 1 if stats["fail"] or stats["end != framing"] else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="PT (codec 0x17) Layer III backend tables and bit walk (EV-0118)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("budget", help="walk every granule and check the bit budget")
    p.add_argument("sources", nargs="+", help=".mus file, directory, .viv or .ark")
    p.add_argument("--show", type=int, default=6, help="print the first N records")
    p.add_argument("--show-records", action="store_true")
    p.set_defaults(func=main_budget)
    v = sub.add_parser("verify",
                       help="fit one PT group against the PCM windows it stores")
    v.add_argument("file", help="a .mus file (or a .viv/.ark that holds one)")
    v.add_argument("--group", type=int, nargs="+", default=[0],
                   help="PT group indexes to check (default: 0)")
    v.set_defaults(func=main_verify)
    w = sub.add_parser("windows",
                       help="measure the reconstruction against every PCM window "
                            "of a corpus")
    w.add_argument("sources", nargs="+", help=".mus file, directory, .viv or .ark")
    w.add_argument("--groups", type=int, default=0,
                   help="stop after this many PT groups (0 = every group)")
    w.add_argument("--tolerance", type=float, default=0.05,
                   help="largest residual share of the window level still a pass")
    w.set_defaults(func=main_windows)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
