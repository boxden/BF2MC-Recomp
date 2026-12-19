#!/usr/bin/env python3
"""Luminance statistics for BMP frame dumps.

Prints mean/median/max per channel, unique-value counts, and the share of
pixels above thresholds, overall and for an optional region.
"""

import argparse
import struct
import sys
from pathlib import Path


def read_bmp(path):
    data = Path(path).read_bytes()
    if data[:2] != b"BM":
        raise ValueError(f"{path}: not a BMP")
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    header_size = struct.unpack_from("<I", data, 14)[0]
    width = struct.unpack_from("<i", data, 18)[0]
    height = struct.unpack_from("<i", data, 22)[0]
    bpp = struct.unpack_from("<H", data, 28)[0]
    if header_size < 40 or bpp not in (24, 32):
        raise ValueError(f"{path}: unsupported header={header_size} bpp={bpp}")
    top_down = height < 0
    height = abs(height)
    stride = ((width * bpp + 31) // 32) * 4
    channels = bpp // 8
    pixels = []
    for y in range(height):
        src = y if top_down else height - 1 - y
        row = pixel_offset + src * stride
        for x in range(width):
            base = row + x * channels
            b, g, r = data[base], data[base + 1], data[base + 2]
            pixels.append((r, g, b))
    return width, height, pixels


def pct(sorted_values, q):
    if not sorted_values:
        return 0
    return sorted_values[min(len(sorted_values) - 1, int(q * (len(sorted_values) - 1)))]


def describe(label, pixels):
    if not pixels:
        print(f"{label}: empty")
        return
    n = len(pixels)
    rows = [[p[c] for p in pixels] for c in range(3)]
    lum = [(p[0] * 299 + p[1] * 587 + p[2] * 114) // 1000 for p in pixels]
    lum_sorted = sorted(lum)
    unique = len(set(pixels))
    gt = lambda t: 100.0 * sum(1 for v in lum if v > t) / n
    print(
        f"{label}: {n} px uniq={unique} "
        f"mean={[round(sum(c) / n, 1) for c in rows]} "
        f"p50={[pct(sorted(c), 0.5) for c in rows]} "
        f"lum_mean={round(sum(lum) / n, 1)} lum_p50={pct(lum_sorted, 0.5)} "
        f"lum_max={lum_sorted[-1]} gt16={gt(16):.1f}% gt64={gt(64):.1f}% "
        f"black={100.0 * sum(1 for v in lum if v == 0) / n:.1f}%"
    )


def crop(pixels, width, x0, y0, x1, y1):
    out = []
    for y in range(y0, y1):
        base = y * width
        out.extend(pixels[base + x0:base + x1])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("files", nargs="+", help="BMP files")
    ap.add_argument("--region", metavar="X0,Y0,X1,Y1", help="restrict to a pixel region")
    args = ap.parse_args()
    region = None
    if args.region:
        region = tuple(int(v) for v in args.region.split(","))
        if len(region) != 4:
            ap.error("--region needs four integers")
    for path in args.files:
        try:
            width, height, pixels = read_bmp(path)
        except (OSError, ValueError) as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            continue
        print(f"{path}: {width}x{height}")
        describe("  all", pixels)
        if region:
            x0, y0, x1, y1 = region
            x1 = min(x1, width)
            y1 = min(y1, height)
            describe(f"  region {x0},{y0}-{x1},{y1}",
                     crop(pixels, width, x0, y0, x1, y1))


if __name__ == "__main__":
    main()
