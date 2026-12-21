#!/usr/bin/env python3
"""Build a flat VA-indexed raw image from an XBE for Kuna raw-image mode.

Kuna's --raw-image loads one contiguous file mapped at --base.  An XBE stores
sections at arbitrary file offsets while the guest sees them at virtual
addresses.  This tool lays the XBE headers and every section at `va - base`
and zero-fills the gaps, producing a file that Kuna can decode at the original
guest VAs.  game/ stays read-only; the output lives under assets/.
"""

import argparse
from pathlib import Path

from xbe import Xbe

ROOT = Path(__file__).resolve().parents[2]


def build(xbe_path: Path, out_path: Path) -> None:
    xbe = Xbe(str(xbe_path))
    span = xbe.size_image
    image = bytearray(span)
    image[:xbe.size_headers] = xbe.data[:xbe.size_headers]
    for sec in xbe.sections:
        off = sec["va"] - xbe.base
        if off < 0 or off >= span:
            raise ValueError(f"section {sec['name']} VA {sec['va']:#x} outside image")
        n = min(sec["file_size"], span - off)
        image[off:off + n] = xbe.data[sec["file_offset"]:sec["file_offset"] + n]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(image)
    print(f"{out_path}  base=0x{xbe.base:x} span=0x{span:x} entry=0x{xbe.entry:x} "
          f"sections={len(xbe.sections)}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("xbe", nargs="?", default=str(ROOT / "game" / "Default.xbe"))
    ap.add_argument("-o", "--out", default=str(ROOT / "assets" / "kuna" / "Default.xbe.raw"))
    args = ap.parse_args()
    build(Path(args.xbe), Path(args.out))


if __name__ == "__main__":
    main()
