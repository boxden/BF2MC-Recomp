#!/usr/bin/env python3
"""`materials.pak` — per-cell terrain material map (EV-0105).

One file per level (`border\\Levels\\<Level>\\materials.pak`, MP:
`materials_<mode>.pak`).  It has no header: the file is a bare sequence of
`u16 length + RLE payload` blobs, one blob per terrain patch (1024 = 32x32, the
same grid as `.lnd`), and the chain ends exactly on EOF in all 33 shipped files.

RLE payload (FUN_00227f40 decodes it lazily, one cell at a time):

    byte >= 0x00: literal run of `byte` bytes that follow
    byte <  0x00: the next byte repeated `-byte` times (0x80..0xFF -> 128..1)

Every payload decodes to exactly 1024 bytes: the 1024 material ids (byte per
world cell) of one patch.  The world position -> (patch, cell) mapping in
FUN_00227f40 (float world coordinates truncated to ints):

    idx   = y * 1024 + x
    mixed = ((idx >> 7) & 0xF8) | ((idx & 0xF8) << 7) | (idx & 0xFFFF8307)
    patch = mixed >> 10
    cell  = mixed & 0x3FF

which decomposes to `patch = ((x >> 3) & 31) + 32 * (y >> 5)` and
`cell = (x & 7) + 8 * (y & 31) + 256 * (x >> 8)` (checked exhaustively over the
1024x1024 grid).  The id is the index into the level's material table.

Usage:
  python tools/scripts/pak.py info game/Data2.viv
  python tools/scripts/pak.py grid assets/pak_probe/border/Levels/Zone_02a/materials.pak
  python tools/scripts/pak.py patch <pak> --index 3
  python tools/scripts/pak.py lookup <pak> --x 300 --y 400
  python tools/scripts/pak.py export <pak> --out assets/pak_out/zone02a.bin
  python tools/scripts/pak.py verify game/*.viv game/bf2mc_mp/Data.ark
"""
import argparse
import struct
import sys
from pathlib import Path

PATCH_SIDE = 32
PATCH_CELLS = PATCH_SIDE * PATCH_SIDE  # 1024 bytes per patch
PATCHES = PATCH_SIDE * PATCH_SIDE      # 1024 patches per level
WORLD = 1024


class PakError(Exception):
    pass


def rle_decode(payload):
    out = bytearray()
    pos = 0
    while pos < len(payload):
        control = payload[pos]
        pos += 1
        if control < 0x80:
            if pos + control > len(payload):
                raise PakError(f"literal run of {control} overruns the payload")
            out += payload[pos:pos + control]
            pos += control
        else:
            if pos >= len(payload):
                raise PakError("repeat run without a value byte")
            out += bytes([payload[pos]]) * (256 - control)
            pos += 1
    return bytes(out)


def parse(blob, name="<pak>"):
    patches = []
    pos = 0
    while pos < len(blob):
        if pos + 2 > len(blob):
            raise PakError(f"{name}: {len(blob) - pos} dangling byte(s) at {pos:#x}")
        length = struct.unpack_from("<H", blob, pos)[0]
        pos += 2
        if pos + length > len(blob):
            raise PakError(f"{name}: patch {len(patches)} payload {length} overruns EOF")
        patches.append(blob[pos:pos + length])
        pos += length
    return patches


def decode_patches(patches, name="<pak>"):
    cells = []
    for index, payload in enumerate(patches):
        data = rle_decode(payload)
        if len(data) != PATCH_CELLS:
            raise PakError(f"{name}: patch {index} decodes to {len(data)} cells, "
                           f"expected {PATCH_CELLS}")
        cells.append(data)
    return cells


def mixed_index(x, y):
    """FUN_00227f40: world cell -> (patch, cell)."""
    idx = y * WORLD + x
    mixed = ((idx >> 7) & 0xF8) | ((idx & 0xF8) << 7) | (idx & 0xFFFF8307)
    return mixed >> 10, mixed & 0x3FF


def material_at(cells, x, y):
    patch, cell = mixed_index(x, y)
    if patch >= len(cells):
        raise PakError(f"({x},{y}) maps to patch {patch}, file has {len(cells)}")
    return cells[patch][cell]


class Container:
    def __init__(self, source):
        self.source = Path(source)
        self.entries = {}
        if self.source.is_dir():
            for item in sorted(self.source.rglob("*.pak")):
                self.entries[str(item).lower()] = item.read_bytes()
            return
        if self.source.suffix.lower() == ".pak":
            self.entries[self.source.name.lower()] = self.source.read_bytes()
            return
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        if self.source.suffix.lower() == ".ark":
            from ark import Ark
            archive = Ark(self.source)
            for entry in archive.entries:
                if entry.name.lower().endswith(".pak"):
                    self.entries[entry.name.lower()] = archive.read(entry)
            return
        if self.source.suffix.lower() == ".viv":
            from viv import Big4
            archive = Big4(self.source)
            for entry in archive.entries:
                if entry.name.lower().endswith(".pak"):
                    self.entries[entry.name.lower()] = archive.data[entry.offset:entry.end]
            return
        raise PakError(f"{source}: not a .pak file, directory, .ark or .viv archive")

    def items(self, entry=None):
        for key, blob in sorted(self.entries.items()):
            if entry and entry.lower() not in key:
                continue
            yield key, blob


def cmd_info(args):
    for source in args.sources:
        for key, blob in Container(source).items(args.entry):
            patches = parse(blob, key)
            cells = decode_patches(patches, key)
            used = sorted({c for patch in cells for c in patch})
            print(f"{key}: {len(blob)} B, {len(patches)} patches, "
                  f"{min(len(p) for p in patches)}..{max(len(p) for p in patches)} B raw, "
                  f"materials {used}")


def cmd_patch(args):
    blob = Path(args.src).read_bytes()
    cells = decode_patches(parse(blob, args.src), args.src)
    patch = cells[args.index]
    print(f"# patch {args.index}: 32x32 cells (row = y & 31, column = x & 7 + 8*((x>>3)&3)?)")
    symbols = ".123456789abcdefghijklmnopqrstuvwxyz"
    alphabet = {value: symbols[i % len(symbols)] for i, value in enumerate(sorted(set(patch)))}
    for y in range(PATCH_SIDE):
        row = patch[y * PATCH_SIDE:(y + 1) * PATCH_SIDE]
        print(f"{y:2d} " + "".join(alphabet[v] for v in row))
    print("# legend:", ", ".join(f"{ch}={value}" for value, ch in alphabet.items()))


def cmd_grid(args):
    blob = Path(args.src).read_bytes()
    cells = decode_patches(parse(blob, args.src), args.src)
    symbols = ".123456789abcdefghijklmnopqrstuvwxyz"
    values = sorted({c for patch in cells for c in patch})
    alphabet = {value: symbols[i % len(symbols)] for i, value in enumerate(values)}
    print(f"# {args.src}: material map {WORLD}x{WORLD} (every {args.step}th cell)")
    for y in range(0, WORLD, args.step):
        row = []
        for x in range(0, WORLD, args.step):
            row.append(alphabet[material_at(cells, x, y)])
        print("".join(row))
    print("# legend:", ", ".join(f"{ch}={value}" for value, ch in alphabet.items()))


def cmd_lookup(args):
    blob = Path(args.src).read_bytes()
    cells = decode_patches(parse(blob, args.src), args.src)
    for x, y in zip(args.x, args.y):
        patch, cell = mixed_index(x, y)
        print(f"({x},{y}): patch {patch}, cell {cell}, material {material_at(cells, x, y)}")


def cmd_export(args):
    blob = Path(args.src).read_bytes()
    cells = decode_patches(parse(blob, args.src), args.src)
    grid = bytearray(WORLD * WORLD)
    for y in range(WORLD):
        for x in range(WORLD):
            grid[y * WORLD + x] = material_at(cells, x, y)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(grid))
    print(f"{args.src}: wrote {WORLD}x{WORLD} material map to {out}")


def cmd_verify(args):
    files = patches_total = failed = 0
    for source in args.sources:
        for key, blob in Container(source).items(args.entry):
            files += 1
            problems = []
            try:
                patches = parse(blob, key)
                cells = decode_patches(patches, key)
            except PakError as error:
                print(f"FAIL {error}")
                failed += 1
                continue
            patches_total += len(patches)
            if len(patches) != PATCHES:
                problems.append(f"{len(patches)} patches, expected {PATCHES}")
            if len(cells) == PATCHES:
                for x, y in ((0, 0), (WORLD - 1, 0), (0, WORLD - 1), (WORLD - 1, WORLD - 1),
                             (300, 400), (512, 512)):
                    patch, cell = mixed_index(x, y)
                    if patch >= PATCHES or cell >= PATCH_CELLS:
                        problems.append(f"mapping ({x},{y}) -> {patch}/{cell} out of range")
                        break
            if problems:
                failed += 1
                print(f"FAIL {key}: " + "; ".join(problems))
            elif args.verbose:
                print(f"OK   {key}: {len(patches)} patches")
    print(f"# {files} .pak files, {patches_total} patches, {failed} failed")
    return 1 if failed else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="See the module docstring for the format spec.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("info", help="patch count and material ids per file")
    s.add_argument("sources", nargs="+")
    s.add_argument("--entry", help="substring filter on the entry name")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("patch", help="print one 32x32 patch as a character map")
    s.add_argument("src")
    s.add_argument("--index", type=int, required=True)
    s.set_defaults(func=cmd_patch)

    s = sub.add_parser("grid", help="print the whole 1024x1024 map (subsampled)")
    s.add_argument("src")
    s.add_argument("--step", type=int, default=8)
    s.set_defaults(func=cmd_grid)

    s = sub.add_parser("lookup", help="material id at world cell coordinates")
    s.add_argument("src")
    s.add_argument("--x", type=int, nargs="+", required=True)
    s.add_argument("--y", type=int, nargs="+", required=True)
    s.set_defaults(func=cmd_lookup)

    s = sub.add_parser("export", help="write the resolved 1024x1024 byte map")
    s.add_argument("src")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("verify", help="check RLE sizes and the patch count")
    s.add_argument("sources", nargs="+")
    s.add_argument("--entry")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    try:
        return args.func(args) or 0
    except (PakError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
