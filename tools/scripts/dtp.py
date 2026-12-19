#!/usr/bin/env python3
"""`.dtp` texture-page (sprite atlas) descriptors — EV-0105.

A `.dtp` file is the rectangle list of one sprite page; the pixels live in the
sibling `<Name>.sux` (XETQ, DXT5).  The page set is built by two functions that
push the `.dtp` names into a `std::vector<std::string>` (`FUN_0001d350`, 0x1c-byte
MSVC strings, vector at object+0x24): `FUN_000292e0` for FrontEnd/BootUp
(Buttons/Generic/FrontEnd/Tiles) and `FUN_000295f0` for the in-game level pages
(`<level>/gui.dtp`, Hud, Hud2, Generic, Buttons, AlphaTextures, Tiles).

Layout (no header, no magic):

    u32 count
    count x { char name[];            NUL-terminated ASCII sprite name
              u32 x0, y0, x1, y1 }    texel rectangle in the sibling .sux;
                                      x0 < x1, y0 < y1, x1 <= width, y1 <= height

Entries are packed with no per-record alignment, and the file ends exactly on the
last rectangle (51/51 files in VIV+ARK, 1907 sprites).  A page with no sprites is
just `00 00 00 00` (SP `FrontEnd.dtp`/`Tiles.dtp` in `Data4.viv`; their `16x16`
sibling `.sux` is a placeholder).

Usage:
  python tools/scripts/dtp.py info game/Data4.viv
  python tools/scripts/dtp.py list assets/dtp_probe/border/Menus/Textures/Buttons.dtp
  python tools/scripts/dtp.py verify game/Data.viv game/Data2.viv game/Data3.viv \
      game/Data4.viv game/bf2mc_mp/Data.ark
"""
import argparse
import struct
import sys
from pathlib import Path

DTP_SUFFIX = ".dtp"
SUX_SUFFIX = ".sux"


class DtpError(Exception):
    pass


def parse(blob, name="<dtp>"):
    if len(blob) < 4:
        raise DtpError(f"{name}: {len(blob)} bytes, shorter than the count")
    count = struct.unpack_from("<I", blob, 0)[0]
    pos = 4
    sprites = []
    for i in range(count):
        end = blob.find(b"\0", pos)
        if end < 0:
            raise DtpError(f"{name}: sprite {i} name is not terminated")
        raw = blob[pos:end]
        if not raw:
            raise DtpError(f"{name}: sprite {i} has an empty name")
        try:
            sprite = raw.decode("ascii")
        except UnicodeDecodeError:
            raise DtpError(f"{name}: sprite {i} name {raw!r} is not ASCII") from None
        pos = end + 1
        if pos + 16 > len(blob):
            raise DtpError(f"{name}: sprite {i} rectangle past EOF")
        rect = struct.unpack_from("<4I", blob, pos)
        pos += 16
        sprites.append((sprite,) + rect)
    return sprites, pos


def sprite_size(sprite):
    _, x0, y0, x1, y1 = sprite
    return x1 - x0, y1 - y0


def overlaps(sprites):
    """Pairs of rectangles that intersect (atlas pages are expected to be disjoint)."""
    boxes = sorted((x0, y0, x1, y1, name) for name, x0, y0, x1, y1 in sprites)
    hits = []
    for i, a in enumerate(boxes):
        for b in boxes[i + 1:]:
            if b[0] >= a[2]:
                break
            if b[1] < a[3] and a[1] < b[3]:
                hits.append((a[4], b[4]))
    return hits


class Container:
    """Reads .dtp/.sux pairs from a file, a directory, a .ark or a .viv."""

    def __init__(self, source):
        self.source = Path(source)
        self.kind = "dir"
        self.entries = {}
        if self.source.is_dir():
            for item in self.source.rglob("*"):
                if item.suffix.lower() in (DTP_SUFFIX, SUX_SUFFIX):
                    self.entries[self._key(item)] = item.read_bytes()
            return
        if self.source.suffix.lower() in (DTP_SUFFIX, SUX_SUFFIX):
            self.kind = "file"
            self.entries[self._key(self.source)] = self.source.read_bytes()
            return
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        if self.source.suffix.lower() == ".ark":
            from ark import Ark
            self.kind = "ark"
            archive = Ark(self.source)
            for entry in archive.entries:
                if entry.name.lower().endswith((DTP_SUFFIX, SUX_SUFFIX)):
                    self.entries[self._key(entry.name)] = archive.read(entry)
            return
        if self.source.suffix.lower() == ".viv":
            from viv import Big4
            self.kind = "viv"
            archive = Big4(self.source)
            for entry in archive.entries:
                if entry.name.lower().endswith((DTP_SUFFIX, SUX_SUFFIX)):
                    self.entries[self._key(entry.name)] = archive.data[entry.offset:entry.end]
            return
        raise DtpError(f"{source}: not a .dtp file, directory, .ark or .viv archive")

    @staticmethod
    def _key(name):
        return str(name).lower().replace("\\", "/")

    def dtp_items(self, entry=None):
        for key, blob in sorted(self.entries.items()):
            if not key.endswith(DTP_SUFFIX):
                continue
            if entry and entry.lower() not in key:
                continue
            yield key, blob

    def sibling(self, key):
        return self.entries.get(key[: -len(DTP_SUFFIX)] + SUX_SUFFIX)


def atlas_size(blob, name):
    from xetq import Xetq
    texture = Xetq(blob, name)
    return texture.width, texture.height


def cmd_info(args):
    for source in args.sources:
        container = Container(source)
        for key, blob in container.dtp_items(args.entry):
            sprites, end = parse(blob, key)
            widths = [sprite_size(s)[0] for s in sprites]
            heights = [sprite_size(s)[1] for s in sprites]
            print(f"{key}: {len(blob)} B, {len(sprites)} sprites, exact={end == len(blob)}"
                  + (f", size {min(widths)}x{min(heights)}..{max(widths)}x{max(heights)}"
                     if sprites else ", empty page"))


def cmd_list(args):
    sprites, end = parse(Path(args.src).read_bytes(), args.src)
    width = max((len(s[0]) for s in sprites), default=0)
    print(f"# {args.src}: {len(sprites)} sprites, {end} bytes consumed")
    for name, x0, y0, x1, y1 in sprites:
        w, h = x1 - x0, y1 - y0
        print(f"{name:<{width}}  {x0:4d},{y0:4d} .. {x1:4d},{y1:4d}  {w:3d}x{h:<3d}")


def cmd_verify(args):
    files = sprites_total = failed = 0
    textured = checked = 0
    for source in args.sources:
        container = Container(source)
        for key, blob in container.dtp_items(args.entry):
            files += 1
            problems = []
            try:
                sprites, end = parse(blob, key)
            except DtpError as error:
                print(f"FAIL {error}")
                failed += 1
                continue
            sprites_total += len(sprites)
            if end != len(blob):
                problems.append(f"chain ends {end:#x} != file {len(blob):#x}")
            names = [s[0] for s in sprites]
            if len(set(names)) != len(names):
                dupes = sorted({n for n in names if names.count(n) > 1})
                problems.append(f"duplicate sprite names {dupes[:4]}")
            for name, x0, y0, x1, y1 in sprites:
                if not (x0 < x1 and y0 < y1):
                    problems.append(f"{name}: empty rectangle {x0},{y0}..{x1},{y1}")
                    break
            if args.textures:
                texture = container.sibling(key)
                if texture is None:
                    problems.append("no sibling .sux")
                else:
                    try:
                        width, height = atlas_size(texture, key)
                    except Exception as error:
                        problems.append(f"atlas: {error}")
                    else:
                        textured += 1
                        out = [(n, x0, y0, x1, y1) for n, x0, y0, x1, y1 in sprites
                               if x1 > width or y1 > height]
                        if out:
                            problems.append(f"{len(out)} rectangles outside {width}x{height}, "
                                            f"e.g. {out[0][0]}")
                        if args.overlap:
                            hits = overlaps(sprites)
                            checked += 1
                            if hits:
                                problems.append(f"{len(hits)} overlapping pairs, "
                                                f"e.g. {hits[0]}")
            if problems:
                failed += 1
                print(f"FAIL {key}: " + "; ".join(problems))
            elif args.verbose:
                print(f"OK   {key}: {len(sprites)} sprites")
    print(f"# {files} .dtp files, {sprites_total} sprites, {failed} failed"
          + (f", {textured} atlases checked" if args.textures else "")
          + (f", overlap pairs measured in {checked} pages" if args.overlap else ""))
    return 1 if failed else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="See the module docstring for the format spec.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("info", help="page header and sprite count")
    s.add_argument("sources", nargs="+")
    s.add_argument("--entry", help="substring filter on the entry name")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("list", help="print every sprite rectangle")
    s.add_argument("src")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("verify", help="parse every .dtp and check the rectangle invariants")
    s.add_argument("sources", nargs="+")
    s.add_argument("--entry")
    s.add_argument("--textures", action="store_true",
                   help="also check rectangles against the sibling .sux dimensions")
    s.add_argument("--overlap", action="store_true",
                   help="report overlapping sprite pairs (needs --textures)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    try:
        return args.func(args) or 0
    except (DtpError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
