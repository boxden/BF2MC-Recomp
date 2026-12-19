#!/usr/bin/env python3
"""Universal .cat catalog reader/extractor for BF2MC.

One extension, eight self-describing layouts (verified on all 747 shipped
catalogs, EV-0089; `crlf_tag` is a tagged variant of `crlf`):

  length      u32 field_len; char field[field_len] (NUL padded, may hold several
              NUL-separated paths); u32 payload_len; payload
              -> Textures.cat (payloads are XETQ textures)

  crlf        ASCII name line ending with CRLF; u32 payload_len; payload
              -> Resources.cat particle bundles (LionParticle ... .lef)

  crlf_tag    ASCII name line ending with CRLF; char tag[8] (e.g. "<msfstr>",
              "1.03\\0\\0\\0\\0"); u32 payload_len; payload
              -> audio .msf script bundles

  null        NUL-terminated name; u32 payload_len; payload
              -> Border/Menus/Meme.cat (.med payloads)

  spray       repeated records: char magic[4] ("SFX\\0","SPS\\0","SPE\\0","SPT\\0");
              u32 name_len; char name[name_len] (NUL padded); u32 payload_len; payload
              -> spray_*.cat effect definitions

  anim        ASCII name line ending with CRLF, then a binary blob; the next
              record starts at the next "animation::" name line
              -> MP resources<Mode>.cat (.ani payloads)

  mesh        ASCII "@MeshDescriptor ..." line ending with CRLF, then a binary
              blob; the next record starts at the next "@MeshDescriptor" line
              -> MP resources.cat (two files share this layout with groups)

  mixed       SP Resources.cat: size-prefixed records plus "@EAEffect" groups;
              a group header is u32 count, u8 kind, then count x (u32 name_len,
              name); the group blob runs to the next validated marker.

  material    Border/Materials/Materials.cat: u32 material count; each material is
              char name, char version[4] ("00.1"), u32 pass_count, then per pass
              132-byte state table, char .xvs, char .xvd, char .xps, 128-byte tail.

Usage:
  python tools/scripts/cat.py info game/Data.viv "Zone_01a/Textures.cat"
  python tools/scripts/cat.py list game/Data.viv "Zone_01a/Textures.cat" --grep Sky
  python tools/scripts/cat.py extract game/Data.viv "Zone_01a/Textures.cat" assets/cat_out --grep Sky
  python tools/scripts/cat.py extract game/bf2mc_mp/Data.ark "Meme.cat" assets/cat_out
  python tools/scripts/cat.py verify game/*.viv game/bf2mc_mp/Data.ark
"""
import argparse
import struct
import sys
from pathlib import Path

CRLF = b"\r\n"
SPRAY_MAGICS = (b"SFX\x00", b"SPS\x00", b"SPE\x00", b"SPT\x00")
PAYLOAD_MAGICS = (
    (b"XETQ", "XETQ texture"),
    (b"DDS ", "DDS texture"),
    (b"RIFF", "RIFF audio"),
    (b"<LION", "Lion particle"),
    (b"<msfstr>", "MSF audio script"),
    (b"MemeFile", "Meme object"),
    (b"SFX9", "SFX payload"),
    (b"SPE5", "SPE payload"),
    (b"SPS9", "SPS payload"),
    (b"SPT9", "SPT payload"),
)


class CatError(Exception):
    pass


class Entry:
    __slots__ = ("name", "offset", "size", "inferred", "tag")

    def __init__(self, name, offset, size, inferred=False, tag=""):
        self.name = name
        self.offset = offset
        self.size = size
        self.inferred = inferred
        self.tag = tag


def _printable(raw):
    if not raw:
        return False
    return all(0x20 <= c <= 0x7E or c == 9 for c in raw)


def _parse_length(blob):
    pos = 0
    entries = []
    while pos + 8 <= len(blob):
        length = struct.unpack_from("<I", blob, pos)[0]
        if not 1 <= length <= 4096 or pos + 8 + length > len(blob):
            return None
        field = blob[pos + 4:pos + 4 + length]
        if not _printable(field.rstrip(b"\x00")):
            return None
        size = struct.unpack_from("<I", blob, pos + 4 + length)[0]
        start = pos + 8 + length
        if start + size > len(blob):
            return None
        names = [part.decode("latin1") for part in field.split(b"\x00") if part]
        entries.append(Entry("; ".join(names), start, size))
        pos = start + size
    return entries if entries and pos == len(blob) else None


def _parse_spray(blob):
    pos = 0
    entries = []
    while pos + 12 <= len(blob):
        if blob[pos:pos + 4] not in SPRAY_MAGICS:
            return None
        length = struct.unpack_from("<I", blob, pos + 4)[0]
        if not 0 < length <= 4096 or pos + 12 + length > len(blob):
            return None
        name = blob[pos + 8:pos + 8 + length].rstrip(b"\x00")
        if not name or not _printable(name):
            return None
        size = struct.unpack_from("<I", blob, pos + 8 + length)[0]
        start = pos + 12 + length
        if start + size > len(blob):
            return None
        entries.append(Entry(name.decode("latin1"), start, size,
                             tag=blob[pos:pos + 3].decode("latin1")))
        pos = start + size
    return entries if entries and pos == len(blob) else None


def _crlf_walk(blob, use_tag):
    pos = 0
    entries = []
    while pos + 6 <= len(blob):
        crlf = blob.find(CRLF, pos, pos + 512)
        if crlf < 0:
            return None
        name = blob[pos:crlf]
        if not _printable(name):
            return None
        cursor = crlf + 2
        tag = ""
        if use_tag:
            tag = blob[cursor:cursor + 8].decode("latin1", "replace").rstrip("\x00")
            cursor += 8
        if cursor + 4 > len(blob):
            return None
        size = struct.unpack_from("<I", blob, cursor)[0]
        start = cursor + 4
        if size == 0 or start + size > len(blob):
            return None
        entries.append(Entry(name.strip().decode("latin1"), start, size, tag=tag))
        pos = start + size
    return entries if entries and pos == len(blob) else None


def _parse_crlf(blob):
    return _crlf_walk(blob, False) or _crlf_walk(blob, True)


def _parse_null(blob):
    pos = 0
    entries = []
    while pos + 6 <= len(blob):
        nul = blob.find(b"\x00", pos, pos + 512)
        if nul < 0:
            return None
        name = blob[pos:nul]
        if not _printable(name):
            return None
        cursor = nul + 1
        size = struct.unpack_from("<I", blob, cursor)[0]
        start = cursor + 4
        if size == 0 or start + size > len(blob):
            return None
        entries.append(Entry(name.decode("latin1"), start, size))
        pos = start + size
    return entries if entries and pos == len(blob) else None


def _group_header(blob, pos):
    crlf = blob.find(CRLF, pos, pos + 512)
    if crlf < 0:
        return None
    name = blob[pos:crlf]
    if not _printable(name):
        return None
    cursor = crlf + 2
    if cursor + 9 > len(blob):
        return None
    count = struct.unpack_from("<I", blob, cursor)[0]
    if not 1 <= count <= 64:
        return None
    cursor += 4
    kind = blob[cursor]
    cursor += 1
    for _ in range(count):
        if cursor + 4 > len(blob):
            return None
        length = struct.unpack_from("<I", blob, cursor)[0]
        cursor += 4
        if not 0 <= length <= 1024 or cursor + length > len(blob):
            return None
        if length and not _printable(blob[cursor:cursor + length]):
            return None
        cursor += length
    return name.decode("latin1"), cursor, kind


def _next_group(blob, start):
    pos = start
    while True:
        pos = blob.find(b"@EAEffect", pos)
        if pos < 0:
            return None
        if _group_header(blob, pos):
            return pos
        pos += 1


def _next_lion(blob, start):
    pos = start
    while True:
        pos = blob.find(b"LionParticle ", pos)
        if pos < 0:
            return None
        crlf = blob.find(CRLF, pos, pos + 512)
        if crlf > 0 and _printable(blob[pos:crlf]):
            size = struct.unpack_from("<I", blob, crlf + 2)[0]
            if 0 < size and crlf + 6 + size <= len(blob):
                return pos
        pos += 1


def _parse_mixed(blob):
    pos = 0
    entries = []
    while pos < len(blob):
        if blob.startswith(b"@EAEffect", pos):
            info = _group_header(blob, pos)
            if not info:
                return None
            candidates = [x for x in (_next_group(blob, info[1]), _next_lion(blob, info[1]))
                          if x is not None]
            end = min(candidates) if candidates else len(blob)
            entries.append(Entry(info[0], info[1], end - info[1], inferred=True))
            pos = end
            continue
        crlf = blob.find(CRLF, pos, pos + 512)
        if crlf < 0:
            return None
        name = blob[pos:crlf]
        if not _printable(name):
            return None
        size = struct.unpack_from("<I", blob, crlf + 2)[0]
        start = crlf + 6
        if size == 0 or start + size > len(blob):
            return None
        entries.append(Entry(name.strip().decode("latin1"), start, size))
        pos = start + size
    return entries if entries and pos == len(blob) else None


MATERIAL_VERSION = b"00.1"
MATERIAL_PASS_TABLE = 132
MATERIAL_PASS_TAIL = 128


def _zstr(blob, pos, limit=512, allow_empty=False):
    end = blob.find(b"\x00", pos, pos + limit)
    if end < 0:
        return None
    name = blob[pos:end]
    if not name and allow_empty:
        return "", end + 1
    if not _printable(name):
        return None
    return name.decode("latin1"), end + 1


def _parse_material(blob):
    if len(blob) < 16:
        return None
    pos = 0
    entries = []

    def u32(at):
        if at + 4 > len(blob):
            raise ValueError
        return struct.unpack_from("<I", blob, at)[0]

    try:
        count = u32(0)
        pos = 4
        if not 1 <= count <= 4096:
            return None
        for _ in range(count):
            start = pos
            got = _zstr(blob, pos)
            if not got or not got[0].endswith(".xvs"):
                return None
            name, pos = got
            got = _zstr(blob, pos)
            if not got or not got[0].endswith(".xvd"):
                return None
            pos = got[1]
            bindings = u32(pos)
            pos += 4
            if bindings > 64:
                return None
            pos += 4 * bindings
            size = u32(pos)
            pos += 4
            if pos + size > len(blob):
                return None
            entries.append(Entry(name, start, pos + size - start, tag="vertex shader"))
            pos += size

        count = u32(pos)
        pos += 4
        if not 1 <= count <= 4096:
            return None
        for _ in range(count):
            start = pos
            got = _zstr(blob, pos)
            if not got or not got[0].endswith(".xps"):
                return None
            name, pos = got
            size = u32(pos)
            pos += 4
            if pos + size > len(blob):
                return None
            entries.append(Entry(name, start, pos + size - start, tag="pixel shader"))
            pos += size

        count = u32(pos)
        pos += 4
        if not 1 <= count <= 4096:
            return None
        for _ in range(count):
            start = pos
            got = _zstr(blob, pos)
            if not got:
                return None
            name, pos = got
            if blob[pos:pos + 4] != MATERIAL_VERSION:
                return None
            pos += 4
            passes = u32(pos)
            pos += 4
            if not 1 <= passes <= 16:
                return None
            for _ in range(passes):
                pos += MATERIAL_PASS_TABLE
                for suffix in (".xvs", ".xvd", ".xps"):
                    got = _zstr(blob, pos, allow_empty=True)
                    if not got or (got[0] and not got[0].endswith(suffix)):
                        return None
                    pos = got[1]
                pos += MATERIAL_PASS_TAIL
                if pos > len(blob):
                    return None
            entries.append(Entry(name, start, pos - start,
                                 tag=f"{passes} pass" + ("es" if passes > 1 else "")))
    except (ValueError, struct.error):
        return None
    if pos != len(blob) or not entries:
        return None
    return entries


def _parse_mesh(blob):
    if not blob.startswith(b"@MeshDescriptor"):
        return None
    positions = [i for i in range(len(blob)) if blob.startswith(b"@MeshDescriptor", i)]
    entries = []
    for index, start in enumerate(positions):
        crlf = blob.find(CRLF, start, start + 512)
        if crlf < 0 or not _printable(blob[start:crlf]):
            return None
        body = crlf + 2
        if blob[body:body + 4] != b"\x04\x00\x00\x00":
            return None
        end = positions[index + 1] if index + 1 < len(positions) else len(blob)
        if end <= body:
            return None
        entries.append(Entry(blob[start:crlf].decode("latin1"), body, end - body,
                             inferred=True))
    return entries if entries and positions[0] == 0 else None


def _parse_anim(blob):
    marker = b"animation::"
    if not blob.startswith(marker):
        return None
    positions = [i for i in range(len(blob)) if blob.startswith(marker, i)]
    entries = []
    for index, start in enumerate(positions):
        crlf = blob.find(CRLF, start, start + 512)
        if crlf < 0 or not _printable(blob[start:crlf]):
            return None
        body = crlf + 2
        end = positions[index + 1] if index + 1 < len(positions) else len(blob)
        if end <= body:
            return None
        entries.append(Entry(blob[start:crlf].decode("latin1"), body, end - body,
                             inferred=True))
    return entries


LAYOUTS = (
    ("spray", _parse_spray, False),
    ("mesh", _parse_mesh, True),
    ("anim", _parse_anim, True),
    ("mixed", _parse_mixed, True),
    ("length", _parse_length, False),
    ("crlf", _parse_crlf, False),
    ("null", _parse_null, False),
    ("material", _parse_material, False),
)


class Cat:
    def __init__(self, blob, name="<memory>"):
        self.name = name
        self.blob = blob
        self.layout = "material"
        self.entries = []
        self.exact = False
        for layout, parser, inferred in LAYOUTS:
            entries = parser(blob)
            if entries:
                self.layout = layout
                self.entries = entries
                self.exact = not inferred
                break
        if self.layout == "material" and not self._looks_like_material(blob):
            raise CatError(f"{name}: unrecognised .cat layout")

    @staticmethod
    def _looks_like_material(blob):
        if len(blob) < 16 or blob[:4] == b"\x00\x00\x00\x00":
            return False
        return b".xvs\x00" in blob[:4096] and b".xvd\x00" in blob[:4096]

    def payload(self, entry):
        return self.blob[entry.offset:entry.offset + entry.size]

    def problems(self):
        out = []
        if not self.entries:
            out.append("no records")
        previous_end = 0
        for entry in self.entries:
            if entry.offset < previous_end:
                out.append(f"{entry.name}: overlaps the previous record")
            if entry.offset + entry.size > len(self.blob):
                out.append(f"{entry.name}: payload escapes the file")
            previous_end = entry.offset + entry.size
        if previous_end != len(self.blob):
            out.append(f"records end at {previous_end:#x}, file is {len(self.blob):#x}")
        return out


def _payload_kind(blob):
    for magic, label in PAYLOAD_MAGICS:
        if blob.startswith(magic):
            return label
    if blob[:4].isalpha() and blob[3:4] in (b"\x00", b" "):
        return blob[:3].decode("latin1")
    return "binary"


def _iter_cats(source, selector):
    """Yield (name, blob) for a .cat file or matching entries of an archive."""
    path = Path(source)
    suffix = path.suffix.lower()
    if suffix == ".cat":
        yield path.name, path.read_bytes()
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    needle = (selector or "").lower().replace("\\", "/")
    if suffix == ".ark":
        from ark import Ark
        arc = Ark(path)
        for entry in arc.entries:
            if (entry.name.lower().endswith(".cat") and entry.size
                    and needle in entry.name.lower().replace("\\", "/")):
                yield entry.name, arc.read(entry)
        return
    if suffix == ".viv":
        from viv import Big4
        arc = Big4(path)
        for entry in arc.entries:
            if (entry.name.lower().endswith(".cat")
                    and needle in entry.name.lower().replace("\\", "/")):
                yield entry.name, arc.data[entry.offset:entry.end]
        return
    raise CatError(f"{path}: expected .cat, .viv or .ark")


def _pick(source, selector):
    for name, blob in _iter_cats(source, selector):
        return name, blob
    return None, None


def cmd_info(args):
    name, blob = _pick(args.source, args.entry)
    if blob is None:
        raise SystemExit(f"no .cat matching {args.entry!r} in {args.source}")
    cat = Cat(blob, name)
    print(f"entry          {name}")
    print(f"size           {len(blob)} bytes")
    print(f"layout         {cat.layout}" + (" (payload sizes inferred)" if not cat.exact else ""))
    print(f"records        {len(cat.entries)}")
    for entry in cat.entries[:args.head]:
        kind = _payload_kind(cat.payload(entry))
        print(f"  {entry.offset:10d} 0x{entry.offset:08X} {entry.size:10d} {kind:16s} {entry.name}")
    if len(cat.entries) > args.head:
        print(f"  ... {len(cat.entries) - args.head} more")
    problems = cat.problems()
    print(f"structure      {'OK' if not problems else 'PROBLEMS'}")
    for problem in problems:
        print(f"  - {problem}")
    return 0 if not problems else 1


def cmd_list(args):
    name, blob = _pick(args.source, args.entry)
    if blob is None:
        raise SystemExit(f"no .cat matching {args.entry!r} in {args.source}")
    cat = Cat(blob, name)
    needle = (args.grep or "").lower()
    shown = 0
    for entry in cat.entries:
        if needle and needle not in entry.name.lower():
            continue
        kind = _payload_kind(cat.payload(entry))
        print(f"{entry.offset:10d} 0x{entry.offset:08X} {entry.size:10d} {kind:16s} {entry.name}")
        shown += 1
    if args.grep is not None:
        print(f"# {shown}/{len(cat.entries)} records match {args.grep!r}", file=sys.stderr)
    return 0


def cmd_extract(args):
    name, blob = _pick(args.source, args.entry)
    if blob is None:
        raise SystemExit(f"no .cat matching {args.entry!r} in {args.source}")
    cat = Cat(blob, name)
    needle = (args.grep or "").lower()
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    used = set()
    for entry in cat.entries:
        if needle and needle not in entry.name.lower():
            continue
        relative = Path(entry.name.replace("\\", "/"))
        if relative.is_absolute() or ".." in relative.parts:
            raise SystemExit(f"refusing unsafe path {entry.name!r}")
        key = str(relative).casefold()
        if key in used:
            number = 2
            while True:
                candidate = relative.with_name(f"{relative.stem}~{number}{relative.suffix}")
                key = str(candidate).casefold()
                if key not in used:
                    relative = candidate
                    break
                number += 1
        used.add(key)
        target = (out / relative).resolve()
        if out not in target.parents and target != out:
            raise SystemExit(f"target escapes output dir: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(cat.payload(entry))
        written += 1
        if args.verbose:
            print(f"{entry.name} -> {target} ({entry.size} bytes)")
    print(f"{name}: wrote {written} payload(s) to {out}")
    return 0


def cmd_verify(args):
    formats = {}
    kinds = {}
    total = 0
    failed = 0
    for source in args.sources:
        try:
            for name, blob in _iter_cats(source, ""):
                try:
                    cat = Cat(blob, name)
                except CatError as error:
                    print(f"FAIL {error}")
                    failed += 1
                    continue
                total += 1
                formats[cat.layout] = formats.get(cat.layout, 0) + 1
                problems = cat.problems()
                if cat.layout != "material":
                    for entry in cat.entries:
                        kind = _payload_kind(cat.payload(entry))
                        kinds[kind] = kinds.get(kind, 0) + 1
                if problems:
                    failed += 1
                    print(f"FAIL {name}")
                    for problem in problems:
                        print(f"  - {problem}")
        except CatError as error:
            print(f"FAIL {error}")
            failed += 1
    state = "PASS" if failed == 0 else "FAIL"
    print(f"{state}: {total - failed}/{total} catalogs OK")
    print(f"layouts {formats}")
    print(f"payloads {dict(sorted(kinds.items()))}")
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Universal .cat catalog reader for BF2MC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Usage:", 1)[1],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="layout, record count and structure check")
    p_info.add_argument("source")
    p_info.add_argument("entry", nargs="?", help="entry substring when source is an archive")
    p_info.add_argument("--head", type=int, default=8, help="records to print (default 8)")
    p_info.set_defaults(func=cmd_info)

    p_list = sub.add_parser("list", help="list records")
    p_list.add_argument("source")
    p_list.add_argument("entry", nargs="?")
    p_list.add_argument("--grep", help="case-insensitive substring filter")
    p_list.set_defaults(func=cmd_list)

    p_extract = sub.add_parser("extract", help="extract payloads")
    p_extract.add_argument("source")
    p_extract.add_argument("entry")
    p_extract.add_argument("output")
    p_extract.add_argument("--grep", help="case-insensitive substring filter")
    p_extract.add_argument("--verbose", action="store_true")
    p_extract.set_defaults(func=cmd_extract)

    p_verify = sub.add_parser("verify", help="check every catalog in the given sources")
    p_verify.add_argument("sources", nargs="+")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
