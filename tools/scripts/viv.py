#!/usr/bin/env python3
"""BIG4 archive (.viv) reader/extractor for BF2MC.

Format (verified on all eight shipped archives, EV-0084):

    0x00  char[4]  "BIG4"
    0x04  u32 LE   archive size == file size (padded to 0x800)
    0x08  u32 BE   entry count
    0x0C  u32 BE   directory size (entry table + 24-byte trailer)
    0x10  entry[count]:
              u32 BE  data offset (0x800-aligned)
              u32 BE  data size (exact, not padded)
              char[]  path with NUL terminator (backslashes, Latin-1)
          record n+1 starts immediately after record n's NUL
    ...   u8[24]   trailer: "L269" + u32 LE 0x00000515 + "Buy ERTS" + 8 zeros
    ...   data area starts at align_up(0x10 + directory size, 0x800);
          every entry offset is 0x800-aligned, gaps between entries are zero.

Usage:
  python tools/scripts/viv.py info game/Data4.viv
  python tools/scripts/viv.py list game/Data4.viv [--grep TEXT]
  python tools/scripts/viv.py find game/Data4.viv 0xBEBA000 [--length N]
  python tools/scripts/viv.py find game/Data4.viv --name Menu
  python tools/scripts/viv.py extract game/Data4.viv Menu assets/viv_out
  python tools/scripts/viv.py verify game/*.viv
"""
import argparse
import sys
from pathlib import Path

MAGIC = b"BIG4"
ALIGN = 0x800
TRAILER_SIZE = 24
TRAILER_TAG = b"L269"
TRAILER_VALUE = 0x515
TRAILER_TEXT = b"Buy ERTS"


class Big4Error(Exception):
    pass


class Entry:
    __slots__ = ("offset", "size", "name")

    def __init__(self, offset, size, name):
        self.offset = offset
        self.size = size
        self.name = name

    @property
    def end(self):
        return self.offset + self.size


class Big4:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.file_size = len(self.data)
        if self.data[:4] != MAGIC:
            raise Big4Error(f"{self.path}: not a BIG4 archive")
        if self.file_size < 0x10 + TRAILER_SIZE:
            raise Big4Error(f"{self.path}: truncated header")
        self.size_field = int.from_bytes(self.data[4:8], "little")
        self.count = int.from_bytes(self.data[8:12], "big")
        self.directory_size = int.from_bytes(self.data[12:16], "big")
        self.entries = self._parse_entries()
        self.trailer = self.data[self._table_end:self._table_end + TRAILER_SIZE]
        self.data_start = _align_up(self._table_end + TRAILER_SIZE)

    def _parse_entries(self):
        data = self.data
        directory_end = 0x10 + self.directory_size
        pos = 0x10
        entries = []
        for index in range(self.count):
            if pos + 8 > directory_end:
                raise Big4Error(f"{self.path}: directory ends inside entry {index}")
            offset = int.from_bytes(data[pos:pos + 4], "big")
            size = int.from_bytes(data[pos + 4:pos + 8], "big")
            pos += 8
            nul = data.find(b"\x00", pos, directory_end)
            if nul < 0:
                raise Big4Error(f"{self.path}: unterminated name in entry {index}")
            name = data[pos:nul].decode("latin1")
            pos = nul + 1
            entries.append(Entry(offset, size, name))
        self._table_end = pos
        return entries

    def problems(self):
        """Structural invariants; empty list means the archive is well-formed."""
        out = []
        if self.size_field != self.file_size:
            out.append(f"size field {self.size_field} != file size {self.file_size}")
        if self._table_end + TRAILER_SIZE > 0x10 + self.directory_size:
            out.append("entry table overlaps the directory trailer")
        if self.trailer[:4] != TRAILER_TAG:
            out.append(f"trailer tag is {self.trailer[:4]!r}, expected {TRAILER_TAG!r}")
        value = int.from_bytes(self.trailer[4:8], "little")
        if value != TRAILER_VALUE:
            out.append(f"trailer value 0x{value:08X}, expected 0x{TRAILER_VALUE:08X}")
        if self.trailer[8:16] != TRAILER_TEXT or self.trailer[16:24] != b"\x00" * 8:
            out.append(f"trailer tail is {self.trailer[8:24]!r}")
        if self.data_start != _align_up(0x10 + self.directory_size):
            out.append("data area is not aligned past the directory")
        previous_end = self.data_start
        for entry in self.entries:
            if entry.offset % ALIGN != 0:
                out.append(f"{entry.name}: offset 0x{entry.offset:X} is not {ALIGN:#x}-aligned")
            if entry.offset < self.data_start:
                out.append(f"{entry.name}: offset 0x{entry.offset:X} inside the directory")
            if entry.end > self.file_size:
                out.append(f"{entry.name}: data 0x{entry.end:X} past end of file")
            if entry.offset < previous_end:
                out.append(f"{entry.name}: overlaps the previous entry")
            previous_end = max(previous_end, entry.end)
        if [e.offset for e in self.entries] != sorted(e.offset for e in self.entries):
            out.append("entries are not sorted by offset")
        names = [e.name for e in self.entries]
        if len(set(names)) != len(names):
            out.append("duplicate entry names")
        return out


def _align_up(value, align=ALIGN):
    return (value + align - 1) // align * align


def _format_size(value):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value} B"


def cmd_info(args):
    archive = Big4(args.archive)
    print(f"file           {archive.path}")
    print(f"magic          {archive.data[:4].decode('latin1')}")
    print(f"file size      {archive.file_size} ({_format_size(archive.file_size)})")
    print(f"size field     {archive.size_field} (match={archive.size_field == archive.file_size})")
    print(f"entries        {archive.count}")
    print(f"directory      {archive.directory_size} bytes, table ends 0x{archive._table_end:X}")
    print(f"trailer        {archive.trailer.hex()}")
    print(f"data start     0x{archive.data_start:X}")
    if archive.entries:
        print(f"first entry    0x{archive.entries[0].offset:X} {archive.entries[0].name}")
        print(f"last entry     0x{archive.entries[-1].offset:X} {archive.entries[-1].name}")
    problems = archive.problems()
    print(f"structure      {'OK' if not problems else 'PROBLEMS'}")
    for problem in problems:
        print(f"  - {problem}")
    return 0 if not problems else 1


def cmd_list(args):
    archive = Big4(args.archive)
    needle = (args.grep or "").lower()
    shown = 0
    for entry in archive.entries:
        if needle and needle not in entry.name.lower():
            continue
        print(f"{entry.offset:10d} 0x{entry.offset:08X} {entry.size:10d} {entry.name}")
        shown += 1
    if args.grep is not None:
        print(f"# {shown}/{len(archive.entries)} entries match {args.grep!r}", file=sys.stderr)
    return 0


def cmd_find(args):
    archive = Big4(args.archive)
    hits = []
    if args.name:
        needle = args.name.lower()
        hits = [e for e in archive.entries if needle in e.name.lower()]
    else:
        if args.offset is None:
            raise SystemExit("find needs an offset or --name")
        offset = int(args.offset, 0)
        hits = [e for e in archive.entries if e.offset <= offset < e.end]
        if hits and args.length:
            print(f"read {args.length} bytes at 0x{offset:X}")
    for entry in hits:
        relative = (int(args.offset, 0) - entry.offset) if args.offset is not None else 0
        suffix = f" +{relative}" if relative else ""
        print(f"{entry.name} off=0x{entry.offset:X} size={entry.size}{suffix}")
    if not hits:
        print("no entry")
        return 1
    return 0


def cmd_extract(args):
    archive = Big4(args.archive)
    needle = args.needle.lower()
    hits = [e for e in archive.entries if needle in e.name.lower()]
    if not hits:
        raise SystemExit(f"no entry matching {needle!r}")
    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    for entry in hits:
        relative = Path(entry.name.replace("\\", "/"))
        if relative.is_absolute() or ".." in relative.parts:
            raise SystemExit(f"refusing unsafe path {entry.name!r}")
        target = (out_dir / relative).resolve()
        if out_dir not in target.parents and target != out_dir:
            raise SystemExit(f"target escapes output dir: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.data[entry.offset:entry.end])
        print(f"{entry.name} -> {target} ({entry.size} bytes)")
    return 0


def cmd_verify(args):
    failed = 0
    for path in args.archives:
        try:
            archive = Big4(path)
            problems = archive.problems()
        except Big4Error as error:
            print(f"FAIL {path}: {error}")
            failed += 1
            continue
        state = "PASS" if not problems else "FAIL"
        print(f"{state} {path}: {archive.count} entries, {archive.file_size} bytes")
        for problem in problems:
            print(f"  - {problem}")
        failed += 1 if problems else 0
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="BIG4 (.viv) archive reader for BF2MC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Usage:", 1)[1],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="header, directory and invariant summary")
    p_info.add_argument("archive")
    p_info.set_defaults(func=cmd_info)

    p_list = sub.add_parser("list", help="list entries")
    p_list.add_argument("archive")
    p_list.add_argument("--grep", help="case-insensitive substring filter")
    p_list.set_defaults(func=cmd_list)

    p_find = sub.add_parser("find", help="map an offset (or a name) to entries")
    p_find.add_argument("archive")
    p_find.add_argument("offset", nargs="?", help="guest/file offset, decimal or 0x...")
    p_find.add_argument("--name", help="case-insensitive name substring")
    p_find.add_argument("--length", type=int, help="also announce a read length")
    p_find.set_defaults(func=cmd_find)

    p_extract = sub.add_parser("extract", help="extract entries by name substring")
    p_extract.add_argument("archive")
    p_extract.add_argument("needle")
    p_extract.add_argument("output")
    p_extract.set_defaults(func=cmd_extract)

    p_verify = sub.add_parser("verify", help="check structural invariants")
    p_verify.add_argument("archives", nargs="+")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
