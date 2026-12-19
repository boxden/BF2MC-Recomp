#!/usr/bin/env python3
"""ARK archive (Data.ark) reader/extractor for BF2MC.

Format (verified on bf2mc_mp/Data.ark, 560,078,848 bytes; EV-0085):

    block size = 0x800 bytes; file size is a multiple of the block size.

    block 0                       header
        0x000  char[4]  "ARK "
        0x004  u32 LE   version == 1
        0x008  ...      zeros to 0x800

    blocks 1 .. toc_start-1       payload area
        each file starts at a block boundary; entry.size is the exact byte
        length, the remainder of the last block is zero padding.

    blocks toc_start .. toc_start+toc_blocks-1    table of contents
        first block: u32 LE entry count, zeros to 0x800
        remaining (toc_blocks-1) blocks: entry records back to back
            u32 LE  storage kind (always 1 in Data.ark; reader ignores it)
            u32 LE  start block (byte offset = block * 0x800)
            u32 LE  exact size in bytes
            u32 LE  name length (without NUL)
            char[]  path (backslashes, Latin-1), NUL, pad to 4 bytes
        records end before the tail block; the rest of the TOC is zeros.

    last block                    tail
        0x000  u32 LE   toc_start (block index)
        0x004  u32 LE   toc_blocks (count of TOC blocks)

Usage:
  python tools/scripts/ark.py info game/bf2mc_mp/Data.ark
  python tools/scripts/ark.py list game/bf2mc_mp/Data.ark [--grep TEXT]
  python tools/scripts/ark.py find game/bf2mc_mp/Data.ark 0xBEBA000
  python tools/scripts/ark.py find game/bf2mc_mp/Data.ark --name Menu
  python tools/scripts/ark.py extract game/bf2mc_mp/Data.ark Menu assets/ark_out
  python tools/scripts/ark.py verify game/bf2mc_mp/Data.ark
"""
import argparse
import os
import struct
import sys
from pathlib import Path

MAGIC = b"ARK "
VERSION = 1
BLOCK = 0x800


class ArkError(Exception):
    pass


class Entry:
    __slots__ = ("kind", "block", "size", "name", "offset")

    def __init__(self, kind, block, size, name):
        self.kind = kind
        self.block = block
        self.size = size
        self.name = name
        self.offset = block * BLOCK

    @property
    def end(self):
        return self.offset + self.size


class Ark:
    def __init__(self, path):
        self.path = Path(path)
        self.file_size = os.path.getsize(self.path)
        if self.file_size < 3 * BLOCK or self.file_size % BLOCK != 0:
            raise ArkError(f"{self.path}: size {self.file_size} is not a positive multiple of {BLOCK:#x}")
        with open(self.path, "rb") as handle:
            header = handle.read(8)
            handle.seek(self.file_size - BLOCK)
            tail = handle.read(8)
            if len(tail) < 8:
                raise ArkError(f"{self.path}: truncated tail block")
            self.toc_start, self.toc_blocks = struct.unpack("<II", tail)
            if self.toc_start < 1 or self.toc_start + self.toc_blocks != self.file_size // BLOCK - 1:
                raise ArkError(
                    f"{self.path}: tail says toc {self.toc_start}+{self.toc_blocks}, "
                    f"file has {self.file_size // BLOCK} blocks"
                )
            handle.seek(self.toc_start * BLOCK)
            (self.count,) = struct.unpack("<I", handle.read(4))
            handle.seek((self.toc_start + 1) * BLOCK)
            table = handle.read((self.toc_blocks - 1) * BLOCK)
        self.header = header
        self.tail = tail
        self.entries = self._parse_table(table)

    def _parse_table(self, table):
        entries = []
        pos = 0
        for index in range(self.count):
            if pos + 16 > len(table):
                raise ArkError(f"{self.path}: TOC ends inside entry {index}")
            kind, block, size, name_len = struct.unpack_from("<IIII", table, pos)
            pos += 16
            name_bytes = table[pos:pos + name_len]
            if len(name_bytes) != name_len:
                raise ArkError(f"{self.path}: truncated name in entry {index}")
            name = name_bytes.decode("latin1")
            pos += (name_len + 4) // 4 * 4  # NUL + pad to 4 bytes
            entries.append(Entry(kind, block, size, name))
        self.table_used = pos
        return entries

    def read(self, entry):
        with open(self.path, "rb") as handle:
            handle.seek(entry.offset)
            return handle.read(entry.size)

    def problems(self):
        """Structural invariants; empty list means the archive is well-formed."""
        out = []
        if self.header[:4] != MAGIC:
            out.append(f"magic is {self.header[:4]!r}, expected {MAGIC!r}")
        version = struct.unpack_from("<I", self.header, 4)[0] if len(self.header) >= 8 else -1
        if version != VERSION:
            out.append(f"version {version}, expected {VERSION}")
        if self.table_used > (self.toc_blocks - 1) * BLOCK:
            out.append("entry records do not fit in the TOC blocks")
        data_end = self.toc_start * BLOCK
        previous_end = BLOCK
        for entry in self.entries:
            if entry.kind != 1:
                out.append(f"{entry.name}: unexpected storage kind {entry.kind}")
            if entry.block < 1:
                out.append(f"{entry.name}: block {entry.block} overlaps the header")
            if entry.end > data_end:
                out.append(f"{entry.name}: data ends past the TOC start")
            if entry.size and entry.offset < previous_end:
                out.append(f"{entry.name}: overlaps the previous entry")
            previous_end = max(previous_end, entry.end)
        blocks = [e.block for e in self.entries if e.size]
        if blocks != sorted(blocks):
            out.append("non-empty entries are not sorted by block")
        names = [e.name for e in self.entries]
        if len(set(names)) != len(names):
            out.append("duplicate entry names")
        return out

    def stats(self):
        by_ext = {}
        for entry in self.entries:
            ext = os.path.splitext(entry.name)[1].lower() or "<none>"
            count, total = by_ext.get(ext, (0, 0))
            by_ext[ext] = (count + 1, total + entry.size)
        return by_ext


def _format_size(value):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value} B"


def cmd_info(args):
    archive = Ark(args.archive)
    blocks = archive.file_size // BLOCK
    print(f"file           {archive.path}")
    print(f"magic          {archive.header[:4].decode('latin1')!r}")
    print(f"version        {struct.unpack_from('<I', archive.header, 4)[0]}")
    print(f"file size      {archive.file_size} ({_format_size(archive.file_size)}), {blocks} blocks")
    print(f"payload        blocks 1..{archive.toc_start - 1}")
    print(f"toc            block {archive.toc_start} + {archive.toc_blocks} blocks"
          f" (0x{archive.toc_start * BLOCK:X}..0x{(archive.toc_start + archive.toc_blocks) * BLOCK:X})")
    print(f"entries        {archive.count}, records use {archive.table_used} bytes")
    print(f"tail           {archive.tail.hex()}")
    if archive.entries:
        first = archive.entries[0]
        last = max((e for e in archive.entries if e.size), key=lambda e: e.block)
        print(f"first entry    0x{first.offset:X} {first.size:8d} {first.name}")
        print(f"last entry     0x{last.offset:X} {last.size:8d} {last.name}")
        zero = sum(1 for e in archive.entries if e.size == 0)
        if zero:
            print(f"zero-size      {zero} entries (name-only placeholders)")
    by_ext = archive.stats()
    print("largest extensions:")
    for ext, (count, total) in sorted(by_ext.items(), key=lambda item: -item[1][1])[:8]:
        print(f"  {ext:<8} {count:5d} files {_format_size(total)}")
    problems = archive.problems()
    print(f"structure      {'OK' if not problems else 'PROBLEMS'}")
    for problem in problems:
        print(f"  - {problem}")
    return 0 if not problems else 1


def cmd_list(args):
    archive = Ark(args.archive)
    needle = (args.grep or "").lower()
    shown = 0
    for entry in archive.entries:
        if needle and needle not in entry.name.lower():
            continue
        print(f"{entry.block:8d} 0x{entry.offset:08X} {entry.size:10d} {entry.name}")
        shown += 1
    if args.grep is not None:
        print(f"# {shown}/{len(archive.entries)} entries match {args.grep!r}", file=sys.stderr)
    return 0


def cmd_find(args):
    archive = Ark(args.archive)
    if args.name:
        needle = args.name.lower()
        hits = [e for e in archive.entries if needle in e.name.lower()]
        offset = None
    else:
        if args.offset is None:
            raise SystemExit("find needs an offset or --name")
        offset = int(args.offset, 0)
        hits = [e for e in archive.entries if e.size and e.offset <= offset < e.end]
    for entry in hits:
        relative = offset - entry.offset if offset is not None else 0
        suffix = f" +{relative}" if relative else ""
        print(f"{entry.name} block={entry.block} off=0x{entry.offset:X} size={entry.size}{suffix}")
    if not hits:
        print("no entry")
        return 1
    return 0


def cmd_extract(args):
    archive = Ark(args.archive)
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
        target.write_bytes(archive.read(entry))
        print(f"{entry.name} -> {target} ({entry.size} bytes)")
    return 0


def cmd_verify(args):
    failed = 0
    for path in args.archives:
        try:
            archive = Ark(path)
            problems = archive.problems()
        except (ArkError, OSError) as error:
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
        description="ARK (.ark) archive reader for BF2MC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Usage:", 1)[1],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="header, TOC and invariant summary")
    p_info.add_argument("archive")
    p_info.set_defaults(func=cmd_info)

    p_list = sub.add_parser("list", help="list entries")
    p_list.add_argument("archive")
    p_list.add_argument("--grep", help="case-insensitive substring filter")
    p_list.set_defaults(func=cmd_list)

    p_find = sub.add_parser("find", help="map an offset (or a name) to entries")
    p_find.add_argument("archive")
    p_find.add_argument("offset", nargs="?", help="file offset, decimal or 0x...")
    p_find.add_argument("--name", help="case-insensitive name substring")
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
