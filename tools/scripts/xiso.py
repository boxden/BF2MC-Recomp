#!/usr/bin/env python3
"""XDVDFS (Xbox ISO) reader, extractor and verifier.

An original-Xbox ISO stores a small XDVDFS volume descriptor at sector 32
(offset 0x10000) and a binary-tree directory table rooted at the sector/size
pair in that descriptor:

    volume descriptor (one 2048-byte sector)
        +0x00  char[20] "MICROSOFT*XBOX*MEDIA"
        +0x14  u32      root directory start sector
        +0x18  u32      root directory size in bytes
        +0x1C  u64      volume timestamp (Windows FILETIME)

    directory entry (offsets are relative to the start of the directory table)
        +0x00  u16 left      sub-tree offset / 4 (0 = none)
        +0x02  u16 right     sub-tree offset / 4 (0 = none)
        +0x04  u32 start     file/directory start sector
        +0x08  u32 size      file size in bytes, directory table size for dirs
        +0x0C  u8  attributes (0x10 = directory, 0x20 = regular file)
        +0x0D  u8  name_len
        +0x0E  char[name_len] name (ASCII/latin-1, no terminator)

Files are contiguous extents: [start sector, start sector + ceil(size/2048)).
There are no per-file timestamps or hashes in XDVDFS; extraction therefore keeps
the exact names/layout and records LBA, size and SHA-256 in a manifest.

Usage:
  python tools/scripts/xiso.py info "iso/Game.iso"
  python tools/scripts/xiso.py list "iso/Game.iso" [--json]
  python tools/scripts/xiso.py extract "iso/Game.iso" iso-decompile [--hash]
  python tools/scripts/xiso.py verify "iso/Game.iso" iso-decompile [--hash]

`extract` refuses a non-empty output directory unless --force is given. It writes
`_iso_manifest.json` (every entry, including directories) and `_iso_tree.txt`.
`verify` walks the ISO again and compares every file size (and SHA-256 with
--hash); extra files in the output are reported unless --allow-extras is used.
"""
import argparse
import datetime
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

SECTOR = 2048
MAGIC = b"MICROSOFT*XBOX*MEDIA"
ATTR_DIR = 0x10
CHUNK = 1 << 20
MANIFEST = "_iso_manifest.json"
TREE = "_iso_tree.txt"
INVALID = '<>:"/\\|?*'
RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{i}" for prefix in ("COM", "LPT") for i in range(1, 10)
}


class IsoError(Exception):
    pass


class Entry:
    __slots__ = ("path", "name", "sector", "size", "attrs", "is_dir", "sha256", "renamed")

    def __init__(self, path, name, sector, size, attrs, is_dir):
        self.path = path
        self.name = name
        self.sector = sector
        self.size = size
        self.attrs = attrs
        self.is_dir = is_dir
        self.sha256 = None
        self.renamed = None


def align_up(value, unit=SECTOR):
    return (value + unit - 1) // unit * unit


def filetime_to_iso(value):
    if not value:
        return None
    seconds = value / 10_000_000 - 11_644_473_600
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).isoformat()


def sanitize_name(name, sanitize=True):
    """Make an XDVDFS name safe for a Windows host path.

    XDVDFS names are case-insensitive and normally contain only printable ASCII;
    this only rewrites characters that NTFS/Windows cannot represent.  The
    original name is kept in the manifest.
    """
    if not sanitize:
        if name in ("", ".", "..") or any(c in name for c in "/\\"):
            raise IsoError(f"unsafe name {name!r}")
        return name
    cleaned = name.replace("\\", "_").replace("/", "_")
    chars = []
    for ch in cleaned:
        if ch in INVALID or ord(ch) < 32:
            chars.append("_")
        else:
            chars.append(ch)
    cleaned = "".join(chars).rstrip(" .")
    if not cleaned or cleaned in (".", ".."):
        cleaned = "_"
    if cleaned.split(".", 1)[0].upper() in RESERVED:
        cleaned = "_" + cleaned
    return cleaned


class Xiso:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_file():
            raise IsoError(f"{path}: not a file")
        self.size = self.path.stat().st_size
        self._fh = self.path.open("rb")
        self.base, self.vd = self._find_volume()
        if self.base < 0:
            raise IsoError(f"{path}: volume descriptor lies before the image start")
        self.root_sector, self.root_size, self.timestamp_raw = struct.unpack_from(
            "<IIQ", self.vd, 0x14)
        if self.base + self.root_sector * SECTOR >= self.size:
            raise IsoError(f"{path}: root directory sector {self.root_sector} past EOF")
        if self.root_size == 0 or self.root_size > 16 * 1024 * 1024:
            raise IsoError(f"{path}: implausible root directory size {self.root_size}")
        self.warnings = []

    # -- low level -----------------------------------------------------
    def _find_volume(self):
        standard = 32 * SECTOR
        candidates = [standard]
        # Some images put the game partition behind a video partition.  Look
        # for the descriptor at sector boundaries in the first 16 MiB as well.
        candidates.extend(range(0, min(self.size, 16 << 20), SECTOR))
        tried = set()
        for offset in candidates:
            if offset in tried or offset + SECTOR > self.size:
                continue
            tried.add(offset)
            self._fh.seek(offset)
            sector = self._fh.read(SECTOR)
            if sector.startswith(MAGIC):
                return offset - 32 * SECTOR, sector
        raise IsoError(f"{self.path}: no XDVDFS volume descriptor "
                       f"('{MAGIC.decode()}') in the first 16 MiB")

    def read_at(self, offset, size):
        if offset < 0 or size < 0 or offset + size > self.size:
            raise IsoError(f"extent {offset:#x}+{size:#x} outside ISO "
                           f"({self.size:#x} bytes)")
        self._fh.seek(offset)
        data = self._fh.read(size)
        if len(data) != size:
            raise IsoError(f"short read at {offset:#x}: {len(data)} != {size}")
        return data

    def close(self):
        self._fh.close()

    # -- directory table ----------------------------------------------
    def _directory(self, sector, size):
        start = self.base + sector * SECTOR
        data = self.read_at(start, size)
        found = []
        stack = [0]
        visited = set()
        while stack:
            offset = stack.pop()
            if offset in visited:
                self.warnings.append(f"directory at sector {sector}: offset "
                                     f"{offset:#x} reached twice")
                continue
            visited.add(offset)
            if offset + 14 > size:
                self.warnings.append(f"directory at sector {sector}: entry "
                                     f"offset {offset:#x} past table end {size:#x}")
                continue
            left, right, file_sector, file_size, attrs, name_len = \
                struct.unpack_from("<HHIIBB", data, offset)
            if offset + 14 + name_len > size:
                self.warnings.append(f"directory at sector {sector}: name at "
                                     f"{offset:#x} overruns table")
                continue
            raw = data[offset + 14:offset + 14 + name_len]
            if name_len:
                name = raw.decode("latin-1")
                if not name or name in (".", ".."):
                    self.warnings.append(f"directory at sector {sector}: "
                                         f"invalid name {raw!r}")
                else:
                    found.append((name, file_sector, file_size, attrs))
            for child in (left, right):
                if child:
                    child_offset = child * 4
                    if child_offset % 4 or child_offset >= size:
                        self.warnings.append(
                            f"directory at sector {sector}: bad subtree "
                            f"offset {child_offset:#x}")
                    else:
                        stack.append(child_offset)
        return found

    def iter_entries(self, sanitize=True):
        """Yield every directory and file in depth-first order."""
        queue = [("", self.root_sector, self.root_size, 0)]
        seen_dirs = set()
        while queue:
            parent, sector, size, depth = queue.pop(0)
            if depth > 64:
                raise IsoError(f"{self.path}: directory nesting deeper than 64")
            key = (sector, size)
            if key in seen_dirs:
                self.warnings.append(f"directory extent {sector}/{size} reused")
                continue
            seen_dirs.add(key)
            if self.base + sector * SECTOR + size > self.size:
                raise IsoError(f"directory at sector {sector} ({size} B) past EOF")
            used = set()
            for name, file_sector, file_size, attrs in self._directory(sector, size):
                is_dir = bool(attrs & ATTR_DIR)
                clean = sanitize_name(name, sanitize)
                clean = self._unique(clean, used)
                path = f"{parent}/{clean}" if parent else clean
                entry = Entry(path, name, file_sector, file_size, attrs, is_dir)
                entry.renamed = clean if clean != name else None
                if is_dir:
                    if file_size and self.base + file_sector * SECTOR + file_size <= self.size:
                        queue.append((path, file_sector, file_size, depth + 1))
                else:
                    if self.base + file_sector * SECTOR + file_size > self.size:
                        raise IsoError(f"{path}: file [{file_sector}, +{file_size}) "
                                       f"past ISO end")
                if entry.is_dir and entry.size == 0:
                    self.warnings.append(f"{path}: empty directory table")
                yield entry

    @staticmethod
    def _unique(name, used):
        key = name.lower()
        if key not in used:
            used.add(key)
            return name
        stem, dot, suffix = name.rpartition(".")
        if not dot:
            stem, dot, suffix = name, "", ""
        index = 2
        while True:
            candidate = f"{stem}~{index}{dot}{suffix}"
            if candidate.lower() not in used:
                used.add(candidate.lower())
                return candidate
            index += 1

    def counts(self):
        dirs = files = total = 0
        for entry in self.iter_entries():
            if entry.is_dir:
                dirs += 1
            else:
                files += 1
                total += entry.size
        return dirs, files, total


# -- manifest / tree ---------------------------------------------------
def tree_lines(entries):
    lines = []
    for entry in entries:
        type_name = "dir " if entry.is_dir else "file"
        suffix = "" if not entry.renamed else f"  (renamed from {entry.name!r})"
        lines.append(f"{type_name} {entry.size:>12}  {entry.path}{suffix}")
    return lines


def entry_record(entry):
    record = {
        "path": entry.path,
        "name": entry.name,
        "type": "dir" if entry.is_dir else "file",
        "sector": entry.sector,
        "size": entry.size,
        "attributes": f"0x{entry.attrs:02x}",
    }
    if entry.renamed:
        record["renamed_from"] = entry.name
    if entry.sha256:
        record["sha256"] = entry.sha256
    return record


def write_manifest(out_dir, xiso, entries, hashed):
    manifest = {
        "iso": str(xiso.path.resolve()),
        "iso_size": xiso.size,
        "sector_size": SECTOR,
        "partition_offset": xiso.base,
        "volume": {
            "root_sector": xiso.root_sector,
            "root_size": xiso.root_size,
            "timestamp_raw": f"0x{xiso.timestamp_raw:016x}",
            "timestamp_utc": filetime_to_iso(xiso.timestamp_raw),
        },
        "counts": {
            "directories": sum(1 for e in entries if e.is_dir),
            "files": sum(1 for e in entries if not e.is_dir),
            "bytes": sum(e.size for e in entries if not e.is_dir),
            "hashed": hashed,
        },
        "warnings": xiso.warnings,
        "entries": [entry_record(e) for e in entries],
    }
    path = out_dir / MANIFEST
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n",
                    encoding="utf-8")
    (out_dir / TREE).write_text("\n".join(tree_lines(entries)) + "\n",
                                encoding="utf-8")
    return path


# -- Windows long paths ------------------------------------------------
def host_path(path):
    text = os.fspath(path)
    if os.name == "nt":
        absolute = os.path.abspath(text)
        if not absolute.startswith("\\\\?\\"):
            return "\\\\?\\" + absolute
    return text


def ensure_dir(path):
    os.makedirs(host_path(path), exist_ok=True)


def open_write(path):
    return open(host_path(path), "wb")


def open_read(path):
    return open(host_path(path), "rb")


# -- commands ----------------------------------------------------------
def cmd_info(args):
    xiso = Xiso(args.iso)
    try:
        dirs, files, total = xiso.counts()
        print(f"file            {xiso.path}")
        print(f"size            {xiso.size} bytes ({xiso.size / SECTOR:.0f} sectors)")
        print(f"volume base     {xiso.base:#x} (descriptor at {xiso.base + 32 * SECTOR:#x})")
        print(f"magic           {xiso.vd[:20].decode('latin1')}")
        print(f"root            sector {xiso.root_sector}, {xiso.root_size} bytes")
        print(f"timestamp       {filetime_to_iso(xiso.timestamp_raw)} "
              f"({xiso.timestamp_raw:#018x})")
        print(f"contents        {dirs} dirs, {files} files, {total} bytes "
              f"({total / 2**20:.1f} MiB)")
        for warning in xiso.warnings:
            print(f"WARN {warning}")
    finally:
        xiso.close()
    return 0


def cmd_list(args):
    xiso = Xiso(args.iso)
    try:
        entries = list(xiso.iter_entries())
        if args.json:
            print(json.dumps([entry_record(e) for e in entries],
                             ensure_ascii=False, indent=1))
        else:
            for line in tree_lines(entries):
                print(line)
        for warning in xiso.warnings:
            print(f"WARN {warning}", file=sys.stderr)
    finally:
        xiso.close()
    return 0


def cmd_extract(args):
    out_dir = Path(args.output).resolve()
    if out_dir.exists():
        existing = [p for p in out_dir.iterdir()]
        if existing and not args.force:
            raise IsoError(f"{out_dir}: not empty (use --force to overwrite files)")
    ensure_dir(out_dir)
    xiso = Xiso(args.iso)
    written = hashed = total = 0
    hash_name = hashlib.sha256 if args.hash else None
    try:
        entries = list(xiso.iter_entries(sanitize=not args.raw_names))
        for entry in entries:
            if entry.is_dir:
                ensure_dir(out_dir / entry.path)
                continue
            target = out_dir / entry.path
            ensure_dir(target.parent)
            if args.force and target.exists():
                target.unlink()
            part = target.with_name(target.name + ".part")
            digest = hashlib.sha256() if hash_name else None
            remaining = entry.size
            offset = xiso.base + entry.sector * SECTOR
            with open_write(part) as dst:
                while remaining:
                    block = xiso.read_at(offset, min(CHUNK, remaining))
                    dst.write(block)
                    if digest:
                        digest.update(block)
                    offset += len(block)
                    remaining -= len(block)
            os.replace(host_path(part), host_path(target))
            entry.sha256 = digest.hexdigest() if digest else None
            written += 1
            total += entry.size
            if digest:
                hashed += 1
            if not args.quiet and (written % 50 == 0 or written == len(entries)):
                print(f"  {written}/{len(entries)} files, {total / 2**20:.1f} MiB")
        if args.manifest:
            manifest = write_manifest(out_dir, xiso, entries, bool(hash_name))
        print(f"PASS: extracted {written} files / {sum(1 for e in entries if e.is_dir)} "
              f"dirs, {total} bytes -> {out_dir}")
        if args.manifest:
            print(f"manifest: {manifest}")
        for warning in xiso.warnings:
            print(f"WARN {warning}")
    finally:
        xiso.close()
    return 0


def cmd_verify(args):
    out_dir = Path(args.output).resolve()
    if not out_dir.is_dir():
        raise IsoError(f"{out_dir}: not a directory")
    xiso = Xiso(args.iso)
    problems = []
    files = dirs = 0
    try:
        expected_paths = set()
        for entry in xiso.iter_entries(sanitize=not args.raw_names):
            expected_paths.add(entry.path)
            target = out_dir / entry.path
            if entry.is_dir:
                dirs += 1
                if not target.is_dir():
                    problems.append(f"missing directory {entry.path}")
                continue
            files += 1
            if not target.is_file():
                problems.append(f"missing file {entry.path}")
                continue
            actual_size = target.stat().st_size
            if actual_size != entry.size:
                problems.append(f"{entry.path}: size {actual_size} != {entry.size}")
                continue
            if args.hash:
                digest = hashlib.sha256()
                offset = xiso.base + entry.sector * SECTOR
                remaining = entry.size
                while remaining:
                    block = xiso.read_at(offset, min(CHUNK, remaining))
                    digest.update(block)
                    offset += len(block)
                    remaining -= len(block)
                with open_read(target) as handle:
                    actual = hashlib.sha256()
                    while True:
                        block = handle.read(CHUNK)
                        if not block:
                            break
                        actual.update(block)
                if actual.hexdigest() != digest.hexdigest():
                    problems.append(f"{entry.path}: sha256 mismatch")
        if not args.allow_extras:
            meta = {MANIFEST, TREE}
            for parent, dir_names, file_names in os.walk(out_dir):
                parent_path = Path(parent)
                for name in file_names:
                    rel = (parent_path / name).relative_to(out_dir).as_posix()
                    if rel not in expected_paths and name not in meta:
                        problems.append(f"extra file {rel}")
                for name in dir_names:
                    rel = (parent_path / name).relative_to(out_dir).as_posix()
                    if rel not in expected_paths:
                        problems.append(f"extra directory {rel}")
        if problems:
            print(f"FAIL: {len(problems)} problem(s) in {out_dir}")
            for problem in problems[:200]:
                print(f"  - {problem}")
            if len(problems) > 200:
                print(f"  ... {len(problems) - 200} more")
            return 1
        print(f"PASS: {files} files / {dirs} dirs match the ISO"
              + (", sha256 verified" if args.hash else " (sizes only; use --hash)"))
        for warning in xiso.warnings:
            print(f"WARN {warning}")
    finally:
        xiso.close()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="XDVDFS (Xbox ISO) reader/extractor. Read-only for the ISO; "
                    "writes only to the chosen output directory.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  python tools/scripts/xiso.py info "iso/Game.iso"
  python tools/scripts/xiso.py list "iso/Game.iso"
  python tools/scripts/xiso.py extract "iso/Game.iso" iso-decompile
  python tools/scripts/xiso.py verify "iso/Game.iso" iso-decompile --hash
""")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="volume descriptor and content counts")
    p_info.add_argument("iso")
    p_info.set_defaults(func=cmd_info)

    p_list = sub.add_parser("list", help="print the ISO directory tree")
    p_list.add_argument("iso")
    p_list.add_argument("--json", action="store_true", help="machine-readable entries")
    p_list.set_defaults(func=cmd_list)

    p_extract = sub.add_parser("extract", help="extract every file with its layout")
    p_extract.add_argument("iso")
    p_extract.add_argument("output")
    p_extract.add_argument("--force", action="store_true",
                           help="allow a non-empty output directory (overwrites files)")
    p_extract.add_argument("--hash", dest="hash", action="store_true", default=True,
                           help="record SHA-256 in the manifest (default)")
    p_extract.add_argument("--no-hash", dest="hash", action="store_false",
                           help="skip SHA-256 (faster)")
    p_extract.add_argument("--raw-names", action="store_true",
                           help="do not sanitize names for the host filesystem "
                                "(unsafe on Windows)")
    p_extract.add_argument("--quiet", action="store_true", help="suppress progress")
    p_extract.add_argument("--no-manifest", dest="manifest", action="store_false",
                           default=True,
                           help="do not write _iso_manifest.json / _iso_tree.txt")
    p_extract.set_defaults(func=cmd_extract)

    p_verify = sub.add_parser("verify", help="compare an extracted tree with the ISO")
    p_verify.add_argument("iso")
    p_verify.add_argument("output")
    p_verify.add_argument("--hash", action="store_true",
                          help="compare SHA-256 as well as sizes")
    p_verify.add_argument("--raw-names", action="store_true",
                          help="names were extracted with --raw-names")
    p_verify.add_argument("--allow-extras", action="store_true",
                          help="ignore files not present in the ISO")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (IsoError, OSError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
