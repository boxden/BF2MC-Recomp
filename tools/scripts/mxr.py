#!/usr/bin/env python3
"""ProSound mixer map (.mxr / RXIM) reader for BF2MC (EV-0100).

Container — every one of the 39 shipped .mxr files is consumed exactly:

    +0x00  "RXIM"                       FUN_001521d0 compares 0x4d495852
    +0x04  u32 total_size               == file size (39/39)
    +0x08  chunk chain, each chunk:
        +0x00  u32 tag                  four ASCII bytes
        +0x04  u32 size                 chunk bytes INCLUDING these 8
        +0x08  payload (size-8 bytes)
    step = size.  Order seen in the corpus: OFNI, ERTD, ERTF, TESP, TRTS, SDRF.

Chunk tags are stored in reverse ASCII order relative to how the Ghidra
comparison constants read (file bytes 4F 46 4E 49 = "OFNI"); this tool always
prints the file bytes.

Loader (SP Default.xbe, FUN_001521d0) fills object slots by tag:

    OFNI -> +0x18  ERTF -> +0x1C  TRTS -> +0x20  SDRF -> +0x24
    ERTD -> +0x28  TESP -> +0x2C
    unknown tag -> parse fails (return 0); success additionally requires
    OFNI, ERTF, TRTS, SDRF, ERTD, TESP all present and non-null

FUN_00152010/1520d0/152100/152160/1521a0 walk the payloads and add the chunk
start to every offset field that is followed by a non-zero count, i.e. all
inner offsets in a chunk are chunk-relative (proven by TRTS name offsets).

Payloads

    OFNI  f32/u32[4]  {u32 mixer_id, u32 1, u32 default_id, f32 scale}
    TRTS  {u32 table_off, u32 count, count x {u32 id, u32 name_off}}
          name_off -> NUL-terminated ASCII bus name, relative to chunk start
    SDRF  {u32 table_off, u32 count, count x {u32 id, f32 gain, u32 0}}
    ERTD  {u32 data_off, u32 count, count x node}      node stride 12:
            {u32 id, u32 child_off, u32 child_count}
          child arrays hold records of stride 16: {u32 a, u32 b, u32 off, u32 n}
          (off is only an offset when n != 0 — exactly the loader's rule)
    ERTF  {u32 root_id, u32 data_off, u32 count, count x node}  node stride 12
    TESP  {u32 data_off, u32 count, count x group}     group stride 12:
            {u32 id, u32 rows_off, u32 row_count}
          each group points at row_count x {u32 id, f32 value, u32 0} (stride 12);
          38/39 files have data, one has count = 0

Usage:
  python tools/scripts/mxr.py info assets/audio_probe/Mixer.mxr
  python tools/scripts/mxr.py names game/Data.viv --entry FrontEnd
  python tools/scripts/mxr.py tree  game/Data.viv --entry FrontEnd
  python tools/scripts/mxr.py verify game/Data.viv game/Data2.viv game/Data3.viv
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"RXIM"
NODE_TAGS = (b"ERTD", b"ERTF", b"TESP")


class MxrError(Exception):
    pass


def _u32(data, pos):
    return struct.unpack_from("<I", data, pos)[0], pos + 4


class Chunk:
    __slots__ = ("offset", "tag", "size", "data")

    def __init__(self, data, pos):
        start = pos
        self.offset = pos
        tag, pos = _u32(data, pos)
        size, pos = _u32(data, pos)
        self.tag = data[start:start + 4]
        self.size = size
        if size < 8 or start + size > len(data):
            raise MxrError(f"{self.tag!r} at {start:#x}: size {size} runs past EOF")
        self.data = data[start + 8:start + size]

    def table(self):
        """{data_off, count} preamble; data_off is chunk-relative."""
        off, pos = _u32(self.data, 0)
        count, pos = _u32(self.data, pos)
        return off, count

    def _index(self, rel, need):
        """Map a chunk-relative offset onto this payload; offsets count from the
        chunk header, so payload index = rel - 8 (proven on TRTS name offsets)."""
        index = rel - 8
        if index < 0 or index + need > len(self.data):
            raise MxrError(f"{self.tag!r}: offset {rel:#x} outside chunk "
                           f"({len(self.data)} payload bytes)")
        return index

    def names(self):
        off, count = self.table()
        base = self._index(off, count * 8)
        out = {}
        for i in range(count):
            key, pos = _u32(self.data, base + i * 8)
            name_off, pos = _u32(self.data, pos)
            out[key] = self._cstring(name_off)
        return out

    def gains(self):
        off, count = self.table()
        base = self._index(off, count * 12)
        out = {}
        for i in range(count):
            start = base + i * 12
            key, pos = _u32(self.data, start)
            value, pos = _u32(self.data, pos)
            out[key] = struct.unpack("<f", struct.pack("<I", value))[0]
        return out

    def _cstring(self, rel):
        index = self._index(rel, 1)
        end = self.data.find(b"\x00", index)
        if end < 0:
            raise MxrError(f"{self.tag!r}: unterminated name at {rel:#x}")
        return self.data[index:end].decode("latin1")


class Mxr:
    def __init__(self, blob, name=""):
        self.blob = blob
        self.name = name
        if len(blob) < 12:
            raise MxrError(f"{name}: {len(blob)} bytes, too small for RXIM")
        if blob[:4] != MAGIC:
            raise MxrError(f"{name}: magic {blob[:4]!r} != RXIM")
        self.total, pos = _u32(blob, 4)
        self.chunks = []
        while pos < self.total:
            chunk = Chunk(blob, pos)
            self.chunks.append(chunk)
            pos += chunk.size
        self.end = pos

    def by_tag(self, tag):
        return [c for c in self.chunks if c.tag == tag]

    def one(self, tag):
        found = self.by_tag(tag)
        return found[0] if found else None

    def summary(self):
        chain = "|".join(f"{c.tag.decode('latin1')}:{c.size}" for c in self.chunks)
        return (f"{self.name or 'mxr'} size={len(self.blob)} chunks={len(self.chunks)} "
                f"{chain}")


def walk_nodes(chunk, off, count, names, depth, lines, limit=400, stride=12, alternate=True):
    """Recursive index trees.  ERTF repeats 12-byte {id, child_off, child_count}
    rows at every level (FUN_00152010); ERTD alternates 12-byte rows and
    16-byte {id, id2, off, count} rows (FUN_00152100 / FUN_00152160).  TESP is
    not a tree: its groups point at 12-byte {id, f32, 0} parameter rows and is
    handled by walk_tesp()."""
    base = chunk._index(off, count * stride)
    for i in range(count):
        pos = base + i * stride
        key, pos = _u32(chunk.data, pos)
        second, pos = _u32(chunk.data, pos)
        if stride == 12:
            child_off, child_count = second, _u32(chunk.data, pos)[0]
            lines.append("    " + "  " * depth +
                         f"[{i}] {key:#09x} {names.get(key, '?')} -> "
                         f"{child_off:#x} x{child_count}")
        else:
            child_off, pos = _u32(chunk.data, pos)
            child_count, pos = _u32(chunk.data, pos)
            lines.append("    " + "  " * depth +
                         f"[{i}] {key:#09x} {names.get(key, '?')} / "
                         f"{second:#09x} {names.get(second, '?')} -> "
                         f"{child_off:#x} x{child_count}")
        if child_count:
            if depth >= 4 or len(lines) > limit:
                lines.append("    " + "  " * depth + "  (truncated)")
                continue
            walk_nodes(chunk, child_off, child_count, names, depth + 1, lines, limit,
                       (16 if stride == 12 else 12) if alternate else 12, alternate)


def walk_tesp(chunk, off, count, names, lines):
    """TESP groups point at 12-byte {id, f32 value, u32 0} rows, not at child nodes."""
    if count == 0:
        return
    base = chunk._index(off, count * 12)
    for i in range(count):
        pos = base + i * 12
        key, rows_off, row_count = struct.unpack_from("<3I", chunk.data, pos)
        lines.append("    " + f"[{i}] {key:#09x} {names.get(key, '?')} -> "
                     f"{rows_off:#x} x{row_count}")
        if row_count == 0:
            continue
        row_base = chunk._index(rows_off, row_count * 12)
        for j in range(row_count):
            row_pos = row_base + j * 12
            row_id, value, zero = struct.unpack_from("<3I", chunk.data, row_pos)
            gain = struct.unpack("<f", struct.pack("<I", value))[0]
            lines.append("      " + f"[{j}] {row_id:#09x} {names.get(row_id, '?')} "
                         f"value={gain:.4f} zero={zero:#x}")


def cmd_info(args):
    mxr = _load(args.source, args.entry)
    print(f"{mxr.name}")
    print(f"  magic       RXIM")
    print(f"  total_size  {mxr.total} (file {len(mxr.blob)})")
    for chunk in mxr.chunks:
        extra = ""
        if chunk.tag in NODE_TAGS or chunk.tag in (b"TRTS", b"SDRF"):
            try:
                off, count = chunk.table()
                extra = f" data_off={off:#x} count={count}"
                if chunk.tag == b"ERTF":
                    extra = (f" root={off:#09x} data_off={struct.unpack_from('<I', chunk.data, 4)[0]:#x}"
                             f" count={struct.unpack_from('<I', chunk.data, 8)[0]}")
            except struct.error:
                extra = " (unreadable preamble)"
        elif chunk.tag == b"OFNI":
            values = struct.unpack_from("<4I", chunk.data, 0)
            extra = (f" id={values[0]:#09x} one={values[1]} default={values[2]:#09x} "
                     f"scale={struct.unpack('<f', struct.pack('<I', values[3]))[0]}")
        print(f"  {chunk.tag.decode('latin1'):5s} @{chunk.offset:#07x} size={chunk.size:6d}{extra}")
    print(f"  chain ends  {mxr.end:#x}")
    return 0


def cmd_names(args):
    mxr = _load(args.source, args.entry)
    table = mxr.one(b"TRTS")
    if table is None:
        raise MxrError("no TRTS chunk")
    names = table.names()
    gains = mxr.one(b"SDRF")
    values = gains.gains() if gains else {}
    for key in sorted(names):
        gain = f"{values[key]:.4f}" if key in values else "-"
        print(f"  {key:#09x}  {names[key]:22s} gain={gain}")
    unknown = sorted(set(list(values) + [c for c in _tree_ids(mxr)]) - set(names))
    for key in unknown:
        print(f"  {key:#09x}  <no TRTS name>")
    return 0


def _tree_ids(mxr):
    out = []
    info = mxr.one(b"OFNI")
    if info:
        out.append(struct.unpack_from("<I", info.data, 0)[0])
        out.append(struct.unpack_from("<I", info.data, 8)[0])
    for tag in NODE_TAGS:
        for chunk in mxr.by_tag(tag):
            start = 4 if tag == b"ERTF" else 0
            off, count = _u32(chunk.data, start)[0], _u32(chunk.data, start + 4)[0]
            found = []
            if tag == b"TESP":
                try:
                    collect_tesp_ids(chunk, off, count, found)
                except MxrError:
                    pass
            else:
                try:
                    collect_ids(chunk, off, count, found,
                                alternate=tag != b"ERTF")
                except MxrError:
                    pass
            out.extend(found)
    return out


def collect_tesp_ids(chunk, off, count, found):
    if count == 0:
        return
    base = chunk._index(off, count * 12)
    for i in range(count):
        key, rows_off, row_count = struct.unpack_from("<3I", chunk.data, base + i * 12)
        found.append(key)
        if row_count:
            row_base = chunk._index(rows_off, row_count * 12)
            for j in range(row_count):
                found.append(struct.unpack_from("<I", chunk.data, row_base + j * 12)[0])


def collect_ids(chunk, off, count, found, stride=12, alternate=True):
    base = chunk._index(off, count * stride)
    for i in range(count):
        pos = base + i * stride
        key, pos = _u32(chunk.data, pos)
        second, pos = _u32(chunk.data, pos)
        found.append(key)
        if stride == 16:
            found.append(second)
            child_off, pos = _u32(chunk.data, pos)
            child_count, pos = _u32(chunk.data, pos)
        else:
            child_off, child_count = second, _u32(chunk.data, pos)[0]
        if child_count:
            collect_ids(chunk, child_off, child_count, found,
                        (16 if stride == 12 else 12) if alternate else 12, alternate)


def cmd_tree(args):
    mxr = _load(args.source, args.entry)
    names = mxr.one(b"TRTS").names() if mxr.one(b"TRTS") else {}
    for tag in NODE_TAGS:
        for chunk in mxr.by_tag(tag):
            root = 0
            off, pos = _u32(chunk.data, 0)
            if tag == b"ERTF":
                root, pos = off, pos
                off, pos = _u32(chunk.data, pos)
            count, pos = _u32(chunk.data, pos)
            head = f"  {tag.decode('latin1')} @{chunk.offset:#x} count={count}"
            if tag == b"ERTF":
                head += f" root={root:#09x} {names.get(root, '?')}"
            print(head)
            lines = []
            if tag == b"TESP":
                walk_tesp(chunk, off, count, names, lines)
            else:
                walk_nodes(chunk, off, count, names, 0, lines,
                           alternate=tag != b"ERTF")
            print("\n".join(lines))
    return 0


def _iter_blobs(path, entry=None):
    path = Path(path)
    if path.is_file() and path.suffix.lower() == ".mxr":
        yield path.name, path.read_bytes()
        return
    if path.is_dir():
        for item in sorted(path.rglob("*.mxr")):
            yield str(item), item.read_bytes()
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if path.suffix.lower() == ".ark":
        from ark import Ark
        archive = Ark(path)
        pairs = ((e.name, archive.read(e)) for e in archive.entries)
    elif path.suffix.lower() == ".viv":
        from viv import Big4
        archive = Big4(path)
        pairs = ((e.name, archive.data[e.offset:e.end]) for e in archive.entries)
    else:
        raise MxrError(f"{path}: not a .mxr file, directory, .ark or .viv archive")
    for name, blob in pairs:
        if not name.lower().endswith(".mxr"):
            continue
        if entry and entry.lower() not in name.lower():
            continue
        yield name, blob


def _parse(name, blob):
    return Mxr(blob, name)


def _load(source, entry):
    if entry is None and Path(source).suffix.lower() not in (".ark", ".viv"):
        return _parse(Path(source).name, Path(source).read_bytes())
    for name, blob in _iter_blobs(source, entry):
        return _parse(name, blob)
    raise MxrError(f"{source}: no matching .mxr entry")


def cmd_verify(args):
    failed = total = 0
    tags = {}
    seen_names = set()
    for source in args.sources:
        for name, blob in _iter_blobs(source, args.entry):
            total += 1
            try:
                mxr = _parse(name, blob)
            except (MxrError, struct.error) as error:
                print(f"FAIL {name}: {error}")
                failed += 1
                continue
            problems = []
            if mxr.end != mxr.total:
                problems.append(f"chain ends {mxr.end:#x} != header {mxr.total:#x}")
            if mxr.total != len(blob):
                problems.append(f"header {mxr.total} != file {len(blob)}")
            unknown = [c.tag.decode("latin1") for c in mxr.chunks if c.tag not in
                       (b"OFNI", b"ERTD", b"ERTF", b"TESP", b"TRTS", b"SDRF")]
            if unknown:
                problems.append(f"unknown tags {unknown}")
            for chunk in mxr.chunks:
                tags[chunk.tag.decode("latin1")] = tags.get(chunk.tag.decode("latin1"), 0) + 1
            table = mxr.one(b"TRTS")
            if table is None:
                problems.append("no TRTS chunk")
            else:
                try:
                    seen_names.update(table.names().values())
                except MxrError as error:
                    problems.append(str(error))
            if problems:
                failed += 1
                print(f"FAIL {name}: " + "; ".join(problems))
            elif args.verbose:
                print(f"OK   {mxr.summary()}")
    print("tag counts:", ", ".join(f"{k}={v}" for k, v in sorted(tags.items())))
    if args.names:
        print(f"distinct bus names across corpus ({len(seen_names)}):",
              ", ".join(sorted(seen_names)))
    print(f"{'PASS' if failed == 0 else 'FAIL'}: {total - failed}/{total} .mxr chains "
          f"consume the file exactly")
    return 0 if failed == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (("info", "header and chunk chain"),
                               ("names", "TRTS ids and SDRF gains"),
                               ("tree", "nested ERTD/ERTF/TESP trees")):
        item = sub.add_parser(command, help=help_text)
        item.add_argument("source", help=".mxr file, directory, .ark or .viv archive")
        item.add_argument("--entry", help="archive entry name substring")
    verify = sub.add_parser("verify", help="prove exact chain consumption")
    verify.add_argument("sources", nargs="+")
    verify.add_argument("--entry", help="archive entry name substring")
    verify.add_argument("--names", action="store_true", help="collect all bus names")
    verify.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    handlers = {"info": cmd_info, "names": cmd_names, "tree": cmd_tree,
                "verify": cmd_verify}
    try:
        return handlers[args.command](args)
    except MxrError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
