#!/usr/bin/env python3
"""`.ais` Kaim/Kynapse AI script ("KS BIG FILE") — EV-0114.

    38 files: `Data*/border/Levels/*/MISSION_*/AI.ais` (23 292 906 B).

    +0x00  "KS BIG FILE"        11 bytes, no terminator
    +0x0B  u32 version = 1
    +0x0F  root object

Object stream (a tagged tree, `Default.xbe` 0xDE0F0 dispatches on the tag):

    u32 tag
      0  container  u32 name_len, name, u32 class_len, class,
                    u32 child_count, child_count objects  (0xDE1A8 -> 0xDDFA0,
                    recursion at 0xDE1D5)
      1  blob       u32 len, len bytes                    (0xDE139)
      2  attribute  u32 key_len, key, u32 value_len, value (0xDE050)

Every field is read with `call [stream+4](buffer, len)` into a stack slot and
NUL-terminated, then handed to a setter: 0x18e0e4 (container name), 0x18e125
(class, attribute key and the blob's fixed key "RawData", VA 0x3d4718) and
0x18e166 (attribute value).  The blob branch allocates `len` bytes
(`call 0x50030(0x45d1a4, len)`) and reads the payload straight into them.

The loader opens the file at 0xDE2C0: it reads 11 bytes, `memcmp`s them with
the "KS BIG FILE" literal at VA 0x3d4a40, then reads 4 bytes and requires 1
(version).  Text fields go through a `sub esp, 0x104` buffer terminated by
`byte ptr [ebp+len-0x104] = 0`, so they are at most 259 bytes; blobs fill a
fixed table at `this + 4 + 12*i` with the count at `this + 0x604`, capped by
`cmp eax, 0x80` at 0xDE14C.

Semantics (from the parsed tree, 38/38 files): the root container is
`<Zone name> :: Level`; its children are the Kaim level parameters (`OneMeter`,
`MaxEntity`, `MaxTeam`, `Tpf`), then the class tables `GlobalServices`,
`TimeMgt` (scheduler entries tagged `Aperiodic`/`Periodic`), `Teams`,
`Entities`, `Brains`, `Agents`, `Services`.  `Services/GraphManager/<Graph>`
and `Services/MeshManager/AIMesh` hold the tag-1 blobs: 380 blobs / 22 844 126
bytes (98 % of the corpus) start with "Kynogon Spatial graph", "Kynogon
FindNearest" or "Kynogon Mesh" followed by binary pathgraph/vertex data.

Corpus invariants (2026-11-01): every file parses to the exact end of the
stream, tags are only 0/1/2, no text field reaches the 260-byte buffer, and
each file holds 10 blobs (max 0x80).

Usage:
  python tools/scripts/ais.py info assets/iso_archives/Data3/border/Levels/Zone_02b/MISSION_LW_2B_Weapon/AI.ais
  python tools/scripts/ais.py dump <file> [--depth N] [--limit N] [--json]
  python tools/scripts/ais.py extract <file> assets/ais_out
  python tools/scripts/ais.py verify <file|dir|*.viv|*.ark> [...] [-v]
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

MAGIC = b"KS BIG FILE"
VERSION = 1
CONTAINER = 0
BLOB = 1
ATTR = 2
TAGS = (CONTAINER, BLOB, ATTR)
NAME_BUFFER = 0x104     # loader stack buffer for text fields (sub esp, 0x104)
MAX_BLOBS = 0x80        # loader intern table cap (cmp eax, 0x80 at 0xDE14C)
MAX_DEPTH = 64
INVALID = '<>:"/\\|?*'


class AisError(Exception):
    pass


def decode_text(data):
    return data.decode("utf-8", "replace").strip("\x00")


def marker_of(data):
    """Leading printable run of a blob — the Kynogon payload tag."""
    match = re.match(rb"[\x20-\x7e]{4,}", data)
    return match.group(0).decode("ascii") if match else ""


def slug(text, limit=60):
    out = "".join("_" if (c in INVALID or ord(c) < 32) else c for c in text)
    out = out.replace(" ", "-").strip("_.-")
    return out[:limit].lower() or "blob"


class Node:
    __slots__ = ("tag", "offset", "end", "name", "klass", "value", "size",
                 "data", "data_offset", "children")

    def __init__(self, tag, offset):
        self.tag = tag
        self.offset = offset
        self.end = offset
        self.name = ""
        self.klass = ""
        self.value = ""
        self.size = 0
        self.data = b""
        self.data_offset = 0
        self.children = []

    @property
    def is_container(self):
        return self.tag == CONTAINER

    @property
    def is_attr(self):
        return self.tag == ATTR

    @property
    def label(self):
        if self.tag == CONTAINER:
            return self.name or self.klass
        if self.tag == ATTR:
            return self.name
        return "blob"

    def attrs(self):
        return {child.name: child.value for child in self.children
                if child.tag == ATTR}

    def groups(self, key):
        """Children whose attribute `key` repeats (Service/Agent lists)."""
        return [child.value for child in self.children if child.tag == ATTR
                and child.name == key]

    def tree(self):
        if self.tag == CONTAINER:
            return {"tag": "container", "offset": self.offset, "name": self.name,
                    "class": self.klass, "children": [c.tree() for c in self.children]}
        if self.tag == ATTR:
            return {"tag": "attr", "offset": self.offset, "name": self.name,
                    "value": self.value}
        return {"tag": "blob", "offset": self.data_offset, "size": self.size,
                "marker": marker_of(self.data),
                "sha256": hashlib.sha256(self.data).hexdigest()}


class Ais:
    def __init__(self, blob, name=""):
        if blob[:len(MAGIC)] != MAGIC:
            raise AisError(f"{name}: not a KS BIG FILE ({blob[:11]!r})")
        self.blob = blob
        self.name = name
        self.version = struct.unpack_from("<I", blob, len(MAGIC))[0]
        if self.version != VERSION:
            raise AisError(f"{name}: unsupported version {self.version}")
        self.pos = len(MAGIC) + 4
        self.issues = []
        self.counts = {"containers": 0, "attrs": 0, "blobs": 0, "blob_bytes": 0,
                       "max_depth": 0, "long_fields": 0, "non_ascii": 0}
        self.root = self._object(0)
        self.trailing = len(blob) - self.pos

    # -- reading ----------------------------------------------------------
    def _u32(self):
        if self.pos + 4 > len(self.blob):
            raise AisError(f"{self.name}: eof for u32 at {self.pos:#x}")
        value = struct.unpack_from("<I", self.blob, self.pos)[0]
        self.pos += 4
        return value

    def _take(self, size):
        if self.pos + size > len(self.blob):
            raise AisError(f"{self.name}: eof for {size} bytes at {self.pos:#x}")
        data = self.blob[self.pos:self.pos + size]
        self.pos += size
        return data

    def _text(self, label):
        size = self._u32()
        if size >= NAME_BUFFER:
            self.counts["long_fields"] += 1
            self.issues.append(f"{self.name}:{self.pos - 4:#x}: {label} length "
                               f"{size} exceeds the loader's {NAME_BUFFER} buffer")
        data = self._take(size)
        if data and not all(32 <= c < 127 for c in data):
            self.counts["non_ascii"] += 1
            self.issues.append(f"{self.name}:{self.pos - size:#x}: {label} has "
                               f"non-printable bytes")
        return decode_text(data)

    def _object(self, depth):
        if depth > MAX_DEPTH:
            raise AisError(f"{self.name}: deeper than {MAX_DEPTH} levels")
        offset = self.pos
        tag = self._u32()
        if tag not in TAGS:
            raise AisError(f"{self.name}: unknown tag {tag} at {offset:#x}")
        node = Node(tag, offset)
        if tag == CONTAINER:
            node.name = self._text("name")
            node.klass = self._text("class")
            count = self._u32()
            self.counts["containers"] += 1
            for _ in range(count):
                node.children.append(self._object(depth + 1))
        elif tag == ATTR:
            node.name = self._text("key")
            node.value = self._text("value")
            self.counts["attrs"] += 1
        else:
            node.size = self._u32()
            node.data_offset = self.pos
            node.data = self._take(node.size)
            self.counts["blobs"] += 1
            self.counts["blob_bytes"] += node.size
            if self.counts["blobs"] > MAX_BLOBS:
                self.issues.append(f"{self.name}:{offset:#x}: more than "
                                   f"{MAX_BLOBS} blobs (loader table cap)")
        node.end = self.pos
        self.counts["max_depth"] = max(self.counts["max_depth"], depth)
        return node

    # -- reporting --------------------------------------------------------
    def problems(self):
        issues = list(self.issues)
        if self.trailing:
            issues.append(f"{self.name}: {self.trailing} trailing bytes after the "
                          f"root object (consumed {self.pos:#x} of {len(self.blob):#x})")
        return issues

    def summary(self):
        counts = self.counts
        return (f"{self.name}: {len(self.blob)} B, v{self.version}, root "
                f"{self.root.name!r}::{self.root.klass!r} "
                f"[{counts['containers']} containers, {counts['attrs']} attrs, "
                f"{counts['blobs']} blobs/{counts['blob_bytes']} B]")

    def walk(self, node=None, path=()):
        node = node if node is not None else self.root
        step = path + (node.label,)
        yield "/".join(step), node
        for child in node.children:
            yield from self.walk(child, step)

    def blob_nodes(self):
        for path, node in self.walk():
            if node.tag == BLOB:
                yield path, node

    def blob_items(self):
        items = []
        for index, (path, node) in enumerate(self.blob_nodes()):
            parts = path.split("/")
            parent = slug(parts[-2] if len(parts) > 1 else "root", 60)
            items.append({"name": f"graphs/{index:03d}_{parent}.bin",
                          "path": path, "offset": node.data_offset,
                          "size": node.size, "marker": marker_of(node.data),
                          "data": node.data})
        return items

    def outputs(self):
        items = [{"kind": "tree", "name": "tree.json", "size": 0}]
        for item in self.blob_items():
            items.append({"kind": "blob", "name": item["name"],
                          "path": item["path"], "size": item["size"],
                          "marker": item["marker"], "offset": item["offset"]})
        return items

    def stats(self):
        return {"source": self.name, "size": len(self.blob),
                "version": self.version, "root": self.root.name,
                "root_class": self.root.klass, "trailing": self.trailing,
                **self.counts}


def iter_ais(sources):
    for source in sources:
        path = Path(source)
        if path.is_file() and path.suffix.lower() == ".ais":
            yield str(path), path.read_bytes()
            continue
        if path.is_dir():
            for item in sorted(path.rglob("*.ais")):
                yield str(item), item.read_bytes()
            continue
        suffix = path.suffix.lower()
        if suffix in (".viv", ".ark"):
            if suffix == ".viv":
                from viv import Big4
                archive = Big4(path)
                pairs = ((e.name, archive.data[e.offset:e.end]) for e in archive.entries)
            else:
                from ark import Ark
                archive = Ark(path)
                pairs = ((e.name, archive.read(e)) for e in archive.entries)
            for name, blob in pairs:
                if name.lower().endswith(".ais"):
                    yield name, blob
            continue
        raise AisError(f"{source}: not a .ais file, directory, .viv or .ark")


def cmd_info(args):
    for source in args.sources:
        for name, blob in iter_ais([source]):
            try:
                ais = Ais(blob, name)
            except AisError as error:
                print(f"FAIL {error}")
                continue
            print(ais.summary())
            print(f"  depth {ais.counts['max_depth']}, root children "
                  f"{len(ais.root.children)}")
            for child in ais.root.children:
                if child.is_container:
                    print(f"    :: {child.klass} ({len(child.children)} children)")
                else:
                    print(f"    {child.name} = {child.value}")
            graphs = [(path, node) for path, node in ais.walk() if node.tag == BLOB]
            for path, node in graphs[:args.limit]:
                print(f"    blob {node.size:8} B @ {node.data_offset:#x} "
                      f"{marker_of(node.data)!r} {path}")
            issues = ais.problems()
            print(f"  structure {'OK' if not issues else 'PROBLEMS'}")
            for issue in issues[:10]:
                print(f"    - {issue}")


def render(node, depth, limit, lines):
    if len(lines) >= limit:
        return
    if node.tag == CONTAINER:
        lines.append("  " * depth + f"[{node.name}] :: {node.klass} "
                                    f"({len(node.children)})")
        for child in node.children:
            render(child, depth + 1, limit, lines)
    elif node.tag == ATTR:
        lines.append("  " * depth + f"{node.name} = {node.value!r}")
    else:
        lines.append("  " * depth + f"blob {node.size} B @ {node.data_offset:#x} "
                                    f"{marker_of(node.data)!r}")


def cmd_dump(args):
    ais = Ais(Path(args.src).read_bytes(), args.src)
    if args.json:
        print(json.dumps(ais.root.tree(), indent=2, ensure_ascii=False))
        return
    print(f"# {ais.summary()}")
    lines = []
    render(ais.root, 0, args.limit, lines)
    print("\n".join(lines))
    if len(lines) >= args.limit:
        print(f"... truncated at {args.limit} lines")


def cmd_extract(args):
    ais = Ais(Path(args.src).read_bytes(), args.src)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "tree.json").write_text(
        json.dumps(ais.root.tree(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    manifest = {"source": ais.name, "stats": ais.stats(), "blobs": []}
    written = 0
    for item in ais.blob_items():
        target = out / item["name"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(item["data"])
        written += item["size"]
        manifest["blobs"].append({"file": item["name"], "path": item["path"],
                                  "offset": item["offset"], "size": item["size"],
                                  "marker": item["marker"],
                                  "sha256": hashlib.sha256(item["data"]).hexdigest()})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                       encoding="utf-8")
    print(f"containers     {ais.counts['containers']}")
    print(f"attributes     {ais.counts['attrs']}")
    print(f"blobs          {len(manifest['blobs'])}")
    print(f"bytes          {written}")
    print(f"output         {out}")


def cmd_verify(args):
    total = 0
    failed = 0
    for source in args.sources:
        for name, blob in iter_ais([source]):
            total += 1
            try:
                ais = Ais(blob, name)
                issues = ais.problems()
            except AisError as error:
                print(f"FAIL {error}")
                failed += 1
                continue
            if issues:
                failed += 1
                print(f"FAIL {name}")
                for issue in issues[:12]:
                    print(f"  - {issue}")
            elif args.verbose:
                print(f"OK   {ais.summary()}")
    print(f"{'PASS' if not failed else 'FAIL'}: {total - failed}/{total} .ais files OK")


def main(argv=None):
    parser = argparse.ArgumentParser(description=main_description())
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info", help="header, tree outline and blob list")
    p_info.add_argument("sources", nargs="+")
    p_info.add_argument("--limit", type=int, default=12)
    p_info.set_defaults(func=cmd_info)
    p_dump = sub.add_parser("dump", help="print the parameter tree")
    p_dump.add_argument("src")
    p_dump.add_argument("--limit", type=int, default=200)
    p_dump.add_argument("--json", action="store_true")
    p_dump.set_defaults(func=cmd_dump)
    p_extract = sub.add_parser("extract", help="tree.json + Kynogon blobs")
    p_extract.add_argument("src")
    p_extract.add_argument("output")
    p_extract.set_defaults(func=cmd_extract)
    p_verify = sub.add_parser("verify", help="check every object stream consumes its file")
    p_verify.add_argument("sources", nargs="+")
    p_verify.add_argument("-v", "--verbose", action="store_true")
    p_verify.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    args.func(args)


def main_description():
    return __doc__.split("Usage:")[0].strip()


if __name__ == "__main__":
    sys.argv[0] = "ais.py"
    main()
