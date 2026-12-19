#!/usr/bin/env python3
"""MeshTerrain (.lnd) patch-mesh reader for BF2MC.

Layout verified byte-for-byte against the read sequence of the game loader
(FUN_0022c0a0 header + FUN_0022eab0 per-patch record, EV-0099) and by exact
end-of-file consumption on every .lnd shipped in the image.

    +0x00  u32  grid_step          observed 32 in every file
    +0x04  u32  world_size         observed 1024
    +0x08  u32  record_extra       observed 4
    then grid_size//grid_step squared records, each:
    +0x00  u32  version_tag        observed 0x312e3032 = "20.1"; loader discards it
    +0x04  f32[3] centre           patch centre (x, high_y, z); x/z step by grid_step
    +0x10  f32[3] extent           (grid_step/2, y_span, grid_step/2)
    +0x1C  u32  sub_step           observed 4
    +0x20  u32  sub_size           observed 32
    +0x24  u32  n = (sub_size/sub_step)^2
    +0x28  u32[n] level_table      two u16 per word, non-decreasing, interior
                                  values repeated (arr[2k-1] == arr[2k])
    +???   u32  index_count2       == max(level_table) + 1
    +4     u16[index_count2] triangle_offsets  every value is a multiple of 3
                                               and <= index_count - 3
    +???   u32  index_count        multiple of 3, triangles = index_count / 3
    +4     u16[index_count] indices
    +???   u32  vertex_count
    +4     u32[vertex_count] vertices  u8 x, u8 z (0..sub_step grid units inside the
                                       patch), u16 height = heightmap.raw value - 0x8000

Usage:
  python tools/scripts/lnd.py info assets/lnd_probe/.../XBOX_high.lnd
  python tools/scripts/lnd.py record assets/.../XBOX_high.lnd --index 0
  python tools/scripts/lnd.py verify game/bf2mc_mp/Data.ark game/Data4.viv
"""
import argparse
import struct
import sys
from pathlib import Path

RECORD_TAG = 0x312E3032  # "20.1"
HEADER_SIZE = 12


class LndError(Exception):
    pass


class Record:
    __slots__ = ("offset", "size", "tag", "centre", "extent", "sub_step", "sub_size",
                 "levels", "triangle_offsets", "indices", "vertices")

    def __init__(self, data, pos):
        start = pos
        self.offset = pos
        self.tag, = _u32(data, pos); pos += 4
        self.centre = struct.unpack_from("<3f", data, pos); pos += 12
        self.extent = struct.unpack_from("<3f", data, pos); pos += 12
        self.sub_step, = _u32(data, pos); pos += 4
        self.sub_size, = _u32(data, pos); pos += 4
        if self.sub_step == 0 or self.sub_size % self.sub_step:
            raise LndError(f"bad sub grid {self.sub_step}/{self.sub_size}")
        count = (self.sub_size * self.sub_size) // (self.sub_step * self.sub_step)
        self.levels = struct.unpack_from(f"<{count}I", data, pos); pos += count * 4
        offsets_len, = _u32(data, pos); pos += 4
        self.triangle_offsets = struct.unpack_from(f"<{offsets_len}H", data, pos); pos += offsets_len * 2
        index_count, = _u32(data, pos); pos += 4
        self.indices = struct.unpack_from(f"<{index_count}H", data, pos); pos += index_count * 2
        vertex_count, = _u32(data, pos); pos += 4
        self.vertices = struct.unpack_from(f"<{vertex_count}I", data, pos); pos += vertex_count * 4
        self.size = pos - start

    def triangles(self):
        return len(self.indices) // 3

    def position(self, vertex):
        return (vertex & 0xFF, (vertex >> 8) & 0xFF)

    def height(self, vertex):
        return (vertex >> 16) & 0xFFFF

    def level_values(self):
        out = []
        for word in self.levels:
            out.append(word & 0xFFFF)
            out.append((word >> 16) & 0xFFFF)
        return out

    def problems(self):
        out = []
        levels = self.level_values()
        if self.tag != RECORD_TAG:
            out.append(f"version tag {self.tag:#010x} != {RECORD_TAG:#010x}")
        if levels and sorted(levels) != levels:
            out.append("level_table is not non-decreasing")
        if len(self.triangle_offsets) != (max(levels) if levels else 0):
            out.append(f"triangle_offsets len {len(self.triangle_offsets)} != max(level_table)")
        if len(self.indices) % 3:
            out.append(f"index count {len(self.indices)} not a multiple of 3")
        for i in self.indices:
            if i >= len(self.vertices):
                out.append(f"index {i} out of vertex range {len(self.vertices)}")
                break
        for off in self.triangle_offsets:
            if off % 3 or off > len(self.indices) - 3:
                out.append(f"triangle offset {off} not a valid index-buffer start")
                break
        if self.extent[0] != self.sub_size / 2 or self.extent[2] != self.sub_size / 2:
            out.append(f"extent x/z {self.extent[0]}/{self.extent[2]} != sub_size/2")
        return out


class Lnd:
    __slots__ = ("data", "name", "grid_step", "world_size", "field_8", "records",
                 "trailing", "record_count")

    def __init__(self, data, name=""):
        self.data = data
        self.name = name
        if len(data) < HEADER_SIZE:
            raise LndError(f"{name}: shorter than {HEADER_SIZE} byte header")
        self.grid_step, self.world_size, self.field_8 = struct.unpack_from("<3I", data, 0)
        if self.grid_step == 0 or self.world_size % self.grid_step:
            raise LndError(f"{name}: bad grid {self.grid_step}/{self.world_size}")
        per_side = self.world_size // self.grid_step
        expected = per_side * per_side
        self.records = []
        pos = HEADER_SIZE
        for _ in range(expected):
            if pos >= len(data):
                raise LndError(f"{name}: ran out of data after {len(self.records)} of {expected} records")
            record = Record(data, pos)
            self.records.append(record)
            pos += record.size
        self.trailing = len(data) - pos
        self.record_count = len(self.records)

    def problems(self):
        out = []
        if self.trailing:
            out.append(f"{self.trailing} bytes left after the last record")
        if self.record_count != (self.world_size // self.grid_step) ** 2:
            out.append(f"only {self.record_count} records parsed")
        for record in self.records:
            for problem in record.problems():
                out.append(f"record @{record.offset:#x}: {problem}")
                break
        return out

    def summary(self):
        return (f"{self.name or 'lnd'}: grid_step={self.grid_step} world_size={self.world_size} "
                f"field_8={self.field_8} records={self.record_count} "
                f"bytes={len(self.data)} trailing={self.trailing}")


def _u32(data, pos):
    if pos + 4 > len(data):
        raise LndError(f"read past end at {pos:#x}")
    return struct.unpack_from("<I", data, pos)


def cmd_info(args):
    lnd = _load(args.source)
    print(lnd.summary())
    bad = lnd.problems()
    print("structure " + ("OK" if not bad else f"{len(bad)} problem(s)"))
    for problem in bad[:10]:
        print("  -", problem)
    return 0 if not bad else 1


def cmd_record(args):
    lnd = _load(args.source)
    if not 0 <= args.index < len(lnd.records):
        raise LndError(f"record index out of range 0..{len(lnd.records) - 1}")
    record = lnd.records[args.index]
    print(f"record {args.index} @{record.offset:#x} size={record.size}")
    print(f"  tag            {record.tag:#010x} {'20.1' if record.tag == RECORD_TAG else '?'}")
    print(f"  centre         {record.centre}")
    print(f"  extent         {record.extent}")
    print(f"  sub_step/size  {record.sub_step}/{record.sub_size}")
    lows = record.level_values()
    print(f"  level_table    {len(record.levels)} words = {len(lows)} u16, range {min(lows)}..{max(lows)}")
    print(f"  tri_offsets    {len(record.triangle_offsets)} entries, first {record.triangle_offsets[:8]}")
    print(f"  indices        {len(record.indices)} ({record.triangles()} triangles)")
    print(f"  vertices       {len(record.vertices)}")
    for k, vertex in enumerate(record.vertices):
        x, z = record.position(vertex)
        print(f"    v{k:<3} x={x:<3} z={z:<3} height={record.height(vertex):#06x} raw={vertex:#010x}")
    problems = record.problems()
    print("  structure " + ("OK" if not problems else "PROBLEMS"))
    for problem in problems:
        print("    -", problem)
    return 0 if not problems else 1


def cmd_verify(args):
    failed = total = 0
    for source in args.sources:
        for name, blob in _iter_blobs(source):
            total += 1
            try:
                lnd = Lnd(blob, name)
                problems = lnd.problems()
            except (LndError, struct.error) as error:
                print(f"FAIL {name}: {error}")
                failed += 1
                continue
            if problems:
                failed += 1
                print(f"FAIL {name}")
                for problem in problems[:8]:
                    print(f"  - {problem}")
            else:
                print(f"OK   {lnd.summary()}")
    state = "PASS" if failed == 0 else "FAIL"
    print(f"{state}: {total - failed}/{total} .lnd files fully consumed")
    return 0 if failed == 0 else 1


def _load(source):
    try:
        return _load_inner(source)
    except struct.error as error:
        raise LndError(f"read past end of file ({error})") from error


def _load_inner(source):
    path = Path(source)
    if path.is_dir():
        matches = sorted(path.rglob("*.lnd"))
        if not matches:
            raise LndError(f"no .lnd under {path}")
        return Lnd(matches[0].read_bytes(), str(matches[0]))
    if path.suffix.lower() in (".ark", ".viv"):
        for name, blob in _iter_blobs(path):
            return Lnd(blob, name)
        raise LndError(f"{source}: no .lnd entry")
    return Lnd(path.read_bytes(), str(path))


def _iter_blobs(path):
    path = Path(path)
    if path.is_file() and path.suffix.lower() == ".lnd":
        yield path.name, path.read_bytes()
        return
    if path.is_dir():
        for entry in sorted(path.rglob("*.lnd")):
            yield entry.name, entry.read_bytes()
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if path.suffix.lower() == ".ark":
        from ark import Ark
        archive = Ark(path)
        for entry in archive.entries:
            if entry.name.lower().endswith(".lnd"):
                yield entry.name, archive.read(entry)
    elif path.suffix.lower() == ".viv":
        from viv import Big4
        archive = Big4(path)
        for entry in archive.entries:
            if entry.name.lower().endswith(".lnd"):
                yield entry.name, archive.data[entry.offset:entry.end]
    else:
        raise LndError(f"{path}: not a .lnd file, .ark or .viv archive")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    info = sub.add_parser("info", help="header and structure check")
    info.add_argument("source")
    info.set_defaults(func=cmd_info)
    record = sub.add_parser("record", help="dump one patch record")
    record.add_argument("source")
    record.add_argument("--index", type=int, default=0)
    record.set_defaults(func=cmd_record)
    verify = sub.add_parser("verify", help="walk files/archives and prove exact consumption")
    verify.add_argument("sources", nargs="+")
    verify.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
