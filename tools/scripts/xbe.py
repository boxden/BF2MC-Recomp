#!/usr/bin/env python3
"""XBE (Xbox executable) parser for BF2MC-Recomp.

Read-only: never writes into game/. All output goes to stdout or a file
chosen by the caller.

Header layout (XbeImageHeader::read in ghidra-xbe): magic "XBEH" (4 bytes),
then the 256-byte digital signature at file offset 0x04, then the documented
header fields starting at 0x104. Absolute virtual addresses are unshifted
(certificate at VA 0x10184 resolves to file 0x184, section table at VA 0x10370
resolves to file 0x370). Entry point and kernel-thunk table are XOR-obfuscated
and decoded according to the build type (retail/debug/sega).
"""

import argparse
import hashlib
import json
import os
import struct
import sys

ENTRY_KEYS = {
    # (name, decode_key, kernel_thunk_xor_key); see ghidra-xbe XbeLoader.java:481-498
    "retail": (0xA8FC57AB, 0x5B6D40B6),
    "debug": (0x94859D4B, 0xEFB1F152),
    "sega": (0x40B5C16E, 0x2290059D),
}

SECTION_FLAGS = {
    0x00000001: "WRITABLE",
    0x00000002: "PRELOAD",
    0x00000004: "EXECUTABLE",
    0x00000008: "INSERTABLE_FILE",
    0x00000010: "HEAD_PAGE_READ_ONLY",
    0x00000020: "TAIL_PAGE_READ_ONLY",
}


class Xbe:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        if self.data[:4] != b"XBEH":
            raise ValueError(f"{path}: not an XBE (magic={self.data[:4]!r})")

        # XBE header: magic(4) + signature[256] at 0x04, first field at 0x104.
        self.signature = self.data[0x04:0x104]
        self.hdr = 0x104
        if not self._valid(self.hdr):
            raise ValueError(f"{path}: cannot locate header fields")

        h = self.hdr
        self.base = self.u32(h + 0x000)
        self.size_headers = self.u32(h + 0x004)
        self.size_image = self.u32(h + 0x008)
        self.size_image_header = self.u32(h + 0x00C)
        self.timestamp = self.u32(h + 0x010)
        self.cert_va = self.u32(h + 0x014)
        self.num_sections = self.u32(h + 0x018)
        self.sections_va = self.u32(h + 0x01C)
        self.init_flags = self.u32(h + 0x020)
        self.entry_raw = self.u32(h + 0x024)
        self.tls_va = self.u32(h + 0x028)
        self.stack_commit = self.u32(h + 0x02C)
        self.heap_reserve = self.u32(h + 0x030)
        self.heap_commit = self.u32(h + 0x034)
        self.pe_base = self.u32(h + 0x038)
        self.pe_size = self.u32(h + 0x03C)
        self.pe_checksum = self.u32(h + 0x040)
        self.pe_timestamp = self.u32(h + 0x044)
        self.debug_path_va = self.u32(h + 0x048)
        self.debug_filename_va = self.u32(h + 0x04C)
        self.debug_unicode_va = self.u32(h + 0x050)
        self.kernel_thunk_raw = self.u32(h + 0x054)
        self.imports_va = self.u32(h + 0x058)
        self.num_libs = self.u32(h + 0x05C)
        self.libs_va = self.u32(h + 0x060)
        self.kernel_lib_va = self.u32(h + 0x064)
        self.xapi_lib_va = self.u32(h + 0x068)
        self.logo_va = self.u32(h + 0x06C)
        self.logo_size = self.u32(h + 0x070)

        # Entry point and kernel thunk table are XOR-obfuscated per build type.
        self.build_type, (entry_key, thunk_key) = self._detect_build()
        self.entry = self.entry_raw ^ entry_key
        self.kernel_thunk_va = self.kernel_thunk_raw ^ thunk_key
        if not (self.base <= self.entry < self.base + self.size_image):
            raise ValueError(f"{path}: decoded entry {self.entry:#x} outside image")

        self.sections = []
        off = self.va_to_off(self.sections_va)
        for i in range(self.num_sections):
            o = off + i * 0x38
            flags, va, vsize, faddr, fsize, name_va = struct.unpack_from("<IIIIII", self.data, o)
            self.sections.append({
                "index": i,
                "name": self.read_cstr(name_va),
                "flags": flags,
                "va": va,
                "vsize": vsize,
                "file_offset": faddr,
                "file_size": fsize,
                "name_va": name_va,
            })
        self.sections.sort(key=lambda s: s["va"])

        self.cert = self._parse_cert()
        self.libs = self._parse_libs()

    # -- helpers -------------------------------------------------------
    def _detect_build(self):
        """Return (build_type, (entry_key, thunk_key)).

        The entry point is stored XOR-encoded with a build-specific key, so the
        key is identified by checking which decode lands inside the image.
        """
        for name in ("retail", "debug"):
            entry = self.entry_raw ^ ENTRY_KEYS[name][0]
            if self.base <= entry < self.base + self.size_image:
                return name, ENTRY_KEYS[name]
        if (self.entry_raw & 0xF0000000) == 0x40000000:
            return "sega", ENTRY_KEYS["sega"]
        raise ValueError(f"{self.path}: cannot decode entry point 0x{self.entry_raw:08x}")

    def _valid(self, h):
        if h + 0x78 > len(self.data):
            return False
        base = self.u32(h + 0x000)
        size_hdr = self.u32(h + 0x004)
        size_img = self.u32(h + 0x008)
        nsec = self.u32(h + 0x018)
        sec_va = self.u32(h + 0x01C)
        return (base == 0x10000 and 0 < size_hdr <= 0x10000
                and base < size_img < 0x4000000
                and 0 < nsec <= 32
                and base <= sec_va < base + size_hdr)

    def u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    def va_to_off(self, va):
        # Only .text is loaded at base + file offset; every other section has its
        # own file_offset (e.g. .rdata: VA 0x3c7f80 <- 0x3b6000).
        s = self.section_for_va(va)
        if s is not None:
            rel = va - s["va"]
            if rel < s["file_size"]:
                return s["file_offset"] + rel
            raise ValueError(f"VA {va:#x} is in the zero-filled tail of {s['name']}")
        off = va - self.base
        if not (0 <= off < len(self.data)):
            raise ValueError(f"VA {va:#x} outside file")
        return off

    def read_cstr(self, va, limit=256):
        if va == 0:
            return ""
        try:
            off = self.va_to_off(va)
        except ValueError:
            return f"<bad va {va:#x}>"
        end = self.data.find(b"\x00", off, off + limit)
        if end < 0:
            end = off + limit
        return self.data[off:end].decode("latin1", "replace")

    def read_utf16(self, va, limit=256):
        if va == 0:
            return ""
        try:
            off = self.va_to_off(va)
        except ValueError:
            return f"<bad va {va:#x}>"
        end = off
        while end + 1 < len(self.data) and end - off < limit and self.data[end:end + 2] != b"\x00\x00":
            end += 2
        return self.data[off:end].decode("utf-16le", "replace")

    def section_for_va(self, va):
        for s in self.sections:
            if s["va"] <= va < s["va"] + s["vsize"]:
                return s
        return None

    def _parse_cert(self):
        if not self.cert_va:
            return {}
        off = self.va_to_off(self.cert_va)
        size, ts, title_id = struct.unpack_from("<III", self.data, off)
        name = self.data[off + 0x0C:off + 0x0C + 0x28 * 2].decode("utf-16le", "replace").split("\x00")[0]
        alt_ids = struct.unpack_from("<16I", self.data, off + 0x5C)
        allowed_media, region, ratings = struct.unpack_from("<III", self.data, off + 0x9C)
        disk, version = struct.unpack_from("<II", self.data, off + 0xA8)
        lan_key = self.data[off + 0xB0:off + 0xC0]
        sig_type = self.u32(off + 0xC0)
        return {
            "size": size,
            "timestamp": ts,
            "title_id": title_id,
            "title_name": name,
            "alternate_title_ids": [x for x in alt_ids if x],
            "allowed_media_types": allowed_media,
            "game_region": region,
            "game_ratings": ratings,
            "disk_number": disk,
            "version": version,
            "lan_key": lan_key.hex(),
            "signature_type": sig_type,
        }

    def _parse_libs(self):
        libs = []
        if not self.libs_va or self.num_libs > 64:
            return libs
        off = self.va_to_off(self.libs_va)
        for i in range(self.num_libs):
            o = off + i * 0x10
            raw = self.data[o:o + 8]
            name = raw.rstrip(b"\x00").decode("latin1", "replace")
            major, minor, build, flags = struct.unpack_from("<HHHH", self.data, o + 8)
            libs.append({
                "name": name,
                "version": f"{major}.{minor}.{build}",
                "major": major, "minor": minor, "build": build,
                "flags": flags,
            })
        return libs

    def kernel_thunks(self, limit=4096):
        """Decode the kernel thunk table (EV-0013).

        Each 4-byte entry is 0x80000000 | ordinal into xboxkrnl's export table;
        the list is terminated by a zero entry (see ghidra-xbe XbeLoader.java:611-643).
        """
        out = []
        va = self.kernel_thunk_va
        for i in range(limit):
            v = struct.unpack_from("<I", self.read_va(va + 4 * i, 4))[0]
            if v == 0:
                break
            out.append({"index": i, "table_va": va + 4 * i, "value": v,
                        "ordinal": v & 0x7FFFFFFF})
        return out

    def memory_map(self):
        out = []
        for s in self.sections:
            out.append((s["va"], s["va"] + s["vsize"], s["name"]))
        return out

    def read_va(self, va, size):
        s = self.section_for_va(va)
        if s is None:
            raise ValueError(f"VA {va:#x} not in any section")
        rel = va - s["va"]
        off = s["file_offset"] + rel
        return self.data[off:off + size]

    def strings(self, min_len=4, sections=None, encoding="both"):
        """Yield (va, string) for printable ASCII and UTF-16LE runs."""
        for s in self.sections:
            if sections and s["name"] not in sections:
                continue
            blob = self.data[s["file_offset"]:s["file_offset"] + s["file_size"]]
            if encoding in ("both", "ascii"):
                va = s["va"]
                start = None
                for i, b in enumerate(blob):
                    printable = 0x20 <= b < 0x7F
                    if printable:
                        if start is None:
                            start = i
                    else:
                        if start is not None and i - start >= min_len:
                            yield va + start, blob[start:i].decode("latin1")
                        start = None
                if start is not None and len(blob) - start >= min_len:
                    yield va + start, blob[start:].decode("latin1")
            if encoding in ("both", "utf16"):
                va = s["va"]
                i = 0
                n = len(blob)
                while i + 1 < n:
                    # crude UTF-16LE run: ascii low byte, zero high byte
                    j = i
                    chars = []
                    while j + 1 < n and 0x20 <= blob[j] < 0x7F and blob[j + 1] == 0:
                        chars.append(chr(blob[j]))
                        j += 2
                    if len(chars) >= min_len:
                        yield va + i, "".join(chars)
                        i = j
                    else:
                        i += 1


def cmd_info(xbe):
    print(f"file              {xbe.path}")
    print(f"header_fields_at  0x{xbe.hdr:x}")
    print(f"build_type        {xbe.build_type}")
    print(f"signature_sha256  {hashlib.sha256(xbe.signature).hexdigest()}")
    print(f"base_address      0x{xbe.base:08x}")
    print(f"size_of_headers   0x{xbe.size_headers:x}")
    print(f"size_of_image     0x{xbe.size_image:x}")
    print(f"size_image_header 0x{xbe.size_image_header:x}")
    print(f"timestamp         0x{xbe.timestamp:08x}")
    print(f"init_flags        0x{xbe.init_flags:08x}")
    print(f"entry_raw         0x{xbe.entry_raw:08x}")
    print(f"entry_point       0x{xbe.entry:08x}  ({xbe.section_for_va(xbe.entry)['name'] if xbe.section_for_va(xbe.entry) else '?'})")
    print(f"tls_directory     0x{xbe.tls_va:08x}")
    print(f"kernel_thunks     0x{xbe.kernel_thunk_va:08x}")
    print(f"imports_dir       0x{xbe.imports_va:08x}")
    print(f"pe_base           0x{xbe.pe_base:08x}")
    print(f"pe_size           0x{xbe.pe_size:x}")
    print(f"debug_path        {xbe.read_cstr(xbe.debug_path_va)}")
    print(f"debug_filename    {xbe.read_cstr(xbe.debug_filename_va)}")
    print(f"debug_unicode     {xbe.read_utf16(xbe.debug_unicode_va)}")


def cmd_cert(xbe):
    for k, v in xbe.cert.items():
        if isinstance(v, int):
            print(f"{k:22s} 0x{v:08x}")
        else:
            print(f"{k:22s} {v}")


def cmd_sections(xbe):
    print(f"{'idx':>3} {'name':<12} {'virtual':>10} {'vsize':>10} {'file':>9} {'fsize':>9}  flags")
    for s in xbe.sections:
        fl = []
        for bit, name in SECTION_FLAGS.items():
            if s["flags"] & bit:
                fl.append(name)
        print(f"{s['index']:>3} {s['name']:<12} 0x{s['va']:08x} 0x{s['vsize']:08x} "
              f"0x{s['file_offset']:07x} 0x{s['file_size']:07x}  0x{s['flags']:08x} {'|'.join(fl)}")


def cmd_libs(xbe):
    print(f"{'idx':>3} {'name':<10} {'version':<12} flags")
    for i, l in enumerate(xbe.libs):
        print(f"{i:>3} {l['name']:<10} {l['version']:<12} 0x{l['flags']:04x}")


def cmd_thunks(xbe):
    thunks = xbe.kernel_thunks()
    print(f"# kernel thunk table at 0x{xbe.kernel_thunk_va:08x}, {len(thunks)} entries")
    print(f"{'idx':>3} {'table_va':>10} {'value':>10} {'ordinal':>7}")
    for t in thunks:
        print(f"{t['index']:>3} 0x{t['table_va']:08x} 0x{t['value']:08x} {t['ordinal']:>7}")


def cmd_dump(xbe, va, size):
    s = xbe.section_for_va(va)
    if s is None:
        raise SystemExit(f"VA {va:#x} is not inside a section")
    blob = xbe.read_va(va, size)
    for i in range(0, len(blob), 16):
        chunk = blob[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{va + i:08x}  {hx:<47}  {asc}")


def cmd_strings(xbe, args):
    secs = args.section.split(",") if args.section else None
    count = 0
    for va, s in xbe.strings(args.min_len, secs):
        print(f"{va:08x}  {s}")
        count += 1
        if args.limit and count >= args.limit:
            break


def cmd_flat(xbe, out):
    """Write a flat load image: file offset 0 == VA base_address."""
    img = bytearray(xbe.size_image)
    hdr = min(xbe.size_headers, len(xbe.data), len(img))
    img[0:hdr] = xbe.data[0:hdr]
    for s in xbe.sections:
        off = s["va"] - xbe.base
        n = min(s["file_size"], len(img) - off)
        if n > 0:
            img[off:off + n] = xbe.data[s["file_offset"]:s["file_offset"] + n]
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, exist_ok=True)
    with open(out, "wb") as f:
        f.write(img)
    print(f"wrote {out}: {len(img)} bytes, base 0x{xbe.base:08x}, entry 0x{xbe.entry:08x}")


def cmd_json(xbe):
    print(json.dumps({
        "path": xbe.path,
        "header_field_offset": xbe.hdr,
        "build_type": xbe.build_type,
        "signature_sha256": hashlib.sha256(xbe.signature).hexdigest(),
        "base_address": xbe.base,
        "size_of_headers": xbe.size_headers,
        "size_of_image": xbe.size_image,
        "entry_point": xbe.entry,
        "entry_raw": xbe.entry_raw,
        "kernel_thunk_va": xbe.kernel_thunk_va,
        "certificate": xbe.cert,
        "sections": xbe.sections,
        "libraries": xbe.libs,
    }, indent=2))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("xbe")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    sub.add_parser("cert")
    sub.add_parser("sections")
    sub.add_parser("libs")
    sub.add_parser("json")
    sub.add_parser("thunks")
    d = sub.add_parser("dump")
    d.add_argument("va", type=lambda x: int(x, 0))
    d.add_argument("size", type=lambda x: int(x, 0))
    s = sub.add_parser("strings")
    s.add_argument("--min-len", type=int, default=6)
    s.add_argument("--section")
    s.add_argument("--limit", type=int, default=0)
    fl = sub.add_parser("flat")
    fl.add_argument("out")
    args = ap.parse_args()

    xbe = Xbe(args.xbe)
    {
        "info": lambda: cmd_info(xbe),
        "cert": lambda: cmd_cert(xbe),
        "sections": lambda: cmd_sections(xbe),
        "libs": lambda: cmd_libs(xbe),
        "json": lambda: cmd_json(xbe),
        "thunks": lambda: cmd_thunks(xbe),
        "flat": lambda: cmd_flat(xbe, args.out),
        "dump": lambda: cmd_dump(xbe, args.va, args.size),
        "strings": lambda: cmd_strings(xbe, args),
    }[args.cmd]()


if __name__ == "__main__":
    sys.exit(main())
