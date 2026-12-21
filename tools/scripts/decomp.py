#!/usr/bin/env python3
"""Decompilation half of the recomp cycle (EV-0245).

Runs Kuna over the flat raw image and stores, per guest function, a self-contained
blob in source_code/07_kuna/decomp/:

    <name>.c         Kuna decompilation
    <name>.asm.txt   Kuna disassembly of the function's code ranges
    <name>.meta.txt  name/entry/size/sha256 + the exact machine bytes

Kuna's `decompile-all --json` reports the exact code ranges of each body
(`ranges[]`, end-exclusive). `size` is the span from the entry to the end of the
last range; `size_addresses` is the sum of the ranges and `contiguous` is 1 when
a single range covers the whole span. The listing is the linear disassembly of
those ranges only, so inter-range alignment padding stays out.

The meta bytes are the ground truth: the C++ reconstruction embeds the same
array and asserts its CRC-32 at compile time, and `recomp.py check` compares it
with game/Default.xbe byte for byte.

The legacy Ghidra archive in source_code/02_ghidra/decomp/ is read-only
evidence; consumers look in source_code/07_kuna/decomp/ first and fall back to
it when a Va has not been fetched with Kuna yet.

Usage:
  python tools/scripts/decomp.py fetch 0x107530 0xfd850
  python tools/scripts/decomp.py fetch 0x107530 --out build/blobs
  python tools/scripts/decomp.py list
  python tools/scripts/decomp.py show 0x107530
"""

import argparse
import concurrent.futures
import csv
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

from kuna_decomp import (KUNA_DIR, disasm_args, ensure_raw, image_info,
                         raw_args, run_kuna)

ROOT = Path(__file__).resolve().parents[2]
DECOMP_DIR = ROOT / "source_code" / "07_kuna" / "decomp"
LEGACY_DECOMP_DIR = ROOT / "source_code" / "02_ghidra" / "decomp"
FUNCS_CSV = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "functions_sp.csv"


def blob_dir(out: str | None) -> Path:
    return Path(out) if out else DECOMP_DIR


def read_meta(path: Path) -> dict:
    meta = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k] = v
    return meta


def iter_blobs(directory: Path):
    for meta_path in sorted(directory.glob("*.meta.txt")):
        yield meta_path, read_meta(meta_path)


def _fallback_sizes() -> dict[int, int]:
    sizes: dict[int, int] = {}
    if not FUNCS_CSV.exists():
        return sizes
    with FUNCS_CSV.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            addr = row.get("addr", "")
            if addr.startswith("0x") and row.get("size_bytes"):
                sizes[int(addr, 0)] = int(row["size_bytes"])
    return sizes


def _decompile(addrs: list[int]) -> dict[int, dict]:
    addrs_file = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         dir=str(KUNA_DIR)) as fh:
            addrs_file = Path(fh.name)
            for va in addrs:
                fh.write(f"0x{va:08x}\n")
        args = ["decompile-all"] + raw_args() + ["--addr", f"@{addrs_file}", "--json"]
        proc = run_kuna(args)
    finally:
        if addrs_file is not None:
            addrs_file.unlink(missing_ok=True)
    if not proc.stdout.strip():
        raise RuntimeError((proc.stderr or "kuna emitted no output")[-2000:])
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"kuna did not emit JSON: {exc}\n{proc.stderr[-1500:]}") from exc
    return {int(fn["address"]): fn for fn in data.get("functions", [])
            if "address" in fn}


def _disassemble_range(start: int, end: int) -> list[dict]:
    args = ["disassemble"] + disasm_args() + [f"0x{start:x}-0x{end:x}", "--json"]
    proc = run_kuna(args)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"kuna disassemble 0x{start:x}-0x{end:x} failed: "
                           f"{proc.stderr[-1000:]}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"kuna disassemble did not emit JSON: {exc}") from exc
    return data.get("instructions", [])


def _format_text(text: str) -> str:
    """Match the repository's listing spelling (Ghidra-era blobs) exactly.

    Kuna emits SSE operands as `XMM0, dword ptr [...]` and prints branch and absolute
    memory targets without zero padding; the committed listings use `XMM0,dword
    ptr [...]` and eight-digit targets. The transform is formatting only.
    """
    text = re.sub(r",\s+", ",", text.strip())
    m = re.match(r"^(\S+)\s*(.*)$", text)
    if not m:
        return text
    mnemonic, operands = m.group(1), m.group(2)
    operands = re.sub(r"\[0x([0-9a-fA-F]+)\]",
                      lambda hit: f"[0x{hit.group(1).zfill(8)}]", operands)
    if mnemonic in ("CALL", "JMP") or mnemonic.startswith(("J", "LOOP")):
        operands = re.sub(r"^0x([0-9a-fA-F]+)",
                          lambda hit: f"0x{hit.group(1).zfill(8)}", operands)
    return f"{mnemonic} {operands}".strip()


def _write_blob(out: Path, va: int, fn: dict | None, raw: bytes, base: int,
                fallback_sizes: dict[int, int]) -> tuple[Path, dict]:
    name = f"FUN_{va:08x}"
    err = (fn or {}).get("error")
    code = (fn or {}).get("code")
    ranges = []
    for r in (fn or {}).get("ranges") or []:
        start = int(r["start"], 0) if isinstance(r["start"], str) else int(r["start"])
        end = int(r["end"], 0) if isinstance(r["end"], str) else int(r["end"])
        if end > start:
            ranges.append((start, end))
    if ranges:
        ranges.sort()
        merged = []
        for start, end in ranges:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        ranges = merged
    else:
        size_bytes = fallback_sizes.get(va)
        if not size_bytes:
            raise RuntimeError(f"kuna returned no ranges for 0x{va:08x}")
        ranges = [(va, va + size_bytes)]

    lo = min(va, ranges[0][0])
    hi = max(end for _start, end in ranges)
    span = hi - lo
    size_addresses = sum(end - start for start, end in ranges)
    contiguous = 1 if len(ranges) == 1 and span == size_addresses else 0
    data = raw[lo - base:hi - base]
    if len(data) != span:
        raise RuntimeError(f"raw image too short for 0x{va:08x} ({len(data)} != {span})")

    # Disassemble each range separately and keep only its instructions; inter-range
    # padding is not code and never enters the listing.
    instructions: list[dict] = []
    for start, end in ranges:
        instructions.extend(_disassemble_range(start, end))
    asm_lines = [f"; {name} @ 0x{va:08x} size={span}"]
    for insn in sorted(instructions, key=lambda item: int(item["address"])):
        addr = int(insn["address"])
        encoded = str(insn.get("bytes", "")).lower()
        text = str(insn.get("text") or
                   f"{insn.get('mnemonic', '')} {insn.get('operands', '')}".strip())
        asm_lines.append(f"{addr:08x}  {encoded:<32} {_format_text(text)}")

    header = f"// ===== {name} @ {va:08x} size={span} ====="
    if code and not err:
        c_text = header + "\n" + code.rstrip() + "\n"
    else:
        reason = err or "no decompiled output"
        c_text = header + f"\n// decompile failed: {reason}\n"

    meta_lines = [
        f"name={name}",
        f"entry=0x{va:08x}",
        f"size={span}",
        f"size_addresses={size_addresses}",
        f"contiguous={contiguous}",
        f"sha256={hashlib.sha256(data).hexdigest()}",
        f"bytes={' '.join(f'{b:02x}' for b in data)}",
    ]
    out.mkdir(parents=True, exist_ok=True)
    meta_path = out / f"{name}.meta.txt"
    # The committed blob format: listing in CRLF without a trailing newline,
    # meta in LF with one — the exact bytes the legacy archive uses.
    (out / f"{name}.asm.txt").write_bytes(asm_lines[0].encode("utf-8") + b"\n" +
                                         b"\r\n".join(line.encode("utf-8")
                                                       for line in asm_lines[1:]) + b"\r\n")
    (out / f"{name}.c").write_bytes(c_text.encode("utf-8"))
    meta_path.write_bytes(("\n".join(meta_lines) + "\n").encode("utf-8"))
    return meta_path, read_meta(meta_path)


def cmd_fetch(args) -> int:
    out = blob_dir(args.out)
    addrs: list[int] = []
    for value in args.addr:
        va = int(value, 0)
        if va not in addrs:
            addrs.append(va)
    ensure_raw()
    base, _entry, _span = image_info()
    raw = (KUNA_DIR / "Default.xbe.raw").read_bytes()
    try:
        records = _decompile(addrs)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    fallback_sizes = {}
    failures = 0
    for va in addrs:
        fn = records.get(va)
        if fn is None:
            fallback_sizes = fallback_sizes or _fallback_sizes()
        try:
            meta_path, meta = _write_blob(out, va, fn, raw, base, fallback_sizes)
        except (RuntimeError, OSError) as exc:
            print(f"FAIL 0x{va:08x}: {exc}", file=sys.stderr)
            failures += 1
            continue
        print(f"{meta_path.name[:-len('.meta.txt')]:<28} va={meta['entry']} "
              f"size={meta['size']:>5} sha256={meta['sha256'][:16]}…")
    return 1 if failures else 0


def cmd_list(args) -> int:
    out = blob_dir(args.out)
    rows = list(iter_blobs(out))
    if not rows:
        print(f"no blobs in {out}")
        return 0
    print(f"{'name':<32} {'va':>10} {'size':>6}  sha256")
    for meta_path, meta in rows:
        name = meta_path.name.replace(".meta.txt", "")
        print(f"{name:<32} {meta['entry']:>10} {meta['size']:>6}  {meta['sha256'][:32]}…")
    print(f"\n{len(rows)} blob(s) in {out}")
    return 0


def cmd_show(args) -> int:
    va = int(args.addr, 0)
    out = blob_dir(args.out)
    for meta_path, meta in iter_blobs(out):
        if int(meta["entry"], 0) == va:
            name = meta_path.name.replace(".meta.txt", "")
            for suffix in (".meta.txt", ".asm.txt", ".c"):
                p = out / f"{name}{suffix}"
                print(f"----- {p} -----")
                print(p.read_text(encoding="utf-8"))
            return 0
    print(f"no blob for {va:#x}; run `decomp.py fetch {va:#x}`", file=sys.stderr)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("fetch", help="decompile addresses into blobs")
    f.add_argument("addr", nargs="+")
    f.add_argument("--out", help="output directory (default source_code/07_kuna/decomp)")
    f.set_defaults(func=cmd_fetch)

    l = sub.add_parser("list", help="list cached blobs")
    l.add_argument("--out")
    l.set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="print a cached blob")
    s.add_argument("addr")
    s.add_argument("--out")
    s.set_defaults(func=cmd_show)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
