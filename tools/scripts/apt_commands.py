#!/usr/bin/env python3
r"""Dump the APT/console-command table registered by the front-end init function.

The registrar (Ghidra `FUN_0035b490`, VA 0x0035B490, 12 410 bytes) emits one
block per command:

    push  imm32            ; command-name string VA
    push  imm32            ; signature string VA ("bt,s,s", "bf,s", "h,i,i", ...)
    mov   [rec+0x00], imm32; handler VA
    mov   [rec+0x04], imm32; signature string VA
    call  registrar        ; conAddCommand-style registration

Evidence: hexdump at 0x0035CFD0..0x0035D000 of Default.xbe .text (see
source_code/02_ghidra/decomp/apt_sp.c and EV-0049 for `activateAptScreen`).

Usage:
    python tools/scripts/apt_commands.py game/Default.xbe \
        --start 0x35b490 --size 12410 [--grep apt] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import xbe as xbe_mod  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_32  # noqa: E402

NAME_RE = re.compile(rb"^[\x20-\x7e]{1,64}$")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.,]{1,47}")
SIG_RE = re.compile(r"[bfhiseoBtI,. ]{1,32}")
MOV_ABS = re.compile(
    r"(?P<size>dword|byte|word) ptr \[0x(?P<disp>[0-9a-f]+)(?: \+ (?P<base>0x[0-9a-f]+))?\],"
    r" 0x(?P<imm>[0-9a-f]+)")


def read_str(x, va: int) -> str | None:
    """ASCII or UTF-16LE string at a VA, else None."""
    try:
        raw = x.read_va(va, 80)
    except Exception:
        return None
    s = x.read_cstr(va)
    if s and NAME_RE.match(s.encode("latin-1", "replace")):
        return s
    for step, enc in ((2, "utf-16-le"),):
        try:
            end = 0
            while end + 1 < len(raw) and raw[end] != 0:
                end += step
            text = raw[:end].decode(enc)
            if text and all(0x20 <= ord(c) < 0x7F for c in text):
                return text
        except Exception:
            pass
    return None


def collect(x, start: int, size: int) -> list[dict]:
    """Decode the static command records written by the front-end init function.

    `FUN_0035b490` initialises one 12-byte record per command in the array that
    starts at 0x00427058: slot +0 = handler VA, +4 = signature string VA, +8 =
    extra string VA; the command name is pushed as `char*` before the stores.
    Measured anchors: activateAptScreen handler 0x000B78E0 at 0x00427688 with
    signature "bt,s,s" at 0x0042768C, missionsuccess handler 0x000B7890 at
    0x004276A0 — both are 0x0C-aligned slots of this array.
    """
    code = x.read_va(start, size)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    array_base, stride = 0x00427058, 0x0C
    rows: dict[int, dict] = {}
    last_ident: str | None = None
    for ins in md.disasm(code, start):
        ops = ins.op_str
        if ins.mnemonic == "push":
            m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops)
            if m:
                text = read_str(x, int(m.group(1), 16))
                if text and IDENT_RE.fullmatch(text):
                    last_ident = text
            continue
        if ins.mnemonic != "mov":
            continue
        mov = MOV_ABS.fullmatch(ops)
        if not mov or mov.group("base") is not None:
            continue
        dst = int(mov.group("disp"), 16)
        if not (array_base <= dst < array_base + stride * 400):
            continue
        index, field = divmod(dst - array_base, stride)
        rec = rows.setdefault(index, {"record": dst - field, "name": None, "fields": {}})
        rec["fields"][field] = int(mov.group("imm"), 16)
        if field == 0:
            rec["name"], last_ident = last_ident, None
    out = []
    for index in sorted(rows):
        rec = rows[index]
        f = rec["fields"]
        sig_va = f.get(0x04)
        out.append({
            "record": f"0x{rec['record']:08x}",
            "name": rec["name"],
            "signature": read_str(x, sig_va) if sig_va else None,
            "handler": f"0x{f[0x00]:08x}" if 0x00 in f else None,
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("xbe")
    ap.add_argument("--start", default="0x35b490")
    ap.add_argument("--size", type=lambda s: int(s, 0), default=12410)
    ap.add_argument("--grep", default=None, help="case-insensitive filter on name/signature")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()

    x = xbe_mod.Xbe(a.xbe)
    recs = collect(x, int(a.start, 0), a.size)
    if a.grep:
        pat = a.grep.lower()
        recs = [r for r in recs if pat in (r["name"] or "").lower()
                or pat in (r["signature"] or "").lower()
                or pat in (r["handler"] or "").lower()]
    for r in recs:
        print(f"{r['record']}  handler={r['handler']}  sig={r['signature']!r:12}  {r['name']}")
    print(f"\n{len(recs)} commands", file=sys.stderr)
    if a.json:
        Path(a.json).write_text(json.dumps(recs, ensure_ascii=False, indent=1),
                                encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
