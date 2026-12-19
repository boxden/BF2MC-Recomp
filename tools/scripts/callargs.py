#!/usr/bin/env python3
"""Report the stack arguments every caller passes to a guest function.

Ghidra's xref tables (`ghidra_raw/calls_sp.csv`, `functions_sp.csv`) give the
authoritative call sites and caller entry points; a raw `E8` byte scan does not
(any `E8` inside a longer instruction or in data looks like a call). Each caller
is decoded linearly from its own entry, so instruction boundaries are correct,
and the instructions emitted since the last stack reset (`add esp,imm`, `pop`,
`mov esp,..`, `leave`, another `call`/`jmp`) are what the callee receives as
stack arguments: `push` for cdecl/stdcall arguments, `mov [esp+N],reg` for the
argument slots after a `sub esp,imm`.

Read-only: never writes into the image.

Usage:
  python tools/scripts/callargs.py game/Default.xbe 0x000569a0
  python tools/scripts/callargs.py game/Default.xbe 0x0017a650 --window 6
  python tools/scripts/callargs.py game/Default.xbe 0x000144fc --window 4
"""
import argparse
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from xbe import Xbe  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except ImportError:  # pragma: no cover
    Cs = None

GHIDRA = ROOT / "source_code" / "02_ghidra" / "ghidra_raw"

RESET = re.compile(r"^(add\s+esp,|pop\s|mov\s+esp,|leave\b|ret\b|call\b|jmp\b)")
PUSH = re.compile(r"^push\b")
STORE_ESP = re.compile(r"^mov\s+dword ptr \[esp(?: \+ 0x[0-9a-f]+)?\],")
# The frame prologue of a caller is not an argument: `push ebp`/`push esi`/`push edi` and
# `sub esp,locals` before the first non-setup instruction.
SETUP = re.compile(r"^(push\s|mov\s+ebp,|sub\s+esp,|and\s+esp,|mov\s+esp,)")


def read_csv(name, ncols):
    path = GHIDRA / name
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as fh:
        return [row for row in csv.reader(fh) if len(row) >= ncols]


def load_functions():
    """VA -> (name, size) from functions_sp.csv."""
    out = {}
    for row in read_csv("functions_sp.csv", 4):
        try:
            out[int(row[0], 16)] = (row[1], int(row[2]))
        except ValueError:
            continue
    return out


def load_call_sites(target):
    """Call sites whose callee is `target` (caller, name, section, site, callee, ...)."""
    sites = set()
    for row in read_csv("calls_sp.csv", 6):
        try:
            if int(row[4], 16) == target:
                sites.add((int(row[3], 16), int(row[0], 16), row[1]))
        except ValueError:
            continue
    return sorted(sites)


def text(ins):
    return f"{ins.mnemonic} {ins.op_str}".strip()


def pre_call_window(insns, site):
    """Instructions since the last stack reset — the region arguments are built in."""
    window = []
    for ins in insns:
        if ins.address == site:
            break
        t = text(ins)
        if RESET.match(t):
            window = []
        else:
            window.append(ins)
    return window


BRANCH = re.compile(r"^(j[a-z]+|call|ret|loop)\b")
SETUP = re.compile(r"^(push\s|pop\s|mov\s+ebp,|sub\s+esp,|and\s+esp,|mov\s+esp,)")


def stack_args(insns, site):
    """Bytes pushed above the frame baseline at `site`, or None if the model drifts.

    The baseline is the depth after the prologue's last stack instruction, i.e.
    before the first branch: `push ebp` + `sub esp,locals` are the frame, not
    arguments. Everything above it at the call is what the callee receives.
    """
    depth = 0
    baseline = None
    for ins in insns:
        t = text(ins)
        if ins.address == site:
            return (depth - baseline) if baseline is not None else None
        if baseline is None and BRANCH.match(t):
            baseline = depth
        if t.startswith("push "):
            depth += 4
        elif t.startswith("pop "):
            depth -= 4
        elif t.startswith("sub esp, "):
            try:
                depth += int(t.split(", ")[1], 0)
            except ValueError:
                return None
        elif t.startswith("add esp, "):
            try:
                depth -= int(t.split(", ")[1], 0)
            except ValueError:
                return None
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("xbe")
    ap.add_argument("target", help="guest VA of the callee (0x...)")
    ap.add_argument("--window", type=int, default=8, help="max instructions shown per site")
    ap.add_argument("--limit", type=int, default=0, help="only the first N sites")
    args = ap.parse_args(argv)

    if Cs is None:
        print("capstone not installed", file=sys.stderr)
        return 2

    target = int(args.target, 16)
    xbe = Xbe(args.xbe)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    funcs = load_functions()
    sites = load_call_sites(target)
    if args.limit:
        sites = sites[:args.limit]
    print(f"# {args.xbe}: {len(sites)} call site(s) of {target:08x} in calls_sp.csv")

    bad = []
    for site, caller, name in sites:
        insns = list(md.disasm(xbe.read_va(caller, site + 5 - caller), caller))
        window = pre_call_window(insns, site)
        # Everything before the caller's frame prologue is frame, never arguments.
        prologue_end = caller
        for ins in insns:
            if not SETUP.match(text(ins)):
                break
            prologue_end = ins.address + ins.size
        window = [i for i in window if i.address >= prologue_end]
        pushes = sum(1 for i in window if PUSH.match(text(i)))
        stores = sum(1 for i in window if STORE_ESP.match(text(i)))
        shown = "; ".join(text(i) for i in window[-args.window:]) or "<none>"
        print(f"{site:08x} {caller:08x} {name} push={pushes} store={stores} | {shown}")
        if pushes or stores:
            bad.append((site, pushes, stores))

    print(f"\n# candidate sites (pushes/stores before the call): {len(bad)} of {len(sites)}")
    print("# a `push <callee-saved reg>` here is usually the caller's own save, not an")
    print("# argument: check the window against the caller's prologue/epilogue.")
    for site, pushes, stores in bad:
        print(f"  {site:08x}: push={pushes} store={stores}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
