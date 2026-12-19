#!/usr/bin/env python3
"""Call sites and data references to a guest VA, found inside known function bodies.

`xref.py` scans for literal address bytes, so it only sees `mov reg,[imm32]` style
references. Relative `E8 rel32` calls carry no address bytes at all, which is why
"who calls 0x000DDE60?" answers zero there. This tool disassembles every function body
listed in functions_sp.csv with capstone and reports:

  * relative `call` / `jmp` whose target is the requested VA (a tail jump),
  * absolute memory operands (`[0x00455d10]`, `mov eax,[0x42b1a4]`) pointing at it,
  * the owning function of the site, so a translation candidate can be tied to its
    callers without opening Ghidra.

Usage:
  python tools/scripts/callers.py 0x000dde60 0x00455d10
  python tools/scripts/callers.py --kind call 0x0017a5f4 --limit 5
  python tools/scripts/callers.py --no-function-map 0x0017a210   # sweep the whole .text

A `mem` query narrows the disassembly to the bodies whose bytes can hold the target VA
before capstone sees them, which turns 14 s into 0.3 s; `--full-scan` disables the
pre-filter so the two paths can be compared.

Exit code 0 on success, 1 when a requested VA has no site, 2 on bad arguments.
"""
import argparse
import bisect
import csv
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import xbe as xbe_mod  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))

try:
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover - capstone is part of the toolchain
    capstone = None


def load_functions(path):
    rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    out = []
    for r in rows:
        try:
            va = int(r["addr"], 16)
            size = int(r["size_bytes"])
        except (KeyError, ValueError):
            continue
        out.append((va, size, r.get("name", "")))
    out.sort()
    return out


def translated_vas():
    done = set()
    folder = os.path.join(ROOT, "src", "recomp", "functions")
    for name in os.listdir(folder):
        if not name.endswith(".cpp"):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            text = f.read()
        for m in re.finditer(r"const Function k\w+\{[^;]*?0x([0-9a-fA-F]{8})u", text, re.S):
            done.add(int(m.group(1), 16))
    return done


def owner_of(functions, addrs, va):
    i = bisect.bisect_right(addrs, va) - 1
    if i < 0:
        return None
    start, size, name = functions[i]
    if start <= va < start + size:
        return start, name
    return None


def containing_functions(functions, va):
    """Every function body whose `[start, start+size)` range could hold a `disp32` at `va`.

    A `mem` reference is encoded as the raw 4 bytes of the target VA, so the image says which
    functions may hold one, but not where the instruction starts: the displacement can sit at
    any offset inside the first 11 bytes of the instruction, so the byte position may fall in
    the previous body when a function begins with that instruction. Probing a window of
    positions before the hit keeps that case.
    """
    starts = [f[0] for f in functions]
    out = []
    for probe in range(va, va - 12, -1):
        index = bisect.bisect_right(starts, probe) - 1
        while index >= 0 and functions[index][0] > probe:
            index -= 1
        if index < 0:
            continue
        start, size, _name = functions[index]
        if size > 0 and start <= probe < start + size and functions[index] not in out:
            out.append(functions[index])
    return out


def candidate_bodies(image, functions, targets):
    """The bodies that can hold a `mem` operand on any of `targets`, by raw byte search.

    Disassembling all ~40k bodies of `functions_sp.csv` costs 14 s for one target on one VA,
    and every `accel.py brief` pays it. The image bytes already narrow the work: an absolute
    displacement is stored verbatim, so only the bodies around a hit need capstone. The scan
    below still decides what is a reference -- a hit in a data blob buys one wasted body, not
    a wrong answer.
    """
    needles = [(struct.pack("<I", t), t) for t in targets]
    regions = [(s["file_offset"], s["file_offset"] + s["file_size"], s["va"])
               for s in image.sections if s["file_size"] > 0]
    seen = {}
    for needle, target in needles:
        for start, end, va_base in regions:
            pos = image.data.find(needle, start, end)
            while pos >= 0:
                va = va_base + (pos - start)
                for body in containing_functions(functions, va):
                    seen[body[0]] = body
                pos = image.data.find(needle, pos + 1, end)
    return [seen[va] for va in sorted(seen)]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+", help="guest VA(s), e.g. 0x000dde60")
    ap.add_argument("--xbe", default=os.path.join(ROOT, "game", "Default.xbe"))
    ap.add_argument("--csv", default=os.path.join(
        ROOT, "source_code", "02_ghidra", "ghidra_raw", "functions_sp.csv"))
    ap.add_argument("--kind", choices=("any", "call", "jmp", "mem"), default="any",
                    help="restrict the reference kind (default: any)")
    ap.add_argument("--limit", type=int, default=10,
                    help="max sites printed per target (0 = all)")
    ap.add_argument("--no-function-map", action="store_true",
                    help="linear-sweep the whole image instead of known function bodies")
    ap.add_argument("--mark-translated", action="store_true",
                    help="annotate each site's owning function as [T] if translated")
    ap.add_argument("--full-scan", action="store_true",
                    help="disassemble every body even for --kind mem (verification of the "
                         "byte pre-filter)")
    args = ap.parse_args()
    if capstone is None:
        print("capstone is required: pip install capstone", file=sys.stderr)
        return 2
    if args.limit < 0:
        ap.error("--limit must be >= 0")

    targets = []
    for t in args.targets:
        try:
            targets.append(int(t, 16))
        except ValueError:
            ap.error(f"bad target VA: {t}")

    image = xbe_mod.Xbe(args.xbe)
    functions = load_functions(args.csv)
    addrs = [f[0] for f in functions]
    done = translated_vas() if args.mark_translated else set()

    wanted = {t: [] for t in targets}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    def scan(start, size):
        code = image.read_va(start, size)
        for insn in md.disasm(code, start):
            op = insn.mnemonic
            if op in ("call", "jmp") and insn.operands and \
                    insn.operands[0].type == capstone.x86.X86_OP_IMM:
                tgt = insn.operands[0].imm
                if tgt in wanted and not (start <= tgt < start + size):
                    wanted[tgt].append((insn.address, "call" if op == "call" else "jmp", start))
            if args.kind in ("any", "mem"):
                for operand in insn.operands:
                    if operand.type == capstone.x86.X86_OP_MEM and \
                            operand.mem.base == capstone.x86.X86_REG_INVALID and \
                            operand.mem.index == capstone.x86.X86_REG_INVALID:
                        if operand.mem.disp in wanted:
                            # capstone reports disp for absolute [imm32] as unsigned-ish
                            wanted[operand.mem.disp].append((insn.address, "mem", start))

    if args.no_function_map:
        for s in image.sections:
            if s["name"] == ".text":
                scan(s["va"], s["vsize"])
    else:
        bodies = functions
        if args.kind == "mem" and not args.full_scan:
            bodies = candidate_bodies(image, functions, targets)
            print(f"[mem] {len(bodies)} of {len(functions)} bodies can hold a hit",
                  file=sys.stderr)
        for va, size, _ in bodies:
            if size <= 0 or size > 0x10000:
                continue
            scan(va, size)

    missing = 0
    for t in targets:
        sites = []
        seen = set()
        for site, kind, start in wanted[t]:
            key = (site, kind)
            if key in seen:
                continue
            seen.add(key)
            if args.kind not in ("any", kind):
                continue
            sites.append((site, kind, start))
        sites.sort()
        print(f"== refs to {t:08x}: {len(sites)} site(s)")
        for site, kind, start in (sites if args.limit == 0 else sites[:args.limit]):
            own = owner_of(functions, addrs, start)
            label = f"{own[1]}+0x{site - own[0]:x}" if own else "?"
            tag = " [T]" if own and own[0] in done else ""
            print(f"  {site:08x} {kind:4} in {own[0]:08x} {label}{tag}" if own
                  else f"  {site:08x} {kind:4} in ?")
        if not sites:
            missing += 1
    return 1 if missing == len(targets) else 0


if __name__ == "__main__":
    sys.exit(main())
