#!/usr/bin/env python3
"""List every NV097 pushbuffer method the Xbox D3D driver can emit.

Decodes the executable sections of the XBE with capstone and collects the
method words the driver stores into its pushbuffer (any immediate operand of
``mov dword ptr [reg ...], imm32`` or ``push imm32`` whose header decodes to a
known NV097 method). Each method is checked against the HLE coverage table
mirrored from ``source_code/06_recomp/d3d8.md`` (§10.49/§10.55/§10.56), so a
driver path the HLE has never classified fails the gate.

usage: python tools/scripts/xbe_methods.py [--xbe game/Default.xbe]
                                           [--sections D3D .text]
                                           [--regs build/nv2a_regs.h]
                                           [--only-emitted] [--json]

exit: 0 all emitted methods classified, 1 any unclassified, 2 input error.
"""
import argparse
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from xbe import Xbe  # noqa: E402

try:
    import capstone
except ImportError:  # pragma: no cover - environment dependent
    capstone = None

# Method header: bits 18..28 hold the packet length, bits 0..17 the method id.
MAX_PACKET_LEN = 32
METHOD_MASK = 0x1FFF

# Status per NV097 method the shipped driver emits in this title.
# handled   - ApplyMethod/ApplyStateMethod consumes it
# api       - value reaches the HLE through a D3D8 API hook or guest table
# inert     - feature is permanently off in every captured run
# recorded  - stored for the trace, deliberately unused by the backend
COVERAGE = {
    0x120: "api", 0x128: "api", 0x180: "api", 0x184: "api", 0x190: "api",
    0x198: "api", 0x1A0: "api", 0x1A8: "api",
    0x200: "handled", 0x204: "handled", 0x208: "handled", 0x20C: "handled",
    0x210: "handled", 0x214: "handled",
    0x260: "handled", 0x264: "handled", 0x268: "handled", 0x26C: "handled",
    0x270: "handled", 0x274: "handled", 0x278: "handled", 0x27C: "handled",
    0x288: "handled", 0x28C: "handled", 0x290: "handled",
    0x294: "inert", 0x298: "inert", 0x29C: "handled", 0x2A0: "recorded",
    0x2A4: "handled", 0x2A8: "api", 0x2B4: "handled",
    0x2C0: "handled", 0x2E0: "handled",
    0x300: "handled", 0x304: "handled", 0x308: "handled", 0x30C: "handled",
    0x310: "inert", 0x314: "inert", 0x318: "inert", 0x31C: "inert",
    0x320: "inert", 0x324: "inert", 0x328: "inert", 0x32C: "handled",
    0x330: "handled", 0x334: "handled", 0x338: "handled", 0x33C: "handled",
    0x340: "handled", 0x344: "handled", 0x348: "handled", 0x34C: "inert",
    0x350: "handled", 0x354: "handled", 0x358: "handled", 0x35C: "handled",
    0x360: "handled", 0x364: "handled", 0x368: "handled", 0x36C: "handled",
    0x370: "handled", 0x374: "handled", 0x378: "handled", 0x37C: "handled",
    0x380: "inert", 0x384: "handled", 0x388: "handled", 0x38C: "handled",
    0x390: "inert", 0x394: "api", 0x398: "api", 0x39C: "handled", 0x3A0: "handled",
    0x3A4: "inert", 0x3A8: "inert", 0x3B4: "inert", 0x3B8: "inert",
    0x3BC: "inert", 0x3C0: "inert", 0x3C4: "inert", 0x3C8: "inert",
    0x3CC: "inert",
    0x420: "inert", 0x43C: "inert", 0x480: "inert", 0x580: "inert",
    0x680: "inert", 0x6C0: "inert", 0x840: "inert", 0x850: "inert",
    0x870: "inert", 0xA30: "inert",
    0x9C0: "handled", 0x9C4: "handled", 0x9CC: "inert",
    0x9D0: "recorded", 0x9D4: "recorded",
    0x9D8: "recorded", 0x9E0: "inert", 0x9F8: "inert", 0x9FC: "api",
    0xA20: "handled", 0xA50: "inert",
    0xA60: "handled", 0xA64: "handled", 0xA68: "handled", 0xA6C: "handled",
    0xA70: "handled", 0xA74: "handled", 0xA78: "handled", 0xA7C: "handled",
    0xA80: "handled", 0xA84: "handled", 0xA88: "handled", 0xA8C: "handled",
    0xA90: "handled", 0xA94: "handled", 0xA98: "handled", 0xA9C: "handled",
    0xAC0: "handled", 0xAC4: "handled", 0xAC8: "handled", 0xACC: "handled",
    0xAD0: "handled", 0xAD4: "handled", 0xAD8: "handled", 0xADC: "handled",
    0xAA0: "handled", 0xAA4: "handled", 0xAA8: "handled", 0xAAC: "handled",
    0xAB0: "handled", 0xAB4: "handled", 0xAB8: "handled", 0xABC: "handled",
    0xAE0: "handled", 0xAE4: "handled", 0xAE8: "handled", 0xAEC: "handled",
    0xAF0: "handled",
    0xB00: "api", 0xB80: "handled",
    0x1540: "api", 0x1590: "api", 0x1598: "api", 0x15A0: "api",
    0x15F0: "api", 0x1610: "api", 0x16C0: "api", 0x1760: "api",
    0x17BC: "inert", 0x17CC: "inert", 0x17E0: "inert", 0x17F8: "inert",
    0x17FC: "api", 0x181C: "inert", 0x16BC: "inert",
    0x194C: "inert", 0x1950: "inert", 0x195C: "inert", 0x1960: "inert",
    0x1980: "api", 0x1B04: "api", 0x1B08: "api", 0x1B0C: "handled",
    0x1B14: "api", 0x1B38: "inert",
    0x1B1C: "api", 0x1B20: "inert",
    0x1D6C: "inert", 0x1D70: "inert", 0x1D78: "inert", 0x1D7C: "inert",
    0x1D80: "inert", 0x1D84: "inert", 0x1D8C: "handled", 0x1D90: "handled",
    0x1D94: "handled", 0x1D98: "api", 0x1D9C: "api",
    0x1E20: "handled", 0x1E24: "handled", 0x1E28: "inert",
    0x1E40: "handled", 0x1E44: "handled", 0x1E48: "handled", 0x1E4C: "handled",
    0x1E50: "handled", 0x1E54: "handled", 0x1E58: "handled", 0x1E5C: "handled",
    0x1E60: "handled", 0x1E68: "inert", 0x1E6C: "inert", 0x1E70: "handled",
    0x1E74: "recorded", 0x1E78: "recorded",
    0x1E80: "api", 0x1E94: "inert", 0x1E98: "inert", 0x1E9C: "inert",
    0x1EA0: "inert",
    0x1EA4: "handled",
}


# Whole-block classes from EV-0210 (triage of every unhandled method the title
# emits).  Ordered: the first range that contains the method wins.
BLOCKS = [
    (0x000, 0x004, "inert"),    # SET_OBJECT: one 3D context, object id constant
    (0x100, 0x104, "inert"),    # NO_OPERATION
    (0x110, 0x114, "inert"),    # WAIT_FOR_IDLE: replay is synchronous
    (0x120, 0x130, "api"),      # FLIP_READ/WRITE/MODULO, INCREMENT: host present
    (0x180, 0x1AC, "api"),      # CONTEXT_DMA_*: surfaces come from D3D8 objects
    (0x3D0, 0x3FC, "inert"),    # texgen extension block, all zero (EV-0210)
    (0x840, 0x940, "inert"),    # TEXGEN_PLANE_S/T/R/Q: texgen DISABLE, all 1.0
    (0x9D0, 0x9E0, "recorded"),  # FOG_PLANE (4 floats): fog uses vertex oFog
    (0xA20, 0xA30, "handled"),  # viewport scale x/y -> VS c58
    (0xA50, 0xA60, "inert"),    # EYE_POSITION: eye-linear/radial paths off
    (0xAF0, 0xB00, "handled"),  # viewport offset x/y -> VS c59
    (0xB00, 0xB80, "api"),      # TRANSFORM_PROGRAM: compiled from the VS object
    (0xB80, 0xC00, "handled"),  # TRANSFORM_CONSTANT_0: VS constant file
    (0x1000, 0x1500, "inert"),  # lighting: constants/specular/material, off
    (0x1B00, 0x1B24, "api"),    # texture stage table: HLE reads stage object
]


def method_status(method):
    """Coverage class for one NV097 method, including whole register blocks."""
    if method in COVERAGE:
        return COVERAGE[method]
    for lo, hi, status in BLOCKS:
        if lo <= method < hi:
            return status
    return None


def load_names(regs_path):
    names = {}
    if regs_path is None or not regs_path.is_file():
        return names
    pattern = re.compile(r"define\s+NV097_(SET_[A-Z0-9_]+)\s+0x([0-9A-Fa-f]{8})")
    for line in regs_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = pattern.search(line)
        if m:
            names.setdefault(int(m.group(2), 16), m.group(1))
    return names


SET_RENDER_STATE_SIMPLE = 0x3679D0


def is_emit_site(ins, render_state_args):
    if ins.mnemonic == "push":
        return True
    if ins.mnemonic != "mov":
        return False
    ops = ins.operands
    if len(ops) != 2:
        return False
    if ops[1].type != capstone.x86.X86_OP_IMM:
        return False
    if ops[0].type == capstone.x86.X86_OP_MEM:
        # Pushbuffer cursor stores: [reg] or [reg+disp]; a bare [disp32] is
        # device state, not an emission.
        return ops[0].mem.base != 0
    # The game's state dispatcher loads the method word into a register and
    # calls D3DDevice_SetRenderState_Simple; only count that when the call
    # actually follows, otherwise plain constants look like methods.
    return ops[0].type == capstone.x86.X86_OP_REG and ins.address in render_state_args


def scan_section(xbe, section, names):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    off = section["file_offset"]
    code = xbe.data[off:off + section["file_size"]]
    instructions = list(md.disasm(code, section["va"]))
    render_state_args = set()
    for index, ins in enumerate(instructions):
        if ins.mnemonic != "mov" or len(ins.operands) != 2:
            continue
        if ins.operands[1].type != capstone.x86.X86_OP_IMM:
            continue
        for nxt in instructions[index + 1:index + 5]:
            if nxt.mnemonic == "call" and len(nxt.operands) == 1 and \
                    nxt.operands[0].type == capstone.x86.X86_OP_IMM and \
                    (nxt.operands[0].imm & 0xFFFFFFFF) == SET_RENDER_STATE_SIMPLE:
                render_state_args.add(ins.address)
                break
    found = {}
    for ins in instructions:
        if not is_emit_site(ins, render_state_args):
            continue
        value = ins.operands[-1].imm & 0xFFFFFFFF
        count = (value >> 18) & 0x7FF
        method = value & METHOD_MASK
        if count < 1 or count > MAX_PACKET_LEN or method < 0x100:
            continue
        if method_status(method) is None and method not in names:
            continue
        found.setdefault(method, []).append(ins.address)
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xbe", default="game/Default.xbe", help="XBE image to scan")
    ap.add_argument("--sections", nargs="+", default=["D3D", ".text"],
                    help="section names to decode (default: D3D .text)")
    ap.add_argument("--regs", default="build/nv2a_regs.h",
                    help="xemu nv2a_regs.h used for method names (optional)")
    ap.add_argument("--only-emitted", action="store_true",
                    help="print only methods the driver actually emits")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    if capstone is None:
        print("xbe_methods: capstone is not installed", file=sys.stderr)
        return 2
    xbe_path = pathlib.Path(args.xbe)
    if not xbe_path.is_file():
        print(f"xbe_methods: {args.xbe} not found", file=sys.stderr)
        return 2
    xbe = Xbe(str(xbe_path))
    by_name = {s["name"]: s for s in xbe.sections}
    missing = [n for n in args.sections if n not in by_name]
    if missing:
        print(f"xbe_methods: no section(s) {missing}", file=sys.stderr)
        return 2

    names = load_names(pathlib.Path(args.regs))
    found = {}
    for name in args.sections:
        for method, sites in scan_section(xbe, by_name[name], names).items():
            found.setdefault(method, []).extend(sites)

    unclassified = sorted(m for m in found if method_status(m) is None)
    rows = []
    for method in sorted(found):
        rows.append({
            "method": method,
            "name": names.get(method, ""),
            "status": method_status(method) or "UNCLASSIFIED",
            "sites": [f"{s:#010x}" for s in sorted(found[method])],
        })
    if args.only_emitted:
        rows = [r for r in rows if r["status"] != "UNCLASSIFIED"] if rows else rows

    if args.json:
        print(json.dumps({"methods": rows, "unclassified": unclassified}, indent=2))
    else:
        for r in rows:
            print(f"{r['method']:04X} {r['name']:<44} {r['status']:<12} "
                  f"{len(r['sites'])} site(s) {' '.join(r['sites'][:4])}")
        print(f"{len(rows)} method(s) emitted by {','.join(args.sections)}")
        if unclassified:
            print("UNCLASSIFIED: " + " ".join(f"{m:04X}" for m in unclassified))
    return 0 if not unclassified else 1


if __name__ == "__main__":
    sys.exit(main())
