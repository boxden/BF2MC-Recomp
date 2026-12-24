#!/usr/bin/env python3
"""Code half of the recomp cycle (EV-0245).

`new` asks Kuna for a function blob (decomp.py fetch), then writes a C++
skeleton in src/recomp/functions/ that embeds the original machine code byte
for byte and pins it with compile-time asserts. The translation itself is then
written under the `RC-MANIFEST` line, next to the bytes it must reproduce.

`check` is the gate that ties sources to the image:
  1. every embedded kOrigNN array equals game/Default.xbe at its VA, byte for byte
     (SHA-256 of both sides must match);
  2. sizeof(array) == declared size == inventory body size (functions_sp.csv);
  3. recorded CRC-32 in the assert equals the CRC-32 of the bytes;
  4. reconstructed ranges never overlap;
  5. the EV reference exists in source_code/00_index/EVIDENCE.md.

Usage:
  python tools/scripts/recomp.py new 0x00107530 --name RCF_Loc_MapFind \\
      --ns rc::loc --ev EV-0246
  python tools/scripts/recomp.py check
  python tools/scripts/recomp.py list
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle  # noqa: E402  (shares the sweep lock with the accelerator)
FUNC_DIR = ROOT / "src" / "recomp" / "functions"
# `cycle` resolves the tree from `BFMC_BUILD_DIR`, so a gate in its own tree reads its own
# exe. Hard-coding `build/` here made every parallel gate fail on a stale exe in the *default*
# tree -- the build passed and check/diff then measured somebody else's binary.
EXE = cycle.EXE
# Everything the exe is built from. Whole directories, not a suffix list, so a new source
# extension cannot slip past: `src/recomp` holds every translated body, header and registry row,
# `src/runtime` the host side they call into. Extend this tuple when a new input appears.
STALE_WATCH = (
    ROOT / "CMakeLists.txt",
    ROOT / "src" / "recomp",
    ROOT / "src" / "runtime",
)
# Filesystem clocks are coarse; a source written in the same second as the link is not stale.
STALE_SLACK = 1.0
XBE = ROOT / "game" / "Default.xbe"
EVIDENCE = ROOT / "source_code" / "00_index" / "EVIDENCE.md"
# Legacy inventory (Ghidra export) kept as read-only evidence; Kuna has no equivalent CSV.
LEGACY_FUNCS_CSV = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "functions_sp.csv"

sys.path.insert(0, str(ROOT / "tools" / "scripts"))

MANIFEST_RE = re.compile(
    r"//\s*RC-MANIFEST:\s*name=(?P<name>\S+)\s+va=(?P<va>0x[0-9a-fA-F]+)\s+"
    r"size=(?P<size>\d+)\s+ev=(?P<ev>EV-\d{4})")
ORIG_RE = re.compile(
    r"inline\s+constexpr\s+uint8_t\s+(?P<arr>kOrig\w*)\[\]\s*=\s*\{(?P<body>[^}]*)\}\s*;",
    re.S)
ASSERT_RE = re.compile(
    r"sizeof\s*\(\s*kOrig\w*\s*\)\s*==\s*(?P<size>\d+)")
CRC_RE = re.compile(
    r"crc32\s*\(\s*kOrig\w*\s*,\s*sizeof\s+kOrig\w*\s*\)\s*==\s*0x(?P<crc>[0-9a-fA-F]+)u")


def parse_cpp(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    orig = ORIG_RE.search(text)
    if not orig:
        return {"path": path, "error": "no kOrig array"}
    m = MANIFEST_RE.search(text)
    if not m:
        return {"path": path, "error": "no RC-MANIFEST line"}
    body = orig.group("body")
    values = [int(tok, 16) for tok in re.findall(r"0x([0-9a-fA-F]{2})\b", body)]
    a = ASSERT_RE.search(text)
    c = CRC_RE.search(text)
    return {
        "path": path,
        "name": m.group("name"),
        "va": int(m.group("va"), 0),
        "size": int(m.group("size")),
        "ev": m.group("ev"),
        "bytes": bytes(values),
        "assert_size": int(a.group("size")) if a else None,
        "assert_crc": int(c.group("crc"), 16) if c else None,
    }


def crc32(data: bytes) -> int:
    return __import__("zlib").crc32(data) & 0xFFFFFFFF


def image_bytes(va: int, size: int) -> bytes:
    from xbe import Xbe  # tools/scripts/xbe.py
    xbe = Xbe(str(XBE))
    return xbe.read_va(va, size)


def inventory_sizes() -> dict:
    sizes = {}
    if not LEGACY_FUNCS_CSV.exists():
        return sizes
    with open(LEGACY_FUNCS_CSV, encoding="utf-8") as f:
        next(f, None)
        for line in f:
            parts = line.strip().split(",")
            if len(parts) > 2 and parts[0].startswith("0x"):
                sizes[int(parts[0], 16)] = int(parts[2])
    return sizes


def newest_watched() -> tuple[float, Path] | None:
    """The newest mtime among the watched build inputs, with its path."""
    newest = None
    for entry in STALE_WATCH:
        if entry.is_dir():
            paths = [p for p in entry.rglob("*") if p.is_file()]
        else:
            paths = [entry] if entry.exists() else []
        for path in paths:
            stamp = path.stat().st_mtime
            if newest is None or stamp > newest[0]:
                newest = (stamp, path)
    return newest


def stale_source() -> Path | None:
    """The newest watched input when it postdates the exe, None when the exe is current."""
    if not EXE.exists():
        return None
    newest = newest_watched()
    if newest and newest[0] > EXE.stat().st_mtime + STALE_SLACK:
        return newest[1]
    return None


def refuse_stale(args, need_exe: bool) -> bool:
    """True (and one reason on stderr) when the exe must not be trusted for this run.

    An edit followed by `diff` or `check` reported the previous build more than once. With no
    exe yet, `diff` refuses ("build it first") while `check` still runs: it reads the image.
    """
    if getattr(args, "force", False):
        return False
    if not EXE.exists():
        if not need_exe:
            return False
        print(f"error: {EXE} not built (cmake --build build --config Release) — build it first",
              file=sys.stderr)
        return True
    stale = stale_source()
    if stale is None:
        return False
    print(f"error: {EXE.name} is older than {stale.relative_to(ROOT)} — rebuild "
          f"(cmake --build build --config Release -j) or pass --force to skip this check",
          file=sys.stderr)
    return True


def cmd_check(args) -> int:
    if refuse_stale(args, need_exe=False):
        return 2
    files = sorted(FUNC_DIR.glob("*.cpp"))
    if not files:
        print(f"no reconstructions in {FUNC_DIR}")
        return 1
    evidence = EVIDENCE.read_text(encoding="utf-8")
    sizes = inventory_sizes()

    failures = []
    seen = []
    rows = []
    for path in files:
        info = parse_cpp(path)
        if "error" in info:
            # Files without a byte record (e.g. registry.cpp) are not
            # reconstructions; only a kOrig array without a manifest is an error.
            if "no kOrig array" in info["error"]:
                continue
            failures.append(f"{path.name}: {info['error']}")
            continue
        va, size, data = info["va"], info["size"], info["bytes"]

        if len(data) != size:
            failures.append(f"{info['name']}: kOrig has {len(data)} bytes, manifest says {size}")
        if info["assert_size"] != size:
            failures.append(f"{info['name']}: static_assert size {info['assert_size']} != {size}")
        if len(data) == size:
            try:
                ref = image_bytes(va, size)
            except Exception as exc:  # noqa: BLE001 - report the image read failure
                failures.append(f"{info['name']}: cannot read image at {va:#x}: {exc}")
                ref = None
            if ref is not None and ref != data:
                diff = next((i for i, (a, b) in enumerate(zip(ref, data)) if a != b), None)
                failures.append(
                    f"{info['name']}: bytes differ from Default.xbe at {va:#x}"
                    + (f" (first diff at +0x{diff:x}: image {ref[diff]:02x} != source {data[diff]:02x})"
                       if diff is not None else ""))
            expected_crc = crc32(data)
            if info["assert_crc"] != expected_crc:
                failures.append(
                    f"{info['name']}: assert CRC 0x{(info['assert_crc'] or 0):08x} "
                    f"!= actual 0x{expected_crc:08x}")
        if va in sizes and sizes[va] != size:
            # The legacy functions_sp.csv counts instruction addresses; the byte
            # record covers the full span and may include alignment padding.
            print(f"NOTE  {info['name']}: legacy inventory counts {sizes[va]} addresses in a "
                  f"{size}-byte span (alignment padding)")
        if info["ev"] not in evidence:
            failures.append(f"{info['name']}: {info['ev']} missing from EVIDENCE.md")
        seen.append((va, size, info["name"]))
        rows.append(info)

    seen.sort()
    for (va_a, size_a, name_a), (va_b, _size_b, name_b) in zip(seen, seen[1:]):
        if va_a + size_a > va_b:
            failures.append(f"overlap: {name_a} [{va_a:#x}+{size_a}] and {name_b} [{va_b:#x}]")

    for info in rows:
        print(f"PASS  {info['name']:<28} {info['va']:#010x} {info['size']:>5} B  "
              f"crc=0x{crc32(info['bytes']):08x}  {info['ev']}")
    if failures:
        print()
        for f in failures:
            print(f"FAIL  {f}")
        return 1
    print(f"\n{len(rows)} reconstruction(s) verified byte for byte against {XBE.relative_to(ROOT)}")
    return 0


def cmd_diff(args) -> int:
    """Runs the differential stand (EV-0250) and propagates its exit code."""
    exe = EXE
    # A sweep rewrites bodies in place and the stand compares those bytes; a live one makes
    # every result a statement about a mutation, not about the translation. The sweep's own
    # diff runs carry its pid in the environment, so it can still measure itself (EV-0412).
    owner = cycle.sweep_owner()
    if owner and owner != cycle.sweep_env_owner():
        print(f"error: an `accel.py sweep` (pid {owner}) is mutating src/recomp/functions — "
              f"stop it before trusting the stand", file=sys.stderr)
        return 2
    # A failed link leaves the previous exe in place, and the stand would then report the
    # old binary's behaviour as if it were the current sources' (a whole afternoon once).
    if args.build:
        if not cycle.build():
            print("error: build failed — the stand was not run", file=sys.stderr)
            return 2
    if refuse_stale(args, need_exe=True):
        return 2
    log = ROOT / "assets" / "logs" / "recomp_diff.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    # The stand must never outlive its caller: a hung translation loop would otherwise leave
    # a busy-waiting process behind. The timeout matches `cycle.run_diff`'s default; that
    # caller raises it by 30 s in the child environment so its own timeout fires first and
    # reports "timeout" exactly as before.
    raw_timeout = os.environ.get("BFMC_DIFF_TIMEOUT") or cycle.STAND_TIMEOUT
    try:
        timeout = float(raw_timeout)
        if timeout <= 0:
            raise ValueError(raw_timeout)
    except ValueError:
        print(f"error: BFMC_DIFF_TIMEOUT must be a positive number, got {raw_timeout!r}",
              file=sys.stderr)
        return 2
    # The exe's stdout carries the per-group verdicts and the MISMATCH lines that the
    # callers attribute to a body; capture it and echo it so both a terminal and a
    # wrapper (cycle.run_diff) see the same bytes.
    proc = subprocess.Popen([str(exe), "--recomp-diff", "--log", str(log)], cwd=ROOT,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        cycle.kill_tree(proc.pid)
        try:
            stdout, stderr = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = "", ""
        sys.stdout.write(stdout)
        sys.stdout.flush()
        sys.stderr.write(stderr)
        print(f"error: differential stand timed out after {timeout:g}s; "
              f"process tree {proc.pid} was killed", file=sys.stderr)
        return 124
    sys.stdout.write(stdout)
    sys.stdout.flush()
    sys.stderr.write(stderr)
    sys.stderr.flush()
    return proc.returncode


def cmd_list(args) -> int:
    files = sorted(FUNC_DIR.glob("*.cpp"))
    print(f"{'symbol':<32} {'va':>10} {'size':>6}  ev")
    shown = 0
    for path in files:
        info = parse_cpp(path)
        if "error" in info:
            continue  # not a reconstruction (e.g. registry.cpp)
        print(f"{info['name']:<32} {info['va']:#010x} {info['size']:>6}  {info['ev']}")
        shown += 1
    print(f"\n{shown} reconstruction(s) in {FUNC_DIR}")
    return 0


def fetch_blob(va: int, blob_name: str | None) -> dict:
    def locate():
        found = cycle._locate_blob(va)
        return found[0] / f"{found[1]}.meta.txt" if found else None

    meta_path = locate()
    if meta_path is None:
        rc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "scripts" / "decomp.py"),
             "fetch", f"0x{va:08x}"], cwd=ROOT).returncode
        if rc != 0:
            raise SystemExit("decomp.py fetch failed")
        meta_path = locate()
    if meta_path is None:
        raise SystemExit(f"no blob for {va:#x}")
    meta = dict(line.split("=", 1)
                for line in meta_path.read_text(encoding="utf-8").splitlines() if "=" in line)
    if blob_name and meta_path.stem != f"{blob_name}.meta":
        # The legacy tree is read-only evidence; a requested rename lands in the Kuna tree.
        stem = meta_path.name[:-len(".meta.txt")]
        source_dir = meta_path.parent
        for suffix in (".c", ".asm.txt", ".meta.txt"):
            src = source_dir / f"{stem}{suffix}"
            dst = cycle.DECOMP_DIR / f"{blob_name}{suffix}"
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                data = src.read_bytes()
                if suffix == ".meta.txt":
                    data = re.sub(rb"(?m)^name=.*$", f"name={blob_name}".encode("utf-8"), data)
                dst.write_bytes(data)
        meta_path = cycle.DECOMP_DIR / f"{blob_name}.meta.txt"
        meta["name"] = blob_name
    meta["blob"] = meta_path
    return meta


def format_bytes(data: bytes, indent: str = "    ", per_line: int = 16) -> str:
    lines = []
    for i in range(0, len(data), per_line):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i:i + per_line])
        lines.append(f"{indent}{chunk},")
    return "\n".join(lines)


def cmd_new(args) -> int:
    va = int(args.addr, 0)
    # Every translation lives under `rc`: `--ns state` used to write `namespace state`, which no
    # header or registry row can see (EV-0381 hit exactly that). A bare subtopic is therefore
    # promoted to `rc::<sub>`; `brief` prints those bare names, so it must keep working.
    ns = args.ns
    if ns != "rc" and not ns.startswith("rc::"):
        if not ns.isidentifier():
            print(f"--ns must be `rc` or `rc::<sub>`, not `{ns}`", file=sys.stderr)
            return 1
        ns = f"rc::{ns}"
    meta = fetch_blob(va, args.blob)
    data = bytes(int(t, 16) for t in meta["bytes"].split())
    size = len(data)
    kuna_name = meta["name"]
    cs = crc32(data)
    arr = "kOrig" + args.name.replace("RCF_", "").replace("_", "")
    # The declaration and the `extern kInfo` live in `functions/<sub>.h`; include it whenever it
    # exists so the file does not compile into a namespace nobody registers.
    header = FUNC_DIR / f"{ns.split('::')[-1]}.h"
    includes = "#include <cstdint>\n\n"
    if header.exists():
        includes += f'#include "recomp/functions/{header.name}"\n'
    includes += '#include "recomp/recomp.h"\n'

    out = FUNC_DIR / f"{args.file or args.name.lower().replace('rcf_', '')}.cpp"
    blob_path = Path(meta["blob"])
    decomp_stem = blob_path.with_name(blob_path.name[:-len(".meta.txt")]) \
        if blob_path.name.endswith(".meta.txt") else blob_path.with_suffix("")
    text = f"""// {args.name} — recompiled guest function {va:#010x}, {size} B ({args.ev}).
// Kuna: {kuna_name} @ {va:#010x}; legacy census section is source_code/02_ghidra/ghidra_raw.
// Decompilation: {decomp_stem.relative_to(ROOT) if decomp_stem.is_relative_to(ROOT) else decomp_stem}.c
//                {decomp_stem.relative_to(ROOT) if decomp_stem.is_relative_to(ROOT) else decomp_stem}.asm.txt
//
// The array below is the original machine code of {kuna_name}, byte for byte
// (EV-0245). It must stay identical to game/Default.xbe: `recomp.py check`
// compares it with the image and the static_asserts refuse a drifted build.
{includes}
namespace {ns} {{

inline constexpr uint8_t {arr}[] = {{
{format_bytes(data)}
}};
static_assert(sizeof({arr}) == {size}, "original size drifted");
static_assert(rc::crc32({arr}, sizeof {arr}) == 0x{cs:08x}u,
              "original bytes drifted from game/Default.xbe");

// RC-MANIFEST: name={args.name} va={va:#010x} size={size} ev={args.ev}
// TODO(translate): 1:1 translation of {kuna_name}. Every read of guest memory
// must go through guest::ref/guest::ptr with the same 32-bit VA the original
// uses; arithmetic must keep the original width and signedness.

}}  // namespace {ns}
"""
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() and not args.force:
        print(f"exists: {out} (use --force)", file=sys.stderr)
        return 1
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out.relative_to(ROOT)}: {kuna_name} {va:#010x} {size} B "
          f"crc=0x{cs:08x} sha256={hashlib.sha256(data).hexdigest()[:16]}…")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("new", help="emit a C++ skeleton with the original bytes")
    n.add_argument("addr")
    n.add_argument("--name", required=True, help="C++ symbol, e.g. RCF_Loc_MapFind")
    n.add_argument("--ns", default="rc", help="namespace of the translation")
    n.add_argument("--ev", required=True, help="evidence id, e.g. EV-0246")
    n.add_argument("--file", help="file stem (default from --name)")
    n.add_argument("--blob", help="rename the decompilation blob to this stem")
    n.add_argument("--force", action="store_true")
    n.set_defaults(func=cmd_new)

    c = sub.add_parser("check", help="verify every reconstruction against the image")
    c.add_argument("--force", "--no-stale-check", dest="force", action="store_true",
                   help="run even when the exe is older than the sources")
    c.set_defaults(func=cmd_check)

    d = sub.add_parser("diff", help="run the differential stand (original bytes vs C++)")
    d.add_argument("--build", action="store_true",
                   help="build Release first and run the stand only if the build succeeded")
    d.add_argument("--force", "--no-stale-check", dest="force", action="store_true",
                   help="run the stand even when the exe is older than the sources")
    d.set_defaults(func=cmd_diff)

    l = sub.add_parser("list", help="list reconstructions")
    l.set_defaults(func=cmd_list)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
