#!/usr/bin/env python3
"""Kuna raw-image helper for BF2MC.

Kuna does not parse XBE directly.  This wrapper builds the flat VA-indexed
image with `kuna_image.build`, then runs Kuna in `--raw-image` mode at the
guest's real virtual addresses. Outputs of this helper live under `assets/kuna/`
(never evidence): the committed per-function blobs are written by `decomp.py`
under `source_code/07_kuna/decomp/` (the Ghidra archive in
`source_code/02_ghidra/decomp/` stays as read-only legacy evidence).

Usage:
  python tools/scripts/kuna_decomp.py image
  python tools/scripts/kuna_decomp.py functions
  python tools/scripts/kuna_decomp.py fetch 0x00077a20 0x000776f0
  python tools/scripts/kuna_decomp.py fetch --queue assets/logs/accel/ready/queue.json --limit 25
  python tools/scripts/kuna_decomp.py show 0x00077a20
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from kuna_image import build
from xbe import Xbe

ROOT = Path(__file__).resolve().parents[2]
XBE = ROOT / "game" / "Default.xbe"
KUNA_DIR = ROOT / "assets" / "kuna"
RAW = KUNA_DIR / "Default.xbe.raw"
DEFAULT_OUT = KUNA_DIR / "decomp"
TARGET = "x86:LE:32:default"


def kuna_exe() -> str:
    exe = os.environ.get("KUNA") or shutil.which("kuna")
    if not exe:
        raise SystemExit("error: kuna not found on PATH (set KUNA or install Noelo-Lab/kuna)")
    return exe


def image_info() -> tuple[int, int, int]:
    xbe = Xbe(str(XBE))
    return xbe.base, xbe.entry, xbe.size_image


def ensure_raw(force: bool = False) -> Path:
    if force or not RAW.exists():
        RAW.parent.mkdir(parents=True, exist_ok=True)
        build(XBE, RAW)
    return RAW


def raw_args() -> list[str]:
    base, entry, _ = image_info()
    return [
        str(ensure_raw()),
        "--raw-image",
        "--target", TARGET,
        "--base", f"0x{base:x}",
        "--entry", f"0x{entry:x}",
    ]


def disasm_args() -> list[str]:
    """Raw-image arguments for `disassemble` (`--entry` is rejected there)."""
    base, _entry, _ = image_info()
    return [
        str(ensure_raw()),
        "--raw-image",
        "--target", TARGET,
        "--base", f"0x{base:x}",
    ]


def run_kuna(args: list[str], timeout: float | None = None) -> subprocess.CompletedProcess:
    cmd = [kuna_exe()] + args
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout)


def parse_addrs(args) -> list[int]:
    addrs: list[int] = []

    def add(value: str) -> None:
        value = value.strip()
        if value and not value.startswith("#"):
            addrs.append(int(value, 0))

    for value in args.addr or []:
        add(value)

    if args.from_file:
        for line in Path(args.from_file).read_text(encoding="utf-8").splitlines():
            add(line.split("#", 1)[0].strip())

    if args.queue:
        data = json.loads(Path(args.queue).read_text(encoding="utf-8"))
        rows = data["rows"] if isinstance(data, dict) else data
        for row in rows:
            add(str(row["va"]))

    seen: set[int] = set()
    unique = []
    for va in addrs:
        if va not in seen:
            seen.add(va)
            unique.append(va)
    if args.limit:
        unique = unique[: args.limit]
    return unique


def cmd_image(args) -> int:
    ensure_raw(force=True)
    base, entry, span = image_info()
    print(f"{RAW} base=0x{base:x} span=0x{span:x} entry=0x{entry:x}")
    return 0


def cmd_functions(args) -> int:
    kuna_args = ["functions"] + raw_args() + ["--json"]
    if args.summary:
        kuna_args.append("--summary")
    proc = run_kuna(kuna_args, timeout=args.timeout)
    if proc.returncode != 0 and not proc.stdout.strip():
        print(proc.stderr[-2000:], file=sys.stderr)
        return proc.returncode
    out = Path(args.out) if args.out else KUNA_DIR / "functions.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(proc.stdout, encoding="utf-8")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        print("error: kuna did not emit JSON; saved raw output to", out, file=sys.stderr)
        print(proc.stderr[-2000:], file=sys.stderr)
        return proc.returncode or 1
    print(f"wrote {out}: count={data.get('count', data.get('total', '?'))}")
    if args.summary and data.get("warnings"):
        print("warnings:", data["warnings"])
    return proc.returncode


def cmd_fetch(args) -> int:
    addrs = parse_addrs(args)
    if not addrs:
        print("error: no addresses (pass VA arguments, --from-file or --queue)", file=sys.stderr)
        return 2

    out = Path(args.out) if args.out else DEFAULT_OUT
    out.mkdir(parents=True, exist_ok=True)

    addrs_file = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         dir=str(KUNA_DIR)) as fh:
            addrs_file = Path(fh.name)
            for va in addrs:
                fh.write(f"0x{va:08x}\n")

        kuna_args = ["decompile-all"] + raw_args() + ["--addr", f"@{addrs_file}", "--json"]
        if args.jobs:
            kuna_args += ["--jobs", str(args.jobs)]
        if args.mode:
            kuna_args += ["--mode", args.mode]
        if args.omit:
            kuna_args += ["--omit", args.omit]
        for value in args.define_function or []:
            kuna_args += ["--define-function", value]
        proc = run_kuna(kuna_args, timeout=args.timeout)
    finally:
        if addrs_file is not None:
            addrs_file.unlink(missing_ok=True)

    if not proc.stdout.strip():
        print(proc.stderr[-2000:], file=sys.stderr)
        return proc.returncode or 1

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        (out / "_kuna_stdout.txt").write_text(proc.stdout, encoding="utf-8")
        print("error: kuna did not emit JSON; saved stdout to", out / "_kuna_stdout.txt",
              file=sys.stderr)
        print(proc.stderr[-2000:], file=sys.stderr)
        return proc.returncode or 1

    (out / "_kuna.json").write_text(json.dumps(data, ensure_ascii=False, indent=1),
                                    encoding="utf-8")

    records = {int(fn["address"]): fn for fn in data.get("functions", [])}
    rows = []
    wrote = errors = 0
    for va in addrs:
        fn = records.get(va)
        if not fn:
            rows.append(f"0x{va:08x}\t-\t0\tmissing\t0")
            errors += 1
            continue
        code = fn.get("code")
        err = fn.get("error")
        warnings = fn.get("warnings") or []
        if code and not err:
            (out / f"FUN_{va:08x}.c").write_text(code + "\n", encoding="utf-8")
            wrote += 1
        else:
            errors += 1
        status = "ok" if code and not err else (f"error:{err}" if err else "no-code")
        rows.append(f"0x{va:08x}\t{fn.get('name', '?')}\t{fn.get('size', 0)}\t{status}\t{len(warnings)}")

    (out / "_index.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"requested={len(addrs)} wrote={wrote} errors={errors} out={out}")
    if proc.stderr.strip() and (proc.returncode != 0 or args.show_stderr):
        print(proc.stderr[-2000:], file=sys.stderr)
    return proc.returncode


def cmd_show(args) -> int:
    va = int(args.addr, 0)
    out = Path(args.out) if args.out else DEFAULT_OUT
    path = out / f"FUN_{va:08x}.c"
    if not path.exists():
        print(f"error: no Kuna output for {va:#x} at {path}", file=sys.stderr)
        return 1
    print(path.read_text(encoding="utf-8"), end="")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("image", help="rebuild the flat raw image for Kuna")
    i.set_defaults(func=cmd_image)

    f = sub.add_parser("functions", help="list functions Kuna discovers on the raw image")
    f.add_argument("--out", help="JSON output path (default assets/kuna/functions.json)")
    f.add_argument("--summary", action="store_true", help="pass --summary")
    f.add_argument("--timeout", type=float)
    f.set_defaults(func=cmd_functions)

    d = sub.add_parser("fetch", help="batch-decompile guest VAs to assets/kuna/decomp")
    d.add_argument("addr", nargs="*")
    d.add_argument("--from-file", help="file with one VA per line (# comments)")
    d.add_argument("--queue", help="accel ready queue JSON with rows[].va")
    d.add_argument("--limit", type=int)
    d.add_argument("--out", help="output directory (default assets/kuna/decomp)")
    d.add_argument("--jobs", help="pass --jobs N|auto")
    d.add_argument("--mode", help="pass --mode auto|reliable|aggressive|fast")
    d.add_argument("--omit", help="pass --omit collections to shrink JSON")
    d.add_argument("--define-function", action="append",
                   help="pass --define-function S[-E][=N]|@FILE (repeatable)")
    d.add_argument("--timeout", type=float)
    d.add_argument("--show-stderr", action="store_true")
    d.set_defaults(func=cmd_fetch)

    s = sub.add_parser("show", help="print a saved Kuna C output")
    s.add_argument("addr")
    s.add_argument("--out")
    s.set_defaults(func=cmd_show)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
