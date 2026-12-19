#!/usr/bin/env python3
"""Aggregate a runtime coverage CSV against the Ghidra function map.

The runtime traps every function entry (src/runtime/coverage.cpp, spec in
source_code/06_recomp/coverage.md) and writes the functions it actually executed.
This joins that with functions_sp.csv, calls_sp.csv and the function names used in
the project's prose documents, which is what turns "we know X% of the code" into a
measured number instead of a guess.

Usage:
  coverage.py assets/coverage/menu_2026-11-02.csv [--out report.txt]
"""
import argparse
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FUNCTIONS = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "functions_sp.csv"
CALLS = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "calls_sp.csv"
TEXT_BYTES = 3_180_458  # .text function bytes, functions_sp.csv


def load_functions(path):
    by_addr = {}
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            by_addr[row["addr"].lower()] = {
                "name": row["name"],
                "size": int(row["size_bytes"] or 0),
                "section": row["section"],
            }
    return by_addr


def load_direct_callees(path):
    """Addresses that appear as the callee of a direct call edge."""
    callees = set()
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            callees.add(row["callee_addr"].lower())
    return callees


def documented_addresses(docs_root):
    """Guest VAs named in prose documents (HYPOTHESIS-free evidence of understanding)."""
    pattern = re.compile(r"FUN_([0-9a-fA-F]{6,8})|0x0*([0-9a-fA-F]{4,8})\b")
    found = set()
    for md in docs_root.rglob("*.md"):
        text = md.read_text(encoding="utf-8", errors="replace")
        for match in pattern.finditer(text):
            hex_part = match.group(1) or match.group(2)
            if len(hex_part) > 8:
                continue
            value = int(hex_part, 16)
            if 0x10000 <= value < 0x4B8000:
                found.add(f"0x{value:08x}")
    return found


def normalize(addr):
    return f"0x{int(addr, 16):08x}"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv", help="coverage CSV from bf2mc_recomp --coverage")
    parser.add_argument("--functions", default=str(FUNCTIONS))
    parser.add_argument("--calls", default=str(CALLS))
    parser.add_argument("--out", default=None, help="write the report to this file too")
    args = parser.parse_args(argv)

    functions = load_functions(args.functions)
    direct_callees = load_direct_callees(args.calls)
    docs = documented_addresses(ROOT / "source_code")

    executed = []
    with open(args.csv, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            executed.append((normalize(row["va"]), int(row["hits"]),
                             normalize(row["first_caller"])))

    if not executed:
        print("FAIL: coverage CSV has no rows", file=sys.stderr)
        return 1

    text_total = sum(1 for info in functions.values() if info["section"] == ".text")
    named_total = sum(1 for info in functions.values() if not info["name"].startswith("FUN_"))
    executed_set = {va for va, _hits, _caller in executed}

    text_hit = [va for va in executed_set
                if functions.get(va, {}).get("section") == ".text"]
    bytes_hit = sum(functions[va]["size"] for va in text_hit if va in functions)
    named_hit = [va for va in executed_set
                 if not functions.get(va, {}).get("name", "FUN_").startswith("FUN_")]
    documented_hit = sorted(executed_set & docs)

    # A function that is never the callee of a direct call, yet executed: the
    # engine reached it through a pointer (vtable/COM/CRT callback). This is the
    # dynamic-dispatch population the static call graph cannot show.
    indirect_only = [va for va in sorted(executed_set)
                     if va not in direct_callees
                     and functions.get(va, {}).get("section") == ".text"]

    lines = []
    emit = lines.append
    emit(f"coverage run: {args.csv}")
    emit(f"functions in map: {len(functions)} (.text {text_total}, named {named_total})")
    emit(f"executed distinct functions: {len(executed_set)}")
    emit(f"  .text executed: {len(text_hit)} = {100.0 * len(text_hit) / text_total:.1f}% "
         f"of .text functions")
    emit(f"  .text bytes executed: {bytes_hit} / {TEXT_BYTES} = "
         f"{100.0 * bytes_hit / TEXT_BYTES:.1f}%")
    emit(f"  named (XDK/CRT) executed: {len(named_hit)}")
    emit(f"  executed AND named in project docs: {len(documented_hit)} = "
         f"{100.0 * len(documented_hit) / max(1, len(executed_set)):.1f}% of executed")
    emit(f"reached only through a pointer (no direct call edge anywhere): "
         f"{len(indirect_only)} = {100.0 * len(indirect_only) / max(1, len(text_hit)):.1f}% "
         f"of executed .text")

    per_section = {}
    for va in executed_set:
        section = functions.get(va, {}).get("section", "?")
        per_section[section] = per_section.get(section, 0) + 1
    emit("executed by section: " + ", ".join(
        f"{name}={count}" for name, count in sorted(per_section.items(),
                                                    key=lambda kv: -kv[1])))

    # Callers of the pointer-only functions show what dispatches them.
    indirect_only_set = set(indirect_only)
    caller_counts = {}
    for va, _hits, caller in executed:
        if va in indirect_only_set:
            caller_counts[caller] = caller_counts.get(caller, 0) + 1
    emit("top dispatch sites (first_caller of pointer-only functions):")
    for caller, count in sorted(caller_counts.items(), key=lambda kv: -kv[1])[:15]:
        info = functions.get(caller, {})
        emit(f"  {caller} x{count} {info.get('name', '?')}")

    emit("")
    emit("sample of pointer-only functions (up to 40):")
    for va in indirect_only[:40]:
        info = functions.get(va, {})
        emit(f"  {va} {info.get('name', '?')} size={info.get('size', 0)}")

    report = "\n".join(lines)
    print(report)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report + "\n", encoding="utf-8", newline="\n")
        print(f"report written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
