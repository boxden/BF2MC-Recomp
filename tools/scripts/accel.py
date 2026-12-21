#!/usr/bin/env python3
"""Accelerator for the "decompilation -> code" cycle (AGENTS.md §7).

`cycle.py` is the contract: it ranks the next target, prints the bytes, wires a new
translation into the build and runs the gate. What it does not do is the reading around a
target, and the bookkeeping the gate then rejects. This module does exactly those two things.

  brief      one command, one dossier: the listing, the digest, every call site with the
             argument shapes it pushes, the data references, the address neighbourhood, the
             derived ABI, a shape classification, plus a starter comparator and probe to edit.
  wire       the five-place edit of the differential stand (comparator, totals row, all[],
             names[], probe table) as one atomic write: the alignment is verified after the
             edit and nothing is written if the check fails.
  preflight  the static half of `gate`, without a build: the parallel arrays, the probe table,
             registration in header/registry/CMake, the recorded versus derived ABI, the
             parameter count the ABI stub hands each `kThiscallN` translation, the document
             drift, and the fixture hazards that turn a correct stand into a false
             "probe without translation" report.
  queue      pre-analyse the next candidates, so the reading is already done when you start.
  pick       rank every untranslated body by its own bytes: what decodes cleanly, what needs
             an x87 or TEB or RWX fixture, and how the tiers of difficulty divide up.
  coverage   count the eligible pool by house pattern and by what stands between each body and
             the stand -- already translated, drafted with zero TODO, or the `draftbody.py`
             rule it still owes, with the bytes behind each. The pattern whose recogniser frees
             the most bodies is the one to write next, and the buckets must sum to the pool.
             `--rank` turns that into the backlog a lane is picked from: every owed rule priced
             by the bodies one lane-week of it buys (`buy`), the mean number of separate drafter
             decisions its members still carry (`dec`), their median size (`med`) and the cost
             those two make, so the ranking is bytes per unit of lane work rather than bytes
             behind one rule; `--blockers` prints the exact refusal strings that hold the top
             rules' members back, so a lane is briefed from the output instead of the drafter.
  hot        turn a runtime coverage CSV into the next crop: what the guest executed, what of
             it is still untranslated, ranked by hits -- the profile instead of the address
             order. `pick --hot <csv>` orders the queue the same way.
  shape      name the house pattern of one body and emit its C++ line, its fixture recipe and
             its mutation rows -- the mechanical half of §7.3 and §7.6, still to be confirmed.
  batch      translate a whole shared-helper family in one pass: scaffold with the ABI the
             epilogue bytes show, write the `shape` body, `brief`, `wire` -- one build, one
             gate and one EV id for every mechanical member instead of one per body.
  sweep      prove a whole batch: `mutate --sweep-only` for every member, with `--batch`
             putting every member's mutations into one binary, so a 40-body crop costs three
             builds instead of one per mutation. A member that catches nothing is reported as
             not proven; nothing is quiet on its behalf.
  family     collapse the per-member stand wrappers of one shared helper into one member
             table plus a loop, and prove the collapse by holding the stand to the same case
             count: `all[]` is re-pointed at the new totals array, `names[]` is untouched, and
             the file is restored if the build or any case moves.
  book       the bookkeeping the gate rejects: append the EVIDENCE section, insert the TODO
             entry, run `cycle.py sync --write`, rewrite the README figures, then re-check.

Nothing here decides meaning. `brief` reports what the bytes say; the starter fixture says
TODO where a human has to design a case; `wire` refuses to guess a symbol name it cannot find.

Usage:
  python tools/scripts/accel.py brief 0x0006F160
  # edit assets/logs/accel/0006f160/comparator.cpp, then:
  python tools/scripts/accel.py wire 0x0006F160 --dry-run
  python tools/scripts/accel.py wire 0x0006F160
  python tools/scripts/accel.py preflight
  python tools/scripts/accel.py queue --limit 5
  python tools/scripts/accel.py pick --limit 15
  python tools/scripts/accel.py coverage --json
  python tools/scripts/accel.py coverage --rank --limit 10
  python tools/scripts/accel.py coverage --blockers --limit 3
  python tools/scripts/accel.py hot --csv assets/coverage/menu_2026-11-02.csv
  python tools/scripts/accel.py batch --ns state --ev EV-0388 --dry-run
  python tools/scripts/accel.py shape 0x00063FD0
  python tools/scripts/accel.py sweep --ev EV-0396 --batch
  python tools/scripts/accel.py family --helper CompareGlobalStoreDword --dry-run
  python tools/scripts/accel.py book --target 0x0006F160 --dry-run

Exit codes: 0 clean, 1 a check failed, 2 usage or environment error.
"""

import argparse
import atexit
import bisect
import difflib
import datetime
import hashlib
import json
import os
import re
import statistics
import struct
import subprocess
import sys
import textwrap
import time
from itertools import chain
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

import cycle  # noqa: E402  (after sys.path; the module only defines constants and functions)
import decodecache  # noqa: E402  (shared decode results; see that module's docstring)
import workers  # noqa: E402  (the process pool; see that module's docstring)
import standsplit  # noqa: E402  (which shard owns a comparator; see that module's docstring)
import hle_patches  # noqa: E402  (guest code the runtime patches in place)

run_tool = getattr(cycle, "py")  # `cycle.py` is a file name here, not an attribute
ROOT = cycle.ROOT
DIFF_CPP = cycle.DIFF_CPP


def write_text(path, text):
    """`Path.write_text` with a retry, for every file this module writes.

    A crop rewrites the same shared header (`obj.h`), registry and stand hundreds of times in a
    few minutes and any scanner holding one of them open for a moment makes the open fail with
    `OSError: [Errno 22] Invalid argument` -- transient, not a defect in the text. The failure
    that matters is the rollback path: it restores four files in a row, and when the first of
    them throws, the tree is left half-unscaffolded with no way to tell which bodies survived.
    `cycle.retrying_write` is the one implementation; nothing here duplicates it.
    """
    cycle.retrying_write(path, text)


def write_bytes(path, payload):
    """`Path.write_bytes` with a retry, for the CRLF-preserving writers (`EVIDENCE.md`, `TODO.md`)."""
    cycle.retrying_write_bytes(path, payload)


def diff_source_files():
    """Every `.cpp` the stand is written in, `diff.cpp` first.

    The stand is one file until the fleet needs it split: probes leave `diff.cpp` for
    `probes_core.cpp`, and a check that reads only `diff.cpp` then counts a fraction of them and
    reports the rest as missing. Globbing the directory keeps `preflight` honest whatever the split
    names its files, and `diff.cpp` stays first so its line numbers do not move.
    """
    files = [DIFF_CPP]
    rest = [path for path in sorted(chain(DIFF_CPP.parent.glob("*.cpp"), DIFF_CPP.parent.glob("*.h")))
            if path != DIFF_CPP]
    return [path for path in files + rest if path.exists()]


def stand_parts(core=None):
    """The stand's translation units, its core first, as `(path, text)` pairs.

    `standsplit.py` divides the stand into `diff.cpp` (the `run()` core), `diff_patch.cpp` (the
    probe table) and `diff_stand_N.cpp` (the comparators, by name); a monolithic `diff.cpp` is one
    part. Header units are left out on purpose: `diff_stand.h` carries a prototype for every
    comparator, so reading it into the concatenation would make each duplicate check below report
    the comparator as already defined. The parts are joined with no separator — each one ends with
    a newline — so no anchor can match across a file boundary that a unit does not cross.
    """
    core = Path(core) if core else DIFF_CPP
    parts = [(core, read_text(core))]
    patch = core.parent / "diff_patch.cpp"
    if patch.exists() and patch != core:
        parts.append((patch, read_text(patch)))
    shards = [path for path in core.parent.glob("diff_stand_*.cpp")]
    shards.sort(key=lambda path: int(re.findall(r"\d+", path.name)[-1]))
    parts.extend((path, read_text(path)) for path in shards if path != core)
    return parts
def stand_header(core=None):
    """The generated header, when the stand is split, as a `(path, text)` pair.

    `diff_stand.h` holds the prototype of every comparator, because a comparator now lives in a
    different translation unit from the `run()` that calls it. The header is kept out of
    `stand_parts()` (see there) but a write that adds a comparator still has to add its prototype,
    and the block is regenerated in sorted order by `standsplit.py`, so the row inserted below is
    the same one the next `--write` would emit.
    """
    core = Path(core) if core else DIFF_CPP
    header = core.parent / "diff_stand.h"
    return (header, read_text(header)) if header.exists() else None


def effect_table_path(core=None):
    """The stand part that carries `kCompareEffectFamily`.

    `standsplit.py` moves a shared fixture out of `diff.cpp`, so on a split tree the effect rows
    are appended to `diff_stand.h` and only a monolithic tree still keeps the table in `diff.cpp`.
    Reading `diff.cpp` unconditionally ended a wave with `ValueError: substring not found`
    *after* nine members had already been scaffolded, written and registered (EV-5335), which
    left the tree half-applied; the caller now asks the tree where the table is.
    """
    header = stand_header(core)
    for path in [Path(core) if core else DIFF_CPP] + ([header[0]] if header else []):
        try:
            if EFFECT_TABLE in read_text(path):
                return path
        except OSError:
            continue
    raise SystemExit(f"[effect] no effect table in diff.cpp or diff_stand.h -- "
                     f"run standsplit.py --check")


def shard_units(text):
    """The top-level units of one stand part, scanned the same way `standsplit` scans them.

    Reusing `scan_units`/`classify`/`proto_id` matters: the writer only passes `--check` when what
    it emits reads back identically, and emission orders the comparators by `(name, signature)`.
    A comparator appended to the end of a shard is therefore a difference the next `--write`
    repairs by moving it, which is not idempotent.
    """
    opened = text.find(standsplit.NS_OPEN)
    if opened < 0:
        return None
    body = text.find("{", opened)
    close = text.rfind(standsplit.NS_CLOSE)
    if body < 0 or close < 0:
        return None
    return standsplit.scan_units(text, body + 1, close)


def unit_order(text, unit):
    """The sort key `standsplit.Model.outputs` uses: the name first, then the signature."""
    return (standsplit.classify(text, unit)[1], standsplit.proto_id(text, unit))


FUNC_DIR = cycle.FUNC_DIR
REGISTRY = cycle.REGISTRY
CMAKE = cycle.CMAKE
EVIDENCE = cycle.EVIDENCE
DECOMP_DIR = cycle.DECOMP_DIR
TODOS = ROOT / "TODO.md"
README = ROOT / "README.md"
WORK = ROOT / "assets" / "logs" / "accel"
LOG_DIR = ROOT / "assets" / "logs"


def speed_log_path(stem: str) -> Path:
    return LOG_DIR / f"{stem}.txt"


# ---------------------------------------------------------------------------------------
# A tiny C++ reader: comments and literals are skipped, braces/brackets are counted
# ---------------------------------------------------------------------------------------
def skip_noise(text, i):
    """Index after the comment or literal that starts at `i`, or `i` itself."""
    n = len(text)
    if text.startswith("//", i):
        j = text.find("\n", i)
        return n if j < 0 else j
    if text.startswith("/*", i):
        j = text.find("*/", i + 2)
        return n if j < 0 else j + 2
    ch = text[i]
    if ch in "\"'":
        j = i + 1
        while j < n:
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == ch:
                return j + 1
            j += 1
        return n
    return i


_BLOCK_TOKENS = re.compile(r"[{}]|//|/\*|[\"']")
_TOP_TOKENS = re.compile(r"[(){}\[\],]|//|/\*|[\"']")


def block_end(text, open_index):
    """Index of the `}` that closes the `{` at `open_index`.

    Only a brace, a comment opener or a quote can matter, and a quote or comment always starts
    before any brace it hides, so a scanner that jumps to the next token is equivalent to one
    that calls `skip_noise` on every character (which is what `preflight` spent 10 of its
    seconds doing).
    """
    depth = 0
    i = open_index
    n = len(text)
    while i < n:
        m = _BLOCK_TOKENS.search(text, i)
        if m is None:
            break
        i = m.start()
        j = skip_noise(text, i)
        if j != i:
            i = j
            continue
        if text[i] == "{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced braces")


def split_top_level(body):
    """The comma-separated items of an initializer, at bracket depth 0."""
    items = []
    current = []
    depth = 0
    i = 0
    n = len(body)
    while i < n:
        m = _TOP_TOKENS.search(body, i)
        if m is None:
            current.append(body[i:])
            break
        if m.start() > i:
            current.append(body[i:m.start()])
            i = m.start()
        j = skip_noise(body, i)
        if j != i:
            if body[i:i + 2] in ("//", "/*"):
                current.append(" ")
            else:
                current.append(body[i:j])
            i = j
            continue
        ch = body[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            items.append("".join(current))
            current = []
        else:
            current.append(ch)
        i += 1
    tail = "".join(current)
    if tail.strip():
        items.append(tail)
    return items


def clean(text, strings=False):
    """The text without comments (`strings` keeps literals, otherwise drops them)."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == ch:
                    j += 1
                    break
                j += 1
            if strings:
                out.append(text[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


TABLES = {
    "probes": r"std::vector<Probe>\s+probes\s*=\s*\{",
    "all": r"const Totals\*\s+all\[\]\s*=\s*\{",
    "names": r"const char\*\s+names\[\]\s*=\s*\{",
}


def table_bounds(text, key):
    m = re.search(TABLES[key], text)
    if m is None:
        return None
    open_index = m.end() - 1
    return open_index, block_end(text, open_index)


def totals_symbols(text):
    """The `&symbol` entries of `all[]`, comments removed."""
    bounds = table_bounds(text, "all")
    if bounds is None:
        return []
    body = text[bounds[0] + 1:bounds[1]]
    return [clean(item).strip().lstrip("&").strip() for item in split_top_level(body)
            if clean(item).strip().lstrip("&").strip()]


def group_names(text):
    """The strings of `names[]`, in order."""
    bounds = table_bounds(text, "names")
    if bounds is None:
        return []
    body = clean(text[bounds[0] + 1:bounds[1]], strings=True)
    return [m.group(1) for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', body)]


PROBE_ENTRY = re.compile(r'\{\s*0x([0-9a-fA-F]{8})u\s*,\s*"((?:[^"\\]|\\.)*)"')


def probes(text):
    """(va, name, is_lambda) for every entry of the probe table, in order."""
    bounds = table_bounds(text, "probes")
    if bounds is None:
        return []
    out = []
    for item in split_top_level(text[bounds[0] + 1:bounds[1]]):
        m = PROBE_ENTRY.search(item)
        if m is None:
            continue
        call = re.match(r",\s*\[", item[m.end():])
        out.append((int(m.group(1), 16), m.group(2), bool(call)))
    return out


_PROBE_TAIL = re.compile(r'[^"\\]*(?:\\.[^"\\]*)*"\s*,?\s*(\S?)', re.S)


def probe_hazards(text):
    """`{0x........u, "text"` matches that `cycle.py gate` reads as probes but are not.

    `gate` extracts the probe list with a regular expression over the whole file, so a case
    table that spells an address/label pair the same way is reported as "a probe without a
    translation" (and shifts the count). The table must use plain word arrays instead.
    """
    bounds = table_bounds(text, "probes")
    inside = (bounds[0], bounds[1]) if bounds else (-1, -1)
    bad = []
    for m in re.finditer(r'\{\s*0x([0-9a-fA-F]{8})u\s*,\s*"', text):
        # `match` with `pos` instead of a `text[m.end():]` slice: the slice copied the rest of
        # the file for every match, which is quadratic on the 10 MB stand.
        after = _PROBE_TAIL.match(text, m.end())
        is_probe_shape = bool(after) and after.group(1) == "["
        in_table = inside[0] < m.start() < inside[1]
        if not is_probe_shape:
            line = text.count("\n", 0, m.start()) + 1
            bad.append((line, text[m.start():m.start() + 40].replace("\n", " "),
                        "outside the probe table" if not in_table else "entry is not a lambda"))
    return bad

# ---------------------------------------------------------------------------------------
# bookkeeping shared by the commands
# ---------------------------------------------------------------------------------------
_FUNC_ROWS = {}


def _index():
    """`functions_sp.csv` indexed by VA, built once per process: `batch` asks for hundreds of
    bodies and a pass over 21 709 rows per body would dominate the run."""
    if not _FUNC_ROWS:
        for row in cycle.read_csv(cycle.FUNCS_CSV):
            try:
                _FUNC_ROWS[int(row["addr"], 0)] = row
            except (KeyError, ValueError):
                continue
    return _FUNC_ROWS


def function_row(va):
    return _index().get(va)


def caller_rows(va):
    out = []
    for row in cycle.read_csv(cycle.CALLS_CSV):
        try:
            if int(row.get("caller_addr", "0x0"), 0) == va:
                out.append(row)
        except ValueError:
            continue
    return out


def neighbour_rows(va):
    rows = []
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        try:
            rows.append((int(row["addr"], 0), row))
        except (KeyError, ValueError):
            continue
    rows.sort()
    before = after = None
    for index, (addr, row) in enumerate(rows):
        if addr == va:
            before = rows[index - 1] if index else None
            after = rows[index + 1] if index + 1 < len(rows) else None
            break
    return before, after


def meta_facts(va):
    path = cycle.meta_path(va)
    facts = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            facts[key.strip()] = value.strip()
    return facts


def walk_shape(rows):
    """What the instructions do to the flow, in words a name can be chosen from."""
    tags = []
    if not rows:
        return tags
    # A `jmp [reg+disp]` anywhere in the body hands control to a virtual slot; the callee
    # returns to *our* caller, so the translation must end in `jmp`, never in `call`+`ret`.
    slots = [(a, insn) for a, insn in rows
             if re.match(r"JMP\s+(?:DWORD PTR )?\[", insn.upper())]
    for addr, insn in slots:
        tags.append(f"virtual tail dispatch at `{addr:08X}`: `{insn}` — the callee returns to "
                    f"the caller of this function, so the translation must `jmp` through the "
                    f"slot, not `call` it")
    last = rows[-1][1].upper()
    if last.startswith("JMP ") and rows[-1][0] not in {a for a, _i in slots}:
        tags.append("tail jump to another guest address")
    elif last.startswith("RET"):
        tags.append(f"returns ({last})")
    branches = [a for a, insn in rows
                if re.match(r"J(?:Z|NZ|E|NE|A|AE|B|BE|G|GE|L|LE|C|NC|O|NO|S|NS)\b", insn.upper())]
    if branches:
        tags.append(f"{len(branches)} conditional branch(es) over {len(rows)} instruction(s)")
    backwards = []
    for addr, insn in rows:
        m = re.search(r"\bJ\w+\s+0x([0-9a-fA-F]+)", insn)
        if m and int(m.group(1), 16) < addr:
            backwards.append(addr)
    if backwards:
        tags.append(f"{len(backwards)} backward jump(s): the body has a loop")
    return tags


def group_stem(info):
    """`RCF_Obj_ClearField0C` -> `obj_clear_field0c` (the symbol names used in diff.cpp)."""
    return cycle.stand_totals_name(info["name"])[: -len("_totals")]


def strip_starter_header(text):
    """Drops the `accel.py brief` banner a starter carries, so it never enters `diff.cpp`."""
    lines = text.splitlines()
    start = 0
    while start < len(lines) and (not lines[start].strip() or lines[start].lstrip().startswith("//")):
        start += 1
    header = "\n".join(lines[:start])
    if "accel.py brief" not in header:
        return text
    return "\n".join(lines[start:]).lstrip("\n")


def capture(script, *args, limit=None, timeout=None):
    """Runs a helper and returns its output as one block of text."""
    try:
        proc = run_tool(script, *args, timeout=timeout)
    except Exception as exc:  # a helper that is missing or hangs must not abort the dossier
        return f"({script} did not run: {exc})"
    text = "\n".join(part for part in (proc.stdout or "", proc.stderr or "") if part.strip())
    lines = [line.rstrip() for line in text.splitlines()]
    if limit and len(lines) > limit:
        lines = lines[:limit] + [f"... {len(lines) - limit} more line(s); run the tool directly"]
    return "\n".join(lines).strip()


# ---------------------------------------------------------------------------------------
# brief
# ---------------------------------------------------------------------------------------
ADAPTERS = {
    "kCdecl": "plain `jmp`: the arguments already form a `__cdecl` frame",
    "kStdcall": "plain `jmp`: the arguments are already on the stack and the guest's `ret n` "
                "cleans them",
    "kThiscall0": "plain `jmp`: ECX already holds the object",
    "kFastcall1": "the stub re-pushes ECX, EDX and the stack word into a `__cdecl` frame, so "
                  "the translation is `__cdecl F(self, edx_word, stack_word)`",
}


def proto_hint(calling, stack_args):
    """The prototype `cycle.py scaffold` writes for this body, with the name left open."""
    if calling == "__fastcall":
        return "uint32_t __fastcall <Name>(uint32_t self_va);"
    params = ", ".join(f"uint32_t arg{index + 1}" for index in range(stack_args))
    return f"uint32_t {calling} <Name>({params});"


def adapter_for(abi):
    """How `patch.cpp` turns the recorded Abi into a call into the translation."""
    if abi in ADAPTERS:
        return ADAPTERS[abi]
    m = re.match(r"kThiscall(\d+)$", abi)
    if m and int(m.group(1)) == 1:
        return ("`mov edx,[esp+4]` then `call` and `ret 4`: the stack word arrives in EDX, so "
                "the translation is `__fastcall F(self, a)`")
    if m:
        n = int(m.group(1))
        return (f"`EmitStackArgsStub(..., {n})` re-pushes the object and the {n} stack words "
                f"into a `__cdecl` frame, so the translation is `__cdecl F(self, a1, ...)`")
    return "(no adapter known for this Abi)"


INFO_ABI = re.compile(r"kInfo\w*\s*\{(.*?)Abi::(k\w+)", re.S)
DEFINITION = re.compile(r"^[ \t]*(?:[A-Za-z_][\w:<>]*[ \t]+)+(?:__[a-z]+[ \t]+)?"
                        r"(RCF_\w+)[ \t]*\(([^;{]*)\)[ \t]*\{?")
_TRANSLATION_INDEX = None


def translation_index():
    """Every translation with the Abi it recorded and the prototype it was given."""
    global _TRANSLATION_INDEX
    if _TRANSLATION_INDEX is not None:
        return _TRANSLATION_INDEX
    rows = []
    for va, info in sorted(cycle.translations().items()):
        text = info["path"].read_text(encoding="utf-8", errors="replace")
        m = INFO_ABI.search(text)
        proto = ""
        for line in text.splitlines():
            if line.lstrip().startswith("//"):
                continue
            d = DEFINITION.match(line)
            if d and d.group(1) == info["name"]:
                proto = line.strip().rstrip("{").strip()
                break
        rows.append({"va": va, "name": info["name"], "abi": m.group(2) if m else "",
                     "proto": proto, "file": info["path"].name})
    _TRANSLATION_INDEX = rows
    return rows


def namespace_rows():
    """The `--ns` choices, each with the number of translations its header already has."""
    rows = []
    for ns, header in sorted(cycle.NS_HEADER.items()):
        path = FUNC_DIR / header
        count = 0
        if path.is_file():
            count = len(re.findall(r"extern const Function",
                                   path.read_text(encoding="utf-8", errors="replace")))
        rows.append((ns, count))
    return rows


def render_brief(va):
    info = cycle.translations().get(va)
    row = function_row(va) or {}
    meta = meta_facts(va)
    rows, writes, reads, calls, constants, watch, labels = cycle.digest_rows(va)
    if not rows:
        return None, None
    signature = cycle.guest_signature(va)
    calling, types, stack_args, uses_ecx, notes = signature
    pointer = ", ".join(types) if types else "void"
    abi = ("kThiscall%d" % stack_args if calling == "__fastcall"
           else "kStdcall" if calling == "__stdcall" else "kCdecl")
    before, after = neighbour_rows(va)
    call_rows = caller_rows(va)
    direct = sum(1 for site in calls if site[2] == "direct")
    indirect = len(calls) - direct

    stem = group_stem({"name": info["name"]}) if info else None
    ns_hint = None
    for cand in (before, after):
        if not cand:
            continue
        other = cycle.translations().get(cand[0])
        if not other:
            continue
        # `RCF_<Lib>_<Verb>`: the namespace is the middle part, not the file stem.
        parts = other["name"].split("_")
        if len(parts) > 2 and parts[1].lower() in cycle.NS_HEADER:
            ns_hint = parts[1].lower()
            break

    out = []
    add = out.append
    add(f"# Brief — {va:#010x}" + (f" ({info['ev']}, {info['name']})" if info else ""))
    add("")
    add(f"Generated by `tools/scripts/accel.py brief {va:#010x}` at "
        f"{datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}.")
    add("Every number below is read from the image, the listing or the legacy census "
        "(AGENTS.md §2); nothing here is inferred from a symptom.")
    add("")
    add("## 0. Start here")
    add("")
    add("```")
    add(f"python tools/scripts/cycle.py scaffold {va:#010x} --name RCF_<Ns>_<Verb> "
        f"--ns <ns> --ev EV-XXXX --abi {abi}")
    add("```")
    add("")
    add(f"- `scaffold` derives the header prototype from these bytes: "
        f"`{proto_hint(calling, stack_args)}`; use `--proto` only to give the argument a name "
        f"the callers justify")
    add(f"- adapter for `{abi}` (`src/recomp/patch.cpp`): {adapter_for(abi)}")
    precedents = [item for item in translation_index() if item["abi"] == abi and item["proto"]]
    precedents.sort(key=lambda item: (len(item["proto"]), item["name"]))
    for item in precedents[:3]:
        add(f"- same `Abi::{abi}` already translated: `{item['proto']}` "
            f"(`{item['file']}`, `{item['va']:#010x}`)")
    if not precedents:
        add(f"- no existing translation records `Abi::{abi}`: the adapter above is the only "
            f"reference")
    add("- `--ns` choices, with the number of translations each header already has: "
        + ", ".join(f"`{ns}`({count})" for ns, count in namespace_rows()))
    if ns_hint:
        add(f"- this body sits next to `{ns_hint}` work, so `--ns {ns_hint}` is the likely fit")
    add("")
    add("## 1. Facts")
    add("")
    add(f"- address `{va:#010x}`, size {row.get('size_bytes', meta.get('size', '?'))} B, "
        f"section `{row.get('section', '?')}`")
    add(f"- sha256 `{meta.get('sha256', '?')}`")
    add(f"- instructions {row.get('instructions', len(rows))}, call sites "
        f"{row.get('call_sites', len(call_rows))}, caller sites "
        f"{row.get('caller_sites', '?')}, indirect call sites "
        f"{row.get('indirect_call_sites', '?')}")
    if info:
        add(f"- already translated: `{info['name']}` in `{info['path'].name}`")
    else:
        add("- not translated yet")
    if before:
        other = cycle.translations().get(before[0])
        add(f"- previous neighbour `{before[0]:#010x}` {before[1].get('size_bytes')} B "
            f"{('= ' + other['name']) if other else '(not translated)'}")
    if after:
        other = cycle.translations().get(after[0])
        add(f"- next neighbour `{after[0]:#010x}` {after[1].get('size_bytes')} B "
            f"{('= ' + other['name']) if other else '(not translated)'}")
    add("")
    add("## 2. Listing")
    add("")
    add("```asm")
    for addr, insn in rows:
        add(f"{addr:08X}  {insn}")
    add("```")
    add("")
    add("## 3. Digest")
    add("")
    add("```")
    add(capture("cycle.py", "digest", f"{va:#010x}"))
    add("```")
    add("")
    add("## 4. Shape")
    add("")
    add(f"- ABI from the epilogue: `{calling}` with {stack_args} stack word(s)"
        f"{' and ECX' if uses_ecx else ''} -> **{abi}**")
    for note in notes:
        add(f"- note: {note}")
    add(f"- outgoing calls: {len(calls)} site(s), {direct} direct, {indirect} through a slot"
        + (f", targets " + ", ".join(f"{c:#010x}" for _a, c, _k in calls[:6] if c)
           if direct else ""))
    add(f"- memory writes: {len(writes)}, reads: {len(reads)}")
    for tag in walk_shape(rows):
        add(f"- {tag}")
    add("")
    if writes or reads:
        add("### Operands the body touches")
        add("")
        add("| role | kind | width | direction | mnemonic | at |")
        add("|---|---|---|---|---|---|")
        for role, kind, width, direction, mnemonic, addr in (writes + reads)[:24]:
            add(f"| {role} | {kind} | {width} | {direction} | {mnemonic} | `{addr:08X}` |")
        add("")
    demands = [(target, callee_demands(target, disassembler()))
               for _a, target, kind in calls if kind == "direct" and target]
    if demands:
        add("### What the callees demand from the fixture")
        add("")
        add("A leaf over the object's own fields needs a block of the right size; a walk over a "
            "container needs that container built first, at the displacement listed here. "
            "`w`/`r` is the direction of the access.")
        add("")
        add("| callee | pops | self fields it touches | outgoing |")
        add("|---|---|---|---|")
        for target, demand in demands:
            if demand is None:
                add(f"| `{target:#010x}` | ? | outside the image | ? |")
                continue
            spots = sorted(demand["fields"].items(), key=lambda item: (item[0][0], item[0][1]))
            touched = ", ".join(
                f"+{displacement:#04x} {'w' if direction == 'write' else 'r'}"
                for (displacement, direction), _n in spots[:10]) or "none"
            if len(spots) > 10:
                touched += f", {len(spots) - 10} more"
            outgoing = f"{demand['calls']}"
            if demand["indirect"]:
                outgoing += f" ({demand['indirect']} through a slot)"
            add(f"| `{target:#010x}` | {demand['pops']} | {touched} | {outgoing} |")
        add("")
    if constants:
        add("### Immediates")
        add("")
        for addr, value, note in constants[:12]:
            add(f"- `{value:#010x}` at `{addr:08X}`: {note}")
        add("")
    add("## 5. Call sites (who calls it and with what)")
    add("")
    add("```")
    add(capture("callargs.py", "game/Default.xbe", f"{va:#010x}", limit=120))
    add("```")
    add("")
    add("## 6. References")
    add("")
    add("Data references (`callers.py --kind mem`) and literal address bytes "
        "(`xref.py --no-disasm`). A function reached only by `E8 rel32` calls shows 0 here: "
        "that is expected, not a missing caller.")
    add("")
    add("```")
    add(capture("callers.py", f"{va:#010x}", "--kind", "mem", limit=40))
    add("```")
    add("")
    add("```")
    add(capture("xref.py", "game/Default.xbe", f"{va:#010x}", "--no-disasm", limit=40))
    add("```")
    add("")
    add("## 7. Stand starter")
    add("")
    add(f"- `{WORK.name}/{va:08x}/comparator.starter.cpp` — the comparator skeleton (generated)")
    add(f"- copy it into `{WORK.name}/{va:08x}/comparator.cpp` and fill the cases in; the")
    add(f"  patch-layer probe comes from `{WORK.name}/{va:08x}/probe.starter.cpp`")
    add(f"- then `python tools/scripts/accel.py wire {va:#010x}` performs the five-place edit")
    add("")
    add("## 8. Checklist (AGENTS.md §7.1)")
    add("")
    add(f"1. listing: `python tools/scripts/decomp.py fetch {va:#010x}` and read the `.asm.txt`")
    add(f"2. scaffold: `python tools/scripts/cycle.py scaffold {va:#010x} --name RCF_"
        f"{(ns_hint or 'ns').title()}_... --ns {ns_hint or 'ns'} --ev EV-XXXX`")
    add("3. body: one line per instruction, same widths, same order")
    add("4. ABI: from the epilogue above, never from the decompilation")
    add("5. registration: `scaffold` does the header, registry and CMake rows")
    add(f"6. stand: edit the two files in §7, then `accel.py wire {va:#010x}`, then "
        f"`cycle.py gate` and `cycle.py mutate {va:#010x} --sweep-only`")
    add("7. documents: write `assets/logs/accel/<va>/evidence.md` and `todo.md`, then "
        "`accel.py book --target <va>`")
    add("")
    return "\n".join(out) + "\n", {"info": info, "signature": signature}


# The families whose stand already exists once in diff.cpp as a shared helper. A body in one of
# them needs no hand-written cases: the grid is in the helper, so every member of the family is
# compared the same way, and a new member cannot quietly get a weaker stand than its siblings.
FIELD_HELPERS = {"get-dword": ("CompareObjGetFieldDword", "Field38Fn"),
                 "set-global-dword": ("CompareGlobalStoreDword", "VoidFn0"),
                 "get-global-dword": ("CompareGlobalLoadDword", "GetDwordFn0"),
                 "lea-self": ("CompareLeaSelfDword", "LeaSelfFn"),
                 "set-arg-global-dword": ("CompareGlobalStoreArgDword", "StoreArgFn1"),
                 "set-arg-global-byte": ("CompareGlobalStoreArgByte", "StoreArgFn1"),
                 "set-dword": ("CompareObjStoreImmediate", "ObjStoreFn"),
                 # One width narrower, same stand shape: a byte field inside a dword block, a
                 # byte of `.data` with three sentinels above it (EV-0405).
                 "set-byte": ("CompareObjStoreByteImmediate", "ObjStoreFn"),
                 "set-global-byte": ("CompareGlobalStoreByteImmediate", "VoidFn0"),
                 # The sub-dword loads answer in AL/AX and leave the rest of EAX to the caller,
                 # so both sides run through a `naked` wrapper that seeds EAX and the whole
                 # dword is compared (EV-0406). The width argument is appended by
                 # `family_starter`, and the body is asm -- see `shape_body`.
                 "get-byte": ("CompareObjLoadSubDword", "Field38Fn"),
                 "get-word": ("CompareObjLoadSubDword", "Field38Fn"),
                 "get-byte-unsigned": ("CompareObjLoadSubDword", "Field38Fn"),
                 "get-word-unsigned": ("CompareObjLoadSubDword", "Field38Fn"),
                 "get-byte-signed": ("CompareObjLoadSubDword", "Field38Fn"),
                 "get-word-signed": ("CompareObjLoadSubDword", "Field38Fn"),
                 # The two shapes whose whole behaviour is the answer: the stand has no memory to
                 # plant, so both share the comparator that decodes the constant out of the body.
                 "return-imm": ("CompareConstReturn", "GetDwordFn0"),
                 "return-zero": ("CompareConstReturn", "GetDwordFn0"),
                 "self-return": ("CompareEchoSelf", "LeaSelfFn")}

# The sub-dword loads split by what the instruction does to the rest of EAX: `8A`/`66 8B` write
# the low byte/word only (the caller's top bits survive), `0F B6`/`0F B7` zero-extend into all
# of EAX, `0F BE`/`0F BF` sign-extend. The comparator has one expectation per case, so the
# translation has to reproduce the whole dword -- that is what the naked body can do and a
# plain `uint8_t` return cannot.
SUBDWORD_WIDTHS = {"get-byte": "kByte", "get-word": "kWord",
                   "get-byte-unsigned": "kByteZero", "get-word-unsigned": "kWordZero",
                   "get-byte-signed": "kByteSigned", "get-word-signed": "kWordSigned"}

# The families whose bodies carry the `push ebp; mov ebp,esp` frame, measured from the bytes:
# a member takes its argument at `[ebp+8]` or pops it, so it has to build a frame. The global
# *store* and *load* families do not -- `mov [imm32],imm32; ret` (11 B), `mov eax,[imm32]; ret`
# (6 B) -- and pre-filtering them by the frame bytes hides every member of the family.
FRAMED_SHAPES = {"set-arg-global-dword", "set-arg-global-byte"}


def translation_ns(info):
    """The namespace the scaffold used, read back out of the translation source."""
    text = Path(info["path"]).read_text(encoding="utf-8")
    found = re.search(r"^namespace\s+([\w:]+)\s*\{", text, re.MULTILINE)
    return found.group(1) if found else None


def family_starter(va, name, tpl):
    """The finished comparator, totals row and probe row for a shared-helper family.

    Returns None when the body is not in such a family, or when the translation does not exist
    yet: the comparator has to name `&ns::RCF_...`, which only the scaffold provides.
    """
    if not tpl:
        return None
    import xbe as xbe_module

    row = function_row(va)
    if row is None:
        return None
    size = int(row["size_bytes"])
    try:
        image = xbe_module.Xbe(str(IMAGE))
        offset = image.va_to_off(va)
        raw = image.data[offset:offset + size]
    except (ValueError, AssertionError):
        return None
    cap = disassembler()
    if not cap:
        return None
    shape = recognise(decodecache.full(va, raw))
    if not shape or shape["id"] not in FIELD_HELPERS:
        return None
    info = cycle.translations().get(va)
    if info is None or not info["name"].startswith("RCF_"):
        return None
    ns = translation_ns(info)
    if not ns:
        return None
    helper, fn_type = FIELD_HELPERS[shape["id"]]
    call = (f"  return {helper}(original, &{ns}::{info['name']}")
    totals_row = (f"  const Totals {tpl['totals']} = {tpl['comparator_name']}(\n"
                  f"      reinterpret_cast<{fn_type}>(static_cast<uintptr_t>"
                  f"(0x{va:08X}u)));")
    if shape["id"] == "get-dword":
        disp = shape["disp"]
        if disp % 4:
            return None  # the probe writes `words[disp/4]`: a byte offset would land elsewhere
        block = max(0x80, -(-(disp + 8) // 0x10) * 0x10)
        call += f", \"field_{disp:x}\", {disp:#x}u, {block:#x}u);"
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         Scratch self({block:#x});\n"
            f"         for (size_t i = 0; i < self.words.size(); ++i) {{\n"
            f"           self.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);\n"
            f"         }}\n"
            f"         self.words[{disp // 4:#x}] = 0x5A5A5A5Au;  // +{disp:#x}\n"
            f"         self.words[{disp // 4 - 1:#x}] = 0x11110000u;  // +{disp - 4:#x}\n"
            f"         self.words[{disp // 4 + 1:#x}] = 0x22220000u;  // +{disp + 4:#x}\n"
            f"         return reinterpret_cast<uint32_t(__fastcall*)(uint32_t)>(\n"
            f"                    static_cast<uintptr_t>(0x{va:08X}u))(self.va) *\n"
            f"                    3u +\n"
            f"                self.words[{disp // 4 - 1:#x}] + "
            f"self.words[{disp // 4 + 1:#x}];\n"
            f"       }}}},")
    elif shape["id"] == "get-global-dword":
        # The load reads a fixed word of the image: the comparator plants three words there and
        # expects the answer to be each of them, so a constant or a neighbouring word cannot pass.
        address = shape["address"]
        if address % 4 or not 4 <= address < 0x4A7760:
            return None  # the comparator writes `address +/- 4`: it must be a mapped dword
        call += (f", \"{info['name'][4:].lower()}\", GlobalDwordLoad{{0x{va:08X}u, "
                 f"0x{address:08X}u}});")
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         uint32_t& slot = guest::ref<uint32_t>(0x{address:08X}u);\n"
            f"         uint32_t& below = guest::ref<uint32_t>(0x{address - 4:08X}u);\n"
            f"         uint32_t& above = guest::ref<uint32_t>(0x{address + 4:08X}u);\n"
            f"         const uint32_t saved[3] = {{slot, below, above}};\n"
            f"         const uint32_t planted = 0xDEADBEEFu;\n"
            f"         slot = planted;\n"
            f"         below = 0x11110000u;\n"
            f"         above = 0x22220000u;\n"
            f"         const uint32_t got = reinterpret_cast<uint32_t(__cdecl*)()>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))();\n"
            f"         const uint32_t tag = (got == planted ? 0x10000000u : 0u) +\n"
            f"                              (below == 0x11110000u ? 0x01000000u : 0u) +\n"
            f"                              (above == 0x22220000u ? 0x00100000u : 0u);\n"
            f"         slot = saved[0];\n"
            f"         below = saved[1];\n"
            f"         above = saved[2];\n"
            f"         return tag;\n"
            f"       }}}},")
    elif shape["id"] == "lea-self":
        # The answer is an address, so the comparator hands each side its own block and computes
        # `base + offset` from that side's own base (AGENTS.md §7.2: never across sides).
        disp = shape["disp"]
        if disp <= 0:
            return None
        block = max(0x40, -(-(disp + 4) // 0x10) * 0x10)
        call += f", \"self_plus_{disp:x}\", 0x{va:08X}u, {disp:#x}u, {block:#x}u);"
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         Scratch self({block:#x});\n"
            f"         for (size_t i = 0; i < self.words.size(); ++i) {{\n"
            f"           self.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);\n"
            f"         }}\n"
            f"         self.words[{disp // 4:#x}] = 0xDEADBEEFu;  // +{disp:#x}\n"
            f"         const uint32_t got = reinterpret_cast<uint32_t(__fastcall*)(uint32_t)>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))(self.va);\n"
            f"         return (got == self.va + {disp:#x}u ? 0x10000u : 0u) +\n"
            f"                (self.words[{disp // 4:#x}] == 0xDEADBEEFu ? 0x100u : 0u);\n"
            f"       }}}},")
    elif shape["id"] in ("set-arg-global-dword", "set-arg-global-byte"):
        # The one-argument setters: the argument is almost the whole observable effect, so the
        # grid hands each side three different ones. The epilogue in the bytes decides the
        # convention -- `ret 4` pops the argument itself, a plain `ret` leaves it to the caller,
        # and calling the first through a `__cdecl` pointer would pop it twice.
        one = shape["id"] == "set-arg-global-byte"
        address = shape["address"]
        width = 1 if one else 4
        if address % width or not width <= address < 0x4A7760:
            return None  # the comparator writes the neighbours: they must be mapped
        callee_pops = raw.endswith(b"\xc2\x04\x00")
        call = (f"  return {helper}(\n"
                f"      original, reinterpret_cast<{fn_type}>(&{ns}::{info['name']}),\n"
                f"      \"{info['name'][4:].lower()}\", "
                f"GlobalArgStore{{0x{va:08X}u, 0x{address:08X}u, "
                f"{'true' if callee_pops else 'false'}}});")
        call_type = "void(__stdcall*)(uint32_t)" if callee_pops else "void(__cdecl*)(uint32_t)"
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         uint{width * 8}_t& slot = guest::ref<uint{width * 8}_t>(0x{address:08X}u);\n"
            f"         uint{width * 8}_t& below = guest::ref<uint{width * 8}_t>(0x{address - width:08X}u);\n"
            f"         uint{width * 8}_t& above = guest::ref<uint{width * 8}_t>(0x{address + width:08X}u);\n"
            f"         const uint{width * 8}_t saved[3] = {{slot, below, above}};\n"
            f"         slot = {'0xA5A5A5A5u' if not one else '0xA5u'};\n"
            f"         below = {'0x11110000u' if not one else '0x44u'};\n"
            f"         above = {'0x22220000u' if not one else '0x33u'};\n"
            f"         reinterpret_cast<{call_type}>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))(0xDEADBEEFu);\n"
            f"         const uint32_t tag = (slot == {'0xEFu' if one else '0xDEADBEEFu'} ? 0x10000000u : 0u) +\n"
            f"                              (below == {'0x44u' if one else '0x11110000u'} ? 0x01000000u : 0u) +\n"
            f"                              (above == {'0x33u' if one else '0x22220000u'} ? 0x00100000u : 0u);\n"
            f"         slot = saved[0];\n"
            f"         below = saved[1];\n"
            f"         above = saved[2];\n"
            f"         return tag;\n"
            f"       }}}},")
    elif shape["id"] in SUBDWORD_WIDTHS:
        # The load answers in AL or AX and leaves the rest of EAX to its caller, so the probe
        # has to seed EAX itself -- a plain C++ call lets the compiler own it and the top bits
        # would be unconstrained (EV-0406). `CallSeedEaxObj` is the same wrapper the comparator
        # calls both sides through.
        disp = shape["disp"]
        if disp < 4 or disp > 0x10000:
            return None  # the probe reads the word below `disp`: it must stay inside
        one = "byte" in shape["id"]
        block = max(0x80, -(-(disp + 0x18) // 0x10) * 0x10)
        call += (f", \"{info['name'][4:].lower()}\", {disp:#x}u, {block:#x}u,\n"
                 f"              SubDwordWidth::{SUBDWORD_WIDTHS[shape['id']]});")
        # A planted value the width cannot hide: 0x7E survives a byte load, and the signed
        # members get a negative one so sign- and zero-extension cannot answer alike.
        planted, expected = {
            "kByte": (0x7E, 0xDEADBE7E), "kWord": (0x7E, 0xDEAD007E),
            "kByteZero": (0x7E, 0x0000007E), "kWordZero": (0x7E, 0x0000007E),
            "kByteSigned": (0xFF, 0xFFFFFFFF), "kWordSigned": (0xFF00, 0xFFFFFF00),
        }[SUBDWORD_WIDTHS[shape["id"]]]
        store = (f"self.bytes()[{disp:#x}] = 0x{planted:02X}u;"
                 if one else
                 f"self.bytes()[{disp:#x}] = 0x{planted & 0xFF:02X}u;\n"
                 f"         self.bytes()[{disp + 1:#x}] = 0x{planted >> 8:02X}u;")
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         Scratch self({block:#x});\n"
            f"         for (size_t i = 0; i < self.words.size(); ++i) {{\n"
            f"           self.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);\n"
            f"         }}\n"
            f"         {store}  // +{disp:#x}\n"
            f"         const uint32_t below = self.at({(disp & ~3) - 4:#x});\n"
            f"         const uint32_t above = self.at({(disp + (1 if one else 2) + 3) & ~3:#x});\n"
            f"         const uint32_t got = CallSeedEaxObj(self.va, "
            f"0xDEADBE00u, 0x{va:08X}u);\n"
            f"         return (got == 0x{expected:08X}u ? 0x10000u : 0u) +\n"
            f"                (self.at({(disp & ~3) - 4:#x}) == below ? 0x100u : 0u) +\n"
            f"                (self.at({(disp + (1 if one else 2) + 3) & ~3:#x}) == above"
            f" ? 0x10u : 0u);\n"
            f"       }}}},")
    elif shape["id"] in ("return-imm", "return-zero"):
        # The body has no fixture: its whole behaviour is the answer, and the contract decodes that
        # answer out of the image's own bytes (EV-0374). `RET <n>` members pop an ignored argument
        # and keep a convention this comparator does not carry, so they are refused here.
        if shape.get("pops"):
            return None
        value = shape.get("value", 0)
        call += (f", \"{info['name'][4:].lower()}\", ConstReturn{{0x{va:08X}u, "
                 f"0x{value:08X}u}});")
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         const uint32_t got = reinterpret_cast<uint32_t(__cdecl*)()>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))();\n"
            f"         return (got == 0x{value:08X}u ? 0x10000u : 0u) +\n"
            f"                (got != 0x{va:08X}u ? 0x100u : 0u);\n"
            f"       }}}},")
    elif shape["id"] == "self-return":
        # The answer is the object the caller passed, so each side gets its own block and the
        # expectation is computed from that side's own base (AGENTS.md §7.2).
        if shape.get("pops"):
            return None
        call += f", \"{info['name'][4:].lower()}\", 0x{va:08X}u);"
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         Scratch self(0x10);\n"
            f"         self.at(0) = 0xDEADBEEFu;\n"
            f"         const uint32_t got = reinterpret_cast<uint32_t(__fastcall*)(uint32_t)>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))(self.va);\n"
            f"         return (got == self.va ? 0x10000u : 0u) +\n"
            f"                (got != 0x{va:08X}u ? 0x100u : 0u) +\n"
            f"                (self.at(0) == 0xDEADBEEFu ? 0x10u : 0u);\n"
            f"       }}}},")
    elif shape["id"] == "set-dword":
        # The field store has no argument and no answer, so the block is the whole observable
        # effect. The comparator decodes the displacement and the imm32 out of the body's own
        # bytes (EV-0374) and asks each side to reproduce them; `&ns::RCF_...` already has the
        # `ObjStoreFn` type, so no cast is needed on the call.
        disp = shape["disp"]
        value = shape["value"]
        if disp < 0 or disp > 0x10000:
            return None  # a negative or absurd displacement is not this family
        block = max(0x80, -(-(disp + 16) // 0x10) * 0x10)
        call += (f", \"field_store_{disp:x}\", "
                 f"FieldDwordStore{{0x{va:08X}u, 0x{disp:08X}u, 0x{value:08X}u}});")
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         Scratch self({block:#x});\n"
            f"         for (size_t i = 0; i < self.words.size(); ++i) {{\n"
            f"           self.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);\n"
            f"         }}\n"
            f"         const uint32_t planted = 0x{value ^ 0x5A5A5A5A:08X}u;\n"
            f"         std::memcpy(self.bytes() + {disp:#x}u, &planted, 4);  // +{disp:#x}\n"
            f"         const uint32_t above = 0x22220000u;\n"
            f"         std::memcpy(self.bytes() + {disp + 4:#x}u, &above, 4);"
            f"  // +{disp + 4:#x}\n"
            f"         reinterpret_cast<void(__fastcall*)(uint32_t)>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))(self.va);\n"
            f"         uint32_t field = 0;\n"
            f"         uint32_t neighbour = 0;\n"
            f"         std::memcpy(&field, self.bytes() + {disp:#x}u, 4);\n"
            f"         std::memcpy(&neighbour, self.bytes() + {disp + 4:#x}u, 4);\n"
            f"         return (field == 0x{value:08X}u ? 0x10000u : 0u) +\n"
            f"                (neighbour == above ? 0x100u : 0u);\n"
            f"       }}}},")
    elif shape["id"] == "set-byte":
        # One width narrower: the field is a single byte, so the probe reads back that byte and
        # the two bytes around it. A store one dword wide would move them, and the byte planted
        # below the immediate means a body that writes nothing cannot match (EV-0405).
        disp = shape["disp"]
        value = shape["value"] & 0xFF
        if disp < 1 or disp > 0x10000:
            return None  # the probe reads `disp-1`: it has to stay inside the block
        block = max(0x80, -(-(disp + 16) // 0x10) * 0x10)
        call += (f", \"field_store_byte_{disp:x}\", "
                 f"FieldByteStore{{0x{va:08X}u, 0x{disp:08X}u, 0x{value:02X}u}});")
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         Scratch self({block:#x});\n"
            f"         for (size_t i = 0; i < self.words.size(); ++i) {{\n"
            f"           self.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);\n"
            f"         }}\n"
            f"         self.bytes()[{disp:#x}] = 0x{value ^ 0x5A:02X}u;  // +{disp:#x}\n"
            f"         const uint8_t below = self.bytes()[{disp - 1:#x}];\n"
            f"         const uint8_t above = self.bytes()[{disp + 1:#x}];\n"
            f"         reinterpret_cast<void(__fastcall*)(uint32_t)>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))(self.va);\n"
            f"         return (self.bytes()[{disp:#x}] == 0x{value:02X}u ? 0x10000u : 0u) +\n"
            f"                (self.bytes()[{disp - 1:#x}] == below ? 0x100u : 0u) +\n"
            f"                (self.bytes()[{disp + 1:#x}] == above ? 0x10u : 0u);\n"
            f"       }}}},")
    elif shape["id"] == "set-global-byte":
        # The byte of `.data` is one wide, so three sentinel bytes above the slot carry the width:
        # a dword store there would overwrite them as well.
        address = shape["address"]
        value = shape["value"] & 0xFF
        if not 1 <= address < 0x4A7760 - 4:
            return None  # the comparator plants `address+1..+3`: they must be mapped
        call += (f", \"{info['name'][4:].lower()}\", "
                 f"GlobalByteStore{{0x{va:08X}u, 0x{address:08X}u, 0x{value:02X}u, "
                 f"0x{value ^ 0xA5:02X}u}});")
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         uint8_t& slot = guest::ref<uint8_t>(0x{address:08X}u);\n"
            f"         uint8_t& a1 = guest::ref<uint8_t>(0x{address + 1:08X}u);\n"
            f"         uint8_t& a2 = guest::ref<uint8_t>(0x{address + 2:08X}u);\n"
            f"         uint8_t& a3 = guest::ref<uint8_t>(0x{address + 3:08X}u);\n"
            f"         const uint8_t saved[4] = {{slot, a1, a2, a3}};\n"
            f"         slot = 0x{value ^ 0xA5:02X}u;\n"
            f"         a1 = 0x11u;\n"
            f"         a2 = 0x22u;\n"
            f"         a3 = 0x33u;\n"
            f"         reinterpret_cast<void(__cdecl*)()>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))();\n"
            f"         const uint32_t tag = (slot == 0x{value:02X}u ? 0x1000u : 0u) +\n"
            f"                              (a1 == 0x11u ? 0x0100u : 0u) +\n"
            f"                              (a2 == 0x22u ? 0x0010u : 0u) +\n"
            f"                              (a3 == 0x33u ? 0x0001u : 0u);\n"
            f"         slot = saved[0];\n"
            f"         a1 = saved[1];\n"
            f"         a2 = saved[2];\n"
            f"         a3 = saved[3];\n"
            f"         return tag;\n"
            f"       }}}},")
    else:  # set-global-dword: the store writes a fixed word of the image, read out of the bytes
        address = shape["address"]
        value = shape["value"]
        call += (f", \"{info['name'][4:].lower()}\", GlobalDwordStore{{0x{va:08X}u, "
                 f"0x{address:08X}u, 0x{value:08X}u, 0x{(~value) & 0xFFFFFFFF:08X}u}});")
        # The store is one dword wide: seed the slot and both neighbours, and let the tag carry
        # which of the three survived. The neighbours are saved and restored like the slot, so
        # the probe leaves the image exactly as it found it.
        probe_row = (
            f"      {{0x{va:08X}u, \"{info['name']}\",\n"
            f"       [] {{\n"
            f"         uint32_t& slot = guest::ref<uint32_t>(0x{address:08X}u);\n"
            f"         uint32_t& below = guest::ref<uint32_t>(0x{address - 4:08X}u);\n"
            f"         uint32_t& above = guest::ref<uint32_t>(0x{address + 4:08X}u);\n"
            f"         const uint32_t saved[3] = {{slot, below, above}};\n"
            f"         const uint32_t was = 0x{value:08X}u;\n"
            f"         slot = was ^ 0x5A5A5A5Au;\n"
            f"         below = 0x11110000u;\n"
            f"         above = 0x22220000u;\n"
            f"         reinterpret_cast<void(__cdecl*)()>(\n"
            f"             static_cast<uintptr_t>(0x{va:08X}u))();\n"
            f"         const uint32_t tag = (slot == was ? 0x10000000u : 0u) +\n"
            f"                              (below == 0x11110000u ? 0x01000000u : 0u) +\n"
            f"                              (above == 0x22220000u ? 0x00100000u : 0u);\n"
            f"         slot = saved[0];\n"
            f"         below = saved[1];\n"
            f"         above = saved[2];\n"
            f"         return tag;\n"
            f"       }}}},")
    comparator = (f"{family_note(info, va, shape, helper)}\n"
                  f"Totals {tpl['comparator_name']}({fn_type} original) {{\n{call}\n}}")
    return {"family": shape["id"],
            "tpl": {"comparator": comparator, "totals_row": totals_row, "probe_row": probe_row}}


def family_note(info, va, shape, helper):
    """The comparator's header comment, wrapped so a long summary stays inside the margin."""
    text = (f"{info['ev']} -- `{va:#010x}`: {shape['summary']}. The case grid lives in "
            f"`{helper}`, so this member of the family cannot get a weaker stand than its "
            f"siblings.")
    return textwrap.fill(text, width=96, initial_indent="// ", subsequent_indent="// ")


def stand_path(directory, stem):
    """The file `wire` reads: the hand-edited `X.cpp`, else the `X.starter.cpp` `brief` writes."""
    hand = directory / f"{stem}.cpp"
    return hand if hand.exists() else directory / f"{stem}.starter.cpp"


def write_starters(va, name, ev, tpl):
    """Writes the comparator and probe skeletons a human copies into the two files `wire` reads.

    The starters carry no hand work — the cases go into `comparator.cpp`/`probe.cpp` beside
    them — so they are rewritten on every run. A generator that keeps its own previous output
    instead leaves a stale template that a file-creating caller then refuses to overwrite,
    which is the file that should not have existed to begin with.
    """
    directory = WORK / f"{va:08x}"
    directory.mkdir(parents=True, exist_ok=True)
    header = (f"// Starter for {name} (0x{va:08X}, {ev}), written by `accel.py brief`.\n"
              f"// Copy this into comparator.cpp and edit the cases, then run\n"
              f"// `python tools/scripts/accel.py wire 0x{va:08X}`.\n"
              f"// The cases must produce tags and structure, never addresses (AGENTS.md §7.2).\n")
    comparator = directory / "comparator.starter.cpp"
    probe = directory / "probe.starter.cpp"
    for path, body in ((comparator, tpl["comparator"]), (probe, tpl["probe_row"])):
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(header + "\n" + body + "\n")
    return comparator, probe


def brief_callee_vas(va):
    """The direct `call` targets of one body, read from its own listing."""
    out = []
    for _addr, insn in cycle.parse_listing(va):
        m = re.match(r"CALL\s+(?:0x)?([0-9a-fA-F]{6,8})\b", insn.strip(), re.I)
        if m:
            target = int(m.group(1), 16)
            if target not in out:
                out.append(target)
    return out


def refuse_nonportable(va):
    """The reason this body's ABI cannot be written in C++, or None.

    `cycle.py next` ranks by the call CSV alone, so an SEH helper (hundreds of callers, no
    calls of its own) wins that ranking forever; `pick` already refuses them through its
    `teb-seh` tag, but `brief` is reached from `next`'s head as well. The rule lives in
    `cycle.nonportable` so both front ends agree.
    """
    row = next((item for item in cycle.read_csv(cycle.FUNCS_CSV)
                if int(item["addr"], 16) == va), None)
    if row is None:
        return None
    return cycle.nonportable(va, int(row["size_bytes"]), cycle.load_image())


def cmd_brief(args):
    va = int(args.addr, 0)
    reason = None if getattr(args, "allow_nonportable", False) else refuse_nonportable(va)
    if reason:
        print(f"[brief] {va:#010x} is not a translation target: it {reason}.\n"
              f"        Pass --allow-nonportable to write the dossier anyway.", file=sys.stderr)
        if "SEH chain" in reason:
            # Only this refusal has the runtime story: the other one is a listing boundary.
            print(f"        The guest's `FS:[0]` belongs to the runtime, not to a C++ body, so "
                  f"no stand can carry it (EVIDENCE.md EV-0274).", file=sys.stderr)
        return 1
    # `render_brief` asks `callee_demands` for every direct callee's listing, and a missing one is
    # a separate `decomp.py fetch` per callee -- 6 s of JVM start each, paid inside the render.
    # They are dumped in one run first, the same fix `wave` needed (EV-0418).
    if not args.no_prefetch:
        prefetch_listings(brief_callee_vas(va), "brief")
    report, facts = render_brief(va)
    if report is None:
        print(f"accel: no listing for {va:#010x}", file=sys.stderr)
        return 1
    path = WORK / f"{va:08x}" / "brief.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, report)
    info = facts["info"]
    name = args.name or (info["name"] if info else f"RCF_New_{va:08X}")
    placeholder = {"name": name, "va": va, "ev": "EV-XXXX", "path": None}
    tpl = cycle.stand_templates(info or placeholder)
    print(f"[brief] {va:#010x}: {path}")
    family = family_starter(va, name, tpl)
    if family:
        tpl = dict(tpl, **family["tpl"])
        print(f"        family: {family['family']} -- the starter is already finished, so "
              f"`wire` places it as it stands")
    if tpl:
        starter, probe_starter = write_starters(va, name, (info or placeholder)["ev"], tpl)
        comparator = starter.with_name("comparator.cpp")
        probe = probe_starter.with_name("probe.cpp")
        print(f"        starter:    {starter} (regenerated on every run)")
        print(f"        write:      {comparator} and {probe.name} beside it")
        present = comparator_name(read_text(comparator)) if comparator.exists() else None
        if present and present != tpl["comparator_name"]:
            print(f"        note: {comparator.name} still defines `{present}`; delete it and "
                  f"re-run with --name to regenerate the starter for the scaffold name")
    if args.print_head:
        print()
        print("\n".join(report.splitlines()[:40]))
    return 0


# ---------------------------------------------------------------------------------------
# wire
# ---------------------------------------------------------------------------------------
def insert_at(text, index, payload):
    return text[:index] + payload + text[index:]


def line_of(text, index):
    """1-based line number of `index`, so a refusal can name the line a human has to read."""
    return text.count(chr(10), 0, index) + 1


def table_append(text, key, entry):
    """Append one entry to `all[]`/`names[]`, keeping the existing trailing comma intact.

    The two arrays are written by hand, and half of them already end with a comma before the
    closing brace (`&x, };`). Inserting `"," + entry` there leaves a bare `,` line, which the
    compiler only reports far below the real defect. So the comma is added only when the
    previous entry does not already have one.
    """
    bounds = table_bounds(text, key)
    if bounds is None:
        return text
    cut = bounds[1]
    while cut > bounds[0] and text[cut - 1] in " \t\r\n":
        cut -= 1
    separator = "" if text[cut - 1] == "," else ","
    return insert_at(text, bounds[1], separator + "\n"
                     + " " * array_indent(text, key) + entry)


def comparator_params(text):
    """`(type, name)` for every parameter of the comparator, in order."""
    m = re.search(r"^Totals\s+Compare[A-Za-z0-9_]+\s*\((.*?)\)\s*\{", text, re.M | re.S)
    if m is None:
        return []
    params = []
    for part in split_top_level(m.group(1)):
        words = part.split()
        if len(words) < 2:
            return []
        params.append((" ".join(words[:-1]), words[-1]))
    return params


def array_indent(text, key, fallback=25):
    """The indentation the existing continuation lines of a table use."""
    bounds = table_bounds(text, key)
    if bounds is None:
        return fallback
    body = text[bounds[0] + 1:bounds[1]]
    found = re.findall(r"\n([ ]+)\S", body)
    return len(found[-1]) if found else fallback


def comparator_name(text):
    m = re.search(r"^Totals\s+(Compare[A-Za-z0-9_]+)\s*\(", text, re.M)
    return m.group(1) if m else None


def comparator_signature(text):
    """The comparator's declaration up to its body, as `standsplit.prototype` spells it.

    The prototype block in `diff_stand.h` is regenerated from the definitions, so a comparator a
    lane adds to a shard has to contribute the same one row the next `--write` would emit: the
    signature with its parameter names, terminated by a semicolon. The opening brace is the first
    one outside the parameter list — a signature can carry a default `= {}` argument.
    """
    start = re.search(r"^Totals\s+Compare[A-Za-z0-9_]*\s*\(", text, re.M)
    if start is None:
        return None
    depth = 0
    for index in range(start.start(), len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "{" and depth == 0:
            return text[start.start():index].rstrip() + ";"
    return None


def comparator_param(text):
    """The first parameter type of the comparator, if it is a bare name.

    A hand-written comparator almost always declares its own `using X = ...` alias instead of
    repeating the derived signature, and `reinterpret_cast<derived signature>` of a pointer to
    `X` does not convert: the totals row then fails to compile on the first build. Answering the
    alias here lets the row cast to the type the comparator itself takes.
    """
    m = re.search(r"^Totals\s+Compare[A-Za-z0-9_]+\s*\((.+?)\s+original\s*\)", text, re.M | re.S)
    if not m:
        return None
    param = " ".join(m.group(1).split())
    return param if re.fullmatch(r"[A-Za-z_]\w*", param) else None


def function_type_shape(text):
    """The comparable shape of a function-pointer type: return type, convention, parameter types.

    Parameter *names* are dropped, so `uint32_t(__fastcall*)(uint32_t self_va)` and
    `uint32_t(__fastcall*)(uint32_t)` answer the same shape: the two are the same type and the
    compiler accepts either cast. Only a real difference in the types may be reported.
    """
    m = re.fullmatch(r"\s*(.+?)\s*\(\s*(__\w+)?\s*\*\s*\)\s*\((.*)\)\s*", text)
    if m is None:
        return None
    types = []
    for param in m.group(3).split(","):
        param = param.strip()
        if not param:
            continue
        types.append(" ".join(re.sub(r"\s+[A-Za-z_]\w*$", "", param).split()))
    return (" ".join(m.group(1).split()), m.group(2) or "__cdecl", tuple(types))


class Stand:
    """The stand as one logical text, with every write landing in the file that owns the anchor.

    The stand is a single translation unit until `standsplit.py` divides it (AGENTS.md §4): the
    comparators move to `diff_stand_N.cpp`, the probe table to `diff_patch.cpp`, and `run()` keeps
    `diff.cpp`. A write still has to search for an anchor, rule out a duplicate and insert, and all
    three are simpler against one concatenated string — but the insert must reach the one file that
    holds the anchor, or the next build compiles a comparator into a shard that `run()` does not
    reach. `insert` attributes a position to its part and splices only that part, so the rest of the
    stand keeps its bytes and the split stays a pure function of its units.
    """

    def __init__(self, parts, header=None):
        self.paths = [Path(path) for path, _text in parts]
        self.texts = [text for _path, text in parts]
        self.originals = list(self.texts)
        self.starts = []
        joined = []
        for text in self.texts:
            self.starts.append(sum(len(part) for part in joined))
            joined.append(text)
        self.text = "".join(joined)
        # The generated header is written through this class but never read into `text`: its
        # prototypes would answer every duplicate check as "already defined".
        self.header = None if header is None else (Path(header[0]), header[1])
        self.header_original = None if header is None else header[1]

    @property
    def split(self):
        return len(self.texts) > 1

    def index_at(self, offset):
        """The part a position of `self.text` belongs to (the last one, at a boundary)."""
        for index in range(len(self.texts) - 1, -1, -1):
            if offset >= self.starts[index]:
                return index
        return 0

    def insert(self, offset, payload):
        index = self.index_at(offset)
        local = offset - self.starts[index]
        self.texts[index] = self.texts[index][:local] + payload + self.texts[index][local:]
        self.text = self.text[:offset] + payload + self.text[offset:]
        for later in range(index + 1, len(self.texts)):
            self.starts[later] += len(payload)

    def table_append(self, key, entry):
        """`table_append` over the concatenation, inserting into the part that holds the table."""
        bounds = table_bounds(self.text, key)
        if bounds is None:
            return
        cut = bounds[1]
        while cut > bounds[0] and self.text[cut - 1] in " \t\r\n":
            cut -= 1
        separator = "" if self.text[cut - 1] == "," else ","
        self.insert(bounds[1], separator + "\n" + " " * array_indent(self.text, key) + entry)

    def insert_comparator(self, name, body):
        """Place the comparator before the patch-layer verifier, or in the shard that owns it.

        `standsplit.bucket` is a pure function of the symbol name, so the home is not a guess and
        the next `standsplit.py --check` still reconciles: the unit is emitted last in its file,
        which is where the scanner reads it back. A shard has no anonymous namespace — comparators
        there sit in `rc::diff` with internal-linkage helpers promoted to `inline` — so the anchor
        is the namespace close, and the comparator needs its prototype in `diff_stand.h` or the
        `run()` that calls it cannot see it.
        """
        if not self.split:
            anchor = self.text.find("\nbool VerifyPatchLayer(")
            if anchor < 0:
                return False
            self.insert(anchor + 1, body)
            return True
        shards = [path for path in self.paths if path.name.startswith("diff_stand_")]
        wanted = standsplit.SHARD_FMT.format(standsplit.bucket(name, len(shards)))
        index = next((index for index, path in enumerate(self.paths)
                      if path.name == wanted), None)
        if index is None:
            return False
        text = self.texts[index]
        close = text.rfind("\n" + standsplit.NS_CLOSE)
        units = shard_units(text)
        if close < 0 or units is None:
            return False
        # `standsplit` emits a shard in `(name, signature)` order, so an appended comparator is a
        # difference the next `--write` would repair by moving it. Find the first unit that sorts
        # after this one and take its place, which is what regeneration emits.
        body_unit = standsplit.scan_units(body, 0, len(body))[0]
        wanted_key = unit_order(body, body_unit)
        at = next((unit["start"] for unit in units if unit_order(text, unit) > wanted_key), None)
        self.insert(self.starts[index] + (close + 1 if at is None else at), body)
        # A split tree always has the generated header; when it is not handed in the caller has
        # only part of the write in hand, so the prototype is its business, not a failure here.
        if self.header is None:
            return True
        return self.insert_prototype(comparator_signature(body))

    def insert_prototype(self, signature):
        """Add one row to the generated prototype block, in the order `standsplit` emits it.

        Rows are *not* one per line: a signature with more parameters than fit is wrapped, and its
        continuation lines start at column 0 — so a line-based insertion tore
        `CompareAbsRootChildDword` in half. A row is therefore the whole `Totals …;` statement,
        compared by its whitespace-collapsed form, which is exactly the key the block is sorted on.
        """
        if self.header is None or signature is None:
            return False
        path, text = self.header
        open_at = text.find(standsplit.PROTO_OPEN)
        close_at = text.find(standsplit.PROTO_CLOSE, open_at + 1) if open_at >= 0 else -1
        if open_at < 0 or close_at < 0:
            return False
        key = " ".join(signature.split())
        if not key.endswith(";"):
            key += ";"
        start = open_at + len(standsplit.PROTO_OPEN)
        block = text[start:close_at]
        # A row begins on a line whose first character is not a space and runs to its `;`; the
        # wrapped continuation lines are indented. Splitting on the row starts keeps rows of any
        # return type — the previous version keyed on `Totals ` and silently dropped the
        # `bool VerifyPatchLayer(…)` row when it rebuilt the block.
        rows = [row.strip("\r\n").rstrip() for row in re.split(r"(?m)^(?=\S)", block)
                if row.strip()]
        keys = [" ".join(row.split()) for row in rows]
        if key in keys:
            return True
        at = next((index for index, row in enumerate(keys) if row > key), len(rows))
        rows.insert(at, signature.rstrip())
        self.header = (path, text[:start] + "\n" + "\n".join(rows) + "\n" + text[close_at:])
        return True

    def original_of(self, path):
        return self.originals[self.paths.index(Path(path))]

    def changed(self):
        """The `(path, text)` pairs a write has to touch: a part that still holds its own bytes
        is left alone, because rewriting it would churn the mtime and cost a shard rebuild."""
        pairs = [(path, text) for path, text, original
                 in zip(self.paths, self.texts, self.originals) if text != original]
        if self.header is not None and self.header[1] != self.header_original:
            pairs.append(self.header)
        return pairs


def wire_text(text, info, tpl, comparator, probe_row, totals, group):
    """One file in, one file out — the batch lanes' rehearsal against a single-TU stand."""
    if "\nbool VerifyPatchLayer(" not in text:
        parts = stand_parts()
        if len(parts) > 1:
            # The batch lanes read `diff.cpp`, which after `standsplit.py` is only the `run()` core:
            # the anchor they search for is in `diff_patch.cpp` and the comparator homes are the
            # shards. Refusing with the reason is the difference between a five-second diagnosis
            # and a build that silently compiles into a file `run()` never reaches.
            return None, [f"the stand is split over {len(parts)} translation units "
                          f"({', '.join(path.name for path, _t in parts)}), so a single-text write "
                          f"has no anchors: use `accel.py wire` for one body, or "
                          f"`standsplit.py --shards 1 --write` to collapse the stand first"]
    stand = Stand([(DIFF_CPP, text)])
    updated, problems = wire(stand, info, tpl, comparator, probe_row, totals, group)
    return (None if updated is None else updated.text), problems


def wire(stand, info, tpl, comparator, probe_row, totals, group):
    """The five insertions; returns (new stand, problems). A problem means nothing is written."""
    text = stand.text
    before_all = totals_symbols(text)
    before_names = group_names(text)
    before_probes = probes(text)
    if info["va"] in {va for va, _n, _l in before_probes}:
        return None, [f"{info['va']:#010x} already has a probe entry"]
    comparator = strip_starter_header(comparator)
    # A body shorter than a `jmp rel32` is never installed, so a probe for it could only ever call
    # the original bytes — `VerifyPatchLayer` counts probes against patchable functions and would
    # reject the extra one. The comparison still runs; the probe is simply not written.
    probeable = probe_row is not None and info["size"] >= PATCH_LEN
    if probeable:
        probe_row = strip_starter_header(probe_row).rstrip("\n")
        entry = PROBE_ENTRY.search(probe_row)
        if entry is None:
            return None, ["the probe row is not a `{0xVA, \"name\", ...}` entry"]
        if int(entry.group(1), 16) != info["va"]:
            return None, [f"the probe row probes {int(entry.group(1), 16):#010x}, "
                          f"not {info['va']:#010x}"]
        # diff.cpp spells guest addresses in upper case; a hand-written starter may not.
        probe_row = re.sub(r"0x([0-9a-f]{8})u", lambda m: "0x" + m.group(1).upper() + "u",
                           probe_row)
        # A row whose first line sits at column 0 while the table is indented means the caller
        # lost the file's indentation (EV-0432: `.strip()` ate the `//` comment's spaces, and the
        # comment then hung in the margin). Refuse instead of writing it.
        if probe_row[:1] not in " \t":
            return None, ["the probe row starts at column 0 while the probe table is indented"]
    name = comparator_name(comparator)
    if name is None:
        return None, ["the comparator defines no `Totals CompareX(...)`"]
    # A hand-written comparator belongs in the file already, so a starter that was pasted a
    # second time would define `CompareX` twice and turn into a C2084 several minutes into a
    # Release build. The wired-row test below only sees `const Totals ... = CompareX(`, so the
    # definition itself is checked first, and then the totals row that enters *this* VA — the
    # two ways a human leaves the stand in place while the starter stays behind. Both name the
    # line, because the fix is to delete one of the two copies.
    defined = re.search(rf"Totals\s+{re.escape(name)}\s*\(", text)
    if defined:
        return None, [f"{name} is already defined at line {line_of(text, defined.start())} — "
                      f"a hand-written comparator is in place; nothing was written"]
    va_hex = f"0x{info['va']:08X}u"
    for row_start in re.finditer(r"const Totals\s+\w+\s*=\s*\w+\(", text):
        call = text[row_start.end():text.find(";", row_start.end()) + 1]
        if va_hex in call:
            return None, [f"a totals row at line {line_of(text, row_start.start())} already "
                          f"enters {va_hex}: `{' '.join(call.split())[:100]}` — the comparator "
                          f"exists, so nothing was written"]
    if group in group_names(text):
        return None, [f"names[] already has \"{group}\" — nothing was written"]
    wired = re.search(rf"const Totals\s+(\w+)\s*=\s*{re.escape(name)}\s*\(", text)
    if wired:
        return None, [f"`{name}` is already wired as `{wired.group(1)}`"]

    # 1. the comparator: before the patch-layer verifier, or in the shard that owns its name
    if not stand.insert_comparator(name, comparator.rstrip("\n") + "\n\n"):
        return None, ["no home for the comparator: `bool VerifyPatchLayer(` is not in the stand "
                      "and no shard answers for the name"] if stand.split else [
            "anchor `bool VerifyPatchLayer(` not found"]
    text = stand.text

    # 2. the totals row, immediately before `all[]`, with the cast the ABI needs
    row = tpl["totals_row"].replace(tpl["comparator_name"] + "(", name + "(")
    row = row.replace(f"const Totals {tpl['totals']} =", f"const Totals {totals} =")
    # A comparator that declares its own alias is entered through that alias, not through the
    # derived signature: `reinterpret_cast<signature>` does not convert to `alias*`.
    alias = comparator_param(comparator)
    if alias:
        row = re.sub(r"reinterpret_cast<[^<>]*>", f"reinterpret_cast<{alias}>", row)
    # A stand that compares the original against the translation takes two parameters, but the
    # derived row only spells the original one, so the second argument — the translation itself —
    # has to come from the comparator's signature. Left out, the row compiles against a
    # one-parameter comparator signature and the comparison silently never runs the translation.
    if len(comparator_params(comparator)) == 2 and "rc::" not in row:
        ns = re.search(r"namespace rc::(\w+)", info["path"].read_text(encoding="utf-8"))
        if ns is None:
            return None, ["the comparator takes two parameters but the translation declares no "
                          "`namespace rc::X`"]
        row = row.rstrip()
        if not row.endswith(");"):
            return None, ["the derived totals row does not end with `);`"]
        row = row[:-2] + f",\n      rc::{ns.group(1)}::{info['name']});"
    anchor = text.find("\n  const Totals* all[] = {")
    if anchor < 0:
        return None, ["anchor `const Totals* all[] =` not found"]
    stand.insert(anchor + 1, row + "\n")

    # 3./4. `all[]` and `names[]` — appended at the same index, in the existing style
    stand.table_append("all", f"&{totals}")
    stand.table_append("names", f'"{group}"')
    text = stand.text

    # 5. the probe entry, last in the table (`gate` counts the entries). The table closes on its
    # own line, so the entry has to go right after the previous comma, not before the close.
    bounds = table_bounds(text, "probes")
    if bounds is None:
        return None, ["anchor `std::vector<Probe> probes = {` not found"]
    closing = text[bounds[1]:]
    if probeable:
        if not re.match(r"\s*\};", closing):
            return None, ["the probe table does not close right after its last entry"]
        cut = bounds[1]
        while cut > bounds[0] and text[cut - 1] in " \t\r\n":
            cut -= 1
        if text[cut - 1] != ",":
            return None, ["the last entry of the probe table does not end with a comma"]
        stand.insert(cut, "\n" + probe_row.rstrip())
        text = stand.text
        if not text.endswith(closing):
            return None, ["the probe table close was disturbed by the insertion"]

    problems = []
    after_all = totals_symbols(text)
    after_names = group_names(text)
    after_probes = probes(text)
    if len(after_all) != len(before_all) + 1:
        problems.append(f"all[] went from {len(before_all)} to {len(after_all)} entries")
    if len(after_names) != len(before_names) + 1:
        problems.append(f"names[] went from {len(before_names)} to {len(after_names)}")
    if len(after_probes) != len(before_probes) + (1 if probeable else 0):
        problems.append(f"probes went from {len(before_probes)} to {len(after_probes)}")
    if after_all and after_all[-1] != totals:
        problems.append(f"all[] last entry is `{after_all[-1]}`, expected `{totals}`")
    if after_names and after_names[-1] != group:
        problems.append(f"names[] last entry is `{after_names[-1]}`, expected `{group}`")
    if len(after_all) != len(after_names):
        problems.append(f"all[] has {len(after_all)} entries but names[] has {len(after_names)}")
    if probeable and after_probes and after_probes[-1][0] != info["va"]:
        problems.append("the new probe is not the last entry of the probe table")
    if not re.search(rf"const Totals\s+{re.escape(totals)}\s*=", text):
        problems.append(f"no `const Totals {totals}` definition")
    return stand, problems


_TEXT_CACHE = {}


def read_text(path):
    """The file, decoded once per (mtime, size) for the life of the process.

    `preflight` reads the 3 687 translation sources about thirteen times each, which was 14 of
    its seconds in `TextIOWrapper.read` alone. The key is the stat signature, not the path, so a
    file written by this process (or by a subprocess it runs, such as `decomp.py fetch`) is
    re-read: a stale answer would need a same-size write inside one 100 ns timestamp tick.
    """
    key = os.fspath(path)
    try:
        st = os.stat(key)
    except OSError:
        return Path(path).read_text(encoding="utf-8")
    signature = (st.st_mtime_ns, st.st_size)
    hit = _TEXT_CACHE.get(key)
    if hit is not None and hit[0] == signature:
        return hit[1]
    data = Path(path).read_text(encoding="utf-8")
    _TEXT_CACHE[key] = (signature, data)
    return data


def cmd_wire(args):
    known = cycle.translations()
    target = args.target
    if target.lower().startswith("0x") and int(target, 0) not in known:
        print(f"accel: {int(target, 0):#010x} is not a translated function — scaffold the body "
              f"first (`cycle.py scaffold`), then wire the stand", file=sys.stderr)
        return 2
    info = cycle.find_translation(target)
    tpl = cycle.stand_templates(info)
    if tpl is None:
        print(f"accel: no listing for {info['va']:#010x}", file=sys.stderr)
        return 1
    # A body whose stand is a shared helper needs no hand-written cases, and the helper knows the
    # C++ signature better than the listing does (a `void` store still decompiles to `uint`), so
    # the family's own totals row wins over the derived one here too — `wire` must not depend on
    # `brief` having been re-run to spell the cast correctly.
    family = family_starter(info["va"], info["name"], tpl)
    if family:
        tpl = dict(tpl, **family["tpl"])
        print(f"[wire] family {family['family']}: {tpl['comparator_name']} delegates to the "
              f"shared helper, so the cast comes from the helper's signature")
    directory = WORK / f"{info['va']:08x}"
    # The hand-edited file wins; the starter `brief` regenerates is the fallback, which is what
    # makes a family member (whose starter is already finished) wireable with no hand work.
    comparator_path = Path(args.comparator) if args.comparator else stand_path(
        directory, "comparator")
    probe_path = Path(args.probe) if args.probe else stand_path(directory, "probe")
    if not comparator_path.exists():
        print(f"accel: no comparator for {info['va']:#010x} — run "
              f"`accel.py brief {info['va']:#010x}`, copy "
              f"{directory / 'comparator.starter.cpp'} into comparator.cpp and fill the cases in",
              file=sys.stderr)
        return 2
    if not args.comparator and comparator_path.name.endswith(".starter.cpp"):
        print(f"[wire] note: no comparator.cpp beside {comparator_path.name}, so the starter is "
              f"used as it stands (complete for a family, a template otherwise)")
    comparator = read_text(comparator_path)
    if comparator_name(comparator) is None:
        print(f"accel: {comparator_path} has no `Totals CompareX(...)` definition",
              file=sys.stderr)
        return 2
    if probe_path.exists() and info["size"] >= PATCH_LEN:
        # Only the blank lines around the entry are dropped: `.strip()` would also eat the
        # indentation of the first line, which for a hand-written row is the `//` comment above
        # the entry — it then lands at column 0 in the middle of an indented table.
        probe_row = re.sub(r"\A(?:[ \t]*\r?\n)+", "", read_text(probe_path)).rstrip()
        found = PROBE_ENTRY.search(probe_row)
        if found is None:
            print(f"accel: {probe_path} is not a probe entry", file=sys.stderr)
            return 2
        if int(found.group(1), 16) != info["va"]:
            print(f"accel: {probe_path} probes {int(found.group(1), 16):#010x}, not "
                  f"{info['va']:#010x}", file=sys.stderr)
            return 2
    else:
        # Under `PATCH_LEN` bytes the patch layer never installs the body, so there is nothing for a
        # probe to reach: `wire_text` drops it and the comparison still proves the translation.
        probe_row = tpl["probe_row"] if info["size"] >= PATCH_LEN else None
    if probe_row is None:
        print(f"[wire] note: {info['va']:#010x} is {info['size']} B, too short for a `jmp rel32` — "
              f"no probe entry, the comparison alone covers it")

    totals = args.totals or tpl["totals"]
    group = args.group or tpl["group"]
    if comparator_name(comparator) != tpl["comparator_name"]:
        print(f"[wire] note: the comparator is `{comparator_name(comparator)}`, the function is "
              f"`{info['name']}` — the totals row is retargeted to the comparator, but the "
              f"starter was written for another name (re-run `brief {info['va']:#010x} "
              f"--name {info['name']}`)")
    path = Path(args.diff) if args.diff else None
    stand = Stand(stand_parts(path), header=stand_header(path))
    original = stand.text
    updated, problems = wire(stand, info, tpl, comparator, probe_row, totals, group)
    if problems:
        print("[wire] refused, nothing written:", file=sys.stderr)
        for problem in problems:
            print(f"      {problem}", file=sys.stderr)
        return 1

    # A group's work is either a `switch` over cases or a loop over a case table; both show up
    # as a `totals.cases` bump, which is what `gate` counts at run time, so one marker is enough
    # and the `case` keyword only adds confidence.
    markers = len(re.findall(r"\+\+totals\.cases|totals\.cases\s*\+=|\bcase\b", comparator))
    if markers < 1 and not family:
        print(f"[wire] warning: {comparator_path.name} looks empty ({markers} case marker(s)); "
              f"`gate` reports a group with 0 cases as a failure")

    if args.dry_run:
        shown = 0
        for part_path, part_text in updated.changed():
            part_original = updated.original_of(part_path)
            for line in difflib.unified_diff(part_original.splitlines(keepends=True),
                                             part_text.splitlines(keepends=True),
                                             fromfile=str(part_path),
                                             tofile=str(part_path) + " (wired)", n=3):
                sys.stdout.write(line if line.endswith("\n") else line + "\n")
                shown += 1
                if shown > 240:
                    print("... diff truncated (`--dry-run`)")
                    break
        print(f"[wire] dry run: {len(updated.changed())} file(s) would change, "
              f"{len(updated.text.splitlines()) - len(original.splitlines())} line(s) net; "
              f"nothing written")
        return 0

    for part_path, part_text in updated.changed():
        write_text(part_path, part_text)
    print(f"[wire] {info['name']} ({info['va']:#010x}) wired into "
          f"{', '.join(str(part) for part, _t in updated.changed())}")
    print(f"        comparator {comparator_name(comparator)}, totals {totals}, "
          f"group \"{group}\", probe {info['va']:#010x}")
    print("        next: `python tools/scripts/cycle.py gate`")
    return 0


# ---------------------------------------------------------------------------------------
# family
# ---------------------------------------------------------------------------------------
# A family is the same shared helper called with a different operand. `wire` already writes
# the stand for one member automatically, but it spends five insertion points per body, and
# a family of 133 bodies spends 133 wrappers, 133 totals rows and 266 array tokens to say one
# thing. `family` reads the wrappers the file already has, proves they are the same call with
# a different operand, and collapses them into one member table plus one loop. The loop calls
# the helper per row, so each member still prints its own `[diff]` line, `names[]` and `all[]`
# stay the one-to-one report, and the case count must not move -- that is the acceptance test
# and `family --apply` puts the file back if it does.
#
# Evidence: AGENTS.md §7.2 (the stand is the only oracle; it must not be weakened).
FAMILY_WRAPPER = re.compile(
    r"Totals (Compare\w+)\((\w+) original\) \{\n  return (\w+)\((.*?)\);\n\}\n\n", re.S)
FAMILY_TOTALS = re.compile(
    r"  const Totals (\w+) = (\w+)\(\n"
    r"      reinterpret_cast<\w+>\(static_cast<uintptr_t>\((0x[0-9A-Fa-f]+)u\)\)\);\n")


def split_args(text):
    """Split a call argument list on the commas that are at depth zero."""
    args, depth, current = [], 0, []
    for char in text:
        if char in "{(<[":
            depth += 1
        elif char in "})>]":
            depth -= 1
        if char == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def wrapper_families(text):
    """{key: [member]} for every one-delegation wrapper the stand still spells out."""
    totals = {m.group(2): (m.group(1), int(m.group(3), 16)) for m in
              FAMILY_TOTALS.finditer(text)}
    families = {}
    for match in FAMILY_WRAPPER.finditer(text):
        name, sig, helper, raw = match.groups()
        args = split_args(raw)
        # A family row can only carry literals; anything else is a body that shares a helper
        # but not a fixture, and that has to stay a wrapper.
        if len(args) < 4 or args[0] != "original":
            continue
        translated = re.search(r"&[\w:]+", args[1])
        store = re.match(r"(\w+)\{", args[3])
        if translated is None or store is None or not args[2].startswith('"'):
            continue
        if any(not re.match(r"\w+\{.*\}$", arg) for arg in args[3:]):
            continue
        if name not in totals:
            continue
        totals_symbol, va = totals[name]
        key = (helper, sig, store.group(1), len(args))
        families.setdefault(key, []).append(
            {"wrapper": name, "totals": totals_symbol, "va": va, "group": args[2],
             "translated": translated.group(0), "store": args[3], "match": match})
    return families


def family_block(key, members, evidence="AGENTS.md 7.2"):
    helper, sig, store, _arity = key
    rows = "\n".join(
        f"  {{0x{member['va']:08X}u, reinterpret_cast<uintptr_t>({member['translated']}), "
        f"{member['group']}, {member['store']}}}," for member in members)
    return (f"// The {helper} family: {len(members)} bodies that are one call to the same helper "
            f"with a different\n"
            f"// operand. The rows carry what the per-member wrappers spelled out; the loop calls "
            f"the\n"
            f"// helper per row and fills one totals per row, and `all[]`/`names[]` address those\n"
            f"// totals by index, so every member still prints its own `[diff]` line. Evidence: "
            f"{evidence}.\n"
            f"struct {helper}Member {{\n"
            f"  uint32_t va;\n"
            f"  uintptr_t translated;\n"
            f"  const char* name;\n"
            f"  {store} store;\n"
            f"}};\n\n"
            f"static const {helper}Member k{helper}Family[] = {{\n{rows}\n}};\n\n"
            f"// Filled in row order by Verify{helper}Family(); `all[]` names the same slots.\n"
            f"static Totals k{helper}Totals[{len(members)}];\n\n"
            f"void Verify{helper}Family() {{\n"
            f"  size_t slot = 0;\n"
            f"  for (const {helper}Member& member : k{helper}Family) {{\n"
            f"    k{helper}Totals[slot++] = {helper}(\n"
            f"        reinterpret_cast<{sig}>(static_cast<uintptr_t>(member.va)),\n"
            f"        reinterpret_cast<{sig}>(member.translated), member.name, member.store);\n"
            f"  }}\n"
            f"}}\n\n")


def drop_token(body, token):
    """Remove one entry of a comma-separated table body, separator included."""
    index = body.find(token)
    if index < 0 or body.find(token, index + 1) >= 0:
        return None
    start, stop = index, index + len(token)
    after = body[stop:]
    lead = len(after) - len(after.lstrip())
    if after[lead:lead + 1] == ",":
        stop += lead + 1
        while stop < len(body) and body[stop] in " \t":
            stop += 1
        if stop < len(body) and body[stop] == "\n":
            stop += 1
        # keep the indent of the next line if it was already there
        return body[:start] + body[stop:]
    before = body[:start]
    trail = len(before) - len(before.rstrip())
    cut = start - trail
    if cut > 0 and body[cut - 1] == ",":
        cut -= 1
    return body[:cut] + body[stop:]


def apply_family(text, key, members, evidence):
    """Returns (new text, note) or (None, problem)."""
    if "\nbool VerifyPatchLayer(" not in text:
        parts = stand_parts()
        if len(parts) > 1:
            # Collapsing a family deletes wrappers and totals rows, re-points `all[]`/`names[]`
            # and installs the table inside `VerifyPatchLayer()`: a split stand keeps those in
            # four different files, so one text in / one text out cannot express the edit.
            # Refuse with the reason instead of reporting a missing anchor.
            return None, (f"the stand is split over {len(parts)} translation units, and a family "
                          f"collapse spans all of them: run `standsplit.py --shards 1 --write` "
                          f"first, collapse the family, then re-shard")
    helper = key[0]
    if f"k{helper}Family" in text or f"Verify{helper}Family" in text:
        return None, f"the {helper} family is already collapsed"
    body = text
    # The wrappers and their totals rows go first, in one pass from the end of the file so the
    # earlier offsets stay valid; the earliest totals row is where the family gets called.
    spans, call_at = [], None
    for member in members:
        found = [c for c in FAMILY_WRAPPER.finditer(body) if c.group(1) == member["wrapper"]]
        if len(found) != 1:
            return None, f"wrapper {member['wrapper']} matches {len(found)} time(s)"
        spans.append((found[0].start(), found[0].end()))
    for member in members:
        found = [c for c in FAMILY_TOTALS.finditer(body) if c.group(1) == member["totals"]]
        if len(found) != 1:
            return None, f"totals row {member['totals']} matches {len(found)} time(s)"
        if call_at is None or found[0].start() < call_at:
            call_at = found[0].start()
        spans.append((found[0].start(), found[0].end()))
    for start, stop in sorted(spans, reverse=True):
        body = body[:start] + body[stop:]
        if call_at is not None and start < call_at:
            call_at -= stop - start
    helper_name = helper
    # `all[]` names each member's totals and `names[]` names its symbol at the same index, so
    # the family has to keep both entries and only re-point `all[]` at the shared array.
    names_block = body[body.find("  const char* names[] = {"):]
    names_block = names_block[:names_block.index("};")]
    all_block = body[body.find("  const Totals* all[] = {"):]
    all_block = all_block[:all_block.index("};")]
    names = re.findall(r'"([^"]+)"', names_block)
    index_of = [m.group(1) for m in re.finditer(r"&(\w+)", all_block)]
    ordered = []
    for member in members:
        symbol = member["translated"].rsplit("::", 1)[-1]
        if member["totals"] not in index_of:
            return None, f"all[] has no &{member['totals']}"
        if symbol not in names:
            return None, f"names[] has no {symbol}"
        slot = index_of.index(member["totals"])
        if names.index(symbol) != slot:
            return None, f"{symbol} and {member['totals']} are at different indexes"
        ordered.append((slot, member))
    ordered.sort(key=lambda pair: pair[0])
    for slot, (_, member) in enumerate(ordered):
        token = f"&{member['totals']}"
        if body.count(token) != 1:
            return None, f"{token} appears {body.count(token)} time(s)"
        body = body.replace(token, f"&k{helper_name}Totals[{slot}]")
    members = [member for _, member in ordered]
    block = family_block(key, members)
    # The array has to be filled before the report prints it, so the call goes right above the
    # loop that reads `all[]` -- the last one, which is main; the same loop also exists in a
    # helper near the top of the file. Insert the call first: the block below it would shift it.
    report = body.rfind("\n  size_t mismatches = 0;")
    if report < 0:
        return None, "anchor `size_t mismatches = 0;` not found"
    body = insert_at(body, report, f"\n  Verify{helper_name}Family();")
    anchor = body.find("\nbool VerifyPatchLayer(")
    if anchor < 0:
        return None, "anchor `bool VerifyPatchLayer(` not found"
    body = insert_at(body, anchor + 1, block)
    if body.count(f"  Verify{helper_name}Family();") != 1:
        return None, "the family call was not inserted exactly once"
    if call_at is None:
        return None, "no totals row was found for the wrapper call site"
    return body, f"{len(members)} wrapper(s) -> one table, evidence {evidence}"


def cmd_family(args):
    text = read_text(cycle.DIFF_CPP)
    parts = stand_parts()
    if len(parts) > 1:
        print(f"[family] the stand is split over {len(parts)} translation units "
              f"({', '.join(path.name for path, _t in parts)}); the wrappers live in the "
              f"shards and a collapse spans all of them, so this reads as empty. Run "
              f"`standsplit.py --shards 1 --write` first, collapse the family, then re-shard",
              file=sys.stderr)
        return 1
    families = wrapper_families(text)
    keyed = sorted(families.items(), key=lambda kv: -len(kv[1]))
    if args.helper:
        keyed = [kv for kv in keyed if kv[0][0] == args.helper]
    if not keyed:
        print(f"[family] no wrapper delegates to {args.helper or 'any helper'} in "
              f"{cycle.DIFF_CPP}", file=sys.stderr)
        return 1
    print("[family] wrappers in the stand, by helper:")
    for key, members in keyed:
        savings = len(members) * 7
        print(f"  {len(members):4d}  {key[0]}({key[1]})  store {key[2]}  "
              f"~{savings} line(s) of boilerplate")
    if not args.apply:
        key, members = keyed[0]
        print(f"\n[family] the largest is {key[0]}: {len(members)} member(s)")
        for member in members[:3]:
            print(f"          {member['va']:#010x} {member['wrapper']} {member['group']}")
        print(f"[family] dry run: nothing written. `--apply --helper {key[0]}` collapses it")
        return 0
    key, members = keyed[0]
    updated, note = apply_family(text, key, members, args.ev)
    if updated is None:
        print(f"[family] refused: {note}", file=sys.stderr)
        return 1
    if args.dry_run:
        diff = list(difflib.unified_diff(text.splitlines(), updated.splitlines(),
                                        "diff.cpp", "diff.cpp", n=1, lineterm=""))
        for line in diff[:240]:
            sys.stdout.write(line + "\n")
        if len(diff) > 240:
            print("... diff truncated (`--dry-run`)")
        print(f"[family] dry run: {cycle.DIFF_CPP} would lose "
              f"{len(text.splitlines()) - len(updated.splitlines())} line(s); nothing written")
        return 0
    backup = text
    write_text(cycle.DIFF_CPP, updated)
    print(f"[family] {note}; {len(text.splitlines()) - len(updated.splitlines())} line(s) gone")
    ok = cycle.build(expect=cycle.DIFF_CPP.name)
    if not ok:
        write_text(cycle.DIFF_CPP, backup)
        print("[family] build FAILED, diff.cpp restored")
        return 1
    stdout, exit_code = cycle.run_diff()
    stats = cycle.parse_diff_output(stdout, exit_code)
    print(f"[family] diff: {stats['cases']} cases, {stats['mismatches']} mismatch, "
          f"{len(stats['groups'])} group(s), exit {exit_code}")
    if not stats["passed"] or stats["fault"]:
        write_text(cycle.DIFF_CPP, backup)
        cycle.build(expect=cycle.DIFF_CPP.name)
        print("[family] the stand disagreed with itself, diff.cpp restored")
        return 1
    print("[family] next: `python tools/scripts/cycle.py gate`")
    return 0


# ---------------------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------------------
class Report:
    def __init__(self, quiet=False):
        self.rows = []
        self.quiet = quiet

    def say(self, line):
        if not self.quiet:
            print(line)

    def add(self, ok, name, detail="", notes=()):
        level = "PASS" if ok else ("FAIL" if ok is False else "WARN")
        self.rows.append((level, name, detail))
        self.say(f"{level}  {name:<13} {detail}")
        for note in list(notes)[:8]:
            self.say(f"      {note}")

    def warn(self, name, detail="", notes=()):
        self.rows.append(("WARN", name, detail))
        self.say(f"{'WARN'}  {name:<13} {detail}")
        for note in list(notes)[:8]:
            self.say(f"      {note}")

    def failed(self):
        return [row for row in self.rows if row[0] == "FAIL"]

    def warned(self):
        return [row for row in self.rows if row[0] == "WARN"]


def normalise(name):
    text = re.sub(r"^RCF_", "", name)
    text = re.sub(r"_totals$", "", text)
    return re.sub(r"[^a-z0-9]", "", text.lower())


TEXT_SUFFIXES = (".md", ".cpp", ".h", ".hpp", ".py", ".txt", ".json", ".bat", ".ps1",
                 ".css", ".html", ".svg")


def cyrillic_files():
    """Tracked text files: the same set `cycle.py gate` scans for Cyrillic."""
    result = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True,
                            encoding="utf-8", errors="replace")
    return [name for name in (result.stdout or "").split()
            if name.endswith(TEXT_SUFFIXES) and (ROOT / name).is_file()]


FAMILY_ARRAY = re.compile(r"(?:static|inline) Totals (k\w+)\[(\d+)\];")
# A row table and its row struct are two separate declarations, and a sharded stand emits them
# in different blocks (the types together, the tables where their storage group lands). Pairing
# them by name instead of by adjacency keeps this scanner independent of where a unit sits.
MEMBER_STRUCT = re.compile(r"struct (\w+)Member \{\n.*?\n\};", re.S)
FAMILY_TABLE = re.compile(
    r"(?:static|inline) const (\w+)Member (k\w+)\[\] = \{(.*?)\n\};", re.S)
FAMILY_SLOT = re.compile(r"&?(k\w+)\[(\d+)\]")

# The MSVC x86 inline assembler reads a bracketed constant with no base and no index as an
# *immediate*: `mov al, byte ptr [45C16Ch]` became `mov al, 6Ch` -- a silent truncation, no
# diagnostic, and only the stand sees it as an unexplained 557/558 (EV-0414). The `ds:`
# override forces the memory reference, so both `preflight` and the emitter refuse the bare
# spelling: the first over what is written, the second before anything is written.
ASM_MEMORY = re.compile(r"\[([^\[\]]*)\]")
ASM_OPEN = re.compile(r"^\s*__asm\s*\{?\s*$")
ASM_SEGMENT = re.compile(r"[a-z]{1,3}:\s*$")
ASM_REGISTER = re.compile(
    r"\b(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|al|ah|bl|bh|cl|ch|dl|dh)\b",
    re.IGNORECASE)


def asm_bare_absolute(code):
    """The bare absolute operand in one MASM line, or None. See ASM_MEMORY.

    `lea` is exempt: it produces the address's value, which is the address, not the memory at
    it, so a constant operand is exactly what it means.
    """
    code = code.split(";", 1)[0]          # the asm trailer is a comment, not an operand
    if "[" not in code or code.strip().split(" ", 1)[0].lower() == "lea":
        return None
    for match in ASM_MEMORY.finditer(code):
        inner = match.group(1)
        if ASM_REGISTER.search(inner):
            continue
        if ASM_SEGMENT.search(code[:match.start()].lower()):
            continue
        return inner.strip()
    return None


def member_tables(text):
    """{table name: row body} for every `k…Family[]`/`k…Member` table whose struct is declared."""
    structs = {match.group(1) for match in MEMBER_STRUCT.finditer(text)}
    return {match.group(2): match.group(3) for match in MEMBER_TABLE.finditer(text)
            if match.group(1) in structs}


def family_arrays(text):
    """{totals array: (slots, [RCF_ symbol per slot])} for every collapsed family."""
    arrays = {m.group(1): (int(m.group(2)), []) for m in FAMILY_ARRAY.finditer(text)}
    for name, body in member_tables(text).items():
        totals = name.replace("Family", "Totals")
        if totals not in arrays:
            continue
        rows = [line for line in body.splitlines() if line.strip().startswith("{0x")]
        symbols = []
        for row in rows:
            found = re.search(r"RCF_\w+", row)
            symbols.append(found.group(0) if found else "")
        arrays[totals] = (arrays[totals][0], symbols)
    return arrays


PROBE_LOOP = re.compile(
    r"for \(const \w+& \w+ : (k\w+)\) \{\n(?:[^\n]*\n){0,6}?\s*probes\.push_back\(\{\w+\.va,")

MEMBER_TABLE = re.compile(
    r"(?:static|inline) const (?:std::vector<)?(\w+)Member>?"
    r" (k\w+)(?:\[\])? = \{(.*?)\n\};", re.S)


def family_probe_rows(text):
    """The VAs of family tables whose probes are pushed by a loop over the table.

    `preflight` reads the probe table statically, so a collapsed family that installs one probe
    per row at run time looks like a hundred missing probes. The loop names the table, and the
    table rows spell the VA first, so the two are enough to rebuild the list.
    """
    bodies = member_tables(text)
    out = []
    for match in PROBE_LOOP.finditer(text):
        # A row opens at four-space indentation and spells the VA first; a continuation line
        # (the window braces of an effect row) is indented one level deeper, and its first
        # number is a window, not a member.
        body = bodies.get(match.group(1), "")
        for va in re.finditer(r"(?m)^ {0,4}\{\s*0x([0-9a-fA-F]{8})", body):
            out.append(int(va.group(1), 16))
    return out


# A guest `__thiscall` takes its object in ECX and pops its stack words itself. A translation
# that reaches such a VA through `reinterpret_cast<...>(0x…)` leaves ECX alone and, once the
# callee is patched, pops the same words a second time: 4n bytes of drift per call, and the
# calling body's own `ret` returns into whatever it finds on the stack. That is EV-0427
# (`RCF_Stl_CopyIndexedEntry`): while the callee is original bytes the mistake is invisible, so
# only the stand of a *later* wave finds it. This is the static form: it reads the callee's
# epilogue and says which adapter the call site has to use.
CONV_CALL = re.compile(
    r"reinterpret_cast<\s*(.+?)\s*>\s*\(\s*static_cast<uintptr_t>\s*\(\s*"
    r"(0x[0-9a-fA-F]{6,8})u?\s*\)\s*\)", re.S)
CONV_ALIAS = re.compile(
    r"using\s+(\w+)\s*=\s*[\w:<>\s]+?\(\s*(__[a-z]+)\s*\*\s*\)\s*\(([^)]*)\)\s*;")
CONV_TYPEDEF = re.compile(
    r"typedef\s+[\w:<>\s]+?\(\s*(__[a-z]+)\s*\*\s*(\w+)\s*\)\s*\(([^)]*)\)\s*;")

# The `call-conv` row below skips a source that contains neither literal before it runs
# `CONV_CALL` on it: 2 668 of the 3 695 files cannot match at all, and in each of them
# the lazy `(.+?)` rescans to the end of the file at every `reinterpret_cast<`, which is
# 11.6 s of the 11.7 s that row used to cost. Both literals are required by the pattern
# above, and this line is what keeps the skip sound instead of a coincidence of it.
assert ("reinterpret_cast<" in CONV_CALL.pattern
        and "static_cast<uintptr_t>" in CONV_CALL.pattern)


# The ABI stub, not the epilogue, decides how many parameters a `kThiscallN` translation has:
# `patch.cpp` forwards `(ecx, [esp+4], ... [esp+4N])`, so the definition has to name N + 1 of
# them. A definition that names N compiles, and it even passes the differential stand -- the
# comparator calls it through its own signature -- and then loses a word at every *patched*
# call site: the duplicated ECX arrives in place of the first stack argument. EV-0428 is that
# defect (`RCF_Stl_ResetAndForward`, `before=FFFFFCD9 after=FFFFFCDE`), and only the
# patch-layer probe saw it, after a Release build and a 35 s stand.
THISCALL_ABI = re.compile(r"Thiscall(\d{1,2})")

# The code points of the `"\u0400" <= ch <= "\u04ff"` test the `english` row used
# to walk in Python: one C-level scan over 11 883 files instead of a loop over their
# characters, with the same count (11 883 file(s) compared, 0 disagreement --
# perf-baseline.md section 20).
CYRILLIC = re.compile("[\u0400-\u04ff]")


def parameter_count(source: str, name: str):
    """Parameters in the definition of `name`, or None when the list has nested parens.

    A parameter that is itself a function pointer nests parentheses and would need a real
    parser; those definitions are skipped rather than guessed at.
    """
    match = re.search(rf"\b{re.escape(name)}\s*\(([^()]*)\)\s*\{{", source, re.S)
    if match is None:
        return None
    params = match.group(1).strip()
    if not params or params == "void":
        return 0
    count, depth = 1, 0
    for character in params:
        if character in "<(":
            depth += 1
        elif character in ">)":
            depth -= 1
        elif character == "," and depth == 0:
            count += 1
    return count


def cast_convention(spelling, aliases):
    """(convention, argument count) for a cast target, resolving the file's own aliases."""
    if spelling in aliases:
        return aliases[spelling]
    convention = re.search(r"\(\s*(__[a-z]+)\s*\*", spelling)
    inside = re.search(r"\)\s*\(([^)]*)\)", spelling)
    if convention is None or inside is None:
        return None
    return convention.group(1), len([a for a in inside.group(1).split(",") if a.strip()])


# `guest_self_shape` and `entry_epilogue` are pure functions of a VA and the mapped bytes:
# both read one window of a body that does not change for the process's lifetime, and neither
# keeps state. They are also asked far more often than there are distinct addresses -- one
# `coverage` run asks about 10 478 callees that resolve to 4 318 addresses, the busiest one
# 949 times -- so without a memo the same 640-byte window is decoded again and again. The
# memo is per process, keyed by the VA alone (the window and the hop bound are constants, and
# `guest_image()`/`disassembler()` are singletons for the process), and it answers in an
# untouched `dict` lookup. `BFMC_ABI_MEMO=0` turns it off so the cached and uncached answers
# can be compared byte for byte; `abi_memo_clear()` drops it (a test that plants bytes into
# the image between calls needs that).
_ABI_MEMO = {}
_ABI_MEMO_ON = None


def abi_memo_enabled():
    """Whether the ABI memo answers: on unless `BFMC_ABI_MEMO` is `0`."""
    global _ABI_MEMO_ON
    if _ABI_MEMO_ON is None:
        _ABI_MEMO_ON = os.environ.get("BFMC_ABI_MEMO", "1") not in ("0", "", "no", "off")
    return _ABI_MEMO_ON


def abi_memo_clear():
    """Forget every memoised answer and re-read `BFMC_ABI_MEMO` on the next call."""
    global _ABI_MEMO_ON
    _ABI_MEMO.clear()
    _ABI_MEMO_ON = None


def abi_memo_stats():
    """(entries held, hits, misses) -- what `perf-baseline.md` quotes."""
    return len(_ABI_MEMO), _ABI_MEMO_HITS["n"], _ABI_MEMO_MISSES["n"]


_ABI_MEMO_HITS = {"n": 0}
_ABI_MEMO_MISSES = {"n": 0}


def _abi_memo(kind, va, miss):
    """One memoised answer of `kind` (`shape`/`epilogue`) for `va`, or `miss(va)` if unheld.

    `None` is a real answer ("this window holds no epilogue") and is cached like any other, so
    a refused body is not re-decoded on every caller.
    """
    if not abi_memo_enabled():
        return miss(va)
    key = (kind, va)
    try:
        answer = _ABI_MEMO[key]
    except KeyError:
        pass
    except TypeError:                    # an unhashable argument is a caller defect; answer it
        return miss(va)
    else:
        _ABI_MEMO_HITS["n"] += 1
        return answer
    answer = miss(va)
    _ABI_MEMO[key] = answer
    _ABI_MEMO_MISSES["n"] += 1
    return answer


# How many bytes of a callee are read before its `ret` or `jmp` is looked for. 160 was the
# original window and it simply truncates every body longer than that (`0x002d1810` opens with
# `sub esp,0x60`), which then reads as "no epilogue" and clears the caller's pushed stack.
SELF_SHAPE_WINDOW = 640


_CFG_BODY_SIZES = None
_CFG_BODY_STARTS = None
_CFG_CONTINUATION_MEMO = {}


def _cfg_body_size(va):
    """The function's decoded size from the pool CSV, or 0 when the VA is not a start."""
    global _CFG_BODY_SIZES, _CFG_BODY_STARTS
    if _CFG_BODY_SIZES is None:
        _CFG_BODY_SIZES = {}
        try:
            for row in cycle.read_csv(cycle.FUNCS_CSV):
                addr = row.get("addr", "")
                if addr.startswith("0x"):
                    _CFG_BODY_SIZES[int(addr, 16)] = int(row["size_bytes"])
        except (OSError, KeyError, ValueError):
            _CFG_BODY_SIZES = {}
        _CFG_BODY_STARTS = sorted(_CFG_BODY_SIZES)
    return _CFG_BODY_SIZES.get(va, 0)


def _cfg_next_body_start(va):
    """The next function start strictly after `va`, or None."""
    _cfg_body_size(va)
    if not _CFG_BODY_STARTS:
        return None
    i = bisect.bisect_right(_CFG_BODY_STARTS, va)
    return _CFG_BODY_STARTS[i] if i < len(_CFG_BODY_STARTS) else None


def _cfg_continuation_span(va):
    """Total bytes of `va`'s row plus any contiguous split continuation rows.

    The legacy census table occasionally splits one linear body into a short first row and an
    uncalled continuation row that begins at the exact next byte (0x96280 is 12 B of a
    125 B body, followed by 0x9628c with caller_sites == 0; the same at 0x14c720).
    A row is a continuation only when the next row starts immediately at the row end,
    has no callers of its own, and the previous row falls through into it without a
    terminator, call, or loop edge.  That excludes real adjacent functions and rows
    whose last call is noreturn (0x1ca8c0 -> 0x1cad40), while still merging a split
    body whose first row ends on a conditional branch or arithmetic.
    """
    cached = _CFG_CONTINUATION_MEMO.get(va)
    if cached is not None:
        return cached
    span = _cfg_body_size(va)
    if not span:
        _CFG_CONTINUATION_MEMO[va] = 0
        return 0
    md = disassembler()[0] if disassembler() else None
    image = guest_image()
    try:
        while md is not None:
            end = va + span
            if _cfg_body_size(end) == 0:
                break
            row = _index().get(end) or {}
            try:
                if int(row.get("caller_sites", "0"), 0) != 0:
                    break
            except ValueError:
                break
            try:
                last = None
                for insn in md.disasm(bytes(image.read_va(va, span)), va):
                    last = insn
            except (ValueError, AssertionError):
                break
            if last is None or last.address + last.size != end:
                break
            mnemonic = last.mnemonic
            if mnemonic.startswith(("ret", "retf", "retn", "jmp", "ljmp", "call",
                                    "callf", "loop", "int3", "hlt", "ud2", "iret")):
                break
            span += _cfg_body_size(end)
    except Exception:
        pass
    _CFG_CONTINUATION_MEMO[va] = span
    return span


def _jump_table_entries(body_va, body_size, table_va, index_reg, scale, _op_mem):
    """Targets of an in-body `jmp [index*scale + table]`, or None when unproven.

    A switch jump table sits after the body in `.text` and every entry is a VA inside the
    same body (`0x30e8fe` table 0x30eecf -> 22 entries, `0x26ed80` table 0x26edc0 -> 4).
    Reading stops at the first dword that is not a body address, so the byte table MSVC
    places right after the jump table ends the read naturally. A table that reaches outside
    the body is refused: that is an indirect dispatch whose targets are not this body's
    epilogue, and guessing its pops would be the old linear-decoder defect again.
    """
    if not index_reg or scale != 4 or not table_va or not body_size:
        return None
    image = guest_image()
    lo, hi = body_va, body_va + body_size
    if lo <= table_va < hi:
        return None
    targets = []
    for i in range(256):
        try:
            raw = image.read_va((table_va + 4 * i) & 0xFFFFFFFF, 4)
        except (ValueError, AssertionError):
            break
        if len(raw) < 4:
            break
        entry = int.from_bytes(raw, "little")
        if not (lo <= entry < hi):
            break
        targets.append(entry)
    return targets or None


# Packed incoming-register liveness for the general ABI walker.  Each tracked
# register owns 32 bits (one bit per value bit); a read of any still-live bit
# marks the whole register used, and a write kills only the bits it defines
# (`mov dl,1` keeps the upper 24 bits of incoming EDX live).
_REG_LAYOUT = (
    ("eax", 0, ("eax", "ax", "al", "ah")),
    ("ecx", 32, ("ecx", "cx", "cl", "ch")),
    ("edx", 64, ("edx", "dx", "dl", "dh")),
    ("ebx", 96, ("ebx", "bx", "bl", "bh")),
    ("esi", 128, ("esi", "si")),
    ("edi", 160, ("edi", "di")),
    ("ebp", 192, ("ebp", "bp")),
)
REG_BITS = {name: 0xFFFFFFFF << shift for name, shift, _subs in _REG_LAYOUT}
REG_SUB = {}
for _name, _shift, _subs in _REG_LAYOUT:
    for _sub in _subs:
        _width = {"al": 8, "ah": 8, "ax": 16, "eax": 32, "cl": 8, "ch": 8,
                  "cx": 16, "ecx": 32, "dl": 8, "dh": 8, "dx": 16, "edx": 32,
                  "bl": 8, "bh": 8, "bx": 16, "ebx": 32, "si": 16, "esi": 32,
                  "di": 16, "edi": 32, "bp": 16, "ebp": 32}[_sub]
        if _sub in ("ah", "ch", "dh", "bh"):
            REG_SUB[_sub] = 0xFF << (_shift + 8)
        else:
            REG_SUB[_sub] = ((1 << _width) - 1) << _shift
ALL_REGS = 0
for _bits in REG_BITS.values():
    ALL_REGS |= _bits
EAX_BITS, ECX_BITS, EDX_BITS = REG_BITS["eax"], REG_BITS["ecx"], REG_BITS["edx"]
EBX_BITS, ESI_BITS, EDI_BITS, EBP_BITS = (REG_BITS["ebx"], REG_BITS["esi"],
                                          REG_BITS["edi"], REG_BITS["ebp"])
VOLATILE_BITS = EAX_BITS | ECX_BITS | EDX_BITS
FLAGS_BIT = 1 << 224          # internal backward-liveness bit for EFLAGS
ECX_SUB = {name: mask for name, mask in REG_SUB.items()
           if name in ("cl", "ch", "cx", "ecx")}


def _mask_of(names):
    out = 0
    for name in names:
        out |= REG_SUB.get(name, 0)
    return out


def _reg_full_of(mask):
    """The full-register bits touched by a packed sub-register mask."""
    out = 0
    for name, bits in REG_BITS.items():
        if mask & bits:
            out |= bits
    return out


_CFG_ACTIVE = set()
def _cfg_abi(va):
    """`_cfg_abi_walk` with a reentrancy guard for directed-call propagation."""
    if va in _CFG_ACTIVE:
        return None
    _CFG_ACTIVE.add(va)
    try:
        return _cfg_abi_walk(va)
    finally:
        _CFG_ACTIVE.discard(va)


def _cfg_abi_walk(va):
    """Walk every statically reachable path of one body to its `ret`.

    Returns a dict with the epilogue `pops`, the incoming-register dependencies
    (`ecx`, `edx`, `eax`, `ebx`, `esi`, `edi`, `ebp`), the stack-argument contract
    (`stack_args`, or None when the stack was not provable) and `hops`, or None
    when the reachable returns disagree or an indirect transfer was unresolved.

    The walk simulates two things along each path:
      * incoming-register liveness as packed bitmasks (`REG_SUB`): a read of a
        still-live bit marks that register as an input, a write kills only the
        bits it defines, calls consume incoming ECX/EDX/... through a known
        direct callee and clobber the volatile file;
      * entry-relative ESP/EBP offsets (`esp=0` at entry, so `[esp+4]` is the
        first caller stack word): pushes/pops, `sub/add esp`, frames
        (`push ebp; mov ebp,esp` -> `[ebp+8]` is entry+4), calls with the
        callee's `ret n`, and every constant `[esp+disp]`/`[ebp+disp]` memory
        reference.  Anything that makes the offset unknowable marks the stack
        contract unknown instead of guessing a count.
    """
    cap = disassembler()
    if not cap:
        return None
    md, _grp_int, grp_jump, grp_ret, op_imm, op_mem = cap
    op_reg = 1
    image = guest_image()
    if not va or not image.read_va(va, 1):
        return None
    row_size = _cfg_continuation_span(va)
    row_end = va + row_size if row_size else 0

    next_start = _cfg_next_body_start(va)
    if row_end:
        _cfg_body_size(va)
        i = bisect.bisect_left(_CFG_BODY_STARTS or (), row_end)
        next_start = _CFG_BODY_STARTS[i] if _CFG_BODY_STARTS and i < len(_CFG_BODY_STARTS) else None

    def is_local_target(target):
        # An immediate branch is an intra-body edge unless the target is itself a known
        # function start or another function begins between here and there.  The legacy CSV
        # row may cover only the entry block of a split body (0x96280 is 12 B of a 125 B
        # function, whose 111 B continuation row starts at 0x9628c), so the merged
        # continuation span defines the row's real extent.
        if target == va:
            return True
        if target <= va:
            return False
        if row_end and target < row_end:
            return True
        if _cfg_body_size(target) != 0:
            return False
        return next_start is None or next_start >= target

    pops_seen = set()
    hops_seen = []
    ret_ebp_seen = []
    blocks = {}
    budget = 8192
    unresolved = False
    used = 0                    # bits of incoming registers proven read
    depth0 = set()              # instruction addresses reached without a tail jump
    graph_insns = {}
    graph_edges = {}
    graph_callee = {}
    graph_call_slot_use = {}
    graph_ret = set()
    frame_mask_true = set()
    frame_mask_false = set()
    stack_fail = False          # an access/offset made the stack contract unknown
    stack_words = 0             # deepest dword slot above the return address

    # (block start, live bits, esp offset, ebp offset, ebp frame broken,
    #  ebp was installed by a save+lea pair, tail hops)
    work = [(va, ALL_REGS, 0, None, False, False, 0, {})]
    seen = set()

    def md_reg_name(insn, rid):
        return insn.reg_name(rid).lower()

    def note_mem_args(insn, esp_off, ebp_off, frame_broken):
        """Record stack-argument slots referenced by memory operands."""
        nonlocal stack_fail, stack_words
        ops = insn.operands
        if insn.mnemonic == "lea" and ops and ops[0].type == op_reg:
            dest = insn.reg_name(ops[0].reg).lower()
            if dest in ("esp", "ebp"):
                return              # frame/stack setup, not an argument reference
        for op in ops:
            if op.type != op_mem:
                continue
            mem = op.mem
            base = insn.reg_name(mem.base).lower() if mem.base else ""
            if base not in ("esp", "ebp"):
                continue
            if mem.index:
                # `[ebp + reg*scale - n]` on an intact EBP frame is an indexed
                # local array/vector slot inside this body's own block, exactly
                # like the fixed `[ebp - n]` accesses frame_plan sizes.  It can
                # never denote a statically addressed caller argument word.
                # Keep refusing indexed ESP or broken/unknown frames.
                if base == "ebp" and not frame_broken and ebp_off is not None \
                        and int(mem.disp) < 0:
                    continue
                stack_fail = True
                continue
            if base == "esp":
                if esp_off is None:
                    # With ESP's entry-relative offset lost (e.g. across an
                    # unmodelled indirect call), a negative displacement is
                    # still strictly below the current stack pointer: a local
                    # slot or a push, never a caller argument word.  Only a
                    # non-negative displacement could reach the return address
                    # or the caller's stack arguments.
                    if int(mem.disp) >= 0:
                        stack_fail = True
                    continue
                rel = esp_off + int(mem.disp)
            else:
                if frame_broken:
                    # Same rule for a broken EBP frame: `[ebp-disp]` is below
                    # the frame pointer and belongs to this body's own frame,
                    # whereas zero/positive displacement can reach caller args.
                    if int(mem.disp) >= 0:
                        stack_fail = True
                    continue
                if ebp_off is None:
                    continue            # EBP is a general pointer, not this frame
                rel = ebp_off + int(mem.disp)
            if rel >= 4:
                width = op.size if op.size else 4
                words = (rel + width - 4 + 3) // 4
                if words > stack_words:
                    stack_words = words

    def kill_reg(mask):
        return _reg_full_of(mask)

    def frame_save_slot(insn):
        """Return the `[esp+disp]` slot of `mov [esp+disp], ebp` or None."""
        if insn.mnemonic != "mov" or len(insn.operands) != 2:
            return None
        dst, src = insn.operands
        if dst.type != op_mem or src.type != op_reg:
            return None
        if insn.reg_name(src.reg).lower() != "ebp":
            return None
        mem = dst.mem
        if mem.index:
            return None
        base = insn.reg_name(mem.base).lower() if mem.base else ""
        if base != "esp":
            return None
        return int(mem.disp)

    def frame_lea_slot(insn):
        """Return the `[esp+disp]` slot of `lea ebp, [esp+disp]` or None."""
        if insn.mnemonic != "lea" or len(insn.operands) != 2:
            return None
        dst, src = insn.operands
        if dst.type != op_reg or src.type != op_mem:
            return None
        if insn.reg_name(dst.reg).lower() != "ebp":
            return None
        mem = src.mem
        if mem.index:
            return None
        base = insn.reg_name(mem.base).lower() if mem.base else ""
        if base != "esp":
            return None
        return int(mem.disp)

    def is_frame_save_pair(insns, idx):
        # `mov [esp+disp], ebp; lea ebp, [esp+disp]` is the SEH prolog helper
        # sequence: the store saves the caller's EBP and the LEA installs the
        # new frame pointer in the same slot.  The save reads EBP only to
        # preserve it, not as an incoming argument.
        if idx + 1 >= len(insns):
            return False
        slot = frame_save_slot(insns[idx])
        if slot is None:
            return False
        lea_slot = frame_lea_slot(insns[idx + 1])
        return lea_slot == slot

    def is_lea_after_save(insns, idx):
        if idx <= 0:
            return False
        slot = frame_save_slot(insns[idx - 1])
        if slot is None:
            return False
        lea_slot = frame_lea_slot(insns[idx])
        return lea_slot == slot

    while work:
        addr, live, esp_off, ebp_off, frame_broken, ebp_from_save, hops, slots = work.pop()
        live &= ~used
        if addr in blocks:
            insns, complete = blocks[addr]
        else:
            try:
                raw = bytes(image.read_va(addr, SELF_SHAPE_WINDOW))
            except (ValueError, AssertionError):
                raw = b""
            if not raw:
                unresolved = True
                continue
            insns = []
            for insn in md.disasm(raw, addr):
                insns.append(insn)
                if grp_ret in insn.groups or insn.mnemonic in ("int3", "hlt", "ud2", "jmp", "ljmp") \
                        or grp_jump in insn.groups or insn.mnemonic.startswith("loop"):
                    break
            complete = bool(insns) and insns[-1].address + insns[-1].size < addr + len(raw)
            blocks[addr] = (insns, complete)
        terminated = False
        last_next = None
        for idx, insn in enumerate(insns):
            key = (insn.address, live, esp_off, ebp_off, frame_broken, ebp_from_save, tuple(sorted(slots.items())))
            if key in seen:
                terminated = True
                break
            seen.add(key)
            budget -= 1
            if budget < 0:
                return None
            graph_insns.setdefault(insn.address, insn)
            if hops == 0:
                depth0.add(insn.address)
            mnemonic = insn.mnemonic
            low = insn.op_str.lower()
            compact = low.replace(" ", "")
            ops = insn.operands
            try:
                reads, writes = insn.regs_access()
            except Exception:
                reads, writes = (), ()
            read_mask = 0
            write_mask = 0
            read_has_esp = False
            write_has_esp = False
            for rid in reads:
                name = insn.reg_name(rid).lower()
                if name == "esp":
                    read_has_esp = True
                read_mask |= REG_SUB.get(name, 0)
            for wid in writes:
                name = insn.reg_name(wid).lower()
                if name == "esp":
                    write_has_esp = True
                write_mask |= REG_SUB.get(name, 0)
            # Once EBP is the frame pointer (`mov ebp,esp` / `lea ebp,...` or a
            # prolog helper call), every read of EBP (including `leave`,
            # `mov esp,ebp` and `[ebp+disp]`) uses that derived frame value,
            # never the caller's incoming EBP.  The save half of a save+lea
            # frame setup likewise only preserves EBP instead of reading it.
            ebp_is_frame = (ebp_off is not None and not frame_broken) \
                    or (ebp_off is None and is_frame_save_pair(insns, idx))
            if ebp_is_frame:
                frame_mask_true.add(insn.address)
                read_mask &= ~EBP_BITS
            else:
                frame_mask_false.add(insn.address)

            # ---- calls ------------------------------------------------------
            if mnemonic in ("call", "callf"):
                note_mem_args(insn, esp_off, ebp_off, frame_broken)
                hit = read_mask & live
                if hit:
                    used |= _reg_full_of(hit)
                    live &= ~_reg_full_of(hit)
                callee = None
                target = None
                if ops and ops[0].type == op_imm:
                    target = ops[0].imm & 0xFFFFFFFF
                if target and target != va and target not in _CFG_ACTIVE \
                        and _cfg_body_size(target):
                    callee = _abi_memo("abi", target, _cfg_abi)
                esp_at_call = esp_off
                if callee is not None:
                    slot_use = 0
                    if esp_at_call is not None:
                        for arg_k in range(int(callee.get("stack_args") or 0)):
                            bits = slots.get(esp_at_call + 4 * arg_k, 0)
                            if bits:
                                slot_use |= bits
                    if slot_use:
                        used |= slot_use
                        live &= ~slot_use
                        graph_call_slot_use[insn.address] = \
                            graph_call_slot_use.get(insn.address, 0) | slot_use
                    derived_ebp = ebp_off is not None and not frame_broken
                    for reg in ("ecx", "edx", "eax", "ebx", "esi", "edi", "ebp"):
                        bits = REG_BITS[reg]
                        if reg == "ebp" and derived_ebp:
                            continue
                        if callee.get(reg) and (live & bits):
                            used |= bits
                            live &= ~bits
                slots = {}
                # Every call clobbers the volatile file; callee-saved regs stay
                # live (a callee that reads them propagated its use above).
                live &= ~VOLATILE_BITS
                if callee is not None:
                    if esp_at_call is not None:
                        esp_off = esp_at_call + 4 * callee["pops"]
                    else:
                        esp_off = None
                    ret_ebp = callee.get("ret_ebp")
                    if ret_ebp is not None:
                        ebp_from_save = False
                        if esp_at_call is not None:
                            ebp_off = esp_at_call + ret_ebp - 4
                            frame_broken = False
                        else:
                            ebp_off = None
                            frame_broken = True
                else:
                    esp_off = None
                last_next = insn.address + insn.size
                graph_edges[insn.address] = [last_next]
                if callee is not None:
                    graph_callee[insn.address] = callee
                continue

            # ---- incoming-register liveness --------------------------------
            if mnemonic in ("pushad", "pushal"):
                pass                    # saves registers without reading them as inputs
            elif mnemonic in ("popad", "popal"):
                live &= ~ALL_REGS
            elif mnemonic == "push" and len(ops) == 1 and ops[0].type == op_reg \
                    and insn.reg_name(ops[0].reg).lower() in REG_BITS:
                pass                    # push of a spare/save slot, like push ecx
            elif mnemonic == "pop" and len(ops) == 1 and ops[0].type == op_reg \
                    and insn.reg_name(ops[0].reg).lower() in REG_BITS:
                live &= ~REG_BITS[insn.reg_name(ops[0].reg).lower()]
            elif mnemonic in ("xor", "sub", "sbb") and len(ops) == 2 \
                    and ops[0].type == op_reg and ops[1].type == op_reg \
                    and ops[0].reg == ops[1].reg:
                bits = REG_SUB.get(insn.reg_name(ops[0].reg).lower(), 0)
                if bits:
                    live &= ~bits
            elif mnemonic in ("or", "and") and len(ops) == 2 \
                    and ops[0].type == op_reg and ops[1].type == op_imm:
                name = insn.reg_name(ops[0].reg).lower()
                bits = REG_SUB.get(name, 0)
                if bits:
                    width = 8 if name[-1] == "l" or name[-1] == "h" else \
                        (16 if name in ("ax", "bx", "cx", "dx", "si", "di", "bp") else 32)
                    mask = (1 << width) - 1
                    immediate = ops[1].imm & mask
                    if (mnemonic == "or" and immediate == mask) \
                            or (mnemonic == "and" and immediate == 0):
                        live &= ~bits
                    else:
                        hit = read_mask & live
                        if hit:
                            used |= _reg_full_of(hit)
                            live &= ~_reg_full_of(hit)
                        live &= ~write_mask
            elif mnemonic == "mov" and len(ops) == 2 and ops[0].type == op_reg \
                    and ops[1].type == op_reg and ops[0].reg == ops[1].reg:
                pass                    # mov ecx,ecx is a dialect no-op
            elif mnemonic == "lea" and len(ops) == 2 and ops[0].type == op_reg \
                    and compact in (f"{insn.reg_name(ops[0].reg).lower()},"
                                    f"[{insn.reg_name(ops[0].reg).lower()}]",
                                    f"{insn.reg_name(ops[0].reg).lower()},"
                                    f"[{insn.reg_name(ops[0].reg).lower()}+0]"):
                pass
            elif mnemonic in ("jecxz", "jcxz") or mnemonic.startswith("loop") \
                    or mnemonic.startswith(("rep", "repe", "repne")):
                if live & ECX_BITS:
                    used |= ECX_BITS
                    live &= ~ECX_BITS
            else:
                hit = read_mask & live
                if hit:
                    used |= _reg_full_of(hit)
                    live &= ~_reg_full_of(hit)
                live &= ~write_mask

            # ---- stack offsets and memory operands -------------------------
            mem_esp = esp_off
            if mnemonic == "pop" and esp_off is not None:
                mem_esp = esp_off + 4   # pop's memory operand uses the post-pop ESP
            if mnemonic not in ("pushad", "pushal", "popad", "popal", "leave"):
                note_mem_args(insn, mem_esp, ebp_off, frame_broken)

            stack_handled = False
            new_ebp_off = ebp_off
            new_frame_broken = frame_broken
            new_ebp_from_save = ebp_from_save
            new_esp_off = esp_off
            if mnemonic == "push":
                if esp_off is not None:
                    new_esp_off = esp_off - 4
                stack_handled = True
            elif mnemonic in ("pushad", "pushal"):
                if esp_off is not None:
                    new_esp_off = esp_off - 32
                stack_handled = True
            elif mnemonic == "pushfd" or mnemonic == "pushf":
                if esp_off is not None:
                    new_esp_off = esp_off - 4
                stack_handled = True
            elif mnemonic == "popfd" or mnemonic == "popf":
                if esp_off is not None:
                    new_esp_off = esp_off + 4
                stack_handled = True
            elif mnemonic == "pop":
                dest_esp = bool(ops and ops[0].type == op_reg
                                and insn.reg_name(ops[0].reg).lower() == "esp")
                dest_ebp = bool(ops and ops[0].type == op_reg
                                and insn.reg_name(ops[0].reg).lower() == "ebp")
                if dest_esp:
                    new_esp_off = None
                elif esp_off is not None:
                    new_esp_off = esp_off + 4
                if dest_ebp:
                    new_ebp_off = None
                    new_frame_broken = False
                    new_ebp_from_save = False
                stack_handled = True
            elif mnemonic in ("popad", "popal"):
                if esp_off is not None:
                    new_esp_off = esp_off + 32
                stack_handled = True
            elif mnemonic == "leave":
                if ebp_off is not None and not frame_broken:
                    new_esp_off = ebp_off
                else:
                    new_esp_off = None
                    if frame_broken:
                        stack_fail = True
                new_ebp_off = None
                new_frame_broken = False
                new_ebp_from_save = False
                stack_handled = True
            elif mnemonic == "mov" and len(ops) == 2 and ops[0].type == op_reg:
                dest = insn.reg_name(ops[0].reg).lower()
                if dest == "esp":
                    if ops[1].type == op_reg:
                        src = insn.reg_name(ops[1].reg).lower()
                        if src == "ebp" and ebp_off is not None and not frame_broken:
                            new_esp_off = ebp_off
                        elif src == "esp":
                            pass
                        else:
                            new_esp_off = None
                    else:
                        new_esp_off = None
                    stack_handled = True
                elif dest == "ebp":
                    if ops[1].type == op_reg and insn.reg_name(ops[1].reg).lower() == "esp":
                        if esp_off is not None:
                            new_ebp_off = esp_off
                            new_frame_broken = False
                        else:
                            new_ebp_off = None
                            new_frame_broken = True
                        new_ebp_from_save = False
                    elif ops[1].type == op_reg and insn.reg_name(ops[1].reg).lower() == "ebp":
                        pass
                    else:
                        new_ebp_off = None
                        new_frame_broken = False
                        new_ebp_from_save = False
                    stack_handled = True
                else:
                    # Copying the stack pointer or this frame into an alias loses
                    # the ability to attribute `[alias+disp]` references to args.
                    if ops[1].type == op_reg:
                        src = insn.reg_name(ops[1].reg).lower()
                        if src == "esp" or (src == "ebp" and ebp_off is not None
                                            and not frame_broken):
                            stack_fail = True
            elif mnemonic == "lea" and len(ops) == 2 and ops[0].type == op_reg:
                dest = insn.reg_name(ops[0].reg).lower()
                if dest in ("esp", "ebp"):
                    base_off = None
                    disp = 0
                    ok = False
                    if ops[1].type == op_mem:
                        mem = ops[1].mem
                        base = insn.reg_name(mem.base).lower() if mem.base else ""
                        disp = int(mem.disp)
                        if not mem.index:
                            if base == "esp" and esp_off is not None:
                                base_off = esp_off
                                ok = True
                            elif base == "ebp" and ebp_off is not None \
                                    and not frame_broken:
                                base_off = ebp_off
                                ok = True
                            elif base == "ebp" and frame_broken:
                                stack_fail = True
                    elif ops[1].type == op_reg:
                        src = insn.reg_name(ops[1].reg).lower()
                        if src == "esp" and esp_off is not None:
                            base_off, ok = esp_off, True
                    if dest == "esp":
                        new_esp_off = (base_off + disp) if ok else None
                    else:
                        new_ebp_off = (base_off + disp) if ok else None
                        mem_base = insn.reg_name(ops[1].mem.base).lower() \
                            if ops[1].type == op_mem and ops[1].mem.base else ""
                        new_frame_broken = (not ok) and ops[1].type == op_mem \
                            and mem_base == "esp"
                        new_ebp_from_save = ok and is_lea_after_save(insns, idx)
                    stack_handled = True
            elif mnemonic in ("add", "sub") and ops and ops[0].type == op_reg \
                    and insn.reg_name(ops[0].reg).lower() == "esp":
                if esp_off is not None and len(ops) == 2 and ops[1].type == op_imm:
                    delta = int(ops[1].imm)
                    new_esp_off = esp_off + (delta if mnemonic == "add" else -delta)
                else:
                    new_esp_off = None
                stack_handled = True
            elif mnemonic in ("and", "or", "xor") and ops and ops[0].type == op_reg \
                    and insn.reg_name(ops[0].reg).lower() == "esp":
                new_esp_off = None
                stack_handled = True
            elif mnemonic in ("inc", "dec", "neg", "not") and ops \
                    and ops[0].type == op_reg \
                    and insn.reg_name(ops[0].reg).lower() == "esp":
                new_esp_off = None
                stack_handled = True
            if write_has_esp and not stack_handled:
                new_esp_off = None
            new_slots = dict(slots)
            if mnemonic == "push":
                if new_esp_off is not None:
                    pushed = 0
                    if len(ops) == 1 and ops[0].type == op_reg:
                        pname = insn.reg_name(ops[0].reg).lower()
                        pushed = REG_BITS.get(pname, 0)
                    if pushed:
                        new_slots[new_esp_off] = pushed
                    else:
                        new_slots.pop(new_esp_off, None)
                else:
                    new_slots = {}
            elif mnemonic in ("pushad", "pushal", "popad", "popal", "leave") \
                    or (mnemonic in ("popfd", "popf")):
                new_slots = {}
            elif mnemonic == "pop":
                if esp_off is not None:
                    new_slots.pop(esp_off, None)
                if esp_off is None or new_esp_off != esp_off + 4:
                    new_slots = {}
            elif new_esp_off != esp_off:
                new_slots = {}
            if effect_writes_memory(insn) and ops[0].type == op_mem:
                mem = ops[0].mem
                base = insn.reg_name(mem.base).lower() if mem.base else ""
                base_off = None
                if not mem.index and base == "esp":
                    base_off = mem_esp
                elif not mem.index and base == "ebp" and ebp_off is not None \
                        and not frame_broken:
                    base_off = ebp_off
                if base_off is not None:
                    write_at = base_off + int(mem.disp)
                    width = max(1, ops[0].size or 4)
                    for key in [k for k in new_slots
                                if k < write_at + width and write_at < k + 4]:
                        new_slots.pop(key, None)
                elif base in ("esp", "ebp"):
                    new_slots = {}
            slots = new_slots
            if (write_mask & EBP_BITS) and mnemonic not in ("mov", "lea", "leave", "pop"):
                new_ebp_off = None
                new_frame_broken = False
                new_ebp_from_save = False
            esp_off, ebp_off, frame_broken, ebp_from_save = \
                new_esp_off, new_ebp_off, new_frame_broken, new_ebp_from_save

            if grp_ret in insn.groups:
                rest = insn.op_str.strip()
                pops_seen.add(int(rest, 0) // 4 if rest else 0)
                hops_seen.append(hops)
                ret_ebp_seen.append(ebp_off if ebp_from_save
                                    and ebp_off is not None
                                    and not frame_broken else None)
                graph_ret.add(insn.address)
                graph_edges[insn.address] = []
                terminated = True
                break
            if mnemonic in ("int3", "hlt", "ud2"):
                graph_edges[insn.address] = []
                terminated = True
                break
            if mnemonic in ("jmp", "ljmp"):
                targets = []
                if not ops or ops[0].type == op_imm:
                    landing = ops[0].imm & 0xFFFFFFFF if ops else 0
                    if not landing:
                        unresolved = True
                    else:
                        targets.append(landing)
                        work.append((landing, live, esp_off, ebp_off, frame_broken,
                                     ebp_from_save,
                                     hops if is_local_target(landing) else hops + 1, slots))
                elif ops[0].type == op_mem:
                    mem = ops[0].mem
                    table_va = mem.disp & 0xFFFFFFFF
                    if mem.index == 0:
                        # `jmp dword ptr [reg + disp]` / `jmp dword ptr [slot]`: an indirect
                        # tail call, not a jump table. The transfer leaves this body, so it
                        # terminates the block without naming a successor; the body's own
                        # epilogue and pop count still come from its other return paths.
                        targets = []
                    else:
                        entries = _jump_table_entries(
                            va, row_size, table_va, mem.index, mem.scale, op_mem)
                        if entries is None:
                            unresolved = True
                        else:
                            targets.extend(entries)
                            for target in entries:
                                work.append((target, live, esp_off, ebp_off, frame_broken,
                                             ebp_from_save, hops, slots))
                else:
                    unresolved = True
                graph_edges[insn.address] = targets
                terminated = True
                break
            if grp_jump in insn.groups or mnemonic.startswith("loop"):
                targets = []
                if not ops or ops[0].type != op_imm:
                    unresolved = True
                else:
                    target = ops[0].imm & 0xFFFFFFFF
                    targets.append(target)
                    work.append((target, live, esp_off, ebp_off, frame_broken,
                                 ebp_from_save,
                                 hops if is_local_target(target) else hops + 1, slots))
                last_next = insn.address + insn.size
                work.append((last_next, live, esp_off, ebp_off, frame_broken,
                             ebp_from_save, hops, slots))
                graph_edges[insn.address] = targets + [last_next]
                terminated = True
                break
            last_next = insn.address + insn.size
            graph_edges[insn.address] = [last_next]
        if not terminated:
            if not insns:
                unresolved = True
            elif complete and last_next is not None:
                work.append((last_next, live, esp_off, ebp_off, frame_broken,
                             ebp_from_save, hops, slots))
            else:
                unresolved = True

    def _backward_incoming():
        """Backward demand liveness on the walked CFG, to drop dead reads.

        The forward walk marks every register read while a register is still in
        `live`; that is an over-approximation when the read feeds only a dead
        computation (`add ebx, esi` before ebx is overwritten, or `cpuid`
        inputs whose results `rdtsc`/`popal` replace).  This pass runs a
        backward demand liveness with the same frame/callee model and returns
        the register bits truly needed at entry.  The caller intersects it
        with the forward set, so it can only remove a false incoming register,
        never add one.
        """
        if not graph_insns:
            return None
        for addr, succs in graph_edges.items():
            for s in succs:
                if s not in graph_insns:
                    return None
        for addr in graph_insns:
            if addr not in graph_edges:
                return None
        succ_map = {a: list(dict.fromkeys(v)) for a, v in graph_edges.items()}
        pred_map = {a: [] for a in graph_insns}
        for a, succs in succ_map.items():
            for s in succs:
                if a not in pred_map[s]:
                    pred_map[s].append(a)
        node_use = {}
        node_def = {}
        node_side = {}
        for addr, insn in graph_insns.items():
            mnemonic = insn.mnemonic
            parts = mnemonic.split()
            base_m = parts[-1] if parts else mnemonic
            rep_prefix = mnemonic.startswith(("rep", "repe", "repne"))
            ops = insn.operands
            read_mask = 0
            write_mask = 0
            flags_read = False
            flags_write = False
            untracked_write = False
            try:
                reads, writes = insn.regs_access()
            except Exception:
                reads, writes = (), ()
            for rid in reads:
                nm = insn.reg_name(rid).lower()
                if nm in ("eflags", "rflags", "flags"):
                    flags_read = True
                else:
                    read_mask |= REG_SUB.get(nm, 0)
            for wid in writes:
                nm = insn.reg_name(wid).lower()
                if nm in ("eflags", "rflags", "flags"):
                    flags_write = True
                else:
                    bits = REG_SUB.get(nm, 0)
                    if bits:
                        write_mask |= bits
                    elif nm not in ("eip", "rip"):
                        untracked_write = True
            masked_ebp = addr in frame_mask_true and addr not in frame_mask_false
            if masked_ebp:
                read_mask &= ~EBP_BITS
            use = read_mask | (FLAGS_BIT if flags_read else 0)
            deff = write_mask | (FLAGS_BIT if flags_write else 0)
            side = bool(untracked_write)
            if any(op.type == op_mem for op in ops) and base_m != "lea":
                side = True
            if mnemonic in ("call", "callf"):
                side = True
                callee = graph_callee.get(addr)
                callee_use = 0
                if callee:
                    for reg in ("ecx", "edx", "eax", "ebx", "esi", "edi", "ebp"):
                        if reg == "ebp" and masked_ebp:
                            continue
                        if callee.get(reg):
                            callee_use |= REG_BITS[reg]
                use = read_mask | callee_use | graph_call_slot_use.get(addr, 0)
                deff = VOLATILE_BITS | FLAGS_BIT
            elif mnemonic in ("ret", "retn", "retf"):
                use = 0
                deff = 0
            elif mnemonic in ("int3", "hlt", "ud2", "iret", "iretd"):
                use = read_mask
                deff = write_mask | (FLAGS_BIT if flags_write else 0)
                if mnemonic in ("iret", "iretd"):
                    deff |= FLAGS_BIT
                side = True
            elif mnemonic in ("pushad", "pushal"):
                use = 0
                deff = 0
                side = True
            elif mnemonic in ("popad", "popal"):
                use = 0
                deff = ALL_REGS
                side = True
            elif mnemonic in ("pushfd", "pushf"):
                use = FLAGS_BIT
                deff = 0
                side = True
            elif mnemonic in ("popfd", "popf"):
                use = 0
                deff = 0
                side = True
            elif mnemonic in ("push", "pushw") or mnemonic.startswith("push "):
                side = True
                if mnemonic == "push" and len(ops) == 1 and ops[0].type == op_reg \
                        and insn.reg_name(ops[0].reg).lower() in REG_BITS:
                    use = 0
                    deff = 0
                else:
                    use = read_mask | (FLAGS_BIT if flags_read else 0)
                    deff = 0
            elif mnemonic in ("pop", "popw") or mnemonic.startswith("pop "):
                side = True
                if mnemonic == "pop" and len(ops) == 1 and ops[0].type == op_reg \
                        and insn.reg_name(ops[0].reg).lower() in REG_BITS:
                    use = 0
                    deff = write_mask | (FLAGS_BIT if flags_write else 0)
                else:
                    use = read_mask | (FLAGS_BIT if flags_read else 0)
                    deff = write_mask | (FLAGS_BIT if flags_write else 0)
            elif mnemonic in ("xor", "sub", "sbb") and len(ops) == 2 \
                    and ops[0].type == op_reg and ops[1].type == op_reg \
                    and ops[0].reg == ops[1].reg:
                bits = REG_SUB.get(insn.reg_name(ops[0].reg).lower(), 0)
                use = FLAGS_BIT if (mnemonic == "sbb" and flags_read) else 0
                deff = bits | (FLAGS_BIT if flags_write else 0)
                side = bool(untracked_write)
            elif mnemonic in ("or", "and") and len(ops) == 2 \
                    and ops[0].type == op_reg and ops[1].type == op_imm:
                name = insn.reg_name(ops[0].reg).lower()
                bits = REG_SUB.get(name, 0)
                width = 8 if name[-1] == "l" or name[-1] == "h" else \
                    (16 if name in ("ax", "bx", "cx", "dx", "si", "di", "bp") else 32)
                mask = (1 << width) - 1
                immediate = ops[1].imm & mask
                if (mnemonic == "or" and immediate == mask) \
                        or (mnemonic == "and" and immediate == 0):
                    use = 0
                    deff = bits | (FLAGS_BIT if flags_write else 0)
                    side = bool(untracked_write)
            elif mnemonic == "mov" and len(ops) == 2 and ops[0].type == op_reg \
                    and ops[1].type == op_reg and ops[0].reg == ops[1].reg:
                use = 0
                deff = 0
                side = False
            elif mnemonic == "lea" and len(ops) == 2 and ops[0].type == op_reg \
                    and insn.op_str.replace(" ", "").lower() in (
                        f"{insn.reg_name(ops[0].reg).lower()},"
                        f"[{insn.reg_name(ops[0].reg).lower()}]",
                        f"{insn.reg_name(ops[0].reg).lower()},"
                        f"[{insn.reg_name(ops[0].reg).lower()}+0]"):
                use = 0
                deff = 0
                side = False
            elif mnemonic in ("jmp", "ljmp"):
                use = read_mask | (FLAGS_BIT if flags_read else 0)
                deff = write_mask | (FLAGS_BIT if flags_write else 0)
                side = True
            elif grp_jump in insn.groups or mnemonic.startswith("loop") \
                    or mnemonic in ("jecxz", "jcxz"):
                use = read_mask | (FLAGS_BIT if flags_read else 0)
                if mnemonic.startswith("loop") or mnemonic in ("jecxz", "jcxz"):
                    use |= ECX_BITS
                deff = write_mask | (FLAGS_BIT if flags_write else 0)
                side = True
            elif rep_prefix or base_m.startswith(("movs", "stos", "lods", "cmps",
                                                  "scas")) or mnemonic.startswith("rep"):
                use = read_mask | (FLAGS_BIT if flags_read else 0)
                if rep_prefix or mnemonic.startswith("rep"):
                    use |= ECX_BITS
                deff = write_mask | (FLAGS_BIT if flags_write else 0)
                side = True
            elif base_m.startswith("xlat"):
                use = read_mask | EAX_BITS | EBX_BITS
                deff = write_mask | (FLAGS_BIT if flags_write else 0)
                side = True
            elif base_m in ("in", "out", "ins", "outs", "rdmsr", "wrmsr",
                            "rdpmc", "invd", "wbinvd", "invlpg", "lgdt", "lidt",
                            "lldt", "ltr", "lmsw", "clts", "int", "into",
                            "sysenter", "sysexit", "syscall", "sysret", "bound"):
                side = True
                use = read_mask | (FLAGS_BIT if flags_read else 0)
                deff = write_mask | (FLAGS_BIT if flags_write else 0)
                if base_m in ("int", "into"):
                    deff |= VOLATILE_BITS | FLAGS_BIT
            # A saved/restored EBP or a frame-derived EBP is not an incoming
            # register; the forward walk applied the same mask.
            if masked_ebp:
                use &= ~EBP_BITS
            node_use[addr] = use
            node_def[addr] = deff
            node_side[addr] = side
        live_in = {a: 0 for a in graph_insns}
        worklist = list(graph_insns)
        queued = set(worklist)
        while worklist:
            a = worklist.pop()
            queued.discard(a)
            out = 0
            succs = succ_map.get(a, [])
            for s in succs:
                out |= live_in.get(s, 0)
            if not succs and a in graph_ret:
                out |= EAX_BITS | EDX_BITS
            deff = node_def[a]
            requested = node_side[a] or bool(deff & out)
            lin = (node_use[a] | (out & ~deff)) if requested else out
            if lin != live_in[a]:
                live_in[a] = lin
                for p in pred_map.get(a, ()):
                    if p not in queued:
                        worklist.append(p)
                        queued.add(p)
        return live_in.get(va, 0) & ALL_REGS

    backward = _backward_incoming() if not unresolved else None
    if backward is not None:
        used &= backward

    if unresolved or not pops_seen:
        return None
    if len(pops_seen) != 1:
        return None
    pops = next(iter(pops_seen))
    if stack_fail and pops > 0:
        stack_args = pops
    elif stack_fail:
        stack_args = None
    else:
        stack_args = max(stack_words, pops)
    ret_ebp = ret_ebp_seen[0] if ret_ebp_seen and ret_ebp_seen[0] is not None \
        and all(v == ret_ebp_seen[0] for v in ret_ebp_seen) else None
    own = sorted(a for a in depth0 if a in graph_insns)
    body_hash = 2166136261
    for a in own:
        body_hash = ((body_hash ^ a) * 16777619) & 0xFFFFFFFF
    body_end = max((a + graph_insns[a].size for a in own), default=0)
    reach = tuple(own)
    reach_hash = body_hash
    return {
        "body_end": body_end,
        "body_count": len(own),
        "body_hash": body_hash,
        "reach_count": len(reach),
        "reach_hash": reach_hash,
        "reach_addrs": reach,
        "pops": pops,
        "ecx": bool(used & ECX_BITS),
        "edx": bool(used & EDX_BITS),
        "eax": bool(used & EAX_BITS),
        "ebx": bool(used & EBX_BITS),
        "esi": bool(used & ESI_BITS),
        "edi": bool(used & EDI_BITS),
        "ebp": bool(used & EBP_BITS),
        "stack_args": stack_args,
        "stack_words": stack_words,
        "stack_fail": stack_fail,
        "hops": max(hops_seen) if hops_seen else 0,
        "ret_ebp": ret_ebp,
    }


def guest_abi(va):
    """Full ABI shape for `va`, memoised per process -- see the memo note above."""
    return _abi_memo("abi", va, _cfg_abi)


def _cfg_epilogue(va):
    """Compatibility wrapper: `(pops, ecx_used, hops)` or None."""
    if va in _CFG_ACTIVE:
        return None
    _CFG_ACTIVE.add(va)
    try:
        answer = _cfg_abi_walk(va)
    finally:
        _CFG_ACTIVE.discard(va)
    if answer is None:
        return None
    return answer["pops"], answer["ecx"], answer["hops"]


def _guest_self_shape(va):
    """(stack words the callee pops, whether it uses the incoming ECX) -- see CONV_CALL."""
    answer = guest_abi(va)
    if answer is None:
        return None
    return answer["pops"], answer["ecx"]


def guest_self_shape(va):
    """`_guest_self_shape`, memoised per process -- see the memo note above."""
    return _guest_self_shape(va)


# How far `entry_epilogue` follows a thunk's `jmp` before giving up. Every ECX forwarder in
# this image is one hop; the bound is what keeps a `jmp` into a jump table or a loop from
# running away.
ABI_TAIL_HOPS = 8


def _entry_epilogue(va):
    """(stack words the reachable epilogue pops, hops taken), or None.

    `cycle.guest_signature` reads the body's own last instruction, so a forwarder --
    `add ecx,4; jmp target`, `mov ecx,[ecx+0x38]; jmp target` -- reads no `RET` at all and is
    reported as `kCdecl`/`kThiscall0` whatever its target pops. That blindness is most of the
    86 `abi` warnings (EV-0439): of the 29 of them whose chain reaches a `ret`, 28 agree with
    the recorded `kInfo` at the target's epilogue and exactly one is arity-free on purpose
    (`kFastcall1` reads its arguments from ECX/EDX and leaves the stack word to the caller).
    So the arity *is* the target's, and a warning that cannot tell the two apart is noise that
    would hide a real one.

    Two different `ret n` in one body, an indirect jump, or a chain longer than
    `ABI_TAIL_HOPS` return None: the caller reports those as unresolved, never as a defect.
    """
    cap = disassembler()
    if not cap:
        return None
    md, _grp_int, _grp_jump, grp_ret, _op_imm, _op_mem = cap
    image = guest_image()
    seen = set()
    for hop in range(ABI_TAIL_HOPS + 1):
        if va in seen:
            return None
        seen.add(va)
        try:
            raw = bytes(image.read_va(va, 320))
        except (ValueError, AssertionError):
            return None
        if not raw:
            return None
        pops, target = None, None
        for insn in md.disasm(raw, va):
            if grp_ret in insn.groups:
                rest = insn.op_str.strip()
                pops = int(rest, 0) // 4 if rest else 0
                break
            if insn.mnemonic in ("jmp", "ljmp"):
                operand = insn.op_str.strip()
                if not operand.startswith("0x"):
                    return None
                landing = int(operand, 16)
                # A backward `jmp` is a loop inside this body, so decoding continues past it.
                # A forward one is the tail call: it leaves this body, and everything the window
                # still holds belongs to the next function (or to the next thunk -- these
                # forwarders sit back to back with no `int3` padding), so the window ends here.
                if landing > insn.address:
                    target = landing
                    break
            elif insn.mnemonic == "int3":
                break
        if pops is not None:
            return pops, hop
        if target is None:
            return None
        va = target
    return None


def entry_epilogue(va):
    """`_entry_epilogue`, memoised per process -- see the memo note above."""
    return _abi_memo("epilogue", va, _entry_epilogue)


def cmd_preflight(args):
    # `--no-check` is the operator's shortcut: the caller measures the tree with
    # `recomp.py check` itself, so this run is not that verdict. A caller that owns the
    # verdict declares it with BFMC_PREFLIGHT_STRICT=1 (`cycle.py gate` does) and the
    # combination is refused before any scan instead of silently weakening it. Exit 2 is
    # outside the gate's {0, 1} verdict codes, so it could never become a strict PASS.
    if getattr(args, "no_check", False) and os.environ.get("BFMC_PREFLIGHT_STRICT") == "1":
        print("[preflight] --no-check refused: BFMC_PREFLIGHT_STRICT=1 means the caller "
              "owns the recomp.py check verdict", file=sys.stderr)
        return 2
    if args.diff:
        given = Path(args.diff)
        sources = [(given, read_text(given))]
    else:
        sources = [(path, read_text(path)) for path in diff_source_files()]
    text = "\n".join(chunk for _path, chunk in sources)
    report = getattr(args, "report", None) or Report()
    known = cycle.translations()

    syms = totals_symbols(text)
    names = group_names(text)
    defined = re.findall(r"const Totals\s+([A-Za-z_]\w*)\s*=", text)
    duplicates = sorted({s for s in syms if syms.count(s) > 1})
    families = family_arrays(text)
    undefined = []
    for entry in syms:
        slot = FAMILY_SLOT.fullmatch(entry)
        if slot is not None:
            if slot.group(1) not in families or int(slot.group(2)) >= families[slot.group(1)][0]:
                undefined.append(entry)
            continue
        if entry not in defined:
            undefined.append(entry)
    ok = bool(syms) and len(syms) == len(names) and not duplicates and not undefined
    report.add(ok, "arrays", f"{len(syms)} all[] entries, {len(names)} names[] entries, "
                            f"{len(defined)} Totals definition(s)",
               [f"duplicate in all[]: {', '.join(duplicates)}" if duplicates else "",
                f"all[] symbol without a definition: {', '.join(undefined[:6])}"
                if undefined else ""])

    if families:
        problems = []
        slots_of = {}
        for position, entry in enumerate(syms):
            slot = FAMILY_SLOT.fullmatch(entry)
            if slot is not None:
                slots_of.setdefault(slot.group(1), {})[int(slot.group(2))] = position
        for name, (slots, symbols) in families.items():
            used = slots_of.get(name, {})
            if sorted(used) != list(range(slots)):
                problems.append(f"{name}: all[] uses {len(used)} slot(s) of {slots}")
            if len(symbols) != slots:
                problems.append(f"{name}: the table has {len(symbols)} row(s) for {slots} slot(s)")
            for index, symbol in enumerate(symbols):
                position = used.get(index)
                if position is not None and symbol and names[position] != symbol:
                    problems.append(f"{name}[{index}] is `{symbol}` in the table but "
                                    f"names[] says `{names[position]}`")
        report.add(not problems, "family",
                   f"{len(families)} collapsed table(s), "
                   f"{sum(size for size, _ in families.values())} member(s)",
                   problems[:6])

    cast_problems = []
    # Both lookups below are per wired comparator, and each one used to be a scan of the whole
    # `diff.cpp` text: 2 x 2 913 full scans of ~10 MB was 80 of this command's 130 seconds. One
    # pass builds the two indexes, and the first occurrence wins in both spellings, as before.
    comparator_param = {}
    for m in re.finditer(r"^Totals\s+(Compare[A-Za-z0-9_]+)\s*\((.{1,200}?)\s+original\s*\)",
                         text, re.M | re.S):
        comparator_param.setdefault(m.group(1), m.group(2))
    alias_of = {}
    for m in re.finditer(r"^using\s+([A-Za-z_]\w*)\s*=\s*([^;]+);", text, re.M):
        alias_of.setdefault(m.group(1), m.group(2))
    for totals_sym, compare_name, cast_type in re.findall(
            r"const Totals\s+([A-Za-z_]\w*)\s*=\s*(Compare[A-Za-z0-9_]+)\s*\(\s*"
            r"reinterpret_cast<([^<>]*)>", text):
        raw_param = comparator_param.get(compare_name)
        if raw_param is None:
            continue
        param = " ".join(raw_param.split())
        if not re.fullmatch(r"[A-Za-z_]\w*", param):
            # A parameter is a declarator, never a `reinterpret_cast<>` argument. `*)(` before
            # the name is the cast spelling (`uint32_t(__stdcall*)(uint32_t) original`), a
            # C2143 in every comparator it lands in: `cycle.stand_templates` emitted exactly
            # that until `stand_pointer_param` put the name inside the parentheses. This used
            # to `continue` silently, which is why 185 lane comparators were hand-fixed.
            if "*)" in param:
                cast_problems.append(f"{compare_name} takes a cast, not a declarator: "
                                     f"`{param} original`")
            continue
        if param == cast_type.strip():
            continue
        # Without the alias definition (it may live in a header) the two spellings cannot be
        # compared, and the alias usually *is* the derived type.
        swing = alias_of.get(param)
        if swing is None:
            continue
        want = function_type_shape(cast_type)
        have = function_type_shape(swing)
        if want is None or have is None or want == have:
            continue
        cast_problems.append(f"{totals_sym} casts to `{cast_type.strip()}` but "
                             f"{compare_name} takes `{param}`")
    report.add(not cast_problems, "cast",
               f"{len(re.findall(r'const Totals\s+\w+\s*=\s*Compare', text))} wired comparator(s)",
               cast_problems[:6])

    drift = []
    for index, (symbol, name) in enumerate(zip(syms, names)):
        if FAMILY_SLOT.fullmatch(symbol) is not None:
            continue
        a = normalise(symbol)
        b = normalise(name)
        if not a or not b or not (a in b or b in a):
            drift.append(f"all[{index}] `{symbol}` vs names[{index}] `{name}`")
    report.warn("alignment", f"{len(drift)} row(s) whose two names do not resemble each other",
                drift[:8])

    probe_list = probes(text)
    derived = family_probe_rows(text)
    patchable = {va for va, info in known.items() if cycle.manifest_size(info["path"]) >= 5}
    probed = {va for va, _name, _lambda in probe_list} | set(derived)
    missing = sorted(patchable - probed)
    stray = sorted(probed - set(known))
    report.add(not missing and not stray, "probes",
               f"{len(probe_list)} + {len(derived)} family probe(s), {len(known)} "
               f"translation(s), {len(patchable)} patchable",
               [f"patchable without a probe: {va:#010x} {known[va]['name']}" for va in missing[:8]]
               + [f"probe without a translation: {va:#010x}" for va in stray[:8]])

    hazards = [
        (f"{path.name}:{line}", snippet, why)
        for path, chunk in sources
        for line, snippet, why in probe_hazards(chunk)]
    report.add(not hazards, "probe-table",
               f"{len(hazards)} address/label pair(s) that `gate` reads as a probe",
               [f"{where}: {snippet} ({why})" for where, snippet, why in hazards[:8]])

    payloads = probe_payloads(text)
    stubs = [name for va, name, _lambda in probe_list
             if re.fullmatch(r"return 0u;|return 0;", payloads.get(va, ""))]
    report.warn("stub-probes", f"{len(stubs)} probe(s) answer a constant",
                [f"stub: {name}" for name in stubs[:8]])

    registration = []
    cmake = read_text(CMAKE)
    registry = read_text(REGISTRY)
    header_text = "\n".join(read_text(path) for path in FUNC_DIR.glob("*.h"))
    # A substring scan of the whole header text per translation is minutes at this size, so the
    # declared names are collected once and then looked up in a set. The `(` is what makes the
    # match a prototype: one translation name is a prefix of another often enough to matter.
    header_prototypes = set(re.findall(r"([A-Za-z_]\w*)\s*\(", header_text))
    header_externs = set(re.findall(r"extern const Function\s+([A-Za-z_]\w*)\s*;", header_text))
    for path in cycle.cxx_files():
        if path.name not in cmake:
            registration.append(f"{path.name} is not in CMakeLists.txt")
        source = read_text(path)
        if "RC-MANIFEST" not in source:
            continue
        info = re.search(r"const Function (kInfo\w+)\{", source)
        if info is None:
            registration.append(f"{path.name} defines no `const Function kInfo...`")
            continue
        if info.group(1) not in header_externs:
            registration.append(f"{info.group(1)} has no `extern const Function` in a header")
        manifest = re.search(r"RC-MANIFEST: name=(\w+)", source)
        if manifest and manifest.group(1) not in header_prototypes:
            registration.append(f"{manifest.group(1)} has no prototype in a header")
        if info.group(1) not in registry:
            registration.append(f"{info.group(1)} is not referenced by registry.cpp")
    report.add(not registration, "registration",
               f"{len(cycle.cxx_files())} file(s), {len(registration)} problem(s)", registration)

    abi, abi_explained, abi_unresolved, abi_checked = [], 0, [], 0
    for va, info in sorted(known.items()):
        signature = cycle.guest_signature(va)
        if signature is None:
            continue
        calling, _types, stack_args, _uses_ecx, _notes = signature
        derived = ("kThiscall%d" % stack_args if calling == "__fastcall"
                   else "kStdcall" if calling == "__stdcall" else "kCdecl")
        recorded = re.search(r"Abi::k(\w+)", read_text(info["path"]))
        if recorded is None or recorded.group(1) == derived[1:]:
            continue
        record = recorded.group(1)
        abi_checked += 1
        if record == "Fastcall1":
            # ECX/EDX carry the arguments and the caller pops its own stack word, so no `ret`
            # in the image can contradict this record -- `patch.cpp`'s `kFastcall1` stub says
            # as much. Counting it as explained is the whole point of the exemption.
            abi_explained += 1
            continue
        epilogue = entry_epilogue(va)
        if epilogue is None:
            abi_unresolved.append(f"{info['name']}: kInfo says k{record}, the bytes say "
                                  f"{derived} (no epilogue reachable)")
            continue
        pops, hops = epilogue
        where = f"the epilogue{' after %d jmp' % hops if hops else ''} pops {pops} word(s)"
        if record == "Stdcall":
            agrees = pops > 0
        elif record[-1].isdigit():
            agrees = pops == int(record[-1])
        else:
            agrees = pops == 0  # kCdecl and kThiscall0 both leave every word to the caller
        if agrees:
            abi_explained += 1
        else:
            abi.append(f"{info['name']}: kInfo says k{record}, {where}")
    detail = []
    if abi_explained:
        detail.append(f"{abi_explained} agree once the thunk's `jmp` chain is followed")
    if abi_unresolved:
        detail.append(f"{len(abi_unresolved)} unresolved: no single `ret` within "
                      f"{ABI_TAIL_HOPS} hops")
        detail.extend(abi_unresolved[:6])
    report.warn("abi", f"{len(abi)} contradiction(s) in {abi_checked} ABI disagreement(s) "
                       f"between kInfo and the body's own bytes", abi + detail)

    conventions = []
    scanned = 0
    sources = cycle.cxx_files()
    for path in sources:
        source = read_text(path)
        if "reinterpret_cast<" not in source or "static_cast<uintptr_t>" not in source:
            continue
        aliases = {m.group(1): (m.group(2), len([a for a in m.group(3).split(",") if a.strip()]))
                   for m in CONV_ALIAS.finditer(source)}
        aliases.update({m.group(2): (m.group(1),
                                     len([a for a in m.group(3).split(",") if a.strip()]))
                        for m in CONV_TYPEDEF.finditer(source)})
        for match in CONV_CALL.finditer(source):
            shape = cast_convention(match.group(1).strip(), aliases)
            if shape is None:
                continue
            convention = shape[0]
            va = int(match.group(2), 16)
            scanned += 1
            answer = guest_self_shape(va)
            if answer is None:
                continue
            pops, uses_ecx = answer
            # `__fastcall` is the adapter that *does* set ECX, and `guest_thiscallN` sets it
            # too -- but it appears as a call to the adapter, not as a cast, so it is not here.
            if not pops or not uses_ecx or convention == "__fastcall":
                continue
            line = source.count("\n", 0, match.start()) + 1
            conventions.append(
                f"{path.name}:{line}: 0x{va:08x} pops {pops} stack word(s) and reads ECX -- "
                f"enter it through guest_thiscall{pops}, not a {convention} cast")
    report.add(not conventions, "call-conv",
               f"{scanned} cast call site(s) over {len(sources)} file(s)",
               conventions[:8])

    arity = []
    arity_checked = 0
    for path in sources:
        source = read_text(path)
        manifest = re.search(r"RC-MANIFEST: name=(\w+)", source)
        info = re.search(r"const Function \w+\{[^}]*?Abi::k(\w+)\s*\}", source, re.S)
        if manifest is None or info is None:
            continue
        convention = THISCALL_ABI.fullmatch(info.group(1))
        if convention is None or int(convention.group(1)) == 0:
            continue
        # A naked body names no parameters at all: it reads ECX and EDX itself, which is
        # exactly what `kThiscall1`'s stub leaves in the registers (`Prop_SetByteTag`).
        if "__declspec(naked)" in source:
            continue
        got = parameter_count(source, manifest.group(1))
        if got is None:
            continue
        arity_checked += 1
        want = int(convention.group(1)) + 1
        if got != want:
            arity.append(f"{path.name}: {manifest.group(1)} is k{info.group(1)} and names "
                         f"{got} parameter(s); the stub hands it {want} (ecx, then "
                         f"{want - 1} stack word(s))")
    report.add(not arity, "thiscall-args",
               f"{arity_checked} thiscall translation(s) matched against the stub",
               arity[:8])

    # The *body's* own convention has to be the one the stub can enter, and this is the one
    # shape of ABI defect no fixture can reach: the comparator calls the translation through
    # its own declaration, so a `__fastcall` body under `Abi::kThiscall2` answers correctly on
    # both sides of the stand and only loses the argument words once `patch.cpp`'s
    # `EmitStackArgsStub` pushes them (`__cdecl(self, a, b)`), handing EDX as the destination.
    # EV-0437 fixed exactly that in `obj_forward344040.cpp`; EV-0438 found
    # `RCF_Math_MulAffine` still carrying it. `kStdcall` is a jump to a `__stdcall` body,
    # `kThiscall1` is `mov edx,[esp+4]` into a `__fastcall` one, and `kFastcall1` copies
    # ECX/EDX before calling a `__cdecl` one -- see recomp.h:45 and patch.cpp/BuildStub.
    body_convention = {
        "kCdecl": ("__cdecl", "__fastcall"),  # a `__fastcall` body with no stack word is
        # the `kThiscall0` shape, which `kCdecl` reaches the same way: ECX already holds it.
        "kStdcall": ("__stdcall",),
        "kThiscall0": ("__fastcall",),
        "kThiscall1": ("__fastcall",),
        "kThiscall2": ("__cdecl",),
        "kThiscall3": ("__cdecl",),
        "kThiscall4": ("__cdecl",),
        "kThiscall5": ("__cdecl",),
        "kThiscall6": ("__cdecl",),
        "kThiscall7": ("__cdecl",),
        "kThiscall8": ("__cdecl",),
        "kFastcall1": ("__cdecl",),
    }
    wrong_body = []
    body_abi_checked = 0
    for path in sources:
        source = read_text(path)
        manifest = re.search(r"RC-MANIFEST: name=(\w+)", source)
        info = re.search(r"const Function \w+\{[^}]*?Abi::k(\w+)\s*\}", source, re.S)
        if manifest is None or info is None or "__declspec(naked)" in source:
            continue
        allowed = body_convention.get("k" + info.group(1))
        if allowed is None:
            continue
        declared = re.search(rf"(__(?:cdecl|fastcall|stdcall|thiscall))\s+[^;{{}}()]*?"
                             rf"\b{re.escape(manifest.group(1))}\s*\(", source)
        if declared is None:
            continue
        body_abi_checked += 1
        if declared.group(1) not in allowed:
            wrong_body.append(f"{path.name}: kInfo says k{info.group(1)}, which the stub "
                              f"enters as {' or '.join(allowed)}; "
                              f"{manifest.group(1)} is {declared.group(1)}")
    report.add(not wrong_body, "abi-body",
               f"{body_abi_checked} translation body convention(s) matched against the stub",
               wrong_body[:8])

    # A bare `[45C16Ch]` is an *immediate* to the MSVC inline assembler, not a memory
    # reference: `mov al, byte ptr [45C16Ch]` assembled to `mov al, 6Ch`, so the translation
    # of 0x0018c316 answered 0x6C on all 558 variants while the original read the planted
    # window (EV-0414). It costs one silently wrong body per absolute operand, and only the
    # stand notices, after a Release build, as an unexplained 557/558. `ds:` is the fix; this
    # is what says so in a second instead.
    absolute = []
    for path in cycle.cxx_files():
        inside = False
        for number, line in enumerate(read_text(path).splitlines(), start=1):
            stripped = line.strip()
            if not inside:
                inside = bool(ASM_OPEN.search(line))
                continue
            if stripped.startswith("}"):
                inside = False
                continue
            bare = asm_bare_absolute(line)
            if bare is not None:
                absolute.append(f"{path.name}:{number}: `{line.split(';', 1)[0].strip()}` -- a "
                                f"bare `[{bare}]` is an immediate to the assembler")
    report.add(not absolute, "asm-absolute",
               f"{len(absolute)} asm operand(s) the MSVC assembler would truncate",
               absolute[:8])

    evidence = read_text(EVIDENCE)
    cited = {int(m.group(1)) for m in re.finditer(r"EV-(\d{4})", evidence)}
    # `cited` is every `EV-nnnn` in that same text, so membership in it is the same
    # predicate as the substring scan it replaces, without 3 694 passes over 9.8 MB.
    missing_ev = [info["ev"] for info in known.values() if int(info["ev"][3:]) not in cited]
    report.add(not missing_ev, "evidence",
               f"{len(known)} translation(s), {len(cited)} EV section(s)",
               [f"{ev} is not in EVIDENCE.md" for ev in sorted(set(missing_ev))[:8]])

    figures = []
    try:
        progress = json.loads(read_text(cycle.PROGRESS_JSON))
        for key in ("functions", "recompiled", "count"):
            if isinstance(progress.get(key), int) and progress[key] != len(known):
                figures.append(f"progress.json {key}={progress[key]}, {len(known)} translations")
    except (OSError, ValueError) as exc:
        figures.append(f"progress.json unreadable: {exc}")
    readme = read_text(README)
    for match in re.finditer(r"([0-9]+) guest functions are recompiled", readme):
        if int(match.group(1)) != len(known):
            figures.append(f"README says {match.group(1)} guest functions, {len(known)} exist")
    report.add(not figures, "figures", f"{len(known)} translation(s) quoted by the documents",
               figures)

    # Same rule as `cycle.py gate`: any Cyrillic character in tracked text is a failure.
    cyrillic = []
    for name in cyrillic_files():
        body = read_text(ROOT / name)
        count = len(CYRILLIC.findall(body))
        if count:
            cyrillic.append(f"{name}: {count} Cyrillic character(s)")
    report.add(not cyrillic, "english", f"{len(cyrillic)} tracked file(s) with Cyrillic text",
               cyrillic[:8])

    no_check = bool(getattr(args, "no_check", False))
    if no_check:
        # The only thing this flag removes. `SKIP` is neither PASS nor FAIL, and the summary
        # below says no-check, so the run can never be read as the strict verdict.
        report.say(f"SKIP  {'recomp-check':<13} not run (--no-check): the caller runs it")
    else:
        check = run_tool("recomp.py", "check", timeout=240)
        # The stale-exe guard (commit a9cc2d9) answers on stderr and prints nothing on stdout, so a
        # stdout-only read turns its refusal into a bare "no output" that names no cause.
        text = (check.stdout or "") + (check.stderr or "")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        summary = [line for line in lines if re.match(r"(PASS|FAIL|OK|.*mismatch)", line)]
        report.add(check.returncode == 0, "recomp-check",
                   (summary[-1] if summary else lines[-1] if lines else "no output"))

    bad = report.failed()
    warn = report.warned()
    report.say("")
    if bad:
        report.say(f"[preflight] FAIL ({len(bad)}): "
                   + ", ".join(name for _l, name, _d in bad))
        return 1
    if warn and args.strict:
        report.say(f"[preflight] FAIL (strict, {len(warn)} warning(s)): "
                   + ", ".join(name for _l, name, _d in warn))
        return 1
    label = "PASS-NOCHECK" if no_check else "PASS"
    extra = "; recomp-check not run" if no_check else ""
    report.say(f"[preflight] {label} ({len(warn)} warning(s){extra})")
    return 0


CAPTURE_OPEN = re.compile(r"\[[^\]]*\]\s*(?:\([^)]*\)\s*)?\{")


def probe_payloads(text):
    """`{va: payload}` for the probe table, in one pass.

    Answering one payload at a time re-splits the whole table per probe, which is 158 s for the
    635 probes of a single `preflight`; the table does not change during a run, so it is walked
    once instead.
    """
    bounds = table_bounds(text, "probes")
    if bounds is None:
        return {}
    out = {}
    for item in split_top_level(text[bounds[0] + 1:bounds[1]]):
        m = PROBE_ENTRY.search(item)
        if m is None:
            continue
        # `[&] {` / `[] {` / `[&](int x) {`: the body starts at the capture's brace, not at
        # the `[`, or the payload keeps the capture and no stub is ever recognised.
        capture = CAPTURE_OPEN.search(item, m.end())
        if capture is None:
            continue
        try:
            close_index = block_end(item, capture.end() - 1)
        except ValueError:
            continue
        out[int(m.group(1), 16)] = " ".join(
            clean(item[capture.end():close_index]).split())
    return out


def clean_payload(text, va):
    """The body of the probe lambda for `va`, comments removed."""
    return probe_payloads(text).get(va, "")


# ---------------------------------------------------------------------------------------
# queue
# ---------------------------------------------------------------------------------------
NEXT_ROW = re.compile(r"^\s*([0-9.]+)\s+(0x[0-9a-fA-F]{8})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*$")


def cmd_queue(args):
    out = capture("cycle.py", "next", "--limit", str(args.limit))
    print(out)
    rows = []
    for line in out.splitlines():
        m = NEXT_ROW.match(line)
        if m:
            rows.append({"va": int(m.group(2), 16), "size": int(m.group(3)),
                         "calls": int(m.group(4)), "callers": int(m.group(5)),
                         "name": m.group(6)})
    if not rows:
        return 1
    known = cycle.translations()
    print()
    print("  va         size blob translated  name")
    for row in rows:
        blob = cycle.listing_ready(row['va'])
        print(f"  {row['va']:#010x} {row['size']:4d} {'yes' if blob else ' - '} "
              f"{'yes' if row['va'] in known else ' - '}        {row['name']}")
    if args.brief:
        for row in rows[:args.brief]:
            print()
            print(f"[queue] briefing {row['va']:#010x}")
            cmd_brief(argparse.Namespace(addr=f"{row['va']:#010x}", name=None, print_head=False))
    return 0


# ---------------------------------------------------------------------------------------
# pick
# ---------------------------------------------------------------------------------------
# `cycle.py next` ranks by the CSV alone: callers, calls, size. That is honest but blind, so
# its pool is the handful of <=64 byte leaves and the SEH trio wins every time. The bytes
# say more than that, and they say it before a listing is fetched: an x87 body has to stay
# inline assembly, a `fs:` read needs the TEB fixture, an indirect call needs the RWX stubs,
# a tail `jmp` continues in a function that is not translated yet. `pick` decodes every
# untranslated body, rejects what cannot be a stand today, and tiers the rest.

IMAGE = cycle.XBE
CAPSTONE_GROUPS = ("CS_GRP_INT", "CS_GRP_JUMP", "CS_GRP_RET")
_CAPSTONE = None


def disassembler():
    """(md, int-group, jump-group, ret-group, op-imm, op-mem) or () when capstone is absent."""
    global _CAPSTONE
    if _CAPSTONE is None:
        try:
            from capstone import (Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_INT, CS_GRP_JUMP,
                                  CS_GRP_RET)
            from capstone.x86 import X86_OP_IMM, X86_OP_MEM
        except ImportError:
            _CAPSTONE = ()
        else:
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True
            _CAPSTONE = (md, CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET, X86_OP_IMM, X86_OP_MEM)
    return _CAPSTONE


# The TEB dwords a fixture can pin. `src/recomp/teb.cpp` `ApplyGuest` writes five of them
# (`0x04` tls_top, `0x20` obj20, `0x24` irql, `0x28` teb28, `0x58` frozen at 0) and
# `GuestTebScope` saves and restores exactly those, so any other `fs:` displacement is a value
# the stand cannot make equal on both sides. `pick` counts the split over the untranslated pool
# (`[pick] teb:`): 844 bodies read `fs:`, 828 of them exchange `fs:[0]` (the SEH chain head -- a
# stack address, incomparable by §7.2), 16 touch only these five, and none reads another dword.
TEB_PINNED = frozenset((0x04, 0x20, 0x24, 0x28, 0x58))

# Two mnemonics carry most of the XMM bodies: they move one 32-bit float between a word and
# `xmm0` and zero it (`xorps xmm0,xmm0` is the `0.0f` idiom) with no arithmetic at all. The
# split matters because the stand for a move is one bit-exact float word, while the stand for
# `addss`/`mulss`/`comiss` has to reproduce the arithmetic itself.
SSE_PLAIN = frozenset(("movss", "xorps"))


_THUNK_STUBS = None


def kernel_thunks():
    """`{stub_va: import name}` for this image's kernel thunks, from the legacy census.

    A stub is not a body a recomp can return from. `OutputDebugStringA` (`0x00185995`) measures
    its argument, writes the two length words and executes `INT 0x2d; INT3`, and every other
    stub ends at the same trap: the kernel boundary is not code this repository may execute, so
    the *original* side of a differential stand faults before it returns. No translation hides
    that -- both sides reach the same bytes -- so a body that calls a stub is refused by name
    rather than discovered at the stand.
    """
    global _THUNK_STUBS
    if _THUNK_STUBS is None:
        _THUNK_STUBS = {}
        path = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "thunks_sp.csv"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            text = ""
        for line in text.splitlines()[1:]:
            parts = line.split(",")
            if len(parts) < 4:
                continue
            try:
                _THUNK_STUBS[int(parts[0], 16)] = parts[1] or parts[3]
            except ValueError:
                continue
    return _THUNK_STUBS


def kernel_trap_at(va):
    """True when the guest body at `va` reaches `INT 0x2d` inside its own recorded size.

    Not every kernel call goes through a table stub: `OutputDebugStringA` (`0x00185995`) is a
    real 46-byte body that measures its argument and then *is* the trap
    (`mov eax,1; INT 0x2d; INT3`). A body that calls it directly would fault the original side
    of a stand exactly like one that calls a census stub, so both are the same refusal.
    """
    row = function_row(va)
    try:
        size = int(row["size_bytes"]) if row else 64
    except (KeyError, ValueError, TypeError):
        size = 64
    try:
        image = guest_image()
        offset = image.va_to_off(va)
    except (ValueError, AssertionError):
        return False
    return b"\xcd\x2d" in bytes(image.data[offset:offset + max(size, 16)])


def kernel_call_target(target):
    """Whether a direct call to `target` ends at the kernel boundary instead of returning."""
    return target in kernel_thunks() or kernel_trap_at(target)


def body_facts(raw, va):
    """What a body's own bytes say about it, with no listing and no symbols.

    The whole recorded `size_bytes` is swept, `ret` and all. A body can continue past an early
    `ret` at a branch target -- 0x00078190 has `jne` at +21 jumping to +43, across the
    `ret 0xc` at +40 -- so a sweep that stopped at the first return would drop reachable code
    instead of a dead tail.
    """
    cap = disassembler()
    if not cap:
        return None
    md, grp_int, grp_jump, grp_ret, op_imm, op_mem = cap
    facts = {"insns": 0, "covered": 0, "calls": 0, "indirect": 0, "indirect_call": 0,
             "indirect_jmp": 0, "jcc": 0, "x87": 0,
             "rep": 0, "sse": 0, "sse_move": 0, "sse_math": 0, "sse_in": 0,
             "teb": 0, "teb_seh": 0, "teb_pinned": 0, "teb_unpinned": 0,
             "rep_ecx_out": 0, "thunk": 0,
             "interrupt": 0, "jump_table": 0, "tail_jmp": 0, "tail_target": 0,
             "ret": 0, "pops": None, "last": ""}
    ecx_own = False
    xmm_own = set()
    for insn in decodecache.full(va, raw):
        facts["insns"] += 1
        facts["covered"] += insn.size
        facts["last"] = insn.mnemonic
        # The escape opcodes 0xD8..0xDF are the only place an x87 instruction begins, and the
        # mnemonic alone cannot separate `fadd` from a `0x9B` wait prefix, so read the byte.
        if insn.mnemonic.startswith("f") and raw[insn.address - va] in range(0xD8, 0xE0):
            facts["x87"] += 1
        if "fs:" in insn.op_str or "gs:" in insn.op_str:
            # The guest reaches the TEB only through an absolute displacement, so the
            # displacement decides which class the body is: `fs:[0]` is the SEH chain head,
            # the five in TEB_PINNED are deterministic under GuestTebScope, and anything else
            # is a field no fixture plants.
            facts["teb"] += 1
            match = re.search(r"(?:fs|gs):\[([^\]]*)\]", insn.op_str)
            try:
                disp = int(match.group(1).strip(), 0) if match else None
            except ValueError:
                disp = None
            if disp == 0:
                facts["teb_seh"] += 1
            elif disp in TEB_PINNED:
                facts["teb_pinned"] += 1
            else:
                facts["teb_unpinned"] += 1
        # `F3`/`F2` is a `rep` prefix only on the string opcodes; on `0F xx` it is the mandatory
        # SSE prefix that turns `movups` into the scalar `movss`. The byte alone called 468 SSE
        # bodies a block string operation, so the mnemonic decides which one it is.
        #
        # The prefix is no test for SSE, though: capstone consumes the mandatory byte as part of
        # the instruction (`movss xmm0,[0]` arrives with `prefix=[0,0,0,0]`, `first_byte=0xF3`),
        # so `insn.prefix` reports `F3` on `rep` and on nothing else -- the old test was 0 over
        # the whole image and the `sse` refusal was dead. The register decides instead: an XMM
        # operand is the float path wherever the bytes put the prefix.
        if insn.mnemonic.startswith("rep"):
            facts["rep"] += 1
            # The refusal used to say the count is an input. It is not: an `ECX` written by an
            # earlier instruction -- an explicit destination, which is exactly what
            # `regs_access()` omits -- means the body computes its own count. Counted, not
            # assumed, because the sentence is the only thing standing between these bodies and
            # a buffer fixture.
            if not ecx_own:
                facts["rep_ecx_out"] += 1
        elif "xmm" in insn.op_str:
            facts["sse"] += 1
            if insn.mnemonic in SSE_PLAIN:
                facts["sse_move"] += 1
            else:
                facts["sse_math"] += 1
            operands = [piece.strip() for piece in insn.op_str.split(",")]
            # A source XMM the body never wrote is a float the caller handed over, which is a
            # different stand from a float the body loads itself. `xorps xmm0,xmm0` reads the
            # register it writes, so the zero idiom is no input.
            if not (len(operands) == 2 and operands[0] == operands[1]):
                for piece in operands[1:]:
                    if piece.startswith("xmm") and piece not in xmm_own:
                        facts["sse_in"] += 1
                        break
            if operands[0].startswith("xmm"):
                xmm_own.add(operands[0])
        if (insn.mnemonic not in ("cmp", "test", "push", "call")
                and insn.operands and insn.operands[0].type not in (op_imm, op_mem)
                and md.reg_name(insn.operands[0].reg) == "ecx"):
            ecx_own = True
        if grp_int in insn.groups:
            facts["interrupt"] += 1
        if grp_ret in insn.groups:
            facts["ret"] += 1
            rest = insn.op_str.strip()
            facts["pops"] = int(rest, 0) // 4 if rest else 0
        elif insn.mnemonic == "call":
            facts["calls"] += 1
            # A call clobbers the volatile XMM file, so a lane written before it is no longer
            # this body's own: anything read after the call is an input again, and the fixture
            # cannot supply it.
            xmm_own.clear()
            if insn.operands and insn.operands[0].type != op_imm:
                facts["indirect"] += 1
                facts["indirect_call"] += 1
            elif insn.operands and kernel_call_target(int(insn.operands[0].imm)):
                # A direct call to a kernel thunk stub, or to a body that is itself the trap: the
                # original side faults before it returns. Counted here so the sentence in
                # REFUSALS stays the one place that explains it.
                facts["thunk"] += 1
        elif insn.mnemonic in ("jmp", "ljmp"):
            if not insn.operands or insn.operands[0].type == op_imm:
                facts["jcc"] += 1
                # Where the body continues decides whether the `tail-jmp` sentence -- "it
                # continues in a function that is not translated yet" -- is still true, so
                # record the address. A register or slot target has none and stays 0.
                facts["tail_target"] = int(insn.operands[0].imm)
            else:
                facts["indirect"] += 1
                facts["indirect_jmp"] += 1
                if insn.operands[0].type == op_mem:
                    facts["jump_table"] += 1
        elif grp_jump in insn.groups:
            facts["jcc"] += 1
    facts["tail_jmp"] = 1 if facts["last"] in ("jmp", "ljmp") else 0
    return facts


# The patch layer writes a single `E9 rel32` over the body's first bytes; a body shorter than
# that can be translated but never probed, so it is ranked lower and never offered first.
PATCH_LEN = 5

# Each entry: (tag, predicate on the facts, why a stand cannot be built from it today).
REFUSALS = (
    ("x87", lambda f, s: f["x87"] > 0,
     "x87 floating point: the body stays inline assembly and the control word is an input"),
    ("teb-seh", lambda f, s: f["teb_seh"] > 0,
     "exchanges the SEH chain head (`fs:[0]`) with its own frame address: the value the stand "
     "would have to compare is a stack address, which §7.2 forbids"),
    ("teb", lambda f, s: f["teb_unpinned"] > 0,
     "reads a TEB dword no fixture pins (`fs:[0x08/0x18/0x2C/0x34]`): `GuestTebScope` installs "
     "`0x04/0x20/0x24/0x28/0x58` and restores exactly those"),
    ("exception", lambda f, s: f["interrupt"] > 0,
     "carries an `int`/`int3`: exception scaffolding, not a plain body"),
    ("kernel-thunk", lambda f, s: f["thunk"] > 0,
     "calls a kernel thunk stub, or a body that is itself the `INT 0x2d` trap "
     "(`0x00185995` `OutputDebugStringA`): the original bytes fault before they return, so no "
     "stand can compare against them until the runtime installs a trap handler"),
    ("indirect-jmp", lambda f, s: f["indirect_jmp"] > 0,
     "continues or switches through a register or a slot (`jmp ecx`, `jmp [eax+8]`): the "
     "target is not this function's to return from"),
    ("jump-table", lambda f, s: f["jump_table"] > 0,
     "switches through a jump table: the table is not part of the function's bytes"),
    ("rep", lambda f, s: f["rep"] > 0,
     "block string operation: the count does come from the body's own bytes, but no stand "
     "copies a guest buffer yet -- `CompareMemFillDwords` (EV-0323) is the only buffer "
     "comparator and it covers one shape"),
    ("sse-move", lambda f, s: f["sse_move"] > 0 and f["sse_in"] > 0,
     "reads an XMM lane it never wrote (`sse_in`): the zeroed fixture cannot supply that "
     "float, so the body is a stand read out of the listing by hand"),
    ("sse-math", lambda f, s: f["sse_math"] > 0,
     "carries float arithmetic in an XMM register (`addss`, `mulss`, `comiss`): the stand has "
     "to reproduce the arithmetic bit-exactly instead of comparing words"),
    ("tail-jmp", lambda f, s: f["tail_jmp"],
     "ends with `jmp`: it has no epilogue of its own, so the calling convention is the "
     "target's and the stand compares against the target's fixture, not this body's"),
    ("no-ret", lambda f, s: f["ret"] == 0,
     "no `ret` in the decoded bytes: either the boundary is wrong or it is not a body"),
    ("partial", lambda f, s: f["covered"] < s,
     "the decoder stops before the recorded size: the tail is data or padding"),
    ("stub", lambda f, s: f["insns"] <= 1,
     "a single instruction: nothing observable for the stand to compare (pass --allow stub)"),
)


# A refusal is a claim about what a *stand* needs, so it is decided by the bytes a stand would
# have to compare -- not by a mnemonic the queue has not caught up with. `shape` writes some of
# the bodies a bucket used to catch, and when the recogniser claims the family a bucket is named
# after, that bucket is no longer the reason the body waits. `sse-move` was the first row in that
# state: EV-0449 gave it a body writer and a recipe, so a `movss`/`xorps` body the recipe accepts
# is offered like any other mechanical body. `sse-math` follows it for the one instruction the
# recipe does write -- a single scalar `addss`/`mulss`/`subss`, spelled as its intrinsic so the
# operands keep their words -- and only for that: a body the recogniser leaves unclaimed keeps
# the refusal, because what is still missing is the fixture `shape` cannot write for it (a
# branch on `comiss`, the x87 control word, a pinned TEB dword, a guest buffer comparator for
# `rep`, a jump-table comparator, or the target's own convention for `tail-jmp`).
RELEASED_BY_SHAPE = {"sse-move": "sse-move", "sse-math": "sse-move"}

# `--allow` records a wish, never evidence. A refusal whose missing input no fixture can
# invent is not made buildable by naming it on the command line, so these tags stay hard:
# an XMM lane the body reads before writing it (`sse_in` > 0) is not a cost to accept.
PINNED = frozenset(("sse-move", "runtime-patched"))


def refusals_of(facts, size, shape, va=None):
    """The `(tag, why)` pairs whose stand still cannot be built for this body."""
    claimed = shape["id"] if shape else "-"
    out = [(tag, why) for tag, hit, why in REFUSALS
           if hit(facts, size) and claimed != RELEASED_BY_SHAPE.get(tag)]
    if va is not None:
        patched = hle_patches.why_overlap(va, size)
        if patched:
            out.insert(0, ("runtime-patched", patched))
    return out


def tier_of(facts, size):
    """0 when the body is outside every tier, else 1 (leaf) .. 4 (a few calls)."""
    calls = facts["calls"]
    if calls == 0 and size <= 64:
        return 1
    if calls <= 2 and size <= 96:
        return 2
    if calls <= 4 and size <= 128:
        return 3
    if calls <= 8 and size <= 192:
        return 4
    return 0


def score_of(facts, size, callers):
    """The same formula `cycle.py next` uses, so the numbers stay comparable."""
    return callers * 10 - facts["calls"] * 25 - size / 8.0


def pick_rows(limit, tiers, min_callers, max_size, allow, explain=None):
    import xbe as xbe_module

    image = xbe_module.Xbe(str(IMAGE))
    known = cycle.translations()
    rows = cycle.read_csv(cycle.FUNCS_CSV)
    census = {"total": len(rows), "translated": 0, "too-big": 0, "unmapped": 0,
              "teb": 0, "teb_seh": 0, "teb_pinned": 0, "teb_unpinned": 0, "teb_list": [],
              "rep": 0, "rep_inst": 0, "rep_out": 0,
              "sse": 0, "sse_move": 0, "sse_math": 0, "sse_in": 0, "sse_plain": 0,
              "sse_move_in": 0, "sse_move_own": 0,
              "tail": 0, "tail_known": 0, "tail_row": 0, "tail_other": 0}
    addresses = {int(row["addr"], 16) for row in rows}
    rejects = {}
    cands = []
    examined = 0
    for row in rows:
        va = int(row["addr"], 16)
        size = int(row["size_bytes"])
        if va in known:
            census["translated"] += 1
            continue
        if size > max_size:
            census["too-big"] += 1
            continue
        try:
            offset = image.va_to_off(va)
        except (ValueError, AssertionError):
            census["unmapped"] += 1
            continue
        examined += 1
        raw = bytes(image.data[offset:offset + size])
        facts = facts_cached(va, raw)
        if facts is None:
            return None, "capstone is not installed", None
        pattern = recognise_cached(va, raw)
        callers = int(row["caller_sites"] or 0)
        if facts["teb"]:
            # The split is the point of the `teb` census: which of the three the pool's bodies
            # fall into is what says whether the refusal is still the right one.
            census["teb"] += 1
            for key in ("teb_seh", "teb_pinned", "teb_unpinned"):
                census[key] += 1 if facts[key] else 0
            if (facts["teb_pinned"] and not facts["teb_seh"]
                    and not facts["teb_unpinned"]):
                # The released ones are the point of the split, so name them: the census says
                # how many there are, this list says which, and a batch prompt is written from
                # it instead of from a hand scan of the pool.
                census["teb_list"].append((callers, va, size))
        if facts["rep"]:
            census["rep"] += 1
            census["rep_inst"] += facts["rep"]
            census["rep_out"] += facts["rep_ecx_out"]
        if facts["sse"]:
            census["sse"] += 1
            census["sse_move"] += 1 if facts["sse_move"] else 0
            census["sse_math"] += 1 if facts["sse_math"] else 0
            census["sse_in"] += 1 if facts["sse_in"] else 0
            # A body can move *and* compute, so the move counter alone overstates the family
            # the cheap stand would free; this one counts the bodies that only move.
            census["sse_plain"] += 1 if facts["sse_math"] == 0 else 0
            if facts["sse_move"]:
                # The refusal is per body: the ones that write a lane before reading it are
                # eligible, the ones that read a lane the fixture cannot supply are not.
                census["sse_move_in" if facts["sse_in"] else "sse_move_own"] += 1
        if facts["tail_jmp"]:
            # The refusal used to claim the target "is not translated yet"; that is measurable,
            # so the census names the target's class instead of repeating the claim.
            census["tail"] += 1
            target = facts["tail_target"]
            if target and target in known:
                census["tail_known"] += 1
            elif target in addresses:
                census["tail_row"] += 1
            else:
                census["tail_other"] += 1
        refusals = refusals_of(facts, size, pattern, va)
        hard = [item for item in refusals
                if item[0] not in allow or item[0] in PINNED]
        if explain is not None and va != explain:
            continue
        if explain is None:
            for tag, _why in hard:
                rejects[tag] = rejects.get(tag, 0) + 1
            if hard or callers < min_callers:
                continue
        tier = tier_of(facts, size)
        if explain is None and (tier == 0 or tier not in tiers):
            continue
        cands.append({"va": va, "size": size, "callers": callers, "tier": tier,
                      "facts": facts, "refusals": refusals,
                      "pattern": pattern["id"] if pattern else "-",
                      "score": score_of(facts, size, callers),
                      "name": row["name"], "blob": cycle.listing_ready(va)})
    census["examined"] = examined
    census["rejects"] = rejects
    # A probeable body outranks an equally valuable one that the patch layer cannot reach.
    cands.sort(key=lambda item: (item["size"] < PATCH_LEN, -item["score"], item["va"]))
    return (cands, census, known), None


def facts_line(item):
    f = item["facts"]
    pops = "-" if f["pops"] is None else f"+{f['pops']}"
    return (f"{f['insns']:3d} insn  {f['calls']} call  {f['jcc']} jcc  ret {pops}  "
            f"tier {item['tier']}")


def mechanical(pattern):
    """True when `shape` can emit a body and a fixture recipe for the pattern."""
    return bool(pattern) and pattern not in ("-", "unrecognised", "bare-ret")


# ---------------------------------------------------------------------------------------
# hot
# ---------------------------------------------------------------------------------------
# The pool is 21 620 functions, and the number that matters is not that one: the runtime
# coverage trap (`src/runtime/coverage.cpp`, spec in `source_code/06_recomp/coverage.md`)
# writes `va,hits,first_caller,first_esp` for every function the guest actually executes.
# A boot->front-end run already executed 4 531 of them, 3 964 in `.text`, which is the real
# target of the first pass. `hot` turns that CSV into the next crop, so the queue follows the
# profile instead of the address order. Without the CSV it refuses: an unmeasured "hot" list
# would be a guess dressed as evidence.
LIB_SECTIONS = ("XGRPH", "D3D", "D3DX", "DSOUND", "XPP")


def load_coverage(path):
    """`va,hits,...` from the coverage trap -> {va: hits}."""
    hits = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.strip().split(",")
            if len(parts) < 2 or parts[0].lower() in ("va", ""):
                continue
            try:
                hits[int(parts[0], 16)] = int(parts[1])
            except ValueError:
                continue
    return hits


def cmd_hot(args):
    csv_path = Path(args.csv)
    if not csv_path.exists():
        print(f"[hot] {csv_path} does not exist. Produce it from a run with --coverage "
              f"(see source_code/06_recomp/coverage.md):\n"
              f"      build/Release/bf2mc_recomp.exe --run-main --gfx --no-input "
              f"--timeout-ms 20000 --coverage {csv_path}", file=sys.stderr)
        return 2
    hits = load_coverage(csv_path)
    if not hits:
        print(f"[hot] {csv_path}: no usable rows (expected `va,hits,first_caller,first_esp`)",
              file=sys.stderr)
        return 2
    rows = {int(row["addr"], 16): row for row in cycle.read_csv(cycle.FUNCS_CSV)}
    known = cycle.translations()
    executed = [va for va in hits if va in rows]
    done = [va for va in executed if va in known]
    lib = [va for va in executed if rows[va]["section"] in LIB_SECTIONS]
    open_ = [va for va in executed
             if va not in known and rows[va]["section"] not in LIB_SECTIONS]
    total_bytes = sum(int(rows[va]["size_bytes"]) for va in executed)
    print(f"[hot] {csv_path.name}: {len(hits)} rows, {len(executed)} in the map, "
          f"{total_bytes} byte")
    print(f"[hot] executed {len(executed)}: {len(done)} translated, {len(lib)} in library "
          f"sections (HLE, not a 1:1 obligation), {len(open_)} open")
    key = ((lambda va: (-hits[va], int(rows[va]["size_bytes"]))) if args.sort == "hits"
           else (lambda va: (-hits[va] / max(int(rows[va]["size_bytes"]), 1),)))
    ordered = sorted(open_, key=key)
    if args.limit:
        ordered = ordered[:args.limit]
    out = Path("assets/logs/accel/hot")
    out.mkdir(parents=True, exist_ok=True)
    table = ["# Hot queue", "",
             f"Source: `{csv_path.name}`. Executed {len(executed)}, of them "
             f"{len(done)} already translated, {len(lib)} on the library/HLE boundary, "
             f"{len(open_)} open.", "",
             "| # | va | hits | size | callers | section | name |",
             "|---|---|---|---|---|---|---|"]
    for index, va in enumerate(ordered, 1):
        row = rows[va]
        table.append(f"| {index} | `{va:#010x}` | {hits[va]} | {row['size_bytes']} | "
                     f"{row['caller_sites']} | {row['section']} | {row['name']} |")
    (out / "queue.md").write_text("\n".join(table) + "\n", encoding="utf-8")
    print(f"[hot] wrote {out / 'queue.md'} ({len(ordered)} rows)")
    print(f"  {'hits':>6}  va         size callers  name")
    for va in ordered[:20]:
        row = rows[va]
        print(f"  {hits[va]:6d}  {va:#010x} {int(row['size_bytes']):4d} "
              f"{row['caller_sites']:>7}  {row['name']}")
    if ordered:
        print(f"\n[hot] next: python tools/scripts/accel.py brief {ordered[0]:#010x}")
        print(f"[hot] then: python tools/scripts/accel.py pick --hot {csv_path}")
    return 0


def cmd_pick(args):
    allow = {item.strip() for item in (args.allow or "").split(",") if item.strip()}
    tiers = {int(item) for item in (args.tier or "1,2,3,4").split(",") if item.strip()}
    explain = int(args.explain, 16) if args.explain else None
    result, error = pick_rows(args.limit, tiers, args.min_callers, args.max_size, allow,
                              explain)
    if error:
        print(f"[pick] {error}")
        return 2
    cands, census, known = result
    if explain is not None:
        if not cands:
            # The three ways a VA drops out here are not the same answer, and guessing the
            # wrong one sends the reader looking for a body that is right where it belongs.
            row = next((item for item in cycle.read_csv(cycle.FUNCS_CSV)
                        if int(item["addr"], 16) == explain), None)
            if row is None:
                print(f"[pick] {explain:#010x}: not a function start in functions_sp.csv")
            elif explain in known:
                print(f"[pick] {explain:#010x}: already translated as "
                      f"{known[explain]['name']}")
            elif int(row["size_bytes"]) > args.max_size:
                print(f"[pick] {explain:#010x}: {row['size_bytes']} byte, above --max-size "
                      f"{args.max_size}: raise it to see the body")
            else:
                print(f"[pick] {explain:#010x}: not mapped by the image loader")
            return 1
        item = cands[0]
        print(f"[pick] {item['va']:#010x}  {item['size']} byte  {item['name']}")
        print(f"  {facts_line(item)}  score {item['score']:.1f}  "
              f"{item['callers']} call site(s)")
        print(f"  pattern {item['pattern']}")
        cap = disassembler()
        image = guest_image()
        found = (call_adapters(bytes(image.read_va(item["va"], item["size"])), item["va"], cap)
                 if cap and image.read_va(item["va"], 4) else [])
        for target, pops, uses_ecx in found:
            print(f"  call {target:#010x} pops {pops} word(s), ECX "
                  f"{'object' if uses_ecx else 'dead'} -> {adapter_of(pops, uses_ecx)}")
        if item["refusals"]:
            for tag, why in item["refusals"]:
                print(f"  refused: {tag}: {why}")
        elif item["facts"]["indirect_call"]:
            print(f"  no refusal, but {item['facts']['indirect_call']} call(s) go through a "
                  f"slot: the stand plants the target and calls `guest_thiscallN(target)`")
        else:
            print("  no refusal: every byte decodes and nothing needs a special fixture")
        if item["va"] in known:
            print(f"  translated already: {known[item['va']]['name']}")
        return 0
    # `--pattern` narrows the queue to the bodies `shape` already knows how to write, which
    # is the fastest honest way through the pool: the standing cost of a mechanical body is
    # the build and the mutation run, not the reading.
    want = {item.strip() for item in (args.pattern or "").split(",") if item.strip()}
    if want:
        if want == {"mechanical"}:
            cands = [item for item in cands if mechanical(item["pattern"])]
        else:
            cands = [item for item in cands if item["pattern"] in want]
    hot = {}
    if args.hot:
        csv_path = Path(args.hot)
        if not csv_path.exists():
            print(f"[pick] {csv_path} does not exist: produce it with --coverage, or use "
                  f"`hot --csv`", file=sys.stderr)
            return 2
        hot = load_coverage(csv_path)
        cands = [item for item in cands if item["va"] in hot]
        # The profile outranks the byte score here: a body the guest ran 4 000 times in one
        # boot is worth translating before a tidier one it never reached.
        cands.sort(key=lambda item: (-hot[item["va"]], item["size"] < PATCH_LEN,
                                     -item["score"], item["va"]))
    if args.patchable:
        cands = [item for item in cands if item["size"] >= PATCH_LEN]
    print(f"[pick] {census['total']} rows, {census['translated']} translated, "
          f"{census['too-big']} above {args.max_size} byte, {census['unmapped']} unmapped")
    print(f"[pick] decoded {census['examined']} bodies, {len(cands)} eligible")
    if census["rejects"]:
        counts = ", ".join(f"{tag} {count}" for tag, count in
                           sorted(census["rejects"].items(), key=lambda kv: -kv[1]))
        print(f"[pick] refused: {counts}")
    if census["teb"]:
        print(f"[pick] teb: {census['teb']} body(ies) read `fs:`, {census['teb_seh']} exchange "
              f"`fs:[0]`, {census['teb_pinned']} touch only a pinned dword, "
              f"{census['teb_unpinned']} read one no fixture pins")
        released = sorted(census["teb_list"], key=lambda item: (-item[0], item[1]))
        if released:
            head = ", ".join(f"0x{va:08x} ({size} B, {callers} call site(s))"
                             for callers, va, size in released[:8])
            more = f", and {len(released) - 8} more" if len(released) > 8 else ""
            print(f"[pick] teb released: {head}{more}")
    if census["rep"]:
        print(f"[pick] rep: {census['rep']} body(ies), {census['rep_inst']} instance(s), "
              f"{census['rep_out']} of them take `ECX` from outside the body")
    if census["sse"]:
        print(f"[pick] sse: {census['sse']} body(ies) carry an XMM path, {census['sse_plain']} "
              f"of them move a float and do nothing else (`movss`/`xorps`), "
              f"{census['sse_math']} do arithmetic, and {census['sse_in']} read an XMM the body "
              f"never writes; of the {census['sse_move']} float moves, "
              f"{census['sse_move_own']} write the lane before reading it (eligible) and "
              f"{census['sse_move_in']} read one they never wrote (refused)")
    if census["tail"]:
        print(f"[pick] tail-jmp: {census['tail']} body(ies) end in `jmp`; {census['tail_known']} "
              f"continue in a target that is already translated, {census['tail_row']} in one the "
              f"census knows but has not translated, and {census['tail_other']} in a register, a "
              f"slot or an address outside the census")
    tiers_seen = {}
    for item in cands:
        tiers_seen[item["tier"]] = tiers_seen.get(item["tier"], 0) + 1
    print("[pick] tiers: " + ", ".join(f"T{tier} {tiers_seen[tier]}"
                                       for tier in sorted(tiers_seen)))
    if not cands:
        return 1
    print()
    print("  score  va         size tier insn call jcc callers blob patch fixture pattern      "
          "vtable     name"
          if not hot else
          "   hits   score  va         size tier insn call jcc callers pattern              name")
    planted = sum(1 for item in cands if item["facts"]["indirect_call"])
    if planted:
        # An indirect call is no longer a refusal: the target is a word the fixture plants and
        # `guest_thiscallN(target)` already takes it as an argument, so the body is writable.
        # The stand is what costs more, and the caller should know before reading the listing.
        print(f"[pick] {planted} body(ies) here call through a slot and need a planted target")
    for item in cands[:args.limit]:
        f = item["facts"]
        note = f"vtable x{f['indirect_call']}" if f["indirect_call"] else ""
        cost = fixture_cost(item["va"], item["size"], disassembler())
        if hot:
            print(f"  {hot[item['va']]:6d} {item['score']:6.1f} {item['va']:#010x} "
                  f"{item['size']:4d} T{item['tier']}    {f['insns']:4d} {f['calls']:4d} "
                  f"{f['jcc']:3d} {item['callers']:7d} {item['pattern']:<20} "
                  f"{item['name']}")
            continue
        print(f"  {item['score']:6.1f} {item['va']:#010x} {item['size']:4d} "
              f"T{item['tier']}    {f['insns']:4d} {f['calls']:4d} {f['jcc']:3d} "
              f"{item['callers']:7d} {'yes' if item['blob'] else ' - '}  "
              f"{'yes' if item['size'] >= PATCH_LEN else ' - '}   "
              f"fx{'-' if cost is None else cost:<3} "
              f"{item['pattern']:<20} {note:<10} {item['name']}")
    print()
    print(f"[pick] next: python tools/scripts/accel.py brief {cands[0]['va']:#010x}")
    print(f"[pick] then: python tools/scripts/accel.py shape {cands[0]['va']:#010x}")
    return 0


# ---------------------------------------------------------------------------------------
# ready
# ---------------------------------------------------------------------------------------
# `pick` says what the stand can reach; `draftbody.py` says what can be written. The two
# populations overlap only partly: `pick` refuses a body that needs an x87 or a TEB fixture,
# the drafter refuses one whose operand or frame slot it cannot name. A lane seeded from
# either list alone spends its first hour on bodies the other tool has already vetoed, which
# is why every wave so far started with a hand cross-check. `ready` intersects them once: the
# bodies that are BOTH eligible and drafted with zero TODO. That intersection is the queue.


def cmd_ready(args):
    allow = {item.strip() for item in (args.allow or "").split(",") if item.strip()}
    tiers = {int(item) for item in (args.tier or "1,2,3,4").split(",") if item.strip()}
    result, error = pick_rows(10 ** 9, tiers, args.min_callers, args.max_size, allow)
    if error:
        print(f"[ready] {error}")
        return 2
    cands, census, _known = result
    if disassembler() is None:
        print("[ready] capstone is not installed")
        return 2
    queue = []
    refused = {}
    tasks = [(index, item["va"], item["size"], item["pattern"])
             for index, item in enumerate(cands)]
    answers = workers.run("accel:_coverage_one", tasks, workers=args.workers,
                          refuse_exit=True)
    for index, va, size, _pattern, label, labels, texts in answers:
        _cache_answer((va, size), label, labels, texts)
        if label is None:
            queue.append(cands[index])
            continue
        refused[label] = refused.get(label, 0) + 1
    save_coverage_cache()
    print(f"[ready] {len(cands)} eligible for the stand, {len(queue)} of them drafted with "
          f"zero TODO ({100.0 * len(queue) / max(len(cands), 1):.1f} %)")
    if refused:
        counts = ", ".join(f"{label} {count}" for label, count in
                           sorted(refused.items(), key=lambda kv: -kv[1])[:6])
        print(f"[ready] the drafter still owes a rule for: {counts}")
    seen = {}
    for item in queue:
        seen[item["tier"]] = seen.get(item["tier"], 0) + 1
    print("[ready] tiers: " + ", ".join(f"T{tier} {seen[tier]}" for tier in sorted(seen)))
    probeable = [item for item in queue if item["size"] >= PATCH_LEN]
    print(f"[ready] {len(probeable)} of them are at least {PATCH_LEN} byte, so the patch layer "
          f"can reach them")
    queue.sort(key=lambda item: (-item["score"], item["va"]))
    print()
    print("  score  va         size tier pattern              name")
    for item in queue[:args.limit]:
        print(f"  {item['score']:6.1f} {item['va']:#010x} {item['size']:4d} "
              f"T{item['tier']}    {item['pattern']:<20} {item['name']}")
    if args.write:
        out = ROOT / "assets" / "logs" / "accel" / "ready"
        out.mkdir(parents=True, exist_ok=True)
        rows = [{"va": f"{item['va']:#010x}", "size": item["size"], "tier": item["tier"],
                 "score": round(item["score"], 1), "callers": item["callers"],
                 "pattern": item["pattern"], "name": item["name"],
                 "blob": item["blob"], "probeable": item["size"] >= PATCH_LEN}
                for item in queue]
        (out / "queue.json").write_text(json.dumps(
            {"pool": census["examined"], "eligible": len(cands), "ready": len(queue),
             "rows": rows}, indent=1), encoding="utf-8")
        print(f"\n[ready] {len(queue)} rows -> {out / 'queue.json'}")
    print(f"[ready] next: python tools/scripts/accel.py brief {queue[0]['va']:#010x}"
          if queue else "[ready] nothing is ready: the next gain has to come from a new rule")
    return 0


# ---------------------------------------------------------------------------------------
# coverage
# ---------------------------------------------------------------------------------------
# `pick` says how many bodies a stand can reach and `ready` says how many of them can be
# written today, but neither says *which recogniser* buys them: `census` groups the pool by
# family, its largest group is `unrecognised`, and so the lane is chosen by whoever read the
# queue last. A pattern is written once and `batch`/`shape` then translate every member, so the
# recogniser worth adding next is the one with the most recoverable bodies -- a count per
# pattern, not an intuition. `coverage` joins the three answers that already exist: the eligible
# pool (`pick_rows`), the pattern (`recognise_cached`, the same call `pick` makes) and the draft
# verdict (`draftbody.draft` + `draftbody.why`, the same call `ready` makes). Every eligible body
# lands in exactly one bucket -- drafted with zero TODO, or blocked by a named rule -- and the
# command refuses to print a table when the buckets do not sum to the pool: a coverage report
# that quietly loses a body is worse than none.

COVERAGE_OUT = WORK / "coverage" / "coverage.json"

# A lane-week, in bodies the gate translates. Measured, not chosen: the largest single-rule
# merge in this repository's history placed 503 bodies (`git log --name-only --
# src/recomp/functions`, "Place the remaining 503 deleting destructors"), so half of it is the
# capacity a lane is asked to land when it is briefed.
COVERAGE_WEEK = 240
COVERAGE_RANK_LIMIT = 20
COVERAGE_BLOCKER_LIMIT = 10
COVERAGE_STOP = "the capstone stream stops early"
COVERAGE_CACHE_FORMAT = 1
COVERAGE_CACHE_ENV = "BFMC_COVERAGE_CACHE"
_COVERAGE_CACHE = None
_COVERAGE_CACHE_PATH = None
_COVERAGE_CACHE_SAVED = None
_CACHE_MISS = object()

BLOCKER_BEFORE = re.compile(r"before [0-9A-Fa-f]{6,8}\b")
BLOCKER_AT = re.compile(r" at [0-9A-Fa-f]{6,8}\b")
BLOCKER_HEX = re.compile(r"0x[0-9A-Fa-f]{5,8}\b")


def not_a_rule():
    """The labels that are not rules a lane can write, derived from `draftbody.why` itself.

    `other` is `why()`'s own fallback -- a text no needle in its table claims -- and the
    capstone stop is not a drafter decision either. Their bodies are counted, because they are
    in the pool and the buckets have to sum to it, but ranking them would brief a lane to go and
    read the drafts by hand: they are put last, with their own label in the table.
    """
    import draftbody

    return {draftbody.why("a text no needle in the drafter's table claims"), COVERAGE_STOP}


def blocker_text(text):
    """One `draftbody.py` TODO line with the per-body addresses folded to `<va>`.

    Every line carries the address of the instruction it refuses, so the raw texts are unique
    per body and a histogram over them is a list of singletons. The address is the only part
    that cannot repeat, and folding it keeps the drafter's own wording -- the instruction that
    stops it and the reason it gives -- which is what a lane is briefed with.
    """
    text = BLOCKER_BEFORE.sub("before <va>", text)
    text = BLOCKER_AT.sub(" at <va>", text)
    return BLOCKER_HEX.sub("0x<va>", text)


def translated_patterns(known):
    """`{pattern id: bodies}` over the bodies already in `src/recomp/`.

    The eligible pool cannot answer this column: `pick` skips a translated body before it
    decodes it, so every count there is zero by construction. What the column measures is the
    other half of "is the recogniser worth writing" -- how many bodies that pattern has already
    freed, by hand or by an earlier cut of the same recogniser -- and it is measured, not
    remembered: the same `recognise_cached` `pick` calls reads the same bytes.
    """
    image = guest_image()
    out = {}
    for va in sorted(known):
        row = function_row(va)
        if row is None:
            continue
        try:
            offset = image.va_to_off(va)
        except (ValueError, AssertionError):
            continue
        raw = bytes(image.data[offset:offset + int(row["size_bytes"])])
        shape = recognise_cached(va, raw)
        pid = shape["id"] if shape else "-"
        out[pid] = out.get(pid, 0) + 1
    return out


def coverage_cache_enabled():
    """Whether the exact per-body coverage verdict is read/written (`BFMC_COVERAGE_CACHE=0`)."""
    return os.environ.get(COVERAGE_CACHE_ENV, "").strip().lower() not in (
        "0", "off", "no", "false", "disable", "disabled")


def coverage_cache_path():
    """One file per (image, accel.py, draftbody.py, capstone) tuple.

    `_coverage_one` is a pure function of the body's bytes and its recorded size once the
    decoder, the drafter and the mapped image are fixed. Hashing all four into the file name
    means any edit to a rule, the image or capstone retires the old file instead of serving a
    stale verdict; there is no manual version bump to forget.
    """
    global _COVERAGE_CACHE_PATH
    if _COVERAGE_CACHE_PATH is None:
        image = guest_image()
        image_digest = hashlib.sha256(bytes(image.data)).hexdigest()[:16]
        draft_path = Path(__file__).with_name("draftbody.py")
        draft_stamp = hashlib.sha256(draft_path.read_bytes()).hexdigest()[:12]
        capstone = re.sub(r"[^0-9A-Za-z._-]", "_", decodecache.version())
        _COVERAGE_CACHE_PATH = WORK / "cache" / (
            f"coverage-{image_digest}-{decode_stamp()}-{draft_stamp}-{capstone}-"
            f"v{COVERAGE_CACHE_FORMAT}.json")
    return _COVERAGE_CACHE_PATH


def coverage_cache_key(va, size):
    """The identity of one body: VA, recorded size, and a digest of its exact bytes."""
    image = guest_image()
    raw = bytes(image.read_va(va, int(size)))
    digest = hashlib.blake2b(raw, digest_size=16).hexdigest()
    return f"{int(va):08x}:{int(size)}:{digest}"


def load_coverage_cache():
    """`{key: [label, labels, texts]}`, read once per process, validated on entry."""
    global _COVERAGE_CACHE, _COVERAGE_CACHE_SAVED
    if _COVERAGE_CACHE is None:
        path = coverage_cache_path()
        cache = {}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if (isinstance(payload, dict)
                    and payload.get("format") == COVERAGE_CACHE_FORMAT
                    and isinstance(payload.get("entries"), dict)):
                cache = payload["entries"]
        except (OSError, ValueError):
            cache = {}
        _COVERAGE_CACHE = cache
        _COVERAGE_CACHE_SAVED = dict(cache)
    return _COVERAGE_CACHE


def _coverage_cache_get(key):
    """The stored answer as the exact tuple shape `_coverage_one` returns, or a miss."""
    cache = load_coverage_cache()
    try:
        label, labels, texts = cache[key]
        if label is not None and not isinstance(label, str):
            return _CACHE_MISS
        if not isinstance(labels, list) or not isinstance(texts, list):
            return _CACHE_MISS
        return (label, tuple(labels), tuple((str(text), int(count)) for text, count in texts))
    except (KeyError, TypeError, ValueError):
        return _CACHE_MISS


def coverage_cache_store(key, label, labels, texts):
    cache = load_coverage_cache()
    cache[key] = [label, list(labels), [[text, int(count)] for text, count in texts]]


def save_coverage_cache():
    """Atomically merge and write the parent's entries; one stale-file cleanup per run."""
    global _COVERAGE_CACHE, _COVERAGE_CACHE_SAVED
    if not coverage_cache_enabled():
        return
    cache = load_coverage_cache()
    path = coverage_cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        disk = {}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if (isinstance(payload, dict)
                    and payload.get("format") == COVERAGE_CACHE_FORMAT
                    and isinstance(payload.get("entries"), dict)):
                disk = payload["entries"]
        except (OSError, ValueError):
            disk = {}
        merged = dict(disk)
        merged.update(cache)
        if merged == disk and cache == _COVERAGE_CACHE_SAVED:
            return
        payload = {"format": COVERAGE_CACHE_FORMAT, "entries": dict(sorted(merged.items()))}
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        write_text(tmp, json.dumps(payload, sort_keys=True, separators=(",", ":")))
        os.replace(tmp, path)
        _COVERAGE_CACHE = merged
        _COVERAGE_CACHE_SAVED = dict(merged)
        for stale in path.parent.glob(f"coverage-*-v{COVERAGE_CACHE_FORMAT}.json"):
            if stale != path:
                try:
                    stale.unlink()
                except OSError:
                    pass
    except OSError:
        pass


def _coverage_one(task):
    """One body's classification, as scalars: the pool's unit of work for `coverage`/`ready`.

    Answering takes `draftbody.draft()`, which is 94 % of `coverage` and a pure function of
    the body's bytes, so what crosses the pipe back is the pattern, the label and the rule
    counts -- never the `Draft`. The parent keeps every dict. The exact answer is memoised
    under `coverage_cache_key` and invalidated by any image, rule or decoder change.
    """
    import draftbody

    index, va, size, pattern = task
    key = None
    if coverage_cache_enabled():
        try:
            key = coverage_cache_key(va, size)
            hit = _coverage_cache_get(key)
        except (OSError, ValueError, AssertionError):
            key, hit = None, _CACHE_MISS
        if hit is not _CACHE_MISS:
            label, labels, texts = hit
            return (index, va, size, pattern, label, labels, texts)
    try:
        draft = draftbody.draft(va, disassembler())
    except SystemExit:
        answer = (COVERAGE_STOP, (COVERAGE_STOP,), ((COVERAGE_STOP, 1),))
    else:
        if not draft.todos:
            answer = (None, (), ())
        else:
            texts = {}
            for text in draft.todos:
                folded = blocker_text(text)
                texts[folded] = texts.get(folded, 0) + 1
            labels = tuple(sorted({draftbody.why(text) for text in draft.todos}))
            answer = (draftbody.why(draft.todos[0]), labels, tuple(sorted(texts.items())))
    return (index, va, size, pattern) + answer


def _cache_answer(key_va_size, label, labels, texts):
    if coverage_cache_enabled():
        try:
            key = coverage_cache_key(key_va_size[0], key_va_size[1])
            coverage_cache_store(key, label, labels, texts)
        except (OSError, ValueError, AssertionError):
            pass


def coverage_rows(cands, cap, workers_count=None):
    """The per-pattern table, one bucket per eligible body. (rows, members).

    The draft is `ready`'s own call down to the `SystemExit` bucket, so the zero-TODO total
    here and the `ready` command's count are the same measurement, not two estimates.

    `members` is the same scan keyed by owed rule instead of by pattern: every blocked body with
    its size, its index in `pick`'s order, the distinct rules its own draft carries and the
    refusal strings that hold it. The rule table and the ranked backlog are two views of that
    one scan, so they cannot disagree about which body belongs where.

    The scan is drained through the pool in `pick`'s order, so the two tables are the same
    objects whichever number of workers ran; only the wall time changes.
    """
    tasks = [(index, item["va"], item["size"], item["pattern"])
             for index, item in enumerate(cands)]
    answers = workers.run("accel:_coverage_one", tasks, workers=workers_count,
                          refuse_exit=True)
    rows, members = {}, {}
    for index, va, size, pattern, label, labels, texts in answers:
        _cache_answer((va, size), label, labels, texts)
        row = rows.get(pattern)
        if row is None:
            row = rows[pattern] = {"pattern": pattern, "eligible": 0,
                                   "bytes": 0, "ready": 0, "blocked": 0, "rules": {}}
        row["eligible"] += 1
        row["bytes"] += size
        if label is None:
            row["ready"] += 1
            continue
        row["blocked"] += 1
        owed = row["rules"].setdefault(label, {"bodies": 0, "bytes": 0})
        owed["bodies"] += 1
        owed["bytes"] += size
        members.setdefault(label, []).append(
            {"va": va, "size": size, "index": index, "pattern": pattern,
             "labels": list(labels), "blockers": dict(texts)})
    save_coverage_cache()
    return list(rows.values()), members


def rank_rows(members, week):
    """One row per owed rule: what it holds, what one week buys of it, and its measured price.

    `buy` is the rule's own members the gate reaches in one lane-week, taken smallest-first in
    `pick`'s order, because that is the order a lane works in. The price is measured, not
    guessed: `dec` is the mean number of distinct `draftbody.why` labels a member carries -- how
    many separate decisions the rule needs before its bodies draft at all -- and `med` is the
    median body size, the code each of those decisions then buys. `cost = dec * med / 1000` and
    `value = buy_byte / cost`, so the ranking is bytes bought per unit of that price.
    """
    out = []
    untouchable = not_a_rule()
    for rule, bodies in members.items():
        sizes = sorted(body["size"] for body in bodies)
        counts = sorted(len(body["labels"]) for body in bodies)
        buy = sorted(bodies, key=lambda body: body["index"])[:week]
        buy_bytes = sum(body["size"] for body in buy)
        texts = {}
        for body in bodies:
            for text, lines in body["blockers"].items():
                entry = texts.setdefault(text, {"text": text, "bodies": 0, "lines": 0})
                entry["bodies"] += 1
                entry["lines"] += lines
        patterns = {}
        for body in bodies:
            patterns[body["pattern"]] = patterns.get(body["pattern"], 0) + 1
        main_pattern, main_bodies = max(patterns.items(), key=lambda kv: (kv[1], kv[0]))
        dec = sum(counts) / len(counts)
        med = float(statistics.median(sizes))
        cost = dec * med / 1000.0
        out.append({"rule": rule, "bodies": len(bodies), "bytes": sum(sizes),
                    "buy": len(buy), "buy_bytes": buy_bytes,
                    "dec": round(dec, 2), "max_dec": counts[-1], "med": med,
                    "cost": round(cost, 3),
                    "value": round(buy_bytes / cost, 1) if cost else 0.0,
                    "rankable": rule not in untouchable,
                    "patterns": len(patterns), "main_pattern": main_pattern,
                    "main_bodies": main_bodies,
                    "blockers": sorted(texts.values(), key=lambda e: (-e["bodies"],
                                                                      -e["lines"],
                                                                      e["text"]))})
    return sorted(out, key=lambda row: (not row["rankable"], -row["value"],
                                        -row["buy_bytes"], row["rule"]))


def rank_check(rows, rules, blocked, week):
    """The ranked backlog against the rule table and the pool, or why it cannot be trusted.

    The backlog is a second reading of one scan, so a disagreement is a bug in this file and
    never a fact about the pool: a rule that ranks but does not exist, a body counted twice, a
    `buy` that is not what a week reaches, a price of zero.
    """
    problems = []
    known = {entry["rule"]: entry for entry in rules}
    if len(rows) != len(known):
        problems.append(f"the backlog has {len(rows)} rules, the rule table {len(known)}")
    counted = 0
    for row in rows:
        rule = row["rule"]
        counted += row["bodies"]
        other = known.get(rule)
        if other is None:
            problems.append(f"{rule}: ranked, but no such rule in the table")
            continue
        if row["bodies"] != other["bodies"] or row["bytes"] != other["bytes"]:
            problems.append(f"{rule}: the backlog says {row['bodies']} bodies/{row['bytes']} "
                            f"byte, the rule table {other['bodies']}/{other['bytes']}")
        if row["buy"] != min(row["bodies"], week):
            problems.append(f"{rule}: buy is {row['buy']}, but {min(row['bodies'], week)} of its "
                            f"{row['bodies']} bodies fit in a {week}-body week")
        if not 0 < row["buy_bytes"] <= row["bytes"]:
            problems.append(f"{rule}: buy-byte {row['buy_bytes']} is not inside 1..{row['bytes']}")
        if row["dec"] < 1 or row["med"] < 1 or row["cost"] <= 0:
            problems.append(f"{rule}: dec {row['dec']} x med {row['med']} gives cost "
                            f"{row['cost']}, which cannot rank anything")
        held = sum(entry["bodies"] for entry in row["blockers"])
        if held < row["bodies"]:
            problems.append(f"{rule}: its refusal strings hold {held} of its {row['bodies']} "
                            f"bodies")
    if counted != blocked:
        problems.append(f"the backlog counts {counted} bodies, {blocked} are blocked")
    return problems


def rule_rows(rows):
    """The owed rules aggregated over every pattern, biggest first.

    A per-pattern table stops being a decision when one pattern owns nearly every body: it
    answers "unrecognised" and there is nothing to write. The rule is what a lane actually
    writes, and one rule cuts across patterns, so it is counted on its own axis. `main_pattern`
    is where most of that rule's bodies sit, which is the recogniser its stand will resemble.
    """
    out = {}
    for row in rows:
        for label, owed in row["rules"].items():
            entry = out.get(label)
            if entry is None:
                entry = out[label] = {"rule": label, "bodies": 0, "bytes": 0, "patterns": 0,
                                      "main_pattern": row["pattern"], "main_bodies": 0}
            entry["bodies"] += owed["bodies"]
            entry["bytes"] += owed["bytes"]
            entry["patterns"] += 1
            if owed["bodies"] > entry["main_bodies"]:
                entry["main_pattern"] = row["pattern"]
                entry["main_bodies"] = owed["bodies"]
    return sorted(out.values(), key=lambda entry: (-entry["bodies"], -entry["bytes"],
                                                   entry["rule"]))


def dominant_rule(rules, field):
    """The rule that blocks the most of one measure, with its record, or None.

    Two axes need two answers: the body table ranks by bodies freed and the byte table by code
    freed, and one dominant rule per pattern would silently pick one of them for both.
    """
    if not rules:
        return None
    return max(rules.items(), key=lambda kv: (kv[1][field], kv[1]["bodies"], kv[0]))


def coverage_check(rows, eligible):
    """Every eligible body counted once, or the reasons the table cannot be trusted."""
    problems = []
    counted = 0
    for row in rows:
        pid = row["pattern"]
        if row["ready"] + row["blocked"] != row["eligible"]:
            problems.append(f"{pid}: {row['ready']} ready + {row['blocked']} blocked "
                            f"!= {row['eligible']} eligible")
        owed = sum(rule["bodies"] for rule in row["rules"].values())
        if owed != row["blocked"]:
            problems.append(f"{pid}: the rules account for {owed} bodies, "
                            f"{row['blocked']} are blocked")
        counted += row["eligible"]
    if counted != eligible:
        problems.append(f"the {len(rows)} pattern rows count {counted} bodies, "
                        f"the eligible pool has {eligible}")
    blocked = sum(row["blocked"] for row in rows)
    by_rule = sum(entry["bodies"] for entry in rule_rows(rows))
    if by_rule != blocked:
        problems.append(f"the owed rules count {by_rule} bodies, {blocked} are blocked")
    return problems


def cmd_coverage(args):
    allow = {item.strip() for item in (args.allow or "").split(",") if item.strip()}
    tiers = {int(item) for item in (args.tier or "1,2,3,4").split(",") if item.strip()}
    result, error = pick_rows(10 ** 9, tiers, args.min_callers, args.max_size, allow)
    if error:
        print(f"[coverage] {error}")
        return 2
    cands, census, known = result
    cap = disassembler()
    if cap is None:
        print("[coverage] capstone is not installed")
        return 2
    rows, members = coverage_rows(cands, cap, args.workers)
    problems = coverage_check(rows, len(cands))
    if problems:
        for problem in problems:
            print(f"[coverage] BUG: {problem}", file=sys.stderr)
        print("[coverage] the buckets do not reconcile with the pool: refusing to print a "
              "table built on a body that went missing", file=sys.stderr)
        return 1
    rules = rule_rows(rows)
    backlog = rank_rows(members, args.week)
    problems = rank_check(backlog, rules, sum(row["blocked"] for row in rows), args.week)
    if problems:
        for problem in problems:
            print(f"[coverage] BUG: {problem}", file=sys.stderr)
        print("[coverage] the ranked backlog does not reconcile with the rule table: refusing "
              "to rank rules from a body that went missing", file=sys.stderr)
        return 1
    translated = translated_patterns(known)
    for row in rows:
        row["translated"] = translated.get(row["pattern"], 0)
        row["top_rule"] = "-"
        row["top_rule_bodies"] = 0
        row["byte_rule"] = "-"
        row["byte_rule_bytes"] = 0
        by_bodies = dominant_rule(row["rules"], "bodies")
        if by_bodies:
            row["top_rule"], owed = by_bodies
            row["top_rule_bodies"] = owed["bodies"]
        by_bytes = dominant_rule(row["rules"], "bytes")
        if by_bytes:
            row["byte_rule"], owed = by_bytes
            row["byte_rule_bytes"] = owed["bytes"]
    ready = sum(row["ready"] for row in rows)
    blocked = sum(row["blocked"] for row in rows)
    if ready + blocked != len(cands):
        print(f"[coverage] BUG: {ready} ready + {blocked} blocked != {len(cands)} eligible",
              file=sys.stderr)
        return 1
    print(f"[coverage] {census['examined']} decoded bodies in the pool, {len(cands)} eligible "
          f"for the stand")
    print(f"[coverage] {ready} of them draft with zero TODO ({100.0 * ready / max(len(cands), 1):.1f}"
          f" %), {blocked} are blocked by a drafter rule")
    print("[coverage] `translated` is the pattern's track record over the image, not a slice of "
          "`eligible`:\n"
          "            the pool `pick` builds has no translated body in it by construction")
    print("[coverage] the buckets sum to the pool: "
          f"{ready} ready + {blocked} blocked = {len(cands)} eligible")
    names = [row["pattern"] for row in rows]
    width = max([len(item) for item in names] + [len("TOTAL")])
    rule_width = max([len(row["top_rule"]) for row in rows] + [0])
    rule_width = max(rule_width, len("owed rule"))
    byte_width = max([len(row["byte_rule"]) for row in rows] + [0])
    byte_width = max(byte_width, len("one rule that frees the most bytes"))

    ordered = sorted(rows, key=lambda row: (-row["ready"], -row["eligible"], row["blocked"],
                                            row["pattern"]))
    if args.limit:
        ordered = ordered[:args.limit]
    print()
    print("[coverage] recoverable now -- ranked by bodies a lane can start on today")
    print(f"  {'pattern':<{width}} {'elig':>6} {'transl':>6} {'ready':>6} {'blocked':>7}  "
          f"{'owed rule (bodies)':<{rule_width + 9}} {'bytes':>9}")
    for row in ordered:
        owed = (f"{row['top_rule']} ({row['top_rule_bodies']})"
                if row["top_rule"] != "-" else "-")
        print(f"  {row['pattern']:<{width}} {row['eligible']:>6} {row['translated']:>6} "
              f"{row['ready']:>6} {row['blocked']:>7}  {owed:<{rule_width + 9}} "
              f"{row['bytes']:>9}")
    print(f"  {'TOTAL':<{width}} {len(cands):>6} {sum(row['translated'] for row in rows):>6} "
          f"{ready:>6} {blocked:>7}")

    behind = [row for row in rows if row["blocked"]]
    behind.sort(key=lambda row: (-row["byte_rule_bytes"], -row["blocked"], row["pattern"]))
    if args.limit:
        behind = behind[:args.limit]
    print()
    print("[coverage] bytes behind one missing rule -- the rule to write next, if the recogniser "
          "is chosen by code freed")
    print(f"  {'pattern':<{width}} {'blocked':>7} {'bytes':>9}  "
          f"{'one rule that frees the most bytes':<{byte_width}} {'its bytes':>9}")
    for row in behind:
        print(f"  {row['pattern']:<{width}} {row['blocked']:>7} {row['bytes']:>9}  "
              f"{row['byte_rule']:<{byte_width}} {row['byte_rule_bytes']:>9}")
    in_rows = sum(row["translated"] for row in rows)
    if rules:
        rule_w = max([len(entry["rule"]) for entry in rules] + [len("owed rule")])
        main_w = max([len(entry["main_pattern"]) for entry in rules] + [len("mostly in")])
        shown = rules[:args.limit] if args.limit else rules
        print()
        print("[coverage] blocked bodies by owed rule -- the axis a lane can actually close, "
              "because one rule cuts across patterns")
        print(f"  {'bodies':>6} {'bytes':>9}  {'owed rule':<{rule_w}}  {'mostly in':<{main_w}}")
        for entry in shown:
            print(f"  {entry['bodies']:>6} {entry['bytes']:>9}  {entry['rule']:<{rule_w}}  "
                  f"{entry['main_pattern']:<{main_w}}")
        print(f"  {blocked:>6} {sum(entry['bytes'] for entry in rules):>9}  "
              f"{len(rules)} rule(s) in all")
        by_bytes = max(rules, key=lambda entry: (entry["bytes"], entry["bodies"]))
        print(f"[coverage] most bytes behind one rule: {by_bytes['rule']} "
              f"({by_bytes['bodies']} bodies, {by_bytes['bytes']} byte)")
    print()
    print(f"[coverage] {in_rows} of the {len(known)} translations sit in these patterns; the rest "
          f"belong to patterns with nothing left in the pool")
    fallback = ("-", "unrecognised", "bare-ret")
    named = [row for row in ordered if row["pattern"] not in fallback]
    if named and named[0]["ready"]:
        head = named[0]
        print(f"[coverage] best named pattern now: {head['pattern']} frees {head['ready']} "
              f"bodies ({head['eligible']} eligible, {head['bytes']} byte)")
    lost = [row for row in rows if row["pattern"] in fallback]
    if lost:
        print(f"[coverage] `unrecognised` and `-` are not patterns but the absence of one -- "
              f"`recognise` returns them itself: {sum(row['eligible'] for row in lost)} bodies, "
              f"{sum(row['ready'] for row in lost)} of them zero-TODO, are drafter work rather "
              f"than a recogniser")
    rank_limit = args.limit or COVERAGE_RANK_LIMIT
    if args.rank or args.blockers:
        print()
        print("[coverage] ranked backlog -- a lane is chosen by what one week of work buys, not "
              "by the raw size of a rule")
        print(f"[coverage] buy is the rule's own members the gate reaches in one {args.week}-body "
              f"week, smallest-first (`pick`'s order)")
        print("[coverage] cost = dec x med/1000 and value = buy-byte/cost: dec is the mean number "
              "of separate drafter")
        print("[coverage] decisions a member of the rule still needs, med the median size of "
              "those members")
        value_w = max([len(f"{row['value']:,.0f}") for row in backlog] + [len("value")])
        print(f"  {'value':>{value_w}} {'bodies':>6} {'buy':>5} {'buy-byte':>9} {'bytes':>9} "
              f"{'dec':>5} {'max':>4} {'med':>5} {'cost':>6}  owed rule")
        briefed, told = [], False
        for row in (backlog[:rank_limit] if rank_limit else backlog):
            if not row["rankable"] and not told:
                print("  -- and the labels that are not a rule, kept so the bodies still sum:")
                told = True
            briefed.append(row)
            print(f"  {row['value']:>{value_w},.0f} {row['bodies']:>6} {row['buy']:>5} "
                  f"{row['buy_bytes']:>9} {row['bytes']:>9} {row['dec']:>5} "
                  f"{row['max_dec']:>4} {row['med']:>5.0f} {row['cost']:>6}  "
                  f"{row['rule']}")
        print(f"  {'':>{value_w}} {blocked:>6} {sum(row['buy'] for row in backlog):>5} "
              f"{sum(row['buy_bytes'] for row in backlog):>9} "
              f"{sum(row['bytes'] for row in backlog):>9}  "
              f"{len(backlog)} rule(s) in all, {args.week} bodies a week")
        if briefed:
            head = next((row for row in briefed if row["rankable"]), None)
            if head:
                print(f"[coverage] best rule per lane-week: {head['rule']} "
                      f"({head['buy']} bodies, {head['buy_bytes']} byte this week, dec "
                      f"{head['dec']}, med {head['med']:.0f} byte, cost {head['cost']})")
    if args.blockers:
        briefed = [row for row in backlog if row["rankable"]]
        briefed = briefed[:args.limit or COVERAGE_BLOCKER_LIMIT]
        print()
        print("[coverage] blockers -- the refusal strings that hold each rule's members back, "
              "per-body addresses folded to `<va>`")
        for row in briefed:
            print()
            print(f"[coverage] {row['rule']}: {row['bodies']} bodies, {row['bytes']} byte, "
                  f"{row['patterns']} pattern(s), mostly {row['main_pattern']} "
                  f"({row['main_bodies']}), buy {row['buy']} bodies / {row['buy_bytes']} byte "
                  f"this week, dec {row['dec']} (max {row['max_dec']}), med "
                  f"{row['med']:.0f} byte")
            shown = row["blockers"][:args.reasons]
            print(f"    {'bodies':>6} {'lines':>6}  refusal")
            for entry in shown:
                print(f"    {entry['bodies']:>6} {entry['lines']:>6}  {entry['text']}")
            tail = row["blockers"][len(shown):]
            if tail:
                print(f"    {sum(entry['bodies'] for entry in tail):>6} "
                      f"{sum(entry['lines'] for entry in tail):>6}  "
                      f"... and {len(tail)} more string(s) (--reasons {len(row['blockers'])} "
                      f"for all)")
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        table = [{"pattern": row["pattern"], "eligible": row["eligible"],
                  "translated": row["translated"], "ready": row["ready"],
                  "blocked": row["blocked"], "bytes": row["bytes"],
                  "top_rule": row["top_rule"], "top_rule_bodies": row["top_rule_bodies"],
                  "byte_rule": row["byte_rule"],
                  "byte_rule_bytes": row["byte_rule_bytes"],
                  "rules": row["rules"]}
                 for row in sorted(rows, key=lambda row: (-row["ready"], row["pattern"]))]
        out.write_text(json.dumps(
            {"pool": census["examined"], "eligible": len(cands), "ready": ready,
             "blocked": blocked, "translated": len(known), "week": args.week,
             "patterns": table, "rules": rules, "rank": backlog,
             "blockers": [{"rule": row["rule"], "bodies": row["bodies"],
                           "buy": row["buy"], "cost": row["cost"], "value": row["value"],
                           "reasons": row["blockers"][:args.reasons]}
                          for row in backlog[:args.limit or COVERAGE_BLOCKER_LIMIT]]},
            indent=1), encoding="utf-8")
        print(f"[coverage] wrote {out}")
    return 0


# ---------------------------------------------------------------------------------------
# census
# ---------------------------------------------------------------------------------------
# `pick` says what is eligible and nothing about what the eligible bodies *are*: the bulk of
# the pool answers `unrecognised`, which is honest and a dead end. A house pattern is written
# once and then `batch` translates every member of it, so the pattern worth adding next is the
# one with the most members -- a count, not an intuition. `census` decodes the same pool
# `pick` uses, runs `recognise` over every body, reports the families that already match, and
# groups the rest by their instruction skeleton with an example body for each.

MEM_TAGS = {"ecx": "c", "ebp": "s", "esp": "s"}
MEM_WIDTHS = {1: "1", 2: "2", 4: "4", 8: "8"}


def skeleton(insns):
    """The body with registers, displacement sizes and widths abstracted to their roles.

    `mov eax,[ecx+0x38]` and `mov eax,[ecx+0x4]` are the same house pattern and must land in
    one bucket; `mov eax,[ecx+0x38]` and `mov eax,[0x40d3a0]` must not, because one takes a
    `self` and the other edits a global. So the base names the role (`c` for ECX, `s` for a
    frame slot, `a` for an absolute address, `m` for any other register) and the width is the
    operand's own size, never the displacement's.
    """
    op_reg, op_mem = 1, 3
    parts = []
    for insn in insns:
        tags = []
        for op in insn.operands:
            if op.type == op_reg:
                tags.append("c" if insn.reg_name(op.reg).lower() == "ecx" else "r")
            elif op.type == op_mem:
                base = insn.reg_name(op.mem.base).lower() if op.mem.base else ""
                index = insn.reg_name(op.mem.index).lower() if op.mem.index else ""
                role = MEM_TAGS.get(base, "m") if base else "a"
                if index:
                    role += "+i"
                tags.append(f"{role}/{MEM_WIDTHS.get(op.size, '?')}")
            else:
                tags.append("i")
        parts.append(f"{insn.mnemonic} {','.join(tags)}".strip())
    return "; ".join(parts)


def census_rows(max_size, min_callers, tiers):
    """{skeleton: [count, example]} for the eligible bodies no house pattern matches."""
    known = cycle.translations()
    image = guest_image()
    rows = cycle.read_csv(cycle.FUNCS_CSV)
    cap = disassembler()
    seen = {"total": 0, "translated": 0, "too-big": 0, "unmapped": 0, "examined": 0}
    families, lost, rejects = {}, {}, {}
    for row in rows:
        va = int(row["addr"], 16)
        size = int(row["size_bytes"])
        seen["total"] += 1
        if va in known:
            seen["translated"] += 1
            continue
        if size > max_size:
            seen["too-big"] += 1
            continue
        try:
            offset = image.va_to_off(va)
        except (ValueError, AssertionError):
            seen["unmapped"] += 1
            continue
        seen["examined"] += 1
        raw = bytes(image.data[offset:offset + size])
        facts = facts_cached(va, raw)
        shape = recognise_cached(va, raw)
        hard = [tag for tag, _why in refusals_of(facts, size, shape, va)]
        if hard:
            for tag in hard:
                rejects[tag] = rejects.get(tag, 0) + 1
            continue
        callers = int(row["caller_sites"] or 0)
        tier = tier_of(facts, size)
        if callers < min_callers or tier == 0 or tier not in tiers:
            continue
        ident = shape["id"] if shape else "-"
        if ident == "unrecognised":
            key = skeleton_cached(va, raw)
            bucket = lost
        else:
            key = ident
            bucket = families
        item = bucket.get(key)
        if item is None:
            insns = list(cap[0].disasm(raw, va))
            bucket[key] = [1, {"va": va, "size": size, "callers": callers, "tier": tier,
                               "name": row["name"], "insns": insns[:6]}]
        else:
            item[0] += 1
    seen["rejects"] = rejects
    return families, lost, seen


def cmd_census(args):
    tiers = {int(item) for item in (args.tier or "1,2,3,4").split(",") if item.strip()}
    families, lost, seen = census_rows(args.max_size, args.min_callers, tiers)
    if not disassembler():
        print("[census] capstone is not installed")
        return 2
    eligible = sum(count for count, _ in families.values()) + sum(c for c, _ in lost.values())
    print(f"[census] {seen['total']} row(s): {seen['translated']} translated, "
          f"{seen['too-big']} above {args.max_size} byte, {seen['unmapped']} unmapped, "
          f"{seen['examined']} examined")
    print(f"[census] {eligible} eligible bodies")
    if seen["rejects"]:
        counts = ", ".join(f"{tag} {count}" for tag, count in
                           sorted(seen["rejects"].items(), key=lambda kv: -kv[1]))
        print(f"[census] refused: {counts}")
    print()
    print("[census] recognised families")
    for ident, (count, sample) in sorted(families.items(), key=lambda kv: -kv[1][0]):
        print(f"  {count:5d}  {ident:22} {sample['va']:#010x}  {sample['size']:3d} byte  "
              f"{sample['callers']:3d} caller(s)")
    print()
    print(f"[census] unrecognised, by skeleton ({len(lost)} distinct, "
          f"{sum(count for count, _ in lost.values())} bodies)")
    for key, (count, sample) in list(sorted(lost.items(), key=lambda kv: -kv[1][0]))[:args.limit]:
        print(f"  {count:5d}  {sample['va']:#010x}  {sample['size']:3d} byte  "
              f"T{sample['tier']}  {sample['callers']:3d} caller(s)  {sample['name']}")
        print(f"         {key}")
        for insn in sample["insns"]:
            print(f"           {insn.address:#010x}  {insn.mnemonic} {insn.op_str}")
    if lost:
        best = max(lost.items(), key=lambda kv: kv[1][0])
        print()
        print(f"[census] largest unrecognised family: {best[1][0]} bodies, "
              f"example {best[1][1]['va']:#010x}")
        print(f"[census] then: python tools/scripts/accel.py shape {best[1][1]['va']:#010x}")
    return 0


def cmd_cache(args):
    """Report (or drop) the shared body pool."""
    path = pool_path()
    coverage_files = sorted((WORK / "cache").glob("coverage-*-v*.json"))
    if args.clear:
        try:
            path.unlink()
        except OSError:
            pass
        print(f"[cache] cleared {path}")
        for old in coverage_files:
            try:
                old.unlink()
            except OSError:
                pass
            print(f"[cache] cleared {old}")
        return 0
    if coverage_files:
        for old in coverage_files:
            try:
                payload = json.loads(old.read_text(encoding="utf-8"))
                entries = payload.get("entries", {}) if isinstance(payload, dict) else {}
            except (OSError, ValueError):
                entries = {}
            print(f"[cache] {old}  ({old.stat().st_size / 1024:.0f} KiB)")
            print(f"[cache] {len(entries)} coverage verdicts")
    if not path.exists():
        print(f"[cache] {path} (absent: the next `batch`/`pick`/`census` builds it)")
        return 0
    pool = load_pool()
    kinds = ("shape", "facts", "skel")
    have = {kind: sum(1 for entry in pool.values() if kind in entry) for kind in kinds}
    matched = sum(1 for entry in pool.values() if entry.get("shape"))
    families = {}
    for entry in pool.values():
        shape = entry.get("shape")
        ident = shape["id"] if shape else "-"
        families[ident] = families.get(ident, 0) + 1
    print(f"[cache] {path}  ({path.stat().st_size / 1024:.0f} KiB)")
    print(f"[cache] {len(pool)} bodies decoded, {matched} matched a house pattern")
    print(f"[cache] stored: " + ", ".join(f"{kind} {have[kind]}" for kind in kinds))
    for ident, count in sorted(families.items(), key=lambda kv: -kv[1]):
        print(f"  {count:5d}  {ident}")
    return 0


# ---------------------------------------------------------------------------------------
# batch
# ---------------------------------------------------------------------------------------
# One shared helper is one family: the same three instructions twice, differing in the global
# they store. Translating them one per commit spends the whole cost -- a Release build, a diff
# run, a mutation run, the documents -- per body, when the stand already knows the family
# (`CompareGlobalStoreArgDword`). `batch` does the mechanical part for every member at once:
# scaffold with the ABI the epilogue bytes show, write the `shape` body, `brief`, `wire`. One
# build, one gate and one EV id then cover the whole set. It refuses rather than names: a shape
# with no derived name, an ABI the bytes do not show, a symbol already taken.

_IMAGE_CACHE = {}


def guest_image():
    """The mapped image, parsed once: `batch` decodes hundreds of bodies in one process."""
    if not _IMAGE_CACHE:
        import xbe as xbe_module

        _IMAGE_CACHE["image"] = xbe_module.Xbe(str(IMAGE))
    return _IMAGE_CACHE["image"]


_POOL = None
_POOL_PATH = None
# The pool caches decoded verdicts, so a change to `recognise`, `skeleton` or `body_facts` must
# not leave the previous answer behind: before v12 that was a hand-bumped integer, and a
# forgotten bump hid the new answer from every `batch`, `pick` and `census` until the image
# changed. `decode_stamp()` keys the file on this module's own bytes instead. The bumps are
# kept as history: v4 added `ecx-forward-1` (EV-0408); v7 widened the return mask to a union
# and let arithmetic immediates into the replayed pool (EV-0411); v8 split the `indirect`
# refusal into `indirect_jmp` (still refused) and `indirect_call` (eligible, needs a planted
# target), which released 3 297 bodies into the pool; v9 split the `teb` refusal by the
# displacement the body reads (`fs:[0]` is the SEH chain head, the five dwords `GuestTebScope`
# installs are deterministic, anything else is unpinned), so a cached `teb` verdict is stale;
# v10 redefined `sse` from "has an `F3`/`F2` prefix" to "has an XMM operand", because capstone
# consumes the mandatory prefix into the opcode and the old test was 0 over the whole image;
# v11 counts `rep_ecx_out` (instances whose `ECX` the body never writes) so the `rep` refusal
# stops asserting an input nobody measured. v12 replaced the integer with `decode_stamp()`: the
# pool is now keyed by a hash of this file, so the list above is history, not procedure.
_POOL_STAMP = None


def decode_stamp():
    """A digest of this module's own source, used to key and version the decoded pool.

    Bumping `POOL_VERSION` by hand was the only thing standing between a change to
    `recognise`, `skeleton` or `body_facts` and `pick` reading verdicts from the previous
    decoder, and a forgotten bump fails silently for the whole life of the cache. Hashing this
    file makes every edit that can change a cached answer change the key, and costs one
    re-decode for an edit that cannot.

    A hash of `body_facts` alone would be *less* safe, not more: one pool entry holds all three
    answers (`shape`, `facts`, `skel`), and `recognise`/`skeleton` read tables defined far below
    any single function, so the stamp has to cover the module.
    """
    global _POOL_STAMP
    if _POOL_STAMP is None:
        _POOL_STAMP = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12]
    return _POOL_STAMP


def pool_path():
    """`assets/logs/accel/cache/pool-<image digest>-<decoder stamp>.json`, one per image."""
    global _POOL_PATH
    if _POOL_PATH is None:
        image = guest_image()
        digest = hashlib.sha256(bytes(image.data)).hexdigest()[:16]
        _POOL_PATH = WORK / "cache" / f"pool-{digest}-{decode_stamp()}.json"
    return _POOL_PATH


def load_pool():
    """`{va: {"shape": ..., "facts": ..., "skel": ...}}`, read once per process.

    Decoding the whole pool is ~16 700 capstone passes (around twelve minutes), and none of
    the answers can change while the image does not, so `batch`, `pick` and `census` share one
    file keyed by the image digest. Every entry is stored even when nothing matched: the hit
    rate is ~9%, so a hits-only cache would keep almost all of the cost. An entry keeps
    whichever keys a command needed, so the file grows as the tools are used rather than the
    first call paying for all three.
    """
    global _POOL
    if _POOL is None:
        try:
            _POOL = json.loads(pool_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _POOL = {}
        atexit.register(save_pool)
    return _POOL


def save_pool():
    if not _POOL:
        return
    path = pool_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text(path, json.dumps(_POOL, sort_keys=True))
        # A stamp change retires ~9 MB of decoded bodies per image; keeping the retired files
        # would let the cache directory grow by one file per edit to this module.
        for stale in path.parent.glob(f"pool-{path.name.split('-')[1]}-*.json"):
            if stale != path:
                try:
                    stale.unlink()
                except OSError:
                    pass
    except OSError:
        pass


def pool_entry(va):
    pool = load_pool()
    key = f"{va:08x}"
    entry = pool.get(key)
    if entry is None:
        entry = pool[key] = {}
    return entry


def recognise_cached(va, raw):
    """`recognise(raw)` memoised by guest VA for the life of the image."""
    entry = pool_entry(va)
    if "shape" not in entry:
        cap = disassembler()
        entry["shape"] = recognise(decodecache.full(va, raw)) if cap else None
    return entry["shape"]


def facts_cached(va, raw):
    """`body_facts(raw)` memoised by guest VA for the life of the image."""
    entry = pool_entry(va)
    if "facts" not in entry:
        entry["facts"] = body_facts(raw, va)
    return entry["facts"]


def skeleton_cached(va, raw):
    """`skeleton(insns)` for one body, memoised next to its shape."""
    entry = pool_entry(va)
    if "skel" not in entry:
        cap = disassembler()
        entry["skel"] = skeleton(decodecache.full(va, raw)) if cap else ""
    return entry["skel"]


def decode_body(va):
    """(shape, raw) for one guest body, or (None, ...) when it is not mapped."""
    row = function_row(va)
    if row is None:
        return None, None
    try:
        image = guest_image()
        offset = image.va_to_off(va)
    except (ValueError, AssertionError):
        return None, None
    raw = bytes(image.data[offset:offset + int(row["size_bytes"])])
    return recognise_cached(va, raw), raw


def batch_name(shape, ns, va=None, taken=None):
    """`RCF_<Ns>_<Shape><operand>` for a family member, or None when it needs a human.

    The operand names the body: an absolute VA for the global families, unique by
    construction; the displacement for `get-dword` (`GetFieldF4`, the spelling the earlier
    field getters already use) and for `lea-self` (`AddressOf2c0`). A displacement is *not*
    unique -- the picked bodies share fewer distinct displacements than there are bodies -- so
    a name an existing translation or an earlier member of the same batch already claims gets
    the body VA's low four digits appended instead of silently colliding.
    """
    ident = shape["id"]
    title = ns[:1].upper() + ns[1:]
    disp = shape.get("disp", 0)
    if ident == "get-dword":
        base = f"RCF_{title}_GetField{disp:02X}"
    elif ident in SUBDWORD_WIDTHS:
        # The width and the extension are both part of the behaviour, so both are in the name:
        # two bodies reading the same byte answer different dwords (`8A` keeps the caller's top
        # bits, `0F B6` clears them), and a name that hid that would make them look identical.
        stamp = {"kByte": "Byte", "kWord": "Word", "kByteZero": "ZxByte",
                 "kWordZero": "ZxWord", "kByteSigned": "SxByte",
                 "kWordSigned": "SxWord"}[SUBDWORD_WIDTHS[ident]]
        base = f"RCF_{title}_Get{stamp}Field{disp:02X}"
    elif ident == "set-dword":
        base = f"RCF_{title}_SetField{disp:02X}"
    elif ident == "set-byte":
        # The byte families carry fewer distinct displacements than bodies, so the immediate is
        # not in the name either: the stand reads it out of the image (EV-0405), and the
        # collision suffix below separates the two bodies that set the same byte two ways.
        base = f"RCF_{title}_SetByteField{disp:02X}"
    elif ident == "lea-self":
        base = f"RCF_{title}_AddressOf{disp:x}"
    elif ident == "return-imm":
        # The constant is the whole body, and the twenty-six picked bodies carry distinct ones.
        base = f"RCF_{title}_Constant{shape['value']:x}"
    elif ident == "return-zero":
        base = f"RCF_{title}_ReturnZero"
    elif ident == "self-return":
        base = f"RCF_{title}_EchoSelf"
    elif "global" in ident:
        width = {"word": "16", "byte": "8"}.get(ident.rsplit("-", 1)[-1], "")
        verb = "Get" if ident.startswith("get-") else "Set"
        base = f"RCF_{title}_{verb}Global{shape['address'] & 0xFFFFFF:06x}{width}"
    elif ident == "ecx-forward-1":
        # A forwarder is named after the target it hands ECX to, which is unique by
        # construction, so the collision suffix below is only a safety net.
        base = f"RCF_{title}_Forward{shape['target'] & 0xFFFFFF:06x}"
    else:
        return None
    taken = taken or set()
    if base not in taken:
        return base
    return None if va is None else f"{base}_{va & 0xFFFF:04x}"


def argless_leaf(va):
    """True when a target's own bytes prove it takes no stack word at all.

    A forwarder inherits the target's epilogue, so a `C3` target is the caller-pops convention
    (EV-0409) and needs `guest_thiscall0`. The epilogue says nothing about *arity*, though:
    `mov eax,[esp+4]; ret` also ends in `C3` and does read a word. So the body is decoded and
    has to be a leaf -- one trailing `ret`, no branch, no push or pop, and no memory operand
    based on ESP or EBP anywhere. Anything else stays hand work, because a wrong arity would
    still pass the stand (both sides called identically) and corrupt the stack in the game.
    """
    cap = disassembler()
    row = function_row(va)
    if not cap or row is None:
        return False
    md, _grp_int, grp_jump, grp_ret, _op_imm, op_mem = cap
    try:
        image = guest_image()
        raw = bytes(image.data[image.va_to_off(va):
                                image.va_to_off(va) + int(row["size_bytes"])]).rstrip(b"\xcc")
    except (ValueError, AssertionError):
        return False
    if not raw or raw[-1] != 0xC3:
        return False
    insns = list(md.disasm(raw, va))
    if not insns or sum(insn.size for insn in insns) != len(raw) or \
            insns[-1].mnemonic != "ret":
        return False
    for insn in insns[:-1]:
        if insn.mnemonic in ("push", "pop") or insn.group(grp_jump) or insn.group(grp_ret):
            return False
    for insn in insns:
        for op in insn.operands:
            if op.type != op_mem:
                continue
            base, index, _disp, _width = _mem(insn, op)
            if base in ("esp", "ebp") or index in ("esp", "ebp"):
                return False
    return True


def forward_signature(shape, name):
    """The **target's** epilogue decides a forwarder's convention, not the thunk's bytes.

    A forwarder has no epilogue of its own -- `jmp` hands the caller's frame to the target --
    so `batch_signature`'s `raw.endswith(b"\\xc3")` reads nothing at all. Two shapes are
    mechanical: a `ret 4` target answers one stack word through the EV-0408 trap, and a bare
    `ret` target takes nothing at all (EV-0409) as long as its own body proves the arity.

    The `abi` is written back onto the shape because the body writer and the stand writer see
    nothing else; a shape without it is the EV-0408 one-stack-word convention.
    """
    row = function_row(shape["target"])
    if row is None:
        return None
    size = int(row["size_bytes"])
    try:
        image = guest_image()
        offset = image.va_to_off(shape["target"])
    except (ValueError, AssertionError):
        return None
    body = bytes(image.data[offset:offset + size]).rstrip(b"\xcc")
    if not body:
        return None
    if body[-3:] == b"\xc2\x04\x00":
        shape["abi"] = "kRet4"
        return "kThiscall1", f"uint32_t __fastcall {name}(uint32_t self_va, uint32_t arg);"
    if body[-1:] == b"\xc3" and argless_leaf(shape["target"]):
        shape["abi"] = "kThiscall0"
        return "kThiscall0", f"uint32_t __fastcall {name}(uint32_t self_va);"
    return None


def batch_signature(shape, name, raw):
    """(Abi, prototype) for a family member, from its own epilogue bytes.

    `scaffold`'s `default_proto` cannot answer here -- it reads `guest_signature`, which needs
    the listing blob, and a batch runs before the blobs exist. Both facts are in the body
    anyway: `ret 4` means the callee pops the argument, a bare `ret` leaves it to the caller.
    `cmd_batch` re-checks the answer against `guest_signature` once the scaffold has written
    the listing, so the two tools still cannot disagree silently.
    """
    ident = shape["id"]
    if ident == "ecx-forward-1":
        return forward_signature(shape, name)
    if raw.count(b"\xc2") == 1 and raw.endswith(b"\xc2\x04\x00"):
        calling, abi, pops = "__stdcall", "kStdcall", 4
    elif raw.endswith(b"\xc3"):
        calling, abi, pops = "__cdecl", "kCdecl", 0
    else:
        return None
    if ident in ("return-imm", "return-zero"):
        # `uint32_t __cdecl f()`: the shape reads neither ECX nor the stack. A `RET <n>` member
        # pops an argument it ignores, so its translation needs a convention this stand does not
        # carry and the batch leaves it to a hand-written comparator.
        if pops:
            return None
        return abi, f"uint32_t __cdecl {name}();"
    if ident == "self-return":
        if pops:
            return None  # `RET 4`: `this` in ECX plus one stack word -- a thiscall1 stand
        return "kThiscall0", f"uint32_t __fastcall {name}(uint32_t self_va);"
    if ident.startswith("set-arg-global-"):
        # `mov <reg>,[ebp+8]; mov [global],<reg>`: one argument. `ret 4` pops it (stdcall); a
        # bare `ret` leaves it to the caller (cdecl, and the shape proves the `[ebp+8]` read).
        if pops not in (0, 4):
            return None
        return abi, f"void {calling} {name}(uint32_t value);"
    if "global" in ident:
        if pops:
            return None
        ret = "uint32_t" if ident.startswith("get-") else "void"
        return abi, f"{ret} __cdecl {name}();"
    # The ECX-only shapes: `__fastcall` is how the patch layer hands ECX to the translation.
    if pops:
        return None
    ret = "uint32_t" if ident not in ("set-dword", "set-word", "set-byte") else "void"
    return "kThiscall0", f"{ret} __fastcall {name}(uint32_t self_va);"


TODO_BLOCK = re.compile(r"// TODO\(translate\):[^\n]*\n// must go through[^\n]*\n"
                        r"// uses;[^\n]*\n")

# A body `shape` emits with a hole in it -- a name the callers have to justify, or an
# immediate that has to be read off the image. Those stay human work, so `batch` refuses them
# instead of pasting a placeholder into a translation. A trailing comment may name a register
# (`mov <reg>,[ebp+8]`), which is why only the code before `//` is tested.
BODY_PLACEHOLDER = re.compile(r"<(the [^<>]+|reg|value)>|\bkImmediate\b|\bTODO\b")


def silence_names(args):
    """`uint32_t self_va, uint32_t x` -> `uint32_t /*self_va*/, uint32_t /*x*/`."""
    out = []
    for part in args.split(","):
        words = part.split()
        if len(words) >= 2 and not words[-1].startswith("/*"):
            words[-1] = f"/*{words[-1]}*/"
        out.append(" ".join(words))
    return ",".join(out)


def write_body(va, proto, body_lines, naked=False, shim=False):
    """Replaces the scaffold's TODO comment with the function definition.

    The definition repeats the convention from the prototype, because MSVC rejects a
    definition whose calling convention differs from the declaration (C2373). A `naked`
    body is bare asm: the lines carry the instructions, and `__asm { }` plus
    `__declspec(naked)` are supplied here so a family member cannot be written half-way.
    """
    info = cycle.translations().get(va)
    if info is None:
        return None, "the scaffold did not register the translation"
    path = Path(info["path"])
    text = path.read_text(encoding="utf-8")
    if not TODO_BLOCK.search(text):
        return None, f"{path.name} has no TODO(translate) block to replace"
    decl = proto.split("(")[0].strip()
    args = proto[len(decl) + 1:].rstrip(";").rstrip(")")
    code = "\n".join(f"    {line}" for line in body_lines)
    if naked and shim:
        # The guest's caller pushed `arg1`, so the body finds it at `[esp+4]`; the stand's caller
        # passes it in EDX. A `__fastcall` prototype with a third parameter is the same frame:
        # ECX is the receiver, EDX the argument, and the third word is pushed as well, exactly
        # where the guest's caller left it. So the body is called through that prototype and the
        # transcription stays verbatim -- including the `ret N` that pops the word again, which
        # the `__fastcall` call site expects the callee to do.
        parts = [part.strip() for part in args.split(",")]
        types = [" ".join(part.split()[:-1]) for part in parts]
        names = [part.split()[-1] for part in parts]
        inner = decl + "_inner"
        definition = (
            f"static __declspec(naked) {inner}({', '.join(types)}, uint32_t) {{\n"
            f"  __asm {{\n{code}\n  }}\n}}\n\n"
            f"{decl}({args}) {{\n"
            f"  return {inner.split()[-1]}({', '.join(names)}, {names[-1]});\n"
            f"}}\n")
    elif naked:
        # A naked body reaches its arguments through the registers the caller set, never through
        # the parameter names, so the names are commented out: an unnamed parameter is not a
        # C4100, and the declaration still documents the convention. The header keeps the names.
        definition = (f"__declspec(naked) {decl}({silence_names(args)}) {{\n"
                      f"  __asm {{\n{code}\n  }}\n}}\n")
    else:
        definition = f"{decl}({args}) {{\n{code}\n}}\n"
    write_text(path, TODO_BLOCK.sub(definition, text, count=1))
    if GUEST_ENTRY_RE.search(code):
        ensure_include(path, "recomp/guest_call.h")
    if INTRINSIC_RE.search(code):
        ensure_system_include(path, "emmintrin.h")
    # A body that calls another namespace's translation needs that namespace's header, and the
    # scaffold writes exactly one (`<ns>.h`). The headers are found from the call text, so a
    # family whose members reach into `crt::` or `node::` does not carry a hand-edited include.
    for ns in sorted({ns for ns in NS_CALL_RE.findall(code) if ns in cycle.NS_HEADER}):
        ensure_include(path, f"recomp/functions/{cycle.NS_HEADER[ns]}")
    return path, decl


INTRINSIC_RE = re.compile(r"\b_mm_[a-z0-9_]+\b")
NS_CALL_RE = re.compile(r"\b([a-z][a-z0-9_]*)::RCF_[A-Za-z0-9_]+")


GUEST_ENTRY_RE = re.compile(r"\bguest_(?:thiscall|cdecl|stdcall)\d?\b|\bGuestCall\b")


def ensure_include(path, header):
    """Adds an `#include` the body turned out to need.

    The scaffold writes a fixed header block, so a body that reaches into a guest calling
    convention has to widen it. The quoted block stays sorted: two members of one family must not
    differ by a reordered include that a reviewer mistakes for a behavioural difference.
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    line = f'#include "{header}"'
    if line in text:
        return False
    lines = text.split("\n")
    quoted = [i for i, item in enumerate(lines) if item.startswith('#include "')]
    if not quoted:
        return False
    lines.insert(quoted[-1] + 1, line)
    first, last = quoted[0], quoted[-1] + 2
    lines[first:last] = sorted(lines[first:last])
    write_text(path, "\n".join(lines))
    return True


def ensure_system_include(path, header):
    """Adds an angle-bracket `#include` the body turned out to need, with the block kept sorted.

    The scaffold writes `#include <cstdint>` and nothing else structural; a body that spells an
    SSE intrinsic has to name `<emmintrin.h>` itself, and two members of one family must not
    differ by an include position (see `ensure_include`).
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    line = f"#include <{header}>"
    if line in text:
        return False
    lines = text.split("\n")
    angled = [i for i, item in enumerate(lines) if item.startswith("#include <")]
    if not angled:
        return False
    lines.insert(angled[-1] + 1, line)
    first, last = angled[0], angled[-1] + 2
    if any(item.startswith('#include "') for item in lines[first:last]):
        last = angled[-1] + 1
    lines[first:last] = sorted(lines[first:last])
    write_text(path, "\n".join(lines))
    return True


def batch_candidates(max_size, min_callers, shapes):
    """The untranslated bodies worth decoding: small enough, and in one of `shapes`.

    A batch takes a family, so it does not need `pick_rows`' decode of the whole pool. A family
    whose bodies all open with `push ebp; mov ebp,esp` can be pre-filtered by a three-byte
    compare; the shape recogniser then decides, exactly as it does for a single body.
    """
    known = cycle.translations()
    image = guest_image()
    index = _index()
    framed = bool(shapes) and shapes <= FRAMED_SHAPES
    scanned = 0
    out = []
    for va in sorted(index):
        if va in known:
            continue
        row = index[va]
        size = int(row["size_bytes"])
        callers = int(row["caller_sites"] or 0)
        if size > max_size or callers < min_callers:
            continue
        try:
            offset = image.va_to_off(va)
        except (ValueError, AssertionError):
            continue
        if framed and bytes(image.data[offset:offset + 3]) != b"\x55\x8b\xec":
            continue
        scanned += 1
        shape, raw = decode_body(va)
        if shape and shape["id"] in shapes and translatable(va, size):
            out.append({"va": va, "size": size, "callers": callers, "shape": shape,
                        "raw": raw})
    return out, scanned


def translatable(va, size):
    """Whether a body can be a translation at all, whatever the patch layer can do with it.

    A body of five bytes or more always can. A shorter one can when the cartridge padded it
    with `CC`: a 4-byte `mov al,[ecx+0x48]; ret` inside a 16-byte slot is a member of the same
    generated table as its 7-byte siblings, and it is translated and verified by the stand
    alone -- `patchable_count()` still calls it too short for a `jmp rel32`, exactly as it did
    for `0x0007c260` (EV-0251).

    A short body with **no** padding is a different thing: `0x003C2CDB` is `8A 41 02 C3`
    followed by the next function's own instructions, so it sits *inside* another body. It is
    not a table member, it cannot be patched, and no comparator can be fitted to a caller that
    never enters it there -- `batch` used to place it anyway (EV-0406) and the member had to be
    retired by hand.
    """
    return size >= 5 or body_slot(va, size) is not None


def body_slot(va, size):
    """The aligned slot a body occupies, when the cartridge pads it with `CC`.

    `set-global-dword` bodies are packed as `C7 05 <addr32> <imm32> C3 CC CC CC CC CC`: 11
    bytes of code inside a 16-byte slot. The padding is evidence of a generated table rather
    than a hand-written function, so the batch table names it instead of leaving it implicit.
    """
    if size >= 16:
        return None
    try:
        image = guest_image()
        offset = image.va_to_off(va)
    except (ValueError, AssertionError):
        return None
    tail = bytes(image.data[offset + size:offset + size + (16 - size)])
    if tail and all(byte == 0xCC for byte in tail):
        return 16
    return None


def cmd_batch(args):
    shapes = set(FIELD_HELPERS)
    if args.pattern:
        wanted = {item.strip() for item in args.pattern.split(",") if item.strip()}
        # An id that no stand helper knows is silently unreachable, and a family that looked
        # empty for that reason is indistinguishable from one that is actually exhausted.
        unknown = sorted(wanted - set(FIELD_HELPERS))
        if unknown:
            print(f"[batch] --pattern names {', '.join(unknown)}, which no shared stand covers"
                  f" (known: {', '.join(sorted(FIELD_HELPERS))})")
        shapes &= wanted
    if not shapes:
        print(f"[batch] no known shape matches --pattern {args.pattern!r}")
        return 2
    picked, scanned = batch_candidates(args.max_size, args.min_callers, shapes)
    print(f"[batch] {scanned} bodies decoded, {len(picked)} in {', '.join(sorted(shapes))}")

    taken = {info["name"] for info in cycle.translations().values()}
    planned = set()
    plans, refused = [], []
    for item in picked:
        if len(plans) >= args.limit:
            break
        shape, raw = item["shape"], item["raw"]
        name = batch_name(shape, args.ns, item["va"], taken | planned)
        if name is None:
            refused.append((item["va"], f"no derived name for {shape['id']}"))
            continue
        if name in taken:
            refused.append((item["va"], f"{name} is already used by a translation"))
            continue
        if name in planned:
            refused.append((item["va"], f"{name} is claimed twice in this batch"))
            continue
        signature = batch_signature(shape, name, raw)
        if signature is None:
            refused.append((item["va"], "the epilogue does not back this shape's ABI"))
            continue
        body = shape_body(shape, name, item["va"], signature[0])
        # `shape_body` returns the code first, then prose separated by a blank line; only the
        # code goes into the file, and a hole in it means the body is still human work.
        code = []
        for line in body or []:
            if not line.strip():
                break
            code.append(line)
        if not code or any(BODY_PLACEHOLDER.search(line.split("//", 1)[0]) for line in code):
            refused.append((item["va"], f"{shape['id']} is not mechanical yet"))
            continue
        plans.append({"va": item["va"], "name": name, "abi": signature[0],
                      "proto": signature[1], "arg": "value" in signature[1],
                      "shape": shape["id"], "size": item["size"],
                      "callers": item["callers"], "code": code,
                      "naked": shape["id"] in SUBDWORD_WIDTHS})
        planned.add(name)

    for va, why in refused:
        print(f"[batch] skip {va:#010x}: {why}")
    if not plans:
        print("[batch] nothing mechanical left in this family")
        return 1

    print(f"  {'va':10}  {'size':>4}  {'slot':>4}  {'callers':>7}  {'abi':9}  "
          f"{'shape':20}  name")
    for plan in plans:
        slot = body_slot(plan["va"], plan["size"])
        print(f"  {plan['va']:#010x}  {plan['size']:4d}  {slot or '-':>4}  "
              f"{plan['callers']:7d}  {plan['abi']:9}  {plan['shape']:20}  {plan['name']}")
    if args.dry_run:
        print(f"[batch] dry run: {len(plans)} body/bodies would be scaffolded under "
              f"--ns {args.ns} --ev {args.ev}")
        return 0

    # `cycle.py scaffold` fetches the listing one VA at a time, and every `decomp.py fetch`
    # starts Kuna afresh, so a twenty-body crop would pay startup twenty times. `fetch`
    # accepts a list of addresses, so the whole crop is fetched in one run first and the
    # scaffold finds its blob on disk.
    missing = [plan["va"] for plan in plans if not cycle.listing_ready(plan["va"])]
    if missing:
        print(f"[batch] one Kuna run for {len(missing)} listing(s), "
              f"{len(plans) - len(missing)} already cached")
        fetch = run_tool("decomp.py", "fetch", *[f"{va:#010x}" for va in missing])
        if fetch.returncode != 0:
            print(f"[batch] prefetch failed; the per-body loop will retry one at a time:\n"
                  f"{fetch.stdout}{fetch.stderr}")

    done, failed = [], []
    for plan in plans:
        va = plan["va"]
        spent = {}
        clock = time.monotonic()
        proc = run_tool("cycle.py", "scaffold", f"{va:#010x}", "--name", plan["name"],
                        "--ns", args.ns, "--ev", args.ev, "--abi", plan["abi"],
                        "--proto", plan["proto"])
        spent["scaffold"] = time.monotonic() - clock
        if proc.returncode != 0:
            print(f"[batch] scaffold {va:#010x} failed:\n{proc.stdout}{proc.stderr}")
            failed.append((va, "scaffold"))
            continue
        # The scaffold wrote the listing, so `guest_signature` can now confirm -- or refuse --
        # the ABI the epilogue bytes gave us. A disagreement is a refusal, not a warning.
        clock = time.monotonic()
        derived = cycle.guest_signature(va)
        spent["abi"] = time.monotonic() - clock
        want = 1 if plan["arg"] else 0
        if derived is None or derived[2] != want:
            print(f"[batch] {va:#010x}: the listing disagrees with the epilogue ({derived}); "
                  f"the scaffold stays and the body does not")
            failed.append((va, "abi"))
            continue
        path, decl = write_body(va, plan["proto"], plan["code"], naked=plan["naked"])
        if path is None:
            print(f"[batch] body {va:#010x} failed: {decl}")
            failed.append((va, "body"))
            continue
        print(f"[batch] body {va:#010x}: {path.name} -> {decl}")
        clock = time.monotonic()
        brief = run_tool("accel.py", "brief", f"{va:#010x}", "--name", plan["name"])
        spent["brief"] = time.monotonic() - clock
        if brief.returncode != 0:
            print(f"[batch] brief {va:#010x} failed:\n{brief.stdout}{brief.stderr}")
            failed.append((va, "brief"))
            continue
        clock = time.monotonic()
        wired = run_tool("accel.py", "wire", f"{va:#010x}")
        spent["wire"] = time.monotonic() - clock
        if wired.returncode != 0:
            print(f"[batch] wire {va:#010x} refused (the stand is placed by hand):\n"
                  f"{wired.stdout}{wired.stderr}")
            failed.append((va, "wire"))
            continue
        done.append(plan)
        # A crop is mostly subprocesses, and which one dominates decides where the next
        # accelerator belongs: print the split instead of the traceback of a long silence.
        print(f"[batch] {va:#010x} {plan['name']}: scaffold, body, brief, wire "
              f"({', '.join(f'{step} {sec:.1f}s' for step, sec in spent.items())})")

    if not done:
        print("[batch] nothing placed; fix the refusals above and re-run")
        return 1
    out_dir = WORK / f"batch-{args.ev.lower().replace('-', '')}"
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = ["| guest VA | size | callers | Abi | pattern | translation |",
            "|---|---|---|---|---|---|"]
    table = out_dir / "table.md"
    if table.exists():
        # One EV may be filled by several runs: keep the rows an earlier run placed.
        rows += [line for line in table.read_text(encoding="utf-8").splitlines()
                 if line.startswith("| `")]
    placed = {f"`{plan['va']:#010x}`" for plan in done}
    rows = rows[:2] + [line for line in rows[2:] if line.split("|")[1].strip() not in placed]
    for plan in done:
        rows.append(f"| `{plan['va']:#010x}` | {plan['size']} | {plan['callers']} | "
                    f"`Abi::{plan['abi']}` | `{plan['shape']}` | `{plan['name']}` |")
    write_text(table, "\n".join(rows) + "\n")
    print(f"[batch] {len(done)} placed, {len(failed)} failed; table in {table}")
    left = len(picked) - len(done) - len(refused)
    if left > 0:
        rounds = -(-left // max(1, args.limit))
        print(f"[batch] {left} body/bodies still open in {', '.join(sorted(shapes))}"
              f" - {rounds} more batch(es) at --limit {args.limit}")
    print("[batch] next: Release build, then `recomp.py diff`, then one EV section in "
          "EVIDENCE.md for the whole batch, then `cycle.py gate`")
    return 0 if not failed else 1


# ---------------------------------------------------------------------------------------
# forward
# ---------------------------------------------------------------------------------------
# A forwarder thunk is `<ECX transform>; jmp <direct target>`, and EV-0408's stand reads the
# whole family out of one table: `CompareEcxForward1` intercepts the hand-off, the totals size
# themselves and the patch-layer probes are derived from the same rows. So a member costs three
# mechanical edits -- the scaffold, the one-line body and one row -- and the table is where a
# crop of thunks is actually placed. `forward` does all three for a batch, then builds and
# diffs once instead of once per member.

FORWARD_FAMILY = "kCompareEcxForward1Family"
FORWARD_TABLE = "static const EcxForward1Member kCompareEcxForward1Family[] = {"
FORWARD_MAX_DISP = 0x5C0   # the comparator's block; see CompareEcxForward1


def forward_row(member):
    """The three-line table row for one member, in the shape the family already uses."""
    name = member["name"]
    # The ABI is the target's epilogue: `kRet` (EV-0409) is spelled out, and `kRet4` rides on
    # the struct's default so the EV-0408 rows keep their three-line shape.
    abi = ", ForwardAbi::kRet" if member.get("abi") == "kThiscall0" else ""
    return (f"    {{{member['va']:#010x}u, reinterpret_cast<uintptr_t>(&rc::{member['ns']}::"
            f"{name}),\n"
            f"     \"{name[4:].lower()}\", \"{name}\", {member['target']:#010x}u, "
            f"ForwardKind::{member['kind']},\n"
            f"     {member['first']:#x}u, {member['second']:#x}u{abi}}},")


def append_forward_row(text, row):
    """Inserts one member row just before the forwarder table's closing brace."""
    start = text.index(FORWARD_TABLE)
    close = text.index("\n};", start)
    return text[:close + 1] + row + "\n" + text[close + 1:]


def drop_forward_row(text, name):
    """Removes the row whose `symbol` is `name`, together with its continuations."""
    marker = f'\"{name}\"'
    start = text.index(FORWARD_TABLE)
    close = text.index("\n};", start)
    at = text.index(marker, start)
    row_open = text.rindex("\n    {", start, at) + 1
    row_close = text.index("},\n", at) + 3
    assert row_open < at < row_close <= close
    return text[:row_open] + text[row_close:]


def forward_candidates(args):
    """The untranslated forwarder thunks whose target convention this stand can carry."""
    known = cycle.translations()
    wired = cycle.stand_groups()
    index = _index()
    out, refused = [], []
    for va in sorted(index):
        if va in known or va in wired:
            continue
        row = index[va]
        size = int(row["size_bytes"])
        callers = int(row["caller_sites"] or 0)
        if size > args.max_size or callers < args.min_callers:
            continue
        shape, raw = decode_body(va)
        if not shape or shape["id"] != "ecx-forward-1":
            continue
        first, second = shape["first"], shape["second"]
        if shape["kind"] == "kLoadTwice" and (first > FORWARD_MAX_DISP or
                                              second > FORWARD_MAX_DISP):
            refused.append((va, "block",
                            f"the chain leaves the comparator's block (first {first:#x})"))
            continue
        if shape["kind"] in ("kLoadEcx",) and first > FORWARD_MAX_DISP:
            refused.append((va, "block",
                            f"the load leaves the comparator's block ({first:#x})"))
            continue
        out.append({"va": va, "size": size, "callers": callers, "shape": shape, "raw": raw})
    return out, refused


def forward_plan(args, item, taken):
    """One member's name, ABI, prototype and body, or the reason it stays human work."""
    shape = item["shape"]
    name = batch_name(shape, args.ns, item["va"], taken)
    if name is None:
        return None, "name", "no derived name"
    if name in taken:
        return None, "used", f"{name} is already used by a translation"
    signature = forward_signature(shape, name)
    if signature is None:
        target = shape["target"]
        return None, "target", (f"the target {target:#010x} is not in functions_sp.csv or does "
                                f"not end in `ret 4`; another trap has to be written first")
    code = shape_body(shape, name, item["va"], signature[0])
    if not code or any(BODY_PLACEHOLDER.search(line.split("//", 1)[0]) for line in code):
        return None, "body", f"{shape['kind']} is not mechanical yet"
    return {"va": item["va"], "name": name, "abi": signature[0], "proto": signature[1],
            "kind": shape["kind"], "target": shape["target"],
            "first": shape["first"], "second": shape["second"], "ns": args.ns,
            "size": item["size"], "callers": item["callers"], "code": code}, None, None


def cmd_forward(args):
    picked, refused = forward_candidates(args)
    taken = {info["name"] for info in cycle.translations().values()}
    planned = set()
    plans, skipped = [], []
    # Plan every candidate, not only the first `--limit`: a headline counted before the
    # per-member filters said 138 when 0 of them could be placed, and the reader had to read
    # the skip lines to find out. The name registry is grown in the same order either way, so
    # the first `--limit` plans are what the old loop produced.
    for item in picked:
        plan, tag, why = forward_plan(args, item, taken | planned)
        if plan is None:
            skipped.append((item["va"], tag, why))
            continue
        plans.append(plan)
        planned.add(plan["name"])
    placeable = plans[:args.limit]
    held = len(plans) - len(placeable)
    print(f"[forward] {len(picked) + len(refused)} untranslated {args.ev} thunk(s) examined, "
          f"{len(picked)} the stand can carry, {len(plans)} placeable"
          + (f", {held} held back by --limit {args.limit}" if held else ""))
    for va, _tag, why in refused + skipped:
        print(f"[forward] skip {va:#010x}: {why}")
    tally = {}
    for _va, tag, _why in refused + skipped:
        tally[tag] = tally.get(tag, 0) + 1
    if tally:
        print("[forward] skipped: " + ", ".join(f"{tag} {count}" for tag, count
                                                in sorted(tally.items(), key=lambda kv: -kv[1])))
    if not placeable:
        print("[forward] nothing mechanical left in this family")
        return 1
    plans = placeable
    print(f"  {'va':10}  {'size':>4}  {'callers':>7}  {'target':10}  {'kind':12}  name")
    for plan in plans:
        print(f"  {plan['va']:#010x}  {plan['size']:4d}  {plan['callers']:7d}  "
              f"{plan['target']:#010x}  {plan['kind']:12}  {plan['name']}")
    if args.dry_run:
        print(f"[forward] dry run: {len(plans)} member(s) would be scaffolded under "
              f"--ns {args.ns} --ev {args.ev} and appended to {FORWARD_FAMILY}")
        return 0

    missing = [plan["va"] for plan in plans if not cycle.listing_ready(plan["va"])]
    if missing:
        print(f"[forward] one Kuna run for {len(missing)} listing(s)")
        fetch = run_tool("decomp.py", "fetch", *[f"{va:#010x}" for va in missing])
        if fetch.returncode != 0:
            print(f"[forward] prefetch failed; the scaffolds will retry one at a time:\n"
                  f"{fetch.stdout}{fetch.stderr}")

    placed, failed = [], []
    for plan in plans:
        proc = run_tool("cycle.py", "scaffold", f"{plan['va']:#010x}", "--name", plan["name"],
                        "--ns", args.ns, "--ev", args.ev, "--abi", plan["abi"],
                        "--proto", plan["proto"])
        if proc.returncode != 0:
            print(f"[forward] scaffold {plan['va']:#010x} failed:\n{proc.stdout}{proc.stderr}")
            failed.append((plan["va"], "scaffold"))
            continue
        path, decl = write_body(plan["va"], plan["proto"], plan["code"])
        if path is None:
            print(f"[forward] body {plan['va']:#010x} failed: {decl}")
            failed.append((plan["va"], "body"))
            continue
        print(f"[forward] body {plan['va']:#010x}: {path.name} -> {decl}")
        placed.append(plan)

    if not placed:
        print("[forward] nothing placed; fix the refusals above and re-run")
        return 1

    # One edit of the table, one build, one diff: the members share the comparator, so a
    # failure belongs to whichever row the mismatch lines name.
    text = read_text(DIFF_CPP)
    for row in [forward_row(plan) for plan in placed]:
        text = append_forward_row(text, row)
    write_text(DIFF_CPP, text)

    survivors = list(placed)
    for attempt in range(3):
        if not cycle.build():
            print("[forward] the build failed; the family rows stay and the bodies are the "
                  "suspects -- `cycle.py mutate` will name them one at a time")
            return 1
        diff = run_tool("recomp.py", "diff", timeout=900)
        if diff.returncode == 0:
            break
        culprits = sorted({line.split()[1] for line in diff.stdout.splitlines()
                           if line.strip().startswith("MISMATCH ") and len(line.split()) > 3})
        named = {plan["name"]: plan for plan in survivors}
        culprits = [name for name in culprits if name in named]
        if not culprits or attempt == 2:
            print(f"[forward] recomp.py diff failed and the mismatch lines name "
                  f"{', '.join(culprits) if culprits else 'nothing'}:\n"
                  f"{diff.stdout[-4000:]}")
            return 1
        text = read_text(DIFF_CPP)
        for name in culprits:
            text = drop_forward_row(text, name)
        write_text(DIFF_CPP, text)
        print(f"[forward] dropped {len(culprits)} row(s) the diff named: "
              f"{', '.join(culprits)}")
        failed += [(named[name]["va"], "diff") for name in culprits]
        survivors = [plan for plan in survivors if plan["name"] not in culprits]
        if not survivors:
            print("[forward] no member survived the diff")
            return 1

    for plan in survivors:
        print(f"[forward] placed {plan['va']:#010x} {plan['name']} "
              f"({plan['kind']}, target {plan['target']:#010x})")
    print(f"[forward] {len(survivors)} placed, {len(failed)} failed; next: one EV section for "
          f"the crop, then `accel.py sweep --ev {args.ev} --batch`")
    return 0 if not failed else 1


# ---------------------------------------------------------------------------------------
# book
# ---------------------------------------------------------------------------------------
# `cycle.py sync --write` measures and rewrites the four documents it owns (EVIDENCE count,
# progress.json, the rendered docs) and validates the README figures -- but it does not
# rewrite the README. That gap plus the two prose blocks (the EVIDENCE section and the TODO
# entry) is what the `docs` stage of the gate rejects, and it is pure mechanics.

SYNC_ROWS = (
    ("functions", re.compile(r"^functions\s+(\d+)", re.M)),
    ("cases", re.compile(r"^diff cases\s+(\d+)\s+mismatches\s+(\d+)", re.M)),
    ("patch", re.compile(r"^patch layer\s+(\d+)/(\d+)", re.M)),
    ("evidence", re.compile(r"^evidence\s+(\d+)\s+unique ids, last (EV-\d{4})", re.M)),
)

# (label, pattern that matches one whole figure, replacement template). Every pattern must
# match exactly once in README.md, or `book` refuses instead of guessing which number.
FIGURE_ROWS = (
    ("front-end", r"\d+ guest functions are recompiled to C\+\+",
     "{functions} guest functions are recompiled to C++"),
    ("summary-functions", r"\| \d+ functions are byte-identical",
     "| {functions} functions are byte-identical"),
    ("summary-cases", r"runs [\d ]+ cases against the original bytes",
     "runs {cases} cases against the original bytes"),
    ("summary-patch", r"The patch layer installs \d+/\d+ patchable functions",
     "The patch layer installs {installed}/{patchable} patchable functions"),
    ("check-row", r"\| `recomp_check` \| \d+/\d+ \|",
     "| `recomp_check` | {functions}/{functions} |"),
    ("diff-row", r"\| `recomp_diff` \| PASS \| [\d ]+ differential cases, 0 mismatches; "
                 r"the patch layer installs \d+/\d+ and restores the image",
     "| `recomp_diff` | PASS | {cases} differential cases, 0 mismatches; the patch layer "
     "installs {installed}/{patchable} and restores the image"),
)


# ---------------------------------------------------------------------------------------
# shape
# ---------------------------------------------------------------------------------------
# Per function the two slow steps are the body line and the fixture that proves it, and both
# are decided by the body's own bytes: `mov eax,[ecx+0x38]` answers the dword at +0x38, so
# the stand has to plant a dword there and compare the whole block afterwards. `shape` decodes
# the body, names the house pattern and emits the body, the fixture recipe and the mutations.
# It never invents meaning: an unrecognised body prints its instructions and says so, and a
# recognised one still has to be confirmed against the callers before it is translated.

BYTE_READS = {"movsx": True, "movzx": False}


def _ops(insn):
    return insn.operands


def _x86_op_kinds():
    """(register, memory) operand types. capstone's `op.reg` is a raw union field, so reading it
    without checking the type yields a bogus register id (`push -1`) and `reg_name` returns None."""
    from capstone.x86 import X86_OP_MEM, X86_OP_REG
    return X86_OP_REG, X86_OP_MEM


def _reg_name(insn, op):
    op_reg, _ = _x86_op_kinds()
    return (insn.reg_name(op.reg) or "").lower() if op.type == op_reg else ""


def _mem(insn, op):
    """(base, index, disp, width) of a memory operand."""
    _, op_mem = _x86_op_kinds()
    if op.type != op_mem:
        return "", "", 0, 0
    return (insn.reg_name(op.mem.base).lower() if op.mem.base else "",
            insn.reg_name(op.mem.index).lower() if op.mem.index else "",
            op.mem.disp, op.size)


def recognise_forward(insns):
    """`<ECX transform>; jmp <direct target>`: the ECX-forwarder thunks (EV-0408).

    The body has no epilogue of its own -- it hands control to the target -- so this is checked
    before `recognise`'s `ret` gate. The frame pair around the transform is noise (`push ebp;
    mov ebp,esp; ...; pop ebp; jmp T`), and what the transform does to ECX is the whole
    behaviour: nothing (`kTailJump`), `add ecx,K` (`kAddEcx`), `mov ecx,[ecx+D]` (`kLoadEcx`)
    or two of those (`kLoadTwice`). `first`/`second` are the displacement as the comparator
    computes it -- `self + first` in 32-bit arithmetic -- so a negative displacement stays a
    wrapped word here rather than a signed number the other side spells differently.
    """
    op_imm, op_reg, op_mem = 2, 1, 3
    core = list(insns)
    if len(core) >= 3 and core[-1].mnemonic == "jmp" and core[-2].mnemonic == "pop" and \
            len(_ops(core[-2])) == 1 and _reg_name(core[-2], _ops(core[-2])[0]) == "ebp":
        core = core[:-2] + core[-1:]
    if not core or core[-1].mnemonic != "jmp":
        return None
    ops = _ops(core[-1])
    if len(ops) != 1 or ops[0].type != op_imm:
        return None
    target = ops[0].imm
    steps = core[:-1]
    if len(steps) >= 2 and steps[0].mnemonic == "push" and steps[1].mnemonic == "mov":
        push, frame = _ops(steps[0]), _ops(steps[1])
        if len(push) == 1 and _reg_name(steps[0], push[0]) == "ebp" and len(frame) == 2 and \
                _reg_name(steps[1], frame[0]) == "ebp" and \
                _reg_name(steps[1], frame[1]) == "esp":
            steps = steps[2:]
    kind, first, second = "kTailJump", 0, 0
    if steps:
        if len(steps) == 1 and steps[0].mnemonic == "add":
            dst, src = _ops(steps[0])
            if _reg_name(steps[0], dst) != "ecx" or src.type != op_imm:
                return None
            kind, first = "kAddEcx", src.imm
        elif 1 <= len(steps) <= 2 and all(step.mnemonic == "mov" for step in steps):
            disps = []
            for step in steps:
                dst, src = _ops(step)
                if len(_ops(step)) != 2 or _reg_name(step, dst) != "ecx" or \
                        src.type != op_mem:
                    return None
                base, index, disp, width = _mem(step, src)
                if base != "ecx" or index or width != 4:
                    return None
                disps.append(disp & 0xFFFFFFFF)
            kind = "kLoadEcx" if len(disps) == 1 else "kLoadTwice"
            first = disps[0]
            second = disps[1] if len(disps) > 1 else 0
        else:
            return None
    return {"id": "ecx-forward-1", "target": target, "kind": kind, "first": first,
            "second": second,
            "summary": f"{kind} then the tail-jump to {target:#010x}: the body's whole effect "
                       f"is the ECX it hands the target"}


def recognise(insns):
    """Map a decoded body onto one house pattern, or say that nothing matched."""
    if not insns:
        return None
    op_imm = disassembler()[4] if disassembler() else 2
    op_reg, op_mem = 1, 3
    forward = recognise_forward(insns)
    if forward:
        return forward
    if not insns[-1].mnemonic.startswith("ret"):
        return None
    # `RET 4` pops its argument, a bare `RET` leaves it to the caller: the trivial-return bodies
    # below hand the count on, because it decides whether their stand can be shared.
    ret_pops = 0
    if insns[-1].op_str:
        ret_text = insns[-1].op_str.strip()
        try:
            ret_pops = int(ret_text[2:], 16) if ret_text.startswith("0x") else int(ret_text)
        except ValueError:
            ret_pops = 0
    core = insns[:-1]
    if not core:
        return {"id": "bare-ret", "summary": "an empty body: `ret` and nothing else"}
    first = core[0]
    ops = _ops(first)
    self_reg = "ecx"
    mnem = first.mnemonic
    if len(core) == 1 and mnem in ("mov", "movsx", "movzx") and len(ops) == 2:
        dst, src = ops
        if src.type == op_mem and dst.type == op_reg:
            base, index, disp, width = _mem(first, src)
            if base == self_reg and not index:
                if mnem == "mov" and width in (1, 2, 4):
                    kind = {4: "dword", 2: "word", 1: "byte"}[width]
                    return {"id": f"get-{kind}", "disp": disp, "size": width,
                            "summary": f"the {kind} at self+{disp:#x}, read only"}
                if mnem in BYTE_READS and width in (1, 2):
                    kind = {1: "byte", 2: "word"}[width]
                    sign = "signed" if BYTE_READS[mnem] else "unsigned"
                    return {"id": f"get-{kind}-{sign}", "disp": disp, "size": width,
                            "summary": f"the {sign} {kind} at self+{disp:#x} widened into EAX"}
            if not base and not index and mnem == "mov" and width in (1, 2, 4) and \
                    _reg_name(first, dst) == "eax":
                kind = {4: "dword", 2: "word", 1: "byte"}[width]
                return {"id": f"get-global-{kind}", "address": disp, "size": width,
                        "summary": f"the {kind} at the fixed address {disp:#010x}, read only"}
        if dst.type == op_mem and src.type == op_imm and mnem == "mov":
            base, index, disp, width = _mem(first, dst)
            if not base and not index and width in (1, 2, 4):
                kind = {4: "dword", 2: "word", 1: "byte"}[width]
                return {"id": f"set-global-{kind}", "address": disp, "size": width,
                        "value": src.imm,
                        "summary": f"one store of the immediate {src.imm:#x} to the {kind} at "
                                   f"the fixed address {disp:#010x}"}
            if base == self_reg and not index and width in (1, 2, 4):
                kind = {4: "dword", 2: "word", 1: "byte"}[width]
                return {"id": f"set-{kind}", "disp": disp, "size": width,
                        "value": src.imm,
                        "summary": f"one store of the immediate {src.imm:#x} to the {kind} "
                                   f"at self+{disp:#x}"}
        if dst.type == op_mem and src.type == op_reg and mnem == "mov":
            base, index, disp, width = _mem(first, dst)
            if base == self_reg and not index:
                return {"id": "store-field", "disp": disp, "size": width,
                        "summary": f"one store to self+{disp:#x} from "
                                   f"{_reg_name(first, src)}"}
        if dst.type == op_reg and src.type == op_reg and mnem == "mov":
            if _reg_name(first, dst) == "eax" and _reg_name(first, src) == self_reg:
                return {"id": "self-return", "pops": ret_pops,
                        "summary": "returns `this` untouched"}
        if dst.type == op_reg and src.type == op_imm and mnem == "mov" and \
                _reg_name(first, dst) == "eax":
            return {"id": "return-imm", "value": src.imm, "pops": ret_pops,
                    "summary": f"returns the constant {src.imm:#x}: the answer is the image's "
                               f"own immediate, not a computed value"}
    if len(core) == 1 and mnem == "lea" and len(ops) == 2 and ops[0].type == op_reg and \
            ops[1].type == op_mem and _reg_name(first, ops[0]) == "eax":
        base, index, disp, width = _mem(first, ops[1])
        if base == self_reg and not index:
            return {"id": "lea-self", "disp": disp,
                    "summary": f"the address self+{disp:#x}, not the dword stored there"}
        if not base and not index:
            return {"id": "lea-global", "address": disp,
                    "summary": f"the fixed address {disp:#010x} as a constant"}
    # `mov eax,ecx` followed by one store: the object is echoed back *and* one field is set, so
    # the two instructions cannot be split into `self-return` + `set-*` (39 bodies).
    if len(core) == 2 and core[0].mnemonic == "mov" and core[1].mnemonic == "mov" and \
            len(_ops(core[0])) == 2 and _ops(core[0])[0].type == op_reg and \
            _ops(core[0])[1].type == op_reg and \
            _reg_name(core[0], _ops(core[0])[0]) == "eax" and \
            _reg_name(core[0], _ops(core[0])[1]) == self_reg:
        dst, src = _ops(core[1])
        if dst.type == op_mem and src.type == op_imm:
            base, index, disp, width = _mem(core[1], dst)
            if width in (1, 2, 4) and not index:
                kind = {4: "dword", 2: "word", 1: "byte"}[width]
                where = (f"self+{disp:#x}" if base == self_reg
                         else f"{disp:#010x}" if not base else None)
                if where:
                    return {"id": f"set-{kind}-this", "disp": disp, "size": width,
                            "value": src.imm, "global": not base,
                            "summary": f"stores {src.imm:#x} to the {kind} at {where} and "
                                       f"returns `this`"}
    # `push ebp / mov ebp,esp / mov r,[ebp+8] / mov [abs],r / pop ebp`: one stack argument
    # stored into a fixed global (145 bodies in the image). The register pair decides the width.
    if len(core) == 5 and core[0].mnemonic == "push" and core[1].mnemonic == "mov" and \
            core[2].mnemonic == "mov" and core[3].mnemonic == "mov" and \
            core[4].mnemonic == "pop":
        push, frame, load, store, drop = (_ops(item) for item in core)
        if len(push) == 1 and len(frame) == 2 and len(load) == 2 and len(store) == 2 and \
                len(drop) == 1 and push[0].type == op_reg and drop[0].type == op_reg and \
                _reg_name(core[0], push[0]) == "ebp" and \
                _reg_name(core[4], drop[0]) == "ebp" and \
                _reg_name(core[1], frame[0]) == "ebp" and \
                _reg_name(core[1], frame[1]) == "esp" and \
                load[0].type == op_reg and load[1].type == op_mem and \
                store[0].type == op_mem and store[1].type == op_reg:
            lbase, lindex, ldisp, lwidth = _mem(core[2], load[1])
            sbase, sindex, sdisp, swidth = _mem(core[3], store[0])
            same = _reg_name(core[2], load[0]) == _reg_name(core[3], store[1])
            if lbase == "ebp" and not lindex and ldisp == 8 and same and lwidth == swidth \
                    and swidth in (1, 2, 4) and not sbase and not sindex:
                kind = {4: "dword", 2: "word", 1: "byte"}[swidth]
                return {"id": f"set-arg-global-{kind}", "address": sdisp, "size": swidth,
                        "summary": f"one stack argument ([ebp+8], popped by the caller) "
                                   f"stored into the {kind} at the fixed address "
                                   f"{sdisp:#010x}"}
    if len(core) == 1 and mnem == "xor" and len(ops) == 2 and ops[0].type == op_reg and \
            ops[1].type == op_reg and _reg_name(first, ops[0]) == _reg_name(first, ops[1]) and \
            _reg_name(first, ops[0]) == "eax":
        # The register has to be EAX itself: `XOR AL,AL` (`32 C0`) zeroes one byte and leaves the
        # upper three of EAX to the caller, and `XOR ECX,ECX` answers nothing at all.
        return {"id": "return-zero", "pops": ret_pops,
                "summary": "clears EAX and returns 0"}
    # Last, so every pattern above keeps the bodies it already claimed: the family is a
    # *suffix* match (any number of word stores into the object), so it would swallow them.
    move = recognise_sse_move(core, ret_pops)
    if move:
        return move
    return {"id": "unrecognised", "summary":
            "not one of the house patterns `shape` knows: read the listing and the callers, "
            "and write the body by hand"}


# The `sse-move` family ----------------------------------------------------------------
# `MOVSS` moves a *bit pattern*: no NaN canonicalisation, no denormal flush, in either
# direction. A body whose whole effect is moving words through an XMM register -- or merely
# storing words into the object -- therefore has no float to get wrong: the translation is a
# `guest::ref<uint32_t>` store and the stand a whole-word compare. EV-0447 (`MOVSS
# [ECX+0x4],XMM0`) and EV-0448 (five `MOV [ECX+n],EAX` around a literal tag) are the shipped
# precedent, and EV-0447 is `kThiscall1` while EV-0448 is `kThiscall5`, which is why the
# recipe below spells the entry out from the epilogue instead of reusing one convention.
#
# Nothing in the family reads an XMM *argument*: every word the body stores is written by the
# body itself (`MOVSS` from the stack or a global, a literal, or a register it zeroed), so no
# adapter has to hand a float over in XMM -- that is `sse`'s `sse-in` refusal, and it is why a
# one-instruction `movss [ecx+4],xmm0` body stays `store-field` rather than landing here.
SSE_WORD_MOVE = frozenset(("movss", "movd"))
SELF_ALIAS_REGS = frozenset(("esi", "edi", "ebx"))

# The scalar arithmetic this family admits, and the one-to-one intrinsic each mnemonic becomes.
# `comiss`/`ucomiss` are branches (two answers, no stored word), `divss` and `sqrtss` are left out
# of this cut, and the packed forms write four lanes this recipe cannot plant.
SSE_MATH_OP = {"addss": "_mm_add_ss", "mulss": "_mm_mul_ss", "subss": "_mm_sub_ss"}

# `MOV byte ptr [EAX+0x8],CL` stores the low byte of ECX, so a sub-register name has to
# resolve to the register whose descriptor the body already established.
GP_PARENT = {"al": "eax", "ah": "eax", "ax": "eax", "cl": "ecx", "ch": "ecx", "cx": "ecx",
             "dl": "edx", "dh": "edx", "dx": "edx", "bl": "ebx", "bh": "ebx", "bx": "ebx"}

# A body that answers in EAX has two shapes. `xor eax,eax; ret 4` is a whole register the
# translation can return; `mov al,1; ret 4` (0x0001e880) writes eight bits and leaves the other
# twenty-four as whatever the caller left there. The translation has no way to reproduce the
# residue, so the recipe's `return 0u` would state an answer the original does not give -- and
# the stand would not notice, because it compares object words and the echo, not EAX. Refuse
# instead of translating the wrong answer; the family is 24-byte arithmetic, not this.
SSE_PARTIAL_EAX = frozenset(("al", "ah", "ax"))


def _sse_move_frame(core):
    """(body without its frame, the register that holds `this`, whether it kept EBP), or None.

    Only two prologues exist in the family: `push ebp; mov ebp,esp` (the stack arguments) and
    `push r; mov r,ecx` (the object, kept across a call -- `0x0020d270` clears ECX). Their
    `pop`s must close the body, or the frame is not what it looks like.
    """
    op_reg, _ = _x86_op_kinds()
    body = list(core)
    pushed = []
    self_reg = "ecx"
    if len(body) >= 2 and body[0].mnemonic == "push" and body[1].mnemonic == "mov":
        push, frame = _ops(body[0]), _ops(body[1])
        if len(push) == 1 and _reg_name(body[0], push[0]) == "ebp" and len(frame) == 2 and \
                _reg_name(body[1], frame[0]) == "ebp" and \
                _reg_name(body[1], frame[1]) == "esp":
            pushed.append("ebp")
            body = body[2:]
    if len(body) >= 2 and body[0].mnemonic == "push" and body[1].mnemonic == "mov":
        push, alias = _ops(body[0]), _ops(body[1])
        if len(push) == 1 and len(alias) == 2 and push[0].type == op_reg and \
                alias[0].type == op_reg and alias[1].type == op_reg:
            register = _reg_name(body[0], push[0])
            if register in SELF_ALIAS_REGS and _reg_name(body[1], alias[0]) == register and \
                    _reg_name(body[1], alias[1]) == "ecx":
                pushed.append(register)
                self_reg = register
                body = body[2:]
    closing = []
    while body and body[-1].mnemonic == "pop":
        operands = _ops(body[-1])
        register = _reg_name(body[-1], operands[0]) if len(operands) == 1 else ""
        if register in pushed and register not in closing:
            closing.append(register)
            body = body[:-1]
            continue
        break
    if sorted(closing) != sorted(pushed):
        return None
    return body, self_reg, "ebp" in pushed


def _move_value(insn, base, disp, regs, framed):
    """What a `[base+disp]` load carries: the descriptor the store side will name."""
    if framed and base == "ebp" and disp >= 8 and (disp - 8) % 4 == 0:
        return {"kind": "arg", "index": (disp - 8) // 4 + 1}
    if not base:
        return {"kind": "global", "address": disp & 0xFFFFFFFF}
    if regs.get(base, {}).get("kind") == "self":
        return {"kind": "field", "disp": disp & 0xFFFFFFFF}
    return None


def sse_move_used(values):
    """The serials the stores consume, followed through the arithmetic.

    A load or an operation the body never stores is not behaviour (`shape` would emit a
    temporary the Release build reports as unused under /W4 /WX), but an operation *is* a
    consumer of its two operands, so the walk has to look through it.
    """
    seen = set()

    def walk(value):
        if value["kind"] == "sse-op":
            if value.get("serial") in seen:
                return
            seen.add(value.get("serial"))
            walk(value["left"])
            walk(value["right"])
        elif value.get("load") is not None:
            seen.add(value["load"])

    for value in values:
        walk(value)
    return seen


def sse_move_args(values):
    """The stack words the surviving stores consume, looked at through the arithmetic.

    A popped word has to be *used*, not stored: `movss xmm0,[ebp+8]; addss xmm0,[ecx+4]` feeds
    the argument into the sum, so the C++ parameter is read and `/WX` is satisfied. Reading
    only the store's own value would call that body's argument dead and refuse it.
    """
    used = set()

    def walk(value):
        if value["kind"] == "sse-op":
            walk(value["left"])
            walk(value["right"])
        elif value["kind"] == "arg":
            used.add(value["index"])

    for value in values:
        walk(value)
    return used


def recognise_sse_move(core, ret_bytes):
    """Word stores into the object and nothing else (the `sse-move` family), or None.

    Every effect is one of: a word of the object overwritten from a stack argument, an XMM
    register fed by `MOVSS`, a fixed address or a zeroed register; a literal; one scalar
    arithmetic instruction of `SSE_MATH_OP` on two of those words; a call whose callee takes
    this ECX and pops nothing; and the answer (the object, or nothing at all).
    Anything else -- `comiss`/`ucomiss` (a branch, not a stored word), `divss`/`sqrtss`, the
    packed forms, a push, a wider SSE move, a callee that wants stack words this body does not
    push -- returns None rather than a recipe that would not compile.
    """
    op_imm, op_reg, op_mem = 2, 1, 3
    frame = _sse_move_frame(core)
    if frame is None:
        return None
    body, self_reg, framed = frame
    if not body or ret_bytes % 4:
        return None
    words = ret_bytes // 4
    regs = {self_reg: {"kind": "self"}}
    xmm = {}
    effects = []
    echo = None
    serial = 0

    def remember(descriptor, text):
        nonlocal serial
        if descriptor["kind"] == "arg":
            # A stack word is already a C++ parameter: a temp for it would be an unused
            # variable (/W4 /WX) and the store names the parameter itself (EV-0447).
            return descriptor
        serial += 1
        descriptor["load"] = serial
        effects.append({"kind": "load", "serial": serial, "value": descriptor,
                        "text": text})
        return descriptor

    for insn in body:
        mnem, operands = insn.mnemonic, _ops(insn)
        # What the body knew about the XMM file before this instruction retires what it wrote:
        # `ADDSS XMM0,[mem]` both reads and writes XMM0, and the read is the older value.
        before = dict(xmm)
        try:
            _reads, written = insn.regs_access()
            clobbered = {(insn.reg_name(register) or "").lower() for register in written}
        except Exception:
            return None
        # Anything that writes a register retires what the body knew about it, so a stale
        # `self` alias cannot survive a `pop`/`xor` and be used as a base afterwards.
        for name in clobbered:
            parent = GP_PARENT.get(name, name)
            regs.pop(parent, None)
            xmm.pop(parent, None)
        if mnem == "call":
            if len(operands) != 1 or operands[0].type != op_imm:
                return None
            target = operands[0].imm & 0xFFFFFFFF
            # A call here pushes nothing -- this family has no `push` -- so its callee can
            # only be one that pops no stack word and takes the object in ECX.
            if guest_self_shape(target) != (0, True):
                return None
            effects.append({"kind": "call", "target": target})
            regs = {name: value for name, value in regs.items() if name in SELF_ALIAS_REGS}
            xmm = {}
            continue
        if len(operands) != 2:
            return None
        dst, src = operands
        if mnem == "mov" and dst.type == op_reg and _reg_name(insn, dst) in SSE_PARTIAL_EAX:
            return None
        if mnem in ("xor", "xorps"):
            if _reg_name(insn, dst) != _reg_name(insn, src) or not _reg_name(insn, dst):
                return None
            if mnem == "xorps":
                xmm[_reg_name(insn, dst)] = {"kind": "zero"}
            else:
                regs[_reg_name(insn, dst)] = {"kind": "zero"}
            continue
        if mnem in SSE_WORD_MOVE:
            if dst.type == op_mem:
                base, index, disp, width = _mem(insn, dst)
                if index or width != 4 or regs.get(base, {}).get("kind") != "self":
                    return None
                value = xmm.get(_reg_name(insn, src))
                if value is None:
                    return None
                effects.append({"kind": "store", "disp": disp & 0xFFFFFFFF, "width": 4,
                                "value": value, "via": "xmm", "text": insn.op_str.upper()})
                continue
            if dst.type != op_reg or not _reg_name(insn, dst):
                return None
            name = _reg_name(insn, dst)
            if src.type == op_reg:
                source = _reg_name(insn, src)
                value = xmm.get(source) or regs.get(GP_PARENT.get(source, source))
                if value is None:
                    return None
                xmm[name] = value
                continue
            if src.type != op_mem:
                return None
            base, index, disp, width = _mem(insn, src)
            if index or width != 4:
                return None
            value = _move_value(insn, base, disp, regs, framed)
            if value is None:
                return None
            xmm[name] = remember(value, insn.op_str.upper())
            continue
        if mnem in SSE_MATH_OP:
            # One arithmetic instruction on the two 32-bit words the fixture planted. The
            # destination has to hold a word the body already knows (a `MOVSS` load, a zeroed
            # register or an earlier operation), and the other operand is a word -- never an
            # immediate, a scaled index or a wider move.
            name = _reg_name(insn, dst) if dst.type == op_reg else ""
            if not name or name not in before:
                return None
            if src.type == op_mem:
                base, index, disp, width = _mem(insn, src)
                if index or width != 4:
                    return None
                right = _move_value(insn, base, disp, regs, framed)
                if right is None:
                    return None
                right = remember(right, insn.op_str.upper())
            elif src.type == op_reg:
                right = before.get(_reg_name(insn, src))
                if right is None:
                    return None
            else:
                return None
            serial += 1
            op = {"kind": "sse-op", "op": mnem, "serial": serial,
                  "left": before[name], "right": right}
            effects.append({"kind": "sse-op", "serial": serial, "value": op,
                            "text": insn.op_str.upper()})
            xmm[name] = op
            continue
        if mnem != "mov":
            return None
        if dst.type == op_reg:
            name = _reg_name(insn, dst)
            if not name:
                return None
            if src.type == op_reg:
                source = _reg_name(insn, src)
                value = regs.get(GP_PARENT.get(source, source)) or xmm.get(source)
                if value is None:
                    return None
                regs[name] = value
                if name == "eax" and value["kind"] == "self":
                    echo = "self"
                continue
            if src.type == op_imm:
                if name == "eax":
                    return None    # a constant answer is `return-imm`, not this family
                regs[name] = {"kind": "imm", "value": src.imm & 0xFFFFFFFF}
                continue
            if src.type != op_mem:
                return None
            base, index, disp, width = _mem(insn, src)
            if index or width != 4:
                return None
            value = _move_value(insn, base, disp, regs, framed)
            if value is None:
                return None
            regs[name] = remember(value, insn.op_str.upper())
            continue
        if dst.type != op_mem:
            return None
        base, index, disp, width = _mem(insn, dst)
        if index or width not in (1, 4) or regs.get(base, {}).get("kind") != "self":
            return None
        if src.type == op_imm:
            value = {"kind": "imm", "value": src.imm & ((1 << (8 * width)) - 1)}
        elif src.type == op_reg:
            source = _reg_name(insn, src)
            value = regs.get(GP_PARENT.get(source, source))
            if value is None:
                return None
            if value["kind"] == "self":
                return None    # storing the pointer itself: a fixture cannot see that
        else:
            return None
        effects.append({"kind": "store", "disp": disp & 0xFFFFFFFF, "width": width,
                        "value": value, "text": insn.op_str.upper()})

    stores = [effect for effect in effects if effect["kind"] == "store"]
    if not stores:
        return None
    # A `movss` whose word is never stored is not behaviour: drop it, or `shape` would emit a
    # temporary the Release build reports as unused (/W4 /WX).
    written = sse_move_used([effect["value"] for effect in stores])
    effects = [effect for effect in effects
               if effect["kind"] not in ("load", "sse-op") or effect["serial"] in written]
    stored_args = {effect["value"]["index"] for effect in stores
                   if effect["value"]["kind"] == "arg"}
    used_args = sse_move_args([effect["value"] for effect in stores])
    # Every popped word has to be read somewhere: a `ret N` body that ignores one of its
    # arguments would leave the C++ parameter unused, which `/WX` refuses.
    if used_args != set(range(1, words + 1)):
        return None
    via_xmm = any(effect.get("via") == "xmm" for effect in stores)
    maths = [effect for effect in stores if effect["value"]["kind"] == "sse-op"]
    variant = ("xmm-math" if maths else "xmm-word" if via_xmm
               else "arg-words" if stored_args else "tag-words")
    tags = sum(1 for effect in stores if effect["value"]["kind"] in ("imm", "zero"))
    calls = [effect for effect in effects if effect["kind"] == "call"]
    if variant == "xmm-math":
        ops = ", ".join(sorted({effect["value"]["op"].upper() for effect in maths}))
        summary = (f"{len(stores)} word store(s) of the object, {tags} of them a literal tag, "
                   f"{len(maths)} fed by one scalar SSE operation (`{ops}`) on the 32-bit words "
                   f"the fixture plants -- the arithmetic runs on the words, and the store is "
                   f"still a bit copy")
    elif variant == "xmm-word":
        summary = (f"{len(stores)} word store(s) of the object, {tags} of them a literal tag, "
                   f"fed through an XMM register -- `MOVSS` is a bit move in both directions, "
                   f"so nothing here is a float")
    elif variant == "arg-words":
        summary = (f"{len(stores)} word store(s) of the object from {words} stack word(s), "
                   f"{tags} of them a literal tag -- every store is a bit copy")
    else:
        summary = (f"{len(stores)} word store(s) of the object, all of them literals or zeroed "
                   f"registers, and no incoming word at all -- the same stand as the `MOVSS` "
                   f"bodies, with no SSE byte in the body")
    return {"id": "sse-move", "variant": variant, "pops": words,
            "echo": echo, "effects": effects, "stores": stores, "calls": calls,
            "summary": summary}


def immediate(value):
    """How a store's immediate is spelled: `0u` for zero, hex otherwise.

    `shape` prints both the body line and the mutation anchors through this, so a body pasted
    from the dossier and a row from `mutate --from-file` always name the same text.
    """
    return "0u" if value == 0 else f"{value:#x}u"


def sse_move_off(disp):
    """`self_va` or `self_va + 0xN`: a negative displacement stays the word the original adds."""
    return f"self_va + {disp:#x}u" if disp else "self_va"


def sse_move_temp(serial):
    return f"source_{serial}"


def sse_move_bits(shape, value):
    """One 32-bit word as the low lane of a `__m128`, with no `float` on the way.

    `_mm_castsi128_ps(_mm_cvtsi32_si128(w))` is the identity on the four bytes: the intrinsic
    takes a `float` operand but the bits it receives are the fixture's own word, so a NaN or a
    denormal the case did not ask to be canonicalised arrives unchanged (EV-0447's trap).
    """
    if value["kind"] == "sse-op":
        return f"xmm_{value['serial']}"
    word = sse_move_stored(shape, {"value": value, "width": 4})
    return f"_mm_castsi128_ps(_mm_cvtsi32_si128(static_cast<int>({word})))"


def sse_move_stored(shape, effect):
    """The C++ name of the word one store writes, in its own width."""
    value, width = effect["value"], effect["width"]
    kind = value["kind"]
    if kind == "sse-op":
        return (f"static_cast<uint32_t>(_mm_cvtsi128_si32("
                f"_mm_castps_si128(xmm_{value['serial']})))")
    if kind == "arg":
        name = "value" if shape["pops"] == 1 else f"arg{value['index']}"
    elif kind == "imm":
        return immediate(value["value"] & ((1 << (8 * width)) - 1))
    elif kind == "zero":
        return immediate(0)
    else:
        name = sse_move_temp(value.get("load", 0))
    # A dword narrowed into a byte store is the behaviour, not an accident, and a bare
    # assignment would be a C4244 the Release build refuses (/WX).
    return name if width == 4 else f"static_cast<uint8_t>({name})"


def sse_move_store(shape, effect, value_text=None, disp=None):
    """One store statement -- relocated or fed another word, which is how a mutation names it."""
    width = effect["width"]
    ctype = "uint32_t" if width == 4 else "uint8_t"
    text = sse_move_stored(shape, effect) if value_text is None else value_text
    return (f"guest::ref<{ctype}>({sse_move_off(effect['disp'] if disp is None else disp)}) = "
            f"{text};")


def sse_move_lines(shape):
    """The ready body for one `sse-move` body: one line per effect, in the listing's order."""
    lines = []
    for effect in shape["effects"]:
        if effect["kind"] == "load":
            value = effect["value"]
            where = (sse_move_off(value["disp"]) if value["kind"] == "field"
                     else f"{value['address']:#010x}u")
            lines.append(f"const uint32_t {sse_move_temp(effect['serial'])} = "
                         f"guest::ref<uint32_t>({where});  // {effect['text']}: the word is "
                         f"read before the stores that could overwrite it")
            continue
        if effect["kind"] == "sse-op":
            value = effect["value"]
            lines.append(f"const __m128 xmm_{effect['serial']} = "
                         f"{SSE_MATH_OP[value['op']]}("
                         f"{sse_move_bits(shape, value['left'])}, "
                         f"{sse_move_bits(shape, value['right'])});  "
                         f"// {effect['text']}: the intrinsic, so the operands keep their words")
            continue
        if effect["kind"] == "call":
            lines.append(f"guest_thiscall0({effect['target']:#010x}u)(self_va);  // call "
                         f"{effect['target']:#x}: the callee takes this ECX and pops nothing")
            continue
        lines.append(f"{sse_move_store(shape, effect)}  // {effect['text']}")
    if shape.get("echo") == "self":
        lines.append("return self_va;  // the object is echoed back")
    else:
        lines.append("return 0u;  // EAX is never written: the answer is the caller's residue, "
                     "pinned to 0 (EV-0439)")
    return lines


def sse_move_reach(shape):
    """(the body's deepest store, the body's deepest object read), both as `disp + width`.

    The block has to cover both: an arithmetic body reads a field the fixture planted, so a
    block sized only by its store would leave that read outside the compared words.
    """
    stores = max((effect["disp"] + effect["width"] for effect in shape["stores"]), default=0)
    reads = max((effect["value"]["disp"] + 4 for effect in shape["effects"]
                 if effect["kind"] == "load" and effect["value"]["kind"] == "field"), default=0)
    return stores, reads


def sse_move_trap(shape):
    """The one trap that decides whether a body of this family is a float question at all."""
    if shape["variant"] == "xmm-math":
        ops = ", ".join(sorted({effect["value"]["op"].upper() for effect in shape["stores"]
                                if effect["value"]["kind"] == "sse-op"}))
        return (f"Trap: `{ops}` is one hardware instruction on the two 32-bit words the fixture "
                f"planted, and the translation spells it as its intrinsic (`_mm_add_ss`, "
                f"`_mm_mul_ss`, `_mm_sub_ss` over "
                f"`_mm_castsi128_ps(_mm_cvtsi32_si128(word))`), so the operands keep every bit "
                f"they were given. A C++ `float` in between lets the compiler reassociate, fold "
                f"a constant or quiet a NaN, and the 0x7FC00001 case then fails for the wrong "
                f"reason. The rounding mode, DAZ and FTZ the instruction obeys live in MXCSR, and "
                f"nothing under `src/recomp/diff` writes it: the guest bytes and the intrinsic run "
                f"in the same thread of the same process, so they read the same control word and "
                f"the words stay comparable -- a body that sets MXCSR itself would end that "
                f"argument, and is not this family.")
    if shape["variant"] == "arg-words":
        pops = shape["pops"]
        tags = [index + 1 for index, effect in enumerate(shape["stores"])
                if effect["value"]["kind"] in ("imm", "zero")]
        placed = ""
        if tags:
            tag = shape["stores"][tags[0] - 1]
            placed = (f" The literal tag at +{tag['disp']:#04x} is store {tags[0]} of "
                      f"{len(shape['stores'])} in the listing, between two of the argument "
                      f"stores: keep that order, or the stand fails on the word that moved.")
        return (f"Trap (EV-0448 was the first `arg-words` body, and every one pays it): "
                f"`ret {pops * 4:#x}` is `kThiscall{pops}`, but the definition "
                f"is `__cdecl(self_va, arg1..arg{pops})` -- `EmitStackArgsStub` re-pushes the "
                f"{pops} words on top of ECX, so only `kThiscall1` gets the "
                f"`__fastcall(self, value)` pair.{placed}")
    if shape["variant"] == "tag-words":
        narrow = [effect for effect in shape["stores"] if effect["width"] != 4]
        width_note = (" The `mov byte ptr` stores are bytes -- `guest::ref<uint8_t>` leaves three "
                      "quarters of that word on the filler, and the block comparison is what sees "
                      "the difference.") if narrow else ""
        return ("Family note: this body carries no SSE byte at all, and it is still `sse-move` "
                "-- the family is decided by the stand (word stores into the object, a "
                "whole-word compare), not by the mnemonic. `xor ecx,ecx` after the self alias "
                "turns ECX into a *value*: nothing may read `[ecx+disp]` as the object "
                "afterwards, which is why the alias lives in EAX here." + width_note)
    return ("Trap (EV-0447 was the first body of this shape): a `MOVSS` is a bit move -- no NaN "
            "canonicalisation, no denormal flush -- so the store is a `guest::ref<uint32_t>` "
            "word copy and the stand compares `0x80000000` and `0x7FC00001` as words. A `float` "
            "in between lets the compiler quiet the NaN, and the case then fails for the wrong "
            "reason.")


def sse_move_signature(shape, name):
    """The declaration, from the epilogue's pop count plus whether the body takes ECX."""
    pops = shape["pops"]
    if not pops:
        return [f"uint32_t __fastcall {name}(uint32_t self_va)",
                "a bare `ret`: kThiscall0. One ECX word is what `__fastcall` already spells, "
                "so the entry needs no stub"]
    if pops == 1:
        return [f"uint32_t __fastcall {name}(uint32_t self_va, uint32_t value)",
                "`ret 4`: kThiscall1. The word travels in EDX (`MakeThiscall1Caller`), so the "
                "definition is `__fastcall(self_va, value)`; a `__cdecl` here compiles and "
                "then reads the argument off the stack, which is the EV-0447 trap"]
    args = ", ".join(f"uint32_t arg{index}" for index in range(1, pops + 1))
    return [f"uint32_t __cdecl {name}(uint32_t self_va, {args})",
            f"`ret {pops * 4:#x}`: kThiscall{pops}. `EmitStackArgsStub` re-pushes the {pops} "
            f"words on top of ECX and enters the body as `__cdecl`; only kThiscall1 gets the "
            f"`__fastcall(self, value)` pair, and that asymmetry is the trap EV-0448 hit"]


def sse_move_stand(shape, name, va, adapters=None):
    """Fixture, expectation and mutation rows for one `sse-move` body.

    The block is the whole observation: every word of it is compared, so a store that moved by
    one dword, was dropped or wrote the wrong width leaves its own word on the filler and
    fails. Its size is the body's own last store, raised to the deepest write of a direct
    callee, because both sides then run that callee on the same block. A callee the stand
    replaces with a stub (`ssewave_redirect`) writes nothing, so it raises nothing.
    """
    stores, calls, pops = shape["stores"], shape["calls"], shape["pops"]
    redirect = ssewave_redirect(shape, adapters)
    end, reads = sse_move_reach(shape)
    reach, callees = max(end, reads), []
    cap = disassembler()
    for effect in calls:
        demand = callee_demands(effect["target"], cap) if cap else None
        if demand is None:
            callees.append((effect["target"], None))
            continue
        written = [disp for (disp, direction) in demand["fields"] if direction == "write"]
        if written and redirect is None:
            reach = max(reach, max(written) + 4)
        callees.append((effect["target"], max(written) if written else None))
    span = (reach + 8 + 7) // 8 * 8
    touch = (f"the body writes up to +{end:#x}" if reads <= end else
             f"the body writes up to +{end:#x} and reads up to +{reads:#x}")
    fixture = [f"Scratch object({span:#x});   // {touch}; the words "
               f"above it keep the filler, and are compared with it",
               "for (size_t i = 0; i < object.words.size(); ++i) {",
               "  object.words[i] = 0xCDCDCDCDu;   // what every store has to overwrite, and "
               "what a missing store leaves behind (EV-0447)",
               "}"]
    for target, deepest in callees:
        if redirect is not None:
            fixture.append(f"the direct callee {target:#010x} has its entry replaced on both "
                           f"sides by `teb_stand::{redirect['stub']}`, so the chain past the "
                           f"call never runs: what the stand measures is that the body calls it "
                           f"once with this block as the receiver")
        elif deepest is None:
            fixture.append(f"the direct callee {target:#010x} is not in this image: read what "
                           f"it writes off its own listing before trusting {span:#x}")
        else:
            fixture.append(f"the direct callee {target:#010x} is guest code both sides run and "
                           f"it writes up to +{deepest:#x}, which the block size has to cover")
    kinds = {effect["value"]["kind"] for effect in stores}
    if "arg" in kinds and pops == 1:
        fixture.append("vary the single argument word across the cases -- 0u, 0x3F800000u, "
                       "0x80000000u, 0x7FC00001u -- because it is the only source of the "
                       "stored word")
    elif "arg" in kinds:
        grid = ("0u", "0x3F800000u", "0xFFFFFFFFu", "0x80000000u", "0x7FC00001u")
        words = ", ".join(grid[index % len(grid)] for index in range(pops))
        fixture.append(f"the {pops} argument word(s) get distinct values -- {words} -- because "
                       f"a uniform grid hides a swapped mapping")
    sources = sorted({effect["value"]["disp"] for effect in stores
                      if effect["value"]["kind"] == "field"})
    if sources:
        where = ", ".join(f"+{disp:#x}" for disp in sources)
        fixture.append(f"plant this object's own {where} per side before the copy, so a load "
                       f"and a store at the same displacement are told apart by their order")
    for address in sorted({effect["value"]["address"] for effect in stores
                           if effect["value"]["kind"] == "global"}):
        fixture.append(f"the load reads the image's own slot {address:#010x}: write it through "
                       f"`guest::ref<uint32_t>({address:#010x}u)` and restore it afterwards -- "
                       f"both sides share that word")
    if shape["variant"] == "tag-words":
        fixture.append("Trap: the `mov byte ptr` stores are bytes -- `guest::ref<uint8_t>` "
                       "leaves three quarters of that word on the filler, and the block "
                       "comparison is what sees the difference")
    if shape["variant"] == "xmm-math":
        where = ", ".join(f"+{disp:#x}" for disp in sorted(
            {effect["value"]["disp"] for effect in shape["effects"]
             if effect["kind"] == "load" and effect["value"]["kind"] == "field"}))
        fixture.append(f"the arithmetic reads this object's own {where}, which the filler (or "
                       f"the per-case seed) has already planted: both sides start from the same "
                       f"word, so the difference the compare sees is the arithmetic itself")
    expect = ["compare the whole block word by word, per side: a store that moved by one "
              "dword, was dropped or wrote the wrong width leaves its own word on "
              "0xCDCDCDCDu and fails, so no mutation has to lean on the answer",
              "the case values are raw words -- 0x00000000, 0x3F800000, 0x80000000, "
              "0x7FC00001 and 0xFFFFFFFF (+0, 1.0f, -0, a quiet NaN, all ones): a `float` "
              "anywhere between the fixture and the store lets the compiler canonicalise the "
              "NaN, and the case then fails for the wrong reason"]
    if shape.get("echo") == "self":
        expect.append("the answer is compared per side (`answer == object.va`): a body that "
                      "stores without echoing the object fails, and no address is ever "
                      "compared across the two sides")
    else:
        expect.append("EAX is never written, so the answer is not the contract: the "
                      "comparator pins it to 0 on the translation and casts the original's "
                      "answer away with `(void)` -- the block is the whole observation "
                      "(EV-0439)")
    body = "\n".join(sse_move_lines(shape))
    rows = []

    def offer(row):
        # `cycle.split_mutation` resolves a row by its left side, and a repeated left side
        # would mutate a different line than the one this recipe is talking about.
        left = row.split("=>", 1)[0]
        if len(rows) < 3 and row not in rows and body.count(left) == 1:
            rows.append(row)

    first = stores[0]
    offer(f"{sse_move_store(shape, first)}=>"
          f"{sse_move_store(shape, first, disp=first['disp'] + 4)}")
    for effect in shape["effects"]:
        if effect["kind"] == "sse-op" and len(rows) < 3:
            intrinsic = SSE_MATH_OP[effect["value"]["op"]]
            other = next(item for item in SSE_MATH_OP.values() if item != intrinsic)
            offer(f"{intrinsic}(=>{other}(")
    literal = next((effect for effect in stores
                    if effect["value"]["kind"] == "imm" and effect["value"]["value"]), None)
    if literal is not None:
        mask = (1 << (8 * literal["width"])) - 1
        flipped = (literal["value"]["value"] ^ 1) & mask
        offer(f"{sse_move_store(shape, literal)}=>"
              f"{sse_move_store(shape, literal, value_text=immediate(flipped))}")
    last = stores[-1]
    keep = sse_move_stored(shape, last)
    offer(f"{sse_move_store(shape, last)}=>(void){keep};")
    if len(rows) < 3:
        wide = next((effect for effect in stores if effect["value"]["kind"] == "arg"
                     and effect["width"] == 4), None)
        if wide is not None and pops >= 2:
            index = wide["value"]["index"]
            swap = "arg" + str((index % pops) + 1)
            offer(f"{sse_move_store(shape, wide)}=>"
                  f"{sse_move_store(shape, wide, value_text=swap)}")
    return {"fixture": fixture, "expect": expect, "mutations": rows,
            "trap": sse_move_trap(shape), "signature": sse_move_signature(shape, name),
            "redirect": redirect}


def shape_body(shape, name, va, abi):
    """The ready C++ body, or None when the pattern is not mechanical."""
    ident = shape["id"]
    d = shape.get("disp", 0)
    off = f"self_va + {d:#x}u" if d else "self_va"
    if ident == "sse-move":
        # The trap is prose and goes into the recipe: `batch` writes this list to a `.cpp`.
        return sse_move_lines(shape)
    if ident in SUBDWORD_WIDTHS:
        instruction = {"kByte": "mov al, byte ptr [ecx + {d:#x}]",
                       "kWord": "mov ax, word ptr [ecx + {d:#x}]",
                       "kByteZero": "movzx eax, byte ptr [ecx + {d:#x}]",
                       "kWordZero": "movzx eax, word ptr [ecx + {d:#x}]",
                       "kByteSigned": "movsx eax, byte ptr [ecx + {d:#x}]",
                       "kWordSigned": "movsx eax, word ptr [ecx + {d:#x}]"}[
                           SUBDWORD_WIDTHS[ident]].format(d=d)
        return [instruction,
                "ret",
                "",
                "Trap (EV-0406): a sub-dword load leaves part of EAX to its caller -- `mov "
                "al`/`mov ax` keep the top bits, `movzx`/`movsx` overwrite all of them. A C++ "
                "return type lets the compiler choose those bits, so the body stays asm and "
                "the stand seeds EAX before both calls."]
    if ident == "get-dword":
        return [f"return guest::ref<uint32_t>({off});  // mov eax,[ecx+{d:#x}]"]
    if ident == "get-byte-signed":
        return [f"return static_cast<uint32_t>(static_cast<int32_t>("
                f"guest::ref<int8_t>({off})));  // movsx eax,byte ptr [ecx+{d:#x}]"]
    if ident == "get-word-signed":
        return [f"return static_cast<uint32_t>(static_cast<int32_t>("
                f"guest::ref<int16_t>({off})));  // movsx eax,word ptr [ecx+{d:#x}]"]
    if ident in ("set-dword", "set-word", "set-byte"):
        width = {"set-dword": ("uint32_t", "dword"), "set-word": ("uint16_t", "word"),
                 "set-byte": ("uint8_t", "byte")}[ident]
        if ident in ("set-dword", "set-byte"):
            # The literal is safe to paste because its stand (`CompareObjStoreImmediate` /
            # `CompareObjStoreByteImmediate`) decodes the immediate out of the body and requires
            # both sides to reproduce it: the constant is checked, not trusted, which is exactly
            # what EV-0374 asks for. The word width has no comparator yet, so it keeps the
            # placeholder.
            ctype = "uint32_t" if ident == "set-dword" else "uint8_t"
            return [f"guest::ref<{ctype}>({off}) = {immediate(shape['value'])};  // mov "
                    f"{width[1]} ptr [ecx+{d:#x}],{shape['value']:#x}"]
        return [f"guest::ref<{width[0]}>({off}) = kImmediate;  // mov {width[1]} ptr "
                f"[ecx+{d:#x}],{shape['value']:#x}",
                "",
                "Trap (EV-0374): name the constant after what it is, and have the stand read "
                "the immediate back out of the image's own bytes rather than trusting the C++ "
                "constant -- otherwise the stand compares the constant with itself."]
    if ident == "store-field":
        return [f"guest::ref<uint32_t>({off}) = <the source operand, in its original width>;"]
    if ident == "self-return":
        if shape.get("pops"):
            return None  # `RET 4`: `this` plus a popped stack word, so the echoed answer differs
        return ["return self_va;  // mov eax,ecx -- the object itself"]
    if ident == "return-zero":
        if shape.get("pops"):
            return None
        return ["return 0u;  // xor eax,eax -- the zero answer"]
    if ident == "return-imm":
        if shape.get("pops"):
            return None  # the callee pops an argument it ignores: a different convention
        return [f"return {shape['value']:#010x}u;  // mov eax,{shape['value']:#x} -- take the "
                f"constant from the image bytes, not from the decompilation"]
    if ident == "lea-self":
        return [f"return self_va + {d:#x}u;  // lea eax,[ecx+{d:#x}] -- the address, not the "
                f"dword stored there"]
    if ident == "lea-global":
        return [f"return {shape['address']:#010x}u;  // lea eax,[{shape['address']:#x}]"]
    if ident.startswith("get-global-"):
        kind = ident.rsplit("-", 1)[1]
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[kind]
        widen = "" if kind == "dword" else "  // widen to EAX, as the original does"
        return [f"return guest::ref<{ctype}>({shape['address']:#010x}u);{widen}  // mov eax,"
                f"{kind} ptr [{shape['address']:#x}]"]
    if ident.startswith("set-global-"):
        kind = ident.rsplit("-", 1)[1]
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[kind]
        if kind in ("dword", "byte"):
            # `CompareGlobalStoreDword` / `CompareGlobalStoreByteImmediate` decode the immediate
            # out of the body, plant a differing seed, and restore the slot and its neighbours
            # afterwards, so the literal below is checked rather than trusted (EV-0374).
            return [f"guest::ref<{ctype}>({shape['address']:#010x}u) = "
                    f"{immediate(shape['value'])};  // mov "
                    f"{kind} ptr [{shape['address']:#x}],{shape['value']:#x}"]
        return [f"guest::ref<{ctype}>({shape['address']:#010x}u) = "
                f"{immediate(shape['value'])};  // mov "
                f"{kind} ptr [{shape['address']:#x}],{shape['value']:#x}",
                "",
                "Trap (EV-0374): the immediate is a fixed guest address's value, so the stand "
                "has to read it back out of the image and restore the global afterwards; a "
                "stand that plants a fixture word there instead proves nothing."]
    if ident.startswith("set-") and ident.endswith("-this"):
        kind = ident[4:-5]
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[kind]
        where = (f"guest::ref<{ctype}>({shape['address']:#010x}u)"
                 if shape.get("global") else f"guest::ref<{ctype}>({off})")
        return [f"{where} = kImmediate;  // mov {kind} ptr [{'abs' if shape.get('global') else 'ecx'}"
                f"],{shape['value']:#x}",
                "return self_va;  // mov eax,ecx -- the object is echoed back"]
    if ident.startswith("set-arg-global-"):
        kind = ident.rsplit("-", 1)[1]
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[kind]
        reg = {"dword": "eax", "word": "ax", "byte": "al"}[kind]
        # The argument arrives as a dword on the stack and the body keeps only the low
        # `kind` of it (`mov al,[ebp+8]`), so the narrowing is the behaviour, not an accident:
        # a bare assignment to a `uint8_t` is a C4244 the Release build refuses.
        value = "value" if kind == "dword" else f"static_cast<{ctype}>(value)"
        return [f"guest::ref<{ctype}>({shape['address']:#010x}u) = {value};  // mov "
                f"{reg},[ebp+8]; mov [{shape['address']:#x}],{reg}",
                "",
                "Name `value` after what the callers push (the listing decides the order, not "
                "the decompilation). The store's width is the whole body: a byte store must "
                "not leave the upper three bytes of the global behind."]
    if ident == "bare-ret":
        return ["// nothing to do: the body is `ret` alone"]
    if ident == "ecx-forward-1":
        target, kind = shape["target"], shape["kind"]
        first, second = shape["first"], shape["second"]
        # The target's epilogue decides the entry: `guest_thiscall1` hands it the one stack
        # word a `ret 4` target pops, `guest_thiscall0` hands it nothing at all when the target
        # ends in a bare `ret` (EV-0409).
        call = (f"return guest_thiscall0({target:#010x}u)"
                if shape.get("abi") == "kThiscall0" else f"return guest_thiscall1({target:#010x}u)")
        args = "" if shape.get("abi") == "kThiscall0" else ", arg"
        if kind == "kTailJump":
            return [f"{call}(self_va{args});  // jmp {target:#010x} -- the target gets the "
                    f"caller's own ECX"]
        if kind == "kAddEcx":
            return [f"{call}(self_va + {first:#x}u{args});  // add ecx,{first:#x}; jmp "
                    f"{target:#010x}"]
        if kind == "kLoadEcx":
            return [f"{call}(guest::ref<uint32_t>(self_va + {first:#x}u){args});"
                    f"  // mov ecx,[ecx+{first:#x}]; jmp {target:#010x}"]
        return [f"{call}(guest::ref<uint32_t>(guest::ref<uint32_t>(self_va + {first:#x}u)"
                f" + {second:#x}u){args});"
                f"  // mov ecx,[ecx+{first:#x}]; mov ecx,[ecx+{second:#x}]; jmp {target:#010x}"]
    return None


def shape_stand(shape, name, va, adapters=None):
    """Fixture, expectation and paste-ready mutation rows for the recognised pattern."""
    ident = shape["id"]
    d = shape.get("disp", 0)
    off = f"self_va + {d:#x}u" if d else "self_va"
    nxt = f"self_va + {d + 4:#x}u"
    span = max(0x70, (d + 8 + 15) // 16 * 16)
    noise = ["for (size_t i = 0; i < object.words.size(); ++i) {",
             "  object.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);",
             "}"]
    if ident == "sse-move":
        return sse_move_stand(shape, name, va, adapters)
    if ident in SUBDWORD_WIDTHS:
        one = "byte" in ident
        width = SUBDWORD_WIDTHS[ident]
        if one:
            fixture = [f"Scratch object({span:#x});"] + noise + [
                f"object.bytes()[{d:#x}] = 0x7Eu;   // the planted byte",
                "",
                "Trap (EV-0406): seed EAX before BOTH calls -- a plain call lets the compiler "
                "own it, and then the top bits of the two answers are unrelated."]
        else:
            fixture = [f"Scratch object({span:#x});"] + noise + [
                f"object.bytes()[{d:#x}] = 0x00u;   // the planted word, low byte",
                f"object.bytes()[{d + 1:#x}] = 0x31u;   // and high byte",
                "",
                "Trap (EV-0406): seed EAX before BOTH calls; see `CallSeedEaxObj`."]
        keep = {"kByte": "the seed's top 24 bits survive",
                "kWord": "the seed's top 16 bits survive",
                "kByteZero": "the answer is the byte, zero-extended into all of EAX",
                "kWordZero": "the answer is the word, zero-extended into all of EAX",
                "kByteSigned": "the answer is the byte, sign-extended into all of EAX",
                "kWordSigned": "the answer is the word, sign-extended into all of EAX"}[width]
        return {
            "fixture": fixture,
            "expect": [f"the whole dword: {keep}",
                       "a load one width wider answers a neighbouring sentinel byte and "
                       "fails, so the width is checked rather than assumed",
                       "the block must be unchanged afterwards"],
            "mutations": [f"mov {'al, byte' if one else 'ax, word'} ptr [ecx + {d:#x}]=>"
                          f"mov eax, dword ptr [ecx + {d:#x}]",
                          f"[ecx + {d:#x}]=>[ecx + {d + 1:#x}]",
                          "ret=>add eax, 1\n    ret"],
        }
    if ident == "get-dword":
        expr = f"guest::ref<uint32_t>({off})"
        return {
            "fixture": [f"Scratch object({span:#x});   // the field at +{d:#x} plus noise"]
                       + noise + [f"object.at({d:#x}) = 0xDEADBEEFu;   // the planted dword"],
            "expect": ["the answer must equal the planted word, for at least two different "
                       "planted words",
                       "the rest of the block must be unchanged afterwards, so a wrong width "
                       "or offset shows up as another word changing or as the answer "
                       "following the noise"],
            "mutations": [f"{expr}=>{expr.replace('uint32_t', 'uint16_t')}",
                          f"{expr}=>guest::ref<uint32_t>({nxt})",
                          f"{expr}=>{expr} + 1u"],
        }
    if ident in ("set-dword", "set-word", "set-byte"):
        ctype = {"set-dword": "uint32_t", "set-word": "uint16_t",
                 "set-byte": "uint8_t"}[ident]
        value = shape["value"]
        expr = f"guest::ref<{ctype}>({off}) = {immediate(value)}"
        seed = ("0xA5u" if ctype == "uint8_t" else
                "0xA5A5u" if ctype == "uint16_t" else "0xA5A5A5A5u")
        plant = (f"object.bytes()[{d:#x}] = {seed};   // the store must overwrite it"
                 if ctype == "uint8_t" else
                 f"*reinterpret_cast<{ctype}*>(object.bytes() + {d:#x}) = {seed};"
                 f"   // the store must overwrite it")
        return {
            "fixture": [f"Scratch object({span:#x});"] + noise + [plant],
            "expect": ["read the immediate back out of the image's own bytes "
                       f"(`guest::ptr<const uint8_t>({va:#010x})`) and require both sides to "
                       "answer it -- never trust the C++ constant, that compares the "
                       "translation with itself",
                       f"the bytes outside the stored width at +{d:#x} must stay as planted"],
            "mutations": [f"{expr}=>{expr.rsplit('=', 1)[0]}= {immediate(value ^ 1)}",
                          f"{expr}=>guest::ref<{ctype}>({nxt}) = {immediate(value)}",
                          f"{expr}=>{expr}; guest::ref<uint32_t>({nxt}) = "
                          f"{immediate(value)}"],
        }
    if ident.startswith("set-global-") or ident.startswith("set-arg-global-"):
        kind = ident.rsplit("-", 1)[1]
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[kind]
        addr = shape["address"]
        arg = ident.startswith("set-arg-global-")
        value = 0 if arg else shape["value"]
        sentinel = {"uint8_t": "0xA5u", "uint16_t": "0xA5A5u"}.get(ctype, "0xA5A5A5A5u")
        step = {"dword": 4, "word": 2, "byte": 1}[kind]
        expr = f"guest::ref<{ctype}>({addr:#010x}u) = {immediate(value)}" if not arg else \
            f"guest::ref<{ctype}>({addr:#010x}u) = value"
        return {
            "fixture": [f"// {va:#010x} writes one fixed global, so the fixture is the global "
                        f"itself: save it, plant a sentinel, restore it afterwards",
                        f"{ctype} saved = guest::ref<{ctype}>({addr:#010x}u);",
                        f"guest::ref<{ctype}>({addr:#010x}u) = {sentinel};   // must be "
                        f"overwritten, and the {'bytes' if kind == 'byte' else 'words'} either "
                        f"side must not be"]
                       + ([f"// the immediate the image carries is {shape['value']:#x}: read it "
                           f"back out of the body's own bytes, do not retype it"]
                          if not arg else
                          ["// several argument values, including 0 and a pointer-shaped one"]),
            "expect": ["both sides must answer the same byte at the global, and that byte must "
                       "be the one the image's own bytes carry"
                       if not arg else
                       "both sides must store the argument they were handed, for every "
                       "argument value -- a body that stores a constant instead passes for one "
                       "value only",
                       f"the {kind} at {addr:#010x} is the whole observable effect: "
                       f"compare the neighbouring bytes too, so a wrong address or width "
                       f"cannot pass",
                       f"restore the saved {kind} before the next case, or the second side "
                       f"sees what the first one wrote"],
            "mutations": ([f"{expr}=>{expr.rsplit('=', 1)[0]}= "
                           f"{'value & 0u' if arg else immediate(value ^ 1)}",
                           f"{expr}=>guest::ref<{ctype}>({addr + step:#010x}u) = "
                           f"{'value' if arg else immediate(value)}",
                           f"{expr}=>{expr}; guest::ref<{ctype}>({addr + step:#010x}u) = "
                           f"{'value' if arg else immediate(value)}"]
                          + ([f"guest::ref<{ctype}>=guest::ref<uint32_t>"]
                             if ctype != "uint32_t" else [])),
        }
    if ident.startswith("get-global-"):
        kind = ident.rsplit("-", 1)[1]
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[kind]
        addr = shape["address"]
        expr = f"guest::ref<{ctype}>({addr:#010x}u)"
        return {
            "fixture": [f"const uint32_t saved = guest::ref<uint32_t>({addr:#010x}u);",
                        f"guest::ref<uint32_t>({addr:#010x}u) = 0xDEADBEEFu;   // the planted "
                        f"word at the fixed address",
                        f"// the words at {addr - 4:#010x} and {addr + 4:#010x} stay as they "
                        f"are, so a wrong address reads something else"],
            "expect": ["the answer is the planted word, and it changes when the planted word "
                       "changes: two cases, or the body could be returning a constant",
                       "restore the saved word afterwards, and take the expectation from the "
                       "image's global, not from the C++ side"],
            "mutations": [f"{expr}=>{expr.replace(ctype, 'uint16_t')}",
                          f"{expr}=>guest::ref<{ctype}>({addr + 4:#010x}u)",
                          f"{expr}=>{expr} + 1u"],
        }
    if ident == "return-imm":
        expr = f"return {shape['value']:#010x}u"
        return {
            "fixture": ["no fixture: the body reads nothing. The expectation comes from the "
                        f"image's own immediate at {va:#010x}+1"],
            "expect": ["the answer must equal that immediate, read with "
                       "`guest::ptr<const uint8_t>` -- a stand that plants the same constant in "
                       "C++ compares the translation with itself"],
            "mutations": [f"{expr}=>return {shape['value'] + 1:#010x}u",
                          f"{expr}=>return 0u"],
        }
    if ident in ("lea-self", "lea-global"):
        expr = (f"return self_va + {d:#x}u" if ident == "lea-self"
                else f"return {shape['address']:#010x}u")
        return {
            "fixture": ["two or three different bases" if ident == "lea-self"
                        else "no fixture: a fixed address needs none"],
            "expect": ["the answer is an address, so compare it per side: `self_va + offset` "
                       "on each side's own block, never a raw address across the two sides",
                       "the dword stored at that address must stay untouched, so a `mov` that "
                       "leaked into the translation is caught"],
            "mutations": [f"{expr}=>return self_va" if ident == "lea-self"
                          else f"{expr}=>return self_va",
                          f"{expr}=>{expr.replace('#x', '#x')} + 4u"],
        }
    if ident.startswith("set-") and ident.endswith("-this"):
        ctype = {"dword": "uint32_t", "word": "uint16_t", "byte": "uint8_t"}[ident[4:-5]]
        where = (f"guest::ref<{ctype}>({shape['address']:#010x}u)" if shape.get("global")
                 else f"guest::ref<{ctype}>({off})")
        expr = f"{where} = kImmediate"
        return {
            "fixture": [f"Scratch object({span:#x});"] + noise +
                       [f"object.at({d:#x}) = 0xA5A5A5A5u;   // the store must overwrite it"],
            "expect": ["the answer is the object itself, unchanged (`mov eax,ecx`), while the "
                       "field carries the immediate the image's bytes hold",
                       "both halves are observable: a translation that stores but returns "
                       "something else, or returns but does not store, has to fail"],
            "mutations": [f"{expr}=>{expr.replace('kImmediate', '0u')}",
                          "return self_va;=>return 0u;",
                          f"guest::ref<{ctype}>=guest::ref<uint32_t>"],
        }
    if ident == "ecx-forward-1":
        target, kind = shape["target"], shape["kind"]
        first, second = shape["first"], shape["second"]
        stamped = shape.get("abi") == "kThiscall0"
        # A bare-`ret` target takes no stack word, so every mutation that speaks of `arg` has
        # to be replaced by one that speaks of the object -- that is the whole contract there.
        if kind == "kTailJump":
            source = ["no ECX transform: the target sees the caller's own ECX, so the stand "
                      "compares the object the trap was entered with"]
            moves = [")(self_va)=>)(self_va + 4u)"] if stamped else \
                    [")(self_va, arg)=>)(self_va + 4u, arg)"]
        elif kind == "kAddEcx":
            source = [f"the ECX handed on is `self + {first:#x}`, per side: the trap is "
                      f"entered with a base inside that side's own block"]
            moves = [f"self_va + {first:#x}u=>self_va + {first + 4:#x}u"]
        elif kind == "kLoadEcx":
            source = [f"plant a pointer at `self + {first:#x}` to a tagged block and require "
                      f"the trap to be entered with that tag"]
            moves = [f"self_va + {first:#x}u=>self_va + {first + 4:#x}u"]
        else:
            source = [f"the chain needs two real pointers: `self + {first:#x}` holds a block "
                      f"whose `+{second:#x}` holds a second tagged block"]
            moves = [f"self_va + {first:#x}u=>self_va + {first + 4:#x}u"]
            moves.append(f"+ {second:#x}u)=>+ {second + 4:#x}u)" if stamped
                         else f"+ {second:#x}u, arg)=>+ {second + 4:#x}u, arg)")
        if stamped:
            # A null object is safe only for the pure tail jump: the load shapes would read
            # through it, and a fault is not a caught mutation.
            extra = [")(self_va)=>)(0u)"] if kind == "kTailJump" else []
            trap = ("Trap (EV-0409): `ForwardProbeRet` records the ECX it was entered with "
                    "and returns with a plain `ret`, because a `C3` target pops nothing; the "
                    "answer is the trap's own zero on both sides, so the object is the "
                    "contract")
            expect = ["the same ECX reached the target on both sides, for the three `self` "
                      "values the comparator walks",
                      "the target was entered at all: a translation that drops the hand-off "
                      "leaves `kNoHandoff` behind and fails the case",
                      "there is no stack word to compare -- a `C3` target takes no argument, "
                      "so the argument grid of EV-0408 does not apply"]
        else:
            extra = [", arg)=>, (arg + 1u))"]
            trap = ("Trap (EV-0408): `ForwardProbe` records the ECX it was entered with "
                    "(`mov [g_forward_ecx],ecx`) and answers the popped stack word, then both "
                    "sides are compared per side -- never an absolute address across the two")
            expect = ["the same ECX reached the target on both sides, for at least two "
                      "different fixtures (one tagged, one noise left in place)",
                      "the answered stack word is the argument, not the object: the argument "
                      "is varied per case so a body that answers `self_va` fails",
                      "EDX is deliberately not compared -- the two sides reach the trap by "
                      "different paths and it differs by construction"]
        return {
            "fixture": source + [
                "Scratch object(0x640);   // every displacement in the family, so one "
                "block size serves them all",
                "for (size_t i = 0; i < object.words.size(); ++i) {",
                "  object.words[i] = 0xA5A5A5A5u ^ static_cast<uint32_t>(i);",
                "}",
                "",
                trap],
            "expect": expect,
            "mutations": moves + extra,
        }
    return {}


def call_adapters(raw, va, cap):
    """Every direct call in one body as `(target, stack words popped, ECX is an object)`."""
    op_imm = cap[4]
    rows = []
    for insn in cap[0].disasm(raw, va):
        if insn.mnemonic != "call" or not insn.operands or insn.operands[0].type != op_imm:
            continue
        target = insn.operands[0].imm & 0xFFFFFFFF
        answer = guest_self_shape(target)
        if answer is not None:
            rows.append((target, answer[0], answer[1]))
    return rows


def callee_demands(target, cap):
    """What a callee needs the fixture to supply, read off the callee's own bytes.

    The costly half of writing a stand is not the translation, it is modelling whatever the
    callee dereferences: a leaf over the object's own fields needs a block of the right size,
    while a walk over a container needs that container built first. Answering that from the
    bytes before the stand exists is what keeps a stand from being written twice.
    """
    image = guest_image()
    if not image.read_va(target, 4):
        return None
    from capstone import CS_AC_WRITE
    from capstone.x86 import X86_OP_REG
    md, _gi, _gj, grp_ret, op_imm, op_mem = cap
    raw = bytes(image.read_va(target, 400))
    aliases = {"ecx": 0}     # register -> displacement already added to the first argument
    fields = {}              # (displacement, "read"/"write") -> how many times
    calls = indirect = 0
    pops = None
    for insn in md.disasm(raw, target):
        if grp_ret in insn.groups:
            rest = insn.op_str.strip()
            pops = int(rest, 0) // 4 if rest else 0
            break
        if insn.mnemonic == "call":
            calls += 1
            if insn.operands and insn.operands[0].type != op_imm:
                indirect += 1
        for operand in insn.operands:
            if operand.type != op_mem or not operand.mem.base:
                continue
            base = md.reg_name(operand.mem.base).lower()
            if base not in aliases:
                continue
            displacement = (operand.mem.disp + aliases[base]) & 0xFFFFFFFF
            direction = "write" if operand.access & CS_AC_WRITE else "read"
            fields[(displacement, direction)] = fields.get((displacement, direction), 0) + 1
        # `mov esi, ecx` and `lea esi, [ecx+N]` carry the pointer into another register, and
        # anything else writing that register drops the alias again.
        try:
            _reads, written = insn.regs_access()
        except Exception:
            written = ()
        for register in written:
            name = md.reg_name(register).lower()
            if name != "ecx":
                aliases.pop(name, None)
        if len(insn.operands) > 1 and insn.operands[0].type == X86_OP_REG:
            name = md.reg_name(insn.operands[0].reg).lower()
            source = insn.operands[1]
            if insn.mnemonic == "mov" and source.type == X86_OP_REG:
                base = md.reg_name(source.reg).lower()
                if base in aliases:
                    aliases[name] = aliases[base]
            elif insn.mnemonic == "lea" and source.type == op_mem and source.mem.base:
                base = md.reg_name(source.mem.base).lower()
                if base in aliases:
                    aliases[name] = (source.mem.disp + aliases[base]) & 0xFFFFFFFF
    return {"pops": pops, "calls": calls, "indirect": indirect, "fields": fields}


def fixture_cost(va, size, cap):
    """How much the stand has to build, as the deepest callee chain under this body.

    A body whose callees are leaves needs a correctly sized block per object and nothing more;
    a body whose callee walks a container needs that container modelled, and that -- not the
    translation -- is where a stand's hours go. `0` means every direct callee is a leaf.
    """
    image = guest_image()
    if not cap or not image.read_va(va, 4):
        return None
    deepest = 0
    for target, _pops, _uses_ecx in call_adapters(bytes(image.read_va(va, size)), va, cap):
        demand = callee_demands(target, cap)
        deepest = max(deepest, 1 if demand is None else demand["calls"])
    return deepest


def adapter_of(pops, uses_ecx):
    """The C++ spellings that can enter a callee with this epilogue."""
    if uses_ecx and pops:
        return f"guest_thiscall{pops}"
    if uses_ecx:
        return "__fastcall (one ECX word)"
    if pops:
        return f"__stdcall with {pops} stack word(s)"
    return "__cdecl"


def shape_dossier(va, name=None):
    """Everything `shape` derives for one body, in one place. (dossier, (code, complaint)).

    `shape` prints this and `ssewave` writes it into a dossier, and both call it: a second copy of
    the recogniser or of the recipe would drift from the bytes the first copy read, and a crop of
    330 files generated from a stale copy is 330 files nobody can trust.
    """
    import xbe as xbe_module

    row = function_row(va)
    if row is None:
        return None, (1, f"{va:#010x} is not in functions_sp.csv")
    size = int(row["size_bytes"])
    image = xbe_module.Xbe(str(IMAGE))
    raw = image.data[image.va_to_off(va):image.va_to_off(va) + size]
    cap = disassembler()
    if not cap:
        return None, (2, "capstone is not installed")
    insns = list(cap[0].disasm(raw, va))
    shape = recognise(insns)
    known = cycle.translations()
    spelling = known[va]["name"] if va in known else name or row["name"]
    adapters = call_adapters(raw, va, cap)
    return ({"va": va, "row": row, "size": size, "raw": bytes(raw), "insns": insns,
             "shape": shape, "name": spelling, "translated": va in known,
             "adapter": adapters,
             "problem": None if shape else (
                 1, "the body does not end in `ret`: no mechanical recipe (tail jump or "
                    "wrong boundary)"),
             "recipe": shape_stand(shape, spelling, va, adapters) if shape else None,
             "body": shape_body(shape, spelling, va, None) if shape else None}, None)


def cmd_shape(args):
    va = int(args.addr, 16)
    dossier, problem = shape_dossier(va, args.name)
    if dossier is None:
        code, complaint = problem
        print(f"[shape] {complaint}")
        return code
    size, row = dossier["size"], dossier["row"]
    insns = dossier["insns"]
    shape, recipe = dossier["shape"], dossier["recipe"]
    name, body = dossier["name"], dossier["body"]
    print(f"[shape] {va:#010x}  {size} byte  {row['name']}  "
          f"blob {'yes' if cycle.listing_ready(va) else ' - '}")
    print()
    for insn in insns:
        print(f"  {insn.address:08X}  {insn.bytes.hex(' '):<24} {insn.mnemonic:<8} "
              f"{insn.op_str}")
    print()
    for target, pops, uses_ecx in dossier["adapter"]:
        print(f"[shape] call {target:08X} pops {pops} word(s), ECX "
              f"{'object' if uses_ecx else 'dead'} -> {adapter_of(pops, uses_ecx)}")
    if dossier["problem"]:
        code, complaint = dossier["problem"]
        print(f"[shape] {complaint}")
        return code
    print(f"[shape] pattern {shape['id']}: {shape['summary']}")
    if body:
        print()
        print("[shape] body (confirm against the callers before pasting):")
        for line in body:
            print(f"  {line}")
    if recipe and recipe.get("trap"):
        print()
        print("[shape] trap (the one this family gets wrong):")
        print(f"  {recipe['trap']}")
    if recipe and recipe.get("signature"):
        print()
        print("[shape] declaration (from the epilogue's pop count and ECX, never from the "
              "decompilation):")
        for line in recipe["signature"]:
            print(f"  {line}")
    if recipe:
        print()
        print(f"[shape] stand fixture ({name}):")
        for line in recipe["fixture"]:
            print(f"  {line}")
        print("[shape] stand expectation:")
        for line in recipe["expect"]:
            print(f"  {line}")
        print("[shape] mutation rows for `cycle.py mutate --from-file`:")
        for line in recipe["mutations"]:
            print(f"  {line}")
    return 0


# ---------------------------------------------------------------------------------------
# ssewave -- the whole `sse-move` crop, generated from the recipe `shape` prints
# ---------------------------------------------------------------------------------------
# `pick --pattern sse-move --patchable` selects 330 bodies, and `shape` already answers every
# question a translation of one asks: the body in listing order, the declaration the epilogue's
# pop count forces, the block size, the stand expectation, the mutation rows, the trap. What was
# still done by hand per body was the mechanical part -- the same files `brief` writes, the same
# whole-block compare the shipped `CompareObjStoreFloatTag` (EV-0447) runs -- and that is what is
# generated here instead of retyped 330 times.
#
# `ssewave` decides nothing itself: every number it writes comes from `shape_dossier`, and every
# dossier is re-read and checked against that recipe before it is reported written. A body whose
# recipe the self-check cannot confirm is refused by VA and reason, never written "best effort".
SSEWAVE_FAMILY = "sse-move"
SSEWAVE_MAX_SIZE = 192
SSEWAVE_TIERS = (1, 2, 3, 4)
SSEWAVE_VALUES = (
    ("0x00000000u", "+0.0f"),
    ("0x3F800000u", "1.0f"),
    ("0x80000000u", "-0.0f, no canonicalisation to +0 allowed"),
    ("0x7FC00001u", "a quiet NaN payload a float round-trip would rewrite"),
    ("0xFFFFFFFFu", "all ones, no float value at all"),
)
SSEWAVE_SHIFTS = (3, 7, 11, 15, 19, 23, 27)
SSEWAVE_FILES = ("body.cpp", "comparator.cpp", "probe.cpp", "evidence.md", "todo.md",
                 "mutate.txt")


def ssewave_comment(text, prefix="//", indent=""):
    """`text` as wrapped comment lines, so a generated file stays inside the 96 columns."""
    lead = indent + prefix + " "
    return textwrap.wrap(" ".join(str(text).split()), width=94, initial_indent=lead,
                         subsequent_indent=lead,
                         break_on_hyphens=False) or [indent + prefix]


def ssewave_title(ns):
    """`obj` -> `Obj`, `render_state` -> `RenderState`: the namespace as it appears in a symbol."""
    return "".join(part[:1].upper() + part[1:] for part in ns.split("_") if part) or "Obj"


def ssewave_name(va, title, known, used):
    """`RCF_<Title>_SseMove<low six hex>`, or the registered name when the body is translated.

    Keyed on the address because that is the only thing 330 near-identical bodies do not share
    (`RCF_Obj_Forward344040` is the precedent), and a translated body keeps the name it is
    registered under, because a crop never renames a translation.
    """
    if va in known:
        return known[va]["name"]
    stem = f"RCF_{title}_SseMove{va & 0xFFFFFF:06X}"
    return stem if stem not in used else f"RCF_{title}_SseMove{va:08X}"


def ssewave_args(pops):
    """The argument spellings the declaration and the body share, in stack order."""
    if pops == 0:
        return []
    return ["value"] if pops == 1 else [f"arg{index + 1}" for index in range(pops)]


def ssewave_param(shape):
    """(the alias the original is entered through, a `using` line when `diff.cpp` lacks it).

    `diff.cpp` already aliases `Thiscall0UintFn` and `Thiscall1Fn`..`Thiscall4Fn` at file scope and
    `Thiscall5Fn` arrives with EV-0448; `rc::ThiscallNEntry` covers 0..10 but 6..10 have no alias
    yet, so a dossier that needs one declares it itself. An identical redeclaration of the ones
    that do exist is legal C++, so a dossier never depends on another body's block staying put.
    """
    pops = shape["pops"]
    if pops == 0:
        return "Thiscall0UintFn", None
    if pops <= 5:
        return f"Thiscall{pops}Fn", None
    return f"Thiscall{pops}Fn", f"using Thiscall{pops}Fn = rc::Thiscall{pops}Entry;"


def ssewave_span(recipe):
    """The block size the recipe itself states, or None when it does not name one.

    The comparator's `Scratch` has to be the size of the recipe's fixture, so it is *read back*
    from the recipe instead of recomputed: two independent computations of the same number are two
    things that can disagree, and the self-check exists to compare them.
    """
    if not recipe or not recipe.get("fixture"):
        return None
    found = re.search(r"Scratch object\((0x[0-9A-Fa-f]+)\)", recipe["fixture"][0])
    return int(found.group(1), 16) if found else None


def ssewave_callee(recipe):
    """(deepest word a direct callee writes, callees the recipe could not read), from the recipe."""
    deepest, blind = None, []
    for line in recipe.get("fixture", ()) if recipe else ():
        if "callee" not in line:
            continue
        written = re.search(r"writes up to \+(0x[0-9a-f]+)", line)
        if written:
            deepest = max(deepest or 0, int(written.group(1), 16))
        missing = re.search(r"callee (0x[0-9a-f]+) is not in this image", line)
        if missing:
            blind.append(int(missing.group(1), 16))
    return deepest, blind


def ssewave_redirect(shape, adapters):
    """The callee a stand replaces with a stub, or None. (The `redirect` recipe field.)

    A body that calls guest code cannot be stood on a clean block: `0x000f1990` reads the
    manager at `[0x0045BD34]`, which is null until the guest initialises it, so the stand
    faults at `0x0018B64C` instead of reporting a case. The body's own contract stops at the
    call -- it hands the callee `this` and then stores -- so the callee's entry is replaced
    on both sides with a stub of the callee's own convention and the receiver the body passed
    is what the stand measures. The chain past the call belongs to the callee's translation.

    One global probe cannot attribute two callees, so only a body with a single distinct
    target qualifies, and only when the callee's epilogue is a bare `ret` with ECX: that is
    the one shape `teb_stand::CalleeThiscall0Stub` has.
    """
    targets = sorted({effect["target"] for effect in shape["calls"] or ()})
    if len(targets) != 1:
        return None
    for target, pops, uses_ecx in adapters or ():
        if target != targets[0]:
            continue
        if pops == 0 and uses_ecx:
            return {"target": target, "stub": "CalleeThiscall0Stub"}
    return None


def ssewave_trap(recipe, lead=True):
    """The recipe's trap prose, with one `Trap: ` lead unless the prose already labels itself."""
    text = " ".join((recipe or {}).get("trap", "the recipe states no trap").split())
    if not lead or text.startswith(("Trap", "Family note")):
        return text
    return "Trap: " + text


def ssewave_wrap(text, width=100, first="- ", then="  "):
    """`text` as a wrapped bullet, so a generated document stays inside 100 columns."""
    return textwrap.wrap(" ".join(text.split()), width=width, initial_indent=first,
                         subsequent_indent=then, break_on_hyphens=False) or [first + text]


def ssewave_echo(body):
    """Whether the body answers the object back, read off the body line `shape` wrote."""
    return bool(body) and body[-1].startswith("return self_va")


def ssewave_words(shape):
    """The block words a body writes, in order: what the probe folds and nothing else."""
    words = []
    for effect in shape["stores"]:
        word = effect["disp"] // 4
        if word not in words:
            words.append(word)
    return words


def ssewave_body(dossier):
    """`body.cpp`: the definition to paste into `<ns>.cpp`, body text untouched."""
    shape, recipe = dossier["shape"], dossier["recipe"]
    stores = len(shape["stores"])
    lines = ssewave_comment(
        f"EV-{dossier['ev']:04d} -- `{dossier['name']}`, `{dossier['va']:#010x}`, "
        f"{dossier['size']} B, `{SSEWAVE_FAMILY}` (`{shape['variant']}`): {stores} store(s), "
        f"{shape['pops']} stack word(s). The body lines are `shape`'s own text, one per store in "
        f"listing order; the declaration is the recipe's, from the epilogue's pop count and ECX.")
    lines.append("//")
    lines += ssewave_comment(recipe["signature"][0])
    lines += ssewave_comment(ssewave_trap(recipe))
    lines.append("")
    lines.append(recipe["signature"][0] + " {")
    for line in dossier["body"]:
        lines.append("  " + line)
    lines.append("}")
    return "\n".join(lines) + "\n"


def ssewave_initialiser(values, opener, closer, indent="      ", width=94):
    """`{a, b, c},` wrapped at `width`, so a wide case grid stays inside the column."""
    lines, current = [], opener
    for index, value in enumerate(values):
        piece = value + ("," if index < len(values) - 1 else closer)
        if current == opener:
            current += piece
        elif len(indent + current + " " + piece) > width:
            lines.append(current)
            current = " " + piece
        else:
            current += " " + piece
    lines.append(current)
    return [indent + line for line in lines]


def ssewave_cases(shape):
    """(the C array that spells the case grid, the loop header, the call-argument tail)."""
    pops = shape["pops"]
    if pops == 0:
        return ("  static const uint32_t kFills[] = {0xCDCDCDCDu, 0x11111111u, 0x00000000u};",
                "  for (uint32_t fill : kFills) {", lambda side: f"{side}.va")
    if pops == 1:
        lines = ["  static const uint32_t kCases[] = {"]
        for value, note in SSEWAVE_VALUES:
            lines.append(f"      {value},  // {note}")
        lines.append("  };")
        return ("\n".join(lines), "  for (uint32_t bits : kCases) {",
                lambda side: f"{side}.va, bits")
    rows = [["0u"] * pops,
            ["0xFFFFFFFFu" if index % 2 == 0 else "0u" for index in range(pops)],
            [f"0x{0xDEADBEEF ^ ((index + 1) * 0x11111111) & 0xFFFFFFFF:08X}u"
             for index in range(pops)],
            [SSEWAVE_VALUES[index % len(SSEWAVE_VALUES)][0] for index in range(pops)]]
    grid = []
    for row in rows:
        if row not in grid:
            grid.append(row)
    lines = [f"  static const uint32_t kCases[][{pops}] = {{"]
    for row in grid:
        lines += ssewave_initialiser(row, "{", "},")
    lines.append("  };")
    tail = "".join(f", args[{index}]" for index in range(pops))
    return ("\n".join(lines), "  for (const auto& args : kCases) {",
            lambda side: f"{side}.va{tail}")


def ssewave_spread(prefix, arguments, suffix, indent="    ", width=94):
    """`prefix arg0, arg1, ...)suffix` spread over lines so no column passes `width`."""
    column = indent + "    "
    lines, current = [], prefix
    for index, value in enumerate(arguments):
        piece = value + (", " if index < len(arguments) - 1 else ")")
        if current == prefix or len(indent + current + piece.rstrip()) <= width:
            current += piece
        else:
            lines.append(current.rstrip())
            current = column + piece
    lines.append((current.rstrip() + suffix).rstrip())
    return [indent + line for line in lines]


def ssewave_comparator(dossier):
    """`comparator.cpp` for one body: the whole-block compare the shipped EV-0447 comparator runs."""
    shape, recipe = dossier["shape"], dossier["recipe"]
    name, va, ns = dossier["name"], dossier["va"], dossier["ns"]
    pops, echo = shape["pops"], ssewave_echo(dossier["body"])
    param, alias = ssewave_param(shape)
    span = ssewave_span(recipe)
    end, reads = sse_move_reach(shape)
    deepest, blind = ssewave_callee(recipe)
    label = f"{ns}-{SSEWAVE_FAMILY}-{va & 0xFFFFFF:06x}"
    cases, loop, call_args = ssewave_cases(shape)
    lines = ssewave_comment(
        f"EV-{dossier['ev']:04d} -- `{name}`, `{va:#010x}`, {dossier['size']} B, "
        f"`{SSEWAVE_FAMILY}` (`{shape['variant']}`): {len(shape['stores'])} store(s) into the "
        f"object, `{adapter_of(pops, True)}` on the original side.")
    lines.append("//")
    lines += ssewave_comment(
        f"Generated by `accel.py ssewave` from the recipe `shape {va:#010x}` prints: the block "
        f"size, the case grid and the store order are that recipe's own numbers, and the dossier "
        f"was re-read against it before it was reported written. A defect in the reading is a "
        f"defect here, and the build is the next thing that sees it.")
    lines.append("//")
    lines += ssewave_comment(
        f"Per side only (AGENTS.md 7.2): the two blocks are separate allocations, so the answers "
        f"hold two different addresses; every comparison is word by word inside one side's block, "
        f"and the echo case is `answer == that side's own VA`.")
    if blind:
        lines.append("//")
        lines += ssewave_comment(
            "This body calls guest code the census could not read ("
            + ", ".join(f"`{target:#010x}`" for target in blind)
            + "): if it writes into `self`, the block below is one word too small and the "
              "mismatch it causes is the caller's, not this translation's.")
    lines.append("//")
    lines += ssewave_comment(ssewave_trap(recipe))
    if alias:
        lines.append("")
        lines.append(alias)
    lines.append("")
    lines.append(f"Totals {ssewave_comparator_name(name)}({param} original) {{")
    lines.append("  Totals totals;")
    lines.extend(cases.splitlines())
    redirect = recipe.get("redirect") or {}
    if redirect:
        lines += ssewave_comment(
            f"The callee `{redirect['target']:#010x}` is replaced on both sides by "
            f"`teb_stand::{redirect['stub']}`: it is a constructor whose chain reads a manager "
            f"slot the guest fills at start-up, and a clean block cannot fuel it -- the stand "
            f"faulted at `0x0018B64C` instead of reporting a case (EV-0539). The body's "
            f"contract stops at the call, so the stub is what makes the call observable and the "
            f"receiver it was handed is what is compared, per side.", indent="  ")
        lines.append(f"  teb_stand::CodeSwap callee(0x{redirect['target']:08X}u,")
        lines.append(f"      teb_stand::CalleeEntry(teb_stand::{redirect['stub']}));")
    lines.append(loop)

    wrote = (f"the body writes {len(shape['stores'])} store(s) up to `+{end:#x}`")
    if reads > end:
        wrote = (f"the body reads up to `+{reads:#x}` and writes {len(shape['stores'])} store(s) "
                 f"up to `+{end:#x}`")
    if deepest is not None:
        wrote += f" and its direct callee up to `+{deepest:#x}`"
    lines += ssewave_comment(
        f"{span:#x} bytes, {span // 4} words: {wrote}, so the words above them keep the filler "
        f"and a store past the block is counted instead of agreeing with memory neither side "
        f"touched.", indent="    ")
    lines.append(f"    Scratch want({span:#x});")
    lines.append(f"    Scratch have({span:#x});")
    lines.append("    for (size_t i = 0; i < want.words.size(); ++i) {")
    if pops == 0:
        lines.append("      const uint32_t seed =")
        lines.append("          fill == 0x11111111u ? fill * static_cast<uint32_t>(i + 1u) : fill;")
        lines.append("      want.words[i] = seed;")
        lines.append("      have.words[i] = seed;")
    else:
        # One filler per word, not one for the block: with `0xCDCDCDCD` everywhere a store
        # moved to another offset writes a word that agrees with that word's filler, and the
        # relocation mutation survives for the wrong reason (`0x002672e0` is where it showed).
        lines.append("      const uint32_t seed = 0xCDCDCDCDu + static_cast<uint32_t>(i) * 0x01010101u;")
        lines.append("      want.words[i] = seed;")
        lines.append("      have.words[i] = seed;")
    lines.append("    }")
    if redirect:
        lines.append("    teb_stand::g_callee.reset(0x5A5A5A5Au);")
    if echo:
        lines += ssewave_spread("const uint32_t want_answer = original(",
                                call_args("want").split(", "), ";")
    else:
        lines += ssewave_spread("(void)original(", call_args("want").split(", "), ";")
    if redirect:
        lines.append("    const uint32_t want_calls = teb_stand::g_callee.calls;")
        lines.append("    const uint32_t want_receiver = teb_stand::g_callee.arg0;")
        lines.append("    teb_stand::g_callee.reset(0x5A5A5A5Au);")
    if echo:
        lines += ssewave_spread(f"const uint32_t have_answer = {ns}::{name}(",
                                call_args("have").split(", "), ";")
    else:
        lines += ssewave_spread(f"(void){ns}::{name}(", call_args("have").split(", "), ";")
    lines.append("    ++totals.cases;")
    if redirect:
        lines.append("    const uint32_t have_calls = teb_stand::g_callee.calls;")
        lines.append("    const uint32_t have_receiver = teb_stand::g_callee.arg0;")
        lines += ssewave_comment(
            "The receiver is compared with that side's own block: the two sides were allocated "
            "separately, so the addresses differ by construction and the question is only "
            "whether the body handed over the object it was given, exactly once.",
            indent="    ")
        lines.append("    ExpectContract(")
        lines.append(f"        totals, \"{label}\",")
        lines.append(f"        \"callee {redirect['target']:#010x} called once with this object\",")
        lines.append("        want_calls == 1u && have_calls == 1u &&")
        lines.append("            want_receiver == want.va && have_receiver == have.va);")
    lines.append("    uint32_t first_diff = 0xFFFFFFFFu;")
    lines.append("    uint32_t seen = 0;")
    lines.append("    for (size_t i = 0; i < want.words.size(); ++i) {")
    lines.append("      if (want.words[i] == have.words[i]) {")
    lines.append("        continue;")
    lines.append("      }")
    lines.append("      if (first_diff == 0xFFFFFFFFu) {")
    lines.append("        first_diff = static_cast<uint32_t>(i) * 4u;")
    lines.append("      }")
    lines.append("      seen ^= want.words[i] ^ have.words[i];")
    lines.append("    }")
    if echo:
        lines.append("    if (first_diff != 0xFFFFFFFFu) {")
        lines.append("      ++totals.mismatches;")
        lines.append("      if (totals.mismatches <= kMaxPrint) {")
        lines += ssewave_detail(label, pops, "        ")
        lines.append(f"        PrintMismatch(\"{label}\", detail, first_diff, seen);")
        lines.append("      }")
        lines.append("    }")
        lines.append(f"    ExpectContract(totals, \"{label}\", \"answer echoes self\",")
        lines.append("                   want_answer == want.va && have_answer == have.va);")
    else:
        lines.append("    if (first_diff == 0xFFFFFFFFu) {")
        lines.append("      continue;")
        lines.append("    }")
        lines.append("    ++totals.mismatches;")
        lines.append("    if (totals.mismatches <= kMaxPrint) {")
        lines += ssewave_detail(label, pops, "      ")
        lines.append(f"      PrintMismatch(\"{label}\", detail, first_diff, seen);")
        lines.append("    }")
    lines.append("  }")
    lines.append("  return totals;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def ssewave_detail(label, pops, indent):
    """The `char detail[]` + `snprintf` pair, indented, spelling whichever case variable is in play."""
    if pops == 0:
        format_text, values = f"{label}: fill %08X at +%X", "fill, first_diff);"
    elif pops == 1:
        format_text, values = f"{label}: arg %08X at +%X", "bits, first_diff);"
    else:
        format_text = f"{label}: args ({pops} word(s)) %08X %08X at +%X"
        values = "args[0], args[1], first_diff);"
    return [indent + "char detail[128];",
            indent + "std::snprintf(detail, sizeof(detail),",
            indent + f"              \"{format_text}\",",
            indent + "              " + values]


def ssewave_comparator_name(name):
    """`RCF_Obj_SseMove25EB0` -> `CompareObjSseMove25EB0`: `RCF_` dropped, parts kept."""
    parts = [part for part in name.split("_") if part and part != "RCF"]
    return "Compare" + "".join(part[:1].upper() + part[1:] for part in parts)


def ssewave_rename(proto, name):
    """The recipe spells the symbol `FUN_<va>`; the scaffold registers `RCF_...`.

    `cycle.py scaffold` takes the prototype verbatim and takes the registry and `kInfo` names from
    `--name`, so a batch that passes the recipe's spelling writes a header that declares
    `FUN_00017800` while the registry refers to `RCF_Obj_SseMove017800` -- twelve C2065s and a tree
    that does not build. The body's definition repeats this prototype, so renaming here keeps the
    two in step; the parameter list is untouched, which is what `silence_unused_parameters` reads.

    Not every body is called `FUN_...`: MSVC decorated its C++ ones, so `0x000fd5f0` arrives as
    `??0COleUILinkInfo@@QAE@PAVCOleDocument@@@Z` and went into `obj.h` verbatim -- C2059 on the
    `?`. Any prototype has exactly one symbol, the last token before the argument list, so that is
    what gets replaced when the `FUN_` spelling does not match.
    """
    renamed = re.sub(r"\bFUN_[0-9A-Fa-f]{8}\b", name, proto)
    if renamed != proto:
        return renamed
    head, paren, rest = proto.partition("(")
    cut = head.rstrip()
    space = max(cut.rfind(" "), cut.rfind("\t"))
    if space < 0:
        return proto
    return cut[: space + 1] + name + paren + rest


def ssewave_probe(dossier):
    """`probe.cpp`: one row for the probe table, folding only the words the body writes."""
    shape, recipe = dossier["shape"], dossier["recipe"]
    name, va, ns = dossier["name"], dossier["va"], dossier["ns"]
    pops, echo = shape["pops"], ssewave_echo(dossier["body"])
    span = ssewave_span(recipe)
    words = ssewave_words(shape)
    args = ssewave_probe_args(pops)
    prefix = "const uint32_t answer = " if echo else ""
    head = prefix + f"rc::guest_thiscall{pops}(0x{va:08X}u)(self.va"
    call_lines, current = [], head
    for value in args:
        piece = ", " + value
        if len("         " + current + piece) + 1 > 94 and not current.endswith("self.va"):
            call_lines.append(current + ",")
            current = "    " + value
        else:
            current += piece
    call_lines.append(current + ")")
    lines = [f"      {{0x{va:08X}u, \"{name}\",", "       [&] {"]
    lines += ssewave_comment(
        f"Answer a tag sequence, not an address: the words this body writes have to fold to the "
        f"same value before and after the installation. `{span:#x}` bytes is the recipe's block, "
        f"so the fold covers words "
        + ", ".join(str(word) for word in words)
        + " and nothing the body never writes.", indent="         ")
    lines.append(f"         Scratch self({span:#x});")
    lines.append("         for (size_t i = 0; i < self.words.size(); ++i) {")
    lines.append("           self.words[i] = 0xCDCDCDCDu;")
    lines.append("         }")
    redirect = recipe.get("redirect") or {}
    if redirect:
        lines += ssewave_comment(
            f"`{redirect['target']:#010x}` is stubbed here exactly as in the comparator above: "
            f"the tag folds how many times it was called and the receiver it was handed, so an "
            f"installation that skips the call, or calls it with something that is not this "
            f"object, changes the tag and fails.", indent="         ")
        lines.append(f"         teb_stand::CodeSwap callee(0x{redirect['target']:08X}u,")
        lines.append(f"            teb_stand::CalleeEntry(teb_stand::{redirect['stub']}));")
        lines.append("         teb_stand::g_callee.reset(0x5A5A5A5Au);")
    lines.append("         " + call_lines[0])
    lines += ["         " + line for line in call_lines[1:]]
    lines[-1] += ";"
    terms = []
    for index, word in enumerate(words):
        term = f"self.words[{word}]"
        if index == 0:
            terms.append(term)
        else:
            shift = SSEWAVE_SHIFTS[(index - 1) % len(SSEWAVE_SHIFTS)]
            terms.append(f"({term} << {shift})")
    if echo:
        terms.append("(answer == self.va ? 0x5A5A5A5Au : 0xDEAD0001u)")
    if redirect:
        lines.append("         const bool once = teb_stand::g_callee.calls == 1u &&")
        lines.append("             teb_stand::g_callee.arg0 == self.va;")
        terms.append("(once ? 0x5A5A5A5Bu : 0xDEAD0002u)")
    lines += ssewave_fold(terms, "         ")
    lines.append("       }},")
    return "\n".join(lines) + "\n"


def ssewave_fold(terms, indent, width=94):
    """`return a ^ b ^ c;` wrapped so a six-word fold stays readable and inside the column."""
    chunks, current = [], "return "
    for index, term in enumerate(terms):
        piece = term if index == 0 else f" ^ {term}"
        if current.strip() != "return" and len(indent + current + piece) > width:
            chunks.append(current.rstrip())
            current = "       ^ " + term
        else:
            current += piece
    chunks.append(current)
    out = [indent + chunk for chunk in chunks]
    out[-1] += ";"
    return out


def ssewave_probe_args(pops):
    """Distinct words for the probe call: a swapped mapping must change the answer."""
    if pops == 0:
        return []
    if pops == 1:
        return ["0x3F800000u"]
    return [f"0x{0x11 * (index + 1):02X}u" for index in range(pops)]


def ssewave_mutate(dossier):
    """`mutate.txt`: the recipe's mutation rows in `cycle.py mutate --from-file` spelling."""
    rows = dossier["recipe"].get("mutations") or []
    return "\n".join(rows) + ("\n" if rows else "")


def ssewave_evidence(dossier):
    """`evidence.md`: the `## EV-XXXX` section `book --target` appends to EVIDENCE.md."""
    shape, recipe = dossier["shape"], dossier["recipe"]
    name, va, ns = dossier["name"], dossier["va"], dossier["ns"]
    pops, echo = shape["pops"], ssewave_echo(dossier["body"])
    span = ssewave_span(recipe)
    deepest, blind = ssewave_callee(recipe)
    end = max(effect["disp"] + effect["width"] for effect in shape["stores"])
    abi = f"kThiscall{pops}"
    if echo:
        headline = f"{len(shape['stores'])} word(s), answer echoed back"
    else:
        headline = f"{len(shape['stores'])} word(s), no answer"
    store_list = ", ".join(f"`+{effect['disp']:#04x}`/{effect['width']} B"
                           for effect in shape["stores"])
    lines = [f"## EV-{dossier['ev']:04d} -- `{name}` ({va:#010x}): {headline}", ""]
    lines += [textwrap.fill(
        f"`{va:#010x}` is {dossier['size']} bytes and {len(dossier['insns'])} instructions, one "
        f"body of the `{SSEWAVE_FAMILY}` family (`{shape['variant']}`): "
        f"{len(shape['stores'])} store(s) into the receiver at {store_list}, "
        f"{'the object echoed back through EAX' if echo else 'no answer written at all'}, and "
        f"`{abi}` from the epilogue. The recipe this was written from is `accel.py shape "
        f"{va:#010x}`, which is also where the block size and the case grid below come from.",
        width=100)]
    lines += ["", "| VA | name | bytes | ABI from the epilogue | stack words | stores |",
              "|---|---|---|---|---|---|",
              f"| `{va:#010x}` | `{name}` | {dossier['size']} | `{abi}` | {pops} | "
              f"{len(shape['stores'])} |", ""]
    lines += ["### What the bytes show", "",
              "| address | bytes | instruction |", "|---|---|---|"]
    for insn in dossier["insns"]:
        text = f"{insn.mnemonic} {insn.op_str}".strip().replace("|", "\\|")
        lines.append(f"| `{insn.address:#010x}` | `{insn.bytes.hex(' ')}` | `{text}` |")
    lines += ["", "The stores the recipe reads off that listing, in order:", "",
              "| # | offset | width | value | instruction |", "|---|---|---|---|---|"]
    for index, effect in enumerate(shape["stores"], 1):
        value = effect["value"]
        if value.get("kind") == "imm":
            spelled = f"the literal `{value['value']:#x}`"
        elif value.get("kind") == "arg":
            spelled = f"stack word {value.get('index', '?')}"
        elif value.get("kind") == "sse-op":
            spelled = (f"`{value['op'].upper()}` of two words, kept in XMM "
                       f"(temporary `{value.get('serial', '?')}`)")
        elif value.get("kind") == "field":
            spelled = (f"the word of the object read earlier at `+{value['disp']:#04x}` "
                       f"(load `{value.get('load', '?')}`)")
        else:
            spelled = f"a `{value.get('kind', 'unknown')}` value (see the body)"
        text = effect["text"].replace("|", "\\|")
        lines.append(f"| {index} | `+{effect['disp']:#04x}` | {effect['width']} | {spelled} | "
                     f"`{text}` |")
    lines += ["", "### The stand", ""]
    lines += ssewave_wrap(
        f"block `{span:#x}` bytes, {span // 4} words, while the body writes up to `+{end:#x}`: "
        f"the slack is what turns an over-store into a counted mismatch instead of a fault.")
    if deepest is not None:
        lines += ssewave_wrap(f"the direct callee reaches `+{deepest:#x}` of the object, which the "
                              f"block has to cover as well.")
    if blind:
        lines += ssewave_wrap(
            "the direct callee(s) " + ", ".join(f"`{target:#010x}`" for target in blind)
            + " are not in this image: what they write into the receiver is unknown, so the block "
              "size is a lower bound there.")
    if pops == 0:
        lines += ssewave_wrap(
            "three fills (`0xCDCDCDCD`, a per-word `0x11111111 * (i + 1)`, zero): the first "
            "catches a missing store, the second an offset, the third a byte store that copies "
            "its seed instead of writing 1 or 0.")
    elif pops == 1:
        lines += ssewave_wrap(
            "five raw words (`+0`, `1.0f`, `-0`, a NaN payload, all ones) for the one stack word: "
            "the argument is the only source of the stored value.")
    else:
        lines += ssewave_wrap(f"four rows of {pops} distinct words: a uniform grid hides a swapped "
                              f"mapping between two arguments.")
    if echo:
        lines += ssewave_wrap("the answer is compared per side (`answer == object.va`): a body "
                              "that stores without echoing the object fails, and no address "
                              "crosses sides.")
    else:
        lines += ssewave_wrap("EAX is never written, so the answer is not the contract: the "
                              "comparator casts it to `void` on both sides and the block is the "
                              "whole observation.")
    lines += ["", "### Traps", ""]
    lines += ssewave_wrap(ssewave_trap(recipe, lead=False), first="1. ", then="   ")
    trap_index = 2
    widths = {effect["width"] for effect in shape["stores"]}
    if widths - {4}:
        lines += ssewave_wrap(
            f"**Mixed widths.** {' and '.join(str(width) for width in sorted(widths))} bytes "
            f"are written, and a `guest::ref<uint8_t>` leaves three quarters of its word on the "
            f"filler: only the whole-block compare sees that, a field compare would not.",
            first=f"{trap_index}. ", then="   ")
        trap_index += 1
    if blind:
        lines += ssewave_wrap(
            "**An unread callee.** " + ", ".join(f"`{target:#010x}`" for target in blind)
            + " is guest code both sides run, so it agrees for free -- unless it writes into the "
              "receiver, which the block size then has to cover.", first=f"{trap_index}. ",
            then="   ")
        trap_index += 1
    if not echo:
        lines += ssewave_wrap(
            "**No answer.** The body never writes EAX, so what a caller reads back is whatever "
            "was there: a comparator that compared the return would compare the fixture's own "
            "garbage (EV-0439).", first=f"{trap_index}. ", then="   ")
    lines += ["", "### What a human still checks before `wire`", ""]
    for index, item in enumerate(ssewave_residue(dossier), 1):
        lines += ssewave_wrap(item, first=f"{index}. ", then="   ")
    lines.append("")
    return "\n".join(lines)


def ssewave_arg_read(dossier):
    """The deepest `[ebp + k]` the body reads, and whether the epilogue's `ret N` covers it.

    Arguments live at `[ebp+8]` and up, so a body ending in `ret 4k` (`k` word(s) popped) must
    not address anything deeper than `[ebp + 4 + 4k]`. This is the body against itself: no
    caller is read, and a disagreement would mean `shape` and the epilogue describe two
    different functions. `(0, True)` means the body reads no argument at all, which leaves the
    number of words undecided rather than wrong.
    """
    deepest = 0
    for insn in dossier["insns"]:
        for match in re.finditer(r"\[ebp \+ (0x[0-9a-fA-F]+|\d+)\]", insn.op_str.lower()):
            deepest = max(deepest, int(match.group(1), 0))
    pops = dossier["shape"]["pops"]
    return deepest, deepest <= 4 + pops * 4


def ssewave_residue(dossier):
    """The steps that stay manual for this body, as concrete sentences rather than a checklist."""
    shape, recipe = dossier["shape"], dossier["recipe"]
    va, name = dossier["va"], dossier["name"]
    pops, echo = shape["pops"], ssewave_echo(dossier["body"])
    blind = ssewave_callee(recipe)[1]
    deepest, consistent = ssewave_arg_read(dossier)
    if not consistent:
        head = (f"**The body contradicts its own epilogue.** It reads `[ebp + {deepest:#x}]` "
                f"but `ret {pops * 4}` pops {pops} word(s), so `{recipe['signature'][0]}` "
                f"({recipe['signature'][1]}) cannot be both. Read the listing of `{va:#010x}` "
                f"before anything else: this is a defect in the body text, not in the caller.")
    elif not deepest and pops:
        head = (f"The body pops {pops} word(s) it never reads. That is legal code, but the count "
                f"then rests on the callers alone, so read them before trusting "
                f"`{recipe['signature'][0]}` ({recipe['signature'][1]}).")
    elif not deepest:
        head = (f"No argument is read and the epilogue is a bare `ret`, so the caller cleans the "
                f"stack: how many words it pushed changes neither the convention nor what the "
                f"body does, and `{recipe['signature'][0]}` ({recipe['signature'][1]}) takes none.")
    else:
        head = (f"The arguments are settled locally: the deepest read is `[ebp + {deepest:#x}]` "
                f"and `ret {pops * 4}` pops {pops} word(s), which covers it, so "
                f"`{recipe['signature'][0]}` ({recipe['signature'][1]}) agrees with the body "
                f"without a caller being read. What stays open is what each word means, not how "
                f"many there are; the stand enters the original through "
                f"`{ssewave_param(shape)[0]}`, so a wrong pop count still fails there.")
    items = [head,
             f"Confirm the store order and the offsets against the listing of `{va:#010x}`: the "
             f"body text is `shape`'s, and `shape` reads the displacements, not the callers' "
             f"intent."]
    if any(effect["value"].get("kind") == "arg" for effect in shape["stores"]):
        items.append("Confirm which stack word each store takes: `shape` assigns them in listing "
                     "order, and a body that reads them out of order still stores the right "
                     "number of words.")
    if blind:
        items.append("Read " + ", ".join(f"`{target:#010x}`" for target in blind)
                     + " yourself: it is not in the image, so what it writes into the receiver "
                       "is unknown and the block size may be one word short.")
    if not echo:
        items.append("Check that no caller reads EAX after the call: the body writes none, and "
                     "the comparator pins the translation's answer to 0 while casting the "
                     "original's away.")
    items.append(f"Run `python tools/scripts/accel.py wire {va:#010x}` (comparator "
                 f"`{ssewave_comparator_name(name)}`, probe `{name}`), then the Release build, "
                 f"`recomp.py diff` and `recomp.py check`, then the three `mutate` rows in "
                 f"`mutate.txt` -- the stand is the only thing that decides whether the body is "
                 f"right.")
    return items


def ssewave_todo(dossier):
    """`todo.md`: the `- [x] EV-XXXX` entry `book --target` inserts into TODO.md."""
    shape = dossier["shape"]
    va, name = dossier["va"], dossier["name"]
    pops, echo = shape["pops"], ssewave_echo(dossier["body"])
    deepest, blind = ssewave_callee(dossier["recipe"])
    redirect = (dossier["recipe"] or {}).get("redirect")
    span = ssewave_span(dossier["recipe"])
    end = max(effect["disp"] + effect["width"] for effect in shape["stores"])
    text = (f"EV-{dossier['ev']:04d} -- `{name}` (`{va:#010x}`, {dossier['size']} B, "
            f"{len(dossier['insns'])} insns, `kThiscall{pops}`) is one body of the "
            f"`{SSEWAVE_FAMILY}` crop: {len(shape['stores'])} store(s) into `self`, "
            f"`{shape['variant']}`, "
            f"{'the object echoed back' if echo else 'no answer written'}, and the recipe's block "
            f"is {span:#x} bytes for a body that reaches `+{end:#x}`. The comparator is the "
            f"shipped EV-0447 shape -- one `Scratch` per side, whole-block word compare, raw bit "
            f"patterns as cases -- with the recipe's own numbers, and the probe folds only the "
            f"words the body writes.")
    if blind:
        text += (" The direct callee(s) " + ", ".join(f"`{target:#010x}`" for target in blind)
                 + " are not in this image, so the block size is a lower bound there.")
    elif redirect:
        text += (f" Its callee `{redirect['target']:#010x}` is replaced on both sides by "
                 f"`teb_stand::{redirect['stub']}` -- a clean block cannot fuel that chain -- so "
                 f"the stand measures the call and the receiver instead of the callee's writes.")
    elif deepest is not None:
        text += f" The direct callee is guest code both sides run and reaches `+{deepest:#x}`."
    text += " Written by `accel.py ssewave` from the `shape` recipe; the stand is what decides."
    return "\n".join(ssewave_wrap(text, width=100, first="- [x] ", then="  ")) + "\n"


def ssewave_comparator_text_problems(comparator, dossier):
    """Static checks on the generated comparator: it must be what `wire` expects to read."""
    problems = []
    shape = dossier["shape"]
    span = ssewave_span(dossier["recipe"])
    if comparator_param(comparator) is None:
        problems.append("the comparator's first parameter is not the bare alias `wire` rewrites")
    if comparator_name(comparator) != ssewave_comparator_name(dossier["name"]):
        problems.append("the comparator is not named "
                        f"`{ssewave_comparator_name(dossier['name'])}`")
    if comparator.count("Scratch want(") != 1 or comparator.count("Scratch have(") != 1:
        problems.append("the comparator does not declare exactly one block per side")
    for found in re.findall(r"Scratch (?:want|have)\((0x[0-9A-Fa-f]+)\)", comparator):
        if int(found, 16) != span:
            problems.append(f"a block is `{found}`, the recipe states `{span:#x}`")
    if comparator.count("kMaxPrint") < 1:
        problems.append("the comparator prints every mismatch instead of the first few")
    if "reinterpret_cast" in comparator or "0x0000000000" in comparator:
        problems.append("the comparator carries an address")
    if (ssewave_echo(dossier["body"]) or (dossier["recipe"] or {}).get("redirect")) \
            and "ExpectContract" not in comparator:
        problems.append("the stand has an answer or a callee to check and the comparator states "
                        "no `ExpectContract`")
    if not ssewave_echo(dossier["body"]) and not (dossier["recipe"] or {}).get("redirect") \
            and "ExpectContract" in comparator:
        problems.append("the body writes no answer and calls nothing the stand stubs, and the "
                        "comparator compares a contract anyway")
    if ssewave_param(shape)[1] and ssewave_param(shape)[1] not in comparator:
        problems.append("the comparator uses an alias `diff.cpp` does not declare and does not "
                        "declare it itself")
    return problems


def ssewave_code_line_problems(name, text):
    """No generated file may carry prose outside a comment.

    This class has already produced one defect: the probe's comment helper stripped its own `//`,
    left the sentence inside the lambda, and every probe would have been a compile error. Every
    code line in these two files ends in an operator, a bracket or a backslash continuation; a
    sentence ends in a word or a full stop. Trailing `//` comments are cut first, because a row
    like `0x00000000u,  // zero` is a code line that ends in prose.
    """
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        code = stripped.split("//")[0].rstrip()
        if code and code[-1] not in "{};,()[]<>=+-*/^|&?:.\\":
            problems.append(f"{name}:{number} is neither a statement nor a comment: "
                            f"`{code[:60]}`")
    return problems


def ssewave_probe_text_problems(probe, dossier):
    """Static checks on the generated probe row."""
    problems = []
    entry = PROBE_ENTRY.search(probe)
    if entry is None:
        problems.append("the probe is not a `{0xVA, \"name\", ...}` entry")
        return problems
    if int(entry.group(1), 16) != dossier["va"]:
        problems.append(f"the probe is keyed on `0x{entry.group(1)}`")
    if entry.group(2) != dossier["name"]:
        problems.append(f"the probe names `{entry.group(2)}`")
    pops = dossier["shape"]["pops"]
    if f"rc::guest_thiscall{pops}(" not in probe:
        problems.append(f"the probe does not enter the original through `guest_thiscall{pops}`")
    if not probe.lstrip().startswith("{"):
        problems.append("the probe row is not indented as a table entry")
    return problems


def ssewave_write(dossier, work, dry_run):
    """Writes the six files, re-reads them and checks them. (problems, written)."""
    texts = {"body.cpp": ssewave_body(dossier),
             "comparator.cpp": ssewave_comparator(dossier),
             "probe.cpp": ssewave_probe(dossier),
             "evidence.md": ssewave_evidence(dossier),
             "todo.md": ssewave_todo(dossier),
             "mutate.txt": ssewave_mutate(dossier)}
    problems = ssewave_verify(dossier, texts)
    if problems:
        return problems, False
    if not dry_run:
        work.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            write_bytes(work / name, text.replace("\r\n", "\n").encode("utf-8"))
        # Re-read what actually landed: the check above ran on the strings in memory, and the
        # point of the exercise is that the file on disk says the same thing.
        back = {name: (work / name).read_bytes().decode("utf-8") for name in texts}
        for name, text in texts.items():
            if back[name] != text.replace("\r\n", "\n"):
                problems.append(f"{name} did not round-trip to disk")
        if problems:
            return problems, False
    return [], True


def ssewave_verify(dossier, texts):
    """Every check the dossier has to pass before it is reported written."""
    shape, recipe, body = dossier["shape"], dossier["recipe"], dossier["body"]
    problems = []
    arg_deepest, arg_consistent = ssewave_arg_read(dossier)
    if not arg_consistent:
        problems.append(f"the body reads `[ebp + {arg_deepest:#x}]` but `ret "
                        f"{shape['pops'] * 4}` pops {shape['pops']} word(s): the declaration and "
                        f"the epilogue contradict each other")
    written = texts["body.cpp"]
    if recipe["signature"][0] not in written:
        problems.append("body.cpp does not carry the recipe's declaration")
    joined = "\n".join("  " + line for line in body)
    if joined not in written:
        problems.append("body.cpp does not carry the body lines `shape` printed, unchanged")
    for row in recipe.get("mutations") or []:
        if "=>" not in row:
            problems.append(f"the mutation row `{row}` is not `old=>new`")
            continue
        left, right = row.split("=>", 1)
        if not left.strip() or not right.strip() or left == right:
            problems.append(f"the mutation row `{row}` changes nothing")
        elif body_text_count(body, left) != 1:
            problems.append(f"the mutation anchor `{left.strip()}` occurs "
                            f"{body_text_count(body, left)} time(s) in the body")
    span = ssewave_span(recipe)
    if span is None:
        problems.append("the recipe does not state a block size")
    else:
        end, reads = sse_move_reach(shape)
        if span <= max(end, reads):
            problems.append(f"the block is {span:#x}, not larger than the deepest word the body "
                            f"touches (+{max(end, reads):#x})")
        deepest, blind = ssewave_callee(recipe)
        if deepest is not None and span <= deepest:
            problems.append(f"the block is {span:#x}, not larger than the callee's reaches "
                            f"+{deepest:#x}")
        if not blind and (span - end) < 8:
            problems.append(f"the block is {span:#x} for a deepest store of +{end:#x}: less than "
                            f"one word of slack, so an over-store faults instead of mismatching")
    problems.extend(ssewave_comparator_text_problems(texts["comparator.cpp"], dossier))
    problems.extend(ssewave_probe_text_problems(texts["probe.cpp"], dossier))
    problems.extend(ssewave_code_line_problems("comparator.cpp", texts["comparator.cpp"]))
    problems.extend(ssewave_code_line_problems("probe.cpp", texts["probe.cpp"]))
    evidence = texts["evidence.md"]
    if not evidence.startswith(f"## EV-{dossier['ev']:04d} -- "):
        problems.append("evidence.md does not start with its `## EV-XXXX -- ` heading")
    if dossier["name"] not in evidence or f"{dossier['va']:#010x}" not in evidence:
        problems.append("evidence.md does not name the body")
    todo = texts["todo.md"]
    if not todo.startswith(f"- [x] EV-{dossier['ev']:04d} -- "):
        problems.append("todo.md does not start with its `- [x] EV-XXXX -- ` entry")
    rows = (texts["mutate.txt"].splitlines() if texts["mutate.txt"] else [])
    if not 1 <= len(rows) <= 3:
        problems.append(f"mutate.txt has {len(rows)} row(s): `mutate` wants one to three")
    for text in texts.values():
        if "\r" in text or "\t" in text:
            problems.append("a generated file carries a CR or a tab")
            break
    return problems


def body_text_count(body, left):
    """How often `left` occurs in the body, which is what makes a mutation row unambiguous."""
    return sum(1 for line in body if left.strip() in line)


def ssewave_plan(items, refusals, truncated, pool, ev_first, args):
    """Prints what the run is about to do, before it writes anything."""
    total_bytes = sum(item["dossier"]["size"] for item in items)
    print(f"[ssewave] family `{SSEWAVE_FAMILY}`, namespace `{args.ns}`, {pool} eligible body(ies) "
          f"after `--min-callers {args.min_callers} --max-size {args.max_size}`, "
          f"{len(items)} selected")
    print(f"[ssewave] {total_bytes} byte(s) of guest code, "
          f"{total_bytes // max(len(items), 1)} byte(s) on average")
    if items:
        print(f"[ssewave] EV-{ev_first:04d}..EV-{ev_first + len(items) - 1:04d} "
              f"({len(items)} id(s), one per body)")
    grid = {}
    for item in items:
        facts = item["dossier"]["shape"]
        key = (facts["pops"], len(facts["calls"]))
        grid[key] = grid.get(key, 0) + 1
    if grid:
        print("[ssewave] pops/calls: " + ", ".join(f"{pops}/{calls} {count}"
                                                 for (pops, calls), count in sorted(grid.items())))
    stores = [len(item["dossier"]["shape"]["stores"]) for item in items]
    if stores:
        print(f"[ssewave] stores per body: {min(stores)}..{max(stores)}, "
              f"widest block {max(ssewave_span(item['dossier']['recipe']) for item in items):#x}")
    byte_stores = sum(1 for item in items
                      if any(effect["width"] != 4
                             for effect in item["dossier"]["shape"]["stores"]))
    blind = sum(1 for item in items if ssewave_callee(item["dossier"]["recipe"])[1])
    echo = sum(1 for item in items if ssewave_echo(item["dossier"]["body"]))
    reads = [(item["dossier"], ssewave_arg_read(item["dossier"])) for item in items]
    settled = sum(1 for _d, (deepest, ok) in reads if ok and deepest)
    silent = sum(1 for doss, (deepest, _ok) in reads if not deepest and not doss["shape"]["pops"])
    contested = len(items) - settled - silent
    print(f"[ssewave] arguments: {settled} settled by the body against its own `ret N`, "
          f"{silent} that read none and pop none (the caller cleans, the count cannot matter), "
          f"{contested} that need a caller")
    print(f"[ssewave] human residue: {contested} caller checks, {len(items) - echo} "
          f"no-answer checks, {byte_stores} with mixed widths, {blind} with a callee outside the "
          f"image")
    for va, reason in refusals:
        print(f"[ssewave] refused {va:#010x}: {reason}", file=sys.stderr)
    print(f"[ssewave] {len(refusals)} refused, {len(items)} to generate, {truncated} beyond "
          f"`--limit`")


def ssewave_unscaffold(va, name, ns):
    """Takes back everything `cycle.py scaffold` wrote for one body. (problems, removed).

    A crop member has exactly four traces -- the `.cpp`, the header's prototype, its `extern` and
    the registry pair -- plus the `CMakeLists` line, and putting them all back is the only way a
    body the diff names can leave the tree green: the stand is the oracle (AGENTS.md §7.2), so a
    mismatch means that body is not translated, and a half-removed scaffold turns one mismatch
    into a tree that does not build.
    """
    info = cycle.translations().get(va)
    symbol = "kInfo" + name.replace("RCF_", "").replace("_", "")
    problems, removed = [], []
    if info is None:
        problems.append("no manifest: the .cpp was left where it is")
        cpp_name = None
    else:
        cpp = Path(info["path"])
        cpp_name = cpp.name
        cpp.unlink()
        removed.append(cpp_name)
    header = cycle.FUNC_DIR / cycle.NS_HEADER[ns]
    lines = header.read_text(encoding="utf-8").split("\n")
    extern_line = f"extern const Function {symbol};"
    extern_at = next((index for index, line in enumerate(lines) if line == extern_line), None)
    if extern_at is None:
        problems.append(f"{header.name} has no `{extern_line}`")
    else:
        # `cmd_scaffold` writes the block as comment, prototype, extern and a blank line, so it
        # is taken back as one unit: removing the pieces one at a time would leave the blank
        # line behind and a double gap between two neighbours. The comment is keyed on the
        # address and therefore identifies the block whatever the prototype spells:
        # `0x000fd5f0` arrived decorated (`??0COleUILinkInfo@@QAE@PAVCOleDocument@@@Z`), so
        # matching the symbol left the comment and the prototype behind.
        start = extern_at
        if start >= 2 and lines[start - 2].startswith(f"// {va:#010x}"):
            start -= 2
        elif start >= 2 and lines[start - 1].startswith(f"// {va:#010x}"):
            start -= 1
        end = extern_at + 1
        if end < len(lines) and lines[end] == "":
            end += 1
        del lines[start:end]
        write_text(header, "\n".join(lines))
        removed.append("header")
        if any(line.startswith(f"// {va:#010x}") for line in lines):
            problems.append(f"{header.name} still names {va:#010x}: the block was not whole")
    registry = cycle.REGISTRY.read_text(encoding="utf-8")
    pair = (f"    {{&{ns}::{symbol},\n"
            f"     reinterpret_cast<void*>(&{ns}::{name})}},")
    if pair in registry:
        write_text(cycle.REGISTRY, registry.replace(pair + "\n", "", 1))
        removed.append("registry")
    else:
        problems.append(f"{cycle.REGISTRY.name} has no `{symbol}` row")
    entry = f"  src/recomp/functions/{cpp_name}" if cpp_name else None
    cmake = cycle.CMAKE.read_text(encoding="utf-8")
    if entry and f"\n{entry}\n" in cmake:
        write_text(cycle.CMAKE, cmake.replace(f"\n{entry}\n", "\n", 1))
        removed.append("cmake")
    elif entry:
        problems.append(f"{cycle.CMAKE.name} has no `{cpp_name}` line")
    return problems, removed


def ssewave_rewire(members, original, known, comparator_fn=None, probe_fn=None):
    """`diff.cpp` rebuilt from `original` with the rows of `members` that can be wired.

    `wire_text` is pure, so the batch is rebuilt from the pre-batch text every time a body is
    taken back out: the survivors never depend on what the rejected ones left behind, and there
    is exactly one write of the file per attempt.

    The comparator and the probe come from the lane that selected the members: `ssewave` reads
    them off its recipe, `dtorwave` off the two destructor templates, and `wire_text` only ever
    sees finished text — which is what makes one batch step serve both crops.
    """
    comparator_fn = comparator_fn or ssewave_comparator
    probe_fn = probe_fn or ssewave_probe
    text, wired, failed = original, [], []
    for member in members:
        dossier = member["dossier"]
        info = known.get(dossier["va"])
        if info is None:
            failed.append((dossier["va"], "the manifest disappeared"))
            continue
        tpl = cycle.stand_templates(info)
        if tpl is None:
            failed.append((dossier["va"], "no listing for the stand"))
            continue
        updated, problems = wire_text(text, info, tpl, comparator_fn(dossier),
                                      probe_fn(dossier), tpl["totals"], tpl["group"])
        if problems:
            failed.append((dossier["va"], "; ".join(problems)))
            continue
        text = updated
        wired.append(dict(member, tpl=tpl, info=info))
    return text, wired, failed


def ssewave_book(va):
    """One in-process `accel.py book --target <va>`, without the figures.

    The figures are the same for a whole batch and `cycle.py sync` reads every translation, so a
    crop that booked 330 bodies would re-measure 330 times to print the same line. The two
    checks that read those figures are skipped for the same reason: `progress.py --check` and
    `preflight` would each fail on the *previous* body's numbers and report twelve FAILs the
    batch then satisfies itself by measuring once at the end.
    """
    args = argparse.Namespace(target=f"{va:#010x}", evidence=None, todo=None, dry_run=False,
                              skip_sync=True, skip_docs=True, skip_checks=True)
    return cmd_book(args)


def ssewave_rollback(survivors, original, label, reason):
    """Takes the whole batch back out: every member unscaffolded, `diff.cpp` restored.

    A batch that does not build, or whose stand dies without a `MISMATCH` line, is not a set of
    bodies to report — it is a tree that has to be handed back the way it was found. EV-0516's
    batch is why this exists: twelve bodies called a guest constructor that reads the unset
    manager at `[0x0045BD34]`, the stand faulted at `0x0018B64C` with no mismatch line at all,
    and the tree kept 32 unproven bodies wired until a human bisected it.
    """
    for member in survivors:
        try:
            details, removed = ssewave_unscaffold(member["va"], member["name"],
                                                  member["dossier"]["ns"])
        except OSError as error:
            print(f"[{label}] could not unscaffold {member['name']} ({member['va']:#010x}): "
                  f"{error}. The tree is inconsistent -- `git checkout -- CMakeLists.txt "
                  f"src/recomp/diff src/recomp/functions` restores it, `git clean -fd src` "
                  f"drops the bodies this batch wrote", file=sys.stderr)
            raise
        for detail in details:
            print(f"[{label}] unscaffold {member['va']:#010x}: {detail}", file=sys.stderr)
        print(f"[{label}] took back {member['name']} ({member['va']:#010x}): "
              f"{', '.join(removed) or 'nothing removed'}", file=sys.stderr)
    write_text(DIFF_CPP, original)
    print(f"[{label}] {reason}: the tree is back to its pre-batch text and every member is "
          f"unscaffolded, because a batch that cannot be stood is not a mismatch to report, it "
          f"is a tree that has to be handed back whole", file=sys.stderr)
    return None


def ssewave_place(items, book=False, label="ssewave", comparator_fn=None, probe_fn=None):
    """Scaffold, fill, wire and stand a whole batch: one `diff.cpp` write and one build.

    A crop member costs four mechanical steps -- `cycle.py scaffold`, the body, `wire`'s five
    insertions and `book` -- and the only expensive one is the Release build plus the diff, so the
    batch pays that once instead of once per body. `wire_text` is a pure function over text and
    every insertion point it needs is written by the scaffold, which is what makes the batch
    possible at all; a body `recomp.py diff` names is unscaffolded and the file is rebuilt from
    the survivors, because the stand decides and a rejected body leaves no trace.

    The three scaffold inputs come from the dossier: `ssewave` derives them from its recipe, and
    a lane whose bodies `shape` refuses (`dtorwave`) states them itself, so `proto`, `summary`
    and `abi` are read from the dossier when the lane wrote them.
    """
    comparator_fn = comparator_fn or ssewave_comparator
    probe_fn = probe_fn or ssewave_probe
    dossiers = [item["dossier"] for item in items]
    original = read_text(DIFF_CPP)
    if prefetch_listings([dossier["va"] for dossier in dossiers], label) != 0:
        return None
    known = cycle.translations()
    members, failed = [], []
    for dossier in dossiers:
        va = dossier["va"]
        if va in known:
            print(f"[{label}] {va:#010x} is already translated")
            continue
        shape, recipe = dossier.get("shape"), dossier.get("recipe")
        proto = dossier.get("proto") or ssewave_rename(recipe["signature"][0], dossier["name"])
        summary = dossier.get("summary") or (
            f"EV-{dossier['ev']:04d} -- `{SSEWAVE_FAMILY}` (`{shape['variant']}`): "
            f"{len(shape['stores'])} store(s), {shape['pops']} stack word(s).")
        abi = dossier.get("abi") or "kThiscall%d" % shape["pops"]
        # `decl` is the same prototype with a trailing comment the header keeps; `proto` stays
        # bare because `write_body` parses the parameter list out of it.
        proc = run_tool("cycle.py", "scaffold", f"{va:#010x}", "--name", dossier["name"],
                        "--ns", dossier["ns"], "--ev", f"EV-{dossier['ev']:04d}",
                        "--abi", abi, "--proto", dossier.get("decl") or proto,
                        "--summary", summary)
        if proc.returncode != 0:
            print(f"[{label}] scaffold {va:#010x} failed:\n{proc.stdout}{proc.stderr}")
            failed.append((va, "scaffold"))
            continue
        path, decl = write_body(va, proto, silence_unused_parameters(proto, dossier["body"]))
        if path is None:
            print(f"[{label}] body {va:#010x} failed: {decl}")
            failed.append((va, "body"))
            continue
        members.append({"va": va, "name": dossier["name"], "dossier": dossier})
        print(f"[{label}] body {va:#010x}: {Path(path).name} -> {decl}")
    if not members:
        print(f"[{label}] nothing placed")
        return None

    text, survivors, problems = ssewave_rewire(members, original, cycle.translations(),
                                               comparator_fn, probe_fn)
    for va, why in problems:
        print(f"[{label}] {va:#010x} cannot be wired: {why}", file=sys.stderr)
        failed.append((va, "wire"))
        details, _removed = ssewave_unscaffold(va, next(m["name"] for m in members
                                                       if m["va"] == va),
                                              next(m["dossier"]["ns"] for m in members
                                                   if m["va"] == va))
        for detail in details:
            print(f"[{label}] unscaffold {va:#010x}: {detail}", file=sys.stderr)
    if not survivors:
        write_text(DIFF_CPP, original)
        print(f"[{label}] no member reached the stand")
        return None
    write_text(DIFF_CPP, text)

    for attempt in range(3):
        if not cycle.build():
            return ssewave_rollback(survivors, original, label, "the build failed")
        diff = run_tool("recomp.py", "diff", timeout=900)
        if diff.returncode == 0:
            break
        out, code = diff.stdout, diff.returncode
        culprits = {line.split()[1] for line in out.splitlines()
                    if line.strip().startswith("MISMATCH ") and len(line.split()) > 3}
        named = [member for member in survivors if member["name"] in culprits]
        if not named:
            # A fault (`C0000005`) kills the stand before it can print a `MISMATCH` line, so
            # there is nothing here to blame on one body: the batch goes back whole. The
            # reason is never in the tail alone -- `patch layer:` and the install counters are
            # printed before the family lines -- so the diagnostic lines are dug out whatever
            # their position and the head is kept beside the tail.
            diagnostic = [line for line in out.splitlines()
                          if any(mark in line for mark in (
                              "patch layer", "cannot build", "not installed", "patched ",
                              "FAIL", "fault", "FAULT", "trace", "exception", "0xC000",
                              "MISMATCH"))]
            print(f"[{label}] recomp.py diff failed (exit {code}) and printed no mismatch line:"
                  f"\n--- head ---\n{out[:1500]}"
                  f"\n--- diagnostic ---\n" + "\n".join(diagnostic[:40]) +
                  f"\n--- tail ---\n{out[-1500:]}", file=sys.stderr)
            return ssewave_rollback(survivors, original, label,
                                    "the stand died without naming a body")
        if attempt == 2:
            return ssewave_rollback(survivors, original, label,
                                    "three rebuilds each named a body to take back")
        for member in named:
            details, removed = ssewave_unscaffold(member["va"], member["name"],
                                                  member["dossier"]["ns"])
            for detail in details:
                print(f"[{label}] unscaffold {member['va']:#010x}: {detail}", file=sys.stderr)
            print(f"[{label}] took back {member['name']} ({member['va']:#010x}): "
                  f"{', '.join(removed) or 'nothing removed'}")
            failed.append((member["va"], "diff"))
        gone = {member["name"] for member in named}
        text, survivors, again = ssewave_rewire([member for member in survivors
                                                 if member["name"] not in gone],
                                                original, cycle.translations(),
                                                comparator_fn, probe_fn)
        failed += again
        write_text(DIFF_CPP, text)

    if book:
        for member in survivors:
            ssewave_book(member["va"])
        numbers = sync_numbers(write=True)
        if numbers:
            apply_figures(numbers, False)
    for member in survivors:
        print(f"[{label}] placed {member['va']:#010x} {member['name']}")
    print(f"[{label}] {len(survivors)} placed and standing, {len(failed)} failed")
    return survivors


def ssewave_rehearse(items, label="ssewave", comparator_fn=None, probe_fn=None):
    """Chain `wire_text` over the whole batch against the live `diff.cpp`, in memory only.

    `wire_text` refuses on any doubt and a refusal inside a batch costs a scaffold, a Release
    build and a rollback to discover; it is a pure function over text, so the same twelve members
    can be chained here in a second. Nothing is written: the text starts as a read of the current
    file, each member is inserted into the running copy, and the result is thrown away. A clean
    pass says the scaffold will produce every anchor the wire needs -- the build still decides
    whether the bodies are right.
    """
    if prefetch_listings([item["dossier"]["va"] for item in items], label) != 0:
        return 1
    comparator_fn = comparator_fn or ssewave_comparator
    probe_fn = probe_fn or ssewave_probe
    text, wired, refused = read_text(DIFF_CPP), [], []
    for item in items:
        dossier = item["dossier"]
        info = {"va": dossier["va"], "name": dossier["name"], "size": dossier["size"]}
        tpl = cycle.stand_templates(info)
        if tpl is None:
            refused.append((dossier["va"], "no guest signature: the listing is missing"))
            continue
        candidate, problems = wire_text(text, info, tpl, comparator_fn(dossier),
                                        probe_fn(dossier), tpl["totals"], tpl["group"])
        if candidate is None:
            refused.append((dossier["va"], "; ".join(problems)))
            continue
        text = candidate
        wired.append(dossier["va"])
    for va, why in refused:
        print(f"[{label}] {va:#010x} would be refused by the wire: {why}", file=sys.stderr)
    print(f"[{label}] rehearsal: {len(wired)} of {len(items)} member(s) reach the stand, "
          f"{len(text) - len(read_text(DIFF_CPP))} byte(s) of text")
    return 0 if not refused else 1


def cmd_ssewave(args):
    allow = {item.strip() for item in (args.allow or "").split(",") if item.strip()}
    only = {int(item.strip(), 16) for item in (args.only or "").split(",") if item.strip()}
    result, error = pick_rows(0, set(SSEWAVE_TIERS), args.min_callers, args.max_size, allow)
    if error:
        print(f"[ssewave] {error}")
        return 2
    cands, census, known = result
    selected = [item for item in cands
                if item["pattern"] == SSEWAVE_FAMILY and item["size"] >= PATCH_LEN]
    if only:
        # `--only` is the pilot switch: the pool's own order puts the lowest VA first, so a body
        # chosen for being the cheapest one to prove has no other way in.
        selected = [item for item in selected if item["va"] in only]
        missing = only - {item["va"] for item in selected}
        for va in sorted(missing):
            print(f"[ssewave] {va:#010x} is not in the pool's own selection: `accel.py pick "
                  f"--explain {va:#010x}` says why", file=sys.stderr)
    pool = len(selected)
    selected.sort(key=lambda item: (item["size"] < PATCH_LEN, item["va"]))
    refusals = []
    items = []
    used = {info["name"] for info in known.values()}
    while selected:
        item = selected.pop(0)
        va = item["va"]
        if va in known:
            refusals.append((va, f"already translated as {known[va]['name']}"))
            continue
        dossier, problem = shape_dossier(va, args.name)
        if dossier is None:
            refusals.append((va, problem[1]))
            continue
        if dossier["problem"] is not None:
            refusals.append((va, dossier["problem"][1]))
            continue
        shape, recipe = dossier["shape"], dossier["recipe"]
        if shape["id"] != SSEWAVE_FAMILY:
            refusals.append((va, f"`shape` reads it as `{shape['id']}`, not `{SSEWAVE_FAMILY}`"))
            continue
        if not recipe or not recipe.get("fixture"):
            refusals.append((va, "`shape` has no stand recipe for it"))
            continue
        if not shape["stores"]:
            refusals.append((va, "the body stores nothing into the receiver"))
            continue
        # A body that calls guest code needs a block its callee can consume, and the stand's
        # block is a clean fill: `0x000F1990` reads the manager at `[0x0045BD34]`, which is null
        # until the guest initialises it, and the stand faults at `0x0018B64C` instead of
        # reporting a case. `ssewave_redirect` replaces such a callee's entry on both sides with
        # a stub, which is what makes the call observable; a body whose call it cannot redirect
        # still needs a probe written against its callee.
        redirect = ssewave_redirect(shape, dossier["adapter"])
        if shape["calls"] and not redirect:
            targets = ", ".join("%#010x" % call["target"] for call in shape["calls"])
            refusals.append((va, f"its callee is not redirectable ({targets}): the stand needs a "
                                 "stub of that exact convention, and the body either calls more "
                                 "than one target or its callee pops arguments"))
            continue
        span = ssewave_span(recipe)
        end = max(effect["disp"] + effect["width"] for effect in shape["stores"])
        if span is None:
            refusals.append((va, "the recipe does not state a block size"))
            continue
        if span <= end:
            refusals.append((va, f"the recipe's block {span:#x} is not larger than its deepest "
                                 f"store +{end:#x}"))
            continue
        dossier["ev"] = 0
        dossier["ns"] = args.ns
        dossier["name"] = ssewave_name(va, ssewave_title(args.ns), known, used)
        used.add(dossier["name"])
        items.append({"dossier": dossier, "size": item["size"]})
    if args.limit is not None:
        truncated = max(len(items) - args.limit, 0)
        items = items[:args.limit]
    else:
        truncated = 0
    ev_first = args.ev_first
    if args.ev is not None:
        if len(items) > 1:
            print(f"[ssewave] `--ev {args.ev:04d}` names one id, but {len(items)} dossier(s) would "
                  f"each need a heading of their own: use `--ev-first` to allocate a block",
                  file=sys.stderr)
            return 2
        ev_first = args.ev
    existing = ssewave_existing_ids()
    if ev_first is None:
        ev_first = (max(existing) + 1) if existing else 1
    taken = sorted(set(range(ev_first, ev_first + len(items))) & existing)
    if taken:
        print(f"[ssewave] EV-{taken[0]:04d} is already in EVIDENCE.md: "
              f"`--ev-first {max(existing) + 1}` is the first free id", file=sys.stderr)
        return 2
    for index, item in enumerate(items):
        item["dossier"]["ev"] = ev_first + index
    ssewave_plan(items, refusals, truncated, pool, ev_first, args)
    stale = ssewave_stale(known)
    if stale:
        names = ", ".join(f"{va:#010x}" for va, _name in stale[:6])
        more = "" if len(stale) <= 6 else f", … and {len(stale) - 6} more"
        print(f"[ssewave] {len(stale)} dossier(s) in {WORK.relative_to(ROOT)}/<va>/ belong to a "
              f"body that is translated now and are not part of a crop any more: "
              f"{names}{more}")
    if args.dry_run:
        print("[ssewave] dry run: nothing written")
        return 0
    written = 0
    placed = []
    for item in items:
        dossier = item["dossier"]
        work = WORK / f"{dossier['va']:08x}"
        problems, good = ssewave_write(dossier, work, False)
        if not good:
            for problem in problems:
                print(f"[ssewave] {dossier['va']:#010x}: {problem}", file=sys.stderr)
            continue
        written += 1
        placed.append(item)
    print(f"[ssewave] wrote {written} dossier(s) into {WORK.relative_to(ROOT)}/<va>/")
    if written != len(items):
        print(f"[ssewave] {len(items) - written} refused by the self-check: see above",
              file=sys.stderr)
        return 1
    if args.rehearse:
        return ssewave_rehearse(placed, "ssewave")
    if not args.apply:
        print(f"[ssewave] EV-{ev_first:04d}..EV-{ev_first + len(items) - 1:04d} are not reserved "
              f"anywhere yet: `accel.py wire <va>` and `accel.py book --target <va>` claim one body "
              f"at a time, and EVIDENCE.md does not know these ids until the first `book` runs")
        return 0
    survivors = ssewave_place(placed, book=args.book)
    if survivors is None:
        print("[ssewave] the batch stopped before a clean stand: read the lines above, then "
              "`cycle.py gate` says whether the tree is clean", file=sys.stderr)
        return 1
    print(f"[ssewave] {len(survivors)} body(ies) placed and standing. Next: `cycle.py gate`, "
          f"then one commit, then the next batch")
    return 0


def ssewave_stale(known):
    """Dossier directories a crop wrote earlier whose body has since been translated."""
    if not WORK.is_dir():
        return []
    stale = []
    for directory in sorted(WORK.iterdir()):
        if not directory.is_dir() or not re.fullmatch(r"[0-9a-f]{8}", directory.name):
            continue
        names = {item.name for item in directory.iterdir()}
        if not set(SSEWAVE_FILES) <= names:
            continue
        va = int(directory.name, 16)
        if va in known:
            stale.append((va, known[va]["name"]))
    return stale


def ssewave_existing_ids():
    """Every `EV-` number already in EVIDENCE.md, so a crop never reuses an id."""
    if not EVIDENCE.exists():
        return set()
    text = EVIDENCE.read_text(encoding="utf-8", errors="replace")
    return {int(found) for found in re.findall(r"EV-(\d+)", text)}


def spaced(count):
    """40275 -> `40 275`, the digit grouping README already uses."""
    return f"{count:,}".replace(",", " ")


def sync_numbers(write=True, from_gate=False):
    """Runs `cycle.py sync [--write]` and returns its measured numbers, or None.

    A non-zero exit is *not* fatal here. `sync --write` ends by running `progress.py --check`,
    which compares the README figures with the numbers just measured -- so it necessarily fails
    on the run that is about to update those figures, and aborting there would deadlock the one
    command whose job is to fix them. The exit code is carried back in `exit` and `book` reports
    it; the figures are rewritten from the measured numbers and `progress` is re-checked after.

    `from_gate` forwards `cycle.py sync --from-gate [PATH]`: the numbers then come from the
    `check`/`diff` verdicts the gate already recorded instead of ~20 s of the same two checks
    being run again (see `cycle.py`'s "recorded verdicts" section for the digest guard).
    """
    command = ["sync", *(["--write"] if write else [])]
    if from_gate is not False:
        command += ["--from-gate", *([str(from_gate)] if from_gate else [])]
    out = run_tool("cycle.py", *command)
    text = out.stdout or ""
    print(text.rstrip())
    numbers = {}
    for key, pattern in SYNC_ROWS:
        m = pattern.search(text)
        if not m:
            print(f"[book] cannot read `{key}` from the sync output; refusing to guess")
            return None
        numbers[key] = m.groups()
    return {"functions": int(numbers["functions"][0]),
            "cases": int(numbers["cases"][0]),
            "mismatches": int(numbers["cases"][1]),
            "installed": int(numbers["patch"][0]),
            "patchable": int(numbers["patch"][1]),
            "unique": int(numbers["evidence"][0]),
            "last": numbers["evidence"][1],
            "exit": out.returncode}


def apply_figures(numbers, dry_run):
    """Rewrites the README figures from the measured numbers. (reports, ok)."""
    text = README.read_text(encoding="utf-8")
    fields = dict(numbers)
    fields["cases"] = spaced(numbers["cases"])
    reports = []
    for label, pattern, template in FIGURE_ROWS:
        replacement = template.format(**fields)
        updated, count = re.subn(pattern, lambda _m, r=replacement: r, text)
        if count != 1:
            reports.append((label, f"pattern matched {count} times (expected 1)", False))
            return reports, False
        if updated != text:
            old = re.search(pattern, text)
            reports.append((label, f"{old.group(0)} -> {replacement}", True))
        text = updated
    if not dry_run:
        write_bytes(README, text.encode("utf-8"))
        refresh_stagebar()
    return reports, True


def refresh_stagebar():
    """Re-renders the README stage bar (/editors: tools/scripts/stagebar.py)."""
    try:
        result = subprocess.run([sys.executable, str(SCRIPTS / "stagebar.py"), "--write"],
                                capture_output=True, text=True)
    except OSError as error:
        print(f"[stagebar] could not run: {error}")
        return
    if result.returncode != 0:
        print(f"[stagebar] FAIL: {(result.stderr or result.stdout).strip()}")


def append_evidence(source, dry_run):
    """Appends one EVIDENCE.md section. The file is CRLF; the section is written CRLF."""
    block = source.read_text(encoding="utf-8").replace("\r\n", "\n").strip("\n")
    lines = block.splitlines()
    if not lines or not lines[0].startswith("## "):
        return (f"{source.name}: the first line must be the `## EV-XXXX` heading", False)
    heading = lines[0].strip()
    current = EVIDENCE.read_bytes()
    if heading.encode("utf-8") in current:
        return (f"{EVIDENCE.name}: `{heading}` is already there", True)
    if dry_run:
        return (f"{EVIDENCE.name}: would append {len(lines)} line(s) from {source.name}",
                True)
    payload = (current.rstrip(b"\r\n") + b"\r\n\r\n"
               + block.replace("\n", "\r\n").encode("utf-8") + b"\r\n")
    write_bytes(EVIDENCE, payload)
    return f"{EVIDENCE.name}: appended {len(lines)} line(s) from {source.name}", True


def insert_todo(source, dry_run):
    """Inserts one TODO.md entry above the item with the highest `EV-` number.

    TODO.md keeps the oldest entry first, but a new entry goes in above the previous newest, so
    the tail of the list runs newest-first. The insert point is therefore the highest-numbered
    `- [x] EV-` item in the file, not simply the first one.
    """
    block = source.read_text(encoding="utf-8").replace("\r\n", "\n").strip("\n")
    lines = block.splitlines()
    if not lines or not lines[0].startswith("- [x] EV-"):
        return (f"{source.name}: the first line must be a `- [x] EV-XXXX` entry", False)
    head = lines[0].strip()
    text = TODOS.read_text(encoding="utf-8")
    if head in text:
        return f"{TODOS.name}: `{head[:40]}` is already there", True
    newest = None
    for match in re.finditer(r"^- \[x\] .*$", text, re.M):
        ids = [int(n) for n in re.findall(r"EV-(\d+)", match.group(0))]
        if ids and (newest is None or max(ids) > newest[0]):
            newest = (max(ids), match.start())
    if newest is None:
        return f"{TODOS.name}: no completed `- [x] EV-` entry to insert above", False
    if dry_run:
        return (f"{TODOS.name}: would insert {len(lines)} line(s) above "
                f"`{text[newest[1]:newest[1] + 20]}`", True)
    updated = text[:newest[1]] + block + "\n\n" + text[newest[1]:]
    write_bytes(TODOS, updated.encode("utf-8"))
    return f"{TODOS.name}: inserted {len(lines)} line(s)", True


def resolve_target(target):
    """VA or RCF_ symbol -> VA, or None."""
    if not target:
        return None
    if target.lower().startswith("0x"):
        return int(target, 16)
    for va, info in cycle.translations().items():
        if info["name"] == target:
            return va
    return None


def cmd_book(args):
    va = resolve_target(args.target)
    work = WORK / f"{va:08x}" if va is not None else None
    evidence = Path(args.evidence) if args.evidence else (
        work / "evidence.md" if work and (work / "evidence.md").is_file() else None)
    todo = Path(args.todo) if args.todo else (
        work / "todo.md" if work and (work / "todo.md").is_file() else None)
    if not evidence and not todo and not args.skip_docs:
        print("[book] no prose draft found (--evidence/--todo or `--target` with "
              "`assets/logs/accel/<va>/evidence.md`); only the figures and the checks run")
    # Read the recorded verdict against the tree as it stands *now*: everything below edits
    # `EVIDENCE.md`, the figures and `progress.json`, and a record taken before those edits
    # describes the old bytes. `None` means the record is absent, stale, failing or too weak,
    # and the live check runs at the end exactly as it always did.
    held_preflight, held_digest = (recorded_preflight(getattr(args, "from_gate", False))
                                   if not args.dry_run else (None, None))
    reports = []
    ok = True
    if evidence:
        message, good = append_evidence(evidence, args.dry_run)
        reports.append(("evidence", message, good))
        ok = ok and good
    if todo:
        message, good = insert_todo(todo, args.dry_run)
        reports.append(("todo", message, good))
        ok = ok and good
    numbers = None
    if not args.skip_sync:
        numbers = sync_numbers(write=not args.dry_run,
                               from_gate=getattr(args, "from_gate", False))
        if numbers is None:
            ok = False
        elif numbers["exit"]:
            reports.append(("sync",
                            f"`cycle.py sync` exits {numbers['exit']} (its own "
                            f"`progress.py --check` runs before the figures are rewritten); "
                            f"the numbers below are measured and `progress` is re-checked at "
                            f"the end of this command", True))
    if numbers and not args.skip_docs:
        figure_reports, good = apply_figures(numbers, args.dry_run)
        reports.extend(("readme-" + label, message, state)
                       for label, message, state in figure_reports)
        ok = ok and good
    if not args.dry_run and ok and not getattr(args, "skip_checks", False):
        reports.append(("progress", *check_progress()))
        reports.append(("preflight", *(held_preflight or check_preflight())))
        ok = all(item[2] for item in reports)
    print()
    for label, message, state in reports:
        print(f"[book] {'ok  ' if state else 'FAIL'} {label}: {message}")
    if numbers:
        print(f"[book] measured: {numbers['functions']} functions, "
              f"{spaced(numbers['cases'])} cases, patch layer "
              f"{numbers['installed']}/{numbers['patchable']}, "
              f"{numbers['unique']} evidence ids, last {numbers['last']}")
    if args.dry_run:
        print("[book] dry run: nothing written")
    if args.record is not False and not args.dry_run:
        # Hands the one verdict this command really established to the next `cycle.py gate`,
        # and lends back the ones an earlier gate proved when this run changed nothing:
        # `carry=("check", "diff")` keeps them only while the post-write digest is still the
        # digest they were measured on, so a book that did write to `EVIDENCE.md` or the
        # figures drops them and the next `sync` recomputes instead of trusting them. The
        # preflight row travels with the digest it came from for the same reason -- a reused
        # PASS must not outlive the tree it describes. It is all written last, after every
        # document below has been rewritten, so the digest can only describe the post-book
        # tree, the state the gate will find.
        rows = [item for item in reports if item[0] == "preflight"]
        written, record = cycle.write_gate_result(
            args.record, {"preflight": preflight_record(rows[-1][1], rows[-1][2])}
            if rows else {},
            carry=("check", "diff"),
            proven={"preflight": held_digest} if held_preflight and held_digest else {})
        kept = sorted(name for name in ("check", "diff", "preflight")
                      if name in record["checks"])
        print(f"[book] recorded {'/'.join(kept) or 'nothing'} in {cycle.rel(written)} "
              f"(digest {record['digest']['value'][:12]}, commit {record['commit']})")
    print(f"[book] {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def translation_pool(ev=None, ns=None):
    """Translations selected by evidence id or namespace, ordered by VA."""
    pool = []
    for va, info in sorted(cycle.translations().items()):
        if ev and info.get("ev") != ev:
            continue
        if ns and name_namespace(info["name"]) != ns:
            continue
        pool.append((va, info))
    return pool


def name_namespace(name):
    """The `--ns` a file was scaffolded with, read back from the name `RCF_<Ns>_<Rest>`."""
    parts = name.split("_")
    return parts[1].lower() if len(parts) > 2 else ""


MUTATE_ROW_RE = re.compile(r"^\s+(?P<mismatches>\d+|fault)\s+(?P<verdict>\S+)\s", re.M)

# A source file the compiler has just read is still held briefly by the build's worker
# processes, and rewriting it then fails with `OSError: [Errno 22]` -- that killed a 791-body
# sweep in the middle of restoring, leaving 484 mutated files in the tree (EV-0412). Retrying
# for a few seconds costs nothing when the file is free and removes the whole failure mode.
SWEEP_IO_ATTEMPTS = 8
SWEEP_IO_BACKOFF = 0.5


def source_read(path):
    """`read_bytes` that survives a compiler still holding the file."""
    for attempt in range(SWEEP_IO_ATTEMPTS):
        try:
            return path.read_bytes()
        except OSError:
            if attempt == SWEEP_IO_ATTEMPTS - 1:
                raise
            time.sleep(SWEEP_IO_BACKOFF * (attempt + 1))


def source_write(path, data):
    """`write_bytes` that survives a compiler still holding the file."""
    for attempt in range(SWEEP_IO_ATTEMPTS):
        try:
            path.write_bytes(data)
            return
        except OSError:
            if attempt == SWEEP_IO_ATTEMPTS - 1:
                raise
            time.sleep(SWEEP_IO_BACKOFF * (attempt + 1))


def sweep_wave(wave):
    """Applies one candidate per body, builds once, and credits the bodies it can attribute.

    A mutation can only be measured through the group that prints a mismatch, so a wave is
    credited only when it turned exactly one group red per mutated body. Anything else — two
    bodies sharing a comparator, a fault that aborts the run before the groups print — is
    returned as unattributed and re-measured one body at a time by `sweep_one`, because a
    shared group would otherwise let one mutation cover for the other.
    """
    applied = []
    for member in wave:
        label, old, new = member["candidates"][member["next"]]
        member["next"] += 1
        anchor = old.encode("utf-8")
        if member["original"].count(anchor) != 1:
            continue
        source_write(member["path"] ,
                     member["original"].replace(anchor, new.encode("utf-8"), 1))
        cycle.bump(member["path"])
        applied.append((member, label))
    if not applied:
        return []
    attributed = False
    built = cycle.build()
    if not built and not any(re.search(r"error C\d", line)
                             for line in getattr(cycle.build, "last_errors", [])):
        # MSBuild's own tracking file can lose a race (MSB6003, "used by another process") when
        # a wave follows a wave. There is no compiler error in that output, so the bytes were
        # never rejected and one retry is honest; a real `error C2059` is not retried.
        print("[sweep] the wave failed without a compiler error (a file lock); retrying once")
        built = cycle.build()
    if built:
        stdout, exit_code = cycle.run_diff()
        stats = cycle.parse_diff_output(stdout, exit_code)
        red = [name for name, (_cases, mism) in stats["groups"].items() if mism]
        attributed = (not stats["fault"] and stats["mismatches"] > 0
                      and len(red) == len(applied))
        if attributed:
            for member, label in applied:
                member["rows"].append((label, "caught"))
        else:
            print(f"[sweep] wave left {len(red)} red group(s) for {len(applied)} mutation(s); "
                  f"these bodies are measured one at a time instead")
    for member, _label in applied:
        source_write(member["path"], member["original"])
        cycle.bump(member["path"])
    return [] if attributed else [member for member, _label in applied]


def sweep_batch(pool, max_sweep, timeout=None, chunk=40):
    """One build per wave instead of one build per mutation.

    `mutate --sweep-only` rebuilds a green baseline and then one binary per candidate, so a
    forty-body crop costs a hundred and twenty builds. Independent bodies can be mutated into
    the *same* binary: the stand compares each of them on its own group, so a wave of forty
    mutations is one build and one diff run. The bodies still cost what they cost; only the
    build is shared.

    The corpus is cut into chunks of `chunk` bodies, because attribution needs one red group
    per mutated body: a wave of 791 mutations cannot be attributed at all -- a single mutant
    that faults empties the group table -- and the fallback then measures all 791 one at a
    time. Measured on the whole corpus (EV-0412): the unattributed wave cost a full rebuild
    and then died restoring, so the chunk is the unit that fails, not the sweep.
    """
    members = []
    for va, info in pool:
        original = source_read(info["path"])
        candidates, _skipped = cycle.sweep_mutations(
            info["path"], original.decode("utf-8", "replace"))
        # `caught`/`verdict` start pessimistic: a member that never reaches the tally (a red
        # baseline, a crash) must read FAIL, not be missing from the report. The batch sweep
        # died on `member['verdict']` when the baseline was already red (EV-0411).
        members.append({"va": va, "name": info["name"], "path": info["path"],
                        "original": original, "candidates": candidates, "next": 0,
                        "rows": [], "caught": 0, "verdict": "FAIL",
                        "candidates_total": len(candidates)})
    live = [m for m in members if m["candidates"]]
    blind = [m for m in members if not m["candidates"]]
    chunks = [live[i:i + chunk] for i in range(0, len(live), chunk)]
    print(f"[sweep] batch: {len(live)} body(ies) in {len(chunks)} chunk(s) of up to {chunk}, "
          f"up to {max_sweep} wave(s) each, one build per wave instead of one per mutation")
    if not cycle.build():
        print("[sweep] the baseline build failed; nothing was measured")
        return members, blind
    stdout, exit_code = cycle.run_diff()
    baseline = cycle.parse_diff_output(stdout, exit_code)
    print(f"[sweep] baseline {baseline['cases']} cases, {baseline['mismatches']} mismatch(es)")
    # A refused or killed run prints no group table at all: zero cases and zero mismatches
    # reads as a green baseline and then attributes nothing (EV-0412, when the sweep's own
    # lock refused its own diff). Only the PASS line proves the stand ran.
    if not baseline["passed"]:
        print("[sweep] the baseline stand did not report PASS; nothing was measured "
              f"(exit {exit_code}, {baseline['cases']} cases read)")
        return members, blind
    if baseline["mismatches"] or baseline["fault"]:
        print("[sweep] the stand is already red; a mutation could not be attributed")
        return members, blind
    fallback = []
    try:
        for chunk_index, window in enumerate(chunks, 1):
            if len(chunks) > 1:
                print(f"[sweep] chunk {chunk_index}/{len(chunks)}: {len(window)} body(ies)")
            for index in range(max_sweep):
                wave = [m for m in window if m["next"] < len(m["candidates"])]
                if not wave:
                    break
                print(f"[sweep] wave {index + 1}: {len(wave)} mutation(s), one build")
                for member in sweep_wave(wave):
                    # A body that falls back in three waves must be measured once, not three
                    # times: three runs of the same candidate set inflate the table and, because
                    # the budget below was spent by the earlier runs, the third run was handed a
                    # negative `--max-sweep`, measured nothing, and reported a caught body as
                    # FAIL.
                    if member not in fallback:
                        fallback.append(member)
        # The repository and the binary both have to come back exactly as they were before the
        # per-body fallback builds anything.
        for member in members:
            source_write(member["path"], member["original"])
            cycle.bump(member["path"])
        cycle.build()
        for member in fallback:
            _va, info = member["va"], {"name": member["name"]}
            # The wave rows are a sample of the same candidates, so the one honest run replaces
            # them. Its budget covers the whole candidate set: capping it below that would report
            # a pass for the candidates that happened to fit.
            member["rows"] = []
            result = sweep_one(member["va"], info, max(max_sweep, len(member["candidates"])),
                               timeout=timeout)
            member["rows"].extend(result["rows"])
            if result["verdict"] != "PASS":
                member["failed"] = True
    finally:
        # A sweep that dies mid-wave leaves a mutated source behind, and the next build then
        # compiles the mutant: `diff` reported 37 mismatches for a stand that was green
        # (EV-0411). Restoring in `finally` keeps a failed run from poisoning the tree.
        dirty = [m for m in members if source_read(m["path"]) != m["original"]]
        for member in dirty:
            source_write(member["path"], member["original"])
            cycle.bump(member["path"])
        if dirty:
            print(f"[sweep] restored {len(dirty)} mutated source(s) and rebuilt")
            cycle.build()
        # Restoring is only as good as the bytes it writes back: a sweep that captured a body
        # while an earlier run had left a mutation in the tree would call that mutation the
        # original and restore it faithfully. Hashing every member after the restore turns
        # that into a visible failure instead of a silent one (EV-0411).
        drifted = [m["name"] for m in members if source_read(m["path"]) != m["original"]]
        print(f"[sweep] restore: {len(members) - len(drifted)}/{len(members)} body(ies) "
              f"byte-identical to the file the sweep read"
              + (f", drifted: {', '.join(drifted)}" if drifted else ""))
    for member in members:
        caught = sum(1 for _n, verdict in member["rows"] if verdict == "caught")
        member["caught"] = caught
        missed = [verdict for _n, verdict in member["rows"] if verdict != "caught"]
        member["verdict"] = ("PASS" if member["rows"] and not missed
                             and not member.get("failed")
                             else ("BLIND" if not member["candidates_total"] else "FAIL"))
    return members, blind


def sweep_one(va, info, max_sweep, timeout=None):
    """One `cycle.py mutate --sweep-only`: the sweep it finds and what the stand caught."""
    args = ["mutate", f"{va:#010x}", "--sweep-only", "--max-sweep", str(max_sweep)]
    proc = run_tool("cycle.py", *args, timeout=timeout or 1800)
    out = proc.stdout or ""
    seen = re.search(r"\[cycle\] sweep: (\d+) candidate mutation\(s\)", out)
    candidates = int(seen.group(1)) if seen else 0
    rows = [(m.group("mismatches"), m.group("verdict")) for m in MUTATE_ROW_RE.finditer(out)]
    caught = sum(1 for _n, verdict in rows if verdict == "caught")
    # The exit code alone is not a verdict: `cycle.py mutate` exits 0 when some mutation is
    # uncaught ("review the 0-mismatch rows by hand"), and it exits 2 when it has nothing to
    # measure. The rows are the measurement, so they decide -- but a run that printed no row
    # at all measured nothing, and silence is not a pass.
    #
    # A candidate whose binary does not build prints no row either, so counting rows alone
    # let it disappear: `0002acd0` read `5/6 caught` and was reported ok although one
    # mutation had never been compiled (EV-0411). The candidate count is the denominator.
    measured_all = not candidates or len(rows) >= candidates
    verdict = "PASS" if rows and caught == len(rows) and measured_all else "FAIL"
    return {"va": va, "name": info["name"], "candidates": candidates, "rows": rows,
            "caught": caught, "verdict": verdict, "exit": proc.returncode}


class _Tee:
    """stdout plus a persistent copy.

    The sweep's report is the evidence that a crop's stands can fail: it must survive the
    shell. `Tee-Object` buffers a piped child until exit and this one time the file never
    appeared at all, so the tool writes its own log (EV-0412).
    """

    def __init__(self, stream, handle):
        self._stream = stream
        self._handle = handle

    def write(self, text):
        self._handle.write(text)
        return self._stream.write(text)

    def flush(self):
        self._handle.flush()
        self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def cmd_sweep(args):
    label = args.ev or args.ns or "all"
    path = speed_log_path(f"sweep-{label}")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with cycle.sweep_lock(), open(path, "w", encoding="utf-8", newline="\n",
                                      buffering=1) as handle:
            previous, sys.stdout = sys.stdout, _Tee(sys.stdout, handle)
            try:
                print(f"[sweep] report -> {path.relative_to(ROOT)}")
                return _cmd_sweep(args)
            finally:
                sys.stdout.flush()
                sys.stdout = previous
    except RuntimeError as exc:
        print(f"[sweep] {exc}; stop it before starting another", file=sys.stderr)
        return 2


def _cmd_sweep(args):
    pool = translation_pool(ev=args.ev, ns=args.ns)
    if args.target:
        wanted = set(args.target)
        known = {info["name"] for _va, info in pool}
        for name in sorted(wanted - known):
            print(f"[sweep] {name}: no reconstruction with that name")
        pool = [(va, info) for va, info in pool if info["name"] in wanted]
    if args.limit:
        pool = pool[:args.limit]
    if not pool:
        print("[sweep] nothing selected (--ev/--ns/--target); "
              "`cycle.py mutate <VA> --sweep-only` still works one function at a time")
        return 2
    if args.batch:
        if args.dry_run:
            print(f"[sweep] dry run: {len(pool)} body(ies) would be swept in batches")
            return 0
        members, blind = sweep_batch(pool, args.max_sweep, timeout=args.timeout,
                                     chunk=max(1, args.chunk))
        print()
        for member in members:
            table = ", ".join(f"{n} -> {v}" for n, v in member["rows"]) or "no row measured"
            print(f"[sweep] {'ok  ' if member['verdict'] == 'PASS' else 'FAIL'} "
                  f"{member['name']}: {member.get('caught', 0)}/"
                  f"{member['candidates_total']} caught ({table})")
        ok = all(m["verdict"] == "PASS" for m in members) and not blind
        if blind:
            print(f"[sweep] {len(blind)} body(ies) produced no mutation candidate: the stand "
                  f"cannot be shown to see a defect there")
        print(f"[sweep] {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    print(f"[sweep] {len(pool)} function(s), one `mutate --sweep-only` each; "
          f"a green baseline is rebuilt per function")
    results = []
    for index, (va, info) in enumerate(pool, 1):
        print(f"\n[sweep] {index}/{len(pool)} {info['name']} ({va:#010x})")
        if args.dry_run:
            continue
        # A `stop_powershell` kills the shell but not this process: one orphaned sequential
        # sweep kept mutating bodies for five minutes after it was "stopped", and every
        # rebuild it raced then made the exe look stale (EV-0412). The lock is the contract,
        # so a sweep that no longer owns it stops instead of continuing.
        if cycle.sweep_owner() != os.getpid():
            print("[sweep] the sweep lock is gone or held by another pid; stopping before "
                  "the next body")
            return 2
        result = sweep_one(va, info, args.max_sweep, timeout=args.timeout)
        results.append(result)
        table = ", ".join(f"{n} -> {v}" for n, v in result["rows"]) or "no row measured"
        print(f"[sweep] {result['verdict']} {info['name']}: {result['caught']} of "
              f"{result['candidates']} candidate(s) caught ({table})")
    if args.dry_run:
        print("\n[sweep] dry run: nothing measured")
        return 0
    clean = [r for r in results if r["verdict"] == "PASS"]
    blind = [r for r in results if r["candidates"] == 0]
    print()
    for r in results:
        print(f"[sweep] {'ok  ' if r['verdict'] == 'PASS' else 'FAIL'} {r['name']}: "
              f"{r['caught']}/{r['candidates']} caught")
    ok = len(clean) == len(results) and not blind
    if blind:
        print(f"[sweep] {len(blind)} body(ies) produced no mutation candidate: the stand "
              f"cannot be shown to see a defect there")
    print(f"[sweep] {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def check_progress():
    out = run_tool("progress.py", "--check")
    lines = [line for line in (out.stdout or "").splitlines() if line.strip()]
    tail = lines[-1] if lines else "no output"
    good = out.returncode == 0
    return (f"progress.py --check: {tail.strip()}", good)


def check_preflight():
    report = Report(quiet=True)
    cmd_preflight(argparse.Namespace(strict=False, diff=None, report=report))
    bad = report.failed()
    warn = report.warned()
    if bad:
        return ("preflight fails: " + ", ".join(name for _l, name, _d in bad), False)
    return (f"preflight: {len(warn)} warning(s)", True)


def recorded_preflight(from_gate=False):
    """book's preflight row from a recorded strict PASS: `((message, ok)|None, digest)`.

    `check_preflight()` is the slowest thing `book` does -- it re-scans all 3 694 translations
    in-process (~40 s) -- and `cycle.py gate` may have just scanned the same tree. A *strict*
    recorded PASS is the same bar: the gate runs `accel.py preflight` without `--strict`, so
    exit 0 means "no FAIL row", which is exactly what `check_preflight` tests. A non-strict one
    is a verdict the gate reached after dropping the stale-exe row that a pending build
    explains, so it is weaker than this row and is never spent here.

    The caller reads this *before* `book` edits `EVIDENCE.md` and the figures, because the
    record describes the tree the digest was taken on; a verdict cannot be re-pointed at
    documents this command has since rewritten. A tree that is not already reconciled drifts
    from the record and the live check runs instead, and the returned digest lets the record
    writer drop the block again if this command's own writes moved the tree after all.

    The warning count travels in the record, so a reused report line is byte-identical to a
    live one and the two ways of running `book` can be diffed against each other.
    """
    if from_gate is False:
        return None, None
    record, why = cycle.gate_record_useful(from_gate, ("preflight",), exe=False)
    block = record["checks"]["preflight"] if record is not None else {}
    if record is not None:
        if block.get("strict") is not True:
            why = ("the recorded preflight PASS is not strict: the gate dropped its "
                   "stale-exe row")
        elif block.get("warnings") is None:
            why = "the recorded preflight PASS carries no warning count"
    if block.get("strict") is not True or block.get("warnings") is None:
        print(f"[book] preflight: will run it live ({why})", file=sys.stderr)
        return None, None
    print(f"[book] preflight: reusing the PASS recorded {record.get('when')} at commit "
          f"{record.get('commit')} (digest {record['digest']['value'][:12]})", file=sys.stderr)
    return (f"preflight: {block['warnings']} warning(s)", True), record["digest"]["value"]


def preflight_record(message, state):
    """The `preflight` block for a `--record`, built from the row `book` just printed.

    `strict` is true for both branches of `preflight_verdict`: a live `check_preflight()` pass
    is "no FAIL row at all", and a reused one is accepted only when the gate's own strict PASS
    said the same. A FAIL is recorded as it is -- the record carries the verdict, it does not
    launder it, and every consumer refuses a FAIL block.
    """
    match = re.search(r"(\d+)\s+warning", message or "")
    return {"ok": bool(state), "strict": True,
            "warnings": int(match.group(1)) if match else None}


# ---------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------
# effect
# ---------------------------------------------------------------------------------------
# The generic effect stand in `diff.cpp` (EV-0410) proves any body that calls nothing: with no
# callee the whole observable effect is the return value plus the memory that was touched, so
# the fixture follows the bytes instead of the family. That is what makes a crop possible at
# all, and what makes each member cheap -- `--scan` decides which bodies the stand can carry,
# `--show` writes the dossier an author needs, `--apply` places a finished body and proves it
# against the original.

# Storage class omitted on purpose: `diff.cpp` declares the fixture `static` and `standsplit.py`
# rewrites it to `inline` in `diff_stand.h`, so an anchor that names either one cannot find the
# table on the sharded tree (EV-5335: `gen_simple.py` lost nine finished bodies to that).
EFFECT_TABLE = "const std::vector<EffectMember> kCompareEffectFamily = {"
EFFECT_QUEUE = WORK / "cache" / "effect-queue.json"
EFFECT_DIRECT_QUEUE = WORK / "cache" / "effect-direct-queue.json"
EFFECT_MAX_WINDOWS = 4
EFFECT_MAX_IMMS = 12         # constants per member that the block replays (EV-0411, EV-0413)
# Builds one bisection of an unattributed stand failure may spend. Half of a batch per build,
# so four levels cover sixteen members; beyond that the caller rolls back instead of guessing.
BISECT_MAX_BUILDS = 8
EFFECT_MAX_SELF = 0xFFC      # `CompareEffect`'s block is 0x1000 bytes
# A body that dereferences a *stack argument* reads the caller's block, and `arg_node` hands it
# the fixture's own block -- the same 0x1000 buffer -- so its displacement is bounded the same
# way. The block is one `static` buffer shared by both passes, so the pointer the body answers
# with is equal on both sides and needs no per-side delta (EV-5357).
EFFECT_MAX_ARG = 0xFFC
# A body may load a pointer from a self/arg block field and dereference it (one level).
# The fixture plants up to this many such field pointers into `g_effect_ptr_block[i]`.
EFFECT_MAX_PTR_FIELDS = 4
# Receiver words a body both reads and writes (a cursor, counter or accumulator) start at zero
# instead of the fixture grid's tag; a negative starting cursor sends counted loops through memory.
EFFECT_MAX_ZERO_FIELDS = 4
WRITABLE = 0x1               # XBE section flag the fixture needs to plant a tag
EXECUTABLE = 0x4             # XBE section flag a direct-call target must carry
EFFECT_ABI = {"kThiscall0": "kThiscall0", "kThiscall1": "kThiscall1",
              "kThiscall2": "kThiscall2",
              "kStdcall1": "kStdcall", "kStdcall2": "kStdcall", "kStdcall3": "kStdcall",
              "kCdecl0": "kCdecl", "kCdecl1": "kCdecl",
              "kCdecl2": "kCdecl", "kCdecl3": "kCdecl"}


def effect_slug(va):
    return f"obj_effect{va:08x}"


def effect_name(va):
    return f"RCF_Obj_Effect{va:08x}"


def effect_proto(call, name):
    """The declaration `cycle.py scaffold --proto` writes, one per convention the stand calls.

    Only `kThiscall0`/`kThiscall1` are register conventions (`mov edx,[esp+4]; call; ret 4`).
    `kThiscall2` is emitted by `EmitStackArgsStub`, which pushes `self` and both arguments as
    stack words before a plain `call`, so the callee is `__cdecl` -- `guest_call.h` spells the
    adapter `Thiscall2Entry = __cdecl (self, a, b)` and `patch.cpp`'s stub pops them. Declaring
    it `__fastcall` made the translation read `arg1` from EDX instead of `[esp+8]`, which is a
    wild pointer built from the caller's leftovers (EV-5319).
    """
    if call == "kThiscall0":
        return f"uint32_t __fastcall {name}(uint32_t self_va);"
    if call == "kThiscall1":
        return f"uint32_t __fastcall {name}(uint32_t self_va, uint32_t arg1);"
    if call == "kThiscall2":
        return f"uint32_t __cdecl {name}(uint32_t self_va, uint32_t arg1, uint32_t arg2);"
    n = int(call[len("kStdcall"):] if call.startswith("kStdcall") else call[len("kCdecl"):])
    calling = "__stdcall" if call.startswith("kStdcall") else "__cdecl"
    params = ", ".join(f"uint32_t arg{index + 1}" for index in range(n)) or "void"
    return f"uint32_t {calling} {name}({params});"


# The sub-register width a write to EAX leaves defined, and the mnemonics whose first operand
# is read rather than written. Anything outside both tables keeps the mask it had, so an
# unfamiliar instruction can only ever widen the comparison.
EAX_SUB = {"al": 0x000000FF, "ah": 0x0000FF00, "ax": 0x0000FFFF, "eax": 0xFFFFFFFF}
# The 8- and 16-bit names of the general-purpose registers, so a write to `al` invalidates a
# copy kept in `eax` (EV-5357's argument map).
REG_FAMILY = {"al": "eax", "ah": "eax", "ax": "eax",
              "bl": "ebx", "bh": "ebx", "bx": "ebx",
              "cl": "ecx", "ch": "ecx", "cx": "ecx",
              "dl": "edx", "dh": "edx", "dx": "edx"}


def effect_no_write(mnemonic):
    return mnemonic.startswith("j") or mnemonic in (
        "cmp", "test", "push", "bt", "nop", "call", "ret", "leave")


FULL_REGS = frozenset({"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"})
VOLATILE_REGS = frozenset({"eax", "ecx", "edx"})
_SUBREG_FAMILY = {
    "al": "eax", "ah": "eax", "ax": "eax", "eax": "eax",
    "bl": "ebx", "bh": "ebx", "bx": "ebx", "ebx": "ebx",
    "cl": "ecx", "ch": "ecx", "cx": "ecx", "ecx": "ecx",
    "dl": "edx", "dh": "edx", "dx": "edx", "edx": "edx",
    "si": "esi", "esi": "esi", "di": "edi", "edi": "edi",
    "bp": "ebp", "ebp": "ebp", "sp": "esp", "esp": "esp",
    "sil": "esi", "dil": "edi", "bpl": "ebp", "spl": "esp",
}


def effect_canon_reg(name):
    return _SUBREG_FAMILY.get((name or "").lower())


def effect_written_info(insn):
    """The GPR families an instruction writes and the EAX bits it newly defines.

    `regs_access()` carries implicit writes (`cdq`, `mul`, `pop`, `push`), unlike the old
    explicit-operand test.  None means Capstone could not model the instruction, and every
    caller treats that as a refusal rather than guessing.  The conversions are deliberately
    not counted as a fresh full EAX: they derive their result from the old partial register
    and cannot make the caller's residue disappear from the comparison.
    """
    try:
        _reads, writes = insn.regs_access()
    except Exception:
        return None
    families = set()
    mask = 0
    try:
        for rid in writes:
            name = insn.reg_name(rid).lower()
            family = effect_canon_reg(name)
            if family:
                families.add(family)
            if name in EAX_SUB:
                mask |= EAX_SUB[name]
    except Exception:
        return None
    mnemonic = insn.mnemonic
    if mnemonic in ("cdq", "cwd", "cbw", "cwde"):
        families.add("eax")
        if mnemonic in ("cdq", "cwd"):
            families.add("edx")
        mask = 0
    if mnemonic == "leave":
        families.add("ebp")
        families.add("esp")
    if insn.operands and insn.operands[0].type == 1 and not effect_no_write(mnemonic):
        raw = insn.reg_name(insn.operands[0].reg).lower()
        family = effect_canon_reg(raw)
        if family:
            families.add(family)
        if raw in EAX_SUB and mnemonic not in ("cdq", "cwd", "cbw", "cwde"):
            mask |= EAX_SUB[raw]
    return families, mask


def effect_read_info(insn):
    try:
        reads, _writes = insn.regs_access()
    except Exception:
        return None
    families = set()
    try:
        for rid in reads:
            family = effect_canon_reg(insn.reg_name(rid).lower())
            if family:
                families.add(family)
    except Exception:
        return None
    return families


def effect_writes_memory(insn):
    if not insn.operands or insn.operands[0].type != 3:
        return False
    if effect_no_write(insn.mnemonic):
        return False
    if insn.mnemonic.startswith("prefetch"):
        return False
    return True


def effect_cfg(insns, first_va, size):
    op_imm = 2
    addrs = [insn.address for insn in insns]
    index = {addr: pos for pos, addr in enumerate(addrs)}
    loops = {"loop", "loope", "loopne", "loopz", "loopnz", "jecxz", "jcxz"}
    n = len(insns)
    successors = []
    for pos, insn in enumerate(insns):
        m = insn.mnemonic
        fall = [pos + 1] if pos + 1 < n else []
        if m in ("ret", "retf", "hlt"):
            successors.append([])
            continue
        if m in ("jmp", "ljmp"):
            if insn.operands and insn.operands[0].type == op_imm:
                target = index.get(insn.operands[0].imm)
                successors.append([target] if target is not None else [])
            else:
                successors.append([])
            continue
        is_jump = m.startswith("j") or m in loops
        if is_jump and insn.operands and insn.operands[0].type == op_imm:
            target = index.get(insn.operands[0].imm)
            out = set(fall)
            if target is not None:
                out.add(target)
            successors.append(sorted(out))
        else:
            successors.append(fall)
    return addrs, index, successors


def _mov_ebp_esp(insn):
    return (insn.mnemonic == "mov" and len(insn.operands) == 2
            and insn.operands[0].type == 1 and insn.operands[1].type == 1
            and insn.reg_name(insn.operands[0].reg).lower() == "ebp"
            and insn.reg_name(insn.operands[1].reg).lower() == "esp")


def _mov_esp_ebp(insn):
    return (insn.mnemonic == "mov" and len(insn.operands) == 2
            and insn.operands[0].type == 1 and insn.operands[1].type == 1
            and insn.reg_name(insn.operands[0].reg).lower() == "esp"
            and insn.reg_name(insn.operands[1].reg).lower() == "ebp")


def _esp_arith(insn):
    if insn.mnemonic not in ("add", "sub") or len(insn.operands) != 2:
        return None
    if insn.operands[0].type != 1 or insn.operands[1].type != 2:
        return None
    if insn.reg_name(insn.operands[0].reg).lower() != "esp":
        return None
    value = insn.operands[1].imm
    if value < 0 or value % 4 or value > 0x10000:
        return None
    return value if insn.mnemonic == "sub" else -value


def _stack_push_bytes(insn):
    m = insn.mnemonic
    if m in ("pushal", "pushad", "pusha"):
        return 32
    if m in ("pushaw",):
        return 16
    if m in ("pushfd", "pushf"):
        return 4
    if m in ("pushfw",):
        return 2
    if m == "push":
        if len(insn.operands) != 1:
            return None
        size = insn.operands[0].size
        return size if size in (2, 4) else None
    return None


def _stack_pop_bytes(insn):
    m = insn.mnemonic
    if m in ("popal", "popad", "popa"):
        return 32
    if m in ("popaw",):
        return 16
    if m in ("popfd", "popf"):
        return 4
    if m in ("popfw",):
        return 2
    if m == "pop":
        if len(insn.operands) != 1:
            return None
        op = insn.operands[0]
        if op.type == 1 and op.size == 2 and insn.reg_name(op.reg).lower() == "sp":
            return None
        if op.type == 1 and effect_canon_reg(insn.reg_name(op.reg).lower()) == "esp":
            return None
        return op.size if op.size in (2, 4) else None
    return None


def effect_stack_depths(insns, first_va, size, call_pops=None):
    """Definite stack depth (bytes ESP is below the entry SP) and EBP frame state per instruction.

    A must-analysis over the CFG: branches that reach a point with different depths are refused
    rather than guessed.  `leave` / `mov esp, ebp` reset ESP to the frame only when every path
    reaching them still carries the same frame pointer; any other ESP write is refused.
    """
    call_pops = call_pops or {}
    addrs, index, successors = effect_cfg(insns, first_va, size)
    n = len(insns)
    if not n:
        return {}, None, {}, "empty body"
    reachable = []
    seen = {0}
    stack = [0]
    while stack:
        pos = stack.pop()
        reachable.append(pos)
        for nxt in successors[pos]:
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    reachable.sort()
    preds = {pos: [] for pos in reachable}
    for pos in reachable:
        for nxt in successors[pos]:
            if nxt in preds:
                preds[nxt].append(pos)

    def transfer_frame(pos, state):
        insn = insns[pos]
        if _mov_ebp_esp(insn):
            return True
        if insn.mnemonic == "leave":
            return False
        info = effect_written_info(insn)
        if info is None:
            return False
        families, _mask = info
        if "ebp" in families:
            return False
        return state

    frame_in = {pos: True for pos in reachable}
    frame_in[0] = False
    frame_out = {}
    for _ in range(n * 4 + 8):
        new_out = {pos: transfer_frame(pos, frame_in[pos]) for pos in reachable}
        new_in = {pos: (False if pos == 0 else
                        (all(new_out[p] for p in preds[pos]) if preds[pos] else False))
                  for pos in reachable}
        if new_in == frame_in and new_out == frame_out:
            break
        frame_in, frame_out = new_in, new_out
    frame_at = {addrs[pos]: bool(frame_in.get(pos, True) if pos in frame_in else False)
                for pos in range(n)}
    frame_at_unreach = {pos: bool(frame_in.get(pos, False)) for pos in range(n)}

    def transfer_depth(pos, cur, frame_depth, discovering):
        insn = insns[pos]
        m = insn.mnemonic
        if cur is None:
            return None, None
        if m in ("ret", "retf"):
            if cur != 0:
                return None, f"ret with {cur} unmatched stack byte(s) at {insn.address:#010x}"
            return 0, None
        if m == "hlt":
            return cur, None
        if m == "leave":
            if frame_depth is None or not frame_at_unreach.get(pos, False):
                if discovering and frame_depth is None:
                    return None, None
                return None, f"leave without a valid frame at {insn.address:#010x}"
            if frame_depth < 4:
                return None, f"stack underflow at {insn.address:#010x}"
            new = frame_depth - 4
        elif _mov_esp_ebp(insn):
            if frame_depth is None or not frame_at_unreach.get(pos, False):
                if discovering and frame_depth is None:
                    return None, None
                return None, f"mov esp, ebp without a valid frame at {insn.address:#010x}"
            new = frame_depth
        else:
            pushed = _stack_push_bytes(insn)
            popped = _stack_pop_bytes(insn)
            if pushed is not None:
                new = cur + pushed
            elif popped is not None:
                new = cur - popped
            elif m == "call":
                pops = int(call_pops.get(insn.address, 0) or 0)
                if pops < 0:
                    return None, f"invalid callee pop count at {insn.address:#010x}"
                new = cur - 4 * pops
            elif m in ("add", "sub") and insn.operands and insn.operands[0].type == 1 \
                    and insn.reg_name(insn.operands[0].reg).lower() == "esp":
                delta = _esp_arith(insn)
                if delta is None:
                    return None, f"unmodelled ESP write at {insn.address:#010x}"
                new = cur + delta
            elif _mov_ebp_esp(insn):
                new = cur
            else:
                info = effect_written_info(insn)
                if info is None:
                    return None, f"cannot model register writes at {insn.address:#010x}"
                if "esp" in info[0]:
                    return None, f"unmodelled ESP write at {insn.address:#010x}"
                new = cur
        if new < 0:
            return None, f"stack underflow at {insn.address:#010x}"
        if new % 4:
            return None, f"unaligned stack depth at {insn.address:#010x}"
        return new, None

    def run_depth(frame_depth, discovering):
        states = {0: 0}
        work = [0]
        frame_depths = {}
        while work:
            pos = work.pop()
            cur = states.get(pos)
            insn = insns[pos]
            if _mov_ebp_esp(insn) and cur is not None:
                frame_depths[pos] = cur
            out, error = transfer_depth(pos, cur, frame_depth, discovering)
            if error is not None:
                return None, error
            if out is None and not discovering:
                return None, f"stack depth is not definite at {insn.address:#010x}"
            for nxt in successors[pos]:
                if nxt not in states:
                    states[nxt] = out
                    work.append(nxt)
                    continue
                old = states[nxt]
                if old == out:
                    continue
                if old is None:
                    continue
                if out is None:
                    states[nxt] = None
                    work.append(nxt)
                    continue
                return None, f"stack depth differs between branches at {addrs[nxt]:#010x}"
        return (states, frame_depths), None

    found, problem = run_depth(None, True)
    if problem is not None:
        return {}, None, frame_at, problem
    states, frame_depths = found
    frame_depth = None
    if frame_depths:
        values = set(frame_depths.values())
        if len(values) != 1:
            return {}, None, frame_at, "frame pointer set at different stack depths"
        frame_depth = next(iter(values))
        if frame_depth < 0 or frame_depth % 4 or frame_depth > 0x10000:
            return {}, None, frame_at, "frame pointer has an unsupported stack depth"
    found, problem = run_depth(frame_depth, False)
    if problem is not None:
        return {}, frame_depth, frame_at, problem
    states, _ = found
    depth_at = {}
    for pos in reachable:
        value = states.get(pos)
        if value is None:
            return {}, frame_depth, frame_at, f"stack depth is not definite at {addrs[pos]:#010x}"
        depth_at[addrs[pos]] = value
    return depth_at, frame_depth, frame_at, None


def effect_ecx_self_at(insns, first_va, size):
    """True at an instruction when ECX still holds the incoming self on every path."""
    addrs, index, successors = effect_cfg(insns, first_va, size)
    n = len(insns)

    def transfer(pos, state):
        insn = insns[pos]
        if not state:
            return False
        if insn.mnemonic == "call":
            return False
        info = effect_written_info(insn)
        if info is None:
            return False
        if "ecx" in info[0]:
            return False
        return state

    states = {0: True}
    work = [0]
    while work:
        pos = work.pop()
        out = transfer(pos, states[pos])
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = out
                work.append(nxt)
                continue
            joined = states[nxt] and out
            if joined != states[nxt]:
                states[nxt] = joined
                work.append(nxt)
    return {insn.address: bool(states.get(pos, False)) for pos, insn in enumerate(insns)}


def effect_ecx_preserved(insns, first_va, size, call_contracts):
    """Whether ECX still holds the incoming word at every reachable `ret`."""
    addrs, index, successors = effect_cfg(insns, first_va, size)

    def transfer(pos, state):
        if not state:
            return False
        insn = insns[pos]
        if insn.mnemonic == "call":
            child = call_contracts.get(insn.address) or {}
            return bool(child.get("ecx_preserved"))
        info = effect_written_info(insn)
        if info is None:
            return False
        return "ecx" not in info[0]

    states = {0: True}
    work = [0]
    while work:
        pos = work.pop()
        out = transfer(pos, states[pos])
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = out
                work.append(nxt)
                continue
            joined = states[nxt] and out
            if joined != states[nxt]:
                states[nxt] = joined
                work.append(nxt)
    returns = [states.get(pos, False) for pos, insn in enumerate(insns)
               if insn.mnemonic in ("ret", "retf")]
    return bool(returns) and all(returns)


def effect_ptr_origins(insns, frame_at, frame_depth, first_va, size, call_pops, depth_at,
                       call_contracts=None):
    """At each instruction, the fixture block pointer each full-width register provably holds.

    A must-analysis over the CFG joins branch arms by intersection.  Calls kill the volatile
    registers; every explicit or implicit write kills the destination's full family, including
    sub-register writes.  An argument load is only a block pointer when its addressing is a
    whole 4-byte word of the caller stack; EBP formals use the measured frame depth.  Pointer
    arithmetic with a constant displacement (`add ecx,4`, `sub ecx,4`) keeps the block origin
    with the adjusted offset; a call preserves ECX only when its contract proves the callee
    never writes it.
    """
    op_imm, op_reg, op_mem = 2, 1, 3
    addrs, index, successors = effect_cfg(insns, first_va, size)
    n = len(insns)

    def transfer(pos, old):
        insn = insns[pos]
        if insn.mnemonic == "call":
            child = (call_contracts or {}).get(insn.address) or {}
            cur = {reg: val for reg, val in old.items()
                   if reg not in VOLATILE_REGS
                   or (reg == "ecx" and child.get("ecx_preserved"))}
        else:
            info = effect_written_info(insn)
            if info is None:
                cur = {}
            else:
                families = info[0]
                cur = {reg: val for reg, val in old.items() if reg not in families}
        loaded = None
        if len(insn.operands) == 2 and insn.operands[0].type == op_reg:
            raw_dest = insn.reg_name(insn.operands[0].reg).lower()
            if raw_dest in FULL_REGS and insn.operands[0].size == 4:
                src = insn.operands[1]
                if insn.mnemonic == "mov":
                    if src.type == op_reg:
                        raw_src = insn.reg_name(src.reg).lower()
                        if raw_src in FULL_REGS and raw_src in old:
                            loaded = old[raw_src]
                    elif src.type == op_mem and not src.mem.index and src.size == 4:
                        raw_base = (insn.reg_name(src.mem.base).lower()
                                    if src.mem.base else "")
                        if raw_base in FULL_REGS:
                            slot = None
                            if raw_base == "esp" and insn.address in depth_at:
                                depth = depth_at[insn.address]
                                if depth is not None:
                                    effective = src.mem.disp - depth
                                    if effective >= 4 and (effective - 4) % 4 == 0:
                                        slot = (effective - 4) // 4
                            elif raw_base == "ebp" and frame_at.get(insn.address) \
                                    and frame_depth is not None:
                                entry_off = src.mem.disp - frame_depth
                                if entry_off >= 4 and (entry_off - 4) % 4 == 0:
                                    slot = (entry_off - 4) // 4
                            if slot is not None and 0 <= slot <= 2:
                                loaded = ("arg", slot, 0)
                            elif slot is None and raw_base in old:
                                base_kind, base_slot, base_off = old[raw_base]
                                if base_kind in ("self", "arg"):
                                    field_off = src.mem.disp + base_off
                                    if 0 <= field_off and field_off % 4 == 0 \
                                            and field_off <= 0xFFC:
                                        container_code = (0 if base_kind == "self"
                                                          else base_slot + 1)
                                        loaded = ("fld",
                                                  (container_code << 16) | (field_off & 0xFFFF),
                                                  0)
                elif insn.mnemonic == "lea":
                    if src.type == op_mem and not src.mem.index and src.mem.base:
                        raw_base = insn.reg_name(src.mem.base).lower()
                        if raw_base in FULL_REGS and raw_base in old:
                            kind, slot, off = old[raw_base]
                            loaded = (kind, slot, off + src.mem.disp)
                elif insn.mnemonic in ("add", "sub") and src.type == op_imm \
                        and raw_dest in old:
                    kind, slot, off = old[raw_dest]
                    delta = src.imm & 0xFFFFFFFF
                    if delta & 0x80000000:
                        delta -= 0x100000000
                    if insn.mnemonic == "sub":
                        delta = -delta
                    loaded = (kind, slot, off + delta)
        if loaded is not None:
            cur[raw_dest] = loaded
        return cur

    states = {0: {"ecx": ("self", 0, 0)}}
    work = [0]
    while work:
        pos = work.pop()
        old = states[pos]
        out = transfer(pos, old)
        out_set = frozenset(out.items())
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = dict(out_set)
                work.append(nxt)
                continue
            old_set = frozenset(states[nxt].items())
            joined = old_set & out_set
            if joined != old_set:
                states[nxt] = dict(joined)
                work.append(nxt)
    return {insn.address: dict(states.get(pos, {})) for pos, insn in enumerate(insns)}


def effect_const_regs(insns, first_va, size, call_pops, depth_at):
    """Full-width registers that provably hold a constant at each instruction."""
    addrs, index, successors = effect_cfg(insns, first_va, size)

    def transfer(pos, old):
        insn = insns[pos]
        if insn.mnemonic == "call":
            cur = {reg: val for reg, val in old.items() if reg not in VOLATILE_REGS}
        else:
            info = effect_written_info(insn)
            if info is None:
                cur = {}
            else:
                families = info[0]
                cur = {reg: val for reg, val in old.items() if reg not in families}
        if len(insn.operands) == 2 and insn.operands[0].type == 1:
            raw_dest = insn.reg_name(insn.operands[0].reg).lower()
            if raw_dest in FULL_REGS and insn.operands[0].size == 4:
                dst, src = insn.operands
                if insn.mnemonic == "mov" and src.type == 2:
                    cur[raw_dest] = src.imm & 0xFFFFFFFF
                elif insn.mnemonic == "mov" and src.type == 1:
                    raw_src = insn.reg_name(src.reg).lower()
                    if raw_src in FULL_REGS and raw_src in old:
                        cur[raw_dest] = old[raw_src]
                elif insn.mnemonic in ("xor", "sub") and src.type == 1 \
                        and insn.reg_name(src.reg).lower() == raw_dest:
                    cur[raw_dest] = 0
        return cur

    states = {0: {}}
    work = [0]
    while work:
        pos = work.pop()
        old = states[pos]
        out = transfer(pos, old)
        out_set = frozenset(out.items())
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = dict(out_set)
                work.append(nxt)
                continue
            old_set = frozenset(states[nxt].items())
            joined = old_set & out_set
            if joined != old_set:
                states[nxt] = dict(joined)
                work.append(nxt)
    return {insn.address: dict(states.get(pos, {})) for pos, insn in enumerate(insns)}


def effect_shadow_stacks(insns, frame_at, frame_depth, first_va, size, ptr_origins,
                         call_pops, depth_at, const_at=None):
    """Outgoing stack words, top first, as a must-analysis with provenance tags.

    The length of each tuple is always `depth / 4`; a merge that disagrees becomes None.
    """
    op_imm, op_reg, op_mem = 2, 1, 3
    addrs, index, successors = effect_cfg(insns, first_va, size)

    def op_value(cur, insn, op):
        depth = depth_at.get(insn.address)
        if op.type == op_imm:
            return ("imm", op.imm & 0xFFFFFFFF)
        if op.type == op_reg:
            raw = insn.reg_name(op.reg).lower()
            if raw not in FULL_REGS:
                return None
            origin = ptr_origins.get(insn.address, {}).get(raw)
            if origin is not None:
                kind, slot, off = origin
                return ("ptr", kind, slot, off)
            if const_at and raw in const_at.get(insn.address, {}):
                return ("imm", const_at[insn.address][raw])
            if raw in ("esp", "ebp"):
                return ("host", raw)
            return None
        if op.type == op_mem:
            if op.mem.index:
                return None
            raw_base = insn.reg_name(op.mem.base).lower() if op.mem.base else ""
            if raw_base == "esp":
                if depth is None:
                    return None
                if op.size == 4 and op.mem.disp >= 0 and op.mem.disp % 4 == 0:
                    idx = op.mem.disp // 4
                    if idx < len(cur):
                        return cur[idx]
                effective = op.mem.disp - depth
                if op.size == 4 and effective >= 4 and (effective - 4) % 4 == 0:
                    slot = (effective - 4) // 4
                    if 0 <= slot <= 2:
                        return ("ptr", "arg", slot, 0)
                return None
            if raw_base == "ebp":
                if not frame_at.get(insn.address) or frame_depth is None or depth is None:
                    return None
                entry_off = op.mem.disp - frame_depth
                current_off = entry_off + depth
                if op.size == 4 and current_off >= 0 and current_off < depth \
                        and current_off % 4 == 0:
                    idx = current_off // 4
                    if idx < len(cur):
                        return cur[idx]
                if op.size == 4 and entry_off >= 4 and (entry_off - 4) % 4 == 0:
                    slot = (entry_off - 4) // 4
                    if 0 <= slot <= 2:
                        return ("ptr", "arg", slot, 0)
                return None
            base = effect_canon_reg(raw_base)
            if base in ptr_origins.get(insn.address, {}):
                return ("safe",)
            if not raw_base and 0 < op.mem.disp < 0x10000000 and op.size <= 4:
                return ("safe",)
            return None
        return None

    def transfer(cur, pos):
        if cur is None:
            return None
        insn = insns[pos]
        addr = insn.address
        depth = depth_at.get(addr)
        if depth is None or depth % 4 or len(cur) * 4 != depth:
            return None
        m = insn.mnemonic
        if m == "call":
            k = int(call_pops.get(addr, 0) or 0)
            if k < 0 or k > len(cur):
                return None
            return cur[k:]
        if _mov_ebp_esp(insn):
            return cur
        if m == "leave":
            if not frame_at.get(addr) or frame_depth is None or frame_depth < 4:
                return None
            count = (frame_depth - 4) // 4
            if count > len(cur):
                return None
            return cur[-count:] if count else ()
        if _mov_esp_ebp(insn):
            if not frame_at.get(addr) or frame_depth is None:
                return None
            count = frame_depth // 4
            if count > len(cur):
                return None
            return cur[-count:] if count else ()
        if m in ("pushal", "pushad", "pusha"):
            return (None,) * 8 + cur
        if m in ("pushfd", "pushf"):
            return (None,) + cur
        if m in ("pushaw", "pushfw"):
            return None
        if m == "push":
            if len(insn.operands) != 1:
                return None
            return (op_value(cur, insn, insn.operands[0]),) + cur
        if m in ("popal", "popad", "popa"):
            return cur[8:] if len(cur) >= 8 else None
        if m in ("popfd", "popf"):
            return cur[1:] if cur else None
        if m in ("popaw", "popfw"):
            return None
        if m == "pop":
            if len(insn.operands) != 1 or not cur or insn.operands[0].type == op_mem:
                return None
            return cur[1:]
        if m in ("add", "sub") and insn.operands and insn.operands[0].type == 1 \
                and insn.reg_name(insn.operands[0].reg).lower() == "esp":
            delta = _esp_arith(insn)
            if delta is None:
                return None
            words = abs(delta) // 4
            if delta > 0:
                return (None,) * words + cur
            if words > len(cur):
                return None
            return cur[words:]
        if insn.prefix[1] != 0 or insn.mnemonic in ("xchg", "lock", "cmpxchg",
                                                   "cmpxchg8b", "cmpxchg16b", "xadd"):
            return None
        if effect_writes_memory(insn):
            op = insn.operands[0]
            if op.type == op_mem:
                raw_base = insn.reg_name(op.mem.base).lower() if op.mem.base else ""
                if raw_base in ("esp", "ebp"):
                    if op.mem.index or depth is None:
                        return None
                    if raw_base == "esp":
                        off = op.mem.disp
                    else:
                        if not frame_at.get(addr) or frame_depth is None:
                            return None
                        off = op.mem.disp - frame_depth + depth
                    if off < 0 or off + op.size > depth:
                        return None
                    if m == "mov" and len(insn.operands) == 2 and op.size == 4 and off % 4 == 0:
                        idx = off // 4
                        if idx >= len(cur):
                            return None
                        arr = list(cur)
                        arr[idx] = op_value(cur, insn, insn.operands[1])
                        return tuple(arr)
                    first = off // 4
                    last = (off + op.size - 1) // 4
                    if last >= len(cur):
                        return None
                    arr = list(cur)
                    for idx in range(first, last + 1):
                        arr[idx] = None
                    return tuple(arr)
        return cur

    states = {0: ()}
    work = [0]
    while work:
        pos = work.pop()
        old = states.get(pos)
        out = transfer(old, pos)
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = out
                work.append(nxt)
                continue
            old_next = states[nxt]
            if out is None:
                joined = None
            elif old_next is None:
                joined = None
            else:
                joined = old_next if old_next == out else None
            if joined != old_next:
                states[nxt] = joined
                work.append(nxt)
    return {insn.address: states.get(pos) for pos, insn in enumerate(insns)}


def effect_writable(va):
    """True when the address sits in a WRITABLE section, so the stand may plant a tag there."""
    try:
        section = guest_image().section_for_va(va)
    except (ValueError, AssertionError, KeyError):
        return False
    return bool(section and section["flags"] & WRITABLE)


def effect_ret_mask(insns, op_reg, op_imm, call_contracts=None):
    """The bits of EAX every reachable path to a `ret` has defined (EV-0411).

    A must-analysis over the CFG.  A call takes the child's own guaranteed return mask rather
    than blindly setting all bits; implicit writes are read through `regs_access()` so a
    partial register write or a conversion cannot masquerade as a complete EAX.
    """
    _ = op_reg, op_imm
    addrs = [insn.address for insn in insns]
    index = {addr: pos for pos, addr in enumerate(addrs)}
    n = len(insns)
    loops = {"loop", "loope", "loopne", "loopz", "loopnz", "jecxz", "jcxz"}
    successors = []
    for pos, insn in enumerate(insns):
        m = insn.mnemonic
        fall = [pos + 1] if pos + 1 < n else []
        if m in ("ret", "retf", "hlt"):
            successors.append([])
            continue
        if m in ("jmp", "ljmp"):
            if insn.operands and insn.operands[0].type == 2:
                target = index.get(insn.operands[0].imm)
                successors.append([target] if target is not None else [])
            else:
                successors.append([])
            continue
        if (m.startswith("j") or m in loops) and insn.operands and insn.operands[0].type == 2:
            target = index.get(insn.operands[0].imm)
            out = set(fall)
            if target is not None:
                out.add(target)
            successors.append(sorted(out))
        else:
            successors.append(fall)
    call_contracts = call_contracts or {}

    def transfer(pos, state):
        insn = insns[pos]
        if insn.mnemonic == "call":
            child = call_contracts.get(insn.address)
            if child is None:
                return 0
            return int(child.get("ret_mask", 0) or 0)
        info = effect_written_info(insn)
        if info is None:
            return 0
        return state | info[1]

    states = {0: 0}
    work = [0]
    while work:
        pos = work.pop()
        out = transfer(pos, states[pos])
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = out
                work.append(nxt)
                continue
            joined = states[nxt] & out
            if joined != states[nxt]:
                states[nxt] = joined
                work.append(nxt)
    mask = 0xFFFFFFFF
    saw_ret = False
    for pos, insn in enumerate(insns):
        if insn.mnemonic in ("ret", "retf") and pos in states:
            saw_ret = True
            mask &= transfer(pos, states[pos])
    return mask if saw_ret else 0


def effect_xmm_defined(insns, first_va, size):
    """Must-analysis that refuses any XMM read before the register is fully defined.

    Returns `(xmm_at, None)` or `(None, problem)`.  Scalar/partial writes leave the definedness
    of the destination unchanged; a call clears every XMM; self `xorps/xorpd/pxor` is allowed
    without a prior definition because it does not read its source lanes.
    """
    addrs, index, successors = effect_cfg(insns, first_va, size)
    partial_mnemonics = {
        "movd", "movq", "movlps", "movhps", "movlpd", "movhpd", "pinsrw", "pinsrb",
        "pinsrd", "pinsrq", "insertps", "maskmovdqu", "movhlps", "movlhps",
    }

    def transfer(pos, state, check_only=False):
        insn = insns[pos]
        m = insn.mnemonic
        try:
            reads, writes = insn.regs_access()
        except Exception:
            return None, f"cannot model XMM register access at {insn.address:#010x}"
        read_names = set()
        write_names = set()
        try:
            for rid in reads:
                name = insn.reg_name(rid).lower()
                if name.startswith("xmm"):
                    read_names.add(name)
            for rid in writes:
                name = insn.reg_name(rid).lower()
                if name.startswith("xmm"):
                    write_names.add(name)
        except Exception:
            return None, f"cannot model XMM register access at {insn.address:#010x}"
        if m in ("blendvps", "blendvpd", "pblendvb"):
            read_names.add("xmm0")
        self_zero = False
        if m in ("xorps", "xorpd", "pxor") and len(insn.operands) == 2 \
                and insn.operands[0].type == 1 and insn.operands[1].type == 1:
            a = insn.reg_name(insn.operands[0].reg).lower()
            b = insn.reg_name(insn.operands[1].reg).lower()
            if a == b and a.startswith("xmm"):
                self_zero = True
                read_names.discard(a)
        if not check_only:
            for name in sorted(read_names):
                if name not in state:
                    return None, (f"reads XMM register {name} before writing it at "
                                  f"{insn.address:#010x}")
        if m == "call":
            full_writes = set()
            new_state = frozenset()
        else:
            full_writes = set()
            for name in write_names:
                if m.endswith("ss") or m.endswith("sd") or m in partial_mnemonics:
                    continue
                full_writes.add(name)
            new_state = frozenset(set(state) | full_writes)
        return new_state, None

    states = {0: frozenset()}
    work = [0]
    while work:
        pos = work.pop()
        out, problem = transfer(pos, states[pos])
        if problem is not None:
            return None, problem
        for nxt in successors[pos]:
            if nxt not in states:
                states[nxt] = out
                work.append(nxt)
                continue
            joined = states[nxt] & out
            if joined != states[nxt]:
                states[nxt] = joined
                work.append(nxt)
    xmm_at = {insn.address: states.get(pos, frozenset()) for pos, insn in enumerate(insns)}
    return xmm_at, None


# ---------------------------------------------------------------------------------------
# compose
# ---------------------------------------------------------------------------------------
# The queue's tail is not made of patterns nobody has seen: it is the house micro-ops in
# composition. `mov eax,[ecx+0x40]; add eax,0x40; ret` is `get-dword` with an offset, and the
# single-instruction recogniser reports it as `unrecognised` only because it asks for one
# instruction. `compose` reads the same instructions as a data flow over the registers instead
# of as a shape: one C++ statement per instruction, in the body's own order, so a read is never
# merged with another and no write moves.
#
# Which spelling is honest is decided by what the body promises about EAX, never by taste:
#
#   * `ret_mask == 0xFFFFFFFF` -- every path reaching the `ret` has written all 32 bits, so no
#     caller residue can survive and a C++ `return` is the whole answer;
#   * anything else -- the body leaves part of EAX as the caller left it (a sub-dword load, a
#     byte store, a `setne`), and no C++ expression reproduces a value it never computed. That
#     body is transcribed instruction for instruction into `__declspec(naked)` asm, which keeps
#     those bits for the same reason the original does (EV-0406; 31 bodies in
#     `src/recomp/functions/` are already written that way).
#
# A transcription is faithful by construction, so what the asm route refuses is what the
# *stand* cannot own: a stack slot (the translation is entered through the prototype, not
# through the guest frame, so `[esp+4]` is not the argument there, and a `ret 4` would pop a
# return address the fastcall caller never pushed), an absolute address no window plants, a
# table walk, a conditional read of FLAGS the body never set, and a register the original's
# caller may have owned but this one does not.
COMPOSE_ROUTE_CPP = "cpp"
COMPOSE_ROUTE_ASM = "asm"
# A `__fastcall` body the guest read its argument off the stack in: the transcription is
# verbatim, and a wrapper puts a stand-in where the guest's caller had pushed the word.
COMPOSE_ROUTE_ASM_SHIM = "asm-shim"
# A reading budget, not a behavioural limit: the cap says how long a transcription may be before
# a person should read the body instead. It was 32, and the four bodies the composer refused for
# length alone were 34, 35, 40 and 50 instructions that resolved every other check -- their
# windows, their epilogue and their operand set all fit. The stand is the oracle for a
# transcription, so the cap stays at the length the queue actually reaches instead of the length
# that felt comfortable: measured with `wave --pick`, 32 claims 5 bodies of the pool, 48 claims 8,
# 64 claims all 9.
COMPOSE_MAX_INSNS = 64
COMPOSE_REF = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t"}
COMPOSE_PTR = {1: "byte ptr", 2: "word ptr", 4: "dword ptr"}
COMPOSE_PARENT = {"al": "eax", "ah": "eax", "ax": "eax", "cl": "ecx", "cx": "ecx",
                  "dl": "edx", "dx": "edx", "bl": "ebx", "bx": "ebx", "si": "esi",
                  "di": "edi", "bp": "ebp", "sp": "esp"}
COMPOSE_SUB_MASK = {"al": 0xFF, "ah": 0xFF00, "ax": 0xFFFF, "cl": 0xFF, "cx": 0xFFFF,
                    "dl": 0xFF, "dx": 0xFFFF, "bl": 0xFF, "bx": 0xFFFF, "si": 0xFFFF,
                    "di": 0xFFFF, "bp": 0xFFFF, "sp": 0xFFFF}
COMPOSE_BINARY = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^", "imul": "*"}
COMPOSE_SHIFT = {"shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>"}
# The operand kinds capstone's `X86_OP_*` name, and the mnemonics whose flags a `setcc` may read:
# a `setcc` with none of these before it reads FLAGS at entry, which is a value neither side's
# caller promised.
COMPOSE_OP_REG = 1
COMPOSE_OP_IMM = 2
COMPOSE_OP_MEM = 3
COMPOSE_FLAG_SETTERS = ("add", "sub", "and", "or", "xor", "shl", "sal", "shr", "sar", "inc",
                        "dec", "neg", "imul", "test", "cmp", "adc", "sbb", "bsf", "bsr",
                        "shrd", "shld")
# The instructions that carry a borrow or a carry in: they read FLAGS *and* set them, so a body
# that reaches one without setting FLAGS first depends on its caller's arithmetic.
COMPOSE_FLAG_CARRIERS = ("adc", "sbb")
# Every register the transcription tracks, and the callee-saved half of it: a body that walks on
# one of those corrupts the C++ caller's locals instead of answering.
COMPOSE_REGISTERS = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp", "esp")
COMPOSE_CALLEE_SAVED = ("ebx", "esi", "edi", "ebp")
# The conventions `effect_proto` spells `__fastcall`: their caller pushes nothing, so the
# original's `ret N` would pop four bytes the translation's caller never pushed.
COMPOSE_FASTCALL = ("kThiscall0", "kThiscall1")
# The conventions whose caller pushes its arguments, so a transcription that reads `[esp+4]` or
# `[ebp+8]` reads the argument the host caller put there. Under `__fastcall` that word is the
# host caller's own, which is why the C++ route names the slot instead of locating it.
COMPOSE_STACK_CALLS = ("kStdcall1", "kCdecl1", "kCdecl2", "kCdecl3")
COMPOSE_WRITE_ONLY = ("mov", "movzx", "movsx", "lea", "pop")
COMPOSE_READ_WRITE = ("add", "sub", "and", "or", "xor", "shl", "sal", "shr", "sar", "inc",
                      "dec", "neg", "not", "imul", "xchg", "adc", "sbb",
                      # `bsf`/`bsr` leave the destination alone when the source is zero, and
                      # `shrd`/`shld` when the count is zero, so the destination is a *read*
                      # of the entry value: classifying them as a definite write would claim
                      # a value the body only sometimes replaces (EV-0418).
                      "bsf", "bsr", "shrd", "shld")
COMPOSE_SETCC = tuple("set" + suffix for suffix in
                      ("e", "ne", "g", "ge", "l", "le", "a", "ae", "b", "be", "s", "ns", "o",
                       "no", "p", "np"))
# The mnemonics a transcription may carry. Everything here is position-independent: the body is
# copied into the host process and must behave identically there, so a `call`, a `jmp` out of
# the body, or an instruction whose effect depends on where it sits is not in the set.
COMPOSE_MNEMONICS = frozenset(COMPOSE_WRITE_ONLY + COMPOSE_READ_WRITE + COMPOSE_SETCC
                              + ("test", "cmp", "push", "nop", "ret", "leave"))
# Control flow inside the body. A transcription keeps a branch as a branch, so the only question
# the stand has to answer is whether the target is inside the same body; an unconditional jump
# out of it is a tail call the composition does not follow.
COMPOSE_BRANCHES = frozenset(("jmp", "jcxz", "jecxz") + tuple(
    "j" + suffix for suffix in ("e", "z", "ne", "nz", "g", "ge", "l", "le", "a", "ae", "b",
                                "be", "s", "ns", "o", "no", "p", "np", "pe", "po")))
EFFECT_ARGS = {"kThiscall0": 0, "kThiscall1": 1, "kThiscall2": 2,
               "kStdcall1": 1, "kStdcall2": 2, "kStdcall3": 3,
               "kCdecl0": 0, "kCdecl1": 1, "kCdecl2": 2, "kCdecl3": 3}


def compose_constant(value):
    """A constant in the spelling the hand-written bodies use: decimal while it is small.

    `mov eax, dword ptr [ebp + 8]` and `sub ecx, 1000h` are the same style `crt_allocaprobe.cpp`
    and `math_vec3length.cpp` are written in, and MASM needs the leading zero of `0A5h`.
    """
    if value < 0 or value > 255:
        digits = f"{value & 0xFFFFFFFF:X}h"
        return digits if digits[0].isdigit() else "0" + digits
    return str(value)


def compose_assembly(insn):
    """The instruction respelled the way the hand-written asm bodies spell it, or None.

    Capstone prints `dword ptr [ecx + 0x40]`; the house writes `dword ptr [ecx + 64]`. The
    operands are rebuilt from the decoded fields rather than from the printed string, so the
    displacement decides its own spelling and nothing is carried over by accident.
    """
    op_mem = 3
    parts = []
    for operand in insn.operands:
        if operand.type != op_mem:
            parts.append(insn.reg_name(operand.reg).lower() if operand.type != 2
                         else compose_constant(operand.imm))
            continue
        size = COMPOSE_PTR.get(operand.size)
        if size is None or operand.mem.segment:
            return None
        base = insn.reg_name(operand.mem.base).lower() if operand.mem.base else ""
        index = insn.reg_name(operand.mem.index).lower() if operand.mem.index else ""
        if not base and not index:
            # A bare `[45C16Ch]` is an *immediate* to the MSVC inline assembler, not a memory
            # reference: it truncates the address to the operand's width and loads a constant.
            # `mov al, byte ptr [45C16Ch]` assembled to `mov al, 6Ch`, so the translation
            # answered 0x6C on every variant while the original read the planted window
            # (EV-0414, 0x0018c316). The `ds:` override is what makes it a load, and it
            # assembles to the guest's own encoding, byte for byte.
            parts.append(f"{size} ds:[{compose_constant(operand.mem.disp & 0xFFFFFFFF)}]")
            continue
        inner = base
        if index:
            term = f"{index}*{operand.mem.scale}" if operand.mem.scale > 1 else index
            inner = f"{inner} + {term}" if inner else term
        if operand.mem.disp < 0:
            term = compose_constant(-operand.mem.disp)
            inner = f"{inner} - {term}" if inner else f"-{term}"
        elif operand.mem.disp > 0 or not inner:
            term = compose_constant(operand.mem.disp)
            inner = f"{inner} + {term}" if inner else term
        parts.append(f"{size} [{inner}]")
    return (insn.mnemonic + " " + ", ".join(parts)).strip()


def compose_owned(call):
    """The registers the translation's caller owns, by the convention the stand calls it.

    `self_va` arrives in ECX under both thiscall forms, and `arg1` in EDX under `kThiscall1`.
    Nothing else is ownable: EBX/ESI/EDI/EBP and, outside `kThiscall1`, EDX hold whatever the
    caller of the *translation* had, which is not what the original's caller held -- a body that
    reads one of them would be measuring the harness rather than the guest.
    """
    if call == "kThiscall1":
        return {"ecx", "edx"}
    if call == "kThiscall0":
        return {"ecx"}
    return set()


def compose_arg_slot(call, index):
    """The prototype's own name for the caller's `index`-th argument, or None.

    The original reads its arguments out of the frame its caller built; the translation receives
    them as its prototype names them, which under `__fastcall` is a register. The C++ route
    therefore resolves the slot to a *name* and never to a location, and only has to know which
    argument the slot was.
    """
    if index < 1 or index > EFFECT_ARGS.get(call, 0):
        return None
    return f"arg{index}"


def reg32(insn, register):
    """The 32-bit register a register id belongs to, so `al`/`ah`/`ax` are recognised as EAX."""
    name = insn.reg_name(register).lower()
    return COMPOSE_PARENT.get(name, name)


def compose_register(insn, operand):
    """The 32-bit register an operand names."""
    return reg32(insn, operand.reg)


def compose_blame(insn):
    """The shape every refusal below is phrased in."""
    return f"`{insn.mnemonic} {insn.op_str}` at {insn.address:#010x}"


def compose_operands(insn):
    """(registers read, registers written) by one instruction, from its decoded operands.

    The sets are what the *stand* has to own, so a destination is not a read (`mov eax, 5`
    defines EAX), a read-write binary reads its destination (`add eax, ebx` uses both), `xor
    eax, eax` is a definition rather than a use, and a one-operand `imul` reads EAX while it
    writes EDX. Every other instruction keeps the reading below: the first operand written, the
    rest read, and a memory operand reading its base and its index.
    """
    ops = insn.operands
    read, written = set(), set()

    def touch(operand, is_read, is_write):
        if operand.type == COMPOSE_OP_MEM:
            for register in (operand.mem.base, operand.mem.index):
                if register:
                    read.add(reg32(insn, register))
        elif operand.type == COMPOSE_OP_REG:
            name = compose_register(insn, operand)
            if is_read:
                read.add(name)
            if is_write:
                written.add(name)

    mnemonic = insn.mnemonic
    if not ops:
        return read, written
    if mnemonic == "leave":
        read.add("ebp")
        written.update(("esp", "ebp"))
    elif mnemonic == "push":
        touch(ops[0], True, False)
    elif mnemonic == "pop":
        touch(ops[0], False, True)
    elif mnemonic in ("test", "cmp"):
        for operand in ops:
            touch(operand, True, False)
    elif mnemonic in ("xor", "sub") and len(ops) == 2 and ops[0].type == COMPOSE_OP_REG \
            and ops[1].type == COMPOSE_OP_REG and ops[0].reg == ops[1].reg:
        touch(ops[0], False, True)      # `xor eax, eax` defines EAX; it does not use it
    elif mnemonic == "imul" and len(ops) == 1:
        read.add("eax")
        written.update(("eax", "edx"))
        touch(ops[0], True, False)
    elif mnemonic == "xchg":
        for operand in ops:
            touch(operand, True, True)
    elif mnemonic in COMPOSE_READ_WRITE:
        touch(ops[0], True, True)
        for operand in ops[1:]:
            touch(operand, True, False)
    elif mnemonic != "nop":
        touch(ops[0], False, True)
        for operand in ops[1:]:
            touch(operand, True, False)
    if mnemonic in COMPOSE_FLAG_SETTERS:
        written.add("flags")
    if mnemonic in COMPOSE_SETCC or mnemonic in COMPOSE_BRANCHES \
            or mnemonic in COMPOSE_FLAG_CARRIERS:
        read.add("flags")
    if mnemonic in ("jcxz", "jecxz"):
        read.add("ecx")
    return read, written


def compose_ownership(insns, owned):
    """The registers and FLAGS the body owns before each instruction, on every path to it.

    A straight "wrote it earlier" reading is too generous once the body branches: a value
    written on the fall-through is not owned where the two paths join, and the stand would then
    compare a register the harness never planted. So the sets are computed over the instruction
    graph with an intersection at every join. An instruction that no path reaches (the bytes
    after a `ret`) owns everything: it never runs.
    """
    count = len(insns)
    index = {insn.address: i for i, insn in enumerate(insns)}
    writes = [compose_operands(insn)[1] for insn in insns]
    successors = []
    for i, insn in enumerate(insns):
        if insn.mnemonic in COMPOSE_BRANCHES:
            target = index.get(insn.operands[0].imm)
            successors.append([i + 1] if target is None else
                              [target] if insn.mnemonic == "jmp" else [target, i + 1])
        elif insn.mnemonic == "ret":
            successors.append([])
        else:
            successors.append([i + 1])
    predecessors = [[] for _ in range(count)]
    for i, targets in enumerate(successors):
        for target in targets:
            if target < count:
                predecessors[target].append(i)
    before = [set() for _ in range(count)]
    after = [set() for _ in range(count)]
    for _ in range(count + 1):
        for i in range(count):
            if predecessors[i]:
                meet = set.intersection(*(after[p] for p in predecessors[i]))
                before[i] = meet & set(owned) if i == 0 else meet
            elif i == 0:
                before[i] = set(owned)
            else:
                before[i] = set(COMPOSE_REGISTERS) | {"flags"}
            after[i] = before[i] | writes[i]
    return before


def compose_planted(disp, width, planted):
    """Whether an absolute operand lies inside a block the fixture plants, or the reason it does not.

    `effect_member` plants dword-aligned windows, and the guest reads fields of such a block at
    any offset inside it -- `cmp word ptr [0x49cb02], ax` reads the second half of the window at
    `0x49cb00`. The test is therefore containment, not equality: the two sides read the same
    planted block, which is all the stand needs. An operand that straddles two blocks is owned
    only when both are planted, and `effect_member` plants both (EV-0418).
    """
    return any(window <= disp and disp + width <= window + 4 for window in planted)


def compose_mem_why(insn, operand, planted):
    """Why the stand cannot own a memory operand of `insn`, or None."""
    base = reg32(insn, operand.mem.base) if operand.mem.base else ""
    if base in ("esp", "ebp"):
        return f"{compose_blame(insn)} reads the stack: the translation is entered through " \
               f"the prototype, not through the guest frame"
    if operand.mem.index:
        return f"{compose_blame(insn)} walks a table: the fixture plants no index"
    if operand.mem.segment:
        return f"{compose_blame(insn)} uses a segment override"
    if not base and not compose_planted(operand.mem.disp, operand.size, planted):
        return f"{compose_blame(insn)} reaches {operand.mem.disp:#010x}, which no window plants"
    return None


def compose_asm_body(insns, windows, call, pops, shim=False):
    """The instructions transcribed into MASM, or (None, what the stand cannot own in them).

    A transcription is faithful by construction, so this refuses only what the *stand* cannot
    own: an absolute address no window plants (the two sides would read different memory), a
    register whose entry value only the original's caller owned (`compose_owned`), FLAGS the
    body never sets, an ESP the body leaves unbalanced, and a callee-saved register the body
    clobbers -- the C++ caller keeps its locals there, so a transcription that walks on one
    corrupts the harness instead of answering.

    Each line carries the address and the original text of the instruction it transcribes, the
    way the hand-written transcriptions do, because that trailer is what lets a reviewer check
    the body against the listing without a tool.
    """
    planted = set(windows)
    owned = compose_owned(call)
    mine = {register: False for register in COMPOSE_REGISTERS}   # True: the body made that value
    stack = []                   # (register, whether the pop gives the body's own value back)
    branches = [insn for insn in insns if insn.mnemonic in COMPOSE_BRANCHES]
    state = compose_stack_state(insns)
    ends = insns[-1].address + insns[-1].size if insns else 0
    labels = {}
    for insn in branches:
        target = insn.operands[0].imm
        if not insns[0].address <= target < ends:
            return None, f"{compose_blame(insn)} jumps to {target:#010x}, outside the body"
        labels.setdefault(target, f"lbl_{target:08x}")
    before = compose_ownership(insns, owned)
    lines = []
    taken = 0
    for step, insn in enumerate(insns):
        read, written = compose_operands(insn)
        for name in sorted(read):
            if name in ("esp", "ebp") or name in before[step]:
                continue
            if name == "flags":
                return None, f"{compose_blame(insn)} reads FLAGS the body never sets"
            return None, f"{compose_blame(insn)} reads `{name}`, which the caller of the " \
                         f"stand does not own"
        for operand in insn.operands:
            if operand.type == COMPOSE_OP_MEM:
                why = compose_asm_mem_why(insn, operand, planted, state[step], call, shim)
                if why:
                    return None, why
        for name in written:
            mine[name] = True
        if insn.mnemonic in COMPOSE_FLAG_SETTERS:
            flags_set = True
        if insn.mnemonic == "push":
            operand = insn.operands[0]
            name = compose_register(insn, operand) if operand.type == COMPOSE_OP_REG else None
            stack.append((name, bool(name) and mine[name]))
        elif insn.mnemonic == "pop":
            depth = state[step][0]
            if not branches:
                if not stack:
                    return None, f"{compose_blame(insn)} pops what the body never pushed"
                name, own = stack.pop()
                target = compose_register(insn, insn.operands[0])
                mine[target] = (name == target and own)
            else:
                if depth is None:
                    return None, f"{compose_blame(insn)} pops where two paths arrive at " \
                                 f"different stack depths"
                if depth == 0:
                    return None, f"{compose_blame(insn)} pops what the body never pushed"
                # The linear list cannot say which push this `pop` matches once the body
                # branches, so the value it restores is not the body's to claim.
                mine[compose_register(insn, insn.operands[0])] = False
        elif insn.mnemonic == "leave":
            if branches and state[step][1] is None:
                return None, f"{compose_blame(insn)} leaves through a frame two paths " \
                             f"disagree on"
            stack.clear()
            mine["ebp"] = False
        if insn.mnemonic == "ret":
            depth = state[step][0]
            if depth is None:
                return None, f"{compose_blame(insn)} returns from a depth two paths " \
                             f"disagree on"
            if depth:
                return None, f"leaves {depth} word(s) on the stack, so ESP does not survive " \
                             f"the return"
        if insn.mnemonic in COMPOSE_BRANCHES:
            text = f"{insn.mnemonic} {labels[insn.operands[0].imm]}"
        else:
            text = compose_assembly(insn)
        if text is None:
            return None, f"cannot spell the operand of {compose_blame(insn)}"
        bare = asm_bare_absolute(text)
        if bare is not None:
            return None, f"spelling `{text}` for {compose_blame(insn)} leaves `[{bare}]` a " \
                         f"bare absolute, which the assembler reads as an immediate"
        if insn.mnemonic == "ret" and pops and call in COMPOSE_FASTCALL and not shim:
            text = "ret"
        if insn.address in labels:
            lines.append(f"{labels[insn.address]}:")
        taken += 1
        lines.append(f"{text:<33}; {insn.address:#010x}  "
                     f"{insn.mnemonic.upper()} {insn.op_str}")
    clobbered = [register for register in COMPOSE_CALLEE_SAVED if mine[register]]
    if clobbered:
        return None, f"clobbers `{'`, `'.join(clobbered)}`, which the C++ caller keeps its " \
                     f"locals in"
    if taken > COMPOSE_MAX_INSNS:
        return None, f"{taken} instruction(s): longer than the {COMPOSE_MAX_INSNS} a " \
                     f"transcription is read in"
    return lines, None


def compose_cpp_body(insns, windows, call):
    """The body as one C++ statement per instruction, or (None, why it needs an asm hand).

    One statement per instruction, in the body's own order, so no write moves and a value read
    before a store keeps the value it read. Suitable only for a body that defines all 32 bits of
    EAX: a C++ `return` cannot carry a bit the body never computed, and EAX is then exactly what
    the stand compares. Every register a definition produced stays a named temporary, so a
    memory read is evaluated where the body read it, and the temporaries the body never used are
    silenced at the end (/W4 /WX turns C4189 into an error).
    """
    if any(insn.mnemonic in COMPOSE_BRANCHES for insn in insns):
        return None, "the body branches, and a statement per instruction cannot carry a path"
    planted = set(windows)
    value = {register: None for register in COMPOSE_REGISTERS}
    for register in compose_owned(call):
        value[register] = {"ecx": "self_va", "edx": "arg1"}[register]
    stack = []                      # the expression each `push` saved, for the matching `pop`
    frame = None                    # the `stack` length at `mov ebp, esp`, while EBP is the frame
    lines = []
    steps = 0

    def note(insn, statement):
        lines.append(f"{statement}  // {insn.mnemonic} {insn.op_str}")

    def define(insn, name, expr):
        """One statement defining a register, keeping the body's own value identities."""
        nonlocal steps
        parent = COMPOSE_PARENT.get(name, name)
        mask = COMPOSE_SUB_MASK.get(name)
        if mask is not None:
            old = value.get(parent)
            if old is None:
                return False
            expr = f"(({old} & {~mask & 0xFFFFFFFF:#x}u) | ({expr} & {mask:#x}u))"
        number = steps
        steps += 1
        value[parent] = f"t{number}"
        note(insn, f"uint32_t t{number} = {expr};")
        return True

    def source(insn, operand):
        """The C++ expression an operand reads, or None when this route cannot name it."""
        if operand.type == COMPOSE_OP_IMM:
            return f"{operand.imm & 0xFFFFFFFF:#x}u"
        if operand.type == COMPOSE_OP_REG:
            expr = value.get(compose_register(insn, operand))
            if expr is None:
                return None
            mask = COMPOSE_SUB_MASK.get(insn.reg_name(operand.reg).lower())
            return expr if mask is None else f"({expr} & {mask:#x}u)"
        if operand.type != COMPOSE_OP_MEM:
            return None
        base = reg32(insn, operand.mem.base) if operand.mem.base else ""
        if operand.mem.index or operand.mem.segment:
            return None
        if operand.mem.disp % 4:
            return None
        if base == "esp":
            return compose_arg_slot(call, operand.mem.disp // 4 - len(stack))
        if base == "ebp":
            if frame is None:
                return None
            return compose_arg_slot(call, operand.mem.disp // 4 - 1)
        if base in ("esp", "ebp"):
            return None
        if base == "ecx":
            if value.get("ecx") != "self_va":
                return None
            address = f"self_va + {operand.mem.disp:#04x}u"
        elif not base:
            if not compose_planted(operand.mem.disp, operand.size, planted):
                return None
            address = f"{operand.mem.disp:#010x}u"
        else:
            return None
        ref = COMPOSE_REF.get(operand.size)
        return None if ref is None else f"guest::ref<{ref}>({address})"

    def store(insn, operand, expr):
        """The statement that writes a memory operand, or None when the fixture owns no base."""
        base = reg32(insn, operand.mem.base) if operand.mem.base else ""
        if operand.type != COMPOSE_OP_MEM or operand.mem.index or operand.mem.segment:
            return None
        if base == "ecx":
            if value.get("ecx") != "self_va":
                return None
            address = f"self_va + {operand.mem.disp:#04x}u"
        elif not base:
            if not compose_planted(operand.mem.disp, operand.size, planted):
                return None
            address = f"{operand.mem.disp:#010x}u"
        else:
            return None
        ref = COMPOSE_REF.get(operand.size)
        if ref is None:
            return None
        if operand.size != 4:
            expr = f"static_cast<{ref}>({expr})"
        return f"guest::ref<{ref}>({address}) = {expr};"

    for insn in insns:
        mnemonic = insn.mnemonic
        ops = insn.operands
        if mnemonic in ("ret", "nop"):
            continue
        if mnemonic == "mov" and len(ops) == 2 and ops[0].type == COMPOSE_OP_REG \
                and ops[1].type == COMPOSE_OP_REG \
                and insn.reg_name(ops[0].reg).lower() == "ebp" \
                and insn.reg_name(ops[1].reg).lower() == "esp":
            frame = len(stack)
            value["ebp"] = None
            continue
        if mnemonic == "leave":
            stack.clear()
            frame = None
            value["ebp"] = None
            continue
        if mnemonic == "push":
            stack.append(value.get(compose_register(insn, ops[0]))
                         if ops[0].type == COMPOSE_OP_REG else None)
            continue
        if mnemonic == "pop":
            if not stack:
                return None, f"{compose_blame(insn)} pops what the body never pushed"
            value[compose_register(insn, ops[0])] = stack.pop()
            continue
        if mnemonic in ("test", "cmp"):
            for operand in ops:
                if operand.type == COMPOSE_OP_MEM:
                    why = compose_mem_why(insn, operand, planted)
                    if why:
                        return None, why
            continue
        if mnemonic in COMPOSE_SETCC:
            return None, f"{compose_blame(insn)} needs FLAGS as a value"
        if "ebp" in compose_operands(insn)[1]:
            frame = None
        dest = ops[0] if ops else None
        if dest is None:
            return None, f"{compose_blame(insn)} touches no operand"
        if mnemonic == "mov":
            if len(ops) != 2:
                return None, f"{compose_blame(insn)} needs a hand"
            expr = source(insn, ops[1])
            if expr is None:
                return None, f"{compose_blame(insn)} reads a value this route cannot name"
            if dest.type == COMPOSE_OP_REG:
                if not define(insn, insn.reg_name(dest.reg).lower(), expr):
                    return None, f"{compose_blame(insn)} writes a part of a register the body " \
                                 f"never defined"
                continue
            statement = store(insn, dest, expr)
            if statement is None:
                return None, f"{compose_blame(insn)} stores through a base the fixture does " \
                             f"not own"
            note(insn, statement)
            continue
        if mnemonic in ("movzx", "movsx"):
            if len(ops) != 2 or dest.type != COMPOSE_OP_REG:
                return None, f"{compose_blame(insn)} needs a hand"
            expr = source(insn, ops[1])
            if expr is None:
                return None, f"{compose_blame(insn)} reads a value this route cannot name"
            width = ops[1].size * 8
            if mnemonic == "movzx" and width != 32:
                expr = f"static_cast<uint32_t>({expr})"
            elif mnemonic == "movsx" and width != 32:
                signed = {8: "int8_t", 16: "int16_t"}.get(width)
                if signed is None:
                    return None, f"{compose_blame(insn)} widens a width this route cannot name"
                expr = f"static_cast<uint32_t>(static_cast<{signed}>({expr}))"
            if not define(insn, insn.reg_name(dest.reg).lower(), expr):
                return None, f"{compose_blame(insn)} writes a part of a register the body " \
                             f"never defined"
            continue
        if mnemonic == "lea":
            if len(ops) != 2 or dest.type != COMPOSE_OP_REG or ops[1].type != COMPOSE_OP_MEM \
                    or ops[1].mem.index or ops[1].mem.segment:
                return None, f"{compose_blame(insn)} needs a hand"
            offset = ops[1].mem.disp
            base = reg32(insn, ops[1].mem.base) if ops[1].mem.base else ""
            if base == "ecx":
                if value.get("ecx") != "self_va":
                    return None, f"{compose_blame(insn)} takes the address of a value this " \
                                 f"route cannot name"
                expr = f"self_va + {offset:#04x}u"
            elif not base:
                expr = f"{offset:#010x}u"
            else:
                return None, f"{compose_blame(insn)} takes the address of a value this route " \
                             f"cannot name"
            if not define(insn, insn.reg_name(dest.reg).lower(), expr):
                return None, f"{compose_blame(insn)} writes a part of a register the body " \
                             f"never defined"
            continue
        if mnemonic == "imul" and len(ops) == 3:
            if dest.type != COMPOSE_OP_REG:
                return None, f"{compose_blame(insn)} multiplies into memory"
            left = source(insn, ops[1])
            right = source(insn, ops[2])
            if left is None or right is None:
                return None, f"{compose_blame(insn)} multiplies a value this route cannot name"
            if not define(insn, insn.reg_name(dest.reg).lower(), f"{left} * {right}"):
                return None, f"{compose_blame(insn)} writes a part of a register the body " \
                             f"never defined"
            continue
        if mnemonic in ("xor", "sub") and len(ops) == 2 \
                and ops[0].type == COMPOSE_OP_REG and ops[1].type == COMPOSE_OP_REG \
                and ops[0].reg == ops[1].reg:
            # `xor eax, eax` and `sub eax, eax` are the zero idiom: they define the register
            # instead of reading it, so a body may start with one.
            if not define(insn, insn.reg_name(dest.reg).lower(), "0u"):
                return None, f"{compose_blame(insn)} writes a part of a register the body " \
                             f"never defined"
            continue
        if dest.type == COMPOSE_OP_REG:
            name = insn.reg_name(dest.reg).lower()
            target = value.get(compose_register(insn, dest))
            if target is None or (name in COMPOSE_SUB_MASK and not define(insn, name, target)):
                return None, f"{compose_blame(insn)} changes a value the body never defined"
            if mnemonic in COMPOSE_BINARY:
                if len(ops) != 2:
                    return None, f"{compose_blame(insn)} needs a hand"
                expr = source(insn, ops[1])
                if expr is None:
                    return None, f"{compose_blame(insn)} reads a value this route cannot name"
                expr = f"{target} {COMPOSE_BINARY[mnemonic]} {expr}"
            elif mnemonic in ("inc", "dec"):
                expr = f"{target} {'+' if mnemonic == 'inc' else '-'} 1u"
            elif mnemonic in ("neg", "not"):
                expr = f"{'0u -' if mnemonic == 'neg' else '~'}{target}"
            elif mnemonic in COMPOSE_SHIFT:
                if len(ops) != 2 or ops[1].type != COMPOSE_OP_IMM:
                    return None, f"{compose_blame(insn)} shifts by a count this route cannot " \
                                 f"name"
                count = ops[1].imm & 0x1F
                if mnemonic == "sar":
                    expr = f"static_cast<uint32_t>(static_cast<int32_t>({target}) >> {count})"
                else:
                    expr = f"{target} {COMPOSE_SHIFT[mnemonic]} {count}"
            else:
                return None, f"{compose_blame(insn)} needs a hand"
            if not define(insn, name, expr):
                return None, f"{compose_blame(insn)} writes a part of a register the body " \
                             f"never defined"
            continue
        if dest.type == COMPOSE_OP_MEM:
            target = source(insn, dest)
            if target is None:
                return None, f"{compose_blame(insn)} stores through a base the fixture does " \
                             f"not own"
            if mnemonic in COMPOSE_BINARY:
                if len(ops) != 2:
                    return None, f"{compose_blame(insn)} needs a hand"
                expr = source(insn, ops[1])
                if expr is None:
                    return None, f"{compose_blame(insn)} reads a value this route cannot name"
                statement = f"{target} {COMPOSE_BINARY[mnemonic]}= {expr};"
            elif mnemonic in ("inc", "dec"):
                statement = f"{target} {'+' if mnemonic == 'inc' else '-'}= 1u;"
            elif mnemonic in COMPOSE_SHIFT:
                if len(ops) != 2 or ops[1].type != COMPOSE_OP_IMM:
                    return None, f"{compose_blame(insn)} shifts by a count this route cannot " \
                                 f"name"
                statement = f"{target} {COMPOSE_SHIFT[mnemonic]}= {ops[1].imm & 0x1F};"
            else:
                return None, f"{compose_blame(insn)} needs a hand"
            note(insn, statement)
            continue
        return None, f"{compose_blame(insn)} needs a hand"
    if value.get("eax") is None:
        return None, "the body never defines EAX, so no `uint32_t` return can carry it"
    lines.append(f"return {value['eax']};")
    written = "\n".join(lines)
    for index in range(steps):
        if len(re.findall(rf"\bt{index}\b", written)) == 1:
            lines.append(f"(void)t{index};  // the body computed it and never read it")
    return lines, None


def compose_stack_state(insns):
    """The stack depth and the frame EBP names, before each instruction, where every path agrees.

    A transcription pushes and pops exactly as the original did, so the only thing that can go
    wrong at a join is that two paths arrive at different depths -- then a `pop` there is not the
    word the body pushed, and the transcription would return to a stack it did not build. The
    pair is `None` wherever the paths disagree or nothing reaches the instruction, and every
    caller treats that as a refusal.
    """
    count = len(insns)
    index = {insn.address: i for i, insn in enumerate(insns)}
    successors = []
    for i, insn in enumerate(insns):
        if insn.mnemonic in COMPOSE_BRANCHES:
            target = index.get(insn.operands[0].imm)
            successors.append([i + 1] if target is None else
                              [target] if insn.mnemonic == "jmp" else [target, i + 1])
        elif insn.mnemonic == "ret":
            successors.append([])
        else:
            successors.append([i + 1])
    predecessors = [[] for _ in range(count)]
    for i, targets in enumerate(successors):
        for target in targets:
            if target < count:
                predecessors[target].append(i)

    def step(insn, state):
        depth, frame = state
        mnemonic = insn.mnemonic
        ops = insn.operands
        if mnemonic == "mov" and len(ops) == 2 and ops[0].type == COMPOSE_OP_REG \
                and ops[1].type == COMPOSE_OP_REG \
                and insn.reg_name(ops[0].reg).lower() == "ebp" \
                and insn.reg_name(ops[1].reg).lower() == "esp":
            return (depth, depth)
        if mnemonic == "push":
            return (None if depth is None else depth + 1, frame)
        if mnemonic == "pop":
            return (None if depth is None else depth - 1, frame)
        if mnemonic == "leave":
            return (None if frame is None else frame - 1, None)
        written = compose_operands(insn)[1]
        if "esp" in written:
            words = None
            if mnemonic in ("add", "sub") and len(ops) == 2 and ops[1].type == COMPOSE_OP_IMM \
                    and ops[1].imm % 4 == 0 and depth is not None:
                words = ops[1].imm // 4 * (1 if mnemonic == "add" else -1)
            depth = None if words is None else depth + words
        if "ebp" in written:
            frame = None
        return (depth, frame)

    before = [(None, None)] * count
    after = [(None, None)] * count
    for _ in range(count + 1):
        for i, insn in enumerate(insns):
            incoming = [after[p] for p in predecessors[i]]
            if i == 0:
                incoming.append((0, None))
            if not incoming:
                before[i] = (None, None)                 # no path reaches it, so it never runs
            elif all(state == incoming[0] for state in incoming):
                before[i] = incoming[0]
            else:
                before[i] = (None, None)
            after[i] = step(insn, before[i])
    return before


def compose_asm_mem_why(insn, operand, planted, state, call, shim=False):
    """Why a transcription cannot read this memory operand, or None when the frame carries it.

    A naked body builds the original's frame itself, so a slot it addresses inside that frame is
    the same word on both sides: a local sits below the frame, and an argument sits where the
    host caller of a `__stdcall`/`__cdecl` prototype pushed it. Under `__fastcall` the caller
    pushed nothing, and then the slot holds the C++ caller's own word -- a different value that
    looks like a number, which is the kind of answer a stand cannot tell apart from a bug.
    """
    base = reg32(insn, operand.mem.base) if operand.mem.base else ""
    depth, frame = state
    if operand.mem.index:
        return f"{compose_blame(insn)} walks a table: the fixture plants no index"
    if operand.mem.segment:
        return f"{compose_blame(insn)} uses a segment override"
    if base in ("esp", "ebp"):
        if operand.mem.disp % 4:
            return f"{compose_blame(insn)} addresses part of a stack word"
        if base == "ebp":
            if frame is None:
                return f"{compose_blame(insn)} reads through EBP before the body makes it a " \
                       f"frame, so the slot belongs to its caller"
            slot = operand.mem.disp // 4 - 1
            if operand.mem.disp < 0:
                return None                              # a local of the body's own frame
        else:
            if depth is None:
                return f"{compose_blame(insn)} reads the stack where two paths disagree on " \
                       f"how deep it is"
            slot = operand.mem.disp // 4 - depth
            if slot < 0:
                # Below the entry ESP sits the body's own pushed word (`push ecx; mov [esp],
                # ecx`): both sides run the same `push`, so the word is theirs to own.
                return None
        if call not in COMPOSE_STACK_CALLS:
            if shim and slot == 1:
                return None                              # the wrapper's stand-in for `arg1`
            return f"{compose_blame(insn)} reads the caller's stack word {slot}, which the " \
                   f"translation's caller never pushed"
        if compose_arg_slot(call, slot) is None:
            return f"{compose_blame(insn)} reads stack word {slot}, beyond the " \
                   f"{EFFECT_ARGS.get(call, 0)} argument(s) the prototype declares"
        return None
    if not base and not compose_planted(operand.mem.disp, operand.size, planted):
        return f"{compose_blame(insn)} reaches {operand.mem.disp:#010x}, which no window plants"
    return None


def compose_member(member, raw):
    """(route, lines, why) for a member the effect stand already carries, or (None, why not).

    The route is `cpp` when the body writes all 32 bits of EAX and every instruction in it is
    one of the micro-ops above, and `asm` when the body leaves part of EAX to its caller and can
    be transcribed. Anything else needs a hand, and a hand is cheaper than a stand that measures
    the harness.
    """
    cap = disassembler()
    if not cap:
        return None, None, "capstone is not installed"
    md = cap[0]
    insns = list(md.disasm(raw, member["va"]))
    if sum(insn.size for insn in insns) != len(raw):
        return None, None, "the disassembly does not cover the whole body"
    ends = insns[-1].address + insns[-1].size if insns else member["va"]
    for insn in insns:
        if insn.mnemonic in COMPOSE_MNEMONICS:
            continue
        if insn.mnemonic not in COMPOSE_BRANCHES:
            return None, None, f"`{insn.mnemonic}` at {insn.address:#010x} is outside the " \
                               f"transcription set"
        if not insns[0].address <= insn.operands[0].imm < ends:
            return None, None, f"`{insn.mnemonic}` at {insn.address:#010x} leaves the body " \
                               f"for {insn.operands[0].imm:#010x}"
    pops = 0
    for insn in insns:
        if insn.mnemonic == "ret" and insn.op_str.strip():
            pops = int(insn.op_str.strip(), 0) // 4
    if member["ret_mask"] == 0xFFFFFFFF:
        lines, why = compose_cpp_body(insns, member["windows"], member["call"])
        if lines is not None:
            return COMPOSE_ROUTE_CPP, lines, \
                "every path to the `ret` writes all 32 bits of EAX"
    else:
        why = f"the body leaves {32 - bin(member['ret_mask']).count('1')} bit(s) of EAX to " \
              f"its caller"
    lines, asm_why = compose_asm_body(insns, member["windows"], member["call"], pops)
    if lines is not None:
        return COMPOSE_ROUTE_ASM, lines, f"{len(insns)} instruction(s) transcribed verbatim " \
                                         f"(`{COMPOSE_ROUTE_CPP}` route refused: {why})"
    if member["call"] == "kThiscall1" and pops == 1:
        shimmed, shim_why = compose_asm_body(insns, member["windows"], member["call"], pops,
                                             shim=True)
        if shimmed is not None:
            return COMPOSE_ROUTE_ASM_SHIM, shimmed, \
                f"{len(insns)} instruction(s) transcribed verbatim behind a `__fastcall` " \
                f"argument stand-in " \
                f"(`{COMPOSE_ROUTE_ASM}` route refused: {asm_why})"
        asm_why = f"{asm_why}; the argument stand-in does not fit either: {shim_why}"
    return None, None, asm_why


def compose_reason(why):
    """A refusal as a tally key: one row per shape, whatever address it was found at."""
    key = re.sub(r"`[^`]*`", "<insn>", why)
    key = re.sub(r"0x[0-9a-f]+", "<addr>", key)
    return key if len(key) <= 92 else key[:89] + "..."


EFFECT_CALLEE_MEMO = {}
EFFECT_CALLEE_CONTRACTS = {}
EFFECT_CALLEE_STACK = []


def effect_callee_contract(target):
    """The full stand contract of a callee, closed recursively over its own calls.

    A depth-one check was unsound: it approved a callee under an independent fixture without
    proving the caller supplies the ECX pointer and stack arguments that callee dereferences,
    and it stopped at the first call boundary so a callee's own callees were never carried.
    This returns the callee's `effect_member` entry (with `self_read` and stack requirements)
    or `(None, why)`. A call cycle is refused because the fixture cannot give each level its
    own block; the recursion stack makes that refusal deterministic and the cache is keyed by
    the target VA.
    """
    if target in EFFECT_CALLEE_STACK:
        return None, f"recursive call cycle through {target:#010x}"
    hit = EFFECT_CALLEE_CONTRACTS.get(target)
    if hit is None:
        EFFECT_CALLEE_STACK.append(target)
        try:
            member, why = effect_member(target, allow_calls=True)
        finally:
            EFFECT_CALLEE_STACK.pop()
        hit = (member, why) if member is not None else (None, why)
        EFFECT_CALLEE_CONTRACTS[target] = hit
    return hit


def effect_callee_ok(target):
    """Whether the stand can run `target` live, as the callee both sides call together.

    `RunEffectOriginal`/`RunEffectTranslated` execute the *real* guest callee on both sides, so
    a callee that writes through a pointer it derives from its arguments kills the process on
    the fixture's tag instead of failing a row: `0x0036ac46` calls `0x00371dd6`, and
    `0x00371def` inside it stored to `0x1E6E4D2C`.  The mapping is verified with `xbe::map()`
    overwriting the host PE header, so the access violation is never dispatched as an exception
    -- the whole run dies silently and takes every later row with it.
    The relation is closed recursively: a callee is carried when its own body and every callee
    it calls survive the stand's reading, with the call sites below proving they receive the
    self/argument pointers and stack words they require.
    """
    safe, why = effect_callee_contract(target)
    hit = (safe is not None, "" if safe is not None else why)
    EFFECT_CALLEE_MEMO[target] = hit
    return hit


def effect_member(va, facts=None, raw=None, allow_calls=False, direct=False):
    """The stand member a body's bytes support, or (None, why the stand cannot carry it).

    Everything here is a reading of the body itself: the convention from the epilogue, the
    argument count from the `[esp+N]` reads, and the windows from the absolute addresses its
    operands name. A one-level pointer that the body loads from a self/arg block field
    (`mov eax,[ecx+4]; mov eax,[eax+0x1c]`) is planted by the fixture into
    `g_effect_ptr_block[i]` (at most `EFFECT_MAX_PTR_FIELDS`), so its target is compared word
    for word; a deeper pointer chain would need a real heap, and one that divides would need
    a promise the fixture cannot make, so both are refused instead of guessed.

    With `direct` the single outgoing direct call is intercepted by the stand's recorder
    (`DirectCallScope`) instead of running the real callee. That changes nothing about the
    caller-side model: the body is still read from its own bytes, the intercepted callee must
    have a proved ABI and fixture-comparable inputs, and only the callee body is skipped.
    """
    row = function_row(va)
    if row is None:
        return None, "not in functions_sp.csv"
    if raw is None:
        _shape, raw = decode_body(va)
    if not raw:
        return None, "not mapped"
    patched = hle_patches.why_overlap(va, len(raw))
    if patched:
        return None, patched
    if len(raw) < PATCH_LEN:
        return None, f"{len(raw)} B: shorter than the 5-byte patch"
    cap = disassembler()
    if not cap:
        return None, "capstone is not installed"
    md = cap[0]
    op_reg, op_mem, op_imm = 1, 3, cap[4]
    if facts is None:
        facts = body_facts(raw, va)
    insns = list(md.disasm(raw, va))
    if sum(insn.size for insn in insns) != len(raw):
        return None, "the disassembly does not cover the whole body"
    if facts["calls"] and not allow_calls:
        return None, f"calls {facts['calls']} function(s)"
    # A body with outgoing calls is compared against the original bytes *with the same callee*
    # on both sides (`RunEffectOriginal`/`RunEffectTranslated` in diff.cpp): the stand can
    # carry it when every call is direct to a guest address the image maps **and** that callee
    # survives the stand's own reading. An indirect call through a slot or a register lands
    # wherever the fixture's tag points, so it stays refused.
    #
    # `direct` is the stricter same-target variant: the stand swaps the first five bytes of
    # that one callee with a recorder (`DirectCallScope`), so the callee body never runs. The
    # contract is then proved from the callee's own ABI and from the caller's outgoing stack
    # and volatile registers being fixture-comparable, not from the callee's body. Every call
    # in the body must target the same proved callee with the same pushed/pop contract. The
    # recorder stores every invocation, so a body whose branches are conservative forward-only
    # jumps inside the decoded instructions can skip or repeat a call: `direct_dynamic` let the
    # comparator require equal observed counts instead of one invocation per static call site.
    call_contracts = {}
    call_pops = {}
    call_windows = []
    call_imms = []
    call_imms_dropped = 0
    direct_meta = None
    direct_metas = []
    direct_targets = []
    direct_target_by_va = {}
    direct_dynamic = 0
    if direct:
        if not allow_calls:
            return None, "direct call mode requires allow_calls"
        if facts["calls"] < 1:
            return None, (f"direct call mode needs at least one call "
                          f"(body has {facts['calls']})")
        call_insns = [insn for insn in insns if insn.mnemonic == "call"]
        if len(call_insns) != facts["calls"]:
            return None, (f"direct call mode needs one decoded call per call fact "
                          f"(decoded {len(call_insns)}, facts {facts['calls']})")
        if len(call_insns) > 16:
            return None, (f"direct call mode records at most 16 calls "
                          f"(body has {len(call_insns)})")
        # The dynamic call count is only a bounded comparison when control flow is acyclic and
        # every branch is a forward jump to a decoded instruction of this body. A backward edge
        # could loop forever in one side, and a target outside the body is followed by the
        # decoder for unknown code. Loops and far jumps stay refused, not modelled.
        branch_addrs = {insn.address for insn in insns}
        branch_count = 0
        for insn in insns:
            mnemonic = insn.mnemonic
            if mnemonic in ("loop", "loope", "loopne", "loopz", "loopnz",
                            "jecxz", "jcxz"):
                return None, (f"direct call mode refuses loop instruction "
                              f"at {insn.address:#010x}")
            if not (mnemonic.startswith("j") or mnemonic == "ljmp"):
                continue
            if not insn.operands or insn.operands[0].type != op_imm:
                return None, (f"direct call mode needs immediate branches "
                              f"(at {insn.address:#010x})")
            target = insn.operands[0].imm & 0xFFFFFFFF
            if not (insn.address < target < va + len(raw)):
                return None, (f"direct call mode needs forward-only in-body branches "
                              f"(branch at {insn.address:#010x} targets {target:#010x})")
            if target not in branch_addrs:
                return None, (f"direct call mode branch target {target:#010x} is not an "
                              f"instruction boundary")
            branch_count += 1
        direct_dynamic = 1 if branch_count else 0
        import draftbody
        for insn in call_insns:
            target = (insn.operands[0].imm
                      if insn.operands and insn.operands[0].type == op_imm else None)
            if target is None:
                return None, f"indirect call at {insn.address:#010x}"
            if target not in direct_target_by_va and len(direct_targets) >= 8:
                return None, (f"direct calls target more than 8 distinct callees "
                              f"(first extra is {target:#010x})")
            try:
                section = guest_image().section_for_va(target)
            except (ValueError, AssertionError, KeyError):
                return None, f"call at {insn.address:#010x} leaves the image ({target:#010x})"
            if not (int(section.get("flags", 0)) & EXECUTABLE):
                return None, (f"direct call target {target:#010x} is not in an executable "
                              f"section")
            if va <= target < va + len(raw):
                return None, (f"direct call target {target:#010x} overlaps the caller "
                              f"{va:#010x}")
            if (target & 0xFFF) > 0xFFB:
                return None, (f"direct call target {target:#010x} crosses a page boundary "
                              f"inside its 5-byte recorder patch")
            raw_abi = guest_abi(target)
            tm = draftbody.classify_abi(raw_abi) if raw_abi is not None else None
            if tm is None:
                return None, f"direct call target {target:#010x} has no proved epilogue"
            kind = tm.get("kind")
            if kind not in ("thiscall0", "thiscallN", "cdecl", "stdcall"):
                return None, (f"direct call target {target:#010x} ABI unsupported: "
                              f"{tm.get('reason', kind)}")
            pops = int(tm.get("pops") or 0)
            need = int(draftbody.abi_need(tm) or 0)
            if pops < 0 or pops > 16:
                return None, (f"direct call target {target:#010x} pops {pops} words; "
                              f"recorder covers only 0..16")
            if need < 0 or need > 16:
                return None, (f"direct call target {target:#010x} reads {need} stack "
                              f"argument(s); recorder covers only 0..16")
            descriptor = {
                "target": target,
                "kind": kind,
                "pops": pops,
                "args": need,
                "ecx": 1 if raw_abi.get("ecx") else 0,
                "edx": 1 if raw_abi.get("edx") else 0,
            }
            known = direct_target_by_va.get(target)
            if known is None:
                direct_target_by_va[target] = descriptor
                direct_targets.append(descriptor)
            else:
                for key in ("kind", "pops", "args", "ecx", "edx"):
                    if descriptor[key] != known[key]:
                        return None, (f"direct calls to {target:#010x} disagree on {key}: "
                                      f"{known[key]!r} vs {descriptor[key]!r}")
            meta = {"call_addr": insn.address, **descriptor}
            meta["need"] = need
            if direct_meta is None:
                direct_meta = descriptor
            direct_metas.append(meta)
            child = {
                "ret_mask": 0xFFFFFFFF,
                "ecx_preserved": False,
                "pops": pops,
                "arg_node": None,
                "arg_words": 0,
                "self_read": False,
                "windows": [],
                "imms": [],
                "imms_dropped": 0,
                "direct": meta,
            }
            call_contracts[insn.address] = child
            call_pops[insn.address] = pops
        ncalls = facts["calls"]
    elif allow_calls:
        for insn in insns:
            if insn.mnemonic != "call":
                continue
            target = insn.operands[0].imm if insn.operands and insn.operands[0].type == op_imm else None
            if target is None:
                return None, f"indirect call at {insn.address:#010x}"
            try:
                guest_image().section_for_va(target)
            except (ValueError, AssertionError, KeyError):
                return None, f"call at {insn.address:#010x} leaves the image ({target:#010x})"
            child, why = effect_callee_contract(target)
            if child is None:
                return None, (f"callee is not fixture-safe: {insn.address:#010x} calls "
                              f"{target:#010x} ({why})")
            if int(child.get("imms_dropped", 0) or 0):
                return None, (f"callee {target:#010x} drops {child['imms_dropped']} "
                              f"constant(s)")
            call_contracts[insn.address] = child
            call_pops[insn.address] = int(child.get("pops", 0) or 0)
            for win in child.get("windows", []):
                if win not in call_windows:
                    call_windows.append(win)
            for value in child.get("imms", []):
                if value not in call_imms:
                    call_imms.append(value)
            call_imms_dropped += int(child.get("imms_dropped", 0) or 0)
        ncalls = facts["calls"]
    else:
        ncalls = 0
    if facts["last"] not in ("ret", "retf"):
        return None, f"does not end in `ret` (ends in `{facts['last']}`)"
    # Soundness of the reading below rests on four must-analyses over the CFG: the definite
    # stack depth and EBP frame, which register holds a fixture pointer (self or one argument
    # word), the outgoing stack image at a call, and which bits of EAX reach every return.
    # A body the model cannot follow is refused rather than guessed.
    depth_at, frame_depth, frame_at, stack_problem = effect_stack_depths(
        insns, va, len(raw), call_pops)
    if stack_problem:
        return None, f"stack model: {stack_problem}"
    ptr_origins = effect_ptr_origins(
        insns, frame_at, frame_depth, va, len(raw), call_pops, depth_at, call_contracts)
    const_at = effect_const_regs(insns, va, len(raw), call_pops, depth_at)
    shadow_at = effect_shadow_stacks(
        insns, frame_at, frame_depth, va, len(raw), ptr_origins, call_pops, depth_at, const_at)
    xmm_at, xmm_problem = effect_xmm_defined(insns, va, len(raw))
    if xmm_problem:
        return None, xmm_problem
    ecx_self_at = effect_ecx_self_at(insns, va, len(raw))
    self_read = False
    self_lo = None
    self_hi = None
    arg_words = 0
    windows = []
    ret_mask = 0
    eax_written = False
    imm = 0
    imms = []
    arith = []
    consts = set()  # every constant the body could be compared against, truncated or not
    if call_windows:
        for win in call_windows:
            if win in windows:
                continue
            if len(windows) == EFFECT_MAX_WINDOWS:
                return None, f"more than {EFFECT_MAX_WINDOWS} absolute windows across calls"
            windows.append(win)
    if call_imms:
        for value in call_imms:
            if not value or value in imms:
                continue
            if len(imms) >= EFFECT_MAX_IMMS:
                call_imms_dropped += 1
            else:
                imms.append(value)
    arg_slots = []
    ptr_fields = []
    field_copies = []
    self_state_reads = set()
    self_state_writes = set()

    def note_arg_slot(slot):
        if not (0 <= slot <= 2):
            return f"argument word {slot} is out of range 0..2"
        if slot not in arg_slots:
            if len(arg_slots) >= 3:
                return "dereferences more than three argument words"
            arg_slots.append(slot)
        return None
    # Refusals that depend only on the opcode are checked on every decoded instruction,
    # reachable or not, so a body's bytes mean the same thing as before.
    for insn in insns:
        if insn.prefix[1] != 0 or insn.mnemonic in (
                "xchg", "lock", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xadd"):
            return None, f"atomic/prefix at {insn.address:#010x}"
        offset = insn.address - va
        if insn.mnemonic.startswith("f") and 0 <= offset < len(raw) \
                and raw[offset] in range(0xD8, 0xE0):
            return None, f"x87 at {insn.address:#010x}"
        if insn.mnemonic in ("div", "idiv"):
            return None, "divides: the fixture cannot promise a non-zero divisor"
        if insn.mnemonic in ("movs", "stos", "lods", "cmps", "scas", "ins", "outs"):
            return None, f"string instruction at {insn.address:#010x}"
        # Every branch must stay inside the body: a `jmp` out of it is a tail call into code
        # the stand knows nothing about, and a conditional jump out of it means the decode
        # stopped short of the real body.
        if insn.groups and cap[2] in insn.groups and insn.operands \
                and insn.operands[0].type == op_imm \
                and not (va <= insn.operands[0].imm < va + len(raw)):
            kind = "tail jump" if insn.mnemonic in ("jmp", "ljmp") else "branch"
            return None, f"{kind} out of the body at {insn.address:#010x}"
        # A jump through a register or a loaded slot lands wherever that value points: the
        # stand would jump into the tag its own fixture planted there (EV-0410).
        if insn.mnemonic in ("jmp", "ljmp") and insn.operands \
                and insn.operands[0].type != op_imm:
            return None, f"jumps through a value at {insn.address:#010x}"
        # A body that compares an argument against a constant can never be told apart by a
        # grid of unrelated arguments (EV-0410): the last two variants replay this constant.
        # The same holds for every constant a field is compared against -- the tag pattern
        # never equals one of them, so the taken branch was never exercised (EV-0411) -- and
        # the block replays all of them, so they are collected here and not just the first.
        if insn.mnemonic in ("cmp", "test", "and", "or", "xor"):
            for op in insn.operands:
                if op.type != op_imm:
                    continue
                value = op.imm & 0xFFFFFFFF
                if insn.mnemonic == "cmp" and imm == 0 and value > 0:
                    imm = value
                consts.add(value)
                if value and value not in imms and len(imms) < EFFECT_MAX_IMMS:
                    imms.append(value)
        # A constant the body *combines* a field with (`and eax, 0xC00000`, `sub eax, 0x800000`)
        # is as interesting as one it compares against: the edge is the case that makes the
        # result exactly zero, and a grid that never reaches it left `sub 0x800000` mutated to
        # `sub 0x800004` reading as EQUIVALENT (EV-0411). These are collected apart and only
        # fill the slots the comparisons left free, so no measure already taken moves.
        if insn.mnemonic in ("add", "sub") and insn.operands \
                and insn.operands[-1].type == op_imm:
            first = insn.operands[0]
            if first.type == op_reg:
                base = insn.reg_name(first.reg).lower()
            elif first.type == op_mem and first.mem.base:
                base = insn.reg_name(first.mem.base).lower()
            else:
                base = ""
            value = insn.operands[-1].imm & 0xFFFFFFFF
            if base not in ("esp", "ebp") and value and value not in arith:
                arith.append(value)
                consts.add(value)
    for insn in insns:
        if insn.address not in depth_at:
            continue
        addr = insn.address
        depth = depth_at[addr]
        mnemonic = insn.mnemonic
        origin_at = ptr_origins.get(addr, {})
        arg_regs = {reg for reg, (kind, _base, _off) in origin_at.items() if kind == "arg"}
        written = effect_written_info(insn)
        if written is None:
            return None, f"cannot model register writes at {addr:#010x}"
        families, eax_bits = written
        reads = effect_read_info(insn)
        if reads is None:
            return None, f"cannot model register reads at {addr:#010x}"
        # ECX holds the object until the body redefines it: `mov ecx,[ebp+8]` makes it a plain
        # register holding an argument, and a `[ecx+disp]` after that dereferences a pointer
        # the fixture cannot supply. The must-analysis is over the CFG, so any path that
        # redefines ECX kills the self alias at the join.
        if mnemonic != "call" and "ecx" in reads and ecx_self_at.get(addr):
            self_read = True
        if mnemonic == "call" or eax_bits:
            eax_written = True
        if mnemonic == "call":
            child = call_contracts.get(addr)
            if child is None:
                return None, f"call at {addr:#010x} has no validated contract"
            if child.get("direct"):
                dm = child["direct"]
                need = int(dm["need"])
                if need:
                    shadow = shadow_at.get(addr)
                    if shadow is None:
                        return None, (f"call at {addr:#010x} has no definite "
                                      f"outgoing stack")
                    if len(shadow) < need:
                        return None, (f"call at {addr:#010x} supplies "
                                      f"{len(shadow)} stack word(s), callee reads {need}")
                    for slot in range(need):
                        entry = shadow[slot]
                        if not isinstance(entry, tuple) or entry[0] not in ("imm", "ptr", "safe"):
                            return None, (f"call at {addr:#010x} argument word "
                                          f"{slot} is not fixture-safe")
                        if entry[0] == "ptr":
                            if entry[1] not in ("self", "arg"):
                                return None, (f"call at {addr:#010x} argument word "
                                              f"{slot} has unknown pointer origin")
                            if entry[1] == "self":
                                self_read = True
                if dm.get("ecx"):
                    ecx_origin = origin_at.get("ecx")
                    ecx_const = const_at.get(addr, {}).get("ecx")
                    if ecx_origin is not None and ecx_origin[0] in ("self", "arg"):
                        if ecx_origin[0] == "self":
                            self_read = True
                    elif ecx_const is None:
                        return None, (f"call at {addr:#010x} passes a non-comparable "
                                      f"ECX to target {dm['target']:#010x}")
                if dm.get("edx"):
                    edx_origin = origin_at.get("edx")
                    edx_const = const_at.get(addr, {}).get("edx")
                    if edx_origin is not None and edx_origin[0] in ("self", "arg"):
                        if edx_origin[0] == "self":
                            self_read = True
                    elif edx_const is None:
                        return None, (f"call at {addr:#010x} passes a non-comparable "
                                      f"EDX to target {dm['target']:#010x}")
            else:
                if child.get("self_read"):
                    ecx_origin = origin_at.get("ecx")
                    if ecx_origin is None or ecx_origin[0] not in ("self", "arg"):
                        return None, (f"call at {addr:#010x} passes no fixture block "
                                      f"in ECX to a callee that reads self")
                    kind, slot, base_off = ecx_origin
                    child_lo = child.get("self_lo")
                    child_hi = child.get("self_hi")
                    if base_off != 0 and child_lo is not None:
                        if not (0 <= base_off + child_lo
                                and base_off + child_hi <= 0x1000):
                            return None, (f"call at {addr:#010x} passes self+{base_off:#x} "
                                          f"outside the block")
                    if kind == "self":
                        self_read = True
                        if child_lo is not None:
                            lo = base_off + child_lo
                            hi = base_off + child_hi
                            self_lo = lo if self_lo is None else min(self_lo, lo)
                            self_hi = hi if self_hi is None else max(self_hi, hi)
                    else:
                        why = note_arg_slot(slot)
                        if why:
                            return None, why
                shadow = shadow_at.get(addr)
                want_slots = child.get("arg_nodes")
                if want_slots is None:
                    legacy = child.get("arg_node")
                    want_slots = [legacy] if legacy is not None else []
                need = int(child.get("arg_words", 0) or 0)
                if want_slots or need:
                    if shadow is None:
                        return None, (f"call at {addr:#010x} has no definite "
                                      f"outgoing stack")
                    for want in want_slots:
                        want = int(want)
                        if not (0 <= want < len(shadow)):
                            return None, (f"call at {addr:#010x} does not supply "
                                          f"argument word {want}")
                        entry = shadow[want]
                        if not (isinstance(entry, tuple) and entry[0] == "ptr"
                                and entry[3] == 0):
                            return None, (f"call at {addr:#010x} does not pass a "
                                          f"fixture block in argument word {want}")
                        _tag, kind, slot, _off = entry
                        if kind not in ("self", "arg"):
                            return None, (f"call at {addr:#010x} argument word "
                                          f"{want} passes a pointer field value")
                        if kind == "self":
                            self_read = True
                            child_lo = child.get("self_lo")
                            if child_lo is not None:
                                self_lo = (child_lo if self_lo is None
                                           else min(self_lo, child_lo))
                                self_hi = (child.get("self_hi") if self_hi is None
                                           else max(self_hi, child.get("self_hi")))
                        else:
                            why = note_arg_slot(slot)
                            if why:
                                return None, why
                    if need:
                        if len(shadow) < need:
                            return None, (f"call at {addr:#010x} supplies "
                                          f"{len(shadow)} stack word(s), callee reads {need}")
                        for slot in range(need):
                            entry = shadow[slot]
                            if not isinstance(entry, tuple) or entry[0] == "host":
                                return None, (f"call at {addr:#010x} argument word "
                                              f"{slot} is not fixture-safe")
        for index, op in enumerate(insn.operands):
            if op.type == op_mem:
                base = insn.reg_name(op.mem.base).lower() if op.mem.base else ""
                index_reg = insn.reg_name(op.mem.index).lower() if op.mem.index else ""
                if index_reg:
                    # EV-5357: `lea eax,[ecx+eax-0x10]` computes an address out of the word the
                    # body just loaded from its argument. LEA never dereferences, so the result
                    # is comparable like any other arithmetic on the planted block. Every
                    # instruction that does read through a scaled register stays refused: the
                    # address would mix the fixture's two blocks and neither side owns it.
                    if insn.mnemonic == "lea" and index_reg in arg_regs:
                        continue
                    return None, f"indexed operand at {addr:#010x}"
                origin = (origin_at.get(effect_canon_reg(base))
                          if base in FULL_REGS else None)
                is_write = index == 0 and effect_writes_memory(insn)
                is_readmodify = is_write and insn.mnemonic in {
                    "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec",
                    "neg", "not", "shl", "shr", "sar", "rol", "ror", "rcl", "rcr",
                    "bts", "btr", "btc"}
                is_read = (not is_write) or is_readmodify
                if base == "esp":
                    # `depth` is how far ESP sits below the entry SP: with pushes
                    # outstanding, `[esp+disp]` reaches the entry stack at `disp - depth`,
                    # where word 0 begins at +4 (the return address occupies +0..+3).
                    arg_disp = op.mem.disp - depth
                    if arg_disp < 4 and arg_disp + op.size > 0:
                        verb = "writes" if is_write else "reads"
                        return None, f"{verb} the return address at {addr:#010x}"
                    if arg_disp >= 4:
                        if is_write:
                            return None, f"writes a caller stack argument at {addr:#010x}"
                        touched = (arg_disp - 4 + op.size + 3) // 4
                        arg_words = max(arg_words, touched)
                elif base == "ebp":
                    if not frame_at.get(addr) or frame_depth is None:
                        return None, f"dereferences EBP without a frame at {addr:#010x}"
                    entry_off = op.mem.disp - frame_depth
                    if entry_off < 4 and entry_off + op.size > 0:
                        verb = "writes" if is_write else "reads"
                        return None, f"{verb} the return address at {addr:#010x}"
                    if entry_off < 0 and entry_off + op.size > -frame_depth:
                        verb = "writes" if is_write else "reads"
                        return None, f"{verb} the saved frame at {addr:#010x}"
                    if entry_off >= 4:
                        if is_write:
                            return None, f"writes a caller stack argument at {addr:#010x}"
                        touched = (entry_off - 4 + op.size + 3) // 4
                        arg_words = max(arg_words, touched)
                elif origin is not None:
                    kind, slot, base_off = origin
                    disp = op.mem.disp + base_off
                    if kind == "self":
                        self_read = True
                        if not (0 <= disp and disp + op.size <= 0x1000):
                            return None, f"self displacement {disp:#x} is outside the block"
                        if op.size == 4 and disp % 4 == 0:
                            if is_read:
                                self_state_reads.add(disp)
                            if is_write:
                                self_state_writes.add(disp)
                        self_lo = disp if self_lo is None else min(self_lo, disp)
                        self_hi = (disp + op.size if self_hi is None
                                   else max(self_hi, disp + op.size))
                    elif kind == "arg":
                        # A store through the argument pointer lands inside the shared block,
                        # which `CompareEffect` snapshots and compares word for word after
                        # each side. It is observed like a return value, so it admits when the
                        # whole access stays inside the 0x1000-byte fixture block.
                        if not (disp >= 0 and disp + op.size <= 0x1000):
                            return None, (f"argument displacement {disp:#x} is outside "
                                          f"the block at {addr:#010x}")
                        why = note_arg_slot(slot)
                        if why:
                            return None, why
                    elif kind == "fld":
                        container_code = slot >> 16
                        field_off = slot & 0xFFFF
                        disp = base_off + op.mem.disp
                        if not (0 <= disp and disp + op.size <= 0x1000):
                            return None, (f"pointer field displacement {disp:#x} is outside "
                                          f"the block at {addr:#010x}")
                        key = (container_code, field_off)
                        if key not in ptr_fields:
                            if len(ptr_fields) >= EFFECT_MAX_PTR_FIELDS:
                                return None, (f"dereferences more than "
                                              f"{EFFECT_MAX_PTR_FIELDS} pointer fields")
                            ptr_fields.append(key)
                        if container_code == 0:
                            self_read = True
                        else:
                            why = note_arg_slot(container_code - 1)
                            if why:
                                return None, why
                    if is_write and kind in ("self", "arg") \
                            and len(insn.operands) > 1 \
                            and insn.operands[1].type == op_reg and insn.operands[1].size == 4:
                        # A block word written from a pointer field carries that field's value
                        # into the destination (EV-5987: `edx=[slot0+4]; [slot1+4]=edx`). The
                        # source must be planted too, or the copied grid word is dereferenced.
                        src_reg = insn.reg_name(insn.operands[1].reg).lower()
                        src_origin = origin_at.get(src_reg) if src_reg in FULL_REGS else None
                        if src_origin is not None and src_origin[0] == "fld":
                            target_code = 0 if kind == "self" else slot + 1
                            target = (target_code, disp)
                            source = (src_origin[1] >> 16, src_origin[1] & 0xFFFF)
                            if target != source:
                                field_copies.append((target, source))
                elif base == "ecx":
                    if not ecx_self_at.get(addr):
                        return None, f"dereferences a loaded ECX at {addr:#010x}"
                    self_read = True
                    if not (0 <= op.mem.disp and op.mem.disp + op.size <= 0x1000):
                        return None, f"self displacement {op.mem.disp:#x} is outside the block"
                    if op.size == 4 and op.mem.disp % 4 == 0:
                        if is_read:
                            self_state_reads.add(op.mem.disp)
                        if is_write:
                            self_state_writes.add(op.mem.disp)
                    self_lo = (op.mem.disp if self_lo is None
                               else min(self_lo, op.mem.disp))
                    self_hi = (op.mem.disp + op.size if self_hi is None
                               else max(self_hi, op.mem.disp + op.size))
                elif base not in ("eip", ""):
                    return None, f"dereferences {base.upper()} at {addr:#010x}"
                if not base and 0 < op.mem.disp < 0x10000000:
                    window = op.mem.disp & ~3
                    # A field may start in one dword and end in the next: plant both, or one
                    # side reads a block the other never wrote (EV-0418).
                    span = [window]
                    if (op.mem.disp & 3) + op.size > 4:
                        span.append(window + 4)
                    for window in span:
                        if window in windows:
                            continue
                        if not effect_writable(window):
                            return None, f"window {window:#010x} is not writable"
                        if len(windows) == EFFECT_MAX_WINDOWS:
                            return None, f"more than {EFFECT_MAX_WINDOWS} absolute windows"
                        windows.append(window)
        if "ecx" in families and not effect_no_write(mnemonic):
            # `mov ecx,[ecx+disp]` walks the fixture's chain of pointer arrays; any other
            # write leaves ECX holding a value the fixture does not own.
            source_base = (insn.reg_name(insn.operands[1].mem.base).lower()
                           if len(insn.operands) > 1 and insn.operands[1].type == op_mem
                           and insn.operands[1].mem.base else "")
            source_origin = (origin_at.get(effect_canon_reg(source_base))
                             if source_base in FULL_REGS else None)
            chained = bool(mnemonic == "mov" and len(insn.operands) == 2
                           and insn.operands[1].type == op_mem
                           and (source_base == "ecx"
                                or (source_origin is not None
                                    and source_origin[0] == "self")))
            field_load_ok = False
            if (mnemonic == "mov" and len(insn.operands) == 2
                    and insn.operands[1].type == op_mem
                    and not insn.operands[1].mem.index
                    and insn.operands[1].size == 4
                    and source_base in FULL_REGS and source_origin is not None
                    and source_origin[0] in ("self", "arg")):
                fo = insn.operands[1].mem.disp + source_origin[2]
                field_load_ok = 0 <= fo <= 0xFFC and fo % 4 == 0
            if chained and not field_load_ok:
                # A body that walks a pointer chain needs the fixture to plant real
                # pointers where it reads, and a pointer is an absolute address the two
                # sides cannot share -- so every byte it reads stops being comparable.
                return None, f"walks a pointer chain at {addr:#010x}"
    changed = True
    while changed and field_copies:
        changed = False
        for target, source in field_copies:
            if target in ptr_fields and source not in ptr_fields:
                if len(ptr_fields) >= EFFECT_MAX_PTR_FIELDS:
                    return None, (f"copies more than {EFFECT_MAX_PTR_FIELDS} "
                                  f"pointer fields")
                ptr_fields.append(source)
                container_code, _field_off = source
                if container_code == 0:
                    self_read = True
                else:
                    why = note_arg_slot(container_code - 1)
                    if why:
                        return None, why
                changed = True
    # A receiver word that is both read and written is state the body carries across an
    # iteration or branches on (cursor, counter, accumulator). The fixture grid tags every
    # word with a negative value, so such a word starts from a tag instead of zero and a
    # counted loop can walk off the end of the planted pointer block (EV-6027: 0x00160327).
    # Zero it, except where the word is a pointer field planted above.
    self_ptr_offsets = {off for code, off in ptr_fields if code == 0}
    zero_fields = sorted(off for off in (self_state_reads & self_state_writes)
                         if off not in self_ptr_offsets)
    if len(zero_fields) > EFFECT_MAX_ZERO_FIELDS:
        return None, (f"reads and writes more than {EFFECT_MAX_ZERO_FIELDS} "
                      f"receiver state fields")
    # A body that stores its argument and returns nothing leaves EAX as the caller left it,
    # so the original answers with the stand's own stub address and no `uint32_t` can
    # reproduce that residue: the comparison would measure the harness, not the translation.
    if not eax_written:
        return None, "writes no part of EAX (returns the caller's residue)"
    # The comparison covers the bits EAX is guaranteed to carry at a `ret`, not every bit the
    # body writes somewhere. A body whose early return does not touch EAX hands the caller's
    # residue back, so a union over the whole body claims bits one path never writes: with a
    # union, `0020c510` answered `0x4000` -- the caller's high bits -- where the translation
    # answered 0, and the stand failed on a branch the fixtures do reach. The claim is a
    # must-analysis over the basic blocks instead: a bit is comparable when every path that
    # reaches a `ret` has set it. A body that also has a `ret` with nothing set is not
    # comparable at all and is refused, the same way a body that never writes EAX is.
    ret_mask = effect_ret_mask(insns, op_reg, op_imm, call_contracts)
    if ret_mask == 0:
        return None, "returns the caller's residue on one of its paths"
    for value in arith:
        if len(imms) >= EFFECT_MAX_IMMS:
            break
        if value not in imms:
            imms.append(value)
    pops = facts["pops"] or 0
    if self_read:
        # EV-5300 widened the stand to two stack words: the patch layer already
        # carries kThiscall2 (`ret 8`), and the probe stack helper lays out word
        # two the same way, so the second word is compared, never guessed.
        if pops not in (0, 1, 2) or arg_words > 3 or arg_words > pops + 1:
            return None, f"thiscall pops={pops} args={arg_words} needs its own stand"
        call = f"kThiscall{pops}"
    elif 1 <= pops <= 3 and arg_words <= 3 and arg_words <= pops:
        call = f"kStdcall{pops}"
    elif pops == 0 and arg_words <= 3:
        call = f"kCdecl{arg_words}"
    else:
        return None, f"pops={pops} args={arg_words} needs its own stand"
    callers = int(row.get("caller_sites", 0) or 0)
    arg_slots.sort()
    arg_node = arg_slots[0] if arg_slots else None
    arg_bound_mask = effect_arg_bound_mask(insns, frame_at, frame_depth, depth_at, arg_slots)
    member = {"va": va, "size": len(raw), "call": call, "pops": pops, "reads": arg_words,
              "ret_mask": ret_mask, "windows": sorted(windows), "callers": callers,
              "imm": imm, "imms": imms,
              "imms_dropped": len([c for c in consts if c and c not in imms])
              + call_imms_dropped,
              "calls": ncalls,
              "arg_node": arg_node,
              "arg_nodes": list(arg_slots),
              "ptr_fields": [{"kind": ("self" if code == 0 else "arg"),
                              "slot": (0 if code == 0 else code - 1),
                              "off": off}
                             for code, off in sorted(ptr_fields)],
              "zero_fields": zero_fields,
              "arg_bound_mask": arg_bound_mask,
              "self_read": bool(self_read),
              "self_lo": self_lo,
              "self_hi": self_hi,
              "ecx_preserved": effect_ecx_preserved(insns, va, len(raw), call_contracts),
              "arg_words": arg_words,
              "name": effect_name(va),
              "slug": effect_slug(va),
              "insns": [(f"{insn.address:08x}", f"{insn.mnemonic} {insn.op_str}".strip())
                        for insn in insns]}
    if direct_meta is not None:
        member.update({
            "direct_va": direct_meta["target"],
            "direct_kind": direct_meta["kind"],
            "direct_size": len(raw),
            "direct_args": direct_meta["args"],
            "direct_pops": direct_meta["pops"],
            "direct_ecx": direct_meta["ecx"],
            "direct_edx": direct_meta["edx"],
            "direct_calls": len(direct_metas),
            "direct_dynamic": direct_dynamic,
            "direct_targets": [dict(target) for target in direct_targets],
            "direct_target_count": len(direct_targets),
        })
    return member, None


def effect_arg_bound_mask(insns, frame_at, frame_depth, depth_at, arg_slots):
    """Stack argument words that bound a counted loop (`cmp cursor, arg` + backward `jl`).

    The fixture grid feeds huge negative/positive tags into every argument; a bit reader
    whose loop runs `while (cursor < arg0)` then walks a planted block out of mapped memory
    (EV-6063: 0x00160356).  The mask names the slots the body uses as a loop bound so the
    stand can clamp them to small non-negative values.  Conservative: only a register loaded
    straight from a stack arg word (or copied from one) compared against another register is
    followed, and any flag write kills the pending comparison.
    """
    def stack_slot(insn, op):
        if op.type != 3 or op.mem.index or op.size != 4 or not op.mem.base:
            return None
        base = insn.reg_name(op.mem.base).lower()
        off = None
        if base == "esp":
            depth = depth_at.get(insn.address)
            if depth is not None:
                off = op.mem.disp - depth
        elif base == "ebp" and frame_at.get(insn.address) and frame_depth is not None:
            off = op.mem.disp - frame_depth
        if off is None or off < 4 or (off - 4) % 4:
            return None
        word = (off - 4) // 4
        return word if 0 <= word <= 2 else None

    allowed = {0, 1, 2} - set(arg_slots)  # pointer-node slots are replaced by a planted block
    arg_regs = {}
    candidates = 0
    mask = 0
    for insn in insns:
        try:
            _reads, writes = insn.regs_access()
        except Exception:
            return 0
        written_names = {insn.reg_name(r).lower() for r in writes}
        writes_flags = bool(written_names & {"eflags", "rflags"})
        mnem = insn.mnemonic
        slots = 0
        if mnem == "cmp" and len(insn.operands) == 2:
            for op in insn.operands:
                if op.type == 1:
                    raw = insn.reg_name(op.reg).lower()
                    slot = arg_regs.get(raw)
                    if slot is not None:
                        slots |= 1 << slot
                elif op.type == 3:
                    slot = stack_slot(insn, op)
                    if slot is not None:
                        slots |= 1 << slot
                    elif op.mem.base and not op.mem.index:
                        base = insn.reg_name(op.mem.base).lower()
                        slot = arg_regs.get(base)
                        if slot is not None:
                            slots |= 1 << slot
            candidates = slots
        elif writes_flags:
            candidates = 0
        if mnem.startswith("j") and mnem != "jmp" and insn.operands \
                and insn.operands[0].type == 2:
            target = insn.operands[0].imm & 0xFFFFFFFF
            if target <= insn.address:
                for slot in range(3):
                    if candidates & (1 << slot) and slot in allowed:
                        mask |= 1 << slot
        loaded = None
        if mnem == "mov" and len(insn.operands) == 2 and insn.operands[0].type == 1 \
                and insn.operands[0].size == 4:
            raw_dest = insn.reg_name(insn.operands[0].reg).lower()
            src = insn.operands[1]
            if raw_dest in FULL_REGS:
                if src.type == 1 and src.size == 4:
                    loaded = arg_regs.get(insn.reg_name(src.reg).lower())
                elif src.type == 3:
                    loaded = stack_slot(insn, src)
        for name in written_names:
            family = effect_canon_reg(name)
            if family:
                arg_regs.pop(family, None)
        if loaded is not None and insn.operands[0].type == 1:
            family = effect_canon_reg(insn.reg_name(insn.operands[0].reg).lower())
            if family:
                arg_regs[family] = loaded
    return mask


def effect_selftest():
    """Prove the argument rule admits what it can model and refuses what it cannot.

    Every case is a byte string, not a VA: the rule reads the bytes, so a test that went through
    the image would only restate one body. The carrier VA is `0x00013740`, the body the rule was
    written for -- `effect_member` asks `functions_sp.csv` before it looks at anything, and the
    bytes passed in override the image, so the carrier never decides an answer.
    """
    carrier = 0x00013740
    real = decode_body(carrier)[1]
    if not real:
        print("[selftest] the image is not readable: 0x00013740 is not mapped")
        return 2
    # TEST byte[EAX+5],8  ->  OR byte[EAX+5],8: the same length, one opcode, and the body now
    # writes through the argument. A store through the argument pointer lands inside the shared
    # block, which `CompareEffect` compares word for word after each side, so it is observed.
    storing = bytearray(real)
    offset = storing.find(bytes.fromhex("f6400508"))
    if offset < 0:
        print("[selftest] 0x00013740 no longer carries `test byte[eax+5],8`")
        return 2
    storing[offset:offset + 4] = bytes.fromhex("80480508")
    cases = [
        ("the real 0x00013740 body admits with argument word 0", real, "admit", 0),
        ("a store inside the argument block is admitted", bytes(storing), "admit", 0),
        # Only one arm still holds the argument at the dereference: a may-analysis would call
        # this an argument read, a must-analysis refuses it. Both arms reach `mov eax,[eax]`.
        ("a word one branch arm overwrote is not an argument", bytes.fromhex(
            "8b442404" "85c0" "7402" "33c0" "8b00" "c3"), "refuse", "dereferences EAX"),
        ("an argument displacement past the block is refused", bytes.fromhex(
            "8b442404" "8b8000100000" "c3"), "refuse", "argument displacement 0x1000"),
        # A store through an alias of the argument (EBX copied from EAX) stays inside the
        # block, and the load through the original register keeps `arg_node` at word 0.
        ("a store through an alias of the argument is admitted", bytes.fromhex(
            "8b442404" "89c3" "895b04" "8b00" "c3"), "admit", 0),
        ("an aliased argument displacement past the block is refused", bytes.fromhex(
            "8b442404" "89c3" "8d9b00f0ffff" "8b03" "c3"), "refuse",
         "argument displacement"),
        # An alias of self (EBX copied from ECX) is still the block, not a wild pointer.
        ("a dereference through an alias of self is admitted", bytes.fromhex(
            "89cb" "8b4304" "c3"), "admit", None),
        # `lea eax,[eax+eax*4]` computes an address out of the argument and dereferences
        # nothing, so the scaled register is a value like any other -- and no block is needed,
        # because the body never reads the word the caller passed.
        ("a scaled LEA of an argument word admits with no block", bytes.fromhex(
            "8b442404" "8d0480" "c20400"), "admit", None),
    ]
    multi_cases = [
        # EV-5357 keeps the legacy single-slot refusal; a body that dereferences more than one
        # argument pointer is now planted with one block per slot in `CompareEffect`.
        ("a stdcall body copies through argument words 0 and 1", bytes.fromhex(
            "558bec8b450885c074078b4d0c8a1188105dc20800"),
         "kStdcall2", [0, 1]),
        ("a cdecl body writes through argument words 0, 1 and 2", bytes.fromhex(
            "8b4c240433c04089018b4c240889018b44240c832000c3"),
         "kCdecl3", [0, 1, 2]),
    ]
    failed = 0
    for label, raw, verdict, want in cases:
        member, why = effect_member(carrier, raw=raw)
        if verdict == "admit":
            ok = member is not None and member["arg_node"] == want
            got = (f"admitted, argument word {member['arg_node']}" if member is not None
                   else f"refused: {why}")
        else:
            ok = member is None and why is not None and why.startswith(want)
            got = (f"refused: {why}" if member is None
                   else f"admitted, argument word {member['arg_node']}")
        failed += 0 if ok else 1
        print(f"[selftest] {'PASS' if ok else 'FAIL'}  {label}\n           {got}")
    for label, raw, want_call, want_nodes in multi_cases:
        member, why = effect_member(carrier, raw=raw)
        ok = (member is not None and member.get("call") == want_call
              and member.get("arg_nodes") == want_nodes
              and member.get("arg_node") == want_nodes[0])
        got = (f"admitted, {member['call']} argument words {member['arg_nodes']}"
               if member is not None else f"refused: {why}")
        failed += 0 if ok else 1
        print(f"[selftest] {'PASS' if ok else 'FAIL'}  {label}\n           {got}")
    # The callee closure: `RunEffectOriginal`/`RunEffectTranslated` call the real callee on both
    # sides, so a `call` is only carryable when the callee survives the same reading. These two
    # are real addresses, because the rule asks the image, not the bytes.
    def call_to(target):
        return b"\xe8" + struct.pack("<i", target - (carrier + 5)) + b"\xc3"

    def call_after(prefix, target):
        at = carrier + len(prefix)
        return prefix + b"\xe8" + struct.pack("<i", target - (at + 5)) + b"\xc3"
    call_cases = [
        # `0x00371dd6` walks a pointer chain, and inside it `0x00371def` stored to a wild
        # address and killed the run this rule was written for (`0x0036ac46`).
        ("a call to a callee the fixture cannot survive is refused",
         call_to(0x00371DD6), "refuse", "callee is not fixture-safe"),
        ("a call to a call-free admitted callee is carried",
         call_after(bytes.fromhex("5151"), 0x00169143), "admit", None),
        ("a call balanced by the callee's own stack pops is carried",
         call_after(bytes.fromhex("5151"), 0x00169143), "admit", None),
        ("a callee that pops more words than the caller pushed is refused",
         call_to(0x00169143), "refuse", "stack model: stack underflow"),
        ("a call whose caller does not supply the callee's block is refused",
         call_to(0x0015E503), "refuse",
         f"call at {carrier:#010x} does not supply argument word 0"),
        ("a call whose caller passes a concrete value as the block is refused",
         call_after(bytes.fromhex("516a00"), 0x00169143), "refuse",
         f"call at {carrier + 3:#010x} does not pass a fixture block"),
        # `add ecx,4` keeps the self origin with an adjusted offset, so a callee that reads
        # self+8..0x18 receives self+0xc..0x1c -- still inside the 0x1000-byte block.
        ("a self pointer advanced by add is passed to a self-reading callee",
         call_after(bytes.fromhex("83c1046a006a00"), 0x0021B110), "admit", None),
        # `0x0016efff` zeroes self+0..0x28 and returns without writing ECX; the caller's
        # `[ecx+0x2c]` still dereferences the same fixture block.
        ("a call that preserves ECX keeps the self origin alive", (
         b"\xe8" + struct.pack("<i", 0x0016EFFF - (carrier + 5))
         + bytes.fromhex("8b412cc3")), "admit", None),
        # Advancing the block pointer too far makes the callee's self+0x14 access land
        # past the fixture block; the shifted span is checked, not assumed safe.
        ("a shifted self pointer whose callee reads past the block is refused",
         call_after(bytes.fromhex("81c1f00f00006a006a00"), 0x0021B110), "refuse",
         f"call at {carrier + 10:#010x} passes self+0xff0 outside the block"),
    ]
    for label, raw, verdict, want in call_cases:
        member, why = effect_member(carrier, raw=raw, allow_calls=True)
        if verdict == "admit":
            ok = member is not None
            got = "admitted" if ok else f"refused: {why}"
        else:
            ok = member is None and why is not None and why.startswith(want)
            got = f"refused: {why}" if member is None else "admitted"
        failed += 0 if ok else 1
        print(f"[selftest] {'PASS' if ok else 'FAIL'}  {label}\n           {got}")
    def direct_call(prefix, target, tail=b""):
        at = carrier + len(prefix)
        return prefix + bytes([0xE8]) + struct.pack("<i", target - (at + 5)) + tail + bytes([0xC3])
    def direct_body(*calls):
        body = b""
        for prefix, target in calls:
            at = carrier + len(body) + len(prefix)
            body += prefix + bytes([0xE8]) + struct.pack("<i", target - (at + 5))
        return body + bytes([0xC3])
    push0 = bytes([0x6A, 0x00, 0x6A, 0x00])
    direct_cases = [
        # The recorder needs a direct target in an executable section, at least one call,
        # a proved epilogue and outgoing stack words whose values can be compared on both
        # sides; repeated calls must share target and contract.
        ("a direct call with comparable stack args is admitted",
         direct_call(push0, 0x00169143), "admit"),
        ("a direct target overlapping the caller is refused",
         bytes([0xE8]) + struct.pack("<i", carrier - (carrier + 5)) + bytes([0xC3]),
         "refuse", "overlaps the caller"),
        ("a direct target crossing a page boundary is refused",
         call_to(0x00169FFF), "refuse", "crosses a page boundary"),
        ("a direct target in a non-executable section is refused",
         call_to(0x004A4900), "refuse", "not in an executable section"),
        ("a direct target with an unsupported ABI is refused",
         call_to(0x00017EE0), "refuse", "ABI unsupported"),
        ("a direct call passing a host stack pointer is refused",
         direct_call(bytes([0x54]), 0x0015E503, bytes([0x83, 0xC4, 0x04])),
         "refuse", "argument word 0 is not fixture-safe"),
        ("a direct call passing a non-comparable ECX is refused",
         direct_call(bytes.fromhex("31c9416a006a00"), 0x0021B110),
         "refuse", "passes a non-comparable ECX"),
        ("direct mode refuses a body with no call", bytes.fromhex("90909090c3"), "refuse",
         "needs at least one call"),
        ("a direct body with two calls to the same target is admitted",
         direct_body((push0, 0x00169143), (bytes.fromhex("31c9") + push0, 0x00169143)),
         "admit"),
        ("a direct body with two calls to two targets is admitted",
         direct_body((push0, 0x00169143), (bytes.fromhex("b900000000") + push0, 0x00017590)),
         "admit"),
        ("a direct body with two calls and mixed target contracts is admitted",
         direct_body((push0, 0x00169143), (bytes.fromhex("b900000000"), 0x00043e90)),
         "admit"),
        ("direct calls to more than eight targets are refused",
         direct_body(*[(b"", t) for t in (
             0x00043E90, 0x000DDE40, 0x00086B70, 0x00153310, 0x002EF910,
             0x0018D44D, 0x00057370, 0x001435A0, 0x00051DC0)]),
         "refuse", "more than 8 distinct callees"),
        # Forward-only acyclic branches are a dynamic count: the call executes once per taken
        # path, and the recorder stores every invocation for an exact original/cpp comparison.
        ("a forward branch over a direct call is admitted as dynamic", (
            bytes.fromhex("31c07509") + push0 + bytes([0xE8])
            + struct.pack("<i", 0x00169143 - (carrier + 13)) + bytes([0xC3])),
         "admit"),
        ("a backward branch is refused", (
            bytes.fromhex("ebfe") + push0 + bytes([0xE8])
            + struct.pack("<i", 0x00169143 - (carrier + 11)) + bytes([0xC3])),
         "refuse", "forward-only in-body branches"),
        ("a loop instruction is refused", (
            bytes.fromhex("e2fe") + push0 + bytes([0xE8])
            + struct.pack("<i", 0x00169143 - (carrier + 11)) + bytes([0xC3])),
         "refuse", "refuses loop instruction"),
        ("a forward branch out of the body is refused", (
            bytes.fromhex("7520") + push0 + bytes([0xE8])
            + struct.pack("<i", 0x00169143 - (carrier + 11)) + bytes([0xC3])),
         "refuse", "forward-only in-body branches"),
        ("a forward branch into the middle of an instruction is refused", (
            bytes.fromhex("7401") + bytes([0xE8])
            + struct.pack("<i", 0x00169143 - (carrier + 7)) + bytes([0xC3])),
         "refuse", "not an instruction boundary"),
    ]
    two_target_row_member = None
    for label, raw, verdict, *want in direct_cases:
        member, why = effect_member(carrier, raw=raw, allow_calls=True, direct=True)
        if verdict == "admit":
            expected_calls = 2 if "two calls" in label else 1
            expected_dynamic = 1 if "dynamic" in label else 0
            expected_targets = (2 if label in (
                "a direct body with two calls to two targets is admitted",
                "a direct body with two calls and mixed target contracts is admitted") else 1)
            ok = (member is not None and member.get("direct_kind") == "thiscallN"
                  and member.get("direct_args") == 2 and member.get("direct_pops") == 2
                  and member.get("direct_calls") == expected_calls
                  and member.get("direct_target_count") == expected_targets
                  and len(member.get("direct_targets") or []) == expected_targets
                  and member.get("direct_dynamic", 0) == expected_dynamic)
            if label == "a direct body with two calls to two targets is admitted" and member:
                two_target_row_member = member
            got = (f"admitted, {member.get('direct_kind')} args={member.get('direct_args')}, "
                   f"targets={member.get('direct_target_count')}"
                   if member is not None else f"refused: {why}")
        else:
            ok = member is None and why is not None and want[0] in why
            got = f"refused: {why}" if member is None else "admitted"
        failed += 0 if ok else 1
        print(f"[selftest] {'PASS' if ok else 'FAIL'}  {label}" + chr(10)
              + f"           {got}")
    if two_target_row_member is not None:
        two_row = effect_row(two_target_row_member) or ""
        two_want = ("2u, {0x00017590u, 0u, 0u, 0u, 0u, 0u, 0u}, "
                    "{2u, 0u, 0u, 0u, 0u, 0u, 0u}, {2u, 0u, 0u, 0u, 0u, 0u, 0u}, "
                    "{1u, 0u, 0u, 0u, 0u, 0u, 0u}, {0u, 0u, 0u, 0u, 0u, 0u, 0u}},")
        two_ok = two_row.strip().endswith(two_want)
        got = "row names both target descriptors" if two_ok else two_row
    else:
        two_ok = False
        got = "two-target admission did not produce a member"
    failed += 0 if two_ok else 1
    print(f"[selftest] {'PASS' if two_ok else 'FAIL'}  "
          f"a multi-target row emits its extra target arrays" + chr(10) + f"           {got}")
    ptr_cases = [
        ("a read through a pointer loaded from self+4 is admitted",
         bytes.fromhex("8b4104 8b401c c3"), "admit",
         lambda m: m.get("ptr_fields") == [{"kind": "self", "slot": 0, "off": 4}]),
        ("a store through a pointer loaded from self+4 is admitted",
         bytes.fromhex("8b4104 c70001000000 31c0 c3"), "admit",
         lambda m: m.get("ptr_fields") == [{"kind": "self", "slot": 0, "off": 4}]),
        ("a pointer field dereference past the block is refused",
         bytes.fromhex("8b4104 0500200000 8b00 c3"), "refuse",
         "pointer field displacement 0x2000"),
        ("a pointer chain beyond the planted field is refused",
         bytes.fromhex("8b4104 8b08 8b01 c3"), "refuse",
         "dereferences a loaded ECX"),
        ("a pointer loaded from an argument block field is admitted",
         bytes.fromhex("8b442404 8b4004 8b4008 c3"), "admit",
         lambda m: m.get("ptr_fields") == [{"kind": "arg", "slot": 0, "off": 4}]
                   and m.get("arg_node") == 0 and m.get("call") == "kCdecl1"),
        ("an unaligned pointer field load is refused",
         bytes.fromhex("8b4105 8b00 c3"), "refuse", "dereferences EAX"),
        ("a pointer field copied into another slot is planted too",
         bytes.fromhex("8b442408 8b08 8b5004 895104 8b4804 8b10 8911 "
                       "8b4c2404 8908 8b5104 895004 894104 8b4804 8901 c20800"),
         "admit",
         lambda m: m.get("ptr_fields") == [
             {"kind": "arg", "slot": 0, "off": 4},
             {"kind": "arg", "slot": 1, "off": 0},
             {"kind": "arg", "slot": 1, "off": 4}]
         and m.get("arg_nodes") == [0, 1] and m.get("call") == "kStdcall2"),
    ]
    for label, raw, verdict, want in ptr_cases:
        member, why = effect_member(carrier, raw=raw)
        if verdict == "admit":
            ok = member is not None and bool(want(member))
            got = "admitted" if member is not None else f"refused: {why}"
        else:
            ok = member is None and why is not None and why.startswith(want)
            got = f"refused: {why}" if member is None else "admitted"
        failed += 0 if ok else 1
        print(f"[selftest] {'PASS' if ok else 'FAIL'}  {label}\n           {got}")
    multi_pf_member = {
        "va": 0x003B8A2B, "size": 42, "call": "kStdcall2", "ret_mask": 0xFFFFFFFF,
        "windows": [], "imm": 0, "imms": [], "imms_dropped": 0,
        "arg_nodes": [0, 1],
        "ptr_fields": [{"kind": "arg", "slot": 1, "off": 0},
                       {"kind": "arg", "slot": 1, "off": 4}],
        "name": "RCF_Obj_Test", "slug": "obj_test",
    }
    multi_pf_row = effect_row(multi_pf_member) or ""
    multi_pf_want = "kEffectNoArg, 2u, 2u, 0x0u, 2u, 0x4u, 0u, 0x0u, 0u, 0x0u},"
    multi_pf_ok = multi_pf_want in multi_pf_row
    failed += 0 if multi_pf_ok else 1
    print(f"[selftest] {'PASS' if multi_pf_ok else 'FAIL'}  "
          f"a multi-node row keeps its pointer-field list"
          + chr(10) + f"           {'row carries both fields' if multi_pf_ok else multi_pf_row}")
    zero_member = {
        "va": 0x00160327, "size": 47, "call": "kThiscall0", "ret_mask": 0xFFFFFFFF,
        "windows": [], "imm": 0, "imms": [], "imms_dropped": 0,
        "ptr_fields": [{"kind": "self", "slot": 0, "off": 0x24}],
        "zero_fields": [0x30, 0x34],
        "name": "RCF_Obj_Test", "slug": "obj_test",
    }
    zero_row = effect_row(zero_member) or ""
    zero_want = "2u, 0x30u, 0x34u, 0u, 0u},"
    zero_ok = zero_want in zero_row
    failed += 0 if zero_ok else 1
    print(f"[selftest] {'PASS' if zero_ok else 'FAIL'}  "
          f"receiver state fields trail the pointer fields"
          + chr(10) + f"           {'row carries both state words' if zero_ok else zero_row}")
    zero_real, zero_why = effect_member(0x00160327)
    zero_real_ok = zero_real is not None and zero_real.get("zero_fields") == [0x30, 0x34]
    failed += 0 if zero_real_ok else 1
    print(f"[selftest] {'PASS' if zero_real_ok else 'FAIL'}  "
          f"0x00160327 zeroes its cursor and accumulator"
          + chr(10) + f"           {zero_real.get('zero_fields') if zero_real else zero_why}")
    bound_member = {
        "va": 0x00160356, "size": 75, "call": "kThiscall1", "ret_mask": 0xFFFFFFFF,
        "windows": [], "imm": 0, "imms": [8], "imms_dropped": 0,
        "ptr_fields": [], "zero_fields": [], "arg_bound_mask": 1,
        "name": "RCF_Obj_Test", "slug": "obj_test",
    }
    bound_row = effect_row(bound_member) or ""
    bound_want = ", 0u, 0u, 0u, 0u, 0u, 1u},"
    bound_ok = bound_want in bound_row
    failed += 0 if bound_ok else 1
    print(f"[selftest] {'PASS' if bound_ok else 'FAIL'}  "
          f"a counted-loop row carries its argument-bound mask"
          + chr(10) + f"           {'row carries mask 1' if bound_ok else bound_row}")
    bound_real, bound_why = effect_member(0x00160356)
    bound_real_ok = (bound_real is not None
                     and bound_real.get("arg_bound_mask") == 1
                     and bound_real.get("ptr_fields") == [{"kind": "self", "slot": 0, "off": 0x24}]
                     and bound_real.get("zero_fields") == [0x30, 0x34])
    failed += 0 if bound_real_ok else 1
    print(f"[selftest] {'PASS' if bound_real_ok else 'FAIL'}  "
          f"0x00160356 bounds its bit-reader loop by argument word 0"
          + chr(10) + f"           {bound_real.get('arg_bound_mask') if bound_real else bound_why}")
    bound_real_row = effect_row(bound_real) if bound_real else ""
    bound_tail_ok = bound_real_row.rstrip().endswith("2u, 0x30u, 0x34u, 0u, 0u, 1u},")
    failed += 0 if bound_tail_ok else 1
    print(f"[selftest] {'PASS' if bound_tail_ok else 'FAIL'}  "
          f"0x00160356 keeps its state fields and appends the mask"
          + chr(10) + f"           {bound_real_row[-44:] if bound_real_row else 'no row'}")
    total = (len(cases) + len(multi_cases) + len(call_cases) + len(direct_cases)
             + len(ptr_cases) + 6)
    print(f"[selftest] {'PASS' if not failed else 'FAIL'}: "
          f"{total - failed}/{total} cases")
    return 0 if not failed else 1


def effect_scan(allow_calls=False, direct=False):
    """Every untranslated body the effect stand can carry, refused ones counted by reason."""
    tags = [tag for tag, _pred, _why in REFUSALS]
    result, error = pick_rows(0, {1, 2, 3, 4}, 0, 10 ** 9, tags)
    if error:
        return None, error
    cands, _census, _known = result
    members, refused = [], {}
    for item in cands:
        member, why = effect_member(item["va"], item.get("facts"), allow_calls=allow_calls,
                                    direct=direct)
        if member is None:
            key = why.split(":")[0].split(" (")[0]
            refused[key] = refused.get(key, 0) + 1
            continue
        members.append(member)
    return (members, refused), None


def effect_queue(refresh=False, direct=False):
    """The scanned queue, cached: the scan decodes every body and takes minutes."""
    path = EFFECT_DIRECT_QUEUE if direct else EFFECT_QUEUE
    version = decode_stamp() + ("+direct-v4" if direct else "") + "+argbounds-v1"
    if not refresh and path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            data = None
        if data and data.get("version") == version:
            known = cycle.translations()
            rows = [row for row in data["rows"] if row["va"] not in known
                    and not hle_patches.overlap(row["va"], row.get("size", 0))]
            return (rows, data.get("refused", {})), None
    scanned, error = effect_scan(allow_calls=direct, direct=direct)
    if error:
        return None, error
    members, refused = scanned
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": version, "rows": members,
                                "refused": refused}, indent=1), encoding="utf-8")
    return (members, refused), None


def effect_row(member):
    """One row of `kCompareEffectFamily`, in the shape the table already uses."""
    windows = list(member["windows"]) + [0] * (EFFECT_MAX_WINDOWS - len(member["windows"]))
    spelled = ", ".join(f"{window:#010x}u" for window in windows)
    imms = list(member.get("imms") or [])[:EFFECT_MAX_IMMS]
    imms += [0] * (EFFECT_MAX_IMMS - len(imms))
    replayed = ", ".join(f"{value:#010x}u" for value in imms)
    # A body that compares against more constants than the row has slots keeps the first ones
    # and silently loses the rest: the stand then never reaches the branches they guard, and the
    # sweep reports them as EQUIVALENT. Refuse to write such a row instead of writing a blind
    # one (EV-0413: 0x0006ece0 compares ten keys against a four-slot row).
    if member.get("imms_dropped", 0):
        return None
    # EV-5357: a body that dereferences its stack argument is only replayable when the fixture
    # plants that argument, so the row has to carry the slot; `kEffectNoArg` in the fixture
    # means "leave the grid alone" and needs no text.
    nodes = member.get("arg_nodes")
    if nodes is None:
        nodes = [member["arg_node"]] if member.get("arg_node") is not None else []
    nodes = sorted({int(slot) for slot in nodes})
    pf = member.get("ptr_fields") or []
    zf = [int(off) for off in (member.get("zero_fields") or [])]
    if len(zf) > EFFECT_MAX_ZERO_FIELDS:
        return None
    amb = int(member.get("arg_bound_mask", 0) or 0)
    extended = bool(pf or zf or amb)
    dt = member.get("direct_targets") or []
    if not dt and member.get("direct_va"):
        dt = [{"target": member["direct_va"], "args": member.get("direct_args", 0),
               "pops": member.get("direct_pops", 0), "ecx": member.get("direct_ecx", 0),
               "edx": member.get("direct_edx", 0)}]
    multi = len(dt) > 1
    tail = ""
    if member.get("direct_va"):
        node = f"{nodes[0]}u" if nodes else "kEffectNoArg"
        tail = (f", kEffectNoNode, {node}, {member['direct_va']:#010x}u, "
                f"{member['size']}u, {member['direct_args']}u, "
                f"{member['direct_pops']}u, {member['direct_ecx']}u, "
                f"{member['direct_edx']}u, {member.get('direct_calls', 1)}u, "
                f"{member.get('direct_dynamic', 0)}u")
        if len(nodes) > 1 or extended or multi:
            second = f"{nodes[1]}u" if len(nodes) > 1 else "kEffectNoArg"
            third = f"{nodes[2]}u" if len(nodes) > 2 else "kEffectNoArg"
            tail += f", 0u, 0u, 0u, 0u, 0u, {second}, {third}"
    elif len(nodes) > 1:
        third = f"{nodes[2]}u" if len(nodes) > 2 else "kEffectNoArg"
        tail = (f", kEffectNoNode, {nodes[0]}u, 0u, 0u, 0u, 0u, 0u, 0u, 1u, "
                f"0u, 0u, 0u, 0u, 0u, 0u, {nodes[1]}u, {third}")
    elif extended:
        node = f"{nodes[0]}u" if nodes else "kEffectNoArg"
        second = f"{nodes[1]}u" if len(nodes) > 1 else "kEffectNoArg"
        third = f"{nodes[2]}u" if len(nodes) > 2 else "kEffectNoArg"
        tail = (f", kEffectNoNode, {node}, 0u, 0u, 0u, 0u, 0u, 0u, 1u, "
                f"0u, 0u, 0u, 0u, 0u, 0u, {second}, {third}")
    elif nodes:
        tail = f", kEffectNoNode, {nodes[0]}u"
    if extended:
        # EV-5357: multiple argument nodes and pointer fields are independent shapes; the
        # multi-node tail above must still carry the pointer-field list, or the fixture leaves
        # the fields as grid words and a body dereferencing them faults on both sides.
        # The zero-field list trails the pointer fields positionally, so the pointer slots are
        # always spelled out (count 0 when unused) before it.  The arg-bound mask trails the
        # zero fields the same way (EV-6063).
        tail += f", {len(pf)}u"
        for i in range(EFFECT_MAX_PTR_FIELDS):
            if i < len(pf):
                entry = pf[i]
                kind = 0 if entry["kind"] == "self" else int(entry["slot"]) + 1
                off = int(entry["off"])
                tail += f", {kind}u, {off:#x}u"
            else:
                tail += ", 0u, 0x0u"
        if zf:
            tail += f", {len(zf)}u"
            for i in range(EFFECT_MAX_ZERO_FIELDS):
                tail += f", {zf[i]:#x}u" if i < len(zf) else ", 0u"
        elif amb or multi:
            tail += ", 0u, 0u, 0u, 0u, 0u"
        if amb:
            tail += f", {amb}u"
        elif multi:
            tail += ", 0u"
    elif multi:
        # All intervening fields must be present before the appended target arrays.
        tail += ", 0u, 0u, 0x0u, 0u, 0x0u, 0u, 0x0u, 0u, 0x0u"
        tail += ", 0u, 0u, 0u, 0u, 0u, 0u"
    if multi:
        if len(dt) > 8:
            return None
        extra = dt[1:]
        tail += f", {len(dt)}u"
        def array(field, fmt):
            vals = [fmt(row) for row in extra]
            vals += ["0u"] * (7 - len(vals))
            return ", {" + ", ".join(vals) + "}"
        tail += array("target", lambda row: f"{int(row['target']):#010x}u")
        tail += array("args", lambda row: f"{int(row.get('args', 0))}u")
        tail += array("pops", lambda row: f"{int(row.get('pops', 0))}u")
        tail += array("ecx", lambda row: f"{int(row.get('ecx', 0))}u")
        tail += array("edx", lambda row: f"{int(row.get('edx', 0))}u")
    return (f"    {{{member['va']:#010x}u, reinterpret_cast<uintptr_t>(&rc::obj::"
            f"{member['name']}),\n"
            f"     \"{member['slug']}\", \"{member['name']}\", "
            f"EffectCall::{member['call']}, {member['ret_mask']:#010x}u,\n"
            f"     {{{spelled}}}, {member.get('imm', 0):#010x}u, {{{replayed}}}{tail}}},\n")


def append_effect_row(text, row):
    """Inserts one member row just before the effect table's closing brace."""
    start = text.index(EFFECT_TABLE)
    close = text.index("\n};", start)
    return text[:close + 1] + row + text[close + 1:]


def drop_effect_row(text, name):
    """Removes the row whose stem or `symbol` is `name`, together with its continuations.

    `verify_effect_rows` builds its bisection base through this, so a row it cannot cut has
    to name itself: the same name appears again after the table (the family sweep and the
    prose mention it), and an unbounded search matches that line instead. The end is found
    by balancing the row's own braces, not by the first `},` to the right: a row with a
    trailing comment never has a bare `},\n`, and a short `}},` on its constants line would
    otherwise cut the row in half.
    """
    marker = f'"{name}"'
    start = text.index(EFFECT_TABLE)
    close = text.index("\n};", start)
    try:
        at = text.index(marker, start, close)
    except ValueError:
        raise ValueError(f"drop_effect_row: {name} has no row in the effect table") from None
    row_open = text.rindex("\n    {", start, at) + 1
    if row_open <= start or row_open >= at:
        raise AssertionError(f"drop_effect_row: no row opener for {name}")
    depth = 0
    i = row_open
    in_str = False
    while i < close + 1:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "/" and i + 1 < len(text) and text[i + 1] == "/":
            nl = text.find("\n", i)
            if nl == -1 or nl > close:
                break
            i = nl
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                j = i + 1
                while j <= close and text[j] in " \t":
                    j += 1
                if j > close or text[j] != ",":
                    raise AssertionError(f"drop_effect_row: row for {name} has no closing comma")
                j += 1
                while j <= close and text[j] in " \t":
                    j += 1
                if j <= close and text.startswith("//", j):
                    nl = text.find("\n", j)
                    j = nl if nl != -1 and nl <= close + 1 else close
                if j < len(text) and text[j] == "\n":
                    j += 1
                row_close = j
                assert row_open < at < row_close <= close + 1, (
                    f"drop_effect_row: the row for {name} does not sit inside the table")
                return text[:row_open] + text[row_close:]
        i += 1
    raise AssertionError(f"drop_effect_row: the row for {name} does not close inside the table")


def rollback_effect_scaffold(name, va, ns="obj"):
    """Take one scaffolded body back out of the tree, idempotently.

    A row dropped from the stand while its translation stays registered leaves
    `VerifyPatchLayer` short one probe for every dropped body, so the next
    build cannot be trusted to judge anything.  This removes the whole
    scaffold: the `.cpp`, its header block, the registry pair, the CMake line
    and the stand row, and only those.  Calling it twice is a no-op.
    """
    info = "kInfo" + name.replace("RCF_", "").replace("_", "")
    stem = name.lower()[len("rcf_"):]
    removed = []
    cpp = FUNC_DIR / f"{stem}.cpp"
    if cpp.exists():
        cpp.unlink()
        removed.append(".cpp")

    header = FUNC_DIR / cycle.NS_HEADER[ns]
    if header.exists():
        original = header.read_text(encoding="utf-8")
        out = [line for line in original.splitlines()
               if info not in line and name not in line
               and not line.strip().startswith(f"// {va:#010x}")]
        cleaned, blank = [], False
        for line in out:
            if not line.strip():
                if blank:
                    continue
                blank = True
            else:
                blank = False
            cleaned.append(line)
        text = "\n".join(cleaned) + "\n"
        if text != original:
            write_text(header, text)
            removed.append("header")

    registry = ROOT / "src" / "recomp" / "functions" / "registry.cpp"
    if registry.exists():
        original = registry.read_text(encoding="utf-8")
        lines = [line for line in original.splitlines()
                 if info not in line and name not in line]
        text = "\n".join(lines) + "\n"
        if text != original:
            write_text(registry, text)
            removed.append("registry")

    cmake = ROOT / "CMakeLists.txt"
    if cmake.exists():
        original = cmake.read_text(encoding="utf-8")
        lines = [line for line in original.splitlines()
                 if f"functions/{stem}.cpp" not in line]
        text = "\n".join(lines) + "\n"
        if text != original:
            write_text(cmake, text)
            removed.append("cmake")

    table = effect_table_path()
    if table.exists():
        original = table.read_text(encoding="utf-8")
        text = original.replace("\r\n", "\n")
        marker = chr(34) + name + chr(34)
        if marker in text:
            try:
                updated = drop_effect_row(text, name)
            except (ValueError, AssertionError) as exc:
                print(f"[rollback] could not drop the row for {name}: {exc}",
                      file=sys.stderr)
                updated = None
            if updated is not None:
                write_text(table, updated)
                removed.append("row")
    if removed:
        print(f"[rollback] took back scaffold for {name} ({va:#010x}): "
              f"{', '.join(removed)}")
    return removed


def effect_body_path(va):
    return WORK / f"{va:08x}" / "body.cpp"


def silence_unused_parameters(proto, lines):
    """Appends the `(void)` cast a body owes a parameter the original never reads.

    /W4 /WX turns C4100 into an error, and a body that legitimately ignores an argument — a
    setter that only stores, a getter that returns `this` — is not a defect. The cast is the
    house form (`(void)self_va;  // ...`), so writing it here keeps a whole build from being
    the first thing that says so.
    """
    decl = proto.split("(")[0].strip()
    inner = proto[len(decl) + 1:].rstrip(";").rstrip(")").strip()
    if inner in ("", "void"):
        return lines
    names = [part.split()[-1] for part in inner.split(",") if part.strip()]
    code = "\n".join(lines)
    missing = [name for name in names if not re.search(rf"\b{re.escape(name)}\b", code)]
    return list(lines) + [f"(void){name};  // the original never reads this argument"
                          for name in missing]


def append_effect_rows(placed, failed, label):
    """Append one row per member. None when a body has more constants than the block replays."""
    path = effect_table_path()
    text = read_text(path)
    for member in placed:
        row = effect_row(member)
        if row is None:
            print(f"[{label}] {member['va']:#010x} is refused: {member['imms_dropped']} "
                  f"constant(s) beyond the {EFFECT_MAX_IMMS} the block replays", file=sys.stderr)
            return None
        text = append_effect_row(text, row)
    write_text(path, text)
    return list(placed)


def _stand_subset(base, subset):
    """`base` -- the stand with no batch row -- carrying exactly `subset`'s rows.

    Rows are inserted through `append_effect_row`, so the result keeps the same closing brace
    the table had. None when a member has more constants than the block can replay.
    """
    text = base
    for member in subset:
        row = effect_row(member)
        if row is None:
            return None
        text = append_effect_row(text, row)
    return text


def global_stand_failure(out):
    """Infrastructure failures that must never be blamed on a body row.

    The patch layer runs before the family comparisons and checks every registered function
    against a probe.  A dropped row whose scaffold stays registered, a non-deterministic
    fixture, a restore CRC mismatch or an unbuildable adapter makes the whole run untrustworthy:
    dropping more rows or bisecting would only weaken the stand and misname innocent bodies.
    """
    bad = []
    for line in out.splitlines():
        if ("[diff] patch layer: FAILED" in line
                or "[diff] patch layer: cannot build the probe adapters" in line
                or ("[diff] patch layer:" in line and "patchable function(s), the table holds" in line)
                or ("[diff] patch layer:" in line and "probe(s) for " in line)
                or ("[diff] probe " in line and ("not deterministic" in line or "not installed" in line))
                or "[diff] patched " in line
                or "[diff] restore " in line
                or "[diff] FAIL: patch layer self-check" in line
                or "[diff] FAIL: the image does not hold the recorded bytes" in line
                or "[diff] FAIL: cannot build" in line
                or "[diff] FAIL: adapters for" in line):
            bad.append(line)
    return bad


def effect_culprits(out):
    """The effect rows a failed stand names, from its `MISMATCH` and `[veh]` lines.

    `recomp.py diff` prints the file stem (`obj_effect00123abc`), never the symbol. A fault
    that never reached a comparison has no `MISMATCH` line at all, and the stand's VEH
    (EV-5334) prints its row on a second line -- `[veh] at <addr> ...` then
    `[veh] stage=... row=<stem> @ <va> variant n/N` -- so the row is read from any `[veh]`
    line rather than from the `at` line alone, which would match nothing.
    """
    rows = set()
    for line in out.splitlines():
        words = line.split()
        if line.strip().startswith("MISMATCH ") and len(words) > 3:
            rows.add(words[1])
        if "[veh]" in line and "row=" in line:
            rows.add(line.split("row=", 1)[1].split()[0])
        if line.startswith("[diff] ") and len(words) > 3:
            if ": image CRC " in line or " FAULT at " in line:
                rows.add(words[1].rstrip(":"))
    return sorted(rows)


def verify_effect_rows(placed, failed, label):
    """Build, run the diff, and let it name any row to drop -- returns (survivors, out, code).

    A row the stand names is rolled back completely -- `.cpp`, header, registry, CMake and
    stand row -- before the next build.  Dropping only its comparator row leaves its probe
    registered and makes `VerifyPatchLayer` fail on every later run, which turns a clean
    attribution into a probe-count deficit and bogus bisection blame.  A failure that names
    no row, a global patch-layer/image/restore failure or a build failure rolls every
    survivor back and restores the pre-batch table instead of blaming an innocent body.
    """
    survivors = list(placed)
    out, code = "", 1
    base = None
    try:
        base = read_text(effect_table_path())
        for member in placed:
            base = drop_effect_row(base, member["name"])
    except (OSError, ValueError, AssertionError) as exc:
        base = None
        print(f"[{label}] no clean base table ({exc}); an unattributed failure rolls the "
              f"batch back")

    def restore_table(subset):
        if base is None:
            return
        try:
            restored = _stand_subset(base, subset)
        except (ValueError, AssertionError) as exc:
            print(f"[{label}] cannot rebuild stand table: {exc}")
            return
        if restored is not None:
            write_text(effect_table_path(), restored)

    def roll_back(members, why):
        for member in members:
            rollback_effect_scaffold(member["name"], member["va"], member.get("ns", "obj"))
        restore_table([])
        print(f"[{label}] rolled back {len(members)} scaffold(s): {why}")

    rounds = 0
    max_rounds = max(3, min(len(placed) + 1, 12))
    while True:
        rounds += 1
        if rounds > max_rounds:
            print(f"[{label}] verification did not converge in {max_rounds} round(s); "
                  f"rolling the batch back")
            roll_back(survivors, "too many verification rounds")
            return None, out, code
        if not cycle.build():
            errs = "\n".join(getattr(cycle.build, "last_errors", []) or [])
            out = errs or out
            print(f"[{label}] the build failed; rolling the batch back without blaming a body")
            roll_back(survivors, "build failed")
            return None, out, 1
        out, code = cycle.run_diff()
        if code == 0:
            break
        global_bad = global_stand_failure(out)
        named = {member["name"]: member for member in survivors}
        by_stem = {member["name"].lower()[len("rcf_"):]: member["name"]
                   for member in survivors}
        culprits = [by_stem.get(name, name) for name in effect_culprits(out)]
        culprits = [name for name in culprits if name in named]

        if global_bad:
            print(f"[{label}] patch layer / stand infrastructure failed "
                  f"(exit {code}); no row is blamed")
            for line in global_bad[-12:]:
                print(f"  {line}")
            if culprits:
                print(f"[{label}] comparison output also named: {', '.join(culprits)}")
            roll_back(survivors, "global stand failure")
            return None, out, code

        if not culprits:
            if base is not None:
                restore_table(survivors)
            reasons = [ln for ln in out.splitlines()
                       if ln.startswith("MISMATCH ") or "[veh]" in ln
                       or ln.startswith("[diff] FAIL") or " FAULT at " in ln
                       or ": image CRC " in ln]
            fault_lines = []
            try:
                _log = (ROOT / "assets" / "logs" / "recomp_diff.log").read_text(errors="replace")
                fault_lines = [ln for ln in _log.splitlines()
                               if "FAULT" in ln or "trace" in ln or "[veh]" in ln]
            except OSError:
                pass
            print(f"[{label}] recomp.py diff failed (exit {code}) and named no body; "
                  f"rolling the batch back")
            for line in reasons[-30:]:
                print(f"  {line}")
            for line in fault_lines[-10:]:
                print(f"  {line}")
            if not reasons and not fault_lines:
                print(out[-2000:])
            roll_back(survivors, "unattributed diff failure")
            return None, out, code

        for name in culprits:
            member = named[name]
            failed += [(member["va"], "diff")]
            rollback_effect_scaffold(member["name"], member["va"], member.get("ns", "obj"))
        survivors = [member for member in survivors if member["name"] not in culprits]
        restore_table(survivors)
        print(f"[{label}] dropped {len(culprits)} row(s) the diff named: {', '.join(culprits)}")
        if not survivors:
            print(f"[{label}] no member survived the diff")
            return None, out, code
    return survivors, out, code


def place_effect_rows(placed, failed, label, verify=True):
    """Append the rows and, unless the caller stands them itself, verify them."""
    members = append_effect_rows(placed, failed, label)
    if members is None:
        for member in placed:
            rollback_effect_scaffold(member["name"], member["va"], member.get("ns", "obj"))
        return None
    if not verify:
        return members
    survivors, _out, _code = verify_effect_rows(members, failed, label)
    return survivors


def cmd_effect(args):
    if args.selftest:
        return effect_selftest()
    direct = bool(getattr(args, "direct", False))
    if args.scan or (not args.plan and not args.show and not args.apply):
        queued, error = effect_queue(refresh=True, direct=direct)
    else:
        queued, error = effect_queue(refresh=False, direct=direct)
    if error:
        print(f"[effect] {error}", file=sys.stderr)
        return 2
    members, refused = queued
    by_va = {member["va"]: member for member in members}

    if args.show:
        va = int(args.show, 16)
        # Always re-derived, never read from the cache: a dossier is the reading of the bytes
        # as they are now, and the cache is only a queue.
        member, why = effect_member(va, allow_calls=direct, direct=direct)
        if member is None:
            print(f"[effect] {va:#010x} is refused: {why}")
            return 1
        print(f"[effect] {member['va']:#010x} {member['size']} B, {member['call']}, "
              f"{len(member['insns'])} instruction(s), {member['callers']} caller(s)")
        if member.get("direct_va"):
            targets = member.get("direct_targets") or []
            if len(targets) > 1:
                desc = "; ".join(
                    f"{t['target']:#010x} ({t.get('kind', '-')}, args {t.get('args', 0)}, "
                    f"pops {t.get('pops', 0)}, ecx={t.get('ecx', 0)} edx={t.get('edx', 0)})"
                    for t in targets)
                print(f"  direct calls: {member.get('direct_calls', 1)} to "
                      f"{len(targets)} targets: {desc}")
            else:
                print(f"  direct calls: {member.get('direct_calls', 1)} to target "
                      f"{member['direct_va']:#010x} ({member['direct_size']} B), "
                      f"stack args {member['direct_args']}, pops {member['direct_pops']}, "
                      f"reads ecx={member['direct_ecx']} edx={member['direct_edx']}")
        print(f"  windows: {', '.join(f'{w:#010x}' for w in member['windows']) or 'none'}"
              f"  return mask: {member['ret_mask']:#010x}")
        for address, text in member["insns"]:
            print(f"  {address}  {text}")
        row = effect_row(member)
        if row is None:
            print(f"  row: refused -- {member['imms_dropped']} constant(s) beyond the "
                  f"{EFFECT_MAX_IMMS} the block replays; the stand cannot reach their branches")
        else:
            print(f"  row: {row.strip()}")
        print(f"  body: {effect_body_path(member['va']).relative_to(ROOT)}")
        print(f"  apply: python tools/scripts/accel.py effect"
              f"{' --direct' if direct else ''} --apply {member['va']:#010x} --ev EV-XXXX")
        return 0

    if args.plan:
        rows = sorted(members, key=lambda row: (-row["callers"], row["size"]))
        limit = args.limit or len(rows)
        print(f"[effect{'-direct' if direct else ''}] {len(rows)} body(ies) the generic stand "
              f"can carry, {sum(refused.values())} refused")
        for reason, count in sorted(refused.items(), key=lambda item: -item[1])[:10]:
            print(f"  refused {count:5d}  {reason}")
        if direct:
            print(f"  {'va':10}  {'size':>4}  {'call':10}  {'callers':>7}  {'target':10}  "
                  f"{'tkind':9}  {'args':>4}  {'pops':>4}  {'ecx':>3}  {'edx':>3}")
            for row in rows[:limit]:
                print(f"  {row['va']:#010x}  {row['size']:4d}  {row['call']:10}  "
                      f"{row['callers']:7d}  {row['direct_va']:#010x}  "
                      f"{row.get('direct_kind', '-'):9}  {row['direct_args']:4d}  "
                      f"{row['direct_pops']:4d}  {row['direct_ecx']:3d}  {row['direct_edx']:3d}")
            return 0
        print(f"  {'va':10}  {'size':>4}  {'call':10}  {'reads':>5}  {'callers':>7}  "
              f"{'mask':>8}  windows")
        for row in rows[:limit]:
            print(f"  {row['va']:#010x}  {row['size']:4d}  {row['call']:10}  "
                  f"{row['reads']:5d}  {row['callers']:7d}  "
                  f"{row['ret_mask']:#08x}  "
                  f"{','.join(f'{w:#010x}' for w in row['windows']) or '-'}")
        return 0

    if not args.apply:
        print("[effect] nothing to do", file=sys.stderr)
        return 2
    placed, failed = [], []
    for target in args.apply:
        va = int(target, 16)
        member = by_va.get(va)
        if member is None:
            member, why = effect_member(va, allow_calls=direct, direct=direct)
            if member is None:
                print(f"[effect] {va:#010x} refused: {why}")
                failed.append((va, "refused"))
                continue
        body_path = effect_body_path(va)
        if not body_path.exists():
            print(f"[effect] {va:#010x} has no body: write "
                  f"{body_path.relative_to(ROOT)} first")
            failed.append((va, "no body"))
            continue
        lines = [line.rstrip() for line in
                 body_path.read_text(encoding="utf-8-sig").splitlines()]
        lines = [line for line in lines if line.strip()]
        if not lines:
            print(f"[effect] {va:#010x} has an empty body")
            failed.append((va, "empty body"))
            continue
        proto = effect_proto(member["call"], member["name"])
        lines = silence_unused_parameters(proto, lines)
        proc = run_tool("cycle.py", "scaffold", f"{va:#010x}", "--name", member["name"],
                        "--ns", "obj", "--ev", args.ev, "--abi", EFFECT_ABI[member["call"]],
                        "--proto", proto)
        if proc.returncode != 0:
            print(f"[effect] scaffold {va:#010x} failed:\n{proc.stdout}{proc.stderr}")
            failed.append((va, "scaffold"))
            continue
        path, decl = write_body(va, proto, lines)
        if path is None:
            print(f"[effect] body {va:#010x} failed: {decl}")
            rollback_effect_scaffold(member["name"], va, "obj")
            failed.append((va, "body"))
            continue
        member["proto"] = proto
        placed.append(member)
        print(f"[effect] body {va:#010x}: {Path(path).name} -> {decl}")

    if not placed:
        print("[effect] nothing placed")
        return 1

    survivors = place_effect_rows(placed, failed, "effect")
    if survivors is None:
        return 1

    for member in survivors:
        print(f"[effect] placed {member['va']:#010x} {member['name']} ({member['call']})")
    print(f"[effect] {len(survivors)} placed, {len(failed)} failed; next: one EV section for "
          f"the crop, then `accel.py book --target <va>`")
    return 0 if not failed else 1


def blob_ready(va):
    """Whether the listing of `va` is already on disk (Kuna tree or legacy fallback)."""
    return cycle.listing_ready(va)


def prefetch_listings(vas, label="prefetch"):
    """Dumps every missing listing in **one** Kuna disassembly run, and reports where the time went.

    `decomp.py fetch` takes a list of addresses, and a wave used to call it once per body,
    because `cycle.py scaffold` does. Kuna's startup dominates a fetch, so a large crop
    would pay that price once per body. This pays it once, and the listings the scaffolds
    then read are already on disk (EV-0418).
    """
    missing = [va for va in vas if not blob_ready(va)]
    if not missing:
        print(f"[{label}] every listing is already on disk")
        return 0
    started = time.monotonic()
    print(f"[{label}] {len(missing)} listing(s) in one Kuna run")
    proc = run_tool("decomp.py", "fetch", *[f"{va:#010x}" for va in missing])
    elapsed = time.monotonic() - started
    if proc.returncode != 0:
        print(f"[{label}] FAIL after {elapsed:.1f}s:\n{proc.stdout[-1500:]}{proc.stderr[-1500:]}",
              file=sys.stderr)
        return proc.returncode
    print(f"[{label}] {len(missing)} listing(s) in {elapsed:.1f}s "
          f"({elapsed / len(missing):.1f}s each, "
          f"{max(0.0, len(missing) * 6.2 - elapsed):.0f}s saved against one run per body)")
    return 0


def cmd_compose(args):
    """Route the effect queue: what a composer can write, and what still needs a hand.

    `--plan` is a reading of the whole queue and builds nothing: the bodies a `uint32_t` return
    can carry, the ones that only a transcription can, and the shapes that need a human. It is
    the measurement the route's cost is decided on, so it writes no row and no body.
    `--apply` writes the members named, through the same oracle `effect --apply` uses.
    """
    queued, error = effect_queue(refresh=args.scan)
    if error:
        print(f"[compose] {error}", file=sys.stderr)
        return 2
    members, refused = queued
    by_va = {member["va"]: member for member in members}

    if args.show:
        va = int(args.show, 16)
        member = by_va.get(va)
        if member is None:
            # Re-derived rather than read from the cache: a dossier is the reading of the bytes
            # as they are now, and a body outside the queue may still be worth transcribing.
            member, why = effect_member(va)
            if member is None:
                print(f"[compose] {va:#010x} is refused: {why}")
                return 1
        _shape, raw = decode_body(va)
        if not raw:
            print(f"[compose] {va:#010x} is not mapped")
            return 1
        route, lines, why = compose_member(member, raw)
        print(f"[compose] {member['va']:#010x} {member['size']} B, {member['call']}, "
              f"{member['callers']} caller(s), {member['ret_mask']:#010x} mask")
        windows = ", ".join(f"{window:#010x}" for window in member["windows"]) or "-"
        print(f"  windows: {windows}")
        if route is None:
            print(f"  needs a hand: {why}")
            for address, text in member["insns"]:
                print(f"  {address}  {text}")
            return 1
        print(f"  route {route}: {why}")
        for line in lines:
            print(f"  {line}")
        print(f"  apply: python tools/scripts/accel.py compose --apply {member['va']:#010x} "
              f"--ev EV-XXXX")
        return 0

    if not args.apply:
        routes = {COMPOSE_ROUTE_CPP: [], COMPOSE_ROUTE_ASM: [],
                  COMPOSE_ROUTE_ASM_SHIM: []}
        reasons = {}
        unread = 0
        for member in members:
            _shape, raw = decode_body(member["va"])
            if not raw:
                unread += 1
                continue
            route, lines, why = compose_member(member, raw)
            if route is None:
                key = compose_reason(why)
                reasons[key] = reasons.get(key, 0) + 1
                continue
            member["route"], member["lines"], member["compose_why"] = route, lines, why
            routes[route].append(member)
        written = sum(len(rows) for rows in routes.values())
        print(f"[compose] {len(members)} body(ies) the stand can carry: "
              f"{len(routes[COMPOSE_ROUTE_CPP])} cpp, {len(routes[COMPOSE_ROUTE_ASM])} asm, "
              f"{len(routes[COMPOSE_ROUTE_ASM_SHIM])} asm behind a wrapper, "
              f"{len(members) - written} need a hand"
              + (f", {unread} unmapped" if unread else ""))
        for reason, count in sorted(reasons.items(), key=lambda item: -item[1])[:12]:
            print(f"  refused {count:5d}  {reason}")
        rows = sorted([row for rows in routes.values() for row in rows],
                      key=lambda row: (-row["callers"], row["size"]))
        print(f"  {'va':10}  {'size':>4}  {'call':10}  {'callers':>7}  {'route':5}  why")
        for row in rows[:args.limit]:
            print(f"  {row['va']:#010x}  {row['size']:4d}  {row['call']:10}  "
                  f"{row['callers']:7d}  {row['route']:5}  {row['compose_why']}")
        return 0

    placed, failed = [], []
    if not args.no_prefetch:
        rc = prefetch_listings([int(target, 16) for target in args.apply], "compose")
        if rc != 0:
            return rc
    for target in args.apply:
        va = int(target, 16)
        member = by_va.get(va)
        if member is None:
            member, why = effect_member(va)
            if member is None:
                print(f"[compose] {va:#010x} refused: {why}")
                failed.append((va, "refused"))
                continue
        _shape, raw = decode_body(va)
        if not raw:
            print(f"[compose] {va:#010x} is not mapped")
            failed.append((va, "unmapped"))
            continue
        route, lines, why = compose_member(member, raw)
        if route is None:
            print(f"[compose] {va:#010x} needs a hand: {why}")
            failed.append((va, "compose"))
            continue
        asm = (COMPOSE_ROUTE_ASM, COMPOSE_ROUTE_ASM_SHIM)
        if args.route and route != args.route and not (args.route == asm[0] and route in asm):
            print(f"[compose] {va:#010x} routes to {route}, not --route {args.route}")
            failed.append((va, "route"))
            continue
        proto = effect_proto(member["call"], member["name"])
        proc = run_tool("cycle.py", "scaffold", f"{va:#010x}", "--name", member["name"],
                        "--ns", args.ns, "--ev", args.ev, "--abi", EFFECT_ABI[member["call"]],
                        "--proto", proto)
        if proc.returncode != 0:
            print(f"[compose] scaffold {va:#010x} failed:\n{proc.stdout}{proc.stderr}")
            failed.append((va, "scaffold"))
            continue
        if route == COMPOSE_ROUTE_CPP:
            lines = silence_unused_parameters(proto, lines)
        naked = route in (COMPOSE_ROUTE_ASM, COMPOSE_ROUTE_ASM_SHIM)
        path, decl = write_body(va, proto, lines, naked=naked,
                                shim=(route == COMPOSE_ROUTE_ASM_SHIM))
        if path is None:
            print(f"[compose] body {va:#010x} failed: {decl}")
            rollback_effect_scaffold(member["name"], va, args.ns)
            failed.append((va, "body"))
            continue
        member["proto"] = proto
        member["ns"] = args.ns
        placed.append(member)
        print(f"[compose] body {va:#010x}: {Path(path).name} -> {decl} ({route})")

    if not placed:
        print("[compose] nothing placed")
        return 1
    survivors = place_effect_rows(placed, failed, "compose", verify=getattr(args, "verify", True))
    if survivors is None:
        return 1
    for member in survivors:
        print(f"[compose] placed {member['va']:#010x} {member['name']} ({member['call']})")
    print(f"[compose] {len(survivors)} placed, {len(failed)} failed; next: one EV section for "
          f"the crop, then `accel.py book --target <va>`")
    return 0 if not failed else 1


WAVE_ROW = "| `{va}` | {size} | `{abi}` | `{route}` | {insn} | {cases} | `{crc}` |"


def wave_seed(args):
    """The addresses of a wave: a slice of a seed file, or the positional list."""
    if args.addr:
        return [int(item, 16) for item in args.addr]
    if not args.vas:
        return []
    seeds = []
    for line in Path(args.vas).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            seeds.append(int(line, 16))
    return seeds[args.start:args.start + args.count] if args.count else seeds[args.start:]


def wave_pick(count, census=None):
    """The top `count` bodies of the effect queue the composer can actually write.

    `wave --vas` takes a list a person curated, so one refusal means the hand-made list was
    wrong and the wave stops. A picked wave is not curated: it is the head of the ranked
    pool, and a body the composer refuses there is an expected outcome, not a defect. So the
    route is decided here, before scaffolding, and a refused candidate is counted and skipped
    instead of aborting the crop -- which is what lets the queue refill itself now that the
    hand-written seeds of `batch-ev0416` are spent.

    `count` falsy enumerates the whole queue, which is what `wave --census` needs: the crop is
    the head, the census is everything. `census`, when given, collects the refused VAs per
    reason, so the coverage figure is reproducible from the tool instead of from a log.
    """
    queued, error = effect_queue()
    if error:
        return None, error
    members, _refused = queued
    known = cycle.translations()
    installed = registered_names()
    picked, skipped = [], {}
    for member in members:
        va = member["va"]
        if va in known and registered(known[va], installed):
            continue
        _shape, raw = decode_body(va)
        if not raw:
            skipped["unmapped"] = skipped.get("unmapped", 0) + 1
            if census is not None:
                census.setdefault("unmapped", []).append(va)
            continue
        route, _lines, why = compose_member(member, raw)
        if route is None:
            key = compose_reason(why)
            skipped[key] = skipped.get(key, 0) + 1
            if census is not None:
                census.setdefault(key, []).append(va)
            continue
        picked.append({"va": va, "route": route, "size": member["size"],
                       "call": member["call"], "callers": member["callers"]})
        if count and len(picked) >= count:
            break
    return (picked, skipped), None


def registered_names():
    """The `kInfo` symbols `registry.cpp` installs -- what the stand actually runs.

    `cycle.translations()` is file-based: a body whose scaffold wrote its source and then
    failed on the registry row counts as translated there, so a wave that trusts it skips
    that body silently and its table row reports 0 cases. The registry is the authority.
    """
    path = ROOT / "src" / "recomp" / "functions" / "registry.cpp"
    text = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
    return set(re.findall(r"kInfo[A-Za-z0-9_]+", text))


def registered(info, installed):
    """Whether this translation has its registry row -- a source file alone is not enough."""
    if info is None:
        return False
    text = Path(info["path"]).read_text(encoding="utf-8", errors="ignore")
    match = re.search(r"kInfo[A-Za-z0-9_]+", text)
    return bool(match) and match.group(0) in installed


def wave_rows(vas, stand_log=None):
    """The evidence table of a wave, derived from its sources and the stand's own log.

    A figure a person types is a figure nothing checks, and `accel.py book` refuses one that
    does not match the measurement -- so the table is computed: the size and the CRC from the
    skeleton (which `recomp.py check` already holds against the image), the instruction count
    from the transcription's own listing comments, the case count and the mismatches from the
    stand's log, the route from how the body was written.
    """
    cases = {}
    if stand_log and Path(stand_log).exists():
        for line in Path(stand_log).read_text(encoding="utf-8", errors="ignore").splitlines():
            match = re.match(r"\[diff\] (RCF_\w+)\s+(\d+) cases, (\d+) mismatch", line)
            if match:
                cases[match.group(1)] = (int(match.group(2)), int(match.group(3)))
    known = cycle.translations()
    rows = []
    for va in vas:
        info = known.get(va)
        if info is None:
            continue
        text = Path(info["path"]).read_text(encoding="utf-8")
        crc = re.search(r"crc32\(kOrig\w*, sizeof kOrig\w*\)\s*==\s*(0x[0-9a-fA-F]{8})u", text)
        abi = re.search(r"Abi::(k\w+)", text)
        if "_inner" in text:
            route = COMPOSE_ROUTE_ASM_SHIM
        elif "naked" in text:
            route = COMPOSE_ROUTE_ASM
        else:
            route = COMPOSE_ROUTE_CPP
        counted = cases.get(info["name"], (0, 0))
        rows.append({"va": f"{va:#010x}", "name": info["name"], "size": info["size"],
                     "crc": crc.group(1) if crc else "?", "abi": abi.group(1) if abi else "?",
                     "route": route, "insn": len(re.findall(r"^//\s+[0-9A-F]{8}\s", text, re.M)),
                     "cases": counted[0], "mism": counted[1]})
    return rows


def cmd_wave(args):
    """One wave end to end: listings, bodies, the stand, and the table the documents quote.

    A wave used to be five invocations with two measured costs inside them: a decompiler round-trip
    per body, because `cycle.py scaffold` fetches one listing at a time, and a table typed from a
    log afterwards. Both are mechanical, so they belong here. The command stops where the prose
    begins -- the EV section and the TODO entry stay manual, and `book` places them.
    """
    vas = wave_seed(args)
    if args.census:
        census = {}
        chosen, error = wave_pick(0, census)
        if error:
            print(f"[wave] {error}", file=sys.stderr)
            return 2
        picked, skipped = chosen
        print(f"[wave] census of the effect queue: {len(picked) + sum(skipped.values())} "
              f"untranslated body(ies), {len(picked)} the composer can write, "
              f"{sum(skipped.values())} it cannot")
        for key, count in sorted(skipped.items(), key=lambda kv: -kv[1]):
            examples = ", ".join(f"{va:#010x}" for va in census.get(key, [])[:4])
            print(f"[wave]   {count:4d}  {key}")
            print(f"[wave]         e.g. {examples}")
        return 0
    if args.pick:
        census = {}
        chosen, error = wave_pick(args.pick, census)
        if error:
            print(f"[wave] {error}", file=sys.stderr)
            return 2
        picked, skipped = chosen
        if not picked:
            print("[wave] the effect queue has no body left the composer can write; "
                  "`wave --census` counts what is left and why", file=sys.stderr)
            return 2
        vas = [item["va"] for item in picked]
        routes = {}
        for item in picked:
            routes[item["route"]] = routes.get(item["route"], 0) + 1
        print(f"[wave] picked {len(picked)} of the ranked queue: {routes}"
              + ("" if not skipped else
                 "; skipped " + ", ".join(f"{count} {key}"
                                          for key, count in sorted(skipped.items(),
                                                                   key=lambda kv: -kv[1]))))
        seeds = ROOT / "assets" / "logs" / "accel" / \
            f"ev{args.ev.replace('EV-', '').lower()}_seeds.txt"
        seeds.parent.mkdir(parents=True, exist_ok=True)
        write_text(seeds, "\n".join(f"{va:#010x}" for va in vas) + "\n")
        print(f"[wave] seeds {seeds.relative_to(ROOT)}")
    if not vas:
        print("[wave] no seed address: pass --vas <file>, --pick N, or VAs as arguments",
              file=sys.stderr)
        return 2
    known = cycle.translations()
    installed = registered_names()
    todo = [va for va in vas if not registered(known.get(va), installed)]
    stale = [va for va in todo if va in known]
    print(f"[wave] {len(vas)} seed(s): {len(vas) - len(todo)} already translated, "
          f"{len(todo)} to compose")
    if stale:
        print("[wave] unregistered source file(s), scaffolding again: "
              + ", ".join(f"{va:#010x}" for va in stale))
        for va in stale:
            path = Path(known[va]["path"])
            if path.exists():
                path.unlink()
                print(f"[wave] removed orphan {path.relative_to(ROOT)} (no registry row)")
    started = time.monotonic()
    if todo:
        rc = prefetch_listings(todo, "wave")
        if rc != 0:
            return rc
        prefetched = time.monotonic() - started

        rc = cmd_compose(argparse.Namespace(
            scan=False, show=None, ns=args.ns, ev=args.ev, route=None, limit=0,
            no_prefetch=True, verify=False, apply=[f"{va:#010x}" for va in todo]))
        composed = time.monotonic() - started
        if rc != 0:
            known_now = cycle.translations()
            for va in todo:
                entry = known_now.get(va)
                if entry:
                    rollback_effect_scaffold(entry["name"], va, args.ns)
            print("[wave] compose refused a body; the batch was rolled back and the stand "
                  "is not run", file=sys.stderr)
            return rc

        check = run_tool("recomp.py", "check")
        fails = [line for line in check.stdout.splitlines() if line.startswith("FAIL")]
        print(f"[wave] check exit {check.returncode}, {len(fails)} failure(s)")
        for line in fails[:5]:
            print(f"[wave]   {line}")
    else:
        print("[wave] every seed is already translated: the stand and the table only")
        prefetched = composed = 0.0
    if args.no_stand:
        return 0

    # The rows this wave wrote are stood here, once. `compose` used to append and then build and
    # diff by itself, and the wave built and diffed again: two builds and two full stands on the
    # same rows, 58 s of a 112 s wave. The verify loop is the same one, moved to the only build
    # the wave needs.
    placed = []
    if todo:
        known_now = cycle.translations()
        placed = [{"va": va, "name": known_now[va]["name"], "ns": args.ns}
                  for va in todo if va in known_now]
    failed = []
    survivors, output, exit_code = verify_effect_rows(placed, failed, "wave")
    stood = time.monotonic() - started
    if survivors is None:
        return 1
    log = ROOT / "assets" / "logs" / f"stand{args.ev.replace('EV-', '').replace('ev', '')}.txt"
    log.parent.mkdir(parents=True, exist_ok=True)
    write_text(log, output)
    rows = wave_rows(vas, log)
    passed = sum(row["cases"] for row in rows)
    mismatches = sum(row["mism"] for row in rows)
    print(f"[wave] stand exit {exit_code}: {len(rows)} body(ies), {passed} case(s), "
          f"{mismatches} mismatch(es) -- {log.relative_to(ROOT)}")
    if exit_code != 0 or mismatches:
        for member in survivors:
            rollback_effect_scaffold(member["name"], member["va"], member.get("ns", "obj"))
        print("[wave] the stand is not green; the batch was rolled back and the table is "
              "not written", file=sys.stderr)
        return 1
    uncased = [row["va"] for row in rows if not row["cases"]]
    if uncased:
        for member in survivors:
            rollback_effect_scaffold(member["name"], member["va"], member.get("ns", "obj"))
        print("[wave] row(s) with no case in the stand -- the table would be a lie; "
              "the batch was rolled back, not written: "
              + ", ".join(f"{va:#010x}" for va in uncased), file=sys.stderr)
        return 1

    table = ROOT / "assets" / "logs" / "accel" / f"ev{args.ev.replace('EV-', '').lower()}_table.md"
    table.parent.mkdir(parents=True, exist_ok=True)
    header = ("| VA | size | ABI | route | insns | cases | CRC-32 |\n"
              "|---|---|---|---|---|---|---|")
    table.write_text(header + "\n" + "\n".join(WAVE_ROW.format(**row) for row in rows) + "\n",
                     encoding="utf-8")
    routes, abis = {}, {}
    for row in rows:
        routes[row["route"]] = routes.get(row["route"], 0) + 1
        abis[row["abi"]] = abis.get(row["abi"], 0) + 1
    print(f"[wave] routes {routes}; abis {abis}; insns {sum(row['insn'] for row in rows)}")
    print(f"[wave] table {table.relative_to(ROOT)}")
    print(f"[wave] wall: prefetch {prefetched:.0f}s, bodies {composed - prefetched:.0f}s, "
          f"verify {stood - composed:.0f}s, total {stood:.0f}s")
    if len(rows):
        print(f"[wave] throughput {stood / len(rows):.2f} s/body over {len(rows)} body(ies) "
              f"-- the fixed cost of a wave is the lever, so grow the crop before tuning it")
    return 0


# ------------------------------------------------------------------ dtorwave
#
# The deleting destructors of this image are five families of one shape. A body saves `ebp`,
# takes the object in `esi`, performs a short list of unconditional effects, tests the low bit of
# `[ebp+8]` and, when the bit is set, releases the object through the wrapper at `0x000fc5b0`; it
# answers with the object it was handed. Only the effects separate the families:
#
#   dtor-vtable       store a class vtable into `[this]`
#   dtor-base         call a base destructor with ECX = this
#   dtor-vtable-base  store a vtable, then call a base destructor
#   dtor-member       restore the primary vtable, call a **member** destructor with
#                     ECX = this + offset, and install the secondary vtable afterwards
#   dtor-counter      clear a global, store a vtable, then call a base destructor
#
# 259 + 250 + 142 + 95 + 70 bodies share the frame, the guard and the release, so the lane is one
# recogniser and one set of templates rather than eight hundred hand translations (EV-0795).
# The recogniser reads the instructions, not the byte count: the CSV's `size_bytes` only decides
# which bodies are worth decoding, because a wider displacement or a far vtable address shifts
# every arm of the five shapes by a few bytes.
#
# The free is called **through its entry**, not through `crt::RCF_Crt_Free`: the stand redirects
# that entry with one `CodeSwap` and both sides then see the same stub, which is what keeps the
# observation symmetric and stops the translation from releasing the stand's own block. Every
# call a body makes with the object is redirected the same way.

DTOR_FREE = 0x000FC5B0
DTOR_A = "dtor-vtable"
DTOR_B = "dtor-base"
DTOR_C = "dtor-member"
DTOR_D = "dtor-vtable-base"
DTOR_E = "dtor-counter"
DTOR_FAMILIES = (DTOR_A, DTOR_B, DTOR_C, DTOR_D, DTOR_E)
# The effect list each family is allowed to hold: global writes, vtable stores, object calls.
DTOR_COUNTS = {DTOR_A: (0, 1, 0), DTOR_B: (0, 0, 1), DTOR_C: (0, 2, 1),
               DTOR_D: (0, 1, 1), DTOR_E: (1, 1, 1)}
# Wide enough for every arm: 33 and 34 (A, B), 39 (D), 48 (C), 49 (E), plus the slack a farther
# vtable address or a longer `lea` displacement adds. 4273 bodies of the table fall inside, and
# the recogniser is the real filter.
DTOR_SIZES = range(33, 57)
DTOR_FILES = ("body.cpp", "comparator.cpp", "probe.cpp", "evidence.md", "todo.md", "mutate.txt")
# Six flag words: the tested bit alone, a higher bit alone, both, the byte above the bit, and all
# ones. One case per way the mask can be read, and `0x00000002` is what separates `& 1` from
# `!= 0` -- a mutation row relies on it.
DTOR_FLAGS = (0x00000000, 0x00000001, 0x00000002, 0x00000003, 0x00000100, 0xFFFFFFFF)
DTOR_FILLS = (0xCDCDCDCD, 0x11111111)
DTOR_SENTINEL = 0xDEADBEEF
DTOR_HEAD = (("push", "ebp"), ("mov", "ebp,esp"))
DTOR_PAIR = (("push", "esi"), ("mov", "esi,ecx"))
DTOR_EPILOGUE = (("mov", "eax,esi"), ("pop", "esi"), ("pop", "ebp"), ("ret", "4"))
DTOR_TEST = re.compile(r"^byteptr\[ebp\+8\],(\d+)$")
DTOR_STORE = re.compile(r"^dwordptr\[(\w+)\],(0x[0-9a-f]+|\d+)$")
DTOR_LEA = re.compile(r"^ecx,\[esi\+(\w+)\]$")


def dtor_text(insn):
    """`(mnemonic, operand text)` with the spaces removed, so a listing compares as text."""
    return insn.mnemonic, insn.op_str.replace(" ", "").lower()


def dtor_target(insn):
    """The absolute target of a branch or a call, or None when it is indirect."""
    if not insn.operands or insn.operands[0].type != 2:
        return None
    return int(insn.operands[0].imm) & 0xFFFFFFFF


def dtor_family(events):
    """The family name of one effect list: what the body does, not how it is laid out."""
    stores = sum(1 for event in events if event[0] == "store")
    calls = sum(1 for event in events if event[0] == "call")
    if any(event[0] == "global" for event in events):
        return DTOR_E
    if stores == 2:
        return DTOR_C
    if stores and calls:
        return DTOR_D
    if stores:
        return DTOR_A
    if calls:
        return DTOR_B
    return None


def recognise_dtor(insns):
    """`(spec, reason)` for a body of one of the five deleting-destructor families.

    The body is read as four parts, and every part is checked: the two-instruction frame, a list
    of **events** with exactly one flags test among them and the object pair `push esi; mov esi,
    ecx` somewhere in it, the `je` that skips the release, and the seven instructions every arm
    shares. The events are what names the family; the reason a body is refused always says which
    part broke, because the scan prints those, so a body that only nearly matches is diagnosable
    without decoding it a second time. The `je` is checked against the address of the
    `mov eax, esi` it lands on, not against a count: a displacement that lands anywhere else
    means the guarded block is not the free.
    """
    if len(insns) < 14:
        return None, f"{len(insns)} instruction(s); the smallest arm has 14"
    text = [dtor_text(insn) for insn in insns]
    if text[:2] != list(DTOR_HEAD):
        return None, "no `push ebp; mov ebp, esp` frame"
    if text[-4:] != list(DTOR_EPILOGUE):
        return None, "the epilogue is not `mov eax, esi; pop esi; pop ebp; ret 4`"
    if text[-8][0] != "je":
        return None, "the guarded block is not introduced by a `je`"
    if dtor_target(insns[-8]) != insns[-4].address:
        return None, "the `je` does not land on the `mov eax, esi`"
    if text[-7] != ("push", "esi") or text[-5] != ("add", "esp,4"):
        return None, "the guarded block is not `push esi; call <free>; add esp, 4`"
    if dtor_target(insns[-6]) != DTOR_FREE:
        return None, f"the guarded call is not the release wrapper at {DTOR_FREE:#010x}"
    events, pair, test_at, off = [], 0, None, 0
    for index, (mnemonic, operands) in enumerate(text[2:-8], start=2):
        if (mnemonic, operands) == DTOR_PAIR[0]:
            continue
        if (mnemonic, operands) == DTOR_PAIR[1] and text[index - 1] == DTOR_PAIR[0]:
            pair += 1
            continue
        if mnemonic == "test":
            match = DTOR_TEST.match(operands)
            if match is None:
                return None, f"the test is `test {operands}`, not on `[ebp+8]`"
            if int(match.group(1), 0) != 1:
                return None, f"the destructor bit is {int(match.group(1), 0):#x}, not 1"
            if test_at is not None:
                return None, "the flags are tested twice"
            test_at = index
            continue
        if mnemonic == "lea":
            match = DTOR_LEA.match(operands)
            if match is None or events:
                return None, f"the `lea {operands}` is not a receiver for the next call"
            off = int(match.group(1), 0)
            continue
        if mnemonic == "call":
            target = dtor_target(insns[index])
            if target is None:
                return None, "the body calls through a register"
            events.append(("call", target))
            continue
        if mnemonic == "mov":
            match = DTOR_STORE.match(operands)
            if match is None:
                return None, (f"the body writes `mov {operands}`, not a vtable store and not a "
                              f"global write")
            if match.group(1) == "esi":
                events.append(("store", int(match.group(2), 0)))
                continue
            if events:
                return None, "a global is written after the object was touched"
            try:
                behind = int(match.group(1), 0)
            except ValueError:
                return None, f"`mov {operands}` does not name an absolute address"
            events.append(("global", behind, int(match.group(2), 0)))
            continue
        return None, f"`{mnemonic} {operands}` is not part of any arm"
    if pair != 1:
        return None, "the object is not taken with exactly one `push esi; mov esi, ecx`"
    if test_at is None:
        return None, "the flags are never tested"
    calls = [event for event in events if event[0] == "call"]
    stores = [event for event in events if event[0] == "store"]
    if len(calls) > 1:
        return None, "the body makes more than one call with the object"
    if len(stores) > 2:
        return None, "the body stores more than two vtables"
    if calls and off and dtor_family(events) != DTOR_C:
        return None, "a receiver offset belongs to `dtor-member` alone"
    if off and not calls:
        return None, "a receiver offset with no call to receive it"
    family = dtor_family(events)
    if family is None:
        return None, "no vtable store, no base destructor and no counter: not a destructor arm"
    counts = (sum(1 for event in events if event[0] == "global"), len(stores), len(calls))
    if counts != DTOR_COUNTS[family]:
        return None, (f"`{family}` holds {DTOR_COUNTS[family][0]} global(s), "
                      f"{DTOR_COUNTS[family][1]} store(s) and {DTOR_COUNTS[family][2]} call(s), "
                      f"the body has {counts[0]}, {counts[1]} and {counts[2]}")
    first = events[0]
    spec = {"family": family, "pops": 1, "events": events, "receiver_off": off,
            "call": calls[0][1] if calls else None,
            "vtable": stores[0][1] if stores else None,
            "vtable2": stores[1][1] if len(stores) > 1 else None,
            "global": (first[1], first[2]) if first[0] == "global" else None}
    return spec, None


def dtor_decode(va):
    """The instructions of one body, or None when it is not mapped as a function."""
    row = function_row(va)
    if row is None:
        return None
    try:
        image = guest_image()
        offset = image.va_to_off(va)
        raw = bytes(image.data[offset:offset + int(row["size_bytes"])])
    except (ValueError, AssertionError):
        return None
    cap = disassembler()
    return None if cap is None else list(cap[0].disasm(raw, va))


def dtor_scan():
    """`(members, refused, pool)` over the whole function table: every recognisable destructor.

    The prefilter is the CSV's `size_bytes`, not the decoded pool's facts: the five arms are 33
    to 49 bytes, the table is one CSV read, and the recogniser is the real filter. A pool-based
    scan would answer the same question at the cost of the whole-image decode -- twelve minutes
    -- and `decode_stamp()` retires that cache on every edit to this module, so the scan would
    pay the full price on the run that introduces it.
    """
    sized = []
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        try:
            va, size = int(row["addr"], 0), int(row["size_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
        if size in DTOR_SIZES:
            sized.append(va)
    sized.sort()
    members, refused = [], []
    for va in sized:
        insns = dtor_decode(va)
        spec, reason = recognise_dtor(insns) if insns else (None, "the body is not mapped")
        if spec is None:
            refused.append((va, reason))
            continue
        spec.update(va=va, insns=insns, size=sum(insn.size for insn in insns))
        members.append(spec)
    members.sort(key=lambda spec: (DTOR_FAMILIES.index(spec["family"]), spec["va"]))
    return members, refused, len(sized)


def dtor_title(ns):
    """`obj` -> `Obj`: the namespace as it appears inside a symbol."""
    return "".join(part[:1].upper() + part[1:] for part in ns.split("_") if part) or "Obj"


def dtor_name(va, ns="obj"):
    """`RCF_Obj_Dtor019040`: the low six hex digits of the body, unique in the image."""
    return f"RCF_{dtor_title(ns)}_Dtor{va & 0xFFFFFF:06X}"


def dtor_slug(name):
    """`RCF_Obj_Dtor019040` -> `obj-dtor019040`, the group a stand's contracts are labelled with."""
    return name.replace("RCF_", "").replace("_", "-").lower()


def dtor_proto(name):
    return f"uint32_t __fastcall {name}(uint32_t self_va, uint32_t flags)"


def dtor_effects_text(spec):
    """The effects of one body, in listing order, as the prose the documents quote."""
    parts = []
    for event in spec["events"]:
        if event[0] == "global":
            parts.append(f"the clear of `{event[1]:#010x}` to `{event[2]:#x}`")
        elif event[0] == "store":
            parts.append(f"the vtable `{event[1]:#010x}` into `[this]`")
        elif event[0] == "call":
            if spec["receiver_off"]:
                parts.append(f"the member destructor `{event[1]:#010x}` with "
                             f"`ECX = this + {spec['receiver_off']:#x}`")
            else:
                parts.append(f"the base destructor `{event[1]:#010x}`")
    if not parts:
        return "nothing before the test"
    if len(parts) == 1:
        return parts[0]
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def dtor_summary(dossier):
    spec = dossier["spec"]
    return (f"EV-{dossier['ev']:04d} -- `{spec['family']}`: {dtor_effects_text(spec)}, then "
            f"the release of the object when bit 0 of the flags word is set.")


def dtor_body(dossier):
    """The body lines, in listing order, between the definition and its closing brace."""
    spec = dossier["spec"]
    off = spec["receiver_off"]
    lines = []
    for event in spec["events"]:
        if event[0] == "global":
            lines.append(f"guest::ref<uint32_t>({event[1]:#010x}u) = {event[2]:#x}u;"
                         f"  // mov dword ptr [{event[1]:#x}], {event[2]:#x}")
        elif event[0] == "store":
            lines.append(f"guest::ref<uint32_t>(self_va) = {event[1]:#010x}u;"
                         f"  // mov dword ptr [esi], {event[1]:#x}")
        elif event[0] == "call" and off:
            lines.append(f"guest_thiscall0({event[1]:#010x}u)(self_va + {off:#x}u);"
                         f"  // lea ecx, [esi+{off:#x}]; call {event[1]:#x}")
        elif event[0] == "call":
            lines.append(f"guest_thiscall0({event[1]:#010x}u)(self_va);"
                         f"  // call {event[1]:#x}: ECX is this, nothing is popped")
    lines += [
        "if ((flags & 1u) != 0u) {  // test byte ptr [ebp+8],1",
        "  // Through the entry, not `crt::RCF_Crt_Free`: one `CodeSwap` then redirects the call",
        "  // on both sides of the stand, and the translation never releases a live block.",
        "  using FreeFn = void(__cdecl*)(uint32_t);",
        "  reinterpret_cast<FreeFn>(static_cast<uintptr_t>(0x000FC5B0u))(self_va);",
        "  // ^ push esi; call 0xfc5b0 -- the `add esp, 4` after it is the caller's pop",
        "}",
        "return self_va;  // mov eax, esi",
    ]
    return lines


def dtor_comparator(dossier):
    """`comparator.cpp`: both sides on their own block, one case per way the mask can be read."""
    spec, name, va = dossier["spec"], dossier["name"], dossier["va"]
    short, slug = name.replace("RCF_", "").replace("_", ""), dtor_slug(name)
    call, off, counter = spec["call"], spec["receiver_off"], spec["global"]
    lines = [f"// EV-{dossier['ev']:04d} -- `{name}`, `{va:#010x}`, {dossier['size']} B, "
             f"`{spec['family']}`."]
    lines += ssewave_comment(
        f"A deleting destructor: {dtor_effects_text(spec)}, then bit 0 of `[ebp+8]` decides "
        f"whether the release wrapper runs, and EAX echoes the object. "
        f"{len(dossier['insns'])} instructions, `ret 4`, ECX is the object.", prefix="//")
    lines += ssewave_comment(
        "Every observation is a redirect, not a reading of the block: the release and the "
        "destructor call are replaced on **both** sides by one stub, so the count and the "
        "receiver each side handed over are comparable per AGENTS.md §7.2 and no fixture block "
        "is ever released.", prefix="//")
    lines += [f"Totals Compare{short}(Thiscall1Fn original) {{",
              "  Totals totals;",
              "  static const uint32_t kFlags[] = {",
              "      0x00000000u,  // bit 0 clear: no release",
              "      0x00000001u,  // bit 0 set: the release runs",
              "      0x00000002u,  // a higher bit only -- what separates `& 1` from `!= 0`",
              "      0x00000003u,  // bit 0 plus a higher bit",
              "      0x00000100u,  // the byte above the tested bit, never its low bit",
              "      0xFFFFFFFFu,  // all ones",
              "  };",
              "  teb_stand::CodeSwap free_callee(0x000FC5B0u,",
              "      teb_stand::CalleeEntry(teb_stand::CalleeCdecl1Stub));"]
    if call:
        lines += [f"  teb_stand::CodeSwap base_callee(0x{call:08X}u,",
                  "      teb_stand::CalleeEntry(teb_stand::CalleeThiscall0Stub));"]
    if off:
        lines += ssewave_comment(
            f"The call receives `this + {off:#x}`, and what matters about the object at that "
            f"moment is the word at its head -- the primary vtable, before the secondary one is "
            f"installed. The stub is told the distance back so it can sample that word; without "
            f"it the intermediate store would be unobservable and a body that skipped it would "
            f"pass.", prefix="  //")
        lines += [f"  teb_stand::g_callee_head_offset = {off:#x}u;"]
    if counter:
        lines += ssewave_comment(
            f"`{counter[0]:#010x}` is an image slot both sides write with the same constant. The "
            f"contract is the value it holds afterwards, and the shipped word is put back before "
            f"the comparator returns so the image check stays clean.", prefix="  //")
        lines += [f"  const uint32_t saved_counter = guest::ref<uint32_t>({counter[0]:#010x}u);"]
    lines += ["  // 0x10 bytes, 4 words: the body writes at most the first one, so the words",
              "  // above it keep the filler and an over-store is counted instead of agreeing",
              "  // with memory neither side touched. The second fill is a per-word seed, so a",
              "  // body that copied one word into another slot cannot pass on a uniform block.",
              "  static const uint32_t kFills[] = {0xCDCDCDCDu, 0x11111111u};",
              "  for (uint32_t fill : kFills) {",
              "    Scratch want(0x10);",
              "    Scratch have(0x10);",
              "    for (size_t i = 0; i < want.words.size(); ++i) {",
              "      const uint32_t seed =",
              "          fill == 0x11111111u ? fill * static_cast<uint32_t>(i + 1u) : fill;",
              "      want.words[i] = seed;",
              "      have.words[i] = seed;",
              "    }",
              "    for (uint32_t flags : kFlags) {",
              "      const uint32_t expect_free = (flags & 1u) != 0u ? 1u : 0u;"]
    def resets(indent):
        """The observation slots back to a known value, so a skipped call is visible."""
        out = [f"{indent}teb_stand::g_free_callee.reset(0x5A5A5A5Au);"]
        if call:
            out.append(f"{indent}teb_stand::g_callee.reset(0x5A5A5A5Au);")
        if off:
            out.append(f"{indent}teb_stand::g_callee_head.reset(0x5A5A5A5Au);")
        if counter:
            out.append(f"{indent}guest::ref<uint32_t>({counter[0]:#010x}u) = "
                       f"0x{DTOR_SENTINEL:08X}u;")
        return out

    lines += resets("      ")
    lines += ["      const uint32_t want_answer = original(want.va, flags);",
              "      const uint32_t want_free = teb_stand::g_free_callee.calls;",
              "      const uint32_t want_free_arg = teb_stand::g_free_callee.arg0;"]
    if call:
        lines += ["      const uint32_t want_base = teb_stand::g_callee.calls;",
                  "      const uint32_t want_base_arg = teb_stand::g_callee.arg0;"]
    if off:
        lines += ["      const uint32_t want_head = teb_stand::g_callee_head.arg0;"]
    if counter:
        lines += [f"      const uint32_t want_counter = "
                  f"guest::ref<uint32_t>({counter[0]:#010x}u);"]
    lines += resets("      ")
    lines += [f"      const uint32_t have_answer = {dossier['ns']}::{name}(have.va, flags);",
              "      ++totals.cases;",
              "      const uint32_t have_free = teb_stand::g_free_callee.calls;",
              "      const uint32_t have_free_arg = teb_stand::g_free_callee.arg0;"]
    if call:
        lines += ["      const uint32_t have_base = teb_stand::g_callee.calls;",
                  "      const uint32_t have_base_arg = teb_stand::g_callee.arg0;"]
    if off:
        lines += ["      const uint32_t have_head = teb_stand::g_callee_head.arg0;"]
    if counter:
        lines += [f"      const uint32_t have_counter = "
                  f"guest::ref<uint32_t>({counter[0]:#010x}u);"]
    lines += ["      // The receiver is compared with that side's own block: the two sides were",
              "      // allocated separately, so the answer is only whether the body handed over",
              "      // the object it was given, exactly when the mask said so.",
              "      ExpectContract(",
              f"          totals, \"{slug}\",",
              "          \"0x000fc5b0 called exactly when bit 0 is set, with this object\",",
              "          want_free == expect_free && have_free == expect_free &&",
              "              (expect_free == 0u ||",
              "               (want_free_arg == want.va && have_free_arg == have.va)));"]
    if call and off:
        lines += ["      ExpectContract(",
                  f"          totals, \"{slug}\",",
                  f"          \"destructor {call:#010x} called once with this + {off:#x}\",",
                  "          want_base == 1u && have_base == 1u &&",
                  f"              want_base_arg - want.va == {off:#x}u &&",
                  f"              have_base_arg - have.va == {off:#x}u);"]
    elif call:
        lines += ["      ExpectContract(",
                  f"          totals, \"{slug}\",",
                  f"          \"base destructor {call:#010x} called once with this object\",",
                  "          want_base == 1u && have_base == 1u &&",
                  "              want_base_arg == want.va && have_base_arg == have.va);"]
    if off:
        lines += ["      ExpectContract(",
                  f"          totals, \"{slug}\",",
                  f"          \"the head word is {spec['vtable']:#010x} when the destructor "
                  f"runs\",",
                  f"          want_head == {spec['vtable']:#010x}u &&",
                  f"              have_head == {spec['vtable']:#010x}u);"]
    if counter:
        lines += ["      ExpectContract(",
                  f"          totals, \"{slug}\",",
                  f"          \"{counter[0]:#010x} holds {counter[1]:#x} afterwards\",",
                  f"          want_counter == {counter[1]:#x}u &&",
                  f"              have_counter == {counter[1]:#x}u);"]
    lines += ["      uint32_t first_diff = 0xFFFFFFFFu;",
              "      uint32_t seen = 0;",
              "      for (size_t i = 0; i < want.words.size(); ++i) {",
              "        if (want.words[i] == have.words[i]) {",
              "          continue;",
              "        }",
              "        if (first_diff == 0xFFFFFFFFu) {",
              "          first_diff = static_cast<uint32_t>(i) * 4u;",
              "        }",
              "        seen ^= want.words[i] ^ have.words[i];",
              "      }",
              "      if (first_diff != 0xFFFFFFFFu) {",
              "        ++totals.mismatches;",
              "        if (totals.mismatches <= kMaxPrint) {",
              "          char detail[128];",
              "          std::snprintf(detail, sizeof(detail),",
              f"                        \"{slug}: fill %08X flags %08X at +%X\",",
              "                        fill, flags, first_diff);",
              f"          PrintMismatch(\"{slug}\", detail, first_diff, seen);",
              "        }",
              "      }",
              "      ExpectContract(totals, "
              f"\"{slug}\", \"answer echoes self\",",
              "                     want_answer == want.va && have_answer == have.va);",
              "    }",
              "  }"]
    if off:
        lines += ["  teb_stand::g_callee_head_offset = 0u;"]
    if counter:
        lines += [f"  guest::ref<uint32_t>({counter[0]:#010x}u) = saved_counter;"]
    lines += ["  return totals;", "}"]
    return "\n".join(lines) + "\n"


def dtor_probe(dossier):
    """`probe.cpp`: the tag sequence the same redirects fold, so an installation is visible."""
    spec, name, va = dossier["spec"], dossier["name"], dossier["va"]
    call, off, counter = spec["call"], spec["receiver_off"], spec["global"]
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             "         // Answer a tag sequence, not an address: the vtable word, the echo and",
             "         // every redirect have to fold to the same value before and after the",
             "         // installation, and a skipped call or a wrong receiver changes the tag.",
             "         Scratch self(0x10);",
             "         for (size_t i = 0; i < self.words.size(); ++i) {",
             "           self.words[i] = 0xCDCDCDCDu;",
             "         }",
             "         teb_stand::CodeSwap free_callee(0x000FC5B0u,",
             "            teb_stand::CalleeEntry(teb_stand::CalleeCdecl1Stub));"]
    if call:
        lines += [f"         teb_stand::CodeSwap base_callee(0x{call:08X}u,",
                  "            teb_stand::CalleeEntry(teb_stand::CalleeThiscall0Stub));"]
    if off:
        lines += [f"         teb_stand::g_callee_head_offset = {off:#x}u;"]
    if counter:
        lines += [f"         const uint32_t saved_counter = "
                  f"guest::ref<uint32_t>({counter[0]:#010x}u);"]
        lines += [f"         guest::ref<uint32_t>({counter[0]:#010x}u) = 0x{DTOR_SENTINEL:08X}u;"]
    lines += ["         teb_stand::g_free_callee.reset(0x5A5A5A5Au);",
              "         teb_stand::g_callee.reset(0x5A5A5A5Au);"]
    if off:
        lines += ["         teb_stand::g_callee_head.reset(0x5A5A5A5Au);"]
    lines += [f"         const uint32_t answer = rc::guest_thiscall1(0x{va:08X}u)(self.va, "
              f"0x00000001u);",
              "         const bool freed = teb_stand::g_free_callee.calls == 1u &&",
              "             teb_stand::g_free_callee.arg0 == self.va;"]
    terms = ["self.words[0]",
             "(answer == self.va ? 0x5A5A5A5Au : 0xDEAD0001u)",
             "(freed ? 0x5A5A5A5Bu : 0xDEAD0002u)"]
    if off:
        lines += ["         const bool headed = teb_stand::g_callee_head.arg0 ==",
                  f"             {spec['vtable']:#010x}u;"]
        lines += ["         teb_stand::g_callee_head_offset = 0u;"]
        terms.append("(headed ? 0x5A5A5A5Cu : 0xDEAD0004u)")
    elif call:
        lines += ["         const bool based = teb_stand::g_callee.calls == 1u &&",
                  "             teb_stand::g_callee.arg0 == self.va;"]
        terms.append("(based ? 0x5A5A5A5Cu : 0xDEAD0003u)")
    if counter:
        lines += [f"         const bool cleared = guest::ref<uint32_t>({counter[0]:#010x}u) ==",
                  f"             {counter[1]:#x}u;",
                  f"         guest::ref<uint32_t>({counter[0]:#010x}u) = saved_counter;"]
        terms.append("(cleared ? 0x5A5A5A5Du : 0xDEAD0005u)")
    lines += ssewave_fold(terms, "         ")
    lines += ["       }},"]
    return "\n".join(lines) + "\n"


def dtor_evidence(dossier):
    """`evidence.md`: the `## EV-XXXX` section `book --target` appends to EVIDENCE.md."""
    spec, name, va = dossier["spec"], dossier["name"], dossier["va"]
    family, insn_count = spec["family"], len(dossier["insns"])
    abi = "kThiscall1"
    lines = [f"## EV-{dossier['ev']:04d} -- `{name}` ({va:#010x}): a deleting destructor of the "
             f"`{family}` family", ""]
    lines += [textwrap.fill(
        f"`{va:#010x}` is {dossier['size']} bytes and {insn_count} instructions: "
        f"{dtor_effects_text(spec)}, `TEST byte ptr [EBP+8],1` then `PUSH ESI; CALL 0x000FC5B0; "
        f"ADD ESP,4` under a `JE`, and `MOV EAX,ESI; POP ESI; POP EBP; RET 4`. Two stack words' "
        f"worth of frame, one of them the flags word, and ECX is the object, so the epilogue's "
        f"`RET 4` is `{abi}`. It belongs to the `{family}` arm of the lane: the arms differ only "
        f"in the effects before the guard, which is why one recogniser and one set of templates "
        f"stand all of them (EV-0795, and the census in the lane's TODO entry).", width=100)]
    lines += ["", "| VA | name | bytes | instructions | ABI from the epilogue | stack words |",
              "|---|---|---|---|---|---|",
              f"| `{va:#010x}` | `{name}` | {dossier['size']} | {insn_count} | `{abi}` | 1 |", ""]
    lines += ["### What the bytes show", "",
              "| address | bytes | instruction |", "|---|---|---|"]
    for insn in dossier["insns"]:
        text = f"{insn.mnemonic} {insn.op_str}".strip().replace("|", "\\|")
        lines.append(f"| `{insn.address:#010x}` | `{insn.bytes.hex(' ')}` | `{text}` |")
    lines += ["", "The four parts that decide the family, and the shared tail:", "",
              "| part | instructions | what it is |", "|---|---|---|"]
    parts = [("the effects", dtor_slot_text(spec),
              f"`{family}`: {dtor_effects_text(spec)}"),
             ("the guard", "`TEST byte ptr [EBP+8],1`", "bit 0 of the flags word"),
             ("the release", "`PUSH ESI; CALL 0x000FC5B0; ADD ESP,4`", "the NULL-checked free"),
             ("the epilogue", "`MOV EAX,ESI; POP ESI; POP EBP; RET 4`", "the echo and the pop")]
    for index, (part, text, what) in enumerate(parts):
        lines.append(f"| `{index}` | `{text}` | {what} |")
    lines += ["", "### The stand", ""]
    lines += ssewave_wrap(
        "block `0x10` bytes, four words: the body writes at most the first one, and the slack is "
        "what turns an over-store into a counted mismatch instead of a fault.")
    lines += ssewave_wrap(
        "two fills (`0xCDCDCDCD` and a per-word `0x11111111 * (i + 1)`) over six flag words "
        "(`+0`, `1`, `2`, `3`, `0x100`, all ones): the second fill catches a body that copies a "
        "word from the block into another slot, and `2`/`0x100` separate `& 1` from `!= 0`.")
    lines += ssewave_wrap(
        "the release wrapper `0x000FC5B0` is replaced on **both** sides by "
        "`teb_stand::CalleeCdecl1Stub` through a `CodeSwap`, so the contract is how many times it "
        "was called and with which receiver -- never an address, and no fixture block is "
        "released. The translation calls the entry for exactly this reason.")
    if spec["call"]:
        lines += ssewave_wrap(
            f"the destructor `{spec['call']:#010x}` is redirected the same way "
            f"(`CalleeThiscall0Stub`, ECX is the object or `this + {spec['receiver_off']:#x}`): "
            f"the guest body it would otherwise run is untranslated, and the contract stops at "
            f"the call.")
    if spec["receiver_off"]:
        lines += ssewave_wrap(
            f"`dtor-member` stores the primary vtable, calls, and only then installs the "
            f"secondary one. The call therefore has to see the **primary** vtable, and a stub "
            f"that only knew its own receiver could not say so: `g_callee_head_offset` tells the "
            f"stub the distance back to the object and `g_callee_head` records the head word at "
            f"the call. Without that sample a body that skipped the first store would pass.")
    if spec["global"]:
        lines += ssewave_wrap(
            f"`dtor-counter` clears the image slot `{spec['global'][0]:#010x}`. Both sides write "
            f"the same address with the same constant, so the comparable fact is the value the "
            f"slot holds afterwards; the comparator sets a sentinel before each side, requires "
            f"the constant from both, and puts the shipped word back before it returns.")
    lines += ssewave_wrap(
        "the answer is compared per side (`answer == object.va`): the body must echo the object "
        "it was handed, and no address crosses sides.")
    lines += ["", "### Traps", ""]
    traps = []
    if spec["vtable"]:
        traps.append(
            f"**The vtable is a constant, not a pointer the stand may dereference.** "
            f"`{spec['vtable']:#x}` is stored into `[this]` and the body never reads it back, so "
            f"the block only has to hold the store; a fixture that followed it would need the "
            f"whole class descriptor at that address.")
    if spec["call"] and not spec["receiver_off"]:
        traps.append(
            f"**The destructor runs unconditionally, before the flags are read.** The "
            f"`CALL {spec['call']:#010x}` is not guarded by bit 0 and must happen on every call "
            f"-- an implementation that moved it inside the guard would still pass the two `& 1` "
            f"cases and fail the check.")
    if spec["receiver_off"]:
        traps.append(
            f"**`ECX` is `this + {spec['receiver_off']:#x}`, not `this`.** The `LEA` feeds the "
            f"call, and the same store into `[esi]` happens twice with different values: the "
            f"register is the object, the receiver is a member inside it, and confusing the two "
            f"would still release the right block.")
    if spec["vtable2"]:
        traps.append(
            f"**The secondary vtable `{spec['vtable2']:#x}` is installed before the branch, not "
            f"inside it.** `TEST` sits above the `JE`, so the store runs either way; a "
            f"translation that put it under the guard would differ only on the `& 1 == 0` cases.")
    traps.append(
        "**`TEST byte ptr [EBP+8],1` reads one byte.** A body that widened the test to the whole "
        "dword would release on `0x00000100`, which the `0x100` case catches.")
    traps.append(
        "**`ADD ESP,4` is the caller's pop.** `0x000FC5B0` is `__cdecl` and pops nothing, so a "
        "translation that called it as `__thiscall` would leave the pushed object on the stack "
        "and diverge in the block, not just in the contract.")
    for index, text in enumerate(traps, start=1):
        lines += ssewave_wrap(text, first=f"{index}. ", then="   ")
    return "\n".join(lines) + "\n"


def dtor_slot_text(spec):
    """The effects of one body as instruction text, for the evidence table."""
    parts = []
    for event in spec["events"]:
        if event[0] == "global":
            parts.append(f"MOV dword ptr [{event[1]:#x}],{event[2]:#x}")
        elif event[0] == "store":
            parts.append(f"MOV dword ptr [ESI],{event[1]:#x}")
        elif event[0] == "call" and spec["receiver_off"]:
            parts.append(f"LEA ECX,[ESI+{spec['receiver_off']:#x}]; CALL {event[1]:#010x}")
        elif event[0] == "call":
            parts.append(f"CALL {event[1]:#010x}")
    return "; ".join(parts)


def dtor_todo(dossier):
    """`todo.md`: the entry `accel.py book --target` inserts into TODO.md."""
    spec, name, va = dossier["spec"], dossier["name"], dossier["va"]
    lines = ssewave_wrap(
        f"EV-{dossier['ev']:04d} -- `{name}` (`{va:#010x}`, {dossier['size']} B): a deleting "
        f"destructor of the `{spec['family']}` family. It writes {dtor_effects_text(spec)}, then "
        f"tests bit 0 of the flags word; when the bit is set the object is released through "
        f"`0x000FC5B0` (`PUSH ESI; CALL; ADD ESP,4`), and EAX always echoes the object. "
        f"{len(dossier['insns'])} instructions, `RET 4`, ECX is the object (`kThiscall1`).",
        first="- [x] ", then="  ")
    lines += ssewave_wrap(
        "The stand redirects the release, and the destructor call when there is one, on both "
        "sides with one `CodeSwap` each; two fills over six flag words cover the mask and the "
        "block. No defect found: no `EQUIVALENT?` case.",
        first="  ", then="  ")
    return "\n".join(lines) + "\n"


def dtor_mutate(dossier):
    """`mutate.txt`: three `old=>new` rows, one per way the body could be wrong."""
    spec = dossier["spec"]
    if spec["receiver_off"]:
        rows = [f"self_va + {spec['receiver_off']:#x}u=>self_va"]
    elif spec["vtable"] and not spec["call"]:
        rows = [f"guest::ref<uint32_t>(self_va) = {spec['vtable']:#010x}u=>"
                f"guest::ref<uint32_t>(self_va) = {spec['vtable'] + 4:#010x}u"]
    else:
        rows = [f"guest_thiscall0({spec['call']:#010x}u)(self_va);=>(void)self_va;"]
    if spec["global"]:
        rows += [f"guest::ref<uint32_t>({spec['global'][0]:#010x}u) = {spec['global'][1]:#x}u;"
                 f"=>(void)0;",
                 "(flags & 1u) != 0u=>flags != 0u"]
    else:
        rows += ["(flags & 1u) != 0u=>flags != 0u", "return self_va;=>return 0u;"]
    return "\n".join(rows) + "\n"


def dtor_verify(dossier, texts):
    """Every check the dossier has to pass before it is reported written."""
    spec, name = dossier["spec"], dossier["name"]
    short = name.replace("RCF_", "").replace("_", "")
    body, comparator, probe = texts["body.cpp"], texts["comparator.cpp"], texts["probe.cpp"]
    problems = []
    if dtor_proto(name) not in body:
        problems.append("body.cpp does not carry the declaration the lane states")
    joined = "\n".join("  " + line for line in dtor_body(dossier))
    if joined not in body:
        problems.append("body.cpp does not carry the body lines `dtor_body` wrote, unchanged")
    for line in dtor_body(dossier):
        if len(line) > 96:
            problems.append(f"a body line is {len(line)} columns: `{line[:60]}`")
    if comparator_param(comparator) is None:
        problems.append("the comparator's first parameter is not the bare alias `wire` rewrites")
    if comparator_name(comparator) != f"Compare{short}":
        problems.append(f"the comparator is not named `Compare{short}`")
    if comparator.count("Scratch want(") != 1 or comparator.count("Scratch have(") != 1:
        problems.append("the comparator does not declare exactly one block per side")
    if "reinterpret_cast" in comparator:
        problems.append("the comparator carries an address")
    if "ExpectContract" not in comparator:
        problems.append("the stand states no `ExpectContract`")
    for flag in DTOR_FLAGS:
        if f"0x{flag:08X}u" not in comparator:
            problems.append(f"the case grid is missing `0x{flag:08X}`")
    for fill in DTOR_FILLS:
        if f"0x{fill:08X}u" not in comparator:
            problems.append(f"the fill grid is missing `0x{fill:08X}`")
    if "kMaxPrint" not in comparator:
        problems.append("the comparator prints every mismatch instead of the first few")
    if f"0x{DTOR_FREE:08X}u" not in comparator:
        problems.append(f"the comparator does not redirect {DTOR_FREE:#010x}")
    if spec["call"] and f"0x{spec['call']:08X}u" not in comparator:
        problems.append(f"the comparator does not redirect the destructor {spec['call']:#010x}")
    if spec["receiver_off"] and "g_callee_head_offset" not in comparator:
        problems.append("the comparator does not tell the stub where the object starts")
    if spec["global"]:
        if f"{spec['global'][0]:#010x}u" not in comparator:
            problems.append(f"the comparator does not read the counter {spec['global'][0]:#010x}")
        if "saved_counter" not in comparator:
            problems.append("the comparator does not put the counter word back")
    entry = PROBE_ENTRY.search(probe)
    if entry is None:
        problems.append("the probe is not a `{0xVA, \"name\", ...}` entry")
    elif int(entry.group(1), 16) != dossier["va"]:
        problems.append(f"the probe names {int(entry.group(1), 16):#010x}, not {dossier['va']:#010x}")
    elif entry.group(2) != name:
        problems.append(f"the probe names `{entry.group(2)}`, not `{name}`")
    if f"rc::guest_thiscall1(0x{dossier['va']:08X}u)" not in probe:
        problems.append("the probe does not enter the translation through its own VA")
    if "return" not in probe or "^" not in probe:
        problems.append("the probe answers no folded tag sequence")
    problems.extend(ssewave_code_line_problems("comparator.cpp", comparator))
    problems.extend(ssewave_code_line_problems("probe.cpp", probe))
    return problems



def dtor_write(dossier, work, dry_run):
    """Writes the six files, re-reads them and checks them. (problems, written)."""
    texts = {"body.cpp": dtor_body_text(dossier),
             "comparator.cpp": dtor_comparator(dossier),
             "probe.cpp": dtor_probe(dossier),
             "evidence.md": dtor_evidence(dossier),
             "todo.md": dtor_todo(dossier),
             "mutate.txt": dtor_mutate(dossier)}
    problems = dtor_verify(dossier, texts)
    if problems:
        return problems, False
    if not dry_run:
        work.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            write_bytes(work / name, text.replace("\r\n", "\n").encode("utf-8"))
        back = {name: (work / name).read_bytes().decode("utf-8") for name in texts}
        for name, text in texts.items():
            if back[name] != text.replace("\r\n", "\n"):
                problems.append(f"{name} did not round-trip to disk")
        if problems:
            return problems, False
    return [], True


def dtor_body_text(dossier):
    """`body.cpp` as the dossier file: the definition the scaffold replaces the TODO with."""
    lines = [f"{dtor_proto(dossier['name'])} {{"]
    lines += [f"  {line}" for line in dtor_body(dossier)]
    lines += ["}", ""]
    return "\n".join(lines) + "\n"


def dtor_plan(members, refused, truncated, ev_first, args, pool=0):
    """What the scan found, and what the run is about to do with it."""
    census = {}
    for spec in members:
        census[spec["family"]] = census.get(spec["family"], 0) + 1
    print(f"[dtorwave] table: {pool} body(ies) of {DTOR_SIZES[0]}..{DTOR_SIZES[-1]} bytes scanned")
    for family in DTOR_FAMILIES:
        print(f"[dtorwave] {family:<16} {census.get(family, 0):>4} recognisable body(ies)")
    by_reason = {}
    for _va, reason in refused:
        by_reason[reason] = by_reason.get(reason, 0) + 1
    if by_reason:
        print(f"[dtorwave] {len(refused)} refused body(ies) that looked like a member:")
        for reason, count in sorted(by_reason.items(), key=lambda item: -item[1]):
            print(f"[dtorwave]   {count:>3} x {reason}")
    if truncated:
        print(f"[dtorwave] --limit holds back {truncated} body(ies)")
    if members and not args.dry_run:
        print(f"[dtorwave] EV-{ev_first:04d}..EV-{ev_first + len(members) - 1:04d} would be "
              f"claimed by the selected bodies")
    for spec in members[:6]:
        print(f"[dtorwave]   {spec['va']:#010x} {spec['size']:>3} B  {spec['family']}")
    if len(members) > 6:
        print(f"[dtorwave]   ... and {len(members) - 6} more")


def cmd_dtorwave(args):
    only = {int(item.strip(), 16) for item in (args.only or "").split(",") if item.strip()}
    members, refused, scanned = dtor_scan()
    pool_count = scanned
    known = cycle.translations()
    selected, used = [], {info["name"] for info in known.values()}
    for spec in members:
        va = spec["va"]
        if only and va not in only:
            continue
        if va in known:
            refused.append((va, f"already translated as {known[va]['name']}"))
            continue
        name = args.name or dtor_name(va, args.ns)
        while name in used:
            name += "X"
        used.add(name)
        dossier = {"va": va, "size": spec["size"], "insns": spec["insns"], "spec": spec,
                   "ns": args.ns, "name": name, "ev": 0}
        dossier["proto"] = dtor_proto(name)
        dossier["summary"] = dtor_summary(dossier)
        dossier["body"] = dtor_body(dossier)
        dossier["abi"] = "kThiscall1"
        selected.append({"dossier": dossier, "size": spec["size"]})
    missing = only - {item["dossier"]["va"] for item in selected}
    for va in sorted(missing):
        print(f"[dtorwave] {va:#010x} is not in the scan's selection", file=sys.stderr)
    pool = len(selected)
    truncated = 0
    if args.limit is not None:
        truncated = max(len(selected) - args.limit, 0)
        selected = selected[:args.limit]
    ev_first = args.ev_first
    if args.ev is not None:
        if len(selected) > 1:
            print(f"[dtorwave] `--ev {args.ev:04d}` names one id, but {len(selected)} dossier(s) "
                  f"would each need a heading of their own: use `--ev-first` to allocate a block",
                  file=sys.stderr)
            return 2
        ev_first = args.ev
    existing = ssewave_existing_ids()
    if ev_first is None:
        ev_first = (max(existing) + 1) if existing else 1
    taken = sorted(set(range(ev_first, ev_first + len(selected))) & existing)
    if taken:
        print(f"[dtorwave] EV-{taken[0]:04d} is already in EVIDENCE.md: "
              f"`--ev-first {max(existing) + 1}` is the first free id", file=sys.stderr)
        return 2
    for index, item in enumerate(selected):
        item["dossier"]["ev"] = ev_first + index
        item["dossier"]["summary"] = dtor_summary(item["dossier"])
    dtor_plan([item["dossier"]["spec"] for item in selected], refused, truncated, ev_first, args,
              pool_count)
    if args.dry_run:
        print("[dtorwave] dry run: nothing written")
        return 0
    written, placed = 0, []
    for item in selected:
        dossier = item["dossier"]
        problems, good = dtor_write(dossier, WORK / f"{dossier['va']:08x}", False)
        if not good:
            for problem in problems:
                print(f"[dtorwave] {dossier['va']:#010x}: {problem}", file=sys.stderr)
            continue
        written += 1
        placed.append(item)
    print(f"[dtorwave] wrote {written} dossier(s) into {WORK.relative_to(ROOT)}/<va>/ "
          f"(pool {pool})")
    if written != len(selected):
        print(f"[dtorwave] {len(selected) - written} refused by the self-check: see above",
              file=sys.stderr)
        return 1
    if args.dossier_only:
        print(f"[dtorwave] --dossier-only: EV-{ev_first:04d}.. is not reserved anywhere; "
              f"`accel.py book --target <va>` claims the id")
        return 0
    if args.rehearse:
        return ssewave_rehearse(placed, "dtorwave", dtor_comparator, dtor_probe)
    if not args.apply:
        print("[dtorwave] dry run: nothing scaffolded (add --apply)")
        return 0
    survivors = ssewave_place(placed, book=args.book, label="dtorwave",
                              comparator_fn=dtor_comparator, probe_fn=dtor_probe)
    if survivors is None:
        print("[dtorwave] the batch stopped before a clean stand: read the lines above, then "
              "`cycle.py gate` says whether the tree is clean", file=sys.stderr)
        return 1
    print(f"[dtorwave] {len(survivors)} body(ies) placed and standing. Next: `cycle.py gate`, "
          f"then one commit, then the next batch")
    return 0


# ------------------------------------------------------------------ cdecl5wave
#
# EV-1609 documents this family and hand-wrote its pilot: 91 sites in `.text`, 32 bytes each,
# identical except the four bytes of one call's `rel32`. The body pushes five words --
# `[EBP+0x10]`, the incoming ECX, `[EBP+0x10]` again, `[EBP+0xc]`, `[EBP+8]` -- calls the
# forward target, takes the five back with `ADD ESP,0x14`, and answers with whatever the call
# left in EAX. `RET 0x0c` with the object pushed in ECX is `Abi::kThiscall3`.
#
# Because no byte of the body varies except the target, one body text, one comparator and one
# probe row stand all 91: the generator is a census, a dossier per address, and the pilot's
# text with the target substituted. `dtorwave` is the model for the transaction (dry plan,
# `--apply` through the retrying writers, rollback on a failed build or stand, `--limit`).
CDECL5_HEAD = bytes.fromhex("55 8b ec 8b 45 10 8b 55 0c 50 8b 45 08 51 8b 4d 10 51 52 50 e8")
CDECL5_TAIL = bytes.fromhex("83 c4 14 5d c2 0c 00")
CDECL5_SIZE = 32
CDECL5_CALL_AT = 0x14       # the `e8` of the single call
CDECL5_NEXT_AT = 0x19       # the byte after it: `rel32` is measured from here
CDECL5_CALL_INDEX = 11      # the twelfth instruction of the listing, 0-based
CDECL5_INSTRUCTIONS = 15
CDECL5_HITS = 91            # the census EV-1609 records; anything else is a refusal
CDECL5_PILOT = 0x0001B710
CDECL5_ABI = "kThiscall3"
CDECL5_FAMILY = "cdecl5"
CDECL5_TAGS = (0x5A000001, 0x5A000002, 0x5A000003, 0x5A000004, 0x5A000005, 0x5A000006)
CDECL5_FILES = ("body.cpp", "comparator.cpp", "probe.cpp", "evidence.md", "todo.md",
                "mutate.txt")


def cdecl5_comment(text, indent=""):
    """`text` as comment lines that stay inside 96 columns once `write_body` indents them."""
    lead = indent + "// "
    return textwrap.wrap(" ".join(str(text).split()), width=92, initial_indent=lead,
                         subsequent_indent=lead, break_on_hyphens=False) or [indent + "//"]


def cdecl5_scan():
    """`(specs, error)`: every 32-byte site of the family, read off the image's own bytes.

    The signature is EV-1609's, and the count is asserted instead of trusted: a family whose
    census quietly shrank would let `--limit` stand a crop that is not the family the evidence
    describes, and every document afterwards would quote the wrong size. `target` is computed
    the pilot's way, `VA + 0x19 + rel32`, and cross-checked against Capstone's operand later.
    """
    try:
        image = guest_image()
        text = next((item for item in image.sections if item.get("name") == ".text"), None)
        if text is None:
            return None, "the image has no `.text` section"
        base, size = int(text["va"]), int(text["vsize"])
        offset = image.va_to_off(base)
        blob = bytes(image.data[offset:offset + size])
    except (ValueError, AssertionError) as error:
        return None, f"the image could not be read: {error}"
    specs, at = [], blob.find(CDECL5_HEAD)
    while at >= 0:
        body = blob[at:at + CDECL5_SIZE]
        if len(body) == CDECL5_SIZE and body[len(CDECL5_HEAD) + 4:] == CDECL5_TAIL:
            va = base + at
            rel32 = int.from_bytes(body[len(CDECL5_HEAD):len(CDECL5_HEAD) + 4], "little",
                                   signed=True)
            specs.append({"va": va, "rel32": rel32, "size": CDECL5_SIZE,
                          "target": (va + CDECL5_NEXT_AT + rel32) & 0xFFFFFFFF})
        at = blob.find(CDECL5_HEAD, at + 1)
    if len(specs) != CDECL5_HITS:
        return None, (f"{len(specs)} site(s) of the family in `.text`, EV-1609 records "
                      f"{CDECL5_HITS}: refusing to stand a crop that is not the family")
    targets = {spec["target"] for spec in specs}
    if len(targets) != CDECL5_HITS:
        return None, (f"the {len(specs)} sites name only {len(targets)} distinct targets, so at "
                      f"least two of them would share one `CodeSwap`")
    return specs, None


def cdecl5_decode(va):
    """The instructions of one body, or None when it is not mapped as a function."""
    return dtor_decode(va)


def cdecl5_check(insns, spec):
    """Why the decode is not the pattern, or None. A second opinion on the bytes found.

    Capstone computes the call's target from the same `rel32` the scan did, by a completely
    independent route, so a disagreement means one of the two is wrong and nothing may be
    written. The instruction count and the byte count are the pattern's own numbers.
    """
    if insns is None:
        return "the body is not mapped as a function, so it cannot be scaffolded"
    total = sum(insn.size for insn in insns)
    if total != CDECL5_SIZE:
        return f"the body decodes to {total} bytes, not {CDECL5_SIZE}"
    if len(insns) != CDECL5_INSTRUCTIONS:
        return f"the body decodes to {len(insns)} instructions, not {CDECL5_INSTRUCTIONS}"
    call = insns[CDECL5_CALL_INDEX]
    if call.mnemonic != "call":
        return f"instruction {CDECL5_CALL_INDEX} is `{call.mnemonic}`, not the call"
    if call.address != spec["va"] + CDECL5_CALL_AT:
        return (f"the call sits at {call.address:#010x}, not "
                f"{spec['va'] + CDECL5_CALL_AT:#010x}")
    try:
        operand = int(call.op_str, 16)
    except ValueError:
        return f"the call's operand `{call.op_str}` is not a direct address"
    if operand != spec["target"]:
        return (f"the listing calls {operand:#010x}, `rel32` gives {spec['target']:#010x}")
    return None


def cdecl5_name(va, ns="call"):
    """`RCF_Call_Cdecl5_1B710`: the family and the whole VA, as EV-1609 spells the pilot."""
    return f"RCF_{ssewave_title(ns)}_Cdecl5_{va:X}"


def cdecl5_short(name):
    """`RCF_Call_Cdecl5_1B710` -> `CallCdecl51B710`, the stem of the comparator and `kInfo`."""
    return name.replace("RCF_", "").replace("_", "")


def cdecl5_proto(name):
    """The declaration: two lines, the second aligned under the open parenthesis."""
    head = f"uint32_t __cdecl {name}("
    return (f"{head}uint32_t self_va, uint32_t first, uint32_t second,\n"
            f"{' ' * len(head)}uint32_t third)")


def cdecl5_summary(dossier):
    """The single line `scaffold` puts above the prototype in `<ns>.h`."""
    return (f"`{CDECL5_FAMILY}`: five words to `0x{dossier['spec']['target']:08X}`, the "
            f"callee's answer is the body's.")


def cdecl5_body(dossier):
    """The body lines, identical for every member except the address they call.

    The five pushes are the frame the callee receives; `ADD ESP,0x14` is this side's pop, so
    the callee is `__cdecl` and is entered through its own address with five words. Nothing
    after the call writes EAX, so the answer is the callee's and is passed through unchanged.
    """
    target = dossier["spec"]["target"]
    lines = cdecl5_comment(
        f"The callee is untranslated, so it is entered through its address with the convention "
        f"its own bare `ret` declares (cdecl, the caller pops): `[EBP+0x10]`, ECX, `[EBP+0x10]` "
        f"again, `[EBP+0xc]`, `[EBP+8]` -- five words, the object between the two copies.")
    lines += ["using Cdecl5Fn = uint32_t(__cdecl*)(uint32_t, uint32_t, uint32_t, uint32_t, "
              "uint32_t);",
              f"const uint32_t answer = reinterpret_cast<Cdecl5Fn>(static_cast<uintptr_t>("
              f"0x{target:08X}u))(",
              "    first, second, third, self_va, third);"]
    lines += cdecl5_comment("`ADD ESP,0x14` takes the five words back: this side's pop, not the "
                            "callee's.")
    lines += ["return answer;  // nothing after the call writes EAX"]
    return lines


def cdecl5_body_text(dossier):
    """`body.cpp` as the dossier file: the definition the scaffold replaces the TODO with."""
    lines = [f"{cdecl5_proto(dossier['name'])} {{"]
    lines += [f"  {line}" for line in cdecl5_body(dossier)]
    lines += ["}", ""]
    return "\n".join(lines) + "\n"


def cdecl5_comparator(dossier):
    """`comparator.cpp`: EV-1609's stand, with its own VA, its own target and its own words."""
    va, name, target = dossier["va"], dossier["name"], dossier["spec"]["target"]
    short = cdecl5_short(name)
    lines = [f"// {va:#010x} -- EV-{dossier['ev']:04d} -- `{name}`, {dossier['size']} B, "
             f"`{CDECL5_FAMILY}` forward."]
    lines += cdecl5_comment(
        f"Forwards its whole frame to `{target:#010x}` and returns that callee's answer. The "
        f"five words reach the callee in the order the body pushes them, `([EBP+8], [EBP+0xc], "
        f"[EBP+0x10], ECX, [EBP+0x10])`, so the third stack argument appears twice with the "
        f"object between the two copies. The callee's own body is out of scope -- its "
        f"translation owns the chain past the call -- so its entry is replaced on both sides by "
        f"a recorder of its own convention and the five words are what the stand measures; the "
        f"answer it returns is a tag the body has to pass through unchanged.")
    lines += [f"Totals Compare{short}(Thiscall3Fn original) {{",
              "  Totals totals;",
              "  struct Case {",
              "    const char* label;",
              "    uint32_t first;",
              "    uint32_t second;",
              "    uint32_t third;",
              "    uint32_t answer;",
              "  };",
              "  // The callee's answer is a tag, never an address: it is the only thing the body",
              "  // may pass through, so a translation that invents a constant fails on the first",
              "  // case.",
              "  const Case cases[] = {",
              '      {"distinct slots", 0x11111111u, 0x22222222u, 0x33333333u, 0x5A000001u},',
              '      {"all zero", 0u, 0u, 0u, 0x5A000002u},',
              '      {"extremes", 0xFFFFFFFFu, 0x80000000u, 0x7FFFFFFFu, 0x5A000003u},',
              "      // One slot non-zero per case: a dropped, duplicated or swapped push leaves a",
              "      // word at a value the case rules out, even where the triple would otherwise",
              "      // be symmetric.",
              '      {"first only", 0xA1A1A1A1u, 0u, 0u, 0x5A000004u},',
              '      {"second only", 0u, 0xB2B2B2B2u, 0u, 0x5A000005u},',
              '      {"third only", 0u, 0u, 0xC3C3C3C3u, 0x5A000006u},',
              "      // A zero answer tag: the body's own value has to stay zero, so a translation",
              "      // that keeps EAX from an earlier instruction instead of the callee's fails",
              "      // here and nowhere else.",
              '      {"zero answer", 0x7F7F7F7Fu, 0x01020304u, 0xF0F0F0F0u, 0u},',
              "  };",
              "  // What a side handed the callee, with its own object folded to a tag so that no",
              "  // address is ever compared across sides (AGENTS.md 7.2).",
              "  struct Obs {",
              "    uint32_t answer = 0;",
              "    uint32_t calls = 0;",
              "    uint32_t words = 0;",
              "    uint32_t args[5] = {};",
              "  };",
              "  constexpr uint32_t kObjectTag = 0x5E1F0000u;",
              "  for (const Case& c : cases) {",
              "    Scratch want_block(0x10u);",
              "    Scratch have_block(0x10u);",
              "    for (uint32_t& word : want_block.words) {",
              "      word = 0xA5A5A5A5u;",
              "    }",
              "    for (uint32_t& word : have_block.words) {",
              "      word = 0xA5A5A5A5u;",
              "    }",
              "    ++totals.cases;"]
    lines += cdecl5_comment(
        f"`{target:#010x}` is stood the way EV-1609 stands it: its entry is replaced on both "
        f"sides by a recorder of its own convention (bare `ret`, five words, the caller pops), so "
        f"the stand never enters the guest body.", indent="    ")
    lines += [f"    teb_stand::CodeSwap callee(0x{target:08X}u,",
              "        teb_stand::CalleeEntry(teb_stand::CalleeCdecl5Stub));",
              "    // One installation covers both calls; the probe is reset before each of them,",
              "    // so each observation belongs to one side only.",
              "    const auto observe = [&](uint32_t object, bool translation) {",
              "      teb_stand::g_callee_cdecl5.reset(c.answer);",
              "      Obs obs;",
              "      const uint32_t answer =",
              f"          translation ? call::{name}(object, c.first, c.second, c.third)",
              "                      : original(object, c.first, c.second, c.third);",
              "      obs.answer = answer;",
              "      obs.calls = teb_stand::g_callee_cdecl5.calls;",
              "      obs.words = teb_stand::g_callee_cdecl5.words;",
              "      for (size_t i = 0; i < 5; ++i) {",
              "        const uint32_t word = teb_stand::g_callee_cdecl5.args[i];",
              "        obs.args[i] = word == object ? kObjectTag : word;",
              "      }",
              "      return obs;",
              "    };",
              "    const Obs want = observe(want_block.va, false);",
              "    const Obs have = observe(have_block.va, true);",
              "    // The listing, not the other side:",
              "    // `([EBP+8], [EBP+0xc], [EBP+0x10], ECX, [EBP+0x10])`.",
              "    const uint32_t expected[] = {c.first, c.second, c.third, kObjectTag, c.third};",
              "    char detail[160];",
              "    bool ok = true;",
              '    std::snprintf(detail, sizeof(detail), "%s", c.label);',
              "    if (want.calls != 1u || have.calls != 1u) {",
              '      std::snprintf(detail, sizeof(detail), "%s calls want=%u have=%u", c.label,',
              "                    want.calls, have.calls);",
              "      ok = false;",
              "    }",
              "    if (ok && (want.words != 5u || have.words != 5u)) {",
              '      std::snprintf(detail, sizeof(detail), "%s words want=%u have=%u", c.label,',
              "                    want.words, have.words);",
              "      ok = false;",
              "    }",
              "    for (size_t i = 0; ok && i < 5; ++i) {",
              "      if (want.args[i] != have.args[i]) {",
              '        std::snprintf(detail, sizeof(detail), "%s arg%zu want=%08X have=%08X",',
              "                      c.label, i, want.args[i], have.args[i]);",
              "        ok = false;",
              "      } else if (want.args[i] != expected[i]) {",
              "        // Both ran the same way, but that way is not the one the listing documents.",
              '        std::snprintf(detail, sizeof(detail), "%s arg%zu both=%08X listing=%08X",',
              "                      c.label, i, want.args[i], expected[i]);",
              "        ok = false;",
              "      }",
              "    }",
              "    if (ok && (want.answer != have.answer || want.answer != c.answer)) {",
              '      std::snprintf(detail, sizeof(detail), "%s answer want=%08X have=%08X '
              'callee=%08X",',
              "                    c.label, want.answer, have.answer, c.answer);",
              "      ok = false;",
              "    }",
              "    if (!ok) {",
              "      ++totals.mismatches;",
              "      if (totals.mismatches <= kMaxPrint) {",
              '        PrintMismatch("call_cdecl5", detail, static_cast<long long>(want.answer),',
              "                      static_cast<long long>(have.answer));",
              "      }",
              "    }",
              "  }",
              "  return totals;",
              "}"]
    return "\n".join(lines) + "\n"


def cdecl5_probe(dossier):
    """`probe.cpp`: the row `VerifyPatchLayer` installs, and takes back, around the patch.

    The answer is a folded tag sequence, never an address: the callee's answer, the call count,
    the word count, and the five words the body pushed with its own object folded to a tag. The
    patch layer has to leave every one of them unchanged; anything else and the row fails.
    """
    va, name, target = dossier["va"], dossier["name"], dossier["spec"]["target"]
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             "         // Answer a tag sequence, not an address: the answer tag, the call count,",
             "         // the word count and the five words the body pushed (its own object folded",
             "         // to a tag) are folded into one number, and that number has to be the same",
             "         // before and after the patch layer installs the translation.",
             "         Scratch object(0x10u);",
             "         for (uint32_t& word : object.words) {",
             "           word = 0x5A5A5A5Au;",
             "         }",
             f"         teb_stand::CodeSwap callee(0x{target:08X}u,",
             "             teb_stand::CalleeEntry(teb_stand::CalleeCdecl5Stub));",
             "         teb_stand::g_callee_cdecl5.reset(0x5A5AC5C5u);",
             f"         const uint32_t answer = guest_thiscall3(0x{va:08X}u)(",
             "             object.va, 0x11223344u, 0x55667788u, 0x99AABBCCu);",
             "         uint32_t acc = 0x3A03u + (answer == 0x5A5AC5C5u ? 0x1u : 0xDEAD0001u);",
             "         acc = acc * 131u + (teb_stand::g_callee_cdecl5.calls == 1u ? 0x2u : "
             "0xDEAD0002u);",
             "         acc = acc * 131u + (teb_stand::g_callee_cdecl5.words == 5u ? 0x3u : "
             "0xDEAD0003u);",
             "         for (size_t i = 0; i < 5; ++i) {",
             "           const uint32_t word = teb_stand::g_callee_cdecl5.args[i];",
             "           acc = acc * 131u + (word == object.va ? 0x5E1F0000u : word);",
             "         }",
             "         return acc;",
             "       }},"]
    return "\n".join(lines) + "\n"


def cdecl5_evidence(dossier):
    """`evidence.md`: the `## EV-XXXX` section `book --target` appends to EVIDENCE.md."""
    spec, name, va = dossier["spec"], dossier["name"], dossier["va"]
    target, rel32, insns = spec["target"], spec["rel32"], dossier["insns"]
    lines = [f"## EV-{dossier['ev']:04d} -- `{name}` ({va:#010x}): a `{CDECL5_FAMILY}` forward "
             f"to {target:#010x}", ""]
    lines += [textwrap.fill(
        f"`{va:#010x}` is a member of the family EV-1609 documents, written mechanically by the "
        f"`cdecl5wave` subcommand: {dossier['size']} bytes, {len(insns)} instructions, and the "
        f"only bytes that differ from the pilot `0x0001b710` are the four of the call's `rel32` "
        f"(`{rel32 & 0xFFFFFFFF:#010x}` here). `{va:#010x} + 0x19 + rel32` is `{target:#010x}`, "
        f"which is the address the listing's `CALL` names and the one the translation calls.",
        width=100), ""]
    lines += ["| VA | name | bytes | instructions | ABI from the epilogue | words | target |",
              "|---|---|---|---|---|---|---|",
              f"| `{va:#010x}` | `{name}` | {dossier['size']} | {len(insns)} | "
              f"`{CDECL5_ABI}` | 3 + ECX | `{target:#010x}` |", ""]
    lines += ["### What the bytes show", "", "| address | bytes | instruction |", "|---|---|---|"]
    for insn in insns:
        text = f"{insn.mnemonic} {insn.op_str}".strip().replace("|", "\\|")
        lines.append(f"| `{insn.address:#010x}` | `{insn.bytes.hex(' ')}` | `{text}` |")
    lines += ["", textwrap.fill(
        "The five words, in the order the listing pushes them. The caller pops them, so the "
        "last push is the callee's first argument:", width=100), "",
              "| push | instruction | value | callee argument |", "|---|---|---|---|",
              "| 1 | `push eax` | `[EBP+0x10]` (third) | 5 |",
              "| 2 | `push ecx` | the incoming ECX (the object) | 4 |",
              "| 3 | `push ecx` | `[EBP+0x10]` again (third) | 3 |",
              "| 4 | `push edx` | `[EBP+0xc]` (second) | 2 |",
              "| 5 | `push eax` | `[EBP+8]` (first) | 1 |", ""]
    lines += ["### What the member shares with EV-1609", ""]
    lines += ssewave_wrap(
        "The body is the family's text: five pushes, one `CALL rel32`, `ADD ESP,0x14`, and "
        "`RET 0x0c`. Every byte except the four of `rel32` is shared with the pilot, so the "
        "translation, the comparator and the probe row are the pilot's text with this address "
        "and this target substituted, and nothing else in the member is hand-written. The ABI is "
        "the epilogue's: `RET 0x0c` pops three stack words and ECX arrives live from the caller, "
        "so the translation is `Abi::kThiscall3` and is entered as `__(thiscall)` with the "
        "object first.")
    lines += [""]
    lines += ["### The stand", ""]
    lines += ssewave_wrap(
        "Each side gets its own `0x10`-byte block filled with `0xA5A5A5A5u`, and that block is "
        "the object: it is the address the body pushes as ECX. Seven cases run per side; the "
        "recorder's five words are read back after each call with the side's own object folded "
        "to `0x5E1F0000`, so no address crosses sides (AGENTS.md 7.2).")
    lines += ssewave_wrap(
        f"`{target:#010x}` is replaced on **both** sides by `teb_stand::CalleeCdecl5Stub` "
        f"through one `teb_stand::CodeSwap`, so the stand never enters the guest body and never "
        f"depends on whether the target itself is translated. The recorder answers the case's "
        f"tag, which the body has to return unchanged.")
    lines += ssewave_wrap(
        "The checks are: exactly one call per side, exactly five words per side, the five words "
        "equal across sides, the five words equal to the listing's order "
        "`(first, second, third, object, third)`, and the answer equal on both sides and to the "
        "tag the callee was told to return. The last two are what make the answer's pass-through "
        "a measured fact instead of an assumption.")
    lines += [""]
    lines += ["### Traps", ""]
    for index, text in enumerate(CDECL5_TRAPS, start=1):
        lines += ssewave_wrap(text, first=f"{index}. ", then="   ")
    return "\n".join(lines) + "\n"


CDECL5_TRAPS = (
    "The digest lies about the ABI. `recomp.py digest` and `accel.py brief` label this family "
    "`kStdcall`, and `cycle.stand_templates` derives `uint32_t(__stdcall*)(...)` from it. "
    "`RET 0x0c` alone cannot tell `__stdcall` with three words from `__thiscall` with three "
    "words plus ECX; what decides it is that the body *pushes* ECX without ever writing it, so "
    "the register is live on entry and belongs to the caller's frame. `cdecl5wave` therefore "
    "installs its own `stand_templates` for the duration of a batch and enters the original "
    "through `Thiscall3Fn` -- entering it as `__stdcall` would pop the wrong frame.",
    "`rel32` is measured from the byte after the call. The call's opcode is at `VA+0x14` and the "
    "next instruction starts at `VA+0x19`, so the target is `VA + 0x19 + rel32`; adding `0x14` "
    "redirects an entry one instruction early and the stand then measures the wrong body's five "
    "words. The scan and Capstone compute the same address from the same bytes by two different "
    "routes, and the generator refuses the member when they disagree.",
    "The third stack argument is pushed twice. A body that drops the duplicate still pops "
    "`ADD ESP,0x14`, so its frame unwinds and it still returns the callee's answer -- the answer "
    "never shows it. Only the *word list* catches that two of the five words are the same slot, "
    "which is why the recorder counts five and the comparator checks the count before the values.",
    "`ADD ESP,0x14` is this side's pop, not the callee's. The callee declared (bare `ret`) pops "
    "nothing, so the translation must pop all five itself; a `__stdcall` cast would make the "
    "callee pop them too and corrupt ESP by `0x14`. This is the second reason the ABI matters "
    "and the reason the stand enters the target as `__cdecl` with five words.",
)


def cdecl5_todo(dossier):
    """`todo.md`: the entry `book --target` inserts above the previous newest one."""
    va, name, target = dossier["va"], dossier["name"], dossier["spec"]["target"]
    lines = ssewave_wrap(
        f"EV-{dossier['ev']:04d} -- `{name}` (`{va:#010x}`, {dossier['size']} B): a "
        f"`{CDECL5_FAMILY}` forward to `{target:#010x}`. It pushes `[EBP+0x10]`, ECX, "
        f"`[EBP+0x10]`, `[EBP+0xc]`, `[EBP+8]`, calls the target, pops the five with "
        f"`ADD ESP,0x14` and answers with the callee's EAX. {len(dossier['insns'])} "
        f"instructions, `RET 0xc`, ECX is the object. Generated by `accel.py cdecl5wave`: body, "
        f"comparator and probe are the family's text, and this address is the only thing written "
        f"per member.", first="- [x] ", then="  ")
    lines += ssewave_wrap(
        "The stand redirects the callee on both sides with one `CodeSwap` (bare `ret`, five "
        "words, the caller pops) and compares the call count, the word count, the five words and "
        "the answer tag per side. No defect found: no `EQUIVALENT?` case.",
        first="  ", then="  ")
    return "\n".join(lines) + "\n"


def cdecl5_mutate(dossier):
    """`mutate.txt`: three `old=>new` rows, one per way this forward could be wrong."""
    return "\n".join([
        "first, second, third, self_va, third);=>first, second, third, self_va, first);",
        "return answer;=>return 0u;",
        "return answer;=>return answer + 1u;",
    ]) + "\n"


def cdecl5_verify(dossier, texts):
    """Every check a dossier has to pass before it is reported written."""
    name, va = dossier["name"], dossier["va"]
    target = dossier["spec"]["target"]
    short = cdecl5_short(name)
    body, comparator, probe = texts["body.cpp"], texts["comparator.cpp"], texts["probe.cpp"]
    problems = []
    if cdecl5_proto(name) not in body:
        problems.append("body.cpp does not carry the declaration the lane states")
    joined = "\n".join("  " + line for line in cdecl5_body(dossier))
    if joined not in body:
        problems.append("body.cpp does not carry the body lines `cdecl5_body` wrote, unchanged")
    for line in cdecl5_body(dossier):
        if len(line) + 4 > 96:
            problems.append(f"a body line is {len(line) + 4} columns once indented: "
                            f"`{line[:56]}`")
    if comparator_param(comparator) != "Thiscall3Fn":
        problems.append("the comparator's first parameter is not the bare alias `Thiscall3Fn`")
    if comparator_name(comparator) != f"Compare{short}":
        problems.append(f"the comparator is not named `Compare{short}`")
    if "reinterpret_cast" in comparator:
        problems.append("the comparator carries an address")
    if f"Compare{short}(Thiscall3Fn original)" not in comparator:
        problems.append("the comparator does not take the original as `Thiscall3Fn`")
    if f"call::{name}(" not in comparator:
        problems.append(f"the comparator never calls the translation `call::{name}`")
    if "CalleeCdecl5Stub" not in comparator or "g_callee_cdecl5" not in comparator:
        problems.append("the comparator does not redirect the callee through the cdecl5 recorder")
    if f"0x{target:08X}u" not in comparator:
        problems.append(f"the comparator does not redirect the target {target:#010x}")
    if comparator.count("Scratch want_block(") != 1 or comparator.count("Scratch have_block(") != 1:
        problems.append("the comparator does not declare exactly one block per side")
    for tag in CDECL5_TAGS:
        if f"0x{tag:08X}u" not in comparator:
            problems.append(f"the case grid is missing `0x{tag:08X}`")
    if "kMaxPrint" not in comparator:
        problems.append("the comparator prints every mismatch instead of the first few")
    entry = PROBE_ENTRY.search(probe)
    if entry is None:
        problems.append("the probe is not a `{0xVA, \"name\", ...}` entry")
    elif int(entry.group(1), 16) != va:
        problems.append(f"the probe names {int(entry.group(1), 16):#010x}, not {va:#010x}")
    elif entry.group(2) != name:
        problems.append(f"the probe names `{entry.group(2)}`, not `{name}`")
    if f"guest_thiscall3(0x{va:08X}u)" not in probe:
        problems.append("the probe does not enter the translation through its own VA")
    if f"0x{target:08X}u" not in probe:
        problems.append(f"the probe does not redirect the target {target:#010x}")
    if "0xDEAD0003u" not in probe or "* 131u" not in probe:
        problems.append("the probe answers no folded tag sequence")
    problems.extend(ssewave_code_line_problems("comparator.cpp", comparator))
    problems.extend(ssewave_code_line_problems("probe.cpp", probe))
    for key, width in (("comparator.cpp", 96), ("probe.cpp", 96), ("evidence.md", 100),
                       ("todo.md", 100)):
        for number, line in enumerate(texts[key].splitlines(), 1):
            if len(line) > width:
                problems.append(f"{key}:{number} is {len(line)} columns (limit {width})")
    for key, first in (("evidence.md", "## EV-"), ("todo.md", "- [x] EV-")):
        head = texts[key].splitlines()[0] if texts[key].splitlines() else ""
        if not head.startswith(first):
            problems.append(f"{key}: the first line must start with `{first}`")
        elif f"EV-{dossier['ev']:04d}" not in head:
            problems.append(f"{key}: the first line does not name EV-{dossier['ev']:04d}")
        if f"{va:#010x}" not in texts[key]:
            problems.append(f"{key}: the member's own VA is not named")
    return problems


def cdecl5_write(dossier, work, dry_run):
    """Writes the six dossier files, re-reads them and checks them. (problems, written)."""
    texts = {"body.cpp": cdecl5_body_text(dossier),
             "comparator.cpp": cdecl5_comparator(dossier),
             "probe.cpp": cdecl5_probe(dossier),
             "evidence.md": cdecl5_evidence(dossier),
             "todo.md": cdecl5_todo(dossier),
             "mutate.txt": cdecl5_mutate(dossier)}
    problems = cdecl5_verify(dossier, texts)
    if problems:
        return problems, False
    if not dry_run:
        work.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            write_bytes(work / name, text.replace("\r\n", "\n").encode("utf-8"))
        back = {name: (work / name).read_bytes().decode("utf-8") for name in texts}
        for name, text in texts.items():
            if back[name] != text.replace("\r\n", "\n"):
                problems.append(f"{name} did not round-trip to disk")
        if problems:
            return problems, False
    return [], True


def cdecl5_plan(members, refused, truncated, ev_first, args, scanned):
    """What the census found and what this run is about to do with it."""
    print(f"[cdecl5wave] census: {scanned} site(s) of {CDECL5_SIZE} bytes in `.text` "
          f"(EV-1609 records {CDECL5_HITS})")
    print(f"[cdecl5wave] pilot {CDECL5_PILOT:#010x} is translated already and is skipped")
    by_reason = {}
    for _va, reason in refused:
        by_reason[reason] = by_reason.get(reason, 0) + 1
    if by_reason:
        print(f"[cdecl5wave] {len(refused)} site(s) not selected:")
        for reason, count in sorted(by_reason.items(), key=lambda item: -item[1]):
            print(f"[cdecl5wave]   {count:>3} x {reason}")
    if truncated:
        print(f"[cdecl5wave] --limit holds back {truncated} body(ies)")
    if members:
        print(f"[cdecl5wave] EV-{ev_first:04d}..EV-{ev_first + len(members) - 1:04d} would be "
              f"claimed by the selected bodies")
        targets = [item["dossier"]["spec"]["target"] for item in members]
        print(f"[cdecl5wave] {len(set(targets))} distinct target(s), "
              f"{min(targets):#010x}..{max(targets):#010x}")
    for item in members[:6]:
        dossier = item["dossier"]
        print(f"[cdecl5wave]   {dossier['va']:#010x} {dossier['size']:>3} B  "
              f"-> {dossier['spec']['target']:#010x}  {dossier['name']}")
    if len(members) > 6:
        print(f"[cdecl5wave]   ... and {len(members) - 6} more")


# Captured before any shim touches the module: `cdecl5_templates` is what the shim installs in
# its place, so it has to reach the original through a saved reference, not the attribute.
_CDECL5_BASE_TEMPLATES = cycle.stand_templates


def cdecl5_templates(info):
    """`cycle.stand_templates` with the three rows this family has to correct.

    `digest` labels the family `kStdcall`, so the derived member type is
    `uint32_t(__stdcall*)(...)` and the derived entry is `reinterpret_cast<pointer>(...)`; the
    epilogue plus the pushed ECX say `__thiscall` with three stack words. `stand_totals_name`
    also doubles the underscore for a three-part name (`call__cdecl5_1b710_totals`), so the
    totals symbol is restated rather than derived.
    """
    tpl = _CDECL5_BASE_TEMPLATES(info)
    if tpl is None:
        return None
    short = cdecl5_short(info["name"])
    tpl["comparator_name"] = f"Compare{short}"
    tpl["totals"] = f"call_cdecl5_{info['va']:x}_totals"
    tpl["totals_row"] = (f"  const Totals {tpl['totals']} = Compare{short}("
                         f"guest_thiscall3({info['va']:#010x}u));")
    return tpl


class cdecl5_stand_shim:
    """Installs `cdecl5_templates` for the duration of a batch, then puts the original back.

    `ssewave_place` and `ssewave_rehearse` call `cycle.stand_templates` themselves, and the
    correction has to reach `wire_text` -- the totals row it derives from the templates is the
    one thing this lane cannot work around from a dossier. Monkeypatching the imported module
    function for the length of the batch is the smallest seam: the batch owns the process, and
    `finally` restores the tree's own behaviour even when the run is interrupted.
    """

    def __enter__(self):
        self.saved = cycle.stand_templates
        cycle.stand_templates = cdecl5_templates
        return self

    def __exit__(self, *_exc):
        cycle.stand_templates = self.saved
        return False


def cmd_cdecl5wave(args):
    only = {int(item.strip(), 16) for item in (args.only or "").split(",") if item.strip()}
    specs, error = cdecl5_scan()
    if specs is None:
        print(f"[cdecl5wave] {error}", file=sys.stderr)
        return 2
    known = cycle.translations()
    selected, refused, used = [], [], {info["name"] for info in known.values()}
    for spec in specs:
        va = spec["va"]
        if only and va not in only:
            continue
        if va in known:
            refused.append((va, f"already translated as {known[va]['name']}"))
            continue
        insns = cdecl5_decode(va)
        problem = cdecl5_check(insns, spec)
        if problem:
            refused.append((va, problem))
            continue
        name = args.name or cdecl5_name(va, args.ns)
        while name in used:
            name += "X"
        used.add(name)
        dossier = {"va": va, "size": spec["size"], "insns": insns, "spec": spec,
                   "ns": args.ns, "name": name, "ev": 0}
        dossier["proto"] = cdecl5_proto(name)
        dossier["summary"] = cdecl5_summary(dossier)
        dossier["body"] = cdecl5_body(dossier)
        dossier["abi"] = CDECL5_ABI
        selected.append({"dossier": dossier, "size": spec["size"]})
    missing = only - {item["dossier"]["va"] for item in selected}
    for va in sorted(missing):
        print(f"[cdecl5wave] {va:#010x} is not in the census' selection", file=sys.stderr)
    pool = len(selected)
    truncated = 0
    if args.limit is not None:
        truncated = max(len(selected) - args.limit, 0)
        selected = selected[:args.limit]
    if not selected:
        print("[cdecl5wave] nothing left to place: the family is standing")
        return 0
    ev_first = args.ev_first
    if args.ev is not None:
        if len(selected) > 1:
            print(f"[cdecl5wave] `--ev {args.ev:04d}` names one id, but {len(selected)} "
                  f"dossier(s) would each need a heading of their own: use `--ev-first`",
                  file=sys.stderr)
            return 2
        ev_first = args.ev
    existing = ssewave_existing_ids()
    if ev_first is None:
        ev_first = (max(existing) + 1) if existing else 1
    taken = sorted(set(range(ev_first, ev_first + len(selected))) & existing)
    if taken:
        print(f"[cdecl5wave] EV-{taken[0]:04d} is already in EVIDENCE.md: "
              f"`--ev-first {max(existing) + 1}` is the first free id", file=sys.stderr)
        return 2
    for index, item in enumerate(selected):
        item["dossier"]["ev"] = ev_first + index
        item["dossier"]["summary"] = cdecl5_summary(item["dossier"])
    cdecl5_plan(selected, refused, truncated, ev_first, args, len(specs))
    if args.dry_run:
        print("[cdecl5wave] dry run: nothing written")
        return 0
    written, placed = 0, []
    for item in selected:
        dossier = item["dossier"]
        problems, good = cdecl5_write(dossier, WORK / f"{dossier['va']:08x}", False)
        if not good:
            for problem in problems:
                print(f"[cdecl5wave] {dossier['va']:#010x}: {problem}", file=sys.stderr)
            continue
        written += 1
        placed.append(item)
    print(f"[cdecl5wave] wrote {written} dossier(s) into {WORK.relative_to(ROOT)}/<va>/ "
          f"(pool {pool})")
    if written != len(selected):
        print(f"[cdecl5wave] {len(selected) - written} refused by the self-check: see above",
              file=sys.stderr)
        return 1
    if args.dossier_only:
        print(f"[cdecl5wave] --dossier-only: EV-{ev_first:04d}.. is not reserved anywhere; "
              f"`accel.py book --target <va>` claims the id")
        return 0
    with cdecl5_stand_shim():
        if args.rehearse:
            return ssewave_rehearse(placed, "cdecl5wave", cdecl5_comparator, cdecl5_probe)
        if not args.apply:
            print("[cdecl5wave] dry run: nothing scaffolded (add --apply)")
            return 0
        survivors = ssewave_place(placed, book=args.book, label="cdecl5wave",
                                  comparator_fn=cdecl5_comparator, probe_fn=cdecl5_probe)
    if survivors is None:
        print("[cdecl5wave] the batch stopped before a clean stand: read the lines above, then "
              "`cycle.py gate` says whether the tree is clean", file=sys.stderr)
        return 1
    print(f"[cdecl5wave] {len(survivors)} body(ies) placed and standing. Next: `cycle.py gate`, "
          f"then one commit, then the next batch")
    return 0


# ---------------------------------------------------------------------------------------------
# wavef / wavea -- the two operand-parameterised families the scout report left behind.
#
# A family is one instruction sequence whose only parameter is an immediate: the `C7 <modrm>
# <imm32>` store that seeds a freshly allocated block with its class's vtable. The body of a
# member is the family's text with *its* immediate substituted, the comparator feeds the member
# its own value, and the probe row enters the same body before and after the patch layer.
# Nothing in a member is hand-written, and the lane refuses a crop whose shape, hit count,
# parameter table or per-byte agreement with the pilot is not the family's.
# ---------------------------------------------------------------------------------------------

WAVE_FAMILIES = {
    "f": {
        "pilot": 0x002B3810,
        "size": 94,
        "hits": 70,
        "immediate_at": 0x26,
        "calls": ((10, 0x000FC570), (18, 0x001B4520)),
        "ns": "obj",
        "stem": "RCF_Obj_EnsureCache68",
        "abi": "kThiscall1",
        "field": 0x68,
        "block": 0xC,
        "label": "cache68",
    },
    "a": {
        "pilot": 0x002B5C60,
        "size": 90,
        "hits": 95,
        "immediate_at": 0x1A,
        "calls": ((8, 0x000FC570), (26, 0x002B4810), (30, 0x00269120)),
        "ns": "list",
        "stem": "RCF_List_InsertPayload",
        "abi": "kThiscall1",
        "field": 0x14,
        "block": 0x4,
        "label": "push-payload",
    },
}

WAVE_TRAPS = {
    "f": (
        "The insert path writes the vtable *before* the constructor runs and the cache *after* "
        "it returns. Both stores are `[ESI]` and `[EDI+0x68]` in the listing, and the "
        "constructor takes `block+4`, so `block` and `block+4` carry two different words; a "
        "translation that stores the vtable at `block+4` or caches before the call passes every "
        "answer check and fails the stand's word checks.",
        "The cached path answers `[EBP+8]`, not the cached block. EAX is loaded from `[EBP+8]` "
        "after `[EAX]` is written, so `*out` receives the block and the body's answer is the "
        "`out` pointer itself -- the same value the insert path answers as the block, which is "
        "why the stand compares the answer against the side's own `out` VA and not against the "
        "block.",
        "The allocator's failure path is unreachable in the stand. `RCF_Crt_Alloc` answers 0 "
        "only when the guest heap refuses, so the `[self+0x68]=0`, `*out=0`, answer-0 arm is "
        "translated from the listing and left unmeasured; the comparator cannot force it.",
    ),
    "a": (
        "`MOV [ECX],EBX` at the end dereferences the *old* next pointer, so the fixture has to "
        "supply a real block there. A null `[sentinel+4]` faulted on the very first fixture "
        "written for this family, and the fault kills the whole stand instead of printing a "
        "mismatch line.",
        "There is no null branch around the list work: the allocation's two arms converge at "
        "`0x2b5c82` and both run the node, the count bump and the three links. The payload may "
        "be 0 and the node still links.",
        "The count is bumped through `RCF_List_IncSize`, whose guard refuses `n > room` by "
        "raising through the guest exception runtime. The fixture stays one below the ceiling "
        "(`0x3FFFFFFE`) so the stand measures the write-back and never enters that runtime, "
        "which the diff harness cannot catch without a `CodeSwap`.",
        "`RCF_List_IncSize` (0x00269120) is the second of the two targets `README.md` still "
        "calls deferred. It is translated and patchable in this tree (its probe row and totals "
        "row exist), so the stand enters it through its own bytes on the original side and "
        "through `list::RCF_List_IncSize` on the translation side -- the family is where that "
        "target is exercised end to end.",
    ),
}


def wave_family(key):
    """The family's constants, or a stop when the key is not one of the two."""
    family = WAVE_FAMILIES.get(key)
    if family is None:
        raise SystemExit(f"accel.py: `{key}` is not a family ({', '.join(WAVE_FAMILIES)})")
    return family


def wave_decode(va):
    """The instructions of one body, or None when it is not mapped as a function."""
    return dtor_decode(va)


def wave_fold(op_str):
    """One operand with every number folded to `#`, hex or decimal.

    Capstone prints `0x1f` but `5`, so folding only the `0x` form kept the shift count in the key:
    the 17 bodies of the `(end - begin) / element size` idiom split into four families by nothing
    but `sar edx, 5` versus `sar edx, 4`. A displacement is a number too (`[ecx + 4]` versus
    `[ecx + 8]`), and every member row resolves it from that member's own encoding, so folding it
    is safe: the comparator still compares each member against its own bytes.
    """
    folded = re.sub(r"0x[0-9a-f]+", "#", op_str)
    return re.sub(r"(?<![0-9A-Za-z_$])\d+(?![0-9A-Za-z_])", "#", folded)


def wave_shape(insns):
    """The body's shape with every number folded and every branch target as an index.

    A family is "one sequence, one operand", so the operand is exactly what is folded out. A
    branch is compared by *where* it lands, not by the displacement it encodes: two members whose
    immediates differ by a byte could otherwise pass with the branch pointing elsewhere. A call
    leaves the body, so it keeps its absolute target instead of an index -- a member that calls
    something else is not the family.
    """
    index_of = {insn.address: index for index, insn in enumerate(insns)}
    shape = []
    for insn in insns:
        target = None
        if insn.mnemonic == "call":
            try:
                target = int(insn.op_str, 16)
            except ValueError:
                target = None
        elif insn.mnemonic.startswith("j"):
            try:
                target = index_of.get(int(insn.op_str, 16))
            except ValueError:
                target = None
            if target is None:
                return None
        folded = wave_fold(insn.op_str)
        shape.append((insn.mnemonic, folded, target))
    return tuple(shape)


def wave_calls(insns):
    """Every `call` as `(instruction index, absolute target)`."""
    out = []
    for index, insn in enumerate(insns):
        if insn.mnemonic != "call":
            continue
        try:
            out.append((index, int(insn.op_str, 16)))
        except ValueError:
            out.append((index, None))
    return tuple(out)


def wave_body_bytes(va, size):
    """The body's own bytes, straight out of the mapped image."""
    image = guest_image()
    offset = image.va_to_off(va)
    data = bytes(image.data[offset:offset + size])
    if len(data) != size:
        raise ValueError(f"{va:#010x} is {len(data)} byte(s) from the end of the image")
    return data


def wave_relative_bytes(insns):
    """Byte offsets, inside the body, of the operands that are relative to the body's address.

    Every member of a family sits at a different VA, so a `CALL rel32` and a `Jcc rel8` encode a
    different displacement in every member even when they name the same target: those bytes may
    differ and no others may. Everything else -- a `push 0x0`, a field displacement, an `ADD
    ESP,0x8` -- is the family's shared text and is compared byte for byte.
    """
    out = set()
    for insn in insns:
        if insn.mnemonic not in ("call", "jmp") and not insn.mnemonic.startswith("j"):
            continue
        try:
            int(insn.op_str, 16)
        except ValueError:
            continue  # an indirect call's operand is not a displacement
        start = insn.address + (2 if insn.size == 6 else 1)
        out.update(range(start - insns[0].address, insn.address + insn.size
                         - insns[0].address))
    return out


def wave_scan(key):
    """`(specs, error)`: every member of the family, with its own immediate.

    The prefilter is the CSV's `size_bytes` and the recogniser is the decoded shape -- the route
    `cdecl5_scan` takes. Three facts are asserted instead of trusted: the hit count (a family
    whose census quietly shrank would let `--limit` stand a crop the evidence misdescribes), one
    distinct immediate per member, and that every member's bytes agree with the pilot's outside
    the immediate's four and the displacements of the calls and branches. The last one is the
    family claim itself: "only the immediate varies" is a statement about bytes, so it is
    measured byte for byte rather than inferred from a folded shape, which cannot see a
    re-encoded constant.
    """
    family = wave_family(key)
    pilot = wave_decode(family["pilot"])
    if pilot is None:
        return None, f"the pilot {family['pilot']:#010x} is not mapped as a function"
    total = sum(insn.size for insn in pilot)
    if total != family["size"]:
        return None, (f"the pilot decodes to {total} bytes, not {family['size']}: the family "
                      f"table and the image disagree")
    wanted = wave_shape(pilot)
    if wanted is None:
        return None, "the pilot's branches do not land inside the pilot"
    if wave_calls(pilot) != family["calls"]:
        return None, (f"the pilot calls {wave_calls(pilot)}, the family records "
                      f"{family['calls']}")
    at = family["immediate_at"]
    may_differ = set(range(at, at + 4)) | wave_relative_bytes(pilot)
    try:
        pilot_raw = wave_body_bytes(family["pilot"], family["size"])
    except (ValueError, AssertionError) as error:
        return None, f"the pilot is not in the image: {error}"
    specs, refused, others = [], [], 0
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        try:
            va, size = int(row["addr"], 0), int(row["size_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
        if size != family["size"]:
            continue
        insns = wave_decode(va)
        if not insns or wave_shape(insns) != wanted or wave_calls(insns) != family["calls"]:
            others += 1
            continue
        try:
            raw = wave_body_bytes(va, size)
        except (ValueError, AssertionError) as error:
            others += 1
            continue
        differing = [index for index in range(size) if raw[index] != pilot_raw[index]]
        outside = [index for index in differing if index not in may_differ]
        if outside:
            refused.append((va, f"differs from the pilot outside the immediate at "
                                 f"{', '.join(f'+0x{index:02x}' for index in outside[:6])}"))
            continue
        specs.append({"va": va, "size": size, "raw": raw,
                      "immediate": int.from_bytes(raw[at:at + 4], "little"),
                      "differing": differing})
    specs.sort(key=lambda item: item["va"])
    if refused:
        detail = "; ".join(f"{va:#010x} {why}" for va, why in refused[:4])
        return None, (f"{len(refused)} body(ies) of the right shape are not the pilot's bytes: "
                      f"{detail}")
    if len(specs) != family["hits"]:
        return None, (f"{len(specs)} site(s) of the family in the image, the report records "
                      f"{family['hits']}: refusing a crop that is not the family")
    if len({item["immediate"] for item in specs}) != len(specs):
        return None, (f"the {len(specs)} members share fewer immediates than there are bodies, "
                      f"so the parameter table is not one value per member")
    return specs, None


def wave_check(key, insns, spec):
    """Why the decode is not the family member, or None. A second opinion on the bytes found.

    Capstone re-reads the immediate from the same four bytes the scan cut out, and it is the only
    reader that knows where an instruction starts. The epilogue and the prologue are checked here
    because they are what the ABI and the `ECX` object are taken from: `RET 4` pops one stack
    word and a `mov <reg>, ecx` before the first write says the register was live on entry.
    """
    family = wave_family(key)
    if insns is None:
        return "the body is not mapped as a function, so it cannot be scaffolded"
    total = sum(insn.size for insn in insns)
    if total != family["size"]:
        return f"the body decodes to {total} bytes, not {family['size']}"
    if wave_calls(insns) != family["calls"]:
        return (f"the body calls {wave_calls(insns)}, not the family's {family['calls']}")
    want = spec["va"] + family["immediate_at"]
    store = next((insn for insn in insns
                  if insn.address <= want < insn.address + insn.size), None)
    if store is None or store.mnemonic != "mov":
        return f"the immediate at {want:#010x} is not inside a `mov`"
    operands = re.findall(r"0x([0-9a-f]+)", store.op_str)
    if not operands:
        return f"the store's operand `{store.op_str}` carries no immediate"
    read = int(operands[-1], 16)
    if read != spec["immediate"]:
        return (f"Capstone reads {read:#010x} where the bytes give "
                f"{spec['immediate']:#010x}")
    last = insns[-1]
    if last.mnemonic != "ret":
        return f"the body ends with `{last.mnemonic} {last.op_str}`, not `ret 4`"
    try:
        popped = int(last.op_str, 0)
    except ValueError:
        return f"the body ends with `ret {last.op_str}`, so the caller pops"
    if popped != 4 or last.size != 3:
        return (f"the body ends with a {last.size}-byte `ret {popped}`, not the 3-byte "
                f"`ret 4` that makes this family `kThiscall1`")
    capture = next((insn for insn in insns
                    if insn.mnemonic == "mov" and insn.op_str.endswith(", ecx")), None)
    if capture is None or "[" in capture.op_str:
        return "no `mov <reg>, ecx`: the body does not take its object in ECX"
    return None


def wave_name(key, va, ns):
    """`RCF_Obj_EnsureCache68_2B3810`: the namespace, the family and the whole VA."""
    return f"{wave_family(key)['stem']}_{va:X}"


def wave_short(name):
    """`RCF_Obj_EnsureCache68_2B3810` -> `ObjEnsureCache682B3810`, the comparator's stem."""
    return name.replace("RCF_", "").replace("_", "")


def wave_proto(name):
    """The declaration: `self`` is ECX, `out`` is `[EBP+8]`."""
    return f"uint32_t __fastcall {name}(uint32_t self_va, uint32_t out_va)"


def wave_summary(dossier):
    """The one line `scaffold` puts above the prototype in `<ns>.h`."""
    immediate = dossier["spec"]["immediate"]
    if dossier["family"] == "f":
        return (f"`cache68`: lazily allocates the 0xC block behind `[self+0x68]`, seeds its "
                f"vtable `{immediate:#010x}` and runs the 0x001B4520 constructor on `block+4`.")
    return (f"`push-payload`: allocates the 4-byte payload seeded with the vtable "
            f"`{immediate:#010x}`, links a 0xC node ahead of the sentinel and bumps the count.")


def wave_comment(text, indent=""):
    """`text` as comment lines that stay inside 96 columns once `write_body` indents them."""
    lead = indent + "// "
    return textwrap.wrap(" ".join(str(text).split()), width=92, initial_indent=lead,
                         subsequent_indent=lead, break_on_hyphens=False) or [indent + "//"]


def wave_body(dossier):
    """The body, identical for every member of a family except the immediate and the VA."""
    immediate = dossier["spec"]["immediate"]
    if dossier["family"] == "f":
        lines = wave_comment(
            "The cache at `[self+0x68]` is lazy: empty means allocate the 0xC block, seed its "
            "first word with the class vtable, run the 0x001B4520 constructor on `block+4` and "
            "cache it; occupied means the block is copied through `*out` and nothing else is "
            "touched. The vtable is stored before the call and the cache after it.")
        lines += [f"const uint32_t cached = guest::ref<uint32_t>(self_va + 0x68u);",
                  "if (cached != 0u) {",
                  "  guest::ref<uint32_t>(out_va) = cached;",
                  "  return out_va;  // the answer is `[EBP+8]`, not the block",
                  "}",
                  "const uint32_t node = crt::RCF_Crt_Alloc(0xCu, 0u);",
                  "if (node == 0u) {",
                  "  guest::ref<uint32_t>(self_va + 0x68u) = 0u;",
                  "  guest::ref<uint32_t>(out_va) = 0u;",
                  "  return 0u;",
                  "}",
                  f"guest::ref<uint32_t>(node) = 0x{immediate:08X}u;",
                  "obj::RCF_Obj_SetVtable3F0B6C(node + 4u, self_va);",
                  "guest::ref<uint32_t>(self_va + 0x68u) = node;",
                  "guest::ref<uint32_t>(out_va) = node;",
                  "return node;"]
        return lines
    lines = wave_comment(
        "The 4-byte payload is seeded with the class vtable and handed back through `*out`, then "
        "a 0xC node is linked ahead of the sentinel at `[self+0x14]`, the count at `[self+0x18]` "
        "is bumped and the answer is the new count. The allocation has no null branch that skips "
        "the list work: both of its arms converge on it.")
    lines += ["uint32_t slot = out_va;",
              "const uint32_t payload = crt::RCF_Crt_Alloc(0x4u, 0u);",
              "if (payload != 0u) {",
              f"  guest::ref<uint32_t>(payload) = 0x{immediate:08X}u;",
              "}",
              "guest::ref<uint32_t>(out_va) = payload;",
              "const uint32_t sentinel = guest::ref<uint32_t>(self_va + 0x14u);",
              "const uint32_t list_va = self_va + 0x10u;",
              "const uint32_t old_next = guest::ref<uint32_t>(sentinel + 0x4u);",
              "slot = payload;  // the node reads the value the payload word holds",
              "const uint32_t node = node::RCF_Node_NewPayloadNode(",
              "    list_va, sentinel, old_next,",
              "    static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&slot)));",
              "const uint32_t grown = list::RCF_List_IncSize(list_va, 1u);",
              "guest::ref<uint32_t>(sentinel + 0x4u) = node;",
              "guest::ref<uint32_t>(guest::ref<uint32_t>(node + 0x4u)) = node;",
              "return grown;"]
    return lines


def wave_body_text(dossier):
    """`body.cpp` as the dossier file: the definition the scaffold replaces the TODO with."""
    lines = [f"{wave_proto(dossier['name'])} {{"]
    lines += [f"  {line}" for line in wave_body(dossier)]
    lines += ["}", ""]
    return "\n".join(lines) + "\n"


def wave_comparator(dossier):
    """`comparator.cpp`: the member's own fixture, with the member's own immediate."""
    va, name = dossier["va"], dossier["name"]
    immediate = dossier["spec"]["immediate"]
    short = wave_short(name)
    call = f"{dossier['ns']}::{name}"
    if dossier["family"] == "f":
        return wave_comparator_f(dossier, va, name, short, call, immediate)
    return wave_comparator_a(dossier, va, name, short, call, immediate)


def wave_comparator_f(dossier, va, name, short, call, immediate):
    lines = [f"// {va:#010x} -- EV-{dossier['ev']:04d} -- `{name}`, {dossier['size']} B, "
             f"family `cache68`.",
             "//",
             "// The lazy cache at `[self+0x68]`: empty allocates a 0xC block, seeds its first word",
             f"// with the vtable `{immediate:#010x}`, runs `0x001B4520` on `block+4` and caches it;",
             "// occupied copies the block through `*out` and answers the `out` pointer. Each side",
             "// gets its own 0x70-byte object with the cache slot and its neighbour controlled, and",
             "// the block the body allocates is freed with the allocator that produced it.",
             f"Totals Compare{short}(Thiscall1Fn original) {{",
             "  Totals totals;",
             "  EnsureGuestHeap();",
             "  GuestTebScope teb_scope;",
             "  struct Case {",
             "    const char* label;",
             "    uint32_t cache;  // 0 is empty; anything else is the block already cached",
             "  };",
             "  const Case cases[] = {",
             '      {"insert", 0x00000000u},',
             '      {"cached", 0x5E1F0001u},',
             '      {"cached-high", 0xFFFFFFFFu},',
             "  };",
             "  for (const Case& c : cases) {",
             "    ++totals.cases;",
             "    Scratch want(0x70u);",
             "    Scratch have(0x70u);",
             "    for (uint32_t& word : want.words) {",
             "      word = 0xA5A5A5A5u;",
             "    }",
             "    for (uint32_t& word : have.words) {",
             "      word = 0xA5A5A5A5u;",
             "    }",
             "    // The slot itself is the case; its neighbour stays a tag, so a store that",
             "    // misses `0x68` by one word is visible in both directions.",
             "    want.at(0x68u) = c.cache;",
             "    have.at(0x68u) = c.cache;",
             "    Scratch want_out(0x04u);",
             "    Scratch have_out(0x04u);",
             "    want_out.word(0) = 0x5A5A5A5Au;",
             "    have_out.word(0) = 0x5A5A5A5Au;",
             "    const uint32_t want_answer = original(want.va, want_out.va);",
             f"    const uint32_t have_answer = {call}(have.va, have_out.va);",
             "    const uint32_t want_block = want.at(0x68u);",
             "    const uint32_t have_block = have.at(0x68u);",
             "    const bool insert = c.cache == 0u;",
             "    if (insert) {",
             '      ExpectContract(totals, "allocated", c.label,',
             "                     want_block != 0u && have_block != 0u);",
             '      ExpectContract(totals, "answered block", c.label,',
             "                     want_block != 0u && want_answer == want_block &&",
             "                         have_answer == have_block);",
             '      ExpectContract(totals, "answer is not out", c.label,',
             "                     want_block != 0u && have_block != 0u &&",
             "                         have_answer != have_out.va);",
             '      ExpectContract(totals, "out is the block", c.label,',
             "                     want_block != 0u && want_out.word(0) == want_block &&",
             "                         have_out.word(0) == have_block);",
             '      ExpectContract(totals, "vtable word", c.label,',
             f"                     want_block != 0u &&"
             f" guest::ref<uint32_t>(want_block) == 0x{immediate:08X}u &&",
             f"                         guest::ref<uint32_t>(have_block) == 0x{immediate:08X}u);",
             '      ExpectContract(totals, "vtable object", c.label,',
             "                     want_block != 0u && have_block != 0u &&",
             "                         guest::ref<uint32_t>(want_block + 4u) == 0x003F0B6Cu &&",
             "                         guest::ref<uint32_t>(have_block + 4u) == 0x003F0B6Cu);",
             '      ExpectContract(totals, "vtable value", c.label,',
             "                     want_block != 0u &&",
             "                         guest::ref<uint32_t>(want_block + 8u) == want.va &&",
             "                         guest::ref<uint32_t>(have_block + 8u) == have.va);",
             "    } else {",
             '      ExpectContract(totals, "cache kept", c.label,',
             "                     want_block == c.cache && have_block == c.cache);",
             '      ExpectContract(totals, "answered out", c.label,',
             "                     want_answer == want_out.va && have_answer == have_out.va);",
             '      ExpectContract(totals, "out is the cache", c.label,',
             "                     want_out.word(0) == c.cache &&",
             "                         have_out.word(0) == c.cache);",
             "    }",
             '    ExpectContract(totals, "neighbour word", c.label,',
             "                   want.at(0x6Cu) == 0xA5A5A5A5u &&",
             "                       have.at(0x6Cu) == 0xA5A5A5A5u);",
             "    if (insert) {",
             "      if (want_block != 0u) {",
             "        crt::RCF_Crt_Free(want_block);",
             "      }",
             "      if (have_block != 0u) {",
             "        crt::RCF_Crt_Free(have_block);",
             "      }",
             "    }",
             "  }",
             "  return totals;",
             "}"]
    return "\n".join(lines) + "\n"


def wave_comparator_a(dossier, va, name, short, call, immediate):
    lines = [f"// {va:#010x} -- EV-{dossier['ev']:04d} -- `{name}`, {dossier['size']} B, "
             f"family `push-payload`.",
             "//",
             "// The payload is seeded with the vtable, a 0xC node is linked ahead of the sentinel",
             "// and the count is bumped through `0x00269120`. Each side gets its own object, its",
             "// own sentinel and a real block behind the sentinel -- the last `MOV [ECX],EBX`",
             "// dereferences the old next pointer, so a null there faults instead of reporting.",
             f"Totals Compare{short}(Thiscall1Fn original) {{",
             "  Totals totals;",
             "  EnsureGuestHeap();",
             "  GuestTebScope teb_scope;",
             "  struct Case {",
             "    const char* label;",
             "    uint32_t count;",
             "  };",
             "  // The ceiling case stays one below `0x3FFFFFFF`, so the guard of `0x00269120`",
             "  // never raises through the guest exception runtime: the write-back is what is",
             "  // measured, not the refusal.",
             "  const Case cases[] = {",
             '      {"count-zero", 0x00000000u},',
             '      {"count-sixteen", 0x00000010u},',
             '      {"count-ceiling", 0x3FFFFFFEu},',
             "  };",
             "  for (const Case& c : cases) {",
             "    ++totals.cases;",
             "    Scratch want_self(0x20u);",
             "    Scratch have_self(0x20u);",
             "    Scratch want_sentinel(0x0Cu);",
             "    Scratch have_sentinel(0x0Cu);",
             "    Scratch want_next(0x0Cu);",
             "    Scratch have_next(0x0Cu);",
             "    for (Scratch* block : {&want_self, &have_self, &want_sentinel, &have_sentinel,",
             "                          &want_next, &have_next}) {",
             "      for (uint32_t& word : block->words) {",
             "        word = 0xA5A5A5A5u;",
             "      }",
             "    }",
             "    // `[self+0x10]` is the list object, `[self+0x14]` the sentinel and `[self+0x18]`",
             "    // the count. The words either side stay tags.",
             "    want_self.at(0x14u) = want_sentinel.va;",
             "    have_self.at(0x14u) = have_sentinel.va;",
             "    want_self.at(0x18u) = c.count;",
             "    have_self.at(0x18u) = c.count;",
             "    want_sentinel.at(0u) = 0x5E1F0001u;",
             "    have_sentinel.at(0u) = 0x5E1F0001u;",
             "    want_sentinel.at(4u) = want_next.va;",
             "    have_sentinel.at(4u) = have_next.va;",
             "    want_next.at(0u) = 0x5E1F0002u;",
             "    have_next.at(0u) = 0x5E1F0002u;",
             "    Scratch want_out(0x04u);",
             "    Scratch have_out(0x04u);",
             "    want_out.word(0) = 0x5A5A5A5Au;",
             "    have_out.word(0) = 0x5A5A5A5Au;",
             "    // `[EBP+8]` is the caller's `out` pointer: the body stores the payload through it",
             "    // before it reuses its own stack slot as the value the new node points at.",
             "    const uint32_t want_answer = original(want_self.va, want_out.va);",
             f"    const uint32_t have_answer =",
             f"        {call}(have_self.va, have_out.va);",
             "    const uint32_t want_payload = want_out.word(0);",
             "    const uint32_t have_payload = have_out.word(0);",
             "    want_out.word(0) = 0xDEAD0001u;",
             "    have_out.word(0) = 0xDEAD0001u;",
             "    const uint32_t want_node = want_sentinel.at(4u);",
             "    const uint32_t have_node = have_sentinel.at(4u);",
             '    ExpectContract(totals, "payload vtable", c.label,',
             "                   want_payload != 0u && have_payload != 0u &&",
             f"                       guest::ref<uint32_t>(want_payload) == 0x{immediate:08X}u &&",
             f"                       guest::ref<uint32_t>(have_payload) == 0x{immediate:08X}u);",
             '    ExpectContract(totals, "sentinel links the node", c.label,',
             "                   want_payload != 0u && want_node != 0u &&",
             "                       want_node != want_sentinel.va &&",
             "                       want_node != have_node);",
             '    ExpectContract(totals, "node words", c.label,',
             "                   want_node != 0u &&",
             "                       guest::ref<uint32_t>(want_node) == want_sentinel.va &&",
             "                       guest::ref<uint32_t>(want_node + 4u) == want_next.va &&",
             "                       guest::ref<uint32_t>(want_node + 8u) == want_payload &&",
             "                       guest::ref<uint32_t>(have_node) == have_sentinel.va &&",
             "                       guest::ref<uint32_t>(have_node + 4u) == have_next.va &&",
             "                       guest::ref<uint32_t>(have_node + 8u) == have_payload);",
             '    ExpectContract(totals, "old next links back", c.label,',
             "                   want_node != 0u &&",
             "                       want_next.at(0u) == want_node &&",
             "                       have_next.at(0u) == have_node);",
             '    ExpectContract(totals, "count bumped", c.label,',
             "                   want_self.at(0x18u) == c.count + 1u &&",
             "                       have_self.at(0x18u) == c.count + 1u);",
             '    ExpectContract(totals, "answer is the count", c.label,',
             "                   want_answer == c.count + 1u && have_answer == c.count + 1u);",
             '    ExpectContract(totals, "neighbour words", c.label,',
             "                   want_self.at(0x10u) == 0xA5A5A5A5u &&",
             "                       have_self.at(0x10u) == 0xA5A5A5A5u &&",
             "                       want_self.at(0x1Cu) == 0xA5A5A5A5u &&",
             "                       have_self.at(0x1Cu) == 0xA5A5A5A5u &&",
             "                       want_sentinel.at(0u) == 0x5E1F0001u &&",
             "                       have_sentinel.at(0u) == 0x5E1F0001u);",
             "    if (want_payload != 0u) {",
             "      crt::RCF_Crt_Free(want_payload);",
             "    }",
             "    if (have_payload != 0u) {",
             "      crt::RCF_Crt_Free(have_payload);",
             "    }",
             "    if (want_node != 0u) {",
             "      crt::RCF_Crt_Free(want_node);",
             "    }",
             "    if (have_node != 0u) {",
             "      crt::RCF_Crt_Free(have_node);",
             "    }",
             "  }",
             "  return totals;",
             "}"]
    return "\n".join(lines) + "\n"


def wave_probe(dossier):
    """`probe.cpp`: the row `VerifyPatchLayer` installs, and takes back, around the patch.

    The answer is a folded tag sequence, never an address. The body is entered twice per row, so
    both arms of its cache (or its count) are measured before and after the patch layer.
    """
    va, name = dossier["va"], dossier["name"]
    immediate = dossier["spec"]["immediate"]
    if dossier["family"] == "f":
        lines = [f"      {{0x{va:08X}u, \"{name}\",",
                 "       [&] {",
                 "         // Two entries: the first fills the empty cache, the second must copy",
                 "         // the block through `*out` without allocating again. The block's three",
                 "         // words are folded with its own object as a tag, never as an address.",
                 "         EnsureGuestHeap();",
                 "         GuestTebScope teb_scope;",
                 "         Scratch self(0x70u);",
                 "         for (uint32_t& word : self.words) {",
                 "           word = 0xA5A5A5A5u;",
                 "         }",
                 "         self.at(0x68u) = 0u;",
                 "         Scratch out(0x04u);",
                 "         Scratch cached_out(0x04u);",
                 "         out.word(0) = 0x5A5A5A5Au;",
                 "         cached_out.word(0) = 0x5A5A5A5Au;",
                 f"         const uint32_t first = guest_thiscall1(0x{va:08X}u)(self.va, "
                 f"out.va);",
                 "         const uint32_t block = self.at(0x68u);",
                 f"         const uint32_t second = guest_thiscall1(0x{va:08X}u)(self.va, "
                 f"cached_out.va);",
                 "         const bool filled = block != 0u;",
                 "         uint32_t acc = 0x3C01u + (filled && first == block ? 0x1u : "
                 "0xDEAD0001u);",
                 "         acc = acc * 131u + (filled && out.word(0) == block ? 0x2u : "
                 "0xDEAD0002u);",
                 f"         const uint32_t vtable = filled ? guest::ref<uint32_t>(block) : 0u;",
                 f"         const uint32_t object = filled ? guest::ref<uint32_t>(block + 4u) : 0u;",
                 f"         const uint32_t value = filled ? guest::ref<uint32_t>(block + 8u) : 0u;",
                 f"         acc = acc * 131u + (vtable == 0x{immediate:08X}u ? 0x3u : 0xDEAD0003u);",
                 "         acc = acc * 131u + (object == 0x003F0B6Cu ? 0x4u : 0xDEAD0004u);",
                 "         acc = acc * 131u + (value == self.va ? 0x5u : 0xDEAD0005u);",
                 "         acc = acc * 131u + (second == cached_out.va ? 0x6u : 0xDEAD0006u);",
                 "         acc = acc * 131u + (filled && cached_out.word(0) == block ? 0x7u : "
                 "0xDEAD0007u);",
                 "         acc = acc * 131u + (self.at(0x68u) == block ? 0x8u : 0xDEAD0008u);",
                 "         acc = acc * 131u + (self.at(0x6Cu) == 0xA5A5A5A5u ? 0x9u : "
                 "0xDEAD0009u);",
                 "         if (filled) {",
                 "           crt::RCF_Crt_Free(block);",
                 "         }",
                 "         return acc;",
                 "       }},"]
        return "\n".join(lines) + "\n"
    lines = [f"      {{0x{va:08X}u, \"{name}\",",
             "       [&] {",
             "         // One entry measures the payload, the node, both links and the count, and",
             "         // folds them with its own object as a tag, never as an address.",
             "         EnsureGuestHeap();",
             "         GuestTebScope teb_scope;",
             "         Scratch self(0x20u);",
             "         Scratch sentinel(0x0Cu);",
             "         Scratch next(0x0Cu);",
             "         for (Scratch* block : {&self, &sentinel, &next}) {",
             "           for (uint32_t& word : block->words) {",
             "             word = 0xA5A5A5A5u;",
             "           }",
             "         }",
             "         self.at(0x14u) = sentinel.va;",
             "         self.at(0x18u) = 0x00000010u;",
             "         sentinel.at(0u) = 0x5E1F0001u;",
             "         sentinel.at(4u) = next.va;",
             "         next.at(0u) = 0x5E1F0002u;",
             "         Scratch out(0x04u);",
             "         out.word(0) = 0x5A5A5A5Au;",
             f"         const uint32_t answer = guest_thiscall1(0x{va:08X}u)(self.va, out.va);",
             "         const uint32_t payload = out.word(0);",
             "         const uint32_t node = sentinel.at(4u);",
             "         const bool filled = payload != 0u && node != 0u;",
             "         uint32_t acc = 0x3C02u + (filled &&",
             f"             guest::ref<uint32_t>(payload) == 0x{immediate:08X}u ? 0x1u : "
             f"0xDEAD0001u);",
             "         const uint32_t first = filled ? guest::ref<uint32_t>(node) : 0u;",
             "         const uint32_t second = filled ? guest::ref<uint32_t>(node + 4u) : 0u;",
             "         const uint32_t third = filled ? guest::ref<uint32_t>(node + 8u) : 0u;",
             "         acc = acc * 131u + (first == sentinel.va ? 0x2u : 0xDEAD0002u);",
             "         acc = acc * 131u + (second == next.va ? 0x3u : 0xDEAD0003u);",
             "         acc = acc * 131u + (third == payload ? 0x4u : 0xDEAD0004u);",
             "         acc = acc * 131u + (next.at(0u) == node ? 0x5u : 0xDEAD0005u);",
             "         acc = acc * 131u + (self.at(0x18u) == 0x00000011u ? 0x6u : "
             "0xDEAD0006u);",
             "         acc = acc * 131u + (answer == 0x00000011u ? 0x7u : 0xDEAD0007u);",
             "         acc = acc * 131u + (self.at(0x10u) == 0xA5A5A5A5u &&",
             "                             sentinel.at(0u) == 0x5E1F0001u ? 0x8u : 0xDEAD0008u);",
             "         if (payload != 0u) {",
             "           crt::RCF_Crt_Free(payload);",
             "         }",
             "         if (node != 0u) {",
             "           crt::RCF_Crt_Free(node);",
             "         }",
             "         return acc;",
             "       }},"]
    return "\n".join(lines) + "\n"


def wave_store_row(dossier):
    """The one instruction of the member that carries its parameter, as a table row."""
    family = wave_family(dossier["family"])
    want = dossier["va"] + family["immediate_at"]
    insn = next((item for item in dossier["insns"]
                 if item.address <= want < item.address + item.size), None)
    if insn is None:
        return None
    text = f"{insn.mnemonic} {insn.op_str}".strip().replace("|", "\\|")
    return f"| `{insn.address:#010x}` | `{insn.bytes.hex(' ')}` | `{text}` |"


def wave_evidence(dossier):
    """`evidence.md`: the `## EV-XXXX` section `book --target` appends to EVIDENCE.md."""
    family = wave_family(dossier["family"])
    spec, name, va = dossier["spec"], dossier["name"], dossier["va"]
    immediate = spec["immediate"]
    at = family["immediate_at"]
    pilot = family["pilot"]
    traps = WAVE_TRAPS[dossier["family"]]
    lines = [f"## EV-{dossier['ev']:04d} -- `{name}` ({va:#010x}): family "
             f"`{family['label']}`", ""]
    lines += [textwrap.fill(
        f"`{va:#010x}` is a member of the `{family['label']}` family, written mechanically by "
        f"the `accel.py wave{dossier['family']}` lane: {dossier['size']} bytes, "
        f"{len(dossier['insns'])} instructions, and the only bytes that differ from the pilot "
        f"`{pilot:#010x}` are the four of the vtable immediate at `+{at:#x}` "
        f"(`{immediate:#010x}` here) -- the scan compared the two bodies byte for byte and "
        f"refused a member that differed anywhere else.",
        width=96), ""]
    lines += ["| VA | name | bytes | ABI from the epilogue | parameter |",
              "|---|---|---|---|---|",
              f"| `{va:#010x}` | `{name}` | {dossier['size']} | "
              f"`{family['abi']}` | `+{at:#x}` = `{immediate:#010x}` |", ""]
    lines += ["### What the bytes show", "", "| address | bytes | instruction |", "|---|---|---|"]
    row = wave_store_row(dossier)
    if row:
        lines += [row]
    lines += [""]
    if va == pilot:
        lines += [textwrap.fill(
            "This member *is* the pilot, so its whole body is the family's reference table:",
            width=96), "", "| address | bytes | instruction |", "|---|---|---|"]
        for insn in dossier["insns"]:
            text = f"{insn.mnemonic} {insn.op_str}".strip().replace("|", "\\|")
            lines.append(f"| `{insn.address:#010x}` | `{insn.bytes.hex(' ')}` | `{text}` |")
        lines += [""]
    else:
        lines += [textwrap.fill(
            f"The row above is the member's only parameter and its only difference from the "
            f"pilot; the pilot's section (EV-{dossier['pilot_ev']:04d} if it is translated, "
            f"otherwise its own entry) carries the family's instruction table. Every other "
            f"instruction of this body is byte-identical to the pilot's.", width=96), ""]
    lines += ["### The body", ""]
    lines += [textwrap.fill(
        "`RET 4` pops one stack word and the body copies ECX into a callee-saved register before "
        "its first write, so the convention is `__thiscall` with one word: ECX is `self`, "
        "`[EBP+8]` is `out`. The translation is `uint32_t __fastcall(uint32_t self_va, uint32_t "
        "out_va)` with `Abi::kThiscall1`.", width=96), ""]
    if dossier["family"] == "f":
        lines += [textwrap.fill(
            "The listing is a lazy cache at `[self+0x68]`: when the slot is empty it allocates "
            "`0xC` bytes through `0x000FC570`, writes the vtable into `block[0]`, calls "
            "`0x001B4520` on `block+4` and only then caches the block; when the slot is occupied "
            "it copies the block through `*out` and answers `[EBP+8]`. The allocator's null arm "
            "stores zero in both places and answers zero.", width=96), ""]
    else:
        lines += [textwrap.fill(
            "The listing allocates the 4-byte payload through `0x000FC570`, writes the vtable "
            "into it, publishes it through `*out`, then links a `0xC` node (`0x002B4810`) ahead "
            "of the sentinel at `[self+0x14]`, bumps the count with `0x00269120` and repairs the "
            "back link. The answer is the count `0x00269120` returned. There is no null branch "
            "that skips the list work.", width=96), ""]
    lines += ["### The stand", ""]
    if dossier["family"] == "f":
        lines += ssewave_wrap(
            "Each side gets its own `0x70`-byte object filled with `0xA5A5A5A5u`: the cache slot "
            "is the case (zero for the insert, a tag for the two occupied cases) and its "
            "neighbour stays a tag, so a store that misses `+0x68` shows up on both sides. The "
            "block the body allocates is read back and freed with the allocator that "
            "produced it, and only on the insert arm -- the occupied cases seed a tag, "
            "not a heap block.", width=96)
        lines += ssewave_wrap(
            "Three cases: empty (allocate, seed, construct, cache), and two occupied ones (copy "
            "through `*out`, answer `[EBP+8]`, leave the slot alone). The checks are the cache "
            "word, the block's vtable and object words, `*out`, the answer, and the untouched "
            "neighbour; nothing compares an address across sides (AGENTS.md 7.2).", width=96)
    else:
        lines += ssewave_wrap(
            "Each side gets four scratch blocks: a `0x20`-byte object, a `0xC` sentinel, a `0xC` "
            "block behind the sentinel and the caller's `out` word. The sentinel's next pointer "
            "is a real block because the last `MOV [ECX],EBX` dereferences it.", width=96)
        lines += ssewave_wrap(
            "Three cases: `0`, `0x10` and `0x3FFFFFFE`. The ceiling case is one below the guard "
            "of `0x00269120`, so the write-back is measured and the guest exception runtime is "
            "never entered. The checks are the payload's vtable, the node's three words, the two "
            "links, the count, the answer and the untouched neighbours.", width=96)
    lines += ssewave_wrap(
        "The probe row enters the same body twice (family F) or once (family A) through "
        "`guest_thiscall1` before and after the patch layer installs the translation, folds nine "
        "(or eight) tag checks into one number and frees what the body allocated.", width=96)
    lines += [""]
    lines += ["### Traps", ""]
    for index, text in enumerate(traps, start=1):
        lines += ssewave_wrap(text, width=96, first=f"{index}. ", then="   ")
    return "\n".join(lines) + "\n"


def wave_todo(dossier):
    """`todo.md`: the entry `book --target` inserts above the previous newest one."""
    va, name = dossier["va"], dossier["name"]
    family = wave_family(dossier["family"])
    immediate = dossier["spec"]["immediate"]
    lines = ssewave_wrap(
        f"EV-{dossier['ev']:04d} -- `{name}` (`{va:#010x}`, {dossier['size']} B): family "
        f"`{family['label']}`, vtable `{immediate:#010x}` at `+{family['immediate_at']:#x}`. "
        f"{len(dossier['insns'])} instructions, `RET 4`, ECX is the object. Generated by "
        f"`accel.py wave{dossier['family']}`: body, comparator and probe are the family's text "
        f"and the immediate is the only thing written per member.",
        first="- [x] ", then="  ")
    lines += ssewave_wrap(
        "The stand compares both sides on identical fixtures and frees every block the body "
        "handed back once the contract rows are done. No defect found: no `EQUIVALENT?` case.",
        first="  ", then="  ")
    return "\n".join(lines) + "\n"


def wave_mutate(dossier):
    """`mutate.txt`: three `old=>new` rows, one per way this translation could be wrong."""
    immediate = dossier["spec"]["immediate"]
    if dossier["family"] == "f":
        return "\n".join([
            f"guest::ref<uint32_t>(node) = 0x{immediate:08X}u;=>"
            f"guest::ref<uint32_t>(node) = 0x{(immediate + 0x30) & 0xFFFFFFFF:08X}u;",
            "obj::RCF_Obj_SetVtable3F0B6C(node + 4u, self_va);=>"
            "obj::RCF_Obj_SetVtable3F0B6C(node, self_va);",
            "return node;=>return out_va;",
        ]) + "\n"
    return "\n".join([
        f"guest::ref<uint32_t>(payload) = 0x{immediate:08X}u;=>"
        f"guest::ref<uint32_t>(payload) = 0x{(immediate + 0x30) & 0xFFFFFFFF:08X}u;",
        "list::RCF_List_IncSize(list_va, 1u);=>list::RCF_List_IncSize(list_va, 0u);",
        "guest::ref<uint32_t>(guest::ref<uint32_t>(node + 0x4u)) = node;=>"
        "guest::ref<uint32_t>(guest::ref<uint32_t>(node + 0x4u)) = sentinel;",
    ]) + "\n"


def wave_verify(dossier, texts):
    """Every check a dossier has to pass before it is reported written."""
    name, va, ns = dossier["name"], dossier["va"], dossier["ns"]
    family = wave_family(dossier["family"])
    immediate = dossier["spec"]["immediate"]
    short = wave_short(name)
    body, comparator, probe = texts["body.cpp"], texts["comparator.cpp"], texts["probe.cpp"]
    problems = []
    if wave_proto(name) not in body:
        problems.append("body.cpp does not carry the declaration the lane states")
    joined = "\n".join("  " + line for line in wave_body(dossier))
    if joined not in body:
        problems.append("body.cpp does not carry the body lines `wave_body` wrote, unchanged")
    for line in wave_body(dossier):
        if len(line) + 4 > 96:
            problems.append(f"a body line is {len(line) + 4} columns once indented: "
                            f"`{line[:56]}`")
    if comparator_param(comparator) != "Thiscall1Fn":
        problems.append("the comparator's first parameter is not the bare alias `Thiscall1Fn`")
    if comparator_name(comparator) != f"Compare{short}":
        problems.append(f"the comparator is not named `Compare{short}`")
    if "reinterpret_cast" in comparator:
        problems.append("the comparator carries an address")
    if f"Compare{short}(Thiscall1Fn original)" not in comparator:
        problems.append("the comparator does not take the original as `Thiscall1Fn`")
    if f"{ns}::{name}(" not in comparator:
        problems.append(f"the comparator never calls the translation `{ns}::{name}`")
        if ns not in cycle.NS_HEADER:
            problems.append(f"`{ns}` is not a namespace `cycle.NS_HEADER` knows")
    if f"0x{immediate:08X}u" not in comparator:
        problems.append(f"the comparator never names the member's own immediate "
                        f"{immediate:#010x}")
    if comparator.count("Scratch want(") != 1 or comparator.count("Scratch have(") != 1:
        if dossier["family"] == "f":
            problems.append("the comparator does not declare exactly one object per side")
    if comparator.count("RCF_Crt_Free(") < 2:
        problems.append("the comparator does not free both sides with the guest allocator")
    if "ExpectContract" not in comparator:
        problems.append("the comparator states no contract rows")
    if dossier["family"] == "f" and "guest::ref<uint32_t>(want_block + 4u)" not in comparator:
        problems.append("the comparator never checks the object word `block+4`")
    if dossier["family"] == "a" and "== have_next.va" not in comparator:
        problems.append("the comparator never checks the node's old-next word")
    entry = PROBE_ENTRY.search(probe)
    if entry is None:
        problems.append("the probe is not a `{0xVA, \"name\", ...}` entry")
    elif int(entry.group(1), 16) != va:
        problems.append(f"the probe names {int(entry.group(1), 16):#010x}, not {va:#010x}")
    elif entry.group(2) != name:
        problems.append(f"the probe names `{entry.group(2)}`, not `{name}`")
    if f"guest_thiscall1(0x{va:08X}u)" not in probe:
        problems.append("the probe does not enter the translation through its own VA")
    if f"0x{immediate:08X}u" not in probe:
        problems.append("the probe never checks the member's own immediate")
    if "* 131u" not in probe or "0xDEAD0001u" not in probe:
        problems.append("the probe answers no folded tag sequence")
    if "EnsureGuestHeap()" not in probe or "GuestTebScope" not in probe:
        problems.append("the probe does not open the guest heap and its TEB")
    problems.extend(ssewave_code_line_problems("comparator.cpp", comparator))
    problems.extend(ssewave_code_line_problems("probe.cpp", probe))
    for key, width in (("comparator.cpp", 96), ("probe.cpp", 96), ("evidence.md", 100),
                       ("todo.md", 100)):
        for number, line in enumerate(texts[key].splitlines(), 1):
            if len(line) > width:
                problems.append(f"{key}:{number} is {len(line)} columns (limit {width})")
    for row in texts["mutate.txt"].splitlines():
        if "=>" not in row:
            problems.append(f"mutate.txt row `{row[:48]}` is not an `old=>new` pair")
            continue
        old = row.split("=>")[0]
        if body.count(old) != 1:
            problems.append(f"mutate.txt anchor `{old[:48]}` occurs {body.count(old)} time(s) "
                            f"in body.cpp, so the mutation cannot be aimed")
    for key, first in (("evidence.md", "## EV-"), ("todo.md", "- [x] EV-")):
        head = texts[key].splitlines()[0] if texts[key].splitlines() else ""
        if not head.startswith(first):
            problems.append(f"{key}: the first line must start with `{first}`")
        elif f"EV-{dossier['ev']:04d}" not in head:
            problems.append(f"{key}: the first line does not name EV-{dossier['ev']:04d}")
        if f"{va:#010x}" not in texts[key]:
            problems.append(f"{key}: the member's own VA is not named")
        if f"{immediate:#010x}" not in texts[key]:
            problems.append(f"{key}: the member's own immediate is not named")
    return problems


def wave_write(dossier, work, dry_run):
    """Writes the six dossier files, re-reads them and checks them. (problems, written)."""
    texts = {"body.cpp": wave_body_text(dossier),
             "comparator.cpp": wave_comparator(dossier),
             "probe.cpp": wave_probe(dossier),
             "evidence.md": wave_evidence(dossier),
             "todo.md": wave_todo(dossier),
             "mutate.txt": wave_mutate(dossier)}
    problems = wave_verify(dossier, texts)
    if problems:
        return problems, False
    if not dry_run:
        work.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            write_bytes(work / name, text.replace("\r\n", "\n").encode("utf-8"))
        back = {name: (work / name).read_bytes().decode("utf-8") for name in texts}
        for name, text in texts.items():
            if back[name] != text.replace("\r\n", "\n"):
                problems.append(f"{name} did not round-trip to disk")
        if problems:
            return problems, False
    return [], True


def wave_plan(key, members, refused, truncated, ev_first, scanned):
    """What the census found and what this run is about to do with it."""
    family = wave_family(key)
    label = f"wave{key}"
    print(f"[{label}] census: {scanned} member(s) of {family['size']} bytes in `.text` "
          f"(the route F/A report records {family['hits']})")
    if refused:
        by_reason = {}
        for _va, reason in refused:
            by_reason[reason] = by_reason.get(reason, 0) + 1
        print(f"[{label}] {len(refused)} site(s) not selected:")
        for reason, count in sorted(by_reason.items(), key=lambda item: -item[1]):
            print(f"[{label}]   {count:>3} x {reason}")
    if truncated:
        print(f"[{label}] --limit holds back {truncated} body(ies)")
    if not scanned:
        return
    print(f"[{label}] VA range {family['pilot']:#010x}.., "
          f"calls {family_wave_call_text(family['calls'])}")
    specs = [item["dossier"]["spec"] for item in members] or []
    if specs:
        immediates = [item["immediate"] for item in specs]
        print(f"[{label}] parameter at +{family['immediate_at']:#x}: {len(set(immediates))} "
              f"distinct value(s) over {len(specs)} selected body(ies), "
              f"{min(immediates):#010x}..{max(immediates):#010x}")
        gaps = {}
        for left, right in zip(specs, specs[1:]):
            gap = right["va"] - left["va"]
            gaps[gap] = gaps.get(gap, 0) + 1
        common = sorted(gaps.items(), key=lambda item: -item[1])[:4]
        print(f"[{label}] steps between selected VAs: "
              + ", ".join(f"{gap:#x} x{count}" for gap, count in common))
    if members:
        print(f"[{label}] EV-{ev_first:04d}..EV-{ev_first + len(members) - 1:04d} would be "
              f"claimed by the selected bodies")
    for item in members[:6]:
        dossier = item["dossier"]
        print(f"[{label}]   {dossier['va']:#010x} {dossier['size']:>3} B  "
              f"imm {dossier['spec']['immediate']:#010x}  {dossier['name']}")
    if len(members) > 6:
        print(f"[{label}]   ... and {len(members) - 6} more")


def cmd_wavefamily(args, key):
    """`wavef` / `wavea`: one family from census to a standing crop."""
    family = wave_family(key)
    label = f"wave{key}"
    only = {int(item.strip(), 16) for item in (args.only or "").split(",") if item.strip()}
    specs, error = wave_scan(key)
    if specs is None:
        print(f"[{label}] {error}", file=sys.stderr)
        return 2
    pilot_ev = None
    known = cycle.translations()
    selected, refused, used = [], [], {info["name"] for info in known.values()}
    for spec in specs:
        va = spec["va"]
        if only and va not in only:
            continue
        if va in known:
            refused.append((va, f"already translated as {known[va]['name']}"))
            continue
        insns = wave_decode(va)
        problem = wave_check(key, insns, spec)
        if problem:
            refused.append((va, problem))
            continue
        name = args.name or wave_name(key, va, args.ns or family["ns"])
        while name in used:
            name += "X"
        used.add(name)
        dossier = {"va": va, "size": spec["size"], "insns": insns, "spec": spec,
                   "family": key, "ns": args.ns or family["ns"], "name": name,
                   "ev": 0, "pilot_ev": 0}
        dossier["proto"] = wave_proto(name)
        dossier["summary"] = wave_summary(dossier)
        dossier["body"] = wave_body(dossier)
        dossier["abi"] = family["abi"]
        selected.append({"dossier": dossier, "size": spec["size"]})
    missing = only - {item["dossier"]["va"] for item in selected}
    for va in sorted(missing):
        print(f"[{label}] {va:#010x} is not in the census' selection", file=sys.stderr)
    pool = len(selected)
    truncated = 0
    if args.limit is not None:
        truncated = max(len(selected) - args.limit, 0)
        selected = selected[:args.limit]
    if not selected:
        print(f"[{label}] nothing left to place: the family is standing")
        return 0
    ev_first = args.ev_first
    if args.ev is not None:
        if len(selected) > 1:
            print(f"[{label}] `--ev {args.ev:04d}` names one id, but {len(selected)} "
                  f"dossier(s) would each need a heading of their own: use `--ev-first`",
                  file=sys.stderr)
            return 2
        ev_first = args.ev
    existing = ssewave_existing_ids()
    if ev_first is None:
        ev_first = (max(existing) + 1) if existing else 1
    taken = sorted(set(range(ev_first, ev_first + len(selected))) & existing)
    if taken:
        print(f"[{label}] EV-{taken[0]:04d} is already in EVIDENCE.md: "
              f"`--ev-first {max(existing) + 1}` is the first free id", file=sys.stderr)
        return 2
    for index, item in enumerate(selected):
        item["dossier"]["ev"] = ev_first + index
    # A member's evidence points at the pilot's table; the pilot's own entry is this crop's first
    # id when it is selected, and is left unnamed otherwise.
    pilot_ev = next((item["dossier"]["ev"] for item in selected
                     if item["dossier"]["va"] == family["pilot"]), 0)
    for item in selected:
        item["dossier"]["pilot_ev"] = pilot_ev
    wave_plan(key, selected, refused, truncated, ev_first, len(specs))
    if args.dry_run:
        print(f"[{label}] dry run: nothing written")
        return 0
    written, placed = 0, []
    for item in selected:
        dossier = item["dossier"]
        problems, good = wave_write(dossier, WORK / f"{dossier['va']:08x}", False)
        if not good:
            for problem in problems:
                print(f"[{label}] {dossier['va']:#010x}: {problem}", file=sys.stderr)
            continue
        written += 1
        placed.append(item)
    print(f"[{label}] wrote {written} dossier(s) into {WORK.relative_to(ROOT)}/<va>/ (pool "
          f"{pool})")
    if written != len(selected):
        print(f"[{label}] {len(selected) - written} refused by the self-check: see above",
              file=sys.stderr)
        return 1
    if args.dossier_only:
        print(f"[{label}] --dossier-only: EV-{ev_first:04d}.. is not reserved anywhere; "
              f"`accel.py book --target <va>` claims the id")
        return 0
    if args.rehearse:
        return ssewave_rehearse(placed, label, wave_comparator, wave_probe)
    if not args.apply:
        print(f"[{label}] dry run: nothing scaffolded (add --apply)")
        return 0
    survivors = ssewave_place(placed, book=args.book, label=label,
                              comparator_fn=wave_comparator, probe_fn=wave_probe)
    if survivors is None:
        print(f"[{label}] the batch stopped before a clean stand: read the lines above, then "
              f"`cycle.py gate` says whether the tree is clean", file=sys.stderr)
        return 1
    print(f"[{label}] {len(survivors)} body(ies) placed and standing. Next: `cycle.py gate`, "
          f"then `accel.py book --target <va>` for the rest")
    return 0


# ---------------------------------------------------------------------------------------------
# gslotwave -- the family whose varying parameter is a *fixed image slot*, not an immediate.
#
# `55 8B EC A1 <slot> 56 8B 75 08 50 56 83 C1 04 E8 <rel32> 8B C6 5E 5D C2 04 00` is 29 bytes
# that read one dword out of `.data`, hand it to a callee together with `[EBP+8]`, and answer
# `[EBP+8]`. Only the slot's address and the callee's displacement vary, and neither is visible
# to a folded shape: the slot is an operand whose *value* is the body's whole subject, so the
# stand may not compare it, and the call is a `rel32` that re-encodes in every member. The lane
# therefore derives its membership from the raw bytes (a 29-byte mask over `.text`) and states
# the two parameters it permits -- the slot and the callee -- as a table it then asserts.
#
# The stand is the reason this lane exists at all. Both callees dereference the word they are
# handed (`FUN_001b5ee0.asm.txt`: a container at `[EBP+0xC]`; `FUN_001b5420.asm.txt`: a field at
# `[EBP+0xC]+0x10`), so a fixture that hands them a marker value would fault in the original
# bytes. `GslotCalleeTrap` (`diff_internal.h`) is that recorder: the entry of the callee is
# redirected to it, it keeps the receiver and both stack words in four globals, and it answers a
# value the body then overwrites with `mov eax, esi`. The marker is the fixture, the slot's
# address never becomes an expectation, and both the slot and the entry are restored before the
# comparator or the probe returns.
# ---------------------------------------------------------------------------------------------

GSLOT_FAMILIES = {
    "slot": {
        "size": 29,
        "slot_at": 4,
        "call_at": 18,
        "call_next": 22,
        "bump_at": 16,
        "hits": 140,
        "callees": ((0x001B5EE0, 70), (0x001B5420, 70)),
        "slots": 70,
        "self_add": 4,
        "ns": "stl",
        "stem": "RCF_Stl_ForwardSlot",
        "abi": "kThiscall1",
        "label": "global-slot forwarder",
        "census": "140 members, 71 distinct slots, one callee 0x001B5EE0",
        "trap": "TrapTwoWordsEcxRet8",
        "restore": "RestoreGuestEntry",
        "reset": "ResetTrapSlots",
        "answer": 0x0BADB0B0,
        "hits_var": "g_trap_hits",
        "ecx_var": "g_trap_ecx",
        "a_var": "g_trap_a",
        "b_var": "g_trap_b",
        "marker": 0x5E1F00A5,
        "argument": 0x7E5A5A5A,
    },
}

GSLOT_MASK = ("55 8B EC A1 ?? ?? ?? ?? 56 8B 75 08 50 56 83 C1 04 E8 ?? ?? ?? ?? "
              "8B C6 5E 5D C2 04 00")

GSLOT_CTOR_NOTE = (
    "the `ctor` family is only censused, not placed: its fixture needs a second pair of "
    "recorders (a this-call with no stack word at 0x001b7bc0 and a one-word cdecl free at "
    "0x000fc5b0), a branch that takes both sides of `test byte [EBP+8], 1`, and a restore of "
    "the slot the body zeroes. `--family ctor` prints the parameter table and stops there")

# The `ctor` shape's mask: everything but the slot (+0x8), the vtable immediate (+0x12) and the
# two rel32 displacements (+0x17 to 0x001b7bc0, +0x23 to the free entry) is fixed. `C7 06` is
# the brief's `C7 86 <d>` read literally: the vtable goes to `[ESI]`, not to `[ESI+d]`.
GSLOT_CTOR_MASK = ("55 8B EC 56 8B F1 C7 05 ?? ?? ?? ?? 00 00 00 00 C7 06 ?? ?? ?? ?? "
                   "E8 ?? ?? ?? ?? F6 45 08 01 74 09 56 E8 ?? ?? ?? ?? 83 C4 04 "
                   "8B C6 5E 5D C2 04 00")
GSLOT_CTOR_FIELDS = ((8, 12, "slot"), (18, 22, "vtable"), (23, 27, "ctor rel32"),
                     (35, 39, "free rel32"))

DIFF_INTERNAL = DIFF_CPP.with_name("diff_internal.h")


def gslot_family(mode):
    family = GSLOT_FAMILIES.get(mode)
    if family is None:
        raise SystemExit(f"accel.py: `.gslotwave --family {mode}` has no table: "
                         f"{GSLOT_CTOR_NOTE}")
    return family


def gslot_pattern():
    """`(bytes, wildcard indices)` from the family's mask text."""
    tokens = GSLOT_MASK.split()
    pattern, wild = bytearray(), []
    for index, token in enumerate(tokens):
        if token in ("??", "**"):
            pattern.append(0)
            wild.append(index)
            continue
        pattern.append(int(token, 16))
    return bytes(pattern), tuple(wild)


def gslot_csv():
    """`{va: size_bytes}` from the CSV, ignoring the rows that do not parse."""
    rows = {}
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        try:
            rows[int(row["addr"], 0)] = int(row["size_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
    return rows


def gslot_text():
    """`(section, bytes)` for `.text`, straight out of the mapped image."""
    image = guest_image()
    section = next((item for item in image.sections if item["name"] == ".text"), None)
    if section is None:
        return None, None
    start = section["file_offset"]
    return section, bytes(image.data[start:start + section["file_size"]])


def gslot_check(mode, spec, insns):
    """`None` or the reason this hit is not the family's shape, instruction by instruction.

    The mask decides membership; the decode decides whether the member is the *same* body. Two
    independent readings of the two parameters is the point: the mask parses the slot and the
    displacement out of the raw bytes, and Capstone has to agree on both, so a mask that shifted
    by a byte cannot quietly register a function whose slot is somewhere else.
    """
    family = gslot_family(mode)
    if insns is None:
        return "the body is not mapped as a function, so it cannot be scaffolded"
    total = sum(insn.size for insn in insns)
    if total != family["size"]:
        return f"the body decodes to {total} bytes, not {family['size']}"
    if len(insns) != 13:
        return f"the body decodes to {len(insns)} instructions, not 13"
    calls = wave_calls(insns)
    if calls != ((8, spec["callee"]),):
        return (f"the body calls {calls}, not the single `#8 -> {spec['callee']:#010x}` the "
                f"family declares")
    load = insns[2]
    read = re.search(r"\[(0x[0-9a-f]+)\]", load.op_str)
    if load.mnemonic != "mov" or read is None or int(read.group(1), 16) != spec["slot"]:
        return (f"`+0x3` decodes as `{load.mnemonic} {load.op_str}`, and the bytes give the "
                f"slot {spec['slot']:#010x}")
    arg = insns[4]
    if arg.mnemonic != "mov" or "ebp + 8]" not in arg.op_str:
        return f"`+0x9` decodes as `{arg.mnemonic} {arg.op_str}`, not the load of `[EBP+8]`"
    bump = insns[7]
    if bump.mnemonic != "add" or not bump.op_str.startswith("ecx, "):
        return f"`+0x12` decodes as `{bump.mnemonic} {bump.op_str}`, not the bump of ECX"
    if int(bump.op_str.split(",")[1], 0) != family["self_add"]:
        return f"`+0x12` adds `{bump.op_str.split(',')[1].strip()}`, not {family['self_add']}"
    answer = insns[9]
    if answer.mnemonic != "mov" or not answer.op_str.replace(" ", "").startswith("eax,esi"):
        return (f"`+0x19` decodes as `{answer.mnemonic} {answer.op_str}`, not the copy of `esi` "
                f"into `eax`")
    last = insns[-1]
    if last.mnemonic != "ret" or last.size != 3 or last.op_str.strip() not in ("4", "0x4"):
        return (f"the body ends with a {last.size}-byte `ret {last.op_str}`, not the 3-byte "
                f"`RET 4` that makes this family `{family['abi']}`")
    return None


def gslot_scan(mode):
    """`(specs, error, census)`: every member with its slot and callee, re-derived from bytes.

    The report this lane had to reproduce said "140 members, 1 distinct immediate, 71 distinct
    displacements, one callee that is not in `registry.cpp`". The count is right and the rest is
    not: there are **2** callees (70 each, interleaved at stride 0x20), **70** distinct slots
    shared by both halves, and both callees were translated long ago (EV-0427, EV-0428). A lane
    that folded the callee away would therefore be standing a shape the image does not have, so
    the callee stays a declared parameter with its own pilot and its own expected count.
    """
    family = gslot_family(mode)
    pattern, wild = gslot_pattern()
    slot_bytes = set(range(family["slot_at"], family["slot_at"] + 4))
    call_bytes = set(range(family["call_at"], family["call_at"] + 4))
    if len(pattern) != family["size"]:
        return None, f"the mask is {len(pattern)} bytes, not {family['size']}", {}
    if set(wild) != slot_bytes | call_bytes:
        return None, ("the mask's wildcards are not exactly the slot and the call "
                      "displacement"), {}
    section, text = gslot_text()
    if section is None:
        return None, "the image has no `.text` section", {}
    regex = re.compile(b"".join(b"." if index in wild else re.escape(bytes([byte]))
                                for index, byte in enumerate(pattern)), re.S)
    rows = gslot_csv()
    declared = dict(family["callees"])
    found, refused = [], []
    for match in regex.finditer(text):
        va = section["va"] + match.start()
        raw = match.group(0)
        size = rows.get(va)
        if size != family["size"]:
            reason = ("the mask hits inside a %d-byte body" % size if size is not None else
                      "the mask hits bytes the CSV does not call a function")
            refused.append((va, reason))
            continue
        rel = int.from_bytes(raw[family["call_at"]:family["call_next"]], "little", signed=True)
        callee = (va + family["call_next"] + rel) & 0xFFFFFFFF
        if callee not in declared:
            refused.append((va, f"calls {callee:#010x}, which the family does not declare"))
            continue
        found.append({"va": va, "size": size, "raw": raw, "callee": callee,
                      "slot": int.from_bytes(raw[family["slot_at"]:family["slot_at"] + 4],
                                             "little")})
    census = {"text_hits": len(list(regex.finditer(text))), "refused": refused,
              "per_callee": {}, "slots": set(), "bump": {}, "pilot": {}}
    if not found:
        return None, ("the 29-byte mask matches nothing in `.text`: the shape or the image is "
                      "not what the family table says"), census
    for spec in found:
        census["per_callee"][spec["callee"]] = census["per_callee"].get(spec["callee"], 0) + 1
        census["slots"].add(spec["slot"])
    for callee, count in family["callees"]:
        if census["per_callee"].get(callee, 0) != count:
            return None, (f"the family declares {count} member(s) of {callee:#010x} and the "
                          f"image has {census['per_callee'].get(callee, 0)}"), census
    if len(census["slots"]) != family["slots"]:
        return None, (f"the family declares {family['slots']} distinct slots and the image has "
                      f"{len(census['slots'])}"), census
    bump_pattern = bytearray(pattern)
    bump_wild = wild + (family["bump_at"],)
    bump_regex = re.compile(b"".join(b"." if index in bump_wild else re.escape(bytes([byte]))
                                     for index, byte in enumerate(bump_pattern)), re.S)
    for match in bump_regex.finditer(text):
        va = section["va"] + match.start()
        if rows.get(va) != family["size"]:
            continue
        immediate = match.group(0)[family["bump_at"]]
        census["bump"][immediate] = census["bump"].get(immediate, 0) + 1
    pilots = {}
    for spec in found:
        pilots.setdefault(spec["callee"], spec)
        if spec["va"] < pilots[spec["callee"]]["va"]:
            pilots[spec["callee"]] = spec
    for spec in found:
        pilot = pilots[spec["callee"]]
        census["pilot"][spec["callee"]] = pilot["va"]
        spec["pilot"] = spec["va"] == pilot["va"]
        spec["pilot_va"] = pilot["va"]
        differ = [index for index in range(family["size"])
                  if spec["raw"][index] != pilot["raw"][index]]
        outside = [index for index in differ if index not in slot_bytes | call_bytes]
        if outside:
            return None, (f"{spec['va']:#010x} differs from its pilot "
                          f"{pilot['va']:#010x} at byte(s) "
                          f"{', '.join(f'+{index:#04x}' for index in outside)}, outside the "
                          f"slot and the call displacement"), census
        spec["differ"] = tuple(differ)
    found.sort(key=lambda item: item["va"])
    return found, None, census


def gslot_short(name):
    """The stand's own stem: the same reduction `cycle.py scaffold` applies to a name."""
    return name.replace("RCF_", "").replace("_", "")


def gslot_comment(mode, spec):
    """The body's comment: the family's shared text, with this member's two parameters."""
    family = gslot_family(mode)
    wild = sorted(spec["differ"])
    if not wild:
        where = "it is the pilot, so it carries the family's first slot and callee"
    else:
        where = (f"against the pilot {spec['pilot_va']:#010x} its {len(wild)} differing byte(s) "
                 f"all sit inside the slot's dword at `+0x4` or the call's displacement at "
                 f"`+0x12`")
    return wave_comment(
        f"{spec['va']:#010x}: {family['label']}. Reads the slot at {spec['slot']:#010x}, hands "
        f"`[EBP+8]` first and the slot's value second to {spec['callee']:#010x} with "
        f"`ECX = self + 4`, answers `[EBP+8]`, `RET 4`. 29 bytes, 13 instructions; {where}.")


def gslot_proto(name):
    return (f"uint32_t __fastcall {name}(uint32_t self_va, uint32_t arg_va);")


def gslot_decl(mode, dossier):
    """The prototype with the trailer `scaffold` pastes into the namespace header.

    `cycle.header_proto` splits the line at `//` and keeps the comment after the `;`, so the
    evidence id travels with the declaration instead of living only in the body file. The
    trailer stays short: the header is a declaration block, not the dossier.
    """
    family = gslot_family(mode)
    return (f"{gslot_proto(dossier['name'])}  // {dossier['va']:#010x} -- EV-"
            f"{dossier['ev']:04d} -- {family['label']} to {dossier['spec']['callee']:#010x}.")


def gslot_body(mode, spec, name):
    """The 1:1 transcription: two reads, two pushes, the bump of ECX, the call, the answer."""
    family = gslot_family(mode)
    lines = gslot_comment(mode, spec)
    lines += [
        f"(void)rc::guest_thiscall2({spec['callee']:#010x}u)(",
        f"    self_va + {family['self_add']}u, arg_va, guest::ref<uint32_t>("
        f"{spec['slot']:#010x}u));",
        "return arg_va;",
    ]
    return lines


def gslot_summary(mode, spec):
    family = gslot_family(mode)
    return (f"{family['label']}: forwards `[EBP+8]` and the dword at {spec['slot']:#010x} to "
            f"{spec['callee']:#010x} with `ECX = self + 4`, answers `[EBP+8]` "
            f"(generated by `accel.py gslotwave --family {mode}`)")


def gslot_comparator(mode, dossier):
    """`diff.cpp`: the comparator, with the slot as a marker fixture and both sides trapped."""
    family = gslot_family(mode)
    name = dossier["name"]
    spec = dossier["spec"]
    slot, callee = spec["slot"], spec["callee"]
    short, reset = gslot_short(name), family["reset"]
    hits, ecx_var = family["hits_var"], family["ecx_var"]
    a_var, b_var = family["a_var"], family["b_var"]
    return f"""// EV-{dossier['ev']:04d}: the `{family['label']}` family. `+0x3` reads one fixed image slot,
// `+0xC`..`+0x12` push `[EBP+8]` and then that slot's value, `ECX` is the receiver `+ 4`, and
// `+0x16` copies `esi` over `eax` before the 3-byte `RET 4`, so the receiver never changes
// and the member is `kThiscall1`. Both callees dereference the word they are handed
// (`FUN_001b5ee0.asm.txt` builds its container from `[EBP+0xC]`,
// `FUN_001b5420.asm.txt` writes `[EBP+0xC]+0x10`), so the fixture writes a marker
// *into* the slot and redirects the callee's entry to `{family['trap']}`: the marker
// travels into every expectation and the slot's address never does. The trap answers
// {family['answer']:#010x}, which `mov eax, esi` overwrites on both sides -- the same dead
// write the original performs.
Totals Compare{short}(Thiscall1Fn original) {{
  Totals totals;
  const char* group = "{name}";
  Scratch want(0x80u);
  Scratch have(0x80u);
  for (size_t i = 0; i < want.words.size(); ++i) {{
    want.words[i] = 0xA5A5A5A5u;
    have.words[i] = 0xA5A5A5A5u;
  }}
  uint32_t& slot = guest::ref<uint32_t>({slot:#010x}u);
  const uint32_t saved_slot = slot;
  uint8_t saved_entry[5] = {{}};
  RedirectGuestEntry({callee:#010x}u, reinterpret_cast<uintptr_t>(&{family['trap']}),
                     saved_entry);
  const uint32_t markers[] = {{0u, {family['marker']:#010x}u, 0xFFFFFFFFu}};
  const uint32_t args[] = {{0u, {family['argument']:#010x}u, 0xFFFFFFFFu}};
  const uint32_t offsets[] = {{0u, 0x40u}};
  for (uint32_t offset : offsets) {{
    for (uint32_t marker : markers) {{
      for (uint32_t arg : args) {{
        slot = marker;
        {reset}();
        const uint32_t answer_want = original(want.va + offset, arg);
        const uint32_t calls_want = {hits};
        const uint32_t receiver_want = {ecx_var};
        const uint32_t argument_want = {a_var};
        const uint32_t marker_want = {b_var};
        const uint32_t kept_want = slot;
        slot = marker;
        {reset}();
        const uint32_t answer_have =
            rc::{dossier['ns']}::{name}(have.va + offset, arg);
        const uint32_t calls_have = {hits};
        const uint32_t receiver_have = {ecx_var};
        const uint32_t argument_have = {a_var};
        const uint32_t marker_have = {b_var};
        const uint32_t kept_have = slot;
        // Only the marker, the argument and each side's own `va + offset + 4` enter an
        // expectation: the fixture writes the marker into the slot precisely so that the slot's
        // address never has to appear in one, and the two receivers are compared against their
        // own block, never against each other (AGENTS.md 7.2).
        const bool ok = calls_want == 1u && calls_have == 1u &&
                        receiver_want == want.va + offset + 4u &&
                        receiver_have == have.va + offset + 4u &&
                        argument_want == arg && argument_have == arg &&
                        marker_want == marker && marker_have == marker &&
                        answer_want == arg && answer_have == arg &&
                        kept_want == marker && kept_have == marker &&
                        want.at(offset) == 0xA5A5A5A5u &&
                        have.at(offset) == 0xA5A5A5A5u &&
                        want.at(offset + 4u) == 0xA5A5A5A5u &&
                        have.at(offset + 4u) == 0xA5A5A5A5u;
        // One grid point is one case: 2 offsets x 3 markers x 3 arguments = 18 of them.
        ExpectContract(totals, group, "self+0x40 marker/argument grid", ok);
        if (!ok && totals.mismatches <= kMaxPrint) {{
          std::printf("    self+%02X marker %08X arg %08X\\n", offset, marker, arg);
          std::printf("      ecx %08X/%08X (own %08X/%08X)\\n", receiver_want,
                      receiver_have, want.va + offset + 4u, have.va + offset + 4u);
          std::printf("      arg %08X/%08X marker %08X/%08X answer %08X/%08X\\n",
                      argument_want, argument_have, marker_want, marker_have,
                      answer_want, answer_have);
          std::printf("      kept %08X/%08X self %08X/%08X\\n", kept_want, kept_have,
                      want.at(offset), have.at(offset));
        }}
      }}
    }}
  }}
  // The slot and the callee's entry are put back before the comparator returns, so a later row
  // never observes this fixture's marker or this fixture's trap.
  {family['restore']}({callee:#010x}u, saved_entry);
  slot = saved_slot;
  return totals;
}}
"""


def gslot_probe(mode, dossier):
    """`VerifyPatchLayer`: the same hand-off, checked through the installed patch."""
    family = gslot_family(mode)
    va, name, spec = dossier["va"], dossier["name"], dossier["spec"]
    slot, callee, reset = spec["slot"], spec["callee"], family["reset"]
    marker, argument = family["marker"], family["argument"]
    return f"""      {{{va:#010x}u, "{name}",
       [&] {{
         // The body's whole subject is a fixed image word, so the fixture writes a marker into
         // the slot, redirects the callee's entry and reads the hand-off out of the trap's
         // globals: only the marker and the argument become tags, never an address.
         EnsureGuestHeap();
         GuestTebScope teb_scope;
         Scratch self(0x48u);
         for (uint32_t& word : self.words) {{
           word = 0xA5A5A5A5u;
         }}
         uint32_t& slot = guest::ref<uint32_t>({slot:#010x}u);
         const uint32_t saved_slot = slot;
         uint8_t saved_entry[5] = {{}};
         RedirectGuestEntry({callee:#010x}u, reinterpret_cast<uintptr_t>(&{family['trap']}),
                            saved_entry);
         slot = {marker:#010x}u;
         {reset}();
         const uint32_t answered = rc::guest_thiscall1({va:#010x}u)(self.va, {argument:#010x}u);
         const uint32_t calls = {family['hits_var']};
         const uint32_t receiver = {family['ecx_var']};
         const uint32_t argument = {family['a_var']};
         const uint32_t marker = {family['b_var']};
         const uint32_t kept = slot;
         const uint32_t untouched = self.at(0u);
         {family['restore']}({callee:#010x}u, saved_entry);
         slot = saved_slot;
         uint32_t acc = 0x6C5Cu;
         acc = acc * 131u + (calls == 1u ? 0x01u : 0xDEAD0001u);
         acc = acc * 131u + (receiver == self.va + 4u ? 0x02u : 0xDEAD0002u);
         acc = acc * 131u + (argument == {argument:#010x}u ? 0x03u : 0xDEAD0003u);
         acc = acc * 131u + (marker == {marker:#010x}u ? 0x04u : 0xDEAD0004u);
         acc = acc * 131u + (answered == {argument:#010x}u ? 0x05u : 0xDEAD0005u);
         acc = acc * 131u + (kept == {marker:#010x}u ? 0x06u : 0xDEAD0006u);
         acc = acc * 131u + (untouched == 0xA5A5A5A5u ? 0x07u : 0xDEAD0007u);
         return acc;
       }}}},
"""

def gslot_totals(dossier):
    return gslot_short(dossier["name"]) + "Totals"


def gslot_evidence(mode, dossier):
    """`evidence.md`: what the body does, the byte evidence, and the slot-fixture scheme."""
    family = gslot_family(mode)
    va, name, spec, size = dossier["va"], dossier["name"], dossier["spec"], dossier["size"]
    slot, callee = spec["slot"], spec["callee"]
    lines = [f"## EV-{dossier['ev']:04d} -- `{name}` (`{va:#010x}`)", "",
             f"Family `{family['label']}`, {size} bytes.", ""]
    lines += ssewave_wrap(
        f"The body is one of {family['hits']} that read the dword at "
        f"`{slot:#010x}` and hand it to {callee:#010x} with `ECX = self + 4`. The answer is "
        f"`[EBP+8]` and the epilogue is the 3-byte `RET 4`, so the member is `{family['abi']}` "
        f"and the receiver never changes. Thirteen instructions, and all but two runs of four "
        f"bytes are the family's shared text: what differs between members is the slot's dword "
        f"at `+0x4` and the callee's displacement at `+0x12`.",
        first="", then="")
    lines.append("")
    lines += ssewave_wrap(
        "The listing decides the push order, and it is not the order the annotation suggests: "
        "`push eax` (the slot's value) comes first and `push esi` (`[EBP+8]`) second, so the "
        "callee reads the argument from `[EBP+8]` and the slot's value from `[EBP+0xC]` -- "
        "`source_code/02_ghidra/decomp/FUN_001b5ee0.asm.txt` builds its container from that "
        "word, `FUN_001b5420.asm.txt` writes `[EBP+0xC]+0x10`. The two halves of the family "
        "differ only in which of the two translated callees they name (70 each, interleaved at "
        "stride 0x20); both are `kThiscall2` and both are already standing (EV-0427, EV-0428).",
        first="\n", then="")
    lines += ssewave_wrap(
        "ABI status, so a later reader does not take more from this page than the bytes carry: "
        "the member's own convention is observed -- all 140 bodies end in the 3-byte `C2 04 00` "
        "and ECX is the receiver, so `kThiscall1` is the epilogue's own word and the call site's "
        "single stack word at `[EBP+8]` confirms it -- and the callee's convention is observed "
        "where the callee lives, in its own `C2 08 00` (`kThiscall2`). Nothing in this family is "
        "inherited from a slot call: the call at `+0x11` is the direct `E8`, and the slot's "
        "dword travels as a data argument the callee reads from `[EBP+0xC]`, never as a target. "
        "The 22 `RCF_Obj_Forward*` thunks that `accel.py preflight` lists as `no epilogue "
        "reachable` are another family -- their VAs lie outside `0x002B50B0..0x002CE7A0` -- and "
        "they tail-jump into their target, so their `kThiscall1` is a HYPOTHESIS inherited from "
        "the target, tracked in TODO.md and never proof read out of the thunk itself.",
        first="\n", then="")
    if spec["pilot"]:
        table = [f"- `+{insn.address - va:#04x}` `{insn.mnemonic} {insn.op_str}`"
                 for insn in dossier["insns"]]
        lines += ["", "The pilot of its callee, so the family's decode in full:", ""] + table
    else:
        lines += ssewave_wrap(
            f"The decode, the comparator and the probe are the pilot's "
            f"({spec['pilot_va']:#010x}) with this member's slot and callee written in: "
            f"`{family['stem']}{slot:06X}_{va:X}` is generated, not read.",
            first="\n", then="")
    lines += ssewave_wrap(
        "The stand must not compare an address, and this body's whole subject is one, so the "
        f"fixture writes a marker ({family['marker']:#010x}, deliberately not the argument "
        f"{family['argument']:#010x}) into the slot before each side runs, redirects the "
        f"callee's entry to `{family['trap']}` (which keeps the receiver and both stack words "
        f"in four globals and answers {family['answer']:#010x}), and reads the hand-off back out "
        f"of those globals. Only the marker and the argument enter an expectation; the slot is "
        f"restored and the entry put back before the comparator returns, and the probe does the "
        f"same around the installed patch. The trap's answer is dead on both sides because "
        f"`mov eax, esi` overwrites it, which is also why it cannot leak into a result.",
        first="\n", then="")
    lines += ssewave_wrap(
        "Traps: the callee must never run (a marker in a pointer field faults), the slot address "
        "may appear in the comparator exactly once (the fixture's own load) and never inside an "
        "`ExpectContract` row, and the stand allocates nothing, so there is nothing to free and "
        "`kHeapDiagnosticFunctions` does not apply. The receiver block is filled `0xA5` and "
        "checked after both sides: a translation that stored through `self` would show there.",
        first="\n", then="")
    return "\n".join(lines) + "\n"


def gslot_todo(mode, dossier):
    """`todo.md`: the entry `book --target` inserts above the previous newest one."""
    family = gslot_family(mode)
    va, name, spec = dossier["va"], dossier["name"], dossier["spec"]
    lines = ssewave_wrap(
        f"EV-{dossier['ev']:04d} -- `{name}` (`{va:#010x}`, {dossier['size']} B): family "
        f"`{family['label']}`, slot `{spec['slot']:#010x}` at `+0x4`, callee "
        f"`{spec['callee']:#010x}` at `+0x12`. {len(dossier['insns'])} instructions, `RET 4`, "
        f"ECX is the object plus four. Generated by `accel.py gslotwave --family {mode}`: the "
        f"body, the comparator and the probe are the family's text and the slot is the only "
        f"thing written per member.",
        first="- [x] ", then="  ")
    lines += ssewave_wrap(
        "The stand writes a marker into the slot, traps the callee's entry and compares the "
        "hand-off, so no absolute address enters an expectation; both sides see the same "
        "fixture and the slot and the entry are restored afterwards. No defect found: no "
        "`EQUIVALENT?` case.",
        first="  ", then="  ")
    return "\n".join(lines) + "\n"


def gslot_mutate(mode, dossier):
    """`mutate.txt`: four `old=>new` rows, one per way this translation could be wrong."""
    family = gslot_family(mode)
    spec = dossier["spec"]
    slot, callee, add = spec["slot"], spec["callee"], family["self_add"]
    rows = [
        (f"guest::ref<uint32_t>({slot:#010x}u)",
         f"guest::ref<uint32_t>({(slot + 4) & 0xFFFFFFFF:#010x}u)"),
        (f"self_va + {add}u, arg_va",
         f"self_va + {add + 4}u, arg_va"),
        (f"self_va + {add}u, arg_va, guest::ref<uint32_t>({slot:#010x}u)",
         f"arg_va, self_va + {add}u, guest::ref<uint32_t>({slot:#010x}u)"),
        ("return arg_va;", "return 0u;"),
    ]
    return "\n".join(f"{old}=>{new}" for old, new in rows) + "\n"


def gslot_files(mode, dossier):
    return {
        "body.cpp": "\n".join(dossier["body"]) + "\n",
        "comparator.cpp": gslot_comparator(mode, dossier),
        "probe.cpp": gslot_probe(mode, dossier),
        "evidence.md": gslot_evidence(mode, dossier),
        "todo.md": gslot_todo(mode, dossier),
        "mutate.txt": gslot_mutate(mode, dossier),
    }


def gslot_verify(mode, dossier):
    """`(file, problem)` for every static objection the lane can raise without a build."""
    family = gslot_family(mode)
    va, name, spec = dossier["va"], dossier["name"], dossier["spec"]
    slot, callee, short = spec["slot"], spec["callee"], gslot_short(name)
    files = gslot_files(mode, dossier)
    out = []

    for index, line in enumerate(files["body.cpp"].split("\n")):
        if len(line) > 96:
            out.append(("body.cpp", f"line {index + 1} is {len(line)} columns"))
    body = files["body.cpp"]
    for needle in (f"{slot:#010x}u", f"{callee:#010x}u",
                   f"self_va + {family['self_add']}u", "return arg_va;",
                   "guest::ref<uint32_t>(", "guest_thiscall2("):
        if needle not in body:
            out.append(("body.cpp", f"the body never mentions `{needle}`"))

    comparator = files["comparator.cpp"]
    code = [line for line in comparator.split("\n")
            if line.strip() and not line.lstrip().startswith("//")]
    hits = [line for line in code if f"{slot:#010x}u" in line]
    if len(hits) != 1:
        out.append(("comparator.cpp", f"the slot's address appears in {len(hits)} code lines, "
                                      f"not the one fixture load"))
    for line in code:
        if "ExpectContract" in line and f"{slot:#010x}u" in line:
            out.append(("comparator.cpp", f"the slot's address is an expectation: `{line}`"))
    for needle in (f"Compare{short}(", f"RedirectGuestEntry({callee:#010x}u",
                   f"{family['restore']}({callee:#010x}u, saved_entry);",
                   f"slot = saved_slot;", f"{family['reset']}();",
                   "calls_want == 1u", "receiver_want == want.va + offset + 4u",
                   "argument_want == arg", "marker_want == marker",
                   "answer_want == arg", "kept_want == marker",
                   "want.at(offset) == 0xA5A5A5A5u", "have.at(offset + 4u) == 0xA5A5A5A5u"):
        if comparator.count(needle) == 0:
            out.append(("comparator.cpp", f"the comparator never mentions `{needle}`"))
    problems = ssewave_code_line_problems("comparator.cpp", comparator)
    if problems:
        out.append(("comparator.cpp", problems[0]))

    probe = files["probe.cpp"]
    if PROBE_ENTRY.search(probe) is None:
        out.append(("probe.cpp", "the probe row does not start the way `VerifyPatchLayer` reads"))
    probe_code = [line for line in probe.split("\n")
                  if line.strip() and not line.lstrip().startswith("//")]
    if len([line for line in probe_code if f"{slot:#010x}u" in line]) != 1:
        out.append(("probe.cpp", "the slot's address is not exactly one fixture load"))
    for needle in (f"{va:#010x}u", "guest_thiscall1(", f"{family['reset']}();",
                   f"{family['restore']}({callee:#010x}u, saved_entry);", "slot = saved_slot;",
                   "0xDEAD0007u"):
        if probe.count(needle) == 0:
            out.append(("probe.cpp", f"the probe never mentions `{needle}`"))
    problems = ssewave_probe_text_problems(probe, dossier)
    if problems:
        out.append(("probe.cpp", problems[0]))

    for kind, text, first, needle in (("evidence.md", files["evidence.md"], "## EV-",
                                       f"{slot:#010x}"),
                                      ("todo.md", files["todo.md"], "- [x] EV-", f"{va:#010x}")):
        lines = text.split("\n")
        if not lines[0].startswith(first):
            out.append((kind, f"the first line is not `{first}`"))
        if f"EV-{dossier['ev']:04d}" not in lines[0]:
            out.append((kind, "the first line does not name its own EV id"))
        if needle not in text:
            out.append((kind, f"never mentions `{needle}`"))
        for index, line in enumerate(lines):
            if len(line) > 100:
                out.append((kind, f"line {index + 1} is {len(line)} columns"))

    body_lines = files["body.cpp"]
    for old, new in [row.split("=>", 1) for row in files["mutate.txt"].split("\n") if row]:
        if body_lines.count(old) != 1:
            out.append(("mutate.txt", f"`{old}` occurs {body_lines.count(old)} times in the body"))
        if old == new:
            out.append(("mutate.txt", f"`{old}` is its own replacement"))
    if len([row for row in files["mutate.txt"].split("\n") if row]) != 4:
        out.append(("mutate.txt", "not the four semantic mutations"))
    return out


def gslot_write(mode, dossier):
    """Writes the six dossier files and re-reads each one, like `wave_write` does."""
    directory = WORK / f"{dossier['va']:08x}"
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in gslot_files(mode, dossier).items():
        path = directory / name
        write_text(path, text)
        if path.read_text(encoding="utf-8") != text:
            raise SystemExit(f"accel.py: {path} did not round-trip")
        written.append(str(path.relative_to(ROOT)))
    return written


def gslot_plan(mode, items, census, refused, error):
    """The dry table: what the bytes gave, what the family declared, and what was refused."""
    family = gslot_family(mode)
    text = census.get("text_hits", 0)
    print(f"[gslotwave:{mode}] {family['label']}: the 29-byte mask hits {text} time(s) in "
          f"`.text`; the family declares {family['hits']} member(s)")
    for callee, count in family["callees"]:
        have = census.get("per_callee", {}).get(callee, 0)
        print(f"[gslotwave:{mode}] callee {callee:#010x}: {have} member(s), declared {count}, "
              f"pilot {census.get('pilot', {}).get(callee, 0):#010x}")
    print(f"[gslotwave:{mode}] distinct slots: {len(census.get('slots', ()))} "
          f"(declared {family['slots']}); `add ecx` immediates: "
          f"{sorted(census.get('bump', {}).items())}")
    slots = sorted(census.get("slots", ()))
    if slots:
        print(f"[gslotwave:{mode}] slot range {slots[0]:#010x}..{slots[-1]:#010x}")
    print(f"[gslotwave:{mode}] the report this lane had to reproduce said "
          f"`{family['census']}`: {text} hits agree, the distinct-slot and callee counts do not "
          f"({len(slots)} slots, {len(census.get('per_callee', {}))} callees)")
    if error:
        print(f"[gslotwave:{mode}] REFUSED: {error}", file=sys.stderr)
        return 2
    for va, reason in refused:
        print(f"[gslotwave:{mode}] refused {va:#010x}: {reason}", file=sys.stderr)
    print(f"[gslotwave:{mode}] {len(items)} body(ies) selected"
          + (f" (limit {len(items)})" if items else ""))
    for item in items:
        dossier = item["dossier"]
        spec = dossier["spec"]
        print(f"[gslotwave:{mode}]   {dossier['va']:#010x} EV-{dossier['ev']:04d} "
              f"{dossier['name']}: slot {spec['slot']:#010x}, callee {spec['callee']:#010x}, "
              f"pilot {'yes' if spec['pilot'] else 'no'}")
    return 0


# `cycle.stand_templates` derives the totals row from the epilogue: `RET 4` with ECX is
# `__thiscall`, and the derived entry is a raw cast to `Thiscall1Fn`. A raw cast puts the word
# in EDX while the guest body reads it off the stack, so the original would be measured on a
# call nobody made -- EV-1865 saw `[esp+4]` arrive as 0x082F0000 instead of the argument. The
# adapter `MakeThiscall1Caller` pushes EDX and calls the body, which is the form every
# `kThiscall1` row of `diff.cpp` already spells by hand.
_GSLOT_BASE_TEMPLATES = cycle.stand_templates


def gslot_templates(info):
    """`cycle.stand_templates` with the totals row corrected for `kThiscall1`."""
    tpl = _GSLOT_BASE_TEMPLATES(info)
    if tpl is None:
        return None
    tpl["totals_row"] = (f"  const Totals {tpl['totals']} = {tpl['comparator_name']}(\n"
                         f"      reinterpret_cast<Thiscall1Fn>(MakeThiscall1Caller("
                         f"0x{info['va']:08X}u)));")
    return tpl


class gslot_stand_shim:
    """Installs `gslot_templates` for the length of a batch, then puts the original back.

    `ssewave_place` and `ssewave_rehearse` call `cycle.stand_templates` themselves, and the
    correction has to reach `wire_text`: the totals row is the one thing this lane cannot work
    around from a dossier.
    """

    def __enter__(self):
        self.saved = cycle.stand_templates
        cycle.stand_templates = gslot_templates
        return self

    def __exit__(self, *_exc):
        cycle.stand_templates = self.saved
        return False


def gslot_ctor_regex():
    """`(compiled mask, wildcard indices)` for the `ctor` shape."""
    tokens = GSLOT_CTOR_MASK.split()
    parts = [b"." if token == "??" else re.escape(bytes([int(token, 16)])) for token in tokens]
    return re.compile(b"".join(parts), re.S), {i for i, t in enumerate(tokens) if t == "??"}


def gslot_ctor_members():
    """`(members, refused, hits)`: the `ctor` shape re-derived from the image.

    Membership is the mask; being *the same body* is Capstone agreeing on the 16 instructions,
    the two call targets and the `RET 4`. Nothing here places a translation -- this is the
    parameter table the lane refuses on until a fixture exists for both sides of the branch.
    """
    section, text = gslot_text()
    decode = disassembler()
    if section is None or not decode:
        return None, [], 0
    md = decode[0]
    rows = gslot_csv()
    regex, _wild = gslot_ctor_regex()
    hits = list(regex.finditer(text))
    members, refused = [], []
    for match in hits:
        va = section["va"] + match.start()
        raw = match.group(0)
        size = rows.get(va)
        if size != len(raw):
            refused.append((va, ("the mask hits inside a %d-byte body" % size if size is not None
                                 else "the mask hits bytes the CSV does not call a function")))
            continue
        insns = list(md.disasm(raw, va))
        if len(insns) != 16 or sum(insn.size for insn in insns) != len(raw):
            refused.append((va, f"the body decodes to {len(insns)} instruction(s), not 16"))
            continue
        calls = wave_calls(insns)
        if calls != ((6, 0x001B7BC0), (10, 0x000FC5B0)):
            refused.append((va, f"the body calls {calls}, not the `ctor` pair"))
            continue
        members.append({"va": va, "size": size, "raw": raw,
                        "slot": int.from_bytes(raw[8:12], "little"),
                        "slot_imm": int.from_bytes(raw[12:16], "little"),
                        "vtable": int.from_bytes(raw[18:22], "little"),
                        "ctor": calls[0][1], "free": calls[1][1],
                        "test": raw[28], "branch": insns[7].op_str, "ctor_insns": insns})
    return members, refused, len(hits)


def gslot_ctor_census():
    """Print the `ctor` family's parameter table and refuse to place anything."""
    members, refused, hits = gslot_ctor_members()
    if members is None:
        print("[gslotwave:ctor] refused: the image or Capstone is missing", file=sys.stderr)
        return 2
    print(f"[gslotwave:ctor] mask hits {hits}, {len(members)} member(s), "
          f"{len(refused)} refused")
    for va, reason in refused:
        print(f"[gslotwave:ctor] refused {va:#010x}: {reason}", file=sys.stderr)
    if not members:
        print("[gslotwave:ctor] refused: the mask matches nothing", file=sys.stderr)
        return 2
    known = cycle.translations()
    print("[gslotwave:ctor]   va         slot       <- imm   vtable [esi] <- imm   "
          "ctor        free        test/je")
    for spec in members:
        status = "translated" if spec["ctor"] in known else "UNTRANSLATED"
        print(f"[gslotwave:ctor] {spec['va']:#010x}  {spec['slot']:#010x}  "
              f"{spec['slot_imm']:#010x}   {spec['vtable']:#010x}          "
              f"{spec['ctor']:#010x}  {spec['free']:#010x}  {spec['test']:#04x} {status}")
    slots = {spec["slot"] for spec in members}
    vtables = {spec["vtable"] for spec in members}
    imm = {spec["slot_imm"] for spec in members}
    ctors = {spec["ctor"] for spec in members}
    frees = {spec["free"] for spec in members}
    tests = {(spec["test"], spec["branch"]) for spec in members}
    values = sorted(spec["va"] for spec in members)
    steps = {}
    for a, b in zip(values, values[1:]):
        steps[b - a] = steps.get(b - a, 0) + 1
    offsets = set()
    for start, stop, _name in GSLOT_CTOR_FIELDS:
        offsets |= set(range(start, stop))
    base = members[0]["raw"]
    outside = [(spec["va"], offset) for spec in members for offset in range(spec["size"])
               if spec["raw"][offset] != base[offset] and offset not in offsets]
    print(f"[gslotwave:ctor] size {sorted({s['size'] for s in members})}, "
          f"instructions {sorted({len(s['ctor_insns']) for s in members})}, "
          f"abi kThiscall1 (`RET 4`), answer `[ECX]` = self")
    print(f"[gslotwave:ctor] slot {len(slots)} distinct ({min(slots):#010x}..{max(slots):#010x}), "
          f"the slot's immediate {sorted(imm)}, vtable {len(vtables)} distinct")
    print(f"[gslotwave:ctor] ctor {[hex(c) for c in ctors]}, free {[hex(f) for f in frees]}, "
          f"test/je {sorted(tests)}")
    print(f"[gslotwave:ctor] va {values[0]:#010x}..{values[-1]:#010x}, stride "
          f"{sorted(steps.items(), key=lambda kv: -kv[1])[:3]}")
    for callee in sorted(ctors | frees):
        what = ("translated " + known[callee]["name"]) if callee in known else "UNTRANSLATED"
        print(f"[gslotwave:ctor] {callee:#010x} {what}")
    if outside:
        print(f"[gslotwave:ctor] refused: {len(outside)} byte(s) differ outside the declared "
              f"fields, first at {outside[0][0]:#010x}+{outside[0][1]}", file=sys.stderr)
        return 2
    print("[gslotwave:ctor] shape single: every difference lies in the slot, the vtable "
          "immediate or the two rel32 displacements")
    print(f"[gslotwave:ctor] refused: {GSLOT_CTOR_NOTE}", file=sys.stderr)
    return 2


def cmd_gslotwave(args):
    mode = "slot" if args.family == "forwarder" else args.family
    if mode == "ctor":
        return gslot_ctor_census()
    if mode not in GSLOT_FAMILIES:
        print(f"[gslotwave] refused --family {mode}: {GSLOT_CTOR_NOTE}", file=sys.stderr)
        return 2
    family = gslot_family(mode)
    if family["trap"] not in read_text(DIFF_INTERNAL):
        print(f"[gslotwave] refused: `{family['trap']}` is not in {DIFF_INTERNAL.name}, and the "
              f"family's fixture cannot run the original bytes without it", file=sys.stderr)
        return 2
    specs, error, census = gslot_scan(mode)
    refused = list(census.get("refused", ()))
    items = []
    if not error:
        known = cycle.translations()
        used = set(known)
        only = {item.strip() for item in (args.only or "").split(",") if item.strip()}
        start = args.ev if args.ev is not None else args.ev_first
        taken = ssewave_existing_ids()
        if start is None:
            start = (max(taken) + 1) if taken else 1
        index = 0
        pilots = {}
        for spec in specs:
            va = spec["va"]
            if only and f"{va:#010x}" not in only and f"{va:X}" not in only:
                continue
            if va in known:
                refused.append((va, "already translated"))
                continue
            insns = wave_decode(va)
            problem = gslot_check(mode, spec, insns)
            if problem:
                refused.append((va, problem))
                continue
            name = f"{family['stem']}{spec['slot']:06X}_{va:X}"
            while name in used:
                name += "X"
            used.add(name)
            ev = start + index
            if ev in taken:
                print(f"[gslotwave] refused: EV-{ev:04d} is already in EVIDENCE.md; pass --ev or "
                      f"a free --ev-first", file=sys.stderr)
                return 2
            index += 1
            dossier = {"va": va, "size": spec["size"], "insns": insns, "spec": spec,
                       "family": mode, "ns": family["ns"], "name": name, "ev": ev,
                       "proto": gslot_proto(name), "summary": gslot_summary(mode, spec),
                       "abi": family["abi"], "body": gslot_body(mode, spec, name),
                       "shape": {"pops": 1}, "totals": None}
            dossier["decl"] = gslot_decl(mode, dossier)
            dossier["totals"] = gslot_totals(dossier)
            items.append({"va": va, "name": name, "size": spec["size"], "dossier": dossier,
                          "ev": ev, "abi": family["abi"], "ns": family["ns"],
                          "proto": dossier["proto"], "summary": dossier["summary"]})
            pilots.setdefault(spec["callee"], dossier)
        for item in items:
            callee = item["dossier"]["spec"]["callee"]
            item["dossier"]["pilot_ev"] = pilots[callee]["ev"]
        if args.ns:
            for item in items:
                item["dossier"]["ns"] = args.ns
                item["ns"] = args.ns
        if args.name:
            if len(items) != 1:
                print(f"[gslotwave] refused: `--name` needs one selected body, {len(items)} are "
                      f"selected", file=sys.stderr)
                return 2
            items[0]["name"] = args.name
            items[0]["dossier"]["name"] = args.name
            items[0]["proto"] = gslot_proto(args.name)
            items[0]["dossier"]["decl"] = gslot_decl(mode, items[0]["dossier"])
            items[0]["dossier"]["body"] = gslot_body(mode, items[0]["dossier"]["spec"],
                                                     args.name)
            items[0]["dossier"]["totals"] = gslot_totals(items[0]["dossier"])
        if args.limit:
            items = items[:args.limit]
    code = gslot_plan(mode, items, census, refused, error)
    if error or code:
        return code
    for item in items:
        dossier = item["dossier"]
        problems = gslot_verify(mode, dossier)
        if problems:
            for kind, problem in problems:
                print(f"[gslotwave:{mode}] {dossier['va']:#010x} {dossier['name']}: {kind}: "
                      f"{problem}", file=sys.stderr)
            return 2
    if args.dry_run or args.rehearse:
        if args.rehearse:
            with gslot_stand_shim():
                return ssewave_rehearse(items, f"gslotwave:{mode}",
                                        comparator_fn=lambda d: gslot_comparator(mode, d),
                                        probe_fn=lambda d: gslot_probe(mode, d))
        return 0
    for item in items:
        for path in gslot_write(mode, item["dossier"]):
            print(f"[gslotwave:{mode}] wrote {path}")
    if args.dossier_only:
        return 0
    if not args.apply:
        print(f"[gslotwave:{mode}] dry: {len(items)} dossier(s) written, nothing placed. "
              f"Pass --apply to scaffold, fill and stand the crop")
        return 0
    with gslot_stand_shim():
        return ssewave_place(items, book=args.book, label=f"gslotwave:{mode}",
                             comparator_fn=lambda d: gslot_comparator(mode, d),
                             probe_fn=lambda d: gslot_probe(mode, d))


def cmd_wavef(args):
    return cmd_wavefamily(args, "f")


def cmd_wavea(args):
    return cmd_wavefamily(args, "a")


# ---------------------------------------------------------------------------------------------
# wavee -- the `slot-publish` family: one 0x6C container, two image slots, one derived vtable.
#
# `55 8B EC 56 6A 00 6A 6C E8 <rel32> 8B F0 83 C4 08 85 F6 74 <rel8> 8B 45 08 50 8B CE
#  E8 <rel32> C7 46 68 00 00 00 00 89 35 <slot1> C7 06 <vtable> 89 35 <slot2> 5E 5D C3
#  C7 05 <slot2> 00 00 00 00 5E 5D C3` is 74 bytes and 25 instructions: allocate 0x6C through
# 0x000FC570, construct the 0x003F0B98 container in it with 0x001B7CD0 and the text at `[EBP+8]`,
# clear `+0x68`, publish the block into the first slot, stamp the vtable into `[block]`, mirror the
# block into the second slot, answer the constructor's own answer; and on allocation failure clear
# the second slot only and answer 0. What varies between members is the two slot addresses, the
# vtable word and two `rel32` displacements -- everything else is shared text.
#
# The stand is why this lane exists. The body allocates, so the fixture must free (a leak in a
# 70-member comparator would be the stand's own defect) and the teardown is the container's, not
# the block's: `wavee_stand::Release` in `diff_internal.h` frees the grown name buffer and the four
# sentinel nodes before the block. Both sides are handed a name that lives in a guest block, so no
# address enters an expectation; the two slots are marked before each run and restored after it,
# and the allocation-failure arm is reached by redirecting the allocator's entry to a stub that
# answers zero, which is the only way to run that branch of the original bytes.
# ---------------------------------------------------------------------------------------------

WAVEE_FAMILY = {
    "size": 74,
    "pilot": 0x002B3400,
    "hits": 70,
    "alloc": 0x000FC570,
    "ctor": 0x001B7CD0,
    "block": 0x6C,
    "range": (0x002B3400, 0x002CDBD0),
    "data": (0x00440000, 0x004A0000),
    "text": (0x00400000, 0x00410000),
    "ns": "stl",
    "stem": "RCF_Stl_PublishSlot",
    "abi": "kCdecl",
    "label": "slot-publish",
    "argument": "name_va",
}

WAVEE_MASK = (
    "55 8B EC 56 6A 00 6A 6C E8 ?? ?? ?? ?? 8B F0 83 C4 08 85 F6 74 ?? "
    "8B 45 08 50 8B CE E8 ?? ?? ?? ?? C7 46 68 00 00 00 00 89 35 ?? ?? ?? ?? "
    "C7 06 ?? ?? ?? ?? 89 35 ?? ?? ?? ?? 5E 5D C3 C7 05 ?? ?? ?? ?? 00 00 00 00 5E 5D C3")

# The seven runs the family varies. Four are immediates the body stores, three are relative
# operands (the two `rel32` displacements and the `je`'s `rel8`).
WAVEE_WATCH = ((0x09, 0x0D), (0x15, 0x16), (0x1D, 0x21), (0x2A, 0x2E), (0x30, 0x34),
               (0x36, 0x3A), (0x3F, 0x43))
WAVEE_FIELDS = ((0x2A, 4, "slot1"), (0x30, 4, "vtable"), (0x36, 4, "slot2"),
                (0x3F, 4, "slot2_fail"))

WAVEE_CENSUS_NOTE = (
    "the family is named for what it does with the container: it publishes the same 0x6C block "
    "into two image slots and stamps a vtable that is derived from the first slot's address")


def wavee_pattern():
    """`(bytes, wildcard indices)` from the family's mask text."""
    tokens = WAVEE_MASK.split()
    pattern, wild = bytearray(), []
    for index, token in enumerate(tokens):
        if token in ("??", "**"):
            pattern.append(0)
            wild.append(index)
            continue
        pattern.append(int(token, 16))
    return bytes(pattern), tuple(wild)


def wavee_field(raw, start, width):
    """The dword a member writes, straight out of its bytes."""
    return int.from_bytes(raw[start:start + width], "little")


def wavee_mov_word(insn):
    """`(operand, value)` for `mov dword ptr [X], <immediate>`, else None."""
    if insn is None or insn.mnemonic != "mov":
        return None
    match = re.fullmatch(r"dword ptr \[([^\]]+)\], (0x[0-9a-f]+|\d+)", insn.op_str)
    if match is None:
        return None
    return " ".join(match.group(1).split()), int(match.group(2), 0)


def wavee_mov_slot(insn):
    """The address of a `mov dword ptr [X], esi` store, else None."""
    if insn is None or insn.mnemonic != "mov":
        return None
    match = re.fullmatch(r"dword ptr \[(0x[0-9a-f]+)\], esi", insn.op_str)
    return int(match.group(1), 16) if match else None


def wavee_check(spec):
    """`None` or the reason this hit is not the family's shape, instruction by instruction.

    The mask decides membership; the decode decides whether the member is the *same* body. The
    two parameters are read twice on purpose: the mask parses the slots and the vtable out of the
    raw bytes, and Capstone has to agree on all four immediates, so a mask that shifted by a byte
    cannot quietly register a body whose slots are somewhere else.
    """
    insns = wave_decode(spec["va"])
    if insns is None:
        return "the body is not mapped as a function, so it cannot be scaffolded"
    total = sum(insn.size for insn in insns)
    if total != WAVEE_FAMILY["size"]:
        return f"the body decodes to {total} bytes, not {WAVEE_FAMILY['size']}"
    if len(insns) != 25:
        return f"the body decodes to {len(insns)} instructions, not 25"
    declared = ((5, WAVEE_FAMILY["alloc"]), (13, WAVEE_FAMILY["ctor"]))
    calls = wave_calls(insns)
    if calls != declared:
        return f"the body calls {calls}, not {declared}"
    head = insns[0]
    if head.mnemonic != "push" or head.op_str != "ebp" or head.size != 1:
        return f"`+0x0` decodes as `{head.mnemonic} {head.op_str}`, not `push ebp`"
    frame = insns[1]
    if frame.mnemonic != "mov" or " ".join(frame.op_str.split()) != "ebp, esp":
        return f"`+0x1` decodes as `{frame.mnemonic} {frame.op_str}`, not `mov ebp, esp`"
    if insns[3].mnemonic != "push" or int(insns[3].op_str, 0) != 0:
        return f"`+0x3` decodes as `{insns[3].mnemonic} {insns[3].op_str}`, not `push 0`"
    if insns[4].mnemonic != "push" or int(insns[4].op_str, 0) != WAVEE_FAMILY["block"]:
        return (f"`+0x4` decodes as `{insns[4].mnemonic} {insns[4].op_str}`, not the 0x6C "
                f"allocation")
    branch = insns[9]
    try:
        target = int(branch.op_str, 16)
    except ValueError:
        return f"`+0x14` decodes as `{branch.mnemonic} {branch.op_str}`, not a branch"
    if branch.mnemonic != "je" or target != spec["va"] + 0x3D:
        return (f"`+0x14` decodes as `{branch.mnemonic} {branch.op_str}` "
                f"({target:#010x}), not the `je` to this member's fail arm "
                f"({spec['va'] + 0x3D:#010x})")
    argument = insns[10]
    if argument.mnemonic != "mov" or "ebp + 8]" not in argument.op_str:
        return f"`+0x16` decodes as `{argument.mnemonic} {argument.op_str}`, not `[EBP+8]`"
    receiver = insns[12]
    if receiver.mnemonic != "mov" or " ".join(receiver.op_str.split()) != "ecx, esi":
        return (f"`+0x1A` decodes as `{receiver.mnemonic} {receiver.op_str}`, not the receiver "
                f"the constructor takes in ECX")
    clear = wavee_mov_word(insns[14])
    if clear is None or clear != ("esi + 0x68", 0):
        return (f"`+0x23` decodes as `{insns[14].mnemonic} {insns[14].op_str}`, not "
                f"`mov dword ptr [esi + 0x68], 0`")
    first = wavee_mov_slot(insns[15])
    if first != spec["slot1"]:
        return (f"`+0x25` decodes as `{insns[15].mnemonic} {insns[15].op_str}`, and the bytes "
                f"give the slot {spec['slot1']:#010x}")
    stamp = wavee_mov_word(insns[16])
    if stamp is None or stamp != ("esi", spec["vtable"]):
        return (f"`+0x2A` decodes as `{insns[16].mnemonic} {insns[16].op_str}`, and the bytes "
                f"give the vtable {spec['vtable']:#010x} stored at `[ESI]`")
    second = wavee_mov_slot(insns[17])
    if second != spec["slot2"]:
        return (f"`+0x30` decodes as `{insns[17].mnemonic} {insns[17].op_str}`, and the bytes "
                f"give the slot {spec['slot2']:#010x}")
    for index in (18, 19, 22, 23):
        if insns[index].mnemonic != "pop" or insns[index].op_str not in ("esi", "ebp"):
            return f"`+{index}` decodes as `{insns[index].mnemonic} {insns[index].op_str}`"
    for index in (20, 24):
        if insns[index].mnemonic != "ret" or insns[index].size != 1:
            return (f"instruction {index} is `{insns[index].mnemonic} "
                    f"{insns[index].op_str}` of {insns[index].size} byte(s), not a bare `ret` — "
                    f"the member is not `{WAVEE_FAMILY['abi']}`")
    fail = wavee_mov_word(insns[21])
    if fail is None or fail != (f"0x{spec['slot2_fail']:x}", 0):
        return (f"`+0x3D` decodes as `{insns[21].mnemonic} {insns[21].op_str}`, and this member "
                f"clears {spec['slot2_fail']:#010x} with a zero")
    return None


def wavee_scan():
    """`(specs, error, census)`: every member with its four immediates, re-derived from bytes."""
    family = WAVEE_FAMILY
    pattern, wild = wavee_pattern()
    if len(pattern) != family["size"]:
        return None, f"the mask is {len(pattern)} bytes, not {family['size']}", {}
    expected = set()
    for start, stop in WAVEE_WATCH:
        expected |= set(range(start, stop))
    if set(wild) != expected:
        return None, ("the mask's wildcards are not exactly the four immediates and the three "
                      "relative operands"), {}
    pilot = wave_body_bytes(family["pilot"], family["size"])
    for index, byte in enumerate(pattern):
        if index not in expected and byte != pilot[index]:
            return None, (f"the mask's byte at `+{index:#04x}` is {byte:#04x} and the pilot has "
                          f"{pilot[index]:#04x}"), {}
    section, text = gslot_text()
    if section is None:
        return None, "the image has no `.text` section", {}
    regex = re.compile(b"".join(b"." if index in wild else re.escape(bytes([byte]))
                                for index, byte in enumerate(pattern)), re.S)
    rows = gslot_csv()
    specs, refused = [], []
    for match in regex.finditer(text):
        va = section["va"] + match.start()
        raw = match.group(0)
        size = rows.get(va)
        if size != family["size"]:
            reason = ("the mask hits inside a %d-byte body" % size if size is not None else
                      "the mask hits bytes the CSV does not call a function")
            refused.append((va, reason))
            continue
        spec = {"va": va, "size": family["size"], "raw": raw}
        for start, width, key in WAVEE_FIELDS:
            spec[key] = wavee_field(raw, start, width)
        problems = []
        if spec["slot2"] != spec["slot2_fail"]:
            problems.append(f"the fail arm clears {spec['slot2_fail']:#010x} and the success arm "
                            f"publishes into {spec['slot2']:#010x}: two different slots")
        if spec["slot1"] == spec["slot2"]:
            problems.append(f"both arms publish into {spec['slot1']:#010x}")
        for key in ("slot1", "slot2"):
            if spec[key] % 4 or not family["data"][0] <= spec[key] < family["data"][1]:
                problems.append(f"`{key}` {spec[key]:#010x} is not a dword in `.data`")
        if spec["vtable"] % 4 or not family["text"][0] <= spec["vtable"] < family["text"][1]:
            problems.append(f"`vtable` {spec['vtable']:#010x} is not a dword in `.rdata`")
        if problems:
            refused.extend((va, problem) for problem in problems)
            continue
        problem = wavee_check(spec)
        if problem:
            refused.append((va, problem))
            continue
        specs.append(spec)
    if not specs:
        return None, "the mask matches nothing in `.text`", {"refused": refused}
    census = {"mask_hits": len(specs) + len(refused), "refused": refused}
    for start, _width, key in WAVEE_FIELDS:
        values = [spec[key] for spec in specs]
        census[key] = len(set(values))
        if len(set(values)) != len(values):
            duplicates = sorted({value for value in values if values.count(value) > 1})
            return None, (f"`{key}` is not distinct across the crop: "
                          f"{', '.join(f'{value:#010x}' for value in duplicates[:8])}"), census
    if len(specs) != family["hits"]:
        return None, (f"the mask matches {len(specs)} bodies, not the {family['hits']} this lane "
                      f"declares"), census
    vasm = [spec["va"] for spec in specs]
    census["range"] = (min(vasm), max(vasm))
    if census["range"] != family["range"]:
        return None, (f"the crop spans {census['range'][0]:#010x}..{census['range'][1]:#010x}, "
                      f"not {family['range'][0]:#010x}..{family['range'][1]:#010x}"), census
    census["stride"] = {}
    for left, right in zip(vasm, vasm[1:]):
        census["stride"][right - left] = census["stride"].get(right - left, 0) + 1
    return specs, None, census


def wavee_name(spec):
    return f"{WAVEE_FAMILY['stem']}{spec['slot1']:06X}_{spec['va']:X}"


def wavee_proto(name):
    return f"uint32_t __cdecl {name}(uint32_t name_va)"


def wavee_summary(spec):
    return (f"`slot-publish`: allocates the 0x6C container through 0x000fc570, constructs it with "
            f"0x001b7cd0, clears `+0x68`, publishes the block into `{spec['slot1']:#010x}` with the "
            f"vtable `{spec['vtable']:#010x}` stamped at `[block]` and mirrors it into "
            f"`{spec['slot2']:#010x}`; the allocation failure clears that second slot only.")


def wavee_comment(spec):
    """The comment a generated body opens with: this member's own four immediates."""
    return [
        f"// 0x{spec['va']:08x}: slot-publish. Allocates `0x6C` through 0x000fc570, hands the",
        f"// block and `[EBP+8]` to 0x001b7cd0, clears `+0x68`, publishes the block into",
        f"// {spec['slot1']:#010x}, stamps the vtable {spec['vtable']:#010x} into `[block]`, mirrors the block",
        f"// into {spec['slot2']:#010x} and answers what the constructor answered; on allocation",
        f"// failure it clears {spec['slot2_fail']:#010x} only. 74 bytes, 25 instructions.",
    ]


def wavee_body(spec, name):
    """The body lines: one store per instruction, in the instruction's own order."""
    lines = wavee_comment(spec)
    lines += [
        "// The allocator is called through its own entry, not through `crt::RCF_Crt_Alloc`: the",
        "// stand redirects 0x000fc570 to reach the fail arm, and a call to the C++ name would not",
        "// see that redirect (the same reason `obj_dtor2b2270.cpp` calls its own entry).",
        "using AllocFn = uint32_t(__cdecl*)(uint32_t, uint32_t);",
        "const uint32_t block = reinterpret_cast<AllocFn>(",
        f"    static_cast<uintptr_t>({WAVEE_FAMILY['alloc']:#010x}u))"
        f"({WAVEE_FAMILY['block']:#04x}u, 0u);",
        "if (block == 0u) {",
        f"  guest::ref<uint32_t>({spec['slot2_fail']:#010x}u) = 0u;  // `+0x3D`, the fail arm",
        "  return 0u;",
        "}",
        "const uint32_t created = rc::obj::RCF_Obj_Construct3F0B98(block, name_va);  // `+0x1C`",
        "guest::ref<uint32_t>(block + 0x68u) = 0u;                  // `+0x21`",
        f"guest::ref<uint32_t>({spec['slot1']:#010x}u) = block;  // `+0x28`",
        f"guest::ref<uint32_t>(block) = {spec['vtable']:#010x}u;  // `+0x2E`",
        f"guest::ref<uint32_t>({spec['slot2']:#010x}u) = block;  // `+0x34`",
        "return created;                        // EAX is still the constructor's answer",
    ]
    return lines


def wavee_decl(dossier):
    """The `--proto` scaffold takes: one line, terminated, with the EV in the trailing comment."""
    spec, name, ev = dossier["spec"], dossier["name"], dossier["ev"]
    return (f"uint32_t __cdecl {name}(uint32_t name_va);  // {spec['va']:#010x} -- EV-{ev:04d} --"
            f" slot-publish into {spec['slot1']:#010x} and {spec['slot2']:#010x}.")


def wavee_comparator(dossier):
    spec, name, ev = dossier["spec"], dossier["name"], dossier["ev"]
    short = wave_short(name)
    runs = ", ".join(f"{slot:#010x}" for slot in
                     (spec["slot1"], spec["slot2"], spec["vtable"]))
    return f"""// EV-{ev:04d}: the `slot-publish` family at {spec['va']:#010x}. Two runs of this comparator are
// the family's whole contract: the container the allocation answers is constructed, cleared at
// `+0x68`, published into {spec['slot1']:#010x}, stamped with the vtable {spec['vtable']:#010x},
// mirrored into {spec['slot2']:#010x} and answered; and a failed allocation clears
// {spec['slot2_fail']:#010x} only, leaving the first slot alone and answering zero. The block is
// built by the body's own call, so the fixture frees what it built and never frees a node the
// body already released (`wavee_stand::Release`). No address is compared: the facts are read
// back from each side's own block, and both slots are marked before the run and restored after it.
Totals Compare{short}(EffectCdecl1Fn original) {{
  Totals totals;
  EnsureGuestHeap();
  GuestTebScope teb_scope;
  const char* group = "{name}";
  for (size_t which = 0; which < wavee_stand::kRunCount; ++which) {{
    const wavee_stand::Fixture want =
        wavee_stand::Run({runs}, which, original);
    const wavee_stand::Fixture have =
        wavee_stand::Run({runs}, which,
                         rc::{WAVEE_FAMILY['ns']}::{name});
    ExpectContract(totals, group, wavee_stand::kRunNames[which],
                   want.count == have.count);
    for (size_t i = 0; i < want.count && i < have.count; ++i) {{
      ExpectContract(totals, group, want.facts[i].name,
                     want.facts[i].value == have.facts[i].value);
    }}
  }}
  return totals;
}}

"""


def wavee_probe(dossier):
    spec, name = dossier["spec"], dossier["name"]
    runs = ", ".join(f"{slot:#010x}" for slot in
                     (spec["slot1"], spec["slot2"], spec["vtable"]))
    return f"""      {{0x{spec['va']:08X}u, "{name}",
       [&] {{
         // The four runs reduced to one word: an installed patch that changed what the body
         // publishes, or that stopped freeing, would answer something else.
         const EffectCdecl1Fn body =
             reinterpret_cast<EffectCdecl1Fn>(static_cast<uintptr_t>(0x{spec['va']:08X}u));
         uint32_t acc = 0x{spec['va'] & 0xFFFF:04X}u;
         for (size_t which = 0; which < wavee_stand::kRunCount; ++which) {{
           const wavee_stand::Fixture shot =
               wavee_stand::Run({runs}, which, body);
           for (size_t i = 0; i < shot.count; ++i) {{
             acc = acc * 131u + shot.facts[i].value;
           }}
         }}
         return acc;
       }}}},"""


def wavee_evidence(dossier):
    spec, name, ev = dossier["spec"], dossier["name"], dossier["ev"]
    differing = sum(stop - start for start, stop in WAVEE_WATCH)
    return f"""## EV-{ev:04d} -- `{name}` (`0x{spec['va']:08x}`)

Family `slot-publish`, 74 bytes.

The body is one of 70 that allocate the 0x6C container behind the two image slots they name and
publish it twice. It calls 0x000fc570 with `(0x6C, 0)`, keeps the block in `ESI`, calls 0x001b7cd0
with `ECX = ESI` and `[EBP+8]` pushed (the text the container copies into the string at `+0x10`),
clears `+0x68`, publishes the block into {spec['slot1']:#010x}, stamps the vtable
{spec['vtable']:#010x} into `[block]`, mirrors the block into {spec['slot2']:#010x}, and answers
`EAX`, which the constructor left as the block. The fail arm at `+0x3D` clears only
{spec['slot2_fail']:#010x} and answers zero; there is no release, so the allocation that failed is
the only difference between the two arms.

Against the pilot `0x002b3400` this member's {differing} differing byte(s) all sit inside the
seven runs the family varies: the two `rel32` displacements (`+0x09`, `+0x1D`), the `je`'s `rel8`
(`+0x15`), and the four immediates at `+0x2A` (first slot), `+0x30` (vtable), `+0x36` (second slot)
and `+0x3F` (the fail arm's slot, which is the same address as `+0x36`). Both callees are already
translated -- 0x000fc570 is `RCF_Crt_Alloc` (EV-0269, `kCdecl`) and 0x001b7cd0 is
`RCF_Obj_Construct3F0B98` (EV-0292, `kThiscall1`, one stack word) -- so the body needs no guest
call: it reaches the allocator through its entry, which is what the stand redirects, and the
constructor through its translation.

The decode, the comparator and the probe are the pilot's with this member's four immediates written
in: `{name}` is generated, not read.

The stand cannot compare an address, and every field this body publishes is one, so the fixture
never looks at a slot: it marks both slots with {0x5E1F00A5:#010x}, marks nothing else, calls, and
reads the *block* back out of its own slot. Four runs per side -- a short name, the empty name, a
fifteen-byte name that forces the destination string to grow, and an allocation failure -- give 12
facts on the success path (the block is published into both slots, the vtable is stamped at
`[block]`, `+0x68` is clear, the constructor's name length, text and terminator, the four
self-linked sentinels at `+8/+0x44/+0x50/+0x5C`, and the eight zeroed fields) and 6 on the failure
path (the answer is zero, the first slot is untouched, the second is clear, and the allocator was
called once with `(0x6C, 0)`). Traps: the failure arm is unreachable without redirecting
0x000fc570, `teb_stand::CodeSwap` does it and puts the entry back; the block is freed by
`wavee_stand::Release`, which frees the grown name buffer and the four sentinels first and the
block last, exactly the pairing `CompareObjConstruct3F0B98` uses for this container; and both slots
are restored before the comparator returns, so no later row can see a pointer this fixture built.
"""


def wavee_todo(dossier):
    spec, name, ev = dossier["spec"], dossier["name"], dossier["ev"]
    return f"""- [x] EV-{ev:04d} -- `{name}` (`0x{spec['va']:08x}`, 74 B): family `slot-publish`, first slot
  `{spec['slot1']:#010x}` at `+0x2A`, vtable `{spec['vtable']:#010x}` at `+0x30`, second slot
  `{spec['slot2']:#010x}` at `+0x36` and its fail arm's clear at `+0x3F`. 25 instructions, bare
  `RET`, one stack word, so `kCdecl`. Generated by `accel.py wavee`: the body, the comparator and
  the probe are the family's text with this member's four immediates written in. The stand marks
  both slots, reads the block back out of them, frees what the constructor built with the
  container's own teardown, and reaches the allocation-failure arm through `CodeSwap` on
  0x000fc570, so no address enters an expectation and no block leaks. No defect found: no
  `EQUIVALENT?` case.
"""


def wavee_mutate(dossier):
    """`old=>new` rows that must each occur exactly once in this member's body.

    Every row here was measured caught on the pilot. Two rows the family suggests are *not*
    here, because neither can be measured and a row that cannot fail proves nothing: the clear
    at `+0x68` rewrites a word the allocator already answers as zero, so moving it to `+0x64`
    changes nothing the stand can read (the census records the blind spot), and zeroing the
    answer (`return created;` -> `return 0u;`) leaves `created` unused, which `/W4 /WX` turns
    into a build failure instead of a measurement.
    """
    spec = dossier["spec"]
    return "\n".join([
        f"guest::ref<uint32_t>(block) = {spec['vtable']:#010x}u;=>"
        f"guest::ref<uint32_t>(block) = {spec['vtable'] + 4:#010x}u;",
        f"guest::ref<uint32_t>({spec['slot1']:#010x}u) = block;=>"
        f"guest::ref<uint32_t>({spec['slot1'] + 4:#010x}u) = block;",
        f"guest::ref<uint32_t>({spec['slot2']:#010x}u) = block;=>"
        f"guest::ref<uint32_t>({spec['slot2']:#010x}u) = block + 4u;",
        f"guest::ref<uint32_t>({spec['slot2_fail']:#010x}u) = 0u;=>"
        f"guest::ref<uint32_t>({spec['slot2_fail']:#010x}u) = 4u;",
        "(0x6cu, 0u);=>(0x6cu, 2u);",
    ]) + "\n"


def wavee_files(dossier):
    return {"body.cpp": "\n".join(wavee_body(dossier["spec"], dossier["name"])) + "\n",
            "comparator.cpp": wavee_comparator(dossier),
            "probe.cpp": wavee_probe(dossier),
            "evidence.md": wavee_evidence(dossier),
            "todo.md": wavee_todo(dossier),
            "mutate.txt": wavee_mutate(dossier)}


def wavee_verify(dossier):
    """`(kind, problem)` pairs: the dossier against the bytes it claims to have read."""
    spec, name = dossier["spec"], dossier["name"]
    problems = []
    body = "\n".join(wavee_body(spec, name))
    if "const uint32_t block" not in body:
        problems.append(("body", "the body does not allocate a block"))
    for start, width, key in WAVEE_FIELDS:
        value = wavee_field(spec["raw"], start, width)
        if value != spec[key]:
            problems.append((key, f"the bytes give {value:#010x} and the spec says "
                                  f"{spec[key]:#010x}"))
        if f"{spec[key]:#010x}" not in body:
            problems.append((key, f"{spec[key]:#010x} does not appear in the body"))
    comparator = wavee_comparator(dossier)
    probe = wavee_probe(dossier)
    if comparator.count("ExpectContract") != 2:
        problems.append(("comparator", f"{comparator.count('ExpectContract')} expectations, not "
                                      f"the contract's two"))
    for text, kind in ((body, "body.cpp"), (comparator, "comparator.cpp"), (probe, "probe.cpp")):
        for number, line in enumerate(text.split("\n"), 1):
            if len(line) > 100:
                problems.append((kind, f"line {number} is {len(line)} columns wide"))
    return problems


def wavee_write(dossier):
    """Write the six dossier files, re-read them, answer the paths."""
    work = Path("assets/logs/accel") / f"{dossier['va']:08x}"
    texts = wavee_files(dossier)
    work.mkdir(parents=True, exist_ok=True)
    written = []
    for name in ("body.cpp", "comparator.cpp", "probe.cpp", "evidence.md", "todo.md",
                 "mutate.txt"):
        path = work / name
        write_bytes(path, texts[name].replace("\r\n", "\n").encode("utf-8"))
        if path.read_bytes().decode("utf-8") != texts[name].replace("\r\n", "\n"):
            raise SystemExit(f"accel.py wavee: {path} did not round-trip to disk")
        written.append(path)
    return written


def wavee_plan(items, census, refused, error):
    """Print what the lane derived: the mask, the membership, the refusals and the EV block."""
    family = WAVEE_FAMILY
    print(f"[wavee] mask {len(WAVEE_MASK.split())} bytes, {len(wavee_pattern()[1])} wildcard(s)")
    print(f"[wavee] {WAVEE_CENSUS_NOTE}")
    if census:
        for start, _width, key in WAVEE_FIELDS:
            print(f"[wavee]   {key:10s} {census.get(key, 0):3d} distinct")
        if census.get("range"):
            low, high = census["range"]
            print(f"[wavee]   span       {low:#010x}..{high:#010x}")
        if census.get("stride"):
            strides = " ".join(f"{size:#x}:{count}"
                               for size, count in sorted(census["stride"].items()))
            print(f"[wavee]   strides    {strides}")
    for va, reason in refused:
        print(f"[wavee] refused {va:#010x}: {reason}")
    if error:
        print(f"[wavee] REFUSED: {error}")
        return 2
    if not items:
        return 0
    print(f"[wavee] {len(items)} body(ies), EV-{items[0]['ev']:04d}..EV-{items[-1]['ev']:04d}")
    for item in items:
        spec = item["dossier"]["spec"]
        print(f"[wavee]   EV-{item['ev']:04d} {spec['va']:#010x} {item['name']:44s} "
              f"s1={spec['slot1']:#010x} s2={spec['slot2']:#010x} vt={spec['vtable']:#010x}")
    return 0


def cmd_wavee(args):
    """The CLI: one subcommand, five modes, and a lane that refuses before it writes."""
    family = WAVEE_FAMILY
    if "namespace wavee_stand" not in read_text(DIFF_INTERNAL):
        print(f"[wavee] refused: `wavee_stand` is not in {DIFF_INTERNAL.name}, and the "
              f"family's fixture cannot run the original bytes without it", file=sys.stderr)
        return 2
    specs, error, census = wavee_scan()
    refused = list(census.get("refused", ()))
    items = []
    if not error:
        known = cycle.translations()
        used = set(known)
        only = {item.strip() for item in (args.only or "").split(",") if item.strip()}
        start = args.ev if args.ev is not None else args.ev_first
        taken = ssewave_existing_ids()
        if start is None:
            start = (max(taken) + 1) if taken else 1
        index = 0
        for spec in specs:
            va = spec["va"]
            if only and f"{va:#010x}" not in only and f"{va:X}" not in only:
                continue
            if va in known:
                refused.append((va, "already translated as "
                                    f"`{known[va]['name']}`"))
                continue
            name = wavee_name(spec)
            while name in used:
                name += "X"
            used.add(name)
            ev = start + index
            if ev in taken:
                print(f"[wavee] refused: EV-{ev:04d} is already in EVIDENCE.md; pass --ev or a "
                      f"free --ev-first", file=sys.stderr)
                return 2
            index += 1
            dossier = {"va": va, "name": name, "size": spec["size"], "spec": spec, "ev": ev,
                       "ns": args.ns or family["ns"], "abi": family["abi"],
                       "proto": wavee_proto(name), "summary": wavee_summary(spec),
                       "body": wavee_body(spec, name)}
            dossier["decl"] = wavee_decl(dossier)
            items.append({"va": va, "name": name, "size": spec["size"], "dossier": dossier,
                          "ev": ev, "abi": family["abi"], "ns": dossier["ns"],
                          "proto": dossier["proto"], "summary": dossier["summary"]})
        if args.name:
            if len(items) != 1:
                print(f"[wavee] refused: `--name` needs one selected body, {len(items)} are "
                      f"selected", file=sys.stderr)
                return 2
            items[0]["name"] = args.name
            items[0]["dossier"]["name"] = args.name
            items[0]["proto"] = wavee_proto(args.name)
            items[0]["dossier"]["proto"] = items[0]["proto"]
            items[0]["dossier"]["decl"] = wavee_decl(items[0]["dossier"])
            items[0]["dossier"]["body"] = wavee_body(items[0]["dossier"]["spec"], args.name)
        if args.limit:
            items = items[:args.limit]
    code = wavee_plan(items, census, refused, error)
    if error or code:
        return code
    for item in items:
        problems = wavee_verify(item["dossier"])
        if problems:
            for kind, problem in problems:
                print(f"[wavee] {item['va']:#010x} {item['name']}: {kind}: {problem}",
                      file=sys.stderr)
            return 2
    if args.dry_run or args.rehearse:
        if args.rehearse:
            return ssewave_rehearse(items, "wavee", comparator_fn=wavee_comparator,
                                    probe_fn=wavee_probe)
        return 0
    for item in items:
        for path in wavee_write(item["dossier"]):
            print(f"[wavee] wrote {path}")
    if args.dossier_only:
        return 0
    if not args.apply:
        print(f"[wavee] dry: {len(items)} dossier(s) written, nothing placed. Pass --apply to "
              f"scaffold, fill and stand the crop")
        return 0
    return ssewave_place(items, book=args.book, label="wavee", comparator_fn=wavee_comparator,
                         probe_fn=wavee_probe)

# ---------------------------------------------------------------------------------------
# family-wave -- a family discovered from one pilot, instead of a hand-written table
# ---------------------------------------------------------------------------------------
# `WAVE_FAMILIES` is a table a human wrote: a pilot VA, its size, its call sites and the offset
# of the one immediate that varies. Everything that matters in those two families is the same
# claim written three times -- the folded shape (`wave_shape`), the byte-for-byte comparison
# outside the operand (`wave_scan`), and the second opinion on the decode (`wave_check`). This
# command asks the table's facts of the pilot's own encoding instead: the size is the body, the
# calls are the body's own `call`s, and the operand is every immediate and displacement field
# Capstone says the body encodes. The family claim is still measured byte for byte, because a
# folded shape cannot see a re-encoded constant.
#
# The pool has far more of these than the two tables: F1 (EV-5346) stood 95 bodies on one
# parameterised comparator, and `family-wave` is the census over that idea plus the handoff of a
# single group to a lane. It decides nothing about a translation and writes nothing into
# `src/recomp/`: a family is a claim about bytes, and the comparator that exploits it is still
# the lane's work, one per family instead of one per body.

FAMILY_WAVE_DIR = ROOT / "assets" / "logs" / "accel" / "family-wave"
_FAMILY_WAVE_BUCKETS = None
_FAMILY_WAVE_KNOWN = None


def family_wave_known():
    """`cycle.translations()` once per process: it walks `src/recomp/functions/` on every call,
    and the census asks it once per family instead of once per body."""
    global _FAMILY_WAVE_KNOWN
    if _FAMILY_WAVE_KNOWN is None:
        _FAMILY_WAVE_KNOWN = cycle.translations()
    return _FAMILY_WAVE_KNOWN


def family_wave_operands(insns):
    """Byte indices, relative to the body, that any member of the family may encode differently.

    The two hand-written families hardcode one 4-byte immediate (`immediate_at`) plus the
    displacements of the calls and branches (`wave_relative_bytes`). The general form is that
    same claim read off the pilot's own encoding: every immediate field and every displacement
    field is an operand, and an operand is exactly what a family is allowed to parameterise.
    """
    base = insns[0].address
    out = set()
    for insn in insns:
        encoding = insn.encoding
        for offset, width in ((encoding.imm_offset, encoding.imm_size),
                              (encoding.disp_offset, encoding.disp_size)):
            if width:
                start = insn.address + offset - base
                out.update(range(start, start + width))
    return frozenset(out)


def family_wave_buckets(min_size, max_size):
    """`{(size, shape): [va, ...]}` over the whole image, decoded once per process.

    The size is part of the key because `wave_shape` folds a displacement away: `mov [eax],ecx`
    and `mov [eax+0x10],ecx` have one shape and two lengths, so a bucket without the size would
    claim a family of two encodings.
    """
    global _FAMILY_WAVE_BUCKETS
    cache = _FAMILY_WAVE_BUCKETS
    if cache is not None and cache[0] == (min_size, max_size):
        return cache[1]
    buckets = {}
    for row in cycle.read_csv(cycle.FUNCS_CSV):
        try:
            va, size = int(row["addr"], 0), int(row["size_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
        if not min_size <= size <= max_size:
            continue
        insns = wave_decode(va)
        if not insns or sum(insn.size for insn in insns) != size:
            continue
        shape = wave_shape(insns)
        if shape is None:
            continue  # a branch leaves the body, so its folded shape is not the body's text
        buckets.setdefault((size, shape), []).append(va)
    _FAMILY_WAVE_BUCKETS = ((min_size, max_size), buckets)
    return buckets


def family_wave_from(vas, size, min_members):
    """`(family, None)` or `(None, why)` for one bucket. The pilot is its lowest VA.

    Nothing is dropped silently: a body of the pilot's shape whose bytes differ inside the code
    is refused by offset and takes the whole bucket with it, because a bucket that is really two
    families would produce a comparator that agrees with itself on two different contracts.
    """
    vas = sorted(vas)
    pilot = vas[0]
    insns = wave_decode(pilot)
    if not insns:
        return None, f"{pilot:#010x} is not mapped as a function"
    operands = family_wave_operands(insns)
    try:
        pilot_raw = wave_body_bytes(pilot, size)
    except (ValueError, AssertionError) as error:
        return None, f"{pilot:#010x} is not in the image: {error}"
    known = family_wave_known()
    members, split = [], []
    for va in vas:
        try:
            raw = pilot_raw if va == pilot else wave_body_bytes(va, size)
        except (ValueError, AssertionError) as error:
            split.append((va, f"not in the image: {error}"))
            continue
        outside = [index for index in range(size)
                   if raw[index] != pilot_raw[index] and index not in operands]
        if outside:
            split.append((va, "differs outside the operands at "
                               + ", ".join(f"+0x{index:02x}" for index in outside[:6])))
            continue
        members.append({"va": va, "raw": raw,
                        "name": known[va]["name"] if va in known else None})
    if split:
        detail = "; ".join(f"{va:#010x} {why}" for va, why in split[:4])
        return None, (f"{len(split)} body(ies) of the pilot's shape are not the pilot's bytes: "
                      f"{detail}")
    if len(members) < min_members:
        return None, f"{pilot:#010x}: {len(members)} member(s), under --min {min_members}"
    return {"pilot": pilot, "size": size, "insns": insns,
            "shape": wave_shape(insns), "operands": sorted(operands),
            "calls": wave_calls(insns), "raw": pilot_raw, "members": members,
            "work": [item for item in members if not item["name"]]}, None


def family_wave_census(min_members, min_size, max_size):
    """Every family in the image, biggest untranslated group first, and what was refused."""
    families, refused = [], []
    for (size, _shape), vas in family_wave_buckets(min_size, max_size).items():
        if len(vas) < min_members:
            continue
        family, why = family_wave_from(vas, size, min_members)
        if family is None:
            refused.append((sorted(vas)[0], why))
            continue
        families.append(family)
    families.sort(key=lambda item: (-len(item["work"]), -len(item["members"]), item["size"]))
    refused.sort(key=str)
    return families, refused


def family_wave_group(pilot, min_members, min_size, max_size):
    """The one family `pilot` belongs to, or `(None, why)`."""
    insns = wave_decode(pilot)
    if not insns:
        return None, f"{pilot:#010x} is not mapped as a function"
    size = sum(insn.size for insn in insns)
    if not min_size <= size <= max_size:
        return None, f"{pilot:#010x} is {size} bytes, outside --min-size/--max-size"
    shape = wave_shape(insns)
    if shape is None:
        return None, (f"{pilot:#010x} has a branch that leaves the body, so it has no folded "
                      f"shape and no family")
    vas = family_wave_buckets(min_size, max_size).get((size, shape))
    if not vas:
        return None, f"{pilot:#010x}: its own bucket is empty, which cannot happen"
    if pilot not in vas:
        return None, f"{pilot:#010x} is not in its own bucket, which cannot happen"
    family, why = family_wave_from(vas, size, min_members)
    if family is None:
        return None, why
    if pilot not in {item["va"] for item in family["members"]}:
        return None, (f"{pilot:#010x} was refused as a member of its own bucket, so the bucket "
                      f"is really two families")
    return family, None


def family_wave_fields(insns):
    """`[field]` for every operand field of the pilot, in body order.

    One row per field is exactly what a comparator's parameter table needs, and the width is the
    one the pilot encodes, so a member cannot quietly widen or narrow an operand. A relative
    field is not a number: the displacement is the encoding, the target is the meaning, and
    `wave_shape` already proves every member lands on the same one. `call` and `j*` are kept
    apart because they answer different questions -- a `call` leaves the body, so its value is an
    absolute address a lane must write; a `j*` stays inside, so its value is a body offset (the
    absolute one moves with the member's own VA and is never the callee).
    """
    base = insns[0].address
    out = []
    for index, insn in enumerate(insns):
        encoding = insn.encoding
        if insn.mnemonic == "call":
            kind = "call"
        elif insn.mnemonic == "jmp" or insn.mnemonic.startswith("j"):
            kind = "jump"
        else:
            kind = "value"
        for offset, width, field_kind in ((encoding.imm_offset, encoding.imm_size, kind),
                                          (encoding.disp_offset, encoding.disp_size, "value")):
            if not width:
                continue
            out.append({"at": insn.address + offset - base, "width": width, "index": index,
                        "field": field_kind, "mnemonic": insn.mnemonic})
    out.sort(key=lambda item: item["at"])
    return out


def family_wave_values(fields, va, raw, insns):
    """The member's value for each of the pilot's fields, read out of the member's own bytes."""
    base = insns[0].address
    out = []
    for field in fields:
        start, width = field["at"], field["width"]
        chunk = raw[start:start + width]
        if len(chunk) != width:
            out.append((field, None))
            continue
        if field["field"] == "call":
            insn = insns[field["index"]]
            value = (va + (insn.address - base) + insn.size
                     + int.from_bytes(chunk, "little", signed=True)) & 0xFFFFFFFF
        elif field["field"] == "jump":
            insn = insns[field["index"]]
            value = ((insn.address - base) + insn.size
                     + int.from_bytes(chunk, "little", signed=True))
        else:
            value = int.from_bytes(chunk, "little", signed=width == 1)
        out.append((field, value))
    return out
def family_wave_value_text(field, value):
    if value is None:
        return "?"
    if field["field"] == "call":
        return f"->{value:#010x}"
    if field["field"] == "jump":
        return f"@+{value:#04x}"
    if value < 0:
        value &= (1 << (8 * field["width"])) - 1
    return f"0x{value:0{2 * field['width']}x}"


def family_wave_row_text(family, item, fields):
    """One member as `+0x08=0x00495868, +0x12=->0x001b5130` -- the row the comparator carries."""
    if item["raw"] == family["raw"]:
        return "= the pilot"
    return ", ".join(f"+0x{field['at']:02x}={family_wave_value_text(field, value)}"
                     for field, value in
                     family_wave_values(fields, item["va"], item["raw"], family["insns"]))


def family_wave_operand_text(operands):
    """`+0x0c..+0x0f, +0x14` -- the operand fields as the ranges a reader can check."""
    if not operands:
        return "-"
    out, start, last = [], operands[0], operands[0]
    for index in operands[1:]:
        if index == last + 1:
            last = index
            continue
        out.append(f"+0x{start:02x}..+0x{last:02x}" if start != last else f"+0x{start:02x}")
        start = last = index
    out.append(f"+0x{start:02x}..+0x{last:02x}" if start != last else f"+0x{start:02x}")
    return ", ".join(out)


def family_wave_json(family, refused=None):
    """The family as data: no bytes, only the parameters a comparator row needs."""
    fields = family_wave_fields(family["insns"])
    payload = {"pilot": family["pilot"], "size": family["size"],
               "calls": family["calls"],
               "operands": family["operands"],
               "operand_text": family_wave_operand_text(family["operands"]),
               "fields": [{"at": field["at"], "width": field["width"],
                           "kind": field["field"], "mnemonic": field["mnemonic"]}
                          for field in fields],
               "members": len(family["members"]), "work": len(family["work"]),
               "rows": [{"va": item["va"], "name": item["name"],
                         "text": family_wave_row_text(family, item, fields),
                         "values": [{"at": field["at"], "kind": field["field"],
                                     "value": value}
                                    for field, value in family_wave_values(
                                        fields, item["va"], item["raw"], family["insns"])]}
                        for item in family["members"]]}
    if refused is not None:
        payload = {"families": [payload], "refused": [{"pilot": va, "why": why}
                                                      for va, why in refused]}
    return payload


def family_wave_callees(family, fields=None):
    """The distinct `call` target tuples the members resolve to -- `1` means the shape fixed the callee.
    A `j*` is deliberately not in here: it stays inside the body, so its absolute address moves
    with the member's own VA and would make every member look like a different callee.
    """
    fields = fields if fields is not None else family_wave_fields(family["insns"])
    return {tuple(value for field, value in
                  family_wave_values(fields, item["va"], item["raw"], family["insns"])
                  if field["field"] == "call")
            for item in family["members"]}


def family_wave_call_text(calls, tick=False):
    """`calls` as text. An indirect slot has no target to name, so it says so."""
    parts = [("`%s`" % ("indirect" if target is None else "%#010x" % target)) if tick
             else ("indirect" if target is None else "%#010x" % target)
             for _index, target in calls]
    return ", ".join(parts) or "none"
def family_wave_markdown(family):
    """The group as the lane reads it: the claim, the table, and the operand of every member."""
    lines = [f"# Family from pilot `{family['pilot']:#010x}`", "",
             f"- members: {len(family['members'])}, untranslated: {len(family['work'])}",
             f"- size: {family['size']} bytes, calls: "
             + family_wave_call_text(family["calls"], tick=True),
             f"- distinct callee set(s): {len(family_wave_callees(family))} "
             f"(1 means the folded shape already fixed the callee)",
             f"- operand fields: {family_wave_operand_text(family['operands'])} "
             f"({len(family['operands'])} of {family['size']} bytes)", "",
             "## The claim", "",
             "Every member decodes to the same folded shape, so it makes the same calls and takes",
             "the same branches as the pilot, and its",
             "bytes agree with the pilot's outside the operand fields listed above. The claim is",
             "measured byte for byte (`accel.py family-wave --pilot`), not inferred from the",
             "folded shape, because a shape cannot see a re-encoded constant.", "",
             "## The shared text", "", "```"]
    base = family["insns"][0].address
    for insn in family["insns"]:
        lines.append(f"{insn.address - base:+04x}  {insn.bytes.hex(' '):<24} "
                     f"{insn.mnemonic:<8} {insn.op_str}")
    lines += ["```", "", "## The rows", "",
              "| va | symbol | operand values |", "|---|---|---|"]
    fields = family_wave_fields(family["insns"])
    for item in family["members"]:
        values = family_wave_row_text(family, item, fields).replace("|", "\\|")
        lines.append(f"| `{item['va']:#010x}` | `{item['name'] or '**to do**'}` | `{values}` |")
    lines += ["", "An `->` value is a `call` target resolved from the member's own displacement,",
              "so a row that calls something else would show it here; `@+` is an in-body jump as a",
              "body offset (the same landing instruction for every member, by shape); a bare `0x`",
              "value is the number the member encodes, which for a memory operand is the address",
              "itself."]
    return "\n".join(lines) + "\n"


def family_wave_print_census(families, refused, min_members, limit):
    bodies = sum(len(family["members"]) for family in families)
    work = sum(len(family["work"]) for family in families)
    print(f"[family-wave] {len(families)} family(ies) of >= {min_members}: {bodies} member(s), "
          f"{work} of them untranslated")
    if families:
        print(f"[family-wave] one comparator per family covers {bodies / len(families):.1f} "
              f"bodies on average, and {work / len(families):.1f} of them are work")
    print()
    print(f"  {'members':>7} {'work':>5} {'size':>5} {'pilot':>10} {'calls':>5}  operand")
    for family in families[:limit]:
        print(f"  {len(family['members']):>7} {len(family['work']):>5} {family['size']:>5} "
              f"{family['pilot']:#010x} {len(family['calls']):>5}  "
              f"{family_wave_operand_text(family['operands'])}")
    if len(families) > limit:
        print(f"  ... {len(families) - limit} more (--limit)")
    if refused:
        print()
        print(f"[family-wave] {len(refused)} bucket(s) refused -- not one family after all:")
        for va, why in refused[:8]:
            print(f"  {va:#010x}  {why}")
        if len(refused) > 8:
            print(f"  ... {len(refused) - 8} more")
    if families:
        print()
        print(f"[family-wave] next: `accel.py family-wave --pilot "
              f"{families[0]['pilot']:#010x} --draft`")


def family_wave_print(family, drafts=None):
    fields = family_wave_fields(family["insns"])
    callees = family_wave_callees(family, fields)
    print(f"[family-wave] pilot {family['pilot']:#010x}  {family['size']} byte  "
          f"{len(family['members'])} member(s), {len(family['work'])} untranslated  "
          f"calls {len(family['calls'])}, callee set(s) {len(callees)}")
    if len(callees) > 1:
        print(f"[family-wave] WARNING the shape did not fix the callee: {len(callees)} distinct "
              f"call target tuple(s) -- every row below carries its own, read it")
    print(f"[family-wave] the operand is {family_wave_operand_text(family['operands'])}: every "
          f"byte outside it agrees with the pilot's, measured")
    print("[family-wave] `->` is a call target resolved from the member's own displacement; "
          "`@+` is an in-body jump as a body offset; a bare 0x is the number it encodes")
    print()
    base = family["insns"][0].address
    for insn in family["insns"]:
        mark = ""
        span = range(insn.address - base, insn.address - base + insn.size)
        if any(index in family["operands"] for index in span):
            mark = "  <- operand"
        print(f"  {insn.address - base:+04x}  {insn.bytes.hex(' '):<24} {insn.mnemonic:<8} "
              f"{insn.op_str}{mark}")
    print()
    print(f"  {'va':>10}  {'symbol':<44} operand values")
    for item in family["members"]:
        symbol = item["name"] or "to do"
        print(f"  {item['va']:#010x}  {symbol:<44} "
              f"{family_wave_row_text(family, item, fields)}")
    print()
    print(f"[family-wave] one comparator, {len(family['members'])} rows: the F1 shape (EV-5346). "
          f"Nothing is written here; `--draft` is the handoff.")
    if drafts is not None:
        print()
        clean, reasons = family_wave_draft_summary(drafts)
        print(f"[family-wave] drafts: {clean} clean of {len(drafts)}, "
              f"{len(drafts) - clean} with TODO"
              + (", " if reasons else "")
              + ", ".join(f"{count} x {text.split(':')[0][:44]}" for text, count in
                          sorted(reasons.items(), key=lambda pair: -pair[1])[:3]))
        if reasons and len(reasons) <= 3:
            print(f"[family-wave] one drafter rule covers this family: every TODO below is the "
                  f"same class, so it is a decision written once, not {len(drafts)} decisions")
        for item, text, todos in drafts:
            print(f"[family-wave] {item['va']:#010x}: {len(todos)} TODO line(s)")
            for todo in todos[:4]:
                print(f"  - {todo}")
            if text:
                print()
                for line in text.splitlines():
                    print(f"  {line}")
                print()


def family_wave_draft_summary(drafts):
    """`(clean_count, Counter(reason -> bodies))` over the family's drafts.
    The point of the table is not how many bodies drafted but *whether the family is one decision
    or N*: a family whose TODOs are all the same class is a drafter rule away from closing, and a
    family of zero-TODO drafts is a lane with nothing to read out of the listing at all. The VA is
    stripped from the reason so the same defect across 68 bodies counts once.
    """
    reasons = {}
    clean = 0
    for _item, text, todos in drafts:
        if not todos and text:
            clean += 1
            continue
        for todo in todos:
            reason = re.sub(r" at [0-9A-Fa-f]+\b", "", todo)
            reasons[reason] = reasons.get(reason, 0) + 1
    return clean, reasons
def family_wave_drafts(family):
    """`[(member, rendered body or None, todos)]` for every untranslated member of the family.

    A draft is not a translation and this does not pretend otherwise: it is the mechanical half
    of one body, and a family of them is what leaves the comparator as the only thing a lane
    reads out of the listing. A member with a single TODO is reported by that TODO, never
    silently finished, because the drafter's refusals are the rules its own author has not
    written yet.

    The bodies are drafted in-process, and that is a measurement rather than a preference: a
    family is at most a few hundred bodies of a few dozen bytes, so drafting one costs a
    millisecond, while this front end already pays ~3.3 s to import capstone, `cycle` and the
    translation CSV before it looks at a body. Measured 2026-08 over 70 x 26 B, 68 x 82 B and
    68 x 138 B members: 8 workers 4.29 / 4.25 / 4.24 s against 3.73 / 3.78 / 3.82 s serial, so
    the pool loses at every one of those sizes and is not wired here on purpose (the same
    finding as `accel pick`, `accel census` and `poolsurvey --buckets` in
    `source_code/06_recomp/perf-baseline.md` §13). Re-measure before wiring it.
    """
    if not family["work"]:
        return []
    answers = [family_wave_draft_one(item["va"]) for item in family["work"]]
    out = []
    for item, answer in zip(family["work"], answers):
        if answer is None:
            out.append((item, None, ["the drafter refused this body"]))
            continue
        todos, text = answer
        out.append((item, text if not todos else None, todos))
    return out


def family_wave_draft_one(va):
    """One body: its TODOs and its rendered text, or `None` when the drafter refuses it.
    The refusal arrives as `SystemExit` (that is how `draftbody` reports one), and it is caught
    here because a family is drafted in-process: an uncaught one would end the whole run over a
    single body, where the table has to report that body by name and carry on. A `ValueError`
    is caught with it because `draftbody` raises that instead for a VA outside every section.
    """
    import draftbody
    try:
        draft = draftbody.draft(va)
    except (SystemExit, ValueError):
        return None
    return (list(draft.todos), "\n".join(draftbody.render_file(draft)))


def cmd_family_wave(args):
    if args.pilot:
        try:
            pilot = int(args.pilot, 16)
        except ValueError:
            print(f"[family-wave] {args.pilot!r} is not a hex VA", file=sys.stderr)
            return 2
        family, error = family_wave_group(pilot, args.min, args.min_size, args.max_size)
        if family is None:
            print(f"[family-wave] {error}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(family_wave_json(family), indent=1))
            return 0
        drafts = None
        if args.draft:
            drafts = family_wave_drafts(family)
        family_wave_print(family, drafts)
        if args.write or args.draft:
            directory = FAMILY_WAVE_DIR / f"{family['pilot']:08x}"
            directory.mkdir(parents=True, exist_ok=True)
            write_text(directory / "family.json",
                       json.dumps(family_wave_json(family), indent=1) + "\n")
            write_text(directory / "family.md", family_wave_markdown(family))
            print(f"[family-wave] wrote {directory.relative_to(ROOT)}")
        return 0
    families, refused = family_wave_census(args.min, args.min_size, args.max_size)
    if args.json:
        print(json.dumps({"families": [family_wave_json(family) for family in families],
                          "refused": [{"pilot": va, "why": why} for va, why in refused]},
                         indent=1))
        return 0
    family_wave_print_census(families, refused, args.min, args.limit)
    if args.write:
        FAMILY_WAVE_DIR.mkdir(parents=True, exist_ok=True)
        payload = {"minimum": args.min, "min_size": args.min_size,
                   "max_size": args.max_size,
                   "families": [family_wave_json(family) for family in families],
                   "refused": [{"pilot": va, "why": why} for va, why in refused]}
        write_text(FAMILY_WAVE_DIR / "census.json", json.dumps(payload, indent=1) + "\n")
        print(f"[family-wave] wrote "
              f"{(FAMILY_WAVE_DIR / 'census.json').relative_to(ROOT)}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="accel.py",
        description="Accelerator for the AGENTS.md §7 cycle: one dossier per target, an "
                    "atomic stand wiring, a build-free preflight, and a pre-analysed queue.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="`cycle.py` stays the front end of the loop; this tool composes its helpers "
               "and closes the two slow gaps: the reading before a body (`brief`, `pick`, "
               "`queue`, `coverage`) and the bookkeeping the gate rejects afterwards (`book`).")
    subs = parser.add_subparsers(dest="command", required=True)

    brief = subs.add_parser("brief", help="write the dossier for one target")
    brief.add_argument("addr", help="guest VA, e.g. 0x0006F160")
    brief.add_argument("--name", help="the name the starters should use (the scaffold name)")
    brief.add_argument("--print-head", action="store_true", help="also echo the first 40 lines")
    brief.add_argument("--allow-nonportable", action="store_true",
                       help="write the dossier even for a body whose ABI C++ cannot own")
    brief.add_argument("--no-prefetch", action="store_true",
                       help="do not dump the callees' listings in one decompiler run first")
    brief.set_defaults(func=cmd_brief)

    wire = subs.add_parser("wire", help="insert a finished comparator and probe into diff.cpp")
    wire.add_argument("target", help="guest VA or RCF_ symbol")
    wire.add_argument("--comparator", help="default assets/logs/accel/<va>/comparator.cpp")
    wire.add_argument("--probe", help="default assets/logs/accel/<va>/probe.cpp")
    wire.add_argument("--diff", help="another diff.cpp (a copy, for a rehearsal)")
    wire.add_argument("--totals", help="override the totals symbol name")
    wire.add_argument("--group", help='override the names[] label')
    wire.add_argument("--dry-run", action="store_true", help="print the diff, write nothing")
    wire.set_defaults(func=cmd_wire)

    pre = subs.add_parser("preflight", help="the static half of `cycle.py gate`")
    pre.add_argument("--strict", action="store_true", help="a warning fails the run")
    pre.add_argument("--diff", help="another diff.cpp to inspect")
    pre.add_argument("--no-check", action="store_true",
                     help="skip the nested recomp.py check: the caller runs it; refused "
                          "when BFMC_PREFLIGHT_STRICT=1")
    pre.set_defaults(func=cmd_preflight)

    queue = subs.add_parser("queue", help="rank and pre-analyse the next candidates")
    queue.add_argument("--limit", type=int, default=10)
    queue.add_argument("--brief", type=int, default=0,
                       help="also write the dossier for the first N candidates")
    queue.set_defaults(func=cmd_queue)

    pick = subs.add_parser(
        "pick", help="rank every untranslated body by its own bytes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="`sse-move` is decided per body, not per mnemonic. A body is refused only when it "
               "reads an XMM lane it never wrote (`sse_in` > 0): the zeroed fixture cannot "
               "supply that float, so the stand would have to be read out of the listing by "
               "hand. A body that writes the lane first (`movss xmm0,[ebp-4]` before any "
               "`movss [ebp-8],xmm0`) is eligible like any other body, and a `call` in between "
               "puts the lane back into the refused set, because the call clobbers the volatile "
               "XMM file. `--allow sse-move` cannot release a body that reads an undefined "
               "lane: the missing input is not a cost a human may accept.")
    pick.add_argument("--limit", type=int, default=15, help="rows to print")
    pick.add_argument("--tier", default="1,2,3,4",
                      help="tiers to show: 1 leaf, 2 few calls, 3 four calls, 4 up to eight")
    pick.add_argument("--min-callers", type=int, default=1, dest="min_callers")
    pick.add_argument("--max-size", type=int, default=192, dest="max_size")
    pick.add_argument("--allow", default="",
                      help="comma-separated refusals to accept anyway: "
                           + ", ".join(tag for tag, _hit, _why in REFUSALS)
                           + ". Pinned refusals (" + ", ".join(sorted(PINNED))
                           + ") stay refused whatever is named here")
    pick.add_argument("--explain", help="one VA: its facts, its refusals, its tier")
    pick.add_argument("--pattern", default="",
                      help="comma-separated shape ids to keep, or `mechanical` for every "
                           "pattern `shape` can write a body for")
    pick.add_argument("--patchable", action="store_true",
                      help=f"only bodies of at least {PATCH_LEN} bytes, the ones the probe can "
                           "reach")
    pick.add_argument("--hot",
                      help="a coverage CSV: keep only bodies the guest actually executed and "
                           "rank them by hits (see the `hot` command)")
    pick.set_defaults(func=cmd_pick)

    ready = subs.add_parser(
        "ready", help="the queue a lane can start from: eligible AND drafted with zero TODO")
    ready.add_argument("--limit", type=int, default=20, help="rows to print")
    ready.add_argument("--tier", default="1,2,3,4", help="tiers to keep")
    ready.add_argument("--min-callers", type=int, default=1, dest="min_callers")
    ready.add_argument("--max-size", type=int, default=192, dest="max_size")
    ready.add_argument("--allow", default="",
                       help="comma-separated refusals to accept anyway")
    ready.add_argument("--write", action="store_true",
                       help="write assets/logs/accel/ready/queue.json")
    ready.add_argument("--workers", type=int, default=None,
                       help="processes for the per-body draft (default: min(CPUs, 8); 1 = serial)")
    ready.set_defaults(func=cmd_ready)

    coverage = subs.add_parser(
        "coverage", help="which house pattern buys the most bodies: the eligible pool, its "
                         "zero-TODO drafts and the rule each blocked body still owes, per "
                         "pattern")
    coverage.add_argument("--tier", default="1,2,3,4", help="tiers to keep")
    coverage.add_argument("--min-callers", type=int, default=1, dest="min_callers")
    coverage.add_argument("--max-size", type=int, default=192, dest="max_size")
    coverage.add_argument("--allow", default="",
                          help="comma-separated refusals to accept anyway")
    coverage.add_argument("--limit", type=int, default=0, help="rows per table (0 for every one)")
    coverage.add_argument("--rank", action="store_true",
                          help="print the ranked backlog: each owed rule priced by the bodies one "
                               "lane-week of it buys, not by its raw size")
    coverage.add_argument("--blockers", action="store_true",
                          help="print, for the top rules, the refusal strings that hold their "
                               "members back, with body and line counts")
    coverage.add_argument("--week", type=int, default=COVERAGE_WEEK,
                          help=f"bodies the gate translates in a lane-week (default "
                               f"{COVERAGE_WEEK})")
    coverage.add_argument("--reasons", type=int, default=8,
                          help="refusal strings printed per rule (default 8)")
    coverage.add_argument("--workers", type=int, default=None,
                          help="processes for the per-body draft (default: min(CPUs, 8); "
                               "1 = serial)")
    coverage.add_argument("--json", nargs="?", const=str(COVERAGE_OUT), default=None,
                          metavar="PATH",
                          help="write the same table as JSON (default "
                               "assets/logs/accel/coverage/coverage.json)")
    coverage.set_defaults(func=cmd_coverage)

    hot = subs.add_parser(
        "hot", help="turn a coverage CSV into the next crop: executed, untranslated, ranked")
    hot.add_argument("--csv", required=True, help="the `--coverage` CSV of a run")
    hot.add_argument("--sort", default="hits", choices=("hits", "density"),
                     help="hits first, or hits per byte (density favours cheap hot bodies)")
    hot.add_argument("--limit", type=int, default=0, help="rows in queue.md, 0 for every one")
    hot.set_defaults(func=cmd_hot)

    census = subs.add_parser(
        "census", help="what the eligible pool is made of: recognised families and the "
                       "largest unrecognised skeletons")
    census.add_argument("--limit", type=int, default=12, help="unrecognised skeletons shown")
    census.add_argument("--tier", help="comma-separated tiers to count (default 1,2,3,4)")
    census.add_argument("--min-callers", type=int, default=1, dest="min_callers")
    census.add_argument("--max-size", type=int, default=192, dest="max_size")
    census.set_defaults(func=cmd_census)

    family = subs.add_parser(
        "family", help="collapse the per-member wrappers of one shared helper into one table")
    family.add_argument("--helper", help="the shared helper to collapse, e.g. "
                                         "CompareGlobalStoreDword")
    family.add_argument("--apply", action="store_true", help="write the change and prove it by "
                                                            "building and running the stand")
    family.add_argument("--dry-run", action="store_true", dest="dry_run",
                        help="show the edit `--apply` would make, write nothing")
    family.add_argument("--ev", default="AGENTS.md 7.2", help="the document the table points at")
    family.set_defaults(func=cmd_family)

    batch = subs.add_parser(
        "batch", help="translate every mechanical member of one shared-helper family")
    batch.add_argument("--ns", required=True, help="namespace for every member, e.g. state")
    batch.add_argument("--ev", required=True, help="the one EV id covering the whole batch")
    batch.add_argument("--limit", type=int, default=8, help="members to place (default 8)")
    batch.add_argument("--pattern", default="",
                       help="comma-separated shape ids; default every family `shape` knows")
    batch.add_argument("--min-callers", type=int, default=0, dest="min_callers")
    batch.add_argument("--max-size", type=int, default=64, dest="max_size")
    batch.add_argument("--dry-run", action="store_true", help="plan, write nothing")
    batch.set_defaults(func=cmd_batch)

    forward = subs.add_parser(
        "forward", help="translate a crop of ECX-forwarder thunks into one family table")
    forward.add_argument("--ns", default="obj", help="namespace for the members (default obj)")
    forward.add_argument("--ev", default="EV-0408", help="the one EV id covering the family")
    forward.add_argument("--limit", type=int, default=8, help="members to place (default 8)")
    forward.add_argument("--min-callers", type=int, default=0, dest="min_callers")
    forward.add_argument("--max-size", type=int, default=64, dest="max_size")
    forward.add_argument("--dry-run", action="store_true", help="plan, write nothing")
    forward.set_defaults(func=cmd_forward)

    effect = subs.add_parser(
        "effect", help="the generic effect stand: scan the call-free pool, show a dossier, "
                       "place a finished body")
    effect.add_argument("--scan", action="store_true",
                        help="re-decode the whole pool and rewrite the cached queue")
    effect.add_argument("--plan", action="store_true", help="the cached queue, hottest first")
    effect.add_argument("--show", metavar="VA", help="dossier for one member")
    effect.add_argument("--apply", nargs="+", metavar="VA",
                        help="place bodies written to assets/logs/accel/<va>/body.cpp")
    effect.add_argument("--selftest", action="store_true",
                        help="prove the argument rule on byte strings: what admits, what refuses")
    effect.add_argument("--direct", action="store_true",
                        help="admit bodies with validated direct calls to one target; the stand "
                             "records and intercepts that callee on both sides")
    effect.add_argument("--ev", default="EV-0410", help="the EV id the crop points at")
    effect.add_argument("--limit", type=int, default=40, help="rows in `--plan`")
    effect.set_defaults(func=cmd_effect)

    compose = subs.add_parser(
        "compose", help="route the effect queue: what a composer can write without a hand")
    compose.add_argument("--scan", action="store_true",
                         help="re-decode the whole pool and rewrite the cached queue")
    compose.add_argument("--show", metavar="VA", help="one member: route, body, refusals")
    compose.add_argument("--apply", nargs="+", metavar="VA",
                         help="scaffold, write and place the bodies these VAs route to")
    compose.add_argument("--route", choices=(COMPOSE_ROUTE_CPP, COMPOSE_ROUTE_ASM,
                                             COMPOSE_ROUTE_ASM_SHIM),
                         help="refuse a member whose route is not this one")
    compose.add_argument("--ns", default="obj", help="the namespace `--apply` scaffolds into")
    compose.add_argument("--ev", default="EV-0410", help="the EV id the crop points at")
    compose.add_argument("--limit", type=int, default=40, help="rows in the plan")
    compose.add_argument("--no-prefetch", action="store_true",
                         help="do not dump the missing listings in one decompiler run first")
    compose.set_defaults(func=cmd_compose)

    wave = subs.add_parser(
        "wave", help="compose a whole crop, stand it, and write its evidence table")
    wave.add_argument("addr", nargs="*", help="the VAs, or a slice of --vas")
    wave.add_argument("--vas", help="a seed file of one VA per line, e.g. batch-ev0416/vas.txt")
    wave.add_argument("--pick", type=int, default=0, metavar="N",
                      help="take the N highest-ranked bodies of the effect queue the composer "
                           "can write, instead of a curated seed list")
    wave.add_argument("--census", action="store_true",
                      help="count every untranslated body of the effect queue by the reason the "
                           "composer refuses it, with examples, and write nothing")
    wave.add_argument("--start", type=int, default=0, help="index of the first seed to take")
    wave.add_argument("--count", type=int, default=0, help="how many seeds (0 = to the end)")
    wave.add_argument("--ns", default="obj", help="the namespace the bodies scaffold into")
    wave.add_argument("--ev", default="EV-0418", help="the EV id the crop points at")
    wave.add_argument("--no-stand", action="store_true",
                      help="compose and check only, without the Release build and the stand")
    wave.set_defaults(func=cmd_wave)

    ssewave = subs.add_parser(
        "ssewave", help="generate a whole sse-move crop's dossiers from the `shape` recipe")
    ssewave.add_argument("--limit", type=int, default=None,
                         help="cap the bodies selected; default every eligible one")
    ssewave.add_argument("--min-callers", type=int, default=1, dest="min_callers",
                         help="minimum caller count (default 1)")
    ssewave.add_argument("--max-size", type=int, default=192, dest="max_size",
                         help="largest body taken, in bytes (default 192)")
    ssewave.add_argument("--ns", default="obj", help="the namespace the dossiers name")
    ssewave.add_argument("--name", help="the RCF_ symbol to use for a single-body run")
    ssewave.add_argument("--ev", type=int, default=None,
                         help="one EV id for a single-body run, e.g. 456")
    ssewave.add_argument("--ev-first", type=int, default=None, dest="ev_first",
                         help="start of the EV block to allocate; default the first free id")
    ssewave.add_argument("--allow", help="comma-separated VAs the pool refuses, passed through")
    ssewave.add_argument("--only", help="comma-separated VAs to stand and nothing else: the "
                                        "pilot switch, and the way to retry a refused set")
    ssewave.add_argument("--dossier-only", action="store_true", dest="dossier_only",
                         help="write the dossiers and place nothing (the default)")
    ssewave.add_argument("--apply", action="store_true",
                         help="after the dossiers, scaffold, fill, wire and stand the whole "
                              "batch: one diff.cpp write, one build, and a body the diff names "
                              "is unscaffolded and rebuilt away")
    ssewave.add_argument("--book", action="store_true",
                         help="with `--apply`: also run `book` for every survivor and rewrite the "
                              "README figures once")
    ssewave.add_argument("--rehearse", action="store_true",
                         help="chain the wire over the whole batch against the live diff.cpp in "
                              "memory and write nothing: the pre-flight for `--apply`")
    ssewave.add_argument("--dry-run", action="store_true",
                         help="print the plan and the refusals, write nothing")
    ssewave.set_defaults(func=cmd_ssewave)

    dtorwave = subs.add_parser(
        "dtorwave", help="generate the deleting-destructor crop: two families, one recogniser")
    dtorwave.add_argument("--limit", type=int, default=None,
                          help="cap the bodies selected; default every recognisable one")
    dtorwave.add_argument("--ns", default="obj", help="the namespace the dossiers name")
    dtorwave.add_argument("--name", help="the RCF_ symbol to use for a single-body run")
    dtorwave.add_argument("--ev", type=int, default=None,
                          help="one EV id for a single-body run, e.g. 795")
    dtorwave.add_argument("--ev-first", type=int, default=None, dest="ev_first",
                          help="start of the EV block to allocate; default the first free id")
    dtorwave.add_argument("--only", help="comma-separated VAs to stand and nothing else")
    dtorwave.add_argument("--dossier-only", action="store_true", dest="dossier_only",
                          help="write the dossiers and place nothing")
    dtorwave.add_argument("--apply", action="store_true",
                          help="scaffold, fill, wire and stand the whole batch: one build")
    dtorwave.add_argument("--book", action="store_true",
                          help="with `--apply`: also run `book` for every survivor")
    dtorwave.add_argument("--rehearse", action="store_true",
                          help="chain the wire over the batch in memory and write nothing")
    dtorwave.add_argument("--dry-run", action="store_true",
                          help="print the plan and the refusals, write nothing")
    dtorwave.set_defaults(func=cmd_dtorwave)

    cdecl5wave = subs.add_parser(
        "cdecl5wave",
        help="generate the `cdecl5` tail-call crop: one recogniser, one body text")
    cdecl5wave.add_argument("--limit", type=int, default=None,
                            help="cap the bodies selected; default every member of the family")
    cdecl5wave.add_argument("--ns", default="call", help="the namespace the dossiers name")
    cdecl5wave.add_argument("--name", help="the RCF_ symbol to use for a single-body run")
    cdecl5wave.add_argument("--ev", type=int, default=None,
                            help="one EV id for a single-body run, e.g. 1610")
    cdecl5wave.add_argument("--ev-first", type=int, default=None, dest="ev_first",
                            help="start of the EV block to allocate; default the first free id")
    cdecl5wave.add_argument("--only", help="comma-separated VAs to stand and nothing else")
    cdecl5wave.add_argument("--dossier-only", action="store_true", dest="dossier_only",
                            help="write the dossiers and place nothing")
    cdecl5wave.add_argument("--apply", action="store_true",
                            help="scaffold, fill, wire and stand the whole batch: one build")
    cdecl5wave.add_argument("--book", action="store_true",
                            help="with `--apply`: also run `book` for every survivor")
    cdecl5wave.add_argument("--rehearse", action="store_true",
                            help="chain the wire over the batch in memory and write nothing")
    cdecl5wave.add_argument("--dry-run", action="store_true",
                            help="print the plan and the refusals, write nothing")
    cdecl5wave.set_defaults(func=cmd_cdecl5wave)

    wavef = subs.add_parser(
        "wavef",
        help="generate the `cache68` crop: one lazy `[self+0x68]` cache per member")
    wavea = subs.add_parser(
        "wavea",
        help="generate the `push-payload` crop: one vtable-seeded payload per member")
    for wave in (wavef, wavea):
        wave.add_argument("--limit", type=int, default=None,
                          help="cap the bodies selected; default every member of the family")
        wave.add_argument("--ns", default=None,
                          help="the namespace the dossiers name; default the family's own")
        wave.add_argument("--name", help="the RCF_ symbol to use for a single-body run")
        wave.add_argument("--ev", type=int, default=None,
                          help="one EV id for a single-body run")
        wave.add_argument("--ev-first", type=int, default=None, dest="ev_first",
                          help="start of the EV block to allocate; default the first free id")
        wave.add_argument("--only", help="comma-separated VAs to stand and nothing else")
        wave.add_argument("--dossier-only", action="store_true", dest="dossier_only",
                          help="write the dossiers and place nothing")
        wave.add_argument("--apply", action="store_true",
                          help="scaffold, fill, wire and stand the whole batch: one build")
        wave.add_argument("--book", action="store_true",
                          help="with `--apply`: also run `book` for every survivor")
        wave.add_argument("--rehearse", action="store_true",
                          help="chain the wire over the batch in memory and write nothing")
        wave.add_argument("--dry-run", action="store_true",
                          help="print the plan and the refusals, write nothing")
    wavef.set_defaults(func=cmd_wavef)
    wavea.set_defaults(func=cmd_wavea)

    gslotwave = subs.add_parser(
        "gslotwave",
        help="generate the `global-slot forwarder` crop: one fixed image slot per member")
    gslotwave.add_argument("--family", default="slot", choices=("slot", "forwarder", "ctor"),
                           help="`slot`/`forwarder` is the global-slot forwarder family; `ctor` is "
                                "censused but not placed yet")
    gslotwave.add_argument("--limit", type=int, default=None,
                           help="cap the bodies selected; default every member of the family")
    gslotwave.add_argument("--ns", default=None,
                           help="the namespace the dossiers name; default the family's own")
    gslotwave.add_argument("--name", help="the RCF_ symbol to use for a single-body run")
    gslotwave.add_argument("--ev", type=int, default=None,
                           help="one EV id for a single-body run")
    gslotwave.add_argument("--ev-first", type=int, default=None, dest="ev_first",
                           help="start of the EV block to allocate; default the first free id")
    gslotwave.add_argument("--only", help="comma-separated VAs to stand and nothing else")
    gslotwave.add_argument("--dossier-only", action="store_true", dest="dossier_only",
                           help="write the dossiers and place nothing")
    gslotwave.add_argument("--apply", action="store_true",
                           help="scaffold, fill, wire and stand the whole batch: one build")
    gslotwave.add_argument("--book", action="store_true",
                           help="with `--apply`: also run `book` for every survivor")
    gslotwave.add_argument("--rehearse", action="store_true",
                           help="chain the wire over the batch in memory and write nothing")
    gslotwave.add_argument("--dry-run", action="store_true",
                           help="print the plan and the refusals, write nothing")
    gslotwave.set_defaults(func=cmd_gslotwave)

    wavee = subs.add_parser(
        "wavee",
        help="generate the `slot-publish` crop: one 0x6C container, two image slots, one vtable")
    wavee.add_argument("--limit", type=int, default=None,
                       help="cap the bodies selected; default every member of the family")
    wavee.add_argument("--ns", default=None,
                       help="the namespace the dossiers name; default the family's own")
    wavee.add_argument("--name", help="the RCF_ symbol to use for a single-body run")
    wavee.add_argument("--ev", type=int, default=None,
                       help="one EV id for a single-body run")
    wavee.add_argument("--ev-first", type=int, default=None, dest="ev_first",
                       help="start of the EV block to allocate; default the first free id")
    wavee.add_argument("--only", help="comma-separated VAs to stand and nothing else")
    wavee.add_argument("--dossier-only", action="store_true", dest="dossier_only",
                       help="write the dossiers and place nothing")
    wavee.add_argument("--apply", action="store_true",
                       help="scaffold, fill, wire and stand the whole batch: one build")
    wavee.add_argument("--book", action="store_true",
                       help="with `--apply`: also run `book` for every survivor")
    wavee.add_argument("--rehearse", action="store_true",
                       help="chain the wire over the batch in memory and write nothing")
    wavee.add_argument("--dry-run", action="store_true",
                       help="print the plan and the refusals, write nothing")
    wavee.set_defaults(func=cmd_wavee)

    famwave = subs.add_parser(
        "family-wave",
        help="census the families a pilot's own bytes prove, or hand one of them to a lane")
    famwave.add_argument("--pilot", default=None,
                         help="guest VA of the pilot; default the census over the whole image")
    famwave.add_argument("--min", type=int, default=4,
                         help="smallest family to report; default 4")
    famwave.add_argument("--min-size", type=int, default=4, dest="min_size",
                         help="skip bodies under this many bytes; default 4")
    famwave.add_argument("--max-size", type=int, default=256, dest="max_size",
                         help="skip bodies over this many bytes; default 256")
    famwave.add_argument("--limit", type=int, default=25,
                         help="census rows to print; default 25")
    famwave.add_argument("--draft", action="store_true",
                         help="with `--pilot`: draft every untranslated member, print it and "
                              "write the family table (it also writes; drafting is the handoff)")
    famwave.add_argument("--json", action="store_true", help="the family (or census) as data")
    famwave.add_argument("--write", action="store_true",
                         help="write the family table (or the census) under "
                              "assets/logs/accel/family-wave/")
    famwave.set_defaults(func=cmd_family_wave)


    shape = subs.add_parser(
        "shape", help="name the body's pattern and emit its body, fixture and mutations")
    shape.add_argument("addr", help="guest VA, e.g. 0x00063FD0")
    shape.add_argument("--name", help="the RCF_ symbol to use when the VA is not yet translated")
    shape.set_defaults(func=cmd_shape)

    cache = subs.add_parser(
        "cache", help="the decoded-body pool and exact coverage verdict caches")
    cache.add_argument("--clear", action="store_true",
                       help="delete the pool and coverage cache files")
    cache.set_defaults(func=cmd_cache)

    book = subs.add_parser("book", help="close the bookkeeping the gate rejects")
    book.add_argument("--target", help="VA or RCF_ symbol of the target (locates the drafts)")
    book.add_argument("--evidence", help="EVIDENCE section draft; default "
                                         "assets/logs/accel/<va>/evidence.md")
    book.add_argument("--todo", help="TODO entry draft; default "
                                     "assets/logs/accel/<va>/todo.md")
    book.add_argument("--skip-sync", action="store_true", dest="skip_sync",
                      help="do not run `cycle.py sync --write`")
    book.add_argument("--skip-docs", action="store_true", dest="skip_docs",
                      help="do not rewrite the README figures")
    book.add_argument("--skip-checks", action="store_true", dest="skip_checks",
                      help="do not run `progress.py --check` and `preflight`; a wave that books"
                           " hundreds of bodies measures the figures once, at the end")
    book.add_argument("--dry-run", action="store_true", help="report, write nothing")
    cycle.add_record_args(book, record=True)
    book.set_defaults(func=cmd_book)

    sweep = subs.add_parser(
        "sweep", help="prove a whole batch: `mutate --sweep-only` for every selected member")
    sweep.add_argument("target", nargs="*", help="RCF_ symbols; default every --ev/--ns member")
    sweep.add_argument("--ev", help="select the members of one evidence id, e.g. EV-0389")
    sweep.add_argument("--ns", help="select one namespace, e.g. state")
    sweep.add_argument("--limit", type=int, default=0, help="cap the members measured")
    sweep.add_argument("--max-sweep", type=int, default=8, dest="max_sweep",
                       help="mutations measured per body (default 8)")
    sweep.add_argument("--timeout", type=int, default=1800,
                       help="seconds per member before the sweep gives up (default 1800)")
    sweep.add_argument("--batch", action="store_true",
                       help="mutate every member into the same binary, one build per wave "
                            "instead of one build per mutation")
    sweep.add_argument("--chunk", type=int, default=40,
                       help="bodies mutated into one binary per wave (default 40); a chunk "
                            "that cannot be attributed falls back to one body at a time")
    sweep.add_argument("--dry-run", action="store_true",
                       help="list the members without measuring anything")
    sweep.set_defaults(func=cmd_sweep)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
