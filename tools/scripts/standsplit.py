#!/usr/bin/env python3
"""Split the differential stand into independent translation units.

`src/recomp/diff/diff.cpp` used to be one 251 131-line translation unit: all
2 934 `Compare*` families, the 61 828-line `VerifyPatchLayer`, the shared
fixtures and `run()`.  MSVC needs ~42 s for it alone, `/MP` cannot help (one file
is one compilation job), and a wave that adds a single comparator pays for the
whole stand again -- and adding a comparator is what a wave does most often.

This tool derives the split from the file's own top-level unit structure, never
from a line count, and afterwards enforces the invariant that makes the split
safe.  Every unit inside `namespace rc::diff` is exactly one of:

  * a `Compare*` definition -> the shard its name hashes to
  * `VerifyPatchLayer`      -> `diff_patch.cpp` (one unit: its `struct Probe`
                               and the 3 029-row initializer are function-local)
  * anything else           -> `diff_stand.h`, shared by every shard

so the files are

  src/recomp/diff/diff_stand.h        shared fixtures, `inline`, and the
                                      prototypes of every comparator
  src/recomp/diff/diff_stand_<k>.cpp  the `Compare*` families, N shards
  src/recomp/diff/diff_patch.cpp      `VerifyPatchLayer`
  src/recomp/diff/diff.cpp            `run()` and the report

`--check` proves the partition holds, so a comparator that lands in the wrong
file, or one that quietly disappears into a header, fails mechanically instead
of costing a family its cases.

    python tools/scripts/standsplit.py --report          # what the stand is made of
    python tools/scripts/standsplit.py --check           # does the tree obey the split
    python tools/scripts/standsplit.py --write           # emit/repair the split
    python tools/scripts/standsplit.py --write --shards 8

The first `--write` migrates the single unit; every later one only moves a
comparator to the shard its name hashes to and regenerates the prototype block.
Shards are chosen by `crc32(name) % N`, not by line ranges, so a name keeps its
bucket when comparators are inserted around it and a wave never renumbers the
files of the families it did not touch.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIFF_DIR = ROOT / "src" / "recomp" / "diff"
CORE = DIFF_DIR / "diff.cpp"
PATCH = DIFF_DIR / "diff_patch.cpp"
HEADER = DIFF_DIR / "diff_stand.h"
INTERNAL = DIFF_DIR / "diff_internal.h"
SHARD_FMT = "diff_stand_{}.cpp"
DEFAULT_SHARDS = 4
STAND_INCLUDE = '#include "recomp/diff/diff_stand.h"'

NS_OPEN = "namespace rc::diff {"
NS_CLOSE = "}  // namespace rc::diff"
ANON_CLOSE = "}  // namespace"
PROTO_OPEN = "// BEGIN standsplit prototypes -- generated, do not edit"
PROTO_CLOSE = "// END standsplit prototypes"

COMPARATOR = re.compile(r"Totals\s+(Compare\w+)\s*\(")
PATCH_FN = re.compile(r"bool\s+VerifyPatchLayer\s*\(")
TYPE_WORD = ("struct", "class", "union", "enum", "using", "typedef")
PREFIX_WORD = re.compile(r"^(?:template|namespace|struct|class|union|enum|using|typedef"
                         r"|inline|extern)\b")
KEYWORDS = frozenset("""
    alignas alignof asm auto bool break case catch char class const constexpr
    const_cast continue decltype default delete do double dynamic_cast else enum
    explicit export extern false float for friend goto if inline int long mutable
    namespace new noexcept not nullptr operator private protected public register
    reinterpret_cast return short signed sizeof static static_assert static_cast
    struct switch template this throw true try typedef typeid typename union
    unsigned using virtual void volatile wchar_t while
""".split())

# A leading `inline`/`static`/`extern`/`constexpr` is part of a declaration, not its name:
# `_shared()` adds `inline` itself, so every pattern has to look through it.
DECORATION = r"(?:inline\s+|static\s+|extern\s+|constexpr\s+|const\s+)*"

PROVIDES = (
    re.compile(DECORATION + r"(?:struct|class|union)\s+(\w+)"),
    re.compile(DECORATION + r"enum\s+(?:class\s+|struct\s+)?(\w+)"),
    re.compile(DECORATION + r"using\s+(\w+)\s*="),
    re.compile(DECORATION + r"typedef\s+(?s:.*?)\s*(\w+)\s*;"),
    # a variable definition or the start of a function definition: neither is a type, but
    # both provide a name, and a header *type* can need one of them (`kForEachSlots` is a
    # constant `ForEachOutcome` sizes its arrays with), so they belong in the provider map.
    re.compile(DECORATION + r"[\w:]+(?:\s*[*&])?\s+(?:const\s+)?(\w+)\s*[\[=;]"),
    re.compile(DECORATION + r"[\w:]+(?:\s*[*&])?\s+(\w+)\s*\("),
)
IDENT = re.compile(r"[A-Za-z_]\w*")
COMMENT = re.compile(r"//[^\n]*|/\*(?s:.*?)\*/")
TOTALS_LINE = re.compile(r"(?m)^Totals\s+(Compare\w+)\s*\(")


def identifiers(text: str) -> set[str]:
    """Every identifier in `text`, with comments dropped: they name things too often."""
    return set(IDENT.findall(COMMENT.sub(" ", text)))


# --------------------------------------------------------------------------- #
# text helpers
# --------------------------------------------------------------------------- #

def read(path: Path) -> str:
    """Raw text: the stand files are CRLF in the working tree, and stay that way."""
    return path.read_text(encoding="utf-8", errors="replace", newline="")


def eol_of(text: str) -> str:
    return "\r\n" if text[:4096].count("\r\n") else "\n"


def write_if_changed(path: Path, text: str) -> bool:
    if path.exists() and read(path) == text:
        return False
    # Write to a sibling temp file and replace atomically with retries: a rollback
    # re-emits the generated header hundreds of times and a scanner holding it open
    # for a moment used to make a direct write fail with EINVAL (Errno 22).
    data = text.encode("utf-8")
    last = None
    for attempt in range(8):
        tmp = None
        try:
            fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                        dir=str(path.parent))
            os.close(fd)
            tmp = Path(name)
            tmp.write_bytes(data)
            os.replace(tmp, path)
            return True
        except OSError as exc:
            last = exc
            if tmp is not None:
                try:
                    tmp.unlink()
                except OSError:
                    pass
            if attempt < 7:
                time.sleep(0.2 * (attempt + 1))
    raise last


def rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def skip_quoted(text: str, i: int, hi: int) -> int:
    quote = text[i]
    i += 1
    while i < hi:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote or ch == "\n":
            return i + 1
        i += 1
    return i


def skip_noise(text: str, i: int, hi: int) -> int | None:
    """If a comment starts at `i`, the index just past it; otherwise None."""
    if text.startswith("//", i):
        end = text.find("\n", i)
        return hi if end < 0 or end >= hi else end + 1
    if text.startswith("/*", i):
        end = text.find("*/", i + 2)
        return hi if end < 0 else end + 2
    return None


def match_brace(text: str, open_at: int, hi: int) -> int:
    """Index of the `}` closing the `{` at `open_at`, skipping comments/literals."""
    depth = 0
    i = open_at
    while i < hi:
        ch = text[i]
        past = skip_noise(text, i, hi) if ch == "/" else None
        if past is not None:
            i = past
            continue
        if ch in "\"'":
            i = skip_quoted(text, i, hi)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise SystemExit("unbalanced braces: the stand could not be delimited")


def scan_units(text: str, lo: int, hi: int) -> list[dict]:
    """Top-level declarations in `text[lo:hi]`.

    `start` is the first non-blank character (so a comment written above a
    comparator travels with it), `code` the first character after that trivia,
    `end` the `;` or the closing `}` of the declaration.
    """
    units: list[dict] = []
    start = code = None
    open_at = None
    depth = 0
    i = lo
    while i < hi:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        past = skip_noise(text, i, hi) if ch == "/" else None
        if past is not None:
            if start is None:
                start = i
            i = past
            continue
        if start is None:
            start = i
        if code is None:
            code = i
        if ch in "\"'":
            i = skip_quoted(text, i, hi)
            continue
        if ch == "{":
            if depth == 0 and open_at is None:
                open_at = i
            depth += 1
            i += 1
            continue
        if ch == "}":
            depth -= 1
            if depth < 0:
                raise SystemExit(f"unbalanced '}}' at offset {i}")
            i += 1
            if depth == 0:
                if i < hi and text[i] == ";":
                    i += 1
                units.append({"start": start, "code": code, "open": open_at, "end": i})
                start = code = open_at = None
            continue
        if ch == ";" and depth == 0:
            i += 1
            units.append({"start": start, "code": code, "open": open_at, "end": i})
            start = code = open_at = None
            continue
        if ch == "#":
            raise SystemExit(f"preprocessor directive inside the stand at offset {i}; "
                             "standsplitting only handles plain C++ declarations")
        i += 1
    if start is not None:
        units.append({"start": start, "code": code, "open": open_at, "end": hi})
    return units


def first_word(text: str, unit: dict) -> str:
    """The unit's own first token, looking through an `inline` the split added.

    Reloading a written header has to classify a unit exactly as the monolith did,
    and `_shared` prefixes `inline` to the unit's first code token; without this the
    unit would come back as `inline` and move between the header's groups.
    """
    ident = IDENT.match(text, unit["code"])
    if ident is None:
        return ""
    if ident.group(0) != "inline":
        return ident.group(0)
    line_end = text.find("\n", ident.end())
    nxt = IDENT.search(text, ident.end(), len(text) if line_end < 0 else line_end)
    return nxt.group(0) if nxt else ident.group(0)


def provides(text: str, unit: dict) -> str | None:
    head = text[unit["code"]:unit["end"]]
    for pattern in PROVIDES:
        match = pattern.match(head)
        if match and match.group(1) not in KEYWORDS:
            return match.group(1)
    return None


def classify(text: str, unit: dict) -> tuple[str, str]:
    code = text[unit["code"]:unit["code"] + 300]
    match = COMPARATOR.match(code)
    if match:
        return "comparator", match.group(1)
    match = PATCH_FN.match(code)
    if match:
        return "patch", "VerifyPatchLayer"
    return "other", first_word(text, unit)


def prototype(text: str, unit: dict) -> str:
    if unit["open"] is None:
        body = text[unit["code"]:unit["end"]].rstrip()
        return body if body.endswith(";") else body + ";"
    return text[unit["code"]:unit["open"]].rstrip() + ";"


def proto_id(text: str, unit: dict) -> str:
    """Identity of one definition: its signature, not its name.

    Two comparators can share a name (`CompareAbsStoreSpan` is overloaded on its
    function-pointer alias), so a name-keyed map silently drops one definition.
    The signature is unique by construction and survives a re-read of the split.
    """
    return " ".join(prototype(text, unit).split())


def bucket(name: str, shards: int) -> int:
    return zlib.crc32(name.encode("ascii")) % shards


def text_of(text: str, unit: dict) -> str:
    return text[unit["start"]:unit["end"]]


# --------------------------------------------------------------------------- #
# one stand `.cpp`: banner, `namespace rc::diff {`, units, close
# --------------------------------------------------------------------------- #

class StandFile:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.text = read(path)
        self.eol = eol_of(self.text)
        ns = self.text.find(NS_OPEN)
        if ns < 0:
            raise SystemExit(f"{rel(path)}: no `{NS_OPEN}`")
        brace = self.text.find("{", ns)
        close = match_brace(self.text, brace, len(self.text))
        self.head = self.text[:brace + 1]
        self.tail = self.text[close:]
        self.units = scan_units(self.text, brace + 1, close)


# --------------------------------------------------------------------------- #
# the model
# --------------------------------------------------------------------------- #

class Model:
    def __init__(self, shards: int) -> None:
        self.shards = shards
        self.eol = "\n"
        self.core_head = ""            # through the `{` of `namespace rc::diff`
        self.core_tail = ""            # from the closing `}  // namespace rc::diff`
        self.core_units: list[dict] = []
        self.core_source = ""
        self.core_relocated: list[str] = []
        self.patch_source = ""
        self.patch_unit: dict | None = None
        self.header_prefix = ""        # hand-managed part, regenerated only by migration
        self.header_source = ""
        self.header_units: list[dict] = []
        self.comparators: dict[str, str] = {}
        self.comparator_units: dict[str, dict] = {}
        self.scanned: set[int] = set()   # every unit of the source, by identity
        self.comparator_names: dict[str, str] = {}
        self.prototypes: dict[str, str] = {}
        self.origin = ""
        self.shaped_total = 0

    @classmethod
    def load(cls, shards: int) -> "Model":
        model = cls(shards)
        if PATCH.exists():
            model._load_split()
        else:
            model._load_monolith()
        return model

    def _load_monolith(self) -> None:
        text = read(CORE)
        self.origin = "one translation unit"
        self.eol = eol_of(text)
        ns = text.find(NS_OPEN)
        anon = text.find("namespace {", ns)
        if ns < 0 or anon < 0:
            raise SystemExit(f"{rel(CORE)}: cannot find `{NS_OPEN} namespace {{`")
        body = anon + len("namespace {")
        found = re.search(r"(?m)^int run\(\)", text[body:])
        if found is None:
            raise SystemExit(f"{rel(CORE)}: cannot find `int run()`")
        run_at = found.start() + body
        anon_close = text.rindex(ANON_CLOSE, body, run_at)
        region_end = text.rindex("\n", body, anon_close) + 1

        self.core_head = self._with_stand_include(text[:ns]) + NS_OPEN
        self.core_tail = text[text.rindex(NS_CLOSE):]
        self.core_source = text
        core_region_end = text.rindex(NS_CLOSE)
        core_start = text.find("\n", anon_close) + 1
        self.core_units = scan_units(text, core_start, core_region_end)
        if not self.core_units:
            raise SystemExit(f"{rel(CORE)}: nothing after the anonymous namespace closes")
        self.scanned.update(id(unit) for unit in self.core_units)

        self.patch_source = text
        self.header_source = text
        header_units: list[dict] = []
        for unit in scan_units(text, body, region_end):
            self.scanned.add(id(unit))
            kind, name = classify(text, unit)
            if kind == "comparator":
                key = proto_id(text, unit)
                if key in self.comparators:
                    raise SystemExit(f"comparator {name} is defined twice with one signature")
                self.comparators[key] = text_of(text, unit)
                self.comparator_units[key] = unit
                self.comparator_names[key] = name
                self.prototypes[key] = prototype(text, unit)
            elif kind == "patch":
                if self.patch_unit is not None:
                    raise SystemExit("two `VerifyPatchLayer` definitions")
                self.patch_unit = unit
                self.prototypes[name] = prototype(text, unit)
            else:
                header_units.append(unit)
        self.header_units = header_units
        self.shaped_total = len(TOTALS_LINE.findall(text[body:region_end]))

    def _load_split(self) -> None:
        core = StandFile(CORE)
        shard_paths = sorted(DIFF_DIR.glob(SHARD_FMT.format("*")))
        self.origin = f"{len(shard_paths)} comparator shards"
        self.eol = core.eol
        self.core_head = core.head
        self.core_tail = core.tail
        self.core_source = core.text
        self.core_units = core.units
        for unit in core.units:
            self.scanned.add(id(unit))
            kind, name = classify(core.text, unit)
            if kind == "comparator":
                key = proto_id(core.text, unit)
                self.comparators[key] = text_of(core.text, unit)
                self.comparator_units[key] = unit
                self.comparator_names[key] = name
                self.core_relocated.append(name)

        patch = StandFile(PATCH)
        self.patch_source = patch.text
        for unit in patch.units:
            self.scanned.add(id(unit))
            kind, name = classify(patch.text, unit)
            if kind != "patch":
                raise SystemExit(f"{rel(PATCH)} holds a non-patch unit: {name}")
            if self.patch_unit is not None:
                raise SystemExit("two `VerifyPatchLayer` definitions")
            self.patch_unit = unit
            self.prototypes[name] = prototype(patch.text, unit)
        if self.patch_unit is None:
            raise SystemExit(f"{rel(PATCH)}: no `VerifyPatchLayer`")

        header = StandFile(HEADER)
        marker = header.text.find(PROTO_OPEN)
        if marker < 0:
            raise SystemExit(f"{rel(HEADER)}: no `{PROTO_OPEN}` marker")
        marker_end = header.text.find(PROTO_CLOSE, marker)
        if marker_end < 0:
            raise SystemExit(f"{rel(HEADER)}: no `{PROTO_CLOSE}` marker")
        marker_end += len(PROTO_CLOSE)
        self.header_source = header.text
        close_line = marker_end - len(PROTO_CLOSE)
        for unit in header.units:
            # The prototype block is regenerated from `self.prototypes`, so its rows
            # are not definitions and must not enter the model as ones. The test is on
            # the unit's first *code* offset, not on `start`: a definition that follows
            # the block has its leading comment absorbed into the closing marker's line,
            # so its `start` lies inside the span while the declaration itself does not.
            if marker <= unit["code"] < marker_end:
                continue
            if close_line <= unit["start"] < marker_end:
                # Only the unit standing right after the block absorbed its last line;
                # everything past the block keeps the start the scan gave it.
                unit = dict(unit)
                at = marker_end
                while at < unit["end"] and header.text[at] in " \t\r\n":
                    at += 1
                unit["start"] = at
                unit["code"] = max(unit["code"], at)
            self.scanned.add(id(unit))
            kind, name = classify(header.text, unit)
            if kind == "comparator":
                key = proto_id(header.text, unit)
                self.comparators[key] = text_of(header.text, unit)
                self.comparator_names[key] = name
            elif kind == "patch":
                raise SystemExit(f"{rel(HEADER)} holds `VerifyPatchLayer`")
            else:
                self.header_units.append(unit)

        for path in shard_paths:
            shard = StandFile(path)
            for unit in shard.units:
                kind, name = classify(shard.text, unit)
                if kind != "comparator":
                    raise SystemExit(f"{rel(path)} holds a non-comparator unit: {name}")
                key = proto_id(shard.text, unit)
                if key in self.comparators:
                    raise SystemExit(f"comparator {name} is defined more than once")
                self.comparators[key] = text_of(shard.text, unit)
                self.comparator_units[key] = unit
                self.comparator_names[key] = name
                self.prototypes[key] = prototype(shard.text, unit)
                self.scanned.add(id(unit))

        missing = set(self.prototypes) - set(self.comparators) - {"VerifyPatchLayer"}
        if missing:
            raise SystemExit(f"prototype without a definition: {sorted(missing)[:5]}")
        orphans = set(self.comparators) - set(self.prototypes) - {"VerifyPatchLayer"}
        if orphans:
            raise SystemExit(f"comparator without a prototype: {sorted(orphans)[:5]}")

    # ---- emitting --------------------------------------------------------- #

    def header_text(self) -> str:
        eol = self.eol
        prefix = self._fresh_header_prefix()
        types, helpers = self.shared_groups()

        def block_of(group: list[dict]) -> str:
            return (eol + eol).join(self._shared(text_of(self.header_source, unit)).rstrip()
                                    for unit in group)

        prototypes = [PROTO_OPEN]
        prototypes += [self.prototypes[name].rstrip() for name in sorted(self.prototypes)]
        prototypes.append(PROTO_CLOSE)

        parts = [prefix.rstrip()]
        if types:
            parts.append(block_of(types))
        parts.append(eol.join(prototypes))
        if helpers:
            parts.append(block_of(helpers))
        return eol.join(parts) + eol + eol + "}" + eol

    def shared_groups(self) -> tuple[list[dict], list[dict]]:
        """Types first, then the prototypes, then everything else.

        The prototypes name header types, so the types have to precede the block; the
        families below it hold `&CompareX`, so anything that names a comparator has to
        follow it. Inside a group the order is the source order -- which compiled as one
        file and is therefore valid -- repaired only where the split itself moved a
        definition: a type that sizes an array with `kForEachSlots` needs that constant
        emitted before it, and the constant is a variable, so it belongs to the second
        group unless it is pulled up here.
        """
        providers = self._providers()
        types: list[dict] = []
        helpers: list[dict] = []
        for unit in self.header_units:
            word = first_word(self.header_source, unit)
            (types if word in TYPE_WORD else helpers).append(unit)

        # Close the type group over what its members use: a promoted unit is emitted
        # with its own text, so only its position changes.
        comparator_names = set(self.comparator_names.values())
        promoted: set[int] = {id(unit) for unit in types}
        pending = list(types)
        while pending:
            unit = pending.pop()
            for name in sorted(identifiers(text_of(self.header_source, unit))):
                other = providers.get(name)
                if other is None or id(other) in promoted:
                    continue
                if name in comparator_names:
                    raise SystemExit(
                        f"{name} is needed by a header type, but the prototypes come "
                        f"after the types: {name} cannot be promoted")
                types.append(other)
                promoted.add(id(other))
                pending.append(other)
        helpers = [unit for unit in helpers if id(unit) not in promoted]
        return self._dependency_order(types), self._dependency_order(helpers)

    def _providers(self) -> dict[str, dict]:
        """Name -> the header unit that defines it; the first definition wins."""
        providers: dict[str, dict] = {}
        for unit in self.header_units:
            name = provides(self.header_source, unit)
            if name:
                providers.setdefault(name, unit)
        return providers

    def _dependency_order(self, units: list[dict]) -> list[dict]:
        """Topological order of `units` over what they define and use.

        Always taking the lowest source position that is ready means a group whose
        source order is already valid comes back unchanged: this only moves a unit when
        the source order really would not compile.
        """
        if len(units) < 2:
            return units
        position = {id(unit): index for index, unit in enumerate(units)}
        providers = self._providers()
        needs: dict[int, set[int]] = {}
        for unit in units:
            deps: set[int] = set()
            for name in identifiers(text_of(self.header_source, unit)):
                other = providers.get(name)
                if other is not None and other is not unit and id(other) in position:
                    deps.add(id(other))
            needs[id(unit)] = deps

        by_id = {id(unit): unit for unit in units}
        order: list[dict] = []
        while needs:
            ready = [unit_id for unit_id, deps in needs.items() if not deps]
            if not ready:
                stuck = sorted(position[unit_id] for unit_id in needs)
                raise SystemExit(
                    f"these header units need each other: source offsets {stuck[:5]}")
            pick = min(ready, key=position.get)
            order.append(by_id[pick])
            del needs[pick]
            for deps in needs.values():
                deps.discard(pick)
        return order

    def _fresh_header_prefix(self) -> str:
        eol = self.eol
        ns = self.core_source.find(NS_OPEN)
        includes = [line.rstrip() for line in self.core_source[:ns].splitlines()
                    if line.lstrip().startswith("#include")
                    and line.strip() != STAND_INCLUDE]
        banner = [
            "// Differential stand: declarations shared by the split stand files.",
            "//",
            "// `tools/scripts/standsplit.py` produced this split from the single",
            "// translation unit the stand used to be -- one 251 131-line `diff.cpp` that",
            "// cost ~42 s to compile, so every wave that added one comparator paid for all",
            "// of them again. The files now are",
            "//",
            "//   diff.cpp            `run()`, the families and the report",
            "//   diff_stand_<k>.cpp  the `Compare*` families, one bucket per shard",
            "//   diff_patch.cpp      `VerifyPatchLayer` -- one unit, because its probe",
            "//                       table is a single function-local initializer",
            "//   diff_stand.h        this file: the shared fixtures and the prototypes",
            "//",
            "// The fixtures live here and not in one shard because several shards use them",
            "// and because `run()` reads the tables some of them fill. They are `inline`,",
            "// which gives each exactly one instance across the program: a per-TU copy of a",
            "// `kCompare*Totals` would silently drop cases, and a per-TU copy of an array",
            "// holding `&CompareX` would break the pointer the report compares against.",
            "//",
            "// A new shared fixture belongs here, next to its siblings. A new comparator",
            "// belongs in the shard `standsplit.py --report` names for it -- `--check`",
            "// refuses a tree where it landed anywhere else.",
            "",
            "#pragma once",
            "",
        ]
        return eol.join(banner + includes) + eol + eol + NS_OPEN + eol + eol

    def _with_stand_include(self, prefix: str) -> str:
        """`diff.cpp` reads the shared fixtures, so its include block gains the header."""
        if STAND_INCLUDE in prefix:
            return prefix
        parts = prefix.splitlines(keepends=True)
        last = max((i for i, line in enumerate(parts)
                    if line.lstrip().startswith("#include")), default=len(parts) - 1)
        parts.insert(last + 1, STAND_INCLUDE + self.eol)
        return "".join(parts)

    def _shared(self, text: str) -> str:
        """A header unit, made single-instance.

        The prefix goes on the first *code* token, not at the top of the text: a
        header unit usually carries a block of prose about the shape it stands for
        first, and `inline` in front of a comment makes the reload classify the unit
        by `inline` instead of by what it declares.
        """
        text = re.sub(r"(?m)^static\s+", "inline ", text)
        at = 0
        end = len(text)
        while at < end:
            if text[at] in " \t\r\n":
                at += 1
                continue
            if text[at] == "/":
                past = skip_noise(text, at, end)
                if past is not None:
                    at = past
                    continue
            break
        if at < end and PREFIX_WORD.match(text[at:at + 64]):
            return text
        return text[:at] + "inline " + text[at:]

    def _cpp(self, units: list[str]) -> str:
        eol = self.eol
        body = (eol + eol).join(unit.rstrip() for unit in units)
        head = STAND_INCLUDE + eol + eol + NS_OPEN + eol
        if body:
            head += eol + body
        return head + eol + eol + NS_CLOSE + eol

    def outputs(self) -> dict[Path, str]:
        eol = self.eol
        out: dict[Path, str] = {HEADER: self.header_text()}
        groups: list[list[str]] = [[] for _ in range(self.shards)]
        emitted: set[int] = set()
        carried: list[str] = []

        def use(unit: dict, source: str | None = None) -> None:
            if id(unit) in emitted:
                raise SystemExit(f"{rel(CORE)}: one unit emitted twice")
            emitted.add(id(unit))
            # A unit reduced to nothing by the parse would still pass the coverage count,
            # so the text itself is carried through and looked for in the output. Header
            # units are excluded from that check because `_shared` rewrites them; their
            # geometry is still checked.
            if unit["end"] - unit["start"] < 2:
                raise SystemExit(f"{rel(CORE)}: a top-level unit was parsed to nothing")
            if source is None:
                return
            text = text_of(source, unit).strip()
            carried.append(text)

        for unit in self.header_units:
            use(unit)

        for key in sorted(self.comparators, key=lambda k: (self.comparator_names[k], k)):
            groups[bucket(self.comparator_names[key], self.shards)].append(self.comparators[key])
            if key in self.comparator_units:
                use(self.comparator_units[key])
        for index, group in enumerate(groups):
            out[DIFF_DIR / SHARD_FMT.format(index)] = self._cpp(group)

        patch = [text_of(self.patch_source, self.patch_unit)] if self.patch_unit else []
        out[PATCH] = self._cpp(patch)
        if self.patch_unit is not None:
            use(self.patch_unit, self.patch_source)

        kept = [text_of(self.core_source, unit) for unit in self.core_units
                if classify(self.core_source, unit)[0] == "other"]
        for unit in self.core_units:
            if classify(self.core_source, unit)[0] == "other":
                use(unit, self.core_source)
        core = self.core_head + eol
        if kept:
            core += eol + (eol + eol).join(unit.rstrip() for unit in kept)
        core += eol + eol + self.core_tail.lstrip("\r\n")
        out[CORE] = core

        lost = self.scanned - emitted
        if lost:
            raise SystemExit(f"{rel(CORE)}: {len(lost)} top-level units would be dropped")
        whole = "".join(text for text in out.values())
        for text in carried:
            if text not in whole:
                raise SystemExit(f"{rel(CORE)}: a top-level unit did not reach the output:"
                                 f" {text[:60]!r}")
        return out

    # ---- reporting -------------------------------------------------------- #

    def report(self) -> list[str]:
        lines = [f"stand: {self.origin}"]
        names = set(self.comparator_names.values())
        lines.append(f"comparators: {len(self.comparators)} definitions, {len(names)} names")
        counts = [0] * self.shards
        sizes = [0] * self.shards
        for key, text in self.comparators.items():
            index = bucket(self.comparator_names[key], self.shards)
            counts[index] += 1
            sizes[index] += text.count("\n")
        for index in range(self.shards):
            lines.append(f"  {SHARD_FMT.format(index):20s} {counts[index]:5d} comparators,"
                         f" {sizes[index]:7d} lines")
        if counts and min(counts) and max(counts) / min(counts) > 1.15:
            lines.append("  WARNING: buckets are unbalanced; choose another N")
        patch_lines = (text_of(self.patch_source, self.patch_unit).count("\n")
                       if self.patch_unit else 0)
        lines.append(f"  {'diff_patch.cpp':20s} {patch_lines:5d} unit, "
                     f"{patch_lines:7d} lines (a floor sharding cannot remove)")
        shared = sum(text_of(self.header_source, unit).count("\n")
                     for unit in self.header_units)
        lines.append(f"  {'diff_stand.h':20s} {len(self.header_units):5d} shared units,"
                     f" {shared:7d} lines")
        lines.append(f"  {'prototypes':20s} {len(self.prototypes):5d}")
        shaped_in_header = [name for unit in self.header_units
                            for name in TOTALS_LINE.findall(text_of(self.header_source, unit))]
        if self.shaped_total:
            lines.append(f"reconcile: {self.shaped_total} lines shaped like a comparator"
                         f" = {len(self.comparators)} sharded"
                         f" + {len(shaped_in_header)} kept in the header")
            if self.shaped_total != len(self.comparators) + len(shaped_in_header):
                lines.append("  WARNING: the comparator count does not reconcile with the source")
        for name in shaped_in_header:
            lines.append(f"  {name} is a template, so it stays in diff_stand.h")
        for title, items in self.hazards():
            lines.append(f"{title}: {len(items)}")
            lines += [f"  {item}" for item in items[:12]]
        return lines

    def header_ordering_problems(self) -> list[str]:
        """A name used before the unit that defines it: the one defect the order can hold."""
        for title, items in self.hazards():
            if title == "header units used before they are declared":
                return items
        return []

    def hazards(self) -> list[tuple[str, list[str]]]:
        """Ordering and shadowing risks the split introduces, measured not assumed."""
        types, helpers = self.shared_groups()
        emitted = types + helpers
        order = {id(unit): index for index, unit in enumerate(emitted)}
        providers = self._providers()

        # Everything the prototypes need is emitted before them, so a name provided
        # *after* its user is the only ordering defect a group can still hold.
        early: list[str] = []
        for position, unit in enumerate(emitted):
            user = provides(self.header_source, unit) or f"unit at {unit['start']}"
            for name in sorted(identifiers(text_of(self.header_source, unit))):
                other = providers.get(name)
                if other is None or other is unit or order.get(id(other), -1) < 0:
                    continue
                if order[id(other)] > position:
                    early.append(f"{user} uses {name}, which is emitted after it")

        internal = identifiers(read(INTERNAL))
        declared = set(self.comparator_names.values()) \
            | ({provides(self.header_source, unit) for unit in self.header_units} - {None})
        shadows = [f"{name} is also declared in diff_internal.h"
                   for name in sorted(declared)
                   if name in internal]

        helper_names = {provides(self.header_source, unit) for unit in helpers} - {None}
        type_names = {provides(self.header_source, unit) for unit in types} - {None}
        proto_fn = [f"prototype {self.comparator_names.get(key, key)} names {other}"
                    for key, text in self.prototypes.items()
                    for other in sorted(identifiers(text) & helper_names)]

        proto_type = [f"prototype {self.comparator_names.get(key, key)} uses type {other}"
                      for key, text in self.prototypes.items()
                      for other in sorted(identifiers(text) & type_names)]

        return [
            ("names diff_internal.h also declares (would redefine after the split)",
             shadows),
            ("header units used before they are declared", early),
            ("prototypes that name a function or variable", proto_fn),
            ("prototypes that use a header type (types are emitted first, so this is fine)",
             proto_type),
        ]


# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--shards", type=int, default=None,
                        help="number of comparator shards "
                             f"(default: whatever the tree has, else {DEFAULT_SHARDS})")
    parser.add_argument("--report", action="store_true",
                        help="print the unit census and the split's hazards")
    parser.add_argument("--write", action="store_true", help="emit or repair the split")
    parser.add_argument("--check", action="store_true",
                        help="verify the tree matches the split, without writing")
    args = parser.parse_args(argv)
    if not (args.report or args.write or args.check):
        parser.print_help()
        return 2

    existing = len(list(DIFF_DIR.glob(SHARD_FMT.format("*"))))
    shards = args.shards or existing or DEFAULT_SHARDS
    if shards < 1:
        parser.error("--shards must be at least 1")

    model = Model.load(shards)
    print("\n".join(model.report()))
    if args.report and not (args.write or args.check):
        return 0

    outs = model.outputs()
    ordering = model.header_ordering_problems()
    if ordering:
        print("the shared header would not compile in this order:")
        for line in ordering[:12]:
            print(f"  {line}")
        print("this is a split defect, not a stale tree: fix shared_groups/_providers")
        return 1

    if args.check:
        bad: list[str] = []
        for path, text in sorted(outs.items()):
            if not path.exists():
                bad.append(f"missing: {rel(path)}")
            elif read(path) != text:
                bad.append(f"differs: {rel(path)}")
        bad += [f"stray: {rel(path)}" for path in sorted(DIFF_DIR.glob("diff_*.cpp"))
                if path not in outs]
        if bad:
            print("the stand does not match its split:")
            for line in bad:
                print(f"  {line}")
            print("run `python tools/scripts/standsplit.py --write` to repair")
            return 1
        print(f"stand split OK: {len(model.comparators)} comparators over {shards} shards,"
              f" {len(model.header_units)} shared units, {len(model.prototypes)} prototypes")
        return 0

    for name in sorted(model.core_relocated):
        print(f"  moved out of diff.cpp: {name}")
    changed = [rel(path) for path, text in sorted(outs.items()) if write_if_changed(path, text)]
    for path in sorted(DIFF_DIR.glob(SHARD_FMT.format("*"))):
        if path not in outs:
            path.unlink()
            changed.append(f"removed {rel(path)}")
    print("wrote:" if changed else "already up to date")
    for name in changed:
        print(f"  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
