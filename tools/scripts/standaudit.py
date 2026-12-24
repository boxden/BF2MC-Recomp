"""Static honesty audit of the differential stand.

`AGENTS.md` §7.2 says the stand is the only behavioural oracle and must never be
weakened to make a translation pass. A wave that lands hundreds of bodies at a
time can weaken it by accident -- deleting a comparator, dropping a member row,
or deleting a case -- and the gate would still print PASS, because the run only
proves that what is left agrees.

So this compares the stand in the working tree against a baseline revision and
refuses every shrink:

* a `Compare*` wrapper or a `VerifyCompare*Family()` that existed and is gone;
* a lower case count inside a comparator that still exists, counted both ways a case can be
  taken: `++totals.cases` inline and an `ExpectContract(...)` call, which increments the same
  counter inside `diff_internal.h` and is therefore invisible to a search for the literal;
* a member row removed from a `kCompare*Family[]` array, or a `[N]` totals array
  whose size no longer matches the row count;
* an added line that looks like a bypass (`problems--`, `cases--`, `continue`
  before the comparisons, an "accepted" note).

Growth is fine -- that is the whole point of a wave. Only losing coverage fails.

The stand is split over several translation units (`standsplit.py`): the core `diff.cpp`,
`diff_stand_N.cpp` for the comparators, `diff_stand.h` for the shared types, helper
templates, family tables and prototypes, `effect_table.cpp` for the Effect member table
(EV-8228) and `diff_patch.cpp` for `VerifyPatchLayer`. The audit therefore reads the whole
stand as one text again -- definitions from the `*.cpp` files, prototypes excluded by
requiring a `{` body -- so the split changes nothing it measures. A file that does not exist
at the baseline revision counts as entirely added.

    python tools/scripts/standaudit.py                 # against HEAD
    python tools/scripts/standaudit.py --baseline 8408d77
    python tools/scripts/standaudit.py --list          # what it measures
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

STAND_DIR = Path("src/recomp/diff")

# Every generated file of the stand. `diff_stand.h` carries the shared units, the family
# tables and the comparator prototypes; the `*.cpp` files carry the definitions. Discovery
# rather than a fixed list, so a run with another shard count is audited without an edit.
def stand_files(root: Path = STAND_DIR) -> list[Path]:
    header = root / "diff_stand.h"
    # EV-8228: `effect_table.cpp` is the hand-added assembler; the Effect family rows live in
    # eight static chunk TUs `effect_table_0..7.cpp`, where each array is a function-local
    # static declared inside its `EffectFamilyRows_N` accessor (EV-8228); FAMILY_DECL accepts
    # the indentation and `static` so the merged family still counts every row. Include all of
    # them so a dropped row is still refused, and so the audit does not depend on the chunk count.
    tables = sorted(root.glob("effect_table*.cpp"))
    return (sorted(root.glob("diff*.cpp"))
            + tables
            + ([header] if header.exists() else []))


def read_stand(root: Path = STAND_DIR) -> str:
    return "\n".join(path.read_text(encoding="utf-8", errors="replace")
                     for path in stand_files(root))

WRAPPER = re.compile(r"^Totals\s+(Compare\w+)\s*\(", re.M)
FAMILY_FN = re.compile(r"^(?:(?:static|inline)\s+)*(?:void|Totals)\s+(VerifyCompare\w+)\s*\(", re.M)
FAMILY_DECL = re.compile(r"^[ \t]*(?:(?:static|inline|extern)\s+)*const\s+"
                        r"(?:std::vector\s*<\s*)?\w*Member(?:\s*>\s*)?\s+"
                        r"(kCompare\w+Family(?:_\d+)?)(?:\[\])?\s*=\s*", re.M)
ROTALS_DECL = re.compile(r"^(?:(?:static|inline)\s+)+Totals\s+(kCompare\w+Totals)\[(\w+)\]", re.M)
COUNT_DECL = re.compile(r"^(?:(?:static|inline)\s+)*constexpr\s+size_t\s+(kCompare\w+Count)\s*=\s*"
                        r"sizeof\((\w+)\)\s*/\s*sizeof\(\2\[0\]\)", re.M)
# A member row starts with its VA and a second field that is not a plain hex constant: this
# stops an Effect row's inner window initializer (`     {0x00000000u, 0x00000000u, ...}`) from
# being counted as a row of its own (it doubled the Effect family and hid real counts).
ROW = re.compile(r"^[ \t]*\{[ \t]*(0x[0-9A-Fa-f]{8})u[ \t]*,(?![ \t]*0x)", re.M)
INLINE_ROW = re.compile(r"[ \t]*\{\s*(0x[0-9A-Fa-f]{8})u\s*,")
CASE = re.compile(r"\+\+totals\.cases")
# A comparator built on the shared contract helper counts its case inside `diff_internal.h`,
# not in its own text, so the literal above cannot see it. Count the helper call as a case site
# too: a family that swaps `ExpectContract` for `++totals.cases` then reads as a shrink rather
# than as an invisible change.
CONTRACT = re.compile(r"\bExpectContract\s*\(")

BYPASS = (
    (re.compile(r"problems\s*--"), "decrements the failure counter"),
    (re.compile(r"totals\.cases\s*--"), "decrements the case counter"),
    (re.compile(r"\bcontinue\b[^;]*//.*\b(skip|skip:)"), "skips a case"),
    (re.compile(r"//.*\bmismatch accepted\b", re.I), "accepts a mismatch"),
    (re.compile(r"\breturn Totals\{\}"), "returns an empty total"),
)


def body(text: str, start: int) -> str:
    """The brace-matched body of the definition whose `{` is at or after `start`.

    Braces inside comments and string/character literals do not count: a comparator that
    prints `"{"` would otherwise never close and would swallow every comparator after it,
    which inflates its case count and blinds the audit to a real loss.
    """
    open_at = text.find("{", start)
    if open_at < 0:
        return ""
    depth = 0
    i = open_at
    size = len(text)
    while i < size:
        ch = text[i]
        if ch == "/" and i + 1 < size and text[i + 1] == "/":
            end = text.find("\n", i)
            i = size if end < 0 else end
            continue
        if ch == "/" and i + 1 < size and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = size if end < 0 else end + 2
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < size:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_at:i + 1]
        i += 1
    return text[open_at:]


def definitions(text: str) -> list[tuple[str, int]]:
    """Every `Totals CompareX(...) {` definition as (name, index of the `{`).

    A prototype -- `Totals CompareX(...);` in `diff_stand.h` -- matches the same opening text,
    so the signature is walked to its closing paren and the next non-blank character decides:
    `{` is a definition, `;` is a prototype. Without that, every prototype would be counted as
    a comparator and `body()` would hand it the next definition's cases.
    """
    out: list[tuple[str, int]] = []
    for m in WRAPPER.finditer(text):
        depth = 0
        i = m.end() - 1
        while i < len(text):
            ch = text[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == ";":
                break
            i += 1
        while i + 1 < len(text) and text[i + 1] in " \t\r\n":
            i += 1
        if i + 1 < len(text) and text[i + 1] == "{":
            out.append((m.group(1), i + 1))
    return out


def parse(text: str) -> dict:
    wrappers = dict(definitions(text))
    families = {}
    for m in FAMILY_DECL.finditer(text):
        block = body(text, m.end())
        rows = [row.group(1).upper() for row in ROW.finditer(block)]
        # A vector table can put its first row on the declaration's own line, where `ROW`
        # (anchored at line start) would miss it and under-report the family's size.
        open_brace = text.find("{", m.end())
        first = INLINE_ROW.match(text, open_brace + 1) if open_brace >= 0 else None
        if first is not None:
            rows.insert(0, first.group(1).upper())
        families[m.group(1)] = rows
    # EV-8228: the eight chunk arrays are one logical family. Merge them into
    # `kCompareEffectFamily` in chunk order so the row audit compares the same table the
    # runtime assembler builds, and a dropped row in any chunk is still refused.
    chunked = sorted((name for name in families
                      if re.fullmatch(r"kCompareEffectFamily_\d+", name)),
                     key=lambda name: int(name.rsplit("_", 1)[1]))
    if chunked:
        merged: list[str] = []
        for name in chunked:
            merged.extend(families.pop(name))
        families.setdefault("kCompareEffectFamily", []).extend(merged)
    case_counts = {}
    for name, at in wrappers.items():
        case_counts[name] = (len(CASE.findall(body(text, at)))
                             + len(CONTRACT.findall(body(text, at))))
    counts = {m.group(1): m.group(2) for m in COUNT_DECL.finditer(text)}
    totals = {}
    for m in ROTALS_DECL.finditer(text):
        size = m.group(2)
        if size.isdigit():
            totals[m.group(1)] = int(size)
            continue
        # `inline Totals kX[KCount]` with `KCount = sizeof(KFamily) / sizeof(KFamily[0])`:
        # resolve it, so a totals array sized by the wrong family's count still reads as a
        # row-count mismatch instead of passing silently.
        totals[m.group(1)] = len(families.get(counts.get(size, ""), [])) or None
    return {
        "wrappers": wrappers,
        "family_fns": {m.group(1) for m in FAMILY_FN.finditer(text)},
        "families": families,
        "cases": case_counts,
        "totals": totals,
    }


def baseline_text(rev: str) -> str | None:
    """The stand as one text at `rev`: the monolith before the split, the parts after it."""
    at_rev = subprocess.run(["git", "ls-tree", "-r", "--name-only", rev, "--",
                             STAND_DIR.as_posix()],
                            capture_output=True, text=True, check=False)
    if at_rev.returncode != 0:
        return None
    names = {line.strip() for line in at_rev.stdout.splitlines() if line.strip()}
    wanted = sorted(name for name in names
                    if Path(name).suffix == ".cpp" and Path(name).name.startswith("diff"))
    if STAND_DIR.joinpath("diff_stand.h").as_posix() in names:
        wanted.append(STAND_DIR.joinpath("diff_stand.h").as_posix())
    # EV-8228: the Effect table's own TU and its chunk TUs, once a baseline contains them.
    for name in sorted(names):
        if Path(name).name.startswith("effect_table") and name.endswith(".cpp"):
            wanted.append(name)
    if not wanted:
        return None
    parts = []
    for name in wanted:
        done = subprocess.run(["git", "show", f"{rev}:{name}"],
                              capture_output=True, text=True, check=False)
        if done.returncode != 0:
            return None
        parts.append(done.stdout)
    return "\n".join(parts)


def added_lines(rev: str) -> list[str]:
    """Lines the working tree adds to the stand, across every part of it.

    A part that does not exist at `rev` cannot be diffed, so its lines are compared against
    the baseline text instead: a line that the baseline already contains is not new, which is
    what keeps the bypass scan from firing on a comparator that merely moved house.
    """
    before = baseline_text(rev)
    if before is None:
        return []
    known = set(before.splitlines())
    added: list[str] = []
    for path in stand_files():
        done = subprocess.run(["git", "cat-file", "-e", f"{rev}:{path.as_posix()}"],
                              capture_output=True, text=True, check=False)
        if done.returncode != 0:
            added.extend(line for line in
                         path.read_text(encoding="utf-8", errors="replace").splitlines()
                         if line not in known)
            continue
        done = subprocess.run(["git", "diff", "-U0", rev, "--", path.as_posix()],
                              capture_output=True, text=True, check=False)
        if done.returncode != 0:
            return []
        added.extend(line[1:] for line in done.stdout.splitlines()
                     if line.startswith("+") and not line.startswith("+++"))
    return added


def audit(rev: str, path: Path | None = None) -> tuple[list[str], list[str]]:
    """Returns (failures, notes). `path` audits one file instead of the whole stand."""
    before = baseline_text(rev)
    if before is None:
        return [f"cannot read the stand at {rev}"], []
    now = parse(path.read_text(encoding="utf-8", errors="replace") if path else read_stand())
    old = parse(before)
    fail: list[str] = []
    note: list[str] = []

    for name in sorted(set(old["wrappers"]) - set(now["wrappers"])):
        fail.append(f"comparator removed: {name}")
    for name in sorted(old["family_fns"] - now["family_fns"]):
        fail.append(f"family verifier removed: {name}")
    for name in sorted(old["families"]):
        if name not in now["families"]:
            fail.append(f"member array removed: {name}")
            continue
        lost = sorted(set(old["families"][name]) - set(now["families"][name]))
        if lost:
            fail.append(f"{name}: {len(lost)} member row(s) dropped: "
                        + ", ".join(lost[:8]) + (" ..." if len(lost) > 8 else ""))
    for name, count in sorted(old["cases"].items()):
        new = now["cases"].get(name, 0)
        if name in now["wrappers"] and new < count:
            fail.append(f"{name}: cases per run fell {count} -> {new}")
    for name, size in sorted(now["totals"].items()):
        if size is None:
            continue
        array = name.replace("Totals", "Family")
        rows = len(now["families"].get(array, []))
        if rows and rows != size:
            fail.append(f"{name}[{size}] but {array} holds {rows} row(s)")

    for line in added_lines(rev):
        for pattern, why in BYPASS:
            if pattern.search(line):
                fail.append(f"bypass added ({why}): {line.strip()[:90]}")
                break

    grew = len(set(now["wrappers"]) - set(old["wrappers"]))
    note.append(f"comparators {len(old['wrappers'])} -> {len(now['wrappers'])} "
                f"({grew:+d})")
    note.append(f"member arrays {len(old['families'])} -> {len(now['families'])}, "
                f"rows {sum(map(len, old['families'].values()))} -> "
                f"{sum(map(len, now['families'].values()))}")
    case_delta = sum(now["cases"].values()) - sum(old["cases"].values())
    note.append(f"case sites {sum(old['cases'].values())} -> "
                f"{sum(now['cases'].values())} ({case_delta:+d})")
    return fail, note


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--baseline", default="HEAD",
                        help="revision to compare against (default HEAD)")
    parser.add_argument("--list", action="store_true",
                        help="print the measured numbers and exit")
    parser.add_argument("--diff", metavar="PATH", type=Path, default=None,
                        help="audit one file instead of the whole stand (control runs)")
    args = parser.parse_args()

    path = None
    if args.diff is not None:
        path = args.diff if args.diff.is_absolute() else Path(args.diff)
        if not path.exists():
            print(f"[standaudit] {path} is missing", file=sys.stderr)
            return 2
    fail, note = audit(args.baseline, path)
    for line in note:
        print(f"[standaudit] {line}")
    if args.list and not fail:
        now = parse(path.read_text(encoding="utf-8", errors="replace") if path else read_stand())
        for name in sorted(now["families"]):
            print(f"[standaudit]   {name}: {len(now['families'][name])} row(s)")
        return 0
    if fail:
        for line in fail:
            print(f"[standaudit] REFUSED {line}", file=sys.stderr)
        print(f"[standaudit] FAIL — {len(fail)} regression(s) against {args.baseline}",
              file=sys.stderr)
        return 1
    print(f"[standaudit] PASS — the stand only grew since {args.baseline}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
