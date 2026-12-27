"""Render the README stage bar: how much of the image is recompiled, where the project is.

Every figure is measured here, from committed data only:

* the translated count is ``cycle.translations()`` (the registry the stand walks);
* the denominator is ``source_code/02_ghidra/ghidra_raw/functions_sp.csv`` (the code map);
* the evidence figures are the ``## EV-`` headings of ``EVIDENCE.md``;
* the stage line is ``docs/progress.json`` ``milestones``.

The block is delimited by ``<!-- stagebar:start -->`` / ``<!-- stagebar:end -->`` so the
renderer can rewrite it in place and never touch the prose around it.  ``--check`` fails
when the README carries a figure this script does not reproduce, which is the same contract
``progress.py --check`` applies to its own numbers.

    python tools/scripts/stagebar.py            # print the block
    python tools/scripts/stagebar.py --write    # rewrite it in README.md
    python tools/scripts/stagebar.py --check    # exit 1 when README is stale
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "scripts"))

import cycle  # noqa: E402
from cycle import retrying_write  # noqa: E402

README = ROOT / "README.md"
CODEMAP = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "functions_sp.csv"
EVIDENCE = ROOT / "source_code" / "00_index" / "EVIDENCE.md"
PROGRESS = ROOT / "docs" / "progress.json"

START = "<!-- stagebar:start -->"
END = "<!-- stagebar:end -->"
WIDTH = 40
FULL = "\u2588"
EMPTY = "\u2591"


def measured(translated: int | None = None) -> dict[str, int]:
    with CODEMAP.open(encoding="utf-8", errors="replace") as handle:
        total = sum(1 for _ in csv.DictReader(handle))
    if translated is None:
        translated = len(cycle.translations())
    text = EVIDENCE.read_text(encoding="utf-8", errors="replace")
    ids = re.findall(r"^## (EV-\d{4})", text, re.M)
    return {
        "translated": translated,
        "total": total,
        "evidence": len(set(ids)),
        "last_ev": int(max(ids)[3:]) if ids else 0,
    }


def stages() -> tuple[int, int, list[tuple[str, str, str]]]:
    data = json.loads(PROGRESS.read_text(encoding="utf-8"))
    rows = [(m["id"], m["title"], m["state"]) for m in data.get("milestones", [])]
    done = sum(1 for _, _, state in rows if state == "done")
    return done, len(rows), rows


def bar(done: int, total: int) -> str:
    filled = 0 if not total else min(WIDTH, round(WIDTH * done / total))
    return FULL * filled + EMPTY * (WIDTH - filled)


def render(translated: int | None = None) -> str:
    m = measured(translated)
    done, count, rows = stages()
    pct = 0.0 if not m["total"] else 100.0 * m["translated"] / m["total"]
    current = next((f"{mid} {title}" for mid, title, state in rows if state != "done"),
                   "the audit")
    lines = [
        START,
        f"```text",
        f"recompiled guest code  {bar(m['translated'], m['total'])}  "
        f"{pct:5.1f} %  {m['translated']} / {m['total']}",
        f"milestones             {bar(done, count)}  "
        f"{0 if not count else 100.0 * done / count:5.1f} %  {done} / {count}",
        "```",
        "",
        f"Current stage: **{current}** — {m['translated']} of the {m['total']} mapped guest "
        f"functions are translated and proven byte for byte, documented by {m['evidence']} "
        f"evidence entries (last `EV-{m['last_ev']:04d}`).",
        END,
    ]
    return "\n".join(lines)


def replace(block: str) -> str:
    text = README.read_text(encoding="utf-8", errors="replace")
    if START not in text or END not in text:
        raise SystemExit(f"[stagebar] {README.name} has no {START} .. {END} markers")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    return head + block + tail


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="rewrite the README block")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 when the README block is not what this prints")
    args = parser.parse_args()
    block = render()
    if args.write:
        updated = replace(block)
        retrying_write(README, updated)
        print(f"[stagebar] {README.name} rewritten")
        return 0
    if args.check:
        current = replace(block)
        on_disk = README.read_text(encoding="utf-8", errors="replace")
        if current != on_disk:
            print("[stagebar] FAIL: README is stale, run --write")
            return 1
        print("[stagebar] PASS")
        return 0
    print(block)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
