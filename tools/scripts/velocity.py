"""Measure how fast the 1:1 translation is actually moving.

`stagebar.py` answers "how much is done"; this answers "how fast, and when". Both
numbers are derived from the repository itself, so neither can drift from it:

* each translated function is one `.cpp` file under `src/recomp/functions/`, and
  git knows the commit that added it -- that is the history no log has to keep;
* the denominator is `cycle.translations()` and the mapped-function count from
  `FUNCS_CSV`, read through `stagebar`, so a report here can never disagree with
  the README bar.

Usage:

    python tools/scripts/velocity.py                 # last 7 days and the whole run
    python tools/scripts/velocity.py --window 3      # a shorter rate window
    python tools/scripts/velocity.py --write         # also assets/logs/velocity.md
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import stagebar


def git(*args: str) -> str:
    done = subprocess.run(["git", *args], capture_output=True, text=True,
                          check=False)
    return done.stdout if done.returncode == 0 else ""


def history() -> dict[date, int]:
    """Bodies added per day, from the commits that created the translation files."""
    out = git("log", "--diff-filter=A", "--name-only", "--date=short",
              "--pretty=format:@%ad", "--", "src/recomp/functions")
    per_day: dict[date, int] = defaultdict(int)
    day: date | None = None
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("@"):
            try:
                day = datetime.strptime(line[1:], "%Y-%m-%d").date()
            except ValueError:
                day = None
            continue
        if day is not None and line.startswith("src/recomp/functions/") \
                and line.endswith(".cpp"):
            per_day[day] += 1
    return dict(per_day)


def report(window: int) -> tuple[list[str], bool]:
    counts = stagebar.measured()
    done, total = counts["translated"], counts["total"]
    remaining = max(total - done, 0)
    per_day = history()
    lines = [
        "# Translation velocity",
        "",
        f"Translated {done} of {total} mapped guest functions "
        f"({100.0 * done / total:.1f} %), {remaining} left.",
        "",
        "| day | bodies | cumulative |",
        "|---|---:|---:|",
    ]
    running = 0
    for day in sorted(per_day):
        running += per_day[day]
        lines.append(f"| {day.isoformat()} | {per_day[day]} | {running} |")

    today = date.today()
    cut = today - timedelta(days=window - 1)
    recent = sum(count for day, count in per_day.items() if day >= cut)
    rate = recent / float(window)
    lines.append("")
    lines.append(f"Rate over the last {window} day(s): **{recent} bodies**, "
                 f"{rate:.1f}/day.")
    healthy = rate > 0
    if healthy:
        lines.append(f"At that rate the remaining {remaining} bodies take "
                     f"{remaining / rate:.0f} day(s).")
    else:
        lines.append("No bodies landed in the window, so there is no rate to project.")
    return lines, healthy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--window", type=int, default=7,
                        help="days to average the rate over (default 7)")
    parser.add_argument("--write", action="store_true",
                        help="also write assets/logs/velocity.md")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 unless the window has at least one body")
    args = parser.parse_args()

    lines, healthy = report(args.window)
    print("\n".join(lines))
    if args.write:
        out = Path("assets/logs/velocity.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        stagebar.cycle.retrying_write(out, "\n".join(lines) + "\n")
        print(f"\n[velocity] wrote {out}")
    return 1 if args.check and not healthy else 0


if __name__ == "__main__":
    raise SystemExit(main())
