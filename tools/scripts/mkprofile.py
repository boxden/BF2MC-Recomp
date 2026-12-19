#!/usr/bin/env python3
"""Create the save-slot metadata file the BF2MC profile reader accepts.

Evidence (Default.xbe, VA) - see source_code/06_recomp/file_hle.md and
source_code/02_ghidra/decomp/profile_sp.c:

  0x00185D74  profile-list reader: for every directory entry it opens
              "<dir>\\SaveMeta.xbx" read-only and reads the key "Name" into the
              entry record. Without that key the entry is skipped, so an empty
              slot directory never becomes a selectable profile.
  0x00185BA9  reads the first 2 bytes of the file and accepts the file only if
              the read produced a full word (or the buffered word is 0xFFFE,
              i.e. the UTF-16LE BOM on disk is FF FE).
  0x00185BF1  key reader: searches for the key in a sliding window of 0x8c
              wchar = 280 bytes, requires "<key>=" and takes the value up to
              the next "\r\n". So "Name=" has to be inside the first 280 bytes.
  0x00185E75  compares the value with wcscmp against the expected slot name -
              the profile is keyed by the "Name" value, not by directory name.
  0x00185F51  XCreateSaveGame writes SaveMeta.xbx itself when it creates a new
              slot directory (CreateFile + WriteFile loop), which is the normal
              console path; this script stands in for the memory-unit content
              that path would have produced.

Layout matches what the title itself writes into the same file family,
<saves>/udata/45410062/TitleMeta.xbx: FF FE + UTF-16LE
"[default]\r\nTitleName=...\r\n".

game/ is read-only (AGENTS.md 1): everything here lands in the host save tree.
"""

import argparse
import sys
from pathlib import Path

KEY = "Name"
# 0x00185BF1 window: local_8 = 0x8c wchar_t -> bytes read per ReadFile call.
WINDOW_BYTES = 0x8C * 2


def build(name: str) -> bytes:
    text = f"[default]\r\n{KEY}={name}\r\n\r\n"
    return b"\xff\xfe" + text.encode("utf-16-le")


def check(data: bytes) -> list[str]:
    """Verify the file against the reader's own constraints, return problems."""
    problems: list[str] = []
    if data[:2] != b"\xff\xfe":
        problems.append("BOM: the first 2 bytes != FF FE (0x00185BA9)")
    text = data[2:].decode("utf-16-le", errors="replace")
    if KEY + "=" not in text:
        problems.append(f"key {KEY}= is missing (0x00185BF1)")
    else:
        at = text.index(KEY + "=")
        # byte offset of the key in the file: BOM + UTF-16LE units
        off = 2 + 2 * at
        if off >= WINDOW_BYTES:
            problems.append(f"{KEY}= at offset {off}, the reader sees a window "
                            f"of {WINDOW_BYTES} bytes (0x00185BF1)")
        if "\r\n" not in text[at:]:
            problems.append("the value is not terminated by \r\n (0x00185BF1)")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default="saves/udata",
                    help="host save root that the guest sees as U:\\")
    ap.add_argument("--slot", default="132F12855037",
                    help="save slot directory name")
    ap.add_argument("--name", default="Recomp",
                    help="value of the Name key (what the profile list shows)")
    ap.add_argument("--check", action="store_true",
                    help="only validate an existing file, do not write")
    args = ap.parse_args()

    path = Path(args.root) / args.slot / "SaveMeta.xbx"
    if args.check:
        if not path.is_file():
            print(f"MISSING {path}")
            return 1
        problems = check(path.read_bytes())
        for problem in problems:
            print(f"BAD {path}: {problem}")
        print(f"{'FAIL' if problems else 'OK'} check {path}")
        return 1 if problems else 0

    data = build(args.name)
    problems = check(data)
    if problems:
        for problem in problems:
            print(f"BAD generated: {problem}")
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(f"wrote {path} {len(data)} bytes slot={args.slot} {KEY}={args.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
