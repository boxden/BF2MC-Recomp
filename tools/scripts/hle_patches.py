#!/usr/bin/env python3
"""Runtime-patched guest code ranges, read from the canonical C++ manifest.

`hle::init()` installs in-place guest code patches (the host TSC frequency jump,
movie/help skips, shadow-RAM NOPs, debug probes, briefing call NOPs) before the
differential stand runs. `VerifyOriginals()` then rejects any translated body
whose recorded bytes overlap one of those ranges, and a translated body that
replaced an HLE detour would bypass the host behaviour. The Python candidate
filters therefore refuse every body that overlaps a manifest range.

The table lives in `src/runtime/hle_patch_manifest.h`; the runtime installers
reference its derived aliases, so adding or moving a patch requires one edit
and the Python side picks it up without a second list to keep in sync.
"""

import re
from pathlib import Path

_MANIFEST = (Path(__file__).resolve().parents[2] / "src" / "runtime"
             / "hle_patch_manifest.h")
_RANGE = re.compile(
    r'\{\s*(0x[0-9A-Fa-f]+)u?\s*,\s*([0-9]+)u?\s*,\s*"([^"]+)"\s*\}')


def _load():
    text = _MANIFEST.read_text(encoding="utf-8")
    start = text.index("kGuestCodePatchRanges[]")
    body = text.index("{", start)
    end = text.index("\n};", body)
    ranges = tuple(
        (int(va, 16), int(length), name)
        for va, length, name in _RANGE.findall(text[body:end]))
    if not ranges:
        raise RuntimeError(f"{_MANIFEST}: no guest code patch ranges parsed")
    return ranges


PATCHED_RANGES = _load()


def overlap(va, size):
    """The manifest range overlapping `[va, va + size)`, or None."""
    end = va + max(0, int(size))
    for base, length, name in PATCHED_RANGES:
        if va < base + length and base < end:
            return {"va": base, "length": length, "name": name}
    return None


def why_overlap(va, size):
    """A refusal string naming the first overlapping runtime patch, or None."""
    hit = overlap(va, size)
    if hit is None:
        return None
    return (f"runtime-patched: overlaps HLE patch {hit['name']} at {hit['va']:#010x} "
            f"({hit['length']} B); the runtime overwrites the guest bytes before the "
            f"stand verifies them")
