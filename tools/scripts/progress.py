#!/usr/bin/env python3
"""Render the evidence-based progress page for BF2MC-Recomp.

Reads source_code/06_recomp/progress.json, verifies the numbers that can be
recomputed from committed sources, and writes docs/progress.html,
docs/progress.svg, docs/progress-light.svg, docs/progress.json and README badges.

usage: python tools/scripts/progress.py [--check] [--out docs]
                                        [--data source_code/06_recomp/progress.json]
                                        [--refresh-methods]

--check             compare the JSON with EVIDENCE.md, kernel_ordinals.tsv,
                    the kernel dispatch tables and nv097_methods.tsv
--refresh-methods   regenerate nv097_methods.tsv from game/Default.xbe first
exit: 0 clean, 1 drift, 2 input error.
"""
import argparse
import csv
import html
import json
import math
import pathlib
import re
import subprocess
import sys
from collections import Counter
from functools import lru_cache

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
DEFAULT_DATA = ROOT / "source_code" / "06_recomp" / "progress.json"
METHODS = ROOT / "source_code" / "06_recomp" / "nv097_methods.tsv"
EVIDENCE = ROOT / "source_code" / "00_index" / "EVIDENCE.md"
ORDINALS = ROOT / "source_code" / "06_recomp" / "kernel_ordinals.tsv"
DISPATCH = ROOT / "src" / "runtime" / "kernel_hle_dispatch.cpp"
GUESTDATA = ROOT / "src" / "runtime" / "kernel_hle_guestdata.cpp"
FUNCTIONS = ROOT / "source_code" / "02_ghidra" / "ghidra_raw" / "functions_sp.csv"
FUNCTIONS_DIR = ROOT / "src" / "recomp" / "functions"
MANIFEST_RE = re.compile(r"//\s*RC-MANIFEST:\s*name=\S+\s+va=(0x[0-9a-fA-F]+)")

W = 1000
M = 28
INNER = W - 2 * M
FONT = "Segoe UI, Helvetica, Arial, sans-serif"
MONO = "Consolas, Menlo, monospace"

# Two palettes for the transparent map: one intended for a dark page, one for a light page.
# The canvas itself has no background rectangle, so the host page (GitHub, progress.html)
# supplies it; the README picks progress.svg or progress-light.svg with prefers-color-scheme.
THEMES = {
    "dark": {
        "card": "#111923", "card_border": "#253040",
        "fg": "#e6edf3", "muted": "#93a1b1", "dim": "#738293",
        "sub": "#9eacbc", "ink": "#c9d4df", "ink_bold": "#cfd9e4", "body": "#cdd8e4",
        "track": "#263241",
        "green": "#3fb950", "green_bright": "#7ee787", "green_tile": "#238636",
        "inert": "#3b7dd8", "amber": "#d29922", "amber_bright": "#e3b341",
        "blue": "#58a6ff", "blue_bright": "#79c0ff",
        "chip_latest": ("#79c0ff", "#102136", "#1c3b5e"),
        "chip_neutral": ("#c9d4df", "#151d28", "#2a3647"),
        "pill_ok": ("#7ee787", "#10261a", "#1f5c32"),
        "state_done": ("#10261a", "#1f5c32", "#7ee787"),
        "state_wip": ("#2b2210", "#9e6a03", "#e3b341"),
        "state_open": ("#141c25", "#2e3b4a", "#8fa0b3"),
        "quiet_heading": "#9aa8b8",
        "oq_bg": "#171d25", "oq_border": "#2b3644",
        "hist_bg": "#0e1824", "hist_border": "#1d344d",
        "hist_title": "#d6e6fa", "hist_body": "#9fb3c8",
        "foot_rule": "#1f2a37", "foot_text": "#8795a6",
        "tile_border": "#0b1118", "tile_label": "#f2fbf4", "tile_stroke": "#0b1118",
    },
    "light": {
        "card": "#f6f8fa", "card_border": "#d0d7de",
        "fg": "#1f2328", "muted": "#59636e", "dim": "#67707a",
        "sub": "#57606a", "ink": "#424a53", "ink_bold": "#3d444d", "body": "#424a53",
        "track": "#dce3ea",
        "green": "#1a7f37", "green_bright": "#1a7f37", "green_tile": "#1a7f37",
        "inert": "#0969da", "amber": "#bf8700", "amber_bright": "#9a6700",
        "blue": "#0969da", "blue_bright": "#0550ae",
        "chip_latest": ("#0550ae", "#ddf4ff", "#b6e3ff"),
        "chip_neutral": ("#424a53", "#eff1f3", "#d0d7de"),
        "pill_ok": ("#1a7f37", "#dafbe1", "#aceebb"),
        "state_done": ("#dafbe1", "#4ac26b", "#1a7f37"),
        "state_wip": ("#fff8c5", "#d4a72c", "#9a6700"),
        "state_open": ("#eff1f3", "#d0d7de", "#59636e"),
        "quiet_heading": "#59636e",
        "oq_bg": "#eff1f3", "oq_border": "#d0d7de",
        "hist_bg": "#ddf4ff", "hist_border": "#b6e3ff",
        "hist_title": "#0a3069", "hist_body": "#424a53",
        "foot_rule": "#d8dee4", "foot_text": "#59636e",
        "tile_border": "#f6f8fa", "tile_label": "#ffffff", "tile_stroke": "#0f5323",
    },
}


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"progress: {path}: {exc}")


def pct(done, total):
    return f"{100.0 * done / total:.2f}%" if total else "0%"


def short(value, limit):
    return value if len(value) <= limit else value[: limit - 1] + "…"


def wrap(text, limit):
    words, lines, current = text.split(), [], ""
    for word in words:
        if current and len(current) + 1 + len(word) > limit:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


def kernel_kind_counts():
    rows = [line for line in ORDINALS.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")]
    kinds = [line.split("\t")[2] for line in rows]
    return kinds.count("fn"), kinds.count("data")


def nv097_status_counts():
    rows = [line for line in METHODS.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#") and not line.startswith("method\t")]
    return Counter(line.split("\t")[2] for line in rows)


def translation_sections_for(translated):
    """Static translation coverage for an already-read set of RC-MANIFEST VAs."""
    totals = Counter()
    by_va = {}
    with FUNCTIONS.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            section = row["section"] or "?"
            totals[section] += 1
            by_va[int(row["addr"], 16)] = section
    done = Counter(by_va[va] for va in translated if va in by_va)
    order = [".text", "XGRPH", "D3D", "DSOUND", "XPP", "D3DX"]
    names = [name for name in order if name in totals]
    names += sorted(name for name in totals if name not in order)
    return [
        {"name": name, "total": totals[name], "done": done.get(name, 0)}
        for name in names
    ]


@lru_cache(maxsize=1)
def translation_sections():
    """Static translation coverage: RC-MANIFEST VAs joined to functions_sp.csv."""
    translated = set()
    for path in FUNCTIONS_DIR.glob("*.cpp"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in MANIFEST_RE.finditer(text):
            translated.add(int(match.group(1), 16))
    return translation_sections_for(translated)


def squarify(values, x, y, w, h):
    total = float(sum(values))
    if total <= 0 or w <= 0 or h <= 0:
        return []
    areas = [value * w * h / total for value in values]

    def worst(row, side):
        area = sum(row)
        return max(max(side * side * r / area ** 2, area ** 2 / (side * side * r)) for r in row)

    def place(row, x, y, w, h, rects):
        thickness = sum(row) / min(w, h)
        offset = 0.0
        for area in row:
            length = area / thickness
            if w >= h:
                rects.append((x, y + offset, thickness, length))
            else:
                rects.append((x + offset, y, length, thickness))
            offset += length
        if w >= h:
            return (x + thickness, y, w - thickness, h)
        return (x, y + thickness, w, h - thickness)

    rects, row = [], []
    while areas:
        side = min(w, h)
        if not row or worst(row + [areas[0]], side) <= worst(row, side):
            row.append(areas.pop(0))
        else:
            x, y, w, h = place(row, x, y, w, h, rects)
            row = []
    if row:
        place(row, x, y, w, h, rects)
    return rects


def _esc(value):
    return html.escape(str(value), quote=True)


def _text(x, y, value, size=12, fill=None, anchor="start", weight="normal",
          spacing=None, family=None):
    fill = fill or THEMES["dark"]["fg"]
    extra = ""
    if spacing is not None:
        extra += f' letter-spacing="{spacing}"'
    return (
        f'<text x="{x:.2f}" y="{y:.2f}" font-family="{family or FONT}" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>'
        f'{_esc(value)}</text>'
    )


def _text_outlined(x, y, value, size, fill, anchor="start", weight="normal",
                   stroke="#0b1118"):
    return (
        f'<text x="{x:.2f}" y="{y:.2f}" font-family="{FONT}" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" stroke="{stroke}" stroke-width="2.4" '
        f'paint-order="stroke" text-anchor="{anchor}">{_esc(value)}</text>'
    )


def _rect(x, y, w, h, fill, stroke="none", width=0.8, rx=0, opacity=None):
    extra = "" if opacity is None else f' fill-opacity="{opacity}"'
    return (
        f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" '
        f'rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{width}"{extra}/>'
    )


def _line(x1, y1, x2, y2, color, width=1):
    return (
        f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" '
        f'stroke="{color}" stroke-width="{width}"/>'
    )


def _tw(value, size, weight="normal"):
    return len(str(value)) * size * (0.605 if weight == "bold" else 0.552)


def _pill(label, x, y, fg, bg, border, anchor="start", size=10.2):
    w = _tw(label, size, "bold") + 20
    px = x if anchor == "start" else x - w
    return [
        _rect(px, y, w, 22, bg, border, 1, rx=11),
        _text(px + w / 2, y + 15.2, label, size, fg, "middle", "bold"),
    ], w


def _chip(label, x, y, fg, bg, border, size=10.4):
    w = _tw(label, size) + 22
    return [
        _rect(x, y, w, 24, bg, border, 1, rx=12),
        _text(x + w / 2, y + 16.1, label, size, fg, "middle", "normal"),
    ], w


def _bullet_group(parts, x, top, heading, items, accent, limit=62, body="#cdd8e4"):
    parts.append(_text(x, top + 12, heading, 12, accent, "start", "bold"))
    cur = top + 28
    for item in items:
        for index, line in enumerate(wrap(item, limit)):
            if index == 0:
                parts.append(f'<circle cx="{x + 3:.2f}" cy="{cur - 4:.2f}" r="2.1" fill="{accent}"/>')
            parts.append(_text(x + 14, cur, line, 11, body))
            cur += 16.5
    return cur


def render_svg(data, theme="dark", translation=None):
    if theme not in THEMES:
        raise ValueError(f"unknown theme: {theme}")
    t = THEMES[theme]
    parts = []
    translation = translation if translation is not None else translation_sections()
    execution = data["execution"]
    execution_sections = execution["sections"]
    formats = data["formats"]
    milestones = data["milestones"]
    gaps = data["gaps"]

    trans_done = sum(item["done"] for item in translation)
    trans_total = sum(item["total"] for item in translation)
    execution_done = sum(item["done"] for item in execution_sections)
    execution_total = sum(item["total"] for item in execution_sections)

    contracts = data["contracts"]
    contract_total = sum(item["total"] for item in contracts)
    contract_done = sum(item["done"] for item in contracts)
    by_id = {item["id"]: item for item in contracts}
    kernel_total = by_id["kernel"]["total"]
    nv_total = by_id["nv097"]["total"]
    vs_total = by_id["vs"]["total"]
    ps_total = by_id["ps"]["total"]
    nv_status = nv097_status_counts()
    nv_active = nv_status["handled"] + nv_status["api"]
    active_contracts = kernel_total + nv_active + vs_total + ps_total
    inert_contracts = nv_status["inert"]
    recorded_contracts = nv_status["recorded"]

    # Header -------------------------------------------------------------
    parts.append(_text(M, 34, "BF2MC-RECOMP", 11, t["green"], "start", "bold", spacing=1.4))
    brand_w = _tw("BF2MC-RECOMP", 11, "bold") + len("BF2MC-RECOMP") * 1.4 + 12
    parts.append(_text(M + brand_w, 34, "/ PROGRESS MAP", 10, t["muted"], "start", "bold", spacing=1.1))

    chips = [
        (f"latest {data['evidence']['last']}", *t["chip_latest"]),
        (f"commit {data['commit']}", *t["chip_neutral"]),
        (f"updated {data['updated']}", *t["chip_neutral"]),
    ]
    chip_ws = [_tw(label, 10.4) + 22 for label, *_ in chips]
    chip_x = W - M - sum(chip_ws) - 8 * (len(chips) - 1)
    for (label, fg, bg, border), cw in zip(chips, chip_ws):
        chip_parts, _ = _chip(label, chip_x, 18, fg, bg, border)
        parts.extend(chip_parts)
        chip_x += cw + 8

    parts.append(_text(M, 76, "Progress at a glance", 29, t["fg"], "start", "bold"))
    parts.append(_text(M, 99, "Static guest-code translation, completed contracts, open work and one historical runtime snapshot - all from committed sources.", 11.8, t["sub"]))

    # Hero: translation coverage ----------------------------------------
    hero_y = 132
    hero_h = 188
    parts.append(_rect(M, hero_y, INNER, hero_h, t["card"], t["card_border"], 1, rx=16))
    lx = M + 24
    parts.append(_text(lx, hero_y + 29, "GUEST CODE TRANSLATED", 10.3, t["green"], "start", "bold", spacing=1.2))
    parts.append(_text(lx, hero_y + 86, pct(trans_done, trans_total), 46, t["fg"], "start", "bold"))
    parts.append(_text(lx, hero_y + 110, f"{trans_done:,} of {trans_total:,} mapped functions", 12.2, t["ink"]))
    bar_w = 286
    parts.append(_rect(lx, hero_y + 125, bar_w, 11, t["track"], "none", rx=5.5))
    parts.append(_rect(lx, hero_y + 125, max(bar_w * trans_done / trans_total, 3), 11, t["green"], "none", rx=5.5))
    parts.append(_text(lx, hero_y + 155, f"{trans_total - trans_done:,} functions remaining", 10.8, t["muted"]))
    parts.append(_text(lx, hero_y + 175, "RC-MANIFEST joined to functions_sp.csv", 9.8, t["dim"]))

    div_x = M + 330
    parts.append(_line(div_x, hero_y + 22, div_x, hero_y + hero_h - 22, t["card_border"], 1))
    hx = div_x + 24
    right_edge = M + INNER - 24
    parts.append(_text(hx, hero_y + 29, "TRANSLATION BY SECTION", 10.3, t["muted"], "start", "bold", spacing=1.1))
    bar_x = hx + 78
    bar_span = 307
    count_right = right_edge - 58
    for index, section in enumerate(translation):
        ry = hero_y + 50 + index * 22
        parts.append(_text(hx, ry + 10, section["name"], 10.5, t["ink_bold"], "start", "bold", family=MONO))
        parts.append(_rect(bar_x, ry + 2, bar_span, 8, t["track"], "none", rx=4))
        parts.append(_rect(bar_x, ry + 2, max(bar_span * section["done"] / section["total"], 2), 8, t["green"], "none", rx=4))
        parts.append(_text(count_right, ry + 10, f'{section["done"]:,} / {section["total"]:,}', 10.8, t["muted"], "end"))
        parts.append(_text(right_edge, ry + 10, pct(section["done"], section["total"]), 11, t["fg"], "end", "bold"))

    # Roadmap ------------------------------------------------------------
    road_y = hero_y + hero_h + 16
    road_h = 92
    parts.append(_rect(M, road_y, INNER, road_h, t["card"], t["card_border"], 1, rx=14))
    parts.append(_text(M + 22, road_y + 27, "Roadmap", 15, t["fg"], "start", "bold"))
    states = {key: sum(1 for item in milestones if item["state"] == key) for key in ("done", "wip", "open")}
    focus = next((item for item in milestones if item["state"] == "wip"), None)
    if focus:
        fx = M + 22 + _tw("Roadmap", 15, "bold") + 20
        parts.append(f'<circle cx="{fx:.2f}" cy="{road_y + 22.5:.2f}" r="3.2" fill="{t["amber_bright"]}"/>')
        parts.append(_text(fx + 10, road_y + 27, f'In progress: {focus["id"]} · {focus["title"]}', 11, t["amber_bright"], "start", "bold"))
    summary = f'{states["done"]} done · {states["wip"]} in progress · {states["open"]} not started'
    parts.append(_text(M + INNER - 22, road_y + 27, summary, 10.5, t["muted"], "end"))
    style = {
        "done": (*t["state_done"], "done"),
        "wip": (*t["state_wip"], "in progress"),
        "open": (*t["state_open"], "not started"),
    }
    gap = 6
    pill_w = (INNER - 44 - gap * (len(milestones) - 1)) / len(milestones)
    pill_y = road_y + 43
    for index, item in enumerate(milestones):
        fill, stroke, color, label = style.get(item["state"], style["open"])
        px = M + 22 + index * (pill_w + gap)
        tip = f'{item["id"]} · {item["title"]} · {label}'
        parts.append(f'<g><title>{_esc(tip)}</title>')
        parts.append(_rect(px, pill_y, pill_w, 32, fill, stroke, 1, rx=8))
        parts.append(_text(px + pill_w / 2, pill_y + 20.5, item["id"], 11.5, color, "middle", "bold"))
        parts.append("</g>")

    # Contracts and formats panels --------------------------------------
    cards_y = road_y + road_h + 16
    card_h = 188
    card_w = 464
    cards_gap = 16
    c1x = M
    c2x = M + card_w + cards_gap
    parts.append(_rect(c1x, cards_y, card_w, card_h, t["card"], t["card_border"], 1, rx=14))
    parts.append(_rect(c2x, cards_y, card_w, card_h, t["card"], t["card_border"], 1, rx=14))

    # Runtime contracts
    parts.append(_text(c1x + 22, cards_y + 28, "Runtime contracts", 15, t["fg"], "start", "bold"))
    pill_parts, _ = _pill(f"{contract_done:,} / {contract_total:,} · {pct(contract_done, contract_total)}", c1x + card_w - 22, cards_y + 13, *t["pill_ok"], anchor="end")
    parts.extend(pill_parts)
    parts.append(_text(c1x + 22, cards_y + 46, f"{kernel_total} kernel imports · {nv_total} NV097 methods · {vs_total + ps_total} shader programs", 10.5, t["muted"]))

    cols = 59
    cell = 5.4
    cell_gap = 1.6
    rows = math.ceil(contract_total / cols)
    wx = c1x + 22
    wy = cards_y + 60
    groups = [
        (t["green"], active_contracts, f"Implemented or handled: {active_contracts} units"),
        (t["inert"], inert_contracts, f"Inert by design: {inert_contracts} NV097 methods"),
        (t["amber"], recorded_contracts, f"Recorded, not consumed by the renderer: {recorded_contracts} NV097 FOG_PLANE methods"),
    ]
    cell_index = 0
    for color, count, tip in groups:
        parts.append(f'<g><title>{_esc(tip)}</title>')
        for _ in range(count):
            row, col = divmod(cell_index, cols)
            cx = wx + col * (cell + cell_gap)
            cy = wy + row * (cell + cell_gap)
            parts.append(_rect(cx, cy, cell, cell, color, "none", rx=1.1))
            cell_index += 1
        parts.append("</g>")
    legend_y = cards_y + 139
    leg_x = c1x + 22
    for color, label in [
        (t["green"], f"implemented {active_contracts}"),
        (t["inert"], f"inert by design {inert_contracts}"),
        (t["amber"], f"recorded {recorded_contracts}"),
    ]:
        parts.append(_rect(leg_x, legend_y - 7, 7, 7, color, "none", rx=1.5))
        parts.append(_text(leg_x + 11, legend_y, label, 10.2, t["muted"]))
        leg_x += 11 + _tw(label, 10.2) + 18
    parts.append(_text(c1x + 22, cards_y + 159, "One square = one kernel import, NV097 method or shader program.", 10.0, t["dim"]))

    # Formats and containers
    parts.append(_text(c2x + 22, cards_y + 28, "Formats & containers", 15, t["fg"], "start", "bold"))
    pill_parts, _ = _pill(f"{len(formats)} formats · {sum(f['files'] for f in formats):,} files", c2x + card_w - 22, cards_y + 13, *t["pill_ok"], anchor="end")
    parts.extend(pill_parts)
    parts.append(_text(c2x + 22, cards_y + 46, "All containers parsed; some payloads remain raw", 10.5, t["muted"]))
    tiles_x = c2x + 22
    tiles_y = cards_y + 58
    tiles_w = 420
    tiles_h = 96
    weights = [max(1.0, item["files"] ** 0.5) for item in formats]
    rects = squarify(weights, tiles_x, tiles_y, tiles_w, tiles_h)
    for item, (rx, ry, rw, rh) in zip(formats, rects):
        caveat = any(token in item["note"] for token in ("raw", "not decoded"))
        tip = f'{item["name"]}: {item["files"]:,} / {item["total"]:,} files · {item["note"]}'
        parts.append(f'<g><title>{_esc(tip)}</title>')
        parts.append(_rect(rx, ry, rw, rh, t["green_tile"], t["tile_border"], 1.2, rx=2))
        if caveat and rw > 5 and rh > 5:
            parts.append(_rect(rx + 1.5, ry + rh - 4.5, max(rw - 3, 0.5), 3, t["amber"], "none", rx=1.5))
        if rw >= 34 and rh >= 18:
            label = f'{item["name"]} {item["files"]:,}'
            size = 9.4
            if _tw(label, size) <= rw - 8:
                parts.append(_text_outlined(rx + rw / 2, ry + rh / 2 + 3.3, label, size, t["tile_label"], "middle", stroke=t["tile_stroke"]))
        parts.append("</g>")
    parts.append(_text(c2x + 22, cards_y + 173, "area = sqrt(file count) · amber strip = raw payload", 9.8, t["dim"]))

    # What remains ------------------------------------------------------
    sect_y = cards_y + card_h + 24
    parts.append(_text(M + 2, sect_y + 18, "What remains", 18, t["fg"], "start", "bold"))
    parts.append(_text(M + 2, sect_y + 37, "Open engineering work from TODO.md and open evidence items; these are checklists, not completion percentages.", 11, t["muted"]))
    wc_y = sect_y + 52
    pad = 22

    m7 = next(item for item in milestones if item["id"] == "M7")
    left = []
    lcur = wc_y + 18
    lcur = _bullet_group(left, c1x + pad, lcur, f'{m7["id"]} · {m7["title"]}', gaps["services"], t["amber_bright"], body=t["body"])
    lcur = _bullet_group(left, c1x + pad, lcur + 2, "M8.6 · Rendering debts", gaps["render"], t["amber_bright"], body=t["body"])

    right = []
    rcur = wc_y + 18
    rcur = _bullet_group(right, c2x + pad, rcur, "Waiting for a run to confirm", gaps["pending_verification"], t["amber_bright"], body=t["body"])
    rcur = _bullet_group(right, c2x + pad, rcur + 2, "Not started", gaps["milestones"], t["quiet_heading"], body=t["body"])
    box_y = rcur + 3
    box_h = 52
    box_x = c2x + pad
    box_w = 420
    right.append(_rect(box_x, box_y, box_w, box_h, t["oq_bg"], t["oq_border"], 1, rx=10))
    right.append(_text(box_x + 18, box_y + 33, str(gaps["open_questions"]), 23, t["amber_bright"], "start", "bold"))
    right.append(_text(box_x + 64, box_y + 22, "open format questions", 11.5, t["fg"], "start", "bold"))
    right.append(_text(box_x + 64, box_y + 39, "Tracked as OQs in the evidence log; full list on progress.html", 10, t["muted"]))

    wc_h = max(lcur, box_y + box_h) - wc_y + 4
    parts.append(_rect(c1x, wc_y, card_w, wc_h, t["card"], t["card_border"], 1, rx=14))
    parts.append(_rect(c2x, wc_y, card_w, wc_h, t["card"], t["card_border"], 1, rx=14))
    parts.extend(left)
    parts.extend(right)

    # Historical runtime snapshot --------------------------------------
    hist_y = wc_y + wc_h + 24
    hist_h = 112
    parts.append(_rect(M, hist_y, INNER, hist_h, t["hist_bg"], t["hist_border"], 1, rx=14))
    hx = M + 24
    parts.append(_text(hx, hist_y + 27, f"HISTORICAL RUNTIME SNAPSHOT · RUN OF {execution['date']}", 10.3, t["blue"], "start", "bold", spacing=1.1))
    parts.append(_text(hx, hist_y + 50, "Measured once - kept for context, not current coverage", 14.2, t["hist_title"], "start", "bold"))
    parts.append(_text(hx, hist_y + 70, f"Run: {execution['run']} on {execution['date']} · older {execution_total:,}-function map · mission excluded.", 10.8, t["hist_body"]))
    parts.append(_text(hx, hist_y + 88, "Reaching a function is not implementation; current static translation is shown above.", 10.8, t["hist_body"]))
    hdiv = M + INNER - 270
    parts.append(_line(hdiv, hist_y + 22, hdiv, hist_y + 90, t["hist_border"], 1))
    hright = M + INNER - 24
    parts.append(_text(hright, hist_y + 52, pct(execution_done, execution_total), 32, t["blue_bright"], "end", "bold"))
    parts.append(_text(hright, hist_y + 72, f"{execution_done:,} / {execution_total:,} reached", 10.8, t["muted"], "end"))
    parts.append(_text(hright, hist_y + 89, f"older {execution_total:,}-function map", 9.8, t["dim"], "end"))

    # Footnote ----------------------------------------------------------
    foot_y = hist_y + hist_h + 22
    parts.append(_line(M, foot_y - 4, W - M, foot_y - 4, t["foot_rule"], 1))
    parts.append(_text(M + 2, foot_y + 12, "HOW TO READ THIS MAP", 10, t["muted"], "start", "bold", spacing=1.1))
    rules = [
        f"Contracts · {contract_total} units = {kernel_total} kernel imports + {nv_total} emitted NV097 methods + {vs_total} VS + {ps_total} PS; not every game function. One square = one unit.",
        f"Translation · static RC-MANIFEST rows in src/recomp/functions/*.cpp joined to functions_sp.csv ({trans_total:,} rows); a progress signal, not runtime reachability.",
        "Formats · one tile = one container format, area = sqrt(file count); parsed counts as done even when payloads stay raw (20 SDT codec 0x0A, 17 BNKl in HSwapB0.mus, MAD video).",
        f"Runtime · historical snapshot from {execution['date']}: older {execution_total:,}-function map, mission excluded; reaching a function is not implementing it. Tables on progress.html.",
        "Sources · committed evidence, specifications and validators; generated by tools/scripts/progress.py. This map never runs the game, takes no screenshots and is not gameplay acceptance.",
    ]
    foot_lines = []
    for rule in rules:
        foot_lines.extend(wrap(rule, 160))
    line_y = foot_y + 30
    for line in foot_lines:
        parts.append(_text(M + 2, line_y, line, 10.2, t["foot_text"]))
        line_y += 17
    height_total = line_y + 6
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height_total:.0f}" width="{W}" height="{height_total:.0f}">',
        "<title>BF2MC-Recomp progress map</title>",
        *parts,
        "</svg>",
    ])


def badge_svg(label, value, color):
    left = 10 + 7 * len(label)
    right = 10 + 7 * len(value)
    width = left + right
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" '
        f'aria-label="{html.escape(label)}: {html.escape(value)}">'
        f'<title>{html.escape(label)}: {html.escape(value)}</title>'
        f'<rect width="{left}" height="20" fill="#555"/>'
        f'<rect x="{left}" width="{right}" height="20" fill="{color}"/>'
        f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">'
        f'<text x="{left / 2}" y="14">{html.escape(label)}</text>'
        f'<text x="{left + right / 2}" y="14">{html.escape(value)}</text></g></svg>'
    )


def link(path, label=None):
    target = path.split()[0]
    return f'<a href="../{target}">{html.escape(label or path)}</a>'


def colgroup(widths):
    return "<colgroup>" + "".join(
        f'<col style="width:{width}px">' if width else "<col>" for width in widths
    ) + "</colgroup>"


def status_badge(state):
    return {
        "done": '<span class="badge done">done</span>',
        "wip": '<span class="badge wip">in progress</span>',
        "open": '<span class="badge open">not started</span>',
    }[state]


def render_html(data, svg_name="progress-light.svg"):
    milestones = data["milestones"]
    states = {state: sum(1 for item in milestones if item["state"] == state) for state in ("done", "wip", "open")}
    contracts = data["contracts"]
    contract_done = sum(item["done"] for item in contracts)
    contract_total = sum(item["total"] for item in contracts)
    execution = data["execution"]
    sections = execution["sections"]
    exec_done = sum(item["done"] for item in sections)
    exec_total = sum(item["total"] for item in sections)
    translation = translation_sections()
    trans_done = sum(item["done"] for item in translation)
    trans_total = sum(item["total"] for item in translation)
    formats = data["formats"]
    format_done = sum(item["files"] for item in formats)
    format_total = sum(item["total"] for item in formats)
    outputs = data["outputs"]
    gaps = data["gaps"]
    gates = data["gates"]

    milestone_rows = []
    for item in milestones:
        milestone_rows.append(
            "<tr>"
            f"<td class=\"nowrap\">{html.escape(item['id'])}</td>"
            f"<td>{html.escape(item['title'])}</td>"
            f"<td>{status_badge(item['state'])}</td>"
            f"<td class=\"muted nowrap\">{html.escape(item['date'] or '—')}</td>"
            f"<td>{html.escape(item['note'])}</td>"
            f"<td class=\"muted\">{html.escape(item['evidence'])}</td>"
            "</tr>"
        )

    contract_rows = []
    for item in contracts:
        contract_rows.append(
            "<tr>"
            f"<td>{html.escape(item['label'])}</td>"
            f"<td class=\"num\">{item['done']}</td>"
            f"<td class=\"num\">{item['total']}</td>"
            f"<td class=\"num\">{pct(item['done'], item['total'])}</td>"
            f"<td class=\"muted\">{html.escape(item['note'])}</td>"
            f"<td class=\"muted\">{link(item['source'])}</td>"
            "</tr>"
        )
    contract_rows.append(
        f"<tr><th>Total</th><th class=\"num\">{contract_done}</th><th class=\"num\">{contract_total}</th>"
        f"<th class=\"num\">100.00%</th><th colspan=\"2\"></th></tr>"
    )

    exec_rows = []
    for section in sections:
        exec_rows.append(
            "<tr>"
            f"<td>{html.escape(section['name'])}</td>"
            f"<td class=\"num\">{section['done']}</td>"
            f"<td class=\"num\">{section['total']}</td>"
            f"<td class=\"num\">{pct(section['done'], section['total'])}</td>"
            "</tr>"
        )
    exec_rows.append(
        f"<tr><th>Total</th><th class=\"num\">{exec_done}</th><th class=\"num\">{exec_total}</th>"
        f"<th class=\"num\">{pct(exec_done, exec_total)}</th></tr>"
    )

    trans_rows = []
    for section in translation:
        trans_rows.append(
            "<tr>"
            f"<td>{html.escape(section['name'])}</td>"
            f"<td class=\"num\">{section['done']}</td>"
            f"<td class=\"num\">{section['total']}</td>"
            f"<td class=\"num\">{pct(section['done'], section['total'])}</td>"
            "</tr>"
        )
    trans_rows.append(
        f"<tr><th>Total</th><th class=\"num\">{trans_done}</th><th class=\"num\">{trans_total}</th>"
        f"<th class=\"num\">{pct(trans_done, trans_total)}</th></tr>"
    )

    format_rows = []
    for item in formats:
        format_rows.append(
            "<tr>"
            f"<td>{html.escape(item['name'])}</td>"
            f"<td class=\"num\">{item['files']}</td>"
            f"<td class=\"num\">{item['total']}</td>"
            f"<td>{html.escape(item['note'])}</td>"
            f"<td class=\"muted\">{link(item['doc'], item['doc'].split('/')[-1])}</td>"
            f"<td class=\"muted\">{html.escape(item['ev'])}</td>"
            "</tr>"
        )
    format_rows.append(
        f"<tr><th>Total</th><th class=\"num\">{format_done}</th><th class=\"num\">{format_total}</th>"
        f"<th colspan=\"3\"></th></tr>"
    )

    gate_rows = []
    for item in gates:
        gate_rows.append(
            "<tr>"
            f"<td>{html.escape(item['name'])}</td>"
            f"<td class=\"num\">{html.escape(item['result'])}</td>"
            f"<td class=\"muted\">{html.escape(item['note'])}</td>"
            "</tr>"
        )

    gap_items = []
    for item in gaps["milestones"] + gaps["render"] + gaps["services"] + gaps["pending_verification"]:
        gap_items.append(f"<li>{html.escape(item)}</li>")
    gap_items.append(f"<li>Open format questions: {gaps['open_questions']}</li>")
    if gaps.get("evidence_gap"):
        gap_items.append(f"<li>{html.escape(gaps['evidence_gap'])}</li>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BF2MC-Recomp - progress</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;max-width:1000px;margin:auto;padding:16px;color:#1f2328;background:#fff;line-height:1.5}}
h1{{font-size:32px;line-height:1.2;margin:0 0 4px}}
h2{{font-size:20px;margin:34px 0 10px;padding-bottom:4px;border-bottom:1px solid #d0d7de}}
p{{margin:8px 0}} a{{color:#0969da;text-decoration:none}} a:hover{{text-decoration:underline}}
.sub{{color:#59636e}} .muted{{color:#59636e}} .num{{text-align:right;font-variant-numeric:tabular-nums}}
img{{max-width:100%;height:auto;display:block;margin:14px 0}}
table{{width:100%;border-collapse:collapse;margin:8px 0 14px}}
th,td{{border:1px solid #d0d7de;padding:3px 8px;vertical-align:top}}
th{{background:#f6f8fa;font-size:13px;text-align:left;font-weight:600}}
td{{text-align:left}}
td.num,th.num{{text-align:right;white-space:nowrap}}
td.nowrap{{white-space:nowrap}}
.badge{{display:inline-block;padding:0 7px;border-radius:999px;font-size:12px;white-space:nowrap}}
.badge.done{{background:#dafbe1;color:#116329}} .badge.wip{{background:#fff8c5;color:#7d4e00}} .badge.open{{background:#ffebe9;color:#a40e26}}
.cols{{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:28px}}
.note{{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:12px 16px;margin:14px 0}}
.note ul{{margin:6px 0 0 18px;padding:0}} .note li{{margin:4px 0}}
footer{{color:#59636e;font-size:12px;margin-top:30px;border-top:1px solid #d0d7de;padding-top:10px}}
@media(max-width:760px){{.cols{{grid-template-columns:1fr}}table{{font-size:13px}}}}
</style>
</head>
<body>
<h1>Progress</h1>
<p class="sub">BF2MC-Recomp · {html.escape(data['updated'])} · commit <code>{html.escape(data['commit'])}</code> · current backend: D3D9 (HAL)</p>
<img src="{svg_name}" alt="Progress map: guest code translation, roadmap, contracts, containers, open work and historical runtime snapshot">
<p class="sub">Generated by <code>tools/scripts/progress.py</code> from <code>source_code/06_recomp/progress.json</code>.
Raw numbers: <a href="progress.json">progress.json</a>. Check: <code>python tools/scripts/progress.py --check</code>.
The map never runs the game and uses no screenshots.</p>

<h2>Milestones</h2>
<p class="sub">{states['done']} done · {states['wip']} in progress · {states['open']} not started.</p>
<table>{colgroup([52, 190, 96, 100, None, 210])}
<thead><tr><th>ID</th><th>Milestone</th><th>State</th><th>Date</th><th>What it means / what is left</th><th>Evidence</th></tr></thead>
<tbody>{''.join(milestone_rows)}</tbody>
</table>

<h2>Runtime contracts</h2>
<table>{colgroup([170, 70, 70, 70, None, 240])}
<thead><tr><th>Contract</th><th>Done</th><th>Total</th><th>%</th><th>What is inside</th><th>Source</th></tr></thead>
<tbody>{''.join(contract_rows)}</tbody>
</table>

<h2>Translation by section</h2>
<table>{colgroup([140, 100, 100, 70])}
<thead><tr><th>Section</th><th>Translated</th><th>Total</th><th>%</th></tr></thead>
<tbody>{''.join(trans_rows)}</tbody>
</table>
<p class="sub">Static count from the <code>RC-MANIFEST</code> lines in <code>src/recomp/functions/*.cpp</code> joined to <code>functions_sp.csv</code>; this is translation coverage, not runtime reachability.</p>

<h2>Historical runtime reach by section (not updated since {html.escape(execution['date'])})</h2>
<table>{colgroup([140, 100, 100, 70])}
<thead><tr><th>Section</th><th>Reached</th><th>Total</th><th>%</th></tr></thead>
<tbody>{''.join(exec_rows)}</tbody>
</table>
<p class="sub">Older {exec_total}-function map (the current translation map has {trans_total} functions). Measurement {html.escape(execution['run'])} on {html.escape(execution['date'])};
{execution['documented']} functions are documented; {execution['pointer_only']} are reached by pointer only.</p>

<h2>Formats and containers</h2>
<table>{colgroup([90, 70, 70, None, 180, 80])}
<thead><tr><th>Format</th><th>Files</th><th>Total</th><th>What is verified / what is left</th><th>Specification</th><th>EV</th></tr></thead>
<tbody>{''.join(format_rows)}</tbody>
</table>
<p class="sub">Bulk extraction: {outputs['files']} files / {outputs['bytes'] / 1e9:.2f} GB; {outputs['wav']} WAV and {outputs['avi']} AVI;
{outputs['audio_verified']} audio outputs and {outputs['media_verified']} media outputs were read back with 0 differences.</p>

<h2>Last confirmed gate</h2>
<table>{colgroup([160, 90, None])}
<thead><tr><th>Check</th><th>Result</th><th>What it verifies</th></tr></thead>
<tbody>{''.join(gate_rows)}</tbody>
</table>
<p class="sub">The gate never runs the game: it is the offline validators plus the last Release build. The C++ build has not changed since the gate.</p>

<h2>What is left</h2>
<div class="cols">
<div class="note"><h3>Gaps</h3><ul>{''.join(gap_items)}</ul></div>
<div class="note"><h3>Counting rules</h3>
<ul>
<li>Every number has a source: an EV entry, a format specification or a validator run. Where the map draws squares, one square equals one unit from that source; format tiles are one per format.</li>
<li>"Contracts" = 127 kernel imports + 221 methods the driver really emits + 63 shipped VS + 61 PS. That is not every function of the game and it is not a compatibility promise.</li>
<li>"Translated" counts functions with an <code>RC-MANIFEST</code> row in <code>src/recomp/functions/*.cpp</code> joined to <code>functions_sp.csv</code>; it is static translation progress, not runtime coverage.</li>
<li>"Reached" means unique functions in a single boot -> front-end measurement on 2026-11-02. The mission was not part of it, and reaching a function does not mean it is implemented or understood.</li>
<li>NV097: 221/221 classified, 0 unknown; 123 are inert by design and 4 FOG_PLANE are recorded but never consumed by the renderer.</li>
<li>A format counts as parsed by its container; individual payloads stay raw: 20 SDT records (codec 0x0A), 17 BNKl in HSwapB0.mus, MAD video.</li>
<li>The page never runs the game, never takes screenshots and never stands in for gameplay acceptance.</li>
</ul>
</div>
</div>

<footer>
Generated by <code>tools/scripts/progress.py</code>. Number check: <code>python tools/scripts/progress.py --check</code>.
Map: <a href="progress-light.svg">progress-light.svg</a> (light) or <a href="progress.svg">progress.svg</a> (dark). Sources:
<a href="../source_code/00_index/EVIDENCE.md">EVIDENCE.md</a> ·
<a href="../source_code/06_recomp/d3d8.md">d3d8.md</a> ·
<a href="../TODO.md">TODO.md</a>.
</footer>
</body>
</html>
"""


def check_data(data):
    failures = []
    checks = 0

    def expect(name, actual, expected):
        nonlocal checks
        checks += 1
        if actual != expected:
            failures.append(f"{name}: expected {expected!r}, got {actual!r}")

    evidence_text = EVIDENCE.read_text(encoding="utf-8")
    ids = sorted({int(value) for value in re.findall(r"EV-(\d{4})", evidence_text)})
    missing = [f"EV-{value:04d}" for value in range(ids[0], ids[-1] + 1) if value not in ids] if ids else []
    expect("evidence.unique", len(ids), data["evidence"]["unique"])
    expect("evidence.last", f"EV-{ids[-1]:04d}" if ids else "", data["evidence"]["last"])
    expect("evidence.missing", missing, data["evidence"]["missing"])

    ordinal_rows = [line for line in ORDINALS.read_text(encoding="utf-8").splitlines()
                    if line and not line.startswith("#")]
    ordinals = {int(line.split("\t")[0], 16) for line in ordinal_rows}
    resolved = set()
    for path in (DISPATCH, GUESTDATA):
        text = path.read_text(encoding="utf-8")
        resolved |= {int(value, 16) for value in re.findall(r"case\s+0x([0-9A-Fa-f]+)\s*:", text)}
    kernel = next(item for item in data["contracts"] if item["id"] == "kernel")
    expect("kernel.total", len(ordinals), kernel["total"])
    expect("kernel.done", len(ordinals & resolved), kernel["done"])

    status = nv097_status_counts()
    nv097 = next(item for item in data["contracts"] if item["id"] == "nv097")
    expect("nv097.total", sum(status.values()), nv097["total"])
    expect("nv097.done", sum(status.values()), nv097["done"])
    expect("nv097.status", f"{status['handled']}+{status['api']}+{status['inert']}+{status['recorded']}", "65+29+123+4")

    exec_done = sum(section["done"] for section in data["execution"]["sections"])
    exec_total = sum(section["total"] for section in data["execution"]["sections"])
    expect("execution.total", exec_total, 21620)
    expect("execution.done", exec_done, 4531)
    expect("execution.documented", data["execution"]["documented"], 133)

    expect("formats.total", sum(item["total"] for item in data["formats"]), 2683)
    expect("formats.done", sum(item["files"] for item in data["formats"]), 2683)

    states = {state: sum(1 for m in data["milestones"] if m["state"] == state) for state in ("done", "wip", "open")}
    expect("milestones", (len(data["milestones"]), states["done"], states["wip"], states["open"]), (11, 8, 1, 2))
    expect("contracts.total", sum(item["total"] for item in data["contracts"]), 472)
    expect("gates", len(data["gates"]), 14)

    for failure in failures:
        print(f"FAIL {failure}")
    if failures:
        print(f"{checks - len(failures)}/{checks} checks passed")
        return 1
    print(f"PASS {checks}/{checks} checks")
    return 0


def refresh_methods():
    output = subprocess.check_output(
        [sys.executable, str(ROOT / "tools" / "scripts" / "xbe_methods.py"), "--only-emitted", "--json"],
        cwd=ROOT, text=True,
    )
    methods = sorted(json.loads(output)["methods"], key=lambda item: item["method"])
    with METHODS.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# NV097 methods emitted by the SP D3D driver; regenerate with tools/scripts/xbe_methods.py --only-emitted --json\n")
        handle.write("method\tname\tstatus\tsites\n")
        for item in methods:
            handle.write(f"0x{item['method']:03X}\t{item['name'] or '-'}\t{item['status']}\t{len(item['sites'])}\n")
    print(f"wrote {METHODS.relative_to(ROOT)} ({len(methods)} methods)")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=str(DEFAULT_DATA), help="progress.json to read")
    parser.add_argument("--out", default=str(ROOT / "docs"), help="output directory (default: docs)")
    parser.add_argument("--check", action="store_true", help="compare the JSON with committed sources")
    parser.add_argument("--render", action="store_true", help="render HTML, SVG, JSON and badges")
    parser.add_argument("--refresh-methods", action="store_true", help="regenerate nv097_methods.tsv from the XBE")
    args = parser.parse_args()

    if args.refresh_methods:
        try:
            refresh_methods()
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"progress: cannot refresh methods: {exc}", file=sys.stderr)
            return 2

    data = read_json(pathlib.Path(args.data))
    if not args.check and not args.render:
        args.render = True
    status = 0
    if args.check:
        status = check_data(data)
    if args.render:
        out = pathlib.Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "progress.svg").write_text(render_svg(data, "dark"), encoding="utf-8", newline="\n")
        (out / "progress-light.svg").write_text(render_svg(data, "light"), encoding="utf-8", newline="\n")
        (out / "progress.html").write_text(render_html(data), encoding="utf-8", newline="\n")
        (out / "progress.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        milestones = data["milestones"]
        done = sum(1 for item in milestones if item["state"] == "done")
        contracts = data["contracts"]
        contract_done = sum(item["done"] for item in contracts)
        contract_total = sum(item["total"] for item in contracts)
        translation = translation_sections()
        trans_done = sum(item["done"] for item in translation)
        trans_total = sum(item["total"] for item in translation)
        badges = {
            "badge-stages.svg": badge_svg("stages", f"{done}/{len(milestones)}", "#dfb317"),
            "badge-contracts.svg": badge_svg("contracts", f"{contract_done}/{contract_total}", "#4c1"),
            "badge-code.svg": badge_svg("translated", pct(trans_done, trans_total), "#2ea043"),
            "badge-evidence.svg": badge_svg("EV", str(data["evidence"]["unique"]), "#316dca"),
        }
        for name, content in badges.items():
            (out / name).write_text(content, encoding="utf-8", newline="\n")
        print(f"wrote {out / 'progress.svg'}, {out / 'progress-light.svg'}, {out / 'progress.html'}, {out / 'progress.json'}, {len(badges)} badges")
    return status


if __name__ == "__main__":
    sys.exit(main())
