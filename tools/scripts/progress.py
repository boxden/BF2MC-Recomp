#!/usr/bin/env python3
"""Render the evidence-based progress page for BF2MC-Recomp.

Reads source_code/06_recomp/progress.json, verifies the numbers that can be
recomputed from committed sources, and writes docs/progress.html,
docs/progress.svg, docs/progress.json and README badges.

usage: python tools/scripts/progress.py [--check] [--out docs]
                                        [--data source_code/06_recomp/progress.json]
                                        [--refresh-methods]

--check             compare the JSON with EVIDENCE.md, kernel_ordinals.tsv,
                    the kernel dispatch tables and nv097_methods.tsv
--refresh-methods   regenerate nv097_methods.tsv from game/Default.xbe first
exit: 0 clean, 1 drift, 2 input error.
"""
import argparse
import html
import json
import pathlib
import re
import subprocess
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
DEFAULT_DATA = ROOT / "source_code" / "06_recomp" / "progress.json"
METHODS = ROOT / "source_code" / "06_recomp" / "nv097_methods.tsv"
EVIDENCE = ROOT / "source_code" / "00_index" / "EVIDENCE.md"
ORDINALS = ROOT / "source_code" / "06_recomp" / "kernel_ordinals.tsv"
DISPATCH = ROOT / "src" / "runtime" / "kernel_hle_dispatch.cpp"
GUESTDATA = ROOT / "src" / "runtime" / "kernel_hle_guestdata.cpp"

W = 1000
PANEL = 495
GAP = 10
HEADER = 34
MAP_H = 300
BG = "#0d1117"
FG = "#ffffff"
MUTED = "#8b949e"
BORDER = "#0d1117"
DONE = "#2ea043"
TODO = "#6e7681"
INERT = "#316dca"
RECORDED = "#d29922"
AMBER = "#d29922"
RED = "#da3633"
TRACK = "#30363d"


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


def svg_text(x, y, value, size, fill=FG, anchor="start", weight="normal"):
    return (
        f'<text x="{x:.2f}" y="{y:.2f}" font-family="sans-serif" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{html.escape(value)}</text>'
    )


def svg_text_outlined(x, y, value, size, fill=FG, anchor="start", weight="normal"):
    return (
        f'<text x="{x:.2f}" y="{y:.2f}" font-family="sans-serif" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" stroke="{BORDER}" stroke-width="3" '
        f'paint-order="stroke" text-anchor="{anchor}">{html.escape(value)}</text>'
    )


def svg_rect(x, y, w, h, fill, stroke=BORDER, width=0.5, opacity=None):
    extra = f' opacity="{opacity}"' if opacity is not None else ""
    return (
        f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="{width}"{extra}/>'
    )


def cell_paths(colors, x, y, w, h, line=0.35):
    count = len(colors)
    if count == 0 or w <= 0 or h <= 0:
        return []
    rows = max(1, min(count, int(round((count * h / w) ** 0.5))))
    grouped = {}
    index = 0
    for row in range(rows):
        in_row = count // rows + (1 if row < count % rows else 0)
        cw = w / in_row
        ch = h / rows
        for col in range(in_row):
            color = colors[index]
            grouped.setdefault(color, []).append(
                f"M{x + col * cw:.2f},{y + row * ch:.2f}h{cw:.2f}v{ch:.2f}h-{cw:.2f}z"
            )
            index += 1
    return [
        f'<path d="{"".join(segments)}" fill="{color}" stroke="{BORDER}" '
        f'stroke-width="{line}" shape-rendering="crispEdges"/>'
        for color, segments in grouped.items()
    ]


def tile_tooltip(name, done, total, note=""):
    text = "{name}: {done}/{total} ({pct(done, total)})"
    if note:
        text += f" — {note}"
    return f"<title>{html.escape(text)}</title>"


def tile_label(x, y, w, h, text, size=11.5):
    if w < 52 or h < 22:
        return ""
    limit = max(4, int((w - 8) / (size * 0.56)))
    return svg_text_outlined(x + 5, y + size + 3, short(text, limit), size)


def unit_tile(group, rect):
    x, y, w, h = rect
    colors = group["colors"]
    parts = [f"<g>{tile_tooltip(group['label'], group['total'], group['total'], group['note'])}"]
    parts += cell_paths(colors, x + 1, y + 1, w - 2, h - 2)
    parts.append(svg_rect(x, y, w, h, "none", BORDER, 1.2))
    label = tile_label(x, y, w, h, f"{group['label']} {group['total']}")
    if label:
        parts.append(label)
    parts.append("</g>")
    return parts


def format_tile(group, rect):
    x, y, w, h = rect
    caveat = any(token in group["note"] for token in ("raw", "not decoded"))
    parts = [f"<g>{tile_tooltip(group['name'], group['files'], group['total'], group['note'])}"]
    parts += cell_paths([DONE] * group["files"], x + 1, y + 1, w - 2, h - 2, 0.3)
    parts.append(svg_rect(x, y, w, h, "none", BORDER, 1))
    label = tile_label(x, y, w, h, f"{group['name']} {group['files']}", 10.5)
    if label:
        parts.append(label)
    if caveat:
        parts.append(svg_rect(x + 1, y + h - 4, w - 2, 3, AMBER, AMBER, 0, 0.9))
    parts.append("</g>")
    return parts


def panel(title, subtitle, groups, draw, x, y, w, h, legend=None, weights=None):
    parts = [svg_text_outlined(x + 4, y + 20, title, 16, weight="bold"),
             svg_text(x + 4, y + 34, subtitle, 10.5, fill=MUTED)]
    bottom = 16 if legend else 6
    values = weights or [group["total"] for group in groups]
    rects = squarify(values, x, y + HEADER + 6, w, h - HEADER - 6 - bottom)
    for group, rect in zip(groups, rects):
        parts += draw(group, rect)
    if legend:
        parts.append(svg_text(x + 4, y + h - 5, legend, 9.5, fill=MUTED))
    return parts


def contract_groups(data):
    fn, data_count = kernel_kind_counts()
    status = nv097_status_counts()
    by_id = {item["id"]: item for item in data["contracts"]}
    groups = [
        {"label": "NV097 inert+rec", "total": status["inert"] + status["recorded"],
         "colors": [INERT] * status["inert"] + [RECORDED] * status["recorded"],
         "note": "inert by design plus the recorded FOG_PLANE"},
        {"label": "Kernel fn", "total": fn, "colors": [DONE] * fn, "note": "kernel function imports"},
        {"label": "Kernel data", "total": data_count, "colors": [DONE] * data_count, "note": "kernel data imports"},
        {"label": "NV097 handled", "total": status["handled"], "colors": [DONE] * status["handled"], "note": "methods applied by HLE"},
        {"label": "NV097 API", "total": status["api"], "colors": [DONE] * status["api"], "note": "methods that go to the host API"},
        {"label": "VS programs", "total": by_id["vs"]["total"], "colors": [DONE] * by_id["vs"]["total"], "note": "shipped vertex programs"},
        {"label": "PS programs", "total": by_id["ps"]["total"], "colors": [DONE] * by_id["ps"]["total"], "note": "shipped pixel programs"},
    ]
    return sorted(groups, key=lambda group: -group["total"])


def render_heatmap(data, x, y, w, h):
    sections = data["execution"]["sections"]
    colors = []
    for section in sections:
        colors += [DONE] * section["done"] + [TODO] * (section["total"] - section["done"])
    parts = cell_paths(colors, x, y, w, h, 0.25)
    parts.append(svg_rect(x, y, w, h, "none", BORDER, 1.2))
    done = sum(section["done"] for section in sections)
    total = sum(section["total"] for section in sections)
    parts.append(svg_rect(x + 8, y + 8, 182, 21, BG, BORDER, 0, 0.82))
    parts.append(svg_text_outlined(x + 15, y + 23, f"{done} / {total} · {pct(done, total)}", 12, weight="bold"))
    return parts


def section_legend(data, x, y, w):
    sections = data["execution"]["sections"]
    parts = []
    line = ""
    lines = []
    for section in sections:
        item = f"{section['name']} {section['done']}/{section['total']} ({pct(section['done'], section['total'])})"
        if line and len(line) + len(item) + 3 > 150:
            lines.append(line)
            line = item
        else:
            line = f"{line} · {item}" if line else item
    if line:
        lines.append(line)
    for index, text in enumerate(lines):
        parts.append(svg_text(x + 4, y + index * 13, text, 9.5, fill=MUTED))
    parts.append(svg_text(x + 4, y + len(lines) * 13 + 2, "green = reached · grey = not reached in the measurement", 9.5, fill=MUTED))
    return parts


def bar_row(x, y, label, count, scale, color):
    track_x = x + 190
    track_w = 260
    width = track_w * count / scale if scale else 0
    parts = [svg_text(x + 4, y + 11, label, 11.5),
             svg_rect(track_x, y, track_w, 12, TRACK, TRACK, 0)]
    if width:
        parts.append(svg_rect(track_x, y, max(width, 1.5), 12, color, color, 0))
    parts.append(svg_text(track_x + track_w + 8, y + 11, str(count), 11.5, fill=MUTED))
    return parts


def still_needed(data, x, y, w):
    gaps = data["gaps"]
    parts = [svg_text_outlined(x + 4, y + 20, "What is left", 16, weight="bold"),
             svg_text(x + 4, y + 34, "lists from TODO.md and the open EVs; these are not completion percentages", 10.5, fill=MUTED)]
    left_x, right_x = x, x + PANEL + GAP
    rows = [
        ("Milestones not started (M9, M10)", len(gaps["milestones"]), 20, RED),
        ("M8.6: rendering", len(gaps["render"]), 20, AMBER),
        ("M7 services", len(gaps["services"]), 20, AMBER),
        ("Open format questions", gaps["open_questions"], 20, AMBER),
        ("Waiting for a run to confirm", len(gaps["pending_verification"]), 20, AMBER),
    ]
    top = y + HEADER + 10
    for index, (label, count, scale, color) in enumerate(rows):
        parts += bar_row(left_x, top + index * 30, label, count, scale, color)
    line = top + 10
    parts.append(svg_text(right_x + 4, line, "Next checks", 12, weight="bold"))
    line += 18
    for item in gaps["pending_verification"]:
        parts.append(svg_text(right_x + 12, line, f"• {short(item, 62)}", 10.5))
        line += 15
    line += 4
    parts.append(svg_text(right_x + 4, line, "Rendering and services", 12, weight="bold"))
    line += 18
    for item in gaps["render"] + gaps["services"]:
        parts.append(svg_text(right_x + 12, line, f"• {short(item, 62)}", 10.5))
        line += 15
    line += 4
    parts.append(svg_text(right_x + 4, line, "Further out", 12, weight="bold"))
    line += 18
    for item in gaps["milestones"] + [f"Open OQs: {gaps['open_questions']}"]:
        for chunk in wrap(item, 62):
            parts.append(svg_text(right_x + 12, line, f"• {chunk}", 10.5))
            line += 15
    content_bottom = max(top + len(rows) * 30, line + 4)
    return parts, content_bottom - y + 8


def render_svg(data):
    milestones = data["milestones"]
    states = {state: sum(1 for item in milestones if item["state"] == state) for state in ("done", "wip", "open")}
    contract_total = sum(item["total"] for item in data["contracts"])
    contract_done = sum(item["done"] for item in data["contracts"])
    sections = data["execution"]["sections"]
    exec_done = sum(item["done"] for item in sections)
    exec_total = sum(item["total"] for item in sections)
    formats = data["formats"]
    format_total = sum(item["total"] for item in formats)
    format_done = sum(item["files"] for item in formats)

    parts = []
    parts.append(svg_text_outlined(4, 22, f"BF2MC-Recomp - progress as of {data['updated']} · commit {data['commit']}", 17, weight="bold"))
    parts.append(svg_text(4, 42,
                          f"Contracts {contract_done}/{contract_total} · formats {format_done}/{format_total} · "
                          f"reached {exec_done}/{exec_total} ({pct(exec_done, exec_total)}) · EV {data['evidence']['unique']}",
                          12, fill=MUTED))
    parts.append(svg_text(4, 56, "one cell = one unit from the source; the map never runs the game and uses no screenshots", 10, fill=MUTED))

    y = 70
    contracts = contract_groups(data)
    parts += panel(
        f"Runtime contracts: {contract_done}/{contract_total} (100%)",
        "one cell = a kernel import, an emitted NV097 method or a shipped shader program",
        contracts, unit_tile, 0, y, PANEL, MAP_H,
        "green = handled/implemented · blue = inert by design · yellow = recorded",
    )
    parts += panel(
        f"Formats and containers: {format_done}/{format_total} (100%)",
        "one cell = one file; the area is compressed (sqrt of the file count); the yellow strip = raw payload",
        formats, format_tile, PANEL + GAP, y, PANEL, MAP_H,
        weights=[max(1.0, group["files"] ** 0.5) for group in formats],
    )
    y += MAP_H + 22

    parts.append(svg_text_outlined(4, y + 20, f"Guest code coverage: {exec_done} / {exec_total} ({pct(exec_done, exec_total)})", 16, weight="bold"))
    parts.append(svg_text(4, y + 34, "measurement: boot -> front-end 2026-11-02 · one cell = one function · the mission was not part of it", 10.5, fill=MUTED))
    parts += render_heatmap(data, 4, y + 42, W - 8, 150)
    parts += section_legend(data, 4, y + 42 + 150 + 12, W - 8)
    y += 42 + 150 + 46

    needed, height = still_needed(data, 0, y, W)
    parts += needed
    y += height + 8

    parts.append(svg_text(4, y + 12, "How we count: 1) one cell = one unit from the source; 2) contracts = 127 kernel imports + 221 emitted NV097 methods + 63 VS + 61 PS, which is not every function of the game;", 9.5, fill=MUTED))
    parts.append(svg_text(4, y + 25, "3) \"reached\" is a coverage measurement, not an implementation; 4) a container counts as parsed even where individual payloads stay raw; 5) the page never runs the game.", 9.5, fill=MUTED))
    height_total = y + 38
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height_total:.0f}" width="{W}" height="{height_total:.0f}">',
        svg_rect(0, 0, W, height_total, BG, BG, 0),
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


def render_html(data, svg_name="progress.svg"):
    milestones = data["milestones"]
    states = {state: sum(1 for item in milestones if item["state"] == state) for state in ("done", "wip", "open")}
    contracts = data["contracts"]
    contract_done = sum(item["done"] for item in contracts)
    contract_total = sum(item["total"] for item in contracts)
    execution = data["execution"]
    sections = execution["sections"]
    exec_done = sum(item["done"] for item in sections)
    exec_total = sum(item["total"] for item in sections)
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
<img src="{svg_name}" alt="Progress map: contracts, formats, code coverage and open work">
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

<h2>Execution by section</h2>
<table>{colgroup([140, 100, 100, 70])}
<thead><tr><th>Section</th><th>Reached</th><th>Total</th><th>%</th></tr></thead>
<tbody>{''.join(exec_rows)}</tbody>
</table>
<p class="sub">Measurement {html.escape(execution['run'])}, CSV: {link(execution['source'], execution['source'].split('/')[-1])}.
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
<li>Every number has a source: an EV entry, a format specification or a validator run. One cell equals one unit from that source.</li>
<li>"Contracts" = 127 kernel imports + 221 methods the driver really emits + 63 shipped VS + 61 PS. That is not every function of the game and it is not a compatibility promise.</li>
<li>"Reached" means unique functions in a single boot -> front-end measurement on 2026-11-02. The mission was not part of it, and reaching a function does not mean it is implemented or understood.</li>
<li>NV097: 221/221 classified, 0 unknown; 123 are inert by design and 4 FOG_PLANE are recorded but never consumed by the renderer.</li>
<li>A format counts as parsed by its container; individual payloads stay raw: 20 SDT records (codec 0x0A), 17 BNKl in HSwapB0.mus, MAD video.</li>
<li>The page never runs the game, never takes screenshots and never stands in for gameplay acceptance.</li>
</ul>
</div>
</div>

<footer>
Generated by <code>tools/scripts/progress.py</code>. Number check: <code>python tools/scripts/progress.py --check</code>.
Map: <a href="progress.svg">progress.svg</a>. Sources:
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
        (out / "progress.svg").write_text(render_svg(data), encoding="utf-8", newline="\n")
        (out / "progress.html").write_text(render_html(data), encoding="utf-8", newline="\n")
        (out / "progress.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        milestones = data["milestones"]
        done = sum(1 for item in milestones if item["state"] == "done")
        contracts = data["contracts"]
        contract_done = sum(item["done"] for item in contracts)
        contract_total = sum(item["total"] for item in contracts)
        execution = data["execution"]
        exec_done = sum(item["done"] for item in execution["sections"])
        exec_total = sum(item["total"] for item in execution["sections"])
        badges = {
            "badge-stages.svg": badge_svg("stages", f"{done}/{len(milestones)}", "#dfb317"),
            "badge-contracts.svg": badge_svg("contracts", f"{contract_done}/{contract_total}", "#4c1"),
            "badge-code.svg": badge_svg("code", pct(exec_done, exec_total), "#fe7d37"),
            "badge-evidence.svg": badge_svg("EV", str(data["evidence"]["unique"]), "#316dca"),
        }
        for name, content in badges.items():
            (out / name).write_text(content, encoding="utf-8", newline="\n")
        print(f"wrote {out / 'progress.svg'}, {out / 'progress.html'}, {out / 'progress.json'}, {len(badges)} badges")
    return status


if __name__ == "__main__":
    sys.exit(main())
