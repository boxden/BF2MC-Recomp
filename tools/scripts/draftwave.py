#!/usr/bin/env python3
"""Batch lander for the ready queue (`assets/logs/accel/ready/queue.json`).

`lane_drafts.py` was a leaf-recipe planner that stopped matching the pool (its EV ceiling
was EV-3278 and its classifier found `coverable: 0` on 10-40 B bodies). This tool is the
common front end the plan asked for:

  plan   read the ready queue, decode every member, keep the bodies the Effect stand and
         `gen_simple.draft_text` can carry, tally every refusal reason, write a JSON plan.
  apply  take the accepted members (smallest first, or `--only`/`--from-plan`), generate
         scaffold + body, place the shared `kCompareEffectFamily` row, run the differential
         stand (which also rolls back any culprit), write the per-VA dossier, then close the
         bookkeeping: EVIDENCE.md, TODO.md, `cycle.py sync --write`, README figures, checks.

The stand already owns the comparator and the probe: every Effect row is compared by the
shared `CompareEffect` (`src/recomp/diff/diff_stand_2.cpp`) and probed by
`VerifyCompareEffectFamily()` (`src/recomp/diff/diff.cpp`). The per-VA `comparator.cpp` and
`probe.cpp` files are therefore pointers to that shared machinery plus the exact row.

The acceptance decision stays with `cycle.py gate`; this tool only uses the same checks
`gen_simple.py` and `accel.py book` use, and refuses to claim a number it did not measure.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import accel as A  # noqa: E402
import cycle  # noqa: E402
import gen_simple  # noqa: E402
import workers  # noqa: E402

NS = "obj"
QUEUE = ROOT / "assets/logs/accel/ready/queue.json"
WORK_DIR = ROOT / "assets/logs/accel/draftwave"
PLAN_PATH = WORK_DIR / "plan.json"
STATE_PATH = WORK_DIR / "state.json"
LANDED_PATH = WORK_DIR / "landed.json"
FIXTURE_EVS = {2779, 2780, 2799, 2805}
DEFAULT_BATCH = 24
DEFAULT_APPLY_LIMIT = 24


# ---------------------------------------------------------------------------------------
# worker side
# ---------------------------------------------------------------------------------------
_KNOWN = None


def _known():
    global _KNOWN
    if _KNOWN is None:
        _KNOWN = cycle.translations()
    return _KNOWN


def volatile_after_call_refusal(lines):
    """Refuse a draft that reads a volatile register its call did not return.

    ``draftbody`` models the full EDX:EAX return of direct cdecl/stdcall and slot
    calls through ``uint64_t call_res_N``, so both registers are valid inputs once
    the generated lines assign them. ECX is always clobbered and thiscall/fastcall
    wrappers still return only EAX, so a body that reads either before the draft
    writes it would silently use the local zero. The check stays conservative:
    it accepts only a register the rendered body assigns after the call.
    """
    active = False
    assigned = {}
    for raw in lines:
        text = raw.split("//", 1)[0]
        if ")(" in text and "reinterpret_cast<Fn_" in text:
            active = True
            assigned = {"ecx": False, "edx": False}
            continue
        if not active:
            continue
        body = text.strip()
        if not body:
            continue
        match = re.match(r"^(?:(?:const|volatile)\s+)*(ecx|edx)\s*=\s*(.+);$", body)
        if match:
            lhs, rhs = match.group(1), match.group(2)
            for reg, written in assigned.items():
                if not written and re.search(r"\b%s\b" % reg, rhs):
                    return f"draft reads {reg} after a call before writing it"
            assigned[lhs] = True
            continue
        for reg, written in assigned.items():
            if not written and re.search(r"\b%s\b" % reg, body):
                return f"draft reads {reg} after a call before writing it"
    return None


def scan_one(va):
    """Decode one VA and decide whether the Effect route can land it.

    Runs in a worker process during `plan` and in the parent for `apply`'s fresh
    revalidation. The member carries its instruction list for `draft_text`.
    """
    va = int(va, 0) if isinstance(va, str) else int(va)
    reasons = []
    why_d = None
    why_c = None
    member = None
    mode = None
    try:
        direct, why_d = A.effect_member(va, allow_calls=True, direct=True)
        if direct is not None:
            member, mode = direct, "direct"
        else:
            reasons.append(why_d)
            calls, why_c = A.effect_member(va, allow_calls=True, direct=False)
            if calls is not None:
                member, mode = calls, ("calls" if calls.get("calls") else "nocall")
            else:
                reasons.append(why_c)
        if member is None:
            # The calls-mode path almost always refuses a call-free body with the
            # same bare reason; keep the direct-mode diagnosis whenever it measured
            # an actual direct-call defect, because that is what a lane must fix.
            if why_d and "needs at least one call" not in why_d:
                why = why_d
            else:
                why = why_c or why_d or (reasons[-1] if reasons else "refused")
            return {"va": va, "status": "refused", "mode": "refused", "why": why,
                    "why_direct": why_d, "why_calls": why_c,
                    "member": None, "lines": None}
        why = gen_simple.refusal(member, _known())
        if why:
            return {"va": va, "status": "refused", "mode": mode, "why": why,
                    "member": None, "lines": None}
        lines, why = gen_simple.draft_text(va, member)
        if why or not lines:
            return {"va": va, "status": "refused", "mode": mode,
                    "why": why or "draft produced no body",
                    "member": None, "lines": None}
        why = volatile_after_call_refusal(lines)
        if why:
            return {"va": va, "status": "refused", "mode": mode, "why": why,
                    "member": None, "lines": None}
        return {"va": va, "status": "accepted", "mode": mode, "why": None,
                "member": member, "lines": lines}
    except Exception as error:  # noqa: BLE001 - a worker must return a record, not die
        return {"va": va, "status": "refused", "mode": mode or "refused",
                "why": f"exception: {type(error).__name__}: {error}",
                "member": None, "lines": None}


# ---------------------------------------------------------------------------------------
# inputs and selection
# ---------------------------------------------------------------------------------------
def load_queue(path=QUEUE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = data.get("rows", data) if isinstance(data, dict) else data
    out = []
    for row in rows:
        va = row["va"]
        va = int(va, 16) if isinstance(va, str) else int(va)
        out.append({**row, "va": va})
    return out


def load_effect_rows():
    """Union of the call-free and direct-call Effect queues.

    The ready queue holds different populations; `gen_simple`'s capacity dry-run
    draws from these two caches, and `scan_one` already knows the direct and
    calls/nocall routes. Duplicate VAs are kept once in favor of the direct row.
    """
    rows = []
    seen = set()
    for direct in (True, False):
        result, error = A.effect_queue(direct=direct)
        if error:
            raise RuntimeError(f"effect queue (direct={direct}): {error}")
        for row in result[0] or []:
            va = row["va"]
            va = int(va, 16) if isinstance(va, str) else int(va)
            if va in seen:
                continue
            seen.add(va)
            rows.append({
                "va": va,
                "size": int(row.get("size", 0)),
                "callers": int(row.get("callers", 0)),
                "tier": "EFFECT-DIRECT" if direct else "EFFECT",
                "pattern": "effect",
            })
    return rows


def parse_vas(values):
    out = []
    for value in values or []:
        text = value.strip()
        if not text:
            continue
        for part in text.split(","):
            part = part.strip()
            if part:
                out.append(int(part, 16))
    return out


def select_rows(rows, args, default_limit):
    tiers = set()
    if getattr(args, "tier", None):
        tiers = {t.strip().upper() for t in args.tier.split(",") if t.strip()}
    patterns = None
    if getattr(args, "pattern", None):
        patterns = {p.strip() for p in args.pattern.split(",") if p.strip()}
    exact = set(parse_vas(getattr(args, "only", None)))
    selected = []
    for row in rows:
        if exact and row["va"] not in exact:
            continue
        if tiers and str(row.get("tier", "")).upper() not in tiers:
            continue
        if patterns and row.get("pattern", "") not in patterns:
            continue
        size = int(row.get("size", 0))
        if args.min_size and size < args.min_size:
            continue
        if args.max_size and size > args.max_size:
            continue
        selected.append(row)
    if exact:
        order = {va: i for i, va in enumerate(parse_vas(args.only))}
        selected.sort(key=lambda r: order.get(r["va"], 1 << 30))
    else:
        if getattr(args, "sort", "size") == "size":
            selected.sort(key=lambda r: (int(r.get("size", 0)), r["va"]))
        elif getattr(args, "sort", "size") == "callers":
            selected.sort(key=lambda r: (-int(r.get("callers", 0)), int(r.get("size", 0)),
                                         r["va"]))
        else:
            selected.sort(key=lambda r: r["va"])
    limit = getattr(args, "limit", None)
    if limit is None:
        limit = default_limit
    if limit:
        selected = selected[:limit]
    return selected


def public_member(member):
    return {key: value for key, value in member.items() if key != "insns"}


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, sort_keys=False) + "\n", encoding="utf-8")


def append_unique(path, items):
    if not items:
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = set()
    if path.exists():
        existing = {int(line, 0) for line in path.read_text(encoding="utf-8").split() if line}
    for va in items:
        if int(va) not in existing:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(f"{int(va):#010x}\n")


def scan_many(vas, workers_count=None):
    if not vas:
        return []
    results, errors = workers.run("draftwave:scan_one", list(vas), workers=workers_count,
                                  on_error="collect", refuse_exit=True)
    out = []
    error_by_item = {item: msg for item, msg, _tb in errors}
    for va, result in zip(vas, results):
        if result is None:
            reason = error_by_item.get(va, "worker error")
            out.append({"va": int(va), "status": "refused", "mode": "refused",
                        "why": f"worker error: {reason}", "member": None, "lines": None})
        else:
            out.append(result)
    return out


# ---------------------------------------------------------------------------------------
# plan
# ---------------------------------------------------------------------------------------
def cmd_plan(args):
    rows = load_effect_rows() if args.source == "effect" else load_queue(args.queue)
    selected = select_rows(rows, args, default_limit=0)
    if not selected:
        print(f"[draftwave] no {args.source} rows match the selection")
        return 1
    print(f"[draftwave] scanning {len(selected)} {args.source} row(s) with "
          f"{args.workers or 'default'} worker(s)")
    results = scan_many([r["va"] for r in selected], args.workers)
    accepted = [r for r in results if r["status"] == "accepted"]
    refused = [r for r in results if r["status"] != "accepted"]
    if args.sort == "callers":
        accepted.sort(key=lambda r: (-int(r["member"].get("callers", 0)),
                                     int(r["member"]["size"]), r["va"]))
    elif args.sort == "va":
        accepted.sort(key=lambda r: r["va"])
    else:
        accepted.sort(key=lambda r: (int(r["member"]["size"]), r["va"]))
    reasons = {}
    for row in refused:
        key = row["why"] or "refused"
        reasons[key] = reasons.get(key, 0) + 1
    modes = {}
    for row in accepted:
        modes[row["mode"]] = modes.get(row["mode"], 0) + 1
    print(f"[draftwave] accepted {len(accepted)} / {len(results)} "
          f"({', '.join(f'{k} {v}' for k, v in sorted(modes.items())) or 'none'})")
    print(f"[draftwave] refused {len(refused)}")
    for reason, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0]))[:15]:
        print(f"  refused {count:5d}  {reason}")
    for row in accepted[:20]:
        member = row["member"]
        print(f"  {row['va']:#010x}  {member['size']:4d} B  {member['call']:10s}  "
              f"{row['mode']:6s}  {member['name']}")
    if len(accepted) > 20:
        print(f"  ... {len(accepted) - 20} more accepted")
    plan = {
        "queue": str(args.queue),
        "scanned": len(results),
        "accepted_count": len(accepted),
        "refused_count": len(refused),
        "accepted_by_mode": modes,
        "refusal_reasons": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        "accepted": [
            {
                "va": f"{row['va']:#010x}",
                "va_int": row["va"],
                "mode": row["mode"],
                "size": row["member"]["size"],
                "call": row["member"]["call"],
                "name": row["member"]["name"],
                "member": public_member(row["member"]),
                "lines": [list(line) if isinstance(line, tuple) else line
                          for line in row["lines"]],
            }
            for row in accepted
        ],
        "refused": [
            {"va": f"{row['va']:#010x}", "mode": row["mode"], "why": row["why"],
             **({"why_direct": row["why_direct"], "why_calls": row["why_calls"]}
                if row.get("why_direct") or row.get("why_calls") else {})}
            for row in refused
        ],
    }
    if not args.no_write:
        out = Path(args.json) if args.json else PLAN_PATH
        save_json(out, plan)
        print(f"[draftwave] plan written: {out}")
    return 0


# ---------------------------------------------------------------------------------------
# apply
# ---------------------------------------------------------------------------------------
def fresh_scan(va):
    """Parent-side revalidation against the tree as it is now."""
    return scan_one(va)


def ev_start(args):
    state = load_json(STATE_PATH, {})
    evidence_max = max(A.ssewave_existing_ids() | FIXTURE_EVS) + 1
    start = max(evidence_max, int(state.get("next_ev", 0) or 0))
    if getattr(args, "ev_first", None):
        start = max(start, int(args.ev_first))
    return start


def read_crc(source_path, va):
    try:
        text = Path(source_path).read_text(encoding="utf-8")
    except OSError:
        return None, None
    crc = re.search(r"==\s*(0x[0-9A-Fa-f]+)u", text)
    size = re.search(r"sizeof\(kOrig\w+\)\s*==\s*(\d+)", text)
    return (crc.group(1) if crc else None, int(size.group(1)) if size else None)


def write_dossier(rec, numbers):
    va = rec["va"]
    member = rec["member"]
    hexva = f"{va:08x}"
    dir_path = ROOT / "assets/logs/accel" / hexva
    dir_path.mkdir(parents=True, exist_ok=True)
    source_path = ROOT / "src/recomp/functions" / f"obj_effect{hexva}.cpp"
    source_text = source_path.read_text(encoding="utf-8")
    (dir_path / "body.cpp").write_text(source_text, encoding="utf-8")
    row = A.effect_row(member) or ""
    (dir_path / "comparator.cpp").write_text(
        "// The comparator for every Effect member is the shared `CompareEffect` in\n"
        "// `src/recomp/diff/diff_stand_2.cpp`; it iterates `kCompareEffectFamily`.\n"
        "// This member's row is:\n" + "".join(f"// {line}\n" for line in row.splitlines()),
        encoding="utf-8")
    (dir_path / "probe.cpp").write_text(
        "// The probe is the shared `VerifyCompareEffectFamily()` declared in\n"
        "// `src/recomp/diff/diff_stand.h` and called from `src/recomp/diff/diff.cpp`;\n"
        "// this row is the probe: patch-layer before/after around the translated VA.\n"
        f"// name={member['name']} va={va:#010x} abi={member['call']} size={member['size']}\n",
        encoding="utf-8")

    ev = rec["ev"]
    crc, size = read_crc(source_path, va)
    size = size if size is not None else member["size"]
    abi = A.EFFECT_ABI[member["call"]]
    group = numbers["groups"].get(member["name"])
    if group is None:
        group = numbers["groups"].get(member.get("slug", ""))
    row_cases = group[0] if group else 0
    row_mismatches = group[1] if group else 0
    row_phrase = (f"**{row_cases} cases, {row_mismatches} mismatches**" if group
                  else "the per-row line was not printed by the differential run")
    call_word = member["call"]
    direct = ""
    targets = member.get("direct_targets") or []
    if len(targets) > 1:
        described = "; ".join(
            f"`{int(spec['target']):#010x}` {spec['kind']} "
            f"(args={int(spec['args'])}, pops={int(spec['pops'])})"
            for spec in targets)
        direct = (f", {len(targets)} direct target(s) over "
                  f"{member.get('direct_calls', 1)} call site(s): {described}")
    elif member.get("direct_va"):
        direct = (f", direct target `{member['direct_va']:#010x}` "
                  f"({member.get('direct_calls', 1)} call site(s), "
                  f"{member.get('direct_args', 0)} stack arg(s), "
                  f"{member.get('direct_pops', 0)} pop(s))")
    body_block = "\n".join(rec["lines"])
    evidence = f"""## {ev} -- Effect family member (`{va:#010x}`)

`{va:#010x}` is a {member['size']}-byte member of the `Effect` family (`{call_word}`{direct}, {member.get('reads', 0)} argument word(s) read, {member.get('callers', 0)} caller(s)), translated 1:1 from the original bytes and admitted through the differential stand.

### The body

```cpp
{body_block}
```

### The traps

The body shares the Effect stand row; there is no per-body mutation sweep in this batch, so the measured acceptance is the differential gate and the patch-layer probe below. The row carries the recorded call metadata when the body calls directly, so both sides replay the same callee.

### The stand

The member is one row of `kCompareEffectFamily` (`src/recomp/diff/diff_stand.h`, written by `draftwave.py apply`); the shared `CompareEffect` in `src/recomp/diff/diff_stand_2.cpp` compares it and `VerifyCompareEffectFamily()` probes it. Measured on this row: {row_phrase}.

### Evidence

- Listing: `{cycle.listing_path(va).relative_to(cycle.ROOT).as_posix()}` (Kuna listing; {member['size']} B).
- Source: `src/recomp/functions/obj_effect{hexva}.cpp` (`static_assert` size {size} and CRC32 `{crc or 'n/a'}`; `kInfo` records `Abi::{abi}` and `{ev}`).
- Full recompilation check: {numbers['functions']}/{numbers['functions']} in `recomp.py check`.
- Full differential gate: {numbers['cases']} differential cases with {numbers['mismatches']} mismatches; patch layer {numbers['installed']}/{numbers['patchable']} installed.
"""
    (dir_path / "evidence.md").write_text(evidence, encoding="utf-8")
    todo = (f"- [x] {ev}: `{va:#010x}` ({member['size']} B, {call_word}) translated; "
            f"Stand: `EffectMember` row, {row_cases} cases, {row_mismatches} mismatches; "
            f"full stand {numbers['cases']} cases, {numbers['installed']}/{numbers['patchable']} "
            f"probes. Source `src/recomp/functions/obj_effect{hexva}.cpp`.\n")
    (dir_path / "todo.md").write_text(todo, encoding="utf-8")
    return dir_path


def measure():
    out, code = cycle.run_diff()
    parsed = cycle.parse_diff_output(out, code)
    proc = subprocess.run([sys.executable, str(SCRIPTS / "recomp.py"), "check"],
                          cwd=ROOT, capture_output=True, text=True)
    text = proc.stdout or ""
    passed = sum(1 for line in text.splitlines() if line.startswith("PASS "))
    fail_lines = [line for line in text.splitlines() if line.startswith("FAIL ")]
    numbers = {
        "functions": passed,
        "cases": parsed["cases"],
        "mismatches": parsed["mismatches"],
        "installed": parsed["installed"],
        "patchable": parsed["patchable"],
        "groups": parsed["groups"],
        "check_rc": proc.returncode,
        "fail_lines": fail_lines,
        "check_ok": proc.returncode == 0,
        "diff_ok": bool(parsed["passed"]),
        "diff_exit": code,
    }
    print(f"[draftwave] measure: check PASS {passed} / FAIL {len(fail_lines)} (rc "
          f"{proc.returncode}); diff {numbers['cases']} cases, "
          f"{numbers['mismatches']} mismatches, patch layer "
          f"{numbers['installed']}/{numbers['patchable']}")
    if not numbers["diff_ok"] or numbers["mismatches"]:
        print(out[-3000:])
        print(f"[draftwave] diff FAILED (exit {code}, {numbers['mismatches']} mismatches)")
    return numbers


def check_expects_missing_ev(numbers, landed):
    """Before booking, `recomp.py check` fails only because each landed EV is not yet in
    EVIDENCE.md. Accept those failures, reject any other, and return the final PASS count."""
    expected = {(r.get("member") or {}).get("name") or f"RCF_Obj_Effect{r['va']:08x}": r["ev"]
                for r in landed}
    if numbers["check_ok"]:
        return numbers["functions"], []
    unmatched = list(numbers["fail_lines"])
    for name, ev in expected.items():
        line = f"FAIL  {name}: {ev} missing from EVIDENCE.md"
        if line in unmatched:
            unmatched.remove(line)
    if unmatched:
        return None, unmatched
    # `recomp.py check` prints the PASS row and appends the EV failure separately, so the
    # PASS count already includes the landed function; it does not change after booking.
    return numbers["functions"], []


def book(landed, numbers, args):
    if not landed:
        return True
    for rec in sorted(landed, key=lambda r: int(r["ev"].split("-")[1])):
        dir_path = ROOT / "assets/logs/accel" / f"{rec['va']:08x}"
        msg, ok = A.append_evidence(dir_path / "evidence.md", args.dry_run)
        print(f"[draftwave] {msg}")
        if not ok:
            return False
        msg, ok = A.insert_todo(dir_path / "todo.md", args.dry_run)
        print(f"[draftwave] {msg}")
        if not ok:
            return False
    if args.dry_run:
        return True
    synced = A.sync_numbers(write=True)
    if synced is None:
        print("[draftwave] sync could not be read back")
        return False
    if not synced.get("functions"):
        print(f"[draftwave] sync returned no functions count: {synced}")
        return False
    expected = {
        "functions": numbers["functions"],
        "cases": numbers["cases"],
        "mismatches": numbers["mismatches"],
        "installed": numbers["installed"],
        "patchable": numbers["patchable"],
    }
    got = {key: synced.get(key) for key in expected}
    if got != expected:
        print(f"[draftwave] sync numbers disagree with the measured gate: {got} != {expected}")
        return False
    reports, ok = A.apply_figures(synced, False)
    for label, detail, ok_row in reports:
        print(f"[draftwave] README {label}: {detail}{'' if ok_row else ' (FAIL)'}")
    if not ok:
        return False
    msg, ok = A.check_progress()
    print(f"[draftwave] {msg}")
    if not ok:
        return False
    if args.preflight:
        msg, ok = A.check_preflight()
        print(f"[draftwave] {msg}")
        if not ok:
            return False
    return True


def cmd_apply(args):
    if args.from_plan:
        plan = load_json(args.from_plan, None)
        if plan is None:
            print(f"[draftwave] cannot read plan {args.from_plan}")
            return 1
        wanted = [int(row["va"], 16) if isinstance(row["va"], str) else int(row["va"])
                  for row in plan.get("accepted", [])]
    else:
        rows = load_effect_rows() if args.source == "effect" else load_queue(args.queue)
        wanted = [row["va"] for row in select_rows(rows, args, DEFAULT_APPLY_LIMIT)]
    if args.only:
        explicit = parse_vas(args.only)
        if args.from_plan:
            keep = set(explicit)
            wanted = [va for va in wanted if va in keep]
        else:
            wanted = explicit
    state = load_json(STATE_PATH, {"next_ev": 0, "landed": []})
    already = {int(r["va"]) for r in state.get("landed", [])}
    dropped = {int(r["va"]) for r in state.get("dropped", [])}
    wanted = [va for va in wanted if va not in already and va not in dropped]
    if args.limit and len(wanted) > args.limit:
        wanted = wanted[:args.limit]
    if not wanted:
        print("[draftwave] no candidate VAs to apply")
        return 1

    print(f"[draftwave] revalidating {len(wanted)} candidate(s)")
    accepted, failed = [], []
    for va in wanted:
        rec = fresh_scan(va)
        if rec["status"] != "accepted":
            print(f"[draftwave] {va:#010x} refused: {rec['why']}")
            failed.append((va, rec["why"]))
            continue
        accepted.append(rec)
        print(f"[draftwave] accept {va:#010x} {rec['member']['size']} B "
              f"{rec['member']['call']} ({rec['mode']})")
    if not accepted:
        print("[draftwave] nothing accepted")
        return 1

    next_ev = ev_start(args)
    if args.dry_run:
        for rec in accepted:
            print(f"[draftwave] would land {rec['va']:#010x} as EV-{next_ev:04d}")
            next_ev += 1
        return 0

    prefetch = A.prefetch_listings([r["va"] for r in accepted], "draftwave")
    if prefetch != 0:
        print("[draftwave] could not fetch listings; nothing written")
        return 1

    landed = []
    batch_size = max(1, args.batch or DEFAULT_BATCH)
    aborted = False
    for bindex in range(0, len(accepted), batch_size):
        if aborted:
            break
        chunk = accepted[bindex:bindex + batch_size]
        label = f"draftwave-b{bindex // batch_size + 1}"
        placed = []
        meta = {}
        batch_failed = []
        for rec in chunk:
            va = rec["va"]
            member = rec["member"]
            ev = f"EV-{next_ev:04d}"
            proto = A.effect_proto(member["call"], member["name"])
            out_lines = [line.rstrip() for line in rec["lines"] if line.strip()]
            out_lines = A.silence_unused_parameters(proto, out_lines)
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "cycle.py"), "scaffold", f"{va:#010x}",
                 "--name", member["name"], "--ns", NS, "--ev", ev,
                 "--abi", A.EFFECT_ABI[member["call"]], "--proto", proto],
                cwd=ROOT, capture_output=True, text=True)
            if proc.returncode != 0:
                print(f"[draftwave] scaffold {va:#010x} failed:\n{proc.stdout}{proc.stderr}")
                batch_failed.append((va, "scaffold"))
                continue
            state["next_ev"] = next_ev + 1
            save_json(STATE_PATH, state)
            path, decl = A.write_body(va, proto, out_lines)
            if path is None:
                print(f"[draftwave] body {va:#010x} failed: {decl}")
                gen_simple.rollback_scaffold(member["name"], va)
                batch_failed.append((va, "body"))
                continue
            placed_member = dict(member)
            placed_member["proto"] = proto
            placed_member["ns"] = NS
            placed.append(placed_member)
            meta[va] = {**rec, "ev": ev, "body_path": str(path), "lines": out_lines}
            print(f"[draftwave] body {va:#010x}: {Path(path).name} -> {ev}")
            next_ev += 1
        failed.extend(batch_failed)
        if not placed:
            continue
        survivors = A.place_effect_rows(placed, failed, label)
        if survivors is None:
            print(f"[draftwave] batch {label} lost in the stand; rollback done")
            if not cycle.build(verbose=False):
                print(f"[draftwave] rebuild after batch {label} rollback FAILED")
                aborted = True
                continue
            aborted = True
            continue
        for survivor in survivors:
            va = survivor["va"]
            rec = dict(meta[va])
            landed.append(rec)
            state["landed"] = [r for r in state.get("landed", [])
                               if int(r["va"]) != va]
            state["landed"].append({
                "va": va, "ev": rec["ev"], "name": survivor["name"],
                "call": survivor["call"], "size": survivor["size"], "mode": rec["mode"],
            })
            save_json(STATE_PATH, state)
            save_json(LANDED_PATH, {"landed": state["landed"]})
            print(f"[draftwave] placed {va:#010x} {survivor['name']} ({survivor['call']})")
        if len(survivors) != len(placed):
            missing = {p["va"] for p in placed} - {s["va"] for s in survivors}
            print(f"[draftwave] {len(missing)} member(s) rolled back by the stand: "
                  + ", ".join(f"{va:#010x}" for va in sorted(missing)))
            dropped = [r for r in state.get("dropped", [])
                       if int(r["va"]) not in missing]
            dropped.extend({"va": va, "why": "diff-mismatch"} for va in sorted(missing))
            state["dropped"] = dropped
            save_json(STATE_PATH, state)

    if not landed:
        print("[draftwave] no member landed")
        return 1
    if aborted:
        print("[draftwave] apply aborted after a lost batch rollback")

    append_unique(ROOT / "assets/logs/gen_simple_vas.txt", [r["va"] for r in landed])
    print(f"[draftwave] measuring the full stand for {len(landed)} landed member(s)")
    numbers = measure()
    if not numbers["diff_ok"] or numbers["mismatches"]:
        print("[draftwave] stand is not green; dossiers and bookkeeping are not written")
        return 1
    functions, unexpected = check_expects_missing_ev(numbers, landed)
    if functions is None:
        print("[draftwave] recomp.py check failed beyond the unbooked EV(s):")
        for line in unexpected[:20]:
            print("  " + line)
        return 1
    numbers["functions"] = functions
    missing_groups = [r["va"] for r in landed
                      if r["member"]["name"] not in numbers["groups"]
                      and r["member"].get("slug") not in numbers["groups"]]
    if missing_groups:
        print("[draftwave] diff printed no row for: "
              + ", ".join(f"{va:#010x}" for va in missing_groups))
        return 1
    for rec in sorted(landed, key=lambda r: int(r["ev"].split("-")[1])):
        dir_path = write_dossier(rec, numbers)
        print(f"[draftwave] dossier {dir_path.relative_to(ROOT)}")
    save_json(WORK_DIR / "measured.json",
              {k: v for k, v in numbers.items() if k not in ("groups", "fail_lines")})
    if args.no_book:
        print("[draftwave] --no-book: EVIDENCE.md, TODO.md and README were not updated "
              f"({len(landed)} new EV(s) still missing from EVIDENCE.md)")
        return 0 if (not failed and not aborted) else 1
    ok = book(landed, numbers, args)
    if not ok:
        print("[draftwave] bookkeeping FAILED")
        return 1
    print(f"[draftwave] booked {len(landed)} member(s): {numbers['functions']}/"
          f"{numbers['functions']} check, {numbers['cases']} differential cases, "
          f"{numbers['installed']}/{numbers['patchable']} patchable")
    print("[draftwave] next: one `python tools/scripts/cycle.py gate` before any commit")
    return 0 if (not failed and not aborted) else 1


# ---------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------
def cmd_finish(args):
    """Book the survivors already present in `state.json` (no new scaffold)."""
    state = load_json(STATE_PATH, {"next_ev": 5622, "landed": []})
    evidence = (ROOT / "source_code/00_index/EVIDENCE.md").read_text(encoding="utf-8")
    pending = []
    only = set(parse_vas(args.only)) if args.only else set()
    for entry in state.get("landed", []):
        va = int(entry["va"])
        ev = entry["ev"]
        if only and va not in only:
            continue
        if re.search(rf"^## {re.escape(ev)}\b", evidence, re.M):
            continue
        pending.append(entry)
    if not pending:
        print("[draftwave] finish: nothing pending")
        return 0
    records = []
    missing = []
    for entry in pending:
        va = int(entry["va"])
        name = entry["name"]
        stem = name.lower()[len("rcf_"):]
        cpp = A.FUNC_DIR / f"{stem}.cpp"
        if not cpp.exists():
            missing.append(f"{entry['ev']} {va:#010x} {name}: {cpp.name} missing")
            continue
        direct, why_d = A.effect_member(va, allow_calls=True, direct=True)
        if direct is not None:
            member, mode = direct, "direct"
        else:
            calls, why_c = A.effect_member(va, allow_calls=True, direct=False)
            if calls is None:
                missing.append(f"{entry['ev']} {va:#010x} {name}: member re-decode refused "
                               f"({why_d}; {why_c})")
                continue
            member, mode = calls, ("calls" if calls.get("calls") else "nocall")
        if entry.get("mode") and mode != entry["mode"]:
            missing.append(f"{entry['ev']} {va:#010x} {name}: mode changed "
                           f"{entry['mode']} -> {mode}")
            continue
        if member["name"] != name:
            missing.append(f"{entry['ev']} {va:#010x} {name}: member name is {member['name']}")
            continue
        lines, why = gen_simple.draft_text(va, member)
        if not lines or why:
            missing.append(f"{entry['ev']} {va:#010x} {name}: draft refused ({why})")
            continue
        proto = A.effect_proto(member["call"], name)
        lines = A.silence_unused_parameters(
            proto, [line.rstrip() for line in lines if line.strip()])
        rec = {
            "va": va,
            "status": "accepted",
            "mode": mode,
            "why": None,
            "member": member,
            "lines": lines,
            "ev": entry["ev"],
        }
        records.append(rec)
    if missing:
        for line in missing:
            print(f"[draftwave] finish: {line}")
        return 1
    numbers = measure()
    if not numbers["diff_ok"] or numbers["mismatches"]:
        print("[draftwave] finish: stand is not green")
        return 1
    funcs, unexpected = check_expects_missing_ev(numbers, records)
    if funcs is None or unexpected:
        print(f"[draftwave] finish: unexpected check failures: {unexpected[:10]}")
        return 1
    numbers["functions"] = funcs
    save_json(WORK_DIR / "measured.json",
              {k: v for k, v in numbers.items() if k not in ("groups", "fail_lines")})
    bad = [rec for rec in records if rec["member"]["name"] not in numbers["groups"]]
    if bad:
        for rec in bad:
            print(f"[draftwave] finish: {rec['member']['name']} not named by diff")
        return 1
    for rec in records:
        write_dossier(rec, numbers)
    print(f"[draftwave] finish: {len(records)} member(s) measured, dossiers written")
    if not args.dry_run:
        append_unique(ROOT / "assets/logs/gen_simple_vas.txt", [rec["va"] for rec in records])
        if not book(records, numbers, args):
            print("[draftwave] finish: bookkeeping failed")
            return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Batch lander for the ready queue: Effect route, explicit refusals, "
                    "scaffold/body/row/dossier/book.")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--queue", default=str(QUEUE), help="ready queue JSON")
        p.add_argument("--source", choices=("ready", "effect"), default="ready",
                       help="ready queue JSON or the call-free+direct Effect caches")
        p.add_argument("--tier", help="only T1/T2/... (comma separated)")
        p.add_argument("--pattern", help="only ready-queue pattern (comma separated)")
        p.add_argument("--min-size", type=int, default=0)
        p.add_argument("--max-size", type=int, default=0)
        p.add_argument("--only", nargs="+", help="explicit VAs (hex), ignores queue filters")
        p.add_argument("--sort", choices=("size", "callers", "va"), default="size")

    plan = sub.add_parser("plan", help="scan the ready queue and write a plan JSON")
    common(plan)
    plan.add_argument("--limit", type=int, default=0, help="rows to scan (0 = all)")
    plan.add_argument("--workers", type=int, default=None)
    plan.add_argument("--json", default=None, help="plan JSON path")
    plan.add_argument("--no-write", action="store_true")
    plan.set_defaults(func=cmd_plan)

    apply = sub.add_parser("apply", help="land accepted members, write dossiers and book")
    common(apply)
    apply.add_argument("--limit", type=int, default=DEFAULT_APPLY_LIMIT,
                       help="accepted members to land (0 = all)")
    apply.add_argument("--batch", type=int, default=DEFAULT_BATCH)
    apply.add_argument("--from-plan", default=None, help="plan JSON from `plan`")
    apply.add_argument("--ev-first", type=int, default=None, help="first EV number")
    apply.add_argument("--workers", type=int, default=None)
    apply.add_argument("--no-book", action="store_true",
                       help="stop after placement and dossier files")
    apply.add_argument("--dry-run", action="store_true")
    apply.add_argument("--preflight", action="store_true",
                       help="also run the slow preflight check")
    apply.set_defaults(func=cmd_apply)

    finish = sub.add_parser("finish", help="book survivors already present in state.json")
    common(finish)
    finish.add_argument("--dry-run", action="store_true")
    finish.add_argument("--preflight", action="store_true")
    finish.set_defaults(func=cmd_finish)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
