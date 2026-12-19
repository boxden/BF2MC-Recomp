#!/usr/bin/env python3
"""Audit unhandled pushbuffer methods recorded in a runtime log.

The runtime logs a `[d3d] pb method <hex> n=<count> inc=<0|1> v=<value>` line
the first time an NV097 method reaches ApplyMethod without a handler.  Most of
those are intentionally inert (features the title never enables) or `api`
(register blocks the HLE replaces at the D3D8 API level).  A method that
xbe_methods.py classifies as handled must never appear here: that is a lost
handler, and the tool exits 1.  `recorded` methods are trace-only in class but
also feed the combiner translation, so they are printed as notices and gate
only with --strict; a log written before their capture existed must not fail
the current tree.

usage: python tools/scripts/pb_audit.py [log ...]   # default: newest in assets/logs
       python tools/scripts/pb_audit.py --all        # history: only the newest gates
       python tools/scripts/pb_audit.py --all --strict
       python tools/scripts/pb_audit.py --json ...

exit: 0 clean, 1 drift found, 2 bad input.
"""
import argparse
import glob
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import xbe_methods  # noqa: E402

LINE = re.compile(
    r"\[d3d\] pb method ([0-9A-F]{1,3}) n=(\d+) inc=(\d) v=([0-9A-F]{8})")


def audit(path):
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        raise SystemExit(f"pb_audit: {path}: {exc}")
    seen = {}
    for line in text.splitlines():
        m = LINE.search(line)
        if not m:
            continue
        method = int(m.group(1), 16)
        key = (method, int(m.group(2)), m.group(3) == "0", int(m.group(4), 16))
        if key in seen:
            continue
        seen[key] = xbe_methods.method_status(method)
    return seen


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("logs", nargs="*", help="runtime log files (default: newest in logs-dir)")
    ap.add_argument("--logs-dir", default="assets/logs", help="directory for --all")
    ap.add_argument("--all", action="store_true", help="audit every *.log in logs-dir")
    ap.add_argument("--strict", action="store_true",
                    help="with --all: gate on every file, not only the newest")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    paths = list(args.logs)
    if args.all:
        paths += sorted(glob.glob(str(pathlib.Path(args.logs_dir) / "*.log")))
    if not paths:
        recent = sorted(glob.glob(str(pathlib.Path(args.logs_dir) / "*.log")),
                        key=lambda p: pathlib.Path(p).stat().st_mtime)
        paths = recent[-1:]
    if not paths:
        ap.print_help()
        return 2
    # Older logs predate current handlers, so they cannot contradict today's
    # table; only the newest file (or --strict) decides the exit code.
    newest = max(paths, key=lambda p: pathlib.Path(p).stat().st_mtime)

    drift = []
    notices = []
    report = {}
    for path in paths:
        methods = audit(path)
        rows = []
        for (method, count, inc, value), status in sorted(methods.items()):
            row = {"method": f"{method:03X}", "count": count, "increment": inc,
                   "value": f"{value:08X}", "status": status or "unknown"}
            rows.append(row)
            # Undefined class = drift: a method appeared that the table does not
            # know. handled appearing here means ApplyMethod lost a handler.
            if status is None or status == "handled":
                if args.strict or path == newest:
                    drift.append({"log": path, **row})
            elif status == "recorded":
                notices.append({"log": path, **row})
        report[path] = rows
    if args.json:
        print(json.dumps({"logs": report, "drift": drift, "notices": notices}, indent=2))
    else:
        for path, rows in report.items():
            print(f"{path}: {len(rows)} distinct unhandled method packet(s)")
            for row in rows:
                print("  %(method)s n=%(count)u inc=%(increment)d v=%(value)s %(status)s" % row)
        if notices:
            print(f"NOTICE: {len(notices)} recorded-class method(s) were unhandled when the log"
                  " was written (trace/combiners; --strict gates them)")
            for row in notices:
                print("  notice %(log)s %(method)s n=%(count)u v=%(value)s" % row)
        if drift:
            print(f"RESULT FAIL: {len(drift)} method(s) contradicted by xbe_methods.py")
            for row in drift:
                print("  drift %(log)s %(method)s n=%(count)u v=%(value)s status=%(status)s" % row)
        else:
            print("RESULT PASS: every unhandled method is inert/api by xbe_methods.py")
    return 0 if not drift else 1


if __name__ == "__main__":
    sys.exit(main())
