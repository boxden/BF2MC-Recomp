"""Land clean zero-TODO draftbody bodies as the rc::draftpool family (EV-9835).

Members may call other guest functions directly: `draftbody.py` renders those through the
runtime adapters in `recomp/guest_call.h` or a raw typed alias, and `classify` accepts a body
only when every call it renders is a direct one (one match per recorded call site). Bodies
with indirect calls (`Fn_icall_` / `Fn_slot_`) or tail branches (which would render an extra
call site the drafter does not record) are refused. `--ev EV-XXXX` names the wave a fresh
member belongs to; members already in the tree keep the evidence id in their own file.

Every member is emitted from the bytes alone by tools/scripts/draftbody.py; this
script only wraps the rendered body in the standard registration boilerplate,
adds the registry/CMake rows and regenerates the stand's member table chunks.
"""
import argparse
import json
import re
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "scripts"))
import draftbody as db  # noqa: E402
import accel as A  # noqa: E402

EV = "EV-9835"
CHUNKS = 8

# Direct calls render through the runtime adapters (`rc::guest_thiscallN`) or a local
# `Fn_XXXX` alias cast. A `jmp` to another function entry is a tail call: the drafter
# renders it as a `return` through the same direct adapters but does not list it in
# `d.calls`, so every rendered call site must be a direct constant-target invocation and
# there must be at least one per recorded call.
CALL_SITES = re.compile(r"rc::guest_(?:thiscall|fastcall)\d+\(|reinterpret_cast<Fn_[0-9A-F]{8}>")
DIRECT_CALL = re.compile(
    r"rc::guest_(?:thiscall|fastcall)\d+\(0x[0-9A-Fa-f]{8}u\)"
    r"|reinterpret_cast<Fn_[0-9A-F]{8}>\(static_cast<uintptr_t>\(0x[0-9A-Fa-f]{8}u\)\)")
DIRECT_KINDS = ("cdecl", "stdcall", "thiscall0", "thiscallN", "fastcall0", "fastcall1",
                "fastcallN")


def classify(d):
    text = "\n".join(db.render_file(d))
    if "Fn_slot_" in text or "Fn_icall_" in text:
        return None
    sites = len(CALL_SITES.findall(text))
    if sites != len(DIRECT_CALL.findall(text)) or sites < len(d.calls):
        return None
    for call in d.calls:
        if call.get("target") is None or call.get("kind") not in DIRECT_KINDS:
            return None
    m = d.model or {}
    kind = m.get("kind")
    args = int(m.get("stack_args") or 0)
    words = int(m.get("stack_words") or 0)
    if (d.edx_in or d.incoming_extra or kind in ("fastcall0", "fastcall1", "fastcallN")
            or kind is None):
        return None
    # `stack_words` counts the argument words the body actually reads; a callee
    # popping more words than it reads (`ret 8` over an empty body, a forwarder
    # that only passes some words on) is still a valid stdcall/thiscall contract
    # as long as the adapter pops the same word count the epilogue pops.
    if words > args:
        return None
    if kind == "cdecl":
        if args > 10:
            return None
        return ("kCdecl", "kCdecl%d" % args, args)
    if kind == "stdcall":
        if not 1 <= args <= 10:
            return None
        return ("kStdcall", "kStdcall%d" % args, args)
    if kind == "thiscall0":
        if args != 0:
            return None
        return ("kThiscall0", "kThiscall0", 0)
    if kind == "thiscallN":
        if not 1 <= args <= 10:
            return None
        return ("kThiscall%d" % args, "kThiscall%d" % args, args)
    return None


def emit_member(d, abi, call, nargs, ev=EV):
    va = d.va
    hexva = "%08x" % va
    hexup = "%08X" % va
    name = "RCF_Draftpool_%s" % hexup
    info = "kInfoDraftpool%s" % hexup
    array = "kOrigDraftpool%s" % hexup
    raw = bytes(A.guest_image().read_va(va, d.size))
    assert len(raw) == d.size, (hexva, len(raw), d.size)
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    text = db.render_file(d)
    sig_at = None
    for i, line in enumerate(text):
        if "RCF_Draft_" in line and not line.lstrip().startswith("//"):
            sig_at = i
            break
    assert sig_at is not None, hexva
    listing = [ln for ln in text[:sig_at] if ln.startswith("//   ")]
    abi_line = next((ln for ln in text if ln.startswith("// ABI:")), "// ABI: " + abi)
    size_line = next((ln for ln in text if ln.startswith("// size:")), "// size: %d B" % d.size)
    body = [ln.replace("RCF_Draft_", "RCF_Draftpool_") for ln in text[sig_at:]]
    while body and body[0].strip() == "":
        body.pop(0)
    while body and body[-1].strip() == "":
        body.pop()
    sig = []
    for ln in body:
        sig.append(ln)
        if ln.rstrip().endswith("{"):
            break
    proto_first = sig[0]
    sig_flat = "\n".join(sig)
    if proto_first.rstrip().endswith("{"):
        proto = proto_first.rstrip()[:-1] + ";"
    else:
        proto = sig_flat.rstrip()[:-1].rstrip() + ";"

    # A body can push a word only to satisfy its own caller-clean `add esp` and never read
    # it (or the drafter can omit an extra word the callee ignores); /W4 /WX rejects the
    # unreferenced parameter (C4100) even though the C++ translation is behaviour-neutral.
    params = []
    m = re.search(r"\(([^)]*)\)\s*\{?\s*$", sig_flat)
    if m:
        for part in m.group(1).split(","):
            names = re.findall(r"\b[A-Za-z_]\w*\b", part)
            if names and names[-1] != "void":
                params.append(names[-1])
    if params and "{" in body[sig.__len__() - 1]:
        tail = "\n".join(body[len(sig):])
        absent = [p for p in params if not re.search(r"\b%s\b" % re.escape(p), tail)]
        if absent:
            brace_at = next(i for i, ln in enumerate(body) if ln.rstrip().endswith("{"))
            body[brace_at + 1:brace_at + 1] = ["    (void)%s;" % p for p in absent]

    out = []
    a = out.append
    a("// %s -- recompiled guest function 0x%s (%s)." % (name, hexva, ev))
    a("//")
    a("// %s" % abi_line[3:].strip())
    a("// %s" % size_line[3:].strip())
    a("//")
    a("// Transferred instruction by instruction from the original bytes; the")
    a("// body was drafted by tools/scripts/draftbody.py and registered by")
    a("// tools/scripts/draftpool_gen.py with no TODO left. The stand runs the")
    a("// bytes and this translation on identical per-side fixtures.")
    a("")
    a("#include <bit>")
    a("#include <cstdint>")
    a("")
    a('#include "recomp/functions/draftpool.h"')
    a('#include "recomp/recomp.h"')
    if "rc::guest_" in "\n".join(body):
        a('#include "recomp/guest_call.h"')
    if "rc::crt::" in "\n".join(body):
        a('#include "recomp/functions/crt.h"')
    a("")
    a("namespace rc::draftpool {")
    a("")
    a("inline constexpr uint8_t %s[] = {" % array)
    for i in range(0, len(raw), 12):
        a("    " + ", ".join("0x%02x" % b for b in raw[i:i + 12]) + ",")
    a("};")
    a('static_assert(sizeof(%s) == %d, "original size drifted");' % (array, len(raw)))
    a("static_assert(rc::crc32(%s, sizeof %s) == 0x%08xu," % (array, array, crc))
    a('              "original bytes drifted from game/Default.xbe");')
    a("")
    a("const Function %s{" % info)
    a('    "%s", 0x%08xu, static_cast<uint32_t>(sizeof %s),' % (name, va, array))
    a('    rc::crc32(%s, sizeof %s), "%s", Abi::%s};' % (array, array, ev, abi))
    a("")
    a("// %s -- draftbody zero-TODO transfer of 0x%s." % (ev, hexva))
    a("// %s" % abi_line[3:].strip())
    a("// %s" % size_line[3:].strip())
    a("// RC-MANIFEST: name=%s va=0x%s size=%d ev=%s" % (name, hexva, d.size, ev))
    a("//")
    for ln in listing:
        a(ln)
    a("")
    out.extend(body)
    a("")
    a("}  // namespace rc::draftpool")
    cpp = "\n".join(out) + "\n"
    hdr = ("// 0x%s -- %s, %d stack word(s) (%s)\n%s\nextern const Function %s;\n"
           % (hexva, abi_line[3:].strip(), int(d.model.get("stack_words") or 0), ev,
              proto, info))
    row = {"va": va, "size": d.size, "name": name, "abi": abi, "call": call,
           "args": nargs, "ret_mask": int(d.ret_mask), "symbol": "draftpool_%s" % hexva}
    return cpp, hdr, row


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def update_registry(rows):
    p = ROOT / "src/recomp/functions/registry.cpp"
    t = p.read_text(encoding="utf-8")
    inc = '#include "recomp/functions/draftpool.h"\n'
    if inc not in t:
        anchor = '#include "recomp/functions/leafdrafts.h"\n'
        assert anchor in t
        t = t.replace(anchor, anchor + inc, 1)
    want = {r["info"]: r["name"] for r in rows}
    def prune_entry(m):
        info = m.group(1)
        return m.group(0) if info in want else ""
    t = re.sub(r"    \{&rc::draftpool::(kInfoDraftpool[0-9A-F]+),\n     reinterpret_cast<void\*>\(&rc::draftpool::[0-9A-Za-z_]+\)\},\n",
               prune_entry, t)
    add = []
    for r in rows:
        if "&rc::draftpool::" + r["info"] + "," in t:
            continue
        add.append("    {&rc::draftpool::%s,\n     reinterpret_cast<void*>(&rc::draftpool::%s)},\n"
                   % (r["info"], r["name"]))
    if add:
        anchor = "\n};\n\nconst size_t kHeapDiagnosticCount"
        assert anchor in t
        t = t.replace(anchor, "\n" + "".join(add) + "};\n\nconst size_t kHeapDiagnosticCount", 1)
    write_text(p, t)


def update_cmake(files):
    p = ROOT / "CMakeLists.txt"
    t = p.read_text(encoding="utf-8")
    want = set(files)
    t = "\n".join(ln for ln in t.split("\n")
                   if not re.fullmatch(r"  src/recomp/functions/draftpool_[0-9a-f]{8}\.cpp", ln)
                   or ln.strip() in want)
    add = []
    for f in files:
        row = "  " + f + "\n"
        if row in t:
            continue
        add.append(row)
    if add:
        matches = list(re.finditer(r"^  src/recomp/functions/[^\n]*\.cpp\n", t, re.M))
        assert matches
        at = matches[-1].end()
        t = t[:at] + "".join(add) + t[at:]
    if "BF2MC_DRAFT_TABLE_PARTS" not in t:
        anchor = ('set(BF2MC_EFFECT_TABLE_PARTS\n'
                  '  src/recomp/diff/effect_table.cpp\n'
                  '  src/recomp/diff/effect_table_0.cpp\n'
                  '  src/recomp/diff/effect_table_1.cpp\n'
                  '  src/recomp/diff/effect_table_2.cpp\n'
                  '  src/recomp/diff/effect_table_3.cpp\n'
                  '  src/recomp/diff/effect_table_4.cpp\n'
                  '  src/recomp/diff/effect_table_5.cpp\n'
                  '  src/recomp/diff/effect_table_6.cpp\n'
                  '  src/recomp/diff/effect_table_7.cpp\n'
                  ')\n'
                  'set_source_files_properties(\n'
                  '  ${BF2MC_EFFECT_TABLE_PARTS}\n'
                  '  PROPERTIES COMPILE_OPTIONS "$<$<COMPILE_LANGUAGE:CXX>:/Od;/Ob0>")\n')
        assert anchor in t
        block = ("# EV-9835: the draftpool member table mirrors the Effect chunks; rows live in\n"
                 "# eight /Od /Ob0 chunks assembled once at start-up.\n"
                 "set(BF2MC_DRAFT_TABLE_PARTS\n"
                 "  src/recomp/diff/draft_table.cpp\n"
                 + "".join("  src/recomp/diff/draft_table_%d.cpp\n" % i for i in range(CHUNKS)) +
                 ")\n"
                 "set_source_files_properties(\n"
                 "  ${BF2MC_DRAFT_TABLE_PARTS}\n"
                 '  PROPERTIES COMPILE_OPTIONS "$<$<COMPILE_LANGUAGE:CXX>:/Od;/Ob0>")\n')
        t = t.replace(anchor, anchor + block, 1)
        src_anchor = "  src/recomp/diff/effect_table_7.cpp\n"
        assert src_anchor in t
        src_block = ("  src/recomp/diff/draft_table.cpp\n"
                     + "".join("  src/recomp/diff/draft_table_%d.cpp\n" % i for i in range(CHUNKS)))
        t = t.replace(src_anchor, src_anchor + src_block, 1)
    write_text(p, t)


def write_table(all_rows):
    inc = ('#pragma once\n'
           '#include <cstddef>\n\n'
           'namespace rc::diff {\n'
           'struct DraftMember;\n'
           'inline constexpr int kDraftTableChunkCount = %d;\n' % CHUNKS)
    for i in range(CHUNKS):
        inc += "const DraftMember* DraftFamilyRows_%d(std::size_t* count);\n" % i
    inc += "}  // namespace rc::diff\n"
    write_text(ROOT / "src/recomp/diff/draft_table_chunks.h", inc)
    n = len(all_rows)
    for c in range(CHUNKS):
        lo = c * n // CHUNKS
        hi = (c + 1) * n // CHUNKS
        part = all_rows[lo:hi]
        out = ["#include <cstddef>", "", '#include "recomp/diff/diff_stand.h"',
               '#include "recomp/diff/draft_table_chunks.h"', "", "namespace rc::diff {", ""]
        out.append("const DraftMember* DraftFamilyRows_%d(std::size_t* count) {" % c)
        if part:
            fname = "kCompareDraftFamily_%d" % c
            out.append("  static const DraftMember %s[] = {" % fname)
            for r in part:
                out.append("    {0x%08xu, reinterpret_cast<uintptr_t>(&rc::draftpool::%s),"
                           % (r["va"], r["name"]))
                tail = ", 0x%02Xu" % r["mask"] if r.get("mask") else ""
                out.append('     "%s", "%s", %du, DraftCall::%s, %du, 0x%08Xu, DraftFixture::%s%s},'
                           % (r["name"], r["symbol"], r["size"], r["call"], r["args"],
                              r["ret_mask"], r["fixture"], tail))
            out.append("  };")
            out.append("  *count = sizeof(%s) / sizeof(%s[0]);" % (fname, fname))
            out.append("  return %s;" % fname)
        else:
            out.append("  *count = 0;")
            out.append("  return nullptr;")
        out.append("}")
        out.append("")
        out.append("}  // namespace rc::diff")
        write_text(ROOT / ("src/recomp/diff/draft_table_%d.cpp" % c), "\n".join(out) + "\n")
    asm = ['#include <cstddef>', '#include <vector>', '',
           '#include "recomp/diff/diff_stand.h"', '#include "recomp/diff/draft_table_chunks.h"',
           '', 'namespace rc::diff {', 'namespace {', '',
           'void AppendDraftRows(std::vector<DraftMember>& rows, const DraftMember* begin,',
           '                     std::size_t count) {',
           '  if (begin == nullptr || count == 0) return;',
           '  rows.insert(rows.end(), begin, begin + count);',
           '}', '',
           'const DraftMember* DraftFamilyRows(int chunk, std::size_t* count) {',
           '  switch (chunk) {']
    for i in range(CHUNKS):
        asm.append("    case %d: return DraftFamilyRows_%d(count);" % (i, i))
    asm += ['    default: return nullptr;', '  }', '}', '',
            '}  // namespace', '',
            'const std::vector<DraftMember> kCompareDraftFamily = [] {',
            '  std::vector<DraftMember> rows;',
            '  rows.reserve(%du);' % n,
            '  for (int chunk = 0; chunk < kDraftTableChunkCount; ++chunk) {',
            '    std::size_t count = 0;',
            '    const DraftMember* begin = DraftFamilyRows(chunk, &count);',
            '    AppendDraftRows(rows, begin, count);',
            '  }',
            '  return rows;',
            '}();', '', '}  // namespace rc::diff']
    write_text(ROOT / "src/recomp/diff/draft_table.cpp", "\n".join(asm) + "\n")


def existing_vas():
    d = ROOT / "src/recomp/functions"
    out = []
    for p in sorted(d.glob("draftpool_*.cpp")):
        out.append(int(p.stem.split("_")[-1], 16))
    return out


def existing_evs():
    """VA -> evidence id already recorded in the member's own generated file."""
    out = {}
    d = ROOT / "src/recomp/functions"
    for p in sorted(d.glob("draftpool_*.cpp")):
        m = re.search(r"ev=(EV-\d+)", p.read_text(encoding="utf-8"))
        out[int(p.stem.split("_")[-1], 16)] = m.group(1) if m else EV
    return out


def existing_fixtures():
    """VA -> fixture already assigned in the committed draft table chunks."""
    out = {}
    pat = re.compile(
        r"\{\s*0x([0-9a-fA-F]+)u,.*?DraftFixture::(\w+)(?:,\s*0x([0-9a-fA-F]+)u)?\s*\}", re.S)
    for p in sorted((ROOT / "src/recomp/diff").glob("draft_table_[0-7].cpp")):
        for m in pat.finditer(p.read_text(encoding="utf-8")):
            out[int(m.group(1), 16)] = (m.group(2), int(m.group(3), 16) if m.group(3) else 0)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vas", nargs="*", default=[])
    ap.add_argument("--from-json")
    ap.add_argument("--only-file", help="file with one hex VA per line")
    ap.add_argument("--pointer-from-json",
                    help="JSON list of VAs that need the pointer-safe draftpool fixture")
    ap.add_argument("--small-from-json",
                    help="JSON list of VAs that need the pointer self + small integer args fixture")
    ap.add_argument("--mixed-from-json",
                    help="JSON object {hex VA: scalar arg mask} for the mixed pointer/count fixture")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--ev", default=EV, help="evidence id for freshly landed members")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--prune", action="store_true",
                    help="with --write and --only-file, drop members not listed instead of keeping all existing")
    args = ap.parse_args()
    pointer_vas = set()
    small_vas = set()
    mixed_vas = {}
    if args.mixed_from_json:
        for k, v in json.loads(Path(args.mixed_from_json).read_text()).items():
            mixed_vas[int(k, 16) if isinstance(k, str) else int(k)] = int(v)
    for opt, bucket in ((args.pointer_from_json, pointer_vas),
                        (args.small_from_json, small_vas)):
        if not opt:
            continue
        pdata = json.loads(Path(opt).read_text())
        for row in pdata:
            v = row.get("va") if isinstance(row, dict) else row
            if isinstance(v, str):
                v = int(v, 16)
            bucket.add(int(v))
    vas = [int(x, 16) for x in args.vas]
    if args.from_json:
        data = json.loads(Path(args.from_json).read_text())
        for row in data:
            v = row.get("va") if isinstance(row, dict) else row
            if isinstance(v, str):
                v = int(v, 16)
            vas.append(v)
    if args.only_file:
        want = set()
        for line in Path(args.only_file).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                want.add(int(line, 16))
        vas = [v for v in vas if v in want] if vas else sorted(want)
    if args.limit:
        vas = vas[:args.limit]
    have = existing_vas()
    have_set = set(have)
    old_fix = existing_fixtures()
    old_ev = existing_evs()

    def pick_fixture(va):
        # A measured triage bucket always beats a fixture carried by the table:
        # an earlier un-triaged regeneration of the same wave left kScalar rows
        # there, and keeping those would feed integer args to pointer bodies.
        # EV-9841: 0x000416a0 reads a self field as a count over a small inline
        # array, so a pointer-filled block makes it scan off the block.
        if va == 0x000416a0:
            return ("kSmallBlock", 0)
        if va in mixed_vas:
            return ("kPointerMixed", mixed_vas[va])
        if va in pointer_vas:
            return ("kPointer", 0)
        if va in small_vas:
            return ("kPointerSmall", 0)
        if va in old_fix:
            return old_fix[va]
        return ("kScalar", 0)
    fresh = [v for v in vas if v not in have_set]
    if args.prune:
        pass
    elif args.write:
        vas = have + fresh
    else:
        vas = fresh
    print("selected", len(vas), "existing", len(have))
    rows = []
    skipped = []
    for va in vas:
        try:
            d = db.draft(va)
        except SystemExit as e:
            skipped.append((va, "draft refused: %s" % e))
            continue
        if d.todos:
            skipped.append((va, "TODO %d" % len(d.todos)))
            continue
        cl = classify(d)
        if cl is None:
            m = d.model or {}
            skipped.append((va, "unsupported abi kind=%s edx=%s extra=%s args=%s words=%s" % (
                m.get("kind"), d.edx_in, d.incoming_extra,
                m.get("stack_args"), m.get("stack_words"))))
            continue
        abi, call, nargs = cl
        rows.append((d, abi, call, nargs))
    print("accepted", len(rows), "skipped", len(skipped))
    from collections import Counter
    tally = Counter()
    for va, why in skipped:
        if why.startswith("unsupported abi"):
            key = re.sub(r"args=\d+ words=\d+", "args/words", why)
        elif why.startswith("TODO"):
            key = "TODO"
        else:
            key = why[:60]
        tally[key] += 1
    for key, n in tally.most_common(20):
        print("  tally %5d  %s" % (n, key))
    for va, why in skipped[:30]:
        print("  skip %08x %s" % (va, why))
    if not args.write:
        for d, abi, call, nargs in rows:
            fixture, mask = pick_fixture(d.va)
            print("  row %08x size=%d %s %s args=%d fixture=%s mask=0x%02x" % (
                d.va, d.size, abi, call, nargs, fixture, mask))
        return
    header = ["#pragma once",
              "// rc::draftpool -- zero-TODO draftbody translations (per-member EV).",
              "//",
              "// Generated by tools/scripts/draftpool_gen.py; do not edit by hand.",
              "// Each member is a 1:1 transfer of the guest bytes with its own",
              "// kInfo (real size, crc32, Abi) and its own .cpp in this folder.",
              "",
              "#include <cstdint>",
              "",
              '#include "recomp/recomp.h"',
              "",
              "namespace rc::draftpool {",
              ""]
    table_rows = []
    files = []
    for d, abi, call, nargs in rows:
        cpp, hdr, row = emit_member(d, abi, call, nargs, old_ev.get(d.va, args.ev))
        hexva = "%08x" % d.va
        write_text(ROOT / ("src/recomp/functions/draftpool_%s.cpp" % hexva), cpp)
        header.append(hdr)
        row["info"] = "kInfoDraftpool%08X" % d.va
        fixture, mask = pick_fixture(d.va)
        row["fixture"] = fixture
        row["mask"] = mask
        table_rows.append(row)
        files.append("src/recomp/functions/draftpool_%s.cpp" % hexva)
    header.append("}  // namespace rc::draftpool")
    write_text(ROOT / "src/recomp/functions/draftpool.h", "\n".join(header) + "\n")
    update_registry(table_rows)
    update_cmake(files)
    write_table(table_rows)
    keep = {Path(f).name for f in files}
    for stale in (ROOT / "src/recomp/functions").glob("draftpool_*.cpp"):
        if stale.name not in keep:
            stale.unlink()
            print("removed", stale.name)
    print("wrote header +", len(files), "members + table")


if __name__ == "__main__":
    main()
