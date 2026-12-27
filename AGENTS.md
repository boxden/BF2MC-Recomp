# AGENTS.md — the rules of the BF2MC-Recomp project

This file is a contract for every developer or agent working in the repository.
Breaking these rules is a defect, even when the code "works".

## 1. The original stays immutable

- `game/` is the extracted game image (`extract-xiso-gui`). **Read-only.**
- Forbidden: renaming, patching, converting in place, deleting files under `game/`.
- Anything that has to be changed or extracted goes through the parsers in `tools/scripts/`
  and is written to `assets/` (a generated folder that never reaches git).
- `game/` is in `.gitignore`; only metadata and hashes are committed (see `source_code/01_binary/`).

## 2. Evidence-based

- Every claim about the behaviour of the game needs evidence:
  - an address/function in `Default.xbe` (VA) with a Kuna/REA listing, or
  - a format structure confirmed by the bytes of a file (offset + hexdump).
- The reference format is `EV-XXXX` (the registry is `source_code/00_index/EVIDENCE.md`).
- Guessing from symptoms is forbidden. A hypothesis is allowed only with an explicit
  **HYPOTHESIS** marker and a verification plan; a hypothesis never reaches the code.
- Every HLE/recomp function starts with a comment pointing at an `EV-XXXX` entry or at a
  `source_code/` document.

## 3. The project memory is `source_code/`

- `source_code/` is the only long-term external memory. The model context does not hold truth.
- Before working on a subsystem: read the matching file under `source_code/`, and update it
  afterwards.
- Dumps, call maps, decompilations and structures belong there and nowhere else (by
  subfolder, see `INDEX.md`).

## 4. Tools

- Every shell command — for the main agent and for every sub-agent — goes through the fastsh
  server (`QwinkleTee/fastsh`): the `fastsh-run` and `fastsh-run_batch` tools. Not an ad-hoc
  PowerShell call, not a raw exec, and no shell state carried between calls. Two quirks are
  known: `;`-chained commands are refused (run them as separate calls or one `fastsh-run_batch`
  job), and `cwd` takes forward slashes (`D:/Github/BFMC-RECOMP`).
- Bulk tool output — for the main agent and for every sub-agent — goes through the
  context-mode plugin (`mksglu/context-mode`; MCP server `context-mode` in
  `~/.copilot/mcp-config.json` with the Git Bash folder on its `PATH`, hooks in
  `~/.copilot/hooks/context-mode.json`, skills `ctx-doctor`/`ctx-stats`/`ctx-upgrade`).
  `ctx_execute` runs one command in its Git Bash sandbox and `ctx_batch` runs several; each
  returns only what is asked for while the full bytes stay in the project `context.db`, and
  `ctx_search` (`queries: [...]`) answers from that index instead of a dump. Rule: a command
  whose raw output can exceed a few KB — a `decomp.py fetch` listing, a grep across
  `source_code/`, a build, `cycle.py gate`, a directory walk — runs through `ctx_execute`
  and is read back through `ctx_search`; never paste the bytes into the context. fastsh
  stays the runner for everything short and for scripts whose exit code is the answer; when
  both fit, `ctx_batch` replaces `fastsh-run_batch`. `ctx_doctor` reports the install state
  and `ctx_stats` the bytes kept out. A session started before the plugin was added has no
  `ctx_*` tools: use fastsh and say so rather than pretending the rule was followed.
- Kuna (`~/.local/bin/kuna.exe`, raw-image workflow in `tools/scripts/kuna_decomp.py`) + REA MCP is the main reverse-engineering tool.
- Scripts: `tools/scripts/` holds the reusable ones (with `--help`). `tools/scratch/` is a local,
  git-ignored area for one-offs and may be empty; nothing in the repository depends on it.
- `tools/scripts/cycle.py` is the front end for the §7 loop: `next` (which function), `scaffold`
  (bytes + registration), `gate` (build + every acceptance check), `mutate` (proves the stand
  can fail), `sync` (the bookkeeping numbers). The body and the fixture stay manual.
- `gate --record` and `book --record` write `assets/logs/gate-result.json` (the three verdicts,
  guarded by a `sha256-manifest/1` digest of every input), and `gate --from-gate`,
  `book --from-gate` and `sync --from-gate` reuse them. The record is a *memo of a check that
  ran*, never a substitute for one: a missing, corrupt, unknown-format, non-strict-`preflight` or
  drifted record falls back to the live run, and the digest is a deliberate superset of what the
  checks read (`TODO.md` and `docs/` excluded because `book` writes them). `perf-baseline.md` §19
  has the rules and the numbers; the plain forms of all three commands are unchanged.
- `gen_simple.py --ev EV-XXXX --count N|--va VA` lands a batch of simple no-call bodies
  (queue: the common `Effect` stand) 1:1 from machine code via `draftbody.py` (zero TODO
  only), scaffolds them and places their stand rows; `--dry-run` selects without writing.
  The stand, not the generator, is the evidence; `accel.py book` and one gate still close it.
  `BFMC_BUILD_DIR=<dir>` points the build and the exe at another tree: two `cmake --build` runs
  on one tree interleave over shared intermediates and the loser fails on a lock, so a wave and
  its parent could never gate at the same time. A second tree (`cmake -S . -B build-pilot -G
  "Visual Studio 18 2026" -A Win32`, then one full build) costs 88 s and buys full parallelism;
  a tree is disposable, and `build-pilot/` is ignored. Every agent that gates gets its own tree.
- `winhealth.py` monitors Windows resources before/during/after a command (`run --out X.json
  --csv X.csv --after N --strict -- <cmd>`, `sample`, `report FILE`, `--self-test`): RAM,
  commit, pool, CPU, disk, processes/threads/handles and per-project-process private/working
  set/handles. Post-exit growth while no project process is alive is reported as ambient desktop
  activity, not a project failure. `cycle.py build()` is the Resource Budget front end: jobs are
  capped at min(8, available RAM/commit) (`BFMC_BUILD_JOBS` override), `-j` and
  `/p:CL_MPCount` bound MSBuild/CL, MSBuild node reuse is disabled and only `vctip.exe` PIDs
  spawned by that build are reaped; `gate` caps verification tasks with `BFMC_GATE_JOBS`
  (default 6); `recomp.py diff` kills the stand tree on `BFMC_DIFF_TIMEOUT`; `workers.py`
  terminates its pool on any failure. `perf-baseline.md` §24 has the measurements.
  `health.py --hygiene [--reap] [--json]` is the session-leftover audit (stale `git fsmonitor`
  daemons, `vctip.exe`, orphaned/inline Python, >= 100 k-handle processes, `tgrep-shared` cache);
  `--reap` stops only proven-safe classes and re-scans. Run it after a long agent session when
  Windows feels sluggish; the plain mode (runtime process + timer resolution) is unchanged. Long
  scans/probes must be bounded and must not outlive their parent shell.
- `tools/scripts/accel.py` closes the two slow gaps around that loop and never replaces it:
  `brief <VA>` writes the pre-translation dossier (the scaffold command, the ABI precedent
  and its adapter, the namespace inventory, listing, digest, operands, call sites,
  references, stand starters) to `assets/logs/accel/<va>/`; `wire <VA>` inserts a finished
  comparator + probe into whichever file of the stand owns them (a shard, `diff_patch.cpp`,
  `diff_stand.h` for the prototype) at the five places `stand` prints, and
  refuses on any doubt; `preflight` reproduces the recurring `gate` failures statically
  (arrays, probes, registration, ABI, guest call conventions, evidence, figures, English) in a
  second instead of a Release build; `queue --limit N` annotates `next` with blob/translation
  state; `pick`
  ranks the whole untranslated pool by its own bytes instead of `next`'s CSV heuristic
  (it decodes every body, refuses the ones that need an x87, TEB, jump-table or RWX fixture
  today, and tiers the rest from leaf to eight calls); `ready` intersects that queue with
  `draftbody.py` and prints the bodies that are BOTH eligible for the stand and drafted with
  zero TODO — the population a lane should be seeded from, because either list alone is half
  vetoed by the other tool (`--write` puts it in `assets/logs/accel/ready/queue.json`);
  `shape <VA>` decodes one body, names
  the house pattern it belongs to (`get-dword`, `get-byte-signed`, `set-dword`, …) and emits
  the body line, the fixture recipe and three `mutate` rows for it, plus the adapter every
  direct call needs (`guest_thiscall2`, `__stdcall` with n words, `__cdecl`) read from the
  callee's own epilogue and ECX, so the mechanical part of §7.3–§7.6 is written once instead
  of remembered; `coverage` counts the eligible pool by house pattern and by what stands
  between each body and the stand — already translated, drafted with zero TODO, or the
  `draftbody.py` rule it still owes, with the bytes behind each — so a recogniser is chosen by
  the bodies it frees instead of by whoever read the queue, and it refuses to print a table
  whose buckets do not sum to the pool; `--rank` turns those rules into the backlog a lane is
  picked from: each rule carries the bodies one lane-week of it buys smallest-first, the mean
  number of separate drafter decisions its members still need, their median size and the cost
  of the two, so the ranking is bytes per unit of lane work rather than bytes behind one rule;
  `--blockers` prints the exact refusal strings holding the top rules back, with body counts,
  so the briefing does not need the drafter, and both refuse to rank a rule that does not
  reconcile with the table (`--json` writes all of it under `assets/logs/accel/`);
  `family-wave` is the discovery the F1 wave was written by hand: one pilot VA, and the family
  is every decoded untranslated body whose **size** and folded `wave_shape` tuple match it and
  which differs from the pilot only inside the pilot's own immediate/displacement fields
  (`encoding.imm_*`/`disp_*`, read from Capstone's encoding) — a member that differs anywhere
  else refuses the whole bucket by name, never a silent split, because a wrong row is a weaker
  stand. Without `--pilot` it is the census (`--min`, `--min-size`, `--max-size`, `--limit`),
  with one it is the family's member table (each row the per-field value resolved, `->0x…` for a
  call, `@+0x…` for an in-body jump), and `--draft` renders every untranslated member through
  `draftbody` and prints `N clean of M` plus the TODO classes, so a lane sees whether the family
  is one comparator away (the 70 x 26 B thunks: 70 clean) or needs one drafter rule first (the
  68 x 82 B bodies: 68 x `mov ecx, esp`). It writes nothing into `src/recomp/` — the comparator
  goes in through `wire` — and `--json`/`--write` land the table under
  `assets/logs/accel/family-wave/<va>/`. The fold is `wave_fold` and it must be *every* number:
  Capstone prints `shr eax, 0x1f` but `sar edx, 5`, so folding only the `0x` form left the shift
  count and every decimal displacement in the key, and the 17 bodies of the
  `(end - begin) / element size` idiom were four families split by nothing but the shift. Measured
  2026-08 with the full fold: **203** families of >= 4 size+shape groups (3 745 members, 1 287 of
  them untranslated, 18.4 bodies per family), **100** of >= 8 (3 228 members, 865 work, 32.3 per
  family), census 5.2 s (the 0x-only fold reported 177 / 3 479 / 1 563 and 88 / 3 043 / 1 226);
  it drafts in-process on purpose, because the pool
  loses at every family size measured (§23 of `perf-baseline.md`);
  `book --target <VA>` closes the
  bookkeeping: it appends `assets/logs/accel/<va>/evidence.md` to `EVIDENCE.md`, inserts
  `todo.md` above the newest completed entry, runs `cycle.py sync --write` and rewrites the
  README figures from the measured numbers, refusing any figure that does not match once.
- `accel.py wire` writes only what a human hands it: the comparator comes from
  `assets/logs/accel/<va>/comparator.cpp` (or `--comparator`), the probe from `probe.cpp`
  (or `--probe`, or the derived row). `preflight` is a filter, not the gate — `cycle.py gate`
  stays the only acceptance decision. `pick` ranks, it does not decide: a rejected body has
  a reason, not a verdict, and `--allow` never turns a refusal into evidence.
- `pick`'s `sse-move` refusal is per body, not per mnemonic: a body is refused only when it
  reads an XMM lane it never wrote (a `call` clobbers the volatile XMM file, so a lane stored
  before it no longer counts), because a zeroed fixture cannot supply that float. A body that
  writes the lane first is eligible like any other, and `--allow sse-move` cannot release the
  read case: that missing input is not a cost a human may accept.
- `standaudit.py` is the honesty check on the stand itself, not on the translation. A wave
  that lands hundreds of bodies can delete a comparator, a member row or a case by accident,
  and `gate` still prints PASS because what is left agrees. `standaudit.py [--baseline REV]`
  compares the stand — the whole `src/recomp/diff/` directory, not one file — with the baseline
  and refuses every shrink: a removed
  `Compare*` wrapper or `VerifyCompare*Family()`, a lower `++totals.cases` count inside a
  surviving comparator, a member row dropped from a `kCompare*Family[]`, a `[N]` totals array
  that no longer matches its row count, and an added bypass line (`problems--`, `cases--`).
  Growth always passes. Run it before every commit that touches the stand; it is static and
  takes a second, so there is no reason not to.
- `standsplit.py` is the only thing that may move a unit of the stand, and the stand is a
  directory: `diff.cpp` (adapters, `VerifyOriginals`, totals rows, `all[]`/`names[]`, `run()`),
  `diff_stand_0..N.cpp` (comparators, bucketed by `crc32(name) % N`), `diff_patch.cpp`
  (`VerifyPatchLayer` and its whole probe table, atomic — never cut) and the generated
  `diff_stand.h` (shared fixtures, prototypes, the one `template`). Do **not** add a comparator,
  a fixture or a probe by hand into one of those files: a shared fixture belongs in the monolith
  it was extracted from, a comparator body goes in through `accel.py wire`, and `--check` refuses
  a tree that disagrees with itself (unit in the wrong bucket, prototype without definition, a
  name `diff_internal.h` already declares, a fixture emitted before its user, a leftover
  `static`). Objects that comparators mutate and `run()` reads must be `inline`, never `static`:
  a per-TU copy drops cases silently. `--check` is green on the committed tree, `--write` is
  idempotent, `--shards N --write` re-shards (4 is measured best; `--shards 1` collapses back to
  a monolith in `diff.cpp` plus `diff_patch.cpp`), and `perf-baseline.md` §15 has the numbers. A
  batch writer that still routes through `wire_text()`, and `accel.py family --apply`, refuse on
  a split tree on purpose; they need `--shards 1`. The effect-family table is the exception the
  sharding created: sharding moved `kCompareEffectFamily` into `diff_stand.h` and rewrote its
  `static` to `inline`, so `gen_simple.py` died at row placement; `accel.py effect_table_path()`
  now resolves the table's home (`diff.cpp` or `diff_stand.h`) and the anchor is the
  storage-class-free text, for `append_effect_rows`, `_bisect_row`, `verify_effect_rows` and
  `gen_simple.py`'s rollback alike (EV-5335). EV-8228 moved the rows again, out of the 488 KB
  `diff_stand.h` and into eight `/Od /Ob0` chunk TUs `src/recomp/diff/effect_table_0..7.cpp`
  (2 901 rows) assembled once by `effect_table.cpp`; `accel.py effect_table_parts()` returns the
  chunks, a wave appends to the smallest one, and `standaudit.py` merges `kCompareEffectFamily_N`
  back into one family. Each chunk's array is a **function-local** `static const EffectMember[]`
  inside its `EffectFamilyRows_N(std::size_t*)` accessor, never a namespace-scope array: the rows
  hold `reinterpret_cast<uintptr_t>(&rc::obj::RCF_...)`, which is not a constant expression, so a
  namespace-scope array is dynamically initialised in an order the linker chooses and an eager
  assembler can copy zeroed rows (`FIXTURE (null): duplicate argument slot 0`). The Effect
  declarations live in the non-PCH `src/recomp/functions/obj_effects.h`, not `obj.h`; that plus
  the chunk split cut the clean build from 20-23 min to 152.5 s and an incremental wave build to
  ~20-35 s (`source_code/06_recomp/build-cost.md` EV-8228). `draft_hazard.py` is the static
  hazard filter `draftwave.py::scan_one` runs on a draft before it is admitted.
- Any binary/resource parser must be built on a specification confirmed by bytes.
- `velocity.py --window N` reports the measured translation rate from git history (each
  body is one `.cpp` under `src/recomp/functions/`) and projects the remaining work; the
  denominator comes from the same place as the README bar, so the two cannot disagree.
- `poolsurvey.py` answers what is *left*, not what is next: `census` filters the pool by
  skeleton but only prints groups of 40 or more, and most of the remaining work is in groups
  smaller than that. It decodes every untranslated body and reports how the pool splits
  between family-sized groups and the tail, which rule refuses a body (`indirect`, `x87`,
  `teb`), the size and call-count histogram, and — with `--buckets` — the shape class of
  every candidate and the largest single-shape patterns. Its bands must sum to the pool and
  its refusals to the pool minus the undecoded; `--write` puts the table in
  `assets/logs/poolsurvey.md`. It measures, it does not rank a lane: `pick`/`next` decide.
- `tailfold.py` answers the question `poolsurvey.py` raises — whether the tail comes into reach
  once a lane stops insisting on the exact instruction text — and answers it no: of the clean
  bodies that sit in an exact group of 1–3, folding displacements and immediates into their kind
  brings only a few percent into a folded group of 4+, and folding the base register too adds
  almost nothing (measured 2026-08: 10 818 clean, **502** tight, **503** loose — the figures move
  with every wave, so re-read them from a run instead of trusting a number here). The tail is
  heterogeneous per body, so speed there comes from per-body drafting (`draftbody.py`), not from
  more lanes. The measurement is cheap: 5.1 s over the whole pool, 3.4 s with `--workers 8`.
  Re-run it after a large wave before assuming the tail is still unreachable; `--write` puts the
  tables in `assets/logs/tailfold.md`.
- `draftwave.py` is the batch lander on top of `draftbody.py` and the Effect-family stand: `plan`
  re-drafts the ready queue, refuses bodies whose calling convention `draftbody` cannot model
  (including ECX/EDX read after a call before assignment), and writes
  `assets/logs/accel/draftwave/plan.json`; `apply [--from-plan FILE] [--limit N]` scaffolds the
  accepted rows, places them through `accel.place_effect_rows`, rolls back any member the diff
  names, records it under `dropped` in `state.json` so it is not retried blindly, measures the
  full stand and books the survivors (dossiers, `EVIDENCE.md`, `TODO.md`, progress and README
  figures); `finish` books survivors already in the tree. A rollback still exits non-zero because
  the chunk needs a human look, even when the survivors were booked. `lane_drafts.py` is obsolete
  and kept only for the history in `recomp_pipeline.md`.
- `draftbody.py <VA>` writes one body as C++ from the bytes alone: registers and frame slots as
  typed locals, `guest::ref<T>` for every guest access, the call adapter of each callee read from
  that callee's own epilogue (`guest_thiscallN` for an ECX call, a `__cdecl` cast for a stack
  call), arguments in the real push order, the convention from `ret n` plus ECX liveness, and one
  `// TODO:` line per instruction it cannot place. It writes nothing into `src/recomp/`, and a
  draft is not a translation: a lane finishes it against the listing and gates it. On the clean
  pool 7 953 of 10 445 bodies draft with no TODO at all (76.1 %; `--stats` re-measures it, and
  the 156 that stop before their own epilogue are flagged rather than counted); the widening
  `mul`/`imul` and `cwd` forms are modelled, which is where 117 of those bodies came from, and
  `--stats --why` names the rule that blocks the rest, so a rule is written against a measured
  class instead of a hunch (`--batch N` writes the N smallest real ones to `assets/logs/drafts/`
  for a wave). Treat a zero-TODO draft as a starting point that no longer needs the
  listing transcribed, never as evidence.
- `decodecache.py` is the shared decode cache: the instruction list capstone produces for a body,
  keyed by `(VA, sha256(bytes))` plus the capstone version, and nothing downstream of it — no
  shape, no classification, no skeleton, no draft — so it cannot go stale when a rule or a
  generator changes, and a cached decode never substitutes for a fresh analysis. Two tiers:
  `text` (address/size/mnemonic/`op_str`, 28 MB) and `full` (adds operands, `bytes`, `groups`,
  `regs_access()`, 81 MB). It is wired into `poolsurvey.py`, `tailfold.py` and four `accel.py`
  sites, all proven byte-identical; measured whole pool it is 8.07→3.06 s and 12.68→6.32 s and
  19.22→14.89 s (§13 of `source_code/06_recomp/perf-baseline.md`). `verify --tier …` re-decodes
  uncached, forgets the memo and compares every stored field (18 023 bodies, 0 mismatch), so it
  is the honesty check for a cache edit; `scenario --tier …` reproduces the cold/warm/one-body/
  one-version numbers; `purge` empties a tier. **Do not wire a one-pass command:** `draftbody`
  decodes each body once in scattered order and went 19 s *slower* cached, which is why it is
  untouched. `BFMC_DECODE_CACHE=0` decodes everything (the A/B switch), `BFMC_DECODE_MEMO=0`
  drops the in-memory span memo so a run really reads the files. `assets/cache/decode/` is a run
  artefact: never commit it, and purge it after changing a decoder parameter, not before.
- `workers.py` is the process pool the heavy analytic commands divide their per-body work over,
  and it is the only place a second process is created. `workers.run(task, items, workers=N,
  chunk=1, on_error="raise", refuse_exit=False)` takes a named `"module:function"` task (children
  are spawned, so a task cannot be a closure and a capstone object cannot cross the pipe — a
  worker builds its own `disassembler()`), and returns results **in input order**, which is what
  makes every reduce deterministic. The parent is the only writer: workers return values, never
  files. `count == 1` or fewer than two items runs the serial path in-process, so single-process
  operation is never a special case; `--workers N` on a command and `BFMC_WORKERS` are the two
  switches and both are optional. Both paths raise
  `RuntimeError("[workers] <task> failed on <item>") from error`; `on_error="collect"` returns
  `(results, errors)` with `None` holes; `refuse_exit=True` maps a task's `SystemExit` to `None`
  so a drafter refusal cannot kill a worker mid-pool. `workers.py --selftest` proves order, refusal,
  collect and raise at 1–16 workers. Wired into `draftbody --stats/--batch`, `accel coverage`,
  `accel ready` and `tailfold`, each proven byte-identical to serial and worth 3.0–3.2× at 8
  workers (§14 of `source_code/06_recomp/perf-baseline.md`). **Eight is the default, on purpose:**
  16 threads buy only 1.1× for 1.75× the memory, and a command that takes about a second
  (`accel pick`, `accel census`, `poolsurvey --buckets`) is slower pooled than serial — measure
  before wiring a new one. Never pool the acceptance path (`cycle.py gate`, `recomp.py diff`,
  `preflight`, the stand): the pool exists to divide the analysis that *proposes* work, and a
  pooled probe or comparator would be a weaker stand, not a faster one.
- Use `agent-desktop` to see and operate desktop apps. Before the first use, run
`agent-desktop skills get desktop` and `agent-desktop skills get platform`, and follow them.

## 5. Quality and regressions

- Every change is verified with a control run. The minimum required set:
  1. `python tools/scripts/xbe.py game/Default.xbe info` — metadata unchanged;
  2. `python tools/scripts/xbe.py game/Default.xbe sections` — the section map unchanged;
  3. a Release build of the target CMake target with no errors;
  4. for translations/HLE — `recomp.py check` and `recomp.py diff` (see §7), and
     `standaudit.py` to prove the stand did not shrink since the previous commit.
- Only the repository owner runs the game and takes screenshots. An agent does not launch the
  game, does not take screenshots and does not ask for them; its verification is static
  (builds, stands, hashes, listings).
- Working parts must not be broken: image loading, initialisation, the menu.
- Run artefacts are **not** versioned: `assets/` is in `.gitignore`. Raw `--log` dumps and one-off
  analyses go to `assets/logs/` (large ones) or `assets/logs/legacy/` (archived dumps). The
  numbers a document quotes must be reproducible from the tooling, not from an attached log;
  a claim that only a deleted log supports is marked **HYPOTHESIS**.

## 6. Code style

- C++20, CMake, MSVC x86 (Win32). No exceptions on the hot path, no RTTI in recompiled code.
- HLE function names: `XBE_<Library>_<Function>` (e.g. `XBE_D3D8_Device_SetRenderState`).
- Every external address is a `guest_va` (uint32) reached through `guest::ptr<T>(va)`; raw
  pointers into guest memory do not exist in the code.

## 7. The "decompilation -> code" cycle (1:1 translation)

Every translated function is a task of its own, with evidence and a stand. The order is
mandatory.

### 7.1 Steps

1. **Listing.** `python tools/scripts/decomp.py fetch <VA>`, then read `FUN_<VA>.asm.txt`.
   The `.c` decompilation is a helper only: it gets types and field roles wrong, while the
   truth is the instructions and the push order at the call sites.
2. **Skeleton.** `python tools/scripts/recomp.py new <VA> --name RCF_... --ns ... --ev EV-XXXX`.
   Never edit the generated `kOrig...[]` array + `static_assert`.
3. **Body.** Transfer the instructions line by line: the same widths, signedness, order of
   reads/writes and side effects. Do not "improve" anything, do not merge branches, do not add
   guards against the impossible. Behaviour you do not understand is not coded: mark it
   **HYPOTHESIS** and put it in TODO.
4. **ABI from the bytes only.** The epilogue decides the convention: `RET` without a number is
   `kCdecl`/`kThiscall0` (the caller pops); `RET 4` with `ECX` is `kThiscall1`; `RET 8` is
   `kThiscall2` and so on. Argument order comes from the call site: the first stack argument
   lives at `[ebp+8]`; check it against the push sequence, never against the names in the
   decompilation.
5. **Registration.** Declaration and `extern kInfo...` in `src/recomp/functions/<ns>.h`, a row
   in `registry.cpp` and the file in `CMakeLists.txt`. `kInfo` holds the real size, the
   `crc32` of the array and the `Abi`.
6. **Stand.** A `Compare*` group in whichever stand file `standsplit` owns for it (a
   `diff_stand_N.cpp` shard; `accel.py wire` puts it there) plus a probe in `VerifyPatchLayer`.
   The probe count must match the number of patchable functions — the stand
   checks that. Keep the names in `all[]`/`names[]` aligned by index.
7. **Documents.** An `EV-XXXX` section in `source_code/00_index/EVIDENCE.md` (English: what it
   does, the evidence from the listing, the traps), an entry in `TODO.md`, bump
   `progress.json` and run `python tools/scripts/progress.py --render`. Write the two prose
   blocks as `assets/logs/accel/<va>/evidence.md` and `todo.md`, then let
   `python tools/scripts/accel.py book --target <VA>` place them, measure with
   `cycle.py sync --write` and update the README figures; the texts stay manual, only the
   placing and the numbers are mechanical.
8. **Gate.** Release build, `recomp.py diff` PASS, `recomp.py check` all PASS,
   `progress.py --check` 16/16, `xbe.py info` unchanged. One self-contained commit per task;
   no push without a request.

### 7.2 Rules for the differential stand

`src/recomp/diff/` is the only behavioural oracle: the original bytes in the mapped
image and the C++ translation run on identical fixtures, the patch layer is probed
before/after, and then the image is restored and its CRC compared. The stand must never be
weakened just to make it pass.

- **Compare per side only.** Absolute addresses and deltas between fixtures are not
  comparable: compute expectations from the headers of each side's own block.
- **Each side gets its own allocator.** Blocks the original frees are allocated through the
  guest entry `0x000FD460`; blocks for the translation through `RCF_Crt_Malloc`. Mixing
  implementations on one heap breaks free coalescing.
- **Probes are pointer-independent and state-neutral.** Put tags and structure into the
  result, never addresses; free everything with the same allocator that allocated it. Never
  free nodes that the function under test has already freed. A block a probe builds **per call**
  may not fold an address: the before-pass and the after-pass allocate separately, so such a tag
  is a coin flip (that exact defect made `patch layer self-check` fail 3 runs in 12 on
  `RCF_Table_WordAt8`; `tool_hardening.md` §8.6). `VerifyPatchLayer` now runs every probe twice
  and fails by name — `probe … not deterministic … the fixture folds an address` — when the two
  tags disagree.
- **Observability.** Catch frees through the `[0x0042ED98]` slot with `DestructorFree` +
  `g_free_log`; dynamic vtable calls through an RWX page with logger stubs; the guest heap
  needs `EnsureGuestHeap()` and `GuestTebScope`.
- **Null slots stay null.** A fixture must not leave `0xA5` in pointers the original frees or
  reads.
- **The stand must be honest.** Forbidden: comparing the translation with itself, hiding
  cases, accepting a mismatch, lowering `patchable_count`. If a stack/heap defect reproduces,
  record it in TODO and keep the exception explicit (`kHeapDiagnosticFunctions` is the model)
  instead of masking it.

### 7.3 Two lanes at once

Parallel work is the only way the tail gets shorter, and it has exactly one hazard: the four
files every body touches — `registry.cpp`, `CMakeLists.txt`, the stand's files
(`diff_stand.h`, `diff_patch.cpp`, one `diff_stand_N.cpp` shard), `diff_internal.h` —
are append-only and have no merge step. Two agents appending to one of them means the slower
one's rows vanish with no error, and a stand that silently lost a comparator is worse than one
that never existed. Polling those files (§7.3.2) reduces the risk; it does not remove it.
Sharding spread the stand over six files without removing this: `diff_stand.h` holds the
prototypes, so two bodies in different shards still append to one header.

#### 7.3.1 A worktree per wave is the answer, not a workaround

`git worktree add ../BFMC-RECOMP-<wave> -b <wave> <base>` gives a wave its own checkout, its own
`build/`, its own `assets/`, and therefore no append-only file to share. Measured cost: a full
Release build of a fresh tree is about 88 s, so the isolation is nearly free and a wave that
lands 70 bodies pays it once.

Two things must be done by hand, because git does not know them:

- **`game/` is not in the checkout** (it is git-ignored, and it is the read-only image). Point it
  at the parent's copy: `cmd /c mklink /J game ..\BFMC-RECOMP\game`. The junction is read-only in
  practice — the wave runs the parsers, never the image.
- **`assets/` starts empty** and that is correct: run artefacts are not versioned (§5).

The parent then merges the branch and re-gates in its own tree — the wave's gate proves the stand
runs, the merge gate proves it runs against everything else. A wave that instead works in the main
tree is the exception and follows 7.3.2.

#### 7.3.2 If the wave must run in the main tree

- **One build tree per gate.** `BFMC_BUILD_DIR=<dir>` (see §4) so two `cmake --build` runs never
  share intermediates.
- **New files first, shared files last.** Write your own `.cpp`, your own declarations, your own
  fixture in your own header if you can; append to the four shared files in one burst immediately
  before you gate, never early and never continuously.
- **Read the shared files before writing them.** If `git status` shows one of them modified by
  somebody else, wait until it is clean for two consecutive checks about a minute apart. Then
  write, then gate, then look again: your rows and theirs must both still be there.
- **Report what you added by name,** so the parent can put a lost row back without re-deriving
  it from the build log.

### 7.4 Committing your own lane

A wave that has to hand every gate back to the parent serialises three lanes into one; a lane
agent therefore commits its own work, under four rules.

- **Only after `cycle.py gate` passes in its own tree** — build, `recomp.py diff`, `recomp.py
  check`, `progress.py --check`, `xbe.py info`. A lane that cannot gate does not commit, it
  reports.
- **`git add` by explicit path, never `-A`, never `.`** — another agent's half-written files are
  in the tree and must not enter this commit. One commit per lane, message naming the family and
  its member count.
- **Re-read `git status` and `git log -1 --stat` after committing.** If the commit contains a file
  you did not write, say so in your report: it means the path list was wrong.
- **Never `push`, never `reset`, never `stash`, never rewrite history,** and never touch a file
  outside your lane. If `git status` grows a file you need but did not write, that is a collision:
  stop and report instead of committing it.

## 8. SpannerCG — navigation, never evidence

SpannerCG is a local code graph (`@google-cloud/spannercg` 0.1.19, SQLite
`.spannercg/spannercg.db`, indexes all 8,511 tracked source files of this repository) exposed
directly to the agent as the MCP tool `spannercg-spannercg_explore`. It answers "where is this
symbol, who calls it, what does it call, what breaks if it changes" in seconds; it does not
execute the original and cannot prove a translation correct.

### 8.1 Before changing or reviewing a function

- **Investigate the function through SpannerCG first.** Call `spannercg-spannercg_explore` with
  the symbol name and a file hint (for example `VerifyPatchLayer diff_patch.cpp`). Very long
  identifiers are matched fuzzily without the hint, and the "Blast radius" section can contain
  fuzzy neighbours — verify each hit against its file and line.
- **Check callers and callees.** For an exact list use the CLI or SQLite rather than the fuzzy
  MCP response: `node <pkg>/dist/bin/codegraph.js callers <symbol>` (add `-p <repo>` from another
  directory), `callees`, `impact`, `affected`, or read `edges` joined to `nodes` in
  `.spannercg/spannercg.db` (`edges.source`/`edges.target` hold node ids as text). Inspect
  `edges.metadata` (`resolvedBy`, `confidence`, `refName`) and **verify the call on the recorded
  source line before trusting it**: confidence < 0.9, `fuzzy` and `instance-method` can be wrong.
  Measured false edges in `VerifyPatchLayer`: a local `measure` lambda resolved to `audio::Measure`
  (`fuzzy` 0.5), the local function pointer `call` resolved to Python `call` in
  `tools/scripts/draftbody.py` (`exact-match` 0.5), the local function pointer `init` resolved to
  `gfxd3d9::init` (`exact-match` 0.4), and `wavee_stand::Run` resolved to `xps::Translator::Run`
  (`instance-method` 0.7); the real `wavee_stand::Run` in `diff_internal.h` has no graph node, so
  absence of an edge or node can be a parser gap. Note both call directions when a signature or
  calling convention changes.
- **Use blast radius as a preliminary impact estimate.** `impact`/`affected` gives the transitive
  set (for example `RCF_Crt_Free` reaches 736 symbols, including `VerifyPatchLayer`); use it to
  plan the stand probes and the gate scope, not as proof that every listed file is affected.
- **Read the related sources** the graph returns, and record the relevant file:line for the
  change. Source bodies above 2 MiB are not stored remotely, so for `diff_patch.cpp` and
  `diff_stand_0..3.cpp` read the files on disk.

### 8.2 What the graph does not resolve

C++ is parsed with tree-sitter (no compiler-verified SCIP; only `tools/scripts/**/*.py` has a
SCIP index). Calls made through `guest_thiscallN(0xVA)`, raw guest virtual addresses, function
pointers (`&func`), vtable slots, callbacks and untranslated `FUN_*` names are **not** edges in
SpannerCG (~85,600 unresolved references). For every such indirect or virtual call, and whenever
correctness of the call graph matters, cross-check with Kuna, the Ghidra CSV exports
(`source_code/02_ghidra/ghidra_raw/calls_sp.csv`, `functions_sp.csv`) and
`python tools/scripts/callers.py <VA>`. Absence of an edge in SpannerCG proves nothing.

### 8.3 SpannerCG is not evidence of correctness

- SpannerCG output is **never** evidence that a recompiled function matches the original.
  `EV-XXXX` entries in `source_code/00_index/EVIDENCE.md`, the listing/bytes, the differential
  stand, `recomp.py diff`, `recomp.py check`, `cycle.py gate`, `standaudit.py` and
  `progress.py --check` remain mandatory and are not weakened, replaced or skipped by a graph
  answer. A graph edge only tells an agent where to look.
- Never edit, split or reformat files of this repository to please SpannerCG. `.spannercg/` is a
  local run artefact and stays out of git; `spannercg.json` excludes binary/generated trees
  (`source_code/02_ghidra/**`, `source_code/07_kuna/**`, `game/`, `assets/` and others).

### 8.4 Safe incremental index updates

- **After a batch of source edits, before relying on the graph, run the wrapper:**
  `python tools/scripts/spannercg_sync.py`. It runs `codegraph.js sync` incrementally (seconds,
  only changed files) and then the completeness audit. Use `--status-only` for a read-only check
  and `--json <file>` to keep the report.
- **Do not run a full re-index after ordinary edits.** `spannercg_sync.py` never calls `index`,
  `drop-repo` or `--no-scip-guard`. Full re-index (`drop-repo bfmc-recomp --yes`, then
  `index --scip .spannercg\scip\scip-python.scip --store-source`, ~2 min) is a manual operation
  only after a project-excludes/package update, a changed extraction version or database damage.
- **Python edits need SCIP regeneration:** if `tools/scripts/**/*.py` changed, run
  `python tools/scripts/spannercg_sync.py --regen-scip` (about 40 s) so the Python SCIP index is
  fresh before syncing. Without the flag the wrapper prints `SCIP: STALE` and lists the newer
  files but still syncs C++ — this warning is not a failure by itself, so do not describe the
  Python SCIP edges as current until the index has been regenerated.
- **A run update overwrites the three npm patches** (large-file limit, skipped-file reporting,
  sync accounting — see `assets/logs/spannercg/README.md` and its `.patch` files); after
  `npm update -g` verify them and restore the patched files if needed before syncing.
- **Never sync through an active lock.** If `.spannercg/spannercg.lock` belongs to a running
  sync/daemon the wrapper refuses with exit code 2 and `INDEX NOT UPDATED`; wait and retry. `sync`
  alone would silently return an all-zero "unchanged" result in that state, which is why the
  wrapper is the only entry point. A failed push to the optional Docker Spanner Omni instance is
  a non-fatal warning — the local SQLite index is authoritative.

### 8.5 Completeness audit — report an incomplete index explicitly

The wrapper ends by running `python tools/scripts/audit_index.py` (also usable with `--json`).
Exit code 0 = complete; 1 = `INDEX INCOMPLETE`; 2 = audit/operational failure. The audit checks
`index_state`, version/extraction match, accounting (`index_files_discovered`/`accounted` versus
`files`), per-file errors and warnings, `size_exceeded`, `files.node_count = 0`, orphan nodes,
SCIP presence and SHA-256 freshness of every file on disk.

- If the wrapper exits non-zero, prints `INDEX INCOMPLETE` / `INDEX NOT UPDATED`, or the audit
  lists zero-node files, `size_exceeded`, errors, stale files or an active lock, **tell the user
  explicitly that the SpannerCG index is incomplete or not current**, name the affected files and
  do not use graph results for them as if complete. Fix the cause (retry sync after the lock, run
  `--regen-scip`, check the npm patches, or full re-index) before relying on the graph.
- `audit_index.py` is the integrity gate of the index itself; it says nothing about the
  correctness of the reconstruction.

