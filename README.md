# BF2MC-Recomp

A native PC port of **Battlefield 2: Modern Combat** (Xbox Original), built on
evidence-based reverse engineering (`Default.xbe` plus the resources in `game/`).

The port boots the unmodified image to the front-end, renders its frames at 60 Hz, plays the
menu music and loads an SP mission (`zone_01a`). 4587 guest functions are recompiled to C++
and proven byte for byte against the original machine code, and every container the image
ships is parsed and read back. Multiplayer, the MAD video codec, the Memory Unit and the
cutscene A/V sync are not done; the percentages below measure contracts (kernel imports,
NV097 methods, shipped shaders, container files), not the completeness of the game.

New here? Pick a row of [Choose a task](#choose-a-task) — each one names the command that
decides the work. The rules every change has to satisfy are in [AGENTS.md](AGENTS.md):
`game/` is immutable, a claim without evidence does not exist, and every change comes with a
control run.

### The image

- Original image: NA, Title ID `0x45410062`, XDK `1.0.5849`, 2005-10.
- Engine: DICE, the **Meme** framework (confirmed by the strings
  `NoMeme_MenuManagerPlugin`, `TreeRenderer`, `ModelRenderer`, `Audio::AudioServicesHandler`).
  Any link to the Refractor line stays a **HYPOTHESIS**: M1 was closed on strings and Meme
  code (EV-0086), no comparison with Refractor was made and no verification plan was drawn.
- Graphics: **D3D8 + D3DX8 + XGRAPHC** (Xbox), XPR textures, NV2A shaders.
- Audio: in SP, **DirectSound** plus EA's own AudioDev/DDLayer library
  (EV-0015); MP also carries **XACTENLT + WMADEC + DOLBY + XVOICE**; banks are `WBND`/`SDBK`.
- Containers (specifications in `source_code/03_formats/`): `BIG4` (.viv), `ARK ` (.ark),
  `XPR0` (.xpr), `XETQ` (.sux/.cat), `SDBK`/`WBND` (.xsb/.xwb), XMV (video), MAD/ASF,
  `SCHl`/`SCCl`/`SCDl`/`SCEl` (.mus), `KS BIG FILE` (.ais), Meme `.med`, `.mxr` (RXIM),
  `.sdt` (BNKl), `.sfn`, `.pus`, `.loc`, `.dtp`, `.lnd`, `.pak`, XISO.
  The engine audio codecs are parsed and exported as WAV: `SCDl` `0x0A` (EV-0116/0117) and
  PT `0x17` = MPEG-1 Layer III (EV-0118/0119).

## Progress

<!-- stagebar:start -->
```text
recompiled guest code  ████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░   21.1 %  4587 / 21709
milestones             █████████████████████████████░░░░░░░░░░░   72.7 %  8 / 11
```

Current stage: **M7 Video and system services** — 4587 of the 21709 mapped guest functions are translated and proven byte for byte, documented by 2853 evidence entries (last `EV-5616`).
<!-- stagebar:end -->

[![stages](docs/badge-stages.svg)](docs/progress.html)
[![contracts](docs/badge-contracts.svg)](docs/progress.html)
[![code reached](docs/badge-code.svg)](docs/progress.html)
[![evidence](docs/badge-evidence.svg)](docs/progress.html)

[![progress map](docs/progress.svg)](docs/progress.html)

Rendered summary: [docs/progress.html](docs/progress.html) · raw numbers:
[docs/progress.json](docs/progress.json) · check:
`python tools/scripts/progress.py --check` · rebuild:
`python tools/scripts/progress.py --check --render`. Every number in the tables below is
recomputed by that check from the committed evidence, so the README never carries a figure
the registry cannot back. The bar above is `python tools/scripts/stagebar.py --write`:
translated functions from the registry, the denominator from the code map
(`functions_sp.csv`), the stage from `docs/progress.json`; `--check` fails on a stale bar,
and every `accel.py book` refreshes it.

### Current results and open work

| Area | Result on Windows | Open question or contribution |
|---|---|---|
| Guest runtime and boot | The unmodified image loads and reaches the front-end: 127/127 kernel imports resolved (114 functions + 13 data imports), TEB/TLS, the guest arena with its physical aliases, the VFS and the NV2A/MCPX/APU apertures. | The HLE audit is open (M10): the runtime is modelled from evidence, not audited against a shipped title run. [kernel_imports.md](source_code/06_recomp/kernel_imports.md) |
| Recompiled guest code | 4587 functions are byte-identical to `Default.xbe` (CRC in a `static_assert`), and the differential stand runs 670 604 cases against the original bytes with 0 mismatches. The patch layer installs 4526/4526 patchable functions; the other 61 bodies are shorter than a `jmp rel32` and stay behind their `kInfo` rows. A live boot installs 18/18 and an SP mission executes five of the six translations. | One target stays deferred until a container fixture exists: `0x00341810` (36 B, 95 call sites). `0x00269120` (127 B, 151) is translated and is exercised by the 95 members of the `push-payload` family (EV-1703). [recomp_pipeline.md](source_code/06_recomp/recomp_pipeline.md) |
| Graphics | D3D8 + D3DX8 + XGRAPHC behind a D3D9 HAL: NV097 state, indexed draw, render-to-texture and pixel shaders, 221/221 NV097 methods classified, 63/63 vertex and 61/61 pixel programs, vblank held at 60 Hz on any monitor. | Zeta is sampled as a texture, the effect chain inputs (backbuffer/zeta) are unfinished, the fixed-function FVF path stays dormant and dependent/bump texture modes are not done. [d3d8.md](source_code/06_recomp/d3d8.md) |
| Audio | WASAPI mixer behind the DirectSound boundary: menu music is in the mix with 0 underruns, 13 014 WAV are exported from the engine banks and 18 902 are verified. | ADPCM end-to-end is open, and MP audio (XACTENLT/WMADEC/DOLBY/XVOICE) is untouched. [dsound.md](source_code/06_recomp/dsound.md) |
| Containers and assets | 21 specifications cover 2 683 files, every one of them parsed and read back (`unpack_formats.py verify`), 170 253 outputs and 6.32 GB, including 2 135 glyphs, 18 868 strings, 46 304 vertices and 55 809 MAD frames. | MAD video is framed but not decoded (OQ-11), the Memory Unit stays a stub without persistence, and `bfmc.ini` read/write plus cutscene A/V sync are open. [03_formats](source_code/03_formats/README.md) |
| Input and UI | The front-end navigates with keyboard, mouse or an Xbox pad and an SP mission loads (`--mission zone_01a`), with the profile and input paths going through detours. | Only the player moves through the menus — there is no auto-navigation — and the A+Start combination on the title screen is unreliable, so confirmations use Space or LMB. [input.md](source_code/06_recomp/input.md) |
| Multiplayer | Groundwork only: the MP XBE's `ARK` and Meme `.med` are parsed. | Networking, XONLINE/XNET and XACT audio are not started (M9). |

### Milestones

| Milestone | Area | State | Evidence |
|---|---|---|---|
| M0 | Binary reconnaissance | done | XBE, sections, libraries, certificate, container formats (EV-0001..EV-0016) |
| M1 | Ghidra, code map, imports | done | 21 709 functions, 67 450 edges; the REA debt is EV-0017 |
| M2 | Loader, memory, kernel HLE, boot | done | XBE/PE coexistence, TEB/TLS, 127 thunks, `MAIN_REACHED` |
| M3 | VFS, MMIO, boot to `startup.sux` | done | 24 file services, NV2A/MCPX/APU, physical aliases, the heap |
| M4 | D3D8 HLE boundary and the frame loop | done | 5 D3D8 hooks, 60 Hz vblank, the window on its own thread |
| M5 | Audio: WASAPI + DirectSound | done | Menu music in the mix, 0 underruns |
| M6 | Input, UI and entering an SP mission | done | The menu and `zone_01a` load (EV-0242) |
| M7 | Video and system services | in progress | XMV/MAD containers and WAV/AVI done; MU, `bfmc.ini`, A/V sync and the MAD codec open |
| M8 | Full rendering | done | NV097 state, render-to-texture, indexed draw, pixel shaders |
| M9 | Multiplayer (MP XBE) | open | `ARK` and `.med` parsed, nothing else started |
| M10 | Audit and stabilisation | open | HLE audit, automated level/save regressions, profiling, soak runs |

### Gates

| Gate | Result | What it proves |
|---|---|---|
| `Release build` | PASS | The C++ compiles with `/W4 /WX` for the release target |
| `recomp_check` | 4587/4587 | Every reconstruction's bytes equal `game/Default.xbe`; the CRC is a `static_assert` |
| `recomp_diff` | PASS | 670 604 differential cases, 0 mismatches; the patch layer installs 4526/4526 and restores the image |
| `recomp_boot` | 18/18 | `regress.py --m6 --recomp`: 0 faults, `unknown=0`, translations confirmed by stub counters |
| `recomp_probe` | PASS | `--recomp-probe-menu`: 12/12 checks through the `EngineInit -> ctor -> Init -> LocaleLoad -> PusChunk` chain |
| `recomp_mission` | 5/6 | `--mission zone_01a`: 0 faults, `unknown=0`, no divergence from the baseline run |
| `hle_coverage` | 127/127 | Kernel imports: 0 unresolved, 0 mismatched |
| `ps_validate` / `vs_assemble` | 43/43, 39/39 | The shipped shader corpus compiles and assembles |
| `ps_corpus` / `vs_corpus` | 61/61, 63/63 | Every shipped program is covered; 2 136 tokens, 207 relative reads |
| `pb_audit` | 0 drift | 135 pushbuffer packets in the reference log |
| `regress` / `health` | PASS | `xbe.py` info/sections/manifest plus a boot smoke run |

### Choose a task

Every row names the command that decides whether the work is correct; nothing below needs the
GUI, and only the live runs need the image in `game/`.

| Area | What you can verify | Command |
|---|---|---|
| Recompiled code | Add a function: fetch the listing, generate the skeleton, translate 1:1, then check the bytes and the stand | `decomp.py fetch <VA>` · `recomp.py new <VA> --name RCF_... --ns ... --ev EV-XXXX` · `recomp.py check` · `recomp.py diff` |
| Stand honesty | Break the translation on purpose and confirm the stand reports it instead of passing | edit the body, `recomp.py diff`, revert |
| Live patch layer | Boot with the translations installed and compare against the baseline | `regress.py --m6 --recomp` (EV-0257) · `regress.py --m6 --recomp --recomp-hits` |
| Execution coverage | Measure how much of the image a run really executes | `coverage_entries.py --out assets/coverage/entries.txt` then `coverage.py assets/coverage/menu.csv` |
| Containers | Reproduce a specification against the shipped files | `unpack_formats.py plan game` · `unpack_formats.py verify` |
| Audio codecs | Check PT against the console PCM windows | `ptl3.py windows assets/iso_archives` |
| Kernel HLE | Re-derive the import table and its dispatchers | `hle_coverage.py` · `python tools/scripts/progress.py --check` |
| Shaders | Rebuild the corpus and the assembler checks | `ps_corpus.py --build` · `vs_corpus.py --build` |
| Documentation | Follow any claim back to its evidence | `source_code/00_index/EVIDENCE.md` — every `EV-XXXX` names its artefact |

## Running the game


Build the runtime (`cmake --build build --config Release`), then start it:

```
build\Release\bf2mc_recomp.exe --run-main --gfx --timeout-ms 0 --log assets\logs\play.log
```

`--timeout-ms 0` means "keep running until the window is closed";
without the flag a 15 s budget applies, which the control runs need. Menu frames run at
60 Hz regardless of the monitor refresh rate: `present()` holds the vblank deadline
(the `D3DDevice_Swap` contract, EV-0078), so the game timers do not speed up on a
120/180 Hz desktop; `--no-vsync` lifts the limit. The window is created and pumped on its
own thread, so dragging and resizing do not freeze the picture (EV-0079).

Controls: keyboard (WASD/arrows, **Enter = Start**, **Space = A**, Backspace = B,
M = Start, Tab = Back, X/C, Q/E, IJKL, F/V, Shift = triggers), mouse (LMB = A,
RMB = B, MMB = X, wheel = D-pad) or an Xbox 360/One pad in port 0. Esc closes the
window. Enter only sends Start: the A+Start combination on the title screen behaves
unreliably (the first press can reload the front-end back into `TitleScreen`), so
confirming in a menu is Space or LMB (EV-0080). There is no auto-navigation: only the
player moves through the menus.

On a clean build CMake downloads the SDL3 3.4.18 sources into `build/_deps` and links them
statically, so the first configuration needs network access.

## Analysis tooling


```bash
python tools/scripts/xbe.py game/Default.xbe info
python tools/scripts/xbe.py game/Default.xbe sections
python tools/scripts/xbe.py game/Default.xbe libs
python tools/scripts/xbe.py game/Default.xbe strings --section .rdata --min-len 8 --limit 50
python tools/scripts/viv.py verify game/*.viv
python tools/scripts/ark.py info game/bf2mc_mp/Data.ark
python tools/scripts/unpack_formats.py plan game          # extraction plan for every container
python tools/scripts/unpack_formats.py verify             # read every output back
python tools/scripts/ptl3.py windows assets/iso_archives  # check PT against the console PCM windows

# recomp: decompilation -> C++ with a byte anchor (source_code/06_recomp/recomp_pipeline.md)
python tools/scripts/cycle.py next                 # untranslated functions, ranked by value
python tools/scripts/cycle.py listing 0x00107530    # the listing as comment lines + the Abi hint
python tools/scripts/cycle.py digest 0x00107530     # what the bytes say: roles, widths, calls, watch
python tools/scripts/cycle.py stand 0x00107530      # the four stand snippets, shaped from the bytes
python tools/scripts/decomp.py fetch 0x00107530    # C + .asm + the bytes of the function
python tools/scripts/cycle.py scaffold 0x00107530 --name RCF_Loc_MapFind --ns loc \
    --ev EV-0246 --abi kThiscall1                  # bytes + header/registry/CMake wiring
python tools/scripts/recomp.py check               # reconstruction bytes == game/Default.xbe
python tools/scripts/recomp.py diff                # original bytes against the C++ (--recomp-diff)
python tools/scripts/cycle.py gate                 # build + check + diff + image/English/progress
python tools/scripts/cycle.py mutate 0x003554E0 --mutation "0x18u=>0x1Cu"   # can the stand fail?
python tools/scripts/cycle.py mutate 0x003554E0 --sweep-only   # every offset, stride, answer
python tools/scripts/cycle.py sync --write         # progress.json gates, then re-render
python tools/scripts/maps.py                      # regenerate the code map (functions/calls CSV)
python tools/scripts/callers.py 0x000dde60          # who calls a VA: call/jmp/absolute references (capstone)
python tools/scripts/triage_leaves.py               # unimplemented leaves, cheap targets
python tools/scripts/regress.py --m6 --recomp      # live acceptance: boot to the menu with patches (EV-0257)
build/Release/bf2mc_recomp.exe --run-main --gfx --no-input --mission zone_01a \
    --timeout-ms 120000 --recomp --recomp-hits --log assets/logs/mission_recomp.log  # EV-0258
cmake --build build --config Release --target bf2mc_funcs
```

Executed code coverage — how much of `Default.xbe` really runs:

```bash
python tools/scripts/coverage_entries.py --out assets/coverage/entries.txt
build/Release/bf2mc_recomp.exe --run-main --gfx --no-input --timeout-ms 20000 \
  --log assets/logs/coverage_menu.log --coverage assets/coverage/menu.csv
python tools/scripts/coverage.py assets/coverage/menu.csv
```

## Repository layout


```
game/              # the original image (read-only, not in git)
assets/            # extracted resources and caches (generated, not in git)
source_code/       # the long-term memory of the project (see source_code/00_index/INDEX.md)
  00_index/        #   index, evidence registry, glossary
  01_binary/       #   XBE: header, sections, libraries, certificate
  02_ghidra/       #   decompilations, call maps, symbols
  03_formats/      #   specifications of every parsed container and audio codec
  04_engine/       #   engine subsystems (raster, audio, fs, input) - still empty
  05_game/         #   game logic - still empty
  06_recomp/       #   ABI, patches, symbol maps, run reports
docs/              # ADRs and port documentation
src/
  main.cpp         #   entry point and CLI (--run-main/--gfx/--no-input/...)
  runtime/         #   guest memory, XBE loader, kernel HLE, TEB, VFS, MMIO, log, hle/
  platform/        #   gfx (D3D9 HAL), audio (wasapi), input (SDL3)
  recomp/          #   exe resources (icon + .rc), the recompiled functions, patch layer, diff stand
tools/
  ghidra/          #   Ghidra scripts (the project itself is not in git)
  scripts/         #   reusable parsers and checks (xbe.py, unpack_formats.py,
                   #   ptl3.py, regress.py, coverage.py; 80 modules)
  scratch/         #   local throwaway scripts, git-ignored and may be empty
build/             # build artefacts (not in git)
```

## Architecture decisions


- [ADR-001 — historical graphics API: Vulkan 1.3](docs/ADR-001-graphics-vulkan.md)
  (the current backend is the D3D9 HAL, see [progress](docs/progress.html))
- [ADR-002 — audio: WASAPI plus our own mixer](docs/ADR-002-audio-wasapi.md)
- [ADR-003 — execution model: 32-bit host, native execution + HLE](docs/ADR-003-execution-model.md)

## Rules

See [AGENTS.md](AGENTS.md): `game/` is immutable; every claim comes with evidence;
`source_code/` is the single source of truth; every change comes with a control run.
