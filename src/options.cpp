// Command-line options for bf2mc_recomp (split from main.cpp).
#include "options.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// --ui-press names, mirroring the pad bits in platform/input/input.h.
uint16_t PadButton(const char* name) {
  if (std::strcmp(name, "a") == 0) return 0x1000;
  if (std::strcmp(name, "b") == 0) return 0x2000;
  if (std::strcmp(name, "x") == 0) return 0x4000;
  if (std::strcmp(name, "y") == 0) return 0x8000;
  if (std::strcmp(name, "start") == 0) return 0x0010;
  if (std::strcmp(name, "enter") == 0) return 0x0010;
  if (std::strcmp(name, "back") == 0) return 0x0020;
  if (std::strcmp(name, "up") == 0) return 0x0001;
  if (std::strcmp(name, "down") == 0) return 0x0002;
  if (std::strcmp(name, "left") == 0) return 0x0004;
  if (std::strcmp(name, "right") == 0) return 0x0008;
  return 0;
}

Options ParseOptions(int argc, char** argv) {
  Options options;
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--xbe") == 0 && i + 1 < argc) {
      options.xbe = argv[++i];
    } else if (std::strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
      options.log = argv[++i];
    } else if (std::strcmp(argv[i], "--saves") == 0 && i + 1 < argc) {
      options.saves = argv[++i];
    } else if (std::strcmp(argv[i], "--run-main") == 0) {
      options.run_main = true;
    } else if (std::strcmp(argv[i], "--gfx") == 0) {
      options.gfx = true;
    } else if (std::strcmp(argv[i], "--no-vsync") == 0) {
      options.vsync = false;
    } else if (std::strcmp(argv[i], "--no-input") == 0) {
      options.no_input = true;
    } else if (std::strcmp(argv[i], "--renderdoc") == 0) {
      options.renderdoc = true;
    } else if (std::strcmp(argv[i], "--capture-frame") == 0 && i + 1 < argc) {
      options.capture_frame =
          static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
      options.renderdoc = true;
    } else if (std::strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
      options.timeout_ms = static_cast<DWORD>(std::strtoul(argv[++i], nullptr, 10));
    } else if (std::strcmp(argv[i], "--sample-ms") == 0 && i + 1 < argc) {
      options.sample_ms = static_cast<DWORD>(std::strtoul(argv[++i], nullptr, 10));
      if (options.sample_ms == 0) {
        options.sample_ms = 5;
      }
    } else if (std::strcmp(argv[i], "--ui-goto") == 0 && i + 1 < argc) {
      if (options.ui_goto_count < 8) {
        options.ui_goto[options.ui_goto_count++] = argv[++i];
      }
    } else if (std::strcmp(argv[i], "--ui-press") == 0 && i + 1 < argc) {
      if (options.ui_press_count < 64) {
        options.ui_press[options.ui_press_count++] = argv[++i];
      }
    } else if (std::strcmp(argv[i], "--ui-press-at") == 0 && i + 1 < argc) {
      options.ui_press_at = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    } else if (std::strcmp(argv[i], "--ui-press-every") == 0 && i + 1 < argc) {
      options.ui_press_every = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    } else if (std::strcmp(argv[i], "--ui-press-hold") == 0 && i + 1 < argc) {
      options.ui_press_hold = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    } else if (std::strcmp(argv[i], "--press-hook") == 0 && i + 1 < argc) {
      if (options.press_hook_count < 8) {
        options.press_hooks[options.press_hook_count++] = argv[++i];
      }
    } else if (std::strcmp(argv[i], "--ui-probe") == 0) {
      options.ui_probe = true;
    } else if (std::strcmp(argv[i], "--dump-on-node") == 0 && i + 1 < argc) {
      options.ui_dump_node = argv[++i];
    } else if (std::strcmp(argv[i], "--ui-dialog") == 0 && i + 1 < argc) {
      options.ui_dialog_node = argv[++i];
    } else if (std::strcmp(argv[i], "--force-autosave") == 0) {
      options.force_autosave = true;
    } else if (std::strcmp(argv[i], "--save-probe") == 0) {
      options.save_probe = true;
    } else if (std::strcmp(argv[i], "--trace-save") == 0) {
      options.trace_save = true;
    } else if (std::strcmp(argv[i], "--coverage") == 0 && i + 1 < argc) {
      options.coverage_csv = argv[++i];
    } else if (std::strcmp(argv[i], "--coverage-entries") == 0 && i + 1 < argc) {
      options.coverage_entries = argv[++i];
    } else if (std::strcmp(argv[i], "--coverage-report") == 0 && i + 1 < argc) {
      options.coverage_report = argv[++i];
    } else if (std::strcmp(argv[i], "--mission-capture") == 0 && i + 1 < argc) {
      options.mission_capture = argv[++i];
    } else if (std::strcmp(argv[i], "--mission") == 0 && i + 1 < argc) {
      options.mission = argv[++i];
    } else if (std::strcmp(argv[i], "--direct-level") == 0 && i + 1 < argc) {
      options.direct_level = argv[++i];
    } else if (std::strcmp(argv[i], "--fsm-trace") == 0) {
      options.fsm_trace = true;
    } else if (std::strcmp(argv[i], "--recomp") == 0) {
      options.recomp = true;
    } else if (std::strcmp(argv[i], "--recomp-hits") == 0) {
      options.recomp_hits = true;
    } else if (std::strcmp(argv[i], "--recomp-probe-menu") == 0) {
      options.recomp_probe_menu = true;
    } else if (std::strcmp(argv[i], "--recomp-diff") == 0) {
      options.recomp_diff = true;
    } else if (std::strcmp(argv[i], "--skip-briefing") == 0) {
      options.skip_briefing = true;
    } else if (std::strcmp(argv[i], "--help") == 0) {
      std::printf(
          "usage: bf2mc_recomp [--xbe <path>] [--log <path>] [--saves <dir>]\n"
          "                     [--run-main] [--gfx] [--no-vsync]\n"
          "                     [--timeout-ms <n>] [--sample-ms <n>]\n"
          "                     [--coverage <csv>] [--coverage-entries <file>]\n"
          "                     [--coverage-report <file>]\n"
          "  default: load game/Default.xbe, boot until mainXapiStartup and stop\n"
          "  --run-main: continue past mainXapiStartup (unimplemented imports stop boot)\n"
          "  --gfx: Direct3D 9 window + D3D8 Clear/Swap/Begin/End hooks (M4)\n"
          "  --no-vsync: present without waiting for the display\n"
          "  --no-input: ignore window messages and keyboard/mouse state (clean control runs)\n"
          "  --timeout-ms: stop after n ms of guest runtime; 0 runs until the window is closed\n"
          "  --sample-ms: sample guest thread EIPs every n ms for stall diagnostics\n"
          "  --saves: writable save tree (default saves/), materialized on first guest use\n"
          "  --ui-goto: debug run, switch to a front-end node by its fe_last.txt name\n"
          "  --ui-press: debug run, press a pad button (a,b,x,y,start,back,up,down,left,right)\n"
          "  --dump-on-node: debug run, dump the frames and vertices while a node is shown\n"
          "  --press-hook <button>:<ms>[:<start_ms>[:<hold_ms>]]: re-press a pad button on a\n"
          "      period; a long hold survives slow guest frames\n"
          "  --trace-save: log changes of the profile-save state machine and active task\n"
          "  --save-probe: call the engine's XCreateSaveGame(flags=3) once and log its code\n"
          "  --coverage: trap every function entry listed in --coverage-entries and write the\n"
          "      executed functions with hit counts and first callers to <csv> at exit\n"
          "  --coverage-entries: entry list, one guest VA in hex per line (default\n"
          "      assets/coverage/entries.txt, generated by tools/scripts/coverage_entries.py)\n"
          "  --coverage-report: subset of entries whose first hit logs caller and registers\n"
          "  --mission-capture <dir>: trap the level loader and dump the mission descriptor\n"
          "  --mission <name>: load a campaign mission at startup, skipping the menu.\n"
          "      Drives the authentic FUN_00020EC0 deploy (UnloadLevel->LoadLevel->\n"
          "      LoadMission->Ingame).\n"
          "  --direct-level <name>: experimental. Arms the engine's -skipTo/-mission\n"
          "      launch args (frontend is never entered) and preseed the mission\n"
          "      manager data block that FUN_00020EC0 would write. Verified to reach\n"
          "      Ingame, but the world renderer stays idle: the frontend state is\n"
          "      required for world startup. Use --mission for gameplay.\n"
          "  --recomp: install the recompiled functions (rc::kFunctions[]) over the\n"
          "      in-memory image with a jump + ABI stub (EV-0249)\n"
          "  --recomp-hits: with --recomp, log how many guest calls reached each\n"
          "      translation (adds a 9-byte counter preamble to every stub; EV-0257)\n"
          "  --recomp-probe-menu: diagnostic. Rewrites the MenuManagerPlugin vtable\n"
          "      slot 0x3C9804 to a counting trampoline and reports whether any object\n"
          "      carries vtable 0x3C9800 (EV-0259). Slot restored on exit.\n"
          "  --recomp-diff: compare the original bytes with their C++ translations on\n"
          "      the same inputs and exit before the guest entry point (EV-0250)\n"
          "  --skip-briefing: do not show briefing%%d.sux in LoadMission (works with\n"
          "      the normal --mission deploy; the mission still loads)\n"
          "  --fsm-trace: trap FUN_0001BF10 and log every game-state transition\n"
          "      (caller, this, old -> new), even while no frame is presented\n");
      ExitProcess(0);
    } else {
      std::printf("unknown argument: %s (try --help)\n", argv[i]);
      ExitProcess(1);
    }
  }
  return options;
}
