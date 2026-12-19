#pragma once

#include <cstdint>

#include <windows.h>

struct Options {
  const char* xbe = "game/Default.xbe";
  const char* log = "assets/logs/boot_m2.log";
  const char* saves = "saves";
  bool run_main = false;
  bool gfx = false;
  bool vsync = true;
  bool no_input = false;
  bool renderdoc = false;
  uint32_t capture_frame = 0;
  // Interactive default: run until the game window is closed. Control runs that
  // need a bounded budget pass --timeout-ms explicitly.
  DWORD timeout_ms = 0;
  DWORD sample_ms = 0;  // 0 = sampler off
  const char* coverage_csv = nullptr;
  const char* coverage_entries = "assets/coverage/entries.txt";
  const char* coverage_report = nullptr;
  const char* ui_goto[8] = {};
  uint32_t ui_goto_count = 0;
  const char* ui_press[64] = {};
  uint32_t ui_press_count = 0;
  uint32_t ui_press_at = 2500;
  uint32_t ui_press_every = 1500;
  uint32_t ui_press_hold = 150;
  const char* press_hooks[8] = {};
  uint32_t press_hook_count = 0;
  bool ui_probe = false;
  const char* ui_dump_node = nullptr;
  const char* ui_dialog_node = nullptr;
  bool force_autosave = false;
  const char* mission_capture = nullptr;
  const char* mission = nullptr;
  const char* direct_level = nullptr;
  bool skip_briefing = false;
  // EV-0249: install the recompiled functions from rc::kFunctions[] over the
  // in-memory image (jump + ABI stub). Off by default: a wrong translation would
  // silently change behaviour, so it needs an explicit run flag.
  bool recomp = false;
  // EV-0250: run the differential stand (original bytes vs C++) on the mapped
  // image and exit before the guest entry point.
  // Diagnostic-only: give every patch stub an entry counter so a live run can
  // report which translations the guest actually called (EV-0257). Off by default
  // — a normal --recomp run installs the minimal stub.
  bool recomp_hits = false;
  bool recomp_diff = false;
  // EV-0259 diagnostic: counts entries into a virtual method by rewriting its
  // vtable slot, and reports objects carrying the class vtable (proof that the
  // constructor ran). Off by default; the slot is restored on exit.
  bool recomp_probe_menu = false;
  bool fsm_trace = false;
  bool trace_save = false;
  bool save_probe = false;
};

// --ui-press names, mirroring the pad bits in platform/input/input.h.
uint16_t PadButton(const char* name);
Options ParseOptions(int argc, char** argv);
