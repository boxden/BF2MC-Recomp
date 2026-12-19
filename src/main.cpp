#include <windows.h>
#include <intrin.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "platform/audio/audio.h"
#include "platform/gfx/gfx.h"
#include "platform/gfx/gfxbe.h"
#include "platform/input/input.h"
#include "recomp/diff/diff.h"
#include "recomp/patch.h"
#include "recomp/probe.h"
#include "runtime/coverage.h"
#include "runtime/guest_memory.h"
#include "runtime/hle/d3d8.h"
#include "runtime/hle/dsound.h"
#include "runtime/hle/xinput.h"
#include "runtime/kernel_hle.h"
#include "runtime/log.h"
#include "runtime/mission.h"
#include "runtime/mission_capture.h"
#include "runtime/mmio.h"
#include "runtime/port_io.h"
#include "runtime/teb.h"
#include "runtime/save_trace.h"
#include "runtime/ui_dispatch.h"
#include "runtime/vfs.h"
#include "runtime/viv_index.h"
#include "runtime/xbe_loader.h"

#include "fault.h"
#include "options.h"
#include "stats_log.h"

// Pre-CRT entry. The host EXE is linked at the guest base with an ASM pad that
// reserves 0x10000..0x4B8000 (src/runtime/guestpad.asm, EV-0019), so the loader
// has already mapped a conflict-free range for the guest image before ntdll maps
// NLS code pages, the heap or the initial stack. This entry only makes the pad
// writable for the XBE image copy (the loader maps it PAGE_EXECUTE_READ) and
// records layout diagnostics.
extern "C" int __cdecl mainCRTStartup(void);

constexpr uint32_t kGuestBase = 0x00010000u;
// guestpad.asm spans RVA 0x1000..0x4A8000; host code starts at the pad end.
constexpr uint32_t kPadEndVa = 0x004B8000u;

struct PreCrtInfo {
  uint32_t base_state;
  uint32_t base_type;
  uint32_t base_protect;
  uint32_t base_region_size;
  uint32_t module_base;
  uint32_t image_size;
  uint32_t entry_va;
  uint32_t old_protect;
  uint32_t protect_error;
  uint8_t protect_ok;
  uint8_t write_ok;
  uint8_t pad[2];
};

PreCrtInfo g_pre_crt{};

extern "C" int __cdecl pre_main(void) {
  const auto* pe = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(kGuestBase));
  const uint32_t lfanew = *reinterpret_cast<const uint32_t*>(pe + 0x3C);
  if (lfanew >= 0x40 && lfanew < 0x400) {
    const auto* nt = pe + lfanew;
    g_pre_crt.module_base = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(
        GetModuleHandleW(nullptr)));
    g_pre_crt.image_size = *reinterpret_cast<const uint32_t*>(nt + 0x50);
    g_pre_crt.entry_va = g_pre_crt.module_base + *reinterpret_cast<const uint32_t*>(nt + 0x28);
  }
  MEMORY_BASIC_INFORMATION mi{};
  if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(kGuestBase)), &mi,
                   sizeof(mi)) == sizeof(mi)) {
    g_pre_crt.base_state = mi.State;
    g_pre_crt.base_type = mi.Type;
    g_pre_crt.base_protect = mi.Protect;
    g_pre_crt.base_region_size = static_cast<uint32_t>(mi.RegionSize);
  }
  DWORD old = 0;
  if (VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(kGuestBase)),
                     kPadEndVa - kGuestBase, PAGE_EXECUTE_READWRITE, &old)) {
    g_pre_crt.protect_ok = 1;
    g_pre_crt.old_protect = old;
    auto* probe = reinterpret_cast<volatile uint8_t*>(static_cast<uintptr_t>(0x11000));
    const uint8_t saved = *probe;
    *probe = 0x5A;
    g_pre_crt.write_ok = *probe == 0x5A ? 1 : 0;
    *probe = saved;
  } else {
    g_pre_crt.protect_error = GetLastError();
  }
  return mainCRTStartup();
}
int main(int argc, char** argv) {
  if (argc > 1 && std::strcmp(argv[1], "--probe") == 0) {
    rt::log_init("");
    rt::log_line("[probe] teb=%08X stack=%08X exe=%p", __readfsdword(0x18),
                 __readfsdword(0x04), GetModuleHandleW(nullptr));
    rt::log_line("[probe] pre-crt: module=%08X image=%X entry=%08X", g_pre_crt.module_base,
                 g_pre_crt.image_size, g_pre_crt.entry_va);
    rt::log_line("[probe] pre-crt: 0x10000 state=%lX type=%lX protect=%lX size=%X "
                 "protect_ok=%u old=%lX err=%lu write_ok=%u",
                 g_pre_crt.base_state, g_pre_crt.base_type, g_pre_crt.base_protect,
                 g_pre_crt.base_region_size, g_pre_crt.protect_ok, g_pre_crt.old_protect,
                 g_pre_crt.protect_error, g_pre_crt.write_ok);
    guest::dump_regions(0, 0x500000);
    rt::log_shutdown();
    return 0;
  }
  const Options options = ParseOptions(argc, argv);
  rt::log_init(options.log);
  rt::log_line("[boot] bf2mc_recomp M6 runtime");
  rt::log_line("[boot] xbe=%s log=%s run_main=%u gfx=%u vsync=%u timeout=%lu ms", options.xbe,
               options.log, options.run_main ? 1u : 0u, options.gfx ? 1u : 0u,
               options.vsync ? 1u : 0u, options.timeout_ms);
  input::set_host_input_enabled(!options.no_input);

  // EV-0122: native front-end dispatch instead of window-message key emulation.
  // The queued node switches run on the guest thread from the XInputGetState hook.
  if (options.ui_goto_count != 0 || options.ui_probe || options.ui_dump_node != nullptr ||
      options.ui_dialog_node != nullptr) {
    ui::set_enabled(true);
    for (uint32_t i = 0; i < options.ui_goto_count; ++i) {
      ui::request_goto(options.ui_goto[i]);
    }
  }
  if (options.ui_dialog_node != nullptr) {
    ui::request_dialog(options.ui_dialog_node);
  }
  if (options.force_autosave) {
    ui::set_force_autosave(true);
    ui::set_enabled(true);
  }
  if (options.ui_dump_node != nullptr) {
    ui::set_dump_node(ui::node_hash(options.ui_dump_node));
    rt::log_line("[ui] dump frames on node %s id=%08X", options.ui_dump_node,
                 ui::node_hash(options.ui_dump_node));
  }
  save_trace::enable(options.trace_save);
  save_trace::enable_probe(options.save_probe);
  // Debug acceptance runs walk the front-end through the pad the guest already
  // polls: one press per --ui-press, --ui-press-every ms apart from --ui-press-at.
  for (uint32_t i = 0; i < options.ui_press_count; ++i) {
    const uint16_t bit = PadButton(options.ui_press[i]);
    if (bit == 0) {
      rt::log_line("[input] unknown --ui-press \"%s\"", options.ui_press[i]);
      continue;
    }
    input::schedule_pad_press(bit, options.ui_press_at + options.ui_press_every * i,
                              options.ui_press_hold);
  }
  for (uint32_t i = 0; i < options.press_hook_count; ++i) {
    const char* spec = options.press_hooks[i];
    const char* colon = std::strchr(spec, ':');
    char name[16] = {};
    const size_t name_len =
        colon != nullptr ? static_cast<size_t>(colon - spec) : std::strlen(spec);
    std::strncpy(name, spec, name_len < sizeof(name) ? name_len : sizeof(name) - 1);
    const uint16_t bit = PadButton(name);
    const uint32_t period =
        colon != nullptr ? static_cast<uint32_t>(std::strtoul(colon + 1, nullptr, 10)) : 0;
    uint32_t start = 5000;
    uint32_t hold = options.ui_press_hold;
    if (colon != nullptr) {
      const char* start_text = std::strchr(colon + 1, ':');
      if (start_text != nullptr) {
        start = static_cast<uint32_t>(std::strtoul(start_text + 1, nullptr, 10));
        const char* hold_text = std::strchr(start_text + 1, ':');
        if (hold_text != nullptr) {
          hold = static_cast<uint32_t>(std::strtoul(hold_text + 1, nullptr, 10));
        }
      }
    }
    if (bit == 0 || period == 0) {
      rt::log_line("[input] bad --press-hook \"%s\" "
                   "(expected <button>:<period_ms>[:<start_ms>[:<hold_ms>]])",
                   spec);
      continue;
    }
    input::add_press_hook(bit, period, hold, start);
  }

  // Device paths (\Device\CdRom0, D:, \Device\Harddisk0\Partition1) map onto the
  // directory that holds the unpacked XBE (game/), which is strictly read-only.
  {
    const std::string xbe_path = options.xbe;
    const size_t slash = xbe_path.find_last_of("\\/");
    std::string game_root = slash == std::string::npos ? std::string(".") : xbe_path.substr(0, slash);
    if (game_root.empty()) {
      game_root = ".";
    }
    vfs::set_game_root(game_root);
    vfs::set_save_root(options.saves);
    rt::log_line("[vfs] game root \"%s\", save root \"%s\" (created on first use)",
                 vfs::game_root().c_str(), vfs::save_root().c_str());
    // The disc's assets live inside BIG4 `.viv` archives; index their tables of
    // contents so file opens that miss on disk resolve to archive members.
    {
      std::string viv_error;
      const std::size_t viv_members = viv::build(game_root, viv_error);
      if (viv_members == 0) {
        rt::log_line("[viv] %s", viv_error.c_str());
      } else {
        rt::log_line("[viv] %zu archive member(s) available", viv_members);
      }
    }
  }

  xbe::Image image;
  std::string error;
  if (!xbe::read(options.xbe, image, error)) {
    rt::log_line("[boot] XBE read failed: %s", error.c_str());
    rt::log_shutdown();
    return 1;
  }
  rt::log_line("[xbe] build=%s base=%08X image=%X entry=%08X sections=%zu",
               image.build_type.c_str(), image.base, image.size_image, image.entry,
               image.sections.size());
  rt::log_line("[xbe] tls_dir=%08X start=%08X end=%08X index=%08X callbacks=%08X "
               "zerofill=%X slot=%X",
               image.tls_va, image.tls.start_raw, image.tls.end_raw,
               image.tls.address_of_index, image.tls.address_of_callbacks,
               image.tls.size_of_zero_fill, xbe::tls_slot_size(image));

  if (!guest::map_arena()) {
    rt::log_line("[boot] guest arena mapping failed");
    rt::log_shutdown();
    return 1;
  }
  // xbe::map() maps the guest image at its fixed base before copying the sections.
  if (!xbe::map(image, error)) {
    rt::log_line("[boot] image copy failed: %s", error.c_str());
    rt::log_shutdown();
    return 1;
  }
  // EV-0250: differential stand. The image is mapped at its real base here (the
  // host pad owns 0x10000), so the original functions can be called in place and
  // compared with their C++ translations. Nothing has executed yet, and the
  // process exits before the guest entry point.
  if (options.recomp_diff) {
    // EV-0266: the stand's freeing case runs the destructor over blocks from the guest
    // CRT allocator, which needs the kernel thunks bound the way a normal boot binds
    // them (the heap manager calls the imported critical-section and VirtualAlloc
    // entries through those slots). Initialising here reuses the boot path unchanged;
    // no other guest code runs, and the diff stand exits before the entry point.
    if (!hle::init()) {
      rt::log_line("[boot] kernel HLE init failed");
      rt::log_shutdown();
      return 1;
    }
    if (!xbe::bind_thunks(image, error)) {
      rt::log_line("[boot] thunk binding failed: %s", error.c_str());
      hle::shutdown();
      rt::log_shutdown();
      return 1;
    }
    // The stand installs the guest TEB itself, and only around the guest calls that
    // reach the CRT (rc::diff::GuestTebScope); the host TEB stays in place elsewhere.
    const int result = rc::diff::run();
    hle::shutdown();
    rt::log_line("[recomp] differential stand exit=%d", result);
    rt::log_shutdown();
    return result;
  }
  // Must run before hle::init(): the launch-data block built there embeds the
  // authentic -skipTo/-mission args when a mission was requested.
  if (options.direct_level != nullptr) {
    mission::request(options.direct_level);
    mission::enable_direct(true);
  } else if (options.mission != nullptr) {
    mission::request(options.mission);
  }
  if (options.skip_briefing && options.direct_level == nullptr) {
    mission::skip_briefing();
  }
  if (!hle::init()) {
    rt::log_line("[boot] kernel HLE init failed");
    hle::shutdown();
    rt::log_shutdown();
    return 1;
  }
  // EV-0249: install the recompiled functions over the image. Each one is patched
  // only when the bytes still match its recorded CRC-32, and the original bytes
  // are kept for restore_all(). Off unless --recomp is passed.
  if (options.recomp) {
    rc::enable_hit_counters(options.recomp_hits);
    const size_t installed = rc::install_all();
    rt::log_line("[recomp] installed %zu/%zu recompiled function(s)", installed,
                 rc::kFunctionCount);
  }
  // EV-0260: one diagnostic, all guest addresses inside rc::install_menu_hooks().
  // Off unless --recomp-probe-menu is passed; the vtable slot is restored on exit.
  if (options.recomp_probe_menu) {
    rc::install_menu_hooks();
  }
  {
    // XeImageFileName as the guest sees it: the XBE sits at the DVD root.
    const std::string& xbe_path = options.xbe;
    const size_t slash = xbe_path.find_last_of("\\/");
    const std::string name = slash == std::string::npos ? xbe_path : xbe_path.substr(slash + 1);
    const std::string guest_name = "\\Device\\CdRom0\\" + name;
    hle::set_image_file_name(guest_name);
    rt::log_line("[hle] XeImageFileName \"%s\"", guest_name.c_str());
  }
  if (!xbe::bind_thunks(image, error)) {
    rt::log_line("[boot] thunk binding failed: %s", error.c_str());
    hle::shutdown();
    rt::log_shutdown();
    return 1;
  }
  rt::log_line("[hle] kernel data exports: %u data, %u functions", hle::stats().data_exports,
               hle::stats().thunks_bound);

  const ULONG veh = fault::install();
  if (veh == 0) {
    rt::log_line("[boot] cannot install vectored exception handler");
    hle::shutdown();
    rt::log_shutdown();
    return 1;
  }

  if (options.gfx) {
    gfxbe::enable_renderdoc(options.renderdoc);
    gfxbe::capture_frame(options.capture_frame);
  }
  if (options.gfx && !d3d8::install(options.vsync)) {
    rt::log_line("[d3d] M4 hook installation incomplete; some calls stay native");
  }
  // EV-0225: create the device window here, on the thread that pumps messages
  // for the whole run. The guest render thread then only presents into it, so
  // a long level load no longer turns the window into a Windows AppHang that
  // gets force-closed with a live D3D9 device.
  if (options.gfx && !gfxbe::prepare_window()) {
    rt::log_line("[gfx] window creation failed");
  }
  // EV-0047: DirectSound hooks are independent of the window. The WASAPI sink
  // starts lazily on the first IDirectSoundBuffer_Play.
  if (!dsound::install()) {
    rt::log_line("[dsnd] M5 hook installation incomplete; some calls stay native");
  }
  // EV-0048: XInput lives in the XPP section; replacing its seven entry points
  // is what connects the host pad, keyboard and mouse to the engine.
  input::init();
  if (!xinput::install()) {
    rt::log_line("[pad] M6 hook installation incomplete; the pad may stay absent");
  }

  if (!options.run_main) {
    // INT3 replaces mov edi,edi at mainXapiStartup; VehHandler reports and exits.
    fault::set_stop_at_main(true);
    guest::ref<uint8_t>(fault::kMainXapiStartup) = 0xCC;
    rt::log_line("[boot] breakpoint installed at mainXapiStartup %08X", fault::kMainXapiStartup);
  }

  if (options.coverage_csv != nullptr) {
    cov::Options cov_options;
    cov_options.entries = options.coverage_entries;
    cov_options.out_csv = options.coverage_csv;
    cov_options.report = options.coverage_report;
    if (!cov::enable(cov_options)) {
      rt::log_line("[cov] coverage instrumentation not enabled");
    }
  }

  if (options.mission_capture != nullptr) {
    missioncap::enable(options.mission_capture);
  }
  if (options.fsm_trace) {
    missioncap::enable_trace();
  }

  teb::Context* ctx = teb::create(xbe::tls_slot_size(image));
  if (ctx == nullptr) {
    rt::log_line("[boot] TEB creation failed");
    d3d8::stop_vblank();
    hle::shutdown();
    rt::log_shutdown();
    return 1;
  }
  rt::log_line("[teb] tls_base=%08X tls_top=%08X obj20=%08X teb28=%08X", ctx->tls_base,
               ctx->tls_top, ctx->obj20, ctx->teb28);

  teb::install(ctx);
  rt::log_line("[boot] calling entry %08X", image.entry);
  using GuestEntry = void(__stdcall*)();
  auto entry = reinterpret_cast<GuestEntry>(guest::ptr<uint8_t>(image.entry));
  entry();
  teb::restore(ctx);
  rt::log_line("[boot] entry returned");

  if (options.sample_ms != 0) {
    hle::start_sampler(options.sample_ms);
  }

  const DWORD start = GetTickCount();
  while (hle::live_threads() != 0) {
    // EV-0225: this thread owns the device window, so it services WM_CLOSE,
    // keys and focus every 10 ms regardless of what the guest threads do.
    if (options.gfx) {
      gfxbe::pump_messages();
    }
    // Closing the game window (X or Esc) ends a manual run immediately;
    // --timeout-ms 0 disables the automatic stop for interactive play, while
    // control runs pass an explicit budget.
    const bool window_closed = gfxbe::close_requested();
    const bool timed_out =
        options.timeout_ms != 0 && GetTickCount() - start >= options.timeout_ms;
    if (window_closed || timed_out) {
      rt::log_line("[boot] RESULT %s: %u guest thread(s) still running",
                   window_closed ? "window closed" : "timeout", hle::live_threads());
      cov::dump();
      hle::stop_sampler();
      hle::report_samples();
      hle::dump_guest_threads();
      hle::print_summary();
      LogGraphicsStats();
      LogAudioStats();
      LogInputStats();
      // EV-0225: the vblank thread dispatches guest code; stop it before any
      // host service (GPU/audio/log) is torn down.
      d3d8::stop_vblank();
      // EV-0140: let the render thread drain the GPU before the process dies.
      // Guest threads are still executing, so only reversible, race-free work
      // may run here: input::shutdown() frees the XInput DLL under their feet
      // and faulted at EIP=0 once the exit got slower, so the OS reclaims it.
      gfxbe::request_close();
      for (int i = 0; i < 2000 && !gfxbe::drained(); ++i) {
        Sleep(1);
      }
      if (!gfxbe::drained()) {
        rt::log_line("[gfx] drain timed out after 2000 ms");
      }
      // Hand the driver a clean teardown instead of letting TerminateProcess
      // kill the process with live swapchain/present state behind.
      // EV-0257: how many guest calls reached each patched translation.
      if (options.recomp) {
        rc::log_hits();
      }
      if (options.recomp_probe_menu) {
        rc::log_probes();
      }
      rc::restore_probes();
      gfxbe::shutdown();
      audio::shutdown();
      hle::shutdown();
      rt::log_shutdown();
      // Live guest threads keep calling HLE handlers; CRT teardown would race
      // them, so end the process once the log is flushed.
      TerminateProcess(GetCurrentProcess(), window_closed ? 0 : 5);
    }
    missioncap::tick();
    Sleep(10);
  }

  if (!options.run_main) {
    rt::log_line("[boot] RESULT timeout: mainXapiStartup was not reached");
    cov::dump();
    if (options.recomp) {
      rc::log_hits();
    }
    if (options.recomp_probe_menu) {
      rc::log_probes();
    }
    rc::restore_probes();
    hle::print_summary();
    hle::shutdown();
    rt::log_shutdown();
    return 3;
  }
  rt::log_line("[boot] RESULT run-main: all guest threads exited");
  cov::dump();
  hle::print_summary();
  LogGraphicsStats();
  LogAudioStats();
  LogInputStats();
  d3d8::stop_vblank();
  if (options.recomp) {
    rc::log_hits();
  }
  if (options.recomp_probe_menu) {
    rc::log_probes();
    rc::restore_probes();
  }
  audio::shutdown();
  input::shutdown();
  hle::shutdown();
  rt::log_shutdown();
  return 0;
}
