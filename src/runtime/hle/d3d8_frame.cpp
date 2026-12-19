#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


uint32_t CurrentSwapCallback() {
  const uint32_t device = GuestDword(kDeviceGlobal);
  return device != 0 ? GuestDword(device + kSwapCallbackOffset) : 0;
}

// Runs the registered callback (no-argument stdcall guest routine). The caller
// must hold a guest TEB. Host services (logging, stdio) must run under the host
// TEB: the UCRT reads TEB/TLS fields our guest TEB does not provide, and doing
// so from a foreign thread can hang the call inside ntdll.


// Runs the registered callback (no-argument stdcall guest routine). The caller
// must hold a guest TEB. Host services (logging, stdio) must run under the host
// TEB: the UCRT reads TEB/TLS fields our guest TEB does not provide, and doing
// so from a foreign thread can hang the call inside ntdll.
void DispatchCallback(uint32_t callback) {
  const uint32_t count = ++g_stats.vblank_callbacks;
  if (count <= 4) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] vblank callback -> %08X", callback);
  }
  reinterpret_cast<void(__stdcall*)()>(guest::ptr<uint8_t>(callback))();
}



DWORD WINAPI VblankThreadProc(void*) {
  teb::Context* ctx = teb::create(0x94);
  if (ctx == nullptr) {
    rt::log_line("[d3d] vblank thread has no guest TEB");
    return 1;
  }
  // Sleep() obeys the default 15.6 ms timer granularity, which halves the tick
  // rate; a high-resolution waitable timer re-armed per tick keeps ~60 Hz.
  HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr,
                                        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                        TIMER_ALL_ACCESS);
  if (timer == nullptr) {
    rt::log_line("[d3d] high-resolution timer unavailable err=%lu", GetLastError());
  }
  LARGE_INTEGER due{};
  due.QuadPart = -166667;  // 16.6667 ms in 100 ns units: one 60 Hz refresh
  for (;;) {
    if (timer != nullptr) {
      SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);
      if (g_vblank_stop != nullptr) {
        HANDLE waits[2] = {timer, g_vblank_stop};
        if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0) {
          break;
        }
      } else {
        WaitForSingleObject(timer, INFINITE);
      }
    } else if (g_vblank_stop != nullptr) {
      if (WaitForSingleObject(g_vblank_stop, 16) == WAIT_OBJECT_0) {
        break;
      }
    } else {
      Sleep(16);
    }
    const uint32_t callback = CurrentSwapCallback();
    if (callback == 0) {
      continue;
    }
    static ULONGLONG last_tick = 0;
    static uint64_t dispatched = 0;
    const ULONGLONG start = GetTickCount64();
    teb::install(ctx);
    DispatchCallback(callback);
    teb::restore(ctx);
    const ULONGLONG end = GetTickCount64();
    if (++dispatched % 60 == 1) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] vblank #%llu interval=%llu ms callback=%llu ms",
                   static_cast<unsigned long long>(dispatched),
                   static_cast<unsigned long long>(start - last_tick),
                   static_cast<unsigned long long>(end - start));
    }
    last_tick = start;
  }
  if (timer != nullptr) {
    CloseHandle(timer);
  }
  return 0;
}

// EV-0225: stop before any host service teardown: the thread dispatches guest
// code (logging, stdio and D3D8 calls from that callback all go through HLE
// services). A stopped vblank thread also cannot fault inside a dying process.
void StopVblank() {
  if (g_vblank_stop != nullptr) {
    SetEvent(g_vblank_stop);
  }
  if (g_vblank_thread != nullptr) {
    if (WaitForSingleObject(g_vblank_thread, 1000) != WAIT_OBJECT_0) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] vblank thread did not stop within 1 s");
    }
  }
}



// D3DDevice_Clear(count, rects, flags, color, z, stencil); D3DCLEAR_TARGET = 1.
void __stdcall HookClear(uint32_t count, uint32_t rects, uint32_t flags, uint32_t color, float z,
                         uint32_t stencil) {
  teb::HostScope host_scope;
  ++g_stats.clear_calls;
  // TEMP-DIAG (EV-0171): the boot clears are not the ones that matter; log the
  // first few that the mission loop issues so the clear flags/z are on record.
  static uint32_t mission_clears = 0;
  const bool log_clear =
      g_stats.clear_calls <= 8 || (GetTickCount64() > 60000ull && mission_clears++ < 4);
  if (log_clear) {
    rt::log_line("[d3d] D3DDevice_Clear count=%u rects=%08X flags=%X color=%08X z=%g "
                 "stencil=%u from %08X",
                 count, rects, flags, color, z, stencil, Caller());
  }
  SyncPushBuffer();
  // EV-0232: D3DDevice_Clear (0x367280) turns pRects == NULL into one rectangle
  // taken from the clamped viewport (device+0xEE0..0xEEC) and clips every
  // supplied rect to that viewport before emitting CLEAR_RECT, so the GPU never
  // clears outside the current render area. Mirror the same rectangle.
  const uint32_t device = GuestDword(kDeviceGlobal);
  int32_t vx0 = 0;
  int32_t vy0 = 0;
  int32_t vx1 = 0;
  int32_t vy1 = 0;
  bool have_viewport = false;
  if (device != 0) {
    const int32_t vw = static_cast<int32_t>(GuestDword(device + 0xEE8));
    const int32_t vh = static_cast<int32_t>(GuestDword(device + 0xEEC));
    if (vw > 0 && vh > 0) {
      vx0 = static_cast<int32_t>(GuestDword(device + 0xEE0));
      vy0 = static_cast<int32_t>(GuestDword(device + 0xEE4));
      vx1 = vx0 + vw;
      vy1 = vy0 + vh;
      have_viewport = true;
    }
  }
  const uint32_t target = DrawTargetKey();
  int32_t local[1024][4];
  uint32_t kept = 0;
  bool no_clear = false;
  if (count == 0) {
    if (have_viewport) {
      local[0][0] = vx0;
      local[0][1] = vy0;
      local[0][2] = vx1;
      local[0][3] = vy1;
      kept = 1;
    }
  } else if (count <= 1024u && rects != 0 &&
             GuestReadableCached(rects, static_cast<size_t>(count) * 16u)) {
    const int32_t* guest_rects = guest::ptr<int32_t>(rects);
    for (uint32_t i = 0; i < count && kept < 1024u; ++i) {
      int32_t x1 = guest_rects[i * 4 + 0];
      int32_t y1 = guest_rects[i * 4 + 1];
      int32_t x2 = guest_rects[i * 4 + 2];
      int32_t y2 = guest_rects[i * 4 + 3];
      if (have_viewport) {
        if (x1 < vx0) x1 = vx0;
        if (y1 < vy0) y1 = vy0;
        if (x2 > vx1) x2 = vx1;
        if (y2 > vy1) y2 = vy1;
      }
      if (x2 <= x1 || y2 <= y1) {
        continue;
      }
      local[kept][0] = x1;
      local[kept][1] = y1;
      local[kept][2] = x2;
      local[kept][3] = y2;
      ++kept;
    }
    no_clear = kept == 0;  // every rect fell outside the render area
  } else if (count != 0) {
    static bool logged_bad_rects = false;
    if (!logged_bad_rects) {
      logged_bad_rects = true;
      rt::log_line("[d3d] Clear rects unreadable count=%u rects=%08X (whole-surface fallback)",
                   count, rects);
    }
  }
  if (kept != 0) {
    // A clear for a surface that does not exist yet must keep its value; the
    // whole-surface path queues it (EV-0230), clear_region cannot.
    uint32_t tw = 0;
    uint32_t th = 0;
    if (target == 0 || gfxbe::target_size(target, &tw, &th)) {
      gfxbe::clear_region(target, color, z, stencil, flags, &local[0][0], kept);
      return;
    }
  } else if (no_clear) {
    return;
  }
  // EV-0230: D3DCLEAR_TARGET/ZBUFFER/STENCIL match kClearTarget/Depth/Stencil;
  // one ordered clear binds the current target first, so the depth/stencil
  // clear lands on the surface the guest selected even before its next draw.
  const uint32_t bits = flags & 7u;
  if (bits != 0) {
    gfxbe::clear_surface(target, bits, color, z, stencil);
  }
}

// D3DDevice_Swap(flags)


// D3DDevice_Swap(flags)
void __stdcall HookSwap(uint32_t flags) {
  teb::HostScope host_scope;
  ++g_stats.swap_calls;
  // Periodic draw-rate sample so slow/empty frames are visible in the log
  // without a clean shutdown (the stats block only prints on orderly exit).
  static uint32_t s_last_draw = 0;
  static uint32_t s_last_indexed = 0;
  static uint64_t s_last_snaps = 0;
  if ((g_stats.swap_calls % 120u) == 0u) {
    const uint32_t draws = g_stats.draw_calls - s_last_draw;
    const uint32_t indexed = g_stats.indexed_draw_calls - s_last_indexed;
    // g_frame_total_verts already resets to 0 on each sample below, so the
    // per-window total is the counter itself (subtracting a stale baseline
    // underflowed to ~2^64 once the counter was smaller than the baseline).
    const uint64_t verts = g_frame_total_verts;
    const uint64_t snaps = gfxbe::scene_snaps();
    rt::log_line("[d3d] frame draw-rate swap=%u draw=%u indexed=%u verts=%llu maxdraw=%u "
                 "vs=%u unique_vs=%u snap=%llu",
                 g_stats.swap_calls, draws, indexed,
                 static_cast<unsigned long long>(verts), g_frame_max_draw,
                 g_stats.set_vertex_shader_calls, g_stats.unique_vertex_shaders,
                 static_cast<unsigned long long>(snaps - s_last_snaps));
    s_last_draw = g_stats.draw_calls;
    s_last_indexed = g_stats.indexed_draw_calls;
    s_last_snaps = snaps;
    g_frame_total_verts = 0;
    g_frame_max_draw = 0;
  }
  // EV-0069: gfxbe::present talks to the Vulkan driver; it must run with the host
  // TEB. A Vulkan image created while the guest TEB is active (fs:[0x20]/[0x24]/
  // [0x28] redirected) leaves the driver in a state where the next
  // vkAllocateMemory from that thread never returns.
  if (g_stats.swap_calls <= 8) {
    rt::log_line("[d3d] D3DDevice_Swap flags=%u from %08X", flags, Caller());
  }
  // Frame-rate FSM/queue probe: input polling stops during LoadLevel, so the
  // XInput-driven mission::tick cannot be relied on there.
  mission::probe_frame();
  gfxbe::present();
}

// D3DDevice_Begin(state)


// D3DDevice_Begin(state)
void __stdcall HookBegin(uint32_t state) {
  teb::HostScope host_scope;
  ++g_stats.begin_calls;
  if (g_stats.begin_calls <= 4) {
    rt::log_line("[d3d] D3DDevice_Begin state=%u from %08X", state, Caller());
  }
  gfxbe::begin_scene();
}

// D3DDevice_End()


// D3DDevice_End()
void __stdcall HookEnd() {
  teb::HostScope host_scope;
  ++g_stats.end_calls;
  if (g_stats.end_calls <= 4) {
    rt::log_line("[d3d] D3DDevice_End from %08X", Caller());
  }
  gfxbe::end_scene();
}

// ---------------------------------------------------------------------------
// M7 draw-path instrumentation (EV-0050). These hooks do not change behaviour:
// each one records its arguments and then calls the original body through its
// trampoline. The guest still emits its own pushbuffer; the trace tells us
// which states, textures, shaders and draws the front-end actually issues.



// D3DDevice_SetScissors(count, type, rects) @0x366B30 (EV-0209): the original
// body emits the surface-clip packets that the draw path applies as a D3D9
// scissor, so the hook only records the call.
void __stdcall HookSetScissors(uint32_t a0, uint32_t a1, uint32_t a2) {
  ++g_stats.scissors_calls;
  if (g_stats.scissors_calls <= 8) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetScissors count=%u type=%u rects=%08X from %08X", a0, a1, a2,
                 Caller());
  }
  using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetScissors))(a0, a1, a2);
}

// D3DDevice_SetRenderTarget(rt, zeta): the original body emits the surface
// packets itself, so the hook only needs to record the surface objects. The
// pushbuffer parser (0x210 COLOR_OFFSET) is what actually tags draws with the
// target, and the surface dump identifies width/height for the offscreen image.


// D3DDevice_SetRenderTarget(rt, zeta): the original body emits the surface
// packets itself, so the hook only needs to record the surface objects. The
// pushbuffer parser (0x210 COLOR_OFFSET) is what actually tags draws with the
// target, and the surface dump identifies width/height for the offscreen image.
void __stdcall HookSetRenderTarget(uint32_t target, uint32_t depth) {
  using Fn = void(__stdcall*)(uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetRenderTarget))(target, depth);
  static uint32_t calls = 0;
  const uint32_t call = ++calls;
  if (call == 1) {
    teb::HostScope host_scope;
    g_backbuffer_offset = GuestObjectDword(target, 4) & 0x0FFFFFFFu;
    // EV-0069: the front buffer sits directly after the backbuffer in guest
    // memory (0x478000 + 640*480*4 = 0x5A4000, the address of texture
    // 200F8DA0 that the menu effect chain samples). Keep a copy of the
    // presented image there.
    static const bool no_front = std::getenv("BF2MC_NO_FRONT") != nullptr;
    if (g_backbuffer_offset != 0 && !no_front) {
      gfxbe::set_front_buffer(g_backbuffer_offset + 640u * 480u * 4u);
    }
  }
  if (call <= 12) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetRenderTarget #%u rt=%08X zeta=%08X rt-data=%08X zeta-data=%08X "
                 "from %08X",
                 call, target, depth, GuestObjectDword(target, 4), GuestObjectDword(depth, 4),
                 Caller());
    if (PlausibleGuestPointer(target)) {
      LogDwords("RTSURF", target, 16);
    }
  }
}

// ---------------------------------------------------------------------------
// EV-0053: shader creation capture. The original bodies assemble and store the
// shader blobs into guest RAM; the hooks record them before (inputs) and after
// (the finished object) so the Vulkan side has the exact bytecode the game uses.
//
// CreateVertexShader(decl, func, out, usage) @ 0x369720 (D3D8 argument order:
// declaration, function, pHandle, usage). `out` receives object | 1.
//   decl  = D3D vertex declaration tokens
//   func  = {u16 signature; u16 dword_count; dword microcode[]} (0x36980d copies
//           from func+4, count from [func+2], into object+0x114)
// CreatePixelShader(func, out) @ 0x36A490:
//   func = 0x3C dwords of pixel-shader code, copied inline to object+0xC;
//   out receives the object pointer.


// EV-0055: read the driver's post-clamp viewport back from the device object
// after the original body ran. The menu shader emits window-space positions, so
// these fields are recorded as evidence rather than used by the HLE (which maps
// window pixels to NDC directly).
void __stdcall HookSetViewport(const uint32_t* viewport) {
  using Fn = void(__stdcall*)(const uint32_t*);
  reinterpret_cast<Fn>(TrampolineFor(kSetViewport))(viewport);

  teb::HostScope host_scope;
  const uint32_t device = GuestDword(kDeviceGlobal);
  if (device == 0) {
    return;
  }
  const Viewport next{GuestDword(device + 0xEE0), GuestDword(device + 0xEE4),
                      GuestDword(device + 0xEE8), GuestDword(device + 0xEEC),
                      guest::ref<float>(device + 0xEF0), guest::ref<float>(device + 0xEF4)};
  bool seen = false;
  for (const Viewport& prior : g_viewports_seen) {
    if (prior.x == next.x && prior.y == next.y && prior.width == next.width &&
        prior.height == next.height && prior.minz == next.minz && prior.maxz == next.maxz) {
      seen = true;
      break;
    }
  }
  if (seen) {
    return;
  }
  g_viewports_seen.push_back(next);
  rt::log_line("[d3d] viewport x=%u y=%u w=%u h=%u minz=%g maxz=%g Sx=%g Sy=%g Zs=%g "
               "offX=%g offY=%g from %08X",
               next.x, next.y, next.width, next.height, next.minz, next.maxz,
               guest::ref<float>(device + 0x95C), guest::ref<float>(device + 0x960),
               guest::ref<float>(device + 0x948), guest::ref<float>(device + 0xEF8),
               guest::ref<float>(device + 0xEFC), Caller());
}

// Vertex-shader constant file (c0..c191). The guest never keeps a shadow: the
// only record of a constant write is the pushbuffer packet it emits, so the
// HLE keeps its own shadow here.


}  // namespace d3d8
