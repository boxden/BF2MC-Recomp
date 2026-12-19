#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


// EV-0225: the window is created by the runtime's main thread before the guest
// starts; its messages then belong to the thread that keeps pumping them, so
// WM_CLOSE/keys are serviced even when the guest render thread is stuck in a
// long level load (Windows used to log AppHangB1 and force-close the process
// with a live D3D9 device).
bool prepare_window() {
  if (g_hwnd != nullptr) {
    return true;
  }
  g_hwnd = CreateWindowForDevice();
  if (g_hwnd == nullptr) {
    return false;
  }
  audio::set_window_handle(g_hwnd);
  // Shown on the creating thread so ShowWindow's synchronous notifications are
  // dispatched by that thread's own pump.
  ShowWindow(g_hwnd, SW_SHOW);
  UpdateWindow(g_hwnd);
  return true;
}

void pump_messages() { PumpMessages(); }

bool init(uint32_t width, uint32_t height, bool vsync) {
  if (g_ready) {
    return true;
  }
  if (width != 0) g_width = width;
  if (height != 0) g_height = height;

  if (!prepare_window()) {
    std::fprintf(stderr, "[gfxd3d9] window creation failed\n");
    g_failed = true;
    return false;
  }

  g_d3d = Direct3DCreate9(D3D_SDK_VERSION);
  if (!g_d3d) {
    std::fprintf(stderr, "[gfxd3d9] Direct3DCreate9 failed\n");
    g_failed = true;
    return false;
  }

  D3DPRESENT_PARAMETERS pp{};
  pp.Windowed = TRUE;
  pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
  pp.BackBufferFormat = D3DFMT_UNKNOWN;
  pp.BackBufferWidth = g_width;
  pp.BackBufferHeight = g_height;
  pp.BackBufferCount = 1;
  pp.EnableAutoDepthStencil = TRUE;
  pp.AutoDepthStencilFormat = D3DFMT_D24S8;
  pp.PresentationInterval = vsync ? D3DPRESENT_INTERVAL_DEFAULT : D3DPRESENT_INTERVAL_IMMEDIATE;
  pp.hDeviceWindow = g_hwnd;

  // PUREDEVICE is deliberately absent: it makes CreateVertexDeclaration fail
  // with E_FAIL on this runtime even for a one-element declaration (measured
  // 2026-11-16), which the GPU vertex-shader path needs.
  // D3DCREATE_MULTITHREADED is deliberately absent: every D3D9 call then
  // crosses the runtime's global device lock, and the mission submits ~9k
  // device calls per frame. All device use is on the single guest render
  // thread, so the proxy only adds contention.
  HRESULT hr = g_d3d->CreateDevice(D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, g_hwnd,
                                   D3DCREATE_HARDWARE_VERTEXPROCESSING,
                                   &pp, &g_dev);
  if (FAILED(hr)) {
    hr = g_d3d->CreateDevice(D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, g_hwnd,
                             D3DCREATE_SOFTWARE_VERTEXPROCESSING,
                             &pp, &g_dev);
  }
  if (FAILED(hr)) {
    hr = g_d3d->CreateDevice(D3DADAPTER_DEFAULT, D3DDEVTYPE_REF, g_hwnd,
                             D3DCREATE_SOFTWARE_VERTEXPROCESSING,
                             &pp, &g_dev);
  }
  if (FAILED(hr) || !g_dev) {
    std::fprintf(stderr, "[gfxd3d9] CreateDevice failed hr=%08lX\n", hr);
    g_failed = true;
    return false;
  }

  // Cache the backbuffer surface + auto depth stencil for BindTarget(0), and
  // learn the real backbuffer format (the front-buffer snapshot must match it
  // for StretchRect).
  g_dev->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &g_bb_color);
  g_dev->GetDepthStencilSurface(&g_bb_depth);
  if (g_bb_color != nullptr) {
    D3DSURFACE_DESC desc{};
    if (SUCCEEDED(g_bb_color->GetDesc(&desc))) {
      g_bb_format = desc.Format;
    }
  }

  // Identity world/view/projection: RHW vertices are pre-transformed, but keep
  // the fixed-function matrices neutral in case the driver still applies them.
  alignas(16) D3DMATRIX ident{};
  ident._11 = ident._22 = ident._33 = ident._44 = 1.0f;
  g_dev->SetTransform(D3DTS_WORLD, &ident);
  g_dev->SetTransform(D3DTS_VIEW, &ident);
  g_dev->SetTransform(D3DTS_PROJECTION, &ident);
  g_dev->SetRenderState(D3DRS_LIGHTING, FALSE);
  g_dev->SetRenderState(D3DRS_FOGENABLE, FALSE);
  g_dev->SetRenderState(D3DRS_CULLMODE, D3DCULL_NONE);
  g_dev->SetRenderState(D3DRS_ZENABLE, FALSE);
  g_dev->SetRenderState(D3DRS_ALPHABLENDENABLE, TRUE);
  g_dev->SetRenderState(D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
  g_dev->SetRenderState(D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
  g_dev->SetFVF(kFVF);

  // TEMP-DIAG: verify CreateVertexDeclaration works on this device at all.
  {
    D3DVERTEXELEMENT9 probe[2] = {};
    probe[0].Stream = 0;
    probe[0].Offset = 0;
    probe[0].Type = D3DDECLTYPE_FLOAT3;
    probe[0].Method = D3DDECLMETHOD_DEFAULT;
    probe[0].Usage = D3DDECLUSAGE_POSITION;
    probe[0].UsageIndex = 0;
    probe[1].Stream = 0xFF;
    probe[1].Type = D3DDECLTYPE_UNUSED;
    IDirect3DVertexDeclaration9* test = nullptr;
    const HRESULT probe_hr = g_dev->CreateVertexDeclaration(probe, &test);
    std::fprintf(stderr, "[gfxd3d9] init decl probe hr=%08lX\n", probe_hr);
    if (test != nullptr) {
      test->Release();
    }
  }

  // Arm the draw-state shadow cache: the init SetRenderState calls above set
  // real device state the cache doesn't know about, so reset it to sentinels
  // and let the first draw re-issue everything once.
  InvalidateState();

  PumpMessages();
  g_ready = true;
  std::fprintf(stderr, "[gfxd3d9] device up %ux%u windowed\n", g_width, g_height);
  return true;
}



bool ready() { return g_ready; }



void clear_surface(uint32_t target_key, uint32_t bits, uint32_t argb, float z,
                   uint32_t stencil) {
  if (g_dev == nullptr) {
    return;
  }
  DWORD host_flags = 0;
  if ((bits & kClearTarget) != 0) host_flags |= D3DCLEAR_TARGET;
  if ((bits & kClearDepth) != 0) host_flags |= D3DCLEAR_ZBUFFER;
  if ((bits & kClearStencil) != 0) host_flags |= D3DCLEAR_STENCIL;
  if (host_flags == 0) {
    return;
  }
  if (target_key == 0) {
    // EV-0230: the guest cleared its backbuffer surface; bind it explicitly
    // because the device may currently hold an offscreen target.
    EnsureScene();
    BindTarget(0, g_width, g_height);
  } else {
    const auto it = g_targets.find(target_key);
    if (it == g_targets.end() || it->second.surf == nullptr) {
      // Surface not created yet: keep the whole clear, value included.
      PendingClear& pending = g_pending_clears[target_key];
      pending.bits |= bits;
      pending.argb = argb;
      pending.z = z;
      pending.stencil = stencil & 0xFFu;
      return;
    }
    EnsureScene();
    BindTarget(target_key, it->second.w, it->second.h);
    it->second.has_pending = false;
    it->second.ever_used = true;
  }
  ++g_clears;
  g_dev->Clear(0, nullptr, host_flags, static_cast<D3DCOLOR>(argb), z, stencil & 0xFFu);
  if ((host_flags & D3DCLEAR_ZBUFFER) != 0) {
    g_depth_clear = z;
  }
}

// EV-0218: D3D8 Clear(count, rects, ...) with rects != 0 programs the driver's
// CLEAR_RECT methods (0x1D98/0x1D9C at 0x3675xx, inclusive XMAX-1 packing)
// instead of a whole-surface CLEAR_SURFACE. The HLE owns Clear, so the guest
// rects go straight to the host surface. D3D9 Clear takes the same D3DRECT
// layout with an exclusive right/bottom edge, which is what D3D8 passes here.
void clear_region(uint32_t target_key, uint32_t argb, float z, uint32_t stencil,
                  uint32_t flags, const int32_t* rects, uint32_t count) {
  if (g_dev == nullptr || rects == nullptr || count == 0) {
    return;
  }
  DWORD host_flags = 0;
  if ((flags & 1u) != 0) host_flags |= D3DCLEAR_TARGET;
  if ((flags & 2u) != 0) host_flags |= D3DCLEAR_ZBUFFER;
  if ((flags & 4u) != 0) host_flags |= D3DCLEAR_STENCIL;
  // EV-0236: D3DDevice_Clear with no target/z/stencil bits emits nothing, so a
  // zero-flags call must not bind the target: BindTarget runs the first-use
  // colour/depth clear, which hardware would never issue.
  if (host_flags == 0) {
    return;
  }
  uint32_t surface_w = g_width;
  uint32_t surface_h = g_height;
  if (target_key != 0) {
    const auto it = g_targets.find(target_key);
    if (it == g_targets.end()) {
      return;
    }
    surface_w = it->second.w;
    surface_h = it->second.h;
    BindTarget(target_key, surface_w, surface_h);
    // EV-0232: this clear counts as the target's first use, so a later bind
    // must not run the first-use colour clear over it.
    it->second.ever_used = true;
    it->second.has_pending = false;
  } else if (!g_bound_valid || g_bound_key != 0) {
    EnsureScene();
    BindTarget(0, g_width, g_height);
  }
  if (count > 1024u) {
    count = 1024u;
  }
  D3DRECT clipped[1024];
  uint32_t kept = 0;
  for (uint32_t i = 0; i < count; ++i) {
    int64_t x1 = rects[i * 4 + 0];
    int64_t y1 = rects[i * 4 + 1];
    int64_t x2 = rects[i * 4 + 2];
    int64_t y2 = rects[i * 4 + 3];
    if (x1 < 0) x1 = 0;
    if (y1 < 0) y1 = 0;
    if (x2 > static_cast<int64_t>(surface_w)) x2 = surface_w;
    if (y2 > static_cast<int64_t>(surface_h)) y2 = surface_h;
    if (x2 <= x1 || y2 <= y1) {
      continue;
    }
    clipped[kept].x1 = static_cast<LONG>(x1);
    clipped[kept].y1 = static_cast<LONG>(y1);
    clipped[kept].x2 = static_cast<LONG>(x2);
    clipped[kept].y2 = static_cast<LONG>(y2);
    ++kept;
  }
  if (kept == 0) {
    return;
  }
  ++g_clears;
  g_dev->Clear(kept, clipped, host_flags, static_cast<D3DCOLOR>(argb), z, stencil & 0xFFu);
  if ((host_flags & D3DCLEAR_ZBUFFER) != 0) {
    g_depth_clear = z;
  }
}

// Mip levels for a host texture: full chain for power-of-two sizes (the only
// case D3D9 guarantees mip support for without driver caps), one level for
// NPOT. The guest's NV2A surface stores its own mip chain, but nv2a_tex::decode
// exports level 0 only (EV-0055), so the host derives the rest by box filter -
// visually equivalent for the trilinear paths the sampler states request.


void DumpPasses() {
  if (!g_pass_trace || g_pass_counts.empty()) {
    return;
  }
  // One dump per ~2 s of frames keeps the log readable while still showing
  // how the pass mix evolves (loading vs. ingame differ a lot).
  if ((g_frames.load() & 0x7Fu) != 0) {
    return;
  }
  uint32_t pass_total = 0;
  for (const auto& entry : g_pass_counts) {
    pass_total += entry.second;
  }
  std::fprintf(stderr, "[pass] frame=%llu draws=%llu seq=%zu uniq=%zu total=%u\n",
               static_cast<unsigned long long>(g_frames.load()),
               static_cast<unsigned long long>(g_draws.load()), g_pass_seq.size(),
               g_pass_counts.size(), pass_total);
  auto dims = [](uint32_t key, uint32_t& w, uint32_t& h) {
    if (key == 0) {
      w = g_width;
      h = g_height;
      return;
    }
    const auto it = g_targets.find(key);
    if (it != g_targets.end()) {
      w = it->second.w;
      h = it->second.h;
    } else {
      w = h = 0;
    }
  };
  uint32_t idx = 0;
  for (const PassKey& key : g_pass_seq) {
    uint32_t w = 0;
    uint32_t h = 0;
    dims(key.target, w, h);
    const auto it = g_pass_counts.find(key);
    const uint32_t count = it != g_pass_counts.end() ? it->second : 0;
    std::fprintf(stderr, "  #%02u tgt=%08X/%ux%u ps=%08X vs=%08X %s x%u\n", idx++,
                 key.target, w, h, key.ps, key.vs_prog,
                 key.kind != 0 ? "gpu" : "sw ", count);
  }
}

void present() {
  if (!g_ready || g_dev == nullptr) {
    return;
  }
  PumpMessages();
  // Draws lazy-opened a scene; close it before presenting. If the guest drove
  // Begin/End itself the scene is already closed and this is a no-op.
  if (g_scene_open) {
    g_dev->EndScene();
    g_scene_open = false;
  }
  // EV-0069: the guest samples the previous presented frame through the front
  // buffer surface (backbuffer + 640*480*4). Keep a device-local copy so the
  // screen-space effect chain has real input on the next frame.
  if (g_front_key != 0 && g_bb_color != nullptr) {
    const auto it = g_targets.find(g_front_key);
    if (it != g_targets.end() && it->second.surf != nullptr) {
      g_dev->StretchRect(g_bb_color, nullptr, it->second.surf, nullptr, D3DTEXF_NONE);
    }
  }
  g_dev->Present(nullptr, nullptr, nullptr, nullptr);
  ++g_frames;
  DumpPasses();
}



void enable_renderdoc(bool) {}

void capture_frame(uint32_t) {}

void request_dump() { g_dump_requested = true; }

bool dump_requested() { return g_dump_requested; }

void begin_scene() {
  if (g_ready && g_dev && !g_scene_open) {
    if (SUCCEEDED(g_dev->BeginScene())) {
      g_scene_open = true;
    }
  }
}

void end_scene() {
  if (g_scene_open) {
    g_dev->EndScene();
    g_scene_open = false;
  }
}



const char* adapter_name() { return "Direct3D9 (HAL)"; }

bool close_requested() { return g_close_requested.load(); }

void request_close() { g_close_requested = true; }

bool drained() {
  // D3D9 submits synchronously on the calling guest thread, so there is no
  // async queue to drain: once close is requested the only in-flight work is a
  // draw that completes inline. Reporting drained immediately avoids the 2 s
  // watchdog stall the Vulkan path needs.
  return g_drained.load() || g_close_requested.load();
}



void shutdown() {
  // The main loop reaches here with guest render threads still live (it exits
  // on window-close/timeout while they are mid-draw). Releasing the D3D9
  // objects raced those in-flight calls and faulted inside d3d9/nvd3dum. The
  // process is TerminateProcess'd immediately after, so the OS reclaims the
  // device; just flip the flags that stop new logical work and leak the COM
  // objects for OS cleanup. Hiding the window first (it is owned by the main
  // thread, EV-0225) takes the frozen frame out of DWM composition before the
  // process disappears.
  g_drained = true;
  g_ready = false;
  if (g_hwnd != nullptr) {
    ShowWindow(g_hwnd, SW_HIDE);
  }
}



uint64_t frame_count() { return g_frames.load(); }

uint64_t clear_count() { return g_clears.load(); }

uint64_t draw_count() { return g_draws.load(); }

uint64_t draw_seq() { return g_draw_seq.load(); }

uint64_t scene_snaps() { return g_scene_snaps.load(); }


}  // namespace gfxd3d9
