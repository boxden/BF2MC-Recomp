#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


void* TrampolineFor(uint32_t va) {
  for (size_t i = 0; i < g_trampoline_count; ++i) {
    if (g_trampolines[i].va == va) {
      return g_trampolines[i].code;
    }
  }
  return nullptr;
}



bool WriteJump(uint32_t va, const uint8_t* expect, size_t length, void* handler,
               const char* name) {
  auto* bytes = guest::ptr<uint8_t>(va);
  if (std::memcmp(bytes, expect, length) != 0) {
    rt::log_line("[d3d] prologue mismatch at %08X: %02X %02X %02X %02X %02X (not patched)", va,
                 bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]);
    return false;
  }
  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[d3d] VirtualProtect(%08X) failed err=%lu", va, GetLastError());
    return false;
  }
  bytes[0] = 0xE9;
  const int32_t displacement = static_cast<int32_t>(reinterpret_cast<uintptr_t>(handler) -
                                                    (static_cast<uintptr_t>(va) + 5));
  std::memcpy(bytes + 1, &displacement, sizeof(displacement));
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  rt::log_line("[d3d] hook %s @ %08X -> host %p", name, va, handler);
  return true;
}

// Copies the overwritten prologue into an executable trampoline and jumps back
// to va+length. Only CreateDevice calls through; the other four are fully HLE.


// Copies the overwritten prologue into an executable trampoline and jumps back
// to va+length. Only CreateDevice calls through; the other four are fully HLE.
void* BuildTrampoline(uint32_t va, size_t length) {
  auto* trampoline = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  if (trampoline == nullptr) {
    rt::log_line("[d3d] VirtualAlloc(trampoline) failed err=%lu", GetLastError());
    return nullptr;
  }
  std::memcpy(trampoline, guest::ptr<const void>(va), length);
  trampoline[length] = 0xE9;
  const int32_t displacement = static_cast<int32_t>(
      (static_cast<uintptr_t>(va) + length) - (reinterpret_cast<uintptr_t>(trampoline) + length + 5));
  std::memcpy(trampoline + length + 1, &displacement, sizeof(displacement));
  FlushInstructionCache(GetCurrentProcess(), trampoline, length + 5);
  if (g_trampoline_count < kMaxTrampolines) {
    g_trampolines[g_trampoline_count].va = va;
    g_trampolines[g_trampoline_count].code = trampoline;
    ++g_trampoline_count;
  }
  return trampoline;
}

// Direct3D_CreateDevice(adapter, device_type, hwnd, behavior, params, out_device)
// EV-0045: the game call site 0x1146D6 pushes 640x480, format 0x12 and out @ +0x100.


// Direct3D_CreateDevice(adapter, device_type, hwnd, behavior, params, out_device)
// EV-0045: the game call site 0x1146D6 pushes 640x480, format 0x12 and out @ +0x100.
uint32_t __stdcall HookCreateDevice(uint32_t adapter, uint32_t device_type,
                                    uint32_t focus_window, uint32_t behavior,
                                    uint32_t present_params, uint32_t out_device) {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t format = 0;
  uint32_t refresh = 0;
  uint32_t interval = 0;
  uint32_t flags = 0;
  uint32_t count = 0;
  uint32_t multisample = 0;
  uint32_t swap_effect = 0;
  uint32_t windowed = 0;
  uint32_t auto_depth = 0;
  {
    teb::HostScope host_scope;
    ++g_stats.create_device_calls;
    if (present_params != 0) {
      width = GuestDword(present_params + 0x00);
      height = GuestDword(present_params + 0x04);
      format = GuestDword(present_params + 0x08);
      // EV-0173: the Xbox D3DPRESENT_PARAMETERS has no MultiSampleQuality, so
      // the fields after MultiSampleType sit one dword earlier than in PC D3D8:
      // 0x0C BackBufferCount, 0x10 MultiSampleType, 0x14 SwapEffect,
      // 0x18 hDeviceWindow, 0x1C Windowed, 0x20 EnableAutoDepthStencil,
      // 0x24 AutoDepthStencilFormat, 0x28 Flags, 0x2C RefreshRate,
      // 0x30 PresentationInterval.
      count = GuestDword(present_params + 0x0C);
      multisample = GuestDword(present_params + 0x10);
      swap_effect = GuestDword(present_params + 0x14);
      windowed = GuestDword(present_params + 0x1C);
      auto_depth = GuestDword(present_params + 0x20);
      flags = GuestDword(present_params + 0x28);
      refresh = GuestDword(present_params + 0x2C);
      interval = GuestDword(present_params + 0x30);
    }
    rt::log_line("[d3d] Direct3D_CreateDevice adapter=%u type=%u hwnd=%08X behavior=%08X "
                 "params=%08X out=%08X size=%ux%u fmt=%u buffers=%u ms=%u swap=%u windowed=%u "
                 "autodepth=%u refresh=%u interval=%08X flags=%08X",
                 adapter, device_type, focus_window, behavior, present_params, out_device, width,
                 height, format, count, multisample, swap_effect, windowed, auto_depth, refresh,
                 interval, flags);
    if (present_params != 0) {
      // EV-0173: the raw struct, so the field layout above stays checkable
      // against the guest bytes instead of against a header nobody has.
      rt::log_line("[d3d] present params %08X: %08X %08X %08X %08X %08X %08X %08X %08X %08X "
                   "%08X %08X %08X %08X",
                   present_params, GuestDword(present_params + 0x00),
                   GuestDword(present_params + 0x04), GuestDword(present_params + 0x08),
                   GuestDword(present_params + 0x0C), GuestDword(present_params + 0x10),
                   GuestDword(present_params + 0x14), GuestDword(present_params + 0x18),
                   GuestDword(present_params + 0x1C), GuestDword(present_params + 0x20),
                   GuestDword(present_params + 0x24), GuestDword(present_params + 0x28),
                   GuestDword(present_params + 0x2C), GuestDword(present_params + 0x30),
                   GuestDword(present_params + 0x34));
    }
    if (!gfxbe::ready()) {
      rt::log_line("[d3d] initializing D3D9 %ux%u (vsync=%u)", width != 0 ? width : 640,
                   height != 0 ? height : 480, g_vsync ? 1u : 0u);
      gfxbe::init(width, height, g_vsync);
    }
  }

  if (g_original_create_device == nullptr) {
    rt::log_line("[d3d] Direct3D_CreateDevice has no trampoline");
    return 0x80004005u;  // E_FAIL
  }
  // Run the XDK device init under the guest TEB (SEH/TLS belong to the guest).
  const uint32_t result = g_original_create_device(adapter, device_type, focus_window, behavior,
                                                   present_params, out_device);
  {
    teb::HostScope host_scope;
    rt::log_line("[d3d] Direct3D_CreateDevice -> hr=%08X device=%08X from %08X", result,
                 GuestDword(out_device), Caller());
  }
  return result;
}

// EV-0069: surface tracking defined below; Clear needs the target that was
// bound by the most recent SetRenderTarget, so it catches the pushbuffer up.


bool InstallOne(const Patch& patch) {
  return WriteJump(patch.va, patch.expect, patch.length, patch.handler, patch.name);
}




bool install(bool vsync) {
  if (g_installed) {
    return true;
  }
  g_vsync = vsync;

  // The first five are the M4 bring-up hooks (fully HLE except CreateDevice);
  // the rest are M7 pass-through instrumentation of the draw path.
  const Patch patches[] = {
      {kDirect3DCreateDevice, kCreateDevicePrologue, sizeof(kCreateDevicePrologue),
       reinterpret_cast<void*>(&HookCreateDevice), "Direct3D_CreateDevice", true},
      {kD3DDeviceClear, kClearPrologue, sizeof(kClearPrologue),
       reinterpret_cast<void*>(&HookClear), "D3DDevice_Clear", false},
      {kD3DDeviceSwap, kStreamPrologue, sizeof(kStreamPrologue),
       reinterpret_cast<void*>(&HookSwap), "D3DDevice_Swap", false},
      {kD3DDeviceBegin, kStreamPrologue, sizeof(kStreamPrologue),
       reinterpret_cast<void*>(&HookBegin), "D3DDevice_Begin", false},
      {kD3DDeviceEnd, kStreamPrologue, sizeof(kStreamPrologue),
       reinterpret_cast<void*>(&HookEnd), "D3DDevice_End", false},
      {kSetRenderStateSimple, kSetStatePrologue, sizeof(kSetStatePrologue),
       reinterpret_cast<void*>(&HookSetRenderState), "SetRenderState", true},
      {kSetTexture, kSetTexturePrologue, sizeof(kSetTexturePrologue),
       reinterpret_cast<void*>(&HookSetTexture), "SetTexture", true},
      {kSetStreamSource, kSetStreamPrologue, sizeof(kSetStreamPrologue),
       reinterpret_cast<void*>(&HookSetStreamSource), "SetStreamSource", true},
      {kSetIndices, kSetIndicesPrologue, sizeof(kSetIndicesPrologue),
       reinterpret_cast<void*>(&HookSetIndices), "SetIndices", true},
      {kSetVertexShader, kSetVsPrologue, sizeof(kSetVsPrologue),
       reinterpret_cast<void*>(&HookSetVertexShader), "SetVertexShader", true},
      {kSetPixelShader, kSetPsPrologue, sizeof(kSetPsPrologue),
       reinterpret_cast<void*>(&HookSetPixelShader), "SetPixelShader", true},
      {kDrawVertices, kDrawPrologue, sizeof(kDrawPrologue),
       reinterpret_cast<void*>(&HookDrawVertices), "DrawVertices", true},
      {kDrawIndexedVertices, kDrawIndexedPrologue, sizeof(kDrawIndexedPrologue),
       reinterpret_cast<void*>(&HookDrawIndexedVertices), "DrawIndexedVertices", true},
      {kSetScissors, kScissorsPrologue, sizeof(kScissorsPrologue),
       reinterpret_cast<void*>(&HookSetScissors), "SetScissors", true},
      {kSetRenderTarget, kRenderTargetPrologue, sizeof(kRenderTargetPrologue),
       reinterpret_cast<void*>(&HookSetRenderTarget), "SetRenderTarget", true},
      {kCreateVertexShader, kCreateVsPrologue, sizeof(kCreateVsPrologue),
       reinterpret_cast<void*>(&HookCreateVertexShader), "CreateVertexShader", true},
      {kCreatePixelShader, kCreatePsPrologue, sizeof(kCreatePsPrologue),
       reinterpret_cast<void*>(&HookCreatePixelShader), "CreatePixelShader", true},
      {kSetViewport, kViewportPrologue, sizeof(kViewportPrologue),
       reinterpret_cast<void*>(&HookSetViewport), "SetViewport", true},
      {kSetVsConstant1, kVsConstant1Prologue, sizeof(kVsConstant1Prologue),
       reinterpret_cast<void*>(&HookSetVsConstant1), "SetVSConst1", true},
      {kSetVsConstantN, kVsConstantNPrologue, sizeof(kVsConstantNPrologue),
       reinterpret_cast<void*>(&HookSetVsConstantN), "SetVSConstN", true},
  };
  constexpr size_t kCorePatches = 5;
  constexpr size_t kDrawPatches = 10;

  uint32_t patched = 0;
  uint32_t instrumented = 0;
  uint32_t captured = 0;
  for (size_t i = 0; i < sizeof(patches) / sizeof(patches[0]); ++i) {
    const Patch& patch = patches[i];
    // The trampoline must be copied from the pristine prologue: WriteJump below
    // overwrites the first bytes with E9.
    if (patch.call_through && TrampolineFor(patch.va) == nullptr) {
      void* const trampoline = BuildTrampoline(patch.va, patch.length);
      if (trampoline == nullptr) {
        rt::log_line("[d3d] %s trampoline unavailable; skipping its hook", patch.name);
        continue;
      }
      if (patch.va == kDirect3DCreateDevice) {
        g_original_create_device = reinterpret_cast<CreateDeviceFn>(trampoline);
        rt::log_line("[d3d] CreateDevice trampoline at %p", trampoline);
      }
    }
    if (!InstallOne(patch)) {
      continue;
    }
    if (i < kCorePatches) {
      ++patched;
    } else if (i < kCorePatches + kDrawPatches) {
      ++instrumented;
    } else {
      ++captured;
    }
  }
  rt::log_line("[d3d] M4 hooks installed: %u/5 (clear+present via D3D9, vsync=%u)", patched,
               vsync ? 1u : 0u);
  rt::log_line("[d3d] M7 draw hooks installed: %u/10 (pass-through instrumentation)", instrumented);
  rt::log_line("[d3d] M7 shader-capture hooks installed: %u/5", captured);
  g_installed = patched == 5;
  if (g_installed && g_vblank_thread == nullptr) {
    // EV-0046: stand in for the kernel miniport's per-refresh interrupt.
    g_vblank_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_vblank_thread = CreateThread(nullptr, 0, VblankThreadProc, nullptr, 0, nullptr);
    rt::log_line("[d3d] vblank thread id=%lu",
                 g_vblank_thread != nullptr ? GetThreadId(g_vblank_thread) : 0ul);
  }
  return g_installed;
}

// EV-0225: public entry for the runtime exit paths.
void stop_vblank() {
  StopVblank();
}



Stats& stats() {
  return g_stats;
}


}  // namespace d3d8
