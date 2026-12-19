#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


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
uint32_t __stdcall HookCreateVertexShader(uint32_t declaration, uint32_t function,
                                          uint32_t out_handle, uint32_t usage) {
  const uint32_t call = ++g_stats.create_vertex_shader_calls;
  if (call <= 16) {
    {
      teb::HostScope host_scope;
      const uint32_t header = PlausibleGuestPointer(function) ? GuestDword(function) : 0;
      rt::log_line("[d3d] CreateVertexShader #%u decl=%08X func=%08X sig=%04X dwords=%u "
                   "out=%08X usage=%08X from %08X",
                   call, declaration, function, header & 0xFFFFu, header >> 16, out_handle, usage,
                   Caller());
    }
    if (PlausibleGuestPointer(declaration)) {
      LogDwords("VSDECL", declaration, 16);
    }
    if (PlausibleGuestPointer(function)) {
      LogDwords("VSFUNC", function, 64);
    }
  }
  using Fn = uint32_t(__stdcall*)(uint32_t, uint32_t, uint32_t, uint32_t);
  const uint32_t result = reinterpret_cast<Fn>(TrampolineFor(kCreateVertexShader))(
      declaration, function, out_handle, usage);
  if (call <= 16) {
    teb::HostScope host_scope;
    const uint32_t handle = GuestDword(out_handle);
    const uint32_t object = handle & ~1u;
    rt::log_line("[d3d] CreateVertexShader #%u -> hr=%08X handle=%08X obj=%08X dwords=[%08X %08X "
                 "%08X %08X %08X %08X %08X %08X]",
                 call, result, handle, object, GuestObjectDword(object, 0),
                 GuestObjectDword(object, 4), GuestObjectDword(object, 8),
                 GuestObjectDword(object, 0xC), GuestObjectDword(object, 0x10),
                 GuestObjectDword(object, 0x14), GuestObjectDword(object, 0x18),
                 GuestObjectDword(object, 0x1C));
    if (PlausibleGuestPointer(object)) {
      // 0x114 bytes: header, 16 declaration slots (object+0x14+16*slot), padding.
      LogDwords("VSOBJ", object, 69);
      // The assembled instruction stream starts at +0x114 (0x369811).
      LogDwords("VSCODE", object + 0x114, 64);
    }
  }
  return result;
}



uint32_t __stdcall HookCreatePixelShader(uint32_t function, uint32_t out_handle) {
  const uint32_t call = ++g_stats.create_pixel_shader_calls;
  if (call <= 16) {
    {
      teb::HostScope host_scope;
      rt::log_line("[d3d] CreatePixelShader #%u func=%08X out=%08X from %08X", call, function,
                   out_handle, Caller());
    }
    if (PlausibleGuestPointer(function)) {
      LogDwords("PSFUNC", function, 0x3C);
    }
  }
  using Fn = uint32_t(__stdcall*)(uint32_t, uint32_t);
  const uint32_t result = reinterpret_cast<Fn>(TrampolineFor(kCreatePixelShader))(function,
                                                                                   out_handle);
  if (call <= 16) {
    teb::HostScope host_scope;
    const uint32_t handle = GuestDword(out_handle);
    const uint32_t object = handle & ~3u;
    rt::log_line("[d3d] CreatePixelShader #%u -> hr=%08X handle=%08X obj=%08X dwords=[%08X %08X "
                 "%08X %08X %08X %08X]",
                 call, result, handle, object, GuestObjectDword(object, 0),
                 GuestObjectDword(object, 4), GuestObjectDword(object, 8),
                 GuestObjectDword(object, 0xC), GuestObjectDword(object, 0x10),
                 GuestObjectDword(object, 0x14));
    if (PlausibleGuestPointer(object)) {
      LogDwords("PSCODE", object + 0xC, 0x3C);
    }
  }
  return result;
}

// EV-0054: D3DVIEWPORT8 is {DWORD x, y, width, height; float minz, maxz}
// (0x3664xx reads the pointer at +0, +4, +0x10, +0x14). The menu's vertex
// shader outputs pixel-space positions, so this transform is what turns them
// into NDC for the host.


// Vertex-shader constant file (c0..c191). The guest never keeps a shadow: the
// only record of a constant write is the pushbuffer packet it emits, so the
// HLE keeps its own shadow here.

void CaptureVsConstants(uint32_t first, const float* values, uint32_t count) {
  if (first >= kMaxVsConstants) {
    return;
  }
  // EV-0156: `values` is a guest pointer (identity-mapped). The game uploads
  // constant blocks that sit at the top of a guest stack; a count that runs
  // past the committed stack end faulted the process (play.log 0B740000).
  // Clamp the copy to the committed region instead of trusting `count`.
  // The arena (and its 0x80000000/0xA0000000 aliases) is one fully-committed
  // section - DecommitRange only zeroes, it never VirtualFrees - so an arena
  // pointer needs no VAD walk. The VQ probe showed this path issuing ~50k
  // VirtualQuery calls/sec (~35% of the render thread).
  const uint32_t va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(values));
  size_t readable = 0;
  uint32_t arena_remaining = 0;
  if (va >= guest::kArenaBase &&
      static_cast<uint64_t>(va) < guest::kArenaBase + guest::kArenaSize) {
    arena_remaining = guest::kArenaBase + guest::kArenaSize - va;
  } else if ((va >= guest::kCachedAliasBase &&
              static_cast<uint64_t>(va) < guest::kCachedAliasBase + guest::kArenaSize) ||
             (va >= guest::kUncachedAliasBase &&
              static_cast<uint64_t>(va) < guest::kUncachedAliasBase + guest::kArenaSize)) {
    arena_remaining = guest::kArenaSize - (va & 0x0FFFFFFFu);
  }
  if (arena_remaining != 0) {
    readable = arena_remaining;
  } else {
    // Non-arena sources (guest stacks are host stacks, .data staging buffers)
    // still pay a VAD walk per upload - ~88k/sec measured. The committed
    // region behind a pointer is stable for the process lifetime in practice
    // (same reasoning as GuestReadablePageCached), so cache page->remaining.
    const uint32_t page = va >> 12;
    const uint32_t slot = (page * 2654435761u) >> 23;
    // Entry packs page<<32 | region_end; readable = region_end - va (the
    // MBI math BaseAddress+RegionSize-va collapses to the same value).
    static std::atomic<uint64_t> s_region_cache[512];
    uint64_t entry = s_region_cache[slot].load(std::memory_order_relaxed);
    if ((entry >> 32) == page) {
      const uint32_t end = static_cast<uint32_t>(entry & 0xFFFFFFFFull);
      readable = end > va ? end - va : 0;
    } else {
      MEMORY_BASIC_INFORMATION mbi{};
      if (guest::query_memory_info(reinterpret_cast<void*>(static_cast<uintptr_t>(va)), &mbi,
                                   sizeof(mbi)) != 0 &&
          mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0) {
        const uint32_t end = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(mbi.BaseAddress)) +
                            static_cast<uint32_t>(mbi.RegionSize);
        readable = end > va ? end - va : 0;
        s_region_cache[slot].store((static_cast<uint64_t>(page) << 32) | end,
                                   std::memory_order_relaxed);
      }
    }
  }
  const uint32_t requested = std::min(count, kMaxVsConstants - first);
  const uint32_t n = static_cast<uint32_t>(std::min<size_t>(requested, readable / 16));
  if (n != requested) {
    static uint32_t clamped_logged = 0;
    if (clamped_logged++ < 8) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] SetVSConst clamped: first=c%u count=%u readable=%zu bytes "
                   "(va=%08X)", first, count, readable, va);
    }
  }
  if (n == 0) {
    return;
  }
  bool first_write = false;
  for (uint32_t i = 0; i < n; ++i) {
    std::memcpy(g_vs_const[first + i], values + i * 4, 4 * sizeof(float));
    g_vs_const_fast[first + i] = true;
    if (!g_vs_const_written[first + i]) {
      g_vs_const_written[first + i] = true;
      first_write = true;
    }
  }
  if (first_write && g_vs_const_logged < 32) {
    ++g_vs_const_logged;
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetVSConst n=%u first=c%u [%g %g %g %g]", n, first, g_vs_const[first][0],
                 g_vs_const[first][1], g_vs_const[first][2], g_vs_const[first][3]);
  }
  static uint32_t high_logged = 0;
  if (first >= 48 && high_logged < 40) {
    ++high_logged;
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetVSConst-high n=%u first=c%u [%g %g %g %g] from %08X", n, first,
                 g_vs_const[first][0], g_vs_const[first][1], g_vs_const[first][2],
                 g_vs_const[first][3], Caller());
  }
}



void __fastcall HookSetVsConstant1(uint32_t index, const float* value) {
  if (value != nullptr) {
    CaptureVsConstants(index, value, 1);
  }
  using Fn = void(__fastcall*)(uint32_t, const float*);
  reinterpret_cast<Fn>(TrampolineFor(kSetVsConstant1))(index, value);
}



void __fastcall HookSetVsConstantN(uint32_t index, const float* values, uint32_t count) {
  if (values != nullptr && count != 0) {
    // EV-0157: the caller passes count in DWORDS (call site does
    // `count_float4 << 2`), and the driver MOVSD-copies that many dwords.
    // Capturing `count` as float4 registers wrote 4x too many constants and
    // polluted g_vs_const with out-of-bounds guest data past each block.
    CaptureVsConstants(index, values, count / 4);
  }
  using Fn = void(__fastcall*)(uint32_t, const float*, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetVsConstantN))(index, values, count);
}


}  // namespace d3d8
