#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


uint32_t GuestDword(uint32_t va) {
  return va != 0 ? guest::ref<uint32_t>(va) : 0;
}

// Reads a dword out of a guest object only when the object pointer is in guest
// RAM. Handles are not always pointers (a vertex shader handle is an FVF code
// unless bit 0 is set), so anything below the image base is treated as absent
// instead of faulting at 0x4/0x20/... .


// Reads a dword out of a guest object only when the object pointer is in guest
// RAM. Handles are not always pointers (a vertex shader handle is an FVF code
// unless bit 0 is set), so anything below the image base is treated as absent
// instead of faulting at 0x4/0x20/... .
bool PlausibleGuestPointer(uint32_t va) {
  return va >= guest::kImageBase && va < guest::kMmioBase;
}



uint32_t GuestObjectDword(uint32_t object, uint32_t offset) {
  return PlausibleGuestPointer(object) ? GuestDword(object + offset) : 0;
}

// EV-0228 confirms EV-0051: D3DDevice_SetVertexShader (0x369D90) takes the
// object as `handle - 1` when bit 0 is set (`test bl,1` / `lea edi,[ebx-1]`),
// and treats a bit0-clear argument as an FVF code fed through its static
// default object 0x377F28 (no shader object to decode).
uint32_t ShaderDataBase(uint32_t handle) {
  return (handle & 1u) != 0 ? (handle & ~1u) : 0;
}

// VirtualQuery is enough: emulated MMIO and unmapped holes report uncommitted,
// so a diagnostic dump never takes the access-violation path.


// VirtualQuery is enough: emulated MMIO and unmapped holes report uncommitted,
// so a diagnostic dump never takes the access-violation path.
bool GuestReadable(uint32_t va, size_t size) {
  MEMORY_BASIC_INFORMATION mbi{};
  if (guest::query_memory_info(reinterpret_cast<void*>(static_cast<uintptr_t>(va)), &mbi, sizeof(mbi)) == 0) {
    return false;
  }
  if (mbi.State != MEM_COMMIT) {
    return false;
  }
  const DWORD protect = mbi.Protect & 0xFF;
  if (protect == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD) != 0) {
    return false;
  }
  const SIZE_T available = mbi.RegionSize - (va - static_cast<uint32_t>(
      reinterpret_cast<uintptr_t>(mbi.BaseAddress)));
  return size <= available;
}

// BF2MC_PROF showed VirtualQuery dominating SubmitDraw (~66us/draw): the VAD
// walk is a syscall and the guest's many reserved views make it expensive.
// Hot-path callers only need a stable verdict - guest heap/arena pages stay
// committed for the lifetime of the objects drawn from them - so cache the
// result per 4K page (first and last page of the range).


bool GuestReadablePageCached(uint32_t va) {
  // Fast path: the guest arena is one fully-committed reservation, so any
  // page inside it is readable without a VirtualQuery VAD walk. Vertex
  // streams live here; the 512-entry cache was thrashing on them (~5us/draw).
  if (va >= guest::kArenaBase && va < guest::kArenaBase + guest::kArenaSize) {
    return true;
  }
  const uint32_t page = va >> 12;
  const uint32_t slot = (page * 2654435761u) >> 23;
  ReadableCacheEntry& e = g_readable_cache[slot];
  if (e.page == page) {
    return e.ok != 0;
  }
  const bool ok = GuestReadable(va, 1);
  e.page = page;
  e.ok = ok ? 1 : 0;
  return ok;
}



bool GuestReadableCached(uint32_t va, size_t size) {
  if (size == 0) {
    return true;
  }
  return GuestReadablePageCached(va) &&
         GuestReadablePageCached(va + static_cast<uint32_t>(size - 1));
}

// EV-0052: diagnostic hex dump of a guest region (8 dwords per line). Used to
// capture shader objects, vertex streams and texture headers into the trace.


// EV-0052: diagnostic hex dump of a guest region (8 dwords per line). Used to
// capture shader objects, vertex streams and texture headers into the trace.
void LogDwords(const char* label, uint32_t va, uint32_t count) {
  if (!GuestReadable(va, count * 4)) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] %s %08X unreadable (%u dwords)", label, va, count);
    return;
  }
  teb::HostScope host_scope;
  for (uint32_t i = 0; i < count; i += 8) {
    char line[320];
    int written = std::snprintf(line, sizeof(line), "[d3d] %s %08X:", label, va + i * 4);
    for (uint32_t j = 0; j < 8 && i + j < count; ++j) {
      written += std::snprintf(line + written, sizeof(line) - static_cast<size_t>(written),
                               " %08X", guest::ref<uint32_t>(va + (i + j) * 4));
    }
    rt::log_line("%s", line);
  }
}



const char* FvfText(uint32_t fvf, char* buffer, size_t size) {
  const char* pos = (fvf & 0x004u) != 0   ? "XYZRHW"
                    : (fvf & 0x002u) != 0 ? "XYZ"
                                          : "none";
  const uint32_t tex_count = (fvf >> 8) & 0xFu;
  std::snprintf(buffer, size, "fvf=%08X pos=%s normal=%u psize=%u diffuse=%u spec=%u tex=%u",
                fvf, pos, (fvf & 0x010u) != 0 ? 1u : 0u, (fvf & 0x020u) != 0 ? 1u : 0u,
                (fvf & 0x040u) != 0 ? 1u : 0u, (fvf & 0x080u) != 0 ? 1u : 0u, tex_count);
  return buffer;
}

// EV-0046: virtual vblank. The kernel miniport would normally call the device
// callback once per screen refresh; our HLE has to drive it, otherwise the
// engine's render thread waits forever on the event the callback signals.


}  // namespace d3d8
