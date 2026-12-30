// Guest memory layout: EV-0019 (source_code/06_recomp/loader_memory.md).
#include "runtime/guest_memory.h"

#include <windows.h>
#include <intrin.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <vector>

#include "runtime/log.h"

namespace guest {
namespace {

size_t RoundUp(size_t value, size_t alignment) {
  return (value + alignment - 1) & ~(alignment - 1);
}

void DumpRegions(uint32_t from, uint32_t to) {
  uint32_t address = from;
  while (address < to) {
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(address)), &info,
                     sizeof(info)) != sizeof(info)) {
      rt::log_line("[mem]   %08X: VirtualQuery failed (err=%lu)", address, GetLastError());
      return;
    }
    const uint32_t region_base = static_cast<uint32_t>(
        reinterpret_cast<uintptr_t>(info.BaseAddress));
    const uint32_t region_size = static_cast<uint32_t>(info.RegionSize);
    wchar_t mapped[MAX_PATH] = L"";
    if (info.State == MEM_COMMIT && info.Type == MEM_MAPPED) {
      GetMappedFileNameW(GetCurrentProcess(), info.BaseAddress, mapped, MAX_PATH);
    }
    rt::log_line("[mem]   %08X-%08X state=%lX type=%lX protect=%lX file=%ls", region_base,
                 region_base + region_size, info.State, info.Type, info.Protect, mapped);
    address = region_base + region_size;
    if (region_size == 0) {
      break;
    }
  }
}
// A CRITICAL_SECTION, not std::mutex: an armed-VEH longjmp out of a faulting guest body can
// abandon the lock while held by this thread. std::mutex then throws std::system_error
// (E06D7363, error 5) on the next same-thread lock; a CRITICAL_SECTION stays owned by the
// thread and re-enters, and EnterCriticalSection never throws.
struct ArenaLock {
  CRITICAL_SECTION cs;
  ArenaLock() { InitializeCriticalSectionAndSpinCount(&cs, 400); }
  ~ArenaLock() { DeleteCriticalSection(&cs); }
  ArenaLock(const ArenaLock&) = delete;
  ArenaLock& operator=(const ArenaLock&) = delete;
};
ArenaLock& arena_lock() {
  static ArenaLock lock;
  return lock;
}
struct LockGuard {
  CRITICAL_SECTION* cs;
  explicit LockGuard(CRITICAL_SECTION* section) : cs(section) { EnterCriticalSection(cs); }
  ~LockGuard() { LeaveCriticalSection(cs); }
  LockGuard(const LockGuard&) = delete;
  LockGuard& operator=(const LockGuard&) = delete;
};
uint32_t g_arena_cursor = 0;
uint32_t g_arena_end = 0;

}  // namespace

bool map_image(uint32_t size_image) {
  const size_t size = RoundUp(size_image, 0x1000);
  void* const base = reinterpret_cast<void*>(static_cast<uintptr_t>(kImageBase));
  const HMODULE self = GetModuleHandleW(nullptr);

  // The host EXE is linked at the guest base and its ASM pad makes the PE loader
  // reserve the guest range up front (src/runtime/guestpad.asm). In that layout
  // the range is already committed as MEM_IMAGE and pre_main has made it RWX.
  MEMORY_BASIC_INFORMATION info{};
  if (VirtualQuery(base, &info, sizeof(info)) == sizeof(info) &&
      info.AllocationBase == self &&
      reinterpret_cast<uintptr_t>(info.BaseAddress) == static_cast<uintptr_t>(kImageBase)) {
    const uint32_t lfanew = *reinterpret_cast<const uint32_t*>(
        static_cast<uintptr_t>(kImageBase + 0x3C));
    uint32_t host_image = 0;
    if (lfanew >= 0x40 && lfanew < 0x400 &&
        std::memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(kImageBase + lfanew)),
                    "PE\0\0", 4) == 0) {
      host_image = *reinterpret_cast<const uint32_t*>(
          static_cast<uintptr_t>(kImageBase + lfanew + 0x50));
    }
    if (host_image >= size) {
      rt::log_line("[mem] guest range reserved by host image at %08X (SizeOfImage=%X, "
                   "guest=%zX)",
                   kImageBase, host_image, size);
      return true;
    }
    rt::log_line("[mem] host image at %08X too small for guest image: SizeOfImage=%X "
                 "guest=%zX",
                 kImageBase, host_image, size);
    return false;
  }

  void* allocated = VirtualAlloc(base, size, MEM_RESERVE | MEM_COMMIT,
                                 PAGE_EXECUTE_READWRITE);
  if (allocated == nullptr ||
      reinterpret_cast<uintptr_t>(allocated) != static_cast<uintptr_t>(kImageBase)) {
    const DWORD err = GetLastError();
    rt::log_line("[mem] VirtualAlloc(image) at %08X size %zX failed (err=%lu, got=%p)",
                 kImageBase, size, err, allocated);
    rt::log_line("[mem] host exe=%p stack=%08X", self, __readfsdword(0x04));
    DumpRegions(0, 0x600000);
    return false;
  }
  rt::log_line("[mem] image mapped at %08X size %zX", kImageBase, size);
  return true;
}

bool map_arena() {
  // EV-0042: the arena is one pagefile-backed section mapped at three bases, so
  // the Xbox physical aliases (0x80000000 cached, 0xA0000000 uncached) address
  // the same bytes as the arena VA: alias = base + (arena_va - kArenaBase) =
  // base | (arena_va & 0x0FFFFFFF), which is exactly the guest's formula.
  const HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr,
                                            PAGE_EXECUTE_READWRITE, 0, kArenaSize,
                                            nullptr);
  if (section == nullptr) {
    rt::log_line("[mem] CreateFileMapping(arena) size %zX failed (err=%lu)", kArenaSize,
                 GetLastError());
    return false;
  }
  struct View {
    uint32_t base;
    const char* name;
  };
  const View views[] = {
      {kArenaBase, "arena"},
      {kCachedAliasBase, "cached alias"},
      {kUncachedAliasBase, "uncached alias"},
  };
  for (const View& view : views) {
    void* const wanted = reinterpret_cast<void*>(static_cast<uintptr_t>(view.base));
    // The guest thunk trampolines live in the arena, so the views must be
    // executable; FILE_MAP_ALL_ACCESS alone yields PAGE_READWRITE here.
    void* const mapped = MapViewOfFileEx(
        section, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, kArenaSize, wanted);
    if (mapped == nullptr || reinterpret_cast<uintptr_t>(mapped) != view.base) {
      const DWORD err = GetLastError();
      rt::log_line("[mem] MapViewOfFileEx(%s) at %08X size %zX failed (err=%lu, got=%p)",
                   view.name, view.base, kArenaSize, err, mapped);
      if (mapped != nullptr) {
        UnmapViewOfFile(mapped);
      }
      CloseHandle(section);
      return false;
    }
    rt::log_line("[mem] guest %s at %08X size %zX", view.name, view.base, kArenaSize);
  }
  // Views keep the section alive; the handle is no longer needed.
  CloseHandle(section);
  // EV-0035: the D3D fence stores to 0x80000000 directly; that page is the alias
  // of arena offset 0, which the bump allocator never hands out.
  g_arena_cursor = kArenaBase + kArenaGuardSize;
  g_arena_end = kArenaBase + kArenaSize;
  return true;
}

uint32_t to_physical(uint32_t va) {
  if (va >= kArenaBase && static_cast<uint64_t>(va) < kArenaBase + kArenaSize) {
    return va - kArenaBase;
  }
  if ((va >= kCachedAliasBase &&
       static_cast<uint64_t>(va) < kCachedAliasBase + kArenaSize) ||
      (va >= kUncachedAliasBase &&
       static_cast<uint64_t>(va) < kUncachedAliasBase + kArenaSize)) {
    return va & 0x0FFFFFFFu;
  }
  return va;  // image/BSS is identity-mapped
}

uint32_t canonical(uint32_t va) {
  if (va >= kArenaBase && static_cast<uint64_t>(va) < kArenaBase + kArenaSize) {
    return va;
  }
  if (va >= kCachedAliasBase && static_cast<uint64_t>(va) < kCachedAliasBase + kArenaSize) {
    return va - kCachedAliasBase + kArenaBase;
  }
  if (va >= kUncachedAliasBase &&
      static_cast<uint64_t>(va) < kUncachedAliasBase + kArenaSize) {
    return va - kUncachedAliasBase + kArenaBase;
  }
  return 0;
}

uint32_t alloc(size_t size, size_t align) {
  if (align == 0) {
    align = 16;
  }
  LockGuard lock(&arena_lock().cs);
  const uint32_t aligned = static_cast<uint32_t>(RoundUp(g_arena_cursor, align));
  const uint32_t next = aligned + static_cast<uint32_t>(RoundUp(size, 16));
  if (next > g_arena_end) {
    rt::log_line("[mem] arena exhausted (need %zX at %08X)", size, aligned);
    return 0;
  }
  g_arena_cursor = next;
  return aligned;
}

bool range_writable(uint32_t va, size_t size) {
  return va >= kImageBase && static_cast<uint64_t>(va) + size <= 0x7FFE0000ull;
}

bool read_cstring(uint32_t va, char* out, size_t out_size) {
  if (va == 0 || out_size == 0) {
    return false;
  }
  const char* src = ptr<const char>(va);
  for (size_t i = 0; i + 1 < out_size; ++i) {
    out[i] = src[i];
    if (src[i] == '\0') {
      return true;
    }
  }
  out[out_size - 1] = '\0';
  return false;
}

void dump_regions(uint32_t from, uint32_t to) {
  DumpRegions(from, to);
}

namespace {

// Return-address keyed counters for VirtualQuery callers. Hot-path checks were
// suspected of flooding the VAD walk (EIP sampler: ~35% of the render thread
// inside ZwQueryVirtualMemory); this names the offender without per-call logs.
struct VqSlot {
  std::atomic<uintptr_t> ra{0};
  std::atomic<uint64_t> count{0};
};
VqSlot g_vq_slots[256];

}  // namespace

size_t query_memory_info(void* address, void* mbi, size_t len) {
  const SIZE_T result =
      VirtualQuery(address, static_cast<MEMORY_BASIC_INFORMATION*>(mbi),
                   static_cast<SIZE_T>(len));
  const uintptr_t key = reinterpret_cast<uintptr_t>(_ReturnAddress());
  size_t slot = (key >> 4) * 2654435761u >> 24;
  slot &= 255;
  for (int probe = 0; probe < 16; ++probe) {
    VqSlot& s = g_vq_slots[(slot + probe) & 255];
    const uintptr_t current = s.ra.load(std::memory_order_relaxed);
    if (current == key) {
      s.count.fetch_add(1, std::memory_order_relaxed);
      return result;
    }
    if (current == 0) {
      uintptr_t expected = 0;
      if (s.ra.compare_exchange_strong(expected, key,
                                       std::memory_order_relaxed)) {
        s.count.fetch_add(1, std::memory_order_relaxed);
        return result;
      }
    }
  }
  return result;
}

void vq_report() {
  std::vector<std::pair<uint64_t, uintptr_t>> top;
  top.reserve(256);
  for (const VqSlot& s : g_vq_slots) {
    const uint64_t n = s.count.load(std::memory_order_relaxed);
    if (n != 0) {
      top.emplace_back(n, s.ra.load(std::memory_order_relaxed));
    }
  }
  std::sort(top.begin(), top.end(),
            [](const auto& a, const auto& b) { return a.first > b.first; });
  for (size_t i = 0; i < top.size() && i < 12; ++i) {
    rt::log_line("[vq] caller=%p count=%llu", reinterpret_cast<void*>(top[i].second),
                 static_cast<unsigned long long>(top[i].first));
  }
}

}  // namespace guest
