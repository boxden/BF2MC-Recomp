#include "runtime/kernel_hle_internal.h"

namespace hle {


DWORD WINAPI ApuPumpThread(void*) {
  rt::log_line("[apu] GP-DSP pump running tid=%lu", GetCurrentThreadId());
  for (;;) {
    if (g_apu_stop != nullptr) {
      const DWORD wait = WaitForSingleObject(g_apu_stop, 1);
      if (wait == WAIT_OBJECT_0 || wait == WAIT_FAILED) {
        break;
      }
    } else {
      Sleep(1);
    }
    std::lock_guard<std::mutex> lock(g_apu_mutex);
    for (ApuPage& entry : g_apu_pages) {
      uint32_t& mailbox = guest::ref<uint32_t>(entry.page + kApuMailboxOffset);
      if (mailbox != kApuBatchMarker) {
        continue;
      }
      mailbox = 0;
      ++entry.kicks;
      if (entry.kicks <= 4 || (entry.kicks % 1024) == 0) {
        rt::log_line("[apu] GP-DSP kick %08X consumed #%u idx=%u/%u first=%08X",
                     entry.page + kApuMailboxOffset, entry.kicks,
                     guest::ref<uint32_t>(entry.page + 0x804),
                     guest::ref<uint32_t>(entry.page + 0x80C),
                     guest::ref<uint32_t>(entry.page + 0x818));
      }
    }
  }
}



void RegisterApuPage(uint32_t va) {
  // EV-0042: callers may pass the arena VA or one of its physical aliases; the
  // pump works on the canonical arena address, which is the same memory.
  const uint32_t arena_va = guest::canonical(va);
  if (arena_va == 0) {
    return;
  }
  const uint32_t page = arena_va & ~0xFFFu;
  std::call_once(g_apu_once, [] {
    g_apu_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_apu_thread = CreateThread(nullptr, 0, ApuPumpThread, nullptr, 0, nullptr);
    rt::log_line("[apu] GP-DSP pump thread %p tid=%lu", g_apu_thread,
                 g_apu_thread != nullptr ? GetThreadId(g_apu_thread) : 0u);
  });
  std::lock_guard<std::mutex> lock(g_apu_mutex);
  for (const ApuPage& known : g_apu_pages) {
    if (known.page == page) {
      return;
    }
  }
  g_apu_pages.push_back(ApuPage{page, 0});
}

// 1 arg: push esi (0x1000) at 0x11F79 before call [0x3C8008].


// 1 arg: push esi (0x1000) at 0x11F79 before call [0x3C8008].
uint32_t __stdcall K_MmAllocateContiguousMemory(uint32_t size) {
  teb::HostScope host_scope;
  LogCall("MmAllocateContiguousMemory", size);
  return guest::alloc(size, 0x1000);
}

// 5 args: size, lowest, highest, alignment, protection (call site 0x17274).


// 5 args: size, lowest, highest, alignment, protection (call site 0x17274).
uint32_t __stdcall K_MmAllocateContiguousMemoryEx(uint32_t size, uint32_t low,
                                                  uint32_t high, uint32_t alignment,
                                                  uint32_t protection) {
  teb::HostScope host_scope;
  LogCall("MmAllocateContiguousMemoryEx", size, low, high, alignment, protection);
  return guest::alloc(size, alignment == 0 ? 0x1000 : alignment);
}



void __stdcall K_MmFreeContiguousMemory(uint32_t ptr) {
  teb::HostScope host_scope;
  LogCall("MmFreeContiguousMemory", ptr);
}



uint32_t __stdcall K_MmQueryAllocationSize(uint32_t ptr) {
  teb::HostScope host_scope;
  LogCall("MmQueryAllocationSize", ptr);
  (void)ptr;
  return 0;
}



uint64_t __stdcall K_MmGetPhysicalAddress(uint32_t ptr) {
  teb::HostScope host_scope;
  LogCall("MmGetPhysicalAddress", ptr);
  RegisterApuPage(ptr);  // EV-0033: pages the driver hands to the GP-DSP
  // EV-0042: DMA blocks live in the arena, whose guest physical address 0 is
  // kArenaBase. The driver stores the result and later rebuilds aliases with
  // `phys | 0x80000000` / `phys | 0xA0000000`, so it must not be the VA.
  return guest::to_physical(ptr);
}



void __stdcall K_MmPersistContiguousMemory(uint32_t ptr, uint32_t size, uint32_t persist) {
  teb::HostScope host_scope;
  LogCall("MmPersistContiguousMemory", ptr, size, persist);
}



uint32_t __stdcall K_MmQueryAddressProtect(uint32_t ptr) {
  teb::HostScope host_scope;
  LogCall("MmQueryAddressProtect", ptr);
  (void)ptr;
  return 4;  // PAGE_READWRITE
}



void __stdcall K_MmSetAddressProtect(uint32_t ptr, uint32_t size, uint32_t protect) {
  teb::HostScope host_scope;
  LogCall("MmSetAddressProtect", ptr, size, protect);
}



uint32_t __stdcall K_MmClaimGpuInstanceMemory(uint32_t size, uint32_t out_size) {
  teb::HostScope host_scope;
  LogCall("MmClaimGpuInstanceMemory", size, out_size);
  return 0;
}

// EV-0040: commit/decommit semantics for the guest heap manager. The shader
// heap creation routine at 0x13D5F reserves a 1 MiB region once and then
// cycles 0x9000 chunks inside it through NtAllocateVirtualMemory type 0x1000
// (MEM_COMMIT, site 0x13DBA) and NtFreeVirtualMemory type 0x4000
// (MEM_DECOMMIT, site 0x13F44). Windows zero-fills pages on commit after a
// decommit; the arena here is never unmapped, so a re-committed chunk would
// keep stale heap headers and the allocator later walks a block that is in no
// bin (fault at 0x14990 while coalescing). Track decommitted ranges and zero
// the pages when they are committed again.


void ZeroPages(uint32_t start, uint32_t end) {
  if (end > start && end <= guest::kArenaBase + guest::kArenaSize) {
    std::memset(reinterpret_cast<void*>(static_cast<uintptr_t>(start)), 0,
                static_cast<size_t>(end - start));
  }
}



uint32_t PageStart(uint32_t va) {
  return va & ~0xFFFu;
}



uint32_t PageEnd(uint32_t va, uint32_t size) {
  return static_cast<uint32_t>((static_cast<uint64_t>(va) + size + 0xFFFu) & ~0xFFFull);
}



void AddRange(std::vector<PageRange>& ranges, uint32_t lo, uint32_t hi) {
  std::vector<PageRange> merged;
  for (const PageRange& range : ranges) {
    if (range.end < lo || range.start > hi) {
      merged.push_back(range);
    } else {
      lo = std::min(lo, range.start);
      hi = std::max(hi, range.end);
    }
  }
  merged.push_back({lo, hi});
  ranges.swap(merged);
}

void DecommitRange(uint32_t base, uint32_t size) {
  const uint32_t start = PageStart(base);
  const uint32_t end = PageEnd(base, size);
  if (end <= start) {
    return;
  }
  ZeroPages(start, end);
  std::lock_guard<std::mutex> lock(g_commit_mutex);
  AddRange(g_decommitted, start, end);
}

// EV-0224: a reservation is MEM_RESERVE until committed page ranges are cut out
// of g_decommitted, exactly the reverse of DecommitRange.
void ReserveRange(uint32_t base, uint32_t size) {
  const uint32_t start = PageStart(base);
  const uint32_t end = PageEnd(base, size);
  if (end <= start) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_commit_mutex);
  g_reserved.push_back({start, end});
  AddRange(g_decommitted, start, end);
}

void ReleaseReservation(uint32_t base, uint32_t size) {
  const uint32_t start = PageStart(base);
  const uint32_t end = PageEnd(base, size);
  if (end <= start) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_commit_mutex);
  std::vector<PageRange> kept;
  for (const PageRange& range : g_reserved) {
    if (range.start < start || range.end > end) {
      kept.push_back(range);
    }
  }
  g_reserved.swap(kept);
  kept.clear();
  for (const PageRange& range : g_decommitted) {
    if (range.end <= start || range.start >= end) {
      kept.push_back(range);
      continue;
    }
    if (range.start < start) {
      kept.push_back({range.start, start});
    }
    if (range.end > end) {
      kept.push_back({end, range.end});
    }
  }
  g_decommitted.swap(kept);
}

// EV-0224: describe the guest reservation region that contains `address`.
// MEMORY_BASIC_INFORMATION semantics: the run has constant state, so the run is
// bounded by the nearest decommit edge on either side. Returns false when the
// address belongs to no tracked reservation (image, stack, untracked arena).
bool QueryReservedRegion(uint32_t address, MEMORY_BASIC_INFORMATION* out) {
  std::lock_guard<std::mutex> lock(g_commit_mutex);
  for (const PageRange& reservation : g_reserved) {
    if (address < reservation.start || address >= reservation.end) {
      continue;
    }
    bool reserved_state = false;
    uint32_t run_start = reservation.start;
    uint32_t run_end = reservation.end;
    for (const PageRange& range : g_decommitted) {
      const uint32_t lo = std::max(range.start, reservation.start);
      const uint32_t hi = std::min(range.end, reservation.end);
      if (lo >= hi) {
        continue;
      }
      if (address >= lo && address < hi) {
        run_start = lo;
        run_end = hi;
        reserved_state = true;
        break;
      }
      if (hi <= address) {
        run_start = std::max(run_start, hi);
      } else {
        run_end = std::min(run_end, lo);
      }
    }
    out->BaseAddress = reinterpret_cast<void*>(static_cast<uintptr_t>(run_start));
    out->AllocationBase = reinterpret_cast<void*>(static_cast<uintptr_t>(reservation.start));
    out->AllocationProtect = PAGE_READWRITE;
    out->RegionSize = static_cast<SIZE_T>(run_end - run_start);
    out->State = reserved_state ? MEM_RESERVE : MEM_COMMIT;
    out->Protect = reserved_state ? PAGE_NOACCESS : PAGE_READWRITE;
    out->Type = MEM_PRIVATE;
    return true;
  }
  return false;
}



void CommitRange(uint32_t base, uint32_t size) {
  const uint32_t start = PageStart(base);
  const uint32_t end = PageEnd(base, size);
  if (end <= start) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_commit_mutex);
  // EV-9843: the CRT heap commits page by page; skip the vector rebuild when
  // nothing is decommitted or no decommitted range intersects the commit.
  if (g_decommitted.empty()) {
    return;
  }
  bool overlaps = false;
  for (const PageRange& range : g_decommitted) {
    if (std::max(start, range.start) < std::min(end, range.end)) {
      overlaps = true;
      break;
    }
  }
  if (!overlaps) {
    return;
  }
  std::vector<PageRange> remaining;
  for (const PageRange& range : g_decommitted) {
    const uint32_t lo = std::max(start, range.start);
    const uint32_t hi = std::min(end, range.end);
    if (lo < hi) {
      ZeroPages(lo, hi);
      if (range.start < lo) {
        remaining.push_back({range.start, lo});
      }
      if (hi < range.end) {
        remaining.push_back({hi, range.end});
      }
    } else {
      remaining.push_back(range);
    }
  }
  g_decommitted.swap(remaining);
}



uint32_t __stdcall K_NtAllocateVirtualMemory(uint32_t base_ptr, uint32_t zero_bits,
                                             uint32_t region_ptr, uint32_t type,
                                             uint32_t protect) {
  teb::HostScope host_scope;
  LogCall("NtAllocateVirtualMemory", base_ptr, zero_bits, region_ptr, type);
  (void)zero_bits;
  (void)protect;
  const uint32_t requested = base_ptr != 0 ? guest::ref<uint32_t>(base_ptr) : 0;
  const uint32_t size_in = region_ptr != 0 ? guest::ref<uint32_t>(region_ptr) : 0;
  uint32_t size = size_in;
  uint32_t allocated = 0;
  if (requested == 0) {
    const uint32_t bytes = PageEnd(0, size == 0 ? 0x1000 : size);
    allocated = guest::alloc(bytes, 0x1000);
    size = bytes;
    if (allocated != 0) {
      if (base_ptr != 0) {
        guest::ref<uint32_t>(base_ptr) = allocated;
      }
      if (region_ptr != 0) {
        guest::ref<uint32_t>(region_ptr) = bytes;
      }
    }
  } else {
    // EV-0041: NT commits at page granularity and writes BaseAddress /
    // RegionSize back. The guest heap commits max(chunk,0x9000)+0x50 (first
    // commit 0x9050, site 0x13DBA) and then advances its block grid by
    // *RegionSize (0x132AC, 0x13311, 0x13D91) and places the new tail block
    // at *BaseAddress (0x132AC..0x1334C). Without the rounding the grid keeps
    // the 0x...050 offset, decommit of a whole block leaves a 0x50 tail
    // fragment (0x14037) whose successor is outside the heap, and the next
    // split merges into that phantom block (fault at 0x14990).
    allocated = PageStart(requested);
    const uint32_t end = PageEnd(requested, size);
    size = end - allocated;
    if (base_ptr != 0) {
      guest::ref<uint32_t>(base_ptr) = allocated;
    }
    if (region_ptr != 0) {
      guest::ref<uint32_t>(region_ptr) = size;
    }
  }
  // EV-0224: keep the reservation map the query path walks. The heap reserves
  // 1 MiB (type 0x2000) and then commits chunks inside it (type 0x1000).
  if (allocated != 0) {
    if ((type & 0x2000u) != 0) {  // MEM_RESERVE
      ReserveRange(allocated, size);
    }
    if ((type & 0x1000u) != 0) {  // MEM_COMMIT
      CommitRange(allocated, size);
    }
  }
  rt::log_line("[mem] NtAllocateVirtualMemory req=%08X size=%X type=%X -> %08X size=%X",
               requested, size_in, type, allocated, size);
  return allocated != 0 ? 0u : 0xC0000017u;  // STATUS_NO_MEMORY
}



uint32_t __stdcall K_NtFreeVirtualMemory(uint32_t base_ptr, uint32_t region_ptr,
                                         uint32_t free_type) {
  teb::HostScope host_scope;
  LogCall("NtFreeVirtualMemory", base_ptr, region_ptr, free_type);
  // EV-0041: decommit is page-granular as well; BaseAddress is rounded down
  // and RegionSize up, and both are written back like the real kernel does.
  const uint32_t base_in = base_ptr != 0 ? guest::ref<uint32_t>(base_ptr) : 0;
  const uint32_t size_in = region_ptr != 0 ? guest::ref<uint32_t>(region_ptr) : 0;
  uint32_t base = base_in;
  uint32_t size = size_in;
  if (base_in != 0 && size_in != 0) {
    base = PageStart(base_in);
    size = PageEnd(base_in, size_in) - base;
    if (base_ptr != 0) {
      guest::ref<uint32_t>(base_ptr) = base;
    }
    if (region_ptr != 0) {
      guest::ref<uint32_t>(region_ptr) = size;
    }
  }
  rt::log_line("[mem] NtFreeVirtualMemory base=%08X size=%X type=%X -> %08X/%X", base_in,
               size_in, free_type, base, size);
  if (base != 0 && size != 0 && (free_type & 0x8000u) != 0) {  // MEM_RELEASE
    ReleaseReservation(base, size);
  } else if (base != 0 && size != 0 && (free_type & 0x4000u) != 0) {  // MEM_DECOMMIT
    DecommitRange(base, size);
  }
  return 0;
}

// EV-0224: xboxkrnl's NtQueryVirtualMemory is the two-argument Xbox variant
// (BaseAddress, MemoryInformation), not the six-argument NT one. The only guest
// references are 0x14277 and 0x142C7 inside FUN_000140D8 (process-heap create,
// called from XapiInitProcess 0x1170D); they read BaseAddress (MBI+0x00),
// RegionSize (MBI+0x0C) and State (MBI+0x10) back and branch on the NTSTATUS
// sign. That branch runs only when the heap is created over a fixed base, and
// the title's single caller passes base = 0, so the path is latent here. It is
// bound anyway so the unknown-ordinal fatal stub can never be reached, and it
// answers from the reservation map because the host arena is one 64 MiB view -
// VirtualQuery would report the view base instead of the page-granular guest
// region the heap validates against (0x14287). Everything else falls through to
// the host query (VA spaces are identical).
uint32_t __stdcall K_NtQueryVirtualMemory(uint32_t base_address, uint32_t mbi_ptr) {
  teb::HostScope host_scope;
  LogCall("NtQueryVirtualMemory", base_address, mbi_ptr);
  if (base_address == 0 || mbi_ptr == 0) {
    return 0xC000000Du;  // STATUS_INVALID_PARAMETER
  }
  auto* mbi = guest::ptr<MEMORY_BASIC_INFORMATION>(mbi_ptr);
  if (!QueryReservedRegion(base_address, mbi)) {
    const SIZE_T result =
        VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(base_address)), mbi,
                     sizeof(*mbi));
    if (result != sizeof(*mbi)) {
      static uint32_t failures = 0;
      if (++failures <= 8) {
        rt::log_line("[mem] NtQueryVirtualMemory %08X failed err=%lu", base_address,
                     GetLastError());
      }
      return 0xC000000Du;
    }
  }
  static uint32_t logged = 0;
  if (++logged <= 4) {
    rt::log_line("[mem] NtQueryVirtualMemory %08X -> base=%08X region=%X state=%X protect=%X",
                 base_address,
                 static_cast<uint32_t>(reinterpret_cast<uintptr_t>(mbi->BaseAddress)),
                 static_cast<uint32_t>(mbi->RegionSize), mbi->State, mbi->Protect);
  }
  return 0;  // STATUS_SUCCESS
}

// ---------------------------------------------------------------------------
// HLE: sync/objects
// ---------------------------------------------------------------------------


}  // namespace hle
