#pragma once

#include <cstddef>
#include <cstdint>

namespace guest {

// Guest virtual addresses are host virtual addresses: the image is mapped at its
// fixed XBE base and the guest heap at a fixed arena address, so a guest VA can be
// converted to a host pointer without a translation table.
constexpr uint32_t kImageBase = 0x00010000u;
constexpr uint32_t kArenaBase = 0x20000000u;
constexpr uint32_t kArenaSize = 0x04000000u;  // 64 MiB

// EV-0042: Xbox physical-memory aliases. The guest derives a resource's physical
// address with `va & 0x0FFFFFFF` (D3D, site 0x36AAE3) and then accesses it through
// the cached (0x80000000) or write-combined (0xA0000000) alias; the CPU-lock path
// at 0x36AA40 returns 0x80000000 | phys. The arena is therefore backed by one
// pagefile section mapped at all three bases, with guest physical address 0 at
// kArenaBase. The first page of the arena is a guard that the EV-0035 D3D fence
// write (`mov [0x80000000],eax`) lands in.
constexpr uint32_t kCachedAliasBase = 0x80000000u;
constexpr uint32_t kUncachedAliasBase = 0xA0000000u;
constexpr uint32_t kArenaGuardSize = 0x1000u;

// EV-0027: the guest touches NV2A/MCPX/APU registers directly (all absolute
// references in the image fall in 0xFD001804 and 0xFE801000..0xFEC0017C). The
// aperture starts at 0xFD000000, above the user-mode limit of a Win32 process, so
// it cannot be mapped and is emulated on access instead (runtime/mmio.cpp).
constexpr uint32_t kMmioBase = 0xFD000000u;
constexpr uint32_t kMmioSize = 0x02000000u;  // 32 MiB, up to 0xFEFFFFFF

bool map_image(uint32_t size_image);
bool map_arena();

// Bump allocator inside the guest arena. Returns 0 on exhaustion.
uint32_t alloc(size_t size, size_t align = 16);

// EV-0042: arena/alias address translation. to_physical maps an arena or alias
// VA to the guest physical address (`va & 0x0FFFFFFF` for aliases) and leaves
// image addresses untouched; canonical maps an alias back to its arena VA, or 0
// when the VA is not part of the modelled RAM.
uint32_t to_physical(uint32_t va);
uint32_t canonical(uint32_t va);

bool range_writable(uint32_t va, size_t size);

// Diagnostic: logs VirtualQuery regions covering [from, to).
void dump_regions(uint32_t from, uint32_t to);

// VirtualQuery wrapper that counts callers by return address. The EIP sampler
// showed the render thread spending ~35% of its time inside ZwQueryVirtualMemory;
// this pinpoints which call site issues the queries. `mbi` must point to a
// MEMORY_BASIC_INFORMATION and `len` to sizeof it. Zero-cost when quiet.
size_t query_memory_info(void* address, void* mbi, size_t len);
void vq_report();

template <class T>
T* ptr(uint32_t va) {
  return reinterpret_cast<T*>(static_cast<uintptr_t>(va));
}

template <class T>
T& ref(uint32_t va) {
  return *ptr<T>(va);
}

// Copies a guest C string, bounded, into a host buffer. Returns false if the
// string is not terminated within the given bound.
bool read_cstring(uint32_t va, char* out, size_t out_size);

}  // namespace guest
