#pragma once

#include <cstddef>
#include <cstdint>

namespace guest {

constexpr uint32_t kImageBase = 0x00010000u;
constexpr uint32_t kArenaBase = 0x20000000u;
constexpr uint32_t kArenaSize = 0x04000000u;

constexpr uint32_t kCachedAliasBase = 0x80000000u;
constexpr uint32_t kUncachedAliasBase = 0xA0000000u;
constexpr uint32_t kArenaGuardSize = 0x1000u;

constexpr uint32_t kMmioBase = 0xFD000000u;
constexpr uint32_t kMmioSize = 0x02000000u;

bool map_image(uint32_t size_image);
bool map_arena();

uint32_t alloc(size_t size, size_t align = 16);

uint32_t to_physical(uint32_t va);
uint32_t canonical(uint32_t va);

bool range_writable(uint32_t va, size_t size);

void dump_regions(uint32_t from, uint32_t to);

template <class T>
T* ptr(uint32_t va) {
	return reinterpret_cast<T*>(static_cast<uintptr_t>(va));
}

template <class T>
T& ref(uint32_t va) {
	return *ptr<T>(va);
}

bool read_cstring(uint32_t va, char* out, size_t out_size);

}
