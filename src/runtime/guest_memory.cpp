#include "runtime/guest_memory.h"

#include <intrin.h>
#include <psapi.h>
#include <windows.h>

#include <cstring>
#include <mutex>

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
		if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(address)), &info, sizeof(info)) !=
			sizeof(info)) {
			rt::log_line("[mem]   %08X: VirtualQuery failed (err=%lu)", address, GetLastError());
			return;
		}
		const uint32_t region_base = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(info.BaseAddress));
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
std::mutex g_arena_mutex;
uint32_t g_arena_cursor = 0;
uint32_t g_arena_end = 0;

}

bool map_image(uint32_t size_image) {
	const size_t size = RoundUp(size_image, 0x1000);
	void* const base = reinterpret_cast<void*>(static_cast<uintptr_t>(kImageBase));
	const HMODULE self = GetModuleHandleW(nullptr);

	MEMORY_BASIC_INFORMATION info{};
	if (VirtualQuery(base, &info, sizeof(info)) == sizeof(info) && info.AllocationBase == self &&
		reinterpret_cast<uintptr_t>(info.BaseAddress) == static_cast<uintptr_t>(kImageBase)) {
		const uint32_t lfanew = *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(kImageBase + 0x3C));
		uint32_t host_image = 0;
		if (lfanew >= 0x40 && lfanew < 0x400 &&
			std::memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(kImageBase + lfanew)), "PE\0\0",
						4) == 0) {
			host_image =
				*reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(kImageBase + lfanew + 0x50));
		}
		if (host_image >= size) {
			rt::log_line(
				"[mem] guest range reserved by host image at %08X (SizeOfImage=%X, "
				"guest=%zX)",
				kImageBase, host_image, size);
			return true;
		}
		rt::log_line(
			"[mem] host image at %08X too small for guest image: SizeOfImage=%X "
			"guest=%zX",
			kImageBase, host_image, size);
		return false;
	}

	void* allocated = VirtualAlloc(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
	if (allocated == nullptr ||
		reinterpret_cast<uintptr_t>(allocated) != static_cast<uintptr_t>(kImageBase)) {
		const DWORD err = GetLastError();
		rt::log_line("[mem] VirtualAlloc(image) at %08X size %zX failed (err=%lu, got=%p)", kImageBase, size,
					 err, allocated);
		rt::log_line("[mem] host exe=%p stack=%08X", self, __readfsdword(0x04));
		DumpRegions(0, 0x600000);
		return false;
	}
	rt::log_line("[mem] image mapped at %08X size %zX", kImageBase, size);
	return true;
}

bool map_arena() {
	const HANDLE section =
		CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_EXECUTE_READWRITE, 0, kArenaSize, nullptr);
	if (section == nullptr) {
		rt::log_line("[mem] CreateFileMapping(arena) size %zX failed (err=%lu)", kArenaSize, GetLastError());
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

		void* const mapped =
			MapViewOfFileEx(section, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, kArenaSize, wanted);
		if (mapped == nullptr || reinterpret_cast<uintptr_t>(mapped) != view.base) {
			const DWORD err = GetLastError();
			rt::log_line("[mem] MapViewOfFileEx(%s) at %08X size %zX failed (err=%lu, got=%p)", view.name,
						 view.base, kArenaSize, err, mapped);
			if (mapped != nullptr) {
				UnmapViewOfFile(mapped);
			}
			CloseHandle(section);
			return false;
		}
		rt::log_line("[mem] guest %s at %08X size %zX", view.name, view.base, kArenaSize);
	}

	CloseHandle(section);

	g_arena_cursor = kArenaBase + kArenaGuardSize;
	g_arena_end = kArenaBase + kArenaSize;
	return true;
}

uint32_t to_physical(uint32_t va) {
	if (va >= kArenaBase && static_cast<uint64_t>(va) < kArenaBase + kArenaSize) {
		return va - kArenaBase;
	}
	if ((va >= kCachedAliasBase && static_cast<uint64_t>(va) < kCachedAliasBase + kArenaSize) ||
		(va >= kUncachedAliasBase && static_cast<uint64_t>(va) < kUncachedAliasBase + kArenaSize)) {
		return va & 0x0FFFFFFFu;
	}
	return va;
}

uint32_t canonical(uint32_t va) {
	if (va >= kArenaBase && static_cast<uint64_t>(va) < kArenaBase + kArenaSize) {
		return va;
	}
	if (va >= kCachedAliasBase && static_cast<uint64_t>(va) < kCachedAliasBase + kArenaSize) {
		return va - kCachedAliasBase + kArenaBase;
	}
	if (va >= kUncachedAliasBase && static_cast<uint64_t>(va) < kUncachedAliasBase + kArenaSize) {
		return va - kUncachedAliasBase + kArenaBase;
	}
	return 0;
}

uint32_t alloc(size_t size, size_t align) {
	if (align == 0) {
		align = 16;
	}
	std::lock_guard<std::mutex> lock(g_arena_mutex);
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

}
