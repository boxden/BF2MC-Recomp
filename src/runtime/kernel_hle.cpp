#include "runtime/kernel_hle.h"

#include <intrin.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/teb.h"
#include "runtime/vfs.h"

namespace hle {
namespace {

enum class KernelKind { Function, Data };

struct KernelNameEntry {
	uint32_t ordinal;
	const char* name;
	KernelKind kind;
};

#include "runtime/kernel_names.inc"

const KernelNameEntry* FindName(uint32_t ordinal) {
	for (const auto& entry : kKernelNames) {
		if (entry.ordinal == ordinal) {
			return &entry;
		}
	}
	return nullptr;
}

const char* NameOf(uint32_t ordinal) {
	const KernelNameEntry* entry = FindName(ordinal);
	return entry != nullptr ? entry->name : "<unknown>";
}

bool KindOfData(uint32_t ordinal) {
	const KernelNameEntry* entry = FindName(ordinal);
	return entry != nullptr && entry->kind == KernelKind::Data;
}

struct FakeAnsiString {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t buffer;
};

struct FakeKernelData {
	uint32_t hardware_info;
	uint32_t reserved0;
	uint16_t krnl_version[4];
	uint32_t ex_event_object_type;
	uint32_t io_file_object_type;
	uint32_t ps_thread_object_type;
	uint32_t hal_disk_cache_partitions;
	uint32_t idex_channel_object;
	uint32_t ke_tick_count;
	uint32_t launch_data_page;
	FakeAnsiString xe_image_file_name;
	uint8_t hd_key[16];
	uint8_t signature_key[16];
	uint8_t alt_signature_keys[16 * 16];
};

constexpr uint32_t kFakeDataSize = 0x200;
uint32_t g_fake_data_va = 0;
uint32_t g_image_name_string_va = 0;
uint32_t g_notifications_obj = 0;
uint32_t g_nothing_stub = 0;

FakeKernelData* FakeData() {
	return guest::ptr<FakeKernelData>(g_fake_data_va);
}

uint32_t DataVa(uint32_t ordinal) {
	const uint32_t base = g_fake_data_va;
	switch (ordinal) {
		case 0x10:
			return base + offsetof(FakeKernelData, ex_event_object_type);
		case 0x28:
			return base + offsetof(FakeKernelData, hal_disk_cache_partitions);
		case 0x47:
			return base + offsetof(FakeKernelData, io_file_object_type);
		case 0x9C:
			return base + offsetof(FakeKernelData, ke_tick_count);
		case 0xA4:
			return base + offsetof(FakeKernelData, launch_data_page);
		case 0x103:
			return base + offsetof(FakeKernelData, ps_thread_object_type);
		case 0x142:
			return base + offsetof(FakeKernelData, hardware_info);
		case 0x143:
			return base + offsetof(FakeKernelData, hd_key);
		case 0x144:
			return base + offsetof(FakeKernelData, krnl_version);
		case 0x145:
			return base + offsetof(FakeKernelData, signature_key);
		case 0x146:
			return base + offsetof(FakeKernelData, xe_image_file_name);
		case 0x162:
			return base + offsetof(FakeKernelData, alt_signature_keys);
		case 0x165:
			return base + offsetof(FakeKernelData, idex_channel_object);
		default:
			return 0;
	}
}

enum class ObjType : uint32_t {
	Event = 1,
	Thread = 2,
	Mutant = 3,
	Semaphore = 4,
	File = 5,
	Timer = 6,
	SymbolicLink = 7,
};

struct HandleEntry {
	ObjType type;
	HANDLE host;
	std::string path;
	uint64_t position;
	bool directory;
	bool writable;
	bool delete_on_close;
	std::vector<std::string> dir_entries;
	size_t dir_index;
	bool dir_scanned;
	uint16_t dir_class;
};

std::mutex g_handle_mutex;
std::map<uint32_t, HandleEntry> g_handles;
uint32_t g_next_handle = 0x100;

uint32_t AddHandle(ObjType type, HANDLE host) {
	std::lock_guard<std::mutex> lock(g_handle_mutex);
	const uint32_t handle = g_next_handle;
	g_next_handle += 4;
	HandleEntry entry{};
	entry.type = type;
	entry.host = host;
	g_handles[handle] = std::move(entry);
	rt::log_line("[obj] handle=%08X type=%u host=%p", handle, static_cast<unsigned>(type), host);
	return handle;
}

uint32_t AddFileHandle(HANDLE host, std::string path, bool directory, bool writable) {
	std::lock_guard<std::mutex> lock(g_handle_mutex);
	const uint32_t handle = g_next_handle;
	g_next_handle += 4;
	HandleEntry entry{};
	entry.type = ObjType::File;
	entry.host = host;
	entry.path = std::move(path);
	entry.directory = directory;
	entry.writable = writable;
	g_handles[handle] = std::move(entry);
	return handle;
}

bool FindHandle(uint32_t handle, ObjType type, HANDLE* out) {
	std::lock_guard<std::mutex> lock(g_handle_mutex);
	auto it = g_handles.find(handle);
	if (it == g_handles.end() || it->second.type != type) {
		return false;
	}
	*out = it->second.host;
	return true;
}

bool GetHandleEntry(uint32_t handle, HandleEntry* out) {
	std::lock_guard<std::mutex> lock(g_handle_mutex);
	auto it = g_handles.find(handle);
	if (it == g_handles.end()) {
		return false;
	}
	*out = it->second;
	return true;
}

bool TakeHandle(uint32_t handle, HandleEntry* out) {
	std::lock_guard<std::mutex> lock(g_handle_mutex);
	auto it = g_handles.find(handle);
	if (it == g_handles.end()) {
		return false;
	}
	*out = it->second;
	g_handles.erase(it);
	return true;
}

HANDLE AnyHandle(uint32_t value) {
	std::lock_guard<std::mutex> lock(g_handle_mutex);
	auto it = g_handles.find(value);
	return it == g_handles.end() ? nullptr : it->second.host;
}

std::mutex g_cs_mutex;
std::map<uint32_t, CRITICAL_SECTION*> g_critical_sections;

CRITICAL_SECTION* GetCriticalSection(uint32_t guest_cs) {
	std::lock_guard<std::mutex> lock(g_cs_mutex);
	auto it = g_critical_sections.find(guest_cs);
	if (it != g_critical_sections.end()) {
		return it->second;
	}
	auto* cs = new CRITICAL_SECTION();
	InitializeCriticalSection(cs);
	g_critical_sections[guest_cs] = cs;
	return cs;
}

Stats g_stats{};
std::mutex g_call_mutex;
std::atomic<uint32_t> g_live_threads{0};

uint32_t g_guest_caller = 0;
uint32_t g_guest_esp = 0;
uint32_t g_guest_ebp = 0;

void LogGuestStack(uint32_t saved_esp, uint32_t saved_ebp, int depth = 16) {
	rt::log_line("[knl]   guest stack @%08X ebp=%08X:", saved_esp, saved_ebp);
	uint32_t ebp = saved_ebp;
	for (int i = 0; i < depth; ++i) {
		if (ebp < saved_esp || ebp > saved_esp + 0x20000u || (ebp & 3) != 0) {
			break;
		}
		const uint32_t next = *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(ebp));
		const uint32_t ret = *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(ebp + 4));
		rt::log_line("[knl]     frame %d ret=%08X", i, ret);
		if (next <= ebp) {
			break;
		}
		ebp = next;
	}
}

std::map<std::pair<const char*, uint32_t>, uint32_t> g_call_counts;

std::map<DWORD, const char*> g_thread_hle;

struct GuestEntryPoint {
	uint32_t esp;
	uint32_t ebp;
	uint32_t caller;
};
std::map<DWORD, GuestEntryPoint> g_thread_entry;

void LogCall(const char* fn, uint32_t a0 = 0, uint32_t a1 = 0, uint32_t a2 = 0, uint32_t a3 = 0,
			 uint32_t a4 = 0, uint32_t a5 = 0) {
	const uint32_t caller = g_guest_caller;
	std::lock_guard<std::mutex> lock(g_call_mutex);
	++g_stats.calls;
	g_thread_hle[GetCurrentThreadId()] = fn;
	g_thread_entry[GetCurrentThreadId()] = GuestEntryPoint{g_guest_esp, g_guest_ebp, caller};
	const uint32_t seen = ++g_call_counts[{fn, caller}];
	if (seen > 4 && (seen % 4096) != 0) {
		return;
	}
	if (a0 == 0 && a1 == 0 && a2 == 0 && a3 == 0 && a4 == 0 && a5 == 0) {
		rt::log_line("[knl] %s() from %08X", fn, caller);
	} else {
		rt::log_line("[knl] %s(%08X, %08X, %08X, %08X, %08X, %08X) from %08X", fn, a0, a1, a2, a3, a4, a5,
					 caller);
	}
}

[[noreturn]] void Fatal(const char* what, uint32_t code) {
	rt::log_line("[knl] FATAL: %s (0x%08X)", what, code);
	rt::log_line("[knl] calls=%u unknown=%u", g_stats.calls, g_stats.unknown_calls);
	rt::log_shutdown();

	TerminateProcess(GetCurrentProcess(), code);
	ExitProcess(code);
}

std::mutex g_pool_mutex;
std::map<uint32_t, uint32_t> g_pool_sizes;

uint32_t __stdcall K_ExAllocatePoolWithTag(uint32_t size, uint32_t tag) {
	teb::HostScope host_scope;
	LogCall("ExAllocatePoolWithTag", size, tag);
	const uint32_t block = guest::alloc(size, 16);
	if (block != 0) {
		std::lock_guard<std::mutex> lock(g_pool_mutex);
		g_pool_sizes[block] = static_cast<uint32_t>((size + 15u) & ~15u);
	}
	return block;
}

void __stdcall K_ExFreePool(uint32_t ptr) {
	teb::HostScope host_scope;
	LogCall("ExFreePool", ptr);
	std::lock_guard<std::mutex> lock(g_pool_mutex);
	g_pool_sizes.erase(ptr);
}

uint32_t __stdcall K_ExQueryPoolBlockSize(uint32_t ptr) {
	teb::HostScope host_scope;
	LogCall("ExQueryPoolBlockSize", ptr);
	std::lock_guard<std::mutex> lock(g_pool_mutex);
	auto it = g_pool_sizes.find(ptr);
	return it == g_pool_sizes.end() ? 0 : it->second;
}

constexpr uint32_t kApuMailboxOffset = 0x810;
constexpr uint32_t kApuBatchMarker = 3;

struct ApuPage {
	uint32_t page;
	uint32_t kicks;
};

std::mutex g_apu_mutex;
std::vector<ApuPage> g_apu_pages;
std::once_flag g_apu_once;

DWORD WINAPI ApuPumpThread(void*) {
	rt::log_line("[apu] GP-DSP pump running");
	for (;;) {
		Sleep(1);
		std::lock_guard<std::mutex> lock(g_apu_mutex);
		for (ApuPage& entry : g_apu_pages) {
			uint32_t& mailbox = guest::ref<uint32_t>(entry.page + kApuMailboxOffset);
			if (mailbox != kApuBatchMarker) {
				continue;
			}
			mailbox = 0;
			++entry.kicks;
			if (entry.kicks <= 4 || (entry.kicks % 1024) == 0) {
				rt::log_line(
					"[apu] GP-DSP kick %08X consumed #%u idx=%u/%u first=%08X",
					entry.page + kApuMailboxOffset, entry.kicks, guest::ref<uint32_t>(entry.page + 0x804),
					guest::ref<uint32_t>(entry.page + 0x80C), guest::ref<uint32_t>(entry.page + 0x818));
			}
		}
	}
}

void RegisterApuPage(uint32_t va) {
	const uint32_t arena_va = guest::canonical(va);
	if (arena_va == 0) {
		return;
	}
	const uint32_t page = arena_va & ~0xFFFu;
	std::call_once(g_apu_once, [] {
		const HANDLE thread = CreateThread(nullptr, 0, ApuPumpThread, nullptr, 0, nullptr);
		if (thread != nullptr) {
			CloseHandle(thread);
		}
	});
	std::lock_guard<std::mutex> lock(g_apu_mutex);
	for (const ApuPage& known : g_apu_pages) {
		if (known.page == page) {
			return;
		}
	}
	g_apu_pages.push_back(ApuPage{page, 0});
}

uint32_t __stdcall K_MmAllocateContiguousMemory(uint32_t size) {
	teb::HostScope host_scope;
	LogCall("MmAllocateContiguousMemory", size);
	return guest::alloc(size, 0x1000);
}

uint32_t __stdcall K_MmAllocateContiguousMemoryEx(uint32_t size, uint32_t low, uint32_t high,
												  uint32_t alignment, uint32_t protection) {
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
	RegisterApuPage(ptr);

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
	return 4;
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

struct PageRange {
	uint32_t start;
	uint32_t end;
};

std::mutex g_commit_mutex;
std::vector<PageRange> g_decommitted;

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

void DecommitRange(uint32_t base, uint32_t size) {
	const uint32_t start = PageStart(base);
	const uint32_t end = PageEnd(base, size);
	if (end <= start) {
		return;
	}
	ZeroPages(start, end);
	std::lock_guard<std::mutex> lock(g_commit_mutex);
	std::vector<PageRange> merged;
	uint32_t lo = start;
	uint32_t hi = end;
	for (const PageRange& range : g_decommitted) {
		if (range.end < lo || range.start > hi) {
			merged.push_back(range);
		} else {
			lo = std::min(lo, range.start);
			hi = std::max(hi, range.end);
		}
	}
	merged.push_back({lo, hi});
	g_decommitted.swap(merged);
}

void CommitRange(uint32_t base, uint32_t size) {
	const uint32_t start = PageStart(base);
	const uint32_t end = PageEnd(base, size);
	if (end <= start) {
		return;
	}
	std::lock_guard<std::mutex> lock(g_commit_mutex);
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

uint32_t __stdcall K_NtAllocateVirtualMemory(uint32_t base_ptr, uint32_t zero_bits, uint32_t region_ptr,
											 uint32_t type, uint32_t protect) {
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
		if (base_ptr != 0) {
			guest::ref<uint32_t>(base_ptr) = allocated;
		}
		if (region_ptr != 0) {
			guest::ref<uint32_t>(region_ptr) = bytes;
		}
	} else {
		allocated = PageStart(requested);
		const uint32_t end = PageEnd(requested, size);
		size = end - allocated;
		if (base_ptr != 0) {
			guest::ref<uint32_t>(base_ptr) = allocated;
		}
		if (region_ptr != 0) {
			guest::ref<uint32_t>(region_ptr) = size;
		}
		if ((type & 0x1000u) != 0) {
			CommitRange(allocated, size);
		}
	}
	rt::log_line("[mem] NtAllocateVirtualMemory req=%08X size=%X type=%X -> %08X size=%X", requested, size_in,
				 type, allocated, size);
	return allocated != 0 ? 0u : 0xC0000017u;
}

uint32_t __stdcall K_NtFreeVirtualMemory(uint32_t base_ptr, uint32_t region_ptr, uint32_t free_type) {
	teb::HostScope host_scope;
	LogCall("NtFreeVirtualMemory", base_ptr, region_ptr, free_type);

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
	rt::log_line("[mem] NtFreeVirtualMemory base=%08X size=%X type=%X -> %08X/%X", base_in, size_in,
				 free_type, base, size);
	if (base != 0 && size != 0 && (free_type & 0xC000u) != 0) {
		DecommitRange(base, size);
	}
	return 0;
}

uint32_t __stdcall K_NtCreateEvent(uint32_t out_handle, uint32_t attributes, uint32_t event_type,
								   uint32_t initial_state) {
	teb::HostScope host_scope;
	LogCall("NtCreateEvent", out_handle, attributes, event_type, initial_state);
	if (out_handle == 0) {
		return 0xC000000Du;
	}

	HANDLE event = CreateEventW(nullptr, event_type == 0, initial_state != 0, nullptr);
	if (event == nullptr) {
		return 0xC0000017u;
	}
	guest::ref<uint32_t>(out_handle) = AddHandle(ObjType::Event, event);
	return 0;
}

uint32_t __stdcall K_NtSetEvent(uint32_t handle, uint32_t prev_state) {
	teb::HostScope host_scope;
	LogCall("NtSetEvent", handle, prev_state);
	HANDLE event = nullptr;
	if (!FindHandle(handle, ObjType::Event, &event)) {
		return 0xC0000008u;
	}
	const uint32_t previous = SetEvent(event) != 0 ? 1u : 0u;
	if (prev_state != 0) {
		guest::ref<uint32_t>(prev_state) = previous;
	}
	return 0;
}

uint32_t __stdcall K_NtClearEvent(uint32_t handle) {
	teb::HostScope host_scope;
	LogCall("NtClearEvent", handle);
	HANDLE event = nullptr;
	if (!FindHandle(handle, ObjType::Event, &event)) {
		return 0xC0000008u;
	}
	ResetEvent(event);
	return 0;
}

uint32_t __stdcall K_NtPulseEvent(uint32_t handle, uint32_t prev_state) {
	teb::HostScope host_scope;
	LogCall("NtPulseEvent", handle, prev_state);
	HANDLE event = nullptr;
	if (!FindHandle(handle, ObjType::Event, &event)) {
		return 0xC0000008u;
	}
	PulseEvent(event);
	if (prev_state != 0) {
		guest::ref<uint32_t>(prev_state) = 0;
	}
	return 0;
}

DWORD TimeoutToMilliseconds(uint32_t timeout_ptr) {
	if (timeout_ptr == 0) {
		return INFINITE;
	}
	const int64_t value = guest::ref<int64_t>(timeout_ptr);
	if (value == 0) {
		return 0;
	}
	if (value < 0) {
		const int64_t ms = (-value) / 10000;
		return ms <= 0 ? 1 : static_cast<DWORD>(ms);
	}

	return 1000;
}

uint32_t __stdcall K_NtWaitForSingleObject(uint32_t handle, uint32_t alertable, uint32_t timeout_ptr) {
	teb::HostScope host_scope;
	const uint32_t caller = g_guest_caller;
	LogCall("NtWaitForSingleObject", handle, alertable, timeout_ptr);
	(void)alertable;
	HANDLE object = AnyHandle(handle);
	if (object == nullptr) {
		rt::log_line("[knl]   NtWaitForSingleObject: unknown handle %08X", handle);
		return 0xC0000008u;
	}
	const DWORD timeout = TimeoutToMilliseconds(timeout_ptr);
	const ULONGLONG start = GetTickCount64();
	const DWORD result = WaitForSingleObject(object, timeout);
	const ULONGLONG elapsed = GetTickCount64() - start;
	if (elapsed >= 100) {
		rt::log_line("[wait] tid=%lu handle=%08X timeout=%lu object=%p result=%lu ms=%llu caller=%08X",
					 GetCurrentThreadId(), handle, timeout, object, result,
					 static_cast<unsigned long long>(elapsed), caller);
	}
	return result == WAIT_OBJECT_0 ? 0u : 0x00000102u;
}

uint32_t __stdcall K_NtWaitForSingleObjectEx(uint32_t handle, uint32_t wait_mode, uint32_t alertable,
											 uint32_t timeout_ptr) {
	teb::HostScope host_scope;
	LogCall("NtWaitForSingleObjectEx", handle, wait_mode, alertable, timeout_ptr);
	(void)wait_mode;
	return K_NtWaitForSingleObject(handle, alertable, timeout_ptr);
}

uint32_t __stdcall K_NtWaitForMultipleObjectsEx(uint32_t count, uint32_t handles_ptr, uint32_t wait_type,
												uint32_t alertable, uint32_t timeout_ptr,
												uint32_t wait_mode) {
	teb::HostScope host_scope;
	LogCall("NtWaitForMultipleObjectsEx", count, handles_ptr, wait_type, alertable);
	(void)wait_mode;
	if (count == 0 || count > 64 || handles_ptr == 0) {
		return 0xC000000Du;
	}
	HANDLE hosts[64];
	uint32_t n = 0;
	for (uint32_t i = 0; i < count; ++i) {
		const uint32_t gh = guest::ref<uint32_t>(handles_ptr + i * 4);
		HANDLE host = AnyHandle(gh);
		if (host != nullptr) {
			hosts[n++] = host;
		}
	}
	if (n == 0) {
		return 0xC0000008u;
	}

	const DWORD wait_all = wait_type == 0 ? TRUE : FALSE;
	const DWORD result = WaitForMultipleObjects(n, hosts, wait_all, TimeoutToMilliseconds(timeout_ptr));
	if (result == WAIT_TIMEOUT) {
		return 0x00000102u;
	}
	if (result == WAIT_FAILED) {
		return 0xC0000001u;
	}

	return result - WAIT_OBJECT_0;
}

uint32_t __stdcall K_KeWaitForSingleObject(uint32_t object, uint32_t wait_reason, uint32_t wait_mode,
										   uint32_t alertable, uint32_t timeout_ptr) {
	teb::HostScope host_scope;
	LogCall("KeWaitForSingleObject", object, wait_reason, wait_mode, alertable);
	HANDLE host = AnyHandle(object);
	if (host == nullptr) {
		rt::log_line(
			"[knl]   KeWaitForSingleObject: object %08X is not an HLE handle "
			"(treated as already signalled)",
			object);
		return 0;
	}
	const DWORD result = WaitForSingleObject(host, TimeoutToMilliseconds(timeout_ptr));
	return result == WAIT_TIMEOUT ? 0x00000102u : 0;
}

uint32_t __stdcall K_KeSetEvent(uint32_t object, uint32_t increment, uint32_t wait) {
	teb::HostScope host_scope;
	LogCall("KeSetEvent", object, increment, wait);
	HANDLE host = AnyHandle(object);
	if (host != nullptr) {
		SetEvent(host);
	}
	return 0;
}

uint32_t __stdcall K_KeDelayExecutionThread(uint32_t wait_mode, uint32_t alertable, uint32_t interval_ptr) {
	teb::HostScope host_scope;
	LogCall("KeDelayExecutionThread", wait_mode, alertable, interval_ptr);
	const DWORD ms = TimeoutToMilliseconds(interval_ptr);
	if (ms >= 100) {
		const int64_t raw = interval_ptr != 0 ? guest::ref<int64_t>(interval_ptr) : 0;
		rt::log_line("[delay] tid=%lu ms=%lu raw=%lld caller=%08X", GetCurrentThreadId(), ms,
					 static_cast<long long>(raw), g_guest_caller);
	}
	Sleep(ms);
	return 0;
}

void __stdcall K_KeStallExecutionProcessor(uint32_t microseconds) {
	teb::HostScope host_scope;
	LogCall("KeStallExecutionProcessor", microseconds);
	Sleep(microseconds / 1000);
}

uint32_t __stdcall K_NtCreateMutant(uint32_t out_handle, uint32_t attributes, uint32_t initial_owner) {
	teb::HostScope host_scope;
	LogCall("NtCreateMutant", out_handle, attributes, initial_owner);
	HANDLE mutant = CreateMutexW(nullptr, initial_owner != 0, nullptr);
	if (mutant == nullptr) {
		return 0xC0000017u;
	}
	guest::ref<uint32_t>(out_handle) = AddHandle(ObjType::Mutant, mutant);
	return 0;
}

uint32_t __stdcall K_NtReleaseMutant(uint32_t handle, uint32_t prev_count) {
	teb::HostScope host_scope;
	LogCall("NtReleaseMutant", handle, prev_count);
	HANDLE mutant = nullptr;
	if (!FindHandle(handle, ObjType::Mutant, &mutant)) {
		return 0xC0000008u;
	}
	if (prev_count != 0) {
		guest::ref<uint32_t>(prev_count) = 0;
	}
	return ReleaseMutex(mutant) != 0 ? 0u : 0xC0000001u;
}

uint32_t __stdcall K_NtCreateSemaphore(uint32_t out_handle, uint32_t attributes, uint32_t initial_count,
									   uint32_t maximum_count) {
	teb::HostScope host_scope;
	LogCall("NtCreateSemaphore", out_handle, attributes, initial_count, maximum_count);
	HANDLE sem = CreateSemaphoreW(nullptr, static_cast<LONG>(initial_count), static_cast<LONG>(maximum_count),
								  nullptr);
	if (sem == nullptr) {
		return 0xC0000017u;
	}
	guest::ref<uint32_t>(out_handle) = AddHandle(ObjType::Semaphore, sem);
	return 0;
}

uint32_t __stdcall K_NtReleaseSemaphore(uint32_t handle, uint32_t release_count, uint32_t prev_count) {
	teb::HostScope host_scope;
	LogCall("NtReleaseSemaphore", handle, release_count, prev_count);
	HANDLE sem = nullptr;
	if (!FindHandle(handle, ObjType::Semaphore, &sem)) {
		return 0xC0000008u;
	}
	LONG previous = 0;
	const BOOL ok = ReleaseSemaphore(sem, static_cast<LONG>(release_count), &previous);
	if (prev_count != 0) {
		guest::ref<uint32_t>(prev_count) = static_cast<uint32_t>(previous);
	}
	return ok != 0 ? 0u : 0xC0000001u;
}

uint32_t __stdcall K_NtClose(uint32_t handle) {
	teb::HostScope host_scope;
	LogCall("NtClose", handle);
	HandleEntry entry{};
	if (!TakeHandle(handle, &entry)) {
		return 0xC0000008u;
	}
	if (entry.host != nullptr) {
		CloseHandle(entry.host);
	}
	if (entry.delete_on_close && !entry.path.empty()) {
		DeleteFileA(entry.path.c_str());
	}
	return 0;
}

struct ThreadPack {
	uint32_t tls_size;
	uint32_t trampoline;
	uint32_t start_routine;
	uint32_t start_context;
};

struct GuestThreadRecord {
	HANDLE host;
	uint32_t routine;
	uint32_t context;
};

std::mutex g_threads_mutex;
std::vector<GuestThreadRecord> g_guest_threads;

DWORD WINAPI GuestThreadProc(LPVOID param) {
	auto* pack = static_cast<ThreadPack*>(param);
	teb::Context* ctx = teb::create(pack->tls_size);
	if (ctx == nullptr) {
		Fatal("cannot create guest TEB", 0xE0000001u);
	}
	rt::log_line(
		"[thread] start: tid=%lu tls_size=%X tls_base=%08X top=%08X trampoline=%08X "
		"routine=%08X context=%08X",
		GetCurrentThreadId(), pack->tls_size, ctx->tls_base, ctx->tls_top, pack->trampoline,
		pack->start_routine, pack->start_context);
	teb::install(ctx);
	auto trampoline =
		reinterpret_cast<void(__stdcall*)(uint32_t, uint32_t)>(guest::ptr<uint8_t>(pack->trampoline));
	trampoline(pack->start_routine, pack->start_context);
	teb::restore(ctx);
	rt::log_line("[thread] trampoline returned (unexpected)");
	thread_finished();
	delete pack;
	ExitThread(0);
}

uint32_t __stdcall K_PsCreateSystemThreadEx(uint32_t out_handle, uint32_t extension_size, uint32_t stack_size,
											uint32_t tls_size, uint32_t out_thread_id, uint32_t start_routine,
											uint32_t start_context, uint32_t flags, uint32_t system_thread,
											uint32_t trampoline) {
	teb::HostScope host_scope;
	LogCall("PsCreateSystemThreadEx", out_handle, stack_size, tls_size, start_routine);
	rt::log_line(
		"[knl]   PsCreateSystemThreadEx ctx=%08X trampoline=%08X flags=%08X ext=%X "
		"sys=%u tid_out=%08X",
		start_context, trampoline, flags, extension_size, system_thread, out_thread_id);
	if (out_handle == 0 || start_routine == 0 || trampoline == 0) {
		return 0xC000000Du;
	}
	auto* pack = new ThreadPack{tls_size != 0 ? tls_size : 0x94, trampoline, start_routine, start_context};
	const DWORD stack = stack_size < 0x100000 ? 0x100000 : stack_size;
	HANDLE thread = CreateThread(nullptr, stack, GuestThreadProc, pack, CREATE_SUSPENDED, nullptr);
	if (thread == nullptr) {
		rt::log_line("[knl] CreateThread failed: err=%lu stack=%X", GetLastError(), stack);
		delete pack;
		return 0xC0000017u;
	}
	guest::ref<uint32_t>(out_handle) = AddHandle(ObjType::Thread, thread);
	{
		HANDLE probe = nullptr;
		if (DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &probe,
							THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE,
							0)) {
			std::lock_guard<std::mutex> lock(g_threads_mutex);
			g_guest_threads.push_back(GuestThreadRecord{probe, start_routine, start_context});
		}
	}
	if (out_thread_id != 0) {
		guest::ref<uint32_t>(out_thread_id) = GetThreadId(thread);
	}

	thread_started();
	const DWORD suspended = ResumeThread(thread);
	rt::log_line("[knl]   thread %lu created resume_prev=%ld", GetThreadId(thread),
				 static_cast<long>(suspended));
	return 0;
}

uint32_t __stdcall K_PsTerminateSystemThread(uint32_t status) {
	teb::HostScope host_scope;
	rt::log_line("[knl] PsTerminateSystemThread(0x%08X) on thread %lu", status, GetCurrentThreadId());
	rt::log_line("[knl] calls=%u unknown=%u", g_stats.calls, g_stats.unknown_calls);
	thread_finished();

	ExitThread(status);
}

void __fastcall K_ObfDereferenceObject(uint32_t object) {
	teb::HostScope host_scope;
	LogCall("ObfDereferenceObject", object);
}

uint32_t __stdcall K_NtResumeThread(uint32_t handle, uint32_t prev_count) {
	teb::HostScope host_scope;
	LogCall("NtResumeThread", handle, prev_count);
	HANDLE thread = nullptr;
	if (!FindHandle(handle, ObjType::Thread, &thread)) {
		return 0xC0000008u;
	}
	const DWORD previous = ResumeThread(thread);
	if (prev_count != 0) {
		guest::ref<uint32_t>(prev_count) = previous;
	}
	return 0;
}

void __stdcall K_KeQuerySystemTime(uint32_t out_time) {
	teb::HostScope host_scope;
	LogCall("KeQuerySystemTime", out_time);
	if (out_time == 0) {
		return;
	}
	FILETIME ft;
	GetSystemTimeAsFileTime(&ft);
	uint64_t value = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
	guest::ref<uint64_t>(out_time) = value;
}

uint32_t __stdcall K_RtlInitializeCriticalSection(uint32_t cs) {
	teb::HostScope host_scope;
	LogCall("RtlInitializeCriticalSection", cs);
	GetCriticalSection(cs);
	return 0;
}

uint32_t __stdcall K_RtlEnterCriticalSection(uint32_t cs) {
	teb::HostScope host_scope;
	LogCall("RtlEnterCriticalSection", cs);
	EnterCriticalSection(GetCriticalSection(cs));
	return 0;
}

uint32_t __stdcall K_RtlLeaveCriticalSection(uint32_t cs) {
	teb::HostScope host_scope;
	LogCall("RtlLeaveCriticalSection", cs);
	LeaveCriticalSection(GetCriticalSection(cs));
	return 0;
}

uint32_t __fastcall K_KfRaiseIrql(uint32_t new_irql) {
	teb::HostScope host_scope;
	const uint32_t old = teb::current_irql();
	teb::set_irql(static_cast<uint8_t>(new_irql));
	++g_stats.calls;
	return old;
}

void __fastcall K_KfLowerIrql(uint32_t new_irql) {
	teb::HostScope host_scope;
	teb::set_irql(static_cast<uint8_t>(new_irql));
	++g_stats.calls;
}

uint32_t __stdcall K_KeRaiseIrqlToDpcLevel() {
	teb::HostScope host_scope;
	const uint32_t old = teb::current_irql();
	teb::set_irql(2);
	++g_stats.calls;
	return old;
}

uint32_t __stdcall K_RtlNtStatusToDosError(uint32_t status) {
	teb::HostScope host_scope;
	LogCall("RtlNtStatusToDosError", status);
	if (status == 0) {
		return 0;
	}
	if (status == 0xC0000002u)
		return 1;
	if (status == 0xC0000008u)
		return 6;
	if (status == 0xC000000Du)
		return 87;
	if (status == 0xC0000017u)
		return 8;
	return 0x57;
}

struct AnsiString {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t buffer;
};

uint32_t __stdcall K_RtlInitAnsiString(uint32_t dst, uint32_t src) {
	teb::HostScope host_scope;
	LogCall("RtlInitAnsiString", dst, src);
	if (dst == 0) {
		return 0;
	}
	uint32_t length = 0;
	if (src != 0) {
		const char* p = guest::ptr<const char>(src);
		while (p[length] != '\0' && length < 0xFFFF) {
			++length;
		}
	}
	auto* out = guest::ptr<AnsiString>(dst);
	out->length = static_cast<uint16_t>(length);
	out->maximum_length = static_cast<uint16_t>(length + 1);
	out->buffer = src;
	return 0;
}

uint32_t __stdcall K_RtlEqualString(uint32_t a, uint32_t b, uint32_t case_insensitive) {
	teb::HostScope host_scope;
	LogCall("RtlEqualString", a, b, case_insensitive);
	if (a == 0 || b == 0) {
		return 0;
	}
	const auto* sa = guest::ptr<AnsiString>(a);
	const auto* sb = guest::ptr<AnsiString>(b);
	if (sa->length != sb->length) {
		return 0;
	}
	const char* pa = guest::ptr<const char>(sa->buffer);
	const char* pb = guest::ptr<const char>(sb->buffer);
	for (uint16_t i = 0; i < sa->length; ++i) {
		char ca = pa[i];
		char cb = pb[i];
		if (case_insensitive != 0) {
			if (ca >= 'A' && ca <= 'Z')
				ca = static_cast<char>(ca - 'A' + 'a');
			if (cb >= 'A' && cb <= 'Z')
				cb = static_cast<char>(cb - 'A' + 'a');
		}
		if (ca != cb) {
			return 0;
		}
	}
	return 1;
}

constexpr uint32_t kStatusSuccess = 0x00000000u;
constexpr uint32_t kStatusNoMoreFiles = 0x80000006u;
constexpr uint32_t kStatusEndOfFile = 0xC0000011u;
constexpr uint32_t kStatusInvalidHandle = 0xC0000008u;
constexpr uint32_t kStatusInvalidDeviceRequest = 0xC0000010u;
constexpr uint32_t kStatusAccessDenied = 0xC0000022u;
constexpr uint32_t kStatusBufferTooSmall = 0xC0000023u;
constexpr uint32_t kStatusObjectNameInvalid = 0xC0000033u;
constexpr uint32_t kStatusObjectNameNotFound = 0xC0000034u;
constexpr uint32_t kStatusObjectPathNotFound = 0xC000003Au;
constexpr uint32_t kStatusNotSupported = 0xC00000BBu;

struct XboxObjectAttributes {
	uint32_t root_directory;
	uint32_t object_name;
	uint32_t attributes;
};

void SetIosb(uint32_t iosb, uint32_t status, uint32_t information) {
	if (iosb != 0) {
		guest::ref<uint32_t>(iosb) = status;
		guest::ref<uint32_t>(iosb + 4) = information;
	}
}

bool ReadGuestString(uint32_t va, std::string& out) {
	if (va == 0) {
		return false;
	}
	const auto* s = guest::ptr<AnsiString>(va);
	if (s->length > 0x1000 || s->buffer == 0) {
		return false;
	}
	out.assign(guest::ptr<const char>(s->buffer), s->length);
	return true;
}

struct ResolvedPath {
	std::string guest;
	std::string host;
	bool writable = false;
};

bool ResolveObjectName(uint32_t attrs_va, ResolvedPath& out) {
	if (attrs_va == 0) {
		return false;
	}
	const auto* attrs = guest::ptr<XboxObjectAttributes>(attrs_va);
	if (!ReadGuestString(attrs->object_name, out.guest)) {
		return false;
	}
	if (attrs->root_directory != 0) {
		HandleEntry dir{};
		if (GetHandleEntry(attrs->root_directory, &dir) && dir.type == ObjType::File && dir.directory) {
			std::string rel = out.guest;
			for (char& c : rel) {
				if (c == '/') {
					c = '\\';
				}
			}
			const size_t start = rel.find_first_not_of('\\');
			if (start == std::string::npos) {
				out.host = dir.path;
			} else {
				out.host = dir.path + "\\" + rel.substr(start);
			}
			out.writable = dir.writable;
			return true;
		}
	}
	return vfs::resolve(out.guest, out.host, out.writable);
}

DWORD Win32Access(uint32_t access) {
	const bool generic_read = (access & 0x80000000u) != 0;
	const bool generic_write = (access & 0x40000000u) != 0;
	const bool read = generic_read || (access & 0x00000001u) || (access & 0x00000008u) ||
		(access & 0x00000020u) || (access & 0x00000080u) || (access & 0x00020000u);
	const bool write = generic_write || (access & 0x00000002u) || (access & 0x00000004u) ||
		(access & 0x00000010u) || (access & 0x00000100u);
	DWORD win = 0;
	if (read || !write) {
		win |= GENERIC_READ;
	}
	if (write) {
		win |= GENERIC_WRITE;
	}
	return win;
}

bool WantsWrite(uint32_t access) {
	return (access & 0x40000000u) != 0 || (access & 0x00000002u) != 0 || (access & 0x00000004u) != 0 ||
		(access & 0x00000010u) != 0 || (access & 0x00000100u) != 0;
}

DWORD Win32Disposition(uint32_t disposition) {
	switch (disposition) {
		case 0:
			return CREATE_ALWAYS;
		case 1:
			return OPEN_EXISTING;
		case 2:
			return CREATE_NEW;
		case 3:
			return OPEN_ALWAYS;
		case 4:
			return TRUNCATE_EXISTING;
		default:
			return CREATE_ALWAYS;
	}
}

DWORD Win32Share(uint32_t share) {
	DWORD win = 0;
	if (share & 1)
		win |= FILE_SHARE_READ;
	if (share & 2)
		win |= FILE_SHARE_WRITE;
	if (share & 4)
		win |= FILE_SHARE_DELETE;
	return win;
}

uint32_t Win32ToNtStatus(DWORD error, bool directory) {
	switch (error) {
		case ERROR_FILE_NOT_FOUND:
		case ERROR_NO_MORE_FILES:
			return directory ? kStatusObjectPathNotFound : kStatusObjectNameNotFound;
		case ERROR_PATH_NOT_FOUND:
		case ERROR_INVALID_DRIVE:
			return kStatusObjectPathNotFound;
		case ERROR_ACCESS_DENIED:
		case ERROR_WRITE_PROTECT:
			return kStatusAccessDenied;
		case ERROR_SHARING_VIOLATION:
		case ERROR_LOCK_VIOLATION:
			return 0xC0000043u;
		case ERROR_ALREADY_EXISTS:
		case ERROR_FILE_EXISTS:
			return 0xC0000035u;
		case ERROR_INVALID_NAME:
			return kStatusObjectNameInvalid;
		case ERROR_DIRECTORY:
			return 0xC0000103u;
		case ERROR_INVALID_HANDLE:
			return kStatusInvalidHandle;
		default:
			return 0xC0000001u;
	}
}

struct HostStat {
	uint64_t creation;
	uint64_t access;
	uint64_t write;
	uint64_t size;
	uint64_t allocation;
	uint32_t attributes;
	bool directory;
};

uint64_t ToU64(const FILETIME& ft) {
	return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

bool StatHost(const std::string& path, HostStat& st) {
	WIN32_FILE_ATTRIBUTE_DATA fad{};
	if (!GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fad)) {
		return false;
	}
	st.creation = ToU64(fad.ftCreationTime);
	st.access = ToU64(fad.ftLastAccessTime);
	st.write = ToU64(fad.ftLastWriteTime);
	st.size = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
	st.allocation = (st.size + 0xFFF) & ~0xFFFull;
	st.attributes = fad.dwFileAttributes;
	st.directory = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	return true;
}

void FillNetworkOpenInfo(uint32_t va, const HostStat& st) {
	if (va == 0) {
		return;
	}
	guest::ref<uint64_t>(va + 0x00) = st.creation;
	guest::ref<uint64_t>(va + 0x08) = st.access;
	guest::ref<uint64_t>(va + 0x10) = st.write;
	guest::ref<uint64_t>(va + 0x18) = st.write;
	guest::ref<uint64_t>(va + 0x20) = st.allocation;
	guest::ref<uint64_t>(va + 0x28) = st.size;
	guest::ref<uint32_t>(va + 0x30) = st.attributes;
	guest::ref<uint32_t>(va + 0x34) = 0;
}

uint32_t OpenFileCommon(uint32_t out_handle_va, uint32_t access, uint32_t attrs_va, uint32_t iosb,
						uint32_t share, uint32_t disposition, uint32_t options, const char* api,
						bool create) {
	ResolvedPath path;
	if (out_handle_va == 0 || !ResolveObjectName(attrs_va, path)) {
		if (attrs_va != 0) {
			const auto* attrs = guest::ptr<XboxObjectAttributes>(attrs_va);
			if (attrs->object_name != 0) {
				const auto* s = guest::ptr<AnsiString>(attrs->object_name);
				rt::log_line("[vfs] %s: attrs=%08X root=%08X name=%08X len=%u max=%u buf=%08X", api, attrs_va,
							 attrs->root_directory, attrs->object_name, s->length, s->maximum_length,
							 s->buffer);
			} else {
				rt::log_line("[vfs] %s: attrs=%08X root=%08X name=NULL", api, attrs_va,
							 attrs->root_directory);
			}
		}
		rt::log_line("[vfs] %s: bad OBJECT_ATTRIBUTES=%08X out=%08X", api, attrs_va, out_handle_va);
		SetIosb(iosb, kStatusObjectNameInvalid, 0);
		return kStatusObjectNameInvalid;
	}
	const bool directory = (options & 0x00000001u) != 0;
	const bool creation = create && disposition != 1 && disposition != 3;
	if (!path.writable && (WantsWrite(access) || creation)) {
		rt::log_line("[vfs] %s \"%s\" -> %s DENIED (read-only device)", api, path.guest.c_str(),
					 path.host.c_str());
		SetIosb(iosb, kStatusAccessDenied, 0);
		return kStatusAccessDenied;
	}
	DWORD win_access = Win32Access(access);
	if (!path.writable) {
		win_access &= ~GENERIC_WRITE;
	}
	DWORD flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED;
	if (directory) {
		flags |= FILE_FLAG_BACKUP_SEMANTICS;
	}
	DWORD win_disposition = Win32Disposition(disposition);
	if (!path.writable && disposition == 3) {
		win_disposition = OPEN_EXISTING;
	}
	bool directory_created = false;
	if (path.writable && win_disposition != OPEN_EXISTING) {
		if (directory) {
			const DWORD attrs = GetFileAttributesA(path.host.c_str());
			if (attrs == INVALID_FILE_ATTRIBUTES) {
				directory_created = vfs::ensure_dir_chain(path.host) != 0;
			} else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
				DeleteFileA(path.host.c_str());
				directory_created = vfs::ensure_dir_chain(path.host) != 0;
			}
			win_disposition = OPEN_EXISTING;
		} else {
			const size_t slash = path.host.find_last_of('\\');
			if (slash != std::string::npos) {
				vfs::ensure_dir_chain(path.host.substr(0, slash));
			}
		}
	}
	HANDLE host = CreateFileA(path.host.c_str(), win_access, Win32Share(share), nullptr, win_disposition,
							  flags, nullptr);
	bool opened_as_directory = directory;
	if (host == INVALID_HANDLE_VALUE && !directory) {
		const DWORD host_attrs = GetFileAttributesA(path.host.c_str());
		if (host_attrs != INVALID_FILE_ATTRIBUTES && (host_attrs & FILE_ATTRIBUTE_DIRECTORY)) {
			host = CreateFileA(path.host.c_str(), win_access, Win32Share(share), nullptr, win_disposition,
							   flags | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
			opened_as_directory = host != INVALID_HANDLE_VALUE;
		}
	}
	if (host == INVALID_HANDLE_VALUE) {
		const DWORD error = GetLastError();
		const uint32_t status = Win32ToNtStatus(error, directory);
		rt::log_line("[vfs] %s \"%s\" -> %s FAILED err=%lu status=%08X", api, path.guest.c_str(),
					 path.host.c_str(), error, status);
		SetIosb(iosb, status, 0);
		return status;
	}
	const DWORD create_result = GetLastError();
	const uint32_t handle = AddFileHandle(host, path.host, opened_as_directory, path.writable);
	guest::ref<uint32_t>(out_handle_va) = handle;
	const bool created = directory_created || (!directory && create_result != ERROR_ALREADY_EXISTS);
	SetIosb(iosb, kStatusSuccess, created ? 2u : 1u);
	rt::log_line("[vfs] %s \"%s\" -> %s access=%08X disp=%u opts=%X handle=%X", api, path.guest.c_str(),
				 path.host.c_str(), access, disposition, options, handle);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtCreateFile(uint32_t out_handle, uint32_t access, uint32_t attrs, uint32_t iosb,
								  uint32_t allocation_size, uint32_t file_attributes, uint32_t share,
								  uint32_t disposition, uint32_t options) {
	teb::HostScope host_scope;
	LogCall("NtCreateFile", access, attrs, share, disposition);
	(void)allocation_size;
	(void)file_attributes;
	return OpenFileCommon(out_handle, access, attrs, iosb, share, disposition, options, "NtCreateFile", true);
}

uint32_t __stdcall K_NtOpenFile(uint32_t out_handle, uint32_t access, uint32_t attrs, uint32_t iosb,
								uint32_t share, uint32_t options) {
	teb::HostScope host_scope;
	LogCall("NtOpenFile", access, attrs, share, options);
	return OpenFileCommon(out_handle, access, attrs, iosb, share, 1, options, "NtOpenFile", false);
}

uint32_t ReadWriteFile(uint32_t handle, uint32_t event, uint32_t iosb, uint32_t buffer, uint32_t length,
					   uint32_t offset_ptr, bool write, const char* api) {
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File || entry.directory) {
		SetIosb(iosb, kStatusInvalidHandle, 0);
		return kStatusInvalidHandle;
	}
	if (!entry.writable && write) {
		SetIosb(iosb, kStatusAccessDenied, 0);
		return kStatusAccessDenied;
	}
	HostStat st{};
	const bool have_stat = StatHost(entry.path, st);
	uint64_t offset = entry.position;
	if (offset_ptr != 0) {
		offset = guest::ref<uint64_t>(offset_ptr);
	}
	if (!write && have_stat && offset >= st.size) {
		SetIosb(iosb, kStatusEndOfFile, 0);
		return kStatusEndOfFile;
	}
	OVERLAPPED ov{};
	ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFu);
	ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
	DWORD transferred = 0;
	BOOL ok;
	if (write) {
		ok = WriteFile(entry.host, guest::ptr<void>(buffer), length, &transferred, &ov);
	} else {
		ok = ReadFile(entry.host, guest::ptr<void>(buffer), length, &transferred, &ov);
	}
	if (!ok) {
		const DWORD error = GetLastError();
		if (error == ERROR_IO_PENDING) {
			ok = GetOverlappedResult(entry.host, &ov, &transferred, TRUE);
		}
		if (!ok) {
			const uint32_t status = Win32ToNtStatus(GetLastError(), false);
			rt::log_line("[vfs] %s %s FAILED err=%lu", api, entry.path.c_str(), GetLastError());
			SetIosb(iosb, status, 0);
			return status;
		}
	}
	{
		std::lock_guard<std::mutex> lock(g_handle_mutex);
		auto it = g_handles.find(handle);
		if (it != g_handles.end()) {
			it->second.position = offset + transferred;
		}
	}
	SetIosb(iosb, kStatusSuccess, transferred);
	if (event != 0) {
		SetEvent(AnyHandle(event));
	}
	rt::log_line("[vfs] %s %s off=%llu len=%u -> %u bytes tid=%lu caller=%08X", api, entry.path.c_str(),
				 static_cast<unsigned long long>(offset), length, transferred, GetCurrentThreadId(),
				 g_guest_caller);
	if (length >= 0x8000) {
		const uint32_t* head = guest::ptr<const uint32_t>(buffer);
		rt::log_line("[vfs]   head %08X %08X %08X %08X %08X %08X %08X %08X", head[0], head[1], head[2],
					 head[3], head[4], head[5], head[6], head[7]);

		const uint32_t guest_esp = g_guest_esp;
		const uint32_t guest_ebp = g_guest_ebp;
		LogGuestStack(guest_esp, guest_ebp, 14);

		char scan[400];
		size_t used = std::snprintf(scan, sizeof(scan), "[vfs]   stack scan:");
		uint32_t end = guest_esp;
		MEMORY_BASIC_INFORMATION mbi{};
		if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(guest_esp)), &mbi, sizeof(mbi)) !=
				0 &&
			mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0) {
			const uint64_t region_end =
				static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress)) + mbi.RegionSize;
			uint64_t limit = static_cast<uint64_t>(guest_esp) + 0x800;
			if (region_end < limit) {
				limit = region_end;
			}
			end = static_cast<uint32_t>(limit);
		}
		for (uint32_t va = guest_esp; va + 4 <= end && used < sizeof(scan) - 12; va += 4) {
			const uint32_t word = *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(va));
			if (word >= 0x11000u && word < 0x353BCCu) {
				used += std::snprintf(scan + used, sizeof(scan) - used, " %08X", word);
			}
		}
		rt::log_line("%s", scan);
	}
	return kStatusSuccess;
}

uint32_t __stdcall K_NtReadFile(uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context,
								uint32_t iosb, uint32_t buffer, uint32_t length, uint32_t offset) {
	teb::HostScope host_scope;
	LogCall("NtReadFile", handle, length, offset);
	(void)apc;
	(void)apc_context;
	return ReadWriteFile(handle, event, iosb, buffer, length, offset, false, "NtReadFile");
}

uint32_t __stdcall K_NtWriteFile(uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context,
								 uint32_t iosb, uint32_t buffer, uint32_t length, uint32_t offset) {
	teb::HostScope host_scope;
	LogCall("NtWriteFile", handle, length, offset);
	(void)apc;
	(void)apc_context;
	return ReadWriteFile(handle, event, iosb, buffer, length, offset, true, "NtWriteFile");
}

uint32_t __stdcall K_NtQueryInformationFile(uint32_t handle, uint32_t iosb, uint32_t info, uint32_t length,
											uint32_t info_class) {
	teb::HostScope host_scope;
	LogCall("NtQueryInformationFile", handle, info, length, info_class);
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
		SetIosb(iosb, kStatusInvalidHandle, 0);
		return kStatusInvalidHandle;
	}
	HostStat st{};
	if (!StatHost(entry.path, st)) {
		SetIosb(iosb, kStatusObjectNameNotFound, 0);
		return kStatusObjectNameNotFound;
	}
	uint32_t written = 0;
	switch (info_class) {
		case 0x04: {
			if (length < 0x28)
				break;
			guest::ref<uint64_t>(info + 0x00) = st.creation;
			guest::ref<uint64_t>(info + 0x08) = st.access;
			guest::ref<uint64_t>(info + 0x10) = st.write;
			guest::ref<uint64_t>(info + 0x18) = st.write;
			guest::ref<uint32_t>(info + 0x20) = st.attributes;
			written = 0x28;
			break;
		}
		case 0x05: {
			if (length < 0x18)
				break;
			guest::ref<uint64_t>(info + 0x00) = st.allocation;
			guest::ref<uint64_t>(info + 0x08) = st.size;
			guest::ref<uint32_t>(info + 0x10) = 1;
			guest::ref<uint8_t>(info + 0x14) = 0;
			guest::ref<uint8_t>(info + 0x15) = st.directory ? 1 : 0;
			written = 0x18;
			break;
		}
		case 0x06:
			if (length < 8)
				break;
			guest::ref<uint64_t>(info) = 0;
			written = 8;
			break;
		case 0x09:
			if (length < 4)
				break;
			{
				const std::string name = entry.path;
				const uint32_t copy =
					name.size() < length - 4 ? static_cast<uint32_t>(name.size()) : length - 4;
				guest::ref<uint32_t>(info) = copy;
				std::memcpy(guest::ptr<uint8_t>(info + 4), name.data(), copy);
				written = 4 + copy;
			}
			break;
		case 0x0E:
			if (length < 8)
				break;
			guest::ref<uint64_t>(info) = entry.position;
			written = 8;
			break;
		case 0x22:
			if (length < 0x38)
				break;
			FillNetworkOpenInfo(info, st);
			written = 0x38;
			break;
		case 0x23:
			if (length < 8)
				break;
			guest::ref<uint32_t>(info) = st.attributes;
			guest::ref<uint32_t>(info + 4) = 0;
			written = 8;
			break;
		default:
			rt::log_line("[vfs] NtQueryInformationFile \"%s\": unsupported class %X", entry.path.c_str(),
						 info_class);
			SetIosb(iosb, kStatusNotSupported, 0);
			return kStatusNotSupported;
	}
	SetIosb(iosb, kStatusSuccess, written);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtSetInformationFile(uint32_t handle, uint32_t iosb, uint32_t info, uint32_t length,
										  uint32_t info_class) {
	teb::HostScope host_scope;
	LogCall("NtSetInformationFile", handle, info, length, info_class);
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
		SetIosb(iosb, kStatusInvalidHandle, 0);
		return kStatusInvalidHandle;
	}
	switch (info_class) {
		case 0x04: {
			if (length < 0x28)
				break;
			if (!entry.writable) {
				SetIosb(iosb, kStatusAccessDenied, 0);
				return kStatusAccessDenied;
			}
			FILETIME creation{}, access{}, write{};
			const uint64_t c = guest::ref<uint64_t>(info + 0x00);
			const uint64_t a = guest::ref<uint64_t>(info + 0x08);
			const uint64_t w = guest::ref<uint64_t>(info + 0x10);
			const uint32_t attrs = guest::ref<uint32_t>(info + 0x20);
			if (c != 0 || a != 0 || w != 0) {
				creation.dwLowDateTime = static_cast<DWORD>(c);
				creation.dwHighDateTime = static_cast<DWORD>(c >> 32);
				access.dwLowDateTime = static_cast<DWORD>(a);
				access.dwHighDateTime = static_cast<DWORD>(a >> 32);
				write.dwLowDateTime = static_cast<DWORD>(w);
				write.dwHighDateTime = static_cast<DWORD>(w >> 32);
				SetFileTime(entry.host, &creation, &access, &write);
			}
			if (attrs != 0) {
				SetFileAttributesA(entry.path.c_str(), attrs);
			}
			break;
		}
		case 0x0D: {
			const bool remove = length >= 1 && guest::ref<uint8_t>(info) != 0;
			std::lock_guard<std::mutex> lock(g_handle_mutex);
			auto it = g_handles.find(handle);
			if (it != g_handles.end()) {
				it->second.delete_on_close = remove;
			}
		} break;
		case 0x0E:
			if (length < 8)
				break;
			{
				std::lock_guard<std::mutex> lock(g_handle_mutex);
				auto it = g_handles.find(handle);
				if (it != g_handles.end()) {
					it->second.position = guest::ref<uint64_t>(info);
				}
			}
			break;
		case 0x13: {
			if (length < 8 || !entry.writable) {
				SetIosb(iosb, kStatusAccessDenied, 0);
				return kStatusAccessDenied;
			}
			LARGE_INTEGER size{};
			size.QuadPart = static_cast<LONGLONG>(guest::ref<uint64_t>(info));
			if (!SetFilePointerEx(entry.host, size, nullptr, FILE_BEGIN) || !SetEndOfFile(entry.host)) {
				SetIosb(iosb, kStatusAccessDenied, 0);
				return kStatusAccessDenied;
			}
		} break;
		default:
			rt::log_line("[vfs] NtSetInformationFile \"%s\": unsupported class %X", entry.path.c_str(),
						 info_class);
			SetIosb(iosb, kStatusNotSupported, 0);
			return kStatusNotSupported;
	}
	SetIosb(iosb, kStatusSuccess, 0);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtQueryFullAttributesFile(uint32_t attrs, uint32_t info) {
	teb::HostScope host_scope;
	LogCall("NtQueryFullAttributesFile", attrs, info);
	ResolvedPath path;
	if (!ResolveObjectName(attrs, path)) {
		return kStatusObjectNameInvalid;
	}
	HostStat st{};
	if (!StatHost(path.host, st)) {
		rt::log_line("[vfs] NtQueryFullAttributesFile \"%s\" -> %s not found", path.guest.c_str(),
					 path.host.c_str());
		return kStatusObjectNameNotFound;
	}
	FillNetworkOpenInfo(info, st);
	return kStatusSuccess;
}

bool WildcardMatch(const char* pattern, const char* name) {
	while (*pattern != '\0') {
		if (*pattern == '*') {
			++pattern;
			if (*pattern == '\0') {
				return true;
			}
			for (const char* p = name; *p != '\0'; ++p) {
				if (WildcardMatch(pattern, p)) {
					return true;
				}
			}
			return false;
		}
		if (*name == '\0') {
			return false;
		}
		if (*pattern != '?' &&
			std::tolower(static_cast<unsigned char>(*pattern)) !=
				std::tolower(static_cast<unsigned char>(*name))) {
			return false;
		}
		++pattern;
		++name;
	}
	return *name == '\0';
}

size_t DirectoryRecordSize(uint32_t info_class) {
	switch (info_class) {
		case 0x01:
			return 0x40;
		case 0x02:
			return 0x44;
		case 0x03:
			return 0x5E;
		case 0x0C:
			return 0x0C;
		default:
			return 0;
	}
}

uint32_t BuildDirectoryRecord(uint8_t* dst, uint32_t info_class, const std::string& name,
							  const HostStat& st) {
	const size_t header = DirectoryRecordSize(info_class);
	std::memset(dst, 0, header);
	if (info_class == 0x0C) {
		const uint32_t len = static_cast<uint32_t>(name.size());
		std::memcpy(dst + 0x08, &len, 4);
	} else {
		std::memcpy(dst + 0x08, &st.creation, 8);
		std::memcpy(dst + 0x10, &st.access, 8);
		std::memcpy(dst + 0x18, &st.write, 8);
		std::memcpy(dst + 0x20, &st.write, 8);
		std::memcpy(dst + 0x28, &st.size, 8);
		std::memcpy(dst + 0x30, &st.allocation, 8);
		std::memcpy(dst + 0x38, &st.attributes, 4);
		const uint32_t len = static_cast<uint32_t>(name.size());
		std::memcpy(dst + 0x3C, &len, 4);
	}
	std::memcpy(dst + header, name.data(), name.size());
	return static_cast<uint32_t>(header + name.size());
}

uint32_t __stdcall K_NtQueryDirectoryFile(uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context,
										  uint32_t iosb, uint32_t info, uint32_t length, uint32_t info_class,
										  uint32_t file_name, uint32_t restart) {
	teb::HostScope host_scope;
	LogCall("NtQueryDirectoryFile", handle, info, length, info_class);
	(void)event;
	(void)apc;
	(void)apc_context;
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File || !entry.directory) {
		SetIosb(iosb, kStatusInvalidHandle, 0);
		return kStatusInvalidHandle;
	}
	const size_t header = DirectoryRecordSize(info_class);
	if (header == 0) {
		rt::log_line("[vfs] NtQueryDirectoryFile \"%s\": unsupported class %X", entry.path.c_str(),
					 info_class);
		SetIosb(iosb, kStatusNotSupported, 0);
		return kStatusNotSupported;
	}
	std::string pattern = "*";
	if (file_name != 0) {
		ReadGuestString(file_name, pattern);
	}
	const bool rescan = restart != 0 || !entry.dir_scanned || entry.dir_class != info_class || file_name != 0;
	std::vector<std::string> names;
	if (rescan) {
		if (!vfs::list_dir(entry.path, names)) {
			SetIosb(iosb, kStatusObjectPathNotFound, 0);
			return kStatusObjectPathNotFound;
		}
		std::vector<std::string> filtered;
		for (const auto& name : names) {
			if (WildcardMatch(pattern.c_str(), name.c_str())) {
				filtered.push_back(name);
			}
		}
		names.swap(filtered);
	}
	size_t index = rescan ? 0 : entry.dir_index;
	uint32_t written = 0;
	bool filled = false;
	while (index < names.size()) {
		const std::string host = entry.path + "\\" + names[index];
		HostStat st{};
		if (!StatHost(host, st)) {
			++index;
			continue;
		}
		const uint32_t record = static_cast<uint32_t>(header + names[index].size());
		const uint32_t aligned = (record + 7u) & ~7u;
		if (written + record > length) {
			if (!filled) {
				SetIosb(iosb, kStatusBufferTooSmall, 0);
				return kStatusBufferTooSmall;
			}
			break;
		}

		bool more =
			index + 1 < names.size() && written + aligned + header + names[index + 1].size() <= length;
		const uint32_t next = more ? aligned : 0u;
		BuildDirectoryRecord(guest::ptr<uint8_t>(info + written), info_class, names[index], st);
		std::memcpy(guest::ptr<uint8_t>(info + written), &next, 4);
		written += more ? aligned : record;
		++index;
		filled = true;
	}
	{
		std::lock_guard<std::mutex> lock(g_handle_mutex);
		auto it = g_handles.find(handle);
		if (it != g_handles.end()) {
			it->second.dir_scanned = true;
			it->second.dir_index = index;
			it->second.dir_class = static_cast<uint16_t>(info_class);
			if (rescan) {
				it->second.dir_entries = names;
			}
		}
	}
	if (!filled) {
		SetIosb(iosb, kStatusNoMoreFiles, 0);
		return kStatusNoMoreFiles;
	}
	SetIosb(iosb, kStatusSuccess, written);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtQueryVolumeInformationFile(uint32_t handle, uint32_t iosb, uint32_t info,
												  uint32_t length, uint32_t info_class) {
	teb::HostScope host_scope;
	LogCall("NtQueryVolumeInformationFile", handle, info, length, info_class);
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) ||
		(entry.type != ObjType::File && entry.type != ObjType::SymbolicLink)) {
		SetIosb(iosb, kStatusInvalidHandle, 0);
		return kStatusInvalidHandle;
	}
	uint32_t written = 0;

	const bool disk = entry.writable;
	switch (info_class) {
		case 1: {
			if (length < 0x14)
				break;
			std::memset(guest::ptr<uint8_t>(info), 0, 0x14);
			guest::ref<uint32_t>(info + 0x08) = 0x42464D43;
			guest::ref<uint32_t>(info + 0x0C) = 0;
			written = 0x14;
			break;
		}
		case 2: {
			if (length < 4)
				break;
			guest::ref<uint32_t>(info) = 0;
			written = 4;
			break;
		}
		case 3: {
			if (length < 0x18)
				break;
			std::memset(guest::ptr<uint8_t>(info), 0, 0x18);
			const uint64_t clusters = disk ? 0x40000u : 0x20000u;
			guest::ref<uint64_t>(info + 0x00) = clusters;
			guest::ref<uint64_t>(info + 0x08) = clusters;
			if (disk) {
				guest::ref<uint32_t>(info + 0x10) = 32;
				guest::ref<uint32_t>(info + 0x14) = 512;
			} else {
				guest::ref<uint32_t>(info + 0x10) = 4;
				guest::ref<uint32_t>(info + 0x14) = 512;
			}
			written = 0x18;
			break;
		}
		case 4: {
			if (length < 8)
				break;
			guest::ref<uint32_t>(info + 0x00) = disk ? 7 : 2;
			guest::ref<uint32_t>(info + 0x04) = disk ? 0 : 2;
			written = 8;
			break;
		}
		case 5: {
			if (length < 0x14)
				break;
			std::memset(guest::ptr<uint8_t>(info), 0, 0x14);
			guest::ref<uint32_t>(info + 0x00) = 0x0F;
			guest::ref<uint32_t>(info + 0x04) = 42;

			guest::ref<uint32_t>(info + 0x08) = 4;
			std::memcpy(guest::ptr<uint8_t>(info + 0x0C), "FATX", 4);
			written = 0x14;
			break;
		}
		case 7: {
			if (length < 0x20)
				break;
			std::memset(guest::ptr<uint8_t>(info), 0, 0x20);
			const uint64_t clusters = disk ? 0x40000u : 0x20000u;
			guest::ref<uint64_t>(info + 0x00) = clusters;
			guest::ref<uint64_t>(info + 0x08) = clusters;
			guest::ref<uint64_t>(info + 0x10) = clusters;
			guest::ref<uint32_t>(info + 0x18) = disk ? 32 : 4;
			guest::ref<uint32_t>(info + 0x1C) = 512;
			written = 0x20;
			break;
		}
		default:
			rt::log_line("[vfs] NtQueryVolumeInformationFile: unsupported class %X", info_class);
			SetIosb(iosb, kStatusNotSupported, 0);
			return kStatusNotSupported;
	}
	SetIosb(iosb, kStatusSuccess, written);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtFsControlFile(uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context,
									 uint32_t iosb, uint32_t code, uint32_t in_buffer, uint32_t in_length,
									 uint32_t out_buffer, uint32_t out_length) {
	teb::HostScope host_scope;
	LogCall("NtFsControlFile", handle, code, in_length, out_length);
	(void)event;
	(void)apc;
	(void)apc_context;
	(void)in_buffer;
	(void)out_buffer;
	rt::log_line("[vfs] NtFsControlFile code=%08X unsupported", code);
	SetIosb(iosb, kStatusInvalidDeviceRequest, 0);
	return kStatusInvalidDeviceRequest;
}

uint32_t __stdcall K_NtDeviceIoControlFile(uint32_t handle, uint32_t event, uint32_t apc,
										   uint32_t apc_context, uint32_t iosb, uint32_t code,
										   uint32_t in_buffer, uint32_t in_length, uint32_t out_buffer,
										   uint32_t out_length) {
	teb::HostScope host_scope;
	LogCall("NtDeviceIoControlFile", handle, code, in_length, out_length);
	(void)event;
	(void)apc;
	(void)apc_context;
	(void)in_buffer;
	(void)out_buffer;
	rt::log_line("[vfs] NtDeviceIoControlFile code=%08X unsupported", code);
	SetIosb(iosb, kStatusInvalidDeviceRequest, 0);
	return kStatusInvalidDeviceRequest;
}

uint32_t __stdcall K_NtFlushBuffersFile(uint32_t handle, uint32_t iosb) {
	teb::HostScope host_scope;
	LogCall("NtFlushBuffersFile", handle, iosb);
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
		SetIosb(iosb, kStatusInvalidHandle, 0);
		return kStatusInvalidHandle;
	}
	FlushFileBuffers(entry.host);
	SetIosb(iosb, kStatusSuccess, 0);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtOpenSymbolicLinkObject(uint32_t out_handle, uint32_t attrs) {
	teb::HostScope host_scope;
	LogCall("NtOpenSymbolicLinkObject", out_handle, attrs);
	if (out_handle == 0 || attrs == 0) {
		return kStatusObjectNameInvalid;
	}
	const auto* object_attributes = guest::ptr<XboxObjectAttributes>(attrs);
	std::string name;
	if (!ReadGuestString(object_attributes->object_name, name)) {
		rt::log_line("[vfs] NtOpenSymbolicLinkObject: bad attrs=%08X root=%08X name=%08X", attrs,
					 object_attributes->root_directory, object_attributes->object_name);
		return kStatusObjectNameInvalid;
	}
	std::string target;
	if (!vfs::lookup_link(name, target)) {
		rt::log_line("[vfs] NtOpenSymbolicLinkObject \"%s\" not found", name.c_str());
		return kStatusObjectNameNotFound;
	}
	const uint32_t handle = AddHandle(ObjType::SymbolicLink, nullptr);
	{
		std::lock_guard<std::mutex> lock(g_handle_mutex);
		g_handles[handle].path = target;
	}
	guest::ref<uint32_t>(out_handle) = handle;
	rt::log_line("[vfs] NtOpenSymbolicLinkObject \"%s\" -> \"%s\" handle=%X", name.c_str(), target.c_str(),
				 handle);
	return kStatusSuccess;
}

uint32_t __stdcall K_NtQuerySymbolicLinkObject(uint32_t handle, uint32_t out_string,
											   uint32_t returned_length) {
	teb::HostScope host_scope;
	LogCall("NtQuerySymbolicLinkObject", handle, out_string, returned_length);
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::SymbolicLink) {
		return kStatusInvalidHandle;
	}
	if (out_string != 0) {
		auto* s = guest::ptr<AnsiString>(out_string);
		const size_t copy = entry.path.size() < s->maximum_length ? entry.path.size() : s->maximum_length;
		std::memcpy(guest::ptr<uint8_t>(s->buffer), entry.path.data(), copy);
		s->length = static_cast<uint16_t>(copy);
	}
	if (returned_length != 0) {
		guest::ref<uint32_t>(returned_length) = static_cast<uint32_t>(entry.path.size() + 1);
	}
	return kStatusSuccess;
}

std::mutex g_object_mutex;
std::map<uint32_t, uint32_t> g_handle_objects;
std::map<uint32_t, uint32_t> g_object_handles;

uint32_t FileObjectContext(uint32_t object) {
	uint32_t context = guest::ref<uint32_t>(object + 8);
	if (context == 0) {
		context = guest::alloc(0x40, 16);
		if (context != 0) {
			std::memset(guest::ptr<uint8_t>(context), 0, 0x40);
			guest::ref<uint32_t>(object + 8) = context;
		}
	}
	return context;
}

uint32_t __stdcall K_ObReferenceObjectByHandle(uint32_t handle, uint32_t object_type, uint32_t out_object) {
	teb::HostScope host_scope;
	LogCall("ObReferenceObjectByHandle", handle, object_type, out_object);
	HandleEntry entry{};
	if (!GetHandleEntry(handle, &entry)) {
		return kStatusInvalidHandle;
	}
	uint32_t object = 0;
	{
		std::lock_guard<std::mutex> lock(g_object_mutex);
		auto it = g_handle_objects.find(handle);
		if (it == g_handle_objects.end()) {
			object = guest::alloc(0x40, 16);
			std::memset(guest::ptr<uint8_t>(object), 0, 0x40);
			g_handle_objects[handle] = object;
			g_object_handles[object] = handle;
		} else {
			object = it->second;
		}
	}
	if (out_object != 0) {
		guest::ref<uint32_t>(out_object) = object;
	}
	return kStatusSuccess;
}

int64_t NowFileTime100ns() {
	FILETIME ft;
	GetSystemTimeAsFileTime(&ft);
	return (static_cast<int64_t>(ft.dwHighDateTime) << 32) | static_cast<int64_t>(ft.dwLowDateTime);
}

struct TimerState {
	HANDLE guest_event = nullptr;
	HANDLE wake = nullptr;
	HANDLE hrtimer = nullptr;
	HANDLE thread = nullptr;
	std::mutex mutex;
	int64_t due = 0;
	uint32_t period_ms = 0;
	bool quit = false;
};

std::mutex g_timers_mutex;
std::map<uint32_t, TimerState*> g_timers;

DWORD WINAPI TimerThreadProc(LPVOID param) {
	auto* state = static_cast<TimerState*>(param);
	for (;;) {
		int64_t due = 0;
		{
			std::lock_guard<std::mutex> lock(state->mutex);
			if (state->quit) {
				break;
			}
			due = state->due;
		}
		if (due == 0) {
			WaitForSingleObject(state->wake, INFINITE);
			continue;
		}
		int64_t relative = due - NowFileTime100ns();
		if (relative < 1) {
			relative = 1;
		}
		if (state->hrtimer == nullptr) {
			Sleep(static_cast<DWORD>((relative + 9999) / 10000));
			SetEvent(state->guest_event);
		} else {
			LARGE_INTEGER rel{};
			rel.QuadPart = -relative;
			if (!SetWaitableTimer(state->hrtimer, &rel, 0, nullptr, nullptr, FALSE)) {
				Sleep(static_cast<DWORD>((relative + 9999) / 10000));
			}
			HANDLE waits[2] = {state->hrtimer, state->wake};
			if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0) {
				continue;
			}
			SetEvent(state->guest_event);
		}
		std::lock_guard<std::mutex> lock(state->mutex);
		if (state->due == due) {
			state->due = state->period_ms != 0
				? NowFileTime100ns() + static_cast<int64_t>(state->period_ms) * 10000
				: 0;
		}
	}
	return 0;
}

uint32_t __stdcall K_NtCreateTimer(uint32_t out_handle, uint32_t attributes, uint32_t type) {
	teb::HostScope host_scope;
	LogCall("NtCreateTimer", out_handle, attributes, type);
	(void)type;
	HANDLE event = CreateEventA(nullptr, FALSE, FALSE, nullptr);
	if (event == nullptr) {
		return 0xC0000017u;
	}
	auto* state = new TimerState();
	state->guest_event = event;
	state->wake = CreateEventA(nullptr, FALSE, FALSE, nullptr);
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif
	state->hrtimer =
		CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
	if (state->hrtimer == nullptr) {
		state->hrtimer = CreateWaitableTimerW(nullptr, FALSE, nullptr);
	}
	state->thread = CreateThread(nullptr, 0, TimerThreadProc, state, 0, nullptr);
	if (state->thread != nullptr) {
		CloseHandle(state->thread);
	}
	const uint32_t handle = AddHandle(ObjType::Timer, event);
	{
		std::lock_guard<std::mutex> lock(g_timers_mutex);
		g_timers[handle] = state;
	}
	guest::ref<uint32_t>(out_handle) = handle;
	return kStatusSuccess;
}

uint32_t __stdcall K_NtSetTimerEx(uint32_t timer, uint32_t due_ptr, uint32_t period, uint32_t apc,
								  uint32_t apc_context, uint32_t resume, uint32_t timer_type,
								  uint32_t extra) {
	teb::HostScope host_scope;
	LogCall("NtSetTimerEx", timer, due_ptr, period, apc, apc_context, resume);
	TimerState* state = nullptr;
	{
		std::lock_guard<std::mutex> lock(g_timers_mutex);
		auto it = g_timers.find(timer);
		if (it != g_timers.end()) {
			state = it->second;
		}
	}
	if (state == nullptr) {
		return kStatusInvalidHandle;
	}
	(void)apc;
	(void)apc_context;
	(void)resume;
	(void)timer_type;
	(void)extra;
	if (due_ptr == 0) {
		std::lock_guard<std::mutex> lock(state->mutex);
		state->due = 0;
		SetEvent(state->wake);
		return kStatusSuccess;
	}
	const int64_t due = static_cast<int64_t>(guest::ref<uint64_t>(due_ptr));
	const int64_t due_abs = due < 0 ? NowFileTime100ns() - due : due;
	const uint32_t period_ms = period == 0 ? 0 : static_cast<uint32_t>((period + 9999) / 10000);
	{
		std::lock_guard<std::mutex> lock(state->mutex);
		state->due = due_abs;
		state->period_ms = period_ms;
	}
	SetEvent(state->wake);
	return kStatusSuccess;
}

uint32_t __stdcall K_RtlRaiseException(uint32_t record) {
	teb::HostScope host_scope;
	uint32_t code = 0;
	if (record != 0) {
		code = guest::ref<uint32_t>(record);
	}
	rt::log_line("[knl] RtlRaiseException code=%08X on thread %lu", code, GetCurrentThreadId());
	(void)host_scope;
	ExitThread(code != 0 ? code : 1u);
}

uint32_t __stdcall K_RtlUnwind(uint32_t target_frame, uint32_t target_ip, uint32_t exception_record,
							   uint32_t return_value) {
	teb::HostScope host_scope;
	LogCall("RtlUnwind", target_frame, target_ip, exception_record, return_value);
	return kStatusSuccess;
}

uint32_t __stdcall K_IoCreateDevice(uint32_t device_object, uint32_t extension_size, uint32_t device_name,
									uint32_t device_type, uint32_t exclusive, uint32_t out_device) {
	teb::HostScope host_scope;
	LogCall("IoCreateDevice", device_object, device_name, device_type);
	(void)extension_size;
	(void)exclusive;
	if (out_device != 0) {
		guest::ref<uint32_t>(out_device) = device_object;
	}
	return kStatusSuccess;
}

uint32_t __stdcall K_IoInvalidDeviceRequest(uint32_t irp, uint32_t device_object) {
	teb::HostScope host_scope;
	LogCall("IoInvalidDeviceRequest", irp, device_object);
	return kStatusSuccess;
}

uint32_t __stdcall K_IofCompleteRequest(uint32_t irp, uint32_t priority_boost) {
	teb::HostScope host_scope;
	LogCall("IofCompleteRequest", irp, priority_boost);
	return kStatusSuccess;
}

uint32_t __stdcall K_IoStartPacket(uint32_t device_object, uint32_t irp, uint32_t key,
								   uint32_t cancel_routine) {
	teb::HostScope host_scope;
	LogCall("IoStartPacket", device_object, irp, key, cancel_routine);
	return kStatusSuccess;
}

uint32_t __stdcall K_IoStartNextPacket(uint32_t device_object, uint32_t cancel_routine) {
	teb::HostScope host_scope;
	LogCall("IoStartNextPacket", device_object, cancel_routine);
	return kStatusSuccess;
}

uint32_t __stdcall K_IoQueryVolumeInformation(uint32_t device_object, uint32_t fs_class, uint32_t length,
											  uint32_t fs_info, uint32_t iosb) {
	teb::HostScope host_scope;
	LogCall("IoQueryVolumeInformation", device_object, fs_class, length, fs_info);
	if (fs_class == 5 && fs_info != 0 && length >= 0x10) {
		bool writable = true;
		{
			std::lock_guard<std::mutex> lock(g_object_mutex);
			auto it = g_object_handles.find(device_object);
			if (it != g_object_handles.end()) {
				HandleEntry entry{};
				if (GetHandleEntry(it->second, &entry)) {
					writable = entry.writable;
				}
			}
		}
		const char* fs_name = writable ? "FATX" : "GDFX";
		auto* out = guest::ptr<uint8_t>(fs_info);
		std::memset(out, 0, length);
		guest::ref<uint32_t>(fs_info + 8) = 4;
		std::memcpy(out + 0xC, fs_name, 4);

		const uint32_t context = FileObjectContext(device_object);
		if (context != 0) {
			if (writable) {
				guest::ref<uint32_t>(context) = 0;
				guest::ref<uint32_t>(context + 0x1C) = 0x4000;
			} else {
				guest::ref<uint32_t>(context) = 0x800;
			}
		}

		if (iosb != 0) {
			guest::ref<uint32_t>(iosb) = kStatusSuccess;
		}
		return kStatusSuccess;
	}
	if (iosb != 0) {
		guest::ref<uint32_t>(iosb) = kStatusInvalidDeviceRequest;
	}
	return kStatusInvalidDeviceRequest;
}

uint32_t __stdcall K_IoDismountVolumeByName(uint32_t name) {
	teb::HostScope host_scope;
	LogCall("IoDismountVolumeByName", name);
	return kStatusSuccess;
}

uint32_t __stdcall K_MmQueryStatistics(uint32_t out_stats) {
	teb::HostScope host_scope;
	LogCall("MmQueryStatistics", out_stats);
	if (out_stats != 0) {
		std::memset(guest::ptr<uint8_t>(out_stats), 0, 0x40);
	}
	return kStatusSuccess;
}

uint32_t __stdcall K_MmLockUnlockBufferPages(uint32_t base, uint32_t size, uint32_t unlock) {
	teb::HostScope host_scope;
	LogCall("MmLockUnlockBufferPages", base, size, unlock);
	return kStatusSuccess;
}

uint32_t __stdcall K_MmLockUnlockPhysicalPage(uint32_t va, uint32_t unlock) {
	teb::HostScope host_scope;
	LogCall("MmLockUnlockPhysicalPage", va, unlock);
	return kStatusSuccess;
}

uint32_t __stdcall K_HalGetInterruptVector(uint32_t level, uint32_t out_irql) {
	teb::HostScope host_scope;
	LogCall("HalGetInterruptVector", level, out_irql);
	if (out_irql != 0) {
		guest::ref<uint8_t>(out_irql) = 0;
	}
	return 0x20;
}

uint32_t __stdcall K_KeInitializeInterrupt(uint32_t interrupt, uint32_t service_routine,
										   uint32_t service_context, uint32_t vector, uint32_t irql,
										   uint32_t mode, uint32_t shared) {
	teb::HostScope host_scope;
	LogCall("KeInitializeInterrupt", interrupt, service_routine, service_context, vector, irql, mode);
	(void)shared;
	return kStatusSuccess;
}

uint32_t __stdcall K_AvGetSavedDataAddress() {
	teb::HostScope host_scope;
	LogCall("AvGetSavedDataAddress");
	return 0;
}

uint32_t __stdcall K_AvSetSavedDataAddress(uint32_t address) {
	teb::HostScope host_scope;
	LogCall("AvSetSavedDataAddress", address);
	return kStatusSuccess;
}

uint32_t __stdcall K_AvSendTVEncoderOption(uint32_t option, uint32_t input, uint32_t length,
										   uint32_t output) {
	teb::HostScope host_scope;
	LogCall("AvSendTVEncoderOption", option, input, length, output);
	return kStatusSuccess;
}

uint32_t __stdcall K_AvSetDisplayMode(uint32_t avp, uint32_t mode, uint32_t width, uint32_t height,
									  uint32_t bpp, uint32_t flags) {
	teb::HostScope host_scope;
	LogCall("AvSetDisplayMode", avp, mode, width, height);
	(void)bpp;
	(void)flags;
	return kStatusSuccess;
}

std::map<std::pair<uint32_t, uint32_t>, std::vector<uint8_t>>& PciConfig() {
	static std::map<std::pair<uint32_t, uint32_t>, std::vector<uint8_t>> space;
	return space;
}

uint32_t __stdcall K_HalReadWritePCISpace(uint32_t bus, uint32_t slot, uint32_t offset, uint32_t buffer,
										  uint32_t length, uint32_t write) {
	teb::HostScope host_scope;
	LogCall("HalReadWritePCISpace", bus, slot, offset, buffer, length, write);
	auto& space = PciConfig();
	std::vector<uint8_t>& device = space[{bus, slot}];
	if (device.empty()) {
		device.resize(256);
	}
	if (buffer == 0 || length > 256 || offset + length > 256) {
		return kStatusSuccess;
	}
	uint8_t* memory = guest::ptr<uint8_t>(buffer);
	if (write != 0) {
		std::memcpy(device.data() + offset, memory, length);
	} else {
		std::memcpy(memory, device.data() + offset, length);
	}
	return kStatusSuccess;
}

uint32_t __stdcall K_HalBootSMCVideoMode(uint32_t mode) {
	teb::HostScope host_scope;
	LogCall("HalBootSMCVideoMode", mode);
	return kStatusSuccess;
}

uint32_t __stdcall K_KeSynchronizeExecution(uint32_t interrupt, uint32_t routine, uint32_t context) {
	teb::HostScope host_scope;
	LogCall("KeSynchronizeExecution", interrupt, routine, context);
	using Routine = uint8_t(__stdcall*)(uint32_t);
	auto fn = reinterpret_cast<Routine>(guest::ptr<uint8_t>(routine));
	return fn(context) != 0 ? 1u : 0u;
}

uint32_t __stdcall K_RtlCompareMemoryUlong(uint32_t source, uint32_t length, uint32_t pattern) {
	teb::HostScope host_scope;
	LogCall("RtlCompareMemoryUlong", source, length, pattern);
	const auto* p = guest::ptr<const uint32_t>(source);
	const uint32_t count = length / 4;
	uint32_t i = 0;
	while (i < count && p[i] == pattern) {
		++i;
	}
	return i * 4;
}

struct TimeFields {
	uint16_t year;
	uint16_t month;
	uint16_t day;
	uint16_t hour;
	uint16_t minute;
	uint16_t second;
	uint16_t millisecond;
	uint16_t weekday;
};

uint32_t __stdcall K_RtlTimeToTimeFields(uint32_t time_ptr, uint32_t fields_ptr) {
	teb::HostScope host_scope;
	LogCall("RtlTimeToTimeFields", time_ptr, fields_ptr);
	if (time_ptr == 0 || fields_ptr == 0) {
		return 0;
	}
	const uint64_t nt = guest::ref<uint64_t>(time_ptr);
	FILETIME ft;
	ft.dwLowDateTime = static_cast<DWORD>(nt);
	ft.dwHighDateTime = static_cast<DWORD>(nt >> 32);
	SYSTEMTIME st{};
	if (FileTimeToSystemTime(&ft, &st) == 0) {
		return 0;
	}
	auto* out = guest::ptr<TimeFields>(fields_ptr);
	out->year = st.wYear;
	out->month = st.wMonth;
	out->day = st.wDay;
	out->hour = st.wHour;
	out->minute = st.wMinute;
	out->second = st.wSecond;
	out->millisecond = st.wMilliseconds;
	out->weekday = st.wDayOfWeek;
	return 0;
}

uint32_t __stdcall K_RtlTimeFieldsToTime(uint32_t fields_ptr, uint32_t time_ptr) {
	teb::HostScope host_scope;
	LogCall("RtlTimeFieldsToTime", fields_ptr, time_ptr);
	if (time_ptr == 0 || fields_ptr == 0) {
		return 0;
	}
	const auto* in = guest::ptr<TimeFields>(fields_ptr);
	SYSTEMTIME st{};
	st.wYear = in->year;
	st.wMonth = in->month;
	st.wDay = in->day;
	st.wHour = in->hour;
	st.wMinute = in->minute;
	st.wSecond = in->second;
	st.wMilliseconds = in->millisecond;
	FILETIME ft{};
	if (SystemTimeToFileTime(&st, &ft) == 0) {
		return 0;
	}
	guest::ref<uint64_t>(time_ptr) = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
	return 1;
}

struct Sha1 {
	uint32_t h[5];
	uint64_t total;
	uint8_t block[64];
	uint32_t used;
};

std::mutex g_sha_mutex;
std::map<uint32_t, Sha1> g_sha_contexts;

void Sha1Init(Sha1& s) {
	s.h[0] = 0x67452301u;
	s.h[1] = 0xEFCDAB89u;
	s.h[2] = 0x98BADCFEu;
	s.h[3] = 0x10325476u;
	s.h[4] = 0xC3D2E1F0u;
	s.total = 0;
	s.used = 0;
}

uint32_t Rol(uint32_t v, uint32_t n) {
	return (v << n) | (v >> (32 - n));
}

void Sha1Block(Sha1& s, const uint8_t* p) {
	uint32_t w[80];
	for (int i = 0; i < 16; ++i) {
		w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) | (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
			(static_cast<uint32_t>(p[i * 4 + 2]) << 8) | p[i * 4 + 3];
	}
	for (int i = 16; i < 80; ++i) {
		w[i] = Rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	}
	uint32_t a = s.h[0], b = s.h[1], c = s.h[2], d = s.h[3], e = s.h[4];
	for (int i = 0; i < 80; ++i) {
		uint32_t f, k;
		if (i < 20) {
			f = (b & c) | (~b & d);
			k = 0x5A827999u;
		} else if (i < 40) {
			f = b ^ c ^ d;
			k = 0x6ED9EBA1u;
		} else if (i < 60) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8F1BBCDCu;
		} else {
			f = b ^ c ^ d;
			k = 0xCA62C1D6u;
		}
		const uint32_t temp = Rol(a, 5) + f + e + k + w[i];
		e = d;
		d = c;
		c = Rol(b, 30);
		b = a;
		a = temp;
	}
	s.h[0] += a;
	s.h[1] += b;
	s.h[2] += c;
	s.h[3] += d;
	s.h[4] += e;
}

void Sha1Update(Sha1& s, const uint8_t* data, size_t size) {
	s.total += size;
	while (size > 0) {
		const size_t take = size < 64 - s.used ? size : 64 - s.used;
		std::memcpy(s.block + s.used, data, take);
		s.used += static_cast<uint32_t>(take);
		data += take;
		size -= take;
		if (s.used == 64) {
			Sha1Block(s, s.block);
			s.used = 0;
		}
	}
}

void Sha1Final(Sha1& s, uint8_t digest[20]) {
	const uint64_t bits = s.total * 8;
	const uint8_t pad = 0x80;
	Sha1Update(s, &pad, 1);
	const uint8_t zero = 0;
	while (s.used != 56) {
		Sha1Update(s, &zero, 1);
	}
	uint8_t length[8];
	for (int i = 0; i < 8; ++i) {
		length[i] = static_cast<uint8_t>(bits >> (56 - i * 8));
	}
	Sha1Update(s, length, 8);
	for (int i = 0; i < 5; ++i) {
		digest[i * 4] = static_cast<uint8_t>(s.h[i] >> 24);
		digest[i * 4 + 1] = static_cast<uint8_t>(s.h[i] >> 16);
		digest[i * 4 + 2] = static_cast<uint8_t>(s.h[i] >> 8);
		digest[i * 4 + 3] = static_cast<uint8_t>(s.h[i]);
	}
}

void __stdcall K_XcSHAInit(uint32_t context) {
	teb::HostScope host_scope;
	LogCall("XcSHAInit", context);
	std::lock_guard<std::mutex> lock(g_sha_mutex);
	Sha1Init(g_sha_contexts[context]);
}

void __stdcall K_XcSHAUpdate(uint32_t context, uint32_t input, uint32_t length) {
	teb::HostScope host_scope;
	LogCall("XcSHAUpdate", context, input, length);
	std::lock_guard<std::mutex> lock(g_sha_mutex);
	Sha1Update(g_sha_contexts[context], guest::ptr<const uint8_t>(input), length);
}

void __stdcall K_XcSHAFinal(uint32_t context, uint32_t digest) {
	teb::HostScope host_scope;
	LogCall("XcSHAFinal", context, digest);
	std::lock_guard<std::mutex> lock(g_sha_mutex);
	uint8_t out[20];
	Sha1Final(g_sha_contexts[context], out);
	std::memcpy(guest::ptr<uint8_t>(digest), out, 20);
}

void __stdcall K_XcHMAC(uint32_t key, uint32_t key_length, uint32_t input, uint32_t input_length,
						uint32_t digest) {
	teb::HostScope host_scope;
	LogCall("XcHMAC", key, key_length, input, input_length);
	uint8_t normalized[64];
	std::memset(normalized, 0, sizeof(normalized));
	if (key_length <= 64) {
		std::memcpy(normalized, guest::ptr<const uint8_t>(key), key_length);
	} else {
		Sha1 sha;
		Sha1Init(sha);
		Sha1Update(sha, guest::ptr<const uint8_t>(key), key_length);
		uint8_t hashed[20];
		Sha1Final(sha, hashed);
		std::memcpy(normalized, hashed, 20);
	}
	uint8_t ipad[64];
	uint8_t opad[64];
	for (int i = 0; i < 64; ++i) {
		ipad[i] = static_cast<uint8_t>(normalized[i] ^ 0x36);
		opad[i] = static_cast<uint8_t>(normalized[i] ^ 0x5C);
	}
	Sha1 inner;
	Sha1Init(inner);
	Sha1Update(inner, ipad, 64);
	Sha1Update(inner, guest::ptr<const uint8_t>(input), input_length);
	uint8_t inner_digest[20];
	Sha1Final(inner, inner_digest);
	Sha1 outer;
	Sha1Init(outer);
	Sha1Update(outer, opad, 64);
	Sha1Update(outer, inner_digest, 20);
	Sha1Final(outer, guest::ptr<uint8_t>(digest));
}

uint32_t __cdecl K_DbgPrint(const char* format, ...) {
	teb::HostScope host_scope;
	char buffer[1024];
	va_list args;
	va_start(args, format);
	std::vsnprintf(buffer, sizeof(buffer), format, args);
	va_end(args);
	++g_stats.calls;
	rt::log_line("[dbg] %s", buffer);
	return 0;
}

uint32_t __stdcall K_ExQueryNonVolatileSetting(uint32_t index, uint32_t type_ptr, uint32_t value_ptr,
											   uint32_t value_length, uint32_t result_length) {
	teb::HostScope host_scope;
	LogCall("ExQueryNonVolatileSetting", index, type_ptr, value_ptr, value_length);
	if (type_ptr != 0) {
		guest::ref<uint32_t>(type_ptr) = 0;
	}
	if (value_ptr != 0 && value_length != 0) {
		std::memset(guest::ptr<uint8_t>(value_ptr), 0, value_length);
	}
	if (result_length != 0) {
		guest::ref<uint32_t>(result_length) = 0;
	}
	return 0xC0000001u;
}

uint32_t __stdcall K_HalRegisterShutdownNotification(uint32_t object, uint32_t verbose) {
	teb::HostScope host_scope;
	LogCall("HalRegisterShutdownNotification", object, verbose);
	return 0;
}

uint32_t __stdcall K_IoCreateSymbolicLink(uint32_t name, uint32_t target) {
	teb::HostScope host_scope;
	LogCall("IoCreateSymbolicLink", name, target);
	std::string name_text;
	std::string target_text;
	if (ReadGuestString(name, name_text) && ReadGuestString(target, target_text)) {
		vfs::add_link(name_text, target_text);
		rt::log_line("[vfs] symbolic link \"%s\" -> \"%s\"", name_text.c_str(), target_text.c_str());
		return 0;
	}
	return 0xC0000033u;
}

uint32_t __stdcall K_IoDeleteSymbolicLink(uint32_t name) {
	teb::HostScope host_scope;
	LogCall("IoDeleteSymbolicLink", name);
	std::string name_text;
	if (ReadGuestString(name, name_text)) {
		vfs::remove_link(name_text);
	}
	return 0;
}

uint32_t __stdcall K_XMountUtilityDrive(uint32_t format) {
	teb::HostScope host_scope;
	LogCall("XMountUtilityDrive", format);
	return 0;
}

uint32_t __stdcall K_XGetParentalControlSetting() {
	teb::HostScope host_scope;
	LogCall("XGetParentalControlSetting");
	return 0;
}

uint32_t __stdcall K_XeLoadSection(uint32_t section) {
	teb::HostScope host_scope;
	LogCall("XeLoadSection", section);
	return 0;
}

uint32_t __stdcall K_XeUnloadSection(uint32_t section) {
	teb::HostScope host_scope;
	LogCall("XeUnloadSection", section);
	return 0;
}

uint32_t __stdcall K_HalIsResetOrShutdownPending() {
	teb::HostScope host_scope;
	LogCall("HalIsResetOrShutdownPending");
	return 0;
}

void __stdcall K_IoMarkIrpMustComplete(uint32_t irp) {
	teb::HostScope host_scope;
	LogCall("IoMarkIrpMustComplete", irp);
}

uint32_t __stdcall K_KeQueryBasePriorityThread(uint32_t thread) {
	teb::HostScope host_scope;
	LogCall("KeQueryBasePriorityThread", thread);
	return 0;
}

uint32_t __stdcall K_KeSetBasePriorityThread(uint32_t thread, uint32_t priority) {
	teb::HostScope host_scope;
	LogCall("KeSetBasePriorityThread", thread, priority);
	return 0;
}

uint32_t __stdcall K_KeSaveFloatingPointState(uint32_t state) {
	teb::HostScope host_scope;
	LogCall("KeSaveFloatingPointState", state);
	return 0;
}

uint32_t __stdcall K_KeRestoreFloatingPointState(uint32_t state) {
	teb::HostScope host_scope;
	LogCall("KeRestoreFloatingPointState", state);
	return 0;
}

uint32_t __stdcall K_KeCancelTimer(uint32_t timer) {
	teb::HostScope host_scope;
	LogCall("KeCancelTimer", timer);
	return 0;
}

uint32_t __stdcall K_KeInitializeTimerEx(uint32_t timer, uint32_t type) {
	teb::HostScope host_scope;
	LogCall("KeInitializeTimerEx", timer, type);
	return 0;
}

uint32_t __stdcall K_KeSetTimer(uint32_t timer, uint32_t due_lo, uint32_t due_hi, uint32_t dpc) {
	teb::HostScope host_scope;
	LogCall("KeSetTimer", timer, due_lo, due_hi, dpc);
	return 0;
}

uint32_t __stdcall K_KeInitializeDpc(uint32_t dpc, uint32_t routine, uint32_t context) {
	teb::HostScope host_scope;
	LogCall("KeInitializeDpc", dpc, routine, context);
	return 0;
}

uint32_t __stdcall K_KeInsertQueueDpc(uint32_t dpc, uint32_t arg1, uint32_t arg2) {
	teb::HostScope host_scope;
	LogCall("KeInsertQueueDpc", dpc, arg1, arg2);
	return 0;
}

uint32_t __stdcall K_KeRemoveQueueDpc(uint32_t dpc) {
	teb::HostScope host_scope;
	LogCall("KeRemoveQueueDpc", dpc);
	return 0;
}

uint32_t __stdcall K_KeConnectInterrupt(uint32_t interrupt) {
	teb::HostScope host_scope;
	LogCall("KeConnectInterrupt", interrupt);
	return 1;
}

uint32_t __stdcall K_KeDisconnectInterrupt(uint32_t interrupt) {
	teb::HostScope host_scope;
	LogCall("KeDisconnectInterrupt", interrupt);
	return 0;
}

uint32_t __stdcall K_HalReturnToFirmware(uint32_t routine) {
	teb::HostScope host_scope;
	rt::log_line("[knl] HalReturnToFirmware(%u) from %08X", routine, g_guest_caller);
	LogGuestStack(g_guest_esp, g_guest_ebp);
	Fatal("HalReturnToFirmware (guest requested reboot/shutdown)", routine);
}

uint32_t __stdcall K_KeBugCheck(uint32_t code) {
	teb::HostScope host_scope;
	rt::log_line("[knl] KeBugCheck(%u) from %08X", code, g_guest_caller);
	LogGuestStack(g_guest_esp, g_guest_ebp);
	Fatal("KeBugCheck", code);
}

uint32_t __stdcall K_HalInitiateShutdown() {
	teb::HostScope host_scope;
	Fatal("HalInitiateShutdown", 0);
}

using Fn = void*;

Fn ResolveFunction(uint32_t ordinal) {
	switch (ordinal) {
		case 0x08:
			return reinterpret_cast<Fn>(&K_DbgPrint);
		case 0x0F:
			return reinterpret_cast<Fn>(&K_ExAllocatePoolWithTag);
		case 0x11:
			return reinterpret_cast<Fn>(&K_ExFreePool);
		case 0x17:
			return reinterpret_cast<Fn>(&K_ExQueryPoolBlockSize);
		case 0x18:
			return reinterpret_cast<Fn>(&K_ExQueryNonVolatileSetting);
		case 0x2F:
			return reinterpret_cast<Fn>(&K_HalRegisterShutdownNotification);
		case 0x31:
			return reinterpret_cast<Fn>(&K_HalReturnToFirmware);
		case 0x43:
			return reinterpret_cast<Fn>(&K_IoCreateSymbolicLink);
		case 0x45:
			return reinterpret_cast<Fn>(&K_IoDeleteSymbolicLink);
		case 0x5F:
			return reinterpret_cast<Fn>(&K_KeBugCheck);
		case 0x61:
			return reinterpret_cast<Fn>(&K_KeCancelTimer);
		case 0x62:
			return reinterpret_cast<Fn>(&K_KeConnectInterrupt);
		case 0x63:
			return reinterpret_cast<Fn>(&K_KeDelayExecutionThread);
		case 0x64:
			return reinterpret_cast<Fn>(&K_KeDisconnectInterrupt);
		case 0x6B:
			return reinterpret_cast<Fn>(&K_KeInitializeDpc);
		case 0x71:
			return reinterpret_cast<Fn>(&K_KeInitializeTimerEx);
		case 0x77:
			return reinterpret_cast<Fn>(&K_KeInsertQueueDpc);
		case 0x7C:
			return reinterpret_cast<Fn>(&K_KeQueryBasePriorityThread);
		case 0x80:
			return reinterpret_cast<Fn>(&K_KeQuerySystemTime);
		case 0x81:
			return reinterpret_cast<Fn>(&K_KeRaiseIrqlToDpcLevel);
		case 0x89:
			return reinterpret_cast<Fn>(&K_KeRemoveQueueDpc);
		case 0x8B:
			return reinterpret_cast<Fn>(&K_KeRestoreFloatingPointState);
		case 0x8E:
			return reinterpret_cast<Fn>(&K_KeSaveFloatingPointState);
		case 0x8F:
			return reinterpret_cast<Fn>(&K_KeSetBasePriorityThread);
		case 0x91:
			return reinterpret_cast<Fn>(&K_KeSetEvent);
		case 0x95:
			return reinterpret_cast<Fn>(&K_KeSetTimer);
		case 0x97:
			return reinterpret_cast<Fn>(&K_KeStallExecutionProcessor);
		case 0x9F:
			return reinterpret_cast<Fn>(&K_KeWaitForSingleObject);
		case 0xA0:
			return reinterpret_cast<Fn>(&K_KfRaiseIrql);
		case 0xA1:
			return reinterpret_cast<Fn>(&K_KfLowerIrql);
		case 0xA5:
			return reinterpret_cast<Fn>(&K_MmAllocateContiguousMemory);
		case 0xA6:
			return reinterpret_cast<Fn>(&K_MmAllocateContiguousMemoryEx);
		case 0xA8:
			return reinterpret_cast<Fn>(&K_MmClaimGpuInstanceMemory);
		case 0xAB:
			return reinterpret_cast<Fn>(&K_MmFreeContiguousMemory);
		case 0xAD:
			return reinterpret_cast<Fn>(&K_MmGetPhysicalAddress);
		case 0xB2:
			return reinterpret_cast<Fn>(&K_MmPersistContiguousMemory);
		case 0xB3:
			return reinterpret_cast<Fn>(&K_MmQueryAddressProtect);
		case 0xB4:
			return reinterpret_cast<Fn>(&K_MmQueryAllocationSize);
		case 0xB6:
			return reinterpret_cast<Fn>(&K_MmSetAddressProtect);
		case 0xB8:
			return reinterpret_cast<Fn>(&K_NtAllocateVirtualMemory);
		case 0xBA:
			return reinterpret_cast<Fn>(&K_NtClearEvent);
		case 0xBB:
			return reinterpret_cast<Fn>(&K_NtClose);
		case 0xBD:
			return reinterpret_cast<Fn>(&K_NtCreateEvent);
		case 0xC0:
			return reinterpret_cast<Fn>(&K_NtCreateMutant);
		case 0xC1:
			return reinterpret_cast<Fn>(&K_NtCreateSemaphore);
		case 0xC7:
			return reinterpret_cast<Fn>(&K_NtFreeVirtualMemory);
		case 0xCD:
			return reinterpret_cast<Fn>(&K_NtPulseEvent);
		case 0xDD:
			return reinterpret_cast<Fn>(&K_NtReleaseMutant);
		case 0xDE:
			return reinterpret_cast<Fn>(&K_NtReleaseSemaphore);
		case 0xE0:
			return reinterpret_cast<Fn>(&K_NtResumeThread);
		case 0xE1:
			return reinterpret_cast<Fn>(&K_NtSetEvent);
		case 0xE9:
			return reinterpret_cast<Fn>(&K_NtWaitForSingleObject);
		case 0xEA:
			return reinterpret_cast<Fn>(&K_NtWaitForSingleObjectEx);
		case 0xEB:
			return reinterpret_cast<Fn>(&K_NtWaitForMultipleObjectsEx);
		case 0xFA:
			return reinterpret_cast<Fn>(&K_ObfDereferenceObject);
		case 0xFF:
			return reinterpret_cast<Fn>(&K_PsCreateSystemThreadEx);
		case 0x102:
			return reinterpret_cast<Fn>(&K_PsTerminateSystemThread);
		case 0x10D:
			return reinterpret_cast<Fn>(&K_RtlCompareMemoryUlong);
		case 0x115:
			return reinterpret_cast<Fn>(&K_RtlEnterCriticalSection);
		case 0x117:
			return reinterpret_cast<Fn>(&K_RtlEqualString);
		case 0x121:
			return reinterpret_cast<Fn>(&K_RtlInitAnsiString);
		case 0x123:
			return reinterpret_cast<Fn>(&K_RtlInitializeCriticalSection);
		case 0x126:
			return reinterpret_cast<Fn>(&K_RtlLeaveCriticalSection);
		case 0x12D:
			return reinterpret_cast<Fn>(&K_RtlNtStatusToDosError);
		case 0x130:
			return reinterpret_cast<Fn>(&K_RtlTimeFieldsToTime);
		case 0x131:
			return reinterpret_cast<Fn>(&K_RtlTimeToTimeFields);
		case 0x147:
			return reinterpret_cast<Fn>(&K_XeLoadSection);
		case 0x148:
			return reinterpret_cast<Fn>(&K_XeUnloadSection);
		case 0x14F:
			return reinterpret_cast<Fn>(&K_XcSHAInit);
		case 0x150:
			return reinterpret_cast<Fn>(&K_XcSHAUpdate);
		case 0x151:
			return reinterpret_cast<Fn>(&K_XcSHAFinal);
		case 0x154:
			return reinterpret_cast<Fn>(&K_XcHMAC);
		case 0x166:
			return reinterpret_cast<Fn>(&K_HalIsResetOrShutdownPending);
		case 0x167:
			return reinterpret_cast<Fn>(&K_IoMarkIrpMustComplete);
		case 0x168:
			return reinterpret_cast<Fn>(&K_HalInitiateShutdown);

		case 0x01:
			return reinterpret_cast<Fn>(&K_AvGetSavedDataAddress);
		case 0x02:
			return reinterpret_cast<Fn>(&K_AvSendTVEncoderOption);
		case 0x03:
			return reinterpret_cast<Fn>(&K_AvSetDisplayMode);
		case 0x04:
			return reinterpret_cast<Fn>(&K_AvSetSavedDataAddress);
		case 0x2C:
			return reinterpret_cast<Fn>(&K_HalGetInterruptVector);
		case 0x2E:
			return reinterpret_cast<Fn>(&K_HalReadWritePCISpace);
		case 0x41:
			return reinterpret_cast<Fn>(&K_IoCreateDevice);
		case 0x4A:
			return reinterpret_cast<Fn>(&K_IoInvalidDeviceRequest);
		case 0x4C:
			return reinterpret_cast<Fn>(&K_IoQueryVolumeInformation);
		case 0x51:
			return reinterpret_cast<Fn>(&K_IoStartNextPacket);
		case 0x53:
			return reinterpret_cast<Fn>(&K_IoStartPacket);
		case 0x57:
			return reinterpret_cast<Fn>(&K_IofCompleteRequest);
		case 0x5B:
			return reinterpret_cast<Fn>(&K_IoDismountVolumeByName);
		case 0x6D:
			return reinterpret_cast<Fn>(&K_KeInitializeInterrupt);
		case 0x99:
			return reinterpret_cast<Fn>(&K_KeSynchronizeExecution);
		case 0xAF:
			return reinterpret_cast<Fn>(&K_MmLockUnlockBufferPages);
		case 0xB0:
			return reinterpret_cast<Fn>(&K_MmLockUnlockPhysicalPage);
		case 0xB5:
			return reinterpret_cast<Fn>(&K_MmQueryStatistics);
		case 0xBE:
			return reinterpret_cast<Fn>(&K_NtCreateFile);
		case 0xC2:
			return reinterpret_cast<Fn>(&K_NtCreateTimer);
		case 0xC4:
			return reinterpret_cast<Fn>(&K_NtDeviceIoControlFile);
		case 0xC6:
			return reinterpret_cast<Fn>(&K_NtFlushBuffersFile);
		case 0xC8:
			return reinterpret_cast<Fn>(&K_NtFsControlFile);
		case 0xCA:
			return reinterpret_cast<Fn>(&K_NtOpenFile);
		case 0xCB:
			return reinterpret_cast<Fn>(&K_NtOpenSymbolicLinkObject);
		case 0xCF:
			return reinterpret_cast<Fn>(&K_NtQueryDirectoryFile);
		case 0xD2:
			return reinterpret_cast<Fn>(&K_NtQueryFullAttributesFile);
		case 0xD3:
			return reinterpret_cast<Fn>(&K_NtQueryInformationFile);
		case 0xD7:
			return reinterpret_cast<Fn>(&K_NtQuerySymbolicLinkObject);
		case 0xDA:
			return reinterpret_cast<Fn>(&K_NtQueryVolumeInformationFile);
		case 0xDB:
			return reinterpret_cast<Fn>(&K_NtReadFile);
		case 0xE2:
			return reinterpret_cast<Fn>(&K_NtSetInformationFile);
		case 0xE5:
			return reinterpret_cast<Fn>(&K_NtSetTimerEx);
		case 0xEC:
			return reinterpret_cast<Fn>(&K_NtWriteFile);
		case 0xF6:
			return reinterpret_cast<Fn>(&K_ObReferenceObjectByHandle);
		case 0x12E:
			return reinterpret_cast<Fn>(&K_RtlRaiseException);
		case 0x138:
			return reinterpret_cast<Fn>(&K_RtlUnwind);
		case 0x164:
			return reinterpret_cast<Fn>(&K_HalBootSMCVideoMode);
		default:
			return nullptr;
	}
}

extern "C" void __stdcall HleUnknownReport(uint32_t ordinal);
extern "C" void __stdcall HleFatalExit(uint32_t code);

uint32_t g_unknown_stub_va = 0;

void EmitRel32(uint8_t* at, uint32_t target) {
	const uint32_t next = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(at) + 4);
	const int32_t rel = static_cast<int32_t>(target - next);
	std::memcpy(at, &rel, 4);
}

uint32_t MakeUnknownStub(uint32_t ordinal) {
	const uint32_t va = guest::alloc(32, 16);
	if (va == 0) {
		Fatal("out of guest memory for import stub", 0xE0000002u);
	}
	uint8_t* p = guest::ptr<uint8_t>(va);
	p[0] = 0x68;
	std::memcpy(p + 1, &ordinal, 4);
	p[5] = 0xE8;
	EmitRel32(p + 6, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&HleUnknownReport)));
	p[10] = 0x68;
	const uint32_t status = 0xC0000002u;
	std::memcpy(p + 11, &status, 4);
	p[15] = 0xE8;
	EmitRel32(p + 16, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&HleFatalExit)));
	p[20] = 0xCC;
	return va;
}

using StreamGetFn = uint32_t(__cdecl*)(uint32_t);
StreamGetFn g_stream_get_trampoline = nullptr;
uint64_t g_stream_probe_calls = 0;
uint64_t g_stream_probe_packets = 0;
uint64_t g_stream_probe_last_packets = 0;
uint64_t g_stream_probe_last_log = 0;
uint32_t g_stream_probe_last_stream = 0;
uint32_t g_stream_probe_last_caller = 0;
uint32_t g_stream_probe_last_avail = 0;
uint32_t g_stream_probe_last_state = 0;
uint32_t g_stream_probe_last_result = 0;

uint32_t __cdecl ProbeStreamGet(uint32_t stream) {
	const uint32_t result = g_stream_get_trampoline(stream);
	const uint32_t caller = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
	const uint32_t guest_teb = __readfsdword(0x28);
	++g_stream_probe_calls;
	if (result != 0) {
		++g_stream_probe_packets;
	}

	teb::HostScope host_scope;
	uint32_t avail = 0;
	uint32_t state = 0;
	uint32_t sig = 0;
	uint32_t header = 0;
	if (stream >= guest::kArenaBase && stream + 0x4C <= guest::kArenaBase + guest::kArenaSize) {
		avail = guest::ref<uint32_t>(stream + 0x08);
		state = guest::ref<uint32_t>(stream + 0x48);
		header = guest::ref<uint32_t>(stream);
		if (header >= guest::kArenaBase && header + 4 <= guest::kArenaBase + guest::kArenaSize) {
			sig = guest::ref<uint32_t>(header);
		}
	}
	const uint64_t now = GetTickCount64();
	const bool changed = stream != g_stream_probe_last_stream || caller != g_stream_probe_last_caller ||
		avail != g_stream_probe_last_avail || state != g_stream_probe_last_state ||
		result != g_stream_probe_last_result;
	if (changed || now - g_stream_probe_last_log >= 1000) {
		const uint32_t guest_ms = guest::ref<uint32_t>(0x451BE0u);
		const uint32_t guest_saved = guest::ref<uint32_t>(0x451968u);
		const int64_t guest_due = guest::ref<int64_t>(0x429180u);
		const uint32_t header_active = guest::ref<uint32_t>(header + 0x48);
		const uint32_t guest_teb_time = (guest_teb != 0) ? guest::ref<uint32_t>(guest_teb + 0x12Cu) : 0;
		rt::log_line(
			"[probe] tid=%lu caller=%08X stream=%08X hdr=%08X sig=%08X avail=%u "
			"state=%u result=%08X calls=%llu ms=%u saved=%u tebtime=%u due=%lld "
			"h48=%u pkts=%llu",
			GetCurrentThreadId(), caller, stream, header, sig, avail, state, result,
			static_cast<unsigned long long>(g_stream_probe_calls), guest_ms, guest_saved, guest_teb_time,
			static_cast<long long>(guest_due), header_active,
			static_cast<unsigned long long>(g_stream_probe_packets));
		g_stream_probe_last_log = now;
		static uint64_t last_timer_dump = 0;
		if (now - last_timer_dump >= 2000) {
			last_timer_dump = now;
			char entries[400];
			size_t used = 0;
			for (int i = 0; i < 16 && used < sizeof(entries) - 40; ++i) {
				const uint32_t base = 0x451970u + static_cast<uint32_t>(i) * 0x14u;
				const uint32_t cb = guest::ref<uint32_t>(base);
				const uint32_t due = guest::ref<uint32_t>(base + 8);
				const uint32_t period = guest::ref<uint32_t>(base + 0xC);
				const uint32_t busy = guest::ref<uint32_t>(base + 0x10);
				if (cb == 0) {
					continue;
				}
				used += std::snprintf(entries + used, sizeof(entries) - used,
									  " [%d cb=%08X due=%u per=%u b=%u]", i, cb, due, period, busy);
			}
			char dpcs[200];
			size_t dused = 0;
			for (int i = 0; i < 8 && dused < sizeof(dpcs) - 12; ++i) {
				const uint32_t cb = guest::ref<uint32_t>(0x451BB8u + static_cast<uint32_t>(i) * 4u);
				if (cb != 0) {
					dused += std::snprintf(dpcs + dused, sizeof(dpcs) - dused, " %08X", cb);
				}
			}
			const uint32_t count = guest::ref<uint8_t>(0x451C96u);
			char streams[400];
			size_t sused = 0;
			for (uint32_t i = 0; i < count && i < 4 && sused < sizeof(streams) - 60; ++i) {
				const uint32_t obj = guest::ref<uint32_t>(0x462208u + i * 4u);
				if (obj == 0) {
					continue;
				}
				sused += std::snprintf(streams + sused, sizeof(streams) - sused,
									   " [%u obj=%08X st10=%u act128=%08X avail=%u]", i, obj,
									   guest::ref<uint8_t>(obj + 0x10), guest::ref<uint32_t>(obj + 0x128),
									   guest::ref<uint32_t>(obj + 0x08));
			}
			char ticks[400];
			size_t tused = 0;
			const int tick_count = guest::ref<int8_t>(0x451DC3u);
			const uint8_t ticks_enabled = guest::ref<uint8_t>(0x451DC0u);
			for (int i = 0; i < tick_count && i < 32 && tused < sizeof(ticks) - 12; ++i) {
				const uint32_t cb = guest::ref<uint32_t>(0x451DE4u + static_cast<uint32_t>(i) * 4u);
				tused += std::snprintf(ticks + tused, sizeof(ticks) - tused, " %08X", cb);
			}
			rt::log_line("[probe] timers now=%u%s | dpc:%s | streams n=%u%s | ticks en=%u n=%d:%s", guest_ms,
						 entries, dpcs, count, streams, ticks_enabled, tick_count, ticks);
		}
		g_stream_probe_last_stream = stream;
		g_stream_probe_last_caller = caller;
		g_stream_probe_last_avail = avail;
		g_stream_probe_last_state = state;
		g_stream_probe_last_result = result;
	}
	return result;
}

using StreamUpdateFn = void(__cdecl*)();
StreamUpdateFn g_stream_update_trampoline = nullptr;
uint64_t g_stream_update_calls = 0;
uint64_t g_stream_update_last_log = 0;

void __cdecl ProbeStreamUpdate() {
	g_stream_update_trampoline();
	++g_stream_update_calls;
	const uint32_t caller = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
	const uint64_t now = GetTickCount64();
	if (now - g_stream_update_last_log >= 250) {
		teb::HostScope host_scope;
		rt::log_line("[probe2] stream update tid=%lu caller=%08X calls=%llu", GetCurrentThreadId(), caller,
					 static_cast<unsigned long long>(g_stream_update_calls));
		g_stream_update_last_log = now;
	}
}

void InstallStreamUpdateProbe() {
	const uint32_t va = 0x1B059Fu;
	const uint8_t expect[6] = {0x55, 0xE8, 0x8B, 0x99, 0xFA, 0xFF};
	uint8_t* bytes = guest::ptr<uint8_t>(va);
	if (std::memcmp(bytes, expect, sizeof(expect)) != 0) {
		rt::log_line("[probe2] 1B059F prologue mismatch");
		return;
	}
	auto* trampoline =
		static_cast<uint8_t*>(VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
	if (trampoline == nullptr) {
		return;
	}
	std::memcpy(trampoline, bytes, sizeof(expect));

	const int32_t call_disp =
		static_cast<int32_t>(0x159F30u - static_cast<uint32_t>(reinterpret_cast<uintptr_t>(trampoline) + 6));
	std::memcpy(trampoline + 2, &call_disp, 4);
	trampoline[6] = 0xE9;
	EmitRel32(trampoline + 7, va + 6);
	FlushInstructionCache(GetCurrentProcess(), trampoline, 32);
	g_stream_update_trampoline = reinterpret_cast<StreamUpdateFn>(trampoline);

	void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
	DWORD old = 0;
	if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
		return;
	}
	bytes[0] = 0xE9;
	EmitRel32(bytes + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ProbeStreamUpdate)));
	DWORD ignored = 0;
	VirtualProtect(page, 0x1000, old, &ignored);
	FlushInstructionCache(GetCurrentProcess(), bytes, 5);
	rt::log_line("[probe2] stream update hook @1B059F installed");
}

using StreamCanFillFn = uint32_t(__cdecl*)(uint32_t);
StreamCanFillFn g_canfill_trampoline = nullptr;
uint64_t g_canfill_calls = 0;
uint64_t g_canfill_busy = 0;
uint64_t g_canfill_last_log = 0;
uint32_t g_canfill_ring_size = 0;
uint32_t g_canfill_ring_thr = 0;
int32_t g_canfill_lag = 0;
uint32_t g_canfill_avail = 0;
uint32_t g_canfill_obj = 0;
uint32_t g_canfill_state = 0;
uint32_t g_canfill_ring = 0;
uint32_t g_canfill_voice = 0;
uint32_t g_canfill_voice_idx = 0;
int32_t g_canfill_head = 0;
int32_t g_canfill_tail = 0;
int32_t g_canfill_chmax = 0;
uint32_t g_canfill_inuse = 0;
uint32_t g_canfill_ch = 0;

uint32_t __cdecl ProbeStreamCanFill(uint32_t obj) {
	const uint32_t result = g_canfill_trampoline(obj);
	++g_canfill_calls;
	if (result != 0) {
		++g_canfill_busy;
	}
	uint32_t ring = 0;
	uint32_t avail = 0;
	if (obj >= guest::kArenaBase && obj + 0x140 <= guest::kArenaBase + guest::kArenaSize) {
		ring = guest::ref<uint32_t>(obj + 0x138);
		const uint32_t handle = guest::ref<uint32_t>(obj);
		if (handle >= guest::kArenaBase && handle + 0x50 <= guest::kArenaBase + guest::kArenaSize) {
			avail = guest::ref<uint32_t>(handle + 0x08);
		}
	}
	if (ring >= guest::kArenaBase && ring + 0x40 <= guest::kArenaBase + guest::kArenaSize) {
		g_canfill_ring = ring;
		g_canfill_ring_size = guest::ref<uint32_t>(ring + 0x10);
		g_canfill_ring_thr = guest::ref<uint32_t>(ring + 0x20);
		g_canfill_state = guest::ref<uint32_t>(ring + 0x0C);
		g_canfill_obj = obj;
		g_canfill_avail = avail;
		if (obj + 0x138 <= guest::kArenaBase + guest::kArenaSize) {
			g_canfill_lag = static_cast<int32_t>(guest::ref<uint32_t>(obj + 0x134));

			const uint32_t index = guest::ref<uint32_t>(obj + 0x08);
			if (index < 0x100) {
				const uint32_t voice = guest::ref<uint32_t>(0x4524CCu + index * 4u);
				if (voice >= guest::kArenaBase && voice + 0x90 <= guest::kArenaBase + guest::kArenaSize) {
					g_canfill_voice = voice;
					g_canfill_voice_idx = index;
					g_canfill_head = guest::ref<int16_t>(voice + 0x40);
					g_canfill_tail = guest::ref<int16_t>(voice + 0x46);
					g_canfill_ch = guest::ref<uint8_t>(voice + 0x62);
					g_canfill_inuse = guest::ref<uint8_t>(voice + 0x6D);
					g_canfill_chmax = -32768;
					for (uint32_t c = 0; c < g_canfill_ch && c < 12; ++c) {
						const int32_t v = guest::ref<int16_t>(voice + 0x34 + c * 2u);
						if (v > g_canfill_chmax) {
							g_canfill_chmax = v;
						}
					}
				}
			}
		}
	}
	const uint64_t now = GetTickCount64();
	if (now - g_canfill_last_log >= 500) {
		teb::HostScope host_scope;
		char dump[256];
		size_t used = 0;
		const uint32_t ring_va = g_canfill_ring;
		dump[0] = '\0';
		if (ring_va >= guest::kArenaBase && ring_va + 0x40 <= guest::kArenaBase + guest::kArenaSize) {
			for (int i = 0; i < 11 && used < sizeof(dump) - 12; ++i) {
				used += std::snprintf(dump + used, sizeof(dump) - used, " %08X",
									  guest::ref<uint32_t>(ring_va + static_cast<uint32_t>(i) * 4u));
			}
		}
		rt::log_line(
			"[sound] canfill obj=%08X calls=%llu busy=%llu avail=%u lag=%d "
			"voice[idx=%u inuse=%u ch=%u head=%d tail=%d max=%d] "
			"tick[slot=%08X now=%u ms=%u] mix[%u run=%u] ring[%08X]:%s",
			g_canfill_obj, static_cast<unsigned long long>(g_canfill_calls),
			static_cast<unsigned long long>(g_canfill_busy), g_canfill_avail, g_canfill_lag,
			g_canfill_voice_idx, g_canfill_inuse, g_canfill_ch, g_canfill_head, g_canfill_tail,
			g_canfill_chmax, guest::ref<uint32_t>(0x3C80E8u),
			guest::ref<uint32_t>(g_fake_data_va + offsetof(FakeKernelData, ke_tick_count)),
			guest::ref<uint32_t>(0x451BE0u), guest::ref<uint32_t>(0x451ED0u), guest::ref<uint8_t>(0x451ED5u),
			ring_va, dump);
		g_canfill_last_log = now;
	}
	return result;
}

using ScdlFn = void(__cdecl*)(uint32_t, uint32_t);
ScdlFn g_scdl_trampoline = nullptr;
uint64_t g_scdl_calls = 0;
uint64_t g_scdl_bytes = 0;
uint64_t g_scdl_last_calls = 0;
uint64_t g_scdl_last_bytes = 0;
uint64_t g_scdl_last_log = 0;

void __cdecl ProbeScdl(uint32_t obj, uint32_t packet) {
	g_scdl_trampoline(obj, packet);
	++g_scdl_calls;
	uint32_t sig = 0;
	uint32_t size = 0;
	if (packet >= guest::kArenaBase && packet + 8 <= guest::kArenaBase + guest::kArenaSize) {
		sig = guest::ref<uint32_t>(packet);
		size = guest::ref<uint32_t>(packet + 4);
	}
	g_scdl_bytes += size;
	const uint64_t now = GetTickCount64();
	if (now - g_scdl_last_log >= 500) {
		teb::HostScope host_scope;
		rt::log_line("[sound] scdl calls=%llu (+%llu) bytes=%llu (+%llu) last{%08X size=%u}",
					 static_cast<unsigned long long>(g_scdl_calls),
					 static_cast<unsigned long long>(g_scdl_calls - g_scdl_last_calls),
					 static_cast<unsigned long long>(g_scdl_bytes),
					 static_cast<unsigned long long>(g_scdl_bytes - g_scdl_last_bytes), sig, size);
		g_scdl_last_calls = g_scdl_calls;
		g_scdl_last_bytes = g_scdl_bytes;
		g_scdl_last_log = now;
	}
}

void InstallSoundStreamProbe() {
	struct HookSpec {
		uint32_t va;
		const uint8_t* expect;
		size_t length;
		void* handler;
		void** trampoline;
		const char* name;
	};
	static const uint8_t kCanFill[7] = {0x53, 0x56, 0x57, 0x8B, 0x7C, 0x24, 0x10};
	static const uint8_t kScdl[6] = {0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x30};
	static const HookSpec kHooks[] = {
		{0x1B0212u, kCanFill, 7, reinterpret_cast<void*>(&ProbeStreamCanFill),
		 reinterpret_cast<void**>(&g_canfill_trampoline), "1B0212"},
		{0x1B0460u, kScdl, 6, reinterpret_cast<void*>(&ProbeScdl),
		 reinterpret_cast<void**>(&g_scdl_trampoline), "1B0460"},
	};
	for (const HookSpec& hook : kHooks) {
		uint8_t* bytes = guest::ptr<uint8_t>(hook.va);
		if (std::memcmp(bytes, hook.expect, hook.length) != 0) {
			rt::log_line("[sound] hook %s prologue mismatch, not patched", hook.name);
			continue;
		}
		auto* trampoline = static_cast<uint8_t*>(
			VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
		if (trampoline == nullptr) {
			continue;
		}
		std::memcpy(trampoline, bytes, hook.length);
		trampoline[hook.length] = 0xE9;
		EmitRel32(trampoline + hook.length + 1, hook.va + static_cast<uint32_t>(hook.length));
		FlushInstructionCache(GetCurrentProcess(), trampoline, 32);
		*hook.trampoline = trampoline;

		void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(hook.va & ~0xFFFu));
		DWORD old = 0;
		if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
			continue;
		}
		bytes[0] = 0xE9;
		EmitRel32(bytes + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hook.handler)));
		DWORD ignored = 0;
		VirtualProtect(page, 0x1000, old, &ignored);
		FlushInstructionCache(GetCurrentProcess(), bytes, hook.length);
		rt::log_line("[sound] hook %s @ %08X installed", hook.name, hook.va);
	}
}

void InstallMovieProbe() {
	char enabled[8] = {};
	if (GetEnvironmentVariableA("BF2MC_PROBE_MOVIE", enabled, sizeof(enabled)) == 0) {
		return;
	}
	InstallSoundStreamProbe();
	const uint32_t va = 0x188BBBu;
	const uint8_t expect[5] = {0x55, 0x8B, 0xEC, 0x51, 0x51};
	uint8_t* bytes = guest::ptr<uint8_t>(va);
	if (std::memcmp(bytes, expect, sizeof(expect)) != 0) {
		rt::log_line("[probe] 188BBB prologue mismatch, not patched");
		return;
	}
	auto* trampoline =
		static_cast<uint8_t*>(VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
	if (trampoline == nullptr) {
		rt::log_line("[probe] trampoline alloc failed");
		return;
	}
	std::memcpy(trampoline, bytes, sizeof(expect));
	trampoline[5] = 0xE9;
	EmitRel32(trampoline + 6, va + 5);
	FlushInstructionCache(GetCurrentProcess(), trampoline, 16);
	g_stream_get_trampoline = reinterpret_cast<StreamGetFn>(trampoline);

	void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
	DWORD old = 0;
	if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
		rt::log_line("[probe] VirtualProtect failed err=%lu", GetLastError());
		return;
	}
	bytes[0] = 0xE9;
	EmitRel32(bytes + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ProbeStreamGet)));
	DWORD ignored = 0;
	VirtualProtect(page, 0x1000, old, &ignored);
	FlushInstructionCache(GetCurrentProcess(), bytes, 5);
	rt::log_line("[probe] movie stream hook @188BBB installed");
	InstallStreamUpdateProbe();
}

}

bool init() {
	g_fake_data_va = guest::alloc(kFakeDataSize, 16);
	g_image_name_string_va = guest::alloc(0x104, 16);
	g_nothing_stub = guest::alloc(16, 16);
	if (g_fake_data_va == 0 || g_image_name_string_va == 0 || g_nothing_stub == 0) {
		return false;
	}
	auto* data = FakeData();
	std::memset(data, 0, kFakeDataSize);
	data->hardware_info = 0;
	data->krnl_version[0] = 1;
	data->krnl_version[1] = 0;
	data->krnl_version[2] = 0x1600;
	data->krnl_version[3] = 0;

	data->hal_disk_cache_partitions = 3;

	uint8_t* stub = guest::ptr<uint8_t>(g_nothing_stub);
	stub[0] = 0x33;
	stub[1] = 0xC0;
	stub[2] = 0xC2;
	stub[3] = 0x08;
	stub[4] = 0x00;

	g_notifications_obj = guest::alloc(0x40, 16);
	if (g_notifications_obj == 0) {
		return false;
	}
	guest::ref<uint32_t>(g_notifications_obj + 0x14) = g_nothing_stub;
	guest::ref<uint32_t>(g_notifications_obj + 0x24) = 0;

	g_unknown_stub_va = MakeUnknownStub(0xFFFFFFFFu);
	(void)g_unknown_stub_va;

	constexpr uint32_t kLaunchDataSize = 0x1000;
	const uint32_t launch = guest::alloc(kLaunchDataSize, 16);
	if (launch == 0) {
		return false;
	}
	std::memset(guest::ptr<uint8_t>(launch), 0, kLaunchDataSize);
	const uint32_t cert_va = guest::ref<uint32_t>(0x00010118u);
	const uint32_t title_id = guest::ref<uint32_t>(cert_va + 8);
	guest::ref<uint32_t>(launch) = 0;
	guest::ref<uint32_t>(launch + 4) = title_id;
	char* block = guest::ptr<char>(launch + 0x400);
	std::memcpy(block, "CMFB", 4);
	std::snprintf(block + 4, kLaunchDataSize - 0x404,
				  "-skuId %s -language %s -activeGamepad %d -spPath D:\\default.xbe "
				  "-mpPath D:\\bf2mc_mp\\default.xbe",
				  "14858", "us", -1);
	data->launch_data_page = launch;
	rt::log_line("[hle] launch data page %08X type=0 title=%08X block \"%s\"", launch, title_id, block + 4);

	struct KernelTickThread {
		static DWORD WINAPI Proc(void*) {
			const ULONGLONG base = GetTickCount64();
			HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
												  TIMER_ALL_ACCESS);
			LARGE_INTEGER due{};
			due.QuadPart = -10000;
			for (;;) {
				if (timer != nullptr) {
					SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);
					WaitForSingleObject(timer, INFINITE);
				} else {
					Sleep(1);
				}
				const uint32_t value = static_cast<uint32_t>(GetTickCount64() - base);
				guest::ref<uint32_t>(g_fake_data_va + offsetof(FakeKernelData, ke_tick_count)) = value;
			}
			return 0;
		}
	};
	HANDLE tick_thread = CreateThread(nullptr, 0x10000, KernelTickThread::Proc, nullptr, 0, nullptr);
	rt::log_line("[hle] kernel tick thread %p", tick_thread);
	if (tick_thread != nullptr) {
		CloseHandle(tick_thread);
	}

	using NtSetTimerResolutionFn = LONG(NTAPI*)(ULONG, BOOLEAN, PULONG);
	if (HMODULE ntdll = GetModuleHandleA("ntdll.dll")) {
		auto set_resolution =
			reinterpret_cast<NtSetTimerResolutionFn>(GetProcAddress(ntdll, "NtSetTimerResolution"));
		ULONG current = 0;
		if (set_resolution != nullptr && set_resolution(10000, TRUE, &current) >= 0) {
			rt::log_line("[hle] host timer resolution %lu00ns", current);
		}
	}

	rt::log_line("[hle] fake kernel data at %08X, notifications object %08X", g_fake_data_va,
				 g_notifications_obj);
	InstallMovieProbe();
	return true;
}

void set_image_file_name(const std::string& name) {
	auto* data = FakeData();
	data->xe_image_file_name.length = static_cast<uint16_t>(name.size());
	data->xe_image_file_name.maximum_length = static_cast<uint16_t>(name.size() + 1);
	data->xe_image_file_name.buffer = g_image_name_string_va;
	std::memcpy(guest::ptr<char>(g_image_name_string_va), name.c_str(), name.size() + 1);
}

void bind_slot(uint32_t slot_va, uint32_t ordinal) {
	if (KindOfData(ordinal)) {
		const uint32_t va = DataVa(ordinal);
		if (va == 0) {
			rt::log_line("[hle] data export %s (0x%02X) not provided", NameOf(ordinal), ordinal);
		}
		guest::ref<uint32_t>(slot_va) = va;
		++g_stats.data_exports;
		rt::log_line("[hle] data 0x%02X %-28s -> %08X", ordinal, NameOf(ordinal), va);
		return;
	}
	Fn fn = ResolveFunction(ordinal);
	if (fn == nullptr) {
		const uint32_t stub = MakeUnknownStub(ordinal);
		guest::ref<uint32_t>(slot_va) = stub;
		rt::log_line("[hle] fn   0x%02X %-28s -> UNIMPLEMENTED stub %08X", ordinal, NameOf(ordinal), stub);
	} else {
		const uint32_t stub = guest::alloc(0x40, 16);
		if (stub == 0) {
			rt::log_line("[hle] out of guest memory for thunk trampoline");
			return;
		}
		uint8_t* code = guest::ptr<uint8_t>(stub);
		const auto caller_va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&g_guest_caller));
		const auto esp_va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&g_guest_esp));
		const auto ebp_va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&g_guest_ebp));
		const auto handler_va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(fn));
		code[0] = 0x89;
		code[1] = 0x25;
		std::memcpy(code + 2, &esp_va, 4);
		code[6] = 0x89;
		code[7] = 0x2D;
		std::memcpy(code + 8, &ebp_va, 4);
		code[12] = 0x8B;
		code[13] = 0x04;
		code[14] = 0x24;
		code[15] = 0xA3;
		std::memcpy(code + 16, &caller_va, 4);
		code[20] = 0xB8;
		std::memcpy(code + 21, &handler_va, 4);
		code[25] = 0xFF;
		code[26] = 0xE0;
		guest::ref<uint32_t>(slot_va) = stub;
		rt::log_line("[hle] fn   0x%02X %-28s -> host %p (tramp %08X)", ordinal, NameOf(ordinal), fn, stub);
	}
	++g_stats.thunks_bound;
}

bool is_data(uint32_t ordinal) {
	return KindOfData(ordinal);
}

const char* name(uint32_t ordinal) {
	return NameOf(ordinal);
}

uint32_t notifications_object() {
	return g_notifications_obj;
}

uint32_t nothing_stub() {
	return g_nothing_stub;
}

Stats& stats() {
	return g_stats;
}

void print_summary() {
	rt::log_line("[hle] thunks bound=%u data exports=%u calls=%u unknown=%u", g_stats.thunks_bound,
				 g_stats.data_exports, g_stats.calls, g_stats.unknown_calls);
}

void thread_started() {
	g_live_threads.fetch_add(1);
}

void thread_finished() {
	uint32_t current = g_live_threads.load();
	while (current != 0 && !g_live_threads.compare_exchange_weak(current, current - 1)) {
	}
}

uint32_t live_threads() {
	return g_live_threads.load();
}

namespace {

std::atomic<bool> g_sampler_running{false};
std::mutex g_sample_mutex;
std::map<DWORD, std::map<uint32_t, uint64_t>> g_sample_eip;
std::map<DWORD, CONTEXT> g_sample_last;
std::atomic<uint64_t> g_sample_total{0};

struct MoviePumpSample {
	uint64_t hits = 0;
	uint32_t eip = 0;
	uint32_t self = 0;
	uint32_t stream = 0;
	uint32_t hdr = 0;
	uint32_t sig = 0;
	uint32_t avail = 0;
	uint32_t state48 = 0;
	uint32_t cur = 0;
};
MoviePumpSample g_movie_sample;

bool ReadGuestDword(uint32_t va, uint32_t* out) {
	if (va < guest::kArenaBase || va + 4 > guest::kArenaBase + guest::kArenaSize) {
		return false;
	}
	*out = *guest::ptr<const uint32_t>(va);
	return true;
}

void SampleMoviePump(const CONTEXT& c) {
	uint32_t stream = 0;
	uint32_t self = 0;
	if (c.Eip >= 0x2F4E23u && c.Eip < 0x2F4F40u) {
		if (c.Esi < guest::kArenaBase || c.Esi + 0x30 + 4 > guest::kArenaBase + guest::kArenaSize) {
			return;
		}
		self = c.Esi;
		if (!ReadGuestDword(self + 0x30, &stream)) {
			return;
		}
	} else if (c.Eip >= 0x1882BBu && c.Eip < 0x188D30u) {
		stream = c.Ecx;
	} else {
		return;
	}
	if (stream < guest::kArenaBase || stream + 0x4C > guest::kArenaBase + guest::kArenaSize) {
		return;
	}
	uint32_t hdr = 0;
	if (!ReadGuestDword(stream, &hdr) || hdr == 0) {
		return;
	}
	MoviePumpSample& s = g_movie_sample;
	++s.hits;
	s.eip = c.Eip;
	s.self = self;
	s.stream = stream;
	s.hdr = hdr;
	ReadGuestDword(hdr, &s.sig);
	ReadGuestDword(stream + 0x08, &s.avail);
	ReadGuestDword(stream + 0x48, &s.state48);
	ReadGuestDword(stream + 0x0c, &s.cur);
}

DWORD WINAPI SamplerProc(LPVOID param) {
	const DWORD interval = static_cast<DWORD>(reinterpret_cast<uintptr_t>(param));
	while (g_sampler_running.load()) {
		Sleep(interval);
		std::vector<HANDLE> threads;
		{
			std::lock_guard<std::mutex> lock(g_threads_mutex);
			for (const auto& thread : g_guest_threads) {
				threads.push_back(thread.host);
			}
		}
		for (HANDLE thread : threads) {
			if (SuspendThread(thread) == static_cast<DWORD>(-1)) {
				continue;
			}
			CONTEXT context{};
			context.ContextFlags = CONTEXT_i386 | CONTEXT_CONTROL;
			const bool ok = GetThreadContext(thread, &context) != 0;
			const DWORD tid = GetThreadId(thread);
			ResumeThread(thread);
			if (!ok) {
				continue;
			}
			std::lock_guard<std::mutex> lock(g_sample_mutex);
			++g_sample_eip[tid][context.Eip];
			g_sample_last[tid] = context;
			SampleMoviePump(context);
			++g_sample_total;
		}
	}
	return 0;
}

bool GuestAddress(uint32_t va) {
	return (va >= 0x00010000u && va < 0x004B8000u) ||
		(va >= guest::kArenaBase && va < guest::kArenaBase + guest::kArenaSize);
}

}

void start_sampler(uint32_t interval_ms) {
	if (g_sampler_running.exchange(true)) {
		return;
	}
	if (interval_ms == 0) {
		interval_ms = 5;
	}
	const HANDLE thread = CreateThread(
		nullptr, 0, SamplerProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(interval_ms)), 0, nullptr);
	if (thread != nullptr) {
		CloseHandle(thread);
	}
	rt::log_line("[diag] EIP sampler started (%u ms)", interval_ms);
}

void stop_sampler() {
	g_sampler_running.store(false);
}

void report_samples() {
	std::lock_guard<std::mutex> lock(g_sample_mutex);
	rt::log_line("[diag] EIP samples=%llu", static_cast<unsigned long long>(g_sample_total.load()));
	if (g_movie_sample.hits != 0) {
		const MoviePumpSample& s = g_movie_sample;
		rt::log_line(
			"[diag] movie pump samples=%llu eip=%08X self=%08X stream=%08X hdr=%08X "
			"sig=%08X avail=%u state48=%u cur=%08X",
			static_cast<unsigned long long>(s.hits), s.eip, s.self, s.stream, s.hdr, s.sig, s.avail,
			s.state48, s.cur);
	}
	for (const auto& thread : g_sample_eip) {
		std::vector<std::pair<uint32_t, uint64_t>> top(thread.second.begin(), thread.second.end());
		std::sort(top.begin(), top.end(),
				  [](const std::pair<uint32_t, uint64_t>& a, const std::pair<uint32_t, uint64_t>& b) {
					  return a.second > b.second;
				  });
		char text[1200];
		size_t used = std::snprintf(text, sizeof(text), "[diag] tid=%lu eip hotspots:", thread.first);
		for (size_t i = 0; i < top.size() && i < 24 && used < sizeof(text); ++i) {
			used += std::snprintf(text + used, sizeof(text) - used, " %c%08X x%llu",
								  GuestAddress(top[i].first) ? 'g' : 'h', top[i].first,
								  static_cast<unsigned long long>(top[i].second));
		}
		rt::log_line("%s", text);
		{
			std::string all;
			int shown = 0;
			for (size_t i = 0; i < top.size() && shown < 120; ++i) {
				if (!GuestAddress(top[i].first) || top[i].second < 3) {
					continue;
				}
				char item[24];
				std::snprintf(item, sizeof(item), " %08X x%llu", top[i].first,
							  static_cast<unsigned long long>(top[i].second));
				all += item;
				++shown;
			}
			if (shown != 0) {
				rt::log_line("[diag] tid=%lu all guest eips:%s", thread.first, all.c_str());
			}
		}
		auto last = g_sample_last.find(thread.first);
		if (last != g_sample_last.end()) {
			const CONTEXT& c = last->second;
			rt::log_line(
				"[diag]   last sample eip=%08X esp=%08X ebp=%08X eax=%08X ebx=%08X "
				"ecx=%08X edx=%08X esi=%08X edi=%08X",
				c.Eip, c.Esp, c.Ebp, c.Eax, c.Ebx, c.Ecx, c.Edx, c.Esi, c.Edi);
		}
	}
}

void dump_guest_threads() {
	rt::log_line("[diag] ntdll base=%p image=%08X", GetModuleHandleA("ntdll.dll"),
				 reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
	std::lock_guard<std::mutex> lock(g_threads_mutex);
	for (const auto& thread : g_guest_threads) {
		const DWORD tid = GetThreadId(thread.host);
		const char* hle_fn = "?";
		{
			std::lock_guard<std::mutex> call_lock(g_call_mutex);
			auto it = g_thread_hle.find(tid);
			if (it != g_thread_hle.end()) {
				hle_fn = it->second;
			}
		}
		if (SuspendThread(thread.host) == static_cast<DWORD>(-1)) {
			rt::log_line("[diag] thread tid=%lu routine=%08X ctx=%08X suspend failed err=%lu", tid,
						 thread.routine, thread.context, GetLastError());
			continue;
		}
		CONTEXT context{};
		context.ContextFlags = CONTEXT_i386 | CONTEXT_CONTROL | CONTEXT_INTEGER;
		if (GetThreadContext(thread.host, &context)) {
			rt::log_line(
				"[diag] thread tid=%lu routine=%08X ctx=%08X hle=%s eip=%08X esp=%08X "
				"ebp=%08X eax=%08X ebx=%08X ecx=%08X edx=%08X esi=%08X edi=%08X",
				tid, thread.routine, thread.context, hle_fn, context.Eip, context.Esp, context.Ebp,
				context.Eax, context.Ebx, context.Ecx, context.Edx, context.Esi, context.Edi);
			LogGuestStack(context.Esp, context.Ebp, 12);
			GuestEntryPoint entry{};
			bool have_entry = false;
			{
				std::lock_guard<std::mutex> call_lock(g_call_mutex);
				auto it = g_thread_entry.find(tid);
				if (it != g_thread_entry.end()) {
					entry = it->second;
					have_entry = true;
				}
			}
			if (have_entry && entry.caller != 0) {
				rt::log_line("[diag]   last hle entry caller=%08X esp=%08X ebp=%08X", entry.caller, entry.esp,
							 entry.ebp);
				LogGuestStack(entry.esp, entry.ebp, 16);
			}
		} else {
			rt::log_line("[diag] thread tid=%lu routine=%08X ctx=%08X context failed err=%lu", tid,
						 thread.routine, thread.context, GetLastError());
		}
		ResumeThread(thread.host);
	}
}

}

extern "C" void __stdcall HleUnknownReport(uint32_t ordinal) {
	teb::HostScope host_scope;
	++hle::stats().unknown_calls;
	const uint32_t* frame = reinterpret_cast<const uint32_t*>(_AddressOfReturnAddress());
	const uint32_t guest_return = frame[2];
	const uint32_t* args = frame + 3;
	rt::log_line(
		"[knl] UNIMPLEMENTED ordinal 0x%02X (%s) caller=%08X "
		"args=%08X %08X %08X %08X %08X %08X %08X %08X",
		ordinal, hle::name(ordinal), guest_return, args[0], args[1], args[2], args[3], args[4], args[5],
		args[6], args[7]);
}

extern "C" void __stdcall HleFatalExit(uint32_t code) {
	teb::HostScope host_scope;
	rt::log_line("[knl] stopping on unimplemented import (status 0x%08X)", code);
	hle::print_summary();
	rt::log_shutdown();
	TerminateProcess(GetCurrentProcess(), code);
}
