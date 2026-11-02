#include "runtime/hle/d3d8.h"

#include <intrin.h>
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "platform/gfx/gfx.h"
#include "runtime/guest_memory.h"
#include "runtime/hle/nv2a_tex.h"
#include "runtime/hle/nv2a_vs.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace d3d8 {
namespace {

constexpr uint32_t kDirect3DCreateDevice = 0x00369170u;
constexpr uint32_t kD3DDeviceClear = 0x00367280u;
constexpr uint32_t kD3DDeviceSwap = 0x003656C0u;
constexpr uint32_t kD3DDeviceBegin = 0x0036A400u;
constexpr uint32_t kD3DDeviceEnd = 0x0036A440u;

constexpr uint32_t kSetRenderStateSimple = 0x003679D0u;
constexpr uint32_t kSetTexture = 0x00366640u;
constexpr uint32_t kSetStreamSource = 0x00369990u;
constexpr uint32_t kSetIndices = 0x00366880u;
constexpr uint32_t kSetVertexShader = 0x00369D90u;
constexpr uint32_t kSetPixelShader = 0x0036A500u;
constexpr uint32_t kDrawVertices = 0x0036A0C0u;
constexpr uint32_t kDrawIndexedVertices = 0x0036A160u;
constexpr uint32_t kSetScissors = 0x00366B30u;

constexpr uint32_t kSetRenderTarget = 0x00365DF0u;

constexpr uint32_t kDeviceGlobal = 0x003758A8u;
constexpr uint32_t kSwapCallbackOffset = 0x1DB8u;

constexpr uint8_t kCreateDevicePrologue[] = {0xA1, 0x84, 0x80, 0x37, 0x00};
constexpr uint8_t kClearPrologue[] = {0x83, 0xEC, 0x38, 0x53, 0x55};

constexpr uint8_t kStreamPrologue[] = {0x56, 0x8B, 0x35, 0xA8, 0x58, 0x37, 0x00};

constexpr uint8_t kSetStatePrologue[] = {0xA1, 0xB0, 0x58, 0x37, 0x00};
constexpr uint8_t kSetTexturePrologue[] = {0x83, 0xEC, 0x08, 0x53, 0x55};
constexpr uint8_t kSetStreamPrologue[] = {0x8B, 0x0D, 0xA8, 0x58, 0x37, 0x00};
constexpr uint8_t kSetIndicesPrologue[] = {0x56, 0x8B, 0x35, 0xA8, 0x58, 0x37, 0x00};
constexpr uint8_t kSetVsPrologue[] = {0x51, 0x53, 0x8B, 0x5C, 0x24, 0x0C};
constexpr uint8_t kSetPsPrologue[] = {0x51, 0x53, 0x8B, 0x1D, 0xA8, 0x58, 0x37, 0x00};
constexpr uint8_t kDrawPrologue[] = {0x53, 0x8B, 0x1D, 0xA8, 0x58, 0x37, 0x00};
constexpr uint8_t kDrawIndexedPrologue[] = {0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x53, 0x56};
constexpr uint8_t kScissorsPrologue[] = {0x83, 0xEC, 0x14, 0x53, 0x55};
constexpr uint8_t kRenderTargetPrologue[] = {0x83, 0xEC, 0x0C, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x18};

constexpr uint32_t kCreateVertexShader = 0x00369720u;
constexpr uint32_t kCreatePixelShader = 0x0036A490u;
constexpr uint8_t kCreateVsPrologue[] = {0x51, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x14};
constexpr uint8_t kCreatePsPrologue[] = {0x68, 0x00, 0x00, 0x80, 0x24};

constexpr uint32_t kSetViewport = 0x00366410u;
constexpr uint8_t kViewportPrologue[] = {0x83, 0xEC, 0x0C, 0x55, 0x8B, 0x6C, 0x24, 0x14};
constexpr uint32_t kSetVsConstant1 = 0x00369860u;
constexpr uint8_t kVsConstant1Prologue[] = {0xA1, 0xB0, 0x58, 0x37, 0x00};
constexpr uint32_t kSetVsConstantN = 0x003698B0u;
constexpr uint8_t kVsConstantNPrologue[] = {0x56, 0x57, 0x8B, 0x3D, 0xB0, 0x58, 0x37, 0x00};

struct Patch {
	uint32_t va;
	const uint8_t* expect;
	size_t length;
	void* handler;
	const char* name;
	bool call_through;
};

bool g_installed = false;
bool g_vsync = true;
Stats g_stats{};

struct Trampoline {
	uint32_t va;
	void* code;
};
constexpr size_t kMaxTrampolines = 24;
Trampoline g_trampolines[kMaxTrampolines]{};
size_t g_trampoline_count = 0;

void* TrampolineFor(uint32_t va) {
	for (size_t i = 0; i < g_trampoline_count; ++i) {
		if (g_trampolines[i].va == va) {
			return g_trampolines[i].code;
		}
	}
	return nullptr;
}

using CreateDeviceFn = uint32_t(__stdcall*)(uint32_t adapter, uint32_t device_type, uint32_t focus_window,
											uint32_t behavior, uint32_t present_params, uint32_t out_device);
CreateDeviceFn g_original_create_device = nullptr;

uint32_t GuestDword(uint32_t va) {
	return va != 0 ? guest::ref<uint32_t>(va) : 0;
}

bool PlausibleGuestPointer(uint32_t va) {
	return va >= guest::kImageBase && va < guest::kMmioBase;
}

uint32_t GuestObjectDword(uint32_t object, uint32_t offset) {
	return PlausibleGuestPointer(object) ? GuestDword(object + offset) : 0;
}

uint32_t ShaderDataBase(uint32_t handle) {
	return (handle & 1u) != 0 ? (handle & ~1u) : 0;
}

bool GuestReadable(uint32_t va, size_t size) {
	MEMORY_BASIC_INFORMATION mbi{};
	if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(va)), &mbi, sizeof(mbi)) == 0) {
		return false;
	}
	if (mbi.State != MEM_COMMIT) {
		return false;
	}
	const DWORD protect = mbi.Protect & 0xFF;
	if (protect == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD) != 0) {
		return false;
	}
	const SIZE_T available =
		mbi.RegionSize - (va - static_cast<uint32_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress)));
	return size <= available;
}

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
			written += std::snprintf(line + written, sizeof(line) - static_cast<size_t>(written), " %08X",
									 guest::ref<uint32_t>(va + (i + j) * 4));
		}
		rt::log_line("%s", line);
	}
}

const char* FvfText(uint32_t fvf, char* buffer, size_t size) {
	const char* pos = (fvf & 0x004u) != 0 ? "XYZRHW" : (fvf & 0x002u) != 0 ? "XYZ" : "none";
	const uint32_t tex_count = (fvf >> 8) & 0xFu;
	std::snprintf(buffer, size, "fvf=%08X pos=%s normal=%u psize=%u diffuse=%u spec=%u tex=%u", fvf, pos,
				  (fvf & 0x010u) != 0 ? 1u : 0u, (fvf & 0x020u) != 0 ? 1u : 0u, (fvf & 0x040u) != 0 ? 1u : 0u,
				  (fvf & 0x080u) != 0 ? 1u : 0u, tex_count);
	return buffer;
}

HANDLE g_vblank_thread = nullptr;

uint32_t CurrentSwapCallback() {
	const uint32_t device = GuestDword(kDeviceGlobal);
	return device != 0 ? GuestDword(device + kSwapCallbackOffset) : 0;
}

void DispatchCallback(uint32_t callback) {
	const uint32_t count = ++g_stats.vblank_callbacks;
	if (count <= 4) {
		teb::HostScope host_scope;
		rt::log_line("[d3d] vblank callback -> %08X", callback);
	}
	reinterpret_cast<void(__stdcall*)()>(guest::ptr<uint8_t>(callback))();
}

DWORD WINAPI VblankThreadProc(void*) {
	teb::Context* ctx = teb::create(0x94);
	if (ctx == nullptr) {
		rt::log_line("[d3d] vblank thread has no guest TEB");
		return 1;
	}

	HANDLE timer =
		CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
	if (timer == nullptr) {
		rt::log_line("[d3d] high-resolution timer unavailable err=%lu", GetLastError());
	}
	LARGE_INTEGER due{};
	due.QuadPart = -166667;
	for (;;) {
		if (timer != nullptr) {
			SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);
			WaitForSingleObject(timer, INFINITE);
		} else {
			Sleep(16);
		}
		const uint32_t callback = CurrentSwapCallback();
		if (callback == 0) {
			continue;
		}
		static ULONGLONG last_tick = 0;
		static uint64_t dispatched = 0;
		const ULONGLONG start = GetTickCount64();
		teb::install(ctx);
		DispatchCallback(callback);
		teb::restore(ctx);
		const ULONGLONG end = GetTickCount64();
		if (++dispatched % 60 == 1) {
			teb::HostScope host_scope;
			rt::log_line("[d3d] vblank #%llu interval=%llu ms callback=%llu ms",
						 static_cast<unsigned long long>(dispatched),
						 static_cast<unsigned long long>(start - last_tick),
						 static_cast<unsigned long long>(end - start));
		}
		last_tick = start;
	}
}

uint32_t Caller() {
	return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
}

bool WriteJump(uint32_t va, const uint8_t* expect, size_t length, void* handler, const char* name) {
	auto* bytes = guest::ptr<uint8_t>(va);
	if (std::memcmp(bytes, expect, length) != 0) {
		rt::log_line("[d3d] prologue mismatch at %08X: %02X %02X %02X %02X %02X (not patched)", va, bytes[0],
					 bytes[1], bytes[2], bytes[3], bytes[4]);
		return false;
	}
	void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
	DWORD old = 0;
	if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
		rt::log_line("[d3d] VirtualProtect(%08X) failed err=%lu", va, GetLastError());
		return false;
	}
	bytes[0] = 0xE9;
	const int32_t displacement =
		static_cast<int32_t>(reinterpret_cast<uintptr_t>(handler) - (static_cast<uintptr_t>(va) + 5));
	std::memcpy(bytes + 1, &displacement, sizeof(displacement));
	DWORD ignored = 0;
	VirtualProtect(page, 0x1000, old, &ignored);
	FlushInstructionCache(GetCurrentProcess(), bytes, 5);
	rt::log_line("[d3d] hook %s @ %08X -> host %p", name, va, handler);
	return true;
}

void* BuildTrampoline(uint32_t va, size_t length) {
	auto* trampoline =
		static_cast<uint8_t*>(VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
	if (trampoline == nullptr) {
		rt::log_line("[d3d] VirtualAlloc(trampoline) failed err=%lu", GetLastError());
		return nullptr;
	}
	std::memcpy(trampoline, guest::ptr<const void>(va), length);
	trampoline[length] = 0xE9;
	const int32_t displacement = static_cast<int32_t>((static_cast<uintptr_t>(va) + length) -
													  (reinterpret_cast<uintptr_t>(trampoline) + length + 5));
	std::memcpy(trampoline + length + 1, &displacement, sizeof(displacement));
	FlushInstructionCache(GetCurrentProcess(), trampoline, length + 5);
	if (g_trampoline_count < kMaxTrampolines) {
		g_trampolines[g_trampoline_count].va = va;
		g_trampolines[g_trampoline_count].code = trampoline;
		++g_trampoline_count;
	}
	return trampoline;
}

uint32_t __stdcall HookCreateDevice(uint32_t adapter, uint32_t device_type, uint32_t focus_window,
									uint32_t behavior, uint32_t present_params, uint32_t out_device) {
	uint32_t width = 0;
	uint32_t height = 0;
	uint32_t format = 0;
	uint32_t refresh = 0;
	uint32_t interval = 0;
	uint32_t flags = 0;
	{
		teb::HostScope host_scope;
		++g_stats.create_device_calls;
		if (present_params != 0) {
			width = GuestDword(present_params + 0x00);
			height = GuestDword(present_params + 0x04);
			format = GuestDword(present_params + 0x08);
			flags = GuestDword(present_params + 0x28);
			refresh = GuestDword(present_params + 0x2C);
			interval = GuestDword(present_params + 0x30);
		}
		rt::log_line(
			"[d3d] Direct3D_CreateDevice adapter=%u type=%u hwnd=%08X behavior=%08X "
			"params=%08X out=%08X size=%ux%u fmt=%u refresh=%u interval=%08X flags=%08X",
			adapter, device_type, focus_window, behavior, present_params, out_device, width, height, format,
			refresh, interval, flags);
		if (!gfx::ready()) {
			rt::log_line("[d3d] initializing Vulkan %ux%u (vsync=%u)", width != 0 ? width : 640,
						 height != 0 ? height : 480, g_vsync ? 1u : 0u);
			gfx::init(width, height, g_vsync);
		}
	}

	if (g_original_create_device == nullptr) {
		rt::log_line("[d3d] Direct3D_CreateDevice has no trampoline");
		return 0x80004005u;
	}

	const uint32_t result =
		g_original_create_device(adapter, device_type, focus_window, behavior, present_params, out_device);
	{
		teb::HostScope host_scope;
		rt::log_line("[d3d] Direct3D_CreateDevice -> hr=%08X device=%08X from %08X", result,
					 GuestDword(out_device), Caller());
	}
	return result;
}

void SyncPushBuffer();
uint32_t DrawTargetKey();

void __stdcall HookClear(uint32_t count, uint32_t rects, uint32_t flags, uint32_t color, float z,
						 uint32_t stencil) {
	teb::HostScope host_scope;
	++g_stats.clear_calls;
	if (g_stats.clear_calls <= 8) {
		rt::log_line(
			"[d3d] D3DDevice_Clear count=%u rects=%08X flags=%X color=%08X z=%g "
			"stencil=%u from %08X",
			count, rects, flags, color, z, stencil, Caller());
	}
	SyncPushBuffer();
	if ((flags & 1u) != 0) {
		const uint32_t target = DrawTargetKey();
		if (target == 0) {
			gfx::clear(color);
		} else {
			gfx::clear_target(target, color);
		}
	}
	if ((flags & 2u) != 0) {
		gfx::clear_depth(z);
	}
}

void __stdcall HookSwap(uint32_t flags) {
	teb::HostScope host_scope;
	++g_stats.swap_calls;

	if (g_stats.swap_calls <= 8) {
		rt::log_line("[d3d] D3DDevice_Swap flags=%u from %08X", flags, Caller());
	}
	gfx::present();
}

void __stdcall HookBegin(uint32_t state) {
	teb::HostScope host_scope;
	++g_stats.begin_calls;
	if (g_stats.begin_calls <= 4) {
		rt::log_line("[d3d] D3DDevice_Begin state=%u from %08X", state, Caller());
	}
	gfx::begin_scene();
}

void __stdcall HookEnd() {
	teb::HostScope host_scope;
	++g_stats.end_calls;
	if (g_stats.end_calls <= 4) {
		rt::log_line("[d3d] D3DDevice_End from %08X", Caller());
	}
	gfx::end_scene();
}

constexpr uint32_t kMaxVsConstants = 192;
float g_vs_const[kMaxVsConstants][4]{};
bool g_vs_const_written[kMaxVsConstants]{};
uint32_t g_vs_const_logged = 0;

uint32_t g_pb_cursor = 0;
uint32_t g_vs_dword = 0;
uint32_t g_pb_unknown = 0;

uint32_t g_surface_color_offset = 0;
uint32_t g_surface_zeta_offset = 0;
uint32_t g_surface_format = 0;
uint32_t g_surface_pitch = 0;
uint32_t g_surface_clip_w = 0;
uint32_t g_surface_clip_h = 0;
uint32_t g_surface_binds = 0;

uint32_t g_backbuffer_offset = 0;

gfx::CombinerState g_combiner;

uint32_t DrawTargetKey() {
	static const bool rtt_disabled = std::getenv("BF2MC_NO_RTT") != nullptr;
	if (rtt_disabled || g_surface_color_offset == 0) {
		return 0;
	}
	if (g_backbuffer_offset != 0 && g_surface_color_offset == g_backbuffer_offset) {
		return 0;
	}
	return g_surface_color_offset;
}

void ApplyStateMethod(uint32_t method, uint32_t value);

void StoreVsDword(uint32_t dword, bool advance) {
	if (g_vs_dword >= kMaxVsConstants * 4) {
		return;
	}
	const uint32_t index = advance ? g_vs_dword++ : g_vs_dword;
	std::memcpy(&g_vs_const[index >> 2][index & 3], &dword, sizeof(dword));
	g_vs_const_written[index >> 2] = true;
}

void ApplyMethod(uint32_t method, const uint32_t* params, uint32_t count, bool increment) {
	for (uint32_t i = 0; i < count; ++i) {
		const uint32_t m = increment ? method + i * 4u : method;
		const uint32_t value = params[i];
		if (m == 0x1EA4u) {
			g_vs_dword = value * 4u;
		} else if (m >= 0xB80u && m < 0xC00u) {
			StoreVsDword(value, increment);
		} else if (m >= 0xAF0u && m < 0xB00u) {
			const uint32_t slot = (m - 0xAF0u) / 4u;
			if (slot < 4) {
				std::memcpy(&g_vs_const[58][slot], &value, sizeof(value));
			}
		} else if (m >= 0xA20u && m < 0xA30u) {
			const uint32_t slot = (m - 0xA20u) / 4u;
			if (slot < 4) {
				std::memcpy(&g_vs_const[59][slot], &value, sizeof(value));
			}
		} else if (m >= 0x300u && m <= 0x3A4u) {
			ApplyStateMethod(m, value);
		} else if (m >= 0x260u && m <= 0x27Cu) {
			g_combiner.alpha_inputs[(m - 0x260u) / 4u] = value;
		} else if (m == 0x288u) {
			g_combiner.final_inputs[0] = value;
		} else if (m == 0x28Cu) {
			g_combiner.final_inputs[1] = value;
		} else if (m >= 0xA60u && m <= 0xA7Cu) {
			g_combiner.constants0[(m - 0xA60u) / 4u] = value;
		} else if (m >= 0xA80u && m <= 0xA9Cu) {
			g_combiner.constants1[(m - 0xA80u) / 4u] = value;
		} else if (m >= 0xAA0u && m <= 0xABCu) {
			g_combiner.alpha_outputs[(m - 0xAA0u) / 4u] = value;
		} else if (m >= 0xAC0u && m <= 0xADCu) {
			g_combiner.rgb_inputs[(m - 0xAC0u) / 4u] = value;
		} else if (m == 0x1E20u) {
			g_combiner.specular_factor[0] = value;
		} else if (m == 0x1E24u) {
			g_combiner.specular_factor[1] = value;
		} else if (m >= 0x1E40u && m <= 0x1E5Cu) {
			g_combiner.rgb_outputs[(m - 0x1E40u) / 4u] = value;
		} else if (m == 0x1E60u) {
			g_combiner.control = value;
		} else if (m == 0x1E70u) {
			if (value != g_combiner.shader_program) {
				static uint32_t logged = 0;
				if (logged++ < 32) {
					teb::HostScope host_scope;
					rt::log_line("[d3d] shader program %08X (was %08X)", value, g_combiner.shader_program);
				}
			}
			g_combiner.shader_program = value;
		} else if (m == 0x1E74u) {
			g_combiner.dot_rgbmapping = value;
		} else if (m == 0x1E78u) {
			g_combiner.other_stage_input = value;
		} else if (m == 0x208u) {
			g_surface_format = value;
		} else if (m == 0x200u) {
			g_surface_clip_w = value >> 16;
		} else if (m == 0x204u) {
			g_surface_clip_h = value >> 16;
		} else if (m == 0x20Cu) {
			g_surface_pitch = value;
		} else if (m == 0x210u) {
			if (value != g_surface_color_offset) {
				g_surface_color_offset = value;
				++g_surface_binds;
				if (g_surface_binds <= 16) {
					teb::HostScope host_scope;
					rt::log_line("[d3d] surface color offset %08X (fmt=%08X pitch=%08X bind #%u)", value,
								 g_surface_format, g_surface_pitch, g_surface_binds);
				}
			}
		} else if (m == 0x214u) {
			g_surface_zeta_offset = value;
		}
	}
}

uint32_t PushTarget(uint32_t target) {
	return guest::kArenaBase | (target & 0x0FFFFFFFu);
}

bool IsPushMemory(uint32_t va) {
	return va >= guest::kArenaBase && va < guest::kArenaBase + guest::kArenaSize;
}

void SyncPushBuffer() {
	const uint32_t device = guest::ref<uint32_t>(kDeviceGlobal);
	if (device == 0) {
		return;
	}
	const uint32_t base = guest::ref<uint32_t>(device + 0x24);
	const uint32_t end_ring = guest::ref<uint32_t>(device + 0x28);
	const uint32_t write = guest::ref<uint32_t>(0x003758B0u);
	if (base == 0 || end_ring <= base || write < base || write > end_ring) {
		g_pb_cursor = 0;
		return;
	}
	if (!IsPushMemory(base) || !IsPushMemory(end_ring - 1)) {
		g_pb_cursor = 0;
		return;
	}
	auto in_ring = [&](uint32_t va) { return va >= base && va < end_ring; };

	uint32_t va = g_pb_cursor;
	if (!IsPushMemory(va) || (in_ring(va) && va > write)) {
		va = base;
	}
	uint32_t call_stack[8]{};
	uint32_t call_depth = 0;
	for (uint32_t steps = 0; steps < (1u << 20); ++steps) {
		if (!IsPushMemory(va)) {
			break;
		}
		if (in_ring(va) && va + 4 > write) {
			break;
		}
		const uint32_t header = guest::ref<uint32_t>(va);
		if ((header & 0xE0000003u) == 0x20000000u) {
			va = PushTarget(header & 0x1FFFFFFFu);
			continue;
		}
		if ((header & 3u) == 1u) {
			va = PushTarget(header & 0xFFFFFFFCu);
			continue;
		}
		if ((header & 3u) == 2u) {
			if (call_depth >= sizeof(call_stack) / sizeof(call_stack[0])) {
				++g_pb_unknown;
				break;
			}
			call_stack[call_depth++] = va + 4;
			va = PushTarget(header & 0xFFFFFFFCu);
			continue;
		}
		if (header == 0x00020000u) {
			if (call_depth == 0) {
				break;
			}
			va = call_stack[--call_depth];
			continue;
		}
		const bool increasing = (header & 0xE0030003u) == 0u;
		const bool non_increasing = (header & 0xE0030003u) == 0x40000000u;
		if (!increasing && !non_increasing) {
			++g_pb_unknown;
			break;
		}
		const uint32_t count = (header >> 18) & 0x7FFu;
		const uint32_t method = header & 0x1FFCu;
		const uint32_t subchannel = (header >> 13) & 0x7u;
		if (in_ring(va) && va + 4 + count * 4u > end_ring) {
			break;
		}
		if (subchannel == 0) {
			ApplyMethod(method, guest::ptr<const uint32_t>(va + 4), count, increasing);
		}
		va += 4 + count * 4u;
	}
	g_pb_cursor = va;
}

struct DrawState {
	uint32_t stream_buffer[16]{};
	uint32_t stream_stride[16]{};
	uint32_t indices = 0;
	uint32_t indices_base = 0;
	uint32_t vs = 0;
	uint32_t ps = 0;
	uint32_t texture[4]{};
};
DrawState g_draw;

constexpr size_t kUniqueLog = 64;
uint32_t g_seen_tex[kUniqueLog]{};
size_t g_seen_tex_count = 0;
uint32_t g_seen_vs[kUniqueLog]{};
size_t g_seen_vs_count = 0;
uint32_t g_seen_ps[kUniqueLog]{};
size_t g_seen_ps_count = 0;

bool FirstTime(uint32_t* list, size_t& count, uint32_t value) {
	for (size_t i = 0; i < count; ++i) {
		if (list[i] == value) {
			return false;
		}
	}
	if (count >= kUniqueLog) {
		return false;
	}
	list[count++] = value;
	return true;
}

const char* MethodName(uint32_t method) {
	switch (method) {
		case 0x300:
			return "ALPHA_TEST_ENABLE";
		case 0x304:
			return "BLEND_ENABLE";
		case 0x308:
			return "CULL_FACE_ENABLE";
		case 0x30C:
			return "DEPTH_TEST_ENABLE";
		case 0x310:
			return "DITHER_ENABLE";
		case 0x314:
			return "LIGHTING_ENABLE";
		case 0x32C:
			return "STENCIL_TEST_ENABLE";
		case 0x33C:
			return "ALPHA_FUNC";
		case 0x340:
			return "ALPHA_REF";
		case 0x344:
			return "BLEND_SFACTOR";
		case 0x348:
			return "BLEND_DFACTOR";
		case 0x34C:
			return "BLEND_COLOR";
		case 0x350:
			return "BLEND_EQUATION";
		case 0x354:
			return "DEPTH_FUNC";
		case 0x358:
			return "COLOR_MASK";
		case 0x35C:
			return "DEPTH_MASK";
		case 0x360:
			return "STENCIL_MASK";
		case 0x364:
			return "STENCIL_FUNC";
		case 0x368:
			return "STENCIL_FUNC_REF";
		case 0x36C:
			return "STENCIL_FUNC_MASK";
		case 0x370:
			return "STENCIL_OP_FAIL";
		case 0x374:
			return "STENCIL_OP_ZFAIL";
		case 0x378:
			return "STENCIL_OP_ZPASS";
		case 0x37C:
			return "SHADE_MODE";
		case 0x39C:
			return "CULL_FACE";
		case 0x3A0:
			return "FRONT_FACE";
		case 0x1D78:
			return "ZSTENCIL_CLEAR_VALUE";
		case 0x1D90:
			return "CLEAR_SURFACE";
		case 0x208:
			return "SURFACE_FORMAT";
		case 0x20C:
			return "SURFACE_PITCH";
		case 0x210:
			return "SURFACE_COLOR_OFFSET";
		case 0x214:
			return "SURFACE_ZETA_OFFSET";
		default:
			return "?";
	}
}

gfx::PipelineState g_pipeline_state;

void ApplyStateMethod(uint32_t method, uint32_t value) {
	switch (method) {
		case 0x300:
			g_pipeline_state.alpha_test = value != 0;
			break;
		case 0x304:
			g_pipeline_state.blend = value != 0;
			break;
		case 0x308:
			g_pipeline_state.cull = value != 0;
			break;
		case 0x30C:
			g_pipeline_state.depth_test = value != 0;
			break;
		case 0x33C:
			g_pipeline_state.alpha_func = value & 0xFu;
			break;
		case 0x340: {
			float reference = 0.0f;
			std::memcpy(&reference, &value, sizeof(reference));
			g_pipeline_state.alpha_ref = reference;
			break;
		}
		case 0x344:
			g_pipeline_state.src_factor = value;
			break;
		case 0x348:
			g_pipeline_state.dst_factor = value;
			break;
		case 0x350:
			g_pipeline_state.equation = value;
			break;
		case 0x354:
			g_pipeline_state.depth_func = value;
			break;
		case 0x358:
			g_pipeline_state.color_mask = value;
			break;
		case 0x35C:
			g_pipeline_state.depth_write = value != 0;
			break;
		case 0x37C:
			g_pipeline_state.shade_smooth = value != 0x1D00u;
			break;
		case 0x39C:
			g_pipeline_state.cull_face = value;
			break;
		case 0x3A0:
			g_pipeline_state.front_face = value;
			break;
		default:
			break;
	}
}

uint32_t g_seen_state[128]{};
size_t g_seen_state_count = 0;

void __fastcall HookSetRenderState(uint32_t state, uint32_t value) {
	const uint32_t method = state & 0x1FFFu;
	ApplyStateMethod(method, value);
	const uint32_t call = ++g_stats.set_state_calls;
	if (call <= 16) {
		teb::HostScope host_scope;
		rt::log_line("[d3d] SetRenderState #%u method=%03X(%s) value=%08X from %08X", call, method,
					 MethodName(method), value, Caller());
	} else if (FirstTime(g_seen_state, g_seen_state_count, state)) {
		teb::HostScope host_scope;
		rt::log_line("[d3d] SetRenderState first method=%03X(%s) value=%08X from %08X", method,
					 MethodName(method), value, Caller());
	}
	using Fn = void(__fastcall*)(uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetRenderStateSimple))(state, value);
}

void __stdcall HookSetTexture(uint32_t stage, uint32_t texture) {
	++g_stats.set_texture_calls;
	if (stage < 4) {
		g_draw.texture[stage] = texture;
	}
	if (FirstTime(g_seen_tex, g_seen_tex_count, texture)) {
		const uint32_t unique = ++g_stats.unique_textures;
		{
			teb::HostScope host_scope;
			rt::log_line(
				"[d3d] SetTexture stage=%u texture=%08X hdr=[%08X %08X %08X %08X %08X] "
				"from %08X (unique #%u)",
				stage, texture, GuestObjectDword(texture, 0), GuestObjectDword(texture, 4),
				GuestObjectDword(texture, 8), GuestObjectDword(texture, 0xC), GuestObjectDword(texture, 0x10),
				Caller(), unique);
		}
		LogDwords("TEXOBJ", texture, 12);
		if (unique <= 4) {
			LogDwords("TEXELS", guest::kArenaBase + (GuestObjectDword(texture, 4) & 0x0FFFFFFFu), 16);
		}
	}
	using Fn = void(__stdcall*)(uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetTexture))(stage, texture);
}

void __stdcall HookSetStreamSource(uint32_t stream, uint32_t buffer, uint32_t stride) {
	++g_stats.set_stream_calls;
	if (stream < 16) {
		g_draw.stream_buffer[stream] = buffer;
		g_draw.stream_stride[stream] = stride;
	}
	if (g_stats.set_stream_calls <= 16) {
		teb::HostScope host_scope;
		rt::log_line(
			"[d3d] SetStreamSource stream=%u buffer=%08X hdr=[%08X %08X %08X %08X] "
			"stride=%u from %08X",
			stream, buffer, GuestObjectDword(buffer, 0), GuestObjectDword(buffer, 4),
			GuestObjectDword(buffer, 8), GuestObjectDword(buffer, 0xC), stride, Caller());
	}
	if (g_stats.set_stream_calls <= 4 && buffer != 0) {
		LogDwords("VBUF", buffer, 12);
		LogDwords("VDATA", GuestObjectDword(buffer, 0xC), 8);
	}
	using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetStreamSource))(stream, buffer, stride);
}

void __stdcall HookSetIndices(uint32_t buffer, uint32_t base) {
	++g_stats.set_indices_calls;
	g_draw.indices = buffer;
	g_draw.indices_base = base;
	if (g_stats.set_indices_calls <= 8) {
		teb::HostScope host_scope;
		rt::log_line("[d3d] SetIndices buffer=%08X hdr=[%08X %08X %08X %08X] base=%u from %08X", buffer,
					 GuestObjectDword(buffer, 0), GuestObjectDword(buffer, 4), GuestObjectDword(buffer, 8),
					 GuestObjectDword(buffer, 0xC), base, Caller());
	}
	using Fn = void(__stdcall*)(uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetIndices))(buffer, base);
}

void __stdcall HookSetVertexShader(uint32_t shader) {
	++g_stats.set_vertex_shader_calls;
	g_draw.vs = shader;
	if (FirstTime(g_seen_vs, g_seen_vs_count, shader)) {
		++g_stats.unique_vertex_shaders;
		teb::HostScope host_scope;
		char fvf[96];
		const uint32_t base = ShaderDataBase(shader);
		rt::log_line(
			"[d3d] SetVertexShader %08X %s data=[%08X %08X %08X %08X %08X %08X %08X %08X] "
			"from %08X",
			shader, FvfText(shader, fvf, sizeof(fvf)), GuestObjectDword(base, 0), GuestObjectDword(base, 4),
			GuestObjectDword(base, 8), GuestObjectDword(base, 0xC), GuestObjectDword(base, 0x10),
			GuestObjectDword(base, 0x14), GuestObjectDword(base, 0x18), GuestObjectDword(base, 0x1C),
			Caller());
		if (base != 0) {
			LogDwords("VSOBJ", base, 40);
		}
	}
	using Fn = void(__stdcall*)(uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetVertexShader))(shader);
}

void __stdcall HookSetPixelShader(uint32_t shader) {
	++g_stats.set_pixel_shader_calls;
	g_draw.ps = shader;
	if (shader != 0) {
		g_combiner.shader_program = GuestObjectDword(shader & ~3u, 0xC + 0xD8);
	}
	if (FirstTime(g_seen_ps, g_seen_ps_count, shader)) {
		++g_stats.unique_pixel_shaders;
		teb::HostScope host_scope;
		const uint32_t object = shader & ~3u;
		rt::log_line(
			"[d3d] SetPixelShader %08X obj=%08X dwords=[%08X %08X %08X %08X %08X %08X] "
			"from %08X",
			shader, object, GuestObjectDword(object, 0), GuestObjectDword(object, 4),
			GuestObjectDword(object, 8), GuestObjectDword(object, 0xC), GuestObjectDword(object, 0x10),
			GuestObjectDword(object, 0x14), Caller());
		if (object != 0) {
			LogDwords("PSOBJ", object, 40);
			const uint32_t body = GuestObjectDword(object, 8);
			if (body != 0) {
				LogDwords("PSBODY", body, 40);
			}
		}
	}
	using Fn = void(__stdcall*)(uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetPixelShader))(shader);
}

void LogDraw(const char* name, uint32_t prim, uint32_t a1, uint32_t a2, uint32_t caller) {
	teb::HostScope host_scope;
	rt::log_line(
		"[d3d] %s prim=%u a1=%u a2=%u vs=%08X ps=%08X stream0=%08X/%u idx=%08X+%u "
		"tex=[%08X %08X] from %08X",
		name, prim, a1, a2, g_draw.vs, g_draw.ps, g_draw.stream_buffer[0], g_draw.stream_stride[0],
		g_draw.indices, g_draw.indices_base, g_draw.texture[0], g_draw.texture[1], caller);
}

void LogDrawData() {
	const uint32_t buffer = g_draw.stream_buffer[0];
	const uint32_t data = GuestObjectDword(buffer, 0xC);
	if (data != 0) {
		LogDwords("VERTICES", data, 20);
	}
}

struct ProgramCacheEntry {
	uint32_t handle;
	nv2a_vs::Program program;
};
ProgramCacheEntry g_programs[32]{};
size_t g_program_count = 0;

const nv2a_vs::Program* ProgramFor(uint32_t handle) {
	for (size_t i = 0; i < g_program_count; ++i) {
		if (g_programs[i].handle == handle) {
			return &g_programs[i].program;
		}
	}
	if (g_program_count >= sizeof(g_programs) / sizeof(g_programs[0])) {
		return nullptr;
	}
	nv2a_vs::Program program{};
	if (!nv2a_vs::parse(handle, &program)) {
		return nullptr;
	}
	g_programs[g_program_count].handle = handle;
	g_programs[g_program_count].program = program;
	++g_program_count;
	teb::HostScope host_scope;
	rt::log_line(
		"[d3d] VS program %08X: %u instructions, decl v0=off%u type%02X v1=off%u "
		"type%02X",
		handle, program.instruction_count, program.decl_offset[0], program.decl_type[0],
		program.decl_offset[1], program.decl_type[1]);
	return &g_programs[g_program_count - 1].program;
}

uint32_t g_tex_failed[32]{};
size_t g_tex_failed_count = 0;

struct DynamicTexture {
	uint32_t handle;
	uint64_t frame;
};
DynamicTexture g_dynamic_textures[8]{};
size_t g_dynamic_count = 0;

bool IsDynamicTexture(uint32_t handle) {
	const uint32_t format = GuestObjectDword(handle, 0x0C);
	const uint32_t color = (format >> 8) & 0xFFu;
	return color == 0x24 || color == 0x25;
}

bool DynamicUploadedThisFrame(uint32_t handle) {
	const uint64_t frame = gfx::frame_count();
	for (size_t i = 0; i < g_dynamic_count; ++i) {
		if (g_dynamic_textures[i].handle == handle) {
			return g_dynamic_textures[i].frame == frame;
		}
	}
	return false;
}

void MarkDynamicUpload(uint32_t handle) {
	const uint64_t frame = gfx::frame_count();
	for (size_t i = 0; i < g_dynamic_count; ++i) {
		if (g_dynamic_textures[i].handle == handle) {
			g_dynamic_textures[i].frame = frame;
			return;
		}
	}
	if (g_dynamic_count < sizeof(g_dynamic_textures) / sizeof(g_dynamic_textures[0])) {
		g_dynamic_textures[g_dynamic_count].handle = handle;
		g_dynamic_textures[g_dynamic_count].frame = frame;
		++g_dynamic_count;
	}
}

void DumpTextureBmp(const char* dir, uint32_t handle, uint32_t width, uint32_t height,
					const std::vector<uint8_t>& rgba) {
	char path[MAX_PATH];
	std::snprintf(path, sizeof(path), "%s\\tex_%08X.bmp", dir, handle);
	FILE* file = std::fopen(path, "wb");
	if (file == nullptr) {
		return;
	}
	const uint32_t image_size = width * height * 4;
	uint8_t header[54]{};
	header[0] = 'B';
	header[1] = 'M';
	const uint32_t file_size = 54 + image_size;
	std::memcpy(header + 2, &file_size, 4);
	const uint32_t offset = 54;
	std::memcpy(header + 10, &offset, 4);
	const uint32_t dib = 40;
	std::memcpy(header + 14, &dib, 4);
	std::memcpy(header + 18, &width, 4);
	std::memcpy(header + 22, &height, 4);
	const uint16_t planes = 1;
	std::memcpy(header + 26, &planes, 2);
	const uint16_t bpp = 32;
	std::memcpy(header + 28, &bpp, 2);
	std::memcpy(header + 34, &image_size, 4);
	std::fwrite(header, 1, sizeof(header), file);
	for (uint32_t y = 0; y < height; ++y) {
		const uint8_t* row = rgba.data() + static_cast<size_t>(height - 1 - y) * width * 4;
		for (uint32_t x = 0; x < width; ++x) {
			const uint8_t bgra[4] = {row[x * 4 + 2], row[x * 4 + 1], row[x * 4 + 0], row[x * 4 + 3]};
			std::fwrite(bgra, 1, 4, file);
		}
	}
	std::fclose(file);
}

const char* g_texture_dump_dir = nullptr;
bool g_texture_dump_checked = false;
uint32_t g_tex_dumped[64]{};
uint32_t g_tex_dumped_count = 0;

struct TextureSize {
	uint32_t handle;
	uint32_t width;
	uint32_t height;
};
TextureSize g_texture_sizes[128]{};
size_t g_texture_size_count = 0;

void RecordTextureSize(uint32_t handle, uint32_t width, uint32_t height) {
	for (size_t i = 0; i < g_texture_size_count; ++i) {
		if (g_texture_sizes[i].handle == handle) {
			g_texture_sizes[i].width = width;
			g_texture_sizes[i].height = height;
			return;
		}
	}
	if (g_texture_size_count < sizeof(g_texture_sizes) / sizeof(g_texture_sizes[0])) {
		g_texture_sizes[g_texture_size_count++] = {handle, width, height};
	}
}

const TextureSize* FindTextureSize(uint32_t handle) {
	for (size_t i = 0; i < g_texture_size_count; ++i) {
		if (g_texture_sizes[i].handle == handle) {
			return &g_texture_sizes[i];
		}
	}
	return nullptr;
}

bool EnsureTexture(uint32_t handle) {
	if (handle == 0) {
		return false;
	}
	const bool dynamic = IsDynamicTexture(handle);

	if (!dynamic) {
		const uint32_t phys = GuestObjectDword(handle, 4) & 0x0FFFFFFFu;
		if (phys != 0 && (g_backbuffer_offset == 0 || phys != g_backbuffer_offset)) {
			uint32_t width = 0;
			uint32_t height = 0;
			if (gfx::alias_texture(handle, phys) && gfx::target_size(phys, &width, &height)) {
				RecordTextureSize(handle, width, height);
				return true;
			}
		}
	}
	if (dynamic ? DynamicUploadedThisFrame(handle) : gfx::has_texture(handle)) {
		return true;
	}
	for (size_t i = 0; i < g_tex_failed_count; ++i) {
		if (g_tex_failed[i] == handle) {
			return false;
		}
	}
	std::vector<uint8_t> rgba;
	uint32_t width = 0;
	uint32_t height = 0;
	char reason[64] = "?";
	if (!nv2a_tex::decode(handle, &width, &height, &rgba, reason, sizeof(reason))) {
		if (g_tex_failed_count < sizeof(g_tex_failed) / sizeof(g_tex_failed[0])) {
			g_tex_failed[g_tex_failed_count++] = handle;
		}
		teb::HostScope host_scope;
		rt::log_line("[d3d] texture %08X skipped: %s", handle, reason);
		return false;
	}
	if (!g_texture_dump_checked) {
		g_texture_dump_checked = true;
		g_texture_dump_dir = std::getenv("BF2MC_DUMP_TEXTURES");
	}
	static const char* const dump_frame_env = std::getenv("BF2MC_DUMP_FRAME");
	static const uint32_t dump_frame =
		dump_frame_env != nullptr ? static_cast<uint32_t>(std::atoi(dump_frame_env)) : 0;
	if (g_texture_dump_dir != nullptr) {
		if (dynamic) {
			if (dump_frame != 0 && gfx::frame_count() + 1 == dump_frame) {
				DumpTextureBmp(g_texture_dump_dir, handle, width, height, rgba);
			}
		} else if (g_tex_dumped_count < 64) {
			bool already = false;
			for (uint32_t i = 0; i < g_tex_dumped_count; ++i) {
				if (g_tex_dumped[i] == handle) {
					already = true;
					break;
				}
			}
			if (!already) {
				DumpTextureBmp(g_texture_dump_dir, handle, width, height, rgba);
				g_tex_dumped[g_tex_dumped_count++] = handle;
			}
		}
	}
	if (!gfx::texture(handle, width, height, rgba.data(), rgba.size(), dynamic)) {
		return false;
	}
	RecordTextureSize(handle, width, height);
	if (dynamic) {
		MarkDynamicUpload(handle);
	}
	return true;
}

float Clamp01(float value) {
	return value < 0.0f ? 0.0f : (value > 1.0f ? 1.0f : value);
}

bool AssembleTriangles(uint32_t prim, const std::vector<gfx::Vertex>& vertices,
					   std::vector<gfx::Vertex>* out) {
	const size_t count = vertices.size();
	switch (prim) {
		case 5:
			for (size_t i = 0; i + 2 < count; i += 3) {
				out->push_back(vertices[i]);
				out->push_back(vertices[i + 1]);
				out->push_back(vertices[i + 2]);
			}
			return true;
		case 6:
			for (size_t i = 0; i + 2 < count; ++i) {
				out->push_back(vertices[i]);
				out->push_back(vertices[i + 1]);
				out->push_back(vertices[i + 2]);
			}
			return true;
		case 8:

			for (size_t i = 0; i + 3 < count; i += 4) {
				out->push_back(vertices[i]);
				out->push_back(vertices[i + 1]);
				out->push_back(vertices[i + 2]);
				out->push_back(vertices[i]);
				out->push_back(vertices[i + 2]);
				out->push_back(vertices[i + 3]);
			}
			return true;
		case 9:

			for (size_t i = 0; i + 3 < count; i += 2) {
				out->push_back(vertices[i]);
				out->push_back(vertices[i + 1]);
				out->push_back(vertices[i + 3]);
				out->push_back(vertices[i]);
				out->push_back(vertices[i + 3]);
				out->push_back(vertices[i + 2]);
			}
			return true;
		default:
			return false;
	}
}

uint32_t g_render_logged = 0;
uint32_t g_unsupported_prim = 0;
uint32_t g_fixed_function_skipped = 0;

struct DrawInputs {
	const nv2a_vs::Program* program = nullptr;
	uint32_t data = 0;
	uint32_t stride = 0;
};

bool BeginDraw(DrawInputs* in) {
	if (!gfx::ready()) {
		return false;
	}
	SyncPushBuffer();
	const uint32_t base = ShaderDataBase(g_draw.vs);
	if (base == 0) {
		if (g_fixed_function_skipped++ < 4) {
			teb::HostScope host_scope;
			rt::log_line("[d3d] draw skipped: fixed-function VS %08X prim stream0=%08X/%u", g_draw.vs,
						 g_draw.stream_buffer[0], g_draw.stream_stride[0]);
		}
		return false;
	}
	const nv2a_vs::Program* program = ProgramFor(base);
	if (program == nullptr) {
		return false;
	}
	const uint32_t buffer = g_draw.stream_buffer[0];
	uint32_t data = GuestObjectDword(buffer, 0xC);
	if (data == 0) {
		data = 0x20000000u | (GuestObjectDword(buffer, 4) & 0x1FFFFFFFu);
	}
	const uint32_t stride = g_draw.stream_stride[0];
	if (data == 0 || stride == 0) {
		if (g_render_logged < 8) {
			teb::HostScope host_scope;
			rt::log_line("[d3d] draw skipped: no stream data buffer=%08X data=%08X stride=%u", buffer, data,
						 stride);
		}
		return false;
	}
	in->program = program;
	in->data = data;
	in->stride = stride;
	{
		static const char* const dump_vs_env = std::getenv("BF2MC_DUMP_VS");
		static uint32_t dumped = 0;
		if (dump_vs_env != nullptr && dumped < 4 && program->instruction_count == 8) {
			++dumped;
			teb::HostScope host_scope;
			const uint32_t* code = guest::ptr<uint32_t>(base + 0x118);
			char text[512];
			size_t used = 0;
			for (uint32_t i = 0; i < program->instruction_count * 4 && used < sizeof(text) - 12; ++i) {
				used += std::snprintf(text + used, sizeof(text) - used, " %08X", code[i]);
			}
			rt::log_line("[vsmovie] vs=%08X decl[0]=off%u/%02X decl[1]=off%u/%02X stride=%u data=%08X", base,
						 program->decl_offset[0], program->decl_type[0], program->decl_offset[1],
						 program->decl_type[1], stride, data);
			rt::log_line("[vsmovie] code:%s", text);
			nv2a_vs::dump(*program, [](const char* line) { rt::log_line("%s", line); });
			char ctext[512];
			size_t cused = 0;
			for (uint32_t i = 0; i < 8 && cused < sizeof(ctext) - 64; ++i) {
				cused +=
					std::snprintf(ctext + cused, sizeof(ctext) - cused, " c%u=[%g %g %g %g]", i,
								  g_vs_const[i][0], g_vs_const[i][1], g_vs_const[i][2], g_vs_const[i][3]);
			}
			rt::log_line("[vsmovie] const:%s", ctext);
			rt::log_line("[vsmovie] c58=[%g %g %g %g] c59=[%g %g %g %g] written=%d/%d", g_vs_const[58][0],
						 g_vs_const[58][1], g_vs_const[58][2], g_vs_const[58][3], g_vs_const[59][0],
						 g_vs_const[59][1], g_vs_const[59][2], g_vs_const[59][3],
						 g_vs_const_written[58] ? 1 : 0, g_vs_const_written[59] ? 1 : 0);
			for (uint32_t v = 0; v < 4; ++v) {
				const uint32_t* raw = guest::ptr<const uint32_t>(data + v * stride);
				nv2a_vs::Result result{};
				nv2a_vs::run(*program, &g_vs_const[0][0], guest::ptr<const uint8_t>(data + v * stride),
							 stride, &result);
				rt::log_line(
					"[vsmovie] vert%u: %08X %08X %08X %08X %08X %08X (%g %g %g %g) "
					"-> pos=(%g %g %g %g) uv0=(%g %g)",
					v, raw[0], raw[1], raw[2], raw[3], raw[4], raw[5],
					*reinterpret_cast<const float*>(&raw[0]), *reinterpret_cast<const float*>(&raw[1]),
					*reinterpret_cast<const float*>(&raw[2]), *reinterpret_cast<const float*>(&raw[3]),
					result.position[0], result.position[1], result.position[2], result.position[3],
					result.texcoord[0][0], result.texcoord[0][1]);
			}
		}
	}
	if (g_render_logged == 0) {
		teb::HostScope host_scope;
		rt::log_line(
			"[d3d] first draw: vs=%08X data=%08X stride=%u decl0=(off%u type%02X) "
			"decl1=(off%u type%02X) const c0=[%g %g %g %g] c1=[%g %g %g %g]",
			g_draw.vs, data, stride, program->decl_offset[0], program->decl_type[0], program->decl_offset[1],
			program->decl_type[1], g_vs_const[0][0], g_vs_const[0][1], g_vs_const[0][2], g_vs_const[0][3],
			g_vs_const[1][0], g_vs_const[1][1], g_vs_const[1][2], g_vs_const[1][3]);
	}
	return true;
}

bool EmitVertex(const DrawInputs& in, uint32_t index, gfx::Vertex* vertex) {
	if (index >= nv2a_vs::kMaxVertices) {
		return false;
	}
	nv2a_vs::Result result{};
	nv2a_vs::run(*in.program, &g_vs_const[0][0], guest::ptr<const uint8_t>(in.data + index * in.stride),
				 in.stride, &result);

	vertex->x = result.position[0];
	vertex->y = result.position[1];
	vertex->z = result.position[2];
	vertex->w = 1.0f;
	for (uint32_t t = 0; t < 4; ++t) {
		vertex->tex[t][0] = result.texcoord[t][0];
		vertex->tex[t][1] = result.texcoord[t][1];
		vertex->tex[t][2] = result.texcoord[t][2];
		vertex->tex[t][3] = result.texcoord[t][3];
	}
	vertex->r = Clamp01(result.diffuse[0]);
	vertex->g = Clamp01(result.diffuse[1]);
	vertex->b = Clamp01(result.diffuse[2]);
	vertex->a = Clamp01(result.diffuse[3]);
	vertex->sr = result.specular[0];
	vertex->sg = result.specular[1];
	vertex->sb = result.specular[2];
	vertex->sa = result.specular[3];
	vertex->fog = result.fog;
	return true;
}

void LogRender(const char* name, uint32_t prim, uint32_t count, uint32_t texture, bool textured,
			   const std::vector<gfx::Vertex>& vertices, size_t triangles) {
	const uint32_t logged = ++g_render_logged;
	static const char* const dump_env = std::getenv("BF2MC_DUMP_FRAME");
	static const uint32_t dump_frame = dump_env != nullptr ? static_cast<uint32_t>(std::atoi(dump_env)) : 0;
	const uint64_t frame = gfx::frame_count() + 1;
	const bool window = dump_frame != 0 && frame + 2 >= dump_frame && frame <= dump_frame + 1;
	const bool offscreen = g_surface_color_offset != 0 && g_surface_color_offset != g_backbuffer_offset;
	const bool interesting = window || offscreen || logged <= 16 || count > 100 || (logged % 4096u) == 0;
	if (!interesting) {
		return;
	}
	float min_x = vertices[0].x;
	float min_y = vertices[0].y;
	float max_x = min_x;
	float max_y = min_y;
	for (const gfx::Vertex& vertex : vertices) {
		min_x = vertex.x < min_x ? vertex.x : min_x;
		min_y = vertex.y < min_y ? vertex.y : min_y;
		max_x = vertex.x > max_x ? vertex.x : max_x;
		max_y = vertex.y > max_y ? vertex.y : max_y;
	}
	float min_u = vertices[0].tex[0][0];
	float max_u = min_u;
	float min_v = vertices[0].tex[0][1];
	float max_v = min_v;
	for (const gfx::Vertex& vertex : vertices) {
		min_u = vertex.tex[0][0] < min_u ? vertex.tex[0][0] : min_u;
		max_u = vertex.tex[0][0] > max_u ? vertex.tex[0][0] : max_u;
		min_v = vertex.tex[0][1] < min_v ? vertex.tex[0][1] : min_v;
		max_v = vertex.tex[0][1] > max_v ? vertex.tex[0][1] : max_v;
	}
	teb::HostScope host_scope;
	rt::log_line(
		"[d3d] render prim=%u verts=%u tris=%u vs=%08X tex=%08X(%s) src=%s f%llu "
		"tgt=%08X/%ux%u bbox=(%g,%g)-(%g,%g) uv=(%g,%g)-(%g,%g) blend=%u %u+%u "
		"alpha=%u f%u/%g mask=%08X depth=%u/%u/%03X shade=%u",
		prim, count, static_cast<unsigned>(triangles), g_draw.vs, texture, textured ? "ok" : "none", name,
		static_cast<unsigned long long>(gfx::frame_count() + 1), g_surface_color_offset, g_surface_clip_w,
		g_surface_clip_h, min_x, min_y, max_x, max_y, min_u, min_v, max_u, max_v,
		g_pipeline_state.blend ? 1u : 0u, g_pipeline_state.src_factor, g_pipeline_state.dst_factor,
		g_pipeline_state.alpha_test ? 1u : 0u, g_pipeline_state.alpha_func, g_pipeline_state.alpha_ref,
		g_pipeline_state.color_mask, g_pipeline_state.depth_test ? 1u : 0u,
		g_pipeline_state.depth_write ? 1u : 0u, g_pipeline_state.depth_func,
		g_pipeline_state.shade_smooth ? 1u : 0u);
	if (count <= 8) {
		for (uint32_t i = 0; i < count; ++i) {
			const gfx::Vertex& v = vertices[i];
			rt::log_line("[d3d]   v%u=(%g,%g) uv=(%g,%g) rgba=(%g,%g,%g,%g)", i, v.x, v.y, v.tex[0][0],
						 v.tex[0][1], v.r, v.g, v.b, v.a);
		}
	}
}

void SubmitDraw(const char* name, uint32_t prim, const std::vector<gfx::Vertex>& vertices, uint32_t texture) {
	if (vertices.empty()) {
		return;
	}
	static const char* const skip_texture_env = std::getenv("BF2MC_SKIP_TEXTURE");
	static const uint32_t skip_texture =
		skip_texture_env != nullptr ? static_cast<uint32_t>(std::strtoul(skip_texture_env, nullptr, 16)) : 0;
	static const char* const skip_prim_env = std::getenv("BF2MC_SKIP_PRIM");
	static const uint32_t skip_prim =
		skip_prim_env != nullptr ? static_cast<uint32_t>(std::atoi(skip_prim_env)) : 0;
	if ((skip_texture != 0 && texture == skip_texture) || (skip_prim != 0 && prim == skip_prim)) {
		return;
	}
	const bool textured = EnsureTexture(texture);

	uint32_t texture_keys[4] = {0, 0, 0, 0};
	if (textured) {
		texture_keys[0] = texture;
	}
	for (uint32_t stage = 1; stage < 4; ++stage) {
		if (g_draw.texture[stage] != 0 && EnsureTexture(g_draw.texture[stage])) {
			texture_keys[stage] = g_draw.texture[stage];
		}
	}
	bool texel_uv = false;
	for (const gfx::Vertex& vertex : vertices) {
		if (vertex.tex[0][0] > 2.0f || vertex.tex[0][0] < -2.0f || vertex.tex[0][1] > 2.0f ||
			vertex.tex[0][1] < -2.0f) {
			texel_uv = true;
			break;
		}
	}
	const TextureSize* size = textured ? FindTextureSize(texture) : nullptr;
	std::vector<gfx::Vertex> adjusted;
	const std::vector<gfx::Vertex>* source = &vertices;
	if (texel_uv && size != nullptr && size->width != 0 && size->height != 0) {
		adjusted = vertices;
		const float inv_w = 1.0f / static_cast<float>(size->width);
		const float inv_h = 1.0f / static_cast<float>(size->height);
		for (gfx::Vertex& vertex : adjusted) {
			vertex.tex[0][0] *= inv_w;
			vertex.tex[0][1] *= inv_h;
		}
		source = &adjusted;
	}
	std::vector<gfx::Vertex> triangles;
	triangles.reserve(vertices.size() * 2);
	if (!AssembleTriangles(prim, *source, &triangles)) {
		if (g_unsupported_prim++ < 8) {
			teb::HostScope host_scope;
			rt::log_line("[d3d] draw skipped: primitive %u count=%u", prim,
						 static_cast<unsigned>(vertices.size()));
		}
		return;
	}

	const uint32_t target = DrawTargetKey();
	if (target != 0) {
		const uint32_t width = g_surface_clip_w != 0 ? g_surface_clip_w : 640;
		const uint32_t height = g_surface_clip_h != 0 ? g_surface_clip_h : 480;
		gfx::ensure_target(target, width, height);
	}

	static const bool no_ps = std::getenv("BF2MC_NO_PS") != nullptr;
	gfx::CombinerState combiner;
	if (g_draw.ps != 0 && !no_ps) {
		combiner = g_combiner;
		static uint32_t logged_ps[kUniqueLog]{};
		static size_t logged_ps_count = 0;
		if (FirstTime(logged_ps, logged_ps_count, g_draw.ps)) {
			teb::HostScope host_scope;
			rt::log_line(
				"[d3d] PS state ps=%08X stages=%u ctl=%08X final=%08X/%08X texprog=%08X "
				"clip=%08X spec=%08X/%08X rgb0=%08X/%08X a0=%08X/%08X",
				g_draw.ps, combiner.control & 0xFFu, combiner.control, combiner.final_inputs[0],
				combiner.final_inputs[1], combiner.shader_program, combiner.dot_rgbmapping,
				combiner.specular_factor[0], combiner.specular_factor[1], combiner.rgb_inputs[0],
				combiner.rgb_outputs[0], combiner.alpha_inputs[0], combiner.alpha_outputs[0]);
		}
	}
	gfx::draw(texture_keys, triangles.data(), static_cast<uint32_t>(triangles.size()), g_pipeline_state,
			  combiner, target, target != 0 ? g_surface_clip_w : 0, target != 0 ? g_surface_clip_h : 0);
	LogRender(name, prim, static_cast<uint32_t>(vertices.size()), texture, textured, vertices,
			  triangles.size() / 3);
}

void RenderDraw(uint32_t prim, uint32_t start, uint32_t count) {
	teb::HostScope host_scope;
	if (!gfx::ready() || count == 0) {
		return;
	}
	DrawInputs in;
	if (!BeginDraw(&in)) {
		return;
	}
	if (count > nv2a_vs::kMaxVertices ||
		!GuestReadable(in.data + start * in.stride, static_cast<size_t>(count) * in.stride)) {
		if (g_render_logged < 8) {
			rt::log_line("[d3d] draw %u verts unreadable data=%08X stride=%u start=%u", count, in.data,
						 in.stride, start);
		}
		return;
	}
	std::vector<gfx::Vertex> vertices(count);
	for (uint32_t i = 0; i < count; ++i) {
		EmitVertex(in, start + i, &vertices[i]);
	}
	SubmitDraw("DrawVertices", prim, vertices, g_draw.texture[0]);
}

void RenderDrawIndexed(uint32_t prim, uint32_t count, uint32_t indices) {
	teb::HostScope host_scope;
	if (!gfx::ready() || count == 0) {
		return;
	}
	if (count > nv2a_vs::kMaxVertices || !GuestReadable(indices, static_cast<size_t>(count) * 2)) {
		if (g_render_logged < 8) {
			rt::log_line("[d3d] indexed draw %u unreadable indices=%08X", count, indices);
		}
		return;
	}
	DrawInputs in;
	if (!BeginDraw(&in)) {
		return;
	}
	const uint16_t* index = guest::ptr<const uint16_t>(indices);
	uint32_t highest = 0;
	std::vector<uint16_t> order(count);
	for (uint32_t i = 0; i < count; ++i) {
		order[i] = index[i];
		highest = order[i] > highest ? order[i] : highest;
	}
	if (highest >= nv2a_vs::kMaxVertices ||
		!GuestReadable(in.data, (static_cast<size_t>(highest) + 1) * in.stride)) {
		if (g_render_logged < 8) {
			rt::log_line("[d3d] indexed draw index out of range max=%u data=%08X stride=%u", highest, in.data,
						 in.stride);
		}
		return;
	}
	std::vector<gfx::Vertex> vertices(count);
	for (uint32_t i = 0; i < count; ++i) {
		EmitVertex(in, order[i], &vertices[i]);
	}
	SubmitDraw("DrawIndexedVertices", prim, vertices, g_draw.texture[0]);
}

void __stdcall HookDrawVertices(uint32_t prim, uint32_t start, uint32_t count) {
	const uint32_t call = ++g_stats.draw_calls;
	if (call <= 32 || (call % 1024u) == 0) {
		LogDraw("DrawVertices", prim, start, count, Caller());
	}
	using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);

	reinterpret_cast<Fn>(TrampolineFor(kDrawVertices))(prim, start, count);
	RenderDraw(prim, start, count);
}

void __stdcall HookDrawIndexedVertices(uint32_t prim, uint32_t count, uint32_t indices) {
	const uint32_t call = ++g_stats.indexed_draw_calls;
	if (call <= 32 || (call % 1024u) == 0) {
		LogDraw("DrawIndexedVertices", prim, count, indices, Caller());
	}
	using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kDrawIndexedVertices))(prim, count, indices);
	RenderDrawIndexed(prim, count, indices);
}

void __stdcall HookSetScissors(uint32_t a0, uint32_t a1, uint32_t a2) {
	++g_stats.scissors_calls;
	if (g_stats.scissors_calls <= 8) {
		teb::HostScope host_scope;
		rt::log_line("[d3d] SetScissors a0=%08X a1=%08X a2=%08X from %08X", a0, a1, a2, Caller());
	}
	using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetScissors))(a0, a1, a2);
}

void __stdcall HookSetRenderTarget(uint32_t target, uint32_t depth) {
	using Fn = void(__stdcall*)(uint32_t, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetRenderTarget))(target, depth);
	static uint32_t calls = 0;
	const uint32_t call = ++calls;
	if (call == 1) {
		teb::HostScope host_scope;
		g_backbuffer_offset = GuestObjectDword(target, 4) & 0x0FFFFFFFu;

		static const bool no_front = std::getenv("BF2MC_NO_FRONT") != nullptr;
		if (g_backbuffer_offset != 0 && !no_front) {
			gfx::set_front_buffer(g_backbuffer_offset + 640u * 480u * 4u);
		}
	}
	if (call <= 12) {
		teb::HostScope host_scope;
		rt::log_line(
			"[d3d] SetRenderTarget #%u rt=%08X zeta=%08X rt-data=%08X zeta-data=%08X "
			"from %08X",
			call, target, depth, GuestObjectDword(target, 4), GuestObjectDword(depth, 4), Caller());
		if (PlausibleGuestPointer(target)) {
			LogDwords("RTSURF", target, 16);
		}
	}
}

uint32_t __stdcall HookCreateVertexShader(uint32_t declaration, uint32_t function, uint32_t out_handle,
										  uint32_t usage) {
	const uint32_t call = ++g_stats.create_vertex_shader_calls;
	if (call <= 16) {
		{
			teb::HostScope host_scope;
			const uint32_t header = PlausibleGuestPointer(function) ? GuestDword(function) : 0;
			rt::log_line(
				"[d3d] CreateVertexShader #%u decl=%08X func=%08X sig=%04X dwords=%u "
				"out=%08X usage=%08X from %08X",
				call, declaration, function, header & 0xFFFFu, header >> 16, out_handle, usage, Caller());
		}
		if (PlausibleGuestPointer(declaration)) {
			LogDwords("VSDECL", declaration, 16);
		}
		if (PlausibleGuestPointer(function)) {
			LogDwords("VSFUNC", function, 64);
		}
	}
	using Fn = uint32_t(__stdcall*)(uint32_t, uint32_t, uint32_t, uint32_t);
	const uint32_t result =
		reinterpret_cast<Fn>(TrampolineFor(kCreateVertexShader))(declaration, function, out_handle, usage);
	if (call <= 16) {
		teb::HostScope host_scope;
		const uint32_t handle = GuestDword(out_handle);
		const uint32_t object = handle & ~1u;
		rt::log_line(
			"[d3d] CreateVertexShader #%u -> hr=%08X handle=%08X obj=%08X dwords=[%08X %08X "
			"%08X %08X %08X %08X %08X %08X]",
			call, result, handle, object, GuestObjectDword(object, 0), GuestObjectDword(object, 4),
			GuestObjectDword(object, 8), GuestObjectDword(object, 0xC), GuestObjectDword(object, 0x10),
			GuestObjectDword(object, 0x14), GuestObjectDword(object, 0x18), GuestObjectDword(object, 0x1C));
		if (PlausibleGuestPointer(object)) {
			LogDwords("VSOBJ", object, 69);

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
	const uint32_t result = reinterpret_cast<Fn>(TrampolineFor(kCreatePixelShader))(function, out_handle);
	if (call <= 16) {
		teb::HostScope host_scope;
		const uint32_t handle = GuestDword(out_handle);
		const uint32_t object = handle & ~3u;
		rt::log_line(
			"[d3d] CreatePixelShader #%u -> hr=%08X handle=%08X obj=%08X dwords=[%08X %08X "
			"%08X %08X %08X %08X]",
			call, result, handle, object, GuestObjectDword(object, 0), GuestObjectDword(object, 4),
			GuestObjectDword(object, 8), GuestObjectDword(object, 0xC), GuestObjectDword(object, 0x10),
			GuestObjectDword(object, 0x14));
		if (PlausibleGuestPointer(object)) {
			LogDwords("PSCODE", object + 0xC, 0x3C);
		}
	}
	return result;
}

struct Viewport {
	uint32_t x;
	uint32_t y;
	uint32_t width;
	uint32_t height;
	float minz;
	float maxz;
};
Viewport g_viewport{0, 0, 0, 0, 0.0f, 1.0f};
bool g_viewport_valid = false;

void __stdcall HookSetViewport(const uint32_t* viewport) {
	using Fn = void(__stdcall*)(const uint32_t*);
	reinterpret_cast<Fn>(TrampolineFor(kSetViewport))(viewport);

	teb::HostScope host_scope;
	const uint32_t device = GuestDword(kDeviceGlobal);
	if (device == 0) {
		return;
	}
	const Viewport next{GuestDword(device + 0xEE0),        GuestDword(device + 0xEE4),
						GuestDword(device + 0xEE8),        GuestDword(device + 0xEEC),
						guest::ref<float>(device + 0xEF0), guest::ref<float>(device + 0xEF4)};
	if (g_viewport_valid && next.x == g_viewport.x && next.y == g_viewport.y &&
		next.width == g_viewport.width && next.height == g_viewport.height && next.minz == g_viewport.minz &&
		next.maxz == g_viewport.maxz) {
		return;
	}
	g_viewport = next;
	g_viewport_valid = true;
	rt::log_line(
		"[d3d] viewport x=%u y=%u w=%u h=%u minz=%g maxz=%g Sx=%g Sy=%g Zs=%g "
		"offX=%g offY=%g from %08X",
		next.x, next.y, next.width, next.height, next.minz, next.maxz, guest::ref<float>(device + 0x95C),
		guest::ref<float>(device + 0x960), guest::ref<float>(device + 0x948),
		guest::ref<float>(device + 0xEF8), guest::ref<float>(device + 0xEFC), Caller());
}

void CaptureVsConstants(uint32_t first, const float* values, uint32_t count) {
	if (first >= kMaxVsConstants) {
		return;
	}
	const uint32_t n = std::min(count, kMaxVsConstants - first);
	bool first_write = false;
	for (uint32_t i = 0; i < n; ++i) {
		std::memcpy(g_vs_const[first + i], values + i * 4, 4 * sizeof(float));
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
					 g_vs_const[first][0], g_vs_const[first][1], g_vs_const[first][2], g_vs_const[first][3],
					 Caller());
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
		CaptureVsConstants(index, values, count);
	}
	using Fn = void(__fastcall*)(uint32_t, const float*, uint32_t);
	reinterpret_cast<Fn>(TrampolineFor(kSetVsConstantN))(index, values, count);
}

bool InstallOne(const Patch& patch) {
	return WriteJump(patch.va, patch.expect, patch.length, patch.handler, patch.name);
}

}

bool install(bool vsync) {
	if (g_installed) {
		return true;
	}
	g_vsync = vsync;

	const Patch patches[] = {
		{kDirect3DCreateDevice, kCreateDevicePrologue, sizeof(kCreateDevicePrologue),
		 reinterpret_cast<void*>(&HookCreateDevice), "Direct3D_CreateDevice", true},
		{kD3DDeviceClear, kClearPrologue, sizeof(kClearPrologue), reinterpret_cast<void*>(&HookClear),
		 "D3DDevice_Clear", false},
		{kD3DDeviceSwap, kStreamPrologue, sizeof(kStreamPrologue), reinterpret_cast<void*>(&HookSwap),
		 "D3DDevice_Swap", false},
		{kD3DDeviceBegin, kStreamPrologue, sizeof(kStreamPrologue), reinterpret_cast<void*>(&HookBegin),
		 "D3DDevice_Begin", false},
		{kD3DDeviceEnd, kStreamPrologue, sizeof(kStreamPrologue), reinterpret_cast<void*>(&HookEnd),
		 "D3DDevice_End", false},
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
		{kDrawVertices, kDrawPrologue, sizeof(kDrawPrologue), reinterpret_cast<void*>(&HookDrawVertices),
		 "DrawVertices", true},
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
	rt::log_line("[d3d] M4 hooks installed: %u/5 (clear+present via Vulkan, vsync=%u)", patched,
				 vsync ? 1u : 0u);
	rt::log_line("[d3d] M7 draw hooks installed: %u/10 (pass-through instrumentation)", instrumented);
	rt::log_line("[d3d] M7 shader-capture hooks installed: %u/5", captured);
	g_installed = patched == 5;
	if (g_installed && g_vblank_thread == nullptr) {
		g_vblank_thread = CreateThread(nullptr, 0, VblankThreadProc, nullptr, 0, nullptr);
		rt::log_line("[d3d] vblank thread id=%lu",
					 g_vblank_thread != nullptr ? GetThreadId(g_vblank_thread) : 0ul);
	}
	return g_installed;
}

Stats& stats() {
	return g_stats;
}

}
