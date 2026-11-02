#include <intrin.h>
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "platform/audio/audio.h"
#include "platform/gfx/gfx.h"
#include "platform/input/input.h"
#include "runtime/coverage.h"
#include "runtime/guest_memory.h"
#include "runtime/hle/d3d8.h"
#include "runtime/hle/dsound.h"
#include "runtime/hle/xinput.h"
#include "runtime/kernel_hle.h"
#include "runtime/log.h"
#include "runtime/mmio.h"
#include "runtime/port_io.h"
#include "runtime/teb.h"
#include "runtime/ui_dispatch.h"
#include "runtime/vfs.h"
#include "runtime/xbe_loader.h"

extern "C" int __cdecl mainCRTStartup(void);

constexpr uint32_t kGuestBase = 0x00010000u;
constexpr uint32_t kPadEndVa = 0x004B8000u;

struct PreCrtInfo {
	uint32_t base_state;
	uint32_t base_type;
	uint32_t base_protect;
	uint32_t base_region_size;
	uint32_t module_base;
	uint32_t image_size;
	uint32_t entry_va;
	uint32_t old_protect;
	uint32_t protect_error;
	uint8_t protect_ok;
	uint8_t write_ok;
	uint8_t pad[2];
};

PreCrtInfo g_pre_crt{};

extern "C" int __cdecl pre_main(void) {
	const auto* pe = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(kGuestBase));
	const uint32_t lfanew = *reinterpret_cast<const uint32_t*>(pe + 0x3C);
	if (lfanew >= 0x40 && lfanew < 0x400) {
		const auto* nt = pe + lfanew;
		g_pre_crt.module_base = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
		g_pre_crt.image_size = *reinterpret_cast<const uint32_t*>(nt + 0x50);
		g_pre_crt.entry_va = g_pre_crt.module_base + *reinterpret_cast<const uint32_t*>(nt + 0x28);
	}
	MEMORY_BASIC_INFORMATION mi{};
	if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(kGuestBase)), &mi, sizeof(mi)) ==
		sizeof(mi)) {
		g_pre_crt.base_state = mi.State;
		g_pre_crt.base_type = mi.Type;
		g_pre_crt.base_protect = mi.Protect;
		g_pre_crt.base_region_size = static_cast<uint32_t>(mi.RegionSize);
	}
	DWORD old = 0;
	if (VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(kGuestBase)), kPadEndVa - kGuestBase,
					   PAGE_EXECUTE_READWRITE, &old)) {
		g_pre_crt.protect_ok = 1;
		g_pre_crt.old_protect = old;
		auto* probe = reinterpret_cast<volatile uint8_t*>(static_cast<uintptr_t>(0x11000));
		const uint8_t saved = *probe;
		*probe = 0x5A;
		g_pre_crt.write_ok = *probe == 0x5A ? 1 : 0;
		*probe = saved;
	} else {
		g_pre_crt.protect_error = GetLastError();
	}
	return mainCRTStartup();
}

namespace {

constexpr uint32_t kMainXapiStartup = 0x00011080u;

bool g_stop_at_main = false;

struct Options {
	const char* xbe = "game/Default.xbe";
	const char* log = "source_code/06_recomp/logs/boot_m2.log";
	bool run_main = false;
	bool gfx = false;
	bool vsync = true;
	bool no_input = false;
	bool renderdoc = false;
	uint32_t capture_frame = 0;
	DWORD timeout_ms = 15000;
	DWORD sample_ms = 0;
	const char* coverage_csv = nullptr;
	const char* coverage_entries = "assets/coverage/entries.txt";
	const char* coverage_report = nullptr;
	const char* ui_goto[8] = {};
	uint32_t ui_goto_count = 0;
	bool ui_probe = false;
};

LONG CALLBACK VehHandler(EXCEPTION_POINTERS* info) {
	auto* record = info->ExceptionRecord;
	auto* context = info->ContextRecord;
	const uint32_t code = static_cast<uint32_t>(record->ExceptionCode);
	const uint32_t address = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(record->ExceptionAddress));

	if (code == 0x40010006u || code == 0x4001000Au || code == 0x406D1388u) {
		return EXCEPTION_CONTINUE_SEARCH;
	}

	if (code == EXCEPTION_BREAKPOINT && address == kMainXapiStartup && g_stop_at_main) {
		teb::HostScope host;
		rt::log_line("[boot] MAIN_REACHED mainXapiStartup @ %08X (thread %lu)", address,
					 GetCurrentThreadId());
		rt::log_line("[boot] eip=%08X esp=%08X ebp=%08X", context->Eip, context->Esp, context->Ebp);
		cov::dump();
		hle::print_summary();
		rt::log_line("[boot] RESULT stop-at-main: OK");
		rt::log_shutdown();
		TerminateProcess(GetCurrentProcess(), 0);
		return EXCEPTION_CONTINUE_SEARCH;
	}

	teb::HostScope host;
	if (cov::active() && cov::handle(info) == EXCEPTION_CONTINUE_EXECUTION) {
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	if (code == STATUS_PRIVILEGED_INSTRUCTION && portio::handle_privileged(context)) {
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	if (code == EXCEPTION_ACCESS_VIOLATION && record->NumberParameters >= 2) {
		const uint32_t fault_va = static_cast<uint32_t>(record->ExceptionInformation[1]);
		if (mmio::in_range(fault_va)) {
			if (mmio::handle_fault(context, fault_va, record->ExceptionInformation[0] == 1)) {
				return EXCEPTION_CONTINUE_EXECUTION;
			}
		}
		rt::log_line("[fault] ACCESS_VIOLATION %s at %08X (eip=%08X esp=%08X ebp=%08X tid=%lu)",
					 record->ExceptionInformation[0] == 0       ? "read"
						 : record->ExceptionInformation[0] == 1 ? "write"
																: "execute",
					 fault_va, context->Eip, context->Esp, context->Ebp, GetCurrentThreadId());
	} else {
		rt::log_line("[fault] exception 0x%08X at %08X (eip=%08X esp=%08X ebp=%08X tid=%lu)", code, address,
					 context->Eip, context->Esp, context->Ebp, GetCurrentThreadId());
	}
	rt::log_line(
		"[fault]   eax=%08X ebx=%08X ecx=%08X edx=%08X esi=%08X edi=%08X "
		"ds=%04X fl=%08X",
		context->Eax, context->Ebx, context->Ecx, context->Edx, context->Esi, context->Edi, context->SegDs,
		context->EFlags);
	cov::dump();
	hle::print_summary();
	rt::log_line("[boot] RESULT fault: process stopped");
	rt::log_shutdown();
	TerminateProcess(GetCurrentProcess(), 2);
	return EXCEPTION_CONTINUE_SEARCH;
}

void LogGraphicsStats() {
	const d3d8::Stats& d3d = d3d8::stats();
	rt::log_line("[d3d] stats create_device=%u clear=%u swap=%u begin=%u end=%u vblank=%u",
				 d3d.create_device_calls, d3d.clear_calls, d3d.swap_calls, d3d.begin_calls, d3d.end_calls,
				 d3d.vblank_callbacks);
	rt::log_line(
		"[d3d] draw stats set_state=%u set_texture=%u set_stream=%u set_indices=%u "
		"vs=%u ps=%u draw=%u indexed=%u scissors=%u unique_tex=%u unique_vs=%u "
		"unique_ps=%u create_vs=%u create_ps=%u",
		d3d.set_state_calls, d3d.set_texture_calls, d3d.set_stream_calls, d3d.set_indices_calls,
		d3d.set_vertex_shader_calls, d3d.set_pixel_shader_calls, d3d.draw_calls, d3d.indexed_draw_calls,
		d3d.scissors_calls, d3d.unique_textures, d3d.unique_vertex_shaders, d3d.unique_pixel_shaders,
		d3d.create_vertex_shader_calls, d3d.create_pixel_shader_calls);
	rt::log_line("[gfx] stats frames=%llu clears=%llu adapter=\"%s\"",
				 static_cast<unsigned long long>(gfx::frame_count()),
				 static_cast<unsigned long long>(gfx::clear_count()), gfx::adapter_name());
}

void LogAudioStats() {
	const dsound::Stats& ds = dsound::stats();
	rt::log_line(
		"[dsnd] stats create=%u create_buffer=%u sound_buffer=%u buffers=%u "
		"adpcm=%u pcm=%u uploads=%u bytes=%llu plays=%u stops=%u pauses=%u "
		"position=%u status=%u mixbins=%u active=%u",
		ds.create_calls, ds.create_buffer_calls, ds.sound_buffer_calls, ds.buffers_created, ds.adpcm_buffers,
		ds.pcm_buffers, ds.upload_calls, static_cast<unsigned long long>(ds.upload_bytes), ds.play_calls,
		ds.stop_calls, ds.pause_calls, ds.position_calls, ds.status_calls, ds.mixbin_calls,
		ds.active_buffers);
	rt::log_line("[audio] stats ready=%u rate=%u ch=%u frames=%llu underruns=%u rms=%.6f",
				 audio::ready() ? 1u : 0u, audio::rate(), audio::channels(),
				 static_cast<unsigned long long>(audio::frames_rendered()), audio::underruns(),
				 audio::rms_last());
}

void LogInputStats() {
	const input::Stats& in = input::stats();
	rt::log_line(
		"[input] stats polls=%u host_states=%u button_changes=%u "
		"host_pad=%u keyboard=%u mouse=%u moves=%u clicks=%u wheel=%u",
		in.polls, in.host_states, in.button_changes, in.host_pad_seen ? 1u : 0u, in.keyboard_seen ? 1u : 0u,
		in.mouse_seen ? 1u : 0u, in.mouse_moves, in.mouse_clicks, in.wheel_steps);
	const xinput::Stats& xin = xinput::stats();
	rt::log_line(
		"[pad] stats devices=%u changes=%u open=%u close=%u caps=%u state=%u "
		"set=%u invalid=%u disconnected=%u",
		xin.get_devices_calls, xin.device_changes_calls, xin.open_calls, xin.close_calls,
		xin.capabilities_calls, xin.get_state_calls, xin.set_state_calls, xin.invalid_handles,
		xin.disconnected_reads);
	const ui::Stats& ui_stats = ui::stats();
	if (ui_stats.ticks != 0) {
		rt::log_line("[ui] stats ticks=%u applied=%u node_changes=%u held=%u", ui_stats.ticks,
					 ui_stats.applied, ui_stats.node_changes, ui_stats.held);
	}
}

Options ParseOptions(int argc, char** argv) {
	Options options;
	for (int i = 1; i < argc; ++i) {
		if (std::strcmp(argv[i], "--xbe") == 0 && i + 1 < argc) {
			options.xbe = argv[++i];
		} else if (std::strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
			options.log = argv[++i];
		} else if (std::strcmp(argv[i], "--run-main") == 0) {
			options.run_main = true;
		} else if (std::strcmp(argv[i], "--gfx") == 0) {
			options.gfx = true;
		} else if (std::strcmp(argv[i], "--no-vsync") == 0) {
			options.vsync = false;
		} else if (std::strcmp(argv[i], "--no-input") == 0) {
			options.no_input = true;
		} else if (std::strcmp(argv[i], "--renderdoc") == 0) {
			options.renderdoc = true;
		} else if (std::strcmp(argv[i], "--capture-frame") == 0 && i + 1 < argc) {
			options.capture_frame = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
			options.renderdoc = true;
		} else if (std::strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
			options.timeout_ms = static_cast<DWORD>(std::strtoul(argv[++i], nullptr, 10));
		} else if (std::strcmp(argv[i], "--sample-ms") == 0 && i + 1 < argc) {
			options.sample_ms = static_cast<DWORD>(std::strtoul(argv[++i], nullptr, 10));
			if (options.sample_ms == 0) {
				options.sample_ms = 5;
			}
		} else if (std::strcmp(argv[i], "--ui-goto") == 0 && i + 1 < argc) {
			if (options.ui_goto_count < 8) {
				options.ui_goto[options.ui_goto_count++] = argv[++i];
			}
		} else if (std::strcmp(argv[i], "--ui-probe") == 0) {
			options.ui_probe = true;
		} else if (std::strcmp(argv[i], "--coverage") == 0 && i + 1 < argc) {
			options.coverage_csv = argv[++i];
		} else if (std::strcmp(argv[i], "--coverage-entries") == 0 && i + 1 < argc) {
			options.coverage_entries = argv[++i];
		} else if (std::strcmp(argv[i], "--coverage-report") == 0 && i + 1 < argc) {
			options.coverage_report = argv[++i];
		} else if (std::strcmp(argv[i], "--help") == 0) {
			std::printf(
				"usage: bf2mc_recomp [--xbe <path>] [--log <path>] [--run-main]\n"
				"                     [--gfx] [--no-vsync]\n"
				"                     [--timeout-ms <n>] [--sample-ms <n>]\n"
				"                     [--coverage <csv>] [--coverage-entries <file>]\n"
				"                     [--coverage-report <file>]\n"
				"  default: load game/Default.xbe, boot until mainXapiStartup and stop\n"
				"  --run-main: continue past mainXapiStartup (unimplemented imports stop boot)\n"
				"  --gfx: Vulkan window + D3D8 Clear/Swap/Begin/End hooks (M4)\n"
				"  --no-vsync: present without waiting for the display\n"
				"  --no-input: ignore window messages and keyboard/mouse state (clean control runs)\n"
				"  --timeout-ms: stop after n ms of guest runtime; 0 runs until the window is closed\n"
				"  --sample-ms: sample guest thread EIPs every n ms for stall diagnostics\n"
				"  --coverage: trap every function entry listed in --coverage-entries and write the\n"
				"      executed functions with hit counts and first callers to <csv> at exit\n"
				"  --coverage-entries: entry list, one guest VA in hex per line (default\n"
				"      assets/coverage/entries.txt, generated by tools/scripts/coverage_entries.py)\n"
				"  --coverage-report: subset of entries whose first hit logs caller and registers\n");
			ExitProcess(0);
		} else {
			std::printf("unknown argument: %s (try --help)\n", argv[i]);
			ExitProcess(1);
		}
	}
	return options;
}

}

int main(int argc, char** argv) {
	if (argc > 1 && std::strcmp(argv[1], "--probe") == 0) {
		rt::log_init("");
		rt::log_line("[probe] teb=%08X stack=%08X exe=%p", __readfsdword(0x18), __readfsdword(0x04),
					 GetModuleHandleW(nullptr));
		rt::log_line("[probe] pre-crt: module=%08X image=%X entry=%08X", g_pre_crt.module_base,
					 g_pre_crt.image_size, g_pre_crt.entry_va);
		rt::log_line(
			"[probe] pre-crt: 0x10000 state=%lX type=%lX protect=%lX size=%X "
			"protect_ok=%u old=%lX err=%lu write_ok=%u",
			g_pre_crt.base_state, g_pre_crt.base_type, g_pre_crt.base_protect, g_pre_crt.base_region_size,
			g_pre_crt.protect_ok, g_pre_crt.old_protect, g_pre_crt.protect_error, g_pre_crt.write_ok);
		guest::dump_regions(0, 0x500000);
		rt::log_shutdown();
		return 0;
	}
	const Options options = ParseOptions(argc, argv);
	rt::log_init(options.log);
	rt::log_line("[boot] bf2mc_recomp M6 runtime");
	rt::log_line("[boot] xbe=%s log=%s run_main=%u gfx=%u vsync=%u timeout=%lu ms", options.xbe, options.log,
				 options.run_main ? 1u : 0u, options.gfx ? 1u : 0u, options.vsync ? 1u : 0u,
				 options.timeout_ms);
	input::set_host_input_enabled(!options.no_input);

	if (options.ui_goto_count != 0 || options.ui_probe) {
		ui::set_enabled(true);
		for (uint32_t i = 0; i < options.ui_goto_count; ++i) {
			ui::request_goto(options.ui_goto[i]);
		}
	}

	{
		const std::string xbe_path = options.xbe;
		const size_t slash = xbe_path.find_last_of("\\/");
		std::string game_root = slash == std::string::npos ? std::string(".") : xbe_path.substr(0, slash);
		if (game_root.empty()) {
			game_root = ".";
		}
		vfs::set_game_root(game_root);
		vfs::set_save_root("assets/udata");
		rt::log_line("[vfs] game root \"%s\", save root \"assets/udata\"", vfs::game_root().c_str());
	}

	xbe::Image image;
	std::string error;
	if (!xbe::read(options.xbe, image, error)) {
		rt::log_line("[boot] XBE read failed: %s", error.c_str());
		rt::log_shutdown();
		return 1;
	}
	rt::log_line("[xbe] build=%s base=%08X image=%X entry=%08X sections=%zu", image.build_type.c_str(),
				 image.base, image.size_image, image.entry, image.sections.size());
	rt::log_line(
		"[xbe] tls_dir=%08X start=%08X end=%08X index=%08X callbacks=%08X "
		"zerofill=%X slot=%X",
		image.tls_va, image.tls.start_raw, image.tls.end_raw, image.tls.address_of_index,
		image.tls.address_of_callbacks, image.tls.size_of_zero_fill, xbe::tls_slot_size(image));

	if (!guest::map_arena()) {
		rt::log_line("[boot] guest arena mapping failed");
		rt::log_shutdown();
		return 1;
	}
	if (!xbe::map(image, error)) {
		rt::log_line("[boot] image copy failed: %s", error.c_str());
		rt::log_shutdown();
		return 1;
	}
	if (!hle::init()) {
		rt::log_line("[boot] kernel HLE init failed");
		rt::log_shutdown();
		return 1;
	}
	{
		const std::string& xbe_path = options.xbe;
		const size_t slash = xbe_path.find_last_of("\\/");
		const std::string name = slash == std::string::npos ? xbe_path : xbe_path.substr(slash + 1);
		const std::string guest_name = "\\Device\\CdRom0\\" + name;
		hle::set_image_file_name(guest_name);
		rt::log_line("[hle] XeImageFileName \"%s\"", guest_name.c_str());
	}
	if (!xbe::bind_thunks(image, error)) {
		rt::log_line("[boot] thunk binding failed: %s", error.c_str());
		rt::log_shutdown();
		return 1;
	}
	rt::log_line("[hle] kernel data exports: %u data, %u functions", hle::stats().data_exports,
				 hle::stats().thunks_bound);

	const ULONG veh =
		static_cast<ULONG>(reinterpret_cast<uintptr_t>(AddVectoredExceptionHandler(1, VehHandler)));
	if (veh == 0) {
		rt::log_line("[boot] cannot install vectored exception handler");
		rt::log_shutdown();
		return 1;
	}

	if (options.gfx) {
		gfx::enable_renderdoc(options.renderdoc);
		gfx::capture_frame(options.capture_frame);
	}
	if (options.gfx && !d3d8::install(options.vsync)) {
		rt::log_line("[d3d] M4 hook installation incomplete; some calls stay native");
	}
	if (!dsound::install()) {
		rt::log_line("[dsnd] M5 hook installation incomplete; some calls stay native");
	}
	input::init();
	if (!xinput::install()) {
		rt::log_line("[pad] M6 hook installation incomplete; the pad may stay absent");
	}

	if (!options.run_main) {
		g_stop_at_main = true;
		guest::ref<uint8_t>(kMainXapiStartup) = 0xCC;
		rt::log_line("[boot] breakpoint installed at mainXapiStartup %08X", kMainXapiStartup);
	}

	if (options.coverage_csv != nullptr) {
		cov::Options cov_options;
		cov_options.entries = options.coverage_entries;
		cov_options.out_csv = options.coverage_csv;
		cov_options.report = options.coverage_report;
		if (!cov::enable(cov_options)) {
			rt::log_line("[cov] coverage instrumentation not enabled");
		}
	}

	teb::Context* ctx = teb::create(xbe::tls_slot_size(image));
	if (ctx == nullptr) {
		rt::log_line("[boot] TEB creation failed");
		rt::log_shutdown();
		return 1;
	}
	rt::log_line("[teb] tls_base=%08X tls_top=%08X obj20=%08X teb28=%08X", ctx->tls_base, ctx->tls_top,
				 ctx->obj20, ctx->teb28);

	teb::install(ctx);
	rt::log_line("[boot] calling entry %08X", image.entry);
	using GuestEntry = void(__stdcall*)();
	auto entry = reinterpret_cast<GuestEntry>(guest::ptr<uint8_t>(image.entry));
	entry();
	teb::restore(ctx);
	rt::log_line("[boot] entry returned");

	if (options.sample_ms != 0) {
		hle::start_sampler(options.sample_ms);
	}

	const DWORD start = GetTickCount();
	while (hle::live_threads() != 0) {
		const bool window_closed = gfx::close_requested();
		const bool timed_out = options.timeout_ms != 0 && GetTickCount() - start >= options.timeout_ms;
		if (window_closed || timed_out) {
			rt::log_line("[boot] RESULT %s: %u guest thread(s) still running",
						 window_closed ? "window closed" : "timeout", hle::live_threads());
			cov::dump();
			hle::stop_sampler();
			hle::report_samples();
			hle::dump_guest_threads();
			hle::print_summary();
			LogGraphicsStats();
			LogAudioStats();
			LogInputStats();
			audio::shutdown();
			input::shutdown();
			rt::log_shutdown();
			TerminateProcess(GetCurrentProcess(), window_closed ? 0 : 5);
		}
		Sleep(10);
	}

	if (!options.run_main) {
		rt::log_line("[boot] RESULT timeout: mainXapiStartup was not reached");
		cov::dump();
		hle::print_summary();
		rt::log_shutdown();
		return 3;
	}
	rt::log_line("[boot] RESULT run-main: all guest threads exited");
	cov::dump();
	hle::print_summary();
	LogGraphicsStats();
	LogAudioStats();
	LogInputStats();
	audio::shutdown();
	input::shutdown();
	rt::log_shutdown();
	return 0;
}
