#include "runtime/kernel_hle_internal.h"

namespace hle {


bool init() {
  g_fake_data_va = guest::alloc(kFakeDataSize, 16);
  g_image_name_string_va = guest::alloc(0x104, 16);
  g_nothing_stub = guest::alloc(16, 16);
  if (g_fake_data_va == 0 || g_image_name_string_va == 0 || g_nothing_stub == 0) {
    return false;
  }
  auto* data = FakeData();
  std::memset(data, 0, kFakeDataSize);
  data->hardware_info = 0;  // retail
  data->krnl_version[0] = 1;
  data->krnl_version[1] = 0;
  data->krnl_version[2] = 0x1600;  // outside the kernel-patch build list in 0x11985
  data->krnl_version[3] = 0;
  // EV-0022: retail HDD layout has three game-cache partitions (X/Y/Z =
  // Partition3/4/5). XapiInitProcess (0x12900) uses this value as the number of
  // cache slots in the partition table at config-area offset 0x800; zero would
  // make 0x12900 compute a 0xFFFFFFFF-entry memmove.
  data->hal_disk_cache_partitions = 3;

  // `xor eax,eax; ret 8` handler for the notification object at fs:[0x20]+0x250.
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

  g_unknown_stub_va = MakeUnknownStub(0xFFFFFFFFu);  // reserved; not bound
  (void)g_unknown_stub_va;

  // EV-0043: launch data page. On Xbox the dashboard launches the title with a
  // settings block: XAPI reads it at 0x12047 (page type at +0, 0xC00-byte block
  // at +0x400, then MmFreeContiguousMemory on the page). The game's settings
  // loader (0x18D00) accepts the block only when its first dword is 'CMFB'
  // (0x42464D43, compare at 0x18DE3) and then parses the text command line
  // built by 0x174C0 from the format at 0x3C8A00. Only that path marks the
  // profile configured ([0x437D88]+0x24 = 1, 0x188B7) and opens startup.sux
  // (0x1C17C). A type-0 page is the only one 0x18D00 continues parsing
  // (0x18DDF); 0x12047 additionally requires launch+4 to equal the title id,
  // i.e. [[0x10118]+8] in the certificate (0x12067), so take it from there.
  // skuId "14858" and language "us" are the index-8 entries of the tables at
  // 0x423F4C/0x423F28 (bfmc.ini: DISC 2 = NA, LANG 8).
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
  // EV: FUN_0001CC50 parses "-skipTo <level>" + "-mission <mission>" from this
  // command line into settings+0xEC/+0x108, skipping the frontend entirely.
  const char* mission_args = mission::launch_args();
  std::snprintf(block + 4, kLaunchDataSize - 0x404,
                "-skuId %s -language %s -activeGamepad %d -spPath D:\\default.xbe "
                "-mpPath D:\\bf2mc_mp\\default.xbe%s%s",
                "14858", "us", -1, mission_args != nullptr ? " " : "",
                mission_args != nullptr ? mission_args : "");
  data->launch_data_page = launch;
  rt::log_line("[hle] launch data page %08X type=0 title=%08X block \"%s\"", launch,
               title_id, block + 4);

  // EV-0066: KeTickCount (kernel ordinal 0x9C) is a millisecond counter the
  // kernel maintains in kernel data (link-time address 0x8000009C, reached by
  // the XBE through the bound thunk slot at 0x3C80E8). The sound engine's mixer
  // thread (0x15ADD4) paces itself with it: each pass adds 10 ms to its target
  // deadline and sleeps (target - KeTickCount). A frozen counter turns that
  // into sleeps of 10, 20, 30 ... ms, dropping the mixer from 100 Hz to ~3 Hz,
  // which starves every CRealStream voice and, through the shared .mad demux
  // window, the attract video pump. Refresh it at the kernel's 1 kHz rate.
  struct KernelTickThread {
    static DWORD WINAPI Proc(void*) {
      const ULONGLONG base = GetTickCount64();
      rt::log_line("[hle] kernel tick proc tid=%lu", GetCurrentThreadId());
      HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr,
                                            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                            TIMER_ALL_ACCESS);
      LARGE_INTEGER due{};
      due.QuadPart = -10000;  // 1 ms in 100 ns units
      for (;;) {
        if (timer != nullptr) {
          SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);
          HANDLE handles[2] = {g_kernel_tick_stop, timer};
          const DWORD wait = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
          // WAIT_FAILED means shutdown already closed the stop event; leaving
          // the loop beats spinning on a dead handle.
          if (wait == WAIT_OBJECT_0 || wait == WAIT_FAILED) {
            break;
          }
        } else {
          const DWORD wait = WaitForSingleObject(g_kernel_tick_stop, 1);
          if (wait == WAIT_OBJECT_0 || wait == WAIT_FAILED) {
            break;
          }
        }
        const uint32_t value = static_cast<uint32_t>(GetTickCount64() - base);
        guest::ref<uint32_t>(g_fake_data_va +
                             offsetof(FakeKernelData, ke_tick_count)) = value;
      }
      if (timer != nullptr) {
        CloseHandle(timer);
      }
      return 0;
    }
  };
  g_kernel_tick_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  g_kernel_tick_thread =
      g_kernel_tick_stop != nullptr
          ? CreateThread(nullptr, 0x10000, KernelTickThread::Proc, nullptr, 0, nullptr)
          : nullptr;
  rt::log_line("[hle] kernel tick thread %p tid=%lu", g_kernel_tick_thread,
               g_kernel_tick_thread != nullptr ? GetThreadId(g_kernel_tick_thread) : 0u);

  // The guest kernel tick is a 1 ms one-shot timer re-armed by its handler. The
  // default host scheduler quantum is ~15.6 ms, which stretched every guest
  // millisecond timer (and the movie playback clock) by an order of magnitude.
  // The request is global-ish state, so shutdown() lowers it again on every
  // exit path instead of leaving the host with a 1 ms system timer.
  if (HMODULE ntdll = GetModuleHandleA("ntdll.dll")) {
    using NtQueryTimerResolutionFn = LONG(NTAPI*)(PULONG, PULONG, PULONG);
    auto query = reinterpret_cast<NtQueryTimerResolutionFn>(
        GetProcAddress(ntdll, "NtQueryTimerResolution"));
    ULONG minimum = 0;
    ULONG maximum = 0;
    ULONG before = 0;
    if (query != nullptr && query(&minimum, &maximum, &before) >= 0) {
      rt::log_line("[hle] host timer resolution before: %lu00ns", before);
    }
    g_set_timer_resolution = reinterpret_cast<NtSetTimerResolutionFn>(
        GetProcAddress(ntdll, "NtSetTimerResolution"));
    ULONG current = 0;
    if (g_set_timer_resolution != nullptr &&
        g_set_timer_resolution(10000, TRUE, &current) >= 0) {
      g_timer_resolution_raised.store(true);
      rt::log_line("[hle] host timer resolution raised to %lu00ns", current);
    }
  }

  rt::log_line("[hle] fake kernel data at %08X, notifications object %08X",
               g_fake_data_va, g_notifications_obj);
  InstallGuestTscFrequency();
  InstallGuestShadowRamAliases();
  InstallMovieProbe();
  InstallMovieSkip();
  DisableHelpHints();
  return true;
}

// Stops the 1 ms kernel-tick thread and releases the host timer-resolution
// request. Every exit path of the runtime calls this before TerminateProcess,
// because an abrupt kill skips C++ teardown and leaves both behind.


// Stops the 1 ms kernel-tick thread and releases the host timer-resolution
// request. Every exit path of the runtime calls this before TerminateProcess,
// because an abrupt kill skips C++ teardown and leaves both behind.
void shutdown() {
  static std::once_flag once;
  std::call_once(once, [] {
    if (g_kernel_tick_stop != nullptr) {
      SetEvent(g_kernel_tick_stop);
    }
    bool stopped = true;
    if (g_kernel_tick_thread != nullptr) {
      stopped = WaitForSingleObject(g_kernel_tick_thread, 1000) == WAIT_OBJECT_0;
      if (stopped) {
        CloseHandle(g_kernel_tick_thread);
        g_kernel_tick_thread = nullptr;
      } else {
        // Closing the stop event under a live thread would hand it an invalid
        // handle; the process is about to exit, so leave both to the OS.
        rt::log_line("[hle] kernel tick thread did not stop within 1 s");
      }
    }
    if (g_kernel_tick_stop != nullptr && stopped) {
      CloseHandle(g_kernel_tick_stop);
      g_kernel_tick_stop = nullptr;
    }
    // EV-0225: the APU pump polls guest mailboxes every millisecond; join it so
    // the host stops waking the machine (and touching guest memory) before the
    // process is terminated.
    bool apu_stopped = true;
    if (g_apu_stop != nullptr) {
      SetEvent(g_apu_stop);
      if (g_apu_thread != nullptr) {
        apu_stopped = WaitForSingleObject(g_apu_thread, 1000) == WAIT_OBJECT_0;
        if (apu_stopped) {
          CloseHandle(g_apu_thread);
          g_apu_thread = nullptr;
        } else {
          rt::log_line("[apu] pump thread did not stop within 1 s");
        }
      }
      if (apu_stopped) {
        CloseHandle(g_apu_stop);
        g_apu_stop = nullptr;
      }
    }
    if (g_timer_resolution_raised.exchange(false) && g_set_timer_resolution != nullptr) {
      ULONG current = 0;
      g_set_timer_resolution(10000, FALSE, &current);
      rt::log_line("[hle] host timer resolution released, now %lu00ns", current);
    }
  });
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
    rt::log_line("[hle] fn   0x%02X %-28s -> UNIMPLEMENTED stub %08X", ordinal,
                 NameOf(ordinal), stub);
  } else {
    // Guest trampoline records the guest return address, then tail-jumps to the
    // host handler with the original stdcall frame untouched:
    //   mov [g_guest_esp],esp; mov [g_guest_ebp],ebp;
    //   mov eax,[esp]; mov [g_guest_caller],eax; mov eax,handler; jmp eax
    const uint32_t stub = guest::alloc(0x40, 16);
    if (stub == 0) {
      rt::log_line("[hle] out of guest memory for thunk trampoline");
      return;
    }
    uint8_t* code = guest::ptr<uint8_t>(stub);
    const auto caller_va = static_cast<uint32_t>(
        reinterpret_cast<uintptr_t>(&g_guest_caller));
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
    rt::log_line("[hle] fn   0x%02X %-28s -> host %p (tramp %08X)", ordinal,
                 NameOf(ordinal), fn, stub);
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
  rt::log_line("[hle] thunks bound=%u data exports=%u calls=%u unknown=%u",
               g_stats.thunks_bound, g_stats.data_exports, g_stats.calls,
               g_stats.unknown_calls);
  rt::log_line("[hle] TSC frequency override calls=%u",
               g_tsc_frequency_calls.load(std::memory_order_relaxed));
  rt::log_line("[hle] guest waits: single=%llums multi=%llums delay=%llums",
               static_cast<unsigned long long>(g_wait_single_ns.load() / 1000000ull),
               static_cast<unsigned long long>(g_wait_multi_ns.load() / 1000000ull),
               static_cast<unsigned long long>(g_delay_ns.load() / 1000000ull));
  // EV-0142: 0x107490 caches XQueryPerformanceFrequency at 0x44F1A8; a match
  // proves the engine clock consumes the host rate rather than the console one.
  const uint64_t engine_hz = static_cast<uint64_t>(guest::ref<uint32_t>(0x0044F1A8u)) |
                             (static_cast<uint64_t>(guest::ref<uint32_t>(0x0044F1ACu)) << 32);
  if (engine_hz != 0) {
    rt::log_line("[hle] engine clock %llu Hz override %llu Hz (%s)",
                 static_cast<unsigned long long>(engine_hz),
                 static_cast<unsigned long long>(g_guest_tsc_frequency),
                 engine_hz == g_guest_tsc_frequency ? "match" : "MISMATCH");
  }
  guest::vq_report();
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



}  // namespace hle


// ---------------------------------------------------------------------------
// Export-side stubs (must have C linkage for the generated guest code).
// ---------------------------------------------------------------------------

extern "C" void __stdcall HleUnknownReport(uint32_t ordinal) {
  teb::HostScope host_scope;
  ++hle::stats().unknown_calls;
  const uint32_t* frame =
      reinterpret_cast<const uint32_t*>(_AddressOfReturnAddress());
  const uint32_t guest_return = frame[2];
  const uint32_t* args = frame + 3;
  rt::log_line("[knl] UNIMPLEMENTED ordinal 0x%02X (%s) caller=%08X "
               "args=%08X %08X %08X %08X %08X %08X %08X %08X",
               ordinal, hle::name(ordinal), guest_return, args[0], args[1], args[2],
               args[3], args[4], args[5], args[6], args[7]);
}



extern "C" void __stdcall HleFatalExit(uint32_t code) {
  teb::HostScope host_scope;
  rt::log_line("[knl] stopping on unimplemented import (status 0x%08X)", code);
  hle::print_summary();
  hle::shutdown();
  rt::log_shutdown();
  TerminateProcess(GetCurrentProcess(), code);
}

