#include "runtime/kernel_hle_internal.h"

namespace hle {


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
    if (c.Esi < guest::kArenaBase ||
        c.Esi + 0x30 + 4 > guest::kArenaBase + guest::kArenaSize) {
      return;  // esi is not the heap player object (transient branch)
    }
    self = c.Esi;
    if (!ReadGuestDword(self + 0x30, &stream)) {
      return;
    }
  } else if (c.Eip >= 0x1882BBu && c.Eip < 0x188D30u) {
    stream = c.Ecx;  // STRM accessors take the stream in ecx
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
  rt::log_line("[diag] sampler proc tid=%lu interval=%lu", GetCurrentThreadId(), interval);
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




void start_sampler(uint32_t interval_ms) {
  if (g_sampler_running.exchange(true)) {
    return;
  }
  if (interval_ms == 0) {
    interval_ms = 5;
  }
  const HANDLE thread = CreateThread(
      nullptr, 0, SamplerProc,
      reinterpret_cast<LPVOID>(static_cast<uintptr_t>(interval_ms)), 0, nullptr);
  if (thread != nullptr) {
    rt::log_line("[diag] EIP sampler tid=%lu", GetThreadId(thread));
    CloseHandle(thread);
  }
  rt::log_line("[diag] EIP sampler started (%u ms)", interval_ms);
}



void stop_sampler() {
  g_sampler_running.store(false);
}



void report_samples() {
  std::lock_guard<std::mutex> lock(g_sample_mutex);
  rt::log_line("[diag] EIP samples=%llu",
               static_cast<unsigned long long>(g_sample_total.load()));
  if (g_movie_sample.hits != 0) {
    const MoviePumpSample& s = g_movie_sample;
    rt::log_line("[diag] movie pump samples=%llu eip=%08X self=%08X stream=%08X hdr=%08X "
                 "sig=%08X avail=%u state48=%u cur=%08X",
                 static_cast<unsigned long long>(s.hits), s.eip, s.self, s.stream, s.hdr,
                 s.sig, s.avail, s.state48, s.cur);
  }
  for (const auto& thread : g_sample_eip) {
    std::vector<std::pair<uint32_t, uint64_t>> top(thread.second.begin(),
                                                  thread.second.end());
    std::sort(top.begin(), top.end(),
              [](const std::pair<uint32_t, uint64_t>& a,
                 const std::pair<uint32_t, uint64_t>& b) {
                return a.second > b.second;
              });
    char text[1200];
    size_t used = std::snprintf(text, sizeof(text), "[diag] tid=%lu eip hotspots:",
                                thread.first);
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
      rt::log_line("[diag]   last sample eip=%08X esp=%08X ebp=%08X eax=%08X ebx=%08X "
                   "ecx=%08X edx=%08X esi=%08X edi=%08X",
                   c.Eip, c.Esp, c.Ebp, c.Eax, c.Ebx, c.Ecx, c.Edx, c.Esi, c.Edi);
    }
  }
}

// Boot-stall diagnostic: guest code runs natively, so GetThreadContext gives the
// exact guest EIP/ESP the thread is executing or blocked in.


// Boot-stall diagnostic: guest code runs natively, so GetThreadContext gives the
// exact guest EIP/ESP the thread is executing or blocked in.
void dump_guest_threads() {
  rt::log_line("[diag] ntdll base=%p image=%08X", GetModuleHandleA("ntdll.dll"),
               reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
  // Every line below is collected while the thread is suspended, and printed
  // only after ResumeThread. Logging inside a suspend window can deadlock: the
  // frozen thread may be the one holding the log mutex inside rt::log_line.
  struct ThreadReport {
    DWORD tid;
    uint32_t routine;
    uint32_t context;
    const char* hle_fn;
    DWORD suspend_error;
    DWORD context_error;
    bool have_context;
    bool have_entry;
    CONTEXT registers;
    GuestEntryPoint entry;
    GuestFrames live;
    GuestFrames entry_frames;
  };
  std::vector<ThreadReport> reports;
  {
    std::lock_guard<std::mutex> lock(g_threads_mutex);
    reports.reserve(g_guest_threads.size());
    for (const auto& thread : g_guest_threads) {
      ThreadReport report{};
      report.tid = GetThreadId(thread.host);
      report.routine = thread.routine;
      report.context = thread.context;
      report.hle_fn = "?";
      // EV-0161: read the lock-free per-thread slot table (no mutex). A slot
      // may hold a slightly stale record if another call raced in; acceptable
      // for a stall dump.
      for (const auto& s : g_hle_thread_slots) {
        if (s.tid.load(std::memory_order_acquire) == report.tid) {
          report.hle_fn = s.fn.load(std::memory_order_relaxed);
          report.entry = GuestEntryPoint{s.esp.load(std::memory_order_relaxed),
                                         s.ebp.load(std::memory_order_relaxed),
                                         s.caller.load(std::memory_order_relaxed)};
          report.have_entry = report.entry.caller != 0;
          break;
        }
      }
      if (SuspendThread(thread.host) == static_cast<DWORD>(-1)) {
        report.suspend_error = GetLastError();
        reports.push_back(report);
        continue;
      }
      report.registers.ContextFlags = CONTEXT_i386 | CONTEXT_CONTROL | CONTEXT_INTEGER;
      report.have_context = GetThreadContext(thread.host, &report.registers) != 0;
      if (!report.have_context) {
        report.context_error = GetLastError();
      } else {
        report.live = WalkGuestStack(report.registers.Esp, report.registers.Ebp, 12);
        if (report.have_entry) {
          report.entry_frames = WalkGuestStack(report.entry.esp, report.entry.ebp, 16);
        }
      }
      ResumeThread(thread.host);
      reports.push_back(report);
    }
  }
  for (const auto& report : reports) {
    if (report.suspend_error != 0) {
      rt::log_line("[diag] thread tid=%lu routine=%08X ctx=%08X suspend failed err=%lu",
                   report.tid, report.routine, report.context, report.suspend_error);
      continue;
    }
    if (!report.have_context) {
      rt::log_line("[diag] thread tid=%lu routine=%08X ctx=%08X context failed err=%lu",
                   report.tid, report.routine, report.context, report.context_error);
      continue;
    }
    const CONTEXT& context = report.registers;
    rt::log_line("[diag] thread tid=%lu routine=%08X ctx=%08X hle=%s eip=%08X esp=%08X "
                 "ebp=%08X eax=%08X ebx=%08X ecx=%08X edx=%08X esi=%08X edi=%08X",
                 report.tid, report.routine, report.context, report.hle_fn, context.Eip,
                 context.Esp, context.Ebp, context.Eax, context.Ebx, context.Ecx,
                 context.Edx, context.Esi, context.Edi);
    LogGuestFrames(report.live);
    if (report.have_entry) {
      rt::log_line("[diag]   last hle entry caller=%08X esp=%08X ebp=%08X",
                   report.entry.caller, report.entry.esp, report.entry.ebp);
      LogGuestFrames(report.entry_frames);
    }
  }
}


// ---------------------------------------------------------------------------
// Export-side stubs (must have C linkage for the generated guest code).
// ---------------------------------------------------------------------------


}  // namespace hle
