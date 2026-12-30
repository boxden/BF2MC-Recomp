// kernel_hle file services - file time, kernel timer worker, NtCreateTimer/NtSetTimerEx (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

int64_t NowFileTime100ns() {
  FILETIME ft;
  GetSystemTimeAsFileTime(&ft);
  return (static_cast<int64_t>(ft.dwHighDateTime) << 32) |
         static_cast<int64_t>(ft.dwLowDateTime);
}

// The guest's kernel tick (0x159169) runs off a one-shot timer that the tick
// handler re-arms every millisecond. A host thread per fire with Sleep(1)
// resolves to the 15.6 ms scheduler quantum, so the guest clock advanced ~11x
// too slowly (the movie player paced itself off it). Keep one worker per timer
// and wake it from a high-resolution waitable timer instead.



DWORD WINAPI TimerThreadProc(LPVOID param) {
  auto* state = static_cast<TimerState*>(param);
  rt::log_line("[knl] timer proc tid=%lu", GetCurrentThreadId());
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
        continue;  // re-armed or cancelled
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
  if (out_handle == 0) {
    return kStatusInvalidParameter;
  }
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
  state->hrtimer = CreateWaitableTimerExW(nullptr, nullptr,
                                          CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                          TIMER_ALL_ACCESS);
  if (state->hrtimer == nullptr) {
    state->hrtimer = CreateWaitableTimerW(nullptr, FALSE, nullptr);
  }
  state->thread = CreateThread(nullptr, 0, TimerThreadProc, state, 0, nullptr);
  if (state->thread != nullptr) {
    rt::log_line("[knl] timer thread tid=%lu", GetThreadId(state->thread));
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

// EV-0023: the guest call site at 0x15A44 pushes eight stack arguments
// (the 0x15A2B wrapper forwards six of its own); arg2 is a pointer to the
// 64-bit LARGE_INTEGER due time (100 ns units, negative = relative).



// EV-0023: the guest call site at 0x15A44 pushes eight stack arguments
// (the 0x15A2B wrapper forwards six of its own); arg2 is a pointer to the
// 64-bit LARGE_INTEGER due time (100 ns units, negative = relative).
uint32_t __stdcall K_NtSetTimerEx(uint32_t timer, uint32_t due_ptr, uint32_t period,
                                  uint32_t apc, uint32_t apc_context, uint32_t resume,
                                  uint32_t timer_type, uint32_t extra) {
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
    return kStatusSuccess;  // NULL due time cancels the timer
  }
  const int64_t due = static_cast<int64_t>(guest::ref<uint64_t>(due_ptr));
  const int64_t due_abs = due < 0 ? NowFileTime100ns() - due : due;
  const uint32_t period_ms =
      period == 0 ? 0 : static_cast<uint32_t>((period + 9999) / 10000);
  {
    std::lock_guard<std::mutex> lock(state->mutex);
    state->due = due_abs;
    state->period_ms = period_ms;
  }
  SetEvent(state->wake);
  return kStatusSuccess;
}

}  // namespace hle
