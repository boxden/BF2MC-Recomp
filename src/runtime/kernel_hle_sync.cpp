#include "runtime/kernel_hle_internal.h"

namespace hle {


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

// ---------------------------------------------------------------------------
// Statistics and call logging.
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// HLE: sync/objects
// ---------------------------------------------------------------------------

uint32_t __stdcall K_NtCreateEvent(uint32_t out_handle, uint32_t attributes,
                                   uint32_t event_type, uint32_t initial_state) {
  teb::HostScope host_scope;
  LogCall("NtCreateEvent", out_handle, attributes, event_type, initial_state);
  if (out_handle == 0) {
    return kStatusInvalidParameter;
  }
  // EV-0028: EVENT_TYPE 0 = NotificationEvent (manual reset), 1 =
  // SynchronizationEvent (auto reset). Proven by the xapi wrapper at 0x15724
  // (cmp [ebp+0xc],0 / sete cl), which turns Win32 bManualReset into the
  // opposite boolean before calling this service.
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



// NT timeouts are signed 100 ns units: negative = relative, positive = absolute
// (since 1601, the same epoch as GetSystemTimeAsFileTime). The old code turned
// every positive value into a fixed 1 s wait.
DWORD TimeoutToMilliseconds(uint32_t timeout_ptr) {
  if (timeout_ptr == 0) {
    return INFINITE;
  }
  const int64_t value = guest::ref<int64_t>(timeout_ptr);
  if (value == 0) {
    return 0;
  }
  int64_t ticks = value;
  if (value > 0) {
    ticks = value - NowFileTime100ns();
    if (ticks <= 0) {
      return 0;
    }
  } else {
    ticks = -value;
  }
  const int64_t ms = ticks / 10000;
  if (ms <= 0) {
    return 1;
  }
  // Keep huge absolute deadlines (year 3000 and beyond) from truncating into a
  // short wait; anything past 49 days is "forever" for this guest.
  if (ms >= static_cast<int64_t>(INFINITE) - 1) {
    return INFINITE - 1;
  }
  return static_cast<DWORD>(ms);
}



uint32_t __stdcall K_NtWaitForSingleObject(uint32_t handle, uint32_t alertable,
                                           uint32_t timeout_ptr) {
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
  const uint64_t w0 = NowNs();
  const DWORD result = WaitForSingleObject(object, timeout);
  const uint64_t w1 = NowNs();
  g_wait_single_ns.fetch_add(w1 - w0, std::memory_order_relaxed);
  const ULONGLONG elapsed = (w1 - w0) / 1000000ull;
  if (elapsed >= 100) {
    rt::log_line("[wait] tid=%lu handle=%08X timeout=%lu object=%p result=%lu ms=%llu caller=%08X",
                 GetCurrentThreadId(), handle, timeout, object, result,
                 static_cast<unsigned long long>(elapsed), caller);
  }
  // EV-0139: WAIT_ABANDONED (an owner thread died holding the mutant) used to
  // collapse into STATUS_TIMEOUT and the guest retried forever; NT reports
  // STATUS_ABANDONED for it and STATUS_UNSUCCESSFUL for WAIT_FAILED.
  switch (result) {
    case WAIT_OBJECT_0: return kStatusSuccess;
    case WAIT_ABANDONED: return kStatusAbandoned;
    case WAIT_TIMEOUT: return kStatusTimeout;
    default: return kStatusUnsuccessful;
  }
}

// EV-0024: the only call site (0x158CB..0x158D4) pushes the timeout pointer
// returned by 0x156D1 (relative LARGE_INTEGER), then the caller's alertable
// flag, then the constant WaitMode 1, then the handle. NT order is therefore
// (Handle, WaitMode, Alertable, Timeout); the flag at [ebp+0x10] is re-tested
// after STATUS_ALERTED (0x101) to retry the wait.


// EV-0024: the only call site (0x158CB..0x158D4) pushes the timeout pointer
// returned by 0x156D1 (relative LARGE_INTEGER), then the caller's alertable
// flag, then the constant WaitMode 1, then the handle. NT order is therefore
// (Handle, WaitMode, Alertable, Timeout); the flag at [ebp+0x10] is re-tested
// after STATUS_ALERTED (0x101) to retry the wait.
uint32_t __stdcall K_NtWaitForSingleObjectEx(uint32_t handle, uint32_t wait_mode,
                                             uint32_t alertable, uint32_t timeout_ptr) {
  teb::HostScope host_scope;
  LogCall("NtWaitForSingleObjectEx", handle, wait_mode, alertable, timeout_ptr);
  (void)wait_mode;
  return K_NtWaitForSingleObject(handle, alertable, timeout_ptr);
}



uint32_t __stdcall K_NtWaitForMultipleObjectsEx(uint32_t count, uint32_t handles_ptr,
                                                uint32_t wait_type, uint32_t alertable,
                                                uint32_t timeout_ptr, uint32_t wait_mode) {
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
  // EV-0046: NtWaitForMultipleObjectsEx WaitType is 0 = WaitAll, 1 = WaitAny
  // (NT semantics; XAPI 0x158FB converts Win32 bWaitAll into `sete`). The
  // game's render thread waits WaitAny on {quit, frame-event}; treating 1 as
  // WaitAll blocked it forever after the first present.
  const DWORD wait_all = wait_type == 0 ? TRUE : FALSE;
  const uint64_t w0 = NowNs();
  const DWORD result = WaitForMultipleObjects(n, hosts, wait_all,
                                              TimeoutToMilliseconds(timeout_ptr));
  g_wait_multi_ns.fetch_add(NowNs() - w0, std::memory_order_relaxed);
  if (result == WAIT_TIMEOUT) {
    return kStatusTimeout;
  }
  if (result == WAIT_FAILED) {
    return kStatusUnsuccessful;
  }
  // EV-0139: abandoned mutants keep their own NT status family.
  if (result >= WAIT_ABANDONED_0 && result < WAIT_ABANDONED_0 + n) {
    return kStatusAbandoned + (result - WAIT_ABANDONED_0);
  }
  // EV-0046: NT returns STATUS_WAIT_0 + index, not Win32's WAIT_OBJECT_0. The
  // render thread (0x1FC240) treats 0 as "quit" and 1 as "render a frame", so
  // collapsing every success to 0 made it exit after the very first present.
  return result - WAIT_OBJECT_0;
}



uint32_t __stdcall K_KeWaitForSingleObject(uint32_t object, uint32_t wait_reason,
                                           uint32_t wait_mode, uint32_t alertable,
                                           uint32_t timeout_ptr) {
  teb::HostScope host_scope;
  LogCall("KeWaitForSingleObject", object, wait_reason, wait_mode, alertable);
  HANDLE host = AnyHandle(object);
  if (host == nullptr) {
    rt::log_line("[knl]   KeWaitForSingleObject: object %08X is not an HLE handle "
                 "(treated as already signalled)", object);
    return 0;
  }
  const uint64_t w0 = NowNs();
  const DWORD result = WaitForSingleObject(host, TimeoutToMilliseconds(timeout_ptr));
  g_wait_single_ns.fetch_add(NowNs() - w0, std::memory_order_relaxed);
  if (result == WAIT_TIMEOUT) {
    return kStatusTimeout;
  }
  if (result == WAIT_ABANDONED) {
    return kStatusAbandoned;
  }
  return result == WAIT_OBJECT_0 ? kStatusSuccess : kStatusUnsuccessful;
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



uint32_t __stdcall K_KeDelayExecutionThread(uint32_t wait_mode, uint32_t alertable,
                                            uint32_t interval_ptr) {
  teb::HostScope host_scope;
  LogCall("KeDelayExecutionThread", wait_mode, alertable, interval_ptr);
  const DWORD ms = TimeoutToMilliseconds(interval_ptr);
  const uint64_t d0 = NowNs();
  if (ms >= 100) {
    const int64_t raw = interval_ptr != 0 ? guest::ref<int64_t>(interval_ptr) : 0;
    rt::log_line("[delay] tid=%lu ms=%lu raw=%lld caller=%08X", GetCurrentThreadId(), ms,
                 static_cast<long long>(raw), g_guest_caller);
  }
  Sleep(ms);
  g_delay_ns.fetch_add(NowNs() - d0, std::memory_order_relaxed);
  return 0;
}



void __stdcall K_KeStallExecutionProcessor(uint32_t microseconds) {
  teb::HostScope host_scope;
  LogCall("KeStallExecutionProcessor", microseconds);
  if (microseconds >= 1000) {
    Sleep(microseconds / 1000);
    return;
  }
  // The kernel busy-waits; Sleep(0) for a sub-millisecond request stalls nothing.
  LARGE_INTEGER frequency{};
  if (QueryPerformanceFrequency(&frequency) == 0 || frequency.QuadPart <= 0) {
    return;
  }
  LARGE_INTEGER start{};
  LARGE_INTEGER now{};
  QueryPerformanceCounter(&start);
  const int64_t ticks = microseconds * frequency.QuadPart / 1000000;
  do {
    QueryPerformanceCounter(&now);
  } while (now.QuadPart - start.QuadPart < ticks);
}



uint32_t __stdcall K_NtCreateMutant(uint32_t out_handle, uint32_t attributes,
                                    uint32_t initial_owner) {
  teb::HostScope host_scope;
  LogCall("NtCreateMutant", out_handle, attributes, initial_owner);
  if (out_handle == 0) {
    return kStatusInvalidParameter;
  }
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



uint32_t __stdcall K_NtCreateSemaphore(uint32_t out_handle, uint32_t attributes,
                                       uint32_t initial_count, uint32_t maximum_count) {
  teb::HostScope host_scope;
  LogCall("NtCreateSemaphore", out_handle, attributes, initial_count, maximum_count);
  if (out_handle == 0) {
    return kStatusInvalidParameter;
  }
  HANDLE sem = CreateSemaphoreW(nullptr, static_cast<LONG>(initial_count),
                                static_cast<LONG>(maximum_count), nullptr);
  if (sem == nullptr) {
    return 0xC0000017u;
  }
  guest::ref<uint32_t>(out_handle) = AddHandle(ObjType::Semaphore, sem);
  return 0;
}



uint32_t __stdcall K_NtReleaseSemaphore(uint32_t handle, uint32_t release_count,
                                        uint32_t prev_count) {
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
    // EV-0138: XDeleteSaveGame (0x1861B4) marks the save-slot directory itself
    // with FileDispositionInformation; NT removes a directory at close, and
    // DeleteFileA refuses directories (ERROR_ACCESS_DENIED).
    const BOOL removed = entry.directory ? RemoveDirectoryA(entry.path.c_str())
                                         : DeleteFileA(entry.path.c_str());
    if (!removed) {
      rt::log_line("[vfs] NtClose delete \"%s\" failed err=%lu%s", entry.path.c_str(),
                   GetLastError(), entry.directory ? " (directory)" : "");
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// HLE: threads
// ---------------------------------------------------------------------------


}  // namespace hle
