#include "runtime/kernel_hle_internal.h"

namespace hle {


DWORD WINAPI GuestThreadProc(LPVOID param) {
  auto* pack = static_cast<ThreadPack*>(param);
  rt::log_line("[thread] proc tid=%lu", GetCurrentThreadId());
  // Guest threads do the frame's real work alongside host helpers (shade
  // pool, vblank, audio); keep them ahead of background helpers in the
  // scheduler so a busy helper cannot starve the render path.
  SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
  teb::Context* ctx = teb::create(pack->tls_size);
  if (ctx == nullptr) {
    Fatal("cannot create guest TEB", 0xE0000001u);
  }
  // For the 0x15929B trampoline the context block is {?,?,routine,arg}:
  // dereference it so worker identities are visible in the log. Guarded to
  // that routine only - other contexts are not pointer blocks, and a wild
  // guest read is fatal under the VEH.
  uint32_t cx0 = 0, cx1 = 0, cx2 = 0;
  if (pack->start_routine == 0x0015929Bu && pack->start_context != 0 &&
      pack->start_context >= 0x00100000u && pack->start_context < 0xF0000000u) {
    cx0 = guest::ref<uint32_t>(pack->start_context);
    cx1 = guest::ref<uint32_t>(pack->start_context + 4);
    cx2 = guest::ref<uint32_t>(pack->start_context + 8);
  }
  rt::log_line("[thread] start: tid=%lu tls_size=%X tls_base=%08X top=%08X trampoline=%08X "
               "routine=%08X context=%08X ctx={%08X,%08X,%08X}",
               GetCurrentThreadId(), pack->tls_size, ctx->tls_base, ctx->tls_top,
               pack->trampoline, pack->start_routine, pack->start_context, cx0, cx1, cx2);
  teb::install(ctx);
  auto trampoline = reinterpret_cast<void(__stdcall*)(uint32_t, uint32_t)>(
      guest::ptr<uint8_t>(pack->trampoline));
  trampoline(pack->start_routine, pack->start_context);
  teb::restore(ctx);
  rt::log_line("[thread] trampoline returned (unexpected)");
  thread_finished();
  delete pack;
  ExitThread(0);
}



uint32_t __stdcall K_PsCreateSystemThreadEx(uint32_t out_handle, uint32_t extension_size,
                                            uint32_t stack_size, uint32_t tls_size,
                                            uint32_t out_thread_id, uint32_t start_routine,
                                            uint32_t start_context, uint32_t flags,
                                            uint32_t system_thread, uint32_t trampoline) {
  teb::HostScope host_scope;
  LogCall("PsCreateSystemThreadEx", out_handle, stack_size, tls_size, start_routine);
  rt::log_line("[knl] PsCreateSystemThreadEx caller tid=%lu", GetCurrentThreadId());
  rt::log_line("[knl]   PsCreateSystemThreadEx ctx=%08X trampoline=%08X flags=%08X ext=%X "
               "sys=%u tid_out=%08X",
               start_context, trampoline, flags, extension_size, system_thread,
               out_thread_id);
  if (out_handle == 0 || start_routine == 0 || trampoline == 0) {
    return 0xC000000Du;
  }
  auto* pack = new ThreadPack{tls_size != 0 ? tls_size : 0x94, trampoline, start_routine,
                              start_context};
  const DWORD stack = stack_size < 0x100000 ? 0x100000 : stack_size;
  HANDLE thread = CreateThread(nullptr, stack, GuestThreadProc, pack, CREATE_SUSPENDED,
                               nullptr);
  if (thread == nullptr) {
    rt::log_line("[knl] CreateThread failed: err=%lu stack=%X", GetLastError(), stack);
    delete pack;
    return 0xC0000017u;
  }
  rt::log_line("[knl] guest thread handle=%p tid=%lu", thread, GetThreadId(thread));
  guest::ref<uint32_t>(out_handle) = AddHandle(ObjType::Thread, thread);
  {
    // Keep our own reference: the guest usually closes the thread handle right
    // after creation, but the diagnostics need to inspect it later.
    HANDLE probe = nullptr;
    if (DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &probe,
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                        FALSE, 0)) {
      std::lock_guard<std::mutex> lock(g_threads_mutex);
      g_guest_threads.push_back(GuestThreadRecord{probe, start_routine, start_context});
    }
  }
  if (out_thread_id != 0) {
    guest::ref<uint32_t>(out_thread_id) = GetThreadId(thread);
  }
  // Count the guest thread before it runs: the caller may check live_threads()
  // as soon as the thunk returns.
  thread_started();
  const DWORD suspended = ResumeThread(thread);
  rt::log_line("[knl]   thread %lu created resume_prev=%ld", GetThreadId(thread),
               static_cast<long>(suspended));
  return 0;
}



uint32_t __stdcall K_PsTerminateSystemThread(uint32_t status) {
  teb::HostScope host_scope;
  rt::log_line("[knl] PsTerminateSystemThread(0x%08X) on thread %lu", status,
               GetCurrentThreadId());
  rt::log_line("[knl] calls=%u unknown=%u", g_stats.calls, g_stats.unknown_calls);
  thread_finished();
  // The log stays open: the process outlives individual guest threads and the
  // remaining diagnostics (and the run summary) still need it.
  ExitThread(status);
}

// EV-0023: every call site (0x11ADB, 0x11B2C, 0x11C09, 0x16110, 0x16161)
// loads the object into ECX and jumps in with no stack arguments, so the
// handler must be fastcall and must not pop anything from the guest stack.


// EV-0023: every call site (0x11ADB, 0x11B2C, 0x11C09, 0x16110, 0x16161)
// loads the object into ECX and jumps in with no stack arguments, so the
// handler must be fastcall and must not pop anything from the guest stack.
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
  if (previous == static_cast<DWORD>(-1)) {
    // EV-0139: ResumeThread returning -1 (thread already terminated) used to
    // be reported as success with a bogus previous count.
    return kStatusUnsuccessful;
  }
  if (prev_count != 0) {
    guest::ref<uint32_t>(prev_count) = previous;
  }
  return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// HLE: timing, IRQL, critical sections, TLS-adjacent CRT helpers
// ---------------------------------------------------------------------------


}  // namespace hle
