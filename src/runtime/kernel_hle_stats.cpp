#include "runtime/kernel_hle_internal.h"

namespace hle {


GuestFrames WalkGuestStack(uint32_t saved_esp, uint32_t saved_ebp, int depth) {
  GuestFrames frames{saved_esp, saved_ebp, {}, 0};
  uint32_t ebp = saved_ebp;
  for (int i = 0; i < depth && i < 16; ++i) {
    if (ebp < saved_esp || ebp > saved_esp + 0x20000u || (ebp & 3) != 0) {
      break;
    }
    const uint32_t next = *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(ebp));
    const uint32_t ret =
        *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(ebp + 4));
    frames.rets[frames.count++] = ret;
    if (next <= ebp) {
      break;
    }
    ebp = next;
  }
  return frames;
}



void LogGuestFrames(const GuestFrames& frames) {
  rt::log_line("[knl]   guest stack @%08X ebp=%08X:", frames.esp, frames.ebp);
  for (uint32_t i = 0; i < frames.count; ++i) {
    rt::log_line("[knl]     frame %u ret=%08X", i, frames.rets[i]);
  }
}



void LogGuestStack(uint32_t saved_esp, uint32_t saved_ebp, int depth ) {
  LogGuestFrames(WalkGuestStack(saved_esp, saved_ebp, depth));
}

// Boot loops can call the same service millions of times; keep the first few
// occurrences of each (function, caller) pair and then a sparse sample so the
// log stays readable without losing the shape of the trace.
//
// EV-0161: these used to be std::map<std::pair<const char*,uint32_t>,uint32_t>
// and two std::map<DWORD,...> tables all guarded by one global mutex taken on
// EVERY HLE call. At ~34M calls during mission level-load that serialized all
// guest threads to roughly one core (measured ~105% CPU) and made the load take
// minutes. Replaced with fixed-size lock-free tables; collisions only merge
// sample counts / overwrite a stale per-thread record, which the diagnostics
// tolerate.


void LogCall(const char* fn, uint32_t a0 , uint32_t a1 , uint32_t a2 ,
             uint32_t a3 , uint32_t a4 , uint32_t a5 ) {
  const uint32_t caller = g_guest_caller;
  ++g_stats.calls;
  const DWORD tid = GetCurrentThreadId();
  // Lock-free last-HLE record for this thread (tid stored last, release).
  HleThreadSlot& slot = g_hle_thread_slots[tid & 511];
  slot.fn.store(fn, std::memory_order_relaxed);
  slot.esp.store(g_guest_esp, std::memory_order_relaxed);
  slot.ebp.store(g_guest_ebp, std::memory_order_relaxed);
  slot.caller.store(caller, std::memory_order_relaxed);
  slot.tid.store(tid, std::memory_order_release);
  const uint32_t seen =
      g_call_samples[CallSampleIndex(fn, caller)].fetch_add(1, std::memory_order_relaxed) + 1;
  if (seen > 4 && (seen % 4096) != 0) {
    return;
  }
  if (a0 == 0 && a1 == 0 && a2 == 0 && a3 == 0 && a4 == 0 && a5 == 0) {
    rt::log_line("[knl] %s() from %08X", fn, caller);
  } else {
    rt::log_line("[knl] %s(%08X, %08X, %08X, %08X, %08X, %08X) from %08X", fn, a0, a1,
                 a2, a3, a4, a5, caller);
  }
}



[[noreturn]] void Fatal(const char* what, uint32_t code) {
  rt::log_line("[knl] FATAL: %s (0x%08X)", what, code);
  rt::log_line("[knl] calls=%u unknown=%u", g_stats.calls, g_stats.unknown_calls);
  shutdown();
  rt::log_shutdown();
  // Other guest threads are still running; CRT teardown would race them.
  TerminateProcess(GetCurrentProcess(), code);
  ExitProcess(code);
}

// ---------------------------------------------------------------------------
// HLE: memory
// ---------------------------------------------------------------------------

// EV-0026: the DSound allocator (0x3B832C..0x3B835D) asks ExQueryPoolBlockSize for
// the size of the block it just got and then zero-fills and accounts exactly that
// many bytes, so the HLE allocator has to remember the rounded block size.

}  // namespace hle
