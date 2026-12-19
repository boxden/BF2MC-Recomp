#pragma once

#include <cstdint>
#include <string>

namespace hle {

// Allocates fake kernel data objects and the notification object used by
// fs:[0x20]+0x250; must be called after guest::map_arena().
bool init();

// Stops the kernel-tick thread and releases the raised host timer resolution.
// Call before every process exit (including TerminateProcess paths).
void shutdown();

// Fills the ANSI_STRING exported as XeImageFileName (ordinal 0x146). The guest
// compares it against the resolved DVD root to derive the current directory
// (XAPI helper 0x12682 -> 0x1226C -> 0x17F1A0).
void set_image_file_name(const std::string& name);

// Writes the handler/data pointer for one kernel thunk table slot.
void bind_slot(uint32_t slot_va, uint32_t ordinal);

bool is_data(uint32_t ordinal);
const char* name(uint32_t ordinal);

uint32_t notifications_object();

// Guest VA of a small `xor eax,eax; ret 8` stub used as notification handler.
uint32_t nothing_stub();

// Runtime statistics for the boot report.
struct Stats {
  uint32_t thunks_bound;
  uint32_t data_exports;
  uint32_t calls;
  uint32_t unknown_calls;
};
Stats& stats();

void print_summary();

// Guest thread accounting for the boot loop (entry thread is not counted).
void thread_started();
void thread_finished();
uint32_t live_threads();

// Logs the guest EIP/ESP/EBP of every guest thread (boot-stall diagnostics).
void dump_guest_threads();

// Boot-stall diagnostics: samples every guest thread's EIP on a host timer and
// keeps a per-thread histogram; report_samples() prints the hotspots.
void start_sampler(uint32_t interval_ms);
void stop_sampler();
void report_samples();

}  // namespace hle
