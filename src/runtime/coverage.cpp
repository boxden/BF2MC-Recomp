// Guest-code execution coverage: which functions of Default.xbe actually run.
// Spec: source_code/06_recomp/coverage.md.
//
// The guest image executes natively on the host (ADR-003), so there is no
// interpreter to instrument. We patch INT3 into every function entry listed in
// the entries file; the vectored handler records the hit, restores the original
// byte and sets EFLAGS.RF, so the cost is one exception per distinct function
// rather than one per call. That makes exact "distinct functions executed"
// measurable without slowing the 60 Hz frame loop, and gives the caller (return
// address at [esp]) for the first entry of every function - the data needed to
// attribute indirect (vtable) dispatches, which the static call graph misses.
#include "runtime/coverage.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "runtime/guest_memory.h"
#include "runtime/log.h"

namespace cov {
namespace {

constexpr uint32_t kImageEnd = 0x004B8000u;  // guestpad span end (src/main.cpp)
constexpr uint16_t kNoEntry = 0xFFFFu;
constexpr uint32_t kMaxEntries = 0xFFFEu;

struct Entry {
  uint32_t va;
  uint32_t report : 1;
  uint32_t reserved : 31;
};

// Indexed by (va - image base): entry index + 1, or 0 when the slot is not trapped.
// Byte granularity because library entries are not 4-byte aligned (the XDK
// CreateThread thunk sits at 0x11D4F). A 32-bit process cannot afford a per-VA hash
// in the fault path.
uint16_t* g_slot_index = nullptr;
uint32_t g_slot_count = 0;

std::vector<Entry> g_entries;
// Plain storage; incremented with InterlockedIncrement64 so the fault path stays
// lock-free (std::vector<std::atomic<...>> is not resizable).
std::vector<uint64_t> g_hits;
std::vector<uint8_t> g_saved;
std::vector<uint32_t> g_first_caller;
std::vector<uint32_t> g_first_esp;

bool g_active = false;
uint32_t g_patched = 0;
std::atomic<uint64_t> g_traps{0};
std::string g_csv_path;

bool InImage(uint32_t va) {
  return va >= guest::kImageBase && va < kImageEnd;
}

uint32_t SlotOf(uint32_t va) {
  return va - guest::kImageBase;
}

bool LoadEntries(const char* path, std::vector<uint32_t>& out) {
  FILE* f = std::fopen(path, "rb");
  if (f == nullptr) {
    rt::log_line("[cov] cannot open entries \"%s\"", path);
    return false;
  }
  char line[128];
  while (std::fgets(line, sizeof(line), f) != nullptr) {
    if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
      continue;
    }
    const uint32_t va = static_cast<uint32_t>(std::strtoul(line, nullptr, 16));
    if (va != 0) {
      out.push_back(va);
    }
  }
  std::fclose(f);
  return !out.empty();
}

bool LoadReportList(const char* path, std::vector<uint32_t>& out) {
  return LoadEntries(path, out);
}

}  // namespace

bool active() {
  return g_active;
}

bool enable(const Options& options) {
  if (options.entries == nullptr || options.out_csv == nullptr) {
    rt::log_line("[cov] needs --entries and --out");
    return false;
  }
  std::vector<uint32_t> list;
  if (!LoadEntries(options.entries, list)) {
    return false;
  }
  std::vector<uint32_t> report;
  if (options.report != nullptr) {
    LoadReportList(options.report, report);
  }

  g_slot_count = kImageEnd - guest::kImageBase;
  const size_t slot_bytes = static_cast<size_t>(g_slot_count) * sizeof(uint16_t);
  g_slot_index = static_cast<uint16_t*>(
      VirtualAlloc(nullptr, slot_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  if (g_slot_index == nullptr) {
    rt::log_line("[cov] slot table allocation failed (%zu bytes)", slot_bytes);
    return false;
  }
  for (uint32_t i = 0; i < g_slot_count; ++i) {
    g_slot_index[i] = kNoEntry;
  }

  if (list.size() > kMaxEntries) {
    list.resize(kMaxEntries);
  }
  g_entries.resize(list.size());
  g_hits.resize(list.size());
  g_saved.assign(list.size(), 0);
  g_first_caller.assign(list.size(), 0);
  g_first_esp.assign(list.size(), 0);

  uint32_t skipped_protected = 0;
  uint32_t skipped_outside = 0;
  for (size_t i = 0; i < list.size(); ++i) {
    const uint32_t va = list[i];
    Entry& e = g_entries[i];
    e.va = va;
    e.report = 0;
    for (const uint32_t r : report) {
      if (r == va) {
        e.report = 1;
      }
    }
    if (!InImage(va)) {
      ++skipped_outside;
      continue;
    }
    // A host hook owns the first byte when it is a rel32 jmp (d3d8/dsound/xinput
    // tramp chains, EV-0050/EV-0047/EV-0048) or an existing breakpoint; patching
    // over it would silently remove that hook.
    auto* byte = guest::ptr<uint8_t>(va);
    if (*byte == 0xE9u || *byte == 0xCCu) {
      ++skipped_protected;
      continue;
    }
    g_saved[i] = *byte;
    *byte = 0xCCu;
    g_slot_index[SlotOf(va)] = static_cast<uint16_t>(i + 1);
    ++g_patched;
  }
  FlushInstructionCache(GetCurrentProcess(), nullptr, 0);

  g_csv_path = options.out_csv;
  g_active = true;
  rt::log_line("[cov] entries=%zu patched=%u skipped_hooked=%u skipped_outside=%u "
               "slot_table=%zu KiB csv=\"%s\"",
               list.size(), g_patched, skipped_protected, skipped_outside,
               slot_bytes / 1024, g_csv_path.c_str());
  if (!report.empty()) {
    rt::log_line("[cov] first-hit report list: %zu entries", report.size());
  }
  return g_patched != 0;
}

LONG handle(EXCEPTION_POINTERS* info) {
  if (!g_active || info == nullptr ||
      info->ExceptionRecord->ExceptionCode != static_cast<DWORD>(EXCEPTION_BREAKPOINT)) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const uint32_t va = static_cast<uint32_t>(
      reinterpret_cast<uintptr_t>(info->ExceptionRecord->ExceptionAddress));
  if (!InImage(va)) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const uint32_t slot = SlotOf(va);
  if (slot >= g_slot_count) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const uint16_t tagged = g_slot_index[slot];
  if (tagged == kNoEntry) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const size_t index = tagged - 1u;

  // Self-removing trap: restore the original byte before resuming so the
  // function runs normally from now on, and set the resume flag so the restored
  // instruction is not itself treated as another breakpoint.
  const uint64_t hit = static_cast<uint64_t>(
      InterlockedIncrement64(reinterpret_cast<volatile LONG64*>(&g_hits[index])));
  ++g_traps;
  if (hit == 1u) {
    auto* context = info->ContextRecord;
    g_first_caller[index] = *guest::ptr<const uint32_t>(context->Esp);
    g_first_esp[index] = context->Esp;
    const Entry& e = g_entries[index];
    if (e.report != 0u) {
      rt::log_line("[cov] enter %08X from %08X esp=%08X eax=%08X ecx=%08X edx=%08X "
                   "esi=%08X edi=%08X ebx=%08X tid=%lu",
                   va, g_first_caller[index], context->Esp, context->Eax, context->Ecx,
                   context->Edx, context->Esi, context->Edi, context->Ebx,
                   GetCurrentThreadId());
    }
  }
  *guest::ptr<uint8_t>(va) = g_saved[index];
  g_slot_index[slot] = kNoEntry;
  info->ContextRecord->EFlags |= 0x00010000u;  // EFLAGS.RF
  return EXCEPTION_CONTINUE_EXECUTION;
}

void dump() {
  if (!g_active || g_csv_path.empty()) {
    return;
  }
  uint32_t distinct = 0;
  uint64_t calls = 0;
  for (size_t i = 0; i < g_entries.size(); ++i) {
    const uint64_t hit = static_cast<uint64_t>(
        InterlockedExchangeAdd64(reinterpret_cast<volatile LONG64*>(&g_hits[i]), 0));
    if (hit != 0) {
      ++distinct;
      calls += hit;
    }
  }
  FILE* f = std::fopen(g_csv_path.c_str(), "wb");
  if (f == nullptr) {
    rt::log_line("[cov] cannot write \"%s\"", g_csv_path.c_str());
    return;
  }
  std::fprintf(f, "va,hits,first_caller,first_esp\n");
  for (size_t i = 0; i < g_entries.size(); ++i) {
    const uint64_t hit = static_cast<uint64_t>(
        InterlockedExchangeAdd64(reinterpret_cast<volatile LONG64*>(&g_hits[i]), 0));
    if (hit != 0) {
      std::fprintf(f, "%08X,%llu,%08X,%08X\n", g_entries[i].va,
                   static_cast<unsigned long long>(hit), g_first_caller[i], g_first_esp[i]);
    }
  }
  std::fclose(f);
  rt::log_line("[cov] RESULT traps=%llu distinct_functions=%u patched=%u "
               "calls_hit=%llu csv=\"%s\"",
               static_cast<unsigned long long>(g_traps.load()), distinct, g_patched,
               static_cast<unsigned long long>(calls), g_csv_path.c_str());
}

}  // namespace cov
