// Mission/level descriptor capture. See mission_capture.h and
// source_code/02_ghidra/decomp/levelload_sp.c (FUN_000330d0 @ 0x330d0).
#include "runtime/mission_capture.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "runtime/guest_memory.h"
#include "runtime/log.h"

namespace missioncap {
namespace {

// FUN_000330d0 @ 0x330d0 — level/mission loader, vtable 0x3ca460 slot +0x84.
// __thiscall(int* mgr /*ecx*/, int mission_info /*[esp+4]*/).
constexpr uint32_t kTrapVa = 0x000330d0u;
// FUN_0001bf10 @ 0x1bf10 — FSM state setter (__thiscall, state in [esp+4]).
constexpr uint32_t kFsmTraceVa = 0x0001bf10u;

struct Trap {
  uint32_t va;
  uint8_t saved;
  bool armed;
  bool rearm;
};

Trap g_traps[2];
char g_out_dir[260] = {};
uint32_t g_hits = 0;
bool g_active = false;

// guest::ptr is a flat VA->host map, so any committed guest page is readable.
// VirtualQuery guards against touching an uncommitted page (which would fault
// inside the VEH). Returns false when the whole range is unreadable.
bool RangeReadable(uint32_t va, uint32_t size) {
  uint32_t off = 0;
  while (off < size) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(guest::ptr<void>(va + off), &mbi, sizeof(mbi)) == 0) {
      return false;
    }
    if (mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
      return false;
    }
    const uint32_t region_end = static_cast<uint32_t>(
        reinterpret_cast<uintptr_t>(mbi.BaseAddress)) + static_cast<uint32_t>(mbi.RegionSize);
    const uint32_t want_end = va + off + (size - off);
    off = (region_end > want_end ? want_end : region_end) - va;
    if (off == 0) {
      break;
    }
  }
  return true;
}

void DumpRegion(FILE* f, uint32_t va, uint32_t size, const char* tag) {
  if (va == 0) {
    std::fprintf(f, "-- %s va=%08X <null>\n", tag, va);
    return;
  }
  if (!RangeReadable(va, size < 0x1000 ? size : 0x1000)) {
    std::fprintf(f, "-- %s va=%08X <unreadable>\n", tag, va);
    return;
  }
  std::fprintf(f, "-- %s va=%08X size=0x%X\n", tag, va, size);
  const uint8_t* p = guest::ptr<const uint8_t>(va);
  for (uint32_t off = 0; off + 16 <= size; off += 16) {
    // Re-check page readability per row so a partially-committed region is safe.
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(guest::ptr<void>(va + off), &mbi, sizeof(mbi)) == 0 ||
        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
      std::fprintf(f, "%08X  <uncommitted>\n", va + off);
      const uint32_t region_end = static_cast<uint32_t>(
          reinterpret_cast<uintptr_t>(mbi.BaseAddress)) + static_cast<uint32_t>(mbi.RegionSize);
      off = region_end > va + off ? region_end - va - 16 : off;
      continue;
    }
    std::fprintf(f, "%08X  ", va + off);
    for (uint32_t i = 0; i < 16; ++i) {
      std::fprintf(f, "%02X ", p[off + i]);
    }
    std::fprintf(f, " |");
    for (uint32_t i = 0; i < 16; ++i) {
      const uint8_t c = p[off + i];
      std::fprintf(f, "%c", (c >= 32 && c < 127) ? static_cast<char>(c) : '.');
    }
    std::fprintf(f, "|\n");
  }
}

void OnHit(EXCEPTION_POINTERS* info, Trap& t) {
  auto* ctx = info->ContextRecord;
  const uint32_t esp = ctx->Esp;
  const uint32_t ecx = ctx->Ecx;   // this = level manager / game-state object
  const uint32_t ret = *guest::ptr<const uint32_t>(esp);      // return address (caller)
  const uint32_t a1 = *guest::ptr<const uint32_t>(esp + 4);    // param_2 = mission-info / state
  const uint32_t a2 = *guest::ptr<const uint32_t>(esp + 8);
  const uint32_t a3 = *guest::ptr<const uint32_t>(esp + 12);

  if (t.va == kFsmTraceVa) {
    uint32_t old_state = 0xFFFFFFFFu;
    if (ecx >= guest::kImageBase) {
      __try {
        old_state = guest::ref<uint32_t>(ecx + 0x7c);
      } __except (EXCEPTION_EXECUTE_HANDLER) {
      }
    }
    rt::log_line("[fsm] caller=%08X this=%08X %u -> %u", ret, ecx, old_state, a1);
    *guest::ptr<uint8_t>(t.va) = t.saved;
    t.armed = false;
    t.rearm = true;
    ctx->Eip = t.va;             // re-execute the restored instruction
    ctx->EFlags |= 0x00010000u;  // EFLAGS.RF
    return;
  }

  ++g_hits;
  char path[300];
  std::snprintf(path, sizeof(path), "%s\\mission_%u.txt", g_out_dir, g_hits);
  FILE* f = std::fopen(path, "wb");
  if (f != nullptr) {
    std::fprintf(f,
                 "hit=%u va=%08X esp=%08X eax=%08X ebx=%08X ecx=%08X edx=%08X "
                 "esi=%08X edi=%08X ebp=%08X\n"
                 "ret/caller=%08X arg1(mission_info)=%08X arg2=%08X arg3=%08X\n",
                 g_hits, t.va, esp, ctx->Eax, ctx->Ebx, ecx, ctx->Edx, ctx->Esi,
                 ctx->Edi, ctx->Ebp, ret, a1, a2, a3);
    // Stack window so we can see the full arg list / saved regs.
    DumpRegion(f, esp, 0x40, "stack");
    // The mission-info struct the loader consumes.
    DumpRegion(f, a1, 0x800, "mission_info");
    // The level-manager object (this).
    DumpRegion(f, ecx, 0x400, "level_manager");
    // If arg1 is itself a pointer-to-struct, also dump one level of indirection.
    if (RangeReadable(a1, 4)) {
      const uint32_t inner = *guest::ptr<const uint32_t>(a1);
      DumpRegion(f, inner, 0x200, "mission_info->ptr0");
      // Try a C-string read at arg1 (some loaders take char* name directly).
      char cs[128];
      if (guest::read_cstring(a1, cs, sizeof(cs))) {
        std::fprintf(f, "mission_info as cstring: \"%s\"\n", cs);
      }
    }
    std::fclose(f);
  }
  rt::log_line("[missioncap] hit %u va=%08X caller=%08X mgr=%08X mission_info=%08X",
               g_hits, t.va, ret, ecx, a1);

  // Self-rearm: restore the original byte, point EIP back at it so the
  // restored instruction runs once, set RF so it does not re-trap, then
  // re-patch on the next tick().
  *guest::ptr<uint8_t>(t.va) = t.saved;
  t.armed = false;
  t.rearm = true;
  ctx->Eip = t.va;
  ctx->EFlags |= 0x00010000u;  // EFLAGS.RF
}

}  // namespace

bool enable(const char* out_dir) {
  if (out_dir == nullptr) {
    return false;
  }
  std::strncpy(g_out_dir, out_dir, sizeof(g_out_dir) - 1);
  g_out_dir[sizeof(g_out_dir) - 1] = '\0';
  g_traps[0].va = kTrapVa;
  g_traps[0].armed = false;
  g_traps[0].rearm = true;  // arm on first tick
  g_active = true;
  rt::log_line("[missioncap] enabled, trap va=%08X out=\"%s\"", kTrapVa, g_out_dir);
  return true;
}

bool enable_trace() {
  g_traps[1].va = kFsmTraceVa;
  g_traps[1].armed = false;
  g_traps[1].rearm = true;
  g_active = true;
  rt::log_line("[missioncap] FSM trace trap va=%08X", kFsmTraceVa);
  return true;
}

long handle(void* info_ptr) {
  if (!g_active) {
    return 0;  // not ours
  }
  auto* info = static_cast<EXCEPTION_POINTERS*>(info_ptr);
  if (info == nullptr ||
      info->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) {
    return 0;
  }
  const uint32_t va = static_cast<uint32_t>(
      reinterpret_cast<uintptr_t>(info->ExceptionRecord->ExceptionAddress));
  for (auto& t : g_traps) {
    if (t.armed && va == t.va) {
      OnHit(info, t);
      return 1;  // continue execution
    }
  }
  return 0;
}

void tick() {
  if (!g_active) {
    return;
  }
  for (auto& t : g_traps) {
    if (!t.rearm) {
      continue;
    }
    auto* byte = guest::ptr<uint8_t>(t.va);
    if (*byte == 0xCCu) {
      continue;  // still armed (shouldn't happen)
    }
    t.saved = *byte;
    *byte = 0xCCu;
    t.armed = true;
    t.rearm = false;
    FlushInstructionCache(GetCurrentProcess(),
                          reinterpret_cast<void*>(static_cast<uintptr_t>(t.va)), 1);
  }
}

bool active() {
  return g_active;
}

}  // namespace missioncap
