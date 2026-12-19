// Runtime diagnostics for virtual methods and untranslated guest functions (EV-0260).
//
// Why this exists: a reconstruction can only be installed in place when the
// original function is at least 5 bytes long, and a *virtual* method cannot be
// patched at all because the call site is `call [vtbl + slot]`. To answer "does this
// method ever run?", the slot or the function prologue is redirected to a counting
// trampoline. Nothing here is installed unless --recomp-probe-menu is passed.
#include "recomp/probe.h"

#include <windows.h>

#include <cstring>

#include "runtime/guest_memory.h"
#include "runtime/log.h"

namespace rc {
namespace {

constexpr size_t kMaxHooks = 16;
constexpr size_t kPageSize = 0x1000;
constexpr size_t kMaxPrologue = 16;

enum class Kind { kSlot, kEntry };

struct Hook {
  Kind kind = Kind::kEntry;
  const char* name = "";
  uint32_t va = 0;          // slot address (kSlot) or function entry (kEntry)
  uint32_t copy_len = 0;    // kEntry: prologue bytes replayed by the trampoline
  uint32_t resume = 0;      // kEntry: where the replayed prologue continues
  uint32_t target = 0;      // kSlot: original method the slot pointed at
  uint32_t hit_index = 0;
  uint8_t saved[kMaxPrologue] = {};
  uint8_t* trampoline = nullptr;
  bool active = false;
};

Hook g_hooks[kMaxHooks];
size_t g_hook_count = 0;
uint32_t g_hits[kMaxHooks];

bool MakeWritable(void* address, size_t size, DWORD* old_protect) {
  void* const page = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(address) & ~(kPageSize - 1));
  return VirtualProtect(page, size > kPageSize ? size : kPageSize, PAGE_EXECUTE_READWRITE,
                        old_protect) != 0;
}

void RestoreProtection(void* address, size_t size, DWORD old_protect) {
  DWORD ignored = 0;
  void* const page = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(address) & ~(kPageSize - 1));
  VirtualProtect(page, size > kPageSize ? size : kPageSize, old_protect, &ignored);
}

// --- prologue validation ---------------------------------------------------------
//
// The trampoline replays the copied bytes verbatim, so they must not contain a
// relative branch (it would be re-based into the trampoline) and must end exactly on
// an instruction boundary. Anything the small decoder below does not understand is
// rejected: a probe that silently corrupts the guest is worse than no probe.

struct Decoded {
  uint32_t length = 0;
  bool relative = false;  // E8/E9/EB/Jcc/loop: cannot be replayed out of place
};

// Length of one instruction at `code`, or 0 when the opcode is not supported.
uint32_t InstructionLength(const uint8_t* code) {
  uint32_t i = 0;
  // Legacy prefixes (segment, operand/address size, lock/rep) are length-neutral for
  // the purpose of this check.
  while (i < 4) {
    const uint8_t b = code[i];
    if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x2E ||
        b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) {
      ++i;
      continue;
    }
    break;
  }
  const uint8_t op = code[i++];
  auto modrm_extra = [&](bool with_imm8, bool with_imm32) -> uint32_t {
    const uint8_t modrm = code[i++];
    const uint32_t mod = modrm >> 6;
    const uint32_t rm = modrm & 7;
    if (mod != 3 && rm == 4) {  // SIB
      const uint8_t sib = code[i++];
      if (mod == 0 && (sib & 7) == 5) {
        i += 4;
      }
    }
    if (mod == 0 && rm == 5) {
      i += 4;
    } else if (mod == 1) {
      i += 1;
    } else if (mod == 2) {
      i += 4;
    }
    if (with_imm8) {
      i += 1;
    }
    if (with_imm32) {
      i += 4;
    }
    return i;
  };
  switch (op) {
    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56:
    case 0x57: case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D:
    case 0x5E: case 0x5F:
    case 0x90: case 0xC3: case 0xC9: case 0xCC:
      return i;
    case 0x6A:  // push imm8
      return i + 1;
    case 0x68:  // push imm32
      return i + 4;
    case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD: case 0xBE:
    case 0xBF:  // mov r32, imm32
      return i + 4;
    case 0x83:  // group 1, imm8
      return modrm_extra(true, false);
    case 0x81:  // group 1, imm32
      return modrm_extra(false, true);
    case 0xC7:  // mov r/m32, imm32
      return modrm_extra(false, true);
    case 0xC6:  // mov r/m8, imm8
      return modrm_extra(true, false);
    case 0x8A: case 0x8B: case 0x89: case 0x88: case 0x8D: case 0x8F:
    case 0x01: case 0x03: case 0x29: case 0x2B: case 0x31: case 0x33: case 0x39:
    case 0x3B: case 0x85: case 0x87: case 0xD1: case 0xD3:
      return modrm_extra(false, false);
    default:
      return 0;  // unsupported (including 0x0F two-byte opcodes)
  }
}

// Decodes instructions until `copy_len` bytes are covered.
bool ValidatePrologue(const char* name, const uint8_t* code, uint32_t copy_len) {
  uint32_t offset = 0;
  while (offset < copy_len) {
    const uint8_t op = code[offset];
    if (op == 0xE8 || op == 0xE9 || op == 0xEB || (op >= 0x70 && op <= 0x7F) ||
        op == 0x0F || (op >= 0xE0 && op <= 0xE3)) {
      rt::log_line("[probe] entry %s not hooked: relative branch at +%u cannot be replayed",
                   name, offset);
      return false;
    }
    const uint32_t length = InstructionLength(code + offset);
    if (length == 0) {
      rt::log_line("[probe] entry %s not hooked: unsupported opcode %02X at +%u", name, op,
                   offset);
      return false;
    }
    offset += length;
  }
  if (offset != copy_len) {
    rt::log_line("[probe] entry %s not hooked: %u bytes split an instruction (want %u, got %u)",
                 name, copy_len, copy_len, offset);
    return false;
  }
  return true;
}

// --- trampolines -----------------------------------------------------------------

size_t BuildCounterPreamble(uint8_t* code, uint32_t counter_va) {
  size_t n = 0;
  code[n++] = 0x50;  // push eax
  code[n++] = 0xB8;  // mov eax, imm32
  std::memcpy(code + n, &counter_va, sizeof(counter_va));
  n += 4;
  code[n++] = 0xFF;  // inc dword ptr [eax]
  code[n++] = 0x00;
  code[n++] = 0x58;  // pop eax
  return n;
}

// Counts, replays the prologue bytes, then continues inside the function.
size_t BuildEntryTrampoline(uint8_t* code, uint32_t counter_va, const uint8_t* copied,
                            uint32_t copy_len, uint32_t resume_va) {
  size_t n = BuildCounterPreamble(code, counter_va);
  std::memcpy(code + n, copied, copy_len);
  n += copy_len;
  code[n++] = 0x68;  // push imm32
  std::memcpy(code + n, &resume_va, sizeof(resume_va));
  n += 4;
  code[n++] = 0xC3;  // ret
  return n;
}

// Counts, then tail-jumps to the original virtual method with an unchanged frame.
size_t BuildSlotTrampoline(uint8_t* code, uint32_t counter_va, uint32_t target_va) {
  size_t n = BuildCounterPreamble(code, counter_va);
  code[n++] = 0x68;  // push imm32
  std::memcpy(code + n, &target_va, sizeof(target_va));
  n += 4;
  code[n++] = 0xC3;  // ret
  return n;
}

bool Redirect(uint32_t at_va, uint32_t target_va, uint32_t patch_len) {
  uint8_t* const at = guest::ptr<uint8_t>(at_va);
  DWORD old_protect = 0;
  if (!MakeWritable(at, kPageSize, &old_protect)) {
    return false;
  }
  const uintptr_t next = reinterpret_cast<uintptr_t>(at) + 5;
  const int32_t displacement = static_cast<int32_t>(reinterpret_cast<uintptr_t>(target_va) - next);
  at[0] = 0xE9;
  std::memcpy(at + 1, &displacement, sizeof(displacement));
  for (uint32_t i = 5; i < patch_len; ++i) {
    at[i] = 0x90;  // never executed: the trampoline replays the original bytes
  }
  RestoreProtection(at, kPageSize, old_protect);
  FlushInstructionCache(GetCurrentProcess(), at, patch_len);
  return true;
}

Hook* NewHook(Kind kind) {
  if (g_hook_count >= kMaxHooks) {
    return nullptr;
  }
  Hook& hook = g_hooks[g_hook_count];
  hook = Hook{};
  hook.kind = kind;
  hook.hit_index = static_cast<uint32_t>(g_hook_count);
  return &hook;
}

void CommitHook() {
  ++g_hook_count;
  g_hooks[g_hook_count - 1].active = true;
}

}  // namespace

bool hook_vtable_slot(const char* name, uint32_t slot_va, uint32_t expected_fn_va) {
  uint32_t current = 0;
  std::memcpy(&current, guest::ptr<const uint32_t>(slot_va), sizeof(current));
  if (current != expected_fn_va) {
    rt::log_line("[probe] slot %s @%08X holds %08X, expected %08X — not hooked", name, slot_va,
                 current, expected_fn_va);
    return false;
  }
  Hook* const hook = NewHook(Kind::kSlot);
  if (hook == nullptr) {
    rt::log_line("[probe] slot %s not hooked: table full", name);
    return false;
  }
  hook->name = name;
  hook->va = slot_va;
  hook->target = expected_fn_va;
  hook->trampoline = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, kPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  if (hook->trampoline == nullptr) {
    rt::log_line("[probe] slot %s not hooked: trampoline allocation failed", name);
    return false;
  }
  const uint32_t trampoline_va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hook->trampoline));
  const size_t length = BuildSlotTrampoline(
      hook->trampoline, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&g_hits[hook->hit_index])),
      expected_fn_va);
  FlushInstructionCache(GetCurrentProcess(), hook->trampoline, length);
  DWORD old_protect = 0;
  if (!MakeWritable(guest::ptr<uint8_t>(slot_va), sizeof(uint32_t), &old_protect)) {
    rt::log_line("[probe] slot %s not hooked: page is not writable (err=%lu)", name, GetLastError());
    return false;
  }
  std::memcpy(guest::ptr<uint32_t>(slot_va), &trampoline_va, sizeof(trampoline_va));
  RestoreProtection(guest::ptr<uint8_t>(slot_va), sizeof(uint32_t), old_protect);
  FlushInstructionCache(GetCurrentProcess(), guest::ptr<uint8_t>(slot_va), 4);
  CommitHook();
  rt::log_line("[probe] slot %s @%08X -> counting trampoline %08X (original %08X)", name, slot_va,
               trampoline_va, expected_fn_va);
  return true;
}

bool hook_entry(const char* name, uint32_t va, uint32_t copy_len, uint32_t resume_va) {
  if (copy_len < 5 || copy_len > kMaxPrologue) {
    rt::log_line("[probe] entry %s not hooked: copy_len %u out of range", name, copy_len);
    return false;
  }
  uint8_t* const code = guest::ptr<uint8_t>(va);
  if (code[0] == 0xE9) {
    rt::log_line("[probe] entry %s @%08X already patched", name, va);
    return false;
  }
  if (resume_va != va + copy_len) {
    rt::log_line("[probe] entry %s not hooked: resume %08X is not entry+%u", name, resume_va,
                 copy_len);
    return false;
  }
  if (!ValidatePrologue(name, code, copy_len)) {
    return false;
  }
  Hook* const hook = NewHook(Kind::kEntry);
  if (hook == nullptr) {
    rt::log_line("[probe] entry %s not hooked: table full", name);
    return false;
  }
  hook->name = name;
  hook->va = va;
  hook->copy_len = copy_len;
  hook->resume = resume_va;
  std::memcpy(hook->saved, code, copy_len);
  hook->trampoline = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, kPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  if (hook->trampoline == nullptr) {
    rt::log_line("[probe] entry %s not hooked: trampoline allocation failed", name);
    return false;
  }
  const uint32_t trampoline_va = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hook->trampoline));
  const size_t length =
      BuildEntryTrampoline(hook->trampoline,
                           static_cast<uint32_t>(reinterpret_cast<uintptr_t>(
                               &g_hits[hook->hit_index])),
                           hook->saved, copy_len, resume_va);
  FlushInstructionCache(GetCurrentProcess(), hook->trampoline, length);
  if (!Redirect(va, trampoline_va, copy_len)) {
    rt::log_line("[probe] entry %s not hooked: entry page is not writable (err=%lu)", name,
                 GetLastError());
    return false;
  }
  CommitHook();
  rt::log_line("[probe] entry %s @%08X -> trampoline %08X (copy %u B, resume %08X)", name, va,
               trampoline_va, copy_len, resume_va);
  return true;
}

void install_menu_hooks() {
  // EV-0260/EV-0261: the MenuManager -> locale chain that would fill the string table
  // and reach 0x00107580. Prologue lengths are checked by ValidatePrologue(), so a
  // mismatched build is rejected instead of corrupted. LangEntry/LangCreate and
  // ResName were measured while pinning down the missing file read (see EV-0261) and
  // are not needed for the gate: the chain below is enough to detect a regression.
  struct Entry {
    const char* name;
    uint32_t va;
    uint32_t copy_len;
    uint32_t resume;
  };
  static const Entry kEntries[] = {
      {"EngineInit", 0x0001C0F0u, 6, 0x0001C0F6u},   // push ebp; mov ebp,esp; sub esp,0x3c
      {"MenuMgrCtor", 0x0001EE50u, 8, 0x0001EE58u},  // mov eax,ecx; mov [eax],<vtable>
      {"LocaleLoad", 0x0001F270u, 6, 0x0001F276u},   // push ebp; mov ebp,esp; sub esp,0x4c
      {"PusChunk", 0x000FFDF0u, 9, 0x000FFDF9u},     // push ebp; mov ebp,esp; sub esp,0x22c
      {"MapInsert", 0x00107930u, 6, 0x00107936u},    // push ebp; mov ebp,esp; push esi
      {"MapLookup", 0x00107980u, 6, 0x00107986u},    // push ebp; mov ebp,esp; sub esp,0x14
      {"HashAlt", 0x001075C0u, 5, 0x001075C5u},      // push ebp; mov ebp,esp; push esi; push edi
  };
  for (const Entry& entry : kEntries) {
    hook_entry(entry.name, entry.va, entry.copy_len, entry.resume);
  }
  hook_vtable_slot("MenuMgrInit", 0x003C9804u, 0x0001F340u);
}

void restore_probes() {
  for (size_t i = 0; i < g_hook_count; ++i) {
    Hook& hook = g_hooks[i];
    if (!hook.active) {
      continue;
    }
    if (hook.kind == Kind::kSlot) {
      DWORD old_protect = 0;
      if (MakeWritable(guest::ptr<uint8_t>(hook.va), sizeof(uint32_t), &old_protect)) {
        std::memcpy(guest::ptr<uint32_t>(hook.va), &hook.target, sizeof(hook.target));
        RestoreProtection(guest::ptr<uint8_t>(hook.va), sizeof(uint32_t), old_protect);
        FlushInstructionCache(GetCurrentProcess(), guest::ptr<uint8_t>(hook.va), 4);
      }
    } else {
      uint8_t* const code = guest::ptr<uint8_t>(hook.va);
      DWORD old_protect = 0;
      if (MakeWritable(code, kPageSize, &old_protect)) {
        std::memcpy(code, hook.saved, hook.copy_len);
        RestoreProtection(code, kPageSize, old_protect);
        FlushInstructionCache(GetCurrentProcess(), code, hook.copy_len);
      }
    }
    hook.active = false;
  }
}

void log_probes() {
  for (size_t i = 0; i < g_hook_count; ++i) {
    const Hook& hook = g_hooks[i];
    rt::log_line("[probe] %s %s @%08X entries = %lu", hook.kind == Kind::kSlot ? "slot" : "entry",
                 hook.name, hook.va, static_cast<unsigned long>(g_hits[hook.hit_index]));
  }
  // FUN_000ffda0() returns the address 0x0044D8B8 itself (`return &DAT_0044d8b8`), so
  // the one-shot guard FUN_0001f270 tests is the byte at 0x0044D8C0.
  rt::log_line("[probe] locale guard 0044D8C0 = %u (vtable %08X)",
               static_cast<unsigned>(guest::ref<uint8_t>(0x0044D8C0u)),
               guest::ref<uint32_t>(0x0044D8B8u));
}

}  // namespace rc
