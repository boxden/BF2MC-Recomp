// Patch layer for recompiled guest functions (EV-0249).
#include "recomp/patch.h"

#include <windows.h>

#include <cstring>

#include "runtime/guest_memory.h"
#include "runtime/log.h"

namespace rc {
namespace {

// One slot per translation plus room to grow: the table is static, so the whole
// reconstruction set has to fit here (a full table silently leaves functions
// unpatched and the self-check then reports them). 256 was the whole budget for
// EV-0249..EV-0393 and ran out at EV-0394, when the set passed it (258 patchable
// entries: `install_all` reported "patch table full" for the last two). The budget
// lives in the header as `rc::kPatchCapacity` so the stand can name it.
constexpr size_t kMaxPatches = kPatchCapacity;
constexpr size_t kJumpSize = 5;  // E9 rel32
constexpr size_t kStubSize = 64;

constexpr size_t kPageSize = 0x1000;

Patch g_patches[kMaxPatches];
// Entry counters, one per patch. They live in the host image's data (always
// writable) rather than in the stub page, so the stub's increment cannot depend on
// how the guest range happens to be mapped (EV-0257).
uint32_t g_hits[kMaxPatches];
bool g_count_hits = false;
size_t g_count = 0;

// Writes `jmp rel32` at `at` so that execution continues at `target`.
void EmitJump(uint8_t* at, uintptr_t target) {
  const uintptr_t next = reinterpret_cast<uintptr_t>(at) + kJumpSize;
  const int32_t displacement = static_cast<int32_t>(target - next);
  at[0] = 0xE9;
  std::memcpy(at + 1, &displacement, sizeof(displacement));
}

// Appends `call rel32` to `target` and returns the new length.
size_t EmitCall(uint8_t* stub, size_t used, uintptr_t target) {
  stub[used++] = 0xE8;
  const uintptr_t next = reinterpret_cast<uintptr_t>(stub) + used + 4;
  const int32_t displacement = static_cast<int32_t>(target - next);
  std::memcpy(stub + used, &displacement, sizeof(displacement));
  return used + 4;
}

// Adapter for a `__thiscall` whose `args` arguments the callee pops (`ret 4n`): the
// guest's own `call` left the object in ECX and the arguments on its stack, so they are
// re-pushed on top of `self` for a plain `__cdecl(self, a, b, ...)` translation. Each
// push shifts the stack window by four, so one displacement names every argument in
// turn. Then those pushes are undone and the caller's arguments are popped with
// `ret 4n`, so no compiler cleanup convention is assumed.
size_t EmitStackArgsStub(uint8_t* stub, size_t used, uintptr_t target, int args) {
  const uint8_t displacement = static_cast<uint8_t>(4 + 4 * (args - 1));  // last argument
  for (int i = 0; i < args; ++i) {
    stub[used++] = 0xFF;  // push dword ptr [esp + displacement]
    stub[used++] = 0x74;
    stub[used++] = 0x24;
    stub[used++] = displacement;
  }
  stub[used++] = 0x51;  // push ecx  (self)
  used = EmitCall(stub, used, target);
  stub[used++] = 0x83;  // add esp,4 + 4*args
  stub[used++] = 0xC4;
  stub[used++] = static_cast<uint8_t>(4 * (args + 1));
  stub[used++] = 0xC2;  // ret 4*args
  stub[used++] = static_cast<uint8_t>(4 * args);
  stub[used++] = 0x00;
  return used;
}

// Adapter for the MSVC fastcall shape: ECX = self, EDX = first argument and `args`
// stack words the callee pops (`ret 4*args`). The guest frame already holds the stack
// words at `[esp+4..esp+4*args]`; each `push [esp+4*args]` shifts the window by four,
// so the same displacement walks them from the last to the first, then EDX and ECX are
// pushed, giving the `__cdecl(self, arg_edx, a1..aN)` translation its frame. After the
// call the pushed words are dropped and `ret 4*args` cleans the guest's own arguments,
// exactly like the original's epilogue. `args` <= 10 so the stub fits the 64-byte slot
// (4*args + 13 bytes, plus the optional 11-byte counter preamble).
size_t EmitFastcallArgsStub(uint8_t* stub, size_t used, uintptr_t target, int args) {
  const uint8_t displacement = static_cast<uint8_t>(4 * args);
  for (int i = 0; i < args; ++i) {
    stub[used++] = 0xFF;  // push dword ptr [esp + 4*args]
    stub[used++] = 0x74;
    stub[used++] = 0x24;
    stub[used++] = displacement;
  }
  stub[used++] = 0x52;  // push edx  (first argument)
  stub[used++] = 0x51;  // push ecx  (self)
  used = EmitCall(stub, used, target);
  stub[used++] = 0x83;  // add esp,4*(args + 2)
  stub[used++] = 0xC4;
  stub[used++] = static_cast<uint8_t>(4 * (args + 2));
  stub[used++] = 0xC2;  // ret 4*args
  stub[used++] = static_cast<uint8_t>(4 * args);
  stub[used++] = 0x00;
  return used;
}

// Builds the ABI adapter in front of the C++ translation and returns its length.
size_t BuildStub(uint8_t* stub, Abi abi, uintptr_t target, uint32_t counter_va) {
  size_t used = 0;
  if (counter_va != 0) {
    // Diagnostic preamble: push eax; mov eax,<counter>; inc [eax]; pop eax. EAX is
    // preserved and no flags matter across a call; the counter itself is host
    // memory (g_hits). The body has to follow *contiguously* — there is no jump in
    // between, so any padding would be executed as instructions.
    stub[used++] = 0x50;
    stub[used++] = 0xB8;
    std::memcpy(stub + used, &counter_va, sizeof(counter_va));
    used += 4;
    stub[used++] = 0xFF;
    stub[used++] = 0x00;
    stub[used++] = 0x58;
  }
  if (abi == Abi::kThiscall1) {
    // mov edx,[esp+4] — the original's stack argument becomes the second
    // __fastcall register (ECX already holds the object).
    stub[used++] = 0x8B;
    stub[used++] = 0x54;
    stub[used++] = 0x24;
    stub[used++] = 0x04;
    // call target; ret 4 — the argument stays on the stack for the whole call
    // (so the callee sees a normal frame) and is then popped exactly like the
    // original's own `ret 4` epilogue.
    used = EmitCall(stub, used, target);
    stub[used++] = 0xC2;
    stub[used++] = 0x04;
    stub[used++] = 0x00;
    return used;
  }
  if (abi == Abi::kThiscall2) {
    return EmitStackArgsStub(stub, used, target, 2);
  }
  if (abi == Abi::kThiscall3) {
    return EmitStackArgsStub(stub, used, target, 3);
  }
  if (abi == Abi::kThiscall4) {
    return EmitStackArgsStub(stub, used, target, 4);
  }
  // Five and up are the same adapter one push wider; the widest the 64-byte slot
  // holds is ten (`ret 0x28`, 53 bytes). Anything beyond is refused in recomp.py,
  // not silently truncated here.
  if (abi == Abi::kThiscall5) {
    return EmitStackArgsStub(stub, used, target, 5);
  }
  if (abi == Abi::kThiscall6) {
    return EmitStackArgsStub(stub, used, target, 6);
  }
  if (abi == Abi::kThiscall7) {
    return EmitStackArgsStub(stub, used, target, 7);
  }
  if (abi == Abi::kThiscall8) {
    return EmitStackArgsStub(stub, used, target, 8);
  }
  if (abi == Abi::kThiscall9) {
    return EmitStackArgsStub(stub, used, target, 9);
  }
  if (abi == Abi::kThiscall10) {
    return EmitStackArgsStub(stub, used, target, 10);
  }
  if (abi == Abi::kFastcall1) {
    // mov eax,[esp+4] — the original's stack argument; then push it together with
    // EDX and ECX, so the __cdecl translation sees `(self, a, b)` in the usual
    // order. The original's plain `ret` leaves the guest stack word to its caller,
    // so after the body the stub only has to drop the three words it pushed.
    stub[used++] = 0x8B;
    stub[used++] = 0x44;
    stub[used++] = 0x24;
    stub[used++] = 0x04;
    stub[used++] = 0x50;  // push eax  (stack argument)
    stub[used++] = 0x52;  // push edx  (argument)
    stub[used++] = 0x51;  // push ecx  (self)
    used = EmitCall(stub, used, target);
    stub[used++] = 0x83;  // add esp,0xC
    stub[used++] = 0xC4;
    stub[used++] = 0x0C;
    stub[used++] = 0xC3;  // ret — the guest caller pops its own word
    return used;
  }
  if (abi == Abi::kFastcall2) {
    return EmitFastcallArgsStub(stub, used, target, 2);
  }
  if (abi == Abi::kFastcall3) {
    return EmitFastcallArgsStub(stub, used, target, 3);
  }
  if (abi == Abi::kFastcall4) {
    return EmitFastcallArgsStub(stub, used, target, 4);
  }
  if (abi == Abi::kFastcall5) {
    return EmitFastcallArgsStub(stub, used, target, 5);
  }
  if (abi == Abi::kFastcall6) {
    return EmitFastcallArgsStub(stub, used, target, 6);
  }
  if (abi == Abi::kFastcall7) {
    return EmitFastcallArgsStub(stub, used, target, 7);
  }
  if (abi == Abi::kFastcall8) {
    return EmitFastcallArgsStub(stub, used, target, 8);
  }
  if (abi == Abi::kFastcall9) {
    return EmitFastcallArgsStub(stub, used, target, 9);
  }
  if (abi == Abi::kFastcall10) {
    return EmitFastcallArgsStub(stub, used, target, 10);
  }
  // kCdecl, kStdcall and kThiscall0 already have their arguments where the C++ callee
  // wants them (stack, or ECX only), so the jump alone is the whole adapter.
  EmitJump(stub + used, target);
  return used + kJumpSize;
}

const char* AbiName(Abi abi) {
  switch (abi) {
    case Abi::kThiscall1:
      return "thiscall1";
    case Abi::kThiscall0:
      return "thiscall0";
    case Abi::kThiscall2:
      return "thiscall2";
    case Abi::kThiscall3:
      return "thiscall3";
    case Abi::kThiscall4:
      return "thiscall4";
    case Abi::kThiscall5:
      return "thiscall5";
    case Abi::kThiscall6:
      return "thiscall6";
    case Abi::kThiscall7:
      return "thiscall7";
    case Abi::kThiscall8:
      return "thiscall8";
    case Abi::kThiscall9:
      return "thiscall9";
    case Abi::kThiscall10:
      return "thiscall10";
    case Abi::kStdcall:
      return "stdcall";
    case Abi::kFastcall1:
      return "fastcall1";
    case Abi::kFastcall2:
      return "fastcall2";
    case Abi::kFastcall3:
      return "fastcall3";
    case Abi::kFastcall4:
      return "fastcall4";
    case Abi::kFastcall5:
      return "fastcall5";
    case Abi::kFastcall6:
      return "fastcall6";
    case Abi::kFastcall7:
      return "fastcall7";
    case Abi::kFastcall8:
      return "fastcall8";
    case Abi::kFastcall9:
      return "fastcall9";
    case Abi::kFastcall10:
      return "fastcall10";
    case Abi::kCdecl:
    default:
      return "cdecl";
  }
}

void MakeWritable(uint32_t va, DWORD* old_protect) {
  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~(kPageSize - 1)));
  VirtualProtect(page, kPageSize, PAGE_EXECUTE_READWRITE, old_protect);
}

}  // namespace

bool install(const Function& fn, void* target) {
  if (g_count >= kMaxPatches) {
    rt::log_line("[recomp] %s not installed: patch table full", fn.name);
    return false;
  }
  if (target == nullptr) {
    rt::log_line("[recomp] %s not installed: no target", fn.name);
    return false;
  }
  if (fn.size < kJumpSize) {
    rt::log_line("[recomp] %s not installed: %u B is shorter than a jmp rel32",
                 fn.name, fn.size);
    return false;
  }
  uint8_t* entry = guest::ptr<uint8_t>(fn.va);
  const uint32_t actual = crc32(entry, fn.size);
  if (actual != fn.crc32) {
    rt::log_line("[recomp] %s not installed: image CRC %08X != recorded %08X "
                 "(already patched or a different build)",
                 fn.name, actual, fn.crc32);
    return false;
  }

  auto* stub = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, kStubSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  if (stub == nullptr) {
    rt::log_line("[recomp] %s not installed: stub allocation failed (err=%lu)",
                 fn.name, GetLastError());
    return false;
  }
  const uint32_t counter_va = g_count_hits
                                  ? static_cast<uint32_t>(
                                        reinterpret_cast<uintptr_t>(&g_hits[g_count]))
                                  : 0;
  const size_t stub_length =
      BuildStub(stub, fn.abi, reinterpret_cast<uintptr_t>(target), counter_va);
  FlushInstructionCache(GetCurrentProcess(), stub, stub_length);

  DWORD old_protect = 0;
  MakeWritable(fn.va, &old_protect);
  Patch& patch = g_patches[g_count];
  patch.va = fn.va;
  patch.stub = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(stub));
  patch.active = true;
  std::memcpy(patch.saved, entry, kJumpSize);
  ++g_count;

  EmitJump(entry, reinterpret_cast<uintptr_t>(stub));
  DWORD ignored = 0;
  MakeWritable(fn.va, &ignored);  // restore the previous protection below
  {
    void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(fn.va & ~(kPageSize - 1)));
    VirtualProtect(page, kPageSize, old_protect, &ignored);
  }
  FlushInstructionCache(GetCurrentProcess(), entry, kJumpSize);
  rt::log_line("[recomp] %s installed @%08X -> stub %08X (abi=%s, %u B, crc=%08X)",
               fn.name, fn.va, patch.stub, AbiName(fn.abi), fn.size, fn.crc32);
  return true;
}

size_t install_all() {
  size_t installed = 0;
  for (size_t i = 0; i < kFunctionCount; ++i) {
    if (install(*kFunctions[i].info, kFunctions[i].target)) {
      ++installed;
    }
  }
  // EV-0271: the heap translations are out of the registry while the live fault on the
  // patched entries is open (TODO.md). RCF_HEAP_PATCH=1 installs them for the
  // investigation, so the fault can be reproduced under the per-operation heap audit.
  if (::GetEnvironmentVariableA("RCF_HEAP_PATCH", nullptr, 0) != 0) {
    installed += install_heap_diagnostics();
  }
  return installed;
}

size_t install_heap_diagnostics() {
  size_t installed = 0;
  for (size_t i = 0; i < kHeapDiagnosticCount; ++i) {
    if (install(*kHeapDiagnosticFunctions[i].info, kHeapDiagnosticFunctions[i].target)) {
      ++installed;
    }
  }
  return installed;
}

void restore_all() {
  for (size_t i = 0; i < g_count; ++i) {
    Patch& patch = g_patches[i];
    if (!patch.active) {
      continue;
    }
    DWORD old_protect = 0;
    MakeWritable(patch.va, &old_protect);
    std::memcpy(guest::ptr<uint8_t>(patch.va), patch.saved, kJumpSize);
    DWORD ignored = 0;
    MakeWritable(patch.va, &ignored);
    {
      void* const page =
          reinterpret_cast<void*>(static_cast<uintptr_t>(patch.va & ~(kPageSize - 1)));
      VirtualProtect(page, kPageSize, old_protect, &ignored);
    }
    FlushInstructionCache(GetCurrentProcess(), guest::ptr<uint8_t>(patch.va), kJumpSize);
    patch.active = false;
    rt::log_line("[recomp] restored @%08X", patch.va);
  }
  g_count = 0;
}

size_t patchable_count() {
  size_t patchable = 0;
  for (size_t i = 0; i < kFunctionCount; ++i) {
    if (kFunctions[i].info->size >= kJumpSize) {
      ++patchable;
    }
  }
  return patchable;
}

size_t installed_count() { return g_count; }

const Patch* patches() { return g_patches; }

void enable_hit_counters(bool enabled) { g_count_hits = enabled; }

uint32_t patch_hits(size_t index) {
  if (!g_count_hits || index >= g_count) {
    return 0;
  }
  return g_hits[index];
}

void log_hits() {
  if (!g_count_hits) {
    return;
  }
  for (size_t i = 0; i < g_count; ++i) {
    const char* name = "?";
    for (size_t k = 0; k < kFunctionCount; ++k) {
      if (kFunctions[k].info->va == g_patches[i].va) {
        name = kFunctions[k].info->name;
      }
    }
    rt::log_line("[recomp] hits %s @%08X = %lu", name, g_patches[i].va,
                 static_cast<unsigned long>(patch_hits(i)));
  }
}

}  // namespace rc
