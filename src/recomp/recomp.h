#pragma once
// Recompiled-code contract (EV-0245, source_code/06_recomp/recomp_pipeline.md).
//
// A "recompiled" function is a 1:1 C++ translation of one guest function whose
// original machine code is kept next to it, byte for byte, as `kOrigNN`. The
// embedded array is checked twice:
//   * at compile time  — `static_assert` on sizeof and on rc::crc32() catches any
//     edit that no longer matches the recorded code;
//   * by the toolchain — `python tools/scripts/recomp.py check` compares every
//     embedded array with game/Default.xbe (SHA-256 over the same VA and size).
// A translation that does not reproduce the original's observable behaviour is
// therefore pinned to the bytes it claims to replace.
//
// Conventions (AGENTS.md §6): guest memory is reached only through guest::ptr/
// guest::ref with a uint32_t guest_va; no raw pointers, no exceptions, no RTTI.

#include <cstddef>
#include <cstdint>

#include "runtime/guest_memory.h"

namespace rc {

// Bitwise CRC-32 (poly 0xEDB88320), usable in constant expressions so the
// original byte arrays can be pinned at compile time.
constexpr uint32_t crc32(const uint8_t* data, size_t size, uint32_t seed = 0xFFFFFFFFu) {
  uint32_t c = seed;
  for (size_t i = 0; i < size; ++i) {
    c ^= data[i];
    for (int bit = 0; bit < 8; ++bit) {
      c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
  }
  return c ^ 0xFFFFFFFFu;
}

template <size_t N>
constexpr uint32_t crc32(const uint8_t (&data)[N]) {
  return crc32(data, N);
}

// Calling convention of the original, which the patch layer must reproduce
// before entering the C++ translation (src/recomp/patch.cpp).
enum class Abi : uint8_t {
  kCdecl = 0,      // arguments on the stack, caller pops: a direct jump works
  kThiscall1 = 1,  // ECX = this + one stack argument, callee pops (`ret 4`)
  kThiscall0 = 2,  // ECX = this, no stack argument, plain `ret`: a direct jump works
  kThiscall2 = 3,  // ECX = this + two stack arguments, callee pops (`ret 8`)
  kThiscall3 = 4,  // ECX = this + three stack arguments, callee pops (`ret 0xC`)
  kThiscall4 = 6,  // ECX = this + four stack arguments, callee pops (`ret 0x10`)
  // The wider arities are the same shape, one `ret 4n` each; the enum stays
  // explicit because the underlying values are not contiguous.
  kThiscall5 = 8,   // `ret 0x14`
  kThiscall6 = 9,   // `ret 0x18`
  kThiscall7 = 10,  // `ret 0x1C`
  kThiscall8 = 11,  // `ret 0x20`
  kThiscall9 = 12,  // `ret 0x24`
  kThiscall10 = 13, // `ret 0x28`
  // For the `kThiscallN` values the translation takes `(self, a[, b[, c]])` as
  // __cdecl and the stub re-pushes the arguments, so no compiler cleanup convention
  // is assumed.
  kStdcall = 5,    // arguments on the stack, the callee pops (`ret 4n`): the C++
  // translation is itself `__stdcall`, so, like `kCdecl`, a direct jump is the whole
  // adapter — the callee's own epilogue pops the arguments.
  kFastcall1 = 7,  // ECX = this + EDX = argument + one stack argument, plain `ret`
  // (the caller pops): EV-0364. The translation takes `(self, a, b)` as `__cdecl` and
  // the stub copies ECX/EDX and pushes the stack word, so the guest caller's own
  // cleanup sees the stack it left.
  // The MSVC fastcall shape the compiler itself emits for a member with stack
  // arguments: ECX = this, EDX = first argument, N-1 stack words, callee pops
  // (`ret 4N`). The translation takes `(self, arg_edx, a1..aN)` as `__cdecl` and the
  // stub re-pushes ECX, EDX and the N stack words, so the callee's own `ret 4N`
  // still cleans the guest frame (EV-7065).
  kFastcall2 = 14,  // ECX + EDX + 2 stack words, `ret 0x8`
  kFastcall3 = 15,  // `ret 0xC`
  kFastcall4 = 16,  // `ret 0x10`
  kFastcall5 = 17,  // `ret 0x14`
  kFastcall6 = 18,  // `ret 0x18`
  kFastcall7 = 19,  // `ret 0x1C`
  kFastcall8 = 20,  // `ret 0x20`
  kFastcall9 = 21,  // `ret 0x24`
  kFastcall10 = 22, // `ret 0x28`
};

// Description of one reconstructed function.
struct Function {
  const char* name;    // C++ symbol (RCF_<Module>_<Function>)
  uint32_t va;         // guest VA of the original entry point
  uint32_t size;       // original body size in bytes
  uint32_t crc32;      // rc::crc32 of the original bytes
  const char* ev;      // evidence entry that proves the translation
  Abi abi;             // calling convention the stub has to reproduce
};

// One registry slot: the record plus the host implementation it describes.
struct Entry {
  const Function* info;
  void* target;
};

// Registry of every reconstruction (src/recomp/functions/registry.cpp).
extern const Entry kFunctions[];
extern const size_t kFunctionCount;

// EV-0271: translations that are not installed by default while the live fault on the
// patched heap entries is open (TODO.md). Only `RCF_HEAP_PATCH=1` installs them.
extern const Entry kHeapDiagnosticFunctions[];
extern const size_t kHeapDiagnosticCount;

}  // namespace rc
