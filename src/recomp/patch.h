#pragma once
// Patch layer for recompiled functions (EV-0249).
//
// A reconstruction replaces one guest function in the in-memory image with a
// 5-byte `jmp rel32` to a host stub that reproduces the original calling
// convention before entering the C++ translation:
//
//   * `kCdecl`     — every argument is already on the stack, so the stub is a
//                    plain jump; the caller pops them, as before.
//   * `kThiscall1` — the object is in ECX and one argument is on the stack with
//                    the callee popping it (`ret 4`). The C++ translation takes
//                    the object in ECX and the argument in EDX (`__fastcall`), so
//                    the stub moves `[esp+4]` to EDX, calls the translation and
//                    returns with `ret 4`, so the argument stays on the stack for
//                    the whole frame and is popped exactly like the original did.
//   * `kThiscall0` — the object is in ECX and there is no stack argument at all,
//                    so, like `kCdecl`, the jump alone is the adapter.
//   * `kFastcall1` — the object is in ECX, the first argument in EDX and one more
//                    argument on the stack, with the caller popping it (plain
//                    `ret`). The C++ translation takes `(self, a, b)` as
//                    `__cdecl`, so the stub copies ECX/EDX, pushes `[esp+4]` and
//                    the two registers under it, calls the translation, drops the
//                    three words it pushed and returns plain: the guest caller
//                    then pops the word it left, exactly as before.
//   * `kFastcall2..10` — the MSVC fastcall member shape: ECX = this, EDX = first
//                    argument and N stack words the callee pops (`ret 4N`). The
//                    `__cdecl` translation takes `(self, arg_edx, a1..aN)`; the
//                    stub pushes the stack words from the last to the first, then
//                    EDX and ECX, calls the translation, drops the words it pushed
//                    and returns with `ret 4N`, cleaning the guest frame the same
//                    way the original epilogue did (EV-7065).
//
// The patch is installed only when the image bytes still match the recorded
// CRC-32 of the original, and the overwritten bytes are kept so `restore()` can
// put the image back exactly.

#include <cstddef>
#include <cstdint>

#include "recomp/recomp.h"

namespace rc {

struct Patch {
  uint32_t va = 0;       // guest entry point that now holds the jump
  uint32_t stub = 0;     // host stub the jump lands in
  uint8_t saved[5] = {}; // original bytes overwritten by the jump
  bool active = false;
};

// How many reconstructions the static patch table can hold. The stand installs every
// one of them in one run and fails when the count does not come back, so a table that
// is too small reads as "N probes not installed" instead of what it is. 2048 was the
// budget from EV-0394 until the deleting-destructor crop took the set past it.
// The draft-pool wave takes the set past 8 192 patchable bodies (8 187 at EV-9833, 5 slots
// left); 32 768 leaves room for the remaining pool and costs 768 KB of static storage.
inline constexpr size_t kPatchCapacity = 32768;

// Installs `fn` over its guest VA. `target` is the C++ translation and must match
// `fn.abi`. Returns false (and leaves the image untouched) when the function is
// shorter than the jump, when the image bytes contradict `fn.crc32`, or when the
// page cannot be made writable.
bool install(const Function& fn, void* target);

// Walks rc::kFunctions[] and installs every reconstruction. Returns how many were
// installed; failures are logged with their reason.
size_t install_all();

// Restores every installed patch (original bytes back in place).
void restore_all();

size_t installed_count();
const Patch* patches();

// EV-0271: installs the three CRT heap translations that are kept out of rc::kFunctions
// while the live fault on their patched entries is open (TODO.md). Only the differential
// stand and `RCF_HEAP_PATCH=1` use them, so every probe still exercises its translation.
// Returns how many were installed.
size_t install_heap_diagnostics();

// How many reconstructions the layer can install at all: a body shorter than the
// 5-byte jump cannot be replaced in place. 0x0007c260 is a 4-byte getter, so it is
// verified by the differential stand instead (EV-0251).
size_t patchable_count();

// Entry counters are diagnostic only: with them on, each stub gets a 9-byte
// preamble (`push eax; mov eax,<counter>; inc [eax]; pop eax`) that bumps a host
// counter, which is how a live acceptance proves the translation ran (EV-0257).
// They are off by default so a normal `--recomp` run enters the minimal stub.
void enable_hit_counters(bool enabled);

// How many times the patched entry point has been entered (0 when counters are off
// or the function was never called). Counts entries through the patched VA only:
// an internal C++ call from another translation does not pass the stub.
uint32_t patch_hits(size_t index);

// Logs `[recomp] hits <name> @<va> = <n>` for every installed patch.
void log_hits();

}  // namespace rc
