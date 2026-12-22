// Host stubs that call an untranslated guest `__thiscall` (EV-0265).
//
// A stub is built once per (va, args, kind) and reused. The earlier cache held 32 entries and
// stopped recording once it was full, so every later call for an already-known entry still
// went through `VirtualAlloc`, which reserves a whole 64 KB region per stub; the stand ran the
// same guest entry hundreds of times and burnt the address space until `VirtualAlloc` answered
// null, after which the null `entry` was called and the process died on an execute fault at
// address 0 with nothing naming the cause (EV-0415). Stubs now come from pages bump-allocated
// inside one reservation and the lookup is a hash table that always records, so a repeated
// call costs one probe and the pool grows by 64 KB only when it runs out.
#include "recomp/guest_call.h"

#include <windows.h>

#include <cstdio>
#include <cstring>

namespace rc {
namespace {

constexpr size_t kStubBytes = 64;
constexpr size_t kStubsPerPage = 0x10000 / kStubBytes;  // 1024
constexpr size_t kMaxStubPages = 64;                    // 65 536 stubs, 4 MB of image
// At most kMaxStubPages * kStubsPerPage stubs can ever be created, so a table twice that
// size can never fill. The old 4096-slot table capped linear probing at 32 steps: with ~75 %
// load one cluster could exceed that limit and a pair already in the pool was reported as
// missing (`[guest-call] no stub`), which made an Effect row fault on the original side as
// soon as another translated body added a few more stubs.
constexpr size_t kSlotCount = kMaxStubPages * kStubsPerPage * 2;  // 131 072, power of two
constexpr size_t kSlotMask = kSlotCount - 1;

struct Stub {
  uint32_t va;
  int args;
  // 0 = __thiscall, 1 = fastcall + one stack word (caller pops), 2 = fastcall, no stack
  // word, 3 = fastcall + `args` stack words the callee pops (`ret 4*args`)
  int kind;
  void* entry;  // nullptr → the slot is free
};

Stub g_slots[kSlotCount];
uint8_t* g_pages[kMaxStubPages];
size_t g_page_count = 0;
size_t g_page_used = kStubsPerPage;  // the first allocation opens the first page

size_t SlotIndex(uint32_t va, int args, int kind) {
  uint32_t hash = va * 2654435761u;
  hash ^= static_cast<uint32_t>(args) * 0x9E3779B9u;
  hash ^= static_cast<uint32_t>(kind) * 0x85EBCA6Bu;
  hash ^= hash >> 15;
  return static_cast<size_t>(hash & kSlotMask);
}

void* AllocStub() {
  if (g_page_used == kStubsPerPage) {
    if (g_page_count == kMaxStubPages) {
      return nullptr;
    }
    void* const page =
        VirtualAlloc(nullptr, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (page == nullptr) {
      return nullptr;
    }
    g_pages[g_page_count++] = static_cast<uint8_t*>(page);
    g_page_used = 0;
  }
  return g_pages[g_page_count - 1] + kStubBytes * g_page_used++;
}

// `mov ecx,[esp+4]` moves the object into place; then `args` pushes feed the stack
// arguments from last to first — every push shifts the window by four, so the same
// displacement keeps naming the next argument. The guest's own `ret 4n` pops them, so
// the stub only has to return.
void* MakeStub(uint32_t va, int args) {
  auto* const stub = static_cast<uint8_t*>(AllocStub());
  if (stub == nullptr) {
    return nullptr;
  }
  size_t used = 0;
  stub[used++] = 0x8B;  // mov ecx,[esp+4]
  stub[used++] = 0x4C;
  stub[used++] = 0x24;
  stub[used++] = 0x04;
  const uint8_t displacement = static_cast<uint8_t>(4 + 4 * args);  // last argument
  for (int i = 0; i < args; ++i) {
    stub[used++] = 0xFF;  // push dword ptr [esp + displacement]
    stub[used++] = 0x74;
    stub[used++] = 0x24;
    stub[used++] = displacement;
  }
  stub[used++] = 0xE8;  // call va
  const uintptr_t next = reinterpret_cast<uintptr_t>(stub) + used + 4;
  const int32_t call_displacement = static_cast<int32_t>(static_cast<uintptr_t>(va) - next);
  std::memcpy(stub + used, &call_displacement, sizeof(call_displacement));
  used += 4;
  stub[used++] = 0xC3;  // ret
  FlushInstructionCache(GetCurrentProcess(), stub, used);
  return stub;
}

// A guest fastcall (`ECX` + `EDX` + one stack word the caller pops) entered as
// `(self, a, b)`: the two register arguments only have to be moved into place, the stack
// word re-pushed for the guest's `[esp+4]`, and dropped again after the plain `ret`.
void* MakeFastcall1Stub(uint32_t va) {
  auto* const stub = static_cast<uint8_t*>(AllocStub());
  if (stub == nullptr) {
    return nullptr;
  }
  size_t used = 0;
  stub[used++] = 0x8B;  // mov ecx,[esp+4]  (self)
  stub[used++] = 0x4C;
  stub[used++] = 0x24;
  stub[used++] = 0x04;
  stub[used++] = 0x8B;  // mov edx,[esp+8]  (a)
  stub[used++] = 0x54;
  stub[used++] = 0x24;
  stub[used++] = 0x08;
  stub[used++] = 0x8B;  // mov eax,[esp+0xC]  (b)
  stub[used++] = 0x44;
  stub[used++] = 0x24;
  stub[used++] = 0x0C;
  stub[used++] = 0x50;  // push eax — the guest reads it as [esp+4]
  stub[used++] = 0xE8;  // call va
  const uintptr_t next = reinterpret_cast<uintptr_t>(stub) + used + 4;
  const int32_t call_displacement = static_cast<int32_t>(static_cast<uintptr_t>(va) - next);
  std::memcpy(stub + used, &call_displacement, sizeof(call_displacement));
  used += 4;
  stub[used++] = 0x83;  // add esp,4 — the guest's plain `ret` left the word
  stub[used++] = 0xC4;
  stub[used++] = 0x04;
  stub[used++] = 0xC3;  // ret
  FlushInstructionCache(GetCurrentProcess(), stub, used);
  return stub;
}

// `(self, a)`: both register arguments are moved into place and the guest's plain `ret`
// returns straight to the C++ caller; no stack word is touched.
void* MakeFastcall0Stub(uint32_t va) {
  auto* const stub = static_cast<uint8_t*>(AllocStub());
  if (stub == nullptr) {
    return nullptr;
  }
  size_t used = 0;
  stub[used++] = 0x8B;  // mov ecx,[esp+4]  (self)
  stub[used++] = 0x4C;
  stub[used++] = 0x24;
  stub[used++] = 0x04;
  stub[used++] = 0x8B;  // mov edx,[esp+8]  (a)
  stub[used++] = 0x54;
  stub[used++] = 0x24;
  stub[used++] = 0x08;
  stub[used++] = 0xE8;  // call va
  const uintptr_t next = reinterpret_cast<uintptr_t>(stub) + used + 4;
  const int32_t call_displacement = static_cast<int32_t>(static_cast<uintptr_t>(va) - next);
  std::memcpy(stub + used, &call_displacement, sizeof(call_displacement));
  used += 4;
  stub[used++] = 0xC3;  // ret
  FlushInstructionCache(GetCurrentProcess(), stub, used);
  return stub;
}

// `(self, arg_edx, a1..aN)` -> guest `ECX = self`, `EDX = arg_edx`, stack words
// `[esp+4..esp+4N]` that the guest's own `ret 4N` pops. The two register arguments are
// loaded before any push (the pushes move ESP); each `push [esp+disp]` shifts the window
// by four, so one displacement walks the words from the last to the first. Size is
// 14 + 5*args bytes, which is exactly the 64-byte slot at args = 10.
void* MakeFastcallNStub(uint32_t va, int args) {
  auto* const stub = static_cast<uint8_t*>(AllocStub());
  if (stub == nullptr) {
    return nullptr;
  }
  size_t used = 0;
  stub[used++] = 0x8B;  // mov ecx,[esp+4]  (self)
  stub[used++] = 0x4C;
  stub[used++] = 0x24;
  stub[used++] = 0x04;
  stub[used++] = 0x8B;  // mov edx,[esp+8]  (arg_edx)
  stub[used++] = 0x54;
  stub[used++] = 0x24;
  stub[used++] = 0x08;
  const uint8_t displacement = static_cast<uint8_t>(0x0C + 4 * (args - 1));  // aN
  for (int i = 0; i < args; ++i) {
    stub[used++] = 0x8B;  // mov eax,[esp + displacement]
    stub[used++] = 0x44;
    stub[used++] = 0x24;
    stub[used++] = displacement;
    stub[used++] = 0x50;  // push eax
  }
  stub[used++] = 0xE8;  // call va
  const uintptr_t next = reinterpret_cast<uintptr_t>(stub) + used + 4;
  const int32_t call_displacement = static_cast<int32_t>(static_cast<uintptr_t>(va) - next);
  std::memcpy(stub + used, &call_displacement, sizeof(call_displacement));
  used += 4;
  stub[used++] = 0xC3;  // ret — the guest's `ret 4N` already cleaned its frame
  FlushInstructionCache(GetCurrentProcess(), stub, used);
  return stub;
}

// Answers nullptr only when the pool is exhausted, and then only after saying so: a caller that
// ignores the null calls address 0, and that fault names nothing at all.
void* Lookup(uint32_t va, int args, int kind) {
  const size_t start = SlotIndex(va, args, kind);
  for (size_t probe = 0; probe < kSlotCount; ++probe) {
    Stub& slot = g_slots[(start + probe) & kSlotMask];
    if (slot.entry == nullptr) {
      void* const entry = kind == 0   ? MakeStub(va, args)
                            : kind == 1 ? MakeFastcall1Stub(va)
                            : kind == 2 ? MakeFastcall0Stub(va)
                                        : MakeFastcallNStub(va, args);
      if (entry == nullptr) {
        break;
      }
      slot = Stub{va, args, kind, entry};
      return entry;
    }
    if (slot.va == va && slot.args == args && slot.kind == kind) {
      return slot.entry;
    }
  }
  std::fprintf(stderr, "[guest-call] no stub for va=%08X args=%d kind=%d (pages=%zu)\n", va, args,
               kind, g_page_count);
  std::fflush(stderr);
  return nullptr;
}

}  // namespace

Thiscall0Entry guest_thiscall0(uint32_t va) {
  return reinterpret_cast<Thiscall0Entry>(Lookup(va, 0, 0));
}

Thiscall1Entry guest_thiscall1(uint32_t va) {
  return reinterpret_cast<Thiscall1Entry>(Lookup(va, 1, 0));
}

Thiscall2Entry guest_thiscall2(uint32_t va) {
  return reinterpret_cast<Thiscall2Entry>(Lookup(va, 2, 0));
}

Thiscall3Entry guest_thiscall3(uint32_t va) {
  return reinterpret_cast<Thiscall3Entry>(Lookup(va, 3, 0));
}

Thiscall4Entry guest_thiscall4(uint32_t va) {
  return reinterpret_cast<Thiscall4Entry>(Lookup(va, 4, 0));
}

Thiscall5Entry guest_thiscall5(uint32_t va) {
  return reinterpret_cast<Thiscall5Entry>(Lookup(va, 5, 0));
}

Thiscall6Entry guest_thiscall6(uint32_t va) {
  return reinterpret_cast<Thiscall6Entry>(Lookup(va, 6, 0));
}

Thiscall7Entry guest_thiscall7(uint32_t va) {
  return reinterpret_cast<Thiscall7Entry>(Lookup(va, 7, 0));
}

Thiscall8Entry guest_thiscall8(uint32_t va) {
  return reinterpret_cast<Thiscall8Entry>(Lookup(va, 8, 0));
}

Thiscall9Entry guest_thiscall9(uint32_t va) {
  return reinterpret_cast<Thiscall9Entry>(Lookup(va, 9, 0));
}

Thiscall10Entry guest_thiscall10(uint32_t va) {
  return reinterpret_cast<Thiscall10Entry>(Lookup(va, 10, 0));
}

Fastcall0Entry guest_fastcall0(uint32_t va) {
  return reinterpret_cast<Fastcall0Entry>(Lookup(va, 0, 2));
}

Fastcall1Entry guest_fastcall1(uint32_t va) {
  return reinterpret_cast<Fastcall1Entry>(Lookup(va, 1, 1));
}

Fastcall2Entry guest_fastcall2(uint32_t va) {
  return reinterpret_cast<Fastcall2Entry>(Lookup(va, 2, 3));
}

Fastcall3Entry guest_fastcall3(uint32_t va) {
  return reinterpret_cast<Fastcall3Entry>(Lookup(va, 3, 3));
}

Fastcall4Entry guest_fastcall4(uint32_t va) {
  return reinterpret_cast<Fastcall4Entry>(Lookup(va, 4, 3));
}

Fastcall5Entry guest_fastcall5(uint32_t va) {
  return reinterpret_cast<Fastcall5Entry>(Lookup(va, 5, 3));
}

Fastcall6Entry guest_fastcall6(uint32_t va) {
  return reinterpret_cast<Fastcall6Entry>(Lookup(va, 6, 3));
}

Fastcall7Entry guest_fastcall7(uint32_t va) {
  return reinterpret_cast<Fastcall7Entry>(Lookup(va, 7, 3));
}

Fastcall8Entry guest_fastcall8(uint32_t va) {
  return reinterpret_cast<Fastcall8Entry>(Lookup(va, 8, 3));
}

Fastcall9Entry guest_fastcall9(uint32_t va) {
  return reinterpret_cast<Fastcall9Entry>(Lookup(va, 9, 3));
}

Fastcall10Entry guest_fastcall10(uint32_t va) {
  return reinterpret_cast<Fastcall10Entry>(Lookup(va, 10, 3));
}

}  // namespace rc
