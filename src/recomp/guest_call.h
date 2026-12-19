#pragma once
// Calling an untranslated guest function from translated C++ (EV-0265).
//
// Guest `__thiscall` keeps its object in ECX and its remaining arguments on the
// stack, and pops them itself. The compiled translation cannot express that, so a
// small runtime stub moves ECX into place, re-pushes the arguments for a plain
// `__cdecl` C++ function and then lets the guest's own epilogue pop them. The stub is
// built once per address and reused; `nullptr` means VirtualAlloc failed.
//
// `guest_fastcall1` (EV-0364) is the one shape where an argument travels in EDX and the
// stack word is left for the caller to pop: the same kind of stub copies ECX/EDX and
// drops the word again after the guest's plain `ret`.

#include <cstdint>

namespace rc {

// Guest `__thiscall` with no stack argument (callee `ret`), as `(self)`. The guest epilogue
// pops nothing, so the stub only has to move ECX and return (EV-0409).
using Thiscall0Entry = uint32_t(__cdecl*)(uint32_t self);

// Guest `__thiscall` with one stack argument (callee `ret 4`), as `(self, a)`.
using Thiscall1Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a);

// Guest `__thiscall` with two stack arguments (callee `ret 8`), as `(self, a, b)`.
using Thiscall2Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b);

// Guest `__thiscall` with three stack arguments (callee `ret 0xC`).
using Thiscall3Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c);

// Guest `__thiscall` with four stack arguments (callee `ret 0x10`).
using Thiscall4Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                          uint32_t d);

// Five to ten stack arguments: the same `(self, ...)` shape, one word wider each
// time. The guest body pops them with its own `ret 4n`, so the translation is plain
// `__cdecl` and the stub re-pushes what the guest call left on the stack.
using Thiscall5Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                          uint32_t d, uint32_t e);
using Thiscall6Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                          uint32_t d, uint32_t e, uint32_t f);
using Thiscall7Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                          uint32_t d, uint32_t e, uint32_t f, uint32_t g);
using Thiscall8Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                          uint32_t d, uint32_t e, uint32_t f, uint32_t g,
                                          uint32_t h);
using Thiscall9Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                          uint32_t d, uint32_t e, uint32_t f, uint32_t g,
                                          uint32_t h, uint32_t i);
using Thiscall10Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                           uint32_t d, uint32_t e, uint32_t f, uint32_t g,
                                           uint32_t h, uint32_t i, uint32_t j);

// Guest fastcall with one stack argument: `ECX = self`, `EDX = a`, one more word on
// the stack and a plain `ret`, so the caller pops it (EV-0364). Called as
// `(self, a, b)`.
using Fastcall1Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a, uint32_t b);

// Guest fastcall with no stack word: `ECX = self`, `EDX = a`, plain `ret`. Called as
// `(self, a)`.
using Fastcall0Entry = uint32_t(__cdecl*)(uint32_t self, uint32_t a);

Thiscall0Entry guest_thiscall0(uint32_t va);
Thiscall1Entry guest_thiscall1(uint32_t va);
Thiscall2Entry guest_thiscall2(uint32_t va);
Thiscall3Entry guest_thiscall3(uint32_t va);
Thiscall4Entry guest_thiscall4(uint32_t va);
Thiscall5Entry guest_thiscall5(uint32_t va);
Thiscall6Entry guest_thiscall6(uint32_t va);
Thiscall7Entry guest_thiscall7(uint32_t va);
Thiscall8Entry guest_thiscall8(uint32_t va);
Thiscall9Entry guest_thiscall9(uint32_t va);
Thiscall10Entry guest_thiscall10(uint32_t va);
Fastcall0Entry guest_fastcall0(uint32_t va);
Fastcall1Entry guest_fastcall1(uint32_t va);

}  // namespace rc
