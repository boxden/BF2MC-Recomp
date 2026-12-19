// MMIO emulator - CPU register access and EFLAGS helpers (split from mmio.cpp, EV-0027).
#include "runtime/mmio_internal.h"

#include <cstdio>
#include <cstring>

namespace mmio {
namespace detail {

uint32_t RegGet(CONTEXT* context, int index) {
  switch (index & 7) {
    case 0: return context->Eax;
    case 1: return context->Ecx;
    case 2: return context->Edx;
    case 3: return context->Ebx;
    case 4: return context->Esp;
    case 5: return context->Ebp;
    case 6: return context->Esi;
    default: return context->Edi;
  }
}

void RegSet(CONTEXT* context, int index, uint32_t value) {
  switch (index & 7) {
    case 0: context->Eax = value; break;
    case 1: context->Ecx = value; break;
    case 2: context->Edx = value; break;
    case 3: context->Ebx = value; break;
    case 4: context->Esp = value; break;
    case 5: context->Ebp = value; break;
    case 6: context->Esi = value; break;
    default: context->Edi = value; break;
  }
}

uint32_t RegGet8(CONTEXT* context, int index) {
  if (index < 4) {
    return RegGet(context, index) & 0xFFu;
  }
  return (RegGet(context, index - 4) >> 8) & 0xFFu;
}

void RegSet8(CONTEXT* context, int index, uint32_t value) {
  if (index < 4) {
    RegSet(context, index, (RegGet(context, index) & ~0xFFu) | (value & 0xFFu));
  } else {
    const uint32_t old = RegGet(context, index - 4);
    RegSet(context, index - 4, (old & ~0xFF00u) | ((value & 0xFFu) << 8));
  }
}

uint32_t RegGet16(CONTEXT* context, int index) {
  return RegGet(context, index) & 0xFFFFu;
}

void RegSet16(CONTEXT* context, int index, uint32_t value) {
  RegSet(context, index, (RegGet(context, index) & ~0xFFFFu) | (value & 0xFFFFu));
}

uint32_t MaskBits(uint32_t value, int bits) {
  return bits == 8 ? value & 0xFFu : bits == 16 ? value & 0xFFFFu : value;
}

uint32_t ParityBit(uint32_t value) {
  value ^= value >> 4;
  value ^= value >> 2;
  value ^= value >> 1;
  return (~value) & 1u;
}

// Flags after a logic op (AND/OR/XOR/TEST): CF=OF=0, SF/ZF/PF from the result.
void SetLogicFlags(CONTEXT* context, uint32_t result, int bits) {
  const uint32_t sign = bits == 8 ? 0x80u : bits == 16 ? 0x8000u : 0x80000000u;
  uint32_t flags = context->EFlags & ~0x8D5u;
  if ((result & sign) != 0) flags |= 0x80u;
  if (MaskBits(result, bits) == 0) flags |= 0x40u;
  if (ParityBit(result & 0xFFu) != 0) flags |= 0x04u;
  context->EFlags = flags;
}

void SetAddFlags(CONTEXT* context, uint32_t a, uint32_t b, uint32_t result,
                 int bits = 32) {
  const uint32_t sign = bits == 8 ? 0x80u : bits == 16 ? 0x8000u : 0x80000000u;
  uint32_t flags = context->EFlags & ~0x8D5u;
  if (result < a) flags |= 0x01u;
  if (((a ^ result) & (b ^ result) & sign) != 0) flags |= 0x800u;
  if ((result & sign) != 0) flags |= 0x80u;
  if (MaskBits(result, bits) == 0) flags |= 0x40u;
  if (ParityBit(result & 0xFFu) != 0) flags |= 0x04u;
  context->EFlags = flags;
}

void SetSubFlags(CONTEXT* context, uint32_t a, uint32_t b, uint32_t result,
                 int bits = 32) {
  const uint32_t sign = bits == 8 ? 0x80u : bits == 16 ? 0x8000u : 0x80000000u;
  uint32_t flags = context->EFlags & ~0x8D5u;
  if (a < b) flags |= 0x01u;
  if (((a ^ b) & (a ^ result) & sign) != 0) flags |= 0x800u;
  if ((result & sign) != 0) flags |= 0x80u;
  if (MaskBits(result, bits) == 0) flags |= 0x40u;
  if (ParityBit(result & 0xFFu) != 0) flags |= 0x04u;
  context->EFlags = flags;
}

}  // namespace detail
}  // namespace mmio
