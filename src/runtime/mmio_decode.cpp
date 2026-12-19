// MMIO emulator - guest instruction decode for MMIO operands (split from mmio.cpp, EV-0027).
#include "runtime/mmio_internal.h"

#include <cstdio>
#include <cstring>

namespace mmio {
namespace detail {

uint32_t ReadU32(const uint8_t* p) {
  uint32_t value = 0;
  std::memcpy(&value, p, sizeof(value));
  return value;
}


// Memory operand of a ModRM instruction, resolved to a guest address. The DSound
// driver reaches the AC'97 block through several addressing forms -- disp32 only
// (0xFEC00130), [edx*2 + disp32] (0x3BDE55) and [ecx + disp32] (0x3BE551) -- so
// the effective address is computed from the registers instead of pattern
// matching each encoding.
bool DecodeMemOperand(const uint8_t* p, CONTEXT* context, MemInsn* out) {
  uint32_t pos = 0;
  int bits = 32;
  if (p[0] == 0x66) {  // operand-size override
    bits = 16;
    pos = 1;
  }
  uint16_t opcode = p[pos];
  if (opcode == 0x0F) {
    const uint8_t second = p[pos + 1];
    if (second != 0xB6 && second != 0xB7) {
      return false;
    }
    bits = second == 0xB6 ? 8 : 16;
    opcode = static_cast<uint16_t>(0x0F00u | second);
    ++pos;
  } else if (opcode == 0x88 || opcode == 0x8A || opcode == 0xC6 || opcode == 0xF6) {
    bits = 8;  // mov r/m8,r8 / mov r8,r/m8 / mov r/m8,imm8 / test r/m8,imm8
  }
  const uint8_t modrm = p[pos + 1];
  const int mod = modrm >> 6;
  const int rm = modrm & 7;
  uint32_t ea = 0;
  uint32_t length = 0;

  if (rm == 4) {  // SIB follows
    const uint8_t sib = p[pos + 2];
    const int index = (sib >> 3) & 7;
    const uint32_t scale = 1u << (sib >> 6);
    const int base = sib & 7;
    // base=101 with mod=00 means "no base register, disp32 only".
    const bool no_base = (mod == 0 && base == 5);
    const uint32_t base_value = no_base ? 0 : RegGet(context, base);
    const uint32_t index_value =
        index == 4 ? 0 : RegGet(context, index) * scale;
    const uint32_t disp_size = no_base ? 4 : (mod == 1 ? 1 : mod == 2 ? 4 : 0);
    const uint8_t* disp_ptr = p + pos + 3;
    uint32_t disp = 0;
    if (disp_size == 4) {
      disp = ReadU32(disp_ptr);
    } else if (disp_size == 1) {
      disp = static_cast<uint32_t>(
          static_cast<int32_t>(static_cast<int8_t>(disp_ptr[0])));
    }
    ea = base_value + index_value + disp;
    length = pos + 3 + disp_size;
  } else if (mod == 0 && rm == 5) {  // disp32 only
    ea = ReadU32(p + pos + 2);
    length = pos + 6;
  } else {
    const uint32_t base_value = RegGet(context, rm);
    const uint32_t disp_size = mod == 1 ? 1 : mod == 2 ? 4 : 0;
    const uint8_t* disp_ptr = p + pos + 2;
    uint32_t disp = 0;
    if (disp_size == 4) {
      disp = ReadU32(disp_ptr);
    } else if (disp_size == 1) {
      disp = static_cast<uint32_t>(
          static_cast<int32_t>(static_cast<int8_t>(disp_ptr[0])));
    }
    ea = base_value + disp;
    length = pos + 2 + disp_size;
  }

  out->opcode = opcode;
  out->reg = (modrm >> 3) & 7;
  out->ea = ea;
  out->length = length;
  out->imm_pos = length;
  out->bits = bits;
  return true;
}

bool Fail(CONTEXT* context, const char* what) {
  rt::log_line("[mmio] unrecognised access: %s (eip=%08X)", what,
               static_cast<uint32_t>(context->Eip));
  return false;
}

}  // namespace detail
}  // namespace mmio
