// EV-0027: emulated Xbox MMIO aperture - fault entry and access dispatch
// (split from mmio.cpp; register/shadow/decode live in mmio_*.cpp).
#include "runtime/mmio_internal.h"

#include <cstdio>
#include <cstring>

namespace mmio {
using namespace detail;

bool in_range(uint32_t va) {
  if (va >= kAliasBase && va < kAliasEnd) {
    return true;
  }
  return va >= kBase && va < kEnd;
}

bool handle_fault(CONTEXT* context, uint32_t fault_va, bool write_access) {
  if (context == nullptr || !in_range(fault_va)) {
    return false;
  }
  const uint8_t* p = reinterpret_cast<const uint8_t*>(
      static_cast<uintptr_t>(context->Eip));
  std::lock_guard<std::mutex> lock(g_mutex);

  // F3 A5: rep movsd into the aperture. The DSound driver uploads its DSP
  // microcode with a memcpy whose destination is the APU DSP RAM window
  // (0x3B89DF, destination 0xFE830B80), so the whole remaining block is stored
  // in the shadow in one pass instead of restarting the instruction.
  if (p[0] == 0xF3 && p[1] == 0xA5) {
    const uint32_t count = context->Ecx;
    const uint32_t src = context->Esi;
    const uint32_t dst = context->Edi;
    const uint64_t end = static_cast<uint64_t>(dst) + count * 4ull;
    if ((context->EFlags & 0x400u) != 0 || end > kEnd) {  // DF=1 is not expected
      return Fail(context, "rep movsd");
    }
    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t from = src + i * 4;
      const uint32_t value =
          in_range(from)
              ? DeviceRead(from)
              : *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(from));
      g_registers[dst + i * 4] = value;
    }
    char text[64];
    std::snprintf(text, sizeof(text), "%u dwords from %08X", count, src);
    LogOnce(dst, 'W', "block", text);
    context->Ecx = 0;
    context->Esi = src + count * 4;
    context->Edi = dst + count * 4;
    context->Eip += 2;
    return true;
  }

  // A0: mov al, byte ptr [imm32]
  if (p[0] == 0xA0 && ReadU32(p + 1) == fault_va) {
    const uint32_t value = DeviceRead(fault_va) & 0xFFu;
    context->Eax = (context->Eax & 0xFFFFFF00u) | value;
    char text[48];
    std::snprintf(text, sizeof(text), "= %02X", value);
    LogOnce(fault_va, 'R', "byte ", text);
    context->Eip += 5;
    return true;
  }

  // A1: mov eax, dword ptr [imm32]
  if (p[0] == 0xA1 && ReadU32(p + 1) == fault_va) {
    const uint32_t value = DeviceRead(fault_va);
    context->Eax = value;
    char text[48];
    std::snprintf(text, sizeof(text), "= %08X", value);
    LogOnce(fault_va, 'R', "dword", text);
    context->Eip += 5;
    return true;
  }

  // A3: mov dword ptr [imm32], eax
  if (p[0] == 0xA3 && ReadU32(p + 1) == fault_va) {
    ShadowWrite(fault_va, context->Eax, 0xFFFFFFFFu);
    char text[48];
    std::snprintf(text, sizeof(text), "<- %08X", context->Eax);
    LogOnce(fault_va, 'W', "dword", text);
    context->Eip += 5;
    if (fault_va == kNv2aChannelPut) {
      CompleteSubmittedFence();
    }
    return true;
  }

  // ModRM memory forms: disp32 only (0xFEC00130), [ecx+disp32] (0x3BE551) or
  // [edx*2+disp32] (0x3BDE55). DecodeMemOperand resolves the effective address
  // from the live registers, so one switch serves every addressing form.
  MemInsn mi{};
  if (DecodeMemOperand(p, context, &mi) && mi.ea == fault_va) {
    const uint32_t mask = mi.bits == 8 ? 0xFFu : mi.bits == 16 ? 0xFFFFu : 0xFFFFFFFFu;
    const char* width = mi.bits == 8 ? "byte " : mi.bits == 16 ? "word " : "dword";
    const int digits = mi.bits / 4;
    const int reg = mi.reg;
    char text[80];
    switch (mi.opcode) {
      case 0x88: {  // mov r/m8, r8
        const uint32_t value = RegGet8(context, reg);
        ShadowWrite(fault_va, value, 0xFFu);
        std::snprintf(text, sizeof(text), "<- %02X", value);
        LogOnce(fault_va, 'W', width, text);
        break;
      }
      case 0x89: {  // mov r/m, r
        const uint32_t value = RegGet(context, reg) & mask;
        ShadowWrite(fault_va, value, mask);
        std::snprintf(text, sizeof(text), "<- %0*X", digits, value);
        LogOnce(fault_va, 'W', width, text);
        break;
      }
      case 0x8A: {  // mov r8, r/m8
        const uint32_t value = DeviceRead(fault_va) & 0xFFu;
        RegSet8(context, reg, value);
        std::snprintf(text, sizeof(text), "= %02X", value);
        LogOnce(fault_va, 'R', width, text);
        break;
      }
      case 0x8B: {  // mov r, r/m
        const uint32_t value = DeviceRead(fault_va) & mask;
        if (mi.bits == 16) {
          RegSet16(context, reg, value);
        } else {
          RegSet(context, reg, value);
        }
        std::snprintf(text, sizeof(text), "= %0*X", digits, value);
        LogOnce(fault_va, 'R', width, text);
        break;
      }
      case 0x0FB6:    // movzx r32, r/m8
      case 0x0FB7: {  // movzx r32, r/m16
        const uint32_t value = DeviceRead(fault_va) & mask;
        RegSet(context, reg, value);
        std::snprintf(text, sizeof(text), "= %0*X", digits, value);
        LogOnce(fault_va, 'R', width, text);
        break;
      }
      case 0x85: {  // test r/m, r
        const uint32_t value = DeviceRead(fault_va) & mask;
        const uint32_t operand = RegGet(context, reg) & mask;
        SetLogicFlags(context, value & operand, mi.bits);
        std::snprintf(text, sizeof(text), "= %0*X & %0*X (test)", digits, value,
                      digits, operand);
        LogOnce(fault_va, 'R', width, text);
        break;
      }
      case 0x39: {  // cmp r/m, r
        const uint32_t value = DeviceRead(fault_va) & mask;
        const uint32_t operand = RegGet(context, reg) & mask;
        SetSubFlags(context, value, operand, (value - operand) & mask, mi.bits);
        LogOnce(fault_va, 'R', width, "cmp");
        break;
      }
      case 0x3B: {  // cmp r, r/m
        const uint32_t value = DeviceRead(fault_va) & mask;
        const uint32_t operand = RegGet(context, reg) & mask;
        SetSubFlags(context, operand, value, (operand - value) & mask, mi.bits);
        LogOnce(fault_va, 'R', width, "cmp");
        break;
      }
      case 0x01:    // add r/m, r
      case 0x09:    // or
      case 0x21:    // and
      case 0x29:    // sub
      case 0x31: {  // xor
        const uint32_t value = DeviceRead(fault_va) & mask;
        const uint32_t operand = RegGet(context, reg) & mask;
        uint32_t result = 0;
        switch (mi.opcode) {
          case 0x01:
            result = (value + operand) & mask;
            SetAddFlags(context, value, operand, result, mi.bits);
            break;
          case 0x09:
            result = (value | operand) & mask;
            SetLogicFlags(context, result, mi.bits);
            break;
          case 0x21:
            result = (value & operand) & mask;
            SetLogicFlags(context, result, mi.bits);
            break;
          case 0x29:
            result = (value - operand) & mask;
            SetSubFlags(context, value, operand, result, mi.bits);
            break;
          default:
            result = (value ^ operand) & mask;
            SetLogicFlags(context, result, mi.bits);
            break;
        }
        ShadowWrite(fault_va, result, mask);
        std::snprintf(text, sizeof(text), "rmw %0*X -> %0*X", digits, value, digits,
                      result);
        LogOnce(fault_va, 'W', width, text);
        break;
      }
      case 0x83:    // ALU r/m, imm8 (sign-extended)
      case 0x81: {  // ALU r/m, imm
        const bool imm8 = mi.opcode == 0x83;
        const uint32_t raw = imm8
                                 ? static_cast<uint32_t>(
                                       static_cast<int32_t>(static_cast<int8_t>(p[mi.imm_pos])))
                                 : (mi.bits == 16
                                        ? (ReadU32(p + mi.imm_pos) & 0xFFFFu)
                                        : ReadU32(p + mi.imm_pos));
        const uint32_t value = DeviceRead(fault_va) & mask;
        const uint32_t operand = raw & mask;
        uint32_t result = 0;
        switch (reg) {
          case 0:
            result = (value + operand) & mask;
            SetAddFlags(context, value, operand, result, mi.bits);
            break;
          case 1:
            result = (value | operand) & mask;
            SetLogicFlags(context, result, mi.bits);
            break;
          case 4:
            result = (value & operand) & mask;
            SetLogicFlags(context, result, mi.bits);
            break;
          case 5:
            result = (value - operand) & mask;
            SetSubFlags(context, value, operand, result, mi.bits);
            break;
          case 6:
            result = (value ^ operand) & mask;
            SetLogicFlags(context, result, mi.bits);
            break;
          case 7:
            SetSubFlags(context, value, operand, (value - operand) & mask, mi.bits);
            std::snprintf(text, sizeof(text), "cmp %0*X, %0*X", digits, value, digits,
                          operand);
            LogOnce(fault_va, 'R', width, text);
            mi.length += imm8 ? 1 : (mi.bits == 16 ? 2 : 4);
            context->Eip += mi.length;
            return true;
          default:
            return Fail(context, "imm alu");
        }
        ShadowWrite(fault_va, result, mask);
        std::snprintf(text, sizeof(text), "rmw imm %0*X -> %0*X", digits, value, digits,
                      result);
        LogOnce(fault_va, 'W', width, text);
        mi.length += imm8 ? 1 : (mi.bits == 16 ? 2 : 4);
        break;
      }
      case 0xC6: {  // mov r/m8, imm8
        const uint32_t value = p[mi.imm_pos];
        ShadowWrite(fault_va, value, 0xFFu);
        std::snprintf(text, sizeof(text), "<- %02X", value);
        LogOnce(fault_va, 'W', width, text);
        mi.length += 1;
        break;
      }
      case 0xC7: {  // mov r/m, imm
        const uint32_t value = mi.bits == 16 ? (ReadU32(p + mi.imm_pos) & 0xFFFFu)
                                             : ReadU32(p + mi.imm_pos);
        ShadowWrite(fault_va, value, mask);
        std::snprintf(text, sizeof(text), "<- %0*X", digits, value);
        LogOnce(fault_va, 'W', width, text);
        mi.length += mi.bits == 16 ? 2 : 4;
        break;
      }
      case 0xF6: {  // test r/m8, imm8
        const uint32_t value = DeviceRead(fault_va) & 0xFFu;
        const uint32_t operand = p[mi.imm_pos];
        SetLogicFlags(context, value & operand, 8);
        std::snprintf(text, sizeof(text), "= %02X & %02X (test)", value, operand);
        LogOnce(fault_va, 'R', width, text);
        mi.length += 1;
        break;
      }
      case 0xF7: {  // test r/m, imm
        const uint32_t value = DeviceRead(fault_va) & mask;
        const uint32_t operand = mi.bits == 16 ? (ReadU32(p + mi.imm_pos) & 0xFFFFu)
                                               : ReadU32(p + mi.imm_pos);
        SetLogicFlags(context, value & operand, mi.bits);
        std::snprintf(text, sizeof(text), "= %0*X & %0*X (test)", digits, value,
                      digits, operand);
        LogOnce(fault_va, 'R', width, text);
        mi.length += mi.bits == 16 ? 2 : 4;
        break;
      }
      default:
        return Fail(context, write_access ? "write" : "read");
    }
    context->Eip += mi.length;
    if (write_access && fault_va == kNv2aChannelPut) {
      CompleteSubmittedFence();
    }
    return true;
  }

  return Fail(context, write_access ? "write" : "read");
}

}  // namespace mmio
