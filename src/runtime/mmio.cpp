#include "runtime/mmio.h"

#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>

#include "runtime/guest_memory.h"
#include "runtime/log.h"

namespace mmio {
namespace {

constexpr uint32_t kBase = 0xFD000000u;
constexpr uint32_t kEnd = 0xFEFFFFFFu + 1u;
constexpr uint32_t kAliasBase = 0x80000000u;
constexpr uint32_t kAliasEnd = kAliasBase + 0x1000u;
constexpr uint32_t kApuDspStatus = 0xFE820010u;
constexpr uint32_t kApuDspFreeSlots = 32u;
constexpr uint32_t kAc97Status = 0xFEC00130u;
constexpr uint32_t kAc97DmaControl0 = 0xFEC0011Bu;
constexpr uint32_t kAc97DmaControl1 = 0xFEC0017Bu;
constexpr uint32_t kNv2aKick = 0xFD100410u;
constexpr uint32_t kNv2aKickBit = 0x00010000u;
constexpr uint32_t kNv2aChannelPut = 0xFD800040u;
constexpr uint32_t kNv2aChannelGet = 0xFD800044u;
constexpr uint32_t kNv2aDmaMask = 0x0FFFFFFFu;
constexpr uint32_t kD3dDevicePtr = 0x003758A8u;
constexpr uint32_t kNv2aIntr0 = 0xFD000100u;
constexpr uint32_t kNv2aPfifoIntr = 0xFD002100u;
constexpr uint32_t kNv2aCache1Status = 0xFD003214u;
constexpr uint32_t kNv2aPushReady = 0xFD002400u;
constexpr uint32_t kNv2aDmaPush = 0xFD003220u;
constexpr uint32_t kNv2aPraminIntr = 0xFD400100u;
constexpr uint32_t kNv2aIdleBit = 0x10u;

std::mutex g_mutex;
std::map<uint32_t, uint32_t> g_registers;
std::map<uint32_t, char> g_logged;

uint32_t ReadU32(const uint8_t* p) {
	uint32_t value = 0;
	std::memcpy(&value, p, sizeof(value));
	return value;
}

uint32_t RegGet(CONTEXT* context, int index) {
	switch (index & 7) {
		case 0:
			return context->Eax;
		case 1:
			return context->Ecx;
		case 2:
			return context->Edx;
		case 3:
			return context->Ebx;
		case 4:
			return context->Esp;
		case 5:
			return context->Ebp;
		case 6:
			return context->Esi;
		default:
			return context->Edi;
	}
}

void RegSet(CONTEXT* context, int index, uint32_t value) {
	switch (index & 7) {
		case 0:
			context->Eax = value;
			break;
		case 1:
			context->Ecx = value;
			break;
		case 2:
			context->Edx = value;
			break;
		case 3:
			context->Ebx = value;
			break;
		case 4:
			context->Esp = value;
			break;
		case 5:
			context->Ebp = value;
			break;
		case 6:
			context->Esi = value;
			break;
		default:
			context->Edi = value;
			break;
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

void SetLogicFlags(CONTEXT* context, uint32_t result, int bits) {
	const uint32_t sign = bits == 8 ? 0x80u : bits == 16 ? 0x8000u : 0x80000000u;
	uint32_t flags = context->EFlags & ~0x8D5u;
	if ((result & sign) != 0)
		flags |= 0x80u;
	if (MaskBits(result, bits) == 0)
		flags |= 0x40u;
	if (ParityBit(result & 0xFFu) != 0)
		flags |= 0x04u;
	context->EFlags = flags;
}

void SetAddFlags(CONTEXT* context, uint32_t a, uint32_t b, uint32_t result, int bits = 32) {
	const uint32_t sign = bits == 8 ? 0x80u : bits == 16 ? 0x8000u : 0x80000000u;
	uint32_t flags = context->EFlags & ~0x8D5u;
	if (result < a)
		flags |= 0x01u;
	if (((a ^ result) & (b ^ result) & sign) != 0)
		flags |= 0x800u;
	if ((result & sign) != 0)
		flags |= 0x80u;
	if (MaskBits(result, bits) == 0)
		flags |= 0x40u;
	if (ParityBit(result & 0xFFu) != 0)
		flags |= 0x04u;
	context->EFlags = flags;
}

void SetSubFlags(CONTEXT* context, uint32_t a, uint32_t b, uint32_t result, int bits = 32) {
	const uint32_t sign = bits == 8 ? 0x80u : bits == 16 ? 0x8000u : 0x80000000u;
	uint32_t flags = context->EFlags & ~0x8D5u;
	if (a < b)
		flags |= 0x01u;
	if (((a ^ b) & (a ^ result) & sign) != 0)
		flags |= 0x800u;
	if ((result & sign) != 0)
		flags |= 0x80u;
	if (MaskBits(result, bits) == 0)
		flags |= 0x40u;
	if (ParityBit(result & 0xFFu) != 0)
		flags |= 0x04u;
	context->EFlags = flags;
}

void LogOnce(uint32_t va, char kind, const char* width, const char* text) {
	auto key = g_logged.find(va);
	if (key != g_logged.end() && key->second == kind) {
		return;
	}
	g_logged[va] = kind;
	rt::log_line("[mmio] %c %s %08X %s", kind, width, va, text);
}

uint32_t ShadowGet(uint32_t va) {
	auto it = g_registers.find(va);
	return it == g_registers.end() ? 0 : it->second;
}

int g_fence_logs = 0;

void CompleteSubmittedFence() {
	const uint32_t device = guest::ref<uint32_t>(kD3dDevicePtr);
	if (device == 0) {
		return;
	}
	const uint32_t gate_ptr = guest::ref<uint32_t>(device + 0x30);
	const uint32_t counter = guest::ref<uint32_t>(device + 0x2c);
	if (gate_ptr == 0 || counter < 2) {
		return;
	}
	const uint32_t fence = counter - 2;
	uint32_t& gate = guest::ref<uint32_t>(gate_ptr);
	if (gate >= fence) {
		return;
	}
	gate = fence;
	if (g_fence_logs < 16) {
		++g_fence_logs;
		rt::log_line("[mmio] fence gate %08X <- %u (counter=%u)", gate_ptr, fence, counter);
	}
}

bool WriteOneToClear(uint32_t va) {
	return va == kNv2aIntr0 || va == kNv2aPfifoIntr || va == kNv2aPraminIntr;
}

void ShadowWrite(uint32_t va, uint32_t value, uint32_t mask) {
	const uint32_t old = ShadowGet(va);
	const uint32_t written = WriteOneToClear(va) ? (old & ~value) & mask : value & mask;
	g_registers[va] = (old & ~mask) | written;
}

uint32_t DeviceRead(uint32_t va) {
	if (va == kApuDspStatus) {
		return kApuDspFreeSlots << 2;
	}
	if (va == kAc97Status) {
		return 0x100u;
	}
	if (va == kAc97DmaControl0 || va == kAc97DmaControl1) {
		return ShadowGet(va) & ~0x02u;
	}
	if (va == kNv2aKick) {
		return ShadowGet(va) & ~kNv2aKickBit;
	}
	if (va == kNv2aChannelGet) {
		return ShadowGet(kNv2aChannelPut) & kNv2aDmaMask;
	}
	if (va == kNv2aCache1Status || va == kNv2aPushReady) {
		return ShadowGet(va) | kNv2aIdleBit;
	}
	if (va == kNv2aDmaPush) {
		return ShadowGet(va) & ~kNv2aIdleBit;
	}
	return ShadowGet(va);
}

struct MemInsn {
	uint16_t opcode;
	int reg;
	uint32_t ea;
	uint32_t length;
	uint32_t imm_pos;
	int bits;
};

bool DecodeMemOperand(const uint8_t* p, CONTEXT* context, MemInsn* out) {
	uint32_t pos = 0;
	int bits = 32;
	if (p[0] == 0x66) {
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
		bits = 8;
	}
	const uint8_t modrm = p[pos + 1];
	const int mod = modrm >> 6;
	const int rm = modrm & 7;
	uint32_t ea = 0;
	uint32_t length = 0;

	if (rm == 4) {
		const uint8_t sib = p[pos + 2];
		const int index = (sib >> 3) & 7;
		const uint32_t scale = 1u << (sib >> 6);
		const int base = sib & 7;

		const bool no_base = (mod == 0 && base == 5);
		const uint32_t base_value = no_base ? 0 : RegGet(context, base);
		const uint32_t index_value = index == 4 ? 0 : RegGet(context, index) * scale;
		const uint32_t disp_size = no_base ? 4 : (mod == 1 ? 1 : mod == 2 ? 4 : 0);
		const uint8_t* disp_ptr = p + pos + 3;
		uint32_t disp = 0;
		if (disp_size == 4) {
			disp = ReadU32(disp_ptr);
		} else if (disp_size == 1) {
			disp = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(disp_ptr[0])));
		}
		ea = base_value + index_value + disp;
		length = pos + 3 + disp_size;
	} else if (mod == 0 && rm == 5) {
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
			disp = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(disp_ptr[0])));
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
	rt::log_line("[mmio] unrecognised access: %s (eip=%08X)", what, static_cast<uint32_t>(context->Eip));
	return false;
}

}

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
	const uint8_t* p = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(context->Eip));
	std::lock_guard<std::mutex> lock(g_mutex);

	if (p[0] == 0xF3 && p[1] == 0xA5) {
		const uint32_t count = context->Ecx;
		const uint32_t src = context->Esi;
		const uint32_t dst = context->Edi;
		const uint64_t end = static_cast<uint64_t>(dst) + count * 4ull;
		if ((context->EFlags & 0x400u) != 0 || end > kEnd) {
			return Fail(context, "rep movsd");
		}
		for (uint32_t i = 0; i < count; ++i) {
			const uint32_t from = src + i * 4;
			const uint32_t value = in_range(from)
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

	if (p[0] == 0xA0 && ReadU32(p + 1) == fault_va) {
		const uint32_t value = DeviceRead(fault_va) & 0xFFu;
		context->Eax = (context->Eax & 0xFFFFFF00u) | value;
		char text[48];
		std::snprintf(text, sizeof(text), "= %02X", value);
		LogOnce(fault_va, 'R', "byte ", text);
		context->Eip += 5;
		return true;
	}

	if (p[0] == 0xA1 && ReadU32(p + 1) == fault_va) {
		const uint32_t value = DeviceRead(fault_va);
		context->Eax = value;
		char text[48];
		std::snprintf(text, sizeof(text), "= %08X", value);
		LogOnce(fault_va, 'R', "dword", text);
		context->Eip += 5;
		return true;
	}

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

	MemInsn mi{};
	if (DecodeMemOperand(p, context, &mi) && mi.ea == fault_va) {
		const uint32_t mask = mi.bits == 8 ? 0xFFu : mi.bits == 16 ? 0xFFFFu : 0xFFFFFFFFu;
		const char* width = mi.bits == 8 ? "byte " : mi.bits == 16 ? "word " : "dword";
		const int digits = mi.bits / 4;
		const int reg = mi.reg;
		char text[80];
		switch (mi.opcode) {
			case 0x88: {
				const uint32_t value = RegGet8(context, reg);
				ShadowWrite(fault_va, value, 0xFFu);
				std::snprintf(text, sizeof(text), "<- %02X", value);
				LogOnce(fault_va, 'W', width, text);
				break;
			}
			case 0x89: {
				const uint32_t value = RegGet(context, reg) & mask;
				ShadowWrite(fault_va, value, mask);
				std::snprintf(text, sizeof(text), "<- %0*X", digits, value);
				LogOnce(fault_va, 'W', width, text);
				break;
			}
			case 0x8A: {
				const uint32_t value = DeviceRead(fault_va) & 0xFFu;
				RegSet8(context, reg, value);
				std::snprintf(text, sizeof(text), "= %02X", value);
				LogOnce(fault_va, 'R', width, text);
				break;
			}
			case 0x8B: {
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
			case 0x0FB6:
			case 0x0FB7: {
				const uint32_t value = DeviceRead(fault_va) & mask;
				RegSet(context, reg, value);
				std::snprintf(text, sizeof(text), "= %0*X", digits, value);
				LogOnce(fault_va, 'R', width, text);
				break;
			}
			case 0x85: {
				const uint32_t value = DeviceRead(fault_va) & mask;
				const uint32_t operand = RegGet(context, reg) & mask;
				SetLogicFlags(context, value & operand, mi.bits);
				std::snprintf(text, sizeof(text), "= %0*X & %0*X (test)", digits, value, digits, operand);
				LogOnce(fault_va, 'R', width, text);
				break;
			}
			case 0x39: {
				const uint32_t value = DeviceRead(fault_va) & mask;
				const uint32_t operand = RegGet(context, reg) & mask;
				SetSubFlags(context, value, operand, (value - operand) & mask, mi.bits);
				LogOnce(fault_va, 'R', width, "cmp");
				break;
			}
			case 0x3B: {
				const uint32_t value = DeviceRead(fault_va) & mask;
				const uint32_t operand = RegGet(context, reg) & mask;
				SetSubFlags(context, operand, value, (operand - value) & mask, mi.bits);
				LogOnce(fault_va, 'R', width, "cmp");
				break;
			}
			case 0x01:
			case 0x09:
			case 0x21:
			case 0x29:
			case 0x31: {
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
				std::snprintf(text, sizeof(text), "rmw %0*X -> %0*X", digits, value, digits, result);
				LogOnce(fault_va, 'W', width, text);
				break;
			}
			case 0x83:
			case 0x81: {
				const bool imm8 = mi.opcode == 0x83;
				const uint32_t raw = imm8
					? static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(p[mi.imm_pos])))
					: (mi.bits == 16 ? (ReadU32(p + mi.imm_pos) & 0xFFFFu) : ReadU32(p + mi.imm_pos));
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
						std::snprintf(text, sizeof(text), "cmp %0*X, %0*X", digits, value, digits, operand);
						LogOnce(fault_va, 'R', width, text);
						mi.length += imm8 ? 1 : (mi.bits == 16 ? 2 : 4);
						context->Eip += mi.length;
						return true;
					default:
						return Fail(context, "imm alu");
				}
				ShadowWrite(fault_va, result, mask);
				std::snprintf(text, sizeof(text), "rmw imm %0*X -> %0*X", digits, value, digits, result);
				LogOnce(fault_va, 'W', width, text);
				mi.length += imm8 ? 1 : (mi.bits == 16 ? 2 : 4);
				break;
			}
			case 0xC6: {
				const uint32_t value = p[mi.imm_pos];
				ShadowWrite(fault_va, value, 0xFFu);
				std::snprintf(text, sizeof(text), "<- %02X", value);
				LogOnce(fault_va, 'W', width, text);
				mi.length += 1;
				break;
			}
			case 0xC7: {
				const uint32_t value =
					mi.bits == 16 ? (ReadU32(p + mi.imm_pos) & 0xFFFFu) : ReadU32(p + mi.imm_pos);
				ShadowWrite(fault_va, value, mask);
				std::snprintf(text, sizeof(text), "<- %0*X", digits, value);
				LogOnce(fault_va, 'W', width, text);
				mi.length += mi.bits == 16 ? 2 : 4;
				break;
			}
			case 0xF6: {
				const uint32_t value = DeviceRead(fault_va) & 0xFFu;
				const uint32_t operand = p[mi.imm_pos];
				SetLogicFlags(context, value & operand, 8);
				std::snprintf(text, sizeof(text), "= %02X & %02X (test)", value, operand);
				LogOnce(fault_va, 'R', width, text);
				mi.length += 1;
				break;
			}
			case 0xF7: {
				const uint32_t value = DeviceRead(fault_va) & mask;
				const uint32_t operand =
					mi.bits == 16 ? (ReadU32(p + mi.imm_pos) & 0xFFFFu) : ReadU32(p + mi.imm_pos);
				SetLogicFlags(context, value & operand, mi.bits);
				std::snprintf(text, sizeof(text), "= %0*X & %0*X (test)", digits, value, digits, operand);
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

}
