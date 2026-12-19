#include "runtime/hle/xvs.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <string>
#include <vector>

#include <windows.h>

#include "runtime/guest_memory.h"

namespace xvs {
namespace {

// ---------------------------------------------------------------------------
// Guest shader object
// ---------------------------------------------------------------------------
//
// The object starts with {refcount, flags, declaration dwords, code dwords}.
// Sixteen input slots (X_VERTEXSHADERINPUT, 16 bytes each) follow at +0x10 and
// the NV2A program upload commands start at +0x114.
//
// The runtime fills the slots from the vertex format blob the title passes to
// D3DDevice_CreateVertexShader (0x369480): the blob is a command stream that
// selects a stream, accumulates the byte size of every attribute and writes the
// offset and the type into the slot.  The type byte packs the component count
// in the high nibble and the format in the low nibble; the runtime's tables at
// 0x37366C and 0x373674 turn it into a component count and a component size.

constexpr uint32_t kInputBase = 0x10;
constexpr uint32_t kInputSize = 16;
constexpr uint32_t kInputCount = 16;
constexpr uint32_t kProgramBase = 0x114;
constexpr uint32_t kMaxProgramDwords = 2048;
constexpr uint32_t kMaxUploadDwords = 128;
constexpr uint32_t kMaxTokens = 136;  // vs_3_0 instruction count limit

constexpr uint32_t kFlagVersionNotXvs = 0x1;  // program is not a 0x2078 stream
constexpr uint32_t kFlagVersionXvs3 = 0x8;

// ---------------------------------------------------------------------------
// vs_3_0 register assignment
// ---------------------------------------------------------------------------
//
// vs_3_0 provides thirty-two temporary registers, more than the NV2A's
// R0..R12, so the guest registers keep their numbers and the two scratch
// registers sit above every other use.  The scratch registers hold instruction
// results until every source has been read, because the NV2A computes both
// halves of a token before writing any result.

constexpr int kPositionRegister = 12;
constexpr int kMaxGuestRegisters = 13;  // R0..R12, R12 is the position register

// Constant registers above the guest bank (0..191).  192 receives the inverse
// of the viewport scale for the screen-space epilogue and 193 the w-buffering
// selector (x = 1 when the host depth comes from 1/w, y = 1 - x).
constexpr int kViewportOffsetConstant = 59;
constexpr int kInverseScaleConstant = 192;
constexpr int kDepthModeConstant = 193;
constexpr int kZeroConstant = 194;
constexpr int kOneConstant = 195;
// 196..199 receive the reciprocal of the bound texture size for TEXCOORD0..3.
constexpr int kTexcoordScaleConstant = 196;
// vs_3_0 output registers are write-only, so the texcoord outputs are built in
// four temporaries above the guest bank and copied out by the epilogue.
constexpr int kTexcoordRegisterBase = 13;
// EV-0178: D3D9 pixel shaders cannot read oFog, but the NV2A pixel combiner
// takes the per-vertex fog factor from the FOG register's alpha. The epilogue
// mirrors the fog output into the unused TEXCOORD7 slot so the generated pixel
// shader can read the interpolated factor (xps.cpp).
constexpr int kFogVaryingOutput = 11;
// EX2/RCC/ARL helper constants and the temporaries their expansions use
// (EV-0206).  c200 = (0.001, +1.884467e19, -1.884467e19, +5.42101e-20),
// c201 = (-5.42101e-20, 0, 0, 0).
constexpr int kIluHelperConstant = 200;
constexpr int kIluNegativeConstant = 201;
constexpr int kIluTempRegister = 17;

// ---------------------------------------------------------------------------
// NV2A opcodes and token fields
// ---------------------------------------------------------------------------

enum MacOpcode {
    MAC_NOP = 0, MAC_MOV, MAC_MUL, MAC_ADD, MAC_MAD, MAC_DP3, MAC_DPH, MAC_DP4,
    MAC_DST, MAC_MIN, MAC_MAX, MAC_SLT, MAC_SGE, MAC_ARL,
};

enum IluOpcode {
    ILU_NOP = 0, ILU_MOV, ILU_RCP, ILU_RCC, ILU_RSQ, ILU_EXP, ILU_LOG, ILU_LIT,
};

enum OperandMux {
    MUX_ZERO = 0, MUX_REGISTER = 1, MUX_INPUT = 2, MUX_CONSTANT = 3,
};

enum OutputMux { OMUX_MAC = 0, OMUX_ILU = 1 };
enum OutputBank { OUTPUT_CONSTANT = 0, OUTPUT_REGISTER = 1 };

// NV2A output register indices (OUT_ADDRESS with OUTPUT_REGISTER).
enum OutputRegister {
    OUT_POSITION = 0,
    OUT_DIFFUSE = 3,
    OUT_SPECULAR = 4,
    OUT_FOG = 5,
    OUT_POINT_SIZE = 6,
    OUT_BACK_DIFFUSE = 7,
    OUT_BACK_SPECULAR = 8,
    OUT_TEX0 = 9,
    OUT_TEX1 = 10,
    OUT_TEX2 = 11,
    OUT_TEX3 = 12,
    OUT_ADDRESS0 = 15,
};

// The host outputs the pixel combiner reads: o0 is the position, o1..o4 are
// the texture coordinate sets and o5/o6 are the two vertex colours.
int host_output(uint32_t address) {
    switch (address) {
        case OUT_POSITION: return 0;
        case OUT_TEX0: return 1;
        case OUT_TEX1: return 2;
        case OUT_TEX2: return 3;
        case OUT_TEX3: return 4;
        case OUT_DIFFUSE: return 5;
        case OUT_SPECULAR: return 6;
        case OUT_FOG: return 7;
        default: return -1;
    }
}

const char* output_declaration(int output) {
    switch (output) {
        case 0: return "dcl_position";
        case 1: return "dcl_texcoord0";
        case 2: return "dcl_texcoord1";
        case 3: return "dcl_texcoord2";
        case 4: return "dcl_texcoord3";
        case 5: return "dcl_color0";
        case 6: return "dcl_color1";
        default: return "dcl_fog";
    }
}

struct Token {
    uint32_t word[4];
};

uint32_t field(const Token& token, int dword, int shift, int length) {
    return (token.word[dword] >> shift) & ((1u << length) - 1);
}

// NV2A constant fields address a 256-vector bank whose first 96 vectors are
// reserved by the runtime; the title's shaders are assembled against the D3D
// bank that starts at vector 96.  Shaders can name negative D3D constants for
// the reserved range, so the translation uses the NV2A index throughout and
// the HLE uploads its constant bank at the same indices.
int convert_c_register(uint32_t raw) {
    return (static_cast<int>((raw >> 5) & 7) - 3) * 32 +
           static_cast<int>(raw & 31) + 96;
}

struct Operand {
    uint32_t mux = MUX_ZERO;
    uint32_t reg = 0;
    uint32_t swizzle[4] = {0, 1, 2, 3};
    bool negate = false;
    bool relative = false;
    int constant = 0;
};

Operand decode_operand(const Token& token, char which) {
    Operand operand;
    if (which == 'A') {
        operand.mux = field(token, 2, 26, 2);
        operand.reg = field(token, 2, 28, 4);
        operand.negate = field(token, 1, 8, 1) != 0;
        for (int i = 0; i < 4; ++i) {
            operand.swizzle[i] = field(token, 1, 6 - 2 * i, 2);
        }
    } else if (which == 'B') {
        operand.mux = field(token, 2, 11, 2);
        operand.reg = field(token, 2, 13, 4);
        operand.negate = field(token, 2, 25, 1) != 0;
        for (int i = 0; i < 4; ++i) {
            operand.swizzle[i] = field(token, 2, 23 - 2 * i, 2);
        }
    } else {
        operand.mux = field(token, 3, 28, 2);
        operand.reg = (field(token, 2, 0, 2) << 2) | field(token, 3, 30, 2);
        operand.negate = field(token, 2, 10, 1) != 0;
        for (int i = 0; i < 4; ++i) {
            operand.swizzle[i] = field(token, 2, 8 - 2 * i, 2);
        }
    }
    // EV-0240: A0X (token[3] bit 1) applies to every CONTEXT operand of the
    // token, not only to C - xemu nv2a_vsh_disassembler.c sets is_relative in
    // process_input for A, B and C alike. The 63 shipped programs carry 95
    // such tokens with the constant in the A or B slot; ignoring the flag read
    // the absolute vector and froze animation-driven lookups.
    operand.relative = field(token, 3, 1, 1) != 0;
    if (operand.mux == MUX_CONSTANT) {
        operand.constant = convert_c_register(field(token, 1, 13, 8));
    }
    return operand;
}

// Write masks use bit 3 for .x down to bit 0 for .w.
std::string mask_text(uint32_t mask) {
    static const char components[] = "xyzw";
    std::string text;
    for (int i = 0; i < 4; ++i) {
        if (mask & (8u >> i)) {
            text += components[i];
        }
    }
    return text.empty() ? std::string() : "." + text;
}

// One decoded NV2A token.
struct Instruction {
    uint32_t mac = MAC_NOP;
    uint32_t ilu = ILU_NOP;
    Operand a;
    Operand b;
    Operand c;
    uint32_t mac_mask = 0;
    uint32_t ilu_mask = 0;
    uint32_t destination = 0;
    uint32_t ilu_destination = 0;
    uint32_t output_mask = 0;
    uint32_t output_bank = OUTPUT_REGISTER;
    uint32_t output_address = 0;
    uint32_t output_mux = OMUX_MAC;
};

// ---------------------------------------------------------------------------
// Emitter
// ---------------------------------------------------------------------------

class Emitter {
public:
    Emitter(const InputSlot* slots) : slots_(slots) {}

    bool Emit(const std::vector<uint32_t>& program, std::string& assembly);

    uint32_t used_inputs() const { return used_inputs_; }
    uint32_t used_outputs() const { return used_outputs_; }
    const std::vector<int>& used_constants() const { return constants_; }
    const std::string& error() const { return error_; }
    uint8_t input_usage(uint32_t index) const { return input_usage_[index]; }
    uint8_t input_usage_index(uint32_t index) const {
        return input_usage_index_[index];
    }
    const int* texcoord_input() const { return texcoord_input_; }

private:
    void Line(const char* format, ...);
    void Fail(const char* format, ...);
    bool Decode(const std::vector<uint32_t>& program);
    void MapRegisters();
    void MapInputs();
    void AssignInputUsages();
    std::string Register(int index) const;
    std::string GuestRegister(uint32_t guest);
    std::string InputRegister(uint32_t guest);
    std::string Source(const Operand& operand, int scalar_component);
    std::string SourceBase(const Operand& operand);
    std::string ScalarSource(const Operand& operand);
    bool EmitMac(const Instruction& instruction);
    bool EmitIlu(const Instruction& instruction);
    void EmitWrites(const Instruction& instruction, bool arl_present);
    void EmitOutput(const Instruction& instruction);

    const InputSlot* slots_;
    std::vector<Instruction> instructions_;
    std::string body_;
    std::string error_;
    uint32_t used_inputs_ = 0;
    uint32_t used_outputs_ = 0;
    std::vector<int> constants_;
    // The helper constants c200/c201 are only defined for programs whose op
    // expansions read them (EV-0206).
    bool uses_arl_ = false;
    bool uses_rcc_ = false;
    int host_register_[kMaxGuestRegisters] = {};
    bool guest_used_[kMaxGuestRegisters] = {};
    int scratch_mac_ = 0;
    int scratch_ilu_ = 0;
    int input_register_[kInputCount] = {};
    uint8_t input_usage_[kInputCount] = {};
    uint8_t input_usage_index_[kInputCount] = {};
    // The attribute each scratch register was last copied from, or -1 when the
    // result is computed.  EmitOutput uses it to note which attribute feeds a
    // texcoord output.
    int scratch_input_[2] = {-1, -1};
    int texcoord_input_[4] = {-1, -1, -1, -1};
};

void Emitter::Line(const char* format, ...) {
    char buffer[256];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    body_ += "  ";
    body_ += buffer;
    body_ += '\n';
}

void Emitter::Fail(const char* format, ...) {
    if (!error_.empty()) {
        return;
    }
    char buffer[256];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    error_ = buffer;
}

std::string Emitter::Register(int index) const {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "r%d", index);
    return buffer;
}

std::string Emitter::GuestRegister(uint32_t guest) {
    if (guest >= kMaxGuestRegisters) {
        Fail("token uses R%u, which does not exist", guest);
        return "c194";
    }
    return Register(host_register_[guest]);
}

// The guest's attribute registers are numbered by their position in the
// vertex format blob; the host numbers them densely, in the same order.
std::string Emitter::InputRegister(uint32_t guest) {
    if (guest >= kInputCount) {
        Fail("token reads v%u, which does not exist", guest);
        return "c194";
    }
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "v%d", input_register_[guest]);
    return buffer;
}

// The operand's register, constant or zero, with the negate sign but without
// any swizzle.  `Source` and `ScalarSource` add the component selection.
std::string Emitter::SourceBase(const Operand& operand) {
    std::string text;
    if (operand.negate) {
        text += '-';
    }
    switch (operand.mux) {
        case MUX_ZERO: {
            char buffer[16];
            std::snprintf(buffer, sizeof(buffer), "c%d", kZeroConstant);
            text += buffer;
            break;
        }
        case MUX_REGISTER: {
            text += GuestRegister(operand.reg);
            break;
        }
        case MUX_INPUT: {
            if (operand.reg >= kInputCount) {
                Fail("token reads v%u, which does not exist", operand.reg);
                return "c194";
            }
            text += InputRegister(operand.reg);
            used_inputs_ |= 1u << operand.reg;
            break;
        }
        case MUX_CONSTANT: {
            if (operand.relative) {
                char buffer[32];
                std::snprintf(buffer, sizeof(buffer), "c[a0.x + %d]", operand.constant);
                text += buffer;
            } else {
                char buffer[16];
                std::snprintf(buffer, sizeof(buffer), "c%d", operand.constant);
                text += buffer;
                if (operand.constant < 0 || operand.constant > 255) {
                    Fail("constant index %d out of range", operand.constant);
                } else if (std::find(constants_.begin(), constants_.end(),
                                     operand.constant) == constants_.end()) {
                    constants_.push_back(operand.constant);
                }
            }
            break;
        }
        default:
            Fail("operand mux %u is not valid", operand.mux);
            return "c194";
    }
    return text;
}

std::string Emitter::Source(const Operand& operand, int scalar_component) {
    std::string text = SourceBase(operand);
    static const char components[] = "xyzw";
    if (scalar_component >= 0) {
        const char component = components[operand.swizzle[scalar_component]];
        if (component != 'x') {
            text += '.';
            text.append(4, component);
        }
    } else {
        const bool identity = operand.swizzle[0] == 0 && operand.swizzle[1] == 1 &&
                              operand.swizzle[2] == 2 && operand.swizzle[3] == 3;
        if (!identity) {
            text += '.';
            for (int i = 0; i < 4; ++i) {
                text += components[operand.swizzle[i]];
            }
        }
    }
    return text;
}

// The scalar ILU opcodes take one component at a time on NV2A, while the
// model 2 and 3 vertex assemblers want `rcp`/`rsq`/`exp`/`log` to name that
// component explicitly.  The NV2A reads the x lane of the swizzled source
// (xemu vsh-prog.c: `dest.mask = _RCP(_in(src).x).mask`), so the emitted
// scalar always names swizzle[0]; `Source` omits an `.xxxx` swizzle as
// redundant, so these instructions need their own rendering.
std::string Emitter::ScalarSource(const Operand& operand) {
    std::string text = SourceBase(operand);
    static const char components[] = "xyzw";
    text += '.';
    text.append(4, components[operand.swizzle[0]]);
    return text;
}

bool Emitter::EmitMac(const Instruction& instruction) {
    const std::string dest = Register(scratch_mac_);
    scratch_input_[0] = (instruction.mac == MAC_MOV && instruction.a.mux == MUX_INPUT)
                            ? static_cast<int>(instruction.a.reg)
                            : -1;

    switch (instruction.mac) {
        case MAC_MOV:
            Line("mov %s, %s", dest.c_str(), Source(instruction.a, -1).c_str());
            break;
        case MAC_MUL:
            Line("mul %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_ADD:
            Line("add %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.c, -1).c_str());
            break;
        case MAC_MAD:
            Line("mad %s, %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str(), Source(instruction.c, -1).c_str());
            break;
        case MAC_DP3:
            Line("dp3 %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_DPH:
            // NV2A: dot(a.xyz, b.xyz) + b.w.  Shader model 3 only has a 4D dot.
            Line("dp3 %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            Line("add %s, %s, %s", dest.c_str(), dest.c_str(),
                 Source(instruction.b, 3).c_str());
            break;
        case MAC_DP4:
            Line("dp4 %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_DST:
            Line("dst %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_MIN:
            Line("min %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_MAX:
            Line("max %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_SLT:
            Line("slt %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_SGE:
            Line("sge %s, %s, %s", dest.c_str(), Source(instruction.a, -1).c_str(),
                 Source(instruction.b, -1).c_str());
            break;
        case MAC_ARL:
            // Address register loads are committed after the token body so the
            // paired ILU instruction still sees the previous A0.
            Line("mov %s, %s", dest.c_str(), Source(instruction.a, -1).c_str());
            break;
        default:
            Fail("MAC opcode %u is not supported", instruction.mac);
            return false;
    }
    return error_.empty();
}

bool Emitter::EmitIlu(const Instruction& instruction) {
    const std::string dest = Register(scratch_ilu_);
    scratch_input_[1] = (instruction.ilu == ILU_MOV && instruction.c.mux == MUX_INPUT)
                            ? static_cast<int>(instruction.c.reg)
                            : -1;
    // NV2A computes the scalar opcodes per component; the host needs one
    // masked instruction per component the guest writes.  Mask bit 3 is .x
    // down to bit 0 for .w, and a zero mask means EmitWrites skips the copy.
    static const char components[] = "xyzw";
    auto scalar = [&](const char* opcode) {
        for (int component = 0; component < 4; ++component) {
            if ((instruction.ilu_mask & (8u >> component)) == 0) {
                continue;
            }
            Line("%s %s.%c, %s", opcode, dest.c_str(), components[component],
                 ScalarSource(instruction.c).c_str());
        }
    };
    switch (instruction.ilu) {
        case ILU_MOV:
            Line("mov %s, %s", dest.c_str(), Source(instruction.c, -1).c_str());
            break;
        case ILU_RCP:
            scalar("rcp");
            break;
        case ILU_RCC: {
            // EV-0206: RCC clamps the reciprocal away from zero and infinity
            // asymmetrically (xemu glsl _RCC + clampAwayZeroInf).  The op is
            // scalar, so the clamp is computed once from the x lane and the
            // masked components copy it.
            const std::string src = ScalarSource(instruction.c);
            char temp[16];
            std::snprintf(temp, sizeof(temp), "r%d.x", kIluTempRegister);
            uses_rcc_ = true;
            Line("rcp %s, %s", temp, src.c_str());
            Line("min r%d.x, %s, c%d.y", kIluTempRegister + 1, temp, kIluHelperConstant);
            Line("max r%d.x, r%d.x, c%d.z", kIluTempRegister + 1, kIluTempRegister + 1,
                 kIluHelperConstant);
            Line("max r%d.x, r%d.x, c%d.w", kIluTempRegister + 2, kIluTempRegister + 1,
                 kIluHelperConstant);
            Line("min r%d.x, r%d.x, c%d.x", kIluTempRegister + 3, kIluTempRegister + 1,
                 kIluNegativeConstant);
            // vs_3_0 has no cmp; select the sign-matching clamp with sge+mad.
            Line("sge r%d.x, %s, c%d.x", kIluTempRegister + 4, temp, kZeroConstant);
            Line("sub r%d.x, r%d.x, r%d.x", kIluTempRegister + 5, kIluTempRegister + 2,
                 kIluTempRegister + 3);
            Line("mad %s, r%d.x, r%d.x, r%d.x", temp, kIluTempRegister + 4,
                 kIluTempRegister + 5, kIluTempRegister + 3);
            for (int component = 0; component < 4; ++component) {
                if ((instruction.ilu_mask & (8u >> component)) == 0) {
                    continue;
                }
                Line("mov %s.%c, %s", dest.c_str(), components[component], temp);
            }
            break;
        }
        case ILU_RSQ:
            scalar("rsq");
            break;
        case ILU_EXP: {
            // EV-0206: EXP is a vector approximation, not a scalar 2^x:
            // (2^floor(s), s-floor(s), 2^s, 1) (xemu glsl _EXP).
            const std::string src = ScalarSource(instruction.c);
            const int t = kIluTempRegister;
            // vs_3_0 has no flr: floor(x) = x - frc(x).
            Line("frc r%d.y, %s", t, src.c_str());
            Line("sub r%d.x, %s, r%d.y", t, src.c_str(), t);
            Line("exp r%d.z, %s", t, src.c_str());
            Line("exp r%d.w, r%d.x", t, t);
            for (int component = 0; component < 4; ++component) {
                if ((instruction.ilu_mask & (8u >> component)) == 0) {
                    continue;
                }
                if (component == 3) {
                    Line("mov %s.w, c%d.x", dest.c_str(), kOneConstant);
                    continue;
                }
                static const char lanes[] = "wyz";
                Line("mov %s.%c, r%d.%c", dest.c_str(), components[component], t,
                     lanes[component]);
            }
            break;
        }
        case ILU_LOG: {
            // EV-0206: LOG mirrors EXP: (floor(log2|s|), |s|/2^floor, log2|s|,
            // 1); at s = 0 the fraction is 1, not NaN.
            const std::string src = ScalarSource(instruction.c);
            const int t = kIluTempRegister;
            Line("abs r%d.x, %s", t, src.c_str());
            Line("log r%d.y, r%d.x", t, t);
            Line("frc r%d.x, r%d.y", t + 2, t);
            Line("sub r%d.z, r%d.y, r%d.x", t, t, t + 2);
            Line("exp r%d.w, r%d.z", t, t);
            Line("rcp r%d.x, r%d.w", t + 1, t);
            Line("mul r%d.y, r%d.x, r%d.x", t + 1, t, t + 1);
            // |s| == 0: the fraction is 1, not 0*inf.
            Line("sge r%d.x, -r%d.x, c%d.x", t + 2, t, kZeroConstant);
            Line("sub r%d.y, c%d.x, r%d.y", t + 3, kOneConstant, t + 1);
            Line("mad r%d.y, r%d.x, r%d.y, r%d.y", t + 1, t + 2, t + 3, t + 1);
            for (int component = 0; component < 4; ++component) {
                if ((instruction.ilu_mask & (8u >> component)) == 0) {
                    continue;
                }
                if (component == 3) {
                    Line("mov %s.w, c%d.x", dest.c_str(), kOneConstant);
                    continue;
                }
                static const char lanes[] = "zyy";
                Line("mov %s.%c, r%d.%c", dest.c_str(), components[component], t,
                     lanes[component]);
            }
            break;
        }
        case ILU_LIT:
            Line("lit %s, %s", dest.c_str(), Source(instruction.c, -1).c_str());
            break;
        default:
            Fail("ILU opcode %u is not supported", instruction.ilu);
            return false;
    }
    return error_.empty();
}

void Emitter::EmitWrites(const Instruction& instruction, bool arl_present) {
    if (instruction.mac != MAC_NOP && !arl_present) {
        if (instruction.mac_mask != 0) {
            const std::string mask = mask_text(instruction.mac_mask);
            Line("mov %s%s, %s%s", GuestRegister(instruction.destination).c_str(),
                 mask.c_str(), Register(scratch_mac_).c_str(), mask.c_str());
        }
    }
    if (instruction.ilu != ILU_NOP) {
        if (instruction.ilu_mask != 0) {
            const std::string mask = mask_text(instruction.ilu_mask);
            Line("mov %s%s, %s%s", GuestRegister(instruction.ilu_destination).c_str(),
                 mask.c_str(), Register(scratch_ilu_).c_str(), mask.c_str());
        }
    }
    if (arl_present) {
        // EV-0206: the console rounds the address source to the nearest
        // integer with a bias for attribute normalisation error; D3D9 mova
        // rounds to even, so the biased value is floored first (xemu glsl
        // _ARL: floor(src + 0.001)).  vs_3_0 has no flr, hence x - frc(x).
        Line("add r%d.x, %s.x, c%d.x", kIluTempRegister,
             Register(scratch_mac_).c_str(), kIluHelperConstant);
        Line("frc r%d.y, r%d.x", kIluTempRegister, kIluTempRegister);
        Line("sub r%d.x, r%d.x, r%d.y", kIluTempRegister, kIluTempRegister,
             kIluTempRegister);
        Line("mova a0.x, r%d.x", kIluTempRegister);
        uses_arl_ = true;
    }
}

void Emitter::EmitOutput(const Instruction& instruction) {
    if (instruction.output_bank != OUTPUT_REGISTER || instruction.output_mask == 0) {
        return;
    }
    const int output = host_output(instruction.output_address);
    if (output < 0) {
        // oPts and the back colours have no consumer here: point sprites are
        // off and two-sided lighting is never enabled (EV-0184).
        return;
    }
    const uint32_t source = (instruction.output_mux == OMUX_MAC) ? scratch_mac_
                                                                 : scratch_ilu_;
    const std::string mask = mask_text(instruction.output_mask);
    if (output == 0) {
        // The position is kept in r12 and converted to clip space at the end.
        Line("mov %s%s, %s%s", Register(kPositionRegister).c_str(), mask.c_str(),
             Register(source).c_str(), mask.c_str());
    } else if (output <= 4) {
        // TEXCOORD0..3 go to a temporary: the epilogue scales them before they
        // reach the (write-only) output registers.
        Line("mov r%d%s, %s%s", kTexcoordRegisterBase + output - 1, mask.c_str(),
             Register(source).c_str(), mask.c_str());
        used_outputs_ |= 1u << output;
        texcoord_input_[output - 1] =
            scratch_input_[instruction.output_mux == OMUX_MAC ? 0 : 1];
    } else if (output == 7) {
        // EV-0200: the NV2A fog output is scalar: a masked write puts the most
        // significant written component into oFog.x (xemu fog_mask_str). The
        // D3D9/PS side reads only .x, so copying the guest mask verbatim loses
        // the value whenever the program writes only .y/.z/.w.
        static const char components[] = "xyzw";
        const int top = (instruction.output_mask & 8u)   ? 0
                        : (instruction.output_mask & 4u) ? 1
                        : (instruction.output_mask & 2u) ? 2
                                                         : 3;
        const std::string value = Register(source) + "." + components[top];
        Line("mov o7.x, %s", value.c_str());
        // OUT_FOG: mirror the factor into TEXCOORD7 for the pixel shader.
        Line("mov o%d.x, %s", kFogVaryingOutput, value.c_str());
        used_outputs_ |= 1u << output;
    } else {
        Line("mov o%d%s, %s%s", output, mask.c_str(), Register(source).c_str(),
             mask.c_str());
        used_outputs_ |= 1u << output;
    }
}

// Decodes the token stream and collects the guest registers it touches.
bool Emitter::Decode(const std::vector<uint32_t>& program) {
    uint32_t token_count = 0;
    bool saw_final = false;

    for (size_t offset = 0; offset + 4 <= program.size(); offset += 4) {
        Token token{};
        std::memcpy(token.word, &program[offset], sizeof(token.word));
        ++token_count;

        const uint32_t mac = field(token, 1, 21, 4);
        const uint32_t ilu = field(token, 1, 25, 3);
        const bool final = field(token, 3, 0, 1) != 0;

        if (mac != MAC_NOP || ilu != ILU_NOP) {
            Instruction instruction;
            instruction.mac = mac;
            instruction.ilu = ilu;
            instruction.a = decode_operand(token, 'A');
            instruction.b = decode_operand(token, 'B');
            instruction.c = decode_operand(token, 'C');

            instruction.mac_mask = field(token, 3, 24, 4);
            instruction.ilu_mask = field(token, 3, 16, 4);
            instruction.destination = field(token, 3, 20, 4);
            instruction.output_mask = field(token, 3, 12, 4);
            instruction.output_bank = field(token, 3, 11, 1);
            instruction.output_address = field(token, 3, 3, 8) & 0xF;
            instruction.output_mux = field(token, 3, 2, 1);

            const bool paired = mac != MAC_NOP && ilu != ILU_NOP;

            // The ILU always owns R1 when it shares a token with a MAC op;
            // the hardware drops the MAC's own R1 temp write (nv2a_vsh_cpu
            // parse_outputs), whichever half feeds the output.
            instruction.ilu_destination = paired ? 1 : instruction.destination;
            if (paired && instruction.destination == 1) {
                instruction.mac_mask = 0;
            }

            const Operand* operands[3] = {&instruction.a, &instruction.b,
                                          &instruction.c};
            for (const Operand* operand : operands) {
                if (operand->mux == MUX_REGISTER && operand->reg < kMaxGuestRegisters) {
                    guest_used_[operand->reg] = true;
                }
                if (operand->mux == MUX_INPUT && operand->reg < kInputCount) {
                    used_inputs_ |= 1u << operand->reg;
                }
            }
            if (mac != MAC_NOP && instruction.destination < kMaxGuestRegisters) {
                guest_used_[instruction.destination] = true;
            }
            if (ilu != ILU_NOP &&
                instruction.ilu_destination < kMaxGuestRegisters) {
                guest_used_[instruction.ilu_destination] = true;
            }

            instructions_.push_back(instruction);
        }

        if (final) {
            saw_final = true;
            break;
        }
        if (token_count >= kMaxTokens) {
            Fail("program exceeds %u instructions", kMaxTokens);
            return false;
        }
    }

    if (!saw_final) {
        Fail("program is missing its final instruction");
        return false;
    }
    return true;
}

// The guest registers keep their numbers: vs_3_0 has twice as many temporaries
// as the NV2A, so no compaction is needed and no program can run out.
void Emitter::MapRegisters() {
    for (uint32_t guest = 0; guest <= kPositionRegister; ++guest) {
        host_register_[guest] = static_cast<int>(guest);
    }
    // Scratch slots above the guest registers and the texcoord temporaries
    // (r13..r16).  The live range of a scratch value is one token.
    scratch_mac_ = 29;
    scratch_ilu_ = 30;
}

// Numbers the host's input registers.  The guest names its attributes after
// their position in the vertex format blob, the host numbers the ones the
// program reads densely, in the same order.
void Emitter::MapInputs() {
    int next = 0;
    for (uint32_t index = 0; index < kInputCount; ++index) {
        if ((used_inputs_ & (1u << index)) == 0) {
            continue;
        }
        input_register_[index] = next++;
    }
}

// The guest reads its inputs positionally, so only the position has a fixed
// meaning: the declared attribute at the lowest offset carries it and the
// rasteriser needs it.  An input the guest never declared is fed from
// constants by the draw path and cannot supply the position.
void Emitter::AssignInputUsages() {
    int position = -1;
    for (uint32_t index = 0; index < kInputCount; ++index) {
        if ((used_inputs_ & (1u << index)) == 0 || slots_[index].type == 0x02) {
            continue;
        }
        if (position < 0) {
            position = static_cast<int>(index);
            continue;
        }
        const InputSlot& current = slots_[position];
        const InputSlot& candidate = slots_[index];
        if (candidate.stream < current.stream ||
            (candidate.stream == current.stream && candidate.offset < current.offset)) {
            position = static_cast<int>(index);
        }
    }
    if (position < 0) {
        // No declared input: the first read register still has to be the
        // position so the declaration D3D9 requires has one.
        for (uint32_t index = 0; index < kInputCount; ++index) {
            if ((used_inputs_ & (1u << index)) != 0) {
                position = static_cast<int>(index);
                break;
            }
        }
    }

    uint8_t texcoord = 0;
    for (uint32_t index = 0; index < kInputCount; ++index) {
        if ((used_inputs_ & (1u << index)) == 0) {
            continue;
        }
        if (static_cast<int>(index) == position) {
            input_usage_[index] = kInputUsagePosition;
            input_usage_index_[index] = 0;
        } else {
            input_usage_[index] = kInputUsageTexcoord;
            input_usage_index_[index] = texcoord++;
        }
    }
}

bool Emitter::Emit(const std::vector<uint32_t>& program, std::string& assembly) {
    if (!Decode(program)) {
        return false;
    }
    MapRegisters();
    MapInputs();
    if (!error_.empty()) {
        return false;
    }

    // The instruction bodies read the guest registers and write the outputs.
    for (const Instruction& instruction : instructions_) {
        if (instruction.mac != MAC_NOP && !EmitMac(instruction)) {
            return false;
        }
        if (instruction.ilu != ILU_NOP && !EmitIlu(instruction)) {
            return false;
        }
        const bool arl = instruction.mac == MAC_ARL;
        EmitWrites(instruction, arl);
        EmitOutput(instruction);
        if (!error_.empty()) {
            return false;
        }
    }

    if (!error_.empty()) {
        return false;
    }

    AssignInputUsages();

    std::string text = "vs_3_0\n";
    char line[96];
    std::snprintf(line, sizeof(line), "  def c%d, 0.0, 0.0, 0.0, 0.0\n", kZeroConstant);
    text += line;
    std::snprintf(line, sizeof(line), "  def c%d, 0.0, 0.0, 0.0, 1.0\n", kOneConstant);
    text += line;
    if (uses_arl_ || uses_rcc_) {
        std::snprintf(line, sizeof(line),
                      "  def c%d, 0.001, 1.884467e+019, -1.884467e+019, 5.42101e-020\n",
                      kIluHelperConstant);
        text += line;
    }
    if (uses_rcc_) {
        std::snprintf(line, sizeof(line),
                      "  def c%d, -5.42101e-020, 0.0, 0.0, 0.0\n",
                      kIluNegativeConstant);
        text += line;
    }
    // Every output the pixel combiner may read is declared, so the shader
    // always links against the translated pixel shader.
    for (int output = 0; output < 8; ++output) {
        std::snprintf(line, sizeof(line), "  %s o%d\n", output_declaration(output),
                      output);
        text += line;
    }
    // Fog factor carrier for the pixel combiner (see kFogVaryingOutput).
    std::snprintf(line, sizeof(line), "  dcl_texcoord7 o%d\n", kFogVaryingOutput);
    text += line;
    for (uint32_t index = 0; index < kInputCount; ++index) {
        if ((used_inputs_ & (1u << index)) == 0) {
            continue;
        }
        if (input_usage_[index] == kInputUsagePosition) {
            std::snprintf(line, sizeof(line), "  dcl_position v%d\n",
                          input_register_[index]);
        } else {
            std::snprintf(line, sizeof(line), "  dcl_texcoord%u v%d\n",
                          input_usage_index_[index], input_register_[index]);
        }
        text += line;
    }
    // The position starts as (0, 0, 0, 1) and the guest registers start
    // cleared, the NV2A does the same when a program starts.
    std::snprintf(line, sizeof(line), "  mov r%d, c%d\n", kPositionRegister,
                  kOneConstant);
    text += line;
    for (uint32_t guest = 0; guest < kPositionRegister; ++guest) {
        if (!guest_used_[guest]) {
            continue;
        }
        std::snprintf(line, sizeof(line), "  mov r%d, c%d\n", host_register_[guest],
                      kZeroConstant);
        text += line;
    }
    // Every NV2A output register starts at (0, 0, 0, 1): xemu's vertex shader
    // declares oPos/oD0/oD1/oB0/oB1/oPts/oFog/oT0..3 that way. Programs that
    // write only .xy (the common texture-coordinate case) therefore keep
    // w = 1, which the pixel shader's PROJECT2D divide relies on.
    for (int stage = 0; stage < 4; ++stage) {
        std::snprintf(line, sizeof(line), "  mov r%d, c%d\n",
                      kTexcoordRegisterBase + stage, kOneConstant);
        text += line;
    }
    for (int output = 5; output <= 7; ++output) {
        std::snprintf(line, sizeof(line), "  mov o%d, c%d\n", output, kOneConstant);
        text += line;
    }
    // Fog factor defaults to 1.0 (no fog) when the program never writes oFog,
    // matching the FOG register's alpha when fog is disabled.
    std::snprintf(line, sizeof(line), "  mov o%d, c%d.wwww\n", kFogVaryingOutput,
                  kOneConstant);
    text += line;
    text += body_;
    // The console's texture stages scale the texcoord outputs by the reciprocal
    // of the bound texture's size, so titles may hand the vertex shader texel
    // coordinates (a 2D blit uses 0..width).  The draw path uploads the scale
    // per stage; 1 means the coordinates are already normalised.
    for (int stage = 0; stage < 4; ++stage) {
        std::snprintf(line, sizeof(line), "  mul o%d, r%d, c%d\n", 1 + stage,
                      kTexcoordRegisterBase + stage, kTexcoordScaleConstant + stage);
        text += line;
    }
    // Xbox vertex shaders output screen-space coordinates (render target
    // pixels, unnormalised z); convert them back to clip space so the host
    // viewport can place them.  c59 holds the guest viewport offset and c192
    // the reciprocal of its scale, uploaded by the draw path.
    std::snprintf(line, sizeof(line), "  add r%d.xyz, r%d.xyz, -c%d.xyz\n",
                  scratch_mac_, kPositionRegister, kViewportOffsetConstant);
    text += line;
    std::snprintf(line, sizeof(line), "  mul r%d.xyz, r%d.xyz, c%d.xyz\n",
                  scratch_mac_, scratch_mac_, kInverseScaleConstant);
    text += line;
    // The console saturates the depth to the viewport range instead of
    // clipping at the far plane; D3D9 clips z > w.  Titles rely on this for
    // screen-space overlays that sit exactly on the far plane (for example a
    // quad built with z = 1.005).
    std::snprintf(line, sizeof(line), "  max r%d.z, r%d.z, c%d.x\n", scratch_mac_,
                  scratch_mac_, kZeroConstant);
    text += line;
    std::snprintf(line, sizeof(line), "  min r%d.z, r%d.z, c%d.w\n", scratch_mac_,
                  scratch_mac_, kOneConstant);
    text += line;
    // NV2A w-buffering (Xbox D3DZB_USEW, which this title uses for every draw)
    // compares 1/w instead of the program's z, so a screen-space pass may leave
    // any garbage in z: the UI quads all sit at one depth and draw order alone
    // decides them.  The host interpolates z/w, so the NDC depth has to be the
    // console's 1/w saturating at the near plane, just like its 0..1 w buffer.
    // c193.x selects the two formulas and is uploaded per draw.
    std::snprintf(line, sizeof(line), "  rcp r%d.w, r%d.wwww\n", scratch_mac_,
                  kPositionRegister);
    text += line;
    std::snprintf(line, sizeof(line), "  sub r%d.w, c%d.www, r%d.w\n", scratch_mac_,
                  kOneConstant, scratch_mac_);
    text += line;
    std::snprintf(line, sizeof(line), "  max r%d.w, r%d.w, c%d.xxxx\n", scratch_mac_,
                  scratch_mac_, kZeroConstant);
    text += line;
    std::snprintf(line, sizeof(line), "  mul r%d.z, r%d.z, c%d.yyyy\n", scratch_mac_,
                  scratch_mac_, kDepthModeConstant);
    text += line;
    std::snprintf(line, sizeof(line), "  mad r%d.z, r%d.w, c%d.xxxx, r%d.z\n",
                  scratch_mac_, scratch_mac_, kDepthModeConstant, scratch_mac_);
    text += line;
    std::snprintf(line, sizeof(line), "  mul o0.xyz, r%d.xyz, r%d.wwww\n",
                  scratch_mac_, kPositionRegister);
    text += line;
    std::snprintf(line, sizeof(line), "  mov o0.w, r%d.wwww\n", kPositionRegister);
    text += line;

    assembly = std::move(text);
    return true;
}

bool ReadGuest(uint32_t address, void* destination, size_t size) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (guest::query_memory_info(reinterpret_cast<void*>(static_cast<uintptr_t>(address)), &mbi,
                     sizeof(mbi)) == 0 ||
        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return false;
    }
    const SIZE_T available =
        mbi.RegionSize - (address - static_cast<uint32_t>(
                              reinterpret_cast<uintptr_t>(mbi.BaseAddress)));
    if (size > available) {
        return false;
    }
    std::memcpy(destination, guest::ptr<const void>(address), size);
    return true;
}

}  // namespace

bool translate(uint32_t object, Translation& out) {
    out = Translation{};

    uint32_t header[4] = {};
    if (!ReadGuest(object, header, sizeof(header))) {
        out.error = "shader object is not readable";
        return false;
    }
    if (header[1] & (kFlagVersionNotXvs | kFlagVersionXvs3)) {
        char text[96];
        std::snprintf(text, sizeof(text),
                      "shader version flags 0x%08X are not supported", header[1]);
        out.error = text;
        return false;
    }
    const uint32_t code_dwords = header[3];
    if (code_dwords == 0 || code_dwords > kMaxProgramDwords) {
        out.error = "shader program size is invalid";
        return false;
    }

    for (uint32_t index = 0; index < kInputCount; ++index) {
        uint32_t record[4] = {};
        if (!ReadGuest(object + kInputBase + index * kInputSize, record,
                       sizeof(record))) {
            out.error = "vertex declaration slots are not readable";
            return false;
        }
        out.inputs[index].stream = record[1] & 0xF;
        out.inputs[index].offset = record[2];
        out.inputs[index].type = record[3] & 0xFF;
    }

    // The program is stored as NV2A upload commands (method 0xB00), one or more
    // dwords of instruction data each.
    std::vector<uint32_t> program;
    uint32_t cursor = object + kProgramBase;
    uint32_t consumed = 0;
    while (consumed < code_dwords) {
        uint32_t command = 0;
        if (!ReadGuest(cursor, &command, sizeof(command))) {
            out.error = "shader program is not readable";
            return false;
        }
        const uint32_t dwords = command >> 18;
        if (dwords == 0 || dwords > kMaxUploadDwords) {
            char text[96];
            std::snprintf(text, sizeof(text), "bad program upload header 0x%08X", command);
            out.error = text;
            return false;
        }
        if (program.size() + dwords > kMaxProgramDwords) {
            out.error = "shader program is too large";
            return false;
        }
        const size_t previous = program.size();
        program.resize(previous + dwords);
        if (!ReadGuest(cursor + 4, &program[previous], dwords * sizeof(uint32_t))) {
            out.error = "shader program is not readable";
            return false;
        }
        cursor += 4 + dwords * 4;
        consumed += 1 + dwords;
    }

    Emitter emitter(out.inputs);
    if (!emitter.Emit(program, out.assembly)) {
        out.error = emitter.error();
        return false;
    }
    out.used_inputs = emitter.used_inputs();
    out.used_outputs = emitter.used_outputs();
    for (int constant : emitter.used_constants()) {
        out.used_constants[constant >> 5] |= 1u << (constant & 31);
    }
    for (uint32_t index = 0; index < kInputCount; ++index) {
        out.inputs[index].usage = emitter.input_usage(index);
        out.inputs[index].usage_index = emitter.input_usage_index(index);
    }
    for (int stage = 0; stage < 4; ++stage) {
        out.texcoord_input[stage] = emitter.texcoord_input()[stage];
    }
    out.token_count = static_cast<uint32_t>(program.size() / 4);
    return true;
}

}  // namespace xvs
