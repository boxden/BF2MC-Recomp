#include "platform/gfx/xps.h"

#include <cstring>
#include <string>

#include <cstdio>

namespace xps {
namespace {

// ---------------------------------------------------------------------------
// Program layout (D3DPixelShaderDef)
// ---------------------------------------------------------------------------
//
// The Xbox D3D8 runtime copies the program into the shader object verbatim
// (0x3C dwords, D3DDevice_CreatePixelShader at 0x0036a490) and the engine's
// own dumper (FUN_003a907b) prints every field, so the offsets and the bit
// positions below are proven rather than guessed.  See port/psd_dump.txt.

constexpr uint32_t kAlphaInputs = 0x00;
constexpr uint32_t kFinalCombinerInputsABCD = 0x20;
constexpr uint32_t kFinalCombinerInputsEFG = 0x24;
constexpr uint32_t kAlphaOutputs = 0x68;
constexpr uint32_t kRgbInputs = 0x88;
constexpr uint32_t kRgbOutputs = 0xB4;
constexpr uint32_t kCombinerCount = 0xD4;
constexpr uint32_t kTextureModes = 0xD8;
constexpr uint32_t kC0Mapping = 0xE4;
constexpr uint32_t kC1Mapping = 0xE8;
constexpr uint32_t kFinalConstants = 0xEC;

constexpr uint32_t kMaxStages = 8;
constexpr uint32_t kMaxConstants = 16;    // the engine's constant bank
constexpr uint32_t kMaxTextures = 4;
constexpr uint32_t kMaxInterpolators = 8;  // ps_3_0 provides eight

// Combiner registers (PS_REGISTER).
enum : uint8_t {
    kRegZero = 0x00,
    kRegC0 = 0x01,
    kRegC1 = 0x02,
    kRegFog = 0x03,
    kRegV0 = 0x04,
    kRegV1 = 0x05,
    kRegT0 = 0x08,
    kRegT1 = 0x09,
    kRegT2 = 0x0A,
    kRegT3 = 0x0B,
    kRegR0 = 0x0C,
    kRegR1 = 0x0D,
    kRegSum = 0x0E,   // V1R0_SUM, final combiner only
    kRegProd = 0x0F,  // EF_PROD, final combiner only
};

// Texture modes (PS_TEXTUREMODES).
enum : uint8_t {
    kTextureNone = 0,
    kTextureProject2D = 1,
    kTextureProject3D = 2,
    kTextureCubemap = 3,
    kTexturePassthru = 4,
    kTextureClipPlane = 5,
    kTextureBumpEnvmap = 6,
    kTextureBumpEnvmapLum = 7,
    kTextureBrdf = 8,
    kTextureDotSt = 9,
    kTextureDotZw = 10,
    kTextureDotRflctDiff = 11,
    kTextureDotRflctSpec = 12,
    kTextureDotStr3D = 13,
    kTextureDotStrCube = 14,
    kTextureDpndntAr = 15,
    kTextureDpndntGb = 16,
    kTextureDotProduct = 17,
    kTextureDotRflctSpecConst = 18,
};

// A single combiner input (one byte of a PS_COMBINERINPUTS dword).
//
// Bits 0-3 hold the register, bit 4 the channel and bits 5-7 the input
// mapping.  The channel bit means "alpha" in the colour half of a stage and
// "alpha" instead of "blue" in the alpha half; the two tables the engine
// prints (PS_CHANNEL_RGB and PS_CHANNEL_BLUE) confirm the difference.
struct Input {
    uint8_t reg = kRegZero;
    bool alpha = false;
    uint8_t mapping = 0;
};

// One destination of a combiner stage.  A stage writes up to three values:
// the A*B product, the C*D product and the combined result.
struct Output {
    uint8_t reg = kRegZero;  // kRegZero discards the value
    bool dot = false;
    bool blue_to_alpha = false;
};

// One of the two combiner pipelines of a stage (the colour and the alpha half).
struct Channel {
    Input inputs[4];
    Output ab;
    Output cd;
    uint8_t mux = kRegZero;
    bool mux_select = false;
    uint8_t mode = 0;
};

struct Stage {
    Channel rgb;
    Channel alpha;
};

uint32_t read32(const uint8_t* program, uint32_t offset) {
    uint32_t value = 0;
    std::memcpy(&value, program + offset, sizeof(value));
    return value;
}

// The four inputs of a combiner are packed into a dword, A in the most
// significant byte and D in the least significant one.
uint8_t input_byte(uint32_t word, int index) {
    return static_cast<uint8_t>((word >> (8 * (3 - index))) & 0xFF);
}

// ---------------------------------------------------------------------------
// HLSL fragments
// ---------------------------------------------------------------------------

// The input mapping (PS_INPUTMAPPING).  The unsigned mappings apply
// max(0, e); the signed ones keep the value as it is.
std::string apply_mapping(uint8_t mapping, const std::string& value) {
    // EV-0193: NV_register_combiners table 3.4 maps with max(0, e), not a
    // two-sided saturate; stage outputs are already clamped to [-1, 1].
    switch (mapping) {
        case 0: return "max(" + value + ", 0.0)";
        case 1: return "(1.0 - min(max(" + value + ", 0.0), 1.0))";
        case 2: return "((2.0 * max(" + value + ", 0.0)) - 1.0)";
        case 3: return "(1.0 - (2.0 * max(" + value + ", 0.0)))";
        case 4: return "(max(" + value + ", 0.0) - 0.5)";
        case 5: return "(0.5 - max(" + value + ", 0.0))";
        case 6: return "(" + value + ")";
        default: return "(-(" + value + "))";
    }
}

// The output mapping (PS_COMBINEROUTPUT_OUTPUTMAPPING) of a stage.
std::string apply_output_mode(uint8_t mode, const std::string& value) {
    switch (mode) {
        case 0: return "(" + value + ")";
        case 1: return "((" + value + ") - 0.5)";
        case 2: return "((" + value + ") * 2.0)";
        // EV-0197: SHIFTLEFT_1_BIAS is (x - 0.5) * 2, not 2x - 0.5
        // (psh_regs.h y=(x-0.5)*2; xemu get_output).
        case 3: return "(((" + value + ") - 0.5) * 2.0)";
        case 4: return "((" + value + ") * 4.0)";
        case 6: return "((" + value + ") * 0.5)";
        default: return "((" + value + ") - 0.5)";
    }
}

// ---------------------------------------------------------------------------
// Translator
// ---------------------------------------------------------------------------

class Translator {
public:
    bool Run(const uint8_t* program, Translation& out, uint32_t texture_modes_override,
             uint32_t texture_control, uint32_t texture_dims);

private:
    void Decode();
    void Collect();
    uint32_t StageSlot(int stage, bool first) const;
    std::string Register(uint8_t reg) const;
    std::string Base(uint8_t reg, int stage);
    std::string Constant(uint8_t reg, int stage);
    std::string StageVector(const Input& input, int stage);
    std::string StageScalar(const Input& input, int stage);
    std::string FinalVector(const Input& input, int stage);
    std::string FinalScalar(const Input& input, int stage);
    std::string Product(const std::string& left, const std::string& right, bool dot,
                         bool rgb, const char* name);
    void EmitChannel(const Channel& channel, int stage, bool rgb);
    void EmitFinalCombiner();
    std::string Fetch(uint32_t stage);
    void MarkWritten(uint8_t reg);

    uint8_t program_[kProgramSize] = {};
    Stage stages_[kMaxStages] = {};
    uint32_t stage_count_ = 0;
    bool mux_msb_ = false;
    uint32_t constant_map0_ = 0;
    uint32_t constant_map1_ = 0;
    uint32_t final_constants_ = 0;
    uint8_t texture_modes_[kMaxTextures] = {};
    uint8_t texture_dims_[kMaxTextures] = {};  // 0 2D, 1 cube, 2 volume

    uint32_t constant_slots_ = 0;
    uint32_t samplers_ = 0;
    uint32_t uv_stages_ = 0;
    bool uses_v0_ = false;
    bool uses_v1_ = false;
    bool writes_v0_ = false;
    bool writes_v1_ = false;
    bool uses_fog_ = false;
    bool uses_sum_ = false;
    bool uses_prod_ = false;
    bool has_final_ = false;
    bool sum_emitted_ = false;
    bool prod_emitted_ = false;
    bool texture_read_[kMaxTextures] = {};
    bool texture_written_[kMaxTextures] = {};
    bool uses_cube2d_ = false;
    bool uses_reflect_ = false;

    std::string text_;
};

// The stage constant slots follow PSC0Mapping / PSC1Mapping: four bits per
// stage, the least significant nibble first.  A nibble of 0xF marks a stage
// that does not use the constant.
uint32_t Translator::StageSlot(int stage, bool first) const {
    if (stage < 0 || stage >= static_cast<int>(kMaxStages)) {
        return 0x0F;
    }
    const uint32_t map = first ? constant_map0_ : constant_map1_;
    return (map >> (4 * stage)) & 0x0F;
}

// The name of a register the combiner can write to.
std::string Translator::Register(uint8_t reg) const {
    switch (reg) {
        case kRegV0: return writes_v0_ ? "ps_v0" : "ps_col0";
        case kRegV1: return writes_v1_ ? "ps_v1" : "ps_col1";
        case kRegR0: return "ps_r0";
        case kRegR1: return "ps_r1";
        case kRegT0:
        case kRegT1:
        case kRegT2:
        case kRegT3: return "ps_t" + std::to_string(reg - kRegT0);
        default: return "ps_r0";
    }
}

// The constant register a stage reads.  In the final combiner the two
// constants come from PSFinalCombinerConstants instead.
std::string Translator::Constant(uint8_t reg, int stage) {
    uint32_t slot = 0x0F;
    if (stage == static_cast<int>(kMaxStages)) {
        slot = reg == kRegC0 ? (final_constants_ & 0x0F)
                             : ((final_constants_ >> 4) & 0x0F);
    } else {
        slot = StageSlot(stage, reg == kRegC0);
    }
    if (slot >= kMaxConstants) {
        return "float4(0.0, 0.0, 0.0, 0.0)";
    }
    constant_slots_ |= 1u << slot;
    return "ps_c" + std::to_string(slot);
}

// The register an input reads, before the channel and the mapping are
// applied.  The ZERO register is a plain zero, so that the mapping alone
// decides what it contributes.
std::string Translator::Base(uint8_t reg, int stage) {
    switch (reg) {
        case kRegZero:
            return "float4(0.0, 0.0, 0.0, 0.0)";
        case kRegC0:
        case kRegC1:
            return Constant(reg, stage);
        case kRegFog:
            uses_fog_ = true;
            return "ps_fog";
        case kRegV0:
        case kRegV1:
        case kRegR0:
        case kRegR1:
        case kRegT0:
        case kRegT1:
        case kRegT2:
        case kRegT3:
            return Register(reg);
        case kRegSum:
            uses_sum_ = true;
            return "ps_sum";
        case kRegProd:
            uses_prod_ = true;
            return "ps_prod";
        default:
            return "float4(0.0, 0.0, 0.0, 0.0)";
    }
}

// An input of the colour half of a stage: the channel bit selects the colour
// vector or the alpha channel of the register.
std::string Translator::StageVector(const Input& input, int stage) {
    const std::string base = Base(input.reg, stage);
    const std::string value =
        input.alpha ? ("float3(" + base + ".a, " + base + ".a, " + base + ".a)")
                    : (base + ".rgb");
    return apply_mapping(input.mapping, value);
}

// An input of the alpha half of a stage: the channel bit selects the blue or
// the alpha channel of the register.
std::string Translator::StageScalar(const Input& input, int stage) {
    const std::string base = Base(input.reg, stage);
    const std::string value = "(" + base + ")" + (input.alpha ? ".a" : ".b");
    return apply_mapping(input.mapping, value);
}

// An input of the final combiner.  The colour half reads the colour vector or
// the alpha channel, the alpha half always reads the alpha channel.
std::string Translator::FinalVector(const Input& input, int stage) {
    const std::string base = Base(input.reg, stage);
    const std::string value =
        input.alpha ? ("float3(" + base + ".a, " + base + ".a, " + base + ".a)")
                    : (base + ".rgb");
    return apply_mapping(input.mapping, value);
}

std::string Translator::FinalScalar(const Input& input, int stage) {
    // EV-0199: the final combiner's G is single-channel like a stage-alpha
    // input: the channel bit selects .b (blue) or .a (alpha). xemu
    // get_input_var(..., is_alpha=true) and Cxbx FinalCombinerStageHlsl
    // (channel_index_Alpha) both apply that selector; reading .a
    // unconditionally ignored the encoded channel. All 43 title dumps carry
    // channel=1, so the rendered alpha is unchanged.
    const std::string base = Base(input.reg, stage);
    const std::string value = "(" + base + ")" + (input.alpha ? ".a" : ".b");
    return apply_mapping(input.mapping, value);
}

// The texture fetch for a stage.  The register is sampled where it is read,
// which keeps the register pressure inside the eight shader model 3
// temporaries.
std::string Translator::Fetch(uint32_t stage) {
    const uint8_t mode = texture_modes_[stage];
    const std::string sampler = "ps_s" + std::to_string(stage);
    const std::string uv = "ps_uv" + std::to_string(stage);
    if (mode == kTextureNone) {
        return "float4(0.0, 0.0, 0.0, 1.0)";
    }
    if (mode == kTexturePassthru) {
        // EV-0202: xemu clamps the passthrough coordinate to [0,1].
        return "clamp(" + uv + ", 0.0, 1.0)";
    }
    if (mode == kTextureCubemap) {
        // The driver rewrites normal sampling stages to CUBEMAP only for a
        // cube texture; a 2D texture on this mode is remapped like a cube.
        if (texture_dims_[stage] != kTextureDimCube) {
            return "tex2D(" + sampler + ", ps_cube2d(" + uv + ".xyz))";
        }
        return "texCUBE(" + sampler + ", " + uv + ".xyz)";
    }
    if (mode == kTextureProject3D) {
        // PROJECT3D samples with the projected xyz/w (xemu: textureProj of
        // pT.xyzw), not a plain 3D fetch of xyz.
        if (texture_dims_[stage] == kTextureDim3D) {
            return "tex3Dproj(" + sampler + ", " + uv + ")";
        }
        return "tex2Dproj(" + sampler + ", " + uv + ")";
    }
    if (mode == kTextureProject2D) {
        // The NV2A PROJECT2D stage divides s/t by the texture q; xemu's
        // PROJECT2D path is textureProj(...pT.xyw).  The vertex shader leaves
        // q at the NV2A output default of 1 when the guest writes only .xy.
        return "tex2Dproj(" + sampler + ", " + uv + ")";
    }
    // EV-0208: the DOT_* modes generate their coordinates from dot products of
    // the interpolated pT1..3 against the texels of the previous stages
    // (xemu psh.c with the DOT_RGBMAPPING mapping, identity for this title's
    // 0x210000 SHADERCTL default).
    auto dot_term = [](uint32_t source) {
        return "dot(ps_uv" + std::to_string(source) + ".xyz, ps_t" +
               std::to_string(source - 1) + ".rgb)";
    };
    if (mode == kTextureDotProduct || mode == kTextureDotZw) {
        // The dot product feeds depth only; the texel itself is zero and no
        // texture is sampled (xemu returns t = vec4(0) with no sampler).
        return "float4(0.0, 0.0, 0.0, 0.0)";
    }
    if (mode == kTextureDotSt) {
        // dotST = (dot_{i-1}, dot_i); DOT_ST is always a 2D texture.
        return "tex2D(" + sampler + ", float2(" + dot_term(stage - 1) + ", " +
               dot_term(stage) + "))";
    }
    if (mode == kTextureDotStr3D || mode == kTextureDotStrCube ||
        mode == kTextureDotRflctSpec) {
        const std::string dots = "float3(" + dot_term(1) + ", " + dot_term(2) + ", " +
                                 dot_term(3) + ")";
        std::string coords = dots;
        if (mode == kTextureDotRflctSpec) {
            coords = "ps_reflect(" + dots + ", float3(ps_uv1.w, ps_uv2.w, ps_uv3.w))";
        }
        if (texture_dims_[stage] == kTextureDimCube) {
            return "texCUBE(" + sampler + ", " + coords + ")";
        }
        if (texture_dims_[stage] == kTextureDim3D) {
            return "tex3D(" + sampler + ", " + coords + ")";
        }
        if (mode == kTextureDotStr3D) {
            return "tex2D(" + sampler + ", " + coords + ".xy)";
        }
        return "tex2D(" + sampler + ", ps_cube2d(" + coords + "))";
    }
    static bool warned = false;
    if (!warned) {
        warned = true;
        std::fprintf(stderr, "[xps] texture mode %u approximated by plain fetch\n", mode);
    }
    return "tex2D(" + sampler + ", " + uv + ".xy)";
}

// A times B, either as a component wise product or as a dot product.  The
// dot product of the colour half replaces the colour by a scalar.
std::string Translator::Product(const std::string& left, const std::string& right, bool dot,
                                bool rgb, const char* name) {
    if (!dot || !rgb) {
        // The alpha half holds a single component, so the dot product of two
        // scalars is their product.
        return "((" + left + ") * (" + right + "))";
    }
    const std::string variable = std::string("ps_dot_") + name;
    text_ += "        float " + variable + " = dot((" + left + "), (" + right + "));\n";
    return "(float3(" + variable + ", " + variable + ", " + variable + "))";
}

// Writes one half of a combiner stage.
//
// A stage computes the A*B product, the C*D product and their combination.
// The three destination fields select where each of them is written; a
// discarded destination only drops the write, the product itself is still
// part of the combined result.  Every written value is clamped to [-1, 1]
// after its output scale/bias (NV_register_combiners 3.8.12.2), so later
// stages never see an amplified intermediate.
void Translator::EmitChannel(const Channel& channel, int stage, bool rgb) {
    if (channel.ab.reg == kRegZero && channel.cd.reg == kRegZero &&
        channel.mux == kRegZero) {
        return;
    }

    const std::string a = rgb ? StageVector(channel.inputs[0], stage)
                               : StageScalar(channel.inputs[0], stage);
    const std::string b = rgb ? StageVector(channel.inputs[1], stage)
                               : StageScalar(channel.inputs[1], stage);
    const std::string c = rgb ? StageVector(channel.inputs[2], stage)
                               : StageScalar(channel.inputs[2], stage);
    const std::string d = rgb ? StageVector(channel.inputs[3], stage)
                               : StageScalar(channel.inputs[3], stage);

    text_ += "    {\n";
    const std::string ab = Product(a, b, channel.ab.dot, rgb, "ab");
    const std::string cd = Product(c, d, channel.cd.dot, rgb, "cd");

    // The A*B product.
    if (channel.ab.reg != kRegZero) {
        const std::string dest = Register(channel.ab.reg);
        MarkWritten(channel.ab.reg);
        const std::string value = "clamp(" + apply_output_mode(channel.mode, ab) +
                                  ", -1.0, 1.0)";
        if (rgb) {
            text_ += "        " + dest + ".rgb = " + value + ";\n";
            if (channel.ab.blue_to_alpha) {
                text_ += "        " + dest + ".a = (" + value + ").b;\n";
            }
        } else {
            text_ += "        " + dest + ".a = " + value + ";\n";
        }
    }

    // The C*D product.
    if (channel.cd.reg != kRegZero) {
        const std::string dest = Register(channel.cd.reg);
        MarkWritten(channel.cd.reg);
        const std::string value = "clamp(" + apply_output_mode(channel.mode, cd) +
                                  ", -1.0, 1.0)";
        if (rgb) {
            text_ += "        " + dest + ".rgb = " + value + ";\n";
            if (channel.cd.blue_to_alpha) {
                text_ += "        " + dest + ".a = (" + value + ").b;\n";
            }
        } else {
            text_ += "        " + dest + ".a = " + value + ";\n";
        }
    }

    // The combined result of the stage.
    if (channel.mux != kRegZero) {
        std::string combined;
        if (channel.mux_select) {
            // The spare register picks one of the two products.
            const std::string condition =
                mux_msb_ ? "(ps_r0.a >= 0.5)" : "(fmod(ps_r0.a * 255.0, 2.0) >= 1.0)";
            combined = "(" + condition + " ? " + cd + " : " + ab + ")";
        } else {
            combined = "(" + ab + " + " + cd + ")";
        }
        const std::string dest = Register(channel.mux);
        MarkWritten(channel.mux);
        const std::string value =
            "clamp(" + apply_output_mode(channel.mode, combined) + ", -1.0, 1.0)";
        if (rgb) {
            text_ += "        " + dest + ".rgb = " + value + ";\n";
        } else {
            text_ += "        " + dest + ".a = " + value + ";\n";
        }
    }
    text_ += "    }\n";
}

// A combiner may write to a texture register, which replaces the sampled
// value for the stages that follow.
void Translator::MarkWritten(uint8_t reg) {
    if (reg < kRegT0 || reg >= kRegT0 + kMaxTextures) {
        return;
    }
    texture_written_[reg - kRegT0] = true;
}

// The final combiner folds the last stage into the frame buffer colour.
//
// The colour half computes (A*B) + C + D, the alpha half computes (E*F) + G.
// E and F also feed the EF_PROD register, which the colour inputs may read.
void Translator::EmitFinalCombiner() {
    const uint32_t abcd = read32(program_, kFinalCombinerInputsABCD);
    const uint32_t efg = read32(program_, kFinalCombinerInputsEFG);
    const uint8_t flags = static_cast<uint8_t>(efg & 0xFF);
    const bool clamp_sum = (flags & 0x80) != 0;
    const bool complement_v1 = (flags & 0x40) != 0;
    const bool complement_r0 = (flags & 0x20) != 0;

    Input inputs[7];
    for (int index = 0; index < 4; ++index) {
        const uint8_t byte = input_byte(abcd, index);
        inputs[index].reg = byte & 0x0F;
        inputs[index].alpha = (byte & 0x10) != 0;
        inputs[index].mapping = (byte >> 5) & 0x07;
    }
    for (int index = 0; index < 3; ++index) {
        const uint8_t byte = input_byte(efg, index);
        inputs[4 + index].reg = byte & 0x0F;
        inputs[4 + index].alpha = (byte & 0x10) != 0;
        inputs[4 + index].mapping = (byte >> 5) & 0x07;
    }

    const int stage = static_cast<int>(kMaxStages);
    const std::string e = FinalVector(inputs[4], stage);
    const std::string f = FinalVector(inputs[5], stage);

    if (uses_prod_ && !prod_emitted_) {
        // EV-0198: E_TIMES_F_NV / SPARE0_PLUS_SECONDARY_COLOR_NV have a fixed
        // zero alpha (NV_register_combiners 3.8.12.4; xemu vsh/psh uses
        // vec4(rgb, 0.0) for both). Multiplying the source alphas here made
        // the pseudo-register's .a differ from hardware.
        text_ += "    float4 ps_prod = float4((" + e + ") * (" + f + "), 0.0);\n";
        prod_emitted_ = true;
    }

    if (uses_sum_ && !sum_emitted_) {
        const std::string v1 = complement_v1 ? "(1.0 - " + Register(kRegV1) + ")"
                                             : Register(kRegV1);
        const std::string r0 = complement_r0 ? "(1.0 - ps_r0)" : "ps_r0";
        const std::string sum = "(" + v1 + " + " + r0 + ")";
        // EV-0198: the sum pseudo-register's alpha is likewise fixed at 0
        // (xemu: vec4(v1.rgb + r0.rgb, 0.0)); saturate only ever applied to rgb.
        text_ += "    float4 ps_sum = " +
                 (clamp_sum ? "float4(saturate(" + sum + ".rgb), 0.0)"
                            : "float4(" + sum + ".rgb, 0.0)") +
                 ";\n";
        sum_emitted_ = true;
    }

    const std::string a = FinalVector(inputs[0], stage);
    const std::string b = FinalVector(inputs[1], stage);
    const std::string c = FinalVector(inputs[2], stage);
    const std::string d = FinalVector(inputs[3], stage);
    const std::string g = FinalScalar(inputs[6], stage);

    // EV-0192, NV_register_combiners 3.8.12.3: fcoc = [A*B + (1-A)*C + D, G].
    // E*F exists only as the E_TIMES_F_NV pseudo-register that an input can
    // select (ps_prod below), it is not added to the alpha output.
    text_ += "    float3 ps_colour = (" + a + ") * (" + b + ") + (1.0 - (" + a + ")) * (" +
             c + ") + " + d + ";\n";
    text_ += "    float ps_alpha = " + g + ";\n";
    text_ += "    return float4(saturate(ps_colour), saturate(ps_alpha));\n";
}

void Translator::Collect() {
    for (uint32_t stage = 0; stage < stage_count_; ++stage) {
        const Stage& current = stages_[stage];
        const Channel* channels[2] = {&current.rgb, &current.alpha};
        for (const Channel* channel : channels) {
            for (const Input& input : channel->inputs) {
                switch (input.reg) {
                    case kRegV0: uses_v0_ = true; break;
                    case kRegV1: uses_v1_ = true; break;
                    case kRegFog: uses_fog_ = true; break;
                    case kRegC0:
                    case kRegC1: {
                        const uint32_t slot = StageSlot(static_cast<int>(stage),
                                                       input.reg == kRegC0);
                        if (slot < kMaxConstants) {
                            constant_slots_ |= 1u << slot;
                        }
                        break;
                    }
                    case kRegT0:
                    case kRegT1:
                    case kRegT2:
                    case kRegT3:
                        texture_read_[input.reg - kRegT0] = true;
                        break;
                    default: break;
                }
            }
            const Output* outputs[2] = {&channel->ab, &channel->cd};
            for (const Output* output : outputs) {
                if (output->reg == kRegV0) writes_v0_ = true;
                if (output->reg == kRegV1) writes_v1_ = true;
            }
            if (channel->mux == kRegV0) writes_v0_ = true;
            if (channel->mux == kRegV1) writes_v1_ = true;
        }
    }

    // The final combiner may read the vertex colours and the fog as well.
    if (has_final_) {
        const uint32_t abcd = read32(program_, kFinalCombinerInputsABCD);
        const uint32_t efg = read32(program_, kFinalCombinerInputsEFG);
        const uint32_t words[2] = {abcd, efg};
        for (uint32_t word : words) {
            for (int index = 0; index < 4; ++index) {
                const uint8_t reg = input_byte(word, index) & 0x0F;
                if (reg == kRegV0) uses_v0_ = true;
                if (reg == kRegV1) uses_v1_ = true;
                if (reg == kRegFog) uses_fog_ = true;
                if (reg == kRegSum) uses_sum_ = true;
                if (reg == kRegProd) uses_prod_ = true;
                // The final combiner may sample a texture register directly; a
                // register that no stage fetched has to be declared all the same.
                if (reg >= kRegT0 && reg < kRegT0 + kMaxTextures) {
                    texture_read_[reg - kRegT0] = true;
                }
                if (reg == kRegC0 || reg == kRegC1) {
                    const uint32_t slot = reg == kRegC0 ? (final_constants_ & 0x0F)
                                                        : ((final_constants_ >> 4) & 0x0F);
                    if (slot < kMaxConstants) {
                        constant_slots_ |= 1u << slot;
                    }
                }
            }
        }
    }

    // Writing a vertex colour needs the interpolator as the initial value.
    if (writes_v0_) uses_v0_ = true;
    if (writes_v1_) uses_v1_ = true;

    // EV-0208: a DOT_* fetch reads the interpolated pT and the texel of the
    // earlier stages, so those stages have to fetch (and interpolate) too.
    // Dependencies only point downwards, so walking the stages backwards
    // resolves chains in one pass.
    for (int stage = kMaxTextures - 1; stage >= 0; --stage) {
        if (!texture_read_[stage] && !texture_written_[stage]) {
            continue;
        }
        const uint8_t mode = texture_modes_[stage];
        if (mode == kTextureDotSt) {
            for (int source = stage - 2; source < stage; ++source) {
                if (source < 0) {
                    continue;
                }
                texture_read_[source] = true;
                uv_stages_ |= 1u << source;
            }
        } else if (mode == kTextureDotStr3D || mode == kTextureDotStrCube ||
                   mode == kTextureDotRflctSpec) {
            for (int source = 0; source < stage; ++source) {
                texture_read_[source] = true;
                uv_stages_ |= 1u << source;
            }
        }
    }

    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if (!texture_read_[stage]) {
            continue;
        }
        const uint8_t mode = texture_modes_[stage];
        if (mode == kTextureNone) {
            continue;
        }
        uv_stages_ |= 1u << stage;
        if (mode != kTexturePassthru && mode != kTextureDotProduct &&
            mode != kTextureDotZw) {
            samplers_ |= 1u << stage;
        }
    }
}

void Translator::Decode() {
    for (uint32_t stage = 0; stage < stage_count_; ++stage) {
        const uint32_t rgb_out = read32(program_, kRgbOutputs + stage * 4);
        const uint32_t alpha_out = read32(program_, kAlphaOutputs + stage * 4);
        Channel* channels[2] = {&stages_[stage].rgb, &stages_[stage].alpha};
        const uint32_t inputs[2] = {read32(program_, kRgbInputs + stage * 4),
                                    read32(program_, kAlphaInputs + stage * 4)};
        const uint32_t outputs[2] = {rgb_out, alpha_out};
        for (int index = 0; index < 2; ++index) {
            Channel& channel = *channels[index];
            for (int input = 0; input < 4; ++input) {
                const uint8_t byte = input_byte(inputs[index], input);
                channel.inputs[input].reg = byte & 0x0F;
                channel.inputs[input].alpha = (byte & 0x10) != 0;
                channel.inputs[input].mapping = (byte >> 5) & 0x07;
            }
            const uint32_t word = outputs[index];
            channel.cd.reg = word & 0x0F;
            channel.ab.reg = (word >> 4) & 0x0F;
            channel.mux = (word >> 8) & 0x0F;
            channel.cd.dot = ((word >> 12) & 0x01) != 0;
            channel.ab.dot = ((word >> 13) & 0x01) != 0;
            channel.mux_select = ((word >> 14) & 0x01) != 0;
            channel.mode = (word >> 15) & 0x07;
            channel.cd.blue_to_alpha = ((word >> 18) & 0x01) != 0;
            channel.ab.blue_to_alpha = ((word >> 19) & 0x01) != 0;
        }
    }
}

bool Translator::Run(const uint8_t* program, Translation& out,
                     uint32_t texture_modes_override, uint32_t texture_control,
                     uint32_t texture_dims) {
    std::memcpy(program_, program, kProgramSize);

    const uint32_t count = read32(program_, kCombinerCount);
    stage_count_ = count & 0x0F;
    // EV-0195: PS_COMBINERCOUNT(count, flags) = flags << 8 | count, so
    // MUX_MSB is bit 8 of the dword (0x11101 for every mission shader),
    // not bit 20.
    mux_msb_ = (count & 0x00000100u) != 0;
    if (stage_count_ == 0 || stage_count_ > kMaxStages) {
        out.error = "combiner count " + std::to_string(stage_count_) + " is out of range";
        return false;
    }

    constant_map0_ = read32(program_, kC0Mapping);
    constant_map1_ = read32(program_, kC1Mapping);
    final_constants_ = read32(program_, kFinalConstants);

    // EV-0202: the hardware pipeline reads the adjusted modes from
    // NV097 SET_SHADER_STAGE_PROGRAM (0x1E70), which the driver rewrites
    // per bind from the program image plus the bound texture's
    // dimensionality and the stage enable (xemu psh.c). Using the
    // program image sampled 2D where the console samples a cube.
    const uint32_t modes = texture_modes_override != kTextureModesFromProgram
                               ? texture_modes_override
                               : read32(program_, kTextureModes);
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        texture_modes_[stage] = static_cast<uint8_t>((modes >> (5 * stage)) & 0x1F);
        if (texture_modes_[stage] > kTextureDotRflctSpecConst) {
            out.error = "texture mode " + std::to_string(texture_modes_[stage]) +
                        " is unknown";
            return false;
        }
        // EV-0208: the driver's mode rewrite keeps the DOT_* modes intact, so
        // the fetch needs the dimensionality of the bound texture; where it is
        // not supplied, modes that imply it decide and the rest is 2D.
        if (texture_dims == kTextureDimsUnknown) {
            const uint8_t mode = texture_modes_[stage];
            texture_dims_[stage] = mode == kTextureCubemap || mode == kTextureDotStrCube
                                       ? kTextureDimCube
                                       : mode == kTextureProject3D || mode == kTextureDotStr3D
                                             ? kTextureDim3D
                                             : kTextureDim2D;
        } else {
            texture_dims_[stage] = static_cast<uint8_t>((texture_dims >> (2 * stage)) & 3);
        }
    }

    Decode();

    const uint32_t final_abcd = read32(program_, kFinalCombinerInputsABCD);
    const uint32_t final_efg = read32(program_, kFinalCombinerInputsEFG);
    has_final_ = final_abcd != 0 || final_efg != 0;

    Collect();

    // The interpolators the shader model 3 pixel pipeline can carry.
    uint32_t interpolators = 0;
    if (uses_v0_) ++interpolators;
    if (uses_v1_) ++interpolators;
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if (uv_stages_ & (1u << stage)) ++interpolators;
    }
    if (interpolators > kMaxInterpolators) {
        out.error = "the shader needs " + std::to_string(interpolators) +
                    " interpolators, ps_3_0 provides " +
                    std::to_string(kMaxInterpolators);
        return false;
    }

    // --- header ------------------------------------------------------------
    // The DOT_* helpers are decided before the body is emitted, because the
    // fetch expressions live in the register declarations above the stages.
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if ((samplers_ & (1u << stage)) == 0) {
            continue;
        }
        const uint8_t mode = texture_modes_[stage];
        if (mode == kTextureDotRflctSpec) {
            uses_reflect_ = true;
        }
        if (texture_dims_[stage] != kTextureDimCube &&
            (mode == kTextureCubemap || mode == kTextureDotStrCube ||
             mode == kTextureDotRflctSpec)) {
            uses_cube2d_ = true;
        }
    }
    text_ += "// Translated from the Xbox pixel combiner.\n";
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if ((samplers_ & (1u << stage)) == 0) {
            continue;
        }
        // EV-0202/EV-0208: the sampler type has to match the fetch (xemu
        // get_sampler_type); declaring sampler2D for a cube/volume stage made
        // D3DCompile reject the shader at creation time.  The DOT_* modes
        // depend on the bound texture's dimensionality, not on the mode alone.
        const uint8_t mode = texture_modes_[stage];
        const uint8_t dim = texture_dims_[stage];
        const char* type = "sampler2D";
        if (mode == kTextureCubemap || mode == kTextureDotStrCube ||
            mode == kTextureDotRflctSpec) {
            type = dim == kTextureDimCube ? "samplerCUBE" : "sampler2D";
        } else if (mode == kTextureProject3D || mode == kTextureDotStr3D) {
            type = dim == kTextureDim3D ? "sampler3D" : "sampler2D";
        }
        text_ += std::string(type) + " ps_s" + std::to_string(stage) + " : register(s" +
                 std::to_string(stage) + ");\n";
    }
    // EV-0208: helpers for the DOT_* coordinate generation (xemu psh.c
    // remapCubeTo2D / the RFLCT_SPEC reflection vector).
    if (uses_cube2d_) {
        text_ += "float2 ps_cube2d(float3 c) {\n";
        text_ += "    float3 a = abs(c);\n";
        text_ += "    float2 uv;\n";
        text_ += "    if (a.x > a.y && a.x > a.z) {\n";
        text_ += "        uv = c.x > 0.0 ? float2(-c.z, c.y) : float2(c.z, c.y);\n";
        text_ += "        uv /= a.x;\n";
        text_ += "    } else if (a.y > a.x && a.y > a.z) {\n";
        text_ += "        uv = c.y > 0.0 ? float2(c.x, -c.z) : float2(c.x, c.z);\n";
        text_ += "        uv /= a.y;\n";
        text_ += "    } else {\n";
        text_ += "        uv = c.z > 0.0 ? float2(c.x, c.y) : float2(-c.x, c.y);\n";
        text_ += "        uv /= a.z;\n";
        text_ += "    }\n";
        text_ += "    return uv;\n";
        text_ += "}\n";
    }
    if (uses_reflect_) {
        text_ += "float3 ps_reflect(float3 n, float3 e) {\n";
        text_ += "    return 2.0 * n * dot(n, e) / dot(n, n) - e;\n";
        text_ += "}\n";
    }
    for (uint32_t slot = 0; slot < kMaxConstants; ++slot) {
        if ((constant_slots_ & (1u << slot)) == 0) {
            continue;
        }
        text_ += "uniform float4 ps_c" + std::to_string(slot) + " : register(c" +
                 std::to_string(slot) + ");\n";
    }
    if (uses_fog_) {
        text_ += "uniform float4 ps_fogc : register(c16);\n";
        // EV-0201: x = enable, y = NV097 fog mode (GL enum), z/w = fog params.
        text_ += "uniform float4 ps_foginfo : register(c17);\n";
    }
    // EV-0203: color key colours (A,R,G,B bytes as floats) for the stages
    // whose live control0 has a color-key mode; ALPHAKILL needs no uniform.
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if (((texture_control >> (4 + 2 * stage)) & 3u) == 0) {
            continue;
        }
        text_ += "uniform float4 ps_ck" + std::to_string(stage) + " : register(c" +
                 std::to_string(19 + stage) + ");\n";
    }

    // --- signature ---------------------------------------------------------
    std::string signature = "float4 ps_main(";
    bool first = true;
    auto add_input = [&signature, &first](const std::string& type, const std::string& name,
                                          const std::string& semantic) {
        if (!first) signature += ", ";
        first = false;
        signature += type + " " + name + " : " + semantic;
    };
    if (uses_v0_) add_input("float4", "ps_col0", "COLOR0");
    if (uses_v1_) add_input("float4", "ps_col1", "COLOR1");
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if (uv_stages_ & (1u << stage)) {
            add_input("float4", "ps_uv" + std::to_string(stage),
                      "TEXCOORD" + std::to_string(stage));
        }
    }
    // FOG register: rgb is the fog colour, alpha is the interpolated per-vertex
    // fog factor (NV_register_combiners: "the alpha component of the fog
    // register is the fragment's fog factor"). D3D9 pixel shaders cannot read
    // the oFog register, so the translated vertex shader also passes it through
    // TEXCOORD7.
    if (uses_fog_) add_input("float4", "ps_fogf", "TEXCOORD7");
    signature += ") : COLOR0\n{\n";
    text_ += signature;

    // --- registers ---------------------------------------------------------
    if (writes_v0_) text_ += "    float4 ps_v0 = ps_col0;\n";
    if (writes_v1_) text_ += "    float4 ps_v1 = ps_col1;\n";
    if (uses_fog_) {
        // EV-0201: FOG.a is the fog unit's factor for the interpolated oFog.x
        // (a distance), not the raw vertex output. The driver's Begin-time
        // flush programs the unit from the D3D8 fog states
        // (FUN_0036c8d0 -> 0x2A4 enable / 0x29C GL mode / 0x9C0..0x9C4
        // params computed as 1+end*(1/(end-start)) and -1/(end-start), or
        // the density scaled by -1/(2 ln 256) / -1/(2 sqrt(ln 256))).
        // xemu glsl/vsh.c and Cxbx CxbxPixelShaderTemplate.hlsl apply the
        // same curve; disabled means factor 1.
        text_ += "    float ps_fog_d = ps_fogf.x;\n";
        text_ += "    float ps_fog_lin = ps_foginfo.z + ps_fog_d * ps_foginfo.w - 1.0;\n";
        text_ += "    float ps_fog_exp = ps_foginfo.z + exp2(ps_fog_d * ps_foginfo.w * 16.0) - 1.5;\n";
        text_ += "    float ps_fog_exp2 = ps_foginfo.z + exp2(-ps_fog_d * ps_fog_d * "
                 "ps_foginfo.w * ps_foginfo.w * 32.0) - 1.5;\n";
        text_ += "    float ps_fog_v = (ps_foginfo.y == 2048.0) ? ps_fog_exp\n";
        text_ += "                   : (ps_foginfo.y == 2049.0) ? ps_fog_exp2\n";
        text_ += "                   : (ps_foginfo.y == 2050.0) ? abs(ps_fog_exp)\n";
        text_ += "                   : (ps_foginfo.y == 2051.0) ? abs(ps_fog_exp2)\n";
        text_ += "                   : (ps_foginfo.y == 2052.0) ? abs(ps_fog_lin)\n";
        text_ += "                   : ps_fog_lin;\n";
        text_ += "    float ps_fog_f = ps_foginfo.x != 0.0 ? saturate(ps_fog_v) : 1.0;\n";
        text_ += "    float4 ps_fog = float4(ps_fogc.rgb, ps_fog_f);\n";
    }
    text_ += "    float4 ps_r0 = float4(0.0, 0.0, 0.0, 0.0);\n";
    text_ += "    float4 ps_r1 = float4(0.0, 0.0, 0.0, 0.0);\n";
    for (uint32_t index = 0; index < kMaxTextures; ++index) {
        if (!texture_read_[index] && !texture_written_[index]) {
            continue;
        }
        if (texture_modes_[index] == kTextureNone) {
            text_ += "    float4 ps_t" + std::to_string(index) +
                     " = float4(0.0, 0.0, 0.0, 1.0);\n";
            continue;
        }
        text_ += "    float4 ps_t" + std::to_string(index) + " = " + Fetch(index) + ";\n";
    }

    // EV-0203: ALPHAKILL and color key act on the fetched texel before any
    // combiner stage reads it (xemu psh.c emits them right after the sample):
    // alpha kill discards t.a == 0; the color key compares the rounded bytes
    // against SET_COLOR_KEY_COLOR and either discards, zeroes t.a, or zeroes
    // the whole texel depending on the 2-bit mode. X formats compare RGB only.
    for (uint32_t stage = 0; stage < kMaxTextures; ++stage) {
        if ((samplers_ & (1u << stage)) == 0) {
            continue;
        }
        const bool alpha_kill = (texture_control & (1u << stage)) != 0;
        const uint32_t key_mode = (texture_control >> (4 + 2 * stage)) & 3u;
        const bool compare_alpha = (texture_control & (1u << (12 + stage))) != 0;
        const std::string t = "ps_t" + std::to_string(stage);
        if (alpha_kill) {
            text_ += "    if (" + t + ".a == 0.0) { discard; }\n";
        }
        if (key_mode != 0) {
            const std::string key = "ps_ck" + std::to_string(stage);
            const std::string bytes = "ps_ckb" + std::to_string(stage);
            text_ += "    float4 " + bytes + " = floor(" + t + " * 255.0 + 0.5);\n";
            std::string match = "(" + bytes + ".r == " + key + ".y && " + bytes + ".g == " +
                                key + ".z && " + bytes + ".b == " + key + ".w)";
            if (compare_alpha) {
                match = "(" + bytes + ".a == " + key + ".x && " + match + ")";
            }
            if (key_mode == 1) {
                text_ += "    if (" + match + ") { " + t + ".a = 0.0; }\n";
            } else if (key_mode == 2) {
                text_ += "    if (" + match + ") { " + t +
                         " = float4(0.0, 0.0, 0.0, 0.0); }\n";
            } else {
                text_ += "    if (" + match + ") { discard; }\n";
            }
        }
    }

    // --- stages ------------------------------------------------------------
    for (uint32_t stage = 0; stage < stage_count_; ++stage) {
        EmitChannel(stages_[stage].rgb, static_cast<int>(stage), true);
        EmitChannel(stages_[stage].alpha, static_cast<int>(stage), false);
    }

    // --- final combiner ----------------------------------------------------
    if (has_final_) {
        EmitFinalCombiner();
    } else {
        text_ += "    return ps_r0;\n";
    }

    text_ += "}\n";

    out.source = text_;
    out.constant_slots = constant_slots_;
    out.samplers = samplers_;
    out.uv_stages = uv_stages_;
    out.stages = stage_count_;
    return true;
}

}  // namespace

bool translate(const uint8_t* program, Translation& out, uint32_t texture_modes,
               uint32_t texture_control, uint32_t texture_dims) {
    Translator translator;
    return translator.Run(program, out, texture_modes, texture_control, texture_dims);
}

}  // namespace xps
