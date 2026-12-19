// Xbox pixel combiner (fixed function "pixel shader") translation.
//
// The Xbox D3D8 runtime exposes a programmable pixel pipeline through
// D3DPixelShaderDef, a 240 byte structure that describes up to eight combiner
// stages plus a final combiner.  Each stage computes an AB product/dot and a CD
// product/dot from four inputs, optionally sums or muxes them and writes the
// results into the shared register file (T0-T3, R0, R1, V0, V1).
//
// The host cannot run that pipeline, so the combiner is translated into HLSL
// that reproduces its arithmetic on shader model 3 registers.
//
// The layout of the program and the semantics of every field were recovered
// from the Xbox headers (XbPixelShader.h) and cross checked against the
// runtime's own decompiled copy routine.
#pragma once

#include <cstdint>
#include <string>

namespace xps {

// Size of the pixel combiner program (D3DPixelShaderDef).
constexpr uint32_t kProgramSize = 240;

struct Translation {
    std::string source;           // HLSL, compiled with D3DCompile
    uint32_t constant_slots = 0;  // bit i set when the constant bank slot i is read
    uint32_t samplers = 0;        // bit i set when the texture stage i is sampled
    uint32_t uv_stages = 0;       // bit i set when the texture stage i needs coordinates
    uint32_t stages = 0;          // number of combiner stages
    std::string error;            // non-empty when the translation failed
};

// Translates the pixel combiner program into HLSL. `texture_modes`, when not
// kTextureModesFromProgram, overrides the packed 5-bit-per-stage texture modes
// with the live NV097 SET_SHADER_STAGE_PROGRAM value: the driver adjusts the
// program's modes to the bound texture's dimensionality (cube/volume) and
// disables stages that are off, and the hardware pipeline reads that register,
// not the program image (xemu psh.c: NV_PGRAPH_SHADERPROG).
constexpr uint32_t kTextureModesFromProgram = 0xFFFFFFFFu;

// Packed dimensionality of the texture bound to each stage, 2 bits per stage:
// 0 = 2D, 1 = cube map, 2 = volume.  The driver's mode rewrite (0x36C5C0)
// encodes cube/volume only into the normal sampling modes; the DOT_* modes
// keep their program value, so the fetch has to consult the bound texture.
// Unknown derives the dimension from the mode (CUBEMAP/DOT_STR_CUBE = cube,
// DOT_STR_3D = volume) and assumes 2D for the rest.
constexpr uint32_t kTextureDimsUnknown = 0xFFFFFFFFu;
constexpr uint32_t kTextureDim2D = 0;
constexpr uint32_t kTextureDimCube = 1;
constexpr uint32_t kTextureDim3D = 2;

// Packed live texture-stage control (NV097 SET_TEXTURE_CONTROL0 bits 0-1
// color-key mode, bit 2 ALPHAKILLEN per stage):
//   bits 0-3   alpha kill enable, stage i = bit i
//   bits 4-11  color-key mode, stage i = bits 4+2i..5+2i
//   bits 12-15 compare alpha, stage i = bit 12+i (clear for X formats, whose
//              color key mask is 0x00FFFFFF)
bool translate(const uint8_t* program, Translation& out,
               uint32_t texture_modes = kTextureModesFromProgram,
               uint32_t texture_control = 0,
               uint32_t texture_dims = kTextureDimsUnknown);

}  // namespace xps
