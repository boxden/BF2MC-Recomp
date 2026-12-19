// Shared vertex/pipeline types for the host graphics backends. The Vulkan
// implementation was removed; the D3D 9 backend (gfx_d3d9.cpp) is the only
// consumer of these types through the gfxbe:: router.
#pragma once

#include <cstddef>
#include <cstdint>

namespace gfx {

// Screen-space vertex produced by the HLE vertex-shader interpreter. x/y are in
// the 640x480 guest window space (converted to NDC inside the backend); z is
// window depth. tex holds the four NV2A texture coordinate sets (oT0..oT3,
// strq) and v0/v1 are the interpolated diffuse/specular colours the pixel
// combiner reads.
struct Vertex {
  float x;
  float y;
  float z;
  float w;
  float tex[4][4];
  float r;
  float g;
  float b;
  float a;
  float sr;
  float sg;
  float sb;
  float sa;
  float fog;
};

// NV2A register-combiner state (EV-0072). The Xbox D3D8 driver compiles each
// D3DPIXELSHADERDEF into this state and streams it through the NV097
// SET_COMBINER_* methods; the values below are the raw method payloads, so the
// fragment stage runs the same combiner program the hardware would.
struct CombinerState {
  uint32_t control = 0;           // 0x1E60: stage count | flags << 8
  uint32_t final_inputs[2]{};     // 0x288/0x28C: final combiner ABCD, EFG
  uint32_t shader_program = 0;    // 0x1E70: 5-bit texture mode per stage
  uint32_t other_stage_input = 0; // 0x1E78: dependent/dot input stages
  uint32_t dot_rgbmapping = 0;    // 0x1E74
  uint32_t constants0[8]{};       // 0xA60: packed ARGB constant per stage
  uint32_t constants1[8]{};       // 0xA80
  uint32_t specular_factor[2]{};  // 0x1E20/0x1E24: constants for stage 8
  uint32_t alpha_inputs[8]{};     // 0x260
  uint32_t rgb_inputs[8]{};       // 0xAC0
  uint32_t alpha_outputs[8]{};    // 0xAA0
  uint32_t rgb_outputs[8]{};      // 0x1E40
};

// NV2A render state that the fragment/blend fixed function actually uses.
// Values are the raw NV097 register encodings so the HLE can forward them
// without a translation table of its own (EV-0060, EV-0068).
struct PipelineState {
  bool blend = false;
  uint32_t src_factor = 1;    // NV097 0x344: 1 = ONE
  uint32_t dst_factor = 0;    // NV097 0x348: 0 = ZERO
  uint32_t equation = 0x8006; // NV097 0x350: ADD
  bool alpha_test = false;
  uint32_t alpha_func = 7; // low nibble of 0x33C (7 = ALWAYS)
  uint32_t alpha_ref = 0;  // 0x340 raw 0..255 (CONTROL_0 ALPHAREF field)
  bool cull = false;       // 0x308
  uint32_t cull_face = 0x405;  // 0x39C: 0x404 FRONT, 0x405 BACK, 0x408 BOTH
  uint32_t front_face = 0x901; // 0x3A0: 0x900 CW, 0x901 CCW
  uint32_t color_mask = 0x01010101;
  bool depth_test = false;      // 0x30C
  bool depth_write = true;      // 0x35C
  uint32_t depth_func = 0x203;  // 0x354: GL_LEQUAL
  bool shade_smooth = true;     // 0x37C: 0x1D00 FLAT, 0x1D01 SMOOTH
  // EV-0183: NV2A polygon offset. D3DDevice_SetRenderState_ZBias (@0x367FE0)
  // negates the D3D zbias for NV2A (0x384 scale, 0x388 bias) and gates it with
  // the fill-offset enable (0x338); D3D9 keeps the D3D sign convention, so the
  // host values are the negated guest ones. 0x38C carries GL fill modes
  // (0x1B00 point / 0x1B01 line / 0x1B02 fill).
  bool poly_offset = false;      // 0x338
  float depth_bias = 0.0f;       // -0x388
  float slope_scale_bias = 0.0f; // -0x384
  uint32_t fill_mode = 0x1B02;   // 0x38C GL_FILL
  // EV-0180: NV2A stencil state. NV_PGRAPH_CONTROL_1 carries the test enable,
  // compare func (0=NEVER..7=ALWAYS, GL order), ref, read and write masks;
  // CONTROL_2 carries the fail/zfail/zpass ops as GL enumerations
  // (KEEP=0x1E00, ZERO=0, REPLACE=0x1E01, INCRSAT=0x1E02, DECRSAT=0x1E03,
  // INVERT=0x150A, INCR=0x8507, DECR=0x8508). SET_CONTROL0 bit 0 gates writes.
  bool stencil = false;          // 0x32C SET_STENCIL_TEST_ENABLE
  bool stencil_write = true;     // 0x290 SET_CONTROL0 bit 0
  uint32_t stencil_func = 7;     // 0x364, GL order 0..7
  uint32_t stencil_ref = 0;      // 0x368
  uint32_t stencil_mask = 0xFF;      // 0x36C read mask
  uint32_t stencil_write_mask = 0xFF;  // 0x360 write mask
  uint32_t stencil_fail = 0x1E00;    // 0x370
  uint32_t stencil_zfail = 0x1E00;   // 0x374
  uint32_t stencil_zpass = 0x1E00;   // 0x378
  // EV-0165: NV097_SET_VIEWPORT_SCALE z (c58.z). Guest programs emit window
  // depth in units of this scale, so the rasterizer divides by it to reach NDC.
  float depth_scale = 16777216.0f;
};

}  // namespace gfx
