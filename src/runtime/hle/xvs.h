// Xbox vertex shader (NV2A vertex program) translation.
//
// The title stores its vertex programs as NV2A token streams inside the guest
// shader object.  This module decodes those tokens and emits equivalent
// vs_3_0 assembly, which the D3D8 HLE assembles with D3DAssemble (the Xbox
// shader model is close enough to shader model 3 that a textual translation
// preserves the arithmetic; the differences are handled here):
//
// - the NV2A oPos register is readable later in the program, so it is mirrored
//   in a temporary and written to the real output once at the end;
// - the NV2A writes all instruction results simultaneously, so results are
//   computed into scratch registers before any destination is updated;
// - RCC/ARL/DPH have no shader model 3 counterpart and are expanded;
// - the guest registers are renumbered into the thirteen shader model 3
//   registers, because the NV2A has sixteen and D3DAssemble would silently
//   truncate the out-of-range ones onto the guest's own temporaries.
//
// The outputs are forwarded to the host semantics the pixel combiner reads:
// the four texture coordinate sets become o1..o4 (TEXCOORD0..3), the diffuse
// and specular colours become o5/o6 (COLOR0/COLOR1) and the fog value becomes
// o7 (FOG).
#pragma once

#include <cstdint>
#include <string>

namespace xvs {

// How a guest attribute register reaches the host vertex shader.  The Xbox
// shader reads its inputs positionally, so only the position has a fixed
// meaning: the rasteriser needs it, everything else is a free choice as long
// as the vertex declaration and the shader agree.
enum VertexInputUsage : uint8_t {
    kInputUsagePosition = 0,
    kInputUsageTexcoord = 1,
    kInputUsageColor = 2,
};

// Xbox vertex declaration slot (X_VERTEXSHADERINPUT) for attribute register
// v<index>: data lives in `stream` at byte `offset` using an X_D3DVSDT_* type.
struct InputSlot {
    uint32_t stream = 0;
    uint32_t offset = 0;
    uint32_t type = 0x02;  // X_D3DVSDT_NONE
    uint8_t usage = kInputUsageTexcoord;
    uint8_t usage_index = 0;
};

struct Translation {
    std::string assembly;        // vs_3_0 text, for D3DAssemble
    InputSlot inputs[16];        // one slot per attribute register
    // For TEXCOORD0..3, the guest attribute the output is copied from, or -1
    // when the coordinate is computed.  The draw path needs it to scale
    // texel-space coordinates (a 2D blit may hand the shader 0..width).
    int texcoord_input[4] = {-1, -1, -1, -1};
    uint32_t used_inputs = 0;    // bit i set when the program reads v<i>
    uint32_t used_outputs = 0;   // bit i set when the program writes host output o<i>
    uint32_t used_constants[8] = {};  // bit field over the 256-vector bank
    uint32_t token_count = 0;
    std::string error;           // non-empty when translation failed
};

inline bool uses_constant(const uint32_t (&mask)[8], int index) {
    return index >= 0 && index < 256 && ((mask[index >> 5] >> (index & 31)) & 1u) != 0;
}

// Reads the guest shader object at `object` (guest address, tag bit cleared)
// and fills `out`.  Returns false and sets `out.error` on unsupported input.
bool translate(uint32_t object, Translation& out);

}  // namespace xvs
