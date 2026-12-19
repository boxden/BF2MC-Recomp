// Xbox/NV2A texture object decode to RGBA8 (top mip).
//
// Evidence: EV-0055. Texture objects are the guest "Common" resources:
//   +0x00 type (0x00040001), +0x04 data physical address, +0x08 lock,
//   +0x0C NV2A format word, +0x10 packed dimensions.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace nv2a_tex {

bool decode(uint32_t object_va, uint32_t palette_va, uint32_t* width, uint32_t* height,
            std::vector<uint8_t>* rgba, char* reason, size_t reason_size);

// True when the texture object's NV2A color format is a linear-layout (LU_/LC_)
// image. Linear textures are sampled with unnormalized texel coordinates.
bool linear_format(uint32_t object_va);

// NV2A color format (bits 8..15 of the object's format word), or 0xFFFFFFFF
// when the object is unreadable. Used for the color-key mask: X formats have
// no alpha channel to compare (xemu get_colorkey_mask).
uint32_t color_format(uint32_t object_va);

// The full NV2A format word at object+0x0C (bit 2 cube map, bits 4-7 format
// class, bit 30 volume), or 0xFFFFFFFF when the object is unreadable.
uint32_t format(uint32_t object_va);

}  // namespace nv2a_tex
