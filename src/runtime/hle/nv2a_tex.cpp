// NV2A texture decode: DXT1/3/5, SZ (z-order swizzled) and LU (linear) image
// formats, expanded to straight RGBA8 rows. EV-0055.
#include "runtime/hle/nv2a_tex.h"

#include <cstdio>
#include <cstring>

#include "runtime/guest_memory.h"

namespace nv2a_tex {
namespace {

bool Readable(uint32_t va, size_t size) {
  if (va < guest::kImageBase || va >= guest::kMmioBase) {
    return false;
  }
  // Image section plus arena; a texture object or its texels must fall in one
  // of them. The alignment of both regions makes this a cheap bounds check.
  const bool in_image = va < guest::kImageBase + 0x00C00000u;
  const bool in_arena = va >= guest::kArenaBase && va + size <= guest::kArenaBase + guest::kArenaSize;
  return in_image || in_arena;
}

uint32_t SwizzleMask(uint32_t width, uint32_t height, uint32_t* mask_x, uint32_t* mask_y) {
  uint32_t x = 0;
  uint32_t y = 0;
  uint32_t bit = 1;
  uint32_t mask_bit = 1;
  bool done = false;
  while (!done) {
    done = true;
    if (bit < width) {
      x |= mask_bit;
      mask_bit <<= 1;
      done = false;
    }
    if (bit < height) {
      y |= mask_bit;
      mask_bit <<= 1;
      done = false;
    }
    bit <<= 1;
  }
  *mask_x = x;
  *mask_y = y;
  return mask_bit;
}

bool IsPowerOfTwo(uint32_t value) {
  return value != 0 && (value & (value - 1)) == 0;
}

// Copies a z-order (swizzled) surface into linear rows.
bool Unswizzle(const uint8_t* source, uint32_t width, uint32_t height, uint32_t bpp,
               std::vector<uint8_t>* linear) {
  if (!IsPowerOfTwo(width) || !IsPowerOfTwo(height)) {
    return false;
  }
  uint32_t mask_x = 0;
  uint32_t mask_y = 0;
  SwizzleMask(width, height, &mask_x, &mask_y);
  linear->assign(static_cast<size_t>(width) * height * bpp, 0);
  uint32_t off_y = 0;
  for (uint32_t y = 0; y < height; ++y) {
    uint32_t off_x = 0;
    const uint8_t* row = source + static_cast<size_t>(off_y) * bpp;
    uint8_t* dst_row = linear->data() + static_cast<size_t>(y) * width * bpp;
    for (uint32_t x = 0; x < width; ++x) {
      std::memcpy(dst_row + static_cast<size_t>(x) * bpp, row + static_cast<size_t>(off_x) * bpp,
                  bpp);
      off_x = (off_x - mask_x) & mask_x;
    }
    off_y = (off_y - mask_y) & mask_y;
  }
  return true;
}

void PutRGBA(uint8_t* out, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  out[0] = r;
  out[1] = g;
  out[2] = b;
  out[3] = a;
}

uint8_t Expand5(uint32_t value) {
  return static_cast<uint8_t>((value << 3) | (value >> 2));
}

uint8_t Expand6(uint32_t value) {
  return static_cast<uint8_t>((value << 2) | (value >> 4));
}

uint8_t Clamp8(int value) {
  return static_cast<uint8_t>(value < 0 ? 0 : (value > 255 ? 255 : value));
}

// EV-0061: BT.601 studio-range YUV -> full-range RGBA (XMV/DirectShow YUY2).
void YuvToRgba(uint8_t y, uint8_t u, uint8_t v, uint8_t* out) {
  const int c = static_cast<int>(y) - 16;
  const int d = static_cast<int>(u) - 128;
  const int e = static_cast<int>(v) - 128;
  const int r = (298 * c + 409 * e + 128) >> 8;
  const int g = (298 * c - 100 * d - 208 * e + 128) >> 8;
  const int b = (298 * c + 516 * d + 128) >> 8;
  PutRGBA(out, Clamp8(r), Clamp8(g), Clamp8(b), 255);
}

void Decode565(uint16_t value, uint8_t* r, uint8_t* g, uint8_t* b) {
  *r = Expand5((value >> 11) & 0x1F);
  *g = Expand6((value >> 5) & 0x3F);
  *b = Expand5(value & 0x1F);
}

void DecodeColorBlock(uint8_t* dst, uint32_t dst_stride, uint32_t width, uint32_t height,
                      const uint8_t* block, bool allow_alpha, bool write_alpha) {
  uint16_t c0 = 0;
  uint16_t c1 = 0;
  std::memcpy(&c0, block, 2);
  std::memcpy(&c1, block + 2, 2);
  uint32_t colors = 0;
  std::memcpy(&colors, block + 4, 4);

  uint8_t palette[4][4]{};
  Decode565(c0, &palette[0][0], &palette[0][1], &palette[0][2]);
  palette[0][3] = 255;
  Decode565(c1, &palette[1][0], &palette[1][1], &palette[1][2]);
  palette[1][3] = 255;
  const bool four_colors = !allow_alpha || c0 > c1;
  if (four_colors) {
    for (uint32_t i = 0; i < 3; ++i) {
      palette[2][i] = static_cast<uint8_t>((2 * palette[0][i] + palette[1][i]) / 3);
      palette[3][i] = static_cast<uint8_t>((palette[0][i] + 2 * palette[1][i]) / 3);
    }
    palette[2][3] = 255;
    palette[3][3] = 255;
  } else {
    for (uint32_t i = 0; i < 3; ++i) {
      palette[2][i] = static_cast<uint8_t>((palette[0][i] + palette[1][i]) / 2);
    }
    palette[2][3] = 255;
    palette[3][0] = palette[3][1] = palette[3][2] = palette[3][3] = 0;
  }
  for (uint32_t y = 0; y < 4 && y < height; ++y) {
    for (uint32_t x = 0; x < 4 && x < width; ++x) {
      const uint32_t index = (colors >> (2 * (y * 4 + x))) & 0x3;
      uint8_t* pixel = dst + static_cast<size_t>(y) * dst_stride + x * 4;
      pixel[0] = palette[index][0];
      pixel[1] = palette[index][1];
      pixel[2] = palette[index][2];
      if (write_alpha) {
        pixel[3] = palette[index][3];
      }
    }
  }
}

void DecodeAlpha4(uint8_t* dst, uint32_t dst_stride, uint32_t width, uint32_t height,
                  const uint8_t* block) {
  for (uint32_t y = 0; y < 4 && y < height; ++y) {
    const uint16_t row = static_cast<uint16_t>(block[y * 2] | (block[y * 2 + 1] << 8));
    for (uint32_t x = 0; x < 4 && x < width; ++x) {
      const uint8_t nibble = static_cast<uint8_t>((row >> (4 * x)) & 0xF);
      dst[static_cast<size_t>(y) * dst_stride + x * 4 + 3] = static_cast<uint8_t>(nibble * 17);
    }
  }
}

void DecodeAlpha8(uint8_t* dst, uint32_t dst_stride, uint32_t width, uint32_t height,
                  const uint8_t* block) {
  const uint8_t a0 = block[0];
  const uint8_t a1 = block[1];
  uint8_t palette[8]{};
  palette[0] = a0;
  palette[1] = a1;
  if (a0 > a1) {
    for (uint32_t i = 0; i < 6; ++i) {
      palette[2 + i] = static_cast<uint8_t>(((6 - i) * a0 + (1 + i) * a1) / 7);
    }
  } else {
    for (uint32_t i = 0; i < 4; ++i) {
      palette[2 + i] = static_cast<uint8_t>(((4 - i) * a0 + (1 + i) * a1) / 5);
    }
    palette[6] = 0;
    palette[7] = 255;
  }
  uint64_t indices = 0;
  std::memcpy(&indices, block + 2, 6);
  for (uint32_t y = 0; y < 4 && y < height; ++y) {
    for (uint32_t x = 0; x < 4 && x < width; ++x) {
      const uint32_t index = static_cast<uint32_t>((indices >> (3 * (y * 4 + x))) & 0x7);
      dst[static_cast<size_t>(y) * dst_stride + x * 4 + 3] = palette[index];
    }
  }
}

bool DecodeDxt(const uint8_t* source, uint32_t width, uint32_t height, uint32_t color_format,
               std::vector<uint8_t>* rgba) {
  const uint32_t blocks_x = (width + 3) / 4;
  const uint32_t blocks_y = (height + 3) / 4;
  const uint32_t block_size = color_format == 0x0C ? 8u : 16u;
  rgba->assign(static_cast<size_t>(width) * height * 4, 0);
  const size_t stride = static_cast<size_t>(width) * 4;
  for (uint32_t by = 0; by < blocks_y; ++by) {
    for (uint32_t bx = 0; bx < blocks_x; ++bx) {
      const uint8_t* block = source + (static_cast<size_t>(by) * blocks_x + bx) * block_size;
      const uint32_t x = bx * 4;
      const uint32_t y = by * 4;
      const uint32_t w = width - x < 4 ? width - x : 4;
      const uint32_t h = height - y < 4 ? height - y : 4;
      uint8_t* dst = rgba->data() + static_cast<size_t>(y) * stride + static_cast<size_t>(x) * 4;
      if (color_format == 0x0E) {
        DecodeAlpha4(dst, static_cast<uint32_t>(stride), w, h, block);
        DecodeColorBlock(dst, static_cast<uint32_t>(stride), w, h, block + 8, false, false);
      } else if (color_format == 0x0F) {
        DecodeAlpha8(dst, static_cast<uint32_t>(stride), w, h, block);
        DecodeColorBlock(dst, static_cast<uint32_t>(stride), w, h, block + 8, false, false);
      } else {
        DecodeColorBlock(dst, static_cast<uint32_t>(stride), w, h, block, true, true);
      }
    }
  }
  return true;
}

// EV-0055: the LU_/LC_ color formats are stored as linear (pitched) rows, the
// SZ_ ones z-order swizzled and the DXT ones compressed.
// EV-0173: the same classification decides how NV2A's combiner reads a stage's
// texture coordinates: linear-format textures are sampled with unnormalized
// texel coordinates, every other format with normalized ones (xemu
// glsl/psh.c: rect_tex[i] = f.linear, then coord / textureSize()).
bool ColorIsLinear(uint32_t color) {
  switch (color) {
    case 0x10: case 0x11: case 0x12: case 0x13: case 0x14: case 0x1B: case 0x1C:
    case 0x1D: case 0x1E: case 0x1F: case 0x20: case 0x24: case 0x25: case 0x35:
    case 0x3F:
      return true;
    default:
      return false;
  }
}

}  // namespace

bool decode(uint32_t object_va, uint32_t palette_va, uint32_t* out_width,
            uint32_t* out_height, std::vector<uint8_t>* rgba, char* reason,
            size_t reason_size) {
  auto fail = [&](const char* text) {
    if (reason != nullptr && reason_size != 0) {
      std::snprintf(reason, reason_size, "%s", text);
    }
    return false;
  };
  if (!Readable(object_va, 0x14)) {
    return fail("object unreadable");
  }
  const uint32_t physical = guest::ref<uint32_t>(object_va + 0x04);
  const uint32_t format = guest::ref<uint32_t>(object_va + 0x0C);
  const uint32_t dims = guest::ref<uint32_t>(object_va + 0x10);
  if ((format & 0x80000000u) != 0) {
    return fail("compressed (offset) surface");
  }
  const uint32_t color = (format >> 8) & 0xFFu;
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t pitch = 0;
  if (dims != 0) {
    width = (dims & 0xFFFu) + 1;
    height = ((dims >> 12) & 0xFFFu) + 1;
    pitch = (((dims >> 24) & 0xFFu) + 1) << 6;
  } else {
    width = 1u << ((format >> 20) & 0xFu);
    height = 1u << ((format >> 24) & 0xFu);
  }
  const uint32_t data = guest::kArenaBase | (physical & 0x1FFFFFFFu);

  if (color == 0x0C || color == 0x0E || color == 0x0F) {
    const uint32_t block = color == 0x0C ? 8u : 16u;
    const size_t size = static_cast<size_t>((width + 3) / 4) * ((height + 3) / 4) * block;
    if (!Readable(data, size)) {
      return fail("texels unreadable");
    }
    DecodeDxt(guest::ptr<const uint8_t>(data), width, height, color, rgba);
    *out_width = width;
    *out_height = height;
    return true;
  }

  // EV-0061: packed 4:2:2 YUV, two bytes per pixel with one chroma pair per two
  // pixels. 0x24 = YUY2 (Y0 U Y1 V), 0x25 = UYVY (U Y0 V Y1). The movie player
  // writes decoded XMV frames into such a linear surface (512x256, pitch 1024).
  if (color == 0x24 || color == 0x25) {
    const uint32_t bpp = 2;
    if (width == 0 || height == 0 || width > 4096 || height > 4096) {
      return fail("bad dimensions");
    }
    if (pitch < width * bpp) {
      pitch = width * bpp;
    }
    const size_t size =
        static_cast<size_t>(pitch) * (height - 1) + static_cast<size_t>(width) * bpp;
    if (!Readable(data, size)) {
      return fail("texels unreadable");
    }
    rgba->assign(static_cast<size_t>(width) * height * 4, 255);
    const uint8_t* base = guest::ptr<const uint8_t>(data);
    for (uint32_t y = 0; y < height; ++y) {
      const uint8_t* row = base + static_cast<size_t>(y) * pitch;
      uint8_t* dst = rgba->data() + static_cast<size_t>(y) * width * 4;
      for (uint32_t x = 0; x < width; x += 2) {
        const uint8_t* pair = row + static_cast<size_t>(x) * bpp;
        const uint8_t y0 = color == 0x24 ? pair[0] : pair[1];
        const uint8_t u = color == 0x24 ? pair[1] : pair[0];
        const uint8_t v = color == 0x24 ? pair[3] : pair[2];
        YuvToRgba(y0, u, v, dst);
        if (x + 1 < width) {
          const uint8_t y1 = color == 0x24 ? pair[2] : pair[3];
          YuvToRgba(y1, u, v, dst + 4);
        }
        dst += 8;
      }
    }
    *out_width = width;
    *out_height = height;
    return true;
  }

  uint32_t bpp = 0;
  const bool linear = ColorIsLinear(color);
  switch (color) {
    case 0x00: bpp = 1; break;                   // SZ_Y8
    case 0x02: case 0x05: bpp = 2; break;        // SZ_A1R5G5B5 / R5G6B5
    case 0x03: case 0x04: bpp = 2; break;        // SZ_X1R5G5B5 / A4R4G4B4
    case 0x06: case 0x07: bpp = 4; break;        // SZ_A8R8G8B8 / X8R8G8B8
    case 0x19: bpp = 1; break;                   // SZ_A8
    case 0x1A: bpp = 2; break;                   // SZ_A8Y8
    case 0x0B: bpp = 1; break;                   // SZ_I8 (A8R8G8B8 palette)
    case 0x32: bpp = 2; break;                   // SZ_Y16
    case 0x3A: bpp = 4; break;                   // SZ_A8B8G8R8
    case 0x10: case 0x11: bpp = 2; break;        // LU A1R5G5B5 / R5G6B5
    case 0x12: bpp = 4; break;                   // LU_IMAGE_A8R8G8B8
    case 0x13: bpp = 1; break;                   // LU_IMAGE_Y8
    case 0x1B: bpp = 1; break;                   // LU_IMAGE_AY8
    case 0x1C: case 0x1D: bpp = 2; break;        // LU X1R5G5B5 / A4R4G4B4
    case 0x1E: bpp = 4; break;                   // LU_IMAGE_X8R8G8B8
    case 0x1F: bpp = 1; break;                   // LU_IMAGE_A8
    case 0x20: bpp = 2; break;                   // LU_IMAGE_A8Y8
    case 0x35: bpp = 2; break;                   // LU_IMAGE_Y16
    case 0x3F: bpp = 4; break;                   // LU_IMAGE_A8B8G8R8
    default:
      return fail("unsupported format");
  }
  if (width == 0 || height == 0 || width > 4096 || height > 4096) {
    return fail("bad dimensions");
  }
  if (pitch < width * bpp) {
    pitch = width * bpp;
  }
  std::vector<uint8_t> linear_data;
  if (linear) {
    const size_t size = static_cast<size_t>(pitch) * (height - 1) + static_cast<size_t>(width) * bpp;
    if (!Readable(data, size)) {
      return fail("texels unreadable");
    }
    linear_data.resize(static_cast<size_t>(width) * height * bpp);
    for (uint32_t y = 0; y < height; ++y) {
      std::memcpy(linear_data.data() + static_cast<size_t>(y) * width * bpp,
                  guest::ptr<const uint8_t>(data) + static_cast<size_t>(y) * pitch,
                  static_cast<size_t>(width) * bpp);
    }
  } else {
    const size_t size = static_cast<size_t>(width) * height * bpp;
    if (!Readable(data, size)) {
      return fail("texels unreadable");
    }
    if (!Unswizzle(guest::ptr<const uint8_t>(data), width, height, bpp, &linear_data)) {
      return fail("non power-of-two swizzled surface");
    }
  }

  // EV-0187: SZ_I8_A8R8G8B8 indexes a 256-entry A8R8G8B8 palette supplied by
  // D3DDevice_SetPalette; memory bytes are B,G,R,A like every A8R8G8B8 surface.
  const uint8_t* palette = nullptr;
  if (color == 0x0B) {
    if (palette_va == 0 || !Readable(palette_va, 256u * 4u)) {
      return fail("palette unavailable");
    }
    palette = guest::ptr<const uint8_t>(palette_va);
  }

  rgba->assign(static_cast<size_t>(width) * height * 4, 255);
  for (size_t i = 0; i < static_cast<size_t>(width) * height; ++i) {
    const uint8_t* src = linear_data.data() + i * bpp;
    uint8_t* dst = rgba->data() + i * 4;
    switch (color) {
      case 0x00:  // Y8
      case 0x13:
        PutRGBA(dst, src[0], src[0], src[0], 255);
        break;
      case 0x19:  // A8
      case 0x1F:
        PutRGBA(dst, 255, 255, 255, src[0]);
        break;
      case 0x1A:  // A8Y8 (Y, A)
      case 0x20:
        PutRGBA(dst, src[0], src[0], src[0], src[1]);
        break;
      case 0x32:  // Y16
      case 0x35: {
        const uint32_t value = src[0] | (src[1] << 8);
        const uint8_t l = static_cast<uint8_t>(value >> 8);
        PutRGBA(dst, l, l, l, 255);
        break;
      }
      case 0x06:  // A8R8G8B8 (memory B,G,R,A)
      case 0x12:
        PutRGBA(dst, src[2], src[1], src[0], src[3]);
        break;
      case 0x07:  // X8R8G8B8
      case 0x1E:
        PutRGBA(dst, src[2], src[1], src[0], 255);
        break;
      case 0x3A:  // A8B8G8R8 (memory R,G,B,A)
      case 0x3F:
        PutRGBA(dst, src[0], src[1], src[2], src[3]);
        break;
      case 0x05:  // R5G6B5
      case 0x11: {
        uint16_t value = 0;
        std::memcpy(&value, src, 2);
        uint8_t r = 0;
        uint8_t g = 0;
        uint8_t b = 0;
        Decode565(value, &r, &g, &b);
        PutRGBA(dst, r, g, b, 255);
        break;
      }
      case 0x02:  // A1R5G5B5
      case 0x10: {
        uint16_t value = 0;
        std::memcpy(&value, src, 2);
        uint8_t r = 0;
        uint8_t g = 0;
        uint8_t b = 0;
        Decode565(value, &r, &g, &b);
        PutRGBA(dst, r, g, b, (value & 0x8000) != 0 ? 255 : 0);
        break;
      }
      case 0x03:  // X1R5G5B5
      case 0x1C: {
        uint16_t value = 0;
        std::memcpy(&value, src, 2);
        uint8_t r = 0;
        uint8_t g = 0;
        uint8_t b = 0;
        Decode565(value, &r, &g, &b);
        PutRGBA(dst, r, g, b, 255);
        break;
      }
      case 0x04:  // A4R4G4B4
      case 0x1D: {
        uint16_t value = 0;
        std::memcpy(&value, src, 2);
        const uint8_t a = static_cast<uint8_t>(((value >> 12) & 0xF) * 17);
        const uint8_t r = static_cast<uint8_t>(((value >> 8) & 0xF) * 17);
        const uint8_t g = static_cast<uint8_t>(((value >> 4) & 0xF) * 17);
        const uint8_t b = static_cast<uint8_t>((value & 0xF) * 17);
        PutRGBA(dst, r, g, b, a);
        break;
      }
      case 0x0B: {  // SZ_I8 palette index
        const uint8_t* entry = palette + static_cast<size_t>(src[0]) * 4;
        PutRGBA(dst, entry[2], entry[1], entry[0], entry[3]);
        break;
      }
      case 0x1B: {  // LU AY8: alpha in high nibble
        const uint8_t a = static_cast<uint8_t>((src[0] >> 4) * 17);
        const uint8_t y = static_cast<uint8_t>((src[0] & 0xF) * 17);
        PutRGBA(dst, y, y, y, a);
        break;
      }
      default:
        PutRGBA(dst, 255, 255, 255, 255);
        break;
    }
  }
  *out_width = width;
  *out_height = height;
  return true;
}

bool linear_format(uint32_t object_va) {
  if (!Readable(object_va, 0x10)) {
    return false;
  }
  const uint32_t color = (guest::ref<uint32_t>(object_va + 0x0C) >> 8) & 0xFFu;
  return ColorIsLinear(color);
}

uint32_t color_format(uint32_t object_va) {
  if (!Readable(object_va, 0x10)) {
    return 0xFFFFFFFFu;
  }
  return (guest::ref<uint32_t>(object_va + 0x0C) >> 8) & 0xFFu;
}

uint32_t format(uint32_t object_va) {
  if (!Readable(object_va, 0x10)) {
    return 0xFFFFFFFFu;
  }
  return guest::ref<uint32_t>(object_va + 0x0C);
}

}  // namespace nv2a_tex
