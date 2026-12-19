#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


bool IsDynamicTexture(uint32_t handle) {
  const uint32_t format = GuestObjectDword(handle, 0x0C);
  const uint32_t color = (format >> 8) & 0xFFu;
  return color == 0x24 || color == 0x25;
}



bool DynamicUploadedThisFrame(uint32_t handle) {
  const uint64_t frame = gfxbe::frame_count();
  for (size_t i = 0; i < g_dynamic_count; ++i) {
    if (g_dynamic_textures[i].handle == handle) {
      return g_dynamic_textures[i].frame == frame;
    }
  }
  return false;
}



void MarkDynamicUpload(uint32_t handle) {
  const uint64_t frame = gfxbe::frame_count();
  for (size_t i = 0; i < g_dynamic_count; ++i) {
    if (g_dynamic_textures[i].handle == handle) {
      g_dynamic_textures[i].frame = frame;
      return;
    }
  }
  if (g_dynamic_count < sizeof(g_dynamic_textures) / sizeof(g_dynamic_textures[0])) {
    g_dynamic_textures[g_dynamic_count].handle = handle;
    g_dynamic_textures[g_dynamic_count].frame = frame;
    ++g_dynamic_count;
  }
}

// Diagnostic: BF2MC_DUMP_TEXTURES=<dir> writes every decoded texture as a
// 32-bit BMP so the decode itself can be inspected independently of draw state.


// Diagnostic: BF2MC_DUMP_TEXTURES=<dir> writes every decoded texture as a
// 32-bit BMP so the decode itself can be inspected independently of draw state.
void DumpTextureBmp(const char* dir, uint32_t handle, uint32_t width, uint32_t height,
                    const std::vector<uint8_t>& rgba) {
  char path[MAX_PATH];
  std::snprintf(path, sizeof(path), "%s\\tex_%08X.bmp", dir, handle);
  FILE* file = std::fopen(path, "wb");
  if (file == nullptr) {
    return;
  }
  const uint32_t image_size = width * height * 4;
  uint8_t header[54]{};
  header[0] = 'B';
  header[1] = 'M';
  const uint32_t file_size = 54 + image_size;
  std::memcpy(header + 2, &file_size, 4);
  const uint32_t offset = 54;
  std::memcpy(header + 10, &offset, 4);
  const uint32_t dib = 40;
  std::memcpy(header + 14, &dib, 4);
  std::memcpy(header + 18, &width, 4);
  std::memcpy(header + 22, &height, 4);
  const uint16_t planes = 1;
  std::memcpy(header + 26, &planes, 2);
  const uint16_t bpp = 32;
  std::memcpy(header + 28, &bpp, 2);
  std::memcpy(header + 34, &image_size, 4);
  std::fwrite(header, 1, sizeof(header), file);
  for (uint32_t y = 0; y < height; ++y) {
    const uint8_t* row = rgba.data() + static_cast<size_t>(height - 1 - y) * width * 4;
    for (uint32_t x = 0; x < width; ++x) {
      const uint8_t bgra[4] = {row[x * 4 + 2], row[x * 4 + 1], row[x * 4 + 0], row[x * 4 + 3]};
      std::fwrite(bgra, 1, 4, file);
    }
  }
  std::fclose(file);
}



void RecordTextureSize(uint32_t handle, uint32_t width, uint32_t height) {
  for (size_t i = 0; i < g_texture_size_count; ++i) {
    if (g_texture_sizes[i].handle == handle) {
      g_texture_sizes[i].width = width;
      g_texture_sizes[i].height = height;
      return;
    }
  }
  if (g_texture_size_count < sizeof(g_texture_sizes) / sizeof(g_texture_sizes[0])) {
    g_texture_sizes[g_texture_size_count++] = {handle, width, height};
  }
}



const TextureSize* FindTextureSize(uint32_t handle) {
  for (size_t i = 0; i < g_texture_size_count; ++i) {
    if (g_texture_sizes[i].handle == handle) {
      return &g_texture_sizes[i];
    }
  }
  return nullptr;
}



// EV-0187: D3DDevice_SetPalette (@0x3667F0) keeps the per-stage palette object
// in the device at +0xF98+stage*4 and stores the palette's physical address in
// its +4 field (the low six bits carry method flags). Only SZ_I8 textures use
// it; every other format decodes without a palette.
uint32_t PaletteVa(uint32_t stage, uint32_t handle) {
  if (stage > 3 || ((GuestObjectDword(handle, 0x0C) >> 8) & 0xFFu) != 0x0Bu) {
    return 0;
  }
  const uint32_t device = GuestDword(kDeviceGlobal);
  if (device == 0) {
    return 0;
  }
  const uint32_t object = GuestObjectDword(device, 0xF98u + stage * 4u);
  if (object == 0) {
    return 0;
  }
  const uint32_t physical = GuestObjectDword(object, 4);
  if (physical == 0) {
    return 0;
  }
  static bool logged[4]{};
  if (!logged[stage]) {
    logged[stage] = true;
    rt::log_line("[d3d] palette stage=%u object=%08X phys=%08X", stage, object,
                 physical);
  }
  return guest::kArenaBase | (physical & 0x1FFFFFFFu);
}



bool EnsureTexture(uint32_t handle, uint32_t stage) {
  if (handle == 0) {
    return false;
  }
  // EV-0187: bounded texture-format audit. Decode coverage must be justified
  // by the formats the title actually binds, not guessed; each distinct NV097
  // format dword is logged once (color code, dimensionality, mip levels, base
  // size exponents, cubemap bit).
  {
    static uint32_t seen[16]{};
    static uint32_t seen_count = 0;
    const uint32_t fmt = GuestObjectDword(handle, 0x0C);
    bool known = false;
    for (uint32_t i = 0; i < seen_count; ++i) {
      if (seen[i] == fmt) {
        known = true;
        break;
      }
    }
    if (!known && seen_count < 16) {
      seen[seen_count++] = fmt;
      teb::HostScope host_scope;
      rt::log_line("[d3d] texture format %08X color=%02X dim=%X levels=%X base=%X/%X cubemap=%u",
                   fmt, (fmt >> 8) & 0xFFu, (fmt >> 4) & 0xFu, (fmt >> 16) & 0xFu,
                   (fmt >> 20) & 0xFu, (fmt >> 24) & 0xFu, (fmt >> 2) & 1u);
    }
  }
  const bool dynamic = IsDynamicTexture(handle);
  // EV-0226: re-decode when the object now describes a different surface. The
  // driver's own SetTexture compares fmt & 0x20F4 against a per-stage cache and
  // re-emits on change; the object address alone is not an identity because the
  // guest heap recycles it after D3D_DestroyResource.
  const uint32_t sig_address = GuestObjectDword(handle, 4);
  const uint32_t sig_format = GuestObjectDword(handle, 0x0C);
  const uint32_t sig_dims = GuestObjectDword(handle, 0x10);
  TextureSignature& signature = g_texture_signatures[handle];
  bool changed = signature.address != sig_address || signature.format != sig_format ||
                 signature.dims != sig_dims;
  if (changed) {
    signature.address = sig_address;
    signature.format = sig_format;
    signature.dims = sig_dims;
    signature.failed = false;
  }
  // EV-0069: a texture whose surface memory is an offscreen render target
  // samples that target's image, not a decode of stale guest memory. Dynamic
  // (YUV video) surfaces keep their per-frame upload path.
  if (!dynamic) {
    const uint32_t phys = GuestObjectDword(handle, 4) & 0x0FFFFFFFu;
    if (phys != 0 && phys == g_backbuffer_offset) {
      // EV-0179: the texture's data pointer is the backbuffer surface, so the
      // console samples the frame being composed right now. The backend keeps
      // a host-only copy of the live backbuffer and refreshes it once per frame
      // before the first draw that samples it.
      if (gfxbe::ensure_scene_copy()) {
        const uint32_t scene = gfxbe::scene_copy_key();
        uint32_t width = 0;
        uint32_t height = 0;
        if (scene != 0 && gfxbe::alias_texture(handle, scene) &&
            gfxbe::target_size(scene, &width, &height)) {
          RecordTextureSize(handle, width, height);
          return true;
        }
      }
      // Fallback for a backend without the live copy: the previous presented
      // frame is the closest stable image.
      const uint32_t front = gfxbe::front_buffer_key();
      uint32_t width = 0;
      uint32_t height = 0;
      if (front != 0 && gfxbe::alias_texture(handle, front) &&
          gfxbe::target_size(front, &width, &height)) {
        RecordTextureSize(handle, width, height);
        return true;
      }
    } else if (phys != 0 && (g_backbuffer_offset == 0 || phys != g_backbuffer_offset)) {
      uint32_t width = 0;
      uint32_t height = 0;
      if (gfxbe::alias_texture(handle, phys) && gfxbe::target_size(phys, &width, &height)) {
        RecordTextureSize(handle, width, height);
        return true;
      }
    }
  }
  if (dynamic ? DynamicUploadedThisFrame(handle)
              : (!changed && gfxbe::has_texture(handle))) {
    return true;
  }
  // EV-0226: an undecodable descriptor is not retried until it changes.
  if (!changed && signature.failed) {
    return false;
  }
  std::vector<uint8_t> rgba;
  uint32_t width = 0;
  uint32_t height = 0;
  char reason[64] = "?";
  if (!nv2a_tex::decode(handle, PaletteVa(stage, handle), &width, &height, &rgba, reason,
                        sizeof(reason))) {
    signature.failed = true;
    teb::HostScope host_scope;
    const uint32_t failed_fmt = GuestObjectDword(handle, 0x0C);
    rt::log_line("[d3d] texture %08X skipped: %s (fmt=%08X color=%02X)", handle,
                 reason, failed_fmt, (failed_fmt >> 8) & 0xFFu);
    return false;
  }
  if (!g_texture_dump_checked) {
    g_texture_dump_checked = true;
    g_texture_dump_dir = std::getenv("BF2MC_DUMP_TEXTURES");
  }
  static const char* const dump_frame_env = std::getenv("BF2MC_DUMP_FRAME");
  static const uint32_t dump_frame =
      dump_frame_env != nullptr ? static_cast<uint32_t>(std::atoi(dump_frame_env)) : 0;
  if (g_texture_dump_dir != nullptr) {
    if (dynamic) {
      // Dynamic surfaces change every frame: capture only the frame being dumped.
      if (dump_frame != 0 && gfxbe::frame_count() + 1 == dump_frame) {
        DumpTextureBmp(g_texture_dump_dir, handle, width, height, rgba);
      }
    } else if (g_tex_dumped_count < 512) {
      bool already = false;
      for (uint32_t i = 0; i < g_tex_dumped_count; ++i) {
        if (g_tex_dumped[i] == handle) {
          already = true;
          break;
        }
      }
      if (!already) {
        DumpTextureBmp(g_texture_dump_dir, handle, width, height, rgba);
        g_tex_dumped[g_tex_dumped_count++] = handle;
      }
    }
  }
  if (!gfxbe::texture(handle, width, height, rgba.data(), rgba.size(),
                      dynamic || changed)) {
    return false;
  }
  RecordTextureSize(handle, width, height);
  if (dynamic) {
    MarkDynamicUpload(handle);
  }
  return true;
}


}  // namespace d3d8
