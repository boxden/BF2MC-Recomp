#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


uint32_t DrawTargetKey() {
  static const bool rtt_disabled = std::getenv("BF2MC_NO_RTT") != nullptr;
  if (rtt_disabled || g_surface_color_offset == 0) {
    return 0;
  }
  if (g_backbuffer_offset != 0 && g_surface_color_offset == g_backbuffer_offset) {
    return 0;
  }
  return g_surface_color_offset;
}



void StoreVsDword(uint32_t dword, bool advance) {
  if (g_vs_dword >= kMaxVsConstants * 4) {
    return;
  }
  const uint32_t index = advance ? g_vs_dword++ : g_vs_dword;
  const uint32_t vector = index >> 2;
  if (vector < kMaxVsConstants && g_vs_const_fast[vector]) {
    return;  // fast-setter vector wins; still consumed the dword slot
  }
  std::memcpy(&g_vs_const[vector][index & 3], &dword, sizeof(dword));
  g_vs_const_written[vector] = true;
}

// EV-0171: NV097 surface-clear state (xemu nv2a_regs.h). D3DDevice_Clear is
// HLE'd so this title's clears go through HookClear, but the driver also writes
// the clear value registers directly through SetRenderState_Simple
// (0x00041D90 -> COLOR_CLEAR_VALUE 0), and a direct CLEAR_SURFACE must not be
// dropped: the renderer would keep LOADing stale target contents.


// EV-0067: `increment` is false for non-increasing method packets: the same
// method register receives every parameter instead of method+4*i.
void ApplyMethod(uint32_t method, const uint32_t* params, uint32_t count, bool increment) {
  const bool traced =
      (method >= 0x200u && method <= 0x208u) || (method >= 0x260u && method <= 0x2ACu) ||
      (method >= 0x300u && method <= 0x3A4u) || (method >= 0xA20u && method <= 0xAE0u) ||
      (method >= 0x1D60u && method <= 0x1DA0u) || (method >= 0x1E20u && method <= 0x1EA4u) ||
      (method >= 0x9C0u && method <= 0x9CCu);
  if (traced) {
    MethodTraceEntry& entry = g_method_trace[g_method_trace_writes++ % 64u];
    entry.method = method;
    entry.count = count;
    entry.increment = increment ? 1u : 0u;
    for (uint32_t i = 0; i < 4; ++i) {
      entry.value[i] = i < count ? params[i] : 0u;
    }
  }
  for (uint32_t i = 0; i < count; ++i) {
    const uint32_t m = increment ? method + i * 4u : method;
    const uint32_t value = params[i];
    if (m == 0x1EA4u) {
      g_vs_dword = value * 4u;
    } else if (m >= 0xB80u && m < 0xC00u) {
      StoreVsDword(value, increment);
    } else if (m >= 0xAF0u && m < 0xB00u) {
      const uint32_t slot = (m - 0xAF0u) / 4u;
      if (slot < 4) {
        std::memcpy(&g_vs_const[58][slot], &value, sizeof(value));
      }
    } else if (m >= 0xA20u && m < 0xA30u) {
      const uint32_t slot = (m - 0xA20u) / 4u;
      if (slot < 4) {
        std::memcpy(&g_vs_const[59][slot], &value, sizeof(value));
      }
    } else if ((m >= 0x300u && m <= 0x3A4u) || m == 0x290u) {
      ApplyStateMethod(m, value);
    } else if (m >= 0x260u && m <= 0x27Cu) {
      // EV-0072: SET_COMBINER_ALPHA_ICW, one A/B/C/D input word per stage.
      g_combiner.alpha_inputs[(m - 0x260u) / 4u] = value;
    } else if (m == 0x29Cu) {
      g_fog_mode = value;  // SET_FOG_MODE (GL enum: 0x2601/0x800/0x801/...)
    } else if (m == 0x2A0u) {
      g_fog_gen_mode = value;  // EV-0214: fixed-function fog coordinate path
    } else if (m == 0x2A4u) {
      g_fog_enable = value;  // SET_FOG_ENABLE
    } else if (m == 0x9C0u || m == 0x9C4u) {
      // EV-0201: SET_FOG_PARAMS, floats bit-cast through the method value.
      std::memcpy(&g_fog_param[(m - 0x9C0u) / 4u], &value, sizeof(value));
    } else if (m >= 0x9D0u && m <= 0x9DCu) {
      // EV-0214: SET_FOG_PLANE, four floats; recorded only.
      std::memcpy(&g_fog_plane[(m - 0x9D0u) / 4u], &value, sizeof(value));
    } else if (m >= 0xAE0u && m <= 0xAECu) {
      g_color_key[(m - 0xAE0u) / 4u] = value;  // SET_COLOR_KEY_COLOR (AARRGGBB)
    } else if ((m & 0x3Fu) == 0x0Cu && m >= 0x1B0Cu && m <= 0x1BCCu) {
      // EV-0203: SET_TEXTURE_CONTROL0 for stages 0..3 (0x1B0C + stage*0x40):
      // bits 0-1 color-key mode, bit 2 ALPHAKILLEN, bit 30 stage enable.
      g_tex_control0[(m - 0x1B0Cu) / 0x40u] = value;
    } else if (m == 0x288u) {
      g_combiner.final_inputs[0] = value;  // SET_COMBINER_SPECULAR_FOG_CW0
    } else if (m == 0x28Cu) {
      g_combiner.final_inputs[1] = value;  // SET_COMBINER_SPECULAR_FOG_CW1
    } else if (m >= 0xA60u && m <= 0xA7Cu) {
      g_combiner.constants0[(m - 0xA60u) / 4u] = value;  // SET_COMBINER_FACTOR0
    } else if (m >= 0xA80u && m <= 0xA9Cu) {
      g_combiner.constants1[(m - 0xA80u) / 4u] = value;  // SET_COMBINER_FACTOR1
    } else if (m >= 0xAA0u && m <= 0xABCu) {
      g_combiner.alpha_outputs[(m - 0xAA0u) / 4u] = value;  // ALPHA_OCW
    } else if (m >= 0xAC0u && m <= 0xADCu) {
      g_combiner.rgb_inputs[(m - 0xAC0u) / 4u] = value;  // COLOR_ICW
    } else if (m == 0x1E20u) {
      g_combiner.specular_factor[0] = value;  // SET_SPECULAR_FOG_FACTOR
    } else if (m == 0x1E24u) {
      g_combiner.specular_factor[1] = value;
    } else if (m >= 0x1E40u && m <= 0x1E5Cu) {
      g_combiner.rgb_outputs[(m - 0x1E40u) / 4u] = value;  // COLOR_OCW
    } else if (m == 0x1E60u) {
      g_combiner.control = value;  // SET_COMBINER_CONTROL
    } else if (m == 0x1E70u) {
      // SET_SHADER_STAGE_PROGRAM: 5-bit texture mode per stage. Emitted by the
      // texture-stage path (0x36C6E0 in the driver), not by SetPixelShader.
      if (value != g_combiner.shader_program) {
        static uint32_t logged = 0;
        if (logged++ < 32) {
          teb::HostScope host_scope;
          rt::log_line("[d3d] shader program %08X (was %08X)", value,
                       g_combiner.shader_program);
        }
      }
      g_combiner.shader_program = value;
    } else if (m == 0x1E74u) {
      g_combiner.dot_rgbmapping = value;  // SET_DOT_RGBMAPPING
    } else if (m == 0x1E78u) {
      g_combiner.other_stage_input = value;  // SET_SHADER_OTHER_STAGE_INPUT
    } else if (m == 0x1D8C) {
      g_clear_z_bits = value;  // SET_ZSTENCIL_CLEAR_VALUE (Z24S8 packing)
    } else if (m == 0x1D90) {
      g_clear_color_arw = value;  // SET_COLOR_CLEAR_VALUE (A8R8G8B8)
    } else if (m == 0x1D94) {
      // NV097_CLEAR_SURFACE: Z=0x1, STENCIL=0x2, R/G/B/A=0x10/0x20/0x40/0x80.
      // EV-0180: for Z24S8 the clear value packs stencil in the low byte and z
      // in bits 8..31 (xemu pgraph_get_clear_depth_stencil_value). SET_CONTROL0
      // (0x290) bit 12, which would select floating-point z, is never set by
      // this title (observed 0x00100001: stencil write + Z_PERSPECTIVE), so the
      // 24-bit field is normalized depth. EV-0230: one ordered clear against
      // the guest's current target.
      uint32_t bits = 0;
      if ((value & 0x1u) != 0) bits |= gfxbe::kClearDepth;
      if ((value & 0x2u) != 0) bits |= gfxbe::kClearStencil;
      if ((value & 0xF0u) != 0) bits |= gfxbe::kClearTarget;
      if (bits != 0) {
        const float z = static_cast<float>(g_clear_z_bits >> 8) / 16777215.0f;
        gfxbe::clear_surface(DrawTargetKey(), bits, g_clear_color_arw, z,
                             g_clear_z_bits & 0xFFu);
      }
    } else if (m == 0x200u) {
      // NV097_SET_SURFACE_CLIP_HORIZONTAL: X in low 16, WIDTH in high 16.
      g_surface_clip_x = value & 0xFFFFu;
      g_surface_clip_w = value >> 16;
    } else if (m == 0x204u) {
      // NV097_SET_SURFACE_CLIP_VERTICAL: Y in low 16, HEIGHT in high 16.
      g_surface_clip_y = value & 0xFFFFu;
      g_surface_clip_h = value >> 16;
    } else if (m == 0x2B4u) {
      // NV097_SET_WINDOW_CLIP_TYPE: bit 0 inverts the window clip (inclusive
      // by default, exclusive discards the listed rectangles).
      g_window_clip_type = value & 1u;
    } else if (m >= 0x2C0u && m < 0x2E0u) {
      const uint32_t slot = (m - 0x2C0u) / 4u;
      const uint32_t x1 = (value >> 16) & 0xFFFu;
      g_window_clip[slot].x0 = value & 0xFFFu;
      g_window_clip[slot].x1 = x1;
      g_window_clip[slot].set = true;
    } else if (m >= 0x2E0u && m < 0x300u) {
      const uint32_t slot = (m - 0x2E0u) / 4u;
      const uint32_t y1 = (value >> 16) & 0xFFFu;
      g_window_clip[slot].y0 = value & 0xFFFu;
      g_window_clip[slot].y1 = y1;
    } else if (m == 0x208u) {
      g_surface_format = value;
    } else if (m == 0x20Cu) {
      g_surface_pitch = value;
    } else if (m == 0x210u) {
      if (value != g_surface_color_offset) {
        g_surface_color_offset = value;
        // EV-0173: log each distinct surface once: which pages the title ever
        // renders into decides whether the front page is a render target or
        // only the vsync copy of the back buffer.
        static uint32_t distinct[32]{};
        static uint32_t distinct_count = 0;
        bool seen = false;
        for (uint32_t i = 0; i < distinct_count; ++i) {
          if (distinct[i] == value) {
            seen = true;
            break;
          }
        }
        if (!seen && distinct_count < 32) {
          distinct[distinct_count++] = value;
          teb::HostScope host_scope;
          rt::log_line("[d3d] surface color offset %08X (fmt=%08X pitch=%08X) first bind", value,
                       g_surface_format, g_surface_pitch);
        }
      }
    } else if (m == 0x214u) {
      // EV-0229: one zeta surface is shared by every color target; record each
      // distinct offset once so a run names the depth surface in play.
      if (value != g_surface_zeta_offset) {
        g_surface_zeta_offset = value;
        static uint32_t seen[8]{};
        static uint32_t seen_count = 0;
        bool known = false;
        for (uint32_t i = 0; i < seen_count; ++i) {
          if (seen[i] == value) {
            known = true;
            break;
          }
        }
        if (!known && seen_count < 8) {
          seen[seen_count++] = value;
          teb::HostScope host_scope;
          rt::log_line("[d3d] surface zeta offset %08X (fmt=%08X) first bind", value,
                       g_surface_format);
        }
      }
    } else {
      // TEMP-DIAG (EV-0172): methods with no HLE handler are invisible in the
      // state trace, so the first packet of each unseen method is logged once.
      static bool logged[0x800]{};
      static uint32_t total = 0;
      const uint32_t slot = m >> 2u;
      if (slot < 0x800u && !logged[slot] && total < 200u) {
        logged[slot] = true;
        ++total;
        teb::HostScope host_scope;
        rt::log_line("[d3d] pb method %03X n=%u inc=%u v=%08X", m, count,
                     increment ? 1u : 0u, count != 0 ? params[0] : 0u);
      }
    }
  }
}

// EV-0067: DMA jump targets are physical addresses; the 64 MiB arena maps
// guest physical 0 at kArenaBase, so `target & 0x0FFFFFFF` addresses the same
// memory the driver's ring base/cursor use.


// EV-0067: DMA jump targets are physical addresses; the 64 MiB arena maps
// guest physical 0 at kArenaBase, so `target & 0x0FFFFFFF` addresses the same
// memory the driver's ring base/cursor use.
uint32_t PushTarget(uint32_t target) {
  return guest::kArenaBase | (target & 0x0FFFFFFFu);
}



bool IsPushMemory(uint32_t va) {
  return va >= guest::kArenaBase && va < guest::kArenaBase + guest::kArenaSize;
}

// EV-0067: follow the NV2A FIFO command stream the way the hardware pusher
// does (xemu pfifo.c):
//   (word & 0xE0000003) == 0x20000000  old jump, target = word & 0x1FFFFFFF
//   (word & 3) == 1                    jump, target = word & 0xFFFFFFFC
//   (word & 3) == 2                    call, target = word & 0xFFFFFFFC
//   word == 0x00020000                 return
//   (word & 0xE0030003) == 0           increasing methods
//   (word & 0xE0030003) == 0x40000000  non-increasing methods
// The previous implementation derived the type from bits 31:29 and treated
// every 0x40000000 word as a one-dword jump, which desynchronised the stream
// at the first DRAW_ARRAYS packet (0x40041810: method 0x1810, 256 params).


// EV-0067: follow the NV2A FIFO command stream the way the hardware pusher
// does (xemu pfifo.c):
//   (word & 0xE0000003) == 0x20000000  old jump, target = word & 0x1FFFFFFF
//   (word & 3) == 1                    jump, target = word & 0xFFFFFFFC
//   (word & 3) == 2                    call, target = word & 0xFFFFFFFC
//   word == 0x00020000                 return
//   (word & 0xE0030003) == 0           increasing methods
//   (word & 0xE0030003) == 0x40000000  non-increasing methods
// The previous implementation derived the type from bits 31:29 and treated
// every 0x40000000 word as a one-dword jump, which desynchronised the stream
// at the first DRAW_ARRAYS packet (0x40041810: method 0x1810, 256 params).
void SyncPushBuffer() {
  const uint32_t device = guest::ref<uint32_t>(kDeviceGlobal);
  if (device == 0) {
    return;
  }
  const uint32_t base = guest::ref<uint32_t>(device + 0x24);
  const uint32_t end_ring = guest::ref<uint32_t>(device + 0x28);
  const uint32_t write = guest::ref<uint32_t>(0x003758B0u);
  if (base == 0 || end_ring <= base || write < base || write > end_ring) {
    g_pb_cursor = 0;
    return;
  }
  if (!IsPushMemory(base) || !IsPushMemory(end_ring - 1)) {
    g_pb_cursor = 0;
    return;
  }
  auto in_ring = [&](uint32_t va) { return va >= base && va < end_ring; };

  uint32_t va = g_pb_cursor;
  if (!IsPushMemory(va) || (in_ring(va) && va > write)) {
    // First call, or the guest wrapped and our cursor is stale: replay the
    // current lap from the ring base (the chain stops at the write pointer).
    va = base;
  }
  uint32_t call_stack[8]{};
  uint32_t call_depth = 0;
  for (uint32_t steps = 0; steps < (1u << 20); ++steps) {
    if (!IsPushMemory(va)) {
      break;
    }
    if (in_ring(va) && va + 4 > write) {
      break;  // reached the newest submitted word
    }
    const uint32_t header = guest::ref<uint32_t>(va);
    if ((header & 0xE0000003u) == 0x20000000u) {  // old jump
      va = PushTarget(header & 0x1FFFFFFFu);
      continue;
    }
    if ((header & 3u) == 1u) {  // jump
      va = PushTarget(header & 0xFFFFFFFCu);
      continue;
    }
    if ((header & 3u) == 2u) {  // call
      if (call_depth >= sizeof(call_stack) / sizeof(call_stack[0])) {
        ++g_pb_unknown;
        break;
      }
      call_stack[call_depth++] = va + 4;
      va = PushTarget(header & 0xFFFFFFFCu);
      continue;
    }
    if (header == 0x00020000u) {  // return
      if (call_depth == 0) {
        break;
      }
      va = call_stack[--call_depth];
      continue;
    }
    const bool increasing = (header & 0xE0030003u) == 0u;
    const bool non_increasing = (header & 0xE0030003u) == 0x40000000u;
    if (!increasing && !non_increasing) {
      ++g_pb_unknown;
      break;
    }
    const uint32_t count = (header >> 18) & 0x7FFu;
    const uint32_t method = header & 0x1FFCu;
    const uint32_t subchannel = (header >> 13) & 0x7u;
    if (in_ring(va) && va + 4 + count * 4u > end_ring) {
      break;  // packet would cross the ring end without a jump
    }
    if (subchannel == 0) {
      ApplyMethod(method, guest::ptr<const uint32_t>(va + 4), count, increasing);
    }
    va += 4 + count * 4u;
  }
  g_pb_cursor = va;
}

// Shadow of the last Set* calls, so a draw line is self-contained.


bool FirstTime(uint32_t* list, size_t& count, uint32_t value) {
  for (size_t i = 0; i < count; ++i) {
    if (list[i] == value) {
      return false;
    }
  }
  if (count >= kUniqueLog) {
    return false;
  }
  list[count++] = value;
  return true;
}

// EV-0059: SetRenderState_Simple @ 0x3679D0 is an NV2A pushbuffer emitter; the
// first argument is a method word, not a D3DRS index (0x00040300 -> method
// 0x300, 0x00041D78 -> 0x1D78). The low 13 bits select the NV097 register.
// EV-0068: NV097 method names follow xemu_nv2a_regs.h. The D3D8 driver
// translates D3DRS_* into these raw methods and emits them through
// SetRenderState_Simple, so the method number (not the D3DRS index) is what
// arrives here. The previous table called 0x308 DEPTH_TEST and 0x314 CULL,
// which shifted every later method: 0x308 is CULL_FACE_ENABLE, 0x30C is
// DEPTH_TEST_ENABLE, 0x314 is LIGHTING_ENABLE, 0x32C is STENCIL_TEST_ENABLE,
// 0x39C is CULL_FACE and 0x3A0 is FRONT_FACE. The boot trace confirms it:
// method 0x310 (DITHER) carries a boolean, 0x378 (STENCIL_OP_ZPASS) carries
// 0x1E00 (KEEP) and 0x37C (SHADE_MODE) carries 0x1D01 (SMOOTH).


// EV-0059: SetRenderState_Simple @ 0x3679D0 is an NV2A pushbuffer emitter; the
// first argument is a method word, not a D3DRS index (0x00040300 -> method
// 0x300, 0x00041D78 -> 0x1D78). The low 13 bits select the NV097 register.
// EV-0068: NV097 method names follow xemu_nv2a_regs.h. The D3D8 driver
// translates D3DRS_* into these raw methods and emits them through
// SetRenderState_Simple, so the method number (not the D3DRS index) is what
// arrives here. The previous table called 0x308 DEPTH_TEST and 0x314 CULL,
// which shifted every later method: 0x308 is CULL_FACE_ENABLE, 0x30C is
// DEPTH_TEST_ENABLE, 0x314 is LIGHTING_ENABLE, 0x32C is STENCIL_TEST_ENABLE,
// 0x39C is CULL_FACE and 0x3A0 is FRONT_FACE. The boot trace confirms it:
// method 0x310 (DITHER) carries a boolean, 0x378 (STENCIL_OP_ZPASS) carries
// 0x1E00 (KEEP) and 0x37C (SHADE_MODE) carries 0x1D01 (SMOOTH).
const char* MethodName(uint32_t method) {
  switch (method) {
    case 0x300: return "ALPHA_TEST_ENABLE";
    case 0x304: return "BLEND_ENABLE";
    case 0x308: return "CULL_FACE_ENABLE";
    case 0x30C: return "DEPTH_TEST_ENABLE";
    case 0x310: return "DITHER_ENABLE";
    case 0x314: return "LIGHTING_ENABLE";
    case 0x320: return "LINE_SMOOTH_ENABLE";
    case 0x324: return "POLY_SMOOTH_ENABLE";
    case 0x290: return "CONTROL0";
    case 0x32C: return "STENCIL_TEST_ENABLE";
    case 0x330: return "POLY_OFFSET_POINT_ENABLE";
    case 0x334: return "POLY_OFFSET_LINE_ENABLE";
    case 0x338: return "POLY_OFFSET_FILL_ENABLE";
    case 0x33C: return "ALPHA_FUNC";
    case 0x340: return "ALPHA_REF";
    case 0x344: return "BLEND_SFACTOR";
    case 0x348: return "BLEND_DFACTOR";
    case 0x34C: return "BLEND_COLOR";
    case 0x350: return "BLEND_EQUATION";
    case 0x354: return "DEPTH_FUNC";
    case 0x358: return "COLOR_MASK";
    case 0x35C: return "DEPTH_MASK";
    case 0x360: return "STENCIL_MASK";
    case 0x364: return "STENCIL_FUNC";
    case 0x368: return "STENCIL_FUNC_REF";
    case 0x36C: return "STENCIL_FUNC_MASK";
    case 0x370: return "STENCIL_OP_FAIL";
    case 0x374: return "STENCIL_OP_ZFAIL";
    case 0x378: return "STENCIL_OP_ZPASS";
    case 0x37C: return "SHADE_MODE";
    case 0x380: return "LINE_WIDTH";
    case 0x384: return "POLYGON_OFFSET_SCALE_FACTOR";
    case 0x388: return "POLYGON_OFFSET_BIAS";
    case 0x38C: return "FRONT_POLYGON_MODE";
    case 0x390: return "BACK_POLYGON_MODE";
    case 0x39C: return "CULL_FACE";
    case 0x3A0: return "FRONT_FACE";
    case 0x1D78: return "ZMIN_MAX_CONTROL";
    case 0x1D8C: return "ZSTENCIL_CLEAR_VALUE";
    case 0x1D90: return "COLOR_CLEAR_VALUE";
    case 0x1D94: return "CLEAR_SURFACE";
    case 0x208: return "SURFACE_FORMAT";
    case 0x20C: return "SURFACE_PITCH";
    case 0x210: return "SURFACE_COLOR_OFFSET";
    case 0x214: return "SURFACE_ZETA_OFFSET";
    default: return "?";
  }
}

// GPU fixed-function state forwarded to the Vulkan pipeline builder. Values are
// the raw NV097 encodings (EV-0060/EV-0068); the renderer translates them.


void ApplyStateMethod(uint32_t method, uint32_t value) {
  // TEMP-DIAG: BF2MC_NO_ALPHATEST disables alpha test to isolate whether
  // terrain/world fragments are being discarded by a bad alpha compare.
  static const bool no_alpha_test = std::getenv("BF2MC_NO_ALPHATEST") != nullptr;
  // TEMP-DIAG: BF2MC_NO_DEPTH disables depth test to isolate whether 3D
  // geometry is discarded by the depth compare / depth buffer contents.
  static const bool no_depth = std::getenv("BF2MC_NO_DEPTH") != nullptr;
  switch (method) {
    case 0x290: {
      // EV-0180: CONTROL0 bit 0 is the stencil write gate; log gate changes.
      const bool write = (value & 1u) != 0;
      static uint32_t write_toggles = 0;
      if (write != g_pipeline_state.stencil_write && write_toggles++ < 8) {
        rt::log_line("[d3d] stencil write %s", write ? "on" : "off");
      }
      g_pipeline_state.stencil_write = write;
      break;
    }
    case 0x300: g_pipeline_state.alpha_test = no_alpha_test ? false : value != 0; break;
    case 0x304: g_pipeline_state.blend = value != 0; break;
    case 0x308: g_pipeline_state.cull = value != 0; break;
    case 0x30C: g_pipeline_state.depth_test = no_depth ? false : value != 0; break;
    case 0x32C: {
      const bool enabled = value != 0;
      static uint32_t toggles = 0;
      if (enabled != g_pipeline_state.stencil && toggles++ < 8) {
        rt::log_line("[d3d] stencil test %s", enabled ? "on" : "off");
      }
      g_pipeline_state.stencil = enabled;
      break;
    }
    case 0x33C: g_pipeline_state.alpha_func = value & 0xFu; break;
    case 0x340: g_pipeline_state.alpha_ref = value & 0xFFu; break;
    case 0x344: g_pipeline_state.src_factor = value; break;
    case 0x348: g_pipeline_state.dst_factor = value; break;
    case 0x350: g_pipeline_state.equation = value; break;
    case 0x354: g_pipeline_state.depth_func = value; break;
    case 0x358: g_pipeline_state.color_mask = value; break;
    case 0x35C: g_pipeline_state.depth_write = value != 0; break;
    case 0x360: g_pipeline_state.stencil_write_mask = value & 0xFFu; break;
    case 0x364: g_pipeline_state.stencil_func = value & 0xFu; break;
    case 0x368: g_pipeline_state.stencil_ref = value & 0xFFu; break;
    case 0x36C: g_pipeline_state.stencil_mask = value & 0xFFu; break;
    case 0x370: g_pipeline_state.stencil_fail = value; break;
    case 0x374: g_pipeline_state.stencil_zfail = value; break;
    case 0x378: g_pipeline_state.stencil_zpass = value; break;
    case 0x338: g_pipeline_state.poly_offset = value != 0; break;
    case 0x384: {
      float scale = 0.0f;
      std::memcpy(&scale, &value, sizeof(scale));
      g_pipeline_state.slope_scale_bias = -scale;
      break;
    }
    case 0x388: {
      float bias = 0.0f;
      std::memcpy(&bias, &value, sizeof(bias));
      g_pipeline_state.depth_bias = -bias;
      break;
    }
    case 0x38C: g_pipeline_state.fill_mode = value; break;
    case 0x37C: g_pipeline_state.shade_smooth = value != 0x1D00u; break;
    case 0x39C: g_pipeline_state.cull_face = value; break;
    case 0x3A0: g_pipeline_state.front_face = value; break;
    default: break;
  }
  // EV-0180 audit: record up to four distinct values per stencil register, so
  // a mission log states exactly which stencil features the title programs.
  int stencil_slot = -1;
  switch (method) {
    case 0x290: stencil_slot = 0; break;
    case 0x32C: stencil_slot = 1; break;
    case 0x360: stencil_slot = 2; break;
    case 0x364: stencil_slot = 3; break;
    case 0x368: stencil_slot = 4; break;
    case 0x36C: stencil_slot = 5; break;
    case 0x370: stencil_slot = 6; break;
    case 0x374: stencil_slot = 7; break;
    case 0x378: stencil_slot = 8; break;
    default: break;
  }
  struct StencilSeen {
    uint32_t values[4];
    uint32_t count;
  };
  static StencilSeen seen[9]{};
  if (stencil_slot >= 0) {
    StencilSeen& s = seen[stencil_slot];
    bool known = false;
    for (uint32_t i = 0; i < s.count; ++i) {
      if (s.values[i] == value) {
        known = true;
        break;
      }
    }
    if (!known && s.count < 4) {
      s.values[s.count++] = value;
      rt::log_line("[d3d] stencil %s=%08X", MethodName(method), value);
    }
  }
  // State audit (driver: SetRenderState_ZBias @0x367FE0 emits
  // 0x384/0x388/0x330/0x334/0x338, SetRenderState_FillMode @0x3680C0 emits
  // 0x38C). 0x384/0x388/0x338/0x38C are translated; the rest plus the blend
  // factors/color are logged to catch features the backend still ignores
  // (D3DBLEND_BLENDFACTOR needs 0x34C).
  int extra_slot = -1;
  switch (method) {
    case 0x384: extra_slot = 0; break;
    case 0x388: extra_slot = 1; break;
    case 0x330: extra_slot = 2; break;
    case 0x334: extra_slot = 3; break;
    case 0x338: extra_slot = 4; break;
    case 0x38C: extra_slot = 5; break;
    case 0x344: extra_slot = 6; break;
    case 0x348: extra_slot = 7; break;
    case 0x34C: extra_slot = 8; break;
    case 0x39C: extra_slot = 9; break;
    case 0x3A0: extra_slot = 10; break;
    case 0x310: extra_slot = 11; break;
    case 0x314: extra_slot = 12; break;
    case 0x320: extra_slot = 13; break;
    case 0x324: extra_slot = 14; break;
    case 0x380: extra_slot = 15; break;
    case 0x350: extra_slot = 16; break;
    case 0x358: extra_slot = 17; break;
    case 0x35C: extra_slot = 18; break;
    case 0x340: extra_slot = 19; break;
    case 0x33C: extra_slot = 20; break;
    default: break;
  }
  static StencilSeen extra_seen[21]{};
  if (extra_slot >= 0) {
    StencilSeen& s = extra_seen[extra_slot];
    bool known = false;
    for (uint32_t i = 0; i < s.count; ++i) {
      if (s.values[i] == value) {
        known = true;
        break;
      }
    }
    if (!known && s.count < 4) {
      s.values[s.count++] = value;
      rt::log_line("[d3d] state %s=%08X", MethodName(method), value);
    }
  }
}



// D3DDevice_SetRenderState_Simple(state, value): register arguments (ecx/edx),
// no stack cleanup. The guest still needs the method emitted into its own
// pushbuffer, so the call always goes through the trampoline.
void __fastcall HookSetRenderState(uint32_t state, uint32_t value) {
  const uint32_t method = state & 0x1FFFu;
  ApplyStateMethod(method, value);
  const uint32_t call = ++g_stats.set_state_calls;
  if (call <= 16) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetRenderState #%u method=%03X(%s) value=%08X from %08X", call, method,
                 MethodName(method), value, Caller());
  } else if (FirstTime(g_seen_state, g_seen_state_count, state)) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetRenderState first method=%03X(%s) value=%08X from %08X", method,
                 MethodName(method), value, Caller());
  }
  using Fn = void(__fastcall*)(uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetRenderStateSimple))(state, value);
}

// D3DDevice_SetTexture(stage, texture)


// D3DDevice_SetTexture(stage, texture)
void __stdcall HookSetTexture(uint32_t stage, uint32_t texture) {
  ++g_stats.set_texture_calls;
  if (stage < 4) {
    {
      std::lock_guard<std::mutex> lock(g_draw_mutex);
      g_draw.texture[stage] = texture;
    }
  }
  if (FirstTime(g_seen_tex, g_seen_tex_count, texture)) {
    const uint32_t unique = ++g_stats.unique_textures;
    {
      teb::HostScope host_scope;
      rt::log_line("[d3d] SetTexture stage=%u texture=%08X hdr=[%08X %08X %08X %08X %08X] "
                   "from %08X (unique #%u)",
                   stage, texture, GuestObjectDword(texture, 0), GuestObjectDword(texture, 4),
                   GuestObjectDword(texture, 8), GuestObjectDword(texture, 0xC),
                   GuestObjectDword(texture, 0x10), Caller(), unique);
    }
    LogDwords("TEXOBJ", texture, 12);
    if (unique <= 4) {
      // EV-0052: field +4 holds the guest physical address; the arena maps
      // physical 0 at 0x20000000 (guest_memory.h), so the texels are readable
      // at 0x20000000 | phys without a translation table.
      LogDwords("TEXELS", guest::kArenaBase + (GuestObjectDword(texture, 4) & 0x0FFFFFFFu), 16);
    }
  }
  using Fn = void(__stdcall*)(uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetTexture))(stage, texture);
}

// D3DDevice_SetStreamSource(stream, buffer, stride)


// D3DDevice_SetStreamSource(stream, buffer, stride)
void __stdcall HookSetStreamSource(uint32_t stream, uint32_t buffer, uint32_t stride) {
  ++g_stats.set_stream_calls;
  if (stream < 16) {
    std::lock_guard<std::mutex> lock(g_draw_mutex);
    g_draw.stream_buffer[stream] = buffer;
    g_draw.stream_stride[stream] = stride;
  }
  if (StreamDbgOn()) {
    static std::atomic<uint32_t> logged{0};
    static uint32_t binds = 0;
    ++binds;
    if (stream != 0 || binds <= 24) {
      teb::HostScope host_scope;
      rt::log_line("[streamdbg] tid=%u bind stream=%u buffer=%08X hdr=[%08X %08X %08X %08X] "
                   "stride=%u from %08X call=%u",
                   HostTid(), stream, buffer, GuestObjectDword(buffer, 0),
                   GuestObjectDword(buffer, 4), GuestObjectDword(buffer, 8),
                   GuestObjectDword(buffer, 0xC), stride, Caller(), g_stats.set_stream_calls);
    }
  }
  if (g_stats.set_stream_calls <= 16) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetStreamSource stream=%u buffer=%08X hdr=[%08X %08X %08X %08X] "
                 "stride=%u from %08X",
                 stream, buffer, GuestObjectDword(buffer, 0), GuestObjectDword(buffer, 4),
                 GuestObjectDword(buffer, 8), GuestObjectDword(buffer, 0xC), stride, Caller());
  }
  if (g_stats.set_stream_calls <= 4 && buffer != 0) {
    LogDwords("VBUF", buffer, 12);
    LogDwords("VDATA", GuestObjectDword(buffer, 0xC), 8);
  }
  using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetStreamSource))(stream, buffer, stride);
}

// D3DDevice_SetIndices(buffer, base)


// D3DDevice_SetIndices(buffer, base)
void __stdcall HookSetIndices(uint32_t buffer, uint32_t base) {
  ++g_stats.set_indices_calls;
  {
    std::lock_guard<std::mutex> lock(g_draw_mutex);
    g_draw.indices = buffer;
    g_draw.indices_base = base;
  }
  if (g_stats.set_indices_calls <= 8) {
    teb::HostScope host_scope;
    rt::log_line("[d3d] SetIndices buffer=%08X hdr=[%08X %08X %08X %08X] base=%u from %08X",
                 buffer, GuestObjectDword(buffer, 0), GuestObjectDword(buffer, 4),
                 GuestObjectDword(buffer, 8), GuestObjectDword(buffer, 0xC), base, Caller());
  }
  using Fn = void(__stdcall*)(uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetIndices))(buffer, base);
}

// D3DDevice_SetVertexShader(shader); low bit = "shader data present" flag.


// D3DDevice_SetVertexShader(shader); low bit = "shader data present" flag.
void __stdcall HookSetVertexShader(uint32_t shader) {
  ++g_stats.set_vertex_shader_calls;
  {
    std::lock_guard<std::mutex> lock(g_draw_mutex);
    g_draw.vs = shader;
  }
  if (FirstTime(g_seen_vs, g_seen_vs_count, shader)) {
    ++g_stats.unique_vertex_shaders;
    teb::HostScope host_scope;
    char fvf[96];
    const uint32_t base = ShaderDataBase(shader);
    rt::log_line("[d3d] SetVertexShader %08X %s data=[%08X %08X %08X %08X %08X %08X %08X %08X] "
                 "from %08X",
                 shader, FvfText(shader, fvf, sizeof(fvf)), GuestObjectDword(base, 0),
                 GuestObjectDword(base, 4), GuestObjectDword(base, 8),
                 GuestObjectDword(base, 0xC), GuestObjectDword(base, 0x10),
                 GuestObjectDword(base, 0x14), GuestObjectDword(base, 0x18),
                 GuestObjectDword(base, 0x1C), Caller());
    if (base != 0) {
      LogDwords("VSOBJ", base, 40);
    }
  }
  using Fn = void(__stdcall*)(uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetVertexShader))(shader);
}

// D3DDevice_SetPixelShader(shader)


// D3DDevice_SetPixelShader(shader)
void __stdcall HookSetPixelShader(uint32_t shader) {
  ++g_stats.set_pixel_shader_calls;
  {
    std::lock_guard<std::mutex> lock(g_draw_mutex);
    g_draw.ps = shader;
  }
  if (shader != 0) {
    // EV-0072: D3DPIXELSHADERDEF[54] is the pixel shader's own
    // SET_SHADER_STAGE_PROGRAM word (4 x 5-bit texture modes). The driver
    // caches it at [device+0x790] and uses it as the base when texture-stage
    // state is (re)built; the first draw after a stage-state change arrives
    // before the next 0x1E70 packet, so seed the shadow from the blob.
    g_combiner.shader_program = GuestObjectDword(shader & ~3u, 0xC + 0xD8);
  }
  if (FirstTime(g_seen_ps, g_seen_ps_count, shader)) {
    ++g_stats.unique_pixel_shaders;
    teb::HostScope host_scope;
    const uint32_t object = shader & ~3u;
    rt::log_line("[d3d] SetPixelShader %08X obj=%08X dwords=[%08X %08X %08X %08X %08X %08X] "
                 "from %08X",
                 shader, object, GuestObjectDword(object, 0), GuestObjectDword(object, 4),
                 GuestObjectDword(object, 8), GuestObjectDword(object, 0xC),
                 GuestObjectDword(object, 0x10), GuestObjectDword(object, 0x14), Caller());
    if (object != 0) {
      LogDwords("PSOBJ", object, 40);
      const uint32_t body = GuestObjectDword(object, 8);
      if (body != 0) {
        LogDwords("PSBODY", body, 40);
      }
    }
  }
  using Fn = void(__stdcall*)(uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kSetPixelShader))(shader);
}

// Caller must be captured in the hook itself: _ReturnAddress() inside a helper
// reports the hook's return address, not the guest call site.
// Diagnostic: BF2MC_LOG_ALL_FROM_MS/TO_MS logs every draw (including small
// quads such as the sky/backdrop) inside an elapsed-time window, to see the
// real submission order around the world pass.


// Caller must be captured in the hook itself: _ReturnAddress() inside a helper
// reports the hook's return address, not the guest call site.
// Diagnostic: BF2MC_LOG_ALL_FROM_MS/TO_MS logs every draw (including small
// quads such as the sky/backdrop) inside an elapsed-time window, to see the
// real submission order around the world pass.
bool LogAllDraws() {
  static const char* const from_env = std::getenv("BF2MC_LOG_ALL_FROM_MS");
  static const char* const to_env = std::getenv("BF2MC_LOG_ALL_TO_MS");
  static const uint64_t from = from_env != nullptr ? std::strtoull(from_env, nullptr, 10) : 0;
  static const uint64_t to = to_env != nullptr ? std::strtoull(to_env, nullptr, 10) : 0;
  static uint64_t start_ms = 0;
  if (from == 0) {
    return false;
  }
  const uint64_t now = GetTickCount64();
  if (start_ms == 0) {
    start_ms = now;
  }
  const uint64_t elapsed = now - start_ms;
  return elapsed >= from && (to == 0 || elapsed <= to);
}



void LogDraw(const char* name, uint32_t prim, uint32_t a1, uint32_t a2, uint32_t caller) {
  teb::HostScope host_scope;
  DrawState d;
  {
    std::lock_guard<std::mutex> lock(g_draw_mutex);
    d = g_draw;
  }
  rt::log_line("[d3d] %s prim=%u a1=%u a2=%u vs=%08X ps=%08X stream0=%08X/%u idx=%08X+%u "
               "tex=[%08X %08X] from %08X",
               name, prim, a1, a2, d.vs, d.ps, d.stream_buffer[0], d.stream_stride[0],
               d.indices, d.indices_base, d.texture[0], d.texture[1], caller);
}

// EV-0052: the first draws of each stream dump their vertex data so the vertex
// layout (position / colour / texcoords) can be read straight from the trace.


// EV-0052: the first draws of each stream dump their vertex data so the vertex
// layout (position / colour / texcoords) can be read straight from the trace.
void LogDrawData() {
  uint32_t buffer = 0;
  {
    std::lock_guard<std::mutex> lock(g_draw_mutex);
    buffer = g_draw.stream_buffer[0];
  }
  // EV-0272: the array base is the physical address at +4, not the +0xC CPU
  // pointer, which a recycled resource object leaves stale.
  const uint32_t data = 0x20000000u | (GuestObjectDword(buffer, 4) & 0x1FFFFFFFu);
  if (data != 0) {
    LogDwords("VERTICES", data, 20);
  }
}

// ---------------------------------------------------------------------------
// EV-0055: menu rendering. The guest keeps emitting its own pushbuffer, but the
// HLE executes the same NV2A vertex program on the CPU and submits
// screen-space triangles to the Vulkan layer in submission order.


}  // namespace d3d8
