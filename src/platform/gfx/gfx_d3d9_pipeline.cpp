#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


D3dVertex ToD3dVertex(const gfx::Vertex& v, float depth_scale) {
  D3dVertex out{};
  const float inv_w = (v.w != 0.0f && v.w != 1.0f) ? 1.0f / v.w : 1.0f;
  out.x = v.x * inv_w;
  out.y = v.y * inv_w;
  const float window_z = v.z * inv_w;
  const float ds = depth_scale > 0.0f ? depth_scale : 1.0f;
  out.z = (window_z >= 0.0f && window_z <= ds) ? window_z / ds : 1.0f;
  out.rhw = 1.0f;
  auto pack = [](float r, float g, float b, float a) -> DWORD {
    auto c = [](float f) -> DWORD {
      const float s = f < 0.0f ? 0.0f : (f > 1.0f ? 1.0f : f);
      return static_cast<DWORD>(s * 255.0f + 0.5f);
    };
    return (c(a) << 24) | (c(r) << 16) | (c(g) << 8) | c(b);
  };
  out.diffuse = pack(v.r, v.g, v.b, v.a);
  out.specular = pack(v.sr, v.sg, v.sb, v.sa);
  out.tu0 = v.tex[0][0];
  out.tv0 = v.tex[0][1];
  out.tu1 = v.tex[1][0];
  out.tv1 = v.tex[1][1];
  out.tu2 = v.tex[2][0];
  out.tv2 = v.tex[2][1];
  out.tu3 = v.tex[3][0];
  out.tv3 = v.tex[3][1];
  out.fog = v.fog;
  return out;
}

// NV097 blend-factor codes -> D3DBLEND (EV-0060/EV-0065: 0x0000/0x0001 for
// ZERO/ONE, 0x0300..0x0308 for the named factors; 0x8001..0x8004 are the
// blend-factor constants). The earlier GL-style 0x00..0x0A table never matched
// a real guest value, so every blend silently became INVSRCALPHA/INVSRCALPHA.


// NV097 blend-factor codes -> D3DBLEND (EV-0060/EV-0065: 0x0000/0x0001 for
// ZERO/ONE, 0x0300..0x0308 for the named factors; 0x8001..0x8004 are the
// blend-factor constants). The earlier GL-style 0x00..0x0A table never matched
// a real guest value, so every blend silently became INVSRCALPHA/INVSRCALPHA.
D3DBLEND ToD3dBlend(uint32_t factor) {
  switch (factor) {
    case 0x0000: return D3DBLEND_ZERO;
    case 0x0001: return D3DBLEND_ONE;
    case 0x0300: return D3DBLEND_SRCCOLOR;
    case 0x0301: return D3DBLEND_INVSRCCOLOR;
    case 0x0302: return D3DBLEND_SRCALPHA;
    case 0x0303: return D3DBLEND_INVSRCALPHA;
    case 0x0304: return D3DBLEND_DESTALPHA;
    case 0x0305: return D3DBLEND_INVDESTALPHA;
    case 0x0306: return D3DBLEND_DESTCOLOR;
    case 0x0307: return D3DBLEND_INVDESTCOLOR;
    case 0x0308: return D3DBLEND_SRCALPHASAT;
    case 0x8001:  // fall through: blend-factor constant
    case 0x8003: return D3DBLEND_BLENDFACTOR;
    case 0x8002:
    case 0x8004: return D3DBLEND_INVBLENDFACTOR;
    default: return D3DBLEND_ONE;
  }
}



D3DBLENDOP ToD3dBlendOp(uint32_t equation) {
  switch (equation) {
    case 0x8007: return D3DBLENDOP_MIN;
    case 0x8008: return D3DBLENDOP_MAX;
    case 0x800A: return D3DBLENDOP_SUBTRACT;
    case 0x800B: return D3DBLENDOP_REVSUBTRACT;
    default: return D3DBLENDOP_ADD;  // 0x8006 and friends
  }
}



D3DCMPFUNC ToD3dCmpFunc(uint32_t func) {
  // NV097 compare codes are 0x200-based (same table the Vulkan backend maps);
  // masking the low nibble turned 0x201 (LESS) into NEVER and blacked out the
  // whole depth-tested scene.
  switch (func) {
    case 0x200: return D3DCMP_NEVER;
    case 0x201: return D3DCMP_LESS;
    case 0x202: return D3DCMP_EQUAL;
    case 0x203: return D3DCMP_LESSEQUAL;
    case 0x204: return D3DCMP_GREATER;
    case 0x205: return D3DCMP_NOTEQUAL;
    case 0x206: return D3DCMP_GREATEREQUAL;
    default: return D3DCMP_ALWAYS;
  }
}

// EV-0180: NV097_SET_STENCIL_OP_* carry GL enumerations (xemu nv2a_regs.h):
// KEEP=0x1E00, ZERO=0, REPLACE=0x1E01, INCRSAT=0x1E02, DECRSAT=0x1E03,
// INVERT=0x150A, INCR=0x8507, DECR=0x8508. D3D has the same op set in the
// same order but numbered 1..8.
D3DSTENCILOP ToD3dStencilOp(uint32_t op) {
  switch (op) {
    case 0x1E00: return D3DSTENCILOP_KEEP;
    case 0x0000: return D3DSTENCILOP_ZERO;
    case 0x1E01: return D3DSTENCILOP_REPLACE;
    case 0x1E02: return D3DSTENCILOP_INCRSAT;
    case 0x1E03: return D3DSTENCILOP_DECRSAT;
    case 0x150A: return D3DSTENCILOP_INVERT;
    case 0x8507: return D3DSTENCILOP_INCR;
    case 0x8508: return D3DSTENCILOP_DECR;
    default: return D3DSTENCILOP_KEEP;
  }
}



void ApplyPipelineState(const gfx::PipelineState& s) {
  SetRS(D3DRS_ALPHABLENDENABLE, s.blend ? TRUE : FALSE);
  if (s.blend) {
    SetRS(D3DRS_SRCBLEND, ToD3dBlend(s.src_factor));
    SetRS(D3DRS_DESTBLEND, ToD3dBlend(s.dst_factor));
    SetRS(D3DRS_BLENDOP, ToD3dBlendOp(s.equation));
  }
  SetRS(D3DRS_ALPHATESTENABLE, s.alpha_test ? TRUE : FALSE);
  if (s.alpha_test) {
    // alpha_func is the low nibble of NV097 0x33C: GL order 0=NEVER..7=ALWAYS.
    static const D3DCMPFUNC kAlphaFunc[8] = {
        D3DCMP_NEVER, D3DCMP_LESS, D3DCMP_EQUAL, D3DCMP_LESSEQUAL,
        D3DCMP_GREATER, D3DCMP_NOTEQUAL, D3DCMP_GREATEREQUAL, D3DCMP_ALWAYS,
    };
    SetRS(D3DRS_ALPHAFUNC,
          s.alpha_func < 8 ? kAlphaFunc[s.alpha_func]
                           : D3DCMP_ALWAYS);
    SetRS(D3DRS_ALPHAREF, s.alpha_ref & 0xFFu);
  }
  // NV2A cull_face selects FRONT (0x404) / BACK (0x405); front_face picks the
  // winding (0x901 CCW, 0x900 CW). D3D9 has no winding render state - CCW is
  // always front - so the guest winding is folded into the cull choice: the
  // winding to discard is CCW exactly when (discard_front == front_ccw).
  const bool front_ccw = (s.front_face & 1) != 0;
  if (!s.cull) {
    SetRS(D3DRS_CULLMODE, D3DCULL_NONE);
  } else {
    const bool discard_front = (s.cull_face & 0x0F) == 0x04;
    const bool discard_ccw = discard_front ? front_ccw : !front_ccw;
    SetRS(D3DRS_CULLMODE,
          discard_ccw ? D3DCULL_CCW : D3DCULL_CW);
  }
  // NV097 color mask is one bit per channel byte: BLUE bit0, GREEN bit8,
  // RED bit16, ALPHA bit24 (xemu nv2a_regs.h). D3D9 wants a bitmask.
  DWORD cw = 0;
  // NV097_SET_COLOR_MASK is one enable bit per byte lane (EV-0212).
  if ((s.color_mask & 0x00000001u) != 0) cw |= D3DCOLORWRITEENABLE_BLUE;
  if ((s.color_mask & 0x00000100u) != 0) cw |= D3DCOLORWRITEENABLE_GREEN;
  if ((s.color_mask & 0x00010000u) != 0) cw |= D3DCOLORWRITEENABLE_RED;
  if ((s.color_mask & 0x01000000u) != 0) cw |= D3DCOLORWRITEENABLE_ALPHA;
  SetRS(D3DRS_COLORWRITEENABLE, cw);
  SetRS(D3DRS_ZENABLE, s.depth_test ? TRUE : FALSE);
  SetRS(D3DRS_ZWRITEENABLE, s.depth_write ? TRUE : FALSE);
  if (s.depth_test) {
    SetRS(D3DRS_ZFUNC, ToD3dCmpFunc(s.depth_func));
  }
  SetRS(D3DRS_SHADEMODE,
        s.shade_smooth ? D3DSHADE_GOURAUD : D3DSHADE_FLAT);
  // EV-0183: D3DDevice_SetRenderState_ZBias (@0x367FE0) writes the negated
  // D3D bias into NV2A 0x388 and the negated slope scale into 0x384, gated by
  // the fill-offset enable (0x338). Undo the negation to restore D3D's
  // positive-pulls-closer convention; both values are floats carried as DWORD.
  auto float_bits = [](float f) {
    DWORD bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    return bits;
  };
  SetRS(D3DRS_SLOPESCALEDEPTHBIAS,
        float_bits(s.poly_offset ? s.slope_scale_bias : 0.0f));
  SetRS(D3DRS_DEPTHBIAS, float_bits(s.poly_offset ? s.depth_bias : 0.0f));
  // 0x38C carries a GL fill mode; D3D9 has a single (front) fill state.
  DWORD fill = D3DFILL_SOLID;
  if (s.fill_mode == 0x1B00u) fill = D3DFILL_POINT;
  else if (s.fill_mode == 0x1B01u) fill = D3DFILL_WIREFRAME;
  SetRS(D3DRS_FILLMODE, fill);
  static bool logged_poly = false;
  if (s.poly_offset && !logged_poly) {
    logged_poly = true;
    std::fprintf(stderr, "[gfx] poly offset host slope=%.6f bias=%.6f fill=%lu\n",
                 s.slope_scale_bias, s.depth_bias,
                 static_cast<unsigned long>(fill));
  }
  // EV-0180: NV_PGRAPH_CONTROL_1/CONTROL_2 stencil state. GL compare order maps
  // to D3DCMPFUNC with an offset of one (0=NEVER -> D3DCMP_NEVER=1).
  static const D3DCMPFUNC kStencilFunc[8] = {
      D3DCMP_NEVER, D3DCMP_LESS, D3DCMP_EQUAL, D3DCMP_LESSEQUAL,
      D3DCMP_GREATER, D3DCMP_NOTEQUAL, D3DCMP_GREATEREQUAL, D3DCMP_ALWAYS,
  };
  SetRS(D3DRS_STENCILENABLE, s.stencil ? TRUE : FALSE);
  SetRS(D3DRS_STENCILFUNC, kStencilFunc[s.stencil_func & 7u]);
  SetRS(D3DRS_STENCILREF, s.stencil_ref & 0xFFu);
  SetRS(D3DRS_STENCILMASK, s.stencil_mask & 0xFFu);
  SetRS(D3DRS_STENCILWRITEMASK,
        s.stencil_write ? (s.stencil_write_mask & 0xFFu) : 0u);
  SetRS(D3DRS_STENCILFAIL, ToD3dStencilOp(s.stencil_fail));
  SetRS(D3DRS_STENCILZFAIL, ToD3dStencilOp(s.stencil_zfail));
  SetRS(D3DRS_STENCILPASS, ToD3dStencilOp(s.stencil_zpass));
  static bool logged_stencil = false;
  if (s.stencil && !logged_stencil) {
    logged_stencil = true;
    std::fprintf(stderr, "[gfx] stencil host func=%d ref=%u mask=%02X wmask=%02X ops=%d/%d/%d\n",
                 static_cast<int>(kStencilFunc[s.stencil_func & 7u]),
                 s.stencil_ref & 0xFFu, s.stencil_mask & 0xFFu,
                 s.stencil_write ? (s.stencil_write_mask & 0xFFu) : 0u,
                 static_cast<int>(ToD3dStencilOp(s.stencil_fail)),
                 static_cast<int>(ToD3dStencilOp(s.stencil_zfail)),
                 static_cast<int>(ToD3dStencilOp(s.stencil_zpass)));
  }
}

// Resolve a texture key to a host texture: an alias samples the render target
// it points at, otherwise the uploaded guest texture.

}  // namespace gfxd3d9
