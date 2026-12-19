#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


// Resolve a texture key to a host texture: an alias samples the render target
// it points at, otherwise the uploaded guest texture.
IDirect3DBaseTexture9* ResolveTexture(uint32_t key) {
  if (key == 0) {
    return nullptr;
  }
  const auto ait = g_alias.find(key);
  if (ait != g_alias.end()) {
    const auto tit = g_targets.find(ait->second);
    return (tit != g_targets.end()) ? tit->second.tex : nullptr;
  }
  const auto it = g_textures.find(key);
  return (it != g_textures.end()) ? it->second.tex : nullptr;
}

// Sampler state shadow, fed per draw from the guest D3D8 deferred texture
// stage table (D3D_g_DeferredTextureState at 0x375410, 32 dwords per stage).
// Defaults reproduce the D3D8 stage defaults: WRAP addressing, LINEAR filters.


// EV-0189: the guest stage table carries NV097 address modes (1 WRAP,
// 2 MIRROR, 3 CLAMP_TO_EDGE, 4 BORDER, 5 CLAMP_OGL), not D3D8 enums; 5 is the
// OpenGL-style clamp, so it maps to D3DTADDRESS_CLAMP rather than MIRRORONCE.
D3DTEXTUREADDRESS ToD3dAddress(uint32_t value) {
  switch (value) {
    case 1: return D3DTADDRESS_WRAP;
    case 2: return D3DTADDRESS_MIRROR;
    case 3: return D3DTADDRESS_CLAMP;
    case 4: return D3DTADDRESS_BORDER;
    case 5: return D3DTADDRESS_CLAMP;
    default: return D3DTADDRESS_WRAP;
  }
}



D3DTEXTUREFILTERTYPE ToD3dFilter(uint32_t value) {
  switch (value) {
    case 1: return D3DTEXF_POINT;
    case 3: return D3DTEXF_ANISOTROPIC;
    default: return D3DTEXF_LINEAR;
  }
}

// D3D8 MINFILTER carries the mip capability in the value itself
// (D3DTEXF_POINT=1, LINEAR=2, ANISOTROPIC=3, LINEARMIPNEAREST=5,
// LINEARMIPLINEAR=6, MIPNEAREST=7, MIPMAPNEAREST=8); plain POINT/LINEAR means
// "no mip sampling" regardless of the MIPFILTER state. D3D9 splits the two:
// MINFILTER picks the texel filter and MIPFILTER picks mip blending, so the
// D3D8 value has to be decoded into the pair.


// D3D8 MINFILTER carries the mip capability in the value itself
// (D3DTEXF_POINT, LINEAR, ANISOTROPIC, LINEARMIPNEAREST,
// LINEARMIPLINEAR, MIPNEAREST, MIPMAPNEAREST); plain POINT/LINEAR means
// "no mip sampling" regardless of the MIPFILTER state. D3D9 splits the two:
// MINFILTER picks the texel filter and MIPFILTER picks mip blending, so the
// D3D8 value has to be decoded into the pair.
D3DTEXTUREFILTERTYPE ToD3dMinFilter(uint32_t value) {
  switch (value) {
    case 1:  // POINT
    case 7:  // MIPNEAREST: nearest texel inside the selected mip
      return D3DTEXF_POINT;
    case 3:  // ANISOTROPIC
      return D3DTEXF_ANISOTROPIC;
    default: // LINEAR, LINEARMIP*, MIPMAPNEAREST, FLINEAR, NONE
      return D3DTEXF_LINEAR;
  }
}



// The guest MIPFILTER state uses D3DTEXF_NONE=0 / POINT=1 / LINEAR=2.
D3DTEXTUREFILTERTYPE ToD3dMipFilter(uint32_t value) {
  switch (value) {
    case 0: return D3DTEXF_NONE;
    case 1: return D3DTEXF_POINT;
    default: return D3DTEXF_LINEAR;
  }
}



void ApplyTextureStages(const uint32_t texture_keys[4]) {
  for (uint32_t stage = 0; stage < 4; ++stage) {
    const uint32_t key = texture_keys != nullptr ? texture_keys[stage] : 0;
    IDirect3DBaseTexture9* bound = ResolveTexture(key);
    SetTex(static_cast<DWORD>(stage), bound);
    SetTSS(static_cast<DWORD>(stage), D3DTSS_COLOROP,
           bound ? D3DTOP_MODULATE : (stage == 0 ? D3DTOP_SELECTARG1 : D3DTOP_DISABLE));
    SetTSS(static_cast<DWORD>(stage), D3DTSS_COLORARG1, D3DTA_TEXTURE);
    SetTSS(static_cast<DWORD>(stage), D3DTSS_COLORARG2, D3DTA_DIFFUSE);
    SetTSS(static_cast<DWORD>(stage), D3DTSS_ALPHAOP,
           bound ? D3DTOP_MODULATE : (stage == 0 ? D3DTOP_SELECTARG1 : D3DTOP_DISABLE));
    SetTSS(static_cast<DWORD>(stage), D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
    SetTSS(static_cast<DWORD>(stage), D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
    SetTSS(static_cast<DWORD>(stage), D3DTSS_TEXCOORDINDEX,
           static_cast<DWORD>(stage));
    const uint32_t* ss = g_sampler_states[stage];
    SetSAMP(static_cast<DWORD>(stage), D3DSAMP_ADDRESSU,
            ToD3dAddress(ss[0]));
    SetSAMP(static_cast<DWORD>(stage), D3DSAMP_ADDRESSV,
            ToD3dAddress(ss[1]));
    SetSAMP(static_cast<DWORD>(stage), D3DSAMP_ADDRESSW,
            ToD3dAddress(ss[2]));
    SetSAMP(static_cast<DWORD>(stage), D3DSAMP_MAGFILTER,
            ToD3dFilter(ss[3]));
    SetSAMP(static_cast<DWORD>(stage), D3DSAMP_MINFILTER,
            ToD3dMinFilter(ss[4]));
    // Mip sampling is only meaningful when the bound texture actually has a
    // mip chain (render-target aliases stay single-level, so post passes are
    // unaffected). EV-0194: ss[6] is the guest MIPFILTER (d5), 0 NONE /
    // 1 POINT / 2 LINEAR.
    bool mip = ss[6] != 0 && bound != nullptr;
    if (mip) {
      // IDirect3DBaseTexture9 exposes GetLevelCount; cube/volume/2D all do.
      mip = bound->GetLevelCount() > 1;
    }
    SetSAMP(static_cast<DWORD>(stage), D3DSAMP_MIPFILTER,
            mip ? ToD3dMipFilter(ss[6]) : D3DTEXF_NONE);
    // EV-0190: guest LOD bias, already quantized to the console's 4.8 fixed
    // value by the state decode; D3D9 takes the float as DWORD bits.
    if (mip) {
      SetSAMP(static_cast<DWORD>(stage), D3DSAMP_MIPMAPLODBIAS, ss[7]);
    }
    // ss[5] = raw MAXANISOTROPY (deferred dword 8); the driver only honours it
    // for anisotropic filter classes, which ToD3dMinFilter maps to ANISOTROPIC.
    if (ss[4] == 3 || ss[3] == 3) {
      const uint32_t aniso = ss[5] != 0 ? ss[5] : 1;
      SetSAMP(static_cast<DWORD>(stage), D3DSAMP_MAXANISOTROPY,
              aniso > 16 ? 16 : aniso);
    }
  }
}



// Mip levels for a host texture: full chain for power-of-two sizes (the only
// case D3D9 guarantees mip support for without driver caps), one level for
// NPOT. The guest's NV2A surface stores its own mip chain, but nv2a_tex::decode
// exports level 0 only (EV-0055), so the host derives the rest by box filter -
// visually equivalent for the trilinear paths the sampler states request.
uint32_t MipLevelCount(uint32_t width, uint32_t height) {
  const bool pot = (width & (width - 1)) == 0 && (height & (height - 1)) == 0;
  if (!pot) {
    return 1;
  }
  uint32_t levels = 1;
  for (uint32_t w = width, h = height; w > 1 || h > 1;) {
    w = w > 1 ? w / 2 : 1;
    h = h > 1 ? h / 2 : 1;
    ++levels;
  }
  return levels;
}

// Box-filters one mip level from the previous (both even-dimensioned except
// the final 1xN/Nx1 edge, where missing taps are clamped).


// Box-filters one mip level from the previous (both even-dimensioned except
// the final 1xN/Nx1 edge, where missing taps are clamped).
void DownsampleLevel(const uint8_t* src, uint32_t sw, uint32_t sh, uint8_t* dst,
                     uint32_t dw, uint32_t dh) {
  for (uint32_t y = 0; y < dh; ++y) {
    for (uint32_t x = 0; x < dw; ++x) {
      uint32_t sum[4] = {};
      uint32_t taps = 0;
      for (uint32_t dy = 0; dy < 2; ++dy) {
        const uint32_t sy = y * 2 + dy < sh ? y * 2 + dy : sh - 1;
        for (uint32_t dx = 0; dx < 2; ++dx) {
          const uint32_t sx = x * 2 + dx < sw ? x * 2 + dx : sw - 1;
          const uint8_t* p = src + (static_cast<size_t>(sy) * sw + sx) * 4;
          for (uint32_t c = 0; c < 4; ++c) {
            sum[c] += p[c];
          }
          ++taps;
        }
      }
      uint8_t* d = dst + (static_cast<size_t>(y) * dw + x) * 4;
      for (uint32_t c = 0; c < 4; ++c) {
        d[c] = static_cast<uint8_t>((sum[c] + taps / 2) / taps);
      }
    }
  }
}



bool texture(uint32_t key, uint32_t width, uint32_t height, const uint8_t* rgba,
             size_t size, bool replace) {
  if (key == 0 || rgba == nullptr || width == 0 || height == 0) {
    return false;
  }
  const size_t need = static_cast<size_t>(width) * height * 4;
  if (size < need) {
    return false;
  }
  const auto it = g_textures.find(key);
  if (it != g_textures.end() && !replace) {
    return true;
  }
  // EV-0231: a recycled guest object can stop being a render-target view. The
  // upload below is only reached when the sampled surface no longer aliases a
  // live target, so a stale alias would keep overriding this decode.
  if (replace) {
    g_alias.erase(key);
  }

  const uint32_t levels = MipLevelCount(width, height);
  IDirect3DTexture9* tex = nullptr;
  if (it != g_textures.end() && it->second.tex != nullptr &&
      it->second.width == width && it->second.height == height &&
      it->second.levels == levels) {
    tex = it->second.tex;
  } else {
    if (it != g_textures.end() && it->second.tex != nullptr) {
      it->second.tex->Release();
    }
    if (FAILED(g_dev->CreateTexture(width, height, levels, 0, D3DFMT_A8R8G8B8,
                                    D3DPOOL_MANAGED, &tex, nullptr))) {
      return false;
    }
    g_textures[key] = Texture{tex, width, height, levels};
  }

  // CPU-side RGBA chain: level 0 is the guest decode, lower levels are box
  // filtered. Two buffers alternate so the downsample never reads in place.
  std::vector<uint8_t> cur(rgba, rgba + need);
  std::vector<uint8_t> nxt;
  uint32_t lw = width;
  uint32_t lh = height;
  for (uint32_t level = 0; level < levels; ++level) {
    D3DLOCKED_RECT lr{};
    if (FAILED(tex->LockRect(static_cast<uint32_t>(level), &lr, nullptr, 0))) {
      return false;
    }
    uint8_t* drow = static_cast<uint8_t*>(lr.pBits);
    for (uint32_t y = 0; y < lh; ++y) {
      const uint8_t* sp = cur.data() + static_cast<size_t>(y) * lw * 4;
      uint8_t* dp = drow + static_cast<size_t>(y) * lr.Pitch;
      for (uint32_t x = 0; x < lw; ++x) {
        // RGBA -> A8R8G8B8 little-endian byte order B,G,R,A.
        dp[x * 4 + 0] = sp[x * 4 + 2];
        dp[x * 4 + 1] = sp[x * 4 + 1];
        dp[x * 4 + 2] = sp[x * 4 + 0];
        dp[x * 4 + 3] = sp[x * 4 + 3];
      }
    }
    tex->UnlockRect(static_cast<uint32_t>(level));
    if (level + 1 >= levels) {
      break;
    }
    const uint32_t nw = lw > 1 ? lw / 2 : 1;
    const uint32_t nh = lh > 1 ? lh / 2 : 1;
    nxt.resize(static_cast<size_t>(nw) * nh * 4);
    DownsampleLevel(cur.data(), lw, lh, nxt.data(), nw, nh);
    cur.swap(nxt);
    lw = nw;
    lh = nh;
  }
  return true;
}



bool has_texture(uint32_t key) {
  if (g_alias.find(key) != g_alias.end()) {
    const auto ait = g_alias.find(key);
    const auto tit = g_targets.find(ait->second);
    return tit != g_targets.end() && tit->second.tex != nullptr;
  }
  const auto it = g_textures.find(key);
  return it != g_textures.end() && it->second.tex != nullptr;
}

// Shared draw preamble: resolves the clip size, opens the scene, binds the
// render target, snapshots the front buffer when a draw samples it, and applies
// pipeline/texture/pixel-shader state. Returns false when the draw must be
// dropped. Both draw() (software vertices) and draw_gpu() (GPU vertex shader)
// run through it so state handling stays identical.

}  // namespace gfxd3d9
