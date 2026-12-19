#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


void ReleaseTarget(Target* t) {
  if (t->surf) t->surf->Release();
  if (t->depth) t->depth->Release();
  if (t->tex) t->tex->Release();
  *t = Target{};
}

// Creates the host surface triple for one offscreen target. `format` is the
// pixel format; the front buffer uses the backbuffer's format so StretchRect
// can copy into it, everything else is A8R8G8B8.


// Creates the host surface triple for one offscreen target. `format` is the
// pixel format; the front buffer uses the backbuffer's format so StretchRect
// can copy into it, everything else is A8R8G8B8.
bool CreateTarget(Target* t, uint32_t w, uint32_t h, D3DFORMAT format) {
  if (FAILED(g_dev->CreateTexture(w, h, 1, D3DUSAGE_RENDERTARGET, format,
                                  D3DPOOL_DEFAULT, &t->tex, nullptr)) ||
      t->tex == nullptr) {
    return false;
  }
  if (FAILED(t->tex->GetSurfaceLevel(0, &t->surf)) || t->surf == nullptr) {
    ReleaseTarget(t);
    return false;
  }
  if (FAILED(g_dev->CreateDepthStencilSurface(w, h, D3DFMT_D24S8, D3DMULTISAMPLE_NONE,
                                              0, TRUE, &t->depth, nullptr))) {
    t->depth = nullptr;  // depth-less target still renders (ZENABLE gates it)
  }
  t->w = w;
  t->h = h;
  t->format = format;
  return true;
}



bool EnsureScene() {
  if (!g_scene_open) {
    if (SUCCEEDED(g_dev->BeginScene())) {
      g_scene_open = true;
    } else {
      return false;
    }
  }
  return true;
}

// Binds the render target + depth surface + viewport for one draw group.
// target_key 0 is the device backbuffer; nonzero keys index g_targets. D3D9
// keeps colour and depth between binds, which is what the console does with
// its one zeta page: EV-0241 removed the per-switch depth clear the Vulkan
// backend needed, because the driver only ever clears when the guest asks
// (D3DDevice_Clear / NV097 CLEAR_SURFACE, EV-0230/EV-0232).
void BindTarget(uint32_t key, uint32_t w, uint32_t h) {
  if (g_dev == nullptr) {
    return;
  }
  // The group-start clears below must not be clipped by the previous draw's
  // scissor state; PrepareDraw reapplies the guest rectangle after the bind.
  if (g_scissor_enabled) {
    SetRS(D3DRS_SCISSORTESTENABLE, FALSE);
    g_scissor_enabled = false;
  }
  Target* t = nullptr;
  IDirect3DSurface9* color = g_bb_color;
  IDirect3DSurface9* depth = g_bb_depth;
  uint32_t vw = w;
  uint32_t vh = h;
  if (key != 0) {
    const auto it = g_targets.find(key);
    if (it == g_targets.end() || it->second.surf == nullptr) {
      key = 0;  // unknown target: fall back to the backbuffer rather than drop
    } else {
      t = &it->second;
      color = t->surf;
      depth = t->depth;
      if (vw == 0) vw = t->w;
      if (vh == 0) vh = t->h;
    }
  }
  if (vw == 0) vw = g_width;
  if (vh == 0) vh = g_height;

  const bool switched = !g_bound_valid || g_bound_key != key;
  if (switched) {
    g_dev->SetRenderTarget(0, color);
    g_dev->SetDepthStencilSurface(depth);
    g_bound_key = key;
    g_bound_valid = true;
    g_bound_vp_w = 0;
    g_bound_vp_h = 0;
    if (t != nullptr) {
      // EV-0230: first use clears colour to 0; a guest clear queued before the
      // surface existed contributes its own bits and values. No clear on an
      // ordinary switch: the surface keeps its colour and depth.
      DWORD flags = 0;
      D3DCOLOR cc = 0;
      float dz = g_depth_clear;
      UINT dref = 0;
      if (!t->ever_used) {
        flags |= D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER;
      }
      if (t->has_pending) {
        if ((t->pending.bits & kClearTarget) != 0) {
          flags |= D3DCLEAR_TARGET;
          cc = static_cast<D3DCOLOR>(t->pending.argb);
        }
        if ((t->pending.bits & kClearDepth) != 0) {
          flags |= D3DCLEAR_ZBUFFER;
          dz = t->pending.z;
        }
        if ((t->pending.bits & kClearStencil) != 0) {
          flags |= D3DCLEAR_STENCIL;
          dref = t->pending.stencil;
        }
        g_depth_clear = dz;
      }
      if (flags != 0) {
        g_dev->Clear(0, nullptr, flags, cc, dz, dref);
      }
      t->has_pending = false;
      t->ever_used = true;
    } else {
      // EV-0241: the backbuffer gets the same treatment once. After that the
      // guest owns its contents through Clear, exactly as on the console.
      static bool backbuffer_first = true;
      if (backbuffer_first) {
        backbuffer_first = false;
        g_dev->Clear(0, nullptr, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0, g_depth_clear, 0);
      }
    }
  }
  if (g_bound_vp_w != vw || g_bound_vp_h != vh) {
    alignas(16) D3DVIEWPORT9 vp{};
    vp.X = 0;
    vp.Y = 0;
    vp.Width = vw;
    vp.Height = vh;
    vp.MinZ = 0.0f;
    vp.MaxZ = 1.0f;
    g_dev->SetViewport(&vp);
    g_bound_vp_w = vw;
    g_bound_vp_h = vh;
  }
}

// ---------------------------------------------------------------------------
// Xbox pixel combiner -> HLSL ps_3_0 (ported from bf2mc-recomp-OLD xps.cpp).
// The guest's D3DPixelShaderDef (240 bytes at shader_object+0xC) is translated
// to HLSL and compiled with D3DCompile; the result is an IDirect3DPixelShader9
// bound per draw. Handles whose translation fails fall back to the
// fixed-function MODULATE approximation.
// ---------------------------------------------------------------------------

// D3DCompile is not in the Windows SDK headers for our purposes; load it from
// the system d3dcompiler DLLs by hand (same approach as the OLD port).


bool ensure_target(uint32_t target_key, uint32_t width, uint32_t height) {
  if (!g_ready || g_dev == nullptr || target_key == 0 || width == 0 || height == 0) {
    return false;
  }
  auto it = g_targets.find(target_key);
  if (it != g_targets.end()) {
    if (it->second.front) {
      return false;  // the front-buffer copy is not a guest render target
    }
    if (it->second.w == width && it->second.h == height) {
      return true;
    }
    // Resize: drop the old surface triple; aliases re-resolve to the new one.
    if (g_bound_key == target_key) {
      g_dev->SetRenderTarget(0, g_bb_color);
      g_dev->SetDepthStencilSurface(g_bb_depth);
      g_bound_key = 0;
      g_bound_valid = true;
    }
    ReleaseTarget(&it->second);
    g_targets.erase(it);
  }
  Target target{};
  if (!CreateTarget(&target, width, height, D3DFMT_A8R8G8B8)) {
    return false;
  }
  const auto pending = g_pending_clears.find(target_key);
  if (pending != g_pending_clears.end()) {
    target.has_pending = true;
    target.pending = pending->second;
    g_pending_clears.erase(pending);
  }
  g_targets[target_key] = target;
  return true;
}



bool alias_texture(uint32_t texture_key, uint32_t target_key) {
  if (!g_ready || texture_key == 0 || target_key == 0) {
    return false;
  }
  const auto target = g_targets.find(target_key);
  if (target == g_targets.end() || target->second.tex == nullptr ||
      !target->second.ever_used) {
    return false;
  }
  // Drop any stale uploaded pixels: the render target image is authoritative.
  const auto stale = g_textures.find(texture_key);
  if (stale != g_textures.end() && stale->second.tex != nullptr) {
    stale->second.tex->Release();
    g_textures.erase(stale);
  }
  g_alias[texture_key] = target_key;
  return true;
}



bool target_size(uint32_t target_key, uint32_t* width, uint32_t* height) {
  const auto it = g_targets.find(target_key);
  if (it == g_targets.end()) {
    return false;
  }
  if (width) *width = it->second.w;
  if (height) *height = it->second.h;
  return true;
}



bool set_front_buffer(uint32_t target_key) {
  g_front_key = target_key;
  if (target_key == 0 || !g_ready || g_dev == nullptr) {
    return false;
  }
  if (g_targets.find(target_key) != g_targets.end()) {
    return true;
  }
  // The front buffer is a copy destination for the presented frame; it must
  // share the backbuffer's format for StretchRect. It is never a guest draw
  // target, so it lives outside ensure_target's bookkeeping.
  Target target{};
  target.front = true;
  if (!CreateTarget(&target, g_width, g_height, g_bb_format)) {
    return false;
  }
  // EV-0069/EV-0167: alias_texture gates on ever_used, but the front buffer is
  // populated by the present()/in-frame StretchRect copy, never by a draw, so
  // it would never qualify and backbuffer-surface textures would decode stale
  // guest memory instead of sampling the composed frame. Mark it usable.
  target.ever_used = true;
  g_targets[target_key] = target;
  return true;
}



uint32_t front_buffer_key() { return g_front_key; }

bool ensure_scene_copy() {
  if (!g_ready || g_dev == nullptr) {
    return false;
  }
  if (g_targets.find(kSceneCopyKey) != g_targets.end()) {
    return true;
  }
  Target target{};
  target.front = true;
  if (!CreateTarget(&target, g_width, g_height, g_bb_format)) {
    return false;
  }
  target.ever_used = true;
  g_targets[kSceneCopyKey] = target;
  return true;
}

uint32_t scene_copy_key() {
  return g_targets.find(kSceneCopyKey) != g_targets.end() ? kSceneCopyKey : 0;
}

}  // namespace gfxd3d9
