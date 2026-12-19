#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


void set_scissor(uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
  g_scissor_x = x;
  g_scissor_y = y;
  g_scissor_w = w;
  g_scissor_h = h;
}

// Applies the pending guest scissor to the currently bound target. The rectangle
// arrives in target pixels; D3D9 requires it inside the render-target bounds and
// treats right/bottom as exclusive, which is how the driver stores the NV2A
// window/surface clip bounds.
static void ApplyScissor(uint32_t target_w, uint32_t target_h) {
  if (g_dev == nullptr) {
    return;
  }
  if (g_scissor_w == 0 || g_scissor_h == 0) {
    if (g_scissor_enabled) {
      SetRS(D3DRS_SCISSORTESTENABLE, FALSE);
      g_scissor_enabled = false;
    }
    return;
  }
  uint32_t x0 = g_scissor_x < target_w ? g_scissor_x : target_w;
  uint32_t y0 = g_scissor_y < target_h ? g_scissor_y : target_h;
  uint32_t x1 = g_scissor_x + g_scissor_w;
  uint32_t y1 = g_scissor_y + g_scissor_h;
  x1 = x1 < target_w ? x1 : target_w;
  y1 = y1 < target_h ? y1 : target_h;
  if (x1 <= x0 || y1 <= y0) {
    if (g_scissor_enabled) {
      SetRS(D3DRS_SCISSORTESTENABLE, FALSE);
      g_scissor_enabled = false;
    }
    return;
  }
  RECT rect{};
  rect.left = static_cast<LONG>(x0);
  rect.top = static_cast<LONG>(y0);
  rect.right = static_cast<LONG>(x1);
  rect.bottom = static_cast<LONG>(y1);
  g_dev->SetScissorRect(&rect);
  if (!g_scissor_enabled) {
    SetRS(D3DRS_SCISSORTESTENABLE, TRUE);
    g_scissor_enabled = true;
  }
}

// Shared draw preamble: resolves the clip size, opens the scene, binds the
// render target, snapshots the front buffer when a draw samples it, and applies
// pipeline/texture/pixel-shader state. Returns false when the draw must be
// dropped. Both draw() (software vertices) and draw_gpu() (GPU vertex shader)
// run through it so state handling stays identical.
bool PrepareDraw(const uint32_t texture_keys[4], const gfx::PipelineState& state,
                 uint32_t target_key, uint32_t target_width, uint32_t target_height) {
  // Resolve the effective clip size: the guest's surface clip dims for
  // offscreen targets, the backbuffer size for the screen.
  uint32_t w = target_width;
  uint32_t h = target_height;
  if (target_key != 0) {
    const auto it = g_targets.find(target_key);
    if (it != g_targets.end()) {
      if (w == 0) w = it->second.w;
      if (h == 0) h = it->second.h;
    }
  }
  if (w == 0) w = g_width;
  if (h == 0) h = g_height;

  // Open the scene before BindTarget: its group-start Clear must run inside
  // BeginScene/EndScene on drivers that enforce it.
  if (!EnsureScene()) {
    return false;
  }
  BindTarget(target_key, w, h);
  ApplyScissor(w, h);

  // EV-0179: a guest texture whose data pointer is the backbuffer surface
  // (200F8D40 -> 00478000) samples the frame being composed right now - the
  // console has no second copy. D3D9 cannot bind the active backbuffer as a
  // texture, so the first draw that samples it copies the backbuffer into the
  // host-only scene target; later draws in the same frame reuse that copy.
  static const bool scene_snapshot = std::getenv("BF2MC_NO_SCENE_SNAPSHOT") == nullptr;
  if (scene_snapshot && g_bb_color != nullptr &&
      g_frames.load() != g_scene_snap_frame) {
    bool samples_backbuffer = false;
    for (uint32_t s = 0; s < 4 && !samples_backbuffer; ++s) {
      const uint32_t key = texture_keys != nullptr ? texture_keys[s] : 0;
      const auto ait = g_alias.find(key);
      if (ait != g_alias.end() && ait->second == kSceneCopyKey) {
        samples_backbuffer = true;
        static const bool scene_trace = std::getenv("BF2MC_SCENE_TRACE") != nullptr;
        if (scene_trace) {
          std::fprintf(stderr, "[gfx] scene sample frame=%llu stage=%u key=%08X\n",
                       static_cast<unsigned long long>(g_frames.load()), s, key);
        }
      }
    }
    if (samples_backbuffer && ensure_scene_copy()) {
      const auto sit = g_targets.find(kSceneCopyKey);
      if (sit != g_targets.end() && sit->second.surf != nullptr) {
        const HRESULT hr =
            g_dev->StretchRect(g_bb_color, nullptr, sit->second.surf, nullptr,
                               D3DTEXF_NONE);
        g_scene_snap_frame = g_frames.load();
        if (SUCCEEDED(hr)) {
          ++g_scene_snaps;
          static uint32_t s_scene_logs = 0;
          if (s_scene_logs < 3) {
            ++s_scene_logs;
            std::fprintf(stderr, "[gfx] scene snapshot frame=%llu\n",
                         static_cast<unsigned long long>(g_frames.load()));
          }
        } else {
          static bool logged_failure = false;
          if (!logged_failure) {
            logged_failure = true;
            std::fprintf(stderr, "[gfx] scene snapshot failed hr=%08lX\n",
                         static_cast<unsigned long>(hr));
          }
        }
      }
    }
  }

  // EV-0167/EV-0172/EV-0173: the guest also samples the front-buffer surface as
  // a texture inside the frame (the post-process chain reads the previous
  // presented image - motion blur / damage trails are temporal effects). §10.20
  // proved the hardware front page is written ONLY by the vsync copy at
  // present(), so the present() StretchRect below is the whole mechanism: an
  // in-frame snapshot of the current backbuffer would feed the composite a
  // frame the hardware never shows.

  ApplyPipelineState(state);

  ApplyTextureStages(texture_keys);

  // A translated Xbox combiner replaces the fixed-function MODULATE stages;
  // nullptr restores them for unshaded draws.
  if (g_pending_ps != g_bound_ps) {
    g_dev->SetPixelShader(g_pending_ps);
    g_bound_ps = g_pending_ps;
  }
  if (g_bound_ps != nullptr &&
      (!g_ps_uploaded_valid ||
       std::memcmp(g_ps_constants, g_ps_uploaded, sizeof(g_ps_constants)) != 0)) {
    g_dev->SetPixelShaderConstantF(0, &g_ps_constants[0][0], 23);
    std::memcpy(g_ps_uploaded, g_ps_constants, sizeof(g_ps_constants));
    g_ps_uploaded_valid = true;
  }
  return true;
}



void TracePass(uint32_t target_key, uint32_t vs_prog, bool gpu) {
  if (!g_pass_trace) {
    g_pass_trace = std::getenv("BF2MC_PASS_TRACE") != nullptr;
    if (!g_pass_trace) {
      return;
    }
  }
  const uint64_t frame = g_frames.load();
  if (frame != g_pass_frame) {
    g_pass_frame = frame;
    g_pass_counts.clear();
    g_pass_seq.clear();
    g_pass_last_valid = false;
  }
  const PassKey key{target_key, g_pending_ps_handle, vs_prog, gpu ? 1u : 0u};
  ++g_pass_counts[key];
  if (!g_pass_last_valid || key != g_pass_last) {
    g_pass_seq.push_back(key);
    g_pass_last = key;
    g_pass_last_valid = true;
  }
}

void draw(const uint32_t texture_keys[4], const gfx::Vertex* vertices, uint32_t count,
          const gfx::PipelineState& state, const gfx::CombinerState& combiner,
          uint32_t target_key, uint32_t target_width, uint32_t target_height) {
  if (!g_ready || g_dev == nullptr || vertices == nullptr || count == 0 || count % 3 != 0) {
    return;
  }
  ++g_draw_seq;
  ++g_draws;
  g_last_draw_seq = g_draw_seq.load();

  if (!PrepareDraw(texture_keys, state, target_key, target_width, target_height)) {
    return;
  }
  TracePass(target_key, 0, false);
  (void)combiner;  // combiner state feeds the NV097 path; the D3D8 pixel
                   // shader program (bound above) is the authoritative source.

  // Depth scale comes from the NV2A viewport; default matches the Vulkan path.
  const float depth_scale = state.depth_scale > 0.0f ? state.depth_scale : 16777216.0f;

  const uint32_t prim_count = count / 3;
  // Reusable staging buffer: avoids a per-draw heap alloc (and the bad_alloc
  // throw that is fatal under /EHs-) on large batches. _aligned_malloc keeps
  // the base 16-byte aligned for the driver's aligned vertex fetch (EV-align).
  static thread_local D3dVertex* verts = nullptr;
  static thread_local size_t verts_cap = 0;
  if (verts_cap < count) {
    if (verts != nullptr) {
      _aligned_free(verts);
      verts = nullptr;
      verts_cap = 0;
    }
    const size_t newcap = count + count / 2 + 64;
    verts = static_cast<D3dVertex*>(
        _aligned_malloc(newcap * sizeof(D3dVertex), 16));
    if (verts != nullptr) {
      verts_cap = newcap;
    }
  }
  for (uint32_t i = 0; i < count; ++i) {
    verts[i] = ToD3dVertex(vertices[i], depth_scale);
  }

  // GPU programs disable the FVF; the software path needs it back.
  if (g_fvf_disabled) {
    g_dev->SetFVF(kFVF);
    g_fvf_disabled = false;
  }
  g_dev->DrawPrimitiveUP(D3DPT_TRIANGLELIST, prim_count, verts,
                         static_cast<UINT>(sizeof(D3dVertex)));
}

// ---------------------------------------------------------------------------
// GPU vertex-shader path (EV-0177)
//
// The translation layer compiles each guest NV2A program to vs_3_0 assembly
// (xvs.cpp) and describes the packed vertex layout as float4 attribute slots.
// create_vertex_program assembles the text once per guest shader and caches
// the IDirect3DVertexShader9 + IDirect3DVertexDeclaration9 pair; draw_gpu then
// submits the raw packed attributes through DrawPrimitiveUP /
// DrawIndexedPrimitiveUP with the guest's own index buffer - no CPU-side
// vertex shader interpretation at all.
// ---------------------------------------------------------------------------



bool EnsureGpuVertexBuffer(uint32_t bytes) {
  if (g_gpu_vb != nullptr && g_gpu_vb_size >= bytes) {
    return true;
  }
  if (g_gpu_vb != nullptr) {
    g_gpu_vb->Release();
    g_gpu_vb = nullptr;
    g_gpu_vb_size = 0;
  }
  const HRESULT hr = g_dev->CreateVertexBuffer(
      bytes, D3DUSAGE_DYNAMIC | D3DUSAGE_WRITEONLY, 0, D3DPOOL_DEFAULT, &g_gpu_vb,
      nullptr);
  if (FAILED(hr) || g_gpu_vb == nullptr) {
    return false;
  }
  g_gpu_vb_size = bytes;
  return true;
}



bool EnsureGpuIndexBuffer(uint32_t bytes) {
  if (g_gpu_ib != nullptr && g_gpu_ib_size >= bytes) {
    return true;
  }
  if (g_gpu_ib != nullptr) {
    g_gpu_ib->Release();
    g_gpu_ib = nullptr;
    g_gpu_ib_size = 0;
  }
  const HRESULT hr = g_dev->CreateIndexBuffer(
      bytes, D3DUSAGE_DYNAMIC | D3DUSAGE_WRITEONLY, D3DFMT_INDEX16, D3DPOOL_DEFAULT,
      &g_gpu_ib, nullptr);
  if (FAILED(hr) || g_gpu_ib == nullptr) {
    return false;
  }
  g_gpu_ib_size = bytes;
  return true;
}

// Vertex constant bank: guest NV2A vectors plus the epilogue vectors the
// translator expects at c192/c193 (viewport inverse scale, w-buffer selector)
// and c196..199 (texcoord size reciprocals for linear textures).


void draw_gpu(uint32_t program_token, const void* vertices, uint32_t stride,
              uint32_t vertex_count, const uint16_t* indices, uint32_t index_count,
              uint32_t prim, const uint32_t texture_keys[4],
              const gfx::PipelineState& state, const gfx::CombinerState& combiner,
              uint32_t target_key, uint32_t target_width, uint32_t target_height) {
  if (!g_ready || g_dev == nullptr || vertices == nullptr || vertex_count == 0 ||
      (indices == nullptr && index_count != 0)) {
    return;
  }
  const auto it = g_vs_programs.find(program_token);
  if (it == g_vs_programs.end()) {
    return;
  }
  const VsProgram& program = it->second;
  ++g_draw_seq;
  ++g_draws;
  g_last_draw_seq = g_draw_seq.load();

  if (!PrepareDraw(texture_keys, state, target_key, target_width, target_height)) {
    return;
  }
  TracePass(target_key, program_token, true);
  (void)combiner;

  // A vertex shader + declaration replaces the fixed-function FVF path; keep
  // the FVF disabled while GPU programs are bound and restore it for the
  // software path in draw().
  if (!g_fvf_disabled) {
    g_dev->SetFVF(0);
    g_fvf_disabled = true;
  }
  if (g_bound_vs != program.shader) {
    g_dev->SetVertexShader(program.shader);
    g_bound_vs = program.shader;
  }
  if (g_bound_decl != program.decl) {
    g_dev->SetVertexDeclaration(program.decl);
    g_bound_decl = program.decl;
  }
  if (g_vs_bank_dirty && g_vs_bank_vectors != 0) {
    g_dev->SetVertexShaderConstantF(0, &g_vs_bank[0][0], g_vs_bank_vectors);
    g_vs_bank_dirty = false;
  }

  // Guest prim numbering matches AssembleTriangles: 5 = triangle list,
  // 6 = triangle strip. Anything else falls back to a triangle list expansion
  // upstream, so only these two reach the GPU path.
  const D3DPRIMITIVETYPE d3d_prim =
      prim == 6 ? D3DPT_TRIANGLESTRIP : D3DPT_TRIANGLELIST;
  const uint32_t vb_bytes = vertex_count * stride;
  if (!EnsureGpuVertexBuffer(vb_bytes)) {
    return;
  }
  D3DLOCKED_RECT locked{};
  if (FAILED(g_gpu_vb->Lock(0, vb_bytes, &locked.pBits, D3DLOCK_DISCARD)) ||
      locked.pBits == nullptr) {
    return;
  }
  std::memcpy(locked.pBits, vertices, vb_bytes);
  g_gpu_vb->Unlock();
  g_dev->SetStreamSource(0, g_gpu_vb, 0, stride);
  g_dev->SetStreamSourceFreq(0, 1);

  if (indices != nullptr && index_count != 0) {
    const uint32_t ib_bytes = index_count * sizeof(uint16_t);
    if (!EnsureGpuIndexBuffer(ib_bytes)) {
      return;
    }
    if (FAILED(g_gpu_ib->Lock(0, ib_bytes, &locked.pBits, D3DLOCK_DISCARD)) ||
        locked.pBits == nullptr) {
      return;
    }
    std::memcpy(locked.pBits, indices, ib_bytes);
    g_gpu_ib->Unlock();
    g_dev->SetIndices(g_gpu_ib);
    const bool strip = d3d_prim == D3DPT_TRIANGLESTRIP;
    const uint32_t prim_count =
        strip ? (index_count > 2 ? index_count - 2 : 0)
              : index_count / 3;
    g_dev->DrawIndexedPrimitive(d3d_prim, 0, 0, vertex_count, 0, prim_count);
  } else {
    const bool strip = d3d_prim == D3DPT_TRIANGLESTRIP;
    const uint32_t prim_count =
        strip ? (vertex_count > 2 ? vertex_count - 2 : 0)
              : vertex_count / 3;
    g_dev->DrawPrimitive(d3d_prim, 0, prim_count);
  }
}


}  // namespace gfxd3d9
