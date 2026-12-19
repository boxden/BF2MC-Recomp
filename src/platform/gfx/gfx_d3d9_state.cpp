#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


void InvalidateState() {
  // D3D9 keeps render/texture/sampler state across SetRenderTarget, so this is
  // only needed when the device itself is (re)created or lost.
  for (DWORD& v : g_rs_last) v = ~0u;
  for (auto& row : g_tss_last)
    for (DWORD& v : row) v = ~0u;
  for (auto& row : g_samp_last)
    for (DWORD& v : row) v = ~0u;
  for (auto*& t : g_tex_last) t = kNoTex;
  g_scissor_enabled = false;
  g_state_valid = true;
}



void SetRS(D3DRENDERSTATETYPE state, DWORD value) {
  const DWORD idx = static_cast<DWORD>(state);
  if (!g_state_valid || g_rs_last[idx] != value) {
    g_dev->SetRenderState(state, value);
    g_rs_last[idx] = value;
  }
}

void SetTSS(DWORD stage, D3DTEXTURESTAGESTATETYPE type, DWORD value) {
  const DWORD idx = static_cast<DWORD>(type);
  if (!g_state_valid || g_tss_last[stage][idx] != value) {
    g_dev->SetTextureStageState(stage, type, value);
    g_tss_last[stage][idx] = value;
  }
}

void SetSAMP(DWORD stage, D3DSAMPLERSTATETYPE type, DWORD value) {
  const DWORD idx = static_cast<DWORD>(type);
  if (!g_state_valid || g_samp_last[stage][idx] != value) {
    g_dev->SetSamplerState(stage, type, value);
    g_samp_last[stage][idx] = value;
  }
}

void SetTex(DWORD stage, IDirect3DBaseTexture9* tex) {
  if (!g_state_valid || g_tex_last[stage] != tex) {
    g_dev->SetTexture(stage, tex);
    g_tex_last[stage] = tex;
  }
}


}  // namespace gfxd3d9
