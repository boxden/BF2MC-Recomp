#include "runtime/hle/d3d8_internal.h"

#include "platform/gfx/xps.h"

namespace d3d8 {


void LogRender(const char* name, uint32_t prim, uint32_t count, uint32_t texture,
               bool textured, const std::vector<gfx::Vertex>& vertices, size_t triangles) {
  const uint32_t logged = ++g_render_logged;
  // Diagnostic: BF2MC_DUMP_BATCH_MS=N dumps the vertices of batches with 64+
  // vertices at most once per N ms. Vertex colours and UVs identify which quad
  // of the UI atlas a region uses.
  static const char* const batch_ms_env = std::getenv("BF2MC_DUMP_BATCH_MS");
  const uint64_t batch_step = batch_ms_env != nullptr ? std::strtoull(batch_ms_env, nullptr, 10) : 0;
  static uint64_t batch_last_dump_ms = 0;
  bool dump_vertices = gfxbe::dump_requested();
  if (batch_step != 0 && vertices.size() >= 64) {
    const uint64_t now = GetTickCount64();
    if (batch_last_dump_ms == 0 || now - batch_last_dump_ms >= batch_step) {
      batch_last_dump_ms = now;
      dump_vertices = true;
    }
  }
  if (dump_vertices) {
    teb::HostScope host_scope;
    rt::log_line("[batch] frame=%llu prim=%u verts=%u tex=%08X textured=%u blend=%u %u+%u "
                 "alpha=%u %u/%u",
                 static_cast<unsigned long long>(gfxbe::frame_count() + 1), prim,
                 static_cast<unsigned>(vertices.size()), texture, textured ? 1u : 0u,
                 g_pipeline_state.blend ? 1u : 0u, g_pipeline_state.src_factor,
                 g_pipeline_state.dst_factor, g_pipeline_state.alpha_test ? 1u : 0u,
                 g_pipeline_state.alpha_func, g_pipeline_state.alpha_ref);
    for (size_t i = 0; i < vertices.size(); ++i) {
      const gfx::Vertex& v = vertices[i];
      rt::log_line("[batch]  v%u=(%g,%g) uv=(%g,%g) rgba=(%g,%g,%g,%g)",
                   static_cast<unsigned>(i), v.x, v.y, v.tex[0][0], v.tex[0][1], v.r, v.g,
                   v.b, v.a);
    }
  }
  static const char* const dump_env = std::getenv("BF2MC_DUMP_FRAME");
  static const uint32_t dump_frame =
      dump_env != nullptr ? static_cast<uint32_t>(std::atoi(dump_env)) : 0;
  const uint64_t frame = gfxbe::frame_count() + 1;
  const bool window = dump_frame != 0 && frame + 2 >= dump_frame && frame <= dump_frame + 1;
  const bool offscreen =
      g_surface_color_offset != 0 && g_surface_color_offset != g_backbuffer_offset;
  // Offscreen passes (post-effect chain, RTT composites) fire every frame;
  // sample them instead of logging each one. First occurrences per run plus a
  // periodic sample keep the signal without flooding the log.
  static uint32_t offscreen_draws = 0;
  const bool offscreen_sample =
      offscreen && (++offscreen_draws <= 24 || (offscreen_draws % 512u) == 0);
  // Diagnostic: BF2MC_LOG_ALL_FROM_MS/TO_MS logs every draw inside a window.
  const bool log_all = LogAllDraws();
  // Keep the log readable: only the first draws, huge geometry batches
  // (terrain/world chunks), sampled offscreen passes and a periodic sample are
  // recorded. count>100 used to log every medium draw and flooded the log.
  const bool interesting = log_all || gfxbe::dump_requested() || window || offscreen_sample ||
                           logged <= 32 || count > 2000 || (logged % 1024u) == 0;
  if (!interesting) {
    return;
  }
  float min_x = vertices[0].x;
  float min_y = vertices[0].y;
  float max_x = min_x;
  float max_y = min_y;
  float min_z = vertices[0].z;
  float max_z = vertices[0].z;
  for (const gfx::Vertex& vertex : vertices) {
    min_x = vertex.x < min_x ? vertex.x : min_x;
    min_y = vertex.y < min_y ? vertex.y : min_y;
    max_x = vertex.x > max_x ? vertex.x : max_x;
    max_y = vertex.y > max_y ? vertex.y : max_y;
    min_z = vertex.z < min_z ? vertex.z : min_z;
    max_z = vertex.z > max_z ? vertex.z : max_z;
  }
  // EV-0166: how many vertices of a large batch fall outside the clip volume,
  // i.e. would be clipped by the hardware (behind/near/far).
  uint32_t out_xy = 0;
  uint32_t out_z = 0;
  uint32_t bad_z = 0;
  uint32_t on_screen = 0;
  uint32_t on_screen_z = 0;
  uint32_t texw_not_one = 0;
  float texw_min = 1.0f;
  float texw_max = 1.0f;
  const float clip_w_f = static_cast<float>(g_surface_clip_w != 0 ? g_surface_clip_w : 640);
  const float clip_h_f = static_cast<float>(g_surface_clip_h != 0 ? g_surface_clip_h : 480);
  if (count > 2000) {
    const float z_scale = g_vs_const[58][2] > 0.0f ? g_vs_const[58][2] : 16777216.0f;
    const float x_limit = 4.0f * clip_w_f;
    const float y_limit = 4.0f * clip_h_f;
    for (const gfx::Vertex& v : vertices) {
      if (v.x >= 0.0f && v.x <= clip_w_f && v.y >= 0.0f && v.y <= clip_h_f) {
        ++on_screen;
        if (v.z >= 0.0f && v.z <= 1.0f) {
          ++on_screen_z;
        }
      }
      if (v.x < -x_limit || v.x > x_limit || v.y < -y_limit || v.y > y_limit) {
        ++out_xy;
      }
      if (v.z < 0.0f || v.z > z_scale) {
        ++out_z;
      }
      if (!std::isfinite(v.z)) {
        ++bad_z;
      }
      const float w = v.tex[0][3];
      if (w != 1.0f) {
        ++texw_not_one;
      }
      texw_min = w < texw_min ? w : texw_min;
      texw_max = w > texw_max ? w : texw_max;
    }
  }
  float min_u = vertices[0].tex[0][0];
  float max_u = min_u;
  float min_v = vertices[0].tex[0][1];
  float max_v = min_v;
  for (const gfx::Vertex& vertex : vertices) {
    min_u = vertex.tex[0][0] < min_u ? vertex.tex[0][0] : min_u;
    max_u = vertex.tex[0][0] > max_u ? vertex.tex[0][0] : max_u;
    min_v = vertex.tex[0][1] < min_v ? vertex.tex[0][1] : min_v;
    max_v = vertex.tex[0][1] > max_v ? vertex.tex[0][1] : max_v;
  }
  teb::HostScope host_scope;
  rt::log_line("[d3d] render prim=%u verts=%u tris=%u seq=%llu vs=%08X tex=%08X(%s) src=%s f%llu "
               "tgt=%08X/%ux%u bbox=(%g,%g)-(%g,%g) z=(%g,%g) uv=(%g,%g)-(%g,%g) blend=%u %u+%u "
               "alpha=%u f%u/%u mask=%08X depth=%u/%u/%03X shade=%u",
               prim, count, static_cast<unsigned>(triangles),
               static_cast<unsigned long long>(gfxbe::draw_seq()),
               g_draw_snapshot.vs, texture,
               textured ? "ok" : "none", name,
               static_cast<unsigned long long>(gfxbe::frame_count() + 1), g_surface_color_offset,
               g_surface_clip_w, g_surface_clip_h, min_x, min_y, max_x, max_y, min_z, max_z,
               min_u, min_v,
               max_u, max_v, g_pipeline_state.blend ? 1u : 0u, g_pipeline_state.src_factor,
               g_pipeline_state.dst_factor, g_pipeline_state.alpha_test ? 1u : 0u,
               g_pipeline_state.alpha_func, g_pipeline_state.alpha_ref,
               g_pipeline_state.color_mask, g_pipeline_state.depth_test ? 1u : 0u,
               g_pipeline_state.depth_write ? 1u : 0u, g_pipeline_state.depth_func,
               g_pipeline_state.shade_smooth ? 1u : 0u);
  if (count > 2000) {
    rt::log_line("[d3d] clip verts=%u on_screen=%u on_screen_z=%u out_xy=%u out_z=%u bad_z=%u texw n=%u min=%g max=%g", count,
                 on_screen, on_screen_z, out_xy, out_z, bad_z, texw_not_one, texw_min, texw_max);
    // TEMP-DIAG: rasterize a coarse occupancy grid over the emitted triangle
    // list so we can see whether world triangles actually cover the screen or
    // collapse into slivers/off-screen runs. prim=5 is a plain list here.
    static uint32_t s_grid_logged = 0;
    if (s_grid_logged < 6 && prim == 5) {
      ++s_grid_logged;
      constexpr int GW = 32;
      constexpr int GH = 24;
      uint32_t grid[GH][GW]{};
      uint32_t tris_hit = 0;
      const uint32_t tri_total = count / 3;
      for (uint32_t t = 0; t + 2 < count; t += 3) {
        float mnx = vertices[t].x, mxx = vertices[t].x;
        float mny = vertices[t].y, mxy = vertices[t].y;
        for (uint32_t k = 1; k < 3; ++k) {
          mnx = vertices[t + k].x < mnx ? vertices[t + k].x : mnx;
          mxx = vertices[t + k].x > mxx ? vertices[t + k].x : mxx;
          mny = vertices[t + k].y < mny ? vertices[t + k].y : mny;
          mxy = vertices[t + k].y > mxy ? vertices[t + k].y : mxy;
        }
        if (mxx < 0.0f || mnx > clip_w_f || mxy < 0.0f || mny > clip_h_f) {
          continue;
        }
        ++tris_hit;
        const int gx0 = static_cast<int>(mnx / clip_w_f * GW);
        const int gx1 = static_cast<int>(mxx / clip_w_f * GW);
        const int gy0 = static_cast<int>(mny / clip_h_f * GH);
        const int gy1 = static_cast<int>(mxy / clip_h_f * GH);
        for (int gy = gy0 < 0 ? 0 : gy0; gy <= (gy1 >= GH ? GH - 1 : gy1); ++gy) {
          for (int gx = gx0 < 0 ? 0 : gx0; gx <= (gx1 >= GW ? GW - 1 : gx1); ++gx) {
            ++grid[gy][gx];
          }
        }
      }
      char gline[4096];
      size_t gp = 0;
      gp += std::snprintf(gline + gp, sizeof(gline) - gp,
                          "[d3d] grid tris_hit=%u/%u vs=%08X\\n", tris_hit, tri_total, g_draw_snapshot.vs);
      for (int gy = 0; gy < GH; ++gy) {
        for (int gx = 0; gx < GW; ++gx) {
          const uint32_t c = grid[gy][gx];
          gp += std::snprintf(gline + gp, sizeof(gline) - gp, "%c",
                              c == 0 ? '.' : c < 4 ? ':' : c < 16 ? '+' : c < 64 ? '*' : '#');
        }
        gp += std::snprintf(gline + gp, sizeof(gline) - gp, "\\n");
      }
      rt::log_line("%s", gline);
    }
  }
  // TEMP-DIAG (EV-0160): dump the NV2A combiner program for large world draws so
  // the black-world fragment cause can be isolated in code (fog reg=3, texture
  // stages, output ops) without guessing. First few large draws per run.
  // TEMP-DIAG (EV-0160): dump the combiner only for large-texel-UV draws (the
  // terrain/world signature: UVs in the hundreds) so UI/loading passes with
  // small/normalized UVs don't exhaust the sample cap.
  float max_tex0 = 0.0f;
  if (count > 2000) {
    for (const gfx::Vertex& v : vertices) {
      const float au = v.tex[0][0] < 0.0f ? -v.tex[0][0] : v.tex[0][0];
      const float av = v.tex[0][1] < 0.0f ? -v.tex[0][1] : v.tex[0][1];
      const float m = au > av ? au : av;
      if (m > max_tex0) {
        max_tex0 = m;
      }
    }
  }
  // EV-0169: one sample of the non-terrain world material (props/actors) too.
  static uint32_t s_prop_dumped = 0;
  const bool world_like = max_tex0 > 50.0f;
  const bool prop_sample = count > 500 && !world_like && max_tex0 < 8.0f && s_prop_dumped < 2;
  // TEMP-DIAG: the 24k-vert terrain draw uses normalized UVs so it never trips
  // world_like; give huge draws their own combiner sample.
  static uint32_t s_huge_dumped = 0;
  const bool huge_sample = count > 20000 && s_huge_dumped < 4;
  if (count > 2000 && (world_like || prop_sample || huge_sample)) {
    static uint32_t s_comb_dumped = 0;
    if ((world_like && s_comb_dumped < 8) || prop_sample || huge_sample) {
      if (world_like) {
        ++s_comb_dumped;
      } else if (huge_sample) {
        ++s_huge_dumped;
      } else {
        ++s_prop_dumped;
      }
      const gfx::CombinerState& cb = g_draw_combiner;  // real per-draw combiner
      uint32_t fog_refs = 0;
      auto scan = [&fog_refs](const uint32_t* arr, uint32_t n) {
        for (uint32_t i = 0; i < n; ++i) {
          // packed input: low nibble = register selector; fog = 3. Scan every
          // nibble position since ABCD/EFG pack several selectors per dword.
          for (uint32_t s = 0; s < 8; ++s) {
            if (((arr[i] >> (s * 4)) & 0xFu) == 3u) {
              fog_refs |= 1u << (i & 7);
            }
          }
        }
      };
      scan(cb.rgb_inputs, 8);
      scan(cb.alpha_inputs, 8);
      scan(cb.final_inputs, 2);
      rt::log_line("[d3d]   comb ps=%08X verts=%u ctl=%08X fin=%08X/%08X prog=%08X fogref=%02X",
                   g_draw_ps, count, cb.control, cb.final_inputs[0],
                   cb.final_inputs[1], cb.shader_program, fog_refs);
      rt::log_line("[d3d]   comb rgb_in=%08X %08X %08X %08X %08X %08X %08X %08X",
                   cb.rgb_inputs[0], cb.rgb_inputs[1], cb.rgb_inputs[2], cb.rgb_inputs[3],
                   cb.rgb_inputs[4], cb.rgb_inputs[5], cb.rgb_inputs[6], cb.rgb_inputs[7]);
      rt::log_line("[d3d]   comb rgb_out=%08X %08X %08X %08X %08X %08X %08X %08X",
                   cb.rgb_outputs[0], cb.rgb_outputs[1], cb.rgb_outputs[2], cb.rgb_outputs[3],
                   cb.rgb_outputs[4], cb.rgb_outputs[5], cb.rgb_outputs[6], cb.rgb_outputs[7]);
      rt::log_line("[d3d]   comb alp_in=%08X %08X %08X %08X %08X %08X %08X %08X",
                   cb.alpha_inputs[0], cb.alpha_inputs[1], cb.alpha_inputs[2], cb.alpha_inputs[3],
                   cb.alpha_inputs[4], cb.alpha_inputs[5], cb.alpha_inputs[6], cb.alpha_inputs[7]);
      rt::log_line("[d3d]   comb c0=%08X %08X %08X %08X c1=%08X %08X %08X %08X",
                   cb.constants0[0], cb.constants0[1], cb.constants0[2], cb.constants0[3],
                   cb.constants1[0], cb.constants1[1], cb.constants1[2], cb.constants1[3]);
      // TEMP-DIAG: the four bound texture handles + first-vertex texcoords (all
      // four sets) + diffuse, so stage->texture->UV mapping is unambiguous.
      rt::log_line("[d3d]   stages tex=%08X/%08X/%08X/%08X",
                   g_draw_snapshot.texture[0], g_draw_snapshot.texture[1], g_draw_snapshot.texture[2],
                   g_draw_snapshot.texture[3]);
      const gfx::Vertex& v0 = vertices[0];
      rt::log_line("[d3d]   v0 rgba=(%g,%g,%g,%g) t0=(%g,%g,%g,%g) t1=(%g,%g) t2=(%g,%g) t3=(%g,%g)",
                   v0.r, v0.g, v0.b, v0.a, v0.tex[0][0], v0.tex[0][1], v0.tex[0][2],
                   v0.tex[0][3], v0.tex[1][0], v0.tex[1][1], v0.tex[2][0], v0.tex[2][1],
                   v0.tex[3][0], v0.tex[3][1]);
      // TEMP-DIAG (EV-0168): the exact method packets queued before this draw.
      const uint32_t writes = g_method_trace_writes;
      const uint32_t first = writes > 32u ? writes - 32u : 0u;
      for (uint32_t index = first; index < writes; ++index) {
        const MethodTraceEntry& entry = g_method_trace[index % 64u];
        rt::log_line("[d3d]   m=%03X n=%u inc=%u v=%08X %08X %08X %08X", entry.method,
                     entry.count, entry.increment, entry.value[0], entry.value[1],
                     entry.value[2], entry.value[3]);
      }
    }
  }
  if (count <= 8) {
    for (uint32_t i = 0; i < count; ++i) {
      const gfx::Vertex& v = vertices[i];
      rt::log_line("[d3d]   v%u=(%g,%g) uv=(%g,%g) rgba=(%g,%g,%g,%g) fog=%g", i, v.x, v.y,
                   v.tex[0][0], v.tex[0][1], v.r, v.g, v.b, v.a, v.fog);
    }
    // TEMP-DIAG (EV-0172): the fullscreen triangle whose per-draw combiner and
    // fog factor decide the screen colour; log its actual state per draw.
    static uint32_t s_full_logged = 0;
    static const uint64_t s_full_start = GetTickCount64();
    if ((max_x - min_x) > 600.0f && texture == 0 &&
        GetTickCount64() - s_full_start > 60000ull && s_full_logged < 8) {
      ++s_full_logged;
      const gfx::CombinerState& cb = g_draw_combiner;
      rt::log_line("[d3d] fullcomb ps=%08X vs=%08X tex=%08X ctl=%08X fin=%08X/%08X prog=%08X "
                   "rgb0=%08X/%08X a0=%08X/%08X",
                   g_draw_ps, g_draw_snapshot.vs, texture, cb.control, cb.final_inputs[0],
                   cb.final_inputs[1], cb.shader_program, cb.rgb_inputs[0], cb.rgb_outputs[0],
                   cb.alpha_inputs[0], cb.alpha_outputs[0]);
    }
  }
}



void SubmitDraw(const char* name, uint32_t prim, const std::vector<gfx::Vertex>& vertices,
                uint32_t texture, const GpuDraw* gpu ) {
  if (vertices.empty() && gpu == nullptr) {
    return;
  }
  uint64_t _tt0 = ProfOn() ? ProfNow() : 0;
  const bool textured = EnsureTexture(texture, 0);
  // EV-0072: bind every texture stage the draw references; unbound/failed
  // stages fall back to the white descriptor in the renderer.
  uint32_t texture_keys[4] = {0, 0, 0, 0};
  if (textured) {
    texture_keys[0] = texture;
  }
  for (uint32_t stage = 1; stage < 4; ++stage) {
    if (g_draw_snapshot.texture[stage] != 0 && EnsureTexture(g_draw_snapshot.texture[stage], stage)) {
      texture_keys[stage] = g_draw_snapshot.texture[stage];
    }
  }
  // EV-0173: NV2A reads a linear-layout (LU_/LC_) texture with unnormalized
  // texel coordinates: the setup divides them by the texture size, so the
  // framebuffer-sampling passes of the mission frame chain legitimately arrive
  // with pixel-sized UVs (front buffer, bloom targets). The GPU path gets the
  // same correction through vertex-shader constant c196..199 instead.
  uint64_t _tt1 = ProfOn() ? ProfNow() : 0;
  if (ProfOn()) g_prof_tex_ns += _tt1 - _tt0;
  std::vector<gfx::Vertex> adjusted;
  const std::vector<gfx::Vertex>* source = &vertices;
  if (gpu == nullptr) {
  // TEMP-DIAG: log the guest format+dims of every bound stage texture on large
  // draws, linear or not, to identify which surface the world UVs target.
  static uint32_t logged_stage_keys[64]{};
  static uint32_t logged_stage_count = 0;
  for (uint32_t stage = 0; stage < 4; ++stage) {
    const uint32_t key = texture_keys[stage];
    if (key == 0) {
      continue;
    }
    bool seen = false;
    for (uint32_t i = 0; i < logged_stage_count; ++i) {
      seen |= logged_stage_keys[i] == key;
    }
    if (!seen && logged_stage_count < 64 && vertices.size() >= 2000) {
      logged_stage_keys[logged_stage_count++] = key;
      const TextureSize* ls = FindTextureSize(key);
      teb::HostScope host_scope;
      rt::log_line("[d3d] stage tex stage=%u tex=%08X fmt=%08X size=%ux%u linear=%u", stage,
                   key, GuestObjectDword(key, 0x0C),
                   ls != nullptr ? ls->width : 0, ls != nullptr ? ls->height : 0,
                   nv2a_tex::linear_format(key) ? 1u : 0u);
    }
    if (!nv2a_tex::linear_format(key)) {
      continue;
    }
    const TextureSize* size = FindTextureSize(key);
    if (size == nullptr || size->width == 0 || size->height == 0) {
      continue;
    }
    if (adjusted.empty()) {
      adjusted = vertices;
      source = &adjusted;
    }
    const float inv_w = 1.0f / static_cast<float>(size->width);
    const float inv_h = 1.0f / static_cast<float>(size->height);
    for (gfx::Vertex& vertex : adjusted) {
      vertex.tex[stage][0] *= inv_w;
      vertex.tex[stage][1] *= inv_h;
    }
    static uint32_t logged_keys[32]{};
    static uint32_t logged_count = 0;
    bool already = false;
    for (uint32_t i = 0; i < logged_count; ++i) {
      if (logged_keys[i] == key) {
        already = true;
        break;
      }
    }
    if (!already && logged_count < 32) {
      logged_keys[logged_count++] = key;
      teb::HostScope host_scope;
      rt::log_line("[d3d] texel uv stage=%u tex=%08X fmt=%08X size=%ux%u", stage, key,
                   GuestObjectDword(key, 0x0C), size->width, size->height);
    }
  }
  }
  std::vector<gfx::Vertex> triangles;
  if (gpu == nullptr) {
    triangles.reserve(vertices.size() * 2);
    if (!AssembleTriangles(prim, *source, &triangles)) {
      if (g_unsupported_prim++ < 8) {
        teb::HostScope host_scope;
        rt::log_line("[d3d] draw skipped: primitive %u count=%u", prim,
                     static_cast<unsigned>(vertices.size()));
      }
      return;
    }
  }
  // EV-0069: draws after a surface bind go to that offscreen render target.
  const uint32_t target = DrawTargetKey();
  // EV-0211: the driver stores the current surface dimensions in the device
  // object (0x368A28..0x368C14 reads the bound surface and writes
  // device+0x954/0x958), while the surface clip carries the viewport/scissor
  // rectangle. The host viewport must span the whole surface: the guest shader
  // bakes pixels against the guest viewport and the epilogue unprojects to NDC,
  // which the host maps over its own viewport.
  uint32_t target_width = 0;
  uint32_t target_height = 0;
  if (target != 0) {
    uint32_t width = g_surface_clip_w;
    uint32_t height = g_surface_clip_h;
    const uint32_t device = GuestDword(0x003758A8u);
    if (device != 0) {
      const uint32_t surface_w = GuestDword(device + 0x954u);
      const uint32_t surface_h = GuestDword(device + 0x958u);
      if (surface_w >= 1u && surface_w <= 4096u && surface_h >= 1u && surface_h <= 4096u) {
        static uint32_t logged = 0;
        if ((surface_w != width || surface_h != height) && logged < 8) {
          ++logged;
          teb::HostScope host_scope;
          rt::log_line("[d3d] target %08X surface=%ux%u clip=%ux%u", target, surface_w,
                       surface_h, width, height);
        }
        width = surface_w;
        height = surface_h;
      }
    }
    if (width == 0) width = 640;
    if (height == 0) height = 480;
    target_width = width;
    target_height = height;
    gfxbe::ensure_target(target, width, height);
  }
  // EV-0209: the surface clip rectangle is the driver's scissor state. While
  // window clip is inclusive (type 0) the framebuffer admits the union of its
  // slots; the title only writes slot 0 (full surface), so intersecting the
  // bounding box of the written slots is exact for every draw it issues.
  uint32_t scissor_x = g_surface_clip_x;
  uint32_t scissor_y = g_surface_clip_y;
  uint32_t scissor_w = g_surface_clip_w;
  uint32_t scissor_h = g_surface_clip_h;
  if (g_window_clip_type == 0) {
    bool any = false;
    uint32_t ux0 = 0;
    uint32_t uy0 = 0;
    uint32_t ux1 = 0;
    uint32_t uy1 = 0;
    for (uint32_t slot = 0; slot < 8; ++slot) {
      const WindowClipRect& r = g_window_clip[slot];
      if (!r.set || r.x1 <= r.x0 || r.y1 <= r.y0) {
        continue;
      }
      if (!any) {
        ux0 = r.x0;
        uy0 = r.y0;
        ux1 = r.x1;
        uy1 = r.y1;
        any = true;
      } else {
        ux0 = r.x0 < ux0 ? r.x0 : ux0;
        uy0 = r.y0 < uy0 ? r.y0 : uy0;
        ux1 = r.x1 > ux1 ? r.x1 : ux1;
        uy1 = r.y1 > uy1 ? r.y1 : uy1;
      }
    }
    if (any) {
      uint32_t x0 = scissor_x;
      uint32_t y0 = scissor_y;
      uint32_t x1 = scissor_x + scissor_w;
      uint32_t y1 = scissor_y + scissor_h;
      x0 = x0 > ux0 ? x0 : ux0;
      y0 = y0 > uy0 ? y0 : uy0;
      x1 = x1 < ux1 ? x1 : ux1;
      y1 = y1 < uy1 ? y1 : uy1;
      if (x1 <= x0 || y1 <= y0) {
        scissor_w = 0;
        scissor_h = 0;
      } else {
        scissor_x = x0;
        scissor_y = y0;
        scissor_w = x1 - x0;
        scissor_h = y1 - y0;
      }
    }
  }
  gfxbe::set_scissor(scissor_x, scissor_y, scissor_w, scissor_h);
  // EV-0209: record the distinct clipped rectangles so a run proves which
  // surfaces the title actually scissors (the boot log only showed the reset).
  {
    static uint32_t seen[8][4]{};
    static uint32_t seen_count = 0;
    bool known = false;
    for (uint32_t i = 0; i < seen_count; ++i) {
      if (seen[i][0] == scissor_x && seen[i][1] == scissor_y && seen[i][2] == scissor_w &&
          seen[i][3] == scissor_h) {
        known = true;
        break;
      }
    }
    if (!known && seen_count < 8) {
      seen[seen_count][0] = scissor_x;
      seen[seen_count][1] = scissor_y;
      seen[seen_count][2] = scissor_w;
      seen[seen_count][3] = scissor_h;
      ++seen_count;
      teb::HostScope host_scope;
      rt::log_line("[d3d] scissor x=%u y=%u w=%u h=%u", scissor_x, scissor_y, scissor_w,
                   scissor_h);
    }
  }
  // EV-0072: the pixel shader is a register-combiner program only while a
  // D3D8 pixel shader is bound; shader 0 keeps the fixed-function fallback.
  // BF2MC_NO_PS forces the fallback for A/B captures of the same frame.
  static const bool no_ps = std::getenv("BF2MC_NO_PS") != nullptr;
  gfx::CombinerState combiner;
  if (g_draw_snapshot.ps != 0 && !no_ps) {
    combiner = g_combiner;
    static uint32_t logged_ps[kUniqueLog]{};
    static size_t logged_ps_count = 0;
    if (FirstTime(logged_ps, logged_ps_count, g_draw_snapshot.ps)) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] PS state ps=%08X stages=%u ctl=%08X final=%08X/%08X texprog=%08X "
                   "clip=%08X spec=%08X/%08X rgb0=%08X/%08X a0=%08X/%08X",
                   g_draw_snapshot.ps, combiner.control & 0xFFu, combiner.control,
                   combiner.final_inputs[0], combiner.final_inputs[1], combiner.shader_program,
                   combiner.dot_rgbmapping, combiner.specular_factor[0],
                   combiner.specular_factor[1], combiner.rgb_inputs[0], combiner.rgb_outputs[0],
                   combiner.alpha_inputs[0], combiner.alpha_outputs[0]);
    }
  }
  g_draw_combiner = combiner;  // TEMP-DIAG: capture the real per-draw combiner
  g_draw_ps = g_draw_snapshot.ps;
  gfx::PipelineState state = g_pipeline_state;
  const float viewport_z = g_vs_const[58][2];
  if (g_draw_w_buffering) {
    // EV-0176: EmitVertex already normalized w-buffer depth to [0,1].
    state.depth_scale = 1.0f;
  } else if (viewport_z > 0.0f) {
    state.depth_scale = viewport_z;
  }
  // EV-0072: hand the D3D8 pixel-shader program to backends that translate it
  // (D3D9). The 240-byte D3DPixelShaderDef lives at shader_object+0xC; read it
  // once per draw - the backend caches the compiled shader by handle.
  // EV-0202: the texture modes come from the live NV097 SET_SHADER_STAGE_PROGRAM
  // register (0x1E70): the driver rewrites the program's PROJECT2D stages to
  // CUBEMAP/PROJECT3D for the bound texture and disables inactive stages, and
  // the console pipeline reads that register (xemu psh.c).
  const uint64_t _psb0 = ProfOn() ? ProfNow() : 0;
  if (g_draw_snapshot.ps != 0 && !no_ps) {
    const uint32_t ps_object = g_draw_snapshot.ps & ~3u;
    static thread_local uint8_t ps_program[240];
    const uint8_t* program = nullptr;
    if (ps_object != 0 && GuestReadableCached(ps_object + 0xC, sizeof(ps_program))) {
      std::memcpy(ps_program, guest::ptr<const uint8_t>(ps_object + 0xC), sizeof(ps_program));
      program = ps_program;
    }
    // EV-0203: per-stage texture control. Bit 2 of the live NV097
    // SET_TEXTURE_CONTROL0 is ALPHAKILLEN; bits 0-1 are the color-key mode
    // (0 none, 1 zero alpha, 2 zero texel, 3 discard). The color-key mask
    // ignores alpha for X formats (xemu get_colorkey_mask), so the alpha
    // comparison is enabled only when the bound texture carries one.
    uint32_t texture_control = 0;
    for (uint32_t stage = 0; stage < 4; ++stage) {
      const uint32_t c0 = g_tex_control0[stage];
      const uint32_t key_mode = c0 & 3u;
      if ((c0 & 4u) != 0) {
        texture_control |= 1u << stage;
      }
      texture_control |= key_mode << (4 + 2 * stage);
      if (key_mode != 0) {
        const uint32_t fmt = texture_keys[stage] != 0
                                 ? nv2a_tex::color_format(texture_keys[stage])
                                 : 0xFFFFFFFFu;
        const bool x_format = fmt == 0x03u || fmt == 0x07u || fmt == 0x1Cu || fmt == 0x1Eu;
        if (!x_format) {
          texture_control |= 1u << (12 + stage);
        }
      }
    }
    // EV-0208: the DOT_* texture modes keep their program value in 0x1E70, so
    // their fetches need the bound texture's dimensionality.  The driver's own
    // rewrite (0x36C5C0) takes it from the same format bits: cube = bit 2,
    // volume = format class 0x30 or bit 30.
    uint32_t texture_dims = 0;
    for (uint32_t stage = 0; stage < 4; ++stage) {
      uint32_t dim = xps::kTextureDim2D;
      const uint32_t fmt = texture_keys[stage] != 0
                               ? nv2a_tex::format(texture_keys[stage])
                               : 0xFFFFFFFFu;
      if (fmt != 0xFFFFFFFFu) {
        if ((fmt & 0x4u) != 0) {
          dim = xps::kTextureDimCube;
        } else if ((fmt & 0xF0u) == 0x30u || (fmt & 0x40000000u) != 0) {
          dim = xps::kTextureDim3D;
        }
      }
      texture_dims |= dim << (2 * stage);
    }
    gfxbe::bind_pixel_shader(g_draw_snapshot.ps, g_combiner.shader_program & 0xFFFFFu, texture_control,
                             texture_dims, program);
  } else {
    gfxbe::bind_pixel_shader(0, 0, 0, 0, nullptr);
  }
  if (ProfOn()) g_prof_psbind_ns += ProfNow() - _psb0;
  // EV-0072: the D3D8 runtime keeps the pixel-shader constant bank inside the
  // device state block at +0x8E4 (16 packed D3DCOLORs, ARGB) and the fog color
  // at the 0x375838 global. D3DDevice_SetRenderState_FogColor (@0x367D50)
  // stores the raw D3DCOLOR there and converts it to ABGR only for the
  // pushbuffer method 0x402A8, so the global is ARGB. The translated shader
  // reads the bank as ps_c0..c15 and the fog colour as ps_fogc (c16).
  {
    float ps_bank[23][4] = {};
    const uint32_t device = GuestDword(kDeviceGlobal);
    for (uint32_t slot = 0; slot < 16; ++slot) {
      const uint32_t packed = device != 0
                                  ? GuestObjectDword(device, 0x8E4u + slot * 4u)
                                  : 0;
      ps_bank[slot][0] = static_cast<float>((packed >> 16) & 0xFFu) / 255.0f;
      ps_bank[slot][1] = static_cast<float>((packed >> 8) & 0xFFu) / 255.0f;
      ps_bank[slot][2] = static_cast<float>(packed & 0xFFu) / 255.0f;
      ps_bank[slot][3] = static_cast<float>((packed >> 24) & 0xFFu) / 255.0f;
    }
    const uint32_t fog = GuestDword(0x00375838u);
    ps_bank[16][0] = static_cast<float>((fog >> 16) & 0xFFu) / 255.0f;
    ps_bank[16][1] = static_cast<float>((fog >> 8) & 0xFFu) / 255.0f;
    ps_bank[16][2] = static_cast<float>(fog & 0xFFu) / 255.0f;
    ps_bank[16][3] = static_cast<float>((fog >> 24) & 0xFFu) / 255.0f;
    // EV-0201: fog unit state captured from the driver's Begin-time flush
    // (NV097 0x2A4 enable / 0x29C mode / 0x9C0-0x9C4 params). The pixel shader
    // turns the interpolated oFog.x into the factor the console feeds the
    // combiner's FOG register.
    ps_bank[17][0] = g_fog_enable != 0 ? 1.0f : 0.0f;
    ps_bank[17][1] = static_cast<float>(g_fog_mode);
    ps_bank[17][2] = g_fog_param[0];
    ps_bank[17][3] = g_fog_param[1];
    // EV-0203: color-key colours, A/R/G/B bytes as floats so the shader can
    // compare them with the rounded texel bytes directly.
    for (uint32_t stage = 0; stage < 4; ++stage) {
      const uint32_t key = g_color_key[stage];
      ps_bank[19 + stage][0] = static_cast<float>((key >> 24) & 0xFFu);
      ps_bank[19 + stage][1] = static_cast<float>((key >> 16) & 0xFFu);
      ps_bank[19 + stage][2] = static_cast<float>((key >> 8) & 0xFFu);
      ps_bank[19 + stage][3] = static_cast<float>(key & 0xFFu);
    }
    gfxbe::set_pixel_constants(ps_bank);
  }
  const uint64_t _pc0 = ProfOn() ? ProfNow() : 0;
  // Sampler states live in the D3D runtime's deferred texture table:
  // D3D_g_DeferredTextureState = 0x375410, 32 dwords (0x80 bytes) per stage.
  // EV-0189/EV-0220: FUN_0036C6E0 (texture flush) emits per stage a 2-dword
  // SET_TEXTURE_ADDRESS/CONTROL0 packet plus SET_TEXTURE_FILTER. The address
  // word is dword2<<16 | dword1<<8 | dword0 | table[dword27], i.e. the NV097
  // ADDRU bits0..2 = dword0, ADDRV bits8..10 = dword1, ADDRP bits16..18 =
  // dword2. table[] at 0x375798 is zero-initialized BSS never written, so its
  // OR is a no-op. The captured mission packet is 0x00010303 (U=3, V=3, P=1),
  // so these dwords hold the per-axis address modes - they are NOT combiner
  // indices. dword3/4 are the mag/min filter pair, dword5 + 3*min selects the
  // 0x373924 MIN-filter row, dword6 is the LOD bias float and dword8 is
  // MAXANISOTROPY (0 means one sample, otherwise (v-1)<<4 feeds CONTROL0).
  {
    uint32_t sampler[4][8];
    for (uint32_t stage = 0; stage < 4; ++stage) {
      const uint32_t base = 0x00375410u + stage * 0x80u;
      // EV-0194: D3DDevice_SetTextureStageState (FUN_00368440) stores the
      // texture-stage value into the block at the stage-state index:
      // 0 ADDRESSU, 1 ADDRESSV, 2 ADDRESSW, 3 MAGFILTER, 4 MINFILTER,
      // 5 MIPFILTER, 6 MIPMAPLODBIAS, 8 MAXANISOTROPY. The flush packs
      // d0/d1/d2 into NV097 SET_TEXTURE_ADDRESS as ADDRU/ADDRV/ADDRP.
      const uint32_t d0 = GuestDword(base + 0 * 4u);   // ADDRESSU
      const uint32_t d1 = GuestDword(base + 1 * 4u);   // ADDRESSV
      const uint32_t d2 = GuestDword(base + 2 * 4u);   // ADDRESSW
      const uint32_t d3 = GuestDword(base + 3 * 4u);   // MAGFILTER
      const uint32_t d4 = GuestDword(base + 4 * 4u);   // MINFILTER
      const uint32_t d5 = GuestDword(base + 5 * 4u);   // MIPFILTER
      const uint32_t d6 = GuestDword(base + 6 * 4u);   // MIPMAPLODBIAS
      const uint32_t d8 = GuestDword(base + 8 * 4u);   // MAXANISOTROPY
      // NV097 address modes: 1 WRAP, 2 MIRROR, 3 CLAMP_TO_EDGE, 4 BORDER,
      // 5 CLAMP_OGL. An unset/zero field keeps the D3D8 default (WRAP).
      auto address_mode = [](uint32_t field) {
        const uint32_t mode = field & 0x7u;
        return (mode == 0 || mode > 5) ? 1u : mode;
      };
      sampler[stage][0] = address_mode(d0);
      sampler[stage][1] = address_mode(d1);
      sampler[stage][2] = address_mode(d2);
      sampler[stage][3] = d3;
      sampler[stage][4] = d4;
      sampler[stage][5] = d8;
      // Mip filter: the driver indexes DAT_00373924 with
      // mipfilter + 3*norm(minfilter), i.e. d5 selects D3DTEXF_NONE/POINT/
      // LINEAR exactly like the Xbox state. Render-target aliases have no mip
      // chain, so the backend still gates on GetLevelCount.
      sampler[stage][6] = d5 & 0xFu;
      // EV-0190: the flush converts dword6 to NV2A's 4.8 fixed LOD bias:
      // trunc((bias + device[0x968]) * 256.0 + 0.5), clamp [-4096, 4095],
      // 13-bit sign extend (constants 0x3D7328=256.0f, 0x3C91B8=0.5f).
      // -1.0f lands on 0x1F01 = -255/256, the value the console hardware
      // actually used; passing the raw float -1.0 would shift mip selection.
      {
        float bias = 0.0f;
        std::memcpy(&bias, &d6, sizeof(bias));
        const uint32_t device = GuestDword(kDeviceGlobal);
        if (device != 0) {
          float adjust_value = 0.0f;
          const uint32_t adjust = GuestObjectDword(device, 0x968u);
          std::memcpy(&adjust_value, &adjust, sizeof(adjust_value));
          bias += adjust_value;
        }
        int32_t q = static_cast<int32_t>(bias * 256.0f + 0.5f);
        if (q < -4096) q = -4096;
        if (q > 4095) q = 4095;
        q = ((q & 0x1FFF) ^ 0x1000) - 0x1000;
        const float quantized = static_cast<float>(q) / 256.0f;
        std::memcpy(&sampler[stage][7], &quantized, sizeof(quantized));
      }
    }
    gfxbe::set_sampler_states(sampler);
  }
  if (ProfOn()) { g_prof_psc_ns += ProfNow() - _tt1; _tt1 = ProfNow(); g_prof_pconst_ns += ProfNow() - _pc0; }
  if (gpu != nullptr) {
    // EV-0177: vertex constant bank for the translated shader. c0..c191 are
    // the guest NV2A vectors (g_vs_const already carries c58/c59 viewport
    // scale+offset); c192 is the inverse viewport scale the epilogue uses to
    // unproject, c193 selects w-buffer depth, c196..199 carry the reciprocal
    // texture size for linear-layout stages - the same values OLD uploads.
    alignas(16) float bank[200][4] = {};
    std::memcpy(bank, g_vs_const, sizeof(g_vs_const));
    for (uint32_t i = 0; i < 3; ++i) {
      const float scale = g_vs_const[58][i];
      bank[192][i] = std::fabs(scale) > 1e-9f ? 1.0f / scale : 1.0f;
    }
    bank[192][3] = 0.0f;
    bank[193][0] = g_draw_w_buffering ? 1.0f : 0.0f;
    bank[193][1] = g_draw_w_buffering ? 0.0f : 1.0f;
    for (uint32_t stage = 0; stage < 4; ++stage) {
      bank[196 + stage][0] = 1.0f;
      bank[196 + stage][1] = 1.0f;
      bank[196 + stage][2] = 1.0f;
      bank[196 + stage][3] = 1.0f;
      const uint32_t key = texture_keys[stage];
      if (key == 0 || !nv2a_tex::linear_format(key)) {
        continue;
      }
      const TextureSize* size = FindTextureSize(key);
      if (size == nullptr || size->width == 0 || size->height == 0) {
        continue;
      }
      bank[196 + stage][0] = 1.0f / static_cast<float>(size->width);
      bank[196 + stage][1] = 1.0f / static_cast<float>(size->height);
    }
    gfxbe::set_vertex_constants(&bank[0][0], 200);
    if (ProfOn()) g_prof_bank_ns += ProfNow() - _tt1;
    { ProfGuard gg(&g_prof_drawgpu_ns); gfxbe::draw_gpu(gpu->token, gpu->verts.data(), gpu->stride, gpu->vertex_count,
                    gpu->indices.empty() ? nullptr : gpu->indices.data(),
                    static_cast<uint32_t>(gpu->indices.size()), prim, texture_keys,
                    state, combiner, target, target_width, target_height); }
    return;
  }
  gfxbe::draw(texture_keys, triangles.data(), static_cast<uint32_t>(triangles.size()), state,
            combiner, target, target_width, target_height);
  LogRender(name, prim, static_cast<uint32_t>(vertices.size()), texture, textured, vertices,
            triangles.size() / 3);
}



void RenderDraw(uint32_t prim, uint32_t start, uint32_t count) {
  teb::HostScope host_scope;
  ProfGuard _rg(&g_prof_render_ns);
  if (!gfxbe::ready() || count == 0) {
    return;
  }
  g_cur_draw_verts = count;
  DrawInputs in;
  { ProfGuard g(&g_prof_begin_ns); if (!BeginDraw(&in)) { return; } }
  // EV-0272: every declared stream, not just stream 0, must cover this range.
  if (count > nv2a_vs::kMaxVertices || !StreamsReadable(in, start, count)) {
    if (count > nv2a_vs::kMaxVertices && g_render_logged < 8) {
      rt::log_line("[d3d] draw %u verts exceeds kMaxVertices data=%08X stride=%u start=%u", count,
                   in.legacy_data, in.legacy_stride, start);
    }
    return;
  }
  // EV-0177: GPU vertex-shader path - pack raw attributes and let the
  // translated vs_3_0 program shade on the device. Only list/strip prims are
  // supported by the translated epilogue; anything else stays software.
  if (in.gpu != nullptr && (prim == 5 || prim == 6)) {
    // Submission is single-threaded; static buffers avoid ~4 heap allocations
    // per draw (measured as the dominant per-draw cost after the VS move).
    static thread_local GpuDraw gpu;
    gpu.token = in.gpu->token;
    gpu.stride = in.gpu->slot_count * 16u;
    gpu.vertex_count = count;
    const size_t vert_need = static_cast<size_t>(count) * in.gpu->slot_count * 4u;
    if (gpu.verts.size() < vert_need) {
      gpu.verts.resize(vert_need);
    }
    gpu.indices.clear();
    { ProfGuard g(&g_prof_pack_ns); PackGpuVertices(in, *in.gpu, nullptr, start, count, gpu.verts.data()); }
    if (count > g_frame_max_draw) {
      g_frame_max_draw = count;
    }
    g_frame_total_verts += count;
    { ProfGuard g(&g_prof_submit_ns); if (ProfOn()) ++g_prof_draws; SubmitDraw("DrawVertices", prim, {}, g_draw_snapshot.texture[0], &gpu); if (ProfOn() && g_prof_draws >= 4000) ProfFlush(); }
    return;
  }
  std::vector<gfx::Vertex> vertices(count);
  ShadeVertices(in, nullptr, start, count, vertices.data());
  if (count > g_frame_max_draw) {
    g_frame_max_draw = count;
  }
  g_frame_total_verts += count;
  SubmitDraw("DrawVertices", prim, vertices, g_draw_snapshot.texture[0]);
}

// EV-0062: DrawIndexedVertices @ 0x36A160 is stdcall(primitive, count,
// indices_ptr); the guest copies `count` 16-bit indices from indices_ptr into
// its pushbuffer. The HLE reads the same indices and evaluates the vertex
// program per index.


// EV-0062: DrawIndexedVertices @ 0x36A160 is stdcall(primitive, count,
// indices_ptr); the guest copies `count` 16-bit indices from indices_ptr into
// its pushbuffer. The HLE reads the same indices and evaluates the vertex
// program per index.
void RenderDrawIndexed(uint32_t prim, uint32_t count, uint32_t indices) {
  teb::HostScope host_scope;
  ProfGuard _rg(&g_prof_render_ns);
  if (!gfxbe::ready() || count == 0) {
    return;
  }
  if (count > nv2a_vs::kMaxVertices || !GuestReadableCached(indices, static_cast<size_t>(count) * 2)) {
    if (g_render_logged < 8) {
      rt::log_line("[d3d] indexed draw %u unreadable indices=%08X", count, indices);
    }
    return;
  }
  DrawInputs in;
  g_cur_draw_verts = count;
  { ProfGuard g(&g_prof_begin_ns); if (!BeginDraw(&in)) { return; } }
  const uint16_t* index = guest::ptr<const uint16_t>(indices);
  // EV-0177: GPU vertex-shader path. Guest indices are uint16; unique-vertex
  // remapping keeps the packed buffer small and the index buffer dense. The
  // dedup/high-water scan is fused into a single pass over the index buffer -
  // no order[] copy (it cost a full extra pass plus a resize memset per draw).
  if (in.gpu != nullptr && (prim == 5 || prim == 6)) {
    // Fused dedup: mark[v] packs (generation << 16) | slot so one load per
    // index replaces the old seen[]+slot[] pair; remapped indices are written
    // straight into gpu.indices (no second copy pass).
    static std::vector<uint32_t> mark(nv2a_vs::kMaxVertices, 0);
    static uint32_t gen = 0;
    if (++gen >= 0xFFFFu) {
      std::fill(mark.begin(), mark.end(), 0);
      gen = 1;
    }
    static thread_local std::vector<uint32_t> ids(nv2a_vs::kMaxVertices);
    static thread_local GpuDraw gpu;
    gpu.indices.resize(count);  // exact size: draw_gpu uses indices.size()
    uint16_t* remap = gpu.indices.data();
    uint32_t nids = 0;
    uint32_t highest = 0;
    // EV-0237: D3DDevice_SetIndices stores BaseVertexIndex in device+0x1C and
    // DrawIndexedVertices hands it to the state emitter (0x36A16E..0x36A178),
    // which offsets the vertex arrays; DrawVertices pushes 0 instead. Adding
    // the base to every index is the same address arithmetic.
    const uint32_t base = g_draw_snapshot.indices_base;
    const uint64_t _idx0 = ProfOn() ? ProfNow() : 0;
    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t v = static_cast<uint32_t>(index[i]) + base;
      if (v >= nv2a_vs::kMaxVertices) {
        highest = v;
        break;
      }
      highest = v > highest ? v : highest;
      const uint32_t m = mark[v];
      uint32_t slotv;
      if ((m >> 16) != gen) {
        slotv = nids;
        mark[v] = (gen << 16) | nids;
        ids[nids++] = v;
      } else {
        slotv = m & 0xFFFFu;
      }
      remap[i] = static_cast<uint16_t>(slotv);
    }
    if (ProfOn()) g_prof_index_ns += ProfNow() - _idx0;
    const uint64_t _pr0 = ProfOn() ? ProfNow() : 0;
    // EV-0272: every declared stream must cover the vertices this index range
    // reaches, so an overrun past the arena drops the draw instead of faulting.
    if (highest >= nv2a_vs::kMaxVertices || !StreamsReadable(in, 0, highest + 1)) {
      if (highest >= nv2a_vs::kMaxVertices && g_render_logged < 8) {
        rt::log_line("[d3d] indexed draw index out of range max=%u data=%08X stride=%u", highest,
                     in.legacy_data, in.legacy_stride);
      }
      return;
    }
    gpu.token = in.gpu->token;
    gpu.stride = in.gpu->slot_count * 16u;
    gpu.vertex_count = nids;
    const size_t vert_need = nids * in.gpu->slot_count * 4u;
    if (gpu.verts.size() < vert_need) {
      gpu.verts.resize(vert_need);
    }
    if (ProfOn()) g_prof_prep_ns += ProfNow() - _pr0;
    { ProfGuard g(&g_prof_pack_ns); PackGpuVertices(in, *in.gpu, ids.data(), 0, nids,
                    gpu.verts.data()); }
    if (count > g_frame_max_draw) {
      g_frame_max_draw = count;
    }
    g_frame_total_verts += count;
    { ProfGuard g(&g_prof_submit_ns); if (ProfOn()) ++g_prof_draws; SubmitDraw("DrawIndexedVertices", prim, {}, g_draw_snapshot.texture[0], &gpu); if (ProfOn() && g_prof_draws >= 4000) ProfFlush(); }
    return;
  }
  uint32_t highest = 0;
  static thread_local std::vector<uint16_t> order;
  { ProfGuard g(&g_prof_index_ns);
    order.resize(count);
    const uint32_t base = g_draw_snapshot.indices_base;
    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t v = static_cast<uint32_t>(index[i]) + base;
      order[i] = static_cast<uint16_t>(v);
      highest = v > highest ? v : highest;
    }
    // EV-0272: every declared stream must cover the vertices this index range
    // reaches, so an overrun past the arena drops the draw instead of faulting.
    if (highest >= nv2a_vs::kMaxVertices || !StreamsReadable(in, 0, highest + 1)) {
      if (highest >= nv2a_vs::kMaxVertices && g_render_logged < 8) {
        rt::log_line("[d3d] indexed draw index out of range max=%u data=%08X stride=%u", highest,
                     in.legacy_data, in.legacy_stride);
      }
      return;
    }
  }
  std::vector<gfx::Vertex> vertices(count);
  if (count >= kParallelVertexThreshold) {
    // Indexed draws reference each vertex several times (terrain chunks ~6x).
    // Run the interpreter once per unique index into a per-vertex cache, then
    // gather - cuts shader work several-fold before the parallel fill.
    // NB: plain static, not thread_local - the shading lambdas run on worker
    // threads and a thread_local would give each worker its own empty copy.
    // Draw submission is single-threaded (the render thread), matching the
    // rest of the draw state (g_draw, g_pipeline_state, ...).
    static VsResultCache cache;
    static std::vector<uint32_t> seen_gen(nv2a_vs::kMaxVertices, 0);
    static std::vector<uint32_t> unique;
    static uint32_t gen = 0;
    ++gen;
    if (gen == 0) {  // wrapped: reset the epoch bitmap
      std::fill(seen_gen.begin(), seen_gen.end(), 0);
      gen = 1;
    }
    unique.clear();
    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t v = order[i];
      if (seen_gen[v] != gen) {
        seen_gen[v] = gen;
        unique.push_back(v);
      }
    }
    ParallelFor(static_cast<uint32_t>(unique.size()), [&](uint32_t b, uint32_t e) {
      for (uint32_t j = b; j < e; ++j) {
        const uint32_t v = unique[j];
        RunVertex(in, v, &cache.results[v]);
      }
    });
    ShadeVertices(in, order.data(), 0, count, vertices.data(), cache.results.data());
  } else {
    for (uint32_t i = 0; i < count; ++i) {
      EmitVertex(in, order[i], &vertices[i]);
    }
  }
  if (count > g_frame_max_draw) {
    g_frame_max_draw = count;
  }
  g_frame_total_verts += count;
  SubmitDraw("DrawIndexedVertices", prim, vertices, g_draw_snapshot.texture[0]);
}



// D3DDevice_DrawVertices(primitive, start, count)




// D3DDevice_DrawVertices(primitive, start, count)
void __stdcall HookDrawVertices(uint32_t prim, uint32_t start, uint32_t count) {
  const uint32_t call = ++g_stats.draw_calls;
  if (call <= 32 || (call % 1024u) == 0 || LogAllDraws()) {
    LogDraw("DrawVertices", prim, start, count, Caller());
  }
  using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
  // EV-0072: the original appends the draw's NV097 state (including the
  // lazily flushed SET_SHADER_STAGE_PROGRAM packet) before the DRAW packet, so
  // render after it to consume exactly the state that precedes the draw.
  reinterpret_cast<Fn>(TrampolineFor(kDrawVertices))(prim, start, count);
  RenderDraw(prim, start, count);
}

// D3DDevice_DrawIndexedVertices(primitive, count, indices_ptr)


// D3DDevice_DrawIndexedVertices(primitive, count, indices_ptr)
void __stdcall HookDrawIndexedVertices(uint32_t prim, uint32_t count, uint32_t indices) {
  const uint32_t call = ++g_stats.indexed_draw_calls;
  if (call <= 32 || (call % 1024u) == 0 || LogAllDraws()) {
    LogDraw("DrawIndexedVertices", prim, count, indices, Caller());
  }
  using Fn = void(__stdcall*)(uint32_t, uint32_t, uint32_t);
  reinterpret_cast<Fn>(TrampolineFor(kDrawIndexedVertices))(prim, count, indices);
  RenderDrawIndexed(prim, count, indices);
}

}  // namespace d3d8
