#include "runtime/hle/d3d8_internal.h"

namespace d3d8 {


const nv2a_vs::Program* ProgramFor(uint32_t handle) {
  // EV-0238: the driver frees resources back to the same heap (EV-0226), so a
  // recycled address can carry a different program. Reuse a cached entry only
  // while the object bytes still hash the same; otherwise re-parse in place.
  const uint64_t source_hash = nv2a_vs::hash_source(handle);
  for (size_t i = 0; i < g_program_count; ++i) {
    if (g_programs[i].handle == handle) {
      if (g_programs[i].source_hash == source_hash) {
        return &g_programs[i].program;
      }
      static uint32_t retranslated = 0;
      if (retranslated < 8) {
        ++retranslated;
        teb::HostScope host_scope;
        rt::log_line("[d3d] VS program %08X object bytes changed, reparse", handle);
      }
      nv2a_vs::Program program{};
      if (!nv2a_vs::parse(handle, &program)) {
        return nullptr;
      }
      g_programs[i].source_hash = source_hash;
      g_programs[i].program = program;
      return &g_programs[i].program;
    }
  }
  if (g_program_count >= sizeof(g_programs) / sizeof(g_programs[0])) {
    static uint32_t full_logged = 0;
    if (full_logged++ < 8) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] VS program cache full (%u); dropping %08X", g_program_count, handle);
    }
    return nullptr;
  }
  nv2a_vs::Program program{};
  if (!nv2a_vs::parse(handle, &program)) {
    static uint32_t fail_logged = 0;
    if (fail_logged++ < 8) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] VS program %08X parse failed", handle);
    }
    return nullptr;
  }
  g_programs[g_program_count].handle = handle;
  g_programs[g_program_count].source_hash = source_hash;
  g_programs[g_program_count].program = program;
  ++g_program_count;
  teb::HostScope host_scope;
  char decls[256] = {};
  size_t at = 0;
  for (uint32_t r = 0; r < 16 && program.decl_type[r] != 0; ++r) {
    const int n = std::snprintf(decls + at, sizeof(decls) - at, " v%u=off%u/s%u/t%02X",
                                r, program.decl_offset[r], program.decl_stream[r],
                                program.decl_type[r]);
    if (n < 0 || static_cast<size_t>(n) >= sizeof(decls) - at) {
      break;
    }
    at += static_cast<size_t>(n);
  }
  rt::log_line("[d3d] VS program %08X: %u instructions, decl%s", handle,
               program.instruction_count, decls);
  return &g_programs[g_program_count - 1].program;
}



float Clamp01(float value) {
  return value < 0.0f ? 0.0f : (value > 1.0f ? 1.0f : value);
}

// Converts one primitive to a triangle list. Unsupported primitives return
// false. Xbox QUADS are (TL,TR,BL,BR); strips alternate winding but the
// pipeline has culling off.


// Converts one primitive to a triangle list. Unsupported primitives return
// false. Xbox QUADS are (TL,TR,BL,BR); strips alternate winding but the
// pipeline has culling off.
bool AssembleTriangles(uint32_t prim, const std::vector<gfx::Vertex>& vertices,
                       std::vector<gfx::Vertex>* out) {
  const size_t count = vertices.size();
  switch (prim) {
    case 5:  // TRIANGLES
      for (size_t i = 0; i + 2 < count; i += 3) {
        out->push_back(vertices[i]);
        out->push_back(vertices[i + 1]);
        out->push_back(vertices[i + 2]);
      }
      return true;
    case 6:  // TRIANGLE_STRIP
      for (size_t i = 0; i + 2 < count; ++i) {
        out->push_back(vertices[i]);
        out->push_back(vertices[i + 1]);
        out->push_back(vertices[i + 2]);
      }
      return true;
    case 8:  // QUADS
      // EV-0063: quads arrive in ring order (TL,TR,BR,BL); the second triangle
      // must be (TL,BR,BL). The previous (BR,TR,BL) left the bottom-left
      // triangle uncovered and painted a bow-tie across the menu video quad.
      for (size_t i = 0; i + 3 < count; i += 4) {
        out->push_back(vertices[i]);
        out->push_back(vertices[i + 1]);
        out->push_back(vertices[i + 2]);
        out->push_back(vertices[i]);
        out->push_back(vertices[i + 2]);
        out->push_back(vertices[i + 3]);
      }
      return true;
    case 9:  // QUAD_STRIP
      // Pairs are (top,bottom); quad i is (i, i+1, i+3, i+2).
      for (size_t i = 0; i + 3 < count; i += 2) {
        out->push_back(vertices[i]);
        out->push_back(vertices[i + 1]);
        out->push_back(vertices[i + 3]);
        out->push_back(vertices[i]);
        out->push_back(vertices[i + 3]);
        out->push_back(vertices[i + 2]);
      }
      return true;
    default:
      return false;
  }
}



// Returns the compiled GPU program for a shader-object base VA, or nullptr
// when the shader must stay on the software path. Cached per object.
GpuShader* GpuShaderFor(uint32_t base) {
  // EV-0238: the driver frees resources back to the same heap (EV-0226), so a
  // shader-object address can carry a different program later. Validate the
  // cached entry against the current object bytes; identical bytes cost only
  // the hash walk.
  const uint64_t source_hash = nv2a_vs::hash_source(base);
  auto it = g_gpu_shaders.find(base);
  if (it != g_gpu_shaders.end()) {
    if (it->second.source_hash == source_hash) {
      return it->second.failed ? nullptr : &it->second;
    }
    static uint32_t retranslated = 0;
    if (retranslated < 8) {
      ++retranslated;
      teb::HostScope host_scope;
      rt::log_line("[d3d] gpu vs %08X object bytes changed, retranslate", base);
    }
    g_gpu_shaders.erase(it);
  }
  GpuShader entry;
  entry.source_hash = source_hash;
  entry.slot_of[0] = entry.slot_of[1] = entry.slot_of[2] = entry.slot_of[3] = 0xFF;
  for (uint32_t i = 4; i < 16; ++i) {
    entry.slot_of[i] = 0xFF;
  }
  if (gfxbe::using_d3d9() && xvs::translate(base, entry.tr)) {
    // EV-0188: bounded audit of the declared attribute formats the title
    // actually feeds to vertex programs. Decode coverage must follow this list
    // (NV2A format = components<<4 | class; class 6 is the packed CMP type).
    static uint32_t seen_types[16]{};
    static uint32_t seen_type_count = 0;
    for (uint32_t i = 0; i < 16; ++i) {
      if ((entry.tr.used_inputs & (1u << i)) == 0 || entry.tr.inputs[i].type == 0x02) {
        continue;
      }
      const uint32_t type = entry.tr.inputs[i].type;
      bool known = false;
      for (uint32_t k = 0; k < seen_type_count; ++k) {
        if (seen_types[k] == type) {
          known = true;
          break;
        }
      }
      if (!known && seen_type_count < 16) {
        seen_types[seen_type_count++] = type;
        teb::HostScope host_scope;
        rt::log_line("[d3d] vtx format type=%02X (program %08X) comps=%u class=%u",
                     type, base, type >> 4, type & 0xF);
      }
    }
    std::vector<gfxd3d9::VsElement> elements;
    for (uint32_t i = 0; i < 16; ++i) {
      if ((entry.tr.used_inputs & (1u << i)) == 0 ||
          entry.tr.inputs[i].type == 0x02) {
        continue;
      }
      entry.slot_of[i] = static_cast<uint8_t>(entry.slot_count++);
      gfxd3d9::VsElement e{};
      e.usage = entry.tr.inputs[i].usage;
      e.usage_index = entry.tr.inputs[i].usage_index;
      e.offset = entry.slot_of[i] * 16u;
      elements.push_back(e);
    }
    if (!elements.empty()) {
      entry.token = gfxbe::create_vertex_program(
          entry.tr.assembly.c_str(), elements.data(),
          static_cast<uint32_t>(elements.size()));
    }
  }
  if (entry.token == 0) {
    entry.failed = true;
  }
  auto result = g_gpu_shaders.emplace(base, std::move(entry));
  GpuShader& stored = result.first->second;
  if (stored.failed) {
    return nullptr;
  }
  static uint32_t logged_programs = 0;
  if (logged_programs < 8) {
    ++logged_programs;
    rt::log_line("[d3d] gpu vs %08X slots=%u tokens=%u inputs=%04X", base,
                 stored.slot_count, stored.tr.token_count,
                 stored.tr.used_inputs);
  }
  return &stored;
}

// Stream source and vertex program shared by both draw entry points. The VS
// constant file comes straight from the guest writes (EV-0053); synthesizing
// c0/c1 clobbered constants the application had already set.


// Decodes one guest vertex attribute into a float4, mirroring
// nv2a_vs::FetchVertexInputs: default (0,0,0,1), then the declared components.
void DecodeGpuAttr(const DrawInputs& in, const xvs::InputSlot& slot, uint32_t vidx,
                   float out[4]) {
  out[0] = out[1] = out[2] = 0.0f;
  out[3] = 1.0f;
  const uint32_t s = slot.stream;
  if (s >= 16 || in.data[s] == 0 || in.stride[s] == 0) {
    return;
  }
  const uint8_t* vertex =
      guest::ptr<const uint8_t>(in.data[s] + vidx * in.stride[s]);
  const uint8_t* source = vertex + slot.offset;
  const uint32_t type = slot.type;
  if (type == 0x40) {  // D3DCOLOR: one dword, bytes B,G,R,A.
    uint32_t color = 0;
    std::memcpy(&color, source, sizeof(color));
    out[0] = static_cast<float>((color >> 16) & 0xFFu) / 255.0f;
    out[1] = static_cast<float>((color >> 8) & 0xFFu) / 255.0f;
    out[2] = static_cast<float>(color & 0xFFu) / 255.0f;
    out[3] = static_cast<float>((color >> 24) & 0xFFu) / 255.0f;
    return;
  }
  const uint32_t components = type >> 4;
  const uint32_t element = kGpuElemSize[type & 0xF];
  const uint32_t element_class = type & 0xF;
  if (components == 0 || element == 0 || components > 4) {
    return;
  }
  for (uint32_t c = 0; c < components; ++c) {
    const uint8_t* element_ptr = source + c * element;
    if (element == 4) {
      float value = 0.0f;
      std::memcpy(&value, element_ptr, sizeof(value));
      out[c] = value;
    } else if (element == 2) {
      int16_t value = 0;
      std::memcpy(&value, element_ptr, sizeof(value));
      const float normalized = static_cast<float>(value) / 32767.0f;
      out[c] = element_class == 1
                   ? (normalized < -1.0f ? -1.0f : normalized)
                   : static_cast<float>(value);
    } else if (element_class == 4) {
      out[c] = static_cast<float>(*element_ptr) / 255.0f;
    } else {
      out[c] = static_cast<float>(*element_ptr);
    }
  }
}

// BF2MC_PROF=1: coarse per-stage GPU-path timers (pack / submit / draw_gpu).

void ProfFlush() {
  if (g_prof_draws == 0) return;
  std::fprintf(stderr,
      "[prof] draws=%u pack=%.1fus submit=%.1fus drawgpu=%.1fus per-draw\n",
      g_prof_draws,
      g_prof_pack_ns / 1000.0 / g_prof_draws,
      g_prof_submit_ns / 1000.0 / g_prof_draws,
      g_prof_drawgpu_ns / 1000.0 / g_prof_draws);
  std::fprintf(stderr,
      "[prof2] tex=%.1fus psc=%.1fus bank=%.1fus psbind=%.1fus pconst=%.1fus per-draw\n",
      g_prof_tex_ns / 1000.0 / g_prof_draws,
      g_prof_psc_ns / 1000.0 / g_prof_draws,
      g_prof_bank_ns / 1000.0 / g_prof_draws,
      g_prof_psbind_ns / 1000.0 / g_prof_draws,
      g_prof_pconst_ns / 1000.0 / g_prof_draws);
  const double misc =
      (static_cast<double>(g_prof_render_ns) - g_prof_begin_ns - g_prof_index_ns -
       g_prof_prep_ns - g_prof_pack_ns - g_prof_submit_ns) /
      1000.0 / g_prof_draws;
  std::fprintf(stderr, "[prof3] render=%.1fus begin=%.1fus idx=%.1fus prep=%.1fus misc=%.1fus sync=%.1fus shad=%.1fus per-draw\n",
      g_prof_render_ns / 1000.0 / g_prof_draws,
      g_prof_begin_ns / 1000.0 / g_prof_draws,
      g_prof_index_ns / 1000.0 / g_prof_draws,
      g_prof_prep_ns / 1000.0 / g_prof_draws,
      misc < 0 ? 0.0 : misc,
      g_prof_sync_ns / 1000.0 / g_prof_draws,
      g_prof_shader_ns / 1000.0 / g_prof_draws);
  std::fprintf(stderr, "[prof4] rest=%.1fus per-draw\n",
      g_prof_rest_ns / 1000.0 / g_prof_draws);
  g_prof_pack_ns = g_prof_submit_ns = g_prof_drawgpu_ns = 0;
  g_prof_tex_ns = g_prof_psc_ns = g_prof_bank_ns = 0;
  g_prof_psbind_ns = g_prof_pconst_ns = 0;
  g_prof_render_ns = g_prof_begin_ns = g_prof_index_ns = 0;
  g_prof_prep_ns = g_prof_misc_ns = 0;
  g_prof_sync_ns = g_prof_shader_ns = g_prof_rest_ns = 0;
  g_prof_draws = 0;
}


// Packs `count` guest vertices into the shader's float4 slot layout. `ids`,
// when non-null, supplies the guest vertex index per output slot (indexed
// draws after unique-vertex remapping); otherwise slots are `base + i`.
void PackGpuVertices(const DrawInputs& in, const GpuShader& gpu,
                     const uint32_t* ids, uint32_t base, uint32_t count,
                     float* out) {
  ParallelFor(count, [&](uint32_t b, uint32_t e) {
    float attr[4];
    for (uint32_t j = b; j < e; ++j) {
      const uint32_t vidx = ids != nullptr ? ids[j] : base + j;
      float* dst = out + j * gpu.slot_count * 4u;
      for (uint32_t r = 0; r < 16; ++r) {
        const uint8_t slot = gpu.slot_of[r];
        if (slot == 0xFF) {
          continue;
        }
        DecodeGpuAttr(in, gpu.tr.inputs[r], vidx, attr);
        std::memcpy(dst + slot * 4u, attr, sizeof(attr));
      }
    }
  });
}

// EV-0176: the guest D3D render-state block is D3D_g_RenderState at 0x375610
// (D3D_g_DeferredTextureState 0x375410 + 4 stages * 32 dwords); index 143 is
// D3DRS_ZENABLE at 0x37584C and value 2 is D3DZB_USEW - the console's w-buffer
// mode where depth comes from interpolated 1/oPos.w, not oPos.z
// (D3DDevice_SetRenderStateNotInline @0x367A00 stores the value,
// D3DDevice_SetRenderState_ZEnable @0x368CC0 keeps it in DAT_0037584C and
// re-runs D3D_UpdateProjectionViewportTransform for value 2). The CPU vertex
// path resolves it per draw: EmitVertex turns oPos.w into a normalized depth
// and SubmitDraw flattens depth_scale to 1 so the backend passes it through.


bool BeginDraw(DrawInputs* in) {
  if (!gfxbe::ready()) {
    return false;
  }
  { ProfGuard g(&g_prof_sync_ns); SyncPushBuffer(); }
  const uint32_t zenable = GuestDword(0x0037584Cu);
  g_draw_w_buffering = zenable == 2u;
  static uint32_t zenable_logged = 0;
  if (zenable_logged < 8) {
    ++zenable_logged;
    teb::HostScope host_scope;
    rt::log_line("[d3d] zenable=%u wbuf=%u", zenable, g_draw_w_buffering ? 1u : 0u);
  }
  // EV-0272: one locked copy of the whole device state for this draw; every
  // read below (streams, vs, ps, textures, indices) goes through it.
  SnapshotDevice();
  uint32_t base = 0;
  const nv2a_vs::Program* program = nullptr;
  { ProfGuard g(&g_prof_shader_ns);
  base = ShaderDataBase(g_draw_snapshot.vs);
  if (base == 0) {
    if (g_fixed_function_skipped++ < 4) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] draw skipped: fixed-function VS %08X prim stream0=%08X/%u",
                   g_draw_snapshot.vs, g_draw_snapshot.stream_buffer[0], g_draw_snapshot.stream_stride[0]);
    }
    return false;
  }
  program = ProgramFor(base);
  if (program == nullptr) {
    return false;
  }
  // EV-0175: resolve every stream the program's declarations reference. A
  // draw with no stream-0 data is only fatal when the shader actually reads
  // stream 0; other streams feed their own attributes.
  bool uses[16] = {};
  for (uint32_t r = 0; r < 16; ++r) {
    // Type 0x02 marks a non-stream (constant-fed) input slot, not a stream
    // attribute - OLD skips it when collecting used streams.
    if (program->decl_type[r] != 0 && program->decl_type[r] != 0x02) {
      uses[program->decl_stream[r]] = true;
    }
  }
  uint32_t needed = 0;
  for (uint32_t s = 0; s < 16; ++s) {
    if (!uses[s]) {
      continue;
    }
    ++needed;
    const uint32_t buffer = g_draw_snapshot.stream_buffer[s];
    const uint32_t stride = g_draw_snapshot.stream_stride[s];
    // EV-0272: the driver programs the vertex array base from the physical
    // address stored at buffer+4 (state_flush_sp.c: 0x0036D91B..0x0036D921 for
    // the DrawVertices form, 0x0036D988..0x0036D993 with stride*start). It
    // never uses the +0xC CPU pointer, which only the lock path maintains: a
    // resource object the engine recycles as a stream keeps a stale dword
    // there, and reading it threw ACCESS_VIOLATION at 0x045453E4.
    const uint32_t physical = buffer != 0 ? (GuestObjectDword(buffer, 4) & 0x1FFFFFFFu) : 0u;
    const uint32_t data = physical != 0 ? (0x20000000u | physical) : 0u;
    if (data == 0 || stride == 0) {
      if (g_render_logged < 8) {
        teb::HostScope host_scope;
        rt::log_line("[d3d] draw skipped: stream%u unbound buffer=%08X data=%08X stride=%u", s,
                     buffer, data, stride);
      }
      return false;
    }
    // TEMP-DIAG (EV-0272): logs how each declared stream resolved. Never skips
    // the draw - an unreadable base is left to the crash handler, so a fault
    // still says where it happened. RCF_D3D_STREAMDBG=1 only.
    if (StreamDbgOn() && (s != 0 || !GuestReadableCached(data, stride ? stride : 1))) {
      teb::HostScope host_scope;
      char obj[160];
      size_t ou = 0;
      for (uint32_t d = 0; d < 8 && ou < sizeof(obj) - 12; ++d) {
        ou += std::snprintf(obj + ou, sizeof(obj) - ou, " %08X", GuestObjectDword(buffer, d * 4));
      }
      // The driver's own per-stream entry ({stride, +4 offset, buffer} at
      // 0x377d50+stream*12) is logged too: state_flush_sp.c adds its middle
      // dword ([0x377d54]) to the array base, and the HLE does not model it.
      const uint32_t slot = 0x00377D50u + s * 12u;
      rt::log_line("[streamdbg] tid=%u draw vs=%08X stream=%u buffer=%08X phys=%08X data=%08X "
                   "stride=%u readable=%u drv=[%08X %08X %08X] obj:[%s ] from %08X",
                   HostTid(), g_draw_snapshot.vs, s, buffer, physical, data, stride,
                   GuestReadableCached(data, stride ? stride : 1) ? 1u : 0u,
                   GuestObjectDword(slot, 0), GuestObjectDword(slot, 4),
                   GuestObjectDword(slot, 8), obj, Caller());
    }
    // EV-0272: a base the shader cannot read drops the draw instead of faulting
    // mid-shade in RunVertex / DecodeGpuAttr. Checked per stream the program
    // declares, not just stream 0.
    if (!GuestReadableCached(data, stride)) {
      if (g_render_logged < 8) {
        teb::HostScope host_scope;
        rt::log_line("[d3d] draw skipped: stream%u base unreadable buffer=%08X phys=%08X "
                     "data=%08X stride=%u", s, buffer, physical, data, stride);
      }
      return false;
    }
    in->data[s] = data;
    in->stride[s] = stride;
  }
  if (needed == 0) {
    // Shader declares no stream attributes (constant-fed program); still emit
    // vertices so position/colour outputs are produced.
  }
  in->legacy_data = in->data[0];
  in->legacy_stride = in->stride[0];
  if (in->legacy_data == 0 || in->legacy_stride == 0) {
    if (g_render_logged < 8) {
      teb::HostScope host_scope;
      rt::log_line("[d3d] draw skipped: no stream data buffer=%08X data=%08X stride=%u",
                   g_draw_snapshot.stream_buffer[0], in->data[0], in->stride[0]);
    }
    return false;
  }
  in->program = program;
  in->gpu = GpuShaderFor(base);
  }
  { ProfGuard g(&g_prof_rest_ns);
  // Stream-0 aliases for the diagnostic blocks below.
  const uint32_t data = in->legacy_data;
  const uint32_t stride = in->legacy_stride;
  {
    static const char* const dump_vs_env = std::getenv("BF2MC_DUMP_VS");
    static uint32_t dumped = 0;
    if (dump_vs_env != nullptr && dumped < 4 && program->instruction_count == 8) {
      ++dumped;
      teb::HostScope host_scope;
      const uint32_t* code = guest::ptr<uint32_t>(base + 0x118);
      char text[512];
      size_t used = 0;
      for (uint32_t i = 0; i < program->instruction_count * 4 && used < sizeof(text) - 12;
           ++i) {
        used += std::snprintf(text + used, sizeof(text) - used, " %08X", code[i]);
      }
      rt::log_line("[vsmovie] vs=%08X decl[0]=off%u/%02X decl[1]=off%u/%02X stride=%u data=%08X",
                   base, program->decl_offset[0], program->decl_type[0],
                   program->decl_offset[1], program->decl_type[1], stride, data);
      rt::log_line("[vsmovie] code:%s", text);
      nv2a_vs::dump(*program, [](const char* line) { rt::log_line("%s", line); });
      char ctext[512];
      size_t cused = 0;
      for (uint32_t i = 0; i < 8 && cused < sizeof(ctext) - 64; ++i) {
        cused += std::snprintf(ctext + cused, sizeof(ctext) - cused, " c%u=[%g %g %g %g]", i,
                               g_vs_const[i][0], g_vs_const[i][1], g_vs_const[i][2],
                               g_vs_const[i][3]);
      }
      rt::log_line("[vsmovie] const:%s", ctext);
      rt::log_line("[vsmovie] c58=[%g %g %g %g] c59=[%g %g %g %g] written=%d/%d", 
                   g_vs_const[58][0], g_vs_const[58][1], g_vs_const[58][2], g_vs_const[58][3],
                   g_vs_const[59][0], g_vs_const[59][1], g_vs_const[59][2], g_vs_const[59][3],
                   g_vs_const_written[58] ? 1 : 0, g_vs_const_written[59] ? 1 : 0);
      const bool movie_samples_ok = StreamsReadable(*in, 0, 4);
      for (uint32_t v = 0; movie_samples_ok && v < 4; ++v) {
        const uint32_t* raw = guest::ptr<const uint32_t>(data + v * stride);
        nv2a_vs::Result result{};
        RunVertex(*in, v, &result);
        rt::log_line("[vsmovie] vert%u: %08X %08X %08X %08X %08X %08X (%g %g %g %g) "
                     "-> pos=(%g %g %g %g) uv0=(%g %g)",
                     v, raw[0], raw[1], raw[2], raw[3], raw[4], raw[5],
                     *reinterpret_cast<const float*>(&raw[0]),
                     *reinterpret_cast<const float*>(&raw[1]),
                     *reinterpret_cast<const float*>(&raw[2]),
                     *reinterpret_cast<const float*>(&raw[3]), result.position[0],
                     result.position[1], result.position[2], result.position[3],
                     result.texcoord[0][0], result.texcoord[0][1]);
      }
    }
  }
  {
    // TEMP-DIAG: BF2MC_DUMP_CLIP dumps the raw oPos of the first few vertices
    // for each new vertex program, to determine whether world geometry emits
    // clip-space (needs perspective divide) or window-space (EV-0068 contract).
    static const char* const dump_clip_env = std::getenv("BF2MC_DUMP_CLIP");
    static uint32_t clip_dumped = 0;
    static uint32_t clip_seen[256]{};
    const bool big_draw = g_cur_draw_verts > 5000;
    if ((dump_clip_env != nullptr || big_draw) && clip_dumped < 256) {
      bool seen = false;
      for (uint32_t i = 0; i < clip_dumped; ++i) {
        seen |= clip_seen[i] == base;
      }
      if (!seen) {
        clip_seen[clip_dumped++] = base;
        teb::HostScope host_scope;
        rt::log_line("[clipdbg] vs=%08X icount=%u stride=%u data=%08X",
                     base, program->instruction_count, stride, data);
        for (uint32_t s = 0; s < 4; ++s) {
          rt::log_line("[clipdbg]   stream%u data=%08X stride=%u buf=%08X", s,
                       in->data[s], in->stride[s], g_draw_snapshot.stream_buffer[s]);
        }
        for (uint32_t r = 0; r < 8; ++r) {
          rt::log_line("[clipdbg]   decl%u off=%u type=%02X stream=%u", r,
                       program->decl_offset[r], program->decl_type[r],
                       program->decl_stream[r]);
        }
        rt::log_line("[clipdbg]   c58=[%g %g %g %g] c59=[%g %g %g %g]",
                     g_vs_const[58][0], g_vs_const[58][1], g_vs_const[58][2],
                     g_vs_const[58][3], g_vs_const[59][0], g_vs_const[59][1],
                     g_vs_const[59][2], g_vs_const[59][3]);
        for (uint32_t ci = 0; ci < kMaxVsConstants; ++ci) {
          if (!g_vs_const_written[ci]) {
            continue;
          }
          rt::log_line("[clipdbg]   c%u=[%g %g %g %g]", ci, g_vs_const[ci][0],
                       g_vs_const[ci][1], g_vs_const[ci][2], g_vs_const[ci][3]);
        }
        nv2a_vs::dump(*program, [](const char* line) { rt::log_line("%s", line); });
        {
          rt::log_line("[clipdbg]   hdr=%08X", guest::ref<uint32_t>(base + 0x114));
          const uint32_t* code = guest::ptr<const uint32_t>(base + 0x118);
          char ctext[1400];
          size_t cused = 0;
          for (uint32_t i = 0; i < 64 && cused < sizeof(ctext) - 12; ++i) {
            cused += std::snprintf(ctext + cused, sizeof(ctext) - cused, " %08X",
                                   code[i]);
          }
          rt::log_line("[clipdbg]   code:%s", ctext);
        }
        // EV-0272: a diagnostic must not outrun the draw's own validation. If a
        // declared stream does not cover the sampled vertices the samples are
        // skipped here, and the real draw drops through StreamsReadable in
        // RenderDraw/RenderDrawIndexed.
        const uint32_t bound = g_cur_draw_verts * 3u + 64u;
        const bool sampled_ok = StreamsReadable(*in, 0, bound);
        if (!sampled_ok) {
          rt::log_line("[clipdbg]   sampled shading skipped: stream range unreadable");
        }
        for (uint32_t v = 0; sampled_ok && v < 2; ++v) {
          const uint8_t* raw = guest::ptr<const uint8_t>(data + v * stride);
          char hex[160];
          size_t hu = 0;
          for (uint32_t b = 0; b < stride && hu < sizeof(hex) - 4; ++b) {
            hu += std::snprintf(hex + hu, sizeof(hex) - hu, "%02X", raw[b]);
          }
          rt::log_line("[clipdbg]   raw%u stride=%u: %s", v, stride, hex);
        }
        // Sample a spread of vertices so terrain/world buffers reveal their
        // real position range, not just the (often degenerate) first quad.
        // Bound the far samples by the draw size so small buffers are not
        // over-read (indexed count is primitives ~= verts/3).
        const uint32_t kSpread[] = {0, 1, 2, 3, bound / 4, bound / 2,
                                    bound * 3 / 4, bound - 1};
        for (uint32_t v : kSpread) {
          if (!sampled_ok) {
            break;
          }
          nv2a_vs::Result result{};
          RunVertex(*in, v, &result);
          // Only trace the instruction stream when this vertex produces an
          // off-screen (exploding) position -- world/skin shaders, not UI.
          const float mag = std::fabs(result.position[0]) + std::fabs(result.position[1]);
          if (v == 0 && mag > 4000.0f) {
            nv2a_vs::set_trace([](const char* line) { rt::log_line("%s", line); }, true);
            RunVertex(*in, v, &result);
            nv2a_vs::set_trace(nullptr, false);
          }
          rt::log_line("[clipdbg]   vert%u pos=(%g %g %g %g) uv0=(%g %g)", v,
                       result.position[0], result.position[1], result.position[2],
                       result.position[3], result.texcoord[0][0],
                       result.texcoord[0][1]);
        }
      }
    }
  }
  // TEMP-DIAG (EV-0172): disassemble one named vertex program (the fullscreen
  // overlay shader) to see whether it writes oFog and from which constant.
  {
    static const char* const vs_handle_env = std::getenv("BF2MC_DUMP_VS_HANDLE");
    static uint32_t vs_handle = 0;
    static bool vs_handle_init = false;
    // BF2MC_DUMP_VS_AFTER_MS skips the first N seconds, so the same program can
    // be read in the boot state and again inside the mission: the constants it
    // multiplies the texture coordinates with are per-pass state.
    static const char* const vs_after_env = std::getenv("BF2MC_DUMP_VS_AFTER_MS");
    static const uint64_t vs_after_ms =
        vs_after_env != nullptr ? std::strtoull(vs_after_env, nullptr, 10) : 0;
    static uint64_t vs_clock_start = 0;
    static uint32_t vs_dumps = 0;
    if (!vs_handle_init) {
      vs_handle_init = true;
      vs_clock_start = GetTickCount64();
      if (vs_handle_env != nullptr) {
        vs_handle = static_cast<uint32_t>(std::strtoul(vs_handle_env, nullptr, 16));
      }
    }
    if (vs_handle != 0 && vs_dumps < 3 && g_draw_snapshot.vs == vs_handle &&
        GetTickCount64() - vs_clock_start >= vs_after_ms) {
      ++vs_dumps;
      teb::HostScope host_scope;
      rt::log_line("[vsdump] handle=%08X data=%08X stride=%u icount=%u t=%llu", g_draw_snapshot.vs, data,
                   stride, program->instruction_count,
                   static_cast<unsigned long long>(GetTickCount64() - vs_clock_start));
      nv2a_vs::dump(*program, [](const char* line) { rt::log_line("%s", line); });
      for (uint32_t ci = 0; ci < kMaxVsConstants; ++ci) {
        if (g_vs_const_written[ci]) {
          rt::log_line("[vsdump]   c%u=[%g %g %g %g]", ci, g_vs_const[ci][0],
                       g_vs_const[ci][1], g_vs_const[ci][2], g_vs_const[ci][3]);
        }
      }
      for (uint32_t v = 0; v < 3; ++v) {
        nv2a_vs::Result result{};
        RunVertex(*in, v, &result);
        rt::log_line(
            "[vsdump]   v%u pos=(%g %g %g %g) fog=%g diff=(%g %g %g %g) "
            "t0=(%g %g %g %g) t1=(%g %g %g %g) t2=(%g %g %g %g) t3=(%g %g %g %g)",
            v, result.position[0], result.position[1], result.position[2],
            result.position[3], result.fog, result.diffuse[0], result.diffuse[1],
            result.diffuse[2], result.diffuse[3], result.texcoord[0][0], result.texcoord[0][1],
            result.texcoord[0][2], result.texcoord[0][3], result.texcoord[1][0],
            result.texcoord[1][1], result.texcoord[1][2], result.texcoord[1][3],
            result.texcoord[2][0], result.texcoord[2][1], result.texcoord[2][2],
            result.texcoord[2][3], result.texcoord[3][0], result.texcoord[3][1],
            result.texcoord[3][2], result.texcoord[3][3]);
      }
    }
  }
  // g_render_logged only advances on the software path (LogRender), so on the
  // GPU path it stayed 0 and this line fired on EVERY draw (~15us of
  // snprintf+log I/O per draw - the dominant BeginDraw cost). Fire once.
  static bool first_draw_logged = false;
  if (!first_draw_logged) {
    first_draw_logged = true;
    teb::HostScope host_scope;
    rt::log_line("[d3d] first draw: vs=%08X data=%08X stride=%u decl0=(off%u type%02X) "
                 "decl1=(off%u type%02X) const c0=[%g %g %g %g] c1=[%g %g %g %g]",
                 g_draw_snapshot.vs, data, stride, program->decl_offset[0], program->decl_type[0],
                 program->decl_offset[1], program->decl_type[1], g_vs_const[0][0],
                 g_vs_const[0][1], g_vs_const[0][2], g_vs_const[0][3], g_vs_const[1][0],
                 g_vs_const[1][1], g_vs_const[1][2], g_vs_const[1][3]);
  }
  }
  return true;
}

// EV-0272: a draw touches vertices [first, first+count) of every attribute its
// program declares, so each stream must be readable from `base + first*stride`
// through `base + (first+count)*stride`. A base that overflows the 32-bit guest
// space counts as unreadable too: it can only mean the draw ran off the arena.
bool StreamsReadable(const DrawInputs& in, uint32_t first, uint32_t count) {
  for (uint32_t s = 0; s < 16; ++s) {
    if (in.data[s] == 0 || in.stride[s] == 0) {
      continue;
    }
    const uint64_t from =
        static_cast<uint64_t>(in.data[s]) + static_cast<uint64_t>(first) * in.stride[s];
    const uint64_t bytes = static_cast<uint64_t>(count) * in.stride[s];
    if (from > 0xFFFFFFFFull || from + bytes > 0x100000000ull ||
        !GuestReadableCached(static_cast<uint32_t>(from), static_cast<size_t>(bytes))) {
      if (g_render_logged < 8) {
        teb::HostScope host_scope;
        rt::log_line("[d3d] draw skipped: stream%u range unreadable data=%08X stride=%u "
                     "first=%u count=%u", s, in.data[s], in.stride[s], first, count);
      }
      return false;
    }
  }
  return true;
}

// EV-0175: shared vertex evaluation for EmitVertex and the diagnostic paths -
// builds the per-stream vertex pointers exactly like the real submit path.


// EV-0175: shared vertex evaluation for EmitVertex and the diagnostic paths -
// builds the per-stream vertex pointers exactly like the real submit path.
bool RunVertex(const DrawInputs& in, uint32_t index, nv2a_vs::Result* result) {
  if (index >= nv2a_vs::kMaxVertices) {
    return false;
  }
  const uint8_t* streams[16] = {};
  for (uint32_t s = 0; s < 16; ++s) {
    if (in.data[s] != 0 && in.stride[s] != 0) {
      streams[s] = guest::ptr<const uint8_t>(in.data[s] + index * in.stride[s]);
    }
  }
  nv2a_vs::run_streams(*in.program, &g_vs_const[0][0], streams, result);
  return true;
}

// EV-0068: the Xbox D3D driver installs pre-transformed vertex programs. oPos
// carries window-space x/y (the draw bboxes are in pixels) and window depth in
// z; the fourth component is not a clip-space w (vs 200307A1 emits
// w=5592.41, z=-0.1 for the front-end UI quads). Dividing by it collapses the
// menu, so the position is consumed as window space with w = 1.


// EV-0068: the Xbox D3D driver installs pre-transformed vertex programs. oPos
// carries window-space x/y (the draw bboxes are in pixels) and window depth in
// z; the fourth component is not a clip-space w (vs 200307A1 emits
// w=5592.41, z=-0.1 for the front-end UI quads). Dividing by it collapses the
// menu, so the position is consumed as window space with w = 1.
void FillVertex(const nv2a_vs::Result& result, gfx::Vertex* vertex) {
  vertex->x = result.position[0];
  vertex->y = result.position[1];
  if (g_draw_w_buffering) {
    // EV-0176: w-buffer depth = saturate(1 - 1/oPos.w) (OLD xvs.cpp epilogue:
    // rcp(w), 1 - rcp, max 0; the z term is multiplied by zero). oPos.z is
    // meaningless garbage in this mode.
    const float w = result.position[3];
    vertex->z = (w != 0.0f) ? (1.0f - 1.0f / w < 0.0f ? 0.0f : 1.0f - 1.0f / w) : 1.0f;
  } else {
    vertex->z = result.position[2];
  }
  vertex->w = 1.0f;
  for (uint32_t t = 0; t < 4; ++t) {
    vertex->tex[t][0] = result.texcoord[t][0];
    vertex->tex[t][1] = result.texcoord[t][1];
    vertex->tex[t][2] = result.texcoord[t][2];
    vertex->tex[t][3] = result.texcoord[t][3];
  }
  vertex->r = Clamp01(result.diffuse[0]);
  vertex->g = Clamp01(result.diffuse[1]);
  vertex->b = Clamp01(result.diffuse[2]);
  vertex->a = Clamp01(result.diffuse[3]);
  vertex->sr = result.specular[0];
  vertex->sg = result.specular[1];
  vertex->sb = result.specular[2];
  vertex->sa = result.specular[3];
  vertex->fog = result.fog;
}



bool EmitVertex(const DrawInputs& in, uint32_t index, gfx::Vertex* vertex) {
  nv2a_vs::Result result{};
  if (!RunVertex(in, index, &result)) {
    return false;
  }
  FillVertex(result, vertex);
  return true;
}

// Vertex shading is a pure function of the vertex attributes and the per-draw
// constant bank, so large draws shard cleanly across host threads. Below the
// threshold the spawn cost outweighs the win and the loop stays serial.


unsigned ShadeThreadCount() {
  const unsigned hw = std::thread::hardware_concurrency();
  return hw == 0 ? 4u : (hw > 8u ? 8u : hw);
}

// Persistent worker pool: the old ParallelFor spawned std::threads per call,
// which cost ~100-300us per large draw (thread create+join) - invisible in
// the per-draw average but a large absolute chunk on 24k-vert terrain draws.
// Workers park on a condition variable between jobs.


// Shades vertices[begin,end). When `order` is non-null it supplies the guest
// vertex index for each output slot (indexed draws); otherwise the slot index
// itself is the vertex index offset by `base`. `cache`, when non-null, must
// already hold the shader Result for every referenced vertex index.
void ShadeRange(const DrawInputs& in, const uint16_t* order, uint32_t base,
                uint32_t begin, uint32_t end, gfx::Vertex* vertices,
                const nv2a_vs::Result* cache) {
  for (uint32_t i = begin; i < end; ++i) {
    const uint32_t vidx = order != nullptr ? order[i] : base + i;
    if (cache != nullptr) {
      FillVertex(cache[vidx], &vertices[i]);
      continue;
    }
    nv2a_vs::Result result{};
    if (RunVertex(in, vidx, &result)) {
      FillVertex(result, &vertices[i]);
    }
  }
}



void ShadeVertices(const DrawInputs& in, const uint16_t* order, uint32_t base,
                   uint32_t count, gfx::Vertex* vertices,
                   const nv2a_vs::Result* cache ) {
  ParallelFor(count, [&](uint32_t b, uint32_t e) {
    ShadeRange(in, order, base, b, e, vertices, cache);
  });
}

// Cache of per-vertex shader results for indexed draws, indexed by guest vertex
// id. Sized once to kMaxVertices; each draw recomputes exactly the ids its
// index buffer references, so stale entries are never read.

}  // namespace d3d8
