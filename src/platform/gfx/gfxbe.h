// Router for the gfx:: seam. The Vulkan backend was removed; every call goes
// straight to the Direct3D 9 backend (gfx_d3d9.cpp). The gfxbe:: names are
// kept so d3d8.cpp and main.cpp do not change.
#pragma once

#include <cstdint>

#include "platform/gfx/gfx.h"
#include "platform/gfx/gfx_d3d9.h"

namespace gfxbe {

constexpr uint32_t kClearTarget = gfxd3d9::kClearTarget;
constexpr uint32_t kClearDepth = gfxd3d9::kClearDepth;
constexpr uint32_t kClearStencil = gfxd3d9::kClearStencil;

inline bool using_d3d9() { return true; }

inline bool init(uint32_t w, uint32_t h, bool vsync) {
  return gfxd3d9::init(w, h, vsync);
}
inline bool prepare_window() { return gfxd3d9::prepare_window(); }
inline void pump_messages() { gfxd3d9::pump_messages(); }
inline bool ready() { return gfxd3d9::ready(); }
inline void clear_surface(uint32_t k, uint32_t bits, uint32_t argb, float z, uint32_t stencil) {
  gfxd3d9::clear_surface(k, bits, argb, z, stencil);
}
inline void clear_region(uint32_t k, uint32_t argb, float z, uint32_t stencil, uint32_t flags,
                         const int32_t* rects, uint32_t count) {
  gfxd3d9::clear_region(k, argb, z, stencil, flags, rects, count);
}
inline bool texture(uint32_t k, uint32_t w, uint32_t h, const uint8_t* rgba, size_t size,
                    bool replace = false) {
  return gfxd3d9::texture(k, w, h, rgba, size, replace);
}
inline bool has_texture(uint32_t k) { return gfxd3d9::has_texture(k); }
inline void draw(const uint32_t keys[4], const gfx::Vertex* v, uint32_t n,
                 const gfx::PipelineState& s, const gfx::CombinerState& c,
                 uint32_t target_key = 0, uint32_t tw = 0, uint32_t th = 0) {
  gfxd3d9::draw(keys, v, n, s, c, target_key, tw, th);
}
inline void set_scissor(uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
  gfxd3d9::set_scissor(x, y, w, h);
}
inline bool ensure_target(uint32_t k, uint32_t w, uint32_t h) {
  return gfxd3d9::ensure_target(k, w, h);
}
inline bool alias_texture(uint32_t t, uint32_t k) {
  return gfxd3d9::alias_texture(t, k);
}
inline bool target_size(uint32_t k, uint32_t* w, uint32_t* h) {
  return gfxd3d9::target_size(k, w, h);
}
inline bool set_front_buffer(uint32_t k) { return gfxd3d9::set_front_buffer(k); }
inline uint32_t front_buffer_key() { return gfxd3d9::front_buffer_key(); }
inline bool ensure_scene_copy() { return gfxd3d9::ensure_scene_copy(); }
inline uint32_t scene_copy_key() { return gfxd3d9::scene_copy_key(); }
inline uint64_t scene_snaps() { return gfxd3d9::scene_snaps(); }
inline void bind_pixel_shader(uint32_t handle, uint32_t texture_modes,
                              uint32_t texture_control, uint32_t texture_dims,
                              const uint8_t* program) {
  gfxd3d9::bind_pixel_shader(handle, texture_modes, texture_control, texture_dims, program);
}
inline void set_pixel_constants(const float bank[23][4]) {
  gfxd3d9::set_pixel_constants(bank);
}
inline void set_sampler_states(const uint32_t states[4][8]) {
  gfxd3d9::set_sampler_states(states);
}
inline uint32_t create_vertex_program(const char* assembly,
                                      const gfxd3d9::VsElement* elements,
                                      uint32_t element_count) {
  return gfxd3d9::create_vertex_program(assembly, elements, element_count);
}
inline void set_vertex_constants(const float* bank, uint32_t vectors) {
  gfxd3d9::set_vertex_constants(bank, vectors);
}
inline void draw_gpu(uint32_t program, const void* vertices, uint32_t stride,
                     uint32_t vertex_count, const uint16_t* indices,
                     uint32_t index_count, uint32_t prim,
                     const uint32_t keys[4], const gfx::PipelineState& s,
                     const gfx::CombinerState& c, uint32_t target_key = 0,
                     uint32_t tw = 0, uint32_t th = 0) {
  gfxd3d9::draw_gpu(program, vertices, stride, vertex_count, indices,
                    index_count, prim, keys, s, c, target_key, tw, th);
}
inline void present() { gfxd3d9::present(); }
inline void enable_renderdoc(bool e) { gfxd3d9::enable_renderdoc(e); }
inline void capture_frame(uint32_t f) { gfxd3d9::capture_frame(f); }
inline void request_dump() { gfxd3d9::request_dump(); }
inline bool dump_requested() { return gfxd3d9::dump_requested(); }
inline void begin_scene() { gfxd3d9::begin_scene(); }
inline void end_scene() { gfxd3d9::end_scene(); }
inline const char* adapter_name() { return gfxd3d9::adapter_name(); }
inline bool close_requested() { return gfxd3d9::close_requested(); }
inline void request_close() { gfxd3d9::request_close(); }
inline bool drained() { return gfxd3d9::drained(); }
inline void shutdown() { gfxd3d9::shutdown(); }
inline uint64_t frame_count() { return gfxd3d9::frame_count(); }
inline uint64_t clear_count() { return gfxd3d9::clear_count(); }
inline uint64_t draw_count() { return gfxd3d9::draw_count(); }
inline uint64_t draw_seq() { return gfxd3d9::draw_seq(); }

}  // namespace gfxbe
