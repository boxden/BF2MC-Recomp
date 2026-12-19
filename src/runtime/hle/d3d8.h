// D3D8 public-API HLE boundary (OQ-1 / EV-0045). The game calls the statically
// linked Xbox D3D section directly; M4 redirects the five bring-up entry points
// to host handlers by rewriting their in-memory prologues.
#pragma once

#include <cstdint>

namespace d3d8 {

// Installs the M4 hooks. Must be called after xbe::map() (the guest image is
// writable in memory) and before the XBE entry point runs.
bool install(bool vsync);

// EV-0225: stops the virtual-vblank thread (it dispatches guest callbacks) and
// joins it. Called on every exit path before the host services are torn down.
void stop_vblank();

struct Stats {
  uint32_t create_device_calls;
  uint32_t clear_calls;
  uint32_t swap_calls;
  uint32_t begin_calls;
  uint32_t end_calls;
  uint32_t vblank_callbacks;
  // M7 draw-path instrumentation (EV-0050).
  uint32_t set_state_calls;
  uint32_t set_texture_calls;
  uint32_t set_stream_calls;
  uint32_t set_indices_calls;
  uint32_t set_vertex_shader_calls;
  uint32_t set_pixel_shader_calls;
  uint32_t draw_calls;
  uint32_t indexed_draw_calls;
  uint32_t scissors_calls;
  uint32_t unique_textures;
  uint32_t unique_vertex_shaders;
  uint32_t unique_pixel_shaders;
  // M7 shader capture (EV-0053).
  uint32_t create_vertex_shader_calls;
  uint32_t create_pixel_shader_calls;
};
Stats& stats();

}  // namespace d3d8
