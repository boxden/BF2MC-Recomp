#pragma once

#include <cstdint>

namespace d3d8 {

bool install(bool vsync);

struct Stats {
	uint32_t create_device_calls;
	uint32_t clear_calls;
	uint32_t swap_calls;
	uint32_t begin_calls;
	uint32_t end_calls;
	uint32_t vblank_callbacks;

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

	uint32_t create_vertex_shader_calls;
	uint32_t create_pixel_shader_calls;
};
Stats& stats();

}
