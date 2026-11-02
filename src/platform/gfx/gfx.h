#pragma once

#include <cstddef>
#include <cstdint>

namespace gfx {

struct Vertex {
	float x;
	float y;
	float z;
	float w;
	float tex[4][4];
	float r;
	float g;
	float b;
	float a;
	float sr;
	float sg;
	float sb;
	float sa;
	float fog;
};

struct CombinerState {
	uint32_t control = 0;
	uint32_t final_inputs[2]{};
	uint32_t shader_program = 0;
	uint32_t other_stage_input = 0;
	uint32_t dot_rgbmapping = 0;
	uint32_t constants0[8]{};
	uint32_t constants1[8]{};
	uint32_t specular_factor[2]{};
	uint32_t alpha_inputs[8]{};
	uint32_t rgb_inputs[8]{};
	uint32_t alpha_outputs[8]{};
	uint32_t rgb_outputs[8]{};
};

struct PipelineState {
	bool blend = false;
	uint32_t src_factor = 1;
	uint32_t dst_factor = 0;
	uint32_t equation = 0x8006;
	bool alpha_test = false;
	uint32_t alpha_func = 7;
	float alpha_ref = 0.0f;
	bool cull = false;
	uint32_t cull_face = 0x405;
	uint32_t front_face = 0x901;
	uint32_t color_mask = 0x01010101;
	bool depth_test = false;
	bool depth_write = true;
	uint32_t depth_func = 0x203;
	bool shade_smooth = true;
};

enum class Target : uint32_t { Backbuffer = 0, Texture = 1 };

bool init(uint32_t width, uint32_t height, bool vsync);
bool ready();

void clear(uint32_t argb);

void clear_depth(float z);

bool texture(uint32_t key, uint32_t width, uint32_t height, const uint8_t* rgba, size_t size,
			 bool replace = false);
bool has_texture(uint32_t key);

void draw(const uint32_t texture_keys[4], const Vertex* vertices, uint32_t count, const PipelineState& state,
		  const CombinerState& combiner, uint32_t target_key = 0, uint32_t target_width = 0,
		  uint32_t target_height = 0);

bool ensure_target(uint32_t target_key, uint32_t width, uint32_t height);

void clear_target(uint32_t target_key, uint32_t argb);

bool alias_texture(uint32_t texture_key, uint32_t target_key);

bool target_size(uint32_t target_key, uint32_t* width, uint32_t* height);

bool set_front_buffer(uint32_t target_key);

void present();

void enable_renderdoc(bool enable);
void capture_frame(uint32_t frame);

void begin_scene();
void end_scene();

const char* adapter_name();

bool close_requested();
uint64_t frame_count();
uint64_t clear_count();
uint64_t draw_count();

}
