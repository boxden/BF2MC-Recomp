#pragma once

#include <cstdint>

namespace nv2a_vs {

constexpr uint32_t kMaxInstructions = 96;

constexpr uint32_t kMaxVertices = 65536;
constexpr uint32_t kConstantCount = 192;

struct Input {
	uint32_t type;
	uint32_t index;
	uint32_t swizzle[4];
	bool negate;
	bool relative;
};

struct Output {
	uint32_t type;
	uint32_t index;
	uint32_t mask;
};

struct Step {
	uint32_t mac_op;
	uint32_t ilu_op;
	Input a;
	Input b;
	Input c;
	Output mac_out[2];
	Output ilu_out[2];
};

struct Program {
	uint32_t object = 0;
	uint32_t instruction_count = 0;

	uint32_t decl_stream[16]{};
	uint32_t decl_offset[16]{};
	uint32_t decl_type[16]{};
	Step steps[kMaxInstructions]{};

	bool ui_uv_flip = false;
	bool valid = false;
};

bool parse(uint32_t object_va, Program* program);

struct Result {
	float position[4];
	float diffuse[4];
	float specular[4];
	float fog;
	float texcoord[4][4];
};

void run(const Program& program, const float* constants, const uint8_t* vertex, uint32_t stride,
		 Result* result);

void dump(const Program& program, void (*log)(const char* text));

}
