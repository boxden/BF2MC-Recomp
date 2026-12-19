// NV2A vertex program interpreter (CPU).
//
// Evidence: EV-0055 (field map, input types, output bank layout and pairing
// rules). The decoder/interpreter semantics follow xemu-project/nv2a_vsh_cpu
// rev 89315e8e (nv2a_vsh_disassembler.c, nv2a_vsh_cpu.c).
#pragma once

#include <cstdint>

namespace nv2a_vs {

constexpr uint32_t kMaxInstructions = 96;
// Guest indices are 16-bit, so a draw can reference up to 65536 vertices. The
// startup loading screen issues a 38,558-vertex quad strip (EV-0070), which the
// previous 4096 cap silently dropped.
constexpr uint32_t kMaxVertices = 65536;
constexpr uint32_t kConstantCount = 192;

struct Input {
  uint32_t type;  // 0 none, 1 temp, 2 input vN, 3 context
  uint32_t index;
  uint32_t swizzle[4];
  bool negate;
  bool relative;
};

struct Output {
  uint32_t type;  // 0 none, 1 temp, 3 output, 4 context, 5 address
  uint32_t index;
  uint32_t mask;  // bit0 w, bit1 z, bit2 y, bit3 x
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
  // Per-vertex-register declaration: {stream, byte offset, type}.
  uint32_t decl_stream[16]{};
  uint32_t decl_offset[16]{};
  uint32_t decl_type[16]{};
  Step steps[kMaxInstructions]{};
  // UI sprite programs (position float3 + D3DCOLOR + uv float2) sample their
  // textures through a 180-degree UV rotation on this title.
  bool ui_uv_flip = false;
  bool valid = false;
};

bool parse(uint32_t object_va, Program* program);

// EV-0238: 64-bit hash of the object bytes parse() consumes (program chunk
// stream at +0x114 and the 16 declaration records at +0x10). The GPU path
// caches a host shader per object address; the driver frees resources back to
// the same heap (EV-0226), so a recycled address must not reuse the old
// translation. Returns 0 when the object is not a valid program.
uint64_t hash_source(uint32_t object_va);

// Runs the program for one vertex. `vertex` points at the first vertex of the
// stream (already advanced by the draw start), `stride` is the stream stride in
// bytes. `constants` is the 192-entry context file (c0..c191, xyzw).
struct Result {
  float position[4];
  float diffuse[4];
  float specular[4];
  float fog;
  float texcoord[4][4];
};

// EV-0175: vertex attributes may live on any of the 16 streams. `streams`
// holds, per stream, the pointer to THIS vertex's bytes on that stream (the
// caller advances each stream by index * its own stride); nullptr marks an
// unset stream and its attributes read as the (0,0,0,1) default.
void run_streams(const Program& program, const float* constants,
                 const uint8_t* const* streams, Result* result);

// Single-stream convenience wrapper: stream 0 only.
void run(const Program& program, const float* constants, const uint8_t* vertex, uint32_t stride,
         Result* result);

// Diagnostic: when set, run() logs one line per instruction with the fetched
// a/b/c operands, the mac/ilu results and the temp/output registers written.
// Used to pinpoint the exact instruction that corrupts world-geometry
// positions (skinned meshes emitting ~1e6 clip coords).
void set_trace(void (*log)(const char* text), bool enable);

// Diagnostic: one line per decoded instruction (BF2MC_DUMP_VS).
void dump(const Program& program, void (*log)(const char* text));

}  // namespace nv2a_vs
