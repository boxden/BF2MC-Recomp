// M7 graphics pipeline: Direct3D 9 host backend behind the gfx:: seam.
// This file implements the gfxbe:: API surface over IDirect3DDevice9 so the
// translation layer in d3d8.cpp can target a Microsoft DirectX device.
#pragma once

#include <cstddef>
#include <cstdint>

#include "platform/gfx/gfx.h"

namespace gfxd3d9 {

// Mirrors gfx:: signatures; Vertex/PipelineState/CombinerState are the shared
// gfx:: structs so d3d8.cpp feeds identical data to either backend.
bool init(uint32_t width, uint32_t height, bool vsync);
// EV-0225: creates the device window on the caller's thread. The runtime calls
// this from main before the guest starts, so the window's message queue belongs
// to the thread that pumps it every 10 ms even while the guest render thread is
// stuck loading a level. init() reuses the window and shows it.
bool prepare_window();
// Pumps this thread's window messages (WM_CLOSE, keys, focus).
void pump_messages();
bool ready();
// EV-0230: clear bits for clear_surface.
constexpr uint32_t kClearTarget = 1u;
constexpr uint32_t kClearDepth = 2u;
constexpr uint32_t kClearStencil = 4u;
void clear_surface(uint32_t target_key, uint32_t bits, uint32_t argb, float z,
                   uint32_t stencil);
// Guest Clear(count, rects, ...): same D3DRECT layout as D3D9 (exclusive
// right/bottom), rects clipped to the target; flags follow D3DCLEAR_*.
void clear_region(uint32_t target_key, uint32_t argb, float z, uint32_t stencil,
                  uint32_t flags, const int32_t* rects, uint32_t count);
bool texture(uint32_t key, uint32_t width, uint32_t height, const uint8_t* rgba,
             size_t size, bool replace = false);
bool has_texture(uint32_t key);
void draw(const uint32_t texture_keys[4], const gfx::Vertex* vertices, uint32_t count,
          const gfx::PipelineState& state, const gfx::CombinerState& combiner,
          uint32_t target_key = 0, uint32_t target_width = 0, uint32_t target_height = 0);
// Guest scissor rectangle in render-target pixels; pass width 0 to disable.
void set_scissor(uint32_t x, uint32_t y, uint32_t w, uint32_t h);
bool ensure_target(uint32_t target_key, uint32_t width, uint32_t height);
bool alias_texture(uint32_t texture_key, uint32_t target_key);
bool target_size(uint32_t target_key, uint32_t* width, uint32_t* height);
bool set_front_buffer(uint32_t target_key);
uint32_t front_buffer_key();
bool ensure_scene_copy();
uint32_t scene_copy_key();
uint64_t scene_snaps();
// Selects the pixel shader for subsequent draws. `handle` is the guest D3D8
// pixel-shader handle; `program` is the 240-byte D3DPixelShaderDef read from
// guest memory (nullptr when unreadable). Only the D3D9 backend implements
// this; other backends ignore it via the gfxbe router.
void bind_pixel_shader(uint32_t handle, uint32_t texture_modes, uint32_t texture_control,
                       uint32_t texture_dims, const uint8_t* program);
// Uploads the 16 pixel-shader constant slots plus fog (slot 16) as float4s.
// `bank` is [17][4]; slots the guest never set stay zero. No-op without a PS.
void set_pixel_constants(const float bank[23][4]);
// Per-stage sampler states derived from the guest D3D8 deferred texture-state
// table (0x375410, 32 dwords/stage; see FUN_0036c6e0/FUN_00368440):
// {AddressU, AddressV, AddressW, MagFilter, MinFilter, MaxAniso, MipEnable,
//  LodBiasBits} as raw enumerations, 4 stages.
void set_sampler_states(const uint32_t states[4][8]);
// GPU vertex-shader path (EV-0177): the translation layer compiles the guest
// NV2A program to vs_3_0 assembly and describes the packed vertex layout.
// create_vertex_program assembles + creates the shader/declaration pair and
// returns an opaque token (>0), 0 on failure. draw_gpu submits raw packed
// vertices (float4 attribute slots) through the bound program; `indices` is an
// optional uint16 index buffer for indexed draws.
struct VsElement {
  uint32_t usage;       // 0 = position, 1 = texcoord, 2 = color
  uint32_t usage_index; // semantic index (TEXCOORDn / COLORn / POSITIONn)
  uint32_t offset;      // byte offset inside the packed vertex
};
uint32_t create_vertex_program(const char* assembly, const VsElement* elements,
                               uint32_t element_count);
void set_vertex_constants(const float* bank, uint32_t vectors);
void draw_gpu(uint32_t program, const void* vertices, uint32_t stride,
              uint32_t vertex_count, const uint16_t* indices, uint32_t index_count,
              uint32_t prim, const uint32_t texture_keys[4],
              const gfx::PipelineState& state, const gfx::CombinerState& combiner,
              uint32_t target_key = 0, uint32_t target_width = 0,
              uint32_t target_height = 0);
void present();
void enable_renderdoc(bool enable);
void capture_frame(uint32_t frame);
void request_dump();
bool dump_requested();
void begin_scene();
void end_scene();
const char* adapter_name();
bool close_requested();
void request_close();
bool drained();
void shutdown();
uint64_t frame_count();
uint64_t clear_count();
uint64_t draw_count();
uint64_t draw_seq();

}  // namespace gfxd3d9
