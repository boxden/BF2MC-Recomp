// Shared internals for the D3D8 HLE modules (split from d3d8.cpp).
// Types, constants, inline variables, inline/template helpers and
// prototypes shared by the d3d8_* translation units.
#pragma once

#include "runtime/hle/d3d8.h"

// M4 D3D8 hook layer. Addresses, prologues and calling conventions are
// recorded as EV-0045 in source_code/00_index/EVIDENCE.md; the full write-up is
// source_code/06_recomp/d3d8.md.
//
// The XBE is copied into the host image (guest::kImageBase), so its code pages
// are writable in memory only; game/Default.xbe is never modified. Each hook
// replaces the first "jmp-rel32 sized" prologue bytes with E9 <host handler>.
#include "runtime/hle/d3d8.h"

#include <windows.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "platform/gfx/gfx.h"
#include "platform/gfx/gfxbe.h"
#include "runtime/guest_memory.h"
#include "runtime/hle/nv2a_tex.h"
#include "runtime/hle/nv2a_vs.h"
#include "runtime/hle/xvs.h"
#include "runtime/log.h"
#include "runtime/mission.h"
#include "runtime/teb.h"


namespace d3d8 {


// EV-0045: D3D section (VA 0x00364BE0..0x00378090), confirmed by capstone with
// per-section file mapping.
constexpr uint32_t kDirect3DCreateDevice = 0x00369170u;  // stdcall, 6 args, ret 0x18

constexpr uint32_t kD3DDeviceClear = 0x00367280u;        // stdcall, 6 args, ret 0x18

constexpr uint32_t kD3DDeviceSwap = 0x003656C0u;         // stdcall, 1 arg,  ret 4

constexpr uint32_t kD3DDeviceBegin = 0x0036A400u;        // stdcall, 1 arg,  ret 4

constexpr uint32_t kD3DDeviceEnd = 0x0036A440u;          // stdcall, 0 args, ret

// M7 draw-path instrumentation (EV-0050): entry points the engine's renderer
// calls directly (calls_sp.csv). ABI from the first `ret N` in each function.


// M7 draw-path instrumentation (EV-0050): entry points the engine's renderer
// calls directly (calls_sp.csv). ABI from the first `ret N` in each function.
constexpr uint32_t kSetRenderStateSimple = 0x003679D0u;  // ecx/edx, plain ret

constexpr uint32_t kSetTexture = 0x00366640u;            // stdcall, 2 args, ret 8

constexpr uint32_t kSetStreamSource = 0x00369990u;       // stdcall, 3 args, ret 0xC

constexpr uint32_t kSetIndices = 0x00366880u;            // stdcall, 2 args, ret 8

constexpr uint32_t kSetVertexShader = 0x00369D90u;       // stdcall, 1 arg,  ret 4

constexpr uint32_t kSetPixelShader = 0x0036A500u;        // stdcall, 1 arg,  ret 4

constexpr uint32_t kDrawVertices = 0x0036A0C0u;          // stdcall, 3 args, ret 0xC

constexpr uint32_t kDrawIndexedVertices = 0x0036A160u;   // stdcall, 3 args, ret 0xC

constexpr uint32_t kSetScissors = 0x00366B30u;           // stdcall(count, type, rects), ret 0xC
// EV-0069: D3DDevice_SetRenderTarget @ 0x365DF0, stdcall(rt, zeta), ret 8.
// The driver emits NV097_SET_SURFACE_(FORMAT|PITCH|COLOR_OFFSET|ZETA_OFFSET)
// from the surface objects, so the pushbuffer already carries the target.

// EV-0069: D3DDevice_SetRenderTarget @ 0x365DF0, stdcall(rt, zeta), ret 8.
// The driver emits NV097_SET_SURFACE_(FORMAT|PITCH|COLOR_OFFSET|ZETA_OFFSET)
// from the surface objects, so the pushbuffer already carries the target.
constexpr uint32_t kSetRenderTarget = 0x00365DF0u;

// EV-0046: the device global used by the D3D section itself (`mov esi,[0x3758A8]`
// in D3DDevice_Swap) and the vblank/swap callback slot written by the XDK entry
// 0x365B30 (the engine registers 0x1FC380 there through 0x1FCB0C). On hardware
// the kernel miniport fires this callback once per flipped frame; the render
// thread's wait on the event signalled by 0x1FC380 depends on it.


// EV-0046: the device global used by the D3D section itself (`mov esi,[0x3758A8]`
// in D3DDevice_Swap) and the vblank/swap callback slot written by the XDK entry
// 0x365B30 (the engine registers 0x1FC380 there through 0x1FCB0C). On hardware
// the kernel miniport fires this callback once per flipped frame; the render
// thread's wait on the event signalled by 0x1FC380 depends on it.
constexpr uint32_t kDeviceGlobal = 0x003758A8u;

constexpr uint32_t kSwapCallbackOffset = 0x1DB8u;

// Prologues at those VAs (byte-exact). A mismatch means the disc image is not
// the build these addresses were verified against, so nothing is patched.


// Prologues at those VAs (byte-exact). A mismatch means the disc image is not
// the build these addresses were verified against, so nothing is patched.
constexpr uint8_t kCreateDevicePrologue[] = {0xA1, 0x84, 0x80, 0x37, 0x00};

constexpr uint8_t kClearPrologue[] = {0x83, 0xEC, 0x38, 0x53, 0x55};
// push esi; mov esi,[0x3758A8] -- 7 bytes, also Begin/End.

// push esi; mov esi,[0x3758A8] -- 7 bytes, also Begin/End.
constexpr uint8_t kStreamPrologue[] = {0x56, 0x8B, 0x35, 0xA8, 0x58, 0x37, 0x00};
// EV-0050: whole-instruction prologues for the instrumentation hooks.

// EV-0050: whole-instruction prologues for the instrumentation hooks.
constexpr uint8_t kSetStatePrologue[] = {0xA1, 0xB0, 0x58, 0x37, 0x00};

constexpr uint8_t kSetTexturePrologue[] = {0x83, 0xEC, 0x08, 0x53, 0x55};

constexpr uint8_t kSetStreamPrologue[] = {0x8B, 0x0D, 0xA8, 0x58, 0x37, 0x00};

constexpr uint8_t kSetIndicesPrologue[] = {0x56, 0x8B, 0x35, 0xA8, 0x58, 0x37, 0x00};

constexpr uint8_t kSetVsPrologue[] = {0x51, 0x53, 0x8B, 0x5C, 0x24, 0x0C};

constexpr uint8_t kSetPsPrologue[] = {0x51, 0x53, 0x8B, 0x1D, 0xA8, 0x58, 0x37, 0x00};

constexpr uint8_t kDrawPrologue[] = {0x53, 0x8B, 0x1D, 0xA8, 0x58, 0x37, 0x00};

constexpr uint8_t kDrawIndexedPrologue[] = {0x55, 0x8B, 0xEC, 0x83, 0xEC,
                                            0x08, 0x53, 0x56};

constexpr uint8_t kScissorsPrologue[] = {0x83, 0xEC, 0x14, 0x53, 0x55};

constexpr uint8_t kRenderTargetPrologue[] = {0x83, 0xEC, 0x0C, 0x53, 0x55,
                                             0x8B, 0x6C, 0x24, 0x18};
// EV-0053: shader creation, so the original shader blobs can be captured.

// EV-0053: shader creation, so the original shader blobs can be captured.
constexpr uint32_t kCreateVertexShader = 0x00369720u;  // stdcall, 4 args, ret 0x10

constexpr uint32_t kCreatePixelShader = 0x0036A490u;   // stdcall, 2 args, ret 8

constexpr uint8_t kCreateVsPrologue[] = {0x51, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x14};

constexpr uint8_t kCreatePsPrologue[] = {0x68, 0x00, 0x00, 0x80, 0x24};

// EV-0054: viewport and vertex-shader constants. The menu geometry is already
// in pixel coordinates, so the viewport decides where those pixels land.


// EV-0054: viewport and vertex-shader constants. The menu geometry is already
// in pixel coordinates, so the viewport decides where those pixels land.
constexpr uint32_t kSetViewport = 0x00366410u;  // stdcall, 1 arg, ret 4

constexpr uint8_t kViewportPrologue[] = {0x83, 0xEC, 0x0C, 0x55, 0x8B, 0x6C, 0x24, 0x14};

constexpr uint32_t kSetVsConstant1 = 0x00369860u;  // ecx=index, edx=float4, ret

constexpr uint8_t kVsConstant1Prologue[] = {0xA1, 0xB0, 0x58, 0x37, 0x00};

constexpr uint32_t kSetVsConstantN = 0x003698B0u;  // ecx=index, edx=float4[], count, ret 4

constexpr uint8_t kVsConstantNPrologue[] = {0x56, 0x57, 0x8B, 0x3D, 0xB0, 0x58, 0x37, 0x00};



struct Patch {
  uint32_t va;
  const uint8_t* expect;
  size_t length;
  void* handler;
  const char* name;
  bool call_through;  // the handler forwards to a trampoline of the original
};



inline bool g_installed = false;

inline bool g_vsync = true;

inline Stats g_stats{};
// Per-frame vertex submission stats (reset on Swap, logged in the draw-rate
// sample). max_draw = largest single draw's vertex/index count this frame;
// total_verts = sum of submitted vertex counts.

// Per-frame vertex submission stats (reset on Swap, logged in the draw-rate
// sample). max_draw = largest single draw's vertex/index count this frame;
// total_verts = sum of submitted vertex counts.
inline uint32_t g_frame_max_draw = 0;

inline uint64_t g_frame_total_verts = 0;
// Vertex/index count of the draw currently being set up; lets the shader
// diagnostics fire for terrain-scale draws even without BF2MC_DUMP_CLIP.

// Vertex/index count of the draw currently being set up; lets the shader
// diagnostics fire for terrain-scale draws even without BF2MC_DUMP_CLIP.
inline uint32_t g_cur_draw_verts = 0;

// M7: one relocated entry stub per call-through hook. The trampoline replays
// the overwritten prologue and jumps back to va+length, so a handler can call
// it as an ordinary function with the original arguments.


// M7: one relocated entry stub per call-through hook. The trampoline replays
// the overwritten prologue and jumps back to va+length, so a handler can call
// it as an ordinary function with the original arguments.
struct Trampoline {
  uint32_t va;
  void* code;
};

constexpr size_t kMaxTrampolines = 24;

inline Trampoline g_trampolines[kMaxTrampolines]{};

inline size_t g_trampoline_count = 0;



using CreateDeviceFn = uint32_t(__stdcall*)(uint32_t adapter, uint32_t device_type,
                                            uint32_t focus_window, uint32_t behavior,
                                            uint32_t present_params, uint32_t out_device);

inline CreateDeviceFn g_original_create_device = nullptr;



// BF2MC_PROF showed VirtualQuery dominating SubmitDraw (~66us/draw): the VAD
// walk is a syscall and the guest's many reserved views make it expensive.
// Hot-path callers only need a stable verdict - guest heap/arena pages stay
// committed for the lifetime of the objects drawn from them - so cache the
// result per 4K page (first and last page of the range).
struct ReadableCacheEntry {
  uint32_t page = 0;
  uint8_t ok = 0;
};

inline ReadableCacheEntry g_readable_cache[512]{};



// EV-0046: virtual vblank. The kernel miniport would normally call the device
// callback once per screen refresh; our HLE has to drive it, otherwise the
// engine's render thread waits forever on the event the callback signals.
inline HANDLE g_vblank_thread = nullptr;
// EV-0225: the thread runs guest code, so it must stop before the host tears
// anything down; a stop event lets the wait break out instead of running until
// TerminateProcess.
inline HANDLE g_vblank_stop = nullptr;



// EV-0069: surface tracking defined below; Clear needs the target that was
// bound by the most recent SetRenderTarget, so it catches the pushbuffer up.
void SyncPushBuffer();

uint32_t DrawTargetKey();

// D3DDevice_Clear(count, rects, flags, color, z, stencil); D3DCLEAR_TARGET = 1.


// ---------------------------------------------------------------------------
// M7 draw-path instrumentation (EV-0050). These hooks do not change behaviour:
// each one records its arguments and then calls the original body through its
// trampoline. The guest still emits its own pushbuffer; the trace tells us
// which states, textures, shaders and draws the front-end actually issues.

constexpr uint32_t kMaxVsConstants = 192;

inline float g_vs_const[kMaxVsConstants][4]{};

inline bool g_vs_const_written[kMaxVsConstants]{};
// EV-0177: vectors written through the fast setters (0x369860/0x3698B0) own
// their slot permanently - the same vectors also stream through the pushbuffer
// (method 0x1EA4/0xB80) but with data queued earlier, so a pushbuffer replay
// would clobber the fresh per-draw values. bf2mc-recomp-OLD resolves the same
// conflict with constant_hooked(): the setter capture wins over the scan.

// EV-0177: vectors written through the fast setters (0x369860/0x3698B0) own
// their slot permanently - the same vectors also stream through the pushbuffer
// (method 0x1EA4/0xB80) but with data queued earlier, so a pushbuffer replay
// would clobber the fresh per-draw values. bf2mc-recomp-OLD resolves the same
// conflict with constant_hooked(): the setter capture wins over the scan.
inline bool g_vs_const_fast[kMaxVsConstants]{};

inline uint32_t g_vs_const_logged = 0;

// EV-0067: the Xbox D3D driver composes the NV2A pushbuffer in guest memory at
// [0x3758A8]+0x24..0x28 and publishes its write pointer in [0x3758B0]. Packet
// header layout (verified against assets/logs/pb_movie.bin: a linear parse from
// the ring base lands exactly on the submitted write pointer):
//   header = (type << 29) | (count << 18) | (subchannel << 13) | method
// The fixed-function program the driver installs for DrawVertices reads c1..c4
// (composite matrix), c58 and c59 (viewport scale/offset). c58/c59 never pass
// through the hooked SetVertexShaderConstant exports -- they arrive as
//   method 0xAF0 (4 params) NV097_SET_VIEWPORT_SCALE  -> c58,
//   method 0xA20 (4 params) NV097_SET_VIEWPORT_OFFSET -> c59,
// while constants stream through method 0xB80 after method 0x1EA4 (constant
// index) selects the write position. Without this the movie quad collapses to
// a point (c58 == 0) and renders black.


// EV-0067: the Xbox D3D driver composes the NV2A pushbuffer in guest memory at
// [0x3758A8]+0x24..0x28 and publishes its write pointer in [0x3758B0]. Packet
// header layout (verified against assets/logs/pb_movie.bin: a linear parse from
// the ring base lands exactly on the submitted write pointer):
//   header = (type << 29) | (count << 18) | (subchannel << 13) | method
// The fixed-function program the driver installs for DrawVertices reads c1..c4
// (composite matrix), c58 and c59 (viewport scale/offset). c58/c59 never pass
// through the hooked SetVertexShaderConstant exports -- they arrive as
//   method 0xAF0 (4 params) NV097_SET_VIEWPORT_SCALE  -> c58,
//   method 0xA20 (4 params) NV097_SET_VIEWPORT_OFFSET -> c59,
// while constants stream through method 0xB80 after method 0x1EA4 (constant
// index) selects the write position. Without this the movie quad collapses to
// a point (c58 == 0) and renders black.
inline uint32_t g_pb_cursor = 0;

inline uint32_t g_vs_dword = 0;

inline uint32_t g_pb_unknown = 0;

// EV-0069: the driver binds surfaces by emitting NV097_SET_SURFACE_* packets.
// Track the newest bindings; a COLOR_OFFSET that differs from the swapchain
// surface means the following draws target an offscreen texture.


// EV-0069: the driver binds surfaces by emitting NV097_SET_SURFACE_* packets.
// Track the newest bindings; a COLOR_OFFSET that differs from the swapchain
// surface means the following draws target an offscreen texture.
inline uint32_t g_surface_color_offset = 0;

inline uint32_t g_surface_zeta_offset = 0;

inline uint32_t g_surface_format = 0;

inline uint32_t g_surface_pitch = 0;

// EV-0209: the driver turns D3D8 SetScissors into NV2A surface clip and
// window clip packets. SetViewport (0x366602) and SetScissors(0,0,null)
// rewrite the surface clip to the viewport rectangle; SetScissors(1,0,rect)
// writes the scissor rectangle. XMIN/XMAX of window clip are the inclusive
// bounds of one rectangle per slot; the driver stores the exclusive right/bottom
// edge in XMAX.
struct WindowClipRect {
  bool set = false;
  uint32_t x0 = 0;
  uint32_t y0 = 0;
  uint32_t x1 = 0;
  uint32_t y1 = 0;
};

inline uint32_t g_surface_clip_x = 0;

inline uint32_t g_surface_clip_y = 0;

inline uint32_t g_surface_clip_w = 0;

inline uint32_t g_surface_clip_h = 0;

inline uint32_t g_window_clip_type = 0;

inline WindowClipRect g_window_clip[8];

// EV-0069: the device's default render target, captured on the first
// SetRenderTarget (the driver itself binds it during device creation). Every
// other COLOR_OFFSET is an offscreen texture surface.

// EV-0069: the device's default render target, captured on the first
// SetRenderTarget (the driver itself binds it during device creation). Every
// other COLOR_OFFSET is an offscreen texture surface.
inline uint32_t g_backbuffer_offset = 0;
// EV-0072: NV2A register-combiner state, updated from the same pushbuffer
// methods the hardware would consume (SET_COMBINER_* and SET_SHADER_STAGE_PROGRAM).

// EV-0072: NV2A register-combiner state, updated from the same pushbuffer
// methods the hardware would consume (SET_COMBINER_* and SET_SHADER_STAGE_PROGRAM).
inline gfx::CombinerState g_combiner;
// TEMP-DIAG (EV-0160): the combiner actually submitted with the current draw
// (default/zero when no pixel shader is bound -> fixed-function path). LogRender
// must read these, not the stale g_combiner global, to diagnose black world.

// TEMP-DIAG (EV-0160): the combiner actually submitted with the current draw
// (default/zero when no pixel shader is bound -> fixed-function path). LogRender
// must read these, not the stale g_combiner global, to diagnose black world.
inline gfx::CombinerState g_draw_combiner;

inline uint32_t g_draw_ps = 0;



void ApplyStateMethod(uint32_t method, uint32_t value);



// EV-0171: NV097 surface-clear state (xemu nv2a_regs.h). D3DDevice_Clear is
// HLE'd so this title's clears go through HookClear, but the driver also writes
// the clear value registers directly through SetRenderState_Simple
// (0x00041D90 -> COLOR_CLEAR_VALUE 0), and a direct CLEAR_SURFACE must not be
// dropped: the renderer would keep LOADing stale target contents.
inline uint32_t g_clear_color_arw = 0;

// EV-0180: Z24S8 clear packing (stencil in bits 0..7, z in 8..31); the default
// is z = 1.0, stencil = 0.
inline uint32_t g_clear_z_bits = 0xFFFFFF00u;

// TEMP-DIAG (EV-0168): the last NV2A method packets, so the combiner state read
// at a draw can be traced back to the exact writes the driver queued for it.


// TEMP-DIAG (EV-0168): the last NV2A method packets, so the combiner state read
// at a draw can be traced back to the exact writes the driver queued for it.
struct MethodTraceEntry {
  uint32_t method;
  uint32_t count;
  uint32_t increment;
  uint32_t value[4];
};

inline MethodTraceEntry g_method_trace[64];

inline uint32_t g_method_trace_writes = 0;

// EV-0067: `increment` is false for non-increasing method packets: the same
// method register receives every parameter instead of method+4*i.


// Shadow of the last Set* calls, so a draw line is self-contained.
struct DrawState {
  uint32_t stream_buffer[16]{};
  uint32_t stream_stride[16]{};
  uint32_t indices = 0;
  uint32_t indices_base = 0;
  uint32_t vs = 0;
  uint32_t ps = 0;
  uint32_t texture[4]{};
};

inline DrawState g_draw;
// EV-0272: two guest threads issue D3D calls in the same run, so every device
// field (stream table, indices, vs, ps, textures) is written by one thread while
// another draws. Every Set* hook writes under this lock and BeginDraw takes the
// whole DrawState once into g_draw_snapshot, so a draw never mixes one thread's
// state with another's nor sees a change in the middle of its work.
inline std::mutex g_draw_mutex;

// One consistent view of the device for the draw in flight (per drawing thread).
inline thread_local DrawState g_draw_snapshot;

inline void SnapshotDevice() {
  std::lock_guard<std::mutex> lock(g_draw_mutex);
  g_draw_snapshot = g_draw;
}

// Uniqueness tracking is capped: distinct objects beyond kUniqueLog are not
// remembered (their unique_* counter stops growing, they are not re-logged).


// Uniqueness tracking is capped: distinct objects beyond kUniqueLog are not
// remembered (their unique_* counter stops growing, they are not re-logged).
constexpr size_t kUniqueLog = 64;

inline uint32_t g_seen_tex[kUniqueLog]{};

inline size_t g_seen_tex_count = 0;

inline uint32_t g_seen_vs[kUniqueLog]{};

inline size_t g_seen_vs_count = 0;

inline uint32_t g_seen_ps[kUniqueLog]{};

inline size_t g_seen_ps_count = 0;



// GPU fixed-function state forwarded to the Vulkan pipeline builder. Values are
// the raw NV097 encodings (EV-0060/EV-0068); the renderer translates them.
inline gfx::PipelineState g_pipeline_state;



inline uint32_t g_seen_state[128]{};

inline size_t g_seen_state_count = 0;

// D3DDevice_SetRenderState_Simple(state, value): register arguments (ecx/edx),
// no stack cleanup. The guest still needs the method emitted into its own
// pushbuffer, so the call always goes through the trampoline.


// ---------------------------------------------------------------------------
// EV-0055: menu rendering. The guest keeps emitting its own pushbuffer, but the
// HLE executes the same NV2A vertex program on the CPU and submits
// screen-space triangles to the Vulkan layer in submission order.

struct ProgramCacheEntry {
  uint32_t handle;
  // EV-0238: hash of the guest object bytes the parsed program came from.
  uint64_t source_hash;
  nv2a_vs::Program program;
};
// EV-0155: the mission binds 42 distinct vertex shaders (play.log stats
// unique_vs=42); the old 32-entry cap made ProgramFor return nullptr for the
// overflow shaders and BeginDraw silently dropped every draw that used them —
// a direct cause of the black world. Shaders are never freed by the game, so a
// generous static table is enough; ~15 KiB per Program.

// EV-0155: the mission binds 42 distinct vertex shaders (play.log stats
// unique_vs=42); the old 32-entry cap made ProgramFor return nullptr for the
// overflow shaders and BeginDraw silently dropped every draw that used them —
// a direct cause of the black world. Shaders are never freed by the game, so a
// generous static table is enough; ~15 KiB per Program.
inline ProgramCacheEntry g_programs[128]{};

inline size_t g_program_count = 0;



// EV-0226: texture objects live in guest heap memory and are recycled: after
// D3D_DestroyResource (0x3676C0) the same object address can describe a
// different surface (new address/format/dims). The host cache was keyed by the
// object address alone, so a rebind skipped the decode and sampled the stale
// upload. Keep the descriptor that produced each upload and re-decode when any
// field differs. `failed` remembers an undecodable descriptor, so a failed
// decode is not retried until the descriptor changes either.
struct TextureSignature {
  uint32_t address = 0;
  uint32_t format = 0;
  uint32_t dims = 0;
  bool failed = false;
};

inline std::unordered_map<uint32_t, TextureSignature> g_texture_signatures;

// EV-0061: 4:2:2 YUV surfaces (texture color format 0x24/0x25) are video frames.
// The texture object address is reused while the texels change every frame, so
// these are re-decoded and re-uploaded at most once per presented frame.


// EV-0061: 4:2:2 YUV surfaces (texture color format 0x24/0x25) are video frames.
// The texture object address is reused while the texels change every frame, so
// these are re-decoded and re-uploaded at most once per presented frame.
struct DynamicTexture {
  uint32_t handle;
  uint64_t frame;
};

inline DynamicTexture g_dynamic_textures[8]{};

inline size_t g_dynamic_count = 0;



inline const char* g_texture_dump_dir = nullptr;

inline bool g_texture_dump_checked = false;

inline uint32_t g_tex_dumped[512]{};

inline uint32_t g_tex_dumped_count = 0;

// EV-0064: some vertex programs emit texture coordinates in texels, not in
// [0,1] (the menu video quad samples 0..512 x 0..256 for a 512x256 surface).
// On NV2A the fixed-function texture stage applies the texture matrix that the
// guest sets; the HLE does not track that matrix, so the recorded extent of the
// decoded texture is used to normalize such coordinates.


// EV-0064: some vertex programs emit texture coordinates in texels, not in
// [0,1] (the menu video quad samples 0..512 x 0..256 for a 512x256 surface).
// On NV2A the fixed-function texture stage applies the texture matrix that the
// guest sets; the HLE does not track that matrix, so the recorded extent of the
// decoded texture is used to normalize such coordinates.
struct TextureSize {
  uint32_t handle;
  uint32_t width;
  uint32_t height;
};

inline TextureSize g_texture_sizes[1024]{};

inline size_t g_texture_size_count = 0;



inline uint32_t g_render_logged = 0;

inline uint32_t g_unsupported_prim = 0;

inline uint32_t g_fixed_function_skipped = 0;

// ---------------------------------------------------------------------------
// GPU vertex-shader path (EV-0177)
//
// The guest NV2A program is translated once per shader object to vs_3_0
// assembly (xvs.cpp), assembled by the backend into an
// IDirect3DVertexShader9 + vertex declaration, and the draw then submits the
// raw stream attributes packed as float4 slots - the CPU interpreter is
// bypassed entirely. Shaders that fail translation keep the software path.
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// GPU vertex-shader path (EV-0177)
//
// The guest NV2A program is translated once per shader object to vs_3_0
// assembly (xvs.cpp), assembled by the backend into an
// IDirect3DVertexShader9 + vertex declaration, and the draw then submits the
// raw stream attributes packed as float4 slots - the CPU interpreter is
// bypassed entirely. Shaders that fail translation keep the software path.
// ---------------------------------------------------------------------------

struct GpuShader {
  uint32_t token = 0;
  bool failed = false;
  // EV-0238: hash of the guest object bytes this translation was built from.
  uint64_t source_hash = 0;
  xvs::Translation tr;
  // v-register -> packed float4 slot (0xFF = unused by the program).
  uint8_t slot_of[16] = {};
  uint32_t slot_count = 0;
};

inline std::unordered_map<uint32_t, GpuShader> g_gpu_shaders;

// Element-size table mirroring nv2a_vs.cpp's fetch decode (type & 0xF).


// Element-size table mirroring nv2a_vs.cpp's fetch decode (type & 0xF).
constexpr uint32_t kGpuElemSize[16] = {1, 2, 4, 0, 1, 2, 4, 0,
                                       0, 1, 2, 3, 4, 0, 0, 3};

// Returns the compiled GPU program for a shader-object base VA, or nullptr
// when the shader must stay on the software path. Cached per object.


// Stream source and vertex program shared by both draw entry points. The VS
// constant file comes straight from the guest writes (EV-0053); synthesizing
// c0/c1 clobbered constants the application had already set.
struct DrawInputs {
  const nv2a_vs::Program* program = nullptr;
  // EV-0175: attributes may live on any stream. data[s]/stride[s] hold the
  // guest vertex bytes and stride of stream s (0 = unbound). data/stride are
  // stream-0 aliases kept for the existing diagnostics.
  uint32_t data[16]{};
  uint32_t stride[16]{};
  uint32_t legacy_data = 0;
  uint32_t legacy_stride = 0;
  // Non-null when the draw can run on the GPU vertex-shader path.
  const GpuShader* gpu = nullptr;
};

// Decodes one guest vertex attribute into a float4, mirroring
// nv2a_vs::FetchVertexInputs: default (0,0,0,1), then the declared components.


// BF2MC_PROF=1: coarse per-stage GPU-path timers (pack / submit / draw_gpu).
inline bool ProfOn() { static const bool on = std::getenv("BF2MC_PROF") != nullptr; return on; }

inline uint64_t ProfNow() {
  return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
}

inline uint64_t g_prof_pack_ns = 0, g_prof_submit_ns = 0, g_prof_drawgpu_ns = 0;

inline uint64_t g_prof_tex_ns = 0, g_prof_psc_ns = 0, g_prof_bank_ns = 0;

inline uint64_t g_prof_psbind_ns = 0, g_prof_pconst_ns = 0;

inline uint64_t g_prof_render_ns = 0, g_prof_begin_ns = 0, g_prof_index_ns = 0;

inline uint64_t g_prof_prep_ns = 0, g_prof_misc_ns = 0;

inline uint64_t g_prof_sync_ns = 0, g_prof_shader_ns = 0, g_prof_rest_ns = 0;

inline uint32_t g_prof_draws = 0;

struct ProfGuard {
  uint64_t* acc; uint64_t t0;
  ProfGuard(uint64_t* a) : acc(a), t0(ProfNow()) {}
  ~ProfGuard() { if (ProfOn()) *acc += ProfNow() - t0; }
};

// Packed vertex payload handed to SubmitDraw for the GPU path: float4 slots
// per used input register, plus an optional remapped uint16 index buffer.


// Packed vertex payload handed to SubmitDraw for the GPU path: float4 slots
// per used input register, plus an optional remapped uint16 index buffer.
struct GpuDraw {
  uint32_t token = 0;
  std::vector<float> verts;
  std::vector<uint16_t> indices;
  uint32_t vertex_count = 0;
  uint32_t stride = 0;
};



template <typename F>
void ParallelFor(uint32_t count, F&& fn);

// Packs `count` guest vertices into the shader's float4 slot layout. `ids`,
// when non-null, supplies the guest vertex index per output slot (indexed
// draws after unique-vertex remapping); otherwise slots are `base + i`.


// EV-0176: the guest D3D render-state block lives at 0x3756F4 (D3D_g_RenderState
// + 57*4); index 143 is D3DRS_ZENABLE and value 2 is D3DZB_USEW - the console's
// w-buffer mode where depth comes from interpolated 1/oPos.w, not oPos.z
// (bf2mc-recomp-OLD d3d8.cpp block_state(block,143)). The CPU vertex path
// resolves it per draw: EmitVertex turns oPos.w into a normalized depth and
// SubmitDraw flattens depth_scale to 1 so the backend passes it through.
inline bool g_draw_w_buffering = false;

// EV-0201: hardware fog programming. FUN_0036c8d0 (the Begin-time fog flush,
// called from D3DDevice_Begin) converts the D3D8 fog render states into NV097
// 0x2A0/0x2A4 (gen mode/enable), 0x29C (GL fog mode) and 0x9C0/0x9C4 (fog
// params). The pixel combiner's FOG register alpha is the factor the console
// computes from the interpolated oFog.x; xemu glsl/vsh.c and Cxbx
// (CxbxPixelShaderTemplate.hlsl) implement the same curve. Disabled means the
// factor is 1.0, not the raw vertex output.
inline uint32_t g_fog_enable = 0;
inline uint32_t g_fog_mode = 0x2601u;  // NV097_SET_FOG_MODE_V_LINEAR
inline float g_fog_param[2] = {1.0f, 1.0f};
// EV-0214: GEN_MODE (0x2A0) and FOG_PLANE (0x9D0..0x9DC) are emitted only for
// the fixed-function fog coordinate path; vertex programs supply oFog directly,
// so the HLE records them for the trace but does not use them.
inline uint32_t g_fog_gen_mode = 0;
inline float g_fog_plane[4] = {0.0f, 0.0f, 0.0f, 0.0f};

// EV-0203: live per-stage texture control and color keys. NV097
// SET_TEXTURE_CONTROL0 (0x1B0C + stage*0x40) bits 0-1 are the color-key mode
// and bit 2 is ALPHAKILLEN (xemu nv2a_regs.h, psh.c); SET_COLOR_KEY_COLOR
// (0xAE0 + stage*4) is the AARRGGBB key. The driver writes both from the D3D8
// texture-stage states; the pixel shader applies them right after the fetch.
inline uint32_t g_tex_control0[4] = {};
inline uint32_t g_color_key[4] = {};



// TEMP-DIAG (race hunt): logs vertex-stream bindings and the stream state each
// draw resolves, with the host thread id of the caller. RCF_D3D_STREAMDBG=1 only.
inline bool StreamDbgOn() {
  static const bool on = std::getenv("RCF_D3D_STREAMDBG") != nullptr;
  return on;
}
inline uint32_t HostTid() { return static_cast<uint32_t>(GetCurrentThreadId()); }
bool RunVertex(const DrawInputs& in, uint32_t index, nv2a_vs::Result* result);

// EV-0272: every declared stream must be readable over the vertices a draw
// touches - see the definition for the address arithmetic.
bool StreamsReadable(const DrawInputs& in, uint32_t first, uint32_t count);



// Vertex shading is a pure function of the vertex attributes and the per-draw
// constant bank, so large draws shard cleanly across host threads. Below the
// threshold the spawn cost outweighs the win and the loop stays serial.
constexpr uint32_t kParallelVertexThreshold = 4096;



// Persistent worker pool: the old ParallelFor spawned std::threads per call,
// which cost ~100-300us per large draw (thread create+join) - invisible in
// the per-draw average but a large absolute chunk on 24k-vert terrain draws.
// Workers park on a condition variable between jobs.
struct ShadePool {
  std::mutex m;
  std::condition_variable cv_job;
  std::condition_variable cv_done;
  std::function<void(uint32_t, uint32_t)> job;
  uint32_t count = 0;
  uint32_t chunk = 0;
  uint32_t next = 0;
  uint32_t done = 0;
  uint32_t total = 0;
  bool stop = false;
  std::vector<std::thread> workers;

  ShadePool() {
    const unsigned hw = std::thread::hardware_concurrency();
    const unsigned n = hw == 0 ? 4u : (hw > 8u ? 8u : hw);
    workers.reserve(n > 0 ? n - 1 : 0);
    for (unsigned i = 1; i < n; ++i) {
      workers.emplace_back([this] { Worker(); });
    }
  }
  ~ShadePool() {
    {
      std::lock_guard<std::mutex> lock(m);
      stop = true;
    }
    cv_job.notify_all();
    for (std::thread& t : workers) {
      t.join();
    }
  }
  void Worker() {
    for (;;) {
      uint32_t b, e;
      std::function<void(uint32_t, uint32_t)> j;
      {
        std::unique_lock<std::mutex> lock(m);
        cv_job.wait(lock, [&] { return stop || next < count; });
        if (stop) {
          return;
        }
        b = next;
        e = next + chunk < count ? next + chunk : count;
        next = e;
        j = job;
      }
      if (j) {
        j(b, e);
      }
      {
        std::lock_guard<std::mutex> lock(m);
        if (++done == total) {
          cv_done.notify_one();
        }
      }
    }
  }
};



inline ShadePool& Pool() {
  static ShadePool* pool = new ShadePool();  // leaked: outlives guest threads
  return *pool;
}

// Runs fn(begin, end) over [0, count) split across host threads.


// Runs fn(begin, end) over [0, count) split across host threads.
template <typename F>
void ParallelFor(uint32_t count, F&& fn) {
  if (count < kParallelVertexThreshold || Pool().workers.empty()) {
    fn(0, count);
    return;
  }
  ShadePool& p = Pool();
  const unsigned threads = static_cast<unsigned>(p.workers.size()) + 1;
  const uint32_t chunk = (count + threads - 1) / threads;
  {
    std::lock_guard<std::mutex> lock(p.m);
    p.job = fn;
    p.count = count;
    p.chunk = chunk;
    p.next = chunk < count ? chunk : count;  // dispatcher takes [0, chunk)
    p.done = 0;
    // Workers only take slices while next < count; count them exactly or the
    // done==total wait deadlocks when the last slice lands mid-chunk.
    p.total = count > chunk ? (count - chunk + chunk - 1) / chunk : 0;
    if (p.total == 0) {
      p.job = nullptr;
      fn(0, count);
      return;
    }
  }
  p.cv_job.notify_all();
  fn(0, chunk < count ? chunk : count);
  {
    std::unique_lock<std::mutex> lock(p.m);
    p.cv_done.wait(lock, [&] { return p.done == p.total; });
  }
  {
    std::lock_guard<std::mutex> lock(p.m);
    p.job = nullptr;
  }
}

// Shades vertices[begin,end). When `order` is non-null it supplies the guest
// vertex index for each output slot (indexed draws); otherwise the slot index
// itself is the vertex index offset by `base`. `cache`, when non-null, must
// already hold the shader Result for every referenced vertex index.


// Cache of per-vertex shader results for indexed draws, indexed by guest vertex
// id. Sized once to kMaxVertices; each draw recomputes exactly the ids its
// index buffer references, so stale entries are never read.
struct VsResultCache {
  std::vector<nv2a_vs::Result> results;
  VsResultCache() : results(nv2a_vs::kMaxVertices) {}
};



// EV-0054: D3DVIEWPORT8 is {DWORD x, y, width, height; float minz, maxz}
// (0x3664xx reads the pointer at +0, +4, +0x10, +0x14). The menu's vertex
// shader outputs pixel-space positions, so this transform is what turns them
// into NDC for the host.
struct Viewport {
  uint32_t x;
  uint32_t y;
  uint32_t width;
  uint32_t height;
  float minz;
  float maxz;
};

// The game alternates a handful of viewport sizes (main 640x480 plus offscreen
// 512x256/160x120 targets) every draw, so "changed since last call" logging
// fires thousands of times. Keep every distinct signature and log each once.

// The game alternates a handful of viewport sizes (main 640x480 plus offscreen
// 512x256/160x120 targets) every draw, so "changed since last call" logging
// fires thousands of times. Keep every distinct signature and log each once.
inline std::vector<Viewport> g_viewports_seen;

// EV-0055: read the driver's post-clamp viewport back from the device object
// after the original body ran. The menu shader emits window-space positions, so
// these fields are recorded as evidence rather than used by the HLE (which maps
// window pixels to NDC directly).

void* TrampolineFor(uint32_t va);

uint32_t GuestDword(uint32_t va);

bool PlausibleGuestPointer(uint32_t va);

uint32_t GuestObjectDword(uint32_t object, uint32_t offset);

uint32_t ShaderDataBase(uint32_t handle);

bool GuestReadable(uint32_t va, size_t size);

bool GuestReadablePageCached(uint32_t va);

bool GuestReadableCached(uint32_t va, size_t size);

void LogDwords(const char* label, uint32_t va, uint32_t count);

const char* FvfText(uint32_t fvf, char* buffer, size_t size);

uint32_t CurrentSwapCallback();

void DispatchCallback(uint32_t callback);

DWORD WINAPI VblankThreadProc(void*);
void StopVblank();

// EV-0227: must be inlined into the hook itself: _ReturnAddress() reports the
// current function's return address, so an out-of-line Caller() logged the
// hook's own host code instead of the guest call site.
__forceinline uint32_t Caller() {
  return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
}

bool WriteJump(uint32_t va, const uint8_t* expect, size_t length, void* handler,
               const char* name);

void* BuildTrampoline(uint32_t va, size_t length);

uint32_t __stdcall HookCreateDevice(uint32_t adapter, uint32_t device_type,
                                    uint32_t focus_window, uint32_t behavior,
                                    uint32_t present_params, uint32_t out_device);

void __stdcall HookClear(uint32_t count, uint32_t rects, uint32_t flags, uint32_t color, float z,
                         uint32_t stencil);

void __stdcall HookSwap(uint32_t flags);

void __stdcall HookBegin(uint32_t state);

void __stdcall HookEnd();

uint32_t DrawTargetKey();

void StoreVsDword(uint32_t dword, bool advance);

void ApplyMethod(uint32_t method, const uint32_t* params, uint32_t count, bool increment);

uint32_t PushTarget(uint32_t target);

bool IsPushMemory(uint32_t va);

void SyncPushBuffer();

bool FirstTime(uint32_t* list, size_t& count, uint32_t value);

const char* MethodName(uint32_t method);

void ApplyStateMethod(uint32_t method, uint32_t value);

void __fastcall HookSetRenderState(uint32_t state, uint32_t value);

void __stdcall HookSetTexture(uint32_t stage, uint32_t texture);

void __stdcall HookSetStreamSource(uint32_t stream, uint32_t buffer, uint32_t stride);

void __stdcall HookSetIndices(uint32_t buffer, uint32_t base);

void __stdcall HookSetVertexShader(uint32_t shader);

void __stdcall HookSetPixelShader(uint32_t shader);

bool LogAllDraws();

void LogDraw(const char* name, uint32_t prim, uint32_t a1, uint32_t a2, uint32_t caller);

void LogDrawData();

const nv2a_vs::Program* ProgramFor(uint32_t handle);

bool IsDynamicTexture(uint32_t handle);

bool DynamicUploadedThisFrame(uint32_t handle);

void MarkDynamicUpload(uint32_t handle);

void DumpTextureBmp(const char* dir, uint32_t handle, uint32_t width, uint32_t height,
                    const std::vector<uint8_t>& rgba);

void RecordTextureSize(uint32_t handle, uint32_t width, uint32_t height);

const TextureSize* FindTextureSize(uint32_t handle);

bool EnsureTexture(uint32_t handle, uint32_t stage);

float Clamp01(float value);

bool AssembleTriangles(uint32_t prim, const std::vector<gfx::Vertex>& vertices,
                       std::vector<gfx::Vertex>* out);

GpuShader* GpuShaderFor(uint32_t base);

void DecodeGpuAttr(const DrawInputs& in, const xvs::InputSlot& slot, uint32_t vidx,
                   float out[4]);

void ProfFlush();

void PackGpuVertices(const DrawInputs& in, const GpuShader& gpu,
                     const uint32_t* ids, uint32_t base, uint32_t count,
                     float* out);

bool BeginDraw(DrawInputs* in);

bool RunVertex(const DrawInputs& in, uint32_t index, nv2a_vs::Result* result);

void FillVertex(const nv2a_vs::Result& result, gfx::Vertex* vertex);

bool EmitVertex(const DrawInputs& in, uint32_t index, gfx::Vertex* vertex);

unsigned ShadeThreadCount();

void ShadeRange(const DrawInputs& in, const uint16_t* order, uint32_t base,
                uint32_t begin, uint32_t end, gfx::Vertex* vertices,
                const nv2a_vs::Result* cache);

void ShadeVertices(const DrawInputs& in, const uint16_t* order, uint32_t base,
                   uint32_t count, gfx::Vertex* vertices,
                   const nv2a_vs::Result* cache = nullptr);

void LogRender(const char* name, uint32_t prim, uint32_t count, uint32_t texture,
               bool textured, const std::vector<gfx::Vertex>& vertices, size_t triangles);

void SubmitDraw(const char* name, uint32_t prim, const std::vector<gfx::Vertex>& vertices,
                uint32_t texture, const GpuDraw* gpu = nullptr);

void RenderDraw(uint32_t prim, uint32_t start, uint32_t count);

void RenderDrawIndexed(uint32_t prim, uint32_t count, uint32_t indices);

void __stdcall HookDrawVertices(uint32_t prim, uint32_t start, uint32_t count);

void __stdcall HookDrawIndexedVertices(uint32_t prim, uint32_t count, uint32_t indices);

void __stdcall HookSetScissors(uint32_t a0, uint32_t a1, uint32_t a2);

void __stdcall HookSetRenderTarget(uint32_t target, uint32_t depth);

uint32_t __stdcall HookCreateVertexShader(uint32_t declaration, uint32_t function,
                                          uint32_t out_handle, uint32_t usage);

uint32_t __stdcall HookCreatePixelShader(uint32_t function, uint32_t out_handle);

void __stdcall HookSetViewport(const uint32_t* viewport);

void CaptureVsConstants(uint32_t first, const float* values, uint32_t count);

void __fastcall HookSetVsConstant1(uint32_t index, const float* value);

void __fastcall HookSetVsConstantN(uint32_t index, const float* values, uint32_t count);

bool InstallOne(const Patch& patch);

bool install(bool vsync);

Stats& stats();

}  // namespace d3d8
