// Shared internals for the Direct3D9 backend modules (split from gfx_d3d9.cpp).
// Types, constants, inline variables, inline/template helpers and
// prototypes shared by the gfx_d3d9_* translation units.
#pragma once

#include "platform/gfx/gfx_d3d9.h"

// Direct3D 9 host backend for the gfx:: seam. See gfx_d3d9.h.
// Guest vertices arrive in window space (0..width, 0..height, y down) with the
// vertex-shader interpreter already applied; they map to D3DFVF_XYZRHW so the
// rasterizer consumes them directly. The NV2A combiner is approximated with
// fixed-function texture stages (MODULATE) - a first milestone for visibility;
// shader-accurate combiner translation is a later step.
//
// Render targets mirror the Vulkan backend's contract: every nonzero
// target_key is an offscreen D3DUSAGE_RENDERTARGET texture surface that later
// draws sample through alias_texture(); target_key == 0 is the device
// backbuffer (the screen). Depth is cleared on every target-group boundary,
// matching the Vulkan dynamic-rendering pass behaviour.
#include "platform/gfx/gfx_d3d9.h"

#include "platform/audio/audio.h"
#include "platform/gfx/xps.h"
#include "platform/input/input.h"

#include <windows.h>

#include <d3d9.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <map>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>


namespace gfxd3d9 {


constexpr uint32_t kGuestWidth = 640;

constexpr uint32_t kGuestHeight = 480;



inline IDirect3D9* g_d3d = nullptr;

inline IDirect3DDevice9* g_dev = nullptr;

inline HWND g_hwnd = nullptr;



inline std::atomic<bool> g_close_requested{false};

inline std::atomic<bool> g_drained{false};

inline std::atomic<uint64_t> g_frames{0};

inline std::atomic<uint64_t> g_clears{0};

inline std::atomic<uint64_t> g_draws{0};

inline std::atomic<uint64_t> g_draw_seq{0};

inline uint64_t g_last_draw_seq = 0;



inline bool g_scene_open = false;

inline bool g_ready = false;

inline bool g_failed = false;

inline uint32_t g_width = kGuestWidth;

inline uint32_t g_height = kGuestHeight;

inline uint32_t g_front_key = 0;


// Host-only key for the live copy of the guest backbuffer surface. Textures
// whose data pointer is the backbuffer (0x478000 in BF2MC) read the frame the
// guest is composing right now; D3D9 cannot bind the backbuffer as a texture,
// so the draw preamble copies it here at most once per frame.
inline constexpr uint32_t kSceneCopyKey = 0xFFFFFFFFu;

inline uint64_t g_scene_snap_frame = ~0ull;

inline std::atomic<uint64_t> g_scene_snaps{0};

inline bool g_dump_requested = false;



struct Texture {
  IDirect3DTexture9* tex = nullptr;
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t levels = 1;
};

inline std::unordered_map<uint32_t, Texture> g_textures;

// Offscreen render targets keyed by the guest surface pixel offset (the same
// key space DrawTargetKey()/alias_texture() use). `surf` is the level-0 render
// surface bound with SetRenderTarget; `tex` is what aliased textures sample.


// Offscreen render targets keyed by the guest surface pixel offset (the same
// key space DrawTargetKey()/alias_texture() use). `surf` is the level-0 render
// surface bound with SetRenderTarget; `tex` is what aliased textures sample.
struct PendingClear {
  uint32_t bits = 0;  // kClearTarget | kClearDepth | kClearStencil
  uint32_t argb = 0;
  float z = 1.0f;
  uint32_t stencil = 0;
};

struct Target {
  IDirect3DTexture9* tex = nullptr;
  IDirect3DSurface9* surf = nullptr;
  IDirect3DSurface9* depth = nullptr;
  uint32_t w = 0;
  uint32_t h = 0;
  D3DFORMAT format = D3DFMT_A8R8G8B8;
  bool has_pending = false;
  PendingClear pending;
  bool front = false;
  bool ever_used = false;
};

inline std::unordered_map<uint32_t, Target> g_targets;
// texture key -> target key for surfaces the guest samples as textures.

// texture key -> target key for surfaces the guest samples as textures.
inline std::unordered_map<uint32_t, uint32_t> g_alias;
// Clears recorded before the target exists (ensure_target applies them).

// Clears recorded before the target exists (ensure_target applies them).
inline std::unordered_map<uint32_t, PendingClear> g_pending_clears;

// Device backbuffer surface + auto depth stencil, cached at init.


// Device backbuffer surface + auto depth stencil, cached at init.
inline IDirect3DSurface9* g_bb_color = nullptr;

inline IDirect3DSurface9* g_bb_depth = nullptr;

inline D3DFORMAT g_bb_format = D3DFMT_X8R8G8B8;

// Currently bound render target (0 = device backbuffer) and its viewport.


// Currently bound render target (0 = device backbuffer) and its viewport.
inline uint32_t g_bound_key = 0;

inline bool g_bound_valid = false;

inline uint32_t g_bound_vp_w = 0;

inline uint32_t g_bound_vp_h = 0;

inline float g_depth_clear = 1.0f;

// Shadow state for draw-call deduplication. The guest issues thousands of draws
// per frame that mostly repeat the same pipeline/texture/sampler state; issuing
// every Set* unconditionally costs ~70 driver calls per draw. These caches let
// the wrappers below skip unchanged state. Cleared whenever the device or a
// render target changes (BindTarget) so stale values can't leak across targets.


// Shadow state for draw-call deduplication. The guest issues thousands of draws
// per frame that mostly repeat the same pipeline/texture/sampler state; issuing
// every Set* unconditionally costs ~70 driver calls per draw. These caches let
// the wrappers below skip unchanged state. Cleared whenever the device or a
// render target changes (BindTarget) so stale values can't leak across targets.
constexpr DWORD kRsSlots = 256;    // covers every D3DRS_* we set (< 0xAB)

constexpr DWORD kTssSlots = 64;    // covers the stage states we touch

constexpr DWORD kSampSlots = 32;   // covers D3DSAMP_* (< 0x17)

inline DWORD g_rs_last[kRsSlots]{~0u};

inline DWORD g_tss_last[4][kTssSlots]{~0u};

inline DWORD g_samp_last[4][kSampSlots]{~0u};

inline IDirect3DBaseTexture9* g_tex_last[4] = {nullptr, nullptr, nullptr, nullptr};

inline bool g_state_valid = false;

// Sentinel that can never equal a real COM pointer, so the first draw after
// (re)arming always issues every Set* once.


// Sentinel that can never equal a real COM pointer, so the first draw after
// (re)arming always issues every Set* once.
IDirect3DBaseTexture9* const kNoTex =
    reinterpret_cast<IDirect3DBaseTexture9*>(static_cast<uintptr_t>(1));



// RHW vertex produced from the shared gfx::Vertex. Position is window space;
// z is normalized depth (0 near, 1 far) matching the Vulkan backend's clamp.
struct alignas(16) D3dVertex {
  float x, y, z, rhw;
  DWORD diffuse;
  DWORD specular;
  float tu0, tv0, tu1, tv1, tu2, tv2, tu3, tv3;
  // EV-0213: a translated pixel shader reads the fog factor as TEXCOORD7
  // (xps.cpp), so the fixed-function path carries it in texture coordinate
  // set 7; sets 4..6 exist only to make the FVF sets contiguous.
  float t4, t5, t6, fog;
  // EV-align: pad the stride to a multiple of 16. DrawPrimitiveUP hands this
  // stream to d3d9/nvd3dum, whose vertex fetch uses aligned SSE loads; a
  // 56-byte stride plus an unaligned base raised STATUS_DATATYPE_MISALIGNMENT.
  float _pad[2];
};

static_assert(alignof(D3dVertex) == 16, "D3dVertex alignment");

static_assert(sizeof(D3dVertex) == 80, "D3dVertex layout");



constexpr DWORD kFVF = D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_SPECULAR | D3DFVF_TEX8 |
                       D3DFVF_TEXCOORDSIZE2(0) | D3DFVF_TEXCOORDSIZE2(1) |
                       D3DFVF_TEXCOORDSIZE2(2) | D3DFVF_TEXCOORDSIZE2(3) |
                       D3DFVF_TEXCOORDSIZE1(4) | D3DFVF_TEXCOORDSIZE1(5) |
                       D3DFVF_TEXCOORDSIZE1(6) | D3DFVF_TEXCOORDSIZE1(7);



// Sampler state shadow, fed per draw from the guest D3D8 deferred texture
// stage table (D3D_g_DeferredTextureState at 0x375410, 32 dwords per stage).
// Layout per stage (evidence: FUN_00368440 setter, FUN_0036c6e0 flush,
// EV-0194): the deferred dwords follow the Xbox D3DTSS enum.
//   [0..2] = ADDRESSU/V/W raw D3DTADDRESS (deferred dwords 0/1/2)
//   [3]    = MAGFILTER raw (deferred dword 3)
//   [4]    = MINFILTER raw (deferred dword 4)
//   [5]    = MAXANISOTROPY raw (deferred dword 8)
//   [6]    = MIPFILTER raw: 0 NONE, 1 POINT, 2 LINEAR (deferred dword 5)
//   [7]    = LOD bias quantized to NV2A 4.8 (deferred dword 6), float bits
inline uint32_t g_sampler_states[4][8] = {{1, 1, 1, 2, 2, 1, 1, 0},
                                   {1, 1, 1, 2, 2, 1, 1, 0},
                                   {1, 1, 1, 2, 2, 1, 1, 0},
                                   {1, 1, 1, 2, 2, 1, 1, 0}};



// ---------------------------------------------------------------------------
// Xbox pixel combiner -> HLSL ps_3_0 (ported from bf2mc-recomp-OLD xps.cpp).
// The guest's D3DPixelShaderDef (240 bytes at shader_object+0xC) is translated
// to HLSL and compiled with D3DCompile; the result is an IDirect3DPixelShader9
// bound per draw. Handles whose translation fails fall back to the
// fixed-function MODULATE approximation.
// ---------------------------------------------------------------------------

// D3DCompile is not in the Windows SDK headers for our purposes; load it from
// the system d3dcompiler DLLs by hand (same approach as the OLD port).
using D3DCompileProc = HRESULT(WINAPI*)(LPCVOID pSrcData, SIZE_T SrcDataSize,
                                       LPCSTR pSourceName,
                                       const void* pDefines,
                                       void* pInclude,
                                       LPCSTR pEntrypoint, LPCSTR pTarget,
                                       UINT Flags1, UINT Flags2,
                                       void** ppCode, void** ppErrorMsgs);



// D3DAssemble assembles vs_3_0 text (the xvs translator's output) into vertex
// shader bytecode. Same d3dcompiler DLL family as D3DCompile.
using D3DAssembleProc = HRESULT(WINAPI*)(const void* source, SIZE_T size,
                                         LPCSTR file_name, const void* defines,
                                         void* include, UINT flags,
                                         void** code, void** errors);



// Minimal ID3DBlob stand-in: D3DCompile fills a COM object whose vtable we only
// need GetBufferPointer/GetBufferSize/Release from. Rather than declare the
// interface, read the blob through the documented layout is fragile - declare
// the real one locally (d3dcommon.h may not be included for d3d9-only builds).
struct ID3DBlobCompat {
  virtual HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void**) = 0;
  virtual ULONG STDMETHODCALLTYPE AddRef() = 0;
  virtual ULONG STDMETHODCALLTYPE Release() = 0;
  virtual LPVOID STDMETHODCALLTYPE GetBufferPointer() = 0;
  virtual SIZE_T STDMETHODCALLTYPE GetBufferSize() = 0;
};



struct PixelShaderEntry {
  IDirect3DPixelShader9* shader = nullptr;
  bool failed = false;
};

// EV-0202/EV-0203/EV-0208: the compiled pixel shader depends on live hardware
// state as well as the program image - the adjusted texture modes
// (SHADER_STAGE_PROGRAM 0x1E70) decide sampler types and fetches, the texture
// control0 bits (alpha kill/color key) add per-texel checks, and the bound
// texture dimensionality decides the DOT_* fetch shape.
struct PixelShaderKey {
  uint32_t handle = 0;
  uint32_t modes = 0;
  uint32_t control = 0;
  uint32_t dims = 0;
  // EV-0239: hash of the 240-byte D3DPixelShaderDef the translation was built
  // from. The driver recycles resource addresses (EV-0226), so the handle
  // alone does not identify the program.
  uint64_t program_hash = 0;

  bool operator==(const PixelShaderKey& other) const {
    return handle == other.handle && modes == other.modes && control == other.control &&
           dims == other.dims && program_hash == other.program_hash;
  }
};

struct PixelShaderKeyHash {
  size_t operator()(const PixelShaderKey& key) const {
    size_t h = static_cast<size_t>(key.handle) * 0x9E3779B1u;
    h ^= static_cast<size_t>(key.modes) * 0x85EBCA77u;
    h ^= static_cast<size_t>(key.control) * 0xC2B2AE3Du;
    h ^= static_cast<size_t>(key.dims) * 0x9E3779B1u;
    h ^= static_cast<size_t>(key.program_hash) * 0xC2B2AE3Du;
    return h;
  }
};

inline std::unordered_map<PixelShaderKey, PixelShaderEntry, PixelShaderKeyHash> g_pixel_shaders;

inline IDirect3DPixelShader9* g_pending_ps = nullptr;  // shader for the current draw

inline uint32_t g_pending_ps_handle = 0;               // guest handle behind g_pending_ps

inline IDirect3DPixelShader9* g_bound_ps = nullptr;    // last shader set on the device

inline bool g_fvf_disabled = false;                   // a vertex shader+decl is bound

// Translates + compiles one D3DPixelShaderDef. Returns the host shader or
// nullptr (entry.failed marks permanent failure so we do not retry).


// EV-0072 follow-up: the translated ps_3_0 shader reads ps_c0..c15 and ps_fog
// (c16). The bank arrives per draw from the guest D3D8 device state.
inline alignas(16) float g_ps_constants[23][4] = {};
// Shadow of the last constant bank actually pushed to the device; lets draw()
// skip SetPixelShaderConstantF when the guest left the bank unchanged.

// Shadow of the last constant bank actually pushed to the device; lets draw()
// skip SetPixelShaderConstantF when the guest left the bank unchanged.
inline alignas(16) float g_ps_uploaded[23][4] = {};

inline bool g_ps_uploaded_valid = false;



// ---------------------------------------------------------------------------
// GPU vertex-shader path (EV-0177)
//
// The translation layer compiles each guest NV2A program to vs_3_0 assembly
// (xvs.cpp) and describes the packed vertex layout as float4 attribute slots.
// create_vertex_program assembles the text once per guest shader and caches
// the IDirect3DVertexShader9 + IDirect3DVertexDeclaration9 pair; draw_gpu then
// submits the raw packed attributes through DrawPrimitiveUP /
// DrawIndexedPrimitiveUP with the guest's own index buffer - no CPU-side
// vertex shader interpretation at all.
// ---------------------------------------------------------------------------

struct VsProgram {
  IDirect3DVertexShader9* shader = nullptr;
  IDirect3DVertexDeclaration9* decl = nullptr;
};

inline std::unordered_map<uint32_t, VsProgram> g_vs_programs;

inline uint32_t g_vs_program_next = 1;

inline IDirect3DVertexShader9* g_bound_vs = nullptr;

inline IDirect3DVertexDeclaration9* g_bound_decl = nullptr;

// Dynamic vertex/index buffers for the GPU draw path. DrawPrimitiveUP /
// DrawIndexedPrimitiveUP make the driver repackage the user pointer on every
// call; a D3DUSAGE_DYNAMIC|WRITEONLY buffer locked with DISCARD per draw is
// the fast path (same contract OLD's arena buffers used).


// Dynamic vertex/index buffers for the GPU draw path. DrawPrimitiveUP /
// DrawIndexedPrimitiveUP make the driver repackage the user pointer on every
// call; a D3DUSAGE_DYNAMIC|WRITEONLY buffer locked with DISCARD per draw is
// the fast path (same contract OLD's arena buffers used).
inline IDirect3DVertexBuffer9* g_gpu_vb = nullptr;

inline uint32_t g_gpu_vb_size = 0;

inline IDirect3DIndexBuffer9* g_gpu_ib = nullptr;

inline uint32_t g_gpu_ib_size = 0;



// Vertex constant bank: guest NV2A vectors plus the epilogue vectors the
// translator expects at c192/c193 (viewport inverse scale, w-buffer selector)
// and c196..199 (texcoord size reciprocals for linear textures).
inline alignas(16) float g_vs_bank[256][4] = {};

inline uint32_t g_vs_bank_vectors = 0;

inline bool g_vs_bank_dirty = true;


void InvalidateState();

void SetRS(D3DRENDERSTATETYPE state, DWORD value);

void SetTSS(DWORD stage, D3DTEXTURESTAGESTATETYPE type, DWORD value);

void SetSAMP(DWORD stage, D3DSAMPLERSTATETYPE type, DWORD value);

void SetTex(DWORD stage, IDirect3DBaseTexture9* tex);

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

HWND CreateWindowForDevice();

void PumpMessages();

D3dVertex ToD3dVertex(const gfx::Vertex& v, float depth_scale);

D3DBLEND ToD3dBlend(uint32_t factor);

D3DBLENDOP ToD3dBlendOp(uint32_t equation);

D3DCMPFUNC ToD3dCmpFunc(uint32_t func);

void ApplyPipelineState(const gfx::PipelineState& s);

IDirect3DBaseTexture9* ResolveTexture(uint32_t key);

D3DTEXTUREADDRESS ToD3dAddress(uint32_t value);

D3DTEXTUREFILTERTYPE ToD3dFilter(uint32_t value);

D3DTEXTUREFILTERTYPE ToD3dMinFilter(uint32_t value);

D3DTEXTUREFILTERTYPE ToD3dMipFilter(uint32_t value);

void ApplyTextureStages(const uint32_t texture_keys[4]);

void ReleaseTarget(Target* t);

bool CreateTarget(Target* t, uint32_t w, uint32_t h, D3DFORMAT format);

bool EnsureScene();

void BindTarget(uint32_t key, uint32_t w, uint32_t h);

// EV-0209: guest scissor (NV2A surface clip) in render-target pixels; width 0
// means the whole target. Applied by PrepareDraw after the target bind.
inline uint32_t g_scissor_x = 0;

inline uint32_t g_scissor_y = 0;

inline uint32_t g_scissor_w = 0;

inline uint32_t g_scissor_h = 0;

inline bool g_scissor_enabled = false;

void set_scissor(uint32_t x, uint32_t y, uint32_t w, uint32_t h);

D3DCompileProc LoadShaderCompiler();

D3DAssembleProc LoadShaderAssembler();

IDirect3DPixelShader9* CompilePixelShader(uint32_t handle, const uint8_t* program);

void bind_pixel_shader(uint32_t handle, uint32_t texture_modes, uint32_t texture_control,
                       uint32_t texture_dims, const uint8_t* program);

void set_pixel_constants(const float bank[23][4]);

void set_sampler_states(const uint32_t states[4][8]);

bool init(uint32_t width, uint32_t height, bool vsync);

bool ready();

// EV-0230: one ordered clear for the guest's D3D8/nv097 clear paths. `bits` is
// kClearTarget/kClearDepth/kClearStencil; the target is bound first, so a clear
// issued while the guest already switched targets lands on the new surface and
// takes effect in pushbuffer order like the hardware.
void clear_surface(uint32_t target_key, uint32_t bits, uint32_t argb, float z,
                   uint32_t stencil);

uint32_t MipLevelCount(uint32_t width, uint32_t height);

void DownsampleLevel(const uint8_t* src, uint32_t sw, uint32_t sh, uint8_t* dst,
                     uint32_t dw, uint32_t dh);

bool texture(uint32_t key, uint32_t width, uint32_t height, const uint8_t* rgba,
             size_t size, bool replace);

bool has_texture(uint32_t key);

bool PrepareDraw(const uint32_t texture_keys[4], const gfx::PipelineState& state,
                 uint32_t target_key, uint32_t target_width, uint32_t target_height);

void draw(const uint32_t texture_keys[4], const gfx::Vertex* vertices, uint32_t count,
          const gfx::PipelineState& state, const gfx::CombinerState& combiner,
          uint32_t target_key, uint32_t target_width, uint32_t target_height);

bool EnsureGpuVertexBuffer(uint32_t bytes);

bool EnsureGpuIndexBuffer(uint32_t bytes);

D3DDECLUSAGE ToD3dUsage(uint32_t usage);

uint32_t create_vertex_program(const char* assembly, const VsElement* elements,
                               uint32_t element_count);

void set_vertex_constants(const float* bank, uint32_t vectors);

void draw_gpu(uint32_t program_token, const void* vertices, uint32_t stride,
              uint32_t vertex_count, const uint16_t* indices, uint32_t index_count,
              uint32_t prim, const uint32_t texture_keys[4],
              const gfx::PipelineState& state, const gfx::CombinerState& combiner,
              uint32_t target_key, uint32_t target_width, uint32_t target_height);

bool ensure_target(uint32_t target_key, uint32_t width, uint32_t height);

bool alias_texture(uint32_t texture_key, uint32_t target_key);

bool target_size(uint32_t target_key, uint32_t* width, uint32_t* height);

bool set_front_buffer(uint32_t target_key);

uint32_t front_buffer_key();


void present();

void enable_renderdoc(bool);

void capture_frame(uint32_t);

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

// Pass tracer (BF2MC_PASS_TRACE=1): per-frame histogram of draws keyed by
// (target, pixel shader, vertex program). Reconstructs the guest's render-pass
// list at code level - which targets each pass draws into and with which
// shaders - without screenshots.
struct PassKey {
  uint32_t target;
  uint32_t ps;        // guest pixel-shader handle (0 = fixed function)
  uint32_t vs_prog;   // guest vertex-program token (0 = FVF/software path)
  uint32_t kind;
  bool operator<(const PassKey& o) const {
    return std::tie(target, ps, vs_prog, kind) <
           std::tie(o.target, o.ps, o.vs_prog, o.kind);
  }
  bool operator==(const PassKey& o) const {
    return target == o.target && ps == o.ps && vs_prog == o.vs_prog &&
           kind == o.kind;
  }
};
inline std::map<PassKey, uint32_t> g_pass_counts;
inline std::vector<PassKey> g_pass_seq;   // ordered pass-start transitions
inline PassKey g_pass_last{};
inline bool g_pass_last_valid = false;
inline uint64_t g_pass_frame = ~0ull;
inline bool g_pass_trace = false;

void TracePass(uint32_t target_key, uint32_t vs_prog, bool gpu);

void DumpPasses();

}  // namespace gfxd3d9
