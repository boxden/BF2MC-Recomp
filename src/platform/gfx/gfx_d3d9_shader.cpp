#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


D3DCompileProc LoadShaderCompiler() {
  static D3DCompileProc compiler = [] {
    const char* const candidates[] = {"d3dcompiler_47.dll", "d3dcompiler_46.dll",
                                      "d3dcompiler_43.dll", "d3dcompiler_42.dll",
                                      "d3dcompiler_41.dll"};
    for (const char* name : candidates) {
      HMODULE module = LoadLibraryA(name);
      if (module == nullptr) {
        continue;
      }
      auto entry = reinterpret_cast<D3DCompileProc>(GetProcAddress(module, "D3DCompile"));
      if (entry != nullptr) {
        return entry;
      }
      FreeLibrary(module);
    }
    return static_cast<D3DCompileProc>(nullptr);
  }();
  return compiler;
}

// D3DAssemble assembles vs_3_0 text (the xvs translator's output) into vertex
// shader bytecode. Same d3dcompiler DLL family as D3DCompile.


D3DAssembleProc LoadShaderAssembler() {
  static D3DAssembleProc assembler = [] {
    const char* const candidates[] = {"d3dcompiler_47.dll", "d3dcompiler_46.dll",
                                      "d3dcompiler_43.dll", "d3dcompiler_42.dll",
                                      "d3dcompiler_41.dll"};
    for (const char* name : candidates) {
      HMODULE module = LoadLibraryA(name);
      if (module == nullptr) {
        continue;
      }
      auto entry = reinterpret_cast<D3DAssembleProc>(GetProcAddress(module, "D3DAssemble"));
      if (entry != nullptr) {
        return entry;
      }
      FreeLibrary(module);
    }
    return static_cast<D3DAssembleProc>(nullptr);
  }();
  return assembler;
}

// Minimal ID3DBlob stand-in: D3DCompile fills a COM object whose vtable we only
// need GetBufferPointer/GetBufferSize/Release from. Rather than declare the
// interface, read the blob through the documented layout is fragile - declare
// the real one locally (d3dcommon.h may not be included for d3d9-only builds).


// Translates + compiles one D3DPixelShaderDef. Returns the host shader or
// nullptr (entry.failed marks permanent failure so we do not retry).
IDirect3DPixelShader9* CompilePixelShader(uint32_t handle, uint32_t texture_modes,
                                          uint32_t texture_control, uint32_t texture_dims,
                                          const uint8_t* program) {
  // EV-0202/EV-0203/EV-0208: the compiled shader depends on the live
  // texture-mode, texture-control and bound-texture dimensions as well as the
  // program image; keying the cache on the handle alone would keep a 2D
  // variant after a cube map gets bound.
  // EV-0239: the driver recycles resource addresses, so the program image is
  // part of the key too - a recycled handle can carry a different definition.
  uint64_t program_hash = 0;
  if (program != nullptr) {
    program_hash = 1469598103934665603ull;
    for (uint32_t i = 0; i < xps::kProgramSize; ++i) {
      program_hash = (program_hash ^ program[i]) * 1099511628211ull;
    }
    if (program_hash == 0) {
      program_hash = 1;
    }
  }
  const PixelShaderKey cache_key{handle, texture_modes, texture_control, texture_dims,
                                 program_hash};
  auto it = g_pixel_shaders.find(cache_key);
  if (it != g_pixel_shaders.end()) {
    return it->second.shader;
  }
  PixelShaderEntry entry{};
  xps::Translation translation;
  const D3DCompileProc compiler = LoadShaderCompiler();
  if (program == nullptr || compiler == nullptr ||
      !xps::translate(program, translation, texture_modes, texture_control, texture_dims)) {
    entry.failed = true;
    g_pixel_shaders[cache_key] = entry;
    return nullptr;
  }
  // TEMP-DIAG: BF2MC_DUMP_PS=<handle hex or "all"> writes the raw 240-byte
  // D3DPixelShaderDef plus the translated HLSL, so the combiner ops can be
  // audited against the guest program byte for byte.
  static const char* const dump_ps_env = std::getenv("BF2MC_DUMP_PS");
  if (dump_ps_env != nullptr) {
    const bool want = std::strcmp(dump_ps_env, "all") == 0 ||
                      std::strtoul(dump_ps_env, nullptr, 16) == handle;
    if (want) {
      char path[64];
      std::snprintf(path, sizeof(path), "ps_%08X.hlsl", handle);
      if (FILE* f = std::fopen(path, "wb")) {
        std::fwrite(translation.source.data(), 1, translation.source.size(), f);
        std::fclose(f);
      }
      std::snprintf(path, sizeof(path), "ps_%08X.bin", handle);
      if (FILE* f = std::fopen(path, "wb")) {
        std::fwrite(program, 1, xps::kProgramSize, f);
        std::fclose(f);
      }
    }
  }
  ID3DBlobCompat* code = nullptr;
  ID3DBlobCompat* errors = nullptr;
  const HRESULT hr = compiler(translation.source.data(), translation.source.size(),
                              "ps_3_0", nullptr, nullptr, "ps_main", "ps_3_0",
                              0, 0, reinterpret_cast<void**>(&code),
                              reinterpret_cast<void**>(&errors));
  if (errors != nullptr) {
    errors->Release();
  }
  if (FAILED(hr) || code == nullptr) {
    entry.failed = true;
    std::fprintf(stderr, "[gfxd3d9] pixel shader %08X modes=%05X compile failed hr=%08lX\n",
                 handle, texture_modes & 0xFFFFFu, hr);
    g_pixel_shaders[cache_key] = entry;
    return nullptr;
  }
  const HRESULT create_hr = g_dev->CreatePixelShader(
      static_cast<const DWORD*>(code->GetBufferPointer()), &entry.shader);
  code->Release();
  if (FAILED(create_hr) || entry.shader == nullptr) {
    entry.failed = true;
    std::fprintf(stderr, "[gfxd3d9] pixel shader %08X CreatePixelShader hr=%08lX\n", handle,
                 create_hr);
  } else {
    std::fprintf(stderr, "[gfxd3d9] pixel shader %08X modes=%05X -> ps_3_0 (%u stages)\n",
                 handle, texture_modes & 0xFFFFFu, translation.stages);
  }
  g_pixel_shaders[cache_key] = entry;
  return entry.shader;
}


// Selects the pixel shader for the upcoming draw. `handle` is the guest
// D3D8 pixel-shader handle (0 = fixed function); `program` is the 240-byte
// D3DPixelShaderDef read from guest memory, or nullptr when unreadable.


// Selects the pixel shader for the upcoming draw. `handle` is the guest
// D3D8 pixel-shader handle (0 ); `program` is the 240-byte
// D3DPixelShaderDef read from guest memory, or nullptr when unreadable.
void bind_pixel_shader(uint32_t handle, uint32_t texture_modes, uint32_t texture_control,
                       uint32_t texture_dims, const uint8_t* program) {
  g_pending_ps = nullptr;
  g_pending_ps_handle = handle;
  if (handle == 0 || g_dev == nullptr) {
    return;
  }
  g_pending_ps =
      CompilePixelShader(handle, texture_modes, texture_control, texture_dims, program);
}

// EV-0072 follow-up: the translated ps_3_0 shader reads ps_c0..c15 and ps_fog
// (c16). The bank arrives per draw from the guest D3D8 device state.


void set_pixel_constants(const float bank[23][4]) {
  std::memcpy(g_ps_constants, bank, sizeof(g_ps_constants));
}



void set_sampler_states(const uint32_t states[4][8]) {
  std::memcpy(g_sampler_states, states, sizeof(g_sampler_states));
}



D3DDECLUSAGE ToD3dUsage(uint32_t usage) {
  switch (usage) {
    case 0: return D3DDECLUSAGE_POSITION;
    case 2: return D3DDECLUSAGE_COLOR;
    default: return D3DDECLUSAGE_TEXCOORD;
  }
}



uint32_t create_vertex_program(const char* assembly, const VsElement* elements,
                               uint32_t element_count) {
  if (g_dev == nullptr || assembly == nullptr) {
    return 0;
  }
  const D3DAssembleProc assembler = LoadShaderAssembler();
  if (assembler == nullptr) {
    std::fprintf(stderr, "[gfxd3d9] D3DAssemble unavailable\n");
    return 0;
  }
  ID3DBlobCompat* code = nullptr;
  ID3DBlobCompat* errors = nullptr;
  const HRESULT hr = assembler(assembly, std::strlen(assembly), "vs_3_0", nullptr,
                               nullptr, 0, reinterpret_cast<void**>(&code),
                               reinterpret_cast<void**>(&errors));
  if (errors != nullptr) {
    errors->Release();
  }
  if (FAILED(hr) || code == nullptr) {
    std::fprintf(stderr, "[gfxd3d9] vs_3_0 assemble failed hr=%08lX\n", hr);
    return 0;
  }
  VsProgram program;
  const HRESULT shader_hr = g_dev->CreateVertexShader(
      static_cast<const DWORD*>(code->GetBufferPointer()), &program.shader);
  code->Release();
  if (FAILED(shader_hr) || program.shader == nullptr) {
    std::fprintf(stderr, "[gfxd3d9] CreateVertexShader failed hr=%08lX\n", shader_hr);
    return 0;
  }
  // Packed layout: every attribute is a float4; the element offset/usage come
  // straight from the translation's input-slot assignment.
  std::vector<D3DVERTEXELEMENT9> decl;
  decl.reserve(element_count + 1);
  for (uint32_t i = 0; i < element_count; ++i) {
    D3DVERTEXELEMENT9 e{};
    e.Stream = 0;
    e.Offset = static_cast<WORD>(elements[i].offset);
    e.Type = D3DDECLTYPE_FLOAT4;
    e.Method = D3DDECLMETHOD_DEFAULT;
    e.Usage = static_cast<BYTE>(ToD3dUsage(elements[i].usage));
    e.UsageIndex = static_cast<BYTE>(elements[i].usage_index);
    decl.push_back(e);
  }
  D3DVERTEXELEMENT9 end{};
  end.Stream = 0xFF;
  end.Type = D3DDECLTYPE_UNUSED;
  decl.push_back(end);
  const HRESULT decl_hr =
      g_dev->CreateVertexDeclaration(decl.data(), &program.decl);
  if (FAILED(decl_hr) || program.decl == nullptr) {
    std::fprintf(stderr, "[gfxd3d9] CreateVertexDeclaration failed hr=%08lX\n",
                 decl_hr);
    // TEMP-DIAG: probe whether a one-element declaration is accepted at all -
    // separates a malformed element set from a device-level rejection.
    {
      D3DVERTEXELEMENT9 probe[2] = {};
      probe[0].Stream = 0;
      probe[0].Offset = 0;
      probe[0].Type = D3DDECLTYPE_FLOAT4;
      probe[0].Method = D3DDECLMETHOD_DEFAULT;
      probe[0].Usage = D3DDECLUSAGE_POSITION;
      probe[0].UsageIndex = 0;
      probe[1].Stream = 0xFF;
      probe[1].Type = D3DDECLTYPE_UNUSED;
      IDirect3DVertexDeclaration9* test = nullptr;
      const HRESULT probe_hr = g_dev->CreateVertexDeclaration(probe, &test);
      std::fprintf(stderr, "[gfxd3d9]   probe single-element decl hr=%08lX\n",
                   probe_hr);
      if (test != nullptr) {
        test->Release();
      }
    }
    for (const D3DVERTEXELEMENT9& e : decl) {
      if (e.Stream == 0xFF) {
        break;
      }
      std::fprintf(stderr,
                   "[gfxd3d9]   element stream=%u offset=%u type=%u usage=%u "
                   "index=%u\n",
                   e.Stream, e.Offset, e.Type, e.Usage, e.UsageIndex);
    }
    program.shader->Release();
    return 0;
  }
  const uint32_t token = g_vs_program_next++;
  g_vs_programs[token] = program;
  return token;
}



void set_vertex_constants(const float* bank, uint32_t vectors) {
  const uint32_t n = vectors > 256 ? 256 : vectors;
  if (bank != nullptr && n != 0) {
    std::memcpy(g_vs_bank, bank, n * 4 * sizeof(float));
  }
  g_vs_bank_vectors = n;
  g_vs_bank_dirty = true;
}


}  // namespace gfxd3d9
