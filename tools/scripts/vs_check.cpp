// Offline harness: translates one NV2A vertex program blob (as found in the
// game's .ark/.viv archives) through xvs::translate and assembles the emitted
// vs_3_0 text with D3DAssemble. No game process is involved.
//
// usage: vs_check.exe <blob.bin> [--print]
//   blob.bin: 4-byte header {count << 16 | 0x2078} followed by count tokens.
// exit: 0 translate + assemble ok, 1 failure, 2 usage/IO error.

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "runtime/guest_memory.h"
#include "runtime/hle/xvs.h"

// xvs.cpp only needs the VirtualQuery wrapper; the real runtime implements it
// in mmio.cpp with call-site statistics, which are irrelevant here.
namespace guest {
size_t query_memory_info(void* address, void* mbi, size_t len) {
    return VirtualQuery(address, static_cast<PMEMORY_BASIC_INFORMATION>(mbi), len);
}
}  // namespace guest

namespace {

constexpr uint32_t kObjectAddress = 0x20000000u;
constexpr uint32_t kScratchSize = 0x10000u;
constexpr uint32_t kObjectHeader = 0x10u;
constexpr uint32_t kInputBase = 0x10u;
constexpr uint32_t kInputCount = 16;
constexpr uint32_t kProgramBase = 0x114u;

using D3DAssembleProc = HRESULT(WINAPI*)(LPCSTR source, SIZE_T size, LPCSTR filename,
                                         const void* defines, void* include, UINT flags,
                                         void** shader, void** errors);

struct BlobCompat {
    void** vtable;
    void* GetBufferPointer(void) {
        using Fn = void*(WINAPI*)(void*);
        return reinterpret_cast<Fn>(vtable[3])(this);
    }
    size_t GetBufferSize(void) {
        using Fn = size_t(WINAPI*)(void*);
        return reinterpret_cast<Fn>(vtable[4])(this);
    }
    void Release(void) {
        using Fn = unsigned long(WINAPI*)(void*);
        reinterpret_cast<Fn>(vtable[2])(this);
    }
};

D3DAssembleProc LoadAssembler() {
    HMODULE module = LoadLibraryA("d3dcompiler_47.dll");
    if (module == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<D3DAssembleProc>(GetProcAddress(module, "D3DAssemble"));
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: vs_check <blob.bin> [--print]\n");
        return 2;
    }
    const bool want_print = argc > 2 && std::strcmp(argv[2], "--print") == 0;

    FILE* file = std::fopen(argv[1], "rb");
    if (file == nullptr) {
        std::fprintf(stderr, "cannot open %s\n", argv[1]);
        return 2;
    }
    std::fseek(file, 0, SEEK_END);
    const long size = std::ftell(file);
    std::fseek(file, 0, SEEK_SET);
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    if (std::fread(bytes.data(), 1, bytes.size(), file) != bytes.size() || size < 8) {
        std::fclose(file);
        std::fprintf(stderr, "cannot read %s\n", argv[1]);
        return 2;
    }
    std::fclose(file);

    uint32_t header = 0;
    std::memcpy(&header, bytes.data(), 4);
    if ((header & 0xFFFF) != 0x2078) {
        std::fprintf(stderr, "not a 0x2078 program\n");
        return 2;
    }
    const uint32_t tokens = header >> 16;
    if (bytes.size() < 4 + 4ull * tokens * 4) {
        std::fprintf(stderr, "blob is truncated\n");
        return 2;
    }

    void* arena = VirtualAlloc(reinterpret_cast<void*>(static_cast<uintptr_t>(kObjectAddress)),
                               kScratchSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (arena == nullptr) {
        std::fprintf(stderr, "cannot map the guest window\n");
        return 2;
    }
    auto* object = static_cast<uint8_t*>(arena);
    auto* header_dwords = reinterpret_cast<uint32_t*>(object);
    header_dwords[0] = 1;
    header_dwords[1] = 0;
    header_dwords[2] = 0;
    header_dwords[3] = 1 + 4 * tokens;
    for (uint32_t index = 0; index < kInputCount; ++index) {
        auto* slot = reinterpret_cast<uint32_t*>(object + kInputBase + index * 16);
        slot[0] = 0;
        slot[1] = 0;
        slot[2] = 0;
        slot[3] = 0x02;
    }
    auto* upload = reinterpret_cast<uint32_t*>(object + kProgramBase);
    uint32_t remaining = 1 + 4 * tokens;
    uint32_t written = 0;
    uint32_t program_dword = 0;
    while (remaining != 0) {
        const uint32_t chunk = remaining > 128 ? 128 : remaining;
        upload[written] = (chunk << 18) | 0xB00;
        std::memcpy(&upload[written + 1], bytes.data() + 4 + 4ull * program_dword,
                    static_cast<size_t>(chunk) * 4);
        written += 1 + chunk;
        program_dword += chunk;
        remaining -= chunk;
    }

    xvs::Translation translation;
    if (!xvs::translate(kObjectAddress, translation)) {
        std::fprintf(stderr, "[vs_check] translate failed: %s\n", translation.error.c_str());
        return 1;
    }
    if (want_print) {
        std::fwrite(translation.assembly.data(), 1, translation.assembly.size(), stdout);
    }

    const D3DAssembleProc assembler = LoadAssembler();
    if (assembler == nullptr) {
        std::fprintf(stderr, "[vs_check] D3DAssemble unavailable\n");
        return 2;
    }
    BlobCompat* code = nullptr;
    BlobCompat* errors = nullptr;
    const HRESULT hr = assembler(translation.assembly.c_str(), translation.assembly.size(),
                                 "vs_corpus", nullptr, nullptr, 0,
                                 reinterpret_cast<void**>(&code),
                                 reinterpret_cast<void**>(&errors));
    if (errors != nullptr) {
        if (FAILED(hr)) {
            std::fprintf(stderr, "[vs_check] %s\n",
                         static_cast<const char*>(errors->GetBufferPointer()));
        }
        errors->Release();
    }
    if (FAILED(hr) || code == nullptr) {
        std::fprintf(stderr, "[vs_check] assemble failed hr=%08lX\n", hr);
        return 1;
    }
    code->Release();
    return 0;
}
