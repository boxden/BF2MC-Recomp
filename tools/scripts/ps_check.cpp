// Offline harness: translates one 240-byte D3DPixelShaderDef (as stored in
// the game's archives) through xps::translate and prints the generated HLSL.
// The caller compiles it with D3DCompile ps_3_0. No game process is involved.
//
// usage: ps_check.exe <def.bin> [texture-modes-hex] [texture-control-hex]
//                     [texture-dims-hex]
//   dims: 2 bits per stage, 0 = 2D, 1 = cube map, 2 = volume; omitted means
//   "derive from the texture mode". 
// exit: 0 ok (HLSL on stdout), 1 translation failure, 2 usage/IO error.

#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include "platform/gfx/xps.h"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: ps_check <def.bin> [modes] [control]\n");
        return 2;
    }
    FILE* file = std::fopen(argv[1], "rb");
    if (file == nullptr) {
        std::fprintf(stderr, "cannot open %s\n", argv[1]);
        return 2;
    }
    uint8_t program[xps::kProgramSize];
    const size_t read = std::fread(program, 1, sizeof(program), file);
    std::fclose(file);
    if (read != sizeof(program)) {
        std::fprintf(stderr, "%s is not a %u-byte program\n", argv[1],
                     xps::kProgramSize);
        return 2;
    }
    const uint32_t modes =
        argc > 2 ? static_cast<uint32_t>(std::strtoul(argv[2], nullptr, 16))
                 : xps::kTextureModesFromProgram;
    const uint32_t control =
        argc > 3 ? static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 16)) : 0u;
    const uint32_t dims =
        argc > 4 ? static_cast<uint32_t>(std::strtoul(argv[4], nullptr, 16))
                 : xps::kTextureDimsUnknown;
    xps::Translation translation;
    if (!xps::translate(program, translation, modes, control, dims)) {
        std::fprintf(stderr, "translate failed: %s\n", translation.error.c_str());
        return 1;
    }
    std::fwrite(translation.source.data(), 1, translation.source.size(), stdout);
    return 0;
}
