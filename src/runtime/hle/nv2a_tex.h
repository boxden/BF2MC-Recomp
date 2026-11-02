#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace nv2a_tex {

bool decode(uint32_t object_va, uint32_t* width, uint32_t* height, std::vector<uint8_t>* rgba, char* reason,
			size_t reason_size);

}
