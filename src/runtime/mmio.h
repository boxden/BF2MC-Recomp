#pragma once

#include <windows.h>

#include <cstdint>

namespace mmio {

bool in_range(uint32_t va);
bool handle_fault(CONTEXT* context, uint32_t fault_va, bool write_access);

}
