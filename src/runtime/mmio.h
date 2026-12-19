#pragma once

#include <windows.h>
#include <cstdint>

namespace mmio {

// EV-0027: the Xbox MMIO aperture (0xFD000000..0xFEFFFFFF) is above the 4 GB/2 GB
// user-mode limit of a Win32 process, so it cannot be VirtualAlloc'd. Guest accesses
// fault and are emulated here instead.
bool in_range(uint32_t va);

// Emulates one faulting guest instruction accessing the aperture.
// Returns true when the instruction was recognised, emulated and Eip advanced.
// `write_access` is EXCEPTION_INFORMATION[0].
bool handle_fault(CONTEXT* context, uint32_t fault_va, bool write_access);

}  // namespace mmio
