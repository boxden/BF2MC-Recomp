#pragma once

#include <windows.h>

namespace portio {

// EV-0034: the Xbox kernel runs title code with EFLAGS.IOPL=3, so the XDK
// libraries execute real x86 port I/O (the D3D section selects a PCI bus with
// `out 0x80C0, al` right before every HalReadWritePCISpace call, site 0x36B299).
// A Win32 process runs at IOPL=0, so those instructions raise
// STATUS_PRIVILEGED_INSTRUCTION (0xC0000096). handle_privileged emulates them.
//
// Returns true when the instruction at context->Eip was emulated and EIP was
// advanced; false leaves the exception for the caller to report.
bool handle_privileged(CONTEXT* context);

}  // namespace portio
