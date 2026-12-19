#pragma once

#include <cstdint>
#include <windows.h>

// Vectored exception handler: guest fault reporting, coverage/mission traps,
// MMIO and privileged-instruction emulation, lazy stack commit (split from
// main.cpp; EV-0034/EV-0149/EV-0150/EV-0151/EV-0156).
namespace fault {

// Stop-at-main is only the boot smoke test when --run-main was not passed.
// Coverage traps (runtime/coverage.cpp) also put INT3 at this VA.
constexpr uint32_t kMainXapiStartup = 0x00011080u;

void set_stop_at_main(bool enable);
ULONG install();

}  // namespace fault
