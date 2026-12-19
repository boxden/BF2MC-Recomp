// M6 XInput HLE boundary. The game calls the statically linked XInput API in
// the XPP section (EV-0048), so redirecting those seven entry points is enough
// to feed a host controller into the engine. XInitDevices (0x3BF950) stays
// native: it only initialises the XPP device tables and never reaches USB.
#pragma once

#include <cstdint>

namespace xinput {

bool install();

struct Stats {
  uint32_t get_devices_calls;
  uint32_t device_changes_calls;
  uint32_t open_calls;
  uint32_t close_calls;
  uint32_t capabilities_calls;
  uint32_t get_state_calls;
  uint32_t set_state_calls;
  uint32_t invalid_handles;
  uint32_t disconnected_reads;
  uint32_t button_logs;
};
Stats& stats();

}  // namespace xinput
