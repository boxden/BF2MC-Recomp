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

}
