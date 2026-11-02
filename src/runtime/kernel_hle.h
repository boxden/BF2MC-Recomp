#pragma once

#include <cstdint>
#include <string>

namespace hle {

bool init();
bool is_data(uint32_t ordinal);
const char* name(uint32_t ordinal);
uint32_t notifications_object();
uint32_t nothing_stub();
uint32_t live_threads();
void bind_slot(uint32_t slot_va, uint32_t ordinal);
void set_image_file_name(const std::string& name);
void start_sampler(uint32_t interval_ms);
void dump_guest_threads();
void thread_finished();
void thread_started();
void report_samples();
void print_summary();
void stop_sampler();

struct Stats {
	uint32_t thunks_bound;
	uint32_t data_exports;
	uint32_t calls;
	uint32_t unknown_calls;
};
Stats& stats();

}
