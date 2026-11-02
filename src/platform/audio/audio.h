#pragma once

#include <cstdint>

namespace audio {

using RenderFn = void (*)(float* out, uint32_t frames, uint32_t channels, uint32_t rate);

constexpr uint32_t kRate = 48000;
constexpr uint32_t kChannels = 6;
constexpr uint32_t kQuantumMs = 10;

bool start(RenderFn render);
void shutdown();

bool ready();
const char* device_name();
uint32_t rate();
uint32_t channels();

uint64_t frames_rendered();
uint32_t underruns();
double rms_last();

}
