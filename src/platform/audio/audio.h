#pragma once

#include <windows.h>

#include <cstdint>

// WASAPI output sink for the M5 DirectSound HLE.
//
// The sink requests 48 kHz / 6-channel / float from the audio engine and lets
// AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM adapt it to the device mix format (EV-0047).
// When the engine refuses that format, the device mix format is used instead and
// the mixer renders at that rate/channel count.
namespace audio {

using RenderFn = void (*)(float* out, uint32_t frames, uint32_t channels, uint32_t rate);

constexpr uint32_t kRate = 48000;
constexpr uint32_t kChannels = 6;   // 5.1: FL, FR, FC, LFE, BL, BR
constexpr uint32_t kQuantumMs = 10;

// Opens the default render endpoint and starts the mixing thread. Returns true
// when the endpoint is running; false leaves the process silent but alive.
bool start(RenderFn render);
void shutdown();

bool ready();
void set_muted(bool muted);
void set_window_handle(HWND hwnd);
const char* device_name();
uint32_t rate();
uint32_t channels();

uint64_t frames_rendered();
uint32_t underruns();
double rms_last();

}  // namespace audio
