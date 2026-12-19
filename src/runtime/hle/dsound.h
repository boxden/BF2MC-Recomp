#pragma once

#include <cstdint>

// M5 DirectSound hook layer. Addresses, signatures and the game's call sites are
// recorded as EV-0047 in source_code/00_index/EVIDENCE.md; the write-up is
// source_code/06_recomp/dsound.md.
//
// The game links the XDK DSOUND library statically and calls its flat exports
// directly; the section is bypassed entirely by patching those 22 entry points.
// Buffers are decoded into host PCM and mixed by platform/audio (WASAPI).
namespace dsound {

bool install();

struct Stats {
  uint32_t create_calls = 0;
  uint32_t create_buffer_calls = 0;
  uint32_t sound_buffer_calls = 0;
  uint32_t buffers_created = 0;
  uint32_t adpcm_buffers = 0;
  uint32_t pcm_buffers = 0;
  uint32_t upload_calls = 0;
  uint64_t upload_bytes = 0;
  uint32_t play_calls = 0;
  uint32_t stop_calls = 0;
  uint32_t pause_calls = 0;
  uint32_t position_calls = 0;
  uint32_t setpos_calls = 0;
  uint32_t status_calls = 0;
  uint32_t release_calls = 0;
  uint32_t mixbin_calls = 0;
  uint32_t active_buffers = 0;
};

Stats& stats();

// Mixer entry point handed to the WASAPI sink.
void render(float* out, uint32_t frames, uint32_t channels, uint32_t rate);

}  // namespace dsound
