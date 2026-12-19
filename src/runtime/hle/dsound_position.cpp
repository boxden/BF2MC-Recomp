// DirectSound HLE - play-position clock: loop clamp, fallback advance, sink start (split from dsound.cpp, EV-0047).
#include "runtime/hle/dsound_internal.h"

namespace dsound {
namespace detail {

// Wraps the fractional play position at the loop end (looping) or stops at the
// end of the buffer. `limit` is the end of the audible region.
void ClampPosition(Buffer& b) {
  const double end = b.looping ? b.loop_end : static_cast<double>(b.frames);
  if (end <= 0.0) {
    b.playing = false;
    b.pos = 0.0;
    return;
  }
  if (b.pos < end) {
    return;
  }
  if (!b.looping) {
    b.playing = false;
    b.pos = end;
    return;
  }
  const double span = end - b.loop_start;
  if (span <= 0.0) {
    b.pos = 0.0;
    return;
  }
  b.pos = b.loop_start + std::fmod(b.pos - end, span);
}


// Fallback clock: with no output device the mixer never runs, but the game
// polls GetStatus/GetCurrentPosition and would otherwise wait forever.
void AdvanceFallbackLocked(uint64_t now) {
  if (g_sink_ok) {
    return;
  }
  for (auto& entry : g_buffers) {
    Buffer& b = *entry.second;
    const uint64_t last = b.last_tick;
    b.last_tick = now;
    if (!b.playing || b.paused || b.frames == 0) {
      continue;
    }
    const double freq = b.frequency != 0 ? b.frequency : b.rate;
    const double dt = static_cast<double>(now - last) / 1000.0;
    b.pos += dt * (freq != 0 ? freq : 48000.0);
    ClampPosition(b);
  }
}


void EnsureSink() {
  if (g_sink_started) {
    return;
  }
  g_sink_started = true;
  g_sink_ok = audio::start(&dsound::render);
}
}  // namespace detail
}  // namespace dsound
