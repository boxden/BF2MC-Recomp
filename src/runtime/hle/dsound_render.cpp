// DirectSound HLE - mixer render() for the WASAPI sink (split from dsound.cpp, EV-0047).
#include "runtime/hle/dsound_internal.h"

namespace dsound {
using namespace detail;

void render(float* out, uint32_t frames, uint32_t out_channels, uint32_t out_rate) {
  if (frames == 0 || out_channels == 0) {
    return;
  }
  if (out_channels > 8) {
    out_channels = 8;
  }
  std::fill(out, out + static_cast<size_t>(frames) * out_channels, 0.0f);
  uint32_t mixed = 0;
  double max_pos_delta = 0.0;
  std::lock_guard<std::mutex> lock(g_mutex);
  for (auto& entry : g_buffers) {
    Buffer& b = *entry.second;
    if (!b.playing || b.paused || b.frames == 0 ||
        (b.src_va == 0 && b.pcm.empty())) {
      continue;
    }
    ++mixed;
    const double pos_before = b.pos;
    const uint32_t src_ch = std::min<uint32_t>(b.channels, 6);
    if (src_ch == 0) {
      continue;
    }
    double gains[6][8];
    BuildGains(b, out_channels, gains);

    const double src_rate = b.rate != 0 ? b.rate : 48000.0;
    const double freq = b.frequency != 0 ? b.frequency : src_rate;
    const double step = freq / static_cast<double>(out_rate);
    const double loop_end = b.looping ? b.loop_end : static_cast<double>(b.frames);
    if (loop_end <= 0.0) {
      b.playing = false;
      continue;
    }

    double pos = b.pos;
    for (uint32_t f = 0; f < frames; ++f) {
      if (pos >= loop_end) {
        if (!b.looping) {
          b.playing = false;
          pos = loop_end;
          break;
        }
        const double span = loop_end - b.loop_start;
        pos = span > 0.0 ? b.loop_start + std::fmod(pos - loop_end, span) : 0.0;
      }
      const uint64_t i0 = static_cast<uint64_t>(pos);
      const double frac = pos - static_cast<double>(i0);
      uint64_t i1 = i0 + 1;
      if (i1 >= b.frames) {
        i1 = b.looping ? static_cast<uint64_t>(b.loop_start) : b.frames - 1;
      }
      for (uint32_t c = 0; c < src_ch; ++c) {
        const double sample =
            (static_cast<double>(SampleAt(b, i0, c)) +
             (static_cast<double>(SampleAt(b, i1, c)) -
              static_cast<double>(SampleAt(b, i0, c))) * frac) *
            kLinearScale;
        if (sample == 0.0) {
          continue;
        }
        for (uint32_t o = 0; o < out_channels; ++o) {
          const double g = gains[c][o];
          if (g != 0.0) {
            out[static_cast<size_t>(f) * out_channels + o] +=
                static_cast<float>(sample * g);
          }
        }
      }
      pos += step;
    }
    b.pos = pos;
    if (!b.playing) {
      b.pos = loop_end;
    }
    const double d = b.pos - pos_before;
    if (d > max_pos_delta) {
      max_pos_delta = d;
    }
  }
  static uint32_t render_log_n = 0;
  if ((++render_log_n & 0x7F) == 0) {
    rt::log_line("[dsnd] render calls~%u mixed=%u maxdpos=%.2f", render_log_n, mixed,
                 max_pos_delta);
  }
  const size_t total = static_cast<size_t>(frames) * out_channels;
  for (size_t i = 0; i < total; ++i) {
    if (out[i] > 1.0f) {
      out[i] = 1.0f;
    } else if (out[i] < -1.0f) {
      out[i] = -1.0f;
    }
  }
}
}  // namespace dsound
