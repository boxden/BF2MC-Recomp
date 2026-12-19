// DirectSound HLE - channel gains, ADPCM decode, buffer upload, sample fetch (split from dsound.cpp, EV-0047).
#include "runtime/hle/dsound_internal.h"

namespace dsound {
namespace detail {

void BuildGains(const Buffer& b, uint32_t out_ch, double gains[6][8]) {
  for (uint32_t c = 0; c < 6; ++c) {
    for (uint32_t o = 0; o < 8; ++o) {
      gains[c][o] = 0.0;
    }
  }
  const uint32_t src_ch = std::min<uint32_t>(b.channels, 6);
  if (b.bin_count == 0) {
    if (src_ch == 1) {
      for (uint32_t o = 0; o < out_ch; ++o) {
        gains[0][o] = 0.7;
      }
    } else {
      for (uint32_t c = 0; c < src_ch && c < out_ch; ++c) {
        gains[c][c] = 1.0;
      }
    }
    return;
  }
  for (uint32_t i = 0; i < b.bin_count; ++i) {
    const uint32_t id = b.bins[i].id;
    const double gain = DbToGain(b.bins[i].db);
    if (src_ch == 1) {
      if (id < out_ch) {
        gains[0][id] = gain;
      }
      continue;
    }
    if (id < src_ch && id < out_ch) {
      gains[id][id] = gain;
    }
  }
  // Channels that no bin mentions stay connected at unity: the game only lists
  // the bins it wants attenuated in a few paths.
  for (uint32_t c = 0; c < src_ch && c < out_ch; ++c) {
    bool listed = false;
    for (uint32_t i = 0; i < b.bin_count; ++i) {
      if (b.bins[i].id == c) {
        listed = true;
        break;
      }
    }
    if (!listed && src_ch > 1) {
      gains[c][c] = 1.0;
    }
  }
}


void DecodeAdpcm(const uint8_t* src, size_t blocks, int16_t* out) {
  static const int step_table[89] = {
      7,     8,     9,     10,    11,    12,    13,    14,    16,    17,    19,    21,
      23,    25,    28,    31,    34,    37,    41,    45,    50,    55,    60,    66,
      73,    80,    88,    97,    107,   118,   130,   143,   157,   173,   190,   209,
      230,   253,   279,   307,   337,   371,   408,   449,   494,   544,   598,   658,
      724,   796,   876,   963,   1060,  1166,  1282,  1411,  1552,  1707,  1878,  2066,
      2272,  2499,  2749,  3024,  3327,  3660,  4026,  4428,  4871,  5358,  5894,  6484,
      7132,  7845,  8630,  9493,  10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350,
      22385, 24623, 27086, 29794, 32767};
  static const int index_table[16] = {-1, -1, -1, -1, 2, 4, 6, 8,
                                      -1, -1, -1, -1, 2, 4, 6, 8};
  size_t o = 0;
  for (size_t blk = 0; blk < blocks; ++blk) {
    const uint8_t* p = src + blk * kAdpcmBlockBytes;
    int sample = static_cast<int16_t>(static_cast<uint16_t>(p[0] | (p[1] << 8)));
    int index = p[2] & 0x7F;
    if (index > 88) {
      index = 88;
    }
    out[o++] = static_cast<int16_t>(sample);
    for (uint32_t i = 0; i < 32; ++i) {
      const uint8_t byte = p[4 + i];
      for (int nibble = 0; nibble < 2; ++nibble) {
        const int code = nibble == 0 ? (byte & 0x0F) : (byte >> 4);
        const int step = step_table[index];
        int delta = step >> 3;
        if (code & 1) {
          delta += step >> 2;
        }
        if (code & 2) {
          delta += step >> 1;
        }
        if (code & 4) {
          delta += step;
        }
        sample += (code & 8) ? -delta : delta;
        if (sample > 32767) {
          sample = 32767;
        } else if (sample < -32768) {
          sample = -32768;
        }
        index += index_table[code];
        if (index < 0) {
          index = 0;
        } else if (index > 88) {
          index = 88;
        }
        out[o++] = static_cast<int16_t>(sample);
      }
    }
  }
}


void Upload(Buffer& b, uint32_t data_va, uint32_t bytes) {
  ++g_stats.upload_calls;
  g_stats.upload_bytes += bytes;
  if (data_va == 0 || bytes == 0 || bytes > (16u << 20)) {
    b.pcm.clear();
    b.src_va = 0;
    b.frames = 0;
    b.src_bytes = 0;
    return;
  }
  b.src_bytes = bytes;
  if (b.tag == kWaveFormatXboxAdpcm && b.channels == 1 &&
      b.block_align == kAdpcmBlockBytes) {
    const uint8_t* src = guest::ptr<const uint8_t>(data_va);
    const size_t blocks = bytes / kAdpcmBlockBytes;
    b.src_va = 0;
    b.pcm.resize(blocks * kAdpcmSamplesPerBlock);
    if (blocks != 0) {
      DecodeAdpcm(src, blocks, b.pcm.data());
    }
    b.frames = b.pcm.size();
  } else if (b.tag == kWaveFormatPcm && b.bits == 16 && b.channels != 0 &&
             b.block_align == b.channels * 2) {
    b.pcm.clear();
    b.src_va = data_va;
    b.frames = bytes / b.block_align;
  } else {
    b.pcm.clear();
    b.src_va = 0;
    b.frames = 0;
  }
  if (b.loop_end <= 0.0 || b.loop_end > static_cast<double>(b.frames)) {
    b.loop_end = static_cast<double>(b.frames);
  }
  if (b.loop_start >= b.loop_end) {
    b.loop_start = 0.0;
  }
  if (b.pos > b.loop_end) {
    b.pos = b.looping ? b.loop_start : b.loop_end;
  }
}


int16_t SampleAt(const Buffer& b, uint64_t frame, uint32_t channel) {
  const size_t index = static_cast<size_t>(frame) * b.channels + channel;
  if (b.src_va != 0) {
    return guest::ptr<const int16_t>(b.src_va)[index];
  }
  return b.pcm[index];
}
}  // namespace detail
}  // namespace dsound
