// DirectSound HLE - guest read helpers, format/frame math, buffer logging (split from dsound.cpp, EV-0047).
#include "runtime/hle/dsound_internal.h"

namespace dsound {
namespace detail {

uint16_t U16(uint32_t va) {
  return guest::ref<uint16_t>(va);
}


uint32_t U32(uint32_t va) {
  return guest::ref<uint32_t>(va);
}


uint64_t NowMs() {
  return GetTickCount64();
}


double DbToGain(int32_t db) {
  if (db > 0) {
    return 1.0;
  }
  if (db <= -10000) {
    return 0.0;
  }
  return std::pow(10.0, static_cast<double>(db) / 2000.0);
}


double BytesToFrames(const Buffer& b, uint32_t bytes) {
  if (b.tag == kWaveFormatXboxAdpcm && b.block_align == kAdpcmBlockBytes) {
    return static_cast<double>(bytes) / kAdpcmBlockBytes * kAdpcmSamplesPerBlock;
  }
  if (b.block_align != 0) {
    return static_cast<double>(bytes) / b.block_align;
  }
  return static_cast<double>(bytes) / 2.0;
}


uint32_t FramesToBytes(const Buffer& b, double frames) {
  double bytes;
  if (b.tag == kWaveFormatXboxAdpcm && b.block_align == kAdpcmBlockBytes) {
    bytes = frames / kAdpcmSamplesPerBlock * kAdpcmBlockBytes;
  } else if (b.block_align != 0) {
    bytes = frames * b.block_align;
  } else {
    bytes = frames * 2.0;
  }
  if (bytes < 0.0) {
    bytes = 0.0;
  }
  if (bytes > b.src_bytes) {
    bytes = b.src_bytes;
  }
  return static_cast<uint32_t>(bytes);
}


Buffer* FindLocked(uint32_t iface) {
  const auto it = g_buffers.find(iface);
  return it == g_buffers.end() ? nullptr : it->second.get();
}


void LogBuffer(const char* what, const Buffer& b) {
  rt::log_line("[dsnd] %s %08X fmt{tag=%u ch=%u rate=%u align=%u bits=%u} frames=%llu bytes=%u",
               what, b.iface, b.tag, b.channels, b.rate, b.block_align, b.bits,
               static_cast<unsigned long long>(b.frames), b.src_bytes);
}
}  // namespace detail
}  // namespace dsound
