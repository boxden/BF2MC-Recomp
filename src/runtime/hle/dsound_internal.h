// Internal shared state for the DirectSound HLE modules (EV-0047).
// Split from dsound.cpp; see source_code/06_recomp/dsound.md.
#pragma once

#include "runtime/hle/dsound.h"

#include <windows.h>
#include <intrin.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "platform/audio/audio.h"
#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace dsound {
namespace detail {


constexpr uint32_t kDsoundLow = 0x003B6180u;
constexpr uint32_t kDsoundHigh = 0x003BF5BCu;

// Object layout seen by the game (EV-0047): the flat wrappers turn the caller's
// interface pointer into the object base with a null-safe `this - N`:
//   IDirectSound       -> object + 8
//   IDirectSoundBuffer -> object + 0x1C
constexpr uint32_t kDeviceIfaceOffset = 8;
constexpr uint32_t kBufferIfaceOffset = 0x1C;

// Xbox ADPCM: 4-byte block header (int16 prediction, uint8 step index,
// uint8 reserved) followed by 32 bytes of nibbles.
constexpr uint32_t kAdpcmBlockBytes = 36;
constexpr uint32_t kAdpcmSamplesPerBlock = 65;  // header sample + 64 nibbles
constexpr uint32_t kWaveFormatPcm = 1;
constexpr uint32_t kWaveFormatXboxAdpcm = 0x69;

constexpr double kLinearScale = 1.0 / 32768.0;

inline Stats g_stats;
inline bool g_installed = false;

inline std::mutex g_mutex;
inline uint32_t g_next_buffer_id = 1;
inline uint32_t g_device_iface = 0;

inline bool g_sink_started = false;
inline bool g_sink_ok = false;

struct Buffer {
  uint32_t id = 0;
  uint32_t iface = 0;

  uint32_t tag = 0;
  uint32_t channels = 0;
  uint32_t rate = 0;
  uint32_t block_align = 0;
  uint32_t bits = 0;
  uint32_t avg_bytes = 0;
  uint32_t src_bytes = 0;

  // Xbox DirectSound plays from the memory handed to SetBufferData; the stream
  // path uploads its ring once (0x15AAAB) and then keeps decoding into that same
  // guest allocation (0x15DE67). PCM buffers therefore mix straight from guest
  // memory. ADPCM is decoded into `pcm` on upload because the compressed bytes
  // are not samples.
  uint32_t src_va = 0;
  std::vector<int16_t> pcm;
  uint64_t frames = 0;

  double pos = 0.0;
  double loop_start = 0.0;
  double loop_end = 0.0;
  uint32_t frequency = 0;

  bool playing = false;
  bool paused = false;
  bool looping = false;
  uint64_t last_tick = 0;

  struct Bin {
    uint32_t id;
    int32_t db;
  };
  Bin bins[16] = {};
  uint32_t bin_count = 0;
};

inline std::unordered_map<uint32_t, std::unique_ptr<Buffer>> g_buffers;

// ---- internal helpers ----
uint16_t U16(uint32_t va);
uint32_t U32(uint32_t va);
uint64_t NowMs();
double DbToGain(int32_t db);
double BytesToFrames(const Buffer& b, uint32_t bytes);
uint32_t FramesToBytes(const Buffer& b, double frames);
Buffer* FindLocked(uint32_t iface);
void ClampPosition(Buffer& b);
void AdvanceFallbackLocked(uint64_t now);
void EnsureSink();
void BuildGains(const Buffer& b, uint32_t out_ch, double gains[6][8]);
void DecodeAdpcm(const uint8_t* src, size_t blocks, int16_t* out);
void Upload(Buffer& b, uint32_t data_va, uint32_t bytes);
int16_t SampleAt(const Buffer& b, uint64_t frame, uint32_t channel);
void LogBuffer(const char* what, const Buffer& b);
uint32_t CreateBuffer(uint32_t desc_va, uint32_t out_va);
uint32_t __stdcall HookDirectSoundCreate(uint32_t guid, uint32_t out_device, uint32_t outer);
uint32_t __stdcall HookDirectSoundCreateBuffer(uint32_t desc, uint32_t out_buffer);
uint32_t __stdcall HookCreateSoundBuffer(uint32_t self, uint32_t desc, uint32_t out_buffer, uint32_t outer);
uint32_t __stdcall HookDeviceRelease(uint32_t self);
uint32_t __stdcall HookBufferRelease(uint32_t self);
uint32_t __stdcall HookDownloadEffectsImage(uint32_t self, uint32_t a, uint32_t b, uint32_t c, uint32_t d);
uint32_t __stdcall HookSetEffectData(uint32_t self, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e);
uint32_t __stdcall HookSetMixBinHeadroom(uint32_t self, uint32_t bin, uint32_t headroom);
uint32_t __stdcall HookSetI3DL2Listener(uint32_t self, uint32_t a, uint32_t b);
uint32_t __stdcall HookBufferSetBufferData(uint32_t self, uint32_t data, uint32_t bytes);
uint32_t __stdcall HookBufferPlay(uint32_t self, uint32_t reserved, uint32_t priority, uint32_t flags);
uint32_t __stdcall HookBufferStopEx(uint32_t self, uint32_t a, uint32_t b_flags, uint32_t flags);
uint32_t __stdcall HookBufferPause(uint32_t self, uint32_t pause);
uint32_t __stdcall HookBufferSetLoopRegion(uint32_t self, uint32_t start, uint32_t end);
uint32_t __stdcall HookBufferGetStatus(uint32_t self, uint32_t out_status);
uint32_t __stdcall HookBufferGetCurrentPosition(uint32_t self, uint32_t play_out, uint32_t write_out);
uint32_t __stdcall HookBufferSetCurrentPosition(uint32_t self, uint32_t position);
uint32_t __stdcall HookBufferSetFrequency(uint32_t self, uint32_t frequency);
uint32_t __stdcall HookBufferSetMixBins(uint32_t self, uint32_t bins_va);
uint32_t __stdcall HookBufferSetMixBinVolumes8(uint32_t self, uint32_t volumes_va);
uint32_t __stdcall HookBufferSetEG(uint32_t self, uint32_t params);
uint32_t __stdcall HookBufferSetFilter(uint32_t self, uint32_t params);

}  // namespace detail
}  // namespace dsound
