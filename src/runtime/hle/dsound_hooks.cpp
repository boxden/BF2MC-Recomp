// DirectSound HLE - DirectSound entry points and buffer object hooks (split from dsound.cpp, EV-0047).
#include "runtime/hle/dsound_internal.h"

namespace dsound {
namespace detail {

uint32_t CreateBuffer(uint32_t desc_va, uint32_t out_va) {
  uint32_t tag = kWaveFormatPcm;
  uint32_t channels = 1;
  uint32_t rate = 48000;
  uint32_t avg = 0;
  uint32_t align = 2;
  uint32_t bits = 16;
  uint32_t flags = 0;
  uint32_t bytes = 0;
  if (desc_va != 0) {
    flags = U32(desc_va + 4);
    bytes = U32(desc_va + 8);
    const uint32_t wfx = U32(desc_va + 0x0C);
    if (wfx != 0) {
      tag = U16(wfx + 0x00);
      channels = U16(wfx + 0x02);
      rate = U32(wfx + 0x04);
      avg = U32(wfx + 0x08);
      align = U16(wfx + 0x0C);
      bits = U16(wfx + 0x0E);
    }
  }
  if (channels == 0 || channels > 6) {
    channels = 1;
  }
  if (rate < 8000 || rate > 192000) {
    rate = 48000;
  }
  if (align == 0 || align > 4096) {
    align = channels * 2;
  }

  const uint32_t obj = guest::alloc(0x40, 16);
  if (obj == 0) {
    rt::log_line("[dsnd] guest arena exhausted (buffer object)");
    return 0x8007000Eu;  // E_OUTOFMEMORY
  }
  auto buffer = std::make_unique<Buffer>();
  buffer->id = g_next_buffer_id++;
  buffer->iface = obj + kBufferIfaceOffset;
  buffer->tag = tag;
  buffer->channels = channels;
  buffer->rate = rate;
  buffer->avg_bytes = avg;
  buffer->block_align = align;
  buffer->bits = bits;
  buffer->last_tick = NowMs();
  if (bytes != 0) {
    buffer->src_bytes = bytes;
  }
  const uint32_t iface = buffer->iface;
  {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_buffers.emplace(iface, std::move(buffer));
    ++g_stats.buffers_created;
    if (tag == kWaveFormatXboxAdpcm) {
      ++g_stats.adpcm_buffers;
    } else {
      ++g_stats.pcm_buffers;
    }
    g_stats.active_buffers = static_cast<uint32_t>(g_buffers.size());
  }
  if (out_va != 0) {
    guest::ref<uint32_t>(out_va) = iface;
  }
  if (g_stats.buffers_created <= 12) {
    rt::log_line("[dsnd] create buffer #%u iface=%08X desc{%08X flags=%08X bytes=%u} "
                 "fmt{tag=%u ch=%u rate=%u align=%u bits=%u}",
                 g_stats.buffers_created, iface, desc_va, flags, bytes, tag, channels, rate,
                 align, bits);
  }
  return 0;
}

// ---------------------------------------------------------------- device API


uint32_t __stdcall HookDirectSoundCreate(uint32_t guid, uint32_t out_device,
                                         uint32_t outer) {
  teb::HostScope host_scope;
  ++g_stats.create_calls;
  const uint32_t obj = guest::alloc(0x40, 16);
  if (obj == 0) {
    return 0x8007000Eu;
  }
  g_device_iface = obj + kDeviceIfaceOffset;
  if (out_device != 0) {
    guest::ref<uint32_t>(out_device) = g_device_iface;
  }
  rt::log_line("[dsnd] DirectSoundCreate guid=%08X outer=%08X -> device=%08X hr=0", guid,
               outer, g_device_iface);
  return 0;
}


uint32_t __stdcall HookDirectSoundCreateBuffer(uint32_t desc, uint32_t out_buffer) {
  teb::HostScope host_scope;
  ++g_stats.create_buffer_calls;
  return CreateBuffer(desc, out_buffer);
}


uint32_t __stdcall HookCreateSoundBuffer(uint32_t self, uint32_t desc, uint32_t out_buffer,
                                         uint32_t outer) {
  teb::HostScope host_scope;
  ++g_stats.sound_buffer_calls;
  (void)self;
  (void)outer;
  return CreateBuffer(desc, out_buffer);
}


uint32_t __stdcall HookDeviceRelease(uint32_t self) {
  teb::HostScope host_scope;
  ++g_stats.release_calls;
  if (g_stats.release_calls <= 4) {
    rt::log_line("[dsnd] IDirectSound_Release %08X", self);
  }
  return 0;
}


uint32_t __stdcall HookBufferRelease(uint32_t self) {
  teb::HostScope host_scope;
  ++g_stats.release_calls;
  {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_buffers.find(self);
    if (it != g_buffers.end()) {
      g_buffers.erase(it);
      g_stats.active_buffers = static_cast<uint32_t>(g_buffers.size());
    }
  }
  return 0;
}


uint32_t __stdcall HookDownloadEffectsImage(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                            uint32_t d) {
  teb::HostScope host_scope;
  (void)a;
  (void)b;
  (void)c;
  (void)d;
  if (g_stats.create_calls <= 2) {
    rt::log_line("[dsnd] DownloadEffectsImage(%08X, %08X, %08X, %08X)", self, a, b, c);
  }
  return 0;
}


uint32_t __stdcall HookSetEffectData(uint32_t self, uint32_t a, uint32_t b, uint32_t c,
                                     uint32_t d, uint32_t e) {
  teb::HostScope host_scope;
  (void)self;
  (void)a;
  (void)b;
  (void)c;
  (void)d;
  (void)e;
  return 0;
}


uint32_t __stdcall HookSetMixBinHeadroom(uint32_t self, uint32_t bin, uint32_t headroom) {
  teb::HostScope host_scope;
  (void)self;
  if (g_stats.create_calls == 1 && bin < 8) {
    rt::log_line("[dsnd] SetMixBinHeadroom bin=%u headroom=%d", bin,
                 static_cast<int>(headroom));
  }
  return 0;
}


uint32_t __stdcall HookSetI3DL2Listener(uint32_t self, uint32_t a, uint32_t b) {
  teb::HostScope host_scope;
  (void)self;
  (void)a;
  (void)b;
  return 0;
}

// ---------------------------------------------------------------- buffer API


uint32_t __stdcall HookBufferSetBufferData(uint32_t self, uint32_t data, uint32_t bytes) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0x80070057u;
  }
  Upload(*b, data, bytes);
  if (g_stats.upload_calls <= 6) {
    LogBuffer("SetBufferData", *b);
  }
  return 0;
}


uint32_t __stdcall HookBufferPlay(uint32_t self, uint32_t reserved, uint32_t priority,
                                  uint32_t flags) {
  teb::HostScope host_scope;
  (void)reserved;
  (void)priority;
  EnsureSink();
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0x80070057u;
  }
  ++g_stats.play_calls;
  b->looping = (flags & 1u) != 0;
  b->paused = false;
  b->last_tick = NowMs();
  if (b->frames == 0) {
    b->playing = false;
  } else {
    b->playing = true;
    if (b->pos >= static_cast<double>(b->frames)) {
      b->pos = 0.0;
    }
  }
  if (g_stats.play_calls <= 8) {
    rt::log_line("[dsnd] Play #%u %08X flags=%X frames=%llu pos=%.1f", g_stats.play_calls, self,
                 flags, static_cast<unsigned long long>(b->frames), b->pos);
  }
  return 0;
}


uint32_t __stdcall HookBufferStopEx(uint32_t self, uint32_t a, uint32_t b_flags,
                                    uint32_t flags) {
  teb::HostScope host_scope;
  (void)a;
  (void)b_flags;
  (void)flags;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  ++g_stats.stop_calls;
  b->playing = false;
  b->paused = false;
  b->pos = 0.0;
  return 0;
}


uint32_t __stdcall HookBufferPause(uint32_t self, uint32_t pause) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  ++g_stats.pause_calls;
  b->paused = pause != 0;
  b->last_tick = NowMs();
  return 0;
}


uint32_t __stdcall HookBufferSetLoopRegion(uint32_t self, uint32_t start, uint32_t end) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  b->loop_start = BytesToFrames(*b, start);
  b->loop_end = BytesToFrames(*b, end);
  if (b->loop_end <= b->loop_start) {
    b->loop_start = 0.0;
    b->loop_end = static_cast<double>(b->frames);
  }
  return 0;
}


uint32_t __stdcall HookBufferGetStatus(uint32_t self, uint32_t out_status) {
  teb::HostScope host_scope;
  uint32_t status = 0;
  {
    std::lock_guard<std::mutex> lock(g_mutex);
    AdvanceFallbackLocked(NowMs());
    Buffer* b = FindLocked(self);
    ++g_stats.status_calls;
    if (b != nullptr) {
      if (b->playing && !b->paused && b->frames != 0) {
        status |= 1u;  // DSBSTATUS_PLAYING
      }
      if (b->looping && b->playing) {
        status |= 4u;  // DSBSTATUS_LOOPING
      }
    }
  }
  if (out_status != 0) {
    guest::ref<uint32_t>(out_status) = status;
  }
  return 0;
}


uint32_t __stdcall HookBufferGetCurrentPosition(uint32_t self, uint32_t play_out,
                                                uint32_t write_out) {
  teb::HostScope host_scope;
  uint32_t play_bytes = 0;
  uint32_t write_bytes = 0;
  bool snap_playing = false;
  bool snap_paused = false;
  bool snap_looping = false;
  uint64_t snap_frames = 0;
  double snap_pos = -1.0;
  double snap_lend = -1.0;
  double snap_lstart = -1.0;
  uint32_t snap_src = 0;
  {
    std::lock_guard<std::mutex> lock(g_mutex);
    AdvanceFallbackLocked(NowMs());
    Buffer* b = FindLocked(self);
    ++g_stats.position_calls;
    if (b != nullptr) {
      snap_playing = b->playing;
      snap_paused = b->paused;
      snap_looping = b->looping;
      snap_frames = b->frames;
      snap_pos = b->pos;
      snap_lend = b->loop_end;
      snap_lstart = b->loop_start;
      snap_src = b->src_va;
      play_bytes = FramesToBytes(*b, b->pos);
      // DirectSound reports the *write* cursor ahead of the play cursor (the
      // hardware block the driver will consume next); the Xbox write-ahead is
      // ~15 ms. Reporting write == play made the stream decode right at the
      // mixer's read position, so a chunk could be overwritten while it was
      // still being mixed - the audible crackle this path used to produce.
      const double frames = b->frames != 0 ? static_cast<double>(b->frames) : 0.0;
      if (frames > 0.0) {
        const double rate = b->rate != 0 ? static_cast<double>(b->rate) : 48000.0;
        double write_pos = b->pos + 0.015 * rate;
        if (write_pos >= frames) {
          write_pos = std::fmod(write_pos, frames);
        }
        write_bytes = FramesToBytes(*b, write_pos);
      } else {
        write_bytes = play_bytes;
      }
    }
  }
  if (play_out != 0) {
    guest::ref<uint32_t>(play_out) = play_bytes;
  }
  if (write_out != 0) {
    guest::ref<uint32_t>(write_out) = write_bytes;
  }
  static uint32_t pos_log_n = 0;
  if ((++pos_log_n & 0x3FF) == 0) {
    rt::log_line("[dsnd] pos self=%08X play=%u write=%u calls=%u st=%s%s%s "
                 "frames=%llu pos=%.1f lend=%.1f lstart=%.1f src=%08X",
                 self, play_bytes, write_bytes, g_stats.position_calls,
                 snap_playing ? "P" : "-", snap_paused ? "p" : "-",
                 snap_looping ? "L" : "-", static_cast<unsigned long long>(snap_frames),
                 snap_pos, snap_lend, snap_lstart, snap_src);
  }
  return 0;
}


uint32_t __stdcall HookBufferSetCurrentPosition(uint32_t self, uint32_t position) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  ++g_stats.setpos_calls;
  if (g_stats.setpos_calls <= 16 || (g_stats.setpos_calls & 0xFF) == 0) {
    rt::log_line("[dsnd] SetCurrentPosition %08X byte=%u frame=%.1f (call %u)", self,
                 position, BytesToFrames(*b, position), g_stats.setpos_calls);
  }
  b->pos = BytesToFrames(*b, position);
  if (b->pos >= static_cast<double>(b->frames)) {
    b->pos = 0.0;
  }
  b->last_tick = NowMs();
  return 0;
}


uint32_t __stdcall HookBufferSetFrequency(uint32_t self, uint32_t frequency) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  if (frequency != 0 && (frequency < 1000 || frequency > 192000)) {
    frequency = 0;
  }
  b->frequency = frequency;
  return 0;
}


uint32_t __stdcall HookBufferSetMixBins(uint32_t self, uint32_t bins_va) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  ++g_stats.mixbin_calls;
  b->bin_count = 0;
  if (bins_va != 0) {
    // Both mix-bin entry points take the same 8-byte header: {count; pairs},
    // where each pair is {DWORD bin; LONG volume}. Call sites 0x15A891 and
    // 0x15B492 build exactly this shape on the stack.
    const uint32_t count = std::min<uint32_t>(U32(bins_va), 16);
    const uint32_t pairs = U32(bins_va + 4);
    if (pairs != 0) {
      for (uint32_t i = 0; i < count; ++i) {
        b->bins[i].id = U32(pairs + i * 8);
        b->bins[i].db = static_cast<int32_t>(U32(pairs + i * 8 + 4));
      }
    }
    b->bin_count = pairs != 0 ? count : 0;
  }
  if (g_stats.mixbin_calls <= 6) {
    rt::log_line("[dsnd] SetMixBins %08X count=%u first{%u,%d}", self, b->bin_count,
                 b->bin_count != 0 ? b->bins[0].id : 0,
                 b->bin_count != 0 ? b->bins[0].db : 0);
  }
  return 0;
}


uint32_t __stdcall HookBufferSetMixBinVolumes8(uint32_t self, uint32_t volumes_va) {
  teb::HostScope host_scope;
  std::lock_guard<std::mutex> lock(g_mutex);
  Buffer* b = FindLocked(self);
  if (b == nullptr) {
    return 0;
  }
  if (volumes_va != 0) {
    const uint32_t count = std::min<uint32_t>(U32(volumes_va), 16);
    const uint32_t pairs = U32(volumes_va + 4);
    if (pairs != 0) {
      for (uint32_t i = 0; i < count; ++i) {
        const uint32_t bin = U32(pairs + i * 8);
        const int32_t db = static_cast<int32_t>(U32(pairs + i * 8 + 4));
        bool applied = false;
        for (uint32_t k = 0; k < b->bin_count; ++k) {
          if (b->bins[k].id == bin) {
            b->bins[k].db = db;
            applied = true;
          }
        }
        if (!applied && b->bin_count < 16) {
          b->bins[b->bin_count].id = bin;
          b->bins[b->bin_count].db = db;
          ++b->bin_count;
        }
      }
    }
  }
  return 0;
}


uint32_t __stdcall HookBufferSetEG(uint32_t self, uint32_t params) {
  teb::HostScope host_scope;
  (void)self;
  (void)params;
  return 0;
}


uint32_t __stdcall HookBufferSetFilter(uint32_t self, uint32_t params) {
  teb::HostScope host_scope;
  (void)self;
  (void)params;
  return 0;
}
}  // namespace detail
}  // namespace dsound
