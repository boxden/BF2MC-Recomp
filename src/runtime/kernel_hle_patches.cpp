#include "runtime/kernel_hle_internal.h"

namespace hle {


uint32_t __cdecl ProbeStreamGet(uint32_t stream) {
  const uint32_t result = g_stream_get_trampoline(stream);
  const uint32_t caller = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
  const uint32_t guest_teb = __readfsdword(0x28);
  ++g_stream_probe_calls;
  if (result != 0) {
    ++g_stream_probe_packets;
  }
  // The detour runs with the guest TEB active; host CRT/logging needs the host one.
  teb::HostScope host_scope;
  uint32_t avail = 0;
  uint32_t state = 0;
  uint32_t sig = 0;
  uint32_t header = 0;
  if (stream >= guest::kArenaBase && stream + 0x4C <= guest::kArenaBase + guest::kArenaSize) {
    avail = guest::ref<uint32_t>(stream + 0x08);
    state = guest::ref<uint32_t>(stream + 0x48);
    header = guest::ref<uint32_t>(stream);
    if (header >= guest::kArenaBase &&
        header + 4 <= guest::kArenaBase + guest::kArenaSize) {
      sig = guest::ref<uint32_t>(header);
    }
  }
  const uint64_t now = GetTickCount64();
  const bool changed = stream != g_stream_probe_last_stream ||
                       caller != g_stream_probe_last_caller ||
                       avail != g_stream_probe_last_avail ||
                       state != g_stream_probe_last_state || result != g_stream_probe_last_result;
  if (changed || now - g_stream_probe_last_log >= 1000) {
    const uint32_t guest_ms = guest::ref<uint32_t>(0x451BE0u);
    const uint32_t guest_saved = guest::ref<uint32_t>(0x451968u);
    const int64_t guest_due = guest::ref<int64_t>(0x429180u);
    const uint32_t header_active = guest::ref<uint32_t>(header + 0x48);
    const uint32_t guest_teb_time =
        (guest_teb != 0) ? guest::ref<uint32_t>(guest_teb + 0x12Cu) : 0;  // 0x11DBD
    rt::log_line("[probe] tid=%lu caller=%08X stream=%08X hdr=%08X sig=%08X avail=%u "
                 "state=%u result=%08X calls=%llu ms=%u saved=%u tebtime=%u due=%lld "
                 "h48=%u pkts=%llu",
                 GetCurrentThreadId(), caller, stream, header, sig, avail, state, result,
                 static_cast<unsigned long long>(g_stream_probe_calls), guest_ms,
                 guest_saved, guest_teb_time, static_cast<long long>(guest_due),
                 header_active, static_cast<unsigned long long>(g_stream_probe_packets));
    g_stream_probe_last_log = now;
    static uint64_t last_timer_dump = 0;
    if (now - last_timer_dump >= 2000) {
      last_timer_dump = now;
      char entries[400];
      size_t used = 0;
      for (int i = 0; i < 16 && used < sizeof(entries) - 40; ++i) {
        const uint32_t base = 0x451970u + static_cast<uint32_t>(i) * 0x14u;
        const uint32_t cb = guest::ref<uint32_t>(base);
        const uint32_t due = guest::ref<uint32_t>(base + 8);
        const uint32_t period = guest::ref<uint32_t>(base + 0xC);
        const uint32_t busy = guest::ref<uint32_t>(base + 0x10);
        if (cb == 0) {
          continue;
        }
        used += std::snprintf(entries + used, sizeof(entries) - used,
                              " [%d cb=%08X due=%u per=%u b=%u]", i, cb, due, period, busy);
      }
      char dpcs[200];
      size_t dused = 0;
      for (int i = 0; i < 8 && dused < sizeof(dpcs) - 12; ++i) {
        const uint32_t cb = guest::ref<uint32_t>(0x451BB8u + static_cast<uint32_t>(i) * 4u);
        if (cb != 0) {
          dused += std::snprintf(dpcs + dused, sizeof(dpcs) - dused, " %08X", cb);
        }
      }
      const uint32_t count = guest::ref<uint8_t>(0x451C96u);
      char streams[400];
      size_t sused = 0;
      for (uint32_t i = 0; i < count && i < 4 && sused < sizeof(streams) - 60; ++i) {
        const uint32_t obj = guest::ref<uint32_t>(0x462208u + i * 4u);
        if (obj == 0) {
          continue;
        }
        sused += std::snprintf(streams + sused, sizeof(streams) - sused,
                               " [%u obj=%08X st10=%u act128=%08X avail=%u]", i, obj,
                               guest::ref<uint8_t>(obj + 0x10),
                               guest::ref<uint32_t>(obj + 0x128),
                               guest::ref<uint32_t>(obj + 0x08));
      }
      char ticks[400];
      size_t tused = 0;
      const int tick_count = guest::ref<int8_t>(0x451DC3u);
      const uint8_t ticks_enabled = guest::ref<uint8_t>(0x451DC0u);
      for (int i = 0; i < tick_count && i < 32 && tused < sizeof(ticks) - 12; ++i) {
        const uint32_t cb = guest::ref<uint32_t>(0x451DE4u + static_cast<uint32_t>(i) * 4u);
        tused += std::snprintf(ticks + tused, sizeof(ticks) - tused, " %08X", cb);
      }
      rt::log_line("[probe] timers now=%u%s | dpc:%s | streams n=%u%s | ticks en=%u n=%d:%s",
                   guest_ms, entries, dpcs, count, streams, ticks_enabled, tick_count, ticks);
    }
    g_stream_probe_last_stream = stream;
    g_stream_probe_last_caller = caller;
    g_stream_probe_last_avail = avail;
    g_stream_probe_last_state = state;
    g_stream_probe_last_result = result;
  }
  return result;
}

// 0x1B059F is the engine's periodic stream-manager update (opaque callback slot).
// It consumes one chunk per stream per call; logging its cadence tells whether the
// movie reader is starving because this service thread sleeps too long.


void __cdecl ProbeStreamUpdate() {
  g_stream_update_trampoline();
  ++g_stream_update_calls;
  const uint32_t caller = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
  const uint64_t now = GetTickCount64();
  if (now - g_stream_update_last_log >= 250) {
    teb::HostScope host_scope;
    rt::log_line("[probe2] stream update tid=%lu caller=%08X calls=%llu",
                 GetCurrentThreadId(), caller,
                 static_cast<unsigned long long>(g_stream_update_calls));
    g_stream_update_last_log = now;
  }
}



void InstallStreamUpdateProbe() {
  const uint32_t va = hle::kHlePatchStreamUpdateVa;
  const uint8_t expect[6] = {0x55, 0xE8, 0x8B, 0x99, 0xFA, 0xFF};
  uint8_t* bytes = guest::ptr<uint8_t>(va);
  if (std::memcmp(bytes, expect, sizeof(expect)) != 0) {
    rt::log_line("[probe2] 1B059F prologue mismatch");
    return;
  }
  auto* trampoline = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  if (trampoline == nullptr) {
    return;
  }
  std::memcpy(trampoline, bytes, sizeof(expect));
  // Relocate the internal `call 0x159F30` (E8 rel32 at +1).
  const int32_t call_disp = static_cast<int32_t>(
      0x159F30u - static_cast<uint32_t>(reinterpret_cast<uintptr_t>(trampoline) + 6));
  std::memcpy(trampoline + 2, &call_disp, 4);
  trampoline[6] = 0xE9;
  EmitRel32(trampoline + 7, va + 6);
  FlushInstructionCache(GetCurrentProcess(), trampoline, 32);
  g_stream_update_trampoline = reinterpret_cast<StreamUpdateFn>(trampoline);

  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    return;
  }
  bytes[0] = 0xE9;
  EmitRel32(bytes + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ProbeStreamUpdate)));
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  rt::log_line("[probe2] stream update hook @1B059F installed");
}

// 0x1B0212(stream_obj) is the sound manager's per-stream "can consume" gate:
// a nonzero result makes 0x1B059F skip the packet pull for that stream on this
// tick. The gate compares the MAD stream's queued bytes against
// [ring+0x10] and [ring+0x20]; logging its inputs shows which threshold stops
// the movie audio (and therefore the demux/feeder) from advancing.


uint32_t __cdecl ProbeStreamCanFill(uint32_t obj) {
  const uint32_t result = g_canfill_trampoline(obj);
  ++g_canfill_calls;
  if (result != 0) {
    ++g_canfill_busy;
  }
  uint32_t ring = 0;
  uint32_t avail = 0;
  if (obj >= guest::kArenaBase && obj + 0x140 <= guest::kArenaBase + guest::kArenaSize) {
    ring = guest::ref<uint32_t>(obj + 0x138);
    const uint32_t handle = guest::ref<uint32_t>(obj);
    if (handle >= guest::kArenaBase &&
        handle + 0x50 <= guest::kArenaBase + guest::kArenaSize) {
      avail = guest::ref<uint32_t>(handle + 0x08);
    }
  }
  if (ring >= guest::kArenaBase && ring + 0x40 <= guest::kArenaBase + guest::kArenaSize) {
    g_canfill_ring = ring;
    g_canfill_ring_size = guest::ref<uint32_t>(ring + 0x10);
    g_canfill_ring_thr = guest::ref<uint32_t>(ring + 0x20);
    g_canfill_state = guest::ref<uint32_t>(ring + 0x0C);
    g_canfill_obj = obj;
    g_canfill_avail = avail;
    if (obj + 0x138 <= guest::kArenaBase + guest::kArenaSize) {
      g_canfill_lag = static_cast<int32_t>(guest::ref<uint32_t>(obj + 0x134));
      // 0x15EEC0 indexes 0x4524CC with [stream_obj+8]; that table holds
      // pointers to 0x90-byte voice records (0x15EAA2 finds a null slot).
      const uint32_t index = guest::ref<uint32_t>(obj + 0x08);
      if (index < 0x100) {
        const uint32_t voice = guest::ref<uint32_t>(0x4524CCu + index * 4u);
        if (voice >= guest::kArenaBase && voice + 0x90 <= guest::kArenaBase + guest::kArenaSize) {
          g_canfill_voice = voice;
          g_canfill_voice_idx = index;
          g_canfill_head = guest::ref<int16_t>(voice + 0x40);
          g_canfill_tail = guest::ref<int16_t>(voice + 0x46);
          g_canfill_ch = guest::ref<uint8_t>(voice + 0x62);
          g_canfill_inuse = guest::ref<uint8_t>(voice + 0x6D);
          g_canfill_chmax = -32768;
          for (uint32_t c = 0; c < g_canfill_ch && c < 12; ++c) {
            const int32_t v = guest::ref<int16_t>(voice + 0x34 + c * 2u);
            if (v > g_canfill_chmax) {
              g_canfill_chmax = v;
            }
          }
        }
      }
    }
  }
  const uint64_t now = GetTickCount64();
  if (now - g_canfill_last_log >= 500) {
    teb::HostScope host_scope;
    char dump[256];
    size_t used = 0;
    const uint32_t ring_va = g_canfill_ring;
    dump[0] = '\0';
    if (ring_va >= guest::kArenaBase &&
        ring_va + 0x40 <= guest::kArenaBase + guest::kArenaSize) {
      for (int i = 0; i < 11 && used < sizeof(dump) - 12; ++i) {
        used += std::snprintf(dump + used, sizeof(dump) - used, " %08X",
                              guest::ref<uint32_t>(ring_va + static_cast<uint32_t>(i) * 4u));
      }
    }
    rt::log_line("[sound] canfill obj=%08X calls=%llu busy=%llu avail=%u lag=%d "
                 "voice[idx=%u inuse=%u ch=%u head=%d tail=%d max=%d] "
                 "tick[slot=%08X now=%u ms=%u] mix[%u run=%u] ring[%08X]:%s",
                 g_canfill_obj, static_cast<unsigned long long>(g_canfill_calls),
                 static_cast<unsigned long long>(g_canfill_busy), g_canfill_avail,
                 g_canfill_lag, g_canfill_voice_idx, g_canfill_inuse, g_canfill_ch,
                 g_canfill_head, g_canfill_tail, g_canfill_chmax,
                 guest::ref<uint32_t>(0x3C80E8u),
                 guest::ref<uint32_t>(g_fake_data_va + offsetof(FakeKernelData, ke_tick_count)),
                 guest::ref<uint32_t>(0x451BE0u), guest::ref<uint32_t>(0x451ED0u),
                 guest::ref<uint8_t>(0x451ED5u), ring_va, dump);
    g_canfill_last_log = now;
  }
  return result;
}

// 0x1B0460(stream_obj, packet) writes one 'SCDl' audio chunk into the stream's
// ring buffer. Its cadence is the actual audio consumption rate the demuxer is
// paced by.


void __cdecl ProbeScdl(uint32_t obj, uint32_t packet) {
  g_scdl_trampoline(obj, packet);
  ++g_scdl_calls;
  uint32_t sig = 0;
  uint32_t size = 0;
  if (packet >= guest::kArenaBase && packet + 8 <= guest::kArenaBase + guest::kArenaSize) {
    sig = guest::ref<uint32_t>(packet);
    size = guest::ref<uint32_t>(packet + 4);
  }
  g_scdl_bytes += size;
  const uint64_t now = GetTickCount64();
  if (now - g_scdl_last_log >= 500) {
    teb::HostScope host_scope;
    rt::log_line("[sound] scdl calls=%llu (+%llu) bytes=%llu (+%llu) last{%08X size=%u}",
                 static_cast<unsigned long long>(g_scdl_calls),
                 static_cast<unsigned long long>(g_scdl_calls - g_scdl_last_calls),
                 static_cast<unsigned long long>(g_scdl_bytes),
                 static_cast<unsigned long long>(g_scdl_bytes - g_scdl_last_bytes), sig,
                 size);
    g_scdl_last_calls = g_scdl_calls;
    g_scdl_last_bytes = g_scdl_bytes;
    g_scdl_last_log = now;
  }
}



void InstallSoundStreamProbe() {
  struct HookSpec {
    uint32_t va;
    const uint8_t* expect;
    size_t length;
    void* handler;
    void** trampoline;
    const char* name;
  };
  static const uint8_t kCanFill[7] = {0x53, 0x56, 0x57, 0x8B, 0x7C, 0x24, 0x10};
  static const uint8_t kScdl[6] = {0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x30};
  static const HookSpec kHooks[] = {
      {hle::kHlePatchCanFillVa, kCanFill, 7, reinterpret_cast<void*>(&ProbeStreamCanFill),
       reinterpret_cast<void**>(&g_canfill_trampoline), "1B0212"},
      {hle::kHlePatchScdlVa, kScdl, 6, reinterpret_cast<void*>(&ProbeScdl),
       reinterpret_cast<void**>(&g_scdl_trampoline), "1B0460"},
  };
  for (const HookSpec& hook : kHooks) {
    uint8_t* bytes = guest::ptr<uint8_t>(hook.va);
    if (std::memcmp(bytes, hook.expect, hook.length) != 0) {
      rt::log_line("[sound] hook %s prologue mismatch, not patched", hook.name);
      continue;
    }
    auto* trampoline = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (trampoline == nullptr) {
      continue;
    }
    std::memcpy(trampoline, bytes, hook.length);
    trampoline[hook.length] = 0xE9;
    EmitRel32(trampoline + hook.length + 1, hook.va + static_cast<uint32_t>(hook.length));
    FlushInstructionCache(GetCurrentProcess(), trampoline, 32);
    *hook.trampoline = trampoline;

    void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(hook.va & ~0xFFFu));
    DWORD old = 0;
    if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
      continue;
    }
    bytes[0] = 0xE9;
    EmitRel32(bytes + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hook.handler)));
    DWORD ignored = 0;
    VirtualProtect(page, 0x1000, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), bytes, hook.length);
    rt::log_line("[sound] hook %s @ %08X installed", hook.name, hook.va);
  }
}



void InstallMovieProbe() {
  char enabled[8] = {};
  if (GetEnvironmentVariableA("BF2MC_PROBE_MOVIE", enabled, sizeof(enabled)) == 0) {
    return;
  }
  InstallSoundStreamProbe();
  const uint32_t va = hle::kHlePatchStreamGetVa;
  const uint8_t expect[5] = {0x55, 0x8B, 0xEC, 0x51, 0x51};
  uint8_t* bytes = guest::ptr<uint8_t>(va);
  if (std::memcmp(bytes, expect, sizeof(expect)) != 0) {
    rt::log_line("[probe] 188BBB prologue mismatch, not patched");
    return;
  }
  auto* trampoline = static_cast<uint8_t*>(
      VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
  if (trampoline == nullptr) {
    rt::log_line("[probe] trampoline alloc failed");
    return;
  }
  std::memcpy(trampoline, bytes, sizeof(expect));
  trampoline[5] = 0xE9;
  EmitRel32(trampoline + 6, va + 5);
  FlushInstructionCache(GetCurrentProcess(), trampoline, 16);
  g_stream_get_trampoline = reinterpret_cast<StreamGetFn>(trampoline);

  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[probe] VirtualProtect failed err=%lu", GetLastError());
    return;
  }
  bytes[0] = 0xE9;
  EmitRel32(bytes + 1, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&ProbeStreamGet)));
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  rt::log_line("[probe] movie stream hook @188BBB installed");
  InstallStreamUpdateProbe();
}

// ---------------------------------------------------------------------------
// Movie skip (default on; BF2MC_MOVIES=1 restores playback).
//
// Movie_Play FUN_0025e090 @ 0x25E090 is __thiscall(this=ecx, 4 stack args,
// `ret 0x10`) returning bool in al. Its own file-open-failure path prints
// "Could not open movie file ... Skipping..." and returns true, so returning
// true at entry reproduces the game's graceful skip for every .mpc package
// (intro logos, attract reel, tutorials) without decoding .mad video.
// Movies reach the guest through the internal packfile vfs, not NtCreateFile,
// so an OS-level file block cannot catch them; this hooks the player entry.
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// Movie skip (default on; BF2MC_MOVIES).
//
// Movie_Play FUN_0025e090 @ 0x25E090 is __thiscall(this=ecx, 4 stack args,
// `ret 0x10`) returning bool in al. Its own file-open-failure path prints
// "Could not open movie file ... Skipping..." and returns true, so returning
// true at entry reproduces the game's graceful skip for every .mpc package
// (intro logos, attract reel, tutorials) without decoding .mad video.
// Movies reach the guest through the internal packfile vfs, not NtCreateFile,
// so an OS-level file block cannot catch them; this hooks the player entry.
// ---------------------------------------------------------------------------
void InstallMovieSkip() {
  char play[8] = {};
  if (GetEnvironmentVariableA("BF2MC_MOVIES", play, sizeof(play)) != 0) {
    return;
  }
  const uint32_t va = hle::kHlePatchMovieSkipVa;
  const uint8_t expect[4] = {0x55, 0x8B, 0xEC, 0x81};
  uint8_t* bytes = guest::ptr<uint8_t>(va);
  if (std::memcmp(bytes, expect, sizeof(expect)) != 0) {
    rt::log_line("[movie] 25E090 prologue mismatch, skip not installed");
    return;
  }
  const uint32_t stub_va = guest::alloc(16, 16);
  if (stub_va == 0) {
    rt::log_line("[movie] stub alloc failed");
    return;
  }
  uint8_t* stub = guest::ptr<uint8_t>(stub_va);
  stub[0] = 0xB0;  // mov al, 1
  stub[1] = 0x01;
  stub[2] = 0xC2;  // ret 0x10
  stub[3] = 0x10;
  stub[4] = 0x00;

  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[movie] VirtualProtect failed err=%lu", GetLastError());
    return;
  }
  bytes[0] = 0xE9;
  EmitRel32(bytes + 1, stub_va);
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  rt::log_line("[movie] Movie_Play skip installed @25E090 -> stub %08X", stub_va);
}

// ---------------------------------------------------------------------------
// Tutorial/help overlay off (default on; BF2MC_HELP=1 restores it).
//
// The launch-arg parser (FUN around 0x1CC90) sets byte [0x444870]=1 for both
// "-skipTo" (str @0x3C9540) and "-nohelp" (str @0x3C9538); the help-display
// widget's vtable (near str "HS130_veh_move" @.rdata) has show/update entries
// FUN_0040EC0/FUN_0040F20 that read that byte and early-out when set.
// ---------------------------------------------------------------------------
// The flag byte lives in the .data BSS tail, which the guest CRT zeroes after
// HLE init, so the byte poke is not durable. Instead patch the two readers:
// FUN_0040EC0 @0x40ECF and FUN_0040F20 @0x40F2F both do
// `mov al,[0x444870]; test al,al; jne <skip help>`; replacing the load with
// `mov al,1` makes the help overlay take the -nohelp path unconditionally.


// ---------------------------------------------------------------------------
// Tutorial/help overlay off (default on; BF2MC_HELP).
//
// The launch-arg parser (FUN around 0x1CC90) sets byte [0x444870]=1 for both
// "-skipTo" (str @0x3C9540) and "-nohelp" (str @0x3C9538); the help-display
// widget's vtable (near str "HS130_veh_move" @.rdata) has show/update entries
// FUN_0040EC0/FUN_0040F20 that read that byte and early-out when set.
// ---------------------------------------------------------------------------
// The flag byte lives in the .data BSS tail, which the guest CRT zeroes after
// HLE init, so the byte poke is not durable. Instead patch the two readers:
// FUN_0040EC0 @0x40ECF and FUN_0040F20 @0x40F2F both do
// `mov al,[0x444870]; test al,al; jne <skip help>`; replacing the load with
// `mov al,1` makes the help overlay take the -nohelp path unconditionally.
void DisableHelpHints() {
  char keep[8] = {};
  if (GetEnvironmentVariableA("BF2MC_HELP", keep, sizeof(keep)) != 0) {
    return;
  }
  // Activation gate: FUN_0040E60 (help-element "activate", also reached via
  // thunk FUN_0040F60) requires byte [settings+0x50]==1 before it marks the
  // element's bit in settings+0x54 and shows it; "-nohelp" clears that byte.
  // `cmp byte [eax+0x50],1; jne skip` at 0x40E74/0x40E78 -> `jmp skip` makes
  // the gate unconditional, so no help element ever activates (no overlay,
  // no pause).
  {
    const uint32_t va = hle::kHlePatchHelpGateVa;
    const uint8_t expect[2] = {0x75, 0x42};
    uint8_t* bytes = guest::ptr<uint8_t>(va);
    if (std::memcmp(bytes, expect, sizeof(expect)) == 0) {
      void* const page =
          reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
      DWORD old = 0;
      if (VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
        bytes[0] = 0xEB;  // jmp (was jne)
        DWORD ignored = 0;
        VirtualProtect(page, 0x1000, old, &ignored);
        FlushInstructionCache(GetCurrentProcess(), bytes, 2);
      }
    } else {
      rt::log_line("[hle] help-activate gate mismatch @%08X", va);
    }
  }
  static const uint32_t sites[2] = {hle::kHlePatchHelpReader1Va, hle::kHlePatchHelpReader2Va};
  static const uint8_t expect[5] = {0xA0, 0x70, 0x48, 0x44, 0x00};
  for (uint32_t va : sites) {
    uint8_t* bytes = guest::ptr<uint8_t>(va);
    if (std::memcmp(bytes, expect, sizeof(expect)) != 0) {
      rt::log_line("[hle] help-skip prologue mismatch @%08X", va);
      continue;
    }
    void* const page =
        reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
    DWORD old = 0;
    if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
      rt::log_line("[hle] VirtualProtect failed err=%lu", GetLastError());
      continue;
    }
    bytes[0] = 0xB0;  // mov al, 1
    bytes[1] = 0x01;
    bytes[2] = 0x90;
    bytes[3] = 0x90;
    bytes[4] = 0x90;
    DWORD ignored = 0;
    VirtualProtect(page, 0x1000, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  }
  rt::log_line("[hle] help overlay skipped (patched readers of flag @444870)");
}


// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------



}  // namespace hle
