// DirectSound HLE - patch table, WriteJump, install (split from dsound.cpp, EV-0047).
#include "runtime/hle/dsound_internal.h"

namespace dsound {
namespace detail {

// ---------------------------------------------------------------- patch table

struct Patch {
  uint32_t va;
  const char* name;
  uint8_t expect[8];
  void* handler;
};

const Patch kPatches[] = {
    {0x003B640Bu, "IDirectSound_Release", {0x8B, 0x44, 0x24, 0x04, 0x8D, 0x48, 0xF8, 0xF7},
     reinterpret_cast<void*>(&HookDeviceRelease)},
    {0x003B6421u, "IDirectSoundBuffer_Release", {0x8B, 0x44, 0x24, 0x04, 0x8D, 0x48, 0xE4, 0xF7},
     reinterpret_cast<void*>(&HookBufferRelease)},
    {0x003B702Fu, "IDirectSound_DownloadEffectsImage",
     {0x55, 0x8B, 0xEC, 0xFF, 0x75, 0x18, 0x8B, 0x45},
     reinterpret_cast<void*>(&HookDownloadEffectsImage)},
    {0x003B7056u, "IDirectSound_SetEffectData",
     {0x55, 0x8B, 0xEC, 0xFF, 0x75, 0x1C, 0x8B, 0x45},
     reinterpret_cast<void*>(&HookSetEffectData)},
    {0x003B7080u, "IDirectSound_SetMixBinHeadroom",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
     reinterpret_cast<void*>(&HookSetMixBinHeadroom)},
    {0x003B70A0u, "IDirectSoundBuffer_SetEG", {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferSetEG)},
    {0x003B70BCu, "IDirectSoundBuffer_SetFilter",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferSetFilter)},
    {0x003B70D8u, "IDirectSoundBuffer_SetMixBinVolumes_8",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferSetMixBinVolumes8)},
    {0x003B70F4u, "IDirectSoundBuffer_Play", {0xFF, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferPlay)},
    {0x003B7130u, "IDirectSoundBuffer_StopEx", {0xFF, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferStopEx)},
    {0x003B7154u, "IDirectSoundBuffer_Pause", {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferPause)},
    {0x003B7170u, "IDirectSoundBuffer_SetLoopRegion",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
     reinterpret_cast<void*>(&HookBufferSetLoopRegion)},
    {0x003B7190u, "IDirectSoundBuffer_GetStatus",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferGetStatus)},
    {0x003B71ACu, "IDirectSoundBuffer_GetCurrentPosition",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
     reinterpret_cast<void*>(&HookBufferGetCurrentPosition)},
    {0x003B71CCu, "IDirectSoundBuffer_SetCurrentPosition",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferSetCurrentPosition)},
    {0x003B75B1u, "IDirectSoundBuffer_SetFrequency",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferSetFrequency)},
    {0x003B75CDu, "IDirectSoundBuffer_SetMixBins",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
     reinterpret_cast<void*>(&HookBufferSetMixBins)},
    {0x003B7AFFu, "IDirectSoundBuffer_SetBufferData",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
     reinterpret_cast<void*>(&HookBufferSetBufferData)},
    {0x003B8095u, "IDirectSound_CreateSoundBuffer",
     {0xFF, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x08},
     reinterpret_cast<void*>(&HookCreateSoundBuffer)},
    {0x003B80B9u, "IDirectSound_SetI3DL2Listener",
     {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
     reinterpret_cast<void*>(&HookSetI3DL2Listener)},
    {0x003B827Fu, "DirectSoundCreate", {0x55, 0x8B, 0xEC, 0x51, 0x56, 0x57, 0xE8, 0x34},
     reinterpret_cast<void*>(&HookDirectSoundCreate)},
    {0x003B82C6u, "DirectSoundCreateBuffer",
     {0x55, 0x8B, 0xEC, 0x51, 0x83, 0x65, 0xFC, 0x00},
     reinterpret_cast<void*>(&HookDirectSoundCreateBuffer)},
};

bool WriteJump(uint32_t va, const uint8_t* expect, void* handler, const char* name) {
  auto* bytes = guest::ptr<uint8_t>(va);
  if (va < kDsoundLow || va >= kDsoundHigh) {
    rt::log_line("[dsnd] hook %s @ %08X is outside the DSOUND section (not patched)", name, va);
    return false;
  }
  if (std::memcmp(bytes, expect, 8) != 0) {
    rt::log_line("[dsnd] prologue mismatch at %08X: %02X %02X %02X %02X %02X %02X %02X %02X "
                 "(not patched)",
                 va, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                 bytes[7]);
    return false;
  }
  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[dsnd] VirtualProtect(%08X) failed err=%lu", va, GetLastError());
    return false;
  }
  bytes[0] = 0xE9;
  const int32_t displacement = static_cast<int32_t>(reinterpret_cast<uintptr_t>(handler) -
                                                    (static_cast<uintptr_t>(va) + 5));
  std::memcpy(bytes + 1, &displacement, sizeof(displacement));
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  rt::log_line("[dsnd] hook %s @ %08X -> host %p", name, va, handler);
  return true;
}
}  // namespace detail

bool install() {
  if (detail::g_installed) {
    return true;
  }
  uint32_t patched = 0;
  for (const detail::Patch& patch : detail::kPatches) {
    if (detail::WriteJump(patch.va, patch.expect, patch.handler, patch.name)) {
      ++patched;
    }
  }
  detail::g_installed =
      patched == sizeof(detail::kPatches) / sizeof(detail::kPatches[0]);
  rt::log_line("[dsnd] M5 hooks installed: %u/%u (DirectSound HLE, WASAPI sink on first Play)",
               patched,
               static_cast<uint32_t>(sizeof(detail::kPatches) / sizeof(detail::kPatches[0])));
  return detail::g_installed;
}

Stats& stats() {
  return detail::g_stats;
}

}  // namespace dsound
