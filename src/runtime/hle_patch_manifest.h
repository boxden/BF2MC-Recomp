// Guest code bytes the runtime overwrites in place.
//
// Each range is a single source of truth shared with the Python candidate
// filters (`tools/scripts/hle_patches.py` parses this table). A translated
// body that overlaps one of these ranges cannot be verified by the
// differential stand: `VerifyOriginals()` runs after `hle::init()`, so the
// patched bytes no longer match the recorded `kOrig*` array, and patching
// over an HLE detour would replace the host behaviour the runtime installed.
//
// Keep the numeric literals in this table (no aliases): the Python parser
// reads them directly. Every installer below references the derived aliases.
#pragma once

#include <cstddef>
#include <cstdint>

namespace hle {

struct GuestCodePatchRange {
  uint32_t va;
  uint32_t length;
  const char* what;
};

inline constexpr GuestCodePatchRange kGuestCodePatchRanges[] = {
    {0x00185932u, 5u, "XQueryPerformanceFrequency host-TSC jump"},
    {0x003704C8u, 6u, "Lock2DSurface shadow-RAM alias NOP"},
    {0x00370569u, 6u, "Lock3DSurface shadow-RAM alias NOP"},
    {0x00188BBBu, 5u, "movie stream-get probe detour"},
    {0x001B059Fu, 5u, "stream-update probe detour"},
    {0x001B0212u, 5u, "sound CanFill probe detour"},
    {0x001B0460u, 5u, "sound Scdl probe detour"},
    {0x0025E090u, 5u, "Movie_Play skip detour"},
    {0x0040E78u, 2u, "help-activate gate jump"},
    {0x0040ECFu, 5u, "help reader 0040EC0 skip"},
    {0x0040F2Fu, 5u, "help reader 0040F20 skip"},
    {0x001DC74u, 5u, "mission briefing image call NOP"},
    {0x001DC7Bu, 5u, "mission briefing setup call NOP"},
};

constexpr uint32_t kHlePatchGuestTscVa = kGuestCodePatchRanges[0].va;
constexpr uint32_t kHlePatchGuestTscLen = kGuestCodePatchRanges[0].length;
constexpr uint32_t kHlePatchLock2DVa = kGuestCodePatchRanges[1].va;
constexpr uint32_t kHlePatchLock2DLen = kGuestCodePatchRanges[1].length;
constexpr uint32_t kHlePatchLock3DVa = kGuestCodePatchRanges[2].va;
constexpr uint32_t kHlePatchLock3DLen = kGuestCodePatchRanges[2].length;
constexpr uint32_t kHlePatchStreamGetVa = kGuestCodePatchRanges[3].va;
constexpr uint32_t kHlePatchStreamGetLen = kGuestCodePatchRanges[3].length;
constexpr uint32_t kHlePatchStreamUpdateVa = kGuestCodePatchRanges[4].va;
constexpr uint32_t kHlePatchStreamUpdateLen = kGuestCodePatchRanges[4].length;
constexpr uint32_t kHlePatchCanFillVa = kGuestCodePatchRanges[5].va;
constexpr uint32_t kHlePatchCanFillLen = kGuestCodePatchRanges[5].length;
constexpr uint32_t kHlePatchScdlVa = kGuestCodePatchRanges[6].va;
constexpr uint32_t kHlePatchScdlLen = kGuestCodePatchRanges[6].length;
constexpr uint32_t kHlePatchMovieSkipVa = kGuestCodePatchRanges[7].va;
constexpr uint32_t kHlePatchMovieSkipLen = kGuestCodePatchRanges[7].length;
constexpr uint32_t kHlePatchHelpGateVa = kGuestCodePatchRanges[8].va;
constexpr uint32_t kHlePatchHelpGateLen = kGuestCodePatchRanges[8].length;
constexpr uint32_t kHlePatchHelpReader1Va = kGuestCodePatchRanges[9].va;
constexpr uint32_t kHlePatchHelpReader1Len = kGuestCodePatchRanges[9].length;
constexpr uint32_t kHlePatchHelpReader2Va = kGuestCodePatchRanges[10].va;
constexpr uint32_t kHlePatchHelpReader2Len = kGuestCodePatchRanges[10].length;
constexpr uint32_t kHlePatchBriefingCall1Va = kGuestCodePatchRanges[11].va;
constexpr uint32_t kHlePatchBriefingCall1Len = kGuestCodePatchRanges[11].length;
constexpr uint32_t kHlePatchBriefingCall2Va = kGuestCodePatchRanges[12].va;
constexpr uint32_t kHlePatchBriefingCall2Len = kGuestCodePatchRanges[12].length;

}  // namespace hle
