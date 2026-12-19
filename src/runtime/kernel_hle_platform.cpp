#include "runtime/kernel_hle_internal.h"

namespace hle {


uint32_t __stdcall GuestQueryPerformanceFrequency(uint32_t out_va) {
  g_tsc_frequency_calls.fetch_add(1, std::memory_order_relaxed);
  if (out_va != 0) {
    guest::ref<uint32_t>(out_va) = static_cast<uint32_t>(g_guest_tsc_frequency);
    guest::ref<uint32_t>(out_va + 4) = static_cast<uint32_t>(g_guest_tsc_frequency >> 32);
  }
  return 1;
}



uint64_t MeasureHostTscFrequency() {
  LARGE_INTEGER frequency{};
  if (QueryPerformanceFrequency(&frequency) == 0 || frequency.QuadPart <= 0) {
    return 0;
  }
  LARGE_INTEGER start{};
  LARGE_INTEGER now{};
  QueryPerformanceCounter(&start);
  const uint64_t tsc_start = __rdtsc();
  do {
    QueryPerformanceCounter(&now);
  } while (now.QuadPart - start.QuadPart < frequency.QuadPart / 50);  // 20 ms
  const uint64_t tsc_end = __rdtsc();
  const uint64_t elapsed = static_cast<uint64_t>(now.QuadPart - start.QuadPart);
  if (tsc_end <= tsc_start || elapsed == 0) {
    return 0;
  }
  return (tsc_end - tsc_start) * static_cast<uint64_t>(frequency.QuadPart) / elapsed;
}



void InstallGuestTscFrequency() {
  uint8_t* code = guest::ptr<uint8_t>(kGuestQueryPerformanceFrequency);
  if (std::memcmp(code, kQueryPerformanceFrequencyCode, sizeof(kQueryPerformanceFrequencyCode)) !=
      0) {
    rt::log_line("[hle] XQueryPerformanceFrequency %08X prologue mismatch; rdtsc clock left at "
                 "the console rate",
                 kGuestQueryPerformanceFrequency);
    return;
  }
  const uint64_t host_hz = MeasureHostTscFrequency();
  if (host_hz == 0) {
    rt::log_line("[hle] host TSC frequency unavailable; rdtsc clock left at the console rate");
    return;
  }
  g_guest_tsc_frequency = host_hz;
  DWORD old = 0;
  if (!VirtualProtect(code, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[hle] VirtualProtect(%08X) failed err=%lu; rdtsc clock left at the console rate",
                 kGuestQueryPerformanceFrequency, GetLastError());
    return;
  }
  code[0] = 0xE9;
  const int32_t displacement = static_cast<int32_t>(
      reinterpret_cast<uintptr_t>(&GuestQueryPerformanceFrequency) -
      (reinterpret_cast<uintptr_t>(code) + 5));
  std::memcpy(code + 1, &displacement, sizeof(displacement));
  DWORD ignored = 0;
  VirtualProtect(code, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), code, 5);
  rt::log_line("[hle] guest TSC frequency %llu Hz (console 733332309, x%.2f)",
               static_cast<unsigned long long>(host_hz),
               static_cast<double>(host_hz) / 733332309.0);
}

// EV-0152: Lock2DSurface (0x370480) and Lock3DSurface (0x370520) turn the
// D3DLOCK flag 0x40 into `pBits |= 0xF0000000`. On Xbox that is the shadow-RAM
// aperture — a second CPU mapping of the same 64 MiB DRAM (xboxdevwiki "Memory"),
// so D3DX texture/cubemap uploads can memcpy through it. A Win32 process cannot
// map above 0x7FFE0000, so the guest copy loop faults on the first row
// (mission zone_01a, EnvmapWeaponLow_cubemap.sux, EV-0149). FUN_00370250 has
// already OR-ed 0x80000000 into pBits, which is our mapped cached alias of the
// same physical bytes — NOP-ing the `or ecx,0xF0000000` keeps the pointer in
// the alias we do map. The two sites are the only `or r32,0xF0000000` producers
// of CPU-dereferenced pointers in the image.


void NopGuestShadowRamOr(uint32_t va) {
  uint8_t* code = guest::ptr<uint8_t>(va);
  if (std::memcmp(code, kLockOrShadowCode, sizeof(kLockOrShadowCode)) != 0) {
    rt::log_line("[hle] shadow-RAM alias site %08X prologue mismatch; left as is", va);
    return;
  }
  DWORD old = 0;
  if (!VirtualProtect(code, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[hle] VirtualProtect(%08X) failed err=%lu; shadow-RAM alias left as is",
                 va, GetLastError());
    return;
  }
  std::memcpy(code, kLockOrShadowNop, sizeof(kLockOrShadowNop));
  DWORD ignored = 0;
  VirtualProtect(code, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), code, sizeof(kLockOrShadowNop));
  rt::log_line("[hle] shadow-RAM alias NOP at %08X (pBits stays phys|0x80000000)", va);
}



void InstallGuestShadowRamAliases() {
  for (uint32_t va : kGuestLockOrShadowSites) {
    NopGuestShadowRamOr(va);
  }
}



}  // namespace hle
