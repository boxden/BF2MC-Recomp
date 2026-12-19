// MMIO emulator - register shadow, device status, fence completion
// (split from mmio.cpp, EV-0027).
#include "runtime/mmio_internal.h"

#include <cstdio>
#include <cstring>

namespace mmio {
namespace detail {

void LogOnce(uint32_t va, char kind, const char* width, const char* text) {
  // Track 'R' and 'W' independently: the kick handshake alternates read/write
  // on the same register thousands of times per frame, and a single-kind slot
  // would re-log every access (bit per kind caps each address at two lines).
  const uint8_t bit = kind == 'R' ? 1u : 2u;
  uint8_t& seen = g_logged[va];
  if ((seen & bit) != 0) {
    return;
  }
  seen |= bit;
  rt::log_line("[mmio] %c %s %08X %s", kind, width, va, text);
}

uint32_t ShadowGet(uint32_t va) {
  auto it = g_registers.find(va);
  return it == g_registers.end() ? 0 : it->second;
}

int g_fence_logs = 0;

void CompleteSubmittedFence() {
  const uint32_t device = guest::ref<uint32_t>(kD3dDevicePtr);
  if (device == 0) {
    return;
  }
  const uint32_t gate_ptr = guest::ref<uint32_t>(device + 0x30);
  const uint32_t counter = guest::ref<uint32_t>(device + 0x2c);
  if (gate_ptr == 0 || counter < 2) {
    return;
  }
  const uint32_t fence = counter - 2;
  uint32_t& gate = guest::ref<uint32_t>(gate_ptr);
  if (gate >= fence) {
    return;
  }
  gate = fence;
  if (g_fence_logs < 16) {
    ++g_fence_logs;
    rt::log_line("[mmio] fence gate %08X <- %u (counter=%u)", gate_ptr, fence, counter);
  }
}

bool WriteOneToClear(uint32_t va) {
  return va == kNv2aIntr0 || va == kNv2aPfifoIntr || va == kNv2aPraminIntr;
}

void ShadowWrite(uint32_t va, uint32_t value, uint32_t mask) {
  const uint32_t old = ShadowGet(va);
  const uint32_t written =
      WriteOneToClear(va) ? (old & ~value) & mask : value & mask;
  g_registers[va] = (old & ~mask) | written;
}

uint32_t DeviceRead(uint32_t va) {
  if (va == kApuDspStatus) {
    return kApuDspFreeSlots << 2;
  }
  if (va == kAc97Status) {
    return 0x100u;
  }
  if (va == kAc97DmaControl0 || va == kAc97DmaControl1) {
    return ShadowGet(va) & ~0x02u;
  }
  if (va == kNv2aKick) {
    return ShadowGet(va) & ~kNv2aKickBit;
  }
  if (va == kNv2aChannelGet) {
    return ShadowGet(kNv2aChannelPut) & kNv2aDmaMask;
  }
  if (va == kNv2aCache1Status || va == kNv2aPushReady) {
    return ShadowGet(va) | kNv2aIdleBit;
  }
  if (va == kNv2aDmaPush) {
    return ShadowGet(va) & ~kNv2aIdleBit;
  }
  return ShadowGet(va);
}

}  // namespace detail
}  // namespace mmio
