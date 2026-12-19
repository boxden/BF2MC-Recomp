#include "runtime/kernel_hle_internal.h"

namespace hle {


uint32_t __stdcall K_ExAllocatePoolWithTag(uint32_t size, uint32_t tag) {
  teb::HostScope host_scope;
  LogCall("ExAllocatePoolWithTag", size, tag);
  const uint32_t block = guest::alloc(size, 16);
  if (block != 0) {
    std::lock_guard<std::mutex> lock(g_pool_mutex);
    g_pool_sizes[block] = static_cast<uint32_t>((size + 15u) & ~15u);
  }
  return block;
}



void __stdcall K_ExFreePool(uint32_t ptr) {
  teb::HostScope host_scope;
  LogCall("ExFreePool", ptr);
  std::lock_guard<std::mutex> lock(g_pool_mutex);
  g_pool_sizes.erase(ptr);
}



uint32_t __stdcall K_ExQueryPoolBlockSize(uint32_t ptr) {
  teb::HostScope host_scope;
  LogCall("ExQueryPoolBlockSize", ptr);
  std::lock_guard<std::mutex> lock(g_pool_mutex);
  auto it = g_pool_sizes.find(ptr);
  return it == g_pool_sizes.end() ? 0 : it->second;
}

// ---------------------------------------------------------------------------
// EV-0033: minimal MCPX GP-DSP model.
//
// The DSound driver appends commands to the block at [device+0x10]->0 (+0x818,
// indices at +0x804/+0x80C), copies the batch into the DMA block it owns, then
// stores the ready marker 3 at block+0x810 and spins until it reads 0 (store
// 0x3B87A7, poll 0x3B87A9). On hardware the GP-DSP consumes the batch and
// clears the mailbox; nothing in the guest does. The pump clears the marker on
// the pages the driver handed to the DSP via MmGetPhysicalAddress, and only for
// the exact marker value, so ordinary DMA buffers are left untouched.
// ---------------------------------------------------------------------------


}  // namespace hle
