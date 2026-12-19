#include "runtime/kernel_hle_internal.h"

namespace hle {


const KernelNameEntry* FindName(uint32_t ordinal) {
  for (const auto& entry : kKernelNames) {
    if (entry.ordinal == ordinal) {
      return &entry;
    }
  }
  return nullptr;
}



const char* NameOf(uint32_t ordinal) {
  const KernelNameEntry* entry = FindName(ordinal);
  return entry != nullptr ? entry->name : "<unknown>";
}



bool KindOfData(uint32_t ordinal) {
  const KernelNameEntry* entry = FindName(ordinal);
  return entry != nullptr && entry->kind == KernelKind::Data;
}



FakeKernelData* FakeData() {
  return guest::ptr<FakeKernelData>(g_fake_data_va);
}



uint32_t DataVa(uint32_t ordinal) {
  const uint32_t base = g_fake_data_va;
  switch (ordinal) {
    case 0x10: return base + offsetof(FakeKernelData, ex_event_object_type);
    case 0x28: return base + offsetof(FakeKernelData, hal_disk_cache_partitions);
    case 0x47: return base + offsetof(FakeKernelData, io_file_object_type);
    case 0x9C: return base + offsetof(FakeKernelData, ke_tick_count);
    case 0xA4: return base + offsetof(FakeKernelData, launch_data_page);
    case 0x103: return base + offsetof(FakeKernelData, ps_thread_object_type);
    case 0x142: return base + offsetof(FakeKernelData, hardware_info);
    case 0x143: return base + offsetof(FakeKernelData, hd_key);
    case 0x144: return base + offsetof(FakeKernelData, krnl_version);
    case 0x145: return base + offsetof(FakeKernelData, signature_key);
    case 0x146: return base + offsetof(FakeKernelData, xe_image_file_name);
    case 0x162: return base + offsetof(FakeKernelData, alt_signature_keys);
    case 0x165: return base + offsetof(FakeKernelData, idex_channel_object);
    default: return 0;
  }
}

// ---------------------------------------------------------------------------
// Guest handle table (events, threads, mutants, semaphores).
// ---------------------------------------------------------------------------


}  // namespace hle
