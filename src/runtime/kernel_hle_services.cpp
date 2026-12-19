#include "runtime/kernel_hle_internal.h"

namespace hle {


// ---------------------------------------------------------------------------
// HLE: remaining kernel services (device/IRP, HAL, APU, exceptions)
// ---------------------------------------------------------------------------

uint32_t __stdcall K_RtlRaiseException(uint32_t record) {
  teb::HostScope host_scope;
  uint32_t code = 0;
  if (record != 0) {
    code = guest::ref<uint32_t>(record);
  }
  rt::log_line("[knl] RtlRaiseException code=%08X on thread %lu", code,
               GetCurrentThreadId());
  (void)host_scope;
  ExitThread(code != 0 ? code : 1u);
}



uint32_t __stdcall K_RtlUnwind(uint32_t target_frame, uint32_t target_ip,
                               uint32_t exception_record, uint32_t return_value) {
  teb::HostScope host_scope;
  LogCall("RtlUnwind", target_frame, target_ip, exception_record, return_value);
  return kStatusSuccess;
}



uint32_t __stdcall K_IoCreateDevice(uint32_t device_object, uint32_t extension_size,
                                    uint32_t device_name, uint32_t device_type,
                                    uint32_t exclusive, uint32_t out_device) {
  teb::HostScope host_scope;
  LogCall("IoCreateDevice", device_object, device_name, device_type);
  (void)extension_size;
  (void)exclusive;
  if (out_device != 0) {
    guest::ref<uint32_t>(out_device) = device_object;
  }
  return kStatusSuccess;
}



uint32_t __stdcall K_IoInvalidDeviceRequest(uint32_t irp, uint32_t device_object) {
  teb::HostScope host_scope;
  LogCall("IoInvalidDeviceRequest", irp, device_object);
  return kStatusSuccess;
}



uint32_t __stdcall K_IofCompleteRequest(uint32_t irp, uint32_t priority_boost) {
  teb::HostScope host_scope;
  LogCall("IofCompleteRequest", irp, priority_boost);
  return kStatusSuccess;
}



uint32_t __stdcall K_IoStartPacket(uint32_t device_object, uint32_t irp, uint32_t key,
                                   uint32_t cancel_routine) {
  teb::HostScope host_scope;
  LogCall("IoStartPacket", device_object, irp, key, cancel_routine);
  return kStatusSuccess;
}



uint32_t __stdcall K_IoStartNextPacket(uint32_t device_object, uint32_t cancel_routine) {
  teb::HostScope host_scope;
  LogCall("IoStartNextPacket", device_object, cancel_routine);
  return kStatusSuccess;
}

// EV-0023: FileFsAttributeInformation (class 5) layout proven by the consumer
// at 0x1611E..0x16138: the returned buffer holds the file system name length at
// +8 and the ANSI name at +0xC ("FATX" for the harddisk volumes).


// EV-0023: FileFsAttributeInformation (class 5) layout proven by the consumer
// at 0x1611E..0x16138: the returned buffer holds the file system name length at
// +8 and the ANSI name at +0xC ("FATX" for the harddisk volumes).
uint32_t __stdcall K_IoQueryVolumeInformation(uint32_t device_object, uint32_t fs_class,
                                              uint32_t length, uint32_t fs_info,
                                              uint32_t iosb) {
  teb::HostScope host_scope;
  LogCall("IoQueryVolumeInformation", device_object, fs_class, length, fs_info);
  if (fs_class == 5 && fs_info != 0 && length >= 0x10) {
    bool writable = true;
    {
      std::lock_guard<std::mutex> lock(g_object_mutex);
      auto it = g_object_handles.find(device_object);
      if (it != g_object_handles.end()) {
        HandleEntry entry{};
        if (GetHandleEntry(it->second, &entry)) {
          writable = entry.writable;
        }
      }
    }
    const char* fs_name = writable ? "FATX" : "GDFX";
    auto* out = guest::ptr<uint8_t>(fs_info);
    std::memset(out, 0, length);
    guest::ref<uint32_t>(fs_info + 8) = 4;
    std::memcpy(out + 0xC, fs_name, 4);
    // The consumer at 0x1612D..0x16152 reads FILE_OBJECT+8 and takes the volume
    // block size from it: [ctx+0] for GDFX, [ctx+0x1C] for FATX.
    const uint32_t context = FileObjectContext(device_object);
    if (context != 0) {
      if (writable) {
        guest::ref<uint32_t>(context) = 0;
        guest::ref<uint32_t>(context + 0x1C) = 0x4000;  // FATX cluster size
      } else {
        guest::ref<uint32_t>(context) = 0x800;  // DVD sector size
      }
    }
    // EV-0024: the only call site (0x160F2..0x16101) passes `lea [ebp-4]` as the
    // IoStatusBlock, i.e. a 4-byte out slot flush against the saved EBP at [ebp].
    // Writing the 8-byte IO_STATUS_BLOCK here overwrote saved EBP with the
    // Information dword (0x10) and crashed the caller's epilogue, so only the
    // NTSTATUS is stored, exactly as this build expects.
    if (iosb != 0) {
      guest::ref<uint32_t>(iosb) = kStatusSuccess;
    }
    return kStatusSuccess;
  }
  if (iosb != 0) {
    guest::ref<uint32_t>(iosb) = kStatusInvalidDeviceRequest;
  }
  return kStatusInvalidDeviceRequest;
}



uint32_t __stdcall K_IoDismountVolumeByName(uint32_t name) {
  teb::HostScope host_scope;
  LogCall("IoDismountVolumeByName", name);
  return kStatusSuccess;
}



uint32_t __stdcall K_MmQueryStatistics(uint32_t out_stats) {
  teb::HostScope host_scope;
  LogCall("MmQueryStatistics", out_stats);
  // XMEMORYSTATISTICS is 0x20 bytes (dwLength..dwAvailVirtual). The old 0x40
  // memset overflowed callers with smaller buffers: GlobalMemoryStatus @0x185946
  // passes a 0x24-byte stack buffer, and the extra 0x1C bytes zeroed its saved
  // frame including [ebp+8] -- the next instruction then wrote through NULL
  // (ACCESS_VIOLATION write at 00000004, eip=00185962).
  if (out_stats != 0) {
    std::memset(guest::ptr<uint8_t>(out_stats), 0, 0x20);
  }
  return kStatusSuccess;
}



uint32_t __stdcall K_MmLockUnlockBufferPages(uint32_t base, uint32_t size, uint32_t unlock) {
  teb::HostScope host_scope;
  LogCall("MmLockUnlockBufferPages", base, size, unlock);
  return kStatusSuccess;
}



uint32_t __stdcall K_MmLockUnlockPhysicalPage(uint32_t va, uint32_t unlock) {
  teb::HostScope host_scope;
  LogCall("MmLockUnlockPhysicalPage", va, unlock);
  return kStatusSuccess;
}

// Two arguments, not six: every call site pushes (level, &irql) and the service
// returns the vector used for KeInitializeInterrupt. Guest sites 0x3B95D7
// (level 5), 0x36B1EE (level 3) and 0x3BE571 (level 6) all push exactly two
// values; an arg-count mismatch here desynchronises the guest ESP.


// Two arguments, not six: every call site pushes (level, &irql) and the service
// returns the vector used for KeInitializeInterrupt. Guest sites 0x3B95D7
// (level 5), 0x36B1EE (level 3) and 0x3BE571 (level 6) all push exactly two
// values; an arg-count mismatch here desynchronises the guest ESP.
uint32_t __stdcall K_HalGetInterruptVector(uint32_t level, uint32_t out_irql) {
  teb::HostScope host_scope;
  LogCall("HalGetInterruptVector", level, out_irql);
  if (out_irql != 0) {
    guest::ref<uint8_t>(out_irql) = 0;  // PASSIVE_LEVEL
  }
  return 0x20;  // vector only feeds KeInitializeInterrupt, which is a stub
}

// Seven arguments (no affinity); see the call sites at 0x3BE57D, 0x3B95E4 and
// 0x36B1FB.


// Seven arguments (no affinity); see the call sites at 0x3BE57D, 0x3B95E4 and
// 0x36B1FB.
uint32_t __stdcall K_KeInitializeInterrupt(uint32_t interrupt, uint32_t service_routine,
                                           uint32_t service_context, uint32_t vector,
                                           uint32_t irql, uint32_t mode, uint32_t shared) {
  teb::HostScope host_scope;
  LogCall("KeInitializeInterrupt", interrupt, service_routine, service_context, vector,
          irql, mode);
  (void)shared;
  return kStatusSuccess;
}



uint32_t __stdcall K_AvGetSavedDataAddress() {
  teb::HostScope host_scope;
  LogCall("AvGetSavedDataAddress");
  return 0;
}



uint32_t __stdcall K_AvSetSavedDataAddress(uint32_t address) {
  teb::HostScope host_scope;
  LogCall("AvSetSavedDataAddress", address);
  return kStatusSuccess;
}



uint32_t __stdcall K_AvSendTVEncoderOption(uint32_t option, uint32_t input,
                                           uint32_t length, uint32_t output) {
  teb::HostScope host_scope;
  LogCall("AvSendTVEncoderOption", option, input, length, output);
  return kStatusSuccess;
}



uint32_t __stdcall K_AvSetDisplayMode(uint32_t avp, uint32_t mode, uint32_t width,
                                      uint32_t height, uint32_t bpp, uint32_t flags) {
  teb::HostScope host_scope;
  LogCall("AvSetDisplayMode", avp, mode, width, height);
  (void)bpp;
  (void)flags;
  return kStatusSuccess;
}

// EV-0034: no PCI devices are emulated, so the config space is a virtual
// 256-byte window per (bus, slot). Reads return what the guest wrote before
// (zero initially) instead of leaving the caller's buffer untouched: the D3D
// section does read-modify-write on offset 0x4C right after selecting the bus
// with `out 0x80C0, al` (site 0x36B299, args bus/slot/offset/buffer/len/write).


// EV-0034: no PCI devices are emulated, so the config space is a virtual
// 256-byte window per (bus, slot). Reads return what the guest wrote before
// (zero initially) instead of leaving the caller's buffer untouched: the D3D
// section does read-modify-write on offset 0x4C right after selecting the bus
// with `out 0x80C0, al` (site 0x36B299, args bus/slot/offset/buffer/len/write).
std::map<std::pair<uint32_t, uint32_t>, std::vector<uint8_t>>& PciConfig() {
  static std::map<std::pair<uint32_t, uint32_t>, std::vector<uint8_t>> space;
  return space;
}



uint32_t __stdcall K_HalReadWritePCISpace(uint32_t bus, uint32_t slot, uint32_t offset,
                                          uint32_t buffer, uint32_t length, uint32_t write) {
  teb::HostScope host_scope;
  LogCall("HalReadWritePCISpace", bus, slot, offset, buffer, length, write);
  auto& space = PciConfig();
  std::vector<uint8_t>& device = space[{bus, slot}];
  if (device.empty()) {
    device.resize(256);
  }
  if (buffer == 0 || length > 256 || offset + length > 256) {
    return kStatusSuccess;
  }
  uint8_t* memory = guest::ptr<uint8_t>(buffer);
  if (write != 0) {
    std::memcpy(device.data() + offset, memory, length);
  } else {
    std::memcpy(memory, device.data() + offset, length);
  }
  return kStatusSuccess;
}



uint32_t __stdcall K_HalBootSMCVideoMode(uint32_t mode) {
  teb::HostScope host_scope;
  LogCall("HalBootSMCVideoMode", mode);
  return kStatusSuccess;
}



uint32_t __stdcall K_KeSynchronizeExecution(uint32_t interrupt, uint32_t routine,
                                            uint32_t context) {
  teb::HostScope host_scope;
  LogCall("KeSynchronizeExecution", interrupt, routine, context);
  using Routine = uint8_t(__stdcall*)(uint32_t);
  auto fn = reinterpret_cast<Routine>(guest::ptr<uint8_t>(routine));
  return fn(context) != 0 ? 1u : 0u;
}



uint32_t __stdcall K_RtlCompareMemoryUlong(uint32_t source, uint32_t length,
                                           uint32_t pattern) {
  teb::HostScope host_scope;
  LogCall("RtlCompareMemoryUlong", source, length, pattern);
  const auto* p = guest::ptr<const uint32_t>(source);
  const uint32_t count = length / 4;
  uint32_t i = 0;
  while (i < count && p[i] == pattern) {
    ++i;
  }
  return i * 4;
}

// ---------------------------------------------------------------------------
// HLE: time conversion
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// HLE: misc kernel services
// ---------------------------------------------------------------------------

uint32_t __cdecl K_DbgPrint(const char* format, ...) {
  teb::HostScope host_scope;
  char buffer[1024];
  va_list args;
  va_start(args, format);
  std::vsnprintf(buffer, sizeof(buffer), format, args);
  va_end(args);
  ++g_stats.calls;
  rt::log_line("[dbg] %s", buffer);
  return 0;
}



uint32_t __stdcall K_ExQueryNonVolatileSetting(uint32_t index, uint32_t type_ptr,
                                               uint32_t value_ptr, uint32_t value_length,
                                               uint32_t result_length) {
  teb::HostScope host_scope;
  LogCall("ExQueryNonVolatileSetting", index, type_ptr, value_ptr, value_length);
  if (type_ptr != 0) {
    guest::ref<uint32_t>(type_ptr) = 0;
  }
  if (value_ptr != 0 && value_length != 0) {
    std::memset(guest::ptr<uint8_t>(value_ptr), 0, value_length);
  }
  if (result_length != 0) {
    guest::ref<uint32_t>(result_length) = 0;
  }
  return 0xC0000001u;  // STATUS_UNSUCCESSFUL: no EEPROM settings on PC
}



uint32_t __stdcall K_HalRegisterShutdownNotification(uint32_t object, uint32_t verbose) {
  teb::HostScope host_scope;
  LogCall("HalRegisterShutdownNotification", object, verbose);
  return 0;
}



uint32_t __stdcall K_IoCreateSymbolicLink(uint32_t name, uint32_t target) {
  teb::HostScope host_scope;
  LogCall("IoCreateSymbolicLink", name, target);
  std::string name_text;
  std::string target_text;
  if (ReadGuestString(name, name_text) && ReadGuestString(target, target_text)) {
    vfs::add_link(name_text, target_text);
    rt::log_line("[vfs] symbolic link \"%s\" -> \"%s\"", name_text.c_str(),
                 target_text.c_str());
    return 0;
  }
  return 0xC0000033u;
}



uint32_t __stdcall K_IoDeleteSymbolicLink(uint32_t name) {
  teb::HostScope host_scope;
  LogCall("IoDeleteSymbolicLink", name);
  std::string name_text;
  if (ReadGuestString(name, name_text)) {
    vfs::remove_link(name_text);
  }
  return 0;
}



uint32_t __stdcall K_XMountUtilityDrive(uint32_t format) {
  teb::HostScope host_scope;
  LogCall("XMountUtilityDrive", format);
  return 0;
}



uint32_t __stdcall K_XGetParentalControlSetting() {
  teb::HostScope host_scope;
  LogCall("XGetParentalControlSetting");
  return 0;
}



uint32_t __stdcall K_XeLoadSection(uint32_t section) {
  teb::HostScope host_scope;
  LogCall("XeLoadSection", section);
  return 0;
}



uint32_t __stdcall K_XeUnloadSection(uint32_t section) {
  teb::HostScope host_scope;
  LogCall("XeUnloadSection", section);
  return 0;
}



uint32_t __stdcall K_HalIsResetOrShutdownPending() {
  teb::HostScope host_scope;
  LogCall("HalIsResetOrShutdownPending");
  return 0;
}



void __stdcall K_IoMarkIrpMustComplete(uint32_t irp) {
  teb::HostScope host_scope;
  LogCall("IoMarkIrpMustComplete", irp);
}



uint32_t __stdcall K_KeQueryBasePriorityThread(uint32_t thread) {
  teb::HostScope host_scope;
  LogCall("KeQueryBasePriorityThread", thread);
  return 0;
}



uint32_t __stdcall K_KeSetBasePriorityThread(uint32_t thread, uint32_t priority) {
  teb::HostScope host_scope;
  LogCall("KeSetBasePriorityThread", thread, priority);
  return 0;
}



uint32_t __stdcall K_KeSaveFloatingPointState(uint32_t state) {
  teb::HostScope host_scope;
  LogCall("KeSaveFloatingPointState", state);
  return 0;
}



uint32_t __stdcall K_KeRestoreFloatingPointState(uint32_t state) {
  teb::HostScope host_scope;
  LogCall("KeRestoreFloatingPointState", state);
  return 0;
}



uint32_t __stdcall K_KeCancelTimer(uint32_t timer) {
  teb::HostScope host_scope;
  LogCall("KeCancelTimer", timer);
  return 0;
}



uint32_t __stdcall K_KeInitializeTimerEx(uint32_t timer, uint32_t type) {
  teb::HostScope host_scope;
  LogCall("KeInitializeTimerEx", timer, type);
  return 0;
}



uint32_t __stdcall K_KeSetTimer(uint32_t timer, uint32_t due_lo, uint32_t due_hi,
                                uint32_t dpc) {
  teb::HostScope host_scope;
  LogCall("KeSetTimer", timer, due_lo, due_hi, dpc);
  return 0;
}



uint32_t __stdcall K_KeInitializeDpc(uint32_t dpc, uint32_t routine, uint32_t context) {
  teb::HostScope host_scope;
  LogCall("KeInitializeDpc", dpc, routine, context);
  return 0;
}



uint32_t __stdcall K_KeInsertQueueDpc(uint32_t dpc, uint32_t arg1, uint32_t arg2) {
  teb::HostScope host_scope;
  LogCall("KeInsertQueueDpc", dpc, arg1, arg2);
  return 0;
}



uint32_t __stdcall K_KeRemoveQueueDpc(uint32_t dpc) {
  teb::HostScope host_scope;
  LogCall("KeRemoveQueueDpc", dpc);
  return 0;
}



uint32_t __stdcall K_KeConnectInterrupt(uint32_t interrupt) {
  teb::HostScope host_scope;
  LogCall("KeConnectInterrupt", interrupt);
  return 1;
}



uint32_t __stdcall K_KeDisconnectInterrupt(uint32_t interrupt) {
  teb::HostScope host_scope;
  LogCall("KeDisconnectInterrupt", interrupt);
  return 0;
}



uint32_t __stdcall K_HalReturnToFirmware(uint32_t routine) {
  teb::HostScope host_scope;
  rt::log_line("[knl] HalReturnToFirmware(%u) from %08X", routine, g_guest_caller);
  LogGuestStack(g_guest_esp, g_guest_ebp);
  Fatal("HalReturnToFirmware (guest requested reboot/shutdown)", routine);
}



uint32_t __stdcall K_KeBugCheck(uint32_t code) {
  teb::HostScope host_scope;
  rt::log_line("[knl] KeBugCheck(%u) from %08X", code, g_guest_caller);
  LogGuestStack(g_guest_esp, g_guest_ebp);
  Fatal("KeBugCheck", code);
}



uint32_t __stdcall K_HalInitiateShutdown() {
  teb::HostScope host_scope;
  Fatal("HalInitiateShutdown", 0);
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------


}  // namespace hle
