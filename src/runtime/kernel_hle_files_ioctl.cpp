// kernel_hle file services - NtFsControlFile/NtDeviceIoControlFile (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

uint32_t __stdcall K_NtFsControlFile(uint32_t handle, uint32_t event, uint32_t apc,
                                     uint32_t apc_context, uint32_t iosb, uint32_t code,
                                     uint32_t in_buffer, uint32_t in_length,
                                     uint32_t out_buffer, uint32_t out_length) {
  teb::HostScope host_scope;
  LogCall("NtFsControlFile", handle, code, in_length, out_length);
  (void)event;
  (void)apc;
  (void)apc_context;
  (void)in_buffer;
  (void)out_buffer;
  // FSCTL_DISMOUNT_VOLUME (winioctl.h CTL_CODE(FILE_DEVICE_FILE_SYSTEM=9,
  // 8, METHOD_BUFFERED, FILE_ANY_ACCESS)): the title closes the cache-volume
  // format sequence with it (0x00168CE, right before NtClose). Volumes are host
  // directories here, so there is nothing to dismount.
  constexpr uint32_t kFsctlDismountVolume = 0x00090020u;
  if (code == kFsctlDismountVolume) {
    SetIosb(iosb, kStatusSuccess, 0);
    rt::log_line("[vfs] NtFsControlFile code=%08X dismount handle=%X", code, handle);
    return kStatusSuccess;
  }
  rt::log_line("[vfs] NtFsControlFile code=%08X unsupported", code);
  SetIosb(iosb, kStatusInvalidDeviceRequest, 0);
  return kStatusInvalidDeviceRequest;
}




uint32_t __stdcall K_NtDeviceIoControlFile(
    uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context, uint32_t iosb,
    uint32_t code, uint32_t in_buffer, uint32_t in_length, uint32_t out_buffer,
    uint32_t out_length) {
  teb::HostScope host_scope;
  LogCall("NtDeviceIoControlFile", handle, code, in_length, out_length);
  (void)event;
  (void)apc;
  (void)apc_context;
  (void)in_buffer;
  (void)in_length;
  // IOCTL_DISK_GET_DRIVE_GEOMETRY (winioctl.h CTL_CODE(IOCTL_DISK_BASE=7, 0, ...)).
  // A cache partition whose config area is unformatted is mounted by the FATX
  // driver, which starts with this query (0x0016639); refusing it made
  // XapiInitProcess call HalReturnToFirmware(2) on the first boot with an empty
  // save tree. The geometry is an HLE approximation of a fixed disk: 1024
  // cylinders x 255 tracks x 32 sectors x 512 bytes = 4 GiB.
  constexpr uint32_t kIoctlDiskGetDriveGeometry = 0x00070000u;
  constexpr uint32_t kIoctlDiskGetPartitionInfo = 0x00074004u;
  constexpr uint32_t kMediaTypeFixed = 12u;
  constexpr uint64_t kFakeDiskBytes = 1024ull * 255 * 32 * 512;
  if (code == kIoctlDiskGetDriveGeometry && out_buffer != 0 && out_length >= 0x18) {
    guest::ref<uint64_t>(out_buffer) = 1024;
    guest::ref<uint32_t>(out_buffer + 0x08) = kMediaTypeFixed;
    guest::ref<uint32_t>(out_buffer + 0x0C) = 255;
    guest::ref<uint32_t>(out_buffer + 0x10) = 32;
    guest::ref<uint32_t>(out_buffer + 0x14) = 512;
    SetIosb(iosb, kStatusSuccess, 0x18);
    rt::log_line("[vfs] NtDeviceIoControlFile code=%08X geometry 1024/255/32/512 handle=%X",
                 code, handle);
    return kStatusSuccess;
  }
  // PARTITION_INFORMATION (0x1C): the FATX mount continues with the partition
  // extent once the geometry is known. The whole host volume is one partition
  // starting at offset 0; RecognizedPartition is set so the mount does not
  // reject it as foreign.
  if (code == kIoctlDiskGetPartitionInfo && out_buffer != 0 && out_length >= 0x1C) {
    guest::ref<uint64_t>(out_buffer + 0x00) = 0;            // StartingOffset
    guest::ref<uint64_t>(out_buffer + 0x08) = kFakeDiskBytes;  // PartitionLength
    guest::ref<uint32_t>(out_buffer + 0x10) = 0;            // HiddenSectors
    guest::ref<uint32_t>(out_buffer + 0x14) = 5;            // PartitionNumber
    guest::ref<uint8_t>(out_buffer + 0x18) = 0x0B;          // PartitionType
    guest::ref<uint8_t>(out_buffer + 0x19) = 0;             // BootIndicator
    guest::ref<uint8_t>(out_buffer + 0x1A) = 1;             // RecognizedPartition
    guest::ref<uint8_t>(out_buffer + 0x1B) = 0;             // RewritePartition
    SetIosb(iosb, kStatusSuccess, 0x1C);
    rt::log_line("[vfs] NtDeviceIoControlFile code=%08X partition info len=%llu handle=%X",
                 code, static_cast<unsigned long long>(kFakeDiskBytes), handle);
    return kStatusSuccess;
  }
  rt::log_line("[vfs] NtDeviceIoControlFile code=%08X unsupported", code);
  SetIosb(iosb, kStatusInvalidDeviceRequest, 0);
  return kStatusInvalidDeviceRequest;
}

}  // namespace hle
