// kernel_hle file services - directory enumeration: wildcard match, record build, query dir/volume (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

bool WildcardMatch(const char* pattern, const char* name) {
  while (*pattern != '\0') {
    if (*pattern == '*') {
      ++pattern;
      if (*pattern == '\0') {
        return true;
      }
      for (const char* p = name; *p != '\0'; ++p) {
        if (WildcardMatch(pattern, p)) {
          return true;
        }
      }
      return false;
    }
    if (*name == '\0') {
      return false;
    }
    if (*pattern != '?' &&
        std::tolower(static_cast<unsigned char>(*pattern)) !=
            std::tolower(static_cast<unsigned char>(*name))) {
      return false;
    }
    ++pattern;
    ++name;
  }
  return *name == '\0';
}



size_t DirectoryRecordSize(uint32_t info_class) {
  switch (info_class) {
    case 0x01: return 0x40;  // FileDirectoryInformation
    case 0x02: return 0x44;  // FileFullDirectoryInformation
    case 0x03: return 0x5E;  // FileBothDirectoryInformation
    case 0x0C: return 0x0C;  // FileNamesInformation
    default: return 0;
  }
}




uint32_t BuildDirectoryRecord(uint8_t* dst, uint32_t info_class, const std::string& name,
                              const HostStat& st) {
  const size_t header = DirectoryRecordSize(info_class);
  std::memset(dst, 0, header);
  if (info_class == 0x0C) {
    const uint32_t len = static_cast<uint32_t>(name.size());
    std::memcpy(dst + 0x08, &len, 4);
  } else {
    std::memcpy(dst + 0x08, &st.creation, 8);
    std::memcpy(dst + 0x10, &st.access, 8);
    std::memcpy(dst + 0x18, &st.write, 8);
    std::memcpy(dst + 0x20, &st.write, 8);
    std::memcpy(dst + 0x28, &st.size, 8);
    std::memcpy(dst + 0x30, &st.allocation, 8);
    std::memcpy(dst + 0x38, &st.attributes, 4);
    const uint32_t len = static_cast<uint32_t>(name.size());
    std::memcpy(dst + 0x3C, &len, 4);
  }
  std::memcpy(dst + header, name.data(), name.size());
  return static_cast<uint32_t>(header + name.size());
}




uint32_t __stdcall K_NtQueryDirectoryFile(
    uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context, uint32_t iosb,
    uint32_t info, uint32_t length, uint32_t info_class, uint32_t file_name,
    uint32_t restart) {
  teb::HostScope host_scope;
  LogCall("NtQueryDirectoryFile", handle, info, length, info_class);
  (void)event;
  (void)apc;
  (void)apc_context;
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File || !entry.directory) {
    SetIosb(iosb, kStatusInvalidHandle, 0);
    return kStatusInvalidHandle;
  }
  const size_t header = DirectoryRecordSize(info_class);
  if (header == 0) {
    rt::log_line("[vfs] NtQueryDirectoryFile \"%s\": unsupported class %X",
                 entry.path.c_str(), info_class);
    SetIosb(iosb, kStatusNotSupported, 0);
    return kStatusNotSupported;
  }
  std::string pattern = "*";
  if (file_name != 0) {
    ReadGuestString(file_name, pattern);
  }
  const bool rescan = restart != 0 || !entry.dir_scanned || entry.dir_class != info_class ||
                      file_name != 0;
  std::vector<std::string> names;
  if (rescan) {
    if (!vfs::list_dir(entry.path, names)) {
      SetIosb(iosb, kStatusObjectPathNotFound, 0);
      return kStatusObjectPathNotFound;
    }
    std::vector<std::string> filtered;
    for (const auto& name : names) {
      if (WildcardMatch(pattern.c_str(), name.c_str())) {
        filtered.push_back(name);
      }
    }
    names.swap(filtered);
  } else {
    names = entry.dir_entries;
  }
  // EV-0138: the Xbox NtQueryDirectoryFile has no ReturnSingleEntry argument
  // (10-arg ABI), and FATX answers with one record per call. Every engine
  // caller reads only the first record of the reply (FUN_0018642B in
  // 0x18642B, FUN_00016D28 in 0x16D28), so packing several entries into the
  // buffer skipped files and desynchronised the continuation index.
  size_t index = rescan ? 0 : entry.dir_index;
  HostStat st{};
  while (index < names.size()) {
    if (StatHost(entry.path + "\\" + names[index], st)) {
      break;
    }
    ++index;
  }
  auto store_progress = [&](size_t next_index) {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    auto it = g_handles.find(handle);
    if (it == g_handles.end()) {
      return;
    }
    it->second.dir_scanned = true;
    it->second.dir_index = next_index;
    it->second.dir_class = static_cast<uint16_t>(info_class);
    if (rescan) {
      it->second.dir_entries = names;
    }
  };
  if (index >= names.size()) {
    store_progress(index);
    SetIosb(iosb, kStatusNoMoreFiles, 0);
    return kStatusNoMoreFiles;
  }
  const uint32_t record = static_cast<uint32_t>(header + names[index].size());
  if (record > length) {
    SetIosb(iosb, kStatusBufferTooSmall, 0);
    return kStatusBufferTooSmall;
  }
  BuildDirectoryRecord(guest::ptr<uint8_t>(info), info_class, names[index], st);
  const uint32_t next = 0;
  std::memcpy(guest::ptr<uint8_t>(info), &next, 4);
  store_progress(index + 1);
  SetIosb(iosb, kStatusSuccess, record);
  return kStatusSuccess;
}




uint32_t __stdcall K_NtQueryVolumeInformationFile(uint32_t handle, uint32_t iosb,
                                                  uint32_t info, uint32_t length,
                                                  uint32_t info_class) {
  teb::HostScope host_scope;
  LogCall("NtQueryVolumeInformationFile", handle, info, length, info_class);
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || (entry.type != ObjType::File &&
                                          entry.type != ObjType::SymbolicLink)) {
    SetIosb(iosb, kStatusInvalidHandle, 0);
    return kStatusInvalidHandle;
  }
  uint32_t written = 0;
  // FILE_INFORMATION_CLASS (volume query): 1 Volume, 2 Label, 3 Size,
  // 4 Device, 5 Attribute, 6 Control, 7 FullSize (EV-0021). The guest
  // XapiInitProcess (0x11724 -> 0x116B3) validates the FATX cluster size on
  // \Device\Harddisk0\Partition1 via class 3: SectorsPerAllocationUnit *
  // BytesPerSector must be 0x4000.
  const bool disk = entry.writable;
  switch (info_class) {
    case 1: {  // FileFsVolumeInformation
      if (length < 0x14) break;
      std::memset(guest::ptr<uint8_t>(info), 0, 0x14);
      guest::ref<uint32_t>(info + 0x08) = 0x42464D43;  // "CMFB" volume serial
      guest::ref<uint32_t>(info + 0x0C) = 0;           // label length
      written = 0x14;
      break;
    }
    case 2: {  // FileFsLabelInformation
      if (length < 4) break;
      guest::ref<uint32_t>(info) = 0;
      written = 4;
      break;
    }
    case 3: {  // FileFsSizeInformation
      if (length < 0x18) break;
      std::memset(guest::ptr<uint8_t>(info), 0, 0x18);
      const uint64_t clusters = disk ? 0x40000u : 0x20000u;  // 4 GiB / 2 GiB
      guest::ref<uint64_t>(info + 0x00) = clusters;
      guest::ref<uint64_t>(info + 0x08) = clusters;
      if (disk) {
        guest::ref<uint32_t>(info + 0x10) = 32;  // 32 * 512 = 16 KiB FATX cluster
        guest::ref<uint32_t>(info + 0x14) = 512;
      } else {
        guest::ref<uint32_t>(info + 0x10) = 4;  // 4 * 512 = 2 KiB
        guest::ref<uint32_t>(info + 0x14) = 512;
      }
      written = 0x18;
      break;
    }
    case 4: {  // FileFsDeviceInformation
      if (length < 8) break;
      guest::ref<uint32_t>(info + 0x00) = disk ? 7 : 2;  // DISK / CD_ROM
      guest::ref<uint32_t>(info + 0x04) = disk ? 0 : 2;  // READ_ONLY_DEVICE
      written = 8;
      break;
    }
    case 5: {  // FileFsAttributeInformation
      if (length < 0x14) break;
      std::memset(guest::ptr<uint8_t>(info), 0, 0x14);
      guest::ref<uint32_t>(info + 0x00) = 0x0F;  // case-sensitive/preserved/unicode
      guest::ref<uint32_t>(info + 0x04) = 42;    // FATX max component name
      // EV-0023: the consumer at 0x1611E compares [info+8] with 4 and [info+0xC]
      // with 'FATX' as a dword, so the name length counts ASCII bytes.
      guest::ref<uint32_t>(info + 0x08) = 4;  // "FATX" in bytes
      std::memcpy(guest::ptr<uint8_t>(info + 0x0C), "FATX", 4);
      written = 0x14;
      break;
    }
    case 7: {  // FileFsFullSizeInformation
      if (length < 0x20) break;
      std::memset(guest::ptr<uint8_t>(info), 0, 0x20);
      const uint64_t clusters = disk ? 0x40000u : 0x20000u;
      guest::ref<uint64_t>(info + 0x00) = clusters;
      guest::ref<uint64_t>(info + 0x08) = clusters;
      guest::ref<uint64_t>(info + 0x10) = clusters;
      guest::ref<uint32_t>(info + 0x18) = disk ? 32 : 4;
      guest::ref<uint32_t>(info + 0x1C) = 512;
      written = 0x20;
      break;
    }
    default:
      rt::log_line("[vfs] NtQueryVolumeInformationFile: unsupported class %X", info_class);
      SetIosb(iosb, kStatusNotSupported, 0);
      return kStatusNotSupported;
  }
  if (written == 0) {
    SetIosb(iosb, kStatusInfoLengthMismatch, 0);
    return kStatusInfoLengthMismatch;
  }
  SetIosb(iosb, kStatusSuccess, written);
  return kStatusSuccess;
}

}  // namespace hle
