// kernel_hle file services - NtQueryInformationFile/NtSetInformationFile/NtQueryFullAttributesFile (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

uint32_t __stdcall K_NtQueryInformationFile(uint32_t handle, uint32_t iosb, uint32_t info,
                                            uint32_t length, uint32_t info_class) {
  teb::HostScope host_scope;
  LogCall("NtQueryInformationFile", handle, info, length, info_class);
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
    SetIosb(iosb, kStatusInvalidHandle, 0);
    return kStatusInvalidHandle;
  }
  HostStat st{};
  if (!StatHost(entry.path, st)) {
    SetIosb(iosb, kStatusObjectNameNotFound, 0);
    return kStatusObjectNameNotFound;
  }
  if (entry.window_size != 0) {
    // `.viv` member: the archive's own size is meaningless to the guest.
    st.size = entry.window_size;
    st.allocation = entry.window_size;
  }
  uint32_t written = 0;
  switch (info_class) {
    case 0x04: {  // FileBasicInformation (0x28)
      if (length < 0x28) break;
      guest::ref<uint64_t>(info + 0x00) = st.creation;
      guest::ref<uint64_t>(info + 0x08) = st.access;
      guest::ref<uint64_t>(info + 0x10) = st.write;
      guest::ref<uint64_t>(info + 0x18) = st.write;
      guest::ref<uint32_t>(info + 0x20) = st.attributes;
      written = 0x28;
      break;
    }
    case 0x05: {  // FileStandardInformation (0x18)
      if (length < 0x18) break;
      guest::ref<uint64_t>(info + 0x00) = st.allocation;
      guest::ref<uint64_t>(info + 0x08) = st.size;
      guest::ref<uint32_t>(info + 0x10) = 1;
      guest::ref<uint8_t>(info + 0x14) = 0;
      guest::ref<uint8_t>(info + 0x15) = st.directory ? 1 : 0;
      written = 0x18;
      break;
    }
    case 0x06:  // FileInternalInformation: index number
      if (length < 8) break;
      guest::ref<uint64_t>(info) = 0;
      written = 8;
      break;
    case 0x09:  // FileNameInformation (ANSI on Xbox)
      if (length < 4) break;
      {
        const std::string name = entry.path;
        const uint32_t copy = name.size() < length - 4 ? static_cast<uint32_t>(name.size())
                                                       : length - 4;
        guest::ref<uint32_t>(info) = copy;
        std::memcpy(guest::ptr<uint8_t>(info + 4), name.data(), copy);
        written = 4 + copy;
      }
      break;
    case 0x0E:  // FilePositionInformation
      if (length < 8) break;
      guest::ref<uint64_t>(info) = entry.position;
      written = 8;
      break;
    case 0x22:  // FileNetworkOpenInformation (0x38)
      if (length < 0x38) break;
      FillNetworkOpenInfo(info, st);
      written = 0x38;
      break;
    case 0x23:  // FileAttributeTagInformation
      if (length < 8) break;
      guest::ref<uint32_t>(info) = st.attributes;
      guest::ref<uint32_t>(info + 4) = 0;
      written = 8;
      break;
    default:
      rt::log_line("[vfs] NtQueryInformationFile \"%s\": unsupported class %X",
                   entry.path.c_str(), info_class);
      SetIosb(iosb, kStatusNotSupported, 0);
      return kStatusNotSupported;
  }
  if (written == 0) {
    // EV-0139: a short buffer used to fall through as STATUS_SUCCESS with no
    // data; NT rejects it (the caller would read stale guest memory).
    SetIosb(iosb, kStatusInfoLengthMismatch, 0);
    return kStatusInfoLengthMismatch;
  }
  SetIosb(iosb, kStatusSuccess, written);
  return kStatusSuccess;
}




uint32_t __stdcall K_NtSetInformationFile(uint32_t handle, uint32_t iosb, uint32_t info,
                                          uint32_t length, uint32_t info_class) {
  teb::HostScope host_scope;
  LogCall("NtSetInformationFile", handle, info, length, info_class);
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
    SetIosb(iosb, kStatusInvalidHandle, 0);
    return kStatusInvalidHandle;
  }
  switch (info_class) {
    case 0x04: {  // FileBasicInformation
      if (length < 0x28) {
        SetIosb(iosb, kStatusInfoLengthMismatch, 0);
        return kStatusInfoLengthMismatch;
      }
      if (!entry.writable) {
        SetIosb(iosb, kStatusAccessDenied, 0);
        return kStatusAccessDenied;
      }
      FILETIME creation{}, access{}, write{};
      const uint64_t c = guest::ref<uint64_t>(info + 0x00);
      const uint64_t a = guest::ref<uint64_t>(info + 0x08);
      const uint64_t w = guest::ref<uint64_t>(info + 0x10);
      const uint32_t attrs = guest::ref<uint32_t>(info + 0x20);
      if (c != 0 || a != 0 || w != 0) {
        creation.dwLowDateTime = static_cast<DWORD>(c);
        creation.dwHighDateTime = static_cast<DWORD>(c >> 32);
        access.dwLowDateTime = static_cast<DWORD>(a);
        access.dwHighDateTime = static_cast<DWORD>(a >> 32);
        write.dwLowDateTime = static_cast<DWORD>(w);
        write.dwHighDateTime = static_cast<DWORD>(w >> 32);
        SetFileTime(entry.host, &creation, &access, &write);
      }
      if (attrs != 0) {
        SetFileAttributesA(entry.path.c_str(), attrs);
      }
      break;
    }
    case 0x0D: {  // FileDispositionInformation
      if (length < 1) {
        SetIosb(iosb, kStatusInfoLengthMismatch, 0);
        return kStatusInfoLengthMismatch;
      }
      const bool remove = guest::ref<uint8_t>(info) != 0;
      std::lock_guard<std::mutex> lock(g_handle_mutex);
      auto it = g_handles.find(handle);
      if (it != g_handles.end()) {
        it->second.delete_on_close = remove;
      }
      break;
    }
    case 0x0E:  // FilePositionInformation
      if (length < 8) {
        SetIosb(iosb, kStatusInfoLengthMismatch, 0);
        return kStatusInfoLengthMismatch;
      }
      {
        std::lock_guard<std::mutex> lock(g_handle_mutex);
        auto it = g_handles.find(handle);
        if (it != g_handles.end()) {
          it->second.position = guest::ref<uint64_t>(info);
        }
      }
      break;
    case 0x13:  // FileAllocationInformation
      // EV-0139: NT numbers 0x13 as allocation and 0x14 as EOF; the previous
      // handler had them swapped, so XAPILIB SetEndOfFile (0x15E1D, sets 0x14
      // then 0x13) failed on the unsupported class before touching the file.
      // The host file system allocates lazily, so the reservation is a hint.
      if (length < 8) {
        SetIosb(iosb, kStatusInfoLengthMismatch, 0);
        return kStatusInfoLengthMismatch;
      }
      if (!entry.writable) {
        SetIosb(iosb, kStatusAccessDenied, 0);
        return kStatusAccessDenied;
      }
      break;
    case 0x14:  // FileEndOfFileInformation
      {
        if (length < 8) {
          SetIosb(iosb, kStatusInfoLengthMismatch, 0);
          return kStatusInfoLengthMismatch;
        }
        if (!entry.writable) {
          SetIosb(iosb, kStatusAccessDenied, 0);
          return kStatusAccessDenied;
        }
        LARGE_INTEGER size{};
        size.QuadPart = static_cast<LONGLONG>(guest::ref<uint64_t>(info));
        if (!SetFilePointerEx(entry.host, size, nullptr, FILE_BEGIN) ||
            !SetEndOfFile(entry.host)) {
          // EV-0139: report the real failure; every EOF error used to surface
          // as STATUS_ACCESS_DENIED regardless of the cause.
          const uint32_t status = Win32ToNtStatus(GetLastError(), entry.directory);
          SetIosb(iosb, status, 0);
          return status;
        }
      }
      break;
    default:
      rt::log_line("[vfs] NtSetInformationFile \"%s\": unsupported class %X",
                   entry.path.c_str(), info_class);
      SetIosb(iosb, kStatusNotSupported, 0);
      return kStatusNotSupported;
  }
  SetIosb(iosb, kStatusSuccess, 0);
  return kStatusSuccess;
}




uint32_t __stdcall K_NtQueryFullAttributesFile(uint32_t attrs, uint32_t info) {
  teb::HostScope host_scope;
  LogCall("NtQueryFullAttributesFile", attrs, info);
  ResolvedPath path;
  if (!ResolveObjectName(attrs, path)) {
    return kStatusObjectNameInvalid;
  }
  HostStat st{};
  if (!StatHost(path.host, st)) {
    // The title reaches some `.viv` members through an attributes-only probe
    // before it opens them; a probe that says "no such file" stops the caller
    // from ever trying the open the archive index would have served.
    if (!path.writable) {
      viv::Member member;
      if (viv::resolve(path.guest, member)) {
        std::memset(&st, 0, sizeof(st));
        st.size = member.size;
        st.allocation = member.size;
        st.attributes = FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY;
        st.directory = false;
        FillNetworkOpenInfo(info, st);
        rt::log_line("[vfs] NtQueryFullAttributesFile \"%s\" -> viv member (%llu bytes)",
                     path.guest.c_str(),
                     static_cast<unsigned long long>(member.size));
        return kStatusSuccess;
      }
    }
    rt::log_line("[vfs] NtQueryFullAttributesFile \"%s\" -> %s not found",
                 path.guest.c_str(), path.host.c_str());
    return kStatusObjectNameNotFound;
  }
  FillNetworkOpenInfo(info, st);
  return kStatusSuccess;
}

}  // namespace hle
