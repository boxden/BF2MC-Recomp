// kernel_hle file services - IO status block, guest strings, object-name resolve, Win32 access/share mapping, host stat (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

void SetIosb(uint32_t iosb, uint32_t status, uint32_t information) {
  if (iosb != 0) {
    guest::ref<uint32_t>(iosb) = status;
    guest::ref<uint32_t>(iosb + 4) = information;
  }
}




bool ReadGuestString(uint32_t va, std::string& out) {
  if (va == 0) {
    return false;
  }
  const auto* s = guest::ptr<AnsiString>(va);
  if (s->length > 0x1000 || s->buffer == 0) {
    return false;
  }
  out.assign(guest::ptr<const char>(s->buffer), s->length);
  return true;
}




bool ResolveObjectName(uint32_t attrs_va, ResolvedPath& out) {
  if (attrs_va == 0) {
    return false;
  }
  const auto* attrs = guest::ptr<XboxObjectAttributes>(attrs_va);
  if (!ReadGuestString(attrs->object_name, out.guest)) {
    return false;
  }
  if (attrs->root_directory != 0) {
    HandleEntry dir{};
    if (GetHandleEntry(attrs->root_directory, &dir) && dir.type == ObjType::File &&
        dir.directory) {
      std::string rel = out.guest;
      for (char& c : rel) {
        if (c == '/') {
          c = '\\';
        }
      }
      const size_t start = rel.find_first_not_of('\\');
      if (start == std::string::npos) {
        out.host = dir.path;
      } else {
        out.host = dir.path + "\\" + rel.substr(start);
      }
      out.writable = dir.writable;
      return true;
    }
  }
  return vfs::resolve(out.guest, out.host, out.writable);
}




DWORD Win32Access(uint32_t access) {
  const bool generic_read = (access & 0x80000000u) != 0;
  const bool generic_write = (access & 0x40000000u) != 0;
  const bool read = generic_read || (access & 0x00000001u) || (access & 0x00000008u) ||
                    (access & 0x00000020u) || (access & 0x00000080u) ||
                    (access & 0x00020000u);
  const bool write = generic_write || (access & 0x00000002u) || (access & 0x00000004u) ||
                     (access & 0x00000010u) || (access & 0x00000100u);
  DWORD win = 0;
  if (read || !write) {
    win |= GENERIC_READ;
  }
  if (write) {
    win |= GENERIC_WRITE;
  }
  return win;
}




bool WantsWrite(uint32_t access) {
  return (access & 0x40000000u) != 0 || (access & 0x00000002u) != 0 ||
         (access & 0x00000004u) != 0 || (access & 0x00000010u) != 0 ||
         (access & 0x00000100u) != 0;
}




DWORD Win32Share(uint32_t share) {
  DWORD win = 0;
  if (share & 1) win |= FILE_SHARE_READ;
  if (share & 2) win |= FILE_SHARE_WRITE;
  if (share & 4) win |= FILE_SHARE_DELETE;
  return win;
}




uint32_t Win32ToNtStatus(DWORD error, bool directory) {
  switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_NO_MORE_FILES:
      return directory ? kStatusObjectPathNotFound : kStatusObjectNameNotFound;
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
      return kStatusObjectPathNotFound;
    case ERROR_ACCESS_DENIED:
    case ERROR_WRITE_PROTECT:
      return kStatusAccessDenied;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
      return 0xC0000043u;  // STATUS_SHARING_VIOLATION
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
      return 0xC0000035u;  // STATUS_OBJECT_NAME_COLLISION
    case ERROR_INVALID_NAME:
      return kStatusObjectNameInvalid;
    case ERROR_DIRECTORY:
      return 0xC0000103u;  // STATUS_NOT_A_DIRECTORY
    case ERROR_INVALID_HANDLE:
      return kStatusInvalidHandle;
    default:
      return 0xC0000001u;  // STATUS_UNSUCCESSFUL
  }
}




uint64_t ToU64(const FILETIME& ft) {
  return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}




bool StatHost(const std::string& path, HostStat& st) {
  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (!GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fad)) {
    return false;
  }
  st.creation = ToU64(fad.ftCreationTime);
  st.access = ToU64(fad.ftLastAccessTime);
  st.write = ToU64(fad.ftLastWriteTime);
  st.size = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
  st.allocation = (st.size + 0xFFF) & ~0xFFFull;
  st.attributes = fad.dwFileAttributes;
  st.directory = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  return true;
}




void FillNetworkOpenInfo(uint32_t va, const HostStat& st) {
  if (va == 0) {
    return;
  }
  guest::ref<uint64_t>(va + 0x00) = st.creation;
  guest::ref<uint64_t>(va + 0x08) = st.access;
  guest::ref<uint64_t>(va + 0x10) = st.write;
  guest::ref<uint64_t>(va + 0x18) = st.write;
  guest::ref<uint64_t>(va + 0x20) = st.allocation;
  guest::ref<uint64_t>(va + 0x28) = st.size;
  guest::ref<uint32_t>(va + 0x30) = st.attributes;
  guest::ref<uint32_t>(va + 0x34) = 0;
}

// EV-0130: earlier builds created this shape by accident (read-only
// FILE_OPEN_IF during save enumeration). A real save always carries a
// non-empty SaveMeta.xbx, so a slot directory holding only a 0-byte one is
// our own artifact; report it so the following create can start clean.



// EV-0130: earlier builds created this shape by accident (read-only
// FILE_OPEN_IF during save enumeration). A real save always carries a
// non-empty SaveMeta.xbx, so a slot directory holding only a 0-byte one is
// our own artifact; report it so the following create can start clean.
bool IsEmptySaveSlot(const std::string& dir) {
  const std::string meta = dir + "\\SaveMeta.xbx";
  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (!GetFileAttributesExA(meta.c_str(), GetFileExInfoStandard, &fad) ||
      fad.nFileSizeHigh != 0 || fad.nFileSizeLow != 0) {
    return false;
  }
  WIN32_FIND_DATAA data{};
  HANDLE find = FindFirstFileA((dir + "\\*").c_str(), &data);
  if (find == INVALID_HANDLE_VALUE) {
    return false;
  }
  int entries = 0;
  bool only_meta = true;
  do {
    if (std::strcmp(data.cFileName, ".") == 0 || std::strcmp(data.cFileName, "..") == 0) {
      continue;
    }
    ++entries;
    if (_stricmp(data.cFileName, "SaveMeta.xbx") != 0) {
      only_meta = false;
    }
  } while (FindNextFileA(find, &data));
  FindClose(find);
  return only_meta && entries == 1;
}

}  // namespace hle
