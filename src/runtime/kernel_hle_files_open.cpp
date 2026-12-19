// kernel_hle file services - NtCreateFile/NtOpenFile and the shared open path (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

uint32_t OpenFileCommon(uint32_t out_handle_va, uint32_t access, uint32_t attrs_va,
                        uint32_t iosb, uint32_t share, uint32_t disposition,
                        uint32_t options, const char* api, bool create) {
  ResolvedPath path;
  if (out_handle_va == 0 || !ResolveObjectName(attrs_va, path)) {
    if (attrs_va != 0) {
      const auto* attrs = guest::ptr<XboxObjectAttributes>(attrs_va);
      if (attrs->object_name != 0) {
        const auto* s = guest::ptr<AnsiString>(attrs->object_name);
        rt::log_line("[vfs] %s: attrs=%08X root=%08X name=%08X len=%u max=%u buf=%08X", api,
                     attrs_va, attrs->root_directory, attrs->object_name, s->length,
                     s->maximum_length, s->buffer);
      } else {
        rt::log_line("[vfs] %s: attrs=%08X root=%08X name=NULL", api, attrs_va,
                     attrs->root_directory);
      }
    }
    rt::log_line("[vfs] %s: bad OBJECT_ATTRIBUTES=%08X out=%08X", api, attrs_va,
                 out_handle_va);
    SetIosb(iosb, kStatusObjectNameInvalid, 0);
    return kStatusObjectNameInvalid;
  }
  const bool directory = (options & 0x00000001u) != 0;
  const bool creation = create && disposition != 1 && disposition != 3;
  // DELETE (0x10000) is a write-right even though Win32Access does not need a
  // write handle for it: NtClose removes the host entry by path.
  if (!path.writable && (WantsWrite(access) || creation || (access & 0x00010000u) != 0)) {
    rt::log_line("[vfs] %s \"%s\" -> %s DENIED (read-only device)", api, path.guest.c_str(),
                 path.host.c_str());
    SetIosb(iosb, kStatusAccessDenied, 0);
    return kStatusAccessDenied;
  }
  DWORD win_access = Win32Access(access);
  if (!path.writable) {
    win_access &= ~GENERIC_WRITE;
  }
  DWORD flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED;
  if (directory) {
    flags |= FILE_FLAG_BACKUP_SEMANTICS;
  }
  DWORD win_disposition = vfs::host_disposition(disposition, WantsWrite(access));
  if (!path.writable && disposition == 3) {
    win_disposition = OPEN_EXISTING;  // never create inside the read-only image
  }
  bool directory_created = false;
  const bool wants_write = WantsWrite(access);
  // EV-0137: XCreateSaveGame's mkdir (FUN_00185A09) asks for FILE_CREATE on a
  // directory with access=0x100001, which carries no write rights. The EV-0130
  // mapping turns that into OPEN_EXISTING, so the directory branch below must
  // be entered on directory-create intent alone, not on the host disposition.
  const bool dir_entry = directory && (creation || (disposition == 3 && wants_write));
  if (path.writable && (dir_entry || (wants_write && win_disposition != OPEN_EXISTING))) {
    // EV-0121: FATX exposes no directory-create API, so a save path only
    // exists because creating a file inside it materializes the whole parent
    // chain. A directory create request cannot go through CreateFileA, which
    // would make an empty file instead.
    if (directory) {
      const DWORD attrs = GetFileAttributesA(path.host.c_str());
      if (attrs == INVALID_FILE_ATTRIBUTES) {
        directory_created = vfs::ensure_dir_chain(path.host) != 0;
      } else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        // A stale 0-byte file where the guest wants a directory (created by an
        // older save tree); replace it. Only inside the writable save root.
        DeleteFileA(path.host.c_str());
        directory_created = vfs::ensure_dir_chain(path.host) != 0;
      } else if (creation && IsEmptySaveSlot(path.host)) {
        DeleteFileA((path.host + "\\SaveMeta.xbx").c_str());
        directory_created = true;
        rt::log_line("[vfs] cleared empty save slot \"%s\"", path.host.c_str());
      } else if (disposition == 2) {
        // FATX: FILE_CREATE on an existing non-empty directory collides, and
        // XCreateSaveGame takes its verify path on GetLastError()==0xB7.
        rt::log_line("[vfs] %s \"%s\" -> %s ALREADY_EXISTS", api, path.guest.c_str(),
                     path.host.c_str());
        SetIosb(iosb, kStatusObjectNameCollision, 0);
        return kStatusObjectNameCollision;
      }
      win_disposition = OPEN_EXISTING;
    } else {
      const size_t slash = path.host.find_last_of('\\');
      if (slash != std::string::npos) {
        vfs::ensure_dir_chain(path.host.substr(0, slash));
      }
    }
  }
  const bool existed_before = GetFileAttributesA(path.host.c_str()) != INVALID_FILE_ATTRIBUTES;
  // EV-0146 follow-up: a 0-byte SaveMeta.xbx is the artifact of a killed save
  // (NtCreateFile succeeded, the WriteFile loop never ran). FUN_00185E75 opens
  // it read-only, reads the "Name" key, gets EOF instead of a mismatch, and
  // XCreateSaveGame(flags=3) returns 0x491, which FUN_00173DDD does not map to
  // its "not found" result 9 - the front-end retries the save forever. Report
  // the empty metadata as a missing path (0xC000003A -> GetLastError()==3) so
  // the existence check takes the create path, which clears the empty slot
  // (IsEmptySaveSlot) and rewrites it. Write opens (WantsWrite) are untouched.
  if (existed_before && path.writable && !directory && !wants_write &&
      (disposition == 1 || disposition == 3)) {
    const size_t len = path.host.size();
    if (len >= 12 && _stricmp(path.host.c_str() + len - 12, "SaveMeta.xbx") == 0) {
      WIN32_FILE_ATTRIBUTE_DATA fad{};
      if (GetFileAttributesExA(path.host.c_str(), GetFileExInfoStandard, &fad) &&
          fad.nFileSizeHigh == 0 && fad.nFileSizeLow == 0) {
        rt::log_line("[vfs] %s \"%s\" -> %s EMPTY_SAVE_META treated as missing", api,
                     path.guest.c_str(), path.host.c_str());
        SetIosb(iosb, kStatusObjectPathNotFound, 0);
        return kStatusObjectPathNotFound;
      }
    }
  }
  HANDLE host = CreateFileA(path.host.c_str(), win_access, Win32Share(share), nullptr,
                            win_disposition, flags, nullptr);
  bool opened_as_directory = directory;
  if (host == INVALID_HANDLE_VALUE && !directory) {
    // Volume-level opens (XapiInitProcess -> 0x165D4) name a partition root
    // without FILE_DIRECTORY_FILE; host directories still need the flag.
    const DWORD host_attrs = GetFileAttributesA(path.host.c_str());
    if (host_attrs != INVALID_FILE_ATTRIBUTES && (host_attrs & FILE_ATTRIBUTE_DIRECTORY)) {
      host = CreateFileA(path.host.c_str(), win_access, Win32Share(share), nullptr,
                         win_disposition, flags | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      opened_as_directory = host != INVALID_HANDLE_VALUE;
    }
  }
  if (host == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    // The disc keeps its assets inside `.viv` archives and the title probes
    // candidate paths before it knows where a member lives, so a miss here is
    // normal.  Resolve it through the archive index and hand the guest a
    // read-only window onto the member (ported from bf2mc-recomp-OLD).
    if (!path.writable && !directory && !WantsWrite(access) &&
        (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)) {
      viv::Member member;
      if (viv::resolve(path.guest, member)) {
        const std::string archive = member.archive.string();
        HANDLE archive_host = CreateFileA(archive.c_str(), GENERIC_READ,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (archive_host != INVALID_HANDLE_VALUE) {
          const uint32_t viv_handle =
              AddFileHandle(archive_host, archive, false, false, member.offset,
                            member.size);
          guest::ref<uint32_t>(out_handle_va) = viv_handle;
          SetIosb(iosb, kStatusSuccess, 1);  // FILE_OPENED
          rt::log_line("[vfs] %s \"%s\" -> %s member +%llX (%llu bytes) handle=%X", api,
                       path.guest.c_str(), archive.c_str(),
                       static_cast<unsigned long long>(member.offset),
                       static_cast<unsigned long long>(member.size), viv_handle);
          return kStatusSuccess;
        }
        rt::log_line("[vfs] viv: cannot open archive %s for %s", archive.c_str(),
                     path.guest.c_str());
      }
    }
    const uint32_t status = Win32ToNtStatus(error, directory);
    rt::log_line("[vfs] %s \"%s\" -> %s FAILED err=%lu status=%08X", api, path.guest.c_str(),
                 path.host.c_str(), error, status);
    SetIosb(iosb, status, 0);
    return status;
  }
  const uint32_t handle = AddFileHandle(host, path.host, opened_as_directory, path.writable);
  guest::ref<uint32_t>(out_handle_va) = handle;
  // EV-0139: IoStatusBlock.Information must say what happened. The XAPILIB
  // wrapper FUN_000161AA reads it back (0x16307..0x16319): after NT
  // disposition 5 (Win32 CREATE_ALWAYS) it expects FILE_OVERWRITTEN (3) when
  // the file existed, and after disposition 3 (OPEN_ALWAYS) FILE_OPENED (1).
  // Both are converted to GetLastError()==0xB7 by the wrapper.
  uint32_t create_info = 1;  // FILE_OPENED
  if (directory) {
    create_info = directory_created ? 2u : 1u;
  } else {
    switch (disposition) {
      case 0: create_info = existed_before ? 0u : 2u; break;  // FILE_SUPERSEDED
      case 2: create_info = 2u; break;                         // FILE_CREATED
      case 4: create_info = 3u; break;                         // FILE_OVERWRITTEN
      case 5: create_info = existed_before ? 3u : 2u; break;  // FILE_OVERWRITTEN
      default: create_info = existed_before ? 1u : 2u; break;  // FILE_OPENED
    }
  }
  SetIosb(iosb, kStatusSuccess, create_info);
  rt::log_line("[vfs] %s \"%s\" -> %s access=%08X disp=%u opts=%X handle=%X", api,
               path.guest.c_str(), path.host.c_str(), access, disposition, options, handle);
  return kStatusSuccess;
}




uint32_t __stdcall K_NtCreateFile(uint32_t out_handle, uint32_t access, uint32_t attrs,
                                  uint32_t iosb, uint32_t allocation_size,
                                  uint32_t file_attributes, uint32_t share,
                                  uint32_t disposition, uint32_t options) {
  teb::HostScope host_scope;
  LogCall("NtCreateFile", access, attrs, share, disposition);
  (void)allocation_size;
  (void)file_attributes;
  return OpenFileCommon(out_handle, access, attrs, iosb, share, disposition, options,
                        "NtCreateFile", true);
}




uint32_t __stdcall K_NtOpenFile(uint32_t out_handle, uint32_t access, uint32_t attrs,
                                uint32_t iosb, uint32_t share, uint32_t options) {
  teb::HostScope host_scope;
  LogCall("NtOpenFile", access, attrs, share, options);
  return OpenFileCommon(out_handle, access, attrs, iosb, share, 1, options, "NtOpenFile",
                        false);
}

}  // namespace hle
