// kernel_hle file services - synchronous file read/write and flush (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

uint32_t ReadWriteFile(uint32_t handle, uint32_t event, uint32_t iosb, uint32_t buffer,
                       uint32_t length, uint32_t offset_ptr, bool write, const char* api) {
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
    SetIosb(iosb, kStatusInvalidHandle, 0);
    return kStatusInvalidHandle;
  }
  if (entry.directory) {
    // Raw volume I/O. The title formats an unformatted cache partition itself:
    // 0x0016628..0x00168B9 queries geometry, builds a FATX superblock (magic
    // 0x58544146 at sector start), zero-fills the FAT area and writes it all
    // through this handle. The HLE volume is a host directory tree, so the
    // format is a no-op: writes report the full length and are discarded, reads
    // answer zeros. Refusing the write made the first boot with an empty save
    // tree fall through to HalReturnToFirmware(2).
    if (write) {
      SetIosb(iosb, kStatusSuccess, length);
      rt::log_line("[vfs] %s volume-write len=%u discarded", api, length);
      return kStatusSuccess;
    }
    std::memset(guest::ptr<void>(buffer), 0, length);
    SetIosb(iosb, kStatusSuccess, length);
    rt::log_line("[vfs] %s volume-read len=%u -> zeros", api, length);
    return kStatusSuccess;
  }
  if (!entry.writable && write) {
    SetIosb(iosb, kStatusAccessDenied, 0);
    return kStatusAccessDenied;
  }
  HostStat st{};
  const bool have_stat = StatHost(entry.path, st);
  uint64_t offset = entry.position;
  if (offset_ptr != 0) {
    offset = guest::ref<uint64_t>(offset_ptr);
  }
  // A `.viv` member handle sits on the archive itself: guest offsets are
  // relative to window_base and window_size acts as end-of-file.
  const uint64_t file_size =
      entry.window_size != 0 ? entry.window_size : (have_stat ? st.size : 0);
  if (!write && have_stat && file_size != 0 && offset >= file_size) {
    SetIosb(iosb, kStatusEndOfFile, 0);
    return kStatusEndOfFile;
  }
  if (entry.window_size != 0 && offset < entry.window_size) {
    // Never let a read cross the member boundary into the next archive entry.
    length = static_cast<uint32_t>(
        std::min<uint64_t>(length, entry.window_size - offset));
  }
  const uint64_t host_offset = offset + entry.window_base;
  OVERLAPPED ov{};
  ov.Offset = static_cast<DWORD>(host_offset & 0xFFFFFFFFu);
  ov.OffsetHigh = static_cast<DWORD>(host_offset >> 32);
  DWORD transferred = 0;
  BOOL ok;
  if (write) {
    ok = WriteFile(entry.host, guest::ptr<void>(buffer), length, &transferred, &ov);
  } else {
    ok = ReadFile(entry.host, guest::ptr<void>(buffer), length, &transferred, &ov);
  }
  if (!ok) {
    const DWORD error = GetLastError();
    if (error == ERROR_IO_PENDING) {
      ok = GetOverlappedResult(entry.host, &ov, &transferred, TRUE);
    }
    if (!ok) {
      const uint32_t status = Win32ToNtStatus(GetLastError(), false);
      rt::log_line("[vfs] %s %s FAILED err=%lu", api, entry.path.c_str(), GetLastError());
      SetIosb(iosb, status, 0);
      return status;
    }
  }
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    auto it = g_handles.find(handle);
    if (it != g_handles.end()) {
      it->second.position = offset + transferred;
    }
  }
  SetIosb(iosb, kStatusSuccess, transferred);
  if (event != 0) {
    SetEvent(AnyHandle(event));
  }
  // Per-read logging is opt-in: the level streamer issues a constant stream of
  // small archive reads and logging every one buries the log. Opens
  // (NtCreateFile/NtOpenFile) still record which assets load; set
  // BF2MC_VFS_READLOG=1 to restore per-read offsets for caller hunting.
  static const bool vfs_readlog = std::getenv("BF2MC_VFS_READLOG") != nullptr;
  if (vfs_readlog) {
    rt::log_line("[vfs] %s %s off=%llu len=%u -> %u bytes tid=%lu caller=%08X", api,
                 entry.path.c_str(), static_cast<unsigned long long>(offset), length,
                 transferred, GetCurrentThreadId(), g_guest_caller);
  }
  // EV-0155: the level streamer issues a constant stream of 32 KiB reads; the
  // hexdump + guest-stack walk + 512-dword stack scan below cost far more than
  // the read itself and made every streamed frame hitch. Keep it behind an
  // explicit env flag for caller hunting.
  static const bool vfs_stackscan = std::getenv("BF2MC_VFS_STACKSCAN") != nullptr;
  if (vfs_stackscan && length >= 0x8000) {
    const uint32_t* head = guest::ptr<const uint32_t>(buffer);
    rt::log_line("[vfs]   head %08X %08X %08X %08X %08X %08X %08X %08X", head[0], head[1],
                 head[2], head[3], head[4], head[5], head[6], head[7]);
    // The thunk publishes the calling guest thread's stack pointer to globals;
    // every other guest thread that enters an HLE call overwrites them too, so
    // this diagnostic has to work from one snapshot and must never fault.
    const uint32_t guest_esp = g_guest_esp;
    const uint32_t guest_ebp = g_guest_ebp;
    LogGuestStack(guest_esp, guest_ebp, 14);
    // The stdio frames above 0x1571BD omit the frame pointer; scan the raw stack
    // for code addresses to recover the game-side caller of the read.
    char scan[400];
    size_t used = std::snprintf(scan, sizeof(scan), "[vfs]   stack scan:");
    uint32_t end = guest_esp;
    MEMORY_BASIC_INFORMATION mbi{};
    if (guest::query_memory_info(reinterpret_cast<void*>(static_cast<uintptr_t>(guest_esp)), &mbi,
                     sizeof(mbi)) != 0 &&
        mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0) {
      const uint64_t region_end =
          static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress)) + mbi.RegionSize;
      uint64_t limit = static_cast<uint64_t>(guest_esp) + 0x800;
      if (region_end < limit) {
        limit = region_end;
      }
      end = static_cast<uint32_t>(limit);
    }
    for (uint32_t va = guest_esp; va + 4 <= end && used < sizeof(scan) - 12; va += 4) {
      const uint32_t word = *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(va));
      if (word >= 0x11000u && word < 0x353BCCu) {
        used += std::snprintf(scan + used, sizeof(scan) - used, " %08X", word);
      }
    }
    rt::log_line("%s", scan);
  }
  return kStatusSuccess;
}




uint32_t __stdcall K_NtReadFile(uint32_t handle, uint32_t event, uint32_t apc,
                                uint32_t apc_context, uint32_t iosb, uint32_t buffer,
                                uint32_t length, uint32_t offset) {
  teb::HostScope host_scope;
  LogCall("NtReadFile", handle, length, offset);
  (void)apc;
  (void)apc_context;
  return ReadWriteFile(handle, event, iosb, buffer, length, offset, false, "NtReadFile");
}




uint32_t __stdcall K_NtWriteFile(uint32_t handle, uint32_t event, uint32_t apc,
                                 uint32_t apc_context, uint32_t iosb, uint32_t buffer,
                                 uint32_t length, uint32_t offset) {
  teb::HostScope host_scope;
  LogCall("NtWriteFile", handle, length, offset);
  (void)apc;
  (void)apc_context;
  return ReadWriteFile(handle, event, iosb, buffer, length, offset, true, "NtWriteFile");
}




uint32_t __stdcall K_NtFlushBuffersFile(uint32_t handle, uint32_t iosb) {
  teb::HostScope host_scope;
  LogCall("NtFlushBuffersFile", handle, iosb);
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::File) {
    SetIosb(iosb, kStatusInvalidHandle, 0);
    return kStatusInvalidHandle;
  }
  if (!FlushFileBuffers(entry.host)) {
    const uint32_t status = Win32ToNtStatus(GetLastError(), entry.directory);
    SetIosb(iosb, status, 0);
    return status;
  }
  SetIosb(iosb, kStatusSuccess, 0);
  return kStatusSuccess;
}

// EV-0023: both call sites (0x12296 -> 0x1228F, 0x12D3D -> 0x12D36) push exactly
// two arguments (PHANDLE, POBJECT_ATTRIBUTES); the kernel opens symbolic links
// with query access implied.

}  // namespace hle
