#include "runtime/kernel_hle_internal.h"

namespace hle {


uint32_t AddHandle(ObjType type, HANDLE host) {
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  const uint32_t handle = g_next_handle;
  g_next_handle += 4;
  HandleEntry entry{};
  entry.type = type;
  entry.host = host;
  g_handles[handle] = std::move(entry);
  rt::log_line("[obj] handle=%08X type=%u host=%p", handle, static_cast<unsigned>(type),
               host);
  return handle;
}



uint32_t AddFileHandle(HANDLE host, std::string path, bool directory, bool writable,
                       uint64_t window_base , uint64_t window_size ) {
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  const uint32_t handle = g_next_handle;
  g_next_handle += 4;
  HandleEntry entry{};
  entry.type = ObjType::File;
  entry.host = host;
  entry.path = std::move(path);
  entry.directory = directory;
  entry.writable = writable;
  entry.window_base = window_base;
  entry.window_size = window_size;
  g_handles[handle] = std::move(entry);
  return handle;
}



bool FindHandle(uint32_t handle, ObjType type, HANDLE* out) {
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  auto it = g_handles.find(handle);
  if (it == g_handles.end() || it->second.type != type) {
    return false;
  }
  *out = it->second.host;
  return true;
}



bool GetHandleEntry(uint32_t handle, HandleEntry* out) {
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  auto it = g_handles.find(handle);
  if (it == g_handles.end()) {
    return false;
  }
  *out = it->second;
  return true;
}



bool TakeHandle(uint32_t handle, HandleEntry* out) {
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  auto it = g_handles.find(handle);
  if (it == g_handles.end()) {
    return false;
  }
  *out = it->second;
  g_handles.erase(it);
  return true;
}

// Any object: used by Ke* calls that may receive a handle or a handle-like value.


// Any object: used by Ke* calls that may receive a handle or a handle-like value.
HANDLE AnyHandle(uint32_t value) {
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  auto it = g_handles.find(value);
  return it == g_handles.end() ? nullptr : it->second.host;
}

// ---------------------------------------------------------------------------
// Critical sections.
// ---------------------------------------------------------------------------


}  // namespace hle
