// kernel_hle file services - symbolic links, file-object context, ObReferenceObjectByHandle (split from kernel_hle_files.cpp).
#include "runtime/kernel_hle_internal.h"

namespace hle {

// EV-0023: both call sites (0x12296 -> 0x1228F, 0x12D3D -> 0x12D36) push exactly
// two arguments (PHANDLE, POBJECT_ATTRIBUTES); the kernel opens symbolic links
// with query access implied.
uint32_t __stdcall K_NtOpenSymbolicLinkObject(uint32_t out_handle, uint32_t attrs) {
  teb::HostScope host_scope;
  LogCall("NtOpenSymbolicLinkObject", out_handle, attrs);
  if (out_handle == 0 || attrs == 0) {
    return kStatusObjectNameInvalid;
  }
  const auto* object_attributes = guest::ptr<XboxObjectAttributes>(attrs);
  std::string name;
  if (!ReadGuestString(object_attributes->object_name, name)) {
    rt::log_line("[vfs] NtOpenSymbolicLinkObject: bad attrs=%08X root=%08X name=%08X", attrs,
                 object_attributes->root_directory, object_attributes->object_name);
    return kStatusObjectNameInvalid;
  }
  std::string target;
  if (!vfs::lookup_link(name, target)) {
    rt::log_line("[vfs] NtOpenSymbolicLinkObject \"%s\" not found", name.c_str());
    return kStatusObjectNameNotFound;
  }
  const uint32_t handle = AddHandle(ObjType::SymbolicLink, nullptr);
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    g_handles[handle].path = target;
  }
  guest::ref<uint32_t>(out_handle) = handle;
  rt::log_line("[vfs] NtOpenSymbolicLinkObject \"%s\" -> \"%s\" handle=%X", name.c_str(),
               target.c_str(), handle);
  return kStatusSuccess;
}




uint32_t __stdcall K_NtQuerySymbolicLinkObject(uint32_t handle, uint32_t out_string,
                                               uint32_t returned_length) {
  teb::HostScope host_scope;
  LogCall("NtQuerySymbolicLinkObject", handle, out_string, returned_length);
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry) || entry.type != ObjType::SymbolicLink) {
    return kStatusInvalidHandle;
  }
  // EV-0139: NT refuses a buffer that cannot hold the target; truncating the
  // string while returning success left the caller with a broken drive path.
  const size_t needed = entry.path.size() + 1;
  if (out_string != 0) {
    auto* s = guest::ptr<AnsiString>(out_string);
    if (s->maximum_length < needed) {
      s->length = 0;
      if (returned_length != 0) {
        guest::ref<uint32_t>(returned_length) = static_cast<uint32_t>(needed);
      }
      return kStatusBufferTooSmall;
    }
    std::memcpy(guest::ptr<uint8_t>(s->buffer), entry.path.data(), entry.path.size());
    s->length = static_cast<uint16_t>(entry.path.size());
  }
  if (returned_length != 0) {
    guest::ref<uint32_t>(returned_length) = static_cast<uint32_t>(needed);
  }
  return kStatusSuccess;
}




uint32_t FileObjectContext(uint32_t object) {
  uint32_t context = guest::ref<uint32_t>(object + 8);
  if (context == 0) {
    context = guest::alloc(0x40, 16);
    if (context != 0) {
      std::memset(guest::ptr<uint8_t>(context), 0, 0x40);
      guest::ref<uint32_t>(object + 8) = context;
    }
  }
  return context;
}

// EV-0023: all call sites (0x11AB0, 0x11B02, 0x11BE4, 0x160DF) push exactly
// three arguments -- (Handle, ObjectType, PVOID *Object) -- and the callee
// cleans 0xC bytes.



// EV-0023: all call sites (0x11AB0, 0x11B02, 0x11BE4, 0x160DF) push exactly
// three arguments -- (Handle, ObjectType, PVOID *Object) -- and the callee
// cleans 0xC bytes.
uint32_t __stdcall K_ObReferenceObjectByHandle(uint32_t handle, uint32_t object_type,
                                               uint32_t out_object) {
  teb::HostScope host_scope;
  LogCall("ObReferenceObjectByHandle", handle, object_type, out_object);
  HandleEntry entry{};
  if (!GetHandleEntry(handle, &entry)) {
    return kStatusInvalidHandle;
  }
  uint32_t object = 0;
  {
    std::lock_guard<std::mutex> lock(g_object_mutex);
    auto it = g_handle_objects.find(handle);
    if (it == g_handle_objects.end()) {
      object = guest::alloc(0x40, 16);
      std::memset(guest::ptr<uint8_t>(object), 0, 0x40);
      g_handle_objects[handle] = object;
      g_object_handles[object] = handle;
    } else {
      object = it->second;
    }
  }
  if (out_object != 0) {
    guest::ref<uint32_t>(out_object) = object;
  }
  return kStatusSuccess;
}

}  // namespace hle
