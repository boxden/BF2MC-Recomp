#include "runtime/save_trace.h"

#include <windows.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace save_trace {
namespace {

// EV-0130: profile-save state machine witnesses. The front-end asks the
// memory-card worker for an operation through the task registry at 0x42B040;
// the active task's opcode selects the handler in the callback at 0x171ED8.
constexpr uint32_t kTaskQueueVa = 0x0042B040u;
constexpr uint32_t kMemcardStateVa = 0x00462C70u;
constexpr uint32_t kMemcardDoneVa = 0x00462C74u;
constexpr uint32_t kResultVa = 0x0042403Cu;
constexpr uint32_t kStatusVa = 0x00424040u;
constexpr uint32_t kSlotVa = 0x00424038u;
constexpr uint32_t kXamTaskStatusVa = 0x00454DFCu;
constexpr uint32_t kXamBusyVa = 0x00454E10u;
constexpr uint32_t kMuAddedVa = 0x00454E14u;
constexpr uint32_t kMuRemovedVa = 0x00454E18u;
constexpr uint32_t kProfileVa = 0x00438A88u;
constexpr uint32_t kScreenManagerVa = 0x00444718u;
constexpr uint32_t kMemcardPopupInputVa = 0x00462C6Cu;
constexpr uint32_t kMemcardRetryFlagVa = 0x00462C75u;
// EV-0145: the opcode-4 file job object at 0x4557F8 carries the mount
// descriptor at +0x14 (device/slot, mode) and the save item at +0x78 (the
// wide save name). FUN_00176D25 state 0x4F hands both to FUN_00173DDD.
constexpr uint32_t kSaveFileJobVa = 0x004557F8u;
constexpr uint32_t kSaveMountDescVa = kSaveFileJobVa + 0x14u;
constexpr uint32_t kSaveItemPtrVa = kSaveFileJobVa + 0x78u;    // char* file name
constexpr uint32_t kSaveNamePtrVa = kSaveFileJobVa + 0x80u;    // wchar_t* save name

struct Snapshot {
  uint32_t task;
  uint32_t op;
  uint32_t field_c;
  uint32_t field_10;
  uint32_t memcard_state;
  uint8_t done;
  uint8_t retry;
  uint8_t popup_input;
  uint8_t popup_retry;
  uint8_t screen_pending;
  int32_t screen_option;
  int32_t popup_option;
  uint8_t profile_slot_flag;
  uint8_t profile_present;
  int32_t result;
  int32_t status;
  uint32_t slot;
  uint32_t xam_status;
  uint32_t xam_busy;
  uint32_t mu_added;
  uint32_t mu_removed;
  uint32_t mount_desc;
  uint32_t mount_mode;
  uint32_t item_ptr;
  uint32_t name_ptr;
  char item_name[64];
  char save_name[96];
};

bool g_enabled = false;
bool g_have_previous = false;
Snapshot g_previous{};

// EV-0146 probe: the engine's XCreateSaveGame at 0x185F51 with flags=3 only
// verifies an existing "<slot>\SaveMeta.xbx"; it never writes. Calling it once
// after the memory-card manager is up shows the exact Win32 code FUN_00185E75
// hands back through RtlNtStatusToDosError.
bool g_probe_enabled = false;
bool g_probe_done = false;

// EV-0144: the front-end keeps its debug logger as a global object at
// 0x4389B4 (first word = vtable); every screen-state function calls
// (**(vtbl+8))(object, "text\n", args...). The strings are the engine's own
// state witnesses ("Trying to Autosave...", "gMemCardResult=%d"), so mirroring
// them into the host log turns the profile-save loop into a readable trace.
constexpr uint32_t kFeLogObjectVa = 0x004389B4u;
bool g_fe_log_enabled = false;
bool g_fe_log_installed = false;
bool g_fe_log_checked = false;

void __cdecl FeLogHook(void* self, const char* fmt, ...) {
  (void)self;
  if (fmt == nullptr) {
    return;
  }
  va_list args;
  va_start(args, fmt);
  char text[1024];
  std::vsnprintf(text, sizeof(text), fmt, args);
  va_end(args);
  rt::log_line("[fe] %s", text);
}

void TryInstallFeLogHook() {
  if (!g_fe_log_enabled || g_fe_log_checked) {
    return;
  }
  const uint32_t object = guest::ref<uint32_t>(kFeLogObjectVa);
  // The logger is a heap object (guest heap starts at 0x20000000); only its
  // vtable and the slot function live in the image.
  if (object < 0x00010000u || object >= 0x40000000u) {
    return;
  }
  const uint32_t vtable = guest::ref<uint32_t>(object);
  {
    static bool logged = false;
    if (!logged) {
      logged = true;
      rt::log_line("[fe] logger object=%08X vtable=%08X slot+8=%08X", object, vtable,
                   (vtable >= 0x00300000u && vtable < 0x004B8000u)
                       ? guest::ref<uint32_t>(vtable + 8u)
                       : 0u);
    }
  }
  if (vtable < 0x00300000u || vtable >= 0x004B8000u) {
    return;
  }
  const uint32_t log_fn = guest::ref<uint32_t>(vtable + 8u);
  g_fe_log_checked = true;
  if (log_fn < 0x00011000u || log_fn >= 0x00365000u) {
    rt::log_line("[fe] logger object=%08X vtable=%08X slot+8=%08X (outside .text)",
                 object, vtable, log_fn);
    return;
  }
  uint8_t* bytes = guest::ptr<uint8_t>(log_fn);
  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(log_fn & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[fe] logger hook VirtualProtect failed err=%lu", GetLastError());
    return;
  }
  bytes[0] = 0xE9;
  const int32_t disp = static_cast<int32_t>(
      reinterpret_cast<uintptr_t>(&FeLogHook) - (reinterpret_cast<uintptr_t>(bytes) + 5));
  std::memcpy(bytes + 1, &disp, sizeof(disp));
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  g_fe_log_installed = true;
  rt::log_line("[fe] logger hook @%08X installed (object=%08X vtable=%08X)", log_fn,
               object, vtable);
}

uint8_t ReadByte(uint32_t va) {
  return guest::ref<uint8_t>(va);
}

Snapshot Read() {
  Snapshot s{};
  s.task = guest::ref<uint32_t>(kTaskQueueVa + 4u);
  if (s.task != 0 && s.task < 0x004B8000u) {
    s.op = guest::ref<uint32_t>(s.task + 8u);
    s.field_c = guest::ref<uint32_t>(s.task + 0xCu);
    s.field_10 = guest::ref<uint32_t>(s.task + 0x10u);
  }
  s.memcard_state = guest::ref<uint32_t>(kMemcardStateVa);
  s.done = ReadByte(kMemcardDoneVa);
  s.retry = ReadByte(kMemcardDoneVa + 1u);
  s.popup_input = ReadByte(kMemcardPopupInputVa);
  s.popup_retry = ReadByte(kMemcardRetryFlagVa);
  const uint32_t manager = guest::ref<uint32_t>(kScreenManagerVa);
  if (manager != 0 && manager < 0x004B8000u) {
    s.screen_pending = ReadByte(manager + 8u);
    s.screen_option = static_cast<int32_t>(guest::ref<uint32_t>(manager + 0xCu));
    s.popup_option = static_cast<int32_t>(guest::ref<uint32_t>(manager + 0x10u));
  }
  const uint32_t profile = guest::ref<uint32_t>(kProfileVa);
  if (profile != 0 && profile < 0x004B8000u) {
    s.profile_slot_flag = ReadByte(profile + 0x4Fu);
    s.profile_present = ReadByte(profile + 0x35u);
  }
  s.result = static_cast<int32_t>(guest::ref<uint32_t>(kResultVa));
  s.status = static_cast<int32_t>(guest::ref<uint32_t>(kStatusVa));
  s.slot = guest::ref<uint32_t>(kSlotVa);
  s.xam_status = guest::ref<uint32_t>(kXamTaskStatusVa);
  s.xam_busy = guest::ref<uint32_t>(kXamBusyVa);
  s.mu_added = guest::ref<uint32_t>(kMuAddedVa);
  s.mu_removed = guest::ref<uint32_t>(kMuRemovedVa);
  s.mount_desc = guest::ref<uint32_t>(kSaveMountDescVa);
  s.mount_mode = guest::ref<uint32_t>(kSaveMountDescVa + 4u);
  s.item_ptr = guest::ref<uint32_t>(kSaveItemPtrVa);
  s.name_ptr = guest::ref<uint32_t>(kSaveNamePtrVa);
  s.item_name[0] = '\0';
  s.save_name[0] = '\0';
  auto mapped = [](uint32_t va) {
    return (va >= 0x00010000u && va < 0x004B8000u) ||
           (va >= guest::kArenaBase && va < guest::kArenaBase + guest::kArenaSize);
  };
  if (mapped(s.item_ptr)) {
    guest::read_cstring(s.item_ptr, s.item_name, sizeof(s.item_name));
  }
  if (mapped(s.name_ptr)) {
    // [0x455878] is a descriptor whose first dword points at the wide name.
    const uint32_t wide_va = guest::ref<uint32_t>(s.name_ptr);
    if (mapped(wide_va)) {
      const wchar_t* wide = guest::ptr<const wchar_t>(wide_va);
      s.save_name[sizeof(s.save_name) - 1] = '\0';
      for (size_t i = 0; i + 1 < sizeof(s.save_name); ++i) {
        const wchar_t c = wide[i];
        if (c == 0) {
          break;
        }
        s.save_name[i] = (c > 0 && c < 0x80) ? static_cast<char>(c) : '#';
      }
    }
  }
  return s;
}

}  // namespace

void RunProbe() {
  // The engine passes "U:\" (mount manager +0x538, EV-0145) and the fixed save
  // name "PROFILE" (job +0x80). Both are rebuilt here so the probe does not
  // depend on the front-end having booted the memory-card module.
  const uint32_t device_va = guest::alloc(16, 4);
  const uint32_t name_va = guest::alloc(32, 4);
  const uint32_t scratch = guest::alloc(0x200, 16);
  if (device_va == 0 || name_va == 0 || scratch == 0) {
    g_probe_done = true;
    rt::log_line("[probe] no guest memory for the probe arguments");
    return;
  }
  static const char kDevice[] = "U:\\";
  static const wchar_t kName[] = L"PROFILE";
  std::memcpy(guest::ptr<char>(device_va), kDevice, sizeof(kDevice));
  std::memcpy(guest::ptr<wchar_t>(name_va), kName, sizeof(kName));
  using CreateSaveGame = uint32_t(__stdcall*)(const char*, const wchar_t*, uint32_t,
                                              uint32_t, char*, uint32_t);
  teb::GuestScope guest_scope;
  const uint32_t result = reinterpret_cast<CreateSaveGame>(0x00185F51u)(
      guest::ptr<const char>(device_va), guest::ptr<const wchar_t>(name_va), 3u, 0u,
      guest::ptr<char>(scratch), 0x100u);
  g_probe_done = true;
  rt::log_line("[probe] XCreateSaveGame(\"U:\\\\\", \"PROFILE\", flags=3) -> %X", result);
}

void enable_probe(bool enabled) {
  g_probe_enabled = enabled;
}

void enable(bool enabled) {
  g_enabled = enabled;
  char fe_log[8] = {};
  if (GetEnvironmentVariableA("BF2MC_PROBE_FE_LOG", fe_log, sizeof(fe_log)) != 0 &&
      fe_log[0] != '0') {
    g_fe_log_enabled = true;
  }
}

void tick() {
  TryInstallFeLogHook();
  if (g_probe_enabled && !g_probe_done) {
    RunProbe();
  }
  if (!g_enabled) {
    return;
  }
  const Snapshot now = Read();
  if (g_have_previous) {
    const bool changed =
        now.task != g_previous.task || now.op != g_previous.op ||
        now.field_c != g_previous.field_c || now.field_10 != g_previous.field_10 ||
        now.memcard_state != g_previous.memcard_state || now.done != g_previous.done ||
        now.retry != g_previous.retry || now.popup_input != g_previous.popup_input ||
        now.popup_retry != g_previous.popup_retry ||
        now.screen_pending != g_previous.screen_pending ||
        now.screen_option != g_previous.screen_option ||
        now.popup_option != g_previous.popup_option ||
        now.profile_slot_flag != g_previous.profile_slot_flag ||
        now.profile_present != g_previous.profile_present ||
        now.result != g_previous.result || now.status != g_previous.status ||
        now.slot != g_previous.slot || now.xam_status != g_previous.xam_status ||
        now.xam_busy != g_previous.xam_busy || now.mu_added != g_previous.mu_added ||
        now.mu_removed != g_previous.mu_removed || now.mount_desc != g_previous.mount_desc ||
        now.mount_mode != g_previous.mount_mode || now.item_ptr != g_previous.item_ptr ||
        now.name_ptr != g_previous.name_ptr ||
        std::strcmp(now.item_name, g_previous.item_name) != 0 ||
        std::strcmp(now.save_name, g_previous.save_name) != 0;
    if (!changed) {
      return;
    }
  }
  g_previous = now;
  g_have_previous = true;
  rt::log_line(
      "[save] task=%08X op=%d c=%X 10=%X mc70=%u done=%u retry=%u popupIn=%u popupRetry=%u "
      "sm=%u/%d/%d slotFlag=%u present=%u result=%d status=%d slot=%d xam=%X busy=%X "
      "mu=%X/%X desc=%08X mode=%X file=\"%s\" name=\"%s\"",
      now.task, now.op, now.field_c, now.field_10, now.memcard_state, now.done,
      now.retry, now.popup_input, now.popup_retry, now.screen_pending, now.screen_option,
      now.popup_option, now.profile_slot_flag, now.profile_present, now.result, now.status,
      static_cast<int32_t>(now.slot), now.xam_status, now.xam_busy, now.mu_added,
      now.mu_removed, now.mount_desc, now.mount_mode, now.item_name, now.save_name);
}

}  // namespace save_trace
