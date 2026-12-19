// M6 XInput HLE. Evidence (VAs, gamepad layout, call chain) is recorded as
// EV-0048 in source_code/00_index/EVIDENCE.md and explained in
// source_code/06_recomp/input.md.
//
// The XBE image is copied into the host address space, so these patches touch
// only the in-memory copy; game/Default.xbe is never modified.
#include "runtime/hle/xinput.h"

#include <windows.h>
#include <intrin.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "platform/input/input.h"
#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/save_trace.h"
#include "runtime/teb.h"
#include "runtime/mission.h"
#include "runtime/ui_dispatch.h"

namespace xinput {
namespace {

// EV-0048: XPP section entry points, gamepad device type and ABI.
constexpr uint32_t kXGetDevices = 0x003C072Bu;          // stdcall(type*)            ret 4
constexpr uint32_t kXGetDeviceChanges = 0x003C074Du;    // stdcall(type*,add,rem)    ret 0xC
constexpr uint32_t kXInputOpen = 0x003C0C6Fu;           // stdcall(type*,port,slot,poll) ret 0x10
constexpr uint32_t kXInputClose = 0x003C0CC5u;          // stdcall(handle)           ret 4
constexpr uint32_t kXInputGetCapabilities = 0x003C0CD1u;  // stdcall(handle,caps)    ret 8
constexpr uint32_t kXInputGetState = 0x003C0EA9u;       // stdcall(handle,state)     ret 8
constexpr uint32_t kXInputSetState = 0x003C0F1Cu;       // stdcall(handle,vibration) ret 8

// `push 0x3bf67c` at the game's XInputOpen/XGetDeviceChanges call sites.
constexpr uint32_t kGamepadType = 0x003BF67Cu;

constexpr uint32_t kHandleBase = 0x58494E00u;  // 'XIN' + port; never a guest VA
constexpr uint32_t kErrorInvalidParameter = 0x57u;
constexpr uint32_t kErrorDeviceNotConnected = 0x48Fu;

// EV-0048: original-Xbox XINPUT_GAMEPAD is 18 bytes: wButtons, eight analog
// button pressures (A,B,X,Y,Black,White,LT,RT) and four signed thumb axes.
// The engine reads the axes at pad+0x1E..0x24 and treats pad+0x26 as
// XINPUT_VIBRATION, which fixes both ends of the layout.
struct XboxGamepad {
  uint16_t buttons;
  uint8_t analog[8];
  int16_t lx;
  int16_t ly;
  int16_t rx;
  int16_t ry;
};
#pragma pack(push, 1)
struct XboxCapabilities {
  uint8_t type;
  uint8_t subtype;
  uint16_t flags;
  XboxGamepad gamepad;
  uint16_t vibration_left;
  uint16_t vibration_right;
};
#pragma pack(pop)
static_assert(sizeof(XboxGamepad) == 18, "XINPUT_GAMEPAD must stay 18 bytes");
static_assert(sizeof(XboxCapabilities) == 26, "XINPUT_CAPABILITIES must stay 26 bytes");

struct Patch {
  uint32_t va;
  const uint8_t* expect;
  size_t length;
  void* handler;
  const char* name;
};

// Byte-exact prologues (whole instructions, >= 5 bytes).
constexpr uint8_t kGetDevicesPrologue[] = {0x56, 0xFF, 0x15, 0x54, 0x80, 0x3C, 0x00};
constexpr uint8_t kGetDeviceChangesPrologue[] = {0x55, 0x8B, 0xEC, 0x56, 0x8B, 0x75, 0x08};
constexpr uint8_t kOpenPrologue[] = {0x55, 0x8B, 0xEC, 0x51, 0x8B, 0x4D, 0x08};
constexpr uint8_t kClosePrologue[] = {0x8B, 0x4C, 0x24, 0x04, 0xE8, 0x43, 0x34, 0x00, 0x00};
constexpr uint8_t kCapabilitiesPrologue[] = {0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x48};
constexpr uint8_t kGetStatePrologue[] = {0x53, 0x56, 0x33, 0xDB, 0xFF, 0x15,
                                         0x54, 0x80, 0x3C, 0x00};
constexpr uint8_t kSetStatePrologue[] = {0x8B, 0x4C, 0x24, 0x04, 0x8D,
                                         0x81, 0xA3, 0x00, 0x00, 0x00};

bool g_installed = false;
Stats g_stats{};

// EV-0124: XGetDeviceChanges reports changes since the previous call *for the
// same device type*. One shared mask made a gamepad query consume the memory
// unit query's state and vice versa, fabricating removed/added events.
struct DeviceMask {
  uint32_t type;
  uint32_t mask;
};
DeviceMask g_previous[4] = {};

uint32_t& PreviousMask(uint32_t type) {
  for (DeviceMask& entry : g_previous) {
    if (entry.type == type) {
      return entry.mask;
    }
  }
  for (DeviceMask& entry : g_previous) {
    if (entry.type == 0) {
      entry.type = type;
      return entry.mask;
    }
  }
  return g_previous[0].mask;
}

uint16_t g_last_buttons[4] = {};
uint16_t g_rumble[4] = {};

// EV-0227: inlined so _ReturnAddress() reports the guest call site, not this
// helper's caller inside the hook.
__forceinline uint32_t Caller() {
  return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
}

void PollInput() {
  teb::HostScope host_scope;
  input::poll();
}

bool WriteJump(uint32_t va, const uint8_t* expect, size_t length, void* handler,
               const char* name) {
  auto* bytes = guest::ptr<uint8_t>(va);
  if (std::memcmp(bytes, expect, length) != 0) {
    rt::log_line("[pad] prologue mismatch at %08X (not patched)", va);
    return false;
  }
  void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
  DWORD old = 0;
  if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
    rt::log_line("[pad] VirtualProtect(%08X) failed err=%lu", va, GetLastError());
    return false;
  }
  bytes[0] = 0xE9;
  const int32_t displacement = static_cast<int32_t>(
      reinterpret_cast<uintptr_t>(handler) - (static_cast<uintptr_t>(va) + 5));
  std::memcpy(bytes + 1, &displacement, sizeof(displacement));
  DWORD ignored = 0;
  VirtualProtect(page, 0x1000, old, &ignored);
  FlushInstructionCache(GetCurrentProcess(), bytes, 5);
  rt::log_line("[pad] hook %s @ %08X -> host %p", name, va, handler);
  return true;
}

bool IsOurHandle(uint32_t handle) {
  return (handle & 0xFFFFFFF0u) == kHandleBase;
}

uint32_t PortOf(uint32_t handle) {
  return (handle & 0xFu) - 1u;
}

// DWORD XGetDevices(const XDEVICE_TYPE* type)
uint32_t __stdcall HookGetDevices(uint32_t type) {
  PollInput();
  teb::HostScope host_scope;
  ++g_stats.get_devices_calls;
  if (type != kGamepadType) {
    return 0;  // memory units / voice are M7 stubs
  }
  return input::connected_mask();
}

// DWORD XGetDeviceChanges(const XDEVICE_TYPE* type, DWORD* added, DWORD* removed)
uint32_t __stdcall HookGetDeviceChanges(uint32_t type, uint32_t added, uint32_t removed) {
  PollInput();
  teb::HostScope host_scope;
  ++g_stats.device_changes_calls;
  const uint32_t current = type == kGamepadType ? input::connected_mask() : 0;
  uint32_t& previous = PreviousMask(type);
  const uint32_t added_mask = current & ~previous;
  const uint32_t removed_mask = previous & ~current;
  previous = current;
  if (added != 0) {
    guest::ref<uint32_t>(added) = added_mask;
  }
  if (removed != 0) {
    guest::ref<uint32_t>(removed) = removed_mask;
  }
  if ((added_mask | removed_mask) != 0) {
    rt::log_line("[pad] devices added=%X removed=%X from %08X", added_mask, removed_mask,
                 Caller());
  }
  return 0;
}

// HANDLE XInputOpen(const XDEVICE_TYPE* type, DWORD port, DWORD slot, void* polling)
uint32_t __stdcall HookOpen(uint32_t type, uint32_t port, uint32_t slot, uint32_t polling) {
  PollInput();
  teb::HostScope host_scope;
  ++g_stats.open_calls;
  if (type != kGamepadType || port >= 4) {
    rt::log_line("[pad] open rejected type=%08X port=%u (stub)", type, port);
    return 0;
  }
  if ((input::connected_mask() & (1u << port)) == 0) {
    // A port may exist but have no device; the engine retries every frame.
    return 0;
  }
  rt::log_line("[pad] open port=%u slot=%u polling=%08X from %08X", port, slot, polling,
               Caller());
  return kHandleBase | (port + 1u);
}

// void XInputClose(HANDLE handle)
void __stdcall HookClose(uint32_t handle) {
  teb::HostScope host_scope;
  ++g_stats.close_calls;
  if (IsOurHandle(handle)) {
    const uint32_t port = PortOf(handle);
    g_rumble[port] = 0;
    rt::log_line("[pad] close port=%u", port);
  }
}

// DWORD XInputGetCapabilities(HANDLE handle, XINPUT_CAPABILITIES* caps)
uint32_t __stdcall HookGetCapabilities(uint32_t handle, uint32_t caps) {
  teb::HostScope host_scope;
  ++g_stats.capabilities_calls;
  if (!IsOurHandle(handle)) {
    ++g_stats.invalid_handles;
    return kErrorInvalidParameter;
  }
  if (caps == 0) {
    return kErrorInvalidParameter;
  }
  XboxCapabilities out{};
  out.type = 1;     // XINPUT_DEVTYPE_GAMEPAD
  out.subtype = 1;  // XINPUT_DEVSUBTYPE_GAMEPAD
  out.gamepad.buttons = 0xF3FF;
  std::memset(out.gamepad.analog, 0xFF, sizeof(out.gamepad.analog));
  out.gamepad.lx = 0x7FFF;
  out.gamepad.ly = 0x7FFF;
  out.gamepad.rx = 0x7FFF;
  out.gamepad.ry = 0x7FFF;
  out.vibration_left = 0xFFFF;
  out.vibration_right = 0xFFFF;
  std::memcpy(guest::ptr<uint8_t>(caps), &out, sizeof(out));
  return 0;
}

// DWORD XInputGetState(HANDLE handle, XINPUT_STATE* state)
uint32_t __stdcall HookGetState(uint32_t handle, uint32_t state) {
  PollInput();
  teb::HostScope host_scope;
  ++g_stats.get_state_calls;
  if (!IsOurHandle(handle)) {
    ++g_stats.invalid_handles;
    return kErrorInvalidParameter;
  }
  if (state == 0) {
    return kErrorInvalidParameter;
  }
  const uint32_t port = PortOf(handle);
  input::XboxPad pad;
  uint32_t packet = 0;
  const bool connected = input::snapshot(port, &pad, &packet);
  if (!connected) {
    ++g_stats.disconnected_reads;
    return kErrorDeviceNotConnected;
  }
  auto* bytes = guest::ptr<uint8_t>(state);
  guest::ref<uint32_t>(state) = packet;
  guest::ref<uint16_t>(state + 4) = pad.buttons;
  std::memcpy(bytes + 6, pad.analog, sizeof(pad.analog));
  guest::ref<int16_t>(state + 14) = pad.lx;
  guest::ref<int16_t>(state + 16) = pad.ly;
  guest::ref<int16_t>(state + 18) = pad.rx;
  guest::ref<int16_t>(state + 20) = pad.ry;
  if (pad.buttons != g_last_buttons[port] && g_stats.button_logs < 64) {
    ++g_stats.button_logs;
    rt::log_line("[pad] port=%u buttons=%04X analog=%02X%02X%02X%02X%02X%02X%02X%02X "
                 "lx=%d ly=%d rx=%d ry=%d from %08X",
                 port, pad.buttons, pad.analog[0], pad.analog[1], pad.analog[2], pad.analog[3],
                 pad.analog[4], pad.analog[5], pad.analog[6], pad.analog[7], pad.lx, pad.ly,
                 pad.rx, pad.ry, Caller());
  }
  // Analog deflection never trips the button-change log; sample it so a dead
  // stick path is visible in the log (first 32 deflected reads only).
  static uint32_t analog_logs = 0;
  if (analog_logs < 32 && (pad.lx != 0 || pad.ly != 0 || pad.rx != 0 || pad.ry != 0)) {
    ++analog_logs;
    rt::log_line("[pad] port=%u STICK lx=%d ly=%d rx=%d ry=%d from %08X", port, pad.lx,
                 pad.ly, pad.rx, pad.ry, Caller());
  }
  g_last_buttons[port] = pad.buttons;
  ui::tick();  // EV-0122: native front-end node switch on the guest thread
  mission::tick();  // --mission: deploy a campaign mission on the guest thread
  save_trace::tick();
  return 0;
}

// DWORD XInputSetState(HANDLE handle, XINPUT_VIBRATION* vibration)
uint32_t __stdcall HookSetState(uint32_t handle, uint32_t vibration) {
  teb::HostScope host_scope;
  ++g_stats.set_state_calls;
  if (!IsOurHandle(handle)) {
    ++g_stats.invalid_handles;
    return kErrorInvalidParameter;
  }
  const uint32_t port = PortOf(handle);
  const uint16_t left = vibration != 0 ? guest::ref<uint16_t>(vibration) : 0;
  const uint16_t right = vibration != 0 ? guest::ref<uint16_t>(vibration + 2) : 0;
  g_rumble[port] = left;
  if (g_stats.set_state_calls <= 8) {
    rt::log_line("[pad] rumble port=%u left=%u right=%u from %08X", port, left, right,
                 Caller());
  }
  return 0;
}

}  // namespace

bool install() {
  if (g_installed) {
    return true;
  }
  const Patch patches[] = {
      {kXGetDevices, kGetDevicesPrologue, sizeof(kGetDevicesPrologue),
       reinterpret_cast<void*>(&HookGetDevices), "XGetDevices"},
      {kXGetDeviceChanges, kGetDeviceChangesPrologue, sizeof(kGetDeviceChangesPrologue),
       reinterpret_cast<void*>(&HookGetDeviceChanges), "XGetDeviceChanges"},
      {kXInputOpen, kOpenPrologue, sizeof(kOpenPrologue),
       reinterpret_cast<void*>(&HookOpen), "XInputOpen"},
      {kXInputClose, kClosePrologue, sizeof(kClosePrologue),
       reinterpret_cast<void*>(&HookClose), "XInputClose"},
      {kXInputGetCapabilities, kCapabilitiesPrologue, sizeof(kCapabilitiesPrologue),
       reinterpret_cast<void*>(&HookGetCapabilities), "XInputGetCapabilities"},
      {kXInputGetState, kGetStatePrologue, sizeof(kGetStatePrologue),
       reinterpret_cast<void*>(&HookGetState), "XInputGetState"},
      {kXInputSetState, kSetStatePrologue, sizeof(kSetStatePrologue),
       reinterpret_cast<void*>(&HookSetState), "XInputSetState"},
  };
  uint32_t patched = 0;
  for (const Patch& patch : patches) {
    if (WriteJump(patch.va, patch.expect, patch.length, patch.handler, patch.name)) {
      ++patched;
    }
  }
  rt::log_line("[pad] M6 hooks installed: %u/7 (gamepad type %08X)", patched, kGamepadType);
  g_installed = patched == 7;
  return g_installed;
}

Stats& stats() {
  return g_stats;
}

}  // namespace xinput
