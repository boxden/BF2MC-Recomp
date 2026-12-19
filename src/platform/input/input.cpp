// M6 host input layer. See input.h and source_code/06_recomp/input.md.
#include "platform/input/input.h"

#include <windows.h>

#include <atomic>
#include <cmath>
#include <cstring>

#include "runtime/log.h"

namespace input {
namespace {

constexpr uint32_t kPorts = 4;

// Guest front-end framebuffer that pointer coordinates are projected onto.
constexpr int32_t kGuestWidth = 640;
constexpr int32_t kGuestHeight = 480;
// Host xinput1_4 uses the Xbox 360 XINPUT_STATE layout (16 bytes).
struct HostGamepad {
  uint16_t buttons;
  uint8_t left_trigger;
  uint8_t right_trigger;
  int16_t lx;
  int16_t ly;
  int16_t rx;
  int16_t ry;
};
struct HostState {
  uint32_t packet;
  HostGamepad pad;
};
using HostGetState = uint32_t(WINAPI*)(uint32_t index, HostState* state);

SRWLOCK g_lock = SRWLOCK_INIT;
XboxPad g_pads[kPorts];
uint32_t g_packets[kPorts];
uint32_t g_connected = 0;
uint64_t g_start = 0;

HostGetState g_host_get_state = nullptr;
HMODULE g_host_module = nullptr;

Stats g_stats{};
bool g_first_poll_logged = false;

// Window events (written by the UI thread, read by poll on the guest thread).
SRWLOCK g_event_lock = SRWLOCK_INIT;
std::atomic<bool> g_host_input_enabled{true};
bool g_keys[256];
int32_t g_pointer_x = 0;
int32_t g_pointer_y = 0;
bool g_pointer_inside = false;
bool g_window_events = false;
// The mouse is diagnostics only: the title has no pointer device (EV-0073)
// and none of the 83 APT front-end screens reference the VM's mouse
// builtins, so mouse motion/clicks/wheel never reach the pad. The cursor
// position is still published for future aiming work.
bool g_mouse_logged = false;
// Key taps are latched for one poll window so a fast tap between the engine's
// pad samples is never lost.
uint64_t g_key_pulse_until[256] = {};
uint32_t g_key_events_logged = 0;
constexpr uint64_t kKeyPulseMs = 120;

// Debug pad presses (--ui-press): at most one entry per scheduled press.
struct ScheduledPress {
  std::atomic<uint16_t> buttons{0};
  std::atomic<uint64_t> at{0};
  std::atomic<uint64_t> hold{0};
  std::atomic<bool> fired{false};
};
ScheduledPress g_sched[64];

// --press-hook entries: periodic re-assertion independent of screen timing.
struct PressHook {
  uint16_t buttons = 0;
  uint32_t period_ms = 0;
  uint32_t hold_ms = 0;
  uint32_t start_ms = 0;
};
PressHook g_hooks[8];

// Keys the game uses, for the GetAsyncKeyState fallback when no window has
// delivered events yet (headless runs).
constexpr int kTrackedKeys[] = {
    'W', 'S', 'A', 'D', VK_UP, VK_DOWN, VK_LEFT, VK_RIGHT,
    VK_RETURN, VK_SPACE, VK_BACK, VK_ESCAPE, 'X', 'C', 'Q', 'E',
    'M', VK_TAB, 'F', 'V', 'I', 'J', 'K', 'L', VK_LSHIFT, VK_RSHIFT,
};

bool IsDown(const bool* keys, int vk) {
  return keys[vk & 0xFF];
}

void Press(XboxPad* pad, uint16_t bit) {
  pad->buttons = static_cast<uint16_t>(pad->buttons | bit);
}

void MapKeyboard(XboxPad* pad, const bool* keys) {
  if (IsDown(keys, 'W')) pad->ly = 32767;
  if (IsDown(keys, 'S')) pad->ly = -32768;
  if (IsDown(keys, 'A')) pad->lx = -32768;
  if (IsDown(keys, 'D')) pad->lx = 32767;
  if (IsDown(keys, VK_UP)) Press(pad, kDpadUp);
  if (IsDown(keys, VK_DOWN)) Press(pad, kDpadDown);
  if (IsDown(keys, VK_LEFT)) Press(pad, kDpadLeft);
  if (IsDown(keys, VK_RIGHT)) Press(pad, kDpadRight);
  // The title screen ("PRESS START") only reacts to Start, while frontend
  // menus select with A. Enter therefore asserts both so one key covers
  // press-start and menu-select; Space stays A-only and M stays Start-only.
  if (IsDown(keys, VK_RETURN)) {
    Press(pad, kA);
    Press(pad, kStart);
  } else if (IsDown(keys, VK_SPACE)) {
    Press(pad, kA);
  }
  if (IsDown(keys, VK_BACK) || IsDown(keys, VK_ESCAPE)) Press(pad, kB);
  if (IsDown(keys, 'X')) Press(pad, kX);
  if (IsDown(keys, 'C')) Press(pad, kY);
  if (IsDown(keys, 'Q')) Press(pad, kWhite);
  if (IsDown(keys, 'E')) Press(pad, kBlack);
  if (IsDown(keys, 'M')) Press(pad, kStart);
  if (IsDown(keys, VK_TAB)) Press(pad, kBack);
  if (IsDown(keys, 'F')) Press(pad, kLeftThumb);
  if (IsDown(keys, 'V')) Press(pad, kRightThumb);
  if (IsDown(keys, 'I')) pad->ry = 32767;
  if (IsDown(keys, 'K')) pad->ry = -32768;
  if (IsDown(keys, 'J')) pad->rx = -32768;
  if (IsDown(keys, 'L')) pad->rx = 32767;
  if (IsDown(keys, VK_LSHIFT)) pad->analog[6] = 255;
  if (IsDown(keys, VK_RSHIFT)) pad->analog[7] = 255;
}

// EV-0048: analog[0..5] mirror the pressure-sensitive face/shoulder buttons;
// a digital press reports full pressure.
void SyncAnalog(XboxPad* pad) {
  static constexpr uint16_t kBits[6] = {kA, kB, kX, kY, kBlack, kWhite};
  for (uint32_t i = 0; i < 6; ++i) {
    if ((pad->buttons & kBits[i]) != 0 && pad->analog[i] == 0) {
      pad->analog[i] = 255;
    }
  }
}

// Radial deadzone with rescaling to the full range, using the XInput
// thresholds for the Xbox 360 pad (7849 / 8689). The engine treats any
// non-zero axis as stick input, so host jitter has to be removed here.
void ApplyStickDeadzone(int16_t* x, int16_t* y, double deadzone) {
  const double fx = *x;
  const double fy = *y;
  const double magnitude = std::sqrt(fx * fx + fy * fy);
  if (magnitude <= deadzone) {
    *x = 0;
    *y = 0;
    return;
  }
  const double scale = (magnitude - deadzone) / (32767.0 - deadzone) / magnitude;
  *x = static_cast<int16_t>(std::lround(fx * scale * 32767.0));
  *y = static_cast<int16_t>(std::lround(fy * scale * 32767.0));
}

bool AnyInput(const XboxPad& pad) {
  if (pad.buttons != 0 || pad.lx != 0 || pad.ly != 0 || pad.rx != 0 || pad.ry != 0) {
    return true;
  }
  for (uint8_t value : pad.analog) {
    if (value != 0) {
      return true;
    }
  }
  return false;
}

void MergeInto(XboxPad* dst, const XboxPad& src) {
  dst->buttons = static_cast<uint16_t>(dst->buttons | src.buttons);
  for (uint32_t i = 0; i < 8; ++i) {
    if (src.analog[i] > dst->analog[i]) {
      dst->analog[i] = src.analog[i];
    }
  }
  if (src.lx != 0) dst->lx = src.lx;
  if (src.ly != 0) dst->ly = src.ly;
  if (src.rx != 0) dst->rx = src.rx;
  if (src.ry != 0) dst->ry = src.ry;
}

}  // namespace

bool init() {
  if (g_start != 0) {
    return true;
  }
  g_start = GetTickCount64();
  // xinput1_4 ships with Windows 8+; the older DLLs only change the 360
  // layout padding, which HostState already matches.
  static const char* const kCandidates[] = {"xinput1_4.dll", "xinput1_3.dll",
                                            "xinput9_1_0.dll"};
  for (const char* name : kCandidates) {
    g_host_module = LoadLibraryA(name);
    if (g_host_module != nullptr) {
      g_host_get_state =
          reinterpret_cast<HostGetState>(GetProcAddress(g_host_module, "XInputGetState"));
      if (g_host_get_state != nullptr) {
        rt::log_line("[input] host pads through %s", name);
        break;
      }
      FreeLibrary(g_host_module);
      g_host_module = nullptr;
    }
  }
  if (g_host_get_state == nullptr) {
    rt::log_line("[input] no host xinput dll; keyboard only");
  }
  return true;
}

void shutdown() {
  if (g_host_module != nullptr) {
    FreeLibrary(g_host_module);
    g_host_module = nullptr;
    g_host_get_state = nullptr;
  }
  g_start = 0;
}

void poll() {
  ++g_stats.polls;
  XboxPad fresh[kPorts];
  uint32_t mask = 0;

  if (g_host_get_state != nullptr && g_host_input_enabled.load()) {
    for (uint32_t port = 0; port < kPorts; ++port) {
      HostState state{};
      if (g_host_get_state(port, &state) != 0) {
        continue;
      }
      XboxPad& pad = fresh[port];
      pad.connected = true;
      pad.buttons = state.pad.buttons;
      pad.analog[6] = state.pad.left_trigger;
      pad.analog[7] = state.pad.right_trigger;
      pad.lx = state.pad.lx;
      pad.ly = state.pad.ly;
      pad.rx = state.pad.rx;
      pad.ry = state.pad.ry;
      SyncAnalog(&pad);
      ApplyStickDeadzone(&pad.lx, &pad.ly, 7849.0);
      ApplyStickDeadzone(&pad.rx, &pad.ry, 8689.0);
      mask |= 1u << port;
      ++g_stats.host_states;
      g_stats.host_pad_seen = true;
    }
  }

  bool keys[256] = {};
  uint64_t key_pulse_until[256] = {};
  bool event_driven = false;
  AcquireSRWLockShared(&g_event_lock);
  event_driven = g_window_events;
  std::memcpy(keys, g_keys, sizeof(keys));
  std::memcpy(key_pulse_until, g_key_pulse_until, sizeof(key_pulse_until));
  ReleaseSRWLockShared(&g_event_lock);

  if (!event_driven && g_host_input_enabled.load()) {
    // No window events yet (headless run): keep the old global
    // keyboard probe so controls still work before the first message arrives.
    for (int vk : kTrackedKeys) {
      keys[vk] = (GetAsyncKeyState(vk) & 0x8000) != 0;
    }
  }

  const uint64_t now = GetTickCount64();

  // Latched key taps: a key released between two pad samples still reaches
  // the engine for one poll window.
  for (int vk : kTrackedKeys) {
    if (now < key_pulse_until[vk]) {
      keys[vk] = true;
    }
  }

  XboxPad keyboard;
  MapKeyboard(&keyboard, keys);
  SyncAnalog(&keyboard);
  if (AnyInput(keyboard)) {
    g_stats.keyboard_seen = true;
  }

  if (!fresh[0].connected) {
    // The keyboard stands in for a pad so the game always has port 0.
    fresh[0].connected = true;
  }
  MergeInto(&fresh[0], keyboard);
  for (ScheduledPress& press : g_sched) {
    const uint16_t bits = press.buttons.load();
    if (bits == 0) {
      continue;
    }
    const uint64_t at = g_start + press.at.load();
    // A long guest frame (shader/archive load) can skip the whole hold window;
    // the press is then delivered on the first poll after it, once.
    if (now >= at && (!press.fired.load() || now < at + press.hold.load())) {
      fresh[0].buttons = static_cast<uint16_t>(fresh[0].buttons | bits);
      if (!press.fired.exchange(true)) {
        rt::log_line("[input] scheduled press mask=%04X at=%llu ms", bits,
                     static_cast<unsigned long long>(press.at.load()));
      }
    }
  }
  for (const PressHook& hook : g_hooks) {
    if (hook.buttons == 0 || hook.period_ms == 0) {
      continue;
    }
    const uint64_t since = now - g_start;
    if (since < hook.start_ms) {
      continue;
    }
    const uint64_t phase = (since - hook.start_ms) % hook.period_ms;
    if (phase < hook.hold_ms) {
      fresh[0].buttons = static_cast<uint16_t>(fresh[0].buttons | hook.buttons);
    }
  }
  SyncAnalog(&fresh[0]);
  mask |= 1u;

  AcquireSRWLockExclusive(&g_lock);
  for (uint32_t port = 0; port < kPorts; ++port) {
    const XboxPad& next = fresh[port];
    const XboxPad& prev = g_pads[port];
    const bool changed = std::memcmp(&next, &prev, sizeof(XboxPad)) != 0;
    if (changed) {
      ++g_packets[port];
      if (next.buttons != prev.buttons) {
        ++g_stats.button_changes;
      }
    }
    if (next.connected != prev.connected) {
      rt::log_line("[input] port %u %s", port, next.connected ? "connected" : "disconnected");
    }
    g_pads[port] = next;
  }
  g_connected = mask;
  ReleaseSRWLockExclusive(&g_lock);

  if (!g_first_poll_logged) {
    g_first_poll_logged = true;
    rt::log_line("[input] first poll mask=%X host=%s keyboard=%s", mask,
                 g_host_get_state != nullptr ? "on" : "off",
                 g_stats.keyboard_seen ? "on" : "off");
  }
}

void on_mouse_move(int32_t x, int32_t y, int32_t dx, int32_t dy,
                   uint32_t client_width, uint32_t client_height) {
  (void)dx;
  (void)dy;
  if (!g_host_input_enabled.load()) {
    return;
  }
  const int32_t width = client_width != 0 ? static_cast<int32_t>(client_width) : 1;
  const int32_t height = client_height != 0 ? static_cast<int32_t>(client_height) : 1;
  int32_t gx = static_cast<int32_t>(static_cast<int64_t>(x) * kGuestWidth / width);
  int32_t gy = static_cast<int32_t>(static_cast<int64_t>(y) * kGuestHeight / height);
  gx = gx < 0 ? 0 : (gx >= kGuestWidth ? kGuestWidth - 1 : gx);
  gy = gy < 0 ? 0 : (gy >= kGuestHeight ? kGuestHeight - 1 : gy);

  bool log = false;
  AcquireSRWLockExclusive(&g_event_lock);
  g_window_events = true;
  g_pointer_x = gx;
  g_pointer_y = gy;
  g_pointer_inside = true;
  ++g_stats.mouse_moves;
  if (!g_mouse_logged) {
    g_mouse_logged = true;
    log = true;
  }
  ReleaseSRWLockExclusive(&g_event_lock);

  if (log) {
    rt::log_line("[input] mouse active: guest=%dx%d cursor=(%d,%d) client=%ux%u",
                 kGuestWidth, kGuestHeight, gx, gy, client_width, client_height);
  }
}

void on_mouse_leave() {
  AcquireSRWLockExclusive(&g_event_lock);
  g_pointer_inside = false;
  ReleaseSRWLockExclusive(&g_event_lock);
}

void on_mouse_button(uint32_t button, bool down) {
  (void)button;
  (void)down;
  if (!g_host_input_enabled.load()) {
    return;
  }
  AcquireSRWLockExclusive(&g_event_lock);
  g_window_events = true;
  ReleaseSRWLockExclusive(&g_event_lock);
}

void on_mouse_wheel(int32_t delta) {
  if (delta == 0 || !g_host_input_enabled.load()) {
    return;
  }
  AcquireSRWLockExclusive(&g_event_lock);
  g_window_events = true;
  ReleaseSRWLockExclusive(&g_event_lock);
}

void on_key(uint32_t vk, bool down) {
  if (vk > 255 || !g_host_input_enabled.load()) {
    return;
  }
  AcquireSRWLockExclusive(&g_event_lock);
  g_window_events = true;
  g_keys[vk] = down;
  if (down) {
    // A tap shorter than the engine's pad-sampling gap must still register;
    // hold the key logically for one poll window (clicks use the same trick).
    g_key_pulse_until[vk] = GetTickCount64() + kKeyPulseMs;
    if (g_key_events_logged < 8) {
      ++g_key_events_logged;
      rt::log_line("[input] key down vk=%02X", vk);
    }
  }
  ReleaseSRWLockExclusive(&g_event_lock);
}

void on_focus_lost() {
  AcquireSRWLockExclusive(&g_event_lock);
  g_window_events = true;
  std::memset(g_keys, 0, sizeof(g_keys));
  std::memset(g_key_pulse_until, 0, sizeof(g_key_pulse_until));
  g_pointer_inside = false;
  ReleaseSRWLockExclusive(&g_event_lock);
}

void set_host_input_enabled(bool enable) {
  g_host_input_enabled.store(enable);
  AcquireSRWLockExclusive(&g_event_lock);
  std::memset(g_keys, 0, sizeof(g_keys));
  std::memset(g_key_pulse_until, 0, sizeof(g_key_pulse_until));
  g_window_events = false;
  ReleaseSRWLockExclusive(&g_event_lock);
  rt::log_line("[input] host input %s", enable ? "enabled" : "disabled");
}

Pointer pointer() {
  AcquireSRWLockShared(&g_event_lock);
  const Pointer result{g_pointer_x, g_pointer_y, g_pointer_inside};
  ReleaseSRWLockShared(&g_event_lock);
  return result;
}

bool snapshot(uint32_t port, XboxPad* out, uint32_t* packet) {
  if (port >= kPorts || out == nullptr) {
    return false;
  }
  AcquireSRWLockShared(&g_lock);
  *out = g_pads[port];
  if (packet != nullptr) {
    *packet = g_packets[port];
  }
  const bool connected = g_pads[port].connected;
  ReleaseSRWLockShared(&g_lock);
  return connected;
}

uint32_t connected_mask() {
  AcquireSRWLockShared(&g_lock);
  const uint32_t mask = g_connected;
  ReleaseSRWLockShared(&g_lock);
  return mask;
}

Stats& stats() {
  return g_stats;
}

void schedule_pad_press(uint16_t buttons, uint32_t at_ms, uint32_t hold_ms) {
  for (ScheduledPress& press : g_sched) {
    if (press.buttons.load() != 0) {
      continue;
    }
    press.at.store(at_ms);
    press.hold.store(hold_ms);
    press.fired.store(false);
    press.buttons.store(buttons);
    return;
  }
  rt::log_line("[input] schedule_pad_press: no free slot");
}

void add_press_hook(uint16_t buttons, uint32_t period_ms, uint32_t hold_ms,
                    uint32_t start_ms) {
  for (PressHook& hook : g_hooks) {
    if (hook.buttons != 0) {
      continue;
    }
    hook.buttons = buttons;
    hook.period_ms = period_ms;
    hook.hold_ms = hold_ms != 0 ? hold_ms : 120u;
    hook.start_ms = start_ms;
    rt::log_line("[input] press hook %04X every %u ms from %u ms (hold %u ms)", buttons,
                 period_ms, start_ms, hook.hold_ms);
    return;
  }
  rt::log_line("[input] add_press_hook: no free slot");
}

}  // namespace input
