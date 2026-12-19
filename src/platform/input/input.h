// M6 host input: one Xbox controller snapshot per guest port.
//
// The guest talks only to the statically linked XInput API inside the XPP
// section (EV-0048), so this layer is the single source of controller state.
// Host pads are read through xinput1_4.dll (Xbox 360 mapping, same button
// bits); the keyboard is merged into guest port 0 so the game is playable
// without a pad (EV-0073).
#pragma once

#include <cstdint>

namespace input {

// EV-0048: original-Xbox XINPUT_GAMEPAD layout, confirmed from the engine's
// own reads at pad+0x14: wButtons, eight analog button pressures
// (A, B, X, Y, Black, White, LT, RT), then four signed thumb axes.
struct XboxPad {
  bool connected = false;
  uint16_t buttons = 0;
  uint8_t analog[8] = {};
  int16_t lx = 0;
  int16_t ly = 0;
  int16_t rx = 0;
  int16_t ry = 0;
};

// Xbox button bit masks (same encoding as XInput).
enum : uint16_t {
  kDpadUp = 0x0001,
  kDpadDown = 0x0002,
  kDpadLeft = 0x0004,
  kDpadRight = 0x0008,
  kStart = 0x0010,
  kBack = 0x0020,
  kLeftThumb = 0x0040,
  kRightThumb = 0x0080,
  kWhite = 0x0100,
  kBlack = 0x0200,
  kA = 0x1000,
  kB = 0x2000,
  kX = 0x4000,
  kY = 0x8000,
};

// Host event injection. The project carries no SDL dependency (see
// source_code/06_recomp/input.md §2); the Win32 window procedure forwards the
// same event set SDL3 would deliver. Pointer coordinates arrive in client
// pixels and are projected onto the guest 640x480 framebuffer here. The mouse
// is diagnostics only: the title has no pointer device and its front-end
// screens never use the VM's mouse builtins (EV-0073), so no mouse event ever
// reaches the pad.
void on_mouse_move(int32_t x, int32_t y, int32_t dx, int32_t dy,
                   uint32_t client_width, uint32_t client_height);
void on_mouse_leave();
void on_mouse_button(uint32_t button, bool down);  // 0 left, 1 right, 2 middle
void on_mouse_wheel(int32_t delta);                // raw WM_MOUSEWHEEL delta
void on_key(uint32_t vk, bool down);
void on_focus_lost();

// Debug runs: inject one pad state for a bounded time. The press travels the
// same poll path as a real pad, so the engine sees an ordinary controller
// snapshot - no window messages, no HWND emulation. --ui-press in src/main.cpp
// schedules these to walk the front-end for acceptance runs.
void schedule_pad_press(uint16_t buttons, uint32_t at_ms, uint32_t hold_ms);

// Debug runs (--press-hook): re-asserts a pad button every period_ms for
// hold_ms until shutdown. Used to walk a front-end flow whose screens arrive at
// unpredictable wall-clock times (profile creation, save prompts).
void add_press_hook(uint16_t buttons, uint32_t period_ms, uint32_t hold_ms,
                    uint32_t start_ms);

// Control runs (`--no-input`) disable every host source: the guest still sees
// a neutral port 0, but window messages and GetAsyncKeyState are ignored so a
// stray click on the window cannot move the menu during a regression.
void set_host_input_enabled(bool enable);

struct Pointer {
  int32_t x = 0;    // guest framebuffer pixels, 0..639
  int32_t y = 0;    // 0..479, y down
  bool inside = false;
};
Pointer pointer();

bool init();
void shutdown();

// Refreshes host pads, keyboard events and the mouse, then publishes the new
// snapshot. Cheap: one XInputGetState per port plus already-buffered events.
void poll();

bool snapshot(uint32_t port, XboxPad* out, uint32_t* packet);
uint32_t connected_mask();

struct Stats {
  uint32_t polls;
  uint32_t host_states;
  uint32_t button_changes;
  uint32_t mouse_moves;
  uint32_t mouse_clicks;
  uint32_t wheel_steps;
  bool host_pad_seen;
  bool keyboard_seen;
  bool mouse_seen;
};
Stats& stats();

}  // namespace input
