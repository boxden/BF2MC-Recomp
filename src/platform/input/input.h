#pragma once

#include <cstdint>

namespace input {

struct XboxPad {
	bool connected = false;
	uint16_t buttons = 0;
	uint8_t analog[8] = {};
	int16_t lx = 0;
	int16_t ly = 0;
	int16_t rx = 0;
	int16_t ry = 0;
};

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

void on_mouse_move(int32_t x, int32_t y, uint32_t client_width, uint32_t client_height);
void on_mouse_leave();
void on_mouse_button(uint32_t button, bool down);
void on_mouse_wheel(int32_t delta);
void on_key(uint32_t vk, bool down);
void on_focus_lost();
void release_mouse_buttons();

void set_host_input_enabled(bool enable);

struct Pointer {
	int32_t x = 0;
	int32_t y = 0;
	bool inside = false;
};
Pointer pointer();

bool init();
void shutdown();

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

}
