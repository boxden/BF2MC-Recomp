#pragma once

#include <cstdint>

// Debug: capture the mission/level descriptor the frontend builds, by trapping
// the level-loader entry FUN_000330d0 (guest VA 0x330d0, vtable 0x3ca460 +0x84).
// __thiscall: ecx = level-manager this, [esp+4] = mission-info struct pointer.
// Each hit appends a binary blob + a text line to <out_dir>/mission_N.bin/.txt.
namespace missioncap {

// Patch INT3 at the trap VAs. out_dir receives mission_N.bin/.txt per hit.
bool enable(const char* out_dir);

// Diagnostic: trap the FSM state setter FUN_0001BF10 and log every transition
// (caller, this, old/new state). Independent of Swap/XInput, so it also sees
// LoadLevel->LoadMission->Commit transitions that happen while the guest does
// not present a frame.
bool enable_trace();

// VEH hook: consumes our breakpoints. Call before cov::handle in the VEH chain.
long handle(void* info);

// Re-arm traps whose original byte was restored for one instruction. Call once
// per frame from the main loop (level loads are rare; the gap is < 1 frame).
void tick();

bool active();

}  // namespace missioncap
