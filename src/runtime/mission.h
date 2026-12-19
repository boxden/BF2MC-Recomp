#pragma once

#include <cstdint>

// Debug/dev: deploy a campaign mission directly by name, bypassing the
// front-end mission-select UI. Evidence (Default.xbe, Ghidra):
//   - DAT_00438AAC is the campaign mission manager: +0x04/+0x08/+0x0C is a
//     vector of 400-byte mission records, +0x10 the current record, +0x14 a
//     pending slot (FUN_00023D40 ctor, FUN_00023DF0 MissionFlow.flw parser).
//   - FUN_00020EC0(manager, record) __thiscall is the authentic mission switch:
//     it queues UnloadLevel+prep and stores the record as current
//     (deploy_candidates_sp.c).
//   - FUN_00022510(manager) is the per-frame deploy poll run by the main loop
//     FUN_0001E460 (MOV ECX,[0x438AAC]; CALL 0x22510).
// Each record carries two game-strings (MSVC std::string, 0x1C bytes):
//   +0x08 and +0x24 = level name / mission name (order confirmed at runtime).
namespace mission {

// Queue a deploy request for the next guest-thread tick. name is matched
// case-insensitively against both record name fields; the first match wins.
// The default path calls the authentic FUN_00020EC0 deploy; the engine's
// -skipTo/-mission launch args are armed only by enable_direct().
void request(const char* name);

// Experimental: drive the launch-arg path (FUN_0001CC50 -skipTo/-mission)
// instead of FUN_00020EC0 and preseed the mission manager data block that
// FUN_00020EC0 would have written. Verified to bypass the frontend and reach
// Ingame, but the world renderer stays idle: the frontend transition is needed
// for world startup. Use request() + skip_briefing() for gameplay.
void enable_direct(bool on);

// Skip the two visual briefing calls in LoadMission (state 7) while keeping
// the essential mission-load vtable call. Works with the normal --mission
// deploy path; the mission still loads, only briefing%d.sux is not shown.
void skip_briefing();

// Authentic launch-arg fragment for the dashboard settings block, or nullptr
// when no mission was requested. Must be called after request() and before the
// guest parses its command line (kernel HLE init builds the block).
const char* launch_args();

// True once launch_args() was consumed: the guest drives the level load
// itself, so the FUN_00020EC0 deploy hack must not also fire.
bool launch_armed();

// Frame-rate probe of the game-state FSM and the deferred-command queue.
// Safe to call from any guest-thread HLE hook (reads guest memory only).
void probe_frame();

// Poll on the guest thread (same context as ui::tick). Waits for the mission
// manager to be populated, finds the record, then calls FUN_00020EC0.
void tick();

bool pending();

}  // namespace mission
