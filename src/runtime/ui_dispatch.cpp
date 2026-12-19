#include "runtime/ui_dispatch.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "platform/gfx/gfxbe.h"
#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace ui {
namespace {

// EV-0122: guest addresses of the front-end node switch.
constexpr uint32_t kScreenManagerVa = 0x00444718u;  // screenManager* (0x001DD816 loads it)
constexpr uint32_t kCurrentNodeVa = 0x0042FA20u;    // currentNode*
constexpr uint32_t kNodeRegistryVa = 0x0042FA18u;   // &DAT_0042fa18 passed as ecx by the engine
constexpr uint32_t kFindNodeFn = 0x001DF5C0u;       // ecx=registry, arg=node id -> node* | 0
constexpr uint32_t kGotoNodeFn = 0x001C8C80u;       // ecx=screenManager, arg=node id
constexpr uint32_t kCurrentNodeId = 8u;             // currentNode field read by 0x001C76C0

using GotoNode = void(__thiscall*)(void* screen_manager, uint32_t node_id);
using FindNode = uint32_t(__thiscall*)(void* registry, uint32_t node_id);

struct Request {
  uint32_t node_id = 0;
  char name[48] = {};
};

Request g_requests[8];
volatile uint32_t g_queued = 0;
volatile uint32_t g_consumed = 0;
Stats g_stats{};
bool g_enabled = false;
uint32_t g_last_node = 0;
bool g_last_node_known = false;
uint32_t g_dump_node = 0;
// A popup is drawn one or more frames after the node switch, while the screen
// underneath is still transitioning; spread a few dumps over the next second.
uint64_t g_dump_until_ms = 0;
uint64_t g_dump_next_ms = 0;
bool g_force_autosave = false;
uint32_t g_dialog_node = 0;
bool g_dialog_pending = false;
uint64_t g_dialog_due_ms = 0;

// EV-0135/EV-0147: the memory-card callback raises the popup with
// 0x001C8A10(node id) ("addPopupAtTop" on the FE script VM) and fills it with
// 0x001C6850(text, count, options) ("ShowMessage:" / Dialog.swf getDialogInfo).
// Both are cdecl/stdcall and touch guest heap + the FE VM, so they run under a
// guest TEB on the guest thread.
constexpr uint32_t kAddPopupAtTopFn = 0x001C8A10u;
constexpr uint32_t kShowMessageFn = 0x001C6850u;

// EV-0049: node names from border\Menus\fe_last.txt plus the strings the engine
// hashes inline (BlankScreen/PauseMenu*/SelectAct/MissionResults1). Log labels only.
constexpr const char* kNodeNames[] = {
    "AutosaveDisabledYesNoScreenNode", "BlankScreenNode", "CampaignScreenNode",
    "ChallengeStatsScreenNode", "CreateProfileScreenNode", "CreditsScreenNode",
    "EquipmentScreenNode", "MainMenuScreenNode", "MedalsScreenNode",
    "MemoryCardCheckingNode", "MissionResults1ScreenNode", "MissionStatsScreenNode",
    "NoControllerScreenNode", "PauseMenuDMScreenNode", "PauseMenuLWScreenNode",
    "PlayChallengeScreenNode", "ProfileSelectScreenNode", "QuitCampaignScreenNode",
    "RankAndStarsScreenNode", "ReplayMissionScreenNode", "ScreenAdjustScreenNode",
    "SelectActScreenNode", "SelectProfileScreenNode", "SettingSaveYesNoScreenNode",
    "SettingSaveYesNoXBoxScreenNode", "SettingsScreenNode", "SoundSettingsScreenNode",
    "StatusMenuScreenNode", "TitleScreenNode",
};

uint32_t g_node_ids[sizeof(kNodeNames) / sizeof(kNodeNames[0])];

const char* node_label(uint32_t node_id) {
  for (uint32_t i = 0; i < sizeof(g_node_ids) / sizeof(g_node_ids[0]); ++i) {
    if (g_node_ids[i] == 0) {
      g_node_ids[i] = node_hash(kNodeNames[i]);
    }
    if (g_node_ids[i] == node_id) {
      return kNodeNames[i];
    }
  }
  return "?";
}

}  // namespace

unsigned int node_hash(const char* name) {
  uint32_t h = 0x12D39BEu;
  for (const char* p = name; *p != '\0'; ++p) {
    h = (h * 0x1Fu) ^ static_cast<uint8_t>(*p);
  }
  return ((h >> 16) | (h << 16)) & 0xFFFFFFFFu;
}

void request_goto(const char* node_name) {
  if (node_name == nullptr || g_queued - g_consumed >= 8u) {
    rt::log_line("[ui] goto queue full");
    return;
  }
  const uint32_t slot = g_queued % 8u;
  Request& r = g_requests[slot];
  r.node_id = node_hash(node_name);
  std::strncpy(r.name, node_name, sizeof(r.name) - 1);
  r.name[sizeof(r.name) - 1] = '\0';
  ++g_queued;
  rt::log_line("[ui] queued goto %s id=%08X", r.name, r.node_id);
}

void set_enabled(bool enabled) {
  g_enabled = enabled;
}

void set_dump_node(unsigned int node_id) {
  g_dump_node = node_id;
  g_dump_until_ms = 0;
  g_dump_next_ms = 0;
}

void set_force_autosave(bool enable) {
  g_force_autosave = enable;
}

void request_dialog(const char* node_name) {
  if (node_name == nullptr) {
    return;
  }
  g_dialog_node = node_hash(node_name);
  g_dialog_pending = true;
  g_dialog_due_ms = 0;
  rt::log_line("[ui] dialog requested on popup node %s id=%08X", node_name, g_dialog_node);
}

namespace {

bool RaiseDialog() {
  if (guest::ref<uint32_t>(kScreenManagerVa) == 0 ||
      guest::ref<uint32_t>(kNodeRegistryVa + 4u) == 0) {
    return false;
  }
  const uint32_t node = reinterpret_cast<FindNode>(static_cast<uintptr_t>(kFindNodeFn))(
      reinterpret_cast<void*>(static_cast<uintptr_t>(kNodeRegistryVa)), g_dialog_node);
  if (node == 0) {
    return false;
  }
  const uint32_t text_va = guest::alloc(0x80, 4);
  const uint32_t yes_va = guest::alloc(8, 4);
  const uint32_t no_va = guest::alloc(8, 4);
  const uint32_t options_va = guest::alloc(8, 4);
  if (text_va == 0 || yes_va == 0 || no_va == 0 || options_va == 0) {
    return false;
  }
  static const wchar_t kText[] = L"Do you want to save?";
  std::memcpy(guest::ptr<wchar_t>(text_va), kText, sizeof(kText));
  std::memcpy(guest::ptr<char>(yes_va), "Yes", 4);
  std::memcpy(guest::ptr<char>(no_va), "No", 3);
  guest::ref<uint32_t>(options_va) = yes_va;
  guest::ref<uint32_t>(options_va + 4) = no_va;
  rt::log_line("[ui] addPopupAtTop %s node=%08X, ShowMessage text=%08X options=%08X",
               node_label(g_dialog_node), node, text_va, options_va);
  teb::GuestScope guest_scope;
  using AddPopup = void(__stdcall*)(uint32_t);
  reinterpret_cast<AddPopup>(static_cast<uintptr_t>(kAddPopupAtTopFn))(g_dialog_node);
  using ShowMessage = void(__cdecl*)(const wchar_t*, uint32_t, uint32_t*);
  reinterpret_cast<ShowMessage>(static_cast<uintptr_t>(kShowMessageFn))(
      guest::ptr<const wchar_t>(text_va), 2u, guest::ptr<uint32_t>(options_va));
  return true;
}

}  // namespace

void tick() {
  if (!g_enabled) {
    return;
  }
  ++g_stats.ticks;
  const uint32_t manager = guest::ref<uint32_t>(kScreenManagerVa);
  const uint32_t current = guest::ref<uint32_t>(kCurrentNodeVa);
  if (current != 0) {
    const uint32_t node_id = guest::ref<uint32_t>(current + kCurrentNodeId);
    if (!g_last_node_known) {
      g_last_node = node_id;
      g_last_node_known = true;
      rt::log_line("[ui] current node %s id=%08X manager=%08X", node_label(node_id), node_id,
                   manager);
    } else if (node_id != g_last_node) {
      g_last_node = node_id;
      ++g_stats.node_changes;
      rt::log_line("[ui] node -> %s id=%08X (manager=%08X)", node_label(node_id), node_id,
                   manager);
      if (g_dialog_pending && g_dialog_due_ms == 0) {
        // The popup scene and its script VM only exist once a screen runs.
        g_dialog_due_ms = GetTickCount64() + 800;
      }
      if (g_dump_node != 0 && node_id == g_dump_node) {
        const uint64_t now = GetTickCount64();
        // A retrying screen re-enters the node every few ms; keep the schedule
        // of the already-open window instead of pushing it forward each time.
        if (g_dump_until_ms == 0) {
          g_dump_next_ms = now + 100;
        }
        g_dump_until_ms = now + 1600;
        rt::log_line("[ui] dumping frames for %s", node_label(node_id));
      }
    }
  }
  if (g_dialog_pending && g_dialog_due_ms != 0 && GetTickCount64() >= g_dialog_due_ms &&
      RaiseDialog()) {
    g_dialog_pending = false;
    const uint64_t now = GetTickCount64();
    g_dump_until_ms = now + 1600;
    g_dump_next_ms = now + 100;
  }
  if (g_dump_until_ms != 0) {
    const uint64_t now = GetTickCount64();
    if (now < g_dump_until_ms) {
      if (now >= g_dump_next_ms) {
        g_dump_next_ms = now + 200;
        gfxbe::request_dump();
      }
    } else {
      g_dump_until_ms = 0;
    }
  }
  if (g_consumed == g_queued) {
    return;
  }
  if (manager == 0 || current == 0 || guest::ref<uint32_t>(kNodeRegistryVa + 4u) == 0) {
    return;  // front-end not up yet; retry on the next poll
  }
  Request& r = g_requests[g_consumed % 8u];
  // Both calls below re-enter guest code, which expects the guest view of fs:.
  teb::GuestScope guest_scope;
  // The engine's goto starts with this same registry lookup and dereferences the result
  // unconditionally, so an unregistered id must not reach it. The screenManager's
  // 0x42-slot array at +0x1c is a different table: it only lists nodes instantiated so far.
  const uint32_t node = reinterpret_cast<FindNode>(static_cast<uintptr_t>(kFindNodeFn))(
      reinterpret_cast<void*>(static_cast<uintptr_t>(kNodeRegistryVa)), r.node_id);
  if (node == 0) {
    if (g_stats.held == 0) {
      rt::log_line("[ui] goto %s id=%08X is not in the node registry yet", r.name, r.node_id);
    }
    ++g_stats.held;
    return;  // stay queued: the front-end registers more nodes as it advances
  }
  rt::log_line("[ui] goto %s id=%08X node=%08X from %s via %08X", r.name, r.node_id, node,
               node_label(g_last_node), kGotoNodeFn);
  if (g_force_autosave && std::strcmp(r.name, "CampaignScreenNode") == 0) {
    // EV-0135: 0x001C14A0 reads profile+0x35 and DAT_0042F890; both must be
    // non-zero for the "Trying to Autosave..." prompt.
    const uint32_t profile = guest::ref<uint32_t>(0x00438A88u);
    if (profile != 0) {
      guest::ref<uint8_t>(profile + 0x35) = 1;
    }
    guest::ref<uint32_t>(0x0042F890u) = 1;
    rt::log_line("[ui] force autosave: profile=%08X +0x35=1 DAT_0042F890=1", profile);
  }
  reinterpret_cast<GotoNode>(static_cast<uintptr_t>(kGotoNodeFn))(
      reinterpret_cast<void*>(static_cast<uintptr_t>(manager)), r.node_id);
  ++g_stats.applied;
  ++g_consumed;
}

Stats& stats() {
  return g_stats;
}

}  // namespace ui
