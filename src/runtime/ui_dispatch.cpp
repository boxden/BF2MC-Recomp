#include "runtime/ui_dispatch.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace ui {
namespace {

constexpr uint32_t kScreenManagerVa = 0x00444718u;
constexpr uint32_t kCurrentNodeVa = 0x0042FA20u;
constexpr uint32_t kNodeRegistryVa = 0x0042FA18u;
constexpr uint32_t kFindNodeFn = 0x001DF5C0u;
constexpr uint32_t kGotoNodeFn = 0x001C8C80u;
constexpr uint32_t kCurrentNodeId = 8u;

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

constexpr const char* kNodeNames[] = {
	"AutosaveDisabledYesNoScreenNode",
	"BlankScreenNode",
	"CampaignScreenNode",
	"ChallengeStatsScreenNode",
	"CreateProfileScreenNode",
	"CreditsScreenNode",
	"EquipmentScreenNode",
	"MainMenuScreenNode",
	"MedalsScreenNode",
	"MemoryCardCheckingNode",
	"MissionResults1ScreenNode",
	"MissionStatsScreenNode",
	"NoControllerScreenNode",
	"PauseMenuDMScreenNode",
	"PauseMenuLWScreenNode",
	"PlayChallengeScreenNode",
	"ProfileSelectScreenNode",
	"QuitCampaignScreenNode",
	"RankAndStarsScreenNode",
	"ReplayMissionScreenNode",
	"ScreenAdjustScreenNode",
	"SelectActScreenNode",
	"SelectProfileScreenNode",
	"SettingSaveYesNoScreenNode",
	"SettingSaveYesNoXBoxScreenNode",
	"SettingsScreenNode",
	"SoundSettingsScreenNode",
	"StatusMenuScreenNode",
	"TitleScreenNode",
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

}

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
			rt::log_line("[ui] current node %s id=%08X manager=%08X", node_label(node_id), node_id, manager);
		} else if (node_id != g_last_node) {
			g_last_node = node_id;
			++g_stats.node_changes;
			rt::log_line("[ui] node -> %s id=%08X (manager=%08X)", node_label(node_id), node_id, manager);
		}
	}
	if (g_consumed == g_queued) {
		return;
	}
	if (manager == 0 || current == 0 || guest::ref<uint32_t>(kNodeRegistryVa + 4u) == 0) {
		return;
	}
	Request& r = g_requests[g_consumed % 8u];
	teb::GuestScope guest_scope;
	const uint32_t node = reinterpret_cast<FindNode>(static_cast<uintptr_t>(kFindNodeFn))(
		reinterpret_cast<void*>(static_cast<uintptr_t>(kNodeRegistryVa)), r.node_id);
	if (node == 0) {
		if (g_stats.held == 0) {
			rt::log_line("[ui] goto %s id=%08X is not in the node registry yet", r.name, r.node_id);
		}
		++g_stats.held;
		return;
	}
	rt::log_line("[ui] goto %s id=%08X node=%08X from %s via %08X", r.name, r.node_id, node,
				 node_label(g_last_node), kGotoNodeFn);
	reinterpret_cast<GotoNode>(static_cast<uintptr_t>(kGotoNodeFn))(
		reinterpret_cast<void*>(static_cast<uintptr_t>(manager)), r.node_id);
	++g_stats.applied;
	++g_consumed;
}

Stats& stats() {
	return g_stats;
}

}
