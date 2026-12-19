#include "runtime/mission.h"

#include <windows.h>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "runtime/guest_memory.h"
#include "runtime/hle_patch_manifest.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace mission {
namespace {

// EV (mission_entry_analysis.md / deploy_candidates_sp.c): campaign mission
// manager and the authentic mission-switch entry.
constexpr uint32_t kMissionMgrVa = 0x00438AACu;  // DAT_00438aac
constexpr uint32_t kDeployFn = 0x00020EC0u;       // FUN_00020ec0 __thiscall(mgr, rec)
constexpr uint32_t kRecordSize = 400;
constexpr uint32_t kNameAOff = 0x08;  // game-string field A
constexpr uint32_t kNameBOff = 0x24;  // game-string field B
constexpr uint32_t kArrBegin = 0x04;
constexpr uint32_t kArrEnd = 0x08;
constexpr uint32_t kCurrent = 0x10;

// Record/manager fields copied by the data block of FUN_00020EC0
// (0x0020F2A..0x0020FBE, disasm of game/Default.xbe): record type at +0xFC,
// three float wave/spawn parameters at +0x17C, and a u16 mission id at +0x188.
constexpr uint32_t kRecordTypeOff = 0xFC;
constexpr uint32_t kRecordParam0Off = 0x17C;
constexpr uint32_t kRecordMissionIdOff = 0x188;
constexpr uint32_t kGlobalMissionIdVa = 0x00434D48u;  // DAT_00434d48
constexpr uint32_t kGlobalMissionParamVa = 0x00426CB0u;  // DAT_00426cb0..cb8

// Load-screen object owned by the game-state object (state+0x5C). The plugin
// singleton DAT_00484574 is non-null only while that screen is alive.
constexpr uint32_t kLoadScreenOff = 0x5C;
constexpr uint32_t kLoadScreenPluginVa = 0x00484574u;  // DAT_00484574


// MSVC std::string (0x1C): +0x00 alloc, +0x04 _Bx (inline buf when
// _Myres<0x10 else char*), +0x14 _Mysize, +0x18 _Myres.
std::string ReadGameString(uint32_t s_va) {
  std::string out;
  if (s_va == 0 || s_va < guest::kImageBase) {
    return out;
  }
  uint32_t len = 0;
  uint32_t cap = 0;
  uint32_t data = 0;
  __try {
    len = guest::ref<uint32_t>(s_va + 0x14);
    cap = guest::ref<uint32_t>(s_va + 0x18);
    data = (cap < 0x10) ? (s_va + 0x04) : guest::ref<uint32_t>(s_va + 0x04);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return out;
  }
  if (len == 0 || len > 200 || data == 0) {
    return out;
  }
  char buf[201] = {};
  const size_t want = len < 200 ? len : 200;
  __try {
    std::memcpy(buf, guest::ptr<char>(data), want);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return out;
  }
  buf[want] = '\0';
  out.assign(buf, strnlen(buf, want));
  return out;
}

bool ContainsCI(const std::string& hay, const char* needle) {
  if (needle == nullptr || *needle == '\0') {
    return false;
  }
  const size_t nl = std::strlen(needle);
  if (hay.size() < nl) {
    return false;
  }
  for (size_t i = 0; i + nl <= hay.size(); ++i) {
    size_t j = 0;
    for (; j < nl; ++j) {
      if (std::tolower(static_cast<unsigned char>(hay[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        break;
      }
    }
    if (j == nl) {
      return true;
    }
  }
  return false;
}

char g_name[64] = {};
bool g_pending = false;
bool g_done = false;
bool g_launch_armed = false;
bool g_direct = false;
bool g_preseeded = false;
int g_attempts = 0;

// Game-state object: FUN_0001a660 ctor stores `this` in DAT_00438a74
// (startup_callees_sp.c); the FSM state lives at obj+0x7c (FUN_0001bf10
// setter, levelload_sp.c). Reading it tells us whether deploy reached Ingame.
constexpr uint32_t kGameObjPtrVa = 0x00438A74u;  // DAT_00438a74
constexpr uint32_t kStateOff = 0x7c;

const char* StateName(uint32_t s) {
  switch (s) {
    case 1: return "Frontend";
    case 2: return "Prep";
    case 3: return "Ingame";
    case 4: return "PrepFrames";
    case 5: return "LoadLevel";
    case 6: return "Cleanup";
    case 7: return "LoadMission";
    case 8: return "Commit";
    case 10: return "UnloadMission";
    case 0xb: return "UnloadLevel";
    case 0xc: return "Deploy";
    case 0x12: return "LoadMissionPrep";
    case 0x13: return "FadeIn";
    case 0x14: return "FadeOut";
    case 0x17: return "FrontendLoad";
    default: return "?";
  }
}

uint32_t g_last_state = 0xFFFFFFFFu;
uint64_t g_last_state_ms = 0;
uint32_t g_last_pause = 0;
void ProbeState() {
  uint32_t obj = 0;
  uint32_t s = 0;
  uint32_t pause = 0;
  uint32_t queue = 0;
  __try {
    obj = guest::ref<uint32_t>(kGameObjPtrVa);
    if (obj != 0) {
      s = guest::ref<uint32_t>(obj + kStateOff);
      pause = guest::ref<uint8_t>(obj + 0x78);
      queue = guest::ref<uint32_t>(obj + 0x8c);
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (obj != 0 && pause != g_last_pause) {
    g_last_pause = pause;
    rt::log_line("[mission] pause -> %u state=%u obj=%08X", pause, s, obj);
  }
  if (s != g_last_state) {
    const uint64_t now = GetTickCount64();
    const unsigned long long held = g_last_state_ms != 0 ? now - g_last_state_ms : 0;
    g_last_state = s;
    g_last_state_ms = now;
    const std::string lvl = obj != 0 ? ReadGameString(obj + 0xEC) : std::string();
    const std::string mis = obj != 0 ? ReadGameString(obj + 0x108) : std::string();
    rt::log_line("[mission] gamestate -> %u (%s) obj=%08X held=%llums pause=%u q=%u lvl=\"%s\" "
                 "mis=\"%s\"",
                 s, StateName(s), obj, held, pause, queue, lvl.c_str(), mis.c_str());
  }
}

// Deferred-command queue pumped by FUN_001A71F0 on the main thread:
//   [0x46211C]=count, [0x462120]=index, [0x462124]=record array (stride 0x110).
//   record+0x00 = command object, +0x08 = string, +0x108/+0x10C = args; the
//   object's vtable+0x18 is the per-tick process method.
constexpr uint32_t kQueueCountVa = 0x0046211Cu;
constexpr uint32_t kQueueIndexVa = 0x00462120u;
constexpr uint32_t kQueueBaseVa = 0x00462124u;
constexpr uint32_t kQueueStride = 0x110;

// Async-IO scheduler globals (FUN_001B17D8/FUN_001B1683/FUN_001B0FFA):
//   [0x42F1D4]=scheduler object, [0x42F1D8]=io context, [0x42F1DC]=status.
constexpr uint32_t kSchedObjVa = 0x0042F1D4u;
constexpr uint32_t kSchedCtxVa = 0x0042F1D8u;
constexpr uint32_t kSchedStatVa = 0x0042F1DCu;

uint32_t g_last_ssig = 0xFFFFFFFFu;
void ProbeScheduler() {
  uint32_t obj = 0;
  uint32_t st = 0;
  uint32_t f1 = 0;
  uint32_t f2 = 0;
  uint32_t ring = 0;
  uint32_t slots = 0;
  uint32_t rem = 0;
  uint32_t idx34 = 0;
  uint32_t idx36 = 0;
  uint32_t wait_h = 0;
  uint32_t pump = 0;
  __try {
    obj = guest::ref<uint32_t>(kSchedObjVa);
    st = guest::ref<uint32_t>(kSchedStatVa);
    pump = guest::ref<uint32_t>(0x00451DC8);
    if (obj != 0) {
      f1 = guest::ref<uint8_t>(obj + 1);
      f2 = guest::ref<uint8_t>(obj + 2);
      ring = guest::ref<uint32_t>(obj + 0xC);
      slots = guest::ref<uint32_t>(obj + 0x30) | (guest::ref<uint32_t>(obj + 0x32) << 16);
      rem = guest::ref<uint32_t>(obj + 0x24);
      idx34 = guest::ref<uint16_t>(obj + 0x34);
      idx36 = guest::ref<uint16_t>(obj + 0x36);
      wait_h = guest::ref<uint32_t>(obj + 8);
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  // Callback pump gate: FUN_0015C71F runs table 0x451DE4 only when byte
  // 0x451DC0 != 0; count byte at 0x451DC3 (EV: cbpump.txt).
  uint32_t cb_gate = 0, cb_count = 0, cb0 = 0, cb1 = 0;
  __try {
    cb_gate = guest::ref<uint8_t>(0x00451DC0);
    cb_count = guest::ref<uint8_t>(0x00451DC3);
    cb0 = cb_count > 0 ? guest::ref<uint32_t>(0x00451DE4) : 0;
    cb1 = cb_count > 1 ? guest::ref<uint32_t>(0x00451DE8) : 0;
    // Deferred table (FUN_001AF711 writes, FUN_00159DBA pumps): the scheduler
    // tick rearms itself here as 0x1B1541 each frame.
    const uint32_t dcount = guest::ref<uint8_t>(0x00451DC2);
    uint32_t d0 = 0, d1 = 0, d2 = 0;
    if (dcount > 0) d0 = guest::ref<uint32_t>(0x00451DCC);
    if (dcount > 1) d1 = guest::ref<uint32_t>(0x00451DD0);
    if (dcount > 2) d2 = guest::ref<uint32_t>(0x00451DD4);
    static uint32_t last_dsig = 0xFFFFFFFFu;
    const uint32_t dsig = dcount ^ (d0 << 3) ^ (d1 << 7) ^ (d2 << 11);
    if (dsig != last_dsig) {
      last_dsig = dsig;
      rt::log_line("[mission] deferred table n=%u d0=%08X d1=%08X d2=%08X",
                   dcount & 0xFF, d0, d1, d2);
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {}
  const uint32_t sig = obj ^ (st << 1) ^ (f1 << 20) ^ (f2 << 21) ^ (ring << 3) ^ slots ^
                       (cb_gate << 24) ^ (cb_count << 25) ^ (cb0 << 5) ^ (cb1 << 9) ^
                       (rem << 13) ^ (idx34 << 17) ^ (idx36 << 19) ^ (wait_h << 23);
  // Also fold the four 16-byte slot records (+0x38): {handle,+8 buf,state@+0xC}.
  uint32_t slot_sig = 0;
  if (obj != 0) {
    for (int i = 0; i < 4; ++i) {
      const uint32_t s = obj + 0x38 + i * 16;
      slot_sig ^= guest::ref<uint32_t>(s) ^ (guest::ref<uint8_t>(s + 0xC) << (i * 8)) ^
                  (guest::ref<uint32_t>(s + 8) << (i * 2 + 4));
    }
  }
  const uint32_t full = sig ^ (slot_sig * 0x9E3779B1u);
  if (full != g_last_ssig) {
    g_last_ssig = full;
    rt::log_line("[mission] sched obj=%08X st=%08X f1=%u f2=%u ring=%08X slots30/32=%08X "
                 "cb gate=%u n=%u cb0=%08X cb1=%08X "
                 "s0=%08X/%u s1=%08X/%u s2=%08X/%u s3=%08X/%u",
                 obj, st, f1 & 0xFF, f2 & 0xFF, ring, slots,
                 cb_gate & 0xFF, cb_count & 0xFF, cb0, cb1,
                 obj != 0 ? guest::ref<uint32_t>(obj + 0x38) : 0,
                 obj != 0 ? guest::ref<uint8_t>(obj + 0x44) : 0,
                 obj != 0 ? guest::ref<uint32_t>(obj + 0x48) : 0,
                 obj != 0 ? guest::ref<uint8_t>(obj + 0x54) : 0,
                 obj != 0 ? guest::ref<uint32_t>(obj + 0x58) : 0,
                 obj != 0 ? guest::ref<uint8_t>(obj + 0x64) : 0,
                 obj != 0 ? guest::ref<uint32_t>(obj + 0x68) : 0,
                 obj != 0 ? guest::ref<uint8_t>(obj + 0x74) : 0);
  }
  // Throttled liveness line: the deferred pump counter (DAT_00451DC8) proves
  // the audio-driven FUN_00159dba is still running; rem/idx/wait_h show which
  // FUN_001b1541 teardown condition is stuck.
  static uint32_t last_pump = 0;
  static uint64_t last_pump_ms = 0;
  const uint64_t now = GetTickCount64();
  if (pump != last_pump || now - last_pump_ms > 2000) {
    last_pump = pump;
    last_pump_ms = now;
    rt::log_line("[mission] sched live pump=%u obj=%08X rem24=%u i34=%u i36=%u "
                 "wait8=%08X st=%08X",
                 pump, obj, rem, idx34, idx36, wait_h, st);
  }
}

// IO worker contexts (FUN_00155EA0 loop): queue list at +0x10 {head,+4,count
// @+8}, priority limit +0x84, wake event +0x48, exit flag +0x8.
constexpr uint32_t kWorkerCtxs[] = {0x200126F0u, 0x20012660u};

// Request pool [0x4518A4]: +0xA4 = queue-slot array (stride 0x90, indexed by
// handle&0xFF). Slot layout mirrors worker ctx: queue +0x10, event +0x48,
// prio limit +0x84, active flag +0x88.
constexpr uint32_t kPoolVa = 0x004518A4u;

uint32_t g_last_psig = 0xFFFFFFFFu;
uint32_t g_pool_seen = 0;
void ProbePool() {
  uint32_t sig = 0;
  uint32_t s1[10] = {};
  uint32_t s2[10] = {};
  uint32_t pool = 0, arr = 0;
  __try {
    pool = guest::ref<uint32_t>(kPoolVa);
    arr = pool != 0 ? guest::ref<uint32_t>(pool + 0xA4) : 0;
    if (pool == 0 || arr == 0 || arr < 0x10000 || arr >= 0x80000000) {
      return;
    }
    if (g_pool_seen != pool) {
      g_pool_seen = pool;
      rt::log_line("[mission] pool=%08X arr=%08X poolA0=%08X poolA8=%08X poolB0=%08X",
                   pool, arr, guest::ref<uint32_t>(pool + 0xA0),
                   guest::ref<uint32_t>(pool + 0xA8), guest::ref<uint32_t>(pool + 0xB0));
    }
    for (int i = 0; i < 2; ++i) {
      const uint32_t slot = arr + i * 0x90;
      uint32_t* d = i == 0 ? s1 : s2;
      d[0] = guest::ref<uint32_t>(slot + 0x10);  // pending head
      d[1] = guest::ref<uint32_t>(slot + 0x18);  // pending count?
      d[2] = guest::ref<uint8_t>(slot + 0x84);   // prio limit
      d[3] = guest::ref<uint32_t>(slot + 0x88);  // active flag
      d[4] = guest::ref<uint32_t>(slot + 0x4C);  // wake event handle
      d[5] = guest::ref<uint32_t>(slot + 0x1C);  // done head
      d[6] = guest::ref<uint32_t>(slot + 0x24);  // done count?
      d[7] = guest::ref<uint32_t>(slot + 0x80);  // done-signal event
      d[8] = guest::ref<uint32_t>(slot + 0xC);   // current req
      sig ^= d[0] ^ (d[1] << 5) ^ (d[2] << 18) ^ (d[3] << 28) ^ (d[4] * 0x45D9F3B) ^
             (d[5] << 7) ^ (d[6] << 11) ^ (d[7] * 0x9E37) ^ (d[8] << 13);
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (sig != g_last_psig) {
    g_last_psig = sig;
    rt::log_line("[mission] pool s0 pend=%08X/%u done=%08X/%u prio=%u act=%u ev=%08X cur=%08X | "
                 "s1 pend=%08X/%u done=%08X/%u prio=%u act=%u ev=%08X cur=%08X",
                 s1[0], s1[1], s1[5], s1[6], s1[2] & 0xFF, s1[3] & 0xFF, s1[4], s1[8],
                 s2[0], s2[1], s2[5], s2[6], s2[2] & 0xFF, s2[3] & 0xFF, s2[4], s2[8]);
    // Walk slot1's pending(+0x10) and done(+0x1C) lists; dump each node's
    // handle/status so a stuck scheduler request can be identified.
    for (int lst = 0; lst < 2; ++lst) {
      const uint32_t head = lst == 0 ? s2[0] : s2[5];
      uint32_t cur = head;
      for (int n = 0; n < 8 && cur != 0; ++n) {
        __try {
          rt::log_line("[mission]   s1 %s n%u obj=%08X h=%08X f10=%u st=%u prio=%u "
                       "cb=%08X sz=%08X%08X",
                       lst == 0 ? "pend" : "done", n, cur,
                       guest::ref<uint32_t>(cur + 0xC),
                       guest::ref<uint8_t>(cur + 0x10),
                       guest::ref<uint8_t>(cur + 0x11),
                       guest::ref<uint8_t>(cur + 0x12),
                       guest::ref<uint32_t>(cur + 0x1C),
                       guest::ref<uint32_t>(cur + 0x24),
                       guest::ref<uint32_t>(cur + 0x20));
          const uint32_t nxt = guest::ref<uint32_t>(cur + 8);
          cur = nxt != 0 ? nxt - 8 : 0;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
          break;
        }
      }
    }
    // Dump the first done request on each slot: obj = link-8 per list layout.
    for (int i = 0; i < 2; ++i) {
      const uint32_t head = i == 0 ? s1[5] : s2[5];
      if (head == 0) continue;
      __try {
        const uint32_t obj = head;
        const uint32_t vt = guest::ref<uint32_t>(obj);
        rt::log_line("[mission]   s%u done0 obj=%08X vt=%08X exec=%08X vt8=%08X vtC=%08X "
                     "h=%08X f10=%u st=%u prio=%u cb=%08X a14=%08X a18=%08X "
                     "off=%08X%08X sz=%08X%08X",
                     i, obj, vt, guest::ref<uint32_t>(vt + 4),
                     guest::ref<uint32_t>(vt + 8), guest::ref<uint32_t>(vt + 0xC),
                     guest::ref<uint32_t>(obj + 0xC),
                     guest::ref<uint8_t>(obj + 0x10), guest::ref<uint8_t>(obj + 0x11),
                     guest::ref<uint8_t>(obj + 0x12), guest::ref<uint32_t>(obj + 0x1C),
                     guest::ref<uint32_t>(obj + 0x14), guest::ref<uint32_t>(obj + 0x18),
                     guest::ref<uint32_t>(obj + 0x2C), guest::ref<uint32_t>(obj + 0x28),
                     guest::ref<uint32_t>(obj + 0x24), guest::ref<uint32_t>(obj + 0x20));
      } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
  }
}

uint32_t g_last_wsig = 0xFFFFFFFFu;
void ProbeWorkers() {
  uint32_t sig = 0;
  uint32_t w0[8] = {};
  uint32_t w1[8] = {};
  __try {
    for (int w = 0; w < 2; ++w) {
      const uint32_t c = kWorkerCtxs[w];
      uint32_t* d = w == 0 ? w0 : w1;
      d[0] = guest::ref<uint32_t>(c + 0x10);   // queue head
      d[1] = guest::ref<uint32_t>(c + 0x18);   // queue count
      d[2] = guest::ref<uint8_t>(c + 0x84);    // priority limit
      d[3] = guest::ref<uint32_t>(c + 0x8);    // exit flag
      d[4] = guest::ref<uint32_t>(c + 0x48 + 4);  // wake event handle
      d[5] = guest::ref<uint32_t>(c + 0x4);    // state
      sig ^= d[0] ^ (d[1] << 3) ^ (d[2] << 20) ^ (d[3] << 24) ^ (d[4] * 0x45D9F3B);
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (sig != g_last_wsig) {
    g_last_wsig = sig;
    rt::log_line("[mission] ioworker0 qh=%08X qc=%u prio=%u exit=%u ev=%08X st=%u | "
                 "w1 qh=%08X qc=%u prio=%u exit=%u ev=%08X st=%u",
                 w0[0], w0[1], w0[2] & 0xFF, w0[3] & 0xFF, w0[4], w0[5],
                 w1[0], w1[1], w1[2] & 0xFF, w1[3] & 0xFF, w1[4], w1[5]);
  }
}

uint32_t g_last_qsig = 0xFFFFFFFFu;
void ProbeQueue() {
  uint32_t sig = 0;
  uint32_t obj = 0;
  uint32_t vt = 0;
  uint32_t flag18 = 0;
  __try {
    const uint32_t count = guest::ref<uint32_t>(kQueueCountVa);
    const uint32_t idx = guest::ref<uint32_t>(kQueueIndexVa);
    const uint32_t base = guest::ref<uint32_t>(kQueueBaseVa);
    sig = (count << 16) | (idx & 0xFFFF);
    if (count != 0 && base != 0 && idx < count) {
      const uint32_t rec = base + idx * kQueueStride;
      obj = guest::ref<uint32_t>(rec);
      if (obj != 0) {
        vt = guest::ref<uint32_t>(obj);
        flag18 = guest::ref<uint8_t>(obj + 0x18);
      }
    }
    sig ^= vt ^ (flag18 << 8) ^ (obj << 3);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (sig != g_last_qsig) {
    g_last_qsig = sig;
    rt::log_line("[mission] queue count/idx changed sig=%08X obj=%08X vt=%08X f18=%u",
                 sig, obj, vt, flag18 & 0xFF);
    if (vt != 0) {
      __try {
        rt::log_line("[mission]   cmd vt: %08X %08X %08X %08X %08X %08X %08X %08X",
                     guest::ref<uint32_t>(vt), guest::ref<uint32_t>(vt + 4),
                     guest::ref<uint32_t>(vt + 8), guest::ref<uint32_t>(vt + 0xC),
                     guest::ref<uint32_t>(vt + 0x10), guest::ref<uint32_t>(vt + 0x14),
                     guest::ref<uint32_t>(vt + 0x18), guest::ref<uint32_t>(vt + 0x1C));
      } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
  }
}

using DeployFn = char(__thiscall*)(void* mgr, uint32_t record);

}  // namespace

void request(const char* name) {
  if (name == nullptr || *name == '\0') {
    return;
  }
  std::strncpy(g_name, name, sizeof(g_name) - 1);
  g_name[sizeof(g_name) - 1] = '\0';
  g_pending = true;
  g_done = false;
  g_attempts = 0;
  rt::log_line("[mission] deploy requested: \"%s\"", g_name);
}

bool pending() {
  return g_pending && !g_done;
}

void PatchBriefingCalls() {
  // State 7 (levelload_sp.c case 7) loads LoadScreen\briefing%d.sux and its
  // screen setup before the essential mission-load vtable call:
  //   0x001DC74 call 0x19800   (briefing image)
  //   0x001DC7B call 0x19410   (screen setup)
  // Only these two visual calls are skipped; the mission load at
  // 0x001DC93 (vtable+0x14) is untouched. Expected bytes are checked first.
  struct CallSite {
    uint32_t va;
    uint32_t target;
  };
  static const CallSite kSites[] = {{hle::kHlePatchBriefingCall1Va, 0x00019800u},
                                    {hle::kHlePatchBriefingCall2Va, 0x00019410u}};
  for (const CallSite& site : kSites) {
    uint8_t* code = guest::ptr<uint8_t>(site.va);
    if (code[0] != 0xE8u) {
      rt::log_line("[mission] briefing: %08X is not a rel32 call; left as is", site.va);
      continue;
    }
    int32_t rel = 0;
    std::memcpy(&rel, code + 1, sizeof(rel));
    const uint32_t target = site.va + 5 + static_cast<uint32_t>(rel);
    if (target != site.target) {
      rt::log_line("[mission] briefing: %08X calls %08X (want %08X); left as is", site.va,
                   target, site.target);
      continue;
    }
    DWORD old = 0;
    if (!VirtualProtect(code, 5, PAGE_EXECUTE_READWRITE, &old)) {
      rt::log_line("[mission] briefing: VirtualProtect(%08X) failed err=%lu", site.va,
                   GetLastError());
      continue;
    }
    std::memset(code, 0x90, 5);
    DWORD ignored = 0;
    VirtualProtect(code, 5, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), code, 5);
    rt::log_line("[mission] briefing call at %08X skipped", site.va);
  }
}

void enable_direct(bool on) {
  g_direct = on;
  if (on) {
    PatchBriefingCalls();
  }
}

void skip_briefing() {
  PatchBriefingCalls();
}

// EV: launch-arg parser FUN_0001CC50 (Ghidra disasm argparse.txt):
//   "-skipTo" stores the next token into settings+0xEC and sets flag +0xAE;
//   "-mission" builds "<skipTo>/<arg>" into settings+0x108 (FUN_0001B2A0
//   concatenates this+0xEC + "/" + arg). Both together make the title skip
//   the frontend and load the level/mission directly.
const char* launch_args() {
  if (!g_pending) {
    return nullptr;
  }
  // Deploy-only is the DEFAULT: the -skipTo/-mission args reach Ingame but
  // the mission never starts (~0 draws after state 3 — the frontend's
  // "confirm mission" step is skipped), and FUN_00020EC0 fired during the
  // arg-driven transition or at Ingame crashes. The deploy path drives the
  // whole authentic UnloadLevel->LoadLevel->LoadMission->Ingame sequence and
  // renders the real world. --direct-level arms the
  // arg path together with the manager preseed; see PreseedFromManager().
  if (!g_direct) {
    rt::log_line("[mission] deploy-only mode: no launch args");
    return nullptr;
  }
  // NB: "-nohelp" is NOT passed: its handler (0x1CD7B-0x1CD88) dereferences the
  // settings object at [0x438A88], which is still NULL when args parse -> AV.
  // Help is already suppressed by the code patch in kernel_hle.cpp.
  static char buf[160];
  const char* slash = std::strchr(g_name, '/');
  if (slash != nullptr && slash != g_name && slash[1] != '\0') {
    const size_t level_len = static_cast<size_t>(slash - g_name);
    std::snprintf(buf, sizeof(buf), "-skipTo %.*s -mission %s", static_cast<int>(level_len),
                  g_name, slash + 1);
  } else {
    std::snprintf(buf, sizeof(buf), "-skipTo %s", g_name);
  }
  g_launch_armed = true;
  rt::log_line("[mission] launch args: \"%s\"", buf);
  return buf;
}

bool launch_armed() {
  return g_launch_armed;
}

// Locates the MissionFlow record for g_name. Returns 0 when the manager or the
// record vector is not ready yet. Matching rules match the deploy path below:
// "level/mission" requires both fields, a bare name may hit either field.
uint32_t FindMissionRecord(uint32_t mgr) {
  uint32_t begin = 0;
  uint32_t end = 0;
  __try {
    begin = guest::ref<uint32_t>(mgr + kArrBegin);
    end = guest::ref<uint32_t>(mgr + kArrEnd);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return 0;
  }
  if (begin == 0 || end <= begin) {
    return 0;
  }
  const uint32_t count = (end - begin) / kRecordSize;
  if (count == 0 || count > 512) {
    return 0;
  }

  char level_part[64];
  char mission_part[64];
  level_part[0] = '\0';
  mission_part[0] = '\0';
  const char* slash = std::strchr(g_name, '/');
  if (slash != nullptr) {
    const size_t ll = static_cast<size_t>(slash - g_name);
    std::snprintf(level_part, sizeof(level_part), "%.*s", static_cast<int>(ll), g_name);
    std::snprintf(mission_part, sizeof(mission_part), "%s", slash + 1);
  } else {
    std::snprintf(level_part, sizeof(level_part), "%s", g_name);
  }

  for (uint32_t i = 0; i < count; ++i) {
    const uint32_t rec = begin + i * kRecordSize;
    const std::string a = ReadGameString(rec + kNameAOff);
    const std::string b = ReadGameString(rec + kNameBOff);
    bool match;
    if (mission_part[0] != '\0') {
      match = ContainsCI(a, level_part) && ContainsCI(b, mission_part);
    } else {
      match = ContainsCI(a, level_part) || ContainsCI(b, level_part);
    }
    if (match) {
      return rec;
    }
  }
  return 0;
}

void ClearStaleLoadScreen(uint32_t obj);

// Experimental --direct-level support. The -skipTo/-mission parser
// (FUN_0001CC50) fills the FSM descriptors and jumps into the load flow without
// the frontend, but it never sets the mission manager's current record. State 5
// (LoadLevel) then dereferences manager+0x10 as the record and stalls before the
// level object load. FUN_00020EC0 sets that record and the mission globals in
// its non-queueing data block (0x0020F2A..0x0020FBE in Default.xbe); this
// reproduces exactly that block, without its UnloadLevel/LoadMission queue
// commands, because the args path already drives those transitions.
void PreseedFromManager() {
  if (!g_launch_armed || g_preseeded || !g_pending || g_name[0] == '\0') {
    return;
  }
  // FUN_00020EC0 only writes the block when the game-state object exists.
  const uint32_t obj = guest::ref<uint32_t>(kGameObjPtrVa);
  if (obj == 0) {
    return;
  }
  // +0xAE is set by the -skipTo handler in FUN_0001CC50 (0x001CCFA); require
  // it so the preseed only happens when the guest actually parsed the args.
  uint8_t args_mode = 0;
  __try {
    args_mode = guest::ref<uint8_t>(obj + 0xAE);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (args_mode == 0) {
    return;
  }
  const uint32_t mgr = guest::ref<uint32_t>(kMissionMgrVa);
  if (mgr == 0) {
    return;
  }
  const uint32_t rec = FindMissionRecord(mgr);
  if (rec == 0) {
    return;
  }
  int type = 0;
  uint32_t mission_id = 0;
  __try {
    mission_id = guest::ref<uint16_t>(rec + kRecordMissionIdOff);
    guest::ref<uint32_t>(mgr + kCurrent) = rec;
    guest::ref<uint8_t>(mgr + 0x28) = 0;
    guest::ref<uint32_t>(kGlobalMissionIdVa) = mission_id;
    guest::ref<float>(kGlobalMissionParamVa + 0x0) = guest::ref<float>(rec + kRecordParam0Off);
    guest::ref<float>(kGlobalMissionParamVa + 0x4) = guest::ref<float>(rec + kRecordParam0Off + 4);
    guest::ref<float>(kGlobalMissionParamVa + 0x8) = guest::ref<float>(rec + kRecordParam0Off + 8);
    type = static_cast<int>(guest::ref<uint32_t>(rec + kRecordTypeOff));
    guest::ref<uint8_t>(mgr + 0x24) = (type == 1 || type == 2) ? 1 : 0;
    guest::ref<uint8_t>(mgr + 0x25) = (type == 3) ? 1 : 0;
    guest::ref<uint32_t>(mgr + 0x18) = 0;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  g_preseeded = true;
  ClearStaleLoadScreen(obj);
  rt::log_line("[mission] direct preseed mgr=%08X rec=%08X type=%d id=%04X", mgr, rec, type,
               mission_id);
}

// FUN_0001D600 case 1 calls FUN_000192C0, whose tail clears state+0x5C after
// releasing the startup screen. The direct path skips state 1, leaving the
// already-freed startup pointer in place, and FUN_000192F0's guard
// (`if (state+0x5C == 0)`) then refuses to create the LoadLevel screen.
// The startup plugin is already gone (FUN_001FBF70 sets DAT_00484574 = 0), so
// only that tail is replicated; the freed object must not be destroyed twice.
void ClearStaleLoadScreen(uint32_t obj) {
  uint32_t screen = 0;
  bool released = false;
  __try {
    screen = guest::ref<uint32_t>(obj + kLoadScreenOff);
    if (screen != 0 && guest::ref<uint32_t>(kLoadScreenPluginVa) == 0) {
      guest::ref<uint32_t>(obj + kLoadScreenOff) = 0;
      released = true;
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (released) {
    rt::log_line("[mission] direct: stale load screen %08X released", screen);
  }
}

void probe_frame() {
  PreseedFromManager();
  ProbeState();
  ProbeQueue();
  ProbeScheduler();
  ProbeWorkers();
  ProbePool();
}

void tick() {
  ProbeState();
  ProbeQueue();
  if (g_launch_armed) {
    // The args path drives LoadLevel itself; only the manager record/globals
    // are missing. probe_frame() usually preseed them first (it runs during
    // the level load, when XInput may not be polled).
    PreseedFromManager();
    if (g_preseeded) {
      g_done = true;
    }
    return;
  }
  if (!g_pending || g_done || g_attempts > 600) {
    if (g_attempts > 600 && !g_done) {
      rt::log_line("[mission] deploy gave up after %d ticks", g_attempts);
      g_done = true;
    }
    return;
  }
  ++g_attempts;

  const uint32_t mgr = guest::ref<uint32_t>(kMissionMgrVa);
  if (mgr == 0) {
    return;  // mission manager not created yet
  }
  uint32_t begin = 0;
  uint32_t end = 0;
  __try {
    begin = guest::ref<uint32_t>(mgr + kArrBegin);
    end = guest::ref<uint32_t>(mgr + kArrEnd);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return;
  }
  if (begin == 0 || end <= begin) {
    return;  // MissionFlow.flw not parsed yet
  }
  const uint32_t count = (end - begin) / kRecordSize;
  if (count == 0 || count > 512) {
    return;
  }

  // Log the table once so the level/mission name-field order is visible.
  static bool dumped = false;
  if (!dumped) {
    dumped = true;
    rt::log_line("[mission] mgr=%08X records=%u", mgr, count);
    const uint32_t lim = count < 40 ? count : 40;
    for (uint32_t i = 0; i < lim; ++i) {
      const uint32_t rec = begin + i * kRecordSize;
      const std::string a = ReadGameString(rec + kNameAOff);
      const std::string b = ReadGameString(rec + kNameBOff);
      rt::log_line("[mission]   [%02u] A=\"%s\" B=\"%s\"", i, a.c_str(), b.c_str());
    }
  }

  const uint32_t rec = FindMissionRecord(mgr);
  if (rec == 0) {
    return;
  }
  const std::string a = ReadGameString(rec + kNameAOff);
  const std::string b = ReadGameString(rec + kNameBOff);
  rt::log_line("[mission] match A=\"%s\" B=\"%s\" rec=%08X", a.c_str(), b.c_str(), rec);
  // FUN_00020EC0 is guest code: run it on the guest thread under a guest TEB.
  char ok = 0;
  {
    teb::GuestScope guest_scope;
    ok = reinterpret_cast<DeployFn>(static_cast<uintptr_t>(kDeployFn))(
        reinterpret_cast<void*>(static_cast<uintptr_t>(mgr)), rec);
  }
  rt::log_line("[mission] FUN_00020EC0 -> %d", static_cast<int>(ok));
  g_done = true;
}

}  // namespace mission
