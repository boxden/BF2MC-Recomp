// Shared internals for the kernel HLE modules (split from
// kernel_hle.cpp). Types, constants, inline variables, helpers and
// prototypes shared by the kernel_hle_* translation units.
#pragma once

#include "runtime/kernel_hle.h"

// Kernel thunk HLE. Ordinal map: EV-0012 (source_code/06_recomp/kernel_imports.md);
// TEB fields: EV-0018; thread creation/trampoline: EV-0018/EV-0019.
#include "runtime/kernel_hle.h"

#include <windows.h>
#include <intrin.h>

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "runtime/hle_patch_manifest.h"
#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/mission.h"
#include "runtime/teb.h"
#include "runtime/vfs.h"
#include "runtime/viv_index.h"


namespace hle {


enum class KernelKind { Function, Data };



struct KernelNameEntry {
  uint32_t ordinal;
  const char* name;
  KernelKind kind;
};

#include "runtime/kernel_names.inc"



constexpr uint32_t kStatusSuccess = 0x00000000u;

constexpr uint32_t kStatusAbandoned = 0x00000080u;

constexpr uint32_t kStatusTimeout = 0x00000102u;

constexpr uint32_t kStatusUnsuccessful = 0xC0000001u;

constexpr uint32_t kStatusInfoLengthMismatch = 0xC0000004u;

constexpr uint32_t kStatusNoMoreFiles = 0x80000006u;

constexpr uint32_t kStatusEndOfFile = 0xC0000011u;

constexpr uint32_t kStatusInvalidHandle = 0xC0000008u;

constexpr uint32_t kStatusInvalidParameter = 0xC000000Du;

constexpr uint32_t kStatusInvalidDeviceRequest = 0xC0000010u;

constexpr uint32_t kStatusAccessDenied = 0xC0000022u;

constexpr uint32_t kStatusBufferTooSmall = 0xC0000023u;

constexpr uint32_t kStatusObjectNameInvalid = 0xC0000033u;

constexpr uint32_t kStatusObjectNameNotFound = 0xC0000034u;

constexpr uint32_t kStatusObjectNameCollision = 0xC0000035u;

constexpr uint32_t kStatusObjectPathNotFound = 0xC000003Au;

constexpr uint32_t kStatusNotSupported = 0xC00000BBu;

// ---------------------------------------------------------------------------
// Fake kernel data exported through data thunks (XboxHardwareInfo, ...).
// The layout mirrors what guest code dereferences; addresses are guest VAs.
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// Fake kernel data exported through data thunks (XboxHardwareInfo, ...).
// The layout mirrors what guest code dereferences; addresses are guest VAs.
// ---------------------------------------------------------------------------

struct FakeAnsiString {
  uint16_t length;
  uint16_t maximum_length;
  uint32_t buffer;
};



struct FakeKernelData {
  uint32_t hardware_info;       // 0x000  XboxHardwareInfo (retail: 0)
  uint32_t reserved0;           // 0x004
  uint16_t krnl_version[4];     // 0x008  XboxKrnlVersion {1,0,0x1600,0}
  uint32_t ex_event_object_type;      // 0x010
  uint32_t io_file_object_type;       // 0x014
  uint32_t ps_thread_object_type;     // 0x018
  uint32_t hal_disk_cache_partitions; // 0x01C
  uint32_t idex_channel_object;       // 0x020
  uint32_t ke_tick_count;             // 0x024
  uint32_t launch_data_page;          // 0x028  variable
  FakeAnsiString xe_image_file_name;  // 0x02C  ANSI_STRING (EV-0023)
  uint8_t hd_key[16];                 // 0x034
  uint8_t signature_key[16];          // 0x044
  uint8_t alt_signature_keys[16 * 16];// 0x054
};



constexpr uint32_t kFakeDataSize = 0x200;

inline uint32_t g_fake_data_va = 0;

inline uint32_t g_image_name_string_va = 0;

inline uint32_t g_notifications_obj = 0;

inline uint32_t g_nothing_stub = 0;



// ---------------------------------------------------------------------------
// Guest handle table (events, threads, mutants, semaphores).
// ---------------------------------------------------------------------------

enum class ObjType : uint32_t {
  Event = 1,
  Thread = 2,
  Mutant = 3,
  Semaphore = 4,
  File = 5,
  Timer = 6,
  SymbolicLink = 7,
};



struct HandleEntry {
  ObjType type;
  HANDLE host;
  std::string path;       // files: host path, symlinks: target device path
  uint64_t position;      // files: current byte offset for synchronous I/O
  bool directory;         // files
  bool writable;          // files: mapping was writable
  bool delete_on_close;   // files: FileDispositionInformation
  std::vector<std::string> dir_entries;  // files: NtQueryDirectoryFile cache
  size_t dir_index;
  bool dir_scanned;
  uint16_t dir_class;
  // Window into a `.viv` archive member: `host` is the archive handle and
  // guest offsets are relative to `window_base`, with `window_size` as EOF.
  // Both are zero for every ordinary file.
  uint64_t window_base = 0;
  uint64_t window_size = 0;
};



inline std::mutex g_handle_mutex;

inline std::map<uint32_t, HandleEntry> g_handles;

inline uint32_t g_next_handle = 0x100;



// ---------------------------------------------------------------------------
// Critical sections.
// ---------------------------------------------------------------------------

inline std::mutex g_cs_mutex;

inline std::map<uint32_t, CRITICAL_SECTION*> g_critical_sections;



// ---------------------------------------------------------------------------
// Statistics and call logging.
// ---------------------------------------------------------------------------

inline Stats g_stats{};

inline std::atomic<uint32_t> g_live_threads{0};

// Set by the per-slot trampoline installed in bind_slot() before it jumps to the
// HLE handler. The trampoline runs with the guest stdcall frame intact, so [esp]
// is the guest return address; handlers cannot see it with _ReturnAddress().
// Plain global: only used for log attribution (a concurrent guest call may
// overwrite it between the trampoline and LogCall, which is acceptable here).


// Set by the per-slot trampoline installed in bind_slot() before it jumps to the
// HLE handler. The trampoline runs with the guest stdcall frame intact, so [esp]
// is the guest return address; handlers cannot see it with _ReturnAddress().
// Plain global: only used for log attribution (a concurrent guest call may
// overwrite it between the trampoline and LogCall, which is acceptable here).
inline uint32_t g_guest_caller = 0;

inline uint32_t g_guest_esp = 0;

inline uint32_t g_guest_ebp = 0;

// Guest backtrace through the x86 ebp chain captured by the trampoline. Guest
// code is MSVC output with frame pointers, so [ebp] = caller ebp, [ebp+4] = ret.


// Guest backtrace through the x86 ebp chain captured by the trampoline. Guest
// code is MSVC output with frame pointers, so [ebp] = caller ebp, [ebp+4] = ret.
struct GuestFrames {
  uint32_t esp;
  uint32_t ebp;
  uint32_t rets[16];
  uint32_t count;
};



// Boot loops can call the same service millions of times; keep the first few
// occurrences of each (function, caller) pair and then a sparse sample so the
// log stays readable without losing the shape of the trace.
//
// EV-0161: these used to be std::map<std::pair<const char*,uint32_t>,uint32_t>
// and two std::map<DWORD,...> tables all guarded by one global mutex taken on
// EVERY HLE call. At ~34M calls during mission level-load that serialized all
// guest threads to roughly one core (measured ~105% CPU) and made the load take
// minutes. Replaced with fixed-size lock-free tables; collisions only merge
// sample counts / overwrite a stale per-thread record, which the diagnostics
// tolerate.
constexpr uint32_t kCallSampleCount = 8192;  // power of two

inline std::atomic<uint32_t> g_call_samples[kCallSampleCount];



inline uint32_t CallSampleIndex(const char* fn, uint32_t caller) {
  uintptr_t h = reinterpret_cast<uintptr_t>(fn);
  h = h * 2654435761u + static_cast<uintptr_t>(caller) * 2246822519u;
  h ^= h >> 13;
  return static_cast<uint32_t>(h) & (kCallSampleCount - 1);
}

// Last HLE service each host thread entered, for the stall dump.


// Last HLE service each host thread entered, for the stall dump.
struct HleThreadSlot {
  std::atomic<uint32_t> tid{0};
  std::atomic<const char*> fn{nullptr};
  std::atomic<uint32_t> esp{0};
  std::atomic<uint32_t> ebp{0};
  std::atomic<uint32_t> caller{0};
};

inline HleThreadSlot g_hle_thread_slots[512];

// Guest context captured by the trampoline on entry to the last HLE call, per
// thread. Lets the stall dump walk the guest stack even when the thread is
// currently parked inside a host API (where the live EBP chain is a host one).


// Guest context captured by the trampoline on entry to the last HLE call, per
// thread. Lets the stall dump walk the guest stack even when the thread is
// currently parked inside a host API (where the live EBP chain is a host one).
struct GuestEntryPoint {
  uint32_t esp;
  uint32_t ebp;
  uint32_t caller;
};



// ---------------------------------------------------------------------------
// HLE: memory
// ---------------------------------------------------------------------------

// EV-0026: the DSound allocator (0x3B832C..0x3B835D) asks ExQueryPoolBlockSize for
// the size of the block it just got and then zero-fills and accounts exactly that
// many bytes, so the HLE allocator has to remember the rounded block size.
inline std::mutex g_pool_mutex;

inline std::map<uint32_t, uint32_t> g_pool_sizes;



// ---------------------------------------------------------------------------
// EV-0033: minimal MCPX GP-DSP model.
//
// The DSound driver appends commands to the block at [device+0x10]->0 (+0x818,
// indices at +0x804/+0x80C), copies the batch into the DMA block it owns, then
// stores the ready marker 3 at block+0x810 and spins until it reads 0 (store
// 0x3B87A7, poll 0x3B87A9). On hardware the GP-DSP consumes the batch and
// clears the mailbox; nothing in the guest does. The pump clears the marker on
// the pages the driver handed to the DSP via MmGetPhysicalAddress, and only for
// the exact marker value, so ordinary DMA buffers are left untouched.
// ---------------------------------------------------------------------------

constexpr uint32_t kApuMailboxOffset = 0x810;

constexpr uint32_t kApuBatchMarker = 3;



struct ApuPage {
  uint32_t page;
  uint32_t kicks;
};



inline std::mutex g_apu_mutex;

inline std::vector<ApuPage> g_apu_pages;

inline std::once_flag g_apu_once;

// EV-0225: the pump polls guest mailboxes every millisecond for the whole run;
// without a stop event it kept waking the machine until TerminateProcess and
// could never be joined by shutdown().
inline HANDLE g_apu_stop = nullptr;

inline HANDLE g_apu_thread = nullptr;



// EV-0040: commit/decommit semantics for the guest heap manager. The shader
// heap creation routine at 0x13D5F reserves a 1 MiB region once and then
// cycles 0x9000 chunks inside it through NtAllocateVirtualMemory type 0x1000
// (MEM_COMMIT, site 0x13DBA) and NtFreeVirtualMemory type 0x4000
// (MEM_DECOMMIT, site 0x13F44). Windows zero-fills pages on commit after a
// decommit; the arena here is never unmapped, so a re-committed chunk would
// keep stale heap headers and the allocator later walks a block that is in no
// bin (fault at 0x14990 while coalescing). Track decommitted ranges and zero
// the pages when they are committed again.
struct PageRange {
  uint32_t start;
  uint32_t end;
};



inline std::mutex g_commit_mutex;

inline std::vector<PageRange> g_decommitted;

// EV-0224: reservations made through NtAllocateVirtualMemory (MEM_RESERVE).
// NtQueryVirtualMemory reports their regions from this table, because the host
// arena is one 64 MiB view and VirtualQuery would report the view base instead
// of the page-granular guest reservation the heap code validates against.
inline std::vector<PageRange> g_reserved;



int64_t NowFileTime100ns();

// NT timeouts are signed 100 ns units: negative = relative, positive = absolute
// (since 1601, the same epoch as GetSystemTimeAsFileTime). The old code turned
// every positive value into a fixed 1 s wait.


inline std::atomic<uint64_t> g_wait_single_ns{0};

inline std::atomic<uint64_t> g_wait_multi_ns{0};

inline std::atomic<uint64_t> g_delay_ns{0};



inline uint64_t NowNs() {
  return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
}



// ---------------------------------------------------------------------------
// HLE: threads
// ---------------------------------------------------------------------------

struct ThreadPack {
  uint32_t tls_size;
  uint32_t trampoline;
  uint32_t start_routine;
  uint32_t start_context;
};

// Every guest thread ever created, including ones whose handle the guest has
// already closed. Used by dump_guest_threads() to attribute a boot stall to a
// guest EIP (guest code runs natively, so EIP is a guest VA).


// Every guest thread ever created, including ones whose handle the guest has
// already closed. Used by dump_guest_threads() to attribute a boot stall to a
// guest EIP (guest code runs natively, so EIP is a guest VA).
struct GuestThreadRecord {
  HANDLE host;
  uint32_t routine;
  uint32_t context;
};



inline std::mutex g_threads_mutex;

inline std::vector<GuestThreadRecord> g_guest_threads;



// RtlInitAnsiString / RtlEqualString / RtlCompareMemoryUlong
struct AnsiString {
  uint16_t length;
  uint16_t maximum_length;
  uint32_t buffer;
};



// ---------------------------------------------------------------------------
// HLE: file subsystem (Nt*File / Io*) and VFS (EV-0020)
//
// Xbox NT uses 12-byte OBJECT_ATTRIBUTES {RootDirectory, PSTRING ObjectName,
// ULONG Attributes} and ANSI_STRING paths; NtCreateFile/OpenFile call sites in
// XapiInitProcess (0x111DE, 0x112C5) confirm the layout and the 9/6 argument
// counts. Only the synchrounous subset of NT semantics used by the engine is
// implemented; everything is wired to vfs::resolve (game/ is read-only).
// ---------------------------------------------------------------------------

struct XboxObjectAttributes {
  uint32_t root_directory;
  uint32_t object_name;
  uint32_t attributes;
};



struct ResolvedPath {
  std::string guest;
  std::string host;
  bool writable = false;
};



struct HostStat {
  uint64_t creation;
  uint64_t access;
  uint64_t write;
  uint64_t size;
  uint64_t allocation;
  uint32_t attributes;
  bool directory;
};



inline std::mutex g_object_mutex;

inline std::map<uint32_t, uint32_t> g_handle_objects;

inline std::map<uint32_t, uint32_t> g_object_handles;



// The guest's kernel tick (0x159169) runs off a one-shot timer that the tick
// handler re-arms every millisecond. A host thread per fire with Sleep(1)
// resolves to the 15.6 ms scheduler quantum, so the guest clock advanced ~11x
// too slowly (the movie player paced itself off it). Keep one worker per timer
// and wake it from a high-resolution waitable timer instead.
struct TimerState {
  HANDLE guest_event = nullptr;
  HANDLE wake = nullptr;
  HANDLE hrtimer = nullptr;
  HANDLE thread = nullptr;
  std::mutex mutex;
  int64_t due = 0;          // absolute FILETIME (100 ns); 0 = disarmed
  uint32_t period_ms = 0;
  bool quit = false;
};



inline std::mutex g_timers_mutex;

inline std::map<uint32_t, TimerState*> g_timers;



// ---------------------------------------------------------------------------
// HLE: time conversion
// ---------------------------------------------------------------------------

struct TimeFields {
  uint16_t year;
  uint16_t month;
  uint16_t day;
  uint16_t hour;
  uint16_t minute;
  uint16_t second;
  uint16_t millisecond;
  uint16_t weekday;
};



// ---------------------------------------------------------------------------
// HLE: SHA-1 / HMAC (XcSHA*, XcHMAC)
// ---------------------------------------------------------------------------

struct Sha1 {
  uint32_t h[5];
  uint64_t total;
  uint8_t block[64];
  uint32_t used;
};



inline std::mutex g_sha_mutex;

inline std::map<uint32_t, Sha1> g_sha_contexts;



// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

using Fn = void*;



inline uint32_t g_unknown_stub_va = 0;



// ---------------------------------------------------------------------------
// Temporary movie-stream probe (enabled with BF2MC_PROBE_MOVIE=1).
//
// 0x188BBB(stream) is the get-next-packet helper the movie pump 0x2F4E23 polls
// while the attract reel starts. Hooking it shows [stream+8] (bytes queued),
// [stream+0x48] (active flag) and the STRM header signature when playback stops.
// The prologue is 55 8B EC 51 51; the hook is cdecl so the trampoline can re-run
// it and return into 0x188BC0.
// ---------------------------------------------------------------------------

using StreamGetFn = uint32_t(__cdecl*)(uint32_t);

inline StreamGetFn g_stream_get_trampoline = nullptr;

inline uint64_t g_stream_probe_calls = 0;

inline uint64_t g_stream_probe_packets = 0;

inline uint64_t g_stream_probe_last_log = 0;

inline uint32_t g_stream_probe_last_stream = 0;

inline uint32_t g_stream_probe_last_caller = 0;

inline uint32_t g_stream_probe_last_avail = 0;

inline uint32_t g_stream_probe_last_state = 0;

inline uint32_t g_stream_probe_last_result = 0;



// 0x1B059F is the engine's periodic stream-manager update (opaque callback slot).
// It consumes one chunk per stream per call; logging its cadence tells whether the
// movie reader is starving because this service thread sleeps too long.
using StreamUpdateFn = void(__cdecl*)();

inline StreamUpdateFn g_stream_update_trampoline = nullptr;

inline uint64_t g_stream_update_calls = 0;

inline uint64_t g_stream_update_last_log = 0;



// 0x1B0212(stream_obj) is the sound manager's per-stream "can consume" gate:
// a nonzero result makes 0x1B059F skip the packet pull for that stream on this
// tick. The gate compares the MAD stream's queued bytes against
// [ring+0x10] and [ring+0x20]; logging its inputs shows which threshold stops
// the movie audio (and therefore the demux/feeder) from advancing.
using StreamCanFillFn = uint32_t(__cdecl*)(uint32_t);

inline StreamCanFillFn g_canfill_trampoline = nullptr;

inline uint64_t g_canfill_calls = 0;

inline uint64_t g_canfill_busy = 0;

inline uint64_t g_canfill_last_log = 0;

inline uint32_t g_canfill_ring_size = 0;

inline uint32_t g_canfill_ring_thr = 0;

inline int32_t g_canfill_lag = 0;

inline uint32_t g_canfill_avail = 0;

inline uint32_t g_canfill_obj = 0;

inline uint32_t g_canfill_state = 0;

inline uint32_t g_canfill_ring = 0;

inline uint32_t g_canfill_voice = 0;

inline uint32_t g_canfill_voice_idx = 0;

inline int32_t g_canfill_head = 0;

inline int32_t g_canfill_tail = 0;

inline int32_t g_canfill_chmax = 0;

inline uint32_t g_canfill_inuse = 0;

inline uint32_t g_canfill_ch = 0;



// 0x1B0460(stream_obj, packet) writes one 'SCDl' audio chunk into the stream's
// ring buffer. Its cadence is the actual audio consumption rate the demuxer is
// paced by.
using ScdlFn = void(__cdecl*)(uint32_t, uint32_t);

inline ScdlFn g_scdl_trampoline = nullptr;

inline uint64_t g_scdl_calls = 0;

inline uint64_t g_scdl_bytes = 0;

inline uint64_t g_scdl_last_calls = 0;

inline uint64_t g_scdl_last_bytes = 0;

inline uint64_t g_scdl_last_log = 0;



using NtSetTimerResolutionFn = LONG(NTAPI*)(ULONG, BOOLEAN, PULONG);



inline HANDLE g_kernel_tick_thread = nullptr;

inline HANDLE g_kernel_tick_stop = nullptr;

inline NtSetTimerResolutionFn g_set_timer_resolution = nullptr;

inline std::atomic<bool> g_timer_resolution_raised{false};

// EV-0142: the Meme clock is built on rdtsc. The guest reads the TSC through
// 0x185921 (`mov ecx,[esp+4]; rdtsc; mov [ecx],eax; mov [ecx+4],edx; ...`) and
// converts ticks to seconds with 1/XQueryPerformanceFrequency (0x185932), which
// returns the console constant 0x2BB5C755 = 733332309 Hz. The guest executes
// rdtsc natively, so on a 3.8 GHz host the engine clock advanced 5.2x faster
// than wall time while present() still held 60 fps: menus, fades and the SWF
// timeline (0x2652F0) skipped five frames per displayed frame. Report the host
// TSC rate instead; every consumer (clock constructor 0xFD590, engine time
// 0x107490, D3D timeouts 0x36DC22/0x36DF63) then gets real seconds.


// EV-0142: the Meme clock is built on rdtsc. The guest reads the TSC through
// 0x185921 (`mov ecx,[esp+4]; rdtsc; mov [ecx],eax; mov [ecx+4],edx; ...`) and
// converts ticks to seconds with 1/XQueryPerformanceFrequency (0x185932), which
// returns the console constant 0x2BB5C755 = 733332309 Hz. The guest executes
// rdtsc natively, so on a 3.8 GHz host the engine clock advanced 5.2x faster
// than wall time while present() still held 60 fps: menus, fades and the SWF
// timeline (0x2652F0) skipped five frames per displayed frame. Report the host
// TSC rate instead; every consumer (clock constructor 0xFD590, engine time
// 0x107490, D3D timeouts 0x36DC22/0x36DF63) then gets real seconds.
constexpr uint32_t kGuestQueryPerformanceFrequency = hle::kHlePatchGuestTscVa;

constexpr uint8_t kQueryPerformanceFrequencyCode[20] = {
    0x8B, 0x44, 0x24, 0x04,  // mov  eax,[esp+4]
    0x83, 0x60, 0x04, 0x00,  // and  dword [eax+4],0
    0xC7, 0x00, 0x55, 0xC7, 0xB5, 0x2B,  // mov dword [eax],0x2BB5C755
    0x33, 0xC0,              // xor  eax,eax
    0x40,                    // inc  eax
    0xC2, 0x04, 0x00,        // ret  4
};



inline uint64_t g_guest_tsc_frequency = 0;

inline std::atomic<uint32_t> g_tsc_frequency_calls{0};



// EV-0152: Lock2DSurface (0x370480) and Lock3DSurface (0x370520) turn the
// D3DLOCK flag 0x40 into `pBits |= 0xF0000000`. On Xbox that is the shadow-RAM
// aperture — a second CPU mapping of the same 64 MiB DRAM (xboxdevwiki "Memory"),
// so D3DX texture/cubemap uploads can memcpy through it. A Win32 process cannot
// map above 0x7FFE0000, so the guest copy loop faults on the first row
// (mission zone_01a, EnvmapWeaponLow_cubemap.sux, EV-0149). FUN_00370250 has
// already OR-ed 0x80000000 into pBits, which is our mapped cached alias of the
// same physical bytes — NOP-ing the `or ecx,0xF0000000` keeps the pointer in
// the alias we do map. The two sites are the only `or r32,0xF0000000` producers
// of CPU-dereferenced pointers in the image.
constexpr uint32_t kGuestLockOrShadowSites[] = {hle::kHlePatchLock2DVa,
                                                 hle::kHlePatchLock3DVa};

constexpr uint8_t kLockOrShadowCode[6] = {0x81, 0xC9, 0x00, 0x00, 0x00, 0xF0};

constexpr uint8_t kLockOrShadowNop[6] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};



inline std::atomic<bool> g_sampler_running{false};

inline std::mutex g_sample_mutex;

inline std::map<DWORD, std::map<uint32_t, uint64_t>> g_sample_eip;

inline std::map<DWORD, CONTEXT> g_sample_last;

inline std::atomic<uint64_t> g_sample_total{0};

// Temporary stall probe: while the movie pump 0x2F4E23 (esi = player object,
// [esi+0x30] = STRM stream) is hot, remember the stream counters it polls.


// Temporary stall probe: while the movie pump 0x2F4E23 (esi = player object,
// [esi+0x30] = STRM stream) is hot, remember the stream counters it polls.
struct MoviePumpSample {
  uint64_t hits = 0;
  uint32_t eip = 0;
  uint32_t self = 0;
  uint32_t stream = 0;
  uint32_t hdr = 0;
  uint32_t sig = 0;
  uint32_t avail = 0;
  uint32_t state48 = 0;
  uint32_t cur = 0;
};

inline MoviePumpSample g_movie_sample;


const KernelNameEntry* FindName(uint32_t ordinal);

const char* NameOf(uint32_t ordinal);

bool KindOfData(uint32_t ordinal);

FakeKernelData* FakeData();

uint32_t DataVa(uint32_t ordinal);

uint32_t AddHandle(ObjType type, HANDLE host);

uint32_t AddFileHandle(HANDLE host, std::string path, bool directory, bool writable,
                       uint64_t window_base = 0, uint64_t window_size = 0);

bool FindHandle(uint32_t handle, ObjType type, HANDLE* out);

bool GetHandleEntry(uint32_t handle, HandleEntry* out);

bool TakeHandle(uint32_t handle, HandleEntry* out);

HANDLE AnyHandle(uint32_t value);

CRITICAL_SECTION* GetCriticalSection(uint32_t guest_cs);

GuestFrames WalkGuestStack(uint32_t saved_esp, uint32_t saved_ebp, int depth);

void LogGuestFrames(const GuestFrames& frames);

void LogGuestStack(uint32_t saved_esp, uint32_t saved_ebp, int depth = 16);

void LogCall(const char* fn, uint32_t a0 = 0, uint32_t a1 = 0, uint32_t a2 = 0,
             uint32_t a3 = 0, uint32_t a4 = 0, uint32_t a5 = 0);

[[noreturn]] void Fatal(const char* what, uint32_t code);

uint32_t __stdcall K_ExAllocatePoolWithTag(uint32_t size, uint32_t tag);

void __stdcall K_ExFreePool(uint32_t ptr);

uint32_t __stdcall K_ExQueryPoolBlockSize(uint32_t ptr);

DWORD WINAPI ApuPumpThread(void*);

void RegisterApuPage(uint32_t va);

uint32_t __stdcall K_MmAllocateContiguousMemory(uint32_t size);

uint32_t __stdcall K_MmAllocateContiguousMemoryEx(uint32_t size, uint32_t low,
                                                  uint32_t high, uint32_t alignment,
                                                  uint32_t protection);

void __stdcall K_MmFreeContiguousMemory(uint32_t ptr);

uint32_t __stdcall K_MmQueryAllocationSize(uint32_t ptr);

uint64_t __stdcall K_MmGetPhysicalAddress(uint32_t ptr);

void __stdcall K_MmPersistContiguousMemory(uint32_t ptr, uint32_t size, uint32_t persist);

uint32_t __stdcall K_MmQueryAddressProtect(uint32_t ptr);

void __stdcall K_MmSetAddressProtect(uint32_t ptr, uint32_t size, uint32_t protect);

uint32_t __stdcall K_MmClaimGpuInstanceMemory(uint32_t size, uint32_t out_size);

void ZeroPages(uint32_t start, uint32_t end);

uint32_t PageStart(uint32_t va);

uint32_t PageEnd(uint32_t va, uint32_t size);

void DecommitRange(uint32_t base, uint32_t size);

void CommitRange(uint32_t base, uint32_t size);

uint32_t __stdcall K_NtAllocateVirtualMemory(uint32_t base_ptr, uint32_t zero_bits,
                                             uint32_t region_ptr, uint32_t type,
                                             uint32_t protect);

uint32_t __stdcall K_NtFreeVirtualMemory(uint32_t base_ptr, uint32_t region_ptr,
                                         uint32_t free_type);

uint32_t __stdcall K_NtQueryVirtualMemory(uint32_t base_address, uint32_t mbi_ptr);

uint32_t __stdcall K_NtCreateEvent(uint32_t out_handle, uint32_t attributes,
                                   uint32_t event_type, uint32_t initial_state);

uint32_t __stdcall K_NtSetEvent(uint32_t handle, uint32_t prev_state);

uint32_t __stdcall K_NtClearEvent(uint32_t handle);

uint32_t __stdcall K_NtPulseEvent(uint32_t handle, uint32_t prev_state);

DWORD TimeoutToMilliseconds(uint32_t timeout_ptr);

uint32_t __stdcall K_NtWaitForSingleObject(uint32_t handle, uint32_t alertable,
                                           uint32_t timeout_ptr);

uint32_t __stdcall K_NtWaitForSingleObjectEx(uint32_t handle, uint32_t wait_mode,
                                             uint32_t alertable, uint32_t timeout_ptr);

uint32_t __stdcall K_NtWaitForMultipleObjectsEx(uint32_t count, uint32_t handles_ptr,
                                                uint32_t wait_type, uint32_t alertable,
                                                uint32_t timeout_ptr, uint32_t wait_mode);

uint32_t __stdcall K_KeWaitForSingleObject(uint32_t object, uint32_t wait_reason,
                                           uint32_t wait_mode, uint32_t alertable,
                                           uint32_t timeout_ptr);

uint32_t __stdcall K_KeSetEvent(uint32_t object, uint32_t increment, uint32_t wait);

uint32_t __stdcall K_KeDelayExecutionThread(uint32_t wait_mode, uint32_t alertable,
                                            uint32_t interval_ptr);

void __stdcall K_KeStallExecutionProcessor(uint32_t microseconds);

uint32_t __stdcall K_NtCreateMutant(uint32_t out_handle, uint32_t attributes,
                                    uint32_t initial_owner);

uint32_t __stdcall K_NtReleaseMutant(uint32_t handle, uint32_t prev_count);

uint32_t __stdcall K_NtCreateSemaphore(uint32_t out_handle, uint32_t attributes,
                                       uint32_t initial_count, uint32_t maximum_count);

uint32_t __stdcall K_NtReleaseSemaphore(uint32_t handle, uint32_t release_count,
                                        uint32_t prev_count);

uint32_t __stdcall K_NtClose(uint32_t handle);

DWORD WINAPI GuestThreadProc(LPVOID param);

uint32_t __stdcall K_PsCreateSystemThreadEx(uint32_t out_handle, uint32_t extension_size,
                                            uint32_t stack_size, uint32_t tls_size,
                                            uint32_t out_thread_id, uint32_t start_routine,
                                            uint32_t start_context, uint32_t flags,
                                            uint32_t system_thread, uint32_t trampoline);

uint32_t __stdcall K_PsTerminateSystemThread(uint32_t status);

void __fastcall K_ObfDereferenceObject(uint32_t object);

uint32_t __stdcall K_NtResumeThread(uint32_t handle, uint32_t prev_count);

void __stdcall K_KeQuerySystemTime(uint32_t out_time);

uint32_t __stdcall K_RtlInitializeCriticalSection(uint32_t cs);

uint32_t __stdcall K_RtlEnterCriticalSection(uint32_t cs);

uint32_t __stdcall K_RtlLeaveCriticalSection(uint32_t cs);

uint32_t __fastcall K_KfRaiseIrql(uint32_t new_irql);

void __fastcall K_KfLowerIrql(uint32_t new_irql);

uint32_t __stdcall K_KeRaiseIrqlToDpcLevel();

uint32_t __stdcall K_RtlNtStatusToDosError(uint32_t status);

uint32_t __stdcall K_RtlInitAnsiString(uint32_t dst, uint32_t src);

uint32_t __stdcall K_RtlEqualString(uint32_t a, uint32_t b, uint32_t case_insensitive);

void SetIosb(uint32_t iosb, uint32_t status, uint32_t information);

bool ReadGuestString(uint32_t va, std::string& out);

bool ResolveObjectName(uint32_t attrs_va, ResolvedPath& out);

DWORD Win32Access(uint32_t access);

bool WantsWrite(uint32_t access);

DWORD Win32Share(uint32_t share);

uint32_t Win32ToNtStatus(DWORD error, bool directory);

uint64_t ToU64(const FILETIME& ft);

bool StatHost(const std::string& path, HostStat& st);

void FillNetworkOpenInfo(uint32_t va, const HostStat& st);

bool IsEmptySaveSlot(const std::string& dir);

uint32_t OpenFileCommon(uint32_t out_handle_va, uint32_t access, uint32_t attrs_va,
                        uint32_t iosb, uint32_t share, uint32_t disposition,
                        uint32_t options, const char* api, bool create);

uint32_t __stdcall K_NtCreateFile(uint32_t out_handle, uint32_t access, uint32_t attrs,
                                  uint32_t iosb, uint32_t allocation_size,
                                  uint32_t file_attributes, uint32_t share,
                                  uint32_t disposition, uint32_t options);

uint32_t __stdcall K_NtOpenFile(uint32_t out_handle, uint32_t access, uint32_t attrs,
                                uint32_t iosb, uint32_t share, uint32_t options);

uint32_t ReadWriteFile(uint32_t handle, uint32_t event, uint32_t iosb, uint32_t buffer,
                       uint32_t length, uint32_t offset_ptr, bool write, const char* api);

uint32_t __stdcall K_NtReadFile(uint32_t handle, uint32_t event, uint32_t apc,
                                uint32_t apc_context, uint32_t iosb, uint32_t buffer,
                                uint32_t length, uint32_t offset);

uint32_t __stdcall K_NtWriteFile(uint32_t handle, uint32_t event, uint32_t apc,
                                 uint32_t apc_context, uint32_t iosb, uint32_t buffer,
                                 uint32_t length, uint32_t offset);

uint32_t __stdcall K_NtQueryInformationFile(uint32_t handle, uint32_t iosb, uint32_t info,
                                            uint32_t length, uint32_t info_class);

uint32_t __stdcall K_NtSetInformationFile(uint32_t handle, uint32_t iosb, uint32_t info,
                                          uint32_t length, uint32_t info_class);

uint32_t __stdcall K_NtQueryFullAttributesFile(uint32_t attrs, uint32_t info);

bool WildcardMatch(const char* pattern, const char* name);

size_t DirectoryRecordSize(uint32_t info_class);

uint32_t BuildDirectoryRecord(uint8_t* dst, uint32_t info_class, const std::string& name,
                              const HostStat& st);

uint32_t __stdcall K_NtQueryDirectoryFile(
    uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context, uint32_t iosb,
    uint32_t info, uint32_t length, uint32_t info_class, uint32_t file_name,
    uint32_t restart);

uint32_t __stdcall K_NtQueryVolumeInformationFile(uint32_t handle, uint32_t iosb,
                                                  uint32_t info, uint32_t length,
                                                  uint32_t info_class);

uint32_t __stdcall K_NtFsControlFile(uint32_t handle, uint32_t event, uint32_t apc,
                                     uint32_t apc_context, uint32_t iosb, uint32_t code,
                                     uint32_t in_buffer, uint32_t in_length,
                                     uint32_t out_buffer, uint32_t out_length);

uint32_t __stdcall K_NtDeviceIoControlFile(
    uint32_t handle, uint32_t event, uint32_t apc, uint32_t apc_context, uint32_t iosb,
    uint32_t code, uint32_t in_buffer, uint32_t in_length, uint32_t out_buffer,
    uint32_t out_length);

uint32_t __stdcall K_NtFlushBuffersFile(uint32_t handle, uint32_t iosb);

uint32_t __stdcall K_NtOpenSymbolicLinkObject(uint32_t out_handle, uint32_t attrs);

uint32_t __stdcall K_NtQuerySymbolicLinkObject(uint32_t handle, uint32_t out_string,
                                               uint32_t returned_length);

uint32_t FileObjectContext(uint32_t object);

uint32_t __stdcall K_ObReferenceObjectByHandle(uint32_t handle, uint32_t object_type,
                                               uint32_t out_object);

int64_t NowFileTime100ns();

DWORD WINAPI TimerThreadProc(LPVOID param);

uint32_t __stdcall K_NtCreateTimer(uint32_t out_handle, uint32_t attributes, uint32_t type);

uint32_t __stdcall K_NtSetTimerEx(uint32_t timer, uint32_t due_ptr, uint32_t period,
                                  uint32_t apc, uint32_t apc_context, uint32_t resume,
                                  uint32_t timer_type, uint32_t extra);

uint32_t __stdcall K_RtlRaiseException(uint32_t record);

uint32_t __stdcall K_RtlUnwind(uint32_t target_frame, uint32_t target_ip,
                               uint32_t exception_record, uint32_t return_value);

uint32_t __stdcall K_IoCreateDevice(uint32_t device_object, uint32_t extension_size,
                                    uint32_t device_name, uint32_t device_type,
                                    uint32_t exclusive, uint32_t out_device);

uint32_t __stdcall K_IoInvalidDeviceRequest(uint32_t irp, uint32_t device_object);

uint32_t __stdcall K_IofCompleteRequest(uint32_t irp, uint32_t priority_boost);

uint32_t __stdcall K_IoStartPacket(uint32_t device_object, uint32_t irp, uint32_t key,
                                   uint32_t cancel_routine);

uint32_t __stdcall K_IoStartNextPacket(uint32_t device_object, uint32_t cancel_routine);

uint32_t __stdcall K_IoQueryVolumeInformation(uint32_t device_object, uint32_t fs_class,
                                              uint32_t length, uint32_t fs_info,
                                              uint32_t iosb);

uint32_t __stdcall K_IoDismountVolumeByName(uint32_t name);

uint32_t __stdcall K_MmQueryStatistics(uint32_t out_stats);

uint32_t __stdcall K_MmLockUnlockBufferPages(uint32_t base, uint32_t size, uint32_t unlock);

uint32_t __stdcall K_MmLockUnlockPhysicalPage(uint32_t va, uint32_t unlock);

uint32_t __stdcall K_HalGetInterruptVector(uint32_t level, uint32_t out_irql);

uint32_t __stdcall K_KeInitializeInterrupt(uint32_t interrupt, uint32_t service_routine,
                                           uint32_t service_context, uint32_t vector,
                                           uint32_t irql, uint32_t mode, uint32_t shared);

uint32_t __stdcall K_AvGetSavedDataAddress();

uint32_t __stdcall K_AvSetSavedDataAddress(uint32_t address);

uint32_t __stdcall K_AvSendTVEncoderOption(uint32_t option, uint32_t input,
                                           uint32_t length, uint32_t output);

uint32_t __stdcall K_AvSetDisplayMode(uint32_t avp, uint32_t mode, uint32_t width,
                                      uint32_t height, uint32_t bpp, uint32_t flags);

std::map<std::pair<uint32_t, uint32_t>, std::vector<uint8_t>>& PciConfig();

uint32_t __stdcall K_HalReadWritePCISpace(uint32_t bus, uint32_t slot, uint32_t offset,
                                          uint32_t buffer, uint32_t length, uint32_t write);

uint32_t __stdcall K_HalBootSMCVideoMode(uint32_t mode);

uint32_t __stdcall K_KeSynchronizeExecution(uint32_t interrupt, uint32_t routine,
                                            uint32_t context);

uint32_t __stdcall K_RtlCompareMemoryUlong(uint32_t source, uint32_t length,
                                           uint32_t pattern);

uint32_t __stdcall K_RtlTimeToTimeFields(uint32_t time_ptr, uint32_t fields_ptr);

uint32_t __stdcall K_RtlTimeFieldsToTime(uint32_t fields_ptr, uint32_t time_ptr);

void Sha1Init(Sha1& s);

uint32_t Rol(uint32_t v, uint32_t n);

void Sha1Block(Sha1& s, const uint8_t* p);

void Sha1Update(Sha1& s, const uint8_t* data, size_t size);

void Sha1Final(Sha1& s, uint8_t digest[20]);

void __stdcall K_XcSHAInit(uint32_t context);

void __stdcall K_XcSHAUpdate(uint32_t context, uint32_t input, uint32_t length);

void __stdcall K_XcSHAFinal(uint32_t context, uint32_t digest);

void __stdcall K_XcHMAC(uint32_t key, uint32_t key_length, uint32_t input,
                        uint32_t input_length, uint32_t digest);

uint32_t __cdecl K_DbgPrint(const char* format, ...);

uint32_t __stdcall K_ExQueryNonVolatileSetting(uint32_t index, uint32_t type_ptr,
                                               uint32_t value_ptr, uint32_t value_length,
                                               uint32_t result_length);

uint32_t __stdcall K_HalRegisterShutdownNotification(uint32_t object, uint32_t verbose);

uint32_t __stdcall K_IoCreateSymbolicLink(uint32_t name, uint32_t target);

uint32_t __stdcall K_IoDeleteSymbolicLink(uint32_t name);

uint32_t __stdcall K_XMountUtilityDrive(uint32_t format);

uint32_t __stdcall K_XGetParentalControlSetting();

uint32_t __stdcall K_XeLoadSection(uint32_t section);

uint32_t __stdcall K_XeUnloadSection(uint32_t section);

uint32_t __stdcall K_HalIsResetOrShutdownPending();

void __stdcall K_IoMarkIrpMustComplete(uint32_t irp);

uint32_t __stdcall K_KeQueryBasePriorityThread(uint32_t thread);

uint32_t __stdcall K_KeSetBasePriorityThread(uint32_t thread, uint32_t priority);

uint32_t __stdcall K_KeSaveFloatingPointState(uint32_t state);

uint32_t __stdcall K_KeRestoreFloatingPointState(uint32_t state);

uint32_t __stdcall K_KeCancelTimer(uint32_t timer);

uint32_t __stdcall K_KeInitializeTimerEx(uint32_t timer, uint32_t type);

uint32_t __stdcall K_KeSetTimer(uint32_t timer, uint32_t due_lo, uint32_t due_hi,
                                uint32_t dpc);

uint32_t __stdcall K_KeInitializeDpc(uint32_t dpc, uint32_t routine, uint32_t context);

uint32_t __stdcall K_KeInsertQueueDpc(uint32_t dpc, uint32_t arg1, uint32_t arg2);

uint32_t __stdcall K_KeRemoveQueueDpc(uint32_t dpc);

uint32_t __stdcall K_KeConnectInterrupt(uint32_t interrupt);

uint32_t __stdcall K_KeDisconnectInterrupt(uint32_t interrupt);

uint32_t __stdcall K_HalReturnToFirmware(uint32_t routine);

uint32_t __stdcall K_KeBugCheck(uint32_t code);

uint32_t __stdcall K_HalInitiateShutdown();

Fn ResolveFunction(uint32_t ordinal);

void EmitRel32(uint8_t* at, uint32_t target);

uint32_t MakeUnknownStub(uint32_t ordinal);

uint32_t __cdecl ProbeStreamGet(uint32_t stream);

void __cdecl ProbeStreamUpdate();

void InstallStreamUpdateProbe();

uint32_t __cdecl ProbeStreamCanFill(uint32_t obj);

void __cdecl ProbeScdl(uint32_t obj, uint32_t packet);

void InstallSoundStreamProbe();

void InstallMovieProbe();

void InstallMovieSkip();

void DisableHelpHints();

uint32_t __stdcall GuestQueryPerformanceFrequency(uint32_t out_va);

uint64_t MeasureHostTscFrequency();

void InstallGuestTscFrequency();

void NopGuestShadowRamOr(uint32_t va);

void InstallGuestShadowRamAliases();

bool init();

void shutdown();

void set_image_file_name(const std::string& name);

void bind_slot(uint32_t slot_va, uint32_t ordinal);

bool is_data(uint32_t ordinal);

const char* name(uint32_t ordinal);

uint32_t notifications_object();

uint32_t nothing_stub();

Stats& stats();

void print_summary();

void thread_started();

void thread_finished();

uint32_t live_threads();

bool ReadGuestDword(uint32_t va, uint32_t* out);

void SampleMoviePump(const CONTEXT& c);

DWORD WINAPI SamplerProc(LPVOID param);

bool GuestAddress(uint32_t va);

void start_sampler(uint32_t interval_ms);

void stop_sampler();

void report_samples();

void dump_guest_threads();

}  // namespace hle
