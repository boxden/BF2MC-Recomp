// Internal shared state for the MMIO emulator modules (EV-0027).
// Split from mmio.cpp; see source_code/06_recomp/mmio.md.
#pragma once

#include "runtime/mmio.h"

#include "runtime/guest_memory.h"
#include "runtime/log.h"

#include <cstdint>
#include <map>
#include <mutex>

namespace mmio {
namespace detail {

constexpr uint32_t kBase = 0xFD000000u;
constexpr uint32_t kEnd = 0xFEFFFFFFu + 1u;

// EV-0035: the only absolute access to the uncached RAM alias in the image is
// the D3D DMA fence `mov dword ptr [0x80000000], eax` (single site 0x36F9AF),
// immediately followed by wbinvd. The stored value carries no meaning, so the
// fence page is emulated as a writable shadow like any register.
constexpr uint32_t kAliasBase = 0x80000000u;
constexpr uint32_t kAliasEnd = kAliasBase + 0x1000u;

inline std::mutex g_mutex;
inline std::map<uint32_t, uint32_t> g_registers;  // last value written by the guest
inline std::map<uint32_t, uint8_t> g_logged;      // bit0 = 'R' seen, bit1 = 'W' seen

// EV-0029: MCPX GP-DSP command-FIFO status, 0xFE820010. Bits 31:2 count free
// 32-bit command slots; the DSound driver spins on it before every GP-DSP
// command write, comparing (value & ~3) or (value >> 2) against 1..32 slots
// (sites 0x3B90BD, 0x3B9993, 0x3B9F56, 0x3BA8CF, 0x3BADB2, 0x3BB61C, 0x3BD181,
// 0x3BD2B0). We do not execute the GP-DSP program, so its input FIFO never
// fills: report all 32 slots free.
constexpr uint32_t kApuDspStatus = 0xFE820010u;
constexpr uint32_t kApuDspFreeSlots = 32u;

// EV-0030: MCPX AC'97 controller status. The DSound driver resets the codec
// (0x3BDDDF writes bit 1 of 0xFEC0012C) and then polls for "codec ready":
// 0x3BDE1D waits for bit 8 of 0xFEC00130 (1000 x 20 us stalls),
// while 0x3BDDB2 waits for bit 0 of 0xFEC00134 to *clear* (busy flag, so 0 is
// correct and needs no override). 0x3BE307/0x3BE3C0 treat bits 0x51 of
// 0xFEC00130 as write-1-to-clear interrupt flags, so those stay clear.
constexpr uint32_t kAc97Status = 0xFEC00130u;

// EV-0032: AC'97 DMA channel control bytes. The channel bases come from the
// table at 0x3BECF0 (0x10 and 0x70), control sits at base+0x0B. 0x3BE0BA sets
// bit 1 to start a transfer and 0x3BE0CA spins until the byte reads back clear
// (`mov cl,[..]; and cl,2; test cl,cl; jne`). With no DMA engine behind the
// aperture the transfer completes instantly, so the start bit always reads 0.
constexpr uint32_t kAc97DmaControl0 = 0xFEC0011Bu;
constexpr uint32_t kAc97DmaControl1 = 0xFEC0017Bu;

// EV-0036: NV2A pushbuffer kick handshake. 0x36BB27 sets bit 16 of the register
// at [device->nv2a_base + 0x100410] (base 0xFD000000, so 0xFD100410), sfences,
// and spins until the bit clears (0x36BB40). No engine consumes the pushbuffer,
// so the transfer completes the moment it is started.
constexpr uint32_t kNv2aKick = 0xFD100410u;
constexpr uint32_t kNv2aKickBit = 0x00010000u;

// EV-0037: NV2A channel DMA progress. The D3D driver submits a pushbuffer by
// storing the new PUT pointer at channel+0x40 (0x36BB58) and then spins
// until GET catches up: 0x36F9BD loads the channel pointer and 0x36F9C3
// compares `(PUT ^ GET) & 0x0FFFFFFF`. Nothing parses the pushbuffer here, so the
// transfer is complete as soon as it is submitted and GET tracks PUT.
constexpr uint32_t kNv2aChannelPut = 0xFD800040u;
constexpr uint32_t kNv2aChannelGet = 0xFD800044u;
constexpr uint32_t kNv2aDmaMask = 0x0FFFFFFFu;

// EV-0038: NV2A fence completion. The D3D driver signals a submitted pushbuffer
// by writing the channel PUT pointer (0x36BB58, a `mov [channel+0x40],edx` after
// the 0x36BB27 kick) and later waits for the fence counter in guest memory
// ([device+0x2c] -> counter, [device+0x30] -> gate; wait loop 0x36BE17-0x36BE1F).
// On real hardware the GPU writes the processed fence sequence into the gate.
// The driver's own synchronous completion path spells out the resulting state:
// 0x36BB9A-0x36BBA0 stores `counter - 2` into the gate. Nothing here consumes the
// pushbuffer, so every submission completes immediately and the gate advances to
// the last issued fence, exactly like that path.
constexpr uint32_t kD3dDevicePtr = 0x003758A8u;

// EV-0039: PFIFO idle handshake. Before pushing methods the D3D driver runs the
// FIFO service loop at 0x36AFBA. It leaves for 0x36B007 only when all three
// tests pass (0x36AFC0-0x36AFD9): `[0xFD003214] & 0x10`, `[0xFD002400] & 0x10`
// and `![0xFD003220] & 0x10`. The service path calls 0x371350, which acks the
// PFIFO interrupt lines at 0xFD002100 by writing the bit back (0x371365 and
// 0x371376), and treats a pending PRAMIN interrupt at 0xFD400100 the same way
// (0x3712D4 writes 0x1000 to clear it). Those two registers and INTR_0
// 0xFD000100 are therefore write-1-to-clear. With no GPU behind the aperture
// every queue is drained and every engine idle, so the two status bits read as
// set and the DMA-push idle bit reads clear.
constexpr uint32_t kNv2aIntr0 = 0xFD000100u;
constexpr uint32_t kNv2aPfifoIntr = 0xFD002100u;
constexpr uint32_t kNv2aCache1Status = 0xFD003214u;
constexpr uint32_t kNv2aPushReady = 0xFD002400u;
constexpr uint32_t kNv2aDmaPush = 0xFD003220u;
constexpr uint32_t kNv2aPraminIntr = 0xFD400100u;
constexpr uint32_t kNv2aIdleBit = 0x10u;

// ---- CPU-context register/flag helpers ----
uint32_t ReadU32(const uint8_t* p);
uint32_t RegGet(CONTEXT* context, int index);
void RegSet(CONTEXT* context, int index, uint32_t value);
uint32_t RegGet8(CONTEXT* context, int index);
void RegSet8(CONTEXT* context, int index, uint32_t value);
uint32_t RegGet16(CONTEXT* context, int index);
void RegSet16(CONTEXT* context, int index, uint32_t value);
uint32_t MaskBits(uint32_t value, int bits);
uint32_t ParityBit(uint32_t value);
void SetLogicFlags(CONTEXT* context, uint32_t result, int bits);
void SetAddFlags(CONTEXT* context, uint32_t a, uint32_t b, uint32_t result, int bits);
void SetSubFlags(CONTEXT* context, uint32_t a, uint32_t b, uint32_t result, int bits);

// ---- device shadow state ----
void LogOnce(uint32_t va, char kind, const char* width, const char* text);
uint32_t ShadowGet(uint32_t va);
void CompleteSubmittedFence();
bool WriteOneToClear(uint32_t va);
void ShadowWrite(uint32_t va, uint32_t value, uint32_t mask);
uint32_t DeviceRead(uint32_t va);

// ---- instruction decode ----
struct MemInsn {

  uint16_t opcode;   // primary opcode, or 0x0FB6/0x0FB7 for movzx
  int reg;           // ModRM.reg (the register operand)
  uint32_t ea;       // effective address
  uint32_t length;   // instruction length up to and including the displacement
  uint32_t imm_pos;  // offset of the immediate, when the opcode has one
  int bits;          // memory operand width: 8, 16 or 32
};

bool DecodeMemOperand(const uint8_t* p, CONTEXT* context, MemInsn* out);
bool Fail(CONTEXT* context, const char* what);

}  // namespace detail
}  // namespace mmio
