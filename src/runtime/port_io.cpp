// EV-0034: x86 port I/O emulation (source_code/06_recomp/mmio.md).
#include "runtime/port_io.h"

#include <cstdint>
#include <cstdio>
#include <atomic>
#include <map>
#include <mutex>

#include "runtime/log.h"
namespace portio {
namespace {

// The D3D section writes the PCI bus number here before calling
// HalReadWritePCISpace (mov dx, 0x80c0 / mov al, bl / out dx, al at 0x36B299).
constexpr uint32_t kPciBusSelectPort = 0x80C0u;

std::mutex g_mutex;
std::map<uint16_t, uint32_t> g_ports;
std::map<uint16_t, uint32_t> g_logged;

uint32_t RegEax(CONTEXT* context, int bits) {
  return bits == 8 ? context->Eax & 0xFFu
                   : bits == 16 ? context->Eax & 0xFFFFu
                                : context->Eax;
}

void SetEax(CONTEXT* context, uint32_t value, int bits) {
  if (bits == 8) {
    context->Eax = (context->Eax & 0xFFFFFF00u) | (value & 0xFFu);
  } else if (bits == 16) {
    context->Eax = (context->Eax & 0xFFFF0000u) | (value & 0xFFFFu);
  } else {
    context->Eax = value;
  }
}

void LogPort(uint16_t port, char kind, uint32_t value) {
  const uint32_t seen = ++g_logged[port];
  if (seen > 4) {
    return;
  }
  if (port == kPciBusSelectPort) {
    rt::log_line("[port] %c %04X = %08X (PCI bus select)", kind, port, value);
  } else {
    rt::log_line("[port] %c %04X = %08X", kind, port, value);
  }
}

}  // namespace

bool handle_privileged(CONTEXT* context) {
  if (context == nullptr) {
    return false;
  }
  const uint8_t* p =
      reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(context->Eip));
  uint32_t pos = 0;
  int bits = 32;
  if (p[0] == 0x66) {  // operand-size override
    bits = 16;
    pos = 1;
  }
  const uint8_t op = p[pos];
  // EV-0035: wbinvd/invd are privileged. Guest memory is host memory, which has
  // no guest-visible cache, so flushing it is a no-op by construction; the D3D
  // library emits `mov [0x80000000], eax; wbinvd` as its DMA fence (0x36F9B4).
  if (op == 0x0F && (p[pos + 1] == 0x08 || p[pos + 1] == 0x09)) {
    static std::atomic<uint32_t> logged{0};
    if (logged.fetch_add(1) < 4) {
      rt::log_line("[port] %s at %08X: no-op (guest memory is host memory)",
                   p[pos + 1] == 0x08 ? "invd" : "wbinvd",
                   static_cast<uint32_t>(context->Eip));
    }
    context->Eip += pos + 2;
    return true;
  }
  bool is_in = false;
  bool via_dx = false;
  uint32_t port = 0;
  uint32_t length = 0;
  switch (op) {
    case 0xE4: is_in = true; port = p[pos + 1]; bits = 8; length = 2; break;
    case 0xE5: is_in = true; port = p[pos + 1]; length = 2; break;
    case 0xEC: is_in = via_dx = true; bits = 8; length = 1; break;
    case 0xED: is_in = via_dx = true; length = 1; break;
    case 0xE6: port = p[pos + 1]; bits = 8; length = 2; break;
    case 0xE7: port = p[pos + 1]; length = 2; break;
    case 0xEE: via_dx = true; bits = 8; length = 1; break;
    case 0xEF: via_dx = true; length = 1; break;
    default:
      rt::log_line("[port] unhandled privileged opcode at %08X: %02X %02X %02X %02X "
                   "%02X %02X %02X %02X",
                   static_cast<uint32_t>(context->Eip), p[0], p[1], p[2], p[3], p[4], p[5],
                   p[6], p[7]);
      return false;
  }

  std::lock_guard<std::mutex> lock(g_mutex);
  if (via_dx) {
    port = static_cast<uint16_t>(context->Edx);
  }
  if (is_in) {
    auto it = g_ports.find(static_cast<uint16_t>(port));
    const uint32_t value = it == g_ports.end() ? 0 : it->second;
    SetEax(context, value, bits);
    LogPort(static_cast<uint16_t>(port), 'R', value);
  } else {
    const uint32_t value = RegEax(context, bits);
    g_ports[static_cast<uint16_t>(port)] = value;
    LogPort(static_cast<uint16_t>(port), 'W', value);
  }
  context->Eip += pos + length;
  return true;
}

}  // namespace portio
