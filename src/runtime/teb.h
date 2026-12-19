#pragma once

#include <cstdint>

namespace teb {

// Per-thread guest view of the fs segment. Host fields not listed here
// (fs:[0x00] SEH, fs:[0x18] TEB self, fs:[0x30] PEB, fs:[0x2C] CRT TLS) are
// never modified.
struct Context {
  uint32_t tls_base = 0;   // start of the 0x94-byte TLS block (self-pointer at +0)
  uint32_t tls_top = 0;    // fs:[0x04]
  uint32_t obj20 = 0;      // fs:[0x20] (fake block, +0x250 -> notifications object)
  uint32_t teb28 = 0;      // fs:[0x28] (fake block, +0x28 -> tls_base, +0x12C -> 0)
  uint8_t irql = 0;        // fs:[0x24], PASSIVE_LEVEL
  uint32_t saved[8] = {};
  bool installed = false;
};

// Creates the per-thread guest structures (TLS block, fs:[0x20]/[0x28] backing).
// Must be called with the host TEB active.
Context* create(uint32_t tls_size);

// Writes the guest values into the current host TEB; remembers originals.
void install(Context* ctx);

// Restores the host TEB fields saved by install().
void restore(Context* ctx);

// Restores the host TEB for the duration of a host API call made from an HLE
// handler and re-applies the guest TEB before returning to guest code.
class HostScope {
 public:
  HostScope();
  ~HostScope();
  HostScope(const HostScope&) = delete;
  HostScope& operator=(const HostScope&) = delete;

 private:
  Context* ctx_ = nullptr;
  bool active_ = false;
};

// Re-applies the guest TEB before a call from an HLE handler back into guest
// code, and restores the host TEB afterwards. Guest code that dereferences
// fs:[0x20] (the CRT/notification object) faults on the host PID without it.
class GuestScope {
 public:
  GuestScope();
  ~GuestScope();
  GuestScope(const GuestScope&) = delete;
  GuestScope& operator=(const GuestScope&) = delete;

 private:
  Context* ctx_ = nullptr;
  bool active_ = false;
};

uint8_t current_irql();
void set_irql(uint8_t value);

uint32_t current_teb_base();

}  // namespace teb
