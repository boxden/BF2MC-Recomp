// Guest TEB/TLS shim. Model and slot values: EV-0018
// (source_code/06_recomp/teb_tls.md).
#include "runtime/teb.h"

#include <windows.h>

#include <atomic>
#include <intrin.h>

#include "runtime/guest_memory.h"
#include "runtime/kernel_hle.h"
#include "runtime/log.h"

namespace teb {
namespace {

constexpr uint32_t kMaxThreads = 64;

uint32_t ReadFs(uint32_t offset) {
  return __readfsdword(offset);
}

void WriteFs(uint32_t offset, uint32_t value) {
  *reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(ReadFs(0x18) + offset)) = value;
}

void WriteFsByte(uint32_t offset, uint8_t value) {
  *reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(ReadFs(0x18) + offset)) = value;
}

Context g_contexts[kMaxThreads];
std::atomic<uint32_t> g_context_count{0};

thread_local Context* t_current = nullptr;
thread_local bool t_guest = false;

void ApplyGuest(Context* ctx) {
  WriteFs(0x04, ctx->tls_top);
  WriteFs(0x20, ctx->obj20);
  WriteFs(0x24, ctx->irql);  // ClientId.ThreadId dword; low byte is Irql
  WriteFs(0x28, ctx->teb28);
  WriteFs(0x58, 0);
}

void ApplyHost(Context* ctx) {
  WriteFs(0x04, ctx->saved[0]);
  WriteFs(0x20, ctx->saved[1]);
  WriteFs(0x24, ctx->saved[2]);
  WriteFs(0x28, ctx->saved[3]);
  WriteFs(0x58, ctx->saved[4]);
}

}  // namespace

uint32_t current_teb_base() {
  return ReadFs(0x18);
}

Context* create(uint32_t tls_size) {
  if (tls_size < 0x94) {
    tls_size = 0x94;
  }
  const uint32_t index = g_context_count.fetch_add(1);
  if (index >= kMaxThreads) {
    rt::log_line("[teb] thread context table exhausted");
    return nullptr;
  }
  Context* ctx = &g_contexts[index];
  ctx->tls_base = guest::alloc(tls_size, 16);
  ctx->obj20 = guest::alloc(0x400, 16);
  ctx->teb28 = guest::alloc(0x200, 16);
  if (ctx->tls_base == 0 || ctx->obj20 == 0 || ctx->teb28 == 0) {
    rt::log_line("[teb] out of guest memory");
    return nullptr;
  }
  ctx->tls_top = ctx->tls_base + tls_size;

  // 0x11CB7 writes *(TLS_BASE) = TLS_BASE + 4 before copying raw TLS data.
  guest::ref<uint32_t>(ctx->tls_base) = ctx->tls_base + 4;

  // fs:[0x20] + 0x250 -> notification object (see hle::notifications_object()).
  guest::ref<uint32_t>(ctx->obj20 + 0x250) = hle::notifications_object();

  // fs:[0x28] + 0x28 -> TLS base (0x11CD0), +0x12C -> thread id (0x11DBD).
  // The CRT uses 0x11DBD as __threadid; 0x1592CB stores it as the timer owner and
  // 0x15932D compares against it, so every thread must see a distinct id that
  // matches the one PsCreateSystemThreadEx reports (the host thread id).
  guest::ref<uint32_t>(ctx->teb28 + 0x028) = ctx->tls_base;
  guest::ref<uint32_t>(ctx->teb28 + 0x12C) = GetCurrentThreadId();
  ctx->irql = 0;
  return ctx;
}

void install(Context* ctx) {
  if (ctx == nullptr || ctx->installed) {
    return;
  }
  auto* teb = reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(current_teb_base()));
  ctx->saved[0] = teb[0x04 / 4];
  ctx->saved[1] = teb[0x20 / 4];
  ctx->saved[2] = teb[0x24 / 4];
  ctx->saved[3] = teb[0x28 / 4];
  ctx->saved[4] = teb[0x58 / 4];

  ApplyGuest(ctx);
  ctx->installed = true;
  t_current = ctx;
  t_guest = true;
}

void restore(Context* ctx) {
  if (ctx == nullptr || !ctx->installed) {
    return;
  }
  ApplyHost(ctx);
  ctx->installed = false;
  if (t_current == ctx) {
    t_current = nullptr;
    t_guest = false;
  }
}

HostScope::HostScope() {
  if (t_guest && t_current != nullptr && t_current->installed) {
    ctx_ = t_current;
    ApplyHost(ctx_);
    t_guest = false;
    active_ = true;
  }
}

HostScope::~HostScope() {
  if (active_) {
    ApplyGuest(ctx_);
    t_guest = true;
  }
}

GuestScope::GuestScope() {
  if (!t_guest && t_current != nullptr && t_current->installed) {
    ctx_ = t_current;
    ApplyGuest(ctx_);
    t_guest = true;
    active_ = true;
  }
}

GuestScope::~GuestScope() {
  if (active_) {
    ApplyHost(ctx_);
    t_guest = false;
  }
}

uint8_t current_irql() {
  if (t_current != nullptr) {
    return t_current->irql;
  }
  return static_cast<uint8_t>(ReadFs(0x24));
}

void set_irql(uint8_t value) {
  if (t_current != nullptr) {
    t_current->irql = value;
    if (t_guest) {
      WriteFsByte(0x24, value);
    }
    return;
  }
  WriteFsByte(0x24, value);
}

}  // namespace teb
