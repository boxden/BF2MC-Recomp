#include "runtime/log.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace rt {
namespace {

// A CRITICAL_SECTION, not std::mutex: an armed-VEH longjmp out of a faulting guest body can
// abandon the lock while held by this thread. std::mutex then throws std::system_error
// (E06D7363, error 5) on the next same-thread lock; a CRITICAL_SECTION stays owned by the
// thread and re-enters, and EnterCriticalSection never throws.
struct LogLock {
  CRITICAL_SECTION cs;
  LogLock() { InitializeCriticalSectionAndSpinCount(&cs, 400); }
  ~LogLock() { DeleteCriticalSection(&cs); }
  LogLock(const LogLock&) = delete;
  LogLock& operator=(const LogLock&) = delete;
};

LogLock& log_lock() {
  static LogLock lock;
  return lock;
}

struct LockGuard {
  CRITICAL_SECTION* cs;
  explicit LockGuard(CRITICAL_SECTION* section) : cs(section) { EnterCriticalSection(cs); }
  ~LockGuard() { LeaveCriticalSection(cs); }
  LockGuard(const LockGuard&) = delete;
  LockGuard& operator=(const LockGuard&) = delete;
};

FILE* g_file = nullptr;
bool g_console = true;
std::chrono::steady_clock::time_point g_start{};

}  // namespace

void log_init(const char* path) {
  LockGuard lock(&log_lock().cs);
  if (path != nullptr && path[0] != '\0') {
    g_file = std::fopen(path, "wb");
  }
}

void log_shutdown() {
  LockGuard lock(&log_lock().cs);
  if (g_file != nullptr) {
    std::fflush(g_file);
    std::fclose(g_file);
    g_file = nullptr;
  }
}

void log_line(const char* fmt, ...) {
  // EV-9843: formatting buffers live in static storage and are filled under the
  // lock. The former ~4 KB stack frame per call was the direct cause of the
  // 0xC00000FD guard-page hit inside the CRT heap commit storm.
  LockGuard lock(&log_lock().cs);
  static char buf[2048];
  static char line[2112];
  va_list args;
  va_start(args, fmt);
  std::vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);

  const auto now = std::chrono::steady_clock::now();
  if (g_start.time_since_epoch().count() == 0) {
    g_start = now;
  }
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_start).count();
  std::snprintf(line, sizeof(line), "%s  [t=%lldms]", buf, static_cast<long long>(ms));

  if (g_console) {
    std::fputs(line, stderr);
    std::fputc('\n', stderr);
    std::fflush(stderr);
  }
  if (g_file != nullptr) {
    std::fputs(line, g_file);
    std::fputc('\n', g_file);
    std::fflush(g_file);
  }
}

}  // namespace rt
