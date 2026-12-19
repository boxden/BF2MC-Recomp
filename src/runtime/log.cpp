#include "runtime/log.h"

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace rt {
namespace {

std::mutex g_mutex;
FILE* g_file = nullptr;
bool g_console = true;
std::chrono::steady_clock::time_point g_start{};

}  // namespace

void log_init(const char* path) {
  std::lock_guard<std::mutex> lock(g_mutex);
  if (path != nullptr && path[0] != '\0') {
    g_file = std::fopen(path, "wb");
  }
}

void log_shutdown() {
  std::lock_guard<std::mutex> lock(g_mutex);
  if (g_file != nullptr) {
    std::fflush(g_file);
    std::fclose(g_file);
    g_file = nullptr;
  }
}

void log_line(const char* fmt, ...) {
  char buf[2048];
  va_list args;
  va_start(args, fmt);
  std::vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);

  const auto now = std::chrono::steady_clock::now();
  if (g_start.time_since_epoch().count() == 0) {
    g_start = now;
  }
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_start).count();
  char line[2112];
  std::snprintf(line, sizeof(line), "%s  [t=%lldms]", buf, static_cast<long long>(ms));

  std::lock_guard<std::mutex> lock(g_mutex);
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
