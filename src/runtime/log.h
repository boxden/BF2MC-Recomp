#pragma once

#include <cstdint>

namespace rt {

void log_init(const char* path);
void log_shutdown();

void log_line(const char* fmt, ...);

}  // namespace rt
