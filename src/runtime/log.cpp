#include "runtime/log.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace rt {

namespace {
std::mutex g_mutex;
FILE* g_file = nullptr;
bool g_console = true;
}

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

	std::lock_guard<std::mutex> lock(g_mutex);
	if (g_console) {
		std::fputs(buf, stderr);
		std::fputc('\n', stderr);
		std::fflush(stderr);
	}
	if (g_file != nullptr) {
		std::fputs(buf, g_file);
		std::fputc('\n', g_file);
		std::fflush(g_file);
	}
}

}
