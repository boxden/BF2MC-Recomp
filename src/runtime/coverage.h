#pragma once

#include <windows.h>

#include <cstdint>

namespace cov {

struct Options {
	const char* entries = nullptr;
	const char* out_csv = nullptr;
	const char* report = nullptr;
};

bool enable(const Options& options);

LONG handle(EXCEPTION_POINTERS* info);

void dump();

bool active();

}
