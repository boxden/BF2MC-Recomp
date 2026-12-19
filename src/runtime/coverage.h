#pragma once

#include <windows.h>

#include <cstdint>

// Guest-code execution coverage. See source_code/06_recomp/coverage.md.
namespace cov {

struct Options {
  const char* entries = nullptr;   // list of guest function entries to trap
  const char* out_csv = nullptr;   // coverage CSV written by dump()
  const char* report = nullptr;    // subset of entries whose first hit is logged
};

// Replaces the first byte of every listed entry with INT3. A trap records the hit
// and restores the original byte, so each function costs exactly one exception.
bool enable(const Options& options);

// Consumes EXCEPTION_BREAKPOINT at a trapped entry. Returns CONTINUE_EXECUTION
// when the trap was ours, CONTINUE_SEARCH otherwise.
LONG handle(EXCEPTION_POINTERS* info);

// Writes the CSV and the [cov] summary lines. Safe to call more than once.
void dump();

bool active();

}  // namespace cov
