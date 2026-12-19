#pragma once
// Runtime diagnostics for virtual methods and untranslated guest functions (EV-0260).
//
// A reconstruction can only be installed in place when the original function is at
// least 5 bytes long, and a *virtual* method cannot be patched at all, because the
// call site is `call [vtbl + slot]`. To answer "does this method ever run?", the slot
// or the function prologue is redirected to a counting trampoline that increments a
// host counter, replays the original bytes and continues. Diagnostic only: nothing is
// installed unless the caller asks, and `restore_probes()` puts everything back.

#include <cstdint>

namespace rc {

// Rewrites `slot_va` (a vtable entry) to a trampoline that counts entries and then
// tail-jumps to the original method. Only when the slot still holds `expected_fn_va` —
// otherwise this is a different build and nothing is touched.
bool hook_vtable_slot(const char* name, uint32_t slot_va, uint32_t expected_fn_va);

// Counts entries into a directly-called function: the first `copy_len` bytes are
// replaced by a jump to a trampoline that bumps a counter, replays those bytes and
// continues at `resume_va` (which must be `va + copy_len`). The copied bytes are
// decoded first and rejected when they contain a relative branch or end in the middle
// of an instruction, so a wrong prologue length cannot corrupt the guest.
bool hook_entry(const char* name, uint32_t va, uint32_t copy_len, uint32_t resume_va);

// Installs the whole MenuManager / locale chain diagnostic; every guest address lives
// in this one function (EV-0260, EV-0261).
void install_menu_hooks();

// Puts every hooked vtable slot and patched prologue back.
void restore_probes();

// Logs `[probe] slot/entry <name> @<va> entries = N` plus the locale guard byte.
void log_probes();

}  // namespace rc
