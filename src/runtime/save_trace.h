#pragma once

namespace save_trace {

void enable(bool enabled);

// Debug acceptance run: call the engine's own XCreateSaveGame(flags=3) once the
// memory-card manager is up and log the code the engine sees. That call only
// opens "<slot>\SaveMeta.xbx" read-only, so it is safe on a live instance; the
// returned Win32 code is what FUN_00173DDD classifies as "no save yet" (3) or
// "fatal" (anything else).
void enable_probe(bool enabled);

void tick();

}  // namespace save_trace
