#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Virtual filesystem for the unpacked game image (AGENTS.md: game/ is read-only).
// The guest sees Xbox device paths; they resolve onto the host directories:
//   \Device\CdRom0                      -> game root (read-only)
//   \Device\Harddisk0\Partition<N>      -> save root (writable, created on first use)
//   \Device\Harddisk0\Partition1\TDATA  -> save root/tdata (writable)
//   \Device\Harddisk0\Partition1\UDATA  -> save root/udata (writable)
// Symbolic links created by the guest (IoCreateSymbolicLink) are honoured, and
// the two links XapiInitProcess always creates are pre-registered (EV-0020).
namespace vfs {

void set_game_root(const std::string& path);
// The save root defaults to saves/ next to the unpacked game. Setting it only
// records the path: the tree is created when the guest first touches it, and a
// profile directory appears when the title saves that profile.
void set_save_root(const std::string& path);
const std::string& game_root();
const std::string& save_root();

bool add_link(const std::string& name, const std::string& target);
bool remove_link(const std::string& name);
bool lookup_link(const std::string& name, std::string& target);

// Applies symbolic links and returns the canonical device path (diagnostics).
std::string normalize(const std::string& guest_path);

// Maps a guest path onto the host. `writable` reports whether the device is
// writable; `host_path` is only meaningful when the function returns true.
bool resolve(const std::string& guest_path, std::string& host_path, bool& writable);

// Names in a host directory, without "." and ".."; sorted for determinism.
bool list_dir(const std::string& host_path, std::vector<std::string>& names);

// Creates host_dir and every missing parent, but only inside the writable save
// root; anything else (game/) is refused. Returns the number of directories
// actually created and logs each one.
size_t ensure_dir_chain(const std::string& host_dir);

// NT create disposition -> host open mode. A read-only access mask turns
// FILE_OVERWRITE(_IF) into a plain open: FATX accepts that combination, and
// 0x00185E75 opens SaveMeta.xbx with GENERIC_READ + disposition 4 to read the
// Name key, so truncating there would destroy the profile.
uint32_t host_disposition(uint32_t nt_disposition, bool wants_write);

}  // namespace vfs
