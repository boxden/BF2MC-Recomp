// Read-only index of the title's `.viv` content archives.
//
// Ported from the verified bf2mc-recomp-OLD loader (src/sys/viv_index.*): the
// disc ships every asset inside eight BIG4 archives and the title reads them
// through its own VFS, so a guest path with no host file resolves against the
// archive table of contents instead of failing.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace viv {

struct Member {
  std::filesystem::path archive;
  uint64_t offset = 0;
  uint64_t size = 0;
};

// Parses every `*.viv` below `game_dir`.  Returns the number of members
// indexed; calling it again replaces the previous index.
std::size_t build(const std::filesystem::path& game_dir, std::string& error);

// Finds the member a guest path names.  The archives keep paths relative to
// the `border\materials` root the title prepends at runtime, so a request for
// `D:\FullScreen\Blit.xps` resolves to `border\materials\FullScreen\Blit.xps`.
bool resolve(std::string_view guest_path, Member& out);

}  // namespace viv
