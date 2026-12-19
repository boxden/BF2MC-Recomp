#include "runtime/viv_index.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <vector>

#include "runtime/log.h"

namespace viv {
namespace {

// A `.viv` is a "BIG4" archive: a 16-byte header, a packed table of contents
// and then the members.  Every table field is big-endian, which is what makes
// the header read as garbage when it is parsed as little-endian.
//
//   +0x00  'BIG4'
//   +0x04  u32 le  total file size
//   +0x08  u32 be  member count
//   +0x0C  u32 be  table of contents byte size
//   +0x10  member count records of { u32 be offset, u32 be size, char name[] }
//
// The records are packed with no padding, so the next record starts on an
// arbitrary alignment right after the previous name's NUL.
uint32_t be32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) |
         uint32_t(p[3]);
}

uint32_t le32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
         (uint32_t(p[3]) << 24);
}

constexpr size_t kHeaderSize = 0x10;
constexpr uint32_t kMaxMembers = 8192;
constexpr uint32_t kMaxTocSize = 8u << 20;

struct Entry {
  std::string path;  // lowercase, forward slashes, no leading separator
  std::filesystem::path archive;
  uint64_t offset = 0;
  uint64_t size = 0;
};

std::mutex g_index_mutex;
std::vector<Entry> g_entries;
std::multimap<std::string, size_t> g_by_basename;

std::string lower(std::string_view text) {
  std::string out(text);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

// Lowercases, switches to forward slashes and drops the volume prefix so a
// guest path and an archive member path become comparable.
std::string normalize(std::string_view path) {
  std::string text(path);
  while (!text.empty() && text.back() == '\0') {
    text.pop_back();
  }
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    out.push_back(c == '\\' ? '/' : char(std::tolower(static_cast<unsigned char>(c))));
  }
  if (out.rfind("??/", 0) == 0) {
    out.erase(0, 3);
  } else if (out.rfind("./", 0) == 0) {
    out.erase(0, 2);
  }
  if (out.size() >= 2 && out[1] == ':') {
    out.erase(0, 2);
  }
  size_t begin = 0;
  while (begin < out.size() && out[begin] == '/') {
    ++begin;
  }
  size_t end = out.size();
  while (end > begin && out[end - 1] == '/') {
    --end;
  }
  return out.substr(begin, end - begin);
}

std::string basename_of(std::string_view path) {
  const size_t slash = path.rfind('/');
  if (slash == std::string_view::npos) {
    return std::string(path);
  }
  return std::string(path.substr(slash + 1));
}

// Reads one archive's table of contents.  A malformed archive is rejected as a
// whole so a truncated file cannot contribute bogus members.
bool load_archive(const std::filesystem::path& host, std::vector<Entry>& out,
                  std::string& error) {
  std::error_code ec;
  const uint64_t file_size = std::filesystem::file_size(host, ec);
  if (ec || file_size < kHeaderSize) {
    error = "cannot stat archive";
    return false;
  }
  std::FILE* raw = nullptr;
  if (_wfopen_s(&raw, host.wstring().c_str(), L"rb") != 0 || !raw) {
    error = "cannot open archive";
    return false;
  }
  struct closer {
    std::FILE* f;
    ~closer() {
      if (f) {
        std::fclose(f);
      }
    }
  } guard{raw};

  uint8_t header[kHeaderSize]{};
  if (std::fread(header, 1, kHeaderSize, raw) != kHeaderSize ||
      std::memcmp(header, "BIG4", 4) != 0) {
    error = "not a BIG4 archive";
    return false;
  }
  const uint32_t declared_size = le32(header + 4);
  const uint32_t count = be32(header + 8);
  const uint32_t toc_size = be32(header + 12);
  if (count == 0 || count > kMaxMembers || toc_size == 0 || toc_size > kMaxTocSize ||
      uint64_t(kHeaderSize) + toc_size > file_size) {
    error = "implausible archive header";
    return false;
  }
  if (declared_size != file_size) {
    rt::log_line("[viv] %s declares %u bytes but is %llu", host.string().c_str(),
                 declared_size, static_cast<unsigned long long>(file_size));
  }

  std::vector<uint8_t> toc(toc_size);
  if (std::fseek(raw, long(kHeaderSize), SEEK_SET) != 0 ||
      std::fread(toc.data(), 1, toc_size, raw) != toc_size) {
    error = "cannot read table of contents";
    return false;
  }

  std::vector<Entry> members;
  members.reserve(count);
  size_t p = 0;
  for (uint32_t i = 0; i < count; ++i) {
    if (p + 8 > toc_size) {
      error = "truncated table of contents";
      return false;
    }
    const uint64_t offset = be32(toc.data() + p);
    const uint64_t size = be32(toc.data() + p + 4);
    p += 8;
    const size_t name_begin = p;
    while (p < toc_size && toc[p] != 0) {
      ++p;
    }
    if (p >= toc_size) {
      error = "unterminated member name";
      return false;
    }
    const std::string_view name(reinterpret_cast<const char*>(toc.data() + name_begin),
                                p - name_begin);
    ++p;  // the NUL, which the next record starts right after
    if (name.empty() || offset + size > file_size) {
      error = "member outside the archive";
      return false;
    }
    members.push_back({normalize(name), host, offset, size});
  }
  out.insert(out.end(), members.begin(), members.end());
  return true;
}

// True when `entry` names exactly `suffix` or a path ending with it at a
// component boundary.
bool ends_with_component(std::string_view entry, std::string_view suffix) {
  if (entry.size() < suffix.size()) {
    return false;
  }
  const size_t tail = entry.size() - suffix.size();
  if (tail != 0 && entry[tail - 1] != '/') {
    return false;
  }
  return entry.compare(tail, suffix.size(), suffix) == 0;
}

}  // namespace

std::size_t build(const std::filesystem::path& game_dir, std::string& error) {
  std::vector<std::filesystem::path> archives;
  std::error_code ec;
  for (const auto& item : std::filesystem::directory_iterator(game_dir, ec)) {
    if (!item.is_regular_file(ec)) {
      continue;
    }
    if (lower(item.path().extension().string()) == ".viv") {
      archives.push_back(item.path());
    }
  }
  std::sort(archives.begin(), archives.end());

  std::vector<Entry> entries;
  for (const auto& archive : archives) {
    std::string archive_error;
    const size_t before = entries.size();
    if (!load_archive(archive, entries, archive_error)) {
      rt::log_line("[viv] %s ignored: %s", archive.string().c_str(),
                   archive_error.c_str());
      entries.resize(before);
      continue;
    }
    rt::log_line("[viv] %s indexed %zu member(s)", archive.string().c_str(),
                 entries.size() - before);
  }

  std::multimap<std::string, size_t> by_basename;
  for (size_t i = 0; i < entries.size(); ++i) {
    by_basename.emplace(basename_of(entries[i].path), i);
  }

  std::lock_guard<std::mutex> lock(g_index_mutex);
  g_entries = std::move(entries);
  g_by_basename = std::move(by_basename);
  if (g_entries.empty()) {
    error = "no usable .viv archives in " + game_dir.string();
  }
  return g_entries.size();
}

bool resolve(std::string_view guest_path, Member& out) {
  const std::string want = normalize(guest_path);
  if (want.empty()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(g_index_mutex);
  if (g_entries.empty()) {
    return false;
  }

  // The archives hold ~1800 members, so scanning the basename bucket is both
  // exact and cheap.  The deepest matching path wins so a request that names
  // the full member path is never answered by a shallower coincidence.
  const auto range = g_by_basename.equal_range(basename_of(want));
  const Entry* best = nullptr;
  size_t best_depth = 0;
  for (auto it = range.first; it != range.second; ++it) {
    const Entry& entry = g_entries[it->second];
    if (!ends_with_component(entry.path, want)) {
      continue;
    }
    const size_t depth = std::count(entry.path.begin(), entry.path.end(), '/');
    if (!best || depth > best_depth) {
      best = &entry;
      best_depth = depth;
    }
  }
  if (!best) {
    return false;
  }
  out.archive = best->archive;
  out.offset = best->offset;
  out.size = best->size;
  return true;
}

}  // namespace viv
