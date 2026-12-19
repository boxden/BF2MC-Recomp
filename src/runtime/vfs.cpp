// Xbox device path -> host game directory mapping (EV-0020).
//
// XapiInitProcess (0x115xx) installs \??\D: -> \Device\CdRom0 and the utility
// drive links before the engine starts; the same names are pre-registered here
// so early opens resolve even before the guest calls IoCreateSymbolicLink.
#include "runtime/vfs.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>

#include "runtime/log.h"

namespace vfs {
namespace {

std::string g_game_root = "game";
std::string g_save_root = "saves";
std::mutex g_link_mutex;
std::map<std::string, std::string> g_links;

// Save-area directories are materialized on first guest access, not at boot:
// a player who never saves never gets a saves/ tree. The set remembers what was
// already handled so the hot resolve path stays a hash lookup.
std::mutex g_save_mutex;
std::set<std::string> g_materialized;

std::string Lower(std::string value) {
  for (char& c : value) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return value;
}

std::string NormalizeSlashes(std::string path) {
  for (char& c : path) {
    if (c == '/') {
      c = '\\';
    }
  }
  return path;
}

bool StartsWithNoCase(const std::string& text, const std::string& prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(text[i])) !=
        std::tolower(static_cast<unsigned char>(prefix[i]))) {
      return false;
    }
  }
  return true;
}

std::string JoinHost(const std::string& root, const std::vector<std::string>& parts) {
  std::string out = root;
  for (const auto& part : parts) {
    if (!out.empty() && out.back() != '\\') {
      out.push_back('\\');
    }
    out += part;
  }
  return out;
}

struct DeviceRoot {
  const char* device;
  bool writable;
  bool save_subdir;
  const char* save_name;
};

constexpr DeviceRoot kDeviceRoots[] = {
    {"\\Device\\Harddisk0\\Partition1\\TDATA", true, true, "tdata"},
    {"\\Device\\Harddisk0\\Partition1\\UDATA", true, true, "udata"},
    {"\\Device\\CdRom0", false, false, nullptr},
    {"\\Device\\Utility", true, true, "utility"},
};

constexpr char kPartitionPrefix[] = "\\Device\\Harddisk0\\Partition";

// The first open of any writable device materializes its own directory, so
// saves/ (or whatever --saves names) only appears once the guest touches the
// save area - a player who never saves never gets the tree.
void Materialize(const std::string& sub, bool disk_image = false) {
  std::string key = Lower(sub);
  if (disk_image) {
    key += "\\partition0.img";
  }
  {
    std::lock_guard<std::mutex> lock(g_save_mutex);
    if (!g_materialized.insert(key).second) {
      return;
    }
  }
  const std::string dir = sub.empty() ? g_save_root : g_save_root + "\\" + sub;
  ensure_dir_chain(dir);
  if (!disk_image) {
    return;
  }
  // Raw disk object: the config area (0x80000, EV-0022) holds the per-title
  // cache-partition table at offset 0x800; XapiInitProcess reads and rewrites it.
  const std::string disk = g_save_root + "\\partition0.img";
  if (GetFileAttributesA(disk.c_str()) == INVALID_FILE_ATTRIBUTES) {
    HANDLE file = CreateFileA(disk.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                              nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
      LARGE_INTEGER size{};
      size.QuadPart = 0x80000;
      SetFilePointerEx(file, size, nullptr, FILE_BEGIN);
      SetEndOfFile(file);
      CloseHandle(file);
    }
  }
}

// Partition<N> (EV-0022): N=0 is the raw disk object. XapiInitProcess (0x12900)
// reads the per-title cache-partition table from raw offset 0x800 and writes it
// back, so partition 0 maps to a sparse host image instead of a directory.
// Partitions 1..N are FATX volumes; their file trees live in generated dirs.
bool ResolvePartition(const std::string& path, std::string& host, bool& writable,
                      size_t& matched_len) {
  const std::string prefix = kPartitionPrefix;
  if (!StartsWithNoCase(path, prefix)) {
    return false;
  }
  size_t pos = prefix.size();
  size_t end = pos;
  while (end < path.size() && std::isdigit(static_cast<unsigned char>(path[end]))) {
    ++end;
  }
  if (end == pos || (end < path.size() && path[end] != '\\')) {
    return false;
  }
  const int index = std::atoi(path.substr(pos, end - pos).c_str());
  std::string root;
  if (index == 0) {
    Materialize("", true);
    root = g_save_root + "\\partition0.img";
  } else if (index == 1) {
    Materialize("");
    root = g_save_root;
  } else {
    const std::string sub = "partition" + std::to_string(index);
    Materialize(sub);
    root = g_save_root + "\\" + sub;
  }
  matched_len = end;
  std::string rest = path.substr(end);
  std::vector<std::string> parts;
  size_t start = 0;
  while (start < rest.size()) {
    while (start < rest.size() && rest[start] == '\\') {
      ++start;
    }
    size_t part_end = start;
    while (part_end < rest.size() && rest[part_end] != '\\') {
      ++part_end;
    }
    if (part_end == start) {
      break;
    }
    std::string part = rest.substr(start, part_end - start);
    if (part == ".") {
      // skip
    } else if (part == "..") {
      if (parts.empty()) {
        return false;
      }
      parts.pop_back();
    } else if (part.find(':') != std::string::npos) {
      return false;
    } else {
      parts.push_back(part);
    }
    start = part_end;
  }
  host = JoinHost(root, parts);
  writable = true;
  return true;
}

bool ResolveDevice(const std::string& path, std::string& host, bool& writable) {
  const DeviceRoot* best = nullptr;
  size_t best_len = 0;
  for (const auto& device : kDeviceRoots) {
    const std::string name = device.device;
    if (StartsWithNoCase(path, name) &&
        (path.size() == name.size() || path[name.size()] == '\\')) {
      if (name.size() > best_len) {
        best = &device;
        best_len = name.size();
      }
    }
  }
  {
    std::string partition_host;
    bool partition_writable = false;
    size_t partition_len = 0;
    if (ResolvePartition(path, partition_host, partition_writable, partition_len)) {
      if (partition_len > best_len) {
        host = partition_host;
        writable = partition_writable;
        return true;
      }
    }
  }
  if (best == nullptr) {
    return false;
  }
  const std::string rest = path.substr(best_len);
  std::vector<std::string> parts;
  size_t start = 0;
  while (start < rest.size()) {
    while (start < rest.size() && rest[start] == '\\') {
      ++start;
    }
    size_t end = start;
    while (end < rest.size() && rest[end] != '\\') {
      ++end;
    }
    if (end == start) {
      break;
    }
    std::string part = rest.substr(start, end - start);
    if (part == ".") {
      // skip
    } else if (part == "..") {
      if (parts.empty()) {
        return false;  // attempt to escape the mapping root
      }
      parts.pop_back();
    } else if (part.find(':') != std::string::npos) {
      return false;
    } else {
      parts.push_back(part);
    }
    start = end;
  }
  std::string root = best->writable ? g_save_root : g_game_root;
  if (best->save_subdir) {
    Materialize(best->save_name);
    root += std::string("\\") + best->save_name;
  }
  host = JoinHost(root, parts);
  // EV-0044: the engine mounts data.viv and then data2..data8.viv, stopping at
  // the first missing name (0x27874..0x27A97). This disc stores the eighth SP
  // archive as 8.viv; without the fallback the mount loop ends one archive
  // early. Read-only and limited to the exact missing name, so a real
  // data8.viv always wins.
  if (!best->writable && parts.size() == 1 && Lower(parts[0]) == "data8.viv" &&
      GetFileAttributesA(host.c_str()) == INVALID_FILE_ATTRIBUTES) {
    host = root + "\\8.viv";
  }
  writable = best->writable;
  return true;
}

}  // namespace

void set_game_root(const std::string& path) {
  g_game_root = NormalizeSlashes(path);
  std::lock_guard<std::mutex> lock(g_link_mutex);
  // Links XapiInitProcess installs (0x115xx) and the drive letters XAPI maps
  // before the engine runs; pre-registered so early opens resolve.
  g_links["\\??\\d:"] = "\\Device\\CdRom0";
  g_links["d:"] = "\\Device\\CdRom0";
  g_links["\\??\\t:"] = "\\Device\\Harddisk0\\Partition1\\TDATA";
  g_links["t:"] = "\\Device\\Harddisk0\\Partition1\\TDATA";
  g_links["\\??\\u:"] = "\\Device\\Harddisk0\\Partition1\\UDATA";
  g_links["u:"] = "\\Device\\Harddisk0\\Partition1\\UDATA";
  g_links["\\??\\x:"] = "\\Device\\Harddisk0\\Partition3";
  g_links["x:"] = "\\Device\\Harddisk0\\Partition3";
  g_links["\\??\\y:"] = "\\Device\\Harddisk0\\Partition4";
  g_links["y:"] = "\\Device\\Harddisk0\\Partition4";
  g_links["\\??\\z:"] = "\\Device\\Harddisk0\\Partition5";
  g_links["z:"] = "\\Device\\Harddisk0\\Partition5";
}

void set_save_root(const std::string& path) {
  g_save_root = NormalizeSlashes(path);
  // Nothing is created here: the save tree (root, TDATA/UDATA/cache/utility,
  // cache partitions, partition0.img) is materialized by Materialize() the first
  // time the guest resolves a path inside it. A profile save through
  // ensure_dir_chain then adds its slot directory on top.
  std::lock_guard<std::mutex> lock(g_save_mutex);
  g_materialized.clear();
}

const std::string& game_root() {
  return g_game_root;
}

const std::string& save_root() {
  return g_save_root;
}

bool add_link(const std::string& name, const std::string& target) {
  std::lock_guard<std::mutex> lock(g_link_mutex);
  g_links[Lower(NormalizeSlashes(name))] = NormalizeSlashes(target);
  return true;
}

bool remove_link(const std::string& name) {
  std::lock_guard<std::mutex> lock(g_link_mutex);
  return g_links.erase(Lower(NormalizeSlashes(name))) != 0;
}

bool lookup_link(const std::string& name, std::string& target) {
  std::string key = Lower(NormalizeSlashes(name));
  std::lock_guard<std::mutex> lock(g_link_mutex);
  auto it = g_links.find(key);
  if (it == g_links.end() && StartsWithNoCase(key, "\\??\\")) {
    it = g_links.find(key.substr(4));
  }
  if (it == g_links.end()) {
    return false;
  }
  target = it->second;
  return true;
}

std::string normalize(const std::string& guest_path) {
  std::string path = NormalizeSlashes(guest_path);
  if (StartsWithNoCase(path, "\\??\\")) {
    path.erase(0, 4);
  }
  std::lock_guard<std::mutex> lock(g_link_mutex);
  for (int pass = 0; pass < 4; ++pass) {
    bool replaced = false;
    for (const auto& link : g_links) {
      const std::string& name = link.first;
      if (StartsWithNoCase(path, name)) {
        const size_t next = name.size();
        if (path.size() == next || path[next] == '\\') {
          path = link.second + path.substr(next);
          replaced = true;
          break;
        }
      }
    }
    if (!replaced) {
      break;
    }
  }
  return path;
}

bool resolve(const std::string& guest_path, std::string& host_path, bool& writable) {
  std::string path = normalize(guest_path);
  if (!path.empty() && path[0] == '\\' && !StartsWithNoCase(path, "\\device\\")) {
    path = "\\Device\\CdRom0" + path;  // root-relative path defaults to the DVD
  }
  if (path.size() >= 2 && path[1] == ':') {
    // Drive letter relative path, e.g. "D:/file" or "T:file".
    const std::string drive = Lower(path.substr(0, 2));
    std::lock_guard<std::mutex> lock(g_link_mutex);
    auto it = g_links.find(drive);
    if (it == g_links.end()) {
      return false;
    }
    std::string target = it->second;
    std::string rest = path.substr(2);
    if (!rest.empty() && rest[0] != '\\') {
      rest.insert(rest.begin(), '\\');
    }
    path = target + rest;
  } else if (path.empty() || path[0] != '\\') {
    path = "\\Device\\CdRom0\\" + path;  // NT current directory on Xbox is D:/
  }
  return ResolveDevice(path, host_path, writable);
}

// FATX has no guest-visible directory-create API: the save tree grows because
// the title creates files whose parents do not exist yet, so the HLE has to
// materialize the chain (EV-0121; U:\132F12855037\SaveMeta.xbx opens with
// FILE_OPEN_IF and no mkdir call ever reaches the kernel). Writable save root
// only - game/ stays strictly read-only (AGENTS.md §1).
size_t ensure_dir_chain(const std::string& host_dir) {
  const std::string path = NormalizeSlashes(host_dir);
  const std::string root = g_save_root;
  if (root.empty() || !StartsWithNoCase(path, root) ||
      (path.size() > root.size() && path[root.size()] != '\\')) {
    return 0;  // not the save root, or a sibling such as "assets\udatabackup"
  }
  size_t pos = 0;
  size_t created = 0;
  while (pos < path.size()) {
    while (pos < path.size() && path[pos] == '\\') {
      ++pos;
    }
    size_t end = pos;
    while (end < path.size() && path[end] != '\\') {
      ++end;
    }
    if (end == pos) {
      break;
    }
    const std::string dir = path.substr(0, end);
    const DWORD attrs = GetFileAttributesA(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
      if (dir.size() < root.size()) {
        break;  // ancestor of the save root: the host must provide it
      }
      if (!CreateDirectoryA(dir.c_str(), nullptr)) {
        break;
      }
      ++created;
      rt::log_line("[vfs] mkdir \"%s\"", dir.c_str());
    } else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      break;  // a regular file blocks the chain; the open reports the error
    }
    pos = end;
  }
  return created;
}

uint32_t host_disposition(uint32_t nt_disposition, bool wants_write) {
  DWORD win;
  switch (nt_disposition) {
    case 0: win = CREATE_ALWAYS; break;      // FILE_SUPERSEDE
    case 1: win = OPEN_EXISTING; break;      // FILE_OPEN
    case 2: win = CREATE_NEW; break;         // FILE_CREATE
    case 3: win = OPEN_ALWAYS; break;        // FILE_OPEN_IF
    case 4: win = TRUNCATE_EXISTING; break;  // FILE_OVERWRITE
    default: win = CREATE_ALWAYS; break;     // FILE_OVERWRITE_IF
  }
  if (!wants_write &&
      (win == TRUNCATE_EXISTING || win == CREATE_ALWAYS || win == CREATE_NEW ||
       win == OPEN_ALWAYS)) {
    // EV-0130: XFindFirst/NextSaveGame opens "<slot>\\SaveMeta.xbx" with
    // GENERIC_READ + FILE_OPEN_IF while enumerating. Windows would create an
    // empty file there (and the parent chain), which then makes the real
    // XCreateSaveGame mkdir collide and its SaveMeta verification fail forever.
    // FATX only creates when the access mask allows writing.
    win = OPEN_EXISTING;
  }
  return win;
}

bool list_dir(const std::string& host_path, std::vector<std::string>& names) {
  names.clear();
  WIN32_FIND_DATAA data{};
  const std::string pattern = host_path + "\\*";
  HANDLE find = FindFirstFileA(pattern.c_str(), &data);
  if (find == INVALID_HANDLE_VALUE) {
    return false;
  }
  do {
    const char* name = data.cFileName;
    if (std::strcmp(name, ".") != 0 && std::strcmp(name, "..") != 0) {
      names.push_back(name);
    }
  } while (FindNextFileA(find, &data));
  FindClose(find);
  std::sort(names.begin(), names.end());
  return true;
}

}  // namespace vfs
