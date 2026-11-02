#include "runtime/vfs.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>

#include "runtime/log.h"

namespace vfs {
namespace {

std::string g_game_root = "game";
std::string g_save_root = "assets\\udata";
std::mutex g_link_mutex;
std::map<std::string, std::string> g_links;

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

bool ResolvePartition(const std::string& path, std::string& host, bool& writable, size_t& matched_len) {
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
		root = g_save_root + "\\partition0.img";
	} else if (index == 1) {
		root = g_save_root;
	} else {
		root = g_save_root + "\\partition" + std::to_string(index);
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
		if (StartsWithNoCase(path, name) && (path.size() == name.size() || path[name.size()] == '\\')) {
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
		start = end;
	}
	std::string root = best->writable ? g_save_root : g_game_root;
	if (best->save_subdir) {
		root += std::string("\\") + best->save_name;
	}
	host = JoinHost(root, parts);
	if (!best->writable && parts.size() == 1 && Lower(parts[0]) == "data8.viv" &&
		GetFileAttributesA(host.c_str()) == INVALID_FILE_ATTRIBUTES) {
		host = root + "\\8.viv";
	}
	writable = best->writable;
	return true;
}

}

void set_game_root(const std::string& path) {
	g_game_root = NormalizeSlashes(path);
	std::lock_guard<std::mutex> lock(g_link_mutex);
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
	ensure_dir_chain(g_save_root);
	const char* subdirs[] = {"tdata", "udata", "cache", "utility"};
	for (const char* sub : subdirs) {
		ensure_dir_chain(g_save_root + "\\" + sub);
	}
	for (int index = 2; index <= 8; ++index) {
		ensure_dir_chain(g_save_root + "\\partition" + std::to_string(index));
	}
	const std::string disk = g_save_root + "\\partition0.img";
	if (GetFileAttributesA(disk.c_str()) == INVALID_FILE_ATTRIBUTES) {
		HANDLE file = CreateFileA(disk.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
								  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (file != INVALID_HANDLE_VALUE) {
			LARGE_INTEGER size{};
			size.QuadPart = 0x80000;
			SetFilePointerEx(file, size, nullptr, FILE_BEGIN);
			SetEndOfFile(file);
			CloseHandle(file);
		}
	}
}

const std::string& game_root() {
	return g_game_root;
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
		path = "\\Device\\CdRom0" + path;
	}
	if (path.size() >= 2 && path[1] == ':') {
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
		path = "\\Device\\CdRom0\\" + path;
	}
	return ResolveDevice(path, host_path, writable);
}

size_t ensure_dir_chain(const std::string& host_dir) {
	const std::string path = NormalizeSlashes(host_dir);
	const std::string root = g_save_root;
	if (root.empty() || !StartsWithNoCase(path, root) ||
		(path.size() > root.size() && path[root.size()] != '\\')) {
		return 0;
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
				break;
			}
			if (!CreateDirectoryA(dir.c_str(), nullptr)) {
				break;
			}
			++created;
			rt::log_line("[vfs] mkdir \"%s\"", dir.c_str());
		} else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
			break;
		}
		pos = end;
	}
	return created;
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

}
