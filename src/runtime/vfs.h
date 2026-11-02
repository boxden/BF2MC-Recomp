#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vfs {

void set_game_root(const std::string& path);
void set_save_root(const std::string& path);
const std::string& game_root();

bool add_link(const std::string& name, const std::string& target);
bool remove_link(const std::string& name);
bool lookup_link(const std::string& name, std::string& target);

std::string normalize(const std::string& guest_path);

bool resolve(const std::string& guest_path, std::string& host_path, bool& writable);

bool list_dir(const std::string& host_path, std::vector<std::string>& names);

size_t ensure_dir_chain(const std::string& host_dir);

}
