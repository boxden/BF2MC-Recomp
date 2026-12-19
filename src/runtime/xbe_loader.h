#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace xbe {

struct Section {
  std::string name;
  uint32_t flags = 0;
  uint32_t va = 0;
  uint32_t vsize = 0;
  uint32_t raw = 0;
  uint32_t raw_size = 0;
  uint32_t name_va = 0;
};

struct TlsDirectory {
  uint32_t start_raw = 0;
  uint32_t end_raw = 0;
  uint32_t address_of_index = 0;
  uint32_t address_of_callbacks = 0;
  uint32_t size_of_zero_fill = 0;
  uint32_t characteristics = 0;
};

struct Image {
  std::string path;
  std::vector<uint8_t> file;

  uint32_t base = 0;
  uint32_t size_headers = 0;
  uint32_t size_image = 0;
  uint32_t entry = 0;
  uint32_t tls_va = 0;
  uint32_t thunk_table_va = 0;
  uint32_t thunk_count = 0;
  uint32_t certificate_va = 0;
  uint32_t init_flags = 0;
  std::string build_type;
  std::vector<Section> sections;
  TlsDirectory tls;
};

bool read(const char* path, Image& image, std::string& error);
bool map(const Image& image, std::string& error);
bool bind_thunks(const Image& image, std::string& error);

// TLS slot size computed exactly like entry 0x110F4 (4 + aligned zero-fill).
uint32_t tls_slot_size(const Image& image);

}  // namespace xbe
