// XBE loader. Format: EV-0001/EV-0002/EV-0012; image/header layout: EV-0019
// (source_code/06_recomp/loader_memory.md).
#include "runtime/xbe_loader.h"

#include <cstdio>
#include <cstring>

#include "runtime/guest_memory.h"
#include "runtime/kernel_hle.h"
#include "runtime/log.h"

namespace xbe {
namespace {

constexpr uint32_t kHeaderFields = 0x104;
constexpr uint32_t kSectionHeaderSize = 0x38;

struct BuildKeys {
  const char* name;
  uint32_t entry_key;
  uint32_t thunk_key;
};

constexpr BuildKeys kBuilds[] = {
    {"retail", 0xA8FC57ABu, 0x5B6D40B6u},
    {"debug", 0x94859D4Bu, 0xEFB1F152u},
    {"sega", 0x40B5C16Eu, 0x2290059Du},
};

uint32_t U32(const std::vector<uint8_t>& data, size_t offset) {
  if (offset + 4 > data.size()) {
    return 0;
  }
  uint32_t value = 0;
  std::memcpy(&value, data.data() + offset, 4);
  return value;
}

uint16_t U16(const std::vector<uint8_t>& data, size_t offset) {
  if (offset + 2 > data.size()) {
    return 0;
  }
  uint16_t value = 0;
  std::memcpy(&value, data.data() + offset, 2);
  return value;
}

std::string ReadName(const std::vector<uint8_t>& data, uint32_t name_va, uint32_t base) {
  if (name_va < base) {
    return {};
  }
  const size_t offset = name_va - base;
  std::string name;
  while (offset + name.size() < data.size() && name.size() < 8) {
    const char c = static_cast<char>(data[offset + name.size()]);
    if (c == '\0') {
      break;
    }
    name.push_back(c);
  }
  return name;
}

}  // namespace

bool read(const char* path, Image& image, std::string& error) {
  FILE* file = std::fopen(path, "rb");
  if (file == nullptr) {
    error = "cannot open " + std::string(path);
    return false;
  }
  std::fseek(file, 0, SEEK_END);
  const long size = std::ftell(file);
  std::fseek(file, 0, SEEK_SET);
  if (size < static_cast<long>(kHeaderFields + 0x60)) {
    std::fclose(file);
    error = "file too small";
    return false;
  }
  image.path = path;
  image.file.resize(static_cast<size_t>(size));
  if (std::fread(image.file.data(), 1, image.file.size(), file) != image.file.size()) {
    std::fclose(file);
    error = "short read";
    return false;
  }
  std::fclose(file);

  const auto& d = image.file;
  if (std::memcmp(d.data(), "XBEH", 4) != 0) {
    error = "bad magic (expected XBEH)";
    return false;
  }

  image.base = U32(d, kHeaderFields + 0x000);
  image.size_headers = U32(d, kHeaderFields + 0x004);
  image.size_image = U32(d, kHeaderFields + 0x008);
  image.certificate_va = U32(d, kHeaderFields + 0x014);
  const uint32_t section_count = U32(d, kHeaderFields + 0x018);
  const uint32_t section_headers_va = U32(d, kHeaderFields + 0x01C);
  image.init_flags = U32(d, kHeaderFields + 0x020);
  const uint32_t entry_raw = U32(d, kHeaderFields + 0x024);
  image.tls_va = U32(d, kHeaderFields + 0x028);
  const uint32_t thunk_raw = U32(d, kHeaderFields + 0x054);

  if (image.base != 0x10000u || image.size_headers == 0 || image.size_headers > 0x10000u ||
      image.size_image == 0 || image.size_image > 0x10000000u) {
    error = "implausible XBE header";
    return false;
  }

  bool build_ok = false;
  for (const auto& build : kBuilds) {
    const uint32_t entry = entry_raw ^ build.entry_key;
    if (entry >= image.base && entry < image.base + image.size_image) {
      image.build_type = build.name;
      image.entry = entry;
      image.thunk_table_va = thunk_raw ^ build.thunk_key;
      build_ok = true;
      break;
    }
  }
  if (!build_ok) {
    error = "cannot detect XBE build/XOR keys";
    return false;
  }

  if (section_headers_va < image.base || section_headers_va >= image.base + image.size_headers ||
      section_count > 64) {
    error = "bad section table";
    return false;
  }
  const size_t sh_off = section_headers_va - image.base;
  for (uint32_t i = 0; i < section_count; ++i) {
    const size_t off = sh_off + i * kSectionHeaderSize;
    if (off + kSectionHeaderSize > d.size()) {
      error = "section header out of file";
      return false;
    }
    Section s;
    s.flags = U32(d, off + 0x00);
    s.va = U32(d, off + 0x04);
    s.vsize = U32(d, off + 0x08);
    s.raw = U32(d, off + 0x0C);
    s.raw_size = U32(d, off + 0x10);
    s.name_va = U32(d, off + 0x14);
    s.name = ReadName(d, s.name_va, image.base);
    if (s.raw_size != 0 && s.raw + s.raw_size > d.size()) {
      error = "section raw range outside file: " + s.name;
      return false;
    }
    if (static_cast<uint64_t>(s.va) + s.vsize > image.base + image.size_image) {
      error = "section virtual range outside image: " + s.name;
      return false;
    }
    image.sections.push_back(std::move(s));
  }

  if (image.tls_va != 0) {
    if (image.tls_va < image.base || image.tls_va + 0x18 > image.base + image.size_image) {
      error = "TLS directory outside image";
      return false;
    }
    const Section* tls_section = nullptr;
    for (const auto& s : image.sections) {
      if (image.tls_va >= s.va && image.tls_va < s.va + s.vsize) {
        tls_section = &s;
        break;
      }
    }
    if (tls_section == nullptr) {
      error = "TLS directory not inside any section";
      return false;
    }
    const size_t delta = image.tls_va - tls_section->va;
    if (delta + 0x18 > tls_section->raw_size) {
      error = "TLS directory not file-backed in section " + tls_section->name;
      return false;
    }
    const size_t tls_off = tls_section->raw + delta;
    image.tls.start_raw = U32(d, tls_off + 0x00);
    image.tls.end_raw = U32(d, tls_off + 0x04);
    image.tls.address_of_index = U32(d, tls_off + 0x08);
    image.tls.address_of_callbacks = U32(d, tls_off + 0x0C);
    image.tls.size_of_zero_fill = U32(d, tls_off + 0x10);
    image.tls.characteristics = U32(d, tls_off + 0x14);
  }
  return true;
}

bool map(const Image& image, std::string& error) {
  if (!guest::map_image(image.size_image)) {
    error = "cannot map image";
    return false;
  }
  auto* dst = guest::ptr<uint8_t>(image.base);

  // The XBE header shares 0x10000 with the host PE header, and guest startup
  // code reads XBE header fields (entry 0x110F4 reads 0x10108/0x10118). ntdll
  // re-validates the module NT headers on every thread creation, so before the
  // XBE header overwrites them the host NT headers are copied into the pad and
  // e_lfanew is retargeted there; only the MZ signature is kept from the PE
  // header. RVA 0x4A7000 lies in the pad, above the XBE image (ends 0x497760).
  constexpr uint32_t kRelocatedNtRva = 0x4A7000u;
  const uint32_t pe_lfanew = *reinterpret_cast<uint32_t*>(dst + 0x3C);
  bool relocated = false;
  if (pe_lfanew >= 0x40 && pe_lfanew < 0x1000 && pe_lfanew + 0x18 <= 0x1000) {
    const uint32_t opt_size = *reinterpret_cast<uint16_t*>(dst + pe_lfanew + 0x14);
    const uint32_t nt_size = 0x18 + opt_size;
    if (nt_size <= 0x400 && pe_lfanew + nt_size <= 0x1000) {
      std::memcpy(dst + kRelocatedNtRva, dst + pe_lfanew, nt_size);
      relocated = true;
    }
  }

  const uint32_t header_bytes = image.size_headers < image.file.size()
                                    ? image.size_headers
                                    : static_cast<uint32_t>(image.file.size());
  std::memcpy(dst, image.file.data(), header_bytes);
  if (relocated) {
    dst[0] = 'M';
    dst[1] = 'Z';
    *reinterpret_cast<uint32_t*>(dst + 0x3C) = kRelocatedNtRva;
  }

  for (const auto& s : image.sections) {
    if (s.raw_size == 0) {
      continue;
    }
    std::memcpy(dst + (s.va - image.base), image.file.data() + s.raw, s.raw_size);
  }
  rt::log_line("[xbe] mapped %zu sections, image %X (NT headers relocated to RVA %X)",
               image.sections.size(), image.size_image, kRelocatedNtRva);
  return true;
}

bool bind_thunks(const Image& image, std::string& error) {
  if (image.thunk_table_va == 0) {
    error = "no kernel thunk table";
    return false;
  }
  if (image.thunk_table_va < image.base ||
      image.thunk_table_va + 4 > image.base + image.size_image) {
    error = "kernel thunk table outside image";
    return false;
  }
  uint32_t table_va = image.thunk_table_va;
  uint32_t count = 0;
  for (uint32_t i = 0; i < 4096; ++i) {
    const uint32_t raw = guest::ref<uint32_t>(table_va);
    if (raw == 0) {
      break;
    }
    const uint32_t ordinal = raw & 0x7FFFFFFFu;
    hle::bind_slot(table_va, ordinal);
    table_va += 4;
    ++count;
  }
  if (count == 0) {
    error = "empty kernel thunk table";
    return false;
  }
  rt::log_line("[xbe] bound %u kernel thunks at %08X", count, image.thunk_table_va);
  return true;
}

uint32_t tls_slot_size(const Image& image) {
  const uint32_t raw = image.tls.end_raw > image.tls.start_raw
                           ? image.tls.end_raw - image.tls.start_raw
                           : 0;
  return ((image.tls.size_of_zero_fill + raw + 0xFu) & ~0xFu) + 4;
}

}  // namespace xbe
