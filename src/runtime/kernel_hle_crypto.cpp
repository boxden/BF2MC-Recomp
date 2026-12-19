#include "runtime/kernel_hle_internal.h"

namespace hle {


void Sha1Init(Sha1& s) {
  s.h[0] = 0x67452301u;
  s.h[1] = 0xEFCDAB89u;
  s.h[2] = 0x98BADCFEu;
  s.h[3] = 0x10325476u;
  s.h[4] = 0xC3D2E1F0u;
  s.total = 0;
  s.used = 0;
}



uint32_t Rol(uint32_t v, uint32_t n) {
  return (v << n) | (v >> (32 - n));
}



void Sha1Block(Sha1& s, const uint8_t* p) {
  uint32_t w[80];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) | (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
           (static_cast<uint32_t>(p[i * 4 + 2]) << 8) | p[i * 4 + 3];
  }
  for (int i = 16; i < 80; ++i) {
    w[i] = Rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  }
  uint32_t a = s.h[0], b = s.h[1], c = s.h[2], d = s.h[3], e = s.h[4];
  for (int i = 0; i < 80; ++i) {
    uint32_t f, k;
    if (i < 20) {
      f = (b & c) | (~b & d);
      k = 0x5A827999u;
    } else if (i < 40) {
      f = b ^ c ^ d;
      k = 0x6ED9EBA1u;
    } else if (i < 60) {
      f = (b & c) | (b & d) | (c & d);
      k = 0x8F1BBCDCu;
    } else {
      f = b ^ c ^ d;
      k = 0xCA62C1D6u;
    }
    const uint32_t temp = Rol(a, 5) + f + e + k + w[i];
    e = d;
    d = c;
    c = Rol(b, 30);
    b = a;
    a = temp;
  }
  s.h[0] += a;
  s.h[1] += b;
  s.h[2] += c;
  s.h[3] += d;
  s.h[4] += e;
}



void Sha1Update(Sha1& s, const uint8_t* data, size_t size) {
  s.total += size;
  while (size > 0) {
    const size_t take = size < 64 - s.used ? size : 64 - s.used;
    std::memcpy(s.block + s.used, data, take);
    s.used += static_cast<uint32_t>(take);
    data += take;
    size -= take;
    if (s.used == 64) {
      Sha1Block(s, s.block);
      s.used = 0;
    }
  }
}



void Sha1Final(Sha1& s, uint8_t digest[20]) {
  const uint64_t bits = s.total * 8;
  const uint8_t pad = 0x80;
  Sha1Update(s, &pad, 1);
  const uint8_t zero = 0;
  while (s.used != 56) {
    Sha1Update(s, &zero, 1);
  }
  uint8_t length[8];
  for (int i = 0; i < 8; ++i) {
    length[i] = static_cast<uint8_t>(bits >> (56 - i * 8));
  }
  Sha1Update(s, length, 8);
  for (int i = 0; i < 5; ++i) {
    digest[i * 4] = static_cast<uint8_t>(s.h[i] >> 24);
    digest[i * 4 + 1] = static_cast<uint8_t>(s.h[i] >> 16);
    digest[i * 4 + 2] = static_cast<uint8_t>(s.h[i] >> 8);
    digest[i * 4 + 3] = static_cast<uint8_t>(s.h[i]);
  }
}



void __stdcall K_XcSHAInit(uint32_t context) {
  teb::HostScope host_scope;
  LogCall("XcSHAInit", context);
  std::lock_guard<std::mutex> lock(g_sha_mutex);
  Sha1Init(g_sha_contexts[context]);
}



void __stdcall K_XcSHAUpdate(uint32_t context, uint32_t input, uint32_t length) {
  teb::HostScope host_scope;
  LogCall("XcSHAUpdate", context, input, length);
  std::lock_guard<std::mutex> lock(g_sha_mutex);
  Sha1Update(g_sha_contexts[context], guest::ptr<const uint8_t>(input), length);
}



void __stdcall K_XcSHAFinal(uint32_t context, uint32_t digest) {
  teb::HostScope host_scope;
  LogCall("XcSHAFinal", context, digest);
  std::lock_guard<std::mutex> lock(g_sha_mutex);
  uint8_t out[20];
  Sha1Final(g_sha_contexts[context], out);
  std::memcpy(guest::ptr<uint8_t>(digest), out, 20);
}



void __stdcall K_XcHMAC(uint32_t key, uint32_t key_length, uint32_t input,
                        uint32_t input_length, uint32_t digest) {
  teb::HostScope host_scope;
  LogCall("XcHMAC", key, key_length, input, input_length);
  uint8_t normalized[64];
  std::memset(normalized, 0, sizeof(normalized));
  if (key_length <= 64) {
    std::memcpy(normalized, guest::ptr<const uint8_t>(key), key_length);
  } else {
    Sha1 sha;
    Sha1Init(sha);
    Sha1Update(sha, guest::ptr<const uint8_t>(key), key_length);
    uint8_t hashed[20];
    Sha1Final(sha, hashed);
    std::memcpy(normalized, hashed, 20);
  }
  uint8_t ipad[64];
  uint8_t opad[64];
  for (int i = 0; i < 64; ++i) {
    ipad[i] = static_cast<uint8_t>(normalized[i] ^ 0x36);
    opad[i] = static_cast<uint8_t>(normalized[i] ^ 0x5C);
  }
  Sha1 inner;
  Sha1Init(inner);
  Sha1Update(inner, ipad, 64);
  Sha1Update(inner, guest::ptr<const uint8_t>(input), input_length);
  uint8_t inner_digest[20];
  Sha1Final(inner, inner_digest);
  Sha1 outer;
  Sha1Init(outer);
  Sha1Update(outer, opad, 64);
  Sha1Update(outer, inner_digest, 20);
  Sha1Final(outer, guest::ptr<uint8_t>(digest));
}

// ---------------------------------------------------------------------------
// HLE: misc kernel services
// ---------------------------------------------------------------------------


}  // namespace hle
