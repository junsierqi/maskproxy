#include "release_binding.hpp"

#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using namespace maskproxy::owner;
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
// Generated independently by Python hashlib/struct, not the product encoder.
constexpr std::string_view golden =
    "4d504f574e455252454c4541534501004d504f574e4552494e5354414c4c0101000102030405060708090a0b"
    "0c0d0e0f101112131415161718191a1b1c1d1e1f010600000000000550000000010000000200000003000000"
    "04000000050000000807060504030201000102030405060708090a0b0c0d0e0f080706050403020110111213"
    "1415161718191a1b1c1d1e1f0807060504030201202122232425262728292a2b2c2d2e2fdb881863d96686c1"
    "d5f027b4b5ae28fec42e0a2611d4cf61315ff46c05711e180807060504030201303132333435363738393a3b"
    "3c3d3e3f0807060504030201404142434445464748494a4b4c4d4e4f08070605040302015051525354555657"
    "58595a5b5c5d5e5fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf01000100"
    "000000000000000000000000d1222ea31ff16a70443f1959b586d5d1d2a53270cdcf99e7923a435fb5098387";
static_assert(golden.size() == release_binding_size * 2);
std::array<StorageObjectIdentity*, 6> identities(ReleaseBindingData& d) {
  return {&d.installation.root, &d.installation.state, &d.installation.receipt,
          &d.release,           &d.image.directory,    &d.image.file};
}
ReleaseBindingData sample() {
  ReleaseBindingData d{};
  for (std::size_t i = 0; i < d.installation.nonce.size(); ++i) {
    d.installation.nonce[i] = static_cast<BYTE>(i);
    d.image.digest[i] = static_cast<BYTE>(0xa0 + i);
  }
  // Explicit synthetic canonical SID bytes, never an installed service claim.
  d.installation.service_sid = {1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 1, 0, 0, 0,
                                2, 0, 0, 0, 3, 0, 0, 0, 4,  0, 0, 0, 5, 0, 0, 0};
  auto ids = identities(d);
  for (std::size_t i = 0; i < ids.size(); ++i) {
    ids[i]->volume = 0x0102030405060708ULL;
    for (std::size_t j = 0; j < ids[i]->file.size(); ++j)
      ids[i]->file[j] = static_cast<BYTE>(i * 16 + j);
  }
  d.image.bytes = 65537;
  return d;
}
ReleaseBindingBytes expected() {
  ReleaseBindingBytes result{};
  const auto nibble = [](char c) { return static_cast<BYTE>(c <= '9' ? c - '0' : c - 'a' + 10); };
  for (std::size_t i = 0; i < result.size(); ++i)
    result[i] = static_cast<BYTE>((nibble(golden[i * 2]) << 4) | nibble(golden[i * 2 + 1]));
  return result;
}
// An attacker can recompute these public checksums. Semantic tests deliberately
// do so to reach the real field checks; this is not an authentication primitive.
void hash(BYTE* bytes, DWORD size, BYTE* output) {
  DWORD count = 32;
  check(CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, bytes, size, output, &count) &&
            count == 32,
        "Native fixture SHA256");
}
void rehash(ReleaseBindingBytes& bytes, bool inner = true) {
  if (inner)
    hash(bytes.data() + 16, 152, bytes.data() + 16 + 152);
  hash(bytes.data(), 320, bytes.data() + 320);
}
struct Fixture {
  unsigned positives = 0, refusals = 0, semantic = 0, encode_refusals = 0;
  const ReleaseBindingData data = sample();
  const ReleaseBindingBytes bytes = expected();
  void refuse(std::span<const BYTE> input, bool rehashed = false) {
    auto untouched = data;
    check(decode_release_binding(input, untouched) == ERROR_INVALID_DATA && untouched == data,
          "Decode refusal must preserve output");
    ++refusals;
    if (rehashed)
      ++semantic;
  }
  void encode_refuse(const ReleaseBindingData& invalid) {
    ReleaseBindingBytes output{};
    output.fill(0x5a);
    const auto before = output;
    check(encode_release_binding(invalid, output) == ERROR_INVALID_DATA && output == before,
          "Encode refusal must preserve output");
    ++encode_refusals;
  }
  void roundtrip(const ReleaseBindingData& value) {
    ReleaseBindingBytes output{};
    ReleaseBindingData decoded{};
    check(encode_release_binding(value, output) == ERROR_SUCCESS &&
              decode_release_binding(output, decoded) == ERROR_SUCCESS && decoded == value,
          "Valid opaque data roundtrip");
    ++positives;
  }
  void vectors() {
    ReleaseBindingBytes output{};
    check(encode_release_binding(data, output) == ERROR_SUCCESS && output == bytes,
          "Independent Python352 vector must match every encoded byte");
    ReleaseBindingData decoded{};
    check(decode_release_binding(bytes, decoded) == ERROR_SUCCESS && decoded == data,
          "Independent vector decode");
    ++positives;
    InstallationReceiptBytes receipt{};
    check(encode_installation_receipt(data.installation, receipt) == ERROR_SUCCESS &&
              std::equal(receipt.begin(), receipt.end(), bytes.begin() + 16),
          "Old184 receipt bytes unchanged");
    ++positives;
    std::array<BYTE, release_binding_size + 2> unaligned{};
    std::copy(bytes.begin(), bytes.end(), unaligned.begin() + 1);
    check(decode_release_binding({unaligned.data() + 1, release_binding_size}, decoded) ==
                  ERROR_SUCCESS &&
              decoded == data,
          "Unaligned input");
    ++positives;
    for (std::size_t length = 0; length < bytes.size(); ++length)
      refuse({bytes.data(), length});
    std::copy(bytes.begin(), bytes.end(), unaligned.begin());
    refuse(unaligned);
    refuse({unaligned.data(), release_binding_size + 1});
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      auto changed = bytes;
      changed[i] ^= 1;
      refuse(changed);
    }
  }
  void fields() {
    constexpr std::array<std::size_t, 6> offsets{96, 120, 144, 200, 224, 248};
    for (std::size_t i = 0; i < offsets.size(); ++i) {
      if (i) {
        auto changed = bytes;
        changed[offsets[i]] ^= 1;
        rehash(changed);
        refuse(changed, true);
        auto invalid = data;
        identities(invalid)[i]->volume ^= 1;
        encode_refuse(invalid);
      }
      for (std::size_t j = 0; j < i; ++j) {
        auto changed = bytes;
        std::copy_n(changed.begin() + offsets[j], 24, changed.begin() + offsets[i]);
        rehash(changed);
        refuse(changed, true);
        auto invalid = data;
        auto ids = identities(invalid);
        *ids[i] = *ids[j];
        encode_refuse(invalid);
      }
    }
    for (std::size_t i = 0; i < 16; ++i) {
      auto changed = bytes;
      changed[i] ^= 1;
      rehash(changed);
      refuse(changed, true);
    }
    for (std::size_t i = 308; i < 320; ++i) {
      auto changed = bytes;
      changed[i] = 1;
      rehash(changed);
      refuse(changed, true);
    }
    for (const DWORD size : {DWORD{0}, InstallationImage::max_bytes + 1, DWORD{MAXDWORD}}) {
      auto changed = bytes;
      for (unsigned i = 0; i < 4; ++i)
        changed[304 + i] = static_cast<BYTE>(size >> (8 * i));
      rehash(changed);
      refuse(changed, true);
      auto invalid = data;
      invalid.image.bytes = size;
      encode_refuse(invalid);
    }
    for (const std::size_t offset :
         {std::size_t{16}, std::size_t{64}, std::size_t{65}, std::size_t{71}, std::size_t{72}}) {
      auto changed = bytes;
      changed[offset] ^= 1;
      rehash(changed);
      refuse(changed, true);
    }
    auto invalid = data;
    invalid.installation.service_sid[0] = 2;
    encode_refuse(invalid);
    auto bad_inner = bytes;
    bad_inner[168] ^= 1;
    rehash(bad_inner, false);
    refuse(bad_inner, true);
    for (const DWORD size : {DWORD{1}, InstallationImage::max_bytes}) {
      auto valid = data;
      valid.image.bytes = size;
      roundtrip(valid);
    }
    auto opaque = data;
    opaque.installation.nonce.fill(0);
    opaque.image.digest.fill(0);
    std::fill(opaque.installation.service_sid.begin() + 12, opaque.installation.service_sid.end(),
              BYTE{0});
    auto ids = identities(opaque);
    for (std::size_t i = 0; i < ids.size(); ++i) {
      ids[i]->volume = 0;
      ids[i]->file.fill(0);
      ids[i]->file[0] = static_cast<BYTE>(i);
    }
    roundtrip(opaque);
    auto forged = bytes;
    forged[272] ^= 1;
    rehash(forged);
    ReleaseBindingData parsed{};
    check(decode_release_binding(forged, parsed) == ERROR_SUCCESS &&
              parsed.image.digest[0] == (data.image.digest[0] ^ 1),
          "Recomputed public checksum must not be misrepresented as authentication");
    ++positives;
  }
};
} // namespace
int main() {
  Fixture fixture;
  try {
    fixture.vectors();
    fixture.fields();
    std::cout << "release binding bytes=352 positives=" << fixture.positives
              << " decode_refusals=" << fixture.refusals
              << " rehashed_semantic_refusals=" << fixture.semantic
              << " encode_refusals=" << fixture.encode_refusals
              << "; independent Python vector exact; no persistence/authentication claim\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
