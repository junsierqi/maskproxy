#include "storage_receipt.hpp"

#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
using namespace maskproxy::owner;

void check(bool condition, const char* message) {
  if (!condition)
    throw std::runtime_error(message);
}

InstallationReceiptData sample() {
  InstallationReceiptData value;
  for (unsigned index = 0; index < 32; ++index)
    value.nonce[index] = static_cast<BYTE>(index);
  value.service_sid = {1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 1, 0, 0, 0,
                       2, 0, 0, 0, 3, 0, 0, 0, 4,  0, 0, 0, 5, 0, 0, 0};
  value.root.volume = value.state.volume = value.receipt.volume = 0x0123456789abcdefULL;
  for (unsigned index = 0; index < 16; ++index) {
    value.root.file[index] = static_cast<BYTE>(0x20 + index);
    value.state.file[index] = static_cast<BYTE>(0x40 + index);
    value.receipt.file[index] = static_cast<BYTE>(0x60 + index);
  }
  return value;
}

// Independently generated with Python hashlib.sha256 + struct('<Q'), not
// encoded or hashed by the production component to manufacture its expectation.
InstallationReceiptBytes independent_vector() {
  constexpr char hex[] = "4d504f574e4552494e5354414c4c0101"
                         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                         "0106000000000005500000000100000002000000030000000400000005000000"
                         "efcdab8967452301202122232425262728292a2b2c2d2e2f"
                         "efcdab8967452301404142434445464748494a4b4c4d4e4f"
                         "efcdab8967452301606162636465666768696a6b6c6d6e6f"
                         "abfb2f774e77a13999b087faf5702c09bd7032a0ffe32059c6d210bf32bdbf26";
  static_assert(sizeof(hex) == installation_receipt_size * 2 + 1);
  const auto digit = [](char value) { return value <= '9' ? value - '0' : value - 'a' + 10; };
  InstallationReceiptBytes bytes{};
  for (std::size_t index = 0; index < bytes.size(); ++index)
    bytes[index] = static_cast<BYTE>((digit(hex[index * 2]) << 4) | digit(hex[index * 2 + 1]));
  return bytes;
}

void rehash(InstallationReceiptBytes& bytes) {
  DWORD size = 32;
  check(CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, bytes.data(), 152,
                              bytes.data() + 152, &size) &&
            size == 32,
        "Native fixture SHA256 must be available");
}

struct Tests {
  unsigned decoded_refusals = 0, encoded_refusals = 0, positive_cases = 0;
  InstallationReceiptData sentinel = sample();

  void reject(std::span<const BYTE> bytes) {
    auto output = sentinel;
    check(decode_installation_receipt(bytes, output) != 0 && output == sentinel,
          "Malformed receipt must not publish output");
    ++decoded_refusals;
  }

  void reject(const InstallationReceiptData& value) {
    InstallationReceiptBytes output;
    output.fill(0xa5);
    const auto original = output;
    check(encode_installation_receipt(value, output) != 0 && output == original,
          "Invalid fields must not publish encoded bytes");
    ++encoded_refusals;
  }

  void run() {
    const auto value = sample();
    const auto expected = independent_vector();
    InstallationReceiptBytes encoded{};
    check(encode_installation_receipt(value, encoded) == 0 && encoded == expected,
          "Native codec must match independent canonical bytes/digest");
    ++positive_cases;
    InstallationReceiptData decoded;
    check(decode_installation_receipt(expected, decoded) == 0 && decoded == value,
          "Decode independent canonical vector");
    ++positive_cases;
    // Unaligned received bytes must never be treated as native SID/ID structs.
    std::array<BYTE, installation_receipt_size + 1> unaligned{};
    std::copy(expected.begin(), expected.end(), unaligned.begin() + 1);
    check(decode_installation_receipt(std::span<const BYTE>(unaligned).subspan(1), decoded) == 0 &&
              decoded == value,
          "Canonical byte parsing tolerates unaligned input");
    ++positive_cases;
    for (std::size_t length = 0; length < expected.size(); ++length)
      reject(std::span<const BYTE>(expected).first(length));
    std::vector<BYTE> extra(expected.begin(), expected.end());
    extra.push_back(0);
    reject(extra);
    for (std::size_t index = 0; index < expected.size(); ++index) {
      auto changed = expected;
      changed[index] ^= 1;
      reject(changed);
    }
    // A matching public digest cannot make an invalid format/semantic claim
    // admissible. Conversely anyone can recompute it: this is not authentication.
    for (std::size_t index = 0; index < 16; ++index) {
      auto changed = expected;
      changed[index] ^= 1;
      rehash(changed);
      reject(changed);
    }
    for (std::size_t index = 48; index < 60; ++index) {
      auto changed = expected;
      changed[index] ^= 1;
      rehash(changed);
      reject(changed);
      auto invalid = value;
      invalid.service_sid[index - 48] ^= 1;
      reject(invalid);
    }
    constexpr std::array<std::size_t, 3> offsets{80, 104, 128};
    for (std::size_t destination = 0; destination < offsets.size(); ++destination) {
      for (std::size_t source = 0; source < offsets.size(); ++source) {
        if (source == destination)
          continue;
        auto changed = expected;
        std::copy_n(expected.begin() + offsets[source], 24, changed.begin() + offsets[destination]);
        rehash(changed);
        reject(changed);
        auto invalid = value;
        std::array<StorageObjectIdentity*, 3> ids{&invalid.root, &invalid.state, &invalid.receipt};
        *ids[destination] = *ids[source];
        reject(invalid);
      }
      auto changed = expected;
      changed[offsets[destination]] ^= 1; // Same file bytes, different volume.
      rehash(changed);
      reject(changed);
      auto invalid = value;
      std::array<StorageObjectIdentity*, 3> ids{&invalid.root, &invalid.state, &invalid.receipt};
      ids[destination]->volume ^= 1;
      reject(invalid);
    }
    auto opaque = value;
    opaque.nonce.fill(0);
    opaque.root.volume = opaque.state.volume = opaque.receipt.volume = 0;
    opaque.root.file.fill(0);
    opaque.state.file.fill(1);
    opaque.receipt.file.fill(2);
    check(encode_installation_receipt(opaque, encoded) == 0 &&
              decode_installation_receipt(encoded, decoded) == 0 && decoded == opaque,
          "Opaque zero-valued nonce/volume/file ID is not an authorization check");
    ++positive_cases;
    auto changed = expected;
    changed[16] ^= 1;
    rehash(changed);
    check(decode_installation_receipt(changed, decoded) == 0 && decoded.nonce != value.nonce,
          "Matching data checksum alone cannot authenticate the initializer");
    ++positive_cases;
  }
};
} // namespace

int main() {
  try {
    Tests tests;
    tests.run();
    std::cout << "Receipt codec: positives=" << tests.positive_cases
              << " decode_refusals=" << tests.decoded_refusals
              << " encode_refusals=" << tests.encoded_refusals
              << " native_SHA256_matches_independent_vector=1 persistence_or_authority=false"
              << std::endl;
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "FAIL receipt codec: " << error.what() << std::endl;
    return 1;
  }
}
