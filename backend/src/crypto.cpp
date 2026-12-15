#include "maskproxy/crypto.hpp"

#include <array>
#include <charconv>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>

#include <bcrypt.h>
#else
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

namespace maskproxy::crypto {
namespace {
constexpr int iterations = 600000;
std::string hex(const unsigned char* data, std::size_t size) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result(size * 2, '0');
  for (std::size_t i = 0; i < size; ++i) {
    result[i * 2] = digits[data[i] >> 4];
    result[i * 2 + 1] = digits[data[i] & 15];
  }
  return result;
}
#ifdef _WIN32
class Algorithm {
public:
  explicit Algorithm(ULONG flags) {
    if (BCryptOpenAlgorithmProvider(&handle_, BCRYPT_SHA256_ALGORITHM, nullptr, flags) < 0) {
      throw std::runtime_error("Cannot initialize crypto provider");
    }
  }
  ~Algorithm() { BCryptCloseAlgorithmProvider(handle_, 0); }
  Algorithm(const Algorithm&) = delete;
  Algorithm& operator=(const Algorithm&) = delete;
  BCRYPT_ALG_HANDLE get() const { return handle_; }

private:
  BCRYPT_ALG_HANDLE handle_ = nullptr;
};
#endif
std::string derive(std::string_view password, std::string_view salt) {
  std::array<unsigned char, 32> output{};
#ifdef _WIN32
  Algorithm algorithm(BCRYPT_ALG_HANDLE_HMAC_FLAG);
  if (BCryptDeriveKeyPBKDF2(
          algorithm.get(), reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
          static_cast<ULONG>(password.size()),
          reinterpret_cast<PUCHAR>(const_cast<char*>(salt.data())), static_cast<ULONG>(salt.size()),
          iterations, output.data(), static_cast<ULONG>(output.size()), 0) < 0) {
    throw std::runtime_error("Password derivation failed");
  }
#else
  if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                        reinterpret_cast<const unsigned char*>(salt.data()),
                        static_cast<int>(salt.size()), iterations, EVP_sha256(),
                        static_cast<int>(output.size()), output.data()) != 1) {
    throw std::runtime_error("Password derivation failed");
  }
#endif
  return hex(output.data(), output.size());
}
} // namespace

std::string random_hex(std::size_t bytes) {
  if (bytes == 0 || bytes > 256) {
    throw std::invalid_argument("Invalid random byte count");
  }
  std::vector<unsigned char> data(bytes);
#ifdef _WIN32
  if (BCryptGenRandom(nullptr, data.data(), static_cast<ULONG>(bytes),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
    throw std::runtime_error("OS randomness unavailable");
  }
#else
  if (RAND_bytes(data.data(), static_cast<int>(bytes)) != 1) {
    throw std::runtime_error("OS randomness unavailable");
  }
#endif
  return hex(data.data(), data.size());
}

std::string sha256(std::string_view input) {
  std::array<unsigned char, 32> output{};
#ifdef _WIN32
  Algorithm algorithm(0);
  if (BCryptHash(
          algorithm.get(), nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
          static_cast<ULONG>(input.size()), output.data(), static_cast<ULONG>(output.size())) < 0) {
    throw std::runtime_error("Hash failed");
  }
#else
  unsigned int size = 0;
  if (EVP_Digest(input.data(), input.size(), output.data(), &size, EVP_sha256(), nullptr) != 1) {
    throw std::runtime_error("Hash failed");
  }
#endif
  return hex(output.data(), output.size());
}

bool constant_equal(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) {
    return false;
  }
  unsigned char difference = 0;
  for (std::size_t i = 0; i < left.size(); ++i) {
    difference |= static_cast<unsigned char>(left[i] ^ right[i]);
  }
  return difference == 0;
}

std::string hash_password(std::string_view password) {
  const auto salt = random_hex(16);
  return "pbkdf2-sha256$600000$" + salt + "$" + derive(password, salt);
}

bool verify_password(std::string_view password, std::string_view encoded) {
  constexpr std::string_view prefix = "pbkdf2-sha256$600000$";
  if (!encoded.starts_with(prefix) || encoded.size() != prefix.size() + 32 + 1 + 64 ||
      encoded[prefix.size() + 32] != '$') {
    return false;
  }
  const auto salt = encoded.substr(prefix.size(), 32);
  return constant_equal(derive(password, salt), encoded.substr(prefix.size() + 33));
}
} // namespace maskproxy::crypto
