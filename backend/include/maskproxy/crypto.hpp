#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace maskproxy::crypto {
std::string random_hex(std::size_t bytes);
std::string sha256(std::string_view input);
std::string hash_password(std::string_view password);
bool verify_password(std::string_view password, std::string_view encoded);
bool constant_equal(std::string_view left, std::string_view right);
} // namespace maskproxy::crypto
