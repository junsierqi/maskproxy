#pragma once

#include <array>
#include <cstdint>

namespace maskproxy {
// Input is a host-order IPv4 address. Eligibility does not imply routability.
constexpr bool allowed_ipv4_target(std::uint32_t address) {
  struct Range {
    std::uint32_t network;
    std::uint32_t mask;
  };
  constexpr std::array<Range, 14> denied{{
      {0x00000000U, 0xff000000U}, // 0.0.0.0/8
      {0x0a000000U, 0xff000000U}, // 10.0.0.0/8
      {0x64400000U, 0xffc00000U}, // 100.64.0.0/10
      {0x7f000000U, 0xff000000U}, // 127.0.0.0/8
      {0xa9fe0000U, 0xffff0000U}, // 169.254.0.0/16
      {0xac100000U, 0xfff00000U}, // 172.16.0.0/12
      {0xc0000000U, 0xffffff00U}, // 192.0.0.0/24; conservative, including anycast exceptions
      {0xc0000200U, 0xffffff00U}, // 192.0.2.0/24
      {0xc0586300U, 0xffffff00U}, // 192.88.99.0/24; deprecated 6to4
      {0xc0a80000U, 0xffff0000U}, // 192.168.0.0/16
      {0xc6120000U, 0xfffe0000U}, // 198.18.0.0/15
      {0xc6336400U, 0xffffff00U}, // 198.51.100.0/24
      {0xcb007100U, 0xffffff00U}, // 203.0.113.0/24
      {0xe0000000U, 0xe0000000U}, // 224.0.0.0/3; multicast and reserved
  }};
  for (const auto& range : denied) {
    if ((address & range.mask) == range.network)
      return false;
  }
  return true;
}
} // namespace maskproxy
