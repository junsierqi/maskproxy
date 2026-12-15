#pragma once

#include <sys/socket.h>

#include <atomic>
#include <chrono>
#include <string>
#include <vector>

namespace maskproxy {
struct ResolvedTarget {
  sockaddr_storage address{};
  socklen_t length = 0;
};

// Caller deadlines do not cancel a running OS resolver. See docs/proxy.md.
std::vector<ResolvedTarget> resolve_proxy_target(const std::string& host, int port,
                                                 std::chrono::steady_clock::time_point deadline,
                                                 const std::atomic<bool>& stopping);
} // namespace maskproxy
