#include "maskproxy/proxy_resolver.hpp"

#include <arpa/inet.h>
#include <netdb.h>

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace maskproxy {
namespace {
using Clock = std::chrono::steady_clock;
struct Lookup {
  std::string host;
  std::string service;
  Clock::time_point deadline;
  bool canceled = false;
  bool done = false;
  bool failed = true;
  std::vector<ResolvedTarget> result;
  std::condition_variable changed;
};

class ResolverPool {
public:
  void start() noexcept {
    for (; workers_ < threads_.size(); ++workers_) {
      try {
        // Handles remain in this process-lifetime pool; no per-request thread.
        threads_[workers_] = std::thread([this] { work(); });
      } catch (...) {
        // Keep any successfully started workers. Initialization is not retried.
        break;
      }
    }
  }

  std::vector<ResolvedTarget> resolve(const std::string& host, int port, Clock::time_point deadline,
                                      const std::atomic<bool>& stopping) {
    auto lookup = std::make_shared<Lookup>();
    lookup->host = host;
    lookup->service = std::to_string(port);
    lookup->deadline = deadline;
    std::unique_lock lock(mutex_);
    if (workers_ == 0 || pending_.size() >= 32 || stopping || Clock::now() >= deadline)
      throw std::runtime_error("Resolver unavailable");
    pending_.push_back(lookup);
    ready_.notify_one();
    while (!lookup->done) {
      if (stopping || Clock::now() >= deadline) {
        lookup->canceled = true;
        std::erase(pending_, lookup);
        throw std::runtime_error("Resolution stopped or timed out");
      }
      lookup->changed.wait_until(lock,
                                 std::min(deadline, Clock::now() + std::chrono::milliseconds(20)));
    }
    if (lookup->failed || stopping || Clock::now() >= deadline)
      throw std::runtime_error("Resolution failed or expired");
    return std::move(lookup->result);
  }

private:
  void work() {
    for (;;) {
      std::shared_ptr<Lookup> lookup;
      {
        std::unique_lock lock(mutex_);
        ready_.wait(lock, [this] { return !pending_.empty(); });
        lookup = std::move(pending_.front());
        pending_.pop_front();
        if (lookup->canceled || Clock::now() >= lookup->deadline) {
          lookup->done = true;
          lookup->changed.notify_one();
          continue;
        }
      }
      std::vector<ResolvedTarget> result;
      bool failed = true;
      try {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICSERV;
        addrinfo* raw = nullptr;
        const int status =
            ::getaddrinfo(lookup->host.c_str(), lookup->service.c_str(), &hints, &raw);
        std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(raw, freeaddrinfo);
        if (status == 0) {
          for (auto* entry = raw; entry && result.size() < 64; entry = entry->ai_next) {
            const auto length = entry->ai_family == AF_INET    ? sizeof(sockaddr_in)
                                : entry->ai_family == AF_INET6 ? sizeof(sockaddr_in6)
                                                               : 0;
            if (!entry->ai_addr || length == 0 || entry->ai_addrlen != length)
              continue;
            ResolvedTarget target;
            std::memcpy(&target.address, entry->ai_addr, length);
            target.length = static_cast<socklen_t>(length);
            result.push_back(target);
          }
          failed = result.empty();
        }
      } catch (...) {
        // Allocation/lookup failures affect this job, never destroy a pool worker.
        failed = true;
      }
      {
        std::lock_guard lock(mutex_);
        if (!lookup->canceled && Clock::now() < lookup->deadline) {
          lookup->result = std::move(result);
          lookup->failed = failed;
        }
        lookup->done = true;
        lookup->changed.notify_one();
      }
    }
  }

  std::mutex mutex_;
  std::condition_variable ready_;
  std::deque<std::shared_ptr<Lookup>> pending_;
  std::array<std::thread, 4> threads_;
  std::size_t workers_ = 0;
};

ResolverPool& resolver_pool() {
  // NSS can remain blocked after caller timeout. Pool, handles and job state
  // deliberately live until process exit, with at most four running lookups.
  // This is a standalone process service, not an unloadable/restartable library.
  static auto* pool = [] {
    auto* value = new ResolverPool;
    value->start();
    return value;
  }();
  return *pool;
}
} // namespace

std::vector<ResolvedTarget> resolve_proxy_target(const std::string& host, int port,
                                                 Clock::time_point deadline,
                                                 const std::atomic<bool>& stopping) {
  if (host.empty() || host.size() > 253 || host.find('\0') != std::string::npos || port < 1 ||
      port > 65535 || stopping || Clock::now() >= deadline)
    throw std::runtime_error("Invalid or expired destination");
  ResolvedTarget target;
  sockaddr_in ipv4{};
  ipv4.sin_family = AF_INET;
  ipv4.sin_port = htons(static_cast<unsigned short>(port));
  if (::inet_pton(AF_INET, host.c_str(), &ipv4.sin_addr) == 1) {
    std::memcpy(&target.address, &ipv4, sizeof(ipv4));
    target.length = sizeof(ipv4);
    return {target};
  }
  sockaddr_in6 ipv6{};
  ipv6.sin6_family = AF_INET6;
  ipv6.sin6_port = htons(static_cast<unsigned short>(port));
  if (::inet_pton(AF_INET6, host.c_str(), &ipv6.sin6_addr) == 1) {
    std::memcpy(&target.address, &ipv6, sizeof(ipv6));
    target.length = sizeof(ipv6);
    return {target};
  }
  return resolver_pool().resolve(host, port, deadline, stopping);
}
} // namespace maskproxy
