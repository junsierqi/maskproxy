#include "service_entry.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
struct FakeApi {
  bool registration = true;
  bool pending = true;
  std::uint32_t identity_result = 0;
  std::vector<std::string> calls;
  std::vector<std::uint32_t> stop_reasons;

  bool register_status() {
    calls.emplace_back("register");
    return registration;
  }
  bool start_pending() {
    calls.emplace_back("pending");
    return pending;
  }
  std::uint32_t identity() {
    calls.emplace_back("identity");
    return identity_result;
  }
  void stopped(std::uint32_t reason) {
    calls.emplace_back("stopped");
    stop_reasons.push_back(reason);
  }
};

void check(bool condition, const char* message) {
  // Unlike assert(), these checks remain active in Release/NDEBUG builds.
  if (!condition) {
    throw std::runtime_error(message);
  }
}

void run_cases() {
  {
    FakeApi api;
    maskproxy::owner::run_entry(api, true);
    check(api.calls == std::vector<std::string>{"register", "pending", "identity", "stopped"},
          "Valid admission must finish once, without a ready state or post-stop call");
    check(api.stop_reasons == std::vector<std::uint32_t>{50},
          "Identity success must still report network unavailability");
  }
  {
    FakeApi api;
    maskproxy::owner::run_entry(api, false);
    check(api.calls == std::vector<std::string>{"register", "pending", "stopped"},
          "A foreign service name or extra argument must not enter token admission");
    check(api.stop_reasons == std::vector<std::uint32_t>{87}, "Invalid start must be explicit");
  }
  {
    FakeApi api;
    api.registration = false;
    maskproxy::owner::run_entry(api, true);
    check(api.calls == std::vector<std::string>{"register"} && api.stop_reasons.empty(),
          "Registration failure must not use an unavailable SCM context");
  }
  {
    FakeApi api;
    api.pending = false;
    maskproxy::owner::run_entry(api, true);
    check(api.calls == std::vector<std::string>{"register", "pending"} && api.stop_reasons.empty(),
          "Unknown pending report must not retry, query identity or report stopped");
  }
  for (const std::uint32_t error : {5U, 13U, 122U, 1314U}) {
    FakeApi api;
    api.identity_result = error;
    maskproxy::owner::run_entry(api, true);
    check(api.stop_reasons == std::vector<std::uint32_t>{error},
          "Denied, malformed, oversized or privilege-failed admission must retain its error");
    check(api.calls == std::vector<std::string>{"register", "pending", "identity", "stopped"},
          "Identity failure must finish once without any readiness fallback");
  }
}
} // namespace

int main() {
  try {
    run_cases();
    std::cout << "8 service entry lifecycle cases passed (explicit native adapter fixtures)\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
