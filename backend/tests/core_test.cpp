#include "maskproxy/crypto.hpp"
#include "maskproxy/proxy_address.hpp"
#include "maskproxy/store.hpp"

#include <functional>
#include <iostream>
#include <stdexcept>

namespace {
void check(bool condition, const char* message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}
void rejects(int status, const std::function<void()>& action) {
  try {
    action();
  } catch (const maskproxy::ApiError& error) {
    check(error.status == status, "Unexpected error status");
    return;
  }
  throw std::runtime_error("Expected rejection");
}
} // namespace
int main() {
  try {
    using namespace maskproxy;
    // Independent first/last addresses specify the policy, not its mask implementation.
    constexpr std::array<std::array<std::uint32_t, 2>, 14> blocked_ipv4{{
        {0x00000000U, 0x00ffffffU},
        {0x0a000000U, 0x0affffffU},
        {0x64400000U, 0x647fffffU},
        {0x7f000000U, 0x7fffffffU},
        {0xa9fe0000U, 0xa9feffffU},
        {0xac100000U, 0xac1fffffU},
        {0xc0000000U, 0xc00000ffU},
        {0xc0000200U, 0xc00002ffU},
        {0xc0586300U, 0xc05863ffU},
        {0xc0a80000U, 0xc0a8ffffU},
        {0xc6120000U, 0xc613ffffU},
        {0xc6336400U, 0xc63364ffU},
        {0xcb007100U, 0xcb0071ffU},
        {0xe0000000U, 0xffffffffU},
    }};
    for (const auto& range : blocked_ipv4) {
      check(!allowed_ipv4_target(range[0]), "Prohibited IPv4 first address allowed");
      check(!allowed_ipv4_target(range[1]), "Prohibited IPv4 last address allowed");
      if (range[0] != 0)
        check(allowed_ipv4_target(range[0] - 1), "Public IPv4 before range rejected");
      if (range[1] != 0xffffffffU)
        check(allowed_ipv4_target(range[1] + 1), "Public IPv4 after range rejected");
    }
    for (const auto address :
         {0xc0004e18U, 0xc63363ffU, 0xc6336500U, 0xcb0070ffU, 0xcb007200U, 0x08080808U})
      check(allowed_ipv4_target(address), "Legitimate IPv4 regression rejected");
    check(!allowed_ipv4_target(0xc0000009U) && !allowed_ipv4_target(0xc000000aU),
          "Conservative protocol-assignment anycast policy changed");
    check(crypto::sha256("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA256 known vector failed");
    check(crypto::random_hex(32).size() == 64, "Random token length");
    const auto hash = crypto::hash_password("a long test password");
    check(crypto::verify_password("a long test password", hash), "Correct password rejected");
    check(!crypto::verify_password("wrong password", hash), "Incorrect password accepted");
    check(!crypto::verify_password("anything", "malformed"), "Malformed hash accepted");
    check(!crypto::constant_equal("a", "b"), "Constant comparison incorrect");
    Store store(":memory:");
    const auto alice = store.register_user("Alice@example.com", "a long test password");
    check(alice["email"] == "alice@example.com" && alice["role"] == "user",
          "Registration normalization or role incorrect");
    rejects(409, [&] { store.register_user("alice@example.com", "another long password"); });
    rejects(422, [&] { store.register_user("invalid", "a long test password"); });
    rejects(422, [&] { store.register_user("b@example.com", "short"); });
    const auto login = store.login("alice@example.com", "a long test password");
    check(store.authenticate(login.token).has_value(), "Session not authenticated");
    const auto id = std::stoll(alice["id"].get<std::string>());
    const auto device = store.create_resource(id, true, "laptop");
    rejects(404, [&] { store.delete_resource(id + 1, true, device["id"]); });
    check(store.resources(id, true).size() == 1, "Foreign deletion changed data");
    const auto credential = store.create_resource(id, false, "browser");
    check(credential["secret"].get<std::string>().size() == 64, "Credential entropy length");
    check(!store.resources(id, false)[0].contains("secret"), "Secret leaked in list");
    store.logout(login.token);
    check(!store.authenticate(login.token), "Logout did not revoke session");
    store.bootstrap_admin("admin@example.com", "admin long test password");
    const auto admin = store.login("admin@example.com", "admin long test password");
    const auto admin_id = std::stoll(admin.user["id"].get<std::string>());
    const auto session = store.login("alice@example.com", "a long test password");
    store.set_user_enabled(admin_id, alice["id"], false);
    check(!store.authenticate(session.token), "Disabled user's session survived");
    rejects(401, [&] { store.login("alice@example.com", "a long test password"); });
    rejects(409, [&] { store.set_user_enabled(admin_id, admin.user["id"], false); });
    rejects(403, [&] { store.set_user_enabled(id, admin.user["id"], false); });
    std::cout << "PASS: crypto, registration, ownership, session revocation and admin boundaries\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
  }
}
