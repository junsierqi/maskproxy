#include "storage_release.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <type_traits>

namespace {
using namespace maskproxy::owner;
static_assert(!std::is_copy_constructible_v<StorageRelease>);
static_assert(!std::is_move_constructible_v<StorageRelease>);
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
struct Fixture {
  StorageIdentity state;
  StorageInstallation receipt;
  InstallationImageRoot image;
  StorageRuntime runtime;
  std::array<StorageRelease, 4> releases{};
  HANDLE control = nullptr, unexpected_thread = nullptr;
  bool control_known = false, control_close = false, system = false;
  bool impersonation_attempted = false, revert_attempted = false, restored = false;
  unsigned cases = 0;
  void principal() {
    const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &control);
    control_known = opened && control && control != INVALID_HANDLE_VALUE;
    check(control_known, "Independent original process token query");
    alignas(TOKEN_USER) std::array<BYTE, 512> bytes{};
    DWORD count = 0;
    check(GetTokenInformation(control, TokenUser, bytes.data(), static_cast<DWORD>(bytes.size()),
                              &count) != FALSE &&
              count >= sizeof(TOKEN_USER) && count <= bytes.size(),
          "Independent actual token user");
    const auto sid = reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid;
    const auto base = reinterpret_cast<std::uintptr_t>(bytes.data());
    const auto address = reinterpret_cast<std::uintptr_t>(sid);
    check(sid && address >= base && address - base <= count - 8, "Native SID extent");
    const auto* raw = static_cast<const BYTE*>(sid);
    check(raw[0] == SID_REVISION && raw[1] <= SID_MAX_SUB_AUTHORITIES &&
              8 + sizeof(DWORD) * raw[1] <= count - (address - base) && IsValidSid(sid),
          "Native SID complete");
    system = IsWellKnownSid(sid, WinLocalSystemSid) != FALSE;
  }
  void empty_io(const StorageRelease& owner) {
    const auto s = owner.statistics();
    check(s.file_acquires == 0 && s.descriptor_queries == 0 && s.descriptor_frees == 0 &&
              s.crypto_calls == 0 && s.crypto_frees == 0 && s.read_calls == 0 &&
              !s.write_attempted && !s.flush_attempted && s.written_bytes == 0 &&
              !owner.created_file() && !owner.file_identity() && !owner.record(),
          "Refusal must not acquire/read/write/decrypt application file");
  }
  void fresh() {
    auto& owner = releases[0];
    check(owner.outcome() == ReleaseOutcome::fresh && !owner.closed() && !owner.native_unknown() &&
              owner.close_error() == MAXDWORD && owner.commit() == ERROR_ALREADY_INITIALIZED &&
              owner.verify() == ERROR_ALREADY_INITIALIZED,
          "Fresh state guards");
    empty_io(owner);
    check(owner.close() && owner.close() && owner.closed() &&
              owner.outcome() == ReleaseOutcome::fresh && owner.close_error() == 0 &&
              owner.statistics().closed_handles == 0,
          "Fresh idempotent native close");
    check(owner.open_existing(nullptr, runtime, nullptr) == ERROR_ALREADY_INITIALIZED &&
              owner.statistics().thread_queries == 0,
          "Closed owner cannot reopen");
    ++cases;
  }
  void refused(StorageRelease& owner, DWORD result) {
    const DWORD expected = system ? DWORD{ERROR_INVALID_DATA} : DWORD{ERROR_ACCESS_DENIED};
    check(result == expected && owner.outcome() == ReleaseOutcome::refused &&
              owner.error() == result && !owner.native_unknown(),
          "Actual primary or uninitialized-parent refusal");
    const auto before = owner.statistics();
    check(before.thread_queries == 1 && before.process_queries == 1 &&
              before.primary_system == system,
          "Actual token observations");
    empty_io(owner);
    check(owner.commit() == ERROR_ALREADY_INITIALIZED &&
              owner.verify() == ERROR_ALREADY_INITIALIZED,
          "Refusal cannot retry");
    check(owner.close() && owner.close() && owner.closed() && !owner.native_unknown() &&
              owner.close_error() == 0 && owner.error() == result &&
              owner.outcome() == ReleaseOutcome::refused && owner.statistics().closed_handles == 1,
          "Business result survives known close");
    empty_io(owner);
    ++cases;
  }
  bool restore() {
    if (!impersonation_attempted)
      return true;
    if (revert_attempted)
      return restored;
    revert_attempted = true;
    if (!RevertToSelf())
      return false;
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &unexpected_thread);
    const DWORD e = GetLastError();
    restored = !found && !unexpected_thread && e == ERROR_NO_TOKEN;
    return restored;
  }
  void impersonation() {
    impersonation_attempted = true;
    check(ImpersonateSelf(SecurityImpersonation) != FALSE, "Actual self impersonation");
    auto& owner = releases[3];
    const auto result = owner.open_existing(nullptr, runtime, nullptr);
    check(result == ERROR_BAD_IMPERSONATION_LEVEL && owner.error() == result &&
              owner.outcome() == ReleaseOutcome::refused && !owner.native_unknown() &&
              owner.statistics().thread_queries == 1 && owner.statistics().process_queries == 0,
          "Actual thread token rejected before primary/file I/O");
    empty_io(owner);
    check(owner.close() && owner.statistics().closed_handles == 1 && owner.error() == result &&
              owner.close_error() == 0,
          "Original forbidden-thread query handle close");
    check(restore(), "Own original thread restored/no token");
    ++cases;
  }
  bool retire() {
    bool closed = true;
    for (auto& owner : releases)
      closed = owner.close() && closed;
    closed = receipt.close() && state.close() && runtime.close() && image.close() && closed;
    if (control) {
      if (!control_known || control_close)
        return false;
      control_close = true;
      if (!CloseHandle(control))
        return false;
      control = nullptr;
    }
    return closed;
  }
};
} // namespace
int main() {
  Fixture fixture;
  try {
    fixture.principal();
    fixture.fresh();
    fixture.refused(fixture.releases[1],
                    fixture.releases[1].create(fixture.state, fixture.receipt, fixture.image,
                                               nullptr, nullptr));
    fixture.refused(fixture.releases[2], fixture.releases[2].open_existing(
                                             INVALID_HANDLE_VALUE, fixture.runtime, nullptr));
    fixture.impersonation();
    check(fixture.retire(), "Original local owners/control token retirement");
    std::cout << "storage release local_cases=" << fixture.cases
              << " actual_primary_system=" << fixture.system
              << " original_product_token_closes=3 control_token_close=1 restored_no_token=1"
                 " file_acquires=0 crypto_calls=0; actual SYSTEM persistence remains unexecuted\n";
    return 0;
  } catch (const std::exception& e) {
    const bool restored = fixture.restore();
    const bool closed = fixture.retire();
    std::cerr << e.what() << "; thread_restored=" << restored << "; owners_closed=" << closed
              << '\n';
    return 1;
  }
}
