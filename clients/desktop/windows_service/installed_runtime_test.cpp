#include "installed_runtime.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <type_traits>

namespace {
using namespace maskproxy::owner;
static_assert(!std::is_copy_constructible_v<InstalledRuntime>);
static_assert(!std::is_move_constructible_v<InstalledRuntime>);
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}

struct Fixture {
  std::array<InstalledRuntime, 8> owners;
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> service{}, system{},
      wrong_authority{}, short_sid{}, wrong_base{};
  HANDLE initial_thread = nullptr, final_thread = nullptr, control = nullptr;
  bool control_known = false, control_close_attempted = false, control_closed = false;
  bool impersonation_attempted = false, revert_attempted = false, restored = false;
  unsigned cases = 0;

  void make_sid(std::array<BYTE, SECURITY_MAX_SID_SIZE>& output, SID_IDENTIFIER_AUTHORITY authority,
                BYTE count, DWORD first) {
    check(InitializeSid(output.data(), &authority, count) != FALSE, "Actual native test SID");
    *GetSidSubAuthority(output.data(), 0) = first;
    for (BYTE i = 1; i < count; ++i)
      *GetSidSubAuthority(output.data(), i) = i;
    check(IsValidSid(output.data()) != FALSE, "Complete native SID allocation");
  }

  void context() {
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &initial_thread);
    const DWORD error = GetLastError();
    check(!found && !initial_thread && error == ERROR_NO_TOKEN,
          "Original test operation thread is not impersonating");
    const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    const SID_IDENTIFIER_AUTHORITY other = SECURITY_NULL_SID_AUTHORITY;
    make_sid(service, nt, 6, 80);
    make_sid(wrong_authority, other, 6, 80);
    make_sid(short_sid, nt, 5, 80);
    make_sid(wrong_base, nt, 6, 81);
    DWORD count = static_cast<DWORD>(system.size());
    check(CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &count) != FALSE,
          "Actual complete SYSTEM test SID");
    const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &control);
    control_known = opened && control && control != INVALID_HANDLE_VALUE;
    check(control_known, "Independent original process-token capability");
    alignas(TOKEN_GROUPS) std::array<BYTE, 16384> groups{};
    DWORD length = 0;
    check(GetTokenInformation(control, TokenGroups, groups.data(),
                              static_cast<DWORD>(groups.size()), &length) != FALSE &&
              length >= offsetof(TOKEN_GROUPS, Groups) && length <= groups.size(),
          "Independent original group observation");
    const auto* list = reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    check(list->GroupCount <=
              (length - offsetof(TOKEN_GROUPS, Groups)) / sizeof(SID_AND_ATTRIBUTES),
          "Bounded native group entries");
    const auto base = reinterpret_cast<std::uintptr_t>(groups.data());
    for (DWORD i = 0; i < list->GroupCount; ++i) {
      const auto sid = list->Groups[i].Sid;
      const auto address = reinterpret_cast<std::uintptr_t>(sid);
      check(sid && length >= 8 && address >= base && address - base <= length - 8,
            "Original group SID within native allocation");
      const auto* raw = static_cast<const BYTE*>(sid);
      const auto bytes = 8 + sizeof(DWORD) * raw[1];
      check(raw[0] == SID_REVISION && raw[1] <= SID_MAX_SUB_AUTHORITIES &&
                bytes <= length - (address - base) && IsValidSid(sid) &&
                GetLengthSid(sid) == bytes && !EqualSid(sid, service.data()),
            "Fake service SID absent from all original groups, regardless of restriction flags");
    }
    check(control_known && !control_close_attempted,
          "Original independent token close is once-only");
    control_close_attempted = true;
    check(CloseHandle(control) != FALSE, "Original independent process-token close");
    control = nullptr;
    control_closed = true;
  }

  void no_files(const InstalledRuntime& owner) {
    const auto s = owner.statistics();
    check(s.directory_requests == 0 && s.ancestor_attempts == 0 && s.image_hashes == 0 &&
              !s.principal_context && s.runtime.descriptor_queries == 0 &&
              s.runtime.freed_descriptors == 0 && s.runtime.state_crypto == 0 &&
              s.runtime.receipt_crypto == 0 && s.runtime.state_handles == 0 &&
              s.runtime.receipt_handles == 0 && s.release.file_acquires == 0 &&
              s.release.crypto_calls == 0 && s.release.read_calls == 0 &&
              !s.release.write_attempted && !s.release.flush_attempted && !owner.record(),
          "Principal refusal precedes roots, image, directory, data, crypto and publication");
  }

  void terminal(InstalledRuntime& owner, DWORD error, ULONG closes) {
    const auto before = owner.statistics();
    check(owner.open_existing(service.data(), {}) == ERROR_ALREADY_INITIALIZED &&
              owner.error() == error &&
              owner.statistics().thread_queries == before.thread_queries &&
              owner.statistics().process_queries == before.process_queries,
          "Refusal is terminal without native reentry");
    check(owner.close() && owner.closed() && !owner.native_unknown() && owner.close_error() == 0 &&
              owner.error() == error && owner.outcome() == InstalledRuntimeOutcome::refused &&
              owner.statistics().closed_context_handles == closes,
          "Known original context close preserves business result");
    check(owner.close() && owner.statistics().closed_context_handles == closes &&
              owner.open_existing(service.data(), {}) == ERROR_ALREADY_INITIALIZED,
          "Known close is idempotent, closed owner cannot reopen");
    no_files(owner);
  }

  void run() {
    context();
    auto& fresh = owners[0];
    check(fresh.outcome() == InstalledRuntimeOutcome::fresh && !fresh.closed() &&
              !fresh.native_unknown() && fresh.close_error() == MAXDWORD && !fresh.record(),
          "Fresh publication and native status");
    check(fresh.close() && fresh.close() && fresh.closed() && fresh.close_error() == 0 &&
              fresh.outcome() == InstalledRuntimeOutcome::fresh &&
              fresh.open_existing(service.data(), {}) == ERROR_ALREADY_INITIALIZED &&
              fresh.statistics().thread_queries == 0 &&
              fresh.statistics().closed_context_handles == 0,
          "Fresh zero-resource close and reopen refusal");
    no_files(fresh);
    ++cases;

    const std::array<PSID, 5> invalid{nullptr, system.data(), wrong_authority.data(),
                                      short_sid.data(), wrong_base.data()};
    for (std::size_t i = 0; i < invalid.size(); ++i) {
      auto& owner = owners[i + 1];
      const DWORD error = owner.open_existing(invalid[i], {});
      check(error == ERROR_INVALID_SID && owner.error() == error &&
                owner.outcome() == InstalledRuntimeOutcome::refused && !owner.native_unknown() &&
                owner.statistics().thread_queries == 1 && owner.statistics().process_queries == 0,
            "Invalid complete SID refused before primary token or filesystem");
      no_files(owner);
      terminal(owner, error, 0);
      ++cases;
    }

    auto& principal = owners[6];
    const DWORD error = principal.open_existing(service.data(), {});
    check(error == ERROR_ACCESS_DENIED && principal.error() == error &&
              principal.outcome() == InstalledRuntimeOutcome::refused &&
              !principal.native_unknown() && principal.statistics().thread_queries == 1 &&
              principal.statistics().process_queries == 1 &&
              principal.statistics().group_queries <= 1,
          "Actual non-SYSTEM or missing enabled service principal refuses before filesystem");
    no_files(principal);
    terminal(principal, error, 1);
    ++cases;

    impersonation_attempted = true;
    check(ImpersonateSelf(SecurityImpersonation) != FALSE, "Actual own-thread self impersonation");
    auto& impersonated = owners[7];
    const DWORD denied = impersonated.open_existing(service.data(), {});
    check(denied == ERROR_BAD_IMPERSONATION_LEVEL && impersonated.error() == denied &&
              !impersonated.native_unknown() && impersonated.statistics().thread_queries == 1 &&
              impersonated.statistics().process_queries == 0,
          "Actual thread token refused before primary token or filesystem");
    no_files(impersonated);
    terminal(impersonated, denied, 1);
    check(restore(), "Original own thread restored with no token");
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
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &final_thread);
    const DWORD error = GetLastError();
    restored = !found && !final_thread && error == ERROR_NO_TOKEN;
    return restored;
  }
};
} // namespace

int main() {
  // Complete owners exist before APIs and remain referenced through process exit
  // on any uncertain result. No native destructor cleanup or failure retry.
  Fixture* fixture = nullptr;
  try {
    fixture = new Fixture;
    fixture->run();
    std::cout << "installed-runtime local_cases=" << fixture->cases
              << " fake_service_group_absent=1 original_context_closes=2 restored_no_token=1 "
              << "group_queries=" << fixture->owners[6].statistics().group_queries
              << " fixture_control_closed=" << fixture->control_closed
              << "; no root/image/data acquisition; SYSTEM positive binding remains unexecuted\n";
    return 0;
  } catch (const std::exception& error) {
    const bool restored = fixture && fixture->restore();
    std::cerr << error.what() << "; own_thread_restored=" << restored
              << "; retain owners, no inferred cleanup\n";
    return 1;
  }
}
