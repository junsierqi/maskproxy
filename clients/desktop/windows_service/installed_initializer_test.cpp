#include "installed_initializer.hpp"

#include <iostream>
#include <stdexcept>
#include <type_traits>

namespace {
using namespace maskproxy::owner;
static_assert(!std::is_copy_constructible_v<InstalledInitializer>);
static_assert(!std::is_move_constructible_v<InstalledInitializer>);
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
struct Fixture {
  std::array<InstalledInitializer, 9> owners;
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> service{}, system{},
      wrong_authority{}, short_sid{}, wrong_base{};
  unsigned cases = 0;

  void make_sid(std::array<BYTE, SECURITY_MAX_SID_SIZE>& output, SID_IDENTIFIER_AUTHORITY authority,
                BYTE count, DWORD first) {
    check(InitializeSid(output.data(), &authority, count) != FALSE, "Actual complete native SID");
    *GetSidSubAuthority(output.data(), 0) = first;
    for (BYTE i = 1; i < count; ++i)
      *GetSidSubAuthority(output.data(), i) = i;
    check(IsValidSid(output.data()) != FALSE, "Valid complete SID allocation");
  }
  void no_files(const InstalledInitializer& owner) {
    const auto s = owner.statistics();
    check(!owner.record() && s.service_inspections == 0 && s.service_queries == 0 &&
              s.status_queries == 0 && s.descriptor_queries == 0 && s.descriptor_frees == 0 &&
              s.directory_requests == 0 && s.directory_closes == 0 && s.issuer_token_closes == 0 &&
              s.image_hashes == 0 && s.state_crypto == 0 && s.receipt_crypto == 0 &&
              s.ancestor_attempts == 0 && !s.created_directory && !s.state_write &&
              !s.receipt_write && s.release.thread_queries == 0 && s.release.process_queries == 0 &&
              s.release.descriptor_queries == 0 && s.release.file_acquires == 0 &&
              s.release.crypto_calls == 0 && s.release.read_calls == 0 &&
              !s.release.write_attempted && !s.release.flush_attempted,
          "Refusal precedes SCM, roots, image, directory, data, crypto and publication");
  }
  void refused(InstalledInitializer& owner, DWORD error, ULONG queries) {
    check(owner.error() == error && owner.outcome() == InitializationOutcome::refused &&
              !owner.native_unknown() && !owner.write_unknown() &&
              owner.statistics().requests == 1 && owner.statistics().installer_queries == queries,
          "Known terminal business refusal and exact issuer query count");
    no_files(owner);
    check(owner.initialize_fresh(0, reinterpret_cast<SC_HANDLE>(1), service.data(), {}) ==
                  ERROR_ALREADY_INITIALIZED &&
              owner.error() == error && owner.statistics().requests == 1 &&
              owner.statistics().installer_queries == queries,
          "Refused owner cannot reenter native operations");
    check(owner.close() && owner.close() && owner.closed() && owner.close_error() == 0 &&
              !owner.native_unknown() && !owner.write_unknown() && owner.error() == error &&
              owner.outcome() == InitializationOutcome::refused &&
              owner.initialize_fresh(0, nullptr, service.data(), {}) == ERROR_ALREADY_INITIALIZED,
          "Known idempotent close preserves refusal and does not adopt borrowed handles");
    no_files(owner);
    ++cases;
  }
  void run() {
    const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    const SID_IDENTIFIER_AUTHORITY other = SECURITY_NULL_SID_AUTHORITY;
    make_sid(service, nt, 6, 80);
    make_sid(wrong_authority, other, 6, 80);
    make_sid(short_sid, nt, 5, 80);
    make_sid(wrong_base, nt, 6, 81);
    DWORD bytes = static_cast<DWORD>(system.size());
    check(CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &bytes) != FALSE,
          "Actual native SYSTEM SID");
    auto& fresh = owners[0];
    check(fresh.outcome() == InitializationOutcome::fresh && !fresh.closed() &&
              !fresh.native_unknown() && !fresh.write_unknown() && fresh.close_error() == MAXDWORD,
          "Fresh lifecycle");
    no_files(fresh);
    check(fresh.close() && fresh.close() && fresh.closed() && fresh.close_error() == 0 &&
              fresh.initialize_fresh(0, nullptr, service.data(), {}) == ERROR_ALREADY_INITIALIZED &&
              fresh.outcome() == InitializationOutcome::fresh && fresh.statistics().requests == 0 &&
              fresh.statistics().installer_queries == 0,
          "Fresh zero-resource close is terminal");
    no_files(fresh);
    ++cases;
    const std::array<PSID, 5> invalid{nullptr, system.data(), wrong_authority.data(),
                                      short_sid.data(), wrong_base.data()};
    for (std::size_t i = 0; i < invalid.size(); ++i) {
      auto& owner = owners[i + 1];
      check(owner.initialize_fresh(0, reinterpret_cast<SC_HANDLE>(1), invalid[i], {}) ==
                ERROR_INVALID_SID,
            "Invalid SID rejected before MSI");
      refused(owner, ERROR_INVALID_SID, 0);
    }
    const std::array<SC_HANDLE, 2> invalid_handles{
        nullptr, reinterpret_cast<SC_HANDLE>(INVALID_HANDLE_VALUE)};
    for (std::size_t i = 0; i < invalid_handles.size(); ++i) {
      auto& owner = owners[i + 6];
      check(owner.initialize_fresh(0, invalid_handles[i], service.data(), {}) ==
                ERROR_INVALID_HANDLE,
            "Invalid service borrow rejected before MSI");
      refused(owner, ERROR_INVALID_HANDLE, 0);
    }
    auto& session = owners[8];
    check(session.initialize_fresh(0, reinterpret_cast<SC_HANDLE>(1), service.data(), {}) ==
              ERROR_INVALID_HANDLE,
          "Actual invalid MSI session refuses before SCM and filesystem");
    refused(session, ERROR_INVALID_HANDLE, 1);
  }
};
} // namespace
int main() {
  // Keep the complete owner graph referenced through process exit on failure.
  // No mock successful MSI context and no destructor cleanup/retry.
  try {
    auto* fixture = new Fixture;
    fixture->run();
    std::cout << "installed-initializer local_cases=" << fixture->cases
              << " actual_invalid_msi=1 no_scm_or_files=1; real MSI positive remains unexecuted\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << "; retain owners; no inferred cleanup\n";
    return 1;
  }
}
