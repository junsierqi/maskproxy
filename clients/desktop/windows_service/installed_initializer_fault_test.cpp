#include "installed_initializer.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>

void initializer_fault_configure(bool fail, bool failed_output = false);
unsigned initializer_fault_close_calls();
unsigned initializer_fault_native_closes();
unsigned initializer_fault_property_calls();
unsigned initializer_fault_mode_calls();
unsigned initializer_fault_open_calls();
unsigned initializer_fault_native_opens();
HANDLE initializer_fault_retained_output();

namespace {
using namespace maskproxy::owner;
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
struct Fixture {
  std::array<InstalledInitializer, 3> owners;
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> service{};
  HANDLE control = nullptr;
  bool control_close_attempted = false;

  bool actual_non_system() {
    HANDLE thread = nullptr;
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread);
    const DWORD error = GetLastError();
    check(!found && !thread && error == ERROR_NO_TOKEN, "No actual thread impersonation");
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &control) && control &&
              control != INVALID_HANDLE_VALUE,
          "Original independent process token");
    alignas(TOKEN_USER) std::array<BYTE, 256> bytes{};
    DWORD size = 0;
    check(GetTokenInformation(control, TokenUser, bytes.data(), static_cast<DWORD>(bytes.size()),
                              &size) &&
              size >= sizeof(TOKEN_USER) && size <= bytes.size(),
          "Actual independent primary user");
    const auto sid = reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid;
    const auto base = reinterpret_cast<std::uintptr_t>(bytes.data());
    const auto address = reinterpret_cast<std::uintptr_t>(sid);
    check(sid && address >= base && size >= 8 && address - base <= size - 8,
          "Original user SID within returned allocation");
    const auto* raw = static_cast<const BYTE*>(sid);
    const auto length = 8 + sizeof(DWORD) * raw[1];
    check(raw[0] == SID_REVISION && raw[1] <= SID_MAX_SUB_AUTHORITIES &&
              length <= size - (address - base) && IsValidSid(sid) && GetLengthSid(sid) == length,
          "Complete actual original user SID");
    const bool system = IsWellKnownSid(sid, WinLocalSystemSid) != FALSE;
    control_close_attempted = true;
    check(CloseHandle(control) != FALSE, "Original control token closed once");
    control = nullptr;
    return !system;
  }
  void no_files(const InstalledInitializer& owner) {
    const auto s = owner.statistics();
    check(s.requests == 1 && s.installer_queries == 1 && s.service_inspections == 0 &&
              s.service_queries == 0 && s.status_queries == 0 && s.descriptor_queries == 0 &&
              s.descriptor_frees == 0 && s.directory_requests == 0 && s.directory_closes == 0 &&
              s.image_hashes == 0 && s.state_crypto == 0 && s.receipt_crypto == 0 &&
              s.ancestor_attempts == 0 && !s.created_directory && !s.state_write &&
              !s.receipt_write && s.release.thread_queries == 0 && s.release.process_queries == 0 &&
              s.release.descriptor_queries == 0 && s.release.descriptor_frees == 0 &&
              s.release.file_acquires == 0 && s.release.crypto_calls == 0 &&
              s.release.crypto_frees == 0 && s.release.read_calls == 0 &&
              s.release.closed_handles == 0 && !s.release.write_attempted &&
              !s.release.flush_attempted && !owner.record(),
          "Actual nonSYSTEM refusal precedes SCM/files/image/crypto/write/publication");
  }
  void run() {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    check(InitializeSid(service.data(), &nt, 6) != FALSE,
          "Complete format-only native service SID");
    *GetSidSubAuthority(service.data(), 0) = SECURITY_SERVICE_ID_BASE_RID;
    for (BYTE i = 1; i < 6; ++i)
      *GetSidSubAuthority(service.data(), i) = i;
    for (unsigned i = 0; i < 2; ++i) {
      const bool fault = i == 1;
      const DWORD expected_close_error = fault ? ERROR_INVALID_DATA : ERROR_SUCCESS;
      initializer_fault_configure(fault);
      auto& owner = owners[i];
      check(owner.initialize_fresh(0, reinterpret_cast<SC_HANDLE>(1), service.data(), {}) ==
                    ERROR_ACCESS_DENIED &&
                owner.outcome() == InitializationOutcome::refused &&
                owner.error() == ERROR_ACCESS_DENIED && !owner.native_unknown() &&
                !owner.write_unknown() && !owner.closed() &&
                owner.statistics().issuer_token_closes == 0,
            "Real nonSYSTEM identity refuses explicit MSI-phase fixture");
      no_files(owner);
      check(initializer_fault_property_calls() == 1 && initializer_fault_mode_calls() == 3 &&
                initializer_fault_open_calls() == 1 && initializer_fault_native_opens() == 1 &&
                initializer_fault_close_calls() == 0,
            "Only explicit property/phase fixtures precede native token refusal");
      check(owner.close() == !fault && initializer_fault_close_calls() == 1 &&
                initializer_fault_native_closes() == 1,
            "Exactly one actual original token close, optional false failure report");
      check(owner.closed() == !fault && owner.native_unknown() == fault && !owner.write_unknown() &&
                owner.close_error() == expected_close_error &&
                owner.statistics().issuer_token_closes == (fault ? 0u : 1u),
            "Parent distinguishes native uncertainty from business refusal and known close");
      check(owner.close() == !fault && owner.close() == !fault &&
                owner.initialize_fresh(0, nullptr, service.data(), {}) ==
                    ERROR_ALREADY_INITIALIZED &&
                initializer_fault_close_calls() == 1 && initializer_fault_native_closes() == 1 &&
                initializer_fault_property_calls() == 1 && initializer_fault_mode_calls() == 3 &&
                owner.error() == ERROR_ACCESS_DENIED &&
                owner.outcome() == InitializationOutcome::refused,
            "Terminal close and reentry never retry the uncertain native handle");
      no_files(owner);
    }
    // Final case: never reset, adopt or close an uncertain original output.
    initializer_fault_configure(false, true);
    auto& unknown = owners[2];
    check(unknown.initialize_fresh(0, reinterpret_cast<SC_HANDLE>(1), service.data(), {}) ==
                  ERROR_GEN_FAILURE &&
              unknown.outcome() == InitializationOutcome::refused &&
              unknown.error() == ERROR_GEN_FAILURE && unknown.native_unknown() &&
              !unknown.write_unknown() && !unknown.closed() && unknown.close_error() == MAXDWORD &&
              unknown.statistics().issuer_token_closes == 0,
          "Failure with native token output propagates parent uncertainty before filesystem");
    no_files(unknown);
    const HANDLE original = initializer_fault_retained_output();
    DWORD flags = 0;
    check(original && original != INVALID_HANDLE_VALUE && GetHandleInformation(original, &flags),
          "Actual original returned token handle remains live before refused close");
    check(!unknown.close() && !unknown.close() &&
              unknown.initialize_fresh(0, nullptr, service.data(), {}) ==
                  ERROR_ALREADY_INITIALIZED &&
              initializer_fault_close_calls() == 0 && initializer_fault_native_closes() == 0 &&
              initializer_fault_open_calls() == 1 && initializer_fault_native_opens() == 1 &&
              initializer_fault_property_calls() == 1 && initializer_fault_mode_calls() == 3 &&
              unknown.native_unknown() && !unknown.closed() && !unknown.write_unknown() &&
              unknown.close_error() == MAXDWORD && unknown.error() == ERROR_GEN_FAILURE &&
              unknown.statistics().issuer_token_closes == 0,
          "Uncertain acquisition blocks all close/reentry and keeps original error and counters");
    check(initializer_fault_retained_output() == original && GetHandleInformation(original, &flags),
          "Same original token output remains live after refusal; retained until process exit");
    no_files(unknown);
  }
};
} // namespace

int main() {
  // Complete graphs survive to process exit, including on failed assertions.
  try {
    auto* fixture = new Fixture;
    if (!fixture->actual_non_system()) {
      std::cout << "SKIP: requires actual nonSYSTEM primary token; control closed\n";
      return 77;
    }
    fixture->run();
    std::cout
        << "initializer-issuer-close cases=3 actual_native_closes=2 retained_unknown_outputs=1 "
           "original_output_live_before_after=1 no_files=1 "
           "explicit_msi_phase_fixture=1 not_real_msi_acceptance=1\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << "; retain owners; no native close retry\n";
    return 1;
  }
}
