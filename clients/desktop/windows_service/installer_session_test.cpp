#include "installer_session.hpp"

#include <msiquery.h>

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace {
using namespace maskproxy::owner;
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
struct Fixture {
  MSIHANDLE record = 0;
  bool record_close_attempted = false;
  std::array<InstallerSession, 6> owners;
  unsigned refused = 0, phase_cases = 0, data_cases = 0;
  void run() {
    static_assert(!std::is_copy_constructible_v<InstallerSession>);
    static_assert(!std::is_move_constructible_v<InstallerSession>);
    for (unsigned flags = 0; flags < 8; ++flags) {
      check(installer_context_matches((flags & 1) != 0, (flags & 2) != 0, (flags & 4) != 0,
                                      installer_action_data) == (flags == 1),
            "Only deferred non-rollback non-commit context");
      ++phase_cases;
    }
    std::wstring embedded(installer_action_data);
    embedded.push_back(L'\0');
    embedded += L"extra";
    for (const auto& data : std::array<std::wstring, 6>{
             L"", L"MaskProxyOwner/initialize/v0", L"MaskProxyOwner/initialize/v2",
             L"maskproxyowner/initialize/v1", embedded, std::wstring(128, L'x')}) {
      check(!installer_context_matches(true, false, false, data), "Exact bounded public data");
      ++data_cases;
    }
    record = MsiCreateRecord(1);
    check(record != 0 && MsiRecordSetStringW(record, 1, L"unrelated") == ERROR_SUCCESS,
          "Original non-session MSI record");
    const std::array<MSIHANDLE, 4> invalid{0, 0xffffffffUL, 0x7fffffffUL, record};
    for (std::size_t i = 0; i < invalid.size(); ++i) {
      check(owners[i].inspect(invalid[i]) != ERROR_SUCCESS &&
                owners[i].state() == InstallerSessionState::refused,
            "Actual invalid or non-session MSI handle refusal");
      check(owners[i].inspect(invalid[i]) == ERROR_ALREADY_INITIALIZED,
            "Refused entry cannot retry");
      check(owners[i].close() && owners[i].close() && owners[i].closed_tokens() == 0,
            "Invalid query acquires no tokens; explicit close idempotent");
      check(owners[i].inspect(invalid[i]) == ERROR_ALREADY_INITIALIZED,
            "Closed entry cannot retry");
      ++refused;
    }
    check(MsiRecordGetFieldCount(record) == 1 &&
              MsiRecordSetStringW(record, 1, L"still-owned") == ERROR_SUCCESS,
          "Borrowed record remains original caller ownership");
    check(owners[4].close() && owners[4].close() &&
              owners[4].inspect(record) == ERROR_ALREADY_INITIALIZED,
          "Fresh close prevents entry");
  }
  void close() {
    for (auto& owner : owners)
      check(owner.close(), "Known session owner retired");
    if (record) {
      check(!record_close_attempted, "Record close once");
      record_close_attempted = true;
      check(MsiCloseHandle(record) == ERROR_SUCCESS, "Original record closed");
      record = 0;
    }
  }
};
} // namespace

int main() {
  static Fixture fixture;
  try {
    fixture.run();
    fixture.close();
    std::cout << "Actual MSI refusals " << fixture.refused << "; phase cases "
              << fixture.phase_cases << "; data refusals " << fixture.data_cases
              << "; borrowed record closed once\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    // Bounded diagnosis: retain original owner on uncertain cleanup, never retry.
    return 1;
  }
}
