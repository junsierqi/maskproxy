// Linked only into installed_initializer_fault_test. The public MSI phase is a
// fixture; native token allocation, identity checks and close remain real.
// Selected cases alter only the reported acquisition/close status.
#include "installer_session.hpp"
#include <msiquery.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace {
bool report_failure = false;
bool report_open_failure = false;
HANDLE retained_output = nullptr;
unsigned close_calls = 0, native_closes = 0, property_calls = 0, mode_calls = 0;
unsigned open_calls = 0, native_opens = 0;
UINT WINAPI fixture_property(MSIHANDLE session, LPCWSTR name, LPWSTR output, LPDWORD count) {
  ++property_calls;
  const auto data = maskproxy::owner::installer_action_data;
  if (session != 0 || !name || std::wstring_view(name) != L"CustomActionData" || !output ||
      !count || *count <= data.size())
    return ERROR_INVALID_PARAMETER;
  std::copy(data.begin(), data.end(), output);
  output[data.size()] = L'\0';
  *count = static_cast<DWORD>(data.size());
  return ERROR_SUCCESS;
}
BOOL WINAPI fixture_mode(MSIHANDLE session, MSIRUNMODE mode) {
  ++mode_calls;
  return session == 0 && mode == MSIRUNMODE_SCHEDULED;
}
BOOL WINAPI fixture_close(HANDLE original) {
  ++close_calls;
  const BOOL result = CloseHandle(original);
  if (result)
    ++native_closes;
  if (result && report_failure) {
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
  }
  return result;
}
BOOL WINAPI fixture_open_process(HANDLE process, DWORD access, PHANDLE output) {
  ++open_calls;
  const BOOL result = OpenProcessToken(process, access, output);
  if (result)
    ++native_opens;
  if (result && report_open_failure) {
    retained_output = *output; // Borrow the original output, never adopt or close it.
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
  }
  return result;
}
} // namespace

void initializer_fault_configure(bool fail, bool failed_output) {
  report_failure = fail;
  report_open_failure = failed_output;
  retained_output = nullptr;
  close_calls = native_closes = property_calls = mode_calls = 0;
  open_calls = native_opens = 0;
}
unsigned initializer_fault_close_calls() { return close_calls; }
unsigned initializer_fault_native_closes() { return native_closes; }
unsigned initializer_fault_property_calls() { return property_calls; }
unsigned initializer_fault_mode_calls() { return mode_calls; }
unsigned initializer_fault_open_calls() { return open_calls; }
unsigned initializer_fault_native_opens() { return native_opens; }
HANDLE initializer_fault_retained_output() { return retained_output; }

// Compile the unchanged issuer body once in this test executable. Its object
// satisfies issuer symbols before the production static library is searched.
// No macro reaches the production issuer target or any other translation unit.
#define MsiGetPropertyW fixture_property
#define MsiGetMode fixture_mode
#define CloseHandle fixture_close
#define OpenProcessToken fixture_open_process
#include "installer_session.cpp"
#undef OpenProcessToken
#undef CloseHandle
#undef MsiGetMode
#undef MsiGetPropertyW
