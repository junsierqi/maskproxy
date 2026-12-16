// Staged SCM identity boundary only. There is no installer or network executor.
#include "service_entry.hpp"

#include <windows.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace {

constexpr wchar_t service_name[] = L"MaskProxyOwner";
constexpr wchar_t service_account[] = L"NT SERVICE\\MaskProxyOwner";
std::atomic<DWORD> process_result{ERROR_NOT_SUPPORTED};

DWORD last_error() {
  const DWORD value = GetLastError();
  return value == ERROR_SUCCESS ? ERROR_INVALID_DATA : value;
}

// Verify the complete SID lies inside a successful caller-owned token buffer.
bool contained_sid(PSID sid, const std::byte* buffer, std::size_t size) {
  const auto base = reinterpret_cast<std::uintptr_t>(buffer);
  const auto address = reinterpret_cast<std::uintptr_t>(sid);
  constexpr std::size_t header = 8;
  if (address < base || size < header || address - base > size - header) {
    return false;
  }
  const auto offset = static_cast<std::size_t>(address - base);
  const auto* bytes = reinterpret_cast<const BYTE*>(sid);
  const std::size_t count = bytes[1];
  if (bytes[0] != SID_REVISION || count > SID_MAX_SUB_AUTHORITIES ||
      header + count * sizeof(DWORD) > size - offset) {
    return false;
  }
  return IsValidSid(sid) != FALSE && GetLengthSid(sid) == header + count * sizeof(DWORD);
}

DWORD identity_with_token(HANDLE token) {
  alignas(TOKEN_USER) std::array<std::byte, 256> user{};
  DWORD returned = 0;
  if (!GetTokenInformation(token, TokenUser, user.data(), static_cast<DWORD>(user.size()),
                           &returned)) {
    return last_error();
  }
  if (returned < sizeof(TOKEN_USER) || returned > user.size()) {
    return ERROR_INVALID_DATA;
  }
  const auto* value = reinterpret_cast<const TOKEN_USER*>(user.data());
  if (!contained_sid(value->User.Sid, user.data(), returned)) {
    return ERROR_INVALID_DATA;
  }
  if (!IsWellKnownSid(value->User.Sid, WinLocalSystemSid)) {
    return ERROR_ACCESS_DENIED;
  }

  alignas(SID) std::array<std::byte, SECURITY_MAX_SID_SIZE> service_sid{};
  std::array<wchar_t, 256> domain{};
  DWORD sid_size = static_cast<DWORD>(service_sid.size());
  DWORD domain_size = static_cast<DWORD>(domain.size());
  SID_NAME_USE use{};
  if (!LookupAccountNameW(nullptr, service_account, service_sid.data(), &sid_size, domain.data(),
                          &domain_size, &use)) {
    return last_error();
  }
  if (sid_size > service_sid.size() || use != SidTypeWellKnownGroup ||
      !contained_sid(service_sid.data(), service_sid.data(), sid_size)) {
    return ERROR_INVALID_DATA;
  }
  BOOL member = FALSE;
  // NULL checks the effective token and requires an enabled, non-deny-only SID.
  // The caller has first refused thread impersonation.
  if (!CheckTokenMembership(nullptr, service_sid.data(), &member)) {
    return last_error();
  }
  return member ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

DWORD current_service_identity() {
  HANDLE thread_token = nullptr;
  if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)) {
    if (!thread_token) {
      return ERROR_INVALID_DATA;
    }
    // Consume the original close once. Even a known close cannot authorize impersonation.
    return CloseHandle(thread_token) ? ERROR_ACCESS_DENIED : last_error();
  }
  const DWORD thread_error = GetLastError();
  if (thread_error != ERROR_NO_TOKEN || thread_token != nullptr) {
    return thread_error == ERROR_SUCCESS ? ERROR_INVALID_DATA : thread_error;
  }

  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return last_error();
  }
  if (!token) {
    return ERROR_INVALID_DATA;
  }
  const DWORD result = identity_with_token(token);
  // All owned token cleanup precedes STOPPED; an uncertain close never retries or admits.
  if (!CloseHandle(token)) {
    return last_error();
  }
  return result;
}

DWORD WINAPI control(DWORD code, DWORD, void*, void*) {
  return code == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

class NativeApi {
public:
  bool register_status() {
    status_ = RegisterServiceCtrlHandlerExW(service_name, control, nullptr);
    if (!status_) {
      process_result.store(last_error());
      return false;
    }
    return true;
  }

  bool start_pending() {
    SERVICE_STATUS value{};
    value.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    value.dwCurrentState = SERVICE_START_PENDING;
    value.dwCheckPoint = 1;
    value.dwWaitHint = 5000;
    // No controls while initialization is pending; no artificial progress thread.
    if (!SetServiceStatus(status_, &value)) {
      process_result.store(last_error());
      return false;
    }
    return true;
  }

  DWORD identity() { return current_service_identity(); }

  void stopped(std::uint32_t reason) {
    SERVICE_STATUS value{};
    value.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    value.dwCurrentState = SERVICE_STOPPED;
    value.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
    value.dwServiceSpecificExitCode = reason;
    process_result.store(reason);
    // Last substantive service action. Never retry a STOPPED report.
    if (!SetServiceStatus(status_, &value)) {
      process_result.store(last_error());
    }
  }

private:
  SERVICE_STATUS_HANDLE status_ = nullptr; // SCM-owned RPC context, never CloseHandle.
};

void WINAPI service_main(DWORD count, wchar_t** arguments) {
  // SCM ignores the dispatch table name for OWN_PROCESS; validate the actual start.
  const bool valid =
      count == 1 && arguments && arguments[0] && std::wstring_view(arguments[0]) == service_name;
  NativeApi api;
  maskproxy::owner::run_entry(api, valid);
}

} // namespace

int wmain(int count, wchar_t**) {
  if (count != 1) {
    return ERROR_INVALID_PARAMETER;
  }
  SERVICE_TABLE_ENTRYW table[] = {{const_cast<wchar_t*>(service_name), service_main},
                                  {nullptr, nullptr}};
  if (!StartServiceCtrlDispatcherW(table)) {
    return static_cast<int>(last_error()); // No console/debug fallback.
  }
  return static_cast<int>(process_result.load());
}
