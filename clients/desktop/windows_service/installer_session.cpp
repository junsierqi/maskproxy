#include "installer_session.hpp"

#include <msiquery.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace maskproxy::owner {
namespace {
bool system_user(HANDLE token) noexcept {
  alignas(TOKEN_USER) std::array<std::byte, 256> buffer{};
  DWORD returned = 0;
  if (!GetTokenInformation(token, TokenUser, buffer.data(), static_cast<DWORD>(buffer.size()),
                           &returned) ||
      returned < sizeof(TOKEN_USER) || returned > buffer.size())
    return false;
  const auto sid = reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid;
  const auto base = reinterpret_cast<std::uintptr_t>(buffer.data());
  const auto address = reinterpret_cast<std::uintptr_t>(sid);
  if (!sid || address < base || address - base > returned - 8)
    return false;
  const auto* bytes = reinterpret_cast<const BYTE*>(sid);
  const std::size_t size = 8 + sizeof(DWORD) * bytes[1];
  return bytes[0] == SID_REVISION && bytes[1] <= SID_MAX_SUB_AUTHORITIES &&
         size <= returned - (address - base) && IsValidSid(sid) && GetLengthSid(sid) == size &&
         IsWellKnownSid(sid, WinLocalSystemSid);
}
} // namespace

bool installer_context_matches(bool scheduled, bool rollback, bool commit,
                               std::wstring_view data) noexcept {
  return scheduled && !rollback && !commit && data == installer_action_data;
}

DWORD InstallerSession::reject(DWORD error, bool unknown) noexcept {
  state_ = unknown ? InstallerSessionState::native_unknown : InstallerSessionState::refused;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD InstallerSession::inspect(MSIHANDLE session) noexcept {
  if (state_ != InstallerSessionState::fresh || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  state_ = InstallerSessionState::refused;
  std::array<wchar_t, 128> data{};
  DWORD length = static_cast<DWORD>(data.size());
  // False GetMode results also occur for invalid handles. A supported property
  // query must succeed first; neither flags nor the public marker authenticate.
  const UINT query = MsiGetPropertyW(session, L"CustomActionData", data.data(), &length);
  if (query != ERROR_SUCCESS)
    return reject(query);
  if (length >= data.size() || data[length] != L'\0' ||
      !installer_context_matches(MsiGetMode(session, MSIRUNMODE_SCHEDULED) != FALSE,
                                 MsiGetMode(session, MSIRUNMODE_ROLLBACK) != FALSE,
                                 MsiGetMode(session, MSIRUNMODE_COMMIT) != FALSE,
                                 std::wstring_view(data.data(), length)))
    return reject(ERROR_INVALID_DATA);

  const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_.handle);
  const DWORD thread_error = GetLastError();
  if (found) {
    thread_.known = thread_.handle && thread_.handle != INVALID_HANDLE_VALUE;
    return reject(ERROR_BAD_IMPERSONATION_LEVEL, !thread_.known);
  }
  if (thread_.handle || thread_error != ERROR_NO_TOKEN)
    return reject(thread_error, thread_.handle != nullptr);
  const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &process_.handle);
  const DWORD process_error = GetLastError();
  if (!opened || !process_.handle || process_.handle == INVALID_HANDLE_VALUE)
    return reject(opened ? ERROR_INVALID_HANDLE : process_error, process_.handle != nullptr);
  process_.known = true;
  if (!system_user(process_.handle))
    return reject(ERROR_ACCESS_DENIED);
  state_ = InstallerSessionState::admitted;
  return ERROR_SUCCESS;
}

bool InstallerSession::close() noexcept {
  if (state_ == InstallerSessionState::closed)
    return true;
  if (close_attempted_ || state_ == InstallerSessionState::native_unknown)
    return false;
  close_attempted_ = true;
  for (auto* token : {&process_, &thread_}) {
    if (!token->handle)
      continue;
    if (!token->known || token->close_attempted) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    token->close_attempted = true;
    if (!CloseHandle(token->handle)) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    token->handle = nullptr;
    ++closed_tokens_;
  }
  state_ = InstallerSessionState::closed;
  return true;
}
} // namespace maskproxy::owner
