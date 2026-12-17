#include "installed_runtime.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace maskproxy::owner {
namespace {
DWORD last_error() noexcept {
  const DWORD error = GetLastError();
  return error ? error : ERROR_INVALID_DATA;
}

bool contained_sid(PSID sid, const BYTE* buffer, DWORD size) noexcept {
  const auto base = reinterpret_cast<std::uintptr_t>(buffer);
  const auto address = reinterpret_cast<std::uintptr_t>(sid);
  if (!sid || size < 8 || address < base || address - base > size - 8)
    return false;
  const auto* bytes = static_cast<const BYTE*>(sid);
  const auto length = 8 + sizeof(DWORD) * bytes[1];
  return bytes[0] == SID_REVISION && bytes[1] <= SID_MAX_SUB_AUTHORITIES &&
         length <= size - (address - base) && IsValidSid(sid) && GetLengthSid(sid) == length;
}

bool service_sid(PSID sid) noexcept {
  constexpr std::array<BYTE, 12> prefix{1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0};
  return sid && IsValidSid(sid) && GetLengthSid(sid) == 32 &&
         std::memcmp(sid, prefix.data(), prefix.size()) == 0;
}

DWORD system_user(HANDLE token) noexcept {
  alignas(TOKEN_USER) std::array<BYTE, 256> bytes{};
  DWORD count = 0;
  if (!GetTokenInformation(token, TokenUser, bytes.data(), static_cast<DWORD>(bytes.size()),
                           &count))
    return last_error();
  if (count < sizeof(TOKEN_USER) || count > bytes.size())
    return ERROR_INVALID_DATA;
  const auto sid = reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid;
  if (!contained_sid(sid, bytes.data(), count))
    return ERROR_INVALID_DATA;
  return IsWellKnownSid(sid, WinLocalSystemSid) ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

DWORD enabled_service(HANDLE token, PSID expected) noexcept {
  alignas(TOKEN_GROUPS) std::array<BYTE, 16384> bytes{};
  DWORD count = 0;
  if (!GetTokenInformation(token, TokenGroups, bytes.data(), static_cast<DWORD>(bytes.size()),
                           &count))
    return last_error();
  constexpr auto start = offsetof(TOKEN_GROUPS, Groups);
  if (count < start || count > bytes.size())
    return ERROR_INVALID_DATA;
  const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(bytes.data());
  if (groups->GroupCount > (count - start) / sizeof(SID_AND_ATTRIBUTES))
    return ERROR_INVALID_DATA;
  DWORD matches = 0;
  for (DWORD i = 0; i < groups->GroupCount; ++i) {
    const auto& group = groups->Groups[i];
    if (!contained_sid(group.Sid, bytes.data(), count))
      return ERROR_INVALID_DATA;
    if (EqualSid(group.Sid, expected)) {
      if (!(group.Attributes & SE_GROUP_ENABLED) || (group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY))
        return ERROR_ACCESS_DENIED;
      ++matches;
    }
  }
  return matches == 1 ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

bool same_image(const InstallationImageRecord& a, const InstallationImageRecord& b) noexcept {
  return a.directory == b.directory && a.file == b.file && a.digest == b.digest &&
         a.bytes == b.bytes;
}
} // namespace

DWORD InstalledRuntime::fail(DWORD error, bool unknown) noexcept {
  outcome_ = InstalledRuntimeOutcome::refused;
  error_ = error ? error : ERROR_INVALID_DATA;
  native_unknown_ = native_unknown_ || unknown;
  return error_;
}

DWORD InstalledRuntime::principal(PSID sid) noexcept {
  ++thread_queries_;
  const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_.value);
  const DWORD thread_error = GetLastError();
  if (found) {
    thread_.known = thread_.value && thread_.value != INVALID_HANDLE_VALUE;
    return fail(ERROR_BAD_IMPERSONATION_LEVEL, !thread_.known);
  }
  if (thread_.value || thread_error != ERROR_NO_TOKEN)
    return fail(thread_error, thread_.value != nullptr);
  if (!service_sid(sid))
    return fail(ERROR_INVALID_SID);
  std::memcpy(sid_.data(), sid, 32);
  ++process_queries_;
  const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &process_.value);
  const DWORD process_error = GetLastError();
  if (!opened || !process_.value || process_.value == INVALID_HANDLE_VALUE)
    return fail(opened ? ERROR_INVALID_HANDLE : process_error, opened || process_.value != nullptr);
  process_.known = true;
  DWORD error = system_user(process_.value);
  if (error)
    return fail(error);
  ++group_queries_;
  error = enabled_service(process_.value, sid_.data());
  if (error)
    return fail(error);
  principal_context_ = true;
  return ERROR_SUCCESS;
}

DWORD InstalledRuntime::open_existing(PSID sid,
                                      const InstallationImageDigest& trusted_digest) noexcept {
  if (outcome_ != InstalledRuntimeOutcome::fresh || close_attempted_ || closed_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = InstalledRuntimeOutcome::refused;
  DWORD error = principal(sid);
  if (error)
    return error;
  error = image_.open_existing(trusted_digest);
  if (error)
    return fail(error, image_.state() == ImageRootState::native_unknown);
  error = root_.open(StorageRootMode::inspect);
  if (error)
    return fail(error, root_.state() == StorageRootState::unknown);
  ++directory_requests_;
  directory_ = open_storage_owner_directory(root_.directory());
  const bool opened = directory_.outcome == StorageDirectoryOutcome::opened &&
                      directory_.validation_error == 0 && directory_.status == 0 &&
                      directory_.completion_status == 0 && directory_.information == FILE_OPENED &&
                      directory_.handle && directory_.handle != INVALID_HANDLE_VALUE;
  if (!opened) {
    const DWORD acquisition_error = directory_.validation_error ? directory_.validation_error
                                    : directory_.status < 0
                                        ? RtlNtStatusToDosError(directory_.status)
                                        : ERROR_INVALID_DATA;
    const bool known_refusal =
        !directory_.handle &&
        ((directory_.outcome == StorageDirectoryOutcome::refused && directory_.status < 0) ||
         (directory_.outcome == StorageDirectoryOutcome::not_attempted &&
          directory_.validation_error != 0));
    return fail(acquisition_error, !known_refusal);
  }
  directory_known_ = true;
  error = runtime_.open_existing(directory_.handle, sid_.data());
  if (error)
    return fail(error, runtime_.outcome() == RuntimeOutcome::native_unknown);
  error = release_.open_existing(directory_.handle, runtime_, sid_.data());
  if (!error)
    error = release_.verify();
  if (error)
    return fail(error, release_.native_unknown());
  if (!current_record())
    return fail(ERROR_INVALID_DATA);
  outcome_ = InstalledRuntimeOutcome::admitted;
  error_ = ERROR_SUCCESS;
  return ERROR_SUCCESS;
}

std::optional<ReleaseBindingData> InstalledRuntime::current_record() const noexcept {
  if (!directory_known_)
    return std::nullopt;
  const auto context = runtime_.record();
  const auto binding = release_.record();
  const auto image = image_.record();
  return context && binding && image && binding->installation == *context &&
                 same_image(binding->image, *image)
             ? binding
             : std::nullopt;
}

std::optional<ReleaseBindingData> InstalledRuntime::record() const noexcept {
  return outcome_ == InstalledRuntimeOutcome::admitted && !close_attempted_ && !native_unknown_ &&
                 !closed_
             ? current_record()
             : std::nullopt;
}

bool InstalledRuntime::close() noexcept {
  if (closed_)
    return true;
  if (native_unknown_ || close_attempted_)
    return false;
  close_attempted_ = true;
  const auto unknown = [this](DWORD error) {
    native_unknown_ = true;
    close_error_ = error ? error : ERROR_INVALID_DATA;
    return false;
  };
  if (!release_.close())
    return unknown(release_.close_error());
  if (!runtime_.close())
    return unknown(ERROR_INVALID_DATA);
  if (directory_.handle) {
    if (!directory_known_ || directory_close_attempted_)
      return unknown(ERROR_INVALID_DATA);
    directory_close_attempted_ = true;
    if (!CloseHandle(directory_.handle))
      return unknown(last_error());
    directory_.handle = nullptr;
    ++closed_context_handles_;
  }
  if (!root_.close() || !image_.close())
    return unknown(ERROR_INVALID_DATA);
  for (auto* token : {&process_, &thread_}) {
    if (!token->value)
      continue;
    if (!token->known || token->close_attempted)
      return unknown(ERROR_INVALID_DATA);
    token->close_attempted = true;
    if (!CloseHandle(token->value))
      return unknown(last_error());
    token->value = nullptr;
    ++closed_context_handles_;
  }
  SecureZeroMemory(sid_.data(), sid_.size());
  closed_ = true;
  close_error_ = ERROR_SUCCESS;
  return true;
}

InstalledRuntimeStatistics InstalledRuntime::statistics() const noexcept {
  return {thread_queries_,
          process_queries_,
          group_queries_,
          directory_requests_,
          closed_context_handles_,
          image_.hash_calls(),
          root_.attempted_directories() + image_.attempted_ancestors(),
          principal_context_,
          runtime_.statistics(),
          release_.statistics()};
}

} // namespace maskproxy::owner
