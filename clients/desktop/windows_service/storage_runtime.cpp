#include "storage_runtime.hpp"
#include "storage_security.hpp"

#include <aclapi.h>

namespace maskproxy::owner {

DWORD StorageRuntime::reject(DWORD error, bool unknown) noexcept {
  outcome_ = unknown ? RuntimeOutcome::native_unknown : RuntimeOutcome::refused;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD StorageRuntime::admit(HANDLE original, StorageObjectKind kind, PSID sid,
                            std::size_t index) noexcept {
  const auto object = observe_storage_object(original, kind);
  if (!object.identity)
    return reject(object.error);
  auto& descriptor = descriptors_[index];
  ++descriptor_queries_;
  const DWORD error = GetSecurityInfo(original, SE_FILE_OBJECT,
                                      OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                          DACL_SECURITY_INFORMATION,
                                      nullptr, nullptr, nullptr, nullptr, &descriptor.value);
  if (error)
    return reject(error, descriptor.value != nullptr);
  descriptor.known = descriptor.value != nullptr;
  if (!descriptor.known)
    return reject(ERROR_INVALID_SECURITY_DESCR);
  // Preserve the bound used by the native reader this composition replaces.
  if (!IsValidSecurityDescriptor(descriptor.value) ||
      GetSecurityDescriptorLength(descriptor.value) > 8192)
    return reject(ERROR_INVALID_SECURITY_DESCR);
  return storage_security_matches(descriptor.value, sid) ? ERROR_SUCCESS
                                                         : reject(ERROR_ACCESS_DENIED);
}

DWORD StorageRuntime::open_existing(HANDLE directory, PSID sid) noexcept {
  if (outcome_ != RuntimeOutcome::fresh || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = RuntimeOutcome::refused;
  const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token_);
  if (found) {
    token_known_ = thread_token_ && thread_token_ != INVALID_HANDLE_VALUE;
    return reject(ERROR_BAD_IMPERSONATION_LEVEL, !token_known_);
  }
  const DWORD token_error = GetLastError();
  if (thread_token_ || token_error != ERROR_NO_TOKEN)
    return reject(token_error, thread_token_ != nullptr);
  // A format check, never service authentication. Complete native allocation
  // and fixed-service binding remain caller preconditions.
  const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
  if (!sid || !IsValidSid(sid) || GetLengthSid(sid) != 32 || *GetSidSubAuthorityCount(sid) != 6 ||
      *GetSidSubAuthority(sid, 0) != SECURITY_SERVICE_ID_BASE_RID)
    return reject(ERROR_INVALID_SID);
  for (std::size_t i = 0; i < sizeof(nt.Value); ++i)
    if (GetSidIdentifierAuthority(sid)->Value[i] != nt.Value[i])
      return reject(ERROR_INVALID_SID);
  DWORD error = admit(directory, StorageObjectKind::directory, sid, 0);
  if (error)
    return error;
  error = identity_.open_existing(directory, sid);
  if (error)
    return reject(error, identity_.outcome() == IdentityOutcome::native_unknown);
  error = admit(identity_.file(), StorageObjectKind::file, sid, 1);
  if (error)
    return error;
  error = identity_.verify();
  if (error)
    return reject(error, identity_.outcome() == IdentityOutcome::native_unknown);
  error = installation_.open_existing(identity_);
  if (error)
    return reject(error, installation_.outcome() == InstallationOutcome::native_unknown);
  error = admit(installation_.file(), StorageObjectKind::file, sid, 2);
  if (error)
    return error;
  error = installation_.verify();
  if (error)
    return reject(error, installation_.outcome() == InstallationOutcome::native_unknown);
  const auto current = identity_.receipt_data(installation_.file());
  const auto receipt = installation_.record();
  if (!current || !receipt || *current != *receipt)
    return reject(ERROR_INVALID_DATA);
  outcome_ = RuntimeOutcome::admitted;
  return ERROR_SUCCESS;
}

std::optional<InstallationReceiptData> StorageRuntime::record() const noexcept {
  if (outcome_ != RuntimeOutcome::admitted || close_attempted_)
    return std::nullopt;
  const auto receipt = installation_.record();
  const auto current = identity_.receipt_data(installation_.file());
  return current && receipt && *current == *receipt ? receipt : std::nullopt;
}

bool StorageRuntime::close() noexcept {
  if (outcome_ == RuntimeOutcome::closed)
    return true;
  if (close_attempted_ || outcome_ == RuntimeOutcome::native_unknown)
    return false;
  close_attempted_ = true;
  if (!installation_.close() || !identity_.close()) {
    reject(ERROR_INVALID_DATA, true);
    return false;
  }
  for (std::size_t i = descriptors_.size(); i-- > 0;) {
    auto& descriptor = descriptors_[i];
    if (!descriptor.value)
      continue;
    if (!descriptor.known || descriptor.free_attempted) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    descriptor.free_attempted = true;
    if (LocalFree(descriptor.value)) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    descriptor.value = nullptr;
    ++freed_descriptors_;
  }
  if (thread_token_) {
    if (!token_known_ || !CloseHandle(thread_token_)) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    thread_token_ = nullptr;
    ++closed_token_handles_;
  }
  outcome_ = RuntimeOutcome::closed;
  return true;
}

RuntimeStatistics StorageRuntime::statistics() const noexcept {
  return {descriptor_queries_,           freed_descriptors_,
          closed_token_handles_,         identity_.crypto_calls(),
          identity_.freed_outputs(),     identity_.closed_handles(),
          installation_.crypto_calls(),  installation_.freed_outputs(),
          installation_.closed_handles()};
}

} // namespace maskproxy::owner
