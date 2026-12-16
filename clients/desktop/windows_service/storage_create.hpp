#pragma once

#include <windows.h>

namespace maskproxy::owner {

enum class StorageCreateOutcome { not_attempted, created, refused, uncertain };

struct StorageCreateResult {
  StorageCreateOutcome outcome = StorageCreateOutcome::not_attempted;
  DWORD validation_error = ERROR_INVALID_DATA;
  LONG status = static_cast<LONG>(0xC0000001UL);
  LONG completion_status = static_cast<LONG>(0xC0000001UL);
  ULONG_PTR information = 0;
  HANDLE handle = nullptr;
};

// Inactive mechanical primitive, not ACL admission or a durable state store.
// The caller retains a directory obtained with NtCreateFile and authenticates
// its ancestors/installation identity/ACL. The descriptor is a complete,
// stable, trusted native allocation, never client bytes. Its validity is NOT
// service policy: the caller must separately apply storage_security_matches.
// A present, non-null, non-defaulted DACL is required; exact ACE policy and
// protection from inheritance remain caller admission responsibilities.
//
// Creates only the fixed leaf "state"; never opens an existing file or resolves
// the directory's old pathname. No allocation, close, retry, write or cleanup.
// The caller must retain the entire result, including any unexpected handle,
// until diagnosed. Only created permits subsequent output admission; refused
// is a native rejection, not a general no-side-effect or recovery receipt.
StorageCreateResult
create_storage_state(HANDLE original_directory,
                     PSECURITY_DESCRIPTOR descriptor) noexcept;

} // namespace maskproxy::owner
