#include "storage_create.hpp"

#include "storage_object.hpp"

#include <winternl.h>

namespace maskproxy::owner {

StorageCreateResult
create_storage_state(HANDLE original_directory,
                     PSECURITY_DESCRIPTOR descriptor) noexcept {
  StorageCreateResult result;
  const auto root =
      observe_storage_object(original_directory, StorageObjectKind::directory);
  if (root.error != ERROR_SUCCESS) {
    result.validation_error = root.error;
    return result;
  }
  if (!descriptor || !IsValidSecurityDescriptor(descriptor)) {
    result.validation_error = ERROR_INVALID_SECURITY_DESCR;
    return result;
  }
  BOOL present = FALSE, defaulted = FALSE;
  PACL dacl = nullptr;
  if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) ||
      !present || !dacl || defaulted) {
    result.validation_error = ERROR_INVALID_SECURITY_DESCR;
    return result;
  }
  wchar_t leaf[] = L"state";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
                             original_directory, descriptor);
  IO_STATUS_BLOCK completion{};
  completion.Status = result.completion_status;
  result.validation_error = ERROR_SUCCESS;
  result.outcome = StorageCreateOutcome::uncertain;
  result.status = NtCreateFile(
      &result.handle,
      FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL |
          DELETE | SYNCHRONIZE,
      &attributes, &completion, nullptr, FILE_ATTRIBUTE_NORMAL, 0, FILE_CREATE,
      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
          FILE_OPEN_REPARSE_POINT,
      nullptr, 0);
  result.completion_status = completion.Status;
  result.information = completion.Information;
  if (result.status == 0 && result.completion_status == 0 &&
      result.information == FILE_CREATED && result.handle &&
      result.handle != INVALID_HANDLE_VALUE) {
    result.outcome = StorageCreateOutcome::created;
  } else if (result.status < 0 && !result.handle) {
    result.outcome = StorageCreateOutcome::refused;
  }
  return result;
}

} // namespace maskproxy::owner
