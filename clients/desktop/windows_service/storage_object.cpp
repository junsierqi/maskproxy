#include "storage_object.hpp"

#include <algorithm>
#include <cstring>

namespace maskproxy::owner {
namespace {

DWORD native_error() noexcept {
  const DWORD error = GetLastError();
  return error == ERROR_SUCCESS ? ERROR_INVALID_DATA : error;
}

struct Sample {
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  FILE_STANDARD_INFO standard{};
  FILE_ID_INFO id{};
};

DWORD sample(HANDLE original, StorageObjectKind kind, Sample& value) noexcept {
  if (!GetFileInformationByHandleEx(original, FileAttributeTagInfo, &value.attributes,
                                    sizeof(value.attributes)) ||
      !GetFileInformationByHandleEx(original, FileStandardInfo, &value.standard,
                                    sizeof(value.standard)) ||
      !GetFileInformationByHandleEx(original, FileIdInfo, &value.id, sizeof(value.id))) {
    return native_error();
  }
  const bool directory = kind == StorageObjectKind::directory;
  if ((value.attributes.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) !=
          0 ||
      value.attributes.ReparseTag != 0 || value.standard.NumberOfLinks != 1 ||
      value.standard.DeletePending != FALSE ||
      value.standard.Directory != static_cast<BOOLEAN>(directory) ||
      ((value.attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory) {
    return ERROR_INVALID_DATA;
  }
  return ERROR_SUCCESS;
}

} // namespace

StorageObjectObservation observe_storage_object(HANDLE original, StorageObjectKind kind) noexcept {
  if (kind != StorageObjectKind::file && kind != StorageObjectKind::directory) {
    return {ERROR_INVALID_PARAMETER, std::nullopt};
  }
  if (!original || original == INVALID_HANDLE_VALUE) {
    return {ERROR_INVALID_HANDLE, std::nullopt};
  }
  SetLastError(ERROR_SUCCESS);
  const DWORD type = GetFileType(original);
  if (type != FILE_TYPE_DISK) {
    return {type == FILE_TYPE_UNKNOWN ? native_error() : ERROR_INVALID_DATA, std::nullopt};
  }
  Sample first, second;
  DWORD error = sample(original, kind, first);
  if (error != ERROR_SUCCESS) {
    return {error, std::nullopt};
  }
  error = sample(original, kind, second);
  if (error != ERROR_SUCCESS) {
    return {error, std::nullopt};
  }
  if (first.id.VolumeSerialNumber != second.id.VolumeSerialNumber ||
      std::memcmp(first.id.FileId.Identifier, second.id.FileId.Identifier,
                  sizeof(first.id.FileId.Identifier)) != 0) {
    return {ERROR_INVALID_DATA, std::nullopt};
  }
  StorageObjectIdentity identity;
  identity.volume = first.id.VolumeSerialNumber;
  std::copy_n(first.id.FileId.Identifier, identity.file.size(), identity.file.begin());
  return {ERROR_SUCCESS, identity};
}

} // namespace maskproxy::owner
