#include "installation_image.hpp"

#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>
#include <new>
#include <vector>

namespace maskproxy::owner {
namespace {
DWORD last_error() noexcept {
  const DWORD value = GetLastError();
  return value ? value : ERROR_INVALID_DATA;
}
} // namespace

DWORD InstallationImage::reject(DWORD error, bool unknown) noexcept {
  record_.reset();
  state_ = unknown ? InstallationImageState::native_unknown : InstallationImageState::refused;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD InstallationImage::open(HANDLE original_image_directory) noexcept {
  if (state_ != InstallationImageState::fresh)
    return ERROR_INVALID_PARAMETER;
  const auto directory =
      observe_storage_object(original_image_directory, StorageObjectKind::directory);
  if (!directory.identity)
    return reject(directory.error);
  directory_ = original_image_directory;
  directory_identity_ = *directory.identity;
  wchar_t leaf[] = L"maskproxy-owner.exe";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, directory_, nullptr);
  completion_.Status = native_status_;
  native_status_ = NtCreateFile(
      &file_, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, &attributes,
      &completion_, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
  if (native_status_ != 0 || completion_.Status != 0 || completion_.Information != FILE_OPENED ||
      !file_ || file_ == INVALID_HANDLE_VALUE) {
    const bool refused = native_status_ < 0 && !file_;
    return reject(native_status_ < 0 ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                  !refused);
  }
  file_known_ = true;
  const auto image = observe_storage_object(file_, StorageObjectKind::file);
  if (!image.identity)
    return reject(image.error);
  if (image.identity->volume != directory_identity_.volume)
    return reject(ERROR_INVALID_DATA);
  file_identity_ = *image.identity;
  state_ = InstallationImageState::opened;
  return ERROR_SUCCESS;
}

DWORD InstallationImage::unchanged(DWORD bytes) const noexcept {
  const auto directory = observe_storage_object(directory_, StorageObjectKind::directory);
  const auto image = observe_storage_object(file_, StorageObjectKind::file);
  LARGE_INTEGER size{};
  if (!directory.identity || !image.identity || *directory.identity != directory_identity_ ||
      *image.identity != file_identity_)
    return ERROR_INVALID_DATA;
  if (!GetFileSizeEx(file_, &size))
    return last_error();
  return size.QuadPart == bytes ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

DWORD InstallationImage::verify(const InstallationImageDigest& trusted_release_digest) noexcept {
  if (state_ != InstallationImageState::opened || verify_attempted_)
    return ERROR_INVALID_PARAMETER;
  verify_attempted_ = true;
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(file_, &size))
    return reject(last_error());
  if (size.QuadPart <= 0 || size.QuadPart > max_bytes)
    return reject(ERROR_INVALID_DATA);
  const auto bytes = static_cast<DWORD>(size.QuadPart);
  DWORD error = unchanged(bytes);
  if (error)
    return reject(error);
  LARGE_INTEGER beginning{};
  if (!SetFilePointerEx(file_, beginning, nullptr, FILE_BEGIN))
    return reject(last_error());
  try {
    // Bounded one-shot hash matches the existing storage identity digest API;
    // no new crypto HANDLE owners or provider framework are needed.
    std::vector<BYTE> data(bytes);
    while (bytes_read_ < bytes) {
      const DWORD wanted = (std::min)(bytes - bytes_read_, DWORD{65536});
      DWORD received = 0;
      ++read_calls_;
      if (!ReadFile(file_, data.data() + bytes_read_, wanted, &received, nullptr))
        return reject(last_error());
      if (!received || received > wanted)
        return reject(ERROR_INVALID_DATA);
      bytes_read_ += received;
    }
    BYTE tail = 0;
    DWORD received = 0;
    ++read_calls_;
    if (!ReadFile(file_, &tail, 1, &received, nullptr))
      return reject(last_error());
    if (received)
      return reject(ERROR_INVALID_DATA);
    InstallationImageDigest actual{};
    DWORD digest_bytes = static_cast<DWORD>(actual.size());
    ++hash_calls_;
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, data.data(), bytes,
                               actual.data(), &digest_bytes))
      return reject(last_error());
    if (digest_bytes != actual.size() || actual != trusted_release_digest)
      return reject(ERROR_INVALID_DATA);
    error = unchanged(bytes);
    if (error)
      return reject(error);
    record_ = InstallationImageRecord{directory_identity_, file_identity_, actual, bytes};
    state_ = InstallationImageState::verified;
    return ERROR_SUCCESS;
  } catch (const std::bad_alloc&) {
    return reject(ERROR_NOT_ENOUGH_MEMORY);
  }
}

HANDLE InstallationImage::file() const noexcept {
  return file_known_ && !close_attempted_ && state_ != InstallationImageState::native_unknown
             ? file_
             : nullptr;
}

std::optional<InstallationImageRecord> InstallationImage::record() const noexcept {
  return state_ == InstallationImageState::verified && file() ? record_ : std::nullopt;
}

bool InstallationImage::close() noexcept {
  if (state_ == InstallationImageState::closed)
    return true;
  if (state_ == InstallationImageState::native_unknown)
    return false;
  if (file_) {
    if (!file_known_ || close_attempted_) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    close_attempted_ = true;
    if (!CloseHandle(file_)) {
      reject(last_error(), true);
      return false;
    }
    file_ = nullptr;
    ++closed_handles_;
  }
  directory_ = nullptr; // Borrowed parent is never closed here.
  record_.reset();
  state_ = InstallationImageState::closed;
  return true;
}

} // namespace maskproxy::owner
