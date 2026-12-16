#include "installation_image_root.hpp"

namespace maskproxy::owner {

std::size_t format_installation_image_command(std::wstring_view program_files,
                                              std::span<wchar_t> output) noexcept {
  if (!storage_root_path_matches(program_files))
    return 0;
  constexpr std::wstring_view file = L"maskproxy-owner.exe";
  const bool slash = program_files.back() != L'\\';
  const auto length = program_files.size() + installation_image_directory.size() + file.size() +
                      (slash ? 1 : 0) + 3;
  if (output.size() <= length)
    return 0;
  std::size_t at = 0;
  output[at++] = L'"';
  for (const auto c : program_files)
    output[at++] = c;
  if (slash)
    output[at++] = L'\\';
  for (const auto c : installation_image_directory)
    output[at++] = c;
  output[at++] = L'\\';
  for (const auto c : file)
    output[at++] = c;
  output[at++] = L'"';
  output[at] = L'\0';
  return at;
}

DWORD InstallationImageRoot::reject(DWORD error, bool unknown) noexcept {
  state_ = unknown ? ImageRootState::native_unknown : ImageRootState::refused;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD InstallationImageRoot::open_existing(
    const InstallationImageDigest& trusted_release_digest) noexcept {
  if (state_ != ImageRootState::fresh || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  state_ = ImageRootState::refused;
  DWORD error = root_.open(StorageRootMode::inspect);
  if (error)
    return reject(error, root_.state() == StorageRootState::unknown);
  const auto parent = root_.identity();
  if (!parent)
    return reject(ERROR_INVALID_DATA);
  command_length_ = format_installation_image_command(root_.candidate_path(), command_);
  if (!command_length_)
    return reject(ERROR_BAD_PATHNAME);
  UNICODE_STRING name{static_cast<USHORT>(installation_image_directory.size() * sizeof(wchar_t)),
                      static_cast<USHORT>(installation_image_directory.size() * sizeof(wchar_t)),
                      const_cast<PWSTR>(installation_image_directory.data())};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, root_.directory(), nullptr);
  completion_.Status = native_status_;
  native_status_ = NtCreateFile(
      &directory_, FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, &attributes,
      &completion_, nullptr, FILE_ATTRIBUTE_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE,
      FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
      nullptr, 0);
  if (native_status_ != 0 || completion_.Status != 0 || completion_.Information != FILE_OPENED ||
      !directory_ || directory_ == INVALID_HANDLE_VALUE) {
    const bool known_failure = native_status_ < 0 && !directory_;
    return reject(native_status_ < 0 ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                  !known_failure);
  }
  directory_known_ = true;
  error = image_.open_existing(directory_, trusted_release_digest);
  if (error)
    return reject(error, image_.state() == ProtectedImageState::native_unknown);
  const auto image = image_.record();
  const auto current = observe_storage_object(root_.directory(), StorageObjectKind::directory);
  if (!image || !current.identity || *current.identity != *parent ||
      image->directory.volume != parent->volume || image->directory == *parent)
    return reject(ERROR_INVALID_DATA);
  // Bind the comparison command to this original file's actual normalized DOS
  // name at admission. This does not continuously protect device-map changes.
  std::array<wchar_t, installation_image_command_capacity + 4> actual{};
  const DWORD count = GetFinalPathNameByHandleW(
      image_.file(), actual.data(), static_cast<DWORD>(actual.size()), FILE_NAME_NORMALIZED);
  if (!count) {
    const DWORD query_error = GetLastError();
    return reject(query_error ? query_error : ERROR_INVALID_DATA);
  }
  if (count != command_length_ + 2 || count >= actual.size() ||
      std::wstring_view(actual.data(), 4) != L"\\\\?\\" ||
      CompareStringOrdinal(actual.data() + 4, static_cast<int>(count - 4), command_.data() + 1,
                           static_cast<int>(command_length_ - 2), TRUE) != CSTR_EQUAL)
    return reject(ERROR_BAD_PATHNAME);
  state_ = ImageRootState::admitted;
  return ERROR_SUCCESS;
}

HANDLE InstallationImageRoot::file() const noexcept {
  return state_ == ImageRootState::admitted && !close_attempted_ ? image_.file() : nullptr;
}

std::optional<InstallationImageRecord> InstallationImageRoot::record() const noexcept {
  return state_ == ImageRootState::admitted && !close_attempted_ ? image_.record() : std::nullopt;
}

std::wstring_view InstallationImageRoot::command() const noexcept {
  return state_ == ImageRootState::admitted && !close_attempted_
             ? std::wstring_view(command_.data(), command_length_)
             : std::wstring_view{};
}

bool InstallationImageRoot::close() noexcept {
  if (state_ == ImageRootState::closed)
    return true;
  if (state_ == ImageRootState::native_unknown || close_attempted_)
    return false;
  close_attempted_ = true;
  if (!image_.close()) {
    reject(ERROR_INVALID_DATA, true);
    return false;
  }
  if (directory_) {
    if (!directory_known_ || directory_close_attempted_) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    directory_close_attempted_ = true;
    if (!CloseHandle(directory_)) {
      const DWORD error = GetLastError();
      reject(error ? error : ERROR_INVALID_DATA, true);
      return false;
    }
    directory_ = nullptr;
    ++directory_closes_;
  }
  if (!root_.close()) {
    reject(ERROR_INVALID_DATA, true);
    return false;
  }
  state_ = ImageRootState::closed;
  return true;
}

} // namespace maskproxy::owner
