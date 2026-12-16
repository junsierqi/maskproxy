#include "storage_installation.hpp"
#include <algorithm>
#include <cstring>

namespace maskproxy::owner {
namespace {
constexpr std::array<BYTE, 16> domain{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'R',
                                      'E', 'C', 'E', 'I', 'P', 'T', 1,   0};
constexpr std::array<BYTE, 16> file_magic{'M', 'P', 'R', 'E', 'C', 'E', 'I', 'P',
                                          'T', 'F', 'I', 'L', 'E', 1,   0,   0};
DWORD last_error() noexcept {
  const DWORD e = GetLastError();
  return e ? e : ERROR_INVALID_DATA;
}
void little(BYTE* p, ULONGLONG v, unsigned n) noexcept {
  for (unsigned i = 0; i < n; ++i)
    p[i] = static_cast<BYTE>(v >> (8 * i));
}
DWORD length(const BYTE* p) noexcept {
  DWORD v = 0;
  for (unsigned i = 0; i < 4; ++i)
    v |= static_cast<DWORD>(p[i]) << (8 * i);
  return v;
}
void put_id(BYTE* p, const StorageObjectIdentity& id) noexcept {
  little(p, id.volume, 8);
  std::copy(id.file.begin(), id.file.end(), p + 8);
}
} // namespace
DWORD StorageInstallation::reject(DWORD error, InstallationOutcome result) noexcept {
  outcome_ = result;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD StorageInstallation::no_impersonation() noexcept {
  const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token_);
  if (found) {
    token_known_ = thread_token_ && thread_token_ != INVALID_HANDLE_VALUE;
    return reject(ERROR_BAD_IMPERSONATION_LEVEL, token_known_
                                                     ? InstallationOutcome::refused
                                                     : InstallationOutcome::native_unknown);
  }
  const DWORD error = GetLastError();
  if (thread_token_ || error != ERROR_NO_TOKEN) {
    return reject(error, thread_token_ ? InstallationOutcome::native_unknown
                                       : InstallationOutcome::refused);
  }
  return ERROR_SUCCESS;
}

DWORD StorageInstallation::crypto_result(BOOL success, Output& output,
                                         InstallationOutcome failure) noexcept {
  if (!success) {
    output.unknown = output.blob.pbData != nullptr;
    return reject(last_error(), output.unknown ? InstallationOutcome::native_unknown : failure);
  }
  output.known = output.blob.pbData != nullptr;
  if (!output.blob.pbData && output.blob.cbData) {
    output.unknown = true;
    return reject(ERROR_INVALID_DATA, InstallationOutcome::native_unknown);
  }
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::prepare(StorageIdentity& state, bool creating) noexcept {
  if (outcome_ != InstallationOutcome::untouched || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = InstallationOutcome::refused;
  const DWORD token = no_impersonation();
  if (token)
    return token;
  if (!state.valid_record() || (creating && state.outcome() != IdentityOutcome::written_verified))
    return ERROR_INVALID_DATA;
  directory_ = state.verified_directory();
  if (!directory_)
    return ERROR_INVALID_DATA;
  state_ = &state;
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::bind_context() noexcept {
  const auto data = state_->receipt_data(file_);
  if (!data)
    return reject(ERROR_INVALID_DATA, InstallationOutcome::refused);
  expected_ = *data;
  context_known_ = true;
  std::copy(domain.begin(), domain.end(), entropy_.begin());
  std::copy(expected_.service_sid.begin(), expected_.service_sid.end(), entropy_.begin() + 16);
  put_id(entropy_.data() + 48, expected_.root);
  put_id(entropy_.data() + 72, expected_.state);
  put_id(entropy_.data() + 96, expected_.receipt);
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::context_unchanged() noexcept {
  if (!state_ || !context_known_ || state_->verified_directory() != directory_)
    return ERROR_INVALID_DATA;
  const auto current = state_->receipt_data(file_);
  return current && *current == expected_ ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
DWORD StorageInstallation::create(StorageIdentity& state,
                                  PSECURITY_DESCRIPTOR descriptor) noexcept {
  const DWORD error = prepare(state, true);
  if (error)
    return error;
  BOOL present = FALSE, defaulted = FALSE;
  PACL dacl = nullptr;
  if (!descriptor || !IsValidSecurityDescriptor(descriptor) ||
      !GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || !dacl ||
      defaulted)
    return ERROR_INVALID_SECURITY_DESCR;
  wchar_t leaf[] = L"installation";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, directory_, descriptor);
  IO_STATUS_BLOCK completion{};
  completion.Status = creation_.completion_status;
  creation_.validation_error = ERROR_SUCCESS;
  creation_.outcome = StorageCreateOutcome::uncertain;
  creation_.status = NtCreateFile(
      &creation_.handle,
      FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
      &attributes, &completion, nullptr, FILE_ATTRIBUTE_NORMAL, 0, FILE_CREATE,
      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
  creation_.completion_status = completion.Status;
  creation_.information = completion.Information;
  native_status_ = creation_.status;
  if (creation_.status == 0 && completion.Status == 0 && completion.Information == FILE_CREATED &&
      creation_.handle && creation_.handle != INVALID_HANDLE_VALUE)
    creation_.outcome = StorageCreateOutcome::created;
  else if (creation_.status < 0 && !creation_.handle)
    creation_.outcome = StorageCreateOutcome::refused;
  if (creation_.outcome != StorageCreateOutcome::created)
    return reject(native_status_ < 0 ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                  creation_.outcome == StorageCreateOutcome::uncertain
                      ? InstallationOutcome::native_unknown
                      : InstallationOutcome::refused);
  file_ = creation_.handle;
  creation_.handle = nullptr;
  file_known_ = true;
  const DWORD bound = bind_context();
  if (bound)
    return bound;
  outcome_ = InstallationOutcome::created;
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::open_existing(StorageIdentity& state) noexcept {
  const DWORD error = prepare(state, false);
  if (error)
    return error;
  wchar_t leaf[] = L"installation";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, directory_, nullptr);
  completion_.Status = static_cast<LONG>(0xC0000001UL);
  native_status_ = NtCreateFile(
      &file_, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, &attributes,
      &completion_, nullptr, FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN,
      FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
  if (native_status_ != 0 || completion_.Status != 0 || completion_.Information != FILE_OPENED ||
      !file_ || file_ == INVALID_HANDLE_VALUE)
    return reject(native_status_ < 0 ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                  file_ || native_status_ >= 0 ? InstallationOutcome::native_unknown
                                               : InstallationOutcome::refused);
  file_known_ = true;
  const DWORD bound = bind_context();
  if (bound)
    return bound;
  outcome_ = InstallationOutcome::opened;
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::commit() noexcept {
  if (outcome_ != InstallationOutcome::created || close_attempted_) {
    return ERROR_ALREADY_INITIALIZED;
  }
  outcome_ = InstallationOutcome::refused; // This data operation can never be retried.
  DWORD error = no_impersonation();
  if (error) {
    return error;
  }
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(file_, &size)) {
    return reject(last_error(), InstallationOutcome::refused);
  }
  if (size.QuadPart != 0 || context_unchanged()) {
    return reject(ERROR_INVALID_DATA, InstallationOutcome::refused);
  }
  if (!state_ || state_->outcome() != IdentityOutcome::written_verified)
    return reject(ERROR_INVALID_DATA, InstallationOutcome::refused);
  error = encode_installation_receipt(expected_, plaintext_);
  if (error)
    return reject(error, InstallationOutcome::refused);
  auto& protected_data = outputs_[0];
  protected_data.called = true;
  ++crypto_calls_;
  DATA_BLOB plain{static_cast<DWORD>(plaintext_.size()), plaintext_.data()};
  DATA_BLOB entropy{static_cast<DWORD>(entropy_.size()), entropy_.data()};
  error = crypto_result(CryptProtectData(&plain, nullptr, &entropy, nullptr, nullptr,
                                         CRYPTPROTECT_UI_FORBIDDEN, &protected_data.blob),
                        protected_data, InstallationOutcome::refused);
  if (error) {
    return error;
  }
  ciphertext_bytes_ = protected_data.blob.cbData;
  if (!ciphertext_bytes_ || ciphertext_bytes_ > max_ciphertext || !protected_data.blob.pbData) {
    return reject(ERROR_INVALID_DATA, InstallationOutcome::refused);
  }
  std::copy(file_magic.begin(), file_magic.end(), disk_.begin());
  little(disk_.data() + 16, ciphertext_bytes_, 4);
  little(disk_.data() + 20, 0, 4);
  std::memcpy(disk_.data() + header_size, protected_data.blob.pbData, ciphertext_bytes_);
  LARGE_INTEGER zero{};
  if (!SetFilePointerEx(file_, zero, nullptr, FILE_BEGIN)) {
    return reject(last_error(), InstallationOutcome::refused);
  }
  outcome_ = InstallationOutcome::write_unknown; // A failed/partial write is not safe to repeat.
  write_attempted_ = true;
  DWORD written = 0;
  const DWORD total = header_size + ciphertext_bytes_;
  if (!WriteFile(file_, disk_.data(), total, &written, nullptr)) {
    return reject(last_error(), InstallationOutcome::write_unknown);
  }
  if (written != total) {
    return reject(ERROR_WRITE_FAULT, InstallationOutcome::write_unknown);
  }
  flush_attempted_ = true;
  if (!FlushFileBuffers(file_)) {
    return reject(last_error(), InstallationOutcome::write_unknown);
  }
  error = read_record();
  if (error) {
    return error;
  }
  outcome_ = InstallationOutcome::written_verified;
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::verify() noexcept {
  if (outcome_ != InstallationOutcome::opened || close_attempted_) {
    return ERROR_ALREADY_INITIALIZED;
  }
  outcome_ = InstallationOutcome::refused;
  const DWORD token = no_impersonation();
  if (token) {
    return token;
  }
  const DWORD error = read_record();
  if (error) {
    return error;
  }
  outcome_ = InstallationOutcome::read_verified;
  return ERROR_SUCCESS;
}
DWORD StorageInstallation::read_record() noexcept {
  const auto failure =
      write_attempted_ ? InstallationOutcome::write_unknown : InstallationOutcome::refused;
  LARGE_INTEGER size{}, zero{};
  if (!GetFileSizeEx(file_, &size) || !SetFilePointerEx(file_, zero, nullptr, FILE_BEGIN)) {
    return reject(last_error(), failure);
  }
  if (size.QuadPart <= header_size || size.QuadPart > static_cast<LONGLONG>(disk_.size()) ||
      context_unchanged()) {
    return reject(ERROR_INVALID_DATA, failure);
  }
  DWORD received = 0, extra = 0;
  BYTE tail = 0;
  if (!ReadFile(file_, disk_.data(), static_cast<DWORD>(size.QuadPart), &received, nullptr)) {
    return reject(last_error(), failure);
  }
  if (received != static_cast<DWORD>(size.QuadPart)) {
    return reject(ERROR_HANDLE_EOF, failure);
  }
  if (!ReadFile(file_, &tail, 1, &extra, nullptr)) {
    return reject(last_error(), failure);
  }
  if (extra) {
    return reject(ERROR_INVALID_DATA, failure);
  }
  ciphertext_bytes_ = length(disk_.data() + 16);
  if (!std::equal(file_magic.begin(), file_magic.end(), disk_.begin()) || !ciphertext_bytes_ ||
      ciphertext_bytes_ > max_ciphertext || length(disk_.data() + 20) != 0 ||
      size.QuadPart != static_cast<LONGLONG>(header_size + ciphertext_bytes_)) {
    return reject(ERROR_INVALID_DATA, failure);
  }
  DATA_BLOB source{ciphertext_bytes_, disk_.data() + header_size};
  DATA_BLOB entropy{static_cast<DWORD>(entropy_.size()), entropy_.data()};
  auto& decoded = outputs_[1];
  decoded.called = true;
  ++crypto_calls_;
  DWORD error = crypto_result(CryptUnprotectData(&source, nullptr, &entropy, nullptr, nullptr,
                                                 CRYPTPROTECT_UI_FORBIDDEN, &decoded.blob),
                              decoded, failure);
  if (error) {
    return error;
  }
  if (decoded.blob.cbData != installation_receipt_size || !decoded.blob.pbData)
    return reject(ERROR_INVALID_DATA, failure);
  InstallationReceiptData actual;
  error = decode_installation_receipt({decoded.blob.pbData, decoded.blob.cbData}, actual);
  if (error || actual != expected_ || context_unchanged())
    return reject(error, failure);
  return ERROR_SUCCESS;
}
bool StorageInstallation::close() noexcept {
  if (closed_) {
    return true;
  }
  if (close_attempted_ || outcome_ == InstallationOutcome::native_unknown) {
    return false;
  }
  close_attempted_ = true;
  for (std::size_t index = outputs_.size(); index-- > 0;) {
    auto& output = outputs_[index];
    if (output.unknown || (output.blob.pbData && (!output.known || output.free_attempted))) {
      outcome_ = InstallationOutcome::native_unknown;
      return false;
    }
    if (output.blob.pbData) {
      output.free_attempted = true;
      SecureZeroMemory(output.blob.pbData, output.blob.cbData);
      if (LocalFree(output.blob.pbData)) {
        outcome_ = InstallationOutcome::native_unknown;
        return false;
      }
      output.blob = {};
      ++freed_outputs_;
    }
  }
  if (creation_.handle || (file_ && !file_known_) || (thread_token_ && !token_known_)) {
    outcome_ = InstallationOutcome::native_unknown;
    return false;
  }
  for (HANDLE* handle : {&file_, &thread_token_}) {
    if (*handle) {
      if (!CloseHandle(*handle)) {
        outcome_ = InstallationOutcome::native_unknown;
        return false;
      }
      *handle = nullptr;
      ++closed_handles_;
    }
  }
  SecureZeroMemory(plaintext_.data(), plaintext_.size());
  SecureZeroMemory(&expected_, sizeof(expected_));
  SecureZeroMemory(entropy_.data(), entropy_.size());
  SecureZeroMemory(disk_.data(), disk_.size());
  state_ = nullptr;
  directory_ = nullptr;
  closed_ = true;
  return true;
}
bool StorageInstallation::valid_record() const noexcept {
  return !close_attempted_ &&
         (outcome_ == InstallationOutcome::written_verified ||
          outcome_ == InstallationOutcome::read_verified) &&
         state_ && state_->valid_record();
}
HANDLE StorageInstallation::file() const noexcept {
  return !close_attempted_ && outcome_ != InstallationOutcome::native_unknown && file_known_
             ? file_
             : nullptr;
}
std::optional<InstallationReceiptData> StorageInstallation::record() const noexcept {
  return valid_record() ? std::optional(expected_) : std::nullopt;
}
} // namespace maskproxy::owner
