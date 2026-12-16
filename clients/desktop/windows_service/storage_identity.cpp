#include "storage_identity.hpp"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>

namespace maskproxy::owner {
namespace {

constexpr std::array<BYTE, 16> domain{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'S',
                                      'T', 'A', 'T', 'E', 1,   0,   0,   0};
constexpr std::array<BYTE, 16> file_magic{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'F',
                                          'I', 'L', 'E', 1,   0,   0,   0,   0};

DWORD last_error() noexcept {
  const DWORD error = GetLastError();
  return error ? error : ERROR_INVALID_DATA;
}

void little(BYTE* bytes, ULONGLONG value, unsigned count) noexcept {
  for (unsigned index = 0; index < count; ++index) {
    bytes[index] = static_cast<BYTE>(value >> (8 * index));
  }
}

DWORD length(const BYTE* bytes) noexcept {
  DWORD value = 0;
  for (unsigned index = 0; index < 4; ++index) {
    value |= static_cast<DWORD>(bytes[index]) << (8 * index);
  }
  return value;
}

bool service_sid(PSID sid) noexcept {
  const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
  return sid && IsValidSid(sid) && *GetSidSubAuthorityCount(sid) == 6 &&
         *GetSidSubAuthority(sid, 0) == SECURITY_SERVICE_ID_BASE_RID && GetLengthSid(sid) == 32 &&
         std::equal(std::begin(nt.Value), std::end(nt.Value),
                    GetSidIdentifierAuthority(sid)->Value);
}

DWORD digest(const BYTE* bytes, DWORD count, BYTE* output) noexcept {
  DWORD size = 32;
  if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, bytes, count, output, &size)) {
    return last_error();
  }
  return size == 32 ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

DWORD context(HANDLE directory, HANDLE file, std::array<BYTE, 96>& value) noexcept {
  const auto root = observe_storage_object(directory, StorageObjectKind::directory);
  const auto state = observe_storage_object(file, StorageObjectKind::file);
  if (!root.identity || !state.identity || root.identity == state.identity ||
      root.identity->volume != state.identity->volume) {
    return ERROR_INVALID_DATA;
  }
  little(value.data() + 48, root.identity->volume, 8);
  std::copy(root.identity->file.begin(), root.identity->file.end(), value.begin() + 56);
  little(value.data() + 72, state.identity->volume, 8);
  std::copy(state.identity->file.begin(), state.identity->file.end(), value.begin() + 80);
  return ERROR_SUCCESS;
}

} // namespace

DWORD StorageIdentity::reject(DWORD error, IdentityOutcome result) noexcept {
  outcome_ = result;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD StorageIdentity::no_impersonation() noexcept {
  const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token_);
  if (found) {
    token_known_ = thread_token_ && thread_token_ != INVALID_HANDLE_VALUE;
    return reject(ERROR_BAD_IMPERSONATION_LEVEL,
                  token_known_ ? IdentityOutcome::refused : IdentityOutcome::native_unknown);
  }
  const DWORD error = GetLastError();
  if (thread_token_ || error != ERROR_NO_TOKEN) {
    return reject(error,
                  thread_token_ ? IdentityOutcome::native_unknown : IdentityOutcome::refused);
  }
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::prepare(HANDLE directory, PSID sid) noexcept {
  if (outcome_ != IdentityOutcome::untouched || close_attempted_) {
    return ERROR_ALREADY_INITIALIZED;
  }
  outcome_ = IdentityOutcome::refused;
  const DWORD token = no_impersonation();
  if (token) {
    return token;
  }
  if (!service_sid(sid)) {
    return ERROR_INVALID_SID;
  }
  const auto root = observe_storage_object(directory, StorageObjectKind::directory);
  if (!root.identity) {
    return root.error ? root.error : ERROR_INVALID_DATA;
  }
  directory_ = directory;
  std::copy(domain.begin(), domain.end(), entropy_.begin());
  std::memcpy(entropy_.data() + 16, sid, 32);
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::bind_context() noexcept { return context(directory_, file_, entropy_); }

DWORD StorageIdentity::context_unchanged() noexcept {
  auto current = entropy_;
  const DWORD result = context(directory_, file_, current);
  return result ? result : (current == entropy_ ? ERROR_SUCCESS : ERROR_INVALID_DATA);
}

DWORD StorageIdentity::create(HANDLE directory, PSECURITY_DESCRIPTOR descriptor,
                              PSID sid) noexcept {
  const DWORD prepared = prepare(directory, sid);
  if (prepared) {
    return prepared;
  }
  creation_ = create_storage_state(directory, descriptor);
  native_status_ = creation_.status;
  if (creation_.outcome != StorageCreateOutcome::created) {
    const auto result = creation_.outcome == StorageCreateOutcome::uncertain
                            ? IdentityOutcome::native_unknown
                            : IdentityOutcome::refused;
    const DWORD error =
        creation_.validation_error
            ? creation_.validation_error
            : (native_status_ < 0 ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA);
    return reject(error, result);
  }
  file_ = creation_.handle;
  creation_.handle = nullptr;
  file_known_ = true;
  const DWORD bound = bind_context();
  if (bound) {
    return reject(bound, IdentityOutcome::refused);
  }
  outcome_ = IdentityOutcome::created;
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::open_existing(HANDLE directory, PSID sid) noexcept {
  const DWORD prepared = prepare(directory, sid);
  if (prepared) {
    return prepared;
  }
  wchar_t leaf[] = L"state";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, directory, nullptr);
  completion_.Status = static_cast<LONG>(0xC0000001UL);
  native_status_ = NtCreateFile(
      &file_, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, &attributes,
      &completion_, nullptr, FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN,
      FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
  if (native_status_ != 0 || completion_.Status != 0 || completion_.Information != FILE_OPENED ||
      !file_ || file_ == INVALID_HANDLE_VALUE) {
    const bool refusal = native_status_ < 0 && !file_;
    return reject(refusal ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                  refusal ? IdentityOutcome::refused : IdentityOutcome::native_unknown);
  }
  file_known_ = true;
  const DWORD bound = bind_context();
  if (bound) {
    return reject(bound, IdentityOutcome::refused);
  }
  outcome_ = IdentityOutcome::opened;
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::crypto_result(BOOL success, Output& output,
                                     IdentityOutcome failure) noexcept {
  if (!success) {
    output.unknown = output.blob.pbData != nullptr;
    return reject(last_error(), output.unknown ? IdentityOutcome::native_unknown : failure);
  }
  output.known = output.blob.pbData != nullptr;
  if (!output.blob.pbData && output.blob.cbData) {
    output.unknown = true;
    return reject(ERROR_INVALID_DATA, IdentityOutcome::native_unknown);
  }
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::commit() noexcept {
  if (outcome_ != IdentityOutcome::created || close_attempted_) {
    return ERROR_ALREADY_INITIALIZED;
  }
  outcome_ = IdentityOutcome::refused; // This data operation can never be retried.
  DWORD error = no_impersonation();
  if (error) {
    return error;
  }
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(file_, &size)) {
    return reject(last_error(), IdentityOutcome::refused);
  }
  if (size.QuadPart != 0 || context_unchanged()) {
    return reject(ERROR_INVALID_DATA, IdentityOutcome::refused);
  }
  native_status_ = BCryptGenRandom(nullptr, nonce_.data(), static_cast<ULONG>(nonce_.size()),
                                   BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (native_status_ != 0) {
    return reject(RtlNtStatusToDosError(native_status_), IdentityOutcome::refused);
  }
  std::copy(domain.begin(), domain.end(), plaintext_.begin());
  std::copy(nonce_.begin(), nonce_.end(), plaintext_.begin() + 16);
  std::copy(entropy_.begin() + 16, entropy_.end(), plaintext_.begin() + 48);
  error = digest(plaintext_.data(), 128, plaintext_.data() + 128);
  if (error) {
    return reject(error, IdentityOutcome::refused);
  }
  auto& protected_data = outputs_[0];
  protected_data.called = true;
  ++crypto_calls_;
  DATA_BLOB plain{static_cast<DWORD>(plaintext_.size()), plaintext_.data()};
  DATA_BLOB entropy{static_cast<DWORD>(entropy_.size()), entropy_.data()};
  error = crypto_result(CryptProtectData(&plain, nullptr, &entropy, nullptr, nullptr,
                                         CRYPTPROTECT_UI_FORBIDDEN, &protected_data.blob),
                        protected_data, IdentityOutcome::refused);
  if (error) {
    return error;
  }
  ciphertext_bytes_ = protected_data.blob.cbData;
  if (!ciphertext_bytes_ || ciphertext_bytes_ > max_ciphertext || !protected_data.blob.pbData) {
    return reject(ERROR_INVALID_DATA, IdentityOutcome::refused);
  }
  std::copy(file_magic.begin(), file_magic.end(), disk_.begin());
  little(disk_.data() + 16, ciphertext_bytes_, 4);
  little(disk_.data() + 20, 0, 4);
  std::memcpy(disk_.data() + header_size, protected_data.blob.pbData, ciphertext_bytes_);
  LARGE_INTEGER zero{};
  if (!SetFilePointerEx(file_, zero, nullptr, FILE_BEGIN)) {
    return reject(last_error(), IdentityOutcome::refused);
  }
  outcome_ = IdentityOutcome::write_unknown; // A failed/partial write is not safe to repeat.
  write_attempted_ = true;
  DWORD written = 0;
  const DWORD total = header_size + ciphertext_bytes_;
  if (!WriteFile(file_, disk_.data(), total, &written, nullptr)) {
    return reject(last_error(), IdentityOutcome::write_unknown);
  }
  if (written != total) {
    return reject(ERROR_WRITE_FAULT, IdentityOutcome::write_unknown);
  }
  flush_attempted_ = true;
  if (!FlushFileBuffers(file_)) {
    return reject(last_error(), IdentityOutcome::write_unknown);
  }
  error = read_record(true);
  if (error) {
    return error;
  }
  outcome_ = IdentityOutcome::written_verified;
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::verify() noexcept {
  if (outcome_ != IdentityOutcome::opened || close_attempted_) {
    return ERROR_ALREADY_INITIALIZED;
  }
  outcome_ = IdentityOutcome::refused;
  const DWORD token = no_impersonation();
  if (token) {
    return token;
  }
  const DWORD error = read_record(false);
  if (error) {
    return error;
  }
  outcome_ = IdentityOutcome::read_verified;
  return ERROR_SUCCESS;
}

DWORD StorageIdentity::read_record(bool compare_nonce) noexcept {
  const auto failure = compare_nonce ? IdentityOutcome::write_unknown : IdentityOutcome::refused;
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
  if (decoded.blob.cbData != plaintext_size || !decoded.blob.pbData) {
    return reject(ERROR_INVALID_DATA, failure);
  }
  std::array<BYTE, 32> actual{};
  const BYTE* bytes = decoded.blob.pbData;
  error = digest(bytes, 128, actual.data());
  if (error || !std::equal(domain.begin(), domain.end(), bytes) ||
      std::memcmp(bytes + 48, entropy_.data() + 16, 80) != 0 ||
      std::memcmp(bytes + 128, actual.data(), actual.size()) != 0 ||
      (compare_nonce && std::memcmp(bytes + 16, nonce_.data(), nonce_.size()) != 0)) {
    return reject(error, failure);
  }
  std::copy_n(bytes + 16, nonce_.size(), nonce_.begin());
  return ERROR_SUCCESS;
}

bool StorageIdentity::valid_record() const noexcept {
  return !close_attempted_ && (outcome_ == IdentityOutcome::written_verified ||
                               outcome_ == IdentityOutcome::read_verified);
}

HANDLE StorageIdentity::file() const noexcept {
  return !close_attempted_ && outcome_ != IdentityOutcome::native_unknown && file_known_ ? file_
                                                                                         : nullptr;
}

std::optional<std::array<BYTE, 32>> StorageIdentity::nonce() const noexcept {
  return valid_record() ? std::optional(nonce_) : std::nullopt;
}

HANDLE StorageIdentity::verified_directory() const noexcept {
  if (!valid_record())
    return nullptr;
  auto current = entropy_;
  return !context(directory_, file_, current) && current == entropy_ ? directory_ : nullptr;
}

std::optional<InstallationReceiptData>
StorageIdentity::receipt_data(HANDLE original_receipt) const noexcept {
  if (!verified_directory())
    return std::nullopt;
  const auto observed = observe_storage_object(original_receipt, StorageObjectKind::file);
  if (!observed.identity)
    return std::nullopt;
  InstallationReceiptData data;
  data.nonce = nonce_;
  std::copy_n(entropy_.begin() + 16, 32, data.service_sid.begin());
  const auto read_id = [](const BYTE* bytes) {
    StorageObjectIdentity id;
    for (unsigned index = 0; index < 8; ++index)
      id.volume |= static_cast<ULONGLONG>(bytes[index]) << (8 * index);
    std::copy_n(bytes + 8, 16, id.file.begin());
    return id;
  };
  data.root = read_id(entropy_.data() + 48);
  data.state = read_id(entropy_.data() + 72);
  data.receipt = *observed.identity;
  if (data.receipt.volume != data.root.volume || data.receipt == data.root ||
      data.receipt == data.state)
    return std::nullopt;
  return data;
}

bool StorageIdentity::close() noexcept {
  if (closed_) {
    return true;
  }
  if (close_attempted_ || outcome_ == IdentityOutcome::native_unknown) {
    return false;
  }
  close_attempted_ = true;
  for (std::size_t index = outputs_.size(); index-- > 0;) {
    auto& output = outputs_[index];
    if (output.unknown || (output.blob.pbData && (!output.known || output.free_attempted))) {
      outcome_ = IdentityOutcome::native_unknown;
      return false;
    }
    if (output.blob.pbData) {
      output.free_attempted = true;
      SecureZeroMemory(output.blob.pbData, output.blob.cbData);
      if (LocalFree(output.blob.pbData)) {
        outcome_ = IdentityOutcome::native_unknown;
        return false;
      }
      output.blob = {};
      ++freed_outputs_;
    }
  }
  if (creation_.handle || (file_ && !file_known_) || (thread_token_ && !token_known_)) {
    outcome_ = IdentityOutcome::native_unknown;
    return false;
  }
  for (HANDLE* handle : {&file_, &thread_token_}) {
    if (*handle) {
      if (!CloseHandle(*handle)) {
        outcome_ = IdentityOutcome::native_unknown;
        return false;
      }
      *handle = nullptr;
      ++closed_handles_;
    }
  }
  SecureZeroMemory(plaintext_.data(), plaintext_.size());
  SecureZeroMemory(nonce_.data(), nonce_.size());
  SecureZeroMemory(entropy_.data(), entropy_.size());
  SecureZeroMemory(disk_.data(), disk_.size());
  closed_ = true;
  return true;
}

} // namespace maskproxy::owner
