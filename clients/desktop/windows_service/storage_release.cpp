#include "storage_release.hpp"
#include "storage_security.hpp"

#include <aclapi.h>
#include <algorithm>
#include <cstdint>
#include <cstring>

namespace maskproxy::owner {
namespace {
constexpr std::array<BYTE, 16> domain{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'R',
                                      'E', 'L', 'C', 'R', 'Y', 'P', 1,   0};
constexpr std::array<BYTE, 16> magic{'M', 'P', 'R', 'E', 'L', 'E', 'A', 'S',
                                     'E', 'F', 'I', 'L', 'E', 1,   0,   0};
DWORD last_error() noexcept {
  const DWORD e = GetLastError();
  return e ? e : ERROR_INVALID_DATA;
}
void little(BYTE* bytes, ULONGLONG value, unsigned count) noexcept {
  for (unsigned i = 0; i < count; ++i)
    bytes[i] = static_cast<BYTE>(value >> (8 * i));
}
DWORD length(const BYTE* bytes) noexcept {
  DWORD value = 0;
  for (unsigned i = 0; i < 4; ++i)
    value |= static_cast<DWORD>(bytes[i]) << (8 * i);
  return value;
}
bool same_image(const InstallationImageRecord& a, const InstallationImageRecord& b) noexcept {
  return a.directory == b.directory && a.file == b.file && a.digest == b.digest &&
         a.bytes == b.bytes;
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
  const auto base = reinterpret_cast<std::uintptr_t>(bytes.data());
  const auto address = reinterpret_cast<std::uintptr_t>(sid);
  if (!sid || address < base || address - base > count - 8)
    return ERROR_INVALID_DATA;
  const auto* raw = static_cast<const BYTE*>(sid);
  const auto size = 8 + sizeof(DWORD) * raw[1];
  if (raw[0] != SID_REVISION || raw[1] > SID_MAX_SUB_AUTHORITIES ||
      size > count - (address - base) || !IsValidSid(sid) || GetLengthSid(sid) != size)
    return ERROR_INVALID_DATA;
  return IsWellKnownSid(sid, WinLocalSystemSid) ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}
bool service_sid(PSID sid) noexcept {
  if (!sid || !IsValidSid(sid) || GetLengthSid(sid) != 32)
    return false;
  constexpr std::array<BYTE, 12> prefix{1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0};
  return std::memcmp(sid, prefix.data(), prefix.size()) == 0;
}
} // namespace

DWORD StorageRelease::fail(DWORD error, ReleaseOutcome outcome, bool unknown) noexcept {
  error_ = error ? error : ERROR_INVALID_DATA;
  outcome_ = outcome;
  native_unknown_ = native_unknown_ || unknown;
  return error_;
}
DWORD StorageRelease::no_thread() noexcept {
  if (thread_.value)
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused, true);
  ++statistics_.thread_queries;
  const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_.value);
  const DWORD e = GetLastError();
  if (found) {
    thread_.known = thread_.value && thread_.value != INVALID_HANDLE_VALUE;
    return fail(ERROR_BAD_IMPERSONATION_LEVEL, ReleaseOutcome::refused, !thread_.known);
  }
  if (thread_.value || e != ERROR_NO_TOKEN)
    return fail(e, ReleaseOutcome::refused, thread_.value != nullptr);
  return ERROR_SUCCESS;
}
DWORD StorageRelease::begin() noexcept {
  if (outcome_ != ReleaseOutcome::fresh || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = ReleaseOutcome::refused;
  const DWORD thread = no_thread();
  if (thread)
    return thread;
  ++statistics_.process_queries;
  const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &process_.value);
  const DWORD e = GetLastError();
  if (!opened || !process_.value || process_.value == INVALID_HANDLE_VALUE)
    return fail(opened ? ERROR_INVALID_HANDLE : e, ReleaseOutcome::refused,
                process_.value != nullptr);
  process_.known = true;
  const DWORD user = system_user(process_.value);
  if (user)
    return fail(user, ReleaseOutcome::refused);
  statistics_.primary_system = true;
  return ERROR_SUCCESS;
}
DWORD StorageRelease::admit(HANDLE original, StorageObjectKind kind, std::size_t slot) noexcept {
  const auto object = observe_storage_object(original, kind);
  if (!object.identity)
    return fail(object.error, ReleaseOutcome::refused);
  if (slot == 3)
    file_identity_ = object.identity;
  auto& sd = descriptors_[slot];
  auto& observed = observations_[slot];
  ++statistics_.descriptor_queries;
  observed.result = GetSecurityInfo(original, SE_FILE_OBJECT,
                                    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                        DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, nullptr, nullptr, &sd.value);
  if (observed.result)
    return fail(observed.result, ReleaseOutcome::refused, sd.value != nullptr);
  sd.known = sd.value != nullptr;
  if (!sd.known)
    return fail(ERROR_INVALID_SECURITY_DESCR, ReleaseOutcome::refused, true);
  if (!IsValidSecurityDescriptor(sd.value))
    return fail(ERROR_INVALID_SECURITY_DESCR, ReleaseOutcome::refused);
  observed.bytes = GetSecurityDescriptorLength(sd.value);
  if (observed.bytes > 8192)
    return fail(ERROR_INVALID_SECURITY_DESCR, ReleaseOutcome::refused);
  observed.admitted = storage_security_matches(sd.value, sid_.data());
  return observed.admitted ? ERROR_SUCCESS : fail(ERROR_ACCESS_DENIED, ReleaseOutcome::refused);
}
DWORD StorageRelease::prepare_context(HANDLE directory, const InstallationReceiptData& receipt,
                                      PSID sid) noexcept {
  InstallationReceiptBytes bytes{};
  const DWORD encoded = encode_installation_receipt(receipt, bytes);
  if (encoded)
    return fail(encoded, ReleaseOutcome::refused);
  if (!service_sid(sid) || std::memcmp(sid, receipt.service_sid.data(), 32))
    return fail(ERROR_INVALID_SID, ReleaseOutcome::refused);
  std::memcpy(sid_.data(), sid, 32);
  const auto root = observe_storage_object(directory, StorageObjectKind::directory);
  if (!root.identity || *root.identity != receipt.root)
    return fail(root.error ? root.error : ERROR_INVALID_DATA, ReleaseOutcome::refused);
  directory_ = directory;
  expected_.installation = receipt;
  return admit(directory_, StorageObjectKind::directory, 0);
}
DWORD StorageRelease::acquire(bool create, PSECURITY_DESCRIPTOR descriptor) noexcept {
  wchar_t leaf[] = L"release";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, directory_, descriptor);
  completion_.Status = native_status_;
  ++statistics_.file_acquires;
  native_status_ = NtCreateFile(
      &file_,
      FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE |
          (create ? FILE_WRITE_DATA : 0),
      &attributes, &completion_, nullptr, FILE_ATTRIBUTE_NORMAL, 0,
      create ? FILE_CREATE : FILE_OPEN,
      FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
  if (native_status_ != 0 || completion_.Status != 0 ||
      completion_.Information != (create ? FILE_CREATED : FILE_OPENED) || !file_ ||
      file_ == INVALID_HANDLE_VALUE) {
    const bool known_failure = native_status_ < 0 && !file_;
    return fail(native_status_ < 0 ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                ReleaseOutcome::refused, !known_failure);
  }
  file_known_ = true;
  created_file_ = create;
  const DWORD security = admit(file_, StorageObjectKind::file, 3);
  return security ? security : bind_context();
}
DWORD StorageRelease::bind_context() noexcept {
  if (!file_identity_)
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  expected_.release = *file_identity_;
  InstallationReceiptBytes receipt{};
  const DWORD encoded = encode_installation_receipt(expected_.installation, receipt);
  if (encoded)
    return fail(encoded, ReleaseOutcome::refused);
  std::copy(domain.begin(), domain.end(), entropy_.begin());
  std::copy(receipt.begin(), receipt.end(), entropy_.begin() + 16);
  little(entropy_.data() + 200, expected_.release.volume, 8);
  std::copy(expected_.release.file.begin(), expected_.release.file.end(), entropy_.begin() + 208);
  context_known_ = true;
  return ERROR_SUCCESS;
}
bool StorageRelease::context_unchanged() const noexcept {
  if (!context_known_ || !file_known_)
    return false;
  const auto root = observe_storage_object(directory_, StorageObjectKind::directory);
  const auto file = observe_storage_object(file_, StorageObjectKind::file);
  if (!root.identity || !file.identity || *root.identity != expected_.installation.root ||
      *file.identity != expected_.release)
    return false;
  if (runtime_) {
    const auto current = runtime_->record();
    return current && *current == expected_.installation;
  }
  if (!state_ || !receipt_ || !image_ || state_->verified_directory() != directory_)
    return false;
  const auto state = state_->receipt_data(receipt_->file());
  const auto receipt = receipt_->record();
  const auto image = image_->record();
  return state && receipt && image && *state == expected_.installation &&
         *receipt == expected_.installation && same_image(*image, expected_.image);
}
DWORD StorageRelease::create(StorageIdentity& state, StorageInstallation& receipt,
                             InstallationImageRoot& image, PSECURITY_DESCRIPTOR descriptor,
                             PSID sid) noexcept {
  const DWORD started = begin();
  if (started)
    return started;
  const auto context = receipt.record();
  const auto current = state.receipt_data(receipt.file());
  const auto release = image.record();
  if (state.outcome() != IdentityOutcome::written_verified ||
      receipt.outcome() != InstallationOutcome::written_verified || !context || !current ||
      *context != *current || !release)
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  state_ = &state;
  receipt_ = &receipt;
  image_ = &image;
  const DWORD prepared = prepare_context(state.verified_directory(), *context, sid);
  if (prepared)
    return prepared;
  expected_.image = *release;
  DWORD e = admit(state.file(), StorageObjectKind::file, 1);
  if (!e)
    e = admit(receipt.file(), StorageObjectKind::file, 2);
  if (e)
    return e;
  if (!descriptor || !IsValidSecurityDescriptor(descriptor) ||
      GetSecurityDescriptorLength(descriptor) > 8192 ||
      !storage_security_matches(descriptor, sid_.data()))
    return fail(ERROR_INVALID_SECURITY_DESCR, ReleaseOutcome::refused);
  e = acquire(true, descriptor);
  if (e)
    return e;
  if (!context_unchanged())
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  outcome_ = ReleaseOutcome::created;
  error_ = ERROR_SUCCESS;
  return ERROR_SUCCESS;
}
DWORD StorageRelease::open_existing(HANDLE directory, StorageRuntime& runtime, PSID sid) noexcept {
  const DWORD started = begin();
  if (started)
    return started;
  const auto context = runtime.record();
  if (runtime.outcome() != RuntimeOutcome::admitted || !context)
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  runtime_ = &runtime;
  const DWORD prepared = prepare_context(directory, *context, sid);
  if (prepared)
    return prepared;
  const DWORD acquired = acquire(false, nullptr);
  if (acquired)
    return acquired;
  if (!context_unchanged())
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  outcome_ = ReleaseOutcome::opened;
  error_ = ERROR_SUCCESS;
  return ERROR_SUCCESS;
}
DWORD StorageRelease::crypto_result(BOOL success, Blob& output, ReleaseOutcome failure) noexcept {
  if (!success) {
    output.unknown = output.value.pbData != nullptr;
    return fail(last_error(), failure, output.unknown);
  }
  output.known = output.value.pbData != nullptr;
  if (!output.value.pbData && output.value.cbData) {
    output.unknown = true;
    return fail(ERROR_INVALID_DATA, failure, true);
  }
  return ERROR_SUCCESS;
}
DWORD StorageRelease::commit() noexcept {
  if (outcome_ != ReleaseOutcome::created || close_attempted_ || native_unknown_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = ReleaseOutcome::refused;
  const DWORD thread = no_thread();
  if (thread)
    return thread;
  LARGE_INTEGER size{}, zero{};
  if (!GetFileSizeEx(file_, &size))
    return fail(last_error(), ReleaseOutcome::refused);
  if (size.QuadPart != 0 || !context_unchanged() ||
      state_->outcome() != IdentityOutcome::written_verified ||
      receipt_->outcome() != InstallationOutcome::written_verified)
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  const DWORD encoded = encode_release_binding(expected_, plaintext_);
  if (encoded)
    return fail(encoded, ReleaseOutcome::refused);
  auto& output = outputs_[0];
  output.called = true;
  ++statistics_.crypto_calls;
  DATA_BLOB plain{static_cast<DWORD>(plaintext_.size()), plaintext_.data()};
  DATA_BLOB entropy{static_cast<DWORD>(entropy_.size()), entropy_.data()};
  DWORD e = crypto_result(CryptProtectData(&plain, nullptr, &entropy, nullptr, nullptr,
                                           CRYPTPROTECT_UI_FORBIDDEN, &output.value),
                          output, ReleaseOutcome::refused);
  if (e)
    return e;
  statistics_.ciphertext_bytes = output.value.cbData;
  if (!output.value.pbData || !output.value.cbData || output.value.cbData > max_ciphertext)
    return fail(ERROR_INVALID_DATA, ReleaseOutcome::refused);
  std::copy(magic.begin(), magic.end(), disk_.begin());
  little(disk_.data() + 16, output.value.cbData, 4);
  little(disk_.data() + 20, 0, 4);
  std::memcpy(disk_.data() + header_size, output.value.pbData, output.value.cbData);
  if (!SetFilePointerEx(file_, zero, nullptr, FILE_BEGIN))
    return fail(last_error(), ReleaseOutcome::refused);
  outcome_ = ReleaseOutcome::write_unknown;
  statistics_.write_attempted = true;
  const DWORD total = header_size + output.value.cbData;
  if (!WriteFile(file_, disk_.data(), total, &statistics_.written_bytes, nullptr))
    return fail(last_error(), ReleaseOutcome::write_unknown);
  if (statistics_.written_bytes != total)
    return fail(ERROR_WRITE_FAULT, ReleaseOutcome::write_unknown);
  statistics_.flush_attempted = true;
  if (!FlushFileBuffers(file_))
    return fail(last_error(), ReleaseOutcome::write_unknown);
  e = read_record();
  if (e)
    return e;
  outcome_ = ReleaseOutcome::written_verified;
  error_ = ERROR_SUCCESS;
  return ERROR_SUCCESS;
}
DWORD StorageRelease::verify() noexcept {
  if (outcome_ != ReleaseOutcome::opened || close_attempted_ || native_unknown_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = ReleaseOutcome::refused;
  const DWORD thread = no_thread();
  if (thread)
    return thread;
  const DWORD e = read_record();
  if (e)
    return e;
  outcome_ = ReleaseOutcome::read_verified;
  error_ = ERROR_SUCCESS;
  return ERROR_SUCCESS;
}
DWORD StorageRelease::read_record() noexcept {
  const auto failure =
      statistics_.write_attempted ? ReleaseOutcome::write_unknown : ReleaseOutcome::refused;
  LARGE_INTEGER size{}, zero{}, after{};
  if (!GetFileSizeEx(file_, &size) || !SetFilePointerEx(file_, zero, nullptr, FILE_BEGIN))
    return fail(last_error(), failure);
  if (size.QuadPart <= header_size || size.QuadPart > static_cast<LONGLONG>(disk_.size()) ||
      !context_unchanged())
    return fail(ERROR_INVALID_DATA, failure);
  DWORD received = 0, extra = 0;
  BYTE tail = 0;
  ++statistics_.read_calls;
  if (!ReadFile(file_, disk_.data(), static_cast<DWORD>(size.QuadPart), &received, nullptr))
    return fail(last_error(), failure);
  if (received != static_cast<DWORD>(size.QuadPart))
    return fail(ERROR_HANDLE_EOF, failure);
  ++statistics_.read_calls;
  if (!ReadFile(file_, &tail, 1, &extra, nullptr) || !GetFileSizeEx(file_, &after))
    return fail(last_error(), failure);
  statistics_.ciphertext_bytes = length(disk_.data() + 16);
  if (extra || after.QuadPart != size.QuadPart ||
      !std::equal(magic.begin(), magic.end(), disk_.begin()) || !statistics_.ciphertext_bytes ||
      statistics_.ciphertext_bytes > max_ciphertext || length(disk_.data() + 20) ||
      size.QuadPart != header_size + static_cast<LONGLONG>(statistics_.ciphertext_bytes))
    return fail(ERROR_INVALID_DATA, failure);
  auto& output = outputs_[1];
  if (output.called)
    return fail(ERROR_ALREADY_INITIALIZED, failure);
  output.called = true;
  ++statistics_.crypto_calls;
  DATA_BLOB source{statistics_.ciphertext_bytes, disk_.data() + header_size};
  DATA_BLOB entropy{static_cast<DWORD>(entropy_.size()), entropy_.data()};
  DWORD e = crypto_result(CryptUnprotectData(&source, nullptr, &entropy, nullptr, nullptr,
                                             CRYPTPROTECT_UI_FORBIDDEN, &output.value),
                          output, failure);
  if (e)
    return e;
  if (!output.value.pbData || output.value.cbData != release_binding_size)
    return fail(ERROR_INVALID_DATA, failure);
  ReleaseBindingData actual{};
  e = decode_release_binding({output.value.pbData, output.value.cbData}, actual);
  if (e || actual.installation != expected_.installation || actual.release != expected_.release ||
      (image_ && !same_image(actual.image, expected_.image)) || !context_unchanged())
    return fail(e ? e : ERROR_INVALID_DATA, failure);
  data_ = actual;
  return ERROR_SUCCESS;
}
std::optional<ReleaseBindingData> StorageRelease::record() const noexcept {
  if (close_attempted_ || native_unknown_ ||
      (outcome_ != ReleaseOutcome::written_verified && outcome_ != ReleaseOutcome::read_verified) ||
      !context_unchanged())
    return std::nullopt;
  return data_;
}
bool StorageRelease::close() noexcept {
  if (closed_)
    return true;
  if (native_unknown_ || close_attempted_)
    return false;
  close_attempted_ = true;
  const auto failed = [this](DWORD e) {
    native_unknown_ = true;
    close_error_ = e ? e : ERROR_INVALID_DATA;
    return false;
  };
  for (std::size_t i = outputs_.size(); i-- > 0;) {
    auto& blob = outputs_[i];
    if (blob.unknown || (blob.value.pbData && (!blob.known || blob.attempted)))
      return failed(ERROR_INVALID_DATA);
    if (blob.value.pbData) {
      blob.attempted = true;
      SecureZeroMemory(blob.value.pbData, blob.value.cbData);
      SetLastError(ERROR_SUCCESS);
      if (LocalFree(blob.value.pbData))
        return failed(last_error());
      blob.value = {};
      ++statistics_.crypto_frees;
    }
  }
  for (std::size_t i = descriptors_.size(); i-- > 0;) {
    auto& sd = descriptors_[i];
    if (!sd.value)
      continue;
    if (!sd.known || sd.attempted)
      return failed(ERROR_INVALID_DATA);
    sd.attempted = true;
    SetLastError(ERROR_SUCCESS);
    if (LocalFree(sd.value))
      return failed(last_error());
    sd.value = nullptr;
    ++statistics_.descriptor_frees;
  }
  if (file_) {
    if (!file_known_ || file_close_attempted_)
      return failed(ERROR_INVALID_DATA);
    file_close_attempted_ = true;
    if (!CloseHandle(file_))
      return failed(last_error());
    file_ = nullptr;
    ++statistics_.closed_handles;
  }
  for (auto* token : {&process_, &thread_}) {
    if (!token->value)
      continue;
    if (!token->known || token->attempted)
      return failed(ERROR_INVALID_DATA);
    token->attempted = true;
    if (!CloseHandle(token->value))
      return failed(last_error());
    token->value = nullptr;
    ++statistics_.closed_handles;
  }
  if (data_)
    SecureZeroMemory(&*data_, sizeof(*data_));
  data_.reset();
  SecureZeroMemory(&expected_, sizeof(expected_));
  SecureZeroMemory(plaintext_.data(), plaintext_.size());
  SecureZeroMemory(entropy_.data(), entropy_.size());
  SecureZeroMemory(disk_.data(), disk_.size());
  SecureZeroMemory(sid_.data(), sid_.size());
  state_ = nullptr;
  receipt_ = nullptr;
  image_ = nullptr;
  runtime_ = nullptr;
  directory_ = nullptr;
  closed_ = true;
  close_error_ = ERROR_SUCCESS;
  return true;
}

} // namespace maskproxy::owner
