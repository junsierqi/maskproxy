#include "installed_initializer.hpp"
#include "storage_security.hpp"

#include <aclapi.h>
#include <cstring>

namespace maskproxy::owner {
namespace {
DWORD last_error() noexcept {
  const DWORD error = GetLastError();
  return error ? error : ERROR_INVALID_DATA;
}
bool service_sid(PSID sid) noexcept {
  constexpr std::array<BYTE, 12> prefix{1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0};
  return sid && IsValidSid(sid) && GetLengthSid(sid) == 32 &&
         std::memcmp(sid, prefix.data(), prefix.size()) == 0;
}
bool same_image(const InstallationImageRecord& left,
                const InstallationImageRecord& right) noexcept {
  return left.directory == right.directory && left.file == right.file &&
         left.digest == right.digest && left.bytes == right.bytes;
}
} // namespace

DWORD InstalledInitializer::fail(DWORD error, bool native_unknown, bool write_unknown) noexcept {
  outcome_ = InitializationOutcome::refused;
  error_ = error ? error : ERROR_INVALID_DATA;
  native_unknown_ = native_unknown_ || native_unknown;
  write_unknown_ = write_unknown_ || write_unknown;
  return error_;
}

DWORD InstalledInitializer::make_descriptor() noexcept {
  DWORD size = static_cast<DWORD>(system_.size());
  if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system_.data(), &size))
    return last_error();
  if (size != 12 ||
      !InitializeAcl(reinterpret_cast<PACL>(acl_.data()), static_cast<DWORD>(acl_.size()),
                     ACL_REVISION) ||
      !AddAccessAllowedAceEx(reinterpret_cast<PACL>(acl_.data()), ACL_REVISION, 0, FILE_ALL_ACCESS,
                             system_.data()) ||
      !AddAccessAllowedAceEx(reinterpret_cast<PACL>(acl_.data()), ACL_REVISION, 0, FILE_ALL_ACCESS,
                             sid_.data()) ||
      !InitializeSecurityDescriptor(&absolute_, SECURITY_DESCRIPTOR_REVISION) ||
      !SetSecurityDescriptorOwner(&absolute_, system_.data(), FALSE) ||
      !SetSecurityDescriptorGroup(&absolute_, system_.data(), FALSE) ||
      !SetSecurityDescriptorDacl(&absolute_, TRUE, reinterpret_cast<PACL>(acl_.data()), FALSE) ||
      !SetSecurityDescriptorControl(&absolute_, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
    return last_error();
  size = static_cast<DWORD>(descriptor_.size());
  if (!MakeSelfRelativeSD(&absolute_, descriptor_.data(), &size))
    return last_error();
  return size >= 20 && size <= descriptor_.size() &&
                 storage_security_matches(descriptor_.data(), sid_.data())
             ? ERROR_SUCCESS
             : ERROR_INVALID_SECURITY_DESCR;
}

DWORD InstalledInitializer::inspect_service() noexcept {
  ++service_inspections_;
  const auto observation = inspect_disabled_service(service_, image_.command());
  service_queries_ += observation.queries;
  if (observation.error)
    return observation.error;
  ++status_queries_;
  DWORD needed = 0;
  if (!QueryServiceStatusEx(service_, SC_STATUS_PROCESS_INFO,
                            reinterpret_cast<BYTE*>(&service_status_), sizeof(service_status_),
                            &needed))
    return last_error();
  // A fresh disabled service may report ERROR_SERVICE_NEVER_STARTED. Do not
  // invent an exit-code0 requirement or confuse this snapshot with ownership.
  return service_status_.dwServiceType == SERVICE_WIN32_OWN_PROCESS &&
                 service_status_.dwCurrentState == SERVICE_STOPPED &&
                 service_status_.dwProcessId == 0 && service_status_.dwControlsAccepted == 0
             ? ERROR_SUCCESS
             : ERROR_INVALID_DATA;
}

DWORD InstalledInitializer::admit(HANDLE original, StorageObjectKind kind,
                                  std::size_t slot) noexcept {
  auto& output = descriptors_[slot];
  ++descriptor_queries_;
  output.result = GetSecurityInfo(original, SE_FILE_OBJECT,
                                  OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                      DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, nullptr, nullptr, &output.value);
  if (output.result != ERROR_SUCCESS || !output.value)
    return fail(output.result, output.value != nullptr || output.result == ERROR_SUCCESS);
  output.known = true;
  if (!IsValidSecurityDescriptor(output.value))
    return fail(ERROR_INVALID_SECURITY_DESCR);
  output.bytes = GetSecurityDescriptorLength(output.value);
  if (!output.bytes || output.bytes > 8192 || !storage_security_matches(output.value, sid_.data()))
    return fail(ERROR_INVALID_SECURITY_DESCR);
  const auto observed = observe_storage_object(original, kind);
  if (observed.error || !observed.identity)
    return fail(observed.error);
  if (slot == 0)
    directory_identity_ = observed.identity;
  return ERROR_SUCCESS;
}

DWORD InstalledInitializer::initialize_fresh(MSIHANDLE session, SC_HANDLE service, PSID sid,
                                             const InstallationImageDigest& digest) noexcept {
  if (outcome_ != InitializationOutcome::fresh || close_attempted_ || closed_)
    return ERROR_ALREADY_INITIALIZED;
  outcome_ = InitializationOutcome::refused;
  ++requests_;
  if (!service_sid(sid))
    return fail(ERROR_INVALID_SID);
  if (!service || service == reinterpret_cast<SC_HANDLE>(INVALID_HANDLE_VALUE))
    return fail(ERROR_INVALID_HANDLE);
  std::memcpy(sid_.data(), sid, 32);
  service_ = service;
  ++installer_queries_;
  DWORD error = issuer_.inspect(session);
  if (error)
    return fail(error, issuer_.state() == InstallerSessionState::native_unknown);
  error = image_.open_existing(digest);
  if (error)
    return fail(error, image_.state() == ImageRootState::native_unknown);
  error = inspect_service();
  if (error)
    return fail(error);
  error = make_descriptor();
  if (error)
    return fail(error);
  error = root_.open(StorageRootMode::bootstrap_parent);
  if (error)
    return fail(error, root_.state() == StorageRootState::unknown);
  ++directory_requests_;
  directory_ = create_storage_owner_directory(root_.directory(), descriptor_.data());
  directory_known_ = directory_.outcome == StorageDirectoryOutcome::created &&
                     directory_.validation_error == 0 && directory_.status == 0 &&
                     directory_.completion_status == 0 && directory_.information == FILE_CREATED &&
                     directory_.handle && directory_.handle != INVALID_HANDLE_VALUE;
  if (!directory_known_) {
    const bool refusal =
        !directory_.handle &&
        ((directory_.outcome == StorageDirectoryOutcome::refused && directory_.status < 0) ||
         (directory_.outcome == StorageDirectoryOutcome::not_attempted &&
          directory_.validation_error));
    return fail(directory_.validation_error ? directory_.validation_error
                : directory_.status < 0     ? RtlNtStatusToDosError(directory_.status)
                                            : ERROR_INVALID_DATA,
                !refusal);
  }
  created_directory_ = true;
  error = admit(directory_.handle, StorageObjectKind::directory, 0);
  if (error)
    return error;
  error = state_.create(directory_.handle, descriptor_.data(), sid_.data());
  if (error)
    return fail(error, state_.outcome() == IdentityOutcome::native_unknown);
  error = admit(state_.file(), StorageObjectKind::file, 1);
  if (error)
    return error;
  error = state_.commit();
  if (error)
    return fail(error, state_.outcome() == IdentityOutcome::native_unknown,
                state_.write_attempted());
  error = receipt_.create(state_, descriptor_.data());
  if (error)
    return fail(error, receipt_.outcome() == InstallationOutcome::native_unknown);
  error = admit(receipt_.file(), StorageObjectKind::file, 2);
  if (error)
    return error;
  error = receipt_.commit();
  if (error)
    return fail(error, receipt_.outcome() == InstallationOutcome::native_unknown,
                receipt_.write_attempted());
  error = release_.create(state_, receipt_, image_, descriptor_.data(), sid_.data());
  if (error)
    return fail(error, release_.native_unknown());
  error = release_.commit();
  if (error)
    return fail(error, release_.native_unknown(), release_.statistics().write_attempted);
  error = inspect_service();
  if (error || !current_record())
    return fail(error);
  outcome_ = InitializationOutcome::initialized;
  error_ = ERROR_SUCCESS;
  return ERROR_SUCCESS;
}

std::optional<ReleaseBindingData> InstalledInitializer::current_record() const noexcept {
  if (!directory_known_ || !directory_identity_ ||
      issuer_.state() != InstallerSessionState::admitted)
    return std::nullopt;
  const auto observed = observe_storage_object(directory_.handle, StorageObjectKind::directory);
  const auto receipt = receipt_.record();
  const auto state = state_.receipt_data(receipt_.file());
  const auto release = release_.record();
  const auto image = image_.record();
  return !observed.error && observed.identity == directory_identity_ && state && receipt &&
                 release && image && *state == *receipt && release->installation == *receipt &&
                 release->installation.root == *directory_identity_ &&
                 same_image(release->image, *image)
             ? release
             : std::nullopt;
}

std::optional<ReleaseBindingData> InstalledInitializer::record() const noexcept {
  return outcome_ == InitializationOutcome::initialized && !native_unknown_ && !write_unknown_ &&
                 !closed_ && !close_attempted_
             ? current_record()
             : std::nullopt;
}

bool InstalledInitializer::free_descriptor(std::size_t slot) noexcept {
  auto& output = descriptors_[slot];
  if (!output.value)
    return true;
  if (!output.known || output.free_attempted)
    return false;
  output.free_attempted = true;
  if (LocalFree(output.value))
    return false;
  output.value = nullptr;
  ++descriptor_frees_;
  return true;
}

bool InstalledInitializer::close() noexcept {
  if (closed_)
    return true;
  if (native_unknown_ || write_unknown_ || close_attempted_)
    return false;
  close_attempted_ = true;
  const auto unknown = [this](DWORD error) {
    native_unknown_ = true;
    close_error_ = error ? error : ERROR_INVALID_DATA;
    return false;
  };
  if (!release_.close())
    return unknown(release_.close_error());
  if (!receipt_.close() || !state_.close() || !free_descriptor(2) || !free_descriptor(1))
    return unknown(ERROR_INVALID_DATA);
  if (directory_.handle) {
    if (!directory_known_ || directory_close_attempted_)
      return unknown(ERROR_INVALID_DATA);
    directory_close_attempted_ = true;
    if (!CloseHandle(directory_.handle))
      return unknown(last_error());
    directory_.handle = nullptr;
    ++directory_closes_;
  }
  if (!free_descriptor(0) || !root_.close() || !image_.close() || !issuer_.close())
    return unknown(ERROR_INVALID_DATA);
  SecureZeroMemory(sid_.data(), sid_.size());
  SecureZeroMemory(system_.data(), system_.size());
  SecureZeroMemory(acl_.data(), acl_.size());
  SecureZeroMemory(descriptor_.data(), descriptor_.size());
  service_ = nullptr; // Release the borrow, never CloseServiceHandle/MsiCloseHandle.
  closed_ = true;
  close_error_ = ERROR_SUCCESS;
  return true;
}

InitializationStatistics InstalledInitializer::statistics() const noexcept {
  return {requests_,
          installer_queries_,
          service_inspections_,
          service_queries_,
          status_queries_,
          descriptor_queries_,
          descriptor_frees_,
          directory_requests_,
          directory_closes_,
          issuer_.closed_tokens(),
          image_.hash_calls(),
          state_.crypto_calls(),
          receipt_.crypto_calls(),
          root_.attempted_directories() + image_.attempted_ancestors(),
          created_directory_,
          state_.write_attempted(),
          receipt_.write_attempted(),
          release_.statistics()};
}

} // namespace maskproxy::owner
