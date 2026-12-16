#include "installation_image_security.hpp"

#include <aclapi.h>

#include <cstddef>

namespace maskproxy::owner {
namespace {
DWORD last_error() noexcept {
  const DWORD value = GetLastError();
  return value ? value : ERROR_INVALID_DATA;
}
} // namespace

bool installation_image_security_matches(PSECURITY_DESCRIPTOR descriptor,
                                         StorageObjectKind kind) noexcept {
  if ((kind != StorageObjectKind::file && kind != StorageObjectKind::directory) || !descriptor ||
      !IsValidSecurityDescriptor(descriptor) || GetSecurityDescriptorLength(descriptor) > 8192)
    return false;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) ||
      revision != SECURITY_DESCRIPTOR_REVISION ||
      control != (SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_DACL_PROTECTED))
    return false;
  PSID owner = nullptr, group = nullptr;
  BOOL defaulted = TRUE;
  if (!GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) || !owner || defaulted ||
      !IsWellKnownSid(owner, WinLocalSystemSid) ||
      !GetSecurityDescriptorGroup(descriptor, &group, &defaulted) || !group || defaulted ||
      !IsWellKnownSid(group, WinLocalSystemSid))
    return false;
  PACL acl = nullptr;
  BOOL present = FALSE;
  ACL_SIZE_INFORMATION size{};
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl ||
      defaulted || !IsValidAcl(acl) || acl->AclRevision != ACL_REVISION ||
      !GetAclInformation(acl, &size, sizeof(size), AclSizeInformation) || size.AceCount != 2 ||
      size.AclBytesInUse != acl->AclSize || size.AclBytesFree != 0)
    return false;
  const BYTE flags = static_cast<BYTE>(
      kind == StorageObjectKind::directory ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0);
  bool system = false, administrators = false;
  for (DWORD i = 0; i < 2; ++i) {
    void* value = nullptr;
    if (!GetAce(acl, i, &value) || !value)
      return false;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(value);
    constexpr std::size_t prefix = offsetof(ACCESS_ALLOWED_ACE, SidStart);
    if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != flags ||
        ace->Header.AceSize < prefix + 8 || ace->Mask != FILE_ALL_ACCESS)
      return false;
    auto* sid = &static_cast<ACCESS_ALLOWED_ACE*>(value)->SidStart;
    const auto* bytes = reinterpret_cast<const BYTE*>(sid);
    if (bytes[0] != SID_REVISION || bytes[1] > SID_MAX_SUB_AUTHORITIES ||
        ace->Header.AceSize != prefix + 8 + sizeof(DWORD) * bytes[1] || !IsValidSid(sid))
      return false;
    if (IsWellKnownSid(sid, WinLocalSystemSid) && !system)
      system = true;
    else if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) && !administrators)
      administrators = true;
    else
      return false;
  }
  return system && administrators;
}

DWORD InstallationImageSecurity::reject(DWORD error, bool unknown) noexcept {
  observation_.error = error ? error : ERROR_INVALID_DATA;
  state_ = unknown ? ImageSecurityState::native_unknown : ImageSecurityState::refused;
  return observation_.error;
}

DWORD InstallationImageSecurity::inspect(HANDLE original, StorageObjectKind kind) noexcept {
  if (state_ != ImageSecurityState::fresh || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  state_ = ImageSecurityState::refused;
  const auto object = observe_storage_object(original, kind);
  observation_.identity = object.identity;
  if (!object.identity)
    return reject(object.error);
  ++observation_.queries;
  const DWORD error = GetSecurityInfo(original, SE_FILE_OBJECT,
                                      OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                          DACL_SECURITY_INFORMATION,
                                      nullptr, nullptr, nullptr, nullptr, &descriptor_);
  if (error)
    return reject(error, descriptor_ != nullptr);
  known_ = descriptor_ != nullptr;
  if (!known_ || !IsValidSecurityDescriptor(descriptor_))
    return reject(ERROR_INVALID_SECURITY_DESCR);
  observation_.descriptor_bytes = GetSecurityDescriptorLength(descriptor_);
  if (observation_.descriptor_bytes > 8192)
    return reject(ERROR_INVALID_SECURITY_DESCR);
  observation_.security = installation_image_security_matches(descriptor_, kind);
  if (!observation_.security)
    return reject(ERROR_ACCESS_DENIED);
  observation_.error = ERROR_SUCCESS;
  state_ = ImageSecurityState::admitted;
  return ERROR_SUCCESS;
}

bool InstallationImageSecurity::close() noexcept {
  if (state_ == ImageSecurityState::closed)
    return true;
  if (state_ == ImageSecurityState::native_unknown || close_attempted_)
    return false;
  close_attempted_ = true;
  if (descriptor_) {
    if (!known_ || free_attempted_) {
      state_ = ImageSecurityState::native_unknown;
      close_error_ = ERROR_INVALID_DATA;
      return false;
    }
    free_attempted_ = true;
    SetLastError(ERROR_SUCCESS);
    if (LocalFree(descriptor_)) {
      state_ = ImageSecurityState::native_unknown;
      close_error_ = last_error();
      return false;
    }
    descriptor_ = nullptr;
    ++freed_descriptors_;
  }
  close_error_ = ERROR_SUCCESS;
  state_ = ImageSecurityState::closed;
  return true;
}

DWORD ProtectedInstallationImage::reject(DWORD error, bool unknown) noexcept {
  state_ = unknown ? ProtectedImageState::native_unknown : ProtectedImageState::refused;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD ProtectedInstallationImage::open_existing(
    HANDLE original_image_directory,
    const InstallationImageDigest& trusted_release_digest) noexcept {
  if (state_ != ProtectedImageState::fresh || close_attempted_)
    return ERROR_ALREADY_INITIALIZED;
  state_ = ProtectedImageState::refused;
  DWORD error = security_[0].inspect(original_image_directory, StorageObjectKind::directory);
  if (error)
    return reject(error, security_[0].state() == ImageSecurityState::native_unknown);
  error = image_.open(original_image_directory);
  if (error)
    return reject(error, image_.state() == InstallationImageState::native_unknown);
  error = security_[1].inspect(image_.file(), StorageObjectKind::file);
  if (error)
    return reject(error, security_[1].state() == ImageSecurityState::native_unknown);
  error = image_.verify(trusted_release_digest);
  if (error)
    return reject(error, image_.state() == InstallationImageState::native_unknown);
  const auto record = image_.record();
  const auto directory = security_[0].observation().identity,
             file = security_[1].observation().identity;
  if (!record || !directory || !file || record->directory != *directory || record->file != *file)
    return reject(ERROR_INVALID_DATA);
  state_ = ProtectedImageState::admitted;
  return ERROR_SUCCESS;
}

HANDLE ProtectedInstallationImage::file() const noexcept {
  return state_ == ProtectedImageState::admitted && !close_attempted_ ? image_.file() : nullptr;
}

std::optional<InstallationImageRecord> ProtectedInstallationImage::record() const noexcept {
  return state_ == ProtectedImageState::admitted && !close_attempted_ ? image_.record()
                                                                      : std::nullopt;
}

bool ProtectedInstallationImage::close() noexcept {
  if (state_ == ProtectedImageState::closed)
    return true;
  if (state_ == ProtectedImageState::native_unknown || close_attempted_)
    return false;
  close_attempted_ = true;
  if (!image_.close()) {
    reject(ERROR_INVALID_DATA, true);
    return false;
  }
  for (std::size_t i = security_.size(); i-- > 0;) {
    if (!security_[i].close()) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
  }
  state_ = ProtectedImageState::closed;
  return true;
}

} // namespace maskproxy::owner
