#pragma once

#include "installation_image.hpp"

namespace maskproxy::owner {

// Complete stable native SD allocation only, never serialized/client bytes.
// App image objects use FILE rights, unlike SCM service objects. Only SYSTEM
// and Administrators may write; both are inside the privileged threat boundary.
// Directory ACEs inherit to files/subdirectories; file ACEs must be plain.
bool installation_image_security_matches(PSECURITY_DESCRIPTOR descriptor,
                                         StorageObjectKind kind) noexcept;

struct InstallationImageSecurityInspection {
  DWORD error = ERROR_INVALID_SECURITY_DESCR;
  ULONG queries = 0;
  DWORD descriptor_bytes = 0;
  std::optional<StorageObjectIdentity> identity;
  bool security = false;
};

enum class ImageSecurityState { fresh, refused, admitted, native_unknown, closed };

// File-aware original HANDLE query. GetKernelObjectSecurity is insufficient:
// the observed file view omits an INHERITED_ACE marker retained by GetSecurityInfo.
// The 8192 bound limits admitted descriptor length, NOT the API's allocation.
// The native output slot exists before the call; error plus non-null output is
// unknown, never blindly freed. Explicit once-only close preserves query facts
// separately from release. No destructor cleanup/retry or borrowed-HANDLE close.
class InstallationImageSecurity {
public:
  InstallationImageSecurity() = default;
  InstallationImageSecurity(const InstallationImageSecurity&) = delete;
  InstallationImageSecurity& operator=(const InstallationImageSecurity&) = delete;
  DWORD inspect(HANDLE original, StorageObjectKind kind) noexcept;
  bool close() noexcept;
  const InstallationImageSecurityInspection& observation() const noexcept { return observation_; }
  ImageSecurityState state() const noexcept { return state_; }
  ULONG freed_descriptors() const noexcept { return freed_descriptors_; }
  bool has_native_output() const noexcept { return descriptor_ != nullptr; }
  bool free_attempted() const noexcept { return free_attempted_; }
  DWORD close_error() const noexcept { return close_error_; }

private:
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  PSECURITY_DESCRIPTOR descriptor_ = nullptr;
  bool known_ = false, close_attempted_ = false, free_attempted_ = false;
  ULONG freed_descriptors_ = 0;
  DWORD close_error_ = MAXDWORD;
  InstallationImageSecurityInspection observation_;
  ImageSecurityState state_ = ImageSecurityState::fresh;
};

enum class ProtectedImageState { fresh, refused, admitted, native_unknown, closed };

// Inactive existing-only object gate, not initializer/package authentication.
// Caller admits and retains the original image directory's OS ancestor chain,
// authenticates the expected release digest, and retains this whole owner.
// Actual directory SD precedes file acquisition; actual file SD precedes content.
// No mutable child exposure, path/policy callback, create, repair or execution.
// Point-in-time descriptor admission is not continuous ACL monitoring.
class ProtectedInstallationImage {
public:
  ProtectedInstallationImage() = default;
  ProtectedInstallationImage(const ProtectedInstallationImage&) = delete;
  ProtectedInstallationImage& operator=(const ProtectedInstallationImage&) = delete;
  DWORD open_existing(HANDLE original_image_directory,
                      const InstallationImageDigest& trusted_release_digest) noexcept;
  bool close() noexcept; // No destructor cleanup/retry; retain native_unknown.
  HANDLE file() const noexcept;
  std::optional<InstallationImageRecord> record() const noexcept;
  ProtectedImageState state() const noexcept { return state_; }
  std::array<InstallationImageSecurityInspection, 2> inspections() const noexcept {
    return {security_[0].observation(), security_[1].observation()};
  }
  ULONG descriptor_queries() const noexcept {
    return security_[0].observation().queries + security_[1].observation().queries;
  }
  ULONG freed_descriptors() const noexcept {
    return security_[0].freed_descriptors() + security_[1].freed_descriptors();
  }
  ULONG hash_calls() const noexcept { return image_.hash_calls(); }
  DWORD bytes_read() const noexcept { return image_.bytes_read(); }
  ULONG closed_handles() const noexcept { return image_.closed_handles(); }
  bool has_native_output() const noexcept { return image_.has_native_output(); }

private:
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  InstallationImage image_;
  std::array<InstallationImageSecurity, 2> security_{};
  bool close_attempted_ = false;
  ProtectedImageState state_ = ProtectedImageState::fresh;
};

} // namespace maskproxy::owner
