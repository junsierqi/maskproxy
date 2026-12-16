#pragma once

#include "storage_object.hpp"

#include <winternl.h>

#include <array>
#include <optional>

namespace maskproxy::owner {

using InstallationImageDigest = std::array<BYTE, 32>;

struct InstallationImageRecord {
  StorageObjectIdentity directory, file;
  InstallationImageDigest digest{};
  DWORD bytes = 0;
};

enum class InstallationImageState { fresh, opened, verified, refused, native_unknown, closed };

// Inactive read-only acquisition/content component, NOT package authentication
// or initialization permission. The caller admits and retains the original
// image directory/ancestors and independently authenticates the release digest.
// open() acquires only the fixed existing "maskproxy-owner.exe" leaf. Before
// verify(), the caller must query/admit the ACTUAL file SD through file().
// The borrowed file is for metadata queries only: do not read/reposition/close it.
// Read sharing denies new write/delete handle opens, not arbitrary privileged
// or existing mapped writers. Actual ACL/provenance remain mandatory.
// Retain this noncopy owner through explicit close(), including failed open.
// No destructor cleanup/retry; native_unknown retains the original output.
class InstallationImage {
public:
  static constexpr DWORD max_bytes = 16 * 1024 * 1024;
  InstallationImage() = default;
  InstallationImage(const InstallationImage&) = delete;
  InstallationImage& operator=(const InstallationImage&) = delete;
  DWORD open(HANDLE original_image_directory) noexcept;
  DWORD verify(const InstallationImageDigest& trusted_release_digest) noexcept;
  bool close() noexcept;
  HANDLE file() const noexcept;
  std::optional<InstallationImageRecord> record() const noexcept;
  InstallationImageState state() const noexcept { return state_; }
  LONG native_status() const noexcept { return native_status_; }
  LONG completion_status() const noexcept { return completion_.Status; }
  ULONG_PTR information() const noexcept { return completion_.Information; }
  DWORD bytes_read() const noexcept { return bytes_read_; }
  ULONG read_calls() const noexcept { return read_calls_; }
  ULONG hash_calls() const noexcept { return hash_calls_; }
  ULONG closed_handles() const noexcept { return closed_handles_; }
  bool close_attempted() const noexcept { return close_attempted_; }
  bool has_native_output() const noexcept { return file_ != nullptr; }

private:
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  DWORD unchanged(DWORD bytes) const noexcept;
  HANDLE directory_ = nullptr, file_ = nullptr;
  bool file_known_ = false, verify_attempted_ = false, close_attempted_ = false;
  IO_STATUS_BLOCK completion_{};
  LONG native_status_ = static_cast<LONG>(0xC0000001UL);
  StorageObjectIdentity directory_identity_{}, file_identity_{};
  std::optional<InstallationImageRecord> record_;
  DWORD bytes_read_ = 0;
  ULONG read_calls_ = 0, hash_calls_ = 0, closed_handles_ = 0;
  InstallationImageState state_ = InstallationImageState::fresh;
};

} // namespace maskproxy::owner
