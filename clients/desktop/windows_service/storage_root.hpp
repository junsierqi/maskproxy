#pragma once

#include "storage_object.hpp"

#include <winternl.h>

#include <array>
#include <string_view>

namespace maskproxy::owner {

// Complete stable native SD/SID allocations only, never serialized input.
// trusted_installer must be independently bound to NT SERVICE\TrustedInstaller;
// service-SID structure alone is not that identity. Directory ACE semantics.
bool ancestor_security_matches(PSECURITY_DESCRIPTOR descriptor, PSID trusted_installer) noexcept;
bool storage_root_path_matches(std::wstring_view path) noexcept;
// Borrowed original HANDLE only. Check the normalized volume-relative root
// name, without opening a path. A logical drive mapped to a subdirectory must
// not let traversal skip that subdirectory's physical ancestors.
DWORD inspect_storage_volume_root(HANDLE original) noexcept;

enum class StorageDirectoryOutcome { not_attempted, created, opened, refused, uncertain };

struct StorageDirectoryResult {
  StorageDirectoryOutcome outcome = StorageDirectoryOutcome::not_attempted;
  DWORD validation_error = ERROR_INVALID_DATA;
  LONG status = static_cast<LONG>(0xC0000001UL);
  LONG completion_status = static_cast<LONG>(0xC0000001UL);
  ULONG_PTR information = 0;
  HANDLE handle = nullptr;
};

// Inactive mechanical acquisition of the fixed "MaskProxyOwner" directory.
// original_parent must come from NtCreateFile and remain held. Production
// callers separately admit the complete ancestor chain, service identity and
// installation context. A successful acquisition does NOT admit the returned
// object's type/reparse/security policy or prove installation ownership.
// Before child I/O, inspect the actual original HANDLE with storage_object and
// storage_security; runtime admission additionally needs the installation receipt.
//
// Create requires a complete trusted native SD with a present, non-null,
// non-defaulted DACL. It never adopts a collision. Open-existing never creates
// or changes security. Both retain every native output, including unexpected
// handles, for caller diagnosis and explicit retirement; no close/delete/retry.
// Read/write sharing permits separate metadata readers; no delete sharing pins
// the acquired directory. The open-existing access mask is smaller, but is not
// a security boundary against other APIs run by the same principal.
StorageDirectoryResult create_storage_owner_directory(HANDLE original_parent,
                                                      PSECURITY_DESCRIPTOR descriptor) noexcept;
StorageDirectoryResult open_storage_owner_directory(HANDLE original_parent) noexcept;

enum class StorageRootMode { inspect, bootstrap_parent };
enum class StorageRootState { fresh, rejected, admitted, unknown, closed };

// Inactive parent capability, not an installer or ownership of existing OS dirs.
// Fixed OS ProgramFiles only. No files/directories created or permissions changed.
// Retain this object through explicit close(), including after open() fails.
// No destructor cleanup or copying: an unknown release must remain observable.
class StorageRoot {
public:
  StorageRoot() = default;
  StorageRoot(const StorageRoot&) = delete;
  StorageRoot& operator=(const StorageRoot&) = delete;
  DWORD open(StorageRootMode mode = StorageRootMode::inspect) noexcept;
  bool close() noexcept;
  StorageRootState state() const noexcept { return state_; }
  LONG native_status() const noexcept { return native_status_; }
  LONG completion_status() const noexcept {
    return count_ ? nodes_[count_ - 1].completion.Status : static_cast<LONG>(0xC0000001UL);
  }
  ULONG_PTR information() const noexcept {
    return count_ ? nodes_[count_ - 1].completion.Information : 0;
  }
  HRESULT folder_status() const noexcept { return folder_status_; }
  std::size_t attempted_directories() const noexcept { return count_; }
  std::size_t depth() const noexcept { return state_ == StorageRootState::admitted ? count_ : 0; }
  HANDLE directory() const noexcept;
  std::optional<StorageObjectIdentity> identity() const noexcept;
  std::wstring_view candidate_path() const noexcept;
  std::size_t closed_handles() const noexcept { return closed_handles_; }
  std::size_t freed_descriptors() const noexcept { return freed_descriptors_; }
  bool folder_released() const noexcept { return folder_released_; }

private:
  struct Node {
    HANDLE handle = nullptr;
    bool known = false, close_attempted = false;
    IO_STATUS_BLOCK completion{};
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    bool descriptor_known = false, free_attempted = false;
    std::optional<StorageObjectIdentity> identity;
  };
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  DWORD open_node(std::wstring_view name, HANDLE parent, bool last, StorageRootMode mode) noexcept;
  std::array<Node, 16> nodes_{};
  std::size_t count_ = 0, closed_handles_ = 0, freed_descriptors_ = 0;
  std::array<wchar_t, 1024> path_{};
  std::array<wchar_t, 8> native_drive_{};
  std::size_t path_length_ = 0;
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> trusted_installer_{};
  HANDLE thread_token_ = nullptr;
  bool token_known_ = false, token_close_attempted_ = false;
  PWSTR known_folder_ = nullptr;
  bool folder_release_attempted_ = false, folder_released_ = false;
  LONG native_status_ = static_cast<LONG>(0xC0000001UL);
  HRESULT folder_status_ = E_UNEXPECTED;
  StorageRootState state_ = StorageRootState::fresh;
};

} // namespace maskproxy::owner
