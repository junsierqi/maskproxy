#pragma once

#include "installation_image_security.hpp"
#include "storage_root.hpp"

#include <span>

namespace maskproxy::owner {

inline constexpr std::wstring_view installation_image_directory = L"MaskProxy";
inline constexpr std::size_t installation_image_command_capacity = 1152;

// Formatting only, not OS admission, release provenance or installation authority.
// Complete non-overlapping caller buffers; failure leaves output unchanged.
// Returns quoted length excluding NUL, or zero for invalid path/short output.
std::size_t format_installation_image_command(std::wstring_view program_files,
                                              std::span<wchar_t> output) noexcept;

enum class ImageRootState { fresh, refused, admitted, native_unknown, closed };

// Inactive existing-only OS-chain/image capability. Never creates/repairs/executes.
// Independently authenticate the expected release digest in trusted packaged code.
// Privately retains original StorageRoot inspect ancestors, fixed existing
// MaskProxy directory and exact protected image. Data leaf MaskProxyOwner differs.
// Only admitted owners publish a record/quoted comparison command. This is not
// initializer authority or continuous ACL/DOS-device-mapping monitoring.
// Keep the whole noncopy owner through explicit once-only close. Child uncertainty
// blocks parent release. No destructor cleanup/retry or mutable child exposure.
class InstallationImageRoot {
public:
  InstallationImageRoot() = default;
  InstallationImageRoot(const InstallationImageRoot&) = delete;
  InstallationImageRoot& operator=(const InstallationImageRoot&) = delete;
  DWORD open_existing(const InstallationImageDigest& trusted_release_digest) noexcept;
  bool close() noexcept;
  ImageRootState state() const noexcept { return state_; }
  HANDLE file() const noexcept;
  std::optional<InstallationImageRecord> record() const noexcept;
  std::wstring_view command() const noexcept;
  std::size_t ancestor_depth() const noexcept { return root_.depth(); }
  std::size_t attempted_ancestors() const noexcept { return root_.attempted_directories(); }
  std::size_t closed_handles() const noexcept {
    return root_.closed_handles() + directory_closes_ + image_.closed_handles();
  }
  std::size_t freed_descriptors() const noexcept {
    return root_.freed_descriptors() + image_.freed_descriptors();
  }
  bool folder_released() const noexcept { return root_.folder_released(); }
  ULONG hash_calls() const noexcept { return image_.hash_calls(); }
  DWORD bytes_read() const noexcept { return image_.bytes_read(); }
  LONG native_status() const noexcept { return native_status_; }
  LONG completion_status() const noexcept { return completion_.Status; }
  ULONG_PTR information() const noexcept { return completion_.Information; }

private:
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  StorageRoot root_;
  HANDLE directory_ = nullptr;
  bool directory_known_ = false, directory_close_attempted_ = false, close_attempted_ = false;
  ULONG directory_closes_ = 0;
  IO_STATUS_BLOCK completion_{};
  LONG native_status_ = static_cast<LONG>(0xC0000001UL);
  ProtectedInstallationImage image_;
  std::array<wchar_t, installation_image_command_capacity> command_{};
  std::size_t command_length_ = 0;
  ImageRootState state_ = ImageRootState::fresh;
};

} // namespace maskproxy::owner
