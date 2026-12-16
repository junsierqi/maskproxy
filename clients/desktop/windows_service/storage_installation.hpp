#pragma once

#include "storage_identity.hpp"

namespace maskproxy::owner {

enum class InstallationOutcome {
  untouched,
  created,
  opened,
  written_verified,
  read_verified,
  refused,
  write_unknown,
  native_unknown
};

// Inactive fixed installation-receipt file, not an installer or recovery API.
// The caller authenticates the fixed service/initializer, admits original root
// and state SDs, and retains the verified state and its directory until close.
// create/open_existing acquire only: inspect the ACTUAL receipt file SD through
// file() before commit/verify, just as for StorageIdentity. Native descriptors
// are complete trusted allocations, never serialized/client memory.
// No destructor cleanup or copying; retain this owner on unknown native release.
class StorageInstallation {
public:
  static constexpr DWORD max_ciphertext = 16384, header_size = 24;
  StorageInstallation() = default;
  StorageInstallation(const StorageInstallation&) = delete;
  StorageInstallation& operator=(const StorageInstallation&) = delete;
  DWORD create(StorageIdentity& written_state, PSECURITY_DESCRIPTOR descriptor) noexcept;
  DWORD open_existing(StorageIdentity& verified_state) noexcept;
  DWORD commit() noexcept;
  DWORD verify() noexcept;
  bool close() noexcept; // Known resource retirement is not business completion.
  InstallationOutcome outcome() const noexcept { return outcome_; }
  HANDLE file() const noexcept;
  std::optional<InstallationReceiptData> record() const noexcept;
  bool valid_record() const noexcept;
  bool write_attempted() const noexcept { return write_attempted_; }
  bool flush_attempted() const noexcept { return flush_attempted_; }
  DWORD ciphertext_bytes() const noexcept { return ciphertext_bytes_; }
  ULONG crypto_calls() const noexcept { return crypto_calls_; }
  ULONG freed_outputs() const noexcept { return freed_outputs_; }
  ULONG closed_handles() const noexcept { return closed_handles_; }
  LONG native_status() const noexcept { return native_status_; }

private:
  struct Output {
    DATA_BLOB blob{};
    bool called = false, known = false, unknown = false, free_attempted = false;
  };
  DWORD prepare(StorageIdentity& state, bool creating) noexcept;
  DWORD no_impersonation() noexcept;
  DWORD bind_context() noexcept;
  DWORD context_unchanged() noexcept;
  DWORD read_record() noexcept;
  DWORD reject(DWORD error, InstallationOutcome result) noexcept;
  DWORD crypto_result(BOOL success, Output& output, InstallationOutcome failure) noexcept;
  StorageIdentity* state_ = nullptr; // Borrowed verified original owner, not a copied claim.
  HANDLE directory_ = nullptr, file_ = nullptr, thread_token_ = nullptr;
  bool file_known_ = false, token_known_ = false, context_known_ = false;
  bool close_attempted_ = false, closed_ = false, write_attempted_ = false,
       flush_attempted_ = false;
  std::array<Output, 2> outputs_{};
  StorageCreateResult creation_{};
  IO_STATUS_BLOCK completion_{};
  InstallationReceiptData expected_{};
  std::array<BYTE, 120> entropy_{};
  InstallationReceiptBytes plaintext_{};
  std::array<BYTE, header_size + max_ciphertext> disk_{};
  DWORD ciphertext_bytes_ = 0;
  LONG native_status_ = static_cast<LONG>(0xC0000001UL);
  ULONG crypto_calls_ = 0, freed_outputs_ = 0, closed_handles_ = 0;
  InstallationOutcome outcome_ = InstallationOutcome::untouched;
};

} // namespace maskproxy::owner
