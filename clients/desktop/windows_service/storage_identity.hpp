#pragma once

#include "storage_create.hpp"
#include "storage_object.hpp"
#include "storage_receipt.hpp"

#include <wincrypt.h>
#include <winternl.h>

#include <array>
#include <optional>

namespace maskproxy::owner {

enum class IdentityOutcome {
  untouched,
  created,
  opened,
  written_verified,
  read_verified,
  refused,
  write_unknown,
  native_unknown
};

// Inactive data component, not installation/recovery or service authorization.
// Caller authenticates the fixed service and admits the original directory via
// 218/224. SID/SD inputs are complete stable trusted native allocations, not
// client bytes. A service-SID prefix is only a format check here.
//
// create/open_existing acquire only. Inspect the actual file SD through file()
// BEFORE commit/verify. No policy callbacks, automatic initialization, overwrite,
// truncation or deletion. The caller retains the original directory until close
// succeeds, and retains this entire noncopy object on any unknown release.
class StorageIdentity {
public:
  static constexpr DWORD max_ciphertext = 16384;
  static constexpr DWORD header_size = 24;
  static constexpr DWORD plaintext_size = 160;
  StorageIdentity() = default;
  StorageIdentity(const StorageIdentity&) = delete;
  StorageIdentity& operator=(const StorageIdentity&) = delete;
  DWORD create(HANDLE directory, PSECURITY_DESCRIPTOR descriptor, PSID service_sid) noexcept;
  DWORD open_existing(HANDLE directory, PSID service_sid) noexcept;
  DWORD commit() noexcept;
  DWORD verify() noexcept;
  bool close() noexcept; // No destructor cleanup; inspect data outcome separately.
  IdentityOutcome outcome() const noexcept { return outcome_; }
  bool valid_record() const noexcept;
  HANDLE file() const noexcept;
  std::optional<std::array<BYTE, 32>> nonce() const noexcept;
  // Borrowed original context from a verified record only. These observations
  // do not authenticate a service/initializer or authorize installation/recovery.
  // Caller retains this identity and its original directory through receipt I/O.
  HANDLE verified_directory() const noexcept;
  std::optional<InstallationReceiptData> receipt_data(HANDLE original_receipt) const noexcept;
  DWORD ciphertext_bytes() const noexcept { return ciphertext_bytes_; }
  LONG native_status() const noexcept { return native_status_; }
  ULONG crypto_calls() const noexcept { return crypto_calls_; }
  ULONG freed_outputs() const noexcept { return freed_outputs_; }
  ULONG closed_handles() const noexcept { return closed_handles_; }
  bool write_attempted() const noexcept { return write_attempted_; }
  bool flush_attempted() const noexcept { return flush_attempted_; }

private:
  struct Output {
    DATA_BLOB blob{};
    bool called = false, known = false, unknown = false, free_attempted = false;
  };
  DWORD prepare(HANDLE directory, PSID sid) noexcept;
  DWORD no_impersonation() noexcept;
  DWORD bind_context() noexcept;
  DWORD context_unchanged() noexcept;
  DWORD read_record(bool compare_nonce) noexcept;
  DWORD reject(DWORD error, IdentityOutcome result) noexcept;
  DWORD crypto_result(BOOL success, Output& output, IdentityOutcome failure) noexcept;
  std::array<Output, 2> outputs_{};
  StorageCreateResult creation_{};
  HANDLE directory_ = nullptr; // Borrowed, never closed here.
  HANDLE file_ = nullptr, thread_token_ = nullptr;
  bool file_known_ = false, token_known_ = false;
  bool close_attempted_ = false, closed_ = false;
  bool write_attempted_ = false, flush_attempted_ = false;
  IO_STATUS_BLOCK completion_{};
  std::array<BYTE, 96> entropy_{};
  std::array<BYTE, plaintext_size> plaintext_{};
  std::array<BYTE, header_size + max_ciphertext> disk_{};
  std::array<BYTE, 32> nonce_{};
  DWORD ciphertext_bytes_ = 0;
  LONG native_status_ = static_cast<LONG>(0xC0000001UL);
  ULONG crypto_calls_ = 0, freed_outputs_ = 0, closed_handles_ = 0;
  IdentityOutcome outcome_ = IdentityOutcome::untouched;
};

} // namespace maskproxy::owner
