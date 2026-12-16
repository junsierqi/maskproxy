#pragma once

#include "installation_image_root.hpp"
#include "release_binding.hpp"
#include "storage_runtime.hpp"

namespace maskproxy::owner {

enum class ReleaseOutcome {
  fresh,
  refused,
  created,
  opened,
  written_verified,
  read_verified,
  write_unknown
};
struct ReleaseSecurityObservation {
  DWORD result = MAXDWORD, bytes = 0;
  bool admitted = false;
};
struct ReleaseStatistics {
  ULONG thread_queries = 0, process_queries = 0, descriptor_queries = 0, descriptor_frees = 0;
  ULONG file_acquires = 0, crypto_calls = 0, crypto_frees = 0, read_calls = 0, closed_handles = 0;
  DWORD ciphertext_bytes = 0, written_bytes = 0;
  bool write_attempted = false, flush_attempted = false, primary_system = false;
};

// Inactive protected fixed "release" file; not initializer/service authentication.
// Caller authenticates fixed service/initializer and a complete trusted native
// SID. Keep borrowed original directory/live parent owners through known close.
// Writer requires live written state/receipt and admitted image; reader requires
// a live admitted Runtime. A parsed record/caller path alone is never sufficient.
// Actual strict SYS/service-SID descriptors precede content I/O. DPAPI is current
// primary SYSTEM, no thread impersonation. Runtime never calls create/commit.
// No retry/repair/overwrite/delete or destructor cleanup; unknown retains the
// entire owner and parents. Business outcome/error survive native close failure.
// Data record admission is not whole-runtime image admission/rollback freshness.
class StorageRelease {
public:
  static constexpr DWORD header_size = 24, max_ciphertext = 16384;
  StorageRelease() = default;
  StorageRelease(const StorageRelease&) = delete;
  StorageRelease& operator=(const StorageRelease&) = delete;
  DWORD create(StorageIdentity& state, StorageInstallation& receipt, InstallationImageRoot& image,
               PSECURITY_DESCRIPTOR descriptor, PSID trusted_service_sid) noexcept;
  DWORD open_existing(HANDLE original_directory, StorageRuntime& runtime,
                      PSID trusted_service_sid) noexcept;
  DWORD commit() noexcept;
  DWORD verify() noexcept;
  bool close() noexcept;
  std::optional<ReleaseBindingData> record() const noexcept;
  ReleaseOutcome outcome() const noexcept { return outcome_; }
  DWORD error() const noexcept { return error_; }
  bool native_unknown() const noexcept { return native_unknown_; }
  bool closed() const noexcept { return closed_; }
  DWORD close_error() const noexcept { return close_error_; }
  bool created_file() const noexcept { return created_file_; }
  std::optional<StorageObjectIdentity> file_identity() const noexcept { return file_identity_; }
  ReleaseStatistics statistics() const noexcept { return statistics_; }
  const std::array<ReleaseSecurityObservation, 4>& security_observations() const noexcept {
    return observations_;
  }
  LONG native_status() const noexcept { return native_status_; }
  LONG completion_status() const noexcept { return completion_.Status; }
  ULONG_PTR information() const noexcept { return completion_.Information; }

private:
  struct Descriptor {
    PSECURITY_DESCRIPTOR value = nullptr;
    bool known = false, attempted = false;
  };
  struct Blob {
    DATA_BLOB value{};
    bool called = false, known = false, unknown = false, attempted = false;
  };
  struct Token {
    HANDLE value = nullptr;
    bool known = false, attempted = false;
  };
  DWORD fail(DWORD error, ReleaseOutcome outcome, bool unknown = false) noexcept;
  DWORD begin() noexcept;
  DWORD no_thread() noexcept;
  DWORD prepare_context(HANDLE directory, const InstallationReceiptData& receipt,
                        PSID sid) noexcept;
  DWORD admit(HANDLE original, StorageObjectKind kind, std::size_t slot) noexcept;
  DWORD acquire(bool create, PSECURITY_DESCRIPTOR descriptor) noexcept;
  DWORD bind_context() noexcept;
  bool context_unchanged() const noexcept;
  DWORD crypto_result(BOOL success, Blob& output, ReleaseOutcome failure) noexcept;
  DWORD read_record() noexcept;
  StorageIdentity* state_ = nullptr;
  StorageInstallation* receipt_ = nullptr;
  InstallationImageRoot* image_ = nullptr;
  StorageRuntime* runtime_ = nullptr;
  HANDLE directory_ = nullptr, file_ = nullptr;
  bool file_known_ = false, created_file_ = false, file_close_attempted_ = false;
  bool context_known_ = false, native_unknown_ = false, close_attempted_ = false, closed_ = false;
  DWORD error_ = ERROR_INVALID_DATA, close_error_ = MAXDWORD;
  IO_STATUS_BLOCK completion_{};
  LONG native_status_ = static_cast<LONG>(0xC0000001UL);
  std::optional<StorageObjectIdentity> file_identity_;
  std::optional<ReleaseBindingData> data_;
  ReleaseBindingData expected_{};
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid_{};
  std::array<Descriptor, 4> descriptors_{};
  std::array<ReleaseSecurityObservation, 4> observations_{};
  std::array<Blob, 2> outputs_{};
  Token thread_, process_;
  std::array<BYTE, 224> entropy_{};
  ReleaseBindingBytes plaintext_{};
  std::array<BYTE, header_size + max_ciphertext> disk_{};
  ReleaseStatistics statistics_;
  ReleaseOutcome outcome_ = ReleaseOutcome::fresh;
};

} // namespace maskproxy::owner
