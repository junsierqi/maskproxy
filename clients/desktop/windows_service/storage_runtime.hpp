#pragma once

#include "storage_installation.hpp"

namespace maskproxy::owner {

enum class RuntimeOutcome { fresh, refused, admitted, native_unknown, closed };

struct RuntimeStatistics {
  ULONG descriptor_queries = 0, freed_descriptors = 0, closed_token_handles = 0;
  ULONG state_crypto = 0, state_frees = 0, state_handles = 0;
  ULONG receipt_crypto = 0, receipt_frees = 0, receipt_handles = 0;
};

// Inactive existing-only reader, not a service/installer authentication API.
// Caller independently authenticates the fixed service/image and admits the
// original OS ancestors. Keep its original admitted directory HANDLE alive
// through explicit close(), including after an unsuccessful open_existing().
// service_sid is a complete stable trusted native SID, never client bytes.
//
// Actual directory/state/receipt objects and SDs are checked before data reads.
// Child owners are private; no initialization, repair, mutation or deletion API.
// Admission is an observation, not continuous ACL monitoring, freshness or
// old-writer retirement. Later operational writes need separate authorization.
// No destructor cleanup/copying; retain this whole owner on uncertain release.
class StorageRuntime {
public:
  StorageRuntime() = default;
  StorageRuntime(const StorageRuntime&) = delete;
  StorageRuntime& operator=(const StorageRuntime&) = delete;
  DWORD open_existing(HANDLE original_directory, PSID service_sid) noexcept;
  bool close() noexcept;
  RuntimeOutcome outcome() const noexcept { return outcome_; }
  std::optional<InstallationReceiptData> record() const noexcept;
  RuntimeStatistics statistics() const noexcept;
  DWORD state_ciphertext_bytes() const noexcept { return identity_.ciphertext_bytes(); }
  DWORD receipt_ciphertext_bytes() const noexcept { return installation_.ciphertext_bytes(); }

private:
  struct Descriptor {
    PSECURITY_DESCRIPTOR value = nullptr;
    bool known = false, free_attempted = false;
  };
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  DWORD admit(HANDLE original, StorageObjectKind kind, PSID sid, std::size_t slot) noexcept;
  StorageIdentity identity_;
  StorageInstallation installation_;
  std::array<Descriptor, 3> descriptors_{};
  HANDLE thread_token_ = nullptr;
  bool token_known_ = false, close_attempted_ = false;
  ULONG descriptor_queries_ = 0, freed_descriptors_ = 0, closed_token_handles_ = 0;
  RuntimeOutcome outcome_ = RuntimeOutcome::fresh;
};

} // namespace maskproxy::owner
