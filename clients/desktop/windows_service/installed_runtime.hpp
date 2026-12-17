#pragma once

#include "storage_release.hpp"

namespace maskproxy::owner {

enum class InstalledRuntimeOutcome { fresh, refused, admitted };

struct InstalledRuntimeStatistics {
  ULONG thread_queries = 0, process_queries = 0, group_queries = 0;
  ULONG directory_requests = 0, closed_context_handles = 0, image_hashes = 0;
  std::size_t ancestor_attempts = 0;
  bool principal_context = false;
  RuntimeStatistics runtime;
  ReleaseStatistics release;
};

// Inactive existing-only composition, not an installer or public service entry.
// The trusted native caller independently authenticates the fixed service,
// package/current executing image and expected release digest. A complete stable
// native service SID is required, never serialized/client bytes or a credential.
// Actual SYSTEM/enabled-SID checks are necessary context, not that authority.
//
// Use one trusted operation thread; no concurrent calls or context mutation.
// All roots/data/image owners are private and remain held through known close.
// Unknown output/release retains this whole noncopy owner and its dependencies;
// no destructor cleanup, retry, create, repair, deletion or runtime fallback.
// Record admission is an observation, not continuous monitoring, freshness,
// original-writer recovery or permission to change networking.
class InstalledRuntime {
public:
  InstalledRuntime() = default;
  InstalledRuntime(const InstalledRuntime&) = delete;
  InstalledRuntime& operator=(const InstalledRuntime&) = delete;
  DWORD open_existing(PSID trusted_service_sid,
                      const InstallationImageDigest& trusted_release_digest) noexcept;
  std::optional<ReleaseBindingData> record() const noexcept;
  bool close() noexcept;
  InstalledRuntimeOutcome outcome() const noexcept { return outcome_; }
  DWORD error() const noexcept { return error_; }
  bool native_unknown() const noexcept { return native_unknown_; }
  bool closed() const noexcept { return closed_; }
  DWORD close_error() const noexcept { return close_error_; }
  InstalledRuntimeStatistics statistics() const noexcept;

private:
  struct Token {
    HANDLE value = nullptr;
    bool known = false, close_attempted = false;
  } thread_, process_;
  DWORD fail(DWORD error, bool unknown = false) noexcept;
  DWORD principal(PSID sid) noexcept;
  std::optional<ReleaseBindingData> current_record() const noexcept;
  InstallationImageRoot image_;
  StorageRoot root_;
  StorageDirectoryResult directory_;
  StorageRuntime runtime_;
  StorageRelease release_;
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid_{};
  bool directory_known_ = false, directory_close_attempted_ = false;
  bool close_attempted_ = false, native_unknown_ = false, closed_ = false;
  bool principal_context_ = false;
  ULONG thread_queries_ = 0, process_queries_ = 0, group_queries_ = 0;
  ULONG directory_requests_ = 0, closed_context_handles_ = 0;
  DWORD error_ = ERROR_INVALID_DATA, close_error_ = MAXDWORD;
  InstalledRuntimeOutcome outcome_ = InstalledRuntimeOutcome::fresh;
};

} // namespace maskproxy::owner
