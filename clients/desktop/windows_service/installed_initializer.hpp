#pragma once

#include "installer_session.hpp"
#include "service_installation.hpp"
#include "storage_release.hpp"

namespace maskproxy::owner {

enum class InitializationOutcome { fresh, refused, initialized };

struct InitializationStatistics {
  ULONG requests = 0, installer_queries = 0, service_inspections = 0, service_queries = 0;
  ULONG status_queries = 0, descriptor_queries = 0, descriptor_frees = 0;
  ULONG directory_requests = 0, directory_closes = 0, issuer_token_closes = 0;
  ULONG image_hashes = 0, state_crypto = 0, receipt_crypto = 0;
  std::size_t ancestor_attempts = 0;
  bool created_directory = false, state_write = false, receipt_write = false;
  ReleaseStatistics release;
};

// Inactive create-only composition, NOT an authenticated package/CA entry point.
// Its trusted synchronous caller independently authenticates packaged code,
// the exclusively created fixed service and its SID, and the original image's
// release digest. Public MSI markers, SID syntax and stopped PID0 are necessary
// observations, not that authority or proof that an earlier writer retired.
// Keep the borrowed MSI session valid on its original action thread and retain
// the original SCM owner until this whole owner closes known. Never start the
// disabled service here. One trusted operation thread; no context mutation.
//
// No runtime fallback, repair, deletion, rollback or destructor cleanup. A known
// refusal can leave an incomplete protected store; close does not authorize its
// adoption/cleanup. Uncertain native output, write/readback or retirement retains
// the entire owner and dependencies without retry. No mutable children escape.
class InstalledInitializer {
public:
  InstalledInitializer() = default;
  InstalledInitializer(const InstalledInitializer&) = delete;
  InstalledInitializer& operator=(const InstalledInitializer&) = delete;
  DWORD initialize_fresh(MSIHANDLE original_session, SC_HANDLE original_service,
                         PSID trusted_service_sid,
                         const InstallationImageDigest& trusted_release_digest) noexcept;
  std::optional<ReleaseBindingData> record() const noexcept;
  bool close() noexcept;
  InitializationOutcome outcome() const noexcept { return outcome_; }
  DWORD error() const noexcept { return error_; }
  bool native_unknown() const noexcept { return native_unknown_; }
  bool write_unknown() const noexcept { return write_unknown_; }
  bool closed() const noexcept { return closed_; }
  DWORD close_error() const noexcept { return close_error_; }
  InitializationStatistics statistics() const noexcept;

private:
  struct Descriptor {
    PSECURITY_DESCRIPTOR value = nullptr;
    DWORD result = MAXDWORD, bytes = 0;
    bool known = false, free_attempted = false;
  };
  DWORD fail(DWORD error, bool native_unknown = false, bool write_unknown = false) noexcept;
  DWORD make_descriptor() noexcept;
  DWORD inspect_service() noexcept;
  DWORD admit(HANDLE original, StorageObjectKind kind, std::size_t slot) noexcept;
  bool free_descriptor(std::size_t slot) noexcept;
  std::optional<ReleaseBindingData> current_record() const noexcept;
  InstallerSession issuer_;
  InstallationImageRoot image_;
  StorageRoot root_;
  StorageDirectoryResult directory_;
  StorageIdentity state_;
  StorageInstallation receipt_;
  StorageRelease release_;
  SC_HANDLE service_ = nullptr; // Borrowed, never closed or reconfigured here.
  SERVICE_STATUS_PROCESS service_status_{};
  std::array<Descriptor, 3> descriptors_{};
  std::optional<StorageObjectIdentity> directory_identity_;
  alignas(SID) std::array<BYTE, 32> sid_{};
  alignas(SID) std::array<BYTE, SECURITY_MAX_SID_SIZE> system_{};
  alignas(ACL) std::array<BYTE, 68> acl_{};
  SECURITY_DESCRIPTOR absolute_{};
  alignas(SECURITY_DESCRIPTOR) std::array<BYTE, 256> descriptor_{};
  InitializationOutcome outcome_ = InitializationOutcome::fresh;
  DWORD error_ = ERROR_INVALID_DATA, close_error_ = MAXDWORD;
  ULONG requests_ = 0, installer_queries_ = 0, service_inspections_ = 0, service_queries_ = 0;
  ULONG status_queries_ = 0, descriptor_queries_ = 0, descriptor_frees_ = 0;
  ULONG directory_requests_ = 0, directory_closes_ = 0;
  bool directory_known_ = false, directory_close_attempted_ = false, created_directory_ = false;
  bool native_unknown_ = false, write_unknown_ = false, close_attempted_ = false, closed_ = false;
};

} // namespace maskproxy::owner
