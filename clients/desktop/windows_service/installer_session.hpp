#pragma once

#include <windows.h>

#include <msi.h>
#include <string_view>

namespace maskproxy::owner {

// Public protocol data, never a secret or installation permission.
inline constexpr std::wstring_view installer_action_data = L"MaskProxyOwner/initialize/v1";
bool installer_context_matches(bool scheduled, bool rollback, bool commit,
                               std::wstring_view data) noexcept;

enum class InstallerSessionState { fresh, refused, admitted, native_unknown, closed };

// Necessary context checks only, NOT authentication of a package or permission
// to initialize storage. The trusted synchronous CA caller still establishes
// packaged-code provenance and exclusive service/image/root ownership.
// The borrowed MSI session must remain valid on its original action thread.
// Retain this owner through explicit close(), including failed admission.
// No destructor cleanup/retry; retain the whole owner on uncertain release.
class InstallerSession {
public:
  InstallerSession() = default;
  InstallerSession(const InstallerSession&) = delete;
  InstallerSession& operator=(const InstallerSession&) = delete;
  DWORD inspect(MSIHANDLE borrowed_session) noexcept;
  bool close() noexcept;
  InstallerSessionState state() const noexcept { return state_; }
  ULONG closed_tokens() const noexcept { return closed_tokens_; }

private:
  struct Token {
    HANDLE handle = nullptr;
    bool known = false, close_attempted = false;
  } thread_, process_;
  DWORD reject(DWORD error, bool unknown = false) noexcept;
  InstallerSessionState state_ = InstallerSessionState::fresh;
  bool close_attempted_ = false;
  ULONG closed_tokens_ = 0;
};

} // namespace maskproxy::owner
