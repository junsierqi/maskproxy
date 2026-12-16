#pragma once

#include <windows.h>

#include <cstddef>
#include <span>
#include <string_view>

namespace maskproxy::owner {

// Complete stable native descriptor only, not serialized/untrusted bytes.
// Service rights differ from file rights. Policy permits only SYSTEM and
// Administrators, within the documented privileged threat boundary.
bool installed_service_security_matches(PSECURITY_DESCRIPTOR descriptor) noexcept;

// Native QUERY_SERVICE_CONFIGW and its strings must occupy this same bounded
// allocation. The quoted command comes from the caller's trusted pinned image,
// never client input. This comparison does not establish image provenance.
bool disabled_service_configuration_matches(std::span<const std::byte> allocation,
                                            std::wstring_view trusted_command) noexcept;

struct ServiceInstallationInspection {
  DWORD error = ERROR_INVALID_DATA;
  ULONG queries = 0;
  bool configuration = false, sid_type = false, security = false;
};

// Inactive read-only observation, not service ownership or install permission.
// Caller authenticates initializer and retains the original service from its
// exclusive creation, trusted image and admitted ancestors. No open-by-name,
// creation, permission changes, retries, or closing the borrowed SC_HANDLE.
// Successful observations do not prove atomic/continuous configuration, actual
// enabled token SID, stopped writers, freshness or physical durability.
ServiceInstallationInspection inspect_disabled_service(SC_HANDLE original_service,
                                                       std::wstring_view trusted_command) noexcept;

} // namespace maskproxy::owner
