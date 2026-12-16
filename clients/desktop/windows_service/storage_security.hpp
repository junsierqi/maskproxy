#pragma once

#include <windows.h>

namespace maskproxy::owner {

// Inactive component. Inputs must be complete, stable native allocations returned
// by trusted Win32 calls, not serialized or client-supplied memory. The caller
// must independently bind service_sid to the fixed authenticated service.
// This checks descriptor semantics only, never object/path identity or access.
bool storage_security_matches(PSECURITY_DESCRIPTOR descriptor, PSID service_sid) noexcept;

} // namespace maskproxy::owner
