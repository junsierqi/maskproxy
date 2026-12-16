#pragma once

#include <windows.h>

#include <array>
#include <optional>

namespace maskproxy::owner {

enum class StorageObjectKind { file, directory };

struct StorageObjectIdentity {
  ULONGLONG volume = 0;
  std::array<BYTE, 16> file{};
  bool operator==(const StorageObjectIdentity&) const = default;
};

struct StorageObjectObservation {
  DWORD error = ERROR_INVALID_DATA;
  std::optional<StorageObjectIdentity> identity;
};

// Read-only component, not connected to the service. The caller retains its
// original live HANDLE throughout. No opening, closing or ownership transfer.
// A followed reparse path cannot be detected from its target HANDLE: protected
// ancestor traversal/open flags/ACL/installation identity remain caller duties.
// Returned IDs are observations, never permission to reopen or clean an object.
StorageObjectObservation observe_storage_object(HANDLE original, StorageObjectKind kind) noexcept;

} // namespace maskproxy::owner
