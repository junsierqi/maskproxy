#pragma once

#include "storage_object.hpp"

#include <array>
#include <span>

namespace maskproxy::owner {

// Inactive data claim of completed initial installation, not proof or authority.
// Caller must separately authenticate the initializer/service and admit actual
// root/state/receipt objects, SDs, protected DPAPI content and commit evidence.
// The nonce and IDs are opaque; SID bytes are canonical format, not identity
// authentication. Public SHA256 detects damage, not forgery or rollback.
struct InstallationReceiptData {
  std::array<BYTE, 32> nonce{};
  std::array<BYTE, 32> service_sid{};
  StorageObjectIdentity root, state, receipt;
  bool operator==(const InstallationReceiptData&) const = default;
};

inline constexpr std::size_t installation_receipt_size = 184;
using InstallationReceiptBytes = std::array<BYTE, installation_receipt_size>;

// Exact fixed encoding, no files, allocations, persistence or cleanup. Failures
// leave the caller's output unchanged. Inputs/outputs must be valid memory for
// their declared lifetimes; bytes can be unaligned and are never cast to a SID.
DWORD encode_installation_receipt(const InstallationReceiptData& input,
                                  InstallationReceiptBytes& output) noexcept;
DWORD decode_installation_receipt(std::span<const BYTE> input,
                                  InstallationReceiptData& output) noexcept;

} // namespace maskproxy::owner
