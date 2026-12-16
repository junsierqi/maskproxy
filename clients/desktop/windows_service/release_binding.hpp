#pragma once

#include "installation_image.hpp"
#include "storage_receipt.hpp"

namespace maskproxy::owner {

// Inactive data binding, not package/initializer authentication or rollback proof.
// Caller must establish actual protected native file/SD/DPAPI and coupled receipt
// context before trusting an expected image digest. Parsed bytes alone never do.
struct ReleaseBindingData {
  InstallationReceiptData installation;
  StorageObjectIdentity release;
  InstallationImageRecord image;
  bool operator==(const ReleaseBindingData& other) const noexcept {
    return installation == other.installation && release == other.release &&
           image.directory == other.image.directory && image.file == other.image.file &&
           image.digest == other.image.digest && image.bytes == other.image.bytes;
  }
};

inline constexpr std::size_t release_binding_size = 352;
using ReleaseBindingBytes = std::array<BYTE, release_binding_size>;

// Exact little-endian encoding with unchanged embedded184 receipt. Public SHA256
// detects damage, not forgery, freshness, release provenance or permission.
// Complete valid caller memory; unaligned byte input is supported, never cast
// into a native SID/structure. Failure leaves output unchanged. No persistence.
DWORD encode_release_binding(const ReleaseBindingData& input, ReleaseBindingBytes& output) noexcept;
DWORD decode_release_binding(std::span<const BYTE> input, ReleaseBindingData& output) noexcept;

} // namespace maskproxy::owner
