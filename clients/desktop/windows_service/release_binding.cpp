#include "release_binding.hpp"

#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>

namespace maskproxy::owner {
namespace {
constexpr std::array<BYTE, 16> domain{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'R',
                                      'E', 'L', 'E', 'A', 'S', 'E', 1,   0};
constexpr std::size_t receipt_offset = 16, release_offset = 200, directory_offset = 224,
                      file_offset = 248, image_digest_offset = 272, image_size_offset = 304,
                      reserved_offset = 308, checksum_offset = 320;
static_assert(receipt_offset + installation_receipt_size == release_offset);
static_assert(checksum_offset + 32 == release_binding_size);

bool valid_fields(const ReleaseBindingData& data) noexcept {
  if (!data.image.bytes || data.image.bytes > InstallationImage::max_bytes)
    return false;
  const std::array<const StorageObjectIdentity*, 6> ids{
      &data.installation.root, &data.installation.state, &data.installation.receipt,
      &data.release,           &data.image.directory,    &data.image.file};
  for (std::size_t i = 0; i < ids.size(); ++i) {
    if (ids[i]->volume != ids[0]->volume)
      return false;
    for (std::size_t j = 0; j < i; ++j)
      if (*ids[i] == *ids[j])
        return false;
  }
  return true;
}
void write_little(BYTE* bytes, ULONGLONG value, unsigned count) noexcept {
  for (unsigned i = 0; i < count; ++i)
    bytes[i] = static_cast<BYTE>(value >> (8 * i));
}
ULONGLONG read_little(const BYTE* bytes, unsigned count) noexcept {
  ULONGLONG value = 0;
  for (unsigned i = 0; i < count; ++i)
    value |= static_cast<ULONGLONG>(bytes[i]) << (8 * i);
  return value;
}
void write_id(BYTE* bytes, const StorageObjectIdentity& id) noexcept {
  write_little(bytes, id.volume, 8);
  std::copy(id.file.begin(), id.file.end(), bytes + 8);
}
StorageObjectIdentity read_id(const BYTE* bytes) noexcept {
  StorageObjectIdentity id{};
  id.volume = read_little(bytes, 8);
  std::copy_n(bytes + 8, id.file.size(), id.file.begin());
  return id;
}
DWORD checksum(const BYTE* bytes, BYTE* output) noexcept {
  DWORD size = 32;
  if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, bytes,
                             static_cast<DWORD>(checksum_offset), output, &size)) {
    const DWORD error = GetLastError();
    return error ? error : ERROR_INVALID_DATA;
  }
  return size == 32 ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
} // namespace

DWORD encode_release_binding(const ReleaseBindingData& input,
                             ReleaseBindingBytes& output) noexcept {
  if (!valid_fields(input))
    return ERROR_INVALID_DATA;
  InstallationReceiptBytes receipt{};
  const DWORD encoded = encode_installation_receipt(input.installation, receipt);
  if (encoded)
    return encoded;
  ReleaseBindingBytes candidate{};
  std::copy(domain.begin(), domain.end(), candidate.begin());
  std::copy(receipt.begin(), receipt.end(), candidate.begin() + receipt_offset);
  write_id(candidate.data() + release_offset, input.release);
  write_id(candidate.data() + directory_offset, input.image.directory);
  write_id(candidate.data() + file_offset, input.image.file);
  std::copy(input.image.digest.begin(), input.image.digest.end(),
            candidate.begin() + image_digest_offset);
  write_little(candidate.data() + image_size_offset, input.image.bytes, 4);
  const DWORD error = checksum(candidate.data(), candidate.data() + checksum_offset);
  if (error)
    return error;
  output = candidate;
  return ERROR_SUCCESS;
}

DWORD decode_release_binding(std::span<const BYTE> input, ReleaseBindingData& output) noexcept {
  if (input.size() != release_binding_size ||
      !std::equal(domain.begin(), domain.end(), input.begin()) ||
      !std::all_of(input.begin() + reserved_offset, input.begin() + checksum_offset,
                   [](BYTE byte) { return byte == 0; }))
    return ERROR_INVALID_DATA;
  std::array<BYTE, 32> actual{};
  const DWORD error = checksum(input.data(), actual.data());
  if (error)
    return error;
  if (!std::equal(actual.begin(), actual.end(), input.begin() + checksum_offset))
    return ERROR_INVALID_DATA;
  ReleaseBindingData candidate{};
  const DWORD decoded = decode_installation_receipt(
      input.subspan(receipt_offset, installation_receipt_size), candidate.installation);
  if (decoded)
    return decoded;
  candidate.release = read_id(input.data() + release_offset);
  candidate.image.directory = read_id(input.data() + directory_offset);
  candidate.image.file = read_id(input.data() + file_offset);
  std::copy_n(input.begin() + image_digest_offset, candidate.image.digest.size(),
              candidate.image.digest.begin());
  candidate.image.bytes = static_cast<DWORD>(read_little(input.data() + image_size_offset, 4));
  if (!valid_fields(candidate))
    return ERROR_INVALID_DATA;
  output = candidate;
  return ERROR_SUCCESS;
}

} // namespace maskproxy::owner
