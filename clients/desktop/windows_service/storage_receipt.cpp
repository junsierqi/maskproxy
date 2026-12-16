#include "storage_receipt.hpp"

#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>

namespace maskproxy::owner {
namespace {

constexpr std::array<BYTE, 16> domain{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'I',
                                      'N', 'S', 'T', 'A', 'L', 'L', 1,   1};
constexpr std::array<BYTE, 12> sid_prefix{1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0};
constexpr std::size_t digest_offset = 152;
static_assert(digest_offset + 32 == installation_receipt_size);

bool valid_fields(const InstallationReceiptData& data) noexcept {
  return std::equal(sid_prefix.begin(), sid_prefix.end(), data.service_sid.begin()) &&
         data.root.volume == data.state.volume && data.root.volume == data.receipt.volume &&
         data.root != data.state && data.root != data.receipt && data.state != data.receipt;
}

DWORD digest(const BYTE* input, BYTE* output) noexcept {
  DWORD size = 32;
  if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, input,
                             static_cast<DWORD>(digest_offset), output, &size)) {
    const DWORD error = GetLastError();
    return error ? error : ERROR_INVALID_DATA;
  }
  return size == 32 ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

void write_id(BYTE* bytes, const StorageObjectIdentity& id) noexcept {
  for (unsigned index = 0; index < 8; ++index)
    bytes[index] = static_cast<BYTE>(id.volume >> (8 * index));
  std::copy(id.file.begin(), id.file.end(), bytes + 8);
}

StorageObjectIdentity read_id(const BYTE* bytes) noexcept {
  StorageObjectIdentity result;
  for (unsigned index = 0; index < 8; ++index)
    result.volume |= static_cast<ULONGLONG>(bytes[index]) << (8 * index);
  std::copy_n(bytes + 8, 16, result.file.begin());
  return result;
}

} // namespace

DWORD encode_installation_receipt(const InstallationReceiptData& input,
                                  InstallationReceiptBytes& output) noexcept {
  if (!valid_fields(input))
    return ERROR_INVALID_DATA;
  InstallationReceiptBytes candidate{};
  std::copy(domain.begin(), domain.end(), candidate.begin());
  std::copy(input.nonce.begin(), input.nonce.end(), candidate.begin() + 16);
  std::copy(input.service_sid.begin(), input.service_sid.end(), candidate.begin() + 48);
  write_id(candidate.data() + 80, input.root);
  write_id(candidate.data() + 104, input.state);
  write_id(candidate.data() + 128, input.receipt);
  const DWORD error = digest(candidate.data(), candidate.data() + digest_offset);
  if (error)
    return error;
  output = candidate;
  return ERROR_SUCCESS;
}

DWORD decode_installation_receipt(std::span<const BYTE> input,
                                  InstallationReceiptData& output) noexcept {
  if (input.size() != installation_receipt_size ||
      !std::equal(domain.begin(), domain.end(), input.begin()))
    return ERROR_INVALID_DATA;
  std::array<BYTE, 32> actual{};
  const DWORD error = digest(input.data(), actual.data());
  if (error)
    return error;
  if (!std::equal(actual.begin(), actual.end(), input.begin() + digest_offset))
    return ERROR_INVALID_DATA;
  InstallationReceiptData candidate;
  std::copy_n(input.begin() + 16, 32, candidate.nonce.begin());
  std::copy_n(input.begin() + 48, 32, candidate.service_sid.begin());
  candidate.root = read_id(input.data() + 80);
  candidate.state = read_id(input.data() + 104);
  candidate.receipt = read_id(input.data() + 128);
  if (!valid_fields(candidate))
    return ERROR_INVALID_DATA;
  output = candidate;
  return ERROR_SUCCESS;
}

} // namespace maskproxy::owner
