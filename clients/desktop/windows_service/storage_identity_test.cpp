#include "storage_identity.hpp"
#include "storage_root.hpp"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <array>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace maskproxy::owner;
using Bytes = std::vector<BYTE>;
constexpr std::array<BYTE, 16> domain{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'S',
                                      'T', 'A', 'T', 'E', 1,   0,   0,   0};
constexpr std::array<BYTE, 16> magic{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'F',
                                     'I', 'L', 'E', 1,   0,   0,   0,   0};

void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
void little(BYTE* bytes, ULONGLONG value, unsigned count) {
  for (unsigned i = 0; i < count; ++i)
    bytes[i] = static_cast<BYTE>(value >> (8 * i));
}
void checksum(Bytes& plain) {
  check(plain.size() >= 160, "Fixture hash input bound");
  DWORD size = 32;
  check(CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, plain.data(), 128,
                              plain.data() + 128, &size) &&
            size == 32,
        "Fixture native hash failed");
}

struct Fixture {
  struct Handle {
    HANDLE value = nullptr;
    bool known = false, attempted = false, directory = false;
  };
  struct Memory {
    void* value = nullptr;
    bool attempted = false;
  };
  struct Blob {
    DATA_BLOB value{};
    bool known = false, attempted = false;
  };
  struct Directory {
    std::wstring path;
    HANDLE handle = nullptr;
    bool state_created = false;
  };
  std::vector<Handle> handles;
  std::vector<Directory> directories;
  std::vector<std::unique_ptr<StorageIdentity>> states;
  std::array<Memory, 96> memory{};
  std::array<Blob, 16> blobs{};
  std::size_t memory_count = 0, blob_count = 0, freed_memory = 0, freed_blobs = 0, closed = 0,
              refusals = 0, corpus = 0;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  PSID sid = nullptr, user = nullptr;
  std::wstring base, root, prefix;
  HANDLE witness = nullptr;
  FILE_ID_INFO witness_id{};
  std::array<BYTE, 32> expected_nonce{};
  bool impersonating = false, revert_attempted = false, restored = true, cleanup_attempted = false;
  HANDLE unexpected_thread = nullptr;
  bool unknown = false;

  Memory& slot() {
    check(memory_count < memory.size(), "Fixture native allocation bound");
    return memory[memory_count++];
  }
  StorageIdentity& next() {
    check(states.size() < 80, "Fixture identity owner bound");
    states.push_back(std::make_unique<StorageIdentity>());
    return *states.back();
  }
  bool close(Handle& value) {
    if (value.attempted)
      return !value.value;
    value.attempted = true;
    if (!value.value)
      return true;
    if (!value.known || !CloseHandle(value.value))
      return false;
    value.value = nullptr;
    ++closed;
    return true;
  }
  void close_value(HANDLE value) {
    for (auto& entry : handles)
      if (entry.value == value) {
        check(close(entry), "Original fixture handle close UNKNOWN");
        return;
      }
    throw std::runtime_error("Unknown fixture handle, no adoption");
  }
  HANDLE open_file(const std::wstring& path, DWORD access, DWORD disposition) {
    handles.emplace_back();
    auto& entry = handles.back();
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    entry.value =
        CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    disposition == CREATE_NEW ? &security : nullptr, disposition,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (entry.value == INVALID_HANDLE_VALUE) {
      entry.value = nullptr;
      throw std::runtime_error("Controlled fixture file open failed");
    }
    entry.known = entry.value != nullptr;
    check(entry.known, "Fixture null file output");
    return entry.value;
  }
  HANDLE open_directory(const std::wstring& path) {
    auto full = std::wstring(L"\\??\\") + path;
    check(full.size() < 32000, "Fixture directory bound");
    UNICODE_STRING name{static_cast<USHORT>(full.size() * 2),
                        static_cast<USHORT>((full.size() + 1) * 2), full.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    handles.emplace_back();
    auto& entry = handles.back();
    entry.directory = true;
    IO_STATUS_BLOCK result{};
    const LONG status = NtCreateFile(
        &entry.value,
        FILE_READ_ATTRIBUTES | READ_CONTROL | FILE_TRAVERSE | FILE_ADD_FILE |
            FILE_ADD_SUBDIRECTORY | SYNCHRONIZE,
        &attributes, &result, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    entry.known = status == 0 && result.Status == 0 && result.Information == FILE_OPENED &&
                  entry.value && entry.value != INVALID_HANDLE_VALUE;
    if (!entry.known) {
      unknown = entry.value != nullptr;
      throw std::runtime_error("Original fixture Nt directory open incomplete");
    }
    return entry.value;
  }
  std::size_t directory(const wchar_t* leaf) {
    const auto path = root + L"\\" + leaf;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(path.c_str(), &security) != FALSE,
          "Exclusive new fixture directory failed");
    directories.push_back({path});
    directories.back().handle = open_directory(path);
    return directories.size() - 1;
  }
  void prepare() {
    handles.reserve(160);
    directories.reserve(8);
    states.reserve(80);
    handles.emplace_back();
    auto& token = handles.back();
    const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value);
    token.known = opened && token.value;
    check(token.known, "Current test token unavailable");
    alignas(TOKEN_USER) std::array<BYTE, 4096> info{};
    DWORD size = 0;
    check(GetTokenInformation(token.value, TokenUser, info.data(), static_cast<DWORD>(info.size()),
                              &size) &&
              size <= info.size(),
          "Current test user unavailable");
    auto& text = slot();
    check(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(info.data())->User.Sid,
                                 reinterpret_cast<LPWSTR*>(&text.value)) &&
              text.value,
          "Current SID text unavailable");
    auto& user_slot = slot();
    check(ConvertStringSidToSidW(static_cast<LPWSTR>(text.value), &user_slot.value) &&
              user_slot.value,
          "Current SID copy unavailable");
    user = user_slot.value;
    const std::wstring user_text(static_cast<LPWSTR>(text.value));
    auto& service = slot();
    check(ConvertStringSidToSidW(L"S-1-5-80-1-2-3-4-5", &service.value) && service.value,
          "Fixture purpose SID unavailable");
    sid = service.value;
    auto& sd = slot();
    const auto sddl = L"O:" + user_text + L"D:P(A;;FA;;;" + user_text + L")" +
                      (IsWellKnownSid(user, WinLocalSystemSid) ? std::wstring{} : L"(A;;FA;;;SY)");
    check(
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), 1, &sd.value, nullptr) &&
            sd.value,
        "Explicit fixture SD unavailable");
    descriptor = sd.value;
    check(close(token), "Original test token close UNKNOWN");
    std::array<wchar_t, 1024> cwd{};
    const DWORD count = GetCurrentDirectoryW(static_cast<DWORD>(cwd.size()), cwd.data());
    check(count > 0 && count < cwd.size() && storage_root_path_matches({cwd.data(), count}),
          "Supported local test build directory required");
    base = cwd.data();
    prefix = L"storage-identity-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
             std::to_wstring(GetTickCount64());
    root = base + L"\\" + prefix;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(root.c_str(), &security) != FALSE,
          "Exclusive root fixture failed,no adoption");
    directories.push_back({root});
    directories.back().handle = open_directory(root);
    std::wcout << L"New controlled identity fixture: " << root << std::endl;
  }
  void actual_acl(HANDLE file) {
    auto& sd = slot();
    check(GetSecurityInfo(file, SE_FILE_OBJECT,
                          OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr, nullptr,
                          nullptr, nullptr, &sd.value) == 0 &&
              sd.value,
          "Actual fixture output SD unavailable");
    PSID owner = nullptr;
    BOOL defaulted = TRUE, present = FALSE;
    PACL acl = nullptr;
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    check(GetSecurityDescriptorOwner(sd.value, &owner, &defaulted) && owner && !defaulted &&
              EqualSid(owner, user) &&
              GetSecurityDescriptorControl(sd.value, &control, &revision) &&
              (control & SE_DACL_PROTECTED) &&
              GetSecurityDescriptorDacl(sd.value, &present, &acl, &defaulted) && present && acl &&
              !defaulted,
          "Actual fixture file policy mismatch,do not commit");
    ACL_SIZE_INFORMATION information{};
    const DWORD expected = IsWellKnownSid(user, WinLocalSystemSid) ? 1u : 2u;
    check(GetAclInformation(acl, &information, sizeof(information), AclSizeInformation) &&
              information.AceCount == expected,
          "Actual fixture ACE count differs");
    bool found_user = false, found_system = false;
    for (DWORD index = 0; index < information.AceCount; ++index) {
      void* value = nullptr;
      check(GetAce(acl, index, &value) && value, "Actual fixture ACE unavailable");
      const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(value);
      check(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0 &&
                ace->Header.AceSize >= 16 && ace->Mask == FILE_ALL_ACCESS,
            "Actual fixture ACE semantics differ");
      auto* principal = &static_cast<ACCESS_ALLOWED_ACE*>(value)->SidStart;
      check(IsValidSid(principal), "Actual fixture SID invalid");
      if (EqualSid(principal, user))
        found_user = true;
      else if (IsWellKnownSid(principal, WinLocalSystemSid))
        found_system = true;
      else
        throw std::runtime_error("Unexpected principal in actual fixture file SD");
    }
    check(found_user && (expected == 1 || found_system), "Actual fixture DACL principals differ");
  }
  void same_file(HANDLE file) {
    FILE_ID_INFO value{};
    check(GetFileInformationByHandleEx(file, FileIdInfo, &value, sizeof(value)) &&
              value.VolumeSerialNumber == witness_id.VolumeSerialNumber &&
              std::memcmp(value.FileId.Identifier, witness_id.FileId.Identifier, 16) == 0,
          "Controlled fixture file identity changed");
  }
  Bytes read_bytes(const std::wstring& path, bool main = false) {
    HANDLE file = open_file(path, GENERIC_READ | FILE_READ_ATTRIBUTES, OPEN_EXISTING);
    if (main)
      same_file(file);
    LARGE_INTEGER size{};
    check(GetFileSizeEx(file, &size) && size.QuadPart >= 0 && size.QuadPart <= 16408,
          "Fixture input size bound");
    Bytes bytes(static_cast<std::size_t>(size.QuadPart));
    DWORD count = 0;
    check(ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
              count == bytes.size(),
          "Original fixture bytes read failed");
    close_value(file);
    return bytes;
  }
  void rewrite(const Bytes& bytes) {
    HANDLE file = open_file(root + L"\\state", GENERIC_WRITE | FILE_READ_ATTRIBUTES, OPEN_EXISTING);
    same_file(file);
    LARGE_INTEGER zero{};
    DWORD count = 0;
    check(SetFilePointerEx(file, zero, nullptr, FILE_BEGIN) &&
              WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
              count == bytes.size() && SetEndOfFile(file) && FlushFileBuffers(file),
          "Controlled corruption setup failed");
    close_value(file); // Fixture only, never product truncate/recovery.
  }
  void save_input(const Bytes& bytes) {
    check(corpus < 64, "Finite encrypted corruption corpus bound");
    HANDLE file =
        open_file(base + L"\\" + prefix + L"-input-" + std::to_wstring(corpus++) + L".bin",
                  GENERIC_WRITE, CREATE_NEW);
    DWORD count = 0;
    check(WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
              count == bytes.size() && FlushFileBuffers(file),
          "Encrypted input evidence write failed");
    close_value(file);
  }
  std::array<BYTE, 96> independent_entropy() {
    std::array<BYTE, 96> value{};
    std::copy(domain.begin(), domain.end(), value.begin());
    std::memcpy(value.data() + 16, sid, 32);
    FILE_ID_INFO parent{}, file{};
    check(
        GetFileInformationByHandleEx(directories[0].handle, FileIdInfo, &parent, sizeof(parent)) &&
            GetFileInformationByHandleEx(witness, FileIdInfo, &file, sizeof(file)),
        "Independent fixture metadata unavailable");
    little(value.data() + 48, parent.VolumeSerialNumber, 8);
    std::copy_n(parent.FileId.Identifier, 16, value.begin() + 56);
    little(value.data() + 72, file.VolumeSerialNumber, 8);
    std::copy_n(file.FileId.Identifier, 16, value.begin() + 80);
    return value;
  }
  Bytes native_crypto(const Bytes& input, bool decrypt) {
    check(blob_count < blobs.size(), "Native fixture crypto output bound");
    auto& slot = blobs[blob_count++];
    auto entropy = independent_entropy();
    DATA_BLOB source{static_cast<DWORD>(input.size()), const_cast<BYTE*>(input.data())};
    DATA_BLOB context{96, entropy.data()};
    const BOOL result = decrypt ? CryptUnprotectData(&source, nullptr, &context, nullptr, nullptr,
                                                     CRYPTPROTECT_UI_FORBIDDEN, &slot.value)
                                : CryptProtectData(&source, nullptr, &context, nullptr, nullptr,
                                                   CRYPTPROTECT_UI_FORBIDDEN, &slot.value);
    slot.known = result != FALSE;
    check(slot.known && slot.value.pbData && slot.value.cbData <= 16384,
          "Independent native crypto fixture failed");
    return Bytes(slot.value.pbData, slot.value.pbData + slot.value.cbData);
  }
  Bytes envelope(const Bytes& plain) {
    Bytes cipher = native_crypto(plain, false);
    Bytes value(24 + cipher.size());
    std::copy(magic.begin(), magic.end(), value.begin());
    little(value.data() + 16, cipher.size(), 4);
    std::copy(cipher.begin(), cipher.end(), value.begin() + 24);
    return value;
  }
  void refused_input(const Bytes& value) {
    save_input(value);
    rewrite(value);
    auto& reader = next();
    check(reader.open_existing(directories[0].handle, sid) == 0,
          "Corrupt fixture existing open failed");
    actual_acl(reader.file());
    check(reader.verify() != 0 && !reader.valid_record() && !reader.nonce(),
          "Malformed protected identity accepted");
    check(reader.verify() == ERROR_ALREADY_INITIALIZED, "Failed read must not retry");
    check(reader.close(), "Corrupt reader original resources UNKNOWN");
    check(read_bytes(root + L"\\state", true) == value, "Refused read changed input bytes");
    ++refusals;
  }
  void run() {
    auto& writer = next();
    check(writer.create(directories[0].handle, descriptor, sid) == 0,
          "Exclusive identity creation failed");
    directories[0].state_created = true;
    check(writer.outcome() == IdentityOutcome::created && !writer.valid_record() &&
              !writer.nonce() && writer.crypto_calls() == 0 && !writer.write_attempted(),
          "Acquisition must precede caller policy and data I/O");
    actual_acl(writer.file());
    check(writer.commit() == 0 && writer.valid_record() && writer.nonce() &&
              writer.crypto_calls() == 2 && writer.write_attempted() && writer.flush_attempted(),
          "Actual native write/flush/readback failed");
    expected_nonce = *writer.nonce();
    const DWORD cipher_size = writer.ciphertext_bytes();
    check(cipher_size > 1 && cipher_size <= StorageIdentity::max_ciphertext,
          "Native ciphertext outside supported fixture bounds");
    std::cout << "Actual identity committed: ciphertext_bytes=" << writer.ciphertext_bytes()
              << ", native_crypto_calls=" << writer.crypto_calls() << std::endl;
    witness = open_file(root + L"\\state", FILE_READ_ATTRIBUTES | READ_CONTROL, OPEN_EXISTING);
    check(GetFileInformationByHandleEx(witness, FileIdInfo, &witness_id, sizeof(witness_id)),
          "Original metadata pin identity unavailable");
    auto& duplicate = next();
    check(duplicate.create(directories[0].handle, descriptor, sid) != 0 && !duplicate.file() &&
              !duplicate.valid_record() && duplicate.close(),
          "Existing state must never initialize again");
    ++refusals;
    auto& busy = next();
    check(busy.open_existing(directories[0].handle, sid) == ERROR_SHARING_VIOLATION &&
              !busy.file() && busy.close(),
          "Live owner must exclude another data reader");
    ++refusals;
    check(writer.commit() == ERROR_ALREADY_INITIALIZED && writer.close() &&
              writer.freed_outputs() == 2 && writer.closed_handles() == 1 &&
              !writer.valid_record() && !writer.nonce() && writer.close(),
          "Original writer retirement/retry boundary failed");
    Bytes original = read_bytes(root + L"\\state", true);
    check(original.size() == StorageIdentity::header_size + cipher_size &&
              std::equal(magic.begin(), magic.end(), original.begin()),
          "Native observed envelope size/magic differs");
    auto& reader = next();
    check(reader.open_existing(directories[0].handle, sid) == 0 && !reader.valid_record() &&
              reader.crypto_calls() == 0,
          "Existing acquisition performed decryption early");
    actual_acl(reader.file());
    check(reader.verify() == 0 && reader.valid_record() &&
              reader.nonce() == std::optional(expected_nonce) && reader.crypto_calls() == 1,
          "New instance original file read failed");
    check(reader.close() && reader.freed_outputs() == 1 && reader.closed_handles() == 1,
          "Original reader retirement UNKNOWN");
    const auto empty = directory(L"empty");
    auto& missing = next();
    check(missing.open_existing(directories[empty].handle, sid) == ERROR_FILE_NOT_FOUND &&
              missing.close(),
          "Missing existing state must not initialize");
    check(GetFileAttributesW((directories[empty].path + L"\\state").c_str()) ==
                  INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
          "Missing read created a file");
    ++refusals;
    auto& invalid = next();
    check(invalid.create(directories[empty].handle, nullptr, sid) != 0 && !invalid.file() &&
              invalid.close(),
          "Null SD must not create");
    ++refusals;
    auto& wrong_sid = next();
    check(wrong_sid.open_existing(directories[0].handle, nullptr) == ERROR_INVALID_SID &&
              wrong_sid.close(),
          "Null purpose SID accepted");
    ++refusals;

    for (std::size_t length :
         std::array<std::size_t, 8>{0, 1, 15, 16, 23, 24, 25, original.size() - 1})
      refused_input(Bytes(original.begin(), original.begin() + length));
    Bytes changed = original;
    changed[0] ^= 1;
    refused_input(changed);
    changed = original;
    changed[20] = 1;
    refused_input(changed);
    for (DWORD length : std::array<DWORD, 4>{0, StorageIdentity::max_ciphertext + 1,
                                             cipher_size - 1, cipher_size + 1}) {
      changed = original;
      little(changed.data() + 16, length, 4);
      refused_input(changed);
    }
    changed = original;
    changed.push_back(0);
    refused_input(changed);
    changed = original;
    changed.back() ^= 1;
    refused_input(changed);
    rewrite(original);
    Bytes cipher(original.begin() + 24, original.end());
    Bytes plain = native_crypto(cipher, true);
    check(plain.size() == 160 && std::equal(domain.begin(), domain.end(), plain.begin()) &&
              std::memcmp(plain.data() + 16, expected_nonce.data(), 32) == 0,
          "Independent native decode/layout mismatch");
    for (std::size_t offset : {12u, 13u, 48u, 80u, 112u}) {
      Bytes bad = plain;
      bad[offset] ^= 1;
      checksum(bad);
      refused_input(envelope(bad));
    }
    changed = plain;
    changed[128] ^= 1;
    refused_input(envelope(changed));
    changed = plain;
    changed.pop_back();
    refused_input(envelope(changed));
    changed = plain;
    changed.push_back(0);
    refused_input(envelope(changed));
    SecureZeroMemory(plain.data(), plain.size());
    rewrite(original); // Controlled original-object fixture restoration, not product recovery.
    auto& restored_reader = next();
    check(restored_reader.open_existing(directories[0].handle, sid) == 0,
          "Restored fixture open failed");
    actual_acl(restored_reader.file());
    check(restored_reader.verify() == 0 &&
              restored_reader.nonce() == std::optional(expected_nonce) && restored_reader.close(),
          "Valid fixture input was not preserved across refusals");

    const auto copy = directory(L"copy");
    HANDLE copy_file = open_file(directories[copy].path + L"\\state", GENERIC_WRITE, CREATE_NEW);
    directories[copy].state_created = true;
    DWORD written = 0;
    check(WriteFile(copy_file, original.data(), static_cast<DWORD>(original.size()), &written,
                    nullptr) &&
              written == original.size() && FlushFileBuffers(copy_file),
          "Copied-context fixture write failed");
    close_value(copy_file);
    auto& copied = next();
    check(copied.open_existing(directories[copy].handle, sid) == 0, "Copied fixture open failed");
    actual_acl(copied.file());
    check(copied.verify() != 0 && !copied.valid_record() && copied.close(),
          "Copied file/root context accepted");
    ++refusals;

    const auto impersonation_dir = directory(L"impersonation");
    auto& protected_writer = next();
    check(protected_writer.create(directories[impersonation_dir].handle, descriptor, sid) == 0,
          "Impersonation fixture creation failed");
    directories[impersonation_dir].state_created = true;
    impersonating = true;
    restored = false;
    check(ImpersonateSelf(SecurityImpersonation), "Actual self-impersonation failed");
    check(protected_writer.commit() == ERROR_BAD_IMPERSONATION_LEVEL &&
              !protected_writer.write_attempted() && protected_writer.crypto_calls() == 0,
          "Impersonation permitted data write");
    check(restore_context() && protected_writer.close() && protected_writer.closed_handles() == 2,
          "Actual context/token/file retirement UNKNOWN");
    ++refusals;
    auto& protected_reader = next();
    check(protected_reader.open_existing(directories[0].handle, sid) == 0,
          "Read impersonation fixture open failed");
    actual_acl(protected_reader.file());
    check(restored && revert_attempted && !unexpected_thread,
          "Previous impersonation scope must retire before another scope");
    revert_attempted = false;
    restored = false;
    check(ImpersonateSelf(SecurityImpersonation), "Actual read self-impersonation failed");
    check(protected_reader.verify() == ERROR_BAD_IMPERSONATION_LEVEL &&
              protected_reader.crypto_calls() == 0 && !protected_reader.nonce() &&
              !protected_reader.write_attempted(),
          "Impersonation permitted data decryption");
    check(restore_context() && protected_reader.close() && protected_reader.closed_handles() == 2,
          "Actual read context/token/file retirement UNKNOWN");
    ++refusals;
    std::cout << "Actual same-file corruptions refused=" << corpus
              << ", native authenticated malformed records=8, fixture-only input restoration\n";
  }
  bool restore_context() {
    if (!impersonating)
      return true;
    if (revert_attempted)
      return restored;
    revert_attempted = true;
    if (!RevertToSelf())
      return false;
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &unexpected_thread);
    const DWORD error = GetLastError();
    restored = !found && !unexpected_thread && error == ERROR_NO_TOKEN;
    return restored;
  }
  bool cleanup() {
    if (cleanup_attempted)
      return false;
    cleanup_attempted = true;
    if (unknown || !restore_context())
      return false;
    bool known = true;
    for (auto& state : states)
      known = state->close() && known;
    for (std::size_t i = blob_count; i-- > 0;) {
      auto& value = blobs[i];
      if (value.attempted) {
        known = !value.value.pbData && known;
        continue;
      }
      value.attempted = true;
      if (value.value.pbData) {
        if (!value.known) {
          known = false;
          continue;
        }
        SecureZeroMemory(value.value.pbData, value.value.cbData);
        if (LocalFree(value.value.pbData))
          known = false;
        else {
          value.value = {};
          ++freed_blobs;
        }
      }
    }
    if (!known)
      return false;
    for (auto& handle : handles)
      if (!handle.directory)
        known = close(handle) && known;
    if (!known)
      return false;
    for (auto& directory : directories)
      if (directory.state_created) {
        const auto path = directory.path + L"\\state";
        if (!DeleteFileW(path.c_str()))
          return false;
        SetLastError(0);
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES ||
            GetLastError() != ERROR_FILE_NOT_FOUND)
          return false;
      }
    for (auto& handle : handles)
      if (handle.directory)
        known = close(handle) && known;
    if (!known)
      return false;
    for (std::size_t i = directories.size(); i-- > 0;) {
      if (!RemoveDirectoryW(directories[i].path.c_str()))
        return false;
      SetLastError(0);
      if (GetFileAttributesW(directories[i].path.c_str()) != INVALID_FILE_ATTRIBUTES ||
          GetLastError() != ERROR_FILE_NOT_FOUND)
        return false;
    }
    for (std::size_t i = memory_count; i-- > 0;) {
      auto& value = memory[i];
      if (value.attempted) {
        known = !value.value && known;
        continue;
      }
      value.attempted = true;
      if (value.value) {
        if (LocalFree(value.value))
          known = false;
        else {
          value.value = nullptr;
          ++freed_memory;
        }
      }
    }
    return known;
  }
};
} // namespace

int main() {
  Fixture fixture;
  try {
    fixture.prepare();
    fixture.run();
    check(fixture.cleanup(), "Original identity fixture cleanup UNKNOWN");
    std::cout << "Identity file/native crypto passed; refusal_cases=" << fixture.refusals
              << ", encrypted_corpus=" << fixture.corpus
              << ", fixture_native_memory_freed=" << fixture.freed_memory
              << ", fixture_crypto_outputs_freed=" << fixture.freed_blobs
              << ", original_fixture_handles_closed=" << fixture.closed
              << ", owned_dirs_absent=" << fixture.directories.size()
              << "; current-user/new-instance evidence only,no SYSTEM/restart claim\n";
    return 0;
  } catch (const std::exception& error) {
    const bool cleaned = fixture.cleanup();
    std::cerr << error.what() << "; cleanup=" << (cleaned ? "observed" : "UNKNOWN") << '\n';
    return 1;
  }
}
