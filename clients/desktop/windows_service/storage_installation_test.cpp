#include "storage_installation.hpp"

#include <aclapi.h>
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
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
void little(BYTE* p, ULONGLONG v, unsigned count) {
  for (unsigned i = 0; i < count; ++i)
    p[i] = static_cast<BYTE>(v >> (8 * i));
}
InstallationReceiptData different_root(const InstallationReceiptData& expected) {
  for (BYTE mask = 1; mask <= 3; ++mask) {
    auto candidate = expected;
    candidate.root.file[0] ^= mask;
    if (candidate.root != expected.state && candidate.root != expected.receipt)
      return candidate;
  }
  // Three distinct alternatives cannot all collide with two excluded IDs.
  throw std::runtime_error("Distinct fixture root candidate bound");
}
void check_root_candidates(const InstallationReceiptData& expected) {
  for (const BYTE collisions : {BYTE{0}, BYTE{1}, BYTE{2}}) {
    auto input = expected;
    input.root.file.fill(0);
    input.state.file.fill(0);
    input.receipt.file.fill(0);
    input.root.file[0] = 4;
    input.state.file[0] = collisions ? 5 : 8;
    input.receipt.file[0] = collisions == 2 ? 6 : 9;
    const auto candidate = different_root(input);
    auto restored = candidate;
    restored.root = input.root;
    check(restored == input && candidate.root != input.root && candidate.root != input.state &&
              candidate.root != input.receipt && candidate.root.file[0] == (4 ^ (collisions + 1)),
          "Bounded fixture root with zero, one and two actual-ID collisions");
    InstallationReceiptBytes encoded{};
    check(encode_installation_receipt(candidate, encoded) == 0,
          "Distinct synthetic fixture remains canonically encodable");
  }
  std::cout << "Deterministic root-candidate collision cases=3\n";
}
struct Fixture {
  struct Handle {
    HANDLE value = nullptr;
    bool attempted = false;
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
    bool state = false, receipt = false;
  };
  std::array<Handle, 96> handles{};
  std::array<Memory, 96> memory{};
  std::array<Blob, 8> blobs{};
  std::size_t handle_count = 0, memory_count = 0, blob_count = 0;
  std::vector<Directory> directories;
  std::vector<std::unique_ptr<StorageIdentity>> states;
  std::vector<std::unique_ptr<StorageInstallation>> receipts;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  PSID user = nullptr, sid = nullptr;
  std::wstring root, corpus;
  unsigned refusals = 0, actual_sd = 0, closed = 0, freed = 0, crypto_freed = 0, corpus_count = 0;
  unsigned semantic_refusals = 0, removed = 0, receipt_crypto = 0, receipt_frees = 0;
  unsigned directories_closed = 0;
  unsigned receipt_handles = 0, state_crypto = 0, state_frees = 0;
  bool impersonating = false;

  Handle& handle() {
    check(handle_count < handles.size(), "Fixture handle bound");
    return handles[handle_count++];
  }
  Memory& allocation() {
    check(memory_count < memory.size(), "Fixture allocation bound");
    return memory[memory_count++];
  }
  void close(Handle& slot) {
    if (slot.attempted) {
      check(!slot.value, "No uncertain close retry");
      return;
    }
    slot.attempted = true;
    if (!slot.value)
      return;
    check(slot.value != INVALID_HANDLE_VALUE && CloseHandle(slot.value),
          "Original fixture handle close");
    slot.value = nullptr;
    ++closed;
  }
  StorageIdentity& state() {
    check(states.size() < 8, "State owner bound");
    states.push_back(std::make_unique<StorageIdentity>());
    return *states.back();
  }
  StorageInstallation& receipt() {
    check(receipts.size() < 64, "Receipt owner bound");
    receipts.push_back(std::make_unique<StorageInstallation>());
    return *receipts.back();
  }
  void prepare() {
    directories.reserve(8);
    states.reserve(8);
    receipts.reserve(64);
    auto& token = handle();
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value),
          "Current fixture token");
    DWORD bytes = 0;
    check(!GetTokenInformation(token.value, TokenUser, nullptr, 0, &bytes) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes && bytes <= 65536,
          "Token user size");
    std::vector<BYTE> value(bytes);
    check(GetTokenInformation(token.value, TokenUser, value.data(), bytes, &bytes), "Token user");
    auto& text = allocation();
    check(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(value.data())->User.Sid,
                                 reinterpret_cast<LPWSTR*>(&text.value)),
          "Fixture principal string");
    auto& user_slot = allocation();
    check(ConvertStringSidToSidW(static_cast<LPCWSTR>(text.value), &user_slot.value),
          "Fixture user SID");
    user = user_slot.value;
    const auto sddl = std::wstring(L"O:") + static_cast<LPCWSTR>(text.value) + L"D:P(A;;FA;;;" +
                      static_cast<LPCWSTR>(text.value) + L")";
    auto& sd_slot = allocation();
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                               &sd_slot.value, nullptr),
          "Explicit current-user SD,not production SYSTEM policy");
    descriptor = sd_slot.value;
    auto& sid_slot = allocation();
    check(ConvertStringSidToSidW(L"S-1-5-80-1-2-3-4-5", &sid_slot.value),
          "Public fixture service SID format");
    sid = sid_slot.value;
    close(token);
    std::array<wchar_t, 1024> cwd{};
    const DWORD length = GetCurrentDirectoryW(static_cast<DWORD>(cwd.size()), cwd.data());
    check(length && length < cwd.size(), "Fixture cwd bound");
    const auto prefix = std::wstring(cwd.data()) + L"\\installation-" +
                        std::to_wstring(GetCurrentProcessId()) + L"-" +
                        std::to_wstring(GetTickCount64());
    root = prefix + L"-root";
    corpus = prefix + L"-corpus";
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    check(CreateDirectoryW(root.c_str(), &attributes), "Exclusive owned fixture root");
    check(CreateDirectoryW(corpus.c_str(), &attributes), "Exclusive retained encrypted corpus");
    std::wcout << L"Owned fixture root: " << root << L"; retained corpus: " << corpus << std::endl;
  }
  Directory& directory(const wchar_t* leaf) {
    const auto path = root + L"\\" + leaf;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(path.c_str(), &security), "Exclusive fixture directory");
    directories.push_back({path});
    auto& result = directories.back();
    auto name_string = std::wstring(L"\\??\\") + path;
    UNICODE_STRING name{static_cast<USHORT>(name_string.size() * 2),
                        static_cast<USHORT>((name_string.size() + 1) * 2), name_string.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK io{};
    const LONG status = NtCreateFile(
        &result.handle, FILE_ALL_ACCESS, &attributes, &io, nullptr, FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
    check(status == 0 && io.Status == 0 && io.Information == FILE_OPENED && result.handle &&
              result.handle != INVALID_HANDLE_VALUE,
          "Original Nt fixture directory");
    return result;
  }
  void admit(HANDLE file) {
    auto& sd = allocation();
    check(GetSecurityInfo(file, SE_FILE_OBJECT,
                          OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr, nullptr,
                          nullptr, nullptr, &sd.value) == 0 &&
              sd.value,
          "Actual fixture SD");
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
          "Actual current-user fixture SD semantics");
    ACL_SIZE_INFORMATION info{};
    check(GetAclInformation(acl, &info, sizeof(info), AclSizeInformation) && info.AceCount == 1,
          "Exact fixture ACE count");
    void* entry = nullptr;
    check(GetAce(acl, 0, &entry) && entry, "Actual fixture ACE");
    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
    check(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && !ace->Header.AceFlags &&
              ace->Mask == FILE_ALL_ACCESS && IsValidSid(&ace->SidStart) &&
              EqualSid(&ace->SidStart, user),
          "Actual fixture ACE principal/rights");
    ++actual_sd;
  }
  StorageIdentity& initialize(Directory& dir) {
    auto& value = state();
    check(value.create(dir.handle, descriptor, sid) == 0, "Create original identity");
    dir.state = true;
    admit(value.file());
    check(value.commit() == 0 && value.valid_record() && value.verified_directory() == dir.handle,
          "Commit current-user identity");
    return value;
  }
  Handle& open(const std::wstring& path, DWORD access, bool create = false) {
    auto& h = handle();
    h.value =
        CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, create ? CREATE_NEW : OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check(h.value && h.value != INVALID_HANDLE_VALUE, "Owned fixture file open");
    return h;
  }
  Bytes read(HANDLE file) {
    LARGE_INTEGER size{}, zero{};
    check(GetFileSizeEx(file, &size) && size.QuadPart > 24 && size.QuadPart <= 16408 &&
              SetFilePointerEx(file, zero, nullptr, FILE_BEGIN),
          "Read bounded encrypted fixture");
    Bytes bytes(static_cast<std::size_t>(size.QuadPart));
    DWORD count = 0;
    check(ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
              count == bytes.size(),
          "Exact encrypted fixture read");
    return bytes;
  }
  void write(HANDLE file, const Bytes& bytes) {
    LARGE_INTEGER zero{};
    DWORD count = 0;
    check(SetFilePointerEx(file, zero, nullptr, FILE_BEGIN) &&
              WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) &&
              count == bytes.size() && SetEndOfFile(file) && FlushFileBuffers(file),
          "Controlled fixture replacement,not runtime recovery");
  }
  void preserve(const Bytes& bytes) {
    auto& file =
        open(corpus + L"\\" + std::to_wstring(corpus_count++) + L".bin", GENERIC_WRITE, true);
    write(file.value, bytes);
    close(file);
  }
  void replace(const std::wstring& path, const Bytes& bytes) {
    preserve(bytes);
    auto& file = open(path, GENERIC_WRITE);
    write(file.value, bytes);
    close(file);
  }
  Bytes seal(const InstallationReceiptData& expected, std::span<BYTE> plain) {
    constexpr std::array<BYTE, 16> purpose{'M', 'P', 'O', 'W', 'N', 'E', 'R', 'R',
                                           'E', 'C', 'E', 'I', 'P', 'T', 1,   0};
    std::array<BYTE, 120> entropy{};
    std::copy(purpose.begin(), purpose.end(), entropy.begin());
    std::copy(expected.service_sid.begin(), expected.service_sid.end(), entropy.begin() + 16);
    const std::array<StorageObjectIdentity, 3> ids{expected.root, expected.state, expected.receipt};
    for (std::size_t i = 0; i < ids.size(); ++i) {
      little(entropy.data() + 48 + i * 24, ids[i].volume, 8);
      std::copy(ids[i].file.begin(), ids[i].file.end(), entropy.begin() + 56 + i * 24);
    }
    check(blob_count < blobs.size(), "Fixture crypto output bound");
    auto& out = blobs[blob_count++];
    DATA_BLOB data{static_cast<DWORD>(plain.size()), plain.data()},
        context{static_cast<DWORD>(entropy.size()), entropy.data()};
    check(CryptProtectData(&data, nullptr, &context, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                           &out.value) &&
              out.value.pbData && out.value.cbData &&
              out.value.cbData <= StorageInstallation::max_ciphertext,
          "Actual fixture DPAPI protection");
    out.known = true;
    constexpr std::array<BYTE, 16> magic{'M', 'P', 'R', 'E', 'C', 'E', 'I', 'P',
                                         'T', 'F', 'I', 'L', 'E', 1,   0,   0};
    Bytes bytes(24 + out.value.cbData);
    std::copy(magic.begin(), magic.end(), bytes.begin());
    little(bytes.data() + 16, out.value.cbData, 4);
    std::memcpy(bytes.data() + 24, out.value.pbData, out.value.cbData);
    out.attempted = true;
    SecureZeroMemory(out.value.pbData, out.value.cbData);
    check(LocalFree(out.value.pbData) == nullptr, "Fixture native cipher free");
    out.value = {};
    ++crypto_freed;
    return bytes;
  }
  void reject_reader(StorageIdentity& state, bool semantic = false) {
    auto& reader = receipt();
    check(reader.open_existing(state) == 0, "Acquire damaged existing receipt");
    admit(reader.file());
    check(reader.verify() != 0 && !reader.valid_record() && !reader.write_attempted() &&
              !reader.flush_attempted(),
          "Damaged receipt refusal,no initialization");
    check(reader.close(), "Known damaged-reader resources close");
    if (semantic) {
      check(reader.crypto_calls() == 1 && reader.freed_outputs() == 1,
            "NativeDPAPI succeeded before semantic refusal");
      ++semantic_refusals;
    }
    ++refusals;
  }
  void impersonate() {
    check(ImpersonateSelf(SecurityImpersonation), "Actual self impersonation");
    impersonating = true;
  }
  void revert() {
    check(RevertToSelf(), "Actual RevertToSelf");
    impersonating = false;
    auto& query = handle();
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &query.value);
    const DWORD error = GetLastError();
    check(!found && !query.value && error == ERROR_NO_TOKEN, "Original thread context restored");
  }
  void run() {
    prepare();
    auto& a = directory(L"a");
    auto& source = initialize(a);
    StorageIdentity empty;
    auto& unverified = receipt();
    check(unverified.create(empty, descriptor) == ERROR_INVALID_DATA && !unverified.file() &&
              unverified.native_status() == static_cast<LONG>(0xC0000001UL),
          "Unverified state cannot bootstrap");
    ++refusals;
    auto& missing = receipt();
    check(missing.open_existing(source) == ERROR_FILE_NOT_FOUND && !missing.file() &&
              !missing.write_attempted(),
          "Missing runtime receipt not initialized");
    ++refusals;
    auto& writer = receipt();
    check(writer.create(source, descriptor) == 0, "Create fixed installation receipt");
    a.receipt = true;
    admit(writer.file());
    check(!source.receipt_data(source.file()) && !source.receipt_data(a.handle),
          "Receipt context rejects state alias/directory");
    auto& collision = receipt();
    check(collision.create(source, descriptor) != 0 && !collision.file(),
          "Existing receipt not adopted");
    ++refusals;
    auto& live = receipt();
    check(live.open_existing(source) == ERROR_SHARING_VIOLATION && !live.file(),
          "Original live receipt is exclusive");
    ++refusals;
    check(writer.commit() == 0 && writer.write_attempted() && writer.flush_attempted() &&
              writer.valid_record() && writer.crypto_calls() == 2,
          "Receipt full write/flush/readback");
    check(writer.commit() == ERROR_ALREADY_INITIALIZED && writer.crypto_calls() == 2 &&
              writer.valid_record(),
          "Committed receipt cannot write a second time");
    ++refusals;
    const auto expected = *writer.record();
    const auto baseline = read(writer.file());
    preserve(baseline);
    auto& witness =
        open(a.path + L"\\installation", FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE);
    const auto witness_id = observe_storage_object(witness.value, StorageObjectKind::file).identity;
    check(witness_id && *witness_id == expected.receipt, "Original metadata pin");
    check(writer.close() && writer.freed_outputs() == 2 && writer.closed_handles() == 1,
          "Original writer outputs/file retired");
    auto& reader = receipt();
    check(reader.open_existing(source) == 0, "Reopen existing receipt in new object");
    admit(reader.file());
    check(reader.verify() == 0 && reader.record() == std::optional(expected),
          "Strict current-user DPAPI/context read");
    check(reader.verify() == ERROR_ALREADY_INITIALIZED && reader.crypto_calls() == 1 &&
              reader.valid_record(),
          "Verified receipt cannot repeat its data operation");
    ++refusals;
    check(reader.close(), "Original new-reader retired");
    auto& impersonated_reader = receipt();
    check(impersonated_reader.open_existing(source) == 0, "Pre-read impersonation fixture");
    admit(impersonated_reader.file());
    impersonate();
    const DWORD denied_read = impersonated_reader.verify();
    revert();
    check(denied_read == ERROR_BAD_IMPERSONATION_LEVEL && !impersonated_reader.crypto_calls() &&
              impersonated_reader.close(),
          "Actual impersonation refused before decryption");
    ++refusals;
    const auto path = a.path + L"\\installation";
    std::vector<Bytes> changes;
    changes.emplace_back();
    changes.emplace_back(baseline.begin(), baseline.begin() + 24);
    changes.emplace_back(baseline.begin(), baseline.end() - 1);
    changes.push_back(baseline);
    changes.back().push_back(0);
    for (std::size_t index : {std::size_t{0}, std::size_t{20}, 24 + (baseline.size() - 24) / 2}) {
      auto b = baseline;
      b[index] ^= 1;
      changes.push_back(std::move(b));
    }
    auto bad = baseline;
    little(bad.data() + 16, 0, 4);
    changes.push_back(bad);
    little(bad.data() + 16, 16385, 4);
    changes.push_back(bad);
    for (const auto& bytes : changes) {
      replace(path, bytes);
      reject_reader(source);
      check(observe_storage_object(witness.value, StorageObjectKind::file).identity == witness_id,
            "Same original object through corruption");
    }
    InstallationReceiptBytes plain{};
    check(encode_installation_receipt(expected, plain) == 0, "Fixture canonical receipt");
    check_root_candidates(expected);
    for (unsigned variant = 0; variant < 4; ++variant) {
      auto data = expected;
      auto payload = plain;
      if (variant == 0)
        data.nonce[0] ^= 1;
      if (variant == 1)
        data = different_root(expected);
      if (variant == 2)
        data.service_sid[31] ^= 1;
      if (variant < 3)
        check(encode_installation_receipt(data, payload) == 0, "Valid-but-wrong fixture context");
      else
        payload.back() ^= 1;
      replace(path, seal(expected, payload));
      reject_reader(source, true);
    }
    replace(path, seal(expected, std::span<BYTE>(plain).first(plain.size() - 1)));
    reject_reader(source, true);
    Bytes oversized(plain.begin(), plain.end());
    oversized.push_back(0);
    replace(path, seal(expected, oversized));
    reject_reader(source, true);
    replace(path, baseline);
    auto& b = directory(L"b");
    auto& source_b = initialize(b);
    auto& writer_b = receipt();
    check(writer_b.create(source_b, descriptor) == 0, "New context receipt");
    b.receipt = true;
    admit(writer_b.file());
    check(writer_b.commit() == 0 && writer_b.close(), "New context committed/retired");
    replace(b.path + L"\\installation", baseline);
    reject_reader(source_b);
    auto& c = directory(L"c");
    auto& source_c = initialize(c);
    auto& pending = receipt();
    check(pending.create(source_c, descriptor) == 0, "Pending receipt acquisition");
    c.receipt = true;
    admit(pending.file());
    check(source_c.close(), "Controlled source identity closes before receipt I/O");
    check(pending.commit() != 0 && !pending.write_attempted() && !pending.valid_record(),
          "Closed state cannot commit receipt");
    check(pending.close(), "Known pending receipt file close");
    ++refusals;
    auto& d = directory(L"d");
    auto& source_d = initialize(d);
    auto& actor = receipt();
    impersonate();
    const DWORD denied = actor.create(source_d, descriptor);
    revert();
    check(denied == ERROR_BAD_IMPERSONATION_LEVEL && !actor.file() && actor.close(),
          "Actual impersonation refused before acquire");
    ++refusals;
    auto& held = receipt();
    check(held.create(source_d, descriptor) == 0, "Pre-I/O impersonation fixture acquisition");
    d.receipt = true;
    admit(held.file());
    impersonate();
    const DWORD denied_io = held.commit();
    revert();
    check(denied_io == ERROR_BAD_IMPERSONATION_LEVEL && !held.write_attempted() && held.close(),
          "Actual impersonation refused before write");
    ++refusals;
    check(source.close(), "Original state writer closes before runtime reader");
    auto& runtime = state();
    check(runtime.open_existing(a.handle, sid) == 0, "Existing runtime identity");
    admit(runtime.file());
    check(runtime.verify() == 0, "Runtime identity verified");
    auto& forbidden = receipt();
    check(forbidden.create(runtime, descriptor) == ERROR_INVALID_DATA && !forbidden.file() &&
              forbidden.native_status() == static_cast<LONG>(0xC0000001UL),
          "Read-only verified state cannot initialize receipt");
    ++refusals;
    auto& runtime_receipt = receipt();
    check(runtime_receipt.open_existing(runtime) == 0, "Runtime existing receipt");
    admit(runtime_receipt.file());
    check(runtime_receipt.verify() == 0 && runtime_receipt.record() == std::optional(expected),
          "Runtime coupled state/receipt read");
    check(runtime_receipt.close(), "Runtime receipt closes before state");
  }
  void cleanup() {
    check(!impersonating, "No fixture cleanup under impersonation");
    for (auto& item : receipts) {
      check(item->close(), "Original receipt owner retirement");
      receipt_crypto += item->crypto_calls();
      receipt_frees += item->freed_outputs();
      receipt_handles += item->closed_handles();
    }
    for (auto& item : states) {
      check(item->close(), "Original state owner retirement");
      state_crypto += item->crypto_calls();
      state_frees += item->freed_outputs();
    }
    for (std::size_t i = handle_count; i-- > 0;)
      close(handles[i]);
    for (std::size_t i = memory_count; i-- > 0;) {
      auto& m = memory[i];
      check(!m.attempted, "No allocation retry");
      m.attempted = true;
      check(!m.value || LocalFree(m.value) == nullptr, "Fixture allocation free");
      m.value = nullptr;
      ++freed;
    }
    for (auto it = directories.rbegin(); it != directories.rend(); ++it) {
      check(it->handle && CloseHandle(it->handle), "Original directory close");
      it->handle = nullptr;
      ++directories_closed;
      for (const auto& leaf : {L"installation", L"state"}) {
        const bool exists = std::wstring_view(leaf) == L"state" ? it->state : it->receipt;
        if (exists) {
          const auto path = it->path + L"\\" + leaf;
          check(DeleteFileW(path.c_str()), "Owned fixture file removed");
          check(GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES &&
                    GetLastError() == ERROR_FILE_NOT_FOUND,
                "Owned fixture file absent");
          ++removed;
        }
      }
      check(RemoveDirectoryW(it->path.c_str()), "Owned fixture directory removed");
      check(GetFileAttributesW(it->path.c_str()) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND,
            "Owned fixture directory absent");
      ++removed;
    }
    check(RemoveDirectoryW(root.c_str()), "Owned root removed");
    check(GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
          "Owned root absent");
    ++removed;
  }
};
} // namespace
int main() {
  static Fixture fixture;
  try {
    fixture.run();
    fixture.cleanup();
    std::cout << "Installation receipt current-user evidence: refusals=" << fixture.refusals
              << " native_valid_semantic_refusals=" << fixture.semantic_refusals
              << " actual_SD=" << fixture.actual_sd << " receipt_crypto=" << fixture.receipt_crypto
              << " receipt_frees=" << fixture.receipt_frees
              << " receipt_handles_closed=" << fixture.receipt_handles
              << " directories_closed=" << fixture.directories_closed
              << " state_crypto=" << fixture.state_crypto << " state_frees=" << fixture.state_frees
              << " fixture_handles_closed=" << fixture.closed
              << " native_memory_freed=" << fixture.freed
              << " fixture_crypto_freed=" << fixture.crypto_freed
              << " owned_objects_absent=" << fixture.removed
              << " retained_encrypted_corpus=" << fixture.corpus_count
              << " SYSTEM_installer_restart_fault_acceptance=false" << std::endl;
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "FAIL retained installation fixture,no cleanup retry: " << error.what()
              << " refusals=" << fixture.refusals << " impersonating=" << fixture.impersonating
              << std::endl;
    return 1;
  }
}
