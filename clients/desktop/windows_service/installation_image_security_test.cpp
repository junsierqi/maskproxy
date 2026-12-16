#include "installation_image_security.hpp"

#include <aclapi.h>
#include <sddl.h>

#include <array>
#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
using namespace maskproxy::owner;

void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}

struct Descriptor {
  PSECURITY_DESCRIPTOR value = nullptr;
  bool known = false, attempted = false;
};
struct Handle {
  HANDLE value = nullptr;
  IO_STATUS_BLOCK completion{};
  bool known = false, attempted = false;
};

struct Fixture {
  std::array<Descriptor, 96> descriptors{};
  std::array<Handle, 8> handles{};
  std::array<ProtectedInstallationImage, 3> images{};
  std::array<InstallationImageSecurity, 16> inspections{};
  std::size_t used = 0, handle_count = 0, inspection_count = 0;
  unsigned cases = 0, frees = 0, closes = 0, cross_queries = 0, native_refusals = 0;
  unsigned inherited_marker_differences = 0, query_frees = 0;
  std::wstring root;

  Descriptor& descriptor(const std::wstring& text) {
    check(used < descriptors.size(), "Native descriptor budget");
    auto& output = descriptors[used++];
    ULONG bytes = 0;
    const BOOL made = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text.c_str(), SDDL_REVISION_1, &output.value, &bytes);
    output.known = made && output.value;
    check(output.known && IsValidSecurityDescriptor(output.value), "Complete native SD allocation");
    return output;
  }

  void free(Descriptor& output) {
    check(output.known && output.value && !output.attempted, "Only known descriptor freed once");
    output.attempted = true;
    check(LocalFree(output.value) == nullptr, "Native descriptor free unknown");
    output.value = nullptr;
    ++frees;
  }

  void sd_case(const std::wstring& text, StorageObjectKind kind, bool expected) {
    auto& value = descriptor(text);
    const bool actual = installation_image_security_matches(value.value, kind);
    free(value);
    check(actual == expected, "Exact image file/directory policy");
    ++cases;
  }

  void policies() {
    for (const auto kind : {StorageObjectKind::file, StorageObjectKind::directory}) {
      const std::wstring flags = kind == StorageObjectKind::directory ? L"OICI" : L"";
      const std::wstring system = L"(A;" + flags + L";FA;;;SY)";
      const std::wstring admin = L"(A;" + flags + L";FA;;;BA)";
      const std::wstring good = L"O:SYG:SYD:P" + system + admin;
      sd_case(good, kind, true);
      sd_case(L"O:SYG:SYD:P" + admin + system, kind, true);
      for (const auto prefix : {L"O:BAG:SYD:P", L"O:SYG:BAD:P", L"G:SYD:P", L"O:SYD:P",
                                L"O:SYG:SYD:", L"O:SYG:SYD:PAI"})
        sd_case(std::wstring(prefix) + system + admin, kind, false);
      sd_case(L"O:SYG:SYD:P" + system, kind, false);
      sd_case(L"O:SYG:SYD:P" + admin, kind, false);
      sd_case(L"O:SYG:SYD:P" + system + system, kind, false);
      sd_case(L"O:SYG:SYD:P" + admin + admin, kind, false);
      sd_case(good + L"(A;;RC;;;BU)", kind, false);
      for (const auto rights : {L"0x000f01ff", L"GA", L"RC", L"FR"})
        sd_case(L"O:SYG:SYD:P" + system + L"(A;" + flags + L";" + rights + L";;;BA)", kind, false);
      for (const auto principal : {L"WD", L"AU", L"BU", L"S-1-5-80-1-2-3-4-5"})
        sd_case(L"O:SYG:SYD:P" + system + L"(A;" + flags + L";FA;;;" + principal + L")", kind,
                false);
      sd_case(L"O:SYG:SYD:P" + system + L"(D;" + flags + L";FA;;;BA)", kind, false);
      sd_case(L"O:SYG:SYD:NO_ACCESS_CONTROL", kind, false);
      sd_case(L"O:SYG:SYD:P", kind, false);
      for (const auto bad_flags : {L"OI", L"CI", L"OICINP", L"OICIIO", L"ID"})
        sd_case(L"O:SYG:SYD:P" + system + L"(A;" + bad_flags + L";FA;;;BA)", kind, false);
      sd_case(good,
              kind == StorageObjectKind::file ? StorageObjectKind::directory
                                              : StorageObjectKind::file,
              false);
      for (const auto bit : {SE_OWNER_DEFAULTED, SE_GROUP_DEFAULTED, SE_DACL_DEFAULTED}) {
        auto& native = descriptor(good);
        auto* relative = static_cast<SECURITY_DESCRIPTOR_RELATIVE*>(native.value);
        relative->Control = static_cast<SECURITY_DESCRIPTOR_CONTROL>(relative->Control | bit);
        check(!installation_image_security_matches(native.value, kind), "Defaulted native control");
        free(native);
        ++cases;
      }
      std::wstring huge = L"O:SYG:SYD:P";
      for (unsigned i = 0; i < 600; ++i)
        huge += system;
      huge += admin;
      auto& large = descriptor(huge);
      check(GetSecurityDescriptorLength(large.value) > 8192 &&
                !installation_image_security_matches(large.value, kind),
            "Native oversized SD refused");
      free(large);
      ++cases;
      check(!installation_image_security_matches(nullptr, kind), "No native SD");
      ++cases;
    }
    auto& value = descriptor(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
    check(!installation_image_security_matches(value.value, static_cast<StorageObjectKind>(255)),
          "Invalid object profile");
    free(value);
    ++cases;
  }

  Handle& slot() {
    check(handle_count < handles.size(), "Native handle budget");
    return handles[handle_count++];
  }
  void received(Handle& item) {
    item.known = item.value && item.value != INVALID_HANDLE_VALUE;
    check(item.known, "Original known native fixture handle");
  }
  void close(Handle& item) {
    check(item.known && item.value && !item.attempted, "Original fixture close once");
    item.attempted = true;
    check(CloseHandle(item.value) != FALSE, "Original fixture close unknown");
    item.value = nullptr;
    ++closes;
  }

  Handle& directory() {
    auto& output = slot();
    std::wstring native = L"\\??\\" + root;
    check(native.size() < 32767, "Native fixture path bound");
    UNICODE_STRING name{static_cast<USHORT>(native.size() * sizeof(wchar_t)),
                        static_cast<USHORT>((native.size() + 1) * sizeof(wchar_t)), native.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    const LONG status = NtCreateFile(
        &output.value,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        &attributes, &output.completion, nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
    output.known = status == 0 && output.completion.Status == 0 &&
                   output.completion.Information == FILE_OPENED && output.value &&
                   output.value != INVALID_HANDLE_VALUE;
    check(output.known, "Original Nt directory output");
    return output;
  }

  InstallationImageSecurity& inspect(HANDLE original, StorageObjectKind kind) {
    check(inspection_count < inspections.size(), "Pre-owned security query budget");
    auto& owner = inspections[inspection_count++];
    const DWORD error = owner.inspect(original, kind);
    const auto& observed = owner.observation();
    std::cout << "Native file-aware query error=" << error << " observed_error=" << observed.error
              << " queries=" << observed.queries
              << " descriptor_bytes=" << observed.descriptor_bytes
              << " security=" << observed.security << " identity=" << observed.identity.has_value()
              << " state=" << static_cast<unsigned>(owner.state())
              << " native_output=" << owner.has_native_output() << '\n'
              << std::flush;
    check(error == owner.observation().error, "Query result and observation agree");
    return owner;
  }

  void equivalent(PSECURITY_DESCRIPTOR first, PSECURITY_DESCRIPTOR second, StorageObjectKind kind) {
    SECURITY_DESCRIPTOR_CONTROL a = 0, b = 0;
    DWORD ar = 0, br = 0;
    check(GetSecurityDescriptorControl(first, &a, &ar) &&
              GetSecurityDescriptorControl(second, &b, &br) && a == b && ar == br,
          "Independent query controls agree");
    for (bool owner : {true, false}) {
      PSID left = nullptr, right = nullptr;
      BOOL ld = TRUE, rd = TRUE;
      const BOOL lok = owner ? GetSecurityDescriptorOwner(first, &left, &ld)
                             : GetSecurityDescriptorGroup(first, &left, &ld);
      const BOOL rok = owner ? GetSecurityDescriptorOwner(second, &right, &rd)
                             : GetSecurityDescriptorGroup(second, &right, &rd);
      check(lok && rok && (left == nullptr) == (right == nullptr), "Query principal presence");
      if (left)
        check(ld == rd && EqualSid(left, right), "Query actual principal equality");
    }
    PACL left = nullptr, right = nullptr;
    BOOL lp = FALSE, rp = FALSE, ld = TRUE, rd = TRUE;
    check(GetSecurityDescriptorDacl(first, &lp, &left, &ld) &&
              GetSecurityDescriptorDacl(second, &rp, &right, &rd) && lp == rp && ld == rd &&
              (left == nullptr) == (right == nullptr),
          "Query DACL presence");
    if (left) {
      check(left->AclRevision == right->AclRevision && left->AceCount == right->AceCount &&
                left->AclSize == right->AclSize,
            "Actual query ACL structure agrees");
      for (DWORD i = 0; i < left->AceCount; ++i) {
        void* l = nullptr;
        void* r = nullptr;
        check(GetAce(left, i, &l) && GetAce(right, i, &r) && l && r, "Contained native query ACE");
        const auto* la = static_cast<const ACE_HEADER*>(l);
        const auto* ra = static_cast<const ACE_HEADER*>(r);
        check(la->AceType == ra->AceType && la->AceSize == ra->AceSize,
              "Native query ACE type and extent agree");
        if (kind == StorageObjectKind::file) {
          // Actual DATA file inherits from its owned parent. The file-aware
          // API must preserve that marker; the kernel view may omit it.
          check(
              (ra->AceFlags & INHERITED_ACE) != 0 &&
                  (la->AceFlags == ra->AceFlags || (la->AceFlags ^ ra->AceFlags) == INHERITED_ACE),
              "File-aware query preserves inherited marker");
          if (la->AceFlags != ra->AceFlags)
            ++inherited_marker_differences;
        } else {
          check(la->AceFlags == ra->AceFlags, "Explicit directory ACE flags agree");
        }
        const auto* lb = static_cast<const BYTE*>(l);
        const auto* rb = static_cast<const BYTE*>(r);
        for (WORD byte = 0; byte < la->AceSize; ++byte)
          if (byte != offsetof(ACE_HEADER, AceFlags))
            check(lb[byte] == rb[byte], "Query ACE rights/principal/other bytes agree");
      }
    }
    ++cross_queries;
  }

  void cross_query(HANDLE original, StorageObjectKind kind) {
    alignas(SECURITY_DESCRIPTOR) std::array<BYTE, 8192> buffer{};
    DWORD needed = 0;
    check(GetKernelObjectSecurity(original,
                                  OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                      DACL_SECURITY_INFORMATION,
                                  buffer.data(), static_cast<DWORD>(buffer.size()), &needed) &&
              needed >= sizeof(SECURITY_DESCRIPTOR_RELATIVE) && needed <= buffer.size(),
          "Actual bounded kernel descriptor copy");
    check(used < descriptors.size(), "Native query allocation budget");
    auto& other = descriptors[used++];
    const DWORD status = GetSecurityInfo(original, SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                             DACL_SECURITY_INFORMATION,
                                         nullptr, nullptr, nullptr, nullptr, &other.value);
    other.known = status == 0 && other.value;
    check(other.known && IsValidSecurityDescriptor(other.value), "Independent actual file query");
    // Preserve both complete native snapshots before any equivalence assertion.
    // These are descriptors of this new DATA fixture, not credentials/history.
    const auto dump = [](const char* label, PSECURITY_DESCRIPTOR descriptor) {
      const DWORD bytes = GetSecurityDescriptorLength(descriptor);
      check(bytes >= sizeof(SECURITY_DESCRIPTOR_RELATIVE) && bytes <= 8192,
            "Bounded complete diagnostic native SD");
      constexpr char hex[] = "0123456789abcdef";
      const auto* data = static_cast<const BYTE*>(descriptor);
      std::cout << label << " bytes=" << bytes << " raw=";
      for (DWORD i = 0; i < bytes; ++i)
        std::cout << hex[data[i] >> 4] << hex[data[i] & 15];
      std::cout << '\n' << std::flush;
    };
    std::cout << "Actual descriptor object kind=" << static_cast<unsigned>(kind) << '\n';
    dump("GetKernelObjectSecurity", buffer.data());
    dump("GetSecurityInfo", other.value);
    equivalent(buffer.data(), other.value, kind);
    const DWORD file_aware_bytes = GetSecurityDescriptorLength(other.value);
    free(other);
    const auto result = inspect(original, kind).observation();
    check(result.error == ERROR_ACCESS_DENIED && result.identity && result.queries == 1 &&
              result.descriptor_bytes == file_aware_bytes && result.descriptor_bytes > 0 &&
              !result.security,
          "Actual permissive/default fixture SD is refused");
    ++native_refusals;
  }

  void actual() {
    std::array<wchar_t, 32768> cwd{};
    const DWORD length = GetCurrentDirectoryW(static_cast<DWORD>(cwd.size()), cwd.data());
    check(length && length < cwd.size(), "Current fixture build directory");
    root = std::wstring(cwd.data(), length) + L"\\image-security-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    // Deliberately permissive adversarial DATA fixture, not a production root.
    // No credentials, executable payload or protected history is placed here.
    auto& wrong = descriptor(L"D:P(A;OICI;FA;;;WD)");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), wrong.value, FALSE};
    check(CreateDirectoryW(root.c_str(), &attributes) != FALSE, "Exclusive owned negative root");
    free(wrong);
    std::wcout << L"Retained image-security DATA fixture: " << root << L"\n";
    auto& parent = directory();
    auto& file = slot();
    file.value = CreateFileW((root + L"\\maskproxy-owner.exe").c_str(),
                             GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    received(file);
    DWORD bytes = 0;
    check(WriteFile(file.value, "abc", 3, &bytes, nullptr) && bytes == 3 &&
              FlushFileBuffers(file.value),
          "Only owned negative DATA fixture written");
    cross_query(parent.value, StorageObjectKind::directory);
    cross_query(file.value, StorageObjectKind::file);
    InstallationImageDigest expected{}; // Never reaches hashing on refused directory SD.
    check(images[0].open_existing(parent.value, expected) == ERROR_ACCESS_DENIED &&
              images[0].state() == ProtectedImageState::refused && !images[0].file() &&
              !images[0].record() && !images[0].has_native_output() &&
              images[0].descriptor_queries() == 1 && images[0].inspections()[1].queries == 0 &&
              images[0].hash_calls() == 0 && images[0].bytes_read() == 0,
          "Actual directory policy before file acquisition and content");
    check(images[0].open_existing(parent.value, expected) == ERROR_ALREADY_INITIALIZED,
          "No refused owner reentry");
    check(images[0].close() && images[0].close() && images[0].closed_handles() == 0 &&
              images[0].freed_descriptors() == 1 &&
              observe_storage_object(parent.value, StorageObjectKind::directory).identity,
          "Borrowed parent retained, known empty child retirement");
    check(images[1].open_existing(nullptr, expected) != 0 && images[1].descriptor_queries() == 0 &&
              images[1].hash_calls() == 0 && images[1].close(),
          "Invalid parent before security query");
    check(images[2].close() &&
              images[2].open_existing(parent.value, expected) == ERROR_ALREADY_INITIALIZED,
          "Fresh close cannot later open");
    for (const auto kind : {StorageObjectKind::file, StorageObjectKind::directory}) {
      const auto missing = inspect(nullptr, kind).observation();
      check(missing.error != 0 && missing.queries == 0 && !missing.identity && !missing.security,
            "Invalid original HANDLE refused before security API");
      ++native_refusals;
    }
    for (const auto pair : {std::pair{parent.value, StorageObjectKind::file},
                            std::pair{file.value, StorageObjectKind::directory},
                            std::pair{file.value, static_cast<StorageObjectKind>(255)}}) {
      const auto result = inspect(pair.first, pair.second).observation();
      check(result.error != 0 && result.queries == 0 && !result.identity,
            "Kind mismatch cannot select a weaker profile");
      ++native_refusals;
    }
    auto& read = slot();
    auto& write = slot();
    check(CreatePipe(&read.value, &write.value, nullptr, 0), "Owned original pipe");
    received(read);
    received(write);
    const auto pipe = inspect(read.value, StorageObjectKind::file).observation();
    check(pipe.error != 0 && pipe.queries == 0 && !pipe.identity, "Pipe rejected before SD query");
    ++native_refusals;
    // Distinct synthetic SIDs avoid repeated-ACE normalization. These are
    // DATA-fixture principals, never proof of real device/machine identities.
    std::wstring huge = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    for (unsigned i = 0; i < 300; ++i)
      huge += L"(A;;FR;;;S-1-5-21-1-2-3-" + std::to_wstring(1000 + i) + L")";
    auto& large = descriptor(huge);
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = TRUE;
    check(GetSecurityDescriptorDacl(large.value, &present, &acl, &defaulted) && present && acl &&
              !defaulted && GetSecurityDescriptorLength(large.value) > 8192,
          "Owned over-bound native DACL fixture");
    std::cout << "Constructed large SD bytes=" << GetSecurityDescriptorLength(large.value)
              << " ACL_bytes=" << acl->AclSize << " ACE_count=" << acl->AceCount << '\n'
              << std::flush;
    check(SetSecurityInfo(file.value, SE_FILE_OBJECT,
                          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                          nullptr, acl, nullptr) == 0,
          "Set only the owned negative DATA file DACL");
    free(large);
    DWORD required = 0;
    const BOOL sized = GetKernelObjectSecurity(
        file.value,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, 0, &required);
    const DWORD size_error = sized ? ERROR_SUCCESS : GetLastError();
    std::cout << "Post-set kernel query success=" << sized << " error=" << size_error
              << " required_bytes=" << required << '\n'
              << std::flush;
    check(!sized && size_error == ERROR_INSUFFICIENT_BUFFER && required > 8192,
          "Actual stored fixture, not just constructed input, exceeds descriptor bound");
    const auto over = inspect(file.value, StorageObjectKind::file).observation();
    check(over.error == ERROR_INVALID_SECURITY_DESCR && over.queries == 1 &&
              over.descriptor_bytes > 8192 && !over.security,
          "Actual over-bound file-aware descriptor refused and retained until close");
    ++native_refusals;
  }

  void finish() {
    for (auto& image : images) {
      check(image.close() && !image.file() && !image.record(), "Every private image owner closed");
      query_frees += image.freed_descriptors();
    }
    for (std::size_t i = inspection_count; i-- > 0;) {
      auto& owner = inspections[i];
      const auto before = owner.observation();
      check(owner.close() && owner.close() && owner.state() == ImageSecurityState::closed &&
                !owner.has_native_output() && owner.close_error() == 0 &&
                owner.observation().error == before.error &&
                owner.observation().security == before.security,
            "Original SD allocation close is separate from query facts");
      query_frees += owner.freed_descriptors();
    }
    for (std::size_t i = handle_count; i-- > 0;)
      close(handles[i]);
    check(used == frees, "All native descriptor allocations explicitly freed");
    std::cout << "Image security native_SD_cases=" << cases << " descriptor_frees=" << frees
              << " independent_query_pairs=" << cross_queries
              << " inherited_marker_differences=" << inherited_marker_differences
              << " image_query_frees=" << query_frees << " actual_refusals=" << native_refusals
              << " original_fixture_handles=" << closes
              << " actual_bad_SD_hash_calls=0 SYSTEM_positive=false\n";
  }
};
} // namespace

int main() {
  static Fixture fixture;
  try {
    fixture.policies();
    fixture.actual();
    fixture.finish();
    return 0;
  } catch (const std::exception& error) {
    std::cout << "FAILED: " << error.what() << " SD_cases=" << fixture.cases
              << " descriptor_frees=" << fixture.frees << " handles_closed=" << fixture.closes
              << '\n';
    std::wcout << L"Retain owned DATA fixture: " << fixture.root << L"\n";
    return 1; // Retain original outputs, no speculative cleanup/retry.
  }
}
