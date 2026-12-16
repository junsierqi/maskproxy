#include "storage_root.hpp"

#include <sddl.h>

#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace maskproxy::owner;
constexpr wchar_t installer_text[] =
    L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

void check(bool value, const char* message) {
  if (!value) {
    throw std::runtime_error(message);
  }
}

struct Fixture {
  struct Allocation {
    void* value = nullptr;
    bool attempted = false;
  };
  std::array<Allocation, 96> allocations{};
  std::size_t allocated = 0, freed = 0, sd_cases = 0, path_cases = 0;
  PSID installer = nullptr;
  StorageRoot root, bootstrap, refusal;
  bool impersonation_attempted = false, revert_attempted = false, reverted = false;
  HANDLE unexpected_thread = nullptr;

  Allocation& next() {
    check(allocated < allocations.size(), "Native fixture allocation bound");
    return allocations[allocated++];
  }

  PSID sid(const wchar_t* text) {
    auto& slot = next();
    check(ConvertStringSidToSidW(text, &slot.value) != FALSE && slot.value,
          "Native SID fixture conversion failed");
    return slot.value;
  }

  PSECURITY_DESCRIPTOR descriptor(const std::wstring& text) {
    auto& slot = next();
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1,
                                                               &slot.value, nullptr) != FALSE &&
              slot.value,
          "Native SD fixture conversion failed");
    return slot.value;
  }

  void policy(const std::wstring& text, bool expected) {
    const auto value = descriptor(text);
    const bool actual = ancestor_security_matches(value, installer);
    if (actual != expected) {
      std::wcout << L"Policy mismatch expected=" << expected << L" SD=" << text << std::endl;
    }
    check(actual == expected, "Ancestor native descriptor policy mismatch");
    ++sd_cases;
  }

  void object_ace(const std::wstring& text, BYTE expected_type, bool expected) {
    auto value = descriptor(text);
    BOOL present = FALSE, defaulted = FALSE;
    PACL acl = nullptr;
    void* ace = nullptr;
    check(GetSecurityDescriptorDacl(value, &present, &acl, &defaulted) != FALSE && present && acl &&
              GetAce(acl, 2, &ace) != FALSE && ace &&
              static_cast<ACE_HEADER*>(ace)->AceType == expected_type,
          "Actual converted object ACE type differs from native fixture intent");
    check(ancestor_security_matches(value, installer) == expected,
          "Actual object ACE policy mismatch");
    ++sd_cases;
  }

  void descriptors() {
    installer = sid(installer_text);
    const std::wstring ti(installer_text);
    const std::wstring base = L"O:" + ti + L"G:" + ti + L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    policy(base + L"(A;;FA;;;" + ti + L")(A;;GRGX;;;BU)(A;OICIIO;GA;;;AU)(A;;LC;;;AU)", true);
    policy(L"O:SYD:(A;;FA;;;SY)(A;;GRGX;;;BU)", true); // Ancestors need not be protected.
    policy(L"O:BAD:P(A;;FA;;;BA)(A;;0x4;;;BU)", true);
    policy(base + L"(A;CINPIO;GA;;;CO)", true); // No effective grant on this directory.
    policy(base + L"(A;ID;GRGX;;;BU)", true);
    for (const auto mask : {0x2u, 0x10u, 0x100u, 0x40u, 0x10000u, 0x40000u, 0x80000u, 0x40000000u,
                            0x10000000u, 0x02000000u, 0x01000000u, 0x200u, 0x1f01ffu, 0x116u}) {
      std::array<wchar_t, 16> number{};
      check(swprintf_s(number.data(), number.size(), L"0x%x", mask) > 0,
            "Native fixture rights text conversion failed");
      policy(base + L"(A;;" + number.data() + L";;;BU)", false);
    }
    policy(base + L"(A;ID;GW;;;BU)", false); // Inherited is not inherit-only.
    policy(L"O:BUD:P(A;;FA;;;SY)(A;;GRGX;;;BU)", false);
    policy(base + L"(D;;FA;;;BU)", false); // Reject unsupported ACEs, even restrictive ones.
    // The documented converter normalizes OA with no GUID into ordinary A.
    object_ace(base + L"(OA;;GR;;;BU)", ACCESS_ALLOWED_ACE_TYPE, true);
    object_ace(base + L"(OA;;GR;11111111-2222-3333-4444-555555555555;;BU)",
               ACCESS_ALLOWED_OBJECT_ACE_TYPE, false);
    policy(L"O:SYD:", false);
    policy(L"O:SY", false);
    policy(L"O:SYD:NO_ACCESS_CONTROL", false);
    // Frozen readonly primary samples; descriptor fixtures, not primary live HANDLE proof.
    policy(L"O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:S-1-5-80-956008885-"
           L"3418522649-1831038044-1853292631-2271478464D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;"
           L"OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)(A;;0x1000a1;;;S-1-15-3-65536-"
           L"1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176)",
           true);
    policy(
        L"O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:S-1-5-80-956008885-"
        L"3418522649-1831038044-1853292631-2271478464D:PAI(A;;FA;;;S-1-5-80-956008885-3418522649-"
        L"1831038044-1853292631-2271478464)(A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-"
        L"1853292631-2271478464)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;"
        L";;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)(A;OICIIO;"
        L"GXGR;;;AC)(A;;0x1200a9;;;S-1-15-2-2)(A;OICIIO;GXGR;;;S-1-15-2-2)",
        true);
    policy(L"O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)("
           L"A;CI;DCLCRPCR;;;BU)",
           false);
    std::wstring boundary = L"O:SYD:P(A;;FA;;;SY)";
    for (unsigned index = 0; index < 31; ++index) {
      boundary += L"(A;;GR;;;BU)";
    }
    policy(boundary, true);
    policy(boundary + L"(A;;GR;;;BU)", false);

    auto* relative = static_cast<SECURITY_DESCRIPTOR_RELATIVE*>(descriptor(base));
    relative->Control |= SE_OWNER_DEFAULTED;
    check(!ancestor_security_matches(relative, installer), "Defaulted owner must refuse");
    ++sd_cases;
    relative->Control &= ~SE_OWNER_DEFAULTED;
    relative->Control |= SE_DACL_DEFAULTED;
    check(!ancestor_security_matches(relative, installer), "Defaulted DACL must refuse");
    ++sd_cases;
    check(!ancestor_security_matches(nullptr, installer), "Null descriptor must refuse");
    check(!ancestor_security_matches(descriptor(base), nullptr), "Null installer SID must refuse");
    check(!ancestor_security_matches(descriptor(base), sid(L"S-1-5-32-545")),
          "Ordinary SID cannot name TrustedInstaller");
    sd_cases += 3;
    check(!ancestor_security_matches(descriptor(base + L"(A;;FA;;;" + ti + L")"),
                                     sid(L"S-1-5-80-1-2-3-4-5")),
          "Different expected installer must not trust old installer grant");
    ++sd_cases;
    SECURITY_DESCRIPTOR absolute{};
    check(InitializeSecurityDescriptor(&absolute, SECURITY_DESCRIPTOR_REVISION) != FALSE,
          "Absolute SD fixture unavailable");
    check(!ancestor_security_matches(&absolute, installer), "Absolute descriptor must refuse");
    ++sd_cases;
    auto value = descriptor(base);
    BOOL present = FALSE, defaulted = FALSE;
    PACL acl = nullptr;
    check(GetSecurityDescriptorDacl(value, &present, &acl, &defaulted) != FALSE && present && acl,
          "Native ACE flags fixture unavailable");
    void* ace = nullptr;
    check(GetAce(acl, 0, &ace) != FALSE && ace, "Native ACE unavailable");
    static_cast<ACE_HEADER*>(ace)->AceFlags |= 0x20;
    check(!ancestor_security_matches(value, installer), "Unsupported ACE flags must refuse");
    ++sd_cases;
  }

  void paths() {
    for (const auto* path : {L"C:\\", L"C:\\Program Files", L"d:\\Apps\\产品", L"C:\\.hidden"}) {
      check(storage_root_path_matches(path), "Supported lexical root rejected");
      ++path_cases;
    }
    for (const auto* path : {L"",
                             L"C:",
                             L"C:relative",
                             L"\\\\server\\share",
                             L"\\\\?\\C:\\Apps",
                             L"C:/Apps",
                             L"C:\\x\\",
                             L"C:\\\\x",
                             L"C:\\.",
                             L"C:\\..\\x",
                             L"C:\\x ",
                             L"C:\\x.",
                             L"C:\\x:y",
                             L"C:\\x?",
                             L"C:\\x\n",
                             L"C:\\CON",
                             L"C:\\Con.txt",
                             L"C:\\CON .txt",
                             L"C:\\COM1",
                             L"C:\\lpt²",
                             L"C:\\CONIN$",
                             L"C:\\CONOUT$",
                             L"C:\\x\x7f"}) {
      check(!storage_root_path_matches(path), "Unsupported lexical root accepted");
      ++path_cases;
    }
    check(!storage_root_path_matches(std::wstring_view(L"C:\\x\0y", 6)), "Embedded NUL accepted");
    ++path_cases;
    std::wstring depth = L"C:";
    for (unsigned index = 0; index < 15; ++index) {
      depth += L"\\x";
    }
    check(storage_root_path_matches(depth) && !storage_root_path_matches(depth + L"\\x"),
          "Fixed directory slot boundary differs");
    path_cases += 2;
    check(storage_root_path_matches(L"C:\\" + std::wstring(255, L'x')) &&
              !storage_root_path_matches(L"C:\\" + std::wstring(256, L'x')),
          "Component bound differs");
    path_cases += 2;
    std::wstring maximum = L"C:\\" + std::wstring(255, L'a') + L"\\" + std::wstring(255, L'b') +
                           L"\\" + std::wstring(255, L'c') + L"\\" + std::wstring(252, L'd');
    check(maximum.size() == 1023 && storage_root_path_matches(maximum) &&
              !storage_root_path_matches(maximum + L'd'),
          "Whole path bound differs");
    path_cases += 2;
  }

  void original_root() {
    StorageRoot invalid;
    check(invalid.open(static_cast<StorageRootMode>(99)) == ERROR_INVALID_PARAMETER &&
              invalid.state() == StorageRootState::rejected && invalid.depth() == 0 &&
              invalid.attempted_directories() == 0 && invalid.close() &&
              invalid.closed_handles() == 0 && !invalid.folder_released(),
          "Invalid mode must refuse before native acquisition");
    const DWORD error = root.open();
    std::cout << "Actual root result=" << error << ", phase=" << static_cast<int>(root.state())
              << ", attempted_dirs=" << root.attempted_directories() << ", native=" << std::hex
              << root.native_status() << ", completion=" << root.completion_status() << std::dec
              << ", information=" << root.information() << ", known_folder=" << root.folder_status()
              << std::endl;
    check(error == ERROR_SUCCESS && root.state() == StorageRootState::admitted &&
              root.directory() && root.identity() && root.depth() > 0 && root.depth() <= 16,
          "Actual original OS ancestor chain not admitted");
    std::wcout << L"Actual fixed root candidate: " << root.candidate_path() << std::endl;
    check(storage_root_path_matches(root.candidate_path()) && root.folder_status() == S_OK &&
              root.native_status() == 0 && root.completion_status() == 0 &&
              root.information() == FILE_OPENED,
          "Actual root/native result differs");
    const auto original = root.directory();
    check(inspect_storage_volume_root(nullptr) == ERROR_INVALID_HANDLE &&
              inspect_storage_volume_root(INVALID_HANDLE_VALUE) == ERROR_INVALID_HANDLE,
          "Invalid volume-root handle must refuse");
    if (root.candidate_path().size() > 3) {
      check(inspect_storage_volume_root(original) == ERROR_BAD_PATHNAME,
            "Actual non-root OS directory must not be a physical volume root");
    }
    std::cout << "Actual first ancestor volume-root admitted; non-root directory/invalid handles "
                 "refused\n";
    FILE_ID_INFO independent{};
    check(GetFileInformationByHandleEx(original, FileIdInfo, &independent, sizeof(independent)) !=
                  FALSE &&
              independent.VolumeSerialNumber == root.identity()->volume &&
              std::memcmp(independent.FileId.Identifier, root.identity()->file.data(), 16) == 0,
          "Independent original directory identity mismatch");
    check(root.open() == ERROR_ALREADY_INITIALIZED && root.directory() == original &&
              root.state() == StorageRootState::admitted,
          "Second open must retain original root without another acquisition");
    const auto depth = root.depth();
    check(root.close() && root.state() == StorageRootState::closed && !root.directory() &&
              !root.identity() && root.candidate_path().empty() && root.closed_handles() == depth &&
              root.freed_descriptors() == depth && root.folder_released(),
          "Original OS root handles/descriptors/known-folder retirement UNKNOWN");
    check(root.close() && root.closed_handles() == depth && root.freed_descriptors() == depth &&
              root.open() == ERROR_ALREADY_INITIALIZED,
          "Closed root must never reopen or retry native release");
    std::cout << "Original chain retired: handles=" << depth << ", descriptors=" << depth
              << ", CoTaskMemFree_return=1; OS directories unmodified\n";

    const DWORD bootstrap_error = bootstrap.open(StorageRootMode::bootstrap_parent);
    std::cout << "Bootstrap-parent access only: result=" << bootstrap_error
              << ", native=" << std::hex << bootstrap.native_status() << std::dec << std::endl;
    // Current build user is not a SYSTEM service. A defined access refusal is
    // valid evidence for this caller, never SYSTEM bootstrap acceptance.
    check(bootstrap_error == 0 || (bootstrap_error == ERROR_ACCESS_DENIED &&
                                   bootstrap.native_status() == static_cast<LONG>(0xC0000022UL)),
          "Bootstrap-parent open produced unexpected/uncertain result");
    const auto bootstrap_depth = bootstrap.depth();
    check(bootstrap.close(), "Original bootstrap-parent refs retirement UNKNOWN");
    if (bootstrap_error == 0) {
      check(bootstrap.closed_handles() == bootstrap_depth &&
                bootstrap.freed_descriptors() == bootstrap_depth && bootstrap.folder_released(),
            "Admitted bootstrap-parent refs incomplete");
    }
    if (bootstrap_error != 0) {
      check(bootstrap.closed_handles() + 1 == bootstrap.attempted_directories() &&
                bootstrap.freed_descriptors() == bootstrap.closed_handles() &&
                bootstrap.folder_released(),
            "Refused bootstrap-parent original refs incomplete");
    }
    std::cout << "Bootstrap-parent refs retired; no state/root created or SYSTEM claim\n";
  }

  bool restore() {
    if (!impersonation_attempted) {
      return true;
    }
    if (revert_attempted) {
      return reverted;
    }
    revert_attempted = true;
    if (!RevertToSelf()) {
      return false;
    }
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &unexpected_thread);
    const DWORD error = GetLastError();
    reverted = !found && !unexpected_thread && error == ERROR_NO_TOKEN;
    return reverted; // Unexpected output/context stays UNKNOWN, not closed/retried by guess.
  }

  void impersonation() {
    impersonation_attempted = true;
    check(ImpersonateSelf(SecurityImpersonation) != FALSE, "Native self-impersonation unavailable");
    check(refusal.open() == ERROR_BAD_IMPERSONATION_LEVEL &&
              refusal.state() == StorageRootState::rejected &&
              refusal.attempted_directories() == 0 && refusal.folder_status() == E_UNEXPECTED &&
              !refusal.directory() && !refusal.identity(),
          "Actual thread token must refuse before known-folder/path acquisition");
    check(refusal.close() && refusal.closed_handles() == 1 && refusal.freed_descriptors() == 0 &&
              !refusal.folder_released(),
          "Original forbidden-token query handle retirement UNKNOWN");
    check(restore(), "Actual self-impersonation restore/no-thread-token UNKNOWN");
    std::cout << "Actual self-impersonation refused before paths; original_query_handle_closed=1, "
                 "RevertToSelf_return=1, ERROR_NO_TOKEN_observed=1\n";
  }

  bool release() {
    bool known = true;
    for (std::size_t index = allocated; index-- > 0;) {
      auto& slot = allocations[index];
      if (slot.attempted) {
        known = !slot.value && known;
        continue;
      }
      slot.attempted = true;
      if (slot.value) {
        if (LocalFree(slot.value)) {
          known = false;
        } else {
          slot.value = nullptr;
          ++freed;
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
    fixture.descriptors();
    fixture.paths();
    fixture.original_root();
    fixture.impersonation();
    check(fixture.release() && fixture.freed == fixture.allocated,
          "Original native fixture allocations retirement UNKNOWN");
    std::cout << fixture.sd_cases << " native ancestor SD cases and " << fixture.path_cases
              << " lexical cases passed; native_fixture_allocations_freed=" << fixture.freed
              << "; actual OS chain retired, no production root ownership\n";
    return 0;
  } catch (const std::exception& error) {
    const bool restored = fixture.restore();
    const bool root_closed = fixture.root.close();
    const bool bootstrap_closed = fixture.bootstrap.close();
    const bool refusal_closed = fixture.refusal.close();
    const bool allocations_closed = fixture.release();
    std::cerr << error.what() << "; original_roots="
              << (root_closed && bootstrap_closed && refusal_closed ? "retired" : "UNKNOWN")
              << "; native_allocations=" << (allocations_closed ? "retired" : "UNKNOWN")
              << "; thread_context=" << (restored ? "restored" : "UNKNOWN") << '\n';
    return 1;
  }
}
