#include "storage_runtime.hpp"

#include <objbase.h>

#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace maskproxy::owner;
void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}
struct Fixture {
  std::array<StorageRuntime, 16> readers;
  std::size_t used = 0;
  std::array<HANDLE, 7> handles{};
  std::wstring path;
  union {
    SID alignment;
    std::array<BYTE, 32> bytes{};
  } sid;
  unsigned refusals = 0, queries_total = 0, descriptors = 0, tokens = 0, closed = 0, removed = 0;
  bool impersonating = false;

  void prepare() {
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &handles[0]), "Fixture token");
    alignas(TOKEN_USER) std::array<BYTE, 256> user{};
    DWORD returned = 0;
    check(GetTokenInformation(handles[0], TokenUser, user.data(), static_cast<DWORD>(user.size()),
                              &returned) &&
              returned >= sizeof(TOKEN_USER) && returned <= user.size(),
          "Fixture token user");
    check(!IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, WinLocalSystemSid),
          "This negative fixture requires an ordinary local user, not SYSTEM");
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    check(InitializeSid(sid.bytes.data(), &nt, 6), "Complete native fixture SID");
    *GetSidSubAuthority(sid.bytes.data(), 0) = SECURITY_SERVICE_ID_BASE_RID;
    for (DWORD i = 1; i < 6; ++i)
      *GetSidSubAuthority(sid.bytes.data(), i) = i;
    GUID guid{};
    check(CoCreateGuid(&guid) == S_OK, "Fresh fixture GUID");
    std::array<wchar_t, 40> text{};
    check(StringFromGUID2(guid, text.data(), static_cast<int>(text.size())) == 39, "GUID text");
    std::array<wchar_t, 32768> temp{};
    const DWORD length = GetTempPathW(static_cast<DWORD>(temp.size()), temp.data());
    check(length && length < temp.size(), "Temporary parent");
    path = std::wstring(temp.data(), length) + L"maskproxy-runtime-" + text.data();
    check(CreateDirectoryW(path.c_str(), nullptr), "Exclusive new fixture directory");
    handles[1] =
        CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check(handles[1] && handles[1] != INVALID_HANDLE_VALUE, "Original fixture directory");
    for (std::size_t i = 2; i < 4; ++i) {
      const auto file = path + (i == 2 ? L"\\state" : L"\\installation");
      handles[i] =
          CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_NEW,
                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      check(handles[i] && handles[i] != INVALID_HANDLE_VALUE, "Exclusive sentinel file");
      DWORD written = 0;
      check(WriteFile(handles[i], "KEEP", 4, &written, nullptr) && written == 4, "Sentinel bytes");
    }
    check(CreatePipe(&handles[4], &handles[5], nullptr, 0), "Owned non-disk handles");
  }

  void sentinels() {
    check(observe_storage_object(handles[1], StorageObjectKind::directory).identity.has_value(),
          "Borrowed original directory survives reader close");
    for (std::size_t i = 2; i < 4; ++i) {
      LARGE_INTEGER zero{}, size{};
      check(GetFileSizeEx(handles[i], &size) && size.QuadPart == 4 &&
                SetFilePointerEx(handles[i], zero, nullptr, FILE_BEGIN),
            "Sentinel size/position");
      std::array<char, 4> bytes{};
      DWORD read = 0;
      check(ReadFile(handles[i], bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) &&
                read == 4 && std::memcmp(bytes.data(), "KEEP", 4) == 0,
            "Sentinel unchanged");
    }
  }

  void refuse(HANDLE original, PSID service, DWORD expected, ULONG queries = 0, ULONG token = 0,
              ULONG frees = 0) {
    check(used < readers.size(), "Reader bound");
    auto& reader = readers[used++];
    check(!reader.record(), "Fresh reader has no record");
    check(reader.open_existing(original, service) == expected &&
              reader.outcome() == RuntimeOutcome::refused && !reader.record(),
          "Exact refusal");
    check(reader.open_existing(handles[1], sid.bytes.data()) == ERROR_ALREADY_INITIALIZED,
          "No refused-reader retry");
    auto stats = reader.statistics();
    check(stats.descriptor_queries == queries && stats.freed_descriptors == 0 &&
              stats.closed_token_handles == 0 && stats.state_crypto == 0 &&
              stats.receipt_crypto == 0 && stats.state_handles == 0 && stats.receipt_handles == 0,
          "Refusal before child I/O");
    check(reader.close() && reader.close() && reader.outcome() == RuntimeOutcome::closed &&
              !reader.record(),
          "Explicit idempotent known retirement");
    stats = reader.statistics();
    check(stats.descriptor_queries == queries && stats.freed_descriptors == frees &&
              stats.closed_token_handles == token && stats.state_crypto == 0 &&
              stats.receipt_crypto == 0 && stats.state_frees == 0 && stats.receipt_frees == 0 &&
              stats.state_handles == 0 && stats.receipt_handles == 0,
          "Known descriptor/token releases and no child handles");
    check(reader.open_existing(handles[1], sid.bytes.data()) == ERROR_ALREADY_INITIALIZED,
          "No closed-reader reopen");
    queries_total += queries;
    descriptors += frees;
    tokens += token;
    ++refusals;
    sentinels();
  }

  void run() {
    prepare();
    auto& untouched = readers[used++];
    check(untouched.close() && untouched.close() && !untouched.record() &&
              untouched.open_existing(handles[1], sid.bytes.data()) == ERROR_ALREADY_INITIALIZED,
          "Untouched close is terminal");
    refuse(handles[1], nullptr, ERROR_INVALID_SID);
    std::array<BYTE, 32> invalid{};
    refuse(handles[1], invalid.data(), ERROR_INVALID_SID);
    *GetSidSubAuthority(sid.bytes.data(), 0) = 81;
    refuse(handles[1], sid.bytes.data(), ERROR_INVALID_SID);
    *GetSidSubAuthority(sid.bytes.data(), 0) = SECURITY_SERVICE_ID_BASE_RID;
    GetSidIdentifierAuthority(sid.bytes.data())->Value[5] = 1;
    refuse(handles[1], sid.bytes.data(), ERROR_INVALID_SID);
    GetSidIdentifierAuthority(sid.bytes.data())->Value[5] = 5;
    *GetSidSubAuthorityCount(sid.bytes.data()) = 1;
    refuse(handles[1], sid.bytes.data(), ERROR_INVALID_SID);
    *GetSidSubAuthorityCount(sid.bytes.data()) = 6;
    refuse(nullptr, sid.bytes.data(), ERROR_INVALID_HANDLE);
    refuse(INVALID_HANDLE_VALUE, sid.bytes.data(), ERROR_INVALID_HANDLE);
    refuse(handles[2], sid.bytes.data(), ERROR_INVALID_DATA);
    refuse(handles[4], sid.bytes.data(), ERROR_INVALID_DATA);
    refuse(handles[1], sid.bytes.data(), ERROR_ACCESS_DENIED, 1, 0, 1);
    check(DuplicateHandle(GetCurrentProcess(), handles[1], GetCurrentProcess(), &handles[6],
                          FILE_READ_ATTRIBUTES, FALSE, 0),
          "Reduced original directory handle");
    refuse(handles[6], sid.bytes.data(), ERROR_ACCESS_DENIED, 1);
    check(observe_storage_object(handles[6], StorageObjectKind::directory).identity.has_value(),
          "Reduced borrowed original handle survives query refusal");
    check(ImpersonateSelf(SecurityImpersonation), "Actual thread impersonation");
    impersonating = true;
    refuse(handles[1], sid.bytes.data(), ERROR_BAD_IMPERSONATION_LEVEL, 0, 1);
    check(RevertToSelf(), "Original thread impersonation reverted");
    impersonating = false;
    check(CloseHandle(handles[6]), "Original reduced metadata handle close");
    handles[6] = nullptr;
    ++closed;
    for (std::size_t i : {2U, 3U, 1U}) {
      FILE_DISPOSITION_INFO disposition{TRUE};
      check(SetFileInformationByHandle(handles[i], FileDispositionInfo, &disposition,
                                       sizeof(disposition)),
            "Delete only original new fixture");
      check(CloseHandle(handles[i]), "Original deleted fixture close");
      handles[i] = nullptr;
      ++closed;
      const auto absent = path + (i == 2 ? L"\\state" : i == 3 ? L"\\installation" : L"");
      check(GetFileAttributesW(absent.c_str()) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND,
            "Each original fixture object independently absent");
      ++removed;
    }
    check(GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
          "Independent fixture absence");
    for (std::size_t i : {5U, 4U, 0U}) {
      check(CloseHandle(handles[i]), "Original auxiliary handle close");
      handles[i] = nullptr;
      ++closed;
    }
    check(refusals == 12 && queries_total == 2 && descriptors == 1 && tokens == 1 && removed == 3 &&
              closed == 7,
          "Exact fixture accounting");
    std::cout << "runtime local refusals=" << refusals << " descriptor_queries=" << queries_total
              << " descriptor_frees=" << descriptors << " token_closes=" << tokens
              << " fixture_handles=" << closed << " owned_objects_absent=" << removed
              << "; SYSTEM positive remains unverified\n";
  }
};
static Fixture fixture;
} // namespace
int main() {
  try {
    fixture.run();
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << "; original owners retained, no guessed cleanup\n";
    std::wcerr << L"fixture=" << fixture.path << L" impersonating=" << fixture.impersonating
               << L'\n';
    return 1;
  }
}
