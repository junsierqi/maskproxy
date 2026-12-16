#include "storage_root.hpp"

#include <sddl.h>

#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace maskproxy::owner;

void check(bool condition, const char* message) {
  if (!condition)
    throw std::runtime_error(message);
}

struct RaceCall {
  HANDLE gate = nullptr, parent = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  StorageDirectoryResult result;
};

DWORD WINAPI create_racer(void* parameter) {
  auto& call = *static_cast<RaceCall*>(parameter);
  const DWORD wait = WaitForSingleObject(call.gate, 5000);
  if (wait != WAIT_OBJECT_0)
    return wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_INVALID_DATA;
  call.result = create_storage_owner_directory(call.parent, call.descriptor);
  return ERROR_SUCCESS;
}

struct Fixture {
  std::wstring root;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  std::array<HANDLE, 32> handles{};
  std::array<StorageDirectoryResult, 24> results{};
  std::array<RaceCall, 2> race{};
  std::vector<std::wstring> directories, files;
  std::size_t handle_count = 0, result_count = 0;
  unsigned cases = 0, joined = 0, closed = 0, removed = 0;

  HANDLE& slot() {
    check(handle_count < handles.size(), "Fixture handle bound");
    return handles[handle_count++];
  }

  StorageDirectoryResult& result() {
    check(result_count < results.size(), "Fixture result bound");
    return results[result_count++];
  }

  void close(HANDLE& handle) {
    if (!handle)
      return;
    check(handle != INVALID_HANDLE_VALUE, "Unknown fixture handle retained");
    const HANDLE original = handle;
    // A failure aborts this fixture without retry or filesystem cleanup.
    // The original value remains in its fixture slot on that exceptional exit.
    check(CloseHandle(original) != FALSE, "Original fixture CloseHandle failed; retain scope");
    handle = nullptr;
    ++closed;
  }

  void prepare() {
    directories.reserve(16);
    files.reserve(4);
    HANDLE& token = slot();
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != FALSE,
          "Current fixture token");
    DWORD bytes = 0;
    check(!GetTokenInformation(token, TokenUser, nullptr, 0, &bytes) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes > 0 && bytes <= 65536,
          "Current token user size");
    std::vector<BYTE> user(bytes);
    check(GetTokenInformation(token, TokenUser, user.data(), bytes, &bytes) != FALSE,
          "Current token user");
    LPWSTR text = nullptr;
    check(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, &text) !=
              FALSE,
          "Current test principal");
    const auto sddl = std::wstring(L"D:P(A;;FA;;;") + text + L")";
    check(LocalFree(text) == nullptr, "Fixture SID text free");
    close(token);
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                               &descriptor, nullptr) != FALSE,
          "Explicit current-user fixture SD,not production SYSTEM policy");
    std::array<wchar_t, 1024> cwd{};
    const DWORD length = GetCurrentDirectoryW(static_cast<DWORD>(cwd.size()), cwd.data());
    check(length > 0 && length < cwd.size(), "Fixture working directory bound");
    root = std::wstring(cwd.data()) + L"\\storage-directory-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(root.c_str(), &security) != FALSE, "Exclusive new fixture root");
    directories.push_back(root);
    std::wcout << L"New owned fixture: " << root << std::endl;
  }

  std::wstring directory(const wchar_t* leaf) {
    const auto path = root + L"\\" + leaf;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(path.c_str(), &security) != FALSE, "Exclusive fixture directory");
    directories.push_back(path);
    return path;
  }

  HANDLE native_parent(const std::wstring& path, ACCESS_MASK access = FILE_ALL_ACCESS) {
    auto native = std::wstring(L"\\??\\") + path;
    check(native.size() < 32000, "Fixture native name bound");
    UNICODE_STRING name{static_cast<USHORT>(native.size() * sizeof(wchar_t)),
                        static_cast<USHORT>((native.size() + 1) * sizeof(wchar_t)), native.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK completion{};
    HANDLE& handle = slot();
    const LONG status = NtCreateFile(
        &handle, access, &attributes, &completion, nullptr, FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
    check(status == 0 && completion.Status == 0 && completion.Information == FILE_OPENED &&
              handle && handle != INVALID_HANDLE_VALUE,
          "Original Nt directory fixture handle");
    check(observe_storage_object(handle, StorageObjectKind::directory).identity.has_value(),
          "Actual original parent observation");
    return handle;
  }

  HANDLE file(const std::wstring& path) {
    HANDLE& handle = slot();
    handle = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(handle && handle != INVALID_HANDLE_VALUE, "Exclusive fixture file");
    files.push_back(path);
    DWORD count = 0;
    check(WriteFile(handle, "KEEP", 4, &count, nullptr) && count == 4, "Fixture marker");
    return handle;
  }

  void not_attempted(const StorageDirectoryResult& value) {
    check(value.outcome == StorageDirectoryOutcome::not_attempted && value.validation_error &&
              !value.handle && value.status == static_cast<LONG>(0xC0000001UL) &&
              value.completion_status == static_cast<LONG>(0xC0000001UL) && !value.information,
          "Validation failure must not call native acquisition");
    ++cases;
  }

  void refused(const StorageDirectoryResult& value) {
    check(value.outcome == StorageDirectoryOutcome::refused && !value.validation_error &&
              value.status < 0 && !value.handle,
          "Native refusal must not adopt an existing object");
    ++cases;
  }

  void acquired(const StorageDirectoryResult& value, bool created) {
    check(value.outcome ==
                  (created ? StorageDirectoryOutcome::created : StorageDirectoryOutcome::opened) &&
              !value.validation_error && !value.status && !value.completion_status &&
              value.information == (created ? FILE_CREATED : FILE_OPENED) && value.handle &&
              value.handle != INVALID_HANDLE_VALUE,
          "Exact native acquisition outputs");
    check(observe_storage_object(value.handle, StorageObjectKind::directory).identity.has_value(),
          "Actual acquired directory observation,not production admission");
    ++cases;
  }

  void run() {
    prepare();
    not_attempted(create_storage_owner_directory(nullptr, descriptor));
    not_attempted(open_storage_owner_directory(INVALID_HANDLE_VALUE));
    const auto base = directory(L"base");
    const HANDLE parent = native_parent(base);
    const HANDLE non_directory = file(root + L"\\parent-file");
    not_attempted(create_storage_owner_directory(non_directory, descriptor));
    not_attempted(open_storage_owner_directory(non_directory));
    not_attempted(create_storage_owner_directory(parent, nullptr));
    SECURITY_DESCRIPTOR invalid{};
    check(InitializeSecurityDescriptor(&invalid, SECURITY_DESCRIPTOR_REVISION) != FALSE,
          "Native fixture descriptor");
    not_attempted(create_storage_owner_directory(parent, &invalid)); // Absent DACL.
    check(SetSecurityDescriptorDacl(&invalid, TRUE, nullptr, FALSE) != FALSE,
          "Native null DACL fixture");
    not_attempted(create_storage_owner_directory(parent, &invalid));
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    check(GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present && dacl &&
              SetSecurityDescriptorDacl(&invalid, TRUE, dacl, TRUE),
          "Native defaulted DACL fixture");
    not_attempted(create_storage_owner_directory(parent, &invalid));
    auto& missing = result();
    missing = open_storage_owner_directory(parent);
    refused(missing);
    const auto owned = base + L"\\MaskProxyOwner";
    check(GetFileAttributesW(owned.c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
          "Missing existing-only open must not initialize");
    auto& created = result();
    created = create_storage_owner_directory(parent, descriptor);
    acquired(created, true);
    directories.push_back(owned);
    const auto identity = observe_storage_object(created.handle, StorageObjectKind::directory);
    auto& collision = result();
    collision = create_storage_owner_directory(parent, descriptor);
    refused(collision);
    auto& reopened = result();
    reopened = open_storage_owner_directory(parent);
    acquired(reopened, false);
    check(observe_storage_object(reopened.handle, StorageObjectKind::directory).identity ==
              identity.identity,
          "Existing-only acquisition must observe the same actual object");
    HANDLE& deletion = slot();
    deletion = CreateFileW(
        owned.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const DWORD delete_error = GetLastError();
    check(deletion == INVALID_HANDLE_VALUE && delete_error == ERROR_SHARING_VIOLATION,
          "Original directory pins deny DELETE sharing");
    deletion = nullptr; // Known failed API output; never a close attempt.
    ++cases;

    const auto foreign = directory(L"file-collision");
    const HANDLE foreign_parent = native_parent(foreign);
    const HANDLE marker = file(foreign + L"\\MaskProxyOwner");
    auto& file_create = result();
    file_create = create_storage_owner_directory(foreign_parent, descriptor);
    refused(file_create);
    auto& file_open = result();
    file_open = open_storage_owner_directory(foreign_parent);
    refused(file_open);
    LARGE_INTEGER zero{}, position{};
    check(SetFilePointerEx(marker, zero, &position, FILE_BEGIN) != FALSE, "Marker seek");
    std::array<char, 4> data{};
    DWORD read = 0;
    check(ReadFile(marker, data.data(), 4, &read, nullptr) && read == 4 &&
              std::memcmp(data.data(), "KEEP", 4) == 0,
          "Existing file bytes must remain unchanged");

    const auto concurrent = directory(L"race");
    const HANDLE concurrent_parent = native_parent(concurrent);
    HANDLE& gate = slot();
    gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    check(gate != nullptr, "Original race gate");
    std::array<HANDLE, 2> threads{};
    for (std::size_t index = 0; index < race.size(); ++index) {
      race[index].gate = gate;
      race[index].parent = concurrent_parent;
      race[index].descriptor = descriptor;
      HANDLE& thread = slot();
      thread = CreateThread(nullptr, 0, create_racer, &race[index], 0, nullptr);
      check(thread != nullptr, "Original native race thread");
      threads[index] = thread;
    }
    check(SetEvent(gate) != FALSE, "Release concurrent creators");
    for (HANDLE thread : threads) {
      check(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "Original race thread retired");
      DWORD exit_code = STILL_ACTIVE;
      check(GetExitCodeThread(thread, &exit_code) && exit_code == 0, "Original race thread code");
      ++joined;
    }
    unsigned creators = 0;
    for (const auto& call : race) {
      if (call.result.outcome == StorageDirectoryOutcome::created) {
        acquired(call.result, true);
        ++creators;
      } else {
        refused(call.result);
      }
    }
    check(creators == 1, "Exactly one concurrent exclusive creator");
    directories.push_back(concurrent + L"\\MaskProxyOwner");
    ++cases;

    auto anchor = directory(L"anchor");
    const auto anchor_index = directories.size() - 1;
    const HANDLE original = native_parent(anchor);
    const auto renamed = root + L"\\renamed";
    check(MoveFileExW(anchor.c_str(), renamed.c_str(), 0) != FALSE,
          "Rename original parent before acquisition");
    directories[anchor_index] = renamed;
    directory(L"anchor"); // Replacement pathname trap is a different object.
    auto& relative = result();
    relative = create_storage_owner_directory(original, descriptor);
    acquired(relative, true);
    directories.push_back(renamed + L"\\MaskProxyOwner");
    check(GetFileAttributesW((anchor + L"\\MaskProxyOwner").c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
          "No child created in replacement pathname trap");
    const HANDLE by_actual_path =
        native_parent(renamed + L"\\MaskProxyOwner",
                      FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE);
    check(observe_storage_object(relative.handle, StorageObjectKind::directory).identity ==
              observe_storage_object(by_actual_path, StorageObjectKind::directory).identity,
          "Relative acquisition stays under original renamed parent");
    ++cases;
  }

  void cleanup() {
    check(joined == 2, "Both original workers joined before fixture cleanup");
    for (auto& call : race)
      close(call.result.handle);
    for (std::size_t index = result_count; index-- > 0;)
      close(results[index].handle);
    for (std::size_t index = handle_count; index-- > 0;)
      close(handles[index]);
    check(LocalFree(descriptor) == nullptr, "Fixture descriptor retired");
    descriptor = nullptr;
    // Controlled newly created test objects only, after all original references
    // are known closed. This is not production existing-object recovery.
    for (auto it = files.rbegin(); it != files.rend(); ++it) {
      check(DeleteFileW(it->c_str()) != FALSE, "Owned fixture file removal");
      check(GetFileAttributesW(it->c_str()) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND,
            "Owned fixture file absent");
      ++removed;
    }
    for (auto it = directories.rbegin(); it != directories.rend(); ++it) {
      check(RemoveDirectoryW(it->c_str()) != FALSE, "Owned fixture directory removal");
      check(GetFileAttributesW(it->c_str()) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND,
            "Owned fixture directory absent");
      ++removed;
    }
  }
};
} // namespace

int main() {
  static Fixture fixture; // Retains original native outputs on an exceptional exit.
  try {
    fixture.run();
    fixture.cleanup();
    std::cout << "Local mechanical directory cases=" << fixture.cases
              << " original_threads_joined=" << fixture.joined
              << " handles_closed=" << fixture.closed << " owned_objects_absent=" << fixture.removed
              << " SYSTEM_or_installer_acceptance=false" << std::endl;
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "FAIL retained fixture; no cleanup retry: " << error.what()
              << " cases=" << fixture.cases << " threads_joined=" << fixture.joined
              << " handles_closed=" << fixture.closed << " owned_objects_absent=" << fixture.removed
              << std::endl;
    return 1;
  }
}
