#include "storage_create.hpp"

#include "storage_object.hpp"

#include <sddl.h>
#include <winternl.h>

#include <array>
#include <atomic>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace maskproxy::owner;

void check(bool condition, const char *message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

struct OwnedHandle {
  HANDLE value = nullptr;
  bool attempted = false;
  bool directory = false;
};

struct Fixture {
  std::wstring root;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  std::vector<OwnedHandle> handles;
  std::vector<std::wstring> files, directories;
  std::array<StorageCreateResult, 6> results{};
  bool uncertain = false, cleanup_attempted = false;
  unsigned cases = 0, closed = 0, absent_files = 0, absent_directories = 0,
           joined = 0;

  bool close(OwnedHandle &handle) {
    if (handle.attempted) {
      return !handle.value;
    }
    handle.attempted = true;
    if (!handle.value) {
      return true;
    }
    if (handle.value == INVALID_HANDLE_VALUE || !CloseHandle(handle.value)) {
      return false;
    }
    handle.value = nullptr;
    ++closed;
    return true;
  }

  void prepare() {
    handles.emplace_back();
    auto &token = handles.back();
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) !=
              FALSE,
          "Current test token unavailable");
    DWORD size = 0;
    const BOOL first =
        GetTokenInformation(token.value, TokenUser, nullptr, 0, &size);
    const DWORD error = GetLastError();
    bool valid = !first && error == ERROR_INSUFFICIENT_BUFFER && size > 0 &&
                 size <= 65536;
    std::vector<BYTE> user(valid ? size : 0);
    valid = valid && GetTokenInformation(token.value, TokenUser, user.data(),
                                         size, &size) != FALSE;
    LPWSTR sid = nullptr;
    valid = valid && ConvertSidToStringSidW(
                         reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid,
                         &sid) != FALSE;
    std::wstring sddl;
    if (valid) {
      sddl = std::wstring(L"D:P(A;;FA;;;") + sid + L")";
    }
    const bool freed = !sid || LocalFree(sid) == nullptr;
    const bool token_closed = close(token);
    check(valid && freed && token_closed,
          "Current-user SD setup/temporary refs retirement failed");
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr) != FALSE,
          "Explicit test-user protected SD unavailable");
    // This descriptor deliberately is NOT the SYSTEM/service-SID policy.
    std::array<wchar_t, 1024> base{};
    const DWORD length =
        GetCurrentDirectoryW(static_cast<DWORD>(base.size()), base.data());
    check(length > 0 && length < base.size(),
          "Build working directory unavailable");
    root = std::wstring(base.data()) + L"\\storage-create-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" +
           std::to_wstring(GetTickCount64());
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(root.c_str(), &security) != FALSE,
          "Exclusive root creation failed");
    directories.push_back(root);
    std::wcout << L"New owned fixture: " << root << std::endl;
  }

  std::wstring directory(const wchar_t *leaf) {
    const auto path = root + L"\\" + leaf;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    check(CreateDirectoryW(path.c_str(), &security) != FALSE,
          "Exclusive child directory failed");
    directories.push_back(path);
    return path;
  }

  HANDLE native_directory(const std::wstring &path) {
    auto native = std::wstring(L"\\??\\") + path;
    check(native.size() < 32000, "Test native path bound exceeded");
    UNICODE_STRING name{
        static_cast<USHORT>(native.size() * sizeof(wchar_t)),
        static_cast<USHORT>((native.size() + 1) * sizeof(wchar_t)),
        native.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
                               nullptr, nullptr);
    IO_STATUS_BLOCK completion{};
    handles.emplace_back();
    auto &handle = handles.back();
    handle.directory = true;
    const LONG status = NtCreateFile(
        &handle.value,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES |
            READ_CONTROL | DELETE | SYNCHRONIZE,
        &attributes, &completion, nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    if (status != 0 || completion.Status != 0 ||
        completion.Information != FILE_OPENED || !handle.value ||
        handle.value == INVALID_HANDLE_VALUE) {
      uncertain = true;
      throw std::runtime_error(
          "Original native directory acquisition incomplete; retain fixture");
    }
    return handle.value;
  }

  HANDLE seed(const std::wstring &path, const char *payload) {
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &security,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(file && file != INVALID_HANDLE_VALUE, "Exclusive seed file failed");
    files.push_back(path);
    handles.push_back({file});
    write(file, payload);
    return file;
  }

  static void write(HANDLE file, const char *payload) {
    const DWORD size = static_cast<DWORD>(strlen(payload));
    DWORD written = 0;
    check(WriteFile(file, payload, size, &written, nullptr) != FALSE &&
              written == size && FlushFileBuffers(file) != FALSE,
          "Owned payload write/flush failed");
  }

  static void content(HANDLE file, const char *expected) {
    LARGE_INTEGER zero{};
    check(SetFilePointerEx(file, zero, nullptr, FILE_BEGIN) != FALSE,
          "Readback seek failed");
    std::array<char, 64> bytes{};
    DWORD read = 0;
    check(ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read,
                   nullptr) != FALSE &&
              std::string(bytes.data(), read) == expected,
          "Independent file payload mismatch");
  }

  void adopt(StorageCreateResult &result, const std::wstring &path) {
    if (result.outcome != StorageCreateOutcome::created) {
      uncertain = result.outcome == StorageCreateOutcome::uncertain;
      throw std::runtime_error("Expected exclusive new state file unavailable");
    }
    check(result.validation_error == 0 && result.status == 0 &&
              result.completion_status == 0 &&
              result.information == FILE_CREATED && result.handle &&
              result.handle != INVALID_HANDLE_VALUE,
          "Created result native fields incomplete");
    // Transfer exactly one known new output into explicit fixture ownership.
    handles.push_back({result.handle});
    files.push_back(path);
    result.handle = nullptr;
  }

  void collision(const StorageCreateResult &result,
                 LONG expected = static_cast<LONG>(0xC0000035UL)) {
    if (result.outcome == StorageCreateOutcome::uncertain || result.handle) {
      uncertain = true;
    }
    std::cout << "Collision native status=" << std::hex << result.status
              << std::dec << '\n';
    check(result.outcome == StorageCreateOutcome::refused &&
              result.validation_error == 0 && result.status == expected &&
              !result.handle,
          "Existing leaf must return its exact native refusal, never adopt");
    ++cases;
  }

  void not_attempted(HANDLE original, PSECURITY_DESCRIPTOR sd) {
    const auto result = create_storage_state(original, sd);
    if (result.handle ||
        result.outcome != StorageCreateOutcome::not_attempted) {
      uncertain = true;
    }
    check(result.outcome == StorageCreateOutcome::not_attempted &&
              result.validation_error != 0 && !result.handle &&
              result.information == 0 &&
              result.status == static_cast<LONG>(0xC0000001UL) &&
              result.completion_status == static_cast<LONG>(0xC0000001UL),
          "Invalid precondition must refuse before native creation");
    ++cases;
  }

  void run() {
    const auto original_path = directory(L"original");
    HANDLE original = native_directory(original_path);
    const auto before =
        observe_storage_object(original, StorageObjectKind::directory);
    check(before.identity.has_value(),
          "Original directory identity unavailable");
    const auto moved = root + L"\\moved";
    check(MoveFileExW(original_path.c_str(), moved.c_str(), 0) != FALSE,
          "Original directory rename failed");
    directories.back() = moved;
    const auto replacement = directory(L"original");
    HANDLE trap = seed(replacement + L"\\state", "replacement-trap");
    results[0] = create_storage_state(original, descriptor);
    const HANDLE created = results[0].handle;
    adopt(results[0], moved + L"\\state");
    write(created, "original-directory-state");
    content(created, "original-directory-state");
    content(trap, "replacement-trap");
    const auto after =
        observe_storage_object(original, StorageObjectKind::directory);
    check(after.identity == before.identity,
          "Original directory identity changed");
    const auto created_id =
        observe_storage_object(created, StorageObjectKind::file).identity;
    check(created_id.has_value(), "New file native output admission failed");
    ++cases;
    // Release the newly-created file once, then independently reopen the moved
    // path to establish actual destination; IDs alone are not ownership proof.
    check(close(handles.back()), "Original new file close failed");
    HANDLE witness = CreateFileW(
        (moved + L"\\state").c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check(witness && witness != INVALID_HANDLE_VALUE,
          "Independent moved-path witness failed");
    handles.push_back({witness});
    content(witness, "original-directory-state");
    FILE_ID_INFO witness_id{}, trap_id{};
    check(
        GetFileInformationByHandleEx(witness, FileIdInfo, &witness_id,
                                     sizeof(witness_id)) != FALSE &&
            GetFileInformationByHandleEx(trap, FileIdInfo, &trap_id,
                                         sizeof(trap_id)) != FALSE &&
            created_id->volume == witness_id.VolumeSerialNumber &&
            memcmp(created_id->file.data(), witness_id.FileId.Identifier,
                   created_id->file.size()) == 0 &&
            memcmp(trap_id.FileId.Identifier, witness_id.FileId.Identifier,
                   created_id->file.size()) != 0,
        "Independent destination file identity mismatch or replacement alias");
    results[1] = create_storage_state(original, descriptor);
    collision(results[1]);
    content(witness, "original-directory-state");
    content(trap, "replacement-trap");
    ++cases;

    const auto dir_collision = directory(L"directory-collision");
    HANDLE dir_root = native_directory(dir_collision);
    const auto child_directory = dir_collision + L"\\state";
    check(CreateDirectoryW(child_directory.c_str(), nullptr) != FALSE,
          "Owned existing leaf directory failed");
    directories.push_back(child_directory);
    results[2] = create_storage_state(dir_root, descriptor);
    collision(results[2], static_cast<LONG>(0xC00000BAUL));

    const auto link_collision = directory(L"link-collision");
    HANDLE link_root = native_directory(link_collision);
    HANDLE linked = seed(link_collision + L"\\source", "hardlink-original");
    const auto link = link_collision + L"\\STATE";
    check(CreateHardLinkW(link.c_str(), (link_collision + L"\\source").c_str(),
                          nullptr) != FALSE,
          "Owned hardlink leaf creation failed");
    files.push_back(link);
    FILE_STANDARD_INFO standard{};
    check(GetFileInformationByHandleEx(linked, FileStandardInfo, &standard,
                                       sizeof(standard)) != FALSE &&
              standard.NumberOfLinks == 2,
          "Actual hardlink count witness failed");
    results[3] = create_storage_state(link_root, descriptor);
    collision(results[3]);
    content(linked, "hardlink-original");
    ++cases;

    not_attempted(nullptr, descriptor);
    not_attempted(INVALID_HANDLE_VALUE, descriptor);
    not_attempted(linked, descriptor);
    not_attempted(original, nullptr);
    SECURITY_DESCRIPTOR invalid{};
    not_attempted(original, &invalid);
    SECURITY_DESCRIPTOR missing{};
    check(InitializeSecurityDescriptor(&missing,
                                       SECURITY_DESCRIPTOR_REVISION) != FALSE,
          "Native missing-DACL fixture unavailable");
    not_attempted(original, &missing);
    check(SetSecurityDescriptorDacl(&missing, TRUE, nullptr, FALSE) != FALSE,
          "Native null-DACL fixture unavailable");
    not_attempted(original, &missing);
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    check(GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) !=
                  FALSE &&
              present && dacl && !defaulted &&
              SetSecurityDescriptorDacl(&missing, TRUE, dacl, TRUE) != FALSE,
          "Native defaulted-DACL fixture unavailable");
    not_attempted(original, &missing);

    const auto concurrent = directory(L"concurrent");
    HANDLE concurrent_root = native_directory(concurrent);
    std::atomic<bool> go = false;
    {
      std::jthread one([&](std::stop_token stop) {
        while (!go.load(std::memory_order_acquire)) {
          if (stop.stop_requested()) {
            return;
          }
          std::this_thread::yield();
        }
        results[4] = create_storage_state(concurrent_root, descriptor);
      });
      std::jthread two([&](std::stop_token stop) {
        while (!go.load(std::memory_order_acquire)) {
          if (stop.stop_requested()) {
            return;
          }
          std::this_thread::yield();
        }
        results[5] = create_storage_state(concurrent_root, descriptor);
      });
      go.store(true, std::memory_order_release);
    }
    joined = 2;
    const auto winner =
        results[4].outcome == StorageCreateOutcome::created ? 4u : 5u;
    const auto loser = winner == 4u ? 5u : 4u;
    const HANDLE winner_handle = results[winner].handle;
    adopt(results[winner], concurrent + L"\\state");
    collision(results[loser]);
    write(winner_handle, "one-winner");
    content(winner_handle, "one-winner");
    ++cases;
  }

  bool cleanup() {
    if (cleanup_attempted || uncertain) {
      return false;
    }
    cleanup_attempted = true;
    bool known = true;
    for (auto &handle : handles) {
      if (!handle.directory) {
        known = close(handle) && known;
      }
    }
    for (const auto &result : results) {
      known = !result.handle && known;
    }
    if (!known) {
      return false;
    }
    for (const auto &path : files) {
      // Only exact newly-created controlled-fixture paths, never recursive or
      // production hostile-peer recovery. All original refs retired first.
      const bool deleted = DeleteFileW(path.c_str()) != FALSE;
      SetLastError(ERROR_SUCCESS);
      const DWORD attributes = GetFileAttributesW(path.c_str());
      if (!deleted || attributes != INVALID_FILE_ATTRIBUTES ||
          GetLastError() != ERROR_FILE_NOT_FOUND) {
        return false;
      }
      ++absent_files;
    }
    for (auto &handle : handles) {
      if (handle.directory) {
        known = close(handle) && known;
      }
    }
    if (!known) {
      return false;
    }
    for (auto it = directories.rbegin(); it != directories.rend(); ++it) {
      const bool deleted = RemoveDirectoryW(it->c_str()) != FALSE;
      SetLastError(ERROR_SUCCESS);
      const DWORD attributes = GetFileAttributesW(it->c_str());
      const DWORD error = GetLastError();
      if (!deleted || attributes != INVALID_FILE_ATTRIBUTES ||
          (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)) {
        return false;
      }
      ++absent_directories;
    }
    if (descriptor && LocalFree(descriptor) != nullptr) {
      return false;
    }
    descriptor = nullptr;
    return true;
  }
};

} // namespace

int main() {
  Fixture fixture;
  try {
    fixture.prepare();
    fixture.run();
    check(fixture.cleanup(), "Original fixture retirement/absence UNKNOWN");
    std::cout << fixture.cases
              << " actual create cases passed; original_handles_closed="
              << fixture.closed
              << ", owned_files_absent=" << fixture.absent_files
              << ", owned_directories_absent=" << fixture.absent_directories
              << ", threads_joined=" << fixture.joined
              << ", native_SD_freed=1\n";
    return 0;
  } catch (const std::exception &error) {
    const bool retired = fixture.cleanup();
    std::cerr << error.what()
              << "; cleanup=" << (retired ? "observed" : "UNKNOWN") << '\n';
    return 1;
  }
}
