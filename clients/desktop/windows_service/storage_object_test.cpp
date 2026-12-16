#include "storage_object.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using maskproxy::owner::observe_storage_object;
using maskproxy::owner::StorageObjectKind;

void check(bool condition, const char* message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

struct Handle {
  HANDLE value = INVALID_HANDLE_VALUE;
  bool attempted = false;
  bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
  bool close() {
    if (attempted) {
      return !valid();
    }
    attempted = true;
    if (!valid()) {
      return true;
    }
    if (!CloseHandle(value)) {
      return false;
    }
    value = INVALID_HANDLE_VALUE;
    return true;
  }
};

struct File {
  std::wstring path;
  Handle handle;
  bool created = false, disposition_requested = false, delete_attempted = false, absent = false;
};

struct Fixture {
  std::wstring root;
  Handle directory, pipe_read, pipe_write;
  std::array<File, 4> files;
  bool root_created = false, cleanup_attempted = false, root_removed = false;
  std::size_t count = 0, closed_handles = 0, absent_files = 0;

  bool close(Handle& handle) {
    const bool owned = handle.valid();
    const bool result = handle.close();
    if (owned && result) {
      ++closed_handles;
    }
    return result;
  }

  void create() {
    std::array<wchar_t, 1024> base{};
    const DWORD size = GetCurrentDirectoryW(static_cast<DWORD>(base.size()), base.data());
    check(size > 0 && size < base.size(), "Native fixture build directory unavailable");
    root = std::wstring(base.data()) + L"\\storage-object-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    root_created = CreateDirectoryW(root.c_str(), nullptr) != FALSE;
    check(root_created, "Exclusive new fixture directory creation failed; no adoption");
    std::wcout << L"New owned fixture: " << root << std::endl;
    directory.value = CreateFileW(
        root.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check(directory.valid(), "Original new directory handle unavailable");
    files[0].path = root + L"\\file";
    files[1].path = root + L"\\hardlink";
    files[2].path = root + L"\\pending";
    files[3].path = root + L"\\symlink";
    for (const auto index : {0u, 2u}) {
      auto& file = files[index];
      file.handle.value =
          CreateFileW(file.path.c_str(), FILE_READ_ATTRIBUTES | DELETE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_NEW,
                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      file.created = file.handle.valid();
      check(file.created, "Exclusive new file creation failed; no cleanup by name");
    }
    // DELETE_ON_CLOSE alone did not publish DeletePending in the real fixture.
    // Set the native disposition once, then independently require that state.
    files[2].disposition_requested = true;
    FILE_DISPOSITION_INFO disposition{TRUE};
    check(SetFileInformationByHandle(files[2].handle.value, FileDispositionInfo, &disposition,
                                     sizeof(disposition)) != FALSE,
          "Explicit owned pending-delete fixture disposition failed");
    FILE_STANDARD_INFO pending{};
    check(GetFileInformationByHandleEx(files[2].handle.value, FileStandardInfo, &pending,
                                       sizeof(pending)) != FALSE &&
              pending.DeletePending == TRUE,
          "Owned pending-delete fixture state not observed");
  }

  bool cleanup() {
    if (cleanup_attempted) {
      return root_removed;
    }
    cleanup_attempted = true;
    bool closed = true;
    for (auto& file : files) {
      closed = close(file.handle) && closed;
    }
    closed = close(pipe_read) && closed;
    closed = close(pipe_write) && closed;
    // Keep the directory pin when any original child-handle retirement is unknown.
    if (!closed) {
      return false;
    }
    bool removed = true;
    for (auto& file : files) {
      if (!file.created) {
        continue;
      }
      file.delete_attempted = true;
      const bool deleted = file.disposition_requested || DeleteFileW(file.path.c_str()) != FALSE;
      SetLastError(ERROR_SUCCESS);
      const DWORD attributes = GetFileAttributesW(file.path.c_str());
      file.absent = deleted && attributes == INVALID_FILE_ATTRIBUTES &&
                    GetLastError() == ERROR_FILE_NOT_FOUND;
      if (file.absent) {
        ++absent_files;
      }
      removed = file.absent && removed;
    }
    // Only exact newly-created controlled-fixture paths; never recursive cleanup.
    // This is not hostile-peer production path ownership or recovery proof.
    if (!removed || !close(directory)) {
      return false;
    }
    if (!root_created) {
      return true;
    }
    const bool deleted = RemoveDirectoryW(root.c_str()) != FALSE;
    SetLastError(ERROR_SUCCESS);
    const DWORD attributes = GetFileAttributesW(root.c_str());
    const DWORD error = GetLastError();
    root_removed = deleted && attributes == INVALID_FILE_ATTRIBUTES &&
                   (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND);
    return root_removed;
  }

  void refuses(HANDLE handle, StorageObjectKind kind) {
    const auto result = observe_storage_object(handle, kind);
    if (result.error == ERROR_SUCCESS || result.identity) {
      std::cerr << "Refusal case=" << (count + 1) << ", native error=" << result.error
                << ", identity_present=" << result.identity.has_value() << '\n';
    }
    check(result.error != ERROR_SUCCESS && !result.identity, "Uncertain object must refuse");
    ++count;
  }

  void cases() {
    const auto file = observe_storage_object(files[0].handle.value, StorageObjectKind::file);
    const auto dir = observe_storage_object(directory.value, StorageObjectKind::directory);
    check(file.error == ERROR_SUCCESS && file.identity && dir.error == ERROR_SUCCESS &&
              dir.identity,
          "Actual original file/directory observations failed");
    check(file.identity != dir.identity, "Distinct live file/directory IDs must not be collapsed");
    FILE_ID_INFO witness{};
    check(GetFileInformationByHandleEx(files[0].handle.value, FileIdInfo, &witness,
                                       sizeof(witness)) != FALSE &&
              file.identity->volume == witness.VolumeSerialNumber &&
              std::equal(file.identity->file.begin(), file.identity->file.end(),
                         witness.FileId.Identifier),
          "Returned opaque volume/128-bit file ID must match independent native observation");
    count += 2;
    const auto again = observe_storage_object(files[0].handle.value, StorageObjectKind::file);
    check(again.error == ERROR_SUCCESS && again.identity == file.identity,
          "Same original live HANDLE must retain observed identity");
    ++count;
    refuses(files[0].handle.value, StorageObjectKind::directory);
    refuses(directory.value, StorageObjectKind::file);
    refuses(nullptr, StorageObjectKind::file);
    refuses(INVALID_HANDLE_VALUE, StorageObjectKind::file);
    refuses(files[0].handle.value, static_cast<StorageObjectKind>(99));
    refuses(files[2].handle.value, StorageObjectKind::file);
    const bool pipe_created = CreatePipe(&pipe_read.value, &pipe_write.value, nullptr, 0) != FALSE;
    if (!pipe_created || !pipe_read.valid() || !pipe_write.valid()) {
      // Contradictory/unconfirmed outputs remain referenced, never adopted for
      // CloseHandle. A non-null unknown prevents the passing cleanup receipt.
      pipe_read.attempted = true;
      pipe_write.attempted = true;
      throw std::runtime_error("Native pipe construction unknown; no output adoption");
    }
    refuses(pipe_read.value, StorageObjectKind::file);
    files[1].created =
        CreateHardLinkW(files[1].path.c_str(), files[0].path.c_str(), nullptr) != FALSE;
    check(files[1].created, "Actual owned hardlink creation failed");
    files[1].handle.value =
        CreateFileW(files[1].path.c_str(), FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check(files[1].handle.valid(), "Original owned alias handle failed");
    refuses(files[0].handle.value, StorageObjectKind::file);
    refuses(files[1].handle.value, StorageObjectKind::file);
    files[3].created = CreateSymbolicLinkW(files[3].path.c_str(), L"file",
                                           SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != FALSE;
    if (files[3].created) {
      files[3].handle.value =
          CreateFileW(files[3].path.c_str(), FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      check(files[3].handle.valid(), "Owned reparse original handle unavailable");
      refuses(files[3].handle.value, StorageObjectKind::file);
      std::cout << "Native reparse fixture executed\n";
    } else {
      const DWORD error = GetLastError();
      check(error == ERROR_PRIVILEGE_NOT_HELD || error == ERROR_NOT_SUPPORTED ||
                error == ERROR_INVALID_FUNCTION || error == ERROR_INVALID_PARAMETER ||
                error == ERROR_ACCESS_DENIED,
            "Unexpected owned symbolic-link fixture failure");
      std::cout << "SKIP native reparse fixture: error=" << error
                << "; no privilege enabling or fallback\n";
    }
  }
};

} // namespace

int main() {
  Fixture fixture;
  try {
    fixture.create();
    fixture.cases();
    check(fixture.cleanup(), "Original fixture cleanup UNKNOWN; preserve bounded diagnosis");
    std::cout << "Cleanup: original_handles_closed=" << fixture.closed_handles
              << ", owned_files_absent=" << fixture.absent_files
              << ", owned_root_absent=" << fixture.root_removed << '\n';
    std::cout << fixture.count
              << " actual object cases passed; original handles closed and owned paths absent\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << "; cleanup=" << (fixture.cleanup() ? "observed" : "UNKNOWN")
              << '\n';
    return 1;
  }
}
