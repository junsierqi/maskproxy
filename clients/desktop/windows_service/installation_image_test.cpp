#include "installation_image.hpp"

#include <aclapi.h>

#include <algorithm>
#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace maskproxy::owner;

void check(bool value, const char* message) {
  if (!value)
    throw std::runtime_error(message);
}

InstallationImageDigest digest(std::wstring_view text) {
  check(text.size() == 64, "Explicit SHA256 oracle required");
  InstallationImageDigest result{};
  auto digit = [](wchar_t c) -> BYTE {
    if (c >= L'0' && c <= L'9')
      return static_cast<BYTE>(c - L'0');
    check(c >= L'a' && c <= L'f', "Canonical oracle hex");
    return static_cast<BYTE>(c - L'a' + 10);
  };
  for (std::size_t i = 0; i < result.size(); ++i)
    result[i] = static_cast<BYTE>(digit(text[2 * i]) * 16 + digit(text[2 * i + 1]));
  return result;
}

constexpr wchar_t abc_hex[] = L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
// Independent Python hashlib constants, not computed by the component under test.
constexpr wchar_t multi_hex[] = L"00056d4dbd0981b55e459d5b86bd544d5871ca666787e16992d56df358d1ea07";
constexpr wchar_t zero_hex[] = L"080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e";

struct HandleSlot {
  HANDLE value = nullptr;
  IO_STATUS_BLOCK completion{};
  bool known = false, attempted = false, directory = false;
};

struct DescriptorSlot {
  PSECURITY_DESCRIPTOR value = nullptr;
  bool known = false, attempted = false;
};

struct Fixture {
  std::wstring root;
  std::array<HandleSlot, 64> handles{};
  std::array<DescriptorSlot, 4> descriptors{};
  std::vector<std::unique_ptr<InstallationImage>> images;
  std::size_t count = 0, descriptor_count = 0;
  unsigned cases = 0, closed = 0, freed = 0, reparse_skipped = 0;

  HandleSlot& slot() {
    check(count < handles.size(), "Fixture handle bound");
    return handles[count++];
  }

  void received(HandleSlot& item) {
    item.known = item.value && item.value != INVALID_HANDLE_VALUE;
    check(item.known, "Known original fixture HANDLE");
  }

  void close(HandleSlot& item) {
    if (!item.value)
      return;
    check(item.known && !item.attempted, "Only original known fixture close");
    item.attempted = true;
    check(CloseHandle(item.value) != FALSE, "Fixture close unknown; retain evidence");
    item.value = nullptr;
    ++closed;
  }

  void prepare() {
    images.reserve(24); // Register every image owner before calling open().
    std::array<wchar_t, 32768> cwd{};
    const DWORD length = GetCurrentDirectoryW(static_cast<DWORD>(cwd.size()), cwd.data());
    check(length && length < cwd.size(), "Fixture working directory");
    root = std::wstring(cwd.data(), length) + L"\\installation-image-" +
           std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    check(CreateDirectoryW(root.c_str(), nullptr) != FALSE, "Exclusive owned fixture root");
    std::wcout << L"Retained fixture: " << root << L"\n";
  }

  std::wstring directory(const wchar_t* leaf) {
    const std::wstring path = root + L"\\" + leaf;
    check(CreateDirectoryW(path.c_str(), nullptr) != FALSE, "Exclusive fixture directory");
    return path;
  }

  HandleSlot& parent(const std::wstring& path) {
    auto& item = slot();
    item.directory = true;
    std::wstring native = L"\\??\\" + path;
    check(native.size() < 32767, "Bounded fixture native path");
    UNICODE_STRING name{static_cast<USHORT>(native.size() * sizeof(wchar_t)),
                        static_cast<USHORT>((native.size() + 1) * sizeof(wchar_t)), native.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    const LONG status = NtCreateFile(
        &item.value,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        &attributes, &item.completion, nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
    item.known = status == 0 && item.completion.Status == 0 &&
                 item.completion.Information == FILE_OPENED && item.value &&
                 item.value != INVALID_HANDLE_VALUE;
    check(item.known, "Original Nt directory retained on uncertainty");
    return item;
  }

  InstallationImage& owner() {
    images.push_back(std::make_unique<InstallationImage>());
    return *images.back();
  }

  std::wstring leaf(const std::wstring& path) { return path + L"\\maskproxy-owner.exe"; }

  void content(const std::wstring& path, DWORD bytes, BYTE value = 0, bool abc = false) {
    auto& writer = slot();
    writer.value = CreateFileW(leaf(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    received(writer);
    std::array<BYTE, 65536> block{};
    block.fill(value);
    if (abc) {
      check(bytes == 3, "Exact abc fixture");
      block[0] = 'a';
      block[1] = 'b';
      block[2] = 'c';
    }
    DWORD offset = 0;
    while (offset < bytes) {
      const DWORD wanted = (std::min)(bytes - offset, static_cast<DWORD>(block.size()));
      DWORD written = 0;
      check(WriteFile(writer.value, block.data(), wanted, &written, nullptr) != FALSE &&
                written == wanted,
            "Exact owned fixture bytes");
      offset += written;
    }
    check(FlushFileBuffers(writer.value) != FALSE, "Fixture write flush");
    close(writer);
  }

  void metadata_query(InstallationImage& image) {
    // Ordinary-user data fixture only. This observes the actual SD and tests
    // READ_CONTROL; it does not claim production image ACL admission.
    check(descriptor_count < descriptors.size(), "Fixture descriptor bound");
    auto& output = descriptors[descriptor_count++];
    const DWORD status = GetSecurityInfo(image.file(), SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                             DACL_SECURITY_INFORMATION,
                                         nullptr, nullptr, nullptr, nullptr, &output.value);
    output.known = status == 0 && output.value;
    check(output.known && IsValidSecurityDescriptor(output.value),
          "Original image actual SD query");
    output.attempted = true;
    check(LocalFree(output.value) == nullptr, "Fixture descriptor release unknown");
    output.value = nullptr;
    ++freed;
  }

  void deny_write_delete(const std::wstring& path) {
    for (const DWORD access : {DWORD{GENERIC_WRITE}, DWORD{DELETE}}) {
      auto& attempt = slot();
      attempt.value = CreateFileW(leaf(path).c_str(), access,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      const DWORD error = GetLastError();
      if (attempt.value != INVALID_HANDLE_VALUE) {
        received(attempt);
        check(false, "Image pin unexpectedly permits new write/delete handle");
      }
      check(error == ERROR_SHARING_VIOLATION, "Exact image sharing refusal");
      attempt.value = nullptr; // Known CreateFile failure, not an owned HANDLE.
    }
  }

  void verify(InstallationImage& image, HANDLE directory, const InstallationImageDigest& expected,
              DWORD bytes) {
    check(image.open(directory) == 0 && image.file() && !image.record(), "Existing image acquired");
    check(image.verify(expected) == 0 && image.state() == InstallationImageState::verified,
          "Original HANDLE exact digest");
    const auto record = image.record();
    check(record && record->bytes == bytes && record->digest == expected &&
              record->directory != record->file && image.bytes_read() == bytes &&
              image.read_calls() == (bytes + 65535) / 65536 + 1 && image.hash_calls() == 1,
          "Actual original image content and read bounds");
    check(image.verify(expected) == ERROR_INVALID_PARAMETER && image.hash_calls() == 1,
          "No second verification I/O");
    check(image.open(directory) == ERROR_INVALID_PARAMETER, "No owner reentry");
  }

  void retire(InstallationImage& image) {
    const ULONG expected = image.has_native_output() ? 1 : image.closed_handles();
    check(image.close() && image.state() == InstallationImageState::closed && !image.file() &&
              !image.record() && !image.has_native_output() && image.closed_handles() == expected,
          "Explicit original image retirement");
    check(image.close() && image.closed_handles() == expected, "Known close is idempotent");
  }

  void run(const std::wstring& built_host, const InstallationImageDigest& host_digest) {
    const auto abc = digest(abc_hex);
    for (HANDLE invalid : {HANDLE{nullptr}, INVALID_HANDLE_VALUE}) {
      auto& image = owner();
      check(image.open(invalid) != 0 && !image.has_native_output() && !image.record(),
            "Invalid parent refused before file I/O");
      retire(image);
      ++cases;
    }
    {
      auto& image = owner();
      check(image.close() && image.open(nullptr) == ERROR_INVALID_PARAMETER,
            "Fresh close cannot reopen");
      ++cases;
    }
    {
      const auto path = directory(L"abc");
      content(path, 3, 0, true);
      auto& held = parent(path);
      auto& image = owner();
      check(image.open(held.value) == 0, "Original fixed image open");
      metadata_query(image);
      check(image.verify(abc) == 0 && image.record()->bytes == 3 && image.bytes_read() == 3 &&
                image.read_calls() == 2 && image.hash_calls() == 1,
            "Published SHA256 abc vector");
      check(image.verify(abc) == ERROR_INVALID_PARAMETER, "Once-only verify");
      deny_write_delete(path);
      retire(image);
      check(observe_storage_object(held.value, StorageObjectKind::directory).identity.has_value(),
            "Borrowed original parent remains usable");
      auto& writer = slot();
      writer.value = CreateFileW(leaf(path).c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
      received(writer);
      close(writer);
      ++cases;
    }
    {
      const auto path = directory(L"wrong-digest");
      content(path, 3, 0, true);
      auto& image = owner();
      check(image.open(parent(path).value) == 0, "Mismatch file acquired");
      InstallationImageDigest wrong{};
      check(image.verify(wrong) == ERROR_INVALID_DATA && !image.record() &&
                image.hash_calls() == 1 && image.bytes_read() == 3,
            "Wrong digest refuses without losing original file");
      deny_write_delete(path);
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"missing");
      auto& image = owner();
      check(image.open(parent(path).value) == ERROR_FILE_NOT_FOUND && !image.has_native_output() &&
                image.hash_calls() == 0 &&
                GetFileAttributesW(leaf(path).c_str()) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND,
            "Existing-only open never creates missing image");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"empty");
      content(path, 0);
      auto& image = owner();
      check(image.open(parent(path).value) == 0 && image.verify(abc) == ERROR_INVALID_DATA &&
                image.read_calls() == 0 && image.hash_calls() == 0 && !image.record(),
            "Empty image rejected before allocation/hash");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"directory-leaf");
      check(CreateDirectoryW(leaf(path).c_str(), nullptr) != FALSE, "Owned directory trap");
      auto& image = owner();
      check(image.open(parent(path).value) != 0 && !image.record() && image.hash_calls() == 0,
            "Directory is not an image");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"hardlink");
      content(path, 3, 0, true);
      check(CreateHardLinkW((path + L"\\alias").c_str(), leaf(path).c_str(), nullptr) != FALSE,
            "Owned hardlink fixture");
      auto& image = owner();
      check(image.open(parent(path).value) == ERROR_INVALID_DATA && image.hash_calls() == 0 &&
                !image.record(),
            "Hardlinked image rejected before read/hash");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"writer-held");
      content(path, 3, 0, true);
      auto& writer = slot();
      writer.value = CreateFileW(leaf(path).c_str(), GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      received(writer);
      auto& image = owner();
      check(image.open(parent(path).value) == ERROR_SHARING_VIOLATION &&
                !image.has_native_output() && !image.record(),
            "Pre-existing writer prevents image pin");
      retire(image);
      close(writer);
      ++cases;
    }
    {
      const auto path = directory(L"two-readers");
      content(path, 3, 0, true);
      auto& held = parent(path);
      auto& first = owner();
      auto& second = owner();
      verify(first, held.value, abc, 3);
      verify(second, held.value, abc, 3);
      check(first.record()->file == second.record()->file, "Concurrent readers retain same object");
      deny_write_delete(path);
      retire(first);
      deny_write_delete(path);
      check(second.record().has_value(), "Other original reader remains pinned");
      retire(second);
      ++cases;
    }
    {
      const auto path = directory(L"multi-chunk");
      content(path, 65537, 'b');
      auto& image = owner();
      verify(image, parent(path).value, digest(multi_hex), 65537);
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"exact-bound");
      content(path, InstallationImage::max_bytes);
      auto& image = owner();
      verify(image, parent(path).value, digest(zero_hex), InstallationImage::max_bytes);
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"over-bound");
      content(path, InstallationImage::max_bytes + 1);
      auto& image = owner();
      check(image.open(parent(path).value) == 0 && image.verify(abc) == ERROR_INVALID_DATA &&
                image.read_calls() == 0 && image.hash_calls() == 0 && !image.record(),
            "Oversize rejected before allocation/read/hash");
      retire(image);
      ++cases;
    }
    {
      auto& read = slot();
      auto& write = slot();
      check(CreatePipe(&read.value, &write.value, nullptr, 0) != FALSE, "Original pipe fixture");
      received(read);
      received(write);
      auto& image = owner();
      check(image.open(read.value) != 0 && !image.has_native_output(), "Pipe is not a directory");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"file-parent");
      content(path, 3, 0, true);
      auto& file = slot();
      file.value = CreateFileW(leaf(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      received(file);
      auto& image = owner();
      check(image.open(file.value) != 0 && !image.has_native_output(),
            "Regular file is not parent");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"parent-pin");
      content(path, 3, 0, true);
      auto& held = parent(path);
      auto& image = owner();
      verify(image, held.value, abc, 3);
      check(!MoveFileExW(path.c_str(), (path + L"-replacement").c_str(), 0) &&
                GetLastError() == ERROR_SHARING_VIOLATION,
            "Original parent pin refuses rename/replacement");
      retire(image);
      ++cases;
    }
    {
      const auto path = directory(L"reparse");
      const std::wstring target = path + L"\\target";
      check(CopyFileW(built_host.c_str(), target.c_str(), TRUE) != FALSE, "Owned reparse target");
      if (CreateSymbolicLinkW(leaf(path).c_str(), target.c_str(),
                              SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        auto& image = owner();
        check(image.open(parent(path).value) == ERROR_INVALID_DATA && image.hash_calls() == 0,
              "Reparse image is not followed");
        retire(image);
        ++cases;
      } else {
        const DWORD error = GetLastError();
        check(error == ERROR_PRIVILEGE_NOT_HELD, "Unexpected reparse fixture error");
        ++reparse_skipped;
        std::cout << "SKIP image reparse: native1314, no privilege adjustment\n";
      }
    }
    {
      const auto path = directory(L"built-host");
      check(CopyFileW(built_host.c_str(), leaf(path).c_str(), TRUE) != FALSE,
            "Explicit built owner image copied as data only");
      WIN32_FILE_ATTRIBUTE_DATA attributes{};
      check(GetFileAttributesExW(leaf(path).c_str(), GetFileExInfoStandard, &attributes) != FALSE &&
                attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow > 0,
            "Explicit built host size");
      auto& image = owner();
      check(image.open(parent(path).value) == 0, "Original built host file");
      metadata_query(image);
      check(image.verify(host_digest) == 0 && image.record() &&
                image.record()->bytes == attributes.nFileSizeLow &&
                image.record()->digest == host_digest,
            "Independent CMake SHA256 of actual built owner image");
      deny_write_delete(path);
      retire(image);
      ++cases;
    }
  }

  void finish() {
    for (auto& image : images)
      retire(*image);
    for (std::size_t i = count; i-- > 0;) {
      auto& handle = handles[i];
      if (handle.directory && handle.value)
        check(
            observe_storage_object(handle.value, StorageObjectKind::directory).identity.has_value(),
            "Caller still owns every original parent");
      close(handle);
    }
    for (const auto& descriptor : descriptors)
      check(!descriptor.value, "No uncertain descriptor release");
    std::cout << "Installation image cases=" << cases << " reparse_skips=" << reparse_skipped
              << " image_owners=" << images.size() << " fixture_handles_closed=" << closed
              << " descriptors_freed=" << freed << " built_host_oracle=CMakeSHA256\n";
  }
};
} // namespace

int wmain(int count, wchar_t** arguments) {
  if (count != 3)
    return ERROR_INVALID_PARAMETER;
  static Fixture fixture;
  try {
    const auto expected = digest(arguments[2]);
    fixture.prepare();
    fixture.run(arguments[1], expected);
    fixture.finish();
    return 0;
  } catch (const std::exception& error) {
    std::cout << "FAILED: " << error.what() << " cases=" << fixture.cases
              << " original_fixture_handles_closed=" << fixture.closed << "\n";
    std::wcout << L"Retain original fixture: " << fixture.root << L"\n";
    return 1;
  }
}
