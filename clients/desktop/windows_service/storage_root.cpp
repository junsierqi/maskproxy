#include "storage_root.hpp"

#include <aclapi.h>
#include <shlobj.h>

#include <algorithm>
#include <cstddef>

namespace maskproxy::owner {
namespace {

bool service_sid(PSID sid) noexcept {
  const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
  return sid && IsValidSid(sid) && *GetSidSubAuthorityCount(sid) == 6 &&
         *GetSidSubAuthority(sid, 0) == SECURITY_SERVICE_ID_BASE_RID &&
         std::equal(std::begin(nt.Value), std::end(nt.Value),
                    GetSidIdentifierAuthority(sid)->Value);
}

bool trusted(PSID sid, PSID installer) noexcept {
  return IsWellKnownSid(sid, WinLocalSystemSid) ||
         IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || EqualSid(sid, installer);
}

PSID allowed_sid(void* value) noexcept {
  const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(value);
  constexpr auto prefix = offsetof(ACCESS_ALLOWED_ACE, SidStart);
  if (!ace || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
      (ace->Header.AceFlags & ~0x1f) != 0 || ace->Header.AceSize < prefix + 8) {
    return nullptr;
  }
  auto* sid = &static_cast<ACCESS_ALLOWED_ACE*>(value)->SidStart;
  const auto* bytes = reinterpret_cast<const BYTE*>(sid);
  if (bytes[0] != SID_REVISION || bytes[1] > SID_MAX_SUB_AUTHORITIES ||
      ace->Header.AceSize != prefix + 8 + bytes[1] * sizeof(DWORD) || !IsValidSid(sid)) {
    return nullptr;
  }
  return sid;
}

wchar_t upper(wchar_t value) noexcept {
  return value >= L'a' && value <= L'z' ? static_cast<wchar_t>(value - L'a' + L'A') : value;
}

bool component(std::wstring_view part) noexcept {
  if (part.empty() || part.size() > 255 || part == L"." || part == L".." || part.back() == L'.' ||
      part.back() == L' ') {
    return false;
  }
  for (const auto value : part) {
    if (value < 32 || value == 127 ||
        std::wstring_view(L"<>:\"/\\|?*").find(value) != std::wstring_view::npos) {
      return false;
    }
  }
  auto stem = part.substr(0, part.find(L'.'));
  while (!stem.empty() && stem.back() == L' ') {
    stem.remove_suffix(1);
  }
  std::array<wchar_t, 8> capital{};
  if (stem.size() >= capital.size()) {
    return true;
  }
  std::transform(stem.begin(), stem.end(), capital.begin(), upper);
  const std::wstring_view name(capital.data(), stem.size());
  if (name == L"CON" || name == L"PRN" || name == L"AUX" || name == L"NUL" || name == L"CONIN$" ||
      name == L"CONOUT$") {
    return false;
  }
  if (name.size() == 4 && (name.substr(0, 3) == L"COM" || name.substr(0, 3) == L"LPT")) {
    const auto digit = name[3];
    return !((digit >= L'1' && digit <= L'9') || digit == 0xb9 || digit == 0xb2 || digit == 0xb3);
  }
  return true;
}

DWORD last_error() noexcept {
  const DWORD error = GetLastError();
  return error ? error : ERROR_INVALID_DATA;
}

} // namespace

bool ancestor_security_matches(PSECURITY_DESCRIPTOR descriptor, PSID installer) noexcept {
  if (!descriptor || !service_sid(installer) || !IsValidSecurityDescriptor(descriptor)) {
    return false;
  }
  SECURITY_DESCRIPTOR_CONTROL control{};
  DWORD revision = 0;
  PSID owner = nullptr;
  BOOL defaulted = TRUE;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) ||
      revision != SECURITY_DESCRIPTOR_REVISION || !(control & SE_SELF_RELATIVE) ||
      !GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) || !owner || defaulted ||
      !IsValidSid(owner) || !trusted(owner, installer)) {
    return false;
  }
  BOOL present = FALSE;
  PACL acl = nullptr;
  ACL_SIZE_INFORMATION information{};
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl ||
      defaulted || !IsValidAcl(acl) ||
      !GetAclInformation(acl, &information, sizeof(information), AclSizeInformation) ||
      information.AceCount < 1 || information.AceCount > 32) {
    return false;
  }
  for (DWORD index = 0; index < information.AceCount; ++index) {
    void* value = nullptr;
    if (!GetAce(acl, index, &value)) {
      return false;
    }
    PSID sid = allowed_sid(value);
    if (!sid) {
      return false;
    }
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(value);
    if (!(ace->Header.AceFlags & INHERIT_ONLY_ACE) && !trusted(sid, installer)) {
      DWORD mask = ace->Mask;
      GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE,
                              FILE_ALL_ACCESS};
      MapGenericMask(&mask, &mapping);
      constexpr DWORD outside = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_ADD_SUBDIRECTORY;
      if (mask & ~outside) {
        return false;
      }
    }
  }
  return true;
}

bool storage_root_path_matches(std::wstring_view path) noexcept {
  if (path.size() < 3 || path.size() > 1023 || upper(path[0]) < L'A' || upper(path[0]) > L'Z' ||
      path[1] != L':' || path[2] != L'\\') {
    return false;
  }
  std::size_t count = 1;
  for (std::size_t start = 3; start < path.size();) {
    const auto end = path.find(L'\\', start);
    const auto length = (end == std::wstring_view::npos ? path.size() : end) - start;
    if (++count > 16 || !component(path.substr(start, length))) {
      return false;
    }
    if (end == std::wstring_view::npos) {
      return true;
    }
    start = end + 1;
    if (start == path.size()) {
      return false;
    }
  }
  return true;
}

DWORD inspect_storage_volume_root(HANDLE original) noexcept {
  if (!original || original == INVALID_HANDLE_VALUE) {
    return ERROR_INVALID_HANDLE;
  }
  std::array<wchar_t, 4> name{};
  const DWORD size =
      GetFinalPathNameByHandleW(original, name.data(), static_cast<DWORD>(name.size()),
                                FILE_NAME_NORMALIZED | VOLUME_NAME_NONE);
  if (!size) {
    return last_error();
  }
  // Larger names (including required-size returns) are not volume roots.
  return size == 1 && name[0] == L'\\' ? ERROR_SUCCESS : ERROR_BAD_PATHNAME;
}

DWORD StorageRoot::reject(DWORD error, bool unknown) noexcept {
  state_ = unknown ? StorageRootState::unknown : StorageRootState::rejected;
  return error ? error : ERROR_INVALID_DATA;
}

DWORD StorageRoot::open_node(std::wstring_view name, HANDLE parent, bool last,
                             StorageRootMode mode) noexcept {
  auto& node = nodes_[count_++]; // The output slots exist before every native call.
  UNICODE_STRING text{static_cast<USHORT>(name.size() * sizeof(wchar_t)),
                      static_cast<USHORT>(name.size() * sizeof(wchar_t)),
                      const_cast<PWSTR>(name.data())};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &text, OBJ_CASE_INSENSITIVE, parent, nullptr);
  node.completion.Status = static_cast<LONG>(0xC0000001UL);
  const DWORD access =
      FILE_READ_ATTRIBUTES | READ_CONTROL | FILE_TRAVERSE | SYNCHRONIZE |
      (last && mode == StorageRootMode::bootstrap_parent ? FILE_ADD_SUBDIRECTORY : 0);
  native_status_ =
      NtCreateFile(&node.handle, access, &attributes, &node.completion, nullptr,
                   FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
                   FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
  if (native_status_ != 0 || node.completion.Status != 0 ||
      node.completion.Information != FILE_OPENED || !node.handle ||
      node.handle == INVALID_HANDLE_VALUE) {
    const bool known_failure = native_status_ < 0 && !node.handle;
    return reject(known_failure ? RtlNtStatusToDosError(native_status_) : ERROR_INVALID_DATA,
                  !known_failure);
  }
  node.known = true;
  const auto observation = observe_storage_object(node.handle, StorageObjectKind::directory);
  if (!observation.identity) {
    return reject(observation.error);
  }
  node.identity = observation.identity;
  if (count_ == 1) {
    const DWORD volume = inspect_storage_volume_root(node.handle);
    if (volume != ERROR_SUCCESS) {
      return reject(volume);
    }
  }
  const DWORD security = GetSecurityInfo(node.handle, SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                             DACL_SECURITY_INFORMATION,
                                         nullptr, nullptr, nullptr, nullptr, &node.descriptor);
  if (security != ERROR_SUCCESS || !node.descriptor) {
    return reject(security, node.descriptor != nullptr || security == ERROR_SUCCESS);
  }
  node.descriptor_known = true;
  if (!ancestor_security_matches(node.descriptor, trusted_installer_.data())) {
    return reject(ERROR_ACCESS_DENIED);
  }
  return ERROR_SUCCESS;
}

DWORD StorageRoot::open(StorageRootMode mode) noexcept {
  if (state_ != StorageRootState::fresh) {
    return ERROR_ALREADY_INITIALIZED;
  }
  state_ = StorageRootState::rejected; // Every instance permits only one attempt.
  if (mode != StorageRootMode::inspect && mode != StorageRootMode::bootstrap_parent) {
    return ERROR_INVALID_PARAMETER;
  }
  const BOOL impersonating = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token_);
  if (impersonating) {
    token_known_ = thread_token_ && thread_token_ != INVALID_HANDLE_VALUE;
    return reject(ERROR_BAD_IMPERSONATION_LEVEL, !token_known_);
  }
  const DWORD token_error = GetLastError();
  if (thread_token_ || token_error != ERROR_NO_TOKEN) {
    return reject(token_error, thread_token_ != nullptr);
  }
  std::array<wchar_t, 256> domain{};
  DWORD size = static_cast<DWORD>(trusted_installer_.size()), domain_size = 256;
  SID_NAME_USE use{};
  if (!LookupAccountNameW(nullptr, L"NT SERVICE\\TrustedInstaller", trusted_installer_.data(),
                          &size, domain.data(), &domain_size, &use)) {
    return reject(last_error());
  }
  // cbSid is buffer capacity; success need not replace it with the SID length.
  if (use != SidTypeWellKnownGroup || !service_sid(trusted_installer_.data()) ||
      GetLengthSid(trusted_installer_.data()) != 32) {
    return reject(ERROR_INVALID_SID);
  }
  folder_status_ =
      SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DONT_VERIFY, nullptr, &known_folder_);
  if (folder_status_ != S_OK || !known_folder_) {
    return reject(ERROR_PATH_NOT_FOUND); // CoTaskMemFree is required even for failed HRESULT.
  }
  path_length_ = wcsnlen_s(known_folder_, path_.size());
  if (!storage_root_path_matches({known_folder_, path_length_})) {
    return reject(ERROR_BAD_PATHNAME);
  }
  std::copy_n(known_folder_, path_length_, path_.begin());
  const std::array<wchar_t, 4> drive{path_[0], L':', L'\\', L'\0'};
  if (GetDriveTypeW(drive.data()) != DRIVE_FIXED) {
    return reject(ERROR_BAD_PATHNAME);
  }
  native_drive_ = {L'\\', L'?', L'?', L'\\', path_[0], L':', L'\\', L'\0'};
  DWORD error = open_node({native_drive_.data(), 7}, nullptr, path_length_ == 3, mode);
  for (std::size_t start = 3; !error && start < path_length_;) {
    std::size_t end = start;
    while (end < path_length_ && path_[end] != L'\\') {
      ++end;
    }
    error = open_node({path_.data() + start, end - start}, nodes_[count_ - 1].handle,
                      end == path_length_, mode);
    start = end + 1;
  }
  if (error) {
    return error;
  }
  for (std::size_t index = 0; index < count_; ++index) {
    const auto current = observe_storage_object(nodes_[index].handle, StorageObjectKind::directory);
    if (!current.identity || current.identity != nodes_[index].identity) {
      return reject(current.error);
    }
    for (std::size_t prior = 0; prior < index; ++prior) {
      if (current.identity == nodes_[prior].identity) {
        return reject(ERROR_INVALID_DATA);
      }
    }
  }
  state_ = StorageRootState::admitted;
  return ERROR_SUCCESS;
}

HANDLE StorageRoot::directory() const noexcept {
  return state_ == StorageRootState::admitted ? nodes_[count_ - 1].handle : nullptr;
}

std::optional<StorageObjectIdentity> StorageRoot::identity() const noexcept {
  return state_ == StorageRootState::admitted ? nodes_[count_ - 1].identity : std::nullopt;
}

std::wstring_view StorageRoot::candidate_path() const noexcept {
  return state_ == StorageRootState::admitted ? std::wstring_view(path_.data(), path_length_)
                                              : std::wstring_view{};
}

bool StorageRoot::close() noexcept {
  if (state_ == StorageRootState::closed) {
    return true;
  }
  if (state_ == StorageRootState::unknown) {
    return false;
  }
  for (std::size_t index = count_; index-- > 0;) {
    auto& node = nodes_[index];
    if (node.descriptor) {
      if (!node.descriptor_known || node.free_attempted) {
        reject(ERROR_INVALID_DATA, true);
        return false;
      }
      node.free_attempted = true;
      if (LocalFree(node.descriptor)) {
        reject(last_error(), true);
        return false;
      }
      node.descriptor = nullptr;
      ++freed_descriptors_;
    }
    if (node.handle) {
      if (!node.known || node.close_attempted) {
        reject(ERROR_INVALID_DATA, true);
        return false;
      }
      node.close_attempted = true;
      if (!CloseHandle(node.handle)) {
        reject(last_error(), true);
        return false;
      }
      node.handle = nullptr;
      ++closed_handles_;
    }
  }
  if (thread_token_) {
    if (!token_known_ || token_close_attempted_) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    token_close_attempted_ = true;
    if (!CloseHandle(thread_token_)) {
      reject(last_error(), true);
      return false;
    }
    thread_token_ = nullptr;
    ++closed_handles_;
  }
  if (known_folder_) {
    if (folder_release_attempted_) {
      reject(ERROR_INVALID_DATA, true);
      return false;
    }
    folder_release_attempted_ = true;
    CoTaskMemFree(known_folder_); // Documented void: observe normal return, not a fabricated BOOL.
    known_folder_ = nullptr;
    folder_released_ = true;
  }
  state_ = StorageRootState::closed;
  return true;
}

namespace {

StorageDirectoryResult acquire_owner_directory(HANDLE original_parent,
                                               PSECURITY_DESCRIPTOR descriptor,
                                               bool create) noexcept {
  StorageDirectoryResult result;
  const auto parent = observe_storage_object(original_parent, StorageObjectKind::directory);
  if (!parent.identity) {
    result.validation_error = parent.error ? parent.error : ERROR_INVALID_DATA;
    return result;
  }
  if (create) {
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    if (!descriptor || !IsValidSecurityDescriptor(descriptor) ||
        !GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || !dacl ||
        defaulted) {
      result.validation_error = ERROR_INVALID_SECURITY_DESCR;
      return result;
    }
  }
  wchar_t leaf[] = L"MaskProxyOwner";
  UNICODE_STRING name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
  OBJECT_ATTRIBUTES attributes{};
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, original_parent, descriptor);
  IO_STATUS_BLOCK completion{};
  completion.Status = result.completion_status;
  result.validation_error = ERROR_SUCCESS;
  result.outcome = StorageDirectoryOutcome::uncertain;
  const ACCESS_MASK access = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE |
                             (create ? FILE_ADD_FILE : 0);
  result.status = NtCreateFile(
      &result.handle, access, &attributes, &completion, nullptr, FILE_ATTRIBUTE_DIRECTORY,
      FILE_SHARE_READ | FILE_SHARE_WRITE, create ? FILE_CREATE : FILE_OPEN,
      FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, nullptr, 0);
  result.completion_status = completion.Status;
  result.information = completion.Information;
  const ULONG_PTR expected = create ? FILE_CREATED : FILE_OPENED;
  if (result.status == 0 && result.completion_status == 0 && result.information == expected &&
      result.handle && result.handle != INVALID_HANDLE_VALUE) {
    result.outcome = create ? StorageDirectoryOutcome::created : StorageDirectoryOutcome::opened;
  } else if (result.status < 0 && !result.handle) {
    result.outcome = StorageDirectoryOutcome::refused;
  }
  return result;
}

} // namespace

StorageDirectoryResult create_storage_owner_directory(HANDLE original_parent,
                                                      PSECURITY_DESCRIPTOR descriptor) noexcept {
  return acquire_owner_directory(original_parent, descriptor, true);
}

StorageDirectoryResult open_storage_owner_directory(HANDLE original_parent) noexcept {
  return acquire_owner_directory(original_parent, nullptr, false);
}

} // namespace maskproxy::owner
