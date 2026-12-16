#include "service_installation.hpp"

#include <array>
#include <cstdint>
#include <optional>

namespace maskproxy::owner {
namespace {
constexpr std::size_t query_limit = 8192;

bool quoted_command(std::wstring_view command) noexcept {
  return command.size() > 2 && command.size() <= 2048 && command.front() == L'"' &&
         command.back() == L'"' &&
         command.substr(1, command.size() - 2).find_first_of(L"\"\r\n") == command.npos &&
         command.find(L'\0') == command.npos;
}

std::optional<std::wstring_view> native_string(std::span<const std::byte> allocation,
                                               const wchar_t* text) noexcept {
  const auto base = reinterpret_cast<std::uintptr_t>(allocation.data());
  const auto address = reinterpret_cast<std::uintptr_t>(text);
  if (!text || address < base || address % alignof(wchar_t) != 0)
    return std::nullopt;
  const auto offset = address - base;
  if (offset < sizeof(QUERY_SERVICE_CONFIGW) || offset >= allocation.size())
    return std::nullopt;
  const auto count = (allocation.size() - offset) / sizeof(wchar_t);
  for (std::size_t i = 0; i < count; ++i)
    if (!text[i])
      return std::wstring_view(text, i);
  return std::nullopt;
}

bool empty_string(std::span<const std::byte> allocation, const wchar_t* text, bool multi) noexcept {
  if (!text)
    return true;
  const auto value = native_string(allocation, text);
  if (!value || !value->empty())
    return false;
  if (!multi)
    return true;
  const auto offset =
      reinterpret_cast<std::uintptr_t>(text) - reinterpret_cast<std::uintptr_t>(allocation.data());
  return allocation.size() - offset >= 2 * sizeof(wchar_t) && text[1] == L'\0';
}

DWORD native_error() noexcept {
  const DWORD error = GetLastError();
  return error ? error : ERROR_INVALID_DATA;
}
} // namespace

bool disabled_service_configuration_matches(std::span<const std::byte> allocation,
                                            std::wstring_view command) noexcept {
  if (!quoted_command(command) || allocation.size() < sizeof(QUERY_SERVICE_CONFIGW) ||
      allocation.size() > query_limit ||
      reinterpret_cast<std::uintptr_t>(allocation.data()) % alignof(QUERY_SERVICE_CONFIGW))
    return false;
  const auto& config = *reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(allocation.data());
  const auto binary = native_string(allocation, config.lpBinaryPathName);
  const auto account = native_string(allocation, config.lpServiceStartName);
  return config.dwServiceType == SERVICE_WIN32_OWN_PROCESS &&
         config.dwStartType == SERVICE_DISABLED && config.dwErrorControl == SERVICE_ERROR_NORMAL &&
         config.dwTagId == 0 && binary && *binary == command && account &&
         *account == L"LocalSystem" && empty_string(allocation, config.lpLoadOrderGroup, false) &&
         empty_string(allocation, config.lpDependencies, true);
}

bool installed_service_security_matches(PSECURITY_DESCRIPTOR descriptor) noexcept {
  if (!descriptor || !IsValidSecurityDescriptor(descriptor) ||
      GetSecurityDescriptorLength(descriptor) > query_limit)
    return false;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) ||
      revision != SECURITY_DESCRIPTOR_REVISION ||
      control != (SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_DACL_PROTECTED))
    return false;
  PSID owner = nullptr, group = nullptr;
  BOOL owner_defaulted = TRUE, group_defaulted = TRUE;
  if (!GetSecurityDescriptorOwner(descriptor, &owner, &owner_defaulted) || !owner ||
      owner_defaulted || !IsWellKnownSid(owner, WinLocalSystemSid) ||
      !GetSecurityDescriptorGroup(descriptor, &group, &group_defaulted) || !group ||
      group_defaulted || !IsWellKnownSid(group, WinLocalSystemSid))
    return false;
  PACL acl = nullptr;
  BOOL present = FALSE, defaulted = TRUE;
  ACL_SIZE_INFORMATION size{};
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl ||
      defaulted || !IsValidAcl(acl) || acl->AclRevision != ACL_REVISION ||
      !GetAclInformation(acl, &size, sizeof(size), AclSizeInformation) || size.AceCount != 2 ||
      size.AclBytesInUse != acl->AclSize || size.AclBytesFree != 0)
    return false;
  bool system = false, administrators = false;
  for (DWORD i = 0; i < 2; ++i) {
    void* value = nullptr;
    if (!GetAce(acl, i, &value) || !value)
      return false;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(value);
    constexpr std::size_t prefix = offsetof(ACCESS_ALLOWED_ACE, SidStart);
    if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags ||
        ace->Header.AceSize < prefix + 8 || ace->Mask != SERVICE_ALL_ACCESS)
      return false;
    auto* sid = &static_cast<ACCESS_ALLOWED_ACE*>(value)->SidStart;
    const auto* bytes = reinterpret_cast<const BYTE*>(sid);
    if (bytes[0] != SID_REVISION || bytes[1] > SID_MAX_SUB_AUTHORITIES ||
        ace->Header.AceSize != prefix + 8 + sizeof(DWORD) * bytes[1] || !IsValidSid(sid))
      return false;
    if (IsWellKnownSid(sid, WinLocalSystemSid) && !system)
      system = true;
    else if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) && !administrators)
      administrators = true;
    else
      return false;
  }
  return system && administrators;
}

ServiceInstallationInspection inspect_disabled_service(SC_HANDLE service,
                                                       std::wstring_view command) noexcept {
  ServiceInstallationInspection result;
  if (!quoted_command(command))
    return result;
  alignas(QUERY_SERVICE_CONFIGW) std::array<std::byte, query_limit> config{};
  DWORD needed = 0;
  ++result.queries;
  if (!QueryServiceConfigW(service, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data()),
                           static_cast<DWORD>(config.size()), &needed)) {
    result.error = native_error();
    return result;
  }
  // pcbBytesNeeded describes insufficient-buffer failure, not successful size.
  if (!disabled_service_configuration_matches(config, command))
    return result;
  result.configuration = true;
  SERVICE_SID_INFO sid{};
  ++result.queries;
  if (!QueryServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, reinterpret_cast<BYTE*>(&sid),
                            sizeof(sid), &needed)) {
    result.error = native_error();
    return result;
  }
  if (sid.dwServiceSidType != SERVICE_SID_TYPE_UNRESTRICTED)
    return result;
  result.sid_type = true;
  alignas(SECURITY_DESCRIPTOR) std::array<std::byte, query_limit> descriptor{};
  ++result.queries;
  if (!QueryServiceObjectSecurity(
          service,
          OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          descriptor.data(), static_cast<DWORD>(descriptor.size()), &needed)) {
    result.error = native_error();
    return result;
  }
  if (!installed_service_security_matches(descriptor.data()))
    return result;
  result.security = true;
  result.error = ERROR_SUCCESS;
  return result;
}
} // namespace maskproxy::owner
