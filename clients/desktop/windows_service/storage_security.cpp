#include "storage_security.hpp"

#include <cstddef>

namespace maskproxy::owner {
namespace {

bool service_namespace(PSID sid) noexcept {
  const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
  if (!sid || !IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 6 ||
      *GetSidSubAuthority(sid, 0) != SECURITY_SERVICE_ID_BASE_RID) {
    return false;
  }
  const auto* authority = GetSidIdentifierAuthority(sid);
  for (std::size_t i = 0; i < sizeof(nt.Value); ++i) {
    if (authority->Value[i] != nt.Value[i]) {
      return false;
    }
  }
  return true;
}

PSID allowed_sid(void* value) noexcept {
  const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(value);
  constexpr std::size_t prefix = offsetof(ACCESS_ALLOWED_ACE, SidStart);
  constexpr std::size_t sid_header = 8;
  if (!ace || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0 ||
      ace->Header.AceSize < prefix + sid_header || ace->Mask != FILE_ALL_ACCESS) {
    return nullptr;
  }
  // IsValidAcl/GetAce bound the ACE; bound its variable SID before native calls.
  auto* sid = &static_cast<ACCESS_ALLOWED_ACE*>(value)->SidStart;
  const auto* bytes = reinterpret_cast<const BYTE*>(sid);
  const std::size_t count = bytes[1];
  if (bytes[0] != SID_REVISION || count > SID_MAX_SUB_AUTHORITIES ||
      ace->Header.AceSize != prefix + sid_header + count * sizeof(DWORD) || !IsValidSid(sid)) {
    return nullptr;
  }
  return sid;
}

} // namespace

bool storage_security_matches(PSECURITY_DESCRIPTOR descriptor, PSID service_sid) noexcept {
  if (!descriptor || !service_namespace(service_sid) || !IsValidSecurityDescriptor(descriptor)) {
    return false;
  }
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  constexpr auto expected = SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_DACL_PROTECTED;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) ||
      revision != SECURITY_DESCRIPTOR_REVISION || control != expected) {
    return false;
  }
  PSID owner = nullptr, group = nullptr;
  BOOL owner_defaulted = TRUE, group_defaulted = TRUE;
  if (!GetSecurityDescriptorOwner(descriptor, &owner, &owner_defaulted) || !owner ||
      owner_defaulted || !IsWellKnownSid(owner, WinLocalSystemSid) ||
      !GetSecurityDescriptorGroup(descriptor, &group, &group_defaulted) || !group ||
      group_defaulted || !IsWellKnownSid(group, WinLocalSystemSid)) {
    return false;
  }
  PACL acl = nullptr;
  BOOL present = FALSE, defaulted = TRUE;
  ACL_SIZE_INFORMATION information{};
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl ||
      defaulted || !IsValidAcl(acl) || acl->AclRevision != ACL_REVISION ||
      !GetAclInformation(acl, &information, sizeof(information), AclSizeInformation) ||
      information.AceCount != 2 || information.AclBytesInUse != acl->AclSize ||
      information.AclBytesFree != 0) {
    return false;
  }
  bool system = false, service = false;
  for (DWORD index = 0; index < information.AceCount; ++index) {
    void* value = nullptr;
    if (!GetAce(acl, index, &value)) {
      return false;
    }
    PSID sid = allowed_sid(value);
    if (!sid) {
      return false;
    }
    if (IsWellKnownSid(sid, WinLocalSystemSid) && !system) {
      system = true;
    } else if (EqualSid(sid, service_sid) && !service) {
      service = true;
    } else {
      return false;
    }
  }
  return system && service;
}

} // namespace maskproxy::owner
