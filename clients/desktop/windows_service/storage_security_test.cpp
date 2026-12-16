#include "storage_security.hpp"

#include <sddl.h>

#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

std::size_t cases_run = 0;

void check(bool condition, const char* message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

// Own every successful allocation immediately; cleanup is consumed once, even
// when a check throws. Explicit free results are required on the passing path.
struct Allocation {
  void* value = nullptr;
  bool attempted = false;
  Allocation() = default;
  Allocation(const Allocation&) = delete;
  Allocation& operator=(const Allocation&) = delete;
  bool close() {
    if (attempted) {
      return value == nullptr;
    }
    attempted = true;
    if (!value || LocalFree(value) == nullptr) {
      value = nullptr;
      return true;
    }
    return false;
  }
  ~Allocation() {
    if (!attempted) {
      (void)close();
    }
  }
};

const std::wstring service = L"S-1-5-80-1-2-3-4-5"; // Explicit test SID, not MaskProxyOwner proof.
const std::wstring service_allow = L"(A;;FA;;;" + service + L")";
const std::wstring system_allow = L"(A;;FA;;;SY)";
const std::wstring good = L"O:SYG:SYD:P" + system_allow + service_allow;

void descriptor_case(const std::wstring& sddl, PSID expected, bool accepted) {
  Allocation descriptor;
  ULONG length = 0;
  check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                             &descriptor.value, &length) != FALSE,
        "Native fixture descriptor conversion failed");
  check(descriptor.value && length >= SECURITY_DESCRIPTOR_MIN_LENGTH &&
            IsValidSecurityDescriptor(descriptor.value),
        "Fixture must be a complete valid native descriptor");
  const bool actual = maskproxy::owner::storage_security_matches(descriptor.value, expected);
  check(descriptor.close(), "Native descriptor allocation retirement unknown");
  check(actual == accepted, "Descriptor predicate accepted/refused the wrong semantics");
  ++cases_run;
}

void cases() {
  Allocation expected, other, system;
  check(ConvertStringSidToSidW(service.c_str(), &expected.value) != FALSE && expected.value,
        "Native service fixture SID conversion failed");
  check(ConvertStringSidToSidW(L"S-1-5-80-1-2-3-4-6", &other.value) != FALSE && other.value,
        "Native foreign service fixture SID conversion failed");
  check(ConvertStringSidToSidW(L"S-1-5-18", &system.value) != FALSE && system.value,
        "Native SYSTEM fixture SID conversion failed");
  descriptor_case(good, expected.value, true);
  descriptor_case(L"O:SYG:SYD:P" + service_allow + system_allow, expected.value, true);
  descriptor_case(good, other.value, false);
  descriptor_case(good, system.value, false);
  descriptor_case(good, nullptr, false);
  check(!maskproxy::owner::storage_security_matches(nullptr, expected.value),
        "Null native descriptor must refuse");
  ++cases_run;
  for (const auto& sddl : {
           L"O:BAG:SYD:P" + system_allow + service_allow,
           L"O:SYG:BAD:P" + system_allow + service_allow,
           L"G:SYD:P" + system_allow + service_allow,
           L"O:SYD:P" + system_allow + service_allow,
           L"O:SYG:SYD:" + system_allow + service_allow,
           std::wstring(L"O:SYG:SYD:P"),
           std::wstring(L"O:SYG:SYD:PNO_ACCESS_CONTROL"),
           std::wstring(L"O:SYG:SY"),
           L"O:SYG:SYD:P" + system_allow + service_allow + L"(A;;FR;;;WD)",
           L"O:SYG:SYD:P" + system_allow + system_allow,
           L"O:SYG:SYD:P" + service_allow + service_allow,
           L"O:SYG:SYD:P(A;;FR;;;SY)" + service_allow,
           L"O:SYG:SYD:P(A;;GA;;;SY)" + service_allow,
           L"O:SYG:SYD:P(D;;FA;;;SY)" + service_allow,
           L"O:SYG:SYD:P(A;ID;FA;;;SY)" + service_allow,
           L"O:SYG:SYD:P(A;OI;FA;;;SY)" + service_allow,
           L"O:SYG:SYD:P(A;CI;FA;;;SY)" + service_allow,
       }) {
    descriptor_case(sddl, expected.value, false);
  }
  // Modify only documented flags in a complete native fixture allocation.
  for (const auto flag : {SE_OWNER_DEFAULTED, SE_GROUP_DEFAULTED, SE_DACL_DEFAULTED,
                          SE_DACL_AUTO_INHERITED, SE_DACL_AUTO_INHERIT_REQ}) {
    Allocation descriptor;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(good.c_str(), SDDL_REVISION_1,
                                                               &descriptor.value, nullptr) != FALSE,
          "Native control fixture conversion failed");
    auto* relative = static_cast<SECURITY_DESCRIPTOR_RELATIVE*>(descriptor.value);
    relative->Control = static_cast<SECURITY_DESCRIPTOR_CONTROL>(relative->Control | flag);
    check(IsValidSecurityDescriptor(descriptor.value) != FALSE,
          "Control variant must remain structurally valid");
    const bool actual =
        maskproxy::owner::storage_security_matches(descriptor.value, expected.value);
    check(descriptor.close(), "Native control allocation retirement unknown");
    check(!actual, "Defaulted/auto-inherited descriptor must refuse");
    ++cases_run;
  }
  check(system.close() && other.close() && expected.close(), "Native SID retirement unknown");
  std::cout << cases_run << " native descriptor/SID cases passed; allocations explicitly freed\n";
}

} // namespace

int main() {
  try {
    cases();
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
