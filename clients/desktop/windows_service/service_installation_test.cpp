#include "service_installation.hpp"

#include <sddl.h>

#include <array>
#include <cstdint>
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
constexpr std::wstring_view command = L"\"C:\\Program Files\\MaskProxy\\maskproxy-owner.exe\"";
struct Fixture {
  alignas(QUERY_SERVICE_CONFIGW) std::array<std::byte, 8192> buffer{};
  std::array<void*, 48> descriptors{};
  std::array<bool, 48> free_attempted{};
  std::size_t used = 0, freed = 0, configs = 0, sd_cases = 0;
  SC_HANDLE manager = nullptr;
  bool manager_close = false;
  unsigned native_refusals = 0;

  QUERY_SERVICE_CONFIGW& config() {
    return *reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
  }
  void prepare() {
    buffer.fill(std::byte{});
    auto* path = reinterpret_cast<wchar_t*>(buffer.data() + 256);
    std::memcpy(path, command.data(), command.size() * sizeof(wchar_t));
    auto* account = reinterpret_cast<wchar_t*>(buffer.data() + 512);
    constexpr wchar_t system[] = L"LocalSystem";
    std::memcpy(account, system, sizeof(system));
    config().dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    config().dwStartType = SERVICE_DISABLED;
    config().dwErrorControl = SERVICE_ERROR_NORMAL;
    config().lpBinaryPathName = path;
    config().lpServiceStartName = account;
    config().lpLoadOrderGroup = reinterpret_cast<wchar_t*>(buffer.data() + 640);
    config().lpDependencies = reinterpret_cast<wchar_t*>(buffer.data() + 642);
  }
  template <typename Change> void refusal(Change change) {
    prepare();
    change(config());
    check(!disabled_service_configuration_matches(buffer, command), "Configuration refusal");
    ++configs;
  }
  void configuration_cases() {
    prepare();
    check(disabled_service_configuration_matches(buffer, command), "Bounded native config");
    ++configs;
    config().lpDependencies = nullptr;
    config().lpLoadOrderGroup = nullptr;
    check(disabled_service_configuration_matches(buffer, command), "Optional empty config");
    ++configs;
    refusal([](auto& c) { c.dwServiceType = SERVICE_WIN32_SHARE_PROCESS; });
    refusal([](auto& c) { c.dwServiceType |= SERVICE_INTERACTIVE_PROCESS; });
    refusal([](auto& c) { c.dwStartType = SERVICE_AUTO_START; });
    refusal([](auto& c) { c.dwStartType = SERVICE_DEMAND_START; });
    refusal([](auto& c) { c.dwErrorControl = SERVICE_ERROR_IGNORE; });
    refusal([](auto& c) { c.dwTagId = 1; });
    refusal([](auto& c) { c.lpServiceStartName = nullptr; });
    refusal([](auto& c) { c.lpServiceStartName[0] = L'x'; });
    refusal([](auto& c) { c.lpBinaryPathName = nullptr; });
    refusal([](auto& c) { c.lpBinaryPathName[2] = L'D'; });
    refusal([](auto& c) { c.lpLoadOrderGroup[0] = L'x'; });
    refusal([](auto& c) { c.lpDependencies[0] = L'x'; });
    refusal([](auto& c) { c.lpDependencies[1] = L'x'; });
    refusal([&](auto& c) { c.lpBinaryPathName = reinterpret_cast<wchar_t*>(buffer.data()); });
    refusal([&](auto& c) { c.lpBinaryPathName = reinterpret_cast<wchar_t*>(buffer.data() + 257); });
    refusal(
        [&](auto& c) { c.lpBinaryPathName = reinterpret_cast<wchar_t*>(buffer.data() + 8192); });
    refusal([&](auto& c) { c.lpDependencies = reinterpret_cast<wchar_t*>(buffer.data() + 8190); });
    refusal([&](auto& c) {
      c.lpServiceStartName = reinterpret_cast<wchar_t*>(buffer.data() + 8190);
      *c.lpServiceStartName = L'x';
    });
    prepare();
    check(!disabled_service_configuration_matches(std::span(buffer).first(8), command) &&
              !disabled_service_configuration_matches(std::span(buffer).subspan(1), command),
          "Short and misaligned allocation");
    configs += 2;
    const std::array<std::wstring, 6> wrong{L"",
                                            L"\"\"",
                                            L"C:\\owner.exe",
                                            std::wstring(command) + L" --arg",
                                            L"\"C:\\a\"x.exe\"",
                                            std::wstring(2049, L'x')};
    for (const auto& value : wrong) {
      check(!disabled_service_configuration_matches(buffer, value), "Invalid expected command");
      ++configs;
    }
    std::wstring embedded(command);
    embedded.insert(embedded.begin() + 4, L'\0');
    check(!disabled_service_configuration_matches(buffer, embedded), "Embedded command NUL");
    ++configs;
  }
  void descriptor_case(const std::wstring& text, bool expected) {
    check(used < descriptors.size(), "Native allocation budget");
    const auto index = used++;
    ULONG length = 0;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1,
                                                               &descriptors[index], &length) &&
              descriptors[index] && IsValidSecurityDescriptor(descriptors[index]),
          "Complete native descriptor");
    const bool value = installed_service_security_matches(descriptors[index]);
    free_attempted[index] = true;
    check(LocalFree(descriptors[index]) == nullptr, "Known native descriptor free");
    descriptors[index] = nullptr;
    ++freed;
    check(value == expected, "Service descriptor semantics");
    ++sd_cases;
  }
  void security_cases() {
    const std::wstring system = L"(A;;0x000f01ff;;;SY)", admin = L"(A;;0x000f01ff;;;BA)";
    descriptor_case(L"O:SYG:SYD:P" + system + admin, true);
    descriptor_case(L"O:SYG:SYD:P" + admin + system, true);
    for (const auto& owner : {L"O:BAG:SYD:P", L"O:SYG:BAD:P", L"O:SYG:SYD:"})
      descriptor_case(std::wstring(owner) + system + admin, false);
    descriptor_case(L"O:SYG:SYD:P" + system, false);
    descriptor_case(L"O:SYG:SYD:P" + admin, false);
    descriptor_case(L"O:SYG:SYD:P" + system + system, false);
    descriptor_case(L"O:SYG:SYD:P" + admin + admin, false);
    descriptor_case(L"O:SYG:SYD:P" + system + admin + L"(A;;RC;;;BU)", false);
    for (const auto& ace :
         {L"(A;;FA;;;BA)", L"(A;;GA;;;BA)", L"(A;;RC;;;BA)", L"(A;OI;0x000f01ff;;;BA)",
          L"(D;;0x000f01ff;;;BA)", L"(A;;0x000f01ff;;;WD)", L"(A;;0x000f01ff;;;AU)",
          L"(A;;0x000f01ff;;;S-1-5-80-1-2-3-4-5)"})
      descriptor_case(L"O:SYG:SYD:P" + system + ace, false);
    descriptor_case(L"O:SYG:SYD:NO_ACCESS_CONTROL", false);
    descriptor_case(L"O:SYG:SYD:P", false);
    check(!installed_service_security_matches(nullptr), "No descriptor");
    ++sd_cases;
  }
  void native_cases() {
    for (const auto handle : {static_cast<SC_HANDLE>(nullptr),
                              reinterpret_cast<SC_HANDLE>(static_cast<std::uintptr_t>(1))}) {
      const auto result = inspect_disabled_service(handle, command);
      check(result.error != ERROR_SUCCESS && result.queries == 1 && !result.configuration &&
                !result.sid_type && !result.security,
            "Actual invalid SCM handle query refusal");
      ++native_refusals;
    }
    // Read-only SCM connection only; no service is opened, enumerated or named.
    manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    check(manager != nullptr, "Original read-only SCM manager handle");
    const auto result = inspect_disabled_service(manager, command);
    check(result.error != ERROR_SUCCESS && result.queries == 1 && !result.configuration,
          "Actual manager handle cannot substitute for service");
    ++native_refusals;
    // Borrowed handle is still usable: original owner performs its only close.
    manager_close = true;
    check(CloseServiceHandle(manager), "Original manager closed once");
    manager = nullptr;
    const auto invalid = inspect_disabled_service(nullptr, L"");
    check(invalid.error != ERROR_SUCCESS && invalid.queries == 0, "No query for invalid command");
  }
};
} // namespace

int main() {
  static Fixture fixture;
  try {
    fixture.configuration_cases();
    fixture.security_cases();
    fixture.native_cases();
    check(fixture.used == fixture.freed && !fixture.manager, "All known fixture resources retired");
    std::cout << "Service inspection: config cases=" << fixture.configs
              << " native SD=" << fixture.sd_cases << " native refusals=" << fixture.native_refusals
              << " descriptor frees=" << fixture.freed
              << " SCM manager closed=1; actual service positive remains unverified\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1; // Preserve original uncertain fixture slots, no cleanup retry.
  }
}
