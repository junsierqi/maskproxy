#include "installation_image_root.hpp"

#include <array>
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
  unsigned formats = 0, native = 0;
  InstallationImageRoot fresh, impersonated;
  bool impersonation_attempted = false, revert_attempted = false, restored = false;
  HANDLE unexpected_thread = nullptr;
  void formatting() {
    const std::array<std::wstring_view, 5> paths{L"C:\\Program Files", L"D:\\Programs", L"C:\\",
                                                 L"E:\\A\\B", L"C:\\程序"};
    for (const auto path : paths) {
      std::array<wchar_t, installation_image_command_capacity> out{};
      const auto n = format_installation_image_command(path, out);
      std::wstring expected = L"\"" + std::wstring(path);
      if (path.back() != L'\\')
        expected += L'\\';
      expected += L"MaskProxy\\maskproxy-owner.exe\"";
      check(n == expected.size() && std::wstring_view(out.data(), n) == expected && out[n] == L'\0',
            "Fixed quoted command");
      ++formats;
      for (const auto capacity : {std::size_t{0}, n - 1, n}) {
        out.fill(L'!');
        check(format_installation_image_command(path, {out.data(), capacity}) == 0 &&
                  out.front() == L'!',
              "Short output must remain untouched");
        ++formats;
      }
      check(format_installation_image_command(path, {out.data(), n + 1}) == n,
            "Exact output including NUL");
      ++formats;
    }
    for (const auto path : {L"", L"C:", L"C:\\A\\..\\B", L"C:\\A\\", L"C:\\A\"B", L"C:\\A\nB",
                            L"\\\\server\\Programs", L"\\??\\C:\\Programs", L"C:/Programs",
                            L"C:\\A:stream", L"C:\\A."}) {
      std::array<wchar_t, installation_image_command_capacity> out{};
      out.fill(L'!');
      check(format_installation_image_command(path, out) == 0 && out.front() == L'!',
            "Untrusted lexical path refused");
      ++formats;
    }
    const std::wstring embedded(L"C:\\A\0B", 6);
    std::array<wchar_t, installation_image_command_capacity> out{};
    check(format_installation_image_command(embedded, out) == 0, "Embedded NUL refused");
    ++formats;
  }
  bool restore() {
    if (!impersonation_attempted)
      return true;
    if (revert_attempted)
      return restored;
    revert_attempted = true;
    if (!RevertToSelf())
      return false;
    const BOOL found = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &unexpected_thread);
    const DWORD error = GetLastError();
    restored = !found && !unexpected_thread && error == ERROR_NO_TOKEN;
    return restored;
  }
  void refusals() {
    check(!fresh.file() && !fresh.record() && fresh.command().empty(), "Fresh publication");
    check(fresh.close() && fresh.close() && fresh.closed_handles() == 0 &&
              fresh.freed_descriptors() == 0 &&
              fresh.open_existing({}) == ERROR_ALREADY_INITIALIZED &&
              fresh.state() == ImageRootState::closed,
          "Closed owner cannot reopen");
    ++native;
    impersonation_attempted = true;
    check(ImpersonateSelf(SecurityImpersonation) != FALSE, "Self impersonation");
    const auto error = impersonated.open_existing({});
    check(error == ERROR_BAD_IMPERSONATION_LEVEL &&
              impersonated.state() == ImageRootState::refused &&
              impersonated.attempted_ancestors() == 0 && !impersonated.file() &&
              !impersonated.record() && impersonated.command().empty() &&
              impersonated.hash_calls() == 0 && impersonated.bytes_read() == 0,
          "Real thread token refused before path/image acquisition");
    check(impersonated.close() && impersonated.closed_handles() == 1 &&
              impersonated.freed_descriptors() == 0 && !impersonated.folder_released(),
          "Original forbidden-token query handle retirement");
    check(restore(), "Original thread context restored/no token");
    ++native;
  }
};
} // namespace
int main() {
  Fixture fixture;
  try {
    fixture.formatting();
    fixture.refusals();
    std::cout << "image-root command cases=" << fixture.formats
              << "; native refusals=" << fixture.native
              << "; original token handles closed=1; restored_no_token=1; "
                 "no fixed directory opened/created or SYSTEM positive claim\n";
    return 0;
  } catch (const std::exception& e) {
    const bool restored = fixture.restore();
    const bool closed = fixture.impersonated.close() && fixture.fresh.close();
    std::cerr << e.what() << "; restored=" << restored << "; owners_closed=" << closed << '\n';
    return 1;
  }
}
