#include "maskproxy/server.hpp"

#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {
std::filesystem::path executable_directory(const char* argument) {
#ifdef _WIN32
  std::wstring buffer(32768, L'\0');
  const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
  if (length == 0 || length >= buffer.size()) {
    throw std::runtime_error("Cannot locate the running executable");
  }
  buffer.resize(length);
  (void)argument;
  return std::filesystem::path(buffer).parent_path();
#else
  std::error_code error;
  const auto executable = std::filesystem::read_symlink("/proc/self/exe", error);
  return error ? std::filesystem::absolute(argument).parent_path() : executable.parent_path();
#endif
}

std::string resolve_web_root(const std::string& configured, bool explicit_root,
                             const std::filesystem::path& executable_dir) {
  std::vector<std::filesystem::path> candidates{std::filesystem::absolute(configured)};
  if (!explicit_root) {
    candidates.push_back(executable_dir / "dist");
    auto directory = executable_dir;
    for (int depth = 0; depth < 6; ++depth) {
      candidates.push_back(directory / "web" / "dist");
      if (directory == directory.parent_path()) {
        break;
      }
      directory = directory.parent_path();
    }
#ifdef MASKPROXY_SOURCE_WEB_ROOT
    candidates.emplace_back(MASKPROXY_SOURCE_WEB_ROOT);
#endif
  }
  for (const auto& candidate : candidates) {
    std::error_code error;
    if (std::filesystem::is_regular_file(candidate / "index.html", error)) {
      return std::filesystem::canonical(candidate).string();
    }
  }
  throw std::runtime_error(
      "Frontend index.html not found. Build the website with npm --prefix web run build, "
      "set --web-root to the absolute build directory, or use --api-only intentionally.");
}
} // namespace

int main(int argc, char** argv) {
  try {
    maskproxy::Config config;
    bool explicit_web_root = false;
    const auto* secure = std::getenv("MASKPROXY_COOKIE_SECURE");
    config.secure_cookie = secure && std::string(secure) == "1";
    const auto* registration = std::getenv("MASKPROXY_REGISTRATION");
    config.registration = !registration || std::string(registration) != "0";
    for (int i = 1; i < argc; ++i) {
      const std::string argument(argv[i]);
      if (argument == "--help") {
        std::cout << "MaskProxy management foundation 0.1.0\n"
                     "Usage: maskproxy [--host 127.0.0.1] [--port 8080] "
                     "[--db data/maskproxy.db] [--web-root <directory>] [--api-only]\n"
                     "Default website discovery supports executable-relative web/dist.\n"
                     "VPN and proxy forwarding engines are not included in this version.\n";
        return 0;
      }
      if (argument == "--api-only") {
        config.serve_web = false;
        continue;
      }
      if (++i >= argc) {
        throw std::runtime_error("Missing argument value");
      }
      const std::string value(argv[i]);
      if (argument == "--host") {
        config.host = value;
      } else if (argument == "--db") {
        config.database = value;
      } else if (argument == "--web-root") {
        config.web_root = value;
        explicit_web_root = true;
      } else if (argument == "--port") {
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), config.port);
        if (parsed.ec != std::errc() || parsed.ptr != value.data() + value.size() ||
            config.port < 1 || config.port > 65535) {
          throw std::runtime_error("Port must be an integer between 1 and 65535");
        }
      } else {
        throw std::runtime_error("Unknown argument: " + argument);
      }
    }
    if (config.host != "127.0.0.1" && config.host != "::1" && !config.secure_cookie) {
      throw std::runtime_error(
          "Non-loopback binding requires MASKPROXY_COOKIE_SECURE=1 and a TLS reverse proxy");
    }
    if (config.serve_web) {
      config.web_root =
          resolve_web_root(config.web_root, explicit_web_root, executable_directory(argv[0]));
    }
    config.database = std::filesystem::absolute(config.database).string();
    maskproxy::Server server(config);
    std::cout << "Starting MaskProxy management API at http://" << config.host << ':' << config.port
              << "\nDatabase: " << config.database
              << "\nFrontend: " << (config.serve_web ? config.web_root : "disabled (--api-only)")
              << "\nNetwork engines: unavailable (management foundation)" << std::endl;
    if (!server.run()) {
      throw std::runtime_error("Cannot bind listening socket");
    }
    return 0;
  } catch (const std::exception& exception) {
    std::cerr << "MaskProxy startup failed: " << exception.what() << '\n';
    return 1;
  }
}
