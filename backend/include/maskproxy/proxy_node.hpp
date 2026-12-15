#pragma once

#include <filesystem>

namespace maskproxy {
int run_proxy_node(const std::filesystem::path& config_path);
}
