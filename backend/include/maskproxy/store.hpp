#pragma once

#include <cstdint>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <stdexcept>
#include <string>

struct sqlite3;
namespace maskproxy {
using Json = nlohmann::json;

class ApiError : public std::runtime_error {
public:
  ApiError(int status_code, std::string error_code, const std::string& message)
      : std::runtime_error(message), status(status_code), code(std::move(error_code)) {}
  int status;
  std::string code;
};

struct Session {
  Json user;
  std::string token;
};

class Store {
public:
  explicit Store(const std::string& path);
  ~Store();
  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;

  void bootstrap_admin(const std::string& email, const std::string& password);
  Json register_user(const std::string& email, const std::string& password);
  Session login(const std::string& email, const std::string& password);
  std::optional<Json> authenticate(const std::string& token);
  void logout(const std::string& token);
  Json resources(std::int64_t user_id, bool devices);
  Json create_resource(std::int64_t user_id, bool devices, const std::string& name);
  void delete_resource(std::int64_t user_id, bool devices, const std::string& id);
  Json users(int offset);
  Json set_user_enabled(std::int64_t actor_id, const std::string& id, bool enabled);

private:
  sqlite3* db_ = nullptr;
  std::mutex mutex_;
};
} // namespace maskproxy
