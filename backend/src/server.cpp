#include "maskproxy/server.hpp"

#include <charconv>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <unordered_map>

namespace maskproxy {
namespace {
using Request = httplib::Request;
using Response = httplib::Response;
using Action = std::function<Json(const Request&, Response&)>;

Json body(const Request& request) {
  if (!request.get_header_value("Content-Type").starts_with("application/json")) {
    throw ApiError(415, "unsupported_media_type", "Use application/json");
  }
  const auto value = Json::parse(request.body, nullptr, false);
  if (value.is_discarded() || !value.is_object()) {
    throw ApiError(400, "invalid_json", "Expected a JSON object");
  }
  return value;
}
std::string field(const Json& value, const char* key) {
  if (!value.contains(key) || !value[key].is_string()) {
    throw ApiError(422, "invalid_field", std::string("Expected string: ") + key);
  }
  return value[key].get<std::string>();
}
std::string session_token(const Request& request) {
  std::istringstream cookies(request.get_header_value("Cookie"));
  std::string part;
  while (std::getline(cookies, part, ';')) {
    const auto start = part.find_first_not_of(' ');
    if (start != std::string::npos && part.compare(start, 11, "mp_session=") == 0) {
      return part.substr(start + 11);
    }
  }
  return "";
}
Json require_user(Store& store, const Request& request, bool admin = false) {
  const auto user = store.authenticate(session_token(request));
  if (!user) {
    throw ApiError(401, "unauthorized", "Please sign in");
  }
  if (admin && (*user)["role"] != "admin") {
    throw ApiError(403, "forbidden", "Administrator access required");
  }
  return *user;
}
std::int64_t user_id(const Json& user) { return std::stoll(user["id"].get<std::string>()); }
void error(Response& response, int status, const std::string& code, const std::string& message) {
  response.status = status;
  response.set_content(Json({{"error", {{"code", code}, {"message", message}}}}).dump(),
                       "application/json; charset=utf-8");
}
auto endpoint(Action action) {
  return [action = std::move(action)](const Request& request, Response& response) {
    try {
      if (request.method != "GET" && request.method != "HEAD" &&
          request.get_header_value("X-Maskproxy-Request") != "1") {
        throw ApiError(403, "request_intent_required", "Missing request intent header");
      }
      const auto result = action(request, response);
      if (response.status != 204) {
        response.set_content(result.dump(), "application/json; charset=utf-8");
      }
    } catch (const ApiError& exception) {
      error(response, exception.status, exception.code, exception.what());
    } catch (const std::exception&) {
      error(response, 500, "internal_error", "Request failed; check server configuration");
    }
  };
}
class AuthLimiter {
public:
  void check(const std::string& address) {
    std::lock_guard lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(entries_, [&](const auto& entry) {
      return now - entry.second.start >= std::chrono::minutes(1);
    });
    if (!entries_.contains(address) && entries_.size() >= 4096) {
      throw ApiError(429, "rate_limited", "Too many requests; try again later");
    }
    auto [it, inserted] = entries_.try_emplace(address, Entry{now, 0});
    (void)inserted;
    if (++it->second.count > 20) {
      throw ApiError(429, "rate_limited", "Too many requests; try again in one minute");
    }
  }

private:
  struct Entry {
    std::chrono::steady_clock::time_point start;
    int count;
  };
  std::mutex mutex_;
  std::unordered_map<std::string, Entry> entries_;
};
std::string cookie(const std::string& token, bool secure, bool expire = false) {
  return "mp_session=" + token +
         "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + (expire ? "0" : "86400") +
         (secure ? "; Secure" : "");
}
} // namespace

Server::Server(Config config) : config_(std::move(config)), store_(config_.database) {
  const auto* admin_email = std::getenv("MASKPROXY_ADMIN_EMAIL");
  const auto* admin_password = std::getenv("MASKPROXY_ADMIN_PASSWORD");
  if ((admin_email != nullptr) != (admin_password != nullptr)) {
    throw std::runtime_error("Set both administrator bootstrap variables or neither");
  }
  if (admin_email && admin_password) {
    store_.bootstrap_admin(admin_email, admin_password);
  }
  http_.new_task_queue = [] { return new httplib::ThreadPool(8, 8, 128); };
  http_.set_payload_max_length(8192);
  http_.set_read_timeout(10, 0);
  http_.set_write_timeout(10, 0);
  http_.set_keep_alive_max_count(50);
  http_.set_default_headers(
      {{"X-Content-Type-Options", "nosniff"},
       {"X-Frame-Options", "DENY"},
       {"Referrer-Policy", "no-referrer"},
       {"Cache-Control", "no-store"},
       {"Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' "
        "data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"}});
  const auto limiter = std::make_shared<AuthLimiter>();
  http_.Get("/api/v1/health", endpoint([this](const Request&, Response&) {
              return Json{
                  {"status", "ok"},
                  {"version", "0.1.0"},
                  {"capabilities",
                   {{"registration", config_.registration}, {"vpn", false}, {"proxy", false}}}};
            }));
  http_.Post(
      "/api/v1/auth/register",
      endpoint([this, limiter](const Request& request, Response& response) {
        if (!config_.registration) {
          throw ApiError(403, "registration_closed", "Registration is disabled on this instance");
        }
        limiter->check(request.remote_addr);
        const auto value = body(request);
        const auto user = store_.register_user(field(value, "email"), field(value, "password"));
        response.status = 201;
        return Json{{"user", user}};
      }));
  http_.Post("/api/v1/auth/login",
             endpoint([this, limiter](const Request& request, Response& response) {
               limiter->check(request.remote_addr);
               const auto value = body(request);
               const auto session = store_.login(field(value, "email"), field(value, "password"));
               response.set_header("Set-Cookie", cookie(session.token, config_.secure_cookie));
               return Json{{"user", session.user}};
             }));
  http_.Post("/api/v1/auth/logout", endpoint([this](const Request& request, Response& response) {
               store_.logout(session_token(request));
               response.set_header("Set-Cookie", cookie("", config_.secure_cookie, true));
               response.status = 204;
               return Json();
             }));
  http_.Get("/api/v1/me", endpoint([this](const Request& request, Response&) {
              return Json{{"user", require_user(store_, request)}};
            }));

  for (const bool devices : {true, false}) {
    const std::string path = devices ? "/api/v1/devices" : "/api/v1/credentials";
    http_.Get(path, endpoint([this, devices](const Request& request, Response&) {
                const auto user = require_user(store_, request);
                return Json{{"items", store_.resources(user_id(user), devices)}};
              }));
    http_.Post(path, endpoint([this, devices](const Request& request, Response& response) {
                 const auto user = require_user(store_, request);
                 const auto result =
                     store_.create_resource(user_id(user), devices, field(body(request), "name"));
                 response.status = 201;
                 return result;
               }));
    http_.Delete(path + "/([a-f0-9]{32})",
                 endpoint([this, devices](const Request& request, Response& response) {
                   const auto user = require_user(store_, request);
                   store_.delete_resource(user_id(user), devices, request.matches[1].str());
                   response.status = 204;
                   return Json();
                 }));
  }
  http_.Get("/api/v1/admin/users", endpoint([this](const Request& request, Response&) {
              require_user(store_, request, true);
              int offset = 0;
              if (request.has_param("offset")) {
                const auto text = request.get_param_value("offset");
                const auto parsed = std::from_chars(text.data(), text.data() + text.size(), offset);
                if (parsed.ec != std::errc() || parsed.ptr != text.data() + text.size() ||
                    offset < 0) {
                  throw ApiError(422, "invalid_offset", "Offset must be a nonnegative integer");
                }
              }
              return store_.users(offset);
            }));
  http_.Patch("/api/v1/admin/users/([0-9]+)", endpoint([this](const Request& request, Response&) {
                const auto user = require_user(store_, request, true);
                const auto value = body(request);
                if (!value.contains("enabled") || !value["enabled"].is_boolean()) {
                  throw ApiError(422, "invalid_field", "Expected boolean: enabled");
                }
                return Json{
                    {"user", store_.set_user_enabled(user_id(user), request.matches[1].str(),
                                                     value["enabled"].get<bool>())}};
              }));

  if (config_.serve_web) {
    if (!std::filesystem::is_regular_file(std::filesystem::path(config_.web_root) / "index.html")) {
      throw std::runtime_error(
          "Frontend index.html not found; build the website or use --api-only");
    }
    if (!http_.set_mount_point("/", config_.web_root)) {
      throw std::runtime_error("Cannot serve web root");
    }
  }
  http_.set_error_handler([this](const Request& request, Response& response) {
    if (config_.serve_web && response.status == 404 && request.method == "GET" &&
        !request.path.starts_with("/api/") &&
        (request.path == "/" || request.path == "/login" || request.path == "/register" ||
         request.path.starts_with("/console") || request.path.starts_with("/admin"))) {
      std::ifstream index(std::filesystem::path(config_.web_root) / "index.html");
      if (index) {
        std::ostringstream content;
        content << index.rdbuf();
        response.status = 200;
        response.set_content(content.str(), "text/html; charset=utf-8");
        return;
      }
    }
    if (request.path.starts_with("/api/") &&
        response.get_header_value("Content-Type").find("application/json") == std::string::npos) {
      error(response, response.status, "http_error", "HTTP request rejected");
    }
  });
}
bool Server::run() { return http_.listen(config_.host, config_.port); }
} // namespace maskproxy
