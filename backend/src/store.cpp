#include "maskproxy/store.hpp"
#include "maskproxy/crypto.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <sqlite3.h>

namespace maskproxy {
namespace {
std::int64_t now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}
void exec(sqlite3* db, const char* sql) {
  if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
    throw std::runtime_error("Database operation failed");
  }
}
class Statement {
public:
  Statement(sqlite3* db, const std::string& sql) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt_, nullptr) != SQLITE_OK) {
      throw std::runtime_error("Cannot prepare database operation");
    }
  }
  ~Statement() { sqlite3_finalize(stmt_); }
  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;
  Statement& bind(int index, const std::string& value) {
    if (sqlite3_bind_text(stmt_, index, value.c_str(), static_cast<int>(value.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK) {
      throw std::runtime_error("Cannot bind database value");
    }
    return *this;
  }
  Statement& bind(int index, std::int64_t value) {
    if (sqlite3_bind_int64(stmt_, index, value) != SQLITE_OK) {
      throw std::runtime_error("Cannot bind database value");
    }
    return *this;
  }
  bool row() {
    const int result = sqlite3_step(stmt_);
    if (result == SQLITE_ROW) {
      return true;
    }
    if (result != SQLITE_DONE) {
      if ((result & 0xff) == SQLITE_CONSTRAINT) {
        throw ApiError(409, "conflict", "An account with this email already exists");
      }
      throw std::runtime_error("Database operation failed");
    }
    return false;
  }
  std::string text(int column) const {
    const auto* value = sqlite3_column_text(stmt_, column);
    return value ? reinterpret_cast<const char*>(value) : "";
  }
  std::int64_t number(int column) const { return sqlite3_column_int64(stmt_, column); }

private:
  sqlite3_stmt* stmt_ = nullptr;
};
class Transaction {
public:
  explicit Transaction(sqlite3* db) : db_(db) { exec(db_, "BEGIN IMMEDIATE"); }
  ~Transaction() {
    if (!committed_) {
      sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
  }
  void commit() {
    exec(db_, "COMMIT");
    committed_ = true;
  }

private:
  sqlite3* db_;
  bool committed_ = false;
};
Json user_json(const Statement& row) {
  return {{"id", std::to_string(row.number(0))},
          {"email", row.text(1)},
          {"role", row.text(2)},
          {"enabled", row.number(3) != 0},
          {"created_at", row.number(4)}};
}
std::string normalize_email(std::string email) {
  if (email.size() < 3 || email.size() > 254 || email.front() == '@' || email.back() == '@' ||
      std::count(email.begin(), email.end(), '@') != 1 ||
      std::any_of(email.begin(), email.end(),
                  [](unsigned char c) { return c <= 32 || c >= 127; })) {
    throw ApiError(422, "invalid_email", "Enter a valid ASCII email address");
  }
  std::transform(email.begin(), email.end(), email.begin(), [](unsigned char c) {
    return static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
  });
  return email;
}
void validate_password(const std::string& password) {
  if (password.size() < 12 || password.size() > 128) {
    throw ApiError(422, "invalid_password", "Password must contain 12 to 128 bytes");
  }
}
std::string table_name(bool devices) { return devices ? "devices" : "credentials"; }
} // namespace

Store::Store(const std::string& path) {
  const auto parent = std::filesystem::path(path).parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent);
  }
  if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
    sqlite3_close(db_);
    db_ = nullptr;
    throw std::runtime_error("Cannot open database");
  }
  try {
    sqlite3_busy_timeout(db_, 5000);
    exec(db_, "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;");
    Statement version(db_, "PRAGMA user_version");
    version.row();
    if (version.number(0) > 1) {
      throw std::runtime_error("Database schema is newer than this application");
    }
    if (version.number(0) == 0) {
      Transaction tx(db_);
      exec(db_, R"SQL(
        CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','admin')),
          enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL);
        CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL
          REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
        CREATE INDEX sessions_user ON sessions(user_id);
        CREATE TABLE devices(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL
          REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, created_at INTEGER NOT NULL);
        CREATE INDEX devices_user ON devices(user_id);
        CREATE TABLE credentials(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL
          REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL,
          username TEXT NOT NULL UNIQUE, secret_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
        CREATE INDEX credentials_user ON credentials(user_id);
        PRAGMA user_version=1;
      )SQL");
      tx.commit();
    }
  } catch (...) {
    sqlite3_close(db_);
    db_ = nullptr;
    throw;
  }
}
Store::~Store() { sqlite3_close(db_); }

void Store::bootstrap_admin(const std::string& raw_email, const std::string& password) {
  const auto email = normalize_email(raw_email);
  validate_password(password);
  const auto hash = crypto::hash_password(password);
  std::lock_guard lock(mutex_);
  Statement existing(db_, "SELECT role,enabled FROM users WHERE email=?");
  existing.bind(1, email);
  if (existing.row()) {
    if (existing.text(0) != "admin" || existing.number(1) != 1) {
      throw std::runtime_error("Bootstrap account exists but is not an active administrator");
    }
    return;
  }
  Statement insert(db_,
                   "INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,'admin',?)");
  insert.bind(1, email).bind(2, hash).bind(3, now()).row();
}

Json Store::register_user(const std::string& raw_email, const std::string& password) {
  const auto email = normalize_email(raw_email);
  validate_password(password);
  const auto hash = crypto::hash_password(password);
  std::lock_guard lock(mutex_);
  Statement insert(db_,
                   "INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,'user',?)");
  insert.bind(1, email).bind(2, hash).bind(3, now()).row();
  Statement select(
      db_, "SELECT id,email,role,enabled,created_at FROM users WHERE id=last_insert_rowid()");
  select.row();
  return user_json(select);
}

Session Store::login(const std::string& raw_email, const std::string& password) {
  const auto email = normalize_email(raw_email);
  validate_password(password);
  std::string password_hash;
  std::int64_t id = 0;
  {
    std::lock_guard lock(mutex_);
    Statement user(db_, "SELECT id,password_hash FROM users WHERE email=? AND enabled=1");
    user.bind(1, email);
    if (user.row()) {
      id = user.number(0);
      password_hash = user.text(1);
    }
  }
  // Equal-cost derivation also runs for unknown/disabled accounts.
  const std::string dummy =
      "pbkdf2-sha256$600000$00000000000000000000000000000000$" + std::string(64, '0');
  const bool valid = crypto::verify_password(password, id ? password_hash : dummy);
  if (!valid || !id) {
    throw ApiError(401, "invalid_credentials", "Email or password is incorrect");
  }
  const auto token = crypto::random_hex(32);
  std::lock_guard lock(mutex_);
  Statement user(db_, "SELECT id,email,role,enabled,created_at FROM users WHERE id=? AND enabled=1 "
                      "AND password_hash=?");
  user.bind(1, id).bind(2, password_hash);
  if (!user.row()) {
    throw ApiError(401, "invalid_credentials", "Email or password is incorrect");
  }
  Statement cleanup(
      db_, "DELETE FROM sessions WHERE expires_at<=? OR (user_id=? AND token_hash NOT IN (SELECT "
           "token_hash FROM sessions WHERE user_id=? ORDER BY expires_at DESC LIMIT 9))");
  cleanup.bind(1, now()).bind(2, id).bind(3, id).row();
  Statement session(db_, "INSERT INTO sessions VALUES(?,?,?)");
  session.bind(1, crypto::sha256(token)).bind(2, id).bind(3, now() + 86400).row();
  return {user_json(user), token};
}

std::optional<Json> Store::authenticate(const std::string& token) {
  if (token.size() != 64) {
    return std::nullopt;
  }
  std::lock_guard lock(mutex_);
  Statement user(db_,
                 "SELECT u.id,u.email,u.role,u.enabled,u.created_at FROM users u JOIN sessions s "
                 "ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>? AND u.enabled=1");
  user.bind(1, crypto::sha256(token)).bind(2, now());
  return user.row() ? std::optional<Json>(user_json(user)) : std::nullopt;
}
void Store::logout(const std::string& token) {
  std::lock_guard lock(mutex_);
  Statement remove(db_, "DELETE FROM sessions WHERE token_hash=?");
  remove.bind(1, crypto::sha256(token)).row();
}

Json Store::resources(std::int64_t user_id, bool devices) {
  std::lock_guard lock(mutex_);
  const auto table = table_name(devices);
  Statement select(db_, "SELECT id,name,created_at" + std::string(devices ? "" : ",username") +
                            " FROM " + table + " WHERE user_id=? ORDER BY created_at DESC,id");
  select.bind(1, user_id);
  Json items = Json::array();
  while (select.row()) {
    Json item = {{"id", select.text(0)},
                 {"name", select.text(1)},
                 {"created_at", select.number(2)},
                 {"status", "pending_engine"}};
    if (!devices) {
      item["username"] = select.text(3);
    }
    items.push_back(std::move(item));
  }
  return items;
}

Json Store::create_resource(std::int64_t user_id, bool devices, const std::string& name) {
  if (name.empty() || name.size() > 80 ||
      std::all_of(name.begin(), name.end(), [](unsigned char c) { return c <= 32; }) ||
      std::any_of(name.begin(), name.end(), [](unsigned char c) { return c < 32; })) {
    throw ApiError(422, "invalid_name",
                   "Name must contain 1 to 80 bytes without control characters");
  }
  const auto id = crypto::random_hex(16);
  const auto secret = devices ? "" : crypto::random_hex(32);
  const auto username = devices ? "" : "mp_" + crypto::random_hex(8);
  const auto timestamp = now();
  std::lock_guard lock(mutex_);
  const auto table = table_name(devices);
  Statement active(db_, "SELECT id FROM users WHERE id=? AND enabled=1");
  active.bind(1, user_id);
  if (!active.row()) {
    throw ApiError(401, "unauthorized", "Account is not active");
  }
  Statement count(db_, "SELECT count(*) FROM " + table + " WHERE user_id=?");
  count.bind(1, user_id).row();
  if (count.number(0) >= 20) {
    throw ApiError(409, "resource_limit", "Maximum 20 records per resource type");
  }
  Statement insert(db_, devices ? "INSERT INTO devices VALUES(?,?,?,?)"
                                : "INSERT INTO credentials VALUES(?,?,?,?,?,?)");
  insert.bind(1, id).bind(2, user_id).bind(3, name);
  if (devices) {
    insert.bind(4, timestamp);
  } else {
    insert.bind(4, username).bind(5, crypto::sha256(secret)).bind(6, timestamp);
  }
  insert.row();
  Json result = {
      {"id", id}, {"name", name}, {"created_at", timestamp}, {"status", "pending_engine"}};
  if (!devices) {
    result["username"] = username;
    result["secret"] = secret;
  }
  return result;
}
void Store::delete_resource(std::int64_t user_id, bool devices, const std::string& id) {
  std::lock_guard lock(mutex_);
  Statement remove(db_, "DELETE FROM " + table_name(devices) + " WHERE id=? AND user_id=?");
  remove.bind(1, id).bind(2, user_id).row();
  if (sqlite3_changes(db_) != 1) {
    throw ApiError(404, "not_found", "Record not found");
  }
}

Json Store::users(int offset) {
  std::lock_guard lock(mutex_);
  Statement select(
      db_, "SELECT id,email,role,enabled,created_at FROM users ORDER BY id LIMIT 50 OFFSET ?");
  select.bind(1, static_cast<std::int64_t>(offset));
  Json items = Json::array();
  while (select.row()) {
    items.push_back(user_json(select));
  }
  Statement count(db_, "SELECT count(*) FROM users");
  count.row();
  return {{"items", items}, {"total", count.number(0)}, {"offset", offset}, {"limit", 50}};
}
Json Store::set_user_enabled(std::int64_t actor_id, const std::string& id, bool enabled) {
  std::lock_guard lock(mutex_);
  Transaction tx(db_);
  Statement actor(db_, "SELECT id FROM users WHERE id=? AND enabled=1 AND role='admin'");
  actor.bind(1, actor_id);
  if (!actor.row()) {
    throw ApiError(403, "forbidden", "Administrator access required");
  }
  Statement target(db_,
                   "SELECT id,email,role,enabled,created_at FROM users WHERE CAST(id AS TEXT)=?");
  target.bind(1, id);
  if (!target.row()) {
    throw ApiError(404, "not_found", "User not found");
  }
  if (target.number(0) == actor_id || target.text(2) == "admin") {
    throw ApiError(409, "protected_account", "Administrator accounts cannot be disabled here");
  }
  Statement update(db_, "UPDATE users SET enabled=? WHERE CAST(id AS TEXT)=?");
  update.bind(1, static_cast<std::int64_t>(enabled)).bind(2, id).row();
  if (!enabled) {
    Statement revoke(db_, "DELETE FROM sessions WHERE CAST(user_id AS TEXT)=?");
    revoke.bind(1, id).row();
  }
  auto result = user_json(target);
  result["enabled"] = enabled;
  tx.commit();
  return result;
}
} // namespace maskproxy
