#pragma once

#include "maskproxy/store.hpp"
#include <httplib.h>
#include <string>

namespace maskproxy {
struct Config {
  std::string host = "127.0.0.1";
  int port = 8080;
  std::string database = "data/maskproxy.db";
  std::string web_root = "web/dist";
  bool secure_cookie = false;
  bool registration = true;
  bool serve_web = true;
};
class Server {
public:
  explicit Server(Config config);
  bool run();

private:
  Config config_;
  Store store_;
  httplib::Server http_;
};
} // namespace maskproxy
