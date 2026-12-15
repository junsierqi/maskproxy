#include "maskproxy/proxy_node.hpp"

#include "maskproxy/crypto.hpp"
#include "maskproxy/proxy_address.hpp"
#include "maskproxy/proxy_resolver.hpp"
#include <httplib.h>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <csignal>
#include <fstream>
#include <iostream>
#include <memory>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

namespace maskproxy {
namespace {
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
static_assert(std::atomic<bool>::is_always_lock_free);
std::atomic<bool> stopping{false};
void stop_handler(int) { stopping.store(true, std::memory_order_relaxed); }

class Socket {
public:
  explicit Socket(int fd = -1) : fd_(fd) {}
  ~Socket() {
    if (fd_ >= 0)
      ::close(fd_);
  }
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  Socket(Socket&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
  int get() const { return fd_; }

private:
  int fd_;
};

struct Config {
  std::string host;
  int port;
  std::string control;
  std::string token;
  bool allow_private;
  std::string endpoint;
  std::string transport;
  bool proxy_protocol;
};

bool valid_control_origin(const std::string& url) {
  static const std::regex origin(
      R"(^http://(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?/?$)");
  std::smatch match;
  if (url.size() > 128 || !std::regex_match(url, match, origin))
    return false;
  return !match[2].matched || (std::stoi(match[2]) >= 1 && std::stoi(match[2]) <= 65535);
}

bool wait_socket(int fd, short events, int timeout) {
  pollfd item{fd, events, 0};
  return ::poll(&item, 1, timeout) > 0 && (item.revents & events) != 0;
}

void send_all(int fd, std::string_view value) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  while (!value.empty()) {
    if (stopping || Clock::now() > deadline || !wait_socket(fd, POLLOUT, 100)) {
      if (!stopping && Clock::now() <= deadline)
        continue;
      throw std::runtime_error("Send timeout");
    }
    auto count = ::send(fd, value.data(), value.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    if (count < 0 && (errno == EAGAIN || errno == EINTR))
      continue;
    if (count <= 0)
      throw std::runtime_error("Send failed");
    value.remove_prefix(static_cast<std::size_t>(count));
  }
}

std::string receive(int fd, std::size_t size) {
  std::string result(size, '\0');
  std::size_t used = 0;
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  while (used < size) {
    if (stopping || Clock::now() > deadline)
      throw std::runtime_error("Handshake timeout");
    if (!wait_socket(fd, POLLIN, 100))
      continue;
    auto count = ::recv(fd, result.data() + used, size - used, MSG_DONTWAIT);
    if (count < 0 && (errno == EAGAIN || errno == EINTR))
      continue;
    if (count <= 0)
      throw std::runtime_error("Handshake closed");
    used += static_cast<std::size_t>(count);
  }
  return result;
}

class Control {
public:
  explicit Control(const Config& config, std::string source = {})
      : client_(config.control), source_(std::move(source)) {
    if (!client_.is_valid())
      throw std::runtime_error("Invalid control URL");
    // Explicit numeric map makes pinned httplib pass AI_NUMERICHOST.
    client_.set_direct_hostname_addr_map(
        {{"localhost", "127.0.0.1"}, {"127.0.0.1", "127.0.0.1"}, {"::1", "::1"}});
    client_.set_connection_timeout(2);
    client_.set_read_timeout(2);
    client_.set_write_timeout(2);
    client_.set_max_timeout(std::chrono::seconds(2));
    client_.set_follow_location(false);
    client_.set_default_headers(
        {{"Authorization", "Bearer " + config.token}, {"X-Maskproxy-Request", "1"}});
  }
  ~Control() {
    if (!session_.empty()) {
      try {
        call("close", {{"credential_id", credential_}, {"session_id", session_}});
      } catch (const std::exception&) {
        // A lost release is reclaimed by the bounded server-side lease.
      }
    }
  }
  Json call(std::string_view action, const Json& data) {
    constexpr std::size_t limit = 64 * 1024;
    const auto deadline = Clock::now() + std::chrono::seconds(2);
    std::string body;
    httplib::Request request;
    request.method = "POST";
    request.path = "/api/v1/internal/proxy/" + std::string(action);
    request.headers.emplace("Content-Type", "application/json");
    request.body = data.dump();
    request.response_handler = [deadline](const httplib::Response& response) {
      if (stopping || Clock::now() >= deadline)
        return false;
      if (!response.has_header("Content-Length"))
        return true;
      const auto text = response.get_header_value("Content-Length");
      std::uint64_t length = 0;
      const auto parsed = std::from_chars(text.data(), text.data() + text.size(), length);
      return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && length <= limit;
    };
    request.content_receiver = [&body, deadline](const char* data, std::size_t size, std::uint64_t,
                                                 std::uint64_t) {
      if (stopping || Clock::now() >= deadline || size > limit - body.size())
        return false;
      body.append(data, size);
      return true;
    };
    auto response = client_.send(request);
    if (!response)
      throw std::runtime_error("Control unavailable");
    if (response->status == 429)
      return Json{{"retry", true}};
    if (response->status != 200)
      throw std::runtime_error("Control denied");
    return Json::parse(body);
  }
  std::string authenticate(const std::string& username, const std::string& password) {
    if (source_.empty())
      throw std::runtime_error("Missing socket source identity");
    auto result =
        call("auth", {{"username", username}, {"password", password}, {"source_ip", source_}});
    credential_ = result.at("credential_id");
    session_ = result.at("session_id");
    return credential_;
  }
  void check(const std::string& credential, bool finishing = false) {
    if (!call("check",
              {{"credential_id", credential}, {"session_id", session_}, {"finishing", finishing}})
             .value("active", false))
      throw std::runtime_error("Inactive credential");
  }
  Json debit(const std::string& credential, bool upload, std::size_t size) {
    const Json data{{"credential_id", credential},
                    {"session_id", session_},
                    {"event_id", crypto::random_hex(32)},
                    {"direction", upload ? "upload" : "download"},
                    {"bytes", size}};
    const auto deadline = Clock::now() + std::chrono::seconds(6);
    while (!stopping && Clock::now() < deadline) {
      auto result = call("debit", data);
      if (!result.value("retry", false))
        return result;
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    throw std::runtime_error("Rate queue timeout");
  }

private:
  httplib::Client client_;
  std::string source_;
  std::string credential_;
  std::string session_;
};

std::string source_address(int fd, bool proxy_protocol) {
  sockaddr_in peer{};
  socklen_t size = sizeof(peer);
  if (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size) != 0 ||
      peer.sin_family != AF_INET)
    throw std::runtime_error("Invalid socket source");
  std::array<char, INET_ADDRSTRLEN> address{};
  if (!::inet_ntop(AF_INET, &peer.sin_addr, address.data(), address.size()))
    throw std::runtime_error("Invalid source address");
  if (!proxy_protocol)
    return address.data();
  if ((ntohl(peer.sin_addr.s_addr) >> 24) != 127)
    throw std::runtime_error("PROXY header requires trusted loopback ingress");
  std::string line;
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  while (line.size() < 108 && !line.ends_with("\r\n")) {
    if (Clock::now() > deadline)
      throw std::runtime_error("PROXY header timeout");
    line += receive(fd, 1);
  }
  std::istringstream input(line);
  std::string marker, family, source, destination, extra;
  int source_port = 0, destination_port = 0;
  if (!line.ends_with("\r\n") ||
      !(input >> marker >> family >> source >> destination >> source_port >> destination_port) ||
      (input >> extra) || marker != "PROXY" || (family != "TCP4" && family != "TCP6") ||
      source_port < 1 || source_port > 65535 || destination_port < 1 || destination_port > 65535)
    throw std::runtime_error("Invalid PROXY header");
  std::array<unsigned char, 16> parsed{};
  const auto af = family == "TCP4" ? AF_INET : AF_INET6;
  if (::inet_pton(af, source.c_str(), parsed.data()) != 1 ||
      ::inet_pton(af, destination.c_str(), parsed.data()) != 1)
    throw std::runtime_error("Invalid PROXY IP address");
  return source;
}

bool public_address(const sockaddr* address) {
  if (address->sa_family == AF_INET) {
    return allowed_ipv4_target(
        ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr));
  }
  if (address->sa_family == AF_INET6) {
    const auto& ip = reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr;
    // Only global unicast; excludes mapped IPv4, loopback, link-local and ULA.
    return (ip.s6_addr[0] & 0xe0) == 0x20 && !(ip.s6_addr[0] == 0x20 && ip.s6_addr[1] == 1 &&
                                               ip.s6_addr[2] == 0x0d && ip.s6_addr[3] == 0xb8);
  }
  return false;
}

Socket connect_target(const std::string& host, int port, bool allow_private) {
  const auto deadline = Clock::now() + std::chrono::seconds(3);
  const auto addresses = resolve_proxy_target(host, port, deadline, stopping);
  for (const auto& entry : addresses) {
    if (stopping || Clock::now() >= deadline)
      break;
    const auto* address = reinterpret_cast<const sockaddr*>(&entry.address);
    if (!allow_private && !public_address(address))
      continue;
    Socket target(::socket(address->sa_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (target.get() < 0)
      continue;
    int result = ::connect(target.get(), address, entry.length);
    if (result != 0 && errno != EINPROGRESS)
      continue;
    bool writable = result == 0;
    while (!writable && !stopping && Clock::now() < deadline) {
      const auto left =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
      pollfd pending{target.get(), POLLOUT, 0};
      const int ready =
          ::poll(&pending, 1, static_cast<int>(std::clamp<std::int64_t>(left.count(), 1, 100)));
      if (ready < 0 && errno != EINTR)
        break;
      if (ready > 0 && (pending.revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) {
        writable = (pending.revents & POLLOUT) != 0;
        break;
      }
    }
    if (stopping || Clock::now() >= deadline)
      break;
    if (!writable)
      continue;
    int error = 0;
    socklen_t size = sizeof(error);
    if (::getsockopt(target.get(), SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0)
      continue;
    return target;
  }
  throw std::runtime_error("Destination refused prohibited or timed out");
}

std::string decode_basic(std::string_view text) {
  constexpr std::string_view alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (text.empty() || text.size() > 512 || text.size() % 4 != 0)
    throw std::runtime_error("Invalid Basic encoding");
  std::string result;
  unsigned buffer = 0;
  int bits = 0;
  bool padding = false;
  for (char item : text) {
    if (item == '=') {
      padding = true;
      continue;
    }
    auto value = alphabet.find(item);
    if (padding || value == std::string_view::npos)
      throw std::runtime_error("Invalid Basic encoding");
    buffer = (buffer << 6) | static_cast<unsigned>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      result.push_back(static_cast<char>((buffer >> bits) & 255));
    }
  }
  return result;
}

struct Handshake {
  std::string credential;
  std::string host;
  int port;
  bool socks;
};

Handshake http_handshake(int fd, Control& control) {
  std::string header;
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  while (header.size() < 8192 && !header.ends_with("\r\n\r\n")) {
    if (Clock::now() > deadline)
      throw std::runtime_error("Header timeout");
    header += receive(fd, 1);
  }
  if (!header.ends_with("\r\n\r\n"))
    throw std::runtime_error("Header too large");
  std::istringstream lines(header);
  std::string line, method, authority, version, extra;
  std::getline(lines, line);
  std::istringstream first(line);
  first >> method >> authority >> version;
  if (method != "CONNECT" || version != "HTTP/1.1" || (first >> extra)) {
    send_all(fd, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
    throw std::runtime_error("Only CONNECT supported");
  }
  std::string auth;
  while (std::getline(lines, line) && line != "\r") {
    auto colon = line.find(':');
    if (colon == std::string::npos)
      throw std::runtime_error("Invalid header");
    auto name = line.substr(0, colon);
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (name != "proxy-authorization")
      continue;
    if (!auth.empty())
      throw std::runtime_error("Duplicate authorization");
    auto begin = line.find_first_not_of(" \t", colon + 1);
    auth = begin == std::string::npos ? "" : line.substr(begin);
    if (!auth.empty() && auth.back() == '\r')
      auth.pop_back();
  }
  std::string credential;
  try {
    if (!auth.starts_with("Basic "))
      throw std::runtime_error("Basic credentials required");
    const auto decoded = decode_basic(std::string_view(auth).substr(6));
    auto colon = decoded.find(':');
    if (colon == std::string::npos)
      throw std::runtime_error("Invalid credentials");
    credential = control.authenticate(decoded.substr(0, colon), decoded.substr(colon + 1));
  } catch (...) {
    send_all(fd, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic "
                 "realm=\"MaskProxy\"\r\nConnection: close\r\n\r\n");
    throw;
  }
  auto colon = authority.rfind(':');
  if (colon == std::string::npos)
    throw std::runtime_error("Port required");
  auto host = authority.substr(0, colon);
  if (host.starts_with('[') && host.ends_with(']'))
    host = host.substr(1, host.size() - 2);
  auto port_text = authority.substr(colon + 1);
  if (port_text.empty() || port_text.size() > 5 ||
      port_text.find_first_not_of("0123456789") != std::string::npos)
    throw std::runtime_error("Invalid port");
  return {credential, host, std::stoi(port_text), false};
}

unsigned byte(char value) { return static_cast<unsigned char>(value); }

Handshake socks_handshake(int fd, Control& control) {
  auto greeting = receive(fd, 2);
  if (byte(greeting[0]) != 5 || byte(greeting[1]) == 0)
    throw std::runtime_error("Invalid SOCKS greeting");
  auto methods = receive(fd, byte(greeting[1]));
  if (methods.find('\x02') == std::string::npos) {
    send_all(fd, std::string("\x05\xff", 2));
    throw std::runtime_error("SOCKS authentication required");
  }
  send_all(fd, std::string("\x05\x02", 2));
  auto login = receive(fd, 2);
  if (byte(login[0]) != 1 || byte(login[1]) == 0)
    throw std::runtime_error("Invalid SOCKS login");
  auto username = receive(fd, byte(login[1]));
  auto length = byte(receive(fd, 1)[0]);
  auto password = receive(fd, length);
  std::string credential;
  try {
    credential = control.authenticate(username, password);
  } catch (...) {
    send_all(fd, std::string("\x01\x01", 2));
    throw;
  }
  send_all(fd, std::string("\x01\x00", 2));
  auto command = receive(fd, 4);
  if (byte(command[0]) != 5 || byte(command[1]) != 1 || byte(command[2]) != 0) {
    send_all(fd, std::string("\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00", 10));
    throw std::runtime_error("Only SOCKS TCP CONNECT supported");
  }
  std::string host;
  if (byte(command[3]) == 3)
    host = receive(fd, byte(receive(fd, 1)[0]));
  else if (byte(command[3]) == 1 || byte(command[3]) == 4) {
    const bool ipv6 = byte(command[3]) == 4;
    auto address = receive(fd, ipv6 ? 16 : 4);
    std::array<char, INET6_ADDRSTRLEN> output{};
    if (!::inet_ntop(ipv6 ? AF_INET6 : AF_INET, address.data(), output.data(), output.size()))
      throw std::runtime_error("Invalid IP");
    host = output.data();
  } else
    throw std::runtime_error("Unsupported address type");
  auto port = receive(fd, 2);
  return {credential, host, static_cast<int>(byte(port[0]) * 256 + byte(port[1])), true};
}

void relay(int client, int target, Control& control, const std::string& credential) {
  std::array<char, 16384> buffer{};
  std::array<pollfd, 2> sockets{{{client, POLLIN, 0}, {target, POLLIN, 0}}};
  auto last_activity = Clock::now();
  auto last_check = last_activity;
  const auto deadline = last_activity + std::chrono::hours(1);
  while (!stopping && Clock::now() < deadline) {
    if (Clock::now() - last_check >= std::chrono::seconds(1)) {
      control.check(credential);
      last_check = Clock::now();
    }
    if (Clock::now() - last_activity > std::chrono::seconds(60))
      return;
    if (::poll(sockets.data(), sockets.size(), 100) < 0) {
      if (errno == EINTR)
        continue;
      return;
    }
    for (std::size_t i = 0; i < sockets.size(); ++i) {
      if (sockets[i].fd < 0 || !(sockets[i].revents & (POLLIN | POLLHUP | POLLERR)))
        continue;
      auto count = ::recv(sockets[i].fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
      if (count < 0 && (errno == EAGAIN || errno == EINTR))
        continue;
      const int destination = i == 0 ? target : client;
      if (count <= 0) {
        ::shutdown(destination, SHUT_WR);
        sockets[i].fd = -1;
        if (sockets[0].fd < 0 && sockets[1].fd < 0)
          return;
        continue;
      }
      auto budget = control.debit(credential, i == 0, static_cast<std::size_t>(count));
      const auto accepted = budget.at("accepted_bytes").get<std::size_t>();
      const auto delay = budget.at("wait_ms").get<int>();
      if (accepted == 0 || accepted > static_cast<std::size_t>(count) || delay < 0 || delay > 5000)
        throw std::runtime_error("Invalid budget grant");
      const auto wake = Clock::now() + std::chrono::milliseconds(delay);
      while (!stopping && Clock::now() < wake)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      control.check(credential, true);
      send_all(destination, std::string_view(buffer.data(), accepted));
      last_activity = Clock::now();
      if (budget.at("exhausted").get<bool>())
        return;
    }
  }
}

void serve(Socket client, const Config& config) {
  try {
    Control control(config, source_address(client.get(), config.proxy_protocol));
    if (!wait_socket(client.get(), POLLIN, 5000))
      return;
    char first = 0;
    if (::recv(client.get(), &first, 1, MSG_PEEK) != 1)
      return;
    auto handshake = byte(first) == 5 ? socks_handshake(client.get(), control)
                                      : http_handshake(client.get(), control);
    Socket target = connect_target(handshake.host, handshake.port, config.allow_private);
    if (handshake.socks)
      send_all(client.get(), std::string("\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00", 10));
    else
      send_all(client.get(), "HTTP/1.1 200 Connection Established\r\n\r\n");
    relay(client.get(), target.get(), control, handshake.credential);
  } catch (const std::exception&) {
    // Refusals close this connection. Never log supplied credentials or payloads.
  }
}
} // namespace

int run_proxy_node(const std::filesystem::path& config_path) {
  struct stat info{};
  if (::stat(config_path.c_str(), &info) != 0 || !S_ISREG(info.st_mode) ||
      (info.st_mode & 0077) != 0 || info.st_uid != ::geteuid())
    throw std::runtime_error("Configuration must be an owner-only file (chmod 600)");
  std::ifstream input(config_path);
  const auto data = Json::parse(input);
  const auto host = data.value("host", "127.0.0.1");
  const auto port = data.value("port", 1080);
  Config config{host,
                port,
                data.at("control_url"),
                data.at("node_token"),
                data.value("allow_private", false),
                data.value("endpoint", host + ":" + std::to_string(port)),
                data.value("tls_terminated", false) ? "tls_tunnel" : "loopback",
                data.value("proxy_protocol", false)};
  if (config.token.size() < 32 || config.token.size() > 512 || config.port < 1 ||
      config.port > 65535 ||
      std::any_of(config.token.begin(), config.token.end(),
                  [](unsigned char value) { return value < 33 || value > 126; }))
    throw std::runtime_error(
        "Invalid port/token/control URL; use private loopback or a TLS tunnel");
  if (!valid_control_origin(config.control))
    throw std::runtime_error("Control URL must be a loopback HTTP origin without userinfo or path");
  if (config.host != "127.0.0.1" && !data.value("tls_terminated", false))
    throw std::runtime_error("Non-loopback ingress requires explicit tls_terminated configuration");
  if ((config.transport == "tls_tunnel" || config.proxy_protocol) &&
      (config.host != "127.0.0.1" || !config.proxy_protocol))
    throw std::runtime_error("TLS ingress requires loopback and trusted PROXY v1 source headers");
  Socket listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  Control validate_control(config);
  if (listener.get() < 0)
    throw std::runtime_error("Socket failed");
  int yes = 1;
  ::setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<unsigned short>(config.port));
  if (::inet_pton(AF_INET, config.host.c_str(), &address.sin_addr) != 1 ||
      ::bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
      ::listen(listener.get(), 64) != 0)
    throw std::runtime_error("Listen failed");
  std::signal(SIGTERM, stop_handler);
  std::signal(SIGINT, stop_handler);
  std::atomic<int> workers{0};
  std::jthread heartbeat([&config](std::stop_token token) {
    Control control(config);
    while (!stopping && !token.stop_requested()) {
      try {
        control.call("heartbeat", {{"endpoint", config.endpoint}, {"transport", config.transport}});
      } catch (const std::exception&) {
        // Missing control means no fresh liveness; forwarding still checks each batch.
      }
      for (int tick = 0; tick < 20 && !stopping && !token.stop_requested(); ++tick)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  });
  std::cout << "Proxy TCP node listening on " << config.host << ':' << config.port << std::endl;
  while (!stopping) {
    if (!wait_socket(listener.get(), POLLIN, 200))
      continue;
    const int client = ::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC);
    if (client < 0)
      continue;
    if (workers.load() >= 64) {
      ::close(client);
      continue;
    }
    ++workers;
    try {
      std::thread([client, &config, &workers] {
        serve(Socket(client), config);
        --workers;
      }).detach();
    } catch (...) {
      ::close(client);
      --workers;
    }
  }
  while (workers.load() != 0)
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  return 0;
}
} // namespace maskproxy
