#include "maskproxy/proxy_node.hpp"

#include <exception>
#include <iostream>

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "Usage: maskproxy-node /absolute/path/node.json\n";
    return 2;
  }
  try {
    return maskproxy::run_proxy_node(argv[1]);
  } catch (const std::exception& error) {
    std::cerr << "Node startup failed: " << error.what() << '\n';
    return 1;
  }
}
