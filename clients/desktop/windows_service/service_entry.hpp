#pragma once

#include <cstdint>

namespace maskproxy::owner {

inline constexpr std::uint32_t unavailable = 50;
inline constexpr std::uint32_t invalid_start = 87;

// API substitution belongs to tests. This entry has no client-selectable executor.
template <typename Api> void run_entry(Api& api, bool valid_start) {
  if (!api.register_status() || !api.start_pending()) {
    return;
  }
  const std::uint32_t identity = valid_start ? api.identity() : invalid_start;
  // Identity admission cannot make an unimplemented network subsystem ready.
  api.stopped(identity == 0 ? unavailable : identity);
  // STOPPED releases the SCM RPC context. No further API or cleanup is allowed here.
}

} // namespace maskproxy::owner
