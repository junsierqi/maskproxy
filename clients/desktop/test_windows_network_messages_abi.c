/* Explicit native ABI oracle only; never touches network configuration.
 * Compile against the separately pinned upstream OpenVPN 2.7.10 public header.
 * Generated header and native outputs stay in an exclusive QA build directory.
 */
/* The upstream header requires the Windows socket/architecture setup first. */
/* clang-format off */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include "openvpn-msg.h"
/* clang-format on */

#ifndef _WIN64
#error This fixture requires the native Windows-amd64 ABI.
#endif

_Static_assert(sizeof(void*) == 8 && sizeof(size_t) == 8, "amd64 pointer/size");
_Static_assert(sizeof(message_type_t) == 4 && sizeof(int) == 4, "enum/int width");
_Static_assert(sizeof(message_header_t) == 24, "header length");
_Static_assert(sizeof(route_message_t) == 328, "route length");
_Static_assert(sizeof(ack_message_t) == 32, "ack length");
_Static_assert(offsetof(route_message_t, family) == 24, "family offset");
_Static_assert(offsetof(route_message_t, prefix) == 28, "prefix offset");
_Static_assert(offsetof(route_message_t, prefix_len) == 44, "prefix length offset");
_Static_assert(offsetof(route_message_t, gateway) == 48, "gateway offset");
_Static_assert(offsetof(route_message_t, iface) == 64, "interface offset");
_Static_assert(offsetof(route_message_t, metric) == 324, "metric offset");
_Static_assert(offsetof(ack_message_t, error_number) == 24, "ack result offset");

static void print_hex(const void* data, size_t length) {
  const unsigned char* bytes = data;
  for (size_t index = 0; index < length; ++index) {
    printf("%02x", (unsigned int)bytes[index]);
  }
  putchar('\n');
}

int main(void) {
  route_message_t route;
  ack_message_t ack;
  const unsigned char prefix[16] = {0x20, 0x01, 0x0d, 0xb8};
  const unsigned char gateway[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  memset(&route, 0, sizeof(route));
  memset(&ack, 0, sizeof(ack));
  route.header.type = msg_add_route;
  route.header.size = sizeof(route);
  route.header.message_id = 0x01020304;
  route.family = AF_INET6;
  memcpy(&route.prefix, prefix, sizeof(prefix));
  route.prefix_len = 64;
  memcpy(&route.gateway, gateway, sizeof(gateway));
  route.iface.index = 123;
  route.metric = -1;
  ack.header.type = msg_acknowledgement;
  ack.header.size = sizeof(ack);
  ack.header.message_id = route.header.message_id;
  ack.error_number = 5;
  printf("{\"header\":%zu,\"route\":%zu,\"ack\":%zu,\"family\":%zu,"
         "\"prefix\":%zu,\"gateway\":%zu,\"interface\":%zu,\"metric\":%zu}\n",
         sizeof(message_header_t), sizeof(route), sizeof(ack), offsetof(route_message_t, family),
         offsetof(route_message_t, prefix), offsetof(route_message_t, gateway),
         offsetof(route_message_t, iface), offsetof(route_message_t, metric));
  print_hex(&route, sizeof(route));
  print_hex(&ack, sizeof(ack));
  return ferror(stdout) ? 1 : 0;
}
