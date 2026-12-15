// Test-only deterministic libc resolver boundary. Never linked into the node.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef int (*resolver_fn)(const char*, const char*, const struct addrinfo*, struct addrinfo**);

static void event(const char* value) {
  const char* path = getenv("MASKPROXY_TEST_DNS_LOG");
  if (!path)
    return;
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd >= 0) {
    (void)write(fd, value, strlen(value));
    close(fd);
  }
}

static void delay_ms(long milliseconds) {
  struct timespec left = {milliseconds / 1000, (milliseconds % 1000) * 1000000};
  while (nanosleep(&left, &left) != 0 && errno == EINTR) {
  }
}

int getaddrinfo(const char* host, const char* service, const struct addrinfo* hints,
                struct addrinfo** result) {
  void* symbol = dlsym(RTLD_NEXT, "getaddrinfo");
  resolver_fn real = NULL;
  memcpy(&real, &symbol, sizeof(real));
  if (!real)
    return EAI_SYSTEM;
  if (getenv("MASKPROXY_TEST_NUMERIC_CONTROL") && host &&
      (!strcmp(host, "localhost") || !strcmp(host, "127.0.0.1") || !strcmp(host, "::1")) &&
      (!hints || !(hints->ai_flags & AI_NUMERICHOST))) {
    event("unbounded-control\n");
    delay_ms(20000);
  }
  if (!host || !strstr(host, ".maskproxy.test"))
    return real(host, service, hints, result);
  event("begin\n");
  if (!strcmp(host, "slow.maskproxy.test")) {
    const char* configured = getenv("MASKPROXY_TEST_DNS_DELAY_MS");
    long delay = configured ? strtol(configured, NULL, 10) : 4000;
    if (delay < 0 || delay > 20000)
      delay = 4000;
    delay_ms(delay);
  }
  if (!strcmp(host, "delayed-many.maskproxy.test"))
    delay_ms(1500);
  struct addrinfo numeric = {0};
  if (hints)
    numeric = *hints;
  numeric.ai_family = AF_INET;
  numeric.ai_flags |= AI_NUMERICHOST | AI_NUMERICSERV;
  int count = !strcmp(host, "capped.maskproxy.test")     ? 65
              : !strcmp(host, "fallback.maskproxy.test") ? 2
              : strstr(host, "many.maskproxy.test")      ? 16
                                                         : 1;
  *result = NULL;
  struct addrinfo** tail = result;
  int status = 0;
  for (int index = 0; index < count; ++index) {
    const char* address = "127.0.0.1";
    if ((!strcmp(host, "capped.maskproxy.test") && index < 64) ||
        (!strcmp(host, "fallback.maskproxy.test") && index == 0))
      address = "127.0.0.2";
    struct addrinfo* next = NULL;
    status = real(address, service, &numeric, &next);
    if (status != 0)
      break;
    *tail = next;
    while (*tail)
      tail = &(*tail)->ai_next;
  }
  if (status != 0) {
    freeaddrinfo(*result);
    *result = NULL;
  }
  event("end\n");
  return status;
}
