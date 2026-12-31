#pragma once

#include <netinet/in.h>

// ZapretTV: resolve A records over TCP DNS (1.1.1.1 / 8.8.8.8).
// ISP DNS poisons blocked domains over UDP/53, and UDP/53 to public resolvers
// is hijacked as well; TCP/53 works.
// Returns number of IPv4 addresses written to out (0 on failure).
int zapret_dns_resolve_a(const char *host, struct in_addr *out, int maxout);

// Probe TCP connect to all candidate addresses in parallel (happy-eyeballs style)
// and return the index of the first reachable one, or -1 if none is reachable.
int zapret_pick_reachable(const struct in_addr *ips, int count, uint16_t port, int timeout_ms);
