#ifndef PC_FAKE_DNS_H
#define PC_FAKE_DNS_H

#include <stddef.h>
#include <stdint.h>

void pc_fake_dns_init(uint8_t subnet_octet);
void pc_fake_dns_cleanup(void);

uint32_t pc_fake_dns_alloc(const char *hostname);
int pc_fake_dns_lookup(uint32_t ip_net, char *out_host, size_t out_len);
int pc_fake_dns_is_subnet(uint32_t ip_net);

void pc_fake_dns_track_addrinfo(void *ptr);
int pc_fake_dns_try_free_addrinfo(void *ptr);

#endif /* PC_FAKE_DNS_H */
