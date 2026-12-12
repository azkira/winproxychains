#ifndef PC_PROXY_PROTO_H
#define PC_PROXY_PROTO_H

#include "common/config.h"
#include <winsock2.h>
#include <stdint.h>

typedef int (WSAAPI *pfn_connect)(SOCKET s, const struct sockaddr *name, int namelen);

int pc_tcp_connect(SOCKET s, const struct sockaddr *addr, int addrlen,
                   int timeout_ms, pfn_connect real_connect);

int pc_send_all(SOCKET s, const void *buf, size_t len, int timeout_ms);
int pc_recv_all(SOCKET s, void *buf, size_t len, int timeout_ms);

/*
 * Tunnels an already-connected socket `s` through `proxy` to the next hop
 * (`target_host` if non-NULL, otherwise `target_ip_net`:`target_port_net`).
 * Returns 0 on success, -1 on network/timeout error, -2 on proxy denial/auth error.
 */
int pc_tunnel_to(SOCKET s, const pc_proxy_t *proxy,
                 const char *target_host, uint32_t target_ip_net,
                 uint16_t target_port_net, int read_timeout_ms);

#endif /* PC_PROXY_PROTO_H */
