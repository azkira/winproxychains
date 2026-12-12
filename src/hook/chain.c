#include "chain.h"
#include "fake_dns.h"
#include "common/log.h"

#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_prng_seed = 0;

static uint32_t next_rand(void) {
    LONG s = InterlockedCompareExchange(&g_prng_seed, 0, 0);
    if (s == 0) {
        LONG init = (LONG)(GetTickCount64() ^ GetCurrentProcessId() ^ GetCurrentThreadId());
        if (init == 0) init = 0x12345678;
        InterlockedCompareExchange(&g_prng_seed, init, 0);
    }
    LONG prev, next;
    do {
        prev = InterlockedCompareExchange(&g_prng_seed, 0, 0);
        uint32_t x = (uint32_t)prev;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        if (x == 0) x = 1;
        next = (LONG)x;
    } while (InterlockedCompareExchange(&g_prng_seed, next, prev) != prev);
    return (uint32_t)next;
}

int pc_is_localnet(const pc_config_t *cfg, uint32_t ip_net) {
    if (pc_fake_dns_is_subnet(ip_net)) {
        return 0;
    }
    if (ip_net == 0) {
        return 1;
    }
    for (size_t i = 0; i < cfg->localnet_count; i++) {
        if ((ip_net & cfg->localnets[i].in_mask) == cfg->localnets[i].in_addr) {
            return 1;
        }
    }
    return 0;
}

static int resolve_proxy_ip(pc_proxy_t *px) {
    if (px->ip != 0) {
        return 1;
    }
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(px->host, NULL, &hints, &res) != 0 || !res) {
        return 0;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    px->ip = sin->sin_addr.s_addr;
    freeaddrinfo(res);
    return 1;
}

static int probe_proxy(pc_proxy_t *px, int timeout_ms, pfn_connect real_connect) {
    if (!resolve_proxy_ip(px)) {
        return 0;
    }
    SOCKET tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tmp == INVALID_SOCKET) {
        return 0;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = px->ip;
    addr.sin_port = px->port;

    int rc = pc_tcp_connect(tmp, (const struct sockaddr *)&addr, sizeof(addr), timeout_ms, real_connect);
    closesocket(tmp);
    return rc == 0;
}

static void format_ip_port(uint32_t ip_net, uint16_t port_net, char *out, size_t cap) {
    char ipbuf[32];
    struct in_addr in;
    in.s_addr = ip_net;
    if (!inet_ntop(AF_INET, &in, ipbuf, sizeof(ipbuf))) {
        strcpy(ipbuf, "0.0.0.0");
    }
    _snprintf(out, cap, "%s:%u", ipbuf, (unsigned)ntohs(port_net));
    out[cap - 1] = '\0';
}

static int run_hop_sequence(SOCKET s, pc_config_t *cfg,
                            pc_proxy_t **hops, size_t hop_count,
                            const char *target_host, uint32_t target_ip_net,
                            uint16_t target_port_net, pfn_connect real_connect) {
    if (hop_count == 0) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }

    for (size_t i = 0; i < hop_count; i++) {
        if (!resolve_proxy_ip(hops[i])) {
            WSASetLastError(WSAEHOSTUNREACH);
            return SOCKET_ERROR;
        }
    }

    char chain_log[1024];
    const char *prefix = (cfg->chain_type == PC_CHAIN_STRICT) ? "|S-chain|"
                       : (cfg->chain_type == PC_CHAIN_DYNAMIC) ? "|D-chain|"
                                                               : "|R-chain|";
    _snprintf(chain_log, sizeof(chain_log), "%s", prefix);

    struct sockaddr_in first_addr;
    memset(&first_addr, 0, sizeof(first_addr));
    first_addr.sin_family = AF_INET;
    first_addr.sin_addr.s_addr = hops[0]->ip;
    first_addr.sin_port = hops[0]->port;

    char seg[300];
    format_ip_port(hops[0]->ip, hops[0]->port, seg, sizeof(seg));
    strncat(chain_log, "-<>-", sizeof(chain_log) - strlen(chain_log) - 1);
    strncat(chain_log, seg, sizeof(chain_log) - strlen(chain_log) - 1);

    if (pc_tcp_connect(s, (const struct sockaddr *)&first_addr, sizeof(first_addr),
                       cfg->tcp_connect_timeout_ms, real_connect) != 0) {
        pc_log("%s-<--timeout\n", chain_log);
        return SOCKET_ERROR;
    }

    for (size_t i = 0; i < hop_count; i++) {
        const char *next_host = NULL;
        uint32_t next_ip = 0;
        uint16_t next_port = 0;

        if (i + 1 < hop_count) {
            next_ip = hops[i + 1]->ip;
            next_port = hops[i + 1]->port;
            format_ip_port(next_ip, next_port, seg, sizeof(seg));
        } else {
            next_host = target_host;
            next_ip = target_ip_net;
            next_port = target_port_net;
            if (next_host) {
                _snprintf(seg, sizeof(seg), "%s:%u", next_host, (unsigned)ntohs(next_port));
            } else {
                format_ip_port(next_ip, next_port, seg, sizeof(seg));
            }
        }

        strncat(chain_log, "-<>-", sizeof(chain_log) - strlen(chain_log) - 1);
        strncat(chain_log, seg, sizeof(chain_log) - strlen(chain_log) - 1);

        int trc = pc_tunnel_to(s, hops[i], next_host, next_ip, next_port, cfg->tcp_read_timeout_ms);
        if (trc != 0) {
            pc_log("%s-<--%s\n", chain_log, (trc == -2) ? "denied" : "timeout");
            WSASetLastError((trc == -2) ? WSAECONNREFUSED : WSAETIMEDOUT);
            return SOCKET_ERROR;
        }
    }

    pc_log("%s-<>-OK\n", chain_log);
    return 0;
}

int pc_connect_chain(SOCKET s, pc_config_t *cfg, const struct sockaddr_in *target,
                     pfn_connect real_connect) {
    if (cfg->proxy_count == 0) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }

    char host_buf[256];
    const char *target_host = NULL;
    if (pc_fake_dns_lookup(target->sin_addr.s_addr, host_buf, sizeof(host_buf))) {
        target_host = host_buf;
    }

    pc_proxy_t *hops[PC_MAX_PROXIES];
    size_t hop_count = 0;

    if (cfg->chain_type == PC_CHAIN_STRICT) {
        for (size_t i = 0; i < cfg->proxy_count; i++) {
            hops[hop_count++] = &cfg->proxies[i];
        }
        return run_hop_sequence(s, cfg, hops, hop_count, target_host,
                                target->sin_addr.s_addr, target->sin_port, real_connect);
    }

    if (cfg->chain_type == PC_CHAIN_DYNAMIC) {
        for (size_t i = 0; i < cfg->proxy_count; i++) {
            if (cfg->proxies[i].state == PC_STATE_PLAY) {
                if (probe_proxy(&cfg->proxies[i], cfg->tcp_connect_timeout_ms, real_connect)) {
                    hops[hop_count++] = &cfg->proxies[i];
                } else {
                    cfg->proxies[i].state = PC_STATE_DOWN;
                }
            }
        }
        if (hop_count == 0) {
            for (size_t i = 0; i < cfg->proxy_count; i++) {
                cfg->proxies[i].state = PC_STATE_PLAY;
            }
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        return run_hop_sequence(s, cfg, hops, hop_count, target_host,
                                target->sin_addr.s_addr, target->sin_port, real_connect);
    }

    /* PC_CHAIN_RANDOM */
    pc_proxy_t *pool[PC_MAX_PROXIES];
    size_t pool_count = 0;
    for (size_t i = 0; i < cfg->proxy_count; i++) {
        if (probe_proxy(&cfg->proxies[i], cfg->tcp_connect_timeout_ms, real_connect)) {
            pool[pool_count++] = &cfg->proxies[i];
        }
    }
    if (pool_count == 0) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }

    for (size_t i = pool_count - 1; i > 0; i--) {
        size_t j = next_rand() % (i + 1);
        pc_proxy_t *tmp = pool[i];
        pool[i] = pool[j];
        pool[j] = tmp;
    }

    size_t want = (cfg->chain_len > 0) ? (size_t)cfg->chain_len : 1;
    if (want > pool_count) {
        want = pool_count;
    }
    for (size_t i = 0; i < want; i++) {
        hops[i] = pool[i];
    }

    return run_hop_sequence(s, cfg, hops, want, target_host,
                            target->sin_addr.s_addr, target->sin_port, real_connect);
}
