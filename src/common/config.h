#ifndef PC_CONFIG_H
#define PC_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

#define PC_MAX_LOCALNETS 64
#define PC_MAX_PROXIES   128

typedef enum {
    PC_CHAIN_STRICT = 0,
    PC_CHAIN_DYNAMIC,
    PC_CHAIN_RANDOM
} pc_chain_type_t;

typedef enum {
    PC_PROXY_HTTP = 0,
    PC_PROXY_SOCKS4,
    PC_PROXY_SOCKS5
} pc_proxy_type_t;

typedef enum {
    PC_STATE_PLAY = 0,
    PC_STATE_DOWN,
    PC_STATE_BLOCKED,
    PC_STATE_BUSY
} pc_proxy_state_t;

typedef struct {
    pc_proxy_type_t type;
    uint32_t ip;       /* network byte order, 0 if unresolved hostname */
    char host[256];
    uint16_t port;     /* network byte order */
    char user[256];
    char pass[256];
    int has_auth;
    pc_proxy_state_t state;
} pc_proxy_t;

typedef struct {
    uint32_t in_addr;  /* network byte order */
    uint32_t in_mask;  /* network byte order */
} pc_localnet_t;

typedef struct {
    pc_chain_type_t chain_type;
    int chain_len;
    int quiet_mode;
    int proxy_dns;
    uint8_t remote_dns_subnet;
    int tcp_read_timeout_ms;
    int tcp_connect_timeout_ms;
    pc_localnet_t localnets[PC_MAX_LOCALNETS];
    size_t localnet_count;
    pc_proxy_t proxies[PC_MAX_PROXIES];
    size_t proxy_count;
} pc_config_t;

void pc_config_init_defaults(pc_config_t *cfg);
int pc_config_find_path(const wchar_t *cli_path, wchar_t *out_path, size_t out_cch);
int pc_config_load(const wchar_t *path, pc_config_t *cfg);

#endif /* PC_CONFIG_H */
