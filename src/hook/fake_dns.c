#include "fake_dns.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>

#define PC_MAX_DNS_ENTRIES 4096
#define PC_MAX_TRACKED_AI  4096

typedef struct {
    char host[256];
    uint32_t ip_net;
} dns_entry_t;

static CRITICAL_SECTION g_dns_cs;
static volatile LONG g_dns_init = 0;
static uint8_t g_subnet = 224;
static uint32_t g_next_host_offset = 1;
static dns_entry_t g_entries[PC_MAX_DNS_ENTRIES];
static size_t g_entry_count = 0;

static void *g_tracked_ai[PC_MAX_TRACKED_AI];
static size_t g_tracked_count = 0;

void pc_fake_dns_init(uint8_t subnet_octet) {
    g_subnet = subnet_octet ? subnet_octet : 224;
    if (InterlockedCompareExchange(&g_dns_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_dns_cs);
    }
}

void pc_fake_dns_cleanup(void) {
    if (InterlockedCompareExchange(&g_dns_init, 0, 1) == 1) {
        DeleteCriticalSection(&g_dns_cs);
    }
}

uint32_t pc_fake_dns_alloc(const char *hostname) {
    if (!hostname || !hostname[0]) {
        return 0;
    }

    EnterCriticalSection(&g_dns_cs);

    for (size_t i = 0; i < g_entry_count; i++) {
        if (_stricmp(g_entries[i].host, hostname) == 0) {
            uint32_t ip = g_entries[i].ip_net;
            LeaveCriticalSection(&g_dns_cs);
            return ip;
        }
    }

    if (g_entry_count >= PC_MAX_DNS_ENTRIES) {
        LeaveCriticalSection(&g_dns_cs);
        return 0;
    }

    if (g_next_host_offset >= 0x00FFFFFEu) {
        g_next_host_offset = 1;
    }

    uint32_t ip_host = ((uint32_t)g_subnet << 24) | (g_next_host_offset & 0x00FFFFFFu);
    g_next_host_offset++;
    uint32_t ip_net = htonl(ip_host);

    dns_entry_t *e = &g_entries[g_entry_count++];
    strncpy(e->host, hostname, sizeof(e->host) - 1);
    e->host[sizeof(e->host) - 1] = '\0';
    e->ip_net = ip_net;

    LeaveCriticalSection(&g_dns_cs);
    return ip_net;
}

int pc_fake_dns_lookup(uint32_t ip_net, char *out_host, size_t out_len) {
    EnterCriticalSection(&g_dns_cs);
    for (size_t i = 0; i < g_entry_count; i++) {
        if (g_entries[i].ip_net == ip_net) {
            strncpy(out_host, g_entries[i].host, out_len - 1);
            out_host[out_len - 1] = '\0';
            LeaveCriticalSection(&g_dns_cs);
            return 1;
        }
    }
    LeaveCriticalSection(&g_dns_cs);
    return 0;
}

int pc_fake_dns_is_subnet(uint32_t ip_net) {
    uint32_t ip_host = ntohl(ip_net);
    return ((ip_host >> 24) & 0xFFu) == g_subnet;
}

void pc_fake_dns_track_addrinfo(void *ptr) {
    if (!ptr) {
        return;
    }
    EnterCriticalSection(&g_dns_cs);
    if (g_tracked_count < PC_MAX_TRACKED_AI) {
        g_tracked_ai[g_tracked_count++] = ptr;
    }
    LeaveCriticalSection(&g_dns_cs);
}

int pc_fake_dns_try_free_addrinfo(void *ptr) {
    if (!ptr) {
        return 0;
    }
    int found = 0;
    EnterCriticalSection(&g_dns_cs);
    for (size_t i = 0; i < g_tracked_count; i++) {
        if (g_tracked_ai[i] == ptr) {
            g_tracked_ai[i] = g_tracked_ai[--g_tracked_count];
            found = 1;
            break;
        }
    }
    LeaveCriticalSection(&g_dns_cs);

    if (!found) {
        return 0;
    }

    ADDRINFOA *ai = (ADDRINFOA *)ptr;
    while (ai) {
        ADDRINFOA *next = ai->ai_next;
        if (ai->ai_addr) {
            free(ai->ai_addr);
        }
        if (ai->ai_canonname) {
            free(ai->ai_canonname);
        }
        free(ai);
        ai = next;
    }
    return 1;
}
