#include "config.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int file_exists_w(const wchar_t *path) {
    if (!path || !path[0]) {
        return 0;
    }
    DWORD attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

void pc_config_init_defaults(pc_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->chain_type = PC_CHAIN_DYNAMIC;
    cfg->chain_len = 2;
    cfg->quiet_mode = 0;
    cfg->proxy_dns = 0;
    cfg->remote_dns_subnet = 224;
    cfg->tcp_read_timeout_ms = 15000;
    cfg->tcp_connect_timeout_ms = 8000;
}

int pc_config_find_path(const wchar_t *cli_path, wchar_t *out_path, size_t out_cch) {
    wchar_t candidate[MAX_PATH];

    if (cli_path && cli_path[0]) {
        if (file_exists_w(cli_path)) {
            GetFullPathNameW(cli_path, (DWORD)out_cch, out_path, NULL);
            return 1;
        }
        return 0;
    }

    DWORD env_len = GetEnvironmentVariableW(L"VIBEDCHAINS_CONF_FILE", candidate, MAX_PATH);
    if (env_len > 0 && env_len < MAX_PATH && file_exists_w(candidate)) {
        GetFullPathNameW(candidate, (DWORD)out_cch, out_path, NULL);
        return 1;
    }

    env_len = GetEnvironmentVariableW(L"PROXYCHAINS_CONF_FILE", candidate, MAX_PATH);
    if (env_len > 0 && env_len < MAX_PATH && file_exists_w(candidate)) {
        GetFullPathNameW(candidate, (DWORD)out_cch, out_path, NULL);
        return 1;
    }

    if (file_exists_w(L"vibedchains.conf")) {
        GetFullPathNameW(L"vibedchains.conf", (DWORD)out_cch, out_path, NULL);
        return 1;
    }

    if (file_exists_w(L"proxychains.conf")) {
        GetFullPathNameW(L"proxychains.conf", (DWORD)out_cch, out_path, NULL);
        return 1;
    }

    DWORD mod_len = GetModuleFileNameW(NULL, candidate, MAX_PATH);
    if (mod_len > 0 && mod_len < MAX_PATH) {
        wchar_t *slash = wcsrchr(candidate, L'\\');
        if (slash) {
            *(slash + 1) = L'\0';
            wchar_t exe_dir[MAX_PATH];
            wcscpy(exe_dir, candidate);

            _snwprintf(candidate, MAX_PATH, L"%svibedchains.conf", exe_dir);
            candidate[MAX_PATH - 1] = L'\0';
            if (file_exists_w(candidate)) {
                wcsncpy(out_path, candidate, out_cch - 1);
                out_path[out_cch - 1] = L'\0';
                return 1;
            }

            _snwprintf(candidate, MAX_PATH, L"%sproxychains.conf", exe_dir);
            candidate[MAX_PATH - 1] = L'\0';
            if (file_exists_w(candidate)) {
                wcsncpy(out_path, candidate, out_cch - 1);
                out_path[out_cch - 1] = L'\0';
                return 1;
            }
        }
    }

    wchar_t home[MAX_PATH];
    env_len = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
    if (env_len > 0 && env_len < MAX_PATH) {
        _snwprintf(candidate, MAX_PATH, L"%s\\.vibedchains\\vibedchains.conf", home);
        candidate[MAX_PATH - 1] = L'\0';
        if (file_exists_w(candidate)) {
            wcsncpy(out_path, candidate, out_cch - 1);
            out_path[out_cch - 1] = L'\0';
            return 1;
        }

        _snwprintf(candidate, MAX_PATH, L"%s\\.proxychains\\proxychains.conf", home);
        candidate[MAX_PATH - 1] = L'\0';
        if (file_exists_w(candidate)) {
            wcsncpy(out_path, candidate, out_cch - 1);
            out_path[out_cch - 1] = L'\0';
            return 1;
        }
    }

    return 0;
}

static char *trim_ws(char *s) {
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int parse_ipv4(const char *s, uint32_t *out_net) {
    struct in_addr addr;
    if (inet_pton(AF_INET, s, &addr) == 1) {
        *out_net = addr.s_addr;
        return 1;
    }
    return 0;
}

static int parse_localnet(const char *arg, pc_localnet_t *out) {
    char buf[128];
    strncpy(buf, arg, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *slash = strchr(buf, '/');
    if (!slash) {
        return 0;
    }
    *slash = '\0';
    char *ip_str = trim_ws(buf);
    char *mask_str = trim_ws(slash + 1);

    uint32_t ip_net = 0;
    if (!parse_ipv4(ip_str, &ip_net)) {
        return 0;
    }

    uint32_t mask_net = 0;
    if (strchr(mask_str, '.')) {
        if (!parse_ipv4(mask_str, &mask_net)) {
            return 0;
        }
    } else {
        char *endp = NULL;
        long cidr = strtol(mask_str, &endp, 10);
        if (endp == mask_str || *endp != '\0' || cidr < 0 || cidr > 32) {
            return 0;
        }
        uint32_t mask_host = (cidr == 0) ? 0u : (0xFFFFFFFFu << (32 - (int)cidr));
        mask_net = htonl(mask_host);
    }

    out->in_addr = ip_net & mask_net;
    out->in_mask = mask_net;
    return 1;
}

static int parse_proxy_line(const char *line, pc_proxy_t *out) {
    char type_str[32] = {0};
    char host[256] = {0};
    int port = 0;
    char user[256] = {0};
    char pass[256] = {0};

    int n = sscanf(line, "%31s %255s %d %255s %255s", type_str, host, &port, user, pass);
    if (n < 3 || port <= 0 || port > 65535) {
        return 0;
    }

    memset(out, 0, sizeof(*out));
    if (_stricmp(type_str, "http") == 0) {
        out->type = PC_PROXY_HTTP;
    } else if (_stricmp(type_str, "socks4") == 0) {
        out->type = PC_PROXY_SOCKS4;
    } else if (_stricmp(type_str, "socks5") == 0) {
        out->type = PC_PROXY_SOCKS5;
    } else {
        return 0;
    }

    strncpy(out->host, host, sizeof(out->host) - 1);
    uint32_t ip_net = 0;
    if (parse_ipv4(host, &ip_net)) {
        out->ip = ip_net;
    } else {
        out->ip = 0;
    }
    out->port = htons((uint16_t)port);
    if (n >= 4) {
        strncpy(out->user, user, sizeof(out->user) - 1);
        out->has_auth = 1;
    }
    if (n >= 5) {
        strncpy(out->pass, pass, sizeof(out->pass) - 1);
    }
    out->state = PC_STATE_PLAY;
    return 1;
}

int pc_config_load(const wchar_t *path, pc_config_t *cfg) {
    pc_config_init_defaults(cfg);

    HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return 0;
    }

    LARGE_INTEGER fsize;
    if (!GetFileSizeEx(hFile, &fsize) || fsize.QuadPart <= 0 || fsize.QuadPart > (4 * 1024 * 1024)) {
        CloseHandle(hFile);
        return (fsize.QuadPart == 0) ? 1 : 0;
    }

    DWORD size = (DWORD)fsize.QuadPart;
    char *buf = (char *)HeapAlloc(GetProcessHeap(), 0, (size_t)size + 1);
    if (!buf) {
        CloseHandle(hFile);
        return 0;
    }

    DWORD total_read = 0;
    while (total_read < size) {
        DWORD chunk = 0;
        if (!ReadFile(hFile, buf + total_read, size - total_read, &chunk, NULL) || chunk == 0) {
            break;
        }
        total_read += chunk;
    }
    CloseHandle(hFile);
    buf[total_read] = '\0';

    int in_proxy_list = 0;
    char *p = buf;
    while (*p) {
        char *eol = strpbrk(p, "\r\n");
        if (eol) {
            *eol = '\0';
        }

        char *hash = strchr(p, '#');
        if (hash) {
            *hash = '\0';
        }

        char *line = trim_ws(p);
        if (line[0] != '\0') {
            if (_stricmp(line, "[ProxyList]") == 0) {
                in_proxy_list = 1;
            } else if (in_proxy_list) {
                if (cfg->proxy_count < PC_MAX_PROXIES) {
                    pc_proxy_t px;
                    if (parse_proxy_line(line, &px)) {
                        cfg->proxies[cfg->proxy_count++] = px;
                    }
                }
            } else {
                if (_stricmp(line, "strict_chain") == 0) {
                    cfg->chain_type = PC_CHAIN_STRICT;
                } else if (_stricmp(line, "dynamic_chain") == 0) {
                    cfg->chain_type = PC_CHAIN_DYNAMIC;
                } else if (_stricmp(line, "random_chain") == 0) {
                    cfg->chain_type = PC_CHAIN_RANDOM;
                } else if (_stricmp(line, "quiet_mode") == 0) {
                    cfg->quiet_mode = 1;
                } else if (_stricmp(line, "proxy_dns") == 0) {
                    cfg->proxy_dns = 1;
                } else if (_strnicmp(line, "chain_len", 9) == 0) {
                    char *eq = strchr(line, '=');
                    const char *val = eq ? (eq + 1) : (line + 9);
                    int v = atoi(val);
                    if (v > 0) {
                        cfg->chain_len = v;
                    }
                } else if (_strnicmp(line, "remote_dns_subnet", 17) == 0 && isspace((unsigned char)line[17])) {
                    int v = atoi(line + 17);
                    if (v > 0 && v < 255) {
                        cfg->remote_dns_subnet = (uint8_t)v;
                    }
                } else if (_strnicmp(line, "tcp_read_time_out", 17) == 0 && isspace((unsigned char)line[17])) {
                    int v = atoi(line + 17);
                    if (v > 0) {
                        cfg->tcp_read_timeout_ms = v;
                    }
                } else if (_strnicmp(line, "tcp_connect_time_out", 20) == 0 && isspace((unsigned char)line[20])) {
                    int v = atoi(line + 20);
                    if (v > 0) {
                        cfg->tcp_connect_timeout_ms = v;
                    }
                } else if (_strnicmp(line, "localnet", 8) == 0 && isspace((unsigned char)line[8])) {
                    if (cfg->localnet_count < PC_MAX_LOCALNETS) {
                        pc_localnet_t ln;
                        if (parse_localnet(trim_ws(line + 8), &ln)) {
                            cfg->localnets[cfg->localnet_count++] = ln;
                        }
                    }
                }
            }
        }

        if (!eol) {
            break;
        }
        p = eol + 1;
        while (*p == '\r' || *p == '\n') {
            p++;
        }
    }

    HeapFree(GetProcessHeap(), 0, buf);

    wchar_t qbuf[8];
    if (GetEnvironmentVariableW(L"PROXYCHAINS_QUIET_MODE", qbuf, 8) > 0 && wcscmp(qbuf, L"1") == 0) {
        cfg->quiet_mode = 1;
    }

    return 1;
}
