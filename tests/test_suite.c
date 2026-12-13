#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    SRV_ECHO = 0,
    SRV_HTTP_TARGET,
    SRV_SOCKS5,
    SRV_SOCKS4,
    SRV_HTTP_CONNECT
} srv_kind_t;

typedef struct {
    srv_kind_t kind;
    SOCKET listen_sock;
    u_short port;
    volatile LONG hit_count;
    volatile LONG stop;
    char req_user[64];
    char req_pass[64];
    char last_target_host[256];
    u_short last_target_port;
    HANDLE thread;
} mock_server_t;

static int recv_exact(SOCKET s, void *buf, int len) {
    char *p = (char *)buf;
    int got = 0;
    while (got < len) {
        int n = recv(s, p + got, len - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    return 0;
}

static int send_exact(SOCKET s, const void *buf, int len) {
    const char *p = (const char *)buf;
    int sent = 0;
    while (sent < len) {
        int n = send(s, p + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += n;
    }
    return 0;
}

static void relay_sockets(SOCKET a, SOCKET b) {
    char buf[4096];
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(a, &rfds);
        FD_SET(b, &rfds);
        struct timeval tv = { 5, 0 };
        int rc = select(0, &rfds, NULL, NULL, &tv);
        if (rc <= 0) break;

        if (FD_ISSET(a, &rfds)) {
            int n = recv(a, buf, sizeof(buf), 0);
            if (n <= 0 || send_exact(b, buf, n) != 0) break;
        }
        if (FD_ISSET(b, &rfds)) {
            int n = recv(b, buf, sizeof(buf), 0);
            if (n <= 0 || send_exact(a, buf, n) != 0) break;
        }
    }
}

static SOCKET connect_target_host_or_ip(const char *host, u_long ip_net, u_short port_net) {
    u_long dst_ip = ip_net;
    if (host && host[0]) {
        struct in_addr a;
        if (inet_pton(AF_INET, host, &a) == 1) {
            dst_ip = a.s_addr;
        } else {
            /* Map fake test domain to loopback */
            inet_pton(AF_INET, "127.0.0.1", &a);
            dst_ip = a.s_addr;
        }
    }
    SOCKET up = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (up == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = dst_ip;
    addr.sin_port = port_net;
    if (connect(up, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(up);
        return INVALID_SOCKET;
    }
    return up;
}

typedef struct {
    mock_server_t *srv;
    SOCKET client;
} client_ctx_t;

static void handle_echo(SOCKET c) {
    char buf[2048];
    for (;;) {
        int n = recv(c, buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (send_exact(c, buf, n) != 0) break;
    }
}

static void handle_http_target(SOCKET c) {
    char buf[2048];
    recv(c, buf, sizeof(buf), 0);
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nHELLO_PROXIED";
    send_exact(c, resp, (int)strlen(resp));
}

static void handle_socks5(mock_server_t *srv, SOCKET c) {
    unsigned char hdr[2];
    if (recv_exact(c, hdr, 2) != 0 || hdr[0] != 0x05) return;
    unsigned char methods[255];
    if (recv_exact(c, methods, hdr[1]) != 0) return;

    int need_auth = (srv->req_user[0] != '\0');
    unsigned char chosen = 0xFF;
    for (int i = 0; i < hdr[1]; i++) {
        if (need_auth && methods[i] == 0x02) { chosen = 0x02; break; }
        if (!need_auth && methods[i] == 0x00) { chosen = 0x00; break; }
    }
    unsigned char mresp[2] = { 0x05, chosen };
    if (send_exact(c, mresp, 2) != 0 || chosen == 0xFF) return;

    if (chosen == 0x02) {
        unsigned char ah[2];
        if (recv_exact(c, ah, 2) != 0) return;
        char u[256] = {0}, p[256] = {0};
        if (recv_exact(c, u, ah[1]) != 0) return;
        unsigned char plen = 0;
        if (recv_exact(c, &plen, 1) != 0) return;
        if (recv_exact(c, p, plen) != 0) return;
        unsigned char aresp[2] = { 0x01, 0x00 };
        if (strcmp(u, srv->req_user) != 0 || strcmp(p, srv->req_pass) != 0) {
            aresp[1] = 0x01;
            send_exact(c, aresp, 2);
            return;
        }
        if (send_exact(c, aresp, 2) != 0) return;
    }

    unsigned char req[4];
    if (recv_exact(c, req, 4) != 0 || req[0] != 0x05 || req[1] != 0x01) return;

    char host[256] = {0};
    u_long ip_net = 0;
    u_short port_net = 0;
    if (req[3] == 0x01) {
        if (recv_exact(c, &ip_net, 4) != 0) return;
    } else if (req[3] == 0x03) {
        unsigned char dlen = 0;
        if (recv_exact(c, &dlen, 1) != 0) return;
        if (recv_exact(c, host, dlen) != 0) return;
        host[dlen] = '\0';
        strncpy(srv->last_target_host, host, sizeof(srv->last_target_host) - 1);
    } else {
        return;
    }
    if (recv_exact(c, &port_net, 2) != 0) return;
    srv->last_target_port = ntohs(port_net);

    SOCKET up = connect_target_host_or_ip(host[0] ? host : NULL, ip_net, port_net);
    unsigned char reply[10] = { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 };
    if (up == INVALID_SOCKET) {
        reply[1] = 0x05;
        send_exact(c, reply, 10);
        return;
    }
    if (send_exact(c, reply, 10) != 0) {
        closesocket(up);
        return;
    }
    relay_sockets(c, up);
    closesocket(up);
}

static void handle_socks4(mock_server_t *srv, SOCKET c) {
    unsigned char req[8];
    if (recv_exact(c, req, 8) != 0 || req[0] != 0x04 || req[1] != 0x01) return;

    u_short port_net = 0;
    u_long ip_net = 0;
    memcpy(&port_net, req + 2, 2);
    memcpy(&ip_net, req + 4, 4);

    char uid[256];
    int idx = 0;
    while (idx < 255) {
        char ch = 0;
        if (recv_exact(c, &ch, 1) != 0) return;
        uid[idx++] = ch;
        if (ch == '\0') break;
    }

    char host[256] = {0};
    u_long ip_host = ntohl(ip_net);
    if ((ip_host & 0xFFFFFF00u) == 0 && (ip_host & 0xFFu) != 0) {
        idx = 0;
        while (idx < 255) {
            char ch = 0;
            if (recv_exact(c, &ch, 1) != 0) return;
            host[idx++] = ch;
            if (ch == '\0') break;
        }
        strncpy(srv->last_target_host, host, sizeof(srv->last_target_host) - 1);
    }

    SOCKET up = connect_target_host_or_ip(host[0] ? host : NULL, ip_net, port_net);
    unsigned char resp[8] = { 0x00, 0x5A, 0, 0, 0, 0, 0, 0 };
    if (up == INVALID_SOCKET) {
        resp[1] = 0x5B;
        send_exact(c, resp, 8);
        return;
    }
    if (send_exact(c, resp, 8) != 0) {
        closesocket(up);
        return;
    }
    relay_sockets(c, up);
    closesocket(up);
}

static void base64_encode_test(const char *in, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in), i = 0, j = 0;
    const unsigned char *d = (const unsigned char *)in;
    while (i < len) {
        unsigned int a = i < len ? d[i++] : 0;
        unsigned int b = i < len ? d[i++] : 0;
        unsigned int c = i < len ? d[i++] : 0;
        unsigned int t = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(t >> 18) & 0x3F];
        out[j++] = tbl[(t >> 12) & 0x3F];
        out[j++] = tbl[(t >> 6) & 0x3F];
        out[j++] = tbl[t & 0x3F];
    }
    if (len % 3 == 1) { out[j - 1] = '='; out[j - 2] = '='; }
    else if (len % 3 == 2) { out[j - 1] = '='; }
    out[j] = '\0';
}

static void handle_http_connect(mock_server_t *srv, SOCKET c) {
    char buf[4096];
    int len = 0;
    while (len + 1 < (int)sizeof(buf)) {
        char ch = 0;
        if (recv_exact(c, &ch, 1) != 0) return;
        buf[len++] = ch;
        if (len >= 4 && memcmp(buf + len - 4, "\r\n\r\n", 4) == 0) {
            buf[len] = '\0';
            break;
        }
    }

    if (strncmp(buf, "CONNECT ", 8) != 0) {
        send_exact(c, "HTTP/1.1 400 Bad Request\r\n\r\n", 28);
        return;
    }

    if (srv->req_user[0]) {
        char raw[256], b64[512], expected[600];
        snprintf(raw, sizeof(raw), "%s:%s", srv->req_user, srv->req_pass);
        base64_encode_test(raw, b64);
        snprintf(expected, sizeof(expected), "Proxy-Authorization: Basic %s", b64);
        if (!strstr(buf, expected)) {
            send_exact(c, "HTTP/1.1 407 Proxy Auth Required\r\n\r\n", 36);
            return;
        }
    }

    char target[300] = {0};
    sscanf(buf + 8, "%299s", target);
    char *colon = strrchr(target, ':');
    if (!colon) return;
    *colon = '\0';
    u_short port_net = htons((u_short)atoi(colon + 1));

    strncpy(srv->last_target_host, target, sizeof(srv->last_target_host) - 1);
    SOCKET up = connect_target_host_or_ip(target, 0, port_net);
    if (up == INVALID_SOCKET) {
        send_exact(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n", 28);
        return;
    }
    send_exact(c, "HTTP/1.1 200 Connection Established\r\n\r\n", 39);
    relay_sockets(c, up);
    closesocket(up);
}

static DWORD WINAPI client_worker(LPVOID param) {
    client_ctx_t *ctx = (client_ctx_t *)param;
    mock_server_t *srv = ctx->srv;
    SOCKET c = ctx->client;
    free(ctx);

    InterlockedIncrement(&srv->hit_count);

    switch (srv->kind) {
    case SRV_ECHO: handle_echo(c); break;
    case SRV_HTTP_TARGET: handle_http_target(c); break;
    case SRV_SOCKS5: handle_socks5(srv, c); break;
    case SRV_SOCKS4: handle_socks4(srv, c); break;
    case SRV_HTTP_CONNECT: handle_http_connect(srv, c); break;
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI server_accept_loop(LPVOID param) {
    mock_server_t *srv = (mock_server_t *)param;
    while (!srv->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->listen_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        int rc = select(0, &rfds, NULL, NULL, &tv);
        if (rc <= 0) continue;

        SOCKET c = accept(srv->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;

        client_ctx_t *ctx = (client_ctx_t *)malloc(sizeof(client_ctx_t));
        if (!ctx) { closesocket(c); continue; }
        ctx->srv = srv;
        ctx->client = c;
        HANDLE ht = CreateThread(NULL, 0, client_worker, ctx, 0, NULL);
        if (ht) CloseHandle(ht);
        else { free(ctx); closesocket(c); }
    }
    return 0;
}

static int start_server(mock_server_t *srv, srv_kind_t kind, const char *user, const char *pass) {
    memset(srv, 0, sizeof(*srv));
    srv->kind = kind;
    if (user) strncpy(srv->req_user, user, sizeof(srv->req_user) - 1);
    if (pass) strncpy(srv->req_pass, pass, sizeof(srv->req_pass) - 1);

    srv->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv->listen_sock == INVALID_SOCKET) return 0;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = 0;

    if (bind(srv->listen_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv->listen_sock, 32) != 0) {
        closesocket(srv->listen_sock);
        return 0;
    }

    int alen = sizeof(addr);
    getsockname(srv->listen_sock, (struct sockaddr *)&addr, &alen);
    srv->port = ntohs(addr.sin_port);
    srv->thread = CreateThread(NULL, 0, server_accept_loop, srv, 0, NULL);
    return srv->thread != NULL;
}

static void stop_server(mock_server_t *srv) {
    srv->stop = 1;
    if (srv->thread) {
        WaitForSingleObject(srv->thread, 2000);
        CloseHandle(srv->thread);
    }
    if (srv->listen_sock != INVALID_SOCKET) {
        closesocket(srv->listen_sock);
    }
}

static int run_cmd_capture(const char *cmd, char *out_buf, size_t out_cap) {
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return -1;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    char mutable_cmd[4096];
    strncpy(mutable_cmd, cmd, sizeof(mutable_cmd) - 1);
    mutable_cmd[sizeof(mutable_cmd) - 1] = '\0';

    BOOL ok = CreateProcessA(NULL, mutable_cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        return -1;
    }

    size_t pos = 0;
    while (pos + 1 < out_cap) {
        DWORD nr = 0;
        if (!ReadFile(hRead, out_buf + pos, (DWORD)(out_cap - 1 - pos), &nr, NULL) || nr == 0) {
            break;
        }
        pos += nr;
    }
    out_buf[pos] = '\0';
    CloseHandle(hRead);

    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

static void write_conf(const char *path, const char *body) {
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(body, f);
        fclose(f);
    }
}

int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    char bin_dir[MAX_PATH];
    GetModuleFileNameA(NULL, bin_dir, MAX_PATH);
    char *slash = strrchr(bin_dir, '\\');
    if (slash) *slash = '\0';

    char pc_exe[MAX_PATH], tc_exe[MAX_PATH], conf_path[MAX_PATH];
    snprintf(pc_exe, MAX_PATH, "%s\\proxychains2.exe", bin_dir);
    snprintf(tc_exe, MAX_PATH, "%s\\test_client.exe", bin_dir);
    snprintf(conf_path, MAX_PATH, "%s\\test_runtime.conf", bin_dir);

    mock_server_t echo, http_srv, s5, s5_auth, s4, http_conn, http_conn_auth;
    start_server(&echo, SRV_ECHO, NULL, NULL);
    start_server(&http_srv, SRV_HTTP_TARGET, NULL, NULL);
    start_server(&s5, SRV_SOCKS5, NULL, NULL);
    start_server(&s5_auth, SRV_SOCKS5, "alice", "secret");
    start_server(&s4, SRV_SOCKS4, NULL, NULL);
    start_server(&http_conn, SRV_HTTP_CONNECT, NULL, NULL);
    start_server(&http_conn_auth, SRV_HTTP_CONNECT, "bob", "pass123");

    int passed = 0, total = 12;
    char conf[1024], cmd[2048], out[4096];

    /* 1. SOCKS5 no-auth (IPv4) */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 %u\n", s5.port);
    write_conf(conf_path, conf);
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING1", pc_exe, conf_path, tc_exe, echo.port);
    LONG before = s5.hit_count;
    int rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING1") && s5.hit_count > before) {
        printf("[PASS] 1. SOCKS5 no-auth (IPv4)\n"); passed++;
    } else {
        printf("[FAIL] 1. rc=%d out=%s\n", rc, out);
    }

    /* 2. SOCKS5 user/pass auth (valid & invalid) */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 %u alice secret\n", s5_auth.port);
    write_conf(conf_path, conf);
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING2", pc_exe, conf_path, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 %u alice wrong\n", s5_auth.port);
    write_conf(conf_path, conf);
    int rc_bad = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && rc_bad != 0) {
        printf("[PASS] 2. SOCKS5 user/pass auth\n"); passed++;
    } else {
        printf("[FAIL] 2. rc=%d rc_bad=%d\n", rc, rc_bad);
    }

    /* 3. SOCKS4 (IPv4) and SOCKS4a (proxy_dns) */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\nproxy_dns\n[ProxyList]\nsocks4 127.0.0.1 %u\n", s4.port);
    write_conf(conf_path, conf);
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING3A", pc_exe, conf_path, tc_exe, echo.port);
    int rc3a = run_cmd_capture(cmd, out, sizeof(out));
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-host fake-host.example.test %u PING3B", pc_exe, conf_path, tc_exe, echo.port);
    int rc3b = run_cmd_capture(cmd, out, sizeof(out));
    if (rc3a == 0 && rc3b == 0 && strstr(out, "PING3B") && strcmp(s4.last_target_host, "fake-host.example.test") == 0) {
        printf("[PASS] 3. SOCKS4 + SOCKS4a\n"); passed++;
    } else {
        printf("[FAIL] 3. rc3a=%d rc3b=%d host=%s\n", rc3a, rc3b, s4.last_target_host);
    }

    /* 4. HTTP CONNECT (no-auth + Basic auth) */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nhttp 127.0.0.1 %u\n", http_conn.port);
    write_conf(conf_path, conf);
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING4A", pc_exe, conf_path, tc_exe, echo.port);
    int rc4a = run_cmd_capture(cmd, out, sizeof(out));
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nhttp 127.0.0.1 %u bob pass123\n", http_conn_auth.port);
    write_conf(conf_path, conf);
    int rc4b = run_cmd_capture(cmd, out, sizeof(out));
    if (rc4a == 0 && rc4b == 0 && strstr(out, "PING4A")) {
        printf("[PASS] 4. HTTP CONNECT (no-auth + Basic auth)\n"); passed++;
    } else {
        printf("[FAIL] 4. rc4a=%d rc4b=%d\n", rc4a, rc4b);
    }

    /* 5. strict_chain 2-hop (HTTP -> SOCKS5 -> echo) */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nhttp 127.0.0.1 %u\nsocks5 127.0.0.1 %u\n", http_conn.port, s5.port);
    write_conf(conf_path, conf);
    LONG h_before = http_conn.hit_count, s_before = s5.hit_count;
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING5", pc_exe, conf_path, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING5") && http_conn.hit_count > h_before && s5.hit_count > s_before) {
        printf("[PASS] 5. strict_chain 2-hop\n"); passed++;
    } else {
        printf("[FAIL] 5. rc=%d\n", rc);
    }

    /* 6. dynamic_chain with dead proxy first */
    snprintf(conf, sizeof(conf), "dynamic_chain\nquiet_mode\ntcp_connect_time_out 500\n[ProxyList]\nsocks5 127.0.0.1 1\nsocks5 127.0.0.1 %u\n", s5.port);
    write_conf(conf_path, conf);
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING6", pc_exe, conf_path, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING6")) {
        printf("[PASS] 6. dynamic_chain skips dead proxy\n"); passed++;
    } else {
        printf("[FAIL] 6. rc=%d out=%s\n", rc, out);
    }

    /* 7. random_chain (chain_len = 2 across 3 proxies) */
    snprintf(conf, sizeof(conf), "random_chain\nchain_len = 2\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 %u\nhttp 127.0.0.1 %u\nsocks4 127.0.0.1 %u\n", s5.port, http_conn.port, s4.port);
    write_conf(conf_path, conf);
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING7", pc_exe, conf_path, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING7")) {
        printf("[PASS] 7. random_chain\n"); passed++;
    } else {
        printf("[FAIL] 7. rc=%d out=%s\n", rc, out);
    }

    /* 8. proxy_dns via getaddrinfo, GetAddrInfoW, gethostbyname */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 %u\n", s5.port);
    write_conf(conf_path, conf);
    s5.last_target_host[0] = '\0';
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-host fake-host.example.test %u PING8A", pc_exe, conf_path, tc_exe, echo.port);
    int r8a = run_cmd_capture(cmd, out, sizeof(out));
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-host-w fake-host.example.test %u PING8B", pc_exe, conf_path, tc_exe, echo.port);
    int r8b = run_cmd_capture(cmd, out, sizeof(out));
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-gethostbyname fake-host.example.test %u PING8C", pc_exe, conf_path, tc_exe, echo.port);
    int r8c = run_cmd_capture(cmd, out, sizeof(out));
    if (r8a == 0 && r8b == 0 && r8c == 0 && strcmp(s5.last_target_host, "fake-host.example.test") == 0) {
        printf("[PASS] 8. proxy_dns (getaddrinfo / GetAddrInfoW / gethostbyname)\n"); passed++;
    } else {
        printf("[FAIL] 8. r8a=%d r8b=%d r8c=%d host=%s\n", r8a, r8b, r8c, s5.last_target_host);
    }

    /* 9. localnet bypass */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\nlocalnet 127.0.0.0/8\n[ProxyList]\nsocks5 127.0.0.1 %u\n", s5.port);
    write_conf(conf_path, conf);
    before = s5.hit_count;
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-ip 127.0.0.1 %u PING9", pc_exe, conf_path, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING9") && s5.hit_count == before) {
        printf("[PASS] 9. localnet bypass\n"); passed++;
    } else {
        printf("[FAIL] 9. rc=%d before=%ld after=%ld\n", rc, before, s5.hit_count);
    }

    /* 10. Non-blocking connect() */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 %u\n", s5.port);
    write_conf(conf_path, conf);
    before = s5.hit_count;
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" tcp-nonblock 127.0.0.1 %u PING10", pc_exe, conf_path, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING10") && s5.hit_count > before) {
        printf("[PASS] 10. non-blocking connect()\n"); passed++;
    } else {
        printf("[FAIL] 10. rc=%d out=%s\n", rc, out);
    }

    /* 11. Child process inheritance */
    before = s5.hit_count;
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" \"%s\" spawn-child \"%s\" tcp-ip 127.0.0.1 %u PING11",
             pc_exe, conf_path, tc_exe, tc_exe, echo.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "PING11") && s5.hit_count > before) {
        printf("[PASS] 11. child process inheritance\n"); passed++;
    } else {
        printf("[FAIL] 11. rc=%d out=%s\n", rc, out);
    }

    /* 12. curl.exe smoke test */
    snprintf(conf, sizeof(conf), "strict_chain\nquiet_mode\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 %u\n", s5.port);
    write_conf(conf_path, conf);
    before = s5.hit_count;
    snprintf(cmd, sizeof(cmd), "\"%s\" -f \"%s\" curl.exe -s http://fake-host.example.test:%u/", pc_exe, conf_path, http_srv.port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    if (rc == 0 && strstr(out, "HELLO_PROXIED") && s5.hit_count > before) {
        printf("[PASS] 12. curl.exe smoke test\n"); passed++;
    } else {
        printf("[FAIL] 12. rc=%d out=%s\n", rc, out);
    }

    DeleteFileA(conf_path);
    stop_server(&echo);
    stop_server(&http_srv);
    stop_server(&s5);
    stop_server(&s5_auth);
    stop_server(&s4);
    stop_server(&http_conn);
    stop_server(&http_conn_auth);
    WSACleanup();

    printf("\nSummary: %d/%d tests passed\n", passed, total);
    return (passed == total) ? 0 : 1;
}
