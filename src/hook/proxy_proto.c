#include "proxy_proto.h"

#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int wait_socket(SOCKET s, int for_write, int timeout_ms) {
    fd_set fds;
    fd_set efds;
    FD_ZERO(&fds);
    FD_ZERO(&efds);
    FD_SET(s, &fds);
    FD_SET(s, &efds);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int rc;
    if (for_write) {
        rc = select(0, NULL, &fds, &efds, &tv);
    } else {
        rc = select(0, &fds, NULL, &efds, &tv);
    }
    if (rc == 0) {
        WSASetLastError(WSAETIMEDOUT);
        return -1;
    }
    if (rc < 0) {
        return -1;
    }
    if (FD_ISSET(s, &efds)) {
        int err = 0;
        int errlen = sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) == 0 && err != 0) {
            WSASetLastError(err);
        }
        return -1;
    }
    return 0;
}

int pc_tcp_connect(SOCKET s, const struct sockaddr *addr, int addrlen,
                   int timeout_ms, pfn_connect real_connect) {
    int rc = real_connect(s, addr, addrlen);
    if (rc == 0) {
        return 0;
    }
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS && err != WSAEALREADY) {
        return SOCKET_ERROR;
    }

    if (wait_socket(s, 1, timeout_ms) != 0) {
        return SOCKET_ERROR;
    }

    int so_err = 0;
    int errlen = sizeof(so_err);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &errlen) == 0 && so_err != 0) {
        WSASetLastError(so_err);
        return SOCKET_ERROR;
    }
    return 0;
}

int pc_send_all(SOCKET s, const void *buf, size_t len, int timeout_ms) {
    const char *p = (const char *)buf;
    size_t sent_total = 0;
    while (sent_total < len) {
        int n = send(s, p + sent_total, (int)(len - sent_total), 0);
        if (n > 0) {
            sent_total += (size_t)n;
            continue;
        }
        if (n == 0) {
            return -1;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            if (wait_socket(s, 1, timeout_ms) != 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

int pc_recv_all(SOCKET s, void *buf, size_t len, int timeout_ms) {
    char *p = (char *)buf;
    size_t recvd = 0;
    while (recvd < len) {
        int n = recv(s, p + recvd, (int)(len - recvd), 0);
        if (n > 0) {
            recvd += (size_t)n;
            continue;
        }
        if (n == 0) {
            return -1;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            if (wait_socket(s, 0, timeout_ms) != 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

static int recv_until_crlfcrlf(SOCKET s, char *buf, size_t cap, int timeout_ms) {
    size_t len = 0;
    while (len + 1 < cap) {
        char ch = 0;
        if (pc_recv_all(s, &ch, 1, timeout_ms) != 0) {
            return -1;
        }
        buf[len++] = ch;
        if (len >= 4 && memcmp(buf + len - 4, "\r\n\r\n", 4) == 0) {
            buf[len] = '\0';
            return (int)len;
        }
    }
    return -1;
}

static void base64_encode(const char *in, size_t in_len, char *out, size_t out_cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, j = 0;
    const unsigned char *data = (const unsigned char *)in;
    while (i < in_len && j + 4 < out_cap) {
        uint32_t a = i < in_len ? data[i++] : 0;
        uint32_t b = i < in_len ? data[i++] : 0;
        uint32_t c = i < in_len ? data[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        size_t rem = in_len - (i - (in_len % 3 == 0 ? 3 : 0));
        (void)rem;

        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        out[j++] = tbl[(triple >> 6) & 0x3F];
        out[j++] = tbl[triple & 0x3F];
    }
    size_t mod = in_len % 3;
    if (mod == 1 && j >= 2) {
        out[j - 1] = '=';
        out[j - 2] = '=';
    } else if (mod == 2 && j >= 1) {
        out[j - 1] = '=';
    }
    if (j < out_cap) {
        out[j] = '\0';
    } else if (out_cap > 0) {
        out[out_cap - 1] = '\0';
    }
}

static int tunnel_socks4(SOCKET s, const pc_proxy_t *proxy,
                         const char *target_host, uint32_t target_ip_net,
                         uint16_t target_port_net, int timeout_ms) {
    uint8_t req[600];
    size_t pos = 0;

    req[pos++] = 0x04;
    req[pos++] = 0x01;
    memcpy(req + pos, &target_port_net, 2);
    pos += 2;

    if (target_host && target_host[0]) {
        /* SOCKS4a: 0.0.0.1 */
        req[pos++] = 0;
        req[pos++] = 0;
        req[pos++] = 0;
        req[pos++] = 1;
    } else {
        memcpy(req + pos, &target_ip_net, 4);
        pos += 4;
    }

    const char *uid = proxy->has_auth ? proxy->user : "";
    size_t ulen = strlen(uid);
    if (pos + ulen + 1 >= sizeof(req)) {
        return -2;
    }
    memcpy(req + pos, uid, ulen + 1);
    pos += ulen + 1;

    if (target_host && target_host[0]) {
        size_t hlen = strlen(target_host);
        if (pos + hlen + 1 >= sizeof(req)) {
            return -2;
        }
        memcpy(req + pos, target_host, hlen + 1);
        pos += hlen + 1;
    }

    if (pc_send_all(s, req, pos, timeout_ms) != 0) {
        return -1;
    }

    uint8_t resp[8];
    if (pc_recv_all(s, resp, 8, timeout_ms) != 0) {
        return -1;
    }

    if (resp[1] != 0x5A) {
        return -2;
    }
    return 0;
}

static int tunnel_socks5(SOCKET s, const pc_proxy_t *proxy,
                         const char *target_host, uint32_t target_ip_net,
                         uint16_t target_port_net, int timeout_ms) {
    uint8_t greet[4];
    size_t greet_len;
    if (proxy->has_auth) {
        greet[0] = 0x05;
        greet[1] = 0x02;
        greet[2] = 0x00;
        greet[3] = 0x02;
        greet_len = 4;
    } else {
        greet[0] = 0x05;
        greet[1] = 0x01;
        greet[2] = 0x00;
        greet_len = 3;
    }

    if (pc_send_all(s, greet, greet_len, timeout_ms) != 0) {
        return -1;
    }

    uint8_t meth[2];
    if (pc_recv_all(s, meth, 2, timeout_ms) != 0) {
        return -1;
    }
    if (meth[0] != 0x05 || meth[1] == 0xFF) {
        return -2;
    }

    if (meth[1] == 0x02) {
        if (!proxy->has_auth) {
            return -2;
        }
        size_t ulen = strlen(proxy->user);
        size_t plen = strlen(proxy->pass);
        if (ulen > 255 || plen > 255) {
            return -2;
        }
        uint8_t auth_req[515];
        size_t pos = 0;
        auth_req[pos++] = 0x01;
        auth_req[pos++] = (uint8_t)ulen;
        memcpy(auth_req + pos, proxy->user, ulen);
        pos += ulen;
        auth_req[pos++] = (uint8_t)plen;
        memcpy(auth_req + pos, proxy->pass, plen);
        pos += plen;

        if (pc_send_all(s, auth_req, pos, timeout_ms) != 0) {
            return -1;
        }
        uint8_t auth_resp[2];
        if (pc_recv_all(s, auth_resp, 2, timeout_ms) != 0) {
            return -1;
        }
        if (auth_resp[1] != 0x00) {
            return -2;
        }
    } else if (meth[1] != 0x00) {
        return -2;
    }

    uint8_t req[300];
    size_t pos = 0;
    req[pos++] = 0x05;
    req[pos++] = 0x01;
    req[pos++] = 0x00;

    if (target_host && target_host[0]) {
        size_t hlen = strlen(target_host);
        if (hlen > 255) {
            return -2;
        }
        req[pos++] = 0x03;
        req[pos++] = (uint8_t)hlen;
        memcpy(req + pos, target_host, hlen);
        pos += hlen;
    } else {
        req[pos++] = 0x01;
        memcpy(req + pos, &target_ip_net, 4);
        pos += 4;
    }

    memcpy(req + pos, &target_port_net, 2);
    pos += 2;

    if (pc_send_all(s, req, pos, timeout_ms) != 0) {
        return -1;
    }

    uint8_t hdr[4];
    if (pc_recv_all(s, hdr, 4, timeout_ms) != 0) {
        return -1;
    }
    if (hdr[0] != 0x05 || hdr[1] != 0x00) {
        return -2;
    }

    uint8_t drain[260];
    if (hdr[3] == 0x01) {
        if (pc_recv_all(s, drain, 6, timeout_ms) != 0) {
            return -1;
        }
    } else if (hdr[3] == 0x03) {
        uint8_t dlen = 0;
        if (pc_recv_all(s, &dlen, 1, timeout_ms) != 0) {
            return -1;
        }
        if (pc_recv_all(s, drain, (size_t)dlen + 2, timeout_ms) != 0) {
            return -1;
        }
    } else if (hdr[3] == 0x04) {
        if (pc_recv_all(s, drain, 18, timeout_ms) != 0) {
            return -1;
        }
    } else {
        return -2;
    }

    return 0;
}

static int tunnel_http(SOCKET s, const pc_proxy_t *proxy,
                       const char *target_host, uint32_t target_ip_net,
                       uint16_t target_port_net, int timeout_ms) {
    char host_buf[256];
    if (target_host && target_host[0]) {
        strncpy(host_buf, target_host, sizeof(host_buf) - 1);
        host_buf[sizeof(host_buf) - 1] = '\0';
    } else {
        struct in_addr in;
        in.s_addr = target_ip_net;
        if (!inet_ntop(AF_INET, &in, host_buf, sizeof(host_buf))) {
            return -2;
        }
    }

    uint16_t port_host = ntohs(target_port_net);
    char req[1280];
    int len;

    if (proxy->has_auth) {
        char creds[520];
        char b64[768];
        _snprintf(creds, sizeof(creds), "%s:%s", proxy->user, proxy->pass);
        creds[sizeof(creds) - 1] = '\0';
        base64_encode(creds, strlen(creds), b64, sizeof(b64));
        len = _snprintf(req, sizeof(req),
                        "CONNECT %s:%u HTTP/1.1\r\n"
                        "Host: %s:%u\r\n"
                        "Proxy-Authorization: Basic %s\r\n"
                        "\r\n",
                        host_buf, port_host, host_buf, port_host, b64);
    } else {
        len = _snprintf(req, sizeof(req),
                        "CONNECT %s:%u HTTP/1.1\r\n"
                        "Host: %s:%u\r\n"
                        "\r\n",
                        host_buf, port_host, host_buf, port_host);
    }

    if (len <= 0 || (size_t)len >= sizeof(req)) {
        return -2;
    }

    if (pc_send_all(s, req, (size_t)len, timeout_ms) != 0) {
        return -1;
    }

    char resp[4096];
    if (recv_until_crlfcrlf(s, resp, sizeof(resp), timeout_ms) < 0) {
        return -1;
    }

    if (_strnicmp(resp, "HTTP/1.", 7) != 0) {
        return -2;
    }
    const char *sp = strchr(resp, ' ');
    if (!sp) {
        return -2;
    }
    int code = atoi(sp + 1);
    if (code < 200 || code >= 300) {
        return -2;
    }
    return 0;
}

int pc_tunnel_to(SOCKET s, const pc_proxy_t *proxy,
                 const char *target_host, uint32_t target_ip_net,
                 uint16_t target_port_net, int read_timeout_ms) {
    switch (proxy->type) {
    case PC_PROXY_SOCKS4:
        return tunnel_socks4(s, proxy, target_host, target_ip_net, target_port_net, read_timeout_ms);
    case PC_PROXY_SOCKS5:
        return tunnel_socks5(s, proxy, target_host, target_ip_net, target_port_net, read_timeout_ms);
    case PC_PROXY_HTTP:
        return tunnel_http(s, proxy, target_host, target_ip_net, target_port_net, read_timeout_ms);
    default:
        return -2;
    }
}
