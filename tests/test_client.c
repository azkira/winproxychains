#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int send_and_recv_echo(SOCKET s, const char *msg) {
    int mlen = (int)strlen(msg);
    int sent = 0;
    while (sent < mlen) {
        int n = send(s, msg + sent, mlen - sent, 0);
        if (n <= 0) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                Sleep(10);
                continue;
            }
            return 1;
        }
        sent += n;
    }

    char buf[1024];
    int recvd = 0;
    while (recvd < mlen) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv = { 5, 0 };
        int rc = select(0, &rfds, NULL, NULL, &tv);
        if (rc <= 0) {
            return 1;
        }
        int n = recv(s, buf + recvd, mlen - recvd, 0);
        if (n <= 0) {
            return 1;
        }
        recvd += n;
    }
    buf[recvd] = '\0';
    printf("%s\n", buf);
    return 0;
}

static int run_tcp_ip(const char *ip, const char *port_str, const char *msg, int nonblock) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 2;

    if (nonblock) {
        u_long mode = 1;
        ioctlsocket(s, FIONBIO, &mode);
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, ip, &addr.sin_addr);
    addr.sin_port = htons((u_short)atoi(port_str));

    int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == SOCKET_ERROR) {
        if (nonblock && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(s, &wfds);
            FD_SET(s, &efds);
            struct timeval tv = { 5, 0 };
            if (select(0, NULL, &wfds, &efds, &tv) <= 0 || FD_ISSET(s, &efds)) {
                closesocket(s);
                return 3;
            }
        } else {
            fprintf(stderr, "test_client: connect failed err=%d\n", WSAGetLastError());
            closesocket(s);
            return 3;
        }
    }

    int res = send_and_recv_echo(s, msg);
    closesocket(s);
    return res;
}

static int run_tcp_host(const char *host, const char *port_str, const char *msg) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return 2;
    }
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        return 2;
    }
    if (connect(s, res->ai_addr, (int)res->ai_addrlen) != 0) {
        closesocket(s);
        freeaddrinfo(res);
        return 3;
    }
    freeaddrinfo(res);
    int rc = send_and_recv_echo(s, msg);
    closesocket(s);
    return rc;
}

static int run_tcp_host_w(const char *host, const char *port_str, const char *msg) {
    wchar_t whost[256], wport[32];
    MultiByteToWideChar(CP_UTF8, 0, host, -1, whost, 256);
    MultiByteToWideChar(CP_UTF8, 0, port_str, -1, wport, 32);

    ADDRINFOW hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (GetAddrInfoW(whost, wport, &hints, &res) != 0 || !res) {
        return 2;
    }
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        FreeAddrInfoW(res);
        return 2;
    }
    if (connect(s, res->ai_addr, (int)res->ai_addrlen) != 0) {
        closesocket(s);
        FreeAddrInfoW(res);
        return 3;
    }
    FreeAddrInfoW(res);
    int rc = send_and_recv_echo(s, msg);
    closesocket(s);
    return rc;
}

static int run_tcp_gethostbyname(const char *host, const char *port_str, const char *msg) {
    struct hostent *he = gethostbyname(host);
    if (!he || !he->h_addr_list || !he->h_addr_list[0]) {
        return 2;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 2;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    memcpy(&addr.sin_addr, he->h_addr_list[0], 4);
    addr.sin_port = htons((u_short)atoi(port_str));

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return 3;
    }
    int rc = send_and_recv_echo(s, msg);
    closesocket(s);
    return rc;
}

static int run_spawn_child(int argc, char **argv) {
    char cmdline[4096] = {0};
    for (int i = 2; i < argc; i++) {
        if (i > 2) strcat(cmdline, " ");
        int need_q = strchr(argv[i], ' ') != NULL;
        if (need_q) strcat(cmdline, "\"");
        strcat(cmdline, argv[i]);
        if (need_q) strcat(cmdline, "\"");
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    if (!CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        return 4;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    int rc = 1;
    if (strcmp(argv[1], "tcp-ip") == 0 && argc >= 5) {
        rc = run_tcp_ip(argv[2], argv[3], argv[4], 0);
    } else if (strcmp(argv[1], "tcp-nonblock") == 0 && argc >= 5) {
        rc = run_tcp_ip(argv[2], argv[3], argv[4], 1);
    } else if (strcmp(argv[1], "tcp-host") == 0 && argc >= 5) {
        rc = run_tcp_host(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "tcp-host-w") == 0 && argc >= 5) {
        rc = run_tcp_host_w(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "tcp-gethostbyname") == 0 && argc >= 5) {
        rc = run_tcp_gethostbyname(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "spawn-child") == 0 && argc >= 3) {
        rc = run_spawn_child(argc, argv);
    }

    WSACleanup();
    return rc;
}
