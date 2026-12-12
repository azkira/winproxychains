#include "hooks.h"
#include "iat_hook.h"
#include "fake_dns.h"
#include "chain.h"
#include "proxy_proto.h"
#include "common/inject.h"
#include "common/log.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>

static pc_config_t *g_cfg = NULL;
static wchar_t g_dll_path[MAX_PATH] = {0};

static __declspec(thread) int tls_in_hook = 0;

/* Original function pointers */
typedef int (WSAAPI *pfn_WSAConnect)(SOCKET, const struct sockaddr *, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef struct hostent *(WSAAPI *pfn_gethostbyname)(const char *);
typedef int (WSAAPI *pfn_getaddrinfo)(PCSTR, PCSTR, const ADDRINFOA *, PADDRINFOA *);
typedef int (WSAAPI *pfn_GetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
typedef void (WSAAPI *pfn_freeaddrinfo)(PADDRINFOA);
typedef void (WSAAPI *pfn_FreeAddrInfoW)(PADDRINFOW);

typedef HMODULE (WINAPI *pfn_LoadLibraryA)(LPCSTR);
typedef HMODULE (WINAPI *pfn_LoadLibraryW)(LPCWSTR);
typedef HMODULE (WINAPI *pfn_LoadLibraryExA)(LPCSTR, HANDLE, DWORD);
typedef HMODULE (WINAPI *pfn_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);
typedef FARPROC (WINAPI *pfn_GetProcAddress)(HMODULE, LPCSTR);
typedef BOOL (WINAPI *pfn_CreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                          BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *pfn_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                          BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);

static pfn_connect         orig_connect         = NULL;
static pfn_WSAConnect      orig_WSAConnect      = NULL;
static pfn_gethostbyname   orig_gethostbyname   = NULL;
static pfn_getaddrinfo     orig_getaddrinfo     = NULL;
static pfn_GetAddrInfoW    orig_GetAddrInfoW    = NULL;
static pfn_freeaddrinfo    orig_freeaddrinfo    = NULL;
static pfn_FreeAddrInfoW   orig_FreeAddrInfoW   = NULL;

static pfn_LoadLibraryA    orig_LoadLibraryA    = NULL;
static pfn_LoadLibraryW    orig_LoadLibraryW    = NULL;
static pfn_LoadLibraryExA  orig_LoadLibraryExA  = NULL;
static pfn_LoadLibraryExW  orig_LoadLibraryExW  = NULL;
static pfn_GetProcAddress  orig_GetProcAddress  = NULL;
static pfn_CreateProcessA  orig_CreateProcessA  = NULL;
static pfn_CreateProcessW  orig_CreateProcessW  = NULL;

static FARPROC real_get_proc(HMODULE mod, const char *name) {
    if (orig_GetProcAddress) {
        return orig_GetProcAddress(mod, name);
    }
    return GetProcAddress(mod, name);
}

static pfn_connect get_real_connect(void) {
    if (!orig_connect) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) {
            orig_connect = (pfn_connect)(void *)real_get_proc(ws2, "connect");
        }
    }
    return orig_connect;
}

static int is_numeric_ip(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 1;
    return 0;
}

static int should_fake_dns(const char *host) {
    if (!g_cfg || !g_cfg->proxy_dns || !host || !host[0]) {
        return 0;
    }
    if (_stricmp(host, "localhost") == 0) {
        return 0;
    }
    if (is_numeric_ip(host)) {
        return 0;
    }
    return 1;
}

static uint16_t parse_service_port(const char *svc) {
    if (!svc || !svc[0]) {
        return 0;
    }
    char *endp = NULL;
    long p = strtol(svc, &endp, 10);
    if (endp != svc && *endp == '\0' && p >= 0 && p <= 65535) {
        return htons((uint16_t)p);
    }
    if (_stricmp(svc, "http") == 0) return htons(80);
    if (_stricmp(svc, "https") == 0) return htons(443);
    if (_stricmp(svc, "ftp") == 0) return htons(21);
    if (_stricmp(svc, "ssh") == 0) return htons(22);
    if (_stricmp(svc, "telnet") == 0) return htons(23);
    if (_stricmp(svc, "smtp") == 0) return htons(25);
    if (_stricmp(svc, "domain") == 0) return htons(53);
    return 0;
}

/* ---- Winsock Hooks ---- */

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *name, int namelen) {
    pfn_connect real_conn = get_real_connect();
    if (!real_conn) {
        WSASetLastError(WSASYSCALLFAILURE);
        return SOCKET_ERROR;
    }

    if (tls_in_hook || !g_cfg || !name || namelen < (int)sizeof(struct sockaddr_in) ||
        name->sa_family != AF_INET) {
        return real_conn(s, name, namelen);
    }

    int stype = 0;
    int slen = sizeof(stype);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) != 0 || stype != SOCK_STREAM) {
        return real_conn(s, name, namelen);
    }

    const struct sockaddr_in *sin = (const struct sockaddr_in *)name;
    if (pc_is_localnet(g_cfg, sin->sin_addr.s_addr)) {
        return real_conn(s, name, namelen);
    }

    tls_in_hook = 1;
    int rc = pc_connect_chain(s, g_cfg, sin, real_conn);
    tls_in_hook = 0;
    return rc;
}

static int WSAAPI hook_WSAConnect(SOCKET s, const struct sockaddr *name, int namelen,
                                  LPWSABUF lpCallerData, LPWSABUF lpCalleeData,
                                  LPQOS lpSQOS, LPQOS lpGQOS) {
    if (!orig_WSAConnect) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) orig_WSAConnect = (pfn_WSAConnect)(void *)real_get_proc(ws2, "WSAConnect");
    }

    if (tls_in_hook || !g_cfg || !name || namelen < (int)sizeof(struct sockaddr_in) ||
        name->sa_family != AF_INET) {
        return orig_WSAConnect
            ? orig_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS)
            : SOCKET_ERROR;
    }

    int stype = 0;
    int slen = sizeof(stype);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) != 0 || stype != SOCK_STREAM) {
        return orig_WSAConnect
            ? orig_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS)
            : SOCKET_ERROR;
    }

    const struct sockaddr_in *sin = (const struct sockaddr_in *)name;
    if (pc_is_localnet(g_cfg, sin->sin_addr.s_addr)) {
        return orig_WSAConnect
            ? orig_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS)
            : SOCKET_ERROR;
    }

    pfn_connect real_conn = get_real_connect();
    if (!real_conn) {
        WSASetLastError(WSASYSCALLFAILURE);
        return SOCKET_ERROR;
    }

    tls_in_hook = 1;
    int rc = pc_connect_chain(s, g_cfg, sin, real_conn);
    tls_in_hook = 0;
    return rc;
}

static struct hostent * WSAAPI hook_gethostbyname(const char *name) {
    if (!orig_gethostbyname) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) orig_gethostbyname = (pfn_gethostbyname)(void *)real_get_proc(ws2, "gethostbyname");
    }

    if (tls_in_hook || !should_fake_dns(name)) {
        return orig_gethostbyname ? orig_gethostbyname(name) : NULL;
    }

    static __declspec(thread) struct hostent tls_he;
    static __declspec(thread) char *tls_addr_list[2];
    static __declspec(thread) struct in_addr tls_addr;
    static __declspec(thread) char *tls_aliases[1];
    static __declspec(thread) char tls_name[256];

    uint32_t fake_ip = pc_fake_dns_alloc(name);
    if (fake_ip == 0) {
        return orig_gethostbyname ? orig_gethostbyname(name) : NULL;
    }

    strncpy(tls_name, name, sizeof(tls_name) - 1);
    tls_name[sizeof(tls_name) - 1] = '\0';
    tls_addr.s_addr = fake_ip;
    tls_addr_list[0] = (char *)&tls_addr;
    tls_addr_list[1] = NULL;
    tls_aliases[0] = NULL;

    tls_he.h_name = tls_name;
    tls_he.h_aliases = tls_aliases;
    tls_he.h_addrtype = AF_INET;
    tls_he.h_length = 4;
    tls_he.h_addr_list = tls_addr_list;

    pc_log("DNS-resolve (gethostbyname): %s\n", tls_name);
    return &tls_he;
}

static int WSAAPI hook_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName,
                                   const ADDRINFOA *pHints, PADDRINFOA *ppResult) {
    if (!orig_getaddrinfo) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) orig_getaddrinfo = (pfn_getaddrinfo)(void *)real_get_proc(ws2, "getaddrinfo");
    }

    if (tls_in_hook || !ppResult || !should_fake_dns(pNodeName)) {
        return orig_getaddrinfo
            ? orig_getaddrinfo(pNodeName, pServiceName, pHints, ppResult)
            : EAI_FAIL;
    }

    if (pHints) {
        if ((pHints->ai_family != AF_UNSPEC && pHints->ai_family != AF_INET) ||
            (pHints->ai_flags & AI_PASSIVE)) {
            return orig_getaddrinfo
                ? orig_getaddrinfo(pNodeName, pServiceName, pHints, ppResult)
                : EAI_FAIL;
        }
    }

    uint32_t fake_ip = pc_fake_dns_alloc(pNodeName);
    if (fake_ip == 0) {
        return EAI_MEMORY;
    }

    ADDRINFOA *ai = (ADDRINFOA *)calloc(1, sizeof(ADDRINFOA));
    struct sockaddr_in *sin = (struct sockaddr_in *)calloc(1, sizeof(struct sockaddr_in));
    if (!ai || !sin) {
        free(ai);
        free(sin);
        return EAI_MEMORY;
    }

    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = fake_ip;
    sin->sin_port = parse_service_port(pServiceName);

    ai->ai_family = AF_INET;
    ai->ai_socktype = (pHints && pHints->ai_socktype) ? pHints->ai_socktype : SOCK_STREAM;
    ai->ai_protocol = (pHints && pHints->ai_protocol) ? pHints->ai_protocol : IPPROTO_TCP;
    ai->ai_addrlen = sizeof(struct sockaddr_in);
    ai->ai_addr = (struct sockaddr *)sin;
    ai->ai_canonname = NULL;
    ai->ai_next = NULL;

    pc_fake_dns_track_addrinfo(ai);
    *ppResult = ai;
    pc_log("DNS-resolve (getaddrinfo): %s\n", pNodeName);
    return 0;
}

static int WSAAPI hook_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName,
                                    const ADDRINFOW *pHints, PADDRINFOW *ppResult) {
    if (!orig_GetAddrInfoW) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) orig_GetAddrInfoW = (pfn_GetAddrInfoW)(void *)real_get_proc(ws2, "GetAddrInfoW");
    }

    if (tls_in_hook || !ppResult || !pNodeName || !pNodeName[0] || !g_cfg || !g_cfg->proxy_dns) {
        return orig_GetAddrInfoW
            ? orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult)
            : EAI_FAIL;
    }

    char node_a[256] = {0};
    char svc_a[64] = {0};
    WideCharToMultiByte(CP_UTF8, 0, pNodeName, -1, node_a, sizeof(node_a), NULL, NULL);
    if (pServiceName) {
        WideCharToMultiByte(CP_UTF8, 0, pServiceName, -1, svc_a, sizeof(svc_a), NULL, NULL);
    }

    if (!should_fake_dns(node_a)) {
        return orig_GetAddrInfoW
            ? orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult)
            : EAI_FAIL;
    }

    if (pHints) {
        if ((pHints->ai_family != AF_UNSPEC && pHints->ai_family != AF_INET) ||
            (pHints->ai_flags & AI_PASSIVE)) {
            return orig_GetAddrInfoW
                ? orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult)
                : EAI_FAIL;
        }
    }

    uint32_t fake_ip = pc_fake_dns_alloc(node_a);
    if (fake_ip == 0) {
        return EAI_MEMORY;
    }

    ADDRINFOW *ai = (ADDRINFOW *)calloc(1, sizeof(ADDRINFOW));
    struct sockaddr_in *sin = (struct sockaddr_in *)calloc(1, sizeof(struct sockaddr_in));
    if (!ai || !sin) {
        free(ai);
        free(sin);
        return EAI_MEMORY;
    }

    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = fake_ip;
    sin->sin_port = parse_service_port(svc_a);

    ai->ai_family = AF_INET;
    ai->ai_socktype = (pHints && pHints->ai_socktype) ? pHints->ai_socktype : SOCK_STREAM;
    ai->ai_protocol = (pHints && pHints->ai_protocol) ? pHints->ai_protocol : IPPROTO_TCP;
    ai->ai_addrlen = sizeof(struct sockaddr_in);
    ai->ai_addr = (struct sockaddr *)sin;
    ai->ai_canonname = NULL;
    ai->ai_next = NULL;

    pc_fake_dns_track_addrinfo(ai);
    *ppResult = ai;
    pc_log("DNS-resolve (GetAddrInfoW): %s\n", node_a);
    return 0;
}

static void WSAAPI hook_freeaddrinfo(PADDRINFOA pAddrInfo) {
    if (pc_fake_dns_try_free_addrinfo(pAddrInfo)) {
        return;
    }
    if (!orig_freeaddrinfo) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) orig_freeaddrinfo = (pfn_freeaddrinfo)(void *)real_get_proc(ws2, "freeaddrinfo");
    }
    if (orig_freeaddrinfo) {
        orig_freeaddrinfo(pAddrInfo);
    }
}

static void WSAAPI hook_FreeAddrInfoW(PADDRINFOW pAddrInfo) {
    if (pc_fake_dns_try_free_addrinfo(pAddrInfo)) {
        return;
    }
    if (!orig_FreeAddrInfoW) {
        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (ws2) orig_FreeAddrInfoW = (pfn_FreeAddrInfoW)(void *)real_get_proc(ws2, "FreeAddrInfoW");
    }
    if (orig_FreeAddrInfoW) {
        orig_FreeAddrInfoW(pAddrInfo);
    }
}

/* ---- Loader & Process Hooks ---- */

static HMODULE WINAPI hook_LoadLibraryA(LPCSTR lpLibFileName);
static HMODULE WINAPI hook_LoadLibraryW(LPCWSTR lpLibFileName);
static HMODULE WINAPI hook_LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
static HMODULE WINAPI hook_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
static FARPROC WINAPI hook_GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
static BOOL WINAPI hook_CreateProcessA(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                       BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
static BOOL WINAPI hook_CreateProcessW(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                       BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);

static const pc_iat_hook_t g_iat_hooks[] = {
    { "ws2_32.dll",   "connect",         4,  (void *)hook_connect,         (void **)&orig_connect },
    { "ws2_32.dll",   "WSAConnect",      46, (void *)hook_WSAConnect,      (void **)&orig_WSAConnect },
    { "ws2_32.dll",   "gethostbyname",   52, (void *)hook_gethostbyname,   (void **)&orig_gethostbyname },
    { "ws2_32.dll",   "getaddrinfo",     0,  (void *)hook_getaddrinfo,     (void **)&orig_getaddrinfo },
    { "ws2_32.dll",   "GetAddrInfoW",    0,  (void *)hook_GetAddrInfoW,    (void **)&orig_GetAddrInfoW },
    { "ws2_32.dll",   "freeaddrinfo",    0,  (void *)hook_freeaddrinfo,    (void **)&orig_freeaddrinfo },
    { "ws2_32.dll",   "FreeAddrInfoW",   0,  (void *)hook_FreeAddrInfoW,   (void **)&orig_FreeAddrInfoW },
    { "kernel32.dll", "LoadLibraryA",    0,  (void *)hook_LoadLibraryA,    (void **)&orig_LoadLibraryA },
    { "kernel32.dll", "LoadLibraryW",    0,  (void *)hook_LoadLibraryW,    (void **)&orig_LoadLibraryW },
    { "kernel32.dll", "LoadLibraryExA",  0,  (void *)hook_LoadLibraryExA,  (void **)&orig_LoadLibraryExA },
    { "kernel32.dll", "LoadLibraryExW",  0,  (void *)hook_LoadLibraryExW,  (void **)&orig_LoadLibraryExW },
    { "kernel32.dll", "GetProcAddress",  0,  (void *)hook_GetProcAddress,  (void **)&orig_GetProcAddress },
    { "kernel32.dll", "CreateProcessA",  0,  (void *)hook_CreateProcessA,  (void **)&orig_CreateProcessA },
    { "kernel32.dll", "CreateProcessW",  0,  (void *)hook_CreateProcessW,  (void **)&orig_CreateProcessW },
};

static HMODULE WINAPI hook_LoadLibraryA(LPCSTR lpLibFileName) {
    HMODULE mod = orig_LoadLibraryA ? orig_LoadLibraryA(lpLibFileName) : LoadLibraryA(lpLibFileName);
    if (mod && !tls_in_hook) {
        pc_iat_patch_module(mod, g_iat_hooks, _countof(g_iat_hooks));
    }
    return mod;
}

static HMODULE WINAPI hook_LoadLibraryW(LPCWSTR lpLibFileName) {
    HMODULE mod = orig_LoadLibraryW ? orig_LoadLibraryW(lpLibFileName) : LoadLibraryW(lpLibFileName);
    if (mod && !tls_in_hook) {
        pc_iat_patch_module(mod, g_iat_hooks, _countof(g_iat_hooks));
    }
    return mod;
}

static HMODULE WINAPI hook_LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = orig_LoadLibraryExA
        ? orig_LoadLibraryExA(lpLibFileName, hFile, dwFlags)
        : LoadLibraryExA(lpLibFileName, hFile, dwFlags);
    if (mod && !tls_in_hook && !(dwFlags & (LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE))) {
        pc_iat_patch_module(mod, g_iat_hooks, _countof(g_iat_hooks));
    }
    return mod;
}

static HMODULE WINAPI hook_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = orig_LoadLibraryExW
        ? orig_LoadLibraryExW(lpLibFileName, hFile, dwFlags)
        : LoadLibraryExW(lpLibFileName, hFile, dwFlags);
    if (mod && !tls_in_hook && !(dwFlags & (LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE))) {
        pc_iat_patch_module(mod, g_iat_hooks, _countof(g_iat_hooks));
    }
    return mod;
}

static FARPROC WINAPI hook_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    FARPROC res = orig_GetProcAddress ? orig_GetProcAddress(hModule, lpProcName) : GetProcAddress(hModule, lpProcName);
    if (!res || tls_in_hook || !hModule) {
        return res;
    }

    HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
    HMODULE wsock = GetModuleHandleW(L"wsock32.dll");
    if (hModule != ws2 && hModule != wsock) {
        return res;
    }

    int by_ord = ((ULONG_PTR)lpProcName <= 0xFFFFu);
    WORD ord = by_ord ? (WORD)(ULONG_PTR)lpProcName : 0;

    for (size_t i = 0; i < _countof(g_iat_hooks); i++) {
        const pc_iat_hook_t *h = &g_iat_hooks[i];
        if (strcmp(h->dll_name, "ws2_32.dll") != 0) {
            continue;
        }
        int matched = by_ord ? (h->ordinal != 0 && ord == h->ordinal)
                             : (h->func_name && strcmp(lpProcName, h->func_name) == 0);
        if (matched) {
            if (h->orig_fn && *h->orig_fn == NULL) {
                *h->orig_fn = (void *)res;
            }
            return (FARPROC)h->hook_fn;
        }
    }
    return res;
}

static void inject_child_if_x64(HANDLE hProcess, HANDLE hThread, DWORD orig_flags) {
    if (g_dll_path[0] && pc_is_process_x64(hProcess)) {
        pc_inject_dll(hProcess, g_dll_path);
    }
    if (!(orig_flags & CREATE_SUSPENDED)) {
        ResumeThread(hThread);
    }
}

static BOOL WINAPI hook_CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine,
                                       LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                       LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                       BOOL bInheritHandles, DWORD dwCreationFlags,
                                       LPVOID lpEnvironment, LPCSTR lpCurrentDirectory,
                                       LPSTARTUPINFOA lpStartupInfo,
                                       LPPROCESS_INFORMATION lpProcessInformation) {
    DWORD orig_flags = dwCreationFlags;
    BOOL ok = orig_CreateProcessA
        ? orig_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
                              lpThreadAttributes, bInheritHandles, dwCreationFlags | CREATE_SUSPENDED,
                              lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation)
        : CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
                         lpThreadAttributes, bInheritHandles, dwCreationFlags | CREATE_SUSPENDED,
                         lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);

    if (ok && lpProcessInformation) {
        inject_child_if_x64(lpProcessInformation->hProcess, lpProcessInformation->hThread, orig_flags);
    }
    return ok;
}

static BOOL WINAPI hook_CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                       LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                       LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                       BOOL bInheritHandles, DWORD dwCreationFlags,
                                       LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
                                       LPSTARTUPINFOW lpStartupInfo,
                                       LPPROCESS_INFORMATION lpProcessInformation) {
    DWORD orig_flags = dwCreationFlags;
    BOOL ok = orig_CreateProcessW
        ? orig_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                              lpThreadAttributes, bInheritHandles, dwCreationFlags | CREATE_SUSPENDED,
                              lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation)
        : CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                         lpThreadAttributes, bInheritHandles, dwCreationFlags | CREATE_SUSPENDED,
                         lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);

    if (ok && lpProcessInformation) {
        inject_child_if_x64(lpProcessInformation->hProcess, lpProcessInformation->hThread, orig_flags);
    }
    return ok;
}

void pc_hooks_init(HMODULE self_mod, pc_config_t *cfg, const wchar_t *dll_path) {
    g_cfg = cfg;
    pc_iat_set_self_module(self_mod);
    if (dll_path) {
        wcsncpy(g_dll_path, dll_path, MAX_PATH - 1);
        g_dll_path[MAX_PATH - 1] = L'\0';
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        orig_GetProcAddress = (pfn_GetProcAddress)(void *)GetProcAddress(k32, "GetProcAddress");
        orig_LoadLibraryA = (pfn_LoadLibraryA)(void *)GetProcAddress(k32, "LoadLibraryA");
        orig_LoadLibraryW = (pfn_LoadLibraryW)(void *)GetProcAddress(k32, "LoadLibraryW");
        orig_LoadLibraryExA = (pfn_LoadLibraryExA)(void *)GetProcAddress(k32, "LoadLibraryExA");
        orig_LoadLibraryExW = (pfn_LoadLibraryExW)(void *)GetProcAddress(k32, "LoadLibraryExW");
        orig_CreateProcessA = (pfn_CreateProcessA)(void *)GetProcAddress(k32, "CreateProcessA");
        orig_CreateProcessW = (pfn_CreateProcessW)(void *)GetProcAddress(k32, "CreateProcessW");
    }
}

void pc_hooks_install(void) {
    pc_iat_patch_all_modules(g_iat_hooks, _countof(g_iat_hooks));
}
