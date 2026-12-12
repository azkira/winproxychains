#include "common/config.h"
#include "common/inject.h"
#include "common/log.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static void print_usage(void) {
    fwprintf(stderr,
             L"WinProxyChains - Windows x64 ProxyChains recreation\n"
             L"Usage: vibedchains.exe [-q] [-f <config_file>] <program> [args...]\n"
             L"  -q               Quiet mode (suppress proxychains logs)\n"
             L"  -f <config_file> Specify configuration file path\n");
}

static void append_quoted_arg(wchar_t **buf, size_t *cap, size_t *len, const wchar_t *arg) {
    int need_quote = (arg[0] == L'\0');
    for (const wchar_t *p = arg; *p; p++) {
        if (*p == L' ' || *p == L'\t' || *p == L'"') {
            need_quote = 1;
            break;
        }
    }

    size_t worst_case = (*len) + wcslen(arg) * 2 + 6;
    if (worst_case > *cap) {
        size_t new_cap = worst_case * 2;
        wchar_t *nb = (wchar_t *)realloc(*buf, new_cap * sizeof(wchar_t));
        if (!nb) {
            return;
        }
        *buf = nb;
        *cap = new_cap;
    }

    if (*len > 0) {
        (*buf)[(*len)++] = L' ';
    }

    if (!need_quote) {
        size_t alen = wcslen(arg);
        wmemcpy(*buf + *len, arg, alen);
        *len += alen;
        (*buf)[*len] = L'\0';
        return;
    }

    (*buf)[(*len)++] = L'"';
    for (const wchar_t *p = arg; *p;) {
        size_t backslashes = 0;
        while (*p == L'\\') {
            backslashes++;
            p++;
        }
        if (*p == L'\0') {
            for (size_t i = 0; i < backslashes * 2; i++) {
                (*buf)[(*len)++] = L'\\';
            }
            break;
        } else if (*p == L'"') {
            for (size_t i = 0; i < backslashes * 2 + 1; i++) {
                (*buf)[(*len)++] = L'\\';
            }
            (*buf)[(*len)++] = L'"';
            p++;
        } else {
            for (size_t i = 0; i < backslashes; i++) {
                (*buf)[(*len)++] = L'\\';
            }
            (*buf)[(*len)++] = *p++;
        }
    }
    (*buf)[(*len)++] = L'"';
    (*buf)[*len] = L'\0';
}

static int find_hook_dll(wchar_t *out_path, size_t out_cch) {
    wchar_t exe_dir[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return 0;
    }
    wchar_t *slash = wcsrchr(exe_dir, L'\\');
    if (!slash) {
        return 0;
    }
    *(slash + 1) = L'\0';

    const wchar_t *names[2] = { L"vibedchains_hook.dll", L"proxychains_hook.dll" };
    for (int i = 0; i < 2; i++) {
        _snwprintf(out_path, out_cch, L"%s%s", exe_dir, names[i]);
        out_path[out_cch - 1] = L'\0';
        DWORD attr = GetFileAttributesW(out_path);
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            return 1;
        }
    }
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    int quiet = 0;
    const wchar_t *cli_conf = NULL;
    int prog_idx = -1;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"-q") == 0) {
            quiet = 1;
        } else if (wcscmp(argv[i], L"-f") == 0) {
            if (i + 1 >= argc) {
                print_usage();
                return 1;
            }
            cli_conf = argv[++i];
        } else if (wcscmp(argv[i], L"-h") == 0 || wcscmp(argv[i], L"--help") == 0) {
            print_usage();
            return 0;
        } else {
            prog_idx = i;
            break;
        }
    }

    if (prog_idx < 0 || prog_idx >= argc) {
        print_usage();
        return 1;
    }

    pc_log_init();
    pc_log_set_quiet(quiet);

    wchar_t conf_path[MAX_PATH];
    if (!pc_config_find_path(cli_conf, conf_path, MAX_PATH)) {
        fwprintf(stderr, L"[proxychains] error: config file not found\n");
        pc_log_cleanup();
        return 1;
    }

    pc_config_t cfg;
    if (!pc_config_load(conf_path, &cfg)) {
        fwprintf(stderr, L"[proxychains] error: failed to load config: %s\n", conf_path);
        pc_log_cleanup();
        return 1;
    }
    if (cfg.quiet_mode) {
        pc_log_set_quiet(1);
    }

    wchar_t dll_path[MAX_PATH];
    if (!find_hook_dll(dll_path, MAX_PATH)) {
        fwprintf(stderr, L"[proxychains] error: vibedchains_hook.dll not found next to vibedchains.exe\n");
        pc_log_cleanup();
        return 1;
    }

    SetEnvironmentVariableW(L"PROXYCHAINS_CONF_FILE", conf_path);
    SetEnvironmentVariableW(L"PROXYCHAINS_DLL_PATH", dll_path);
    if (quiet) {
        SetEnvironmentVariableW(L"PROXYCHAINS_QUIET_MODE", L"1");
    }

    size_t cap = 512;
    size_t len = 0;
    wchar_t *cmdline = (wchar_t *)malloc(cap * sizeof(wchar_t));
    if (!cmdline) {
        pc_log_cleanup();
        return 1;
    }
    cmdline[0] = L'\0';

    for (int i = prog_idx; i < argc; i++) {
        append_quoted_arg(&cmdline, &cap, &len, argv[i]);
    }

    pc_log("config file found: %ls\n", conf_path);
    pc_log("preloading %ls\n", dll_path);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    if (!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        DWORD err = GetLastError();
        fwprintf(stderr, L"[proxychains] error: CreateProcessW failed (%lu) for %s\n", err, argv[prog_idx]);
        free(cmdline);
        pc_log_cleanup();
        return 1;
    }
    free(cmdline);

    if (!pc_is_process_x64(pi.hProcess)) {
        fwprintf(stderr, L"[proxychains] error: target process is 32-bit (WoW64); only x64 targets are supported\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        pc_log_cleanup();
        return 1;
    }

    if (!pc_inject_dll(pi.hProcess, dll_path)) {
        fwprintf(stderr, L"[proxychains] error: DLL injection failed\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        pc_log_cleanup();
        return 1;
    }

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    pc_log_cleanup();
    return (int)exit_code;
}
