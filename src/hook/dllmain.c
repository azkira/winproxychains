#include "hooks.h"
#include "fake_dns.h"
#include "common/config.h"
#include "common/log.h"

#include <windows.h>

static pc_config_t g_config;

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        pc_log_init();

        wchar_t conf_path[MAX_PATH] = {0};
        if (pc_config_find_path(NULL, conf_path, MAX_PATH) && pc_config_load(conf_path, &g_config)) {
            pc_log_set_quiet(g_config.quiet_mode);
        } else {
            pc_config_init_defaults(&g_config);
        }

        pc_fake_dns_init(g_config.remote_dns_subnet);

        wchar_t dll_path[MAX_PATH] = {0};
        if (GetEnvironmentVariableW(L"PROXYCHAINS_DLL_PATH", dll_path, MAX_PATH) == 0) {
            GetModuleFileNameW(hModule, dll_path, MAX_PATH);
        }

        pc_hooks_init(hModule, &g_config, dll_path);
        pc_hooks_install();
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        if (!lpReserved) {
            pc_fake_dns_cleanup();
            pc_log_cleanup();
        }
    }
    return TRUE;
}
