#include "inject.h"

#include <wchar.h>

int pc_is_process_x64(HANDLE hProcess) {
    BOOL is_wow64 = FALSE;
    if (!IsWow64Process(hProcess, &is_wow64)) {
        return 0;
    }
    return is_wow64 ? 0 : 1;
}

int pc_inject_dll(HANDLE hProcess, const wchar_t *dll_path) {
    if (!hProcess || !dll_path || !dll_path[0]) {
        return 0;
    }

    size_t bytes = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    void *remote_buf = VirtualAllocEx(hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_buf) {
        return 0;
    }

    if (!WriteProcessMemory(hProcess, remote_buf, dll_path, bytes, NULL)) {
        VirtualFreeEx(hProcess, remote_buf, 0, MEM_RELEASE);
        return 0;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC pLoadLibraryW = k32 ? GetProcAddress(k32, "LoadLibraryW") : NULL;
    if (!pLoadLibraryW) {
        VirtualFreeEx(hProcess, remote_buf, 0, MEM_RELEASE);
        return 0;
    }

    HANDLE hThread = CreateRemoteThread(
        hProcess,
        NULL,
        0,
        (LPTHREAD_START_ROUTINE)(void *)pLoadLibraryW,
        remote_buf,
        0,
        NULL
    );
    if (!hThread) {
        VirtualFreeEx(hProcess, remote_buf, 0, MEM_RELEASE);
        return 0;
    }

    DWORD wait_res = WaitForSingleObject(hThread, 10000);
    DWORD exit_code = 0;
    BOOL got_code = GetExitCodeThread(hThread, &exit_code);

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remote_buf, 0, MEM_RELEASE);

    if (wait_res != WAIT_OBJECT_0 || !got_code || exit_code == 0) {
        return 0;
    }

    return 1;
}
