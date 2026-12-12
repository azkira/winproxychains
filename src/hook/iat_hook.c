#define PSAPI_VERSION 2
#include "iat_hook.h"

#include <psapi.h>
#include <string.h>

static HMODULE g_self_module = NULL;

void pc_iat_set_self_module(HMODULE self_mod) {
    g_self_module = self_mod;
}

static int is_system_core_module(HMODULE mod) {
    wchar_t path[MAX_PATH];
    DWORD len = GetModuleFileNameW(mod, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return 0;
    }
    const wchar_t *base = wcsrchr(path, L'\\');
    base = base ? (base + 1) : path;

    if (_wcsicmp(base, L"ntdll.dll") == 0 ||
        _wcsicmp(base, L"kernel32.dll") == 0 ||
        _wcsicmp(base, L"kernelbase.dll") == 0 ||
        _wcsicmp(base, L"ws2_32.dll") == 0 ||
        _wcsicmp(base, L"wsock32.dll") == 0) {
        return 1;
    }
    return 0;
}

static int dll_matches_hook(const char *imp_dll, const char *hook_dll) {
    if (_stricmp(imp_dll, hook_dll) == 0) {
        return 1;
    }
    if (_stricmp(hook_dll, "ws2_32.dll") == 0 && _stricmp(imp_dll, "wsock32.dll") == 0) {
        return 1;
    }
    if (_stricmp(hook_dll, "kernel32.dll") == 0) {
        if (_stricmp(imp_dll, "kernelbase.dll") == 0 ||
            _strnicmp(imp_dll, "api-ms-win-core-libraryloader-", 30) == 0 ||
            _strnicmp(imp_dll, "api-ms-win-core-processthreads-", 31) == 0) {
            return 1;
        }
    }
    return 0;
}

void pc_iat_patch_module(HMODULE mod, const pc_iat_hook_t *hooks, size_t hook_count) {
    if (!mod || mod == g_self_module || is_system_core_module(mod)) {
        return;
    }

    BYTE *base = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }

    IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) {
        return;
    }

    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + imp_dir.VirtualAddress);
    for (; desc->Name != 0; desc++) {
        const char *imp_dll = (const char *)(base + desc->Name);
        if (desc->FirstThunk == 0) {
            continue;
        }

        IMAGE_THUNK_DATA *orig_thunk = (IMAGE_THUNK_DATA *)(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        IMAGE_THUNK_DATA *iat_thunk = (IMAGE_THUNK_DATA *)(base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0 && iat_thunk->u1.Function != 0; orig_thunk++, iat_thunk++) {
            int by_ordinal = IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal);
            WORD ord = 0;
            const char *name = NULL;

            if (by_ordinal) {
                ord = (WORD)IMAGE_ORDINAL(orig_thunk->u1.Ordinal);
            } else {
                IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + orig_thunk->u1.AddressOfData);
                name = (const char *)ibn->Name;
            }

            for (size_t i = 0; i < hook_count; i++) {
                const pc_iat_hook_t *h = &hooks[i];
                if (!dll_matches_hook(imp_dll, h->dll_name)) {
                    continue;
                }

                int matched = 0;
                if (by_ordinal) {
                    if (h->ordinal != 0 && ord == h->ordinal) {
                        matched = 1;
                    }
                } else if (name && h->func_name && strcmp(name, h->func_name) == 0) {
                    matched = 1;
                }

                if (!matched) {
                    continue;
                }

                void *cur = (void *)(uintptr_t)iat_thunk->u1.Function;
                if (cur == h->hook_fn) {
                    break;
                }

                if (h->orig_fn && *h->orig_fn == NULL) {
                    *h->orig_fn = cur;
                }

                DWORD old_prot = 0;
                if (VirtualProtect(&iat_thunk->u1.Function, sizeof(void *), PAGE_READWRITE, &old_prot)) {
                    InterlockedExchangePointer((volatile PVOID *)&iat_thunk->u1.Function, h->hook_fn);
                    VirtualProtect(&iat_thunk->u1.Function, sizeof(void *), old_prot, &old_prot);
                }
                break;
            }
        }
    }
}

void pc_iat_patch_all_modules(const pc_iat_hook_t *hooks, size_t hook_count) {
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!K32EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        return;
    }
    DWORD count = needed / sizeof(HMODULE);
    if (count > 1024) {
        count = 1024;
    }
    for (DWORD i = 0; i < count; i++) {
        pc_iat_patch_module(mods[i], hooks, hook_count);
    }
}
