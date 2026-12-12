#ifndef PC_IAT_HOOK_H
#define PC_IAT_HOOK_H

#include <windows.h>
#include <stddef.h>

typedef struct {
    const char *dll_name;
    const char *func_name;
    WORD ordinal;
    void *hook_fn;
    void **orig_fn;
} pc_iat_hook_t;

void pc_iat_set_self_module(HMODULE self_mod);
void pc_iat_patch_module(HMODULE mod, const pc_iat_hook_t *hooks, size_t hook_count);
void pc_iat_patch_all_modules(const pc_iat_hook_t *hooks, size_t hook_count);

#endif /* PC_IAT_HOOK_H */
