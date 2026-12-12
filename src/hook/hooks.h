#ifndef PC_HOOKS_H
#define PC_HOOKS_H

#include "common/config.h"
#include <windows.h>

void pc_hooks_init(HMODULE self_mod, pc_config_t *cfg, const wchar_t *dll_path);
void pc_hooks_install(void);

#endif /* PC_HOOKS_H */
