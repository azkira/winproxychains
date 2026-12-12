#ifndef PC_INJECT_H
#define PC_INJECT_H

#include <windows.h>

int pc_is_process_x64(HANDLE hProcess);
int pc_inject_dll(HANDLE hProcess, const wchar_t *dll_path);

#endif /* PC_INJECT_H */
