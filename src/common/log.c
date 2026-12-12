#include "log.h"

#include <windows.h>
#include <stdarg.h>
#include <stdio.h>

static CRITICAL_SECTION g_log_cs;
static volatile LONG g_log_cs_init = 0;
static volatile int g_quiet = 0;

void pc_log_init(void) {
    if (InterlockedCompareExchange(&g_log_cs_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_log_cs);
    }
}

void pc_log_cleanup(void) {
    if (InterlockedCompareExchange(&g_log_cs_init, 0, 1) == 1) {
        DeleteCriticalSection(&g_log_cs);
    }
}

void pc_log_set_quiet(int quiet) {
    g_quiet = quiet ? 1 : 0;
}

int pc_log_is_quiet(void) {
    return g_quiet;
}

void pc_log(const char *fmt, ...) {
    if (g_quiet) {
        return;
    }

    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (n <= 0) {
        return;
    }

    if (g_log_cs_init) {
        EnterCriticalSection(&g_log_cs);
    }

    fprintf(stderr, "[proxychains] %s", buf);
    fflush(stderr);

    if (g_log_cs_init) {
        LeaveCriticalSection(&g_log_cs);
    }
}
