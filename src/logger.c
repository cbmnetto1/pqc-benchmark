#include "../include/logger.h"

#include <stdarg.h>
#include <stdio.h>

static FILE *g_log = NULL;

int log_open(const char *path)
{
    g_log = fopen(path, "w");
    return g_log != NULL;
}

void log_printf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);

    if (g_log) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
        fflush(g_log);
    }
}

void log_close(void)
{
    if (g_log) {
        fclose(g_log);
        g_log = NULL;
    }
}