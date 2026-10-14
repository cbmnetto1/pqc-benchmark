#include "../include/env_info.h"
#include "../include/logger.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

#include <openssl/crypto.h>
#include <openssl/opensslv.h>

/* Definido pelo Makefile: -DBUILD_CFLAGS='"..."' */
#ifndef BUILD_CFLAGS
#define BUILD_CFLAGS "desconhecido"
#endif

static FILE *g_env = NULL;

static void emit(const char *key, const char *value)
{
    if (g_env)
        fprintf(g_env, "%s=%s\n", key, value);
    log_printf("  %-26s %s\n", key, value);
}

/* Procura "chave<espaços>(:|=)valor" em um arquivo tipo /proc/cpuinfo. */
static int file_field(const char *path, const char *key,
                      char *out, size_t n)
{
    FILE *f = fopen(path, "r");
    char line[512];
    size_t kl = strlen(key);
    int found = 0;

    if (!f)
        return 0;

    while (fgets(line, sizeof line, f)) {
        char *p;
        size_t l;

        if (strncmp(line, key, kl) != 0)
            continue;
        p = line + kl;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p != ':' && *p != '=')
            continue;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '"')
            p++;
        l = strcspn(p, "\"\r\n");
        if (l >= n)
            l = n - 1;
        memcpy(out, p, l);
        out[l] = '\0';
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

static int first_line(const char *path, char *out, size_t n)
{
    FILE *f = fopen(path, "r");

    if (!f)
        return 0;
    if (!fgets(out, (int)n, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    out[strcspn(out, "\r\n")] = '\0';
    return 1;
}

int env_collect(const char *path)
{
    char buf[512];
    struct utsname un;
    time_t now = time(NULL);
    struct tm tmv;

    g_env = fopen(path, "w");

    log_printf("\nAMBIENTE EXPERIMENTAL\n");
    log_printf("----------------------------------------\n");

    if (gmtime_r(&now, &tmv)) {
        strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tmv);
        emit("timestamp_utc", buf);
    }

    /* --- Bibliotecas --- */
    emit("openssl_runtime", OpenSSL_version(OPENSSL_VERSION));
    emit("openssl_header_version", OPENSSL_VERSION_TEXT);
#ifdef OPENSSL_FULL_VERSION_STRING
    emit("openssl_full_version", OpenSSL_version(OPENSSL_FULL_VERSION_STRING));
#endif
    emit("openssl_build_cflags", OpenSSL_version(OPENSSL_CFLAGS));
    emit("openssl_built_on", OpenSSL_version(OPENSSL_BUILT_ON));
    emit("openssl_platform", OpenSSL_version(OPENSSL_PLATFORM));

    /* --- Compilador --- */
#if defined(__clang__)
    snprintf(buf, sizeof buf, "clang %s", __clang_version__);
#elif defined(__GNUC__)
    snprintf(buf, sizeof buf, "gcc %s", __VERSION__);
#else
    snprintf(buf, sizeof buf, "desconhecido");
#endif
    emit("compiler", buf);
    emit("compile_flags", BUILD_CFLAGS);
    emit("compiled_date", __DATE__ " " __TIME__);

    /* --- Processador --- */
    if (!file_field("/proc/cpuinfo", "model name", buf, sizeof buf))
        snprintf(buf, sizeof buf, "desconhecido");
    emit("cpu_model", buf);

    snprintf(buf, sizeof buf, "%ld", sysconf(_SC_NPROCESSORS_ONLN));
    emit("cpu_logical_cores", buf);

    if (first_line("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
                   buf, sizeof buf))
        emit("cpu_governor", buf);
    if (first_line("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
                   buf, sizeof buf))
        emit("cpu_max_freq_khz", buf);
    if (first_line("/sys/devices/system/cpu/intel_pstate/no_turbo",
                   buf, sizeof buf))
        emit("intel_no_turbo", buf);

    /* --- Memória --- */
    if (file_field("/proc/meminfo", "MemTotal", buf, sizeof buf))
        emit("mem_total", buf);

    /* --- Sistema operacional --- */
    if (uname(&un) == 0) {
        snprintf(buf, sizeof buf, "%s %s %s", un.sysname, un.release,
                 un.machine);
        emit("kernel", buf);
    }
    if (file_field("/etc/os-release", "PRETTY_NAME", buf, sizeof buf))
        emit("os", buf);

    log_printf("----------------------------------------\n");

    if (g_env) {
        fclose(g_env);
        g_env = NULL;
    }
    return 1;
}