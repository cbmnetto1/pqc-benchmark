#include "../include/env_info.h"
#include "../include/logger.h"

#include "git_version.h"   /* gerado pelo CMake em build/generated */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

#include <openssl/crypto.h>
#include <openssl/opensslv.h>

/* Definido pelo CMakeLists.txt: -DBUILD_CFLAGS="..." */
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

/* 1 se a CPU anuncia `flag` na linha "flags" do /proc/cpuinfo, 0 se não,
 * -1 se não for possível ler. A linha é longa, por isso o getline. */
static int cpu_flag(const char *flag)
{
    FILE *f = fopen("/proc/cpuinfo", "r");
    char *line = NULL;
    size_t cap = 0;
    int found = -1;

    if (!f)
        return -1;

    while (getline(&line, &cap, f) > 0) {
        char *p;

        if (strncmp(line, "flags", 5) != 0 || !(p = strchr(line, ':')))
            continue;
        found = 0;
        for (p = strtok(p + 1, " \t\r\n"); p; p = strtok(NULL, " \t\r\n"))
            if (strcmp(p, flag) == 0) {
                found = 1;
                break;
            }
        break;
    }
    free(line);
    fclose(f);
    return found;
}

int env_collect(const char *path, int cpu)
{
    char buf[512], sysfs[128];
    int core = cpu >= 0 ? cpu : 0;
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

    /* --- Versão do código --- */
    emit("git_commit", GIT_COMMIT);
    emit("git_dirty", GIT_DIRTY);
    if (strcmp(GIT_DIRTY, "no") != 0)
        log_printf("  AVISO: binario compilado de codigo sem commit "
                   "identificavel (git_dirty=%s)\n", GIT_DIRTY);

    /* --- Processador --- */
    if (!file_field("/proc/cpuinfo", "model name", buf, sizeof buf))
        snprintf(buf, sizeof buf, "desconhecido");
    emit("cpu_model", buf);

    snprintf(buf, sizeof buf, "%ld", sysconf(_SC_NPROCESSORS_ONLN));
    emit("cpu_logical_cores", buf);

    if (cpu >= 0)
        snprintf(buf, sizeof buf, "%d", cpu);
    else
        snprintf(buf, sizeof buf, "none");
    emit("cpu_affinity", buf);

    /* governor/frequência do núcleo medido (cpu0 se não houver afinidade) */
    snprintf(buf, sizeof buf, "cpu%d", core);
    emit("cpu_freq_source", buf);

    snprintf(sysfs, sizeof sysfs,
             "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor", core);
    if (first_line(sysfs, buf, sizeof buf))
        emit("cpu_governor", buf);
    snprintf(sysfs, sizeof sysfs,
             "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", core);
    if (first_line(sysfs, buf, sizeof buf))
        emit("cpu_max_freq_khz", buf);
    if (first_line("/sys/devices/system/cpu/intel_pstate/no_turbo",
                   buf, sizeof buf))
        emit("intel_no_turbo", buf);

    /* --- Virtualização --- */
    switch (cpu_flag("hypervisor")) {
    case 1:  emit("virtualized", "yes"); break;
    case 0:  emit("virtualized", "no"); break;
    default: emit("virtualized", "desconhecido"); break;
    }
    if (first_line("/sys/class/dmi/id/sys_vendor", buf, sizeof buf))
        emit("dmi_sys_vendor", buf);
    if (first_line("/sys/class/dmi/id/product_name", buf, sizeof buf))
        emit("dmi_product_name", buf);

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