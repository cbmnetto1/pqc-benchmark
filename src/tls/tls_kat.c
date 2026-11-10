#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/*
 * Reaproveita, sem modificar, kat_run_ecdsa()/kat_run_mldsa() da etapa 1
 */

#include "../../include/tls_bench.h"
#include "../../include/kat.h"
#include "../../include/logger.h"

#include <stdio.h>
#include <string.h>

static const char *kat_name(int r)
{
    return r == 1 ? "PASS" : r == 0 ? "FAIL" : "NOT_RUN";
}

int cmd_kat(int argc, char **argv)
{
    const char *katdir = "kat", *env = NULL;
    int kat_e, kat_m;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--kat-dir") && i + 1 < argc) {
            katdir = argv[++i];
        } else if (!strcmp(argv[i], "--env") && i + 1 < argc) {
            env = argv[++i];
        } else {
            fprintf(stderr,
                "Uso: tls-bench kat [--kat-dir DIR] [--env ARQ]\n"
                "  --kat-dir DIR  vetores KAT            (padrao kat)\n"
                "  --env ARQ      acrescenta o resultado ao env.txt\n");
            return 64;
        }
    }

    log_printf("KNOWN ANSWER TESTS (mesmos vetores da etapa 1)\n");
    log_printf("========================================\n");
    kat_e = kat_run_ecdsa(katdir);
    kat_m = kat_run_mldsa(katdir);

    if (env) {
        FILE *f = fopen(env, "a");

        if (f) {
            fprintf(f, "kat_ecdsa=%s\n", kat_name(kat_e));
            fprintf(f, "kat_mldsa=%s\n", kat_name(kat_m));
            fclose(f);
        } else {
            log_printf("AVISO: nao foi possivel gravar em %s\n", env);
        }
    }

    log_printf("\nKAT ECDSA=%s | ML-DSA=%s\n", kat_name(kat_e), kat_name(kat_m));
    if (kat_e == 1 && kat_m == 1)
        return 0;
    log_printf("KAT nao passou para todos os algoritmos. Campanha BLOQUEADA.\n");
    return 3;
}
