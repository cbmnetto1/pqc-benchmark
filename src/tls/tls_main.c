#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../../include/tls_bench.h"
#include "../../include/env_info.h"
#include "../../include/logger.h"

#include <stdio.h>
#include <string.h>

static void usage(void)
{
    fprintf(stderr,
        "Uso: tls-bench <subcomando> [opcoes]\n"
        "  certs       gera as cadeias X.509 e faz a caracterizacao\n"
        "  env         grava o ambiente (--out ARQ [--cpu N])\n"
        "  kat         Known Answer Tests da etapa 1 ([--kat-dir DIR] [--env ARQ])\n"
        "  server      servidor TLS 1.3\n"
        "  validate    validacao funcional contra um servidor\n"
        "  latency     experimento 1 (handshakes sequenciais)\n"
        "  throughput  experimento 2 (conexoes por segundo)\n"
        "Use 'tls-bench <subcomando> --help' para as opcoes.\n");
}

/* Reaproveita o coletor da etapa 1: mesmo formato de env.txt. */
int cmd_env(int argc, char **argv)
{
    const char *out = "env.txt";
    int cpu = -1;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--out") && i + 1 < argc) {
            out = argv[++i];
        } else if (!strcmp(argv[i], "--cpu") && i + 1 < argc) {
            if (!tb_parse_int(argv[++i], &cpu) || cpu < 0) {
                fprintf(stderr, "--cpu invalido\n");
                return 64;
            }
        } else {
            fprintf(stderr, "Uso: tls-bench env --out ARQ [--cpu N]\n");
            return 64;
        }
    }
    return env_collect(out, cpu) ? 0 : 1;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(int, char **);
    } CMDS[] = {
        { "certs",      cmd_certs      },
        { "env",        cmd_env        },
        { "kat",        cmd_kat        },
        { "server",     cmd_server     },
        { "validate",   cmd_validate   },
        { "latency",    cmd_latency    },
        { "throughput", cmd_throughput },
    };

    if (argc < 2) {
        usage();
        return 64;
    }
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++)
        if (!strcmp(argv[1], CMDS[i].name))
            return CMDS[i].fn(argc - 1, argv + 1);

    usage();
    return 64;
}
