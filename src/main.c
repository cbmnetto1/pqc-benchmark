#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <openssl/err.h>

#include "../include/algo.h"
#include "../include/bench.h"
#include "../include/env_info.h"
#include "../include/kat.h"
#include "../include/logger.h"

/* Mesma mensagem (e mesmo tamanho) para os dois algoritmos. */
static const unsigned char MESSAGE[] =
    "Mensagem experimental para teste";
#define MESSAGE_LEN (sizeof(MESSAGE) - 1)

/* Valores especiais de config.cpu */
#define CPU_AUTO  -2   /* último núcleo disponível (padrão) */
#define CPU_NONE  -1   /* não fixar (--no-pin)              */

typedef struct {
    int         samples;   /* número de amostras por algoritmo/operação */
    double      window_s;  /* janela de medição (s)                     */
    int         warmup;    /* iterações de warm-up por operação         */
    const char *outdir;
    const char *katdir;
    int         cpu;       /* núcleo, CPU_AUTO ou CPU_NONE              */
    int         skip_kat;
} config;

static void usage(const char *prog)
{
    fprintf(stderr,
        "Uso: %s [opcoes]\n"
        "  --samples N     amostras por algoritmo/operacao   (padrao 30)\n"
        "  --window S      janela de medicao em segundos     (padrao 10)\n"
        "  --warmup N      iteracoes de warm-up por operacao (padrao 200)\n"
        "  --outdir DIR    diretorio de resultados           (padrao results)\n"
        "  --kat-dir DIR   diretorio dos vetores KAT         (padrao kat)\n"
        "  --cpu N         fixa o processo no nucleo N\n"
        "                  (padrao: ultimo nucleo disponivel)\n"
        "  --no-pin        nao fixa o processo em nenhum nucleo\n"
        "  --skip-kat      pula o bloqueio por KAT\n",
        prog);
}

/* Converte o texto inteiro; rejeita vazio, lixo no final e estouro. */
static int parse_int(const char *s, int *out)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || errno == ERANGE ||
        v < INT_MIN || v > INT_MAX)
        return 0;
    *out = (int)v;
    return 1;
}

static int parse_double(const char *s, double *out)
{
    char *end;
    double v;

    errno = 0;
    v = strtod(s, &end);
    if (end == s || *end != '\0' || errno == ERANGE)
        return 0;
    *out = v;
    return 1;
}

static int parse_args(int argc, char **argv, config *c)
{
    c->samples = 30;
    c->window_s = 10.0;
    c->warmup = 200;
    c->outdir = "results";
    c->katdir = "kat";
    c->cpu = CPU_AUTO;
    c->skip_kat = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        int has_val = (i + 1 < argc);
        int ok = 1;

        if (!strcmp(a, "--samples") && has_val)      ok = parse_int(argv[++i], &c->samples);
        else if (!strcmp(a, "--window") && has_val)  ok = parse_double(argv[++i], &c->window_s);
        else if (!strcmp(a, "--warmup") && has_val)  ok = parse_int(argv[++i], &c->warmup);
        else if (!strcmp(a, "--outdir") && has_val)  c->outdir = argv[++i];
        else if (!strcmp(a, "--kat-dir") && has_val) c->katdir = argv[++i];
        else if (!strcmp(a, "--cpu") && has_val)
            ok = parse_int(argv[++i], &c->cpu) &&
                 c->cpu >= 0 && c->cpu < CPU_SETSIZE;
        else if (!strcmp(a, "--no-pin"))             c->cpu = CPU_NONE;
        else if (!strcmp(a, "--skip-kat"))           c->skip_kat = 1;
        else return 0;

        if (!ok)
            return 0;
    }
    return c->samples > 0 && c->window_s > 0.0 && c->warmup >= 0;
}

/* Maior núcleo permitido ao processo. Evita o cpu0, que no Linux atende
 * mais interrupções e tarefas do sistema; só o devolve se for o único. */
static int pick_cpu(void)
{
    cpu_set_t set;

    if (sched_getaffinity(0, sizeof set, &set) != 0)
        return -1;
    for (int i = CPU_SETSIZE - 1; i >= 0; i--)
        if (CPU_ISSET(i, &set))
            return i;
    return -1;
}

/* Fixa o processo conforme cfg.cpu. Devolve o núcleo fixado ou -1. */
static int pin_cpu(int cpu)
{
    cpu_set_t set;

    if (cpu == CPU_NONE) {
        log_printf("afinidade: nao fixada (--no-pin)\n");
        return -1;
    }
    if (cpu == CPU_AUTO)
        cpu = pick_cpu();
    if (cpu < 0) {
        log_printf("AVISO: nenhum nucleo disponivel encontrado; "
                   "rodando sem afinidade fixa\n");
        return -1;
    }

    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0) {
        log_printf("AVISO: nao foi possivel fixar no nucleo %d: %s; "
                   "rodando sem afinidade fixa\n", cpu, strerror(errno));
        return -1;
    }
    log_printf("afinidade: processo fixado no nucleo %d\n", cpu);
    return cpu;
}

static void utc_stamp(char *out, size_t n, const char *fmt)
{
    time_t t = time(NULL);
    struct tm tmv;

    if (gmtime_r(&t, &tmv))
        strftime(out, n, fmt, &tmv);
    else
        snprintf(out, n, "unknown");
}

/* Cria o diretório. Com must_be_new, um diretório já existente é erro
 * (evita que duas execuções no mesmo segundo se sobrescrevam). */
static int ensure_dir(const char *path, int must_be_new)
{
    if (mkdir(path, 0755) == 0 || (errno == EEXIST && !must_be_new))
        return 1;
    fprintf(stderr, "Nao foi possivel criar %s: %s\n",
            path, strerror(errno));
    return 0;
}

/* Copia a fila de erros do OpenSSL para o log (stdout + raw.log). */
static int log_ossl_error(const char *str, size_t len, void *u)
{
    (void)u;
    log_printf("    %.*s", (int)len, str);
    return 1;
}

int main(int argc, char **argv)
{
    config cfg;
    char run_id[32], rundir[512], path[600], ts[40];
    const algo_ops *ALGOS[2] = { &ALGO_ECDSA, &ALGO_MLDSA };
    FILE *csv;
    int kat_e, kat_m, pinned;
    unsigned long long total_errors = 0;

    if (!parse_args(argc, argv, &cfg)) {
        usage(argv[0]);
        return 64;
    }

    /* ---------- 1. Inicialização do ambiente ---------- */
    utc_stamp(run_id, sizeof run_id, "%Y%m%dT%H%M%SZ");
    if (!ensure_dir(cfg.outdir, 0))
        return 1;
    snprintf(rundir, sizeof rundir, "%s/run_%s", cfg.outdir, run_id);
    if (!ensure_dir(rundir, 1))
        return 1;

    snprintf(path, sizeof path, "%s/raw.log", rundir);
    if (!log_open(path)) {
        fprintf(stderr, "Nao foi possivel abrir %s\n", path);
        return 1;
    }

    log_printf("Crypto Benchmark Experimental - ECDSA P-384 vs ML-DSA-65\n");
    log_printf("========================================\n");
    log_printf("run_id   : %s\n", run_id);
    log_printf("amostras : %d | janela: %.1f s | warm-up: %d it/op\n",
               cfg.samples, cfg.window_s, cfg.warmup);
    log_printf("duracao estimada: ~%.0f min\n",
               cfg.samples * 2.0 * OP_COUNT * cfg.window_s / 60.0);
    log_printf("mensagem : %zu bytes (identica para ambos)\n", MESSAGE_LEN);

    pinned = pin_cpu(cfg.cpu);
    /* Núcleo pedido explicitamente e não aplicado: não rodar algo diferente
     * do que foi pedido. No modo automático, segue sem afinidade. */
    if (cfg.cpu >= 0 && pinned != cfg.cpu) {
        log_printf("Nucleo %d pedido em --cpu nao pode ser usado. "
                   "Abortando.\n", cfg.cpu);
        log_close();
        return 1;
    }

    snprintf(path, sizeof path, "%s/env.txt", rundir);
    env_collect(path, pinned);

    /* ---------- 2. Known Answer Tests ---------- */
    log_printf("\n========================================\n");
    log_printf("ETAPA 2 - KNOWN ANSWER TESTS\n");
    log_printf("========================================\n");
    kat_e = kat_run_ecdsa(cfg.katdir);
    kat_m = kat_run_mldsa(cfg.katdir);

    {
        FILE *env = fopen(path, "a");

        if (env) {
            fprintf(env, "kat_ecdsa=%s\n",
                    kat_e == 1 ? "PASS" : kat_e == 0 ? "FAIL" : "NOT_RUN");
            fprintf(env, "kat_mldsa=%s\n",
                    kat_m == 1 ? "PASS" : kat_m == 0 ? "FAIL" : "NOT_RUN");
            fprintf(env, "kat_skipped=%d\n", cfg.skip_kat);
            fclose(env);
        }
    }

    if (!(kat_e == 1 && kat_m == 1)) {
        if (!cfg.skip_kat) {
            log_printf("\nKAT nao passou para todos os algoritmos "
                       "(ECDSA=%d, ML-DSA=%d).\n"
                       "Benchmark BLOQUEADO. Corrija a causa ou, apenas para "
                       "testes de desenvolvimento, use --skip-kat.\n",
                       kat_e, kat_m);
            log_close();
            return 3;
        }
        log_printf("\nAVISO: KAT ignorado (--skip-kat). Resultados NAO "
                   "validos como dados finais.\n");
    }

    /* ---------- 3. Verificação funcional preliminar ---------- */
    log_printf("\n========================================\n");
    log_printf("ETAPA 3 - VERIFICACAO FUNCIONAL PRELIMINAR\n");
    log_printf("========================================\n");
    for (int i = 0; i < 2; i++) {
        if (!functional_check(ALGOS[i], MESSAGE, MESSAGE_LEN)) {
            log_printf("\nVerificacao funcional FALHOU para %s. Abortando.\n",
                       ALGOS[i]->variant);
            ERR_print_errors_cb(log_ossl_error, NULL);
            log_close();
            return 4;
        }
    }

    /* ---------- 4. Warm-up (resultados descartados) ---------- */
    log_printf("\n========================================\n");
    log_printf("ETAPA 4 - WARM-UP (descartado)\n");
    log_printf("========================================\n");
    for (int i = 0; i < 2; i++) {
        bench_ctx c;

        if (!bench_ctx_init(&c, ALGOS[i], MESSAGE, MESSAGE_LEN)) {
            log_printf("Falha ao preparar %s para warm-up.\n",
                       ALGOS[i]->variant);
            log_close();
            return 5;
        }
        bench_warmup(&c, cfg.warmup);
        bench_ctx_free(&c);
        log_printf("  %s: ok\n", ALGOS[i]->variant);
    }

    /* ---------- 5. Campanha de medição ---------- */
    snprintf(path, sizeof path, "%s/results.csv", rundir);
    csv = fopen(path, "w");
    if (!csv) {
        log_printf("Nao foi possivel criar %s\n", path);
        log_close();
        return 1;
    }
    fprintf(csv,
        "run_id,timestamp_utc,sample,position,algorithm,variant,parameters,"
        "operation,window_s_requested,elapsed_s,operations,errors,"
        "ops_per_sec,signature_bytes_avg,public_key_bytes,message_bytes,"
        "openssl_version\n");
    fflush(csv);

    log_printf("\n========================================\n");
    log_printf("ETAPA 5 - MEDICAO\n");
    log_printf("========================================\n");

    for (int s = 1; s <= cfg.samples; s++) {
        /* ordem alternada: amostras impares ECDSA->ML-DSA, pares o inverso */
        for (int p = 0; p < 2; p++) {
            const algo_ops *a = ALGOS[(s % 2 == 1) ? p : 1 - p];
            bench_ctx c;

            if (!bench_ctx_init(&c, a, MESSAGE, MESSAGE_LEN)) {
                log_printf("Falha ao preparar %s (amostra %d).\n",
                           a->variant, s);
                fclose(csv);
                log_close();
                return 5;
            }

            for (int op = 0; op < OP_COUNT; op++) {
                bench_result r;
                double rate;

                bench_window(&c, (bench_op)op, cfg.window_s, &r);
                rate = (double)r.ops / r.elapsed_s;
                total_errors += r.errors;

                utc_stamp(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ");
                fprintf(csv,
                    "%s,%s,%d,%d,%s,%s,%s,%s,%.3f,%.6f,%llu,%llu,%.3f,"
                    "%.1f,%zu,%zu,\"%s\"\n",
                    run_id, ts, s, p + 1, a->name, a->variant, a->params,
                    bench_op_name((bench_op)op), cfg.window_s, r.elapsed_s,
                    r.ops, r.errors, rate, c.sig_len_avg, c.pk_len,
                    MESSAGE_LEN, OpenSSL_version(OPENSSL_VERSION));
                fflush(csv);

                log_printf("  amostra %3d/%d | %-9s | %-9s | %-9s | "
                           "%10llu ops | %12.2f ops/s%s\n",
                           s, cfg.samples, p == 0 ? "1a posicao" : "2a posicao",
                           a->variant, bench_op_name((bench_op)op),
                           r.ops, rate,
                           r.errors ? "  [ERROS NA JANELA]" : "");
            }
            bench_ctx_free(&c);
        }
    }

    fclose(csv);
    log_printf("\nConcluido. Resultados em: %s\n", rundir);
    if (total_errors) {
        log_printf("ATENCAO: %llu operacoes falharam durante a medicao.\n",
                   total_errors);
        log_close();
        return 2;
    }
    log_close();
    return 0;
}