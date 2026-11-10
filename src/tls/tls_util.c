#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../../include/tls_bench.h"
#include "../../include/ecdsa_p384.h"
#include "../../include/mldsa_65.h"
#include "../../include/logger.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>

#include <openssl/err.h>

/*
 * Mesma geração de chaves da etapa 1 (ecdsa_p384.c / mldsa_65.c).
 */
const tls_algo TLS_ALGOS[TLS_ALGO_COUNT] = {
    { "ecdsa", "ECDSA",  "P-384",     "ecdsa_secp384r1_sha384",
      "SHA384", "EC",        ecdsa_p384_keygen },
    { "mldsa", "ML-DSA", "ML-DSA-65", "mldsa65",
      NULL,     "ML-DSA-65", mldsa_65_keygen },
};

const tls_algo *tb_algo_find(const char *key)
{
    if (!key)
        return NULL;
    for (int i = 0; i < TLS_ALGO_COUNT; i++)
        if (!strcmp(key, TLS_ALGOS[i].key) ||
            !strcmp(key, TLS_ALGOS[i].variant))
            return &TLS_ALGOS[i];
    return NULL;
}

const tls_algo *tb_algo_other(const tls_algo *a)
{
    return a == &TLS_ALGOS[0] ? &TLS_ALGOS[1] : &TLS_ALGOS[0];
}

/* ------------------------------------------------------------------ */

uint64_t tb_now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void tb_sleep_until_ns(uint64_t deadline_ns)
{
    struct timespec ts;

    ts.tv_sec = (time_t)(deadline_ns / 1000000000ULL);
    ts.tv_nsec = (long)(deadline_ns % 1000000000ULL);
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR)
        ;
}

void tb_utc_stamp(char *out, size_t n, const char *fmt)
{
    time_t t = time(NULL);
    struct tm tmv;

    if (gmtime_r(&t, &tmv))
        strftime(out, n, fmt, &tmv);
    else
        snprintf(out, n, "unknown");
}

/* Mesma validação estrita da etapa 1: rejeita vazio, lixo e estouro. */
int tb_parse_int(const char *s, int *out)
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

int tb_parse_double(const char *s, double *out)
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

int tb_parse_cpulist(const char *s, cpu_set_t *set)
{
    const char *p = s;
    int count = 0;

    CPU_ZERO(set);
    if (!s || !*s)
        return -1;

    while (*p) {
        char *end;
        long a, b;

        errno = 0;
        a = strtol(p, &end, 10);
        if (end == p || errno || a < 0 || a >= CPU_SETSIZE)
            return -1;
        b = a;
        p = end;
        if (*p == '-') {
            p++;
            b = strtol(p, &end, 10);
            if (end == p || errno || b < a || b >= CPU_SETSIZE)
                return -1;
            p = end;
        }
        for (long i = a; i <= b; i++)
            if (!CPU_ISSET((size_t)i, set)) {
                CPU_SET((size_t)i, set);
                count++;
            }
        if (*p == ',') {
            p++;
            if (!*p)
                return -1;
        } else if (*p) {
            return -1;
        }
    }
    return count;
}

int tb_pin(const char *cpulist)
{
    cpu_set_t set;
    int n;

    if (!cpulist) {
        log_printf("afinidade: nao fixada\n");
        return 0;
    }
    n = tb_parse_cpulist(cpulist, &set);
    if (n <= 0) {
        log_printf("lista de nucleos invalida: %s\n", cpulist);
        return -1;
    }
    /* sched_setaffinity(0) vale para a thread atual; as threads criadas
     * depois herdam a máscara. */
    if (sched_setaffinity(0, sizeof set, &set) != 0) {
        log_printf("nao foi possivel fixar nos nucleos %s: %s\n",
                   cpulist, strerror(errno));
        return -1;
    }
    log_printf("afinidade: nucleos %s (%d)\n", cpulist, n);
    return n;
}

int tb_sock_tune(int fd, int timeout_s)
{
    int one = 1;
    struct timeval tv;

    tv.tv_sec = timeout_s;
    tv.tv_usec = 0;
    /* NODELAY: o OpenSSL escreve o voo do servidor em várias chamadas;
     * com Nagle + delayed ACK surgiriam atrasos alheios à assinatura. */
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0;
}

int tb_mkdir(const char *path)
{
    if (mkdir(path, 0755) == 0 || errno == EEXIST)
        return 1;
    log_printf("Nao foi possivel criar %s: %s\n", path, strerror(errno));
    return 0;
}

FILE *tb_csv_open(const char *path, const char *header)
{
    FILE *f = fopen(path, "a");

    if (!f) {
        log_printf("Nao foi possivel abrir %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) == 0 && ftell(f) == 0) {
        fputs(header, f);
        fflush(f);
    }
    return f;
}

SSL_CTX *tb_ctx_new(int is_server, const char *groups, const char *sigalgs)
{
    SSL_CTX *ctx = SSL_CTX_new(is_server ? TLS_server_method()
                                         : TLS_client_method());

    if (!ctx) {
        tb_log_ossl_errors();
        return NULL;
    }

    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)) {
        log_printf("Falha ao fixar TLS 1.3\n");
        goto err;
    }
    if (!SSL_CTX_set_ciphersuites(ctx, TB_DEFAULT_CIPHERSUITE)) {
        log_printf("Ciphersuite nao aceita: %s\n", TB_DEFAULT_CIPHERSUITE);
        goto err;
    }
    if (!SSL_CTX_set1_groups_list(ctx, groups)) {
        log_printf("Grupo(s) nao aceito(s): %s\n", groups);
        goto err;
    }
    if (!SSL_CTX_set1_sigalgs_list(ctx, sigalgs)) {
        log_printf("Sigalg(s) nao aceito(s): %s "
                   "(confira: openssl list -tls-signature-algorithms)\n",
                   sigalgs);
        goto err;
    }

    /*
     * Sem retomada de sessão: o experimento mede o handshake completo, não a retomada.
     */
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (is_server && !SSL_CTX_set_num_tickets(ctx, 0)) {
        log_printf("Falha ao desativar session tickets\n");
        goto err;
    }
    return ctx;

err:
    tb_log_ossl_errors();
    SSL_CTX_free(ctx);
    return NULL;
}

static int ossl_err_cb(const char *str, size_t len, void *u)
{
    (void)u;
    log_printf("    %.*s", (int)len, str);
    return 1;
}

void tb_log_ossl_errors(void)
{
    ERR_print_errors_cb(ossl_err_cb, NULL);
}

/* ------------------------------------------------------------------ */

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;

    return (x > y) - (x < y);
}

static double pct_sorted(const double *v, size_t n, double p)
{
    double h = (double)(n - 1) * p;
    size_t lo = (size_t)h;

    if (lo + 1 >= n)
        return v[n - 1];
    return v[lo] + (h - (double)lo) * (v[lo + 1] - v[lo]);
}

void tb_compute_stats(const double *v, size_t n, tb_stats *s)
{
    double *t, sum = 0.0;

    memset(s, 0, sizeof *s);
    s->n = n;
    if (n == 0)
        return;
    t = malloc(n * sizeof *t);
    if (!t)
        return;
    memcpy(t, v, n * sizeof *t);
    qsort(t, n, sizeof *t, cmp_double);
    for (size_t i = 0; i < n; i++)
        sum += t[i];
    s->min = t[0];
    s->max = t[n - 1];
    s->mean = sum / (double)n;
    s->median = pct_sorted(t, n, 0.50);
    s->p95 = pct_sorted(t, n, 0.95);
    s->p99 = pct_sorted(t, n, 0.99);
    free(t);
}
