#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/*
 * Cliente TLS 1.3 do experimento: validate, latency e throughput.
 */

#include "../../include/tls_bench.h"
#include "../../include/logger.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

/* ------------------------------------------------------------------ */
/* Configuração                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    const tls_algo *a;
    const char *host;
    int         port;
    const char *sni;
    const char *certdir;
    const char *cafile;
    char        cafile_buf[700];
    const char *groups;
    const char *sigalgs;
    const char *cpus;
    int         timeout_s;
    /* latency */
    int         n;
    int         warmup;
    /* throughput */
    double      window_s;
    double      warmup_s;
    int         concurrency;
    int         server_pid;
    /* rótulos do CSV */
    const char *csv;
    const char *run_id;
    const char *profile;
    int         sample;
    int         position;
    int         chain_verify;   /* -1 = padrão do modo */
    struct sockaddr_in sa;
} cli_cfg;

static void usage_client(const char *cmd)
{
    fprintf(stderr,
        "Uso: tls-bench %s --algo ecdsa|mldsa [opcoes]\n"
        "  --host IP          servidor                 (padrao %s)\n"
        "  --port N           porta                    (padrao 4433)\n"
        "  --sni NOME         SNI / hostname verificado (padrao %s)\n"
        "  --certdir DIR      usa DIR/<algo>/root.pem como CA (padrao certs)\n"
        "  --cafile ARQ       CA confiavel (substitui --certdir)\n"
        "  --groups G         grupos                   (padrao %s)\n"
        "  --sigalgs S        sigalgs anunciados       (padrao %s)\n"
        "  --cpus LISTA       nucleos do cliente\n"
        "  --timeout S        timeout de socket        (padrao 30)\n"
        "  latency:    --n N (100) --warmup N (10)\n"
        "  throughput: --concurrency C (64) --window S (10) --warmup-s S (3)\n"
        "              --server-pid PID (mede a CPU do servidor)\n"
        "  --full-verify | --no-chain-verify  validacao da cadeia no cliente\n"
        "              (padrao: completa em latency, desligada em throughput)\n"
        "  CSV: --csv ARQ --run-id ID --profile P --sample N --position N\n",
        cmd, TB_DEFAULT_SERVER_IP, TB_DEFAULT_SNI, TB_DEFAULT_GROUPS,
        TB_CLIENT_SIGALGS);
}

static int parse_cli(int argc, char **argv, cli_cfg *c)
{
    const char *algo = NULL;

    memset(c, 0, sizeof *c);
    c->host = TB_DEFAULT_SERVER_IP;
    c->port = 4433;
    c->sni = TB_DEFAULT_SNI;
    c->certdir = "certs";
    c->groups = TB_DEFAULT_GROUPS;
    c->sigalgs = TB_CLIENT_SIGALGS;
    c->timeout_s = 30;
    c->n = 100;
    c->warmup = 10;
    c->window_s = 10.0;
    c->warmup_s = 3.0;
    c->concurrency = 64;
    c->server_pid = -1;
    c->run_id = "manual";
    c->profile = "unspecified";
    c->sample = 1;
    c->position = 1;
    c->chain_verify = -1;

    for (int i = 1; i < argc; i++) {
        const char *o = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        int ok = 1;

        if (!strcmp(o, "--full-verify")) {
            c->chain_verify = 1;
            continue;
        }
        if (!strcmp(o, "--no-chain-verify")) {
            c->chain_verify = 0;
            continue;
        }
        if (!v) {
            log_printf("Opcao sem valor ou desconhecida: %s\n", o);
            return 0;
        }
        if (!strcmp(o, "--algo"))              algo = v;
        else if (!strcmp(o, "--host"))         c->host = v;
        else if (!strcmp(o, "--port"))         ok = tb_parse_int(v, &c->port) &&
                                                    c->port > 0 && c->port < 65536;
        else if (!strcmp(o, "--sni"))          c->sni = v;
        else if (!strcmp(o, "--certdir"))      c->certdir = v;
        else if (!strcmp(o, "--cafile"))       c->cafile = v;
        else if (!strcmp(o, "--groups"))       c->groups = v;
        else if (!strcmp(o, "--sigalgs"))      c->sigalgs = v;
        else if (!strcmp(o, "--cpus"))         c->cpus = v;
        else if (!strcmp(o, "--timeout"))      ok = tb_parse_int(v, &c->timeout_s) &&
                                                    c->timeout_s > 0;
        else if (!strcmp(o, "--n"))            ok = tb_parse_int(v, &c->n) && c->n > 0;
        else if (!strcmp(o, "--warmup"))       ok = tb_parse_int(v, &c->warmup) &&
                                                    c->warmup >= 0;
        else if (!strcmp(o, "--window"))       ok = tb_parse_double(v, &c->window_s) &&
                                                    c->window_s > 0.0;
        else if (!strcmp(o, "--warmup-s"))     ok = tb_parse_double(v, &c->warmup_s) &&
                                                    c->warmup_s >= 0.0;
        else if (!strcmp(o, "--concurrency"))  ok = tb_parse_int(v, &c->concurrency) &&
                                                    c->concurrency > 0;
        else if (!strcmp(o, "--server-pid"))   ok = tb_parse_int(v, &c->server_pid);
        else if (!strcmp(o, "--csv"))          c->csv = v;
        else if (!strcmp(o, "--run-id"))       c->run_id = v;
        else if (!strcmp(o, "--profile"))      c->profile = v;
        else if (!strcmp(o, "--sample"))       ok = tb_parse_int(v, &c->sample);
        else if (!strcmp(o, "--position"))     ok = tb_parse_int(v, &c->position);
        else {
            log_printf("Opcao desconhecida: %s\n", o);
            return 0;
        }
        if (!ok) {
            log_printf("Valor invalido para %s: %s\n", o, v);
            return 0;
        }
        i++;
    }

    if (!(c->a = tb_algo_find(algo))) {
        log_printf("--algo ecdsa|mldsa e obrigatorio\n");
        return 0;
    }
    if (!c->cafile) {
        snprintf(c->cafile_buf, sizeof c->cafile_buf, "%s/%s/root.pem",
                 c->certdir, c->a->key);
        c->cafile = c->cafile_buf;
    }
    c->sa.sin_family = AF_INET;
    c->sa.sin_port = htons((uint16_t)c->port);
    if (inet_pton(AF_INET, c->host, &c->sa.sin_addr) != 1) {
        log_printf("Endereco invalido: %s\n", c->host);
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Um handshake                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned long long tx;   /* cliente -> servidor */
    unsigned long long rx;   /* servidor -> cliente */
} io_counts;

/* Soma os bytes que o OpenSSL efetivamente leu/escreveu no socket. */
static long count_cb(BIO *b, int oper, const char *argp, size_t len,
                     int argi, long argl, int ret, size_t *processed)
{
    (void)argp;
    (void)len;
    (void)argi;
    (void)argl;

    if ((oper & BIO_CB_RETURN) && ret > 0 && processed) {
        io_counts *io = (io_counts *)BIO_get_callback_arg(b);
        int base = oper & ~BIO_CB_RETURN;

        if (io) {
            if (base == BIO_CB_READ)
                io->rx += *processed;
            else if (base == BIO_CB_WRITE)
                io->tx += *processed;
        }
    }
    return ret;
}

typedef struct {
    int                ok;
    const char        *fail_stage;
    int                sys_errno;
    int                ssl_error;
    long               verify_result;
    uint64_t           tcp_ns, tls_ns, total_ns;
    unsigned long long tx, rx;
    int                chain_certs;
    long               chain_bytes;
    unsigned           retrans;
    unsigned           rtt_us;
    int                version;
    char               group[32];
    char               cipher[64];
    char               leaf_key[32];
} hs_result;

static void collect_detail(SSL *ssl, int fd, hs_result *r)
{
    STACK_OF(X509) *ch = SSL_get_peer_cert_chain(ssl);  /* inclui a folha */
    X509 *leaf = SSL_get0_peer_certificate(ssl);
    EVP_PKEY *pk = leaf ? X509_get0_pubkey(leaf) : NULL;
    const char *g = SSL_get0_group_name(ssl);
    const char *tn = pk ? EVP_PKEY_get0_type_name(pk) : NULL;
    struct tcp_info ti;
    socklen_t tl = sizeof ti;

    r->chain_certs = ch ? sk_X509_num(ch) : 0;
    for (int i = 0; i < r->chain_certs; i++) {
        int n = i2d_X509(sk_X509_value(ch, i), NULL);

        if (n > 0)
            r->chain_bytes += n;
    }
    snprintf(r->leaf_key, sizeof r->leaf_key, "%s", tn ? tn : "n/a");
    snprintf(r->group, sizeof r->group, "%s", g ? g : "n/a");
    snprintf(r->cipher, sizeof r->cipher, "%s", SSL_get_cipher_name(ssl));
    r->version = SSL_version(ssl);
    r->verify_result = SSL_get_verify_result(ssl);

    memset(&ti, 0, sizeof ti);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tl) == 0) {
        r->retrans = ti.tcpi_total_retrans;
        r->rtt_us = ti.tcpi_rtt;
    }
}

static void handshake_once(SSL_CTX *ctx, const cli_cfg *c, const char *sni,
                           int chain_verify, int linger0, int detail,
                           hs_result *r)
{
    io_counts io = { 0, 0 };
    SSL *ssl = NULL;
    BIO *bio = NULL;
    uint64_t t0, t1, t2;
    int fd, rc;

    memset(r, 0, sizeof *r);
    r->fail_stage = "setup";

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        r->sys_errno = errno;
        goto out;
    }
    if (!tb_sock_tune(fd, c->timeout_s))
        goto out;
    ssl = SSL_new(ctx);
    if (!ssl)
        goto out;
    bio = BIO_new_socket(fd, BIO_NOCLOSE);
    if (!bio)
        goto out;
    BIO_set_callback_ex(bio, count_cb);
    BIO_set_callback_arg(bio, (char *)&io);
    SSL_set_bio(ssl, bio, bio);
    bio = NULL;                         /* agora pertence ao SSL */
    if (!SSL_set_tlsext_host_name(ssl, sni))
        goto out;
    if (chain_verify && !SSL_set1_host(ssl, sni))
        goto out;

    t0 = tb_now_ns();
    if (connect(fd, (const struct sockaddr *)&c->sa, sizeof c->sa) != 0) {
        r->fail_stage = "tcp_connect";
        r->sys_errno = errno;
        goto out;
    }
    t1 = tb_now_ns();
    rc = SSL_connect(ssl);
    t2 = tb_now_ns();

    r->tx = io.tx;
    r->rx = io.rx;
    if (rc != 1) {
        r->fail_stage = "tls_handshake";
        r->ssl_error = SSL_get_error(ssl, rc);
        r->verify_result = SSL_get_verify_result(ssl);
        r->sys_errno = errno;
        goto out;
    }

    r->ok = 1;
    r->fail_stage = "";
    r->tcp_ns = t1 - t0;
    r->tls_ns = t2 - t1;
    r->total_ns = t2 - t0;
    if (detail)
        collect_detail(ssl, fd, r);
    SSL_shutdown(ssl);                  /* envia close_notify */

out:
    if (fd >= 0 && linger0) {
        /* Fecha com RST: evita acumular TIME_WAIT e esgotar as portas
         * efêmeras quando há milhares de conexões por segundo. */
        struct linger lg = { 1, 0 };

        setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    }
    SSL_free(ssl);
    BIO_free(bio);
    if (fd >= 0)
        close(fd);
    ERR_clear_error();
}

static int skip_chain_cb(X509_STORE_CTX *sc, void *arg)
{
    (void)sc;
    (void)arg;
    return 1;
}

static SSL_CTX *make_client_ctx(const cli_cfg *c, const char *cafile,
                                int chain_verify)
{
    SSL_CTX *ctx = tb_ctx_new(0, c->groups, c->sigalgs);

    if (!ctx)
        return NULL;
    if (SSL_CTX_load_verify_file(ctx, cafile) != 1) {
        log_printf("Nao foi possivel carregar a CA %s\n", cafile);
        tb_log_ossl_errors();
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    /*
     * Modo gerador de carga: substitui a validação da cadeia (as duas
     * assinaturas X.509) por "aceita". O CertificateVerify continua sendo
     * verificado pelo OpenSSL em qualquer caso.
     */
    if (!chain_verify)
        SSL_CTX_set_cert_verify_callback(ctx, skip_chain_cb, NULL);
    return ctx;
}

static double ns_to_ms(uint64_t ns)
{
    return (double)ns / 1e6;
}

static void log_failure(const hs_result *r)
{
    log_printf("    falha em %s", r->fail_stage);
    if (r->sys_errno)
        log_printf(" | errno=%d (%s)", r->sys_errno, strerror(r->sys_errno));
    if (r->ssl_error)
        log_printf(" | ssl_error=%d", r->ssl_error);
    if (r->verify_result != X509_V_OK)
        log_printf(" | verify=%s",
                   X509_verify_cert_error_string(r->verify_result));
    log_printf("\n");
}

/* ------------------------------------------------------------------ */
/* validate                                                            */
/* ------------------------------------------------------------------ */

int cmd_validate(int argc, char **argv)
{
    cli_cfg c;
    SSL_CTX *ctx, *wrong_ctx;
    hs_result r;
    char wrong_ca[700];
    int pass = 1, t;

    signal(SIGPIPE, SIG_IGN);
    if (!parse_cli(argc, argv, &c)) {
        usage_client("validate");
        return 64;
    }

    log_printf("VALIDACAO FUNCIONAL TLS - %s em %s:%d\n",
               c.a->variant, c.host, c.port);

    ctx = make_client_ctx(&c, c.cafile, 1);
    snprintf(wrong_ca, sizeof wrong_ca, "%s/%s/root.pem",
             c.certdir, tb_algo_other(c.a)->key);
    wrong_ctx = make_client_ctx(&c, wrong_ca, 1);
    if (!ctx || !wrong_ctx)
        return 1;

    /* 1. conexão válida com os parâmetros esperados */
    handshake_once(ctx, &c, c.sni, 1, 0, 1, &r);
    t = r.ok && r.version == TLS1_3_VERSION &&
        !strcmp(r.leaf_key, c.a->pkey_type) &&
        r.verify_result == X509_V_OK &&
        (strchr(c.groups, ':') || !strcasecmp(r.group, c.groups));
    log_printf("  [%s] conexao valida (CA correta)\n", t ? "PASS" : "FAIL");
    if (r.ok)
        log_printf("         versao=%s cipher=%s grupo=%s folha=%s "
                   "cadeia=%d certs/%ld B | c->s=%llu B s->c=%llu B | "
                   "%.3f ms\n",
                   r.version == TLS1_3_VERSION ? "TLSv1.3" : "OUTRA",
                   r.cipher, r.group, r.leaf_key, r.chain_certs,
                   r.chain_bytes, r.tx, r.rx, ns_to_ms(r.total_ns));
    else
        log_failure(&r);
    pass &= t;

    /* 2. CA de outro algoritmo: a cadeia não pode ser aceita */
    handshake_once(wrong_ctx, &c, c.sni, 1, 0, 0, &r);
    t = !r.ok && !strcmp(r.fail_stage, "tls_handshake");
    log_printf("  [%s] rejeita cadeia com CA nao confiavel (%s)\n",
               t ? "PASS" : "FAIL", wrong_ca);
    if (!r.ok)
        log_failure(&r);
    pass &= t;

    /* 3. hostname diferente do certificado: deve ser rejeitado */
    handshake_once(ctx, &c, "wrong-host.invalid", 1, 0, 0, &r);
    t = !r.ok && !strcmp(r.fail_stage, "tls_handshake");
    log_printf("  [%s] rejeita hostname incorreto\n", t ? "PASS" : "FAIL");
    if (!r.ok)
        log_failure(&r);
    pass &= t;

    log_printf("Validacao %s: %s\n", c.a->variant,
               pass ? "APROVADA" : "REPROVADA");
    SSL_CTX_free(ctx);
    SSL_CTX_free(wrong_ctx);
    return pass ? 0 : 4;
}

/* ------------------------------------------------------------------ */
/* latency (experimento 1)                                             */
/* ------------------------------------------------------------------ */

int cmd_latency(int argc, char **argv)
{
    cli_cfg c;
    SSL_CTX *ctx;
    FILE *f;
    hs_result r;
    double *tot, *tls;
    size_t nok = 0;
    int fails = 0, warm_fails = 0, cv;
    char ts[40];
    tb_stats st_tot, st_tls;

    signal(SIGPIPE, SIG_IGN);
    if (!parse_cli(argc, argv, &c) || !c.csv) {
        if (!c.csv)
            log_printf("--csv e obrigatorio\n");
        usage_client("latency");
        return 64;
    }
    cv = c.chain_verify < 0 ? 1 : c.chain_verify;

    log_printf("LATENCIA - %s | perfil %s | amostra %d (posicao %d) | "
               "%d conexoes + %d warm-up\n", c.a->variant, c.profile,
               c.sample, c.position, c.n, c.warmup);
    if (tb_pin(c.cpus) < 0)
        return 1;
    ctx = make_client_ctx(&c, c.cafile, cv);
    if (!ctx)
        return 1;

    f = tb_csv_open(c.csv,
        "run_id,timestamp_utc,profile,sample,position,algorithm,variant,"
        "conn,ok,fail_stage,tcp_connect_ms,tls_handshake_ms,total_ms,"
        "bytes_c2s,bytes_s2c,cert_chain_certs,cert_chain_bytes,"
        "tcp_retrans_client,tcp_rtt_us,group,cipher,leaf_key_type,"
        "client_chain_verify,openssl_version\n");
    tot = malloc((size_t)c.n * sizeof *tot);
    tls = malloc((size_t)c.n * sizeof *tls);
    if (!f || !tot || !tls)
        return 1;

    /* warm-up: descartado; o primeiro também confere os parâmetros */
    for (int i = 0; i < c.warmup; i++) {
        handshake_once(ctx, &c, c.sni, cv, 0, i == 0, &r);
        if (i == 0) {
            if (!r.ok || r.version != TLS1_3_VERSION ||
                strcmp(r.leaf_key, c.a->pkey_type) != 0) {
                log_printf("Primeiro handshake invalido. Abortando.\n");
                if (!r.ok)
                    log_failure(&r);
                else
                    log_printf("    versao=0x%x folha=%s (esperado %s)\n",
                               r.version, r.leaf_key, c.a->pkey_type);
                return 4;
            }
            log_printf("  negociado: TLSv1.3 %s %s folha=%s cadeia=%d "
                       "certs/%ld B\n", r.cipher, r.group, r.leaf_key,
                       r.chain_certs, r.chain_bytes);
        } else if (!r.ok) {
            warm_fails++;
        }
    }
    if (warm_fails)
        log_printf("  AVISO: %d falhas no warm-up\n", warm_fails);

    for (int i = 0; i < c.n; i++) {
        handshake_once(ctx, &c, c.sni, cv, 0, 1, &r);
        tb_utc_stamp(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ");
        fprintf(f,
            "%s,%s,%s,%d,%d,%s,%s,%d,%d,%s,%.4f,%.4f,%.4f,%llu,%llu,"
            "%d,%ld,%u,%u,%s,%s,%s,%d,\"%s\"\n",
            c.run_id, ts, c.profile, c.sample, c.position, c.a->name,
            c.a->variant, i + 1, r.ok, r.fail_stage,
            ns_to_ms(r.tcp_ns), ns_to_ms(r.tls_ns), ns_to_ms(r.total_ns),
            r.tx, r.rx, r.chain_certs, r.chain_bytes, r.retrans, r.rtt_us,
            r.ok ? r.group : "", r.ok ? r.cipher : "",
            r.ok ? r.leaf_key : "", cv, OpenSSL_version(OPENSSL_VERSION));
        if (r.ok) {
            tot[nok] = ns_to_ms(r.total_ns);
            tls[nok] = ns_to_ms(r.tls_ns);
            nok++;
        } else {
            fails++;
            log_printf("  conexao %d falhou\n", i + 1);
            log_failure(&r);
        }
    }
    fclose(f);

    tb_compute_stats(tot, nok, &st_tot);
    tb_compute_stats(tls, nok, &st_tls);
    log_printf("  %s/%s: %zu ok, %d falhas\n", c.profile, c.a->variant,
               nok, fails);
    log_printf("    total ms: mediana %.3f | p95 %.3f | p99 %.3f | "
               "min %.3f | max %.3f\n", st_tot.median, st_tot.p95,
               st_tot.p99, st_tot.min, st_tot.max);
    log_printf("    tls   ms: mediana %.3f | p95 %.3f | p99 %.3f\n",
               st_tls.median, st_tls.p95, st_tls.p99);

    free(tot);
    free(tls);
    SSL_CTX_free(ctx);
    return fails ? 2 : 0;
}

/* ------------------------------------------------------------------ */
/* throughput (experimento 2)                                          */
/* ------------------------------------------------------------------ */

typedef struct {
    pthread_t      th;
    SSL_CTX       *ctx;
    const cli_cfg *c;
    int            chain_verify;
    _Atomic int   *stop;
    _Atomic unsigned long long ok;
    _Atomic unsigned long long err;
    _Atomic unsigned long long lat_ns;
} tp_worker;

static void *tp_main(void *arg)
{
    tp_worker *w = arg;
    struct timespec pause = { 0, 1000000 };
    hs_result r;

    while (!atomic_load_explicit(w->stop, memory_order_relaxed)) {
        handshake_once(w->ctx, w->c, w->c->sni, w->chain_verify, 1, 0, &r);
        if (r.ok) {
            atomic_fetch_add_explicit(&w->lat_ns, r.total_ns,
                                      memory_order_relaxed);
            atomic_fetch_add_explicit(&w->ok, 1, memory_order_relaxed);
        } else {
            atomic_fetch_add_explicit(&w->err, 1, memory_order_relaxed);
            nanosleep(&pause, NULL);   /* não gira em falso se o servidor cair */
        }
    }
    return NULL;
}

typedef struct {
    unsigned long long ok, err, lat_ns;
    uint64_t           t_ns;
    double             cli_cpu_s;
    double             srv_cpu_s;   /* < 0 se indisponível */
} tp_snap;

/* utime + stime do processo (todas as threads), em segundos. */
static double proc_cpu_s(int pid)
{
    char path[64], buf[2048], *p, *save = NULL;
    unsigned long long ut = 0, st = 0;
    int field = 3;
    size_t n;
    FILE *f;

    if (pid <= 0)
        return -1.0;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    if (!(f = fopen(path, "r")))
        return -1.0;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';

    /* o campo 2 (comm) pode conter espaços: começa após o último ')' */
    if (!(p = strrchr(buf, ')')))
        return -1.0;
    p++;
    for (char *t = strtok_r(p, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
        if (field == 14)
            ut = strtoull(t, NULL, 10);
        else if (field == 15) {
            st = strtoull(t, NULL, 10);
            break;
        }
        field++;
    }
    if (field != 15)
        return -1.0;
    return (double)(ut + st) / (double)sysconf(_SC_CLK_TCK);
}

static double self_cpu_s(void)
{
    struct rusage ru;

    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return 0.0;
    return (double)ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6 +
           (double)ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
}

static void take_snap(tp_worker *w, int n, int srv_pid, tp_snap *s)
{
    memset(s, 0, sizeof *s);
    s->t_ns = tb_now_ns();
    for (int i = 0; i < n; i++) {
        s->ok += atomic_load_explicit(&w[i].ok, memory_order_relaxed);
        s->err += atomic_load_explicit(&w[i].err, memory_order_relaxed);
        s->lat_ns += atomic_load_explicit(&w[i].lat_ns, memory_order_relaxed);
    }
    s->cli_cpu_s = self_cpu_s();
    s->srv_cpu_s = proc_cpu_s(srv_pid);
}

int cmd_throughput(int argc, char **argv)
{
    cli_cfg c;
    SSL_CTX *ctx;
    FILE *f;
    tp_worker *w;
    _Atomic int stop;
    pthread_attr_t attr;
    tp_snap s0, s1;
    int cv, ncpu, created = 0;
    double elapsed, rate, mean_ms, cli_util, srv_cores;
    unsigned long long hs, errs;
    char ts[40];

    signal(SIGPIPE, SIG_IGN);
    if (!parse_cli(argc, argv, &c) || !c.csv) {
        if (!c.csv)
            log_printf("--csv e obrigatorio\n");
        usage_client("throughput");
        return 64;
    }
    cv = c.chain_verify < 0 ? 0 : c.chain_verify;

    log_printf("THROUGHPUT - %s | perfil %s | amostra %d (posicao %d) | "
               "concorrencia %d | janela %.1f s (+%.1f s warm-up) | "
               "validacao da cadeia no cliente: %s\n",
               c.a->variant, c.profile, c.sample, c.position, c.concurrency,
               c.window_s, c.warmup_s, cv ? "sim" : "nao");
    ncpu = tb_pin(c.cpus);
    if (ncpu < 0)
        return 1;
    if (ncpu == 0)
        ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);

    ctx = make_client_ctx(&c, c.cafile, cv);
    if (!ctx)
        return 1;
    f = tb_csv_open(c.csv,
        "run_id,timestamp_utc,profile,sample,position,algorithm,variant,"
        "concurrency,window_s_requested,warmup_s,elapsed_s,handshakes,"
        "errors,handshakes_per_sec,mean_handshake_ms_under_load,"
        "client_chain_verify,client_cpus,client_cpu_util,"
        "server_cpu_cores_used,openssl_version\n");
    w = calloc((size_t)c.concurrency, sizeof *w);
    if (!f || !w)
        return 1;

    atomic_init(&stop, 0);
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, TB_THREAD_STACK);
    for (int i = 0; i < c.concurrency; i++) {
        int e;

        w[i].ctx = ctx;
        w[i].c = &c;
        w[i].chain_verify = cv;
        w[i].stop = &stop;
        atomic_init(&w[i].ok, 0);
        atomic_init(&w[i].err, 0);
        atomic_init(&w[i].lat_ns, 0);
        e = pthread_create(&w[i].th, &attr, tp_main, &w[i]);
        if (e != 0) {
            log_printf("Falha ao criar cliente %d/%d: %s\n", i + 1,
                       c.concurrency, strerror(e));
            break;
        }
        created++;
    }
    pthread_attr_destroy(&attr);
    if (created != c.concurrency) {
        atomic_store(&stop, 1);
        for (int i = 0; i < created; i++)
            pthread_join(w[i].th, NULL);
        return 1;
    }

    /* warm-up em regime (descartado), depois a janela fixa */
    tb_sleep_until_ns(tb_now_ns() + (uint64_t)(c.warmup_s * 1e9));
    take_snap(w, c.concurrency, c.server_pid, &s0);
    tb_sleep_until_ns(s0.t_ns + (uint64_t)(c.window_s * 1e9));
    take_snap(w, c.concurrency, c.server_pid, &s1);

    atomic_store(&stop, 1);
    for (int i = 0; i < c.concurrency; i++)
        pthread_join(w[i].th, NULL);

    elapsed = (double)(s1.t_ns - s0.t_ns) / 1e9;
    hs = s1.ok - s0.ok;
    errs = s1.err - s0.err;
    rate = (double)hs / elapsed;
    mean_ms = hs ? (double)(s1.lat_ns - s0.lat_ns) / (double)hs / 1e6 : 0.0;
    cli_util = (s1.cli_cpu_s - s0.cli_cpu_s) / elapsed / ncpu;
    srv_cores = (s0.srv_cpu_s >= 0 && s1.srv_cpu_s >= 0)
                    ? (s1.srv_cpu_s - s0.srv_cpu_s) / elapsed : -1.0;

    tb_utc_stamp(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ");
    fprintf(f,
        "%s,%s,%s,%d,%d,%s,%s,%d,%.3f,%.3f,%.6f,%llu,%llu,%.3f,%.4f,%d,"
        "\"%s\",%.4f,%.4f,\"%s\"\n",
        c.run_id, ts, c.profile, c.sample, c.position, c.a->name,
        c.a->variant, c.concurrency, c.window_s, c.warmup_s, elapsed,
        hs, errs, rate, mean_ms, cv, c.cpus ? c.cpus : "none",
        cli_util, srv_cores, OpenSSL_version(OPENSSL_VERSION));
    fclose(f);

    log_printf("  %s/%s: %llu handshakes em %.3f s = %.2f hs/s | erros %llu | "
               "latencia media sob carga %.3f ms\n",
               c.profile, c.a->variant, hs, elapsed, rate, errs, mean_ms);
    log_printf("    CPU cliente: %.1f%% de %d nucleo(s) | CPU servidor: "
               "%.3f nucleo(s)\n", cli_util * 100.0, ncpu, srv_cores);
    if (cli_util > 0.90)
        log_printf("    AVISO: cliente acima de 90%% de CPU - o resultado pode "
                   "estar limitado pelo cliente, nao pelo servidor\n");

    free(w);
    SSL_CTX_free(ctx);
    if (hs == 0)
        return 4;
    return errs ? 2 : 0;
}
