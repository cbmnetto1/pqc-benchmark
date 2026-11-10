#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/*
 * Servidor TLS 1.3 do experimento.
 *
 * Pool fixo de threads, todas em accept() bloqueante no mesmo socket e
 * fixadas no(s) mesmo(s) núcleo(s). Com várias threads, enquanto uma
 * conexão espera a rede (RTT emulado) outra usa a CPU; assim, sob carga,
 * o limite medido é a capacidade de processamento do núcleo do servidor,
 * e não a latência de uma conexão isolada.
 */

#include "../../include/tls_bench.h"
#include "../../include/logger.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/x509.h>

typedef struct {
    SSL_CTX *ctx;
    int      lfd;
    int      timeout_s;
    _Atomic unsigned long long ok;
    _Atomic unsigned long long fail;
} srv_state;

static srv_state g_srv;

static void *srv_worker(void *arg)
{
    srv_state *st = arg;
    struct timespec pause = { 0, 1000000 };   /* 1 ms após erro de accept */
    char buf[256];

    for (;;) {
        SSL *ssl;
        int fd = accept(st->lfd, NULL, NULL);

        if (fd < 0) {
            if (errno != EINTR)
                nanosleep(&pause, NULL);
            continue;
        }
        tb_sock_tune(fd, st->timeout_s);

        ssl = SSL_new(st->ctx);
        if (!ssl || !SSL_set_fd(ssl, fd)) {
            atomic_fetch_add(&st->fail, 1);
            SSL_free(ssl);
            close(fd);
            ERR_clear_error();
            continue;
        }

        if (SSL_accept(ssl) == 1) {
            atomic_fetch_add(&st->ok, 1);
            /* Nada é enviado após o handshake (num_tickets = 0): só
             * aguarda o close_notify / FIN / RST do cliente. */
            while (SSL_read(ssl, buf, sizeof buf) > 0) {
            }
        } else {
            atomic_fetch_add(&st->fail, 1);
        }

        SSL_free(ssl);
        close(fd);
        ERR_clear_error();
    }
    return NULL;
}

static long der_size(X509 *x)
{
    int n = i2d_X509(x, NULL);

    return n > 0 ? n : 0;
}

static void usage_server(void)
{
    fprintf(stderr,
        "Uso: tls-bench server --algo ecdsa|mldsa [opcoes]\n"
        "  --certdir DIR   usa DIR/<algo>/chain.pem e leaf.key (padrao certs)\n"
        "  --chain ARQ     cadeia PEM (substitui --certdir)\n"
        "  --key ARQ       chave privada PEM (substitui --certdir)\n"
        "  --bind IP       endereco de escuta          (padrao 0.0.0.0)\n"
        "  --port N        porta                       (padrao 4433)\n"
        "  --workers N     threads de atendimento      (padrao 512)\n"
        "  --backlog N     fila de conexoes pendentes  (padrao 4096)\n"
        "  --cpus LISTA    nucleos do servidor (ex.: 3)\n"
        "  --groups G      grupos de troca de chaves   (padrao %s)\n"
        "  --sigalgs S     sigalgs do servidor         (padrao: o do algoritmo)\n"
        "  --timeout S     timeout de socket           (padrao 30)\n",
        TB_DEFAULT_GROUPS);
}

int cmd_server(int argc, char **argv)
{
    const char *algo = NULL, *certdir = "certs", *chain = NULL, *key = NULL;
    const char *bind_ip = "0.0.0.0", *cpus = NULL;
    const char *groups = TB_DEFAULT_GROUPS, *sigalgs = NULL;
    int port = 4433, workers = 512, backlog = 4096, timeout_s = 30;
    char chain_buf[700], key_buf[700];
    const tls_algo *a;
    SSL_CTX *ctx;
    X509 *leaf;
    STACK_OF(X509) *extra = NULL;
    long chain_bytes;
    int ncerts;
    struct sockaddr_in sa;
    int lfd, one = 1, sig;
    sigset_t ss;
    pthread_attr_t attr;

    for (int i = 1; i < argc; i++) {
        const char *o = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        int ok = 1;

        if (!v) {
            usage_server();
            return 64;
        }
        if (!strcmp(o, "--algo"))          algo = v;
        else if (!strcmp(o, "--certdir"))  certdir = v;
        else if (!strcmp(o, "--chain"))    chain = v;
        else if (!strcmp(o, "--key"))      key = v;
        else if (!strcmp(o, "--bind"))     bind_ip = v;
        else if (!strcmp(o, "--port"))     ok = tb_parse_int(v, &port) &&
                                                port > 0 && port < 65536;
        else if (!strcmp(o, "--workers"))  ok = tb_parse_int(v, &workers) &&
                                                workers > 0;
        else if (!strcmp(o, "--backlog"))  ok = tb_parse_int(v, &backlog) &&
                                                backlog > 0;
        else if (!strcmp(o, "--cpus"))     cpus = v;
        else if (!strcmp(o, "--groups"))   groups = v;
        else if (!strcmp(o, "--sigalgs"))  sigalgs = v;
        else if (!strcmp(o, "--timeout"))  ok = tb_parse_int(v, &timeout_s) &&
                                                timeout_s > 0;
        else                               ok = 0;
        if (!ok) {
            usage_server();
            return 64;
        }
        i++;
    }
    if (!(a = tb_algo_find(algo))) {
        usage_server();
        return 64;
    }
    if (!sigalgs)
        sigalgs = a->sigalg;
    if (!chain) {
        snprintf(chain_buf, sizeof chain_buf, "%s/%s/chain.pem",
                 certdir, a->key);
        chain = chain_buf;
    }
    if (!key) {
        snprintf(key_buf, sizeof key_buf, "%s/%s/leaf.key", certdir, a->key);
        key = key_buf;
    }

    signal(SIGPIPE, SIG_IGN);   /* escrita em socket fechado não mata o processo */

    log_printf("SERVIDOR TLS 1.3 - %s\n", a->variant);
    log_printf("cadeia: %s | chave: %s\n", chain, key);
    log_printf("escuta: %s:%d | workers: %d | grupos: %s | sigalgs: %s\n",
               bind_ip, port, workers, groups, sigalgs);
    if (tb_pin(cpus) < 0)
        return 1;

    ctx = tb_ctx_new(1, groups, sigalgs);
    if (!ctx)
        return 1;
    if (SSL_CTX_use_certificate_chain_file(ctx, chain) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        log_printf("Falha ao carregar certificado/chave\n");
        tb_log_ossl_errors();
        return 1;
    }

    /* Confere o tipo da chave e registra o tamanho da cadeia enviada. */
    leaf = SSL_CTX_get0_certificate(ctx);
    if (!leaf || !EVP_PKEY_is_a(X509_get0_pubkey(leaf), a->pkey_type)) {
        log_printf("A folha em %s nao e uma chave %s\n", chain, a->pkey_type);
        return 1;
    }
    SSL_CTX_get0_chain_certs(ctx, &extra);
    chain_bytes = der_size(leaf);
    ncerts = 1;
    for (int i = 0; extra && i < sk_X509_num(extra); i++) {
        chain_bytes += der_size(sk_X509_value(extra, i));
        ncerts++;
    }
    log_printf("cadeia carregada: %d certificados, %ld bytes DER\n",
               ncerts, chain_bytes);

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        log_printf("socket: %s\n", strerror(errno));
        return 1;
    }
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) {
        log_printf("Endereco invalido: %s\n", bind_ip);
        return 1;
    }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(lfd, backlog) != 0) {
        log_printf("bind/listen em %s:%d: %s\n", bind_ip, port,
                   strerror(errno));
        return 1;
    }

    g_srv.ctx = ctx;
    g_srv.lfd = lfd;
    g_srv.timeout_s = timeout_s;
    atomic_init(&g_srv.ok, 0);
    atomic_init(&g_srv.fail, 0);

    /* SIGINT/SIGTERM bloqueados em todas as threads; só o main os trata. */
    sigemptyset(&ss);
    sigaddset(&ss, SIGINT);
    sigaddset(&ss, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &ss, NULL);

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, TB_THREAD_STACK);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    for (int i = 0; i < workers; i++) {
        pthread_t tid;
        int e = pthread_create(&tid, &attr, srv_worker, &g_srv);

        if (e != 0) {
            log_printf("Falha ao criar worker %d/%d: %s\n", i + 1, workers,
                       strerror(e));
            return 1;
        }
    }
    pthread_attr_destroy(&attr);

    log_printf("READY algo=%s port=%d workers=%d pid=%d\n",
               a->key, port, workers, (int)getpid());

    while (sigwait(&ss, &sig) != 0) {
    }

    log_printf("STOP sinal=%d handshakes_ok=%llu handshakes_falhos=%llu\n",
               sig, (unsigned long long)atomic_load(&g_srv.ok),
               (unsigned long long)atomic_load(&g_srv.fail));
    fflush(stdout);
    /* _exit: evita a limpeza atexit do OpenSSL com workers ainda ativos. */
    _exit(0);
}
