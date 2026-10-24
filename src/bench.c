#include "../include/bench.h"
#include "../include/logger.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

static double now_s(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

const char *bench_op_name(bench_op op)
{
    switch (op) {
    case OP_KEYGEN:    return "keygen";
    case OP_SIGN:      return "sign";
    case OP_VERIFY:    return "verify";
    case OP_FULLCYCLE: return "fullcycle";
    default:           return "?";
    }
}

/* ------------------------------------------------------------------ */
/* Verificação funcional preliminar                                   */
/* ------------------------------------------------------------------ */

#define STEP(label, expr)                                              \
    do {                                                               \
        int r_ = (expr);                                               \
        log_printf("    %-38s %s\n", (label), r_ ? "OK" : "FALHOU");   \
        if (!r_) goto done;                                            \
    } while (0)

/* Rejeição esperada: limpa a fila de erros do OpenSSL em seguida. */
#define STEP_REJECT(label, call)                                       \
    do {                                                               \
        int r_ = !(call);                                              \
        ERR_clear_error();                                             \
        log_printf("    %-38s %s\n", (label),                          \
                   r_ ? "REJEITADA (OK)" : "ACEITA (ERRO)");           \
        if (!r_) goto done;                                            \
    } while (0)

int functional_check(const algo_ops *a,
                     const unsigned char *msg, size_t msg_len)
{
    EVP_PKEY *k = NULL, *k2 = NULL;
    unsigned char *sig = NULL, *bad_msg = NULL, *bad_sig = NULL;
    size_t sl = 0;
    int ok = 0;

    log_printf("\n  [%s / %s]\n", a->name, a->variant);

    STEP("KeyGen", a->keygen(&k));
    STEP("Sign", a->sign(k, msg, msg_len, &sig, &sl));
    log_printf("    %-38s %zu bytes\n", "Tamanho da assinatura", sl);
    STEP("Verify (mensagem e assinatura validas)",
         a->verify(k, msg, msg_len, sig, sl));

    bad_msg = malloc(msg_len);
    bad_sig = malloc(sl);
    if (!bad_msg || !bad_sig)
        goto done;

    memcpy(bad_msg, msg, msg_len);
    bad_msg[0] ^= 0x01;
    STEP_REJECT("Verify com mensagem modificada",
                a->verify(k, bad_msg, msg_len, sig, sl));

    memcpy(bad_sig, sig, sl);
    bad_sig[sl / 2] ^= 0x01;
    STEP_REJECT("Verify com assinatura modificada",
                a->verify(k, msg, msg_len, bad_sig, sl));

    STEP("KeyGen (segundo par)", a->keygen(&k2));
    STEP_REJECT("Verify com chave publica incorreta",
                a->verify(k2, msg, msg_len, sig, sl));

    ok = 1;

done:
    /* Em falha, mantém a fila de erros do OpenSSL para o chamador registrar */
    if (ok)
        ERR_clear_error();
    free(bad_msg);
    free(bad_sig);
    OPENSSL_free(sig);
    EVP_PKEY_free(k);
    EVP_PKEY_free(k2);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Preparação                                                         */
/* ------------------------------------------------------------------ */

void bench_ctx_free(bench_ctx *c)
{
    for (int i = 0; i < VERIFY_POOL; i++) {
        OPENSSL_free(c->sig[i]);
        c->sig[i] = NULL;
    }
    EVP_PKEY_free(c->key);
    c->key = NULL;
}

int bench_ctx_init(bench_ctx *c, const algo_ops *a,
                   const unsigned char *msg, size_t msg_len)
{
    double sum = 0.0;

    memset(c, 0, sizeof *c);
    c->a = a;
    c->msg = msg;
    c->msg_len = msg_len;

    if (!a->keygen(&c->key))
        goto fail;

    for (int i = 0; i < VERIFY_POOL; i++) {
        if (!a->sign(c->key, msg, msg_len, &c->sig[i], &c->sig_len[i]))
            goto fail;
        /* sanidade: toda assinatura do pool precisa ser valida */
        if (!a->verify(c->key, msg, msg_len, c->sig[i], c->sig_len[i]))
            goto fail;
        sum += (double)c->sig_len[i];
    }
    c->sig_len_avg = sum / VERIFY_POOL;

    if (!EVP_PKEY_get_octet_string_param(c->key, OSSL_PKEY_PARAM_PUB_KEY,
                                         NULL, 0, &c->pk_len))
        c->pk_len = 0;

    return 1;

fail:
    ERR_clear_error();
    bench_ctx_free(c);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Uma execução de cada operação                                      */
/* ------------------------------------------------------------------ */

static int run_once(bench_ctx *c, bench_op op, unsigned long long i)
{
    const algo_ops *a = c->a;
    EVP_PKEY *k = NULL;
    unsigned char *s = NULL;
    size_t sl = 0;
    int ok = 0;

    switch (op) {
    case OP_KEYGEN:
        /* cada execução produz um novo par de chaves */
        ok = a->keygen(&k);
        EVP_PKEY_free(k);
        return ok;

    case OP_SIGN:
        ok = a->sign(c->key, c->msg, c->msg_len, &s, &sl);
        OPENSSL_free(s);
        return ok;

    case OP_VERIFY: {
        size_t idx = (size_t)(i % VERIFY_POOL);

        return a->verify(c->key, c->msg, c->msg_len,
                         c->sig[idx], c->sig_len[idx]);
    }

    case OP_FULLCYCLE:
        if (!a->keygen(&k))
            goto out;
        if (!a->sign(k, c->msg, c->msg_len, &s, &sl))
            goto out;
        ok = a->verify(k, c->msg, c->msg_len, s, sl);
    out:
        OPENSSL_free(s);
        EVP_PKEY_free(k);
        return ok;

    default:
        return 0;
    }
}

void bench_warmup(bench_ctx *c, int n)
{
    for (int op = 0; op < OP_COUNT; op++)
        for (int i = 0; i < n; i++)
            (void)run_once(c, (bench_op)op, (unsigned long long)i);
    ERR_clear_error();
}

/* ------------------------------------------------------------------ */
/* Janela fixa de medição                                             */
/* ------------------------------------------------------------------ */

void bench_window(bench_ctx *c, bench_op op, double window_s,
                  bench_result *r)
{
    unsigned long long i = 0;
    double start, end, t;

    memset(r, 0, sizeof *r);

    start = now_s();
    end = start + window_s;

    do {
        if (run_once(c, op, i))
            r->ops++;
        else {
            r->errors++;
            ERR_clear_error();
        }
        i++;
        t = now_s();
    } while (t < end);

    r->elapsed_s = t - start;
}