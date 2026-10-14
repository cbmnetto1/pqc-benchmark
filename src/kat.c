#include "../include/kat.h"
#include "../include/logger.h"
#include "../include/ecdsa_p384.h"
#include "../include/mldsa_65.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#ifndef OSSL_PKEY_PARAM_ML_DSA_SEED
#define OSSL_PKEY_PARAM_ML_DSA_SEED "seed"
#endif

/* ------------------------------------------------------------------ */
/* Parser de arquivos .kat                                            */
/*                                                                    */
/*   # comentário                                                     */
/*   [SECAO]                                                          */
/*   chave = valor                                                    */
/* ------------------------------------------------------------------ */

#define MAXF 8

typedef struct {
    char  section[24];
    char *k[MAXF];
    char *v[MAXF];
    int   n;
} kat_block;

typedef int (*kat_handler)(const kat_block *);

static const char *field(const kat_block *b, const char *key)
{
    for (int i = 0; i < b->n; i++)
        if (strcmp(b->k[i], key) == 0)
            return b->v[i];
    return NULL;
}

static void block_clear(kat_block *b)
{
    for (int i = 0; i < b->n; i++) {
        free(b->k[i]);
        free(b->v[i]);
    }
    memset(b, 0, sizeof *b);
}

static void block_flush(kat_block *b, kat_handler h, int *total, int *failed)
{
    if (b->section[0] == '\0')
        return;
    (*total)++;
    if (!h(b))
        (*failed)++;
    block_clear(b);
}

static char *trim(char *s)
{
    char *e;

    while (*s == ' ' || *s == '\t')
        s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' ||
                     e[-1] == '\r' || e[-1] == '\n'))
        *--e = '\0';
    return s;
}

/* Retorna -1 se o arquivo não pôde ser aberto. */
static int kat_parse(const char *path, kat_handler h,
                     int *total, int *failed)
{
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0;
    kat_block blk;

    *total = 0;
    *failed = 0;
    memset(&blk, 0, sizeof blk);

    if (!f)
        return -1;

    while (getline(&line, &cap, f) != -1) {
        char *s = trim(line);

        if (*s == '\0' || *s == '#')
            continue;

        if (*s == '[') {
            char *end = strchr(s, ']');

            block_flush(&blk, h, total, failed);
            if (end) {
                *end = '\0';
                snprintf(blk.section, sizeof blk.section, "%s", s + 1);
            }
            continue;
        }

        {
            char *eq = strchr(s, '=');

            if (!eq || blk.section[0] == '\0' || blk.n >= MAXF)
                continue;
            *eq = '\0';
            blk.k[blk.n] = strdup(trim(s));
            blk.v[blk.n] = strdup(trim(eq + 1));
            blk.n++;
        }
    }

    block_flush(&blk, h, total, failed);
    free(line);
    fclose(f);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Utilitários                                                        */
/* ------------------------------------------------------------------ */

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Sempre devolve buffer com pelo menos 1 byte (mensagem vazia vira != NULL). */
static unsigned char *hex2bin(const char *s, size_t *out_len)
{
    size_t n = strlen(s);
    unsigned char *o;

    if (n % 2)
        return NULL;
    o = malloc(n / 2 + 1);
    if (!o)
        return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);

        if (hi < 0 || lo < 0) {
            free(o);
            return NULL;
        }
        o[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return o;
}

static int report(const kat_block *b, int ok, const char *why)
{
    const char *name = field(b, "name");

    log_printf("    [%s] %-28s %s%s%s\n", b->section,
               name ? name : "(sem nome)", ok ? "OK" : "FALHOU",
               (!ok && why) ? " - " : "", (!ok && why) ? why : "");
    return ok;
}

static EVP_PKEY *import_pub(const char *alg, const char *group,
                            const unsigned char *pub, size_t pub_len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY *pkey = NULL;

    if (!ctx || !bld)
        goto done;
    if (group &&
        !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                         group, 0))
        goto done;
    if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                          pub, pub_len))
        goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params)
        goto done;
    if (EVP_PKEY_fromdata_init(ctx) <= 0)
        goto done;
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
        pkey = NULL;
done:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* ------------------------------------------------------------------ */
/* ECDSA P-384 / SHA-384 : SigVer                                     */
/*   campos: name, (pub | qx+qy), msg, r, s, expect=pass|fail          */
/* ------------------------------------------------------------------ */

static int ecdsa_case(const kat_block *b)
{
    const char *pub_h = field(b, "pub");
    const char *qx = field(b, "qx"), *qy = field(b, "qy");
    const char *msg_h = field(b, "msg");
    const char *r_h = field(b, "r"), *s_h = field(b, "s");
    const char *exp = field(b, "expect");
    char *pub_buf = NULL;
    unsigned char *pub = NULL, *msg = NULL, *der = NULL;
    size_t pub_len = 0, msg_len = 0;
    BIGNUM *r = NULL, *s = NULL;
    ECDSA_SIG *sig = NULL;
    EVP_PKEY *pk = NULL;
    int der_len, got, ok = 0;
    const char *why = NULL;

    if (strcmp(b->section, "SIGVER") != 0)
        return report(b, 0, "secao desconhecida");
    if (!msg_h || !r_h || !s_h || !exp)
        return report(b, 0, "campos obrigatorios ausentes");

    if (!pub_h) {
        if (!qx || !qy)
            return report(b, 0, "informe pub ou qx+qy");
        pub_buf = malloc(strlen(qx) + strlen(qy) + 3);
        if (!pub_buf)
            return report(b, 0, "memoria");
        sprintf(pub_buf, "04%s%s", qx, qy);
        pub_h = pub_buf;
    }

    pub = hex2bin(pub_h, &pub_len);
    msg = hex2bin(msg_h, &msg_len);
    if (!pub || !msg) { why = "hex invalido"; goto done; }

    if (!BN_hex2bn(&r, r_h) || !BN_hex2bn(&s, s_h)) {
        why = "r/s invalidos";
        goto done;
    }
    sig = ECDSA_SIG_new();
    if (!sig || !ECDSA_SIG_set0(sig, r, s)) { why = "ECDSA_SIG"; goto done; }
    r = s = NULL;                      /* posse transferida para sig */

    der_len = i2d_ECDSA_SIG(sig, &der);
    if (der_len <= 0) { why = "i2d_ECDSA_SIG"; goto done; }

    pk = import_pub("EC", "P-384", pub, pub_len);
    if (!pk) { why = "chave publica rejeitada"; goto done; }

    got = ecdsa_p384_verify(pk, msg, msg_len, der, (size_t)der_len);
    ok = (strcmp(exp, "pass") == 0) ? (got == 1) : (got == 0);
    if (!ok)
        why = "resultado diferente do esperado";

done:
    ERR_clear_error();
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(sig);
    OPENSSL_free(der);
    EVP_PKEY_free(pk);
    free(pub);
    free(msg);
    free(pub_buf);
    return report(b, ok, why);
}

/* ------------------------------------------------------------------ */
/* ML-DSA-65 : KeyGen (seed -> pk) e SigVer (modo externo/puro, ctx "") */
/* ------------------------------------------------------------------ */

static int mldsa_keygen_case(const kat_block *b)
{
    const char *seed_h = field(b, "seed"), *pk_h = field(b, "pk");
    unsigned char *seed = NULL, *pk_exp = NULL, *pk_got = NULL;
    size_t seed_len = 0, pk_exp_len = 0, pk_got_len = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];
    int ok = 0;
    const char *why = NULL;

    if (!seed_h || !pk_h)
        return report(b, 0, "campos obrigatorios ausentes");

    seed = hex2bin(seed_h, &seed_len);
    pk_exp = hex2bin(pk_h, &pk_exp_len);
    if (!seed || !pk_exp || seed_len != 32) {
        why = "hex invalido / seed != 32 bytes";
        goto done;
    }

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0) { why = "keygen_init"; goto done; }

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_ML_DSA_SEED, seed, seed_len);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) { why = "set seed"; goto done; }
    if (EVP_PKEY_keygen(ctx, &key) <= 0) { why = "keygen"; goto done; }

    if (!EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                         NULL, 0, &pk_got_len)) {
        why = "get pub (tamanho)";
        goto done;
    }
    pk_got = malloc(pk_got_len);
    if (!pk_got ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                         pk_got, pk_got_len, &pk_got_len)) {
        why = "get pub";
        goto done;
    }

    ok = (pk_got_len == pk_exp_len &&
          memcmp(pk_got, pk_exp, pk_got_len) == 0);
    if (!ok)
        why = "chave publica diferente da esperada";

done:
    ERR_clear_error();
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    free(seed);
    free(pk_exp);
    free(pk_got);
    return report(b, ok, why);
}

static int mldsa_sigver_case(const kat_block *b)
{
    const char *pk_h = field(b, "pk"), *msg_h = field(b, "msg");
    const char *sig_h = field(b, "sig"), *exp = field(b, "expect");
    unsigned char *pk = NULL, *msg = NULL, *sig = NULL;
    size_t pk_len = 0, msg_len = 0, sig_len = 0;
    EVP_PKEY *key = NULL;
    int got, ok = 0;
    const char *why = NULL;

    if (!pk_h || !msg_h || !sig_h || !exp)
        return report(b, 0, "campos obrigatorios ausentes");

    pk = hex2bin(pk_h, &pk_len);
    msg = hex2bin(msg_h, &msg_len);
    sig = hex2bin(sig_h, &sig_len);
    if (!pk || !msg || !sig) { why = "hex invalido"; goto done; }

    key = import_pub("ML-DSA-65", NULL, pk, pk_len);
    if (!key) { why = "chave publica rejeitada"; goto done; }

    got = mldsa_65_verify(key, msg, msg_len, sig, sig_len);
    ok = (strcmp(exp, "pass") == 0) ? (got == 1) : (got == 0);
    if (!ok)
        why = "resultado diferente do esperado";

done:
    ERR_clear_error();
    EVP_PKEY_free(key);
    free(pk);
    free(msg);
    free(sig);
    return report(b, ok, why);
}

static int mldsa_case(const kat_block *b)
{
    if (strcmp(b->section, "KEYGEN") == 0)
        return mldsa_keygen_case(b);
    if (strcmp(b->section, "SIGVER") == 0)
        return mldsa_sigver_case(b);
    return report(b, 0, "secao desconhecida");
}

/* ------------------------------------------------------------------ */

static int run(const char *label, const char *dir, const char *file,
               kat_handler h)
{
    char path[1024];
    int total, failed, rc;

    snprintf(path, sizeof path, "%s/%s", dir, file);
    log_printf("\nKAT %s (%s)\n", label, path);

    rc = kat_parse(path, h, &total, &failed);
    if (rc < 0) {
        log_printf("    arquivo nao encontrado -> KAT NAO EXECUTADO\n");
        return -1;
    }
    if (total == 0) {
        log_printf("    nenhum vetor no arquivo -> KAT NAO EXECUTADO\n");
        return -1;
    }
    log_printf("    resumo: %d vetores, %d falhas -> %s\n", total, failed,
               failed ? "FALHOU" : "PASSOU");
    return failed ? 0 : 1;
}

int kat_run_ecdsa(const char *dir)
{
    return run("ECDSA P-384", dir, "ecdsa_p384_sigver.kat", ecdsa_case);
}

int kat_run_mldsa(const char *dir)
{
    return run("ML-DSA-65", dir, "mldsa_65.kat", mldsa_case);
}