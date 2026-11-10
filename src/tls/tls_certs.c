#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/*
 * Caracterização X.509 (apoio à interpretação do handshake).
 *
 * Para cada algoritmo gera uma cadeia raiz -> intermediária -> folha, toda
 * no mesmo algoritmo, grava os PEMs usados pelo servidor TLS e registra:
 *   - tamanhos: chave pública, assinatura, DER de cada certificado, cadeia
 *   - tempos:   emitir, ler (parse) e verificar (assinatura e cadeia)
 */

#include "../../include/tls_bench.h"
#include "../../include/logger.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

enum { CERT_ROOT = 0, CERT_INTER, CERT_LEAF, CERT_LEVELS };

static const char *LEVEL_NAME[CERT_LEVELS] = {
    "root", "intermediate", "leaf"
};

typedef enum {
    T_ISSUE = 0,     /* montar + assinar a folha                       */
    T_PARSE_LEAF,    /* d2i da folha (chave + extensões decodificadas)  */
    T_PARSE_CHAIN,   /* d2i da cadeia enviada (folha + intermediária)   */
    T_VERIFY_SIG,    /* X509_verify(folha, chave da intermediária)      */
    T_VERIFY_CHAIN,  /* X509_verify_cert completo até a raiz confiável  */
    T_COUNT
} timing_op;

static const char *TOP_NAME[T_COUNT] = {
    "issue_leaf", "parse_leaf", "parse_chain",
    "verify_leaf_signature", "verify_chain"
};

#define TIMING_WARMUP 20

typedef struct {
    EVP_PKEY      *key[CERT_LEVELS];
    X509          *cert[CERT_LEVELS];
    unsigned char *der[CERT_LEVELS];
    int            der_len[CERT_LEVELS];
} chain_t;

typedef struct {
    const char *outdir;
    const char *host;
    const char *ip;
    const char *run_id;
    const char *cpus;
    int         reps;
    char        san[256];
} certs_cfg;

/* ------------------------------------------------------------------ */

static int add_ext(X509 *x, X509V3_CTX *v3, int nid, const char *val)
{
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, v3, nid, val);
    int ok;

    if (!e)
        return 0;
    ok = X509_add_ext(x, e, -1);
    X509_EXTENSION_free(e);
    return ok;
}

/*
 * Monta e assina um certificado. issuer == NULL => autoassinado (raiz).
 * Extensões equivalentes às de uma CA real, para que o tamanho seja
 * representativo.
 */
static X509 *make_cert(const tls_algo *a, int kind, const char *cn,
                       EVP_PKEY *subj_key, X509 *issuer, EVP_PKEY *issuer_key,
                       const char *san)
{
    X509 *x = X509_new();
    X509_NAME *nm = X509_NAME_new();
    BIGNUM *bn = BN_new();
    const EVP_MD *md = NULL;
    X509V3_CTX v3;
    int ok = 0;

    if (!x || !nm || !bn)
        goto done;
    if (!X509_set_version(x, X509_VERSION_3))
        goto done;
    /* número de série aleatório de 127 bits (positivo, como exige a RFC) */
    if (!BN_rand(bn, 127, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) ||
        !BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)))
        goto done;
    if (!X509_gmtime_adj(X509_getm_notBefore(x), -3600L) ||
        !X509_gmtime_adj(X509_getm_notAfter(x), 5L * 365 * 24 * 3600))
        goto done;
    if (!X509_NAME_add_entry_by_txt(nm, "O", MBSTRING_ASC,
            (const unsigned char *)"PQC Benchmark", -1, -1, 0) ||
        !X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
            (const unsigned char *)cn, -1, -1, 0))
        goto done;
    if (!X509_set_subject_name(x, nm) ||
        !X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : nm))
        goto done;
    if (!X509_set_pubkey(x, subj_key))
        goto done;

    X509V3_set_ctx(&v3, issuer ? issuer : x, x, NULL, NULL, 0);
    switch (kind) {
    case CERT_ROOT:
        ok = add_ext(x, &v3, NID_basic_constraints, "critical,CA:TRUE") &&
             add_ext(x, &v3, NID_key_usage, "critical,keyCertSign,cRLSign") &&
             add_ext(x, &v3, NID_subject_key_identifier, "hash");
        break;
    case CERT_INTER:
        ok = add_ext(x, &v3, NID_basic_constraints,
                     "critical,CA:TRUE,pathlen:0") &&
             add_ext(x, &v3, NID_key_usage, "critical,keyCertSign,cRLSign") &&
             add_ext(x, &v3, NID_subject_key_identifier, "hash") &&
             add_ext(x, &v3, NID_authority_key_identifier, "keyid:always");
        break;
    default:
        ok = add_ext(x, &v3, NID_basic_constraints, "critical,CA:FALSE") &&
             add_ext(x, &v3, NID_key_usage, "critical,digitalSignature") &&
             add_ext(x, &v3, NID_ext_key_usage, "serverAuth") &&
             add_ext(x, &v3, NID_subject_alt_name, san) &&
             add_ext(x, &v3, NID_subject_key_identifier, "hash") &&
             add_ext(x, &v3, NID_authority_key_identifier, "keyid:always");
        break;
    }
    if (!ok)
        goto done;
    ok = 0;

    /* ECDSA: hash SHA-384. ML-DSA: md = NULL (modo puro, FIPS 204). */
    if (a->x509_md && !(md = EVP_get_digestbyname(a->x509_md)))
        goto done;
    if (X509_sign(x, issuer_key, md) <= 0)
        goto done;
    ok = 1;

done:
    BN_free(bn);
    X509_NAME_free(nm);
    if (!ok) {
        X509_free(x);
        x = NULL;
    }
    return x;
}

static void chain_free(chain_t *c)
{
    for (int i = 0; i < CERT_LEVELS; i++) {
        X509_free(c->cert[i]);
        EVP_PKEY_free(c->key[i]);
        OPENSSL_free(c->der[i]);
    }
    memset(c, 0, sizeof *c);
}

static int build_chain(const tls_algo *a, const certs_cfg *cfg, chain_t *c)
{
    char cn[128];

    memset(c, 0, sizeof *c);
    for (int i = 0; i < CERT_LEVELS; i++)
        if (!a->keygen(&c->key[i])) {
            log_printf("  keygen falhou (%s, %s)\n", a->variant,
                       LEVEL_NAME[i]);
            return 0;
        }

    snprintf(cn, sizeof cn, "PQC Bench Root CA %s", a->variant);
    c->cert[CERT_ROOT] = make_cert(a, CERT_ROOT, cn, c->key[CERT_ROOT],
                                   NULL, c->key[CERT_ROOT], NULL);
    if (!c->cert[CERT_ROOT])
        return 0;

    snprintf(cn, sizeof cn, "PQC Bench Intermediate CA %s", a->variant);
    c->cert[CERT_INTER] = make_cert(a, CERT_INTER, cn, c->key[CERT_INTER],
                                    c->cert[CERT_ROOT], c->key[CERT_ROOT],
                                    NULL);
    if (!c->cert[CERT_INTER])
        return 0;

    c->cert[CERT_LEAF] = make_cert(a, CERT_LEAF, cfg->host, c->key[CERT_LEAF],
                                   c->cert[CERT_INTER], c->key[CERT_INTER],
                                   cfg->san);
    if (!c->cert[CERT_LEAF])
        return 0;

    for (int i = 0; i < CERT_LEVELS; i++) {
        c->der_len[i] = i2d_X509(c->cert[i], &c->der[i]);
        if (c->der_len[i] <= 0)
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */

static int write_pem_certs(const char *path, X509 **certs, int n)
{
    FILE *f = fopen(path, "w");
    int ok = 1;

    if (!f)
        return 0;
    for (int i = 0; i < n && ok; i++)
        ok = PEM_write_X509(f, certs[i]);
    fclose(f);
    return ok;
}

static int write_files(const tls_algo *a, const certs_cfg *cfg,
                       const chain_t *c)
{
    char dir[600], path[700];
    X509 *list[3];
    FILE *f;
    int ok;

    snprintf(dir, sizeof dir, "%s/%s", cfg->outdir, a->key);
    if (!tb_mkdir(dir))
        return 0;

    list[0] = c->cert[CERT_ROOT];
    snprintf(path, sizeof path, "%s/root.pem", dir);
    if (!write_pem_certs(path, list, 1))
        return 0;

    list[0] = c->cert[CERT_INTER];
    snprintf(path, sizeof path, "%s/intermediate.pem", dir);
    if (!write_pem_certs(path, list, 1))
        return 0;

    list[0] = c->cert[CERT_LEAF];
    snprintf(path, sizeof path, "%s/leaf.pem", dir);
    if (!write_pem_certs(path, list, 1))
        return 0;

    /* cadeia enviada pelo servidor: folha + intermediária (raiz não vai) */
    list[0] = c->cert[CERT_LEAF];
    list[1] = c->cert[CERT_INTER];
    snprintf(path, sizeof path, "%s/chain.pem", dir);
    if (!write_pem_certs(path, list, 2))
        return 0;

    /* variante com a raiz incluída (alguns servidores enviam) */
    list[2] = c->cert[CERT_ROOT];
    snprintf(path, sizeof path, "%s/chain_full.pem", dir);
    if (!write_pem_certs(path, list, 3))
        return 0;

    snprintf(path, sizeof path, "%s/leaf.key", dir);
    f = fopen(path, "w");
    if (!f)
        return 0;
    ok = PEM_write_PrivateKey(f, c->key[CERT_LEAF], NULL, NULL, 0, NULL, NULL);
    fclose(f);
    return ok;
}

/* ------------------------------------------------------------------ */

/* Tamanho da chave pública "crua": ponto EC codificado ou chave ML-DSA. */
static size_t raw_pub_len(EVP_PKEY *pk)
{
    size_t len = 0;

    if (EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY,
                                        NULL, 0, &len) == 1)
        return len;
    if (EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                        NULL, 0, &len) == 1)
        return len;
    return 0;
}

static int sig_len(const X509 *x, char *algname, size_t n)
{
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *alg = NULL;
    const ASN1_OBJECT *obj = NULL;

    X509_get0_signature(&sig, &alg, x);
    if (alg) {
        X509_ALGOR_get0(&obj, NULL, NULL, alg);
        if (!obj || OBJ_obj2txt(algname, (int)n, obj, 0) <= 0)
            snprintf(algname, n, "desconhecido");
    }
    return sig ? ASN1_STRING_length(sig) : 0;
}

static void write_sizes(FILE *f, const tls_algo *a, const certs_cfg *cfg,
                        const chain_t *c)
{
    char alg[128];
    long sum_der[2] = {0, 0}, sum_pub[2] = {0, 0};
    long sum_spki[2] = {0, 0}, sum_sig[2] = {0, 0};

    for (int i = 0; i < CERT_LEVELS; i++) {
        long pub = (long)raw_pub_len(c->key[i]);
        long spki = i2d_PUBKEY(c->key[i], NULL);
        long sig = sig_len(c->cert[i], alg, sizeof alg);

        fprintf(f, "%s,%s,%s,%s,%d,%ld,%ld,%ld,%s\n",
                cfg->run_id, a->name, a->variant, LEVEL_NAME[i],
                c->der_len[i], pub, spki, sig, alg);
        log_printf("  %-9s %-12s DER %6d B | pk %5ld B | SPKI %5ld B | "
                   "assinatura %5ld B (%s)\n",
                   a->variant, LEVEL_NAME[i], c->der_len[i], pub, spki,
                   sig, alg);

        /* [0] = cadeia enviada (folha + intermediária), [1] = completa */
        for (int k = 0; k < 2; k++) {
            if (k == 0 && i == CERT_ROOT)
                continue;
            sum_der[k] += c->der_len[i];
            sum_pub[k] += pub;
            sum_spki[k] += spki;
            sum_sig[k] += sig;
        }
    }
    fprintf(f, "%s,%s,%s,chain_sent,%ld,%ld,%ld,%ld,leaf+intermediate\n",
            cfg->run_id, a->name, a->variant,
            sum_der[0], sum_pub[0], sum_spki[0], sum_sig[0]);
    fprintf(f, "%s,%s,%s,chain_full,%ld,%ld,%ld,%ld,"
            "leaf+intermediate+root\n",
            cfg->run_id, a->name, a->variant,
            sum_der[1], sum_pub[1], sum_spki[1], sum_sig[1]);
    log_printf("  %-9s cadeia enviada (folha+intermediaria): %ld B | "
               "completa: %ld B\n", a->variant, sum_der[0], sum_der[1]);
    fflush(f);
}

/* ------------------------------------------------------------------ */

/* Decodifica e força a decodificação da chave e das extensões,
 * que é o trabalho que o cliente TLS faz ao receber o Certificate. */
static X509 *parse_der(const unsigned char *der, int len)
{
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, len);

    if (x) {
        X509_get0_pubkey(x);
        X509_check_purpose(x, -1, 0);
    }
    return x;
}

/* Uma repetição de `op`. Devolve 1 se a operação teve sucesso. */
static int one_rep(timing_op op, const tls_algo *a, const certs_cfg *cfg,
                   const chain_t *c, X509_STORE *store, double *us)
{
    uint64_t t0 = 0, t1 = 0;
    X509 *x = NULL, *y = NULL;
    int ok = 0;

    switch (op) {
    case T_ISSUE:
        t0 = tb_now_ns();
        x = make_cert(a, CERT_LEAF, cfg->host, c->key[CERT_LEAF],
                      c->cert[CERT_INTER], c->key[CERT_INTER], cfg->san);
        t1 = tb_now_ns();
        ok = x != NULL;
        break;

    case T_PARSE_LEAF:
        t0 = tb_now_ns();
        x = parse_der(c->der[CERT_LEAF], c->der_len[CERT_LEAF]);
        t1 = tb_now_ns();
        ok = x != NULL;
        break;

    case T_PARSE_CHAIN:
        t0 = tb_now_ns();
        x = parse_der(c->der[CERT_LEAF], c->der_len[CERT_LEAF]);
        y = parse_der(c->der[CERT_INTER], c->der_len[CERT_INTER]);
        t1 = tb_now_ns();
        ok = x != NULL && y != NULL;
        break;

    case T_VERIFY_SIG: {
        EVP_PKEY *ipk = X509_get0_pubkey(c->cert[CERT_INTER]);

        /* certificado novo a cada repetição (fora do tempo), como um
         * cliente que acabou de recebê-lo pela rede */
        x = parse_der(c->der[CERT_LEAF], c->der_len[CERT_LEAF]);
        if (!x || !ipk)
            break;
        t0 = tb_now_ns();
        ok = X509_verify(x, ipk) == 1;
        t1 = tb_now_ns();
        break;
    }

    case T_VERIFY_CHAIN: {
        X509_STORE_CTX *sc = X509_STORE_CTX_new();
        STACK_OF(X509) *unt = sk_X509_new_null();

        x = parse_der(c->der[CERT_LEAF], c->der_len[CERT_LEAF]);
        y = parse_der(c->der[CERT_INTER], c->der_len[CERT_INTER]);
        if (sc && unt && x && y && sk_X509_push(unt, y) > 0) {
            t0 = tb_now_ns();
            ok = X509_STORE_CTX_init(sc, store, x, unt) == 1 &&
                 X509_VERIFY_PARAM_set1_host(X509_STORE_CTX_get0_param(sc),
                                             cfg->host, 0) == 1 &&
                 X509_STORE_CTX_set_purpose(sc, X509_PURPOSE_SSL_SERVER) == 1 &&
                 X509_verify_cert(sc) == 1;
            t1 = tb_now_ns();
            if (!ok)
                log_printf("  verify_chain falhou: %s\n",
                           X509_verify_cert_error_string(
                               X509_STORE_CTX_get_error(sc)));
        }
        X509_STORE_CTX_free(sc);
        sk_X509_free(unt);   /* só a pilha; y é liberado abaixo */
        break;
    }

    default:
        break;
    }

    X509_free(x);
    X509_free(y);
    *us = (double)(t1 - t0) / 1e3;
    return ok;
}

static int run_timings(FILE *ft, FILE *fraw, const tls_algo *a,
                       const certs_cfg *cfg, const chain_t *c)
{
    X509_STORE *store = X509_STORE_new();
    double *v = malloc((size_t)cfg->reps * sizeof *v);
    int ok = 0;

    if (!store || !v || !X509_STORE_add_cert(store, c->cert[CERT_ROOT]))
        goto done;

    for (int op = 0; op < T_COUNT; op++) {
        tb_stats st;
        double us;

        for (int r = 0; r < TIMING_WARMUP; r++)
            if (!one_rep((timing_op)op, a, cfg, c, store, &us)) {
                log_printf("  %s/%s falhou no warm-up\n", a->variant,
                           TOP_NAME[op]);
                tb_log_ossl_errors();
                goto done;
            }

        for (int r = 0; r < cfg->reps; r++) {
            if (!one_rep((timing_op)op, a, cfg, c, store, &us)) {
                log_printf("  %s/%s falhou (repeticao %d)\n", a->variant,
                           TOP_NAME[op], r + 1);
                tb_log_ossl_errors();
                goto done;
            }
            v[r] = us;
            fprintf(fraw, "%s,%s,%s,%s,%d,%.3f\n", cfg->run_id, a->name,
                    a->variant, TOP_NAME[op], r + 1, us);
        }

        tb_compute_stats(v, (size_t)cfg->reps, &st);
        fprintf(ft, "%s,%s,%s,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,\"%s\"\n",
                cfg->run_id, a->name, a->variant, TOP_NAME[op], cfg->reps,
                st.median, st.mean, st.p95, st.p99, st.min, st.max,
                OpenSSL_version(OPENSSL_VERSION));
        fflush(ft);
        fflush(fraw);
        log_printf("  %-9s %-22s mediana %10.2f us | media %10.2f us | "
                   "p95 %10.2f us\n", a->variant, TOP_NAME[op],
                   st.median, st.mean, st.p95);
    }
    ok = 1;

done:
    X509_STORE_free(store);
    free(v);
    return ok;
}

/* ------------------------------------------------------------------ */

static void usage_certs(void)
{
    fprintf(stderr,
        "Uso: tls-bench certs [opcoes]\n"
        "  --outdir DIR   destino dos PEMs e CSVs     (padrao certs)\n"
        "  --reps N       repeticoes por operacao      (padrao 1000)\n"
        "  --host NOME    CN/SAN DNS da folha          (padrao %s)\n"
        "  --ip IP        SAN IP da folha              (padrao %s)\n"
        "  --run-id ID    identificador no CSV         (padrao manual)\n"
        "  --cpus LISTA   fixa o processo nesses nucleos\n",
        TB_DEFAULT_SNI, TB_DEFAULT_SERVER_IP);
}

int cmd_certs(int argc, char **argv)
{
    certs_cfg cfg;
    char path[700];
    FILE *fs = NULL, *ft = NULL, *fraw = NULL;
    int rc = 1;

    memset(&cfg, 0, sizeof cfg);
    cfg.outdir = "certs";
    cfg.host = TB_DEFAULT_SNI;
    cfg.ip = TB_DEFAULT_SERVER_IP;
    cfg.run_id = "manual";
    cfg.reps = 1000;

    for (int i = 1; i < argc; i++) {
        const char *o = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        int ok = 1;

        if (!v) {
            usage_certs();
            return 64;
        }
        if (!strcmp(o, "--outdir"))       cfg.outdir = v;
        else if (!strcmp(o, "--reps"))    ok = tb_parse_int(v, &cfg.reps) &&
                                               cfg.reps > 0;
        else if (!strcmp(o, "--host"))    cfg.host = v;
        else if (!strcmp(o, "--ip"))      cfg.ip = v;
        else if (!strcmp(o, "--run-id"))  cfg.run_id = v;
        else if (!strcmp(o, "--cpus"))    cfg.cpus = v;
        else                              ok = 0;
        if (!ok) {
            usage_certs();
            return 64;
        }
        i++;
    }
    snprintf(cfg.san, sizeof cfg.san, "DNS:%s,IP:%s", cfg.host, cfg.ip);

    log_printf("CARACTERIZACAO X.509\n");
    log_printf("========================================\n");
    log_printf("destino: %s | repeticoes: %d | SAN: %s\n",
               cfg.outdir, cfg.reps, cfg.san);
    if (tb_pin(cfg.cpus) < 0)
        return 1;
    if (!tb_mkdir(cfg.outdir))
        return 1;

    snprintf(path, sizeof path, "%s/x509_sizes.csv", cfg.outdir);
    fs = tb_csv_open(path,
        "run_id,algorithm,variant,item,der_bytes,public_key_bytes,"
        "spki_bytes,signature_bytes,signature_algorithm\n");
    snprintf(path, sizeof path, "%s/x509_timing.csv", cfg.outdir);
    ft = tb_csv_open(path,
        "run_id,algorithm,variant,operation,reps,median_us,mean_us,"
        "p95_us,p99_us,min_us,max_us,openssl_version\n");
    snprintf(path, sizeof path, "%s/x509_timing_raw.csv", cfg.outdir);
    fraw = tb_csv_open(path,
        "run_id,algorithm,variant,operation,rep,elapsed_us\n");
    if (!fs || !ft || !fraw)
        goto out;

    for (int i = 0; i < TLS_ALGO_COUNT; i++) {
        const tls_algo *a = &TLS_ALGOS[i];
        chain_t c;

        log_printf("\n--- %s ---\n", a->variant);
        if (!build_chain(a, &cfg, &c)) {
            log_printf("Falha ao gerar a cadeia %s\n", a->variant);
            tb_log_ossl_errors();
            chain_free(&c);
            goto out;
        }
        if (!write_files(a, &cfg, &c)) {
            log_printf("Falha ao gravar os PEMs de %s\n", a->variant);
            chain_free(&c);
            goto out;
        }
        write_sizes(fs, a, &cfg, &c);
        if (!run_timings(ft, fraw, a, &cfg, &c)) {
            chain_free(&c);
            goto out;
        }
        chain_free(&c);
    }
    log_printf("\nCertificados e caracterizacao em: %s\n", cfg.outdir);
    rc = 0;

out:
    if (fs)   fclose(fs);
    if (ft)   fclose(ft);
    if (fraw) fclose(fraw);
    return rc;
}
