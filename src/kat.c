#include "../include/kat.h"
#include "../include/json.h"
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

/* ------------------------------------------------------------------ */
/* Resultado de um caso de teste                                      */
/* ------------------------------------------------------------------ */

#define KAT_INVALID  0   /* assinatura rejeitada              */
#define KAT_VALID    1   /* assinatura aceita                 */
#define KAT_SKIP    -1   /* grupo/caso não suportado (pulado) */
#define KAT_ERROR   -2   /* vetor malformado                  */

/* Executa um caso; em KAT_SKIP/KAT_ERROR preenche *why. */
typedef int (*kat_case)(const json_val *grp, const json_val *tc,
                        const char **why);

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

/* Campo string do caso de teste (ou do grupo, se o caso não tiver). */
static const char *str_field(const json_val *grp, const json_val *tc,
                             const char *key)
{
    const char *v = json_str(json_get(tc, key));

    return v ? v : json_str(json_get(grp, key));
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
/* ECDSA P-384 : SigVer (ACVP FIPS 186-5)                             */
/*   grupo: curve, hashAlg                                            */
/*   caso:  message, qx, qy, r, s                                     */
/* ------------------------------------------------------------------ */

#define P384_COORD_HEX 96   /* 48 bytes */
#define P384_ZEROS "000000000000000000000000000000000000000000000000" \
                   "000000000000000000000000000000000000000000000000"

static int ecdsa_case(const json_val *grp, const json_val *tc,
                      const char **why)
{
    const char *curve = json_str(json_get(grp, "curve"));
    const char *hash = json_str(json_get(grp, "hashAlg"));
    const char *msg_h = str_field(grp, tc, "message");
    const char *qx = str_field(grp, tc, "qx"), *qy = str_field(grp, tc, "qy");
    const char *r_h = str_field(grp, tc, "r"), *s_h = str_field(grp, tc, "s");
    /* folga dobrada só para o -Wformat-truncation (padding <= 96) */
    char pub_h[2 + 4 * P384_COORD_HEX + 1];
    unsigned char *pub = NULL, *msg = NULL, *der = NULL;
    size_t pub_len = 0, msg_len = 0, qx_len, qy_len;
    BIGNUM *r = NULL, *s = NULL;
    ECDSA_SIG *sig = NULL;
    EVP_PKEY *pk = NULL;
    EVP_MD *md = NULL;
    int der_len, got = KAT_ERROR;

    if (!curve || strcmp(curve, "P-384") != 0) {
        *why = "curva nao suportada";
        return KAT_SKIP;
    }
    if (!hash || !(md = EVP_MD_fetch(NULL, hash, NULL))) {
        *why = "hashAlg nao suportado";
        got = KAT_SKIP;
        goto done;
    }
    if (!msg_h || !qx || !qy || !r_h || !s_h) {
        *why = "campos obrigatorios ausentes";
        goto done;
    }

    /* Ponto não comprimido 04||X||Y, coordenadas com 48 bytes */
    qx_len = strlen(qx);
    qy_len = strlen(qy);
    if (qx_len > P384_COORD_HEX || qy_len > P384_COORD_HEX) {
        *why = "qx/qy maiores que 48 bytes";
        goto done;
    }
    snprintf(pub_h, sizeof pub_h, "04%.*s%s%.*s%s",
             (int)(P384_COORD_HEX - qx_len), P384_ZEROS, qx,
             (int)(P384_COORD_HEX - qy_len), P384_ZEROS, qy);

    pub = hex2bin(pub_h, &pub_len);
    msg = hex2bin(msg_h, &msg_len);
    if (!pub || !msg) {
        *why = "hex invalido";
        goto done;
    }

    if (!BN_hex2bn(&r, r_h) || !BN_hex2bn(&s, s_h)) {
        *why = "r/s invalidos";
        goto done;
    }
    sig = ECDSA_SIG_new();
    if (!sig || !ECDSA_SIG_set0(sig, r, s)) {
        *why = "ECDSA_SIG";
        goto done;
    }
    r = s = NULL;                      /* posse transferida para sig */

    der_len = i2d_ECDSA_SIG(sig, &der);
    if (der_len <= 0) {
        *why = "i2d_ECDSA_SIG";
        goto done;
    }

    /* Chave pública inválida (fora da curva etc.) = assinatura rejeitada */
    pk = import_pub("EC", "P-384", pub, pub_len);
    got = pk && ecdsa_p384_verify_md(pk, md, msg, msg_len,
                                     der, (size_t)der_len)
              ? KAT_VALID : KAT_INVALID;

done:
    ERR_clear_error();
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(sig);
    OPENSSL_free(der);
    EVP_PKEY_free(pk);
    EVP_MD_free(md);
    free(pub);
    free(msg);
    return got;
}

/* ------------------------------------------------------------------ */
/* ML-DSA-65 : SigVer (ACVP FIPS 204)                                 */
/*   grupo: parameterSet, signatureInterface=external, preHash=pure   */
/*   caso:  pk, message, context, signature                           */
/* ------------------------------------------------------------------ */

static int mldsa_case(const json_val *grp, const json_val *tc,
                      const char **why)
{
    const char *pset = json_str(json_get(grp, "parameterSet"));
    const char *iface = json_str(json_get(grp, "signatureInterface"));
    const char *prehash = json_str(json_get(grp, "preHash"));
    const char *pk_h = str_field(grp, tc, "pk");
    const char *msg_h = str_field(grp, tc, "message");
    const char *ctx_h = str_field(grp, tc, "context");
    const char *sig_h = str_field(grp, tc, "signature");
    unsigned char *pk = NULL, *msg = NULL, *ctx = NULL, *sig = NULL;
    size_t pk_len = 0, msg_len = 0, ctx_len = 0, sig_len = 0;
    EVP_PKEY *key = NULL;
    int got = KAT_ERROR;

    if (!pset || strcmp(pset, "ML-DSA-65") != 0) {
        *why = "parameterSet nao suportado";
        return KAT_SKIP;
    }
    if ((iface && strcmp(iface, "external") != 0) ||
        (prehash && strcmp(prehash, "pure") != 0)) {
        *why = "apenas interface external / modo pure";
        return KAT_SKIP;
    }
    if (!pk_h || !msg_h || !sig_h) {
        *why = "campos obrigatorios ausentes";
        return KAT_ERROR;
    }

    pk = hex2bin(pk_h, &pk_len);
    msg = hex2bin(msg_h, &msg_len);
    ctx = hex2bin(ctx_h ? ctx_h : "", &ctx_len);
    sig = hex2bin(sig_h, &sig_len);
    if (!pk || !msg || !ctx || !sig) {
        *why = "hex invalido";
        goto done;
    }

    key = import_pub("ML-DSA-65", NULL, pk, pk_len);
    got = key && mldsa_65_verify_ctx(key, ctx, ctx_len, msg, msg_len,
                                     sig, sig_len)
              ? KAT_VALID : KAT_INVALID;

done:
    ERR_clear_error();
    EVP_PKEY_free(key);
    free(pk);
    free(msg);
    free(ctx);
    free(sig);
    return got;
}

/* ------------------------------------------------------------------ */
/* Execução: prompt.json x expectedResults.json (casados por tgId/tcId) */
/* ------------------------------------------------------------------ */

typedef struct {
    kat_case        fn;
    const json_val *expected;
    int             total, failed, skipped;
} kat_run_state;

/* Um grupo ACVP é qualquer objeto com "tgId" e "tests". */
static int is_group(const json_val *v)
{
    return json_get(v, "tgId") && json_get(v, "tests");
}

static const json_val *find_group(const json_val *v, long tg_id)
{
    long id;

    if (!v || (v->t != J_ARR && v->t != J_OBJ))
        return NULL;
    if (is_group(v))
        return json_long(json_get(v, "tgId"), &id) && id == tg_id ? v : NULL;
    for (size_t i = 0; i < v->n; i++) {
        const json_val *g = find_group(v->items[i], tg_id);

        if (g)
            return g;
    }
    return NULL;
}

static const json_val *find_test(const json_val *grp, long tc_id)
{
    const json_val *tests = json_get(grp, "tests");
    long id;

    for (size_t i = 0; tests && tests->t == J_ARR && i < tests->n; i++)
        if (json_long(json_get(tests->items[i], "tcId"), &id) && id == tc_id)
            return tests->items[i];
    return NULL;
}

static const char *bool_name(int b)
{
    return b ? "true" : "false";
}

static void run_group(kat_run_state *st, const json_val *grp)
{
    const json_val *tests = json_get(grp, "tests");
    const json_val *exp_grp;
    long tg_id = -1;

    json_long(json_get(grp, "tgId"), &tg_id);
    exp_grp = find_group(st->expected, tg_id);

    for (size_t i = 0; tests && tests->t == J_ARR && i < tests->n; i++) {
        const json_val *tc = tests->items[i];
        const char *why = NULL;
        long tc_id = -1;
        int expected, got, ok;

        json_long(json_get(tc, "tcId"), &tc_id);
        st->total++;

        if (!json_bool(json_get(find_test(exp_grp, tc_id), "testPassed"),
                       &expected)) {
            st->failed++;
            log_printf("    [tg %ld tc %ld] FALHOU - testPassed ausente "
                       "no arquivo de resultados\n", tg_id, tc_id);
            continue;
        }

        got = st->fn(grp, tc, &why);
        if (got == KAT_SKIP) {
            st->skipped++;
            log_printf("    [tg %ld tc %ld] PULADO - %s\n", tg_id, tc_id, why);
            continue;
        }

        ok = (got == KAT_VALID || got == KAT_INVALID) &&
             got == (expected ? KAT_VALID : KAT_INVALID);
        if (!ok)
            st->failed++;
        log_printf("    [tg %ld tc %ld] esperado=%-5s obtido=%-5s %s%s%s\n",
                   tg_id, tc_id, bool_name(expected),
                   got == KAT_ERROR ? "-" : bool_name(got == KAT_VALID),
                   ok ? "OK" : "FALHOU",
                   why ? " - " : "", why ? why : "");
    }
}

static void each_group(kat_run_state *st, const json_val *v)
{
    if (!v || (v->t != J_ARR && v->t != J_OBJ))
        return;
    if (is_group(v)) {
        run_group(st, v);
        return;
    }
    for (size_t i = 0; i < v->n; i++)
        each_group(st, v->items[i]);
}

static int run(const char *label, const char *dir, const char *base,
               kat_case fn)
{
    char prompt_path[1024], expected_path[1024];
    json_val *prompt = NULL, *expected = NULL;
    kat_run_state st = { fn, NULL, 0, 0, 0 };
    int executed, rc = -1;

    snprintf(prompt_path, sizeof prompt_path, "%s/%s_prompt.json", dir, base);
    snprintf(expected_path, sizeof expected_path, "%s/%s_expected.json",
             dir, base);
    log_printf("\nKAT %s SigVer\n    prompt:     %s\n    resultados: %s\n",
               label, prompt_path, expected_path);

    prompt = json_parse_file(prompt_path);
    expected = json_parse_file(expected_path);
    if (!prompt || !expected) {
        log_printf("    %s ausente ou JSON invalido -> KAT NAO EXECUTADO\n",
                   !prompt ? prompt_path : expected_path);
        goto done;
    }

    st.expected = expected;
    each_group(&st, prompt);

    executed = st.total - st.skipped;
    if (executed == 0) {
        log_printf("    nenhum vetor executado -> KAT NAO EXECUTADO\n");
        goto done;
    }
    log_printf("    resumo: %d vetores, %d executados, %d pulados, "
               "%d falhas -> %s\n", st.total, executed, st.skipped,
               st.failed, st.failed ? "FALHOU" : "PASSOU");
    rc = st.failed ? 0 : 1;

done:
    json_free(prompt);
    json_free(expected);
    return rc;
}

int kat_run_ecdsa(const char *dir)
{
    return run("ECDSA P-384", dir, "ecdsa_p384_sigver", ecdsa_case);
}

int kat_run_mldsa(const char *dir)
{
    return run("ML-DSA-65", dir, "mldsa_65_sigver", mldsa_case);
}
