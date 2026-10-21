#include "../include/ecdsa_p384.h"

#include <openssl/err.h>
#include <openssl/ec.h>


int ecdsa_p384_keygen(EVP_PKEY **pkey)
{
    EVP_PKEY_CTX *ctx = NULL;
    int result = 0;

    if (pkey == NULL)
        return 0;

    *pkey = NULL;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);

    if (ctx == NULL)
        goto cleanup;

    if (EVP_PKEY_keygen_init(ctx) <= 0)
        goto cleanup;

    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
            ctx, NID_secp384r1) <= 0)
        goto cleanup;

    if (EVP_PKEY_keygen(ctx, pkey) <= 0)
        goto cleanup;

    result = 1;

cleanup:
    EVP_PKEY_CTX_free(ctx);

    return result;
}

int ecdsa_p384_sign(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    unsigned char **signature,
    size_t *signature_len)
{
    EVP_MD_CTX *ctx = NULL;
    size_t required_size = 0;
    int result = 0;

    if (pkey == NULL ||
        message == NULL ||
        signature == NULL ||
        signature_len == NULL)
        return 0;

    *signature = NULL;
    *signature_len = 0;

    ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
        goto cleanup;

    /*
     * ECDSA P-384 + SHA-384.
     */
    if (EVP_DigestSignInit(
            ctx,
            NULL,
            EVP_sha384(),
            NULL,
            pkey) <= 0)
        goto cleanup;

    if (EVP_DigestSignUpdate(
            ctx,
            message,
            message_len) <= 0)
        goto cleanup;

    /*
     * Primeiro obtemos o tamanho necessário.
     */
    if (EVP_DigestSignFinal(
            ctx,
            NULL,
            &required_size) <= 0)
        goto cleanup;

    *signature = OPENSSL_malloc(required_size);

    if (*signature == NULL)
        goto cleanup;

    *signature_len = required_size;

    if (EVP_DigestSignFinal(
            ctx,
            *signature,
            signature_len) <= 0)
        goto cleanup;

    result = 1;

cleanup:

    if (!result) {
        OPENSSL_free(*signature);
        *signature = NULL;
        *signature_len = 0;
    }

    EVP_MD_CTX_free(ctx);

    return result;
}


int ecdsa_p384_verify(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len)
{
    return ecdsa_p384_verify_md(pkey, EVP_sha384(), message, message_len,
                                signature, signature_len);
}


int ecdsa_p384_verify_md(
    EVP_PKEY *pkey,
    const EVP_MD *md,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len)
{
    EVP_MD_CTX *ctx = NULL;
    int result = 0;

    if (pkey == NULL ||
        md == NULL ||
        message == NULL ||
        signature == NULL)
        return 0;

    ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
        return 0;

    if (EVP_DigestVerifyInit(
            ctx,
            NULL,
            md,
            NULL,
            pkey) <= 0)
        goto cleanup;

    if (EVP_DigestVerifyUpdate(
            ctx,
            message,
            message_len) <= 0)
        goto cleanup;

    result = EVP_DigestVerifyFinal(
        ctx,
        signature,
        signature_len);

cleanup:

    EVP_MD_CTX_free(ctx);

    /*
     * EVP_DigestVerifyFinal:
     *   1 = válido
     *   0 = inválido
     *  <0 = erro
     *
     * Para nosso teste, qualquer coisa diferente de 1
     * será considerada falha.
     */
    return result == 1;
}