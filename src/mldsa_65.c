#include "../include/mldsa_65.h"

int mldsa_65_keygen(EVP_PKEY **pkey)
{
    EVP_PKEY_CTX *ctx = NULL;
    int result = 0;

    if (pkey == NULL)
        return 0;

    *pkey = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(
        NULL,
        "ML-DSA-65",
        NULL);

    if (ctx == NULL)
        goto cleanup;

    if (EVP_PKEY_keygen_init(ctx) <= 0)
        goto cleanup;

    if (EVP_PKEY_keygen(ctx, pkey) <= 0)
        goto cleanup;

    result = 1;

cleanup:

    EVP_PKEY_CTX_free(ctx);

    return result;
}


int mldsa_65_sign(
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
     * ML-DSA utiliza sua própria operação de assinatura.
     */
    if (EVP_DigestSignInit(
            ctx,
            NULL,
            NULL,
            NULL,
            pkey) <= 0)
        goto cleanup;

    if (EVP_DigestSignUpdate(
            ctx,
            message,
            message_len) <= 0)
        goto cleanup;

    /*
     * Obtém o tamanho da assinatura.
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


int mldsa_65_verify(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len)
{
    EVP_MD_CTX *ctx = NULL;
    int result = 0;

    if (pkey == NULL ||
        message == NULL ||
        signature == NULL)
        return 0;

    ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
        return 0;

    if (EVP_DigestVerifyInit(
            ctx,
            NULL,
            NULL,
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

    return result == 1;
}