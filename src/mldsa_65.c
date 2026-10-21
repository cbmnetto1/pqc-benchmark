#include "../include/mldsa_65.h"

#include <openssl/core_names.h>
#include <openssl/params.h>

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

    if (pkey == NULL || message == NULL ||
        signature == NULL || signature_len == NULL)
        return 0;

    *signature = NULL;
    *signature_len = 0;

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        goto cleanup;

    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) <= 0)
        goto cleanup;

    /* 1ª chamada: obtém o tamanho (mensagem já é passada) */
    if (EVP_DigestSign(ctx, NULL, &required_size,
                       message, message_len) <= 0)
        goto cleanup;

    *signature = OPENSSL_malloc(required_size);
    if (*signature == NULL)
        goto cleanup;

    *signature_len = required_size;

    /* 2ª chamada: gera a assinatura */
    if (EVP_DigestSign(ctx, *signature, signature_len,
                       message, message_len) <= 0)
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
    return mldsa_65_verify_ctx(pkey, NULL, 0, message, message_len,
                               signature, signature_len);
}


int mldsa_65_verify_ctx(
    EVP_PKEY *pkey,
    const unsigned char *context,
    size_t context_len,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len)
{
    EVP_MD_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int result = 0;

    if (pkey == NULL || message == NULL || signature == NULL)
        return 0;

    /* FIPS 204: ctx com mais de 255 bytes é erro -> assinatura rejeitada */
    if (context_len > MLDSA_65_MAX_CONTEXT_LEN ||
        (context == NULL && context_len > 0))
        return 0;

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        return 0;

    /* ctx vazio é o padrão do OpenSSL; só enviamos o parâmetro se houver */
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
        (void *)context, context_len);
    params[1] = OSSL_PARAM_construct_end();

    if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey,
                                context_len > 0 ? params : NULL) <= 0)
        goto cleanup;

    /* One-shot: 1 = válida, 0 = inválida, <0 = erro */
    result = EVP_DigestVerify(ctx, signature, signature_len,
                              message, message_len);

cleanup:
    EVP_MD_CTX_free(ctx);
    return result == 1;
}