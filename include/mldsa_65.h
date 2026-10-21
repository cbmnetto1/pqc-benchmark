#pragma once

#include <stddef.h>
#include <openssl/evp.h>

/*
 * Gera uma chave ML-DSA-65.
 *
 * Retorno:
 *   1 = sucesso
 *   0 = erro
 */
int mldsa_65_keygen(EVP_PKEY **pkey);

/*
 * Produz uma assinatura ML-DSA-65.
 *
 * O chamador deve liberar signature com OPENSSL_free().
 */
int mldsa_65_sign(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    unsigned char **signature,
    size_t *signature_len
);

/*
 * Verifica uma assinatura ML-DSA-65.
 *
 * Retorno:
 *   1 = válida
 *   0 = inválida ou erro
 */
int mldsa_65_verify(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len
);

/* Tamanho máximo do context string (FIPS 204, ML-DSA.Verify). */
#define MLDSA_65_MAX_CONTEXT_LEN 255

/*
 * Verifica uma assinatura ML-DSA-65 (interface externa, modo puro)
 * com context string. context pode ser NULL se context_len == 0;
 * mldsa_65_verify equivale a esta função com contexto vazio.
 *
 * Retorno:
 *   1 = válida
 *   0 = inválida, contexto > 255 bytes ou erro
 */
int mldsa_65_verify_ctx(
    EVP_PKEY *pkey,
    const unsigned char *context,
    size_t context_len,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len
);