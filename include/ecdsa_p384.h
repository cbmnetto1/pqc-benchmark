#pragma once

#include <stddef.h>
#include <openssl/evp.h>

/*
 * Gera um par de chaves ECDSA utilizando a curva P-384.
 *
 * Retorno:
 *   1 = sucesso
 *   0 = erro
 */
int ecdsa_p384_keygen(EVP_PKEY **keypair);

/*
 * Assina uma mensagem utilizando a chave privada.
 *
 * A função aloca a assinatura.
 *
 * Retorno:
 *   1 = sucesso
 *   0 = erro
 */
int ecdsa_p384_sign(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    unsigned char **signature,
    size_t *signature_len
);

/*
 * Verifica uma assinatura ECDSA.
 *
 * Retorno:
 *   1 = assinatura válida
 *   0 = assinatura inválida ou erro
 */
int ecdsa_p384_verify(
    EVP_PKEY *pkey,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len
);

/*
 * Igual a ecdsa_p384_verify, mas com a função de hash escolhida pelo
 * chamador (os vetores ACVP usam SHA2 e SHA3). ecdsa_p384_verify
 * equivale a esta função com EVP_sha384().
 *
 * Retorno:
 *   1 = assinatura válida
 *   0 = assinatura inválida ou erro
 */
int ecdsa_p384_verify_md(
    EVP_PKEY *pkey,
    const EVP_MD *md,
    const unsigned char *message,
    size_t message_len,
    const unsigned char *signature,
    size_t signature_len
);