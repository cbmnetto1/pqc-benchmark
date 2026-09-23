#include <stdio.h>
#include <openssl/opensslv.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include "../include/mldsa_65.h"
#include "../include/ecdsa_p384.h"


static const unsigned char MESSAGE[] =
    "Mensagem experimental para benchmark "
    "criptografico ECDSA P-384 e ML-DSA-65.";


static void print_openssl_error(void) {
    fprintf(stderr, "\nErro OpenSSL:\n");
    ERR_print_errors_fp(stderr);
}


static int test_ecdsa(void)
{
    EVP_PKEY *key = NULL;

    unsigned char *signature = NULL;
    size_t signature_len = 0;

    unsigned char modified_message[sizeof(MESSAGE)];

    printf("\n========================================\n");
    printf("ECDSA P-384\n");
    printf("========================================\n");

    /*
     * KeyGen
     */
    printf("KeyGen: ");

    if (!ecdsa_p384_keygen(&key)) {
        printf("FALHOU\n");
        print_openssl_error();
        return 0;
    }

    printf("OK\n");

    /*
     * Sign
     */
    printf("Sign:   ");

    if (!ecdsa_p384_sign(
            key,
            MESSAGE,
            sizeof(MESSAGE) - 1,
            &signature,
            &signature_len)) {

        printf("FALHOU\n");
        print_openssl_error();

        EVP_PKEY_free(key);

        return 0;
    }

    printf("OK\n");
    printf("Tamanho da assinatura: %zu bytes\n",
           signature_len);

    /*
     * Verify válido
     */
    printf("Verify valido: ");

    if (!ecdsa_p384_verify(
            key,
            MESSAGE,
            sizeof(MESSAGE) - 1,
            signature,
            signature_len)) {

        printf("FALHOU\n");
        print_openssl_error();

        OPENSSL_free(signature);
        EVP_PKEY_free(key);

        return 0;
    }

    printf("OK\n");

    /*
     * Modifica a mensagem.
     */
    memcpy(
        modified_message,
        MESSAGE,
        sizeof(MESSAGE));

    modified_message[0] ^= 1;

    printf("Verify mensagem modificada: ");

    if (ecdsa_p384_verify(
            key,
            modified_message,
            sizeof(MESSAGE) - 1,
            signature,
            signature_len)) {

        printf("ERRO: assinatura aceita\n");

        OPENSSL_free(signature);
        EVP_PKEY_free(key);

        return 0;
    }

    printf("REJEITADA (OK)\n");
    ERR_clear_error();   /* falha esperada, não deve poluir a fila */

    OPENSSL_free(signature);
    EVP_PKEY_free(key);

    return 1;
}


static int test_mldsa(void)
{
    EVP_PKEY *key = NULL;

    unsigned char *signature = NULL;
    size_t signature_len = 0;

    unsigned char modified_message[sizeof(MESSAGE)];

    printf("\n========================================\n");
    printf("ML-DSA-65\n");
    printf("========================================\n");

    /*
     * KeyGen
     */
    printf("KeyGen: ");

    if (!mldsa_65_keygen(&key)) {
        printf("FALHOU\n");
        print_openssl_error();
        return 0;
    }

    printf("OK\n");

    /*
     * Sign
     */
    printf("Sign:   ");

    if (!mldsa_65_sign(
            key,
            MESSAGE,
            sizeof(MESSAGE) - 1,
            &signature,
            &signature_len)) {

        printf("FALHOU\n");
        print_openssl_error();

        EVP_PKEY_free(key);

        return 0;
    }

    printf("OK\n");
    printf("Tamanho da assinatura: %zu bytes\n",
           signature_len);

    /*
     * Verify válido
     */
    printf("Verify valido: ");

    if (!mldsa_65_verify(
            key,
            MESSAGE,
            sizeof(MESSAGE) - 1,
            signature,
            signature_len)) {

        printf("FALHOU\n");
        print_openssl_error();

        OPENSSL_free(signature);
        EVP_PKEY_free(key);

        return 0;
    }

    printf("OK\n");

    /*
     * Modifica a mensagem.
     */
    memcpy(
        modified_message,
        MESSAGE,
        sizeof(MESSAGE));

    modified_message[0] ^= 1;

    printf("Verify mensagem modificada: ");

    if (mldsa_65_verify(
            key,
            modified_message,
            sizeof(MESSAGE) - 1,
            signature,
            signature_len)) {

        printf("ERRO: assinatura aceita\n");

        OPENSSL_free(signature);
        EVP_PKEY_free(key);

        return 0;
    }

    printf("REJEITADA (OK)\n");
    ERR_clear_error();   /* falha esperada, não deve poluir a fila */
    OPENSSL_free(signature);
    EVP_PKEY_free(key);

    return 1;
}


int main(void)
{
    int ecdsa_ok;
    int mldsa_ok;

    printf("Crypto Benchmark Experimental\n");
    printf("========================================\n");
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));

    ecdsa_ok = test_ecdsa();
    mldsa_ok = test_mldsa();

    printf("\n========================================\n");
    printf("RESULTADO\n");
    printf("========================================\n");

    printf("ECDSA P-384 : %s\n",
           ecdsa_ok ? "PASSOU" : "FALHOU");

    printf("ML-DSA-65   : %s\n",
           mldsa_ok ? "PASSOU" : "FALHOU");

    if (ecdsa_ok && mldsa_ok) {
        printf("\nTodos os testes funcionais passaram.\n");
        return 0;
    }

    printf("\nUm ou mais testes falharam.\n");

    return 1;
}