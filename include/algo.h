#ifndef ALGO_H
#define ALGO_H

#include <stddef.h>
#include <openssl/evp.h>

/*
 * Interface única para os dois algoritmos. Garante que o benchmark execute
 * exatamente o mesmo procedimento para ECDSA e ML-DSA.
 */
typedef struct {
    const char *name;      /* "ECDSA" | "ML-DSA"                    */
    const char *variant;   /* "P-384" | "ML-DSA-65"                 */
    const char *params;    /* descrição dos parâmetros (para o CSV) */

    int (*keygen)(EVP_PKEY **pkey);
    int (*sign)(EVP_PKEY *pkey,
                const unsigned char *msg, size_t msg_len,
                unsigned char **sig, size_t *sig_len);
    int (*verify)(EVP_PKEY *pkey,
                  const unsigned char *msg, size_t msg_len,
                  const unsigned char *sig, size_t sig_len);
} algo_ops;

extern const algo_ops ALGO_ECDSA;
extern const algo_ops ALGO_MLDSA;

#endif