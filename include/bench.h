#ifndef BENCH_H
#define BENCH_H

#include <stddef.h>
#include <openssl/evp.h>
#include "algo.h"

#define VERIFY_POOL 32   /* assinaturas válidas pré-geradas para o Verify */

typedef enum {
    OP_KEYGEN = 0,
    OP_SIGN,
    OP_VERIFY,
    OP_FULLCYCLE,
    OP_COUNT
} bench_op;

const char *bench_op_name(bench_op op);

/* Material preparado ANTES das janelas de medição. */
typedef struct {
    const algo_ops      *a;
    const unsigned char *msg;
    size_t               msg_len;
    EVP_PKEY            *key;
    unsigned char       *sig[VERIFY_POOL];
    size_t               sig_len[VERIFY_POOL];
    double               sig_len_avg;
    size_t               pk_len;
} bench_ctx;

typedef struct {
    unsigned long long ops;      /* execuções concluídas com sucesso */
    unsigned long long errors;   /* execuções que falharam           */
    double             elapsed_s;/* duração real da janela           */
} bench_result;

/* Verificação funcional preliminar (ciclo válido + rejeições). */
int  functional_check(const algo_ops *a,
                      const unsigned char *msg, size_t msg_len);

int  bench_ctx_init(bench_ctx *c, const algo_ops *a,
                    const unsigned char *msg, size_t msg_len);
void bench_ctx_free(bench_ctx *c);

/* Executa `n` iterações de cada operação, sem medir. */
void bench_warmup(bench_ctx *c, int n);

/* Janela fixa de `window_s` segundos para a operação `op`. */
void bench_window(bench_ctx *c, bench_op op, double window_s,
                  bench_result *r);

#endif