#ifndef TLS_BENCH_H
#define TLS_BENCH_H

/*
 * Comandos:
 *   certs       gera as cadeias X.509 (raiz -> intermediária -> folha) e faz
 *               a caracterização de tamanhos e tempos (emitir/ler/verificar)
 *   env         grava as informações do ambiente (mesmo formato da etapa 1)
 *   kat         Known Answer Tests da etapa 1 (bloqueiam a campanha)
 *   server      servidor TLS 1.3 (pool de threads, fixado em núcleos)
 *   validate    validação funcional (conexão válida + rejeições esperadas)
 *   latency     experimento 1: N handshakes sequenciais, um por linha no CSV
 *   throughput  experimento 2: janela fixa com C clientes simultâneos
 */

#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <openssl/evp.h>
#include <openssl/ssl.h>

#define TB_DEFAULT_GROUPS      "X25519MLKEM768"
#define TB_DEFAULT_CIPHERSUITE "TLS_AES_256_GCM_SHA384"
#define TB_CLIENT_SIGALGS      "ecdsa_secp384r1_sha384:mldsa65"
#define TB_DEFAULT_SNI         "pqc-server.test"
#define TB_DEFAULT_SERVER_IP   "10.10.0.1"

/* Pilha das threads de servidor e cliente (ML-DSA usa buffers grandes). */
#define TB_THREAD_STACK        (512 * 1024)

typedef struct {
    const char *key;       /* "ecdsa" | "mldsa" (CLI e nome de diretório) */
    const char *name;      /* "ECDSA" | "ML-DSA"                          */
    const char *variant;   /* "P-384" | "ML-DSA-65"                       */
    const char *sigalg;    /* sigalg TLS 1.3 usado pelo servidor           */
    const char *x509_md;   /* hash da assinatura X.509 (NULL = ML-DSA puro)*/
    const char *pkey_type; /* EVP_PKEY_get0_type_name() esperado           */
    int (*keygen)(EVP_PKEY **pkey);
} tls_algo;

#define TLS_ALGO_COUNT 2
extern const tls_algo TLS_ALGOS[TLS_ALGO_COUNT];

const tls_algo *tb_algo_find(const char *key);
const tls_algo *tb_algo_other(const tls_algo *a);

/* ---- subcomandos ---- */
int cmd_certs(int argc, char **argv);
int cmd_env(int argc, char **argv);
int cmd_kat(int argc, char **argv);
int cmd_server(int argc, char **argv);
int cmd_validate(int argc, char **argv);
int cmd_latency(int argc, char **argv);
int cmd_throughput(int argc, char **argv);

/* ---- utilitários (tls_util.c) ---- */
uint64_t tb_now_ns(void);                      /* CLOCK_MONOTONIC */
void     tb_sleep_until_ns(uint64_t deadline_ns);
void     tb_utc_stamp(char *out, size_t n, const char *fmt);

int tb_parse_int(const char *s, int *out);
int tb_parse_double(const char *s, double *out);

/* "1-2,4" -> conjunto; devolve o número de núcleos ou -1 se inválido. */
int tb_parse_cpulist(const char *s, cpu_set_t *set);
/* Fixa a thread atual (e as que ela criar depois) em `cpulist`.
 * NULL = sem afinidade (devolve 0). Devolve nº de núcleos ou -1. */
int tb_pin(const char *cpulist);

/* TCP_NODELAY + timeouts de envio/recepção. Devolve 1 se ok. */
int tb_sock_tune(int fd, int timeout_s);

/* Cria diretório (já existir não é erro). Devolve 1 se ok. */
int tb_mkdir(const char *path);

/* Abre CSV em modo append e escreve o cabeçalho se o arquivo estiver vazio. */
FILE *tb_csv_open(const char *path, const char *header);

/* Contexto TLS 1.3 com os parâmetros fixos do experimento. */
SSL_CTX *tb_ctx_new(int is_server, const char *groups, const char *sigalgs);

/* Despeja a fila de erros do OpenSSL no log. */
void tb_log_ossl_errors(void);

/* Estatística descritiva (percentis por interpolação linear, como numpy). */
typedef struct {
    size_t n;
    double min, max, mean, median, p95, p99;
} tb_stats;

void tb_compute_stats(const double *v, size_t n, tb_stats *s);

#endif
