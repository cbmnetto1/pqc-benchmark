#ifndef JSON_H
#define JSON_H

#include <stddef.h>

/*
 * Parser JSON mínimo, suficiente para os arquivos de vetores ACVP
 * (prompt.json / expectedResults.json).
 *
 * É tolerante a trechos copiados do JSON do ACVP: aceita vários valores
 * no nível mais externo e vírgulas sobrando antes de ']' e '}'.
 */
typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } json_type;

typedef struct json_val {
    json_type          t;
    char              *s;      /* J_STR: texto; J_NUM: texto do número */
    int                b;      /* J_BOOL                               */
    struct json_val  **items;  /* J_ARR / J_OBJ                        */
    char             **keys;   /* J_OBJ                                */
    size_t             n;
} json_val;

/*
 * Lê e interpreta o arquivo. Devolve um J_ARR com os valores do nível
 * mais externo, ou NULL se o arquivo não abrir ou não for JSON válido.
 */
json_val *json_parse_file(const char *path);
void      json_free(json_val *v);

/* NULL se v não for objeto ou não tiver a chave. */
const json_val *json_get(const json_val *obj, const char *key);

/* NULL se v não for string. */
const char *json_str(const json_val *v);

/* Retorno: 1 = ok, 0 = tipo incompatível. */
int json_long(const json_val *v, long *out);
int json_bool(const json_val *v, int *out);

#endif
