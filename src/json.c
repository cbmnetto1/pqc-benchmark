#include "../include/json.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *p;
    const char *end;
} jp;

static json_val *parse_value(jp *s);

static void skip_ws(jp *s)
{
    while (s->p < s->end && isspace((unsigned char)*s->p))
        s->p++;
}

static json_val *new_val(json_type t)
{
    json_val *v = calloc(1, sizeof *v);

    if (v)
        v->t = t;
    return v;
}

static int push(json_val *v, char *key, json_val *item)
{
    json_val **items = realloc(v->items, (v->n + 1) * sizeof *items);

    if (!items)
        return 0;
    v->items = items;
    if (v->t == J_OBJ) {
        char **keys = realloc(v->keys, (v->n + 1) * sizeof *keys);

        if (!keys)
            return 0;
        v->keys = keys;
        v->keys[v->n] = key;
    }
    v->items[v->n++] = item;
    return 1;
}

static void put_utf8(char *o, size_t *k, unsigned cp)
{
    if (cp < 0x80) {
        o[(*k)++] = (char)cp;
    } else if (cp < 0x800) {
        o[(*k)++] = (char)(0xC0 | (cp >> 6));
        o[(*k)++] = (char)(0x80 | (cp & 0x3F));
    } else {
        o[(*k)++] = (char)(0xE0 | (cp >> 12));
        o[(*k)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        o[(*k)++] = (char)(0x80 | (cp & 0x3F));
    }
}

/* Espera s->p em '"'. Devolve string alocada. */
static char *parse_string(jp *s)
{
    const char *q = ++s->p;
    char *o;
    size_t k = 0;

    while (q < s->end && *q != '"') {
        if (*q == '\\')
            q++;
        q++;
    }
    if (q >= s->end)
        return NULL;

    /* Escapes nunca aumentam o tamanho: "\uXXXX" (6) vira no máximo 3. */
    o = malloc((size_t)(q - s->p) + 1);
    if (!o)
        return NULL;

    while (s->p < q) {
        char c = *s->p++;

        if (c != '\\') {
            o[k++] = c;
            continue;
        }
        c = *s->p++;
        switch (c) {
        case 'b': o[k++] = '\b'; break;
        case 'f': o[k++] = '\f'; break;
        case 'n': o[k++] = '\n'; break;
        case 'r': o[k++] = '\r'; break;
        case 't': o[k++] = '\t'; break;
        case 'u': {
            unsigned cp = 0;

            for (int i = 0; i < 4; i++) {
                int h = (s->p < q) ? *s->p++ : 0;

                if (!isxdigit(h)) {
                    free(o);
                    return NULL;
                }
                cp = cp * 16 + (unsigned)(isdigit(h) ? h - '0'
                                                     : (tolower(h) - 'a' + 10));
            }
            put_utf8(o, &k, cp);
            break;
        }
        default:  o[k++] = c; break;   /* \" \\ \/ */
        }
    }
    o[k] = '\0';
    s->p = q + 1;
    return o;
}

/* Lê "a, b, c" até `close`, tolerando vírgula sobrando antes de `close`. */
static json_val *parse_container(jp *s, json_type t, char close)
{
    json_val *v = new_val(t);

    s->p++;
    if (!v)
        return NULL;

    for (;;) {
        char *key = NULL;
        json_val *item;

        skip_ws(s);
        if (s->p < s->end && *s->p == close) {
            s->p++;
            return v;
        }

        if (t == J_OBJ) {
            if (s->p >= s->end || *s->p != '"' || !(key = parse_string(s)))
                goto fail;
            skip_ws(s);
            if (s->p >= s->end || *s->p != ':') {
                free(key);
                goto fail;
            }
            s->p++;
        }

        item = parse_value(s);
        if (!item || !push(v, key, item)) {
            free(key);
            json_free(item);
            goto fail;
        }

        skip_ws(s);
        if (s->p < s->end && *s->p == ',')
            s->p++;
        else if (s->p >= s->end || *s->p != close)
            goto fail;
    }

fail:
    json_free(v);
    return NULL;
}

static json_val *parse_literal(jp *s, const char *word, json_type t, int b)
{
    size_t n = strlen(word);
    json_val *v;

    if ((size_t)(s->end - s->p) < n || strncmp(s->p, word, n) != 0)
        return NULL;
    s->p += n;
    v = new_val(t);
    if (v)
        v->b = b;
    return v;
}

static json_val *parse_value(jp *s)
{
    skip_ws(s);
    if (s->p >= s->end)
        return NULL;

    switch (*s->p) {
    case '{': return parse_container(s, J_OBJ, '}');
    case '[': return parse_container(s, J_ARR, ']');
    case 't': return parse_literal(s, "true",  J_BOOL, 1);
    case 'f': return parse_literal(s, "false", J_BOOL, 0);
    case 'n': return parse_literal(s, "null",  J_NULL, 0);
    case '"': {
        json_val *v = new_val(J_STR);

        if (v && !(v->s = parse_string(s))) {
            free(v);
            v = NULL;
        }
        return v;
    }
    default: {
        const char *b = s->p;
        size_t len;
        json_val *v;

        while (s->p < s->end && *s->p && strchr("+-0123456789.eE", *s->p))
            s->p++;
        if (s->p == b)
            return NULL;
        len = (size_t)(s->p - b);
        v = new_val(J_NUM);
        if (v && !(v->s = malloc(len + 1))) {
            free(v);
            return NULL;
        }
        if (v) {
            memcpy(v->s, b, len);
            v->s[len] = '\0';
        }
        return v;
    }
    }
}

json_val *json_parse_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long size;
    json_val *root = NULL;
    jp s;

    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0)
        goto done;
    buf = malloc((size_t)size + 1);
    if (!buf || fread(buf, 1, (size_t)size, f) != (size_t)size)
        goto done;

    s.p = buf;
    s.end = buf + size;
    root = new_val(J_ARR);
    if (!root)
        goto done;

    /* Vários valores no nível externo, separados (ou não) por vírgula. */
    for (;;) {
        json_val *item;

        skip_ws(&s);
        while (s.p < s.end && *s.p == ',') {
            s.p++;
            skip_ws(&s);
        }
        if (s.p >= s.end)
            break;
        item = parse_value(&s);
        if (!item || !push(root, NULL, item)) {
            json_free(item);
            json_free(root);
            root = NULL;
            break;
        }
    }

done:
    free(buf);
    fclose(f);
    return root;
}

void json_free(json_val *v)
{
    if (!v)
        return;
    for (size_t i = 0; i < v->n; i++) {
        json_free(v->items[i]);
        if (v->keys)
            free(v->keys[i]);
    }
    free(v->items);
    free(v->keys);
    free(v->s);
    free(v);
}

const json_val *json_get(const json_val *obj, const char *key)
{
    if (!obj || obj->t != J_OBJ)
        return NULL;
    for (size_t i = 0; i < obj->n; i++)
        if (strcmp(obj->keys[i], key) == 0)
            return obj->items[i];
    return NULL;
}

const char *json_str(const json_val *v)
{
    return (v && v->t == J_STR) ? v->s : NULL;
}

int json_long(const json_val *v, long *out)
{
    char *end;

    if (!v || v->t != J_NUM)
        return 0;
    *out = strtol(v->s, &end, 10);
    return *end == '\0';
}

int json_bool(const json_val *v, int *out)
{
    if (!v || v->t != J_BOOL)
        return 0;
    *out = v->b;
    return 1;
}
