#ifndef ENV_INFO_H
#define ENV_INFO_H

/*
 * Coleta e registra (no log e em `path`, formato chave=valor) as informações
 * do ambiente experimental: bibliotecas, compilador, flags, CPU, memória, SO.
 * Retorna 1 em caso de sucesso.
 */
int env_collect(const char *path);

#endif