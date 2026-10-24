#ifndef ENV_INFO_H
#define ENV_INFO_H

/*
 * Coleta e registra (no log e em `path`, formato chave=valor) as informações
 * do ambiente experimental: bibliotecas, compilador, flags, CPU, memória, SO.
 * `cpu` é o núcleo em que o processo foi fixado (-1 = sem afinidade); governor
 * e frequência são lidos desse núcleo. Retorna 1 em caso de sucesso.
 */
int env_collect(const char *path, int cpu);

#endif