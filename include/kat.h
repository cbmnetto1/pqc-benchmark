#ifndef KAT_H
#define KAT_H

/*
 * Known Answer Tests. Os vetores são lidos de arquivos em `dir`:
 *   ecdsa_p384_sigver.kat
 *   mldsa_65.kat
 *
 * Retorno:
 *    1 = todos os vetores passaram
 *    0 = ao menos um vetor falhou
 *   -1 = arquivo ausente ou sem nenhum vetor (KAT NÃO executado)
 */
int kat_run_ecdsa(const char *dir);
int kat_run_mldsa(const char *dir);

#endif