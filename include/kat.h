#ifndef KAT_H
#define KAT_H

/*
 * Known Answer Tests de SigVer (determinístico) com vetores ACVP/NIST.
 * Para cada algoritmo são lidos dois arquivos JSON em `dir`:
 *   <base>_prompt.json    grupos/casos de teste (prompt do ACVP)
 *   <base>_expected.json  resultados esperados (testPassed por tcId)
 * com <base> = ecdsa_p384_sigver | mldsa_65_sigver.
 *
 * Grupos e casos são casados por tgId/tcId. Grupos não suportados
 * (outra curva/parameterSet, interface internal, preHash) são pulados.
 *
 * Retorno:
 *    1 = todos os vetores executados passaram
 *    0 = ao menos um vetor falhou
 *   -1 = arquivo ausente/inválido ou nenhum vetor executado
 *        (KAT NÃO executado)
 */
int kat_run_ecdsa(const char *dir);
int kat_run_mldsa(const char *dir);

#endif