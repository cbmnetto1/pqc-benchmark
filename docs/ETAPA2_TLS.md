# Etapa 2 — TLS 1.3 em rede emulada

ECDSA P-384 vs ML-DSA-65 no handshake TLS 1.3, com cliente e servidor em
network namespaces separados e `tc netem` entre eles.

## Compilação

Mesmo procedimento da etapa 1; o CMake agora gera dois executáveis
(`pqc-benchmark` e `tls-bench`):

```bash
cmake -S . -B build -DOPENSSL_ROOT_DIR=<prefixo do OpenSSL 3.5>   # se necessário
cmake --build build
```

Dependências na VM: `iproute2` (ip, tc), `ethtool`, `iputils-ping`.

Antes da primeira execução, confirme que o OpenSSL 3.5 conhece o sigalg do
ML-DSA no TLS (use o binário `openssl` do mesmo prefixo usado na compilação):

```bash
openssl list -tls-signature-algorithms | tr ' :' '\n\n' | grep -i -E 'mldsa|secp384'
```

Deve listar `mldsa65` e `ecdsa_secp384r1_sha384`.

## Teste rápido (~5 min)

```bash
sudo PROFILES="lan wan" LAT_SAMPLES=2 LAT_CONNS=20 TP_SAMPLES=2 \
     TP_WINDOW=3 CERT_REPS=100 bash scripts/tls/run_tls.sh
```

## Campanha completa

```bash
sudo bash scripts/tls/run_tls.sh
```

Padrão: perfis `lan wan lossy`; latência com 10 amostras × 100 conexões por
algoritmo e perfil; throughput com 10 janelas de 10 s por algoritmo e perfil.
Duração estimada: ~1 h a 1 h 30 (o perfil `lossy` é o mais lento).

Variáveis úteis: `PROFILES`, `LAT_SAMPLES`, `LAT_CONNS`, `TP_SAMPLES`,
`TP_WINDOW`, `CONC_<perfil>`, `SERVER_CPUS`, `CLIENT_CPUS`, `LAT_CLIENT_CPU`,
`NETEM_<perfil>` (redefine um perfil), `KEEP_NETNS=1` (não remove os
namespaces no final).

## Perfis de rede (aplicados em cada sentido)

| Perfil  | netem                          | RTT     |
|---------|--------------------------------|---------|
| `none`  | sem emulação (referência)      | ~0      |
| `lan`   | delay 0.5ms rate 1gbit         | 1 ms    |
| `wan`   | delay 40ms rate 100mbit        | 80 ms   |
| `lossy` | delay 75ms loss 1% rate 10mbit | 150 ms  |

## Saídas (`results/tls/run_<UTC>/`)

| Arquivo | Conteúdo |
|---|---|
| `env.txt` | ambiente (mesmo formato da etapa 1) + resultado dos KATs |
| `logs/kat.log` | saída detalhada dos KATs |
| `topology.txt` | namespaces, perfis, núcleos de cada lado, sysctls, offloads, estatísticas do netem por perfil |
| `certs/<algo>/*.pem` | cadeias usadas pelo servidor |
| `certs/x509_sizes.csv` | tamanhos: chave pública, assinatura, DER de cada certificado, cadeia |
| `certs/x509_timing.csv` / `_raw.csv` | emitir, ler e verificar (resumo e bruto) |
| `latency.csv` | experimento 1: uma linha por handshake (bruto) |
| `throughput.csv` | experimento 2: uma linha por janela (bruto) |
| `raw.log`, `logs/*.log` | registros brutos de cada componente |

A análise estatística é feita fora deste projeto, a partir dos CSVs acima.

## Decisões de controle experimental

* Só a assinatura varia: TLS 1.3, grupo `X25519MLKEM768` (híbrido
  pós-quântico, padrão do OpenSSL 3.5), ciphersuite `TLS_AES_256_GCM_SHA384`
  e ClientHello idênticos; sem retomada de sessão
  (toda conexão envia Certificate + CertificateVerify).
* Cadeia de 3 níveis no mesmo algoritmo; o servidor envia folha +
  intermediária. Por handshake: 1 Sign no servidor, 3 Verify no cliente.
* Latência: cliente com validação completa da cadeia e do hostname.
* Throughput: cliente sem validação da cadeia (gerador de carga; o
  CertificateVerify continua sendo verificado), para que o limite medido seja
  o servidor. `server_cpu_cores_used ≈ 1` confirma a saturação do servidor.
* Offloads desligados e `tcp_no_metrics_save=1`: pacotes do tamanho da MTU e
  conexões independentes entre si.
* KATs da etapa 1 (mesmos vetores e funções) rodam no início de cada
  campanha; resultado em `env.txt` (`kat_ecdsa`, `kat_mldsa`) e falha
  bloqueia a campanha (código 3).
* Ordem ECDSA/ML-DSA alternada por amostra; warm-up descartado; validação
  funcional bloqueia a campanha se falhar.

## Problemas prováveis

| Sintoma | Causa / ação |
|---|---|
| `Sigalg(s) nao aceito(s): mldsa65` | OpenSSL sem suporte a ML-DSA no TLS; confira o comando acima e o `OPENSSL_ROOT_DIR` |
| `Grupo(s) nao aceito(s): X25519MLKEM768` | OpenSSL sem ML-KEM no TLS (exige 3.5+); confira o `OPENSSL_ROOT_DIR` |
| `$'\r': command not found` | script com CRLF: `sed -i 's/\r$//' scripts/tls/*.sh` |
| `CPU cliente > 90%` no log | o cliente é o gargalo: reduza `CONC_<perfil>` ou dê mais núcleos a `CLIENT_CPUS` |
| `CPU servidor` bem abaixo de 1 no `lan` | concorrência insuficiente: aumente `CONC_lan` |
| `ethtool: command not found` | `sudo apt install ethtool` |
