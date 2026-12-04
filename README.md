# pqc-benchmark: ECDSA P-384 vs ML-DSA-65

Parte experimental de um TCC que compara a assinatura digital clássica
**ECDSA P-384** (SHA-384) com a assinatura pós-quântica **ML-DSA-65**
(FIPS 204), as duas implementadas pelo **OpenSSL 3.5**.

O experimento tem duas etapas, cada uma com seu executável:

| Etapa | Executável | O que mede |
|---|---|---|
| 1. Primitivas | `pqc-benchmark` | Vazão (ops/s) de geração de chaves, assinatura, verificação e ciclo completo |
| 2. TLS 1.3 | `tls-bench` + `scripts/tls/run_tls.sh` | Latência e vazão do handshake TLS 1.3 em rede emulada (LAN, WAN, WAN com perda), além do tamanho e custo dos certificados X.509 |

Nas duas etapas, só o algoritmo de assinatura muda. Todo o resto (mensagem,
procedimento, parâmetros TLS, ordem de execução) é igual para os dois
algoritmos.

O repositório também contém os **dados brutos** das campanhas usadas no TCC
(`results/`) e os **scripts de análise** que geram as tabelas e figuras do
trabalho a partir deles (`analysis/`).

---

## Sumário

- [Estrutura do repositório](#estrutura-do-repositório)
- [Requisitos](#requisitos)
- [Compilação](#compilação)
- [Etapa 1: benchmark das primitivas](#etapa-1-benchmark-das-primitivas)
- [Etapa 2: TLS 1.3 em rede emulada](#etapa-2-tls-13-em-rede-emulada)
- [Ambiente de referência](#ambiente-de-referência)
- [Dados do TCC](#dados-do-tcc)
- [Análise dos dados](#análise-dos-dados)

---

## Estrutura do repositório

```
.
├── CMakeLists.txt          # build dos dois executáveis
├── cmake/git_version.cmake # grava o commit do código no env.txt
├── include/                # cabeçalhos
├── src/
│   ├── main.c              # etapa 1: orquestração da campanha
│   ├── algo.c              # interface única (keygen/sign/verify) dos dois algoritmos
│   ├── ecdsa_p384.c        # ECDSA P-384 + SHA-384 via EVP
│   ├── mldsa_65.c          # ML-DSA-65 (modo puro) via EVP
│   ├── bench.c             # verificação funcional, warm-up e janelas de medição
│   ├── kat.c               # Known Answer Tests (vetores ACVP SigVer)
│   ├── json.c              # parser JSON mínimo para os vetores KAT
│   ├── env_info.c          # coleta do ambiente (env.txt)
│   ├── logger.c            # log em stdout + raw.log
│   └── tls/                # etapa 2: tls-bench (subcomandos)
│       ├── tls_main.c      #   despacho dos subcomandos
│       ├── tls_certs.c     #   cadeias X.509 e caracterização
│       ├── tls_server.c    #   servidor TLS 1.3 (pool de threads)
│       ├── tls_client.c    #   validate, latency e throughput
│       ├── tls_kat.c       #   reaproveita os KATs da etapa 1
│       └── tls_util.c      #   tempo, afinidade de CPU, CSV, estatística
├── kat/                    # vetores de teste ACVP (prompt + resultados esperados)
├── scripts/tls/
│   ├── netns.sh            # topologia: namespaces, veth e perfis netem
│   └── run_tls.sh          # campanha completa da etapa 2
├── results/                # uma pasta por campanha (inclui os dados do TCC)
│   ├── run_<UTC>/          #   etapa 1
│   └── tls/run_<UTC>/      #   etapa 2
└── analysis/               # análise estatística (Python)
    ├── analisar_benchmark.py  # etapa 1: tabelas e figuras
    ├── analisar_tls.py        # etapa 2: tabelas e figuras
    └── requirements.txt       # dependências (numpy, scipy, matplotlib)
```

---

## Requisitos

- **Linux** x86_64. O código usa `sched_setaffinity`, `/proc` e, na
  etapa 2, network namespaces. Não roda em Windows nem em macOS.
- **CMake ≥ 3.20** e um compilador C17 (testado com gcc 15.2).
- **OpenSSL ≥ 3.5** com cabeçalhos (`libcrypto` e `libssl`). O suporte a
  ML-DSA e a ML-KEM no TLS só existe a partir da 3.5.
- Somente para a etapa 2: acesso **root**, `bash`, `iproute2` (`ip`, `tc`),
  `ethtool` e `iputils-ping`.

No Ubuntu 26.04, por exemplo:

```bash
sudo apt install build-essential cmake git libssl-dev iproute2 ethtool iputils-ping
openssl version          # deve mostrar 3.5.x ou superior
```

Antes de rodar a etapa 2, confirme que o OpenSSL aceita os algoritmos de
assinatura no TLS. Use o binário `openssl` do mesmo prefixo usado na
compilação:

```bash
openssl list -tls-signature-algorithms | tr ' :' '\n\n' | grep -i -E 'mldsa|secp384'
```

A saída deve listar `mldsa65` e `ecdsa_secp384r1_sha384`.

---

## Compilação

Na raiz do repositório:

```bash
cmake -S . -B build
cmake --build build
```

Se o OpenSSL do sistema for anterior à 3.5, aponte para uma instalação
separada:

```bash
cmake -S . -B build -DOPENSSL_ROOT_DIR=$HOME/openssl-3.5
cmake --build build
```

O build gera `build/pqc-benchmark` e `build/tls-bench`. Observações:

- Sem `CMAKE_BUILD_TYPE`, o build é **Release** (`-O3 -DNDEBUG`). Os
  números de desempenho só valem com otimização.
- A cada build, o commit atual e a presença de alterações não commitadas
  são gravados no executável e depois aparecem no `env.txt` (`git_commit`,
  `git_dirty`). Para uma campanha final, faça o commit antes de compilar,
  para que fique `git_dirty=no`.
- O script da etapa 2 procura o executável em `build/tls-bench`. Se usar
  outra pasta de build, informe o caminho em `BIN=...`.

---

## Etapa 1: benchmark das primitivas

### Como funciona

O `pqc-benchmark` executa uma campanha em cinco fases. Uma falha nas fases 1
a 4 interrompe a campanha. Na fase 5, uma operação que falha é contabilizada
na coluna `errors` sem interromper a medição, e o programa termina com o
código 2.

1. **Inicialização.** Cria `results/run_<UTC>/`, abre o `raw.log`, fixa o
   processo num único núcleo (por padrão o de maior número, evitando o
   `cpu0`, que atende mais interrupções) e grava o `env.txt` com versão do
   OpenSSL, flags de compilação, commit, CPU, governor, kernel e sistema.
2. **Known Answer Tests.** Verifica as implementações com os vetores
   oficiais ACVP de verificação de assinatura (SigVer) em `kat/`: FIPS
   186-5 para ECDSA P-384/SHA2-384 e FIPS 204 para ML-DSA-65 (interface
   externa, modo puro). Cada caso compara o resultado obtido com o
   `testPassed` esperado. Se um algoritmo não passar, a campanha é
   bloqueada (código 3).
3. **Verificação funcional.** Para cada algoritmo, roda um ciclo válido
   (KeyGen → Sign → Verify) e confere três rejeições esperadas: mensagem
   alterada, assinatura alterada e chave pública de outro par.
4. **Warm-up.** Executa *N* iterações de cada operação e descarta o
   resultado.
5. **Medição.** Para cada amostra, mede os dois algoritmos em **ordem
   alternada** (amostras ímpares ECDSA → ML-DSA, pares o inverso). Para
   cada operação há uma **janela fixa** de *S* segundos que conta quantas
   execuções terminam. A taxa é `ops / tempo_decorrido`, com tempo medido
   por `CLOCK_MONOTONIC`.

As operações medidas:

| Operação | O que cada execução faz |
|---|---|
| `keygen` | Gera um novo par de chaves |
| `sign` | Assina a mensagem fixa com a chave preparada antes da janela |
| `verify` | Verifica uma assinatura válida de um pool de 32, pré-geradas e conferidas antes da janela |
| `fullcycle` | KeyGen + Sign + Verify com um par novo |

Parâmetros fixos: a mesma mensagem de 32 bytes para os dois algoritmos.
ECDSA usa a curva `secp384r1`, hash SHA-384 e assinatura em DER (tamanho
variável, cerca de 103 bytes). ML-DSA-65 usa modo puro e contexto vazio.
Uma execução que falha dentro da janela não entra na contagem e é
registrada na coluna `errors`.

### Como rodar

Rode a partir da **raiz do repositório**, porque `kat/` e `results/` são
caminhos relativos:

```bash
./build/pqc-benchmark
```

Com o padrão (30 amostras × 2 algoritmos × 4 operações × 10 s), a medição
leva cerca de **40 min**. O próprio programa imprime a estimativa no
início.

Para um teste rápido, sem valor como dado final:

```bash
./build/pqc-benchmark --samples 2 --window 1 --warmup 50
```

| Opção | Padrão | Descrição |
|---|---|---|
| `--samples N` | 30 | Amostras por algoritmo e operação |
| `--window S` | 10 | Duração de cada janela de medição, em segundos |
| `--warmup N` | 200 | Iterações de warm-up por operação |
| `--outdir DIR` | `results` | Diretório base dos resultados |
| `--kat-dir DIR` | `kat` | Diretório dos vetores KAT |
| `--cpu N` | último núcleo | Fixa o processo no núcleo N. Se não for possível fixar, a execução é abortada |
| `--no-pin` | | Não fixa o processo em nenhum núcleo |
| `--skip-kat` | | Segue mesmo se os KATs falharem (só para desenvolvimento; registrado em `env.txt`) |

Códigos de saída:

| Código | Significado |
|---|---|
| 0 | Concluído sem erros |
| 1 | Erro de ambiente (diretório, arquivo, núcleo pedido indisponível) |
| 2 | Concluído, mas houve operações com falha durante a medição |
| 3 | KAT não passou (campanha bloqueada) |
| 4 | Verificação funcional falhou |
| 5 | Falha ao preparar chaves ou assinaturas para a medição |
| 64 | Opções inválidas |

### Saídas: `results/run_<UTC>/`

| Arquivo | Conteúdo |
|---|---|
| `env.txt` | Ambiente da execução (formato `chave=valor`) e o resultado dos KATs (`kat_ecdsa`, `kat_mldsa`, `kat_skipped`) |
| `raw.log` | Tudo o que foi impresso no terminal, incluindo cada vetor KAT |
| `results.csv` | Uma linha por amostra × algoritmo × operação |

Colunas do `results.csv`: `run_id`, `timestamp_utc`, `sample`, `position`
(1ª ou 2ª posição na amostra), `algorithm`, `variant`, `parameters`,
`operation`, `window_s_requested`, `elapsed_s`, `operations`, `errors`,
`ops_per_sec`, `signature_bytes_avg`, `public_key_bytes`, `message_bytes`,
`openssl_version`.

---

## Etapa 2: TLS 1.3 em rede emulada

### Topologia

Cliente e servidor rodam na mesma máquina, em **network namespaces**
separados e ligados por um par veth. O `tc netem` atua na saída de cada
interface: cada ponta recebe metade do atraso (RTT = 2 × delay) e os mesmos
limites de banda e perda.

```
   namespace pqc-srv                                 namespace pqc-cli
 ┌───────────────────┐                             ┌──────────────────────┐
 │ tls-bench server  │ veth-srv          veth-cli  │ tls-bench latency    │
 │   ECDSA  :4431    │◄───────────────────────────►│ tls-bench throughput │
 │   ML-DSA :4432    │ 10.10.0.1        10.10.0.2  │                      │
 └───────────────────┘    netem nos dois sentidos  └──────────────────────┘
```

### Perfis de rede

| Perfil | Parâmetros netem (em cada sentido) | RTT |
|---|---|---|
| `none` | sem emulação (usado na validação) | ~0 |
| `lan` | `delay 0.5ms rate 1gbit` | 1 ms |
| `wan` | `delay 40ms rate 100mbit` | 80 ms |
| `lossy` | `delay 75ms loss 1% rate 10mbit` | 150 ms |

### Como funciona

O `scripts/tls/run_tls.sh` orquestra a campanha chamando os subcomandos do
`tls-bench`:

1. **Topologia** (`netns.sh up`). Cria os namespaces e o veth, desliga os
   offloads (TSO/GSO/GRO), para que o netem trabalhe com pacotes do tamanho
   da MTU, e ajusta sysctls (`tcp_no_metrics_save=1`, para que cada conexão
   comece do zero, filas de conexão maiores, portas efêmeras no cliente).
2. **Ambiente** (`tls-bench env`). Grava o `env.txt`, no mesmo formato da
   etapa 1, e o `topology.txt`.
3. **KAT** (`tls-bench kat`). Roda os mesmos vetores e funções da etapa 1.
   Uma falha bloqueia a campanha (código 3).
4. **Certificados** (`tls-bench certs`). Gera, para cada algoritmo, uma
   cadeia de 3 níveis (raiz → intermediária → folha) toda no mesmo
   algoritmo. Mede os tamanhos (DER, chave pública, assinatura, cadeia
   enviada) e os tempos de `issue_leaf`, `parse_leaf`, `parse_chain`,
   `verify_leaf_signature` e `verify_chain`.
5. **Servidores** (`tls-bench server`). Um servidor por algoritmo, no
   namespace `pqc-srv`, fixado nos núcleos `SERVER_CPUS`, com pool de
   threads.
6. **Validação funcional** (`tls-bench validate`, sem emulação). Confirma
   uma conexão válida (TLS 1.3, tipo de chave esperado, cadeia aceita) e
   duas rejeições: cadeia assinada por uma raiz não confiável (a do outro
   algoritmo) e hostname incorreto. Uma falha bloqueia a campanha
   (código 4).
7. **Medição**, para cada perfil de rede:
   - **Experimento 1: latência** (`tls-bench latency`). Faz `LAT_CONNS`
     handshakes **sequenciais** por amostra, depois de `LAT_WARMUP`
     handshakes descartados, com uma conexão TCP + TLS nova por vez. O
     cliente valida a cadeia completa e o hostname. Grava uma linha por
     handshake.
   - **Experimento 2: vazão** (`tls-bench throughput`). Mantém `CONC_<perfil>`
     clientes simultâneos durante uma janela de `TP_WINDOW` s, depois de
     `TP_WARMUP` s descartados, com uma conexão nova por handshake. O
     cliente não valida a cadeia (o CertificateVerify continua sendo
     verificado) para que o gargalo medido seja o servidor. Grava os
     handshakes/s, a latência média sob carga e o uso de CPU do cliente e
     do servidor.
   - Ao final do perfil, grava as estatísticas do netem (pacotes enviados
     e descartados) no `topology.txt`.

Assim como na etapa 1, a ordem ECDSA/ML-DSA alterna a cada amostra.

### Controle experimental

- **Só a assinatura varia.** Os dois algoritmos usam TLS 1.3, o grupo
  `X25519MLKEM768` (troca de chaves híbrida pós-quântica, padrão do
  OpenSSL 3.5), a ciphersuite `TLS_AES_256_GCM_SHA384` e um ClientHello
  idêntico.
- **Sem retomada de sessão.** Toda conexão envia Certificate e
  CertificateVerify.
- **Mesma estrutura de cadeia.** O servidor envia folha + intermediária e a
  raiz fica no trust store do cliente. Por handshake há 1 assinatura no
  servidor e 3 verificações no cliente.
- **Saturação do servidor no experimento de vazão.** `server_cpu_cores_used`
  próximo de 1 confirma que o servidor (num único núcleo) é o limite.
- **Núcleos separados.** Numa VM de 4 vCPUs, o servidor fica no núcleo 3, o
  cliente de latência no núcleo 1 e o cliente de vazão nos núcleos 1–2. O
  núcleo 0 não é atribuído a nenhum componente, mas também não é isolado; o
  processamento de rede do kernel (pilha TCP/IP, veth e netem) não é fixado
  em núcleos específicos.

### Como rodar

Campanha completa, como root (perfis `lan wan lossy`, 10 amostras × 100
conexões de latência e 10 janelas de 10 s de vazão por algoritmo e perfil).
Leva cerca de 40 min:

```bash
sudo bash scripts/tls/run_tls.sh
```

As campanhas do TCC usaram 384 clientes simultâneos no perfil `wan`, e não o
padrão de 512. Para reproduzi-las exatamente:

```bash
sudo CONC_wan=384 bash scripts/tls/run_tls.sh
```

Teste rápido (cerca de 5 min):

```bash
sudo PROFILES="lan wan" LAT_SAMPLES=2 LAT_CONNS=20 TP_SAMPLES=2 \
     TP_WINDOW=3 CERT_REPS=100 bash scripts/tls/run_tls.sh
```

Ao terminar, mesmo em caso de erro, o script para os servidores e remove os
namespaces.

Variáveis de ambiente aceitas:

| Variável | Padrão | Descrição |
|---|---|---|
| `PROFILES` | `lan wan lossy` | Perfis a medir, na ordem |
| `LAT_SAMPLES` | 10 | Amostras de latência por algoritmo e perfil |
| `LAT_CONNS` | 100 | Handshakes sequenciais por amostra |
| `LAT_WARMUP` | 10 | Handshakes descartados antes de cada amostra |
| `TP_SAMPLES` | 10 | Janelas de vazão por algoritmo e perfil |
| `TP_WINDOW` | 10 | Duração de cada janela de vazão (s) |
| `TP_WARMUP` | 3 | Aquecimento antes de cada janela (s) |
| `CONC_<perfil>` | none/lan 64, wan 512, lossy 256 | Clientes simultâneos no experimento de vazão |
| `CERT_REPS` | 1000 | Repetições por operação na caracterização X.509 |
| `SERVER_CPUS` | `3` | Núcleos do servidor |
| `CLIENT_CPUS` | `1-2` | Núcleos do cliente no experimento de vazão |
| `LAT_CLIENT_CPU` | `1` | Núcleo do cliente no experimento de latência |
| `SERVER_WORKERS` | 1024 | Threads de atendimento do servidor |
| `NETEM_<perfil>` | | Redefine um perfil, ex.: `NETEM_wan="delay 50ms rate 50mbit"` |
| `KEEP_NETNS=1` | | Não remove os namespaces no final |
| `BIN`, `KAT_DIR`, `OUTBASE` | `build/tls-bench`, `kat`, `results/tls` | Caminhos |

A concorrência de cada perfil segue a Lei de Little (taxa × latência do
handshake). Ela precisa ser alta o bastante para saturar o servidor sem
transformar o cliente em gargalo.

### Uso manual

Os subcomandos também podem ser chamados diretamente. Use
`tls-bench <subcomando> --help` para ver as opções de cada um.

| Subcomando | Função |
|---|---|
| `certs` | Gera as cadeias X.509 e faz a caracterização |
| `env` | Grava o ambiente (`--out ARQ [--cpu N]`) |
| `kat` | Known Answer Tests (`[--kat-dir DIR] [--env ARQ]`) |
| `server` | Servidor TLS 1.3 (`--algo ecdsa\|mldsa`) |
| `validate` | Validação funcional contra um servidor |
| `latency` | Experimento 1 (handshakes sequenciais) |
| `throughput` | Experimento 2 (conexões por segundo) |

O `netns.sh` também funciona sozinho (como root):

```bash
sudo bash scripts/tls/netns.sh up            # cria a topologia
sudo bash scripts/tls/netns.sh profile wan   # aplica um perfil
sudo bash scripts/tls/netns.sh show          # estado atual
sudo bash scripts/tls/netns.sh down          # remove tudo
```

### Saídas: `results/tls/run_<UTC>/`

| Arquivo | Conteúdo |
|---|---|
| `env.txt` | Ambiente (mesmo formato da etapa 1) e o resultado dos KATs |
| `topology.txt` | Namespaces, perfis, núcleos de cada lado, sysctls, offloads e estatísticas do netem por perfil |
| `certs/<algo>/*.pem` | Cadeias e chave usadas pelo servidor |
| `certs/x509_sizes.csv` | Tamanhos: DER de cada certificado, chave pública, SPKI, assinatura, cadeia enviada e cadeia completa |
| `certs/x509_timing.csv` | Tempos de emitir, ler e verificar (mediana, média, p95, p99, mín., máx.) |
| `certs/x509_timing_raw.csv` | Os mesmos tempos, uma linha por repetição |
| `latency.csv` | Experimento 1: uma linha por handshake |
| `throughput.csv` | Experimento 2: uma linha por janela |
| `raw.log`, `logs/*.log` | Registros brutos do orquestrador e de cada componente |

Principais colunas do `latency.csv`: `profile`, `sample`, `position`,
`algorithm`, `conn`, `ok`, `fail_stage`, `tcp_connect_ms`,
`tls_handshake_ms`, `total_ms`, `bytes_c2s`, `bytes_s2c`,
`cert_chain_bytes`, `tcp_retrans_client`, `tcp_rtt_us`, `group`, `cipher`.

Principais colunas do `throughput.csv`: `profile`, `sample`, `position`,
`algorithm`, `concurrency`, `elapsed_s`, `handshakes`, `errors`,
`handshakes_per_sec`, `mean_handshake_ms_under_load`, `client_cpu_util`,
`server_cpu_cores_used`.

---

## Ambiente de referência

Os dados do TCC foram coletados neste ambiente, que fica registrado no
`env.txt` de cada campanha:

| Item | Valor |
|---|---|
| Host | Intel Core i5-10400F @ 2.90 GHz |
| Virtualização | VM Hyper-V, 4 vCPUs, 4 GB de RAM |
| Sistema | Ubuntu Server 26.04 LTS (kernel 7.0.0-31 na etapa 1 e 7.0.0-38 na etapa 2) |
| OpenSSL | 3.5.5 (pacote do sistema) |
| Compilador | gcc 15.2.0, `-O3 -DNDEBUG` |

Os valores padrão de núcleos da etapa 2 (`SERVER_CPUS`, `CLIENT_CPUS`,
`LAT_CLIENT_CPU`) pressupõem 4 núcleos. Em outra máquina, ajuste as
variáveis.

---

## Dados do TCC

A pasta `results/` contém as seis campanhas usadas no TCC: três execuções
independentes de cada etapa.

| Pasta | Etapa | Início (UTC) | Commit | Kernel |
|---|---|---|---|---|
| `results/run_20261027T002937Z` | 1 | 27/10/2026 00:29 | `19cc7ca` | 7.0.0-31 |
| `results/run_20261027T011043Z` | 1 | 27/10/2026 01:10 | `19cc7ca` | 7.0.0-31 |
| `results/run_20261027T015116Z` | 1 | 27/10/2026 01:51 | `19cc7ca` | 7.0.0-31 |
| `results/tls/run_20261110T230039Z` | 2 | 10/11/2026 23:00 | `2cac35f` | 7.0.0-38 |
| `results/tls/run_20261110T233953Z` | 2 | 10/11/2026 23:39 | `2cac35f` | 7.0.0-38 |
| `results/tls/run_20261111T003638Z` | 2 | 11/11/2026 00:36 | `2cac35f` | 7.0.0-38 |

Observações:

- A etapa 1 usou os parâmetros padrão (30 amostras, janelas de 10 s, 200
  iterações de warm-up). A etapa 2 usou os padrões do script, exceto
  `CONC_wan=384`.
- Entre os commits `19cc7ca` e `2cac35f`, o código da etapa 1 não mudou: só
  foram acrescentados o executável `tls-bench` e seu cabeçalho.
- Os KATs e as validações funcionais passaram nas seis campanhas, e nenhuma
  medição registrou falha no cliente.
- Os arquivos `certs/<algo>/*.key` são chaves privadas de teste, geradas
  apenas para o experimento.

---

## Análise dos dados

Os programas de medição só **coletam** dados: gravam as medições brutas em
CSV, sem agregar nem descartar nada. A análise estatística é feita pelos
scripts em `analysis/`, que leem esses CSVs e geram as tabelas e figuras do
TCC.

### Como rodar

Requer Python 3 com as dependências de `analysis/requirements.txt`. Os
resultados do TCC foram gerados com Python 3.15, numpy 2.5.4, scipy 1.18.1 e
matplotlib 3.11.2. Na raiz do repositório:

```bash
python -m venv .venv
source .venv/bin/activate          # no Windows: .venv\Scripts\activate
pip install -r analysis/requirements.txt

python analysis/analisar_benchmark.py results --saida analysis/output
python analysis/analisar_tls.py results/tls --saida analysis/output/tls
```

Informe os caminhos como acima: sem argumentos, os scripts procuram os dados
em `analysis/results`.

Cada script analisa cada campanha separadamente e também o conjunto
consolidado das três:

| Script | Saída | Conteúdo |
|---|---|---|
| `analisar_benchmark.py` | `analysis/output/run_<UTC>/` e `analysis/output/consolidado/` | Vazão por operação, vazão por amostra em ordem cronológica e razões ML-DSA/ECDSA (figuras); estatísticas, razões, tamanhos, efeito da posição e reprodutibilidade (tabelas) |
| `analisar_tls.py` | `analysis/output/tls/run_<UTC>/` e `analysis/output/tls/consolidado/` | Latência, distribuição acumulada, vazão, ordem das amostras, razões, bytes do handshake e tempos X.509 (figuras); as tabelas correspondentes, mais a decomposição em RTTs |

As figuras são gravadas em PNG (300 dpi) e PDF, e as tabelas em CSV e LaTeX.

### Métodos

- **Etapa 1:** a unidade amostral é a janela de 10 s (90 por algoritmo e
  operação no consolidado). Calcula média, desvio padrão, coeficiente de
  variação, mediana e intervalo de confiança de 95% pela distribuição *t* de
  Student.
- **Etapa 2, latência:** a unidade amostral é a mediana das 100 conexões de
  cada amostra; os percentis 95 e 99 são calculados sobre todas as conexões.
  A latência TLS é expressa em RTTs dividindo-a pela duração da conexão TCP.
- **Etapa 2, vazão:** a unidade amostral é a janela de 10 s.
- **X.509:** mediana, média e percentil 95 dos tempos de cada repetição.
- **Comparação entre algoritmos:** razão ML-DSA/ECDSA calculada dentro de
  cada amostra (os dois algoritmos são medidos em sequência) e resumida pela
  média geométrica, com intervalo de confiança *t* sobre o logaritmo das
  razões.
- **Controles:** teste *t* de Welch entre a 1ª e a 2ª posição de execução na
  amostra e variação (máximo − mínimo) / média entre as campanhas.

