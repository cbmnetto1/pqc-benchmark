#!/usr/bin/env bash
# Campanha completa da etapa 2 (TLS 1.3 em rede emulada).
#
# Uso (como root, a partir de qualquer diretório):
#   sudo scripts/tls/run_tls.sh
#
# Teste rápido (alguns minutos):
#   sudo PROFILES="lan wan" LAT_SAMPLES=2 LAT_CONNS=20 TP_SAMPLES=2 \
#        TP_WINDOW=3 CERT_REPS=100 scripts/tls/run_tls.sh
#
# Todas as variáveis abaixo podem ser sobrescritas pelo ambiente.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# Chamado via bash: não depende do bit de execução (arquivos vindos do Windows)
netns() { bash "$HERE/netns.sh" "$@"; }

BIN=${BIN:-$ROOT/build/tls-bench}
KAT_DIR=${KAT_DIR:-$ROOT/kat}
OUTBASE=${OUTBASE:-$ROOT/results/tls}
PROFILES=${PROFILES:-"lan wan lossy"}

# Experimento 1 - latência: amostras x conexões sequenciais por algoritmo
LAT_SAMPLES=${LAT_SAMPLES:-10}
LAT_CONNS=${LAT_CONNS:-100}
LAT_WARMUP=${LAT_WARMUP:-10}

# Experimento 2 - throughput: amostras x janela fixa (mesma janela da etapa 1)
TP_SAMPLES=${TP_SAMPLES:-10}
TP_WINDOW=${TP_WINDOW:-10}
TP_WARMUP=${TP_WARMUP:-3}

# Concorrência por perfil (Lei de Little: taxa x latência do handshake)
CONC_none=${CONC_none:-64}
CONC_lan=${CONC_lan:-64}
CONC_wan=${CONC_wan:-512}
CONC_lossy=${CONC_lossy:-256}

# Caracterização X.509
CERT_REPS=${CERT_REPS:-1000}

# Alocação de núcleos (VM com 4 vCPUs: 0 = sistema/netem)
SERVER_CPUS=${SERVER_CPUS:-3}
CLIENT_CPUS=${CLIENT_CPUS:-1-2}
LAT_CLIENT_CPU=${LAT_CLIENT_CPU:-1}
SERVER_WORKERS=${SERVER_WORKERS:-1024}

NS_SRV=${NS_SRV:-pqc-srv}
NS_CLI=${NS_CLI:-pqc-cli}
SERVER_IP=10.10.0.1
SNI=pqc-server.test
declare -A PORT=( [ecdsa]=4431 [mldsa]=4432 )
declare -A SRV_PID=()

# ------------------------------------------------------------------ checks
[ "$(id -u)" -eq 0 ] || { echo "execute como root (sudo)"; exit 1; }
for cmd in ip tc ethtool ping; do
    command -v "$cmd" >/dev/null || { echo "comando ausente: $cmd"; exit 1; }
done
[ -x "$BIN" ] || { echo "binario nao encontrado: $BIN (compile antes)"; exit 1; }
NCPU=$(nproc)
if [ "$NCPU" -lt 4 ]; then
    echo "AVISO: apenas $NCPU nucleos; ajuste SERVER_CPUS/CLIENT_CPUS"
fi

RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
RUN="$OUTBASE/run_$RUN_ID"
mkdir -p "$RUN/logs" "$RUN/certs"
# Registro bruto de tudo o que o orquestrador imprime
exec > >(tee -a "$RUN/raw.log") 2>&1

stop_servers() {
    local a
    for a in "${!SRV_PID[@]}"; do
        kill -TERM "${SRV_PID[$a]}" 2>/dev/null || true
    done
    for a in "${!SRV_PID[@]}"; do
        for _ in $(seq 1 30); do
            kill -0 "${SRV_PID[$a]}" 2>/dev/null || break
            sleep 0.1
        done
        unset "SRV_PID[$a]"
    done
}

cleanup() {
    stop_servers
    netns profile none >/dev/null 2>&1 || true
    if [ "${KEEP_NETNS:-0}" != 1 ]; then
        netns down || true
    fi
}
trap cleanup EXIT

start_server() {   # algo
    local a=$1 log="$RUN/logs/server_$1.log" pid
    ip netns exec "$NS_SRV" "$BIN" server --algo "$a" \
        --certdir "$RUN/certs" --port "${PORT[$a]}" \
        --workers "$SERVER_WORKERS" --cpus "$SERVER_CPUS" >"$log" 2>&1 &
    pid=$!
    for _ in $(seq 1 100); do
        grep -q '^READY' "$log" && break
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "servidor $a terminou inesperadamente:"; cat "$log"; exit 1
        fi
        sleep 0.1
    done
    grep -q '^READY' "$log" || { echo "servidor $a nao ficou pronto"; cat "$log"; exit 1; }
    # 'ip netns exec' faz exec() direto, então $! já é o tls-bench;
    # usa o pid informado pelo próprio servidor por segurança.
    pid=$(sed -n 's/^READY.* pid=\([0-9]*\).*/\1/p' "$log" | head -1)
    SRV_PID[$a]=$pid
    echo "servidor $a pronto (pid $pid, porta ${PORT[$a]}, nucleo(s) $SERVER_CPUS)"
}

# Executa o cliente; código 2 = falhas pontuais de handshake (registradas
# no CSV) e não interrompe a campanha. Qualquer outro erro interrompe.
run_client() {   # log args...
    local log=$1 rc=0
    shift
    ip netns exec "$NS_CLI" "$BIN" "$@" >>"$log" 2>&1 || rc=$?
    tail -n 3 "$log"
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
        echo "ERRO: cliente terminou com codigo $rc (veja $log)"; exit "$rc"
    fi
    [ "$rc" -eq 2 ] && echo "  (houve falhas de handshake; registradas no CSV)"
    return 0
}

order_for_sample() {   # amostra ímpar: ECDSA -> ML-DSA; par: o inverso
    if [ $(( $1 % 2 )) -eq 1 ]; then echo "ecdsa mldsa"; else echo "mldsa ecdsa"; fi
}

echo "========================================"
echo "ETAPA 2 - TLS 1.3 EM REDE EMULADA"
echo "run_id: $RUN_ID | resultados: $RUN"
echo "perfis: $PROFILES"
echo "latencia: $LAT_SAMPLES amostras x $LAT_CONNS conexoes (+$LAT_WARMUP warm-up)"
echo "throughput: $TP_SAMPLES amostras x ${TP_WINDOW}s (+${TP_WARMUP}s warm-up)"
echo "========================================"

# ------------------------------------------------------------------ 1. topologia
netns up

# ------------------------------------------------------------------ 2. ambiente
"$BIN" env --out "$RUN/env.txt" --cpu "${SERVER_CPUS%%[-,]*}" > "$RUN/logs/env.log"
{
    echo "run_id=$RUN_ID"
    echo "topology=network namespaces na mesma VM ($NS_SRV <-veth-> $NS_CLI)"
    echo "server_ip=$SERVER_IP client_ip=10.10.0.2 sni=$SNI"
    echo "ports=ecdsa:${PORT[ecdsa]} mldsa:${PORT[mldsa]}"
    echo "cpus_total=$NCPU"
    echo "server_cpus=$SERVER_CPUS server_workers=$SERVER_WORKERS"
    echo "client_cpus_throughput=$CLIENT_CPUS client_cpu_latency=$LAT_CLIENT_CPU"
    echo "tls=TLSv1.3 groups=X25519MLKEM768 ciphersuite=TLS_AES_256_GCM_SHA384 session_resumption=off"
    echo "chain_sent=leaf+intermediate (raiz no trust store do cliente)"
    echo "latency_samples=$LAT_SAMPLES latency_conns=$LAT_CONNS latency_warmup=$LAT_WARMUP"
    echo "throughput_samples=$TP_SAMPLES throughput_window_s=$TP_WINDOW throughput_warmup_s=$TP_WARMUP"
    echo "throughput_client_chain_verify=0 (CertificateVerify sempre verificado)"
    echo "profiles=$PROFILES"
    for p in $PROFILES; do
        echo "profile_$(netns describe "$p")"
        cv="CONC_$p"; echo "concurrency_$p=${!cv:-64}"
    done
    echo "kernel=$(uname -r)"
    echo
    netns show
} > "$RUN/topology.txt"

# ------------------------------------------------------------------ 2b. KAT
# Mesmos vetores e mesmas funções da etapa 1; resultado vai para o env.txt.
echo
echo "--- known answer tests ---"
if ! "$BIN" kat --kat-dir "$KAT_DIR" --env "$RUN/env.txt" \
        | tee "$RUN/logs/kat.log"; then
    echo "KAT falhou. Campanha BLOQUEADA (veja $RUN/logs/kat.log)."
    exit 3
fi

# ------------------------------------------------------------------ 3. certificados
echo
echo "--- caracterizacao X.509 ---"
"$BIN" certs --outdir "$RUN/certs" --reps "$CERT_REPS" --run-id "$RUN_ID" \
    --cpus "$SERVER_CPUS" --host "$SNI" --ip "$SERVER_IP" \
    | tee "$RUN/logs/certs.log"

# ------------------------------------------------------------------ 4. servidores
echo
echo "--- servidores ---"
start_server ecdsa
start_server mldsa

# ------------------------------------------------------------------ 5. validação
echo
echo "--- validacao funcional (sem emulacao) ---"
netns profile none
for a in ecdsa mldsa; do
    if ! ip netns exec "$NS_CLI" "$BIN" validate --algo "$a" \
            --host "$SERVER_IP" --port "${PORT[$a]}" --sni "$SNI" \
            --certdir "$RUN/certs" | tee -a "$RUN/logs/validate.log"; then
        echo "Validacao funcional FALHOU para $a. Campanha BLOQUEADA."
        exit 4
    fi
done

# ------------------------------------------------------------------ 6. medição
for prof in $PROFILES; do
    echo
    echo "========================================"
    echo "PERFIL $prof"
    echo "========================================"
    netns profile "$prof"
    cv="CONC_$prof"; conc=${!cv:-64}

    echo "--- experimento 1: latencia ---"
    for s in $(seq 1 "$LAT_SAMPLES"); do
        pos=1
        for a in $(order_for_sample "$s"); do
            echo "[lat] $prof amostra $s/$LAT_SAMPLES posicao $pos $a"
            run_client "$RUN/logs/latency_$prof.log" latency --algo "$a" \
                --host "$SERVER_IP" --port "${PORT[$a]}" --sni "$SNI" \
                --certdir "$RUN/certs" --cpus "$LAT_CLIENT_CPU" \
                --n "$LAT_CONNS" --warmup "$LAT_WARMUP" \
                --csv "$RUN/latency.csv" --run-id "$RUN_ID" \
                --profile "$prof" --sample "$s" --position "$pos"
            pos=$((pos + 1))
        done
    done

    echo "--- experimento 2: throughput (concorrencia $conc) ---"
    for s in $(seq 1 "$TP_SAMPLES"); do
        pos=1
        for a in $(order_for_sample "$s"); do
            echo "[tp] $prof amostra $s/$TP_SAMPLES posicao $pos $a"
            run_client "$RUN/logs/throughput_$prof.log" throughput --algo "$a" \
                --host "$SERVER_IP" --port "${PORT[$a]}" --sni "$SNI" \
                --certdir "$RUN/certs" --cpus "$CLIENT_CPUS" \
                --concurrency "$conc" --window "$TP_WINDOW" \
                --warmup-s "$TP_WARMUP" --server-pid "${SRV_PID[$a]}" \
                --csv "$RUN/throughput.csv" --run-id "$RUN_ID" \
                --profile "$prof" --sample "$s" --position "$pos"
            pos=$((pos + 1))
        done
    done

    # Estatísticas do netem (pacotes enviados/descartados) neste perfil
    {
        echo "### estatisticas netem ao final do perfil $prof"
        ip netns exec "$NS_SRV" tc -s qdisc show dev veth-srv
        ip netns exec "$NS_CLI" tc -s qdisc show dev veth-cli
        echo
    } >> "$RUN/topology.txt"
done

# ------------------------------------------------------------------ 7. encerramento
echo
echo "--- encerrando servidores ---"
stop_servers
grep -h '^STOP' "$RUN"/logs/server_*.log || true

echo
echo "Concluido. Resultados em: $RUN"
