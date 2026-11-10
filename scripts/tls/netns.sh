#!/usr/bin/env bash
# Topologia da etapa 2: dois network namespaces ligados por um par veth.
#
#   [pqc-srv] veth-srv 10.10.0.1  <==== veth ====>  10.10.0.2 veth-cli [pqc-cli]
#
# O netem atua na SAÍDA de cada interface; por isso cada ponta recebe metade
# do atraso (RTT = 2 x delay) e os mesmos limites de perda e banda.
#
# Uso (como root):
#   netns.sh up                 cria namespaces, veth e ajustes de kernel
#   netns.sh down               remove tudo
#   netns.sh profile <nome>     aplica um perfil de rede (none|lan|wan|lossy)
#   netns.sh describe <nome>    imprime os parâmetros netem do perfil
#   netns.sh show               estado atual (endereços, qdisc, offloads, sysctl)
#
# Perfis podem ser sobrescritos por ambiente, ex.:
#   NETEM_wan="delay 50ms rate 50mbit" netns.sh profile wan
set -euo pipefail

NS_SRV=${NS_SRV:-pqc-srv}
NS_CLI=${NS_CLI:-pqc-cli}
IF_SRV=veth-srv
IF_CLI=veth-cli
IP_SRV=${IP_SRV:-10.10.0.1}
IP_CLI=${IP_CLI:-10.10.0.2}
# Fila do netem grande o bastante para não descartar pacotes por
# transbordo (só a perda configurada deve descartar).
NETEM_LIMIT=${NETEM_LIMIT:-100000}

profile_args() {
    local var="NETEM_$1"
    if [ -n "${!var:-}" ]; then
        echo "${!var}"
        return 0
    fi
    case "$1" in
        none)  echo "" ;;
        lan)   echo "delay 0.5ms rate 1gbit" ;;
        wan)   echo "delay 40ms rate 100mbit" ;;
        lossy) echo "delay 75ms loss 1% rate 10mbit" ;;
        *)     echo "perfil desconhecido: $1" >&2; return 1 ;;
    esac
}

ns_sysctl() {   # ns chave valor
    ip netns exec "$1" sysctl -qw "$2=$3"
}

up() {
    down 2>/dev/null || true

    ip netns add "$NS_SRV"
    ip netns add "$NS_CLI"
    ip link add "$IF_SRV" type veth peer name "$IF_CLI"
    ip link set "$IF_SRV" netns "$NS_SRV"
    ip link set "$IF_CLI" netns "$NS_CLI"
    ip -n "$NS_SRV" addr add "$IP_SRV/24" dev "$IF_SRV"
    ip -n "$NS_CLI" addr add "$IP_CLI/24" dev "$IF_CLI"
    for ns in "$NS_SRV" "$NS_CLI"; do
        ip -n "$ns" link set lo up
    done
    ip -n "$NS_SRV" link set "$IF_SRV" up
    ip -n "$NS_CLI" link set "$IF_CLI" up

    # Sem offloads: o netem passa a ver pacotes do tamanho da MTU, como numa
    # rede real (com TSO/GSO veria "superpacotes" de até 64 KB).
    ip netns exec "$NS_SRV" ethtool -K "$IF_SRV" tso off gso off gro off >/dev/null
    ip netns exec "$NS_CLI" ethtool -K "$IF_CLI" tso off gso off gro off >/dev/null

    for ns in "$NS_SRV" "$NS_CLI"; do
        # Cada conexão começa "do zero": sem reaproveitar ssthresh/RTT
        # aprendidos em conexões anteriores para o mesmo destino.
        ns_sysctl "$ns" net.ipv4.tcp_no_metrics_save 1
        ns_sysctl "$ns" net.core.somaxconn 8192
        ns_sysctl "$ns" net.ipv4.tcp_max_syn_backlog 8192
    done
    # Cliente: mais portas efêmeras e reuso de TIME_WAIT (throughput).
    ns_sysctl "$NS_CLI" net.ipv4.ip_local_port_range "1024 65535"
    ns_sysctl "$NS_CLI" net.ipv4.tcp_tw_reuse 1

    # Conectividade básica
    ip netns exec "$NS_CLI" ping -c 1 -W 2 "$IP_SRV" >/dev/null
    echo "namespaces $NS_SRV ($IP_SRV) <-> $NS_CLI ($IP_CLI) prontos"
}

down() {
    ip netns del "$NS_CLI" 2>/dev/null || true
    ip netns del "$NS_SRV" 2>/dev/null || true
}

apply_profile() {
    local args
    args=$(profile_args "$1")
    ip netns exec "$NS_SRV" tc qdisc del dev "$IF_SRV" root 2>/dev/null || true
    ip netns exec "$NS_CLI" tc qdisc del dev "$IF_CLI" root 2>/dev/null || true
    if [ -n "$args" ]; then
        # shellcheck disable=SC2086
        ip netns exec "$NS_SRV" tc qdisc add dev "$IF_SRV" root netem $args limit "$NETEM_LIMIT"
        # shellcheck disable=SC2086
        ip netns exec "$NS_CLI" tc qdisc add dev "$IF_CLI" root netem $args limit "$NETEM_LIMIT"
    fi
    echo "perfil $1 aplicado: ${args:-sem emulacao} (em cada sentido)"
}

show() {
    for pair in "$NS_SRV:$IF_SRV" "$NS_CLI:$IF_CLI"; do
        local ns=${pair%%:*} dev=${pair##*:}
        echo "### namespace $ns / $dev"
        ip -n "$ns" -br addr show dev "$dev"
        ip -n "$ns" link show dev "$dev" | grep -o 'mtu [0-9]*' || true
        echo "qdisc:"
        ip netns exec "$ns" tc -s qdisc show dev "$dev"
        echo "offloads:"
        ip netns exec "$ns" ethtool -k "$dev" 2>/dev/null \
            | grep -E '^(tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload):' || true
        echo "sysctl:"
        for k in net.ipv4.tcp_no_metrics_save net.core.somaxconn \
                 net.ipv4.tcp_max_syn_backlog net.ipv4.ip_local_port_range \
                 net.ipv4.tcp_tw_reuse net.ipv4.tcp_congestion_control \
                 net.ipv4.tcp_slow_start_after_idle; do
            echo "  $k = $(ip netns exec "$ns" sysctl -n "$k" 2>/dev/null | tr '\t' ' ')"
        done
        echo "rotas (initcwnd padrao do kernel = 10 segmentos se nao listado):"
        ip -n "$ns" route show
        echo
    done
}

case "${1:-}" in
    up)       up ;;
    down)     down ;;
    profile)  apply_profile "${2:?perfil}" ;;
    describe) echo "$2: $(profile_args "${2:?perfil}")" ;;
    show)     show ;;
    *)        echo "uso: $0 up|down|profile <nome>|describe <nome>|show" >&2; exit 64 ;;
esac
