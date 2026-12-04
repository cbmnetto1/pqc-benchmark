"""Análise dos resultados da etapa 2: TLS 1.3 em rede emulada (ECDSA P-384 vs ML-DSA-65).

Lê as pastas results/tls/run_* (latency.csv, throughput.csv, certs/x509_*.csv,
topology.txt) e gera, para cada execução e para o consolidado:

Gráficos (PNG 300 dpi + PDF):
  fig1_latencia          latência do handshake por perfil: média das medianas por amostra,
                         IC 95% e pontos das amostras
  fig2_cdf_latencia      distribuição acumulada (CDF) da latência de todas as conexões
  fig3_throughput        handshakes/s sob carga por perfil, com IC 95%, amostras e uso de CPU
  fig4_ordem_amostras    latência e throughput por amostra, marcador por posição
  fig5_razao             razão pareada ML-DSA / ECDSA de latência e de throughput por perfil
  fig6_bytes_handshake   bytes do servidor ao cliente decompostos, frente à janela inicial do TCP
  fig7_x509              tempos das operações X.509 (mediana e p95)

Tabelas (CSV + LaTeX com booktabs):
  tab_latencia           medianas por amostra (média, DP, CV, IC 95%) e percentis de todas as conexões
  tab_rtts               decomposição TCP/TLS e número de RTTs do handshake por perfil
  tab_throughput         handshakes/s, latência sob carga e uso de CPU de cliente e servidor
  tab_razao              razões pareadas ML-DSA / ECDSA com IC 95%
  tab_bytes              bytes por handshake e retransmissões TCP
  tab_x509_tempos        mediana, média e p95 das operações X.509 e razão ML-DSA / ECDSA
  tab_x509_tamanhos      tamanhos DER, chave pública e assinatura de cada certificado
  tab_efeito_posicao     1ª vs 2ª posição (teste t de Welch)
  tab_reprodutibilidade  médias de cada execução lado a lado (só no consolidado)

Unidade amostral: cada amostra de latência tem 100 conexões, resumidas pela mediana;
cada amostra de throughput é uma janela de 10 s. As razões são pareadas por
(execução, perfil, amostra), com IC t sobre o log das razões (média geométrica).

Uso:
  python analisar_tls.py [PASTA] [--saida PASTA_SAIDA]
  Padrão: PASTA = ./results/tls e saída = ./analise/tls
"""

import argparse
import csv
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.ticker import FuncFormatter
from scipy import stats

# Reaproveita utilidades e estilo da análise da etapa 1
from analisar_benchmark import (ALGORITMOS, CORES, NIVEL, ROTULOS_ALG, br, escrever_csv,
                                escrever_tex, formatador_eixo, intervalo_t, resumo, salvar_figura)

PERFIS = ["lan", "wan", "lossy"]
ROTULOS_PERFIL = {"lan": "LAN", "wan": "WAN", "lossy": "Lossy"}
CASAS_MS = {"lan": 3, "wan": 2, "lossy": 2}
OPS_X509 = ["issue_leaf", "parse_leaf", "parse_chain", "verify_leaf_signature", "verify_chain"]
ROTULOS_X509 = {"issue_leaf": "Emissão do certificado folha", "parse_leaf": "Decodificação da folha",
                "parse_chain": "Decodificação da cadeia", "verify_leaf_signature": "Verificação da assinatura da folha",
                "verify_chain": "Verificação da cadeia"}
ITENS_X509 = ["root", "intermediate", "leaf", "chain_sent", "chain_full"]
ROTULOS_ITEM = {"root": "Raiz", "intermediate": "Intermediária", "leaf": "Folha",
                "chain_sent": "Cadeia enviada (folha + interm.)", "chain_full": "Cadeia completa"}
MSS = 1448          # MTU 1500 - 20 (IP) - 20 (TCP) - 12 (timestamps)
INITCWND = 10       # segmentos (padrão do kernel, conforme topology.txt)


# ---------------------------------------------------------------- leitura

def ler(caminho):
    with open(caminho, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def ler_run(pasta):
    lat = [{"run": r["run_id"], "perfil": r["profile"], "amostra": int(r["sample"]),
            "posicao": int(r["position"]), "algoritmo": r["algorithm"], "ok": r["ok"] == "1",
            "tcp": float(r["tcp_connect_ms"]), "tls": float(r["tls_handshake_ms"]),
            "total": float(r["total_ms"]), "c2s": int(r["bytes_c2s"]), "s2c": int(r["bytes_s2c"]),
            "cadeia": int(r["cert_chain_bytes"]), "retrans": int(r["tcp_retrans_client"] or 0)}
           for r in ler(pasta / "latency.csv")]
    tp = [{"run": r["run_id"], "perfil": r["profile"], "amostra": int(r["sample"]),
           "posicao": int(r["position"]), "algoritmo": r["algorithm"], "conc": int(r["concurrency"]),
           "hs": float(r["handshakes_per_sec"]), "erros": int(r["errors"]),
           "lat_carga": float(r["mean_handshake_ms_under_load"]),
           "cpu_cli": 100 * float(r["client_cpu_util"]), "cpu_srv": float(r["server_cpu_cores_used"])}
          for r in ler(pasta / "throughput.csv")]
    x509_raw = [{"run": r["run_id"], "algoritmo": r["algorithm"], "operacao": r["operation"],
                 "us": float(r["elapsed_us"])} for r in ler(pasta / "certs" / "x509_timing_raw.csv")]
    tamanhos = [{"run": r["run_id"], "algoritmo": r["algorithm"], "item": r["item"],
                 "der": int(r["der_bytes"]), "pk": int(r["public_key_bytes"]),
                 "assinatura": int(r["signature_bytes"])} for r in ler(pasta / "certs" / "x509_sizes.csv")]
    perfis = {}
    for linha in (pasta / "topology.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"profile_(\w+): (.*)", linha)
        if m:
            perfis[m.group(1)] = m.group(2).strip()
    return {"lat": lat, "tp": tp, "x509": x509_raw, "tamanhos": tamanhos, "perfis": perfis}


def juntar(runs):
    todos = {"lat": [], "tp": [], "x509": [], "tamanhos": [], "perfis": {}}
    for d in runs:
        for k in ("lat", "tp", "x509", "tamanhos"):
            todos[k] += d[k]
        todos["perfis"].update(d["perfis"])
    return todos


def rtt_nominal(descricao):
    m = re.search(r"delay ([\d.]+)ms", descricao)
    return 2 * float(m.group(1)) if m else float("nan")


# ------------------------------------------------------------ agregações

def medianas_amostra(lat):
    """{(run, perfil, amostra, alg): {'mediana': ..., 'posicao': ..., 'ordem': ...}}"""
    grupos = defaultdict(list)
    pos = {}
    for r in lat:
        if r["ok"]:
            k = (r["run"], r["perfil"], r["amostra"], r["algoritmo"])
            grupos[k].append(r["total"])
            pos[k] = r["posicao"]
    return {k: {"mediana": float(np.median(v)), "posicao": pos[k]} for k, v in grupos.items()}


def numerar_ordem(chaves_run_amostra):
    """Numera as amostras de forma contínua entre execuções (para o eixo x do consolidado)."""
    runs = sorted({r for r, _ in chaves_run_amostra})
    deslocamento, ordem, fronteiras = 0, {}, []
    for run in runs:
        amostras = sorted({a for r, a in chaves_run_amostra if r == run})
        for a in amostras:
            ordem[run, a] = a + deslocamento
        deslocamento += max(amostras)
        fronteiras.append(deslocamento + 0.5)
    return ordem, fronteiras[:-1]


def razao_pareada(pares):
    logs = [math.log(p["ML-DSA"] / p["ECDSA"]) for p in pares.values() if len(p) == 2]
    media, _, inf, sup = intervalo_t(logs)
    return {"n": len(logs), "razao": math.exp(media), "ic_inf": math.exp(inf), "ic_sup": math.exp(sup)}


def calcular(d):
    med = medianas_amostra(d["lat"])
    est_lat, est_tp, razoes = {}, {}, {}
    for p in PERFIS:
        for alg in ALGORITMOS:
            v = [m["mediana"] for (run, pf, a, al), m in med.items() if pf == p and al == alg]
            todas = np.array([r["total"] for r in d["lat"] if r["perfil"] == p and r["algoritmo"] == alg and r["ok"]])
            e = resumo(v)
            e.update({"n_con": len(todas), "p50": np.percentile(todas, 50), "p95": np.percentile(todas, 95),
                      "p99": np.percentile(todas, 99), "max": todas.max()})
            est_lat[p, alg] = e
            sel = [r for r in d["tp"] if r["perfil"] == p and r["algoritmo"] == alg]
            e = resumo([r["hs"] for r in sel])
            e.update({"conc": sel[0]["conc"], "lat_carga": np.mean([r["lat_carga"] for r in sel]),
                      "cpu_cli": np.mean([r["cpu_cli"] for r in sel]), "cpu_cli_max": max(r["cpu_cli"] for r in sel),
                      "cpu_srv": np.mean([r["cpu_srv"] for r in sel]), "erros": sum(r["erros"] for r in sel)})
            est_tp[p, alg] = e
        pares_lat, pares_tp = defaultdict(dict), defaultdict(dict)
        for (run, pf, a, al), m in med.items():
            if pf == p:
                pares_lat[run, a][al] = m["mediana"]
        for r in d["tp"]:
            if r["perfil"] == p:
                pares_tp[r["run"], r["amostra"]][r["algoritmo"]] = r["hs"]
        razoes[p] = {"lat": razao_pareada(pares_lat), "tp": razao_pareada(pares_tp)}
    return med, est_lat, est_tp, razoes


# ------------------------------------------------------------------ gráficos

def grafico_latencia(med, est, destino):
    fig, axes = plt.subplots(1, 3, figsize=(12, 4.3))
    rng = np.random.default_rng(0)
    for ax, p in zip(axes, PERFIS):
        for i, alg in enumerate(ALGORITMOS):
            e = est[p, alg]
            # Sem barra de erro (IC invisível nesta escala); os pontos mostram a dispersão.
            ax.bar(i, e["media"], 0.6, color=CORES[alg], alpha=0.75)
            v = np.array([m["mediana"] for (run, pf, a, al), m in med.items() if pf == p and al == alg])
            ax.scatter(i + rng.uniform(-0.17, 0.17, len(v)), v, s=10, color="black", alpha=0.45, linewidths=0, zorder=3)
            ax.annotate(f"{br(e['media'], CASAS_MS[p])} ms", (i, v.max()), xytext=(0, 4),
                        textcoords="offset points", ha="center", va="bottom", fontsize=8)
        ax.set_xticks([0, 1], [ROTULOS_ALG[a] for a in ALGORITMOS])
        ax.set_title(ROTULOS_PERFIL[p], fontsize=10)
        ax.yaxis.set_major_formatter(formatador_eixo(0 if p != "lan" else 1))
        ax.set_ylim(0, max(est[p, a]["media"] for a in ALGORITMOS) * 1.18)
    axes[0].set_ylabel("Latência total do handshake (ms)")
    fig.tight_layout()
    salvar_figura(fig, destino, "fig1_latencia")


def grafico_cdf(lat, destino):
    fig, axes = plt.subplots(1, 3, figsize=(13, 4))
    for ax, p in zip(axes, PERFIS):
        for alg in ALGORITMOS:
            v = np.sort([r["total"] for r in lat if r["perfil"] == p and r["algoritmo"] == alg and r["ok"]])
            ax.step(v, np.arange(1, len(v) + 1) / len(v), where="post", color=CORES[alg], lw=1.5,
                    label=ROTULOS_ALG[alg])
        if p == "lossy":
            ax.set_xscale("log")
            ax.xaxis.set_major_formatter(formatador_eixo())
            ax.xaxis.set_minor_formatter(FuncFormatter(lambda *_: ""))
            ax.set_xticks([300, 500, 1000, 2000])
        else:
            ax.xaxis.set_major_formatter(formatador_eixo(0 if p != "lan" else 1))
        for q in (0.95, 0.99):
            ax.axhline(q, color="gray", ls=":", lw=0.8)
            ax.text(1.0, q, f" p{int(q * 100)}", transform=ax.get_yaxis_transform(), va="center",
                    fontsize=7, color="dimgray")
        ax.set_title(ROTULOS_PERFIL[p] + (" (eixo x logarítmico)" if p == "lossy" else ""), fontsize=10)
        ax.set_xlabel("Latência total do handshake (ms)")
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0%}".replace(".", ",")))
    axes[0].set_ylabel("Fração das conexões")
    axes[0].legend(frameon=False, loc="lower right")
    fig.tight_layout()
    salvar_figura(fig, destino, "fig2_cdf_latencia")


def grafico_throughput(tp, est, destino):
    fig, axes = plt.subplots(1, 3, figsize=(12, 4.6))
    rng = np.random.default_rng(1)
    for ax, p in zip(axes, PERFIS):
        for i, alg in enumerate(ALGORITMOS):
            e = est[p, alg]
            ax.bar(i, e["media"], 0.6, color=CORES[alg], alpha=0.75)
            v = np.array([r["hs"] for r in tp if r["perfil"] == p and r["algoritmo"] == alg])
            ax.scatter(i + rng.uniform(-0.17, 0.17, len(v)), v, s=10, color="black", alpha=0.45, linewidths=0, zorder=3)
            ax.annotate(br(e["media"], 0), (i, v.max()), xytext=(0, 4), textcoords="offset points",
                        ha="center", va="bottom", fontsize=8)
            ax.annotate(f"CPU srv {br(e['cpu_srv'], 2)}\nCPU cli {br(e['cpu_cli'], 0)}%", (i, 0),
                        xytext=(0, 4), textcoords="offset points", ha="center", va="bottom", fontsize=7,
                        color="white", fontweight="bold")
        ax.set_xticks([0, 1], [ROTULOS_ALG[a] for a in ALGORITMOS])
        ax.set_title(f"{ROTULOS_PERFIL[p]} (concorrência {est[p, 'ECDSA']['conc']})", fontsize=10)
        ax.yaxis.set_major_formatter(formatador_eixo())
        ax.set_ylim(0, max(est[p, a]["media"] for a in ALGORITMOS) * 1.15)
    axes[0].set_ylabel("Handshakes por segundo")
    fig.tight_layout()
    salvar_figura(fig, destino, "fig3_throughput")


def grafico_ordem(med, tp, destino):
    ordem, fronteiras = numerar_ordem({(r["run"], r["amostra"]) for r in tp} |
                                      {(k[0], k[2]) for k in med})
    fig, axes = plt.subplots(2, 3, figsize=(14, 6.5), sharex=True)
    for j, p in enumerate(PERFIS):
        for alg in ALGORITMOS:
            for pos, marcador in ((1, "o"), (2, "s")):
                face = CORES[alg] if pos == 1 else "none"
                sel = [(ordem[k[0], k[2]], m["mediana"]) for k, m in med.items()
                       if k[1] == p and k[3] == alg and m["posicao"] == pos]
                axes[0, j].scatter(*zip(*sel), marker=marcador, s=22, facecolors=face, edgecolors=CORES[alg], lw=1)
                sel = [(ordem[r["run"], r["amostra"]], r["hs"]) for r in tp
                       if r["perfil"] == p and r["algoritmo"] == alg and r["posicao"] == pos]
                axes[1, j].scatter(*zip(*sel), marker=marcador, s=22, facecolors=face, edgecolors=CORES[alg], lw=1)
        for i in range(2):
            for b in fronteiras:
                axes[i, j].axvline(b, color="gray", ls=":", lw=0.8)
            axes[i, j].yaxis.set_major_formatter(formatador_eixo(1 if (p == "lan" and i == 0) else 0))
        axes[0, j].set_title(f"{ROTULOS_PERFIL[p]} · latência (mediana por amostra)", fontsize=9)
        axes[1, j].set_title(f"{ROTULOS_PERFIL[p]} · vazão", fontsize=9)
        axes[1, j].set_xlabel("Número da amostra")
    axes[0, 0].set_ylabel("Latência (ms)")
    axes[1, 0].set_ylabel("Handshakes/s")
    legenda = [Line2D([], [], marker="s", ls="", color=CORES[a], label=ROTULOS_ALG[a]) for a in ALGORITMOS] + [
        Line2D([], [], marker="o", ls="", color="dimgray", label="1ª posição na amostra"),
        Line2D([], [], marker="s", ls="", markerfacecolor="none", color="dimgray", label="2ª posição na amostra")]
    fig.legend(handles=legenda, loc="upper center", ncol=4, frameon=False, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    salvar_figura(fig, destino, "fig4_ordem_amostras")


def grafico_razao(razoes, destino):
    fig, axes = plt.subplots(1, 2, figsize=(12, 3.6))
    ys = np.arange(len(PERFIS))[::-1]
    config = [("lat", "Razão de latência ML-DSA-65 / ECDSA P-384",
               "← ML-DSA mais rápido  |  ML-DSA mais lento →", lambda r: f"ML-DSA {br(r, 2)}× a latência"),
              ("tp", "Razão de vazão ML-DSA-65 / ECDSA P-384",
               "← ML-DSA menos handshakes/s  |  mais →", lambda r: f"{br(r * 100, 1)}% do ECDSA")]
    for ax, (chave, xlabel, seta, texto) in zip(axes, config):
        for y, p in zip(ys, PERFIS):
            r = razoes[p][chave]
            ax.errorbar(r["razao"], y, xerr=[[r["razao"] - r["ic_inf"]], [r["ic_sup"] - r["razao"]]],
                        fmt="o", color="black", capsize=5, ms=6)
            ax.annotate(f"{br(r['razao'], 3)}  ({texto(r['razao'])})", (r["ic_sup"], y), xytext=(10, 0),
                        textcoords="offset points", va="center", fontsize=8.5)
        ax.axvline(1, color="gray", ls="--", lw=1)
        ax.set_yticks(ys, [ROTULOS_PERFIL[p] for p in PERFIS])
        ax.set_xlim(0, max(max(razoes[p][chave]["ic_sup"] for p in PERFIS) * 1.9, 1.6))
        ax.set_ylim(-0.7, len(PERFIS) - 0.3)
        ax.xaxis.set_major_formatter(formatador_eixo(1))
        ax.set_xlabel(xlabel)
        ax.text(0.98, -0.6, seta, ha="right", fontsize=8, color="dimgray", transform=ax.get_yaxis_transform())
    axes[0].set_title("Latência do handshake (sem carga)", fontsize=10)
    axes[1].set_title("Vazão de handshakes (sob carga)", fontsize=10)
    fig.tight_layout()
    salvar_figura(fig, destino, "fig5_razao")


def decompor_bytes(d):
    """Bytes servidor→cliente divididos em cadeia, assinatura do CertificateVerify e demais."""
    out = {}
    for alg in ALGORITMOS:
        sel = [r for r in d["lat"] if r["algoritmo"] == alg and r["ok"]]
        s2c, c2s = np.mean([r["s2c"] for r in sel]), np.mean([r["c2s"] for r in sel])
        cadeia = np.mean([r["cadeia"] for r in sel])
        assin = np.mean([t["assinatura"] for t in d["tamanhos"] if t["algoritmo"] == alg and t["item"] == "leaf"])
        out[alg] = {"s2c": s2c, "c2s": c2s, "cadeia": cadeia, "assinatura": assin,
                    "demais": s2c - cadeia - assin}
    return out


def grafico_bytes(dec, destino):
    fig, ax = plt.subplots(figsize=(9, 3.2))
    # O servidor não emite session tickets (num_tickets = 0), então eles não entram na lista.
    partes = [("cadeia", "Cadeia de certificados (folha + intermediária)", 1.0),
              ("assinatura", "Assinatura do CertificateVerify", 0.55),
              ("demais", "Demais mensagens (ServerHello, extensões, Finished)", 0.25)]
    ys = [1, 0]
    for y, alg in zip(ys, ALGORITMOS):
        x = 0
        for chave, rotulo, alpha in partes:
            v = dec[alg][chave]
            ax.barh(y, v, 0.55, left=x, color=CORES[alg], alpha=alpha, edgecolor="white")
            x += v
        ax.annotate(f"{br(dec[alg]['s2c'], 0)} B", (x, y), xytext=(5, 0), textcoords="offset points",
                    va="center", fontsize=9)
    limite = INITCWND * MSS
    ax.axvline(limite, color="black", ls="--", lw=1)
    ax.text(limite, 1.45, f" janela inicial TCP ≈ {INITCWND} × {MSS} = {br(limite, 0)} B", fontsize=8, va="bottom")
    ax.set_yticks(ys, [ROTULOS_ALG[a] for a in ALGORITMOS])
    ax.set_ylim(-0.5, 1.75)
    ax.set_xlim(0, max(dec[a]["s2c"] for a in ALGORITMOS) * 1.15)
    ax.xaxis.set_major_formatter(formatador_eixo())
    ax.set_xlabel("Bytes enviados do servidor ao cliente por handshake")
    # Legenda em cinza (as partes valem para os dois algoritmos) e abaixo do eixo,
    # para não cobrir a barra do ML-DSA.
    handles = [Patch(facecolor="dimgray", alpha=alpha, edgecolor="white", label=rotulo)
               for _, rotulo, alpha in partes]
    ax.legend(handles=handles, frameon=False, fontsize=8, loc="upper center",
              bbox_to_anchor=(0.5, -0.28), ncol=1)
    salvar_figura(fig, destino, "fig6_bytes_handshake")


def estat_x509(x509):
    out = {}
    for alg in ALGORITMOS:
        for op in OPS_X509:
            v = np.array([r["us"] for r in x509 if r["algoritmo"] == alg and r["operacao"] == op])
            out[alg, op] = {"n": len(v), "mediana": np.median(v), "media": v.mean(), "p95": np.percentile(v, 95)}
    return out


def grafico_x509(ex, destino):
    fig, ax = plt.subplots(figsize=(9, 4.2))
    largura = 0.38
    base = np.arange(len(OPS_X509))
    for i, alg in enumerate(ALGORITMOS):
        xs = base + (i - 0.5) * largura
        med = [ex[alg, op]["mediana"] for op in OPS_X509]
        p95 = [ex[alg, op]["p95"] - ex[alg, op]["mediana"] for op in OPS_X509]
        ax.bar(xs, med, largura, color=CORES[alg], alpha=0.75, label=ROTULOS_ALG[alg],
               yerr=[np.zeros(len(med)), p95], capsize=4, error_kw={"lw": 1.1, "ecolor": "black"})
        for x, m, e in zip(xs, med, p95):
            ax.annotate(br(m, 0), (x, m + e), xytext=(0, 3), textcoords="offset points", ha="center",
                        va="bottom", fontsize=7.5)
    ax.set_xticks(base, [ROTULOS_X509[op].replace(" do ", "\ndo ").replace(" da ", "\nda ") for op in OPS_X509],
                  fontsize=8.5)
    ax.set_ylabel("Tempo por operação (µs)")
    ax.yaxis.set_major_formatter(formatador_eixo())
    ax.legend(frameon=False)
    salvar_figura(fig, destino, "fig7_x509")


# ------------------------------------------------------------------- tabelas

def interp_lat(r):
    return f"ML-DSA {br((r - 1) * 100, 1)}\\% mais lento" if r >= 1 else f"ML-DSA {br((1 - r) * 100, 1)}\\% mais rápido"


def interp_tp(r):
    return f"ML-DSA {br(r, 2)}$\\times$ mais handshakes" if r >= 1 else f"ML-DSA {br(1 / r, 2)}$\\times$ menos handshakes"


def tabela_latencia(est, destino):
    csv_l, tex_l = [], []
    for p in PERFIS:
        c = CASAS_MS[p]
        for alg in ALGORITMOS:
            e = est[p, alg]
            csv_l.append({"perfil": p, "algoritmo": ROTULOS_ALG[alg], "n_amostras": e["n"], "n_conexoes": e["n_con"],
                          "media_medianas_ms": round(e["media"], 4), "dp": round(e["dp"], 4), "cv_pct": round(e["cv"], 3),
                          "ic95_inf": round(e["ic_inf"], 4), "ic95_sup": round(e["ic_sup"], 4),
                          "p50_ms": round(e["p50"], 4), "p95_ms": round(e["p95"], 4), "p99_ms": round(e["p99"], 4),
                          "max_ms": round(e["max"], 4)})
            tex_l.append([ROTULOS_PERFIL[p], ROTULOS_ALG[alg], br(e["media"], c), br(e["cv"], 2),
                          f"[{br(e['ic_inf'], c)}; {br(e['ic_sup'], c)}]", br(e["p95"], c), br(e["p99"], c)])
    escrever_csv(destino / "tab_latencia.csv", csv_l)
    escrever_tex(destino / "tab_latencia.tex",
                 ["Perfil", "Algoritmo", "Média (ms)", "CV (\\%)", "IC 95\\%", "p95 (ms)", "p99 (ms)"],
                 tex_l, "llrrcrr", "Latência total do handshake (TCP + TLS) sem carga", "tab:tls-latencia",
                 f"Média, CV e IC calculados sobre as medianas por amostra (n = {est['lan', 'ECDSA']['n']} amostras de "
                 f"100 conexões); p95 e p99 calculados sobre todas as {br(est['lan', 'ECDSA']['n_con'], 0)} conexões.")


def tabela_rtts(d, destino):
    csv_l, tex_l = [], []
    for p in PERFIS:
        nominal = rtt_nominal(d["perfis"].get(p, ""))
        linha = {"perfil": p, "rtt_nominal_ms": nominal}
        tex = [ROTULOS_PERFIL[p], br(nominal, 0 if nominal >= 10 else 1)]
        tls_alg = {}
        for alg in ALGORITMOS:
            sel = [r for r in d["lat"] if r["perfil"] == p and r["algoritmo"] == alg and r["ok"]]
            tcp, tls = np.median([r["tcp"] for r in sel]), np.median([r["tls"] for r in sel])
            tls_alg[alg] = tls
            linha.update({f"tcp_med_ms_{alg}": round(tcp, 4), f"tls_med_ms_{alg}": round(tls, 4),
                          f"rtts_tls_{alg}": round(tls / tcp, 3)})
            tex += [br(tls, CASAS_MS[p]), br(tls / tcp, 2)]
        if not linha.get("tcp_med_ms_ECDSA"):
            continue
        tcp_ref = linha["tcp_med_ms_ECDSA"]
        dif = tls_alg["ML-DSA"] - tls_alg["ECDSA"]
        linha.update({"diferenca_tls_ms": round(dif, 4), "diferenca_em_rtts": round(dif / tcp_ref, 3)})
        tex += [br(tcp_ref, CASAS_MS[p]), br(dif, CASAS_MS[p]), br(dif / tcp_ref, 2)]
        csv_l.append(linha)
        tex_l.append(tex)
    escrever_csv(destino / "tab_rtts.csv", csv_l)
    escrever_tex(destino / "tab_rtts.tex",
                 ["Perfil", "RTT nom. (ms)", "TLS ECDSA (ms)", "RTTs", "TLS ML-DSA (ms)", "RTTs",
                  "TCP (ms)", "Dif. TLS (ms)", "Dif. (RTTs)"],
                 tex_l, "lrrrrrrrr", "Decomposição do handshake e número de RTTs por perfil", "tab:tls-rtts",
                 "Medianas de todas as conexões. RTT nominal = 2 $\\times$ atraso do netem. A duração da conexão TCP "
                 "(1 RTT) é usada como RTT medido para expressar os tempos em número de RTTs.")


def tabela_throughput(est, destino):
    csv_l, tex_l = [], []
    for p in PERFIS:
        for alg in ALGORITMOS:
            e = est[p, alg]
            csv_l.append({"perfil": p, "algoritmo": ROTULOS_ALG[alg], "concorrencia": e["conc"], "n": e["n"],
                          "media_hs_s": round(e["media"], 3), "dp": round(e["dp"], 3), "cv_pct": round(e["cv"], 3),
                          "ic95_inf": round(e["ic_inf"], 3), "ic95_sup": round(e["ic_sup"], 3),
                          "lat_media_sob_carga_ms": round(e["lat_carga"], 3), "cpu_cliente_pct": round(e["cpu_cli"], 2),
                          "cpu_cliente_max_pct": round(e["cpu_cli_max"], 2), "cpu_servidor_nucleos": round(e["cpu_srv"], 3),
                          "erros": e["erros"]})
            tex_l.append([ROTULOS_PERFIL[p], ROTULOS_ALG[alg], br(e["media"]), br(e["cv"], 2),
                          f"[{br(e['ic_inf'])}; {br(e['ic_sup'])}]", br(e["lat_carga"], 1),
                          br(e["cpu_srv"], 2), br(e["cpu_cli"], 1)])
    escrever_csv(destino / "tab_throughput.csv", csv_l)
    escrever_tex(destino / "tab_throughput.tex",
                 ["Perfil", "Algoritmo", "hs/s", "CV (\\%)", "IC 95\\%", "Lat. carga (ms)", "CPU srv", "CPU cli (\\%)"],
                 tex_l, "llrrcrrr", "Throughput de handshakes sob carga", "tab:tls-throughput",
                 "CPU srv em núcleos utilizados (servidor fixado em 1 núcleo); CPU cli em \\% de 2 núcleos. "
                 "Concorrência: " + ", ".join(f"{ROTULOS_PERFIL[p]} {est[p, 'ECDSA']['conc']}" for p in PERFIS) + ".")


def tabela_razao(razoes, destino):
    csv_l, tex_l = [], []
    for p in PERFIS:
        for chave, nome, interp in (("lat", "Latência", interp_lat), ("tp", "Throughput", interp_tp)):
            r = razoes[p][chave]
            csv_l.append({"perfil": p, "metrica": nome.lower(), "n_pares": r["n"], "razao_mldsa_ecdsa": round(r["razao"], 4),
                          "ic95_inf": round(r["ic_inf"], 4), "ic95_sup": round(r["ic_sup"], 4),
                          "interpretacao": interp(r["razao"]).replace("\\%", "%").replace("$\\times$", "×")})
            tex_l.append([ROTULOS_PERFIL[p], nome, br(r["razao"], 3), f"[{br(r['ic_inf'], 3)}; {br(r['ic_sup'], 3)}]",
                          interp(r["razao"])])
    escrever_csv(destino / "tab_razao.csv", csv_l)
    escrever_tex(destino / "tab_razao.tex", ["Perfil", "Métrica", "Razão", "IC 95\\%", "Interpretação"],
                 tex_l, "llrcl", "Razões pareadas ML-DSA-65 / ECDSA P-384 por perfil de rede", "tab:tls-razao",
                 "Média geométrica das razões pareadas por amostra; IC $t$ sobre o logaritmo das razões. "
                 "Latência: mediana por amostra.")


def tabela_bytes(d, dec, destino):
    csv_l, tex_l = [], []
    for alg in ALGORITMOS:
        x = dec[alg]
        linha = {"algoritmo": ROTULOS_ALG[alg], "bytes_c2s": round(x["c2s"], 1), "bytes_s2c": round(x["s2c"], 1),
                 "cadeia_bytes": round(x["cadeia"], 1), "assinatura_cv_bytes": round(x["assinatura"], 1),
                 "demais_bytes": round(x["demais"], 1), "segmentos_s2c": math.ceil(x["s2c"] / MSS)}
        tex = [ROTULOS_ALG[alg], br(x["c2s"], 0), br(x["s2c"], 0), br(x["cadeia"], 0), str(math.ceil(x["s2c"] / MSS))]
        for p in PERFIS:
            sel = [r for r in d["lat"] if r["perfil"] == p and r["algoritmo"] == alg and r["ok"]]
            pct = 100 * sum(1 for r in sel if r["retrans"]) / len(sel)
            linha[f"conexoes_com_retrans_pct_{p}"] = round(pct, 2)
            tex.append(br(pct, 1))
        csv_l.append(linha)
        tex_l.append(tex)
    escrever_csv(destino / "tab_bytes.csv", csv_l)
    escrever_tex(destino / "tab_bytes.tex",
                 ["Algoritmo", "C$\\to$S (B)", "S$\\to$C (B)", "Cadeia (B)", "Segm. S$\\to$C",
                  *(f"Retr. {ROTULOS_PERFIL[p]} (\\%)" for p in PERFIS)],
                 tex_l, "lrrrr" + "r" * len(PERFIS), "Bytes por handshake e conexões com retransmissão TCP",
                 "tab:tls-bytes",
                 f"Segmentos calculados com MSS de {MSS} B; a janela inicial do TCP é de {INITCWND} segmentos "
                 f"({br(INITCWND * MSS, 0)} B). Retr.: porcentagem das conexões de latência com ao menos uma retransmissão.")


def tabela_x509(ex, destino):
    csv_l, tex_l = [], []
    for op in OPS_X509:
        ec, ml = ex["ECDSA", op], ex["ML-DSA", op]
        razao = ml["mediana"] / ec["mediana"]
        csv_l.append({"operacao": op, "n": ec["n"], "ecdsa_mediana_us": round(ec["mediana"], 3),
                      "ecdsa_media_us": round(ec["media"], 3), "ecdsa_p95_us": round(ec["p95"], 3),
                      "mldsa_mediana_us": round(ml["mediana"], 3), "mldsa_media_us": round(ml["media"], 3),
                      "mldsa_p95_us": round(ml["p95"], 3), "razao_medianas_mldsa_ecdsa": round(razao, 4)})
        tex_l.append([ROTULOS_X509[op], br(ec["mediana"]), br(ec["p95"]), br(ml["mediana"]), br(ml["p95"]),
                      br(razao, 2) + "$\\times$"])
    escrever_csv(destino / "tab_x509_tempos.csv", csv_l)
    escrever_tex(destino / "tab_x509_tempos.tex",
                 ["Operação", "ECDSA med. ($\\mu$s)", "ECDSA p95", "ML-DSA med. ($\\mu$s)", "ML-DSA p95", "Razão"],
                 tex_l, "lrrrrr", "Tempo das operações X.509", "tab:tls-x509-tempos",
                 f"{br(ex['ECDSA', 'issue_leaf']['n'], 0)} repetições por operação. Razão = mediana ML-DSA-65 / "
                 "mediana ECDSA P-384.")


def tabela_tamanhos(d, destino):
    def fmt(valores):
        lo, hi = min(valores), max(valores)
        return br(lo, 0) if lo == hi else f"{br(lo, 0)}--{br(hi, 0)}"

    csv_l, tex_l = [], []
    for item in ITENS_X509:
        linha_tex = [ROTULOS_ITEM[item]]
        linha = {"item": item}
        for alg in ALGORITMOS:
            sel = [t for t in d["tamanhos"] if t["algoritmo"] == alg and t["item"] == item]
            for campo in ("der", "pk", "assinatura"):
                vals = [t[campo] for t in sel]
                linha[f"{campo}_{alg}_min"], linha[f"{campo}_{alg}_max"] = min(vals), max(vals)
            linha_tex += [fmt([t["der"] for t in sel]), fmt([t["assinatura"] for t in sel])]
        der_ec = np.mean([t["der"] for t in d["tamanhos"] if t["algoritmo"] == "ECDSA" and t["item"] == item])
        der_ml = np.mean([t["der"] for t in d["tamanhos"] if t["algoritmo"] == "ML-DSA" and t["item"] == item])
        linha["razao_der"] = round(der_ml / der_ec, 3)
        linha_tex.append(br(der_ml / der_ec, 1) + "$\\times$")
        csv_l.append(linha)
        tex_l.append(linha_tex)
    escrever_csv(destino / "tab_x509_tamanhos.csv", csv_l)
    escrever_tex(destino / "tab_x509_tamanhos.tex",
                 ["Item", "ECDSA DER (B)", "ECDSA assin. (B)", "ML-DSA DER (B)", "ML-DSA assin. (B)", "Razão DER"],
                 tex_l, "lrrrrr", "Tamanho dos certificados X.509", "tab:tls-x509-tamanhos",
                 "Chave pública: 97 B (ECDSA P-384) e 1.952 B (ML-DSA-65). Intervalos indicam variação entre execuções "
                 "devido à codificação DER de tamanho variável da assinatura ECDSA.")


def tabela_posicao(med, tp, destino):
    csv_l, tex_l = [], []
    for p in PERFIS:
        for alg in ALGORITMOS:
            for metrica, grupos in (
                    ("latência", {pos: [m["mediana"] for k, m in med.items()
                                        if k[1] == p and k[3] == alg and m["posicao"] == pos] for pos in (1, 2)}),
                    ("throughput", {pos: [r["hs"] for r in tp if r["perfil"] == p and r["algoritmo"] == alg
                                          and r["posicao"] == pos] for pos in (1, 2)})):
                p1, p2 = np.array(grupos[1]), np.array(grupos[2])
                pv = stats.ttest_ind(p1, p2, equal_var=False).pvalue
                dif = 100 * (p2.mean() - p1.mean()) / p1.mean()
                csv_l.append({"perfil": p, "algoritmo": ROTULOS_ALG[alg], "metrica": metrica, "n_pos1": len(p1),
                              "n_pos2": len(p2), "media_pos1": round(p1.mean(), 4), "media_pos2": round(p2.mean(), 4),
                              "diferenca_pct": round(dif, 3), "p_welch": round(pv, 4)})
                casas = CASAS_MS[p] if metrica == "latência" else 1
                tex_l.append([ROTULOS_PERFIL[p], ROTULOS_ALG[alg], metrica.capitalize(), br(p1.mean(), casas),
                              br(p2.mean(), casas), br(dif, 2), "$<$0,001" if pv < 0.001 else br(pv, 3)])
    escrever_csv(destino / "tab_efeito_posicao.csv", csv_l)
    escrever_tex(destino / "tab_efeito_posicao.tex",
                 ["Perfil", "Algoritmo", "Métrica", "1ª posição", "2ª posição", "Dif. (\\%)", "$p$ (Welch)"],
                 tex_l, "lllrrrr", "Efeito da posição de execução na amostra", "tab:tls-posicao",
                 "Latência em ms (mediana por amostra); throughput em handshakes/s. Teste $t$ de Welch bilateral.")


def tabela_reprodutibilidade(por_run, destino):
    runs = list(por_run)
    calc = {run: calcular(d) for run, d in por_run.items()}
    csv_l, tex_l = [], []
    for p in PERFIS:
        for alg in ALGORITMOS:
            for metrica, idx in (("latência (ms)", 1), ("throughput (hs/s)", 2)):
                medias = [calc[run][idx][p, alg]["media"] for run in runs]
                var = 100 * (max(medias) - min(medias)) / np.mean(medias)
                casas = CASAS_MS[p] if idx == 1 else 1
                linha = {"perfil": p, "algoritmo": ROTULOS_ALG[alg], "metrica": metrica}
                linha.update({run: round(m, 4) for run, m in zip(runs, medias)})
                linha["variacao_pct"] = round(var, 3)
                csv_l.append(linha)
                tex_l.append([ROTULOS_PERFIL[p], ROTULOS_ALG[alg], metrica.capitalize(),
                              *(br(m, casas) for m in medias), br(var, 2)])
    escrever_csv(destino / "tab_reprodutibilidade.csv", csv_l)
    escrever_tex(destino / "tab_reprodutibilidade.tex",
                 ["Perfil", "Algoritmo", "Métrica", *(f"Exec. {i + 1}" for i in range(len(runs))), "Variação (\\%)"],
                 tex_l, "lll" + "r" * (len(runs) + 1), "Médias de cada execução independente (TLS)",
                 "tab:tls-reprodutibilidade",
                 "Variação = (máx $-$ mín) / média das execuções. Execuções: " + ", ".join(runs).replace("_", "\\_") + ".")


# --------------------------------------------------------------------- fluxo

def analisar(d, destino, titulo):
    destino.mkdir(parents=True, exist_ok=True)
    print(f"\n== {titulo} -> {destino}")
    falhas = sum(1 for r in d["lat"] if not r["ok"])
    erros = sum(r["erros"] for r in d["tp"])
    if falhas or erros:
        print(f"  aviso: {falhas} conexões de latência com falha, {erros} erros de throughput")
    limitados = [r for r in d["tp"] if r["cpu_cli"] > 90]
    if limitados:
        print(f"  aviso: {len(limitados)} amostras de throughput com CPU do cliente > 90% "
              f"({sorted({(r['perfil'], r['algoritmo']) for r in limitados})})")

    med, est_lat, est_tp, razoes = calcular(d)
    ex = estat_x509(d["x509"])
    dec = decompor_bytes(d)

    grafico_latencia(med, est_lat, destino)
    grafico_cdf(d["lat"], destino)
    grafico_throughput(d["tp"], est_tp, destino)
    grafico_ordem(med, d["tp"], destino)
    grafico_razao(razoes, destino)
    grafico_bytes(dec, destino)
    grafico_x509(ex, destino)

    tabela_latencia(est_lat, destino)
    tabela_rtts(d, destino)
    tabela_throughput(est_tp, destino)
    tabela_razao(razoes, destino)
    tabela_bytes(d, dec, destino)
    tabela_x509(ex, destino)
    tabela_tamanhos(d, destino)
    tabela_posicao(med, d["tp"], destino)

    for p in PERFIS:
        for alg in ALGORITMOS:
            l, t = est_lat[p, alg], est_tp[p, alg]
            print(f"  {p:<6}{ROTULOS_ALG[alg]:<12} lat {l['media']:9.3f} ms (p99 {l['p99']:8.1f})"
                  f"   tp {t['media']:8.1f} hs/s  cpu srv {t['cpu_srv']:.2f} cli {t['cpu_cli']:.0f}%")
        r = razoes[p]
        print(f"  {p:<6}razão lat {r['lat']['razao']:.3f} [{r['lat']['ic_inf']:.3f}; {r['lat']['ic_sup']:.3f}]"
              f"   razão tp {r['tp']['razao']:.3f} [{r['tp']['ic_inf']:.3f}; {r['tp']['ic_sup']:.3f}]")


def main():
    raiz = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Gera gráficos e tabelas da etapa TLS (ECDSA vs ML-DSA).")
    parser.add_argument("pasta", nargs="?", type=Path, default=raiz / "results" / "tls")
    parser.add_argument("--saida", type=Path, default=raiz / "analise" / "tls")
    args = parser.parse_args()

    if (args.pasta / "latency.csv").exists():
        pastas = [args.pasta]
    else:
        pastas = sorted(p for p in args.pasta.glob("run_*") if (p / "latency.csv").exists())
    if not pastas:
        sys.exit(f"Nenhum latency.csv encontrado em {args.pasta}")

    por_run = {p.name: ler_run(p) for p in pastas}
    for nome, d in por_run.items():
        analisar(d, args.saida / nome, nome)
    if len(por_run) > 1:
        destino = args.saida / "consolidado"
        analisar(juntar(por_run.values()), destino, f"consolidado ({len(por_run)} execuções)")
        tabela_reprodutibilidade(por_run, destino)


if __name__ == "__main__":
    main()
