"""Análise dos resultados do benchmark ECDSA P-384 vs ML-DSA-65.

Lê os results.csv gerados pelo benchmark (uma pasta run_* por execução) e gera:

Gráficos (PNG 300 dpi + PDF):
  fig1_ops_por_segundo  barras com média, IC 95% e os pontos das amostras
  fig2_ordem_amostras   ops/s por número da amostra, marcador por posição
                        (evidência de que a alternância da ordem funcionou)
  fig3_razao            razão de throughput ML-DSA / ECDSA por operação, com IC 95%

Tabelas (CSV + LaTeX com booktabs):
  tab_estatisticas      n, média, DP, CV, IC 95% e mediana por algoritmo/operação
  tab_razao             razão ML-DSA / ECDSA com IC 95% e interpretação
  tab_tamanhos          tamanho da assinatura e da chave pública
  tab_efeito_posicao    1ª vs 2ª posição (teste t de Welch), apoio à fig2
  tab_reprodutibilidade médias de cada execução lado a lado (só no consolidado)

Método estatístico:
  - IC da média: t de Student com n-1 graus de liberdade.
  - Razão: as amostras são pareadas (na mesma amostra rodam os dois algoritmos,
    em sequência). Para cada amostra calcula-se log(ops_ML-DSA / ops_ECDSA);
    o IC t é feito sobre esses logs e exponenciado. O resultado é a média
    geométrica das razões pareadas, com IC assimétrico.

Uso:
  python analisar_benchmark.py [PASTA] [--saida PASTA_SAIDA]

  PASTA pode ser a pasta results/ (analisa cada run_* e também o consolidado)
  ou uma única pasta run_*. Padrão: ./results ao lado deste script.
"""

import argparse
import csv
import math
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D
from matplotlib.ticker import FuncFormatter
from scipy import stats

OPERACOES = ["keygen", "sign", "verify", "fullcycle"]
ROTULOS_OP = {"keygen": "Geração de chaves", "sign": "Assinatura", "verify": "Verificação",
              "fullcycle": "Ciclo completo"}
ALGORITMOS = ["ECDSA", "ML-DSA"]
ROTULOS_ALG = {"ECDSA": "ECDSA P-384", "ML-DSA": "ML-DSA-65"}
CORES = {"ECDSA": "#1f77b4", "ML-DSA": "#d62728"}
NIVEL = 0.95

plt.rcParams.update({
    "font.size": 10,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "savefig.bbox": "tight",
})


# ---------------------------------------------------------------- utilidades

def br(x, casas=1):
    """Formata número no padrão brasileiro: 6.120,5"""
    s = f"{x:,.{casas}f}"
    return s.replace(",", "X").replace(".", ",").replace("X", ".")


def formatador_eixo(casas=0):
    return FuncFormatter(lambda v, _: br(v, casas))


def ler_csv(caminho):
    linhas = []
    with open(caminho, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            linhas.append({
                "run": r["run_id"],
                "amostra": int(r["sample"]),
                "posicao": int(r["position"]),
                "algoritmo": r["algorithm"],
                "variante": r["variant"],
                "operacao": r["operation"],
                "erros": int(r["errors"]),
                "ops": float(r["ops_per_sec"]),
                "assinatura": float(r["signature_bytes_avg"]),
                "chave_publica": int(r["public_key_bytes"]),
            })
    return linhas


def valores(linhas, alg, op):
    return np.array([r["ops"] for r in linhas if r["algoritmo"] == alg and r["operacao"] == op])


def intervalo_t(x):
    x = np.asarray(x, dtype=float)
    n = len(x)
    media = x.mean()
    dp = x.std(ddof=1)
    meia = stats.t.ppf(0.5 + NIVEL / 2, n - 1) * dp / math.sqrt(n)
    return media, dp, media - meia, media + meia


def resumo(x):
    media, dp, inf, sup = intervalo_t(x)
    return {"n": len(x), "media": media, "dp": dp, "cv": 100 * dp / media,
            "ic_inf": inf, "ic_sup": sup, "mediana": float(np.median(x))}


def razao_pareada(linhas, op):
    pares = {}
    for r in linhas:
        if r["operacao"] == op:
            pares.setdefault((r["run"], r["amostra"]), {})[r["algoritmo"]] = r["ops"]
    logs = [math.log(p["ML-DSA"] / p["ECDSA"]) for p in pares.values() if len(p) == 2]
    media, _, inf, sup = intervalo_t(logs)
    return {"n": len(logs), "razao": math.exp(media), "ic_inf": math.exp(inf), "ic_sup": math.exp(sup)}


def interpretacao(razao):
    if razao >= 1:
        return f"ML-DSA {br(razao, 2)}× mais rápido"
    return f"ML-DSA {br(1 / razao, 2)}× mais lento"


def escrever_csv(caminho, linhas):
    with open(caminho, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)


def escrever_tex(caminho, cabecalho, linhas, alinhamento, legenda, rotulo, nota=None):
    corpo = "\n".join(" & ".join(l) + r" \\" for l in linhas)
    nota_tex = f"\\\\[2pt]\n\\footnotesize {nota}\n" if nota else ""
    texto = (
        "\\begin{table}[htbp]\n\\centering\n"
        f"\\caption{{{legenda}}}\n\\label{{{rotulo}}}\n"
        f"\\begin{{tabular}}{{{alinhamento}}}\n\\toprule\n"
        f"{' & '.join(cabecalho)} \\\\\n\\midrule\n{corpo}\n\\bottomrule\n"
        f"\\end{{tabular}}\n{nota_tex}\\end{{table}}\n"
    )
    caminho.write_text(texto, encoding="utf-8")


def salvar_figura(fig, destino, nome):
    for ext in ("png", "pdf"):
        fig.savefig(destino / f"{nome}.{ext}", dpi=300)
    plt.close(fig)


# ------------------------------------------------------------------ gráficos

def grafico_barras(linhas, est, destino):
    fig, ax = plt.subplots(figsize=(9, 5))
    largura = 0.38
    rng = np.random.default_rng(0)
    base = np.arange(len(OPERACOES))

    for i, alg in enumerate(ALGORITMOS):
        xs = base + (i - 0.5) * largura
        medias = [est[alg, op]["media"] for op in OPERACOES]
        # Sem barra de erro: o IC (±0,3% da média) seria invisível nesta escala;
        # os pontos das amostras já mostram a dispersão.
        ax.bar(xs, medias, largura, color=CORES[alg], alpha=0.75, label=ROTULOS_ALG[alg])
        for x, op, m in zip(xs, OPERACOES, medias):
            v = valores(linhas, alg, op)
            jitter = rng.uniform(-largura * 0.28, largura * 0.28, len(v))
            ax.scatter(x + jitter, v, s=9, color="black", alpha=0.4, linewidths=0, zorder=3)
            ax.annotate(br(m, 0), (x, v.max()), xytext=(0, 4), textcoords="offset points",
                        ha="center", va="bottom", fontsize=8)

    ax.set_xticks(base, [ROTULOS_OP[op] for op in OPERACOES])
    ax.set_ylabel("Operações por segundo (op/s)")
    ax.yaxis.set_major_formatter(formatador_eixo())
    ax.legend(frameon=False)
    # Sem título interno: pela ABNT, o título fica só na legenda (\caption) do LaTeX.
    salvar_figura(fig, destino, "fig1_ops_por_segundo")


def grafico_ordem(linhas, est, destino):
    fig, axes = plt.subplots(2, 4, figsize=(15, 6.5), sharex=True)
    # Fronteiras entre execuções (só aparecem no consolidado)
    runs = sorted({r["run"] for r in linhas})
    fronteiras = [max(r["ordem"] for r in linhas if r["run"] == run) + 0.5 for run in runs[:-1]]

    for i, alg in enumerate(ALGORITMOS):
        for j, op in enumerate(OPERACOES):
            ax = axes[i, j]
            for pos, marcador in ((1, "o"), (2, "s")):
                sel = [r for r in linhas if r["algoritmo"] == alg and r["operacao"] == op and r["posicao"] == pos]
                ax.scatter([r["ordem"] for r in sel], [r["ops"] for r in sel], marker=marcador, s=22,
                           facecolors=CORES[alg] if pos == 1 else "none", edgecolors=CORES[alg], linewidths=1)
            e = est[alg, op]
            ax.axhline(e["media"], color="gray", ls="--", lw=0.8)
            for b in fronteiras:
                ax.axvline(b, color="gray", ls=":", lw=0.8)
            ax.set_title(f"{ROTULOS_ALG[alg]} · {ROTULOS_OP[op]}", fontsize=9)
            ax.text(0.98, 0.04, f"CV = {br(e['cv'], 2)}%", transform=ax.transAxes,
                    ha="right", va="bottom", fontsize=8, color="dimgray")
            ax.yaxis.set_major_formatter(formatador_eixo())
            if i == 1:
                ax.set_xlabel("Número da amostra")
            if j == 0:
                ax.set_ylabel("op/s")

    legenda = [
        Line2D([], [], marker="o", ls="", color="dimgray", label="1ª posição na amostra"),
        Line2D([], [], marker="s", ls="", markerfacecolor="none", color="dimgray", label="2ª posição na amostra"),
        Line2D([], [], ls="--", color="gray", label="média"),
    ]
    fig.legend(handles=legenda, loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    salvar_figura(fig, destino, "fig2_ordem_amostras")


def grafico_razao(razoes, destino):
    fig, ax = plt.subplots(figsize=(8, 3.8))
    ys = np.arange(len(OPERACOES))[::-1]

    for y, op in zip(ys, OPERACOES):
        r = razoes[op]
        ax.errorbar(r["razao"], y, xerr=[[r["razao"] - r["ic_inf"]], [r["ic_sup"] - r["razao"]]],
                    fmt="o", color="black", capsize=5, ms=6)
        ax.annotate(f"{br(r['razao'], 3)}  ({interpretacao(r['razao'])})", (r["ic_sup"], y),
                    xytext=(10, 0), textcoords="offset points", va="center", fontsize=9)

    ax.axvline(1, color="gray", ls="--", lw=1)
    ax.set_yticks(ys, [ROTULOS_OP[op] for op in OPERACOES])
    ax.set_xlim(0, max(r["ic_sup"] for r in razoes.values()) * 1.75)
    ax.set_ylim(-0.7, len(OPERACOES) - 0.3)
    ax.xaxis.set_major_formatter(formatador_eixo(1))
    ax.set_xlabel("Razão de vazão ML-DSA-65 / ECDSA P-384")
    ax.text(0.98, -0.6, "← ECDSA mais rápido  |  ML-DSA mais rápido →", ha="right", fontsize=8,
            color="dimgray", transform=ax.get_yaxis_transform())
    salvar_figura(fig, destino, "fig3_razao")


# ------------------------------------------------------------------- tabelas

def tabela_estatisticas(est, razoes, destino):
    linhas_csv, linhas_tex = [], []
    for alg in ALGORITMOS:
        for op in OPERACOES:
            e = est[alg, op]
            linhas_csv.append({"algoritmo": ROTULOS_ALG[alg], "operacao": op, "n": e["n"],
                               "media_ops_s": round(e["media"], 3), "dp": round(e["dp"], 3),
                               "cv_pct": round(e["cv"], 3), "ic95_inf": round(e["ic_inf"], 3),
                               "ic95_sup": round(e["ic_sup"], 3), "mediana": round(e["mediana"], 3)})
            linhas_tex.append([ROTULOS_ALG[alg], ROTULOS_OP[op], str(e["n"]), br(e["media"]), br(e["dp"]),
                               br(e["cv"], 2), f"[{br(e['ic_inf'])}; {br(e['ic_sup'])}]", br(e["mediana"])])
    escrever_csv(destino / "tab_estatisticas.csv", linhas_csv)
    escrever_tex(destino / "tab_estatisticas.tex",
                 ["Algoritmo", "Operação", "$n$", "Média (ops/s)", "DP", "CV (\\%)", "IC 95\\%", "Mediana"],
                 linhas_tex, "llrrrrcr",
                 "Estatísticas descritivas do throughput por algoritmo e operação", "tab:estatisticas",
                 "IC 95\\% calculado pela distribuição $t$ de Student com $n-1$ graus de liberdade.")

    linhas_csv, linhas_tex = [], []
    for op in OPERACOES:
        r = razoes[op]
        linhas_csv.append({"operacao": op, "n_pares": r["n"], "razao_mldsa_ecdsa": round(r["razao"], 4),
                           "ic95_inf": round(r["ic_inf"], 4), "ic95_sup": round(r["ic_sup"], 4),
                           "interpretacao": interpretacao(r["razao"])})
        linhas_tex.append([ROTULOS_OP[op], br(r["razao"], 3), f"[{br(r['ic_inf'], 3)}; {br(r['ic_sup'], 3)}]",
                           interpretacao(r["razao"]).replace("×", "$\\times$")])
    escrever_csv(destino / "tab_razao.csv", linhas_csv)
    escrever_tex(destino / "tab_razao.tex", ["Operação", "Razão", "IC 95\\%", "Interpretação"],
                 linhas_tex, "lrcl", "Razão de throughput ML-DSA-65 / ECDSA P-384", "tab:razao",
                 "Média geométrica das razões pareadas por amostra; IC $t$ sobre o logaritmo das razões.")


def tabela_tamanhos(linhas, destino):
    linhas_csv, linhas_tex = [], []
    for alg in ALGORITMOS:
        sel = [r for r in linhas if r["algoritmo"] == alg]
        assinaturas = np.array([r["assinatura"] for r in sel])
        chaves = {r["chave_publica"] for r in sel}
        chave = max(chaves)
        if len(chaves) > 1:
            print(f"  aviso: {alg} com tamanhos de chave pública diferentes: {sorted(chaves)}")
        variavel = assinaturas.max() - assinaturas.min() > 0.05
        linhas_csv.append({"algoritmo": ROTULOS_ALG[alg], "assinatura_bytes_media": round(assinaturas.mean(), 2),
                           "assinatura_bytes_min": round(assinaturas.min(), 2),
                           "assinatura_bytes_max": round(assinaturas.max(), 2), "chave_publica_bytes": chave})
        if variavel:
            assinatura_tex = br(assinaturas.mean(), 1) + "\\textsuperscript{a}"
        else:
            assinatura_tex = br(assinaturas.mean(), 0)
        linhas_tex.append([ROTULOS_ALG[alg], assinatura_tex, br(chave, 0)])

    ec, ml = linhas_csv
    linhas_tex.append(["Razão ML-DSA / ECDSA",
                       br(ml["assinatura_bytes_media"] / ec["assinatura_bytes_media"], 1) + "$\\times$",
                       br(ml["chave_publica_bytes"] / ec["chave_publica_bytes"], 1) + "$\\times$"])
    escrever_csv(destino / "tab_tamanhos.csv", linhas_csv)
    escrever_tex(destino / "tab_tamanhos.tex", ["Algoritmo", "Assinatura (bytes)", "Chave pública (bytes)"],
                 linhas_tex, "lrr", "Tamanho da assinatura e da chave pública", "tab:tamanhos",
                 "\\textsuperscript{a} Assinatura DER de tamanho variável; valor médio observado.")


def tabela_efeito_posicao(linhas, destino):
    linhas_csv, linhas_tex = [], []
    for alg in ALGORITMOS:
        for op in OPERACOES:
            p1, p2 = (np.array([r["ops"] for r in linhas if r["algoritmo"] == alg and r["operacao"] == op
                                and r["posicao"] == pos]) for pos in (1, 2))
            p = stats.ttest_ind(p1, p2, equal_var=False).pvalue
            dif = 100 * (p2.mean() - p1.mean()) / p1.mean()
            linhas_csv.append({"algoritmo": ROTULOS_ALG[alg], "operacao": op, "n_pos1": len(p1),
                               "n_pos2": len(p2), "media_pos1": round(p1.mean(), 3),
                               "media_pos2": round(p2.mean(), 3), "diferenca_pct": round(dif, 3),
                               "p_welch": round(p, 4)})
            linhas_tex.append([ROTULOS_ALG[alg], ROTULOS_OP[op], br(p1.mean()), br(p2.mean()),
                               br(dif, 2), "$<$0,001" if p < 0.001 else br(p, 3)])
    escrever_csv(destino / "tab_efeito_posicao.csv", linhas_csv)
    escrever_tex(destino / "tab_efeito_posicao.tex",
                 ["Algoritmo", "Operação", "1ª posição", "2ª posição", "Dif. (\\%)", "$p$ (Welch)"],
                 linhas_tex, "llrrrr", "Throughput médio (ops/s) conforme a posição do algoritmo na amostra",
                 "tab:posicao", "Diferença relativa da 2ª em relação à 1ª posição; teste $t$ de Welch bilateral.")


def tabela_reprodutibilidade(por_run, destino):
    runs = list(por_run)
    linhas_csv, linhas_tex = [], []
    for alg in ALGORITMOS:
        for op in OPERACOES:
            medias = [valores(por_run[run], alg, op).mean() for run in runs]
            variacao = 100 * (max(medias) - min(medias)) / np.mean(medias)
            linha = {"algoritmo": ROTULOS_ALG[alg], "operacao": op}
            linha.update({run: round(m, 3) for run, m in zip(runs, medias)})
            linha["variacao_pct"] = round(variacao, 3)
            linhas_csv.append(linha)
            linhas_tex.append([ROTULOS_ALG[alg], ROTULOS_OP[op], *(br(m) for m in medias), br(variacao, 2)])
    escrever_csv(destino / "tab_reprodutibilidade.csv", linhas_csv)
    escrever_tex(destino / "tab_reprodutibilidade.tex",
                 ["Algoritmo", "Operação", *(f"Execução {i + 1}" for i in range(len(runs))), "Variação (\\%)"],
                 linhas_tex, "ll" + "r" * (len(runs) + 1),
                 "Throughput médio (ops/s) em cada execução independente", "tab:reprodutibilidade",
                 "Variação = (máx $-$ mín) / média das execuções. Execuções: " + ", ".join(runs).replace("_", "\\_") + ".")


# --------------------------------------------------------------------- fluxo

def analisar(linhas, destino, titulo):
    destino.mkdir(parents=True, exist_ok=True)
    print(f"\n== {titulo} -> {destino}")

    com_erro = [r for r in linhas if r["erros"]]
    if com_erro:
        print(f"  aviso: {len(com_erro)} medições com erros > 0")

    est = {(alg, op): resumo(valores(linhas, alg, op)) for alg in ALGORITMOS for op in OPERACOES}
    razoes = {op: razao_pareada(linhas, op) for op in OPERACOES}

    grafico_barras(linhas, est, destino)
    grafico_ordem(linhas, est, destino)
    grafico_razao(razoes, destino)
    tabela_estatisticas(est, razoes, destino)
    tabela_tamanhos(linhas, destino)
    tabela_efeito_posicao(linhas, destino)

    print(f"  {'algoritmo':<12}{'operação':<11}{'n':>4}{'média':>11}{'DP':>9}{'IC 95%':>24}")
    for (alg, op), e in est.items():
        ic = f"[{e['ic_inf']:.1f}; {e['ic_sup']:.1f}]"
        print(f"  {ROTULOS_ALG[alg]:<12}{op:<11}{e['n']:>4}{e['media']:>11.1f}{e['dp']:>9.2f}{ic:>24}")
    for op, r in razoes.items():
        print(f"  razão {op:<10} {r['razao']:.3f} [{r['ic_inf']:.3f}; {r['ic_sup']:.3f}]  {interpretacao(r['razao'])}")


def main():
    padrao = Path(__file__).resolve().parent / "results"
    parser = argparse.ArgumentParser(description="Gera gráficos e tabelas do benchmark ECDSA vs ML-DSA.")
    parser.add_argument("pasta", nargs="?", type=Path, default=padrao,
                        help="pasta results/ com várias run_*, ou uma única pasta run_* (padrão: %(default)s)")
    parser.add_argument("--saida", type=Path, default=Path(__file__).resolve().parent / "analise",
                        help="pasta onde salvar gráficos e tabelas (padrão: %(default)s)")
    args = parser.parse_args()

    if (args.pasta / "results.csv").exists():
        pastas = [args.pasta]
    else:
        pastas = sorted(p for p in args.pasta.glob("run_*") if (p / "results.csv").exists())
    if not pastas:
        sys.exit(f"Nenhum results.csv encontrado em {args.pasta}")

    por_run = {}
    deslocamento = 0
    for pasta in pastas:
        linhas = ler_csv(pasta / "results.csv")
        # "ordem" numera as amostras de forma contínua entre execuções, para o consolidado
        for r in linhas:
            r["ordem"] = r["amostra"] + deslocamento
        deslocamento += max(r["amostra"] for r in linhas)
        por_run[pasta.name] = linhas

    for nome, linhas in por_run.items():
        analisar(linhas, args.saida / nome, nome)

    if len(por_run) > 1:
        todas = [r for linhas in por_run.values() for r in linhas]
        destino = args.saida / "consolidado"
        analisar(todas, destino, f"consolidado ({len(por_run)} execuções)")
        tabela_reprodutibilidade(por_run, destino)


if __name__ == "__main__":
    main()
