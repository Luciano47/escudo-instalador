#!/usr/bin/env python3
"""Escudo Instalador — não execute instalador adulterado.

Motivo (16/12/2026): o instalador oficial do Mailbird Next 4.38.2 para
Windows foi adulterado para distribuir malware; a orientação é atualizar
para a 4.39.1 (com scanner de remoção), varrer com antivírus, trocar
senhas, encerrar sessões e ativar autenticação multifator.

Este escudo, antes de você executar qualquer instalador:
1. Bloqueia versão conhecida adulterada (Mailbird Next 4.38.2).
2. Alerta versão abaixo da corrigida (Mailbird < 4.39.1).
3. Confere o SHA-256 contra o hash oficial esperado e lista de bloqueio.
4. Pega armadilhas clássicas: extensão dupla (fatura.pdf.exe),
   crack/keygen no nome, download por HTTP, domínio com punycode
   (xn--, imitação visual) ou IP no lugar do site oficial.

Limite honesto: ele não é antivírus e não prova que um arquivo é limpo;
ele barra o conhecido ruim e exige a prova (hash oficial) do resto.
A Mosca de Segurança vigia a integridade dos arquivos deste programa.
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

# produto -> (versões adulteradas conhecidas, primeira versão corrigida)
ADULTERADOS = {
    "mailbird": ({"4.38.2"}, "4.39.1"),
}
EXT_EXECUTAVEL = {".exe", ".msi", ".dmg", ".pkg", ".deb", ".rpm",
                  ".appimage", ".sh", ".bat", ".cmd", ".ps1", ".scr", ".com"}
EXT_DISFARCE = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png",
                ".txt", ".zip"}
PALAVRAS_RISCO = ("crack", "keygen", "serial", "ativador", "patch-gratis")


def versao_tupla(v):
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(n) for n in nums) if nums else ()


def sha256_arquivo(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(65536), b""):
            h.update(bloco)
    return h.hexdigest()


def avaliar(nome="", produto="", versao="", sha256="", hash_esperado="",
            hashes_bloqueados=(), origem=""):
    """Retorna (risco, motivos, acao). risco: CRITICO/ALTO/MEDIO/BAIXO."""
    motivos = []
    nivel = 0  # 0 baixo, 1 medio, 2 alto, 3 critico
    nome_b = Path(str(nome)).name.lower()
    prod = str(produto).lower().strip()
    if not prod and "mailbird" in nome_b:
        prod = "mailbird"
    if not versao:
        m = re.search(r"(\d+\.\d+\.\d+)", nome_b)
        versao = m.group(1) if m else ""

    if prod in ADULTERADOS:
        ruins, corrigida = ADULTERADOS[prod]
        if versao in ruins:
            nivel = 3
            motivos.append(
                f"{prod} {versao}: versão com instalador adulterado "
                "conhecido (malware)")
        elif versao and versao_tupla(versao) < versao_tupla(corrigida):
            nivel = max(nivel, 2)
            motivos.append(
                f"{prod} {versao}: abaixo da versão corrigida {corrigida}")

    sha = str(sha256).lower().strip()
    if sha and sha in {h.lower() for h in hashes_bloqueados}:
        nivel = 3
        motivos.append("SHA-256 está na lista de bloqueio")
    if hash_esperado:
        if sha and sha == str(hash_esperado).lower().strip():
            motivos.append("SHA-256 confere com o hash oficial esperado")
        elif sha:
            nivel = 3
            motivos.append("SHA-256 NÃO confere com o oficial: arquivo "
                           "alterado ou de outra origem")

    partes = nome_b.split(".")
    if len(partes) >= 3 and f".{partes[-2]}" in EXT_DISFARCE \
            and f".{partes[-1]}" in EXT_EXECUTAVEL:
        nivel = max(nivel, 2)
        motivos.append(f"extensão dupla de disfarce: {nome_b}")
    if any(p in nome_b for p in PALAVRAS_RISCO):
        nivel = max(nivel, 2)
        motivos.append("nome sugere crack/keygen: fonte clássica de malware")
    ext = Path(nome_b).suffix
    if ext in EXT_EXECUTAVEL and not hash_esperado:
        nivel = max(nivel, 1)
        motivos.append("executável sem hash oficial conferido")

    if origem:
        u = urlparse(origem)
        host = (u.hostname or "").lower()
        if u.scheme != "https":
            nivel = max(nivel, 2)
            motivos.append("download fora de HTTPS")
        if host.startswith("xn--") or ".xn--" in host:
            nivel = max(nivel, 2)
            motivos.append("domínio punycode (xn--): possível imitação "
                           "visual do site oficial")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            nivel = max(nivel, 2)
            motivos.append("download direto de IP, não do site oficial")

    risco = ["BAIXO", "MEDIO", "ALTO", "CRITICO"][nivel]
    acao = {
        "CRITICO": "NÃO EXECUTE. Apague o arquivo, baixe a versão "
                   "corrigida do site oficial, varra com antivírus, "
                   "troque senhas, encerre sessões e ative MFA.",
        "ALTO": "Não execute ainda: baixe do site oficial e confira "
                "o SHA-256 publicado pelo fabricante.",
        "MEDIO": "Confira o SHA-256 oficial antes de executar.",
        "BAIXO": "Sem sinal conhecido; ainda assim, execute só o que "
                 "veio do site oficial.",
    }[risco]
    return risco, motivos, acao


def main(argv=None):
    p = argparse.ArgumentParser(description="Escudo Instalador")
    p.add_argument("arquivo", nargs="?", help="instalador a verificar")
    p.add_argument("--produto", default="")
    p.add_argument("--versao", default="")
    p.add_argument("--origem", default="", help="URL de onde baixou")
    p.add_argument("--hash-esperado", default="",
                   help="SHA-256 oficial publicado pelo fabricante")
    a = p.parse_args(argv)
    nome, sha = "", ""
    if a.arquivo:
        caminho = Path(a.arquivo)
        if not caminho.exists():
            print(f"Arquivo não encontrado: {a.arquivo}")
            return 2
        nome, sha = caminho.name, sha256_arquivo(caminho)
        print(f"Arquivo: {nome}\nSHA-256: {sha}")
    risco, motivos, acao = avaliar(
        nome=nome, produto=a.produto, versao=a.versao, sha256=sha,
        hash_esperado=a.hash_esperado, origem=a.origem)
    print(f"Risco: {risco}")
    for m in motivos:
        print(f" - {m}")
    print(f"Ação: {acao}")
    return 1 if risco in ("CRITICO", "ALTO") else 0


if __name__ == "__main__":
    sys.exit(main())
