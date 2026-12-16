#!/usr/bin/env python3
"""Mosca de Segurança — vigia discreta de integridade (SHA-256).

Registra a impressão digital dos arquivos do programa e bloqueia
(avisa e retorna falso) se qualquer um for alterado sem autorização.
"""
import hashlib
from pathlib import Path


def impressao(caminho):
    return hashlib.sha256(Path(caminho).read_bytes()).hexdigest()


def registrar(caminhos):
    return {str(c): impressao(c) for c in caminhos if Path(c).exists()}


def vigiar(registro):
    """Retorna lista de arquivos alterados/sumidos; vazia = tudo íntegro."""
    alterados = []
    for caminho, esperado in registro.items():
        if not Path(caminho).exists() or impressao(caminho) != esperado:
            alterados.append(caminho)
    return alterados
