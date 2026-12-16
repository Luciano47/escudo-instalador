#!/usr/bin/env python3
"""Teste de prova do Escudo Instalador: 100 verificações."""
import hashlib
import tempfile
from pathlib import Path

import escudo_instalador as ei
import mosca_seguranca as mosca

total = passou = 0


def confere(cond, rotulo):
    global total, passou
    total += 1
    if cond:
        passou += 1
    else:
        print(f"FALHOU: {rotulo}")


# 1-20: versão adulterada conhecida e corrigida
for nome in ("Mailbird-4.38.2.exe", "mailbird_next_4.38.2.msi",
             "MAILBIRD 4.38.2.exe"):
    r, m, a = ei.avaliar(nome=nome)
    confere(r == "CRITICO", f"adulterado pelo nome {nome}")
    confere("NÃO EXECUTE" in a, "ação crítica manda não executar")
r, _, _ = ei.avaliar(produto="mailbird", versao="4.38.2")
confere(r == "CRITICO", "adulterado por produto+versão")
for v in ("4.38.1", "4.38.0", "4.37.9", "4.0.0", "3.9.9"):
    r, _, _ = ei.avaliar(produto="mailbird", versao=v, hash_esperado="ab",
                         sha256="ab")
    confere(r == "ALTO", f"abaixo da corrigida {v}")
for v in ("4.39.1", "4.39.2", "4.40.0", "5.0.0"):
    r, _, _ = ei.avaliar(produto="mailbird", versao=v, hash_esperado="ab",
                         sha256="ab")
    confere(r == "BAIXO", f"versão corrigida ok {v}")
confere(ei.versao_tupla("4.39.1") > ei.versao_tupla("4.38.2"), "ordem versão")
confere(ei.versao_tupla("") == (), "versão vazia")
confere(ei.versao_tupla("v2.0") == (2, 0), "versão com v")

# 21-40: hash esperado / bloqueio
bom = hashlib.sha256(b"instalador").hexdigest()
ruim = hashlib.sha256(b"malware").hexdigest()
r, m, _ = ei.avaliar(nome="app.exe", sha256=bom, hash_esperado=bom)
confere(r == "BAIXO", "hash confere")
confere(any("confere" in x for x in m), "motivo hash confere")
r, _, _ = ei.avaliar(nome="app.exe", sha256=ruim, hash_esperado=bom)
confere(r == "CRITICO", "hash não confere bloqueia")
r, _, _ = ei.avaliar(nome="app.exe", sha256=ruim.upper(),
                     hash_esperado=bom)
confere(r == "CRITICO", "hash maiúsculo comparado")
r, _, _ = ei.avaliar(nome="app.exe", sha256=bom.upper(),
                     hash_esperado=bom)
confere(r == "BAIXO", "hash maiúsculo igual confere")
r, _, _ = ei.avaliar(nome="app.exe", sha256=ruim,
                     hashes_bloqueados=[ruim])
confere(r == "CRITICO", "hash na lista de bloqueio")
r, _, _ = ei.avaliar(nome="app.exe", sha256=bom,
                     hashes_bloqueados=[ruim], hash_esperado=bom)
confere(r == "BAIXO", "hash bom fora da lista")
for ext in (".exe", ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".sh",
            ".bat", ".ps1", ".scr"):
    r, _, _ = ei.avaliar(nome=f"programa{ext}")
    confere(r == "MEDIO", f"executável sem hash {ext}")
r, _, _ = ei.avaliar(nome="leia-me.txt")
confere(r == "BAIXO", "txt sem sinal")
r, _, _ = ei.avaliar(nome="foto.png")
confere(r == "BAIXO", "png sem sinal")
r, _, _ = ei.avaliar()
confere(r == "BAIXO", "vazio sem sinal")

# 41-65: disfarces e crack
for nome in ("fatura.pdf.exe", "boleto.doc.scr", "nota.xls.bat",
             "foto.jpg.exe", "contrato.docx.msi", "lista.txt.ps1",
             "arquivo.zip.exe", "planilha.xlsx.cmd"):
    r, _, _ = ei.avaliar(nome=nome)
    confere(r == "ALTO", f"extensão dupla {nome}")
for nome in ("programa-crack.exe", "keygen.exe", "ativador-windows.exe",
             "serial-office.msi", "patch-gratis.exe"):
    r, _, _ = ei.avaliar(nome=nome)
    confere(r == "ALTO", f"crack/keygen {nome}")
r, _, _ = ei.avaliar(nome="instalador-oficial.exe", hash_esperado=bom,
                     sha256=bom)
confere(r == "BAIXO", "oficial com hash ok")
for nome in ("app.tar.gz", "dados.csv", "manual.pdf", "foto.jpeg",
             "musica.mp3", "video.mp4", "planilha.ods", "texto.md",
             "backup.zip", "imagem.svg", "audio.wav", "doc.odt"):
    r, _, _ = ei.avaliar(nome=nome)
    confere(r == "BAIXO", f"arquivo comum {nome}")

# 66-85: origem do download
for url, esperado in (
        ("http://exemplo.com/app.exe", "ALTO"),
        ("ftp://exemplo.com/app.exe", "ALTO"),
        ("https://xn--mailbird-9ua.com/app.exe", "ALTO"),
        ("https://download.xn--exemplo.com/app.exe", "ALTO"),
        ("https://185.10.20.30/app.exe", "ALTO"),
        ("http://185.10.20.30/app.exe", "ALTO")):
    r, _, _ = ei.avaliar(nome="app.exe", origem=url, hash_esperado=bom,
                         sha256=bom)
    confere(r == esperado, f"origem suspeita {url}")
r, _, _ = ei.avaliar(nome="app.exe", origem="https://www.getmailbird.com/",
                     hash_esperado=bom, sha256=bom)
confere(r == "BAIXO", "origem https oficial com hash")
r, m, _ = ei.avaliar(nome="Mailbird-4.38.2.exe",
                     origem="http://185.1.1.1/x.exe")
confere(r == "CRITICO" and len(m) >= 3, "sinais somam motivos")
for v in ("4.39.1", "4.39.10", "4.100.0", "10.0.0"):
    confere(ei.versao_tupla(v) >= ei.versao_tupla("4.39.1"),
            f"versão >= corrigida {v}")
for v in ("4.39.0", "4.38.99", "4.3.9", "0.0.1"):
    confere(ei.versao_tupla(v) < ei.versao_tupla("4.39.1"),
            f"versão < corrigida {v}")
confere(ei.ADULTERADOS["mailbird"][1] == "4.39.1", "corrigida registrada")
confere("4.38.2" in ei.ADULTERADOS["mailbird"][0], "adulterada registrada")
r, _, a = ei.avaliar(nome="app.pdf.exe")
confere("site oficial" in a, "ação alto manda site oficial")

# 86-100: arquivo real, CLI e Mosca
with tempfile.TemporaryDirectory() as tmp:
    arq = Path(tmp) / "Mailbird-4.38.2.exe"
    arq.write_bytes(b"conteudo de teste")
    confere(ei.sha256_arquivo(arq) ==
            hashlib.sha256(b"conteudo de teste").hexdigest(),
            "sha256 do arquivo real")
    confere(ei.main([str(arq)]) == 1, "CLI bloqueia adulterado (rc=1)")
    bom_arq = Path(tmp) / "leia-me.txt"
    bom_arq.write_bytes(b"oi")
    confere(ei.main([str(bom_arq)]) == 0, "CLI libera arquivo comum")
    confere(ei.main([str(Path(tmp) / "nao-existe.exe")]) == 2,
            "CLI arquivo ausente rc=2")
    confere(ei.main(["--produto", "mailbird", "--versao", "4.38.2"]) == 1,
            "CLI por produto+versão bloqueia")
    registro = mosca.registrar([arq, bom_arq])
    confere(mosca.vigiar(registro) == [], "Mosca: íntegro")
    arq.write_bytes(b"alterado")
    confere(str(arq) in mosca.vigiar(registro), "Mosca: pega alteração")
    bom_arq.unlink()
    confere(str(bom_arq) in mosca.vigiar(registro), "Mosca: pega sumiço")
    confere(len(registro) == 2, "Mosca registrou 2")
    confere(all(len(h) == 64 for h in registro.values()),
            "Mosca hashes SHA-256")
aqui = Path(__file__).parent
for nome in ("escudo_instalador.py", "mosca_seguranca.py", "LICENSE",
             "README.md"):
    confere((aqui / nome).exists(), f"arquivo do projeto {nome}")
confere("MIT" in (aqui / "LICENSE").read_text(), "licença MIT presente")
confere("estudantes e universidades" in
        (aqui / "README.md").read_text().lower(),
        "README aberto a estudantes")

print(f"\n{passou}/{total} testes passaram")
assert total == 100, f"total deveria ser 100, foi {total}"
assert passou == total, "nem todos passaram"
print("ESCUDO INSTALADOR APROVADO 100/100 ✅")
