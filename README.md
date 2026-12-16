# Escudo Instalador 🛡️

Não execute instalador adulterado. Em 16/12/2026 foi divulgado que o
instalador oficial do **Mailbird Next 4.38.2** para Windows foi
adulterado para distribuir malware. A orientação: atualizar para a
**4.39.1** (que traz scanner de remoção), varrer com antivírus, trocar
senhas, encerrar sessões ativas e ativar autenticação multifator.

## O que ele verifica, antes de executar

1. **Versão adulterada conhecida** — Mailbird Next 4.38.2: **CRÍTICO,
   não execute**. Abaixo da corrigida 4.39.1: **ALTO**.
2. **SHA-256** do arquivo contra o hash oficial do fabricante e contra
   lista de bloqueio. Não conferiu = **CRÍTICO**.
3. **Disfarces clássicos**: extensão dupla (`fatura.pdf.exe`),
   crack/keygen no nome.
4. **Origem do download**: fora de HTTPS, domínio punycode (`xn--`,
   imitação visual do site oficial) ou IP direto.

Limite honesto: não é antivírus e não prova que um arquivo é limpo —
ele barra o conhecido ruim e exige a prova (hash oficial) do resto.

## Como usar

```bash
python3 escudo_instalador.py ~/Downloads/Mailbird-4.38.2.exe
python3 escudo_instalador.py instalador.exe --hash-esperado <sha256-oficial>
python3 escudo_instalador.py --produto mailbird --versao 4.38.2
python3 testar_100.py   # teste de prova: 100/100
```

Inclui a **Mosca de Segurança** (`mosca_seguranca.py`), vigia discreta
de integridade SHA-256 dos arquivos do programa.

## Aberto para estudantes e universidades 🎓

Projeto aberto para estudantes e universidades estudarem, usarem e
melhorarem. Licença MIT.
