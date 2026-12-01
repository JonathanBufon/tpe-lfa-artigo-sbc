"""Gera o oraculo dos casos de IP com a biblioteca padrao ipaddress.

Uso: python3 -I gerar_oraculo.py casos_ips.txt > oraculo_ips.tsv

Fica fora do recorte do artigo (classificado como INVALIDO): notacao mista
IPv4/IPv6, CIDR e identificador de zona.
"""
import ipaddress
import sys


def classe(s: str) -> str:
    if "/" in s or "%" in s or (":" in s and "." in s):
        return "INVALIDO"
    try:
        ipaddress.IPv4Address(s)
        return "IPV4"
    except ValueError:
        pass
    try:
        ipaddress.IPv6Address(s)
        return "IPV6"
    except ValueError:
        return "INVALIDO"


with open(sys.argv[1], encoding="utf-8") as f:
    for linha in f:
        s = linha.strip()
        if s and not s.startswith("#"):
            print(f"{s}\t{classe(s)}")
