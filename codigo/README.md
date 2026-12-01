# Códigos em C do artigo

Protótipos citados nas Seções 4.1, 5 e 6 do artigo. Padrão C11, sem dependências além da libc POSIX.

| Arquivo | Função |
|---|---|
| `classifica_ips.c` | Reconhecedores finitos IPv4 `q4(i,d,v)` e IPv6 `q6(g,d,c,t)` com sumidouro, e ordenação numérica por versão. A opção `--geo` (geolocalização externa via `curl`) fica desativada por padrão. |
| `analise_logins.c` | Lê o CSV de logins, consulta o histórico anterior (primeira ocorrência e frequência do IP na conta e no sistema), extrai os sinais `N`, `B`, `T`, `G` e percorre o AFD mínimo `q0`/`q1`/`q2` (Listagem 1). O IP é validado com `inet_pton` e normalizado com `inet_ntop`. |
| `testes/casos_ips.txt` | Os 28 casos sintéticos de IP. |
| `testes/oraculo_ips.tsv` | As saídas esperadas, geradas pela biblioteca `ipaddress` do Python (`testes/gerar_oraculo.py`). |
| `testes/logins_sinteticos.csv` | Os 14 registros sintéticos das contas fictícias `alice` e `bob`. |
| `testes/esperado_logins.txt` | A saída esperada da análise (Tabela 2). |

## Compilar e testar

```sh
make            # gera build/classifica_ips e build/analise_logins
make test       # compara as saídas com o oráculo e com a Tabela 2
make oraculo    # regenera testes/oraculo_ips.tsv (requer python3)
```

Sem `make`:

```sh
cc -std=c11 -Wall -Wextra -pedantic -o classifica_ips classifica_ips.c
cc -std=c11 -Wall -Wextra -pedantic -o analise_logins analise_logins.c
```

## Uso

```sh
./build/classifica_ips testes/casos_ips.txt             # classificação + listas ordenadas
./build/classifica_ips --classificar testes/casos_ips.txt  # só "entrada<TAB>CLASSE"
./build/analise_logins testes/logins_sinteticos.csv
```

Formato do CSV (separador `;`, em ordem cronológica, nenhum campo pode conter `;`):

```
user_id;login_at;ip_address;user_agent;region;status
alice;2026-11-02T08:10:00;198.51.100.10;Mozilla/5.0 (X11 Linux x86_64) Firefox/133.0;Regiao-A;sucesso
```

Parâmetros didáticos (em `analise_logins.c`): quatro faixas horárias de 6 h e no mínimo
3 logins válidos anteriores para a conta receber um estado de risco.

## Resultado esperado

- `classifica_ips`: 28 casos sem divergência do oráculo.
- `analise_logins`: 6 com histórico insuficiente, 3 de risco baixo (q0), 2 de risco médio (q1),
  2 de risco alto (q2) e 1 entrada ignorada (IP inválido `300.10.0.1`). Inclui `alice` com
  `203.0.113.44` → `NBTG` → q2, `bob` → `B` → q1 e `bob` → `TG` → q2.

Todos os dados são sintéticos: os endereços pertencem às faixas de documentação (RFC 5737 e RFC 3849).
