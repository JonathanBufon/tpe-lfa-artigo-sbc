# TPE – Linguagens Formais e Autômatos

**Reconhecimento de Endereços IP e Detecção de Anomalias em Registros de Autenticação por Gramáticas Regulares e Autômatos Finitos**

Jonathan Bufon – Ciência da Computação, Unochapecó (2026)

| Caminho | Conteúdo |
|---|---|
| `TPE_LFA_Artigo_SBC_Entrega_Final.pdf` | PDF final entregue (modelo SBC) |
| `conteudo.txt` | Texto extraído do PDF final |
| `fonte/` | Fonte LaTeX do artigo (`artigo.tex`, `referencias.bib`) com o estilo SBC |
| `codigo/` | Programas em C citados no artigo (`classifica_ips.c`, `analise_logins.c`), dados sintéticos e testes (`make test`) |
| `modelo-sbc/` | Modelo oficial da SBC (LaTeX, Word, ODT e PDF de instruções) |

## Compilar

```sh
cd fonte
pdflatex artigo && bibtex artigo && pdflatex artigo && pdflatex artigo
```

`compilar.sh` faz o mesmo em um servidor remoto com a imagem Docker `texlive/texlive:latest-medium`
(requer o pacote `titlesec`).
