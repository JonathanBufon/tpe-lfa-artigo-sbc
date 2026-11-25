#!/usr/bin/env bash
# Compila artigo.tex no ai-server (TeX Live em Docker) e traz o PDF de volta.
set -euo pipefail
cd "$(dirname "$0")"
ssh ai-server 'rm -rf ~/tmp/tpe-sbc && mkdir -p ~/tmp/tpe-sbc'
scp -q artigo.tex referencias.bib sbc-template.sty sbc.bst ai-server:tmp/tpe-sbc/
ssh ai-server 'cd ~/tmp/tpe-sbc && U=$(id -u):$(id -g) && docker run --rm -v $PWD:/w -w /w texlive/texlive:latest-medium sh -c "tlmgr install titlesec >/dev/null 2>&1; pdflatex -interaction=nonstopmode artigo >/dev/null; bibtex artigo >/dev/null; pdflatex -interaction=nonstopmode artigo >/dev/null; pdflatex -interaction=nonstopmode artigo; chown -R $U /w" | grep -E "^!|Overfull|undefined|Output written" || true'
scp -q ai-server:tmp/tpe-sbc/artigo.pdf .
