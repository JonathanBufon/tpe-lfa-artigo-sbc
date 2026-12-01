CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -pedantic -O2
BUILD   := build

all: $(BUILD)/classifica_ips $(BUILD)/analise_logins

$(BUILD)/%: %.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD):
	mkdir -p $(BUILD)

# Regenera o oraculo de IP com a biblioteca ipaddress do Python.
oraculo:
	python3 -I testes/gerar_oraculo.py testes/casos_ips.txt > testes/oraculo_ips.tsv

test: all
	@$(BUILD)/classifica_ips --classificar testes/casos_ips.txt > $(BUILD)/saida_ips.tsv
	@diff -u testes/oraculo_ips.tsv $(BUILD)/saida_ips.tsv \
	  && echo "IPs: $$(wc -l < testes/oraculo_ips.tsv) casos sem divergencia do oraculo"
	@$(BUILD)/analise_logins testes/logins_sinteticos.csv > $(BUILD)/saida_logins.txt
	@diff -u testes/esperado_logins.txt $(BUILD)/saida_logins.txt \
	  && echo "Logins: saida identica a esperada" && tail -n 6 $(BUILD)/saida_logins.txt

clean:
	rm -rf $(BUILD)

.PHONY: all oraculo test clean
