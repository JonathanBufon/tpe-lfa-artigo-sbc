/*
 * analise_logins.c - Deteccao de anomalias em registros de autenticacao
 * com um AFD minimo de tres estados (Secoes 4.2 a 4.4 e 5.1 do artigo).
 *
 * TPE de Linguagens Formais e Automatos - Unochapeco (2026).
 *
 * Entrada: arquivo delimitado por ponto e virgula, em ordem cronologica,
 * com cabecalho opcional:
 *
 *   user_id;login_at;ip_address;user_agent;region;status
 *
 *   login_at  AAAA-MM-DDTHH:MM:SS (horario de referencia do usuario)
 *   region    rotulo de regiao aproximada (pode ficar vazio)
 *   status    "sucesso" ou "falha"
 *
 * Para cada login bem-sucedido, consulta apenas os eventos ANTERIORES da
 * mesma conta e emite, no maximo uma vez cada e nesta ordem, os sinais:
 *   N  IP ainda nao observado na conta
 *   B  navegador (user-agent) ainda nao observado na conta
 *   T  faixa horaria (4 faixas de 6 h) ainda nao observada na conta
 *   G  regiao ainda nao observada na conta (quando informada)
 * A cadeia de sinais e lida pelo AFD M_R = ({q0,q1,q2}, {N,B,T,G}, delta,
 * q0, {q2}); q0/q1/q2 correspondem a risco baixo/medio/alto. Contas com
 * menos de HISTORICO_MINIMO logins validos anteriores recebem
 * "historico insuficiente" antes da execucao do AFD.
 *
 * O IP e verificado com inet_pton e normalizado com inet_ntop, para que
 * grafias equivalentes de IPv6 sejam tratadas como o mesmo endereco.
 * O historico so e atualizado depois de computado o risco do evento.
 *
 * Uso:  analise_logins [arquivo.csv]     (sem arquivo, le da entrada padrao)
 * Compilar: cc -std=c11 -Wall -Wextra -pedantic -o analise_logins analise_logins.c
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define MAX_EVENTOS 10000
#define MAX_LINHA 1024
#define MAX_CAMPO 256
#define NUM_CAMPOS 6
#define HISTORICO_MINIMO 3  /* logins validos anteriores exigidos */
#define HORAS_POR_FAIXA 6   /* 4 faixas: 00-05, 06-11, 12-17, 18-23 */

typedef struct {
    char user[MAX_CAMPO];
    char login_at[32];          /* forma normalizada AAAA-MM-DDTHH:MM:SS */
    int faixa;                  /* 0..3 */
    char ip[INET6_ADDRSTRLEN];  /* forma normalizada por inet_ntop */
    char ua[MAX_CAMPO];
    char regiao[MAX_CAMPO];
} Evento;

/* Historico persistido: somente logins bem-sucedidos e validos. */
static Evento historico[MAX_EVENTOS];
static size_t n_historico;

/* ------------------------------------------------------------------ */
/* AFD minimo de risco (Listagem 1 do artigo)                          */
/* ------------------------------------------------------------------ */

static int afd_step(int state, char signal) {
    if (signal != 'N' && signal != 'B' &&
        signal != 'T' && signal != 'G') return -1;
    if (state == 0) return 1;
    if (state == 1) return 2;
    return 2;
}
/* A pre-etapa emite cada sinal no maximo uma vez. */

/* Percorre a cadeia a partir de q0; devolve o estado final ou -1. */
static int afd_executar(const char *cadeia) {
    int q = 0;
    const char *p;
    for (p = cadeia; *p != '\0'; p++) {
        q = afd_step(q, *p);
        if (q < 0) return -1;
    }
    return q;
}

static int afd_aceita(int estado) { return estado == 2; } /* F_R = {q2} */

static const char *nome_risco(int estado) {
    switch (estado) {
    case 0: return "BAIXO";
    case 1: return "MEDIO";
    case 2: return "ALTO";
    default: return "ERRO";
    }
}

/* ------------------------------------------------------------------ */
/* Leitura e validacao da entrada                                      */
/* ------------------------------------------------------------------ */

static char *aparar(char *s) {
    char *fim;
    while (isspace((unsigned char)*s)) s++;
    fim = s + strlen(s);
    while (fim > s && isspace((unsigned char)fim[-1])) *--fim = '\0';
    return s;
}

/* Divide a linha em ';'. Devolve o numero de campos encontrados. */
static int dividir(char *linha, char *campos[], int max) {
    int n = 0;
    char *p = linha;
    while (n < max) {
        char *sep = strchr(p, ';');
        campos[n++] = aparar(p);
        if (!sep) return n;
        *sep = '\0';
        p = sep + 1;
    }
    return n + 1; /* campos demais */
}

/* Valida e normaliza o IP com a biblioteca do sistema. */
static int normalizar_ip(const char *s, char *out, size_t tam) {
    unsigned char buf[sizeof(struct in6_addr)];
    if (inet_pton(AF_INET, s, buf) == 1)
        return inet_ntop(AF_INET, buf, out, (socklen_t)tam) != NULL;
    if (inet_pton(AF_INET6, s, buf) == 1)
        return inet_ntop(AF_INET6, buf, out, (socklen_t)tam) != NULL;
    return 0;
}

/* Aceita "AAAA-MM-DDTHH:MM:SS" ou com espaco no lugar do T. */
static int ler_instante(const char *s, char *norm, size_t tam, int *hora) {
    int a, me, d, h, mi, se;
    char sep;
    if (sscanf(s, "%4d-%2d-%2d%c%2d:%2d:%2d", &a, &me, &d, &sep, &h, &mi, &se) != 7)
        return 0;
    if ((sep != 'T' && sep != ' ') || me < 1 || me > 12 || d < 1 || d > 31 ||
        h < 0 || h > 23 || mi < 0 || mi > 59 || se < 0 || se > 59)
        return 0;
    snprintf(norm, tam, "%04d-%02d-%02dT%02d:%02d:%02d", a, me, d, h, mi, se);
    *hora = h;
    return 1;
}

static void copiar(char *dst, const char *src, size_t tam) {
    snprintf(dst, tam, "%s", src);
}

/* ------------------------------------------------------------------ */
/* Consultas ao historico (fora da memoria do AFD)                     */
/* ------------------------------------------------------------------ */

typedef struct {
    size_t logins_conta;        /* logins validos anteriores da conta */
    size_t freq_ip_conta;       /* ocorrencias anteriores do IP na conta */
    size_t freq_ip_global;      /* ocorrencias anteriores do IP no sistema */
    const char *primeiro_conta; /* primeira ocorrencia na conta (ou NULL) */
    const char *primeiro_global;/* primeira ocorrencia no sistema (ou NULL) */
    int ua_visto, faixa_vista, regiao_vista;
} Consulta;

static Consulta consultar(const Evento *e) {
    Consulta c;
    size_t k;
    memset(&c, 0, sizeof c);
    for (k = 0; k < n_historico; k++) {
        const Evento *h = &historico[k];
        int mesma_conta = strcmp(h->user, e->user) == 0;
        int mesmo_ip = strcmp(h->ip, e->ip) == 0;
        if (mesmo_ip) {
            if (!c.primeiro_global) c.primeiro_global = h->login_at;
            c.freq_ip_global++;
        }
        if (!mesma_conta) continue;
        c.logins_conta++;
        if (mesmo_ip) {
            if (!c.primeiro_conta) c.primeiro_conta = h->login_at;
            c.freq_ip_conta++;
        }
        if (strcmp(h->ua, e->ua) == 0) c.ua_visto = 1;
        if (h->faixa == e->faixa) c.faixa_vista = 1;
        if (e->regiao[0] && strcmp(h->regiao, e->regiao) == 0) c.regiao_vista = 1;
    }
    return c;
}

/* Extracao de simbolos: cada sinal no maximo uma vez, ordem N, B, T, G. */
static void extrair_sinais(const Evento *e, const Consulta *c, char out[5]) {
    int n = 0;
    if (c->freq_ip_conta == 0) out[n++] = 'N';
    if (!c->ua_visto) out[n++] = 'B';
    if (!c->faixa_vista) out[n++] = 'T';
    if (e->regiao[0] && !c->regiao_vista) out[n++] = 'G';
    out[n] = '\0';
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv) {
    FILE *in = stdin;
    char linha[MAX_LINHA];
    char ultimo_instante[32] = "";
    size_t num_linha = 0;
    size_t qtd_insuf = 0, qtd_risco[3] = {0, 0, 0}, qtd_ignorada = 0, qtd_falha = 0;

    if (argc > 2 || (argc == 2 && (strcmp(argv[1], "-h") == 0 ||
                                   strcmp(argv[1], "--help") == 0))) {
        printf("uso: %s [arquivo.csv]\n", argv[0]);
        return argc > 2;
    }
    if (argc == 2) {
        in = fopen(argv[1], "r");
        if (!in) {
            perror(argv[1]);
            return 1;
        }
    }

    printf("Analise de logins - AFD minimo de risco (q0 baixo, q1 medio, q2 alto)\n");
    printf("Historico minimo: %d logins validos anteriores por conta\n\n",
           HISTORICO_MINIMO);

    while (fgets(linha, sizeof linha, in)) {
        char *campos[NUM_CAMPOS + 1];
        char *s = aparar(linha);
        Evento e;
        Consulta c;
        char sinais[5];
        int hora, nc;

        num_linha++;
        if (*s == '\0' || *s == '#') continue;
        if (strncmp(s, "user_id", 7) == 0) continue; /* cabecalho */

        nc = dividir(s, campos, NUM_CAMPOS);
        if (nc != NUM_CAMPOS) {
            printf("[linha %02zu] IGNORADA: esperados %d campos, lidos %d\n",
                   num_linha, NUM_CAMPOS, nc);
            qtd_ignorada++;
            continue;
        }

        memset(&e, 0, sizeof e);
        copiar(e.user, campos[0], sizeof e.user);
        copiar(e.ua, campos[3], sizeof e.ua);
        copiar(e.regiao, campos[4], sizeof e.regiao);

        if (!ler_instante(campos[1], e.login_at, sizeof e.login_at, &hora)) {
            printf("[linha %02zu] IGNORADA: instante invalido \"%s\"\n",
                   num_linha, campos[1]);
            qtd_ignorada++;
            continue;
        }
        e.faixa = hora / HORAS_POR_FAIXA;

        if (!normalizar_ip(campos[2], e.ip, sizeof e.ip)) {
            printf("[linha %02zu] %-6s %s  IGNORADA: IP invalido \"%s\"\n",
                   num_linha, e.user, e.login_at, campos[2]);
            qtd_ignorada++;
            continue;
        }

        if (ultimo_instante[0] && strcmp(e.login_at, ultimo_instante) < 0)
            fprintf(stderr, "aviso: linha %zu fora de ordem cronologica\n", num_linha);
        copiar(ultimo_instante, e.login_at, sizeof ultimo_instante);

        if (strcmp(campos[5], "sucesso") != 0) {
            /* Falhas nao entram no perfil historico nem no AFD. */
            printf("[linha %02zu] %-6s %s  ip=%s  FALHA DE AUTENTICACAO (nao avaliada)\n",
                   num_linha, e.user, e.login_at, e.ip);
            qtd_falha++;
            continue;
        }

        c = consultar(&e);
        extrair_sinais(&e, &c, sinais);

        printf("[linha %02zu] %-6s %s  ip=%s\n", num_linha, e.user, e.login_at, e.ip);
        printf("            IP na conta:   %s (ocorrencias anteriores: %zu)\n",
               c.primeiro_conta ? c.primeiro_conta : "primeira vez agora",
               c.freq_ip_conta);
        printf("            IP no sistema: %s (ocorrencias anteriores: %zu)\n",
               c.primeiro_global ? c.primeiro_global : "primeira vez agora",
               c.freq_ip_global);

        if (c.logins_conta < HISTORICO_MINIMO) {
            printf("            HISTORICO INSUFICIENTE (%zu login(s) anterior(es))\n",
                   c.logins_conta);
            qtd_insuf++;
        } else {
            int q = afd_executar(sinais);
            if (q < 0) {
                fprintf(stderr, "erro interno: simbolo fora do alfabeto\n");
                return 2;
            }
            printf("            sinais=%-4s -> q%d  risco %s%s\n",
                   sinais[0] ? sinais : "(vazia)", q, nome_risco(q),
                   afd_aceita(q) ? "  [aceita: >= 2 indicios]" : "");
            qtd_risco[q]++;
        }

        /* Atualiza o historico somente depois de computar o risco. */
        if (n_historico < MAX_EVENTOS) historico[n_historico++] = e;
    }
    if (in != stdin) fclose(in);

    printf("\n== Resumo (Tabela 2) ==\n");
    printf("  Historico insuficiente          %zu\n", qtd_insuf);
    printf("  Baixo risco (q0)                %zu\n", qtd_risco[0]);
    printf("  Medio risco (q1)                %zu\n", qtd_risco[1]);
    printf("  Alto risco (q2)                 %zu\n", qtd_risco[2]);
    printf("  Entrada ignorada (invalida)     %zu\n", qtd_ignorada);
    if (qtd_falha)
        printf("  Falha de autenticacao           %zu\n", qtd_falha);
    return 0;
}
