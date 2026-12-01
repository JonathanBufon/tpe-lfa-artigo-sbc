/*
 * classifica_ips.c - Reconhecimento e ordenacao de enderecos IPv4/IPv6.
 *
 * TPE de Linguagens Formais e Automatos - Unochapeco (2026).
 *
 * Implementa os reconhecedores finitos da Secao 4.1 do artigo:
 *   - IPv4: estados q4(i, d, v), onde i e o indice do octeto (0..3),
 *     d o numero de digitos lidos no octeto (0..3) e v o valor parcial
 *     (0..255). Octetos sem zeros a esquerda, salvo o proprio zero.
 *   - IPv6: estados q6(g, d, c, t), onde g e o numero de grupos completos
 *     (0..8), d os digitos hexadecimais do grupo atual (0..4), c indica se
 *     a compressao "::" ja ocorreu e t e o contexto do ultimo simbolo lido.
 *   - Qualquer entrada invalida vai para o sumidouro (campo "morto").
 *
 * O recorte nao aceita notacao mista IPv4/IPv6, CIDR nem identificador de
 * zona (%eth0). Esta classificacao NAO usa inet_pton: o objetivo e exercitar
 * o reconhecedor formal.
 *
 * Uso:
 *   classifica_ips [--geo] [arquivo]      relatorio completo (padrao)
 *   classifica_ips --classificar [arquivo] apenas "entrada<TAB>CLASSE"
 *
 * Sem arquivo, le da entrada padrao (um endereco por linha).
 * A opcao --geo (desativada por padrao) consulta um servico externo de
 * geolocalizacao aproximada via curl. Use somente com base legal adequada
 * (LGPD): o endereco IP e enviado a um terceiro.
 *
 * Compilar: cc -std=c11 -Wall -Wextra -pedantic -o classifica_ips classifica_ips.c
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LINHA 256
#define MAX_IPS 10000

typedef enum { CLASSE_INVALIDO = 0, CLASSE_IPV4, CLASSE_IPV6 } Classe;

static const char *nome_classe(Classe c) {
    switch (c) {
    case CLASSE_IPV4: return "IPV4";
    case CLASSE_IPV6: return "IPV6";
    default: return "INVALIDO";
    }
}

/* ------------------------------------------------------------------ */
/* Reconhecedor IPv4: estado q4(i, d, v)                               */
/* ------------------------------------------------------------------ */

typedef struct {
    int i;     /* indice do octeto atual: 0..3            */
    int d;     /* digitos lidos no octeto atual: 0..3     */
    int v;     /* valor parcial do octeto: 0..255         */
    int morto; /* 1 = sumidouro q_bottom                  */
} EstadoV4;

static void v4_inicio(EstadoV4 *q) {
    q->i = 0;
    q->d = 0;
    q->v = 0;
    q->morto = 0;
}

static void v4_passo(EstadoV4 *q, char a) {
    if (q->morto) return;
    if (a >= '0' && a <= '9') {
        int c = a - '0';
        if (q->d == 0) {            /* primeiro digito do octeto */
            q->v = c;
            q->d = 1;
        } else if (q->v == 0) {     /* zero a esquerda: "01", "00" */
            q->morto = 1;
        } else {
            q->v = q->v * 10 + c;
            q->d++;
            if (q->v > 255) q->morto = 1; /* tambem limita d a 3 */
        }
    } else if (a == '.') {
        if (q->d == 0 || q->i == 3) {
            q->morto = 1;           /* octeto vazio ou quinto octeto */
        } else {
            q->i++;
            q->d = 0;
            q->v = 0;
        }
    } else {
        q->morto = 1;               /* simbolo fora de Sigma_4 */
    }
}

static int v4_aceita(const EstadoV4 *q) {
    return !q->morto && q->i == 3 && q->d > 0;
}

/* ------------------------------------------------------------------ */
/* Reconhecedor IPv6: estado q6(g, d, c, t)                            */
/* ------------------------------------------------------------------ */

typedef enum {
    T_INICIO = 0,      /* nada lido                               */
    T_GRUPO,           /* lendo digitos hexadecimais de um grupo  */
    T_SEPARADOR,       /* ":" logo apos um grupo                  */
    T_DOIS_PONTOS_INI, /* ":" no inicio (exige o segundo ":")     */
    T_COMPRESSAO       /* logo apos "::"                          */
} ContextoV6;

typedef struct {
    int g;        /* grupos completos: 0..8           */
    int d;        /* digitos no grupo atual: 0..4     */
    int c;        /* 1 se "::" ja ocorreu             */
    ContextoV6 t; /* contexto do ultimo simbolo       */
    int morto;    /* 1 = sumidouro q_bottom           */
} EstadoV6;

static void v6_inicio(EstadoV6 *q) {
    q->g = 0;
    q->d = 0;
    q->c = 0;
    q->t = T_INICIO;
    q->morto = 0;
}

static int eh_hex(char a) {
    return (a >= '0' && a <= '9') || (a >= 'a' && a <= 'f') ||
           (a >= 'A' && a <= 'F');
}

static void v6_passo(EstadoV6 *q, char a) {
    if (q->morto) return;
    if (eh_hex(a)) {
        switch (q->t) {
        case T_DOIS_PONTOS_INI:     /* ":1" sem o segundo ":" */
            q->morto = 1;
            break;
        case T_GRUPO:
            if (q->d == 4) q->morto = 1; /* grupo com mais de 4 digitos */
            else q->d++;
            break;
        default:                    /* inicio de um novo grupo */
            if (q->g >= 8) {
                q->morto = 1;
            } else {
                q->t = T_GRUPO;
                q->d = 1;
            }
            break;
        }
    } else if (a == ':') {
        switch (q->t) {
        case T_INICIO:
            q->t = T_DOIS_PONTOS_INI;
            break;
        case T_GRUPO:               /* fim de um grupo */
            q->g++;
            q->d = 0;
            if (q->g >= 8) q->morto = 1; /* nao cabe outro grupo */
            else q->t = T_SEPARADOR;
            break;
        case T_SEPARADOR:           /* segundo ":" forma "::" */
        case T_DOIS_PONTOS_INI:
            if (q->c) {
                q->morto = 1;       /* segunda compressao */
            } else {
                q->c = 1;
                q->t = T_COMPRESSAO;
            }
            break;
        case T_COMPRESSAO:          /* ":::" */
            q->morto = 1;
            break;
        }
    } else {
        q->morto = 1;               /* simbolo fora de Sigma_6 */
    }
}

static int v6_aceita(const EstadoV6 *q) {
    int grupos;
    if (q->morto) return 0;
    if (q->t == T_SEPARADOR || q->t == T_DOIS_PONTOS_INI) return 0;
    grupos = q->g + (q->t == T_GRUPO ? 1 : 0);
    if (q->c) return grupos <= 7;   /* m + n <= 7 */
    return grupos == 8;             /* forma completa L6f */
}

/* Executa os dois automatos em paralelo sobre a mesma cadeia. */
static Classe classificar(const char *s) {
    EstadoV4 q4;
    EstadoV6 q6;
    const char *p;
    if (*s == '\0') return CLASSE_INVALIDO;
    v4_inicio(&q4);
    v6_inicio(&q6);
    for (p = s; *p != '\0'; p++) {
        v4_passo(&q4, *p);
        v6_passo(&q6, *p);
        if (q4.morto && q6.morto) return CLASSE_INVALIDO;
    }
    if (v4_aceita(&q4)) return CLASSE_IPV4;
    if (v6_aceita(&q6)) return CLASSE_IPV6;
    return CLASSE_INVALIDO;
}

/* ------------------------------------------------------------------ */
/* Conversao numerica (somente para cadeias ja aceitas)                */
/* ------------------------------------------------------------------ */

static uint32_t ipv4_valor(const char *s) {
    unsigned a, b, c, d;
    if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) |
           (uint32_t)d;
}

/* Le grupos hexadecimais separados por ':' em s[ini, fim). */
static int ler_grupos(const char *s, size_t ini, size_t fim, uint16_t *out) {
    int n = 0;
    size_t k = ini;
    if (ini >= fim) return 0;
    while (k < fim && n < 8) {
        unsigned valor = 0;
        while (k < fim && s[k] != ':') {
            char a = s[k];
            int dig = (a >= '0' && a <= '9') ? a - '0'
                    : (a >= 'a' && a <= 'f') ? a - 'a' + 10
                    : a - 'A' + 10;
            valor = valor * 16u + (unsigned)dig;
            k++;
        }
        out[n++] = (uint16_t)valor;
        k++; /* pula ':' */
    }
    return n;
}

static void ipv6_bytes(const char *s, uint8_t b[16]) {
    uint16_t antes[8] = {0}, depois[8] = {0}, g[8] = {0};
    const char *comp = strstr(s, "::");
    size_t len = strlen(s);
    int m, n, k;
    if (comp) {
        size_t pos = (size_t)(comp - s);
        m = ler_grupos(s, 0, pos, antes);
        n = ler_grupos(s, pos + 2, len, depois);
    } else {
        m = ler_grupos(s, 0, len, antes);
        n = 0;
    }
    for (k = 0; k < m; k++) g[k] = antes[k];
    for (k = 0; k < n; k++) g[8 - n + k] = depois[k];
    for (k = 0; k < 8; k++) {
        b[2 * k] = (uint8_t)(g[k] >> 8);
        b[2 * k + 1] = (uint8_t)(g[k] & 0xff);
    }
}

/* ------------------------------------------------------------------ */
/* Armazenamento e ordenacao                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    char texto[MAX_LINHA];
    uint32_t v4;
    uint8_t v6[16];
} Endereco;

static Endereco lista_v4[MAX_IPS], lista_v6[MAX_IPS];
static char invalidos[MAX_IPS][MAX_LINHA];
static size_t n_v4, n_v6, n_inv;

static int cmp_v4(const void *a, const void *b) {
    uint32_t x = ((const Endereco *)a)->v4, y = ((const Endereco *)b)->v4;
    return (x > y) - (x < y);
}

static int cmp_v6(const void *a, const void *b) {
    return memcmp(((const Endereco *)a)->v6, ((const Endereco *)b)->v6, 16);
}

static void formatar_v6(const uint8_t b[16], char *out, size_t tam) {
    int k;
    size_t pos = 0;
    for (k = 0; k < 8 && pos < tam; k++) {
        int w = snprintf(out + pos, tam - pos, "%s%02x%02x", k ? ":" : "",
                         b[2 * k], b[2 * k + 1]);
        if (w < 0) break;
        pos += (size_t)w;
    }
}

/* Remove espacos e quebras de linha das pontas (CRLF incluso). */
static char *aparar(char *s) {
    char *fim;
    while (isspace((unsigned char)*s)) s++;
    fim = s + strlen(s);
    while (fim > s && isspace((unsigned char)fim[-1])) *--fim = '\0';
    return s;
}

/* Geolocalizacao opcional: so roda com --geo e com endereco ja validado
 * pelo automato (sem caracteres especiais de shell). */
static void geolocalizar(const char *ip) {
    char cmd[MAX_LINHA + 128], resp[MAX_LINHA];
    FILE *p;
    snprintf(cmd, sizeof cmd,
             "curl -s --max-time 5 "
             "'http://ip-api.com/line/%s?fields=country,regionName,city'",
             ip);
    p = popen(cmd, "r");
    if (!p) {
        printf("      geo: falha ao executar curl\n");
        return;
    }
    printf("      geo:");
    while (fgets(resp, sizeof resp, p)) printf(" %s", aparar(resp));
    printf("\n");
    pclose(p);
}

static void imprimir_relatorio(int geo) {
    size_t k, j;
    char buf[64];

    qsort(lista_v4, n_v4, sizeof lista_v4[0], cmp_v4);
    qsort(lista_v6, n_v6, sizeof lista_v6[0], cmp_v6);

    printf("\n== IPv4 ordenados (%zu entradas) ==\n", n_v4);
    for (k = 0; k < n_v4; k = j) {
        for (j = k + 1; j < n_v4 && lista_v4[j].v4 == lista_v4[k].v4; j++) {}
        printf("  %-18s ocorrencias: %zu\n", lista_v4[k].texto, j - k);
        if (geo) geolocalizar(lista_v4[k].texto);
    }

    printf("\n== IPv6 ordenados (%zu entradas) ==\n", n_v6);
    for (k = 0; k < n_v6; k = j) {
        for (j = k + 1; j < n_v6 && cmp_v6(&lista_v6[j], &lista_v6[k]) == 0; j++) {}
        formatar_v6(lista_v6[k].v6, buf, sizeof buf);
        printf("  %-41s ocorrencias: %zu\n", buf, j - k);
        printf("      grafia original: %s\n", lista_v6[k].texto);
        if (geo) geolocalizar(lista_v6[k].texto);
    }

    printf("\n== Entradas invalidas (%zu) ==\n", n_inv);
    for (k = 0; k < n_inv; k++) printf("  %s\n", invalidos[k]);
}

int main(int argc, char **argv) {
    int geo = 0, somente_classes = 0, a;
    const char *caminho = NULL;
    FILE *in = stdin;
    char linha[MAX_LINHA * 4];

    for (a = 1; a < argc; a++) {
        if (strcmp(argv[a], "--geo") == 0) geo = 1;
        else if (strcmp(argv[a], "--classificar") == 0) somente_classes = 1;
        else if (strcmp(argv[a], "-h") == 0 || strcmp(argv[a], "--help") == 0) {
            printf("uso: %s [--geo | --classificar] [arquivo]\n", argv[0]);
            return 0;
        } else caminho = argv[a];
    }
    if (caminho) {
        in = fopen(caminho, "r");
        if (!in) {
            perror(caminho);
            return 1;
        }
    }
    if (geo && !somente_classes)
        fprintf(stderr, "aviso: --geo envia os enderecos a um servico externo.\n");

    if (!somente_classes) printf("== Classificacao das entradas ==\n");

    while (fgets(linha, sizeof linha, in)) {
        char *s = aparar(linha);
        Classe c;
        if (*s == '\0' || *s == '#') continue; /* linha vazia ou comentario */
        if (strlen(s) >= MAX_LINHA) {
            c = CLASSE_INVALIDO;
            s[MAX_LINHA - 1] = '\0';
        } else {
            c = classificar(s);
        }

        if (somente_classes) printf("%s\t%s\n", s, nome_classe(c));
        else printf("  %-41s %s\n", s, nome_classe(c));

        if (c == CLASSE_IPV4 && n_v4 < MAX_IPS) {
            strcpy(lista_v4[n_v4].texto, s);
            lista_v4[n_v4++].v4 = ipv4_valor(s);
        } else if (c == CLASSE_IPV6 && n_v6 < MAX_IPS) {
            strcpy(lista_v6[n_v6].texto, s);
            ipv6_bytes(s, lista_v6[n_v6++].v6);
        } else if (c == CLASSE_INVALIDO && n_inv < MAX_IPS) {
            strcpy(invalidos[n_inv++], s);
        }
    }
    if (in != stdin) fclose(in);

    if (!somente_classes) imprimir_relatorio(geo);
    return 0;
}
