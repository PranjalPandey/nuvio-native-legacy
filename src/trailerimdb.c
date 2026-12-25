#include "trailerimdb.h"
#include "rede.h"
#include "js.h"
#include "dados.h"
#include "ajustes.h"
#include "perfiltv.h"
#include "tex_cache.h"
#include "memlog.h"
#include <SDL2/SDL.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <sys/stat.h>

#ifndef NV_REC_URL
#define NV_REC_URL ""
#endif

#define TR_MAX 32
// Ate quatro definicoes por titulo (o IMDb serve 1080p, 720p, 480p e SD);
// quem le escolhe pelo teto dos Ajustes.
#define DEF_MAX 4
typedef struct {
  char imdb[16];
  int  n;
  int  alt[DEF_MAX];
  char url[DEF_MAX][2048];
  char nome[64];
  long expira;        // epoch; 0 = sem trailer (resposta negativa)
  int  emVoo, respondeu;
} Entrada;
static Entrada tab[TR_MAX];
static int nTab, prox;
static SDL_mutex *mtx;

static void trancar(void)   { if (!mtx) mtx = SDL_CreateMutex(); SDL_LockMutex(mtx); }
static void destrancar(void){ SDL_UnlockMutex(mtx); }

static Entrada *achar(const char *imdb) {
  int i;
  for (i = 0; i < nTab; i++) if (!strcmp(tab[i].imdb, imdb)) return &tab[i];
  return NULL;
}
static Entrada *reservar(const char *imdb) {
  Entrada *e = achar(imdb);
  if (e) return e;
  if (nTab < TR_MAX) e = &tab[nTab++];
  else { e = &tab[prox]; prox = (prox + 1) % TR_MAX; }
  memset(e, 0, sizeof *e);
  snprintf(e->imdb, sizeof e->imdb, "%s", imdb);
  return e;
}

// "Expires=1790035589" dentro da URL assinada (case-insensitive).
// Sem parametro Expires=, usa TTL curto (2 h) para nao descartar URL valida.
static long expiraDe(const char *url) {
  const char *p = url;
  if (!url || !url[0]) return 0;
  for (; *p; p++) {
    if ((p == url || p[-1] == '?' || p[-1] == '&') &&
        (*p == 'E' || *p == 'e') && !strncasecmp(p, "Expires=", 8)) {
      long v = atol(p + 8);
      if (v > 0) return v;
    }
  }
  return (long)time(NULL) + 7200;
}

static void caminhoDisco(const char *imdb, char *dst, unsigned tam) {
  char pasta[512];
  dst[0] = 0;
  if (!dados_caminho(pasta, sizeof pasta, "trailer")) return;
  mkdir(pasta, 0755);
  snprintf(dst, tam, "%s/%s", pasta, imdb);
}

// Formato: linha 1 "expira nome", depois uma linha "altura url" por definicao.
static int lerDisco(Entrada *e) {
  char c[600], linha[2200];
  FILE *f;
  caminhoDisco(e->imdb, c, sizeof c);
  if (!c[0] || !(f = fopen(c, "r"))) return 0;
  if (!fgets(linha, sizeof linha, f)) { fclose(f); return 0; }
  linha[strcspn(linha, "\r\n")] = 0;
  e->expira = atol(linha);
  { const char *sp = strchr(linha, ' ');
    snprintf(e->nome, sizeof e->nome, "%s", sp ? sp + 1 : ""); }
  e->n = 0;
  while (e->n < DEF_MAX && fgets(linha, sizeof linha, f)) {
    const char *sp;
    linha[strcspn(linha, "\r\n")] = 0;
    sp = strchr(linha, ' ');
    if (!sp || atoi(linha) <= 0) continue;
    e->alt[e->n] = atoi(linha);
    snprintf(e->url[e->n], sizeof e->url[e->n], "%s", sp + 1);
    e->n++;
  }
  fclose(f);
  return 1;
}
static void gravarDisco(const Entrada *e) {
  char c[600];
  FILE *f;
  int i;
  caminhoDisco(e->imdb, c, sizeof c);
  if (!c[0] || !(f = fopen(c, "w"))) return;
  fprintf(f, "%ld %s\n", e->expira, e->nome);
  for (i = 0; i < e->n; i++) fprintf(f, "%d %s\n", e->alt[i], e->url[i]);
  fclose(f);
  dados_marcar_sujo(1);   // IDBFS (Samsung): cache re-obtivel, descarga leve
}

static int valido(const Entrada *e) {
  // Uma hora de folga: a URL nao pode vencer no meio do trailer.
  return e->respondeu && e->expira > (long)time(NULL) + 3600;
}

// Recolhe todos os MP4 de playbackURLs (uma URL por definicao) em `e`, em
// ordem decrescente de altura. Percorre ate 5 primaryVideos ate achar o
// primeiro no com MP4. Devolve a maior altura, 0 sem MP4.
static int escolher(const char *json, Entrada *e) {
  const char *fim = json + strlen(json);
  const char *edge;
  e->n = 0;
  edge = js_array(json, fim, "edges");
  if (!edge) {
    // fallback para fixture/formato antigo com "node" direto
    const char *no = strstr(json, "\"node\"");
    if (!no) return 0;
    edge = no;
  }
  for (; edge; edge = js_prox(js_fim(edge))) {
    const char *ef = (*edge == '{') ? js_fim(edge) : fim;
    const char *no = strstr(edge, "\"node\"");
    const char *nf, *p;
    if (!no || no >= ef) continue;
    no = strchr(no, '{');
    if (!no || no >= ef) continue;
    nf = js_fim(no);
    if (nf > ef) nf = ef;
    e->n = 0;
    snprintf(e->nome, sizeof e->nome, "Trailer");
    { const char *n2 = strstr(no, "\"name\"");
      if (n2 && n2 < nf) js_texto(n2, nf, "value", e->nome, sizeof e->nome); }
    p = js_array(no, nf, "playbackURLs");
    for (; p; p = js_prox(js_fim(p))) {
      const char *pe = js_fim(p);
      char mime[24], def[16], u[2048];
      int alt, i, j;
      mime[0] = def[0] = u[0] = 0;
      js_texto(p, pe, "videoMimeType", mime, sizeof mime);
      js_texto(p, pe, "videoDefinition", def, sizeof def);
      if (strcasecmp(mime, "MP4") && strcasecmp(mime, "video/mp4")) continue;
      // "DEF_1080p", "DEF_720p", "DEF_480p"; "DEF_SD" conta como 360.
      alt = !strcmp(def, "DEF_SD") ? 360 : atoi(def + (strncmp(def, "DEF_", 4) ? 0 : 4));
      if (alt <= 0) continue;
      if (!js_texto(p, pe, "url", u, sizeof u)) continue;
      for (i = 0; i < e->n && e->alt[i] > alt; i++) ;
      if (i < e->n && e->alt[i] == alt) continue;
      if (e->n >= DEF_MAX) { if (i >= DEF_MAX) continue; e->n = DEF_MAX - 1; }
      for (j = e->n; j > i; j--) { e->alt[j] = e->alt[j - 1]; memcpy(e->url[j], e->url[j - 1], sizeof e->url[j]); }
      e->alt[i] = alt;
      snprintf(e->url[i], sizeof e->url[i], "%s", u);
      e->n++;
    }
    if (e->n) return e->alt[0];
    if (*edge != '{') break;
  }
  return 0;
}

static void *buscar(void *arg) {
  char imdb[16];
  char consulta[512];
  char *corpo;
  Entrada lida;
  static const char *const cabs[] = {
    "Accept: application/json",
    "Referer: https://www.imdb.com/",
    NULL };
  Entrada *e;
  snprintf(imdb, sizeof imdb, "%s", (const char *)arg);
  free(arg);
  // %7B = {  %22 = "  %28 = (  %29 = )  %3A = :  %7D = }
  snprintf(consulta, sizeof consulta,
    "https://api.graphql.imdb.com/?query=%%7Btitle%%28id%%3A%%22%s%%22%%29%%7BprimaryVideos%%28first%%3A5%%29%%7Bedges%%7Bnode%%7Bname%%7Bvalue%%7DplaybackURLs%%7Burl%%20videoMimeType%%20videoDefinition%%7D%%7D%%7D%%7D%%7D%%7D",
    imdb);
#ifdef __EMSCRIPTEN__
  // SAMSUNG (#136): o navegador nao deixa por o Referer e a API nao manda
  // CORS a um wgt — a mesma consulta vai pelo servico de recomendacoes, que
  // devolve a resposta crua. Sem ele na build nao ha por onde (e
  // trailerfonte_imdb_tizen ja tirou o IMDb da ordem).
  (void)cabs;
  if (NV_REC_URL[0]) snprintf(consulta, sizeof consulta, "%s/v1/trailer/imdb?id=%s", NV_REC_URL, imdb);
  else consulta[0] = 0;
  corpo = consulta[0] ? rede_baixar(consulta, 15) : NULL;
#else
  corpo = rede_baixar_com(consulta, 15, cabs);
#endif
  memset(&lida, 0, sizeof lida);
  snprintf(lida.nome, sizeof lida.nome, "Trailer");
  int respostaValida = corpo && strstr(corpo, "\"title\"") != NULL && strstr(corpo, "\"errors\"") == NULL;
  { int alt = corpo ? escolher(corpo, &lida) : 0;
    printf("[trailer] imdb %s: %s%dp (%d definicoes)\n", imdb,
           !corpo ? "sem resposta " : alt ? "MP4 ate " : !respostaValida ? "erro graphql " : "sem trailer ", alt, lida.n);
    fflush(stdout); }
  trancar();
  e = reservar(imdb);
  e->emVoo = 0; e->respondeu = 1;
  e->n = lida.n;
  memcpy(e->alt, lida.alt, sizeof e->alt);
  memcpy(e->url, lida.url, sizeof e->url);
  snprintf(e->nome, sizeof e->nome, "%s", lida.nome);
  // Sem resposta ou erro GraphQL: nao grava (tenta de novo na proxima abertura).
  // Sem trailer valido: vale um dia. Com trailer: vale ate a assinatura vencer.
  e->expira = lida.n ? expiraDe(e->url[0]) : respostaValida ? (long)time(NULL) + 86400 : 0;
  if (lida.n || respostaValida) gravarDisco(e);
  destrancar();
  free(corpo);
  return NULL;
}

#ifdef NV_WEBOS
#define TR_FILA_MAX 16
static pthread_mutex_t filaMtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  filaCv = PTHREAD_COND_INITIALIZER;
static char *fila[TR_FILA_MAX];
static int filaN, filaViva;
static pthread_t filaFio;

static void *lacoFila(void *arg) {
  (void)arg;
  for (;;) {
    char *id;
    pthread_mutex_lock(&filaMtx);
    while (!filaN) pthread_cond_wait(&filaCv, &filaMtx);
    id = fila[--filaN];   // LIFO: resolve o titulo focado mais recente primeiro
    pthread_mutex_unlock(&filaMtx);
    buscar(id);
  }
  return NULL;
}

static int enfileirar(char *id) {
  char *velho = NULL;
  int falhou = 0;
  pthread_mutex_lock(&filaMtx);
  if (!filaViva) {
    if (pthread_create(&filaFio, NULL, lacoFila, NULL) == 0) {
      pthread_detach(filaFio);
      filaViva = 1;
    } else {
      falhou = 1;
    }
  }
  if (!falhou) {
    if (filaN == TR_FILA_MAX) {
      velho = fila[0];
      memmove(&fila[0], &fila[1], (TR_FILA_MAX - 1) * sizeof fila[0]);
      filaN--;
    }
    fila[filaN++] = id;
    pthread_cond_signal(&filaCv);
  }
  pthread_mutex_unlock(&filaMtx);
  if (velho) {
    Entrada *ev;
    trancar();
    ev = achar(velho);
    if (ev && ev->emVoo) ev->emVoo = 0;
    destrancar();
    free(velho);
  }
  return !falhou;
}
#endif

void trailerimdb_pedir(const char *imdb) {
  Entrada *e;
#ifndef NV_WEBOS
  pthread_t f;
#endif
  char *arg;
  if (!imdb || strncmp(imdb, "tt", 2)) return;
  trancar();
  e = reservar(imdb);
  if (!e->respondeu && !e->emVoo && lerDisco(e)) e->respondeu = 1;
  if (e->emVoo || valido(e)) { destrancar(); return; }
  e->emVoo = 1; e->respondeu = 0;
  destrancar();
  arg = strdup(imdb);
  if (!arg) { trancar(); e = achar(imdb); if (e) e->emVoo = 0; destrancar(); return; }
#ifdef NV_WEBOS
  if (!enfileirar(arg)) { free(arg); trancar(); e = achar(imdb); if (e) e->emVoo = 0; destrancar(); }
#else
  if (pthread_create(&f, NULL, buscar, arg) == 0) pthread_detach(f);
  else { free(arg); trancar(); e = achar(imdb); if (e) e->emVoo = 0; destrancar(); }
#endif
}

const char *trailerimdb_url(const char *imdb, const char **nome) {
  Entrada *e;
  const char *r = NULL;
  if (!imdb || !imdb[0]) return NULL;
  trancar();
  e = achar(imdb);
  if (e && valido(e) && e->n) {
    // O teto dos Ajustes: a maior definicao que nao passa dele; sem nenhuma
    // abaixo do teto, a menor que ha. Automatico: ver ptv_trailer_indice.
    long mem = 0;
    int k;
    tex_orcamento_info(NULL, &mem, NULL, NULL);
    // Android fraco: o teto de 720p e duro, 1080p unico nao toca.
    k = (memlog_android_fraco() ? ptv_trailer_indice_duro : ptv_trailer_indice)(
        ptv_plataforma(), mem, ajustes_trailer_qualidade(), e->alt, e->n);
    if (k >= 0) {
      r = e->url[k];
      if (nome) *nome = e->nome;
    }
  }
  destrancar();
  return r;
}

int trailerimdb_respondeu(const char *imdb) {
  Entrada *e;
  int r;
  if (!imdb || !imdb[0]) return 1;
  trancar();
  e = achar(imdb);
  r = !e || e->respondeu;
  destrancar();
  return r;
}
