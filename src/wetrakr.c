#include "wetrakr.h"
#include "wetrakrauth.h"
#include "ajustes.h"
#include "rede.h"
#include "js.h"
#include "jsw.h"
#include "traktscrobble.h"
#include "idbase.h"
#include <SDL2/SDL.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define WTK_BASE "https://api.wetrakr.com"
#define WTK_SCR_FILA_MAX 32
#define WTK_PLAN_MAX 300
#define WTK_SEGUIR_MAX 128

#ifndef NV_VERSAO
#define NV_VERSAO "dev"
#endif

static pthread_mutex_t trava = PTHREAD_MUTEX_INITIALIZER;
static long long bloqueadoAte;
static char ultAtividades[256];
static char aSeguir[WTK_SEGUIR_MAX][64];
static int nASeguir;
static char planningIds[WTK_PLAN_MAX][24];
static int nPlanningIds;
static int listaEstado = WTK_OP_NENHUMA;

static ScrobbleEstado scrEstado;
typedef struct {
  int acao;
  char id[64];
  double pct;
  int tentativas;
} ScrJob;
static ScrJob scrFila[WTK_SCR_FILA_MAX];
static ScrJob scrPendente;
static int scrTemPendente;
static unsigned scrRetryEm;
static int scrFilaN, scrFioVivo, scrEmVoo;
static pthread_mutex_t scrMtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  scrCv = PTHREAD_COND_INITIALIZER;
static pthread_t       scrFio;

int wetrakr_ativo(void) { return wetrakrauth_ativo(); }
int wetrakr_aguardando(void) {
  long long b;
  pthread_mutex_lock(&trava);
  b = bloqueadoAte;
  pthread_mutex_unlock(&trava);
  return b > (long long)time(NULL);
}
const char *wetrakr_aviso_sem_vinculo(int quer) {
  return (quer && !wetrakr_ativo()) ? WETRAKR_VINCULE : NULL;
}

static long long cabInteiro(const char *cabs, const char *nome) {
  const char *p = cabs;
  size_t n = strlen(nome);
  if (!cabs) return 0;
  while (*p) {
    if (!strncasecmp(p, nome, n) && p[n] == ':') {
      p += n + 1;
      while (*p == ' ' || *p == '\t') p++;
      return atoll(p);
    }
    p = strchr(p, '\n');
    if (!p) break;
    p++;
  }
  return 0;
}

static int cabTexto(const char *cabs, const char *nome, char *dst, size_t tam) {
  const char *p = cabs;
  size_t n = strlen(nome);
  if (!dst || !tam) return 0;
  dst[0] = 0;
  if (!cabs) return 0;
  while (*p) {
    if (!strncasecmp(p, nome, n) && p[n] == ':') {
      size_t k;
      const char *f;
      p += n + 1;
      while (*p == ' ' || *p == '\t') p++;
      f = p;
      while (*f && *f != '\r' && *f != '\n') f++;
      while (f > p && (f[-1] == ' ' || f[-1] == '\t')) f--;
      k = (size_t)(f - p);
      if (k >= tam) k = tam - 1;
      memcpy(dst, p, k);
      dst[k] = 0;
      return k > 0;
    }
    p = strchr(p, '\n');
    if (!p) break;
    p++;
  }
  return 0;
}

static void registrarLimite(const RedeResposta *resp) {
  long long agora = (long long)time(NULL), espera = 0;
  if (resp->status != 429 && cabInteiro(resp->cabecalhos, "RateLimit-Remaining") != 0)
    return;
  if (resp->status != 429 && !cabTexto(resp->cabecalhos, "RateLimit-Remaining", (char[16]){0}, 16))
    return;
  if (resp->retry_after_s > 0) espera = resp->retry_after_s;
  else {
    long long qr = cabInteiro(resp->cabecalhos, "X-Quota-Reset");
    long long rr = cabInteiro(resp->cabecalhos, "RateLimit-Reset");
    if (resp->corpo && strstr(resp->corpo, "QUOTA_EXCEEDED") && qr > 0) espera = qr;
    else if (rr > 0 && rr <= 3600) espera = rr;
    else if (resp->status == 429) espera = 60;
  }
  if (espera > 0) {
    pthread_mutex_lock(&trava);
    if (agora + espera > bloqueadoAte) bloqueadoAte = agora + espera;
    pthread_mutex_unlock(&trava);
  }
}

static int reqAutenticada(const char *metodo, const char *caminho,
                          const char *corpo, int *statusOut,
                          char **corpoOut, char **cabsOut) {
  char token[512], hAuth[600], hKey[256], full[512];
  unsigned long long ger = 0;
  int tentativa;
  if (statusOut) *statusOut = 0;
  if (corpoOut) *corpoOut = NULL;
  if (cabsOut) *cabsOut = NULL;
  if (wetrakr_aguardando()) return 0;

  for (tentativa = 0; tentativa < 2; tentativa++) {
    RedePedido ped;
    RedeResposta resp;
    const char *cab[6];
    int nc = 0;
    if (!wetrakrauth_token_valido(token, sizeof token, &ger, tentativa == 1)) return 0;
    memset(&ped, 0, sizeof ped);
    memset(&resp, 0, sizeof resp);
    snprintf(full, sizeof full, "%s%s", WTK_BASE, caminho);
    snprintf(hKey, sizeof hKey, "wetrakr-api-key: %s", wetrakrauth_cliente());
    snprintf(hAuth, sizeof hAuth, "Authorization: Bearer %s", token);
    cab[nc++] = "Accept: application/json";
    if (corpo) cab[nc++] = "Content-Type: application/json";
    cab[nc++] = hKey;
    cab[nc++] = "wetrakr-api-version: 1";
    cab[nc++] = hAuth;
    cab[nc] = NULL;
    ped.metodo = metodo;
    ped.url = full;
    ped.cabecalhos = cab;
    if (corpo) { ped.corpo = corpo; ped.n_corpo = strlen(corpo); }
    ped.prazo_ms = 20000;
    ped.seguir = 0;
    if (!rede_pedir(&ped, &resp) || resp.erro != REDE_OK) {
      rede_resposta_limpar(&resp);
      return 0;
    }
    registrarLimite(&resp);
    if (resp.status == 401) {
      rede_resposta_limpar(&resp);
      if (tentativa == 1) wetrakrauth_invalidar_se(ger);
      continue;
    }
    if (statusOut) *statusOut = resp.status;
    if (corpoOut) { *corpoOut = resp.corpo; resp.corpo = NULL; }
    if (cabsOut) { *cabsOut = resp.cabecalhos; resp.cabecalhos = NULL; }
    rede_resposta_limpar(&resp);
    return 1;
  }
  return 0;
}

static const char *objFim(const char *p, const char *fim) {
  const char *q;
  if (!p || p >= fim) return NULL;
  q = strchr(p, ':');
  if (!q || q >= fim) return NULL;
  q++;
  while (q < fim && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
  if (q >= fim || *q != '{') return NULL;
  return js_fim(q);
}

static void lerImagem(const char *ini, const char *fim, const char *chave,
                      const char *tam, char *dst, size_t cap) {
  char raw[512] = "";
  if (!js_texto_raiz_em(ini, fim, chave, raw, sizeof raw) || !raw[0]) return;
  if (!strncmp(raw, "https://", 8) || !strncmp(raw, "http://", 7))
    snprintf(dst, cap, "%s", raw);
  else if (raw[0] == '/' && raw[1] != '/')
    snprintf(dst, cap, "https://image.tmdb.org/t/p/%s%s", tam, raw);
}

static int lerImdb(const char *ini, const char *fim, char *imdb, size_t cap, long *tmdbOut) {
  const char *k = strstr(ini, "\"ids\"");
  const char *ifim = (k && k < fim) ? objFim(k, fim) : NULL;
  if (!ifim) return 0;
  if (tmdbOut) *tmdbOut = (long)js_num(k, ifim, "tmdb", 0.0);
  if (js_texto(k, ifim, "imdb", imdb, cap) && !strncmp(imdb, "tt", 2)) return 1;
  imdb[0] = 0;
  return 0;
}

int wetrakr_ler_playback(const char *json, int serie, CatItem *dst, int max) {
  const char *p = json ? js_raiz_array(json) : NULL;
  int n = 0;
  for (; p && n < max; p = js_prox(js_fim(p))) {
    const char *f = js_fim(p);
    const char *pk = strstr(p, "\"playback\""), *pf = (pk && pk < f) ? objFim(pk, f) : NULL;
    char imdb[24] = "", quando[48] = "";
    long tmdb = 0;
    CatItem *d = &dst[n];
    double pct;
    if (!pf) continue;
    pct = js_num(pk, pf, "progress_percent", -1.0);
    if (pct < (double)ajustes_cw_minimo() || pct >= (double)ajustes_cw_concluido()) continue;
    memset(d, 0, sizeof *d);
    if (serie) {
      const char *sk = strstr(p, "\"show\""), *sf = (sk && sk < f) ? objFim(sk, f) : NULL;
      int t = (int)js_num(p, f, "season_number", -1.0);
      int e = (int)js_num(p, f, "number", 0.0);
      if (t < 0 || e <= 0) continue;
      if (sf) {
        lerImdb(sk, sf, imdb, sizeof imdb, &tmdb);
        js_texto_raiz_em(sk, sf, "title", d->titulo, sizeof d->titulo);
        lerImagem(sk, sf, "poster_path", "w500", d->poster, sizeof d->poster);
        lerImagem(sk, sf, "backdrop_path", "w1280", d->backdrop, sizeof d->backdrop);
      }
      if (!imdb[0]) {
        const char *sik = strstr(p, "\"show_ids\""), *sif = (sik && sik < f) ? objFim(sik, f) : NULL;
        if (sif) {
          js_texto(sik, sif, "imdb", imdb, sizeof imdb);
          if (!tmdb) tmdb = (long)js_num(sik, sif, "tmdb", 0.0);
        }
      }
      if (strncmp(imdb, "tt", 2)) continue;
      d->temporada = t;
      d->episodio = e;
      d->tmdb = tmdb;
      js_texto_raiz_em(p, f, "title", d->nomeEpisodio, sizeof d->nomeEpisodio);
      snprintf(d->imdb, sizeof d->imdb, "%s:%d:%d", imdb, t, e);
      snprintf(d->tipo, sizeof d->tipo, "series");
    } else {
      if (!lerImdb(p, f, imdb, sizeof imdb, &tmdb)) continue;
      d->tmdb = tmdb;
      js_texto_raiz_em(p, f, "title", d->titulo, sizeof d->titulo);
      lerImagem(p, f, "poster_path", "w500", d->poster, sizeof d->poster);
      lerImagem(p, f, "backdrop_path", "w1280", d->backdrop, sizeof d->backdrop);
      snprintf(d->imdb, sizeof d->imdb, "%s", imdb);
      snprintf(d->tipo, sizeof d->tipo, "movie");
    }
    d->progresso = (int)pct;
    if (js_texto(pk, pf, "tracked_at", quando, sizeof quando))
      d->retomadoMs = js_ms_iso(quando);
    n++;
  }
  return n;
}

int wetrakr_ler_assistindo(const char *json, CatItem *dst, int max) {
  const char *p = json ? js_raiz_array(json) : NULL;
  int n = 0;
  for (; p && n < max; p = js_prox(js_fim(p))) {
    const char *f = js_fim(p);
    const char *nk = strstr(p, "\"next_watching_episode\""), *nf = (nk && nk < f) ? objFim(nk, f) : NULL;
    char imdb[24] = "", quando[48] = "";
    int t, e;
    long tmdb = 0;
    CatItem *d = &dst[n];
    if (!nf) continue;
    t = (int)js_num(nk, nf, "season_number", -1.0);
    e = (int)js_num(nk, nf, "number", 0.0);
    if (t < 0 || e <= 0) continue;
    memset(d, 0, sizeof *d);
    if (!lerImdb(p, f, imdb, sizeof imdb, &tmdb)) continue;
    d->tmdb = tmdb;
    js_texto_raiz_em(p, f, "title", d->titulo, sizeof d->titulo);
    lerImagem(p, f, "poster_path", "w500", d->poster, sizeof d->poster);
    lerImagem(p, f, "backdrop_path", "w1280", d->backdrop, sizeof d->backdrop);
    js_texto_raiz_em(nk, nf, "title", d->nomeEpisodio, sizeof d->nomeEpisodio);
    d->temporada = t;
    d->episodio = e;
    d->progresso = 0;
    snprintf(d->imdb, sizeof d->imdb, "%s:%d:%d", imdb, t, e);
    snprintf(d->tipo, sizeof d->tipo, "series");
    if (js_texto_raiz_em(p, f, "last_watched_at", quando, sizeof quando) ||
        js_texto_raiz_em(p, f, "tracked_at", quando, sizeof quando))
      d->retomadoMs = js_ms_iso(quando);
    n++;
  }
  return n;
}

int wetrakr_ler_planning(const char *json, int serie, CatItem *dst, int max) {
  const char *p = json ? js_raiz_array(json) : NULL;
  int n = 0;
  for (; p && n < max; p = js_prox(js_fim(p))) {
    const char *f = js_fim(p);
    char imdb[24] = "";
    long tmdb = 0;
    double ano;
    CatItem *d = &dst[n];
    memset(d, 0, sizeof *d);
    if (!lerImdb(p, f, imdb, sizeof imdb, &tmdb)) continue;
    d->tmdb = tmdb;
    js_texto_raiz_em(p, f, "title", d->titulo, sizeof d->titulo);
    if (!d->titulo[0]) js_texto_raiz_em(p, f, "name", d->titulo, sizeof d->titulo);
    lerImagem(p, f, "poster_path", "w500", d->poster, sizeof d->poster);
    lerImagem(p, f, "backdrop_path", "w1280", d->backdrop, sizeof d->backdrop);
    ano = js_num(p, f, "year", 0.0);
    if (ano > 1880.0 && ano < 2100.0) snprintf(d->meta, sizeof d->meta, "%d", (int)ano);
    snprintf(d->imdb, sizeof d->imdb, "%s", imdb);
    snprintf(d->tipo, sizeof d->tipo, "%s", serie ? "series" : "movie");
    d->naLista = 1;
    d->listaFontes = 1u << AJ_SALVOS_WETRAKR;
    n++;
  }
  return n;
}

static int parseId(const char *id, char *base, size_t tamBase, int *season, int *ep) {
  int t = -1, e = 0;
  const char *c;
  if (!id || strncmp(id, "tt", 2)) return 0;
  c = strchr(id, ':');
  if (!c) {
    snprintf(base, tamBase, "%s", id);
    *season = -1; *ep = 0;
    return 1;
  }
  snprintf(base, tamBase, "%.*s", (int)(c - id), id);
  if (sscanf(c + 1, "%d:%d", &t, &e) == 2 && t >= 0 && e > 0) {
    *season = t; *ep = e;
    return 1;
  }
  return 0;
}

int wetrakr_corpo_scrobble(char *dst, size_t tam, const char *id, double pct) {
  char base[24];
  int t = -1, e = 0;
  Jsw w;
  const char *txt;
  if (!dst || !tam || !parseId(id, base, sizeof base, &t, &e)) return 0;
  if (pct < 0.0) pct = 0.0;
  if (pct > 100.0) pct = 100.0;
  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  jsw_chave(&w, e > 0 ? "show" : "movie");
  jsw_obj_ini(&w);
  jsw_chave(&w, "ids");
  jsw_obj_ini(&w);
  jsw_cs(&w, "imdb", base);
  jsw_obj_fim(&w);
  jsw_obj_fim(&w);
  if (e > 0) {
    jsw_chave(&w, "episode");
    jsw_obj_ini(&w);
    jsw_ci(&w, "season", t);
    jsw_ci(&w, "number", e);
    jsw_obj_fim(&w);
  }
  jsw_chave(&w, "progress");
  jsw_num(&w, pct);
  jsw_cs(&w, "app_version", NV_VERSAO);
  jsw_obj_fim(&w);
  txt = jsw_texto_final(&w);
  if (!txt || strlen(txt) >= tam) { jsw_livre(&w); return 0; }
  snprintf(dst, tam, "%s", txt);
  jsw_livre(&w);
  return 1;
}

int wetrakr_corpo_lista(char *dst, size_t tam, const char *imdb,
                        const char *tipo, int adicionar) {
  char base[24];
  int serie = tipo && !strcmp(tipo, "series");
  Jsw w;
  const char *txt;
  if (!dst || !tam || !imdb || strncmp(imdb, "tt", 2)) return 0;
  idbase_copiar(imdb, base, sizeof base);
  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  jsw_chave(&w, serie ? "shows" : "movies");
  jsw_arr_ini(&w);
  jsw_obj_ini(&w);
  jsw_chave(&w, "ids");
  jsw_obj_ini(&w);
  jsw_cs(&w, "imdb", base);
  jsw_obj_fim(&w);
  if (adicionar) jsw_cs(&w, "status", "planning");
  jsw_obj_fim(&w);
  jsw_arr_fim(&w);
  jsw_obj_fim(&w);
  txt = jsw_texto_final(&w);
  if (!txt || strlen(txt) >= tam) { jsw_livre(&w); return 0; }
  snprintf(dst, tam, "%s", txt);
  jsw_livre(&w);
  return 1;
}

static void agoraIso(char dst[32]) {
  time_t t = time(NULL);
  struct tm tmv;
  gmtime_r(&t, &tmv);
  snprintf(dst, 32, "%04d-%02d-%02dT%02d:%02d:%02dZ",
           tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
           tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
}

int wetrakr_corpo_historico_eps(char *dst, size_t tam, const char *imdb,
                                const VistoPar *pares, int qtd, int visto) {
  char base[24], ts[32];
  Jsw w;
  const char *txt;
  int i;
  if (!dst || !tam || !imdb || strncmp(imdb, "tt", 2) || !pares || qtd <= 0) return 0;
  idbase_copiar(imdb, base, sizeof base);
  agoraIso(ts);
  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  if (visto) jsw_cb(&w, "allow_rewatch", 1);
  jsw_chave(&w, "shows");
  jsw_arr_ini(&w);
  jsw_obj_ini(&w);
  jsw_chave(&w, "ids");
  jsw_obj_ini(&w);
  jsw_cs(&w, "imdb", base);
  jsw_obj_fim(&w);
  if (visto) jsw_cs(&w, "status", "watched");
  jsw_chave(&w, "seasons");
  jsw_arr_ini(&w);
  for (i = 0; i < qtd; i++) {
    int s = pares[i].temporada, dup = 0, j;
    for (j = 0; j < i; j++) if (pares[j].temporada == s) { dup = 1; break; }
    if (dup) continue;
    jsw_obj_ini(&w);
    jsw_ci(&w, "number", s);
    jsw_chave(&w, "episodes");
    jsw_arr_ini(&w);
    for (j = i; j < qtd; j++) {
      if (pares[j].temporada != s) continue;
      jsw_obj_ini(&w);
      jsw_ci(&w, "number", pares[j].episodio);
      if (visto) jsw_cs(&w, "tracked_at", ts);
      jsw_obj_fim(&w);
    }
    jsw_arr_fim(&w);
    jsw_obj_fim(&w);
  }
  jsw_arr_fim(&w);
  jsw_obj_fim(&w);
  jsw_arr_fim(&w);
  jsw_obj_fim(&w);
  txt = jsw_texto_final(&w);
  if (!txt || strlen(txt) >= tam) { jsw_livre(&w); return 0; }
  snprintf(dst, tam, "%s", txt);
  jsw_livre(&w);
  return 1;
}

int wetrakr_corpo_historico_titulo(char *dst, size_t tam, const char *imdb,
                                   const char *tipo, int visto) {
  char base[24], ts[32];
  int serie = tipo && !strcmp(tipo, "series");
  Jsw w;
  const char *txt;
  if (!dst || !tam || !imdb || strncmp(imdb, "tt", 2)) return 0;
  idbase_copiar(imdb, base, sizeof base);
  agoraIso(ts);
  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  if (visto) jsw_cb(&w, "allow_rewatch", 1);
  jsw_chave(&w, serie ? "shows" : "movies");
  jsw_arr_ini(&w);
  jsw_obj_ini(&w);
  jsw_chave(&w, "ids");
  jsw_obj_ini(&w);
  jsw_cs(&w, "imdb", base);
  jsw_obj_fim(&w);
  if (visto) {
    jsw_cs(&w, "status", "watched");
    jsw_cs(&w, "tracked_at", ts);
  }
  jsw_obj_fim(&w);
  jsw_arr_fim(&w);
  jsw_obj_fim(&w);
  txt = jsw_texto_final(&w);
  if (!txt || strlen(txt) >= tam) { jsw_livre(&w); return 0; }
  snprintf(dst, tam, "%s", txt);
  jsw_livre(&w);
  return 1;
}

static int buscarPaginas(const char *pathBase, int serie, int modo, CatItem *saida, int max) {
  int page = 1, total = 0;
  while (page <= 5 && total < max) {
    char caminho[256], *corpo = NULL, *cabs = NULL;
    int st = 0, pageCount = 1, got = 0;
    snprintf(caminho, sizeof caminho, "%s&page=%d&limit=100", pathBase, page);
    if (!reqAutenticada("GET", caminho, NULL, &st, &corpo, &cabs)) break;
    if (st >= 200 && st <= 299 && corpo) {
      if (modo == 0) got = wetrakr_ler_playback(corpo, serie, saida + total, max - total);
      else if (modo == 1) got = wetrakr_ler_assistindo(corpo, saida + total, max - total);
      else got = wetrakr_ler_planning(corpo, serie, saida + total, max - total);
      total += got;
      { long long pc = cabInteiro(cabs, "X-Pagination-Page-Count");
        if (pc > 0) pageCount = (int)pc; }
    }
    free(corpo);
    free(cabs);
    if (st < 200 || st > 299 || page >= pageCount || !got) break;
    page++;
  }
  return total;
}

int wetrakr_continuar(CatItem *saida, int max) {
  char *act = NULL;
  int st = 0, n = 0, nw = 0, i;
  if (!saida || max <= 0 || !wetrakr_ativo()) return 0;
  if (reqAutenticada("GET", "/sync/last_activities", NULL, &st, &act, NULL) && st >= 200 && st <= 299 && act) {
    char stamp[256] = "";
    js_texto_raiz(act, "all", stamp, sizeof stamp);
    pthread_mutex_lock(&trava);
    if (stamp[0]) snprintf(ultAtividades, sizeof ultAtividades, "%s", stamp);
    pthread_mutex_unlock(&trava);
  }
  free(act);
  n += buscarPaginas("/sync/tracking/playing/movies?extended=movie_level_1", 0, 0, saida + n, max - n);
  n += buscarPaginas("/sync/tracking/playing/episodes?extended=show_level_1,episode_level_1", 1, 0, saida + n, max - n);
  nw = buscarPaginas("/sync/tracking/watching/shows?extended=show_level_1,episode_level_1&sort_by=my_last_watched",
                     1, 1, saida + n, max - n);
  pthread_mutex_lock(&trava);
  nASeguir = 0;
  for (i = 0; i < nw && nASeguir < WTK_SEGUIR_MAX; i++)
    snprintf(aSeguir[nASeguir++], sizeof aSeguir[0], "%s", saida[n + i].imdb);
  pthread_mutex_unlock(&trava);
  n += nw;
  return n;
}

int wetrakr_e_a_seguir(const char *id) {
  int i, r = 0;
  if (!id || !id[0]) return 0;
  pthread_mutex_lock(&trava);
  for (i = 0; i < nASeguir; i++) if (!strcmp(aSeguir[i], id)) { r = 1; break; }
  pthread_mutex_unlock(&trava);
  return r;
}

int wetrakr_planning(CatItem *saida, int max) {
  int n = 0, i;
  if (!saida || max <= 0 || !wetrakr_ativo()) return -1;
  n += buscarPaginas("/sync/tracking/planning/movies?extended=movie_level_1", 0, 2, saida + n, max - n);
  n += buscarPaginas("/sync/tracking/planning/shows?extended=show_level_1", 1, 2, saida + n, max - n);
  pthread_mutex_lock(&trava);
  nPlanningIds = 0;
  for (i = 0; i < n && nPlanningIds < WTK_PLAN_MAX; i++)
    snprintf(planningIds[nPlanningIds++], sizeof planningIds[0], "%s", saida[i].imdb);
  pthread_mutex_unlock(&trava);
  return n;
}

int wetrakr_na_planning(const char *imdb) {
  int i, r = 0;
  if (!imdb || !imdb[0]) return 0;
  pthread_mutex_lock(&trava);
  for (i = 0; i < nPlanningIds; i++) if (!strcmp(planningIds[i], imdb)) { r = 1; break; }
  pthread_mutex_unlock(&trava);
  return r;
}

typedef struct { char id[24], tipo[12]; int add; } ListaArg;
static void *fioLista(void *arg) {
  ListaArg *a = (ListaArg *)arg;
  char corpo[256];
  int st = 0, ok = 0;
  if (wetrakr_corpo_lista(corpo, sizeof corpo, a->id, a->tipo, a->add)) {
    const char *rota = a->add ? "/sync/tracking" : "/sync/tracking/remove/all";
    ok = reqAutenticada("POST", rota, corpo, &st, NULL, NULL) && st >= 200 && st <= 299;
    printf("[wetrakr] planning %s %s (%s) -> HTTP %d\n", a->add ? "add" : "del", a->id, a->tipo, st);
    fflush(stdout);
  }
  pthread_mutex_lock(&trava);
  listaEstado = ok ? WTK_OP_CONFIRMADA : WTK_OP_FALHA;
  if (ok) {
    char base[24];
    int i;
    idbase_copiar(a->id, base, sizeof base);
    if (a->add && nPlanningIds < WTK_PLAN_MAX) {
      int ja = 0;
      for (i = 0; i < nPlanningIds; i++) if (!strcmp(planningIds[i], base)) { ja = 1; break; }
      if (!ja) snprintf(planningIds[nPlanningIds++], sizeof planningIds[0], "%s", base);
    } else if (!a->add) {
      for (i = 0; i < nPlanningIds; i++) {
        if (!strcmp(planningIds[i], base)) {
          planningIds[i][0] = 0;
          break;
        }
      }
    }
  }
  pthread_mutex_unlock(&trava);
  free(a);
  return NULL;
}

int wetrakr_lista_tipo(const char *imdb, const char *tipo, int adicionar) {
  ListaArg *a;
  pthread_t f;
  if (!wetrakr_ativo() || !imdb || strncmp(imdb, "tt", 2)) return 0;
  a = (ListaArg *)calloc(1, sizeof *a);
  if (!a) return 0;
  idbase_copiar(imdb, a->id, sizeof a->id);
  snprintf(a->tipo, sizeof a->tipo, "%s", (tipo && !strcmp(tipo, "series")) ? "series" : "movie");
  a->add = adicionar ? 1 : 0;
  pthread_mutex_lock(&trava);
  listaEstado = WTK_OP_PENDENTE;
  pthread_mutex_unlock(&trava);
  if (pthread_create(&f, NULL, fioLista, a) == 0) { pthread_detach(f); return 1; }
  free(a);
  pthread_mutex_lock(&trava);
  listaEstado = WTK_OP_FALHA;
  pthread_mutex_unlock(&trava);
  return 0;
}

int wetrakr_lista_estado(void) {
  int e;
  pthread_mutex_lock(&trava);
  e = listaEstado;
  pthread_mutex_unlock(&trava);
  return e;
}

static void *fioRemoverPlayback(void *arg) {
  char *id = (char *)arg;
  char corpo[256];
  int st = 0;
  if (wetrakr_corpo_scrobble(corpo, sizeof corpo, id, 0.0)) {
    reqAutenticada("DELETE", "/scrobble/playing", corpo, &st, NULL, NULL);
    printf("[wetrakr] playback remove %s -> HTTP %d\n", id, st);
    fflush(stdout);
  }
  free(id);
  return NULL;
}

int wetrakr_playback_remover(const char *id) {
  char *dup;
  pthread_t f;
  if (!wetrakr_ativo() || !id || strncmp(id, "tt", 2)) return 0;
  dup = strdup(id);
  if (!dup) return 0;
  if (pthread_create(&f, NULL, fioRemoverPlayback, dup) == 0) { pthread_detach(f); return 1; }
  free(dup);
  return 0;
}

int wetrakr_episodios_marcar(const char *imdb, const VistoPar *pares, int qtd, int visto) {
  char corpo[8192];
  int st = 0;
  if (!wetrakr_ativo() || !wetrakr_corpo_historico_eps(corpo, sizeof corpo, imdb, pares, qtd, visto))
    return 0;
  return reqAutenticada("POST", visto ? "/sync/tracking" : "/sync/tracking/remove/all",
                        corpo, &st, NULL, NULL) && st >= 200 && st <= 299;
}

int wetrakr_titulo_marcar(const char *imdb, const char *tipo, int visto) {
  char corpo[512];
  int st = 0;
  if (!wetrakr_ativo() || !wetrakr_corpo_historico_titulo(corpo, sizeof corpo, imdb, tipo, visto))
    return 0;
  return reqAutenticada("POST", visto ? "/sync/tracking" : "/sync/tracking/remove/all",
                        corpo, &st, NULL, NULL) && st >= 200 && st <= 299;
}

static void *scrLoop(void *arg) {
  (void)arg;
  for (;;) {
    ScrJob j;
    char corpo[320], rota[64];
    int st = 0, ok;
    pthread_mutex_lock(&scrMtx);
    while (!scrFilaN) pthread_cond_wait(&scrCv, &scrMtx);
    j = scrFila[0];
    memmove(&scrFila[0], &scrFila[1], (size_t)(--scrFilaN) * sizeof scrFila[0]);
    scrEmVoo = 1;
    pthread_mutex_unlock(&scrMtx);

    if (j.acao == SCR_PAUSE) snprintf(rota, sizeof rota, "/scrobble/pause");
    else snprintf(rota, sizeof rota, "/scrobble/%s?min_progress=%d",
                  j.acao == SCR_START ? "start" : "stop", (int)SCR_STOP_PCT);
    if (wetrakr_corpo_scrobble(corpo, sizeof corpo, j.id, j.pct)) {
      ok = reqAutenticada("POST", rota, corpo, &st, NULL, NULL) &&
           ((st >= 200 && st <= 299) || st == 404);
      if (!ok && j.acao == SCR_STOP && j.tentativas < 3) {
        j.tentativas++;
        pthread_mutex_lock(&scrMtx);
        scrPendente = j;
        scrTemPendente = 1;
        scrRetryEm = SDL_GetTicks() + 30000u;
        pthread_mutex_unlock(&scrMtx);
      }
      printf("[wetrakr] scrobble %s %s %.1f%% -> HTTP %d\n",
             scrobble_nome(j.acao), j.id, j.pct, st);
      fflush(stdout);
    }

    pthread_mutex_lock(&scrMtx);
    scrEmVoo = 0;
    pthread_cond_broadcast(&scrCv);
    pthread_mutex_unlock(&scrMtx);
  }
  return NULL;
}

int wetrakr_scrobble(int evento, const char *id, double posSeg, double durSeg,
                     double assistidoSeg, int assistiu) {
  double pct;
  int acao;
  ScrJob j;
  (void)assistidoSeg;
  if (!wetrakr_ativo() || !id || strncmp(id, "tt", 2) || durSeg <= 0.0) return SCR_NADA;
  pct = (posSeg * 100.0) / durSeg;
  if (pct < 0.0) pct = 0.0;
  if (pct > 100.0) pct = 100.0;
  if (assistiu && pct < SCR_STOP_PCT) pct = 100.0;
  acao = scrobble_decidir(&scrEstado, evento, id, pct);
  if (acao == SCR_NADA) return SCR_NADA;
  memset(&j, 0, sizeof j);
  j.acao = acao;
  snprintf(j.id, sizeof j.id, "%s", id);
  j.pct = pct;
  pthread_mutex_lock(&scrMtx);
  if (!scrFioVivo) {
    if (pthread_create(&scrFio, NULL, scrLoop, NULL) == 0) {
      pthread_detach(scrFio);
      scrFioVivo = 1;
    } else {
      pthread_mutex_unlock(&scrMtx);
      return SCR_NADA;
    }
  }
  if (scrFilaN == WTK_SCR_FILA_MAX)
    memmove(&scrFila[0], &scrFila[1], (WTK_SCR_FILA_MAX - 1) * sizeof scrFila[0]), scrFilaN--;
  scrFila[scrFilaN++] = j;
  pthread_cond_signal(&scrCv);
  pthread_mutex_unlock(&scrMtx);
  return acao;
}

void wetrakr_scrobble_retentar(void) {
  pthread_mutex_lock(&scrMtx);
  if (scrTemPendente && !wetrakr_aguardando() &&
      (int)(SDL_GetTicks() - scrRetryEm) >= 0) {
    if (scrFilaN < WTK_SCR_FILA_MAX) {
      scrFila[scrFilaN++] = scrPendente;
      scrTemPendente = 0;
      pthread_cond_signal(&scrCv);
    }
  } else if (scrFilaN && scrFioVivo && !wetrakr_aguardando()) {
    pthread_cond_signal(&scrCv);
  }
  pthread_mutex_unlock(&scrMtx);
}

void wetrakr_scrobble_drenar(unsigned ms) {
  struct timespec fim;
  clock_gettime(CLOCK_REALTIME, &fim);
  fim.tv_sec += ms / 1000u;
  fim.tv_nsec += (long)(ms % 1000u) * 1000000L;
  if (fim.tv_nsec >= 1000000000L) { fim.tv_sec++; fim.tv_nsec -= 1000000000L; }
  pthread_mutex_lock(&scrMtx);
  while (scrFioVivo && (scrFilaN > 0 || scrEmVoo)) {
    if (pthread_cond_timedwait(&scrCv, &scrMtx, &fim) != 0) break;
  }
  pthread_mutex_unlock(&scrMtx);
}

void wetrakr_esquecer(void) {
  pthread_mutex_lock(&trava);
  bloqueadoAte = 0;
  ultAtividades[0] = 0;
  nASeguir = 0;
  nPlanningIds = 0;
  listaEstado = WTK_OP_NENHUMA;
  pthread_mutex_unlock(&trava);
  memset(&scrEstado, 0, sizeof scrEstado);
  pthread_mutex_lock(&scrMtx);
  scrFilaN = 0;
  scrTemPendente = 0;
  scrRetryEm = 0;
  pthread_mutex_unlock(&scrMtx);
}

void wetrakr_abrir_sessao(void) { wetrakr_esquecer(); }
