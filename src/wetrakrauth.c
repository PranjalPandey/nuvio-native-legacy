#include "wetrakrauth.h"
#include "perfisessao.h"
#include "idioma.h"
#include "dados.h"
#include "rede.h"
#include "js.h"
#include "jsw.h"
#include "credfio.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include <time.h>

#ifndef NV_WETRAKR_CLIENT_ID
#define NV_WETRAKR_CLIENT_ID ""
#endif

#define WTK_BASE "https://api.wetrakr.com"
#define WTK_ARQ_FMT "wetrakr-p%d.txt"
#define WTK_PERFIS 16
#define WTK_POLL_MS 5000u
#define WTK_LIMITE_PADRAO_MS 900000u
#define WTK_REFRESH_MARGEM_S 3600LL
#define WTK_EXPIRA_PADRAO_S (7LL * 24LL * 3600LL)
#define WTK_FALHAS_MAX 8

static WtkEstado estado = WTK_PARADO;
static char userCode[48];
static char url[256];
static char erro[200];
static char accessToken[512];
static char refreshToken[512];
static long long expiraEm;
static unsigned long long credGeracao = 1;

static unsigned proximoPoll, comecouMs, limiteMs = WTK_LIMITE_PADRAO_MS, passoMs = WTK_POLL_MS;
static unsigned ultimoAgora;
static int falhasSeguidas;

static pthread_t fio;
static int fioVivo, fioPronto, tokenNovo;

static int perfil = 1;
static unsigned geracao, gerFio;
static int perfilFio;
static char deviceCodeFio[256];
static pthread_mutex_t trava = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t refreshTrava = PTHREAD_MUTEX_INITIALIZER;

extern int sessao_identidade_local_copiar(char *, size_t, char *, size_t) NV_PERFIL_OPCIONAL;
extern const char *sessao_usuario(void) NV_PERFIL_OPCIONAL;
static char usuarioFio[80], usuarioEstado[80];

static void usuarioCopiar(char dst[80]) {
  char jwt[3000];
  dst[0] = 0;
  if (sessao_identidade_local_copiar) {
    sessao_identidade_local_copiar(dst, 80, jwt, sizeof jwt);
    memset(jwt, 0, sizeof jwt);
  } else if (sessao_usuario) snprintf(dst, 80, "%s", sessao_usuario());
}
static int mesmaConta(const char *usuario) {
  char atual[80];
  usuarioCopiar(atual);
  return !strcmp(usuario, atual);
}

const char *wetrakrauth_cliente(void) { return NV_WETRAKR_CLIENT_ID; }

typedef struct { char s[40]; } WtkNome;
static WtkNome arq(int p) {
  WtkNome n;
  snprintf(n.s, sizeof n.s, WTK_ARQ_FMT, p);
  return n;
}

static void gravarEm(int p, const char *at, const char *rt, long long exp) {
  char buf[1200];
  snprintf(buf, sizeof buf, "%s\n%s\n%lld\n", at ? at : "", rt ? rt : "", exp);
  dados_gravar(arq(p).s, buf);
}

static int urlVerificacaoValida(const char *u) {
  const char *h, *fim;
  size_t n;
  if (!u || strncmp(u, "https://", 8)) return 0;
  h = u + 8;
  fim = h + strcspn(h, "/?#");
  if (memchr(h, '@', (size_t)(fim - h))) return 0;
  n = (size_t)(fim - h);
  if (n == 11 && !strncasecmp(h, "wetrakr.com", 11)) return 1;
  if (n > 12 && !strncasecmp(fim - 12, ".wetrakr.com", 12)) return 1;
  return 0;
}

static int postarJson(const char *caminho, const char *corpo, const char *bearer,
                      int *status, char **respCorpo) {
  char full[320], hKey[256], hAuth[600];
  const char *cab[6];
  int nc = 0;
  RedePedido ped;
  RedeResposta resp;
  memset(&ped, 0, sizeof ped);
  memset(&resp, 0, sizeof resp);
  if (status) *status = 0;
  if (respCorpo) *respCorpo = NULL;
  snprintf(full, sizeof full, "%s%s", WTK_BASE, caminho);
  snprintf(hKey, sizeof hKey, "wetrakr-api-key: %s", NV_WETRAKR_CLIENT_ID);
  cab[nc++] = "Accept: application/json";
  cab[nc++] = "Content-Type: application/json";
  cab[nc++] = hKey;
  cab[nc++] = "wetrakr-api-version: 1";
  if (bearer && bearer[0]) {
    snprintf(hAuth, sizeof hAuth, "Authorization: Bearer %s", bearer);
    cab[nc++] = hAuth;
  }
  cab[nc] = NULL;
  ped.metodo = "POST";
  ped.url = full;
  ped.cabecalhos = cab;
  ped.corpo = corpo ? corpo : "{}";
  ped.n_corpo = strlen((const char *)ped.corpo);
  ped.prazo_ms = 20000;
  ped.seguir = 0;
  if (!rede_pedir(&ped, &resp) || resp.erro != REDE_OK) {
    rede_resposta_limpar(&resp);
    return 0;
  }
  if (status) *status = resp.status;
  if (respCorpo) {
    *respCorpo = resp.corpo;
    resp.corpo = NULL;
  }
  rede_resposta_limpar(&resp);
  return 1;
}

WtkPoll wetrakrauth_classificar(int st, const char *corpo,
                                char *at, size_t tamAt,
                                char *rt, size_t tamRt,
                                long long *expiresIn) {
  char tkType[32] = "";
  if (at && tamAt) at[0] = 0;
  if (rt && tamRt) rt[0] = 0;
  if (expiresIn) *expiresIn = 0;
  if (st >= 200 && st <= 299 && corpo) {
    if (js_texto_raiz(corpo, "token_type", tkType, sizeof tkType) &&
        strcasecmp(tkType, "Bearer") != 0)
      return WTK_POLL_FALHA;
    if (!at || !js_texto_raiz(corpo, "access_token", at, tamAt) || !at[0])
      return WTK_POLL_FALHA;
    if (rt && tamRt) {
      if (!js_texto_raiz(corpo, "new_refresh_token", rt, tamRt) || !rt[0])
        js_texto_raiz(corpo, "refresh_token", rt, tamRt);
    }
    if (expiresIn) {
      double e = js_num(corpo, NULL, "expires_in", 0.0);
      *expiresIn = e > 0.0 ? (long long)e : WTK_EXPIRA_PADRAO_S;
    }
    return WTK_POLL_OK;
  }
  if (st == 400) return WTK_POLL_ESPERA;
  if (st == 429) return WTK_POLL_LENTO;
  if (st == 418 || st == 401 || st == 403 || st == 423) return WTK_POLL_NEGADO;
  if (st == 404 || st == 409 || st == 410) return WTK_POLL_EXPIRADO;
  return WTK_POLL_FALHA;
}

int wetrakrauth_restante_s(void) {
  unsigned corrido;
  if (estado != WTK_AGUARDANDO || !limiteMs) return -1;
  corrido = ultimoAgora - comecouMs;
  if (corrido >= limiteMs) return 0;
  return (int)((limiteMs - corrido) / 1000u);
}

int wetrakrauth_ativo(void) {
  int ok;
  pthread_mutex_lock(&trava);
  ok = (accessToken[0] != 0 || refreshToken[0] != 0);
  pthread_mutex_unlock(&trava);
  return ok;
}

unsigned long long wetrakrauth_credencial_copiar(char *dst, size_t tam) {
  unsigned long long g;
  pthread_mutex_lock(&trava);
  g = credGeracao;
  if (dst && tam) snprintf(dst, tam, "%s", accessToken);
  pthread_mutex_unlock(&trava);
  return g;
}

int wetrakrauth_token_valido(char *dst, size_t tam,
                             unsigned long long *geracaoOut,
                             int forceRefresh) {
  char rt[sizeof refreshToken], at[sizeof accessToken], *resp = NULL;
  unsigned long long ger;
  long long exp, agora;
  int st = 0, pLocal, ok;
  Jsw w;
  if (dst && tam) dst[0] = 0;
  if (geracaoOut) *geracaoOut = 0;

  pthread_mutex_lock(&trava);
  ger = credGeracao;
  snprintf(at, sizeof at, "%s", accessToken);
  snprintf(rt, sizeof rt, "%s", refreshToken);
  exp = expiraEm;
  pLocal = perfil;
  pthread_mutex_unlock(&trava);

  if (!at[0] && !rt[0]) return 0;
  agora = (long long)time(NULL);
  if (!forceRefresh && at[0] && (exp - agora > WTK_REFRESH_MARGEM_S)) {
    if (dst && tam) snprintf(dst, tam, "%s", at);
    if (geracaoOut) *geracaoOut = ger;
    return 1;
  }

  pthread_mutex_lock(&refreshTrava);
  pthread_mutex_lock(&trava);
  if (perfil != pLocal) {
    pthread_mutex_unlock(&trava);
    pthread_mutex_unlock(&refreshTrava);
    return 0;
  }
  if (credGeracao != ger && accessToken[0] && (expiraEm - (long long)time(NULL) > WTK_REFRESH_MARGEM_S)) {
    if (dst && tam) snprintf(dst, tam, "%s", accessToken);
    if (geracaoOut) *geracaoOut = credGeracao;
    pthread_mutex_unlock(&trava);
    pthread_mutex_unlock(&refreshTrava);
    return 1;
  }
  snprintf(rt, sizeof rt, "%s", refreshToken);
  snprintf(at, sizeof at, "%s", accessToken);
  ger = credGeracao;
  pthread_mutex_unlock(&trava);

  if (!rt[0]) {
    pthread_mutex_unlock(&refreshTrava);
    if (!forceRefresh && at[0]) {
      if (dst && tam) snprintf(dst, tam, "%s", at);
      if (geracaoOut) *geracaoOut = ger;
      return 1;
    }
    return 0;
  }

  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  jsw_cs(&w, "refresh_token", rt);
  jsw_obj_fim(&w);
  ok = postarJson("/oauth/token/refresh", jsw_texto_final(&w), NULL, &st, &resp);
  jsw_livre(&w);

  if (!ok) {
    free(resp);
    pthread_mutex_unlock(&refreshTrava);
    if (!forceRefresh && at[0] && exp > agora) {
      if (dst && tam) snprintf(dst, tam, "%s", at);
      if (geracaoOut) *geracaoOut = ger;
      return 1;
    }
    return 0;
  }

  if (st >= 200 && st <= 299 && resp) {
    char novoAt[sizeof accessToken], novoRt[sizeof refreshToken];
    long long novoExpIn = 0;
    WtkPoll r = wetrakrauth_classificar(st, resp, novoAt, sizeof novoAt,
                                        novoRt, sizeof novoRt, &novoExpIn);
    free(resp);
    if (r == WTK_POLL_OK) {
      long long novoExp = (long long)time(NULL) + (novoExpIn > 0 ? novoExpIn : WTK_EXPIRA_PADRAO_S);
      if (!novoRt[0]) snprintf(novoRt, sizeof novoRt, "%s", rt);
      pthread_mutex_lock(&trava);
      if (perfil == pLocal && credGeracao == ger) {
        snprintf(accessToken, sizeof accessToken, "%s", novoAt);
        snprintf(refreshToken, sizeof refreshToken, "%s", novoRt);
        expiraEm = novoExp;
        credGeracao++;
        estado = WTK_LIGADO;
        gravarEm(pLocal, accessToken, refreshToken, expiraEm);
        if (dst && tam) snprintf(dst, tam, "%s", accessToken);
        if (geracaoOut) *geracaoOut = credGeracao;
      }
      pthread_mutex_unlock(&trava);
      pthread_mutex_unlock(&refreshTrava);
      return 1;
    }
    pthread_mutex_unlock(&refreshTrava);
    return 0;
  }
  free(resp);
  if (st == 400 || st == 401) {
    wetrakrauth_invalidar_se(ger);
  }
  pthread_mutex_unlock(&refreshTrava);
  return 0;
}

int wetrakrauth_carregar(void) {
  char *b, *l1, *l2, *l3;
  int p;
  pthread_mutex_lock(&trava);
  p = perfil;
  pthread_mutex_unlock(&trava);
  b = dados_ler(arq(p).s);
  if (!b) return 0;
  l1 = b;
  l2 = strchr(l1, '\n');
  if (l2) *l2++ = 0;
  l3 = l2 ? strchr(l2, '\n') : NULL;
  if (l3) *l3++ = 0;
  l1[strcspn(l1, "\r\n")] = 0;
  if (l2) l2[strcspn(l2, "\r\n")] = 0;
  pthread_mutex_lock(&trava);
  if (perfil == p) {
    snprintf(accessToken, sizeof accessToken, "%s", l1);
    snprintf(refreshToken, sizeof refreshToken, "%s", l2 ? l2 : "");
    expiraEm = l3 ? atoll(l3) : 0;
    credGeracao++;
    estado = (accessToken[0] || refreshToken[0]) ? WTK_LIGADO : WTK_PARADO;
  }
  pthread_mutex_unlock(&trava);
  free(b);
  return wetrakrauth_ativo();
}

int wetrakrauth_carregar_perfil(int p) {
  pthread_mutex_lock(&trava);
  perfil = p > 0 ? p : 1;
  geracao++;
  accessToken[0] = 0;
  refreshToken[0] = 0;
  expiraEm = 0;
  userCode[0] = 0;
  url[0] = 0;
  erro[0] = 0;
  estado = WTK_PARADO;
  credGeracao++;
  pthread_mutex_unlock(&trava);
  return wetrakrauth_carregar();
}

int wetrakrauth_trocar_perfil(int p) {
  int antes, eraAtivo, agoraAtivo;
  if (p <= 0) p = 1;
  pthread_mutex_lock(&trava);
  antes = perfil;
  eraAtivo = accessToken[0] != 0 || refreshToken[0] != 0 || estado == WTK_LIGADO;
  pthread_mutex_unlock(&trava);
  if (antes == p) return 0;
  agoraAtivo = wetrakrauth_carregar_perfil(p);
  return eraAtivo || agoraAtivo;
}

int wetrakrauth_invalidar_se(unsigned long long cred) {
  int desfez = 0;
  pthread_mutex_lock(&trava);
  if (credGeracao == cred && (accessToken[0] || refreshToken[0])) {
    accessToken[0] = 0;
    refreshToken[0] = 0;
    expiraEm = 0;
    credGeracao++;
    estado = WTK_PARADO;
    dados_apagar(arq(perfil).s);
    desfez = 1;
  }
  pthread_mutex_unlock(&trava);
  if (desfez) { printf("[wetrakr] sessao revogada (401); vinculo limpo\n"); fflush(stdout); }
  return desfez;
}

static void *fioLogout(void *arg) {
  char *buf = (char *)arg;
  char *sep = strchr(buf, '\n');
  char *at = buf, *rt = sep ? sep + 1 : "";
  Jsw w;
  int st = 0;
  if (sep) *sep = 0;
  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  jsw_cs(&w, "refresh_token", rt);
  jsw_obj_fim(&w);
  postarJson("/oauth/logout", jsw_texto_final(&w), at, &st, NULL);
  jsw_livre(&w);
  memset(buf, 0, strlen(buf));
  free(buf);
  return NULL;
}

void wetrakrauth_desconectar(void) {
  char at[sizeof accessToken], rt[sizeof refreshToken];
  int p;
  pthread_mutex_lock(&trava);
  snprintf(at, sizeof at, "%s", accessToken);
  snprintf(rt, sizeof rt, "%s", refreshToken);
  p = perfil;
  accessToken[0] = 0;
  refreshToken[0] = 0;
  expiraEm = 0;
  userCode[0] = 0;
  url[0] = 0;
  erro[0] = 0;
  estado = WTK_PARADO;
  geracao++;
  credGeracao++;
  pthread_mutex_unlock(&trava);
  dados_apagar(arq(p).s);
  if (rt[0]) {
    size_t n = strlen(at) + 1 + strlen(rt) + 1;
    char *buf = (char *)malloc(n);
    pthread_t fl;
    if (buf) {
      snprintf(buf, n, "%s\n%s", at, rt);
      if (pthread_create(&fl, NULL, fioLogout, buf) == 0) pthread_detach(fl);
      else free(buf);
    }
  }
}

void wetrakrauth_esquecer(void) {
  int i;
  pthread_mutex_lock(&trava);
  accessToken[0] = 0;
  refreshToken[0] = 0;
  expiraEm = 0;
  userCode[0] = 0;
  url[0] = 0;
  erro[0] = 0;
  estado = WTK_PARADO;
  geracao++;
  credGeracao++;
  pthread_mutex_unlock(&trava);
  for (i = 0; i <= WTK_PERFIS; i++) dados_apagar(arq(i).s);
}

static void *fioPedirCodigo(void *arg) {
  char *resp = NULL;
  int st = 0, ok;
  Jsw w;
  (void)arg;
  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  jsw_cs(&w, "client_id", NV_WETRAKR_CLIENT_ID);
  jsw_obj_fim(&w);
  ok = postarJson("/oauth/device/code", jsw_texto_final(&w), NULL, &st, &resp);
  jsw_livre(&w);

  pthread_mutex_lock(&trava);
  if (gerFio == geracao && mesmaConta(usuarioFio)) {
    if (!ok || !resp) {
      snprintf(erro, sizeof erro, "%s", i18n("Sem resposta do WeTrakr."));
      estado = WTK_ERRO;
    } else if (st == 401 || st == 403 || st == 423) {
      snprintf(erro, sizeof erro, "%s", i18n("Chave do WeTrakr inválida."));
      estado = WTK_ERRO;
    } else if (st == 429) {
      snprintf(erro, sizeof erro, "%s", i18n("Muitos pedidos ao WeTrakr. Tente depois."));
      estado = WTK_ERRO;
    } else if (st >= 200 && st <= 299) {
      char dc[256] = "", uc[48] = "", vu[220] = "";
      double exp = js_num(resp, NULL, "expires_in", 0.0);
      double iv = js_num(resp, NULL, "interval", 5.0);
      if (js_texto_raiz(resp, "device_code", dc, sizeof dc) &&
          js_texto_raiz(resp, "user_code", uc, sizeof uc) &&
          js_texto_raiz(resp, "verification_url", vu, sizeof vu) &&
          urlVerificacaoValida(vu) && exp > 0.0 && iv >= 1.0 && iv <= 3600.0) {
        snprintf(deviceCodeFio, sizeof deviceCodeFio, "%s", dc);
        snprintf(userCode, sizeof userCode, "%s", uc);
        snprintf(url, sizeof url, "%s%scode=%s", vu, strchr(vu, '?') ? "&" : "?", uc);
        passoMs = (unsigned)(iv * 1000.0);
        limiteMs = (unsigned)(exp * 1000.0);
        comecouMs = ultimoAgora;
        proximoPoll = ultimoAgora + passoMs;
        falhasSeguidas = 0;
        estado = WTK_AGUARDANDO;
      } else {
        snprintf(erro, sizeof erro, "%s", i18n("Resposta inválida do WeTrakr."));
        estado = WTK_ERRO;
      }
    } else {
      snprintf(erro, sizeof erro, "%s (HTTP %d)", i18n("Erro ao conectar ao WeTrakr"), st);
      estado = WTK_ERRO;
    }
  }
  fioPronto = 1;
  pthread_mutex_unlock(&trava);
  free(resp);
  return NULL;
}

static void *fioPoll(void *arg) {
  char dc[256], *resp = NULL;
  int st = 0, ok;
  Jsw w;
  (void)arg;
  pthread_mutex_lock(&trava);
  snprintf(dc, sizeof dc, "%s", deviceCodeFio);
  pthread_mutex_unlock(&trava);

  jsw_iniciar(&w);
  jsw_obj_ini(&w);
  jsw_cs(&w, "code", dc);
  jsw_cs(&w, "client_id", NV_WETRAKR_CLIENT_ID);
  jsw_obj_fim(&w);
  ok = postarJson("/oauth/device/token", jsw_texto_final(&w), NULL, &st, &resp);
  jsw_livre(&w);

  pthread_mutex_lock(&trava);
  if (gerFio == geracao && mesmaConta(usuarioFio) && estado == WTK_AGUARDANDO) {
    if (!ok) {
      if (++falhasSeguidas >= WTK_FALHAS_MAX) {
        snprintf(erro, sizeof erro, "%s", i18n("Sem resposta do WeTrakr."));
        estado = WTK_ERRO;
      }
    } else {
      char at[sizeof accessToken], rt[sizeof refreshToken];
      long long expIn = 0;
      WtkPoll p = wetrakrauth_classificar(st, resp, at, sizeof at, rt, sizeof rt, &expIn);
      if (p == WTK_POLL_OK) {
        falhasSeguidas = 0;
        snprintf(accessToken, sizeof accessToken, "%s", at);
        snprintf(refreshToken, sizeof refreshToken, "%s", rt);
        expiraEm = (long long)time(NULL) + (expIn > 0 ? expIn : WTK_EXPIRA_PADRAO_S);
        credGeracao++;
        gravarEm(perfilFio, accessToken, refreshToken, expiraEm);
        tokenNovo = 1;
        estado = WTK_LIGADO;
      } else if (p == WTK_POLL_ESPERA) {
        falhasSeguidas = 0;
      } else if (p == WTK_POLL_LENTO) {
        falhasSeguidas = 0;
        passoMs += 5000u;
        if (passoMs > 3600000u) passoMs = 3600000u;
      } else if (p == WTK_POLL_NEGADO) {
        snprintf(erro, sizeof erro, "%s", i18n("Autorização recusada no WeTrakr."));
        estado = WTK_ERRO;
      } else if (p == WTK_POLL_EXPIRADO) {
        snprintf(erro, sizeof erro, "%s", i18n("Código do WeTrakr expirou."));
        estado = WTK_ERRO;
      } else if (++falhasSeguidas >= WTK_FALHAS_MAX) {
        snprintf(erro, sizeof erro, "%s", i18n("Erro ao conectar ao WeTrakr."));
        estado = WTK_ERRO;
      }
    }
    proximoPoll = ultimoAgora + passoMs;
  }
  fioPronto = 1;
  pthread_mutex_unlock(&trava);
  free(resp);
  return NULL;
}

void wetrakrauth_comecar(void) {
  if (!NV_WETRAKR_CLIENT_ID[0]) {
    pthread_mutex_lock(&trava);
    snprintf(erro, sizeof erro, "%s", i18n("App compilado sem NV_WETRAKR_CLIENT_ID."));
    estado = WTK_ERRO;
    pthread_mutex_unlock(&trava);
    return;
  }
  pthread_mutex_lock(&trava);
  if (fioVivo) { pthread_mutex_unlock(&trava); return; }
  geracao++;
  gerFio = geracao;
  perfilFio = perfil;
  usuarioCopiar(usuarioEstado);
  snprintf(usuarioFio, sizeof usuarioFio, "%s", usuarioEstado);
  userCode[0] = 0; url[0] = 0; erro[0] = 0; deviceCodeFio[0] = 0;
  falhasSeguidas = 0;
  tokenNovo = 0;
  fioPronto = 0;
  estado = WTK_PEDINDO;
  if (pthread_create(&fio, NULL, fioPedirCodigo, NULL) == 0) fioVivo = 1;
  else {
    snprintf(erro, sizeof erro, "%s", i18n("Sem fio para falar com o servidor."));
    estado = WTK_ERRO;
  }
  pthread_mutex_unlock(&trava);
}

void wetrakrauth_passo(unsigned agoraMs) {
  ultimoAgora = agoraMs;
  pthread_mutex_lock(&trava);
  if (fioVivo && fioPronto) {
    pthread_t f = fio;
    fioVivo = 0; fioPronto = 0;
    pthread_mutex_unlock(&trava);
    pthread_join(f, NULL);
    pthread_mutex_lock(&trava);
  }
  if (estado == WTK_AGUARDANDO && !fioVivo) {
    if (agoraMs - comecouMs >= limiteMs) {
      snprintf(erro, sizeof erro, "%s", i18n("Código do WeTrakr expirou."));
      estado = WTK_ERRO;
    } else if ((int)(agoraMs - proximoPoll) >= 0) {
      gerFio = geracao;
      perfilFio = perfil;
      fioPronto = 0;
      if (pthread_create(&fio, NULL, fioPoll, NULL) == 0) fioVivo = 1;
    }
  }
  if (tokenNovo) {
    tokenNovo = 0;
    printf("[wetrakr] vinculo concluido (perfil %d)\n", perfil);
    fflush(stdout);
  }
  pthread_mutex_unlock(&trava);
}

void wetrakrauth_cancelar(void) {
  pthread_mutex_lock(&trava);
  geracao++;
  userCode[0] = 0; url[0] = 0; erro[0] = 0; deviceCodeFio[0] = 0;
  estado = (accessToken[0] || refreshToken[0]) ? WTK_LIGADO : WTK_PARADO;
  pthread_mutex_unlock(&trava);
}

WtkEstado   wetrakrauth_estado(void) { return estado; }
const char *wetrakrauth_codigo(void) { return userCode; }
const char *wetrakrauth_url(void)    { return url; }
const char *wetrakrauth_erro(void)   { return erro; }
