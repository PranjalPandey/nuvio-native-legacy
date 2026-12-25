// Vincular o WeTrakr na propria TV pelo fluxo OAuth Device Code (PR #4003).
//
// API v1 (https://api.wetrakr.com), todos os pedidos com:
//   wetrakr-api-key: <NV_WETRAKR_CLIENT_ID>
//   wetrakr-api-version: 1
//   Accept: application/json
//
// Fluxo:
//   POST /oauth/device/code   {"client_id":"..."}
//     -> {device_code, user_code, verification_url, expires_in, interval}
//   POST /oauth/device/token  {"code":"...","client_id":"..."}
//     -> 2xx: {access_token, refresh_token|new_refresh_token, token_type, expires_in}
//     -> 400: pendente | 429: devagar (+5 s) | 418: negado | 404/409/410: expirado
//   POST /oauth/token/refresh {"refresh_token":"..."}
//   POST /oauth/logout        {"refresh_token":"..."} (+ Authorization: Bearer)
//
// Persistido por perfil em wetrakr-p<N>.txt (access/refresh/expires_at).
#ifndef NV_WETRAKRAUTH_H
#define NV_WETRAKRAUTH_H
#include <stddef.h>
#include <stdint.h>

typedef enum {
  WTK_PARADO = 0,
  WTK_PEDINDO,
  WTK_AGUARDANDO,
  WTK_LIGADO,
  WTK_ERRO
} WtkEstado;

typedef enum {
  WTK_POLL_ESPERA = 0,
  WTK_POLL_OK,
  WTK_POLL_LENTO,
  WTK_POLL_NEGADO,
  WTK_POLL_EXPIRADO,
  WTK_POLL_FALHA
} WtkPoll;

WtkPoll wetrakrauth_classificar(int st, const char *corpo,
                                char *access, size_t tamAccess,
                                char *refresh, size_t tamRefresh,
                                long long *expiresIn);
int wetrakrauth_restante_s(void);

void wetrakrauth_comecar(void);
void wetrakrauth_passo(unsigned agoraMs);

WtkEstado   wetrakrauth_estado(void);
const char *wetrakrauth_codigo(void);
const char *wetrakrauth_url(void);
const char *wetrakrauth_erro(void);

void wetrakrauth_cancelar(void);
int  wetrakrauth_carregar(void);
int  wetrakrauth_ativo(void);
const char *wetrakrauth_cliente(void);

// Copia access token + geracao (sob trava). dst NULL so le a geracao.
unsigned long long wetrakrauth_credencial_copiar(char *dst, size_t tam);
// Copia access token valido; se expirar em <= 1 h (ou forceRefresh != 0),
// tenta POST /oauth/token/refresh de forma serializada. NUNCA chamar da UI.
int wetrakrauth_token_valido(char *dst, size_t tam,
                             unsigned long long *geracaoOut,
                             int forceRefresh);
// Desfaz o vinculo de TODOS os perfis (logout global).
void wetrakrauth_esquecer(void);
// Desconecta apenas o perfil ativo (dispara POST /oauth/logout).
void wetrakrauth_desconectar(void);
// Desfaz o vinculo do perfil atual apenas se a credencial ainda for `cred`.
int  wetrakrauth_invalidar_se(unsigned long long cred);
// Por perfil (wetrakr-p<N>.txt).
int  wetrakrauth_carregar_perfil(int perfil);
int  wetrakrauth_trocar_perfil(int perfil);

#endif
