// WETRAKR: Continuar assistindo, Planning (watchlist), historico e scrobble
// (espelho de simkl.h, usando o contrato da API v1 de NuvioTV PR #4003).
#ifndef NV_WETRAKR_H
#define NV_WETRAKR_H
#include "catalogo.h"
#include "vistoep.h"
#include <stddef.h>
#include <stdint.h>

int wetrakr_ativo(void);
int wetrakr_aguardando(void);

#define WETRAKR_VINCULE "Vincule o WeTrakr em Ajustes"
const char *wetrakr_aviso_sem_vinculo(int querWetrakr);

// --- Leitores puros (sem rede) ---
int wetrakr_ler_playback(const char *json, int serie, CatItem *dst, int max);
int wetrakr_ler_assistindo(const char *json, CatItem *dst, int max);
int wetrakr_ler_planning(const char *json, int serie, CatItem *dst, int max);

// --- Montadores de corpo JSON ---
int wetrakr_corpo_scrobble(char *dst, size_t tam, const char *id, double pct);
int wetrakr_corpo_lista(char *dst, size_t tam, const char *imdb,
                        const char *tipo, int adicionar);
int wetrakr_corpo_historico_eps(char *dst, size_t tam, const char *imdb,
                                const VistoPar *pares, int qtd, int visto);
int wetrakr_corpo_historico_titulo(char *dst, size_t tam, const char *imdb,
                                   const char *tipo, int visto);

// --- Leituras de rede (bloqueiam; chamar so de worker) ---
int wetrakr_continuar(CatItem *saida, int max);
int wetrakr_e_a_seguir(const char *id);
int wetrakr_planning(CatItem *saida, int max);
int wetrakr_na_planning(const char *imdb);

// --- Escritas assincronas (nao bloqueiam) ---
enum { WTK_OP_NENHUMA = 0, WTK_OP_PENDENTE, WTK_OP_CONFIRMADA, WTK_OP_FALHA };
int wetrakr_lista_tipo(const char *imdb, const char *tipo, int adicionar);
int wetrakr_lista_estado(void);
int wetrakr_playback_remover(const char *id);

// --- Historico sincrono (chamar so de worker) ---
int wetrakr_episodios_marcar(const char *imdb, const VistoPar *pares, int qtd, int visto);
int wetrakr_titulo_marcar(const char *imdb, const char *tipo, int visto);

// --- Scrobble do player (mesma interface de simkl_scrobble) ---
int  wetrakr_scrobble(int evento, const char *id, double posSeg, double durSeg,
                      double assistidoSeg, int assistiu);
void wetrakr_scrobble_retentar(void);
void wetrakr_scrobble_drenar(unsigned ms);

void wetrakr_esquecer(void);
void wetrakr_abrir_sessao(void);

#endif
