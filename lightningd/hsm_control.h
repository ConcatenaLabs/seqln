#ifndef LIGHTNING_LIGHTNINGD_HSM_CONTROL_H
#define LIGHTNING_LIGHTNINGD_HSM_CONTROL_H
#include "config.h"
#include <ccan/short_types/short_types.h>

struct lightningd;
struct node_id;
struct ext_key;

/* Ask HSM for a new fd for a subdaemon to use. */
int hsm_get_client_fd(struct lightningd *ld,
		      const struct node_id *id,
		      u64 dbid,
		      u64 permissions);

/* Ask HSM for an fd for a global subdaemon to use (gossipd, connectd) */
int hsm_get_global_fd(struct lightningd *ld, u64 permissions);

/* Is this capability supported by the HSM? (So far, always a message
 * number) */
bool hsm_capable(struct lightningd *ld, u32 msgtype);

struct ext_key *hsm_init(struct lightningd *ld);
void hsm_async_shutdown(struct lightningd *ld);

/* If an async HSM request is pending when hsmd fails or closes, log the
 * matching "EOF reading from HSM after <req>" diagnostic once. */
void hsm_async_log_eof(struct lightningd *ld);

/* Send request to hsmd, get response. */
const u8 *hsm_sync_req(const tal_t *ctx,
		       struct lightningd *ld,
		       const u8 *msg TAKES);

/* Send request to hsmd asynchronously on the dedicated master connection.
 * If @ctx is freed before the reply arrives, @cb is not called.
 * @cb runs inside a wallet DB transaction. */
#define hsm_req(ctx, ld, msg, cb, cb_arg)				\
	hsm_req_((ctx), (ld), (msg),					\
		 typesafe_cb_preargs(void, void *, (cb), (cb_arg),	\
				     const u8 *),			\
		 (cb_arg))

void hsm_req_(const tal_t *ctx,
	      struct lightningd *ld,
	      const u8 *msg TAKES,
	      void (*cb)(const u8 *reply, void *cb_arg),
	      void *cb_arg);

void bip32_pubkey(struct lightningd *ld, struct pubkey *pubkey, u32 index);
void bip86_pubkey(struct lightningd *ld, struct pubkey *pubkey, u32 index);

#endif /* LIGHTNING_LIGHTNINGD_HSM_CONTROL_H */
