#ifndef LIGHTNING_LIGHTNINGD_CHAINTOPOLOGY_H
#define LIGHTNING_LIGHTNINGD_CHAINTOPOLOGY_H
#include "config.h"
#include <lightningd/watch.h>

struct bitcoin_tx;
struct bitcoind;
struct command;
struct lightningd;
struct peer;
struct txwatch;
struct scriptpubkeywatch;
struct wallet;

/* We keep the last three in case there are outliers (for min/max) */
#define FEE_HISTORY_NUM 3

/* EXCHANGE_RATE_SCALE and the meaning of a rate: common/amount.h. */

/* One entry of the fee-asset whitelist, keyed by the 33-byte elements asset
 * tag (0x01 || byte-reversed display id).  Fed by the node's
 * `getfeeexchangerates` RPC, refreshed on the feerate poll timer. */
struct asset_fee_rate {
	u8 asset[33];
	u64 scaled_value;
};

/* Return value of outgoing_tx->refresh callback */
enum refresh_result {
	/* Delete this outgoing_tx; do not broadcast. */
	REFRESH_DELETE,
	/* Broadcast otx->tx as usual. */
	REFRESH_SEND,
	/* Defer sending otx->tx while an async refresh is in flight. */
	REFRESH_DEFER,
};

/* Off topology->outgoing_txs */
struct outgoing_tx {
	struct channel *channel;
	const struct bitcoin_tx *tx;
	struct bitcoin_txid txid;
	struct bitcoin_txid *prev_txids;
	bool in_map;
	bool sent_once;
	u32 minblock;
	bool allowhighfees;
	const char *cmd_id;
	bool (*finished)(struct channel *channel, const struct bitcoin_tx *,
			 bool success, const char *err, void *arg);
	enum refresh_result (*refresh)(struct channel *, struct outgoing_tx *, void *arg);
	void *cbarg;
};

struct block {
	u32 height;

	/* Actual header. */
	struct bitcoin_block_hdr hdr;

	/* Previous block (if any). */
	struct block *prev;

	/* Next block (if any). */
	struct block *next;

	/* Key for hash table */
	struct bitcoin_blkid blkid;

	/* Full copy of txs (freed in filter_block_txs) */
	struct bitcoin_tx **full_txs;
	struct bitcoin_txid *txids;
};

/* Hash blocks by sha */
static inline const struct bitcoin_blkid *keyof_block_map(const struct block *b)
{
	return &b->blkid;
}

static inline size_t hash_sha(const struct bitcoin_blkid *key)
{
	size_t ret;

	memcpy(&ret, key, sizeof(ret));
	return ret;
}

static inline bool block_eq(const struct block *b, const struct bitcoin_blkid *key)
{
	return bitcoin_blkid_eq(&b->blkid, key);
}
HTABLE_DEFINE_NODUPS_TYPE(struct block, keyof_block_map, hash_sha, block_eq,
			  block_map);

/* Hash blocks by sha */
static inline const struct bitcoin_txid *keyof_outgoing_tx_map(const struct outgoing_tx *t)
{
	return &t->txid;
}

static inline size_t outgoing_tx_hash_sha(const struct bitcoin_txid *key)
{
	size_t ret;
	memcpy(&ret, key, sizeof(ret));
	return ret;
}

static inline bool outgoing_tx_eq(const struct outgoing_tx *b, const struct bitcoin_txid *key)
{
	return bitcoin_txid_eq(&b->txid, key);
}
HTABLE_DEFINE_DUPS_TYPE(struct outgoing_tx, keyof_outgoing_tx_map,
			outgoing_tx_hash_sha, outgoing_tx_eq,
			outgoing_tx_map);

/* Our plugins give us a series of blockcount, feerate pairs. */
struct feerate_est {
	u32 blockcount;
	u32 rate;
};

struct chain_topology {
	struct lightningd *ld;
	struct block *root;
	struct block *tip;
	struct bitcoin_blkid prev_tip;
	struct block_map *block_map;

	/* This is the lowest feerate that bitcoind is saying will broadcast. */
	u32 feerate_floor;

	/* We keep last three feerates we got: this is useful for min/max. */
	struct feerate_est *feerates[FEE_HISTORY_NUM];

	/* We keep a smoothed feerate: this is useful when we're going to
	 * suggest feerates / check feerates from our peers. */
	struct feerate_est *smoothed_feerates;

	/* Any-asset fee exchange rates (tal_arr), refreshed on the same poll
	 * timer as feerates.  The policy asset is NOT stored here (it is always
	 * EXCHANGE_RATE_SCALE); a NULL/empty array means the backend has no
	 * whitelist (or we haven't polled yet). */
	struct asset_fee_rate *asset_fee_rates;

	/* Where to log things. */
	struct logger *log;

	/* How often to poll. */
	u32 poll_seconds;

	/* struct sync_waiters waiting for us to catch up with bitcoind (and
	 * once that has caught up with the network).  NULL if we're already
	 * caught up. */
	struct list_head *sync_waiters;

	/* The bitcoind. */
	struct bitcoind *bitcoind;

	/* Timers we're running. */
	struct oneshot *checkchain_timer, *extend_timer, *updatefee_timer, *rebroadcast_timer;

	/* Parent context for requests (to bcli plugin) we have outstanding. */
	tal_t *request_ctx;

	/* Bitcoin transactions we're broadcasting */
	struct outgoing_tx_map *outgoing_txs;

	/* Transactions/txos we are watching. */
	struct txwatch_hash *txwatches;
	struct txowatch_hash *txowatches;
	struct scriptpubkeywatch_hash *scriptpubkeywatches;
	struct blockdepthwatch_hash *blockdepthwatches;

	/* The number of headers known to the bitcoin backend at startup. Not
	 * updated after the initial check. */
	u32 headercount;

	/* Progress on routine to look for old missed transactions.  0 = not interested. */
	u32 old_block_scan;

	/* True while extending topo->root backward through orphaned DB history
	 * on a reorg-following chain so transient backend failures or reorgs
	 * always resume rewinding before normal forward syncing resumes. */
	bool rewinding_root;
};

/* Information relevant to locating a TX in a blockchain. */
struct txlocator {

	/* The height of the block that includes this transaction */
	u32 blkheight;

	/* Position of the transaction in the transactions list */
	u32 index;
};

/* Get the minimum feerate that bitcoind will accept */
u32 get_feerate_floor(const struct chain_topology *topo);

/* The lowest commitment feerate (reference atoms per kw) this node proposes
 * as a channel's opener on a Sequentia network, where each peer values the
 * channel asset at its own rate: a feerate just at the relay floor by the
 * opener's rate falls under the floor of a peer that values the asset even
 * slightly lower, so it is half as much again as the floor, which a peer
 * valuing the asset up to a third lower still sees clear its own floor.
 * 0 on other networks (no floor beyond upstream's). */
u32 commitment_feerate_floor(const struct chain_topology *topo);

/* The lowest feerate (reference atoms per kw) this node accepts for a
 * channel's commitment from its opener: on a Sequentia network, the relay
 * floor (whether the commitment relays is all this node can judge, at its
 * own rate); elsewhere the floor for anchor channels and feerate_min() for
 * the rest, as upstream. */
u32 peer_commitment_feerate_min(struct lightningd *ld, bool anchors);

/* The any-asset fee exchange rate for @asset_tag (the 33-byte elements asset
 * tag): the cached rate R the node gives it (the policy asset included, on a
 * Sequentia network; at par elsewhere), or 0 if the node does not accept it
 * for fees.  On a Sequentia network the rates are read before any channel
 * starts, and refreshed on the feerate poll. */
u64 topo_asset_fee_rate(const struct chain_topology *topo, const u8 *asset_tag);

/* A feerate (reference atoms per kw) re-expressed for a channel in `asset`:
 * every feerate a channel's subdaemons see, and every fee of its
 * transactions, is in the channel asset's own atoms, worth what the network
 * asks through this node's exchange rate.  Returns 0 when `feerate` is 0 or
 * the asset has no rate here (not whitelisted, or the cache is not filled
 * yet): callers treat that as "feerate unknown". */
u32 channel_asset_feerate(const struct chain_topology *topo, const u8 *asset,
			  u32 feerate);

/* Ask the backend for the fee exchange rates now, rather than at the next
 * poll. */
void topo_refresh_feeexchangerates(struct chain_topology *topo);

/* This is the number of blocks which would have to be mined to invalidate
 * the tx */
size_t get_tx_depth(const struct chain_topology *topo,
		    const struct bitcoin_txid *txid);

/* Get highest block number. */
u32 get_block_height(const struct chain_topology *topo);

/* SEQUENTIA (SeqLN spec 6.2): Bitcoin-anchor blocks that must bury a funding
 * block before its channel_announcement SCID is published (the SCID must never
 * be invalidated by a reorg, and a certified block can still fall to tail
 * truncation until its anchor is buried).  Small per the spec (1-2). */
#define SEQUENTIA_ANCHOR_BURY_DEPTH 2

/* True if the block at `funding_height` is buried by >= min_anchor_depth
 * Bitcoin-anchor blocks (or is ancient / below our in-memory window). */
bool topo_anchor_buried(const struct chain_topology *topo,
			u32 funding_height, u32 min_anchor_depth);

/* Get the highest block number in the network that we are aware of. Unlike
 * `get_block_height` this takes into consideration the block header counter
 * in the bitcoin backend as well. If an absolute time is required, rather
 * than our current scan position this is preferable since it is far less
 * likely to lag behind the rest of the network.*/
u32 get_network_blockheight(const struct chain_topology *topo);

/* Get feerate estimate for getting a tx in this many blocks */
u32 feerate_for_deadline(const struct chain_topology *topo, u32 blockcount);
u32 smoothed_feerate_for_deadline(const struct chain_topology *topo, u32 blockcount);

/* Get feerate to hit this *block number*. */
u32 feerate_for_target(const struct chain_topology *topo, u64 deadline);

/* Has our feerate estimation failed altogether? */
bool unknown_feerates(const struct chain_topology *topo);

/* Get range of feerates to insist other side abide by for normal channels.
 * If we have to guess, sets *unknown to true, otherwise false. */
u32 feerate_min(struct lightningd *ld, bool *unknown);
u32 feerate_max(struct lightningd *ld, bool *unknown);

/* These return 0 if unknown */
u32 opening_feerate(struct chain_topology *topo);
u32 splice_feerate(struct chain_topology *topo, struct lightningd *ld);
u32 mutual_close_feerate(struct chain_topology *topo);
u32 unilateral_feerate(struct chain_topology *topo, bool option_anchors);
/* For onchain resolution. */
u32 delayed_to_us_feerate(struct chain_topology *topo);
u32 htlc_resolution_feerate(struct chain_topology *topo);
u32 penalty_feerate(struct chain_topology *topo);

/* Usually we set nLocktime to tip (or recent) like bitcoind does */
u32 default_locktime(const struct chain_topology *topo);

/**
 * broadcast_tx - Broadcast a single tx, and rebroadcast as reqd (copies tx).
 * @ctx: context: when this is freed, callback/retransmission don't happen.
 * @topo: topology
 * @channel: the channel responsible for this (stop broadcasting if freed).
 * @tx: the transaction
 * @cmd_id: the JSON command id which triggered this (or NULL).
 * @allowhighfees: set to true to override the high-fee checks in the backend.
 * @minblock: minimum block we can send it at (or 0).
 * @finished: if non-NULL, call every time sendrawtransaction returns; if it returns true, don't rebroadcast.
 * @refresh: if non-NULL, callback before re-broadcasting (can replace tx):
 *           if returns false, delete.
 * @cbarg: argument for @finished and @refresh
 */
#define broadcast_tx(ctx, topo, channel, tx, cmd_id, allowhighfees,	\
		     minblock, finished, refresh, cbarg)		\
	broadcast_tx_((ctx), (topo), (channel), (tx), (cmd_id), (allowhighfees), \
		      (minblock),					\
		      typesafe_cb_preargs(bool, void *,			\
					  (finished), (cbarg),		\
					  struct channel *,		\
					  const struct bitcoin_tx *,	\
					  bool, const char *),		\
		      typesafe_cb_preargs(enum refresh_result, void *,	\
					  (refresh), (cbarg),		\
					  struct channel *,		\
					  struct outgoing_tx *),	\
		      (cbarg))

void broadcast_tx_(const tal_t *ctx,
		   struct chain_topology *topo,
		   struct channel *channel,
		   const struct bitcoin_tx *tx TAKES,
		   const char *cmd_id, bool allowhighfees, u32 minblock,
		   bool (*finished)(struct channel *,
				    const struct bitcoin_tx *,
				    bool success,
				    const char *err,
				    void *),
		   enum refresh_result (*refresh)(struct channel *, struct outgoing_tx *, void *),
		   void *cbarg TAKES);

/* True if @otx's current txid or any previously broadcast RBF version is confirmed. */
bool outgoing_tx_confirmed(const struct chain_topology *topo,
			   const struct outgoing_tx *otx);

/* Replace @otx's transaction (e.g. after async RBF signing) and broadcast it
 * immediately if @otx is not yet mined and past minblock. */
void outgoing_tx_replace(struct outgoing_tx *otx,
			 const struct bitcoin_tx *newtx TAKES);

struct chain_topology *new_topology(struct lightningd *ld, struct logger *log);
void setup_topology(struct chain_topology *topology);

void begin_topology(struct chain_topology *topo);

void stop_topology(struct chain_topology *topo);

struct txlocator *locate_tx(const void *ctx, const struct chain_topology *topo, const struct bitcoin_txid *txid);

static inline bool topology_synced(const struct chain_topology *topo)
{
	return topo->sync_waiters == NULL;
}

/**
 * topology_add_sync_waiter: wait for lightningd to sync with bitcoin network
 * @ctx: context to allocate the waiter from.
 * @topo: chain topology
 * @cb: callback to call when we're synced.
 * @arg: arg for @cb
 *
 * topology_synced() must be false when this is called.  It will be true
 * when @cb is called.  @cb will not be called if @ctx is freed first.
 */
void topology_add_sync_waiter_(const tal_t *ctx,
			       struct chain_topology *topo,
			       void (*cb)(struct chain_topology *,
					  void *),
			       void *arg);
#define topology_add_sync_waiter(ctx, topo, cb, arg)			\
	topology_add_sync_waiter_((ctx), (topo),			\
				  typesafe_cb_preargs(void, void *,	\
						      (cb), (arg),	\
						      struct chain_topology *), \
				  (arg))


/* In channel_control.c */
void notify_feerate_change(struct lightningd *ld);

/* We want to update db when this txid is confirmed.  We always do this
 * if it's related to a channel or incoming funds, but sendpsbt without
 * change would be otherwise untracked. */
void watch_unconfirmed_txid(struct lightningd *ld,
			    struct chain_topology *topo,
			    const struct bitcoin_txid *txid);
#endif /* LIGHTNING_LIGHTNINGD_CHAINTOPOLOGY_H */
