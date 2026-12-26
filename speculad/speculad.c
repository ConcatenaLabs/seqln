/* speculad -- the Specula keyless watchtower broadcaster (Phase C).
 *
 * A standalone, always-on, device-INDEPENDENT daemon (its own systemd unit, NOT
 * a CLN plugin, NOT spawned by lightningd).  It loads NO secret and signs
 * nothing (the fee input aside, which the fee wallet signs); its only
 * cryptography is public, the hashes and tweaks that rebuild a symmetric
 * channel's state outputs.  It:
 *   1. reads the fsync-durable, secret-free watchtower store written by Phase B
 *      (documented on-disk format in lightningd/watchtower_store.h), reaching
 *      defensive posture purely from disk with no hsm_init (survives cold boot);
 *   2. watches the chain via the node's CLI (mirroring plugins/bcli.c: shell
 *      out to the configured CLI over the box's node);
 *   3. on seeing a REVOKED commitment confirm on-chain (a breach), broadcasts
 *      the matching device-pre-signed CLASS-A justice blobs via
 *      sendrawtransaction, while the signing device is offline: one for the
 *      cheater's to_local output, one per HTLC output, and, once the cheater
 *      has won the race for an HTLC output with its HTLC-timeout or
 *      HTLC-success transaction, one for that transaction's output.
 *
 * COST PER ROUND: a revoked commitment can only be on chain once its channel's
 * funding output is spent, so each round looks at each channel's funding
 * output (gettxout) and polls the stored revoked commitments only while it is
 * spent.  A justice file is read only when its commitment is on chain.  A
 * round therefore costs a few calls per channel, however many states the
 * channel has revoked; lightningd removes a channel's store when it forgets
 * the closed channel.
 *
 * REORG MODEL (see keyless-watchtower-design-specula): every blob binds only its
 * input outpoint, never a height, so a reorg never expires a blob -- it only
 * changes which stored blob is live and resets the depth clock.  Every round
 * re-reads the UTXO set: a re-confirm rebroadcasts (idempotent); a DIFFERENT
 * revoked commitment surfacing is matched to its own justice file; the
 * deadline is recomputed as confirmation depth every round.  No finality
 * timelock is ever used (anchoring supremacy).
 *
 * FEE (SINGLE|ACP): the CLASS-A justice blobs are SIGHASH_SINGLE|ANYONECANPAY
 * (Phase A) -- output 0 carries the full swept value and pays NO fee.  speculad
 * puts every still-unspent blob of one breach into ONE transaction (blob k's
 * input and output at index k) and appends its OWN fee input (+ change) from a
 * box-owned wallet (--fee-wallet), then RBF-escalates toward the deadline,
 * never needing the device.  The fee coin is in the channel asset when the
 * node accepts that for fees and the wallet holds it, else in the accepted
 * asset whose largest coin covers the most fees (choose_fee_coin), as a wallet
 * chooses an exit's fee coin; the fee is converted at the node's exchange rate
 * for that asset (getfeeexchangerates): the feerates are in reference atoms,
 * the fee in the asset's own atoms.
 *
 * CLASS-B honest-force-close sweeps + HTLC 2nd-stage: lightningd/onchain_presign.c
 * device-master-signs the current-state honest-close set (kind 3 to_local-delayed
 * + kind 4 offered-HTLC-timeout) at every commitment advance, the kind 5
 * HTLC-success sweep at fulfill (the JBA fulfill hard-gate) and the kind 6
 * remote_htlc_to_us sweeps of the peer's commitment, writing them to the state
 * file's sweep set this daemon loads.  They drop into the same watch/broadcast
 * loop as the justice set.
 *
 * SYMMETRIC CHANNELS (common/sym_scripts.h): nothing to punish; the store is
 * one `sym` record per channel, and the tower replaces an older state by the
 * stored best one and settles the latest after the shared delay (defend_sym,
 * near the end of this file).
 */
#include "config.h"
#include <assert.h>
#include <bitcoin/block.h>
#include <bitcoin/chainparams.h>
#include <bitcoin/feerate.h>
#include <bitcoin/script.h>
#include <bitcoin/tx.h>
#include <ccan/array_size/array_size.h>
#include <ccan/compiler/compiler.h>
#include <ccan/crypto/sha256/sha256.h>
#include <ccan/err/err.h>
#include <ccan/mem/mem.h>
#include <ccan/noerr/noerr.h>
#include <ccan/read_write_all/read_write_all.h>
#include <ccan/str/hex/hex.h>
#include <ccan/str/str.h>
#include <ccan/tal/grab_file/grab_file.h>
#include <ccan/tal/path/path.h>
#include <ccan/tal/str/str.h>
#include <ccan/tal/tal.h>
#include <common/amount.h>
#include <common/json_parse_simple.h>
#include <common/presign_templates.h>	/* enum wt_tmpl_kind (stable on-disk u8) */
#include <common/setup.h>
#include <common/sym_factory.h>
#include <common/sym_lanes.h>
#include <common/sym_scripts.h>
#include <common/sym_state.h>
#include <common/utils.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wire/wire.h>

/* ---- Decoupled store reader ---------------------------------------------- *
 * Byte-identical to lightningd/watchtower_store.c:wt_blob_decode's on-disk
 * layout (u8 kind, u64 commit_num, u32 output_index, amount_sat amount, u32
 * deadline_delta, u16 wscript_len, u8 wscript[], bitcoin_tx tx).  speculad
 * carries its own decoder so it needs ZERO lightningd/channel coupling. */
struct spd_blob {
	u8 kind;
	u64 commit_num;
	u32 output_index;
	struct amount_sat amount;
	u32 deadline_delta;
	u8 *wscript;
	struct bitcoin_tx *tx;
};

/* One revoked commitment we defend: its justice dir is named by the full
 * commitment txid hex (the locator we poll elementsd for). */
struct revoked_commit {
	char *locator;		/* 64-char commitment txid hex == dir name */
	char *dir;		/* <chandir>/justice/<locator> */
	struct spd_blob **blobs;/* CLASS-A justice set for this commitment */
	long confirmations;	/* recomputed each poll (depth clock) */
};

struct spd_sym {
	u64 dbid;
	struct bitcoin_blkid genesis;
	struct bitcoin_outpoint funding;
	u32 funding_height;
	struct amount_sat funding_sats;
	u8 asset[33];
	u16 delay;
	struct pubkey key[2];
	bool we_opened;
	struct sym_state *best, *pending;
	struct sym_channel sc;
	/* A factory channel's factory (common/sym_factory.h), or NULL:
	 * `funding` is then its id, and its output the factory output until
	 * the split, its KO after it. */
	struct sym_factory *factory;
	/* A channel of several assets' other lanes (common/sym_lanes.h), or
	 * NULL: each its own funding output, walked as lane 0's is. */
	struct sym_lane *lanes;
	/* A settle-clock channel (common/sym_scripts.h): s->sc.has_clock, and
	 * its marker as an output asset. */
	u8 marker[33];
};

/* The output the walk starts from: the funding, or the factory output. */
static const struct bitcoin_outpoint *sym_anchor(const struct spd_sym *s)
{
	return s->factory ? &s->factory->out : &s->funding;
}

struct watched_channel {
	u64 dbid;
	char *chandir;			/* <netdir>/watchtower/<dbid> */
	u64 current_commit_num;		/* from meta (broadcast guard reference) */
	struct revoked_commit **revoked;/* CLASS-A, all revoked states */
	struct spd_blob **sweeps;	/* CLASS-B, current-state honest sweeps */
	/* Phase E (seam #3), from meta v2 (0 when meta is v1/absent): */
	struct bitcoin_outpoint funding;   /* funding outpoint (funding watch) */
	u32 remote_to_self_delay;	   /* exact RBF deadline window (CSV) */
	/* A symmetric channel's record (the `sym` file), or NULL. */
	struct spd_sym *sym;
};

/* ---- Globals (config; all box-owned, no secrets) ------------------------- */
static const char **g_cli_base;	/* argv prefix: elements-cli + connection flags */
static const char **g_fee_cli_base;	/* g_cli_base + -rpcwallet=<fee wallet> */
static const char *g_fee_wallet;	/* NULL == no fee wallet on this box (seam) */
static volatile sig_atomic_t g_stop;

/* Fee / RBF policy (all overridable on the command line). */
static u32 g_fee_base_perkw = FEERATE_FLOOR;	/* ~1 unit/vB floor */
static u32 g_fee_max_perkw  = 25000;		/* ceiling as the deadline nears */
static u32 g_assumed_csv    = 144;		/* deadline window when meta lacks
						 * remote to_self_delay (SEAM) */

/* Opt-in RBF (BIP125) on the tower's own fee input so each escalating re-fund
 * replaces the prior broadcast. */
#define SPD_RBF_SEQUENCE 0xFFFFFFFDU
/* Never leave a change output below this (drop-to-fee handled by caller). */
#define SPD_DUST_SAT AMOUNT_SAT(1000)
/* Fan out fee change into up to this many wallet outputs when confirmed fee
 * coins in the chosen asset are scarce, so simultaneous breaches in the same
 * block get distinct sibling unconfirmed change outputs and the confirmed
 * UTXO pool replenishes next block. */
#define SPD_CHANGE_SPLIT_MAX 4
/* Limit fan-out when spending an already-unconfirmed change output. */
#define SPD_UNCONF_SPLIT_MAX 2
/* Stay safely below default mempool package limits (25 ancestors/descendants
 * and 101 kvB ancestor/descendant virtual size). */
#define SPD_MAX_UNCONF_ANCESTORS 20
#define SPD_MAX_UNCONF_DESCENDANTS 20
#define SPD_MAX_UNCONF_VSIZE 95000
/* Minimum weight (wu) each split change output must be able to fund all the way
 * to g_fee_max_perkw: Bitcoin/Elements MAX_STANDARD_TX_WEIGHT (400,000 wu),
 * ensuring change splitting can never fragment a coin below what any standard
 * simultaneous breach can require. */
#define SPD_SPLIT_RESERVE_WEIGHT 400000
/* CLI exit status for RPC_INVALID_ADDRESS_OR_KEY (-5): definite absence from
 * mempool/chain, distinct from transport or daemon errors. */
#define SPD_CLI_EXIT_NOT_FOUND 5

/* One unconfirmed fee-change output produced by a broadcast transaction of
 * this daemon, available to fund another simultaneous breach/sweep/update. */
struct pending_change {
	struct bitcoin_outpoint op;	/* txid:vout of our change output */
	u64 value;			/* atoms of asset33 */
	u8 *spk;
	u8 asset33[33];
	char *asset_hex;
};

/* One spendable coin of the fee wallet (confirmed, safe 0-conf wallet change,
 * or an unconfirmed change output produced by one of our own active
 * broadcast transactions). */
struct fee_coin {
	u8 asset33[33];			/* 0x01 + id, internal byte order */
	char *asset_hex;		/* display order, as the RPC shows it */
	struct bitcoin_outpoint op;
	u64 value;			/* atoms of asset33 */
	u8 *spk;
	bool unconfirmed;		/* false == confirmed (>=1 conf) */
	u32 ancestor_count;		/* 0 if confirmed, >=1 unconfirmed ancestors */
	u32 external_descendants;	/* >0 if from external 0-conf wallet tx */
	u64 external_anc_vsize;		/* external 0-conf root ancestorsize (vB) */
	u64 external_desc_vsize;	/* external 0-conf root descendantsize (vB) */
	const struct justice_state *owner; /* non-NULL for tracked own change */
};

/* Persistent (cross-poll) per-blob state: the chosen fee UTXO (reused across
 * RBF rungs so each replacement keeps the SAME inputs and only raises the fee),
 * the escalation rung, the last broadcast txid, and any unconfirmed change
 * outputs that transaction created.  On confirmation the reservation is
 * released while the metadata is retained so a reorg returning the transaction
 * to the mempool restores its reservation, fee, and rung. */
struct justice_state {
	char *key;			/* "<locator>:justice" for a breach,
					 * "sweep:<txid>:<output>:<kind>" */
	bool have_feeutxo;		/* true while actively reserving feeutxo */
	bool confirmed;			/* archived confirmed tx (restorable on reorg) */
	struct bitcoin_outpoint feeutxo;
	u64 feeutxo_val;		/* satoshis (exact) */
	u8 *feeutxo_spk;		/* fee UTXO scriptPubKey (change goes back here) */
	u8 fee_asset33[33];		/* the fee UTXO's asset */
	char *fee_asset_hex;		/* the same, display order */
	bool feeutxo_unconfirmed;	/* true if feeutxo was 0-conf when selected */
	u32 feeutxo_depth;		/* 0 if confirmed, else ancestor depth of feeutxo's tx */
	u32 external_base_depth;	/* >0 if feeutxo came from external 0-conf wallet tx */
	u32 external_base_descendants;	/* external root tx's descendant count */
	u64 external_base_anc_vsize;	/* external root tx's ancestorsize (vB) */
	u64 external_base_desc_vsize;	/* external root tx's descendantsize (vB) */
	bool split_change;		/* fan out change outputs when ample */
	char *no_fee_coin;		/* why no fee coin was found, as last said */
	u32 rung;			/* RBF escalation counter */
	char *broadcast_txid;		/* last justice txid we broadcast */
	struct bitcoin_txid broadcast_txid_bin;
	bool have_broadcast_txid;
	char *last_bcast_tip;		/* bestblockhash when broadcast_txid was sent */
	struct sha256 last_live_hash;	/* digest of live blob outpoints last broadcast */
	bool have_live_hash;
	struct amount_sat fee_paid;	/* its fee, in atoms of fee_asset33 */
	struct amount_sat fee_paid_ref;	/* its fee, in reference atoms */
	size_t last_tx_weight;		/* exact weight of broadcast_txid (wu) */
	size_t last_est_weight;		/* selection estimate weight (wu) */
	u32 last_feerate_perkw;		/* reference feerate last requested */
	u32 deadline_window;		/* urgency window (blocks; 0 == no urgency) */
	long last_bcast_height;		/* chain height when broadcast_txid was sent */
	struct pending_change *changes;	/* change outputs of broadcast_txid */

	/* Staged transaction state: committed atomically on sendrawtransaction
	 * success (or on reconciliation if the node accepted an ambiguously
	 * failed broadcast), discarded on definite rejection. */
	bool have_staged_coin;
	struct bitcoin_outpoint staged_feeutxo;
	u64 staged_feeutxo_val;
	u8 *staged_feeutxo_spk;
	u8 staged_fee_asset33[33];
	char *staged_fee_asset_hex;
	bool staged_feeutxo_unconfirmed;
	u32 staged_feeutxo_depth;
	u32 staged_external_base_depth;
	u32 staged_external_base_descendants;
	u64 staged_external_base_anc_vsize;
	u64 staged_external_base_desc_vsize;
	bool staged_split_change;
	struct pending_change *staged_changes;
	struct amount_sat staged_fee;
	struct amount_sat staged_fee_ref;
	size_t staged_tx_weight;
	size_t staged_est_weight;
	u32 staged_feerate_perkw;
	u32 staged_deadline_window;
	struct bitcoin_txid staged_txid;
	bool have_staged_txid;
	char *staged_tip_hash;
	struct sha256 staged_live_hash;
	bool have_staged_live_hash;
	struct bitcoin_outpoint *staged_live_ops;
	bool parent_evicted;		/* invalidated mid-round by parent RBF */
	const struct justice_state *evicted_by; /* parent whose change is held */
	u32 evicted_defer_rounds;	/* remaining recovery polls before expiry */
	size_t evicted_prev_weight;	/* previous tx weight before parent RBF */
	u32 evicted_prev_feerate;	/* previous requested feerate before RBF */
	u32 evicted_prev_deadline;	/* previous deadline window before RBF */
	long evicted_prev_height;	/* previous broadcast height before RBF */
	struct bitcoin_outpoint *last_live_ops; /* outpoints protected by broadcast_txid */
	struct bitcoin_outpoint *prev_protected_ops; /* subset preserved across parent RBF */
	bool seen_in_pass;		/* visited on a live path in current pass */
};
static struct justice_state **g_states;	/* persistent registry */
static struct justice_state **g_confirmed_archive; /* prior confirmed txs overwritten by follow-up */
static struct spd_sym *read_sym(const tal_t *ctx, const char *chandir);
static const tal_t *g_state_ctx;	/* owns g_states + entries (== top) */
static bool g_deferred_unfunded;	/* brand-new state deferred for evicted child */
static bool g_pass_progress;		/* any broadcast succeeded in current pass */
static long g_current_tip_height = -1;	/* chain height of current poll round */

static void handle_sig(int s UNUSED)
{
	g_stop = 1;
}

/* True iff @st currently owns an active, unconfirmed mempool transaction that
 * a subsequent broadcast would replace via BIP125 RBF. */
static bool spd_is_replacing(const struct justice_state *st)
{
	return st && st->have_feeutxo && st->have_broadcast_txid
		&& !st->confirmed;
}

static struct justice_state *spd_find_state(const char *key)
{
	for (size_t i = 0; i < tal_count(g_states); i++)
		if (streq(g_states[i]->key, key))
			return g_states[i];
	return NULL;
}

static struct justice_state *spd_get_state(const char *key)
{
	struct justice_state *st = spd_find_state(key);

	if (st)
		return st;

	st = talz(g_state_ctx, struct justice_state);
	st->key = tal_strdup(st, key);
	st->last_bcast_height = -1;
	tal_arr_expand(&g_states, st);
	return st;
}

static void spd_clear_staged(struct justice_state *st)
{
	st->have_staged_coin = false;
	st->staged_feeutxo_val = 0;
	st->staged_feeutxo_spk = tal_free(st->staged_feeutxo_spk);
	st->staged_fee_asset_hex = tal_free(st->staged_fee_asset_hex);
	st->staged_feeutxo_unconfirmed = false;
	st->staged_feeutxo_depth = 0;
	st->staged_external_base_depth = 0;
	st->staged_external_base_descendants = 0;
	st->staged_external_base_anc_vsize = 0;
	st->staged_external_base_desc_vsize = 0;
	st->staged_split_change = false;
	st->staged_changes = tal_free(st->staged_changes);
	st->staged_fee = AMOUNT_SAT(0);
	st->staged_fee_ref = AMOUNT_SAT(0);
	st->staged_tx_weight = 0;
	st->staged_est_weight = 0;
	st->staged_feerate_perkw = 0;
	st->staged_deadline_window = 0;
	st->have_staged_txid = false;
	st->staged_tip_hash = tal_free(st->staged_tip_hash);
	st->have_staged_live_hash = false;
	st->staged_live_ops = tal_free(st->staged_live_ops);
}

static void spd_stage_coin(struct justice_state *st, const struct fee_coin *c,
			   bool want_split)
{
	st->have_staged_coin = true;
	st->staged_feeutxo = c->op;
	st->staged_feeutxo_val = c->value;
	tal_free(st->staged_feeutxo_spk);
	st->staged_feeutxo_spk = tal_dup_talarr(g_state_ctx, u8, c->spk);
	memcpy(st->staged_fee_asset33, c->asset33, 33);
	tal_free(st->staged_fee_asset_hex);
	st->staged_fee_asset_hex = tal_strdup(g_state_ctx, c->asset_hex);
	st->staged_feeutxo_unconfirmed = c->unconfirmed;
	st->staged_feeutxo_depth = c->ancestor_count;
	st->staged_external_base_depth = (c->unconfirmed && !c->owner)
		? c->ancestor_count : 0;
	st->staged_external_base_descendants = (c->unconfirmed && !c->owner)
		? c->external_descendants : 0;
	st->staged_external_base_anc_vsize = (c->unconfirmed && !c->owner)
		? c->external_anc_vsize : 0;
	st->staged_external_base_desc_vsize = (c->unconfirmed && !c->owner)
		? c->external_desc_vsize : 0;
	st->staged_split_change = want_split;
}

static void spd_stage_existing_coin(struct justice_state *st)
{
	st->have_staged_coin = true;
	st->staged_feeutxo = st->feeutxo;
	st->staged_feeutxo_val = st->feeutxo_val;
	tal_free(st->staged_feeutxo_spk);
	st->staged_feeutxo_spk = tal_dup_talarr(g_state_ctx, u8,
						st->feeutxo_spk);
	memcpy(st->staged_fee_asset33, st->fee_asset33, 33);
	tal_free(st->staged_fee_asset_hex);
	st->staged_fee_asset_hex = tal_strdup(g_state_ctx, st->fee_asset_hex);
	st->staged_feeutxo_unconfirmed = st->feeutxo_unconfirmed;
	st->staged_feeutxo_depth = st->feeutxo_depth;
	st->staged_external_base_depth = st->external_base_depth;
	st->staged_external_base_descendants = st->external_base_descendants;
	st->staged_external_base_anc_vsize = st->external_base_anc_vsize;
	st->staged_external_base_desc_vsize = st->external_base_desc_vsize;
	st->staged_split_change = st->split_change;
}

static void spd_clear_fee_state(struct justice_state *st,
				const struct justice_state *evicted_by,
				bool preserve_rung)
{
	if (evicted_by) {
		st->evicted_prev_weight = st->last_tx_weight
			? st->last_tx_weight : 2000;
		st->evicted_prev_feerate = st->last_feerate_perkw;
		st->evicted_prev_deadline = st->deadline_window;
		st->evicted_prev_height = st->last_bcast_height;
	} else {
		st->evicted_prev_weight = 0;
		st->evicted_prev_feerate = 0;
		st->evicted_prev_deadline = 0;
		st->evicted_prev_height = -1;
	}
	if (evicted_by && st->last_live_ops) {
		tal_free(st->prev_protected_ops);
		st->prev_protected_ops = st->last_live_ops;
		st->last_live_ops = NULL;
	} else {
		st->last_live_ops = tal_free(st->last_live_ops);
		if (!evicted_by)
			st->prev_protected_ops = tal_free(st->prev_protected_ops);
	}
	st->have_feeutxo = false;
	st->confirmed = false;
	st->feeutxo_val = 0;
	st->feeutxo_spk = tal_free(st->feeutxo_spk);
	st->fee_asset_hex = tal_free(st->fee_asset_hex);
	st->feeutxo_unconfirmed = false;
	st->feeutxo_depth = 0;
	st->external_base_depth = 0;
	st->external_base_descendants = 0;
	st->external_base_anc_vsize = 0;
	st->external_base_desc_vsize = 0;
	st->split_change = false;
	if (!preserve_rung)
		st->rung = 0;
	st->broadcast_txid = tal_free(st->broadcast_txid);
	st->have_broadcast_txid = false;
	st->last_bcast_tip = tal_free(st->last_bcast_tip);
	st->have_live_hash = false;
	st->fee_paid = AMOUNT_SAT(0);
	st->fee_paid_ref = AMOUNT_SAT(0);
	st->last_tx_weight = 0;
	st->last_est_weight = 0;
	st->last_feerate_perkw = 0;
	st->deadline_window = 0;
	st->last_bcast_height = -1;
	st->changes = tal_free(st->changes);
	spd_clear_staged(st);
	if (evicted_by) {
		st->parent_evicted = true;
		st->evicted_by = evicted_by;
		st->evicted_defer_rounds = 1;
	} else {
		st->parent_evicted = false;
		st->evicted_by = NULL;
		st->evicted_defer_rounds = 0;
	}
}

static void spd_abandon_tx(const struct bitcoin_txid *txid);

static bool spd_invalidate_descendants(const struct bitcoin_txid *parent_txid,
				       const struct justice_state *evicted_by)
{
	bool invalidated = false;

	for (size_t i = 0; i < tal_count(g_states); i++) {
		struct justice_state *s = g_states[i];

		if (!s->have_feeutxo
		    || !bitcoin_txid_eq(&s->feeutxo.txid, parent_txid))
			continue;
		{
			bool had_bcast = s->have_broadcast_txid;
			struct bitcoin_txid child_txid = s->broadcast_txid_bin;

			if (had_bcast)
				spd_abandon_tx(&child_txid);
			spd_clear_fee_state(s, evicted_by, false);
			invalidated = true;
			if (had_bcast)
				spd_invalidate_descendants(&child_txid,
							   evicted_by);
		}
	}
	return invalidated;
}

/* Recompute feeutxo_depth and feeutxo_unconfirmed for every active state in
 * g_states from scratch, independent of registry iteration order. */
static void spd_rebuild_active_depths(void)
{
	size_t n = tal_count(g_states);
	size_t na = tal_count(g_confirmed_archive);

	for (size_t i = 0; i < n; i++) {
		struct justice_state *s = g_states[i];
		const struct justice_state *cur = s;
		u32 hops = 0;
		u32 base_depth = 0;

		if (!s->have_feeutxo || s->confirmed)
			continue;
		for (size_t step = 0; step < n + na; step++) {
			const struct justice_state *p = NULL;

			for (size_t j = 0; j < n; j++) {
				const struct justice_state *cand = g_states[j];

				if (cand == cur || !cand->have_feeutxo
				    || cand->confirmed
				    || !cand->have_broadcast_txid)
					continue;
				if (bitcoin_txid_eq(&cand->broadcast_txid_bin,
						    &cur->feeutxo.txid)) {
					p = cand;
					break;
				}
			}
			if (!p) {
				for (size_t j = 0; j < na; j++) {
					const struct justice_state *cand
						= g_confirmed_archive[j];

					if (cand == cur || !cand->have_feeutxo
					    || cand->confirmed
					    || !cand->have_broadcast_txid)
						continue;
					if (bitcoin_txid_eq(&cand->broadcast_txid_bin,
							    &cur->feeutxo.txid)) {
						p = cand;
						break;
					}
				}
			}
			if (!p) {
				base_depth = cur->external_base_depth;
				break;
			}
			hops++;
			cur = p;
		}
		s->feeutxo_depth = hops + base_depth;
		s->feeutxo_unconfirmed = (s->feeutxo_depth > 0);
	}
}

/* Mark a broadcast state as confirmed: stop reserving its spent feeutxo and
 * stop advertising unconfirmed changes, rebuild children's depths so direct
 * children are promoted to confirmed, and retain metadata so a reorg back to
 * the mempool can restore it seamlessly. */
static void spd_mark_confirmed(struct justice_state *st)
{
	spd_clear_staged(st);
	st->have_feeutxo = false;
	st->confirmed = true;
	st->parent_evicted = false;
	st->evicted_by = NULL;
	st->evicted_defer_rounds = 0;
	spd_rebuild_active_depths();
}

static void spd_restore_from_confirmed(struct justice_state *st)
{
	st->confirmed = false;
	st->have_feeutxo = true;
	st->last_bcast_tip = tal_free(st->last_bcast_tip);
}

static bool spd_txid_is_tracked(const struct bitcoin_txid *txid)
{
	for (size_t i = 0; i < tal_count(g_states); i++) {
		const struct justice_state *s = g_states[i];

		if (s->have_feeutxo && s->have_broadcast_txid
		    && bitcoin_txid_eq(&s->broadcast_txid_bin, txid))
			return true;
	}
	for (size_t i = 0; i < tal_count(g_confirmed_archive); i++) {
		const struct justice_state *s = g_confirmed_archive[i];

		if (s->have_feeutxo && !s->confirmed && s->have_broadcast_txid
		    && bitcoin_txid_eq(&s->broadcast_txid_bin, txid))
			return true;
	}
	return false;
}

static bool spd_outpoint_reserved_by_other(const struct bitcoin_outpoint *op,
					   const struct justice_state *self)
{
	for (size_t i = 0; i < tal_count(g_states); i++) {
		const struct justice_state *s = g_states[i];

		if (s == self)
			continue;
		if (s->have_feeutxo && bitcoin_outpoint_eq(&s->feeutxo, op))
			return true;
		/* Protect unresolved staged broadcasts (ambiguous RPC failure)
		 * so another breach cannot double-spend the same coin! */
		if (s->have_staged_txid && s->have_staged_coin
		    && bitcoin_outpoint_eq(&s->staged_feeutxo, op))
			return true;
	}
	for (size_t i = 0; i < tal_count(g_confirmed_archive); i++) {
		const struct justice_state *s = g_confirmed_archive[i];

		if (s->have_feeutxo && bitcoin_outpoint_eq(&s->feeutxo, op))
			return true;
	}
	return false;
}

static void spd_archive_confirmed_copy(const struct justice_state *st)
{
	struct justice_state *copy;

	if (!st->confirmed || !st->have_broadcast_txid)
		return;
	for (size_t i = 0; i < tal_count(g_confirmed_archive); i++)
		if (bitcoin_txid_eq(&g_confirmed_archive[i]->broadcast_txid_bin,
				    &st->broadcast_txid_bin))
			return;
	copy = talz(g_state_ctx, struct justice_state);
	copy->key = tal_strdup(copy, st->key);
	copy->confirmed = true;
	copy->have_feeutxo = false;
	copy->feeutxo = st->feeutxo;
	copy->feeutxo_val = st->feeutxo_val;
	copy->feeutxo_spk = st->feeutxo_spk
		? tal_dup_talarr(copy, u8, st->feeutxo_spk) : NULL;
	memcpy(copy->fee_asset33, st->fee_asset33, 33);
	copy->fee_asset_hex = st->fee_asset_hex
		? tal_strdup(copy, st->fee_asset_hex) : NULL;
	copy->feeutxo_unconfirmed = st->feeutxo_unconfirmed;
	copy->feeutxo_depth = st->feeutxo_depth;
	copy->external_base_depth = st->external_base_depth;
	copy->external_base_descendants = st->external_base_descendants;
	copy->external_base_anc_vsize = st->external_base_anc_vsize;
	copy->external_base_desc_vsize = st->external_base_desc_vsize;
	copy->split_change = st->split_change;
	copy->rung = st->rung;
	copy->broadcast_txid = st->broadcast_txid
		? tal_strdup(copy, st->broadcast_txid) : NULL;
	copy->broadcast_txid_bin = st->broadcast_txid_bin;
	copy->have_broadcast_txid = true;
	copy->fee_paid = st->fee_paid;
	copy->fee_paid_ref = st->fee_paid_ref;
	copy->last_tx_weight = st->last_tx_weight;
	copy->last_est_weight = st->last_est_weight;
	copy->last_feerate_perkw = st->last_feerate_perkw;
	copy->deadline_window = st->deadline_window;
	copy->last_bcast_height = st->last_bcast_height;
	if (st->changes) {
		copy->changes = tal_arr(copy, struct pending_change,
					tal_count(st->changes));
		for (size_t i = 0; i < tal_count(st->changes); i++) {
			copy->changes[i] = st->changes[i];
			copy->changes[i].spk = tal_dup_talarr(copy->changes, u8,
							      st->changes[i].spk);
			copy->changes[i].asset_hex
				= tal_strdup(copy->changes,
					     st->changes[i].asset_hex);
		}
	}
	tal_arr_expand(&g_confirmed_archive, copy);
}

static const struct justice_state *
spd_find_parent_state(const struct justice_state *st)
{
	if (!st || !st->have_feeutxo || !st->feeutxo_unconfirmed)
		return NULL;
	for (size_t i = 0; i < tal_count(g_states); i++) {
		const struct justice_state *s = g_states[i];

		if (s != st && s->have_feeutxo && !s->confirmed
		    && s->have_broadcast_txid
		    && bitcoin_txid_eq(&s->broadcast_txid_bin, &st->feeutxo.txid))
			return s;
	}
	for (size_t i = 0; i < tal_count(g_confirmed_archive); i++) {
		const struct justice_state *s = g_confirmed_archive[i];

		if (s != st && s->have_feeutxo && !s->confirmed
		    && s->have_broadcast_txid
		    && bitcoin_txid_eq(&s->broadcast_txid_bin, &st->feeutxo.txid))
			return s;
	}
	return NULL;
}

static bool spd_is_descendant_of(const struct justice_state *cand,
				 const struct justice_state *anc)
{
	const struct justice_state *cur = cand;
	size_t limit = tal_count(g_states) + tal_count(g_confirmed_archive);

	for (size_t step = 0; cur && step <= limit; step++) {
		if (cur == anc)
			return true;
		cur = spd_find_parent_state(cur);
	}
	return false;
}

static const struct justice_state *
spd_root_of(const struct justice_state *st)
{
	const struct justice_state *cur = st;
	size_t limit = tal_count(g_states) + tal_count(g_confirmed_archive);

	for (size_t step = 0; step < limit; step++) {
		const struct justice_state *p = spd_find_parent_state(cur);
		if (!p)
			break;
		cur = p;
	}
	return cur;
}

static u64 spd_tx_vsize(const struct justice_state *s)
{
	size_t w = s->last_tx_weight ? s->last_tx_weight
		: (s->last_est_weight ? s->last_est_weight : 2000);
	return (u64)((w + 3) / 4);
}

static u64 spd_ancestors_vsize(const struct justice_state *s)
{
	const struct justice_state *cur = s;
	size_t limit = tal_count(g_states) + tal_count(g_confirmed_archive);
	u64 total = 0;

	for (size_t step = 0; cur && step <= limit; step++) {
		const struct justice_state *p = spd_find_parent_state(cur);

		total += spd_tx_vsize(cur);
		if (!p) {
			total += cur->external_base_anc_vsize;
			break;
		}
		cur = p;
	}
	return total;
}

static void spd_subtree_stats(const struct justice_state *root,
			      size_t *count_out, u64 *vsize_out)
{
	size_t ns = tal_count(g_states);
	size_t na = tal_count(g_confirmed_archive);
	size_t n = ns + na;
	const struct justice_state **all;
	bool *visited;
	size_t *queue;
	size_t qh = 0, qt = 0, count = 0;
	u64 total_vs = 0;

	*count_out = 0;
	*vsize_out = 0;
	if (!root || n == 0)
		return;
	all = tal_arr(tmpctx, const struct justice_state *, n);
	for (size_t i = 0; i < ns; i++)
		all[i] = g_states[i];
	for (size_t i = 0; i < na; i++)
		all[ns + i] = g_confirmed_archive[i];
	visited = tal_arrz(tmpctx, bool, n);
	queue = tal_arr(tmpctx, size_t, n);

	for (size_t i = 0; i < n; i++) {
		if (all[i] == root) {
			visited[i] = true;
			queue[qt++] = i;
			count = 1;
			total_vs = spd_tx_vsize(root);
			break;
		}
	}
	while (qh < qt) {
		const struct justice_state *cur = all[queue[qh++]];

		if (!cur->have_feeutxo || cur->confirmed
		    || !cur->have_broadcast_txid)
			continue;
		for (size_t i = 0; i < n; i++) {
			const struct justice_state *s = all[i];

			if (visited[i] || !s->have_feeutxo || s->confirmed)
				continue;
			if (bitcoin_txid_eq(&s->feeutxo.txid,
					    &cur->broadcast_txid_bin)) {
				visited[i] = true;
				queue[qt++] = i;
				count++;
				total_vs += spd_tx_vsize(s);
			}
		}
	}
	*count_out = count;
	*vsize_out = total_vs;
}

static u64 asset_rate(const char *asset_hex);

static struct amount_sat fee_to_ref(struct amount_sat fee, u64 rate)
{
	if (rate == 0 || rate == EXCHANGE_RATE_SCALE)
		return fee;
	return amount_sat(u64_mul_add_div(fee.satoshis,	/* Raw: rate scale */
					  rate,
					  EXCHANGE_RATE_SCALE - 1,
					  EXCHANGE_RATE_SCALE));
}

/* Floor reference-atom conversion matching Sequentia's ConvertAmountToValue
 * ((atoms * rate) / EXCHANGE_RATE_SCALE). */
static struct amount_sat fee_to_ref_floor(struct amount_sat fee, u64 rate)
{
	if (rate == 0)
		return AMOUNT_SAT(0);
	if (rate == EXCHANGE_RATE_SCALE)
		return fee;
	return amount_sat(u64_mul_add_div(fee.satoshis,	/* Raw: rate scale */
					  rate, 0, EXCHANGE_RATE_SCALE));
}

/* Upper bound on a live mempool tx's fee value in reference atoms, accounting
 * for both its original valuation and any setfeeexchangerates ->
 * CTxMemPool::RecomputeFees() upward rate change. */
static struct amount_sat live_fee_ref(struct amount_sat fee_paid,
				      struct amount_sat fee_paid_ref,
				      const char *asset_hex)
{
	u64 cur_rate = asset_hex ? asset_rate(asset_hex) : 0;
	struct amount_sat cur_ref = cur_rate ? fee_to_ref(fee_paid, cur_rate)
		: AMOUNT_SAT(0);
	return amount_sat_greater(cur_ref, fee_paid_ref) ? cur_ref : fee_paid_ref;
}

/* Rate-converted dust floor: SPD_DUST_SAT (1,000 reference atoms) expressed
 * in atoms of an asset at @rate (rounded up, at least 1 atom), safely above
 * Sequentia's GetDustThreshold() for cheap assets and avoiding over-rejection
 * on high-value assets. */
static struct amount_sat dust_in_asset(u64 rate)
{
	return amount_sat_in_asset(SPD_DUST_SAT, rate);
}

static struct amount_sat target_fee_in_asset(u32 ref_perkw, size_t weight,
					     u64 rate);

/* Compute descendant count, total descendant fees (in @active_asset33 at
 * @active_rate), and the minimum change budget needed to re-fund every evicted
 * descendant at its actual deadline-adjusted feerate so parent RBF can never
 * strand a live child or grandchild. */
static bool spd_descendant_info(const struct justice_state *st,
				const u8 active_asset33[33], u64 active_rate,
				size_t *desc_count_out,
				struct amount_sat *desc_fees_out,
				struct amount_sat *desc_refund_fees_out,
				struct amount_sat *max_child_need_out)
{
	size_t n = tal_count(g_states);
	bool *visited;
	size_t *queue;
	size_t qh = 0, qt = 0, count = 0;
	struct amount_sat total_fees = AMOUNT_SAT(0);
	struct amount_sat refund_fees = AMOUNT_SAT(0);
	struct amount_sat max_child_need = AMOUNT_SAT(0);

	*desc_count_out = 0;
	*desc_fees_out = AMOUNT_SAT(0);
	*desc_refund_fees_out = AMOUNT_SAT(0);
	*max_child_need_out = AMOUNT_SAT(0);
	if (!spd_is_replacing(st) || n == 0)
		return true;

	visited = tal_arrz(tmpctx, bool, n);
	queue = tal_arr(tmpctx, size_t, n);
	for (size_t i = 0; i < n; i++) {
		if (g_states[i] == st) {
			visited[i] = true;
			queue[qt++] = i;
			break;
		}
	}
	while (qh < qt) {
		const struct justice_state *cur = g_states[queue[qh++]];

		if (!cur->have_broadcast_txid)
			continue;
		for (size_t i = 0; i < n; i++) {
			const struct justice_state *s = g_states[i];
			struct amount_sat s_fee = AMOUNT_SAT(0);
			struct amount_sat child_fee, child_sel_fee, child_need;
			size_t cw, sw;
			u32 ref_fr;
			bool spends_cur = false;

			if (visited[i])
				continue;
			if (s->have_feeutxo && !s->confirmed
			    && bitcoin_txid_eq(&s->feeutxo.txid,
					       &cur->broadcast_txid_bin))
				spends_cur = true;
			else if (s->have_staged_txid && s->have_staged_coin
				 && bitcoin_txid_eq(&s->staged_feeutxo.txid,
						    &cur->broadcast_txid_bin))
				spends_cur = true;
			if (!spends_cur)
				continue;
			visited[i] = true;
			queue[qt++] = i;
			count++;

			if (s->have_broadcast_txid && !s->confirmed) {
				if (memcmp(s->fee_asset33, active_asset33, 33) == 0) {
					s_fee = s->fee_paid;
				} else {
					struct amount_sat s_ref = live_fee_ref(
						s->fee_paid, s->fee_paid_ref,
						s->fee_asset_hex);
					s_fee = amount_sat_in_asset(s_ref,
								    active_rate);
				}
				if (!amount_sat_add(&total_fees, total_fees, s_fee))
					return false;
			} else if (s->have_staged_txid) {
				if (memcmp(s->staged_fee_asset33,
					   active_asset33, 33) == 0) {
					s_fee = s->staged_fee;
				} else {
					struct amount_sat s_ref = live_fee_ref(
						s->staged_fee, s->staged_fee_ref,
						s->staged_fee_asset_hex);
					s_fee = amount_sat_in_asset(s_ref,
								    active_rate);
				}
				if (!amount_sat_add(&total_fees, total_fees, s_fee))
					return false;
			}

			/* Upper bound on the deadline-adjusted feerate @s will
			 * request when rebuilt on this block: last requested
			 * feerate plus urgency slope over all blocks elapsed
			 * since @s last broadcast, capped at g_fee_max_perkw. */
			ref_fr = s->last_feerate_perkw > g_fee_base_perkw
				? s->last_feerate_perkw : g_fee_base_perkw;
			if (s->deadline_window > 0 && g_fee_max_perkw > g_fee_base_perkw) {
				u64 blocks = 1;
				u64 step;

				if (g_current_tip_height >= 0
				    && s->last_bcast_height >= 0
				    && g_current_tip_height > s->last_bcast_height)
					blocks = (u64)(g_current_tip_height
						       - s->last_bcast_height);
				step = (blocks
					* (u64)(g_fee_max_perkw - g_fee_base_perkw)
					+ s->deadline_window - 1)
					/ s->deadline_window;
				if ((u64)ref_fr + step > g_fee_max_perkw)
					ref_fr = g_fee_max_perkw;
				else
					ref_fr += (u32)step;
			}
			if (ref_fr > g_fee_max_perkw)
				ref_fr = g_fee_max_perkw;
			if (ref_fr < FEERATE_FLOOR)
				ref_fr = FEERATE_FLOOR;

			cw = s->last_tx_weight ? s->last_tx_weight
				: (s->staged_tx_weight ? s->staged_tx_weight : 2000);
			sw = s->last_est_weight > cw ? s->last_est_weight : cw;
			child_fee = target_fee_in_asset(ref_fr, cw, active_rate);
			if (amount_sat_greater(s_fee, child_fee))
				child_fee = s_fee;
			child_sel_fee = target_fee_in_asset(
				g_fee_base_perkw > FEERATE_FLOOR
				? g_fee_base_perkw : FEERATE_FLOOR,
				sw, active_rate);
			if (amount_sat_greater(child_sel_fee, child_fee))
				child_fee = child_sel_fee;

			if (!amount_sat_add(&refund_fees, refund_fees, child_fee))
				return false;
			if (!amount_sat_add(&child_need, child_fee,
					    dust_in_asset(active_rate)))
				return false;
			if (amount_sat_greater(child_need, max_child_need))
				max_child_need = child_need;
		}
	}
	*desc_count_out = count;
	*desc_fees_out = total_fees;
	*desc_refund_fees_out = refund_fees;
	*max_child_need_out = max_child_need;
	return true;
}

static bool spd_any_parent_evicted(void)
{
	for (size_t i = 0; i < tal_count(g_states); i++)
		if (g_states[i]->parent_evicted)
			return true;
	return false;
}

/* True if @parent's change outputs are currently held for a child evicted by
 * @parent's RBF replacement and @self is not one of those evicted children. */
static bool spd_parent_held_for_evicted(const struct justice_state *parent,
					const struct justice_state *self)
{
	if (!parent)
		return false;
	if (self && self->parent_evicted && self->evicted_by == parent)
		return false;
	for (size_t i = 0; i < tal_count(g_states); i++) {
		const struct justice_state *e = g_states[i];

		if (e != self && e->parent_evicted && e->evicted_by == parent)
			return true;
	}
	return false;
}

/* Minimum change budget (in atoms at @rate) required to re-fund all OTHER
 * evicted siblings sharing @self->evicted_by so an expanded child does not
 * starve another previously protected descendant. */
static bool spd_evicted_siblings_need(const struct justice_state *self,
				      u64 rate, struct amount_sat *need_out)
{
	struct amount_sat total = AMOUNT_SAT(0);
	bool any = false;

	*need_out = AMOUNT_SAT(0);
	if (!self || !self->parent_evicted || !self->evicted_by)
		return true;

	for (size_t i = 0; i < tal_count(g_states); i++) {
		const struct justice_state *e = g_states[i];
		u32 ref_fr;
		struct amount_sat e_fee;

		if (e == self || !e->parent_evicted
		    || e->evicted_by != self->evicted_by)
			continue;
		any = true;
		ref_fr = e->evicted_prev_feerate > g_fee_base_perkw
			? e->evicted_prev_feerate : g_fee_base_perkw;
		if (e->evicted_prev_deadline > 0
		    && g_fee_max_perkw > g_fee_base_perkw) {
			u64 blocks = 1;
			u64 step;

			if (g_current_tip_height >= 0
			    && e->evicted_prev_height >= 0
			    && g_current_tip_height > e->evicted_prev_height)
				blocks = (u64)(g_current_tip_height
					       - e->evicted_prev_height);
			step = (blocks
				* (u64)(g_fee_max_perkw - g_fee_base_perkw)
				+ e->evicted_prev_deadline - 1)
				/ e->evicted_prev_deadline;
			if ((u64)ref_fr + step > g_fee_max_perkw)
				ref_fr = g_fee_max_perkw;
			else
				ref_fr += (u32)step;
		}
		if (ref_fr > g_fee_max_perkw)
			ref_fr = g_fee_max_perkw;
		if (ref_fr < FEERATE_FLOOR)
			ref_fr = FEERATE_FLOOR;
		e_fee = target_fee_in_asset(ref_fr,
					    e->evicted_prev_weight
					    ? e->evicted_prev_weight : 2000,
					    rate);
		if (!amount_sat_add(&total, total, e_fee))
			return false;
	}
	if (!any)
		return true;
	return amount_sat_add(need_out, total, dust_in_asset(rate));
}

/* Age out parent-evicted recovery reservations at the end of a poll round so a
 * persistently unrecoverable child can never hold a parent's change outputs
 * indefinitely. */
static void spd_end_round_eviction_budget(void)
{
	for (size_t i = 0; i < tal_count(g_states); i++) {
		struct justice_state *s = g_states[i];

		if (!s->parent_evicted)
			continue;
		if (s->evicted_defer_rounds > 0) {
			s->evicted_defer_rounds--;
		} else {
			s->parent_evicted = false;
			s->evicted_by = NULL;
		}
	}
}

static struct spd_blob *spd_blob_decode(const tal_t *ctx,
					const u8 **cursor, size_t *max)
{
	struct spd_blob *b = tal(ctx, struct spd_blob);
	u16 wscript_len;

	b->kind = fromwire_u8(cursor, max);
	b->commit_num = fromwire_u64(cursor, max);
	b->output_index = fromwire_u32(cursor, max);
	b->amount = fromwire_amount_sat(cursor, max);
	b->deadline_delta = fromwire_u32(cursor, max);
	wscript_len = fromwire_u16(cursor, max);
	b->wscript = tal_arr(b, u8, wscript_len);
	fromwire_u8_array(cursor, max, b->wscript, wscript_len);
	b->tx = fromwire_bitcoin_tx(b, cursor, max);
	if (!*cursor || !b->tx || b->tx->wtx->num_outputs == 0)
		return tal_free(b);
	/* A parsed transaction is denominated in the policy asset until told
	 * otherwise; a blob's is the asset of the output it sweeps to (the
	 * channel asset), and every amount read from it below is in that. */
	{
		struct amount_asset a = bitcoin_tx_output_get_amount(b->tx, 0);
		bitcoin_tx_set_output_asset(b->tx, a.asset);
	}
	return b;
}

/* A blob set as watchtower_store.c writes it: u64 version, u64 count, then
 * the blobs. */
#define WT_BLOB_SET_VERSION 1
#define WT_BLOB_SET_FILE "blobs"
#define WT_STATE_VERSION 3
#define WT_STATE_FILE "state"

static struct spd_blob **decode_blob_set(const tal_t *ctx, const char *what,
					 const u8 **cursor, size_t *max)
{
	struct spd_blob **out = tal_arr(ctx, struct spd_blob *, 0);
	u64 version = fromwire_u64(cursor, max);
	u64 count = fromwire_u64(cursor, max);

	if (!*cursor || version != WT_BLOB_SET_VERSION) {
		fprintf(stderr, "speculad: %s: unknown blob set version %"PRIu64"\n",
			what, version);
		*cursor = NULL;
		return out;
	}
	for (u64 i = 0; i < count; i++) {
		struct spd_blob *blob = spd_blob_decode(ctx, cursor, max);

		if (!blob) {
			fprintf(stderr, "speculad: corrupt blob set %s\n", what);
			break;
		}
		tal_arr_expand(&out, blob);
	}
	return out;
}

/* Load a blob-set FILE. */
static struct spd_blob **load_blob_file(const tal_t *ctx, const char *path)
{
	u8 *contents = grab_file_str(tmpctx, path);
	const u8 *cursor = contents;
	size_t max;

	if (!contents) {
		fprintf(stderr, "speculad: cannot read %s\n", path);
		return tal_arr(ctx, struct spd_blob *, 0);
	}
	/* grab_file NUL-terminates; real length is tal_count-1. */
	max = tal_count(contents) - 1;
	return decode_blob_set(ctx, path, &cursor, &max);
}

/* Load a blob set kept as a DIRECTORY (the layouts before justice sets were
 * files, mirrors watchtower_store.c:load_blob_dir): its `blobs` set file when
 * present, else every blob_* file. */
static struct spd_blob **load_blob_dir(const tal_t *ctx, const char *dir)
{
	struct spd_blob **out;
	char *setpath = path_join(tmpctx, dir, WT_BLOB_SET_FILE);
	DIR *d;
	struct dirent *ent;

	if (access(setpath, R_OK) == 0)
		return load_blob_file(ctx, setpath);

	out = tal_arr(ctx, struct spd_blob *, 0);
	d = opendir(dir);
	if (!d)
		return out;

	while ((ent = readdir(d)) != NULL) {
		char *path;
		u8 *contents;
		const u8 *cursor;
		size_t max;
		struct spd_blob *blob;

		if (strncmp(ent->d_name, "blob_", 5) != 0)
			continue;
		path = path_join(tmpctx, dir, ent->d_name);
		contents = grab_file_str(tmpctx, path);
		if (!contents) {
			fprintf(stderr, "speculad: cannot read %s\n", path);
			continue;
		}
		/* grab_file NUL-terminates; real length is tal_count-1. */
		cursor = contents;
		max = tal_count(contents) - 1;
		blob = spd_blob_decode(ctx, &cursor, &max);
		if (!blob) {
			fprintf(stderr, "speculad: corrupt blob %s\n", path);
			continue;
		}
		tal_arr_expand(&out, blob);
	}
	closedir(d);
	return out;
}

/* The current-state bundle <chandir>/state (watchtower_store.h): meta fields,
 * the sweep set, then the preempt slot and armed flag an earlier lightningd
 * wrote (read past: no commitment of ours is ever broadcast from here; the
 * signing device signs one only to close).  Fills the channel's
 * fields; returns false when there is no bundle (an earlier layout, read by
 * the caller's fallbacks) or it does not decode. */
static bool read_state(struct watched_channel *c, const char *chandir)
{
	char *path = path_join(tmpctx, chandir, WT_STATE_FILE);
	u8 *contents = grab_file_str(tmpctx, path);
	const u8 *cursor;
	size_t max;
	u64 version, dbid;
	u16 to_self_delay;

	if (!contents)
		return false;
	cursor = contents;
	max = tal_count(contents) - 1;
	version = fromwire_u64(&cursor, &max);
	dbid = fromwire_u64(&cursor, &max);
	c->current_commit_num = fromwire_u64(&cursor, &max);
	fromwire_bitcoin_outpoint(&cursor, &max, &c->funding);
	to_self_delay = fromwire_u16(&cursor, &max);
	if (!cursor || version != WT_STATE_VERSION || dbid != c->dbid) {
		fprintf(stderr, "speculad: %s: bad state file (version %"PRIu64
			", dbid %"PRIu64")\n", path, version, dbid);
		return false;
	}
	c->remote_to_self_delay = to_self_delay;
	c->sweeps = decode_blob_set(c, path, &cursor, &max);
	if (fromwire_bool(&cursor, &max)) {
		fromwire_u64(&cursor, &max);
		tal_free(fromwire_bitcoin_tx(tmpctx, &cursor, &max));
	}
	if (fromwire_bool(&cursor, &max))
		fromwire_u64(&cursor, &max);
	if (!cursor) {
		fprintf(stderr, "speculad: %s: truncated state file\n", path);
		return false;
	}
	return true;
}

/* meta = LE u64 version, u64 dbid, u64 current_commit_num[, v2: bitcoin_outpoint
 * funding, u16 remote_to_self_delay].  Fills *funding / *to_self_delay from a v2
 * meta (left zeroed for v1/absent).  Returns current_commit_num (0 on absence). */
static u64 read_meta(const char *chandir, struct bitcoin_outpoint *funding,
		     u32 *to_self_delay)
{
	char *path = path_join(tmpctx, chandir, "meta");
	u8 *contents = grab_file_str(tmpctx, path);
	const u8 *cursor;
	size_t max;
	u64 version, dbid, commit_num;

	memset(funding, 0, sizeof(*funding));
	*to_self_delay = 0;

	if (!contents)
		return 0;
	cursor = contents;
	max = tal_count(contents) - 1;
	version = fromwire_u64(&cursor, &max);
	dbid = fromwire_u64(&cursor, &max);
	commit_num = fromwire_u64(&cursor, &max);
	if (!cursor || (version != 1 && version != 2))
		return 0;
	(void)dbid;
	if (version >= 2) {
		fromwire_bitcoin_outpoint(&cursor, &max, funding);
		*to_self_delay = fromwire_u16(&cursor, &max);
		if (!cursor) {		/* truncated v2 -> treat as bare */
			memset(funding, 0, sizeof(*funding));
			*to_self_delay = 0;
		}
	}
	return commit_num;
}

/* Enumerate <netdir>/watchtower/<dbid>/ into watched_channel records. */
static struct watched_channel **load_channels(const tal_t *ctx,
					      const char *netdir)
{
	struct watched_channel **chans
		= tal_arr(ctx, struct watched_channel *, 0);
	char *base = path_join(tmpctx, netdir, "watchtower");
	DIR *d = opendir(base);
	struct dirent *ent;

	if (!d)
		return chans;

	while ((ent = readdir(d)) != NULL) {
		char *chandir, *justice, *sweepsdir;
		struct stat st;
		struct watched_channel *c;
		DIR *jd;
		struct dirent *je;

		if (ent->d_name[0] == '.')
			continue;
		chandir = path_join(tmpctx, base, ent->d_name);
		if (stat(chandir, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;

		c = tal(chans, struct watched_channel);
		c->dbid = strtoull(ent->d_name, NULL, 10);
		c->chandir = tal_strdup(c, chandir);
		c->revoked = tal_arr(c, struct revoked_commit *, 0);
		c->sym = read_sym(c, chandir);
		if (c->sym) {
			c->sweeps = tal_arr(c, struct spd_blob *, 0);
			c->funding = *sym_anchor(c->sym);
			tal_arr_expand(&chans, c);
			continue;
		}
		if (!read_state(c, chandir)) {
			/* The layout before the state bundle: meta beside
			 * sweeps/ (and preempt/, which is never read). */
			c->current_commit_num = read_meta(chandir, &c->funding,
							  &c->remote_to_self_delay);
			sweepsdir = path_join(tmpctx, chandir, "sweeps");
			c->sweeps = load_blob_dir(c, sweepsdir);
		}

		justice = path_join(tmpctx, chandir, "justice");
		jd = opendir(justice);
		if (jd) {
			while ((je = readdir(jd)) != NULL) {
				struct revoked_commit *rc;
				char *cdir;

				if (je->d_name[0] == '.')
					continue;
				cdir = path_join(tmpctx, justice, je->d_name);
				rc = tal(c, struct revoked_commit);
				rc->locator = tal_strdup(rc, je->d_name);
				rc->dir = tal_strdup(rc, cdir);
				/* Read only when this commitment is on chain
				 * (load_justice): a round costs the same
				 * however many states the channel revoked. */
				rc->blobs = NULL;
				rc->confirmations = 0;
				tal_arr_expand(&c->revoked, rc);
			}
			closedir(jd);
		}
		tal_arr_expand(&chans, c);
	}
	closedir(d);
	return chans;
}

/* The justice set of a revoked commitment: one set file, or a directory in
 * the earlier layout. */
static void load_justice(struct revoked_commit *rc)
{
	struct stat st;

	if (rc->blobs)
		return;
	if (stat(rc->dir, &st) == 0 && S_ISDIR(st.st_mode))
		rc->blobs = load_blob_dir(rc, rc->dir);
	else
		rc->blobs = load_blob_file(rc, rc->dir);
}

/* ---- elements-cli RPC (fork/exec/pipe; no shell, box-controlled argv) ----- */
static char *run_cliv_ex(const tal_t *ctx, const char **args, int *exit_code)
{
	int pipefd[2];
	pid_t pid;
	char *out;
	char buf[4096];
	ssize_t n;
	int status;

	if (exit_code)
		*exit_code = -1;
	if (pipe(pipefd) != 0)
		return NULL;
	pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return NULL;
	}
	if (pid == 0) {
		int dn;
		close(pipefd[0]);
		dup2(pipefd[1], STDOUT_FILENO);
		close(pipefd[1]);
		dn = open("/dev/null", O_WRONLY);
		if (dn >= 0) {
			dup2(dn, STDERR_FILENO);
			close(dn);
		}
		execvp(args[0], (char *const *)args);
		_exit(127);
	}
	close(pipefd[1]);
	out = tal_arr(ctx, char, 0);
	while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
		size_t old = tal_count(out);
		tal_resize(&out, old + n);
		memcpy(out + old, buf, n);
	}
	close(pipefd[0]);
	waitpid(pid, &status, 0);
	tal_resize(&out, tal_count(out) + 1);
	out[tal_count(out) - 1] = '\0';
	if (WIFEXITED(status)) {
		if (exit_code)
			*exit_code = WEXITSTATUS(status);
		if (WEXITSTATUS(status) == 0)
			return out;
	}
	return tal_free(out);
}

static char *(*g_run_cliv_ex)(const tal_t *ctx, const char **args,
			      int *exit_code) = run_cliv_ex;

/* Build [cli_base..., method, extra..., NULL] and run it, capturing CLI exit. */
static char *run_cli_ex(const tal_t *ctx, const char *method,
			const char **extra, int *exit_code)
{
	const char **args = tal_arr(tmpctx, const char *, 0);
	size_t i;

	for (i = 0; i < tal_count(g_cli_base); i++)
		tal_arr_expand(&args, g_cli_base[i]);
	tal_arr_expand(&args, method);
	for (i = 0; extra && i < tal_count(extra); i++)
		tal_arr_expand(&args, extra[i]);
	tal_arr_expand(&args, (const char *)NULL);
	return g_run_cliv_ex(ctx, args, exit_code);
}

static char *run_cli(const tal_t *ctx, const char *method,
		     const char **extra)
{
	return run_cli_ex(ctx, method, extra, NULL);
}

/* Minimal JSON scalar scrape: find "key" then the following integer. */
static long json_find_int(const char *s, const char *key)
{
	char *needle = tal_fmt(tmpctx, "\"%s\"", key);
	const char *p = s ? strstr(s, needle) : NULL;

	if (!p)
		return -1;
	p += strlen(needle);
	while (*p == ' ' || *p == ':')
		p++;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return -1;
	return strtol(p, NULL, 10);
}

/* Confirmations of a txid (>=1 == confirmed; -1 == unknown/unconfirmed). */
static long rpc_tx_confirmations(const tal_t *ctx, const char *txid_hex)
{
	const char **extra = tal_arr(tmpctx, const char *, 2);
	char *res;
	long confs;

	extra[0] = txid_hex;
	extra[1] = "true";	/* verbose */
	res = run_cli(ctx, "getrawtransaction", extra);
	if (!res)
		return -1;
	confs = json_find_int(res, "confirmations");
	return confs;
}

static char *json_find_string(const tal_t *ctx, const char *s, const char *key);

/* Four-state mempool/chain lookup: only definite absence (RPC -5, or a
 * txindex entry for a disconnected block with confirmations=0 absent from
 * mempool) clears live state; transient RPC/daemon errors return UNKNOWN and
 * preserve state. */
enum spd_tx_status {
	SPD_TX_IN_MEMPOOL,
	SPD_TX_CONFIRMED,
	SPD_TX_ABSENT,
	SPD_TX_UNKNOWN,
};

static enum spd_tx_status rpc_tx_status(const tal_t *ctx, const char *txid_hex)
{
	const char **extra = tal_arr(tmpctx, const char *, 1);
	char *res;
	int code = -1;

	extra[0] = txid_hex;
	res = run_cli_ex(ctx, "getmempoolentry", extra, &code);
	if (res)
		return SPD_TX_IN_MEMPOOL;
	if (code != SPD_CLI_EXIT_NOT_FOUND)
		return SPD_TX_UNKNOWN;

	extra = tal_arr(tmpctx, const char *, 2);
	extra[0] = txid_hex;
	extra[1] = "true";
	res = run_cli_ex(ctx, "getrawtransaction", extra, &code);
	if (res) {
		long confs = json_find_int(res, "confirmations");
		if (confs >= 1)
			return SPD_TX_CONFIRMED;
		if (confs == 0 && json_find_string(tmpctx, res, "blockhash")) {
			/* Under txindex=1, a disconnected block's tx returns
			 * blockhash with confirmations=0.  Re-check mempool to
			 * distinguish reorg-into-mempool from definite absence. */
			extra = tal_arr(tmpctx, const char *, 1);
			extra[0] = txid_hex;
			code = -1;
			if (run_cli_ex(ctx, "getmempoolentry", extra, &code))
				return SPD_TX_IN_MEMPOOL;
			if (code == SPD_CLI_EXIT_NOT_FOUND)
				return SPD_TX_ABSENT;
			return SPD_TX_UNKNOWN;
		}
		/* Tx appeared in mempool between calls or lacks confs. */
		return SPD_TX_UNKNOWN;
	}
	if (code == SPD_CLI_EXIT_NOT_FOUND)
		return SPD_TX_ABSENT;
	return SPD_TX_UNKNOWN;
}

static void spd_on_broadcast_success(struct justice_state *st,
				     const char *txid_hex,
				     const char *tip_hash,
				     const struct sha256 *live_hash);

/* Resolve an unresolved staged broadcast (from an ambiguous RPC failure)
 * before touching live state.
 * Returns:  1 if staged tx was accepted/confirmed and committed,
 *           0 if staged tx was absent/cleared,
 *          -1 if status is UNKNOWN (preserve staged state). */
static int spd_reconcile_staged(struct justice_state *st)
{
	const char *staged_hex;
	enum spd_tx_status cand;

	if (!st->have_staged_txid) {
		spd_clear_staged(st);
		return 0;
	}
	staged_hex = fmt_bitcoin_txid(tmpctx, &st->staged_txid);
	cand = rpc_tx_status(tmpctx, staged_hex);
	if (cand == SPD_TX_UNKNOWN)
		return -1;
	if (cand == SPD_TX_IN_MEMPOOL || cand == SPD_TX_CONFIRMED) {
		char *tip_copy = st->staged_tip_hash
			? tal_strdup(tmpctx, st->staged_tip_hash) : NULL;
		struct sha256 lh = st->staged_live_hash;
		bool has_lh = st->have_staged_live_hash;

		spd_on_broadcast_success(st, staged_hex, tip_copy,
					 has_lh ? &lh : NULL);
		if (cand == SPD_TX_CONFIRMED)
			spd_mark_confirmed(st);
		return 1;
	}
	spd_clear_staged(st);
	return 0;
}

static char *run_cli_wallet(const tal_t *ctx, const char *method,
			    const char **extra);

/* Best-effort abandontransaction on the fee wallet when a previously broadcast
 * tx is definitely absent from mempool and chain (e.g., mempool trim or parent
 * RBF eviction).  Without this, Core/Elements CWallet::IsSpent() keeps hiding
 * the evicted tx's fee coin from listunspent until manually abandoned or
 * conflicted by a block. */
static void spd_abandon_tx(const struct bitcoin_txid *txid)
{
	const char **extra;

	if (!g_fee_wallet || !txid)
		return;
	extra = tal_arr(tmpctx, const char *, 1);
	extra[0] = fmt_bitcoin_txid(tmpctx, txid);
	tal_free(run_cli_wallet(tmpctx, "abandontransaction", extra));
}

static void spd_reconcile_one(struct justice_state *st, bool check_confirmed)
{
	enum spd_tx_status status;

	if (spd_reconcile_staged(st) != 0)
		return;
	if (st->confirmed) {
		if (!check_confirmed || !st->have_broadcast_txid)
			return;
		status = rpc_tx_status(tmpctx, st->broadcast_txid);
		if (status == SPD_TX_IN_MEMPOOL) {
			spd_restore_from_confirmed(st);
		} else if (status == SPD_TX_ABSENT) {
			struct bitcoin_txid txid = st->broadcast_txid_bin;
			spd_abandon_tx(&txid);
			spd_clear_fee_state(st, NULL, false);
			spd_invalidate_descendants(&txid, NULL);
		}
		return;
	}
	if (!st->have_feeutxo)
		return;
	if (!st->have_broadcast_txid) {
		spd_clear_fee_state(st, NULL, false);
		return;
	}
	status = rpc_tx_status(tmpctx, st->broadcast_txid);
	if (status == SPD_TX_IN_MEMPOOL || status == SPD_TX_UNKNOWN)
		return;
	if (status == SPD_TX_CONFIRMED) {
		spd_mark_confirmed(st);
	} else {
		struct bitcoin_txid txid = st->broadcast_txid_bin;
		spd_abandon_tx(&txid);
		spd_clear_fee_state(st, NULL, true);
		spd_invalidate_descendants(&txid, NULL);
	}
}

static bool rpc_external_unconf_ok(const struct bitcoin_txid *txid,
				   u32 *anc_out, u32 *desc_out,
				   u64 *anc_vsize_out, u64 *desc_vsize_out);

static void spd_reconcile_states(bool check_confirmed)
{
	for (size_t i = 0; i < tal_count(g_states); i++)
		spd_reconcile_one(g_states[i], check_confirmed);

	/* Reconcile archived confirmed txs that were superseded by a follow-up
	 * tx under the same locator: if a reorg returns one to the mempool,
	 * restore its reservation so children and depth rebuild still see it,
	 * and continue reconciling restored entries on every subsequent round. */
	for (size_t i = 0; i < tal_count(g_confirmed_archive); i++) {
		struct justice_state *a = g_confirmed_archive[i];
		enum spd_tx_status status;

		if (!a->have_broadcast_txid)
			continue;
		if (a->confirmed && !check_confirmed)
			continue;
		status = rpc_tx_status(tmpctx, a->broadcast_txid);
		if (status == SPD_TX_IN_MEMPOOL) {
			a->confirmed = false;
			a->have_feeutxo = true;
		} else if (status == SPD_TX_CONFIRMED) {
			a->confirmed = true;
			a->have_feeutxo = false;
		} else if (status == SPD_TX_ABSENT) {
			struct bitcoin_txid txid = a->broadcast_txid_bin;
			spd_abandon_tx(&txid);
			a->confirmed = false;
			a->have_feeutxo = false;
			a->have_broadcast_txid = false;
			spd_invalidate_descendants(&txid, NULL);
		}
	}

	/* Refresh external 0-conf root statuses so confirmed external parents
	 * stop imposing stale descendant counts.  Keep external_base_descendants
	 * as the external-only baseline (do not overwrite with mempool
	 * descendantcount, which already includes our accepted subtree). */
	for (size_t i = 0; i < tal_count(g_states); i++) {
		struct justice_state *s = g_states[i];

		if (!s->have_feeutxo || s->confirmed
		    || s->external_base_depth == 0)
			continue;
		if (rpc_tx_status(tmpctx,
				  fmt_bitcoin_txid(tmpctx,
						   &s->feeutxo.txid))
		    == SPD_TX_CONFIRMED) {
			s->external_base_depth = 0;
			s->external_base_descendants = 0;
			s->external_base_anc_vsize = 0;
			s->external_base_desc_vsize = 0;
		}
	}

	/* Reconstruct active parent/child depths in a second pass so reorgs
	 * returning an entire confirmed chain (including archived parents)
	 * are order-independent. */
	spd_rebuild_active_depths();
}

static void spd_release_resolved_state(struct justice_state *st)
{
	enum spd_tx_status status;

	if (!st)
		return;
	st->parent_evicted = false;
	st->evicted_by = NULL;
	st->evicted_defer_rounds = 0;
	st->prev_protected_ops = tal_free(st->prev_protected_ops);
	if (!st->have_feeutxo)
		return;
	if (!st->have_broadcast_txid) {
		spd_clear_fee_state(st, NULL, false);
		return;
	}
	status = rpc_tx_status(tmpctx, st->broadcast_txid);
	if (status == SPD_TX_IN_MEMPOOL || status == SPD_TX_UNKNOWN)
		return;
	if (status == SPD_TX_CONFIRMED) {
		spd_mark_confirmed(st);
	} else {
		struct bitcoin_txid txid = st->broadcast_txid_bin;
		spd_abandon_tx(&txid);
		spd_clear_fee_state(st, NULL, false);
		spd_invalidate_descendants(&txid, NULL);
	}
}

static void spd_on_broadcast_success(struct justice_state *st,
				     const char *txid_hex,
				     const char *tip_hash,
				     const struct sha256 *live_hash)
{
	struct bitcoin_txid new_txid;
	bool parsed = bitcoin_txid_from_hex(txid_hex, strlen(txid_hex),
					    &new_txid);
	bool was_replacing = spd_is_replacing(st);
	bool was_confirmed = st->confirmed;

	/* Preserve previously confirmed tx metadata separately before a
	 * follow-up tx overwrites @st, so a later reorg still tracks it. */
	if (was_confirmed)
		spd_archive_confirmed_copy(st);

	/* Only invalidate descendants when replacing an ACTIVE mempool tx.
	 * Never wipe children spending a previously confirmed tx's change! */
	if (was_replacing
	    && (!parsed || !bitcoin_txid_eq(&st->broadcast_txid_bin, &new_txid))) {
		struct bitcoin_txid old_txid = st->broadcast_txid_bin;
		spd_abandon_tx(&old_txid);
		spd_invalidate_descendants(&old_txid, st);
	}

	if (st->have_staged_coin) {
		st->feeutxo = st->staged_feeutxo;
		st->feeutxo_val = st->staged_feeutxo_val;
		tal_free(st->feeutxo_spk);
		st->feeutxo_spk = tal_steal(g_state_ctx, st->staged_feeutxo_spk);
		st->staged_feeutxo_spk = NULL;
		memcpy(st->fee_asset33, st->staged_fee_asset33, 33);
		tal_free(st->fee_asset_hex);
		st->fee_asset_hex = tal_steal(g_state_ctx,
					      st->staged_fee_asset_hex);
		st->staged_fee_asset_hex = NULL;
		st->feeutxo_unconfirmed = st->staged_feeutxo_unconfirmed;
		st->feeutxo_depth = st->staged_feeutxo_depth;
		st->external_base_depth = st->staged_external_base_depth;
		st->external_base_descendants = st->staged_external_base_descendants;
		st->external_base_anc_vsize = st->staged_external_base_anc_vsize;
		st->external_base_desc_vsize = st->staged_external_base_desc_vsize;
		st->split_change = st->staged_split_change;
		st->have_feeutxo = true;
		st->confirmed = false;
		st->have_staged_coin = false;
	}

	tal_free(st->changes);
	st->changes = NULL;
	if (parsed && st->staged_changes) {
		st->changes = tal_steal(g_state_ctx, st->staged_changes);
		st->staged_changes = NULL;
		for (size_t i = 0; i < tal_count(st->changes); i++)
			st->changes[i].op.txid = new_txid;
	} else {
		st->staged_changes = tal_free(st->staged_changes);
	}

	st->fee_paid = st->staged_fee;
	st->fee_paid_ref = st->staged_fee_ref;
	st->last_tx_weight = st->staged_tx_weight;
	st->last_est_weight = st->staged_est_weight;
	st->last_feerate_perkw = st->staged_feerate_perkw;
	st->deadline_window = st->staged_deadline_window;
	st->last_bcast_height = g_current_tip_height;
	if (st->staged_live_ops) {
		tal_free(st->last_live_ops);
		st->last_live_ops = tal_steal(g_state_ctx, st->staged_live_ops);
		st->staged_live_ops = NULL;
	}
	spd_clear_staged(st);
	tal_free(st->broadcast_txid);
	st->broadcast_txid = tal_strdup(g_state_ctx, txid_hex);
	if (parsed) {
		st->broadcast_txid_bin = new_txid;
		st->have_broadcast_txid = true;
	} else {
		st->have_broadcast_txid = false;
	}
	tal_free(st->last_bcast_tip);
	st->last_bcast_tip = tip_hash ? tal_strdup(g_state_ctx, tip_hash) : NULL;
	if (live_hash) {
		st->last_live_hash = *live_hash;
		st->have_live_hash = true;
	}
	st->rung = was_confirmed ? 1 : (st->rung + 1);
	st->parent_evicted = false;
	st->evicted_by = NULL;
	st->evicted_defer_rounds = 0;
	st->prev_protected_ops = tal_free(st->prev_protected_ops);
	g_pass_progress = true;
}

static void spd_on_broadcast_failure(struct justice_state *st,
				     const char *tip_hash,
				     const struct sha256 *live_hash)
{
	/* Record context on staged tx in case status lookup is UNKNOWN now and
	 * must be resolved on the next round's reconciliation. */
	if (st->have_staged_txid) {
		tal_free(st->staged_tip_hash);
		st->staged_tip_hash = tip_hash
			? tal_strdup(g_state_ctx, tip_hash) : NULL;
		if (live_hash) {
			st->staged_live_hash = *live_hash;
			st->have_staged_live_hash = true;
		}
		if (spd_reconcile_staged(st) != 0)
			return;
	} else {
		spd_clear_staged(st);
	}

	/* Definite rejection of an evicted child's recovery broadcast releases
	 * its hold on the parent's replacement change so other breaches are
	 * not blocked by a conflicting or unspendable child. */
	if (st->parent_evicted) {
		st->parent_evicted = false;
		st->evicted_by = NULL;
		st->evicted_defer_rounds = 0;
	}

	if (!st->have_feeutxo)
		return;
	if (!st->have_broadcast_txid) {
		spd_clear_fee_state(st, NULL, false);
		return;
	}
	switch (rpc_tx_status(tmpctx, st->broadcast_txid)) {
	case SPD_TX_IN_MEMPOOL:
	case SPD_TX_UNKNOWN:
		return;
	case SPD_TX_CONFIRMED:
		spd_mark_confirmed(st);
		return;
	case SPD_TX_ABSENT: {
		struct bitcoin_txid old_txid = st->broadcast_txid_bin;
		spd_abandon_tx(&old_txid);
		spd_clear_fee_state(st, NULL, true);
		spd_invalidate_descendants(&old_txid, NULL);
		return;
	}
	}
}

/* Tri-state of a specific outpoint in the CONFIRMED UTXO set (gettxout with
 * include_mempool=false). */
enum spd_txout_state {
	SPD_TXOUT_UNSPENT,	/* still in the confirmed UTXO set */
	SPD_TXOUT_SPENT,	/* gone (spent or never existed): gettxout -> null */
	SPD_TXOUT_UNKNOWN,	/* RPC error: be conservative, keep defending */
};

/* Phase E (seam #2): reorg-safe de-dup gate.  gettxout [txid, vout, false]
 * queries ONLY the confirmed UTXO set: a non-null result means the outpoint is
 * still unspent (justice not landed, or a reorg re-exposed it -> keep/resume
 * broadcasting); the literal 'null' (exit 0) means spent/absent -> done for THIS
 * round only, NEVER latched, so a later reorg re-exposing it auto-resumes.  An
 * RPC error (run_cli -> NULL) is UNKNOWN -> conservatively keep defending. */
static enum spd_txout_state rpc_txout_state_ex(const tal_t *ctx,
					       const char *txid_hex, u32 vout,
					       bool include_mempool)
{
	const char **extra = tal_arr(tmpctx, const char *, 3);
	char *res, *best;

	extra[0] = txid_hex;
	extra[1] = tal_fmt(tmpctx, "%u", vout);
	extra[2] = include_mempool ? "true" : "false";
	res = run_cli(ctx, "gettxout", extra);
	if (!res)
		return SPD_TXOUT_UNKNOWN;
	/* An unspent txout prints an object carrying "bestblock"/"scriptPubKey";
	 * a spent/absent one prints the bare literal 'null'. */
	best = json_find_string(tmpctx, res, "bestblock");
	if (best)
		return SPD_TXOUT_UNSPENT;
	return SPD_TXOUT_SPENT;
}

static enum spd_txout_state rpc_txout_state(const tal_t *ctx,
					    const char *txid_hex, u32 vout)
{
	return rpc_txout_state_ex(ctx, txid_hex, vout, false);
}

static char *rpc_getbestblockhash(const tal_t *ctx)
{
	char *res = run_cli(ctx, "getbestblockhash", NULL);
	if (res) {
		/* strip trailing whitespace/newline */
		size_t len = strlen(res);
		while (len && (res[len - 1] == '\n' || res[len - 1] == '\r'
			       || res[len - 1] == ' '))
			res[--len] = '\0';
	}
	return res;
}

/* Current chain tip height (elementsd getblockcount prints a bare integer).
 * Returns -1 on RPC failure (callers then skip the CLTV pre-check and let the
 * mempool be the nLocktime authority). */
static long rpc_getblockcount(const tal_t *ctx)
{
	char *res = run_cli(ctx, "getblockcount", NULL);
	long h;

	if (!res)
		return -1;
	while (*res == ' ' || *res == '\n' || *res == '\r')
		res++;
	if (*res != '-' && !isdigit((unsigned char)*res))
		return -1;
	h = strtol(res, NULL, 10);
	return h;
}

/* Build [fee_cli_base..., method, extra..., NULL] and run it.  fee_cli_base is
 * g_cli_base plus -rpcwallet=<fee wallet>; falls back to g_cli_base when no fee
 * wallet is configured (only ever reached by callers guarded on g_fee_wallet). */
static char *run_cli_wallet(const tal_t *ctx, const char *method,
			    const char **extra)
{
	const char **args = tal_arr(tmpctx, const char *, 0);
	const char **base = g_fee_cli_base ? g_fee_cli_base : g_cli_base;
	size_t i;

	for (i = 0; i < tal_count(base); i++)
		tal_arr_expand(&args, base[i]);
	tal_arr_expand(&args, method);
	for (i = 0; extra && i < tal_count(extra); i++)
		tal_arr_expand(&args, extra[i]);
	tal_arr_expand(&args, (const char *)NULL);
	return g_run_cliv_ex(ctx, args, NULL);
}

/* Extract the string value following "key":"..." (txid / scriptPubKey / hex). */
static char *json_find_string(const tal_t *ctx, const char *s, const char *key)
{
	char *needle = tal_fmt(tmpctx, "\"%s\"", key);
	const char *p = s ? strstr(s, needle) : NULL;
	const char *start;

	if (!p)
		return NULL;
	p += strlen(needle);
	while (*p == ' ' || *p == ':')
		p++;
	if (*p != '"')
		return NULL;
	start = ++p;
	while (*p && *p != '"')
		p++;
	if (*p != '"')
		return NULL;
	return tal_strndup(ctx, start, p - start);
}

/* Parse the BTC-decimal number after "key": into satoshis, EXACTLY (string
 * parse, no float rounding -- an off-by-one sat makes the elements tx invalid).
 * Returns false if absent, negative (unblindable) or malformed. */
static bool json_find_btc_sat(const char *s, const char *key, u64 *sat_out)
{
	char *needle = tal_fmt(tmpctx, "\"%s\"", key);
	const char *p = s ? strstr(s, needle) : NULL;
	u64 whole = 0, frac = 0;
	int fracdigits = 0;

	if (!p)
		return false;
	p += strlen(needle);
	while (*p == ' ' || *p == ':')
		p++;
	if (*p == '-')
		return false;
	if (!isdigit((unsigned char)*p))
		return false;
	while (isdigit((unsigned char)*p))
		whole = whole * 10 + (*p++ - '0');
	if (*p == '.') {
		p++;
		while (isdigit((unsigned char)*p)) {
			if (fracdigits < 8)
				frac = frac * 10 + (*p - '0');
			fracdigits++;
			p++;
		}
	}
	while (fracdigits < 8) {		/* pad to 8 decimals == satoshis */
		frac *= 10;
		fracdigits++;
	}
	*sat_out = whole * 100000000ULL + frac;
	return true;
}

/* The RPC-display asset hex (reversed 32-byte tag) of the 33-byte version+tag. */
static char *asset33_to_rpchex(const tal_t *ctx, const u8 asset33[33])
{
	u8 tag[32];

	memcpy(tag, asset33 + 1, 32);
	reverse_bytes(tag, 32);		/* internal (wally) -> display order */
	return tal_hexstr(ctx, tag, 32);
}

/* The 33-byte version+tag of a display-hex asset id. */
static bool asset_from_rpchex(const char *hex, u8 asset33[33])
{
	if (strlen(hex) != 64 || !hex_decode(hex, 64, asset33 + 1, 32))
		return false;
	reverse_bytes(asset33 + 1, 32);
	asset33[0] = 0x01;
	return true;
}

/* Verify that an external (non-tracked) 0-conf wallet coin comes from a root
 * mempool transaction (ancestorcount == 1, so no hidden saturated ancestors)
 * whose descendant count and ancestor/descendant virtual sizes are safely
 * below the mempool package caps. */
static bool rpc_external_unconf_ok(const struct bitcoin_txid *txid,
				   u32 *anc_out, u32 *desc_out,
				   u64 *anc_vsize_out, u64 *desc_vsize_out)
{
	const char **extra = tal_arr(tmpctx, const char *, 1);
	char *res;
	long anc, desc, anc_vs, desc_vs;

	extra[0] = fmt_bitcoin_txid(tmpctx, txid);
	res = run_cli(tmpctx, "getmempoolentry", extra);
	if (!res)
		return false;
	anc = json_find_int(res, "ancestorcount");
	desc = json_find_int(res, "descendantcount");
	anc_vs = json_find_int(res, "ancestorsize");
	desc_vs = json_find_int(res, "descendantsize");
	if (anc != 1 || desc < 1 || anc_vs < 1 || desc_vs < 1)
		return false;
	if ((u32)desc >= SPD_MAX_UNCONF_DESCENDANTS
	    || (u64)anc_vs >= SPD_MAX_UNCONF_VSIZE
	    || (u64)desc_vs >= SPD_MAX_UNCONF_VSIZE)
		return false;
	*anc_out = (u32)anc;
	*desc_out = (u32)desc;
	*anc_vsize_out = (u64)anc_vs;
	*desc_vsize_out = (u64)desc_vs;
	return true;
}

/* Every spendable coin of the fee wallet (confirmed + safe 0-conf change),
 * in any asset.  include_unsafe=false excludes third-party 0-conf sends. */
static struct fee_coin *list_fee_coins(const tal_t *ctx)
{
	const char **extra = tal_arr(tmpctx, const char *, 4);
	struct fee_coin *coins = tal_arr(ctx, struct fee_coin, 0);
	const jsmntok_t *toks, *t;
	char *res;
	size_t i;

	extra[0] = "0";			/* minconf: confirmed + safe 0-conf */
	extra[1] = "9999999";		/* maxconf */
	extra[2] = "[]";		/* addresses */
	extra[3] = "false";		/* include_unsafe */
	res = run_cli_wallet(tmpctx, "listunspent", extra);
	if (!res)
		return coins;
	toks = json_parse_simple(tmpctx, res, strlen(res));
	if (!toks || toks[0].type != JSMN_ARRAY)
		return coins;
	json_for_each_arr(i, t, toks) {
		const jsmntok_t *txid = json_get_member(res, t, "txid");
		const jsmntok_t *vout = json_get_member(res, t, "vout");
		const jsmntok_t *spk = json_get_member(res, t, "scriptPubKey");
		const jsmntok_t *asset = json_get_member(res, t, "asset");
		const jsmntok_t *spendable = json_get_member(res, t, "spendable");
		const jsmntok_t *safe = json_get_member(res, t, "safe");
		const jsmntok_t *confs_tok = json_get_member(res, t, "confirmations");
		const jsmntok_t *anc_tok = json_get_member(res, t, "ancestorcount");
		const char *obj = json_strdup(tmpctx, res, t);
		struct fee_coin c;
		char *hex;
		u32 n, anc = 0;
		s64 confs;
		bool can_spend, is_safe = true;

		if (!txid || !vout || !spk || !asset || !spendable || !confs_tok
		    || !json_to_bool(res, spendable, &can_spend) || !can_spend
		    || !json_to_s64(res, confs_tok, &confs) || confs < 0
		    || !json_to_u32(res, vout, &n)
		    || !json_find_btc_sat(obj, "amount", &c.value))
			continue;
		if (safe) {
			if (!json_to_bool(res, safe, &is_safe) || !is_safe)
				continue;
		} else if (confs == 0) {
			/* Require explicit safe=true for 0-conf wallet coins. */
			continue;
		}
		hex = json_strdup(tmpctx, res, txid);
		if (!bitcoin_txid_from_hex(hex, strlen(hex), &c.op.txid))
			continue;
		c.op.n = n;
		c.asset_hex = json_strdup(coins, res, asset);
		if (!asset_from_rpchex(c.asset_hex, c.asset33))
			continue;
		hex = json_strdup(tmpctx, res, spk);
		c.spk = tal_hexdata(coins, hex, strlen(hex));
		if (!c.spk)
			continue;
		c.unconfirmed = (confs == 0);
		if (c.unconfirmed) {
			if (anc_tok && json_to_u32(res, anc_tok, &anc) && anc > 0)
				c.ancestor_count = anc;
			else
				c.ancestor_count = UINT32_MAX;
		} else {
			c.ancestor_count = 0;
		}
		c.external_descendants = 0;
		c.external_anc_vsize = 0;
		c.external_desc_vsize = 0;
		c.owner = NULL;
		tal_arr_expand(&coins, c);
	}
	return coins;
}

static u64 asset_rate(const char *asset_hex);

/* The fee of 1,000 vbytes at the base feerate in an asset at @rate, at
 * least one atom: what one kvB of this tower's transactions costs in it. */
static u64 per_kvb(u64 rate)
{
	u64 f = amount_tx_fee(feerate_in_asset(g_fee_base_perkw, rate),
			      4000).satoshis;	/* Raw: an atom count */
	return f ? f : 1;
}

/* Exact 1-change weight estimate of a justice transaction built from @blobs
 * (using the actual base tx weight plus P2WPKH fee input + witness + 1 change
 * output + Elements fee output), avoiding over-rejection of valid coins. */
static size_t spd_estimate_blobs_weight(struct spd_blob *const *blobs,
					const u8 asset33[33]);

static struct amount_sat min_fee_in_asset(size_t weight, u64 rate);
static struct amount_sat target_fee_in_asset(u32 ref_perkw, size_t weight,
					     u64 rate);
static struct amount_sat max_fee_in_asset(size_t weight, u64 rate);

/* Usable fee capacity of a coin (value minus rate-converted dust) expressed in
 * reference atoms via floor conversion, for cross-asset upgrade comparisons. */
static u64 usable_fee_ref(u64 coin_val, u64 rate)
{
	struct amount_sat dust = dust_in_asset(rate);

	if (rate == 0 || coin_val <= dust.satoshis) /* Raw: dust check */
		return 0;
	return fee_to_ref_floor(
		amount_sat(coin_val - dust.satoshis), /* Raw: usable fee */
		rate).satoshis; /* Raw: ref atoms */
}

static bool coin_covers_feerate(const struct fee_coin *c, u32 ref_feerate_perkw,
				size_t weight, bool allow_coarse_atom,
				struct amount_sat *need_out)
{
	u64 rate = asset_rate(c->asset_hex);
	struct amount_sat fee, minfee, maxfee;

	*need_out = AMOUNT_SAT(0);
	if (rate == 0)
		return false;
	minfee = min_fee_in_asset(weight, rate);
	maxfee = max_fee_in_asset(weight, rate);
	if (amount_sat_less(maxfee, minfee)) {
		if (!allow_coarse_atom || g_fee_max_perkw < FEERATE_FLOOR)
			return false;
		maxfee = minfee;
	}
	fee = target_fee_in_asset(ref_feerate_perkw, weight, rate);
	if (amount_sat_less(fee, minfee))
		fee = minfee;
	if (amount_sat_greater(fee, maxfee))
		fee = maxfee;
	if (!amount_sat_add(need_out, fee, dust_in_asset(rate)))
		return false;
	return c->value >= need_out->satoshis;	/* Raw: an atom count */
}

/* Pick the best eligible coin from @coins for a given tier:
 * confirmed vs unconfirmed, and covering @target_perkw + dust.
 * Unconfirmed selection minimizes ancestor depth first so sibling change
 * outputs are exhausted before deepening a mempool chain, then applies the
 * same channel-asset / fee-coverage preference.  When @min_usable_ref > 0
 * (confirmed-coin upgrades), candidates across ALL assets must offer strictly
 * more usable reference-atom fee capacity than @min_usable_ref. */
static const struct fee_coin *
pick_fee_coin_tier(const struct fee_coin *coins, bool want_unconfirmed,
		   u32 target_perkw, const u8 channel_asset33[33],
		   size_t weight, u64 min_usable_ref, bool allow_coarse_atom,
		   const struct fee_coin **too_small_out,
		   struct amount_sat *too_small_need)
{
	const struct fee_coin *best = NULL, *own = NULL;
	u64 best_cover = 0;
	u32 min_depth = UINT32_MAX;

	if (want_unconfirmed) {
		for (size_t i = 0; i < tal_count(coins); i++) {
			const struct fee_coin *c = &coins[i];
			struct amount_sat need;
			u64 rate = asset_rate(c->asset_hex);

			if (!c->unconfirmed || rate == 0)
				continue;
			if (c->ancestor_count >= SPD_MAX_UNCONF_ANCESTORS)
				continue;
			if (min_usable_ref > 0
			    && usable_fee_ref(c->value, rate) <= min_usable_ref)
				continue;
			if (!coin_covers_feerate(c, target_perkw, weight,
						 allow_coarse_atom, &need))
				continue;
			if (c->ancestor_count < min_depth)
				min_depth = c->ancestor_count;
		}
	}

	for (size_t i = 0; i < tal_count(coins); i++) {
		const struct fee_coin *c = &coins[i];
		struct amount_sat need;
		u64 rate = asset_rate(c->asset_hex);

		if (rate == 0 || c->unconfirmed != want_unconfirmed)
			continue;
		if (want_unconfirmed && c->ancestor_count >= SPD_MAX_UNCONF_ANCESTORS)
			continue;
		if (min_usable_ref > 0
		    && usable_fee_ref(c->value, rate) <= min_usable_ref)
			continue;
		if (!coin_covers_feerate(c, target_perkw, weight,
					 allow_coarse_atom, &need)) {
			if (too_small_out && target_perkw == g_fee_base_perkw
			    && !amount_sat_is_zero(need)
			    && (!*too_small_out
				|| c->value > (*too_small_out)->value)) {
				*too_small_out = c;
				*too_small_need = need;
			}
			continue;
		}
		if (want_unconfirmed && c->ancestor_count != min_depth)
			continue;

		if (memcmp(c->asset33, channel_asset33, 33) == 0) {
			if (!own || c->value > own->value)
				own = c;
		}
		{
			u64 cover = c->value / per_kvb(rate);

			if (!best || cover > best_cover
			    || (cover == best_cover
				&& memcmp(c->asset33, best->asset33, 33) < 0)
			    || (cover == best_cover
				&& memcmp(c->asset33, best->asset33, 33) == 0
				&& c->value > best->value)) {
				best = c;
				best_cover = cover;
			}
		}
	}
	return own ? own : best;
}

/* The fee coin of a justice, sweep, or symmetric transaction in
 * @channel_asset33: excludes any outpoint reserved by another active
 * transaction in g_states.  Selection tiers prefer coins that can escalate all
 * the way to g_fee_max_perkw (confirmed first, then unconfirmed change) before
 * falling back to smaller coins covering only g_fee_base_perkw (confirmed,
 * then unconfirmed), so a tiny confirmed coin cannot trap a breach when ample
 * unconfirmed change is available.  When @confirmed_only is true (replacement
 * coin switches), unconfirmed candidates are excluded to obey BIP125 rule 2. */
static bool choose_fee_coin(const tal_t *ctx, const u8 channel_asset33[33],
			    size_t weight, const struct justice_state *self,
			    bool confirmed_only, u64 min_usable_ref,
			    struct fee_coin *out, bool *want_split,
			    const char **why)
{
	struct fee_coin *wallet_coins = list_fee_coins(tmpctx);
	struct fee_coin *cands = tal_arr(tmpctx, struct fee_coin, 0);
	const struct fee_coin *chosen = NULL, *too_small = NULL;
	struct amount_sat too_small_need = AMOUNT_SAT(0);
	size_t reserved_accepted = 0, package_limited = 0, evicted_reserved = 0;
	u64 cand_vsize = (u64)((weight + 3) / 4);

	/* Wallet coins: skip outpoints reserved by another state, and skip any
	 * unconfirmed output of a transaction already tracked in g_states so
	 * tracked outputs are always governed by the package-limit loop below. */
	for (size_t i = 0; i < tal_count(wallet_coins); i++) {
		struct fee_coin c = wallet_coins[i];

		if (spd_outpoint_reserved_by_other(&c.op, self)) {
			if (asset_rate(c.asset_hex) > 0)
				reserved_accepted++;
			continue;
		}
		if (c.unconfirmed) {
			u32 anc = 0, desc = 0;
			u64 anc_vs = 0, desc_vs = 0;

			if (confirmed_only)
				continue;
			if (spd_txid_is_tracked(&c.op.txid))
				continue;
			if (asset_rate(c.asset_hex) == 0) {
				tal_arr_expand(&cands, c);
				continue;
			}
			if (!rpc_external_unconf_ok(&c.op.txid, &anc, &desc,
						    &anc_vs, &desc_vs)
			    || anc_vs + cand_vsize > SPD_MAX_UNCONF_VSIZE
			    || desc_vs + cand_vsize > SPD_MAX_UNCONF_VSIZE) {
				package_limited++;
				continue;
			}
			c.ancestor_count = anc;
			c.external_descendants = desc;
			c.external_anc_vsize = anc_vs;
			c.external_desc_vsize = desc_vs;
		}
		tal_arr_expand(&cands, c);
	}

	/* Tracked unconfirmed change outputs from our own active broadcasts
	 * (including any archived confirmed tx restored to mempool by reorg). */
	if (!confirmed_only) {
		size_t ns = tal_count(g_states);
		size_t na = tal_count(g_confirmed_archive);

		for (size_t idx = 0; idx < ns + na; idx++) {
			const struct justice_state *s = idx < ns
				? g_states[idx] : g_confirmed_archive[idx - ns];
			const struct justice_state *root;
			u32 depth;
			size_t sub_count = 0, pkg_desc = 0;
			u64 sub_vsize = 0, anc_vsize = 0, pkg_desc_vsize = 0;

			if (s == self || !s->have_feeutxo || s->confirmed
			    || !s->have_broadcast_txid || !s->changes)
				continue;
			if (spd_is_descendant_of(s, self))
				continue;
			depth = s->feeutxo_depth + 1;
			root = spd_root_of(s);
			/* Hold a replaced ancestor's entire subtree change
			 * outputs for its evicted descendants without blocking
			 * unrelated coins. */
			{
				bool held = false;
				const struct justice_state *anc = s;

				for (size_t step = 0; anc && step <= ns + na; step++) {
					if (spd_parent_held_for_evicted(anc, self)) {
						held = true;
						break;
					}
					anc = spd_find_parent_state(anc);
				}
				if (held) {
					evicted_reserved++;
					continue;
				}
			}
			spd_subtree_stats(root, &sub_count, &sub_vsize);
			anc_vsize = spd_ancestors_vsize(s);
			if (root->external_base_depth > 0) {
				u32 live_anc = 0, live_desc = 0;
				u64 live_anc_vs = 0, live_desc_vs = 0;
				enum spd_tx_status ext_st = rpc_tx_status(
					tmpctx,
					fmt_bitcoin_txid(tmpctx,
							 &root->feeutxo.txid));

				if (ext_st == SPD_TX_CONFIRMED) {
					pkg_desc = sub_count;
					pkg_desc_vsize = sub_vsize;
					if (anc_vsize >= root->external_base_anc_vsize)
						anc_vsize -= root->external_base_anc_vsize;
				} else if (ext_st == SPD_TX_IN_MEMPOOL
					   && rpc_external_unconf_ok(
						   &root->feeutxo.txid,
						   &live_anc, &live_desc,
						   &live_anc_vs, &live_desc_vs)) {
					/* live_desc/live_desc_vs already include
					 * accepted tracked descendants of the
					 * external root; take the max with
					 * local accounting. */
					size_t local_desc = root->external_base_descendants
						+ sub_count;
					u64 local_desc_vs = root->external_base_desc_vsize
						+ sub_vsize;
					pkg_desc = live_desc > local_desc
						? live_desc : local_desc;
					pkg_desc_vsize = live_desc_vs > local_desc_vs
						? live_desc_vs : local_desc_vs;
				} else {
					pkg_desc = SPD_MAX_UNCONF_DESCENDANTS;
					pkg_desc_vsize = SPD_MAX_UNCONF_VSIZE;
				}
			} else {
				pkg_desc = sub_count;
				pkg_desc_vsize = sub_vsize;
			}
			if (depth >= SPD_MAX_UNCONF_ANCESTORS
			    || pkg_desc >= SPD_MAX_UNCONF_DESCENDANTS
			    || anc_vsize + cand_vsize > SPD_MAX_UNCONF_VSIZE
			    || pkg_desc_vsize + cand_vsize > SPD_MAX_UNCONF_VSIZE) {
				if (asset_rate(s->fee_asset_hex) > 0)
					package_limited++;
				continue;
			}
			for (size_t k = 0; k < tal_count(s->changes); k++) {
				const struct pending_change *pc = &s->changes[k];
				struct fee_coin fc;

				if (spd_outpoint_reserved_by_other(&pc->op, self)) {
					if (asset_rate(pc->asset_hex) > 0)
						reserved_accepted++;
					continue;
				}
				/* Skip change outpoints already spent in the
				 * mempool by an external wallet transaction. */
				if (rpc_txout_state_ex(
					    tmpctx,
					    fmt_bitcoin_txid(tmpctx, &pc->op.txid),
					    pc->op.n, true) == SPD_TXOUT_SPENT) {
					if (asset_rate(pc->asset_hex) > 0)
						reserved_accepted++;
					continue;
				}
				memcpy(fc.asset33, pc->asset33, 33);
				fc.asset_hex = pc->asset_hex;
				fc.op = pc->op;
				fc.value = pc->value;
				fc.spk = pc->spk;
				fc.unconfirmed = true;
				fc.ancestor_count = depth;
				fc.external_descendants = 0;
				fc.external_anc_vsize = 0;
				fc.external_desc_vsize = 0;
				fc.owner = s;
				tal_arr_expand(&cands, fc);
			}
		}
	}

	/* Tier 1: confirmed coin covering full escalation ceiling. */
	chosen = pick_fee_coin_tier(cands, false, g_fee_max_perkw,
				    channel_asset33, weight,
				    min_usable_ref, false, NULL, NULL);
	/* Tier 2: unconfirmed change covering full escalation ceiling. */
	if (!chosen && !confirmed_only)
		chosen = pick_fee_coin_tier(cands, true, g_fee_max_perkw,
					    channel_asset33, weight,
					    min_usable_ref, false, NULL, NULL);
	/* Tier 3: confirmed coin covering at least base feerate + dust. */
	if (!chosen)
		chosen = pick_fee_coin_tier(cands, false, g_fee_base_perkw,
					    channel_asset33, weight,
					    min_usable_ref, false,
					    &too_small, &too_small_need);
	/* Tier 4: unconfirmed change covering at least base feerate + dust. */
	if (!chosen && !confirmed_only)
		chosen = pick_fee_coin_tier(cands, true, g_fee_base_perkw,
					    channel_asset33, weight,
					    min_usable_ref, false,
					    &too_small, &too_small_need);
	/* Tier 5 & 6 (last resort for first broadcasts): high-value asset
	 * where a single indivisible atom exceeds --fee-max-perkw, so the
	 * tower still defends when no finer-grained accepted asset is held. */
	if (!chosen && !confirmed_only && g_fee_max_perkw >= FEERATE_FLOOR)
		chosen = pick_fee_coin_tier(cands, false, g_fee_base_perkw,
					    channel_asset33, weight,
					    min_usable_ref, true,
					    &too_small, &too_small_need);
	if (!chosen && !confirmed_only && g_fee_max_perkw >= FEERATE_FLOOR)
		chosen = pick_fee_coin_tier(cands, true, g_fee_base_perkw,
					    channel_asset33, weight,
					    min_usable_ref, true,
					    &too_small, &too_small_need);

	if (!chosen) {
		if (evicted_reserved > 0)
			g_deferred_unfunded = true;
		if (too_small) {
			*why = tal_fmt(ctx, "the fee wallet's largest coin of "
				       "asset %s (%"PRIu64" atoms) does not "
				       "cover %s of fee and change",
				       too_small->asset_hex, too_small->value,
				       fmt_amount_sat(tmpctx, too_small_need));
		} else if (package_limited > 0) {
			*why = tal_fmt(ctx, "unconfirmed fee-change chain "
				       "reached the mempool ancestor/descendant "
				       "limit; waiting for confirmation");
		} else if (reserved_accepted > 0) {
			*why = tal_fmt(ctx, "every coin in an accepted fee "
				       "asset is currently reserved by another "
				       "unconfirmed transaction");
		} else {
			char *held = tal_strdup(tmpctx, "");

			for (size_t i = 0; i < tal_count(wallet_coins); i++)
				tal_append_fmt(&held, "%s%"PRIu64" atoms of %s",
					       i ? ", " : "",
					       wallet_coins[i].value,
					       wallet_coins[i].asset_hex);
			*why = tal_fmt(ctx, "the fee wallet holds no coin in an "
				       "asset this node accepts for fees%s "
				       "(it holds: %s)",
				       asset_rate(asset33_to_rpchex(tmpctx,
						  channel_asset33)) == 0
				       ? ", nor is the channel asset accepted" : "",
				       tal_count(wallet_coins) ? held : "nothing");
		}
		return false;
	}

	if (want_split) {
		size_t free_conf_in_asset = 0;

		for (size_t i = 0; i < tal_count(cands); i++) {
			if (!cands[i].unconfirmed
			    && memcmp(cands[i].asset33, chosen->asset33, 33) == 0)
				free_conf_in_asset++;
		}
		*want_split = chosen->unconfirmed
			|| free_conf_in_asset < SPD_CHANGE_SPLIT_MAX;
	}

	*out = *chosen;
	out->asset_hex = tal_strdup(ctx, chosen->asset_hex);
	out->spk = tal_dup_talarr(ctx, u8, chosen->spk);
	return true;
}

/* Escalating feerate: base -> max as the breach ages toward its deadline
 * window, plus a per-rung bump so each RBF round strictly out-fees the last.
 * Deadline window = the blob's stored deadline_delta, or the assumed remote
 * to_self_delay (SEAM: not yet threaded into meta). */
static u32 spd_feerate_perkw(const struct spd_blob *b, long breach_confs,
			     u32 rung, u32 remote_to_self_delay)
{
	/* Deadline window: the blob's own stored delta if present; else the
	 * channel's real remote to_self_delay from meta v2 (Phase E, seam #3);
	 * else the assumed-CSV fallback (v1/absent meta). */
	u32 window = b->deadline_delta ? b->deadline_delta
		: (remote_to_self_delay ? remote_to_self_delay : g_assumed_csv);
	double urgency;
	u64 fr;

	if (breach_confs < 0)
		breach_confs = 0;
	if (window && (u32)breach_confs > window)
		breach_confs = window;
	urgency = window ? (double)breach_confs / (double)window : 1.0;

	fr = (u64)g_fee_base_perkw
		+ (u64)(urgency * (double)(g_fee_max_perkw - g_fee_base_perkw))
		+ (u64)rung * (g_fee_base_perkw / 4 + 1);
	if (fr > g_fee_max_perkw)
		fr = g_fee_max_perkw;
	if (fr < FEERATE_FLOOR)
		fr = FEERATE_FLOOR;
	return (u32)fr;
}

/* ---- Fee exchange rates ---------------------------------------------------- *
 * A justice or sweep transaction pays its fee in the asset of its fee coin, and
 * every node values that fee through its own exchange rate for the asset (the
 * open fee market).  The feerates above are in reference atoms per kw; the fee is
 * the same value in atoms of the asset: feerate_in_asset() (common/amount.h).
 * The node's whitelist is read once per round, keys resolved from ticker
 * labels to display-hex ids as plugins/bcli.c does. */
struct spd_rate {
	char *asset_hex;	/* display-hex id */
	u64 rate;		/* EXCHANGE_RATE_SCALE == par */
};
/* NULL until the node has answered once; then the last answer. */
static struct spd_rate *g_rates;

static void refresh_rates(void)
{
	char *res, *labels;
	const jsmntok_t *toks, *ltoks = NULL, *key;
	struct spd_rate *rates;
	size_t i;

	res = run_cli(tmpctx, "getfeeexchangerates", NULL);
	if (!res) {
		fprintf(stderr, "speculad: getfeeexchangerates failed; "
			"keeping the last rates\n");
		return;
	}
	toks = json_parse_simple(tmpctx, res, strlen(res));
	if (!toks || toks[0].type != JSMN_OBJECT) {
		fprintf(stderr, "speculad: cannot parse getfeeexchangerates\n");
		return;
	}
	labels = run_cli(tmpctx, "dumpassetlabels", NULL);
	if (labels) {
		ltoks = json_parse_simple(tmpctx, labels, strlen(labels));
		if (ltoks && ltoks[0].type != JSMN_OBJECT)
			ltoks = NULL;
	}

	rates = tal_arr(g_state_ctx, struct spd_rate, 0);
	json_for_each_obj(i, key, toks) {
		struct spd_rate r;
		const jsmntok_t *hex;

		if (!json_to_u64(res, key + 1, &r.rate))
			continue;
		hex = ltoks ? json_get_member(labels, ltoks,
					      json_strdup(tmpctx, res, key))
			: NULL;
		r.asset_hex = hex ? json_strdup(rates, labels, hex)
			: json_strdup(rates, res, key);
		tal_arr_expand(&rates, r);
	}
	tal_free(g_rates);
	g_rates = rates;
}

/* The node's rate for an asset: 0 when the node does not accept it for fees.
 * Par when the node has never answered (a backend without the RPC). */
static u64 asset_rate(const char *asset_hex)
{
	if (!g_rates)
		return EXCHANGE_RATE_SCALE;
	for (size_t i = 0; i < tal_count(g_rates); i++)
		if (streq(g_rates[i].asset_hex, asset_hex))
			return g_rates[i].rate;
	return 0;
}

/* Relay-floor fee in asset atoms: at least Core's 1000 sat/kvB (1 sat/vB) and
 * floor(FEERATE_FLOOR * weight / 1000) in reference atoms, rounded up once to
 * asset atoms so it never exceeds max_fee_in_asset at par when
 * g_fee_max_perkw == FEERATE_FLOOR. */
static struct amount_sat min_fee_in_asset(size_t weight, u64 rate)
{
	u64 vsize = (weight + 3) / 4;
	u64 floor_ref = (u64)FEERATE_FLOOR * weight / 1000;
	struct amount_sat ref;

	if (floor_ref < vsize)
		floor_ref = vsize;
	ref = amount_sat(floor_ref);
	if (rate == 0 || rate == EXCHANGE_RATE_SCALE)
		return ref;
	return amount_sat_in_asset(ref, rate);
}

/* Exact reference-denominated target fee converted to asset atoms with a single
 * upward rounding step (avoiding double ceiling across feerate_in_asset +
 * amount_tx_fee). */
static struct amount_sat target_fee_in_asset(u32 ref_perkw, size_t weight,
					     u64 rate)
{
	struct amount_sat ref_fee = amount_tx_fee(ref_perkw, weight);

	if (rate == 0 || rate == EXCHANGE_RATE_SCALE)
		return ref_fee;
	return amount_sat_in_asset(ref_fee, rate);
}

/* Exact reference-denominated ceiling converted to asset atoms with downward
 * rounding so an exchange-rate conversion never exceeds --fee-max-perkw. */
static struct amount_sat max_fee_in_asset(size_t weight, u64 rate)
{
	u64 max_ref = (u64)g_fee_max_perkw * weight / 1000;

	if (rate == 0 || rate == EXCHANGE_RATE_SCALE)
		return amount_sat(max_ref);
	return amount_sat(u64_mul_add_div(max_ref, EXCHANGE_RATE_SCALE, 0, rate));
}

/* Minimum fee (in atoms of asset at @rate) whose integer CFeeRate
 * ((floor(atoms * rate / 1e8) * 1000) / new_vsize) strictly exceeds
 * the replaced tx's CFeeRate ((prev_ref * 1000) / prev_vsize), with a
 * +1 vB margin on new_vsize for ECDSA DER signature length jitter. */
static bool min_strict_feerate_fee(struct amount_sat prev_ref, size_t prev_w,
				   size_t new_w, u64 rate,
				   struct amount_sat *out)
{
	size_t prev_vs, new_vs;
	u64 old_per_kvb, needed_ref;
	struct amount_sat atoms;

	if (prev_w == 0 || rate == 0) {
		*out = AMOUNT_SAT(0);
		return true;
	}
	prev_vs = prev_w >= 4 ? (prev_w / 4) : 1;
	new_vs = (new_w + 3) / 4 + 1;
	old_per_kvb = u64_mul_add_div(prev_ref.satoshis, /* Raw: CFeeRate */
				      1000, 0, prev_vs);
	if (old_per_kvb == UINT64_MAX)
		return false;
	needed_ref = u64_mul_add_div(old_per_kvb + 1, new_vs, 999, 1000);
	if (needed_ref == UINT64_MAX)
		return false;
	atoms = amount_sat_in_asset(amount_sat(needed_ref), rate);
	/* Ensure floor ConvertAmountToValue((atoms * rate) / 1e8) >= needed_ref. */
	if (fee_to_ref_floor(atoms, rate).satoshis < needed_ref) { /* Raw: check */
		if (!amount_sat_add(&atoms, atoms, AMOUNT_SAT(1)))
			return false;
	}
	*out = atoms;
	return true;
}

/* Append the tower's staged fee input, 1..SPD_CHANGE_SPLIT_MAX change outputs,
 * and (on Elements) the explicit fee output to @tx.  Enforces:
 *  - relay floor (never builds a tx below FEERATE_FLOOR),
 *  - --fee-max-perkw ceiling (never exceeds g_fee_max_perkw, even on RBF or
 *    under non-par exchange rates),
 *  - BIP125 Rules 3/4 + PaysMoreThanConflicts feerate rule against existing tx
 *    and tracked descendants (converting via reference atoms across assets),
 *  - descendant re-funding guarantee (never evicts live children unless the
 *    replacement change can re-fund every evicted child),
 *  - non-fragmenting change splitting (only splits when each piece covers
 *    MAX_STANDARD_TX_WEIGHT up to g_fee_max_perkw).
 * Sets *coin_too_small when the staged coin lacks value (so callers may try
 * upgrading to a larger confirmed coin). */
static bool spd_attach_fee_outputs(struct bitcoin_tx *tx,
				   struct justice_state *st,
				   u32 feerate_perkw, u64 rate,
				   bool *coin_too_small)
{
	u64 uval = st->staged_feeutxo_val;
	struct amount_sat dust = dust_in_asset(rate);
	struct amount_sat feeamt, minfee, maxfee, max_fr_fee, fee_cap, changeamt;
	struct amount_sat self_prev_fee = AMOUNT_SAT(0);
	struct amount_sat self_prev_ref = AMOUNT_SAT(0);
	struct amount_sat evicted_fees = AMOUNT_SAT(0);
	struct amount_sat desc_refund_fees = AMOUNT_SAT(0);
	struct amount_sat max_child_need = AMOUNT_SAT(0);
	struct amount_sat min_split_sat, reserve_fee, typical_fee;
	size_t desc_count = 0;
	size_t max_splits, num_change = 1;
	size_t base_w, out_wu, fee_out_wu, spk_len, weight, reserve_w;
	int change_idx[SPD_CHANGE_SPLIT_MAX];
	int fee_idx = -1;
	bool replacing = spd_is_replacing(st);
	u64 each, rem;

	if (coin_too_small)
		*coin_too_small = false;
	st->staged_changes = tal_free(st->staged_changes);
	st->staged_fee = AMOUNT_SAT(0);
	st->staged_fee_ref = AMOUNT_SAT(0);
	st->staged_tx_weight = 0;
	st->have_staged_txid = false;

	if (!amount_sat_sub(&maxfee, amount_sat(uval), dust)) {
		if (coin_too_small)
			*coin_too_small = true;
		return false;
	}

	if (replacing) {
		struct amount_sat desc_fees;

		self_prev_ref = live_fee_ref(st->fee_paid, st->fee_paid_ref,
					     st->fee_asset_hex);
		if (memcmp(st->fee_asset33, st->staged_fee_asset33, 33) == 0) {
			self_prev_fee = st->fee_paid;
		} else {
			self_prev_fee = amount_sat_in_asset(self_prev_ref, rate);
			if (amount_sat_less(fee_to_ref_floor(self_prev_fee, rate),
					    self_prev_ref)) {
				if (!amount_sat_add(&self_prev_fee,
						    self_prev_fee,
						    AMOUNT_SAT(1)))
					return false;
			}
		}
		if (!spd_descendant_info(st, st->staged_fee_asset33, rate,
					 &desc_count, &desc_fees,
					 &desc_refund_fees, &max_child_need))
			return false;
		if (!amount_sat_add(&evicted_fees, self_prev_fee, desc_fees))
			return false;
	}

	bitcoin_tx_set_output_asset(tx, st->staged_fee_asset33);
	bitcoin_tx_add_input(tx, &st->staged_feeutxo, SPD_RBF_SEQUENCE, NULL,
			     amount_sat(uval), st->staged_feeutxo_spk, NULL);

	/* Weight before adding change + explicit fee outputs, incl. p2wpkh
	 * witness (~108wu). */
	base_w = bitcoin_tx_weight(tx) + 108;
	spk_len = tal_bytelen(st->staged_feeutxo_spk);
	out_wu = ((chainparams->is_elements ? 43 : 8)
		  + (spk_len < 253 ? 1 : 3) + spk_len) * 4;
	fee_out_wu = chainparams->is_elements ? 44 * 4 : 0;

	if (!st->staged_split_change)
		max_splits = 1;
	else if (st->staged_feeutxo_unconfirmed)
		max_splits = SPD_UNCONF_SPLIT_MAX;
	else
		max_splits = SPD_CHANGE_SPLIT_MAX;

	/* Require each split output to cover MAX_STANDARD_TX_WEIGHT (400,000 wu)
	 * all the way to g_fee_max_perkw plus dust so splitting can never
	 * fragment a coin below what any standard simultaneous breach needs. */
	reserve_w = base_w + out_wu + fee_out_wu;
	if (reserve_w < SPD_SPLIT_RESERVE_WEIGHT)
		reserve_w = SPD_SPLIT_RESERVE_WEIGHT;
	reserve_fee = target_fee_in_asset(g_fee_max_perkw > FEERATE_FLOOR
					  ? g_fee_max_perkw : FEERATE_FLOOR,
					  reserve_w, rate);
	typical_fee = target_fee_in_asset(feerate_perkw > FEERATE_FLOOR
					  ? feerate_perkw : FEERATE_FLOOR,
					  2000, rate);
	if (!amount_sat_add(&min_split_sat, reserve_fee, dust)) {
		max_splits = 1;
		min_split_sat = dust;
	} else {
		struct amount_sat four_typ, dust_floor;

		if (amount_sat_mul(&four_typ, typical_fee, 4)
		    && amount_sat_add(&four_typ, four_typ, dust)
		    && amount_sat_greater(four_typ, min_split_sat))
			min_split_sat = four_typ;
		if (amount_sat_mul(&dust_floor, dust, 4)
		    && amount_sat_greater(dust_floor, min_split_sat))
			min_split_sat = dust_floor;
		if (desc_count > 0 && amount_sat_greater(max_child_need, min_split_sat))
			min_split_sat = max_child_need;
	}

	for (size_t k = max_splits; k > 1; k--) {
		size_t est_w = base_w + k * out_wu + fee_out_wu;
		struct amount_sat est_fee = target_fee_in_asset(feerate_perkw,
								est_w, rate);
		struct amount_sat est_min = min_fee_in_asset(est_w, rate);
		struct amount_sat est_max_fr = max_fee_in_asset(est_w, rate);
		struct amount_sat est_cap, est_change;

		/* Never let change splitting push a standard tx over
		 * MAX_STANDARD_TX_WEIGHT. */
		if (est_w > SPD_SPLIT_RESERVE_WEIGHT)
			continue;
		if (amount_sat_less(est_max_fr, est_min))
			continue;
		if (amount_sat_less(est_fee, est_min))
			est_fee = est_min;
		est_cap = amount_sat_less(est_max_fr, maxfee)
			? est_max_fr : maxfee;
		if (replacing) {
			struct amount_sat inc, rbf_min, fr_min;

			if (!amount_sat_add(&inc, est_min, AMOUNT_SAT(1))
			    || !amount_sat_add(&rbf_min, evicted_fees, inc)
			    || !min_strict_feerate_fee(self_prev_ref,
						       st->last_tx_weight,
						       est_w, rate, &fr_min))
				continue;
			if (amount_sat_greater(fr_min, rbf_min))
				rbf_min = fr_min;
			if (amount_sat_greater(rbf_min, est_fee))
				est_fee = rbf_min;
		}
		if (amount_sat_greater(est_fee, est_cap))
			continue;
		if (!amount_sat_sub(&est_change, amount_sat(uval), est_fee))
			continue;
		if (desc_count > 0) {
			struct amount_sat need_all, k_dust;

			if (!amount_sat_mul(&k_dust, dust, k)
			    || !amount_sat_add(&need_all, desc_refund_fees,
					       k_dust)
			    || amount_sat_less(est_change, need_all))
				continue;
		}
		if (est_change.satoshis / k /* Raw: split comparison */
		    >= min_split_sat.satoshis) { /* Raw: split comparison */
			num_change = k;
			break;
		}
	}

	for (size_t j = 0; j < num_change; j++)
		change_idx[j] = bitcoin_tx_add_output(tx, st->staged_feeutxo_spk,
						      NULL, amount_sat(0));
	if (chainparams->is_elements)
		fee_idx = bitcoin_tx_add_output(tx, NULL, NULL, AMOUNT_SAT(0));

	/* Exact weight incl. the p2wpkh fee-input witness (~108wu). */
	weight = bitcoin_tx_weight(tx) + 108;
	feeamt = target_fee_in_asset(feerate_perkw, weight, rate);
	minfee = min_fee_in_asset(weight, rate);
	max_fr_fee = max_fee_in_asset(weight, rate);
	if (g_fee_max_perkw < FEERATE_FLOOR) {
		fprintf(stderr, "speculad: %s: --fee-max-perkw (%u) is below "
			"relay floor (%u) in asset %s\n", st->key,
			g_fee_max_perkw, FEERATE_FLOOR,
			st->staged_fee_asset_hex);
		return false;
	}
	if (amount_sat_less(max_fr_fee, minfee)) {
		/* For a first broadcast in a high-value asset whose indivisible
		 * atom exceeds --fee-max-perkw, allow the minimum valid relay
		 * atom count so the tower still defends rather than leaving a
		 * breach unprotected; keep the strict ceiling for replacements. */
		if (replacing) {
			fprintf(stderr, "speculad: %s: --fee-max-perkw (%u) is "
				"below relay floor (%u) in asset %s\n", st->key,
				g_fee_max_perkw, FEERATE_FLOOR,
				st->staged_fee_asset_hex);
			return false;
		}
		max_fr_fee = minfee;
	}
	if (amount_sat_less(feeamt, minfee))
		feeamt = minfee;
	if (amount_sat_less(maxfee, minfee)) {
		if (coin_too_small)
			*coin_too_small = true;
		return false;
	}
	fee_cap = amount_sat_less(max_fr_fee, maxfee) ? max_fr_fee : maxfee;

	if (replacing) {
		struct amount_sat inc, rbf_min, fr_min;

		if (!amount_sat_add(&inc, minfee, AMOUNT_SAT(1))
		    || !amount_sat_add(&rbf_min, evicted_fees, inc)
		    || !min_strict_feerate_fee(self_prev_ref,
					       st->last_tx_weight,
					       weight, rate, &fr_min))
			return false;
		if (amount_sat_greater(fr_min, rbf_min))
			rbf_min = fr_min;
		/* Enforce --fee-max-perkw ceiling strictly. */
		if (amount_sat_greater(rbf_min, max_fr_fee)) {
			fprintf(stderr, "speculad: %s: replacement fee %s "
				"would exceed --fee-max-perkw (%u); keeping "
				"current mempool transaction %s\n",
				st->key, fmt_amount_sat(tmpctx, rbf_min),
				g_fee_max_perkw, st->broadcast_txid);
			return false;
		}
		if (amount_sat_greater(rbf_min, maxfee)) {
			if (coin_too_small)
				*coin_too_small = true;
			return false;
		}
		if (amount_sat_greater(rbf_min, feeamt))
			feeamt = rbf_min;
	}
	if (amount_sat_greater(feeamt, fee_cap)) {
		if (amount_sat_greater(feeamt, maxfee) && coin_too_small)
			*coin_too_small = true;
		feeamt = fee_cap;
	}
	if (amount_sat_less(feeamt, minfee)) {
		if (coin_too_small)
			*coin_too_small = true;
		return false;
	}
	if (replacing && amount_sat_less_eq(feeamt, evicted_fees)) {
		if (amount_sat_greater(evicted_fees, maxfee) && coin_too_small)
			*coin_too_small = true;
		return false;
	}
	if (!amount_sat_sub(&changeamt, amount_sat(uval), feeamt)) {
		if (coin_too_small)
			*coin_too_small = true;
		return false;
	}

	/* Never replace a parent tx if the remaining change would be too small
	 * to re-fund every evicted chained descendant at its current urgency! */
	if (replacing && desc_count > 0) {
		struct amount_sat min_desc_change;
		u64 largest_out = changeamt.satoshis / num_change /* Raw: split */
			+ changeamt.satoshis % num_change; /* Raw: split */

		if (!amount_sat_add(&min_desc_change, desc_refund_fees, dust)
		    || amount_sat_less(changeamt, min_desc_change)
		    || largest_out < max_child_need.satoshis) { /* Raw: check */
			if (coin_too_small)
				*coin_too_small = true;
			fprintf(stderr, "speculad: %s: skipping parent RBF "
				"because remaining change %s cannot re-fund "
				"%zu chained descendant(s)\n",
				st->key, fmt_amount_sat(tmpctx, changeamt),
				desc_count);
			return false;
		}
	}

	each = changeamt.satoshis / num_change;	/* Raw: exact split */
	rem = changeamt.satoshis % num_change;	/* Raw: exact split */
	if (each < dust.satoshis) {		/* Raw: dust check */
		if (coin_too_small)
			*coin_too_small = true;
		return false;
	}

	st->staged_changes = tal_arr(g_state_ctx, struct pending_change,
				     num_change);
	for (size_t j = 0; j < num_change; j++) {
		u64 out_val = each + (j == 0 ? rem : 0);

		bitcoin_tx_output_set_amount(tx, change_idx[j],
					     amount_sat(out_val));
		memset(&st->staged_changes[j].op, 0,
		       sizeof(st->staged_changes[j].op));
		st->staged_changes[j].op.n = (u32)change_idx[j];
		st->staged_changes[j].value = out_val;
		st->staged_changes[j].spk = tal_dup_talarr(st->staged_changes,
							   u8,
							   st->staged_feeutxo_spk);
		memcpy(st->staged_changes[j].asset33, st->staged_fee_asset33, 33);
		st->staged_changes[j].asset_hex
			= tal_strdup(st->staged_changes,
				     st->staged_fee_asset_hex);
	}
	if (fee_idx >= 0)
		bitcoin_tx_output_set_amount(tx, fee_idx, feeamt);
	st->staged_fee = feeamt;
	st->staged_fee_ref = fee_to_ref_floor(feeamt, rate);
	st->staged_tx_weight = weight;
	return true;
}

/* Stage the fee coin for a fresh or RBF transaction without mutating live
 * reservation state until sendrawtransaction succeeds. */
static bool spd_prepare_coin(struct justice_state *st,
			     const u8 channel_asset33[33], size_t est_weight,
			     const char *what_desc, bool *upgraded_out)
{
	*upgraded_out = false;

	/* Never overwrite an unresolved ambiguous broadcast before we know
	 * whether the node accepted it. */
	if (st->have_staged_txid) {
		if (spd_reconcile_staged(st) < 0)
			return false;
	}

	/* If a previously confirmed tx was reorged back into the mempool,
	 * restore its state before choosing a coin. */
	if (st->confirmed) {
		spd_reconcile_one(st, true);
		spd_rebuild_active_depths();
	}

	if (st->have_feeutxo && asset_rate(st->fee_asset_hex) == 0) {
		fprintf(stderr, "speculad: %s: fee asset %s is no longer "
			"accepted for fees by this node; selecting replacement "
			"coin\n", st->key, st->fee_asset_hex);
		if (st->have_broadcast_txid) {
			enum spd_tx_status status
				= rpc_tx_status(tmpctx, st->broadcast_txid);

			if (status == SPD_TX_CONFIRMED) {
				spd_mark_confirmed(st);
				return false;
			}
			if (status == SPD_TX_ABSENT) {
				struct bitcoin_txid old_txid
					= st->broadcast_txid_bin;
				spd_abandon_tx(&old_txid);
				spd_clear_fee_state(st, NULL, false);
				spd_invalidate_descendants(&old_txid, NULL);
			} else {
				/* Keep the live mempool package intact while
				 * staging a confirmed replacement coin in an
				 * accepted asset (BIP125 rule 2). */
				struct fee_coin coin;
				bool want_split = false;
				const char *why;

				if (!choose_fee_coin(tmpctx, channel_asset33,
						     est_weight, st, true, 0,
						     &coin, &want_split, &why)) {
					if (!st->no_fee_coin
					    || !streq(st->no_fee_coin, why)) {
						fprintf(stderr, "speculad: %s: "
							"cannot replace %s: %s; "
							"keeping live tx %s\n",
							st->key, what_desc, why,
							st->broadcast_txid);
						tal_free(st->no_fee_coin);
						st->no_fee_coin
							= tal_strdup(g_state_ctx,
								     why);
					}
					return false;
				}
				st->no_fee_coin = tal_free(st->no_fee_coin);
				spd_stage_coin(st, &coin, want_split);
				*upgraded_out = true;
				return true;
			}
		} else {
			spd_clear_fee_state(st, NULL, false);
		}
	}

	if (!st->have_feeutxo) {
		struct fee_coin coin;
		bool want_split = false;
		const char *why;

		if (!choose_fee_coin(tmpctx, channel_asset33, est_weight, st,
				     false, 0, &coin, &want_split, &why)) {
			if (!st->no_fee_coin || !streq(st->no_fee_coin, why)) {
				fprintf(stderr, "speculad: %s: cannot fund %s: "
					"%s; trying again every round\n",
					st->key, what_desc, why);
				tal_free(st->no_fee_coin);
				st->no_fee_coin = tal_strdup(g_state_ctx, why);
			}
			return false;
		}
		st->no_fee_coin = tal_free(st->no_fee_coin);
		spd_stage_coin(st, &coin, want_split);
		return true;
	}

	spd_stage_existing_coin(st);
	return true;
}

/* ---- Fee attach + sign (the SINGLE|ACP append; box fee wallet) ------------ *
 * A CLASS-A justice blob is SIGHASH_SINGLE|ANYONECANPAY: input 0 (the revoked
 * outpoint, DEVICE-signed) + output 0 (full swept value to the user, no fee).
 * Such a signature covers its own input and the output at the same index and
 * nothing else, so the blobs of one breach go into ONE transaction: blob k's
 * input at index k, its output at index k, then OUR fee input, a change output
 * and the explicit fee output, those three in the fee coin's asset (which may
 * not be the blobs').  One fee input pays for the whole breach, so a fee
 * wallet with a single UTXO in an accepted asset defends every output, and the
 * replacements of a later round replace the whole set at once.  Only the fee
 * input is signed here, with the fee-wallet key.
 *
 * RPC CHOICE (verified against Sequentia-Core src/):
 *  - fundrawtransaction / walletcreatefundedpsbt CANNOT be used: they re-run
 *    CreateTransaction to balance the tx, but the blob inputs are EXTERNAL to
 *    the fee wallet (their key is on the device), so the wallet can't value
 *    them and would massively over-fund.  (converttopsbt is separately
 *    unusable: it CLEARS scriptSig + witness -- rawtransaction.cpp:2293/2299 --
 *    destroying the SINGLE|ACP signatures.)
 *  - So we balance the tx OURSELVES (each blob input's value == its output's
 *    value, plus the fee UTXO's value) and hand it to
 *    signrawtransactionwithwallet, which signs the fee input (a wallet UTXO)
 *    and does not sign the inputs whose prevout the wallet doesn't own
 *    (script/sign.cpp:645); their witnesses are restored from the blobs below.
 *
 * Requires: fee-wallet UTXOs are segwit-v0 (bech32 p2wpkh) so signing the fee
 * input needs only its own BIP143 amount.  Every blob must sweep in one asset
 * under one nVersion and nLocktime (all justice blobs do).  Returns the
 * fully-signed hex (child of ctx) or NULL (no fee wallet / no suitable UTXO /
 * RPC failure / blobs that cannot share a transaction). */
static struct bitcoin_tx *
build_justice_tx_base(const tal_t *ctx, struct spd_blob *const *blobs,
		      const u8 asset33[33])
{
	size_t n = tal_count(blobs);
	struct spd_blob *b = blobs[0];
	struct bitcoin_tx *tx;

	tx = bitcoin_tx(ctx, chainparams, n + 1,
			n + SPD_CHANGE_SPLIT_MAX + 1, b->tx->wtx->locktime);
	tx->wtx->version = b->tx->wtx->version;
	bitcoin_tx_set_output_asset(tx, asset33);
	for (size_t k = 0; k < n; k++) {
		struct bitcoin_outpoint op;
		const struct wally_tx_output *o = &blobs[k]->tx->wtx->outputs[0];

		bitcoin_tx_input_get_outpoint(blobs[k]->tx, 0, &op);
		if (blobs[k]->kind == WT_TMPL_TCOV_REVOKE)
			/* Its wscript is the spent output's scriptPubKey. */
			bitcoin_tx_add_input(tx, &op,
					     blobs[k]->tx->wtx->inputs[0].sequence,
					     NULL, blobs[k]->amount,
					     blobs[k]->wscript, NULL);
		else
			bitcoin_tx_add_input(tx, &op,
					     blobs[k]->tx->wtx->inputs[0].sequence,
					     NULL, blobs[k]->amount, NULL,
					     blobs[k]->wscript);
		bitcoin_tx_input_copy_witness(tx, k, blobs[k]->tx, 0);
		bitcoin_tx_add_output(tx, tal_dup_arr(tmpctx, u8, o->script,
						      o->script_len, 0),
				      NULL, blobs[k]->amount);
	}
	return tx;
}

static size_t spd_estimate_blobs_weight(struct spd_blob *const *blobs,
					const u8 asset33[33])
{
	struct bitcoin_tx *base = build_justice_tx_base(tmpctx, blobs, asset33);
	/* Base blobs + P2WPKH fee input (164 wu) + witness (108 wu) + 1 P2WPKH
	 * change output (264 wu Elements / 124 wu Bitcoin) + optional Elements
	 * explicit fee output (176 wu). */
	size_t extra = chainparams->is_elements ? (164 + 108 + 264 + 176)
		: (164 + 108 + 124);

	return bitcoin_tx_weight(base) + extra;
}

static char *attach_fee_and_sign(const tal_t *ctx,
				 struct spd_blob *const *blobs,
				 struct justice_state *st, long breach_confs,
				 u32 remote_to_self_delay)
{
	size_t n = tal_count(blobs);
	struct amount_asset oa;
	u8 asset33[33];
	char *asset_hex, *hex, *signed_hex, *res, *what_desc;
	struct bitcoin_tx *tx;
	u32 feerate;
	u64 rate;
	const char **extra;
	u8 *raw;
	struct spd_blob *b;
	size_t est_weight;
	bool upgraded = false, coin_too_small = false;

	if (!g_fee_wallet || n == 0)
		return NULL;			/* no fee wallet on this box (SEAM) */

	/* Asset the blob outputs are denominated in (the channel asset). */
	b = blobs[0];
	oa = bitcoin_tx_output_get_amount(b->tx, 0);
	memcpy(asset33, oa.asset, sizeof(asset33));
	asset_hex = asset33_to_rpchex(ctx, asset33);
	for (size_t k = 0; k < n; k++) {
		struct amount_asset ok = bitcoin_tx_output_get_amount(blobs[k]->tx, 0);
		if (memcmp(ok.asset, asset33, sizeof(asset33)) != 0
		    || blobs[k]->tx->wtx->locktime != b->tx->wtx->locktime
		    || blobs[k]->tx->wtx->version != b->tx->wtx->version
		    || blobs[k]->tx->wtx->num_inputs != 1
		    || !amount_sat_eq(bitcoin_tx_output_get_amount_sat(blobs[k]->tx, 0),
				      blobs[k]->amount)) {
			fprintf(stderr, "speculad: blob for output %u cannot "
				"share a transaction with output %u\n",
				blobs[k]->output_index, b->output_index);
			return NULL;
		}
	}

	est_weight = spd_estimate_blobs_weight(blobs, asset33);
	what_desc = tal_fmt(tmpctx, "the justice for %zu output(s) in asset %s",
			    n, asset_hex);
	if (!spd_prepare_coin(st, asset33, est_weight, what_desc, &upgraded))
		return NULL;

	rate = asset_rate(st->staged_fee_asset_hex);
	feerate = spd_feerate_perkw(b, breach_confs,
				    st->confirmed ? 0 : st->rung,
				    remote_to_self_delay);
	tx = build_justice_tx_base(ctx, blobs, asset33);
	{
		bool built_ok = spd_attach_fee_outputs(tx, st, feerate, rate,
						       &coin_too_small);

		/* Whenever the current fee coin limits the requested fee (even
		 * if a capped replacement was built), try upgrading to a larger
		 * confirmed coin (BIP125 rule 2) with strictly greater usable
		 * reference-atom capacity, accepting the upgrade only if it
		 * strictly improves the fee in reference atoms. */
		if (coin_too_small && st->have_feeutxo && !upgraded) {
			struct fee_coin bigger;
			bool want_split = false;
			const char *why;
			u64 cur_usable = usable_fee_ref(
				st->feeutxo_val, asset_rate(st->fee_asset_hex));
			struct amount_sat orig_fee_ref = built_ok
				? st->staged_fee_ref : AMOUNT_SAT(0);

			if (choose_fee_coin(tmpctx, asset33, est_weight, st,
					    true, cur_usable, &bigger,
					    &want_split, &why)) {
				struct bitcoin_tx *tx2
					= build_justice_tx_base(ctx, blobs,
								asset33);

				spd_stage_coin(st, &bigger, want_split);
				rate = asset_rate(st->staged_fee_asset_hex);
				if (spd_attach_fee_outputs(tx2, st, feerate,
							   rate, NULL)
				    && (!built_ok
					|| amount_sat_greater(st->staged_fee_ref,
							      orig_fee_ref))) {
					tal_free(tx);
					tx = tx2;
					goto built;
				}
				tal_free(tx2);
				if (built_ok) {
					spd_stage_existing_coin(st);
					rate = asset_rate(st->staged_fee_asset_hex);
					tal_free(tx);
					tx = build_justice_tx_base(ctx, blobs,
								   asset33);
					if (spd_attach_fee_outputs(tx, st,
								   feerate,
								   rate, NULL))
						goto built;
					built_ok = false;
				}
			}
		}
		if (built_ok)
			goto built;
		if (spd_is_replacing(st))
			fprintf(stderr, "speculad: %s: cannot escalate fee "
				"with current coin (%"PRIu64" atoms); keeping "
				"live tx %s\n", st->key, st->feeutxo_val,
				st->broadcast_txid);
		goto fail;
	}

built:
	st->staged_est_weight = est_weight;
	st->staged_feerate_perkw = feerate;
	st->staged_deadline_window = b->deadline_delta
		? b->deadline_delta
		: (remote_to_self_delay ? remote_to_self_delay : g_assumed_csv);
	assert(bitcoin_tx_check(tx));

	/* NON-CUSTODY GUARD: output k is byte-for-byte blob k's output 0. */
	for (size_t k = 0; k < n; k++) {
		const struct wally_tx_output *want = &blobs[k]->tx->wtx->outputs[0];
		const struct wally_tx_output *got = &tx->wtx->outputs[k];

		if (got->script_len != want->script_len
		    || memcmp(got->script, want->script, want->script_len) != 0
		    || got->asset_len != want->asset_len
		    || memcmp(got->asset, want->asset, want->asset_len) != 0
		    || got->value_len != want->value_len
		    || memcmp(got->value, want->value, want->value_len) != 0) {
			fprintf(stderr, "speculad: REFUSING -- output %zu is not "
				"the pre-signed recovery output\n", k);
			goto fail;
		}
	}

	raw = linearize_tx(ctx, tx);
	hex = tal_hexstr(ctx, raw, tal_bytelen(raw));
	extra = tal_arr(tmpctx, const char *, 1);
	extra[0] = hex;
	res = run_cli_wallet(ctx, "signrawtransactionwithwallet", extra);
	if (!res)
		goto fail;
	/* "complete":false is EXPECTED (the wallet can't verify the blob
	 * inputs, whose key is on the device). */
	signed_hex = json_find_string(ctx, res, "hex");
	if (!signed_hex)
		goto fail;

	/* Elements' signrawtransactionwithwallet re-serializes the tx and STRIPS
	 * the witnesses of the inputs it doesn't own down to a single element.
	 * Re-parse the wallet-signed tx (which now carries our fee input's
	 * witness) and restore every blob's pre-signed witness. */
	{
		struct bitcoin_tx *stx;

		stx = bitcoin_tx_from_hex(ctx, signed_hex, strlen(signed_hex));
		if (!stx)
			goto fail;
		for (size_t k = 0; k < n; k++)
			bitcoin_tx_input_copy_witness(stx, k, blobs[k]->tx, 0);
		if (stx->wtx->inputs[n].witness
		    && stx->wtx->inputs[n].witness->num_items > 0)
			st->staged_tx_weight = bitcoin_tx_weight(stx);
		bitcoin_txid(stx, &st->staged_txid);
		st->have_staged_txid = true;
		raw = linearize_tx(ctx, stx);
		signed_hex = tal_hexstr(ctx, raw, tal_bytelen(raw));
	}
	return signed_hex;

fail:
	spd_clear_staged(st);
	return NULL;
}

/* Strip trailing whitespace from a CLI answer. */
static char *trim(char *res)
{
	size_t n = strlen(res);
	while (n && (res[n - 1] == '\n' || res[n - 1] == '\r'
		     || res[n - 1] == ' '))
		res[--n] = '\0';
	return res;
}

/* SEQUENTIA: a WT_TMPL_TCOV_REVOKE blob (taproot-covenant channel) holds a
 * spend of the revoked to_local by its REVOKE leaf, which needs no
 * signature, and to_local's script.  Every claim the cheater makes from that
 * commitment pays an output with that script, which the same witness spends;
 * so the blobs to broadcast are one per unspent output paying it, found in
 * the UTXO set, each a copy of the template spending that output. */
static struct spd_blob **tcov_revoke_blobs(const tal_t *ctx,
					   const struct spd_blob *tmpl,
					   bool *scan_ok)
{
	struct spd_blob **out = tal_arr(ctx, struct spd_blob *, 0);
	const char **extra = tal_arr(tmpctx, const char *, 2);
	const jsmntok_t *toks, *unspents, *success_tok, *t;
	char *res;
	size_t i;
	bool ok = false;

	*scan_ok = false;
	extra[0] = "start";
	extra[1] = tal_fmt(extra, "[\"raw(%s)\"]",
			   tal_hex(tmpctx, tmpl->wscript));
	res = run_cli(tmpctx, "scantxoutset", extra);
	if (!res)
		return out;
	toks = json_parse_simple(tmpctx, res, strlen(res));
	if (!toks)
		return out;
	success_tok = json_get_member(res, toks, "success");
	if (!success_tok || !json_to_bool(res, success_tok, &ok) || !ok)
		return out;
	unspents = json_get_member(res, toks, "unspents");
	if (!unspents || unspents->type != JSMN_ARRAY)
		return out;
	*scan_ok = true;
	json_for_each_arr(i, t, unspents) {
		const jsmntok_t *txid = json_get_member(res, t, "txid");
		const jsmntok_t *vout = json_get_member(res, t, "vout");
		const char *obj = json_strdup(tmpctx, res, t);
		struct spd_blob *b;
		struct bitcoin_outpoint op;
		u64 sat;
		char *hex;
		u8 *spk;
		struct amount_asset tmpl_out;

		if (!txid || !vout || !json_to_u32(res, vout, &op.n)
		    || !json_find_btc_sat(obj, "amount", &sat))
			continue;
		hex = json_strdup(tmpctx, res, txid);
		if (!bitcoin_txid_from_hex(hex, strlen(hex), &op.txid))
			continue;
		b = tal(out, struct spd_blob);
		b->kind = tmpl->kind;
		b->commit_num = tmpl->commit_num;
		b->output_index = op.n;
		b->amount = amount_sat(sat);
		b->deadline_delta = tmpl->deadline_delta;
		b->wscript = tal_dup_talarr(b, u8, tmpl->wscript);
		tmpl_out = bitcoin_tx_output_get_amount(tmpl->tx, 0);
		spk = tal_dup_arr(tmpctx, u8,
				  tmpl->tx->wtx->outputs[0].script,
				  tmpl->tx->wtx->outputs[0].script_len, 0);
		b->tx = bitcoin_tx(b, chainparams, 1, 1, 0);
		bitcoin_tx_set_output_asset(b->tx, tmpl_out.asset);
		bitcoin_tx_add_input(b->tx, &op, 0xFFFFFFFF, NULL, b->amount,
				     tmpl->wscript, NULL);
		bitcoin_tx_input_copy_witness(b->tx, 0, tmpl->tx, 0);
		bitcoin_tx_add_output(b->tx, spk, NULL, b->amount);
		bitcoin_tx_finalize(b->tx);
		tal_arr_expand(&out, b);
	}
	return out;
}

static struct sha256 hash_live_blobs(struct spd_blob *const *live)
{
	struct sha256_ctx ctx;
	struct sha256 out;

	sha256_init(&ctx);
	for (size_t k = 0; k < tal_count(live); k++) {
		struct bitcoin_outpoint op;

		bitcoin_tx_input_get_outpoint(live[k]->tx, 0, &op);
		sha256_update(&ctx, &op.txid, sizeof(op.txid));
		sha256_update(&ctx, &op.n, sizeof(op.n));
	}
	sha256_done(&ctx, &out);
	return out;
}

static void spd_stage_live_ops(struct justice_state *st,
			       struct spd_blob *const *blobs)
{
	tal_free(st->staged_live_ops);
	st->staged_live_ops = tal_arr(g_state_ctx, struct bitcoin_outpoint,
				      tal_count(blobs));
	for (size_t k = 0; k < tal_count(blobs); k++)
		bitcoin_tx_input_get_outpoint(blobs[k]->tx, 0,
					      &st->staged_live_ops[k]);
}

static struct spd_blob **
spd_filter_prev_protected(const tal_t *ctx, struct spd_blob *const *live,
			  const struct bitcoin_outpoint *prev_ops)
{
	struct spd_blob **sub = tal_arr(ctx, struct spd_blob *, 0);

	for (size_t k = 0; k < tal_count(live); k++) {
		struct bitcoin_outpoint op;

		bitcoin_tx_input_get_outpoint(live[k]->tx, 0, &op);
		for (size_t j = 0; j < tal_count(prev_ops); j++) {
			if (bitcoin_outpoint_eq(&op, &prev_ops[j])) {
				tal_arr_expand(&sub, live[k]);
				break;
			}
		}
	}
	return sub;
}

/* Defend a confirmed breach: one justice transaction for every output of the
 * revoked commitment that is still unspent in the confirmed UTXO set,
 * re-broadcast each new block with a higher fee (RBF) until it confirms. */
static void defend_breach(struct revoked_commit *rc, long breach_confs,
			  const char *tip_hash, bool may_broadcast,
			  u32 remote_to_self_delay)
{
	char *key = tal_fmt(tmpctx, "%s:justice", rc->locator);
	struct justice_state *st = spd_get_state(key);
	struct spd_blob **live = tal_arr(tmpctx, struct spd_blob *, 0);
	struct sha256 live_hash;
	char *signed_hex, *res;
	const char **extra;

	/* Phase E (seam #2): REORG-SAFE de-dup.  The gate is the confirmed
	 * UTXO-set status of the outpoint each blob spends (its input 0) --
	 * NOT a persistent "confirmed" latch.  A blob is live while that
	 * outpoint is unspent in the confirmed UTXO set: a revoked
	 * commitment's output (kinds 0 and 1) until our justice or the
	 * peer's own spend lands, and the output of the peer's second-stage
	 * HTLC transaction (kind 2) only once that transaction has confirmed,
	 * which is when the peer has won the race for the commitment's HTLC
	 * output.  Spent (or not yet created) leaves it out THIS round only; a
	 * later reorg that re-exposes the outpoint flips it back to UNSPENT
	 * and it rejoins the set (principle #1, no finality).  UNKNOWN (RPC
	 * error) conservatively keeps defending. */
	struct spd_blob **blobs = tal_arr(tmpctx, struct spd_blob *, 0);
	bool all_scans_ok = true;

	for (size_t k = 0; k < tal_count(rc->blobs); k++) {
		if (rc->blobs[k]->kind == WT_TMPL_TCOV_REVOKE) {
			bool scan_ok = false;
			struct spd_blob **found
				= tcov_revoke_blobs(tmpctx, rc->blobs[k],
						    &scan_ok);
			if (!scan_ok) {
				all_scans_ok = false;
				fprintf(stderr, "speculad: %s: scantxoutset "
					"failed; keeping state intact\n",
					rc->locator);
				continue;
			}
			fprintf(stderr, "speculad: %s: %zu unspent output(s)"
				" pay the revoked to_local's script\n",
				rc->locator, tal_count(found));
			for (size_t f = 0; f < tal_count(found); f++)
				tal_arr_expand(&blobs, found[f]);
		} else
			tal_arr_expand(&blobs, rc->blobs[k]);
	}

	for (size_t k = 0; k < tal_count(blobs); k++) {
		struct spd_blob *b = blobs[k];
		struct bitcoin_outpoint op;
		const char *op_txid;

		bitcoin_tx_input_get_outpoint(b->tx, 0, &op);
		op_txid = fmt_bitcoin_txid(tmpctx, &op.txid);
		if (rpc_txout_state(tmpctx, op_txid, op.n) == SPD_TXOUT_SPENT) {
			if (b->kind != WT_TMPL_STEAL_HTLC_TX_PENALTY)
				fprintf(stderr, "speculad: revoked outpoint "
					"%s:%u SPENT (our last justice %s) -- "
					"done this round\n", op_txid, op.n,
					st->broadcast_txid ? st->broadcast_txid
					: "none");
			continue;
		}
		if (b->kind == WT_TMPL_STEAL_HTLC_TX_PENALTY)
			fprintf(stderr, "speculad: the peer's second-stage HTLC "
				"transaction %s for output %u of %s is confirmed: "
				"punishing its output\n", op_txid,
				b->output_index, rc->locator);
		tal_arr_expand(&live, b);
	}
	if (tal_count(live) == 0) {
		if (all_scans_ok)
			spd_release_resolved_state(st);
		return;
	}
	if (!may_broadcast)
		return;
	st->seen_in_pass = true;
	/* Never replace a live justice transaction using an incomplete scan. */
	if (!all_scans_ok && spd_is_replacing(st))
		return;

	/* Restore archived state if a reorg returned our justice tx to mempool. */
	if (st->confirmed) {
		spd_reconcile_one(st, true);
		spd_rebuild_active_depths();
	}

	live_hash = hash_live_blobs(live);
	/* Already live in mempool at this chain tip for the exact same live
	 * outpoint set and an accepted fee asset: wait for the next block (or
	 * mempool eviction / asset delist) before RBF-bumping. */
	if (tip_hash && spd_is_replacing(st)
	    && asset_rate(st->fee_asset_hex) > 0
	    && st->last_bcast_tip && streq(st->last_bcast_tip, tip_hash)
	    && st->have_live_hash && sha256_eq(&st->last_live_hash, &live_hash))
		return;

	{
		struct spd_blob **bcast_blobs = live;

		signed_hex = attach_fee_and_sign(tmpctx, live, st, breach_confs,
						 remote_to_self_delay);
		/* If an expanded parent-evicted breach succeeded on unconfirmed
		 * parent change but left too little change for other evicted
		 * siblings sharing the same parent, fall back to its previously
		 * protected subset so no sibling loses protection. */
		if (signed_hex && st->parent_evicted && st->evicted_by
		    && st->staged_feeutxo_unconfirmed && st->prev_protected_ops) {
			struct amount_sat sib_need;
			u64 rate = asset_rate(st->staged_fee_asset_hex);
			u64 rem = st->staged_feeutxo_val
				> st->staged_fee.satoshis /* Raw: budget */
				? st->staged_feeutxo_val
				  - st->staged_fee.satoshis /* Raw: budget */
				: 0;

			if (!spd_evicted_siblings_need(st, rate, &sib_need)
			    || rem < sib_need.satoshis) { /* Raw: budget */
				struct spd_blob **sub
					= spd_filter_prev_protected(
						tmpctx, live,
						st->prev_protected_ops);

				if (tal_count(sub) > 0
				    && tal_count(sub) < tal_count(live)) {
					char *sub_hex;

					spd_clear_staged(st);
					sub_hex = attach_fee_and_sign(
						tmpctx, sub, st, breach_confs,
						remote_to_self_delay);
					if (sub_hex) {
						signed_hex = sub_hex;
						bcast_blobs = sub;
						live_hash = hash_live_blobs(sub);
					} else {
						signed_hex = attach_fee_and_sign(
							tmpctx, live, st,
							breach_confs,
							remote_to_self_delay);
					}
				}
			}
		}
		/* If a parent-evicted breach expanded with additional outputs
		 * that exceed the parent's remaining change, fall back to the
		 * previously protected subset so existing protection is never
		 * lost. */
		if (!signed_hex && !spd_is_replacing(st)
		    && st->prev_protected_ops) {
			struct spd_blob **sub
				= spd_filter_prev_protected(tmpctx, live,
							    st->prev_protected_ops);

			if (tal_count(sub) > 0
			    && tal_count(sub) < tal_count(live)) {
				signed_hex = attach_fee_and_sign(
					tmpctx, sub, st, breach_confs,
					remote_to_self_delay);
				if (signed_hex) {
					bcast_blobs = sub;
					live_hash = hash_live_blobs(sub);
				}
			}
		}
		extra = tal_arr(tmpctx, const char *, 1);
		if (!signed_hex) {
			if (spd_is_replacing(st))
				return;
			/* Fee wallet absent or no suitable UTXO: broadcast the
			 * raw zero-fee blobs so the breach is still
			 * surfaced/logged.  They are typically rejected
			 * below-min-relay. */
			for (size_t k = 0; k < tal_count(live); k++) {
				u8 *raw = linearize_tx(tmpctx, live[k]->tx);
				extra[0] = tal_hexstr(tmpctx, raw,
						      tal_bytelen(raw));
				if (!run_cli(tmpctx, "sendrawtransaction", extra))
					fprintf(stderr, "speculad: unfunded "
						"justice for %s:%u rejected\n",
						rc->locator,
						live[k]->output_index);
			}
			return;
		}

		spd_stage_live_ops(st, bcast_blobs);
		extra[0] = signed_hex;
		res = run_cli(tmpctx, "sendrawtransaction", extra);
		if (res) {
			u32 eff_fr = st->staged_tx_weight
				? (u32)u64_mul_add_div(st->staged_fee_ref.satoshis, /* Raw: log */
						       1000, 0,
						       st->staged_tx_weight)
				: spd_feerate_perkw(bcast_blobs[0], breach_confs,
						    st->confirmed ? 0 : st->rung,
						    remote_to_self_delay);
			spd_on_broadcast_success(st, trim(res), tip_hash,
						 &live_hash);
			fprintf(stderr, "speculad: broadcast justice %s for %zu "
				"output(s) -> txid %s (rung %u, feerate ~%u "
				"reference atoms/kw, fee %"PRIu64" atoms of "
				"asset %s, %s)\n",
				key, tal_count(bcast_blobs), st->broadcast_txid,
				st->rung, eff_fr,
				st->fee_paid.satoshis, /* Raw: an atom count */
				st->fee_asset_hex,
				memcmp(st->fee_asset33,
				       bitcoin_tx_output_get_amount(
					       bcast_blobs[0]->tx, 0).asset,
				       33) == 0
				? "the channel asset"
				: asset_rate(asset33_to_rpchex(tmpctx,
					bitcoin_tx_output_get_amount(
						bcast_blobs[0]->tx, 0).asset)) == 0
				? "the channel asset is not accepted for fees by this node"
				: "the fee wallet holds no coin of the channel asset");
		} else {
			fprintf(stderr, "speculad: sendrawtransaction rejected "
				"for %s (%zu output(s))\n", key,
				tal_count(bcast_blobs));
			/* Reconcile candidate and prior txids before releasing state. */
			spd_on_broadcast_failure(st, tip_hash, &live_hash);
		}
	}
}

static bool outpoint_is_zero(const struct bitcoin_outpoint *o)
{
	struct bitcoin_outpoint zero;
	memset(&zero, 0, sizeof(zero));
	return memcmp(o, &zero, sizeof(zero)) == 0;
}


/* Specula Phase G (Task 1): broadcast one stored CLASS-B honest-close sweep.
 *
 * The commitment this sweep spends is recoverable from the blob itself: input 0's
 * prevout IS commitment_txid:output_index (kinds 3/4/5 spend an output of OUR
 * current commitment; kind 6 spends an output of the PEER's current commitment),
 * so speculad needs NO extra locator and lightningd need not hold the peer tx.
 *
 * MATCH gate ("this sweep belongs to a CONFIRMED commitment, and it is an HONEST
 * close, not a breach"): rpc_tx_confirmations(commit_txid) >= 1.  An honest close
 * confirms its commitment; a REVOKED close's txid is a justice locator that no
 * honest sweep references, so on a breach every honest sweep's commitment is not
 * confirmed -- and, belt-and-braces, we additionally skip any sweep whose confirmed
 * commitment IS a revoked locator (the justice path owns it).  No double broadcast.
 *
 * De-dup + reorg-safety: gate on rpc_txout_state(commit_txid, output_index) --
 * the same non-latched confirmed-UTXO gate defend_blob uses.  SPENT -> our sweep
 * (or the peer) already consumed that commitment output, skip THIS round only; a
 * reorg re-exposing it auto-resumes (principle #1, no finality latch).
 *
 * Timelocks: kind 3 (to_local-delayed) is CSV-encumbered -- broadcastable only
 * once the commitment has >= to_self_delay confirmations.  kind 4 and the kind-6
 * timeout leg carry an absolute nLocktime (== cltv_expiry) -- broadcastable only
 * once tip_height >= nLocktime.  kind 5 and the kind-6 preimage leg have nLocktime
 * 0 -> mature as soon as the commitment confirms.  We pre-gate on maturity to
 * avoid burning a fee-UTXO/RBF rung, but the mempool is the ultimate authority.
 *
 * Fee: kind 3 is SINGLE|ACP -> reuse attach_fee_and_sign (the exact non-custody
 * path, incl. the output-0-unchanged guard, that justice uses).  kinds 4/5/6 are
 * SIGHASH_ALL with a frozen self-deducting fee already baked in -> broadcast the
 * device-signed tx byte-for-byte AS-IS (no tower mutation, no RBF). */
static void defend_sweep(struct watched_channel *c, const struct spd_blob *b,
			 const char *tip_hash, long tip_height,
			 bool may_broadcast)
{
	struct bitcoin_outpoint commit_op;
	char *commit_txid_hex, *key, *signed_hex, *res;
	struct justice_state *st;
	enum spd_txout_state ts;
	long confs;
	const char **extra;
	bool funded = false;

	/* (1) The commitment this blob spends == its input-0 prevout. */
	bitcoin_tx_input_get_outpoint(b->tx, 0, &commit_op);
	commit_txid_hex = fmt_bitcoin_txid(tmpctx, &commit_op.txid);
	/* Defensive: the stored output_index must equal the spent prevout n, so
	 * the gettxout de-dup below queries the correct commitment output. */
	if (commit_op.n != b->output_index) {
		fprintf(stderr, "speculad: sweep kind %u output_index %u != "
			"input-0 prevout n %u (%s) -- skipping malformed blob\n",
			b->kind, b->output_index, commit_op.n, commit_txid_hex);
		return;
	}

	/* (2) MATCH: only defend a sweep whose commitment is CONFIRMED.  <1 means
	 * this is not the on-chain close (a stale prior-state sweep, or a breach
	 * the justice path owns). */
	confs = rpc_tx_confirmations(tmpctx, commit_txid_hex);
	if (confs < 1)
		return;

	/* (3) Breach guard (belt-and-braces): if the confirmed commitment is a
	 * REVOKED locator, the justice path defends it -- never the honest sweep. */
	for (size_t j = 0; j < tal_count(c->revoked); j++) {
		if (streq(c->revoked[j]->locator, commit_txid_hex)) {
			fprintf(stderr, "speculad: sweep commitment %s is a "
				"REVOKED locator -- leaving it to the justice "
				"path\n", commit_txid_hex);
			return;
		}
	}

	/* (4) REORG-SAFE de-dup: if the swept commitment output is no longer in
	 * the confirmed UTXO set, our sweep (or the peer) already claimed it --
	 * skip this round only, no latch. */
	key = tal_fmt(tmpctx, "sweep:%s:%u:%u", commit_txid_hex, b->output_index,
		      b->kind);
	ts = rpc_txout_state(tmpctx, commit_txid_hex, b->output_index);
	if (ts == SPD_TXOUT_SPENT) {
		spd_release_resolved_state(spd_find_state(key));
		return;
	}
	if (!may_broadcast)
		return;

	/* (5) Timelock maturity gate (avoid wasting an RBF rung; the mempool is
	 * the final nLocktime/BIP68 authority either way). */
	if (b->kind == WT_TMPL_TO_LOCAL_DELAYED_SWEEP) {
		u32 window = b->deadline_delta ? b->deadline_delta
			: (c->remote_to_self_delay ? c->remote_to_self_delay
			   : g_assumed_csv);
		if (confs < (long)window) {
			fprintf(stderr, "speculad: to_local sweep %s:%u not CSV-"
				"mature (%ld/%u confs)\n", commit_txid_hex,
				b->output_index, confs, window);
			return;
		}
	} else {
		u32 lt = b->tx->wtx->locktime;
		if (lt != 0 && tip_height >= 0 && (u32)tip_height < lt) {
			fprintf(stderr, "speculad: HTLC sweep %s:%u not CLTV-"
				"mature (tip %ld < locktime %u)\n",
				commit_txid_hex, b->output_index, tip_height, lt);
			return;
		}
	}

	/* (6) Build the broadcastable hex per fee policy. */
	st = spd_get_state(key);
	st->seen_in_pass = true;
	if (b->kind == WT_TMPL_TO_LOCAL_DELAYED_SWEEP) {
		if (st->confirmed) {
			spd_reconcile_one(st, true);
			spd_rebuild_active_depths();
		}
		if (tip_hash && spd_is_replacing(st)
		    && asset_rate(st->fee_asset_hex) > 0
		    && st->last_bcast_tip && streq(st->last_bcast_tip, tip_hash))
			return;
		/* SINGLE|ACP: append our own fee input (+ change + fee output),
		 * RBF, non-custody output-0 guard -- reused verbatim from justice. */
		struct spd_blob **one = tal_arr(tmpctx, struct spd_blob *, 1);
		one[0] = (struct spd_blob *)b;
		signed_hex = attach_fee_and_sign(tmpctx, one, st, confs,
						 c->remote_to_self_delay);
		if (signed_hex) {
			funded = true;
		} else {
			if (spd_is_replacing(st))
				return;
			/* No fee wallet (testnet) / no suitable UTXO: surface the
			 * raw zero-fee blob (below-min-relay), same seam as justice. */
			u8 *raw = linearize_tx(tmpctx, b->tx);
			signed_hex = tal_hexstr(tmpctx, raw, tal_bytelen(raw));
		}
	} else {
		/* kinds 4/5/6: SIGHASH_ALL frozen self-deducting fee -> broadcast
		 * byte-for-byte as the device signed it (NO fee attach, NO RBF). */
		u8 *raw = linearize_tx(tmpctx, b->tx);
		signed_hex = tal_hexstr(tmpctx, raw, tal_bytelen(raw));
	}

	extra = tal_arr(tmpctx, const char *, 1);
	extra[0] = signed_hex;
	res = run_cli(tmpctx, "sendrawtransaction", extra);
	if (res) {
		trim(res);
		if (funded) {
			spd_on_broadcast_success(st, res, tip_hash, NULL);
		} else {
			tal_free(st->broadcast_txid);
			st->broadcast_txid = tal_strdup(g_state_ctx, res);
		}
		fprintf(stderr, "speculad: HONEST-CLOSE SWEEP kind %u %s -> txid "
			"%s\n", b->kind, key, res);
	} else {
		fprintf(stderr, "speculad: sweep sendrawtransaction rejected for "
			"%s (kind %u; not yet mature / below-min-relay?)\n",
			key, b->kind);
		if (funded)
			spd_on_broadcast_failure(st, tip_hash, NULL);
	}
}

/* Specula Phase G (Task 1): per-round funding-outpoint watch.  When a channel's
 * funding outpoint leaves the confirmed UTXO set, a force-close has confirmed on-
 * chain -> try to broadcast every stored CLASS-B honest-close sweep (each blob
 * self-selects its own confirmed commitment + honest-vs-breach inside
 * defend_sweep).  Non-latched and reorg-safe: it looks at the funding
 * outpoint afresh every round. */
static void defend_honest_close(struct watched_channel *c, const char *tip_hash,
				long tip_height, bool may_broadcast)
{
	char *txid_hex;
	enum spd_txout_state ts;

	if (tal_count(c->sweeps) == 0)
		return;
	if (outpoint_is_zero(&c->funding))
		return;		/* v1/absent meta: cannot watch the funding outpoint */

	txid_hex = fmt_bitcoin_txid(tmpctx, &c->funding.txid);
	ts = rpc_txout_state(tmpctx, txid_hex, c->funding.n);
	if (ts == SPD_TXOUT_UNSPENT)
		return;		/* channel still open -> nothing force-closed yet */

	/* SPENT (a close confirmed) or UNKNOWN (RPC error -> be conservative):
	 * run each sweep; defend_sweep's own commitment-confirmed + de-dup gates
	 * make a stale/wrong-commitment sweep a no-op. */
	for (size_t k = 0; k < tal_count(c->sweeps); k++)
		defend_sweep(c, c->sweeps[k], tip_hash, tip_height,
			     may_broadcast);
}

/* ---- Symmetric channels (common/sym_scripts.h) ----------------------------- *
 * A symmetric channel has nothing to punish: an old state on chain is
 * replaced by a newer one, and the latest settles after the shared delay.
 * Its store is one record, `sym` (lightningd/watchtower_store.h): the
 * channel's constants and the best state the node holds with both update
 * signatures, plus the peer's newest, which the node signed alone.  That is
 * enough to answer ANY older state, because an update's witness publishes
 * the new state's number and R, from which the state output, its UPD leaf
 * and control block are rebuilt (sym_rebuild_state): public hashes and
 * tweaks, no key.
 *
 * Each round, while the funding output is spent, the tower follows the
 * chain of spends from it through the blocks: the kickoff to KO, each update
 * to its state output.  Over the state output that stands, it publishes an
 * update into the stored best state when that is newer; once the state that
 * stands is the stored one (or the peer's newest) and the delay has passed,
 * it publishes the settlement.  Either pays its fee from the fee wallet, as
 * a justice transaction does (choose_fee_coin), and is raised by replacement
 * at each new block until its input is spent.  A reorg below what was
 * scanned restarts the walk from the funding output, so the tower always acts
 * on the chain as it now stands.  HTLC outputs of the settlement are left to
 * the node: claiming them needs its key.
 *
 * The peer's newest state is stored with the node's signature alone.  An
 * update into it on chain publishes both, and they move any lane there, as
 * the message they sign names none: every lane is followed before any is
 * defended, so a state the peer published over one lane of a channel of
 * several assets is the one every other lane moves to (common/sym_lanes.h). */

/* Where the walk of one channel's spends stands (cross-round). */
struct sym_cursor {
	u64 dbid;
	struct bitcoin_outpoint funding;
	/* Its lane on a channel of several assets (0: the channel's own), and
	 * that lane's asset: every output on its walk holds it. */
	u16 lane;
	u8 asset[33];
	/* Last block scanned (0: none yet), and its hash. */
	u32 scanned;
	struct bitcoin_blkid scanned_hash;
	/* The output that stands: the funding (num -2), KO (-1) or state
	 * num's, created by a transaction confirmed at cur_height. */
	struct bitcoin_outpoint cur;
	s64 num;
	struct sha256 rest;
	/* The update signatures the update that made it published. */
	bool has_sigs;
	struct bip340sig sig_opener, sig_accepter;
	struct amount_sat cur_sats;
	u8 *cur_spk;
	u32 cur_height;
	/* Spent by a settle or by something that is not a kickoff. */
	bool done;
	/* A settle-clock channel: the clock its kickoff made, and that
	 * kickoff's height, once followed. */
	bool clock_known;
	struct bitcoin_outpoint clock;
	u32 clock_height;
	/* Tip height of our last broadcast over cur: one per block. */
	long bcast_tip;
	/* Last thing said, so a round says it once. */
	char *said;
};
static struct sym_cursor **g_sym_cursors;

#define SYM_FUNDING_NUM ((s64)-2)
/* Version 2 appends the factory, version 3 the lanes, version 4 the settle
 * clock; version 1 records still read. */
#define WT_SYM_VERSION 2
#define WT_SYM_VERSION_LANES 3
#define WT_SYM_VERSION_CLOCK 4

static struct spd_sym *read_sym(const tal_t *ctx, const char *chandir)
{
	char *path = path_join(tmpctx, chandir, "sym");
	u8 *contents = grab_file_str(tmpctx, path);
	const u8 *cursor;
	size_t max;
	struct spd_sym *s;
	u64 version;

	if (!contents)
		return NULL;
	cursor = contents;
	max = tal_bytelen(contents) - 1;	/* grab_file_str's NUL */
	s = tal(ctx, struct spd_sym);
	version = fromwire_u64(&cursor, &max);
	if (version != 1 && version != WT_SYM_VERSION
	    && version != WT_SYM_VERSION_LANES
	    && version != WT_SYM_VERSION_CLOCK) {
		fprintf(stderr, "speculad: %s: unknown version %"PRIu64"\n",
			path, version);
		return tal_free(s);
	}
	s->dbid = fromwire_u64(&cursor, &max);
	fromwire_bitcoin_blkid(&cursor, &max, &s->genesis);
	fromwire_bitcoin_outpoint(&cursor, &max, &s->funding);
	s->funding_height = fromwire_u32(&cursor, &max);
	s->funding_sats = fromwire_amount_sat(&cursor, &max);
	fromwire_u8_array(&cursor, &max, s->asset, sizeof(s->asset));
	s->delay = fromwire_u16(&cursor, &max);
	fromwire_pubkey(&cursor, &max, &s->key[SYM_OPENER]);
	fromwire_pubkey(&cursor, &max, &s->key[SYM_ACCEPTER]);
	s->we_opened = fromwire_bool(&cursor, &max);
	s->best = fromwire_bool(&cursor, &max)
		? fromwire_sym_state(s, &cursor, &max) : NULL;
	s->pending = fromwire_bool(&cursor, &max)
		? fromwire_sym_state(s, &cursor, &max) : NULL;
	s->factory = NULL;
	if (version >= 2 && fromwire_bool(&cursor, &max)) {
		s->factory = fromwire_sym_factory(s, &cursor, &max);
		if (s->factory && s->factory->slot >= tal_count(s->factory->slots))
			s->factory = tal_free(s->factory);
		if (!s->factory)
			fromwire_fail(&cursor, &max);
	}
	s->lanes = NULL;
	if (version >= WT_SYM_VERSION_LANES && fromwire_bool(&cursor, &max)) {
		u16 n = fromwire_u16(&cursor, &max);

		if (n == 0 || n > SYM_MAX_LANES || s->factory)
			fromwire_fail(&cursor, &max);
		else {
			s->lanes = tal_arr(s, struct sym_lane, n);
			for (size_t i = 0; i < n; i++)
				fromwire_sym_lane(&cursor, &max, &s->lanes[i]);
		}
	}
	sym_channel_init(&s->sc, &s->genesis, &s->funding,
			 &s->key[SYM_OPENER], &s->key[SYM_ACCEPTER],
			 s->asset, s->delay);
	/* A settle-clock channel: its marker and its clock, from the issuer
	 * and both funding keys. */
	if (version >= WT_SYM_VERSION_CLOCK && fromwire_bool(&cursor, &max)) {
		struct bitcoin_outpoint issuer;
		struct pubkey fk[2];
		u8 marker[32];

		fromwire_bitcoin_outpoint(&cursor, &max, &issuer);
		fromwire_pubkey(&cursor, &max, &fk[0]);
		fromwire_pubkey(&cursor, &max, &fk[1]);
		if (s->factory || s->lanes)
			fromwire_fail(&cursor, &max);
		else if (cursor) {
			sym_marker_id(&issuer, marker);
			sym_channel_set_clock(&s->sc, marker,
					      bitcoin_redeem_2of2(tmpctx, &fk[0],
								  &fk[1]),
					      s->funding_sats);
			sym_clock_marker_asset(&s->sc, s->marker);
		}
	}
	if (!cursor) {
		fprintf(stderr, "speculad: %s does not decode\n", path);
		return tal_free(s);
	}
	return s;
}

static void sym_say(struct sym_cursor *k, const char *fmt, ...)
	PRINTF_FMT(2, 3);

static void sym_say(struct sym_cursor *k, const char *fmt, ...)
{
	va_list ap;
	char *msg;

	va_start(ap, fmt);
	msg = tal_vfmt(tmpctx, fmt, ap);
	va_end(ap);
	if (k->said && streq(k->said, msg))
		return;
	fprintf(stderr, "speculad: sym dbid=%"PRIu64": %s\n", k->dbid, msg);
	tal_free(k->said);
	k->said = tal_strdup(k, msg);
}

static void sym_cursor_reset(struct sym_cursor *k)
{
	k->scanned = 0;
	k->cur = k->funding;
	k->num = SYM_FUNDING_NUM;
	k->has_sigs = false;
	k->cur_spk = tal_free(k->cur_spk);
	k->cur_height = 0;
	k->done = false;
	k->clock_known = false;
	k->bcast_tip = -1;
}

static struct sym_cursor *sym_cursor_get(const struct spd_sym *s, u16 lane)
{
	struct sym_cursor *k;
	struct bitcoin_outpoint anchor = *sym_anchor(s);

	/* Lane i > 0's walk starts at its own funding output, in the same
	 * transaction (common/sym_lanes.h). */
	if (lane)
		anchor.n = s->lanes[lane - 1].outnum;
	for (size_t i = 0; i < tal_count(g_sym_cursors); i++)
		if (g_sym_cursors[i]->dbid == s->dbid
		    && bitcoin_outpoint_eq(&g_sym_cursors[i]->funding,
					   &anchor))
			return g_sym_cursors[i];
	k = tal(g_state_ctx, struct sym_cursor);
	k->dbid = s->dbid;
	k->funding = anchor;
	k->lane = lane;
	memcpy(k->asset, lane ? s->lanes[lane - 1].asset : s->asset,
	       sizeof(k->asset));
	/* A settle-clock channel's KO and states hold the marker. */
	if (s->sc.has_clock)
		memcpy(k->asset, s->marker, sizeof(k->asset));
	k->cur_spk = NULL;
	k->said = NULL;
	sym_cursor_reset(k);
	tal_arr_expand(&g_sym_cursors, k);
	return k;
}

/* The block at @height, and its hash; NULL on RPC failure. */
static struct bitcoin_block *sym_block_at(const tal_t *ctx, u32 height,
					  struct bitcoin_blkid *hash)
{
	const char **extra = tal_arr(tmpctx, const char *, 1);
	char *hex, *res;

	extra[0] = tal_fmt(extra, "%u", height);
	hex = run_cli(tmpctx, "getblockhash", extra);
	if (!hex)
		return NULL;
	hex = trim(hex);
	if (!bitcoin_blkid_from_hex(hex, strlen(hex), hash))
		return NULL;
	extra = tal_arr(tmpctx, const char *, 2);
	extra[0] = hex;
	extra[1] = "0";
	res = run_cli(tmpctx, "getblock", extra);
	if (!res)
		return NULL;
	res = trim(res);
	return bitcoin_block_from_hex(ctx, chainparams, res, strlen(res));
}

static bool sym_block_hash_is(u32 height, const struct bitcoin_blkid *hash)
{
	const char **extra = tal_arr(tmpctx, const char *, 1);
	struct bitcoin_blkid h;
	char *hex;

	extra[0] = tal_fmt(extra, "%u", height);
	hex = run_cli(tmpctx, "getblockhash", extra);
	if (!hex)
		return true;	/* unknown: keep what we have */
	hex = trim(hex);
	return bitcoin_blkid_from_hex(hex, strlen(hex), &h)
		&& bitcoin_blkid_eq(&h, hash);
}

static u8 **sym_input_witness(const tal_t *ctx, const struct wally_tx_input *in)
{
	u8 **items;

	if (!in->witness)
		return tal_arr(ctx, u8 *, 0);
	items = tal_arr(ctx, u8 *, in->witness->num_items);
	for (size_t i = 0; i < in->witness->num_items; i++)
		items[i] = tal_dup_arr(items, u8, in->witness->items[i].witness,
				       in->witness->items[i].witness_len, 0);
	return items;
}

/* @tx's input @i spends k->cur: move the walk on. */
static void sym_follow(const struct spd_sym *s, struct sym_cursor *k,
		       const struct bitcoin_tx *tx,
		       const struct bitcoin_txid *txid, size_t i, u32 height)
{
	const struct wally_tx_output *o = i < tx->wtx->num_outputs
		? &tx->wtx->outputs[i] : NULL;
	u8 **wit = sym_input_witness(tmpctx, &tx->wtx->inputs[i]);
	struct amount_asset a;
	u8 *spk;
	s64 n;
	struct sha256 rest;
	struct bip340sig sig_op, sig_acc;
	bool sigs = false;

	if (k->num == SYM_FUNDING_NUM) {
		struct sym_tree ko;

		/* A factory's split pays the channel's KO at the output
		 * numbered as its slot, whatever input spends F. */
		if (s->factory) {
			i = s->factory->slot;
			o = i < tx->wtx->num_outputs ? &tx->wtx->outputs[i]
				: NULL;
		}
		sym_kickoff_tree(tmpctx, &s->sc, &ko);
		spk = sym_tree_spk(tmpctx, &ko);
		if (s->factory && (!o || !memeq(o->script, o->script_len, spk,
						 tal_bytelen(spk)))) {
			sym_say(k, "factory output spent by %s, which does not"
				" pay this channel's KO: nothing to watch",
				fmt_bitcoin_txid(tmpctx, txid));
			k->done = true;
			return;
		}
		if (!o || !memeq(o->script, o->script_len, spk, tal_bytelen(spk))) {
			sym_say(k, "funding spent by %s, not a kickoff (a mutual"
				" close): nothing to watch",
				fmt_bitcoin_txid(tmpctx, txid));
			k->done = true;
			return;
		}
		/* The settle clock: the kickoff's next output (KICK makes it
		 * so), whose delay runs from this block. */
		if (s->sc.has_clock) {
			u8 *cspk = sym_clock_spk(tmpctx, &s->sc, NULL);
			const struct wally_tx_output *co
				= i + 1 < tx->wtx->num_outputs
				? &tx->wtx->outputs[i + 1] : NULL;

			if (!co || !memeq(co->script, co->script_len, cspk,
					  tal_bytelen(cspk))) {
				sym_say(k, "kickoff %s has no clock beside KO:"
					" nothing to watch",
					fmt_bitcoin_txid(tmpctx, txid));
				k->done = true;
				return;
			}
			k->clock.txid = *txid;
			k->clock.n = i + 1;
			k->clock_height = height;
			k->clock_known = true;
		}
		n = -1;
	} else if (sym_witness_len((const u8 **)wit) == 2) {
		/* A settle (an annex, which whoever mined it may have added,
		 * left out). */
		sym_say(k, "state %"PRId64" settled by %s", k->num,
			fmt_bitcoin_txid(tmpctx, txid));
		k->done = true;
		return;
	} else {
		u8 *leaf, *cb;

		if (!sym_parse_update_witness((const u8 **)wit, &n, &rest)
		    || !sym_parse_update_sigs((const u8 **)wit, &sig_op,
					      &sig_acc)) {
			sym_say(k, "state %"PRId64" spent by %s, neither an"
				" update nor a settle", k->num,
				fmt_bitcoin_txid(tmpctx, txid));
			k->done = true;
			return;
		}
		sym_rebuild_state(tmpctx, &s->sc, n, &rest, &spk, &leaf, &cb);
		if (!o || !memeq(o->script, o->script_len, spk, tal_bytelen(spk))) {
			sym_say(k, "update %s does not pay state %"PRId64"'s"
				" output at %zu", fmt_bitcoin_txid(tmpctx, txid),
				n, i);
			k->done = true;
			return;
		}
		k->rest = rest;
		sigs = true;
	}
	a = wally_tx_output_get_amount(o);
	k->cur.txid = *txid;
	k->cur.n = i;
	k->num = n;
	k->has_sigs = sigs;
	if (sigs) {
		k->sig_opener = sig_op;
		k->sig_accepter = sig_acc;
	}
	k->cur_sats = amount_sat(a.value);
	tal_free(k->cur_spk);
	k->cur_spk = tal_dup_talarr(k, u8, spk);
	k->cur_height = height;
	k->bcast_tip = -1;
	fprintf(stderr, "speculad: sym dbid=%"PRIu64": %s %s:%zu at height %u\n",
		k->dbid, n == -1 ? "kickoff, KO" : tal_fmt(tmpctx, "state %"PRId64,
							   n),
		fmt_bitcoin_txid(tmpctx, txid), i, height);
}

/* Scan blocks up to @tip, following the spends.  False on RPC failure. */
static bool sym_scan(const struct spd_sym *s, struct sym_cursor *k, long tip)
{
	if (k->scanned && !sym_block_hash_is(k->scanned, &k->scanned_hash)) {
		fprintf(stderr, "speculad: sym dbid=%"PRIu64": reorg below"
			" height %u: following the spends again\n", k->dbid,
			k->scanned);
		sym_cursor_reset(k);
	}
	if (!k->scanned) {
		u32 from = s->funding_height;
		if (!from)
			from = tip > 2016 ? tip - 2016 : 1;
		k->scanned = from - 1;
	}
	while (!k->done && (long)k->scanned < tip) {
		u32 h = k->scanned + 1;
		struct bitcoin_blkid hash;
		struct bitcoin_block *b = sym_block_at(tmpctx, h, &hash);

		if (!b)
			return false;
		for (size_t t = 0; t < tal_count(b->tx) && !k->done; t++) {
			const struct bitcoin_tx *tx = b->tx[t];

			for (size_t i = 0; i < tx->wtx->num_inputs; i++) {
				if (!wally_tx_input_spends(&tx->wtx->inputs[i],
							   &k->cur))
					continue;
				sym_follow(s, k, tx, &b->txids[t], i, h);
				break;
			}
		}
		k->scanned = h;
		k->scanned_hash = hash;
	}
	return true;
}

/* The state stored under @num, or NULL. */
static const struct sym_state *sym_stored(const struct spd_sym *s, s64 num)
{
	if (s->best && s->best->num == num)
		return s->best;
	if (s->pending && s->pending->num == num)
		return s->pending;
	return NULL;
}

/* Input 0 spends k->cur with @witness and @sequence into @outs; the fee
 * input, its change and the fee follow, in the fee coin's asset.  Signed by
 * the fee wallet, input 0's witness restored after. */
static struct bitcoin_tx *
build_sym_tx_base(const tal_t *ctx, const struct spd_sym *s,
		  const struct sym_cursor *k, u8 **witness, u32 sequence,
		  u32 locktime, bool with_clock,
		  const struct sym_state_out *outs)
{
	size_t nin = with_clock ? 2 : 1;
	struct bitcoin_tx *tx;

	tx = bitcoin_tx(ctx, chainparams, nin + 1,
			tal_count(outs) + SPD_CHANGE_SPLIT_MAX + 1, locktime);
	bitcoin_tx_add_input(tx, &k->cur, sequence, NULL, k->cur_sats,
			     k->cur_spk, NULL);
	bitcoin_tx_input_set_witness(tx, 0, witness);
	/* A settle-clock channel's settle: the clock, after the delay. */
	if (with_clock) {
		bitcoin_tx_add_input(tx, &k->clock, s->delay, NULL,
				     s->funding_sats,
				     sym_clock_spk(tmpctx, &s->sc, NULL), NULL);
		bitcoin_tx_input_set_witness(tx, 1,
					     sym_clock_witness(tmpctx, &s->sc));
	}
	for (size_t i = 0; i < tal_count(outs); i++) {
		bitcoin_tx_set_output_asset(tx, outs[i].asset ? outs[i].asset
					    : k->asset);
		bitcoin_tx_add_output(tx, outs[i].spk, NULL, outs[i].amount);
	}
	return tx;
}

static char *sym_fund(const tal_t *ctx, const struct spd_sym *s,
		      const struct sym_cursor *k, struct justice_state *st,
		      u8 **witness, u32 sequence, u32 locktime, bool with_clock,
		      const struct sym_state_out *outs, u32 feerate_perkw)
{
	size_t nin = with_clock ? 2 : 1;
	struct bitcoin_tx *tx, *stx;
	char *hex, *signed_hex, *res;
	const char **extra;
	u64 rate;
	u8 *raw;
	size_t est_weight;
	bool upgraded = false, coin_too_small = false;

	if (!g_fee_wallet)
		return NULL;
	tx = build_sym_tx_base(ctx, s, k, witness, sequence, locktime,
			       with_clock, outs);
	est_weight = bitcoin_tx_weight(tx)
		+ (chainparams->is_elements ? (164 + 108 + 264 + 176)
		   : (164 + 108 + 124));
	if (!spd_prepare_coin(st, s->asset, est_weight,
			      "the symmetric transaction", &upgraded)) {
		tal_free(tx);
		return NULL;
	}
	rate = asset_rate(st->staged_fee_asset_hex);

	{
		bool built_ok = spd_attach_fee_outputs(tx, st, feerate_perkw,
						       rate, &coin_too_small);

		if (coin_too_small && st->have_feeutxo && !upgraded) {
			struct fee_coin bigger;
			bool want_split = false;
			const char *why;
			u64 cur_usable = usable_fee_ref(
				st->feeutxo_val, asset_rate(st->fee_asset_hex));
			struct amount_sat orig_fee_ref = built_ok
				? st->staged_fee_ref : AMOUNT_SAT(0);

			if (choose_fee_coin(tmpctx, s->asset, est_weight, st,
					    true, cur_usable, &bigger,
					    &want_split, &why)) {
				struct bitcoin_tx *tx2
					= build_sym_tx_base(ctx, s, k, witness,
							    sequence, locktime,
							    with_clock, outs);

				spd_stage_coin(st, &bigger, want_split);
				rate = asset_rate(st->staged_fee_asset_hex);
				if (spd_attach_fee_outputs(tx2, st,
							   feerate_perkw, rate,
							   NULL)
				    && (!built_ok
					|| amount_sat_greater(st->staged_fee_ref,
							      orig_fee_ref))) {
					tal_free(tx);
					tx = tx2;
					goto built;
				}
				tal_free(tx2);
				if (built_ok) {
					spd_stage_existing_coin(st);
					rate = asset_rate(st->staged_fee_asset_hex);
					tal_free(tx);
					tx = build_sym_tx_base(ctx, s, k,
							       witness,
							       sequence,
							       locktime,
							       with_clock,
							       outs);
					if (spd_attach_fee_outputs(tx, st,
								   feerate_perkw,
								   rate, NULL))
						goto built;
					built_ok = false;
				}
			}
		}
		if (!built_ok)
			goto fail;
	}

built:
	st->staged_est_weight = est_weight;
	st->staged_feerate_perkw = feerate_perkw;
	st->staged_deadline_window = s->delay;
	raw = linearize_tx(tmpctx, tx);
	hex = tal_hexstr(tmpctx, raw, tal_bytelen(raw));
	extra = tal_arr(tmpctx, const char *, 1);
	extra[0] = hex;
	res = run_cli_wallet(tmpctx, "signrawtransactionwithwallet", extra);
	if (!res)
		goto fail;
	signed_hex = json_find_string(tmpctx, res, "hex");
	if (!signed_hex)
		goto fail;
	/* The wallet strips the witness of the inputs it does not own. */
	stx = bitcoin_tx_from_hex(tmpctx, signed_hex, strlen(signed_hex));
	if (!stx)
		goto fail;
	for (size_t i = 0; i < nin; i++)
		bitcoin_tx_input_copy_witness(stx, i, tx, i);
	/* NON-CUSTODY GUARD: what the state pays, and nothing else, in
	 * outputs 0 .. m-1. */
	for (size_t i = 0; i < tal_count(outs); i++) {
		const struct wally_tx_output *got = &stx->wtx->outputs[i];
		struct amount_asset a = wally_tx_output_get_amount(got);

		if (!memeq(got->script, got->script_len, outs[i].spk,
			   tal_bytelen(outs[i].spk))
		    || !amount_asset_is(&a, outs[i].asset ? outs[i].asset
					: k->asset)
		    || a.value != outs[i].amount.satoshis) { /* Raw: compare */
			fprintf(stderr, "speculad: REFUSING -- output %zu is not"
				" the state's\n", i);
			goto fail;
		}
	}
	if (stx->wtx->inputs[nin].witness
	    && stx->wtx->inputs[nin].witness->num_items > 0)
		st->staged_tx_weight = bitcoin_tx_weight(stx);
	bitcoin_txid(stx, &st->staged_txid);
	st->have_staged_txid = true;
	raw = linearize_tx(tmpctx, stx);
	return tal_hexstr(ctx, raw, tal_bytelen(raw));

fail:
	spd_clear_staged(st);
	return NULL;
}

/* Feerate: from the base toward the ceiling as the deadline (the delay
 * after the stale state confirmed) nears, plus a step per replacement. */
static u32 sym_feerate(long elapsed, u32 window, u32 rung)
{
	double urgency;
	u64 fr;

	if (elapsed < 0)
		elapsed = 0;
	if (window && (u32)elapsed > window)
		elapsed = window;
	urgency = window ? (double)elapsed / (double)window : 0;
	fr = (u64)g_fee_base_perkw
		+ (u64)(urgency * (double)(g_fee_max_perkw - g_fee_base_perkw))
		+ (u64)rung * (g_fee_base_perkw / 4 + 1);
	if (fr > g_fee_max_perkw)
		fr = g_fee_max_perkw;
	if (fr < FEERATE_FLOOR)
		fr = FEERATE_FLOOR;
	return (u32)fr;
}

/* Follow lane @lane's spends up to @tip: its cursor, if KO or a state
 * output stands on it unspent; else NULL. */
static struct sym_cursor *sym_walk(const struct spd_sym *s, u16 lane, long tip)
{
	struct sym_cursor *k = sym_cursor_get(s, lane);
	enum spd_txout_state fs;

	if (tip < 0)
		return NULL;
	if (!bitcoin_blkid_eq(&s->genesis, &chainparams->genesis_blockhash)) {
		sym_say(k, "its record is for another chain: ignored");
		return NULL;
	}
	fs = rpc_txout_state(tmpctx,
			     fmt_bitcoin_txid(tmpctx, &k->funding.txid),
			     k->funding.n);
	if (fs == SPD_TXOUT_UNKNOWN)
		return NULL;
	if (fs == SPD_TXOUT_UNSPENT) {
		if (k->scanned)
			sym_cursor_reset(k);
		return NULL;
	}
	if (!sym_scan(s, k, tip) || k->done || k->num == SYM_FUNDING_NUM)
		return NULL;
	/* Spent in a block this round's scan has not reached: the next
	 * round follows it. */
	if (rpc_txout_state(tmpctx, fmt_bitcoin_txid(tmpctx, &k->cur.txid),
			    k->cur.n) != SPD_TXOUT_UNSPENT)
		return NULL;
	return k;
}

/* The state every lane moves to: the newest stored state held whole, or
 * made whole by the signatures an update over any lane published. */
static const struct sym_state *sym_best_whole(const struct spd_sym *s)
{
	enum side opener = s->we_opened ? LOCAL : REMOTE;
	const struct sym_state *cands[] = { s->best, s->pending };
	const struct sym_state *best = NULL;
	const struct bip340sig *so, *sa;

	for (size_t c = 0; c < ARRAY_SIZE(cands); c++) {
		const struct sym_state *st = cands[c];

		if (!st)
			continue;
		if (!sym_state_signed(st, opener, &so, &sa)) {
			const struct sym_state *done = NULL;

			for (u16 l = 0; l <= tal_count(s->lanes) && !done; l++) {
				const struct sym_cursor *k = sym_cursor_get(s, l);

				if (k->has_sigs && k->num == st->num)
					done = sym_state_complete(tmpctx, &s->sc,
								  st, opener,
								  &k->sig_opener,
								  &k->sig_accepter);
			}
			if (!done)
				continue;
			st = done;
		}
		if (!best || st->num > best->num)
			best = st;
	}
	return best;
}

static void defend_sym_lane(const struct spd_sym *s, struct sym_cursor *k,
			    const struct sym_state *best, const char *tip_hash,
			    long tip, bool may_broadcast)
{
	const struct sym_state *st;
	const struct bip340sig *sig_op, *sig_acc;
	struct sym_tree tree;
	struct sym_state_out *outs;
	u8 **witness;
	u32 sequence, locktime = 0, feerate;
	bool update, with_clock = false;
	struct justice_state *js;
	const char **extra;
	char *hex, *res;

	update = best && best->num > k->num
		&& sym_state_signed(best, s->we_opened ? LOCAL : REMOTE,
				    &sig_op, &sig_acc);
	if (update) {
		u8 *prev_leaf, *prev_cb, *spk;
		struct sym_tree prev;

		if (k->num == -1) {
			sym_kickoff_tree(tmpctx, &s->sc, &prev);
			prev_leaf = prev.upd;
			prev_cb = sym_tree_control_block(tmpctx, &prev,
							 SYM_LEAF_UPD);
		} else
			sym_rebuild_state(tmpctx, &s->sc, k->num, &k->rest,
					  &spk, &prev_leaf, &prev_cb);
		sym_state_tree_of(tmpctx, &s->sc, best, &tree);
		witness = sym_update_witness(tmpctx, sig_op, sig_acc, &tree,
					     prev_leaf, prev_cb);
		outs = tal_arrz(tmpctx, struct sym_state_out, 1);
		outs[0].amount = k->cur_sats;
		outs[0].spk = sym_tree_spk(outs, &tree);
		sequence = SYM_SEQUENCE;
		/* The settle clock: UPD wants the lock time floor. */
		if (s->sc.has_clock)
			locktime = SYM_CLOCK_LOCKTIME_FLOOR;
		sym_say(k, "%s %"PRId64" stands: replacing it by state %"PRId64
			"%s", k->num == -1 ? "KO" : "state", k->num, best->num,
			best != s->best ? ", whose signatures an update on"
			" chain published" : "");
	} else {
		u8 *spk;

		/* A channel of several assets settles every lane in one
		 * transaction: that is its node's to do. */
		if (s->lanes) {
			sym_say(k, "lane %u stands at state %"PRId64": its node"
				" settles every lane at once", k->lane, k->num);
			return;
		}
		st = sym_stored(s, k->num);
		if (!st) {
			sym_say(k, "state %"PRId64" stands and its settlement is"
				" not stored here: its holder settles it",
				k->num);
			return;
		}
		sym_state_tree_of(tmpctx, &s->sc, st, &tree);
		spk = sym_tree_spk(tmpctx, &tree);
		if (!memeq(spk, tal_bytelen(spk), k->cur_spk,
			   tal_bytelen(k->cur_spk))) {
			sym_say(k, "state %"PRId64" stands with another"
				" settlement than the one stored", k->num);
			return;
		}
		/* The settle clock: the state output keeps the marker at
		 * output 0, and the clock beside it may be spent once the
		 * delay since the kickoff has passed. */
		if (s->sc.has_clock) {
			size_t m = tal_count(st->outs);

			if (!k->clock_known) {
				sym_say(k, "state %"PRId64" stands, and no"
					" kickoff made its clock", k->num);
				return;
			}
			if (tip + 1 < (long)k->clock_height + s->delay) {
				sym_say(k, "state %"PRId64" stands: settling it"
					" with the clock at height %u", k->num,
					k->clock_height + s->delay);
				return;
			}
			outs = tal_arrz(tmpctx, struct sym_state_out, 1 + m);
			outs[0].amount = k->cur_sats;
			outs[0].spk = k->cur_spk;
			outs[0].asset = (u8 *)s->marker;
			for (size_t i = 0; i < m; i++) {
				outs[1 + i] = st->outs[i];
				outs[1 + i].asset = (u8 *)s->asset;
			}
			witness = sym_settle_witness(tmpctx, &tree);
			sequence = SYM_SEQUENCE;
			with_clock = true;
		} else if (tip + 1 < (long)k->cur_height + s->delay) {
			/* CSV: the settle may be mined at cur_height + delay. */
			sym_say(k, "state %"PRId64" stands: settling it at height"
				" %u", k->num, k->cur_height + s->delay);
			return;
		} else {
			witness = sym_settle_witness(tmpctx, &tree);
			outs = st->outs;
			sequence = s->delay;
		}
	}
	if (!may_broadcast)
		return;

	js = spd_get_state(tal_fmt(tmpctx, "sym:%"PRIu64":%s:%u:%s", s->dbid,
				   fmt_bitcoin_txid(tmpctx, &k->cur.txid),
				   k->cur.n, update ? "update" : "settle"));
	js->seen_in_pass = true;
	if (js->confirmed) {
		spd_reconcile_one(js, true);
		spd_rebuild_active_depths();
	}
	if (k->bcast_tip == tip && spd_is_replacing(js)
	    && asset_rate(js->fee_asset_hex) > 0)
		return;
	/* The deadline: the delay after the state stood, or with the settle
	 * clock after the kickoff. */
	feerate = update
		? sym_feerate(tip - (s->sc.has_clock ? k->clock_height
				     : k->cur_height) + 1, s->delay,
			      js->confirmed ? 0 : js->rung)
		: sym_feerate(0, 0, js->confirmed ? 0 : js->rung);
	hex = sym_fund(tmpctx, s, k, js, witness, sequence, locktime,
		       with_clock, outs, feerate);
	if (!hex)
		return;
	extra = tal_arr(tmpctx, const char *, 1);
	extra[0] = hex;
	res = run_cli(tmpctx, "sendrawtransaction", extra);
	if (!res) {
		fprintf(stderr, "speculad: %s: sendrawtransaction rejected\n",
			js->key);
		spd_on_broadcast_failure(js, tip_hash, NULL);
		return;
	}
	k->bcast_tip = tip;
	spd_on_broadcast_success(js, trim(res), tip_hash, NULL);
	fprintf(stderr, "speculad: sym dbid=%"PRIu64": broadcast %s over %s"
		" %"PRId64" -> txid %s (rung %u, ~%u reference atoms/kw, fee %"
		PRIu64" atoms of asset %s)\n", s->dbid,
		update ? tal_fmt(tmpctx, "the update to state %"PRId64,
				 best->num) : "the settlement",
		k->num == -1 ? "KO" : "state", k->num, js->broadcast_txid,
		js->rung, feerate,
		js->fee_paid.satoshis, /* Raw: an atom count */
		js->fee_asset_hex);
}

/* Every lane of the channel: a channel of one asset has lane 0 alone.  All
 * are followed before any is defended: an update over one may make whole
 * the state every lane moves to. */
static void defend_sym(const struct spd_sym *s, const char *tip_hash,
		       long tip, bool may_broadcast)
{
	struct sym_cursor **ks = tal_arr(tmpctx, struct sym_cursor *,
					 tal_count(s->lanes) + 1);
	const struct sym_state *best;

	for (u16 l = 0; l <= tal_count(s->lanes); l++)
		ks[l] = sym_walk(s, l, tip);
	best = sym_best_whole(s);
	for (u16 l = 0; l <= tal_count(s->lanes); l++)
		if (ks[l])
			defend_sym_lane(s, ks[l], best, tip_hash, tip,
					may_broadcast);
}

static void spd_defend_channels(struct watched_channel **chans,
				const char *tip_hash, long tip_height,
				bool may_broadcast)
{
	for (size_t i = 0; i < tal_count(g_states); i++)
		g_states[i]->seen_in_pass = false;

	for (size_t i = 0; i < tal_count(chans); i++) {
		struct watched_channel *c = chans[i];

		/* A symmetric channel: nothing to punish, an old state
		 * to replace and the latest to settle. */
		if (c->sym) {
			defend_sym(c->sym, tip_hash, tip_height, may_broadcast);
			continue;
		}

		/* Phase G (Task 1): honest-close sweeps.  A confirmed
		 * commitment is exactly one of honest-or-revoked, so this
		 * and the justice loop below never collide (defend_sweep
		 * skips a commitment that is a revoked locator). */
		defend_honest_close(c, tip_hash, tip_height, may_broadcast);

		/* A revoked commitment can only be on chain once the
		 * funding output is spent: while it is unspent there
		 * is no breach to look for, and the round costs one
		 * call per channel, not one per revoked state. */
		if (!outpoint_is_zero(&c->funding)
		    && rpc_txout_state(tmpctx,
				       fmt_bitcoin_txid(tmpctx,
							&c->funding.txid),
				       c->funding.n) == SPD_TXOUT_UNSPENT)
			continue;

		for (size_t j = 0; j < tal_count(c->revoked); j++) {
			struct revoked_commit *rc = c->revoked[j];
			long confs = rpc_tx_confirmations(tmpctx,
							  rc->locator);

			if (confs < 1)
				continue;	/* not (yet) on-chain */
			load_justice(rc);

			/* BREACH: a revoked commitment is confirmed.
			 * justice/ never holds the CURRENT state, so any
			 * confirmed locator here is provably a cheat. */
			rc->confirmations = confs;
			fprintf(stderr, "speculad: BREACH dbid=%"PRIu64
				" commit=%s confs=%ld -> defending "
				"%zu justice blob(s)%s\n",
				c->dbid, rc->locator, confs,
				tal_count(rc->blobs),
				may_broadcast ? "" : " (no lease: de-dup only)");
			/* One funded justice tx for every output still
			 * unspent, (re-)broadcast with RBF escalation;
			 * outputs already spent drop out (de-dup).
			 * defend_breach is safe without the lease (it
			 * only reads the UTXO set then). */
			defend_breach(rc, confs, tip_hash, may_broadcast,
				      c->remote_to_self_delay);
		}
	}

	/* Clear parent_evicted on any state no longer active on disk/chain so
	 * a resolved or removed channel can never starve new breaches. */
	if (may_broadcast) {
		for (size_t i = 0; i < tal_count(g_states); i++)
			if (g_states[i]->parent_evicted
			    && !g_states[i]->seen_in_pass) {
				g_states[i]->parent_evicted = false;
				g_states[i]->evicted_by = NULL;
				g_states[i]->evicted_defer_rounds = 0;
			}
	}
}

/* ---- Sole-broadcaster lease (heartbeat, not a static lockfile) ------------ *
 * A standby speculad refuses to broadcast while a peer's heartbeat is fresh, so
 * two instances never double-RBF one fee input.  Heartbeat = atomically rewrite
 * <leasefile> with our pid each loop (bumping its mtime); a peer treats the
 * lease as free only once mtime is older than stale_secs, then takes over.
 * (Production: a fenced lease / quorum lock service; this file lease is the
 * single-box default.) */
static bool acquire_or_refresh_lease(const char *leasefile, unsigned stale_secs)
{
	struct stat st;
	char *tmp, *body;
	int fd;

	if (stat(leasefile, &st) == 0) {
		time_t now = time(NULL);
		char *owner = grab_file_str(tmpctx, leasefile);
		pid_t opid = owner ? (pid_t)atol(owner) : 0;

		if (opid != getpid() && (now - st.st_mtime) < (time_t)stale_secs)
			return false;	/* someone else holds a fresh lease */
	}

	tmp = tal_fmt(tmpctx, "%s.tmp.%d", leasefile, (int)getpid());
	body = tal_fmt(tmpctx, "%d\n", (int)getpid());
	fd = open(tmp, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	if (fd < 0)
		return false;
	if (!write_all(fd, body, strlen(body))) {
		close_noerr(fd);
		unlink_noerr(tmp);
		return false;
	}
	if (close(fd) != 0) {
		unlink_noerr(tmp);
		return false;
	}
	if (rename(tmp, leasefile) != 0) {
		unlink_noerr(tmp);
		return false;
	}
	return true;
}

static void usage_and_exit(const char *argv0)
{
	fprintf(stderr,
		"usage: %s --netdir=DIR [--network=NET] [--poll-interval=SECS]\n"
		"          [--lease-file=PATH] [--lease-stale=SECS]\n"
		"          [--fee-wallet=NAME] [--fee-base-perkw=N] [--fee-max-perkw=N]\n"
		"          [--assumed-csv=BLOCKS]\n"
		"          --cli=elements-cli [--cli=-datadir=/path] [--cli=...] ...\n"
		"\n"
		"speculad watches the Phase-B watchtower store under\n"
		"DIR/watchtower/<dbid>/ and, on a revoked commitment confirming,\n"
		"broadcasts the pre-signed justice blob(s) via the given CLI.\n"
		"Repeat --cli to build the full elements-cli invocation (path +\n"
		"connection flags).\n"
		"\n"
		"--fee-wallet names the box-owned node wallet holding fee UTXOs\n"
		"(bech32/p2wpkh) that speculad appends to SINGLE|ACP justice blobs\n"
		"(+ change + explicit fee output) and RBFs; the fee is paid in the\n"
		"channel asset when the node accepts it and the wallet holds it, else\n"
		"in the accepted asset whose largest coin covers the most fees,\n"
		"converted at the node's exchange rate for it.\n"
		"--fee-base-perkw and --fee-max-perkw are in reference atoms.\n"
		"Requires the node to run with txindex=1 (breach + confirmation\n"
		"detection use getrawtransaction).  Without --fee-wallet the zero-fee\n"
		"blob is broadcast as-is (below the relay minimum, so refused).\n",
		argv0);
	exit(2);
}

int main(int argc, char *argv[])
{
	const char *netdir = NULL;
	const char *network = "sequentia-testnet";
	const char *leasefile = NULL;
	unsigned poll_interval = 15;
	unsigned lease_stale = 60;
	char *last_tip = NULL;
	const tal_t *top;

	common_setup(argv[0]);
	top = tal(NULL, char);
	g_cli_base = tal_arr(top, const char *, 0);
	g_state_ctx = top;
	g_states = tal_arr(top, struct justice_state *, 0);
	g_confirmed_archive = tal_arr(top, struct justice_state *, 0);
	g_sym_cursors = tal_arr(top, struct sym_cursor *, 0);

	for (int i = 1; i < argc; i++) {
		if (strstarts(argv[i], "--netdir="))
			netdir = argv[i] + strlen("--netdir=");
		else if (strstarts(argv[i], "--network="))
			network = argv[i] + strlen("--network=");
		else if (strstarts(argv[i], "--lease-file="))
			leasefile = argv[i] + strlen("--lease-file=");
		else if (strstarts(argv[i], "--poll-interval="))
			poll_interval = atoi(argv[i] + strlen("--poll-interval="));
		else if (strstarts(argv[i], "--lease-stale="))
			lease_stale = atoi(argv[i] + strlen("--lease-stale="));
		else if (strstarts(argv[i], "--fee-wallet="))
			g_fee_wallet = tal_strdup(top,
					argv[i] + strlen("--fee-wallet="));
		else if (strstarts(argv[i], "--fee-base-perkw="))
			g_fee_base_perkw = atoi(argv[i]
					+ strlen("--fee-base-perkw="));
		else if (strstarts(argv[i], "--fee-max-perkw="))
			g_fee_max_perkw = atoi(argv[i]
					+ strlen("--fee-max-perkw="));
		else if (strstarts(argv[i], "--assumed-csv="))
			g_assumed_csv = atoi(argv[i] + strlen("--assumed-csv="));
		else if (strstarts(argv[i], "--cli="))
			tal_arr_expand(&g_cli_base,
				       tal_strdup(top, argv[i] + strlen("--cli=")));
		else
			usage_and_exit(argv[0]);
	}

	if (!netdir)
		usage_and_exit(argv[0]);
	if (g_fee_max_perkw < FEERATE_FLOOR)
		errx(2, "speculad: --fee-max-perkw (%u) must be >= relay floor (%u)",
		     g_fee_max_perkw, FEERATE_FLOOR);
	if (g_fee_base_perkw > g_fee_max_perkw)
		errx(2, "speculad: --fee-base-perkw (%u) must be <= --fee-max-perkw (%u)",
		     g_fee_base_perkw, g_fee_max_perkw);
	if (tal_count(g_cli_base) == 0)
		tal_arr_expand(&g_cli_base, "elements-cli");
	if (!leasefile)
		leasefile = tal_fmt(top, "%s/watchtower/speculad.lease", netdir);

	/* Fee-wallet CLI = base + -rpcwallet=<name>, so the fee-input coin
	 * selection / signing targets the dedicated fee wallet only. */
	if (g_fee_wallet) {
		g_fee_cli_base = tal_arr(top, const char *, 0);
		for (size_t i = 0; i < tal_count(g_cli_base); i++)
			tal_arr_expand(&g_fee_cli_base, g_cli_base[i]);
		tal_arr_expand(&g_fee_cli_base,
			       tal_fmt(top, "-rpcwallet=%s", g_fee_wallet));
	}

	chainparams = chainparams_for_network(network);
	if (!chainparams)
		errx(1, "speculad: unknown --network=%s (known: %s)",
		     network, chainparams_get_network_names(tmpctx));

	signal(SIGINT, handle_sig);
	signal(SIGTERM, handle_sig);
	signal(SIGPIPE, SIG_IGN);

	fprintf(stderr, "speculad: watching %s/watchtower (network %s), "
		"poll %us, lease %s, fee-wallet %s\n", netdir, network,
		poll_interval, leasefile, g_fee_wallet ? g_fee_wallet : "(none)");

	while (!g_stop) {
		char *tip;
		long tip_height;
		bool may_broadcast, reorg_or_new;
		struct watched_channel **chans;

		clean_tmpctx();

		/* Reorg / new-tip detection: a best-block-hash change resets the
		 * depth clock; we re-poll every revoked txid regardless, so a
		 * reorg that surfaces a DIFFERENT revoked commitment is handled
		 * by matching that commitment's own justice dir. */
		tip = rpc_getbestblockhash(tmpctx);
		reorg_or_new = (!last_tip || !tip || !streq(last_tip, tip));
		if (reorg_or_new && tip) {
			tal_free(last_tip);
			last_tip = tal_strdup(top, tip);
		}

		/* Chain tip height (once per round) for the CLTV maturity gate on
		 * kind-4/kind-6-timeout honest-close sweeps.  -1 on RPC failure ->
		 * defend_sweep skips the pre-check and lets the mempool enforce
		 * nLocktime. */
		tip_height = rpc_getblockcount(tmpctx);
		g_current_tip_height = tip_height;

		/* Sole-broadcaster gate (failover via heartbeat staleness). */
		may_broadcast = acquire_or_refresh_lease(leasefile, lease_stale);

		/* The fee whitelist, for fees paid in a channel asset. */
		refresh_rates();

		/* Reconcile tracked reservations against mempool/chain state
		 * (only when the node answered getbestblockhash). */
		if (tip)
			spd_reconcile_states(reorg_or_new);

		chans = load_channels(tmpctx, netdir);
		for (int pass = 0;
		     pass < (tip ? SPD_MAX_UNCONF_DESCENDANTS + 2 : 1);
		     pass++) {
			g_deferred_unfunded = false;
			g_pass_progress = false;
			spd_defend_channels(chans, tip, tip_height,
					    may_broadcast);
			if (!g_pass_progress
			    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
				break;
		}
		if (may_broadcast)
			spd_end_round_eviction_budget();

		if (g_stop)
			break;
		sleep(poll_interval);
	}

	fprintf(stderr, "speculad: shutting down\n");
	tal_free(top);
	common_shutdown();
	return 0;
}
