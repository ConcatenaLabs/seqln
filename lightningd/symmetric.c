#include "config.h"
#include <bitcoin/psbt.h>
#include <bitcoin/script.h>
#include <ccan/array_size/array_size.h>
#include <ccan/asort/asort.h>
#include <ccan/mem/mem.h>
#include <ccan/tal/str/str.h>
#include <common/amount.h>
#include <common/bip32.h>
#include <common/memleak.h>
#include <common/timeout.h>
#include <db/exec.h>
#include <hsmd/hsm_utxo.h>
#include <hsmd/hsmd_wiregen.h>
#include <lightningd/chaintopology.h>
#include <lightningd/channel.h>
#include <lightningd/hsm_control.h>
#include <lightningd/lightningd.h>
#include <lightningd/peer_control.h>
#include <lightningd/sym_clock.h>
#include <lightningd/symmetric.h>
#include <lightningd/watchtower_store.h>
#include <wallet/wallet.h>
#include <wally_psbt.h>

/* Blocks for the kickoff, the update, the settlement and a claim to
 * confirm, beside the delays (sym_htlc_margin). */
#define SYM_SLACK 12

u16 sym_channel_delay(const struct channel *channel)
{
	u16 ours = channel->our_config.to_self_delay;
	u16 theirs = channel->channel_info.their_config.to_self_delay;
	return ours > theirs ? ours : theirs;
}

void sym_channel_from(const struct channel *channel, struct sym_channel *sc)
{
	const struct pubkey *ours = &channel->local_basepoints.delayed_payment;
	const struct pubkey *theirs = &channel->channel_info.theirbase.delayed_payment;

	sym_channel_init(sc, &chainparams->genesis_blockhash, &channel->funding,
			 channel->opener == LOCAL ? ours : theirs,
			 channel->opener == LOCAL ? theirs : ours,
			 channel->channel_asset, sym_channel_delay(channel));
	/* The settle clock (lightningd/sym_clock.h): its marker, the funding
	 * output and the capacity. */
	if (channel->sym_clock) {
		u8 marker[32];

		sym_marker_id(&channel->sym_clock->issuer, marker);
		sym_channel_set_clock(sc, marker,
				      bitcoin_redeem_2of2(tmpctx,
							  &channel->local_funding_pubkey,
							  &channel->channel_info.remote_fundingkey),
				      channel->funding_sats);
	}
}

u32 sym_htlc_margin(const struct channel *channel)
{
	/* The settle clock runs the delay once, from the kickoff: a late
	 * update cannot restart it. */
	if (channel->sym_clock)
		return (u32)sym_channel_delay(channel) + SYM_SLACK;
	return 2 * (u32)sym_channel_delay(channel) + SYM_SLACK;
}

/* The database, and the watchtower store when the node keeps one: both
 * before channeld goes on, so a keyless watcher always holds the best state
 * this node holds. */
static void sym_save(struct channel *channel)
{
	struct lightningd *ld = channel->peer->ld;

	wallet_sym_save(ld->wallet, channel);
	if (wt_store_enabled(ld) && !wt_store_put_sym(ld, channel))
		log_broken(channel->log, "watchtower: failed storing the"
			   " symmetric channel's record");
}

void sym_record_opened(struct channel *channel,
		       const struct bitcoin_signature *kickoff_sig,
		       struct sym_state *local,
		       struct sym_state *remote_pending)
{
	tal_free(channel->sym_kickoff_sig);
	channel->sym_kickoff_sig = tal_dup(channel, struct bitcoin_signature,
					   kickoff_sig);
	tal_free(channel->sym_local);
	channel->sym_local = tal_steal(channel, local);
	tal_free(channel->sym_remote_pending);
	channel->sym_remote_pending = tal_steal(channel, remote_pending);
	sym_save(channel);
}

void sym_record_sent(struct channel *channel,
		     struct sym_state *remote_pending)
{
	tal_free(channel->sym_remote_pending);
	channel->sym_remote_pending = tal_steal(channel, remote_pending);
	sym_save(channel);
}

void sym_record_local(struct channel *channel, struct sym_state *local)
{
	tal_free(channel->sym_local);
	channel->sym_local = tal_steal(channel, local);
	sym_save(channel);
}

void sym_record_revoked(struct channel *channel, struct sym_state *remote)
{
	tal_free(channel->sym_remote);
	channel->sym_remote = tal_steal(channel, remote);
	/* The pending one is now this one, whole. */
	if (channel->sym_remote_pending
	    && channel->sym_remote_pending->num == channel->sym_remote->num)
		channel->sym_remote_pending = tal_free(channel->sym_remote_pending);
	sym_save(channel);
}

const struct sym_state *sym_best_state(const struct channel *channel)
{
	const struct sym_state *best = NULL;
	const struct sym_state *cands[] = { channel->sym_local,
					    channel->sym_remote };

	for (size_t i = 0; i < ARRAY_SIZE(cands); i++) {
		const struct sym_state *st = cands[i];
		if (!st || !st->has_sig[LOCAL] || !st->has_sig[REMOTE])
			continue;
		if (!best || st->num > best->num)
			best = st;
	}
	return best;
}

bool sym_is_kickoff(const struct channel *channel, const struct bitcoin_tx *tx)
{
	struct sym_channel sc;
	struct sym_tree ko;
	u8 *spk;

	if (tx->wtx->num_outputs < 1)
		return false;
	sym_channel_from(channel, &sc);
	sym_kickoff_tree(tmpctx, &sc, &ko);
	spk = sym_tree_spk(tmpctx, &ko);
	return memeq(tx->wtx->outputs[0].script, tx->wtx->outputs[0].script_len,
		     spk, tal_bytelen(spk));
}

struct sym_build_req;

/*~ A spend whose input 0 needs nothing from hsmd: the kickoff (both funding
 * signatures, from the open), an update (both update signatures), a settle
 * (no signature at all).  Only the fee coins are signed, by hsmd, as an
 * HTLC transaction's are. */
struct sym_spend {
	struct channel *channel;
	struct bitcoin_outpoint out;
	struct amount_sat out_sats;
	u8 *spent_spk;
	u8 **witness;
	struct sym_state_out *outs;
	/* A channel of several assets (lightningd/sym_lanes.h): input 0's
	 * asset (NULL: the channel's), and the inputs after it, each of the
	 * same script and with the same witness. */
	u8 *in_asset;
	struct sym_spend_in *extra;
	u32 sequence, locktime, minblock, deadline_block;
	/* What the last broadcast paid, in its fee asset, and the wallet
	 * coins it spent (which it reserved, and may spend again). */
	struct amount_sat fee;
	u8 fee_asset[33];
	struct bitcoin_outpoint *coins;
	u64 *coin_reserve_gens;
	u32 *coin_reserve_blocks;
	/* Superseded RBF fee coins kept reserved until the output is spent */
	struct bitcoin_outpoint *superseded_coins;
	u64 *superseded_reserve_gens;
	u32 *superseded_reserve_blocks;
	/* The output is spent on chain, by this spend or another. */
	bool spent;
	/* True once owned by broadcast_tx() */
	bool broadcasting;
	/* True if proposed by onchaind (cancelled on reorg/onchaind reset) */
	bool from_onchaind;
	/* Active async signing request, if any */
	struct sym_build_req *in_flight_req;
};

static struct sym_spend **sym_spends;

static void sym_release_coins(struct sym_spend *ss);

static void destroy_sym_spend(struct sym_spend *ss)
{
	sym_release_coins(ss);
	for (size_t i = 0; i < tal_count(sym_spends); i++) {
		if (sym_spends[i] == ss) {
			tal_arr_remove(&sym_spends, i);
			return;
		}
	}
}

/* The output @ss spends is spent: if not by @ss, its fee coins are free
 * again (a spend that lost a race must not keep them from the next). */
static void sym_unreserve(const struct sym_spend *ss,
			  const struct bitcoin_outpoint *op,
			  u64 reserve_gen,
			  u32 reserve_blocks)
{
	struct lightningd *ld = ss->channel->peer->ld;
	struct utxo *u = wallet_utxo_get(tmpctx, ld->wallet, op);

	if (reserve_blocks == 0)
		return;
	if (u && !u->spendheight && u->status == OUTPUT_STATE_RESERVED
	    && wallet_utxo_reserve_gen(ld->wallet, op) == reserve_gen)
		wallet_unreserve_utxo(ld->wallet, u,
				      get_block_height(ld->topology),
				      reserve_blocks);
}

static void sym_release_coins(struct sym_spend *ss)
{
	struct lightningd *ld = ss->channel->peer->ld;
	bool outer_tx;

	if (tal_count(ss->coins) == 0 && tal_count(ss->superseded_coins) == 0)
		return;

	if (ld->wallet && ld->wallet->db) {
		outer_tx = db_in_transaction(ld->wallet->db);
		if (!outer_tx)
			db_begin_transaction(ld->wallet->db);
		for (size_t i = 0; i < tal_count(ss->coins); i++) {
			if (ss->coin_reserve_gens && ss->coin_reserve_blocks)
				sym_unreserve(ss, &ss->coins[i],
					      ss->coin_reserve_gens[i],
					      ss->coin_reserve_blocks[i]);
		}
		for (size_t i = 0; i < tal_count(ss->superseded_coins); i++) {
			if (ss->superseded_reserve_gens
			    && ss->superseded_reserve_blocks)
				sym_unreserve(ss, &ss->superseded_coins[i],
					      ss->superseded_reserve_gens[i],
					      ss->superseded_reserve_blocks[i]);
		}
		if (!outer_tx)
			db_commit_transaction(ld->wallet->db);
	}
	ss->coins = tal_free(ss->coins);
	ss->coin_reserve_gens = tal_free(ss->coin_reserve_gens);
	ss->coin_reserve_blocks = tal_free(ss->coin_reserve_blocks);
	ss->superseded_coins = tal_free(ss->superseded_coins);
	ss->superseded_reserve_gens = tal_free(ss->superseded_reserve_gens);
	ss->superseded_reserve_blocks = tal_free(ss->superseded_reserve_blocks);
}

void sym_cancel_onchaind(struct channel *channel)
{
	for (size_t i = tal_count(sym_spends); i-- > 0; ) {
		struct sym_spend *ss = sym_spends[i];

		if (ss->channel != channel || !ss->from_onchaind || ss->spent)
			continue;
		ss->spent = true;
		tal_free(ss->in_flight_req);
		sym_release_coins(ss);
		if (!ss->broadcasting)
			tal_free(ss);
	}
}

static bool sym_seen_spent(const struct channel *channel,
			   const struct bitcoin_outpoint *out)
{
	for (size_t i = 0; i < tal_count(channel->sym_spent_seen); i++)
		if (bitcoin_outpoint_eq(&channel->sym_spent_seen[i], out))
			return true;
	return false;
}

static bool sym_spends_out(const struct sym_spend *ss,
			   const struct bitcoin_outpoint *out)
{
	if (bitcoin_outpoint_eq(&ss->out, out))
		return true;
	for (size_t i = 0; i < tal_count(ss->extra); i++)
		if (bitcoin_outpoint_eq(&ss->extra[i].out, out))
			return true;
	return false;
}

void sym_note_spent(struct channel *channel,
		    const struct bitcoin_outpoint *out)
{
	bool ours = false;

	for (size_t i = tal_count(sym_spends); i-- > 0; ) {
		struct sym_spend *ss = sym_spends[i];

		if (ss->channel == channel && sym_spends_out(ss, out)) {
			ours = true;
			if (!ss->spent) {
				ss->spent = true;
				tal_free(ss->in_flight_req);
				sym_release_coins(ss);
				if (!ss->broadcasting)
					tal_free(ss);
			}
		}
	}
	/* No spend of ours under way: onchaind, which hears of this spend
	 * after us, may yet propose one (over KO, say, when the peer's update
	 * spent it first), and it must not hold a fee coin forever. */
	if (!ours && channel_type_has(channel->type, OPT_SEQ_SYMMETRIC)
	    && !sym_seen_spent(channel, out)) {
		if (!channel->sym_spent_seen)
			channel->sym_spent_seen
				= tal_arr(channel, struct bitcoin_outpoint, 0);
		tal_arr_expand(&channel->sym_spent_seen, *out);
	}
}

static u8 *sym_wallet_spk(const tal_t *ctx, struct channel *channel)
{
	struct lightningd *ld = channel->peer->ld;
	struct pubkey key;

	if (ld->bip86_base)
		bip86_pubkey(ld, &key, channel->final_key_idx);
	else
		bip32_pubkey(ld, &key, channel->final_key_idx);
	return scriptpubkey_p2wpkh(ctx, &key);
}

static bool sym_own_coin(struct wallet *w,
			 const struct sym_spend *ss,
			 const struct bitcoin_outpoint *op)
{
	for (size_t i = 0; i < tal_count(ss->coins); i++) {
		if (bitcoin_outpoint_eq(&ss->coins[i], op))
			return ss->coin_reserve_gens
				&& wallet_utxo_reserve_gen(w, op)
				   == ss->coin_reserve_gens[i];
	}
	return false;
}

/* Spendable wallet coins of @asset: unreserved, or reserved by this very
 * spend's last broadcast. */
static struct utxo **sym_coins(const tal_t *ctx, const struct sym_spend *ss,
			       const u8 *asset, struct amount_sat *total)
{
	struct lightningd *ld = ss->channel->peer->ld;
	struct utxo **all = wallet_get_unspent_utxos(tmpctx, ld->wallet);
	struct utxo **coins = tal_arr(ctx, struct utxo *, 0);
	u32 height = get_block_height(ld->topology);

	*total = AMOUNT_SAT(0);
	for (size_t i = 0; i < tal_count(all); i++) {
		if (memcmp(all[i]->asset, asset, sizeof(all[i]->asset)) != 0)
			continue;
		if ((utxo_is_reserved(all[i], height)
		     && !sym_own_coin(ld->wallet, ss, &all[i]->outpoint))
		    || !all[i]->blockheight
		    || all[i]->close_info
		    || utxo_is_csv_locked(all[i], height)
		    || utxo_is_immature(chainparams, all[i], height))
			continue;
		if (!amount_sat_add(total, *total, all[i]->amount))
			continue;
		tal_arr_expand(&coins, tal_steal(coins, all[i]));
	}
	return coins;
}

static size_t sym_witness_weight(u8 **witness)
{
	size_t w = varint_size(tal_count(witness));
	for (size_t i = 0; i < tal_count(witness); i++)
		w += varint_size(tal_bytelen(witness[i]))
			+ tal_bytelen(witness[i]);
	return w;
}

static struct wally_psbt *sym_psbt_base(const tal_t *ctx,
					const struct sym_spend *ss)
{
	const u8 *asset = ss->channel->channel_asset;
	struct wally_psbt *psbt = create_psbt(ctx, 0, 0, ss->locktime);

	psbt_append_input(psbt, &ss->out, ss->sequence, NULL, NULL, NULL);
	psbt_input_set_wit_utxo_asset(psbt, 0, ss->spent_spk, ss->out_sats,
				      ss->in_asset ? ss->in_asset : asset);
	for (size_t i = 0; i < tal_count(ss->extra); i++) {
		psbt_append_input(psbt, &ss->extra[i].out,
				  ss->extra[i].sequence ? ss->extra[i].sequence
				  : ss->sequence, NULL, NULL, NULL);
		psbt_input_set_wit_utxo_asset(psbt, 1 + i,
					      ss->extra[i].spk
					      ? ss->extra[i].spk : ss->spent_spk,
					      ss->extra[i].amount,
					      ss->extra[i].asset);
	}
	for (size_t i = 0; i < tal_count(ss->outs); i++)
		psbt_append_output_asset(psbt, ss->outs[i].spk,
					 ss->outs[i].amount,
					 ss->outs[i].asset ? ss->outs[i].asset
					 : asset);
	return psbt;
}

static size_t sym_weight(const struct sym_spend *ss, struct utxo **coins,
			 const u8 *change_spk)
{
	struct wally_psbt *psbt = sym_psbt_base(tmpctx, ss);
	struct bitcoin_tx *tx;
	size_t weight;
	u8 dummy[33];

	memset(dummy, 1, sizeof(dummy));
	for (size_t i = 0; i < tal_count(coins); i++)
		psbt_append_input(psbt, &coins[i]->outpoint, 0, NULL, NULL, NULL);
	psbt_append_output_asset(psbt, change_spk, ss->out_sats, dummy);
	psbt_append_output_asset(psbt, NULL, ss->out_sats, dummy);
	tx = bitcoin_tx_with_psbt(tmpctx, psbt);
	weight = bitcoin_tx_weight(tx) + sym_witness_weight(ss->witness);
	for (size_t i = 0; i < tal_count(ss->extra); i++)
		weight += sym_witness_weight(ss->extra[i].witness
					     ? ss->extra[i].witness
					     : ss->witness);
	for (size_t i = 0; i < tal_count(coins); i++)
		weight += 1 + bitcoin_tx_input_witness_weight(coins[i]->utxotype);
	return weight;
}

static int cmp_coin_desc(struct utxo *const *a, struct utxo *const *b,
			 void *unused)
{
	if (amount_sat_greater((*a)->amount, (*b)->amount))
		return -1;
	if (amount_sat_less((*a)->amount, (*b)->amount))
		return 1;
	return 0;
}

static void sym_renew_coin_list(struct lightningd *ld,
				struct bitcoin_outpoint *coins,
				u64 *reserve_gens,
				u32 *reserve_blocks,
				u32 height,
				u32 target_til)
{
	if (!reserve_gens || !reserve_blocks)
		return;

	for (size_t i = 0; i < tal_count(coins); i++) {
		struct utxo *u = wallet_utxo_get(tmpctx, ld->wallet, &coins[i]);
		if (!u || u->spendheight || u->status == OUTPUT_STATE_SPENT)
			continue;
		if (!utxo_is_reserved(u, height)) {
			u32 added = target_til - height;
			if (wallet_reserve_utxo(ld->wallet, u, height, added)) {
				reserve_gens[i] =
					wallet_utxo_reserve_gen(ld->wallet,
								&coins[i]);
				reserve_blocks[i] = added;
			}
		} else if (wallet_utxo_reserve_gen(ld->wallet, &coins[i])
			   == reserve_gens[i]
			   && u->reserved_til < target_til) {
			u32 added = target_til - u->reserved_til;
			if (wallet_reserve_utxo(ld->wallet, u, height, added)) {
				u32 old_b = reserve_blocks[i];
				reserve_blocks[i]
					= (added > UINT32_MAX - old_b)
					? UINT32_MAX : old_b + added;
			}
		}
	}
}

static void sym_renew_coin_reservations(struct lightningd *ld,
					struct sym_spend *ss,
					u32 height)
{
	u32 target_til = (ss->minblock > height ? ss->minblock : height) + 72;

	sym_renew_coin_list(ld, ss->coins, ss->coin_reserve_gens,
			    ss->coin_reserve_blocks, height, target_til);
	sym_renew_coin_list(ld, ss->superseded_coins,
			    ss->superseded_reserve_gens,
			    ss->superseded_reserve_blocks, height, target_til);
}

static bool sym_coins_still_usable(struct wallet *w,
				   const struct sym_spend *ss,
				   u32 height)
{
	for (size_t i = 0; i < tal_count(ss->coins); i++) {
		struct utxo *u = wallet_utxo_get(tmpctx, w, &ss->coins[i]);
		if (!u || u->spendheight || u->status == OUTPUT_STATE_SPENT
		    || !u->blockheight || u->close_info
		    || utxo_is_csv_locked(u, height)
		    || utxo_is_immature(chainparams, u, height)
		    || u->status != OUTPUT_STATE_RESERVED
		    || !ss->coin_reserve_gens
		    || wallet_utxo_reserve_gen(w, &ss->coins[i])
		       != ss->coin_reserve_gens[i])
			return false;
	}
	return true;
}

struct sym_build_req {
	struct sym_spend *ss;
	/* Non-NULL for RBF refresh, NULL for initial spend */
	struct outgoing_tx *otx;
	struct amount_sat fee;
	u32 feerate;
	u8 fee_asset[33];
	struct bitcoin_outpoint *coins;
	u64 *reserve_gens;
	u32 *reserve_blocks;
	bool coins_committed;
};

static enum refresh_result sym_rebroadcast(struct channel *channel,
					   struct outgoing_tx *otx,
					   struct sym_spend *ss);
static void sym_retry(struct sym_spend *ss);

static void sym_schedule_retry(struct sym_spend *ss)
{
	struct lightningd *ld = ss->channel->peer->ld;

	if (ss->spent || ss->broadcasting)
		return;
	notleak(new_reltimer(ld->timers, ss, time_from_sec(10),
			     sym_retry, ss));
}

static void destroy_sym_build_req(struct sym_build_req *req)
{
	struct sym_spend *ss = req->ss;
	struct lightningd *ld = ss->channel->peer->ld;

	if (!req->coins_committed && tal_count(req->coins) > 0
	    && ld->wallet && ld->wallet->db) {
		bool outer_tx = db_in_transaction(ld->wallet->db);
		if (!outer_tx)
			db_begin_transaction(ld->wallet->db);
		for (size_t i = 0; i < tal_count(req->coins); i++) {
			if (req->reserve_blocks[i] > 0)
				sym_unreserve(ss, &req->coins[i],
					      req->reserve_gens[i],
					      req->reserve_blocks[i]);
		}
		if (!outer_tx)
			db_commit_transaction(ld->wallet->db);
	}
	if (ss && ss->in_flight_req == req)
		ss->in_flight_req = NULL;
}

static bool sym_req_coins_still_ours(struct wallet *w,
				     const struct sym_build_req *req,
				     u32 height)
{
	for (size_t i = 0; i < tal_count(req->coins); i++) {
		struct utxo *u = wallet_utxo_get(tmpctx, w, &req->coins[i]);
		if (!u || u->spendheight || u->status == OUTPUT_STATE_SPENT
		    || !u->blockheight || u->close_info
		    || utxo_is_csv_locked(u, height)
		    || utxo_is_immature(chainparams, u, height)
		    || !utxo_is_reserved(u, height)
		    || wallet_utxo_reserve_gen(w, &req->coins[i])
		       != req->reserve_gens[i])
			return false;
	}
	return true;
}

static void sym_mingle_signed(const u8 *msg, struct sym_build_req *req)
{
	struct sym_spend *ss = req->ss;
	struct channel *channel = ss->channel;
	struct lightningd *ld = channel->peer->ld;
	struct outgoing_tx *otx = req->otx;
	struct wally_psbt *psbt;
	struct bitcoin_tx *tx;
	u32 height = get_block_height(ld->topology);

	if (!fromwire_hsmd_sign_htlc_tx_mingle_reply(tmpctx, msg, &psbt))
		fatal("Reading sign_htlc_tx_mingle_reply: %s",
		      tal_hex(tmpctx, msg));

	if (ss->spent
	    || (otx && outgoing_tx_confirmed(ld->topology, otx))) {
		tal_free(req);
		if (!otx && ss->spent && !ss->broadcasting)
			tal_free(ss);
		return;
	}

	if (!sym_req_coins_still_ours(ld->wallet, req, height)) {
		log_debug(channel->log,
			  "symmetric spend of %s: fee coins changed while signing",
			  fmt_bitcoin_outpoint(tmpctx, &ss->out));
		tal_free(req);
		if (!otx)
			sym_schedule_retry(ss);
		return;
	}

	if (!psbt_finalize(psbt)) {
		log_broken(channel->log, "symmetric spend: cannot finalize %s",
			   fmt_wally_psbt(tmpctx, psbt));
		tal_free(req);
		if (!otx)
			sym_schedule_retry(ss);
		return;
	}

	tx = tal(tmpctx, struct bitcoin_tx);
	tx->chainparams = chainparams;
	memcpy(tx->output_asset, channel->channel_asset,
	       sizeof(tx->output_asset));
	tx->wtx = psbt_final_tx(tx, psbt);
	if (!tx->wtx) {
		tal_free(tx);
		tal_free(req);
		if (!otx)
			sym_schedule_retry(ss);
		return;
	}
	tx->psbt = tal_steal(tx, psbt);

	/* Transfer coin reservation ownership to ss, preserving any superseded
	 * fee coins from prior RBF versions so sym_release_coins releases them
	 * once the output is spent. */
	req->coins_committed = true;
	ss->fee = req->fee;
	memcpy(ss->fee_asset, req->fee_asset, sizeof(ss->fee_asset));
	{
		u32 *new_blocks = tal_arr(ss, u32, tal_count(req->coins));

		for (size_t i = 0; i < tal_count(req->coins); i++) {
			u32 b = req->reserve_blocks[i];
			for (size_t j = 0; j < tal_count(ss->coins); j++) {
				if (bitcoin_outpoint_eq(&ss->coins[j],
							&req->coins[i])
				    && ss->coin_reserve_gens
				    && ss->coin_reserve_blocks
				    && ss->coin_reserve_gens[j]
				       == req->reserve_gens[i]) {
					u32 old_b = ss->coin_reserve_blocks[j];
					b = (b > UINT32_MAX - old_b)
						? UINT32_MAX : b + old_b;
					break;
				}
			}
			new_blocks[i] = b;
		}
		for (size_t j = 0; j < tal_count(ss->coins); j++) {
			bool kept = false;
			for (size_t i = 0; i < tal_count(req->coins); i++) {
				if (bitcoin_outpoint_eq(&ss->coins[j],
							&req->coins[i])) {
					kept = true;
					break;
				}
			}
			if (!kept && ss->coin_reserve_gens
			    && ss->coin_reserve_blocks) {
				if (!ss->superseded_coins) {
					ss->superseded_coins
						= tal_arr(ss, struct bitcoin_outpoint, 0);
					ss->superseded_reserve_gens
						= tal_arr(ss, u64, 0);
					ss->superseded_reserve_blocks
						= tal_arr(ss, u32, 0);
				}
				tal_arr_expand(&ss->superseded_coins,
					       ss->coins[j]);
				tal_arr_expand(&ss->superseded_reserve_gens,
					       ss->coin_reserve_gens[j]);
				tal_arr_expand(&ss->superseded_reserve_blocks,
					       ss->coin_reserve_blocks[j]);
			}
		}
		tal_free(ss->coins);
		tal_free(ss->coin_reserve_gens);
		tal_free(ss->coin_reserve_blocks);
		ss->coins = tal_steal(ss, req->coins);
		ss->coin_reserve_gens = tal_steal(ss, req->reserve_gens);
		ss->coin_reserve_blocks = new_blocks;
	}
	log_debug(channel->log, "symmetric spend of %s: fee %s of asset %s at"
		  " %u/kw, %zu fee coin(s)",
		  fmt_bitcoin_outpoint(tmpctx, &ss->out),
		  fmt_amount_sat(tmpctx, ss->fee),
		  fmt_asset_id(tmpctx, ss->fee_asset),
		  req->feerate, tal_count(ss->coins));

	tal_free(req);
	if (!otx) {
		ss->broadcasting = true;
		broadcast_tx(channel, ld->topology, channel, take(tx), NULL,
			     false, ss->minblock, NULL, sym_rebroadcast,
			     take(ss));
	} else {
		outgoing_tx_replace(otx, take(tx));
	}
}

/* Build and asynchronously sign at @feerate (reference atoms per kw).
 * Reserves fee UTXOs before sending hsm_req().  The fee coin is in the
 * channel's asset if the node accepts it for fees and holds enough of it,
 * else in the accepted asset whose coins are worth the most to it. */
static void sym_build_start(struct sym_spend *ss,
			    struct outgoing_tx *otx,
			    u32 feerate, bool only_if_fee_higher)
{
	struct channel *channel = ss->channel;
	struct lightningd *ld = channel->peer->ld;
	const u8 *chan_asset = channel->channel_asset;
	u8 *change_spk = sym_wallet_spk(tmpctx, channel);
	struct utxo **coins = NULL;
	const u8 *fee_asset = NULL;
	struct amount_sat fee, change, sum = AMOUNT_SAT(0);
	struct wally_psbt *psbt;
	struct sym_build_req *req;
	u32 height, target_til;
	const u8 *msg;

	if (ss->spent || ss->in_flight_req)
		return;

	for (size_t i = 0; i < tal_count(ld->topology->asset_fee_rates) + 1; i++) {
		const u8 *asset;
		u64 rate;
		struct amount_sat total, need;
		struct utxo **c;

		if (i == 0) {
			asset = chan_asset;
			rate = topo_asset_fee_rate(ld->topology, chan_asset);
		} else {
			asset = ld->topology->asset_fee_rates[i-1].asset;
			rate = ld->topology->asset_fee_rates[i-1].scaled_value;
		}
		if (!rate)
			continue;
		c = sym_coins(tmpctx, ss, asset, &total);
		if (tal_count(c) == 0)
			continue;
		need = amount_tx_fee(feerate_in_asset(feerate, rate),
				     sym_weight(ss, c, change_spk));
		if (amount_sat_less(total, need))
			continue;
		if (i == 0) {
			coins = c;
			fee_asset = asset;
			break;
		}
		double worth = (double)total.satoshis * rate; /* Raw: ranking */
		double best = (double)sum.satoshis /* Raw: ranking */
			* topo_asset_fee_rate(ld->topology,
					      fee_asset ? fee_asset : asset);
		if (!fee_asset || worth > best) {
			coins = c;
			fee_asset = asset;
			sum = total;
		}
	}
	if (!fee_asset) {
		height = get_block_height(ld->topology);

		if (only_if_fee_higher
		    && tal_count(ss->coins) > 0
		    && sym_coins_still_usable(ld->wallet, ss, height))
			sym_renew_coin_reservations(ld, ss, height);
		log_unusual(channel->log, "symmetric spend of %s: no coin in an"
			    " asset this node accepts for fees covers it;"
			    " trying again",
			    fmt_bitcoin_outpoint(tmpctx, &ss->out));
		if (!otx)
			sym_schedule_retry(ss);
		return;
	}

	/* Fewest coins: largest first, until the fee is covered. */
	asort(coins, tal_count(coins), cmp_coin_desc, NULL);
	{
		u64 rate = topo_asset_fee_rate(ld->topology, fee_asset);
		struct utxo **use = tal_arr(tmpctx, struct utxo *, 0);

		sum = AMOUNT_SAT(0);
		for (size_t i = 0; i < tal_count(coins); i++) {
			tal_arr_expand(&use, coins[i]);
			if (!amount_sat_add(&sum, sum, coins[i]->amount)) {
				if (!otx)
					sym_schedule_retry(ss);
				return;
			}
			fee = amount_tx_fee(feerate_in_asset(feerate, rate),
					    sym_weight(ss, use, change_spk));
			if (amount_sat_greater_eq(sum, fee))
				break;
		}
		coins = use;
		if (!amount_sat_sub(&change, sum, fee)) {
			if (!otx)
				sym_schedule_retry(ss);
			return;
		}
		if (amount_sat_less(change, chainparams->dust_limit)) {
			fee = sum;
			change = AMOUNT_SAT(0);
		}
	}

	height = get_block_height(ld->topology);
	if (only_if_fee_higher
	    && memcmp(ss->fee_asset, fee_asset,
		      sizeof(ss->fee_asset)) == 0
	    && amount_sat_less_eq(fee, ss->fee)
	    && sym_coins_still_usable(ld->wallet, ss, height)) {
		sym_renew_coin_reservations(ld, ss, height);
		return;
	}

	psbt = sym_psbt_base(tmpctx, ss);
	psbt = psbt_using_utxos(tmpctx, ld->wallet, coins, 0,
				BITCOIN_TX_RBF_SEQUENCE, psbt);
	if (amount_sat_greater(change, AMOUNT_SAT(0)))
		psbt_append_output_asset(psbt, change_spk, change, fee_asset);
	psbt_append_output_asset(psbt, NULL, fee, fee_asset);

	tal_wally_start();
	/* Input 0, then each extra input at its index after it. */
	for (size_t in = 0; in <= tal_count(ss->extra); in++) {
		struct wally_tx_witness_stack *stack;
		u8 **wit = in && ss->extra[in - 1].witness
			? ss->extra[in - 1].witness : ss->witness;

		wally_tx_witness_stack_init_alloc(tal_count(wit), &stack);
		for (size_t i = 0; i < tal_count(wit); i++)
			wally_tx_witness_stack_add(stack, wit[i],
						   tal_bytelen(wit[i]));
		wally_psbt_input_set_final_witness(&psbt->inputs[in], stack);
		wally_tx_witness_stack_free(stack);
	}
	tal_wally_end(psbt);

	/* Reserve fee coins BEFORE sending async HSM request. */
	req = tal(ss, struct sym_build_req);
	req->ss = ss;
	req->otx = otx;
	req->fee = fee;
	req->feerate = feerate;
	memcpy(req->fee_asset, fee_asset, sizeof(req->fee_asset));
	req->coins = tal_arr(req, struct bitcoin_outpoint, 0);
	req->reserve_gens = tal_arr(req, u64, 0);
	req->reserve_blocks = tal_arr(req, u32, 0);
	req->coins_committed = false;
	tal_add_destructor(req, destroy_sym_build_req);

	target_til = (ss->minblock > height ? ss->minblock : height) + 72;
	for (size_t i = 0; i < tal_count(coins); i++) {
		bool owned = sym_own_coin(ld->wallet, ss, &coins[i]->outpoint);
		u32 added_blocks = 0;

		if (owned) {
			if (!utxo_is_reserved(coins[i], height)) {
				added_blocks = target_til - height;
				if (!wallet_reserve_utxo(ld->wallet, coins[i],
							 height,
							 added_blocks)) {
					tal_free(req);
					if (!otx)
						sym_schedule_retry(ss);
					return;
				}
			} else if (coins[i]->reserved_til < target_til) {
				added_blocks = target_til - coins[i]->reserved_til;
				if (!wallet_reserve_utxo(ld->wallet, coins[i],
							 height,
							 added_blocks)) {
					tal_free(req);
					if (!otx)
						sym_schedule_retry(ss);
					return;
				}
			}
		} else {
			added_blocks = target_til - height;
			if (!wallet_reserve_utxo(ld->wallet, coins[i], height,
						 added_blocks)) {
				tal_free(req);
				if (!otx)
					sym_schedule_retry(ss);
				return;
			}
		}
		tal_arr_expand(&req->coins, coins[i]->outpoint);
		tal_arr_expand(&req->reserve_gens,
			       wallet_utxo_reserve_gen(ld->wallet,
						       &coins[i]->outpoint));
		tal_arr_expand(&req->reserve_blocks, added_blocks);
	}

	ss->in_flight_req = req;

	/* The signer learns each fee coin's asset from the transaction that
	 * made it: without it, a coin that could be another lane's asset is
	 * refused. */
	wallet_psbt_add_prevtxs(ld->wallet, psbt, coins);
	msg = towire_hsmd_sign_htlc_tx_mingle(NULL, &channel->peer->id,
					      channel->dbid,
					      utxos_to_hsm_utxos(tmpctx, coins),
					      psbt);
	hsm_req(req, ld, take(msg), sym_mingle_signed, req);
}

static u32 sym_feerate(const struct sym_spend *ss)
{
	return feerate_for_target(ss->channel->peer->ld->topology,
				  ss->deadline_block);
}

/* Each block: rebuild at the deadline's feerate, and replace the one out
 * there if the new one pays more. */
static enum refresh_result sym_rebroadcast(struct channel *channel,
					   struct outgoing_tx *otx,
					   struct sym_spend *ss)
{
	struct lightningd *ld = channel->peer->ld;
	u32 height = get_block_height(ld->topology);
	bool coins_ok;

	if (ss->spent)
		return REFRESH_DELETE;
	coins_ok = (tal_count(ss->coins) == 0)
		|| sym_coins_still_usable(ld->wallet, ss, height);
	sym_build_start(ss, otx, sym_feerate(ss), true);
	if (ss->in_flight_req && (otx->sent_once || !coins_ok))
		return REFRESH_DEFER;
	return REFRESH_SEND;
}

static void sym_retry(struct sym_spend *ss)
{
	if (ss->spent) {
		tal_free(ss);
		return;
	}
	sym_build_start(ss, NULL, sym_feerate(ss), false);
}

void sym_spend_start(struct channel *channel,
		     const struct bitcoin_outpoint *out,
		     struct amount_sat amount, const u8 *spent_spk,
		     u8 **witness TAKES,
		     const struct sym_state_out *outs,
		     u32 sequence, u32 minblock, u32 deadline)
{
	sym_spend_start_lanes(channel, out, amount, NULL, NULL, spent_spk,
			      witness, outs, sequence, minblock, deadline);
}

void sym_spend_start_lanes(struct channel *channel,
			   const struct bitcoin_outpoint *out,
			   struct amount_sat amount, const u8 *asset,
			   const struct sym_spend_in *extra,
			   const u8 *spent_spk, u8 **witness TAKES,
			   const struct sym_state_out *outs,
			   u32 sequence, u32 minblock, u32 deadline)
{
	sym_spend_start_full(channel, out, amount, asset, extra, spent_spk,
			     witness, outs, sequence, 0, minblock, deadline);
}

static void sym_spend_start_internal(struct channel *channel,
				     const struct bitcoin_outpoint *out,
				     struct amount_sat amount, const u8 *asset,
				     const struct sym_spend_in *extra,
				     const u8 *spent_spk, u8 **witness TAKES,
				     const struct sym_state_out *outs,
				     u32 sequence, u32 locktime, u32 minblock,
				     u32 deadline, bool from_onchaind)
{
	struct sym_spend *ss;
	bool spent = sym_seen_spent(channel, out);

	for (size_t i = 0; i < tal_count(extra); i++)
		spent |= sym_seen_spent(channel, &extra[i].out);
	/* Already spent on chain: onchaind proposed it before it heard. */
	if (spent) {
		log_debug(channel->log, "symmetric spend of %s: already spent"
			  " on chain, not attempted",
			  fmt_bitcoin_outpoint(tmpctx, out));
		if (taken(witness))
			tal_free(witness);
		return;
	}
	/* A spend of ours of the same output still under way is superseded:
	 * onchaind proposes another over an output once it holds a newer
	 * state to move it to, and the two must not outbid each other. */
	for (size_t i = tal_count(sym_spends); i-- > 0; ) {
		struct sym_spend *old = sym_spends[i];
		bool same = sym_spends_out(old, out);

		for (size_t j = 0; j < tal_count(extra); j++)
			same |= sym_spends_out(old, &extra[j].out);
		if (old->channel != channel || old->spent || !same)
			continue;
		log_debug(channel->log, "symmetric spend of %s: superseded",
			  fmt_bitcoin_outpoint(tmpctx, &old->out));
		old->spent = true;
		tal_free(old->in_flight_req);
		sym_release_coins(old);
		if (!old->broadcasting)
			tal_free(old);
	}
	ss = talz(channel, struct sym_spend);
	ss->channel = channel;
	ss->out = *out;
	ss->out_sats = amount;
	ss->spent_spk = tal_dup_talarr(ss, u8, spent_spk);
	if (taken(witness))
		ss->witness = tal_steal(ss, witness);
	else {
		ss->witness = tal_arr(ss, u8 *, tal_count(witness));
		for (size_t i = 0; i < tal_count(witness); i++)
			ss->witness[i] = tal_dup_talarr(ss->witness, u8,
							witness[i]);
	}
	ss->outs = tal_arr(ss, struct sym_state_out, tal_count(outs));
	for (size_t i = 0; i < tal_count(outs); i++) {
		ss->outs[i].amount = outs[i].amount;
		ss->outs[i].spk = tal_dup_talarr(ss->outs, u8, outs[i].spk);
		ss->outs[i].asset = outs[i].asset
			? tal_dup_arr(ss->outs, u8, outs[i].asset, 33, 0)
			: NULL;
	}
	ss->in_asset = asset ? tal_dup_arr(ss, u8, asset, 33, 0) : NULL;
	ss->extra = tal_dup_talarr(ss, struct sym_spend_in, extra);
	for (size_t i = 0; i < tal_count(ss->extra); i++) {
		ss->extra[i].spk = tal_dup_talarr(ss->extra, u8, extra[i].spk);
		if (extra[i].witness) {
			ss->extra[i].witness = tal_arr(ss->extra, u8 *,
						       tal_count(extra[i].witness));
			for (size_t j = 0; j < tal_count(extra[i].witness); j++)
				ss->extra[i].witness[j]
					= tal_dup_talarr(ss->extra[i].witness,
							 u8, extra[i].witness[j]);
		}
	}
	ss->sequence = sequence;
	ss->locktime = locktime;
	ss->minblock = minblock;
	ss->deadline_block = deadline;
	ss->fee = AMOUNT_SAT(0);
	memset(ss->fee_asset, 0, sizeof(ss->fee_asset));
	ss->coins = NULL;
	ss->coin_reserve_gens = NULL;
	ss->spent = false;
	ss->from_onchaind = from_onchaind;
	if (!sym_spends)
		sym_spends = notleak(tal_arr(NULL, struct sym_spend *, 0));
	tal_arr_expand(&sym_spends, ss);
	tal_add_destructor(ss, destroy_sym_spend);
	sym_retry(ss);
}

void sym_spend_start_full(struct channel *channel,
			  const struct bitcoin_outpoint *out,
			  struct amount_sat amount, const u8 *asset,
			  const struct sym_spend_in *extra,
			  const u8 *spent_spk, u8 **witness TAKES,
			  const struct sym_state_out *outs,
			  u32 sequence, u32 locktime, u32 minblock,
			  u32 deadline)
{
	sym_spend_start_internal(channel, out, amount, asset, extra, spent_spk,
				 witness, outs, sequence, locktime, minblock,
				 deadline, false);
}

void sym_spend_start_onchaind(struct channel *channel,
			      const struct bitcoin_outpoint *out,
			      struct amount_sat amount, const u8 *asset,
			      const struct sym_spend_in *extra,
			      const u8 *spent_spk, u8 **witness TAKES,
			      const struct sym_state_out *outs,
			      u32 sequence, u32 locktime, u32 minblock,
			      u32 deadline)
{
	sym_spend_start_internal(channel, out, amount, asset, extra, spent_spk,
				 witness, outs, sequence, locktime, minblock,
				 deadline, true);
}

bool sym_broadcast_kickoff(struct lightningd *ld, struct channel *channel,
			   const char *cmd_id)
{
	struct sym_channel sc;
	struct sym_tree ko;
	struct sym_state_out *outs;
	const u8 *wscript;
	u8 **witness;

	if (!channel->sym_kickoff_sig || !sym_is_kickoff(channel,
							 channel->last_tx)) {
		log_broken(channel->log, "Symmetric channel without its"
			   " kickoff signatures: cannot close it unilaterally");
		return false;
	}
	sym_channel_from(channel, &sc);
	sym_kickoff_tree(tmpctx, &sc, &ko);
	wscript = bitcoin_redeem_2of2(tmpctx, &channel->local_funding_pubkey,
				      &channel->channel_info.remote_fundingkey);
	witness = bitcoin_witness_2of2(NULL, channel->sym_kickoff_sig,
				       &channel->last_sig,
				       &channel->local_funding_pubkey,
				       &channel->channel_info.remote_fundingkey);
	/* The settle clock (lightningd/sym_clock.h): the seed beside the
	 * funding, KO holding the marker and the clock the capacity. */
	if (sc.has_clock) {
		struct sym_spend_in *seed = tal_arr(tmpctx, struct sym_spend_in,
						    1);

		if (!sym_clock_seed_input(seed, channel, &seed[0])) {
			tal_free(witness);
			log_broken(channel->log, "Settle-clock channel whose"
				   " seed is not known: cannot close it"
				   " unilaterally");
			return false;
		}
		outs = tal_arrz(tmpctx, struct sym_state_out, 2);
		outs[0].amount = AMOUNT_SAT(1);
		outs[0].spk = sym_tree_spk(outs, &ko);
		outs[0].asset = tal_arr(outs, u8, 33);
		sym_clock_marker_asset(&sc, outs[0].asset);
		outs[1].amount = channel->funding_sats;
		outs[1].spk = sym_clock_spk(outs, &sc, NULL);
		log_info(channel->log, "Broadcasting the kickoff of settle-clock"
			 " channel %s with its seed %s, a fee coin attached",
			 fmt_bitcoin_outpoint(tmpctx, &channel->funding),
			 fmt_bitcoin_outpoint(tmpctx, &seed[0].out));
		sym_spend_start_lanes(channel, &channel->funding,
				      channel->funding_sats, NULL, seed,
				      scriptpubkey_p2wsh(tmpctx, wscript),
				      take(witness), outs, SYM_SEQUENCE, 0,
				      get_block_height(ld->topology) + 6);
		return true;
	}
	outs = tal_arrz(tmpctx, struct sym_state_out, 1);
	outs[0].amount = channel->funding_sats;
	outs[0].spk = sym_tree_spk(outs, &ko);
	log_info(channel->log, "Broadcasting the kickoff of symmetric channel"
		 " %s, a fee coin attached",
		 fmt_bitcoin_outpoint(tmpctx, &channel->funding));
	sym_spend_start(channel, &channel->funding, channel->funding_sats,
			scriptpubkey_p2wsh(tmpctx, wscript), take(witness), outs,
			SYM_SEQUENCE, 0, get_block_height(ld->topology) + 6);
	return true;
}
