#include "config.h"
#include <bitcoin/locktime.h>
#include <bitcoin/preimage.h>
#include <bitcoin/script.h>
#include <bitcoin/tx.h>
#include <ccan/list/list.h>
#include <channeld/channeld_wiregen.h>
#include <common/amount.h>
#include <common/fee_states.h>
#include <common/htlc_tx.h>
#include <common/keyset.h>
#include <common/penalty_base.h>
#include <common/presign_templates.h>
#include <common/timeout.h>
#include <common/utils.h>
#include <db/exec.h>
#include <hsmd/hsmd_wiregen.h>
#include <inttypes.h>
#include <lightningd/channel.h>
#include <lightningd/hsm_control.h>
#include <lightningd/htlc_end.h>
#include <lightningd/lightningd.h>
#include <lightningd/log.h>
#include <lightningd/onchain_presign.h>
#include <lightningd/peer_control.h>
#include <lightningd/watchtower_store.h>
#include <wally_bip32.h>

/* Package a signed CLASS-B sweep tx into the on-disk watchtower_blob subtype.
 * kind/output_index/amount/deadline_delta/wscript describe how speculad fee-
 * attaches + schedules it; tx is the DEVICE-signed sweep.  Guards the store
 * call so the daemon never writes an empty set over a good one. */
static struct watchtower_blob *presign_blob(const tal_t *ctx,
					    enum wt_tmpl_kind kind,
					    u64 commit_num,
					    u32 output_index,
					    struct amount_sat amount,
					    u32 deadline_delta,
					    const u8 *wscript,
					    const struct bitcoin_tx *tx)
{
	struct watchtower_blob *b = tal(ctx, struct watchtower_blob);

	b->kind = kind;
	b->commit_num = commit_num;
	b->output_index = output_index;
	b->amount = amount;
	b->deadline_delta = deadline_delta;
	b->wscript = tal_dup_talarr(b, u8, wscript);
	b->tx = clone_bitcoin_tx(b, tx);
	return b;
}

/* Derive the user's own final sweep destination for @channel, mirroring
 * lightningd/onchain_control.c:onchaind_tx_unsigned (BIP86 P2TR if available,
 * else BIP32; p2wpkh on elements, p2tr otherwise).  Fills the outputs used by
 * presign_sweep_tx.  Returns false on a derivation failure (caller skips). */
static bool build_final_dest(struct channel *channel,
			     u32 *final_index,
			     struct ext_key *final_ext_key,
			     const u8 **final_scriptpubkey)
{
	struct lightningd *ld = channel->peer->ld;
	struct pubkey final_key;

	*final_index = channel->final_key_idx;

	if (ld->bip86_base) {
		bip86_pubkey(ld, &final_key, channel->final_key_idx);
		if (bip32_key_from_parent(ld->bip86_base, channel->final_key_idx,
					  BIP32_FLAG_KEY_PUBLIC,
					  final_ext_key) != WALLY_OK)
			return false;
	} else {
		bip32_pubkey(ld, &final_key, channel->final_key_idx);
		if (bip32_key_from_parent(ld->bip32_base, channel->final_key_idx,
					  BIP32_FLAG_KEY_PUBLIC,
					  final_ext_key) != WALLY_OK)
			return false;
	}

	/* Same choice onchaind_tx_unsigned makes: p2wpkh on elements, p2tr
	 * otherwise (so the pre-signed sweep is byte-identical to the live
	 * node's).  Off tmpctx: the callers copy it into the sweep they build,
	 * and one allocated off the channel at every commitment step would grow
	 * the channel for its whole life. */
	if (chainparams->is_elements)
		*final_scriptpubkey = scriptpubkey_p2wpkh(tmpctx, &final_key);
	else
		*final_scriptpubkey = scriptpubkey_p2tr(tmpctx, &final_key);
	return true;
}

/* Per-channel FIFO serialization queue for watchtower presign operations.
 * Lives on struct channel (survives peer disconnects so durable watchtower
 * store writes always complete) and ensures commitment advances and HTLC
 * fulfill sweeps never interleave or clobber each other. */
struct presign_waiter {
	struct list_node list;
	struct presign_queue *q;
	void (*cb)(void *cb_arg);
	void *cb_arg;
};

struct presign_item {
	struct list_node list;
	struct presign_queue *q;
	bool started;
	bool is_commit_advance;
	void (*start)(struct presign_item *item);
	void *req;
};

struct presign_queue {
	struct channel *channel;
	struct list_head items;
	struct list_head waiters;
	struct oneshot *kick_timer;
};

static void presign_queue_kick(struct presign_queue *q);

static void presign_queue_kick_timer(struct presign_queue *q)
{
	struct lightningd *ld = q->channel->peer->ld;
	bool outer_tx;

	q->kick_timer = NULL;
	if (!ld->wallet || !ld->wallet->db) {
		presign_queue_kick(q);
		return;
	}
	outer_tx = db_in_transaction(ld->wallet->db);
	if (!outer_tx)
		db_begin_transaction(ld->wallet->db);
	presign_queue_kick(q);
	if (!outer_tx)
		db_commit_transaction(ld->wallet->db);
}

static void destroy_presign_queue(struct presign_queue *q)
{
	struct presign_item *item;
	struct presign_waiter *w;

	/* Detach all remaining items and waiters so their destructors never
	 * touch freed list heads during reverse-order tal destruction. */
	while ((item = list_pop(&q->items, struct presign_item, list)) != NULL)
		item->q = NULL;
	while ((w = list_pop(&q->waiters, struct presign_waiter, list)) != NULL)
		w->q = NULL;
	if (q->channel->presign_queue == q)
		q->channel->presign_queue = NULL;
}

static struct presign_queue *presign_queue_get(struct channel *channel)
{
	if (!channel->presign_queue) {
		struct presign_queue *q = tal(channel, struct presign_queue);
		q->channel = channel;
		list_head_init(&q->items);
		list_head_init(&q->waiters);
		q->kick_timer = NULL;
		tal_add_destructor(q, destroy_presign_queue);
		channel->presign_queue = q;
	}
	return channel->presign_queue;
}

static void destroy_presign_waiter(struct presign_waiter *w)
{
	if (w->q) {
		list_del(&w->list);
		w->q = NULL;
	}
}

static void destroy_presign_item(struct presign_item *item)
{
	struct presign_queue *q = item->q;
	bool was_started = item->started;

	if (q) {
		list_del(&item->list);
		item->q = NULL;
		/* If the active head item was cancelled (e.g., channeld died),
		 * defer kicking the next queued item via a timer parented to q
		 * so channel teardown cancels it automatically. */
		if (was_started && !q->kick_timer
		    && q->channel->peer->ld->state != LD_STATE_SHUTDOWN) {
			q->kick_timer = new_reltimer(q->channel->peer->ld->timers,
						     q, time_from_sec(0),
						     presign_queue_kick_timer,
						     q);
		}
	}
}

static void presign_queue_kick(struct presign_queue *q)
{
	struct presign_item *next;

	q->kick_timer = tal_free(q->kick_timer);

	next = list_top(&q->items, struct presign_item, list);
	if (next) {
		if (!next->started) {
			next->started = true;
			next->start(next);
		}
		return;
	}

	while (list_empty(&q->items)) {
		struct presign_waiter *w = list_top(&q->waiters,
						    struct presign_waiter,
						    list);
		void (*cb)(void *cb_arg);
		void *cb_arg;

		if (!w)
			break;
		cb = w->cb;
		cb_arg = w->cb_arg;
		tal_free(w);
		cb(cb_arg);
	}
}

static void presign_queue_enqueue(
	const tal_t *ctx,
	struct channel *channel,
	bool is_commit_advance,
	void (*start)(struct presign_item *item),
	void *req,
	struct presign_item **item_out)
{
	struct presign_queue *q = presign_queue_get(channel);
	struct presign_item *item = tal(ctx, struct presign_item);
	bool was_empty = list_empty(&q->items);

	item->q = q;
	item->started = false;
	item->is_commit_advance = is_commit_advance;
	item->start = start;
	item->req = req;
	*item_out = item;
	list_add_tail(&q->items, &item->list);
	tal_add_destructor(item, destroy_presign_item);

	if (was_empty) {
		q->kick_timer = tal_free(q->kick_timer);
		item->started = true;
		item->start(item);
	}
}

static struct presign_queue *presign_item_detach(struct presign_item *item)
{
	struct presign_queue *q = item->q;

	if (q) {
		list_del(&item->list);
		item->q = NULL;
	}
	return q;
}

static bool presign_queue_has_commit_advance(const struct presign_queue *q)
{
	const struct presign_item *item;

	if (!q)
		return false;
	list_for_each(&q->items, item, list) {
		if (item->is_commit_advance)
			return true;
	}
	return false;
}

bool onchain_presign_has_pending(const struct channel *channel)
{
	return channel->presign_queue
		&& !list_empty(&channel->presign_queue->items);
}

void onchain_presign_when_idle_(const tal_t *ctx,
				struct channel *channel,
				void (*cb)(void *cb_arg),
				void *cb_arg)
{
	struct presign_queue *q;
	struct presign_waiter *w;

	if (!onchain_presign_has_pending(channel)) {
		cb(cb_arg);
		return;
	}

	q = presign_queue_get(channel);
	w = tal(ctx, struct presign_waiter);
	w->q = q;
	w->cb = cb;
	w->cb_arg = cb_arg;
	list_add_tail(&q->waiters, &w->list);
	tal_add_destructor(w, destroy_presign_waiter);
}

void onchain_presign_stash_local(struct channel *channel,
				 u64 commit_num,
				 const struct pubkey *local_per_commit,
				 const struct got_commitsig_htlc_info *htlc_infos)
{
	channel->presign_commit_num = commit_num;
	tal_free(channel->presign_local_per_commit);
	channel->presign_local_per_commit
		= tal_dup(channel, struct pubkey, local_per_commit);
	tal_free(channel->presign_htlc_infos);
	channel->presign_htlc_infos
		= tal_dup_talarr(channel, struct got_commitsig_htlc_info,
				 htlc_infos);
}

/* One pending async master-fd sweep signing job. */
struct presign_job {
	enum wt_tmpl_kind kind;
	u64 commit_num;
	u32 output_index;
	struct amount_sat amount;
	u32 deadline_delta;
	u8 *wscript;
	struct bitcoin_tx *tx;
	u8 *sign_msg;
	bool is_htlc_timeout;
	struct bitcoin_signature remote_htlc_sig;
	struct preimage *preimage;
};

struct current_sweeps_req {
	struct channel *channel;
	struct presign_item *item;
	u64 commit_num;
	struct presign_job *jobs;
	size_t idx;
	struct watchtower_blob **blobs;
	void (*cb)(struct watchtower_blob **blobs, void *cb_arg);
	void *cb_arg;
};

static void current_sweeps_sign_next(struct current_sweeps_req *req);

static void current_sweeps_finish(struct current_sweeps_req *req)
{
	struct channel *channel = req->channel;
	struct lightningd *ld = channel->peer->ld;
	struct presign_queue *q = presign_item_detach(req->item);
	void (*cb)(struct watchtower_blob **blobs, void *cb_arg) = req->cb;
	void *cb_arg = req->cb_arg;
	struct watchtower_blob **blobs;

	if (tal_count(req->blobs) == 0) {
		log_debug(channel->log,
			  "onchain_presign: no CLASS-B current-state sweeps for "
			  "commit %"PRIu64" (no to_local + no offered HTLCs); "
			  "keeping prior stored set", req->commit_num);
		tal_free(req);
		cb(NULL, cb_arg);
		if (q)
			presign_queue_kick(q);
		return;
	}

	/* The caller stores the set: kind-6 REMOTE_HTLC_TO_US sweeps and any
	 * kind-5 HTLC_SUCCESS sweeps already stored for this commitment are
	 * carried over. */
	blobs = tal_steal(tmpctx, req->blobs);
	{
		struct watchtower_blob **stored
			= wt_store_load_sweeps(tmpctx, ld, channel);
		for (size_t i = 0; i < tal_count(stored); i++) {
			if (stored[i]->kind == WT_TMPL_REMOTE_HTLC_TO_US
			    || (stored[i]->kind == WT_TMPL_HTLC_SUCCESS
				&& stored[i]->commit_num == req->commit_num))
				tal_arr_expand(&blobs, tal_steal(blobs, stored[i]));
		}
	}
	tal_free(req);
	cb(blobs, cb_arg);
	if (q)
		presign_queue_kick(q);
}

static void current_sweeps_start(struct presign_item *item)
{
	struct current_sweeps_req *req = item->req;

	if (tal_count(req->jobs) == 0) {
		current_sweeps_finish(req);
		return;
	}
	current_sweeps_sign_next(req);
}

static void current_sweeps_job_signed(const u8 *msg,
				      struct current_sweeps_req *req)
{
	struct channel *channel = req->channel;
	struct presign_job *job = &req->jobs[req->idx];
	struct bitcoin_signature sig;

	/* Fail-soft (B6): never fatal if device REJECTs. */
	if (msg && fromwire_hsmd_sign_tx_reply(msg, &sig)) {
		u8 **witness;

		if (job->is_htlc_timeout)
			witness = bitcoin_witness_htlc_timeout_tx(
				job->tx, &sig, &job->remote_htlc_sig,
				job->wscript);
		else
			witness = bitcoin_witness_sig_and_element(
				job->tx, &sig, NULL, 0, job->wscript);
		bitcoin_tx_input_set_witness(job->tx, 0, take(witness));
		tal_arr_expand(&req->blobs,
			       presign_blob(req->blobs, job->kind,
					    job->commit_num,
					    job->output_index,
					    job->amount,
					    job->deadline_delta,
					    job->wscript, job->tx));
	} else if (job->is_htlc_timeout) {
		log_broken(channel->log,
			   "onchain_presign: HTLC-timeout sign failed "
			   "for output %u", job->output_index);
	} else {
		log_broken(channel->log,
			   "onchain_presign: to_local sweep "
			   "sign/build failed (commit %"PRIu64")",
			   job->commit_num);
	}

	req->idx++;
	if (req->idx < tal_count(req->jobs)) {
		current_sweeps_sign_next(req);
		return;
	}
	current_sweeps_finish(req);
}

static void current_sweeps_sign_next(struct current_sweeps_req *req)
{
	struct presign_job *job = &req->jobs[req->idx];
	u8 *sign_msg = job->sign_msg;

	job->sign_msg = NULL;
	hsm_req(req, req->channel->peer->ld, take(sign_msg),
		current_sweeps_job_signed, req);
}

/* Build the pending current-state CLASS-B honest-close sweep jobs for @channel
 * at commitment @commit_num (whose LOCAL keyset is derived from
 * @local_per_commit). */
static void queue_current_sweep_jobs(struct current_sweeps_req *req,
				     const struct bitcoin_tx *commit_tx,
				     const struct bitcoin_signature *htlc_sigs,
				     const struct fee_states *fee_states,
				     const struct pubkey *local_per_commit,
				     const struct got_commitsig_htlc_info *htlc_infos)
{
	struct channel *channel = req->channel;
	u64 commit_num = req->commit_num;
	struct keyset keyset;
	struct bitcoin_txid our_last_txid;
	u32 final_index;
	struct ext_key final_ext_key;
	const u8 *final_scriptpubkey;
	const bool static_remotekey
		= commit_num >= channel->static_remotekey_start[LOCAL];
	const bool opt_anchor_outputs
		= channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED);
	const bool opt_anchors_zero_fee
		= channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX);
	/* hsmd's local-htlc-tx signer takes a single "anchors" flag (true for
	 * either anchor type), matching onchain_control.c:sign_htlc_timeout. */
	const bool hsm_anchors = channel_type_has_anchors(channel->type);
	/* OUR to_local CSV = the delay the PEER imposes on us: onchaind_init
	 * passes their_config.to_self_delay as the delay on OUR outputs. */
	const u32 our_to_self_delay
		= channel->channel_info.their_config.to_self_delay;
	const struct amount_sat dust_limit = channel->our_config.dust_limit;
	/* Byte-exact with channel_txs()/full_channel add_htlcs: HTLC 2nd-stage
	 * feerate is 0 for zero-fee-htlc anchors, else the LOCAL commitment
	 * feerate. */
	const u32 htlc_feerate = opt_anchors_zero_fee
		? 0 : get_feerate(fee_states, channel->opener, LOCAL);

	if (!commit_tx) {
		log_debug(channel->log, "onchain_presign: no commit_tx yet");
		return;
	}

	if (!derive_keyset(local_per_commit, &channel->local_basepoints,
			   &channel->channel_info.theirbase, static_remotekey,
			   &keyset)) {
		log_broken(channel->log,
			   "onchain_presign: LOCAL keyset derivation failed for "
			   "commit %"PRIu64, commit_num);
		return;
	}

	if (!build_final_dest(channel, &final_index, &final_ext_key,
			      &final_scriptpubkey)) {
		log_broken(channel->log,
			   "onchain_presign: final dest derivation failed");
		return;
	}

	bitcoin_txid(commit_tx, &our_last_txid);

	/* kind 3: our to_local delayed sweep (SINGLE|ACP so speculad fee-
	 * attaches + RBFs).  Find the to_local output on our commitment by its
	 * P2WSH(to_local wscript). */
	{
		u8 *wscript = bitcoin_wscript_to_local(tmpctx, our_to_self_delay,
						       1, &keyset.self_revocation_key,
						       &keyset.self_delayed_payment_key);
		const u8 *spk = scriptpubkey_p2wsh(tmpctx, wscript);
		bool found = false;
		struct bitcoin_outpoint outpoint;
		struct amount_sat in_sats = AMOUNT_SAT(0);

		outpoint.txid = our_last_txid;
		for (size_t o = 0; o < commit_tx->wtx->num_outputs; o++) {
			const struct wally_tx_output *out
				= &commit_tx->wtx->outputs[o];
			if (out->script_len == tal_bytelen(spk)
			    && memcmp(out->script, spk, out->script_len) == 0) {
				outpoint.n = o;
				in_sats = amount_sat(bitcoin_tx_output_get_amount(
					commit_tx, o).value);
				found = true;
				break;
			}
		}

		if (found) {
			struct bitcoin_tx *tx;

			tx = presign_sweep_tx(req->jobs, &outpoint, in_sats, wscript,
					      /* CSV input sequence */
					      our_to_self_delay, 0, 0, dust_limit,
					      true /* SINGLE|ACP */,
					      channel->channel_asset,
					      &final_index, &final_ext_key,
					      final_scriptpubkey);
			if (tx) {
				struct presign_job job;

				memset(&job, 0, sizeof(job));
				job.kind = WT_TMPL_TO_LOCAL_DELAYED_SWEEP;
				job.commit_num = commit_num;
				job.output_index = outpoint.n;
				job.amount = in_sats;
				job.deadline_delta = our_to_self_delay;
				job.wscript = tal_dup_talarr(req->jobs, u8, wscript);
				job.tx = tx;
				job.sign_msg = towire_hsmd_sign_any_delayed_payment_to_us(
					req->jobs, commit_num, tx, wscript,
					0, &channel->peer->id, channel->dbid);
				job.is_htlc_timeout = false;
				tal_arr_expand(&req->jobs, job);
			} else {
				log_broken(channel->log,
					   "onchain_presign: to_local sweep "
					   "sign/build failed (commit %"PRIu64")",
					   commit_num);
			}
		}
	}

	/* kind 4: offered-HTLC timeout (2-of-2 with the peer's remote_htlc_sig).
	 * htlc_infos[i] is aligned 1:1 with htlc_sigs[i]. */
	for (size_t i = 0; i < tal_count(htlc_infos); i++) {
		const struct got_commitsig_htlc_info *h = &htlc_infos[i];
		struct bitcoin_outpoint commit_outpoint;
		u8 *commit_wscript;
		struct bitcoin_tx *tx;
		struct presign_job job;

		if (!h->offered)
			continue;
		if (i >= tal_count(htlc_sigs)) {
			log_broken(channel->log,
				   "onchain_presign: htlc_info %zu has no matching "
				   "remote_htlc_sig; skipping", i);
			continue;
		}

		commit_outpoint.txid = our_last_txid;
		commit_outpoint.n = h->output_index;
		commit_wscript = bitcoin_wscript_htlc_offer(tmpctx,
							    &keyset.self_htlc_key,
							    &keyset.other_htlc_key,
							    &h->payment_hash,
							    &keyset.self_revocation_key,
							    opt_anchor_outputs,
							    opt_anchors_zero_fee);
		tx = htlc_timeout_tx(req->jobs, chainparams, &commit_outpoint,
				     commit_wscript, h->amount, h->cltv_expiry,
				     our_to_self_delay, htlc_feerate, &keyset,
				     opt_anchor_outputs, opt_anchors_zero_fee,
				     channel->channel_asset);
		if (!tx) {
			log_broken(channel->log,
				   "onchain_presign: HTLC-timeout build failed "
				   "for output %u (fee > value?)", h->output_index);
			continue;
		}

		memset(&job, 0, sizeof(job));
		job.kind = WT_TMPL_HTLC_TIMEOUT;
		job.commit_num = commit_num;
		job.output_index = h->output_index;
		job.amount = amount_msat_to_sat_round_down(h->amount);
		job.deadline_delta = 0;
		job.wscript = tal_dup_talarr(req->jobs, u8, commit_wscript);
		job.tx = tx;
		job.sign_msg = towire_hsmd_sign_any_local_htlc_tx(
			req->jobs, commit_num, tx, commit_wscript,
			hsm_anchors, 0, &channel->peer->id, channel->dbid);
		job.is_htlc_timeout = true;
		job.remote_htlc_sig = htlc_sigs[i];
		tal_arr_expand(&req->jobs, job);
	}
}

void onchain_presign_current_sweeps_async_(
	const tal_t *ctx,
	struct channel *channel,
	u64 commit_num,
	const struct bitcoin_tx *commit_tx,
	const struct bitcoin_signature *htlc_sigs,
	const struct fee_states *fee_states,
	const struct pubkey *local_per_commit,
	const struct got_commitsig_htlc_info *htlc_infos,
	void (*cb)(struct watchtower_blob **blobs, void *cb_arg),
	void *cb_arg)
{
	struct current_sweeps_req *req;

	/* SEQUENTIA: these sweeps spend P2WSH outputs and pre-signed HTLC
	 * transactions, which a taproot-covenant channel does not have; a
	 * symmetric channel's store is its `sym` record. */
	if (channel_has(channel, OPT_SEQ_TAPROOT_COVENANT)
	    || channel_has(channel, OPT_SEQ_SYMMETRIC)) {
		cb(NULL, cb_arg);
		return;
	}

	req = tal(ctx, struct current_sweeps_req);
	req->channel = channel;
	req->item = NULL;
	req->commit_num = commit_num;
	req->jobs = tal_arr(req, struct presign_job, 0);
	req->idx = 0;
	req->blobs = tal_arr(req, struct watchtower_blob *, 0);
	req->cb = cb;
	req->cb_arg = cb_arg;

	queue_current_sweep_jobs(req, commit_tx, htlc_sigs, fee_states,
				 local_per_commit, htlc_infos);
	presign_queue_enqueue(req, channel, true, current_sweeps_start, req,
			      &req->item);
}

/* Our current LOCAL commitment number, used as the meta.current_commit_num guard
 * reference whenever we re-put the sweeps set (so a kind-6 write at
 * sending_commitsig time does not stamp meta with a REMOTE index). */
static u64 our_current_commit_num(const struct channel *channel)
{
	if (channel->next_index[LOCAL] == 0)
		return 0;
	return channel->next_index[LOCAL] - 1;
}

/* Prepare one remote_htlc_to_us sweep job off the PEER commitment
 * (@remote_txid) for HTLC @h, to be DEVICE-signed via
 * sign_any_remote_htlc_to_us(143).  Returns false (fail-soft) on dust /
 * derivation failure. */
static bool prepare_remote_htlc_sweep_job(const tal_t *ctx,
					  struct channel *channel,
					  u64 our_commit_num,
					  const struct fee_states *fee_states,
					  const struct keyset *keyset,
					  const struct bitcoin_txid *remote_txid,
					  const struct pubkey *remote_per_commit,
					  const struct penalty_htlc *h,
					  const struct preimage *preimage,
					  struct presign_job *job)
{
	const bool opt_anchor_outputs
		= channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED);
	const bool opt_anchors_zero_fee
		= channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX);
	const bool hsm_anchors = channel_type_has_anchors(channel->type);
	const struct amount_sat dust_limit = channel->our_config.dust_limit;
	/* Frozen SIGHASH_ALL feerate (no SINGLE|ACP for remote_htlc_to_us in the
	 * signer yet -> speculad cannot fee-bump without anchors; see openIssue).
	 * The commitment feerate is a reasonable frozen value. */
	const u32 feerate = get_feerate(fee_states ? fee_states : channel->fee_states,
					channel->opener, LOCAL);
	struct bitcoin_outpoint outpoint;
	u8 *wscript;
	u32 locktime, input_sequence;
	struct bitcoin_tx *tx;
	u32 final_index;
	struct ext_key final_ext_key;
	const u8 *final_scriptpubkey;

	if (amount_sat_less_eq(h->amount, dust_limit))
		return false;

	if (!build_final_dest(channel, &final_index, &final_ext_key,
			      &final_scriptpubkey))
		return false;

	outpoint.txid = *remote_txid;
	outpoint.n = h->outnum;
	/* As BOLT 3 has it, nSequence of a remote_htlc_to_us spend is 1 under
	 * anchors, 0 otherwise (matches onchain_control
	 * handle_onchaind_spend_fulfill / _htlc_expired). */
	input_sequence = hsm_anchors ? 1 : 0;

	if (h->remote_offered) {
		/* Peer OFFERED it to us -> a received-by-us output; sweep with the
		 * preimage.  wscript = htlc_offer (offered-type on THEIR commit). */
		if (!preimage)
			return false;
		wscript = bitcoin_wscript_htlc_offer(tmpctx,
						     &keyset->self_htlc_key,
						     &keyset->other_htlc_key,
						     &h->payment_hash,
						     &keyset->self_revocation_key,
						     opt_anchor_outputs,
						     opt_anchors_zero_fee);
		locktime = 0;
	} else {
		/* WE offered it -> a received-type output on their commit that times
		 * back to us; sweep after CLTV, no preimage. */
		struct abs_locktime abstimeout;
		if (!blocks_to_abs_locktime(h->cltv_expiry, &abstimeout))
			return false;
		wscript = bitcoin_wscript_htlc_receive(tmpctx, &abstimeout,
						       &keyset->self_htlc_key,
						       &keyset->other_htlc_key,
						       &h->payment_hash,
						       &keyset->self_revocation_key,
						       opt_anchor_outputs,
						       opt_anchors_zero_fee);
		locktime = h->cltv_expiry;
	}

	tx = presign_sweep_tx(ctx, &outpoint, h->amount, wscript,
			      input_sequence, locktime, feerate, dust_limit,
			      false /* SIGHASH_ALL: self-deducting frozen fee */,
			      channel->channel_asset,
			      &final_index, &final_ext_key, final_scriptpubkey);
	if (!tx)
		return false;

	memset(job, 0, sizeof(*job));
	job->kind = WT_TMPL_REMOTE_HTLC_TO_US;
	job->commit_num = our_commit_num;
	job->output_index = h->outnum;
	job->amount = h->amount;
	job->deadline_delta = 0;
	job->wscript = tal_dup_talarr(ctx, u8, wscript);
	job->tx = tx;
	job->sign_msg = towire_hsmd_sign_any_remote_htlc_to_us(
		ctx, remote_per_commit, tx, wscript,
		hsm_anchors, 0, &channel->peer->id, channel->dbid);
	job->preimage = tal_dup_or_null(ctx, struct preimage, preimage);
	return true;
}

/* Re-put the sweeps/ set = (all stored blobs of the kept kinds) + @add, dropping
 * every prior blob of @drop_kind (and, when @drop_output is not (u32)-1, only the
 * one at that output).  Meta is stamped with OUR current local commit num. */
static void merge_put_sweeps(struct channel *channel,
			     enum wt_tmpl_kind drop_kind,
			     u32 drop_output,
			     struct watchtower_blob *const *add)
{
	struct lightningd *ld = channel->peer->ld;
	struct watchtower_blob **stored, **out;

	stored = wt_store_load_sweeps(tmpctx, ld, channel);
	out = tal_arr(tmpctx, struct watchtower_blob *, 0);
	for (size_t i = 0; i < tal_count(stored); i++) {
		if (stored[i]->kind == drop_kind
		    && (drop_output == (u32)-1
			|| stored[i]->output_index == drop_output))
			continue;
		tal_arr_expand(&out, stored[i]);
	}
	for (size_t i = 0; i < tal_count(add); i++)
		tal_arr_expand(&out, add[i]);

	if (!wt_store_put_sweeps(ld, channel, our_current_commit_num(channel), out))
		log_broken(channel->log,
			   "onchain_presign: failed merging %zu kind-%u sweeps",
			   tal_count(add), drop_kind);
}

struct remote_sweeps_req {
	struct channel *channel;
	struct presign_item *item;
	struct pubkey remote_per_commit;
	struct penalty_base *pbase;
	struct presign_job *jobs;
	size_t idx;
	struct watchtower_blob **blobs;
	void (*cb)(void *cb_arg);
	void *cb_arg;
};

static void remote_sweeps_sign_next(struct remote_sweeps_req *req);

static void remote_sweeps_finish(struct remote_sweeps_req *req)
{
	struct channel *channel = req->channel;
	struct presign_queue *q = presign_item_detach(req->item);
	void (*cb)(void *cb_arg) = req->cb;
	void *cb_arg = req->cb_arg;

	/* Stash REMOTE commitment ingredients now that signing succeeded and
	 * is about to commit. */
	channel->presign_remote_commit_num = req->pbase->commitment_num;
	tal_free(channel->presign_remote_per_commit);
	channel->presign_remote_per_commit
		= tal_dup(channel, struct pubkey, &req->remote_per_commit);
	tal_free((void *)channel->presign_remote_pbase);
	channel->presign_remote_pbase = tal_steal(channel, req->pbase);

	/* Replace ALL prior kind-6 (they were bound to the previous, now-stale
	 * remote commitment) with this remote commitment's timeout legs. */
	merge_put_sweeps(channel, WT_TMPL_REMOTE_HTLC_TO_US, (u32)-1,
			 req->blobs);
	tal_free(req);
	cb(cb_arg);
	if (q)
		presign_queue_kick(q);
}

static void remote_sweeps_start(struct presign_item *item)
{
	struct remote_sweeps_req *req = item->req;

	if (tal_count(req->jobs) == 0) {
		remote_sweeps_finish(req);
		return;
	}
	remote_sweeps_sign_next(req);
}

static void remote_sweeps_job_signed(const u8 *msg,
				     struct remote_sweeps_req *req)
{
	struct channel *channel = req->channel;
	struct presign_job *job = &req->jobs[req->idx];
	struct bitcoin_signature sig;

	if (msg && fromwire_hsmd_sign_tx_reply(msg, &sig)) {
		u8 **witness = bitcoin_witness_sig_and_element(
			job->tx, &sig,
			job->preimage,
			job->preimage ? sizeof(*job->preimage) : 0,
			job->wscript);
		bitcoin_tx_input_set_witness(job->tx, 0, take(witness));
		tal_arr_expand(&req->blobs,
			       presign_blob(req->blobs,
					    WT_TMPL_REMOTE_HTLC_TO_US,
					    our_current_commit_num(channel),
					    job->output_index,
					    job->amount, 0,
					    job->wscript, job->tx));
	} else {
		log_broken(channel->log,
			   "onchain_presign: kind-6 sign failed for remote output "
			   "%u (device REJECT?)", job->output_index);
	}

	req->idx++;
	if (req->idx < tal_count(req->jobs)) {
		remote_sweeps_sign_next(req);
		return;
	}
	remote_sweeps_finish(req);
}

static void remote_sweeps_sign_next(struct remote_sweeps_req *req)
{
	struct presign_job *job = &req->jobs[req->idx];
	u8 *sign_msg = job->sign_msg;

	job->sign_msg = NULL;
	hsm_req(req, req->channel->peer->ld, take(sign_msg),
		remote_sweeps_job_signed, req);
}

void onchain_presign_remote_htlc_sweeps_async_(
	const tal_t *ctx,
	struct channel *channel,
	const struct pubkey *remote_per_commit,
	const struct penalty_base *pbase,
	const struct fee_states *fee_states,
	void (*cb)(void *cb_arg),
	void *cb_arg)
{
	struct keyset keyset;
	struct remote_sweeps_req *req;
	struct penalty_base *pb;
	const bool static_remotekey
		= pbase->commitment_num >= channel->static_remotekey_start[REMOTE];

	/* SEQUENTIA: see onchain_presign_current_sweeps. */
	if (channel_has(channel, OPT_SEQ_TAPROOT_COVENANT)
	    || channel_has(channel, OPT_SEQ_SYMMETRIC)) {
		cb(cb_arg);
		return;
	}

	/* REMOTE keyset: self = the peer (output owner), other = us. */
	if (!derive_keyset(remote_per_commit, &channel->channel_info.theirbase,
			   &channel->local_basepoints, static_remotekey, &keyset)) {
		log_broken(channel->log,
			   "onchain_presign: kind-6 REMOTE keyset derivation failed "
			   "for remote commit %"PRIu64, pbase->commitment_num);
		cb(cb_arg);
		return;
	}

	req = tal(ctx, struct remote_sweeps_req);
	req->channel = channel;
	req->item = NULL;
	req->remote_per_commit = *remote_per_commit;
	pb = tal_dup(req, struct penalty_base, pbase);
	pb->htlcs = tal_dup_talarr(pb, struct penalty_htlc, pbase->htlcs);
	req->pbase = pb;
	req->jobs = tal_arr(req, struct presign_job, 0);
	req->idx = 0;
	req->blobs = tal_arr(req, struct watchtower_blob *, 0);
	req->cb = cb;
	req->cb_arg = cb_arg;

	/* Build the offered-by-us (timeout, no preimage) legs now; the
	 * received-by-us (preimage) legs are added at fulfill. */
	for (size_t i = 0; i < tal_count(pbase->htlcs); i++) {
		const struct penalty_htlc *h = &pbase->htlcs[i];
		struct presign_job job;

		if (h->remote_offered)
			continue;	/* received-by-us: deferred to fulfill */
		if (prepare_remote_htlc_sweep_job(req->jobs, channel,
						  our_current_commit_num(channel),
						  fee_states,
						  &keyset, &pbase->txid,
						  remote_per_commit, h, NULL,
						  &job))
			tal_arr_expand(&req->jobs, job);
	}

	presign_queue_enqueue(req, channel, true, remote_sweeps_start, req,
			      &req->item);
}

struct htlc_success_presign_req {
	struct channel *channel;
	struct presign_item *item;
	struct htlc_in *hin;
	struct preimage preimage;
	u64 commit_num;
	struct bitcoin_txid commit_txid;
	u32 output_index;
	struct amount_sat amount;
	u8 *commit_wscript;
	struct bitcoin_tx *tx;
	struct bitcoin_signature remote_htlc_sig;
	/* Optional kind-6 job for peer's commitment */
	bool has_remote6;
	u64 remote_commit_num;
	struct presign_job remote6_job;
	void (*cb)(bool ok, void *cb_arg);
	void *cb_arg;
};

static void htlc_success_start(struct presign_item *item);

static void htlc_success_hin_destroyed(struct htlc_in *hin UNUSED,
				       struct htlc_success_presign_req *req)
{
	/* Clear hin and free req; destroy_presign_item schedules a DB-guarded
	 * 0-second kick_timer on q instead of kicking synchronously inside
	 * free_htlcs() / channel teardown. */
	req->hin = NULL;
	tal_free(req);
}

static void destroy_htlc_success_presign_req(struct htlc_success_presign_req *req)
{
	if (req->hin)
		tal_del_destructor2(req->hin, htlc_success_hin_destroyed, req);
}

static void htlc_success_complete(struct htlc_success_presign_req *req, bool ok)
{
	struct presign_queue *q = presign_item_detach(req->item);
	void (*cb)(bool ok, void *cb_arg) = req->cb;
	void *cb_arg = req->cb_arg;

	tal_free(req);
	cb(ok, cb_arg);
	if (q)
		presign_queue_kick(q);
}

static void htlc_success_finish(struct htlc_success_presign_req *req,
				struct watchtower_blob *b6)
{
	struct channel *channel = req->channel;
	struct lightningd *ld = channel->peer->ld;
	struct htlc_in *hin = req->hin;
	struct watchtower_blob **stored, **out;
	struct presign_queue *q = req->item ? req->item->q : NULL;
	struct bitcoin_txid cur_last_txid;
	bool local_stale;
	bool ok;

	/* If a newer local or remote commitment arrived or is already queued
	 * behind us while signing, do NOT store a stale sweep or release the
	 * preimage: re-enqueue behind the queued commitment advance so we
	 * rebuild against the latest commitment(s) first. */
	local_stale = (channel->presign_commit_num != req->commit_num)
		|| presign_queue_has_commit_advance(q);
	if (!local_stale && channel->last_tx) {
		bitcoin_txid(channel->last_tx, &cur_last_txid);
		if (!bitcoin_txid_eq(&cur_last_txid, &req->commit_txid))
			local_stale = true;
	}
	if (local_stale) {
		q = presign_item_detach(req->item);
		req->item = tal_free(req->item);
		req->commit_wscript = tal_free(req->commit_wscript);
		req->tx = tal_free(req->tx);
		req->remote6_job.wscript = tal_free(req->remote6_job.wscript);
		req->remote6_job.tx = tal_free(req->remote6_job.tx);
		req->remote6_job.sign_msg = tal_free(req->remote6_job.sign_msg);
		req->remote6_job.preimage = tal_free(req->remote6_job.preimage);
		req->has_remote6 = false;
		presign_queue_enqueue(req, channel, false, htlc_success_start,
				      req, &req->item);
		if (q)
			presign_queue_kick(q);
		return;
	}

	/* Drop kind-6 blob if the remote commitment moved on while signing. */
	if (b6 && (!channel->presign_remote_pbase
		   || channel->presign_remote_commit_num != req->remote_commit_num))
		b6 = NULL;

	/* Merge into the stored CLASS-B set WITHOUT clobbering kinds 3/4 (or a
	 * prior kind-5/6 for another HTLC): load, drop any existing kind-5 for
	 * this same output (idempotent re-fulfill) and any prior kind-6 for the
	 * matching remote output, append the new one(s), re-put. */
	stored = wt_store_load_sweeps(tmpctx, ld, channel);
	out = tal_arr(tmpctx, struct watchtower_blob *, 0);
	for (size_t i = 0; i < tal_count(stored); i++) {
		if (stored[i]->kind == WT_TMPL_HTLC_SUCCESS
		    && stored[i]->output_index == req->output_index)
			continue;
		if (b6 && stored[i]->kind == WT_TMPL_REMOTE_HTLC_TO_US
		    && stored[i]->output_index == req->remote6_job.output_index)
			continue;
		tal_arr_expand(&out, stored[i]);
	}
	tal_arr_expand(&out,
		       presign_blob(out, WT_TMPL_HTLC_SUCCESS, req->commit_num,
				    req->output_index, req->amount,
				    0, req->commit_wscript, req->tx));
	if (b6)
		tal_arr_expand(&out, b6);

	ok = wt_store_put_sweeps(ld, channel, req->commit_num, out);
	if (!ok) {
		log_broken(channel->log,
			   "onchain_presign: failed storing HTLC-success sweep "
			   "for htlc %"PRIu64"; deferring preimage release",
			   hin->key.id);
	} else {
		log_debug(channel->log,
			  "onchain_presign: durable HTLC-success sweep stored for htlc "
			  "%"PRIu64" (output %u); releasing preimage",
			  hin->key.id, req->output_index);
	}
	htlc_success_complete(req, ok);
}

static void htlc_success_kind6_signed(const u8 *msg,
				      struct htlc_success_presign_req *req)
{
	struct channel *channel = req->channel;
	struct presign_job *job = &req->remote6_job;
	struct bitcoin_signature sig;
	struct watchtower_blob *b6 = NULL;

	if (msg && fromwire_hsmd_sign_tx_reply(msg, &sig)) {
		u8 **witness = bitcoin_witness_sig_and_element(
			job->tx, &sig,
			&req->preimage, sizeof(req->preimage),
			job->wscript);
		bitcoin_tx_input_set_witness(job->tx, 0, take(witness));
		b6 = presign_blob(tmpctx, WT_TMPL_REMOTE_HTLC_TO_US,
				  our_current_commit_num(channel),
				  job->output_index, job->amount, 0,
				  job->wscript, job->tx);
	} else {
		log_broken(channel->log,
			   "onchain_presign: kind-6 sign failed for remote output "
			   "%u (device REJECT?)", job->output_index);
	}

	htlc_success_finish(req, b6);
}

static void htlc_success_kind5_signed(const u8 *msg,
				      struct htlc_success_presign_req *req)
{
	struct channel *channel = req->channel;
	struct lightningd *ld = channel->peer->ld;
	struct bitcoin_signature sig;
	u8 **witness;

	if (!msg || !fromwire_hsmd_sign_tx_reply(msg, &sig)) {
		log_broken(channel->log,
			   "onchain_presign: HTLC-success sign failed for htlc "
			   "%"PRIu64" (device REJECT?)", req->hin->key.id);
		htlc_success_complete(req, false);
		return;
	}

	/* 2-of-2 witness: our sig + the peer's remote_htlc_sig + the preimage. */
	witness = bitcoin_witness_htlc_success_tx(req->tx, &sig,
						  &req->remote_htlc_sig,
						  &req->preimage,
						  req->commit_wscript);
	bitcoin_tx_input_set_witness(req->tx, 0, take(witness));

	if (req->has_remote6) {
		u8 *sign_msg = req->remote6_job.sign_msg;
		req->remote6_job.sign_msg = NULL;
		hsm_req(req, ld, take(sign_msg),
			htlc_success_kind6_signed, req);
		return;
	}

	htlc_success_finish(req, NULL);
}

static void htlc_success_start(struct presign_item *item)
{
	struct htlc_success_presign_req *req = item->req;
	struct channel *channel = req->channel;
	struct htlc_in *hin = req->hin;
	struct lightningd *ld = channel->peer->ld;
	struct keyset keyset;
	struct bitcoin_txid our_last_txid;
	struct bitcoin_outpoint commit_outpoint;
	struct abs_locktime abstimeout;
	const struct got_commitsig_htlc_info *match = NULL;
	size_t match_i = 0;
	u8 *commit_wscript;
	struct bitcoin_tx *tx;
	const u64 commit_num = channel->presign_commit_num;
	bool static_remotekey, opt_anchor_outputs, opt_anchors_zero_fee, hsm_anchors;
	u32 htlc_feerate, our_to_self_delay;

	/* Best-effort on testnet: if the keyset stash is absent (e.g. right
	 * after a restart, before the next commitment advance) we cannot build
	 * the success sweep.  Do NOT stall fulfilment -- release best-effort. */
	if (!channel->presign_local_per_commit || !channel->last_tx
	    || !channel->last_htlc_sigs) {
		log_debug(channel->log,
			  "onchain_presign: HTLC-success sweep for htlc %"PRIu64
			  " not buildable (keyset stash absent); releasing "
			  "preimage best-effort", hin->key.id);
		htlc_success_complete(req, true);
		return;
	}

	/* Find this incoming (received-by-us) HTLC in the current-commitment
	 * metadata; match_i indexes channel->last_htlc_sigs. */
	for (size_t i = 0; i < tal_count(channel->presign_htlc_infos); i++) {
		const struct got_commitsig_htlc_info *h
			= &channel->presign_htlc_infos[i];
		if (h->offered)
			continue;
		if (sha256_eq(&h->payment_hash, &hin->payment_hash)
		    && h->cltv_expiry == hin->cltv_expiry
		    && amount_msat_eq(h->amount, hin->msat)) {
			match = h;
			match_i = i;
			break;
		}
	}

	if (!match) {
		/* Not on the current commitment (e.g. trimmed to dust): nothing
		 * to pre-sign, releasing the preimage cannot strand a sweepable
		 * output.  Best-effort release. */
		log_debug(channel->log,
			  "onchain_presign: htlc %"PRIu64" not a current-commitment "
			  "received output; releasing preimage best-effort",
			  hin->key.id);
		htlc_success_complete(req, true);
		return;
	}
	if (match_i >= tal_count(channel->last_htlc_sigs)) {
		log_broken(channel->log,
			   "onchain_presign: htlc %"PRIu64" has no remote_htlc_sig",
			   hin->key.id);
		htlc_success_complete(req, false);
		return;
	}

	static_remotekey = commit_num >= channel->static_remotekey_start[LOCAL];
	opt_anchor_outputs = channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED);
	opt_anchors_zero_fee = channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX);
	hsm_anchors = channel_type_has_anchors(channel->type);
	our_to_self_delay = channel->channel_info.their_config.to_self_delay;
	htlc_feerate = opt_anchors_zero_fee
		? 0 : get_feerate(channel->fee_states, channel->opener, LOCAL);

	if (!derive_keyset(channel->presign_local_per_commit,
			   &channel->local_basepoints,
			   &channel->channel_info.theirbase, static_remotekey,
			   &keyset)) {
		log_broken(channel->log,
			   "onchain_presign: keyset derivation failed for htlc "
			   "%"PRIu64, hin->key.id);
		htlc_success_complete(req, false);
		return;
	}

	if (!blocks_to_abs_locktime(match->cltv_expiry, &abstimeout)) {
		log_broken(channel->log,
			   "onchain_presign: bad cltv %u for htlc %"PRIu64,
			   match->cltv_expiry, hin->key.id);
		htlc_success_complete(req, false);
		return;
	}

	bitcoin_txid(channel->last_tx, &our_last_txid);
	commit_outpoint.txid = our_last_txid;
	commit_outpoint.n = match->output_index;

	commit_wscript = bitcoin_wscript_htlc_receive(tmpctx, &abstimeout,
						      &keyset.self_htlc_key,
						      &keyset.other_htlc_key,
						      &match->payment_hash,
						      &keyset.self_revocation_key,
						      opt_anchor_outputs,
						      opt_anchors_zero_fee);
	tx = htlc_success_tx(tmpctx, chainparams, &commit_outpoint, commit_wscript,
			     match->amount, our_to_self_delay, htlc_feerate,
			     &keyset, opt_anchor_outputs, opt_anchors_zero_fee,
			     channel->channel_asset);
	if (!tx) {
		log_broken(channel->log,
			   "onchain_presign: HTLC-success build failed for htlc "
			   "%"PRIu64" (fee > value?)", hin->key.id);
		htlc_success_complete(req, false);
		return;
	}

	req->commit_num = commit_num;
	req->commit_txid = our_last_txid;
	req->output_index = match->output_index;
	req->amount = amount_msat_to_sat_round_down(match->amount);
	req->commit_wscript = tal_dup_talarr(req, u8, commit_wscript);
	req->tx = tal_steal(req, tx);
	req->remote_htlc_sig = channel->last_htlc_sigs[match_i];
	req->has_remote6 = false;
	req->remote_commit_num = 0;

	/* Phase F (kind 6): prepare the matching remote_htlc_to_us sweep off
	 * the PEER commitment if stashed metadata is available. */
	if (channel->presign_remote_pbase && channel->presign_remote_per_commit) {
		const struct penalty_base *rpb = channel->presign_remote_pbase;
		const bool rstatic = rpb->commitment_num
			>= channel->static_remotekey_start[REMOTE];
		struct keyset rkeyset;

		if (derive_keyset(channel->presign_remote_per_commit,
				  &channel->channel_info.theirbase,
				  &channel->local_basepoints, rstatic, &rkeyset)) {
			for (size_t i = 0; i < tal_count(rpb->htlcs); i++) {
				const struct penalty_htlc *h = &rpb->htlcs[i];

				if (!h->remote_offered)
					continue;
				if (!sha256_eq(&h->payment_hash, &hin->payment_hash))
					continue;
				if (prepare_remote_htlc_sweep_job(
					    req, channel,
					    our_current_commit_num(channel),
					    NULL,
					    &rkeyset, &rpb->txid,
					    channel->presign_remote_per_commit,
					    h, &req->preimage,
					    &req->remote6_job)) {
					req->has_remote6 = true;
					req->remote_commit_num = rpb->commitment_num;
				}
				break;
			}
		}
	}

	hsm_req(req, ld,
		take(towire_hsmd_sign_any_local_htlc_tx(
			NULL, commit_num, req->tx, req->commit_wscript,
			hsm_anchors, 0, &channel->peer->id, channel->dbid)),
		htlc_success_kind5_signed, req);
}

void onchain_presign_htlc_success_async_(
	const tal_t *ctx,
	struct channel *channel,
	struct htlc_in *hin,
	const struct preimage *preimage,
	void (*cb)(bool ok, void *cb_arg),
	void *cb_arg)
{
	struct htlc_success_presign_req *req;

	/* SEQUENTIA: see onchain_presign_current_sweeps.  Nothing to store
	 * first, so the preimage may go. */
	if (channel_has(channel, OPT_SEQ_TAPROOT_COVENANT)
	    || channel_has(channel, OPT_SEQ_SYMMETRIC)) {
		cb(true, cb_arg);
		return;
	}

	req = talz(ctx, struct htlc_success_presign_req);
	req->channel = channel;
	req->hin = hin;
	req->preimage = *preimage;
	req->cb = cb;
	req->cb_arg = cb_arg;
	tal_add_destructor(req, destroy_htlc_success_presign_req);
	tal_add_destructor2(hin, htlc_success_hin_destroyed, req);

	presign_queue_enqueue(req, channel, false, htlc_success_start, req,
			      &req->item);
}
