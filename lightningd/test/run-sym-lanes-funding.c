/* SEQUENTIA: unit tests for multi-asset lane funding checks
 * (sym_lanes_check_funding, sym_lanes_check_funding_async, reorg handling,
 * refusal + retry, and mutual-close rebroadcast pre-check). */
#include "config.h"
#include "../sym_lanes.c"
#include <assert.h>
#include <common/setup.h>
#include <stdio.h>

struct pending_hsm_req {
	u8 *msg;
	void (*cb)(const u8 *reply, void *arg);
	void *arg;
};

static struct pending_hsm_req pending_reqs[8];
static size_t num_pending_reqs;
static bool fake_hsm_capable = true;
static u32 fake_wallet_tx_height;
static u32 fake_tip_height;
static u8 *fake_wallet_raw_tx;
static bool lockin_cb_called;
static struct txlocator lockin_cb_loc;
static bool close_cb_called;

bool hsm_capable(struct lightningd *ld UNNEEDED, u32 msgtype)
{
	return fake_hsm_capable && msgtype == WIRE_HSMD_CHECK_SYM_LANES_FUNDING;
}

void hsm_req_(const tal_t *ctx UNNEEDED,
	      struct lightningd *ld UNNEEDED,
	      const u8 *msg TAKES,
	      void (*cb)(const u8 *reply, void *cb_arg),
	      void *cb_arg)
{
	assert(num_pending_reqs < ARRAY_SIZE(pending_reqs));
	pending_reqs[num_pending_reqs].msg = tal_dup_talarr(tmpctx, u8, msg);
	pending_reqs[num_pending_reqs].cb = cb;
	pending_reqs[num_pending_reqs].arg = cb_arg;
	num_pending_reqs++;
	if (taken(msg))
		tal_free(msg);
}

u32 wallet_transaction_height(struct wallet *w UNNEEDED,
			      const struct bitcoin_txid *txid UNNEEDED)
{
	return fake_wallet_tx_height;
}

u8 *wallet_transaction_get_raw(const tal_t *ctx, struct wallet *w UNNEEDED,
			       const struct bitcoin_txid *txid UNNEEDED)
{
	if (!fake_wallet_raw_tx)
		return NULL;
	return tal_dup_talarr(ctx, u8, fake_wallet_raw_tx);
}

u32 get_block_height(const struct chain_topology *topo UNNEEDED)
{
	return fake_tip_height;
}

void log_(struct logger *logger UNNEEDED, enum log_level level UNNEEDED,
	  const struct node_id *node_id UNNEEDED,
	  bool call_notifier UNNEEDED,
	  const char *fmt UNNEEDED, ...)
{
}

void wallet_sym_lanes_save(struct wallet *w UNNEEDED,
			   const struct channel *channel UNNEEDED)
{
}

void fatal(const char *fmt UNNEEDED, ...)
{
	abort();
}

u8 *towire_hsmd_check_sym_lanes_funding(const tal_t *ctx,
					const struct node_id *peerid UNNEEDED,
					u64 channel_dbid UNNEEDED,
					const u8 *tx,
					const struct bitcoin_outpoint *funding UNNEEDED,
					const u32 *lane_outnums UNNEEDED)
{
	u8 *p = tal_arr(ctx, u8, 0);
	towire_u16(&p, WIRE_HSMD_CHECK_SYM_LANES_FUNDING);
	towire_u32(&p, tal_bytelen(tx));
	towire(&p, tx, tal_bytelen(tx));
	return p;
}

u8 *towire_hsmd_check_sym_lanes_funding_reply(const tal_t *ctx, bool ok)
{
	u8 *p = tal_arr(ctx, u8, 0);
	towire_u16(&p, WIRE_HSMD_CHECK_SYM_LANES_FUNDING_REPLY);
	towire_bool(&p, ok);
	return p;
}

bool fromwire_hsmd_check_sym_lanes_funding_reply(const void *p, bool *ok)
{
	const u8 *cursor = p;
	size_t plen = tal_count(p);

	if (fromwire_u16(&cursor, &plen) != WIRE_HSMD_CHECK_SYM_LANES_FUNDING_REPLY)
		return false;
	*ok = fromwire_bool(&cursor, &plen);
	return cursor != NULL && plen == 0;
}

/* Unused linker stubs for sym_lanes.c */
struct channel *channel_by_cid(struct lightningd *ld UNNEEDED,
			       const struct channel_id *cid UNNEEDED)
{ abort(); }
struct channel *channel_by_dbid(struct lightningd *ld UNNEEDED,
				const u64 dbid UNNEEDED)
{ abort(); }
void channel_fail_permanent(struct channel *channel UNNEEDED,
			    enum state_change reason UNNEEDED,
			    const char *fmt UNNEEDED, ...)
{ abort(); }
void channel_internal_error(struct channel *channel UNNEEDED,
			    const char *fmt UNNEEDED, ...)
{ abort(); }
struct command_result *command_fail(struct command *cmd UNNEEDED,
				    enum jsonrpc_errcode code UNNEEDED,
				    const char *fmt UNNEEDED, ...)
{ abort(); }
struct command_result *command_param_failed(void)
{ abort(); }
struct command_result *command_still_pending(struct command *cmd UNNEEDED)
{ abort(); }
struct command_result *command_success(struct command *cmd UNNEEDED,
				       struct json_stream *response UNNEEDED)
{ abort(); }
void json_add_amount_msat(struct json_stream *result UNNEEDED,
			  const char *fieldname UNNEEDED,
			  struct amount_msat amount UNNEEDED)
{ abort(); }
void json_add_channel_id(struct json_stream *response UNNEEDED,
			 const char *fieldname UNNEEDED,
			 const struct channel_id *cid UNNEEDED)
{ abort(); }
void json_add_node_id(struct json_stream *response UNNEEDED,
		      const char *fieldname UNNEEDED,
		      const struct node_id *id UNNEEDED)
{ abort(); }
void json_add_outpoint(struct json_stream *result UNNEEDED,
		       const char *fieldname UNNEEDED,
		       const struct bitcoin_outpoint *out UNNEEDED)
{ abort(); }
void json_add_string(struct json_stream *result UNNEEDED,
		     const char *fieldname UNNEEDED,
		     const char *value UNNEEDED)
{ abort(); }
void json_add_u32(struct json_stream *result UNNEEDED,
		  const char *fieldname UNNEEDED,
		  u32 value UNNEEDED)
{ abort(); }
void json_add_u64(struct json_stream *result UNNEEDED,
		  const char *fieldname UNNEEDED,
		  uint64_t value UNNEEDED)
{ abort(); }
void json_array_end(struct json_stream *js UNNEEDED)
{ abort(); }
void json_array_start(struct json_stream *js UNNEEDED,
		      const char *fieldname UNNEEDED)
{ abort(); }
void json_object_end(struct json_stream *js UNNEEDED)
{ abort(); }
void json_object_start(struct json_stream *ks UNNEEDED,
		       const char *fieldname UNNEEDED)
{ abort(); }
struct json_stream *json_stream_success(struct command *cmd UNNEEDED)
{ abort(); }
void onchaind_lane_spent(struct channel *channel UNNEEDED,
			 const struct bitcoin_tx *tx UNNEEDED,
			 size_t inputnum UNNEEDED, u32 height UNNEEDED)
{ abort(); }
bool param(struct command *cmd UNNEEDED,
	   const char *buffer UNNEEDED,
	   const jsmntok_t params[] UNNEEDED, ...)
{ abort(); }
struct command_result *param_asset_tag(struct command *cmd UNNEEDED,
				       const char *name UNNEEDED,
				       const char *buffer UNNEEDED,
				       const jsmntok_t *tok UNNEEDED,
				       const u8 **asset UNNEEDED)
{ abort(); }
struct command_result *param_channel_id(struct command *cmd UNNEEDED,
					const char *name UNNEEDED,
					const char *buffer UNNEEDED,
					const jsmntok_t *tok UNNEEDED,
					struct channel_id **cid UNNEEDED)
{ abort(); }
struct command_result *param_msat(struct command *cmd UNNEEDED,
				  const char *name UNNEEDED,
				  const char *buffer UNNEEDED,
				  const jsmntok_t *tok UNNEEDED,
				  struct amount_msat **msat UNNEEDED)
{ abort(); }
struct command_result *param_u32(struct command *cmd UNNEEDED,
				 const char *name UNNEEDED,
				 const char *buffer UNNEEDED,
				 const jsmntok_t *tok UNNEEDED,
				 u32 **num UNNEEDED)
{ abort(); }
struct peer *peer_by_id(struct lightningd *ld UNNEEDED,
			const struct node_id *id UNNEEDED)
{ abort(); }
bool plugin_hook_call_(struct lightningd *ld UNNEEDED,
		       struct plugin_hook *hook UNNEEDED,
		       const char *cmd_id TAKES UNNEEDED,
		       u64 db_id UNNEEDED,
		       const char *name UNNEEDED,
		       tal_t *cb_arg STEALS UNNEEDED)
{ abort(); }
struct subd_req *subd_req_(const tal_t *ctx UNNEEDED,
			   struct subd *sd UNNEEDED,
			   const u8 *msg_out TAKES UNNEEDED,
			   int fd_out UNNEEDED, size_t num_fds_in UNNEEDED,
			   void (*replycb)(struct subd * UNNEEDED,
					   const u8 * UNNEEDED,
					   const int * UNNEEDED,
					   void *) UNNEEDED,
			   void *replycb_data UNNEEDED)
{ abort(); }
void subd_send_msg(struct subd *sd UNNEEDED, const u8 *msg_out TAKES UNNEEDED)
{ abort(); }
void sym_channel_from(const struct channel *channel UNNEEDED,
		      struct sym_channel *sc UNNEEDED)
{ abort(); }
void sym_note_spent(struct channel *channel UNNEEDED,
		    const struct bitcoin_outpoint *out UNNEEDED)
{ abort(); }
void sym_spend_start_lanes(struct channel *channel UNNEEDED,
			   const struct bitcoin_outpoint *out UNNEEDED,
			   struct amount_sat amount UNNEEDED,
			   const u8 *asset UNNEEDED,
			   const struct sym_spend_in *extra UNNEEDED,
			   const u8 *spk UNNEEDED,
			   u8 **witness TAKES UNNEEDED,
			   const struct sym_state_out *outs UNNEEDED,
			   u32 sequence UNNEEDED, u32 locktime UNNEEDED,
			   u32 deadline UNNEEDED)
{ abort(); }
void wallet_channel_save(struct wallet *w UNNEEDED, struct channel *chan UNNEEDED)
{ abort(); }
struct txowatch *watch_txo(const tal_t *ctx UNNEEDED,
			   struct chain_topology *topo UNNEEDED,
			   struct channel *channel UNNEEDED,
			   const struct bitcoin_outpoint *outpoint UNNEEDED,
			   enum watch_result (*cb)(struct channel * UNNEEDED,
						   const struct bitcoin_tx *tx UNNEEDED,
						   size_t input_num UNNEEDED,
						   const struct block *block))
{ abort(); }
bool fromwire_channeld_sym_swap_accept_reply(const tal_t *ctx UNNEEDED,
					     const void *p UNNEEDED,
					     char **err UNNEEDED)
{ abort(); }
bool fromwire_channeld_sym_swap_request_reply(const tal_t *ctx UNNEEDED,
					      const void *p UNNEEDED,
					      char **err UNNEEDED)
{ abort(); }
u8 *towire_channeld_sym_swap_accept(const tal_t *ctx UNNEEDED,
				    const struct sym_swap *swap UNNEEDED)
{ abort(); }
u8 *towire_channeld_sym_swap_cancel(const tal_t *ctx UNNEEDED, u64 id UNNEEDED)
{ abort(); }
u8 *towire_channeld_sym_swap_request(const tal_t *ctx UNNEEDED,
				     const struct sym_swap *req UNNEEDED,
				     u32 expiry UNNEEDED)
{ abort(); }
u8 *towire_connectd_custommsg_out(const tal_t *ctx UNNEEDED,
				  const struct node_id *peer_id UNNEEDED,
				  const u8 *msg UNNEEDED)
{ abort(); }

static void lockin_cb(struct lightningd *ld UNNEEDED,
		      struct channel *channel UNNEEDED,
		      const struct txlocator *loc)
{
	lockin_cb_called = true;
	lockin_cb_loc = *loc;
}

static void close_cb(struct lightningd *ld UNNEEDED,
		     struct channel *channel UNNEEDED)
{
	close_cb_called = true;
}

static void add_elements_output(struct bitcoin_tx *tx,
				const u8 *spk, size_t spk_len,
				const u8 asset[33], u64 sats,
				const u8 *nonce, size_t nonce_len)
{
	struct wally_tx_output *txout;
	u8 val[WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN];
	be64 raw = cpu_to_be64(sats);

	val[0] = WALLY_TX_ASSET_CT_EXPLICIT_PREFIX;
	memcpy(val + 1, &raw, sizeof(raw));

	tal_wally_start();
	assert(wally_tx_elements_output_init_alloc(
		       spk, spk_len, asset, 33, val, sizeof(val),
		       nonce, nonce_len, NULL, 0, NULL, 0, &txout) == WALLY_OK);
	assert(wally_tx_add_output(tx->wtx, txout) == WALLY_OK);
	wally_tx_output_free(txout);
	tal_wally_end(tx);
}

static struct channel *make_lanes_channel(const tal_t *ctx,
					  struct lightningd *ld,
					  struct peer *peer,
					  const u8 asset0[33],
					  const u8 asset1[33])
{
	struct channel *c = talz(ctx, struct channel);
	struct privkey priv1, priv2;
	struct sym_lane lanes[1];
	struct bitcoin_signature sigs[1];

	memset(&priv1, 0x11, sizeof(priv1));
	memset(&priv2, 0x22, sizeof(priv2));
	assert(pubkey_from_privkey(&priv1, &c->local_funding_pubkey));
	assert(pubkey_from_privkey(&priv2, &c->channel_info.remote_fundingkey));

	c->peer = peer;
	c->dbid = 7;
	c->state = CHANNELD_AWAITING_LOCKIN;
	c->opener = REMOTE;
	memset(&c->funding.txid, 0x44, sizeof(c->funding.txid));
	c->funding.n = 0;
	c->funding_sats = AMOUNT_SAT(100000);
	memcpy(c->channel_asset, asset0, 33);

	memset(lanes, 0, sizeof(lanes));
	memcpy(lanes[0].asset, asset1, 33);
	lanes[0].outnum = 1;
	lanes[0].funding_sats = AMOUNT_SAT(50000);
	memset(sigs, 0, sizeof(sigs));

	{
		struct sym_lane *lanes_arr = tal_dup_arr(tmpctx, struct sym_lane,
							 lanes, 1, 0);
		struct bitcoin_signature *sigs_arr = tal_dup_arr(tmpctx,
								 struct bitcoin_signature,
								 sigs, 1, 0);
		sym_lanes_attach(c, lanes_arr, sigs_arr, sigs_arr);
	}
	list_add_tail(&peer->channels, &c->list);
	return c;
}

static struct bitcoin_tx *make_two_lane_tx(const tal_t *ctx,
					   const struct channel *c,
					   const u8 asset0[33], u64 sats0,
					   const u8 *nonce0, size_t nonce0_len,
					   const u8 asset1[33], u64 sats1,
					   const u8 *nonce1, size_t nonce1_len)
{
	const u8 *spk = lane_funding_spk(tmpctx, c);
	struct bitcoin_tx *tx = bitcoin_tx(ctx, chainparams, 1, 2, 0);
	struct bitcoin_outpoint dummy_in;

	memset(&dummy_in.txid, 0x77, sizeof(dummy_in.txid));
	dummy_in.n = 0;
	bitcoin_tx_add_input(tx, &dummy_in, 0xffffffff, NULL,
			     AMOUNT_SAT(150000), NULL, spk);
	add_elements_output(tx, spk, tal_bytelen(spk), asset0, sats0,
			    nonce0, nonce0_len);
	add_elements_output(tx, spk, tal_bytelen(spk), asset1, sats1,
			    nonce1, nonce1_len);
	return tx;
}

static void deliver_reply(size_t idx, bool ok)
{
	u8 *reply = towire_hsmd_check_sym_lanes_funding_reply(tmpctx, ok);
	pending_reqs[idx].cb(reply, pending_reqs[idx].arg);
}

int main(int argc, char *argv[])
{
	struct lightningd ld;
	struct chain_topology topo;
	struct peer *peer;
	struct channel *c;
	struct block *blk_a, *blk_b;
	struct bitcoin_tx *tx;
	struct txlocator loc1 = { .blkheight = 200, .index = 1 };
	struct txlocator loc2 = { .blkheight = 200, .index = 3 };
	u8 asset0[33], asset1[33], bad_asset[33], non_null_nonce[33];

	common_setup(argv[0]);
	chainparams = chainparams_for_network("sequentia-regtest");
	assert(chainparams->is_elements);

	asset0[0] = WALLY_TX_ASSET_CT_EXPLICIT_PREFIX;
	memset(asset0 + 1, 0xaa, 32);
	asset1[0] = WALLY_TX_ASSET_CT_EXPLICIT_PREFIX;
	memset(asset1 + 1, 0xbb, 32);
	bad_asset[0] = WALLY_TX_ASSET_CT_EXPLICIT_PREFIX;
	memset(bad_asset + 1, 0xcc, 32);
	non_null_nonce[0] = 0x02;
	memset(non_null_nonce + 1, 0x55, 32);

	memset(&ld, 0, sizeof(ld));
	memset(&topo, 0, sizeof(topo));
	topo.block_map = tal(tmpctx, struct block_map);
	block_map_init(topo.block_map);
	ld.topology = &topo;
	ld.peers = tal(tmpctx, struct peer_node_id_map);
	peer_node_id_map_init(ld.peers);

	peer = talz(tmpctx, struct peer);
	peer->ld = &ld;
	memset(&peer->id, 0x02, sizeof(peer->id));
	list_head_init(&peer->channels);
	peer_node_id_map_add(ld.peers, peer);

	c = make_lanes_channel(tmpctx, &ld, peer, asset0, asset1);

	/* 1. sym_lanes_check_funding accepts valid explicit null-nonce lanes,
	 *    and rejects non-null nonce on lane 0 or lane 1, wrong asset, or
	 *    wrong value. */
	tx = make_two_lane_tx(tmpctx, c, asset0, 100000, NULL, 0,
			      asset1, 50000, NULL, 0);
	assert(sym_lanes_check_funding(tmpctx, c, tx) == NULL);

	assert(sym_lanes_check_funding(tmpctx, c,
		make_two_lane_tx(tmpctx, c, asset0, 100000,
				 non_null_nonce, sizeof(non_null_nonce),
				 asset1, 50000, NULL, 0)) != NULL);
	assert(sym_lanes_check_funding(tmpctx, c,
		make_two_lane_tx(tmpctx, c, asset0, 100000, NULL, 0,
				 asset1, 50000,
				 non_null_nonce, sizeof(non_null_nonce))) != NULL);
	assert(sym_lanes_check_funding(tmpctx, c,
		make_two_lane_tx(tmpctx, c, asset0, 100000, NULL, 0,
				 bad_asset, 50000, NULL, 0)) != NULL);
	assert(sym_lanes_check_funding(tmpctx, c,
		make_two_lane_tx(tmpctx, c, asset0, 100000, NULL, 0,
				 asset1, 49999, NULL, 0)) != NULL);

	/* 2. Happy path async check: block confirmed at 200, signer replies ok. */
	blk_a = talz(tmpctx, struct block);
	blk_a->height = 200;
	memset(&blk_a->blkid, 0xa1, sizeof(blk_a->blkid));
	block_map_add(topo.block_map, blk_a);
	topo.tip = blk_a;
	fake_wallet_tx_height = 200;
	fake_tip_height = 200;
	fake_wallet_raw_tx = linearize_tx(tmpctx, tx);

	num_pending_reqs = 0;
	lockin_cb_called = false;
	assert(sym_lanes_check_funding_async(&ld, c, tx, &loc1, lockin_cb));
	assert(num_pending_reqs == 1);
	assert(c->sym_lanes->funding_check_inflight);
	deliver_reply(0, true);
	assert(!c->sym_lanes->funding_check_inflight);
	assert(lockin_cb_called);
	assert(lockin_cb_loc.blkheight == 200 && lockin_cb_loc.index == 1);

	/* 3. Reorg out while async check is pending: wallet height cleared ->
	 *    late ok reply is discarded and lock-in does NOT run. */
	num_pending_reqs = 0;
	lockin_cb_called = false;
	assert(sym_lanes_check_funding_async(&ld, c, tx, &loc1, lockin_cb));
	assert(num_pending_reqs == 1);
	block_map_del(topo.block_map, blk_a);
	fake_wallet_tx_height = 0;
	deliver_reply(0, true);
	assert(!lockin_cb_called);
	assert(!c->sym_lanes->funding_check_retry);

	/* 4. Reorg to competing block B at same height 200 with different tx
	 *    index: old request (seq 1) is superseded and discarded; new
	 *    request (seq 2) locks in with loc2. */
	block_map_add(topo.block_map, blk_a);
	topo.tip = blk_a;
	fake_wallet_tx_height = 200;
	fake_tip_height = 200;
	num_pending_reqs = 0;
	lockin_cb_called = false;
	assert(sym_lanes_check_funding_async(&ld, c, tx, &loc1, lockin_cb));
	assert(num_pending_reqs == 1);

	/* Reorg A -> B at height 200, tx now at loc2. */
	block_map_del(topo.block_map, blk_a);
	blk_b = talz(tmpctx, struct block);
	blk_b->height = 200;
	memset(&blk_b->blkid, 0xb2, sizeof(blk_b->blkid));
	block_map_add(topo.block_map, blk_b);
	topo.tip = blk_b;
	assert(sym_lanes_check_funding_async(&ld, c, tx, &loc2, lockin_cb));
	assert(num_pending_reqs == 2);

	/* Stale reply for A arrives first -> ignored. */
	deliver_reply(0, true);
	assert(!lockin_cb_called);
	assert(c->sym_lanes->funding_check_inflight);
	/* Reply for B arrives -> locks in with loc2. */
	deliver_reply(1, true);
	assert(lockin_cb_called);
	assert(lockin_cb_loc.blkheight == 200 && lockin_cb_loc.index == 3);
	assert(!c->sym_lanes->funding_check_inflight);

	/* 5. Tip height below loc.blkheight -> stale reply discarded. */
	num_pending_reqs = 0;
	lockin_cb_called = false;
	assert(sym_lanes_check_funding_async(&ld, c, tx, &loc2, lockin_cb));
	fake_tip_height = 199;
	deliver_reply(0, true);
	assert(!lockin_cb_called);

	/* 6. Signer refusal sets funding_check_retry; next block retries via
	 *    sym_lanes_notify_new_block and locks in once signer accepts. */
	fake_tip_height = 200;
	fake_wallet_tx_height = 200;
	num_pending_reqs = 0;
	lockin_cb_called = false;
	assert(sym_lanes_check_funding_async(&ld, c, tx, &loc2, lockin_cb));
	deliver_reply(0, false);
	assert(!lockin_cb_called);
	assert(!c->sym_lanes->funding_check_inflight);
	assert(c->sym_lanes->funding_check_retry);

	fake_tip_height = 201;
	sym_lanes_notify_new_block(&ld);
	assert(num_pending_reqs == 2);
	assert(c->sym_lanes->funding_check_inflight);
	assert(!c->sym_lanes->funding_check_retry);
	deliver_reply(1, true);
	assert(lockin_cb_called);
	assert(lockin_cb_loc.blkheight == 200 && lockin_cb_loc.index == 3);

	/* 7. Mutual-close pre-check: refusal sets close_check_retry; next
	 *    block retries automatically via sym_lanes_notify_new_block and
	 *    calls close_cb once the signer accepts. */
	c->state = CLOSINGD_COMPLETE;
	num_pending_reqs = 0;
	close_cb_called = false;
	sym_lanes_check_funding_for_close_async(&ld, c, close_cb);
	assert(num_pending_reqs == 1);
	assert(c->sym_lanes->close_check_inflight);
	deliver_reply(0, false);
	assert(!close_cb_called);
	assert(!c->sym_lanes->close_check_inflight);
	assert(c->sym_lanes->close_check_retry);

	fake_tip_height = 202;
	sym_lanes_notify_new_block(&ld);
	assert(num_pending_reqs == 2);
	assert(c->sym_lanes->close_check_inflight);
	assert(!c->sym_lanes->close_check_retry);
	deliver_reply(1, true);
	assert(close_cb_called);
	assert(!c->sym_lanes->close_check_inflight);
	assert(!c->sym_lanes->close_check_retry);

	common_shutdown();
	return 0;
}
