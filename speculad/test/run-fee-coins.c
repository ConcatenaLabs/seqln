#include "config.h"
#include <assert.h>

int speculad_main(int argc, char *argv[]);
#define main speculad_main
#include "../speculad.c"
#undef main

/* ---- Minimal in-memory chain + mempool + wallet RPC mock ----------------- */
struct mock_utxo {
	struct bitcoin_outpoint op;
	u64 value;
	u8 asset33[33];
	char *asset_hex;
	u8 *spk;
	s64 confirmations;
	u32 ancestor_count;
	u32 descendant_count;
	u64 ancestor_vsize;
	u64 descendant_vsize;
	bool spendable;
	bool safe;
	bool spent_confirmed;
};

struct mock_mempool_tx {
	struct bitcoin_txid txid;
	char *txid_hex;
	struct bitcoin_tx *tx;
	u64 fee_atoms;
	u64 fee_ref;
	u8 fee_asset33[33];
};

struct mock_wallet_tx {
	struct bitcoin_txid txid;
	struct bitcoin_outpoint spent_fee_op;
	bool abandoned;
};

static struct mock_utxo *g_mock_utxos;
static struct mock_mempool_tx *g_mock_mempool;
static struct mock_wallet_tx *g_mock_wallet_txs;
static struct bitcoin_txid *g_mock_confirmed_txids;
static struct bitcoin_txid *g_mock_disconnected_txids;
static char *g_mock_rates_json;
static char *g_mock_scantxoutset_json;
static bool g_mock_reject_next_send;
static bool g_mock_ambiguous_send;
static bool g_mock_wallet_lags_mempool;
static bool g_mock_expose_tracked_0conf;
static bool g_mock_fail_mempool_rpc;
static bool g_mock_fail_rawtx_rpc;
static bool g_mock_fail_scantxoutset;
static bool g_mock_fail_sign;
static struct bitcoin_txid *g_mock_spent_commit_txids;
static size_t g_mock_send_calls;

static void mock_reset(const tal_t *ctx)
{
	g_mock_utxos = tal_arr(ctx, struct mock_utxo, 0);
	g_mock_mempool = tal_arr(ctx, struct mock_mempool_tx, 0);
	g_mock_wallet_txs = tal_arr(ctx, struct mock_wallet_tx, 0);
	g_mock_confirmed_txids = tal_arr(ctx, struct bitcoin_txid, 0);
	g_mock_disconnected_txids = tal_arr(ctx, struct bitcoin_txid, 0);
	g_mock_spent_commit_txids = tal_arr(ctx, struct bitcoin_txid, 0);
	g_mock_rates_json = NULL;
	g_mock_scantxoutset_json = NULL;
	g_mock_reject_next_send = false;
	g_mock_ambiguous_send = false;
	g_mock_wallet_lags_mempool = false;
	g_mock_expose_tracked_0conf = false;
	g_mock_fail_mempool_rpc = false;
	g_mock_fail_rawtx_rpc = false;
	g_mock_fail_scantxoutset = false;
	g_mock_fail_sign = false;
	g_mock_send_calls = 0;

	/* Reset speculad globals. */
	g_fee_base_perkw = FEERATE_FLOOR;
	g_fee_max_perkw = 25000;
	g_deferred_unfunded = false;
	g_pass_progress = false;
	g_current_tip_height = 100;
	g_states = tal_arr(g_state_ctx, struct justice_state *, 0);
	g_confirmed_archive = tal_arr(g_state_ctx, struct justice_state *, 0);
	g_sym_cursors = tal_arr(g_state_ctx, struct sym_cursor *, 0);
	g_rates = tal_free(g_rates);
}

static void make_asset(u8 tag_byte, u8 asset33[33], char **hex_out,
		       const tal_t *ctx)
{
	asset33[0] = 0x01;
	memset(asset33 + 1, tag_byte, 32);
	*hex_out = asset33_to_rpchex(ctx, asset33);
}

static u8 *make_p2wpkh_spk(const tal_t *ctx, u8 fill)
{
	u8 *spk = tal_arr(ctx, u8, 22);
	spk[0] = 0x00;
	spk[1] = 0x14;
	memset(spk + 2, fill, 20);
	return spk;
}

static void mock_add_utxo(const tal_t *ctx, u8 txid_byte, u32 vout,
			  u64 value, const u8 asset33[33], const u8 *spk,
			  s64 confs, u32 anc)
{
	struct mock_utxo u;

	memset(&u.op.txid, txid_byte, sizeof(u.op.txid));
	u.op.n = vout;
	u.value = value;
	memcpy(u.asset33, asset33, 33);
	u.asset_hex = asset33_to_rpchex(ctx, asset33);
	u.spk = tal_dup_talarr(ctx, u8, spk);
	u.confirmations = confs;
	u.ancestor_count = anc;
	u.descendant_count = confs == 0 ? 1 : 0;
	u.ancestor_vsize = confs == 0 ? 250 : 0;
	u.descendant_vsize = confs == 0 ? 250 : 0;
	u.spendable = true;
	u.safe = true;
	u.spent_confirmed = false;
	tal_arr_expand(&g_mock_utxos, u);
}

static bool mock_txid_confirmed(const struct bitcoin_txid *txid)
{
	for (size_t i = 0; i < tal_count(g_mock_confirmed_txids); i++)
		if (bitcoin_txid_eq(&g_mock_confirmed_txids[i], txid))
			return true;
	return false;
}

static int mock_mempool_find(const struct bitcoin_txid *txid)
{
	for (size_t i = 0; i < tal_count(g_mock_mempool); i++)
		if (bitcoin_txid_eq(&g_mock_mempool[i].txid, txid))
			return (int)i;
	return -1;
}

static bool mock_outpoint_spent_by_wallet_tx(const struct bitcoin_outpoint *op)
{
	for (size_t i = 0; i < tal_count(g_mock_wallet_txs); i++) {
		if (!g_mock_wallet_txs[i].abandoned
		    && bitcoin_outpoint_eq(&g_mock_wallet_txs[i].spent_fee_op, op))
			return true;
	}
	return false;
}

static bool mock_outpoint_spent_in_mempool(const struct bitcoin_outpoint *op,
					   int *by_idx_out)
{
	for (size_t i = 0; i < tal_count(g_mock_mempool); i++) {
		const struct bitcoin_tx *tx = g_mock_mempool[i].tx;

		for (size_t j = 0; j < tx->wtx->num_inputs; j++) {
			struct bitcoin_outpoint in_op;

			bitcoin_tx_input_get_outpoint(tx, j, &in_op);
			if (bitcoin_outpoint_eq(&in_op, op)) {
				if (by_idx_out)
					*by_idx_out = (int)i;
				return true;
			}
		}
	}
	return false;
}

static bool mock_outpoint_exists(const struct bitcoin_outpoint *op,
				 bool *is_unconfirmed)
{
	*is_unconfirmed = false;
	for (size_t i = 0; i < tal_count(g_mock_utxos); i++) {
		if (bitcoin_outpoint_eq(&g_mock_utxos[i].op, op)) {
			*is_unconfirmed = (g_mock_utxos[i].confirmations == 0);
			return !g_mock_utxos[i].spent_confirmed;
		}
	}
	for (size_t i = 0; i < tal_count(g_mock_mempool); i++) {
		if (bitcoin_txid_eq(&g_mock_mempool[i].txid, &op->txid)) {
			*is_unconfirmed = true;
			return op->n < g_mock_mempool[i].tx->wtx->num_outputs;
		}
	}
	return false;
}

static void mock_mempool_evict_with_descendants(const struct bitcoin_txid *txid)
{
	for (size_t i = 0; i < tal_count(g_mock_mempool); ) {
		if (bitcoin_txid_eq(&g_mock_mempool[i].txid, txid)) {
			struct bitcoin_txid removed = g_mock_mempool[i].txid;

			for (size_t k = i + 1; k < tal_count(g_mock_mempool); k++)
				g_mock_mempool[k - 1] = g_mock_mempool[k];
			tal_resize(&g_mock_mempool, tal_count(g_mock_mempool) - 1);

			for (size_t j = 0; j < tal_count(g_mock_mempool); j++) {
				const struct bitcoin_tx *ctx_tx = g_mock_mempool[j].tx;
				bool spends_removed = false;

				for (size_t m = 0; m < ctx_tx->wtx->num_inputs; m++) {
					struct bitcoin_outpoint in_op;
					bitcoin_tx_input_get_outpoint(ctx_tx, m, &in_op);
					if (bitcoin_txid_eq(&in_op.txid, &removed)) {
						spends_removed = true;
						break;
					}
				}
				if (spends_removed) {
					struct bitcoin_txid child = g_mock_mempool[j].txid;
					mock_mempool_evict_with_descendants(&child);
					j = (size_t)-1;
				}
			}
			continue;
		}
		i++;
	}
}

/* Live mempool fee valuation mirroring Sequentia's CTxMemPool::RecomputeFees()
 * using floor ConvertAmountToValue((atoms * rate) / EXCHANGE_RATE_SCALE),
 * falling back to cached fee_ref when the asset was delisted (rate == 0). */
static u64 mock_live_mempool_fee_ref(const struct mock_mempool_tx *m)
{
	u64 cur_rate = asset_rate(asset33_to_rpchex(tmpctx, m->fee_asset33));
	if (cur_rate == 0)
		return m->fee_ref;
	return fee_to_ref_floor(amount_sat(m->fee_atoms),
				cur_rate).satoshis; /* Raw: mock */
}

static u64 mock_evicted_ref_fee_sum(const struct bitcoin_txid *root_txid)
{
	size_t n = tal_count(g_mock_mempool);
	bool *vis = tal_arrz(tmpctx, bool, n);
	size_t *q = tal_arr(tmpctx, size_t, n);
	size_t qh = 0, qt = 0;
	u64 total = 0;

	for (size_t i = 0; i < n; i++) {
		if (bitcoin_txid_eq(&g_mock_mempool[i].txid, root_txid)) {
			vis[i] = true;
			q[qt++] = i;
			total += mock_live_mempool_fee_ref(&g_mock_mempool[i]);
			break;
		}
	}
	while (qh < qt) {
		const struct bitcoin_txid *cur = &g_mock_mempool[q[qh++]].txid;

		for (size_t i = 0; i < n; i++) {
			const struct bitcoin_tx *tx = g_mock_mempool[i].tx;

			if (vis[i])
				continue;
			for (size_t j = 0; j < tx->wtx->num_inputs; j++) {
				struct bitcoin_outpoint in_op;
				bitcoin_tx_input_get_outpoint(tx, j, &in_op);
				if (bitcoin_txid_eq(&in_op.txid, cur)) {
					vis[i] = true;
					q[qt++] = i;
					total += mock_live_mempool_fee_ref(
						&g_mock_mempool[i]);
					break;
				}
			}
		}
	}
	return total;
}

/* Sum ancestor virtual sizes of @tx inside g_mock_mempool (and any external
 * 0-conf root in g_mock_utxos) to enforce Core/Sequentia's 101-kvB package cap. */
static u64 mock_tx_ancestors_vsize(const struct bitcoin_tx *tx)
{
	size_t n = tal_count(g_mock_mempool);
	bool *vis = tal_arrz(tmpctx, bool, n);
	size_t *q = tal_arr(tmpctx, size_t, n);
	size_t qh = 0, qt = 0;
	u64 total = (u64)((bitcoin_tx_weight(tx) + 3) / 4);

	for (size_t j = 0; j < tx->wtx->num_inputs; j++) {
		struct bitcoin_outpoint op;
		int pi;

		bitcoin_tx_input_get_outpoint(tx, j, &op);
		pi = mock_mempool_find(&op.txid);
		if (pi >= 0 && !vis[pi]) {
			vis[pi] = true;
			q[qt++] = (size_t)pi;
			total += (u64)((bitcoin_tx_weight(g_mock_mempool[pi].tx)
					+ 3) / 4);
		} else if (pi < 0) {
			for (size_t u = 0; u < tal_count(g_mock_utxos); u++) {
				if (g_mock_utxos[u].confirmations == 0
				    && bitcoin_txid_eq(&g_mock_utxos[u].op.txid,
						       &op.txid)) {
					total += g_mock_utxos[u].ancestor_vsize;
					break;
				}
			}
		}
	}
	while (qh < qt) {
		const struct bitcoin_tx *cur = g_mock_mempool[q[qh++]].tx;

		for (size_t j = 0; j < cur->wtx->num_inputs; j++) {
			struct bitcoin_outpoint op;
			int pi;

			bitcoin_tx_input_get_outpoint(cur, j, &op);
			pi = mock_mempool_find(&op.txid);
			if (pi >= 0 && !vis[pi]) {
				vis[pi] = true;
				q[qt++] = (size_t)pi;
				total += (u64)((bitcoin_tx_weight(
							g_mock_mempool[pi].tx)
						+ 3) / 4);
			} else if (pi < 0) {
				for (size_t u = 0; u < tal_count(g_mock_utxos); u++) {
					if (g_mock_utxos[u].confirmations == 0
					    && bitcoin_txid_eq(&g_mock_utxos[u].op.txid,
							       &op.txid)) {
						total += g_mock_utxos[u].ancestor_vsize;
						break;
					}
				}
			}
		}
	}
	return total;
}

static void mock_confirm_mempool_tx(const tal_t *ctx,
				    const struct bitcoin_txid *txid)
{
	int idx = mock_mempool_find(txid);
	struct bitcoin_tx *tx;

	assert(idx >= 0);
	tx = g_mock_mempool[idx].tx;

	/* Assert no unconfirmed parent remains in mempool (valid block order). */
	for (size_t i = 0; i < tx->wtx->num_inputs; i++) {
		struct bitcoin_outpoint op;
		bitcoin_tx_input_get_outpoint(tx, i, &op);
		assert(mock_mempool_find(&op.txid) < 0);
	}

	for (size_t i = 0; i < tx->wtx->num_inputs; i++) {
		struct bitcoin_outpoint op;
		bitcoin_tx_input_get_outpoint(tx, i, &op);
		for (size_t j = 0; j < tal_count(g_mock_utxos); j++)
			if (bitcoin_outpoint_eq(&g_mock_utxos[j].op, &op))
				g_mock_utxos[j].spent_confirmed = true;
	}
	for (size_t i = 1; i + 1 < tx->wtx->num_outputs; i++) {
		const struct wally_tx_output *o = &tx->wtx->outputs[i];
		struct amount_asset a = wally_tx_output_get_amount(o);
		struct mock_utxo u;

		if (o->script_len == 0)
			continue;
		u.op.txid = *txid;
		u.op.n = (u32)i;
		u.value = a.value;
		memcpy(u.asset33, a.asset, 33);
		u.asset_hex = asset33_to_rpchex(ctx, a.asset);
		u.spk = tal_dup_arr(ctx, u8, o->script, o->script_len, 0);
		u.confirmations = 1;
		u.ancestor_count = 0;
		u.descendant_count = 0;
		u.spendable = true;
		u.safe = true;
		u.spent_confirmed = false;
		tal_arr_expand(&g_mock_utxos, u);
	}
	tal_arr_expand(&g_mock_confirmed_txids, *txid);
	for (size_t k = (size_t)idx + 1; k < tal_count(g_mock_mempool); k++)
		g_mock_mempool[k - 1] = g_mock_mempool[k];
	tal_resize(&g_mock_mempool, tal_count(g_mock_mempool) - 1);
}

/* Reorg a previously confirmed tx back into the mempool. */
static void mock_reorg_confirmed_to_mempool(const struct bitcoin_txid *txid,
					    struct bitcoin_tx *tx,
					    u64 fee_atoms,
					    const u8 fee_asset33[33])
{
	struct mock_mempool_tx ent;
	u64 rate = asset_rate(asset33_to_rpchex(tmpctx, fee_asset33));

	for (size_t i = 0; i < tal_count(g_mock_confirmed_txids); i++) {
		if (bitcoin_txid_eq(&g_mock_confirmed_txids[i], txid)) {
			for (size_t k = i + 1; k < tal_count(g_mock_confirmed_txids); k++)
				g_mock_confirmed_txids[k - 1] = g_mock_confirmed_txids[k];
			tal_resize(&g_mock_confirmed_txids,
				   tal_count(g_mock_confirmed_txids) - 1);
			break;
		}
	}
	/* Unspend inputs & remove confirmed change outputs of txid. */
	for (size_t i = 0; i < tx->wtx->num_inputs; i++) {
		struct bitcoin_outpoint op;
		bitcoin_tx_input_get_outpoint(tx, i, &op);
		for (size_t j = 0; j < tal_count(g_mock_utxos); j++)
			if (bitcoin_outpoint_eq(&g_mock_utxos[j].op, &op))
				g_mock_utxos[j].spent_confirmed = false;
	}
	for (size_t i = 0; i < tal_count(g_mock_utxos); ) {
		if (bitcoin_txid_eq(&g_mock_utxos[i].op.txid, txid)) {
			for (size_t k = i + 1; k < tal_count(g_mock_utxos); k++)
				g_mock_utxos[k - 1] = g_mock_utxos[k];
			tal_resize(&g_mock_utxos, tal_count(g_mock_utxos) - 1);
			continue;
		}
		i++;
	}
	ent.txid = *txid;
	ent.txid_hex = fmt_bitcoin_txid(g_state_ctx, txid);
	ent.tx = tx;
	ent.fee_atoms = fee_atoms;
	ent.fee_ref = fee_to_ref_floor(amount_sat(fee_atoms),
				       rate).satoshis; /* Raw: mock */
	memcpy(ent.fee_asset33, fee_asset33, 33);
	tal_arr_expand(&g_mock_mempool, ent);
}

static char *mock_run_cliv_ex(const tal_t *ctx, const char **args,
			      int *exit_code)
{
	size_t mi = 1;
	const char *method = NULL;

	if (exit_code)
		*exit_code = 0;
	while (args[mi]) {
		if (args[mi][0] != '-') {
			method = args[mi];
			break;
		}
		mi++;
	}
	assert(method != NULL);

	if (streq(method, "getfeeexchangerates")) {
		if (!g_mock_rates_json) {
			if (exit_code)
				*exit_code = 1;
			return NULL;
		}
		return tal_strdup(ctx, g_mock_rates_json);
	}

	if (streq(method, "dumpassetlabels"))
		return tal_strdup(ctx, "{}");

	if (streq(method, "scantxoutset")) {
		if (g_mock_fail_scantxoutset) {
			if (exit_code)
				*exit_code = 1;
			return NULL;
		}
		if (g_mock_scantxoutset_json)
			return tal_strdup(ctx, g_mock_scantxoutset_json);
		return tal_strdup(ctx, "{\"success\":true,\"unspents\":[]}");
	}

	if (streq(method, "abandontransaction")) {
		struct bitcoin_txid txid;
		const char *hex = args[mi + 1];

		if (!hex || !bitcoin_txid_from_hex(hex, strlen(hex), &txid)
		    || mock_mempool_find(&txid) >= 0
		    || mock_txid_confirmed(&txid)) {
			if (exit_code)
				*exit_code = 5;
			return NULL;
		}
		for (size_t i = 0; i < tal_count(g_mock_wallet_txs); i++)
			if (bitcoin_txid_eq(&g_mock_wallet_txs[i].txid, &txid))
				g_mock_wallet_txs[i].abandoned = true;
		return tal_strdup(ctx, "");
	}

	if (streq(method, "listunspent")) {
		char *out = tal_strdup(ctx, "[");
		bool first = true;
		s64 minconf = args[mi + 1] ? atol(args[mi + 1]) : 1;

		for (size_t i = 0; i < tal_count(g_mock_utxos); i++) {
			const struct mock_utxo *u = &g_mock_utxos[i];
			u64 whole, frac;

			if (u->spent_confirmed || u->confirmations < minconf)
				continue;
			/* Mirror Core/Elements CWallet::IsSpent(): hide coins
			 * spent by an unabandoned 0-conf wallet tx even after
			 * mempool eviction, until abandontransaction runs. */
			if (!g_mock_wallet_lags_mempool
			    && (mock_outpoint_spent_in_mempool(&u->op, NULL)
				|| mock_outpoint_spent_by_wallet_tx(&u->op)))
				continue;
			whole = u->value / 100000000ULL;
			frac = u->value % 100000000ULL;
			tal_append_fmt(&out,
				       "%s{\"txid\":\"%s\",\"vout\":%u,"
				       "\"scriptPubKey\":\"%s\","
				       "\"amount\":%"PRIu64".%08"PRIu64","
				       "\"asset\":\"%s\","
				       "\"confirmations\":%"PRId64","
				       "\"spendable\":%s,\"safe\":%s%s}",
				       first ? "" : ",",
				       fmt_bitcoin_txid(tmpctx, &u->op.txid),
				       u->op.n,
				       tal_hex(tmpctx, u->spk),
				       whole, frac,
				       u->asset_hex,
				       u->confirmations,
				       u->spendable ? "true" : "false",
				       u->safe ? "true" : "false",
				       u->confirmations == 0
				       ? tal_fmt(tmpctx, ",\"ancestorcount\":%u",
						 u->ancestor_count)
				       : "");
			first = false;
		}
		if (g_mock_expose_tracked_0conf && minconf == 0) {
			/* Optionally expose mempool change outputs as if the
			 * wallet listed them at 0 confs (tests dedup/package cap). */
			for (size_t i = 0; i < tal_count(g_mock_mempool); i++) {
				const struct bitcoin_tx *tx = g_mock_mempool[i].tx;

				for (size_t j = 1; j + 1 < tx->wtx->num_outputs; j++) {
					const struct wally_tx_output *o
						= &tx->wtx->outputs[j];
					struct amount_asset a;
					struct bitcoin_outpoint op;
					u64 whole, frac;

					if (o->script_len == 0)
						continue;
					op.txid = g_mock_mempool[i].txid;
					op.n = (u32)j;
					if (mock_outpoint_spent_in_mempool(&op, NULL))
						continue;
					a = wally_tx_output_get_amount(o);
					whole = a.value / 100000000ULL;
					frac = a.value % 100000000ULL;
					tal_append_fmt(&out,
						       "%s{\"txid\":\"%s\",\"vout\":%u,"
						       "\"scriptPubKey\":\"%s\","
						       "\"amount\":%"PRIu64".%08"PRIu64","
						       "\"asset\":\"%s\","
						       "\"confirmations\":0,"
						       "\"ancestorcount\":1,"
						       "\"spendable\":true,\"safe\":true}",
						       first ? "" : ",",
						       g_mock_mempool[i].txid_hex,
						       (u32)j,
						       tal_hexstr(tmpctx, o->script,
								  o->script_len),
						       whole, frac,
						       asset33_to_rpchex(tmpctx, a.asset));
					first = false;
				}
			}
		}
		tal_append_fmt(&out, "]");
		return out;
	}

	if (streq(method, "signrawtransactionwithwallet")) {
		const char *hex = args[mi + 1];
		struct bitcoin_tx *tx;
		u8 **wit;
		u8 *raw;
		char *shex;

		if (g_mock_fail_sign) {
			if (exit_code)
				*exit_code = 1;
			return NULL;
		}
		tx = bitcoin_tx_from_hex(tmpctx, hex, strlen(hex));
		if (!tx || tx->wtx->num_inputs == 0)
			return tal_fmt(ctx, "{\"hex\":\"%s\",\"complete\":false}",
				       hex);
		/* Attach a realistic P2WPKH witness (72B sig + 33B pubkey =
		 * 108 wu) to the fee input so bitcoin_tx_weight(stx) matches
		 * a real wallet-signed transaction. */
		wit = tal_arr(tmpctx, u8 *, 2);
		wit[0] = tal_arrz(wit, u8, 72);
		wit[1] = tal_arrz(wit, u8, 33);
		bitcoin_tx_input_set_witness(tx, tx->wtx->num_inputs - 1, wit);
		raw = linearize_tx(tmpctx, tx);
		shex = tal_hexstr(tmpctx, raw, tal_bytelen(raw));
		return tal_fmt(ctx, "{\"hex\":\"%s\",\"complete\":false}", shex);
	}

	if (streq(method, "getmempoolentry")) {
		struct bitcoin_txid txid;
		const char *hex = args[mi + 1];
		int midx;

		if (g_mock_fail_mempool_rpc) {
			if (exit_code)
				*exit_code = 1;	/* transient RPC error */
			return NULL;
		}
		if (!bitcoin_txid_from_hex(hex, strlen(hex), &txid)) {
			if (exit_code)
				*exit_code = SPD_CLI_EXIT_NOT_FOUND;
			return NULL;
		}
		midx = mock_mempool_find(&txid);
		if (midx >= 0) {
			size_t vs = (bitcoin_tx_weight(g_mock_mempool[midx].tx) + 3) / 4;
			return tal_fmt(ctx, "{\"vsize\":%zu,\"ancestorcount\":1,"
				       "\"descendantcount\":1,"
				       "\"ancestorsize\":%zu,"
				       "\"descendantsize\":%zu}",
				       vs, vs, vs);
		}
		for (size_t i = 0; i < tal_count(g_mock_utxos); i++) {
			if (g_mock_utxos[i].confirmations == 0
			    && bitcoin_txid_eq(&g_mock_utxos[i].op.txid, &txid))
				return tal_fmt(ctx, "{\"vsize\":%"PRIu64","
					       "\"ancestorcount\":%u,"
					       "\"descendantcount\":%u,"
					       "\"ancestorsize\":%"PRIu64","
					       "\"descendantsize\":%"PRIu64"}",
					       g_mock_utxos[i].ancestor_vsize,
					       g_mock_utxos[i].ancestor_count,
					       g_mock_utxos[i].descendant_count,
					       g_mock_utxos[i].ancestor_vsize,
					       g_mock_utxos[i].descendant_vsize);
		}
		if (exit_code)
			*exit_code = SPD_CLI_EXIT_NOT_FOUND;
		return NULL;
	}

	if (streq(method, "getrawtransaction")) {
		struct bitcoin_txid txid;
		const char *hex = args[mi + 1];

		if (g_mock_fail_rawtx_rpc) {
			if (exit_code)
				*exit_code = 1;
			return NULL;
		}
		if (!bitcoin_txid_from_hex(hex, strlen(hex), &txid)) {
			if (exit_code)
				*exit_code = SPD_CLI_EXIT_NOT_FOUND;
			return NULL;
		}
		if (mock_txid_confirmed(&txid))
			return tal_strdup(ctx, "{\"confirmations\":1}");
		for (size_t i = 0; i < tal_count(g_mock_disconnected_txids); i++)
			if (bitcoin_txid_eq(&g_mock_disconnected_txids[i], &txid))
				return tal_strdup(ctx,
						  "{\"blockhash\":\"1111111111111111111111111111111111111111111111111111111111111111\","
						  "\"confirmations\":0}");
		if (mock_mempool_find(&txid) >= 0)
			return tal_strdup(ctx, "{\"txid\":\"ok\"}");
		if (exit_code)
			*exit_code = SPD_CLI_EXIT_NOT_FOUND;
		return NULL;
	}

	if (streq(method, "gettxout")) {
		const char *txid_hex = args[mi + 1];
		u32 vout = (u32)strtoul(args[mi + 2], NULL, 10);
		bool include_mempool = args[mi + 3] && streq(args[mi + 3], "true");
		struct bitcoin_outpoint op;

		if (!bitcoin_txid_from_hex(txid_hex, strlen(txid_hex), &op.txid))
			return tal_strdup(ctx, "null");
		for (size_t i = 0; i < tal_count(g_mock_spent_commit_txids); i++)
			if (bitcoin_txid_eq(&g_mock_spent_commit_txids[i], &op.txid))
				return tal_strdup(ctx, "null");
		op.n = vout;
		if (include_mempool) {
			bool is_unconf = false;
			if (mock_outpoint_spent_in_mempool(&op, NULL))
				return tal_strdup(ctx, "null");
			if (mock_outpoint_exists(&op, &is_unconf))
				return tal_strdup(ctx, "{\"bestblock\":\"00\"}");
			return tal_strdup(ctx, "null");
		}
		for (size_t i = 0; i < tal_count(g_mock_utxos); i++) {
			if (bitcoin_outpoint_eq(&g_mock_utxos[i].op, &op)) {
				return g_mock_utxos[i].spent_confirmed
					? tal_strdup(ctx, "null")
					: tal_strdup(ctx, "{\"bestblock\":\"00\"}");
			}
		}
		return tal_strdup(ctx, "{\"bestblock\":\"00\"}");
	}

	if (streq(method, "sendrawtransaction")) {
		const char *hex = args[mi + 1];
		struct bitcoin_tx *tx;
		struct bitcoin_txid txid;
		u64 fee_atoms = 0, fee_ref = 0, rate;
		u8 fee_asset33[33];
		bool fee_in_unconf = false;
		struct bitcoin_txid *conflicts = tal_arr(tmpctx, struct bitcoin_txid, 0);

		g_mock_send_calls++;
		if (g_mock_reject_next_send) {
			g_mock_reject_next_send = false;
			if (exit_code)
				*exit_code = 26;
			return NULL;
		}
		tx = bitcoin_tx_from_hex(g_state_ctx, hex, strlen(hex));
		if (!tx) {
			if (exit_code)
				*exit_code = 22;
			return NULL;
		}
		bitcoin_txid(tx, &txid);
		if (mock_mempool_find(&txid) >= 0) {
			if (exit_code)
				*exit_code = 27;
			return NULL;
		}

		memset(fee_asset33, 0, sizeof(fee_asset33));
		for (size_t i = 0; i < tx->wtx->num_outputs; i++) {
			if (tx->wtx->outputs[i].script_len == 0) {
				struct amount_asset a
					= wally_tx_output_get_amount(&tx->wtx->outputs[i]);
				fee_atoms = a.value;
				memcpy(fee_asset33, a.asset, 33);
			}
		}
		rate = asset_rate(asset33_to_rpchex(tmpctx, fee_asset33));
		if (rate == 0) {
			if (exit_code)
				*exit_code = 26;
			return NULL;	/* fee asset not accepted! */
		}
		/* Floor ConvertAmountToValue((atoms * rate) / 1e8). */
		fee_ref = fee_to_ref_floor(amount_sat(fee_atoms),
					   rate).satoshis; /* Raw: mock */

		/* Real Sequentia GetDustThreshold on fee-change outputs:
		 * Elements P2WPKH output (~66B) + spend input (67B) = 133B *
		 * 3000 sat/kvB = 399 ref sats, converted via ceil(399*1e8/rate). */
		{
			struct amount_sat dust_thresh
				= amount_sat_in_asset(AMOUNT_SAT(399), rate);
			size_t first_change = tx->wtx->num_inputs > 0
				? tx->wtx->num_inputs - 1 : 0;

			for (size_t i = first_change; i < tx->wtx->num_outputs; i++) {
				const struct wally_tx_output *o
					= &tx->wtx->outputs[i];
				struct amount_asset oa;

				if (o->script_len == 0)
					continue;
				oa = wally_tx_output_get_amount(o);
				if (oa.value < dust_thresh.satoshis) { /* Raw: dust */
					if (exit_code)
						*exit_code = 26;
					return NULL;	/* 64: dust */
				}
			}
		}

		/* Independent relay floor check (~250 ref atoms/kw) and
		 * 101-kvB package ancestor vsize cap. */
		{
			size_t vsize = (bitcoin_tx_weight(tx) + 3) / 4;
			u64 min_ref = (vsize * 1000 + 999) / 1000;
			if (fee_ref < min_ref) {
				if (exit_code)
					*exit_code = 26;
				return NULL;
			}
		}

		for (size_t i = 0; i < tx->wtx->num_inputs; i++) {
			struct bitcoin_outpoint op;
			int cidx = -1;
			bool is_unconf = false;

			bitcoin_tx_input_get_outpoint(tx, i, &op);
			if (i == tx->wtx->num_inputs - 1) {
				if (!mock_outpoint_exists(&op, &is_unconf)) {
					if (exit_code)
						*exit_code = 25;
					return NULL;
				}
				fee_in_unconf = is_unconf;
			}
			if (mock_outpoint_spent_in_mempool(&op, &cidx)) {
				struct bitcoin_txid ctxid = g_mock_mempool[cidx].txid;
				struct bitcoin_outpoint in0_new, in0_old;
				bool dup = false, signals_rbf = false;

				bitcoin_tx_input_get_outpoint(tx, 0, &in0_new);
				bitcoin_tx_input_get_outpoint(g_mock_mempool[cidx].tx,
							      0, &in0_old);
				if (!bitcoin_outpoint_eq(&in0_new, &in0_old)) {
					if (exit_code)
						*exit_code = 26;
					return NULL;	/* txn-mempool-conflict */
				}
				for (size_t m = 0; m < g_mock_mempool[cidx].tx->wtx->num_inputs; m++)
					if (g_mock_mempool[cidx].tx->wtx->inputs[m].sequence < 0xFFFFFFFEU)
						signals_rbf = true;
				if (!signals_rbf) {
					if (exit_code)
						*exit_code = 26;
					return NULL;
				}
				for (size_t k = 0; k < tal_count(conflicts); k++)
					if (bitcoin_txid_eq(&conflicts[k], &ctxid))
						dup = true;
				if (!dup)
					tal_arr_expand(&conflicts, ctxid);
			}
		}

		if (tal_count(conflicts) == 0
		    && mock_tx_ancestors_vsize(tx) > 101000) {
			if (exit_code)
				*exit_code = 26;
			return NULL;	/* too-long-mempool-chain (size) */
		}

		if (tal_count(conflicts) > 0) {
			u64 evicted_ref = 0;
			size_t vsize = (bitcoin_tx_weight(tx) + 3) / 4;
			u64 inc_ref = (vsize * 1000 + 999) / 1000;
			u64 new_cfee = (fee_ref * 1000) / vsize;

			/* BIP125 rule 2: replacement must not add a new unconfirmed
			 * input not already spent by the replaced tx. */
			if (fee_in_unconf) {
				struct bitcoin_outpoint new_fee_op;
				bool existed = false;

				bitcoin_tx_input_get_outpoint(tx, tx->wtx->num_inputs - 1,
							      &new_fee_op);
				for (size_t k = 0; k < tal_count(conflicts); k++) {
					int ci = mock_mempool_find(&conflicts[k]);
					const struct bitcoin_tx *old = g_mock_mempool[ci].tx;

					for (size_t m = 0; m < old->wtx->num_inputs; m++) {
						struct bitcoin_outpoint oop;
						bitcoin_tx_input_get_outpoint(old, m, &oop);
						if (bitcoin_outpoint_eq(&oop, &new_fee_op))
							existed = true;
					}
				}
				if (!existed) {
					if (exit_code)
						*exit_code = 26;
					return NULL;
				}
			}

			for (size_t k = 0; k < tal_count(conflicts); k++) {
				int ci = mock_mempool_find(&conflicts[k]);
				size_t old_vsize = (bitcoin_tx_weight(g_mock_mempool[ci].tx)
						    + 3) / 4;
				u64 old_ref = mock_live_mempool_fee_ref(
					&g_mock_mempool[ci]);
				u64 old_cfee = (old_ref * 1000) / old_vsize;
				/* BIP125 PaysMoreThanConflicts using integer
				 * CFeeRate (nSatoshisPerK = fee_ref*1000/vsize). */
				if (new_cfee <= old_cfee) {
					if (exit_code)
						*exit_code = 26;
					return NULL;
				}
				evicted_ref += mock_evicted_ref_fee_sum(&conflicts[k]);
			}
			if (fee_ref < evicted_ref + inc_ref) {
				if (exit_code)
					*exit_code = 26;
				return NULL;
			}
			for (size_t k = 0; k < tal_count(conflicts); k++)
				mock_mempool_evict_with_descendants(&conflicts[k]);
		}

		{
			struct mock_mempool_tx ent;
			struct mock_wallet_tx wtx;

			ent.txid = txid;
			ent.txid_hex = fmt_bitcoin_txid(g_state_ctx, &txid);
			ent.tx = tx;
			ent.fee_atoms = fee_atoms;
			ent.fee_ref = fee_ref;
			memcpy(ent.fee_asset33, fee_asset33, 33);
			tal_arr_expand(&g_mock_mempool, ent);

			wtx.txid = txid;
			bitcoin_tx_input_get_outpoint(tx, tx->wtx->num_inputs - 1,
						      &wtx.spent_fee_op);
			wtx.abandoned = false;
			tal_arr_expand(&g_mock_wallet_txs, wtx);
			if (g_mock_ambiguous_send) {
				/* Simulate node accepting tx then RPC dropping. */
				g_mock_ambiguous_send = false;
				if (exit_code)
					*exit_code = 1;
				return NULL;
			}
			return tal_strdup(ctx, ent.txid_hex);
		}
	}

	abort();
}

static struct spd_blob *make_justice_blob(const tal_t *ctx, u8 commit_byte,
					  u32 vout, u64 sats,
					  const u8 asset33[33])
{
	struct spd_blob *b = tal(ctx, struct spd_blob);
	struct bitcoin_outpoint op;
	u8 *recov_spk = make_p2wpkh_spk(tmpctx, (u8)(0x80 + commit_byte));
	u8 **wit;

	memset(&op.txid, commit_byte, sizeof(op.txid));
	op.n = vout;

	b->kind = WT_TMPL_TO_LOCAL_PENALTY;
	b->commit_num = 1;
	b->output_index = vout;
	b->amount = amount_sat(sats);
	b->deadline_delta = 144;
	b->wscript = tal_arrz(b, u8, 34);
	b->tx = bitcoin_tx(b, chainparams, 1, 1, 0);
	bitcoin_tx_set_output_asset(b->tx, asset33);
	bitcoin_tx_add_input(b->tx, &op, 0xFFFFFFFF, NULL, b->amount, NULL,
			     b->wscript);
	wit = tal_arr(tmpctx, u8 *, 2);
	wit[0] = tal_arrz(wit, u8, 72);
	wit[1] = tal_dup_talarr(wit, u8, b->wscript);
	bitcoin_tx_input_set_witness(b->tx, 0, wit);
	bitcoin_tx_add_output(b->tx, recov_spk, NULL, b->amount);
	bitcoin_tx_finalize(b->tx);
	return b;
}

static struct revoked_commit *make_breach_n(const tal_t *ctx, u8 commit_byte,
					    size_t n_blobs,
					    const u8 asset33[33])
{
	struct revoked_commit *rc = tal(ctx, struct revoked_commit);
	struct bitcoin_txid txid;

	memset(&txid, commit_byte, sizeof(txid));
	rc->locator = fmt_bitcoin_txid(rc, &txid);
	rc->dir = tal_strdup(rc, "/nonexistent");
	rc->blobs = tal_arr(rc, struct spd_blob *, n_blobs);
	for (size_t i = 0; i < n_blobs; i++)
		rc->blobs[i] = make_justice_blob(rc, commit_byte, (u32)i,
						 500000, asset33);
	rc->confirmations = 1;
	return rc;
}

static struct revoked_commit *make_breach(const tal_t *ctx, u8 commit_byte,
					  const u8 asset33[33])
{
	return make_breach_n(ctx, commit_byte, 1, asset33);
}

/* Test 1: Multiple confirmed coins -> distinct selection, asset fallback,
 * RBF reuses own coin, confirm/failure releases reservation. */
static void test_multi_confirmed_and_fallback(void)
{
	u8 asset_a[33], asset_b[33];
	char *hex_a, *hex_b;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x11);
	struct revoked_commit *rc1, *rc2, *rc3, *rc4;
	struct justice_state *st1, *st2, *st3, *st4;

	mock_reset(tmpctx);
	make_asset(0xaa, asset_a, &hex_a, tmpctx);
	make_asset(0xbb, asset_b, &hex_b, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000,\"%s\":100000000}",
				    hex_a, hex_b);
	refresh_rates();

	g_mock_wallet_lags_mempool = true;
	mock_add_utxo(tmpctx, 0x01, 0, 200000, asset_a, spk, 6, 0);
	mock_add_utxo(tmpctx, 0x02, 0, 100000, asset_a, spk, 6, 0);
	mock_add_utxo(tmpctx, 0x03, 0, 300000, asset_b, spk, 6, 0);

	rc1 = make_breach(tmpctx, 0x10, asset_a);
	rc2 = make_breach(tmpctx, 0x20, asset_a);
	rc3 = make_breach(tmpctx, 0x30, asset_a);

	defend_breach(rc1, 1, "tip1", true, 144);
	defend_breach(rc2, 1, "tip1", true, 144);
	defend_breach(rc3, 1, "tip1", true, 144);

	assert(tal_count(g_mock_mempool) == 3);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	st3 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc3->locator));
	assert(st1 && st2 && st3);

	assert(st1->have_feeutxo && st1->feeutxo_val == 200000);
	assert(st2->have_feeutxo && st2->feeutxo_val == 100000);
	assert(st3->have_feeutxo && st3->feeutxo_val == 300000);
	assert(memcmp(st1->fee_asset33, asset_a, 33) == 0);
	assert(memcmp(st2->fee_asset33, asset_a, 33) == 0);
	assert(memcmp(st3->fee_asset33, asset_b, 33) == 0);
	assert(!bitcoin_outpoint_eq(&st1->feeutxo, &st2->feeutxo));
	assert(!bitcoin_outpoint_eq(&st1->feeutxo, &st3->feeutxo));
	assert(!bitcoin_outpoint_eq(&st2->feeutxo, &st3->feeutxo));

	{
		size_t before = g_mock_send_calls;
		defend_breach(rc1, 1, "tip1", true, 144);
		assert(g_mock_send_calls == before);
	}

	{
		struct bitcoin_outpoint orig_op = st1->feeutxo;
		struct amount_sat orig_fee = st1->fee_paid;

		defend_breach(rc1, 2, "tip2", true, 144);
		assert(st1->have_feeutxo);
		assert(bitcoin_outpoint_eq(&st1->feeutxo, &orig_op));
		assert(amount_sat_greater(st1->fee_paid, orig_fee));
		assert(st1->rung == 2);
		assert(tal_count(g_mock_mempool) == 3);
	}

	mock_confirm_mempool_tx(tmpctx, &st1->broadcast_txid_bin);
	spd_reconcile_states(true);
	assert(!st1->have_feeutxo && st1->confirmed);

	rc4 = make_breach(tmpctx, 0x40, asset_a);
	g_mock_reject_next_send = true;
	defend_breach(rc4, 1, "tip2", true, 144);
	st4 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc4->locator));
	assert(st4 != NULL);
	assert(!st4->have_feeutxo && !st4->have_broadcast_txid);
}

/* Test 2 & 3: Single-coin wallet with 3 simultaneous breaches -> change
 * splitting + unconfirmed chaining funds all 3 in the same block, AND parent
 * RBF evicts + immediately re-funds children even in child-first order, AND
 * parent confirmation promotes children! */
static void test_single_coin_simultaneous_and_parent_rbf(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x22);
	struct revoked_commit *rc1, *rc2, *rc3;
	struct justice_state *st1, *st2, *st3;
	struct bitcoin_txid tx1_v1, tx2_v1, tx3_v1;
	struct bitcoin_outpoint u0;

	mock_reset(tmpctx);
	make_asset(0xcc, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();

	mock_add_utxo(tmpctx, 0x05, 0, 100000000ULL, asset_a, spk, 6, 0);
	memset(&u0.txid, 0x05, sizeof(u0.txid));
	u0.n = 0;

	rc1 = make_breach(tmpctx, 0x51, asset_a);
	rc2 = make_breach(tmpctx, 0x52, asset_a);
	rc3 = make_breach(tmpctx, 0x53, asset_a);

	defend_breach(rc1, 1, "blockH", true, 144);
	defend_breach(rc2, 1, "blockH", true, 144);
	defend_breach(rc3, 1, "blockH", true, 144);

	assert(tal_count(g_mock_mempool) == 3);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	st3 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc3->locator));
	assert(st1 && st2 && st3);

	assert(bitcoin_outpoint_eq(&st1->feeutxo, &u0));
	assert(!st1->feeutxo_unconfirmed);
	assert(tal_count(st1->changes) == SPD_CHANGE_SPLIT_MAX);
	assert(st2->feeutxo_unconfirmed && st2->feeutxo_depth == 1);
	assert(st3->feeutxo_unconfirmed && st3->feeutxo_depth == 1);
	assert(bitcoin_txid_eq(&st2->feeutxo.txid, &st1->broadcast_txid_bin));
	assert(bitcoin_txid_eq(&st3->feeutxo.txid, &st1->broadcast_txid_bin));
	assert(st2->feeutxo.n != st3->feeutxo.n);

	tx1_v1 = st1->broadcast_txid_bin;
	tx2_v1 = st2->broadcast_txid_bin;
	tx3_v1 = st3->broadcast_txid_bin;

	/* Next block, worst-case child-first iteration order. */
	g_current_tip_height = 101;
	spd_reconcile_states(true);
	for (int pass = 0; pass < 4; pass++) {
		g_deferred_unfunded = false;
		g_pass_progress = false;
		defend_breach(rc2, 2, "blockH1", true, 144);
		defend_breach(rc3, 2, "blockH1", true, 144);
		defend_breach(rc1, 2, "blockH1", true, 144);
		if (!g_pass_progress
		    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
			break;
	}

	assert(tal_count(g_mock_mempool) == 3);
	assert(st1->have_broadcast_txid && !bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_v1));
	assert(bitcoin_outpoint_eq(&st1->feeutxo, &u0));
	assert(st2->have_broadcast_txid && !bitcoin_txid_eq(&st2->broadcast_txid_bin, &tx2_v1));
	assert(st3->have_broadcast_txid && !bitcoin_txid_eq(&st3->broadcast_txid_bin, &tx3_v1));
	assert(bitcoin_txid_eq(&st2->feeutxo.txid, &st1->broadcast_txid_bin));
	assert(bitcoin_txid_eq(&st3->feeutxo.txid, &st1->broadcast_txid_bin));
	assert(st2->feeutxo.n != st3->feeutxo.n);

	/* Parent confirms while children remain in mempool -> children promoted. */
	mock_confirm_mempool_tx(tmpctx, &st1->broadcast_txid_bin);
	spd_reconcile_states(true);
	assert(!st1->have_feeutxo && st1->confirmed);
	assert(st2->have_feeutxo && !st2->feeutxo_unconfirmed && st2->feeutxo_depth == 0);
	assert(st3->have_feeutxo && !st3->feeutxo_unconfirmed && st3->feeutxo_depth == 0);
	{
		struct bitcoin_outpoint op2 = st2->feeutxo;
		struct amount_sat fee2 = st2->fee_paid;

		defend_breach(rc2, 3, "blockH2", true, 144);
		assert(bitcoin_outpoint_eq(&st2->feeutxo, &op2));
		assert(amount_sat_greater(st2->fee_paid, fee2));
	}
}

/* Test 4: Small single coins fund simultaneous breaches; on next block parent
 * RBF must not evict live children or grandchildren when remaining change
 * cannot re-fund them, and evicted children reclaim change before new breaches. */
static void test_parent_rbf_does_not_strand_child(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x25);
	struct revoked_commit *rc1, *rc2;
	struct justice_state *st1, *st2;
	struct bitcoin_txid tx1_v1, tx2_v1;

	mock_reset(tmpctx);
	make_asset(0xc1, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x06, 0, 2600, asset_a, spk, 6, 0);

	rc1 = make_breach(tmpctx, 0x54, asset_a);
	rc2 = make_breach(tmpctx, 0x55, asset_a);
	defend_breach(rc1, 1, "tipS1", true, 144);
	defend_breach(rc2, 1, "tipS1", true, 144);
	assert(tal_count(g_mock_mempool) == 2);

	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	assert(st1->have_broadcast_txid && st2->have_broadcast_txid);
	tx1_v1 = st1->broadcast_txid_bin;
	tx2_v1 = st2->broadcast_txid_bin;

	/* Next block, parent-first: parent replacement would leave ~1,140 atoms
	 * (< ~1,405 needed to re-fund child), so parent RBF MUST be refused
	 * and BOTH transactions remain live in the mempool! */
	spd_reconcile_states(true);
	defend_breach(rc1, 2, "tipS2", true, 144);
	defend_breach(rc2, 2, "tipS2", true, 144);
	assert(tal_count(g_mock_mempool) == 2);
	assert(bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_v1));
	assert(st2->have_broadcast_txid);
	assert(mock_mempool_find(&tx1_v1) >= 0);
	assert(mock_mempool_find(&st2->broadcast_txid_bin) >= 0);
	(void)tx2_v1;

	/* Part B: 3-tx chain on a 4,000-atom coin -> parent RBF
	 * must not strand grandchild! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x08, 0, 4000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0x31, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0x32, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0x33, asset_a);
		struct justice_state *sta, *stb, *stc;
		struct bitcoin_txid txa1;

		defend_breach(a, 1, "tipG1", true, 144);
		defend_breach(b, 1, "tipG1", true, 144);
		defend_breach(c, 1, "tipG1", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));
		txa1 = sta->broadcast_txid_bin;

		spd_reconcile_states(true);
		defend_breach(a, 2, "tipG2", true, 144);
		defend_breach(b, 2, "tipG2", true, 144);
		defend_breach(c, 2, "tipG2", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		assert(bitcoin_txid_eq(&sta->broadcast_txid_bin, &txa1));
		assert(stb->have_broadcast_txid && stc->have_broadcast_txid);
	}

	/* Part C: 3-tx chain at 20 confs urgency on a 24,000-atom
	 * coin -> parent RBF must account for urgency-scaled child fees! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x09, 0, 24000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *p = make_breach(tmpctx, 0x34, asset_a);
		struct revoked_commit *a = make_breach(tmpctx, 0x35, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0x36, asset_a);
		struct justice_state *stp, *sta, *stb;
		struct bitcoin_txid txp1;

		defend_breach(p, 20, "tipU20", true, 144);
		defend_breach(a, 20, "tipU20", true, 144);
		defend_breach(b, 20, "tipU20", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		stp = spd_find_state(tal_fmt(tmpctx, "%s:justice", p->locator));
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));
		txp1 = stp->broadcast_txid_bin;

		spd_reconcile_states(true);
		defend_breach(p, 21, "tipU21", true, 144);
		defend_breach(a, 21, "tipU21", true, 144);
		defend_breach(b, 21, "tipU21", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		assert(bitcoin_txid_eq(&stp->broadcast_txid_bin, &txp1));
		assert(sta->have_broadcast_txid && stb->have_broadcast_txid);
	}

	/* Part D: Unrelated new breach C visited between parent A
	 * and evicted child B must not steal A's replacement change from B! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x0f, 0, 3500, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0x37, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0x38, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0x39, asset_a);
		struct justice_state *sta, *stb, *stc;

		defend_breach(a, 1, "tipP1", true, 144);
		defend_breach(b, 1, "tipP1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);

		/* Next block, order A, C (brand new!), B (evicted child of A). */
		g_current_tip_height = 101;
		spd_reconcile_states(true);
		for (int pass = 0; pass < 4; pass++) {
			g_deferred_unfunded = false;
			g_pass_progress = false;
			defend_breach(a, 2, "tipP2", true, 144);
			defend_breach(c, 1, "tipP2", true, 144);
			defend_breach(b, 2, "tipP2", true, 144);
			if (!g_pass_progress
			    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
				break;
		}
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));
		assert(sta->have_broadcast_txid && stb->have_broadcast_txid);
		assert(mock_mempool_find(&sta->broadcast_txid_bin) >= 0);
		assert(mock_mempool_find(&stb->broadcast_txid_bin) >= 0);
		(void)stc;
	}
}

/* Test 5: Single coin + 1-blob breach + 32-blob simultaneous breach in both
 * iteration orders -> no harmful fragmentation, both breaches are funded. */
static void test_heterogeneous_breach_sizes_no_fragmentation(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x26);

	make_asset(0xc2, asset_a, &hex_a, tmpctx);

	for (int order = 0; order < 2; order++) {
		struct revoked_commit *small_rc, *big_rc;
		struct justice_state *st_s, *st_b;

		mock_reset(tmpctx);
		g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
		refresh_rates();
		mock_add_utxo(tmpctx, (u8)(0x10 + order), 0, 20000, asset_a,
			      spk, 6, 0);

		small_rc = make_breach_n(tmpctx, (u8)(0x56 + order * 2), 1, asset_a);
		big_rc = make_breach_n(tmpctx, (u8)(0x57 + order * 2), 32, asset_a);

		if (order == 0) {
			defend_breach(small_rc, 1, "tipH", true, 144);
			defend_breach(big_rc, 1, "tipH", true, 144);
		} else {
			defend_breach(big_rc, 1, "tipH", true, 144);
			defend_breach(small_rc, 1, "tipH", true, 144);
		}

		assert(tal_count(g_mock_mempool) == 2);
		st_s = spd_find_state(tal_fmt(tmpctx, "%s:justice", small_rc->locator));
		st_b = spd_find_state(tal_fmt(tmpctx, "%s:justice", big_rc->locator));
		assert(st_s && st_s->have_broadcast_txid);
		assert(st_b && st_b->have_broadcast_txid);
	}

	/* 40,000-atom coin, base=max=1,000 sat/kw, 1-blob breach followed by
	 * 32-blob breach -> must not split below 32-blob need! */
	mock_reset(tmpctx);
	g_fee_base_perkw = 1000;
	g_fee_max_perkw = 1000;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x13, 0, 40000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *small_rc = make_breach_n(tmpctx, 0x5c, 1, asset_a);
		struct revoked_commit *big_rc = make_breach_n(tmpctx, 0x5d, 32, asset_a);
		struct justice_state *st_s, *st_b;

		defend_breach(small_rc, 1, "tipH3", true, 144);
		defend_breach(big_rc, 1, "tipH3", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		st_s = spd_find_state(tal_fmt(tmpctx, "%s:justice", small_rc->locator));
		st_b = spd_find_state(tal_fmt(tmpctx, "%s:justice", big_rc->locator));
		assert(st_s && st_s->have_broadcast_txid);
		assert(st_b && st_b->have_broadcast_txid);
		assert(tal_count(st_s->changes) == 1);
	}
}

/* Test 6: Replacement fees and relay floors must never exceed --fee-max-perkw. */
static void test_fee_max_perkw_ceiling_on_rbf(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x27);
	struct revoked_commit *rc;
	struct justice_state *st;
	struct bitcoin_txid tx1;
	struct amount_sat fee1;

	mock_reset(tmpctx);
	g_fee_base_perkw = FEERATE_FLOOR;
	g_fee_max_perkw = FEERATE_FLOOR;
	make_asset(0xc3, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x15, 0, 10000000ULL, asset_a, spk, 6, 0);

	rc = make_breach(tmpctx, 0x5a, asset_a);
	defend_breach(rc, 1, "tipM1", true, 144);
	assert(tal_count(g_mock_mempool) == 1);
	st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
	tx1 = st->broadcast_txid_bin;
	fee1 = st->fee_paid;

	/* Next block: replacing tx1 would require ~2x FEERATE_FLOOR, exceeding
	 * --fee-max-perkw=253 -> replacement MUST be refused, tx1 stays live. */
	defend_breach(rc, 2, "tipM2", true, 144);
	assert(tal_count(g_mock_mempool) == 1);
	assert(bitcoin_txid_eq(&st->broadcast_txid_bin, &tx1));
	assert(amount_sat_eq(st->fee_paid, fee1));

	/* --fee-max-perkw below FEERATE_FLOOR must not silently exceed the
	 * configured ceiling! */
	mock_reset(tmpctx);
	g_fee_base_perkw = 100;
	g_fee_max_perkw = 100;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x16, 0, 10000000ULL, asset_a, spk, 6, 0);
	rc = make_breach(tmpctx, 0x5b, asset_a);
	defend_breach(rc, 1, "tipM3", true, 144);
	assert(tal_count(g_mock_mempool) == 0);
}

/* Test 7: Transient RPC errors preserve live state, failed scantxoutset
 * preserves state, and a justice tx reorged from confirmed back into the
 * mempool restores its reservation & child depth. */
static void test_transient_rpc_errors_and_reorg_recovery(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x33);
	struct revoked_commit *rc1, *rc2;
	struct justice_state *st1, *st2;
	struct bitcoin_txid tx1_orig, tx2_orig;
	struct amount_sat fee1_orig;
	struct bitcoin_tx *tx1_copy;
	int idx1;

	mock_reset(tmpctx);
	make_asset(0xdd, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x07, 0, 50000000ULL, asset_a, spk, 6, 0);

	rc1 = make_breach(tmpctx, 0x61, asset_a);
	rc2 = make_breach(tmpctx, 0x62, asset_a);
	defend_breach(rc1, 1, "tipA", true, 144);
	defend_breach(rc2, 1, "tipA", true, 144);
	assert(tal_count(g_mock_mempool) == 2);

	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	tx1_orig = st1->broadcast_txid_bin;
	tx2_orig = st2->broadcast_txid_bin;
	fee1_orig = st1->fee_paid;
	idx1 = mock_mempool_find(&tx1_orig);
	assert(idx1 >= 0);
	tx1_copy = g_mock_mempool[idx1].tx;

	/* (a) Transient getmempoolentry RPC failure during reconciliation MUST
	 * NOT discard live parent or child state! */
	g_mock_fail_mempool_rpc = true;
	spd_reconcile_states(true);
	assert(st1->have_feeutxo && st1->have_broadcast_txid);
	assert(st2->have_feeutxo && st2->have_broadcast_txid);

	/* (b) Failed RBF + transient getmempoolentry error preserves state! */
	g_mock_reject_next_send = true;
	defend_breach(rc1, 2, "tipB", true, 144);
	assert(st1->have_feeutxo && st1->have_broadcast_txid);
	assert(bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_orig));
	assert(amount_sat_eq(st1->fee_paid, fee1_orig));
	assert(st2->have_feeutxo && st2->have_broadcast_txid);
	g_mock_fail_mempool_rpc = false;

	/* (c) Failed scantxoutset for TCOV breach MUST NOT release live state! */
	{
		struct revoked_commit *tcov_rc = make_breach(tmpctx, 0x61, asset_a);
		tcov_rc->blobs[0]->kind = WT_TMPL_TCOV_REVOKE;
		g_mock_fail_scantxoutset = true;
		defend_breach(tcov_rc, 2, "tipB", true, 144);
		g_mock_fail_scantxoutset = false;
		assert(st1->have_feeutxo && st1->have_broadcast_txid);
		assert(st2->have_feeutxo && st2->have_broadcast_txid);
	}

	/* (d) Confirm parent tx1, then REORG tx1 back into mempool -> st1's
	 * reservation, rung, and child unconfirmed depth are all restored! */
	mock_confirm_mempool_tx(tmpctx, &tx1_orig);
	spd_reconcile_states(true);
	assert(!st1->have_feeutxo && st1->confirmed);
	assert(st2->have_feeutxo && !st2->feeutxo_unconfirmed && st2->feeutxo_depth == 0);

	mock_reorg_confirmed_to_mempool(&tx1_orig, tx1_copy,
					fee1_orig.satoshis, /* Raw: mock */
					asset_a);
	spd_reconcile_states(true);
	assert(st1->have_feeutxo && !st1->confirmed);
	assert(bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_orig));
	assert(st1->rung == 1);
	assert(st2->feeutxo_unconfirmed && st2->feeutxo_depth == 1);

	/* (e) Definite external eviction (RPC -5) clears parent + child,
	 * preserving parent rung so next broadcast escalates cleanly. */
	mock_mempool_evict_with_descendants(&tx1_orig);
	assert(tal_count(g_mock_mempool) == 0);
	spd_reconcile_states(true);
	assert(!st1->have_feeutxo && !st1->have_broadcast_txid);
	assert(st1->rung == 1);
	assert(!st2->have_feeutxo && !st2->have_broadcast_txid);

	defend_breach(rc1, 2, "tipC", true, 144);
	defend_breach(rc2, 2, "tipC", true, 144);
	assert(tal_count(g_mock_mempool) == 2);
	(void)tx2_orig;
}

/* Test 8: Live delisting keeps package intact on rejected replacement and
 * atomically switches with reference-atom fee accounting when replacement
 * succeeds, even on the same block tip! */
static void test_live_delist_atomic_switch(void)
{
	u8 asset_a[33], asset_b[33];
	char *hex_a, *hex_b;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x44);
	struct revoked_commit *rc1, *rc2;
	struct justice_state *st1, *st2;
	struct bitcoin_txid tx1_a, tx2_a;

	mock_reset(tmpctx);
	make_asset(0xe1, asset_a, &hex_a, tmpctx);
	make_asset(0xe2, asset_b, &hex_b, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000,\"%s\":100000000}",
				    hex_a, hex_b);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x0a, 0, 50000000ULL, asset_a, spk, 6, 0);

	rc1 = make_breach(tmpctx, 0x73, asset_a);
	rc2 = make_breach(tmpctx, 0x74, asset_a);
	defend_breach(rc1, 1, "tipD1", true, 144);
	defend_breach(rc2, 1, "tipD1", true, 144);
	assert(tal_count(g_mock_mempool) == 2);

	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	tx1_a = st1->broadcast_txid_bin;
	tx2_a = st2->broadcast_txid_bin;

	/* Delist asset A WITHOUT evicting mempool txs; add asset B coin. */
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_b);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x0b, 0, 50000000ULL, asset_b, spk, 6, 0);

	/* First attempt fails -> original live package stays 100% intact! */
	g_mock_reject_next_send = true;
	defend_breach(rc1, 1, "tipD1", true, 144);
	assert(st1->have_feeutxo && st1->have_broadcast_txid);
	assert(bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_a));
	assert(memcmp(st1->fee_asset33, asset_a, 33) == 0);
	assert(st2->have_feeutxo && bitcoin_txid_eq(&st2->broadcast_txid_bin, &tx2_a));

	/* Second attempt on SAME tipD1 succeeds atomically (accounting for old
	 * asset-A parent + child fees via reference atoms!), evicts old tx1_a &
	 * tx2_a, and re-funds rc2 in asset B! */
	for (int pass = 0; pass < 4; pass++) {
		g_deferred_unfunded = false;
		g_pass_progress = false;
		defend_breach(rc1, 1, "tipD1", true, 144);
		defend_breach(rc2, 1, "tipD1", true, 144);
		if (!g_pass_progress
		    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
			break;
	}
	assert(tal_count(g_mock_mempool) == 2);
	assert(memcmp(st1->fee_asset33, asset_b, 33) == 0);
	assert(memcmp(st2->fee_asset33, asset_b, 33) == 0);
	assert(mock_mempool_find(&tx1_a) < 0);
	assert(mock_mempool_find(&tx2_a) < 0);
}

/* Test 9: A tiny confirmed coin (1,500 atoms) must not beat ample unconfirmed
 * change (Tier 2 > Tier 3); and when a breach is on a small coin that can no
 * longer escalate, it upgrades to a newly confirmed larger coin! */
static void test_small_confirmed_coin_does_not_trap_escalation(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x45);
	struct revoked_commit *rc1, *rc2;
	struct justice_state *st1, *st2;

	/* Part A: 1 BTC coin + 1,500-atom coin -> breach 2 picks ~0.25 BTC
	 * unconfirmed change (covers g_fee_max_perkw) instead of 1,500 coin! */
	mock_reset(tmpctx);
	make_asset(0xe3, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x20, 0, 100000000ULL, asset_a, spk, 6, 0);
	mock_add_utxo(tmpctx, 0x21, 0, 1500, asset_a, spk, 6, 0);

	rc1 = make_breach(tmpctx, 0x75, asset_a);
	rc2 = make_breach(tmpctx, 0x76, asset_a);
	defend_breach(rc1, 1, "tipU1", true, 144);
	defend_breach(rc2, 1, "tipU1", true, 144);
	assert(tal_count(g_mock_mempool) == 2);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	assert(st1->feeutxo_val == 100000000ULL);
	assert(st2->feeutxo_val > 20000000ULL);

	/* Part B: Only a 1,500-atom coin exists initially -> breach 1 uses it;
	 * when a 10,000,000-atom confirmed coin arrives next block and 1,500
	 * cannot fit the RBF bump, breach 1 upgrades cleanly to the big coin! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x22, 0, 1500, asset_a, spk, 6, 0);
	rc1 = make_breach(tmpctx, 0x77, asset_a);
	defend_breach(rc1, 1, "tipU2", true, 144);
	assert(tal_count(g_mock_mempool) == 1);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	assert(st1->feeutxo_val == 1500);

	mock_add_utxo(tmpctx, 0x23, 0, 10000000ULL, asset_a, spk, 1, 0);
	defend_breach(rc1, 5, "tipU3", true, 144);
	assert(tal_count(g_mock_mempool) == 1);
	assert(st1->feeutxo_val == 10000000ULL);
	assert(st1->rung == 2);
}

/* Test 10: 4 confirmed coins skip splitting; package limits hold even when
 * listunspent exposes tracked 0-conf outputs; external wallet 0-conf outputs
 * with high descendantcount are excluded. */
static void test_package_limits_and_wallet_0conf(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x55);
	size_t funded = 0;

	/* 4 confirmed coins -> no change splitting (1 change output). */
	mock_reset(tmpctx);
	make_asset(0xf1, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	for (u8 i = 1; i <= 4; i++)
		mock_add_utxo(tmpctx, i, 0, 100000000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0x71, asset_a);
		struct justice_state *st;

		defend_breach(rc, 1, "tipP0", true, 144);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st && st->have_broadcast_txid);
		assert(!st->split_change && tal_count(st->changes) == 1);
	}

	/* Burst of 25 simultaneous breaches from 1 coin with listunspent also
	 * exposing tracked 0-conf outputs -> still caps cleanly at 20! */
	mock_reset(tmpctx);
	g_mock_expose_tracked_0conf = true;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x0c, 0, 1000000000ULL, asset_a, spk, 6, 0);

	for (u8 i = 1; i <= 25; i++) {
		struct revoked_commit *rc = make_breach(tmpctx, (u8)(0x80 + i),
							asset_a);
		struct justice_state *st;

		defend_breach(rc, 1, "tip_burst", true, 144);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		if (st && st->have_broadcast_txid)
			funded++;
	}
	assert(funded == SPD_MAX_UNCONF_DESCENDANTS);
	assert(tal_count(g_mock_mempool) == SPD_MAX_UNCONF_DESCENDANTS);

	/* External 0-conf wallet coin with descendantcount == 20 is excluded! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x0e, 0, 50000000ULL, asset_a, spk, 0, 1);
	g_mock_utxos[0].descendant_count = SPD_MAX_UNCONF_DESCENDANTS;
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0x8f, asset_a);
		struct justice_state *st;

		defend_breach(rc, 1, "tip_ext", true, 144);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st && !st->have_broadcast_txid);
	}

	/* External 0-conf root with descendantcount=19 allows 1 justice tx
	 * (total 20), then blocks chaining a 2nd justice tx! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x1e, 0, 50000000ULL, asset_a, spk, 0, 1);
	g_mock_utxos[0].descendant_count = SPD_MAX_UNCONF_DESCENDANTS - 1;
	{
		struct revoked_commit *rc1 = make_breach(tmpctx, 0x91, asset_a);
		struct revoked_commit *rc2 = make_breach(tmpctx, 0x92, asset_a);
		struct justice_state *st1, *st2;

		defend_breach(rc1, 1, "tip_ext2", true, 144);
		defend_breach(rc2, 1, "tip_ext2", true, 144);
		st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
		st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
		assert(st1 && st1->have_broadcast_txid);
		assert(st2 && !st2->have_broadcast_txid);
	}

	/* External 0-conf coin with ancestorcount > 1 is conservatively excluded. */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x1f, 0, 50000000ULL, asset_a, spk, 0, 2);
	g_mock_utxos[0].descendant_count = 1;
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0x93, asset_a);
		struct justice_state *st;

		defend_breach(rc, 1, "tip_ext3", true, 144);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st && !st->have_broadcast_txid);
	}
}

/* Test 11: Honest-close sweep (kind 3) and simultaneous breach share 1 fee coin
 * cleanly; parent confirms first (promoting child), then child confirms! */
static void test_sweep_and_breach_simultaneous(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x66);
	struct revoked_commit *rc;
	struct watched_channel *ch;
	struct spd_blob *sweep_blob;
	struct bitcoin_txid commit_txid;
	struct justice_state *st_breach, *st_sweep;
	char *sweep_key;

	mock_reset(tmpctx);
	make_asset(0xf2, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x0d, 0, 50000000ULL, asset_a, spk, 6, 0);

	memset(&commit_txid, 0x99, sizeof(commit_txid));
	tal_arr_expand(&g_mock_confirmed_txids, commit_txid);

	rc = make_breach(tmpctx, 0x98, asset_a);
	sweep_blob = make_justice_blob(tmpctx, 0x99, 0, 400000, asset_a);
	sweep_blob->kind = WT_TMPL_TO_LOCAL_DELAYED_SWEEP;
	sweep_blob->deadline_delta = 1;

	ch = talz(tmpctx, struct watched_channel);
	ch->dbid = 42;
	ch->revoked = tal_arr(ch, struct revoked_commit *, 0);
	ch->sweeps = tal_arr(ch, struct spd_blob *, 1);
	ch->sweeps[0] = sweep_blob;
	ch->remote_to_self_delay = 1;

	defend_breach(rc, 1, "tipS1", true, 144);
	defend_sweep(ch, sweep_blob, "tipS1", 100, true);
	assert(tal_count(g_mock_mempool) == 2);

	st_breach = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
	sweep_key = tal_fmt(tmpctx, "sweep:%s:0:%u",
			    fmt_bitcoin_txid(tmpctx, &commit_txid),
			    WT_TMPL_TO_LOCAL_DELAYED_SWEEP);
	st_sweep = spd_find_state(sweep_key);
	assert(st_breach && st_sweep);
	assert(st_breach->have_broadcast_txid && st_sweep->have_broadcast_txid);
	assert(!bitcoin_outpoint_eq(&st_breach->feeutxo, &st_sweep->feeutxo));
	assert(bitcoin_txid_eq(&st_sweep->feeutxo.txid,
			       &st_breach->broadcast_txid_bin));

	/* Confirm parent breach first (valid block order), verify sweep fee
	 * input is promoted to confirmed, then confirm sweep! */
	mock_confirm_mempool_tx(tmpctx, &st_breach->broadcast_txid_bin);
	spd_reconcile_states(true);
	assert(!st_breach->have_feeutxo && st_breach->confirmed);
	assert(st_sweep->have_feeutxo && !st_sweep->feeutxo_unconfirmed);

	mock_confirm_mempool_tx(tmpctx, &st_sweep->broadcast_txid_bin);
	spd_reconcile_states(true);
	assert(!st_sweep->have_feeutxo && st_sweep->confirmed);
}

/* Test 12:
 *  - New live output under an already-confirmed locator is funded fresh
 *    without inheriting confirmed RBF floor or wiping confirmed tx's children.
 *  - Entire confirmed chain reorged back to mempool restores exact depths
 *    regardless of registry order.
 *  - Disconnected-block txindex entry (blockhash + confirmations=0) is ABSENT.
 *  - Aborted scantxoutset (success:false) does not replace live justice tx.
 *  - Ambiguous broadcast failure where node accepted tx commits staged state. */
static void test_confirmed_followup_reorg_chain_and_ambiguous_send(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x77);
	struct revoked_commit *rc1, *rc2;
	struct justice_state *st1, *st2;
	struct bitcoin_txid tx1_id, tx2_id;
	struct bitcoin_tx *tx1_copy, *tx2_copy;
	u64 fee1, fee2;

	/* (a) J1 confirms (with live child J2 spending J1's change); a new
	 * output appears under J1's locator with base==max==253 -> J3 must
	 * succeed independently without wiping J2! */
	mock_reset(tmpctx);
	g_fee_base_perkw = FEERATE_FLOOR;
	g_fee_max_perkw = FEERATE_FLOOR;
	make_asset(0xf3, asset_a, &hex_a, tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x41, 0, 100000000ULL, asset_a, spk, 6, 0);

	rc1 = make_breach(tmpctx, 0xa1, asset_a);
	rc2 = make_breach(tmpctx, 0xa2, asset_a);
	defend_breach(rc1, 1, "tipF1", true, 144);
	defend_breach(rc2, 1, "tipF1", true, 144);
	assert(tal_count(g_mock_mempool) == 2);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	tx1_id = st1->broadcast_txid_bin;
	tx2_id = st2->broadcast_txid_bin;

	mock_confirm_mempool_tx(tmpctx, &tx1_id);
	spd_reconcile_states(true);
	assert(st1->confirmed && !st1->have_feeutxo);
	assert(st2->have_feeutxo && !st2->feeutxo_unconfirmed);

	/* New output (vout 1) appears under rc1's locator (e.g. 2nd-stage or TCOV). */
	rc1->blobs[0] = make_justice_blob(rc1, 0xa1, 1, 300000, asset_a);
	defend_breach(rc1, 2, "tipF2", true, 144);
	assert(tal_count(g_mock_mempool) == 2); /* J2 + new J3! */
	assert(st1->have_feeutxo && !st1->confirmed);
	assert(!bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_id));
	assert(st1->rung == 1);
	/* J2 MUST NOT have been invalidated! */
	assert(st2->have_feeutxo && bitcoin_txid_eq(&st2->broadcast_txid_bin, &tx2_id));

	/* (b) Full confirmed parent->child chain reorged back to mempool
	 * restores depth 0 and depth 1 regardless of registry order! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x42, 0, 100000000ULL, asset_a, spk, 6, 0);
	rc1 = make_breach(tmpctx, 0xa3, asset_a);
	rc2 = make_breach(tmpctx, 0xa4, asset_a);
	defend_breach(rc1, 1, "tipR1", true, 144);
	defend_breach(rc2, 1, "tipR1", true, 144);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
	tx1_id = st1->broadcast_txid_bin;
	tx2_id = st2->broadcast_txid_bin;
	tx1_copy = g_mock_mempool[mock_mempool_find(&tx1_id)].tx;
	tx2_copy = g_mock_mempool[mock_mempool_find(&tx2_id)].tx;
	fee1 = st1->fee_paid.satoshis; /* Raw: mock */
	fee2 = st2->fee_paid.satoshis; /* Raw: mock */

	mock_confirm_mempool_tx(tmpctx, &tx1_id);
	spd_reconcile_states(true);
	mock_confirm_mempool_tx(tmpctx, &tx2_id);
	spd_reconcile_states(true);
	assert(st1->confirmed && st2->confirmed);

	mock_reorg_confirmed_to_mempool(&tx1_id, tx1_copy, fee1, asset_a);
	mock_reorg_confirmed_to_mempool(&tx2_id, tx2_copy, fee2, asset_a);
	spd_reconcile_states(true);
	assert(st1->have_feeutxo && !st1->feeutxo_unconfirmed && st1->feeutxo_depth == 0);
	assert(st2->have_feeutxo && st2->feeutxo_unconfirmed && st2->feeutxo_depth == 1);

	/* (c) Disconnected-block txindex entry (blockhash + confs=0) absent
	 * from mempool is classified SPD_TX_ABSENT, releasing state! */
	mock_mempool_evict_with_descendants(&tx1_id);
	tal_arr_expand(&g_mock_disconnected_txids, tx1_id);
	assert(rpc_tx_status(tmpctx, fmt_bitcoin_txid(tmpctx, &tx1_id)) == SPD_TX_ABSENT);
	spd_reconcile_states(true);
	assert(!st1->have_feeutxo && !st1->have_broadcast_txid);
	assert(!st2->have_feeutxo && !st2->have_broadcast_txid);

	/* (d) Partial/aborted scantxoutset (success:false with 1 output)
	 * must not replace a live TCOV justice tx! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x43, 0, 50000000ULL, asset_a, spk, 6, 0);
	rc1 = make_breach(tmpctx, 0xa5, asset_a);
	defend_breach(rc1, 1, "tipT1", true, 144);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	tx1_id = st1->broadcast_txid_bin;
	{
		struct revoked_commit *tcov_rc = make_breach(tmpctx, 0xa5, asset_a);
		tcov_rc->blobs[0]->kind = WT_TMPL_TCOV_REVOKE;
		g_mock_scantxoutset_json = tal_fmt(
			tmpctx,
			"{\"success\":false,\"unspents\":[{\"txid\":\"%s\","
			"\"vout\":0,\"amount\":0.00500000}]}",
			rc1->locator);
		defend_breach(tcov_rc, 2, "tipT2", true, 144);
		g_mock_scantxoutset_json = NULL;
		assert(bitcoin_txid_eq(&st1->broadcast_txid_bin, &tx1_id));
		assert(tal_count(g_mock_mempool) == 1);
	}

	/* (e) Ambiguous sendrawtransaction failure (node accepted tx into
	 * mempool, CLI dropped connection) -> commits staged state! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x44, 0, 50000000ULL, asset_a, spk, 6, 0);
	rc1 = make_breach(tmpctx, 0xa6, asset_a);
	g_mock_ambiguous_send = true;
	defend_breach(rc1, 1, "tipA1", true, 144);
	assert(tal_count(g_mock_mempool) == 1);
	st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
	assert(st1 && st1->have_feeutxo && st1->have_broadcast_txid);
	assert(bitcoin_txid_eq(&st1->broadcast_txid_bin, &g_mock_mempool[0].txid));
	assert(tal_count(st1->changes) >= 1);
}

/* Test 13:
 *  - Replacement coin upgrade that grows from 1 to 4 change outputs satisfies
 *    BIP125 PaysMoreThanConflicts feerate rule and preserves child recovery.
 *  - Multi-block elapsed urgency prevents stranding a grandchild when polls
 *    skip several blocks.
 *  - Exact weight estimation accepts a tight 3,700-atom coin at 1,000 sat/kw.
 *  - Coarse high-value assets strictly obey --fee-max-perkw and fall back to
 *    a par-rate asset when 1 atom is too coarse for the configured ceiling. */
static void test_feerate_rules_urgency_weight_and_coarse_assets(void)
{
	u8 asset_a[33], asset_dear[33];
	char *hex_a, *hex_dear;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x78);

	make_asset(0xf4, asset_a, &hex_a, tmpctx);
	make_asset(0xf5, asset_dear, &hex_dear, tmpctx);

	/* (a) Coin upgrade with size growth (1 -> 4 change outputs) obeys
	 * PaysMoreThanConflicts (strictly higher feerate) in the mock! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x45, 0, 20000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *rc1 = make_breach(tmpctx, 0xa7, asset_a);
		struct revoked_commit *rc2 = make_breach(tmpctx, 0xa8, asset_a);
		struct justice_state *st1, *st2;

		defend_breach(rc1, 1, "tipPM1", true, 144);
		defend_breach(rc2, 1, "tipPM1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		st1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc1->locator));
		st2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc2->locator));
		assert(tal_count(st1->changes) == 1);

		/* Add a 1 BTC confirmed coin and jump urgency so 20k coin is
		 * too small to escalate; rc1 upgrades onto 1 BTC with 4 change
		 * outputs and rc2 re-funds cleanly off the new change! */
		mock_add_utxo(tmpctx, 0x46, 0, 100000000ULL, asset_a, spk, 1, 0);
		g_current_tip_height = 200;
		for (int pass = 0; pass < 4; pass++) {
			g_deferred_unfunded = false;
			g_pass_progress = false;
			defend_breach(rc1, 100, "tipPM2", true, 144);
			defend_breach(rc2, 100, "tipPM2", true, 144);
			if (!g_pass_progress
			    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
				break;
		}
		assert(tal_count(g_mock_mempool) == 2);
		assert(st1->feeutxo_val == 100000000ULL);
		assert(tal_count(st1->changes) == SPD_CHANGE_SPLIT_MAX);
		assert(st2->have_broadcast_txid);
		assert(bitcoin_txid_eq(&st2->feeutxo.txid,
				       &st1->broadcast_txid_bin));
	}

	/* (b) Multi-block skip (height 100 -> 105, confs 1 -> 6) with 3-tx
	 * chain on a 4,800-atom coin: parent RBF refuses to strand grandchild! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x47, 0, 4800, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0xa9, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0xaa, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0xab, asset_a);
		struct justice_state *sta, *stb, *stc;
		struct bitcoin_txid txa1;

		g_current_tip_height = 100;
		defend_breach(a, 1, "tipMB1", true, 144);
		defend_breach(b, 1, "tipMB1", true, 144);
		defend_breach(c, 1, "tipMB1", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));
		txa1 = sta->broadcast_txid_bin;

		g_current_tip_height = 105;
		spd_reconcile_states(true);
		defend_breach(a, 6, "tipMB6", true, 144);
		defend_breach(b, 6, "tipMB6", true, 144);
		defend_breach(c, 6, "tipMB6", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		assert(bitcoin_txid_eq(&sta->broadcast_txid_bin, &txa1));
		assert(stb->have_broadcast_txid && stc->have_broadcast_txid);
	}

	/* (c) Tight 3,700-atom coin at base=max=1,000 sat/kw funds BOTH 1-blob
	 * simultaneous breaches using exact weight estimation! */
	mock_reset(tmpctx);
	g_fee_base_perkw = 1000;
	g_fee_max_perkw = 1000;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x48, 0, 3700, asset_a, spk, 6, 0);
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xac, asset_a);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xad, asset_a);
		struct justice_state *s1, *s2;

		defend_breach(r1, 1, "tipW1", true, 144);
		defend_breach(r2, 1, "tipW1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		assert(s1 && s1->have_broadcast_txid);
		assert(s2 && s2->have_broadcast_txid);
	}

	/* (d) Coarse DEAR asset (100x par): at max=500 sat/kw, fee_ref never
	 * exceeds max_perkw * weight / 1000; at max=253 sat/kw, DEAR cannot
	 * fit below ceiling so selection falls back to par asset A! */
	mock_reset(tmpctx);
	g_fee_base_perkw = 500;
	g_fee_max_perkw = 500;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":10000000000}", hex_dear);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x49, 0, 1000000ULL, asset_dear, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xae, asset_dear);
		struct justice_state *st;
		u64 max_ref;

		defend_breach(rc, 1, "tipD500", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		max_ref = (u64)g_fee_max_perkw * st->last_tx_weight / 1000;
		assert(st->fee_paid_ref.satoshis <= max_ref); /* Raw: ceiling */
	}

	mock_reset(tmpctx);
	g_fee_base_perkw = FEERATE_FLOOR;
	g_fee_max_perkw = FEERATE_FLOOR;
	g_mock_rates_json = tal_fmt(tmpctx,
				    "{\"%s\":10000000000,\"%s\":100000000}",
				    hex_dear, hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x4a, 0, 1000000ULL, asset_dear, spk, 6, 0);
	mock_add_utxo(tmpctx, 0x4b, 0, 1000000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xaf, asset_dear);
		struct justice_state *st;

		defend_breach(rc, 1, "tipD253", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(memcmp(st->fee_asset33, asset_a, 33) == 0);
	}
}

/* Test 14:
 *  - Unresolved staged broadcast (ambiguous send + UNKNOWN RPC status) keeps
 *    its fee coin reserved so a second breach cannot double-spend it.
 *  - Persistent signing failure across polls preserves parent_evicted priority
 *    until recovery succeeds or the evicted breach is resolved.
 *  - Confirming an external 0-conf root clears its stale descendant cap.
 *  - Reorging an archived confirmed parent tx (superseded by a follow-up tx)
 *    restores its reservation and chained child's unconfirmed depth. */
static void test_staged_unknown_persistent_eviction_and_archive_reorg(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x79);

	make_asset(0xf6, asset_a, &hex_a, tmpctx);

	/* (a) Ambiguous send + getmempoolentry RPC failure (UNKNOWN): second
	 * breach MUST NOT pick the staged coin; once RPC recovers, staged tx
	 * commits and second breach chains off its change! */
	mock_reset(tmpctx);
	g_mock_wallet_lags_mempool = true;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x50, 0, 50000000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xb0, asset_a);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xb1, asset_a);
		struct justice_state *s1, *s2;

		g_mock_ambiguous_send = true;
		g_mock_fail_mempool_rpc = true;
		defend_breach(r1, 1, "tipU_amb", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		assert(s1 && s1->have_staged_txid && !s1->have_feeutxo);

		/* r2 MUST see the single coin as reserved by s1's staged tx! */
		defend_breach(r2, 1, "tipU_amb", true, 144);
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		assert(s2 && !s2->have_broadcast_txid);
		assert(tal_count(g_mock_mempool) == 1);

		/* RPC recovers -> reconciliation commits s1, then r2 chains! */
		g_mock_fail_mempool_rpc = false;
		spd_reconcile_states(false);
		assert(s1->have_feeutxo && s1->have_broadcast_txid
		       && !s1->have_staged_txid);
		defend_breach(r2, 1, "tipU_amb", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		assert(s2->have_broadcast_txid);
		assert(bitcoin_txid_eq(&s2->feeutxo.txid,
				       &s1->broadcast_txid_bin));
	}

	/* (b) Evicted child fails signing on poll 1 -> parent_evicted persists
	 * into poll 2 so child STILL reclaims change ahead of new breach C;
	 * and if an evicted child becomes SPENT, parent_evicted clears! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x51, 0, 3500, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0xb2, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0xb3, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0xb4, asset_a);
		struct justice_state *sta, *stb, *stc;

		defend_breach(a, 1, "tipPE1", true, 144);
		defend_breach(b, 1, "tipPE1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));

		/* Poll 2: A replaces (evicting B), then signing fails for B ->
		 * C is deferred and B keeps parent_evicted across polls! */
		g_current_tip_height = 101;
		spd_reconcile_states(true);
		defend_breach(a, 2, "tipPE2", true, 144);
		assert(stb->parent_evicted);
		g_mock_fail_sign = true;
		defend_breach(c, 1, "tipPE2", true, 144);
		defend_breach(b, 2, "tipPE2", true, 144);
		assert(stb->parent_evicted && !stb->have_broadcast_txid);
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));
		assert(stc && !stc->have_broadcast_txid);

		/* Poll 3: signing recovers -> C still deferred while B reclaims! */
		g_mock_fail_sign = false;
		for (int pass = 0; pass < 4; pass++) {
			g_deferred_unfunded = false;
			g_pass_progress = false;
			defend_breach(c, 1, "tipPE2", true, 144);
			defend_breach(b, 2, "tipPE2", true, 144);
			if (!g_pass_progress
			    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
				break;
		}
		assert(stb->have_broadcast_txid && !stb->parent_evicted);
		assert(mock_mempool_find(&stb->broadcast_txid_bin) >= 0);

		/* Also verify a resolved (SPENT) parent_evicted state clears
		 * parent_evicted so new breaches are unblocked immediately. */
		stb->parent_evicted = true;
		stb->have_feeutxo = false;
		{
			struct bitcoin_txid b_cid;
			memset(&b_cid, 0xb3, sizeof(b_cid));
			tal_arr_expand(&g_mock_spent_commit_txids, b_cid);
		}
		defend_breach(b, 3, "tipPE3", true, 144);
		assert(!stb->parent_evicted);
		(void)sta;
	}

	/* (c) External 0-conf root at descendantcount=19 confirms -> stale
	 * descendant cap clears so a second breach can now chain! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x52, 0, 50000000ULL, asset_a, spk, 0, 1);
	g_mock_utxos[0].descendant_count = SPD_MAX_UNCONF_DESCENDANTS - 1;
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xb5, asset_a);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xb6, asset_a);
		struct justice_state *s1, *s2;
		struct bitcoin_txid ext_txid = g_mock_utxos[0].op.txid;

		defend_breach(r1, 1, "tipER1", true, 144);
		defend_breach(r2, 1, "tipER1", true, 144);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		assert(s1 && s1->have_broadcast_txid && s1->external_base_depth == 1);
		assert(s2 && !s2->have_broadcast_txid);

		/* External root confirms! */
		g_mock_utxos[0].confirmations = 1;
		tal_arr_expand(&g_mock_confirmed_txids, ext_txid);
		spd_reconcile_states(true);
		assert(s1->external_base_depth == 0);
		assert(s1->external_base_descendants == 0);

		defend_breach(r2, 1, "tipER2", true, 144);
		assert(s2->have_broadcast_txid);
		assert(tal_count(g_mock_mempool) == 2);
	}

	/* (d) Confirmed J1 (with child J2) followed by follow-up tx J3 under
	 * J1's locator archives J1; reorging J1 & J2 back to mempool restores
	 * J1's fee-coin reservation and J2's unconfirmed depth (depth == 1)! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x53, 0, 100000000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xb7, asset_a);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xb8, asset_a);
		struct justice_state *s1, *s2;
		struct bitcoin_txid tx1_id, tx2_id;
		struct bitcoin_tx *tx1_copy, *tx2_copy;
		u64 fee1, fee2;
		struct bitcoin_outpoint orig_coin;

		defend_breach(r1, 1, "tipAR1", true, 144);
		defend_breach(r2, 1, "tipAR1", true, 144);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		orig_coin = s1->feeutxo;
		tx1_id = s1->broadcast_txid_bin;
		tx2_id = s2->broadcast_txid_bin;
		tx1_copy = g_mock_mempool[mock_mempool_find(&tx1_id)].tx;
		tx2_copy = g_mock_mempool[mock_mempool_find(&tx2_id)].tx;
		fee1 = s1->fee_paid.satoshis; /* Raw: mock */
		fee2 = s2->fee_paid.satoshis; /* Raw: mock */

		mock_confirm_mempool_tx(tmpctx, &tx1_id);
		spd_reconcile_states(true);
		mock_confirm_mempool_tx(tmpctx, &tx2_id);
		spd_reconcile_states(true);

		/* Follow-up tx J3 overwrites s1, archiving J1! */
		r1->blobs[0] = make_justice_blob(r1, 0xb7, 1, 300000, asset_a);
		defend_breach(r1, 2, "tipAR2", true, 144);
		assert(tal_count(g_confirmed_archive) == 1);

		/* Reorg J1 and J2 back to mempool! */
		mock_reorg_confirmed_to_mempool(&tx1_id, tx1_copy, fee1, asset_a);
		mock_reorg_confirmed_to_mempool(&tx2_id, tx2_copy, fee2, asset_a);
		spd_reconcile_states(true);
		assert(spd_outpoint_reserved_by_other(&orig_coin, NULL));
		assert(s2->have_feeutxo && s2->feeutxo_unconfirmed
		       && s2->feeutxo_depth == 1);
	}
}

/* Test 15:
 *  - Scoped eviction priority: a failed child never blocks unrelated breaches
 *    that have their own confirmed coin, and never blocks single-coin peers
 *    indefinitely once its recovery budget expires or broadcast is rejected.
 *  - Expanded evicted child fallback: if an evicted child gains new outputs
 *    that exceed the parent's remaining change, it falls back to its
 *    previously protected subset so existing protection is never lost.
 *  - External 0-conf root descendant accounting does not double-count accepted
 *    tower descendants after reconciliation.
 *  - Coin-limited capped replacements still upgrade when a larger confirmed
 *    coin is available instead of staying stuck at the small coin's cap. */
static void test_scoped_eviction_subset_fallback_ext_desc_and_capped_upgrade(void)
{
	u8 asset_a[33];
	char *hex_a;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x7a);

	make_asset(0xf7, asset_a, &hex_a, tmpctx);

	/* (a) Scoped eviction priority: B evicted by A fails signing ->
	 * unrelated breach C with its own confirmed coin is funded immediately,
	 * and on a single coin C is unblocked after B's recovery budget expires! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x54, 0, 5000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0xc0, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0xc1, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0xc2, asset_a);
		struct justice_state *stb, *stc;

		defend_breach(a, 1, "tipSE1", true, 144);
		defend_breach(b, 1, "tipSE1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));

		/* A replaces (evicts B), then a new confirmed coin arrives for C.
		 * Even while B is parent_evicted and failing signing, C uses the
		 * independent confirmed coin immediately! */
		g_current_tip_height = 101;
		spd_reconcile_states(true);
		defend_breach(a, 2, "tipSE2", true, 144);
		assert(stb->parent_evicted);
		mock_add_utxo(tmpctx, 0x55, 0, 50000000ULL, asset_a, spk, 1, 0);
		defend_breach(c, 1, "tipSE2", true, 144);
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));
		assert(stc && stc->have_broadcast_txid);
		assert(stc->feeutxo_val == 50000000ULL);
	}

	/* Single-coin expiry: B fails signing across 2 rounds -> budget expires
	 * and C is unblocked to use A's change on round 3! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x56, 0, 5000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0xc3, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0xc4, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0xc5, asset_a);
		struct justice_state *stb, *stc;

		defend_breach(a, 1, "tipEX1", true, 144);
		defend_breach(b, 1, "tipEX1", true, 144);
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));

		g_current_tip_height = 101;
		defend_breach(a, 2, "tipEX2", true, 144);
		assert(stb->parent_evicted);
		/* Poll 1 & Poll 2: B keeps failing -> budget ages out (1 -> 0 -> clear). */
		spd_end_round_eviction_budget();
		assert(stb->parent_evicted);
		spd_end_round_eviction_budget();
		assert(!stb->parent_evicted);

		defend_breach(c, 1, "tipEX2", true, 144);
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));
		assert(stc && stc->have_broadcast_txid);
	}

	/* (b) Expanded evicted child fallback: A funds 1-blob breach B on a
	 * tight 3,500-atom coin; next block B expands to 16 blobs; A replaces
	 * and evicts B -> B falls back to its previously protected 1-blob
	 * subset and stays live in the mempool! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x57, 0, 3500, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0xc6, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0xc7, asset_a);
		struct revoked_commit *b_expanded = make_breach_n(tmpctx, 0xc7,
								  16, asset_a);
		struct justice_state *sta, *stb;

		defend_breach(a, 1, "tipSUB1", true, 144);
		defend_breach(b, 1, "tipSUB1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));

		g_current_tip_height = 101;
		spd_reconcile_states(true);
		defend_breach(a, 2, "tipSUB2", true, 144);
		assert(stb->parent_evicted && stb->prev_protected_ops);
		defend_breach(b_expanded, 2, "tipSUB2", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		assert(sta->have_broadcast_txid && stb->have_broadcast_txid);
		assert(mock_mempool_find(&stb->broadcast_txid_bin) >= 0);
	}

	/* (c) External 0-conf root descendant accounting: 10 accepted tower
	 * descendants -> external root's mempool descendantcount becomes 11 ->
	 * reconciliation must NOT double-count (11 + 10 = 21); 11th breach
	 * MUST still be funded! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x58, 0, 1000000000ULL, asset_a, spk, 0, 1);
	g_mock_utxos[0].descendant_count = 1;
	{
		struct revoked_commit *r11;
		struct justice_state *s11;

		for (u8 i = 1; i <= 10; i++) {
			struct revoked_commit *r = make_breach(tmpctx,
							       (u8)(0xd0 + i),
							       asset_a);
			defend_breach(r, 1, "tipND1", true, 144);
		}
		assert(tal_count(g_mock_mempool) == 10);

		/* Simulate real node updating external root descendantcount to 11. */
		g_mock_utxos[0].descendant_count = 11;
		spd_reconcile_states(false);

		r11 = make_breach(tmpctx, 0xdb, asset_a);
		defend_breach(r11, 1, "tipND1", true, 144);
		s11 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r11->locator));
		assert(s11 && s11->have_broadcast_txid);
		assert(tal_count(g_mock_mempool) == 11);
	}

	/* (d) Coin-limited capped replacement upgrades to a larger confirmed
	 * coin instead of staying capped at the small coin's ceiling! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x59, 0, 2000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xdc, asset_a);
		struct justice_state *st;

		defend_breach(rc, 1, "tipCU1", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st->feeutxo_val == 2000);

		/* Add a 10M confirmed coin and jump urgency so target fee
		 * (~5,000 atoms) exceeds the 2,000-atom coin's cap (1,000 atoms),
		 * even though 1,000 atoms WOULD have been a valid capped RBF! */
		mock_add_utxo(tmpctx, 0x5a, 0, 10000000ULL, asset_a, spk, 1, 0);
		g_current_tip_height = 120;
		defend_breach(rc, 21, "tipCU2", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		assert(st->feeutxo_val == 10000000ULL);
		assert(st->fee_paid.satoshis > 3000); /* Raw: upgraded fee */
	}

	/* (e) High-value indivisible-atom asset as the ONLY accepted asset:
	 * 1 atom = 50,000 ref sats (> ceiling of ~33,750 ref sats at 25,000
	 * sat/kw) -> first broadcast STILL defends using 1 atom instead of
	 * leaving the breach unprotected! */
	mock_reset(tmpctx);
	{
		u8 asset_hv[33];
		char *hex_hv;
		struct revoked_commit *rc;
		struct justice_state *st;

		make_asset(0xf8, asset_hv, &hex_hv, tmpctx);
		g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":5000000000000}",
					    hex_hv);
		refresh_rates();
		mock_add_utxo(tmpctx, 0x5b, 0, 100000ULL, asset_hv, spk, 6, 0);
		rc = make_breach(tmpctx, 0xdd, asset_hv);
		defend_breach(rc, 1, "tipHV1", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st && st->have_broadcast_txid);
		assert(st->fee_paid.satoshis == 1); /* Raw: 1 indivisible atom */
	}

	/* (f) External mempool spend of one tracked change output: choose_fee_coin
	 * detects the spent change via gettxout(include_mempool=true) and picks
	 * an unspent sibling change output cleanly! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x5c, 0, 100000000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xde, asset_a);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xdf, asset_a);
		struct justice_state *s1, *s2;
		struct bitcoin_tx *ext_tx;
		struct mock_mempool_tx ent;

		defend_breach(r1, 1, "tipEXS1", true, 144);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		assert(tal_count(s1->changes) >= 2);

		/* External wallet tx spends s1->changes[0] in mempool. */
		ext_tx = bitcoin_tx(g_state_ctx, chainparams, 1, 1, 0);
		bitcoin_tx_set_output_asset(ext_tx, asset_a);
		bitcoin_tx_add_input(ext_tx, &s1->changes[0].op, 0xFFFFFFFF,
				     NULL, amount_sat(s1->changes[0].value),
				     s1->changes[0].spk, NULL);
		bitcoin_tx_add_output(ext_tx, spk, NULL,
				      amount_sat(s1->changes[0].value - 500));
		bitcoin_tx_finalize(ext_tx);
		bitcoin_txid(ext_tx, &ent.txid);
		ent.txid_hex = fmt_bitcoin_txid(g_state_ctx, &ent.txid);
		ent.tx = ext_tx;
		ent.fee_atoms = 500;
		ent.fee_ref = 500;
		memcpy(ent.fee_asset33, asset_a, 33);
		tal_arr_expand(&g_mock_mempool, ent);

		/* r2 skips spent changes[0] and picks unspent sibling! */
		defend_breach(r2, 1, "tipEXS1", true, 144);
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		assert(s2 && s2->have_broadcast_txid);
		assert(!bitcoin_outpoint_eq(&s2->feeutxo, &s1->changes[0].op));
		assert(bitcoin_txid_eq(&s2->feeutxo.txid,
				       &s1->broadcast_txid_bin));
	}

	/* (g) Reorg-restored archived tx's unused change outputs remain
	 * spendable for new simultaneous breaches! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x5d, 0, 100000000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xe0, asset_a);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xe1, asset_a);
		struct justice_state *s1, *s2;
		struct bitcoin_txid tx1_id;
		struct bitcoin_tx *tx1_copy;
		u64 fee1;

		defend_breach(r1, 1, "tipARC1", true, 144);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		tx1_id = s1->broadcast_txid_bin;
		tx1_copy = g_mock_mempool[mock_mempool_find(&tx1_id)].tx;
		fee1 = s1->fee_paid.satoshis; /* Raw: mock */

		mock_confirm_mempool_tx(tmpctx, &tx1_id);
		spd_reconcile_states(true);

		/* Follow-up tx overwrites s1 (archiving tx1), then reorg returns
		 * tx1 back to mempool! */
		r1->blobs[0] = make_justice_blob(r1, 0xe0, 1, 300000, asset_a);
		defend_breach(r1, 2, "tipARC2", true, 144);
		mock_reorg_confirmed_to_mempool(&tx1_id, tx1_copy, fee1, asset_a);
		spd_reconcile_states(true);

		/* r2 can spend an unused change output of archived tx1! */
		defend_breach(r2, 1, "tipARC2", true, 144);
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		assert(s2 && s2->have_broadcast_txid);
	}

	/* (h) A -> B -> C chain where B expands after A's RBF: B's expanded tx
	 * fits individually on A's change, but would leave too little change
	 * for evicted sibling C -> B falls back to its previously protected
	 * 1-blob subset so ALL THREE (A, B, C) recover cleanly! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x5e, 0, 5600, asset_a, spk, 6, 0);
	{
		struct revoked_commit *a = make_breach(tmpctx, 0xe2, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0xe3, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0xe4, asset_a);
		struct revoked_commit *b_exp = make_breach_n(tmpctx, 0xe3,
							     6, asset_a);
		struct justice_state *sta, *stb, *stc;

		defend_breach(a, 1, "tipSIB1", true, 144);
		defend_breach(b, 1, "tipSIB1", true, 144);
		defend_breach(c, 1, "tipSIB1", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));

		g_current_tip_height = 101;
		spd_reconcile_states(true);
		defend_breach(a, 2, "tipSIB2", true, 144);
		assert(stb->parent_evicted && stc->parent_evicted);
		defend_breach(b_exp, 2, "tipSIB2", true, 144);
		defend_breach(c, 2, "tipSIB2", true, 144);
		assert(tal_count(g_mock_mempool) == 3);
		assert(sta->have_broadcast_txid);
		assert(stb->have_broadcast_txid);
		assert(stc->have_broadcast_txid);
	}
}

/* Test 16:
 *  (a) Cross-asset coin upgrade refuses to downgrade onto a smaller coin in
 *      another accepted asset, and cross-asset RBF accounts for live upward
 *      exchange-rate changes (RecomputeFees).
 *  (b) Rate-converted dust avoids dust rejection on cheap assets and accepts
 *      2-atom coins on high-value indivisible assets.
 *  (c) Deep (>4) child-first chains recover completely in a single round, and
 *      intermediate-ancestor RBF holds the entire subtree against unrelated
 *      breaches until evicted descendants recover.
 *  (d) Integer CFeeRate & floor ConvertAmountToValue on size-growing RBF at
 *      par and on cheap assets, plus exact signed tx weight tracking.
 *  (e) 101-kvB ancestorsize/descendantsize cap cleanly routes large breaches
 *      to an alternate tree or confirmed coin. */
static void test_cross_asset_dust_deep_chain_cfeerate_and_pkg_vsize(void)
{
	u8 asset_a[33], asset_c[33], asset_cheap[33], asset_hv[33];
	char *hex_a, *hex_c, *hex_cheap, *hex_hv;
	u8 *spk = make_p2wpkh_spk(tmpctx, 0x7b);

	make_asset(0xe5, asset_a, &hex_a, tmpctx);
	make_asset(0xe6, asset_c, &hex_c, tmpctx);
	make_asset(0xe7, asset_cheap, &hex_cheap, tmpctx);
	make_asset(0xe8, asset_hv, &hex_hv, tmpctx);

	/* (a1) Cross-asset upgrade MUST NOT downgrade from 5,000-sat asset_A
	 * coin onto a smaller 2,500-sat asset_C coin! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx,
				    "{\"%s\":100000000,\"%s\":100000000}",
				    hex_a, hex_c);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x60, 0, 5000, asset_a, spk, 6, 0);
	mock_add_utxo(tmpctx, 0x61, 0, 2500, asset_c, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xe5, asset_a);
		struct justice_state *st;

		defend_breach(rc, 1, "tipNDG1", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(memcmp(st->fee_asset33, asset_a, 33) == 0);
		assert(st->feeutxo_val == 5000);

		/* High urgency target (~10,000 sats) exceeds 5,000-sat coin ->
		 * capped replacement stays on asset_A (4,000-sat fee) and does
		 * NOT downgrade onto 2,500-sat asset_C! */
		g_current_tip_height = 140;
		defend_breach(rc, 40, "tipNDG2", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		assert(memcmp(st->fee_asset33, asset_a, 33) == 0);
		assert(st->feeutxo_val == 5000);
		assert(st->fee_paid.satoshis == 4000); /* Raw: capped fee */
	}

	/* (a2) Live exchange-rate increase (RecomputeFees): tx1 starts on
	 * asset_A at 1e8, asset_A rate triples to 3e8 while tx1 is live, then
	 * tx1 upgrades onto a large asset_C coin -> replacement strictly beats
	 * tx1's live recomputed fee (3x original)! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx,
				    "{\"%s\":100000000,\"%s\":100000000}",
				    hex_a, hex_c);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x62, 0, 2000, asset_a, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xe6, asset_a);
		struct justice_state *st;
		u64 orig_atoms;

		defend_breach(rc, 1, "tipRF1", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		orig_atoms = st->fee_paid.satoshis; /* Raw: atoms */

		/* asset_A rate triples to 3e8 (live mempool fee_ref triples!),
		 * and a 1 BTC coin in asset_C arrives. */
		g_mock_rates_json = tal_fmt(tmpctx,
					    "{\"%s\":300000000,\"%s\":100000000}",
					    hex_a, hex_c);
		refresh_rates();
		mock_add_utxo(tmpctx, 0x63, 0, 100000000ULL, asset_c, spk, 1, 0);

		g_current_tip_height = 140;
		defend_breach(rc, 40, "tipRF2", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		assert(memcmp(st->fee_asset33, asset_c, 33) == 0);
		assert(st->fee_paid_ref.satoshis > orig_atoms * 3); /* Raw: recomputed */
	}

	/* (b1) Cheap asset (rate = 1e5, 1,000 atoms = 1 ref sat):
	 *  - 500,000-atom coin cannot cover fee + 1,000,000-atom dust -> skipped.
	 *  - 10,000,000-atom coin produces change >= 1,000,000 atoms (> dust)
	 *    and funds two simultaneous breaches cleanly! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000}", hex_cheap);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x64, 0, 500000ULL, asset_cheap, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xe7, asset_cheap);
		struct justice_state *st;

		defend_breach(rc, 1, "tipCH1", true, 144);
		assert(tal_count(g_mock_mempool) == 0);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st && !st->have_broadcast_txid);
	}

	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000}", hex_cheap);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x65, 0, 10000000ULL, asset_cheap, spk, 6, 0);
	{
		struct revoked_commit *r1 = make_breach(tmpctx, 0xe8, asset_cheap);
		struct revoked_commit *r2 = make_breach(tmpctx, 0xe9, asset_cheap);
		struct justice_state *s1, *s2;

		defend_breach(r1, 1, "tipCH2", true, 144);
		defend_breach(r2, 1, "tipCH2", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r1->locator));
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", r2->locator));
		assert(s1 && s1->have_broadcast_txid);
		assert(s2 && s2->have_broadcast_txid);
		assert(s1->changes[0].value >= 1000000ULL);
		assert(s2->changes[0].value >= 1000000ULL);
	}

	/* (b2) High-value indivisible asset (rate = 5e12): a 2-atom coin
	 * (1 atom fee + 1 atom dust-compliant change) funds a justice tx! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":5000000000000}", hex_hv);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x66, 0, 2, asset_hv, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xea, asset_hv);
		struct justice_state *st;

		defend_breach(rc, 1, "tipHV2", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		assert(st && st->have_broadcast_txid);
		assert(st->fee_paid.satoshis == 1); /* Raw: 1 atom fee */
		assert(st->changes[0].value == 1);
	}

	/* (c1) 6-deep linear chain (T1 -> T2 -> T3 -> T4 -> T5 -> T6) on a
	 * single non-splitting coin: next block iterates in worst-case reverse
	 * order (T6..T1) -> ALL 6 recover in one round! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x67, 0, 500000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *rcs[6];
		struct justice_state *sts[6];
		struct bitcoin_txid old_ids[6];

		for (size_t i = 0; i < 6; i++) {
			rcs[i] = make_breach(tmpctx, (u8)(0x01 + i), asset_a);
			defend_breach(rcs[i], 1, "tipDC1", true, 144);
			sts[i] = spd_find_state(tal_fmt(tmpctx, "%s:justice",
							rcs[i]->locator));
			assert(sts[i] && sts[i]->have_broadcast_txid);
			old_ids[i] = sts[i]->broadcast_txid_bin;
			assert(sts[i]->feeutxo_depth == i);
		}
		assert(tal_count(g_mock_mempool) == 6);

		g_current_tip_height = 101;
		spd_reconcile_states(true);
		for (int pass = 0; pass < SPD_MAX_UNCONF_DESCENDANTS + 2; pass++) {
			g_deferred_unfunded = false;
			g_pass_progress = false;
			for (int i = 5; i >= 0; i--)
				defend_breach(rcs[i], 2, "tipDC2", true, 144);
			if (!g_pass_progress
			    || (!spd_any_parent_evicted() && !g_deferred_unfunded))
				break;
		}
		assert(tal_count(g_mock_mempool) == 6);
		for (size_t i = 0; i < 6; i++) {
			assert(sts[i]->have_broadcast_txid);
			assert(!bitcoin_txid_eq(&sts[i]->broadcast_txid_bin,
						&old_ids[i]));
		}
	}

	/* (c2) Intermediate-ancestor RBF: R0 -> A -> B -> C (single chain);
	 * A replaces (evicting B and C), C recovers onto A's change first
	 * (R0 -> A -> C), then brand-new breach D runs before B -> ancestor
	 * walk sees A is held for B, so D MUST NOT steal C's change from B! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x68, 0, 6200, asset_a, spk, 6, 0);
	{
		struct revoked_commit *r0 = make_breach(tmpctx, 0x0a, asset_a);
		struct revoked_commit *a = make_breach(tmpctx, 0x0b, asset_a);
		struct revoked_commit *b = make_breach(tmpctx, 0x0c, asset_a);
		struct revoked_commit *c = make_breach(tmpctx, 0x0d, asset_a);
		struct revoked_commit *d = make_breach(tmpctx, 0x0e, asset_a);
		struct justice_state *sta, *stb, *stc, *std;

		defend_breach(r0, 1, "tipIA1", true, 144);
		defend_breach(a, 1, "tipIA1", true, 144);
		defend_breach(b, 1, "tipIA1", true, 144);
		defend_breach(c, 1, "tipIA1", true, 144);
		assert(tal_count(g_mock_mempool) == 4);
		sta = spd_find_state(tal_fmt(tmpctx, "%s:justice", a->locator));
		stb = spd_find_state(tal_fmt(tmpctx, "%s:justice", b->locator));
		stc = spd_find_state(tal_fmt(tmpctx, "%s:justice", c->locator));

		/* Next block: only A bumps (leaving R0 untouched so A is an
		 * intermediate node with root == R0 != A), then order C, D, B! */
		g_current_tip_height = 101;
		defend_breach(a, 2, "tipIA2", true, 144);
		assert(stb->parent_evicted && stb->evicted_by == sta);
		assert(stc->parent_evicted && stc->evicted_by == sta);

		defend_breach(c, 2, "tipIA2", true, 144);
		assert(stc->have_broadcast_txid);
		/* Now C's parent is A (still held for B) and C's root is R0! */
		defend_breach(d, 1, "tipIA2", true, 144);
		std = spd_find_state(tal_fmt(tmpctx, "%s:justice", d->locator));
		assert(std && !std->have_broadcast_txid);
		assert(g_deferred_unfunded);

		defend_breach(b, 2, "tipIA2", true, 144);
		assert(stb->have_broadcast_txid && !stb->parent_evicted);
		assert(tal_count(g_mock_mempool) == 4);
	}

	/* (d) Integer CFeeRate & floor ConvertAmountToValue on size-growing
	 * RBF (1 -> 4 change outputs) on a cheap asset (rate = 1e5), plus exact
	 * signed bitcoin_tx_weight(stx) stored in last_tx_weight! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000}", hex_cheap);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x69, 0, 5000000ULL, asset_cheap, spk, 6, 0);
	{
		struct revoked_commit *rc = make_breach(tmpctx, 0xeb, asset_cheap);
		struct justice_state *st;
		int midx;

		defend_breach(rc, 1, "tipCF1", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		st = spd_find_state(tal_fmt(tmpctx, "%s:justice", rc->locator));
		midx = mock_mempool_find(&st->broadcast_txid_bin);
		assert(midx >= 0);
		assert(st->last_tx_weight == bitcoin_tx_weight(g_mock_mempool[midx].tx));
		assert(tal_count(st->changes) == 1);

		/* Add a huge confirmed coin in the same cheap asset so RBF
		 * grows from 1 -> 4 change outputs and must satisfy integer
		 * CFeeRate after floor ConvertAmountToValue! */
		mock_add_utxo(tmpctx, 0x6a, 0, 100000000000ULL, asset_cheap,
			      spk, 1, 0);
		g_current_tip_height = 200;
		defend_breach(rc, 100, "tipCF2", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		assert(st->feeutxo_val == 100000000000ULL);
		assert(tal_count(st->changes) == SPD_CHANGE_SPLIT_MAX);
		midx = mock_mempool_find(&st->broadcast_txid_bin);
		assert(midx >= 0);
		assert(st->last_tx_weight == bitcoin_tx_weight(g_mock_mempool[midx].tx));
	}

	/* (e1) 101-kvB package vsize cap across two large tracked breaches:
	 * two 370-blob breaches (~52 kvB each -> 104 kvB > 95 kvB) with a big
	 * coin + a smaller confirmed coin -> breach 2 skips breach 1's large
	 * unconfirmed change and cleanly selects the 2nd confirmed coin! */
	mock_reset(tmpctx);
	g_fee_base_perkw = FEERATE_FLOOR;
	g_fee_max_perkw = 1000;
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x6b, 0, 1000000000ULL, asset_a, spk, 6, 0);
	mock_add_utxo(tmpctx, 0x6c, 0, 500000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *big1 = make_breach_n(tmpctx, 0xec, 370,
							    asset_a);
		struct revoked_commit *big2 = make_breach_n(tmpctx, 0xed, 370,
							    asset_a);
		struct justice_state *s1, *s2;

		defend_breach(big1, 1, "tipVS1", true, 144);
		defend_breach(big2, 1, "tipVS1", true, 144);
		assert(tal_count(g_mock_mempool) == 2);
		s1 = spd_find_state(tal_fmt(tmpctx, "%s:justice", big1->locator));
		s2 = spd_find_state(tal_fmt(tmpctx, "%s:justice", big2->locator));
		assert(s1 && s1->have_broadcast_txid && s1->feeutxo_val == 1000000000ULL);
		assert(s2 && s2->have_broadcast_txid && !s2->feeutxo_unconfirmed);
		assert(s2->feeutxo_val == 500000ULL);
	}

	/* (e2) External 0-conf root with descendantsize = 90,000 allows a small
	 * 1-blob breach (~350 vB) but rejects a 40-blob breach (~6,000 vB,
	 * 90k + 6k > 95k), cleanly falling back to a confirmed coin! */
	mock_reset(tmpctx);
	g_mock_rates_json = tal_fmt(tmpctx, "{\"%s\":100000000}", hex_a);
	refresh_rates();
	mock_add_utxo(tmpctx, 0x6d, 0, 50000000ULL, asset_a, spk, 0, 1);
	g_mock_utxos[0].ancestor_vsize = 90000;
	g_mock_utxos[0].descendant_vsize = 90000;
	mock_add_utxo(tmpctx, 0x6e, 0, 100000ULL, asset_a, spk, 6, 0);
	{
		struct revoked_commit *med = make_breach_n(tmpctx, 0xee, 40,
							   asset_a);
		struct justice_state *sm;

		defend_breach(med, 1, "tipVS2", true, 144);
		assert(tal_count(g_mock_mempool) == 1);
		sm = spd_find_state(tal_fmt(tmpctx, "%s:justice", med->locator));
		assert(sm && sm->have_broadcast_txid && !sm->feeutxo_unconfirmed);
		assert(sm->feeutxo_val == 100000ULL);
	}
}

int main(int argc UNUSED, char *argv[])
{
	const tal_t *top;

	common_setup(argv[0]);
	top = tal(NULL, char);
	g_state_ctx = top;
	g_cli_base = tal_arr(top, const char *, 1);
	g_cli_base[0] = "mock-cli";
	g_fee_wallet = "mock-fee";
	g_fee_cli_base = g_cli_base;
	g_run_cliv_ex = mock_run_cliv_ex;
	chainparams = chainparams_for_network("sequentia-regtest");
	assert(chainparams != NULL);

	test_multi_confirmed_and_fallback();
	clean_tmpctx();
	test_single_coin_simultaneous_and_parent_rbf();
	clean_tmpctx();
	test_parent_rbf_does_not_strand_child();
	clean_tmpctx();
	test_heterogeneous_breach_sizes_no_fragmentation();
	clean_tmpctx();
	test_fee_max_perkw_ceiling_on_rbf();
	clean_tmpctx();
	test_transient_rpc_errors_and_reorg_recovery();
	clean_tmpctx();
	test_live_delist_atomic_switch();
	clean_tmpctx();
	test_small_confirmed_coin_does_not_trap_escalation();
	clean_tmpctx();
	test_package_limits_and_wallet_0conf();
	clean_tmpctx();
	test_sweep_and_breach_simultaneous();
	clean_tmpctx();
	test_confirmed_followup_reorg_chain_and_ambiguous_send();
	clean_tmpctx();
	test_feerate_rules_urgency_weight_and_coarse_assets();
	clean_tmpctx();
	test_staged_unknown_persistent_eviction_and_archive_reorg();
	clean_tmpctx();
	test_scoped_eviction_subset_fallback_ext_desc_and_capped_upgrade();
	clean_tmpctx();
	test_cross_asset_dust_deep_chain_cfeerate_and_pkg_vsize();
	clean_tmpctx();

	tal_free(top);
	common_shutdown();
	return 0;
}
