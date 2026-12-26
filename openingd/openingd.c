/*~ Welcome to the opening daemon: gateway to channels!
 *
 * This daemon handles a single peer.  It's happy to trade gossip with the
 * peer until either lightningd asks it to fund a channel, or the peer itself
 * asks to fund a channel.  Then it goes through with the channel opening
 * negotiations.  It's important to note that until this negotiation is complete,
 * there's nothing permanent about the channel: lightningd will only have to
 * commit to the database once openingd succeeds.
 */
#include "config.h"
#include <bitcoin/script.h>
#include <ccan/array_size/array_size.h>
#include <ccan/breakpoint/breakpoint.h>
#include <ccan/mem/mem.h>
#include <ccan/tal/str/str.h>
#include <common/fee_states.h>
#include <common/initial_channel.h>
#include <common/memleak.h>
#include <common/peer_billboard.h>
#include <common/peer_failed.h>
#include <common/peer_io.h>
#include <common/per_peer_state.h>
#include <common/read_peer_msg.h>
#include <common/status.h>
#include <common/subdaemon.h>
#include <common/sym_channel.h>
#include <common/sym_factory.h>
#include <common/sym_lanes.h>
#include <common/wire_error.h>
#include <hsmd/hsmd_wiregen.h>
#include <inttypes.h>
#include <openingd/common.h>
#include <openingd/openingd_wiregen.h>
#include <wally_script.h>
#include <wire/peer_wire.h>
#include <wire/wire_sync.h>

/* stdin == lightningd, 3 == peer, 4 = hsmd */
#define REQ_FD STDIN_FILENO
#define HSM_FD 4

/* Global state structure.  This is only for the one specific peer and channel */
struct state {
	struct per_peer_state *pps;

	/* --developer? */
	bool developer;

	/* If --dev-force-tmp-channel-id is set, it ends up here */
	struct channel_id *dev_force_tmp_channel_id;

	/* Features they offered */
	u8 *their_features;

	/* Constraints on a channel they open. */
	u32 minimum_depth;
	u32 min_feerate, max_feerate;
	/* Fee exchange rates: rate i is for the 33-byte tag at
	 * asset_rate_tags + 33*i. */
	u64 *asset_rate_values;
	u8 *asset_rate_tags;
	struct amount_msat min_effective_htlc_capacity;

	/* Limits on what remote config we accept. */
	u32 max_to_self_delay;

	/* SEQUENTIA: a symmetric channel's shared delay: what we ask, and the
	 * most we accept (common/sym_scripts.h). */
	u16 symmetric_delay;

	/* These are the points lightningd told us to use when accepting or
	 * opening a channel. */
	struct basepoints our_points;
	struct pubkey our_funding_pubkey;

	/* Information we need between funding_start and funding_complete */
	struct basepoints their_points;
	struct pubkey their_funding_pubkey;

	/* hsmd gives us our first per-commitment point, and peer tells us
	 * theirs */
	struct pubkey first_per_commitment_point[NUM_SIDES];

	/* Initially temporary, then final channel id. */
	struct channel_id channel_id;

	/* Funding and feerate: set by opening peer. */
	struct amount_sat funding_sats;
	struct amount_msat push_msat;
	u32 feerate_per_kw;
	struct bitcoin_outpoint funding;

	/* The asset this channel is denominated in (33-byte version+tag).
	 * Asset-aware channels: the funder learns it from lightningd via
	 * openingd_funder_start; the fundee from the open_channel asset_id TLV.
	 * Defaults to the policy asset (an ordinary policy-asset channel). */
	u8 channel_asset[33];

	/* If non-NULL, this is the scriptpubkey we/they *must* close with */
	u8 *upfront_shutdown_script[NUM_SIDES];

	/* If non-NULL, the wallet index for the LOCAL script */
	u32 *local_upfront_shutdown_wallet_index;

	/* This is a cluster of fields in open_channel and accept_channel which
	 * indicate the restrictions each side places on the channel. */
	struct channel_config localconf, remoteconf;

	/* The channel structure, as defined in common/initial_channel.h.  While
	 * the structure has room for HTLCs, those routines are channeld-specific
	 * as initial channels never have HTLCs. */
	struct channel *channel;

	/* SEQUENTIA: a symmetric channel's kickoff signature and first
	 * states (common/sym_scripts.h). */
	struct bitcoin_signature *sym_kickoff_sig;
	struct sym_state *sym_local, *sym_remote;

	/* SEQUENTIA: a factory channel's id, (nonce, slot), which we open, and
	 * its factory (common/sym_factory.h). */
	struct bitcoin_outpoint *factory_id;
	struct sym_factory *factory;

	/* SEQUENTIA: a channel of several assets: its other lanes, and the
	 * peer's signature on each one's kickoff (common/sym_lanes.h). */
	struct sym_lane *sym_lanes;
	struct bitcoin_signature *sym_lane_sigs, *sym_lane_local_sigs;
	/* SEQUENTIA: a settle-clock channel's issuer, the funding input whose
	 * issuance makes its marker (common/sym_scripts.h). */
	struct bitcoin_outpoint *sym_issuer;
	/* The opener's settle-clock funding transaction, for the signer. */
	struct bitcoin_tx *sym_funding_tx;

	/* Channel type we agreed on (even before channel populated) */
	struct channel_type *channel_type;

	struct feature_set *our_features;

	struct amount_sat *reserve;

	bool allowdustreserve;

	bool dev_accept_any_channel_type;
};

/*~ If we can't agree on parameters, we fail to open the channel.
 *  Tell lightningd why. */
static void NORETURN negotiation_aborted(struct state *state, const char *why)
{
	status_debug("aborted opening negotiation: %s", why);
	/*~ The "billboard" (exposed as "status" in the JSON listpeers RPC
	 * call) is a transient per-channel area which indicates important
	 * information about what is happening.  It has a "permanent" area for
	 * each state, which can be used to indicate what went wrong in that
	 * state (such as here), and a single transient area for current
	 * status. */
	peer_billboard(true, why);

	/* Tell master that funding failed. */
	wire_sync_write(REQ_FD, take(towire_openingd_failed(NULL, why)));
	exit(0);
}

/*~ For negotiation failures: we tell them the parameter we didn't like. */
static void NORETURN negotiation_failed(struct state *state,
					const char *fmt, ...)
{
	va_list ap;
	const char *errmsg;
	u8 *msg;

	va_start(ap, fmt);
	errmsg = tal_vfmt(tmpctx, fmt, ap);
	va_end(ap);

	msg = towire_errorfmt(NULL, &state->channel_id,
			      "You gave bad parameters: %s", errmsg);
	peer_write(state->pps, take(msg));

	negotiation_aborted(state, errmsg);
}

static void set_reserve_absolute(struct state * state, const struct amount_sat dust_limit, struct amount_sat reserve_sat)
{
	status_debug("Setting their reserve to %s",
		     fmt_amount_sat(tmpctx, reserve_sat));
	if (state->allowdustreserve) {
		state->localconf.channel_reserve = reserve_sat;
	} else {
		/* BOLT #2:
		 *
		 * The sender:
		 * ...
		 * - MUST set `channel_reserve_satoshis` greater than or equal
		 *   to `dust_limit_satoshis` from the `open_channel` message.
		 */
		if (amount_sat_greater(dust_limit, reserve_sat)) {
			status_debug("Their reserve is too small, bumping to "
				     "dust_limit: %s < %s",
				     fmt_amount_sat(tmpctx, reserve_sat),
				     fmt_amount_sat(tmpctx, dust_limit));
			state->localconf.channel_reserve = dust_limit;
		} else {
			state->localconf.channel_reserve = reserve_sat;
		}
	}
}

/* We always set channel_reserve_satoshis to 1%, rounded down. */
static void set_reserve(struct state *state, const struct amount_sat dust_limit)
{
	set_reserve_absolute(state, dust_limit,
			     amount_sat_div(state->funding_sats, 100));
}

/* Whether this channel's fee limits, dust limit and minimum capacity are
 * valued through the node's exchange rate for the channel asset: on a
 * Sequentia network for every asset (the Sequence token is priced like any
 * other), on Liquid for every asset but the policy asset (the fee asset, at
 * par). */
static bool limits_valued_in_asset(const struct state *state)
{
	return chainparams->is_elements && chainparams->fee_asset_tag
		&& (chainparams->has_anchor_header
		    || !memeq(state->channel_asset, sizeof(state->channel_asset),
			      chainparams->fee_asset_tag,
			      sizeof(state->channel_asset)));
}

/* The rate lightningd gave us for the channel asset, or 0 if it has none. */
static u64 channel_asset_rate(const struct state *state)
{
	for (size_t i = 0; i < tal_count(state->asset_rate_values); i++) {
		if (memeq(state->asset_rate_tags + i * sizeof(state->channel_asset),
			  sizeof(state->channel_asset),
			  state->channel_asset,
			  sizeof(state->channel_asset)))
			return state->asset_rate_values[i];
	}
	return 0;
}

/* The node's dust limit (`chainparams->dust_limit`) and minimum channel
 * capacity (`--min-capacity-sat`) are reference amounts, like its fee
 * settings: a count of atoms would be dust in a cheap asset and a fortune in
 * a dear one.  A channel in an asset holds them at what they are worth in it,
 * by this node's rate, rounded up as the node rounds its own dust threshold.
 * The reserve follows: it is at least the dust limit (set_reserve). They are
 * fixed at funding, as BOLT 2 fixes `dust_limit_satoshis`. */
static void value_limits_in_asset(struct state *state, u64 rate)
{
	struct amount_sat ref_dust = state->localconf.dust_limit;

	state->localconf.dust_limit
		= amount_sat_in_asset(state->localconf.dust_limit, rate);
	state->min_effective_htlc_capacity
		= amount_msat_in_asset(state->min_effective_htlc_capacity, rate);
	status_debug("Channel asset at rate %"PRIu64": dust limit %s"
		     " (%s of the reference unit), minimum capacity %s",
		     rate,
		     fmt_amount_sat(tmpctx, state->localconf.dust_limit),
		     fmt_amount_sat(tmpctx, ref_dust),
		     fmt_amount_msat(tmpctx, state->min_effective_htlc_capacity));
}

/*~ Handle random messages we might get during opening negotiation, (eg. gossip)
 * returning the first non-handled one, or NULL if we aborted negotiation. */
static u8 *opening_negotiate_msg(const tal_t *ctx, struct state *state,
				 const struct channel_id *alternate)
{
	/* This is an event loop of its own.  That's generally considered poor
	 * form, but we use it in a very limited way. */
	for (;;) {
		u8 *msg;
		const char *err;

		/* The event loop is responsible for freeing tmpctx, so our
		 * temporary allocations don't grow unbounded. */
		clean_tmpctx();

		/* This helper routine polls both the peer and gossipd. */
		msg = peer_read(ctx, state->pps);

		/* BOLT #1:
		 *
		 * A receiving node:
		 *   - upon receiving a message of _odd_, unknown type:
		 *     - MUST ignore the received message.
		 */
		if (is_unknown_msg_discardable(msg))
			continue;

		/* A helper which decodes an error. */
		err = is_peer_error(tmpctx, msg);
		if (err) {
			negotiation_aborted(state,
					    tal_fmt(tmpctx, "They sent %s",
						    err));
			/* Return NULL so caller knows to stop negotiating. */
			return tal_free(msg);
		}

		err = is_peer_warning(tmpctx, msg);
		if (err) {
			status_info("They sent %s", err);
			tal_free(msg);
			continue;
		}

		/* If we get here, it's an interesting message. */
		return msg;
	}
}

static bool setup_channel_funder(struct state *state)
{
	/* --dev-force-tmp-channel-id specified */
	if (state->dev_force_tmp_channel_id)
		state->channel_id = *state->dev_force_tmp_channel_id;

	/* BOLT #2:
	 *
	 * The sending node:
	 *...
	 *  - if both nodes advertised `option_support_large_channel`:
	 *    - MAY set `funding_satoshis` greater than or equal to 2^24 satoshi.
	 *  - otherwise:
	 *    - MUST set `funding_satoshis` to less than 2^24 satoshi.
	 */
	if (!feature_negotiated(state->our_features,
				state->their_features, OPT_LARGE_CHANNELS)
	    && amount_sat_greater(state->funding_sats,
				  chainparams->max_funding)) {
		status_failed(STATUS_FAIL_MASTER_IO,
			      "funding_satoshis must be < %s, not %s",
			      fmt_amount_sat(tmpctx, chainparams->max_funding),
			      fmt_amount_sat(tmpctx, state->funding_sats));
		return false;
	}

	return true;
}

static void set_remote_upfront_shutdown(struct state *state,
					u8 *shutdown_scriptpubkey STEALS)
{
	char *err;

	err = validate_remote_upfront_shutdown(state, state->our_features,
					       state->their_features,
					       shutdown_scriptpubkey,
					       &state->upfront_shutdown_script[REMOTE]);

	if (err)
		peer_failed_err(state->pps, &state->channel_id, "%s", err);
}

/* SEQUENTIA: a factory channel's KO program (common/sym_factory.h): UPD(-1)
 * over the tag of its id, with the opener's and the accepter's update keys
 * (each side's delayed payment basepoint). */
static void factory_ko_program(const struct state *state,
			       const struct bitcoin_outpoint *id,
			       const struct pubkey *opener_key,
			       const struct pubkey *accepter_key, u8 program[32])
{
	struct sym_channel sc;
	struct sym_tree ko;

	sym_channel_init(&sc, &chainparams->genesis_blockhash, id, opener_key,
			 accepter_key, state->channel_asset,
			 state->localconf.to_self_delay);
	sym_kickoff_tree(tmpctx, &sc, &ko);
	sym_tree_program(&ko, program);
}

/* SEQUENTIA: a settle-clock channel's seed (common/sym_scripts.h), which
 * the funding pays the marker our issuer makes: KICK over the funding output
 * @funding_wscript and the capacity, RETIRE over both update keys (each
 * side's delayed payment basepoint).  We are the opener. */
static u8 *opener_clock_seed(const tal_t *ctx, const struct state *state,
			  const u8 *funding_wscript)
{
	struct sym_channel sc;
	struct bitcoin_outpoint unknown;
	u16 delay = state->localconf.to_self_delay
		> state->remoteconf.to_self_delay
		? state->localconf.to_self_delay
		: state->remoteconf.to_self_delay;

	/* The seed does not depend on the funding outpoint, which the tag
	 * holds and we do not know yet. */
	memset(&unknown, 0, sizeof(unknown));
	sym_channel_init(&sc, &chainparams->genesis_blockhash, &unknown,
			 &state->our_points.delayed_payment,
			 &state->their_points.delayed_payment,
			 state->channel_asset, delay);
	return sym_clock_seed(ctx, &sc, state->sym_issuer, funding_wscript,
			      state->funding_sats);
}

/* There is no kickoff to sign: the split takes no signature. */
static void factory_zero_sig(struct bitcoin_signature *sig)
{
	memset(&sig->s, 0, sizeof(sig->s));
	sig->sighash_type = SIGHASH_ALL;
}

/* We start the 'open a channel' negotation with the supplied peer, but
 * stop when we get to the part where we need the funding txid */
/* SEQUENTIA: a symmetric channel waits one shared delay, the larger of the
 * two to_self_delays, before any state settles, and its HTLCs wait with it:
 * we ask our --symmetric-delay, and refuse a longer one from the peer. */
static bool sym_delay_ok(struct state *state, bool check_theirs)
{
	if (!channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC))
		return true;
	if (state->symmetric_delay == 0) {
		negotiation_failed(state, "Symmetric channels are not offered"
				   " here");
		return false;
	}
	state->localconf.to_self_delay = state->symmetric_delay;
	if (check_theirs
	    && state->remoteconf.to_self_delay > state->symmetric_delay) {
		negotiation_failed(state, "Their shared delay %u exceeds the"
				   " %u blocks we take on a symmetric channel",
				   state->remoteconf.to_self_delay,
				   state->symmetric_delay);
		return false;
	}
	return true;
}

static u8 *funder_channel_start(struct state *state, u8 channel_flags,
				u32 nonanchor_feerate, u32 anchor_feerate,
				const struct channel_type *ctype TAKES)
{
	u8 *msg;
	u8 *funding_output_script;
	struct channel_id id_in;
	struct tlv_open_channel_tlvs *open_tlvs;
	struct tlv_accept_channel_tlvs *accept_tlvs;
	char *err_reason;
	u32 their_mindepth;
	u8 *sym_seed = NULL;

	status_debug("funder_channel_start");
	if (!setup_channel_funder(state))
		return NULL;

	/* lightningd refuses to open in an asset it has no rate for. */
	if (limits_valued_in_asset(state)) {
		u64 rate = channel_asset_rate(state);
		if (!rate) {
			negotiation_aborted(state,
					    tal_fmt(tmpctx, "channel asset %s has no fee exchange rate here",
						    tal_hexstr(tmpctx, state->channel_asset,
							       sizeof(state->channel_asset))));
			return NULL;
		}
		value_limits_in_asset(state, rate);
	}

	/* If we have a reserve override we use that, otherwise we'll
	 * use our default of 1% of the funding value. */
	if (state->reserve != NULL) {
		set_reserve_absolute(state, state->localconf.dust_limit,
				     *state->reserve);
	} else {
		set_reserve(state, state->localconf.dust_limit);
	}

	if (!state->upfront_shutdown_script[LOCAL])
		state->upfront_shutdown_script[LOCAL]
			= no_upfront_shutdown_script(state, state->developer,
						     state->our_features,
						     state->their_features);

	state->channel_type = channel_type_dup(state, ctype);
	/* We set scid alias if we're not announcing */
	if (feature_negotiated(state->our_features, state->their_features,
			       OPT_SCID_ALIAS)
	    && !(channel_flags & CHANNEL_FLAGS_ANNOUNCE_CHANNEL)) {
		channel_type_set_scid_alias(state->channel_type);
	}

	/* Which feerate do we use?  (We can lowball fees if using anchors!) */
	if (channel_type_has_anchors(state->channel_type)) {
		state->feerate_per_kw = anchor_feerate;
	} else {
		state->feerate_per_kw = nonanchor_feerate;
	}

	/* SEQUENTIA: a symmetric channel asks for the shared delay. */
	if (!sym_delay_ok(state, false))
		return NULL;

	/* If they use the same settings as us, would we fail?  If so, do that now. */
	if (!check_config_bounds(tmpctx, state->funding_sats,
				 state->feerate_per_kw,
				 state->max_to_self_delay,
				 state->min_effective_htlc_capacity,
				 &state->localconf,
				 &state->localconf,
				 channel_type_has(state->channel_type, OPT_ANCHORS_ZERO_FEE_HTLC_TX),
				 &err_reason)) {
		negotiation_aborted(state,
				    tal_fmt(tmpctx, "Not opening because if they used the same setting as us %s",
					    err_reason));
	}

	open_tlvs = tlv_open_channel_tlvs_new(tmpctx);
	open_tlvs->upfront_shutdown_script
		= state->upfront_shutdown_script[LOCAL];

	/* BOLT #2:
	 * - MUST set `channel_type`:
	 *     - MUST set it to a defined type representing the type it wants.
	 *     - MUST use the smallest bitmap possible to represent the channel
	 *       type.
	 *     - SHOULD NOT set it to a type containing a feature which was not
	 *       negotiated.
	 */
	open_tlvs->channel_type = state->channel_type->features;

	/* Asset-aware channels: tell the peer which asset the channel is
	 * denominated in.  Absent TLV == the policy asset (an ordinary channel),
	 * so policy-asset opens stay wire-identical. */
	if (chainparams->is_elements
	    && memcmp(state->channel_asset, chainparams->fee_asset_tag,
		      sizeof(state->channel_asset)) != 0) {
		open_tlvs->asset_id = tal_dup_arr(open_tlvs, u8,
						  state->channel_asset,
						  sizeof(state->channel_asset), 0);
	}

	/* SEQUENTIA: a channel of several assets names its other lanes
	 * (common/sym_lanes.h); only that channel type has them. */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_LANES)) {
		const char *why = tal_count(state->sym_lanes)
			? sym_lanes_check(tmpctx, state->sym_lanes,
					  state->channel_asset)
			: "no lane beside the channel's own";
		if (why) {
			negotiation_aborted(state,
					    tal_fmt(tmpctx, "Lanes: %s", why));
			return NULL;
		}
		open_tlvs->seq_lanes = sym_lanes_open_blob(open_tlvs,
							   state->sym_lanes);
	} else if (tal_count(state->sym_lanes)) {
		negotiation_aborted(state, "Lanes need the channel type of"
				    " several assets");
		return NULL;
	}

	/* SEQUENTIA: a settle-clock channel names its issuer, from whose
	 * outpoint the peer derives the marker its kickoff signature commits
	 * to (common/sym_scripts.h). */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_CLOCK)) {
		if (!state->sym_issuer) {
			negotiation_aborted(state, "A settle-clock channel needs"
					    " the funding input that issues"
					    " its marker");
			return NULL;
		}
		open_tlvs->sym_issuer
			= tal(open_tlvs, struct tlv_open_channel_tlvs_sym_issuer);
		open_tlvs->sym_issuer->txid = state->sym_issuer->txid;
		open_tlvs->sym_issuer->outnum = state->sym_issuer->n;
	}

	msg = towire_open_channel(NULL,
				  &chainparams->genesis_blockhash,
				  &state->channel_id,
				  state->funding_sats,
				  state->push_msat,
				  state->localconf.dust_limit,
				  state->localconf.max_htlc_value_in_flight,
				  state->localconf.channel_reserve,
				  state->localconf.htlc_minimum,
				  state->feerate_per_kw,
				  state->localconf.to_self_delay,
				  state->localconf.max_accepted_htlcs,
				  &state->our_funding_pubkey,
				  &state->our_points.revocation,
				  &state->our_points.payment,
				  &state->our_points.delayed_payment,
				  &state->our_points.htlc,
				  &state->first_per_commitment_point[LOCAL],
				  channel_flags,
				  open_tlvs);
	peer_write(state->pps, take(msg));

	/* This is usually a very transient state... */
	peer_billboard(false,
		       "Funding channel start: offered, now waiting for accept_channel");

	/* ... since their reply should be immediate. */
	msg = opening_negotiate_msg(tmpctx, state, NULL);
	if (!msg)
		return NULL;

	/* BOLT #2:
	 *
	 * The receiving node MUST fail the channel if:
	 *...
	 *  - `funding_pubkey`, `revocation_basepoint`, `htlc_basepoint`,
	 *    `payment_basepoint`, or `delayed_payment_basepoint` are not
	 *    valid secp256k1 pubkeys in compressed format.
	 */
	if (!fromwire_accept_channel(tmpctx, msg, &id_in,
				     &state->remoteconf.dust_limit,
				     &state->remoteconf.max_htlc_value_in_flight,
				     &state->remoteconf.channel_reserve,
				     &state->remoteconf.htlc_minimum,
				     &their_mindepth,
				     &state->remoteconf.to_self_delay,
				     &state->remoteconf.max_accepted_htlcs,
				     &state->their_funding_pubkey,
				     &state->their_points.revocation,
				     &state->their_points.payment,
				     &state->their_points.delayed_payment,
				     &state->their_points.htlc,
				     &state->first_per_commitment_point[REMOTE],
				     &accept_tlvs)) {
		peer_failed_err(state->pps,
				&state->channel_id,
				"Parsing accept_channel %s", tal_hex(msg, msg));
	}
	set_remote_upfront_shutdown(state, accept_tlvs->upfront_shutdown_script);

	status_debug(
	    "accept_channel: max_htlc_value_in_flight=%s, channel_reserve=%s, "
	    "htlc_minimum=%s, minimum_depth=%d",
	    fmt_amount_msat(tmpctx, state->remoteconf.max_htlc_value_in_flight),
	    fmt_amount_sat(tmpctx, state->remoteconf.channel_reserve),
	    fmt_amount_msat(tmpctx, state->remoteconf.htlc_minimum),
	    their_mindepth);

	/* BOLT #2:
	 *   - if the message doesn't include a `channel_type`:
	 *     - MUST fail the channel.
	 */
	if (!accept_tlvs->channel_type) {
		negotiation_failed(state,
				   "accept_channel without a channel_type");
	}

	/* BOLT #2:
	 * - if `channel_type` does not match the `channel_type` from `open_channel`:
	 *    - MUST fail the channel.
	 */
	/* Simple case: caller specified, don't allow any variants */
	if (!featurebits_eq(accept_tlvs->channel_type, state->channel_type->features)) {
		negotiation_failed(state,
				   "Return unoffered channel_type: %s",
				   fmt_featurebits(tmpctx,
						   accept_tlvs->channel_type));
		return NULL;
	}

	/* BOLT #2:
	 *
	 * The `temporary_channel_id` MUST be the same as the
	 * `temporary_channel_id` in the `open_channel` message. */
	if (!channel_id_eq(&id_in, &state->channel_id))
		/* In this case we exit, since we don't know what's going on. */
		peer_failed_err(state->pps, &id_in,
				"accept_channel ids don't match: sent %s got %s",
				fmt_channel_id(msg, &id_in),
				fmt_channel_id(msg,
					       &state->channel_id));

	if (!state->allowdustreserve &&
	    amount_sat_greater(state->remoteconf.dust_limit,
			       state->localconf.channel_reserve)) {
		negotiation_failed(state,
				   "dust limit %s"
				   " would be above our reserve %s",
				   fmt_amount_sat(tmpctx, state->remoteconf.dust_limit),
				   fmt_amount_sat(tmpctx, state->localconf.channel_reserve));
		return NULL;
	}

	/* If we allow dust reserves, we might end up in a situation
	 * in which all the channel funds are allocated to HTLCs,
	 * leaving just dust to_us and to_them outputs. If the HTLCs
	 * themselves are dust as well, our commitment transaction is
	 * now invalid since it has no outputs at all, putting us in a
	 * weird situation where the channel cannot be closed
	 * unilaterally at all. (Thanks Rusty for identifying this
	 * edge case). */
	struct amount_sat alldust, mindust =
	    amount_sat_greater(state->remoteconf.dust_limit,
			       state->localconf.dust_limit)
		? state->localconf.dust_limit
		: state->remoteconf.dust_limit;
	size_t maxhtlcs = state->remoteconf.max_accepted_htlcs +
			  state->localconf.max_accepted_htlcs;
	if (!amount_sat_mul(&alldust, mindust, maxhtlcs + 2)) {
		negotiation_failed(
		    state,
		    "Overflow while computing total possible dust amount");
		return NULL;
	}

	if (state->allowdustreserve &&
	    feature_negotiated(state->our_features, state->their_features,
			       OPT_ZEROCONF) &&
	    amount_sat_greater_eq(alldust, state->funding_sats)) {
		negotiation_failed(
		    state,
		    "channel funding %s too small for chosen "
		    "parameters: a total of %zu HTLCs with dust value %s would "
		    "result in a commitment_transaction without outputs. "
		    "Please increase the funding amount or reduce the "
		    "max_accepted_htlcs to ensure at least one non-dust "
		    "output.",
		    fmt_amount_sat(tmpctx, state->funding_sats),
		    maxhtlcs,
		    fmt_amount_sat(tmpctx, mindust));
		return NULL;
	}

	if (!sym_delay_ok(state, true))
		return NULL;

	if (!check_config_bounds(tmpctx, state->funding_sats,
				 state->feerate_per_kw,
				 state->max_to_self_delay,
				 state->min_effective_htlc_capacity,
				 &state->remoteconf,
				 &state->localconf,
				 channel_type_has(state->channel_type, OPT_ANCHORS_ZERO_FEE_HTLC_TX),
				 &err_reason)) {
		negotiation_failed(state, "%s", err_reason);
		return NULL;
	}

	funding_output_script =
		scriptpubkey_p2wsh(tmpctx,
				   bitcoin_redeem_2of2(tmpctx,
						       &state->our_funding_pubkey,
						       &state->their_funding_pubkey));

	/* SEQUENTIA: a factory channel's slot pays its KO, which the factory
	 * output commits to (common/sym_factory.h). */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_FACTORY)) {
		u8 program[32];

		if (!state->factory_id) {
			negotiation_failed(state, "A factory channel needs its"
					   " factory");
			return NULL;
		}
		factory_ko_program(state, state->factory_id,
				   &state->our_points.delayed_payment,
				   &state->their_points.delayed_payment,
				   program);
		funding_output_script = tal_arr(tmpctx, u8,
						BITCOIN_SCRIPTPUBKEY_P2TR_LEN);
		funding_output_script[0] = OP_1;
		funding_output_script[1] = 32;
		memcpy(funding_output_script + 2, program, 32);
	} else if (state->factory_id) {
		negotiation_failed(state, "A factory slot needs the factory"
				   " channel type");
		return NULL;
	}

	/* SEQUENTIA: a settle-clock channel's funding also pays its marker to
	 * the seed, and is mined before the channel locks in: the accepter
	 * checks the issuance then (common/sym_scripts.h). */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_CLOCK)) {
		if (their_mindepth == 0) {
			negotiation_failed(state, "A settle-clock channel's"
					   " funding must be mined before it"
					   " locks in");
			return NULL;
		}
		sym_seed = opener_clock_seed(tmpctx, state,
					  bitcoin_redeem_2of2(tmpctx,
							      &state->our_funding_pubkey,
							      &state->their_funding_pubkey));
	}

	/* If we have negotiated `option_zeroconf` then we're allowed
	 * to send `channel_ready` whenever we want. So ignore their
	 * `minimum_depth` and use ours instead. Otherwise we use the
	 * old behavior of using their value and both side will wait
	 * for that number of confirmations. */
	/* SEQUENTIA: a settle-clock or multi-asset channel's funding is mined
	 * before it locks in, on either side. */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_CLOCK)
	    || channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_LANES)) {
		state->minimum_depth = their_mindepth ? their_mindepth : 1;
	} else if (feature_negotiated(state->our_features, state->their_features,
				      OPT_ZEROCONF)) {
		status_debug(
		    "We negotiated option_zeroconf, using our minimum_depth=%d",
		    state->minimum_depth);
		/* We set this now to show we're zeroconf */
		if (their_mindepth == 0)
			channel_type_set_zeroconf(state->channel_type);
	} else {
		state->minimum_depth = their_mindepth;
	}

	/* Update the billboard with our infos */
	peer_billboard(false,
		       "Funding channel start: awaiting funding_txid with output to %s",
		       tal_hex(tmpctx, funding_output_script));

	return towire_openingd_funder_start_reply(state,
						  funding_output_script,
						  feature_negotiated(
							  state->our_features,
							  state->their_features,
							  OPT_UPFRONT_SHUTDOWN_SCRIPT),
						  state->channel_type,
						  sym_seed);
}

/* SEQUENTIA: a symmetric channel (common/sym_scripts.h): our funding key's
 * kickoff signature, and our update signature on a state. */
static void sym_sign_kickoff(const struct channel *channel,
			     const struct bitcoin_tx *kickoff,
			     struct bitcoin_signature *sig)
{
	u8 *msg = towire_hsmd_sign_sym_kickoff(NULL, kickoff,
					       &channel->funding_pubkey[REMOTE]);
	wire_sync_write(HSM_FD, take(msg));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_sign_tx_reply(msg, sig))
		status_failed(STATUS_FAIL_HSM_IO, "Bad sign_sym_kickoff reply %s",
			      tal_hex(tmpctx, msg));
}

static void sym_sign_state(const struct channel *channel,
			   struct sym_state *st)
{
	u8 *msg;

	/* A channel of several assets: its states name their assets
	 * (common/sym_lanes.h). */
	if (channel->sym_lanes) {
		size_t n = tal_count(channel->sym_lanes);
		struct amount_sat *sats = tal_arr(tmpctx, struct amount_sat, n);
		u8 *assets = tal_arr(tmpctx, u8, n * 33);

		for (size_t i = 0; i < n; i++) {
			sats[i] = channel->sym_lanes[i].funding_sats;
			memcpy(assets + i * 33, channel->sym_lanes[i].asset, 33);
		}
		msg = towire_hsmd_sign_sym_lanes_state(NULL, &channel->funding,
						       channel->opener == LOCAL,
						       &channel->basepoints[REMOTE].delayed_payment,
						       channel->channel_asset,
						       channel->funding_sats,
						       sym_shared_delay(channel),
						       sats, assets, st, NULL, NULL);
		wire_sync_write(HSM_FD, take(msg));
		msg = wire_sync_read(tmpctx, HSM_FD);
		if (!fromwire_hsmd_sign_sym_lanes_state_reply(msg,
							      &st->sig[LOCAL]))
			status_failed(STATUS_FAIL_HSM_IO,
				      "Bad sign_sym_lanes_state reply %s",
				      tal_hex(tmpctx, msg));
		st->has_sig[LOCAL] = true;
		return;
	}

	/* A settle-clock channel's states (common/sym_scripts.h). */
	if (channel->sym_issuer) {
		msg = towire_hsmd_sign_sym_clock_state(NULL, &channel->funding,
						       channel->opener == LOCAL,
						       &channel->basepoints[REMOTE].delayed_payment,
						       channel->channel_asset,
						       sym_shared_delay(channel),
						       channel->sym_issuer,
						       channel->funding_sats,
						       &channel->funding_pubkey[REMOTE],
						       st, NULL);
		wire_sync_write(HSM_FD, take(msg));
		msg = wire_sync_read(tmpctx, HSM_FD);
		if (!fromwire_hsmd_sign_sym_clock_state_reply(msg,
							      &st->sig[LOCAL]))
			status_failed(STATUS_FAIL_HSM_IO,
				      "Bad sign_sym_clock_state reply %s",
				      tal_hex(tmpctx, msg));
		st->has_sig[LOCAL] = true;
		return;
	}

	msg = towire_hsmd_sign_sym_state(NULL, &channel->funding,
					 channel->opener == LOCAL,
					 &channel->basepoints[REMOTE].delayed_payment,
					 channel->channel_asset,
					 sym_shared_delay(channel), st,
					 NULL);
	wire_sync_write(HSM_FD, take(msg));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_sign_sym_state_reply(msg, &st->sig[LOCAL]))
		status_failed(STATUS_FAIL_HSM_IO, "Bad sign_sym_state reply %s",
			      tal_hex(tmpctx, msg));
	st->has_sig[LOCAL] = true;
}

/* SEQUENTIA: a channel of several assets (common/sym_lanes.h): its other
 * lanes, all the opener's at first. */
static void sym_attach_lanes(struct state *state)
{
	struct channel *channel = state->channel;
	size_t n = tal_count(state->sym_lanes);

	if (!n)
		return;
	channel->sym_lanes = tal_dup_talarr(channel, struct sym_lane,
					    state->sym_lanes);
	channel->sym_lane_bal = tal_arrz(channel, struct sym_lane_balance, n);
	for (size_t l = 0; l < n; l++) {
		struct amount_msat all;

		if (!amount_sat_to_msat(&all, state->sym_lanes[l].funding_sats))
			abort();
		for (enum side v = 0; v < NUM_SIDES; v++)
			channel->sym_lane_bal[l].owed[v][channel->opener] = all;
	}
}

/* Our signature on each other lane's kickoff. */
static secp256k1_ecdsa_signature *sym_sign_lane_kickoffs(const tal_t *ctx,
							 struct state *state)
{
	size_t n = tal_count(state->sym_lanes);
	secp256k1_ecdsa_signature *sigs
		= tal_arr(ctx, secp256k1_ecdsa_signature, n);

	state->sym_lane_local_sigs = tal_arr(state, struct bitcoin_signature, n);
	for (size_t l = 0; l < n; l++) {
		const u8 *wscript;
		struct bitcoin_tx *ko = sym_lane_kickoff_tx(tmpctx,
							    state->channel,
							    l + 1, &wscript);
		sym_sign_kickoff(state->channel, ko,
				 &state->sym_lane_local_sigs[l]);
		sigs[l] = state->sym_lane_local_sigs[l].s;
	}
	return sigs;
}

/* The peer's signature on each other lane's kickoff, checked. */
static void sym_check_lane_kickoffs(struct state *state,
				    const secp256k1_ecdsa_signature *theirs)
{
	size_t n = tal_count(state->sym_lanes);

	state->sym_lane_sigs = tal_arr(state, struct bitcoin_signature, n);
	for (size_t l = 0; l < n; l++) {
		const u8 *wscript;
		struct bitcoin_tx *ko = sym_lane_kickoff_tx(tmpctx,
							    state->channel,
							    l + 1, &wscript);

		state->sym_lane_sigs[l].s = theirs[l];
		state->sym_lane_sigs[l].sighash_type
			= SIGHASH_SINGLE | SIGHASH_ANYONECANPAY;
		if (!check_tx_sig(ko, 0, NULL, wscript,
				  &state->channel->funding_pubkey[REMOTE],
				  &state->sym_lane_sigs[l]))
			peer_failed_err(state->pps, &state->channel_id,
					"Bad kickoff signature %s for lane"
					" %zu: %s",
					fmt_bitcoin_signature(tmpctx,
							      &state->sym_lane_sigs[l]),
					l + 1, fmt_bitcoin_tx(tmpctx, ko));
	}
}

/* The peer's first state, signed by us; NULL if it cannot be paid. */
static struct sym_state *sym_first_remote(struct state *state)
{
	const char *err;
	struct sym_state *st = sym_channel_state(state, state->channel, REMOTE,
						 0, NULL, NULL, &err);
	if (!st)
		return NULL;
	sym_sign_state(state->channel, st);
	return st;
}

/* Our first state, with the peer's signature checked and ours added. */
static void sym_first_local(struct state *state, const struct bip340sig *theirs)
{
	const char *err;

	if (!theirs)
		peer_failed_err(state->pps, &state->channel_id,
				"Symmetric channel: no update signature");
	state->sym_local = sym_channel_state(state, state->channel, LOCAL, 0,
					     NULL, NULL, &err);
	if (!state->sym_local)
		peer_failed_err(state->pps, &state->channel_id,
				"Symmetric channel: first state: %s", err);
	if (!sym_channel_check_sig(state->channel, state->sym_local, REMOTE,
				   theirs))
		peer_failed_err(state->pps, &state->channel_id,
				"Bad update signature %s on state %"PRId64,
				fmt_bip340sig(tmpctx, theirs),
				state->sym_local->num);
	state->sym_local->sig[REMOTE] = *theirs;
	state->sym_local->has_sig[REMOTE] = true;
	sym_sign_state(state->channel, state->sym_local);
}

static bool funder_finalize_channel_setup(struct state *state,
					  struct amount_msat local_msat,
					  struct bitcoin_signature *sig,
					  struct bitcoin_tx **tx,
					  struct penalty_base **pbase)
{
	u8 *msg;
	struct channel_id id_in;
	struct tlv_funding_signed_tlvs *fs_tlvs;
	const u8 *wscript;
	struct channel_id cid;
	char *err_reason;
	struct wally_tx_output *direct_outputs[NUM_SIDES];

	/*~ Channel is ready; Report the channel parameters to the signer. */
	msg = towire_hsmd_setup_channel(NULL,
				       true,	/* is_outbound */
				       state->funding_sats,
				       state->push_msat,
				       &state->funding.txid,
				       state->funding.n,
				       state->localconf.to_self_delay,
				       state->upfront_shutdown_script[LOCAL],
				       state->local_upfront_shutdown_wallet_index,
				       &state->their_points,
				       &state->their_funding_pubkey,
				       state->remoteconf.to_self_delay,
				       state->upfront_shutdown_script[REMOTE],
				       state->channel_type,
				       hsm_setup_channel_limits(tmpctx,
								&state->localconf,
								&state->remoteconf));
	wire_sync_write(HSM_FD, take(msg));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_setup_channel_reply(msg))
		status_failed(STATUS_FAIL_HSM_IO, "Bad setup_channel_reply %s",
			      tal_hex(tmpctx, msg));

	/* SEQUENTIA: a settle-clock channel's funding, which lightningd
	 * checked, goes to the signer before it signs a state that pays us
	 * (lightningd/sym_clock.h). */
	if (state->sym_issuer && state->sym_funding_tx) {
		msg = towire_hsmd_check_sym_clock_funding(NULL, NULL, 0,
							  linearize_tx(tmpctx,
								       state->sym_funding_tx),
							  &state->funding,
							  state->sym_issuer);
		wire_sync_write(HSM_FD, take(msg));
		msg = wire_sync_read(tmpctx, HSM_FD);
		if (!fromwire_hsmd_check_sym_clock_funding_reply(msg)) {
			negotiation_failed(state, "The signer refused the"
					   " settle clock's funding");
			return false;
		}
	}

	/* SEQUENTIA: a multi-asset channel's funding goes to the signer before
	 * it signs any kickoff or state, so it learns each lane's asset and
	 * value from the funding transaction itself (common/sym_lanes.h). */
	if (tal_count(state->sym_lanes) && state->sym_funding_tx) {
		size_t n = tal_count(state->sym_lanes);
		u32 *outnums = tal_arr(tmpctx, u32, n);
		bool ok;

		for (size_t l = 0; l < n; l++)
			outnums[l] = state->sym_lanes[l].outnum;
		msg = towire_hsmd_check_sym_lanes_funding(NULL, NULL, 0,
							  linearize_tx(tmpctx,
								       state->sym_funding_tx),
							  &state->funding,
							  outnums);
		wire_sync_write(HSM_FD, take(msg));
		msg = wire_sync_read(tmpctx, HSM_FD);
		if (!fromwire_hsmd_check_sym_lanes_funding_reply(msg, &ok)
		    || !ok) {
			negotiation_failed(state, "The signer refused the"
					   " lanes' funding");
			return false;
		}
	}

	/*~ Now we can initialize the `struct channel`.  This represents
	 * the current channel state and is how we can generate the current
	 * commitment transaction.
	 *
	 * The routines to support `struct channel` are split into a common
	 * part (common/initial_channel) which doesn't support HTLCs and is
	 * enough for us here, and the complete channel support required by
	 * `channeld` which lives in channeld/full_channel. */
	derive_channel_id(&cid, &state->funding);

	state->channel = new_initial_channel(state,
					     &cid,
					     &state->funding,
					     state->minimum_depth,
					     NULL, 0, /* No channel lease */
					     state->funding_sats,
					     local_msat,
					     take(new_fee_states(NULL, LOCAL,
								 &state->feerate_per_kw)),
					     &state->localconf,
					     &state->remoteconf,
					     &state->our_points,
					     &state->their_points,
					     &state->our_funding_pubkey,
					     &state->their_funding_pubkey,
					     state->channel_type,
					     feature_offered(state->their_features,
							     OPT_LARGE_CHANNELS),
					     /* Opener is local */
					     LOCAL);
	/* We were supposed to do enough checks above, but just in case,
	 * new_initial_channel will fail to create absurd channels */
	if (!state->channel)
		peer_failed_err(state->pps,
				&state->channel_id,
				"could not create channel with given config");

	/* Asset-aware channels: new_initial_channel defaulted channel_asset to
	 * the policy asset; stamp the negotiated asset so the commitment tx
	 * below is built in it. */
	memcpy(state->channel->channel_asset, state->channel_asset,
	       sizeof(state->channel->channel_asset));
	sym_attach_lanes(state);
	/* SEQUENTIA: a settle-clock channel's kickoff and states are the
	 * clock's (common/sym_scripts.h). */
	if (state->sym_issuer)
		state->channel->sym_issuer
			= tal_dup(state->channel, struct bitcoin_outpoint,
				  state->sym_issuer);

	/* BOLT #2:
	 *
	 * ### The `funding_created` Message
	 *
	 * This message describes the outpoint which the funder has created
	 * for the initial commitment transactions.  After receiving the
	 * peer's signature, via `funding_signed`, it will broadcast the funding
	 * transaction.
	 */
	/* This gives us their first commitment transaction. */
	*tx = initial_channel_tx(state, &wscript, state->channel,
				&state->first_per_commitment_point[REMOTE],
				REMOTE, direct_outputs, &err_reason);
	if (!*tx) {
		/* This should not happen: we should never create channels we
		 * can't afford the fees for after reserve. */
		negotiation_failed(state,
				   "Could not meet their fees and reserve: %s", err_reason);
		goto fail;
	}

	if (direct_outputs[LOCAL])
		*pbase = penalty_base_new(state, 0, *tx, direct_outputs[LOCAL]);
	else
		*pbase = NULL;

	/* SEQUENTIA: a symmetric channel: we sign the kickoff and their first
	 * state; no penalty base, as nothing is ever punished. */
	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC)) {
		struct tlv_funding_created_tlvs *fc_tlvs
			= tlv_funding_created_tlvs_new(tmpctx);

		*pbase = tal_free(*pbase);
		/* A settle-clock channel's first state goes to the signer
		 * before its kickoff: the state names the issuer, whose marker
		 * the kickoff's KO holds. */
		if (state->channel->sym_issuer) {
			state->sym_remote = sym_first_remote(state);
			if (!state->sym_remote) {
				negotiation_failed(state, "Could not build their"
						   " first state");
				goto fail;
			}
		}
		/* A factory channel has no kickoff: the split takes no
		 * signature.  It sends the factory instead. */
		if (channel_has(state->channel, OPT_SEQ_SYMMETRIC_FACTORY)) {
			u8 *blob = tal_arr(tmpctx, u8, 0);

			factory_zero_sig(sig);
			towire_sym_factory(&blob, state->factory);
			fc_tlvs->sym_factory = blob;
		} else
			sym_sign_kickoff(state->channel, *tx, sig);
		state->sym_kickoff_sig = tal_dup(state, struct bitcoin_signature,
						 sig);
		if (!state->sym_remote)
			state->sym_remote = sym_first_remote(state);
		if (!state->sym_remote) {
			negotiation_failed(state, "Could not build their first"
					   " state");
			goto fail;
		}
		fc_tlvs->sym_sig = tal_dup(fc_tlvs, struct bip340sig,
					   &state->sym_remote->sig[LOCAL]);
		if (state->channel->sym_lanes)
			fc_tlvs->seq_lanes
				= sym_lanes_created_blob(fc_tlvs,
							 state->sym_lanes,
							 sym_sign_lane_kickoffs(tmpctx,
										state));
		msg = towire_funding_created(state, &state->channel_id,
					     &state->funding.txid,
					     state->funding.n,
					     &sig->s, fc_tlvs);
		peer_write(state->pps, msg);
		goto wait_funding_signed;
	}

	/* We ask the HSM to sign their commitment transaction for us: it knows
	 * our funding key, it just needs the remote funding key to create the
	 * witness script.  It also needs the amount of the funding output,
	 * as segwit signatures commit to that as well, even though it doesn't
	 * explicitly appear in the transaction itself. */
	u32 feerate = 0; // unused since there are no htlcs
	u64 commit_num = 0;
	msg = towire_hsmd_sign_remote_commitment_tx(NULL,
						   *tx,
						   &state->channel->funding_pubkey[REMOTE],
						   &state->first_per_commitment_point[REMOTE],
						    channel_has(state->channel,
								OPT_STATIC_REMOTEKEY),
						    commit_num,
						    NULL, /* No htlcs */
						    feerate);

	wire_sync_write(HSM_FD, take(msg));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_sign_tx_reply(msg, sig))
		status_failed(STATUS_FAIL_HSM_IO, "Bad sign_tx_reply %s",
			      tal_hex(tmpctx, msg));

	/* You can tell this has been a problem before, since there's a debug
	 * message here: */
	status_debug("signature %s on tx %s using key %s",
		     fmt_bitcoin_signature(tmpctx, sig),
		     fmt_bitcoin_tx(tmpctx, *tx),
		     fmt_pubkey(tmpctx,
				    &state->our_funding_pubkey));

	/* Now we give our peer the signature for their first commitment
	 * transaction. */
	msg = towire_funding_created(state, &state->channel_id,
				     &state->funding.txid,
				     state->funding.n,
				     &sig->s, NULL);
	peer_write(state->pps, msg);

wait_funding_signed:

	/* BOLT #2:
	 *
	 * ### The `funding_signed` Message
	 *
	 * This message gives the funder the signature it needs for the first
	 * commitment transaction, so it can broadcast the transaction knowing
	 * that funds can be redeemed, if need be.
	 */
	peer_billboard(false,
		       "Funding channel: create first tx, now waiting for their signature");

	/* Now they send us their signature for that first commitment
	 * transaction.  Note that errors may refer to the temporary channel
	 * id (state->channel_id), but success should refer to the new
	 * "cid" */
	msg = opening_negotiate_msg(tmpctx, state, &cid);
	if (!msg)
		goto fail;

	sig->sighash_type = SIGHASH_ALL;
	/* SEQUENTIA: a symmetric channel's commitment is its kickoff. */
	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC))
		sig->sighash_type = SIGHASH_SINGLE | SIGHASH_ANYONECANPAY;
	if (!fromwire_funding_signed(tmpctx, msg, &id_in, &sig->s, &fs_tlvs))
		peer_failed_err(state->pps, &state->channel_id,
				"Parsing funding_signed: %s", tal_hex(msg, msg));
	/* BOLT #2:
	 *
	 * This message introduces the `channel_id` to identify the channel.
	 * It's derived from the funding transaction by combining the
	 * `funding_txid` and the `funding_output_index`, using big-endian
	 * exclusive-OR (i.e. `funding_output_index` alters the last 2
	 * bytes).
	 */

	/*~ Back in Milan, we chose to allow multiple channels between peers in
	 * the protocol.  I insisted that we multiplex these over the same
	 * socket, and (even though I didn't plan on implementing it anytime
	 * soon) that we put it into the first version of the protocol
	 * because it would be painful to add in later.
	 *
	 * My logic seemed sound: we treat new connections as an implication
	 * that the old connection has disconnected, which happens more often
	 * than you'd hope on modern networks.  However, supporting multiple
	 * channels via multiple connections would be far easier for us to
	 * support with our (introduced-since) separate daemon model.
	 *
	 * Let this be a lesson: beware premature specification, even if you
	 * suspect "we'll need it later!". */
	state->channel_id = cid;

	if (!channel_id_eq(&id_in, &state->channel_id))
		peer_failed_err(state->pps, &id_in,
				"funding_signed ids don't match: expected %s got %s",
				fmt_channel_id(msg,
					       &state->channel_id),
				fmt_channel_id(msg, &id_in));

	/* BOLT #2:
	 *
	 * The recipient:
	 *   - if `signature` is incorrect OR non-compliant with LOW-S-standard rule...:
	 *     - MUST send a `warning` and close the connection, or send an
	 *       `error` and fail the channel.
	 */
	/* So we create *our* initial commitment transaction, and check the
	 * signature they sent against that. */
	*tx = initial_channel_tx(state, &wscript, state->channel,
				 &state->first_per_commitment_point[LOCAL],
				 LOCAL, direct_outputs, &err_reason);
	if (!*tx) {
		negotiation_failed(state,
				   "Could not meet our fees and reserve: %s", err_reason);
		goto fail;
	}

	/* SEQUENTIA: a symmetric channel: their update signature on our
	 * first state, then ours (a signer that holds a balance checks the
	 * state there). */
	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC))
		sym_first_local(state, fs_tlvs->sym_sig);
	else
		validate_initial_commitment_signature(HSM_FD, *tx, sig);

	/* SEQUENTIA: and their signature on each other lane's kickoff. */
	if (state->channel->sym_lanes) {
		secp256k1_ecdsa_signature *theirs;

		if (!fs_tlvs->seq_lanes
		    || !sym_lanes_from_signed_blob(tmpctx, fs_tlvs->seq_lanes,
						   tal_count(state->sym_lanes),
						   &theirs))
			peer_failed_err(state->pps, &state->channel_id,
					"funding_signed without each lane's"
					" kickoff signature");
		sym_check_lane_kickoffs(state, theirs);
	}

	/* SEQUENTIA: a factory channel has no kickoff, so no signature on
	 * it: theirs is zero, and not kept on the transaction. */
	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC_FACTORY)) {
		factory_zero_sig(sig);
		peer_billboard(false, "Funding channel: opening negotiation"
			       " succeeded");
		return true;
	}

	if (!check_tx_sig(*tx, 0, NULL, wscript, &state->their_funding_pubkey, sig)) {
		peer_failed_err(state->pps, &state->channel_id,
				"Bad signature %s on tx %s using key %s (channel_type=%s)",
				fmt_bitcoin_signature(tmpctx,
					       sig),
				fmt_bitcoin_tx(tmpctx, *tx),
				fmt_pubkey(tmpctx,
					       &state->their_funding_pubkey),
				fmt_featurebits(tmpctx,
						state->channel->type->features));
	}

	/* We save their sig to our first commitment tx */
	if (!psbt_input_set_signature((*tx)->psbt, 0,
				      &state->their_funding_pubkey,
				      sig))
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Unable to set signature internally");

	peer_billboard(false, "Funding channel: opening negotiation succeeded");

	return true;

fail:
	tal_free(wscript);
	return false;
}

static u8 *funder_channel_complete(struct state *state)
{
	/* Remote commitment tx */
	struct bitcoin_tx *tx;
	struct bitcoin_signature sig;
	struct amount_msat local_msat;
	struct penalty_base *pbase;

	/* Update the billboard about what we're doing*/
	peer_billboard(false,
		       "Funding channel con't: continuing with funding_txid %s",
		       fmt_bitcoin_txid(tmpctx, &state->funding.txid));

	/* We recalculate the local_msat from cached values; should
	 * succeed because we checked it earlier */
	if (!amount_sat_sub_msat(&local_msat, state->funding_sats, state->push_msat))
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "push_msat %s > funding %s?",
			      fmt_amount_msat(tmpctx, state->push_msat),
			      fmt_amount_sat(tmpctx, state->funding_sats));

	if (!funder_finalize_channel_setup(state, local_msat, &sig, &tx,
					   &pbase))
		return NULL;

	return towire_openingd_funder_reply(state,
					   &state->remoteconf,
					   tx,
					   pbase,
					   &sig,
					   &state->their_points.revocation,
					   &state->their_points.payment,
					   &state->their_points.htlc,
					   &state->their_points.delayed_payment,
					   &state->first_per_commitment_point[REMOTE],
					   state->minimum_depth,
					   &state->their_funding_pubkey,
					   &state->funding,
					   state->feerate_per_kw,
					   state->localconf.channel_reserve,
					   state->localconf.dust_limit,
					   state->upfront_shutdown_script[REMOTE],
					   state->channel_type,
					   state->channel_asset,
					   state->sym_kickoff_sig,
					   state->sym_local,
					   state->sym_remote,
					   state->sym_lanes,
					   state->sym_lane_sigs,
					   state->sym_lane_local_sigs);
}

/*~ The peer sent us an `open_channel`, that means we're the fundee. */
static u8 *fundee_channel(struct state *state, const u8 *open_channel_msg)
{
	struct channel_id id_in;
	struct basepoints theirs;
	struct pubkey their_funding_pubkey;
	struct bitcoin_signature theirsig, sig;
	struct bitcoin_tx *local_commit, *remote_commit;
	struct bitcoin_blkid chain_hash;
	u8 *msg;
	const u8 *wscript;
	u8 channel_flags;
	u16 funding_txout;
	char* err_reason;
	struct wally_tx_output *direct_outputs[NUM_SIDES];
	struct penalty_base *pbase;
	struct tlv_accept_channel_tlvs *accept_tlvs;
	struct tlv_open_channel_tlvs *open_tlvs;
	struct tlv_funding_created_tlvs *fc_tlvs;
	struct amount_sat *reserve;

	/* SEQUENTIA: nothing of an earlier attempt's settle clock. */
	state->sym_issuer = tal_free(state->sym_issuer);

	/* BOLT #2:
	 *
	 * The receiving node MUST fail the channel if:
	 *...
	 *  - `funding_pubkey`, `revocation_basepoint`, `htlc_basepoint`,
	 *    `payment_basepoint`, or `delayed_payment_basepoint` are not valid
	 *     secp256k1 pubkeys in compressed format.
	 */
	if (!fromwire_open_channel(tmpctx, open_channel_msg, &chain_hash,
			    &state->channel_id,
			    &state->funding_sats,
			    &state->push_msat,
			    &state->remoteconf.dust_limit,
			    &state->remoteconf.max_htlc_value_in_flight,
			    &state->remoteconf.channel_reserve,
			    &state->remoteconf.htlc_minimum,
			    &state->feerate_per_kw,
			    &state->remoteconf.to_self_delay,
			    &state->remoteconf.max_accepted_htlcs,
			    &their_funding_pubkey,
			    &theirs.revocation,
			    &theirs.payment,
			    &theirs.delayed_payment,
			    &theirs.htlc,
			    &state->first_per_commitment_point[REMOTE],
			    &channel_flags,
			    &open_tlvs))
		    peer_failed_err(state->pps,
				    &state->channel_id,
				    "Parsing open_channel %s", tal_hex(tmpctx, open_channel_msg));
	set_remote_upfront_shutdown(state, open_tlvs->upfront_shutdown_script);

	/* Asset-aware channels: adopt the asset the funder chose.  Absent TLV
	 * leaves state->channel_asset at the policy-asset default. */
	if (open_tlvs->asset_id) {
		if (tal_bytelen(open_tlvs->asset_id)
		    != sizeof(state->channel_asset)) {
			negotiation_failed(state,
					   "open_channel asset_id must be %zu bytes",
					   sizeof(state->channel_asset));
			return NULL;
		}
		memcpy(state->channel_asset, open_tlvs->asset_id,
		       sizeof(state->channel_asset));
	}

	/* SEQUENTIA: a channel of several assets names its other lanes
	 * (common/sym_lanes.h), and only that channel type has them. */
	if (open_tlvs->seq_lanes) {
		const char *why;

		if (!sym_lanes_from_open_blob(state, open_tlvs->seq_lanes,
					      &state->sym_lanes)) {
			negotiation_failed(state, "Malformed lanes");
			return NULL;
		}
		why = sym_lanes_check(tmpctx, state->sym_lanes,
				      state->channel_asset);
		if (why) {
			negotiation_failed(state, "Lanes: %s", why);
			return NULL;
		}
	}

	/* The funder states its feerate in the channel asset's atoms (every
	 * fee of the channel is paid in that asset), so judge it against our
	 * limits converted at our own rate for the asset.  An asset we hold no
	 * rate for cannot pay a fee we would relay. */
	if (limits_valued_in_asset(state)) {
		u64 rate = channel_asset_rate(state);
		if (!rate) {
			negotiation_failed(state,
					   "channel asset %s has no fee exchange rate here",
					   tal_hexstr(tmpctx, state->channel_asset,
						      sizeof(state->channel_asset)));
			return NULL;
		}
		state->min_feerate = feerate_in_asset(state->min_feerate, rate);
		state->max_feerate = feerate_in_asset(state->max_feerate, rate);
		value_limits_in_asset(state, rate);

		/* BOLT #2:
		 * The sender:
		 * ...
		 * - MUST set `dust_limit_satoshis` less than or equal to
		 *   `channel_reserve_satoshis` from the `open_channel` message.
		 */
		/* The opener values the asset at its own rate, so its reserve,
		 * when it is no more than its dust limit, can be a little below
		 * ours.  Meet it while it is worth at least four fifths of our
		 * dust limit: the reference dust limit stands that far above
		 * the node's relay dust threshold for a channel output. */
		if (!state->allowdustreserve
		    && amount_sat_greater(state->localconf.dust_limit,
					  state->remoteconf.channel_reserve)) {
			struct amount_sat floor
				= amount_sat_div(state->localconf.dust_limit, 5);
			if (!amount_sat_mul(&floor, floor, 4)
			    || amount_sat_less(state->remoteconf.channel_reserve, floor)) {
				negotiation_failed(state,
						   "channel_reserve_satoshis %s is below"
						   " our dust limit %s for this asset",
						   fmt_amount_sat(tmpctx, state->remoteconf.channel_reserve),
						   fmt_amount_sat(tmpctx, state->localconf.dust_limit));
				return NULL;
			}
			status_debug("Lowering our dust limit %s to their reserve %s",
				     fmt_amount_sat(tmpctx, state->localconf.dust_limit),
				     fmt_amount_sat(tmpctx, state->remoteconf.channel_reserve));
			state->localconf.dust_limit = state->remoteconf.channel_reserve;
		}
	}

	/* BOLT #2:
	 *  - if the message doesn't include a `channel_type`:
	 *    - fail the channel.
	 */
	if (!open_tlvs->channel_type) {
		negotiation_failed(state,
				   "Did not set channel_type in open_channel message");
	}

	/* BOLT #2:
	 * The receiving node MUST fail the channel if:
	 *...
	 *   - the `channel_type` is not suitable.
	 *   - the `channel_type` includes `option_zeroconf` and it does not trust the sender to open an unconfirmed channel.
	 */
	state->channel_type = channel_type_accept(
		state, open_tlvs->channel_type, state->our_features);
	if (!state->channel_type) {
		if (state->dev_accept_any_channel_type) {
			status_unusual("dev-any-channel-type: accepting %s",
				       fmt_featurebits(tmpctx,
						       open_tlvs->channel_type));
			state->channel_type = channel_type_from(state, open_tlvs->channel_type);
		} else {
			negotiation_failed(state,
					   "Did not support channel_type [%s]",
					   fmt_featurebits(tmpctx,
							   open_tlvs->channel_type));
			return NULL;
		}
	}

	/* SEQUENTIA: a settle-clock channel names its issuer
	 * (common/sym_scripts.h); its funding is mined before it locks in,
	 * so lightningd can check the issuance first. */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_CLOCK)) {
		if (!open_tlvs->sym_issuer) {
			negotiation_failed(state, "A settle-clock channel needs"
					   " its issuer");
			return NULL;
		}
		if (channel_type_has(state->channel_type, OPT_ZEROCONF)) {
			negotiation_failed(state, "A settle-clock channel's"
					   " funding must be mined before it"
					   " locks in");
			return NULL;
		}
		state->sym_issuer = tal(state, struct bitcoin_outpoint);
		state->sym_issuer->txid = open_tlvs->sym_issuer->txid;
		state->sym_issuer->n = open_tlvs->sym_issuer->outnum;
	}
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_LANES)
	    && channel_type_has(state->channel_type, OPT_ZEROCONF)) {
		negotiation_failed(state, "A multi-asset channel's funding"
				   " must be mined before it locks in");
		return NULL;
	}

	/* BOLT #2:
	 *
	 * The receiving node MUST fail the channel if:
	 *  - the `chain_hash` value is set to a hash of a chain
	 *  that is unknown to the receiver.
	 */
	if (!bitcoin_blkid_eq(&chain_hash, &chainparams->genesis_blockhash)) {
		negotiation_failed(state,
				   "Unknown chain-hash %s",
				   fmt_bitcoin_blkid(tmpctx, &chain_hash));
		return NULL;
	}

	/* BOLT #2:
	 *
	 * The receiving node MUST fail the channel if:
	 *...
	 * - `funding_satoshis` is greater than or equal to 2^24 and the receiver does not support
	 *   `option_support_large_channel`. */
	/* We choose to require *negotiation*, not just support! */
	if (!feature_negotiated(state->our_features, state->their_features,
				OPT_LARGE_CHANNELS)
	    && amount_sat_greater(state->funding_sats, chainparams->max_funding)) {
		negotiation_failed(state,
				   "funding_satoshis %s too large",
				   fmt_amount_sat(tmpctx, state->funding_sats));
		return NULL;
	}

	/* BOLT #2:
	 *
	 * The receiving node MUST fail the channel if:
	 * ...
	 *   - `push_msat` is greater than `funding_satoshis` * 1000.
	 */
	if (amount_msat_greater_sat(state->push_msat, state->funding_sats)) {
		peer_failed_err(state->pps, &state->channel_id,
				"Their push_msat %s"
				" would be too large for funding_satoshis %s",
				fmt_amount_msat(tmpctx, state->push_msat),
				fmt_amount_sat(tmpctx, state->funding_sats));
		return NULL;
	}

	/* BOLT #2:
	 *
	 * The receiving node MUST fail the channel if:
	 *...
	 *  - it considers `feerate_per_kw` too small for timely processing or
	 *    unreasonably large.
	 */
	if (state->feerate_per_kw < state->min_feerate) {
		negotiation_failed(state,
				   "feerate_per_kw %u below minimum %u",
				   state->feerate_per_kw, state->min_feerate);
		return NULL;
	}

	if (state->feerate_per_kw > state->max_feerate) {
		negotiation_failed(state,
				   "feerate_per_kw %u above maximum %u",
				   state->feerate_per_kw, state->max_feerate);
		return NULL;
	}

	/* This reserves 1% of the channel (rounded up) */
	set_reserve(state, state->remoteconf.dust_limit);

	/* Pending proposal to remove these limits. */
	/* BOLT #2:
	 *
	 * The sender:
	 *...
	 * - MUST set `channel_reserve_satoshis` greater than or equal to
	 *   `dust_limit_satoshis` from the `open_channel` message.
	 * - MUST set `dust_limit_satoshis` less than or equal to
         *   `channel_reserve_satoshis` from the `open_channel` message.
	 */
	if (!state->allowdustreserve &&
	    amount_sat_greater(state->remoteconf.dust_limit,
			       state->localconf.channel_reserve)) {
		negotiation_failed(state,
				   "Our channel reserve %s"
				   " would be below their dust %s",
				   fmt_amount_sat(tmpctx, state->localconf.channel_reserve),
				   fmt_amount_sat(tmpctx, state->remoteconf.dust_limit));
		return NULL;
	}

	if (!sym_delay_ok(state, true))
		return NULL;

	/* These checks are the same whether we're opener or accepter... */
	if (!check_config_bounds(tmpctx, state->funding_sats,
				 state->feerate_per_kw,
				 state->max_to_self_delay,
				 state->min_effective_htlc_capacity,
				 &state->remoteconf,
				 &state->localconf,
				 channel_type_has(state->channel_type,
						  OPT_ANCHORS_ZERO_FEE_HTLC_TX),
				 &err_reason)) {
		negotiation_failed(state, "%s", err_reason);
		return NULL;
	}

	/* Check with lightningd that we can accept this?  In particular,
	 * if we have an existing channel, we don't support it. */
	msg = towire_openingd_got_offer(NULL,
				       state->funding_sats,
				       state->push_msat,
				       state->remoteconf.dust_limit,
				       state->remoteconf.max_htlc_value_in_flight,
				       state->remoteconf.channel_reserve,
				       state->remoteconf.htlc_minimum,
				       state->feerate_per_kw,
				       state->remoteconf.to_self_delay,
				       state->remoteconf.max_accepted_htlcs,
				       channel_flags,
				       state->upfront_shutdown_script[REMOTE],
				       state->channel_type);
	wire_sync_write(REQ_FD, take(msg));
	msg = wire_sync_read(tmpctx, REQ_FD);

	/* We don't allocate off tmpctx, because that's freed inside
	 * opening_negotiate_msg */
	if (!fromwire_openingd_got_offer_reply(state, msg, &err_reason,
					       &state->upfront_shutdown_script[LOCAL],
					       &state->local_upfront_shutdown_wallet_index,
					       &reserve,
					       &state->minimum_depth))
		master_badmsg(WIRE_OPENINGD_GOT_OFFER_REPLY, msg);

	/* If they give us a reason to reject, do so. */
	if (err_reason) {
		negotiation_failed(state, "%s", err_reason);
		tal_free(err_reason);
		return NULL;
	}

	/* BOLT #2:
	 * The receiving node MUST fail the channel if:
	 *...
	 *     - the `channel_type` includes `option_zeroconf` and it does not trust the
	 *       sender to open an unconfirmed channel.
	 */
	if (channel_type_has(state->channel_type, OPT_ZEROCONF) &&
	    state->minimum_depth > 0) {
		negotiation_failed(
		    state,
		    "You required zeroconf, but you're not on our allowlist");
		return NULL;
	}

	/* SEQUENTIA: we check a settle-clock or multi-asset channel's funding
	 * once mined, before it locks in. */
	if ((state->sym_issuer || tal_count(state->sym_lanes))
	    && state->minimum_depth == 0)
		state->minimum_depth = 1;

	if (!state->upfront_shutdown_script[LOCAL])
		state->upfront_shutdown_script[LOCAL]
			= no_upfront_shutdown_script(state, state->developer,
						     state->our_features,
						     state->their_features);

	if (reserve != NULL) {
		set_reserve_absolute(state, state->remoteconf.dust_limit,
				     *reserve);
	}

	/* OK, we accept! */
	accept_tlvs = tlv_accept_channel_tlvs_new(tmpctx);
	accept_tlvs->upfront_shutdown_script
		= state->upfront_shutdown_script[LOCAL];
	/* BOLT #2:
	 *  - MUST set `channel_type` to the `channel_type` from `open_channel`
	 */
	accept_tlvs->channel_type = state->channel_type->features;

	msg = towire_accept_channel(NULL, &state->channel_id,
				    state->localconf.dust_limit,
				    state->localconf.max_htlc_value_in_flight,
				    state->localconf.channel_reserve,
				    state->localconf.htlc_minimum,
				    state->minimum_depth,
				    state->localconf.to_self_delay,
				    state->localconf.max_accepted_htlcs,
				    &state->our_funding_pubkey,
				    &state->our_points.revocation,
				    &state->our_points.payment,
				    &state->our_points.delayed_payment,
				    &state->our_points.htlc,
				    &state->first_per_commitment_point[LOCAL],
				    accept_tlvs);

	peer_write(state->pps, take(msg));

	peer_billboard(false,
		       "Incoming channel: accepted, now waiting for them to create funding tx");

	/* This is a loop which handles gossip until we get a non-gossip msg */
	msg = opening_negotiate_msg(tmpctx, state, NULL);
	if (!msg)
		return NULL;

	/* The message should be "funding_created" which tells us what funding
	 * tx they generated; the sighash type is implied, so we set it here. */
	theirsig.sighash_type = SIGHASH_ALL;
	if (!fromwire_funding_created(tmpctx, msg, &id_in,
				      &state->funding.txid,
				      &funding_txout,
				      &theirsig.s, &fc_tlvs))
		peer_failed_err(state->pps, &state->channel_id,
			    "Parsing funding_created");
	/* SEQUENTIA: a symmetric channel's commitment is its kickoff. */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC))
		theirsig.sighash_type = SIGHASH_SINGLE | SIGHASH_ANYONECANPAY;
	/* We only allow 16 bits for this on the wire. */
	state->funding.n = funding_txout;

	/* SEQUENTIA: a factory channel: the funding outpoint is its id, and
	 * the factory must give this slot our KO and our amount
	 * (common/sym_factory.h). */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_FACTORY)) {
		const u8 *cursor;
		size_t max;
		u8 program[32];
		const char *why;

		if (channel_flags & CHANNEL_FLAGS_ANNOUNCE_CHANNEL)
			peer_failed_err(state->pps, &state->channel_id,
					"A factory channel is not announced");
		if (!fc_tlvs->sym_factory)
			peer_failed_err(state->pps, &state->channel_id,
					"funding_created without the factory");
		cursor = fc_tlvs->sym_factory;
		max = tal_bytelen(fc_tlvs->sym_factory);
		state->factory = fromwire_sym_factory(state, &cursor, &max);
		if (!state->factory || max != 0)
			peer_failed_err(state->pps, &state->channel_id,
					"Malformed factory");
		if (!bitcoin_txid_eq(&state->factory->nonce,
				     &state->funding.txid)
		    || state->factory->slot != state->funding.n)
			peer_failed_err(state->pps, &state->channel_id,
					"The factory's nonce and slot are not"
					" the channel's");
		if (memcmp(state->factory->asset, state->channel_asset,
			   sizeof(state->channel_asset)) != 0)
			peer_failed_err(state->pps, &state->channel_id,
					"The factory is not in the channel's"
					" asset");
		factory_ko_program(state, &state->funding,
				   &theirs.delayed_payment,
				   &state->our_points.delayed_payment, program);
		why = sym_factory_check(tmpctx, state->factory, program,
					state->funding_sats);
		if (why)
			peer_failed_err(state->pps, &state->channel_id,
					"Bad factory: %s", why);
	}

	/* BOLT #2:
	 *
	 * The `temporary_channel_id` MUST be the same as the
	 * `temporary_channel_id` in the `open_channel` message.
	 */
	if (!channel_id_eq(&id_in, &state->channel_id))
		peer_failed_err(state->pps, &id_in,
				"funding_created ids don't match: sent %s got %s",
				fmt_channel_id(msg,
					       &state->channel_id),
				fmt_channel_id(msg, &id_in));

	/*~ Channel is ready; Report the channel parameters to the signer. */
	msg = towire_hsmd_setup_channel(NULL,
				       false,	/* is_outbound */
				       state->funding_sats,
				       state->push_msat,
				       &state->funding.txid,
				       state->funding.n,
				       state->localconf.to_self_delay,
				       state->upfront_shutdown_script[LOCAL],
				       state->local_upfront_shutdown_wallet_index,
				       &theirs,
				       &their_funding_pubkey,
				       state->remoteconf.to_self_delay,
				       state->upfront_shutdown_script[REMOTE],
				       state->channel_type,
				       hsm_setup_channel_limits(tmpctx,
								&state->localconf,
								&state->remoteconf));
	wire_sync_write(HSM_FD, take(msg));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_setup_channel_reply(msg))
		status_failed(STATUS_FAIL_HSM_IO, "Bad setup_channel_reply %s",
			      tal_hex(tmpctx, msg));

	/* Now we can create the channel structure. */
	state->channel = new_initial_channel(state,
					     &state->channel_id,
					     &state->funding,
					     state->minimum_depth,
					     NULL, 0, /* No channel lease */
					     state->funding_sats,
					     state->push_msat,
					     take(new_fee_states(NULL, REMOTE,
								 &state->feerate_per_kw)),
					     &state->localconf,
					     &state->remoteconf,
					     &state->our_points, &theirs,
					     &state->our_funding_pubkey,
					     &their_funding_pubkey,
					     state->channel_type,
					     feature_offered(state->their_features,
							     OPT_LARGE_CHANNELS),
					     REMOTE);
	/* We don't expect this to fail, but it does do some additional
	 * internal sanity checks. */
	if (!state->channel)
		peer_failed_err(state->pps, &state->channel_id,
				"We could not create channel with given config");

	/* Asset-aware channels: stamp the negotiated asset so both commitment
	 * txs below are built in it (must match the funder's byte-for-byte). */
	memcpy(state->channel->channel_asset, state->channel_asset,
	       sizeof(state->channel->channel_asset));
	/* SEQUENTIA: a settle-clock channel's kickoff and states are the
	 * clock's (common/sym_scripts.h). */
	if (state->sym_issuer)
		state->channel->sym_issuer
			= tal_dup(state->channel, struct bitcoin_outpoint,
				  state->sym_issuer);

	/* SEQUENTIA: a channel of several assets: where each other lane's
	 * funding output is, and the funder's signature on its kickoff. */
	if (channel_type_has(state->channel_type, OPT_SEQ_SYMMETRIC_LANES)) {
		u32 *outnums;
		secp256k1_ecdsa_signature *lane_sigs;

		if (!tal_count(state->sym_lanes) || !fc_tlvs->seq_lanes
		    || !sym_lanes_from_created_blob(tmpctx, fc_tlvs->seq_lanes,
						    tal_count(state->sym_lanes),
						    &outnums, &lane_sigs))
			peer_failed_err(state->pps, &state->channel_id,
					"funding_created without each lane's"
					" output and kickoff signature");
		for (size_t l = 0; l < tal_count(outnums); l++) {
			if (outnums[l] == state->funding.n)
				peer_failed_err(state->pps, &state->channel_id,
						"Lane %zu at the channel's own"
						" output", l + 1);
			for (size_t m = 0; m < l; m++)
				if (outnums[m] == outnums[l])
					peer_failed_err(state->pps,
							&state->channel_id,
							"Lanes %zu and %zu at one"
							" output", m + 1, l + 1);
			state->sym_lanes[l].outnum = outnums[l];
		}
		sym_attach_lanes(state);
		sym_check_lane_kickoffs(state, lane_sigs);
	} else if (tal_count(state->sym_lanes))
		peer_failed_err(state->pps, &state->channel_id,
				"Lanes on a channel of one asset");

	/* BOLT #2:
	 *
	 * The recipient:
	 *   - if `signature` is incorrect OR non-compliant with LOW-S-standard
	 *     rule...:
	 *     - MUST send a `warning` and close the connection, or send an
	 *       `error` and fail the channel.
	 */
	local_commit = initial_channel_tx(state, &wscript, state->channel,
					  &state->first_per_commitment_point[LOCAL],
					  LOCAL, NULL, &err_reason);
	/* This shouldn't happen either, AFAICT. */
	if (!local_commit) {
		negotiation_failed(state,
				   "Could not meet our fees and reserve: %s", err_reason);
		return NULL;
	}

	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC))
		sym_first_local(state, fc_tlvs->sym_sig);
	else
		validate_initial_commitment_signature(HSM_FD, local_commit,
						      &theirsig);

	/* SEQUENTIA: a factory channel has no kickoff signature. */
	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC_FACTORY))
		factory_zero_sig(&theirsig);
	else if (!check_tx_sig(local_commit, 0, NULL, wscript,
			       &their_funding_pubkey, &theirsig)) {
		/* BOLT #1:
		 *
		 * - when failure was caused by an invalid signature check:
		 *   - SHOULD include the raw, hex-encoded transaction in reply
		 *     to a `funding_created`, `funding_signed`,
		 *     `closing_signed`, or `commitment_signed` message.
		 */
		/*~ This verbosity is not only useful for our own testing, but
		 * a courtesy to other implementaters whose brains may be so
		 * twisted by coding in Go, Scala and Rust that they can no
		 * longer read C code. */
		peer_failed_err(state->pps, &state->channel_id,
				"Bad signature %s on tx %s using key %s",
				fmt_bitcoin_signature(tmpctx,
					       &theirsig),
				fmt_bitcoin_tx(tmpctx, local_commit),
				fmt_pubkey(tmpctx,
					       &their_funding_pubkey));
	}

	/* BOLT #2:
	 *
	 * This message introduces the `channel_id` to identify the
	 * channel. It's derived from the funding transaction by combining the
	 * `funding_txid` and the `funding_output_index`, using big-endian
	 * exclusive-OR (i.e. `funding_output_index` alters the last 2 bytes).
	 */
	derive_channel_id(&state->channel_id, &state->funding);

	/*~ We generate the `funding_signed` message here, since we have all
	 * the data and it's only applicable in the fundee case.
	 *
	 * FIXME: Perhaps we should have channeld generate this, so we
	 * can't possibly send before channel committed to disk?
	 */

	/* BOLT #2:
	 *
	 * ### The `funding_signed` Message
	 *
	 * This message gives the funder the signature it needs for the first
	 * commitment transaction, so it can broadcast the transaction knowing
	 * that funds can be redeemed, if need be.
	 */
	remote_commit = initial_channel_tx(state, &wscript, state->channel,
					   &state->first_per_commitment_point[REMOTE],
					   REMOTE, direct_outputs, &err_reason);
	if (!remote_commit) {
		negotiation_failed(state,
				   "Could not meet their fees and reserve: %s", err_reason);
		return NULL;
	}

	/* SEQUENTIA: a symmetric channel: we sign the kickoff and their
	 * first state. */
	if (channel_has(state->channel, OPT_SEQ_SYMMETRIC)) {
		struct tlv_funding_signed_tlvs *fs_tlvs
			= tlv_funding_signed_tlvs_new(tmpctx);

		/* A settle-clock channel's first state first, as above. */
		if (state->channel->sym_issuer)
			state->sym_remote = sym_first_remote(state);
		if (channel_has(state->channel, OPT_SEQ_SYMMETRIC_FACTORY))
			factory_zero_sig(&sig);
		else
			sym_sign_kickoff(state->channel, remote_commit, &sig);
		state->sym_kickoff_sig = tal_dup(state, struct bitcoin_signature,
						 &sig);
		if (!state->channel->sym_issuer)
			state->sym_remote = sym_first_remote(state);
		if (!state->sym_remote) {
			negotiation_failed(state, "Could not build their first"
					   " state");
			return NULL;
		}
		fs_tlvs->sym_sig = tal_dup(fs_tlvs, struct bip340sig,
					   &state->sym_remote->sig[LOCAL]);
		if (state->channel->sym_lanes)
			fs_tlvs->seq_lanes
				= sym_lanes_signed_blob(fs_tlvs,
							sym_sign_lane_kickoffs(tmpctx,
									       state));
		msg = towire_funding_signed(state, &state->channel_id, &sig.s,
					    fs_tlvs);
		pbase = NULL;
		goto reply;
	}

	/* Make HSM sign it */
	u32 feerate = 0; // unused since there are no htlcs
	u64 commit_num = 0;
	msg = towire_hsmd_sign_remote_commitment_tx(NULL,
						   remote_commit,
						   &state->channel->funding_pubkey[REMOTE],
						   &state->first_per_commitment_point[REMOTE],
						    channel_has(state->channel,
								OPT_STATIC_REMOTEKEY),
						   commit_num,
						    NULL, /* No htlcs */
						   feerate);

	wire_sync_write(HSM_FD, take(msg));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_sign_tx_reply(msg, &sig))
		status_failed(STATUS_FAIL_HSM_IO,
			      "Bad sign_tx_reply %s", tal_hex(tmpctx, msg));

	/* We don't send this ourselves: channeld does, because master needs
	 * to save state to disk before doing so. */
	assert(sig.sighash_type == SIGHASH_ALL);
	msg = towire_funding_signed(state, &state->channel_id, &sig.s, NULL);

	if (direct_outputs[LOCAL] != NULL)
		pbase = penalty_base_new(tmpctx, 0, remote_commit,
					 direct_outputs[LOCAL]);
	else
		pbase = NULL;

reply:
	return towire_openingd_fundee(state,
				     &state->remoteconf,
				     local_commit,
				     pbase,
				     &theirsig,
				     &theirs.revocation,
				     &theirs.payment,
				     &theirs.htlc,
				     &theirs.delayed_payment,
				     &state->first_per_commitment_point[REMOTE],
				     &their_funding_pubkey,
				     &state->funding,
				     state->funding_sats,
				     state->push_msat,
				     channel_flags,
				     state->feerate_per_kw,
				     msg,
				     state->localconf.channel_reserve,
				     state->localconf.dust_limit,
				     state->upfront_shutdown_script[LOCAL],
				     state->upfront_shutdown_script[REMOTE],
				     state->channel_type,
				     state->channel_asset,
				     state->sym_kickoff_sig,
				     state->sym_local,
				     state->sym_remote,
				     state->factory,
				     state->sym_lanes,
				     state->sym_lane_sigs,
				     state->sym_lane_local_sigs,
				     state->sym_issuer);
}

/*~ Standard "peer sent a message, handle it" demuxer.  Though it really only
 * handles one message, we use the standard form as principle of least
 * surprise. */
static u8 *handle_peer_in(struct state *state)
{
	u8 *msg = peer_read(tmpctx, state->pps);
	enum peer_wire t = fromwire_peektype(msg);
	struct channel_id channel_id;
	bool extracted;

	if (t == WIRE_OPEN_CHANNEL)
		return fundee_channel(state, msg);

	/* Handles error cases. */
	if (handle_peer_error_or_warning(state->pps, msg))
		return NULL;

	extracted = extract_channel_id(msg, &channel_id);

	peer_write(state->pps,
			  take(towire_warningfmt(NULL,
						 extracted ? &channel_id : NULL,
						 "Unexpected message %s: %s",
						 peer_wire_name(t),
						 tal_hex(tmpctx, msg))));

	/* FIXME: We don't actually want master to try to send an
	 * error, since peer is transient.  This is a hack.
	 */
	status_broken("Unexpected message %s", peer_wire_name(t));
	peer_failed_connection_lost();
}

static void handle_dev_memleak(struct state *state, const u8 *msg)
{
	struct htable *memtable;
	bool found_leak;

	/* Populate a hash table with all our allocations (except msg, which
	 * is in use right now). */
	memtable = memleak_start(tmpctx);
	memleak_ptr(memtable, msg);

	/* Now delete state and things it has pointers to. */
	memleak_scan_obj(memtable, state);

	/* If there's anything left, dump it to logs, and return true. */
	found_leak = dump_memleak(memtable, memleak_status_broken, NULL);
	wire_sync_write(REQ_FD,
			take(towire_openingd_dev_memleak_reply(NULL,
							      found_leak)));
}

/* Standard lightningd-fd-is-ready-to-read demux code.  Again, we could hang
 * here, but if we can't trust our parent, who can we trust? */
static u8 *handle_master_in(struct state *state)
{
	u8 *msg = wire_sync_read(tmpctx, REQ_FD);
	enum openingd_wire t = fromwire_peektype(msg);
	u8 channel_flags;
	struct bitcoin_txid funding_txid;
	u16 funding_txout;
	u32 nonanchor_feerate, anchor_feerate;
	struct channel_type *ctype;
	u32 *lane_outnums;

	switch (t) {
	case WIRE_OPENINGD_FUNDER_START:
		if (!fromwire_openingd_funder_start(state, msg,
						    &state->funding_sats,
						    &state->push_msat,
						    &state->upfront_shutdown_script[LOCAL],
						    &state->local_upfront_shutdown_wallet_index,
						    &nonanchor_feerate,
						    &anchor_feerate,
						    &state->channel_id,
						    &channel_flags,
						    &state->reserve,
						    &ctype,
						    state->channel_asset,
						    &state->factory_id,
						    &state->sym_lanes,
						    &state->sym_issuer))
			master_badmsg(WIRE_OPENINGD_FUNDER_START, msg);
		msg = funder_channel_start(state, channel_flags, nonanchor_feerate, anchor_feerate, ctype);
		tal_free(ctype);

		/* We want to keep openingd alive, since we're not done yet */
		if (msg)
			wire_sync_write(REQ_FD, take(msg));
		return NULL;
	case WIRE_OPENINGD_FUNDER_COMPLETE:
		if (!fromwire_openingd_funder_complete(state, msg,
						       &funding_txid,
						       &funding_txout,
						       &state->channel_type,
						       &state->factory,
						       &lane_outnums,
						       &state->sym_funding_tx))
			master_badmsg(WIRE_OPENINGD_FUNDER_COMPLETE, msg);
		state->funding.txid = funding_txid;
		state->funding.n = funding_txout;
		/* SEQUENTIA: each other lane's output (common/sym_lanes.h). */
		if (tal_count(lane_outnums) != tal_count(state->sym_lanes))
			master_badmsg(WIRE_OPENINGD_FUNDER_COMPLETE, msg);
		for (size_t l = 0; l < tal_count(lane_outnums); l++)
			state->sym_lanes[l].outnum = lane_outnums[l];
		return funder_channel_complete(state);
	case WIRE_OPENINGD_FUNDER_CANCEL:
		/* We're aborting this, simple */
		if (!fromwire_openingd_funder_cancel(msg))
			master_badmsg(WIRE_OPENINGD_FUNDER_CANCEL, msg);

		msg = towire_errorfmt(NULL, &state->channel_id, "Channel open canceled by us");
		peer_write(state->pps, take(msg));
		negotiation_aborted(state, "Channel open canceled by RPC");
		return NULL;
	case WIRE_OPENINGD_DEV_MEMLEAK:
		if (state->developer) {
			handle_dev_memleak(state, msg);
			return NULL;
		}
		/* fall thru */
	case WIRE_OPENINGD_DEV_MEMLEAK_REPLY:
	case WIRE_OPENINGD_INIT:
	case WIRE_OPENINGD_FUNDER_REPLY:
	case WIRE_OPENINGD_FUNDER_START_REPLY:
	case WIRE_OPENINGD_FUNDEE:
	case WIRE_OPENINGD_FAILED:
	case WIRE_OPENINGD_GOT_OFFER:
	case WIRE_OPENINGD_GOT_OFFER_REPLY:
		break;
	}

	status_failed(STATUS_FAIL_MASTER_IO,
		      "Unknown msg %s", tal_hex(tmpctx, msg));
}

int main(int argc, char *argv[])
{
	setup_locale();

	u8 *msg;
	struct pollfd pollfd[2];
	struct state *state = tal(NULL, struct state);
	struct secret *none;

	state->developer = subdaemon_setup(argc, argv);

	/*~ This makes status_failed, status_debug etc work synchronously by
	 * writing to REQ_FD */
	status_setup_sync(REQ_FD);

	/*~ The very first thing we read from lightningd is our init msg */
	msg = wire_sync_read(tmpctx, REQ_FD);
	if (!fromwire_openingd_init(state, msg,
				    &chainparams,
				    &state->our_features,
				    &state->their_features,
				    &state->localconf,
				    &state->max_to_self_delay,
				    &state->min_effective_htlc_capacity,
				    &state->our_points,
				    &state->our_funding_pubkey,
				    &state->minimum_depth,
				    &state->min_feerate, &state->max_feerate,
				    &state->dev_force_tmp_channel_id,
				    &state->allowdustreserve,
				    &state->dev_accept_any_channel_type,
				    &state->asset_rate_values,
				    &state->asset_rate_tags,
				    &state->symmetric_delay))
		master_badmsg(WIRE_OPENINGD_INIT, msg);
	if (tal_bytelen(state->asset_rate_tags)
	    != tal_count(state->asset_rate_values) * sizeof(state->channel_asset))
		master_badmsg(WIRE_OPENINGD_INIT, msg);

	/* Default to the policy asset; funder_start / the open_channel TLV
	 * override this for an asset channel. */
	if (chainparams->is_elements && chainparams->fee_asset_tag)
		memcpy(state->channel_asset, chainparams->fee_asset_tag,
		       sizeof(state->channel_asset));
	else
		memset(state->channel_asset, 0, sizeof(state->channel_asset));

	/* 3 == peer, 4 = hsmd */
	state->pps = new_per_peer_state(state);
	per_peer_state_set_fd(state->pps, 3);

	/*~ Initially we're not associated with a channel, but
	 * handle_peer_gossip_or_error compares this. */
	memset(&state->channel_id, 0, sizeof(state->channel_id));
	state->channel = NULL;
	state->sym_kickoff_sig = NULL;
	state->sym_local = state->sym_remote = NULL;
	state->factory_id = NULL;
	state->factory = NULL;
	state->sym_lanes = NULL;
	state->sym_lane_sigs = state->sym_lane_local_sigs = NULL;
	state->sym_issuer = NULL;
	state->sym_funding_tx = NULL;

	/* Default this to zero, we only ever look at the local */
	state->remoteconf.max_dust_htlc_exposure_msat = AMOUNT_MSAT(0);

	/*~ We set these to NULL, meaning no requirements on shutdown */
	state->upfront_shutdown_script[LOCAL]
		= state->upfront_shutdown_script[REMOTE]
		= NULL;

	/*~ We need an initial per-commitment point whether we're funding or
	 * they are, and lightningd has reserved a unique dbid for us already,
	 * so we might as well get the hsm daemon to generate it now. */
	wire_sync_write(HSM_FD,
			take(towire_hsmd_get_per_commitment_point(NULL, 0)));
	msg = wire_sync_read(tmpctx, HSM_FD);
	if (!fromwire_hsmd_get_per_commitment_point_reply(tmpctx, msg,
							 &state->first_per_commitment_point[LOCAL],
							 &none))
		status_failed(STATUS_FAIL_HSM_IO,
			      "Bad get_per_commitment_point_reply %s",
			      tal_hex(tmpctx, msg));
	/*~ The HSM gives us the N-2'th per-commitment secret when we get the
	 * N'th per-commitment point.  But since N=0, it won't give us one. */
	assert(none == NULL);

	/*~ We manually run a little poll() loop here.  With only three fds */
	pollfd[0].fd = REQ_FD;
	pollfd[0].events = POLLIN;
	pollfd[1].fd = state->pps->peer_fd;
	pollfd[1].events = POLLIN;

	/* We exit when we get a conclusion to write to lightningd: either
	 * opening_funder_reply or opening_fundee. */
	msg = NULL;
	while (!msg) {
		/*~ If we get a signal which aborts the poll() call, valgrind
		 * complains about revents being uninitialized.  I'm not sure
		 * that's correct, but it's easy to be sure. */
		pollfd[0].revents = pollfd[1].revents = 0;

		poll(pollfd, ARRAY_SIZE(pollfd), -1);
		/* Subtle: handle_master_in can do its own poll loop, so
		 * don't try to service more than one fd per loop. */
		/* First priority: messages from lightningd. */
		if (pollfd[0].revents & POLLIN)
			msg = handle_master_in(state);
		/* Second priority: messages from peer. */
		else if (pollfd[1].revents & POLLIN)
			msg = handle_peer_in(state);

		/* Since we're the top-level event loop, we clean up */
		clean_tmpctx();
	}

	/*~ Write message and hand back the peer fd.  This also means that if
	 * the peer wrote us any messages we didn't read yet, it will simply
	 * be read by the next daemon. */
	wire_sync_write(REQ_FD, msg);
	per_peer_state_fdpass_send(REQ_FD, state->pps);
	status_debug("Sent %s with fd",
		     openingd_wire_name(fromwire_peektype(msg)));

	/* Give master a chance to pass the fd along */
	sleep(1);

	/* This frees the entire tal tree. */
	tal_free(state);

	/* This frees up everything else. */
	daemon_shutdown();
	return 0;
}

/*~ Note that there are no other source files in openingd: it really is a fairly
 * straight-line daemon.
 *
 * From here the channel is established: lightningd hands the peer off to
 * channeld/channeld.c which runs the normal channel routine for this peer.
 */
