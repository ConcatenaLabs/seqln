#include "config.h"
#include <bitcoin/psbt.h>
#include <ccan/cast/cast.h>
#include <ccan/mem/mem.h>
#include <ccan/str/hex/hex.h>
#include <ccan/tal/str/str.h>
#include <common/addr.h>
#include <common/blockheight_states.h>
#include <common/clock_time.h>
#include <common/fee_states.h>
#include <common/json_channel_type.h>
#include <common/json_command.h>
#include <common/memleak.h>
#include <common/sym_factory.h>
#include <common/sym_lanes.h>
#include <connectd/connectd_wiregen.h>
#include <errno.h>
#include <hsmd/permissions.h>
#include <lightningd/channel.h>
#include <lightningd/channel_control.h>
#include <lightningd/connect_control.h>
#include <lightningd/feerate.h>
#include <lightningd/hsm_control.h>
#include <lightningd/notification.h>
#include <lightningd/opening_common.h>
#include <lightningd/opening_control.h>
#include <lightningd/peer_fd.h>
#include <lightningd/plugin_hook.h>
#include <lightningd/subd.h>
#include <lightningd/sym_clock.h>
#include <lightningd/sym_factory.h>
#include <lightningd/sym_lanes.h>
#include <lightningd/symmetric.h>
#include <openingd/openingd_wiregen.h>
#include <unistd.h>
#include <wally_psbt.h>

void json_add_uncommitted_channel(struct command *cmd,
				  struct json_stream *response,
				  const struct uncommitted_channel *uc,
				  const struct peer *peer)
{
	struct amount_msat total, ours;

	if (!uc)
		return;

	/* If we're chatting but no channel, that's shown by connected: True */
	if (!uc->fc)
		return;

	json_object_start(response, NULL);
	json_add_node_id(response, "peer_id", &peer->id);
	json_add_bool(response, "peer_connected", peer->connected == PEER_CONNECTED);
	json_add_channel_type(response, "channel_type", uc->fc->channel_type);
	json_add_string(response, "state", "OPENINGD");
	json_add_string(response, "owner", "lightning_openingd");
	json_add_string(response, "opener", "local");
	if (uc->transient_billboard) {
		json_array_start(response, "status");
		json_add_string(response, NULL, uc->transient_billboard);
		json_array_end(response);
	}

	/* These should never fail. */
	if (amount_sat_to_msat(&total, uc->fc->funding_sats)
	    && amount_msat_sub(&ours, total, uc->fc->push)) {
		json_add_amount_msat(response, "to_us_msat", ours);
		json_add_amount_msat(response, "total_msat", total);
	}

	json_array_start(response, "features");
	if (feature_negotiated(uc->peer->ld->our_features,
			       uc->peer->their_features,
			       OPT_STATIC_REMOTEKEY))
		json_add_string(response, NULL, "option_static_remotekey");

	if (feature_negotiated(uc->peer->ld->our_features,
			       uc->peer->their_features,
			       OPT_ANCHORS_ZERO_FEE_HTLC_TX))
		json_add_string(response, NULL, "option_anchors");

	json_array_end(response);
	json_object_end(response);
}

/* Steals fields from uncommitted_channel: returns NULL if can't generate a
 * key for this channel (shouldn't happen!). */
static struct channel *
wallet_commit_channel(struct lightningd *ld,
		      struct uncommitted_channel *uc,
		      struct channel_id *cid,
		      struct bitcoin_tx *remote_commit,
		      struct bitcoin_signature *remote_commit_sig,
		      const struct bitcoin_outpoint *funding,
		      struct amount_sat funding_sats,
		      struct amount_msat push,
		      u8 channel_flags,
		      struct channel_info *channel_info,
		      u32 feerate,
		      const u8 *our_upfront_shutdown_script,
		      const u8 *remote_upfront_shutdown_script,
		      const struct channel_type *type,
		      const struct wally_psbt *funding_psbt,
		      bool withheld,
		      const u8 *channel_asset)
{
	struct channel *channel;
	struct amount_msat our_msat;
	struct amount_sat local_funding;
	s64 final_key_idx;
	u64 static_remotekey_start;
	u32 lease_start_blockheight = 0; /* No leases on v1 */
	struct timeabs timestamp;
	struct channel_stats zero_channel_stats;
	enum addrtype addrtype;
	struct short_channel_id local_alias;

	/* We can't have any payments yet */
	memset(&zero_channel_stats, 0, sizeof(zero_channel_stats));

	/* We cannot both be the fundee *and* have a `fundchannel_start`
	 * command running!
	 */
	assert(!(uc->got_offer && uc->fc));

	/* FIXME: P2TR for elements! */
	if (chainparams->is_elements)
		addrtype = ADDR_BECH32;
	else if (feature_negotiated(ld->our_features,
				    uc->peer->their_features,
				    OPT_SHUTDOWN_ANYSEGWIT))
		addrtype = ADDR_P2TR;
	else
		/* They *may* update to OPT_SHUTDOWN_ANYSEGWIT by the
		 * time we close, so be prepared for both. */
		addrtype = ADDR_ALL;

	/* Get a key to use for closing outputs from this tx */
	final_key_idx = wallet_get_newindex(ld, addrtype);
	if (final_key_idx == -1) {
		log_broken(uc->log, "Can't get final key index");
		return NULL;
	}

	if (uc->fc) {
		if (!amount_sat_sub_msat(&our_msat, funding_sats, push)) {
			log_broken(uc->log, "push %s exceeds funding %s",
				   fmt_amount_msat(tmpctx, push),
				   fmt_amount_sat(tmpctx, funding_sats));
			return NULL;
		}
		local_funding = funding_sats;
	} else {
		our_msat = push;
		local_funding = AMOUNT_SAT(0);
	}

	/* old_remote_per_commit not valid yet, copy valid one. */
	channel_info->old_remote_per_commit = channel_info->remote_per_commit;

	/* BOLT #2:
	 * 1. type: 35 (`funding_signed`)
	 * 2. data:
	 *     * [`channel_id`:`channel_id`]
	 *     * [`signature`:`signature`]
	 *...
	 * #### Requirements
	 *
	 * Both peers:
	 * - MUST use the negotiated `channel_type` for all commitment transactions.
	 */
	/* i.e. We set it now for the channel permanently. */
	if (channel_type_has(type, OPT_STATIC_REMOTEKEY))
		static_remotekey_start = 0;
	else
		static_remotekey_start = 0x7FFFFFFFFFFFFFFF;

	local_alias = random_scid();

	channel = new_channel(uc->peer, uc->dbid,
			      NULL, /* No shachain yet */
			      CHANNELD_AWAITING_LOCKIN,
			      uc->fc ? LOCAL : REMOTE,
			      uc->log,
			      take(uc->transient_billboard),
			      channel_flags,
			      false, false,
			      &uc->our_config,
			      uc->minimum_depth,
			      1, 1, 0,
			      funding,
			      funding_sats,
			      push,
			      local_funding,
			      false, /* !remote_channel_ready */
			      NULL, /* no scid yet */
			      NULL, /* no old scids */
			      local_alias, /* random local alias */
			      NULL, /* They haven't told us an alias yet */
			      cid,
			      /* The three arguments below are msatoshi_to_us,
			       * msatoshi_to_us_min, and msatoshi_to_us_max.
			       * Because, this is a newly-funded channel,
			       * all three are same value. */
			      our_msat,
			      our_msat, /* msat_to_us_min */
			      our_msat, /* msat_to_us_max */
			      remote_commit,
			      remote_commit_sig,
			      NULL, /* No HTLC sigs yet */
			      channel_info,
			      take(new_fee_states(NULL, uc->fc ? LOCAL : REMOTE,
						  &feerate)),
			      NULL, /* No shutdown_scriptpubkey[REMOTE] yet */
			      our_upfront_shutdown_script,
			      final_key_idx, false,
			      NULL, /* No commit sent yet */
			      /* If we're fundee, could be a little before this
			       * in theory, but it's only used for timing out. */
			      get_network_blockheight(ld->topology),
			      feerate, feerate,
			      &uc->local_basepoints,
			      &uc->local_funding_pubkey,
			      false, /* !has_future_per_commitment_point */
			      ld->config.fee_base,
			      ld->config.fee_per_satoshi,
			      remote_upfront_shutdown_script,
			      static_remotekey_start, static_remotekey_start,
			      type,
			      NUM_SIDES, /* closer not yet known */
			      0, /* no close_attempt_height */
			      uc->fc ? REASON_USER : REASON_REMOTE,
			      NULL,
			      take(new_height_states(NULL, uc->fc ? LOCAL : REMOTE,
						     &lease_start_blockheight)),
			      0, NULL, 0, 0, /* No leases on v1s */
			      ld->config.htlc_minimum_msat,
			      ld->config.htlc_maximum_msat,
			      ld->config.ignore_fee_limits,
			      NULL,
			      0,
			      &zero_channel_stats,
			      tal_arr(NULL, struct channel_state_change *, 0),
			      funding_psbt,
			      withheld);

	/* Asset-aware channels: new_channel defaulted channel_asset to the
	 * policy asset; stamp the negotiated asset before we persist it and
	 * start channeld with it. */
	if (channel_asset)
		memcpy(channel->channel_asset, channel_asset,
		       sizeof(channel->channel_asset));

	/* Now we finally put it in the database. */
	wallet_channel_insert(ld->wallet, channel);

	/* Notify that channel state changed (from non existant to existant) */
	timestamp = clock_time();
	notify_channel_state_changed(ld, &channel->peer->id,
				     &channel->cid,
				     channel->scid, /* NULL */
				     timestamp,
				     0, /* No prior state */
				     channel->state,
				     channel->state_change_cause,
				     "new channel opened");
	return channel;
}

/** cancel_after_fundchannel_complete_success
 *
 * @brief Called to cancel a `fundchannel` after
 * a `fundchannel_complete` succeeds.
 *
 * @desc Specifically, this is called when a
 * `fundchannel_cancel` is blocked due to a
 * parallel `fundchannel_complete` still running.
 * After the `fundchannel_complete` succeeds, we
 * invoke this function to cancel the funding
 * after all.
 *
 * In effect, this forces the `fundchannel_cancel`
 * to be invoked after the `fundchannel_complete`
 * succeeds, leading to a reasonable serial
 * execution.
 *
 * @param cmd - The `fundchannel_cancel` command
 * that wants to cancel this.
 * @param channel - The channel being cancelled.
 */
static void
cancel_after_fundchannel_complete_success(struct command *cmd,
					  struct channel *channel)
{
	was_pending(cancel_channel_before_broadcast(cmd, channel->peer));
}

static void funding_success(struct channel *channel)
{
	struct json_stream *response;
	struct funding_channel *fc =
		channel->peer->uncommitted_channel->fc;
	struct command *cmd = fc->cmd;

	/* Well, those cancels now need to trigger!  */
	for (size_t i = 0; i < tal_count(fc->cancels); i++)
		cancel_after_fundchannel_complete_success(fc->cancels[i],
							  channel);

	response = json_stream_success(cmd);
	json_add_string(response, "channel_id",
			fmt_channel_id(tmpctx,
				       &channel->cid));
	json_add_bool(response, "commitments_secured", true);
	was_pending(command_success(cmd, response));
}

static void funding_started_success(struct funding_channel *fc)
{
	struct json_stream *response;
	struct command *cmd = fc->cmd;
	char *out;

	response = json_stream_success(cmd);
	out = encode_scriptpubkey_to_addr(cmd,
				          chainparams,
					  fc->funding_scriptpubkey,
					  tal_bytelen(fc->funding_scriptpubkey));
	if (out) {
		json_add_string(response, "funding_address", out);
		json_add_hex_talarr(response, "scriptpubkey",
				    fc->funding_scriptpubkey);
		if (fc->our_upfront_shutdown_script)
			json_add_hex_talarr(response, "close_to", fc->our_upfront_shutdown_script);
		json_add_channel_type(response, "channel_type", fc->channel_type);
		/* SEQUENTIA: a settle-clock channel's funding also issues one
		 * atom of the marker into the seed (lightningd/sym_clock.h). */
		if (fc->sym_seed_scriptpubkey) {
			u8 marker[32], display[32];

			sym_marker_id(fc->sym_issuer, marker);
			for (size_t i = 0; i < sizeof(marker); i++)
				display[i] = marker[sizeof(marker) - 1 - i];
			json_add_hex_talarr(response, "sym_seed_scriptpubkey",
					    fc->sym_seed_scriptpubkey);
			json_add_hex(response, "sym_marker", display,
				     sizeof(display));
			if (cmd->ld->dev_symmetric_clock_bad_funding)
				json_add_u32(response, "dev_sym_marker_atoms", 2);
		}
		json_add_string(response, "warning_usage",
				"The funding transaction MUST NOT be broadcast until after channel establishment has been successfully completed by running `fundchannel_complete`");
	}

	/* Clear this so cancel doesn't think it's still in progress */
	fc->cmd = NULL;
	was_pending(command_success(cmd, response));
}

static void opening_funder_start_replied(struct subd *openingd, const u8 *resp,
					 const int *fds,
					 struct funding_channel *fc)
{
	bool supports_shutdown_script;

	/* It will tell us the resulting channel type (which can vary
	 * by ZEROCONF and SCID_ALIAS), so free old one */
	tal_free(fc->channel_type);

	if (!fromwire_openingd_funder_start_reply(fc, resp,
						  &fc->funding_scriptpubkey,
						  &supports_shutdown_script,
						  &fc->channel_type,
						  &fc->sym_seed_scriptpubkey)) {
		log_broken(fc->uc->log,
			   "bad OPENING_FUNDER_REPLY %s",
			   tal_hex(resp, resp));
		was_pending(command_fail(fc->cmd, LIGHTNINGD,
					 "bad OPENING_FUNDER_REPLY %s",
					 tal_hex(fc->cmd, resp)));
		goto failed;
	}

	if (tal_bytelen(fc->sym_seed_scriptpubkey) == 0)
		fc->sym_seed_scriptpubkey = tal_free(fc->sym_seed_scriptpubkey);

	/* If we're not using the upfront shutdown script, forget it */
	if (!supports_shutdown_script)
		fc->our_upfront_shutdown_script =
			tal_free(fc->our_upfront_shutdown_script);

	funding_started_success(fc);

	/* Mark that we're in-flight */
	fc->inflight = true;
	return;

failed:
	/* Frees fc too */
	tal_free(fc->uc);
}

static void opening_funder_finished(struct subd *openingd, const u8 *resp,
				    const int *fds,
				    struct funding_channel *fc)
{
	struct channel_info channel_info;
	struct channel_id cid;
	struct bitcoin_outpoint funding;
	struct bitcoin_signature remote_commit_sig;
	struct bitcoin_tx *remote_commit;
	u32 feerate;
	struct channel *channel;
	struct lightningd *ld = openingd->ld;
	u8 *remote_upfront_shutdown_script;
	struct peer_fd *peer_fd;
	struct penalty_base *pbase;
	struct channel_type *type;
	bool was_important;
	u8 channel_asset[33];
	struct bitcoin_signature *sym_kickoff_sig;
	struct sym_state *sym_local, *sym_remote;
	struct sym_lane *lanes;
	struct bitcoin_signature *lane_sigs, *lane_local_sigs;

	/* This is a new channel_info.their_config so set its ID to 0 */
	channel_info.their_config.id = 0;

	if (!fromwire_openingd_funder_reply(resp, resp,
					   &channel_info.their_config,
					   &remote_commit,
					   &pbase,
					   &remote_commit_sig,
					   &channel_info.theirbase.revocation,
					   &channel_info.theirbase.payment,
					   &channel_info.theirbase.htlc,
					   &channel_info.theirbase.delayed_payment,
					   &channel_info.remote_per_commit,
					   &fc->uc->minimum_depth,
					   &channel_info.remote_fundingkey,
					   &funding,
					   &feerate,
					   &fc->uc->our_config.channel_reserve,
					   &fc->uc->our_config.dust_limit,
					   &remote_upfront_shutdown_script,
					   &type,
					   channel_asset,
					   &sym_kickoff_sig,
					   &sym_local,
					   &sym_remote,
					   &lanes,
					   &lane_sigs,
					   &lane_local_sigs)) {
		log_broken(fc->uc->log,
			   "bad OPENING_FUNDER_REPLY %s",
			   tal_hex(resp, resp));
		was_pending(command_fail(fc->cmd, LIGHTNINGD,
					 "bad OPENING_FUNDER_REPLY %s",
					 tal_hex(fc->cmd, resp)));
		goto cleanup;
	}
	remote_commit->chainparams = chainparams;

	peer_fd = new_peer_fd_arr(resp, fds);

	log_debug(ld->log,
		  "%s", fmt_pubkey(tmpctx,
				       &channel_info.remote_per_commit));

	/* Saved with channel to disk */
	derive_channel_id(&cid, &funding);

	/* old_remote_per_commit not valid yet, copy valid one. */
	channel_info.old_remote_per_commit = channel_info.remote_per_commit;

	/* Before this channel, was peer important? */
	was_important = peer_any_channel(fc->uc->peer,
					 channel_important_filter, NULL, NULL);

	/* SEQUENTIA: a symmetric channel asked for the shared delay, as
	 * openingd did (sym_delay_ok). */
	if (channel_type_has(type, OPT_SEQ_SYMMETRIC))
		fc->uc->our_config.to_self_delay = ld->config.symmetric_delay;

	/* Steals fields from uc */
	channel = wallet_commit_channel(ld, fc->uc,
					&cid,
					remote_commit,
					&remote_commit_sig,
					&funding,
					fc->funding_sats,
					fc->push,
					fc->channel_flags,
					&channel_info,
					feerate,
					fc->our_upfront_shutdown_script,
					remote_upfront_shutdown_script,
					type,
					fc->funding_psbt,
					fc->withheld,
					channel_asset);
	if (!channel) {
		was_pending(command_fail(fc->cmd, LIGHTNINGD,
					 "Key generation failure"));
		goto cleanup;
	}

	/* SEQUENTIA: a factory channel's factory, before its output is
	 * watched (lightningd/sym_factory.h). */
	if (fc->factory)
		sym_factory_attach(channel, fc->factory);
	/* SEQUENTIA: a channel of several assets (lightningd/sym_lanes.h). */
	if (tal_count(lanes))
		sym_lanes_attach(channel, lanes, lane_sigs, lane_local_sigs);
	/* SEQUENTIA: a settle-clock channel's issuer and seed, before its
	 * funding is watched (lightningd/sym_clock.h). */
	if (fc->sym_issuer)
		sym_clock_attach(channel, fc->sym_issuer,
				 fc->sym_seed_checked ? &fc->sym_seed_outnum
				 : NULL);

	/* Watch for funding confirms */
	channel_watch_funding(ld, channel);

	if (pbase)
		wallet_penalty_base_add(ld->wallet, channel->dbid, pbase);

	/* SEQUENTIA: a symmetric channel's kickoff signature and first
	 * states (lightningd/symmetric.h). */
	if (sym_kickoff_sig)
		sym_record_opened(channel, sym_kickoff_sig, sym_local,
				  sym_remote);

	/* This will have made us important, if we weren't before */
	tell_connectd_peer_importance(channel->peer, was_important);

	/* If this fails, it cleans up */
	if (!peer_start_channeld(channel, peer_fd, NULL, false))
		return;

	funding_success(channel);

cleanup:
	/* Frees fc too */
	tal_free(fc->uc);
}

static void opening_fundee_finished(struct subd *openingd,
				    const u8 *reply,
				    const int *fds,
				    struct uncommitted_channel *uc)
{
	const u8 *fwd_msg;
	struct channel_info channel_info;
	struct bitcoin_signature remote_commit_sig;
	struct bitcoin_tx *remote_commit;
	struct channel_id cid;
	struct lightningd *ld = openingd->ld;
	struct bitcoin_outpoint funding;
	struct amount_sat funding_sats;
	struct amount_msat push;
	u32 feerate;
	u8 channel_flags;
	struct channel *channel;
	u8 *remote_upfront_shutdown_script, *local_upfront_shutdown_script;
	struct peer_fd *peer_fd;
	struct penalty_base *pbase;
	struct channel_type *type;
	u8 channel_asset[33];
	struct bitcoin_signature *sym_kickoff_sig;
	struct sym_state *sym_local, *sym_remote;
	struct sym_factory *factory;
	struct sym_lane *lanes;
	struct bitcoin_signature *lane_sigs, *lane_local_sigs;
	struct bitcoin_outpoint *sym_issuer;

	log_debug(uc->log, "Got opening_fundee_finish_response");

	/* This is a new channel_info.their_config, set its ID to 0 */
	channel_info.their_config.id = 0;

	peer_fd = new_peer_fd_arr(tmpctx, fds);
	if (!fromwire_openingd_fundee(tmpctx, reply,
				     &channel_info.their_config,
				     &remote_commit,
				     &pbase,
				     &remote_commit_sig,
				     &channel_info.theirbase.revocation,
				     &channel_info.theirbase.payment,
				     &channel_info.theirbase.htlc,
				     &channel_info.theirbase.delayed_payment,
				     &channel_info.remote_per_commit,
				     &channel_info.remote_fundingkey,
				     &funding,
				     &funding_sats,
				     &push,
				     &channel_flags,
				     &feerate,
				     cast_const2(u8 **, &fwd_msg),
				     &uc->our_config.channel_reserve,
				     &uc->our_config.dust_limit,
				     &local_upfront_shutdown_script,
				     &remote_upfront_shutdown_script,
				     &type,
				     channel_asset,
				     &sym_kickoff_sig,
				     &sym_local,
				     &sym_remote,
				     &factory,
				     &lanes,
				     &lane_sigs,
				     &lane_local_sigs,
				     &sym_issuer)) {
		log_broken(uc->log, "bad OPENING_FUNDEE_REPLY %s",
			   tal_hex(reply, reply));
		uncommitted_channel_disconnect(uc, LOG_BROKEN,
					       "bad OPENING_FUNDEE_REPLY");
		goto failed;
	}

	remote_commit->chainparams = chainparams;

	derive_channel_id(&cid, &funding);

	/* old_remote_per_commit not valid yet, copy valid one. */
	channel_info.old_remote_per_commit = channel_info.remote_per_commit;

	/* SEQUENTIA: a symmetric channel asked for the shared delay, as
	 * openingd did (sym_delay_ok). */
	if (channel_type_has(type, OPT_SEQ_SYMMETRIC))
		uc->our_config.to_self_delay = ld->config.symmetric_delay;

	/* SEQUENTIA: a settle-clock or multi-asset channel locks in only on a
	 * mined funding we checked, as openingd told the peer. */
	if ((sym_issuer || tal_count(lanes)) && uc->minimum_depth == 0)
		uc->minimum_depth = 1;

	/* SEQUENTIA: a factory's nonce stands where a funding txid would: we
	 * take none that is the funding txid of a channel of ours, so a tag
	 * we sign under is never another channel's. */
	if (factory) {
		struct peer_node_id_map_iter it;
		struct peer *p;
		struct channel *c;

		for (p = peer_node_id_map_first(ld->peers, &it); p;
		     p = peer_node_id_map_next(ld->peers, &it)) {
			list_for_each(&p->channels, c, list) {
				if (channel_is_sym_factory(c)
				    || !bitcoin_txid_eq(&c->funding.txid,
							&factory->nonce))
					continue;
				uncommitted_channel_disconnect(uc, LOG_UNUSUAL,
							       "Factory nonce is"
							       " a funding txid"
							       " of ours");
				goto failed;
			}
		}
	}

	/* Consumes uc */
	channel = wallet_commit_channel(ld, uc,
					&cid,
					remote_commit,
					&remote_commit_sig,
					&funding,
					funding_sats,
					push,
					channel_flags,
					&channel_info,
					feerate,
					local_upfront_shutdown_script,
					remote_upfront_shutdown_script,
					type,
					NULL,
					false,
					channel_asset);
	if (!channel) {
		uncommitted_channel_disconnect(uc, LOG_BROKEN,
					       "Commit channel failed");
		goto failed;
	}

	log_debug(channel->log, "Watching funding tx %s",
		  fmt_bitcoin_txid(reply,
				 &channel->funding.txid));

	/* SEQUENTIA: a factory channel's factory (lightningd/sym_factory.h). */
	if (factory)
		sym_factory_attach(channel, take(tal_steal(NULL, factory)));
	/* SEQUENTIA: a channel of several assets (lightningd/sym_lanes.h). */
	if (tal_count(lanes))
		sym_lanes_attach(channel, lanes, lane_sigs, lane_local_sigs);
	/* SEQUENTIA: a settle-clock channel's issuer: we check its funding
	 * once mined, before it locks in (lightningd/sym_clock.h). */
	if (sym_issuer)
		sym_clock_attach(channel, sym_issuer, NULL);

	channel_watch_funding(ld, channel);

	/* Tell plugins about the success */
	notify_channel_opened(ld, &channel->peer->id, &channel->funding_sats,
			      &channel->funding.txid, channel->remote_channel_ready);

	if (pbase)
		wallet_penalty_base_add(ld->wallet, channel->dbid, pbase);

	/* SEQUENTIA: a symmetric channel's kickoff signature and first
	 * states (lightningd/symmetric.h). */
	if (sym_kickoff_sig)
		sym_record_opened(channel, sym_kickoff_sig,
				  tal_steal(channel, sym_local),
				  tal_steal(channel, sym_remote));

	/* On to normal operation (frees if it fails!) */
	if (peer_start_channeld(channel, peer_fd, fwd_msg, false))
		tal_free(uc);
	return;

failed:
	tal_free(uc);
}

static void
opening_funder_failed_cancel_commands(struct uncommitted_channel *uc,
				      const char *desc)
{
	/* If no funding command(s) pending, do nothing.  */
	if (!uc->fc)
		return;

	/* Tell anyone who was trying to cancel */
	for (size_t i = 0; i < tal_count(uc->fc->cancels); i++) {
		struct json_stream *response;

		response = json_stream_success(uc->fc->cancels[i]);
		json_add_string(response, "cancelled", desc);
		was_pending(command_success(uc->fc->cancels[i], response));
	}

	/* Tell any fundchannel_complete or fundchannel command */
	if (uc->fc->cmd)
		was_pending(command_fail(uc->fc->cmd, LIGHTNINGD, "%s", desc));

	/* Clear uc->fc, so we can try again, and so we don't fail twice
	 * if they close.
	 * This code is also used in the case where we turn out to already
	 * be the fundee, in which case we should not have any `fc` at all,
	 * so we definitely should clear this.
	 */
	uc->fc = tal_free(uc->fc);
}

static void openingd_failed(struct subd *openingd, const u8 *msg,
			    struct uncommitted_channel *uc)
{
	char *desc;

	/* Since we're detaching from uc, we'll be unreferenced until
	 * our imminent exit (as will our parent, openingd->conn). */
	notleak(openingd);
	/* openingd->conn is set to NULL temporarily for this call, so: */
	notleak(tal_parent(openingd));

	if (!fromwire_openingd_failed(msg, msg, &desc)) {
		log_broken(uc->log,
			   "bad OPENINGD_FAILED %s",
			   tal_hex(tmpctx, msg));
		if (uc->fc)
			was_pending(command_fail(uc->fc->cmd, LIGHTNINGD,
						 "bad OPENINGD_FAILED %s",
						 tal_hex(uc->fc->cmd, msg)));
		tal_free(uc);
		return;
	}

	/* Noop if we're not funder. */
	opening_funder_failed_cancel_commands(uc, desc);
	/* Detaches from ->peer */
	tal_free(uc);
}

struct openchannel_hook_payload {
	struct subd *openingd;
	struct uncommitted_channel* uc;
	struct amount_sat funding_satoshis;
	struct amount_msat push_msat;
	struct amount_sat dust_limit_satoshis;
	struct amount_msat max_htlc_value_in_flight_msat;
	struct amount_sat channel_reserve_satoshis;
	struct amount_msat htlc_minimum_msat;
	u32 feerate_per_kw;
	u16 to_self_delay;
	u16 max_accepted_htlcs;
	u8 channel_flags;
	u8 *shutdown_scriptpubkey;
	const u8 *our_upfront_shutdown_script;
	struct channel_type *channel_type;
	char *errmsg;
};

static void openchannel_hook_serialize(struct openchannel_hook_payload *payload,
				       struct json_stream *stream,
				       struct plugin *plugin)
{
	struct uncommitted_channel *uc = payload->openingd->channel;
	json_object_start(stream, "openchannel");
	json_add_node_id(stream, "id", &uc->peer->id);
	json_add_amount_sat_msat(stream, "funding_msat",
				 payload->funding_satoshis);
	json_add_amount_msat(stream, "push_msat", payload->push_msat);
	json_add_amount_sat_msat(stream, "dust_limit_msat",
				 payload->dust_limit_satoshis);
	json_add_amount_msat(stream, "max_htlc_value_in_flight_msat",
			     payload->max_htlc_value_in_flight_msat);
	json_add_amount_sat_msat(stream, "channel_reserve_msat",
				 payload->channel_reserve_satoshis);
	json_add_amount_msat(stream, "htlc_minimum_msat",
			     payload->htlc_minimum_msat);
	json_add_num(stream, "feerate_per_kw", payload->feerate_per_kw);
	json_add_num(stream, "to_self_delay", payload->to_self_delay);
	json_add_num(stream, "max_accepted_htlcs", payload->max_accepted_htlcs);
	json_add_num(stream, "channel_flags", payload->channel_flags);
	if (tal_count(payload->shutdown_scriptpubkey) != 0)
		json_add_hex_talarr(stream, "shutdown_scriptpubkey",
				    payload->shutdown_scriptpubkey);
	json_add_channel_type(stream, "channel_type", payload->channel_type);
	json_object_end(stream); /* .openchannel */
}

/* openingd dies?  Remove openingd ptr from payload */
static void openchannel_payload_remove_openingd(struct subd *openingd,
					    struct openchannel_hook_payload *payload)
{
	assert(payload->openingd == openingd);
	payload->openingd = NULL;
}

static void
openchannel_hook_final(struct openchannel_hook_payload *payload STEALS)
{
	struct subd *openingd = payload->openingd;
	const u8 *our_upfront_shutdown_script = payload->our_upfront_shutdown_script;
	const char *errmsg = payload->errmsg;
	struct uncommitted_channel* uc = payload->uc;
	u32 *upfront_shutdown_script_wallet_index;

	/* We want to free this, whatever happens. */
	tal_steal(tmpctx, payload);

	/* If openingd went away, don't send it anything! */
	if (!openingd)
		return;

	tal_del_destructor2(openingd, openchannel_payload_remove_openingd, payload);

	if (!errmsg) {
		/* Plugins accepted the offer, cancel any of our
		 * funder-side commands.  */
		opening_funder_failed_cancel_commands(uc,
						      "Have in-progress "
						      "`open_channel` from "
						      "peer");
		uc->got_offer = true;
	}

	/* Determine the wallet index for our_upfront_shutdown_script,
	 * NULL if not found. */
	u32 found_wallet_index;
	if (wallet_can_spend(payload->openingd->ld->wallet,
			     our_upfront_shutdown_script,
			     tal_bytelen(our_upfront_shutdown_script),
			     &found_wallet_index, NULL)) {
		upfront_shutdown_script_wallet_index = tal(tmpctx, u32);
		*upfront_shutdown_script_wallet_index = found_wallet_index;
	} else
		upfront_shutdown_script_wallet_index = NULL;

	subd_send_msg(openingd,
		      take(towire_openingd_got_offer_reply(NULL, errmsg,
							   our_upfront_shutdown_script,
							   upfront_shutdown_script_wallet_index,
							   payload->uc->reserve,
							   payload->uc->minimum_depth)));
}

static bool
openchannel_hook_deserialize(struct openchannel_hook_payload *payload,
			     const char *buffer,
			     const jsmntok_t *toks)
{
	struct subd *openingd = payload->openingd;

	/* already rejected by prior plugin hook in the chain */
	if (payload->errmsg != NULL)
		return true;

	if (!toks || !buffer)
		return true;

	const jsmntok_t *t_result  = json_get_member(buffer, toks, "result");
	const jsmntok_t *t_errmsg  = json_get_member(buffer, toks, "error_message");
	const jsmntok_t *t_closeto = json_get_member(buffer, toks, "close_to");
	const jsmntok_t *t_mindepth = json_get_member(buffer, toks, "mindepth");
	const jsmntok_t *t_reserve = json_get_member(buffer, toks, "reserve");

	if (!t_result)
		fatal("Plugin returned an invalid response to the"
		      " openchannel hook: %.*s",
		      toks[0].end - toks[0].start, buffer + toks[0].start);

	/* reject */
	if (json_tok_streq(buffer, t_result, "reject")) {
		payload->errmsg = "";
		if (t_errmsg)
			payload->errmsg = json_strdup(payload, buffer, t_errmsg);
		log_debug(openingd->ld->log,
			  "openchannel hook rejects and says '%s'",
			  payload->errmsg);
		if (t_closeto)
			fatal("Plugin rejected openchannel but also set close_to");
		openchannel_hook_final(payload);
		return false;
	} else if (!json_tok_streq(buffer, t_result, "continue")) {
		fatal("Plugin returned an invalid result for the "
		      "openchannel hook: %.*s",
		      t_result->end - t_result->start, buffer + t_result->start);
	}

	/* Check for a valid 'close_to' address passed back */
	if (t_closeto) {
		/* First plugin can set close_to. Log others. */
		if (payload->our_upfront_shutdown_script != NULL) {
			log_broken(openingd->ld->log,
				   "openchannel hook close_to address was"
				   " already set by other plugin. Ignoring!");
			return true;
		}
		switch (json_to_address_scriptpubkey(tmpctx, chainparams,
						     buffer, t_closeto,
						     &payload->our_upfront_shutdown_script)) {
			case ADDRESS_PARSE_UNRECOGNIZED:
				fatal("Plugin returned an invalid response to"
				      " the openchannel.close_to hook: %.*s",
				      t_closeto->end - t_closeto->start,
				      buffer + t_closeto->start);
			case ADDRESS_PARSE_WRONG_NETWORK:
				fatal("Plugin returned invalid response to the"
				      " openchannel.close_to hook: address %s is"
				      " not on network %s",
				      tal_hex(NULL, payload->our_upfront_shutdown_script),
				      chainparams->network_name);
			case ADDRESS_PARSE_SUCCESS:
				break;
		}
	}

	if (t_mindepth != NULL) {
		json_to_u32(buffer, t_mindepth, &payload->uc->minimum_depth);
		log_debug(
		    openingd->ld->log,
		    "Setting mindepth=%d for this channel as requested by "
		    "the openchannel hook",
		    payload->uc->minimum_depth);
	}

	if (t_reserve != NULL) {
		payload->uc->reserve = tal(payload->uc, struct amount_sat);
		json_to_sat(buffer, t_reserve, payload->uc->reserve);
		log_debug(openingd->ld->log,
			  "Setting reserve=%s for this channel as requested by "
			  "the openchannel hook",
			  fmt_amount_sat(tmpctx, *payload->uc->reserve));
	}

	return true;
}

REGISTER_PLUGIN_HOOK(openchannel,
		     openchannel_hook_deserialize,
		     openchannel_hook_final,
		     openchannel_hook_serialize,
		     struct openchannel_hook_payload *);

static void opening_got_offer(struct subd *openingd,
			      const u8 *msg,
			      struct uncommitted_channel *uc)
{
	struct openchannel_hook_payload *payload;

	payload = tal(openingd, struct openchannel_hook_payload);
	payload->openingd = openingd;
	payload->uc = uc;
	payload->our_upfront_shutdown_script = NULL;
	payload->errmsg = NULL;
	if (!fromwire_openingd_got_offer(payload, msg,
					&payload->funding_satoshis,
					&payload->push_msat,
					&payload->dust_limit_satoshis,
					&payload->max_htlc_value_in_flight_msat,
					&payload->channel_reserve_satoshis,
					&payload->htlc_minimum_msat,
					&payload->feerate_per_kw,
					&payload->to_self_delay,
					&payload->max_accepted_htlcs,
					&payload->channel_flags,
					&payload->shutdown_scriptpubkey,
					&payload->channel_type)) {
		log_broken(openingd->log, "Malformed opening_got_offer %s",
			   tal_hex(tmpctx, msg));
		tal_free(openingd);
		return;
	}

	/* Don't allow opening if we don't know any fees; even if
	 * ignore-feerates is set. */
	if (unknown_feerates(openingd->ld->topology)) {
		subd_send_msg(openingd,
			      take(towire_openingd_got_offer_reply(NULL, "Cannot accept channel: feerates unknown",
								   NULL, NULL, NULL, 0)));
		tal_free(payload);
		return;
	}

	tal_add_destructor2(openingd, openchannel_payload_remove_openingd, payload);
	plugin_hook_call_openchannel(openingd->ld, NULL, payload);
}

static unsigned int openingd_msg(struct subd *openingd,
				 const u8 *msg, const int *fds)
{
	enum openingd_wire t = fromwire_peektype(msg);
	struct uncommitted_channel *uc = openingd->channel;

	switch (t) {
	case WIRE_OPENINGD_FUNDER_REPLY:
		if (!uc->fc) {
			log_broken(openingd->log, "Unexpected FUNDER_REPLY %s",
				   tal_hex(tmpctx, msg));
			tal_free(openingd);
			return 0;
		}
		if (tal_count(fds) != 1)
			return 1;
		opening_funder_finished(openingd, msg, fds, uc->fc);
		return 0;
	case WIRE_OPENINGD_FUNDER_START_REPLY:
		if (!uc->fc) {
			log_broken(openingd->log, "Unexpected FUNDER_START_REPLY %s",
				   tal_hex(tmpctx, msg));
			tal_free(openingd);
			return 0;
		}
		opening_funder_start_replied(openingd, msg, fds, uc->fc);
		return 0;
	case WIRE_OPENINGD_FAILED:
		openingd_failed(openingd, msg, uc);
		return 0;

	case WIRE_OPENINGD_FUNDEE:
		if (tal_count(fds) != 1)
			return 1;
		opening_fundee_finished(openingd, msg, fds, uc);
		return 0;

	case WIRE_OPENINGD_GOT_OFFER:
		opening_got_offer(openingd, msg, uc);
		return 0;

	/* We send these! */
	case WIRE_OPENINGD_INIT:
	case WIRE_OPENINGD_FUNDER_START:
	case WIRE_OPENINGD_FUNDER_COMPLETE:
	case WIRE_OPENINGD_FUNDER_CANCEL:
	case WIRE_OPENINGD_GOT_OFFER_REPLY:
	case WIRE_OPENINGD_DEV_MEMLEAK:
	/* Replies never get here */
	case WIRE_OPENINGD_DEV_MEMLEAK_REPLY:
		break;
	}

	log_broken(openingd->log, "Unexpected msg %s: %s",
		   openingd_wire_name(t), tal_hex(tmpctx, msg));
	tal_free(openingd);
	return 0;
}

bool peer_start_openingd(struct peer *peer, struct peer_fd *peer_fd)
{
	int hsmfd;
	u32 max_to_self_delay;
	struct amount_msat min_effective_htlc_capacity;
	struct uncommitted_channel *uc;
	const u8 *msg;
	u32 minrate, maxrate;
	const struct asset_fee_rate *rates;
	u64 *rate_values;
	u8 *rate_tags;

	assert(peer->uncommitted_channel);
	uc = peer->uncommitted_channel;
	assert(!uc->open_daemon);

	hsmfd = hsm_get_client_fd(peer->ld, &uc->peer->id, uc->dbid,
				  HSM_PERM_COMMITMENT_POINT
				  | HSM_PERM_SIGN_REMOTE_TX);

	if (hsmfd < 0) {
		uncommitted_channel_disconnect(uc, LOG_BROKEN,
					       tal_fmt(tmpctx,
						       "Getting hsmfd for lightning_openingd: %s",
						       strerror(errno)));
		tal_free(uc);
		return false;
	}

	uc->open_daemon = new_channel_subd(peer, peer->ld,
					"lightning_openingd",
					uc, &peer->id, uc->log,
					true, openingd_wire_name,
					openingd_msg,
					opend_channel_errmsg,
					opend_channel_set_billboard,
					take(&peer_fd->fd),
					take(&hsmfd), NULL);
	if (!uc->open_daemon) {
		uncommitted_channel_disconnect(uc, LOG_BROKEN,
					       tal_fmt(tmpctx,
						       "Running lightning_openingd: %s",
						       strerror(errno)));
		tal_free(uc);
		return false;
	}

	channel_config(peer->ld, &uc->our_config,
		       &max_to_self_delay,
		       &min_effective_htlc_capacity);

	if (peer->ld->config.ignore_fee_limits) {
		minrate = 1;
		maxrate = 0xFFFFFFFF;
	} else {
		/* The relay floor on a Sequentia network; feerate_min()
		 * elsewhere, by which upstream judges every channel type. */
		minrate = peer_commitment_feerate_min(peer->ld, false);
		maxrate = feerate_max(peer->ld, NULL);
	}

	/* The rates openingd converts those limits with, should they open a
	 * channel in an issued asset. */
	rates = peer->ld->topology->asset_fee_rates;
	rate_values = tal_arr(tmpctx, u64, tal_count(rates));
	rate_tags = tal_arr(tmpctx, u8, tal_count(rates) * sizeof(rates->asset));
	for (size_t i = 0; i < tal_count(rates); i++) {
		rate_values[i] = rates[i].scaled_value;
		memcpy(rate_tags + i * sizeof(rates->asset), rates[i].asset,
		       sizeof(rates->asset));
	}

	msg = towire_openingd_init(NULL,
				   chainparams,
				   peer->ld->our_features,
				   peer->their_features,
				   &uc->our_config,
				   max_to_self_delay,
				   min_effective_htlc_capacity,
				   &uc->local_basepoints,
				   &uc->local_funding_pubkey,
				   uc->minimum_depth,
				   minrate, maxrate,
				   peer->ld->dev_force_tmp_channel_id,
				   peer->ld->config.allowdustreserve,
				   peer->ld->dev_any_channel_type,
				   rate_values, rate_tags,
				   feature_offered(peer->ld->our_features->bits[INIT_FEATURE],
						   OPT_SEQ_SYMMETRIC)
				   ? peer->ld->config.symmetric_delay : 0);
	subd_send_msg(uc->open_daemon, take(msg));
	return true;
}

/* SEQUENTIA: a channel of several assets' fundchannel_complete
 * (lightningd/sym_lanes.h): one output to the funding script in each lane's
 * asset, the channel's own lane 0, and every other for its lane's amount. */
static struct command_result *lanes_find(struct command *cmd,
					 struct funding_channel *fc,
					 const struct wally_psbt *psbt,
					 u32 **lane0)
{
	bool *found = tal_arrz(tmpctx, bool, tal_count(fc->sym_lanes));

	*lane0 = NULL;
	for (size_t i = 0; i < psbt->num_outputs; i++) {
		struct amount_asset a;
		size_t l;

		if (!memeq(psbt->outputs[i].script, psbt->outputs[i].script_len,
			   fc->funding_scriptpubkey,
			   tal_bytelen(fc->funding_scriptpubkey)))
			continue;
		a = wally_psbt_output_get_amount(&psbt->outputs[i]);
		if (amount_asset_is(&a, fc->channel_asset)) {
			if (*lane0)
				return command_fail(cmd, FUNDING_PSBT_INVALID,
						    "Two outputs to open channel");
			*lane0 = tal(cmd, u32);
			**lane0 = i;
			continue;
		}
		for (l = 0; l < tal_count(fc->sym_lanes); l++)
			if (amount_asset_is(&a, fc->sym_lanes[l].asset))
				break;
		if (l == tal_count(fc->sym_lanes))
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Output %zu pays the channel an"
					    " asset it does not hold", i);
		if (found[l])
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Two outputs for lane %zu", l + 1);
		if (!amount_asset_extract_value(tmpctx, &a)
		    || !amount_sat_eq(amount_sat(a.value),
				      fc->sym_lanes[l].funding_sats))
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Output %zu for lane %zu must hold"
					    " %s, explicitly", i, l + 1,
					    fmt_amount_sat(tmpctx,
							   fc->sym_lanes[l].funding_sats));
		if (i > UINT16_MAX)
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Output %zu too far", i);
		found[l] = true;
		fc->sym_lanes[l].outnum = i;
	}
	for (size_t l = 0; l < tal_count(fc->sym_lanes); l++)
		if (!found[l])
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "No output for lane %zu", l + 1);
	return NULL;
}

/* SEQUENTIA: fundchannel_start's lanes: [{asset, amount}, ...]. */
static struct command_result *param_sym_lanes(struct command *cmd,
					      const char *name,
					      const char *buffer,
					      const jsmntok_t *tok,
					      struct sym_lane **lanes)
{
	size_t i;
	const jsmntok_t *t;

	if (tok->type != JSMN_ARRAY || tok->size == 0
	    || tok->size > SYM_MAX_LANES)
		return command_fail_badparam(cmd, name, buffer, tok,
					     tal_fmt(tmpctx, "an array of 1 to"
						     " %u lanes",
						     SYM_MAX_LANES));
	*lanes = tal_arrz(cmd, struct sym_lane, tok->size);
	json_for_each_arr(i, t, tok) {
		const jsmntok_t *at = json_get_member(buffer, t, "asset");
		const jsmntok_t *mt = json_get_member(buffer, t, "amount");
		const u8 *asset;
		struct amount_sat *amount;
		struct command_result *ret;

		if (!at || !mt)
			return command_fail_badparam(cmd, name, buffer, t,
						     "each lane names its asset"
						     " and amount");
		ret = param_asset_tag(cmd, name, buffer, at, &asset);
		if (ret)
			return ret;
		ret = param_sat(cmd, name, buffer, mt, &amount);
		if (ret)
			return ret;
		memcpy((*lanes)[i].asset, asset, 33);
		(*lanes)[i].funding_sats = *amount;
	}
	return NULL;
}

/* SEQUENTIA: a factory slot's fundchannel_complete: every slot of the
 * factory must have started here, the PSBT must pay F (common/sym_factory.h)
 * once, in the channel's asset and for the factory's whole value. */
static struct command_result *factory_find(struct command *cmd,
					   struct funding_channel *fc,
					   const struct wally_psbt *psbt,
					   struct sym_factory **factory)
{
	struct sym_factory *f = tal(cmd, struct sym_factory);
	struct peer_node_id_map_iter it;
	struct peer *p;
	struct amount_sat total;
	u8 *spk;
	bool found = false;

	f->nonce = fc->factory_id->txid;
	f->slot = fc->factory_id->n;
	memcpy(f->asset, fc->channel_asset, sizeof(f->asset));
	f->slots = tal_arrz(f, struct sym_factory_slot, fc->factory_size);
	for (size_t i = 0; i < fc->factory_size; i++)
		f->slots[i].amount = AMOUNT_SAT(0);

	for (p = peer_node_id_map_first(cmd->ld->peers, &it); p;
	     p = peer_node_id_map_next(cmd->ld->peers, &it)) {
		const struct funding_channel *o;
		u32 slot;

		if (!p->uncommitted_channel || !p->uncommitted_channel->fc)
			continue;
		o = p->uncommitted_channel->fc;
		if (!o->factory_id || !o->inflight
		    || !bitcoin_txid_eq(&o->factory_id->txid,
					&fc->factory_id->txid))
			continue;
		slot = o->factory_id->n;
		if (o->factory_size != fc->factory_size
		    || memcmp(o->channel_asset, fc->channel_asset,
			      sizeof(fc->channel_asset)) != 0
		    || tal_bytelen(o->funding_scriptpubkey)
		       != BITCOIN_SCRIPTPUBKEY_P2TR_LEN
		    || !amount_sat_eq(f->slots[slot].amount, AMOUNT_SAT(0)))
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Factory slot %u started twice or"
					    " differently", slot);
		memcpy(f->slots[slot].program, o->funding_scriptpubkey + 2, 32);
		f->slots[slot].amount = o->funding_sats;
	}
	for (size_t i = 0; i < fc->factory_size; i++)
		if (amount_sat_eq(f->slots[i].amount, AMOUNT_SAT(0)))
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Factory slot %zu has not started",
					    i);
	if (!sym_factory_value(f->slots, &total))
		return command_fail(cmd, FUNDING_PSBT_INVALID,
				    "Factory value overflows");

	spk = sym_factory_spk(tmpctx, f->asset, f->slots);
	for (size_t i = 0; i < psbt->num_outputs; i++) {
		struct amount_asset a;

		if (!memeq(psbt->outputs[i].script, psbt->outputs[i].script_len,
			   spk, tal_bytelen(spk)))
			continue;
		if (found)
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Two outputs pay the factory");
		a = wally_psbt_output_get_amount(&psbt->outputs[i]);
		if (!amount_asset_is(&a, f->asset) || a.value != total.satoshis) /* Raw: check */
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "The factory output must hold %s of"
					    " the channel's asset",
					    fmt_amount_sat(tmpctx, total));
		psbt_txid(NULL, psbt, &f->out.txid, NULL);
		f->out.n = i;
		found = true;
	}
	if (!found)
		return command_fail(cmd, FUNDING_PSBT_INVALID,
				    "No output pays the factory %s",
				    tal_hex(tmpctx, spk));
	*factory = f;
	return NULL;
}

static struct command_result *json_fundchannel_complete(struct command *cmd,
							const char *buffer,
							const jsmntok_t *obj UNNEEDED,
							const jsmntok_t *params)
{
	u8 *msg;
	struct node_id *id;
	struct bitcoin_txid *funding_txid;
	struct peer *peer;
	struct wally_psbt *funding_psbt;
	u32 *funding_txout_num = NULL;
	struct funding_channel *fc;
	bool *withhold;
	struct bitcoin_tx *sym_funding_tx;

	if (!param_check(cmd, buffer, params,
			 p_req("id", param_node_id, &id),
			 p_req("psbt", param_psbt, &funding_psbt),
			 p_opt_def("withhold", param_bool, &withhold, false),
			 NULL))
		return command_param_failed();

	peer = peer_by_id(cmd->ld, id);
	if (!peer) {
		return command_fail(cmd, FUNDING_UNKNOWN_PEER, "Unknown peer");
	}

	if (peer->connected != PEER_CONNECTED)
		return command_fail(cmd, FUNDING_PEER_NOT_CONNECTED,
				    "Peer %s",
				    peer->connected == PEER_DISCONNECTED
				    ? "not connected" : "still connecting");

	if (!peer->uncommitted_channel
	    || !peer->uncommitted_channel->fc
	    || !peer->uncommitted_channel->fc->inflight)
		return command_fail(cmd, LIGHTNINGD, "No channel funding in progress.");

	if (peer->uncommitted_channel->fc->cmd)
		return command_fail(cmd, LIGHTNINGD, "Channel funding in progress.");

	fc = peer->uncommitted_channel->fc;

	/* We only deal with V2 internally */
	if (!psbt_set_version(funding_psbt, 2)) {
		return command_fail(cmd, LIGHTNINGD, "Could not set PSBT version.");
	}

	/* SEQUENTIA: a factory slot is funded by the factory output; the
	 * channel's funding is its id, (nonce, slot). */
	if (fc->factory_id) {
		struct command_result *ret;
		struct sym_factory *f;

		/* Unsigned non-segwit inputs have malleable txids. */
		for (size_t i = 0; i < funding_psbt->num_inputs; i++) {
			struct wally_psbt_input *in = &funding_psbt->inputs[i];
			if (!in->witness_utxo
			    && !wally_map_get_integer(&in->psbt_fields,
						      /* PSBT_IN_FINAL_SCRIPTSIG */ 0x07))
				return command_fail(cmd, FUNDING_PSBT_INVALID,
						    "Input %zu is non-segwit and"
						    " unsigned: txid is unknown"
						    " until signed", i);
		}
		ret = factory_find(cmd, fc, funding_psbt, &f);
		if (ret)
			return ret;
		if (command_check_only(cmd))
			return command_check_done(cmd);
		tal_free(fc->factory);
		fc->factory = tal_steal(fc, f);
		fc->funding_psbt = tal_steal(fc, funding_psbt);
		fc->withheld = *withhold;
		peer->uncommitted_channel->fc->cmd = cmd;
		msg = towire_openingd_funder_complete(NULL,
						      &fc->factory_id->txid,
						      fc->factory_id->n,
						      fc->channel_type,
						      fc->factory, NULL, NULL);
		subd_send_msg(peer->uncommitted_channel->open_daemon,
			      take(msg));
		return command_still_pending(cmd);
	}

	/* Figure out the correct output, and perform sanity checks.
	 * SEQUENTIA: on a channel of several assets every lane pays the same
	 * script, each in its own asset (lightningd/sym_lanes.h). */
	if (tal_count(fc->sym_lanes)) {
		struct command_result *ret = lanes_find(cmd, fc, funding_psbt,
							&funding_txout_num);
		if (ret)
			return ret;
	} else for (size_t i = 0; i < funding_psbt->num_outputs; i++) {
		if (memeq(funding_psbt->outputs[i].script,
			  funding_psbt->outputs[i].script_len,
			  fc->funding_scriptpubkey,
			  tal_bytelen(fc->funding_scriptpubkey))) {
			if (funding_txout_num)
				return command_fail(cmd, FUNDING_PSBT_INVALID,
						    "Two outputs to open channel");
			funding_txout_num = tal(cmd, u32);
			*funding_txout_num = i;
		}
	}
	if (!funding_txout_num)
		return command_fail(cmd, FUNDING_PSBT_INVALID,
				    "No output to open channel");

	/* Can't really check amounts for elements. */
	if (!chainparams->is_elements
	    && !amount_sat_eq(amount_sat(funding_psbt->outputs
					 [*funding_txout_num].amount),
			      fc->funding_sats))
		return command_fail(cmd, FUNDING_PSBT_INVALID,
				    "Output to open channel is %"PRIu64"sat,"
				    " should be %s",
				    funding_psbt->outputs
				    [*funding_txout_num].amount,
				    fmt_amount_sat(tmpctx, fc->funding_sats));

	/* Unsigned non-segwit inputs have malleable txids. */
	for (size_t i = 0; i < funding_psbt->num_inputs; i++) {
		struct wally_psbt_input *in = &funding_psbt->inputs[i];
		if (!in->witness_utxo
		    && !wally_map_get_integer(&in->psbt_fields,
					      /* PSBT_IN_FINAL_SCRIPTSIG */ 0x07))
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Input %zu is non-segwit and unsigned:"
					    " txid is unknown until signed",
					    i);
	}

	funding_txid = tal(cmd, struct bitcoin_txid);
	psbt_txid(NULL, funding_psbt, funding_txid, NULL);
	sym_funding_tx = NULL;

	/* SEQUENTIA: a settle-clock channel's funding issues one atom of its
	 * marker, no token, into the seed: checked before we sign it, as the
	 * peer checks it once mined (lightningd/sym_clock.h). */
	fc->sym_seed_checked = false;
	if (fc->sym_seed_scriptpubkey) {
		struct bitcoin_tx *tx = bitcoin_tx_with_psbt(tmpctx,
							     funding_psbt);
		struct bitcoin_outpoint funding;
		const char *err;

		if (!tx)
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Cannot build the funding"
					    " transaction from the PSBT");
		funding.txid = *funding_txid;
		funding.n = *funding_txout_num;
		err = sym_clock_check_funding(tmpctx, tx, &funding,
					      fc->funding_scriptpubkey,
					      fc->channel_asset,
					      fc->funding_sats, fc->sym_issuer,
					      fc->sym_seed_scriptpubkey,
					      &fc->sym_seed_outnum);
		if (err && !cmd->ld->dev_symmetric_clock_bad_funding)
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "The settle clock's marker: %s",
					    err);
		if (err)
			log_unusual(cmd->ld->log, "dev-symmetric-clock-bad-funding:"
				    " funding anyway: %s", err);
		else
			fc->sym_seed_checked = true;
		/* openingd shows it to the signer before it signs a state
		 * that pays us. */
		sym_funding_tx = tx;
	}
	if (tal_count(fc->sym_lanes)) {
		if (!sym_funding_tx)
			sym_funding_tx = bitcoin_tx_with_psbt(tmpctx,
							      funding_psbt);
		if (!sym_funding_tx)
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Cannot build the funding"
					    " transaction from the PSBT");
		if (*funding_txout_num >= sym_funding_tx->wtx->num_outputs
		    || sym_funding_tx->wtx->outputs[*funding_txout_num].nonce_len != 0)
			return command_fail(cmd, FUNDING_PSBT_INVALID,
					    "Output %u for lane 0 must have a"
					    " null nonce", *funding_txout_num);
		for (size_t l = 0; l < tal_count(fc->sym_lanes); l++) {
			u32 outnum = fc->sym_lanes[l].outnum;

			if (outnum >= sym_funding_tx->wtx->num_outputs
			    || sym_funding_tx->wtx->outputs[outnum].nonce_len != 0)
				return command_fail(cmd, FUNDING_PSBT_INVALID,
						    "Output %u for lane %zu"
						    " must have a null nonce",
						    outnum, l + 1);
		}
	}

	/* Fun fact: our wire protocol only allows 16 bits for outnum.
	 * That is reflected in our encoding scheme for short_channel_id. */
	if (*funding_txout_num > UINT16_MAX)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Invalid parameter: funding tx vout too large %u",
				    *funding_txout_num);

	if (command_check_only(cmd))
		return command_check_done(cmd);

	fc->funding_psbt = tal_steal(fc, funding_psbt);
	fc->withheld = *withhold;

	/* Set the cmd to this new cmd */
	peer->uncommitted_channel->fc->cmd = cmd;
	{
		u32 *outnums = tal_arr(tmpctx, u32, tal_count(fc->sym_lanes));
		for (size_t l = 0; l < tal_count(fc->sym_lanes); l++)
			outnums[l] = fc->sym_lanes[l].outnum;
		msg = towire_openingd_funder_complete(NULL,
						      funding_txid,
						      *funding_txout_num,
						      peer->uncommitted_channel->fc->channel_type,
						      NULL, outnums, sym_funding_tx);
	}
	subd_send_msg(peer->uncommitted_channel->open_daemon, take(msg));
	return command_still_pending(cmd);
}

/**
 * json_fundchannel_cancel - Entrypoint for cancelling a channel which funding isn't broadcast
 */
static struct command_result *json_fundchannel_cancel(struct command *cmd,
						      const char *buffer,
						      const jsmntok_t *obj UNNEEDED,
						      const jsmntok_t *params)
{

	struct node_id *id;
	struct peer *peer;
	u8 *msg;

	if (!param_check(cmd, buffer, params,
			 p_req("id", param_node_id, &id),
			 NULL))
		return command_param_failed();

	peer = peer_by_id(cmd->ld, id);
	if (!peer) {
		return command_fail(cmd, FUNDING_UNKNOWN_PEER, "Unknown peer");
	}

	if (peer->uncommitted_channel) {
		if (!peer->uncommitted_channel->fc || !peer->uncommitted_channel->fc->inflight)
			return command_fail(cmd, FUNDING_NOTHING_TO_CANCEL,
					    "No channel funding in progress.");

		if (command_check_only(cmd))
			return command_check_done(cmd);

		/* Make sure this gets notified if we succeed or cancel */
		tal_arr_expand(&peer->uncommitted_channel->fc->cancels, cmd);
		msg = towire_openingd_funder_cancel(NULL);
		subd_send_msg(peer->uncommitted_channel->open_daemon, take(msg));
		return command_still_pending(cmd);
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	log_debug(cmd->ld->log, "fundchannel_cancel no uncommitted_channel!");

	/* Handle `fundchannel_cancel` after `fundchannel_complete`.  */
	return cancel_channel_before_broadcast(cmd, peer);
}

static struct command_result *fundchannel_start(struct command *cmd,
						struct peer *peer,
						struct funding_channel *fc STEALS,
						const struct channel_id *tmp_channel_id,
						u32 mindepth,
						struct amount_sat *reserve STEALS)
{
	int fds[2];

	/* Re-check in case it's changed */
	if (!peer->uncommitted_channel) {
		log_debug(cmd->ld->log, "fundchannel_start: allocating uncommitted_channel");
		peer->uncommitted_channel = new_uncommitted_channel(peer);
	} else
		log_debug(cmd->ld->log, "fundchannel_start: reusing uncommitted_channel");

	if (peer->uncommitted_channel->fc) {
		return command_fail(cmd, LIGHTNINGD, "Already funding channel");
	}

	if (peer->uncommitted_channel->got_offer) {
		return command_fail(cmd, LIGHTNINGD,
				    "Have in-progress "
				    "`open_channel` from "
				    "peer");
	}

	peer->uncommitted_channel->cid = *tmp_channel_id;

	peer->uncommitted_channel->fc = tal_steal(peer->uncommitted_channel, fc);
	fc->uc = peer->uncommitted_channel;

	fc->uc->minimum_depth = mindepth;

	fc->uc->reserve = tal_steal(fc->uc, reserve);

	if (socketpair(AF_LOCAL, SOCK_STREAM, 0, fds) != 0) {
		return command_fail(cmd, FUND_MAX_EXCEEDED,
				    "Failed to create socketpair: %s",
				    strerror(errno));
	}
	if (!peer_start_openingd(peer, new_peer_fd(cmd, fds[0]))) {
		close(fds[1]);
		/* FIXME: gets completed by failure path above! */
		return command_its_complicated("completed by peer_start_openingd");
	}

	/* Tell it to start funding */
	subd_send_msg(peer->uncommitted_channel->open_daemon, fc->open_msg);

	/* Tell connectd connect this to this channel id. */
	subd_send_msg(peer->ld->connectd,
		      take(towire_connectd_peer_connect_subd(NULL,
							     &peer->id,
							     peer->connectd_counter,
							     &peer->uncommitted_channel->cid)));
	subd_send_fd(peer->ld->connectd, fds[1]);
	return command_still_pending(cmd);
}

struct fundchannel_start_info {
	struct command *cmd;
	struct node_id id;
	struct funding_channel *fc;
	struct channel_id tmp_channel_id;
	struct amount_sat *reserve;
	u32 mindepth;
};

static void fundchannel_start_after_sync(struct chain_topology *topo,
					 struct fundchannel_start_info *info)
{
	struct peer *peer;

	/* Look up peer again in case it's gone! */
	peer = peer_by_id(info->cmd->ld, &info->id);
	if (!peer) {
		was_pending(command_fail(info->cmd, FUNDING_UNKNOWN_PEER, "Unknown peer"));
		return;
	}

	if (peer->connected != PEER_CONNECTED)
		was_pending(command_fail(info->cmd, FUNDING_PEER_NOT_CONNECTED,
					 "Peer %s",
					 peer->connected == PEER_DISCONNECTED
					 ? "not connected" : "still connecting"));
	fundchannel_start(info->cmd, peer, info->fc,
			  &info->tmp_channel_id, info->mindepth, info->reserve);
}

/**
 * json_fundchannel_start - Entrypoint for funding a channel
 */
/* Parse a display asset id (32-byte hex, "natural" order) into the 33-byte
 * elements asset tag (0x01 || byte-reversed id). Asset-aware channels and
 * invoices.  FIXME: shared with wallet/reservation.c's copy; consolidate. */
struct command_result *param_asset_tag(struct command *cmd,
					      const char *name,
					      const char *buffer,
					      const jsmntok_t *tok,
					      const u8 **asset)
{
	u8 id[32], *tag;

	if (!chainparams->is_elements)
		return command_fail_badparam(cmd, name, buffer, tok,
					     "assets are only supported on elements");
	if (!hex_decode(buffer + tok->start, tok->end - tok->start,
			id, sizeof(id)))
		return command_fail_badparam(cmd, name, buffer, tok,
					     "expected a 32-byte hex asset id");
	tag = tal_arr(cmd, u8, 33);
	tag[0] = 0x01;
	for (size_t i = 0; i < sizeof(id); i++)
		tag[1 + i] = id[sizeof(id) - 1 - i];
	*asset = tag;
	return NULL;
}

static struct command_result *json_fundchannel_start(struct command *cmd,
						     const char *buffer,
						     const jsmntok_t *obj UNNEEDED,
						     const jsmntok_t *params)
{
	struct funding_channel * fc = tal(cmd, struct funding_channel);
	struct node_id *id;
	struct peer *peer;
	bool *announce_channel;
	u32 *feerate_non_anchor, feerate_anchor, *mindepth;
	struct amount_sat *amount, *reserve;
	struct amount_msat *push_msat;
	u32 *upfront_shutdown_script_wallet_index;
	struct channel_id tmp_channel_id;
	struct channel_type *ctype;
	const u8 *asset = NULL;
	struct bitcoin_txid *factory_nonce;
	u32 *factory_slot, *factory_size;
	struct sym_lane *lanes;

	fc->cmd = cmd;
	fc->cancels = tal_arr(fc, struct command *, 0);
	fc->uc = NULL;
	fc->inflight = false;
	fc->funding_scriptpubkey = NULL;
	fc->factory_id = NULL;
	fc->factory_size = 0;
	fc->factory = NULL;
	fc->sym_lanes = NULL;
	fc->sym_issuer = NULL;
	fc->sym_seed_scriptpubkey = NULL;
	fc->sym_seed_checked = false;

	if (!param_check(fc->cmd, buffer, params,
			 p_req("id", param_node_id, &id),
			 p_req("amount", param_sat, &amount),
			 p_opt("feerate", param_feerate, &feerate_non_anchor),
			 p_opt_def("announce", param_bool, &announce_channel, true),
			 p_opt("close_to", param_bitcoin_address, &fc->our_upfront_shutdown_script),
			 p_opt("push_msat", param_msat, &push_msat),
			 p_opt("mindepth", param_u32, &mindepth),
			 p_opt("reserve", param_sat, &reserve),
			 p_opt("channel_type", param_channel_type, &ctype),
			 p_opt("asset", param_asset_tag, &asset),
			 p_opt("factory_nonce", param_txid, &factory_nonce),
			 p_opt("factory_slot", param_u32, &factory_slot),
			 p_opt("factory_size", param_u32, &factory_size),
			 p_opt("lanes", param_sym_lanes, &lanes),
			 p_opt("sym_issuer", param_outpoint, &fc->sym_issuer),
			 NULL))
		return command_param_failed();

	/* SEQUENTIA: a settle-clock channel's issuer, the funding input that
	 * issues its marker (lightningd/sym_clock.h): the clock type needs
	 * one, and nothing else takes one. */
	if (fc->sym_issuer) {
		fc->sym_issuer = tal_steal(fc, fc->sym_issuer);
		if (ctype && !channel_type_has(ctype, OPT_SEQ_SYMMETRIC_CLOCK))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "sym_issuer is for a settle-clock"
					    " channel");
		if (factory_nonce)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "A factory slot has no settle"
					    " clock");
	} else if (ctype && channel_type_has(ctype, OPT_SEQ_SYMMETRIC_CLOCK))
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "A settle-clock channel needs sym_issuer,"
				    " the funding input that issues its"
				    " marker");

	/* SEQUENTIA: a slot of a factory (lightningd/sym_factory.h): all
	 * three, a factory of at least two, the slot inside it. */
	if (factory_nonce || factory_slot || factory_size) {
		if (!factory_nonce || !factory_slot || !factory_size)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "factory_nonce, factory_slot and"
					    " factory_size go together");
		if (*factory_size < 2 || *factory_size > 1000
		    || *factory_slot >= *factory_size)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Slot %u of a factory of %u",
					    *factory_slot, *factory_size);
		fc->factory_id = tal(fc, struct bitcoin_outpoint);
		fc->factory_id->txid = *factory_nonce;
		fc->factory_id->n = *factory_slot;
		fc->factory_size = *factory_size;
		if (!ctype)
			ctype = channel_type_seq_symmetric_factory(cmd);
		else if (!channel_type_has(ctype, OPT_SEQ_SYMMETRIC_FACTORY))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "A factory slot needs the factory"
					    " channel type");
		/* Nobody can route over a channel without an outpoint of
		 * its own. */
		*announce_channel = false;
	} else if (ctype && channel_type_has(ctype, OPT_SEQ_SYMMETRIC_FACTORY))
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "The factory channel type needs"
				    " factory_nonce, factory_slot and"
				    " factory_size");

	/* Asset-aware channels: default to the policy asset unless the caller
	 * asked to denominate this channel in an issued asset. */
	if (chainparams->is_elements && !asset)
		asset = chainparams->fee_asset_tag;
	if (asset)
		memcpy(fc->channel_asset, asset, sizeof(fc->channel_asset));
	else
		memset(fc->channel_asset, 0, sizeof(fc->channel_asset));

	/* SEQUENTIA: a channel of several assets: the lanes beside its own
	 * (lightningd/sym_lanes.h), on that channel type alone. */
	if (lanes) {
		const char *why = sym_lanes_check(tmpctx, lanes,
						  fc->channel_asset);
		if (why)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "lanes: %s", why);
		if (fc->factory_id)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "A factory slot holds one asset");
		if (!ctype)
			ctype = channel_type_seq_symmetric_lanes(cmd);
		else if (!channel_type_has(ctype, OPT_SEQ_SYMMETRIC_LANES))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Lanes need the channel type of"
					    " several assets");
		/* Its states cannot be routed through as one asset. */
		*announce_channel = false;
		fc->sym_lanes = tal_steal(fc, lanes);
	} else if (ctype && channel_type_has(ctype, OPT_SEQ_SYMMETRIC_LANES))
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "The channel type of several assets needs"
				    " lanes");

	if (ctype) {
		fc->channel_type = tal_steal(fc, ctype);
		if (!cmd->ld->dev_any_channel_type &&
		    !channel_type_accept(tmpctx,
					 ctype->features,
					 cmd->ld->our_features)) {
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "channel_type not supported");
		}
		/* BOLT #2:
		 *
		 * The sender:
		 *   - if `channel_type` includes `option_zeroconf`:
		 *      - MUST set `minimum_depth` to zero.
		 *   - otherwise:
		 *     - SHOULD set `minimum_depth` to a number of blocks it
		 *       considers reasonable to avoid double-spending of the
		 *       funding transaction.
		 */
		if (channel_type_has(ctype, OPT_ZEROCONF)) {
			if (mindepth && *mindepth != 0) {
				return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
						    "Cannot set non-zero mindepth for zero-conf channel_type");
			}
			if (!mindepth) {
				mindepth = tal(cmd, u32);
				*mindepth = 0;
			}
		}
	} else {
		fc->channel_type = NULL; /* set later */
	}

	if (!mindepth)
		mindepth = tal_dup(cmd, u32, &cmd->ld->config.funding_confirms);

	if (push_msat && amount_msat_greater_sat(*push_msat, *amount))
		return command_fail(cmd, FUND_CANNOT_AFFORD,
				    "Requested to push_msat of %s is greater than "
				    "available funding amount %s",
				    fmt_amount_msat(tmpctx, *push_msat),
				    fmt_amount_sat(tmpctx, *amount));

	fc->funding_sats = *amount;
	if (!feerate_non_anchor) {
		/* For non-anchors, we default to a low feerate for first
		 * commitment, and update it almost immediately.  That saves
		 * money in the immediate-close case, which is probably soon
		 * and thus current feerates are sufficient. */
		feerate_non_anchor = tal(cmd, u32);
		*feerate_non_anchor = opening_feerate(cmd->ld->topology);
		if (!*feerate_non_anchor) {
			return command_fail(cmd, LIGHTNINGD,
					    "Cannot estimate fees");
		}
		/* Leave the peer room to value the channel asset differently. */
		if (*feerate_non_anchor < commitment_feerate_floor(cmd->ld->topology))
			*feerate_non_anchor = commitment_feerate_floor(cmd->ld->topology);
	}

	feerate_anchor = unilateral_feerate(cmd->ld->topology, true);
	/* Only complain here if we could possibly open one! */
	if (!feerate_anchor
	    && feature_offered(cmd->ld->our_features->bits[INIT_FEATURE],
			       OPT_ANCHORS_ZERO_FEE_HTLC_TX)) {
		return command_fail(cmd, LIGHTNINGD,
				    "Cannot estimate fees");
	}

	if (*feerate_non_anchor < get_feerate_floor(cmd->ld->topology)) {
		return command_fail(cmd, LIGHTNINGD,
				    "Feerate for non-anchor (%u perkw) below feerate floor %u perkw",
				    *feerate_non_anchor, get_feerate_floor(cmd->ld->topology));
	}

	/* Every fee of the channel is paid in its asset: the commitment
	 * feerate is stated in that asset's atoms, at this node's rate. */
	if (chainparams->is_elements) {
		u32 asset_feerate
			= channel_asset_feerate(cmd->ld->topology,
						fc->channel_asset,
						*feerate_non_anchor);
		if (!asset_feerate)
			return command_fail(cmd, LIGHTNINGD,
					    "Channel asset has no fee exchange"
					    " rate on this node");
		*feerate_non_anchor = asset_feerate;
	}

	peer = peer_by_id(cmd->ld, id);
	if (!peer) {
		return command_fail(cmd, FUNDING_UNKNOWN_PEER, "Unknown peer");
	}

	if (peer->connected != PEER_CONNECTED)
		return command_fail(cmd, FUNDING_PEER_NOT_CONNECTED,
				    "Peer %s",
				    peer->connected == PEER_DISCONNECTED
				    ? "not connected" : "still connecting");

	/* BOLT #2:
	 *  - if both nodes advertised `option_support_large_channel`:
	 *    - MAY set `funding_satoshis` greater than or equal to 2^24 satoshi.
	 *  - otherwise:
	 *    - MUST set `funding_satoshis` to less than 2^24 satoshi.
	 */
	if (!feature_negotiated(cmd->ld->our_features,
				peer->their_features, OPT_LARGE_CHANNELS)
	    && amount_sat_greater(*amount, chainparams->max_funding))
		return command_fail(cmd, FUND_MAX_EXCEEDED,
				    "Amount exceeded %s",
				    fmt_amount_sat(tmpctx,
						   chainparams->max_funding));

	if (feature_negotiated(cmd->ld->our_features,
			       peer->their_features,
			       OPT_DUAL_FUND))
		return command_fail(cmd, FUNDING_STATE_INVALID,
				    "Peer negotiated"
				    " `option_dual_fund`,"
				    " must use `openchannel_init` not"
				    " `fundchannel_start`.");

	if (peer->uncommitted_channel) {
		if (peer->uncommitted_channel->fc) {
			return command_fail(cmd, LIGHTNINGD, "Already funding channel");
		}

		if (peer->uncommitted_channel->got_offer) {
			return command_fail(cmd, LIGHTNINGD,
					    "Have in-progress "
					    "`open_channel` from "
					    "peer");
		}
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	/* Now we know the peer, we can derive the channel type to ask for */
	if (!fc->channel_type) {
		fc->channel_type = desired_channel_type(fc, cmd->ld->our_features,
							peer->their_features);
		/* SEQUENTIA: a node that can issue credit notes opens a
		 * credit channel (it, the opener, is the provider) with a
		 * peer that holds them (common/credit_scripts.h). */
		if (cmd->ld->credit_issuer
		    && channel_type_has(fc->channel_type, OPT_SEQ_TAPROOT_COVENANT)
		    && feature_negotiated(cmd->ld->our_features,
					  peer->their_features, OPT_SEQ_CREDIT))
			fc->channel_type = channel_type_seq_credit(fc);
		/* SEQUENTIA: otherwise a symmetric channel, when both offer
		 * it (common/sym_scripts.h). */
		else if (feature_negotiated(cmd->ld->our_features,
					    peer->their_features,
					    OPT_SEQ_SYMMETRIC)) {
			/* With its settle clock, when both offer it and the
			 * funding names an issuer (lightningd/sym_clock.h). */
			if (fc->sym_issuer
			    && feature_negotiated(cmd->ld->our_features,
						  peer->their_features,
						  OPT_SEQ_SYMMETRIC_CLOCK))
				fc->channel_type
					= channel_type_seq_symmetric_clock(fc);
			else
				fc->channel_type
					= channel_type_seq_symmetric(fc);
		}
		/* An issuer the chosen type does not use. */
		if (!channel_type_has(fc->channel_type,
				      OPT_SEQ_SYMMETRIC_CLOCK))
			fc->sym_issuer = tal_free(fc->sym_issuer);
	} else if (channel_type_has(fc->channel_type, OPT_SEQ_CREDIT)
		   && !cmd->ld->credit_issuer)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "This node's signer cannot issue credit"
				    " notes, so it cannot open a credit channel");

	fc->push = push_msat ? *push_msat : AMOUNT_MSAT(0);
	fc->channel_flags = OUR_CHANNEL_FLAGS;
	if (!*announce_channel) {
		fc->channel_flags &= ~CHANNEL_FLAGS_ANNOUNCE_CHANNEL;
		log_info(peer->ld->log, "Will open private channel with node %s",
			fmt_node_id(fc, id));
	}

	/* Needs to be stolen away from cmd */
	if (fc->our_upfront_shutdown_script)
		fc->our_upfront_shutdown_script
			= tal_steal(fc, fc->our_upfront_shutdown_script);

	/* Determine the wallet index for our_upfront_shutdown_script,
	 * NULL if not found. */
	u32 found_wallet_index;
	if (wallet_can_spend(fc->cmd->ld->wallet,
			     fc->our_upfront_shutdown_script,
			     tal_bytelen(fc->our_upfront_shutdown_script),
			     &found_wallet_index, NULL)) {
		upfront_shutdown_script_wallet_index = tal(tmpctx, u32);
		*upfront_shutdown_script_wallet_index = found_wallet_index;
	} else
		upfront_shutdown_script_wallet_index = NULL;

	temporary_channel_id(&tmp_channel_id);
	fc->open_msg = towire_openingd_funder_start(
			fc,
			*amount,
			fc->push,
			fc->our_upfront_shutdown_script,
			upfront_shutdown_script_wallet_index,
			*feerate_non_anchor,
			feerate_anchor,
			&tmp_channel_id,
			fc->channel_flags,
			reserve,
			fc->channel_type,
			fc->channel_asset,
			fc->factory_id,
			fc->sym_lanes,
			fc->sym_issuer);

	if (!topology_synced(cmd->ld->topology)) {
		struct fundchannel_start_info *info
			= tal(cmd, struct fundchannel_start_info);

		json_notify_fmt(cmd, LOG_UNUSUAL,
				"Waiting to sync with bitcoind network (block %u of %u)",
				get_block_height(cmd->ld->topology),
				get_network_blockheight(cmd->ld->topology));

		info->cmd = cmd;
		info->fc = fc;
		info->id = *id;
		info->tmp_channel_id = tmp_channel_id;
		info->reserve = reserve;
		info->mindepth = *mindepth;
		topology_add_sync_waiter(cmd, cmd->ld->topology,
					 fundchannel_start_after_sync,
					 info);
		return command_still_pending(cmd);
	}

	return fundchannel_start(cmd, peer, fc,
				 &tmp_channel_id, *mindepth, reserve);
}

static struct channel *stub_chan(struct command *cmd,
				 u64 id,
				 struct node_id nodeid,
				 struct channel_id cid,
				 struct bitcoin_outpoint funding,
				 struct wireaddr addr,
				 struct amount_sat funding_sats,
				 struct channel_type *type,
				 struct shachain shachain,
				 struct basepoints their_basepoint,
				 enum side opener,
				 u16 remote_to_self_delay)
{
	struct basepoints basepoints;
	struct bitcoin_signature *sig;
	struct channel *channel;
	struct channel_config *our_config;
	struct channel_config *their_config;
	struct channel_info *channel_info;
	struct lightningd *ld;
	struct peer *peer;
	struct pubkey localFundingPubkey;
	struct pubkey pk;
	struct short_channel_id scid;
	u32 blockht;
	u32 feerate;
	struct channel_stats zero_channel_stats;
	struct wallet_shachain *their_shachain = tal(cmd, struct wallet_shachain);
	their_shachain->chain = shachain;
	their_shachain->id = 0;

	u8 *dummy_sig = tal_hexdata(cmd,
				    "30450221009b2e0eef267b94c3899fb0dc73750"
				    "12e2cee4c10348a068fe78d1b82b4b1403602207"
				    "7c3fad3adac2ddf33f415e45f0daf6658b7a0b09"
				    "647de4443938ae2dbafe2b9" "01",
				    144);

	/* If the channel is already stored, return NULL. */
	if (channel_exists_by_id(cmd->ld->wallet, id)) {
		log_debug(cmd->ld->log, "channel %s already exists!",
				fmt_channel_id(tmpctx, &cid));
		return NULL;
	}

	peer = peer_by_id(cmd->ld, &nodeid);
	if (!peer) {
		struct wireaddr_internal wint;

		wireaddr_internal_from_wireaddr(&wint, &addr);
		peer = new_peer(cmd->ld,
				0,
				&nodeid,
				&wint,
				&addr,
				NULL,
				false);
	}

	ld = cmd->ld;
	feerate = FEERATE_FLOOR;

	sig = tal(cmd, struct bitcoin_signature);
	signature_from_der(dummy_sig,
			   tal_bytelen(dummy_sig)
			   ,sig);

	if (!pubkey_from_der(tal_hexdata(cmd,
					 fmt_node_id(tmpctx, &nodeid),
					 66),
					 33,
					 &pk))
	{
		fatal("Invalid node id!");
	}

	get_channel_basepoints(ld,
			       &nodeid,
			       id,
			       &basepoints,
			       &localFundingPubkey);

	channel_info = tal(cmd,
			   struct channel_info);

	our_config = tal(cmd, struct channel_config);
	their_config = tal(cmd, struct channel_config);

	/* FIXME: Makeake these a pointer, so they could be NULL */
	memset(our_config, 0, sizeof(struct channel_config));
	memset(their_config, 0, sizeof(struct channel_config));
	memset(channel_info, 0, sizeof(struct channel_info));

	our_config->to_self_delay = remote_to_self_delay;
	channel_info->their_config = *their_config;
	channel_info->theirbase = their_basepoint;
	channel_info->remote_fundingkey = pk;
	channel_info->remote_per_commit = pk;
	channel_info->old_remote_per_commit = pk;

	blockht = 100;

	/*To indicate this is an stub channel we keep it's scid to 1x1x1.*/
	if (!mk_short_channel_id(&scid, 1, 1, 1))
                fatal("Failed to make short channel 1x1x1!");

	memset(&zero_channel_stats, 0, sizeof(zero_channel_stats));

	/* Channel Shell with Dummy data(mostly) */
	channel = new_channel(peer, id,
			      their_shachain,
			      CHANNELD_NORMAL,
			      opener,
			      NULL,
			      "restored from static channel backup",
			      0, false, false,
			      our_config,
			      0,
			      1, 1, 1,
			      &funding,
			      funding_sats,
			      AMOUNT_MSAT(0),
			      AMOUNT_SAT(0),
			      true, /* remote_channel_ready */
			      &scid,
			      NULL,
			      scid,
			      NULL,
			      &cid,
			      /* The three arguments below are msatoshi_to_us,
			       * msatoshi_to_us_min, and msatoshi_to_us_max.
			       * Because, this is a newly-funded channel,
			       * all three are same value. */
			      AMOUNT_MSAT(0),
			      AMOUNT_MSAT(0), /* msat_to_us_min */
			      AMOUNT_MSAT(0), /* msat_to_us_max */
			      NULL,
			      sig,
			      NULL, /* No HTLC sigs */
			      channel_info,
			      new_fee_states(cmd, opener, &feerate),
			      NULL, /* No shutdown_scriptpubkey[REMOTE] */
			      NULL,
			      1, false,
			      NULL, /* No commit sent */
			      /* If we're fundee, could be a little before this
			       * in theory, but it's only used for timing out. */
			      get_network_blockheight(ld->topology),
                              feerate,
                              funding_sats.satoshis / MINIMUM_TX_WEIGHT * 1000 /* Raw: convert to feerate */,
			      &basepoints,
			      &localFundingPubkey,
			      false,
			      ld->config.fee_base,
			      ld->config.fee_per_satoshi,
			      NULL,
			      0, 0,
			      type,
			      NUM_SIDES, /* closer not yet known */
			      0, /* no close_attempt_height */
			      REASON_REMOTE,
			      NULL,
			      take(new_height_states(ld->wallet, opener,
						    &blockht)),
			      0, NULL, 0, 0, /* No leases on v1s */
			      ld->config.htlc_minimum_msat,
			      ld->config.htlc_maximum_msat,
			      false,
			      NULL,
			      0,
			      &zero_channel_stats,
			      tal_arr(NULL, struct channel_state_change *, 0),
			      NULL,
			      false);

	/* We don't want to gossip about this, ever. */
	channel->channel_gossip = tal_free(channel->channel_gossip);

	return channel;
}

static struct command_result *json_recoverchannel(struct command *cmd,
						const char *buffer,
						const jsmntok_t *obj UNNEEDED,
						const jsmntok_t *params)
{
	const jsmntok_t *scb, *t;
	size_t i;
	struct json_stream *response;
	struct modern_scb_chan *scb_chan = tal(cmd, struct modern_scb_chan);

	if (!param(cmd, buffer, params,
		p_req("scb", param_array, &scb),
		NULL))
		return command_param_failed();

	response = json_stream_success(cmd);

	json_array_start(response, "stubs");
	json_for_each_arr(i,t,scb){

		char *token = json_strdup(tmpctx, buffer, t);
		const u8 *scb_arr = tal_hexdata(cmd, token, strlen(token));
		size_t scblen = tal_count(scb_arr);
		struct shachain chain;
		struct basepoints basepoints;
		struct pubkey _localfundingpubkey;
		enum side opener = LOCAL;
		u16 remote_to_self_delay = 0;

		scb_chan = fromwire_modern_scb_chan(cmd, &scb_arr, &scblen);

		if (scb_chan == NULL) {
			log_broken(cmd->ld->log, "SCB is invalid!");
			continue;
		}

		if (scb_chan->tlvs != NULL) {
			if (scb_chan->tlvs->shachain == NULL) {
				shachain_init(&chain);
			} else {
				chain = *scb_chan->tlvs->shachain;
			}

			if (scb_chan->tlvs->basepoints == NULL) {
				get_channel_basepoints(cmd->ld,
				&scb_chan->node_id,
				scb_chan->id,
				&basepoints,
				&_localfundingpubkey);
			} else {
				basepoints = *scb_chan->tlvs->basepoints;
			}

			if (scb_chan->tlvs->opener != NULL)
				opener = *scb_chan->tlvs->opener;

			if (scb_chan->tlvs->remote_to_self_delay != NULL)
				remote_to_self_delay = *scb_chan->tlvs->remote_to_self_delay;
		} else {
			shachain_init(&chain);
			get_channel_basepoints(cmd->ld,
			&scb_chan->node_id,
			scb_chan->id,
			&basepoints,
			&_localfundingpubkey);
		}

		struct lightningd *ld = cmd->ld;
		struct channel *channel= stub_chan(cmd,
						   scb_chan->id,
						   scb_chan->node_id,
						   scb_chan->cid,
						   scb_chan->funding,
						   scb_chan->addr,
						   scb_chan->funding_sats,
						   scb_chan->type,
						   chain,
						   basepoints,
						   opener,
						   remote_to_self_delay);

		/* Returns NULL only when channel already exists, so we skip over it. */
		if (channel == NULL)
			continue;

		/* Now we put this in the database. */
		wallet_channel_insert(ld->wallet, channel);

		/* Watch the Funding */
		channel_watch_funding(ld, channel);

		json_add_channel_id(response, NULL, &scb_chan->cid);
	}

	/* This will try to reconnect to the peers and start
	* initiating the process */
	setup_peers(cmd->ld);

	json_array_end(response);

	return command_success(cmd, response);
}

static const struct json_command fundchannel_start_command = {
    "fundchannel_start",
    json_fundchannel_start,
};
AUTODATA(json_command, &fundchannel_start_command);

static const struct json_command fundchannel_cancel_command = {
    "fundchannel_cancel",
    json_fundchannel_cancel,
};
AUTODATA(json_command, &fundchannel_cancel_command);

static const struct json_command fundchannel_complete_command = {
    "fundchannel_complete",
    json_fundchannel_complete,
};
AUTODATA(json_command, &fundchannel_complete_command);

static const struct json_command json_commitchan_command = {
        "recoverchannel",
        json_recoverchannel,
};
AUTODATA(json_command, &json_commitchan_command);
