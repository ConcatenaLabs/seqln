#include "config.h"
#include <ccan/err/err.h>
#include <ccan/fdpass/fdpass.h>
#include <ccan/list/list.h>
#include <ccan/tal/str/str.h>
#include <common/bolt12_id.h>
#include <common/daemon_conn.h>
#include <common/errcode.h>
#include <common/hsm_capable.h>
#include <common/hsm_secret.h>
#include <common/hsm_version.h>
#include <common/json_command.h>
#include <common/memleak.h>
#include <common/timeout.h>
#include <db/exec.h>
#include <errno.h>
#include <hsmd/hsmd_wiregen.h>
#include <hsmd/permissions.h>
#include <lightningd/hsm_control.h>
#include <lightningd/jsonrpc.h>
#include <lightningd/lightningd.h>
#include <lightningd/subd.h>
#include <wally_bip32.h>
#include <wire/wire_sync.h>

struct hsm_req {
	/* Keep list first so memleak pointer scanning finds the base struct. */
	struct list_node list;
	int req_type;
	void (*cb)(const u8 *reply, void *cb_arg);
	void *cb_arg;
	void *disabler;
};

struct hsm_async {
	struct lightningd *ld;
	struct daemon_conn *dc;
	struct list_head reqs;
	bool shutting_down;
	bool eof_logged;
	struct ext_key bip32_base_shadow;
	struct ext_key *bip86_base_shadow;
};

static void ignore_hsm_reply(const u8 *msg UNUSED, void *arg UNUSED)
{
}

static void disable_hsm_req(void *disabler UNUSED, struct hsm_req *hr)
{
	hr->cb = ignore_hsm_reply;
	hr->cb_arg = NULL;
	hr->disabler = NULL;
}

static void destroy_hsm_req(struct hsm_req *hr)
{
	list_del(&hr->list);
	if (hr->disabler) {
		tal_del_destructor2(hr->disabler, disable_hsm_req, hr);
		hr->disabler = tal_free(hr->disabler);
	}
}

static struct io_plan *hsm_async_recv(struct io_conn *conn,
				      const u8 *msg,
				      struct lightningd *ld)
{
	struct hsm_async *ha = ld->hsm_async;
	struct hsm_req *hr;
	void (*cb)(const u8 *reply, void *cb_arg);
	void *cb_arg;

	hr = list_top(&ha->reqs, struct hsm_req, list);
	if (!hr)
		fatal("Unexpected async HSM reply %s with no request queued",
		      hsmd_wire_name(fromwire_peektype(msg)));

	cb = hr->cb;
	cb_arg = hr->cb_arg;
	tal_free(hr);

	db_begin_transaction(ld->wallet->db);
	cb(msg, cb_arg);
	db_commit_transaction(ld->wallet->db);

	if (!ld->hsm_async || !ld->hsm_async->dc)
		return io_close(conn);
	return daemon_conn_read_next(conn, ld->hsm_async->dc);
}

void hsm_async_log_eof(struct lightningd *ld)
{
	struct hsm_async *ha = ld->hsm_async;
	struct hsm_req *hr;

	if (!ha || ha->shutting_down || ha->eof_logged)
		return;
	hr = list_top(&ha->reqs, struct hsm_req, list);
	if (!hr)
		return;
	ha->eof_logged = true;
	log_broken(ld->log, "EOF reading from HSM after %s",
		   hsmd_wire_name(hr->req_type));
}

static void hsm_async_died_timeout(struct lightningd *ld)
{
	struct hsm_async *ha = ld->hsm_async;
	struct hsm_req *hr = ha ? list_top(&ha->reqs, struct hsm_req, list) : NULL;

	if (hr)
		fatal("EOF reading from HSM after %s",
		      hsmd_wire_name(hr->req_type));
	fatal("Async HSM connection closed unexpectedly");
}

static void hsm_async_dc_destroyed(struct daemon_conn *dc UNUSED,
				   struct hsm_async *ha)
{
	struct lightningd *ld = ha->ld;

	ha->dc = NULL;
	if (ha->shutting_down || ld->state == LD_STATE_SHUTDOWN
	    || ld->try_reexec)
		return;

	hsm_async_log_eof(ld);
	if (!ha->eof_logged)
		log_broken(ld->log, "Async HSM connection closed unexpectedly");
	/* Yield briefly so ld->hsm can read WIRE_STATUS_FAIL and exit with
	 * hsmd's status if hsmd itself terminated. */
	if (ld->timers)
		notleak(new_reltimer(ld->timers, ha, time_from_msec(100),
				     hsm_async_died_timeout, ld));
	else
		hsm_async_died_timeout(ld);
}

static void destroy_hsm_async(struct hsm_async *ha)
{
	ha->shutting_down = true;
}

static void hsm_async_init(struct lightningd *ld,
			   const struct ext_key *bip32_base)
{
	int fd;
	struct hsm_async *ha = tal(ld, struct hsm_async);

	ha->ld = ld;
	ha->shutting_down = false;
	ha->eof_logged = false;
	ha->bip32_base_shadow = *bip32_base;
	ha->bip86_base_shadow = tal_dup_or_null(ha, struct ext_key,
						ld->bip86_base);
	list_head_init(&ha->reqs);
	tal_add_destructor(ha, destroy_hsm_async);

	fd = hsm_get_global_fd(ld,
			       HSM_PERM_MASTER
			       | HSM_PERM_SIGN_GOSSIP
			       | HSM_PERM_ECDH);
	ha->dc = daemon_conn_new(ha, fd, hsm_async_recv, NULL, ld);
	tal_add_destructor2(ha->dc, hsm_async_dc_destroyed, ha);
	ld->hsm_async = ha;
}

void hsm_async_shutdown(struct lightningd *ld)
{
	ld->hsm_async = tal_free(ld->hsm_async);
}

void hsm_req_(const tal_t *ctx,
	      struct lightningd *ld,
	      const u8 *msg TAKES,
	      void (*cb)(const u8 *reply, void *cb_arg),
	      void *cb_arg)
{
	struct hsm_async *ha = ld->hsm_async;
	struct hsm_req *hr;

	assert(ha != NULL);
	hr = tal(ha, struct hsm_req);
	hr->req_type = fromwire_peektype(msg);
	hr->cb = cb;
	hr->cb_arg = cb_arg;
	if (ctx) {
		hr->disabler = notleak(tal(ctx, char));
		tal_add_destructor2(hr->disabler, disable_hsm_req, hr);
	} else {
		hr->disabler = NULL;
	}

	list_add_tail(&ha->reqs, &hr->list);
	tal_add_destructor(hr, destroy_hsm_req);

	if (ha->dc)
		daemon_conn_send(ha->dc, msg);
	else
		tal_free_if_taken(msg);
}

static int hsm_get_fd(struct lightningd *ld,
		      const struct node_id *id,
		      u64 dbid,
		      u64 permissions)
{
	const u8 *msg;

	msg = towire_hsmd_client_hsmfd(NULL, id, dbid, permissions);
	msg = hsm_sync_req(tmpctx, ld, take(msg));
	if (!fromwire_hsmd_client_hsmfd_reply(msg))
		fatal("Bad reply from HSM: %s", tal_hex(tmpctx, msg));

	return fdpass_recv(ld->hsm_fd);
}

int hsm_get_client_fd(struct lightningd *ld,
		      const struct node_id *id,
		      u64 dbid,
		      u64 permissions)
{
	assert(dbid);

	return hsm_get_fd(ld, id, dbid, permissions);
}

int hsm_get_global_fd(struct lightningd *ld, u64 permissions)
{
	int fd = hsm_get_fd(ld, &ld->our_nodeid, 0, permissions);

	if (fd < 0)
		fatal("Could not read fd from HSM: %s", strerror(errno));
	return fd;
}

static unsigned int hsm_msg(struct subd *hsmd,
			    const u8 *msg, const int *fds UNUSED)
{
	/* We only expect one thing from the HSM that's not a STATUS message */
	struct node_id client_id;
	u8 *bad_msg;
	char *desc;

	if (!fromwire_hsmstatus_client_bad_request(tmpctx, msg, &client_id,
						   &desc, &bad_msg))
		fatal("Bad status message from hsmd: %s", tal_hex(tmpctx, msg));

	/* This should, of course, never happen. */
	log_broken(hsmd->log, "client %s %s (request %s)",
		   fmt_node_id(tmpctx, &client_id),
		   desc, tal_hex(tmpctx, bad_msg));
	return 0;
}

/* Is this capability supported by the HSM? (So far, always a message
 * number) */
bool hsm_capable(struct lightningd *ld, u32 msgtype)
{
	return hsm_is_capable(ld->hsm_capabilities, msgtype);
}

struct ext_key *hsm_init(struct lightningd *ld)
{
	u8 *msg;
	int fds[2];
	struct ext_key *bip32_base;
	u32 hsm_version;
	struct pubkey unused;

	/* We actually send requests synchronously: only status is async. */
	if (socketpair(AF_LOCAL, SOCK_STREAM, 0, fds) != 0)
		err(EXITCODE_HSM_GENERIC_ERROR, "Could not create hsm socketpair");

	ld->hsm = new_global_subd(ld, "lightning_hsmd",
				  hsmd_wire_name,
				  hsm_msg,
				  take(&fds[1]), NULL);
	if (!ld->hsm)
		err(EXITCODE_HSM_GENERIC_ERROR, "Could not subd hsm");

	ld->hsm_fd = fds[0];

	if (ld->developer) {
		struct tlv_hsmd_dev_preinit_tlvs *tlv;

		tlv = tlv_hsmd_dev_preinit_tlvs_new(tmpctx);
		tlv->fail_preapprove = tal_dup(tlv, bool,
					       &ld->dev_hsmd_fail_preapprove);
		tlv->no_preapprove_check = tal_dup(tlv, bool,
						   &ld->dev_hsmd_no_preapprove_check);
		tlv->warn_on_overgrind = tal_dup(tlv, bool,
						 &ld->dev_hsmd_warn_on_overgrind);

		msg = towire_hsmd_dev_preinit(tmpctx, tlv);
		if (!wire_sync_write(ld->hsm_fd, msg))
		    err(EXITCODE_HSM_GENERIC_ERROR, "Writing preinit msg to hsm");
	}

	/* Create TLV for passphrase if needed */
	struct tlv_hsmd_init_tlvs *tlv = NULL;
	if (ld->hsm_passphrase) {
		tlv = tlv_hsmd_init_tlvs_new(tmpctx);
		tlv->hsm_passphrase = tal_strdup(tlv, ld->hsm_passphrase);
	}

	if (!wire_sync_write(ld->hsm_fd, towire_hsmd_init(tmpctx,
							  &chainparams->bip32_key_version,
							  chainparams,
							  NULL,
							  ld->dev_force_privkey,
							  ld->dev_force_bip32_seed,
							  ld->dev_force_channel_secrets,
							  ld->dev_force_channel_secrets_shaseed,
							  HSM_MIN_VERSION,
							  HSM_MAX_VERSION,
							  tlv)))
		err(EXITCODE_HSM_GENERIC_ERROR, "Writing init msg to hsm");

	bip32_base = tal(ld, struct ext_key);
	msg = wire_sync_read(tmpctx, ld->hsm_fd);

	/* Check for init reply failure first */
	u32 error_code;
	char *error_message;
	if (fromwire_hsmd_init_reply_failure(tmpctx, msg, &error_code, &error_message)) {
		/* HSM initialization failed: tell user the error (particularly to give feedback if it's a bad passphrase! */
		errx(error_code, "HSM initialization failed: %s", error_message);
	}

	/* Check for successful init reply */
	struct tlv_hsmd_init_reply_v4_tlvs *tlvs;
	if (fromwire_hsmd_init_reply_v4(ld, msg,
					&hsm_version,
					&ld->hsm_capabilities,
					&ld->our_nodeid, bip32_base,
					&unused, &tlvs)) {
		/* nothing to do. */
	} else {
		/* Unknown message type */
		errx(EXITCODE_HSM_GENERIC_ERROR, "HSM sent unknown message type");
	}

	if (!pubkey_from_node_id(&ld->our_pubkey, &ld->our_nodeid))
		errx(EXITCODE_HSM_GENERIC_ERROR, "HSM gave invalid node id %s",
		     fmt_node_id(tmpctx, &ld->our_nodeid));

	if (hsm_version < HSM_MIN_VERSION)
		errx(EXITCODE_HSM_GENERIC_ERROR,
		     "HSM version %u below minimum %u",
		     hsm_version, HSM_MIN_VERSION);
	if (hsm_version > HSM_MAX_VERSION)
		errx(EXITCODE_HSM_GENERIC_ERROR,
		     "HSM version %u above maximum %u",
		     hsm_version, HSM_MAX_VERSION);

	/* Debugging help */
	for (size_t i = 0; i < tal_count(ld->hsm_capabilities); i++) {
		log_debug(ld->hsm->log, "capability +%s",
			  hsmd_wire_name(ld->hsm_capabilities[i]));
	}

	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_ANCHORS_ZERO_FEE_HTLC_TX)
	    && !hsm_capable(ld, WIRE_HSMD_SIGN_ANCHORSPEND)) {
		fatal("anchors needs HSM capable of signing anchors!");
	}

	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SPLICE)
	    && !hsm_capable(ld, WIRE_HSMD_SIGN_SPLICE_TX)) {
		fatal("splicing needs HSM capable of signing splices!");
	}

	/* SEQUENTIA: a signing device that cannot sign the taproot-covenant
	 * channel type's spends keeps the node on the other types. */
	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SEQ_TAPROOT_COVENANT)
	    && !(hsm_capable(ld, WIRE_HSMD_SIGN_TCOV_DELAYED_TO_US)
		 && hsm_capable(ld, WIRE_HSMD_SIGN_TCOV_LOCAL_HTLC)
		 && hsm_capable(ld, WIRE_HSMD_SIGN_TCOV_REMOTE_HTLC_TO_US)
		 && hsm_capable(ld, WIRE_HSMD_SIGN_TCOV_PENALTY))) {
		log_unusual(ld->log, "The signer cannot sign taproot-covenant"
			    " channel spends: not offering that channel type");
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_TAPROOT_COVENANT)));
	}

	/* SEQUENTIA: the symmetric type needs a signer that signs its kickoff,
	 * its states and its HTLC claims. */
	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SEQ_SYMMETRIC)
	    && !(hsm_capable(ld, WIRE_HSMD_SIGN_SYM_KICKOFF)
		 && hsm_capable(ld, WIRE_HSMD_SIGN_SYM_STATE)
		 && hsm_capable(ld, WIRE_HSMD_SIGN_SYM_HTLC))) {
		log_unusual(ld->log, "The signer cannot sign symmetric channel"
			    " states: not offering that channel type");
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_SYMMETRIC)));
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_SYMMETRIC_FACTORY)));
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_SYMMETRIC_LANES)));
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_SYMMETRIC_CLOCK)));
	}
	/* SEQUENTIA: a settle-clock channel's states are signed over its clock,
	 * and the signer checks its funding first (lightningd/sym_clock.h). */
	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SEQ_SYMMETRIC_CLOCK)
	    && !(hsm_capable(ld, WIRE_HSMD_SIGN_SYM_CLOCK_STATE)
		 && hsm_capable(ld, WIRE_HSMD_CHECK_SYM_CLOCK_FUNDING))) {
		log_unusual(ld->log, "The signer cannot sign settle-clock"
			    " channel states: not offering the settle clock");
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_SYMMETRIC_CLOCK)));
	}
	/* SEQUENTIA: a lanes channel's states name their assets
	 * (common/sym_lanes.h), which only hsmd_sign_sym_lanes_state signs; its
	 * close spends every lane (hsmd_sign_mutual_close_lanes_tx); a swap
	 * goes to the signer first (hsmd_approve_sym_swap); and the signer
	 * checks every lane against the funding transaction
	 * (hsmd_check_sym_lanes_funding). */
	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SEQ_SYMMETRIC_LANES)
	    && !(hsm_capable(ld, WIRE_HSMD_SIGN_SYM_LANES_STATE)
		 && hsm_capable(ld, WIRE_HSMD_SIGN_MUTUAL_CLOSE_LANES_TX)
		 && hsm_capable(ld, WIRE_HSMD_APPROVE_SYM_SWAP)
		 && hsm_capable(ld, WIRE_HSMD_CHECK_SYM_LANES_FUNDING))) {
		log_unusual(ld->log, "The signer cannot sign the states of a"
			    " channel of several assets: not offering that"
			    " channel type");
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_SYMMETRIC_LANES)));
	}

	/* SEQUENTIA: credit channels need that channel type, and a signer
	 * that learns the notes it holds (hsmd_credit_note): a device that
	 * did not could sign away a credit it was owed.  Issuing them as a
	 * provider also needs one that signs notes and its credit outputs. */
	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SEQ_CREDIT)
	    && (!feature_offered(ld->our_features->bits[INIT_FEATURE],
				 OPT_SEQ_TAPROOT_COVENANT)
		|| !hsm_capable(ld, WIRE_HSMD_CREDIT_NOTE))) {
		log_unusual(ld->log, "The signer cannot hold credit notes:"
			    " not offering credit channels");
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_CREDIT)));
	}
	ld->credit_issuer
		= feature_offered(ld->our_features->bits[INIT_FEATURE],
				  OPT_SEQ_CREDIT)
		&& hsm_capable(ld, WIRE_HSMD_SIGN_CREDIT_NOTE)
		&& hsm_capable(ld, WIRE_HSMD_SIGN_TCOV_PAYMENT_TO_US);

	/* SEQUENTIA: point locks need that channel type, and a signer that
	 * says it can sign for channels carrying them (a device signer that
	 * rebuilds each commitment must build their SUCCESS leaves). */
	if (feature_offered(ld->our_features->bits[INIT_FEATURE],
			    OPT_SEQ_POINT_LOCKS)
	    && (!feature_offered(ld->our_features->bits[INIT_FEATURE],
				 OPT_SEQ_TAPROOT_COVENANT)
		|| !hsm_capable(ld, WIRE_HSMD_TCOV_HTLC_LOCKS))) {
		log_unusual(ld->log, "The signer cannot sign for point-locked"
			    " HTLCs: not offering point locks");
		feature_set_sub(ld->our_features,
				feature_set_for_feature(tmpctx,
							OPTIONAL_FEATURE(OPT_SEQ_POINT_LOCKS)));
	}

	/* Check if we have a mnemonic-based HSM secret from TLV */
	if (tlvs->bip86_base) {
		ld->bip86_base = tal_steal(ld, tlvs->bip86_base);
		log_info(ld->log, "Using BIP86 for new addresses, BIP32 for channels (mnemonic HSM secret)");
	} else {
		/* Legacy HSM secret - don't attempt BIP86 derivation */
		log_info(ld->log, "Using BIP32 derivation for all operations (legacy HSM secret)");
		ld->bip86_base = NULL;
	}

	/* Free the TLV structure to prevent memory leak */
	if (tlvs)
		tal_free(tlvs);

	/* This is equivalent to makesecret("bolt12-invoice-base") */
	msg = towire_hsmd_derive_secret(NULL, tal_dup_arr(tmpctx, u8,
							  (const u8 *)BOLT12_ID_BASE_STRING,
							  strlen(BOLT12_ID_BASE_STRING), 0));
	if (!wire_sync_write(ld->hsm_fd, take(msg)))
		err(EXITCODE_HSM_GENERIC_ERROR, "Writing derive_secret msg to hsm");

	msg = wire_sync_read(tmpctx, ld->hsm_fd);
	if (!fromwire_hsmd_derive_secret_reply(msg, &ld->invoicesecret_base))
		err(EXITCODE_HSM_GENERIC_ERROR, "Bad derive_secret_reply");

	/* This is equivalent to makesecret("node-alias-base") */
	msg = towire_hsmd_derive_secret(NULL, tal_dup_arr(tmpctx, u8,
							  (const u8 *)NODE_ALIAS_BASE_STRING,
							  strlen(NODE_ALIAS_BASE_STRING), 0));
	if (!wire_sync_write(ld->hsm_fd, take(msg)))
		err(EXITCODE_HSM_GENERIC_ERROR, "Writing derive_secret msg to hsm");

	msg = wire_sync_read(tmpctx, ld->hsm_fd);
	if (!fromwire_hsmd_derive_secret_reply(msg, &ld->nodealias_base))
		err(EXITCODE_HSM_GENERIC_ERROR, "Bad derive_secret_reply");

	hsm_async_init(ld, bip32_base);

	return bip32_base;
}

static bool hsm_skip_sync_pubkey_check(const struct lightningd *ld)
{
	const char *alt_hsmd;

	if (!ld->hsm_async)
		return false;

	alt_hsmd = strmap_get(&ld->alt_subdaemons, "hsmd");

	/* hsmd_proxy holds no secret (it derives from the same INIT_REPLY_V4
	 * public base keys lightningd already holds), and its single-threaded
	 * loop may be waiting on a slow or offline remote signer. */
	return alt_hsmd && strends(alt_hsmd, "hsmd_proxy");
}

/*~ There was a nasty LND bug report where the user issued an address which it
 * couldn't spend, presumably due to a bitflip.  We check every address using our
 * hsm, to be sure it's valid.  Expensive, but not as expensive as losing BTC! */
void bip32_pubkey(struct lightningd *ld, struct pubkey *pubkey, u32 index)
{
	const uint32_t flags = BIP32_FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH;
	struct ext_key ext;

	if (index >= BIP32_INITIAL_HARDENED_CHILD)
		fatal("Can't derive key %u (too large!)", index);

	if (bip32_key_from_parent(ld->bip32_base, index, flags, &ext) != WALLY_OK)
		fatal("Can't derive key %u", index);

	if (!secp256k1_ec_pubkey_parse(secp256k1_ctx, &pubkey->pubkey,
				       ext.pub_key, sizeof(ext.pub_key)))
		fatal("Can't parse derived key %u", index);

	if (hsm_skip_sync_pubkey_check(ld)) {
		struct ext_key verify_ext;
		struct pubkey verify_pub;

		if (bip32_key_from_parent(&ld->hsm_async->bip32_base_shadow,
					  index, flags, &verify_ext) != WALLY_OK
		    || !secp256k1_ec_pubkey_parse(secp256k1_ctx,
						  &verify_pub.pubkey,
						  verify_ext.pub_key,
						  sizeof(verify_ext.pub_key))
		    || !pubkey_eq(pubkey, &verify_pub))
			fatal("Key derivation verification failed for %u", index);
		return;
	}

	/* Don't assume hsmd supports it! */
	if (hsm_capable(ld, WIRE_HSMD_CHECK_PUBKEY)) {
		bool ok;
		const u8 *msg = towire_hsmd_check_pubkey(NULL, index, pubkey);
		msg = hsm_sync_req(tmpctx, ld, take(msg));
		if (!fromwire_hsmd_check_pubkey_reply(msg, &ok))
			fatal("Invalid check_pubkey_reply from hsm");

		if (!ok)
			fatal("HSM said key derivation of %u != %s",
			      index, fmt_pubkey(tmpctx, pubkey));
	}
}

/* Derive BIP86 public key from the base key */
void bip86_pubkey(struct lightningd *ld, struct pubkey *pubkey, u32 index)
{
	const uint32_t flags = BIP32_FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH;
	struct ext_key ext;
	u32 path[2];

	if (index >= BIP32_INITIAL_HARDENED_CHILD)
		fatal("Can't derive key %u (too large!)", index);

	/* BIP86 path: m/86'/0'/0'/0/index */
	path[0] = 0; /* change (0 for receive) */
	path[1] = index; /* address_index */

	assert(ld->bip86_base != NULL);

	if (bip32_key_from_parent_path(ld->bip86_base, path, 2, flags, &ext) != WALLY_OK)
		fatal("Can't derive key %u", index);

	if (!secp256k1_ec_pubkey_parse(secp256k1_ctx, &pubkey->pubkey,
				       ext.pub_key, sizeof(ext.pub_key)))
		fatal("Can't parse derived key %u", index);

	if (hsm_skip_sync_pubkey_check(ld)
	    && ld->hsm_async->bip86_base_shadow != NULL) {
		struct ext_key verify_ext;
		struct pubkey verify_pub;

		if (bip32_key_from_parent_path(ld->hsm_async->bip86_base_shadow,
					       path, 2, flags,
					       &verify_ext) != WALLY_OK
		    || !secp256k1_ec_pubkey_parse(secp256k1_ctx,
						  &verify_pub.pubkey,
						  verify_ext.pub_key,
						  sizeof(verify_ext.pub_key))
		    || !pubkey_eq(pubkey, &verify_pub))
			fatal("BIP86 key derivation verification failed for %u",
			      index);
		return;
	}

	/* Don't assume hsmd supports it! */
	if (hsm_capable(ld, WIRE_HSMD_CHECK_BIP86_PUBKEY)) {
		bool ok;
		const u8 *msg = towire_hsmd_check_bip86_pubkey(NULL, index, pubkey);
		msg = hsm_sync_req(tmpctx, ld, take(msg));
		if (!fromwire_hsmd_check_bip86_pubkey_reply(msg, &ok))
			fatal("Invalid check_bip86_pubkey_reply from hsm");

		if (!ok)
			fatal("HSM said BIP86 key derivation of %u != %s",
			      index, fmt_pubkey(tmpctx, pubkey));
	}
}

const u8 *hsm_sync_req(const tal_t *ctx, struct lightningd *ld, const u8 *msg)
{
	int type = fromwire_peektype(msg);
	if (!wire_sync_write(ld->hsm_fd, msg))
		fatal("Writing %s hsm", hsmd_wire_name(type));
	msg = wire_sync_read(ctx, ld->hsm_fd);
	if (!msg)
		fatal("EOF reading from HSM after %s",
		      hsmd_wire_name(type));
	return msg;
}

static void makesecret_done(const u8 *msg, struct command *cmd)
{
	struct json_stream *response;
	struct secret secret;

	if (!fromwire_hsmd_derive_secret_reply(msg, &secret)) {
		was_pending(command_fail(cmd, LIGHTNINGD,
					 "Bad reply from HSM: %s",
					 tal_hex(tmpctx, msg)));
		return;
	}

	response = json_stream_success(cmd);
	json_add_secret(response, "secret", &secret);
	was_pending(command_success(cmd, response));
}

static struct command_result *json_makesecret(struct command *cmd,
					   const char *buffer,
					   const jsmntok_t *obj UNNEEDED,
					   const jsmntok_t *params)
{
	u8 *data;
	const char *strdata;

	if (!param_check(cmd, buffer, params,
			 p_opt("hex", param_bin_from_hex, &data),
			 p_opt("string", param_string, &strdata),
			 NULL))
		return command_param_failed();

	if (strdata) {
		if (data)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot have both hex and string");
		data = tal_dup_arr(cmd, u8, (u8 *)strdata, strlen(strdata), 0);
	} else {
		if (!data)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Must have either hex or string");
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	hsm_req(cmd, cmd->ld, take(towire_hsmd_derive_secret(NULL, data)),
		makesecret_done, cmd);
	return command_still_pending(cmd);
}

static const struct json_command makesecret_command = {
	"makesecret",
	&json_makesecret,
};
AUTODATA(json_command, &makesecret_command);
