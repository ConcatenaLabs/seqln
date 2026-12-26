#ifndef LIGHTNING_LIGHTNINGD_ONCHAIN_PRESIGN_H
#define LIGHTNING_LIGHTNINGD_ONCHAIN_PRESIGN_H
#include "config.h"
#include <ccan/tal/tal.h>
#include <ccan/typesafe_cb/typesafe_cb.h>
#include <stdbool.h>

/* Specula keyless watchtower (Phase E, seam #1): the master-fd pre-sign
 * orchestrator for the CURRENT-state HONEST force-close defenses (CLASS-B
 * sweeps).
 *
 * The BREACH (justice) set is already pre-signed by channeld at the channel fd
 * at revoke_and_ack (Phase B).  But the current-state honest-close sweeps that
 * need the MASTER hsm fd -- to_local-delayed, remote_htlc_to_us, HTLC-timeout
 * (offered HTLCs) and HTLC-success (received HTLCs, once the preimage is known)
 * -- cannot be signed there: hsmd_sign_any_local_htlc_tx(146) and friends are
 * master-client ops (dbid 0, keyless-forwarded to the device).  This module
 * drives the device via the master hsm client at each commitment advance (and
 * each HTLC fulfill for success) and writes the results into the store sweeps/
 * dir so speculad can broadcast them while the device is offline.
 *
 * SEAM #1 CLOSED (Phase E2): channeld now threads the LOCAL per_commitment_point
 * + per-HTLC 2nd-stage metadata up in WIRE_CHANNELD_GOT_COMMITSIG (the
 * got_commitsig_htlc_info subtype, aligned 1:1 with channel->last_htlc_sigs),
 * so keyless lightningd can derive the LOCAL commitment keyset and master-sign
 * the honest-close sweeps here.  IMPLEMENTED: kind 3 (to_local-delayed) + kind 4
 * (offered HTLC-timeout, 2-of-2 with the stored remote_htlc_sig) at commitment
 * advance, and kind 5 (received HTLC-success, 2-of-2 + preimage) at fulfill.
 *
 * SEAM #2 CLOSED (Phase F): channeld now threads the REMOTE per_commitment_point
 * up in WIRE_CHANNELD_SENDING_COMMITSIG (alongside the penalty_base, which already
 * carries the remote-commitment txid + per-HTLC outpoints/amounts/cltv/offered
 * flags), so keyless lightningd can derive the REMOTE keyset and master-sign the
 * remote_htlc_to_us sweeps of OUR HTLC outputs on the PEER commitment.  IMPLEMENTED:
 * kind 6 offered-by-us (timeout, no preimage) at commitment advance, and kind 6
 * received-by-us (preimage) at fulfill.  These defend a PEER honest force-close
 * while the device is offline, completing the honest-close taxonomy.
 */

struct bitcoin_signature;
struct bitcoin_tx;
struct channel;
struct fee_states;
struct htlc_in;
struct preimage;
struct pubkey;
struct penalty_base;
struct got_commitsig_htlc_info;
struct watchtower_blob;

/* Stash the local commitment's keyset ingredients on @channel for later
 * fulfill-time (kind-5) HTLC-success sweep rebuilding. */
void onchain_presign_stash_local(struct channel *channel,
				 u64 commit_num,
				 const struct pubkey *local_per_commit,
				 const struct got_commitsig_htlc_info *htlc_infos);

/* Pre-sign the current-state CLASS-B honest sweeps (kind 3 to_local-delayed +
 * kind 4 offered-HTLC-timeout) asynchronously for local commitment @commit_num
 * (@commit_tx, @htlc_sigs, @fee_states, @local_per_commit, @htlc_infos) before
 * committing the advance to DB.  Cancelled cleanly if @ctx is freed. */
#define onchain_presign_current_sweeps_async(ctx, channel, commit_num,	\
					     commit_tx, htlc_sigs,	\
					     fee_states,		\
					     local_per_commit,		\
					     htlc_infos, cb, cb_arg)	\
	onchain_presign_current_sweeps_async_(				\
		(ctx), (channel), (commit_num), (commit_tx),		\
		(htlc_sigs), (fee_states), (local_per_commit),		\
		(htlc_infos),						\
		typesafe_cb_preargs(void, void *, (cb), (cb_arg),	\
				    struct watchtower_blob **),		\
		(cb_arg))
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
	void *cb_arg);

/* Pre-sign + store the HTLC-success sweep (kind 5) asynchronously for a
 * just-fulfilled incoming HTLC, using @preimage + the stashed local keyset.
 * Invokes @cb(true) iff it is safe to release @preimage.  Cancelled cleanly
 * if @ctx or @hin is freed before completion. */
#define onchain_presign_htlc_success_async(ctx, channel, hin, preimage,	\
					   cb, cb_arg)			\
	onchain_presign_htlc_success_async_(				\
		(ctx), (channel), (hin), (preimage),			\
		typesafe_cb_preargs(void, void *, (cb), (cb_arg),	\
				    bool),				\
		(cb_arg))
void onchain_presign_htlc_success_async_(
	const tal_t *ctx,
	struct channel *channel,
	struct htlc_in *hin,
	const struct preimage *preimage,
	void (*cb)(bool ok, void *cb_arg),
	void *cb_arg);

/* Phase F (kind 6): pre-sign the remote_htlc_to_us sweeps asynchronously for
 * OUR HTLC outputs on the CURRENT peer commitment described by @pbase.
 * Merges kind 6 into the sweeps/ store WITHOUT clobbering kinds 3/4/5, then
 * invokes @cb(@cb_arg).  Cancelled cleanly if @ctx is freed before completion. */
#define onchain_presign_remote_htlc_sweeps_async(ctx, channel,		\
						 remote_per_commit,	\
						 pbase, fee_states,	\
						 cb, cb_arg)		\
	onchain_presign_remote_htlc_sweeps_async_(			\
		(ctx), (channel), (remote_per_commit), (pbase),		\
		(fee_states),						\
		typesafe_cb(void, void *, (cb), (cb_arg)),		\
		(cb_arg))
void onchain_presign_remote_htlc_sweeps_async_(
	const tal_t *ctx,
	struct channel *channel,
	const struct pubkey *remote_per_commit,
	const struct penalty_base *pbase,
	const struct fee_states *fee_states,
	void (*cb)(void *cb_arg),
	void *cb_arg);

/* True if @channel has an in-flight or queued presign operation. */
bool onchain_presign_has_pending(const struct channel *channel);

/* Invoke @cb(@cb_arg) once all currently queued presign operations on
 * @channel have completed (or immediately if none are pending).
 * Cancelled cleanly if @ctx is freed first. */
#define onchain_presign_when_idle(ctx, channel, cb, cb_arg)		\
	onchain_presign_when_idle_((ctx), (channel),			\
				   typesafe_cb(void, void *,		\
					       (cb), (cb_arg)),		\
				   (cb_arg))
void onchain_presign_when_idle_(const tal_t *ctx,
				struct channel *channel,
				void (*cb)(void *cb_arg),
				void *cb_arg);

#endif /* LIGHTNING_LIGHTNINGD_ONCHAIN_PRESIGN_H */
