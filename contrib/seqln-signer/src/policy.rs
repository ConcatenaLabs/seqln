//! The M4 validating-signer policy (I/O-free, WASM-ready).
//!
//! Today's signer (M2b) signs any well-formed commitment request — it mirrors
//! libhsmd's `validate_commitment_tx` STUB (`hsmd/libhsmd.c:1898`). That means a
//! malicious HOSTED lightningd could hand the device a commitment transaction
//! whose outputs pay the channel's funds to an ATTACKER script, and the device
//! would sign it. This module makes the device a TRUE validating signer: before
//! it signs a commitment, it reconstructs — from the channel state it tracks and
//! the per-commitment point in the request — every scriptPubKey a legitimate
//! commitment may contain, and REFUSES to sign if any output pays somewhere else
//! or if value is created.
//!
//! Everything here is pure (no sockets/files/process), reusing only the crypto
//! kernel, so it drops into the same `wasm32` device build as `kernel.rs`.
//!
//! ## What is validated (enforce mode)
//!
//! For `WIRE_HSMD_SIGN_REMOTE_COMMITMENT_TX` (the peer's commitment, the pure-LN
//! fundee's theft vector) and `WIRE_HSMD_VALIDATE_COMMITMENT_TX` (our own local
//! commitment — both carry the HTLC set), FULL output validation:
//!
//!  * the single input spends the tracked funding outpoint;
//!  * the HTLCs the request lists are ones a channel can carry
//!    ([`check_listed_htlcs`]), and one listed with no output is dust there;
//!  * every non-fee output pays to one of the EXPECTED scripts, each rebuilt from
//!    the channel keys + the request's per-commitment point:
//!      - `to_local`  = P2WSH of the revocable-delayed script (the correct
//!                      revocation + delayed keys, correct `to_self_delay`),
//!      - `to_remote` = P2WPKH of the correct remote payment key (or the anchored
//!                      P2WSH variant),
//!      - each HTLC   = P2WSH of the offered/received HTLC script for a payment
//!                      hash the request lists,
//!      - anchors     = P2WSH of the anchor script for each funding key;
//!  * VALUE CONSERVATION: sum(output values) <= funding amount (the shortfall is
//!    the miner fee; no value may be created).
//!  * every output value is explicit (transparent-by-default channels; a blinded
//!    commitment output is rejected as anomalous).
//!
//! A validated commitment also yields what it pays this side ([`Split`]),
//! which the dispatcher records and [`validate_mutual_close`] holds a close to.
//! Its number is the one its transaction carries ([`bound_commitment_number`]),
//! never the request's alone.
//!
//! For `WIRE_HSMD_SIGN_COMMITMENT_TX` (our own commitment, msg 5: the
//! signature that lets the host broadcast it) the request carries no HTLC
//! data, so its outputs cannot be rebuilt. The device signs instead only a
//! transaction it has already validated in full: one whose txid is among the
//! commitments of ours it validated and has not revoked
//! ([`ChannelState::validated`]). lightningd asks for nothing else: it signs
//! its `last_tx`, which is the commitment channeld last had validated.
//! lightningd also signs a completed mutual close with msg 5; a transaction
//! without a commitment's shape ([`is_commitment_shaped`]) is held to
//! [`validate_mutual_close`] instead, as `WIRE_HSMD_SIGN_MUTUAL_CLOSE_TX` is.
//! A commitment of ours is never signed once its secret has been revealed:
//! its number is read off the transaction ([`commitment_number`]) and compared
//! with the channel's `revoked_through`, which `REVOKE_COMMITMENT_TX` only
//! moves forward (`dispatch.rs`).
//!
//! The watchtower custody fix (Phase A) EXTENDED enforcement to the on-chain
//! sweep/penalty/HTLC-tx handlers: `sign_*_to_us` + penalties now range-check
//! the committed output against the node's own cached wallet scripts, and the
//! two HTLC-tx signs (`sign_remote_htlc_tx`, `sign_any_local_htlc_tx`) against
//! the reconstructed to_local P2WSH — see `dispatch.rs::check_sweep_outputs`.
//! Payment approval and the per-asset payment limits are checked on the same
//! two commitment requests, in `crate::payments`.

use crate::kernel::{ElementsTx, Kernel, Network, TxOutput};
use crate::payments::{minus, AssetKey, Ledger, Offered, PayTrack, SideTrack, MAX_HTLCS_PER_SIDE, MAX_OFFERED};
use crate::taproot;
use bitcoin::hashes::{hash160, ripemd160, sha256, Hash};

/// Signing policy. DEFAULT is now `Enforce` (the watchtower custody guard: the
/// device refuses any commitment/sweep whose output is not the channel's own
/// reconstructed script). `Permissive` (= the pre-M4 sign-on-request behaviour)
/// is the explicit opt-out KILL-SWITCH, selected only by
/// `SEQLN_SIGNER_POLICY=permissive` (native) or the wallet passing
/// `enforce=false` (WASM), so a mis-cache can never brick signing.
///
/// The flip is safe for already-open channels: every legitimate sweep an
/// existing channel produces still signs under enforce — proven by the
/// `enforce_signs_every_existing_channel_op` corpus replay (tests/tamper.rs),
/// the reconnect path replays `SETUP_CHANNEL` per channel so the store is warm
/// before any HTLC-tx sign (hsmd/hsmd_proxy.c), and the sweep destination
/// (`bip86_pubkey(final_key_idx)`) sits far below the `SWEEP_KEY_SCAN` custody
/// range on a hosted keyless node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    Permissive,
    Enforce,
}

impl Policy {
    /// Read `SEQLN_SIGNER_POLICY` (`enforce` | `permissive`), defaulting to
    /// `Enforce`. Only the literal `permissive` opts back out (the kill-switch);
    /// anything else — unset, empty, or `enforce` — enforces. Kept out of
    /// `kernel.rs`; this is the one env touch and it is a plain string read, not
    /// device I/O.
    pub fn from_env() -> Policy {
        match std::env::var("SEQLN_SIGNER_POLICY").ok().as_deref() {
            Some("permissive") => Policy::Permissive,
            _ => Policy::Enforce,
        }
    }
    pub fn is_enforce(self) -> bool {
        self == Policy::Enforce
    }
}

/// BOLT commitment side. On the wire (`enum side`) LOCAL = 0, REMOTE = 1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Local = 0,
    Remote = 1,
}

/// One HTLC from a commitment request (`hsm_htlc` subtype).
#[derive(Clone, Copy, Debug)]
pub struct Htlc {
    /// `htlc_owner`: LOCAL(0) or REMOTE(1) — decides offered vs received.
    pub side: u8,
    pub amount_msat: u64,
    pub payment_hash: [u8; 32],
    pub cltv_expiry: u32,
}

/// Which anchor type a channel has. The two put the same scripts in a
/// commitment and differ in the fee of the HTLC transactions that spend it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AnchorType {
    /// No anchors.
    #[default]
    None,
    /// `option_anchor_outputs` (bits 20/21, deprecated): HTLC transactions
    /// pay a fee at the commitment's feerate.
    AnchorOutputs,
    /// `option_anchors_zero_fee_htlc_tx` (bits 22/23): HTLC transactions pay
    /// no fee, so every HTLC at or above the dust limit has an output.
    ZeroFeeHtlc,
}

impl AnchorType {
    /// The store's byte for it. A store older than version 17 has only 0 and
    /// 1, whichever of the two types the channel had: its 1 is read as the
    /// zero-fee type, the one a node negotiates and the stricter one.
    fn to_byte(self) -> u8 {
        match self {
            AnchorType::None => 0,
            AnchorType::ZeroFeeHtlc => 1,
            AnchorType::AnchorOutputs => 2,
        }
    }

    fn from_byte(b: u8, version: u8) -> Result<AnchorType, String> {
        match b {
            0 => Ok(AnchorType::None),
            1 => Ok(AnchorType::ZeroFeeHtlc),
            2 if version >= 17 => Ok(AnchorType::AnchorOutputs),
            v => Err(format!("bad anchor type {v} in channel-store blob")),
        }
    }
}

/// Per-channel state, keyed by (peer node_id, dbid), built from
/// `WIRE_HSMD_SETUP_CHANNEL`. Everything needed to derive the expected
/// commitment outputs; OUR own basepoints are re-derived from the kernel on
/// demand (they are a pure function of the seed + node_id + dbid).
#[derive(Clone, PartialEq)]
pub struct ChannelState {
    pub funding_sats: u64,
    pub funding_txid: [u8; 32],
    pub funding_txout: u16,
    /// `our_config.to_self_delay` — the delay WE impose on THEM (used by the
    /// remote commitment's to_local).
    pub local_to_self_delay: u16,
    /// `their_config.to_self_delay` — the delay THEY impose on US (used by our
    /// local commitment's to_local).
    pub remote_to_self_delay: u16,
    pub remote_revocation: [u8; 33],
    pub remote_payment: [u8; 33],
    pub remote_htlc: [u8; 33],
    pub remote_delayed: [u8; 33],
    pub remote_funding: [u8; 33],
    pub option_static_remotekey: bool,
    /// Which anchor type the channel has, if any.
    pub anchor_type: AnchorType,
    /// `option_seq_taproot_covenant`: the commitments pay taproot outputs
    /// (`crate::taproot`) and carry no second-stage HTLC transactions.
    pub option_tcov: bool,
    /// Whether WE opened the channel (`setup_channel.is_outbound`): it orders
    /// the two payment basepoints in the commitment-number obscuring factor.
    /// `None` for a channel restored from a version-1 store, which did not
    /// record it.
    pub is_outbound: Option<bool>,
    /// The upfront shutdown scripts `setup_channel` named (empty: none).
    /// Recorded once and never replaced: BOLT 2 forbids changing them, and a
    /// mutual close must pay the peer's share to `remote_shutdown_script` when
    /// one was given.
    pub local_shutdown_script: Vec<u8>,
    pub remote_shutdown_script: Vec<u8>,
    /// The wallet key index `setup_channel` gave for the local upfront
    /// shutdown script (lightningd names one when the script is one of its
    /// wallet's addresses). The script counts as this wallet's in a close
    /// only when it derives from this device's keys at that index.
    pub local_shutdown_wallet_index: Option<u32>,
    /// The highest of OUR commitment numbers whose per-commitment secret this
    /// device has revealed (REVOKE_COMMITMENT_TX). Every commitment numbered
    /// at or below it is revoked: signing one would hand the peer the channel.
    pub revoked_through: Option<u64>,
    /// The highest of OUR commitment numbers this device has validated
    /// (VALIDATE_COMMITMENT_TX): revoking commitment n needs n + 1 validated,
    /// or the node would be left with no commitment it may broadcast.
    pub validated_through: Option<u64>,
    /// What the latest of OUR commitments this device validated pays this
    /// side, with that commitment's number (VALIDATE_COMMITMENT_TX).
    pub local_split: Option<(u64, Split)>,
    /// The same for the latest of the PEER's commitments it signed
    /// (SIGN_REMOTE_COMMITMENT_TX). A mutual close is held to the balance
    /// these two give this side ([`validate_mutual_close`]).
    pub remote_split: Option<(u64, Split)>,
    /// Our commitments this device validated in full and has not revoked:
    /// (commitment number, txid). SIGN_COMMITMENT_TX signs a commitment for
    /// broadcast only when its txid is one of these. A revocation drops every
    /// entry at or below the revoked number; at most [`MAX_VALIDATED`] are
    /// kept (an honest channel holds two at most: the current commitment and
    /// its replacement, between validating one and revoking the other).
    pub validated: Vec<(u64, [u8; 32])>,
    /// What the channel's commitments pay away: its asset, the latest
    /// commitment on each side, and the loss charged so far
    /// (`crate::payments`).
    pub pay: PayTrack,
    /// The channel came from the store of a device that validated nothing
    /// (a store older than version 6): its state before this device is
    /// unknown, and the device never takes it on the host's word. In enforce
    /// mode it signs no commitment step for the channel (no commitment, ours
    /// or the peer's, no revocation, no close); the peer closes it, and the
    /// device signs only the spends of what that close pays it. Never
    /// cleared.
    pub predates_validation: bool,
    /// The channel's dust limits and reserves as `setup_channel` named them
    /// (fixed at funding; recorded once and never replaced). `None` from a
    /// node that does not send them, or a store from before they were
    /// recorded.
    pub limits: Option<ChannelLimits>,
    /// Whether a commitment this device validated or signed has paid the
    /// peer at least the reserve it must keep ([`check_peer_reserve`]).
    /// Never cleared.
    pub peer_reached_reserve: bool,
    /// `option_seq_credit`: a credit channel. Its opener, the provider, can
    /// credit the other side with notes it signs, enforceable from its
    /// balance output by a CLAIM leaf (`crate::taproot`). This device holds
    /// credit only: it validates a credit channel only as its holder.
    pub option_credit: bool,
    /// The latest note the provider signed this device's side (the highest
    /// credit), checked against the channel's credit key when it arrived
    /// (HSMD_CREDIT_NOTE), with or without its payment's preimage. Every
    /// commitment must leave the provider's output able to pay it, and a
    /// mutual close must pay it.
    pub credit: Option<CreditNote>,
    /// The highest note whose preimage this device holds: the one it can
    /// claim on chain, since a note is enforceable only with its preimage.
    /// It is `credit` itself once that note's preimage is known. Kept apart
    /// so that a higher note with no preimage, which the provider may never
    /// release, cannot take its place; only a higher note that carries its
    /// own preimage does.
    pub credit_enforceable: Option<CreditNote>,
    /// `option_seq_symmetric`: the channel's commitments are states of the
    /// symmetric type (`crate::sym`), signed by update signatures, and
    /// nothing on it is ever punished.
    pub option_sym: bool,
    /// `option_seq_symmetric_lanes`, as `setup_channel` named the channel's
    /// type: a channel of several assets, whose every state names each
    /// lane's settlement (SIGN_SYM_LANES_STATE). `None` for a record that
    /// has seen no `setup_channel` naming it (a store older than version 18,
    /// or a channel armed from the node's data): it takes the type from the
    /// first one, unless it already holds lanes ([`Self::is_lanes`]).
    pub option_sym_lanes: Option<bool>,
    /// The channel's further lanes, one per asset beside its own, each its
    /// own output of the funding transaction to the same 2-of-2. Verified
    /// directly against the funding transaction (`CHECK_SYM_LANES_FUNDING`)
    /// before any state past state 0, any non-zero further-lane balance,
    /// any swap, any mutual close, or (for the opener) any kickoff, state,
    /// or funding spend is signed.
    pub lanes: Vec<Lane>,
    /// Whether this device has verified the channel's funding transaction
    /// (`CHECK_SYM_LANES_FUNDING`): lane 0's output and every further lane's
    /// output in that transaction, each paying this channel's 2-of-2
    /// explicitly and unblinded in its asset and value. Never cleared.
    pub lanes_funding_checked: bool,
    /// `option_seq_symmetric_clock`: the symmetric type with its settle
    /// clock (`crate::sym::Clock`): KO and every state output hold one atom
    /// of a marker the funding issued, and a clock holds the capacity.
    pub option_sym_clock: bool,
    /// The funding input whose issuance made the marker (txid in internal
    /// order, vout), from the first request that names it, and never
    /// replaced: a later request naming another is refused.
    pub clock_issuer: Option<([u8; 32], u32)>,
    /// The seed's output in the funding transaction, once this device
    /// checked that the funding issues one atom of the marker into it
    /// (`CHECK_SYM_CLOCK_FUNDING`). Until then no state may pay this side.
    pub clock_seed: Option<u32>,
    /// The lowest commitment of ours this device signed for broadcast
    /// (SIGN_COMMITMENT_TX on a commitment: a close). Its secret, and every
    /// later commitment's, never leaves the device, so a commitment the host
    /// was given fully signed can never become a revoked one.
    pub broadcast_from: Option<u64>,
    /// The latest of the PEER's commitments this device signed: its number
    /// and its txid (SIGN_REMOTE_COMMITMENT_TX). Under that number the
    /// device signs that one transaction again (channeld re-sends a
    /// commitment the peer did not acknowledge) and no other: a second
    /// commitment under a number the peer already holds a signature for
    /// could never be revoked. On a symmetric channel it is the peer's
    /// latest state: its commitment number and the message the device
    /// signed for it (`sym::Channel::upd_msg`), which names the state's
    /// number and its whole settlement. `None` for a store from before it
    /// was kept.
    pub remote_signed: Option<(u64, [u8; 32])>,
    /// The latest of OUR states this device signed on a symmetric channel,
    /// as `remote_signed` holds the peer's: its commitment number and the
    /// message signed. Under a number the device signs one state, on either
    /// side: two states of one number cannot replace each other on chain.
    pub local_signed: Option<(u64, [u8; 32])>,
    /// The device signed a mutual close of this channel (SIGN_MUTUAL_CLOSE_TX,
    /// or the closing transaction under SIGN_COMMITMENT_TX). With
    /// `broadcast_from`, it is what lets FORGET_CHANNEL retire the channel.
    pub close_signed: bool,
    /// The channel was closed and the node forgot it (FORGET_CHANNEL after
    /// the device signed a close of it, or on a channel that predates
    /// validation). The record stays, with everything the device learned,
    /// so that nothing can set the channel up afresh under the same keys:
    /// the device takes no further commitment step for it and no
    /// `setup_channel`. Never cleared.
    pub closed: bool,
    /// Swaps this device approved on this channel (`APPROVE_SYM_SWAP`),
    /// persisted so a restart between approval and both sides committing the
    /// swap does not leave the channel stuck. Each entry stays until both
    /// sides have applied it (or, if neither has, until the payment period
    /// passes).
    pub swaps: Vec<SwapApproval>,
}

/// The most further lanes a channel may have (`SYM_MAX_LANES`).
pub const MAX_LANES: usize = 8;

/// The most pending swap approvals kept per channel.
pub const MAX_SWAPS: usize = 16;

/// A swap this device approved (`APPROVE_SYM_SWAP`) on a channel of several
/// assets: this side gives `give_msat` of `give_asset` and takes `take_msat`
/// of `take_asset`, approved at `at` (Unix seconds on the device's clock);
/// `used`: whether a state of ours (0) and of the peer's (1) applied it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapApproval {
    pub give_asset: [u8; 33],
    pub give_msat: u64,
    pub take_asset: [u8; 33],
    pub take_msat: u64,
    pub at: u64,
    pub used: [bool; 2],
}

impl SwapApproval {
    /// Whether this approval has expired without either side applying it.
    /// A swap already applied to one side stays until the other side applies
    /// it too; a clock left at 0 expires nothing; a time ahead of the clock
    /// (the clock went back) still counts.
    pub fn is_expired(&self, now: u64, period: u64) -> bool {
        self.used == [false, false] && now != 0 && now.saturating_sub(self.at) >= period
    }
}

/// A further lane of a channel of several assets: its asset, its value, its
/// funding output's index (once a kickoff of it was signed), and what its
/// states pay away, tracked as the channel's own asset is (`crate::payments`).
#[derive(Clone, Debug, PartialEq)]
pub struct Lane {
    pub asset: [u8; 33],
    pub sats: u64,
    pub outnum: Option<u32>,
    pub pay: PayTrack,
}

/// A credit note: the provider owes the holder `credit` atoms of the
/// channel's asset in all, conditional on the preimage of `payment_hash`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CreditNote {
    pub credit: u64,
    pub payment_hash: [u8; 32],
    pub sig: [u8; 64],
    /// The payment's preimage, once known: with it the note is enforceable,
    /// by anyone, from either commitment.
    pub preimage: Option<[u8; 32]>,
}

/// A channel's dust limits and reserves, in the channel asset's atoms. A node
/// values its dust limit at its exchange rate for the asset, so these differ
/// by asset; the reserve is at least the dust limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ChannelLimits {
    /// Outputs under it are left out of our commitment and our closing
    /// transaction.
    pub our_dust: u64,
    /// The same for the peer's.
    pub peer_dust: u64,
    /// What the peer requires this side to keep.
    pub our_reserve: u64,
    /// What this side requires the peer to keep: its main output may not fall
    /// below it once it has reached it.
    pub peer_reserve: u64,
}

/// How many unrevoked validated commitments a channel record keeps.
pub const MAX_VALIDATED: usize = 8;

/// What one commitment pays this side, in the channel asset's atoms, read off
/// a commitment whose every output the device has matched to the channel's
/// scripts. HTLC outputs belong to neither side yet and are not counted.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Split {
    /// This side's main output: `to_local` on our commitment, `to_remote` on
    /// the peer's. 0 when it was trimmed as dust.
    pub ours: u64,
    /// The commitment's fee: the funding amount less every output that is
    /// not the fee (on Elements, the explicit fee output).
    pub fee: u64,
    /// The anchor outputs (option_anchors), which the opener funds.
    pub anchors: u64,
}

impl Split {
    /// This side's share of the channel by this commitment: its main output,
    /// plus the fee and anchors when this side opened the channel (the opener
    /// pays both out of its share; a close returns the anchors to it and
    /// takes its own fee from it instead). With the opener unknown (a store
    /// from before it was recorded), the fee is not counted as ours.
    pub fn share(&self, is_outbound: Option<bool>) -> u64 {
        match is_outbound {
            Some(true) => self.ours.saturating_add(self.fee).saturating_add(self.anchors),
            _ => self.ours,
        }
    }
}

/// The newer of two (commitment number, split) records.
fn newer(a: Option<(u64, Split)>, b: Option<(u64, Split)>) -> Option<(u64, Split)> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.0 > x.0 { y } else { x }),
        (x, None) => x,
        (None, y) => y,
    }
}

impl ChannelState {
    /// Whether the channel's commitments carry anchors, of either type.
    pub fn has_anchors(&self) -> bool {
        self.anchor_type != AnchorType::None
    }

    /// Fold what an earlier record of the same channel knew into a fresh one
    /// from `setup_channel`, which channeld re-sends at every start and the
    /// proxy replays after every reconnect: the revocation counters only
    /// grow, and a recorded upfront shutdown script is never replaced.
    pub fn merge_from(&mut self, old: &ChannelState) {
        self.revoked_through = max_opt(self.revoked_through, old.revoked_through);
        self.validated_through = max_opt(self.validated_through, old.validated_through);
        self.local_split = newer(self.local_split, old.local_split);
        self.remote_split = newer(self.remote_split, old.remote_split);
        for &(n, txid) in &old.validated {
            self.record_validated(n, txid);
        }
        self.drop_revoked();
        if self.pay == PayTrack::default() {
            self.pay = old.pay.clone();
        }
        if !old.local_shutdown_script.is_empty() {
            self.local_shutdown_script = old.local_shutdown_script.clone();
            self.local_shutdown_wallet_index = old.local_shutdown_wallet_index;
        }
        if !old.remote_shutdown_script.is_empty() {
            self.remote_shutdown_script = old.remote_shutdown_script.clone();
        }
        if self.is_outbound.is_none() {
            self.is_outbound = old.is_outbound;
        }
        self.predates_validation |= old.predates_validation;
        if old.limits.is_some() {
            self.limits = old.limits;
        }
        self.peer_reached_reserve |= old.peer_reached_reserve;
        self.option_credit |= old.option_credit;
        for n in [old.credit, old.credit_enforceable].into_iter().flatten() {
            self.learn_credit(n);
        }
        // The lanes are learnt once and never replaced, and so is the type
        // that says the channel has them.
        if self.lanes.is_empty() {
            self.lanes = old.lanes.clone();
        }
        self.lanes_funding_checked |= old.lanes_funding_checked;
        if self.option_sym_lanes.is_none() {
            self.option_sym_lanes = old.option_sym_lanes;
        }
        // So are the settle clock's issuer and its checked seed.
        if self.clock_issuer.is_none() {
            self.clock_issuer = old.clock_issuer;
        }
        if self.clock_seed.is_none() {
            self.clock_seed = old.clock_seed;
        }
        // A commitment signed for broadcast stays so.
        self.broadcast_from = match (self.broadcast_from, old.broadcast_from) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // So do the peer's commitment the device signed last, a close it
        // signed, and the channel's end.
        let later = |a: Option<(u64, [u8; 32])>, b: Option<(u64, [u8; 32])>| match (a, b) {
            (Some(a), Some(b)) => Some(if b.0 > a.0 { b } else { a }),
            (a, b) => a.or(b),
        };
        self.remote_signed = later(self.remote_signed, old.remote_signed);
        self.local_signed = later(self.local_signed, old.local_signed);
        self.close_signed |= old.close_signed;
        self.closed |= old.closed;
        if self.closed {
            self.swaps.clear();
        } else if self.swaps.is_empty() {
            self.swaps = old.swaps.clone();
        }
    }

    /// Drop swap approvals that have expired without either side applying
    /// them (and any fully-used entry). Returns whether any entry was removed.
    pub fn prune_swaps(&mut self, now: u64, period: u64) -> bool {
        let before = self.swaps.len();
        self.swaps.retain(|sw| sw.used != [true, true] && !sw.is_expired(now, period));
        self.swaps.len() != before
    }

    /// Whether the device has learned nothing about the channel since
    /// `setup_channel` named it: it has signed and validated no commitment
    /// or state, revealed no secret, signed no close and holds no note. Such
    /// a record is what a first `setup_channel` leaves, so dropping it
    /// (an open that was abandoned) or replacing it loses nothing.
    pub fn untouched(&self) -> bool {
        self.revoked_through.is_none()
            && self.validated_through.is_none()
            && self.local_split.is_none()
            && self.remote_split.is_none()
            && self.validated.is_empty()
            && self.pay == PayTrack::default()
            && !self.predates_validation
            && !self.peer_reached_reserve
            && self.credit.is_none()
            && self.credit_enforceable.is_none()
            && self.lanes.is_empty()
            && !self.lanes_funding_checked
            && self.clock_issuer.is_none()
            && self.clock_seed.is_none()
            && self.broadcast_from.is_none()
            && self.remote_signed.is_none()
            && self.local_signed.is_none()
            && !self.close_signed
            && !self.closed
            && self.swaps.is_empty()
    }

    /// Whether the channel holds several assets: `setup_channel` named the
    /// type, or the device already holds lanes of it. Once true it stays so
    /// (the type is fixed at funding and lanes are never dropped), and from
    /// then on only a state that settles every lane is signed.
    pub fn is_lanes(&self) -> bool {
        self.option_sym_lanes == Some(true) || !self.lanes.is_empty()
    }

    /// Whether the device knows if the channel holds several assets: the
    /// type was recorded, or lanes were.
    fn lanes_type_known(&self) -> bool {
        self.option_sym_lanes.is_some() || !self.lanes.is_empty()
    }

    /// The first parameter of a `setup_channel` (`new`) that differs from
    /// what this record holds for the channel, if any. They are fixed when a
    /// channel is funded: its funding output and amount, who opened it, the
    /// two delays, the peer's keys and the channel type. A record that has
    /// seen no `setup_channel` (armed from the node's data, or from a
    /// version-1 store: its opener is unknown) takes the opener and the
    /// symmetric type from the first one. Whether the channel holds several
    /// assets is part of its type: a record that knows (it recorded the
    /// type, or holds lanes) keeps its answer, so a channel of several
    /// assets is never set up again as a channel of one.
    pub fn parameter_conflict(&self, new: &ChannelState) -> Option<&'static str> {
        let armed = self.is_outbound.is_none();
        let checks: [(bool, &'static str); 16] = [
            (self.funding_txid != new.funding_txid || self.funding_txout != new.funding_txout, "funding outpoint"),
            (self.funding_sats != new.funding_sats, "funding amount"),
            (!armed && self.is_outbound != new.is_outbound, "opener"),
            (self.local_to_self_delay != new.local_to_self_delay, "local to_self_delay"),
            (self.remote_to_self_delay != new.remote_to_self_delay, "remote to_self_delay"),
            (self.remote_funding != new.remote_funding, "remote funding key"),
            (self.remote_revocation != new.remote_revocation, "remote revocation basepoint"),
            (self.remote_payment != new.remote_payment, "remote payment basepoint"),
            (self.remote_htlc != new.remote_htlc, "remote HTLC basepoint"),
            (self.remote_delayed != new.remote_delayed, "remote delayed-payment basepoint"),
            (self.option_static_remotekey != new.option_static_remotekey, "channel type (static_remotekey)"),
            (self.anchor_type != new.anchor_type, "channel type (anchors)"),
            (self.option_tcov != new.option_tcov || self.option_credit != new.option_credit,
             "channel type (taproot covenant, credit)"),
            (!armed && self.option_sym != new.option_sym, "channel type (symmetric)"),
            (!armed && self.option_sym_clock != new.option_sym_clock, "channel type (settle clock)"),
            (self.lanes_type_known() && self.is_lanes() != new.is_lanes(), "channel type (several assets)"),
        ];
        checks.iter().find(|(differs, _)| *differs).map(|(_, what)| *what)
    }
}

impl ChannelState {
    /// Take in a note the provider signed (already checked against the
    /// credit key). Notes are cumulative, so a lower one adds nothing to a
    /// higher one of its kind, and the device keeps two:
    ///
    ///  * `credit`, the highest note: `n` replaces it when it credits more,
    ///    and gives it its preimage when it is that same note with the
    ///    preimage now known;
    ///  * `credit_enforceable`, the highest note with its preimage: `n`
    ///    replaces it only when it carries a preimage and credits more.
    ///
    /// A note with no preimage therefore never displaces one that has its
    /// own: the first may never become claimable, the second already is.
    /// Returns whether the record changed.
    pub fn learn_credit(&mut self, n: CreditNote) -> bool {
        let mut changed = false;
        match &mut self.credit {
            Some(held) if held.credit > n.credit => {}
            Some(held) if held.credit == n.credit => {
                if held.preimage.is_none() && n.preimage.is_some() && held.payment_hash == n.payment_hash {
                    held.preimage = n.preimage;
                    changed = true;
                }
            }
            _ => {
                self.credit = Some(n);
                changed = true;
            }
        }
        // The highest note may have just gained its preimage, or `n` may be
        // a lower note that has one.
        for with_preimage in [self.credit, Some(n)].into_iter().flatten().filter(|c| c.preimage.is_some()) {
            if self.credit_enforceable.map_or(true, |e| with_preimage.credit > e.credit) {
                self.credit_enforceable = Some(with_preimage);
                changed = true;
            }
        }
        changed
    }

    /// The notes to keep a copy of: the highest, and the highest with its
    /// preimage when that is another note.
    pub fn credit_notes(&self) -> Vec<CreditNote> {
        let mut v: Vec<CreditNote> = self.credit.into_iter().collect();
        if let Some(e) = self.credit_enforceable {
            if self.credit != Some(e) {
                v.push(e);
            }
        }
        v
    }
}

impl ChannelState {
    /// Record a commitment of ours this device validated in full. Returns
    /// whether the record changed. A revoked number is never recorded.
    pub fn record_validated(&mut self, n: u64, txid: [u8; 32]) -> bool {
        if self.revoked_through.is_some_and(|r| n <= r)
            || self.validated.iter().any(|&(_, t)| t == txid)
        {
            return false;
        }
        self.validated.push((n, txid));
        self.validated.sort();
        while self.validated.len() > MAX_VALIDATED {
            self.validated.remove(0);
        }
        true
    }

    /// Forget the validated commitments at or below `revoked_through`: their
    /// secrets are out, and signing one would hand the peer the channel.
    pub fn drop_revoked(&mut self) {
        if let Some(r) = self.revoked_through {
            self.validated.retain(|&(n, _)| n > r);
        }
    }

    /// Whether `txid` is a commitment of ours this device validated and has
    /// not revoked.
    pub fn is_validated(&self, txid: &[u8; 32]) -> bool {
        self.validated.iter().any(|(_, t)| t == txid)
    }
}

fn max_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// The in-memory store of channel states. A device tracks few channels, so a
/// flat map is ample; lookups are by (node_id, dbid). The payment ledger
/// (approvals and charges across every channel) and the closing transactions
/// the device signed are kept and persisted with it.
#[derive(Default)]
pub struct ChannelStore {
    map: std::collections::HashMap<([u8; 33], u64), ChannelState>,
    pub ledger: Ledger,
    /// The txids of the mutual closes this device signed, oldest first, at
    /// most [`MAX_CLOSE_TXIDS`]. What such a close pays this wallet is a
    /// close output: the device signs its spend only to its own scripts
    /// (`dispatch.rs`, `check_withdrawal`). Kept apart from the channel
    /// records: the output is spent long after the channel is forgotten.
    pub close_txids: Vec<[u8; 32]>,
}

/// How many mutual-close txids the store keeps. A node closes few channels
/// and a close negotiation signs a handful of proposals; the oldest go first.
pub const MAX_CLOSE_TXIDS: usize = 256;

/// What importing a persisted entry did to the store
/// ([`ChannelStore::insert_if_absent`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Imported {
    /// The channel was not tracked: the entry was added.
    Added,
    /// The channel was tracked, and its record took a mark from the entry
    /// (closed, or predating validation) it did not have.
    Marked,
    /// The channel was tracked, and its record stays as it was.
    Unchanged,
}

impl ChannelStore {
    pub fn new() -> Self {
        ChannelStore {
            map: std::collections::HashMap::new(),
            ledger: Ledger::default(),
            close_txids: Vec::new(),
        }
    }
    /// Record the txid of a mutual close this device signed. Returns whether
    /// the record changed.
    pub fn record_close(&mut self, txid: [u8; 32]) -> bool {
        if self.close_txids.contains(&txid) {
            return false;
        }
        self.close_txids.push(txid);
        while self.close_txids.len() > MAX_CLOSE_TXIDS {
            self.close_txids.remove(0);
        }
        true
    }
    /// Whether `txid` is a mutual close this device signed.
    pub fn is_close(&self, txid: &[u8; 32]) -> bool {
        self.close_txids.contains(txid)
    }
    /// Fold in the close record of a persisted store (a blob import).
    pub fn merge_closes(&mut self, txids: &[[u8; 32]]) -> bool {
        let mut changed = false;
        for t in txids {
            changed |= self.record_close(*t);
        }
        changed
    }
    /// The assets of every channel whose asset is known (a channel closed
    /// and forgotten pays nothing more).
    pub fn assets(&self) -> Vec<AssetKey> {
        let mut v: Vec<AssetKey> =
            self.map.values().filter(|st| !st.closed).filter_map(|st| st.pay.asset).collect();
        v.sort();
        v.dedup();
        v
    }
    pub fn insert(&mut self, node_id: [u8; 33], dbid: u64, st: ChannelState) {
        self.map.insert((node_id, dbid), st);
    }
    pub fn get(&self, node_id: &[u8; 33], dbid: u64) -> Option<&ChannelState> {
        self.map.get(&(*node_id, dbid))
    }
    pub fn get_mut(&mut self, node_id: &[u8; 33], dbid: u64) -> Option<&mut ChannelState> {
        self.map.get_mut(&(*node_id, dbid))
    }
    pub fn contains(&self, node_id: &[u8; 33], dbid: u64) -> bool {
        self.map.contains_key(&(*node_id, dbid))
    }
    /// Every channel, keyed by (peer, dbid).
    pub fn iter(&self) -> impl Iterator<Item = (&([u8; 33], u64), &ChannelState)> {
        self.map.iter()
    }
    /// Remove a channel's record. Only for one the device learned nothing
    /// about ([`ChannelState::untouched`]): any other is kept, closed, when
    /// the node forgets the channel. Returns whether anything was removed,
    /// so the caller knows to re-persist.
    pub fn remove(&mut self, node_id: &[u8; 33], dbid: u64) -> bool {
        self.map.remove(&(*node_id, dbid)).is_some()
    }
    /// Insert only if absent (blob import: live state from a real setup_channel
    /// this session always outranks a persisted snapshot). Returns what it did
    /// to the store, so the caller knows whether to re-persist.
    pub fn insert_if_absent(&mut self, node_id: [u8; 33], dbid: u64, mut st: ChannelState) -> Imported {
        use std::collections::hash_map::Entry;
        match self.map.entry((node_id, dbid)) {
            // The live record stays, but a channel the snapshot says
            // predates validation does, and one it says is closed is (the
            // flags only spread).
            Entry::Occupied(mut o) => {
                let live = o.get_mut();
                let before = (live.predates_validation, live.closed);
                live.predates_validation |= st.predates_validation;
                live.closed |= st.closed;
                if live.closed {
                    live.swaps.clear();
                }
                if (live.predates_validation, live.closed) == before {
                    Imported::Unchanged
                } else {
                    Imported::Marked
                }
            }
            Entry::Vacant(v) => {
                if st.closed {
                    st.swaps.clear();
                }
                v.insert(st);
                Imported::Added
            }
        }
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    /// The channels that predate validation, in key order (those since
    /// closed and forgotten left out: there is nothing more to tell the
    /// user about them).
    pub fn predating(&self) -> Vec<(&([u8; 33], u64), &ChannelState)> {
        self.entries_sorted().into_iter().filter(|(_, st)| st.predates_validation && !st.closed).collect()
    }
    /// Entries in key order, so the encoding (and therefore its MAC) is
    /// deterministic for a given store.
    pub fn entries_sorted(&self) -> Vec<(&([u8; 33], u64), &ChannelState)> {
        let mut v: Vec<_> = self.map.iter().collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v
    }
}

// ---------------------------------------------------------------------------
// Channel-store persistence encoding.
//
// The store is IN-MEMORY state built from `setup_channel`, which CLN sends
// only at channel CREATION (openingd/dualopend) — never again for the life of
// the channel. A restarted signer that has lost it cannot validate, so enforce
// mode refuses every commitment sign for the channel, `channeld` dies at init,
// and the channel's funds are unspendable (even a close needs a signature).
// The host therefore persists the store across signer restarts: this is the
// canonical byte encoding. It carries NO secrets (funding outpoint + the
// PEER's public basepoints only); integrity comes from the seed-derived MAC
// the dispatcher wraps around it (a foreign or tampered blob fails import).
// ---------------------------------------------------------------------------

pub const CHSTORE_MAGIC: [u8; 4] = *b"SQCH";
/// Version 2 adds, after each entry's version-1 fields: the opener flag, both
/// revocation counters and both upfront shutdown scripts. Version 3 adds,
/// after those, the latest local and remote commitment splits. Version 4
/// adds, after those, the unrevoked validated commitments (count(1), then
/// number(8) and txid(32) each). Version 5 adds, after those, the channel's
/// payment tracking ([`PayTrack`]), and after the last entry the payment
/// ledger ([`Ledger`]). Version 6 adds, after the payment tracking, the
/// local shutdown script's wallet index (flag(1), then index(4)). Version 7
/// adds, after the ledger, the txids of the mutual closes the device signed
/// (count(2), then txid(32) each). Version 8 adds, after each entry's wallet
/// index, whether the channel predates validation (1 byte). Version 9 adds,
/// after that, the channel's dust limits and reserves (flag(1), then our
/// dust, the peer's dust, our reserve and the peer's reserve, 8 bytes each)
/// and whether the peer has reached its reserve (1 byte). Version 10 adds,
/// after that, whether the channel is `option_seq_taproot_covenant` (1 byte).
/// Version 11 adds, after that, whether it is `option_seq_credit` (1 byte)
/// and the latest credit note (flag(1), then credit(8), payment hash(32),
/// signature(64) and preimage flag(1), preimage(32) if set). Version 12
/// adds, after that, whether it is `option_seq_symmetric` (1 byte). Version
/// 13 adds, after that, its further lanes (count(1), then per lane its asset
/// (33), value (8), funding output flag(1) and index (4) if set, and its
/// payment tracking as the channel's own). Version 14 adds, after that, the
/// settle clock (`option_seq_symmetric_clock` (1), its issuer's flag(1), then
/// txid(32) and vout(4) if set, and the seed's flag(1), then seed(4) if set).
/// Version 15 adds, after the close record, the txids of the wallet
/// transactions whose losses the ledger charged (count(2), then txid(32)
/// each). Version 16 adds, after each entry's settle clock, the lowest
/// commitment of ours signed for broadcast (flag(1), then number(8) if set).
/// Version 17 adds, after that, the latest commitment of the peer's the
/// device signed (flag(1), then number(8) and txid(32) if set), whether it
/// signed a mutual close of the channel (1 byte) and whether the channel is
/// closed and forgotten (1 byte); and the anchors byte of the fixed part
/// names the anchor type (0 none, 1 zero-fee HTLC transactions, 2 the
/// deprecated type), where before it was 1 for either. Version 18 adds,
/// after that, whether the channel type is `option_seq_symmetric_lanes`
/// (0 not recorded, 1 no, 2 yes), the latest of our symmetric states the
/// device signed (flag(1), then number(8) and message(32) if set), and the
/// highest credit note whose preimage it holds (flag(1), then the note as
/// version 11 encodes one). Version 19 adds, after that, each channel's
/// pending swap approvals (count(1), then per swap: give_asset(33),
/// give_msat(8), take_asset(33), take_msat(8), at(8), and used bitmask(1):
/// bit 0 = local applied, bit 1 = remote applied). Version 20 adds, after
/// that, whether this device verified the channel's multi-asset funding
/// transaction (`lanes_funding_checked`, 1 byte).
/// Version 21 appends local and remote mirror credits to each channel and
/// lane's payment tracking (two lists, each count(2) then amount_msat(8),
/// hash(32) and cltv(4) per entry). Versions 1 to 20 still import, with
/// credits inferred from unmatched offers. Channels from before version 6
/// predate validation.
pub const CHSTORE_VERSION: u8 = 21;

/// The first store version a validating device wrote.
pub const CHSTORE_FIRST_VALIDATING: u8 = 6;
/// The fixed part of an entry, which is the whole of a version-1 entry:
/// node_id(33) dbid(8) sats(8) txid(32) txout(2) local_delay(2) remote_delay(2)
/// 5 pubkeys(165) static_remotekey(1) anchor type(1)
pub const CHSTORE_ENTRY_LEN: usize = 33 + 8 + 8 + 32 + 2 + 2 + 2 + 33 * 5 + 1 + 1;

fn push_opt_bool(out: &mut Vec<u8>, v: Option<bool>) {
    out.push(match v {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    });
}

fn push_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        None => out.push(0),
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn push_script(out: &mut Vec<u8>, script: &[u8]) {
    out.extend_from_slice(&(script.len() as u16).to_le_bytes());
    out.extend_from_slice(script);
}

/// flag(1) then, when present, commit_num(8) ours(8) fee(8) anchors(8).
fn push_opt_split(out: &mut Vec<u8>, v: Option<(u64, Split)>) {
    match v {
        None => out.push(0),
        Some((n, s)) => {
            out.push(1);
            for x in [n, s.ours, s.fee, s.anchors] {
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
    }
}

fn push_offered(out: &mut Vec<u8>, offered: &[Offered]) {
    out.extend_from_slice(&(offered.len() as u16).to_le_bytes());
    for h in offered {
        out.extend_from_slice(&h.amount_msat.to_le_bytes());
        out.extend_from_slice(&h.hash);
        out.extend_from_slice(&h.cltv.to_le_bytes());
    }
}

fn push_side(out: &mut Vec<u8>, side: &Option<SideTrack>) {
    match side {
        None => out.push(0),
        Some(t) => {
            out.push(1);
            for x in [t.n, t.value, t.lost] {
                out.extend_from_slice(&x.to_le_bytes());
            }
            push_offered(out, &t.offered);
        }
    }
}

/// flag(1) [asset(33)], local side, remote side, charged_lost(8), then both credit lists.
fn push_pay(out: &mut Vec<u8>, p: &PayTrack, version: u8) {
    match &p.asset {
        None => out.push(0),
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a.encode());
        }
    }
    push_side(out, &p.local);
    push_side(out, &p.remote);
    out.extend_from_slice(&p.charged_lost.to_le_bytes());
    if version >= 21 {
        push_offered(out, &p.credit_for_local);
        push_offered(out, &p.credit_for_remote);
    }
}

/// approvals: count(2) then hash(32) at(8); charges: count(2) then
/// asset(33) at(8) msat(8).
fn push_ledger(out: &mut Vec<u8>, l: &Ledger) {
    out.extend_from_slice(&(l.approvals.len() as u16).to_le_bytes());
    for a in &l.approvals {
        out.extend_from_slice(&a.hash);
        out.extend_from_slice(&a.at.to_le_bytes());
    }
    out.extend_from_slice(&(l.spends.len() as u16).to_le_bytes());
    for s in &l.spends {
        out.extend_from_slice(&s.asset.encode());
        out.extend_from_slice(&s.at.to_le_bytes());
        out.extend_from_slice(&s.msat.to_le_bytes());
    }
}

/// flag(1) then, when present, credit(8) payment hash(32) signature(64)
/// preimage flag(1) [preimage(32)].
fn push_opt_note(out: &mut Vec<u8>, note: &Option<CreditNote>) {
    match note {
        None => out.push(0),
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.credit.to_le_bytes());
            out.extend_from_slice(&n.payment_hash);
            out.extend_from_slice(&n.sig);
            match n.preimage {
                None => out.push(0),
                Some(p) => {
                    out.push(1);
                    out.extend_from_slice(&p);
                }
            }
        }
    }
}

/// flag(1) then, when present, number(8) and a 32-byte id.
fn push_opt_signed(out: &mut Vec<u8>, v: Option<(u64, [u8; 32])>) {
    match v {
        None => out.push(0),
        Some((n, id)) => {
            out.push(1);
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&id);
        }
    }
}

/// Encode the whole store (deterministically; no MAC — the dispatcher owns
/// keying and appends it).
pub fn encode_channel_store(store: &ChannelStore) -> Vec<u8> {
    encode_store(store, CHSTORE_VERSION)
}

/// Build legacy test fixtures without computing offsets into variable-length
/// payment records for the main channel and every lane.
#[cfg(test)]
pub(crate) fn encode_channel_store_v20(store: &ChannelStore) -> Vec<u8> {
    encode_store(store, 20)
}

fn encode_store(store: &ChannelStore, version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 4 + store.len() * (CHSTORE_ENTRY_LEN + 24));
    out.extend_from_slice(&CHSTORE_MAGIC);
    out.push(version);
    out.extend_from_slice(&(store.len() as u32).to_le_bytes());
    for ((node_id, dbid), st) in store.entries_sorted() {
        out.extend_from_slice(node_id);
        out.extend_from_slice(&dbid.to_le_bytes());
        out.extend_from_slice(&st.funding_sats.to_le_bytes());
        out.extend_from_slice(&st.funding_txid);
        out.extend_from_slice(&st.funding_txout.to_le_bytes());
        out.extend_from_slice(&st.local_to_self_delay.to_le_bytes());
        out.extend_from_slice(&st.remote_to_self_delay.to_le_bytes());
        out.extend_from_slice(&st.remote_revocation);
        out.extend_from_slice(&st.remote_payment);
        out.extend_from_slice(&st.remote_htlc);
        out.extend_from_slice(&st.remote_delayed);
        out.extend_from_slice(&st.remote_funding);
        out.push(st.option_static_remotekey as u8);
        out.push(st.anchor_type.to_byte());
        push_opt_bool(&mut out, st.is_outbound);
        push_opt_u64(&mut out, st.revoked_through);
        push_opt_u64(&mut out, st.validated_through);
        push_script(&mut out, &st.local_shutdown_script);
        push_script(&mut out, &st.remote_shutdown_script);
        push_opt_split(&mut out, st.local_split);
        push_opt_split(&mut out, st.remote_split);
        out.push(st.validated.len() as u8);
        for (n, txid) in &st.validated {
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(txid);
        }
        push_pay(&mut out, &st.pay, version);
        match st.local_shutdown_wallet_index {
            None => out.push(0),
            Some(i) => {
                out.push(1);
                out.extend_from_slice(&i.to_le_bytes());
            }
        }
        out.push(st.predates_validation as u8);
        match st.limits {
            None => out.push(0),
            Some(l) => {
                out.push(1);
                for x in [l.our_dust, l.peer_dust, l.our_reserve, l.peer_reserve] {
                    out.extend_from_slice(&x.to_le_bytes());
                }
            }
        }
        out.push(st.peer_reached_reserve as u8);
        out.push(st.option_tcov as u8);
        out.push(st.option_credit as u8);
        push_opt_note(&mut out, &st.credit);
        out.push(st.option_sym as u8);
        out.push(st.lanes.len() as u8);
        for l in &st.lanes {
            out.extend_from_slice(&l.asset);
            out.extend_from_slice(&l.sats.to_le_bytes());
            match l.outnum {
                None => out.push(0),
                Some(n) => {
                    out.push(1);
                    out.extend_from_slice(&n.to_le_bytes());
                }
            }
            push_pay(&mut out, &l.pay, version);
        }
        out.push(st.option_sym_clock as u8);
        match st.clock_issuer {
            None => out.push(0),
            Some((txid, vout)) => {
                out.push(1);
                out.extend_from_slice(&txid);
                out.extend_from_slice(&vout.to_le_bytes());
            }
        }
        match st.clock_seed {
            None => out.push(0),
            Some(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        match st.broadcast_from {
            None => out.push(0),
            Some(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        push_opt_signed(&mut out, st.remote_signed);
        out.push(st.close_signed as u8);
        out.push(st.closed as u8);
        push_opt_bool(&mut out, st.option_sym_lanes);
        push_opt_signed(&mut out, st.local_signed);
        push_opt_note(&mut out, &st.credit_enforceable);
        let swaps: Vec<&SwapApproval> = if st.closed {
            Vec::new()
        } else {
            st.swaps
                .iter()
                .filter(|sw| sw.used != [true, true])
                .take(MAX_SWAPS)
                .collect()
        };
        out.push(swaps.len() as u8);
        for sw in swaps {
            out.extend_from_slice(&sw.give_asset);
            out.extend_from_slice(&sw.give_msat.to_le_bytes());
            out.extend_from_slice(&sw.take_asset);
            out.extend_from_slice(&sw.take_msat.to_le_bytes());
            out.extend_from_slice(&sw.at.to_le_bytes());
            out.push((sw.used[0] as u8) | ((sw.used[1] as u8) << 1));
        }
        let checked = st.lanes_funding_checked
            && !st.lanes.is_empty()
            && st.lanes.iter().all(|l| l.outnum.is_some());
        out.push(checked as u8);
    }
    push_ledger(&mut out, &store.ledger);
    out.extend_from_slice(&(store.close_txids.len() as u16).to_le_bytes());
    for t in &store.close_txids {
        out.extend_from_slice(t);
    }
    out.extend_from_slice(&(store.ledger.charged_txids.len() as u16).to_le_bytes());
    for t in &store.ledger.charged_txids {
        out.extend_from_slice(t);
    }
    out
}

#[test]
fn stored_mirror_credits_are_sorted_and_bounded() {
    let x = Offered { amount_msat: 10_000, hash: [1; 32], cltv: 100 };
    let y = Offered { hash: [2; 32], ..x };
    let mut pay = PayTrack::default();
    pay.credit_for_local = vec![y, x, x];
    pay.credit_for_remote = vec![y];
    let mut bytes = Vec::new();
    push_pay(&mut bytes, &pay, CHSTORE_VERSION);
    let decoded = StoreReader { b: &bytes, o: 0 }.pay(CHSTORE_VERSION).unwrap();
    assert_eq!(decoded.credit_for_local, [x, x, y]);
    assert_eq!(decoded.credit_for_remote, [y]);

    for local in [true, false] {
        let mut pay = PayTrack::default();
        let credit = if local { &mut pay.credit_for_local } else { &mut pay.credit_for_remote };
        credit.resize(MAX_OFFERED + 1, x);
        bytes.clear();
        push_pay(&mut bytes, &pay, CHSTORE_VERSION);
        let err = StoreReader { b: &bytes, o: 0 }.pay(CHSTORE_VERSION).unwrap_err();
        assert!(err.contains("offered HTLCs"), "{err}");
    }
}

/// A cursor over a store payload; every read is bounds-checked.
struct StoreReader<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> StoreReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.o.checked_add(n).filter(|&e| e <= self.b.len())
            .ok_or_else(|| "channel-store blob is truncated".to_string())?;
        let s = &self.b[self.o..end];
        self.o = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn opt_bool(&mut self) -> Result<Option<bool>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(false)),
            2 => Ok(Some(true)),
            v => Err(format!("bad opener flag {v} in channel-store blob")),
        }
    }
    fn opt_u64(&mut self) -> Result<Option<u64>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))),
            v => Err(format!("bad counter flag {v} in channel-store blob")),
        }
    }
    fn script(&mut self) -> Result<Vec<u8>, String> {
        let len = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
        Ok(self.take(len)?.to_vec())
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn opt_note(&mut self) -> Result<Option<CreditNote>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let credit = self.u64()?;
                let payment_hash = self.take(32)?.try_into().unwrap();
                let sig = self.take(64)?.try_into().unwrap();
                let preimage = match self.u8()? {
                    0 => None,
                    1 => Some(self.take(32)?.try_into().unwrap()),
                    v => return Err(format!("bad preimage flag {v} in channel-store blob")),
                };
                Ok(Some(CreditNote { credit, payment_hash, sig, preimage }))
            }
            v => Err(format!("bad credit-note flag {v} in channel-store blob")),
        }
    }
    fn opt_signed(&mut self, what: &str) -> Result<Option<(u64, [u8; 32])>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let n = self.u64()?;
                Ok(Some((n, self.take(32)?.try_into().unwrap())))
            }
            v => Err(format!("bad {what} flag {v} in channel-store blob")),
        }
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn offered(&mut self) -> Result<Vec<Offered>, String> {
        let count = self.u16()? as usize;
        if count > MAX_OFFERED {
            return Err(format!("{count} offered HTLCs in a channel-store entry"));
        }
        let mut offered = Vec::with_capacity(count);
        for _ in 0..count {
            let amount_msat = self.u64()?;
            let hash: [u8; 32] = self.take(32)?.try_into().unwrap();
            let cltv = u32::from_le_bytes(self.take(4)?.try_into().unwrap());
            offered.push(Offered { amount_msat, hash, cltv });
        }
        offered.sort();
        Ok(offered)
    }
    fn side(&mut self) -> Result<Option<SideTrack>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let (n, value, lost) = (self.u64()?, self.u64()?, self.u64()?);
                let offered = self.offered()?;
                Ok(Some(SideTrack { n, value, offered, lost }))
            }
            v => Err(format!("bad side flag {v} in channel-store blob")),
        }
    }
    fn pay(&mut self, version: u8) -> Result<PayTrack, String> {
        let asset = match self.u8()? {
            0 => None,
            1 => Some(AssetKey::decode(self.take(33)?)?),
            v => return Err(format!("bad asset flag {v} in channel-store blob")),
        };
        let local = self.side()?;
        let remote = self.side()?;
        let charged_lost = self.u64()?;
        let (credit_for_local, credit_for_remote) = if version >= 21 {
            (self.offered()?, self.offered()?)
        } else {
            // A local-only offer may already have settled on the remote
            // side. Grant it a mirror only if that side has no history.
            let ours = local.as_ref().map_or(&[][..], |t| &t.offered);
            let theirs = remote.as_ref().map_or(&[][..], |t| &t.offered);
            let credit_for_local = minus(theirs, ours);
            let credit_for_remote = if remote.is_none() { minus(ours, theirs) } else { Vec::new() };
            (credit_for_local, credit_for_remote)
        };
        Ok(PayTrack { asset, local, remote, charged_lost, credit_for_local, credit_for_remote })
    }
    fn ledger(&mut self) -> Result<Ledger, String> {
        use crate::payments::{Approval, Spend, MAX_APPROVALS, MAX_SPENDS};
        let mut l = Ledger::default();
        let n = self.u16()? as usize;
        if n > MAX_APPROVALS {
            return Err(format!("{n} approvals in a channel-store blob"));
        }
        for _ in 0..n {
            let hash: [u8; 32] = self.take(32)?.try_into().unwrap();
            l.approvals.push(Approval { hash, at: self.u64()? });
        }
        let n = self.u16()? as usize;
        if n > MAX_SPENDS {
            return Err(format!("{n} charges in a channel-store blob"));
        }
        for _ in 0..n {
            let asset = AssetKey::decode(self.take(33)?)?;
            let at = self.u64()?;
            l.spends.push(Spend { asset, at, msat: self.u64()? });
        }
        Ok(l)
    }
    fn opt_split(&mut self) -> Result<Option<(u64, Split)>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let n = self.u64()?;
                let s = Split { ours: self.u64()?, fee: self.u64()?, anchors: self.u64()? };
                Ok(Some((n, s)))
            }
            v => Err(format!("bad split flag {v} in channel-store blob")),
        }
    }
}

/// A decoded channel-store payload: its entries, its payment ledger (empty
/// before version 5) and the mutual closes the device signed (empty before
/// version 7).
pub type DecodedStore = (Vec<(([u8; 33], u64), ChannelState)>, Ledger, Vec<[u8; 32]>);

/// Decode a channel-store payload (the MAC must already have been verified
/// and stripped by the caller). Takes every version up to [`CHSTORE_VERSION`].
pub fn decode_channel_store(bytes: &[u8]) -> Result<DecodedStore, String> {
    if bytes.len() < 9 || bytes[..4] != CHSTORE_MAGIC {
        return Err("not a channel-store blob (bad magic)".to_string());
    }
    let version = bytes[4];
    if !(1..=CHSTORE_VERSION).contains(&version) {
        return Err(format!("unsupported channel-store version {version}"));
    }
    let count = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    if version == 1 && bytes.len() != 9 + count * CHSTORE_ENTRY_LEN {
        return Err("channel-store blob length does not match its count".to_string());
    }
    let mut out = Vec::with_capacity(count.min(1024));
    let mut r = StoreReader { b: bytes, o: 9 };
    let arr33 = |b: &[u8]| -> [u8; 33] { b.try_into().unwrap() };
    for _ in 0..count {
        let e = r.take(CHSTORE_ENTRY_LEN)?;
        let node_id = arr33(&e[0..33]);
        let dbid = u64::from_le_bytes(e[33..41].try_into().unwrap());
        let mut st = ChannelState {
            funding_sats: u64::from_le_bytes(e[41..49].try_into().unwrap()),
            funding_txid: e[49..81].try_into().unwrap(),
            funding_txout: u16::from_le_bytes(e[81..83].try_into().unwrap()),
            local_to_self_delay: u16::from_le_bytes(e[83..85].try_into().unwrap()),
            remote_to_self_delay: u16::from_le_bytes(e[85..87].try_into().unwrap()),
            remote_revocation: arr33(&e[87..120]),
            remote_payment: arr33(&e[120..153]),
            remote_htlc: arr33(&e[153..186]),
            remote_delayed: arr33(&e[186..219]),
            remote_funding: arr33(&e[219..252]),
            option_static_remotekey: e[252] != 0,
            anchor_type: AnchorType::from_byte(e[253], version)?,
            option_tcov: false,
            is_outbound: None,
            local_shutdown_script: Vec::new(),
            remote_shutdown_script: Vec::new(),
            local_shutdown_wallet_index: None,
            revoked_through: None,
            validated_through: None,
            local_split: None,
            remote_split: None,
            validated: Vec::new(),
            pay: PayTrack::default(),
            predates_validation: version < CHSTORE_FIRST_VALIDATING,
            limits: None,
            peer_reached_reserve: false,
            option_credit: false,
            option_sym: false,
            credit: None,
            credit_enforceable: None,
            option_sym_lanes: None,
            lanes: Vec::new(),
            lanes_funding_checked: false,
            option_sym_clock: false,
            clock_issuer: None,
            clock_seed: None,
            broadcast_from: None,
            remote_signed: None,
            local_signed: None,
            close_signed: false,
            closed: false,
            swaps: Vec::new(),
        };
        if version >= 2 {
            st.is_outbound = r.opt_bool()?;
            st.revoked_through = r.opt_u64()?;
            st.validated_through = r.opt_u64()?;
            st.local_shutdown_script = r.script()?;
            st.remote_shutdown_script = r.script()?;
        }
        if version >= 3 {
            st.local_split = r.opt_split()?;
            st.remote_split = r.opt_split()?;
        }
        if version >= 4 {
            let n = r.u8()? as usize;
            if n > MAX_VALIDATED {
                return Err(format!("{n} validated commitments in a channel-store entry"));
            }
            for _ in 0..n {
                let num = r.u64()?;
                let txid: [u8; 32] = r.take(32)?.try_into().unwrap();
                st.validated.push((num, txid));
            }
            st.drop_revoked();
        }
        if version >= 5 {
            st.pay = r.pay(version)?;
        }
        if version >= 6 {
            st.local_shutdown_wallet_index = match r.u8()? {
                0 => None,
                1 => Some(u32::from_le_bytes(r.take(4)?.try_into().unwrap())),
                v => return Err(format!("bad wallet-index flag {v} in channel-store blob")),
            };
        }
        if version >= 8 {
            st.predates_validation = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad predates-validation flag {v} in channel-store blob")),
            };
        }
        if version >= 9 {
            st.limits = match r.u8()? {
                0 => None,
                1 => Some(ChannelLimits {
                    our_dust: r.u64()?,
                    peer_dust: r.u64()?,
                    our_reserve: r.u64()?,
                    peer_reserve: r.u64()?,
                }),
                v => return Err(format!("bad limits flag {v} in channel-store blob")),
            };
            st.peer_reached_reserve = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad reserve flag {v} in channel-store blob")),
            };
        }
        if version >= 10 {
            st.option_tcov = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad channel-type flag {v} in channel-store blob")),
            };
        }
        if version >= 11 {
            st.option_credit = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad credit flag {v} in channel-store blob")),
            };
            st.credit = r.opt_note()?;
            // A store from before the two were kept apart held one note:
            // it is the enforceable one too when it has its preimage.
            st.credit_enforceable = st.credit.filter(|n| n.preimage.is_some());
        }
        if version >= 12 {
            st.option_sym = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad symmetric flag {v} in channel-store blob")),
            };
        }
        if version >= 13 {
            let n = r.u8()? as usize;
            if n > MAX_LANES {
                return Err(format!("{n} lanes in a channel-store blob"));
            }
            for _ in 0..n {
                let asset: [u8; 33] = r.take(33)?.try_into().unwrap();
                let sats = r.u64()?;
                let outnum = match r.u8()? {
                    0 => None,
                    1 => Some(u32::from_le_bytes(r.take(4)?.try_into().unwrap())),
                    v => return Err(format!("bad lane outnum flag {v} in channel-store blob")),
                };
                let pay = r.pay(version)?;
                st.lanes.push(Lane { asset, sats, outnum, pay });
            }
        }
        if version >= 14 {
            st.option_sym_clock = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad settle-clock flag {v} in channel-store blob")),
            };
            st.clock_issuer = match r.u8()? {
                0 => None,
                1 => {
                    let txid: [u8; 32] = r.take(32)?.try_into().unwrap();
                    let vout = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
                    Some((txid, vout))
                }
                v => return Err(format!("bad clock issuer flag {v} in channel-store blob")),
            };
            st.clock_seed = match r.u8()? {
                0 => None,
                1 => Some(u32::from_le_bytes(r.take(4)?.try_into().unwrap())),
                v => return Err(format!("bad clock seed flag {v} in channel-store blob")),
            };
        }
        if version >= 16 {
            st.broadcast_from = match r.u8()? {
                0 => None,
                1 => Some(r.u64()?),
                v => return Err(format!("bad broadcast flag {v} in channel-store blob")),
            };
        }
        if version >= 17 {
            st.remote_signed = r.opt_signed("signed-commitment")?;
            let mut flag = |what: &str| match r.u8() {
                Ok(0) => Ok(false),
                Ok(1) => Ok(true),
                Ok(v) => Err(format!("bad {what} flag {v} in channel-store blob")),
                Err(e) => Err(e),
            };
            st.close_signed = flag("close-signed")?;
            st.closed = flag("closed")?;
        }
        if version >= 18 {
            st.option_sym_lanes = r.opt_bool()?;
            st.local_signed = r.opt_signed("signed-state")?;
            st.credit_enforceable = r.opt_note()?;
        }
        if version >= 19 {
            let n = r.u8()? as usize;
            if n > MAX_SWAPS {
                return Err(format!("{n} swap approvals in a channel-store blob"));
            }
            if st.closed && n > 0 {
                return Err("closed channel cannot carry swap approvals in a channel-store blob".to_string());
            }
            for _ in 0..n {
                let give_asset: [u8; 33] = r.take(33)?.try_into().unwrap();
                let give_msat = r.u64()?;
                let take_asset: [u8; 33] = r.take(33)?.try_into().unwrap();
                let take_msat = r.u64()?;
                let at = r.u64()?;
                let used_bits = r.u8()?;
                if used_bits > 2 {
                    return Err(format!("bad swap used flag {used_bits} in channel-store blob"));
                }
                st.swaps.push(SwapApproval {
                    give_asset,
                    give_msat,
                    take_asset,
                    take_msat,
                    at,
                    used: [(used_bits & 1) != 0, (used_bits & 2) != 0],
                });
            }
        }
        if version >= 20 {
            st.lanes_funding_checked = match r.u8()? {
                0 => false,
                1 => true,
                v => return Err(format!("bad lanes-funding-checked flag {v} in channel-store blob")),
            };
            if st.lanes_funding_checked
                && (st.lanes.is_empty() || st.lanes.iter().any(|l| l.outnum.is_none()))
            {
                return Err(
                    "lanes_funding_checked requires known lanes with output indices in a channel-store blob"
                        .to_string(),
                );
            }
        }
        out.push(((node_id, dbid), st));
    }
    let mut ledger = if version >= 5 { r.ledger()? } else { Ledger::default() };
    let mut closes = Vec::new();
    if version >= 7 {
        let n = r.u16()? as usize;
        if n > MAX_CLOSE_TXIDS {
            return Err(format!("{n} close txids in a channel-store blob"));
        }
        for _ in 0..n {
            closes.push(r.take(32)?.try_into().unwrap());
        }
    }
    if version >= 15 {
        let n = r.u16()? as usize;
        if n > crate::payments::MAX_CHARGED_TXIDS {
            return Err(format!("{n} charged txids in a channel-store blob"));
        }
        for _ in 0..n {
            ledger.charged_txids.push(r.take(32)?.try_into().unwrap());
        }
    }
    if r.o != bytes.len() {
        return Err("channel-store blob has trailing bytes".to_string());
    }
    Ok((out, ledger, closes))
}

/// Decode a BOLT/BOLT channel_type feature bitfield (BOLT-1 big-endian: the
/// last byte holds bits 0..7) into the flags the commitment scripts need:
/// (static_remotekey, anchor type, taproot covenant).
/// `option_static_remotekey` = bit 12/13, `option_anchor_outputs` (deprecated) =
/// 20/21, `option_anchors_zero_fee_htlc_tx` = 22/23, Sequentia's
/// `option_seq_taproot_covenant` = 172/173. Anchors imply static.
/// With both anchor types named, HTLC transactions pay no fee, as in
/// lightningd (`common/htlc_tx.h`).
pub fn parse_channel_type(features: &[u8]) -> (bool, AnchorType, bool) {
    let bit = |n: usize| -> bool {
        if features.is_empty() {
            return false;
        }
        let byte_from_end = n / 8;
        if byte_from_end >= features.len() {
            return false;
        }
        let byte = features[features.len() - 1 - byte_from_end];
        (byte >> (n % 8)) & 1 == 1
    };
    let anchors = if bit(22) || bit(23) {
        AnchorType::ZeroFeeHtlc
    } else if bit(20) || bit(21) {
        AnchorType::AnchorOutputs
    } else {
        AnchorType::None
    };
    let static_remotekey = bit(12) || bit(13) || anchors != AnchorType::None;
    (static_remotekey, anchors, bit(172) || bit(173))
}

/// Whether a channel_type names Sequentia's `option_seq_credit` (bit
/// 176/177), which a taproot-covenant channel may add.
pub fn channel_type_has_credit(features: &[u8]) -> bool {
    let bit = |n: usize| -> bool {
        let byte_from_end = n / 8;
        if byte_from_end >= features.len() {
            return false;
        }
        (features[features.len() - 1 - byte_from_end] >> (n % 8)) & 1 == 1
    };
    bit(176) || bit(177)
}

/// Whether a channel_type names the settle clock (bit 180/181).
pub fn channel_type_has_sym_clock(features: &[u8]) -> bool {
    let bit = |n: usize| -> bool {
        let byte_from_end = n / 8;
        if byte_from_end >= features.len() {
            return false;
        }
        (features[features.len() - 1 - byte_from_end] >> (n % 8)) & 1 == 1
    };
    bit(180) || bit(181)
}

/// Whether a channel_type names the symmetric type of several assets (bit
/// 184/185), whose states settle every lane.
pub fn channel_type_has_sym_lanes(features: &[u8]) -> bool {
    let bit = |n: usize| -> bool {
        let byte_from_end = n / 8;
        if byte_from_end >= features.len() {
            return false;
        }
        (features[features.len() - 1 - byte_from_end] >> (n % 8)) & 1 == 1
    };
    bit(184) || bit(185)
}

/// Whether a channel_type names the symmetric channel type (bit 178/179).
pub fn channel_type_has_sym(features: &[u8]) -> bool {
    let bit = |n: usize| -> bool {
        let byte_from_end = n / 8;
        if byte_from_end >= features.len() {
            return false;
        }
        (features[features.len() - 1 - byte_from_end] >> (n % 8)) & 1 == 1
    };
    bit(178) || bit(179)
}

// ---------------------------------------------------------------------------
// BOLT-3 script builders (pure byte assembly, mirroring `bitcoin/script.c`).
// ---------------------------------------------------------------------------

const OP_0: u8 = 0x00;
const OP_IF: u8 = 0x63;
const OP_NOTIF: u8 = 0x64;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_DROP: u8 = 0x75;
const OP_DUP: u8 = 0x76;
const OP_SWAP: u8 = 0x7c;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_IFDUP: u8 = 0x73;
const OP_CLTV: u8 = 0xb1;
const OP_CSV: u8 = 0xb2;

/// `script_push_bytes` (`bitcoin/script.c`): a minimal push of <76 bytes.
fn push_bytes(s: &mut Vec<u8>, b: &[u8]) {
    // Every push here is a key(33) / hash(20) / small number, always < 76.
    debug_assert!(b.len() < 76);
    s.push(b.len() as u8);
    s.extend_from_slice(b);
}

/// `add_number` (`bitcoin/script.c`): OP_0 / OP_1..OP_16 / minimal LE push.
fn add_number(s: &mut Vec<u8>, num: u32) {
    if num == 0 {
        s.push(0x00);
    } else if num <= 16 {
        s.push(0x50 + num as u8);
    } else {
        let n = (num as u64).to_le_bytes();
        let len = if num <= 0x7F {
            1
        } else if num <= 0x7FFF {
            2
        } else if num <= 0x7F_FFFF {
            3
        } else if num <= 0x7FFF_FFFF {
            4
        } else {
            5
        };
        push_bytes(s, &n[..len]);
    }
}

/// P2WSH scriptPubKey: `OP_0 <32-byte SHA256(wscript)>`.
fn p2wsh(wscript: &[u8]) -> Vec<u8> {
    let h = sha256::Hash::hash(wscript);
    let mut s = Vec::with_capacity(34);
    s.push(OP_0);
    push_bytes(&mut s, &h[..]);
    s
}

/// P2WPKH scriptPubKey: `OP_0 <20-byte HASH160(pubkey)>`.
fn p2wpkh(pubkey: &[u8; 33]) -> Vec<u8> {
    let h = hash160::Hash::hash(pubkey);
    let mut s = Vec::with_capacity(22);
    s.push(OP_0);
    push_bytes(&mut s, &h[..]);
    s
}

/// `bitcoin_wscript_to_local`: the revocable, CSV-delayed to-self script.
fn wscript_to_local(to_self_delay: u16, csv: u32, revocation: &[u8; 33], delayed: &[u8; 33]) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(OP_IF);
    push_bytes(&mut s, revocation);
    s.push(OP_ELSE);
    add_number(&mut s, core::cmp::max(csv, to_self_delay as u32));
    s.push(OP_CSV);
    s.push(OP_DROP);
    push_bytes(&mut s, delayed);
    s.push(OP_ENDIF);
    s.push(OP_CHECKSIG);
    s
}

/// The anchor-channel to_remote witness script for `remote_key` (what a
/// peer's commitment pays this side on an `option_anchors` channel).
pub fn to_remote_anchored_wscript(remote_key: &[u8; 33], csv: u32) -> Vec<u8> {
    wscript_to_remote_anchored(remote_key, csv)
}

/// `bitcoin_wscript_to_remote_anchored`: the anchor-channel to_remote script.
fn wscript_to_remote_anchored(remote_key: &[u8; 33], csv: u32) -> Vec<u8> {
    let mut s = Vec::new();
    push_bytes(&mut s, remote_key);
    s.push(OP_CHECKSIGVERIFY);
    add_number(&mut s, csv);
    s.push(OP_CSV);
    s
}

/// `bitcoin_wscript_anchor`: the 330-sat anchor output witness script.
fn wscript_anchor(funding_key: &[u8; 33]) -> Vec<u8> {
    let mut s = Vec::new();
    push_bytes(&mut s, funding_key);
    s.push(OP_CHECKSIG);
    s.push(OP_IFDUP);
    s.push(OP_NOTIF);
    add_number(&mut s, 16);
    s.push(OP_CSV);
    s.push(OP_ENDIF);
    s
}

fn hash160_of(b: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(b).to_byte_array()
}
fn ripemd160_of(b: &[u8]) -> [u8; 20] {
    ripemd160::Hash::hash(b).to_byte_array()
}

/// `bitcoin_wscript_htlc_offer_ripemd160`: the offered-HTLC witness script.
fn wscript_htlc_offer(
    localhtlc: &[u8; 33],
    remotehtlc: &[u8; 33],
    payment_hash: &[u8; 32],
    revocation: &[u8; 33],
    anchors: bool,
) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(OP_DUP);
    s.push(OP_HASH160);
    push_bytes(&mut s, &hash160_of(revocation));
    s.push(OP_EQUAL);
    s.push(OP_IF);
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    push_bytes(&mut s, remotehtlc);
    s.push(OP_SWAP);
    s.push(OP_SIZE);
    add_number(&mut s, 32);
    s.push(OP_EQUAL);
    s.push(OP_NOTIF);
    s.push(OP_DROP);
    add_number(&mut s, 2);
    s.push(OP_SWAP);
    push_bytes(&mut s, localhtlc);
    add_number(&mut s, 2);
    s.push(OP_CHECKMULTISIG);
    s.push(OP_ELSE);
    s.push(OP_HASH160);
    push_bytes(&mut s, &ripemd160_of(payment_hash));
    s.push(OP_EQUALVERIFY);
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    if anchors {
        add_number(&mut s, 1);
        s.push(OP_CSV);
        s.push(OP_DROP);
    }
    s.push(OP_ENDIF);
    s
}

/// `bitcoin_wscript_htlc_receive_ripemd`: the received-HTLC witness script.
fn wscript_htlc_receive(
    cltv: u32,
    localhtlc: &[u8; 33],
    remotehtlc: &[u8; 33],
    payment_hash: &[u8; 32],
    revocation: &[u8; 33],
    anchors: bool,
) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(OP_DUP);
    s.push(OP_HASH160);
    push_bytes(&mut s, &hash160_of(revocation));
    s.push(OP_EQUAL);
    s.push(OP_IF);
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    push_bytes(&mut s, remotehtlc);
    s.push(OP_SWAP);
    s.push(OP_SIZE);
    add_number(&mut s, 32);
    s.push(OP_EQUAL);
    s.push(OP_IF);
    s.push(OP_HASH160);
    push_bytes(&mut s, &ripemd160_of(payment_hash));
    s.push(OP_EQUALVERIFY);
    add_number(&mut s, 2);
    s.push(OP_SWAP);
    push_bytes(&mut s, localhtlc);
    add_number(&mut s, 2);
    s.push(OP_CHECKMULTISIG);
    s.push(OP_ELSE);
    s.push(OP_DROP);
    add_number(&mut s, cltv);
    s.push(OP_CLTV);
    s.push(OP_DROP);
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    if anchors {
        add_number(&mut s, 1);
        s.push(OP_CSV);
        s.push(OP_DROP);
    }
    s.push(OP_ENDIF);
    s
}

/// Decode an Elements output's explicit value commitment (`0x01 || u64_be`).
/// Returns None for a blinded/confidential value (never on transparent
/// channels), which the caller treats as anomalous.
fn explicit_value(value: &[u8]) -> Option<u64> {
    if value.len() == 9 && value[0] == 0x01 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&value[1..9]);
        Some(u64::from_be_bytes(b))
    } else {
        None
    }
}

/// Decode an output's explicit satoshi value for either network: Elements uses
/// the 9-byte confidential value above; Bitcoin the plain 8-byte LE satoshi
/// stored verbatim in `o.value`. Keeps the value-conservation check correct for
/// a Bitcoin commitment when the validating policy is enabled (enforce mode);
/// the Elements decode is unchanged.
fn output_value(o: &TxOutput, network: Network) -> Option<u64> {
    match network {
        Network::Elements => explicit_value(&o.value),
        Network::Bitcoin => {
            let b: [u8; 8] = o.value.as_slice().try_into().ok()?;
            Some(u64::from_le_bytes(b))
        }
    }
}

/// The reconstructed commitment keyset (public keys only — a validating signer
/// needs no secrets to know what the outputs MUST look like).
struct Keyset {
    self_revocation_key: [u8; 33],
    self_delayed_key: [u8; 33],
    other_payment_key: [u8; 33],
    self_htlc_key: [u8; 33],
    other_htlc_key: [u8; 33],
    to_self_delay: u16,
    self_funding: [u8; 33],
    other_funding: [u8; 33],
}

/// Rebuild the keyset for the commitment of `side`, exactly as
/// `derive_keyset(point, self=basepoints[side], other=basepoints[!side], ...)`
/// (`common/keyset.c`) followed by `commit_tx`'s use of `config[!side].to_self_delay`.
#[allow(clippy::too_many_arguments)]
fn build_keyset(
    kernel: &Kernel,
    st: &ChannelState,
    our_bp: &[[u8; 33]; 5], // [revocation, payment, htlc, delayed, funding]
    side: Side,
    point: &[u8; 33],
    static_remotekey: bool,
) -> Result<Keyset, String> {
    // our_bp order matches kernel::channel_basepoints: rev, pay, htlc, delayed, funding.
    let (our_rev, our_pay, our_htlc, our_delayed, our_funding) =
        (&our_bp[0], &our_bp[1], &our_bp[2], &our_bp[3], &our_bp[4]);

    // (self_*, other_*) per side; `self` = basepoints[side].
    let (
        self_delayed_bp,
        self_htlc_bp,
        other_revocation_bp,
        other_payment_bp,
        other_htlc_bp,
        to_self_delay,
        self_funding,
        other_funding,
    ) = match side {
        Side::Remote => (
            &st.remote_delayed,
            &st.remote_htlc,
            our_rev,
            our_pay,
            our_htlc,
            st.local_to_self_delay, // config[LOCAL].to_self_delay
            st.remote_funding,
            *our_funding,
        ),
        Side::Local => (
            our_delayed,
            our_htlc,
            &st.remote_revocation,
            &st.remote_payment,
            &st.remote_htlc,
            st.remote_to_self_delay, // config[REMOTE].to_self_delay
            *our_funding,
            st.remote_funding,
        ),
    };

    let d = |bp: &[u8; 33]| -> Result<[u8; 33], String> {
        kernel
            .derive_simple_key_pub(bp, point)
            .map_err(|_| "derive_simple_key failed".to_string())
    };

    let self_revocation_key = kernel
        .derive_revocation_key_pub(other_revocation_bp, point)
        .map_err(|_| "derive_revocation_key failed".to_string())?;
    let self_delayed_key = d(self_delayed_bp)?;
    let other_payment_key = if static_remotekey {
        *other_payment_bp
    } else {
        d(other_payment_bp)?
    };
    let self_htlc_key = d(self_htlc_bp)?;
    let other_htlc_key = d(other_htlc_bp)?;

    Ok(Keyset {
        self_revocation_key,
        self_delayed_key,
        other_payment_key,
        self_htlc_key,
        other_htlc_key,
        to_self_delay,
        self_funding,
        other_funding,
    })
}

/// Build the whitelist of every scriptPubKey this commitment may legitimately
/// contain (a superset — trimmed outputs simply won't appear).
fn expected_scripts(ks: &Keyset, st: &ChannelState, side: Side, htlcs: &[Htlc]) -> Vec<Vec<u8>> {
    let mut set: Vec<Vec<u8>> = Vec::new();

    // to_local (revocable, delayed to `side`).
    set.push(p2wsh(&wscript_to_local(
        ks.to_self_delay,
        0,
        &ks.self_revocation_key,
        &ks.self_delayed_key,
    )));

    // to_remote (pays the OTHER side).
    if st.has_anchors() {
        set.push(p2wsh(&wscript_to_remote_anchored(&ks.other_payment_key, 1)));
    } else {
        set.push(p2wpkh(&ks.other_payment_key));
    }

    // Anchors (option_anchors only).
    if st.has_anchors() {
        set.push(p2wsh(&wscript_anchor(&ks.self_funding)));
        set.push(p2wsh(&wscript_anchor(&ks.other_funding)));
    }

    // HTLCs: offered when owned by `side`, otherwise received.
    let side_int = side as u8;
    for h in htlcs {
        let ws = if h.side == side_int {
            wscript_htlc_offer(
                &ks.self_htlc_key,
                &ks.other_htlc_key,
                &h.payment_hash,
                &ks.self_revocation_key,
                st.has_anchors(),
            )
        } else {
            wscript_htlc_receive(
                h.cltv_expiry,
                &ks.self_htlc_key,
                &ks.other_htlc_key,
                &h.payment_hash,
                &ks.self_revocation_key,
                st.has_anchors(),
            )
        };
        set.push(p2wsh(&ws));
    }
    set
}

/// Every output of a transaction spending the funding output is in one
/// explicit asset, the channel's (`st.pay.asset`, once a commitment has
/// recorded it), and its input carries no issuance. The funding output holds
/// one asset; with an issuance on its spend, a transaction could pay this
/// side in a fresh, worthless asset while the channel's own value goes to
/// the peer or the fee, and every check of amounts would still pass. With one
/// asset in every output and no issuance, consensus balance makes it the
/// funding output's. Nothing to check on Bitcoin.
fn check_single_asset(st: &ChannelState, tx: &ElementsTx, what: &str) -> Result<(), String> {
    if tx.network != Network::Elements {
        return Ok(());
    }
    if tx.inputs.iter().any(|i| i.is_issuance) {
        return Err(format!("{what} issues an asset on its funding input"));
    }
    let first = match tx.outputs.first() {
        Some(o) => &o.asset,
        None => return Ok(()),
    };
    for (i, o) in tx.outputs.iter().enumerate() {
        if o.asset.len() != 33 || o.asset[0] != 0x01 {
            return Err(format!("{what} output {i} has a non-explicit asset"));
        }
        if o.asset != *first {
            return Err(format!(
                "{what} pays in two assets: output {i} is in {}, output 0 in {}",
                display_asset(&o.asset),
                display_asset(first)
            ));
        }
    }
    if let Some(crate::payments::AssetKey::Asset(id)) = st.pay.asset {
        if first[1..] != id {
            return Err(format!(
                "{what} pays in asset {}, not the channel's {}",
                display_asset(first),
                display_asset(&[&[0x01u8][..], &id[..]].concat())
            ));
        }
    }
    Ok(())
}

/// A 33-byte explicit asset in display order.
fn display_asset(a: &[u8]) -> String {
    a.iter().skip(1).rev().map(|b| format!("{b:02x}")).collect()
}

/// What a validated commitment pays: this side's split, the peer's main
/// output (0 when trimmed), and the value of the HTLCs it carries that have
/// no output, trimmed as dust (their value is in the commitment's fee).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validated {
    pub split: Split,
    pub theirs: u64,
    pub trimmed: u64,
}

/// The HTLCs a commitment request lists are ones a channel can carry: each
/// offered by one side or the other, at most [`MAX_HTLCS_PER_SIDE`] by each,
/// and none of no value (BOLT 2 allows neither more nor an HTLC of zero).
/// The list is the host's word, and every entry of it counts as an atom of
/// rounding in the balance check, so an inflated one is refused outright.
pub fn check_listed_htlcs(htlcs: &[Htlc]) -> Result<(), String> {
    for (side, who) in [(Side::Local, "this side"), (Side::Remote, "the peer")] {
        let n = htlcs.iter().filter(|h| h.side == side as u8).count();
        if n > MAX_HTLCS_PER_SIDE {
            return Err(format!(
                "it lists {n} HTLCs offered by {who}, more than the {MAX_HTLCS_PER_SIDE} a side \
                 may have in flight"
            ));
        }
    }
    if let Some(h) = htlcs.iter().find(|h| h.side > Side::Remote as u8) {
        return Err(format!("it lists an HTLC offered by neither side (owner {})", h.side));
    }
    if let Some(h) = htlcs.iter().find(|h| h.amount_msat == 0) {
        return Err(format!(
            "it lists an HTLC of no value (payment hash {})",
            hexstr(&h.payment_hash)
        ));
    }
    Ok(())
}

/// FULL commitment validation (used for the peer's commitment and — since it
/// also carries the HTLC set — our own local commitment). Returns what the
/// commitment pays this side, and the peer's main output (0 when trimmed),
/// if the tx is a legitimate commitment for the tracked channel, else
/// Err(reason).
#[allow(clippy::too_many_arguments)]
pub fn validate_commitment(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    side: Side,
    point: &[u8; 33],
    htlcs: &[Htlc],
    tx: &ElementsTx,
) -> Result<Validated, String> {
    check_listed_htlcs(htlcs)?;
    let static_remotekey = st.option_static_remotekey || st.has_anchors();
    let our_bp = kernel.channel_basepoints(node_id, dbid);
    let ks = build_keyset(kernel, st, &our_bp, side, point, static_remotekey)?;
    let whitelist = if st.option_tcov {
        let asset = tcov_channel_asset(st, tx)?;
        tcov_expected_scripts(kernel, st, &our_bp[1], &ks, side, point, htlcs, &asset, Some(tx))?
    } else {
        expected_scripts(&ks, st, side, htlcs)
    };

    // The commitment spends exactly the funding outpoint, once.
    if tx.inputs.len() != 1 {
        return Err(format!(
            "commitment has {} inputs (expected 1 funding input)",
            tx.inputs.len()
        ));
    }
    let inp = &tx.inputs[0];
    if inp.txhash != st.funding_txid || inp.index as u16 != st.funding_txout {
        return Err("commitment input is not the tracked funding outpoint".to_string());
    }
    check_single_asset(st, tx, "the commitment")?;

    // This side's main output: to_local on our commitment, to_remote (the
    // OTHER side's payment script) on the peer's. expected_scripts puts
    // to_local first, to_remote second, then the two anchors.
    let (ours_script, theirs_script) = match side {
        Side::Local => (&whitelist[0], &whitelist[1]),
        Side::Remote => (&whitelist[1], &whitelist[0]),
    };
    let mut theirs = 0u64;
    let anchor_scripts: &[Vec<u8>] = if st.has_anchors() { &whitelist[2..4] } else { &[] };

    // Every output pays to an expected script; total value is conserved.
    let mut total: u128 = 0;
    let mut not_fee: u128 = 0;
    let mut split = Split::default();
    for (i, o) in tx.outputs.iter().enumerate() {
        let v = output_value(o, tx.network)
            .ok_or_else(|| format!("output {i} has a non-explicit (blinded) value"))?;
        total += v as u128;
        if o.script.is_empty() {
            continue; // Elements explicit fee output.
        }
        if !whitelist.iter().any(|s| s.as_slice() == o.script.as_slice()) {
            return Err(format!(
                "output {i} pays to a script not derivable from the channel keys \
                 (value {v}, script {})",
                hexstr(&o.script)
            ));
        }
        not_fee += v as u128;
        if o.script == *ours_script {
            split.ours = split.ours.saturating_add(v);
        } else if o.script == *theirs_script {
            theirs = theirs.saturating_add(v);
        } else if anchor_scripts.iter().any(|s| *s == o.script) {
            split.anchors = split.anchors.saturating_add(v);
        }
    }
    if total > st.funding_sats as u128 {
        return Err(format!(
            "value created: outputs sum {total} > funding {}",
            st.funding_sats
        ));
    }
    split.fee = (st.funding_sats as u128 - not_fee) as u64;

    // The HTLCs listed with no output of their own (script and value) were
    // trimmed: their value is in the fee. Each output pays at most one.
    let first_htlc = if st.has_anchors() { 4 } else { 2 };
    let mut taken = vec![false; tx.outputs.len()];
    let mut trimmed = 0u64;
    let mut without_output: Vec<&Htlc> = Vec::new();
    for (k, h) in htlcs.iter().enumerate() {
        let script = &whitelist[first_htlc + k];
        let atoms = h.amount_msat / 1000;
        let found = tx.outputs.iter().enumerate().position(|(i, o)| {
            !taken[i] && o.script == *script && output_value(o, tx.network) == Some(atoms)
        });
        match found {
            Some(i) => taken[i] = true,
            None => {
                trimmed = trimmed.saturating_add(atoms);
                without_output.push(h);
            }
        }
    }
    check_trimmed(st, side, split.fee, trimmed, &without_output)?;
    check_credit_floor(st, theirs)?;
    Ok(Validated { split, theirs, trimmed })
}

/// The HTLCs a commitment lists without an output are dust there, and not
/// merely said to be. BOLT 3 leaves an HTLC out of a commitment when its
/// amount is under the dust limit of the commitment's owner plus the fee of
/// the HTLC transaction that would spend it, and its value then adds to the
/// commitment's fee. So:
///
///  * together they are at most the commitment's fee (`fee`), where their
///    value is;
///  * each is under the owner's dust limit (`setup_channel` names it: ours
///    for our commitment, the peer's for its own) plus the most an HTLC
///    transaction's fee can be. On a channel with zero-fee HTLC transactions
///    that is nothing. On any other it is what is left of the fee once they
///    are taken out of it: the commitment's own base fee, which at one
///    feerate is never below an HTLC transaction's (a commitment weighs
///    more), so it bounds the second term without taking the host's word
///    for a feerate.
///
/// A channel whose limits the node did not send is held to the first rule
/// only.
fn check_trimmed(
    st: &ChannelState,
    side: Side,
    fee: u64,
    trimmed: u64,
    without_output: &[&Htlc],
) -> Result<(), String> {
    if trimmed > fee {
        return Err(format!(
            "it lists {} HTLCs with no output, {trimmed} atoms in all, but its fee is {fee}: an \
             HTLC left out as dust is in the fee",
            without_output.len()
        ));
    }
    let dust = match st.limits {
        Some(l) => match side {
            Side::Local => l.our_dust,
            Side::Remote => l.peer_dust,
        },
        None => return Ok(()),
    };
    let base_fee = fee - trimmed;
    let (htlc_fee, why) = match st.anchor_type {
        AnchorType::ZeroFeeHtlc => (0, "its HTLC transactions pay no fee".to_string()),
        AnchorType::None | AnchorType::AnchorOutputs => {
            (base_fee, format!("its fee of {base_fee} for the most an HTLC transaction would cost"))
        }
    };
    let ceiling = dust.saturating_add(htlc_fee);
    for h in without_output {
        if h.amount_msat as u128 >= ceiling as u128 * 1000 {
            return Err(format!(
                "it lists an HTLC of {} msat (payment hash {}) with no output, which is not dust: \
                 this commitment leaves out an HTLC under {ceiling} atoms ({dust} of dust limit, \
                 and {why})",
                h.amount_msat,
                hexstr(&h.payment_hash)
            ));
        }
    }
    Ok(())
}

/// On a credit channel, the provider's balance output (`theirs`: this
/// device holds the credit) must be able to pay the latest note this device
/// holds: its CLAIM pays the note out of that output and keeps the rest
/// there, so an output worth less than the note's credit pays none of it.
/// A provider that could move its balance below the credit, by an HTLC or a
/// fee it then lets drop to chain, would take the credit back.
pub fn check_credit_floor(st: &ChannelState, theirs: u64) -> Result<(), String> {
    match &st.credit {
        Some(n) if st.option_credit && theirs < n.credit => Err(format!(
            "it leaves the provider's balance output {theirs}, which cannot pay the {} atoms \
             of credit this device holds",
            n.credit
        )),
        _ => Ok(()),
    }
}

/// The most the provider's balance output can hold on a commitment whose
/// split the device recorded: the funding less this side's own output, the
/// fee and the anchors. HTLC outputs, which the record does not count, only
/// lower it.
fn provider_output_ceiling(st: &ChannelState, split: &Split) -> u64 {
    st.funding_sats.saturating_sub(split.ours).saturating_sub(split.fee).saturating_sub(split.anchors)
}

/// A note is worth what the provider's balance output can pay: its CLAIM
/// takes the credit out of that output and leaves the rest there, so no
/// transaction pays a note for as much as the output holds, or more,
/// whoever signed it. The device acts on its highest note
/// ([`check_credit_floor`], [`credit_owed`], the copy a wallet keeps for the
/// claim), so one that cannot be paid would stand in for every note that
/// can. `credit` must therefore be less than the provider's output can hold
/// on each commitment the device has recorded, ours and the peer's: either
/// can reach the chain. With none recorded there is nothing to hold it to.
pub fn check_credit_payable(st: &ChannelState, credit: u64) -> Result<(), String> {
    for (whose, split) in [("ours", st.local_split), ("the peer's", st.remote_split)] {
        let Some((n, split)) = split else { continue };
        let most = provider_output_ceiling(st, &split);
        if credit >= most {
            return Err(format!(
                "the provider's balance output holds at most {most} atoms on commitment {n} of                  {whose}, which cannot pay a note of {credit}"
            ));
        }
    }
    Ok(())
}

/// Hold the peer to the reserve this side requires of it (BOLT 2: a side's
/// balance may start below it, but once there it does not go below it
/// again). The reserve is what keeps a peer that broadcasts a revoked
/// commitment from losing nothing by it. channeld refuses an update that
/// breaks it; the device refuses a commitment that does, ours or the peer's,
/// so a host that also runs the peer cannot drain the peer's side below it
/// either. `theirs` is the peer's main output on the commitment: on the
/// opener's side the commitment fee is already out of it, and BOLT 2 asks
/// the opener to keep the reserve after the fee. A channel whose limits the
/// node did not send is not checked.
pub fn check_peer_reserve(st: &ChannelState, theirs: u64) -> Result<(), String> {
    match st.limits {
        Some(l) if st.peer_reached_reserve && theirs < l.peer_reserve => Err(format!(
            "it leaves the peer {theirs}, below the reserve of {} it must keep",
            l.peer_reserve
        )),
        _ => Ok(()),
    }
}

/// Note that a commitment paid the peer `theirs`, for [`check_peer_reserve`].
/// Returns whether the record changed.
pub fn note_peer_balance(st: &mut ChannelState, theirs: u64) -> bool {
    match st.limits {
        Some(l) if !st.peer_reached_reserve && theirs >= l.peer_reserve => {
            st.peer_reached_reserve = true;
            true
        }
        _ => false,
    }
}

/// Whether a transaction spending the funding output has the shape BOLT 3
/// gives a commitment: locktime's upper byte 0x20 and the single input's
/// sequence's upper byte 0x80, the two halves of the obscured commitment
/// number. A mutual close (locktime 0, final sequence) does not.
pub fn is_commitment_shaped(tx: &ElementsTx) -> bool {
    tx.inputs.len() == 1 && tx.locktime >> 24 == 0x20 && tx.inputs[0].sequence >> 24 == 0x80
}

/// The commitment number a commitment-shaped transaction carries (BOLT 3:
/// the lower 48 bits of SHA256(opener payment_basepoint || accepter
/// payment_basepoint), XORed into sequence and locktime). Read off the
/// transaction itself, so a host cannot pass an old commitment under the
/// current number. `None` if the transaction is not commitment-shaped or the
/// channel's opener is not known.
pub fn commitment_number(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    tx: &ElementsTx,
) -> Option<u64> {
    if !is_commitment_shaped(tx) {
        return None;
    }
    Some(commitment_number_as(kernel, node_id, dbid, st, tx, st.is_outbound?))
}

/// [`commitment_number`] of a commitment-shaped transaction, with this side
/// the channel's opener or not as `we_opened` says.
fn commitment_number_as(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    tx: &ElementsTx,
    we_opened: bool,
) -> u64 {
    let ours = kernel.channel_basepoints(node_id, dbid)[1];
    let (opener, accepter) = if we_opened {
        (ours, st.remote_payment)
    } else {
        (st.remote_payment, ours)
    };
    let mut pre = Vec::with_capacity(66);
    pre.extend_from_slice(&opener);
    pre.extend_from_slice(&accepter);
    let h = sha256::Hash::hash(&pre).to_byte_array();
    let mut obscurer = 0u64;
    for b in &h[26..32] {
        obscurer = (obscurer << 8) | *b as u64;
    }
    let obscured = ((tx.inputs[0].sequence as u64 & 0x00ff_ffff) << 24)
        | (tx.locktime as u64 & 0x00ff_ffff);
    obscured ^ obscurer
}

/// The number of a commitment, read off the transaction and held to the one
/// the request names (`claimed`). The request's number is the host's word:
/// taken alone, an old commitment could be passed under any number, or a new
/// one under an old number. Returns the number the transaction carries.
///
/// With the channel's opener unknown (a channel armed from the node's data
/// that has seen no `setup_channel`), the obscuring factor has two readings,
/// one per ordering of the two payment basepoints: the request's number must
/// be the transaction's under one of them.
pub fn bound_commitment_number(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    tx: &ElementsTx,
    claimed: u64,
) -> Result<u64, String> {
    if !is_commitment_shaped(tx) {
        return Err("the transaction does not carry a commitment number (BOLT 3 locktime and \
                    sequence)"
            .to_string());
    }
    let read = |we_opened: bool| commitment_number_as(kernel, node_id, dbid, st, tx, we_opened);
    let carried: Vec<u64> = match st.is_outbound {
        Some(o) => vec![read(o)],
        None => vec![read(true), read(false)],
    };
    if carried.contains(&claimed) {
        return Ok(claimed);
    }
    Err(match carried.as_slice() {
        [n] => format!("the request names commitment {claimed}, but the transaction is commitment {n}"),
        _ => format!("the request names commitment {claimed}, which is not the transaction's number"),
    })
}

/// The dust limit a node that does not send the channel's limits gives its
/// own side (`chainparams->dust_limit`): with no limits recorded, an honest
/// close leaves this side's output out only when what is due is under it.
pub const CLOSE_DUST_TOLERANCE: u64 = 546;

/// How much of this side's share a close may leave out as dust: the larger
/// of the channel's two dust limits (a close leaves out an output under the
/// dust limit of the side that builds it), which a node sets in the channel
/// asset at its exchange rate, so a count of atoms means nothing across
/// assets. The node names them, so they are held to one percent of the
/// funding (at least one atom), the share a reserve keeps: a host that
/// named a larger one could otherwise have a close burn this side's share as
/// fee. With no limits recorded, [`CLOSE_DUST_TOLERANCE`].
pub fn close_dust_tolerance(st: &ChannelState) -> u64 {
    match st.limits {
        Some(l) => l.our_dust.max(l.peer_dust).min((st.funding_sats / 100).max(1)),
        None => CLOSE_DUST_TOLERANCE,
    }
}

/// The ceiling on a close fee the device lets the opener's balance pay, as a
/// multiple of the latest validated commitment's fee plus anchors. A close is
/// a smaller transaction than a commitment, so at the commitment's own
/// feerate it costs less than the commitment's fee; four times leaves room
/// for a feerate that rose since the last `update_fee`.
pub const CLOSE_FEE_CEILING_FACTOR: u64 = 4;

/// Mutual-close validation (enforce mode), for SIGN_MUTUAL_CLOSE_TX and for
/// a close-shaped transaction under SIGN_COMMITMENT_TX: lightningd signs the
/// closing transaction it rebroadcasts (`drop_to_chain`, cooperative) with the
/// same message it uses for its own commitment.
///
///  * the single input spends the tracked funding outpoint;
///  * every value is explicit and the outputs do not exceed the funding;
///  * besides the fee, at most two outputs: at most one paying this device's
///    wallet (one of its own wallet scripts, `own`, or `own_close`: the local
///    upfront shutdown script, when it derives from this device's keys), our
///    share; and at most one paying the peer: its recorded upfront shutdown
///    script when `setup_channel` named one, else any one script;
///  * the split: see [`check_close_balance`].
///
/// The local upfront shutdown script alone does not make an output ours:
/// `setup_channel` comes from the host, so a script the device cannot derive
/// could be the host's.
pub fn validate_mutual_close(
    st: &ChannelState,
    own: &std::collections::HashSet<Vec<u8>>,
    own_close: Option<&[u8]>,
    approved: &std::collections::HashSet<Vec<u8>>,
    tx: &ElementsTx,
) -> Result<(), String> {
    if tx.inputs.len() != 1 {
        return Err(format!("close has {} inputs", tx.inputs.len()));
    }
    let inp = &tx.inputs[0];
    if inp.txhash != st.funding_txid || inp.index as u16 != st.funding_txout {
        return Err("close input is not the tracked funding outpoint".to_string());
    }
    check_single_asset(st, tx, "the close")?;
    let (mut total, mut ours, mut theirs) = (0u128, 0usize, 0usize);
    let (mut ours_value, mut theirs_value) = (0u64, 0u64);
    for (i, o) in tx.outputs.iter().enumerate() {
        let v = output_value(o, tx.network)
            .ok_or_else(|| format!("output {i} has a non-explicit value"))?;
        total += v as u128;
        if o.script.is_empty() {
            continue; // fee
        }
        if own.contains(&o.script) || own_close == Some(o.script.as_slice()) || approved.contains(&o.script) {
            ours += 1;
            ours_value = v;
        } else if st.remote_shutdown_script.is_empty()
            || o.script == st.remote_shutdown_script
        {
            theirs += 1;
            theirs_value = v;
        } else {
            return Err(format!(
                "output {i} pays neither this wallet nor the peer's recorded \
                 shutdown script (value {v}, script {})",
                hexstr(&o.script)
            ));
        }
    }
    if ours > 1 || theirs > 1 {
        return Err(format!("close has {ours} outputs to us and {theirs} to the peer"));
    }
    if total > st.funding_sats as u128 {
        return Err(format!("value created: outputs {total} > funding {}", st.funding_sats));
    }
    let fee = st.funding_sats - ours_value - theirs_value;
    check_close_balance(st, (ours == 1).then_some(ours_value), theirs_value, fee)
}

/// The mutual close of a channel of several assets (seqln's
/// `common/close_tx.h`): input 0 the channel's funding output and each
/// further input one of its other lanes', in lane order. Lane 0 (the
/// channel's own asset and the fee) is held exactly as a plain close is
/// ([`validate_mutual_close`]); each further lane must pay this wallet at
/// least the balance its latest states left it, pay the rest to the peer
/// only, add up to the lane's value and pay nothing else. An output in an
/// asset outside the lanes is refused.
pub fn validate_lanes_close(
    st: &ChannelState,
    own: &std::collections::HashSet<Vec<u8>>,
    own_close: Option<&[u8]>,
    approved: &std::collections::HashSet<Vec<u8>>,
    tx: &ElementsTx,
) -> Result<(), String> {
    if st.lanes.is_empty() {
        return Err("the channel holds one asset, the close spends several outputs".to_string());
    }
    if !st.lanes_funding_checked {
        return Err("the channel's funding transaction is not checked yet".to_string());
    }
    if tx.network != Network::Elements || tx.inputs.len() != 1 + st.lanes.len() {
        return Err(format!(
            "the close has {} inputs, not one for each of the channel's {} lanes",
            tx.inputs.len(),
            1 + st.lanes.len()
        ));
    }
    for (l, lane) in st.lanes.iter().enumerate() {
        let inp = &tx.inputs[1 + l];
        let n = lane
            .outnum
            .ok_or_else(|| format!("lane {} has no funding output this device knows", l + 1))?;
        if inp.txhash != st.funding_txid || inp.index != n || inp.is_issuance {
            return Err(format!("input {} is not lane {}'s funding output", 1 + l, l + 1));
        }
    }
    let lane_of = |o: &TxOutput| -> Option<usize> {
        if o.asset.len() != 33 || o.asset[0] != 0x01 {
            return None;
        }
        st.lanes.iter().position(|l| l.asset[..] == o.asset[..])
    };
    // Lane 0: the funding input, the outputs not in a further lane's asset
    // (the fee among them), held as any close.
    let lane0 = ElementsTx {
        version: tx.version,
        inputs: vec![crate::kernel::TxInput {
            txhash: tx.inputs[0].txhash,
            index: tx.inputs[0].index,
            sequence: tx.inputs[0].sequence,
            is_issuance: tx.inputs[0].is_issuance,
            issuance: tx.inputs[0].issuance.clone(),
        }],
        outputs: tx
            .outputs
            .iter()
            .filter(|o| o.script.is_empty() || lane_of(o).is_none())
            .map(|o| TxOutput {
                asset: o.asset.clone(),
                value: o.value.clone(),
                nonce: o.nonce.clone(),
                script: o.script.clone(),
            })
            .collect(),
        locktime: tx.locktime,
        network: tx.network,
    };
    validate_mutual_close(st, own, own_close, approved, &lane0)?;
    for (l, lane) in st.lanes.iter().enumerate() {
        let (mut ours, mut theirs, mut total) = (None, 0usize, 0u64);
        for (i, o) in tx.outputs.iter().enumerate() {
            if o.script.is_empty() || lane_of(o) != Some(l) {
                continue;
            }
            let v = output_value(o, tx.network)
                .ok_or_else(|| format!("output {i} has a non-explicit value"))?;
            total = total.checked_add(v).ok_or("the close overflows")?;
            if own.contains(&o.script) || own_close == Some(o.script.as_slice()) || approved.contains(&o.script) {
                if ours.is_some() {
                    return Err(format!("lane {} pays this wallet twice", l + 1));
                }
                ours = Some(v);
            } else if st.remote_shutdown_script.is_empty() || o.script == st.remote_shutdown_script {
                theirs += 1;
                if theirs > 1 {
                    return Err(format!("lane {} pays the peer twice", l + 1));
                }
            } else {
                return Err(format!(
                    "output {i} pays neither this wallet nor the peer's recorded shutdown script \
                     (lane {}, value {v})",
                    l + 1
                ));
            }
        }
        if total != lane.sats {
            return Err(format!("the close pays {total} atoms of lane {}'s {}", l + 1, lane.sats));
        }
        let due = [&lane.pay.local, &lane.pay.remote]
            .iter()
            .filter_map(|t| t.as_ref().map(|t| t.value))
            .max()
            .ok_or_else(|| format!("no balance of lane {} is known yet", l + 1))?;
        let paid = ours.unwrap_or(0);
        if paid < due {
            return Err(format!(
                "the close pays this wallet {paid} atoms of lane {}, which owes it {due}",
                l + 1
            ));
        }
    }
    Ok(())
}

/// The credit a mutual close must pay this side on top of its balance: the
/// latest note this device holds, on a credit channel.
pub fn credit_owed(st: &ChannelState) -> u64 {
    match &st.credit {
        Some(n) if st.option_credit => n.credit,
        _ => 0,
    }
}

/// Hold a close to this side's balance: the larger of the shares
/// ([`Split::share`]) that the latest of our commitments the device validated
/// and the latest of the peer's it signed give us. A close is negotiated only
/// once neither commitment carries an HTLC (BOLT 2), when the two agree, so a
/// stale record cannot lower the figure an honest close is held to.
///
///  * When this side opened the channel it pays the close fee from its share,
///    up to [`CLOSE_FEE_CEILING_FACTOR`] times the commitment's fee and
///    anchors; the fundee pays none of it. With the opener unknown the fee
///    is deducted (the permissive reading).
///  * The output to this wallet must be at least that share less the fee;
///    it may be absent only when what is due is under the channel's dust
///    limit ([`close_dust_tolerance`]).
///  * The peer's output may not exceed the funding less our share: dust
///    trimmed from us goes to the fee, never to the peer.
///  * With no balance known yet (a store from before balances were
///    recorded, a lost store, or a channel armed from the node), every close
///    is refused: the device cannot tell an honest close from one paying it
///    a single atom until it has validated one of the channel's commitments
///    (or signed one of the peer's), which the next commitment step gives
///    it.
pub fn check_close_balance(
    st: &ChannelState,
    ours_out: Option<u64>,
    theirs_out: u64,
    close_fee: u64,
) -> Result<(), String> {
    let mut known: Option<(u64, u64)> = None; // (share, fee ceiling)
    for (_, sp) in [st.local_split, st.remote_split].into_iter().flatten() {
        let share = sp.share(st.is_outbound);
        let ceiling = CLOSE_FEE_CEILING_FACTOR.saturating_mul(sp.fee.saturating_add(sp.anchors));
        known = Some(match known {
            None => (share, ceiling),
            Some((s, c)) => (s.max(share), c.max(ceiling)),
        });
    }
    let (share, ceiling) = match known {
        // A credit channel's holder is owed its latest note on top of its
        // balance: the close pays it out of the provider's side.
        Some((s, c)) => (s.saturating_add(credit_owed(st)), c),
        None => {
            return Err(format!(
                "no balance is known for the channel yet (the close pays this wallet {}): a \
                 mutual close needs one of its commitments validated first",
                ours_out.map_or("nothing".to_string(), |v| v.to_string())
            ))
        }
    };
    let fee_share = if st.is_outbound == Some(false) { 0 } else { close_fee.min(ceiling) };
    let due = share.saturating_sub(fee_share);
    match ours_out {
        Some(v) if v < due => {
            return Err(format!(
                "the close pays this wallet {v}, below its balance {share} less \
                 {fee_share} of close fee"
            ))
        }
        None if due > close_dust_tolerance(st) => {
            return Err(format!(
                "the close pays this wallet nothing, but its balance is {share} \
                 ({due} after {fee_share} of close fee)"
            ))
        }
        _ => {}
    }
    let theirs_max = st.funding_sats.saturating_sub(share);
    if theirs_out > theirs_max {
        return Err(format!(
            "the close pays the peer {theirs_out}, above its share {theirs_max}"
        ));
    }
    Ok(())
}

/// The anchor output's witnessScript for a funding key (`bitcoin_wscript_anchor`).
/// Exposed for the device signer's `SIGN_ANCHORSPEND` handler, which must build
/// the anchor input's scriptCode + scriptPubKey to locate and sign it.
pub fn anchor_wscript(funding_key: &[u8; 33]) -> Vec<u8> {
    wscript_anchor(funding_key)
}

/// The P2WSH scriptPubKey for a witnessScript (`OP_0 <sha256(wscript)>`). Exposed
/// so the signer can match an anchor input's witness_utxo scriptPubKey.
pub fn p2wsh_spk(wscript: &[u8]) -> Vec<u8> {
    p2wsh(wscript)
}

/// The expected single `to_local` (revocable, CSV-delayed) P2WSH output of a
/// SECOND-STAGE HTLC transaction (htlc-timeout / htlc-success) for the tracked
/// channel `st` on `side` at per-commitment `point`. Unlike a direct wallet
/// sweep, an HTLC tx does NOT pay a wallet address: its lone output is the same
/// revocable-delayed to_local script the commitment uses, rebuilt from the
/// channel keys. Used by the device signer's custody check on the two HTLC-tx
/// handlers (`sign_remote_htlc_tx`, `sign_any_local_htlc_tx`).
pub fn expected_htlc_tx_to_local(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    side: Side,
    point: &[u8; 33],
) -> Result<Vec<u8>, String> {
    let static_remotekey = st.option_static_remotekey || st.has_anchors();
    let our_bp = kernel.channel_basepoints(node_id, dbid);
    let ks = build_keyset(kernel, st, &our_bp, side, point, static_remotekey)?;
    Ok(p2wsh(&wscript_to_local(
        ks.to_self_delay,
        0,
        &ks.self_revocation_key,
        &ks.self_delayed_key,
    )))
}

/// The script of `htlc`'s output on the commitment of `side` at per-commitment
/// `point`, for harnesses that build commitments carrying HTLCs.
pub fn htlc_output_script(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    side: Side,
    point: &[u8; 33],
    htlc: &Htlc,
) -> Result<Vec<u8>, String> {
    let static_remotekey = st.option_static_remotekey || st.has_anchors();
    let our_bp = kernel.channel_basepoints(node_id, dbid);
    let ks = build_keyset(kernel, st, &our_bp, side, point, static_remotekey)?;
    if st.option_tcov {
        let asset = match st.pay.asset {
            Some(AssetKey::Asset(id)) => id,
            _ => return Err("the channel's asset is not recorded yet".to_string()),
        };
        let set = tcov_expected_scripts(
            kernel,
            st,
            &our_bp[1],
            &ks,
            side,
            point,
            std::slice::from_ref(htlc),
            &asset,
            None,
        )?;
        return Ok(set.last().expect("one HTLC").clone());
    }
    Ok(expected_scripts(&ks, st, side, std::slice::from_ref(htlc)).pop().expect("one HTLC"))
}

/// The keys of a taproot-covenant commitment, from its keyset.
fn tcov_keys(ks: &Keyset) -> taproot::TcovKeys {
    taproot::TcovKeys {
        revocation: ks.self_revocation_key,
        self_delayed: ks.self_delayed_key,
        self_htlc: ks.self_htlc_key,
        other_htlc: ks.other_htlc_key,
        other_payment: ks.other_payment_key,
    }
}

/// The asset of a taproot-covenant channel, which its HTLC outputs' covenants
/// name: the one the device recorded from its commitments, else the asset of
/// this commitment's first output ([`check_single_asset`] then holds every
/// other output to it, and consensus holds it to the funding output's).
fn tcov_channel_asset(st: &ChannelState, tx: &ElementsTx) -> Result<[u8; 32], String> {
    if tx.network != Network::Elements {
        return Err("a taproot-covenant channel exists only on a Sequentia chain".to_string());
    }
    if let Some(AssetKey::Asset(id)) = st.pay.asset {
        return Ok(id);
    }
    match tx.outputs.first().map(|o| &o.asset) {
        Some(a) if a.len() == 33 && a[0] == 0x01 => Ok(a[1..].try_into().unwrap()),
        Some(_) => Err("the commitment's output 0 has a non-explicit asset".to_string()),
        None => Err("the commitment has no output".to_string()),
    }
}

/// [`expected_scripts`] for an `option_seq_taproot_covenant` channel, in the
/// same order (to_local, to_remote, then one per HTLC): to_local and the
/// HTLCs are the taproot trees of `crate::taproot`, to_remote the other
/// side's static P2WPKH. An HTLC's covenant names the channel's `asset` and
/// its own output's value, the HTLC's amount in whole atoms.
///
/// On a credit channel (`option_seq_credit`, which this device holds and
/// the peer provides) the provider's balance output carries CLAIM, which
/// names that output's own value: on our commitment it is to_remote, the
/// NUMS tree of CLAIM and PROVIDER; on the provider's, its to_local with
/// CLAIM beside DELAY and REVOKE. It is the output of `tx` whose script is
/// that tree at its own value; with no such output (or no `tx`) the
/// provider's script is empty, which no paying output has.
#[allow(clippy::too_many_arguments)]
fn tcov_expected_scripts(
    kernel: &Kernel,
    st: &ChannelState,
    our_payment: &[u8; 33],
    ks: &Keyset,
    side: Side,
    point: &[u8; 33],
    htlcs: &[Htlc],
    asset: &[u8; 32],
    tx: Option<&ElementsTx>,
) -> Result<Vec<Vec<u8>>, String> {
    let secp = kernel.secp();
    let k = tcov_keys(ks);
    let bad = || "a taproot output cannot be built from the channel keys".to_string();
    let mut set = Vec::with_capacity(2 + htlcs.len());
    let mut to_local = taproot::to_local_tree(secp, &k, point, ks.to_self_delay).ok_or_else(bad)?.script_pubkey();
    let mut to_remote = p2wpkh(&ks.other_payment_key);
    if st.option_credit {
        if st.is_outbound != Some(false) {
            return Err("a credit channel this device opened: it holds credit, it does not provide it".to_string());
        }
        let cp = taproot::CreditParams::new(secp, &st.funding_txid, st.funding_txout, &st.remote_funding, our_payment)
            .ok_or_else(bad)?;
        let provider_spk = |value: u64| match side {
            Side::Local => taproot::credit_to_remote_spk(secp, &ks.other_payment_key, st.local_to_self_delay, &cp, value),
            Side::Remote => taproot::credit_to_local_spk(secp, &k, point, ks.to_self_delay, &cp, value),
        };
        let found = tx.and_then(|tx| {
            tx.outputs.iter().find_map(|o| {
                if o.script.is_empty() {
                    return None;
                }
                let v = output_value(o, tx.network)?;
                (provider_spk(v)? == o.script).then(|| o.script.clone())
            })
        });
        let provider = found.unwrap_or_default();
        match side {
            Side::Local => to_remote = provider,
            Side::Remote => to_local = provider,
        }
    }
    set.push(to_local);
    set.push(to_remote);
    let side_int = side as u8;
    for h in htlcs {
        let x = h.amount_msat / 1000;
        let tree = if h.side == side_int {
            taproot::offered_tree(secp, &k, point, ks.to_self_delay, asset, &h.payment_hash, h.cltv_expiry, x)
        } else {
            taproot::received_tree(secp, &k, point, ks.to_self_delay, asset, &h.payment_hash, h.cltv_expiry, x)
        };
        set.push(tree.ok_or_else(bad)?.script_pubkey());
    }
    Ok(set)
}

/// D on a taproot-covenant channel: the to_local script of OUR commitment at
/// per-commitment `point`, which our HTLC outputs' covenants pay.
pub fn tcov_local_to_local(
    kernel: &Kernel,
    node_id: &[u8; 33],
    dbid: u64,
    st: &ChannelState,
    point: &[u8; 33],
) -> Result<Vec<u8>, String> {
    let our_bp = kernel.channel_basepoints(node_id, dbid);
    let ks = build_keyset(kernel, st, &our_bp, Side::Local, point, true)?;
    taproot::to_local_tree(kernel.secp(), &tcov_keys(&ks), point, ks.to_self_delay)
        .map(|t| t.script_pubkey())
        .ok_or_else(|| "a taproot output cannot be built from the channel keys".to_string())
}

fn hexstr(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
