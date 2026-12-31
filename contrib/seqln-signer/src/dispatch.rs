//! Dispatch of one framed request to a reply, for the pure-derivation subset.
//!
//! This mirrors `signerd_handle` + `hsmd_handle_client_message` for the M2a
//! subset only. Messages outside the subset return the zero-length error
//! sentinel (so non-conformance is obvious). Cases where the reference libhsmd
//! calls `hsmd_status_failed` (fatal) are surfaced as `Outcome::Fatal`, so the
//! binary can exit and close the transport exactly like the oracle does.

use crate::frame::Request;
use crate::hsm_secret::HsmSecret;
use crate::kernel::{self, Kernel};
use crate::payments::{self, AssetKey, Limits, Offered, Plan};
use crate::policy::{self, ChannelState, ChannelStore, Htlc, Policy, Side, Split};
use crate::sym;
use crate::taproot;
use crate::wire::{self, msg, BitcoinTx, Writer};
use bitcoin::secp256k1::SecretKey;

/// The hsmd wire version this device speaks, and the only one it accepts.
/// Below version 6, GET_PER_COMMITMENT_POINT(n) also returns the secret of
/// commitment n - 2, with no revocation behind it: a host that re-initialised
/// the device at an older version could read the secret of a commitment the
/// device has not revoked and still signs for broadcast, and hand it to the
/// peer. So an INIT whose highest offered version is below 6 is refused, the
/// first one and any later one alike, and the device never returns an old
/// secret with a point: a commitment's secret leaves it only through a
/// revocation it validated (REVOKE_COMMITMENT_TX). lightningd offers 5 to 6.
const OUR_MIN_VERSION: u32 = 6;
const OUR_MAX_VERSION: u32 = 6;

/// `enum sighash_type` (`bitcoin/signature.h`).
const SIGHASH_ALL: u32 = 0x01;
/// `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`, used for anchor-channel HTLC sigs.
const SIGHASH_SINGLE_ACP: u32 = 0x03 | 0x80;
/// Wire size of a `hsm_htlc` subtype: side(u8) + amount(u64) + hash(32) + cltv(u32).
const HSM_HTLC_LEN: usize = 1 + 8 + 32 + 4;

/// How many of the node's OWN wallet key indices [0, N) we derive into the sweep
/// custody set. The signer never learns `final_key_idx` (it is not in the
/// setup_channel wire), so the enforce-mode output-ownership check on sweep/
/// penalty handlers is a bounded range-check over indices [0, N). N is generous
/// so an honest sweep is never falsely refused; the set is derived once (OnceCell)
/// because deriving ~N*3 keys per signature would be prohibitive.
const SWEEP_KEY_SCAN: u32 = 5000;

/// The capabilities array from `hsmd_init()`, in the exact order libhsmd emits
/// it, followed by the two preapprove-check caps (`dev_no_preapprove_check` is
/// false in a normal, non-dev node).
const CAPABILITIES: [u32; 27] = [
    28,  // WIRE_HSMD_CHECK_PUBKEY
    56,  // WIRE_HSMD_CHECK_BIP86_PUBKEY
    142, // WIRE_HSMD_SIGN_ANY_DELAYED_PAYMENT_TO_US
    147, // WIRE_HSMD_SIGN_ANCHORSPEND
    149, // WIRE_HSMD_SIGN_HTLC_TX_MINGLE
    29,  // WIRE_HSMD_SIGN_SPLICE_TX
    32,  // WIRE_HSMD_CHECK_OUTPOINT
    34,  // WIRE_HSMD_FORGET_CHANNEL
    40,  // WIRE_HSMD_REVOKE_COMMITMENT_TX
    41,  // WIRE_HSMD_SIGN_BOLT12_2
    45,  // WIRE_HSMD_BIP137_SIGN_MESSAGE
    61,  // WIRE_HSMD_SIGN_TCOV_DELAYED_TO_US
    62,  // WIRE_HSMD_SIGN_TCOV_LOCAL_HTLC
    63,  // WIRE_HSMD_SIGN_TCOV_REMOTE_HTLC_TO_US
    64,  // WIRE_HSMD_SIGN_TCOV_PENALTY
    67,  // WIRE_HSMD_CREDIT_NOTE
    69,  // WIRE_HSMD_SIGN_SYM_KICKOFF
    70,  // WIRE_HSMD_SIGN_SYM_STATE
    72,  // WIRE_HSMD_SIGN_SYM_CLOCK_STATE
    73,  // WIRE_HSMD_CHECK_SYM_CLOCK_FUNDING
    74,  // WIRE_HSMD_CHECK_SYM_LANES_FUNDING
    71,  // WIRE_HSMD_SIGN_SYM_HTLC
    75,  // WIRE_HSMD_SIGN_SYM_LANES_STATE
    77,  // WIRE_HSMD_SIGN_MUTUAL_CLOSE_LANES_TX
    76,  // WIRE_HSMD_APPROVE_SYM_SWAP
    51,  // WIRE_HSMD_PREAPPROVE_INVOICE_CHECK
    52,  // WIRE_HSMD_PREAPPROVE_KEYSEND_CHECK
];

pub enum Outcome {
    Reply(Vec<u8>),
    /// Zero-length error sentinel (unimplemented / malformed request).
    Sentinel,
    /// The M4 validating policy REFUSED to sign (enforce mode). On the wire this
    /// is the same zero-length sentinel as `Sentinel`; the reason is logged so a
    /// theft attempt is visible. This is the security payoff of the signer split.
    Reject(String),
    /// The reference libhsmd would `hsmd_status_failed` here; exit and close.
    Fatal(String),
}

pub struct Signer {
    secret: HsmSecret,
    kernel: Option<Kernel>,
    hsm_version: u32,
    /// M4: per-channel state (from setup_channel), for validating signing.
    store: ChannelStore,
    /// M4: enforce | permissive (default ENFORCE = watchtower custody guard;
    /// permissive is the explicit kill-switch, see `Policy::from_env`).
    policy: Policy,
    /// Watchtower custody fix: the cached set of the node's OWN wallet sweep
    /// scriptPubKeys (p2wpkh + p2tr over key indices [0, SWEEP_KEY_SCAN)), used
    /// by the enforce-mode output-ownership check on the sweep/penalty handlers.
    /// Derived lazily on first use (a pure function of the seed).
    own_sweep_scripts: std::cell::OnceCell<std::collections::HashSet<Vec<u8>>>,
    /// The channel store changed (setup, a channel retired or dropped, arm,
    /// a validated or signed commitment, a revocation) since the host last asked
    /// (`take_channels_dirty`) — the host's cue to re-persist `export_channels`.
    store_dirty: bool,
    /// The (peer node_id, dbid) of the most recent "no tracked channel"
    /// refusal, for the host's one-time re-arm recovery (`take_last_untracked`).
    /// A Cell because the validation paths that detect it take &self.
    last_untracked: std::cell::Cell<Option<([u8; 33], u64)>>,
    /// The payment limits (`crate::payments`); configured by the host, not
    /// persisted.
    limits: Limits,
    /// The current time (Unix seconds), set by the host before each request:
    /// approvals and charges expire against it. Left at 0, nothing expires.
    now: u64,
    /// Why the device would not sign what the current request asked for,
    /// when the reply still goes out (a withdrawal returned unsigned) or the
    /// handler can only answer the sentinel. `handle` turns a sentinel with a
    /// reason into `Outcome::Reject`; the host takes the rest
    /// (`take_refusal`) to log it.
    refusal: std::cell::RefCell<Option<String>>,
    /// Scripts the host named as this wallet's own for a cooperative close
    /// (`approve_close_destination`): a close may pay this side's balance to
    /// one of them as to the node's own wallet. Not persisted.
    close_destinations: std::collections::HashSet<Vec<u8>>,
    /// Payments to addresses outside this wallet that the device's user
    /// approved on the device, each for one spend (`approve_spend`). Not
    /// persisted: an approval not used before a restart is given again.
    spend_approvals: Vec<SpendApproval>,
    /// The chain's genesis hash, from INIT: an Elements taproot signature
    /// hash commits to it.
    genesis: Option<[u8; 32]>,
    /// The taproot-covenant claims SIGN_TCOV_LOCAL_HTLC approved in this
    /// session, as (txid, output index, D): SIGN_HTLC_TX_MINGLE may then
    /// sign the claim's fee coins with D, the covenant's output, at that
    /// index among the outputs. At most [`TCOV_CLAIMS`], the oldest dropped
    /// first. Not persisted: after a restart lightningd builds the claim
    /// again and asks again.
    tcov_claims: std::cell::RefCell<std::collections::VecDeque<([u8; 32], usize, Vec<u8>)>>,
}

/// How many approved taproot-covenant claims the signer remembers.
const TCOV_CLAIMS: usize = 64;

/// A payment to an address outside this wallet that the device's user
/// approved on the device for one spend ([`Signer::approve_spend`]).
#[derive(Clone, Debug)]
struct SpendApproval {
    script: Vec<u8>,
    asset: AssetKey,
    /// The most the spend may pay that script in that asset.
    atoms: u64,
    /// When the user gave it, on the device's clock.
    at: u64,
    /// The transaction the device signed with it. An approval pays one
    /// spend: once used it signs only that transaction again.
    txid: Option<[u8; 32]>,
}

/// How long an approval of an outside address waits for its spend.
pub const SPEND_APPROVAL_SECS: u64 = 600;
/// How many approvals of outside addresses the signer remembers.
const SPEND_APPROVALS: usize = 64;

/// Whether an approval given at `at` has waited too long at `now` (a clock
/// left at 0 expires nothing).
fn approval_expired(at: u64, now: u64) -> bool {
    now != 0 && now.saturating_sub(at) > SPEND_APPROVAL_SECS
}

/// What one transaction lets leave this device, in atoms per asset.
type Losses = std::collections::BTreeMap<AssetKey, u64>;

/// Sums of a transaction's outputs, in atoms per asset. Wide enough that no
/// set of outputs overflows one.
type Amounts = std::collections::BTreeMap<AssetKey, u128>;

/// A wallet coin this device is asked to sign into a transaction: the input
/// that spends it, the value its signature commits to, and its asset when
/// the request carries the transaction that made it
/// ([`Signer::signed_coins`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Coin {
    input: usize,
    amount: u64,
    asset: Option<AssetKey>,
}

/// A commitment the device validated in full, ours or the peer's.
#[derive(Clone)]
struct Checked {
    /// Its number, read off the transaction.
    n: u64,
    txid: [u8; 32],
    /// What it pays this side.
    split: Split,
    /// The peer's main output (0 when trimmed).
    theirs: u64,
    /// The value of the HTLCs it lists that have no output.
    trimmed: u64,
    /// It is the peer's commitment this device already signed under this
    /// number, asked for again: signed as it was, nothing checked or
    /// recorded anew.
    resend: bool,
}

/// How a wallet spend's losses are held to the payment limits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// A withdrawal: what it lets leave counts against what the period has
    /// left, like a payment, and is charged once signed. Wallet coins come
    /// back to the wallet, so a withdrawal can follow a withdrawal: a bound
    /// per transaction would let a host spend the wallet on fees.
    Period,
    /// A transaction that spends something only once (an anchor): what it
    /// lets leave is at most the limit.
    Each,
}

impl Signer {
    /// Construct a signer, reading the policy from `SEQLN_SIGNER_POLICY`
    /// (default ENFORCE; `SEQLN_SIGNER_POLICY=permissive` is the kill-switch).
    pub fn new(secret: HsmSecret) -> Self {
        Self::with_policy(secret, Policy::from_env())
    }

    /// Construct a signer with an explicit policy (used by the tamper test to
    /// force enforce without touching the environment).
    pub fn with_policy(secret: HsmSecret, policy: Policy) -> Self {
        Signer {
            secret,
            kernel: None,
            hsm_version: 0,
            store: ChannelStore::new(),
            policy,
            own_sweep_scripts: std::cell::OnceCell::new(),
            store_dirty: false,
            last_untracked: std::cell::Cell::new(None),
            limits: Limits::default(),
            now: 0,
            refusal: std::cell::RefCell::new(None),
            close_destinations: std::collections::HashSet::new(),
            spend_approvals: Vec::new(),
            genesis: None,
            tcov_claims: std::cell::RefCell::new(std::collections::VecDeque::new()),
        }
    }

    /// Name `script` as one of this wallet's own: a cooperative close may pay
    /// this side's balance to it, held to the same balance and fee as a close
    /// to the node's wallet, and a spend of the node's wallet coins may pay
    /// it as it pays the node's own scripts ([`Self::check_withdrawal`]). The
    /// host is the wallet that derived this device from its own seed (the
    /// browser); it names its own on-chain address before asking the node to
    /// close or send there. Nothing in a frame can add one, so the node
    /// cannot steer a close or a spend to a script of its choosing. Not
    /// persisted: the host names its scripts again after a restart.
    pub fn approve_close_destination(&mut self, script: Vec<u8>) {
        if !script.is_empty() {
            self.close_destinations.insert(script);
        }
    }

    /// The device's user approved, on the device, one spend of the node's
    /// wallet coins paying `script`, an address outside this wallet, at most
    /// `atoms` of `asset` (D45). A withdrawal (SIGN_WITHDRAWAL) may then pay
    /// it, and what it pays there counts against the asset's payment limit
    /// with the fee, as a payment does. The approval pays one spend: the
    /// first transaction the device signs with it is the only one it signs
    /// again, so two transactions on different coins cannot both pay the
    /// address. It waits [`SPEND_APPROVAL_SECS`] for that spend. Only the
    /// user can give it: the page's own confirmation in a browser, the
    /// approvals file on the device for the binary; nothing in a frame can,
    /// so the host's word is never an approval. Not persisted.
    pub fn approve_spend(&mut self, script: Vec<u8>, asset: AssetKey, atoms: u64) {
        if script.is_empty() || atoms == 0 {
            return;
        }
        let now = self.now;
        self.spend_approvals.retain(|a| a.txid.is_some() || !approval_expired(a.at, now));
        if self.spend_approvals.len() >= SPEND_APPROVALS {
            self.spend_approvals.remove(0);
        }
        self.spend_approvals.push(SpendApproval { script, asset, atoms, at: now, txid: None });
    }

    /// Withdraw every approval of an outside address not yet used for a
    /// spend (the user cancelled the payment on the device).
    pub fn cancel_spend_approvals(&mut self) {
        self.spend_approvals.retain(|a| a.txid.is_some());
    }

    /// The approvals of outside addresses the device holds, as (script,
    /// asset, atoms, used for a spend).
    pub fn spend_approvals(&self) -> Vec<(Vec<u8>, AssetKey, u64, bool)> {
        self.spend_approvals.iter().map(|a| (a.script.clone(), a.asset, a.atoms, a.txid.is_some())).collect()
    }

    /// The reason the last request was refused, when its reply was not the
    /// refusal sentinel: a withdrawal the device returned without signing it
    /// (take-and-clear). The host logs it.
    pub fn take_refusal(&mut self) -> Option<String> {
        self.refusal.borrow_mut().take()
    }

    fn refuse(&self, reason: String) {
        *self.refusal.borrow_mut() = Some(reason);
    }

    /// Set the payment limits (the native binary reads them from the
    /// environment, the WASM build from the wallet).
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Set the current time, in Unix seconds.
    pub fn set_now(&mut self, now: u64) {
        self.now = now;
    }

    /// Switch the signing policy at runtime. The browser build has no env, so
    /// the WASM binding calls this to select enforce vs permissive.
    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
    }

    pub fn handle(&mut self, req: &Request) -> Outcome {
        *self.refusal.borrow_mut() = None;
        match self.dispatch(req) {
            // A handler that refused on policy grounds left its reason.
            Outcome::Sentinel => match self.refusal.borrow_mut().take() {
                Some(reason) => Outcome::Reject(reason),
                None => Outcome::Sentinel,
            },
            other => other,
        }
    }

    fn dispatch(&mut self, req: &Request) -> Outcome {
        let t = match wire::peektype(&req.hsmd_msg) {
            Some(t) => t,
            None => return Outcome::Sentinel,
        };

        if t == msg::HSMD_INIT {
            return self.handle_init(&req.hsmd_msg);
        }

        if self.kernel.is_none() {
            // libhsmd: `hsmd was not initialized correctly` -> status_failed.
            return Outcome::Fatal(format!(
                "not initialized, expected INIT ({}), got {}",
                msg::HSMD_INIT,
                t
            ));
        }

        match t {
            msg::HSMD_GET_CHANNEL_BASEPOINTS => self.handle_get_channel_basepoints(&req.hsmd_msg),
            msg::HSMD_GET_PER_COMMITMENT_POINT => {
                self.handle_get_per_commitment_point(req)
            }
            msg::HSMD_ECDH_REQ => self.handle_ecdh(&req.hsmd_msg),
            msg::HSMD_DERIVE_SECRET => self.handle_derive_secret(&req.hsmd_msg),
            msg::HSMD_CHECK_PUBKEY => self.handle_check_pubkey(&req.hsmd_msg),
            msg::HSMD_CHECK_BIP86_PUBKEY => self.handle_check_bip86_pubkey(&req.hsmd_msg),

            // ---- M2b: transaction-signing subset (§4 pure-LN hosted channel) ----
            // M4: commitment signs are the theft vector, so in enforce mode the
            // policy validates every output before signing.
            msg::HSMD_SIGN_COMMITMENT_TX => self.sign_commitment_tx_checked(req),
            msg::HSMD_SIGN_REMOTE_COMMITMENT_TX => self.sign_remote_commitment_tx_checked(req),
            // SIGN_WITHDRAWAL (7): the node signs its OWN wallet inputs of a
            // withdrawal / channel-funding tx (the funder role). A close
            // output among them is held to the close-output rule
            // (`sign_wallet_inputs_into_psbt`).
            msg::HSMD_SIGN_WITHDRAWAL => opt(self.h_sign_withdrawal(&req.hsmd_msg)),
            // SIGN_ANCHORSPEND (147): CPFP-bump a commitment by spending its
            // anchor output (funding-key partial sig) plus the node's own wallet
            // fee inputs. Advertised in CAPABILITIES but previously unhandled.
            msg::HSMD_SIGN_ANCHORSPEND => opt(self.h_sign_anchorspend(&req.hsmd_msg)),
            // SIGN_HTLC_TX_MINGLE (149): the wallet's fee coins of a spend of
            // a commitment output.
            msg::HSMD_SIGN_HTLC_TX_MINGLE => opt(self.h_sign_htlc_tx_mingle(&req.hsmd_msg)),
            // The taproot-covenant channel type's spends (61 to 64).
            msg::HSMD_SIGN_TCOV_DELAYED_TO_US
            | msg::HSMD_SIGN_TCOV_LOCAL_HTLC
            | msg::HSMD_SIGN_TCOV_REMOTE_HTLC_TO_US
            | msg::HSMD_SIGN_TCOV_PENALTY => opt(self.h_sign_tcov(&req.hsmd_msg, t)),
            // A credit note this device's side holds (option_seq_credit).
            msg::HSMD_CREDIT_NOTE => self.credit_note(req),
            // The symmetric channel type (option_seq_symmetric): its kickoff,
            // its states and the claims of its settlement's HTLCs.
            msg::HSMD_SIGN_SYM_KICKOFF => self.sign_sym_kickoff_checked(req),
            msg::HSMD_SIGN_SYM_STATE => self.sign_sym_state_checked(req, false),
            msg::HSMD_SIGN_SYM_HTLC => opt(self.h_sign_sym_htlc(&req.hsmd_msg)),
            // Its settle clock (option_seq_symmetric_clock): the states over
            // the clock, and the funding that issued the marker.
            msg::HSMD_SIGN_SYM_CLOCK_STATE => self.sign_sym_state_checked(req, true),
            msg::HSMD_CHECK_SYM_CLOCK_FUNDING => self.check_sym_clock_funding(req),
            msg::HSMD_CHECK_SYM_LANES_FUNDING => self.check_sym_lanes_funding(req),
            msg::HSMD_SIGN_SYM_LANES_STATE => self.sign_sym_lanes_state_checked(req),
            msg::HSMD_APPROVE_SYM_SWAP => self.approve_sym_swap(req),
            msg::HSMD_SIGN_MUTUAL_CLOSE_LANES_TX => self.sign_mutual_close_lanes_checked(req),
            msg::HSMD_SIGN_MUTUAL_CLOSE_TX => self.sign_mutual_close_tx_checked(req),
            msg::HSMD_SIGN_REMOTE_HTLC_TX => opt(self.h_sign_remote_htlc_tx(req)),
            msg::HSMD_SIGN_ANY_LOCAL_HTLC_TX => opt(self.h_sign_any_local_htlc_tx(&req.hsmd_msg)),
            msg::HSMD_SIGN_REMOTE_HTLC_TO_US => opt(self.h_sign_remote_htlc_to_us(req)),
            msg::HSMD_SIGN_ANY_REMOTE_HTLC_TO_US => {
                opt(self.h_sign_any_remote_htlc_to_us(&req.hsmd_msg))
            }
            msg::HSMD_SIGN_DELAYED_PAYMENT_TO_US => opt(self.h_sign_delayed_payment_to_us(req)),
            msg::HSMD_SIGN_ANY_DELAYED_PAYMENT_TO_US => {
                opt(self.h_sign_any_delayed_payment_to_us(&req.hsmd_msg))
            }
            msg::HSMD_SIGN_PENALTY_TO_US => opt(self.h_sign_penalty_to_us(req)),
            msg::HSMD_SIGN_ANY_PENALTY_TO_US => opt(self.h_sign_any_penalty_to_us(&req.hsmd_msg)),
            msg::HSMD_VALIDATE_COMMITMENT_TX => self.validate_commitment_tx_checked(req),
            msg::HSMD_REVOKE_COMMITMENT_TX => self.revoke_commitment_tx_checked(req),
            msg::HSMD_VALIDATE_REVOCATION => {
                Outcome::Reply(empty_reply(msg::HSMD_VALIDATE_REVOCATION_REPLY))
            }
            msg::HSMD_GET_OUTPUT_SCRIPTPUBKEY => {
                opt(self.h_get_output_scriptpubkey(&req.hsmd_msg))
            }
            msg::HSMD_SIGN_INVOICE => opt(self.h_sign_invoice(&req.hsmd_msg)),
            // `pay` and `keysend` ask before they offer an HTLC; the answer
            // records the payment hash as approved, within the limits.
            msg::HSMD_PREAPPROVE_INVOICE | msg::HSMD_PREAPPROVE_INVOICE_CHECK => {
                self.preapprove(req, t)
            }
            msg::HSMD_PREAPPROVE_KEYSEND | msg::HSMD_PREAPPROVE_KEYSEND_CHECK => {
                self.preapprove(req, t)
            }

            // Gossip signatures. §4 marks these skippable, but a live node still
            // requests them (private-channel channel_update, channel_announce),
            // so a device signer must serve them to keep the node running.
            msg::HSMD_CANNOUNCEMENT_SIG_REQ => opt(self.h_cannouncement_sig(req)),
            msg::HSMD_SIGN_ANY_CANNOUNCEMENT_REQ => opt(self.h_any_cannouncement_sig(&req.hsmd_msg)),
            msg::HSMD_NODE_ANNOUNCEMENT_SIG_REQ => opt(self.h_node_announcement_sig(&req.hsmd_msg)),
            msg::HSMD_CUPDATE_SIG_REQ => opt(self.h_cupdate_sig(&req.hsmd_msg)),

            // Trivial bookkeeping stubs: constant replies (see the `handle_*`
            // stubs in libhsmd.c). We deliberately do not deep-parse; a
            // well-formed request yields the identical constant reply.
            msg::HSMD_NEW_CHANNEL => Outcome::Reply(empty_reply(msg::HSMD_NEW_CHANNEL_REPLY)),
            msg::HSMD_SETUP_CHANNEL => {
                // M4: record the channel's parameters for later validation, then
                // return the identical constant reply (bytes unchanged). A
                // frame that would replace a channel the device already
                // tracks, or set up again one it closed, is refused.
                match self.record_setup_channel(req) {
                    Ok(()) => Outcome::Reply(empty_reply(msg::HSMD_SETUP_CHANNEL_REPLY)),
                    Err(reason) => Outcome::Reject(format!("SETUP_CHANNEL refused: {reason}")),
                }
            }
            msg::HSMD_FORGET_CHANNEL => {
                // The node no longer tracks the channel. The device keeps
                // what it learned about it (`forget_channel`); the reply is
                // libhsmd's either way, since lightningd takes no other.
                self.forget_channel(req);
                Outcome::Reply(empty_reply(msg::HSMD_FORGET_CHANNEL_REPLY))
            }
            msg::HSMD_LOCK_OUTPOINT => Outcome::Reply(empty_reply(msg::HSMD_LOCK_OUTPOINT_REPLY)),
            msg::HSMD_CHECK_OUTPOINT => {
                // handle_check_outpoint always approves: is_buried = true.
                let mut w = Writer::new(msg::HSMD_CHECK_OUTPOINT_REPLY);
                w.bool(true);
                Outcome::Reply(w.into_vec())
            }

            // Everything else is out of the M2a subset.
            _ => Outcome::Sentinel,
        }
    }

    fn kernel(&self) -> &Kernel {
        self.kernel.as_ref().expect("initialized")
    }

    fn handle_init(&mut self, m: &[u8]) -> Outcome {
        let f = match wire::parse_init(m) {
            Some(f) => f,
            None => return Outcome::Sentinel,
        };
        // Checked before anything changes: a refused INIT, the first or a
        // later one, leaves the device as it was.
        if OUR_MIN_VERSION > f.max_version || OUR_MAX_VERSION < f.min_version {
            return Outcome::Fatal(format!(
                "version {}-{} not valid: we need {}-{} (below version 6 a commitment \
                 point carries an old commitment's secret)",
                f.min_version, f.max_version, OUR_MIN_VERSION, OUR_MAX_VERSION
            ));
        }
        let hsm_version = OUR_MAX_VERSION.min(f.max_version);
        let kernel = Kernel::new(
            self.secret.seed.to_vec(),
            f.bip32_pubkey_version,
            f.bip32_privkey_version,
        );

        let mut w = Writer::new(msg::HSMD_INIT_REPLY_V4);
        w.u32(hsm_version);
        w.u16(CAPABILITIES.len() as u16);
        for c in CAPABILITIES {
            w.u32(c);
        }
        w.bytes(&kernel.node_id());
        w.bytes(&kernel.bip32_ext_key_public());
        w.bytes(&kernel.bolt12_pubkey());
        // TLV stream (ascending type order): hsm_secret_type(1), bip86_base(2).
        w.tlv_record(1, &[self.secret.secret_type]);
        w.tlv_record(2, &kernel.bip86_base_ext_key_public());

        self.kernel = Some(kernel);
        self.hsm_version = hsm_version;
        self.genesis = Some(f.genesis);
        Outcome::Reply(w.into_vec())
    }

    fn handle_get_channel_basepoints(&self, m: &[u8]) -> Outcome {
        let (peer_id, dbid) = match wire::parse_get_channel_basepoints(m) {
            Some(v) => v,
            None => return Outcome::Sentinel,
        };
        let bp = self.kernel().channel_basepoints(&peer_id, dbid);
        let mut w = Writer::new(msg::HSMD_GET_CHANNEL_BASEPOINTS_REPLY);
        // towire_basepoints: revocation, payment, htlc, delayed_payment.
        for p in &bp[..4] {
            w.bytes(p);
        }
        // then funding_pubkey.
        w.bytes(&bp[4]);
        Outcome::Reply(w.into_vec())
    }

    fn handle_get_per_commitment_point(&self, req: &Request) -> Outcome {
        let n = match wire::parse_get_per_commitment_point(&req.hsmd_msg) {
            Some(n) => n,
            None => return Outcome::Sentinel,
        };
        // Uses the frame's client context (c->id, c->dbid), not the message.
        let point = self.kernel().per_commitment_point(&req.node_id, req.dbid, n);
        let mut w = Writer::new(msg::HSMD_GET_PER_COMMITMENT_POINT_REPLY);
        w.bytes(&point);
        // old_commitment_secret: never present (version 6; see OUR_MIN_VERSION).
        w.bool(false);
        Outcome::Reply(w.into_vec())
    }

    fn handle_ecdh(&self, m: &[u8]) -> Outcome {
        let point = match wire::parse_ecdh_req(m) {
            Some(p) => p,
            None => return Outcome::Sentinel,
        };
        match self.kernel().ecdh(&point) {
            Ok(ss) => {
                let mut w = Writer::new(msg::HSMD_ECDH_RESP);
                w.bytes(&ss);
                Outcome::Reply(w.into_vec())
            }
            Err(()) => Outcome::Sentinel,
        }
    }

    fn handle_derive_secret(&self, m: &[u8]) -> Outcome {
        let info = match wire::parse_derive_secret(m) {
            Some(i) => i,
            None => return Outcome::Sentinel,
        };
        let secret = self.kernel().derive_secret(&info);
        let mut w = Writer::new(msg::HSMD_DERIVE_SECRET_REPLY);
        w.bytes(&secret);
        Outcome::Reply(w.into_vec())
    }

    fn handle_check_pubkey(&self, m: &[u8]) -> Outcome {
        let (index, their) = match wire::parse_check_pubkey(m, msg::HSMD_CHECK_PUBKEY) {
            Some(v) => v,
            None => return Outcome::Sentinel,
        };
        if index >= 0x8000_0000 {
            return Outcome::Fatal(format!("Index {index} too great"));
        }
        let ours = self.kernel().bip32_child_pubkey(index);
        if ours != their {
            return Outcome::Fatal(format!("BIP32 derivation index {index} differed"));
        }
        let mut w = Writer::new(msg::HSMD_CHECK_PUBKEY_REPLY);
        w.bool(true);
        Outcome::Reply(w.into_vec())
    }

    fn handle_check_bip86_pubkey(&self, m: &[u8]) -> Outcome {
        let (index, their) = match wire::parse_check_pubkey(m, msg::HSMD_CHECK_BIP86_PUBKEY) {
            Some(v) => v,
            None => return Outcome::Sentinel,
        };
        if index >= 0x8000_0000 {
            return Outcome::Fatal(format!("Index {index} too great"));
        }
        let ours = self.kernel().bip86_child_pubkey(index);
        if ours != their {
            return Outcome::Fatal(format!("BIP86 derivation index {index} differed"));
        }
        let mut w = Writer::new(msg::HSMD_CHECK_BIP86_PUBKEY_REPLY);
        w.bool(true);
        Outcome::Reply(w.into_vec())
    }

    // =================================================================
    // M4 validating policy: record channel state, and check commitment
    // signs against it before signing (enforce mode only).
    // =================================================================

    /// Record a channel's parameters from `setup_channel` (keyed by the frame's
    /// peer node_id + dbid), so later commitment signs can be validated.
    /// HSMD_CREDIT_NOTE (67), on a credit channel's client: the latest note
    /// the provider signed this side, with its payment's preimage once
    /// known. The note must name this channel (its id from the funding
    /// outpoint) and carry the credit key's signature (the provider's
    /// funding key, tweaked); a preimage must open its payment hash. The
    /// device keeps the latest, and the latest whose preimage it holds
    /// (`ChannelState::learn_credit`), and from then on refuses a commitment
    /// whose provider output could not pay the latest, and a close that
    /// does not pay it. So the note must also be one the provider's output
    /// can pay on the commitments the device has recorded
    /// (`policy::check_credit_payable`): the signature says what the
    /// provider owes, not that it can pay, and a note for more would take
    /// the place of the notes that can be claimed. In enforce mode a note
    /// that fails a check is refused; otherwise it is acknowledged and not
    /// kept.
    fn credit_note(&mut self, req: &Request) -> Outcome {
        let checked = (|| -> Result<policy::CreditNote, String> {
            let mut r = wire::Reader::new(&req.hsmd_msg);
            let bad = || "malformed CREDIT_NOTE".to_string();
            r.u16().ok_or_else(bad)?;
            let cid = r.arr32().ok_or_else(bad)?;
            let credit = r.u64().ok_or_else(bad)?;
            let payment_hash = r.arr32().ok_or_else(bad)?;
            let sig: [u8; 64] = r.take_bytes(64).ok_or_else(bad)?.try_into().map_err(|_| bad())?;
            let preimage = match r.u8().ok_or_else(bad)? {
                0 => None,
                _ => Some(r.arr32().ok_or_else(bad)?),
            };
            let st = self
                .store
                .get(&req.node_id, req.dbid)
                .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
            if !st.option_credit || st.is_outbound != Some(false) {
                return Err("the channel is not a credit channel this device's side holds".to_string());
            }
            if cid != taproot::channel_id(&st.funding_txid, st.funding_txout) {
                return Err("the note names another channel".to_string());
            }
            let our_payment = self.kernel().channel_basepoints(&req.node_id, req.dbid)[1];
            let cp = taproot::CreditParams::new(
                self.kernel().secp(),
                &st.funding_txid,
                st.funding_txout,
                &st.remote_funding,
                &our_payment,
            )
            .ok_or("the channel has no credit key")?;
            if !taproot::credit_note_check(self.kernel().secp(), &cp.dtag, &cp.credit_key, credit, &payment_hash, &sig) {
                return Err(format!("the note of {credit} is not signed by the provider's credit key"));
            }
            if let Some(p) = preimage {
                if taproot::sha256(&p) != payment_hash {
                    return Err("the preimage does not open the note's payment hash".to_string());
                }
            }
            policy::check_credit_payable(st, credit)?;
            Ok(policy::CreditNote { credit, payment_hash, sig, preimage })
        })();
        match checked {
            Ok(n) => {
                if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
                    if st.learn_credit(n) {
                        self.store_dirty = true;
                    }
                }
                Outcome::Reply(empty_reply(msg::HSMD_CREDIT_NOTE_REPLY))
            }
            Err(reason) if self.policy.is_enforce() => Outcome::Reject(format!("CREDIT_NOTE refused: {reason}")),
            Err(_) => Outcome::Reply(empty_reply(msg::HSMD_CREDIT_NOTE_REPLY)),
        }
    }

    /// The credit notes this device holds: (peer, channel dbid, funding
    /// txid as lightningd holds it, funding output, note), for a wallet to
    /// show what its user is owed and keep a copy. For each credit channel
    /// its latest note, and after it the latest note whose preimage the
    /// device holds when that is another one: the note a claim on chain
    /// needs, which a later note with no preimage does not replace.
    #[allow(clippy::type_complexity)]
    pub fn credit_notes(&self) -> Vec<([u8; 33], u64, [u8; 32], u16, policy::CreditNote)> {
        let mut v: Vec<_> = self
            .store
            .iter()
            .filter(|(_, st)| st.option_credit)
            .flat_map(|((peer, dbid), st)| {
                st.credit_notes()
                    .into_iter()
                    .map(|n| (*peer, *dbid, st.funding_txid, st.funding_txout, n))
            })
            .collect();
        // Stable: each channel's latest note stays ahead of its enforceable one.
        v.sort_by_key(|e| (e.0, e.1));
        v
    }

    /// SETUP_CHANNEL (31): the channel's parameters, from the host. They are
    /// fixed when the channel is funded, and everything the device signs for
    /// the channel is checked against them, so the first frame for a channel
    /// records them and no later one changes them:
    ///
    ///  * for a channel the device closed and the node forgot
    ///    ([`ChannelState::closed`]), every frame is refused: the same keys
    ///    are never set up as a channel again;
    ///  * for a channel it has learned something about (a commitment signed
    ///    or validated, a secret revealed), a frame naming the same
    ///    parameters is a re-send (the proxy replays `setup_channel` to a
    ///    device after every reconnect) and changes nothing, and one naming
    ///    another funding output or amount, opener, delay, key or channel
    ///    type is refused. Were it taken, a host could move the funding
    ///    amount, the keys or the opener under commitments the device already
    ///    tracks, and every balance and number it holds for the channel
    ///    would be read against parameters it was not recorded under;
    ///  * for a channel it has learned nothing about yet
    ///    ([`ChannelState::untouched`]), the frame replaces the record: there
    ///    is nothing a new one could contradict.
    ///
    /// In permissive mode nothing is refused, but the record is protected
    /// the same way. A frame that does not parse leaves the channel
    /// untracked, as before, and in enforce mode its commitment signatures
    /// are then refused (the safe default).
    fn record_setup_channel(&mut self, req: &Request) -> Result<(), String> {
        let Some(mut st) = parse_setup_channel(&req.hsmd_msg) else {
            return Ok(());
        };
        if let Some(old) = self.store.get(&req.node_id, req.dbid) {
            let refusal = if old.closed {
                Some(format!(
                    "channel {} of peer {} was closed and forgotten: this device keeps its \
                     record and sets up no channel under the same keys again",
                    req.dbid,
                    hexbytes(&req.node_id[..4])
                ))
            } else if old.untouched() {
                None
            } else {
                old.parameter_conflict(&st).map(|what| {
                    format!(
                        "it names another {what} than channel {} of peer {}, which this device \
                         already tracks: a channel's parameters are fixed when it is funded",
                        req.dbid,
                        hexbytes(&req.node_id[..4])
                    )
                })
            };
            if let Some(reason) = refusal {
                // The record stays as it is, whatever the policy.
                return if self.policy.is_enforce() { Err(reason) } else { Ok(()) };
            }
            // What this device has learned about the channel since stays
            // (ChannelState::merge_from).
            st.merge_from(old);
            if *old == st {
                // A re-send: nothing to record.
                return Ok(());
            }
        }
        self.store.insert(req.node_id, req.dbid, st);
        self.store_dirty = true;
        Ok(())
    }

    /// FORGET_CHANNEL (34): the node deleted the channel. The peer id + dbid
    /// are in the MESSAGE (this arrives on lightningd's main fd, not a
    /// per-channel client fd).
    ///
    /// The record holds what keeps the channel's funds safe: which
    /// commitments of ours are revoked, which is signed for broadcast, the
    /// balance every commitment is held to. Dropping it on the host's word
    /// would let the host set the channel up again as new, with the first
    /// commitment on each side taken as an unchecked baseline and no
    /// commitment known to be revoked. So the device never drops what it
    /// has learned:
    ///
    ///  * a channel it learned nothing about (an open abandoned before any
    ///    commitment: [`ChannelState::untouched`]) is dropped, which loses
    ///    nothing;
    ///  * a channel it signed a close of (a mutual close, or a commitment
    ///    of ours for broadcast), or one that predates validation and so
    ///    takes no step anyway, is retired: the record stays, marked
    ///    [`ChannelState::closed`], and from then on the device takes no
    ///    commitment step and no `setup_channel` for it;
    ///  * any other channel is live as far as the device knows (the node
    ///    also forgets one its peer closed, or whose funding never
    ///    confirmed), and its record stays as it is. A host that asks to
    ///    forget a live channel gains nothing: every later request is held
    ///    to the same record.
    ///
    /// The reply is the same in each case. lightningd sends this request
    /// when it deletes a channel for any reason and stops on any other
    /// answer, and no honest node asks anything more of a channel it
    /// deleted, so declining shows only in what the device keeps.
    fn forget_channel(&mut self, req: &Request) {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        let _ = r.u16();
        let (Some(node_id), Some(dbid)) = (r.arr33(), r.u64()) else {
            return;
        };
        let Some(st) = self.store.get_mut(&node_id, dbid) else {
            return;
        };
        if st.closed {
            return;
        }
        if st.untouched() {
            self.store.remove(&node_id, dbid);
            self.store_dirty = true;
        } else if st.close_signed || st.broadcast_from.is_some() || st.predates_validation {
            st.closed = true;
            st.swaps.clear();
            self.store_dirty = true;
        } else {
            eprintln!(
                "seqln-signer: FORGET_CHANNEL: keeping the record of channel {dbid} of peer {}: \
                 this device signed no close of it",
                hexbytes(&node_id[..4])
            );
        }
    }

    /// Record + return the standard refusal for a channel the store does not
    /// know, so the host can drive a one-time re-arm (`take_last_untracked`).
    fn untracked(&self, peer_id: &[u8; 33], dbid: u64) -> String {
        self.last_untracked.set(Some((*peer_id, dbid)));
        "no tracked channel (setup_channel not seen)".to_string()
    }

    /// In enforce mode, the refusal for a commitment step on a channel that
    /// predates validation (`ChannelState::predates_validation`): the device
    /// does not know the channel's state before it, and does not take the
    /// host's word for it, so it signs no commitment, ours or the peer's, no
    /// revocation and no close for it. Its peer closes it.
    fn predating(&self, peer_id: &[u8; 33], dbid: u64) -> Option<String> {
        if !self.policy.is_enforce() {
            return None;
        }
        let st = self.store.get(peer_id, dbid)?;
        st.predates_validation.then(|| {
            format!(
                "channel {} of peer {} predates validation: it came from the store of a \
                 device that validated nothing, so this device signs no commitment step for \
                 it; its peer closes it",
                dbid,
                hexbytes(&peer_id[..4])
            )
        })
    }

    /// In enforce mode, the refusal for a commitment step on a channel that
    /// takes none: one the device closed and the node forgot
    /// ([`ChannelState::closed`]), or one that predates validation
    /// ([`Self::predating`]). It signs no commitment of either side for
    /// such a channel, no HTLC transaction of the peer's, no revocation, no
    /// close and no state, and counts no funding output as its own. What a
    /// close already paid this wallet is spent as before: those signatures
    /// need no channel record.
    fn no_step(&self, peer_id: &[u8; 33], dbid: u64) -> Option<String> {
        if !self.policy.is_enforce() {
            return None;
        }
        let st = self.store.get(peer_id, dbid)?;
        if st.closed {
            return Some(format!(
                "channel {} of peer {} was closed and forgotten: this device keeps its record \
                 and signs nothing more for it",
                dbid,
                hexbytes(&peer_id[..4])
            ));
        }
        self.predating(peer_id, dbid)
    }

    /// The channels that predate validation: (peer node_id, dbid, funding
    /// txid in internal order, funding output, funding amount). The host
    /// tells the user these channels are not carried over.
    pub fn predating_channels(&self) -> Vec<([u8; 33], u64, [u8; 32], u16, u64)> {
        self.store
            .predating()
            .into_iter()
            .map(|(&(node_id, dbid), st)| (node_id, dbid, st.funding_txid, st.funding_txout, st.funding_sats))
            .collect()
    }

    // =================================================================
    // Channel-store persistence + recovery (the host's restart contract).
    //
    // `setup_channel` is sent at channel creation and again at every channeld
    // start, but the revocation counters and the recorded balance come only
    // from the commitments the device has seen: a signer that lost them can
    // no longer tell a revoked commitment from the current one. The host of
    // this library persists the store: export after any frame that dirtied
    // it (setup, forget, a validated or signed commitment, a revocation),
    // before the reply leaves, and import on boot. The native binary does so
    // itself (`src/bin/seqln-signer.rs`); the WASM build hands the blob to
    // the wallet. The blob is authenticated by an HMAC keyed from the SEED
    // (domain-separated, no key material inside), so a tampered or foreign
    // blob fails import instead of poisoning validation.
    // =================================================================

    fn chstore_mac_key(&self) -> Vec<u8> {
        kernel::hkdf_sha256(
            32,
            b"seqln-signer chstore mac v1",
            &self.secret.seed,
            b"",
        )
    }

    fn chstore_mac(&self, payload: &[u8]) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.chstore_mac_key())
            .expect("hmac accepts any key length");
        mac.update(payload);
        mac.finalize().into_bytes().into()
    }

    /// The persistable channel store: canonical payload + seed-keyed MAC.
    /// Contains no secrets (funding outpoints + PEER public basepoints only).
    pub fn export_channels(&self) -> Vec<u8> {
        let mut out = policy::encode_channel_store(&self.store);
        let mac = self.chstore_mac(&out);
        out.extend_from_slice(&mac);
        out
    }

    /// Restore a persisted channel store. Entries already tracked live (a real
    /// setup_channel this session) are NOT overwritten, but take the entry's
    /// closed and predates-validation marks. Returns how many entries were
    /// added; a bad MAC or malformed blob is refused whole.
    pub fn import_channels(&mut self, bytes: &[u8]) -> Result<u32, String> {
        if bytes.len() < 32 {
            return Err("channel-store blob too short".to_string());
        }
        let (payload, mac) = bytes.split_at(bytes.len() - 32);
        // Constant-time-ness is irrelevant here (the key holder verifies its
        // own blob), but use the Mac verify anyway.
        {
            use hmac::{Hmac, Mac};
            let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.chstore_mac_key())
                .expect("hmac accepts any key length");
            m.update(payload);
            m.verify_slice(mac)
                .map_err(|_| "channel-store MAC mismatch (foreign or tampered blob)".to_string())?;
        }
        let (entries, ledger, closes) = policy::decode_channel_store(payload)?;
        let mut added = 0u32;
        let mut marked = false;
        for ((node_id, dbid), mut st) in entries {
            let pruned = st.prune_swaps(self.now, self.limits.period_secs);
            match self.store.insert_if_absent(node_id, dbid, st) {
                policy::Imported::Added => {
                    added += 1;
                    marked |= pruned;
                }
                policy::Imported::Marked => marked = true,
                policy::Imported::Unchanged => {}
            }
        }
        let before = self.store.ledger.clone();
        self.store.ledger.merge_from(&ledger);
        let closes_changed = self.store.merge_closes(&closes);
        if added > 0 || marked || self.store.ledger != before || closes_changed {
            self.store_dirty = true;
        }
        Ok(added)
    }

    /// One-time recovery: track a channel from parameters the host read off
    /// the NODE (listpeerchannels) after the persisted blob was lost. Trust-
    /// equivalent to `setup_channel` itself (which also comes via the node);
    /// refuses to overwrite a channel that is already tracked, so a live
    /// baseline can never be replaced through this path. `funding_txid` is in
    /// INTERNAL byte order (the caller reverses a display-order txid).
    #[allow(clippy::too_many_arguments)]
    pub fn arm_channel(
        &mut self,
        node_id: [u8; 33],
        dbid: u64,
        st: ChannelState,
    ) -> Result<bool, String> {
        if st.swaps.len() > policy::MAX_SWAPS {
            return Err(format!("too many swap approvals ({} > {})", st.swaps.len(), policy::MAX_SWAPS));
        }
        if st.swaps.iter().any(|sw| sw.used == [true, true]) {
            return Err("cannot arm a channel with a fully-used swap approval".to_string());
        }
        if st.closed && !st.swaps.is_empty() {
            return Err("cannot arm a closed channel with pending swap approvals".to_string());
        }
        if st.lanes_funding_checked
            && (st.lanes.is_empty() || st.lanes.iter().any(|l| l.outnum.is_none()))
        {
            return Err(
                "cannot arm a channel with lanes_funding_checked set without known lane outputs"
                    .to_string(),
            );
        }
        if self.store.contains(&node_id, dbid) {
            return Ok(false);
        }
        self.store.insert(node_id, dbid, st);
        self.store_dirty = true;
        Ok(true)
    }

    /// Is this (peer, dbid) tracked? (Host-side reconcile/diagnostics.)
    pub fn has_channel(&self, node_id: &[u8; 33], dbid: u64) -> bool {
        self.store.contains(node_id, dbid)
    }

    /// The store changed since last asked (take-and-clear).
    pub fn take_channels_dirty(&mut self) -> bool {
        std::mem::take(&mut self.store_dirty)
    }

    /// The host could not persist the store it took: keep it marked as
    /// changed, so the host refuses every reply until a save succeeds (a
    /// re-sent request that changes nothing would otherwise be answered with
    /// the record of it still unsaved).
    pub fn mark_channels_dirty(&mut self) {
        self.store_dirty = true;
    }

    /// The most recent "no tracked channel" refusal (take-and-clear), as the
    /// host's cue to fetch that channel's parameters and `arm_channel`.
    pub fn take_last_untracked(&mut self) -> Option<([u8; 33], u64)> {
        self.last_untracked.take()
    }

    /// SIGN_COMMITMENT_TX (5): OUR own commitment, or the closing transaction
    /// lightningd rebroadcasts after a mutual close (it signs that with this
    /// same message). Validate by shape, then sign. Reply bytes are unchanged
    /// from M2b on accept.
    fn sign_commitment_tx_checked(&mut self, req: &Request) -> Outcome {
        if let Some((peer, dbid, ..)) = parse_own_commitment(&req.hsmd_msg) {
            if let Some(reason) = self.no_step(&peer, dbid) {
                return Outcome::Reject(format!("SIGN_COMMITMENT_TX refused: {reason}"));
            }
        }
        let mut broadcast = None;
        if self.policy.is_enforce() {
            match self.check_own_commitment(&req.hsmd_msg) {
                Err(reason) => return Outcome::Reject(format!("SIGN_COMMITMENT_TX refused: {reason}")),
                Ok(n) => broadcast = n,
            }
        }
        let reply = self.h_sign_commitment_tx(&req.hsmd_msg);
        if reply.is_some() {
            // A commitment of ours, signed for broadcast: the host holds it
            // fully signed, so its secret never leaves this device (see
            // `revoke_commitment_tx_checked`). lightningd asks only to close.
            if let (Some(n), Some((peer, dbid, ..))) = (broadcast, parse_own_commitment(&req.hsmd_msg)) {
                if let Some(st) = self.store.get_mut(&peer, dbid) {
                    if st.broadcast_from.map_or(true, |b| n < b) {
                        st.broadcast_from = Some(n);
                        self.store_dirty = true;
                    }
                }
            }
            // lightningd signs a completed mutual close with this message
            // too: what it pays this wallet is a close output, and the
            // channel is one this device signed a close of.
            if let Some((peer, dbid, bt, _, _)) = parse_own_commitment(&req.hsmd_msg) {
                if !policy::is_commitment_shaped(&bt.tx) {
                    if self.store.record_close(bt.txid) {
                        self.store_dirty = true;
                    }
                    self.note_close_signed(&peer, dbid);
                }
            }
        }
        opt(reply)
    }

    /// SIGN_MUTUAL_CLOSE_TX (21): closingd's signature on a closing proposal.
    fn sign_mutual_close_tx_checked(&mut self, req: &Request) -> Outcome {
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("SIGN_MUTUAL_CLOSE_TX refused: {reason}"));
        }
        if self.policy.is_enforce() {
            let check = (|| {
                let st = self
                    .store
                    .get(&req.node_id, req.dbid)
                    .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
                let mut r = wire::Reader::new(&req.hsmd_msg);
                r.u16().ok_or("malformed request")?;
                let bt = wire::read_bitcoin_tx(&mut r).ok_or("malformed request")?;
                Self::closes_one_asset(st)?;
                let own_close = self.own_close_script(st);
                policy::validate_mutual_close(st, self.own_sweep_script_set(), own_close.as_deref(),
                    &self.close_destinations, &bt.tx)?;
                self.paid_fee_within_limit(st, &bt.tx, Self::close_fee(st, &bt.tx), "the close's fee")
            })();
            if let Err(reason) = check {
                return Outcome::Reject(format!("SIGN_MUTUAL_CLOSE_TX refused: {reason}"));
            }
        }
        let reply = self.h_sign_mutual_close_tx(req);
        if reply.is_some() {
            // Remember the close: what it pays this wallet is a close output,
            // whose spend the device signs only to its own scripts.
            let mut r = wire::Reader::new(&req.hsmd_msg);
            if let (Some(_), Some(bt)) = (r.u16(), wire::read_bitcoin_tx(&mut r)) {
                if self.store.record_close(bt.txid) {
                    self.store_dirty = true;
                }
            }
            self.note_close_signed(&req.node_id, req.dbid);
        }
        opt(reply)
    }

    /// A close that spends the funding output alone is the close of a
    /// channel of one asset. A channel of several assets closes every lane
    /// in one transaction (SIGN_MUTUAL_CLOSE_LANES_TX), each held to what it
    /// owes this side: a close of its first lane only would be recorded as
    /// the channel's close with the other lanes still unspent.
    fn closes_one_asset(st: &ChannelState) -> Result<(), String> {
        if st.is_lanes() {
            return Err("the channel holds several assets: its close spends every lane's \
                        funding output in one transaction"
                .to_string());
        }
        Ok(())
    }

    /// The device signed a mutual close of the channel: record it in the
    /// channel's own record, where FORGET_CHANNEL reads it
    /// ([`ChannelState::close_signed`]).
    fn note_close_signed(&mut self, peer: &[u8; 33], dbid: u64) {
        if let Some(st) = self.store.get_mut(peer, dbid) {
            if !st.close_signed {
                st.close_signed = true;
                self.store_dirty = true;
            }
        }
    }

    /// REVOKE_COMMITMENT_TX (40): reveal the secret of OUR commitment n. Once
    /// revealed, the peer can take everything if commitment n is ever
    /// broadcast, so in enforce mode the device reveals n only when
    ///  * it has already revealed n (channeld re-sends a revocation after a
    ///    reconnect: the call is idempotent), or
    ///  * n is the next commitment to revoke (never skipping one), and the
    ///    commitment that replaces it, n + 1, has been validated in this
    ///    device's knowledge, so the node keeps a commitment it may broadcast.
    /// A device with no record of the channel's revocations (a store from
    /// before they were recorded, or a channel armed from the node) reveals
    /// only commitment 0 until it has validated a later commitment: it does
    /// not know which commitment is current, so it never takes the host's
    /// word for it. Every reveal advances `revoked_through`, and
    /// SIGN_COMMITMENT_TX refuses any commitment at or below it.
    fn revoke_commitment_tx_checked(&mut self, req: &Request) -> Outcome {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        let n = match (r.u16(), r.u64()) {
            (Some(_), Some(n)) => n,
            _ => return Outcome::Sentinel,
        };
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("REVOKE_COMMITMENT_TX refused: {reason}"));
        }
        if self.policy.is_enforce() {
            let refusal = match self.store.get(&req.node_id, req.dbid) {
                None => Some(self.untracked(&req.node_id, req.dbid)),
                Some(st) => match (st.revoked_through, st.validated_through) {
                    (Some(r), _) if n <= r => None,
                    _ if st.broadcast_from.is_some_and(|b| n >= b) => Some(format!(
                        "commitment {} of ours was signed for broadcast, a close: its secret and \
                         every later one's stay on this device, so the commitment the host holds \
                         fully signed is never a revoked one",
                        st.broadcast_from.unwrap_or(n)
                    )),
                    (Some(r), _) if n > r.saturating_add(1) => Some(format!(
                        "commitment {n} would skip the revocation of {}", r.saturating_add(1)
                    )),
                    (_, Some(v)) if v < n.saturating_add(1) => Some(format!(
                        "commitment {} is not validated (highest {v}): revoking {n} \
                         would leave no commitment to broadcast", n.saturating_add(1)
                    )),
                    (_, Some(_)) => None,
                    (None, None) if n == 0 => None,
                    (_, None) => Some(format!(
                        "no record of this channel's commitments: revoking {n} needs \
                         commitment {} validated first", n.saturating_add(1)
                    )),
                },
            };
            if let Some(reason) = refusal {
                return Outcome::Reject(format!("REVOKE_COMMITMENT_TX refused: {reason}"));
            }
        }
        let reply = self.h_revoke_commitment_tx(req);
        if reply.is_some() {
            if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
                if st.revoked_through.map_or(true, |r| n > r) {
                    st.revoked_through = Some(n);
                    st.drop_revoked();
                    self.store_dirty = true;
                }
            }
        }
        opt(reply)
    }

    /// SIGN_REMOTE_COMMITMENT_TX (19): the PEER's commitment (the pure-LN
    /// fundee's theft vector). Full validation, then sign, and record what it
    /// pays this side (in permissive mode too, when it validates).
    ///
    /// The commitment's number is the one its transaction carries
    /// ([`Self::check_remote_commitment`]). A commitment numbered above the
    /// latest the device signed is the next step and is held to the tracked
    /// balance; the latest one is signed again only as the very transaction
    /// it was, with nothing checked or recorded anew; anything else is
    /// refused.
    fn sign_remote_commitment_tx_checked(&mut self, req: &Request) -> Outcome {
        const WHAT: &str = "SIGN_REMOTE_COMMITMENT_TX refused";
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("{WHAT}: {reason}"));
        }
        let checked = self.check_remote_commitment(req);
        let parsed = parse_remote_commitment(&req.hsmd_msg);
        let plan = match (&checked, &parsed) {
            (Ok(c), Some((bt, _, _, htlcs, _))) if !c.resend => {
                Some(self.payment_plan(&req.node_id, req.dbid, false, c.n, bt, htlcs, &c.split, c.trimmed))
            }
            _ => None,
        };
        if self.policy.is_enforce() {
            let step = match (&checked, &parsed) {
                (Ok(c), _) if c.resend => Ok(()),
                (Ok(c), Some((bt, ..))) => self.check_commitment_step(req, c, &bt.tx, plan.as_ref()),
                (Ok(_), None) => Err("malformed request".to_string()),
                (Err(reason), _) => Err(reason.clone()),
            };
            if let Err(reason) = step {
                return Outcome::Reject(format!("{WHAT}: {reason}"));
            }
        }
        let reply = self.h_sign_remote_commitment_tx(req);
        if let (Some(_), Ok(c)) = (&reply, checked) {
            if !c.resend {
                if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
                    if st.remote_split.map_or(true, |(m, _)| c.n >= m) {
                        st.remote_split = Some((c.n, c.split));
                        self.store_dirty = true;
                    }
                    if st.remote_signed.map_or(true, |(m, _)| c.n >= m) {
                        st.remote_signed = Some((c.n, c.txid));
                        self.store_dirty = true;
                    }
                    if policy::note_peer_balance(st, c.theirs) {
                        self.store_dirty = true;
                    }
                }
                if let Some(Ok(p)) = plan {
                    self.apply_plan(&req.node_id, req.dbid, p);
                }
            }
        }
        opt(reply)
    }

    /// What a commitment the device checked in full must still pass before
    /// it is signed (the peer's) or counted as validated (ours): the peer
    /// keeps its reserve, the fee this side pays is within the payment
    /// limit, and what it leaves this side is the balance the device tracks
    /// (`plan`).
    fn check_commitment_step(
        &self,
        req: &Request,
        c: &Checked,
        tx: &kernel::ElementsTx,
        plan: Option<&Result<Plan, String>>,
    ) -> Result<(), String> {
        let st = self
            .store
            .get(&req.node_id, req.dbid)
            .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
        policy::check_peer_reserve(st, c.theirs)?;
        self.paid_fee_within_limit(st, tx, c.split.fee, "the commitment's fee")?;
        match plan {
            Some(Ok(p)) => self.check_plan(p),
            Some(Err(e)) => Err(e.clone()),
            // Every commitment the device checked has a plan: without one
            // nothing would hold it to the balance.
            None => Err("malformed request".to_string()),
        }
    }

    /// VALIDATE_COMMITMENT_TX (35): OUR own local commitment (carries the HTLC
    /// set). Full validation, then return the usual next-per-commitment reply,
    /// and record the commitment's number, its txid (the one transaction
    /// SIGN_COMMITMENT_TX may sign for it) and what it pays this side.
    fn validate_commitment_tx_checked(&mut self, req: &Request) -> Outcome {
        const WHAT: &str = "VALIDATE_COMMITMENT_TX refused";
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("{WHAT}: {reason}"));
        }
        let checked = self.check_local_commitment(req);
        let parsed = parse_local_commitment(&req.hsmd_msg);
        let plan = match (&checked, &parsed) {
            (Ok(c), Some((bt, htlcs, _))) => {
                Some(self.payment_plan(&req.node_id, req.dbid, true, c.n, bt, htlcs, &c.split, c.trimmed))
            }
            _ => None,
        };
        if self.policy.is_enforce() {
            let step = match (&checked, &parsed) {
                (Ok(c), Some((bt, ..))) => self.check_commitment_step(req, c, &bt.tx, plan.as_ref()),
                (Ok(_), None) => Err("malformed request".to_string()),
                (Err(reason), _) => Err(reason.clone()),
            };
            if let Err(reason) = step {
                return Outcome::Reject(format!("{WHAT}: {reason}"));
            }
        }
        let reply = self.h_validate_commitment_tx(req);
        if reply.is_some() {
            if let (Some((bt, _, n)), Some(st)) = (parsed, self.store.get_mut(&req.node_id, req.dbid)) {
                if st.validated_through.map_or(true, |v| n > v) {
                    st.validated_through = Some(n);
                    self.store_dirty = true;
                }
                if let Ok(c) = &checked {
                    if st.local_split.map_or(true, |(m, _)| n >= m) {
                        st.local_split = Some((n, c.split));
                        self.store_dirty = true;
                    }
                    if policy::note_peer_balance(st, c.theirs) {
                        self.store_dirty = true;
                    }
                    if st.record_validated(n, bt.txid) {
                        self.store_dirty = true;
                    }
                }
            }
            if let Some(Ok(p)) = plan {
                self.apply_plan(&req.node_id, req.dbid, p);
            }
        }
        opt(reply)
    }

    // =================================================================
    // Payment approval and velocity limits (`crate::payments`).
    // =================================================================

    /// PREAPPROVE_INVOICE (38), PREAPPROVE_KEYSEND (39) and their
    /// check-only forms (51, 52): approve the payment hash when the stated
    /// amount, with a routing-fee allowance, fits in what the limit leaves.
    /// An invoice names its asset (`a` on a Sequentia network, bitcoin on a
    /// Bitcoin network), and the amount must fit in that asset's allowance;
    /// a keysend request names none, so at least one channel asset must
    /// have room for it. A check-only request records nothing. The reply
    /// is the one libhsmd gives, with the decision in it.
    fn preapprove(&mut self, req: &Request, t: u16) -> Outcome {
        let parsed = match t {
            msg::HSMD_PREAPPROVE_INVOICE | msg::HSMD_PREAPPROVE_INVOICE_CHECK => {
                parse_preapprove_invoice(&req.hsmd_msg, t == msg::HSMD_PREAPPROVE_INVOICE_CHECK)
                    .map(|(inv, check)| (payments::decode_bolt11(&inv), check))
            }
            _ => parse_preapprove_keysend(&req.hsmd_msg, t == msg::HSMD_PREAPPROVE_KEYSEND_CHECK)
                .map(|(hash, amount, check)| {
                    (Ok(payments::Invoice { hash, amount_msat: Some(amount), asset: None }), check)
                }),
        };
        let reply_type = match t {
            msg::HSMD_PREAPPROVE_INVOICE | msg::HSMD_PREAPPROVE_INVOICE_CHECK => {
                msg::HSMD_PREAPPROVE_INVOICE_REPLY
            }
            _ => msg::HSMD_PREAPPROVE_KEYSEND_REPLY,
        };
        let (decoded, check_only) = match parsed {
            Some(p) => p,
            None => return Outcome::Sentinel,
        };
        let decision = decoded.and_then(|inv| {
            if self.policy.is_enforce() {
                match (t, inv.amount_msat) {
                    (msg::HSMD_PREAPPROVE_KEYSEND | msg::HSMD_PREAPPROVE_KEYSEND_CHECK, Some(amount)) => {
                        self.keysend_fits(amount)?;
                    }
                    _ => self.payment_fits(inv.amount_msat, inv.asset.as_ref())?,
                }
            }
            Ok(inv.hash)
        });
        match decision {
            Ok(hash) => {
                if !check_only {
                    self.store.ledger.prune(self.now, self.limits.period_secs);
                    self.store.ledger.approve(hash, self.now);
                    self.store_dirty = true;
                }
                Outcome::Reply(approve_reply(reply_type, true))
            }
            Err(reason) => {
                eprintln!("seqln-signer: PREAPPROVE declined: {reason}");
                Outcome::Reply(approve_reply(reply_type, false))
            }
        }
    }

    /// Keysend has no asset on the wire. At commitment time,
    /// [`Self::check_plan_charges`] checks each new offer in its actual asset.
    fn keysend_fits(&self, amount: u64) -> Result<(), String> {
        let mut assets = self
            .store
            .iter()
            .filter(|(_, st)| {
                !st.closed && !st.predates_validation && !st.close_signed && st.broadcast_from.is_none()
            })
            .flat_map(|(_, st)| {
                let lanes = if st.lanes_funding_checked { st.lanes.as_slice() } else { &[] };
                st.pay.asset.into_iter().chain(lanes.iter().filter_map(|l| explicit_asset(&l.asset)))
            })
            .peekable();
        let fee = payments::fee_allowance_msat(amount);
        let need = u128::from(amount) + u128::from(fee);
        if assets.peek().is_none() {
            // payment_fits would reconsider the channels filtered out above.
            if let Some(limit) = self.limits.unnamed_limit_atoms().map(|a| a.saturating_mul(1000)) {
                if need > u128::from(limit) {
                    return Err(format!(
                        "a keysend of {amount} msat (with {fee} of fee allowance) is over the limit of \
                         {limit} msat per {} s",
                        self.limits.period_secs
                    ));
                }
            }
            return Ok(());
        }
        if assets.any(|asset| {
            self.store.ledger.remaining_msat(&self.limits, &asset, self.now)
                .map_or(true, |left| need <= u128::from(left))
        }) {
            return Ok(());
        }
        Err(format!(
            "a keysend of {amount} msat (with {fee} of fee allowance) exceeds the remaining \
             allowance of every channel asset"
        ))
    }

    /// Whether a payment of `amount_msat` (and its fee allowance) fits: in
    /// what `asset` has left this period when the payment names its asset,
    /// else in what every channel asset has left.
    fn payment_fits(&self, amount_msat: Option<u64>, asset: Option<&AssetKey>) -> Result<(), String> {
        let a = match amount_msat {
            Some(a) => a,
            None => return Ok(()),
        };
        let need = a.saturating_add(payments::fee_allowance_msat(a));
        if let Some(asset) = asset {
            if let Some(left) = self.store.ledger.remaining_msat(&self.limits, asset, self.now) {
                if need > left {
                    return Err(format!(
                        "a payment of {a} msat of asset {} (with {} of fee allowance) does not fit \
                         in the {left} msat left this period for that asset",
                        asset.display(),
                        need - a
                    ));
                }
            }
            return Ok(());
        }
        let assets = self.store.assets();
        if assets.is_empty() {
            if let Some(l) = self.limits.unnamed_limit_atoms().map(|x| x.saturating_mul(1000)) {
                if need > l {
                    return Err(format!(
                        "a payment of {a} msat (with {} of fee allowance) is over the limit of \
                         {l} msat per {} s",
                        need - a,
                        self.limits.period_secs
                    ));
                }
            }
            return Ok(());
        }
        for asset in assets {
            if let Some(left) = self.store.ledger.remaining_msat(&self.limits, &asset, self.now) {
                if need > left {
                    return Err(format!(
                        "a payment of {a} msat (with {} of fee allowance) does not fit in the \
                         {left} msat left this period for asset {}",
                        need - a,
                        asset.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// What a commitment this device is about to sign (the peer's) or
    /// validate (ours) means for payments.
    #[allow(clippy::too_many_arguments)]
    fn payment_plan(
        &self,
        peer: &[u8; 33],
        dbid: u64,
        local: bool,
        n: u64,
        bt: &BitcoinTx,
        htlcs: &[Htlc],
        sp: &Split,
        trimmed: u64,
    ) -> Result<Plan, String> {
        let st = self.store.get(peer, dbid).ok_or_else(|| self.untracked(peer, dbid))?;
        let asset = commitment_asset(&bt.tx)?;
        let offered: Vec<Offered> = htlcs
            .iter()
            .filter(|h| h.side == Side::Local as u8)
            .map(|h| Offered { amount_msat: h.amount_msat, hash: h.payment_hash, cltv: h.cltv_expiry })
            .collect();
        let offered_atoms = offered.iter().fold(0u64, |s, h| s.saturating_add(h.amount_msat / 1000));
        // What the commitment leaves this side: its main output, the fee and
        // anchors when it opened the channel, and every HTLC it offered,
        // trimmed or not. A trimmed HTLC's value is in the fee, whoever
        // offered it, so it is taken out of the opener's fee: this side's
        // value then moves only with HTLCs, whatever is trimmed, and a fee
        // change moves it not at all.
        let mut value = sp.share(st.is_outbound).saturating_add(offered_atoms);
        if st.is_outbound == Some(true) {
            value = value.saturating_sub(trimmed);
        }
        st.pay.plan(local, n, asset, value, offered, htlcs.len())
    }

    /// What a commitment or state leaves this side is the balance the
    /// device tracks, every HTLC it newly offers carries an approved payment
    /// hash, and what it pays away fits in the asset's allowance.
    fn check_plan(&self, plan: &Plan) -> Result<(), String> {
        if let Some(refusal) = plan.balance.and_then(|b| b.refusal()) {
            return Err(refusal);
        }
        self.check_plan_charges(plan)
    }

    /// [`Self::check_plan`] without the balance: for the one lane a swap
    /// this device approved gives from, whose shortfall is that leg. The
    /// plan charges it, and the charge must fit the allowance like any
    /// other.
    fn check_plan_charges(&self, plan: &Plan) -> Result<(), String> {
        for h in &plan.new_offered {
            if !self.store.ledger.is_approved(&h.hash, self.now, self.limits.period_secs) {
                return Err(format!(
                    "it adds an HTLC we offer ({} msat, payment hash {}) for a payment that was \
                     not approved",
                    h.amount_msat,
                    hexbytes(&h.hash)
                ));
            }
        }
        self.store.ledger.check_spend(&self.limits, &plan.asset, plan.charge_msat, self.now)
    }

    /// Record a signed or validated commitment's plan: the channel's
    /// tracking, and the charge (in enforce mode).
    fn apply_plan(&mut self, peer: &[u8; 33], dbid: u64, plan: Plan) {
        if let Some(st) = self.store.get_mut(peer, dbid) {
            if st.pay != plan.track {
                st.pay = plan.track;
                self.store_dirty = true;
            }
        }
        if self.policy.is_enforce() && plan.charge_msat > 0 {
            self.store.ledger.prune(self.now, self.limits.period_secs);
            self.store.ledger.charge(plan.asset, plan.charge_msat, self.now);
            self.store_dirty = true;
        }
    }

    /// Each kind of channel has one form of state, and the device signs a
    /// channel's states in that form only. A symmetric channel has states
    /// (SIGN_SYM_STATE, SIGN_SYM_CLOCK_STATE or SIGN_SYM_LANES_STATE, each
    /// for its own type: [`Self::sym_form`]) and no commitment transaction:
    /// one signed for it would spend the funding output past the kickoff,
    /// by rules the channel does not run on.
    fn has_commitments(st: &ChannelState) -> Result<(), String> {
        if st.option_sym {
            return Err("the channel is a symmetric channel: it has states, and no commitment \
                        transaction is signed or validated for it"
                .to_string());
        }
        Ok(())
    }

    /// The one form a symmetric channel's states are signed in, by its
    /// type, which `setup_channel` fixed:
    ///
    ///  * a channel of several assets ([`ChannelState::is_lanes`]): the
    ///    lanes form only (SIGN_SYM_LANES_STATE), which settles every lane.
    ///    A plain state commits to the channel asset's outputs alone, and
    ///    one settlement spends every lane's output: whoever published it
    ///    would take all the other lanes hold;
    ///  * a settle-clock channel: the clock form only
    ///    (SIGN_SYM_CLOCK_STATE). Its capacity sits in the clock, which
    ///    pays anywhere once the marker's state is settled, and only the
    ///    clock form's update keeps the marker from a settlement that does
    ///    not bind the clock;
    ///  * any other symmetric channel: the plain form only (SIGN_SYM_STATE).
    ///
    /// The three forms share the update tag, so on chain a signature for
    /// one form satisfies another form's update: the device is what keeps
    /// them apart, and a channel naming two types gets no state at all.
    fn sym_form(st: &ChannelState, asked: SymForm) -> Result<(), String> {
        if !st.option_sym {
            return Err("the channel is not a symmetric channel".to_string());
        }
        let own = match (st.is_lanes(), st.option_sym_clock) {
            (true, true) => {
                return Err("the channel names both several assets and a settle clock: no state \
                            has both forms"
                    .to_string())
            }
            (true, false) => SymForm::Lanes,
            (false, true) => SymForm::Clock,
            // A record that does not know yet whether the channel holds
            // several assets takes the lanes form too: its first such state
            // records the lanes, and the channel is one of several assets
            // from then on.
            (false, false) if asked == SymForm::Lanes && st.option_sym_lanes.is_none() => SymForm::Lanes,
            (false, false) => SymForm::Plain,
        };
        if own == asked {
            return Ok(());
        }
        Err(match own {
            SymForm::Lanes => "the channel holds several assets: only a state that settles every \
                               lane is signed for it (SIGN_SYM_LANES_STATE)",
            SymForm::Clock => "a settle-clock channel's state is signed over its clock \
                               (SIGN_SYM_CLOCK_STATE)",
            SymForm::Plain if asked == SymForm::Clock => "the channel has no settle clock",
            SymForm::Plain => "the channel holds one asset: its states name no lanes (SIGN_SYM_STATE)",
        }
        .to_string())
    }

    /// Full validation of a peer commitment (`side = REMOTE`): its number,
    /// what it pays this side and the peer's main output.
    ///
    /// The number is read off the transaction (BOLT 3 obscures it into the
    /// locktime and sequence) and the request must name the same one: taken
    /// from the request alone, a host could pass a new commitment under an
    /// old number, where nothing held it to the balance. Against the latest
    /// commitment of the peer's the device signed:
    ///
    ///  * an earlier number is refused. Every signature on a peer commitment
    ///    is one the peer can broadcast, and one with no later commitment to
    ///    hold it to could pay the peer the whole channel;
    ///  * the same number is signed again only for the transaction the
    ///    device signed under it (channeld re-sends a commitment its peer
    ///    did not acknowledge, byte for byte). Any other transaction under
    ///    that number is refused: the peer would hold two commitments of one
    ///    number, and revoking one leaves the other unpunishable;
    ///  * a later number is the channel's next step.
    fn check_remote_commitment(&self, req: &Request) -> Result<Checked, String> {
        let st = self
            .store
            .get(&req.node_id, req.dbid)
            .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
        Self::has_commitments(st)?;
        let (bt, remote_funding, remote_per_commit, htlcs, commit_num) =
            parse_remote_commitment(&req.hsmd_msg)
                .ok_or_else(|| "malformed request".to_string())?;
        if remote_funding != st.remote_funding {
            return Err("remote_funding_key differs from setup_channel".to_string());
        }
        let n = policy::bound_commitment_number(self.kernel(), &req.node_id, req.dbid, st, &bt.tx, commit_num)?;
        let v = policy::validate_commitment(
            self.kernel(),
            &req.node_id,
            req.dbid,
            st,
            Side::Remote,
            &remote_per_commit,
            &htlcs,
            &bt.tx,
        )?;
        let latest = [
            st.remote_signed.map(|(m, _)| m),
            st.remote_split.map(|(m, _)| m),
            st.pay.remote.as_ref().map(|t| t.n),
        ]
        .into_iter()
        .flatten()
        .max();
        let mut resend = false;
        match latest {
            Some(m) if n < m => {
                return Err(format!(
                    "commitment {n} of the peer's comes before commitment {m}, the latest this \
                     device signed: it signs no earlier one again"
                ));
            }
            Some(m) if n == m => match st.remote_signed {
                Some((k, txid)) if k == n && txid == bt.txid => resend = true,
                Some((k, txid)) if k == n => {
                    return Err(format!(
                        "this device already signed commitment {n} of the peer's as transaction \
                         {}; {} is another, and it signs one transaction for each number",
                        display_txid(&txid),
                        display_txid(&bt.txid)
                    ));
                }
                _ => {
                    return Err(format!(
                        "this device signed commitment {n} of the peer's before it kept the \
                         transaction it signs under each number, so it cannot tell this one is \
                         the same: it signs the peer's next commitment, {}, and no other",
                        n.saturating_add(1)
                    ));
                }
            },
            _ => {}
        }
        Ok(Checked {
            n,
            txid: bt.txid,
            split: v.split,
            theirs: v.theirs,
            trimmed: v.trimmed,
            resend,
        })
    }

    /// Full validation of our local commitment (`side = LOCAL`); the point is
    /// OUR per-commitment point at `commit_num`, derived from our shaseed.
    /// The peer's signature on it must verify against the channel's remote
    /// funding key: a commitment counts as validated, for the revocation
    /// counters and for the balance a close is held to, only when the peer
    /// has committed to it, never on the host's word alone. Its number is
    /// the one the transaction carries, which the request must name, and one
    /// at or below the highest this device revoked is refused: its secret is
    /// out, and it is never a commitment the node may hold again.
    fn check_local_commitment(&self, req: &Request) -> Result<Checked, String> {
        let st = self
            .store
            .get(&req.node_id, req.dbid)
            .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
        Self::has_commitments(st)?;
        let (bt, htlcs, commit_num) =
            parse_local_commitment(&req.hsmd_msg).ok_or_else(|| "malformed request".to_string())?;
        let (sig, sighash) = parse_local_commitment_sig(&req.hsmd_msg)
            .ok_or_else(|| "malformed request (no peer signature)".to_string())?;
        if !self.peer_funding_sig_verifies(&req.node_id, req.dbid, st, &bt, &sig, sighash) {
            return Err(format!(
                "the peer's signature on commitment {commit_num} does not verify"
            ));
        }
        let n = policy::bound_commitment_number(self.kernel(), &req.node_id, req.dbid, st, &bt.tx, commit_num)?;
        if let Some(r) = st.revoked_through {
            if n <= r {
                return Err(format!("commitment {n} is revoked (secrets revealed through {r})"));
            }
        }
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let point = self.kernel().per_commit_point_at(&s.shaseed, n);
        let v = policy::validate_commitment(
            self.kernel(),
            &req.node_id,
            req.dbid,
            st,
            Side::Local,
            &point,
            &htlcs,
            &bt.tx,
        )?;
        Ok(Checked {
            n,
            txid: bt.txid,
            split: v.split,
            theirs: v.theirs,
            trimmed: v.trimmed,
            resend: false,
        })
    }

    /// Whether `sig` is the peer's signature, by the channel's remote funding
    /// key, over input 0 of `bt` spending the 2-of-2 funding output (the
    /// sighash read from the PSBT's funding value, as for our own signature).
    fn peer_funding_sig_verifies(
        &self,
        peer_id: &[u8; 33],
        dbid: u64,
        st: &ChannelState,
        bt: &BitcoinTx,
        sig: &[u8; 64],
        sighash: u8,
    ) -> bool {
        let s = self.kernel().channel_secrets(peer_id, dbid);
        let local_funding = self.kernel().pubkey_of(&s.funding);
        let wscript = self.kernel().funding_wscript(&local_funding, &st.remote_funding);
        let hash = match bt.tx.network {
            kernel::Network::Elements => match wire::psbt_input_value9(&bt.psbt, 0) {
                Some(v) => kernel::elements_sighash_sw_v0(&bt.tx, 0, &wscript, &v, sighash as u32),
                None => return false,
            },
            kernel::Network::Bitcoin => match wire::psbt_input_value_sats_le(&bt.psbt, 0) {
                Some(v) => kernel::bitcoin_sighash_sw_v0(&bt.tx, 0, &wscript, &v, sighash as u32),
                None => return false,
            },
        };
        self.kernel().verify_hash(&hash, sig, &st.remote_funding)
    }

    /// Validation of a msg-5 request (peer_id + dbid come from the MESSAGE).
    /// This is the signature that lets the host broadcast a commitment of
    /// ours, so a commitment is signed only when it is exactly a transaction
    /// this device validated in full (VALIDATE_COMMITMENT_TX: every output
    /// rebuilt from the channel keys, the peer's signature verified) and has
    /// not revoked: its txid must be in the channel's `validated` record.
    /// lightningd asks for nothing else; msg 5 carries no HTLC list, so a
    /// commitment it did not validate could pay anything to a P2WSH.
    /// Anything else spending the funding output is held to the mutual-close
    /// policy: lightningd signs the closing transaction it rebroadcasts with
    /// this message. A refusal of either reaches lightningd, which logs it
    /// and sends nothing for that transaction.
    fn check_own_commitment(&self, m: &[u8]) -> Result<Option<u64>, String> {
        let (peer_id, dbid, bt, remote_funding, commit_num) =
            parse_own_commitment(m).ok_or_else(|| "malformed request".to_string())?;
        let st = self
            .store
            .get(&peer_id, dbid)
            .ok_or_else(|| self.untracked(&peer_id, dbid))?;
        if remote_funding != st.remote_funding {
            return Err("remote_funding_key differs from setup_channel".to_string());
        }
        if !policy::is_commitment_shaped(&bt.tx) {
            let own_close = self.own_close_script(st);
            if bt.tx.inputs.len() > 1 {
                // The mutual close of a channel of several assets.
                policy::validate_lanes_close(
                    st, self.own_sweep_script_set(), own_close.as_deref(), &self.close_destinations, &bt.tx)?;
            } else {
                Self::closes_one_asset(st)?;
                policy::validate_mutual_close(
                    st, self.own_sweep_script_set(), own_close.as_deref(), &self.close_destinations, &bt.tx)?;
            }
            return self
                .paid_fee_within_limit(st, &bt.tx, Self::close_fee(st, &bt.tx), "the close's fee")
                .map(|()| None);
        }
        let n = policy::commitment_number(self.kernel(), &peer_id, dbid, st, &bt.tx)
            .unwrap_or(commit_num);
        if let Some(r) = st.revoked_through {
            if n <= r {
                return Err(format!(
                    "commitment {n} is revoked (secrets revealed through {r})"
                ));
            }
        }
        if !st.is_validated(&bt.txid) {
            let known: Vec<u64> = st.validated.iter().map(|&(v, _)| v).collect();
            return Err(format!(
                "commitment {n} (txid {}) is not one this device validated \
                 (unrevoked validated commitments: {known:?})",
                display_txid(&bt.txid)
            ));
        }
        Ok(Some(n))
    }

    // =================================================================
    // M2b transaction-signing handlers. Each returns Some(reply_bytes) or
    // None (-> zero-length sentinel, matching a malformed/unsupported input;
    // real captured requests are always well-formed and produce a reply).
    // =================================================================

    // =================================================================
    // Watchtower custody fix (enforce mode): every sweep/penalty/HTLC sign
    // must pay only the node's OWN outputs, so a compromised host cannot get
    // a self-paying sweep signed. Model on check_own/remote/local_commitment.
    // =================================================================

    /// The cached set of the node's OWN wallet sweep scriptPubKeys: for each key
    /// index in [0, SWEEP_KEY_SCAN) the p2wpkh(bip86 pubkey) [Elements sweep
    /// dest], the bip86 p2tr output [Bitcoin sweep dest], and — defensively —
    /// p2wpkh(legacy m/0/0/idx pubkey). Derived once, then reused.
    fn own_sweep_script_set(&self) -> &std::collections::HashSet<Vec<u8>> {
        self.own_sweep_scripts
            .get_or_init(|| self.kernel().wallet_scripts(SWEEP_KEY_SCAN).into_iter().collect())
    }

    /// The channel's local upfront shutdown script, when it is this device's:
    /// one of the wallet scripts its keys give at the index `setup_channel`
    /// named for it (P2WPKH, P2SH-wrapped P2WPKH or BIP-86 P2TR, of the
    /// BIP-86 or the legacy key, the forms lightningd's wallet recognises).
    fn own_close_script(&self, st: &ChannelState) -> Option<Vec<u8>> {
        let i = st.local_shutdown_wallet_index?;
        if st.local_shutdown_script.is_empty() || i >= 0x8000_0000 {
            return None;
        }
        let k = self.kernel();
        let p2sh = |wpkh: Vec<u8>| -> Vec<u8> {
            let mut s = vec![0xa9, 0x14];
            s.extend_from_slice(&kernel::hash160(&wpkh));
            s.push(0x87);
            s
        };
        let bip86 = k.p2wpkh_scriptpubkey(&k.bip86_child_pubkey(i));
        let legacy = k.p2wpkh_scriptpubkey(&k.bip32_child_pubkey(i));
        let candidates = [
            p2sh(bip86.clone()),
            p2sh(legacy.clone()),
            bip86,
            legacy,
            k.bip86_p2tr_scriptpubkey(i),
        ];
        candidates
            .iter()
            .any(|c| *c == st.local_shutdown_script)
            .then(|| st.local_shutdown_script.clone())
    }

    /// The node's OWN wallet sweep scriptPubKey for `index` (p2tr when `taproot`,
    /// else p2wpkh of the bip86 key). Used by the WASM binding to let a browser
    /// harness synthesize a legit/tampered sweep for the enforce proof.
    pub fn wallet_sweep_script(&self, index: u32, taproot: bool) -> Vec<u8> {
        if taproot {
            self.kernel().bip86_p2tr_scriptpubkey(index)
        } else {
            self.kernel()
                .p2wpkh_scriptpubkey(&self.kernel().bip86_child_pubkey(index))
        }
    }

    /// Enforce-mode custody check for a sweep/penalty/HTLC transaction: every
    /// output that this signature commits to must pay a script in `allowed`.
    /// Sighash-aware — under SIGHASH_SINGLE only the output at `sign_index` is
    /// committed (the tower appends its own fee inputs/outputs elsewhere); under
    /// SIGHASH_ALL every non-fee output is committed. The Elements explicit fee
    /// output (empty scriptPubKey) is skipped, exactly as `policy.rs` does.
    fn check_sweep_outputs(
        &self,
        bt: &BitcoinTx,
        sign_index: usize,
        sighash: u32,
        allowed: &std::collections::HashSet<Vec<u8>>,
    ) -> Result<(), String> {
        let base = sighash & 0x1f; // WALLY_SIGHASH_MASK
        let outs = &bt.tx.outputs;
        if base == 0x03 {
            // SIGHASH_SINGLE: only outputs[sign_index] is committed.
            let o = outs
                .get(sign_index)
                .ok_or_else(|| format!("no output at sign index {sign_index}"))?;
            if o.script.is_empty() {
                return Err("committed output is an (empty-script) fee output".to_string());
            }
            if !allowed.contains(&o.script) {
                return Err(format!(
                    "sweep output {sign_index} pays a non-owned script {}",
                    hexbytes(&o.script)
                ));
            }
        } else {
            // SIGHASH_ALL: every non-fee output is committed and must be ours.
            for (i, o) in outs.iter().enumerate() {
                if o.script.is_empty() {
                    continue; // Elements explicit fee output.
                }
                if !allowed.contains(&o.script) {
                    return Err(format!(
                        "sweep output {i} pays a non-owned script {}",
                        hexbytes(&o.script)
                    ));
                }
            }
        }
        Ok(())
    }

    /// The enforce gate for a DIRECT-TO-WALLET sweep (Class A: delayed/penalty/
    /// htlc-to-us), which spends an output of channel (`peer_id`, `dbid`)'s
    /// commitment: every output the signature commits to pays one of the
    /// node's own scripts, in the channel's asset ([`Self::sweep_loss`]), and
    /// what the signature lets leave those scripts, its fee, is within the
    /// payment limit of that asset. That holds for a penalty and an HTLC
    /// claim too, which race the peer: on Sequentia a fee goes to the block
    /// proposer, so an unbounded one would move the value rather than burn
    /// it. Each such output is spent once, so the bound is per transaction
    /// and not against the period's allowance, which payments may have used.
    /// Returns Err, with the reason left for `handle`, when enforce is on and
    /// a check fails. `label` names the handler.
    fn enforce_wallet_sweep(
        &self,
        label: &str,
        peer_id: &[u8; 33],
        dbid: u64,
        bt: &BitcoinTx,
        sign_index: usize,
        sighash: u32,
    ) -> Result<(), ()> {
        if !self.policy.is_enforce() {
            return Ok(());
        }
        let check = self
            .check_sweep_outputs(bt, sign_index, sighash, self.own_sweep_script_set())
            .and_then(|()| self.sweep_loss(peer_id, dbid, bt, sign_index, sighash))
            .and_then(|(asset, loss)| self.within_limit(&asset, loss, "what it lets leave this device"));
        match check {
            Ok(()) => Ok(()),
            Err(reason) => {
                self.refuse(format!("{label} refused: {reason}"));
                Err(())
            }
        }
    }

    /// What a Class A sweep signature lets leave this device's scripts, and in
    /// which asset. The input it signs is a close output of the channel, so
    /// its asset is the channel's: the one this device recorded from the
    /// channel's commitments, whatever the request names for the input (a
    /// segwit-v0 signature does not commit to the asset of the input it
    /// spends). For a channel it never validated a commitment of, it has
    /// only the request's word: that half of the bound rests on the request.
    ///  * SIGHASH_SINGLE|ANYONECANPAY commits to this input and output
    ///    `sign_index` only: the host may add inputs and outputs, so all the
    ///    input carries beyond that output, in the channel's asset, can leave.
    ///    The output must be in that asset.
    ///  * SIGHASH_ALL commits to every output: on Sequentia what leaves is
    ///    the fee outputs, on Bitcoin the input less every output.
    fn sweep_loss(
        &self,
        peer_id: &[u8; 33],
        dbid: u64,
        bt: &BitcoinTx,
        sign_index: usize,
        sighash: u32,
    ) -> Result<(AssetKey, u64), String> {
        let single = sighash & 0x1f == 0x03;
        let outs = &bt.tx.outputs;
        match bt.tx.network {
            kernel::Network::Bitcoin => {
                let v = u64::from_le_bytes(
                    wire::psbt_input_value_sats_le(&bt.psbt, sign_index)
                        .ok_or("the request gives no amount for the input")?,
                );
                let amount = |o: &kernel::TxOutput| -> u64 {
                    o.value.get(0..8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes)
                };
                let kept = if single {
                    outs.get(sign_index).map_or(0, amount)
                } else {
                    outs.iter().fold(0u64, |t, o| t.saturating_add(amount(o)))
                };
                Ok((AssetKey::Btc, v.saturating_sub(kept)))
            }
            kernel::Network::Elements => {
                let v = wire::psbt_input_value9(&bt.psbt, sign_index)
                    .and_then(|v| explicit_amount(&v))
                    .ok_or("the input's value is not explicit")?;
                let asset = match self.store.get(peer_id, dbid).and_then(|st| st.pay.asset) {
                    Some(a) => a,
                    None => wire::psbt_input_asset(&bt.psbt, sign_index)
                        .and_then(|a| explicit_asset(&a))
                        .ok_or("the input's asset is not explicit")?,
                };
                if single {
                    let o = outs
                        .get(sign_index)
                        .ok_or_else(|| format!("no output at sign index {sign_index}"))?;
                    if explicit_asset(&o.asset) != Some(asset) {
                        return Err(format!(
                            "output {sign_index} is not in the channel's asset {}",
                            asset.display()
                        ));
                    }
                    let kept = explicit_amount(&o.value)
                        .ok_or_else(|| format!("output {sign_index} has a blinded value"))?;
                    Ok((asset, v.saturating_sub(kept)))
                } else {
                    let mut fee = 0u64;
                    for (i, o) in outs.iter().enumerate().filter(|(_, o)| o.script.is_empty()) {
                        if explicit_asset(&o.asset) != Some(asset) {
                            return Err(format!("fee output {i} is not in the channel's asset"));
                        }
                        fee = fee.saturating_add(
                            explicit_amount(&o.value)
                                .ok_or_else(|| format!("fee output {i} has a blinded value"))?,
                        );
                    }
                    Ok((asset, fee))
                }
            }
        }
    }

    /// The enforce gate for a SECOND-STAGE HTLC transaction (Class B:
    /// sign_remote_htlc_tx / sign_any_local_htlc_tx). Its lone output is the
    /// revocable-delayed to_local P2WSH rebuilt from the tracked channel, NOT a
    /// wallet address, so the wallet range does not apply. Rejects if the channel
    /// is untracked or the committed output is not that script. For our own
    /// HTLC transaction (Side::Local), which spends our HTLC output, what the
    /// signature lets leave that output, its fee, is also within the payment
    /// limit of the channel's asset; the peer's HTLC transaction spends the
    /// peer's.
    #[allow(clippy::too_many_arguments)]
    fn enforce_htlc_tx_output(
        &self,
        label: &str,
        node_id: &[u8; 33],
        dbid: u64,
        side: crate::policy::Side,
        point: &[u8; 33],
        bt: &BitcoinTx,
        sign_index: usize,
        sighash: u32,
    ) -> Result<(), ()> {
        if !self.policy.is_enforce() {
            return Ok(());
        }
        let expected = match self.store.get(node_id, dbid) {
            Some(st) => {
                crate::policy::expected_htlc_tx_to_local(self.kernel(), node_id, dbid, st, side, point)
            }
            None => Err(self.untracked(node_id, dbid)),
        };
        let spk = match expected {
            Ok(spk) => spk,
            Err(reason) => {
                self.refuse(format!("{label} refused: {reason}"));
                return Err(());
            }
        };
        let mut set = std::collections::HashSet::with_capacity(1);
        set.insert(spk);
        let local = matches!(side, crate::policy::Side::Local);
        let check = self.check_sweep_outputs(bt, sign_index, sighash, &set).and_then(|()| {
            if local {
                let (asset, loss) = self.sweep_loss(node_id, dbid, bt, sign_index, sighash)?;
                self.within_limit(&asset, loss, "what it lets leave this device")
            } else {
                Ok(())
            }
        });
        match check {
            Ok(()) => Ok(()),
            Err(reason) => {
                self.refuse(format!("{label} refused: {reason}"));
                Err(())
            }
        }
    }

    /// The shared final step: the BIP-143 segwit-v0 sighash over `scriptcode`
    /// with the input `sign_index` amount (from the PSBT witness_utxo), low-R
    /// sign, and frame the `bitcoin_signature` reply (compact 64 || sighash byte).
    ///
    /// The sighash preimage format is chosen from the tx's network (mirroring the
    /// C `is_elements(chainparams)` branch in `bitcoin_tx_hash_for_sig`): Elements
    /// uses the 9-byte confidential value + `elements_sighash_sw_v0`; Bitcoin uses
    /// the plain 8-byte LE value + `bitcoin_sighash_sw_v0`. The ECDSA low-R
    /// signing below is byte-identical either way — only the hashed bytes differ.
    fn sig_reply(
        &self,
        bt: &BitcoinTx,
        sign_index: usize,
        scriptcode: &[u8],
        privkey: &SecretKey,
        sighash: u32,
        reply_type: u16,
    ) -> Option<Vec<u8>> {
        let hash = match bt.tx.network {
            kernel::Network::Elements => {
                let value9 = wire::psbt_input_value9(&bt.psbt, sign_index)?;
                kernel::elements_sighash_sw_v0(&bt.tx, sign_index, scriptcode, &value9, sighash)
            }
            kernel::Network::Bitcoin => {
                let value8 = wire::psbt_input_value_sats_le(&bt.psbt, sign_index)?;
                kernel::bitcoin_sighash_sw_v0(&bt.tx, sign_index, scriptcode, &value8, sighash)
            }
        };
        let compact = self.kernel().sign_hash_low_r(&hash, privkey);
        let mut w = Writer::new(reply_type);
        w.bytes(&compact);
        w.u8(sighash as u8);
        Some(w.into_vec())
    }

    /// SIGN_COMMITMENT_TX (5): sign OUR commitment with the 2-of-2 funding key.
    /// peer_id + dbid come from the MESSAGE.
    fn h_sign_commitment_tx(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let remote_funding = r.arr33()?;
        let s = self.kernel().channel_secrets(&peer_id, dbid);
        let local_funding = self.kernel().pubkey_of(&s.funding);
        let wscript = self.kernel().funding_wscript(&local_funding, &remote_funding);
        self.sig_reply(&bt, 0, &wscript, &s.funding, SIGHASH_ALL, msg::HSMD_SIGN_COMMITMENT_TX_REPLY)
    }

    /// SIGN_REMOTE_COMMITMENT_TX (19): sign the peer's commitment. seed from FRAME.
    fn h_sign_remote_commitment_tx(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let remote_funding = r.arr33()?;
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let local_funding = self.kernel().pubkey_of(&s.funding);
        let wscript = self.kernel().funding_wscript(&local_funding, &remote_funding);
        self.sig_reply(&bt, 0, &wscript, &s.funding, SIGHASH_ALL, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_MUTUAL_CLOSE_TX (21): 2-of-2 funding sig. seed from FRAME.
    fn h_sign_mutual_close_tx(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let remote_funding = r.arr33()?;
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let local_funding = self.kernel().pubkey_of(&s.funding);
        let wscript = self.kernel().funding_wscript(&local_funding, &remote_funding);
        self.sig_reply(&bt, 0, &wscript, &s.funding, SIGHASH_ALL, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_REMOTE_HTLC_TX (20): sign a peer HTLC tx with the per-commitment
    /// htlc key. seed from FRAME.
    fn h_sign_remote_htlc_tx(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let remote_per_commit = r.arr33()?;
        let anchor = r.bool()?;
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            self.refuse(format!("SIGN_REMOTE_HTLC_TX refused: {reason}"));
            return None;
        }
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let htlc_privkey = self.kernel().derive_simple_privkey(&s.htlc, &remote_per_commit);
        let sighash = if anchor { SIGHASH_SINGLE_ACP } else { SIGHASH_ALL };
        // Custody (enforce): the HTLC-tx output must be the to_local P2WSH for
        // the tracked channel on the REMOTE side, not a host-chosen script.
        self.enforce_htlc_tx_output(
            "SIGN_REMOTE_HTLC_TX",
            &req.node_id,
            req.dbid,
            Side::Remote,
            &remote_per_commit,
            &bt,
            0,
            sighash,
        )
        .ok()?;
        self.sig_reply(&bt, 0, &wscript, &htlc_privkey, sighash, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_ANY_LOCAL_HTLC_TX (146): sign our HTLC tx. peer_id/dbid from MESSAGE.
    fn h_sign_any_local_htlc_tx(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let commit_num = r.u64()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let anchor = r.bool()?;
        let input_num = r.u32()? as usize;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        let s = self.kernel().channel_secrets(&peer_id, dbid);
        let point = self.kernel().per_commit_point_at(&s.shaseed, commit_num);
        let htlc_privkey = self.kernel().derive_simple_privkey(&s.htlc, &point);
        let sighash = if anchor { SIGHASH_SINGLE_ACP } else { SIGHASH_ALL };
        // Custody (enforce): the HTLC-tx output must be the to_local P2WSH for
        // the tracked channel on OUR (LOCAL) side.
        self.enforce_htlc_tx_output(
            "SIGN_ANY_LOCAL_HTLC_TX",
            &peer_id,
            dbid,
            Side::Local,
            &point,
            &bt,
            input_num,
            sighash,
        )
        .ok()?;
        self.sig_reply(&bt, input_num, &wscript, &htlc_privkey, sighash, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_REMOTE_HTLC_TO_US (13): claim a peer-HTLC output. seed from FRAME.
    fn h_sign_remote_htlc_to_us(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let remote_per_commit = r.arr33()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let anchor = r.bool()?;
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let privkey = self.kernel().derive_simple_privkey(&s.htlc, &remote_per_commit);
        let sighash = if anchor { SIGHASH_SINGLE_ACP } else { SIGHASH_ALL };
        self.enforce_wallet_sweep("SIGN_REMOTE_HTLC_TO_US", &req.node_id, req.dbid, &bt, 0, sighash).ok()?;
        self.sig_reply(&bt, 0, &wscript, &privkey, sighash, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_ANY_REMOTE_HTLC_TO_US (143): peer_id/dbid from MESSAGE.
    fn h_sign_any_remote_htlc_to_us(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let remote_per_commit = r.arr33()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let anchor = r.bool()?;
        let _input = r.u32()?;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        let s = self.kernel().channel_secrets(&peer_id, dbid);
        let privkey = self.kernel().derive_simple_privkey(&s.htlc, &remote_per_commit);
        let sighash = if anchor { SIGHASH_SINGLE_ACP } else { SIGHASH_ALL };
        self.enforce_wallet_sweep("SIGN_ANY_REMOTE_HTLC_TO_US", &peer_id, dbid, &bt, 0, sighash).ok()?;
        self.sig_reply(&bt, 0, &wscript, &privkey, sighash, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_DELAYED_PAYMENT_TO_US (12): our delayed to-self output. seed FRAME.
    fn h_sign_delayed_payment_to_us(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let commit_num = r.u64()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let point = self.kernel().per_commit_point_at(&s.shaseed, commit_num);
        let privkey = self.kernel().derive_simple_privkey(&s.delayed, &point);
        // SINGLE|ACP (watchtower): pins the user's recovery output 0 while
        // speculad appends its own fee inputs at index >= 1 and RBFs autonomously.
        self.enforce_wallet_sweep("SIGN_DELAYED_PAYMENT_TO_US", &req.node_id, req.dbid, &bt, 0, SIGHASH_SINGLE_ACP).ok()?;
        self.sig_reply(&bt, 0, &wscript, &privkey, SIGHASH_SINGLE_ACP, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_ANY_DELAYED_PAYMENT_TO_US (142): peer_id/dbid from MESSAGE.
    fn h_sign_any_delayed_payment_to_us(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let commit_num = r.u64()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let _input = r.u32()?;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        let s = self.kernel().channel_secrets(&peer_id, dbid);
        let point = self.kernel().per_commit_point_at(&s.shaseed, commit_num);
        let privkey = self.kernel().derive_simple_privkey(&s.delayed, &point);
        // SINGLE|ACP (watchtower), see SIGN_DELAYED_PAYMENT_TO_US.
        self.enforce_wallet_sweep("SIGN_ANY_DELAYED_PAYMENT_TO_US", &peer_id, dbid, &bt, 0, SIGHASH_SINGLE_ACP).ok()?;
        self.sig_reply(&bt, 0, &wscript, &privkey, SIGHASH_SINGLE_ACP, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_PENALTY_TO_US (14): spend a revoked peer output. seed from FRAME.
    fn h_sign_penalty_to_us(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let rev_secret = r.arr32()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        self.penalty_sig(&req.node_id, req.dbid, &rev_secret, &bt, &wscript)
    }

    /// SIGN_ANY_PENALTY_TO_US (144): peer_id/dbid from MESSAGE.
    fn h_sign_any_penalty_to_us(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let rev_secret = r.arr32()?;
        let bt = wire::read_bitcoin_tx(&mut r)?;
        let wscript = r.u16_prefixed()?;
        let _input = r.u32()?;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        self.penalty_sig(&peer_id, dbid, &rev_secret, &bt, &wscript)
    }

    fn penalty_sig(
        &self,
        peer_id: &[u8; 33],
        dbid: u64,
        rev_secret: &[u8; 32],
        bt: &BitcoinTx,
        wscript: &[u8],
    ) -> Option<Vec<u8>> {
        let rev_sk = SecretKey::from_slice(rev_secret).ok()?;
        let point = self.kernel().point_from_secret(rev_secret).ok()?;
        let s = self.kernel().channel_secrets(peer_id, dbid);
        let privkey = self
            .kernel()
            .derive_revocation_privkey(&s.revocation, &rev_sk, &point);
        // SINGLE|ACP (watchtower): pins the recovery output 0 while speculad
        // appends its own fee inputs and RBFs the justice tx autonomously.
        self.enforce_wallet_sweep("SIGN_PENALTY_TO_US", peer_id, dbid, bt, 0, SIGHASH_SINGLE_ACP).ok()?;
        self.sig_reply(bt, 0, wscript, &privkey, SIGHASH_SINGLE_ACP, msg::HSMD_SIGN_TX_REPLY)
    }

    /// SIGN_TCOV_* (61 to 64): a spend of an output of a taproot-covenant
    /// channel's commitment (`crate::taproot`). lightningd sends the whole
    /// transaction and every input's previous output, since the taproot
    /// signature (SIGHASH_DEFAULT) commits to all of them, fee coins in any
    /// asset included. The reply is a BIP340 signature of the leaf's script
    /// path, or of the key path for a penalty:
    ///  * 61, our delayed key for our commitment `commit_num`: the DELAY leaf
    ///    of its to_local, or of a claim's output D;
    ///  * 62, our HTLC key for our commitment `commit_num`: a covenant leaf,
    ///    which pays the HTLC's value to that commitment's D;
    ///  * 63, our HTLC key for the peer's commitment at its point: the leaf
    ///    that pays us;
    ///  * 64, the revocation key for a revoked commitment of the peer's,
    ///    tweaked for the output's tree: the key path.
    fn h_sign_tcov(&self, m: &[u8], t: u16) -> Option<Vec<u8>> {
        enum Key {
            Delayed(u64),
            LocalHtlc(u64),
            RemoteHtlc([u8; 33]),
            Penalty([u8; 32]),
        }
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let key = match t {
            msg::HSMD_SIGN_TCOV_DELAYED_TO_US => Key::Delayed(r.u64()?),
            msg::HSMD_SIGN_TCOV_LOCAL_HTLC => Key::LocalHtlc(r.u64()?),
            msg::HSMD_SIGN_TCOV_REMOTE_HTLC_TO_US => Key::RemoteHtlc(r.arr33()?),
            msg::HSMD_SIGN_TCOV_PENALTY => Key::Penalty(r.arr32()?),
            _ => return None,
        };
        let (bt, proofs_empty) = wire::read_elements_tx_proofs(&mut r)?;
        let input = r.u32()? as usize;
        let (leaf, merkle_root) = match key {
            Key::Penalty(_) => (None, Some(r.arr32()?)),
            _ => (Some(r.u16_prefixed()?), None),
        };
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        if input >= bt.tx.inputs.len() || leaf.as_ref().is_some_and(|l| l.is_empty()) {
            return None;
        }
        let genesis = self.genesis?;
        let prevouts = (0..bt.tx.inputs.len())
            .map(|i| {
                wire::psbt_input_elements_prevout(&bt.psbt, i)
                    .map(|(asset, value, script)| taproot::Prevout { asset, value, script })
            })
            .collect::<Option<Vec<_>>>()?;
        if !is_p2tr(&prevouts[input].script) {
            return None;
        }

        let k = self.kernel();
        let s = k.channel_secrets(&peer_id, dbid);
        let (label, sk, local) = match key {
            Key::Delayed(n) => {
                let point = k.per_commit_point_at(&s.shaseed, n);
                ("SIGN_TCOV_DELAYED_TO_US", k.derive_simple_privkey(&s.delayed, &point), None)
            }
            Key::LocalHtlc(n) => {
                let point = k.per_commit_point_at(&s.shaseed, n);
                ("SIGN_TCOV_LOCAL_HTLC", k.derive_simple_privkey(&s.htlc, &point), Some((point, n)))
            }
            Key::RemoteHtlc(point) => {
                ("SIGN_TCOV_REMOTE_HTLC_TO_US", k.derive_simple_privkey(&s.htlc, &point), None)
            }
            Key::Penalty(secret) => {
                let rev = SecretKey::from_slice(&secret).ok()?;
                let point = k.point_from_secret(&secret).ok()?;
                ("SIGN_TCOV_PENALTY", k.derive_revocation_privkey(&s.revocation, &rev, &point), None)
            }
        };
        self.enforce_tcov(label, &peer_id, dbid, &bt, proofs_empty, input, &prevouts, local.as_ref(), false)
            .ok()?;
        let sighash = taproot::elements_sighash(
            &bt.tx,
            &prevouts,
            input,
            leaf.as_deref(),
            taproot::SIGHASH_DEFAULT,
            &genesis,
        )?;
        let sig = match merkle_root {
            None => taproot::sign(k.secp(), &sighash, &sk),
            Some(root) => {
                let (sig, output_key) = taproot::sign_keypath(k.secp(), &sighash, &sk, &root)?;
                // A key path for some other output: no use to anyone.
                if taproot::p2tr(&output_key) != prevouts[input].script {
                    return None;
                }
                sig
            }
        };
        let mut w = Writer::new(msg::HSMD_SIGN_TCOV_REPLY);
        w.bytes(&sig);
        Some(w.into_vec())
    }

    // =================================================================
    // The symmetric channel type (`crate::sym`, option_seq_symmetric).
    //
    // Nothing on such a channel is ever punished, so no per-commitment
    // secret guards anything: its scripts use basepoints only. What this
    // device signs is (69) the kickoff, once, which moves the funding output
    // to KO and can be spent only by a state both sides signed; (70) each
    // state, whose message it builds itself from the state's settlement,
    // after holding every output of that settlement to the channel and what
    // it pays this side to the payments it approved; and (71) the claim of
    // a settlement HTLC by the leaf that pays this side, to its own scripts.
    // =================================================================

    /// The channel's constants as this device knows them; `asset` is the
    /// channel asset (0x01 || id).
    fn sym_channel(&self, peer_id: &[u8; 33], dbid: u64, st: &ChannelState, asset: &[u8; 33]) -> Result<sym::Channel, String> {
        let genesis = self.genesis.ok_or("not initialized")?;
        let we_opened = st.is_outbound.ok_or("this device did not record who opened the channel")?;
        let ours = self.kernel().channel_basepoints(peer_id, dbid)[3];
        let (opener, accepter) = if we_opened { (ours, st.remote_delayed) } else { (st.remote_delayed, ours) };
        Ok(sym::Channel::new(
            &genesis,
            &st.funding_txid,
            st.funding_txout as u32,
            &opener,
            &accepter,
            asset,
            st.local_to_self_delay.max(st.remote_to_self_delay),
        ))
    }

    /// SIGN_SYM_KICKOFF (69): our funding key's signature of the kickoff,
    /// SIGHASH_SINGLE|SIGHASH_ANYONECANPAY. It covers the funding input and
    /// output 0, which must be this channel's KO, in the funding's asset and
    /// for its whole value; a fee input and its change join at broadcast.
    fn sign_sym_kickoff_checked(&mut self, req: &Request) -> Outcome {
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("SIGN_SYM_KICKOFF refused: {reason}"));
        }
        if self.policy.is_enforce() {
            match self.check_sym_kickoff(req) {
                Err(reason) => return Outcome::Reject(format!("SIGN_SYM_KICKOFF refused: {reason}")),
                Ok(Some((outnum, asset, sats))) => self.pin_lane(&req.node_id, req.dbid, asset, sats, Some(outnum)),
                Ok(None) => {}
            }
        }
        let mut r = wire::Reader::new(&req.hsmd_msg);
        let reply = (|| {
            r.u16()?;
            let bt = wire::read_bitcoin_tx(&mut r)?;
            let remote_funding = r.arr33()?;
            let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
            let local_funding = self.kernel().pubkey_of(&s.funding);
            let wscript = self.kernel().funding_wscript(&local_funding, &remote_funding);
            self.sig_reply(&bt, 0, &wscript, &s.funding, SIGHASH_SINGLE_ACP, msg::HSMD_SIGN_TX_REPLY)
        })();
        opt(reply)
    }

    /// Checks a kickoff; Ok(Some(lane)) for another lane's, to record
    /// (its output index, asset, value).
    fn check_sym_kickoff(&self, req: &Request) -> Result<Option<(u32, [u8; 33], u64)>, String> {
        let st = self
            .store
            .get(&req.node_id, req.dbid)
            .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
        if !st.option_sym {
            return Err("the channel is not a symmetric channel".to_string());
        }
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16().ok_or("malformed request")?;
        let bt = wire::read_bitcoin_tx(&mut r).ok_or("malformed request")?;
        let remote_funding = r.arr33().ok_or("malformed request")?;
        if remote_funding != st.remote_funding {
            return Err("remote_funding_key differs from setup_channel".to_string());
        }
        if bt.tx.inputs.len() != 1 {
            return Err(format!("a kickoff spends the funding output alone, not {} inputs", bt.tx.inputs.len()));
        }
        let i = &bt.tx.inputs[0];
        let o = bt.tx.outputs.first().ok_or("it has no output")?;
        let asset: [u8; 33] = o.asset.as_slice().try_into().map_err(|_| "output 0's asset is not explicit")?;
        if asset[0] != 0x01 {
            return Err("output 0's asset is not explicit".to_string());
        }
        // (A settle-clock channel's KO holds its marker: below.)
        if let Some(funding_asset) = wire::psbt_input_asset(&bt.psbt, 0) {
            if funding_asset != o.asset && !st.option_sym_clock {
                return Err("output 0 is not in the funding output's asset".to_string());
            }
        }
        // A settle-clock channel's KO holds the marker's one atom instead,
        // its funds going to the clock that the seed's KICK leaf binds: the
        // marker is the one its first state named.
        if st.option_sym_clock {
            if i.txhash != st.funding_txid || i.index != st.funding_txout as u32 || i.is_issuance {
                return Err("its input is not the channel's funding output".to_string());
            }
            let issuer = st.clock_issuer.ok_or("no state named the settle clock's issuer yet")?;
            let chan_asset = wire::psbt_input_asset(&bt.psbt, 0)
                .and_then(|a| <[u8; 33]>::try_from(a.as_slice()).ok())
                .or_else(|| st.pay.asset.map(|a| a.encode()))
                .ok_or("the channel asset is unknown")?;
            let ch = self.sym_channel(&req.node_id, req.dbid, st, &chan_asset)?;
            let ch = self.with_sym_clock(&req.node_id, req.dbid, st, ch, &issuer);
            let mut one = [0u8; 9];
            one[0] = 0x01;
            one[8] = 1;
            if Some(asset) != ch.marker_asset() || o.value != one {
                return Err("output 0 is not one atom of the channel's marker".to_string());
            }
            let ko = ch.kickoff_spk(self.kernel().secp()).ok_or("cannot build KO")?;
            if o.script != ko {
                return Err(format!("output 0 pays {}, not this channel's KO", hexbytes(&o.script)));
            }
            return Ok(None);
        }
        if st.is_lanes() && st.is_outbound == Some(true) && !st.lanes_funding_checked {
            return Err("the channel's funding transaction is not checked yet".to_string());
        }
        let mut lane = None;
        if i.txhash == st.funding_txid && i.index != st.funding_txout as u32 && !i.is_issuance {
            // Another lane of a channel of several assets: another output of
            // the funding transaction, to the same 2-of-2 (its witness script
            // is this channel's), kicked off alone to the same KO, in its
            // own asset for its whole value. Its signature binds that value
            // (BIP143); the lane is verified against the funding transaction
            // (CHECK_SYM_LANES_FUNDING) and held for every later state and close.
            if st.option_sym_lanes == Some(false) {
                return Err("the channel holds one asset: it has no other lane to kick off".to_string());
            }
            if st.is_outbound == Some(true) && !st.lanes_funding_checked {
                return Err("the channel's funding transaction is not checked yet".to_string());
            }
            let v = explicit_amount(&o.value).ok_or("output 0's value is not explicit")?;
            if v == 0 {
                return Err("a lane holds at least one atom".to_string());
            }
            if st.pay.asset.is_some() && explicit_asset(&asset) == st.pay.asset {
                return Err("another lane in the channel's own asset".to_string());
            }
            match st.lanes.iter().find(|l| l.asset == asset || l.outnum == Some(i.index)) {
                Some(l) if l.asset != asset || l.sats != v || l.outnum.map_or(false, |n| n != i.index) => {
                    return Err(format!(
                        "output {} of the funding is not the lane in {} of {} atoms this device knows",
                        i.index,
                        hexbytes(&l.asset),
                        l.sats
                    ));
                }
                Some(_) => {}
                None if st.lanes_funding_checked || st.local_signed.is_some() || st.remote_signed.is_some() => {
                    return Err(format!(
                        "output {} of the funding is not a known lane of this channel",
                        i.index
                    ));
                }
                None if st.lanes.len() >= policy::MAX_LANES => {
                    return Err("more lanes than a channel may hold".to_string());
                }
                None => {}
            }
            lane = Some((i.index, asset, v));
        } else {
            if i.txhash != st.funding_txid || i.index != st.funding_txout as u32 || i.is_issuance {
                return Err("its input is not the channel's funding output".to_string());
            }
            if let Some(chan) = st.pay.asset {
                if explicit_asset(&asset) != Some(chan) {
                    return Err(format!("output 0 is not in the channel's asset {}", chan.display()));
                }
            }
            if explicit_amount(&o.value) != Some(st.funding_sats) {
                return Err(format!("output 0 does not carry the funding's {} atoms", st.funding_sats));
            }
        }
        let ch = self.sym_channel(&req.node_id, req.dbid, st, &asset)?;
        let ko = ch.kickoff_spk(self.kernel().secp()).ok_or("cannot build KO")?;
        if o.script != ko {
            return Err(format!("output 0 pays {}, not this channel's KO", hexbytes(&o.script)));
        }
        Ok(lane)
    }

    /// SIGN_SYM_STATE (70): our update signature on a state, over the
    /// message this device builds from the state's settlement. The
    /// settlement is held to the channel (`sym::check_settlement`), and what
    /// it leaves this side, its balance and the HTLCs it offered, to the
    /// payments this device approved, as a commitment's split is. A state of
    /// our own counts as validated, for the revocations and for the balance
    /// a mutual close is held to, once the peer's signature on it verifies.
    ///
    /// The state is in the channel's own form ([`Self::sym_form`]), and its
    /// number is the next on its side ([`Self::sym_step`]): the latest
    /// number is signed again only as the state it was, with nothing
    /// checked or recorded anew.
    fn sign_sym_state_checked(&mut self, req: &Request, clock: bool) -> Outcome {
        let name = if clock { "SIGN_SYM_CLOCK_STATE" } else { "SIGN_SYM_STATE" };
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("{name} refused: {reason}"));
        }
        let checked = self.check_sym_state(req, clock);
        if self.policy.is_enforce() {
            match &checked {
                Err(reason) => return Outcome::Reject(format!("{name} refused: {reason}")),
                Ok(c) => {
                    if let Some(Err(reason)) = c.plan.as_ref().map(|p| self.check_plan(p)) {
                        return Outcome::Reject(format!("{name} refused: {reason}"));
                    }
                }
            }
        }
        let c = match checked {
            Ok(c) => c,
            // Permissive: sign what the request names, recording nothing.
            Err(_) => return opt(self.h_sign_sym_state_unchecked(req, clock)),
        };
        let sk = self.kernel().channel_secrets(&req.node_id, req.dbid).delayed;
        let sig = taproot::sign(self.kernel().secp(), &c.msg, &sk);
        self.note_sym_signed(&req.node_id, req.dbid, c.local, c.commit_num, c.peer_signed, c.paid.ours, &c.msg);
        if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
            // The settle clock's issuer, from the first state that names
            // it (check_sym_state refuses another).
            if let Some(issuer) = c.clock_issuer {
                if st.clock_issuer.is_none() {
                    st.clock_issuer = Some(issuer);
                    self.store_dirty = true;
                }
            }
        }
        if let Some(plan) = c.plan {
            self.apply_plan(&req.node_id, req.dbid, plan);
        }
        let mut w = Writer::new(if clock { msg::HSMD_SIGN_SYM_CLOCK_STATE_REPLY } else { msg::HSMD_SIGN_SYM_STATE_REPLY });
        w.bytes(&sig);
        Outcome::Reply(w.into_vec())
    }

    /// Record a symmetric state the device signed: what it pays this side
    /// (ours once the peer's signature on it verified, the peer's always),
    /// and the state itself under its number, the one state the device
    /// signs under that number again ([`Self::sym_step`]).
    #[allow(clippy::too_many_arguments)]
    fn note_sym_signed(
        &mut self,
        peer: &[u8; 33],
        dbid: u64,
        local: bool,
        commit_num: u64,
        peer_signed: bool,
        ours: u64,
        msg: &[u8; 32],
    ) {
        let Some(st) = self.store.get_mut(peer, dbid) else {
            return;
        };
        let before = (st.validated_through, st.local_split, st.remote_split, st.local_signed, st.remote_signed);
        let split = Split { ours, fee: 0, anchors: 0 };
        if local {
            if peer_signed {
                if st.validated_through.map_or(true, |v| commit_num > v) {
                    st.validated_through = Some(commit_num);
                }
                if st.local_split.map_or(true, |(m, _)| commit_num >= m) {
                    st.local_split = Some((commit_num, split));
                }
            }
            st.local_signed = Some((commit_num, *msg));
        } else {
            if st.remote_split.map_or(true, |(m, _)| commit_num >= m) {
                st.remote_split = Some((commit_num, split));
            }
            st.remote_signed = Some((commit_num, *msg));
        }
        if before != (st.validated_through, st.local_split, st.remote_split, st.local_signed, st.remote_signed) {
            self.store_dirty = true;
        }
    }

    /// Where a symmetric state stands against the latest the device signed
    /// on its side: `Ok(true)` for a new state (the first on its side, or
    /// the next number), to be held to the balance; `Ok(false)` for the
    /// latest state asked for again, to be signed as it was.
    ///
    /// On chain a state gives way to any state of a higher number and to no
    /// other, and nothing on a symmetric channel is punished. So under one
    /// number the device signs one state, and its numbers go up by one
    /// (`PayTrack::state_step`): never back, where the latest state already
    /// replaces it; never ahead, where it would outrank every state signed
    /// after it. `msg` is the message the state is signed by, which names
    /// its number and its whole settlement: the state's identity.
    ///
    /// A record from before the device kept that identity has none for its
    /// latest state: the state is then taken as that one only if it leaves
    /// this side exactly what the record tracks (`unchanged`), and its
    /// identity is kept from then on.
    fn sym_step(st: &ChannelState, local: bool, n: u64, msg: &[u8; 32], unchanged: bool) -> Result<bool, String> {
        let whose = if local { "ours" } else { "the peer's" };
        match st.pay.state_step(local, n)? {
            payments::StateStep::First | payments::StateStep::Next => Ok(true),
            payments::StateStep::Again => match if local { st.local_signed } else { st.remote_signed } {
                Some((k, id)) if k == n && id == *msg => Ok(false),
                Some((k, _)) if k == n => Err(format!(
                    "this device already signed another state as state {n} of {whose}: it signs \
                     one state for each number, since two of one number cannot replace each \
                     other"
                )),
                _ if unchanged => Ok(false),
                _ => Err(format!(
                    "this device signed state {n} of {whose} before it kept each state it signs, \
                     and this one leaves this wallet something else than it tracks for that \
                     state: it signs the next state, {}, and no other",
                    n.saturating_add(1)
                )),
            },
        }
    }

    fn check_sym_state(&self, req: &Request, clock: bool) -> Result<SymChecked, String> {
        let st = self
            .store
            .get(&req.node_id, req.dbid)
            .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
        Self::sym_form(st, if clock { SymForm::Clock } else { SymForm::Plain })?;
        let (q, ck) = if clock {
            let (q, ck) = parse_sym_clock_state(&req.hsmd_msg).ok_or("malformed request")?;
            (q, Some(ck))
        } else {
            (parse_sym_state(&req.hsmd_msg).ok_or("malformed request")?, None)
        };
        if let Some(ck) = &ck {
            if ck.remote_funding != st.remote_funding {
                return Err("the peer's funding key differs from setup_channel".to_string());
            }
            if ck.funding_sats != st.funding_sats {
                return Err(format!("capacity {} is not the channel's {}", ck.funding_sats, st.funding_sats));
            }
            if let Some(pin) = st.clock_issuer {
                if pin != ck.issuer {
                    return Err("the request names another issuer than the channel's".to_string());
                }
            }
        }
        if q.funding_txid != st.funding_txid || q.funding_vout != st.funding_txout as u32 {
            return Err("the request names another funding output".to_string());
        }
        if Some(q.we_opened) != st.is_outbound {
            return Err("the request says the other side opened the channel".to_string());
        }
        if q.remote_update_key != st.remote_delayed {
            return Err("the peer's update key differs from setup_channel".to_string());
        }
        let delay = st.local_to_self_delay.max(st.remote_to_self_delay);
        if q.delay != delay {
            return Err(format!("shared delay {} is not the channel's {delay}", q.delay));
        }
        if q.asset[0] != 0x01 {
            return Err("the channel asset is not explicit".to_string());
        }
        let asset = explicit_asset(&q.asset).ok_or("the channel asset is not explicit")?;
        if let Some(chan) = st.pay.asset {
            if chan != asset {
                return Err(format!("the state is not in the channel's asset {}", chan.display()));
            }
        }
        // Whose commitment it is decides its number: ours count in our
        // sequence (even when we opened), theirs in theirs.
        let local = match q.owner {
            0 => true,
            1 => false,
            o => return Err(format!("bad owner {o}")),
        };
        let owner_opened = local == q.we_opened;
        if sym::state_num(q.commit_num, owner_opened) != Some(q.num) {
            return Err(format!("state {} is not the number of commitment {}", q.num, q.commit_num));
        }
        policy::check_listed_htlcs(&q.htlcs)?;
        let secp = self.kernel().secp();
        let bp = self.kernel().channel_basepoints(&req.node_id, req.dbid);
        let htlcs: Vec<sym::StateHtlc> = q
            .htlcs
            .iter()
            .map(|h| sym::StateHtlc {
                ours: h.side == Side::Local as u8,
                amount_msat: h.amount_msat,
                payment_hash: h.payment_hash,
                cltv_expiry: h.cltv_expiry,
            })
            .collect();
        let paid = sym::check_settlement(
            secp,
            st.funding_sats,
            &bp[1],
            &st.remote_payment,
            &bp[2],
            &st.remote_htlc,
            &htlcs,
            &q.outs,
            Self::sym_dust(st),
        )?;
        let mut ch = self.sym_channel(&req.node_id, req.dbid, st, &q.asset)?;
        if let Some(ck) = &ck {
            ch = self.with_sym_clock(&req.node_id, req.dbid, st, ch, &ck.issuer);
        }
        let (program, rest) = ch.state(secp, q.num, &q.outs).ok_or("cannot build the state's output")?;
        let msg = ch.upd_msg(q.num, &program, &rest);
        // The peer's signature, when the request carries it, must be on
        // this very state.
        let peer_signed = match q.sig_remote {
            None => false,
            Some(sig) => {
                if !sym::verify(self.kernel().secp(), &msg, &sig, &st.remote_delayed) {
                    return Err(format!("the peer's signature on state {} does not verify", q.num));
                }
                true
            }
        };
        let offered: Vec<Offered> = htlcs
            .iter()
            .filter(|h| h.ours)
            .map(|h| Offered { amount_msat: h.amount_msat, hash: h.payment_hash, cltv: h.cltv_expiry })
            .collect();
        // What the state leaves this side: its balance and the HTLC outputs
        // it offered (an offered HTLC below the dust limit is in the
        // balance already).
        let value = paid.ours.saturating_add(paid.offered);
        // A settle-clock channel pays this side only once this device has
        // seen its funding issue the one marker atom into the seed: a spare
        // atom could take the clock early (CHECK_SYM_CLOCK_FUNDING).
        if clock && value > 0 && st.clock_seed.is_none() {
            return Err("its funding is not checked yet: no state may pay this side".to_string());
        }
        let unchanged = st.pay.side_is(local, value, &offered);
        let plan = if Self::sym_step(st, local, q.commit_num, &msg, unchanged)? {
            Some(st.pay.plan(local, q.commit_num, asset, value, offered, htlcs.len())?)
        } else {
            None
        };
        Ok(SymChecked {
            local,
            commit_num: q.commit_num,
            paid,
            msg,
            peer_signed,
            plan,
            clock_issuer: ck.map(|c| c.issuer),
        })
    }

    /// The dust limit of a symmetric channel's settlements: the larger of
    /// the two sides' (`sym_dust_limit`), when `setup_channel` named them.
    fn sym_dust(st: &ChannelState) -> Option<u64> {
        st.limits.map(|l| l.our_dust.max(l.peer_dust))
    }

    /// `ch` with its settle clock: the marker `issuer` makes, this channel's
    /// funding 2-of-2 and capacity.
    fn with_sym_clock(&self, node_id: &[u8; 33], dbid: u64, st: &ChannelState, ch: sym::Channel, issuer: &([u8; 32], u32)) -> sym::Channel {
        let s = self.kernel().channel_secrets(node_id, dbid);
        let local_funding = self.kernel().pubkey_of(&s.funding);
        let wscript = self.kernel().funding_wscript(&local_funding, &st.remote_funding);
        ch.with_clock(&issuer.0, issuer.1, &wscript, st.funding_sats)
    }

    /// CHECK_SYM_CLOCK_FUNDING (73): a settle-clock channel's funding
    /// transaction. Input `issuer` must issue one explicit atom of the marker
    /// with no token, and exactly one output must hold it, explicitly, paying
    /// the seed; the funding output must be the channel's. Then states may
    /// pay this side. Sent by the channel's own daemon (no peer id) or by the
    /// host for a channel it names.
    fn check_sym_clock_funding(&mut self, req: &Request) -> Outcome {
        let checked = (|| -> Result<([u8; 33], u64, ([u8; 32], u32), u32), String> {
            let mut r = wire::Reader::new(&req.hsmd_msg);
            r.u16().ok_or("malformed request")?;
            let (node_id, dbid) = if r.bool().ok_or("malformed request")? {
                let id = r.arr33().ok_or("malformed request")?;
                (id, r.u64().ok_or("malformed request")?)
            } else {
                r.u64().ok_or("malformed request")?;
                (req.node_id, req.dbid)
            };
            let len = r.u32().ok_or("malformed request")? as usize;
            let raw = r.take_bytes(len).ok_or("malformed request")?;
            let (tx, txid) = wire::parse_tx_with_txid(&raw, kernel::Network::Elements).ok_or("malformed transaction")?;
            let funding_txid = r.arr32().ok_or("malformed request")?;
            let funding_vout = r.u32().ok_or("malformed request")?;
            let issuer = (r.arr32().ok_or("malformed request")?, r.u32().ok_or("malformed request")?);
            let st = self.store.get(&node_id, dbid).ok_or_else(|| self.untracked(&node_id, dbid))?;
            if !st.option_sym_clock {
                return Err("the channel has no settle clock".to_string());
            }
            if funding_txid != st.funding_txid || funding_vout != st.funding_txout as u32 {
                return Err("the request names another funding output".to_string());
            }
            if txid != st.funding_txid {
                return Err("the transaction is not the channel's funding".to_string());
            }
            if let Some(pin) = st.clock_issuer {
                if pin != issuer {
                    return Err("the request names another issuer than the channel's".to_string());
                }
            }
            let fo = tx.outputs.get(funding_vout as usize).ok_or("the funding output is missing")?;
            let s = self.kernel().channel_secrets(&node_id, dbid);
            let local_funding = self.kernel().pubkey_of(&s.funding);
            let wscript = self.kernel().funding_wscript(&local_funding, &st.remote_funding);
            let asset: [u8; 33] = fo.asset.as_slice().try_into().map_err(|_| "the funding output's asset is not explicit")?;
            if asset[0] != 0x01 || fo.script != policy::p2wsh_spk(&wscript) || explicit_amount(&fo.value) != Some(st.funding_sats) {
                return Err(format!("output {funding_vout} is not the channel's funding"));
            }
            if let Some(chan) = st.pay.asset {
                if explicit_asset(&asset) != Some(chan) {
                    return Err("the funding output is not in the channel's asset".to_string());
                }
            }
            // The issuer's input: a new issuance (no blinding nonce, no
            // contract) of one explicit atom, and no token.
            let inp = tx
                .inputs
                .iter()
                .find(|i| i.txhash == issuer.0 && i.index == issuer.1)
                .ok_or("no input spends the issuer")?;
            let iss = inp.issuance.as_ref().ok_or("the issuer's input issues nothing")?;
            if iss.len() < 64 + 9 + 1 + 1 || iss[..64].iter().any(|b| *b != 0) {
                return Err("the issuer's input is not a new issuance with no contract".to_string());
            }
            let mut one = [0u8; 9];
            one[0] = 0x01;
            one[8] = 1;
            if iss[64..73] != one {
                return Err("the issuer's input does not issue one explicit atom".to_string());
            }
            if iss[73] != 0x00 {
                return Err("the issuer's input issues a reissuance token".to_string());
            }
            // That atom pays the seed, explicitly, and no other output
            // holds the marker in the clear.
            let ch = self.sym_channel(&node_id, dbid, st, &asset)?;
            let ch = ch.with_clock(&issuer.0, issuer.1, &wscript, st.funding_sats);
            let marker = ch.marker_asset().ok_or("no marker")?;
            let seed = ch.seed_spk(self.kernel().secp()).ok_or("cannot build the seed")?;
            let mut found = None;
            for (i, o) in tx.outputs.iter().enumerate() {
                if o.asset != marker {
                    continue;
                }
                if o.value != one || o.script != seed || found.is_some() {
                    return Err(format!("output {i} holds the marker but is not the one seed"));
                }
                found = Some(i as u32);
            }
            let seed_out = found.ok_or("no output holds the marker in the clear")?;
            Ok((node_id, dbid, issuer, seed_out))
        })();
        match checked {
            Err(reason) => {
                if self.policy.is_enforce() {
                    return Outcome::Reject(format!("CHECK_SYM_CLOCK_FUNDING refused: {reason}"));
                }
            }
            Ok((node_id, dbid, issuer, seed_out)) => {
                if let Some(st) = self.store.get_mut(&node_id, dbid) {
                    st.clock_issuer = Some(issuer);
                    st.clock_seed = Some(seed_out);
                    self.store_dirty = true;
                }
            }
        }
        Outcome::Reply(Writer::new(msg::HSMD_CHECK_SYM_CLOCK_FUNDING_REPLY).into_vec())
    }

    /// Permissive mode only: the update signature on what the request names.
    fn h_sign_sym_state_unchecked(&self, req: &Request, clock: bool) -> Option<Vec<u8>> {
        let (q, ck) = if clock {
            let (q, ck) = parse_sym_clock_state(&req.hsmd_msg)?;
            (q, Some(ck))
        } else {
            (parse_sym_state(&req.hsmd_msg)?, None)
        };
        let st = self.store.get(&req.node_id, req.dbid)?;
        let mut ch = self.sym_channel(&req.node_id, req.dbid, st, &q.asset).ok()?;
        if let Some(ck) = &ck {
            ch = self.with_sym_clock(&req.node_id, req.dbid, st, ch, &ck.issuer);
        }
        let (program, rest) = ch.state(self.kernel().secp(), q.num, &q.outs)?;
        let sk = self.kernel().channel_secrets(&req.node_id, req.dbid).delayed;
        let sig = taproot::sign(self.kernel().secp(), &ch.upd_msg(q.num, &program, &rest), &sk);
        let mut w = Writer::new(if clock { msg::HSMD_SIGN_SYM_CLOCK_STATE_REPLY } else { msg::HSMD_SIGN_SYM_STATE_REPLY });
        w.bytes(&sig);
        Some(w.into_vec())
    }

    // =================================================================
    // Channels of several assets (`option_seq_symmetric_lanes`)
    // =================================================================

    /// CHECK_SYM_LANES_FUNDING (74): a multi-asset symmetric channel's funding
    /// transaction. The transaction must hash to `st.funding_txid`; lane 0's
    /// output (`st.funding_txout`) must pay the channel's 2-of-2 explicitly
    /// and unblinded for `st.funding_sats` in the channel's asset; and each
    /// further lane's output index (in lane order) must be a distinct output
    /// paying the same 2-of-2 explicitly and unblinded for a non-zero value
    /// in a distinct explicit asset.
    ///
    /// When the device has not recorded lanes yet (the opener before any
    /// kickoff or state, or a freshly reconnected device), it learns every
    /// lane's `(outnum, asset, value)` directly from this transaction. When it
    /// already recorded tentative lanes (the accepter at open, before the
    /// funding was mined) or verified lanes (an idempotent replay), every
    /// lane's count, order, output index, asset and value must match.
    fn check_sym_lanes_funding(&mut self, req: &Request) -> Outcome {
        struct CheckedLanesFunding {
            node_id: [u8; 33],
            dbid: u64,
            asset0_key: AssetKey,
            verified: Vec<(u32, [u8; 33], u64)>,
        }
        let checked = (|| -> Result<CheckedLanesFunding, String> {
            let mut r = wire::Reader::new(&req.hsmd_msg);
            r.u16().ok_or("malformed request")?;
            let has_peer = r.bool().ok_or("malformed request")?;
            let (node_id, dbid) = if has_peer {
                if !req.is_main {
                    return Err("only the master client may name another channel".to_string());
                }
                let id = r.arr33().ok_or("malformed request")?;
                (id, r.u64().ok_or("malformed request")?)
            } else {
                if req.is_main {
                    return Err("the master client must name a channel".to_string());
                }
                r.u64().ok_or("malformed request")?;
                (req.node_id, req.dbid)
            };
            let len = r.u32().ok_or("malformed request")? as usize;
            let raw = r.take_bytes(len).ok_or("malformed request")?;
            let (tx, txid) =
                wire::parse_tx_with_txid(&raw, kernel::Network::Elements).ok_or("malformed transaction")?;
            let funding_txid = r.arr32().ok_or("malformed request")?;
            let funding_vout = r.u32().ok_or("malformed request")?;
            let num_lanes = r.u16().ok_or("malformed request")? as usize;
            if num_lanes == 0 || num_lanes > policy::MAX_LANES {
                return Err(format!("{num_lanes} further lanes"));
            }
            let mut outnums = Vec::with_capacity(num_lanes);
            for _ in 0..num_lanes {
                outnums.push(r.u32().ok_or("malformed request")?);
            }
            if r.remaining() != 0 {
                return Err("malformed request".to_string());
            }
            if let Some(reason) = self.no_step(&node_id, dbid) {
                return Err(reason);
            }
            let st = self.store.get(&node_id, dbid).ok_or_else(|| self.untracked(&node_id, dbid))?;
            Self::sym_form(st, SymForm::Lanes)?;
            if funding_txid != st.funding_txid || funding_vout != st.funding_txout as u32 {
                return Err("the request names another funding output".to_string());
            }
            if txid != st.funding_txid {
                return Err("the transaction is not the channel's funding".to_string());
            }
            let s = self.kernel().channel_secrets(&node_id, dbid);
            let local_funding = self.kernel().pubkey_of(&s.funding);
            let wscript = self.kernel().funding_wscript(&local_funding, &st.remote_funding);
            let funding_spk = policy::p2wsh_spk(&wscript);

            let fo = tx.outputs.get(funding_vout as usize).ok_or("the funding output is missing")?;
            let asset0: [u8; 33] =
                fo.asset.as_slice().try_into().map_err(|_| "the funding output's asset is not explicit")?;
            let asset0_key = explicit_asset(&asset0).ok_or("the funding output's asset is not explicit")?;
            if fo.nonce != [0x00]
                || fo.script != funding_spk
                || explicit_amount(&fo.value) != Some(st.funding_sats)
            {
                return Err(format!("output {funding_vout} is not the channel's funding"));
            }
            if let Some(chan) = st.pay.asset {
                if chan != asset0_key {
                    return Err("the funding output is not in the channel's asset".to_string());
                }
            }

            let mut seen_outnums = Vec::with_capacity(1 + num_lanes);
            seen_outnums.push(funding_vout);
            let mut seen_assets = Vec::with_capacity(1 + num_lanes);
            seen_assets.push(asset0);
            let mut verified = Vec::with_capacity(num_lanes);
            for (l, &outnum) in outnums.iter().enumerate() {
                if seen_outnums.contains(&outnum) {
                    return Err(format!("lane {} shares output {outnum} with another lane", l + 1));
                }
                seen_outnums.push(outnum);
                let lo = tx
                    .outputs
                    .get(outnum as usize)
                    .ok_or_else(|| format!("lane {}'s output {outnum} is missing", l + 1))?;
                let asset: [u8; 33] = lo
                    .asset
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("lane {}'s output {outnum} has no explicit asset", l + 1))?;
                if asset[0] != 0x01 || lo.nonce != [0x00] || lo.script != funding_spk {
                    return Err(format!(
                        "output {outnum} is not an explicit funding output of this channel for lane {}",
                        l + 1
                    ));
                }
                let sats = explicit_amount(&lo.value)
                    .ok_or_else(|| format!("lane {}'s output {outnum} has no explicit value", l + 1))?;
                if sats == 0 {
                    return Err(format!("lane {} holds nothing: a lane holds at least one atom", l + 1));
                }
                if seen_assets.contains(&asset) {
                    return Err(format!("lane {}'s asset is the channel's or another lane's", l + 1));
                }
                seen_assets.push(asset);
                verified.push((outnum, asset, sats));
            }

            if !st.lanes.is_empty() {
                if st.lanes.len() != verified.len() {
                    return Err(format!(
                        "the request names {} lanes of the {} this device knows",
                        verified.len(),
                        st.lanes.len()
                    ));
                }
                for (l, (known, &(outnum, asset, sats))) in st.lanes.iter().zip(&verified).enumerate() {
                    if known.asset != asset || known.sats != sats || known.outnum.is_some_and(|n| n != outnum) {
                        return Err(format!(
                            "funding output {outnum} holds {sats} atoms of {}, not the {} atoms of {} \
                             this device knows for lane {}",
                            hexbytes(&asset),
                            known.sats,
                            hexbytes(&known.asset),
                            l + 1
                        ));
                    }
                }
            }

            Ok(CheckedLanesFunding { node_id, dbid, asset0_key, verified })
        })();
        match checked {
            Err(reason) => {
                if self.policy.is_enforce() {
                    let msg = format!("CHECK_SYM_LANES_FUNDING refused: {reason}");
                    eprintln!("seqln-signer: POLICY REJECT: {msg}");
                    self.refuse(msg);
                    return Outcome::Reply(approve_reply(msg::HSMD_CHECK_SYM_LANES_FUNDING_REPLY, false));
                }
            }
            Ok(CheckedLanesFunding { node_id, dbid, asset0_key, verified }) => {
                if let Some(st) = self.store.get_mut(&node_id, dbid) {
                    let mut changed = false;
                    if st.option_sym_lanes.is_none() {
                        st.option_sym_lanes = Some(true);
                        changed = true;
                    }
                    if st.pay.asset.is_none() {
                        st.pay.asset = Some(asset0_key);
                        changed = true;
                    }
                    if st.lanes.is_empty() {
                        for (outnum, asset, sats) in verified {
                            st.lanes.push(policy::Lane {
                                asset,
                                sats,
                                outnum: Some(outnum),
                                pay: crate::payments::PayTrack::default(),
                            });
                        }
                        changed = true;
                    } else {
                        for (lane, (outnum, _, _)) in st.lanes.iter_mut().zip(verified) {
                            if lane.outnum.is_none() {
                                lane.outnum = Some(outnum);
                                changed = true;
                            }
                        }
                    }
                    if !st.lanes_funding_checked {
                        st.lanes_funding_checked = true;
                        changed = true;
                    }
                    if changed {
                        self.store_dirty = true;
                    }
                }
            }
        }
        Outcome::Reply(approve_reply(msg::HSMD_CHECK_SYM_LANES_FUNDING_REPLY, true))
    }

    /// Record a further lane of a channel the first time a request names it.
    fn pin_lane(&mut self, peer: &[u8; 33], dbid: u64, asset: [u8; 33], sats: u64, outnum: Option<u32>) {
        if let Some(st) = self.store.get_mut(peer, dbid) {
            match st.lanes.iter_mut().find(|l| l.asset == asset) {
                Some(l) => {
                    if l.outnum.is_none() && outnum.is_some() {
                        l.outnum = outnum;
                        self.store_dirty = true;
                    }
                }
                None => {
                    if st.lanes.len() < policy::MAX_LANES {
                        st.lanes.push(policy::Lane { asset, sats, outnum, pay: crate::payments::PayTrack::default() });
                        self.store_dirty = true;
                    }
                }
            }
        }
    }

    /// SIGN_SYM_LANES_STATE (75): our update signature on a state of a
    /// channel of several assets. Each lane's settlement is held to that
    /// lane as a one-asset channel's is (`sym::check_settlement`), and what
    /// it leaves this side in each lane to the payments this device
    /// approved in that lane's asset, and to the swaps it approved
    /// (APPROVE_SYM_SWAP): a state that gives a lane's asset away with no
    /// payment or swap of ours to account for it is refused. The state is
    /// in the channel's own form and its number is the next on its side, as
    /// for a channel of one asset ([`Self::sign_sym_state_checked`]).
    fn sign_sym_lanes_state_checked(&mut self, req: &Request) -> Outcome {
        const WHAT: &str = "SIGN_SYM_LANES_STATE refused";
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("{WHAT}: {reason}"));
        }
        let checked = self.check_sym_lanes_state(req);
        let mut c = match checked {
            Ok(c) => c,
            Err(reason) => {
                if self.policy.is_enforce() {
                    return Outcome::Reject(format!("{WHAT}: {reason}"));
                }
                return opt(self.h_sign_sym_lanes_state_unchecked(req));
            }
        };
        if self.policy.is_enforce() {
            if let Some(reason) = c.funding_unchecked_err.take() {
                return Outcome::Reject(format!("{WHAT}: {reason}"));
            }
        }
        if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
            if st.prune_swaps(self.now, self.limits.period_secs) {
                self.store_dirty = true;
            }
        }
        // Every lane is held to its balance. The one exception is the
        // lane a swap this device approved gives from: it is short by
        // that leg, which its plan charges like any other shortfall.
        // Match and consume swaps in permissive mode too so applied
        // approvals do not linger in the store if enforce mode is later
        // enabled.
        let swap = match self.lanes_balance(req, &c) {
            Ok(s) => s,
            Err(reason) => {
                if self.policy.is_enforce() {
                    return Outcome::Reject(format!("{WHAT}: {reason}"));
                }
                None
            }
        };
        let swap_used = swap.map(|(i, _)| i);
        if self.policy.is_enforce() {
            for (l, plan) in c.plans.iter().enumerate() {
                let held = if swap.map(|(_, give)| give) == Some(l) {
                    self.check_plan_charges(plan)
                } else {
                    self.check_plan(plan)
                };
                if let Err(reason) = held {
                    return Outcome::Reject(format!("{WHAT}: lane {l}: {reason}"));
                }
            }
        }
        for (asset, sats) in &c.pin {
            self.pin_lane(&req.node_id, req.dbid, *asset, *sats, None);
        }
        let sk = self.kernel().channel_secrets(&req.node_id, req.dbid).delayed;
        let sig = taproot::sign(self.kernel().secp(), &c.msg, &sk);
        self.note_sym_signed(&req.node_id, req.dbid, c.local, c.commit_num, c.peer_signed, c.paid0, &c.msg);
        let plans = std::mem::take(&mut c.plans);
        for (l, plan) in plans.into_iter().enumerate() {
            if l == 0 {
                self.apply_plan(&req.node_id, req.dbid, plan);
                continue;
            }
            let charge = (plan.asset, plan.charge_msat);
            if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
                if let Some(lane) = st.lanes.get_mut(l - 1) {
                    if lane.pay != plan.track {
                        lane.pay = plan.track;
                        self.store_dirty = true;
                    }
                }
            }
            if self.policy.is_enforce() && charge.1 > 0 {
                self.store.ledger.prune(self.now, self.limits.period_secs);
                self.store.ledger.charge(charge.0, charge.1, self.now);
                self.store_dirty = true;
            }
        }
        if let Some(i) = swap_used {
            let side = if c.local { 0 } else { 1 };
            if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
                if let Some(sw) = st.swaps.get_mut(i) {
                    sw.used[side] = true;
                    if sw.used == [true, true] {
                        st.swaps.remove(i);
                    }
                    self.store_dirty = true;
                }
            }
        }
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_LANES_STATE_REPLY);
        w.bytes(&sig);
        Outcome::Reply(w.into_vec())
    }

    /// The lanes' balance checks: a lane short of what this device tracks is
    /// refused, unless it is the leg this side gives of a swap it approved
    /// whose other leg this state pays it. Ok(Some((i, lane))): swap `i`
    /// applied, and `lane` is the one it gives from.
    fn lanes_balance(&self, req: &Request, c: &LanesChecked) -> Result<Option<(usize, usize)>, String> {
        let short: Vec<usize> = (0..c.plans.len())
            .filter(|&l| c.plans[l].balance.map_or(false, |b| b.short > 0))
            .collect();
        if short.is_empty() {
            return Ok(None);
        }
        let side = if c.local { 0 } else { 1 };
        if short.len() == 1 {
            let g = short[0];
            let b = c.plans[g].balance.unwrap();
            if let Some(st) = self.store.get(&req.node_id, req.dbid) {
                // Pick the tightest matching approval (exact match / smallest
                // combined slack first, breaking ties in favor of an in-flight
                // swap already applied on the other side, then FIFO) so a
                // narrower swap never greedily consumes a wider pending one.
                let mut best: Option<(usize, (u128, bool, u64, usize))> = None;
                for (i, sw) in st.swaps.iter().enumerate() {
                    if sw.used[side] || sw.is_expired(self.now, self.limits.period_secs) {
                        continue;
                    }
                    if sw.give_asset != c.lane_assets[g] {
                        continue;
                    }
                    let give_atoms = sw.give_msat / 1000;
                    // What it gives may round up an atom; what it takes down.
                    if b.short > give_atoms + 1 {
                        continue;
                    }
                    let t = match c.lane_assets.iter().position(|a| *a == sw.take_asset) {
                        Some(t) if t != g => t,
                        _ => continue,
                    };
                    let tb = match c.plans[t].balance {
                        Some(tb) => tb,
                        None => continue,
                    };
                    let take_atoms = sw.take_msat / 1000;
                    let before = tb.prev_value.saturating_sub(tb.removed_atoms);
                    let expected_take = (before as u128) + (take_atoms as u128);
                    if (tb.value as u128) + 1 < expected_take {
                        continue;
                    }
                    let give_diff = b.short.abs_diff(give_atoms);
                    let take_diff = (tb.value as u128).abs_diff(expected_take);
                    let key = ((give_diff as u128) + take_diff, !sw.used[1 - side], give_diff, i);
                    if best.map_or(true, |(_, best_key)| key < best_key) {
                        best = Some((i, key));
                    }
                }
                if let Some((i, _)) = best {
                    return Ok(Some((i, g)));
                }
            }
        }
        let l = short[0];
        Err(format!(
            "lane {l} ({}): {}",
            hexbytes(&c.lane_assets[l]),
            c.plans[l].balance.and_then(|b| b.refusal()).unwrap_or_default()
        ))
    }

    fn check_sym_lanes_state(&self, req: &Request) -> Result<LanesChecked, String> {
        let st = self
            .store
            .get(&req.node_id, req.dbid)
            .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
        Self::sym_form(st, SymForm::Lanes)?;
        let q = parse_sym_lanes_state(&req.hsmd_msg).ok_or("malformed request")?;
        let b = &q.base;
        if b.funding_txid != st.funding_txid || b.funding_vout != st.funding_txout as u32 {
            return Err("the request names another funding output".to_string());
        }
        if Some(b.we_opened) != st.is_outbound {
            return Err("the request says the other side opened the channel".to_string());
        }
        if b.remote_update_key != st.remote_delayed {
            return Err("the peer's update key differs from setup_channel".to_string());
        }
        let delay = st.local_to_self_delay.max(st.remote_to_self_delay);
        if b.delay != delay {
            return Err(format!("shared delay {} is not the channel's {delay}", b.delay));
        }
        let asset0 = explicit_asset(&b.asset).ok_or("the channel asset is not explicit")?;
        if let Some(chan) = st.pay.asset {
            if chan != asset0 {
                return Err(format!("the state is not in the channel's asset {}", chan.display()));
            }
        }
        if q.funding_sats != st.funding_sats {
            return Err(format!("lane 0 is {} atoms, not the funding's {}", q.funding_sats, st.funding_sats));
        }
        if q.lanes.is_empty() || q.lanes.len() > policy::MAX_LANES {
            return Err(format!("{} further lanes", q.lanes.len()));
        }
        let mut funding_unchecked_err = None;
        if !st.lanes_funding_checked {
            if st.is_outbound == Some(true) {
                funding_unchecked_err =
                    Some("the channel's funding transaction is not checked yet".to_string());
            } else if b.commit_num > 0 {
                funding_unchecked_err = Some(
                    "the channel's funding transaction is not checked yet: no state past state 0 may be signed"
                        .to_string(),
                );
            }
        }
        let mut lane_assets = vec![b.asset];
        let mut lane_sats = vec![st.funding_sats];
        let mut pin = Vec::new();
        for (l, (a, v)) in q.lanes.iter().enumerate() {
            if a[0] != 0x01 || lane_assets.contains(a) {
                return Err(format!("lane {}'s asset is the channel's or another lane's", l + 1));
            }
            // A lane of nothing has no output, so the state would be the
            // state of a channel without it: another form under this one's
            // name.
            if *v == 0 {
                return Err(format!("lane {} holds nothing: a lane holds at least one atom", l + 1));
            }
            match st.lanes.get(l) {
                Some(known) if known.asset != *a || known.sats != *v => {
                    return Err(format!(
                        "lane {} is {} atoms of {}; this device knows {} atoms of {}",
                        l + 1,
                        v,
                        hexbytes(a),
                        known.sats,
                        hexbytes(&known.asset)
                    ));
                }
                Some(_) => {}
                None if st.lanes_funding_checked || st.local_signed.is_some() || st.remote_signed.is_some() => {
                    return Err(format!(
                        "the request names {} lanes of the {} this device knows",
                        q.lanes.len(),
                        st.lanes.len()
                    ));
                }
                None => pin.push((*a, *v)),
            }
            lane_assets.push(*a);
            lane_sats.push(*v);
        }
        if st.lanes.len() > q.lanes.len() {
            return Err(format!("the request names {} lanes of the {} this device knows", q.lanes.len(), st.lanes.len()));
        }
        let local = match b.owner {
            0 => true,
            1 => false,
            o => return Err(format!("bad owner {o}")),
        };
        let owner_opened = local == b.we_opened;
        if sym::state_num(b.commit_num, owner_opened) != Some(b.num) {
            return Err(format!("state {} is not the number of commitment {}", b.num, b.commit_num));
        }
        if q.htlc_lanes.len() != b.htlcs.len() || q.htlc_lanes.iter().any(|&l| l as usize >= lane_assets.len()) {
            return Err("an HTLC names no lane of the channel".to_string());
        }
        policy::check_listed_htlcs(&b.htlcs)?;
        // Each output's lane: by its asset, lane 0's when it names none.
        let mut out_lane = Vec::with_capacity(b.outs.len());
        for i in 0..b.outs.len() {
            let a = b.assets.get(i).copied().flatten().unwrap_or(b.asset);
            let l = lane_assets
                .iter()
                .position(|x| *x == a)
                .ok_or_else(|| format!("settlement output {i} is in no lane of the channel"))?;
            out_lane.push(l);
        }
        let secp = self.kernel().secp();
        let bp = self.kernel().channel_basepoints(&req.node_id, req.dbid);
        // What the state leaves this side in each lane, against that lane's
        // own record (lane 0's is the channel's).
        struct LaneState {
            track: payments::PayTrack,
            asset: AssetKey,
            value: u64,
            offered: Vec<Offered>,
            listed: usize,
        }
        let mut lanes = Vec::with_capacity(lane_assets.len());
        let mut paid0 = 0;
        for l in 0..lane_assets.len() {
            let outs: Vec<sym::Out> =
                (0..b.outs.len()).filter(|&i| out_lane[i] == l).map(|i| b.outs[i].clone()).collect();
            let htlcs: Vec<sym::StateHtlc> = (0..b.htlcs.len())
                .filter(|&i| q.htlc_lanes[i] as usize == l)
                .map(|i| sym::StateHtlc {
                    ours: b.htlcs[i].side == Side::Local as u8,
                    amount_msat: b.htlcs[i].amount_msat,
                    payment_hash: b.htlcs[i].payment_hash,
                    cltv_expiry: b.htlcs[i].cltv_expiry,
                })
                .collect();
            let paid = sym::check_settlement(
                secp,
                lane_sats[l],
                &bp[1],
                &st.remote_payment,
                &bp[2],
                &st.remote_htlc,
                &htlcs,
                &outs,
                Self::sym_dust(st),
            )
            .map_err(|e| format!("lane {l}: {e}"))?;
            if l == 0 {
                paid0 = paid.ours;
            }
            let offered: Vec<Offered> = htlcs
                .iter()
                .filter(|h| h.ours)
                .map(|h| Offered { amount_msat: h.amount_msat, hash: h.payment_hash, cltv: h.cltv_expiry })
                .collect();
            lanes.push(LaneState {
                track: if l == 0 {
                    st.pay.clone()
                } else {
                    st.lanes.get(l - 1).map(|x| x.pay.clone()).unwrap_or_default()
                },
                asset: explicit_asset(&lane_assets[l]).ok_or("a lane's asset is not explicit")?,
                value: paid.ours.saturating_add(paid.offered),
                offered,
                listed: htlcs.len(),
            });
        }
        if !st.lanes_funding_checked && funding_unchecked_err.is_none() && lanes[1..].iter().any(|x| x.value > 0) {
            funding_unchecked_err = Some(
                "the channel's funding transaction is not checked yet: no further lane may pay this side"
                    .to_string(),
            );
        }
        let ch = self.sym_channel(&req.node_id, req.dbid, st, &b.asset)?;
        let (program, rest) =
            ch.state_in(secp, b.num, &b.outs, &b.assets).ok_or("cannot build the state's output")?;
        let msg = ch.upd_msg(b.num, &program, &rest);
        let peer_signed = match b.sig_remote {
            None => false,
            Some(sig) => {
                if !sym::verify(secp, &msg, &sig, &st.remote_delayed) {
                    return Err(format!("the peer's signature on state {} does not verify", b.num));
                }
                true
            }
        };
        // One state moves every lane, so the lanes stand at one number:
        // the channel's (a lane first named by this state has none yet).
        let side_n = |t: &payments::PayTrack| (if local { &t.local } else { &t.remote }).as_ref().map(|s| s.n);
        let n0 = side_n(&st.pay);
        if let Some((l, n)) = (1..lanes.len()).find_map(|l| side_n(&lanes[l].track).filter(|n| Some(*n) != n0).map(|n| (l, n))) {
            return Err(format!(
                "lane {l} stands at state {n} and the channel at {}: a state moves every lane together",
                n0.map_or("none".to_string(), |n| n.to_string())
            ));
        }
        let unchanged = lanes.iter().all(|x| x.track.side_is(local, x.value, &x.offered));
        let mut plans = Vec::with_capacity(lanes.len());
        if Self::sym_step(st, local, b.commit_num, &msg, unchanged)? {
            for (l, x) in lanes.into_iter().enumerate() {
                plans.push(
                    x.track
                        .plan(local, b.commit_num, x.asset, x.value, x.offered, x.listed)
                        .map_err(|e| format!("lane {l}: {e}"))?,
                );
            }
        }
        Ok(LanesChecked {
            local,
            commit_num: b.commit_num,
            paid0,
            msg,
            peer_signed,
            plans,
            lane_assets,
            pin,
            funding_unchecked_err,
        })
    }

    /// Permissive mode only: the update signature on what the request names.
    fn h_sign_sym_lanes_state_unchecked(&self, req: &Request) -> Option<Vec<u8>> {
        let q = parse_sym_lanes_state(&req.hsmd_msg)?;
        let st = self.store.get(&req.node_id, req.dbid)?;
        let ch = self.sym_channel(&req.node_id, req.dbid, st, &q.base.asset).ok()?;
        let (program, rest) = ch.state_in(self.kernel().secp(), q.base.num, &q.base.outs, &q.base.assets)?;
        let sk = self.kernel().channel_secrets(&req.node_id, req.dbid).delayed;
        let sig = taproot::sign(self.kernel().secp(), &ch.upd_msg(q.base.num, &program, &rest), &sk);
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_LANES_STATE_REPLY);
        w.bytes(&sig);
        Some(w.into_vec())
    }

    /// APPROVE_SYM_SWAP (76): a swap this side asks for or takes on a
    /// channel of several assets, before it is committed. Approved when
    /// both assets are the channel's and what it gives fits that asset's
    /// allowance, as a payment's amount does; recorded, so that the state
    /// that moves the two lanes is one this device approved.
    fn approve_sym_swap(&mut self, req: &Request) -> Outcome {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        let parsed = (|| {
            r.u16()?;
            let give_asset = r.arr33()?;
            let give_msat = r.u64()?;
            let take_asset = r.arr33()?;
            let take_msat = r.u64()?;
            (r.remaining() == 0).then_some((give_asset, give_msat, take_asset, take_msat))
        })();
        let (give_asset, give_msat, take_asset, take_msat) = match parsed {
            Some(p) => p,
            None => return Outcome::Sentinel,
        };
        if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
            if st.prune_swaps(self.now, self.limits.period_secs) {
                self.store_dirty = true;
            }
        }
        let decision = (|| {
            if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
                return Err(reason);
            }
            let st = self
                .store
                .get(&req.node_id, req.dbid)
                .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
            if self.policy.is_enforce() && !st.lanes_funding_checked {
                return Err("the channel's funding transaction is not checked yet".to_string());
            }
            let ours = |a: &[u8; 33]| {
                st.pay.asset.map_or(false, |c| explicit_asset(a) == Some(c))
                    || st.lanes.iter().any(|l| l.asset == *a)
            };
            if !ours(&give_asset) || !ours(&take_asset) || give_asset == take_asset {
                return Err("a swap between two of the channel's assets".to_string());
            }
            if !st.closed
                && !st.predates_validation
                && st.swaps.len() >= policy::MAX_SWAPS
                && !st.swaps.iter().any(|s| s.used == [false, false])
            {
                return Err("too many in-flight swaps pending completion".to_string());
            }
            if self.policy.is_enforce() {
                self.payment_fits(Some(give_msat), explicit_asset(&give_asset).as_ref())?;
            }
            Ok(())
        })();
        if let Err(reason) = decision {
            eprintln!("seqln-signer: APPROVE_SYM_SWAP declined: {reason}");
            return Outcome::Reply(approve_reply(msg::HSMD_APPROVE_SYM_SWAP_REPLY, false));
        }
        if let Some(st) = self.store.get_mut(&req.node_id, req.dbid) {
            if !st.closed && !st.predates_validation {
                while st.swaps.len() >= policy::MAX_SWAPS {
                    if let Some(drop_idx) = st.swaps.iter().position(|s| s.used == [false, false]) {
                        st.swaps.remove(drop_idx);
                    } else {
                        break;
                    }
                }
                st.swaps.push(policy::SwapApproval {
                    give_asset,
                    give_msat,
                    take_asset,
                    take_msat,
                    at: self.now,
                    used: [false, false],
                });
                self.store_dirty = true;
            }
        }
        Outcome::Reply(approve_reply(msg::HSMD_APPROVE_SYM_SWAP_REPLY, true))
    }

    /// SIGN_MUTUAL_CLOSE_LANES_TX (77): closingd's signatures on a close of
    /// a channel of several assets, one per input, each lane held to what
    /// it owes this side (`policy::validate_lanes_close`).
    fn sign_mutual_close_lanes_checked(&mut self, req: &Request) -> Outcome {
        const WHAT: &str = "SIGN_MUTUAL_CLOSE_LANES_TX refused";
        if let Some(reason) = self.no_step(&req.node_id, req.dbid) {
            return Outcome::Reject(format!("{WHAT}: {reason}"));
        }
        let mut r = wire::Reader::new(&req.hsmd_msg);
        let (bt, remote_funding) = match (r.u16(), wire::read_bitcoin_tx(&mut r), r.arr33()) {
            (Some(_), Some(bt), Some(k)) => (bt, k),
            _ => return Outcome::Sentinel,
        };
        if self.policy.is_enforce() {
            let check = (|| {
                let st = self
                    .store
                    .get(&req.node_id, req.dbid)
                    .ok_or_else(|| self.untracked(&req.node_id, req.dbid))?;
                if remote_funding != st.remote_funding {
                    return Err("remote_funding_key differs from setup_channel".to_string());
                }
                let own_close = self.own_close_script(st);
                policy::validate_lanes_close(st, self.own_sweep_script_set(), own_close.as_deref(),
                    &self.close_destinations, &bt.tx)?;
                self.paid_fee_within_limit(st, &bt.tx, Self::close_fee(st, &bt.tx), "the close's fee")
            })();
            if let Err(reason) = check {
                return Outcome::Reject(format!("{WHAT}: {reason}"));
            }
        }
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let local_funding = self.kernel().pubkey_of(&s.funding);
        let wscript = self.kernel().funding_wscript(&local_funding, &remote_funding);
        let mut w = Writer::new(msg::HSMD_SIGN_MUTUAL_CLOSE_LANES_TX_REPLY);
        w.u16(bt.tx.inputs.len() as u16);
        for i in 0..bt.tx.inputs.len() {
            let one = match self.sig_reply(&bt, i, &wscript, &s.funding, SIGHASH_ALL, 0) {
                Some(v) => v,
                None => return Outcome::Sentinel,
            };
            // A sign-tx reply: type(2), then the signature and its sighash.
            w.bytes(&one[2..]);
        }
        if self.store.record_close(bt.txid) {
            self.store_dirty = true;
        }
        self.note_close_signed(&req.node_id, req.dbid);
        Outcome::Reply(w.into_vec())
    }

    /// SIGN_SYM_HTLC (71): a settlement HTLC output, by the leaf that pays
    /// this side (the SUCCESS of one it received, the TIMEOUT of one it
    /// offered), with its HTLC basepoint's key, untweaked. The claim pays
    /// this device's own scripts only, as a taproot-covenant claim does.
    fn h_sign_sym_htlc(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let (bt, proofs_empty) = wire::read_elements_tx_proofs(&mut r)?;
        let input = r.u32()? as usize;
        let leaf = r.u16_prefixed()?;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        if input >= bt.tx.inputs.len() || leaf.is_empty() {
            return None;
        }
        let genesis = self.genesis?;
        let prevouts = (0..bt.tx.inputs.len())
            .map(|i| {
                wire::psbt_input_elements_prevout(&bt.psbt, i)
                    .map(|(asset, value, script)| taproot::Prevout { asset, value, script })
            })
            .collect::<Option<Vec<_>>>()?;
        if !is_p2tr(&prevouts[input].script) {
            return None;
        }
        let k = self.kernel();
        let ours = k.channel_basepoints(&peer_id, dbid)[2];
        if self.policy.is_enforce() && !sym::leaf_pays_key(&leaf, &ours) {
            self.refuse(
                "SIGN_SYM_HTLC refused: the leaf is neither the SUCCESS nor the TIMEOUT leaf of \
                 this side's HTLC key"
                    .to_string(),
            );
            return None;
        }
        if let Some(st) = self.store.get(&peer_id, dbid) {
            if self.policy.is_enforce() && !st.option_sym {
                self.refuse("SIGN_SYM_HTLC refused: the channel is not a symmetric channel".to_string());
                return None;
            }
        }
        self.enforce_tcov("SIGN_SYM_HTLC", &peer_id, dbid, &bt, proofs_empty, input, &prevouts, None, true)
            .ok()?;
        let sighash = taproot::elements_sighash(
            &bt.tx,
            &prevouts,
            input,
            Some(&leaf),
            taproot::SIGHASH_DEFAULT,
            &genesis,
        )?;
        let sk = k.channel_secrets(&peer_id, dbid).htlc;
        let sig = taproot::sign(k.secp(), &sighash, &sk);
        let mut w = Writer::new(msg::HSMD_SIGN_TCOV_REPLY);
        w.bytes(&sig);
        Some(w.into_vec())
    }

    /// The enforce gate for a taproot-covenant spend, whose signature commits
    /// to every output: each one is unblinded and pays one of the node's own
    /// scripts, or, for SIGN_TCOV_LOCAL_HTLC (`local` given: the point and
    /// number of our commitment), D, the to_local of that commitment, at the
    /// input's own index, where the covenant sends the HTLC's value; and
    /// what leaves, the fee outputs, is within the payment limit of each
    /// asset. The input it signs is in the channel's asset, unblinded, and
    /// the transaction has no issuance or output proof (its signature hash
    /// takes them as empty).
    ///
    /// D carries exactly the input's value in the input's asset, as the
    /// covenant sends it: the signature commits to every input's previous
    /// output as the request states it, so it is good only if that value is
    /// the output's own. And the commitment is not one whose secret this
    /// device revealed: the peer takes a revoked commitment's D.
    ///
    /// An approved claim's (txid, index, D) is kept for SIGN_HTLC_TX_MINGLE.
    #[allow(clippy::too_many_arguments)]
    fn enforce_tcov(
        &self,
        label: &str,
        peer_id: &[u8; 33],
        dbid: u64,
        bt: &BitcoinTx,
        proofs_empty: bool,
        input: usize,
        prevouts: &[taproot::Prevout],
        local: Option<&([u8; 33], u64)>,
        allow_lanes: bool,
    ) -> Result<(), ()> {
        if !self.policy.is_enforce() {
            return Ok(());
        }
        let check = (|| -> Result<Option<Vec<u8>>, String> {
            if !proofs_empty {
                return Err("the transaction carries an issuance or output proof".to_string());
            }
            let asset = explicit_asset(&prevouts[input].asset)
                .ok_or("the input's asset is not explicit")?;
            explicit_amount(&prevouts[input].value).ok_or("the input's value is not explicit")?;
            let st = self.store.get(peer_id, dbid);
            if let Some(st) = st {
                if let Some(chan) = st.pay.asset {
                    let asset_ok = chan == asset
                        || (allow_lanes
                            && st.is_lanes()
                            && st.lanes.iter().any(|l| explicit_asset(&l.asset) == Some(asset)));
                    if !asset_ok {
                        return Err(format!(
                            "the input is not in the channel's asset {}",
                            chan.display()
                        ));
                    }
                }
            }
            let d = match local {
                None => None,
                Some((point, n)) => {
                    let st = st.ok_or_else(|| self.untracked(peer_id, dbid))?;
                    if !st.option_tcov {
                        return Err("the channel is not a taproot-covenant channel".to_string());
                    }
                    if let Some(r) = st.revoked_through.filter(|r| n <= r) {
                        return Err(format!(
                            "commitment {n} of ours is revoked (secrets revealed through {r}): the \
                             peer takes what its claims pay"
                        ));
                    }
                    Some(policy::tcov_local_to_local(self.kernel(), peer_id, dbid, st, point)?)
                }
            };
            let own = self.own_sweep_script_set();
            let mut fees = Losses::new();
            for (i, o) in bt.tx.outputs.iter().enumerate() {
                let a = explicit_asset(&o.asset).ok_or_else(|| format!("output {i} has a blinded asset"))?;
                let v = explicit_amount(&o.value).ok_or_else(|| format!("output {i} has a blinded value"))?;
                if o.nonce != [0x00] {
                    return Err(format!("output {i} is blinded"));
                }
                if o.script.is_empty() {
                    let f = fees.entry(a).or_insert(0);
                    *f = f.saturating_add(v);
                } else if !own.contains(&o.script) {
                    if !(i == input && d.as_ref() == Some(&o.script)) {
                        return Err(format!(
                            "output {i} pays {}, which is not one of this device's own scripts",
                            hexbytes(&o.script)
                        ));
                    }
                    if o.asset != prevouts[input].asset || o.value != prevouts[input].value {
                        return Err(format!(
                            "output {i} pays the commitment's to_local {v} atoms, not the value of \
                             the HTLC output the claim spends"
                        ));
                    }
                }
            }
            for (a, fee) in &fees {
                self.within_limit(a, *fee, "what it lets leave this device")?;
            }
            Ok(d)
        })();
        match check {
            Ok(d) => {
                if let Some(d) = d {
                    let mut claims = self.tcov_claims.borrow_mut();
                    if claims.len() >= TCOV_CLAIMS {
                        claims.pop_front();
                    }
                    claims.push_back((bt.txid, input, d));
                }
                Ok(())
            }
            Err(reason) => {
                self.refuse(format!("{label} refused: {reason}"));
                Err(())
            }
        }
    }

    /// The outputs of a spend of channel (`peer_id`, `dbid`)'s outputs
    /// that are the spend's own: what its channel inputs pass on, which
    /// pays neither this device's scripts nor a fee, and which
    /// SIGN_HTLC_TX_MINGLE lets through while it signs the spend's fee
    /// coins. By index, for this one transaction:
    ///
    ///  * D of a covenant claim SIGN_TCOV_LOCAL_HTLC approved for this very
    ///    transaction, at the claim's own input index;
    ///  * the two outputs of a credit claim ([`Self::credit_claim_outputs`]);
    ///  * the leading outputs of a symmetric channel's kickoff, update or
    ///    settlement, which pass on what every channel input brings: on a
    ///    channel of several assets, every lane's ([`Self::sym_spend_outputs`]).
    ///
    /// Which outputs these are is read from the request, and so is what the
    /// channel's inputs are worth: neither is trusted with the wallet's coins.
    /// Whatever is let through here, the coins the device signs must come
    /// back to its own scripts or be the fee
    /// ([`Self::fee_coins_come_back`]), so the outputs named here are paid
    /// by the inputs the device does not sign, or the transaction does not
    /// balance.
    fn channel_spend_outputs(
        &self,
        peer_id: &[u8; 33],
        dbid: u64,
        utxos: &[wire::HsmUtxo],
        psbt: &[u8],
        tx: &kernel::ElementsTx,
        txid: &[u8; 32],
    ) -> std::collections::BTreeSet<usize> {
        let mut passed: std::collections::BTreeSet<usize> = self
            .tcov_claims
            .borrow()
            .iter()
            .filter(|(t, i, d)| t == txid && tx.outputs.get(*i).is_some_and(|o| o.script == *d))
            .map(|(_, i, _)| *i)
            .collect();
        if let Some(st) = self.store.get(peer_id, dbid) {
            passed.extend(self.credit_claim_outputs(peer_id, dbid, st, psbt, tx));
            passed.extend(Self::sym_spend_outputs(st, utxos, psbt, tx));
        }
        passed
    }

    /// A credit claim this device's side makes (`option_seq_credit`): input
    /// 0 spends the provider's credit output by its CLAIM leaf, which needs
    /// no signature, so the fee coins are all lightningd asks to be signed.
    /// Its output 0 keeps the rest under the input's own script, at most the
    /// input's value in the input's asset, and output 1 pays this side's
    /// static payment script (the claim leaf's U). Those two outputs are the
    /// claim's own: returned (as 0 and 1) when the transaction has that
    /// shape, else nothing.
    fn credit_claim_outputs(
        &self,
        peer_id: &[u8; 33],
        dbid: u64,
        st: &ChannelState,
        psbt: &[u8],
        tx: &kernel::ElementsTx,
    ) -> Vec<usize> {
        if !st.option_credit || st.is_outbound != Some(false) {
            return Vec::new();
        }
        let Some((in_asset, in_value, in_spk)) = wire::psbt_input_elements_prevout(psbt, 0) else {
            return Vec::new();
        };
        let (Some(o0), Some(o1)) = (tx.outputs.first(), tx.outputs.get(1)) else {
            return Vec::new();
        };
        let u = taproot::p2wpkh(&self.kernel().channel_basepoints(peer_id, dbid)[1]);
        let same_asset = |a: &[u8]| explicit_asset(a).is_some() && a == in_asset.as_slice();
        let keeps = o0.script == in_spk
            && same_asset(&o0.asset)
            && matches!((explicit_amount(&o0.value), explicit_amount(&in_value)), (Some(a), Some(b)) if a <= b);
        if keeps && o1.script == u && same_asset(&o1.asset) && o0.nonce == [0x00] && o1.nonce == [0x00] {
            vec![0, 1]
        } else {
            Vec::new()
        }
    }

    /// A symmetric channel's kickoff, update or settle (`crate::sym`), whose
    /// fee coins this device is asked to sign. Its channel inputs are those
    /// that are not wallet coins of the request, input 0 among them: the
    /// channel's outputs, which this device does not sign here (their
    /// witness is the kickoff's two signatures from the open, both update
    /// signatures, or nothing at all). The outputs from 0 on pass their
    /// value on, and those leading outputs are the spend's own when
    /// together they carry, asset by asset, exactly the explicit value the
    /// channel inputs bring in each explicit asset, as the request states
    /// them: returned by index, else nothing.
    ///
    /// Most spends have one channel input. A settle-clock channel's kickoff
    /// and settle spend two, in two assets (the funding or a state's marker,
    /// and the seed or the clock). A channel of several assets settles every
    /// lane's state output in one transaction, each in its lane's asset,
    /// and its leading outputs are lane 0's settlement, then lane 1's, and
    /// so on; each of its channel inputs must be its own lane's output
    /// ([`Self::lane_inputs_are_the_channels`]).
    fn sym_spend_outputs(
        st: &ChannelState,
        utxos: &[wire::HsmUtxo],
        psbt: &[u8],
        tx: &kernel::ElementsTx,
    ) -> Vec<usize> {
        let none = Vec::new();
        if !st.option_sym {
            return none;
        }
        let is_coin = |i: &kernel::TxInput| utxos.iter().any(|u| u.txid == i.txhash && u.vout == i.index);
        if tx.inputs.first().is_none_or(is_coin) {
            return none;
        }
        // What each channel input brings, as (explicit asset, value).
        let mut brought: Vec<(Vec<u8>, u64)> = Vec::new();
        for (j, inp) in tx.inputs.iter().enumerate() {
            if is_coin(inp) {
                continue;
            }
            let Some((a, v, _)) = wire::psbt_input_elements_prevout(psbt, j) else {
                return none;
            };
            let (Some(_), Some(v)) = (explicit_asset(&a), explicit_amount(&v)) else {
                return none;
            };
            brought.push((a, v));
        }
        if !Self::lane_inputs_are_the_channels(st, &brought) {
            return none;
        }
        let mut owed: Vec<(Vec<u8>, u64)> = Vec::new();
        for (a, v) in brought {
            match owed.iter_mut().find(|(x, _)| *x == a) {
                Some((_, t)) => match t.checked_add(v) {
                    Some(sum) => *t = sum,
                    None => return none,
                },
                None => owed.push((a, v)),
            }
        }
        let mut m = 0;
        while owed.iter().any(|(_, t)| *t > 0) {
            let Some(o) = tx.outputs.get(m) else {
                return none;
            };
            let Some(v) = explicit_amount(&o.value) else {
                return none;
            };
            let Some((_, t)) = owed.iter_mut().find(|(x, _)| *x == o.asset) else {
                return none;
            };
            if o.script.is_empty() || o.nonce != [0x00] || v > *t {
                return none;
            }
            *t -= v;
            m += 1;
        }
        (0..m).collect()
    }

    /// Whether the channel inputs of a spend (`brought`: each one's explicit
    /// asset and value, as the request states them) are, on a channel of
    /// several assets whose lanes this device knows, each a different
    /// lane's output holding that lane's whole funding in its asset: lane
    /// 0's the funding amount in the channel's asset (in any asset no
    /// further lane holds while the device has not learnt the channel's),
    /// lane i's the atoms the device holds for it. A lane's funding output,
    /// its KO and its every state output hold exactly that, since a kickoff
    /// and UPD keep an output's value and asset; so a request that claims a
    /// lane holds more, or spends one lane twice, names no spend of the
    /// channel. Every other channel's spend, and one of several assets whose
    /// lanes the device has not learnt, is held to conservation alone
    /// ([`Self::fee_coins_come_back`]).
    fn lane_inputs_are_the_channels(st: &ChannelState, brought: &[(Vec<u8>, u64)]) -> bool {
        if st.lanes.is_empty() {
            return true;
        }
        let mut spent = vec![false; 1 + st.lanes.len()];
        brought.iter().all(|(a, v)| {
            let lane = match st.lanes.iter().position(|l| l.asset[..] == a[..]) {
                Some(l) => Some((1 + l, st.lanes[l].sats)),
                None if st.pay.asset.is_none_or(|c| explicit_asset(a) == Some(c)) => Some((0, st.funding_sats)),
                None => None,
            };
            match lane {
                Some((l, sats)) if !spent[l] && *v == sats => {
                    spent[l] = true;
                    true
                }
                _ => false,
            }
        })
    }

    /// The wallet coins of `psbt` this device would sign, each with the
    /// value its signature commits to and, when the request carries the
    /// transaction that made it (`PSBT_IN_NON_WITNESS_UTXO`), its asset. A
    /// segregated-witness signature binds the value of the coin it spends
    /// and not its asset, and the input's witness_utxo is the host's word:
    /// only the previous transaction, whose hash is the outpoint's txid,
    /// says what asset the coin is in. One that is not the outpoint's, or
    /// that does not hold the script and value the request names, is
    /// refused outright.
    fn signed_coins(utxos: &[wire::HsmUtxo], tx: &kernel::ElementsTx, psbt: &[u8]) -> Result<Vec<Coin>, String> {
        let mut coins = Vec::new();
        for u in utxos {
            let Some(j) = tx.inputs.iter().position(|i| i.txhash == u.txid && i.index == u.vout) else {
                continue;
            };
            // Never signed: a close output named without its channel.
            if u.is_unilateral_close && u.close.is_none() {
                continue;
            }
            let asset = match wire::psbt_input_prev_tx(psbt, j) {
                None => None,
                Some(prev) => {
                    let o = wire::prev_output(prev, tx.network, &u.txid, u.vout).ok_or_else(|| {
                        format!("input {j} carries a previous transaction that is not the one its outpoint names")
                    })?;
                    if o.script != u.script_pubkey || explicit_amount(&o.value) != Some(u.amount) {
                        return Err(format!(
                            "input {j}'s previous transaction pays its outpoint another script or \
                             amount than the request names"
                        ));
                    }
                    Some(explicit_asset(&o.asset).ok_or_else(|| format!("input {j}'s coin has a blinded asset"))?)
                }
            };
            coins.push(Coin { input: j, amount: u.amount, asset });
        }
        Ok(coins)
    }

    /// Conservation for a transaction that passes a channel output's value
    /// on (`passed`: what its own outputs carry, per asset) while this
    /// device signs wallet coins (`coins`) into it. The coins must come
    /// back: for every asset the spend passes on, the coins that may be in
    /// that asset are worth at most what the transaction pays this device's
    /// own scripts in it (`back`) and its fee in it (`fees`, held to the
    /// payment limit by the caller).
    ///
    /// Every output of such a transaction is one of those three kinds
    /// ([`Self::check_withdrawal`]), all explicit, and the chain makes a
    /// transaction balance asset by asset. So in an asset the spend passes
    /// nothing on in, the coins in it can only become own outputs and fee;
    /// and in one it does pass on, this rule says the same. The outputs
    /// that are not this device's are then paid by the inputs it does not
    /// sign, whatever the request says those inputs hold: nothing here
    /// takes the host's word for a value or an asset.
    ///
    /// A coin may be in an asset unless its previous transaction shows
    /// another ([`Self::signed_coins`]), or it is worth more than every
    /// output in that asset together (`total`), which no input in that
    /// asset can be. A coin with no previous transaction therefore signs
    /// beside outputs in its own asset when its change and fee account for
    /// it, and beside outputs in another asset only when it could not be
    /// that asset's.
    fn fee_coins_come_back(
        coins: &[Coin],
        passed: &Amounts,
        back: &Amounts,
        fees: &Amounts,
        total: &Amounts,
    ) -> Result<(), String> {
        for (asset, &on) in passed {
            if on == 0 {
                continue;
            }
            let all = total.get(asset).copied().unwrap_or(0);
            let may: Vec<&Coin> = coins
                .iter()
                .filter(|c| match c.asset {
                    Some(a) => a == *asset,
                    None => c.amount as u128 <= all,
                })
                .collect();
            let brought = may.iter().fold(0u128, |t, c| t + c.amount as u128);
            let returned = back.get(asset).copied().unwrap_or(0) + fees.get(asset).copied().unwrap_or(0);
            if brought > returned {
                let unproven: Vec<String> =
                    may.iter().filter(|c| c.asset.is_none()).map(|c| c.input.to_string()).collect();
                return Err(format!(
                    "it passes {on} atoms of {} on to outputs that are not this device's, and the \
                     wallet coins it would sign that may be in that asset bring {brought} atoms, of \
                     which {returned} come back to its own scripts or pay the fee: a channel \
                     spend's own outputs are paid by the channel's output, never by the wallet's \
                     coins{}",
                    asset.display(),
                    if unproven.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " (input{} {} carr{} no previous transaction to show another asset)",
                            if unproven.len() == 1 { "" } else { "s" },
                            unproven.join(", "),
                            if unproven.len() == 1 { "ies" } else { "y" }
                        )
                    }
                ));
            }
        }
        Ok(())
    }

    /// SIGN_HTLC_TX_MINGLE (149): sign the wallet's fee coins of a spend of a
    /// channel output whose own input lightningd has finished: a covenant or
    /// credit claim on a taproot-covenant channel, a symmetric channel's
    /// kickoff, update or settlement, with fee coins in whatever asset pays
    /// the fee. The coins are held to the withdrawal rule
    /// ([`Self::check_withdrawal`], each spend on its own against the payment
    /// limits). The spend's own outputs ([`Self::channel_spend_outputs`])
    /// are let through, and then the coins must come back to this device's
    /// scripts or be the fee ([`Self::fee_coins_come_back`]): the device
    /// does not sign the channel's input, so it takes nothing the request
    /// says about it as a reason to let its own coins go. lightningd sends
    /// each coin with the transaction that made it
    /// (`wallet_psbt_add_prevtxs`), the only word on its asset the device
    /// takes; a coin without one counts as in every asset it could be in.
    /// A refused request gets its PSBT back unsigned, which lightningd
    /// cannot finalize, so it tries again later.
    fn h_sign_htlc_tx_mingle(&self, m: &[u8]) -> Option<Vec<u8>> {
        let (peer_id, dbid, utxos, psbt) = wire::parse_sign_htlc_tx_mingle(m)?;
        let (out, _) = self.sign_wallet_inputs_into_psbt(
            "SIGN_HTLC_TX_MINGLE", &utxos, psbt, Bound::Each, 0, Some((&peer_id, dbid)))?;
        let mut w = Writer::new(msg::HSMD_SIGN_HTLC_TX_MINGLE_REPLY);
        w.u32(out.len() as u32);
        w.bytes(&out);
        Some(w.into_vec())
    }

    /// SIGN_WITHDRAWAL (7): sign the node's OWN wallet inputs of a withdrawal /
    /// channel-funding PSBT and return the PSBT with a `PSBT_IN_PARTIAL_SIG` per
    /// signed input, mirroring `handle_sign_withdrawal_tx` -> `sign_our_inputs`
    /// (`hsmd/libhsmd.c`). lightningd `combine_psbt`s the reply back into its own
    /// PSBT and finalizes/broadcasts it, so ANY valid signature suffices (unlike
    /// the byte-exact commitment path); we keep every other PSBT byte untouched so
    /// the outpoints line up and the combine merges cleanly.
    ///
    /// The wallet key is the SAME one `hsm_key_for_utxo` would pick: a mnemonic
    /// (BIP86) node signs even its P2WPKH wallet inputs with the m/86'/0'/0'/0/idx
    /// key (whose HASH160 is the address), a legacy node with m/0/0/idx. We
    /// resolve which by reproducing the input's scriptPubkey from the candidate
    /// key, which also covers native-P2WPKH and P2SH-P2WPKH transparently.
    ///
    /// In enforce mode the transaction is held to [`Self::check_withdrawal`],
    /// and what it lets leave the device counts against the payment limits
    /// ([`Bound::Period`]); once signed it is charged.
    fn h_sign_withdrawal(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let (utxos, psbt) = wire::parse_sign_withdrawal(m)?;
        let (out, charge) =
            self.sign_wallet_inputs_into_psbt("SIGN_WITHDRAWAL", &utxos, psbt, Bound::Period, 0, None)?;
        if let Some((txid, losses, used)) = charge {
            // The approvals of outside addresses it used now belong to it.
            for i in used {
                if let Some(a) = self.spend_approvals.get_mut(i) {
                    a.txid = Some(txid);
                }
            }
            // Once per transaction, across restarts (`Ledger::charged_txids`).
            if !self.store.ledger.is_charged_txid(&txid) && losses.values().any(|&v| v > 0) {
                self.store.ledger.prune(self.now, self.limits.period_secs);
                for (asset, atoms) in losses {
                    self.store.ledger.charge(asset, atoms.saturating_mul(1000), self.now);
                }
                self.store.ledger.mark_charged_txid(txid);
                self.store_dirty = true;
            }
        }
        let mut w = Writer::new(msg::HSMD_SIGN_WITHDRAWAL_REPLY);
        w.u32(out.len() as u32);
        w.bytes(&out);
        Some(w.into_vec())
    }

    /// Sign every wallet input listed in `utxos` of `psbt`, splicing a
    /// PSBT_IN_PARTIAL_SIG (or PSBT_IN_TAP_KEY_SIG for a taproot input) per input,
    /// and return the mutated PSBT bytes. Shared by SIGN_WITHDRAWAL and
    /// SIGN_ANCHORSPEND (which additionally signs the anchor input with the
    /// funding key; `extra_signed` is that input's amount, on Bitcoin).
    ///
    /// In enforce mode, when the device signs anything here, the
    /// transaction is held to [`Self::check_withdrawal`]: every output but the
    /// fee pays one of its own wallet scripts or is the funding output of a
    /// channel it is opening, and what it lets leave the device fits the
    /// payment limits as `bound` says. Otherwise it signs nothing and returns
    /// the PSBT as it came, so the node, which cannot finalize it, sends
    /// nothing and keeps running; the reason goes to the host
    /// (`take_refusal`). With the PSBT, it returns the transaction's txid and
    /// what it lets leave, for the caller to charge, when it checked and
    /// signed.
    ///
    /// `spend` names the channel whose output the transaction spends, for
    /// SIGN_HTLC_TX_MINGLE alone: that spend's own outputs are let through,
    /// under conservation ([`Self::channel_spend_outputs`]). A withdrawal
    /// and an anchor spend have none.
    #[allow(clippy::type_complexity)]
    fn sign_wallet_inputs_into_psbt(
        &self,
        label: &str,
        utxos: &[wire::HsmUtxo],
        psbt: Vec<u8>,
        bound: Bound,
        extra_signed: u64,
        spend: Option<(&[u8; 33], u64)>,
    ) -> Option<(Vec<u8>, Option<([u8; 32], Losses, Vec<usize>)>)> {
        let network = wire::detect_network(&psbt);
        // The tx being signed comes from the PSBT. On the Bitcoin path lightningd
        // downgrades to a v0 PSBT first, so the whole unsigned tx sits in the
        // global `PSBT_GLOBAL_UNSIGNED_TX` field. An Elements asset PSET is only
        // ever v2 and has NO such field, so we rebuild the unsigned tx from its
        // per-input/per-output maps (see `wire::reconstruct_elements_tx_from_pset`);
        // the reconstructed tx yields the exact sighash libhsmd's libwally signs.
        // `tx_bytes` (the linearized tx) is only consumed by the Bitcoin taproot
        // key-path branch below; Elements funding inputs are segwit-v0, so it
        // stays empty there.
        let (tx, tx_bytes) = match network {
            kernel::Network::Bitcoin => {
                let lin = wire::psbt_global_unsigned_tx(&psbt)?;
                (wire::parse_bitcoin_tx(lin)?, lin.to_vec())
            }
            kernel::Network::Elements => {
                (wire::reconstruct_elements_tx_from_pset(&psbt)?, Vec::new())
            }
        };

        let mut out = psbt;
        // Every input's (amount, scriptPubkey) from the PSBT witness_utxos, in tx
        // order — the BIP-341 taproot sighash commits to all of them. Computed once
        // from the untouched PSBT (our splices only APPEND records, never disturb a
        // witness_utxo, so this stays valid across iterations). Empty if any input
        // lacks a Bitcoin witness_utxo (then the taproot path simply skips).
        let all_prevouts: Vec<(u64, Vec<u8>)> = (0..tx.inputs.len())
            .map(|i| wire::psbt_input_btc_prevout(&out, i))
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default();
        let input_of = |u: &wire::HsmUtxo| {
            tx.inputs.iter().position(|i| i.txhash == u.txid && i.index == u.vout)
        };
        let mut charge = None;
        if self.policy.is_enforce()
            && (extra_signed > 0 || utxos.iter().any(|u| input_of(u).is_some()))
        {
            // The amount each signature this device makes commits to (on
            // Bitcoin, the fee is what they carry beyond the outputs).
            let signed = utxos.iter().fold(extra_signed, |t, u| {
                let committed = match input_of(u) {
                    None => 0,
                    Some(_) if u.close.is_some() => u.amount,
                    Some(_) if u.is_unilateral_close => 0,
                    Some(j) if network == kernel::Network::Bitcoin && is_p2tr(&u.script_pubkey) => {
                        all_prevouts.get(j).map_or(0, |p| p.0)
                    }
                    Some(_) => u.amount,
                };
                t.saturating_add(committed)
            });
            let txid = match network {
                kernel::Network::Bitcoin => wire::bitcoin_txid(&tx_bytes),
                kernel::Network::Elements => wire::unsigned_txid(&tx),
            };
            let check = txid
                .ok_or_else(|| "the transaction's txid cannot be computed".to_string())
                .and_then(|txid| {
                    // The outputs a channel spend passes its channel
                    // inputs' value on to, and with them the coins that
                    // must come back.
                    let passed = match spend {
                        Some((peer, dbid)) if network == kernel::Network::Elements => {
                            self.channel_spend_outputs(peer, dbid, utxos, &out, &tx, &txid)
                        }
                        _ => Default::default(),
                    };
                    let coins = if passed.is_empty() { Vec::new() } else { Self::signed_coins(utxos, &tx, &out)? };
                    let (losses, used) =
                        self.check_withdrawal(&tx, &txid, network, signed, bound, &passed, &coins)?;
                    self.losses_fit(&txid, &losses, bound)?;
                    Ok((txid, losses, used))
                });
            match check {
                Ok(c) => charge = Some(c),
                Err(reason) => {
                    self.refuse(format!("{label} refused: {reason}"));
                    return Some((out, None));
                }
            }
        }
        for utxo in utxos {
            // Match the utxo to its PSBT/tx input by outpoint (`wally_psbt_input_spends`).
            let Some(j) = tx
                .inputs
                .iter()
                .position(|i| i.txhash == utxo.txid && i.index == utxo.vout)
            else {
                continue;
            };
            // What a peer's commitment paid this side: the channel's payment
            // key signs it (`hsm_unilateral_close_privkey`).
            if let Some(ci) = &utxo.close {
                if let Some(next) = self.sign_close_input(&tx, network, j, utxo, ci, &out) {
                    out = next;
                }
                continue;
            }
            if utxo.is_unilateral_close {
                continue;
            }
            // Taproot (BIP-86 KEY PATH) wallet input `OP_1 <32-byte x-only>`: the
            // real form a modern mnemonic node's funds sit on. Schnorr-sign the
            // BIP-341 key-spend sighash and splice a PSBT_IN_TAP_KEY_SIG record;
            // libwally's finalizer builds the P2TR witness from it. (Bitcoin only.)
            if network == kernel::Network::Bitcoin && is_p2tr(&utxo.script_pubkey) {
                if all_prevouts.len() != tx.inputs.len() {
                    continue; // missing a witness_utxo: can't build the taproot sighash
                }
                let mut xonly = [0u8; 32];
                xonly.copy_from_slice(&utxo.script_pubkey[2..34]);
                let internal_sk = self.kernel().bip86_child_privkey(utxo.keyindex);
                let Some(sig) = self.kernel().taproot_keyspend_sign(
                    &tx_bytes,
                    j,
                    &all_prevouts,
                    &internal_sk,
                    &xonly,
                ) else {
                    continue;
                };
                let rec = tap_key_sig_record(&sig);
                let term = wire::psbt_input_map_terminator(&out, j)?;
                let mut next = Vec::with_capacity(out.len() + rec.len());
                next.extend_from_slice(&out[..term]);
                next.extend_from_slice(&rec);
                next.extend_from_slice(&out[term..]);
                out = next;
                continue;
            }
            // Resolve the signing key + its pubkey by reproducing the scriptPubkey.
            let Some((sk, pubkey, keyhash)) =
                self.wallet_key_for_spk(utxo.keyindex, &utxo.script_pubkey)
            else {
                continue;
            };
            // BIP-143 scriptCode for a P2WPKH / P2SH-P2WPKH input = the P2PKH template.
            let scriptcode = p2pkh_scriptcode(&keyhash);
            let hash = match network {
                kernel::Network::Bitcoin => {
                    let v8 = utxo.amount.to_le_bytes();
                    kernel::bitcoin_sighash_sw_v0(&tx, j, &scriptcode, &v8, SIGHASH_ALL)
                }
                kernel::Network::Elements => {
                    // Explicit 9-byte confidential value: 0x01 || uint64_be(amount).
                    let mut v9 = [0u8; 9];
                    v9[0] = 0x01;
                    v9[1..].copy_from_slice(&utxo.amount.to_be_bytes());
                    kernel::elements_sighash_sw_v0(&tx, j, &scriptcode, &v9, SIGHASH_ALL)
                }
            };
            // Low-R ECDSA, self-checked against the derived pubkey, DER-encoded.
            // The withdrawal path signs through libwally's `wally_psbt_sign`, so we
            // match ITS grind (NULL first nonce) — not `bitcoin/signature.c`'s
            // `sign_hash` (32-zero first nonce) used for commitments — to reproduce
            // the reference libhsmd partial-sig bytes exactly.
            let der = self.kernel().sign_low_r_der_libwally_checked(&hash, &sk, &pubkey)?;
            // Splice a PSBT_IN_PARTIAL_SIG record (key 0x02||pubkey, value DER||sighash)
            // into input j's map. Re-navigate each time: earlier inserts shift offsets.
            let rec = partial_sig_record(&pubkey, &der, SIGHASH_ALL as u8);
            let term = wire::psbt_input_map_terminator(&out, j)?;
            let mut next = Vec::with_capacity(out.len() + rec.len());
            next.extend_from_slice(&out[..term]);
            next.extend_from_slice(&rec);
            next.extend_from_slice(&out[term..]);
            out = next;
        }

        Some((out, charge))
    }

    /// Sign input `j`, a their-unilateral-close output (`ci`), with the
    /// channel's payment key, as `hsm_key_for_utxo` derives it: the payment
    /// basepoint secret, tweaked by the commitment point when the output
    /// carries one. The key must reproduce the output's script (P2WPKH, or the
    /// anchor channel's CSV-1 P2WSH, whose witness script is added to the
    /// input for the node's finalizer); otherwise nothing is signed.
    fn sign_close_input(
        &self,
        tx: &kernel::ElementsTx,
        network: kernel::Network,
        j: usize,
        utxo: &wire::HsmUtxo,
        ci: &wire::CloseInfo,
        psbt: &[u8],
    ) -> Option<Vec<u8>> {
        let s = self.kernel().channel_secrets(&ci.peer_id, ci.channel_id);
        let sk = match &ci.commitment_point {
            None => s.payment,
            Some(cp) => self.kernel().derive_simple_privkey(&s.payment, cp),
        };
        let pubkey = self.kernel().pubkey_of(&sk);
        let keyhash = kernel::hash160(&pubkey);
        let (spk, scriptcode, wscript) = if ci.option_anchors {
            let ws = policy::to_remote_anchored_wscript(&pubkey, ci.csv);
            (policy::p2wsh_spk(&ws), ws.clone(), Some(ws))
        } else {
            (self.kernel().p2wpkh_scriptpubkey(&pubkey), p2pkh_scriptcode(&keyhash), None)
        };
        if spk != utxo.script_pubkey {
            return None;
        }
        let hash = match network {
            kernel::Network::Bitcoin => {
                kernel::bitcoin_sighash_sw_v0(tx, j, &scriptcode, &utxo.amount.to_le_bytes(), SIGHASH_ALL)
            }
            kernel::Network::Elements => {
                let mut v9 = [0u8; 9];
                v9[0] = 0x01;
                v9[1..].copy_from_slice(&utxo.amount.to_be_bytes());
                kernel::elements_sighash_sw_v0(tx, j, &scriptcode, &v9, SIGHASH_ALL)
            }
        };
        let der = self.kernel().sign_low_r_der_libwally_checked(&hash, &sk, &pubkey)?;
        let mut rec = partial_sig_record(&pubkey, &der, SIGHASH_ALL as u8);
        if let Some(ws) = wscript {
            if !wire::psbt_input_has_key(psbt, j, &[0x05])? {
                // PSBT_IN_WITNESS_SCRIPT: the node's `psbt_finalize` builds
                // the anchor to_remote witness from it.
                rec.extend_from_slice(&compact_size(1));
                rec.push(0x05);
                rec.extend_from_slice(&compact_size(ws.len()));
                rec.extend_from_slice(&ws);
            }
        }
        let term = wire::psbt_input_map_terminator(psbt, j)?;
        let mut next = Vec::with_capacity(psbt.len() + rec.len());
        next.extend_from_slice(&psbt[..term]);
        next.extend_from_slice(&rec);
        next.extend_from_slice(&psbt[term..]);
        Some(next)
    }

    /// D45, the rule for every wallet spend this device signs (enforce mode).
    /// Each output but the fee pays one of this device's own wallet scripts
    /// ([`Self::own_sweep_script_set`]) or a script the wallet holding its
    /// seed named as its own ([`Self::approve_close_destination`]), unblinded,
    /// or is the funding output of a channel this side is opening
    /// ([`Self::funding_output`]), or, in a withdrawal ([`Bound::Period`]),
    /// pays an address outside this wallet that the device's user approved
    /// on the device for this spend ([`Self::approve_spend`]). A spend to any
    /// other address is refused: the node's word is not the wallet's. What
    /// reaches the wallet's script stays the user's, so like the node's own
    /// scripts it is not counted as leaving; what an approved address gets
    /// is.
    ///
    /// The fee coins of a channel output's spend (SIGN_HTLC_TX_MINGLE) come
    /// with that spend's own outputs (`passed`, by index:
    /// [`Self::channel_spend_outputs`]), which pay scripts that are not this
    /// device's. Then every output is one of this device's own, a fee or
    /// one of those, and the wallet coins it signs (`coins`) are held to
    /// conservation ([`Self::fee_coins_come_back`]): they come back to its
    /// own scripts or are the fee, so nothing of them reaches the outputs
    /// let through.
    ///
    /// Returns what the transaction lets leave the device, per asset: its
    /// fee, what it pays approved outside addresses, and for a funding output
    /// what the channel's first commitments give the peer. On Sequentia the
    /// fee is the explicit fee outputs, which the signature commits to with
    /// every other output; on Bitcoin it is what the inputs this device signs
    /// carry (`signed`, the amounts its signatures commit to) beyond the
    /// outputs, every one of which stays with this device, goes into the
    /// channel or to an approved address. With it, the index in
    /// `spend_approvals` of each approval the spend uses.
    #[allow(clippy::too_many_arguments)]
    fn check_withdrawal(
        &self,
        tx: &kernel::ElementsTx,
        txid: &[u8; 32],
        network: kernel::Network,
        signed: u64,
        bound: Bound,
        passed: &std::collections::BTreeSet<usize>,
        coins: &[Coin],
    ) -> Result<(Losses, Vec<usize>), String> {
        let own = self.own_sweep_script_set();
        let mut losses = Losses::new();
        // What the spend pays each outside script the user approved, per
        // asset, with the first output paying it.
        let mut outside: std::collections::BTreeMap<(Vec<u8>, AssetKey), (u64, usize)> =
            std::collections::BTreeMap::new();
        let mut add = |asset: AssetKey, v: u64| {
            let f = losses.entry(asset).or_insert(0);
            *f = f.saturating_add(v);
        };
        // For a channel spend, per asset: every output, the fee, what comes
        // back to this device's scripts and what the spend passes on.
        let (mut total, mut fees, mut back, mut passed_on) =
            (Amounts::new(), Amounts::new(), Amounts::new(), Amounts::new());
        let tally = |m: &mut Amounts, asset: AssetKey, v: u64| *m.entry(asset).or_insert(0) += v as u128;
        let mut paid: u64 = 0;
        for (i, o) in tx.outputs.iter().enumerate() {
            if network == kernel::Network::Elements && o.script.is_empty() {
                let asset = explicit_asset(&o.asset)
                    .ok_or_else(|| format!("fee output {i} has a blinded asset"))?;
                let v = explicit_amount(&o.value)
                    .ok_or_else(|| format!("fee output {i} has a blinded value"))?;
                add(asset, v);
                tally(&mut total, asset, v);
                tally(&mut fees, asset, v);
                continue;
            }
            // (asset, value) of an Elements output; the amount of a Bitcoin one.
            let (held, amount) = match network {
                kernel::Network::Elements => {
                    let unblinded = (o.nonce == [0x00])
                        .then(|| explicit_asset(&o.asset).zip(explicit_amount(&o.value)))
                        .flatten();
                    (Some(unblinded.ok_or_else(|| format!("output {i} is blinded"))?), 0)
                }
                kernel::Network::Bitcoin => (
                    None,
                    u64::from_le_bytes(
                        o.value
                            .get(0..8)
                            .and_then(|b| b.try_into().ok())
                            .ok_or_else(|| format!("output {i} has no amount"))?,
                    ),
                ),
            };
            if let Some((asset, v)) = held {
                tally(&mut total, asset, v);
            }
            paid = paid.saturating_add(amount);
            if own.contains(&o.script) || self.close_destinations.contains(&o.script) {
                if let Some((asset, v)) = held {
                    tally(&mut back, asset, v);
                }
                continue;
            }
            if let (true, Some((asset, v))) = (passed.contains(&i), held) {
                tally(&mut passed_on, asset, v);
                continue;
            }
            // A channel spend pays its own outputs, this device's scripts
            // and a fee: it funds no channel and pays no one else.
            if !passed.is_empty() {
                return Err(format!(
                    "output {i} pays {}, which is neither one of this device's own scripts nor one \
                     of the outputs the channel's spend passes its channel inputs on to",
                    hexbytes(&o.script)
                ));
            }
            // The seed of a settle-clock channel this side is opening, as
            // CHECK_SYM_CLOCK_FUNDING found it: one atom of the marker the
            // same transaction issues.
            if self.store.entries_sorted().iter().any(|(_, st)| {
                st.option_sym_clock && st.funding_txid == *txid && st.clock_seed == Some(i as u32)
            }) {
                continue;
            }
            match self.funding_output(txid, i, o, network) {
                Some(Ok((asset, push))) => add(asset, push),
                Some(Err(reason)) => return Err(format!("output {i}: {reason}")),
                None if bound == Bound::Period && self.spend_approvals.iter().any(|a| a.script == o.script) => {
                    let (asset, value) = held.unwrap_or((AssetKey::Btc, amount));
                    let e = outside.entry((o.script.clone(), asset)).or_insert((0, i));
                    e.0 = e.0.saturating_add(value);
                }
                None => {
                    return Err(format!(
                        "output {i} pays {}, which is not one of this device's own scripts nor \
                         the funding output of a channel it is opening: it moves coins only to \
                         its own addresses, to the addresses its wallet named, into its \
                         channels, and to an address its user approved on the device for that \
                         spend",
                        hexbytes(&o.script)
                    ))
                }
            }
        }
        if !passed.is_empty() {
            Self::fee_coins_come_back(coins, &passed_on, &back, &fees, &total)?;
        }
        if network == kernel::Network::Bitcoin {
            add(AssetKey::Btc, signed.saturating_sub(paid));
        }
        let mut used = Vec::new();
        for ((script, asset), (value, i)) in &outside {
            used.push(self.spend_approval_for(txid, script, *asset, *value, *i)?);
            add(*asset, *value);
        }
        Ok((losses, used))
    }

    /// The approval of an outside address that lets the spend `txid` pay
    /// `script` `value` atoms of `asset` (its first such output is `i`): one
    /// already used for this same transaction, or else the smallest that
    /// covers the value, has not expired and has paid no spend. Otherwise
    /// why none does.
    fn spend_approval_for(
        &self,
        txid: &[u8; 32],
        script: &[u8],
        asset: AssetKey,
        value: u64,
        i: usize,
    ) -> Result<usize, String> {
        let mine = |a: &SpendApproval| a.script == script && a.asset == asset;
        if let Some(k) = self.spend_approvals.iter().position(|a| mine(a) && a.txid == Some(*txid)) {
            return Ok(k);
        }
        let open = |a: &SpendApproval| mine(a) && a.txid.is_none() && !approval_expired(a.at, self.now);
        if let Some((k, _)) = self
            .spend_approvals
            .iter()
            .enumerate()
            .filter(|(_, a)| open(a) && a.atoms >= value)
            .min_by_key(|(_, a)| a.atoms)
        {
            return Ok(k);
        }
        let pays = format!("output {i} pays {value} atoms of {} to {}", asset.display(), hexbytes(script));
        let ours: Vec<&SpendApproval> = self.spend_approvals.iter().filter(|a| mine(a)).collect();
        if ours.is_empty() {
            let other: Vec<String> = self
                .spend_approvals
                .iter()
                .filter(|a| a.script == script)
                .map(|a| a.asset.display())
                .collect();
            return Err(format!(
                "{pays}, and its user approved that address on the device only in {}",
                other.join(", ")
            ));
        }
        if let Some(most) = ours.iter().filter(|a| open(a)).map(|a| a.atoms).max() {
            return Err(format!(
                "{pays}, more than the {most} its user approved on the device for that spend"
            ));
        }
        if let Some(a) = ours.iter().find(|a| a.txid.is_none()) {
            return Err(format!(
                "{pays}, and its user's approval on the device expired: given {} s ago, it \
                 waits {SPEND_APPROVAL_SECS} s for its spend",
                self.now.saturating_sub(a.at)
            ));
        }
        let other = ours.iter().find_map(|a| a.txid).unwrap_or_default();
        Err(format!(
            "{pays}, and its user's approval on the device paid another spend, {}, which this \
             device signed: an approval pays one spend",
            hexbytes(&other.iter().rev().copied().collect::<Vec<u8>>())
        ))
    }

    /// Whether output `i` of the transaction `txid`, about to be signed, is
    /// the funding output of a channel this side is opening: `None` when no
    /// channel the device tracks has its funding at that outpoint. Otherwise
    /// the channel must be one this side opened (it pays for the funding),
    /// not predating validation, with the output paying exactly its 2-of-2
    /// (this device's funding key for the channel and the peer's from
    /// `setup_channel`), unblinded, its whole funding amount in the asset of
    /// its commitments. The device must hold a commitment of ours for it that
    /// the peer signed (openingd validates commitment 0 before the funding is
    /// signed), so the coins can always come back by a unilateral close.
    /// What the peer gets on the channel's first commitments (a `push_msat`)
    /// leaves this device, and is returned to be held to the limit with the
    /// fee.
    fn funding_output(
        &self,
        txid: &[u8; 32],
        i: usize,
        o: &kernel::TxOutput,
        network: kernel::Network,
    ) -> Option<Result<(AssetKey, u64), String>> {
        let mut first_err = None;
        for (&(peer, dbid), st) in self.store.entries_sorted() {
            if st.funding_txid != *txid {
                continue;
            }
            let lane_idx = if st.funding_txout as usize == i {
                Some(0usize)
            } else if st.is_lanes() {
                st.lanes
                    .iter()
                    .position(|l| l.outnum == Some(i as u32))
                    .map(|l| l + 1)
            } else {
                None
            };
            let Some(lane_idx) = lane_idx else {
                continue;
            };
            let check = (|| {
                let ch = format!("channel {dbid} of peer {}", hexbytes(&peer[..4]));
                if st.closed {
                    return Err(format!("{ch} was closed and forgotten"));
                }
                if st.predates_validation {
                    return Err(format!("{ch} predates validation"));
                }
                if st.is_outbound != Some(true) {
                    return Err(format!("{ch} was not opened by this side"));
                }
                if st.is_lanes() && !st.lanes_funding_checked {
                    return Err(format!("{ch}'s lanes funding transaction is not checked yet"));
                }
                let s = self.kernel().channel_secrets(&peer, dbid);
                let local_funding = self.kernel().pubkey_of(&s.funding);
                let spk = policy::p2wsh_spk(&self.kernel().funding_wscript(&local_funding, &st.remote_funding));
                if o.script != spk {
                    return Err(format!("it sits at {ch}'s funding outpoint but does not pay its 2-of-2"));
                }
                let (asset, value) = match network {
                    kernel::Network::Elements => {
                        let a = explicit_asset(&o.asset).ok_or("its asset is blinded")?;
                        let v = explicit_amount(&o.value).ok_or("its value is blinded")?;
                        (a, v)
                    }
                    kernel::Network::Bitcoin => (
                        AssetKey::Btc,
                        u64::from_le_bytes(o.value.get(0..8).and_then(|b| b.try_into().ok()).ok_or("it has no amount")?),
                    ),
                };
                if lane_idx == 0 {
                    if value != st.funding_sats {
                        return Err(format!("it pays {value}, not {ch}'s funding amount {}", st.funding_sats));
                    }
                    if st.pay.asset != Some(asset) {
                        return Err(format!(
                            "it pays asset {}, and {ch}'s commitments are in {}",
                            asset.display(),
                            st.pay.asset.map_or("no asset yet".to_string(), |a| a.display())
                        ));
                    }
                    let local = st.local_split.ok_or_else(|| {
                        format!("this device holds no commitment of {ch} that the peer signed")
                    })?;
                    let share = [Some(local), st.remote_split]
                        .into_iter()
                        .flatten()
                        .map(|(_, sp)| sp.share(Some(true)))
                        .min()
                        .unwrap_or(0);
                    Ok((asset, st.funding_sats.saturating_sub(share)))
                } else {
                    if network != kernel::Network::Elements {
                        return Err(format!("{ch}'s further lanes exist only on Elements"));
                    }
                    let lane = &st.lanes[lane_idx - 1];
                    if value != lane.sats {
                        return Err(format!(
                            "it pays {value}, not {ch}'s lane {lane_idx} funding amount {}",
                            lane.sats
                        ));
                    }
                    if o.asset != lane.asset {
                        return Err(format!(
                            "it pays asset {}, not {ch}'s lane {lane_idx} asset {}",
                            asset.display(),
                            hexbytes(&lane.asset)
                        ));
                    }
                    let (local_n, _) = st.local_split.ok_or_else(|| {
                        format!("this device holds no commitment of {ch} that the peer signed")
                    })?;
                    let local_lane = lane.pay.local.as_ref().filter(|t| t.n == local_n).ok_or_else(|| {
                        format!("this device holds no peer-signed state of {ch} covering lane {lane_idx}")
                    })?;
                    let share = [Some(local_lane.value), lane.pay.remote.as_ref().map(|t| t.value)]
                        .into_iter()
                        .flatten()
                        .min()
                        .unwrap_or(0);
                    Ok((asset, lane.sats.saturating_sub(share)))
                }
            })();
            match check {
                Ok(v) => return Some(Ok(v)),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        first_err.map(Err)
    }

    /// Whether what a transaction lets leave fits the payment limits:
    /// [`Bound::Period`] against what the period has left (a transaction this
    /// device already charged is not counted twice),
    /// [`Bound::Each`] against the limit itself.
    fn losses_fit(&self, txid: &[u8; 32], losses: &Losses, bound: Bound) -> Result<(), String> {
        for (asset, &atoms) in losses {
            match bound {
                Bound::Each => self.within_limit(asset, atoms, "what it lets leave this device")?,
                Bound::Period => {
                    if atoms == 0 || self.store.ledger.is_charged_txid(txid) {
                        continue;
                    }
                    let Some(limit) = self.limits.limit_msat(asset) else { continue };
                    let spent = self.store.ledger.spent_msat(asset, self.now, self.limits.period_secs);
                    let left = limit.saturating_sub(spent);
                    if atoms.saturating_mul(1000) > left {
                        return Err(format!(
                            "what it lets leave this device (its fee, what it pays an address its \
                             user approved, and what a channel it funds gives the peer), {atoms} \
                             atoms of {}, is over what this device's payment limit for that asset \
                             has left this period ({} of {} atoms)",
                            asset.display(),
                            left / 1000,
                            limit / 1000
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// `what` (`amount` atoms of `asset` leaving this device's scripts) is at
    /// most the payment limit for `asset`.
    fn within_limit(&self, asset: &AssetKey, amount: u64, what: &str) -> Result<(), String> {
        match self.limits.limit_msat(asset).map(|l| l / 1000) {
            Some(limit) if amount > limit => Err(format!(
                "{what}, {amount} atoms of {}, is over this device's payment limit for that \
                 asset ({limit} atoms)",
                asset.display()
            )),
            _ => Ok(()),
        }
    }

    /// The fee of a commitment or a close of channel `st` (`fee` atoms of the
    /// transaction's asset), when this side pays it: it opened the channel,
    /// or the opener is unknown. It is at most the payment limit. A host that
    /// also runs the peer could otherwise raise the feerate (`update_fee`,
    /// which the opener sends) until our balance is the fee, and on Sequentia
    /// a fee goes to the block proposer.
    fn paid_fee_within_limit(&self, st: &ChannelState, tx: &kernel::ElementsTx, fee: u64, what: &str) -> Result<(), String> {
        if st.is_outbound == Some(false) {
            return Ok(());
        }
        let asset = match st.pay.asset {
            Some(a) => a,
            None => commitment_asset(tx)?,
        };
        self.within_limit(&asset, fee, what)
    }

    /// What a closing transaction of channel `st` pays in fee: the funding
    /// amount less its other outputs.
    fn close_fee(st: &ChannelState, tx: &kernel::ElementsTx) -> u64 {
        let paid = tx
            .outputs
            .iter()
            .filter(|o| !o.script.is_empty())
            .map(|o| match tx.network {
                kernel::Network::Elements => explicit_amount(&o.value).unwrap_or(0),
                kernel::Network::Bitcoin => o.value.get(0..8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes),
            })
            .fold(0u64, |t, v| t.saturating_add(v));
        st.funding_sats.saturating_sub(paid)
    }

    /// SIGN_ANCHORSPEND (147): CPFP a commitment by spending its anchor output.
    /// Mirrors libhsmd `handle_sign_anchorspend`: sign the node's own wallet fee
    /// inputs (like a withdrawal), THEN sign the anchor input with the channel
    /// FUNDING key. The anchor input is the one whose witness_utxo pays
    /// `p2wsh(wscript_anchor(local_funding_pubkey))`. Reply (148) = the mutated
    /// wally_psbt (u32 len || bytes). Any valid partial sig suffices (lightningd
    /// finalizes the PSBT), so this is not on the byte-exact commitment path.
    ///
    /// The transaction is held to the withdrawal rule, with what it lets leave
    /// (its fee) at most the limit ([`Bound::Each`]): an anchor is spent once,
    /// and refusing a fee bump for want of a day's allowance could cost the
    /// channel. A refused spend comes back unsigned, the anchor input too.
    fn h_sign_anchorspend(&self, m: &[u8]) -> Option<Vec<u8>> {
        let (peer_id, dbid, utxos, psbt) = wire::parse_sign_anchorspend(m)?;
        // The anchor input's amount, which the funding-key signature commits to.
        let anchor_amount = self.anchor_input(&peer_id, dbid, &psbt).map_or(0, |(_, v)| v);
        // (a) sign the appended wallet fee inputs, exactly as a withdrawal.
        let unsigned = psbt.clone();
        let (out, _) = self.sign_wallet_inputs_into_psbt(
            "SIGN_ANCHORSPEND", &utxos, psbt, Bound::Each, anchor_amount.max(1), None)?;
        if out == unsigned && self.refusal.borrow().is_some() {
            let mut w = Writer::new(msg::HSMD_SIGN_ANCHORSPEND_REPLY);
            w.u32(out.len() as u32);
            w.bytes(&out);
            return Some(w.into_vec());
        }
        // (b) sign the anchor input with the funding key.
        let out = self.sign_anchor_input(&peer_id, dbid, out)?;
        let mut w = Writer::new(msg::HSMD_SIGN_ANCHORSPEND_REPLY);
        w.u32(out.len() as u32);
        w.bytes(&out);
        Some(w.into_vec())
    }

    /// Splice a funding-key PSBT_IN_PARTIAL_SIG over the anchor input of `psbt`.
    /// Returns the mutated PSBT, or None if the anchor input can't be located /
    /// the sighash can't be built.
    fn sign_anchor_input(&self, peer_id: &[u8; 33], dbid: u64, psbt: Vec<u8>) -> Option<Vec<u8>> {
        let network = wire::detect_network(&psbt);
        // Rebuild the unsigned tx the same way the withdrawal path does.
        let tx = match network {
            kernel::Network::Bitcoin => {
                wire::parse_bitcoin_tx(wire::psbt_global_unsigned_tx(&psbt)?)?
            }
            kernel::Network::Elements => wire::reconstruct_elements_tx_from_pset(&psbt)?,
        };
        let s = self.kernel().channel_secrets(peer_id, dbid);
        let funding_pub = self.kernel().pubkey_of(&s.funding);
        let wscript = crate::policy::anchor_wscript(&funding_pub);
        let (j, _) = self.anchor_input(peer_id, dbid, &psbt)?;
        // BIP-143 sighash over the anchor witnessScript, SIGHASH_ALL (libwally
        // grind), self-checked, then splice PSBT_IN_PARTIAL_SIG into input j.
        let hash = match network {
            kernel::Network::Bitcoin => {
                let v8 = wire::psbt_input_value_sats_le(&psbt, j)?;
                kernel::bitcoin_sighash_sw_v0(&tx, j, &wscript, &v8, SIGHASH_ALL)
            }
            kernel::Network::Elements => {
                let v9 = wire::psbt_input_value9(&psbt, j)?;
                kernel::elements_sighash_sw_v0(&tx, j, &wscript, &v9, SIGHASH_ALL)
            }
        };
        let der = self
            .kernel()
            .sign_low_r_der_libwally_checked(&hash, &s.funding, &funding_pub)?;
        let rec = partial_sig_record(&funding_pub, &der, SIGHASH_ALL as u8);
        let term = wire::psbt_input_map_terminator(&psbt, j)?;
        let mut next = Vec::with_capacity(psbt.len() + rec.len());
        next.extend_from_slice(&psbt[..term]);
        next.extend_from_slice(&rec);
        next.extend_from_slice(&psbt[term..]);
        Some(next)
    }

    /// The anchor input of an anchor spend of channel (`peer_id`, `dbid`):
    /// the input whose witness_utxo pays the channel's anchor P2WSH, with its
    /// amount (Bitcoin; 0 when the PSBT gives none).
    fn anchor_input(&self, peer_id: &[u8; 33], dbid: u64, psbt: &[u8]) -> Option<(usize, u64)> {
        let network = wire::detect_network(psbt);
        let n = match network {
            kernel::Network::Bitcoin => wire::parse_bitcoin_tx(wire::psbt_global_unsigned_tx(psbt)?)?,
            kernel::Network::Elements => wire::reconstruct_elements_tx_from_pset(psbt)?,
        }
        .inputs
        .len();
        let s = self.kernel().channel_secrets(peer_id, dbid);
        let funding_pub = self.kernel().pubkey_of(&s.funding);
        let anchor_spk = crate::policy::p2wsh_spk(&crate::policy::anchor_wscript(&funding_pub));
        let j = (0..n).find(|&i| wire::psbt_input_witness_spk(psbt, i, network).as_deref() == Some(&anchor_spk))?;
        let v = wire::psbt_input_value_sats_le(psbt, j).map_or(0, u64::from_le_bytes);
        Some((j, v))
    }

    /// Find the wallet privkey (+ its pubkey + HASH160) that produces `spk`,
    /// trying BIP86 (m/86'/0'/0'/0/idx) then legacy (m/0/0/idx) and matching
    /// against native-P2WPKH (`0014<h160>`) and P2SH-P2WPKH (`a914<H160>87`).
    fn wallet_key_for_spk(
        &self,
        keyindex: u32,
        spk: &[u8],
    ) -> Option<(SecretKey, [u8; 33], [u8; 20])> {
        for use_bip86 in [true, false] {
            let sk = if use_bip86 {
                self.kernel().bip86_child_privkey(keyindex)
            } else {
                self.kernel().bitcoin_wallet_privkey(keyindex)
            };
            let pubkey = self.kernel().pubkey_of(&sk);
            let keyhash = kernel::hash160(&pubkey);
            if spk_matches_keyhash(spk, &keyhash) {
                return Some((sk, pubkey, keyhash));
            }
        }
        None
    }

    /// VALIDATE_COMMITMENT_TX (35): return the next per-commitment point (the
    /// old_secret is never returned in this stub). seed from FRAME.
    fn h_validate_commitment_tx(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let _bt = wire::read_bitcoin_tx(&mut r)?;
        let num_htlcs = r.u16()? as usize;
        r.skip(num_htlcs * HSM_HTLC_LEN)?;
        let commit_num = r.u64()?;
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let point = self.kernel().per_commit_point_at(&s.shaseed, commit_num + 1);
        let mut w = Writer::new(msg::HSMD_VALIDATE_COMMITMENT_TX_REPLY);
        w.bool(false); // old_commitment_secret: ?secret absent
        w.bytes(&point);
        Some(w.into_vec())
    }

    /// REVOKE_COMMITMENT_TX (40): reveal commit_num's secret + next+2 point.
    fn h_revoke_commitment_tx(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let commit_num = r.u64()?;
        let s = self.kernel().channel_secrets(&req.node_id, req.dbid);
        let old_secret = self.kernel().per_commit_secret_at(&s.shaseed, commit_num);
        let point = self.kernel().per_commit_point_at(&s.shaseed, commit_num + 2);
        let mut w = Writer::new(msg::HSMD_REVOKE_COMMITMENT_TX_REPLY);
        w.bytes(&old_secret); // secret (non-optional)
        w.bytes(&point);
        Some(w.into_vec())
    }

    /// GET_OUTPUT_SCRIPTPUBKEY (24): the p2wpkh for a their-unilateral-close
    /// to-us output. peer_id + channel_id from MESSAGE.
    fn h_get_output_scriptpubkey(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let channel_id = r.u64()?;
        let peer_id = r.arr33()?;
        let present = r.bool()?;
        let commitment_point = if present { Some(r.arr33()?) } else { None };
        let s = self.kernel().channel_secrets(&peer_id, channel_id);
        let privkey = match commitment_point {
            None => s.payment,
            Some(cp) => self.kernel().derive_simple_privkey(&s.payment, &cp),
        };
        let pubkey = self.kernel().pubkey_of(&privkey);
        let script = self.kernel().p2wpkh_scriptpubkey(&pubkey);
        let mut w = Writer::new(msg::HSMD_GET_OUTPUT_SCRIPTPUBKEY_REPLY);
        w.u16(script.len() as u16);
        w.bytes(&script);
        Some(w.into_vec())
    }

    /// SIGN_INVOICE (8): recoverable node-key signature over hash_u5(hrp,u5bytes).
    fn h_sign_invoice(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let u5 = r.u16_prefixed()?;
        let hrp = r.u16_prefixed()?;
        let hash = kernel::hash_u5(&hrp, &u5);
        let rsig = self.kernel().node_sign_recoverable(&hash);
        let mut w = Writer::new(msg::HSMD_SIGN_INVOICE_REPLY);
        w.bytes(&rsig);
        Some(w.into_vec())
    }

    // ---- Gossip signatures (BOLT-7): double-SHA256 then low-R ECDSA. ----

    /// The channel_announcement double-signature (node key + funding key), over
    /// `sha256d(ca[258..])` (`handle_sign_cannouncement`). Reply: node_sig(64) ||
    /// bitcoin_sig(64).
    fn cannouncement_reply(
        &self,
        ca: &[u8],
        peer_id: &[u8; 33],
        dbid: u64,
        reply_type: u16,
    ) -> Option<Vec<u8>> {
        const OFFSET: usize = 2 + 256;
        if ca.len() < OFFSET {
            return None;
        }
        let hash = kernel::double_sha256(&ca[OFFSET..]);
        let node_sig = self.kernel().sign_hash_low_r(&hash, &self.kernel().node_privkey());
        let funding = self.kernel().channel_secrets(peer_id, dbid).funding;
        let bitcoin_sig = self.kernel().sign_hash_low_r(&hash, &funding);
        let mut w = Writer::new(reply_type);
        w.bytes(&node_sig);
        w.bytes(&bitcoin_sig);
        Some(w.into_vec())
    }

    /// CANNOUNCEMENT_SIG_REQ (2): peer_id/dbid from FRAME.
    fn h_cannouncement_sig(&self, req: &Request) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(&req.hsmd_msg);
        r.u16()?;
        let ca = r.u16_prefixed()?;
        self.cannouncement_reply(&ca, &req.node_id, req.dbid, msg::HSMD_CANNOUNCEMENT_SIG_REPLY)
    }

    /// SIGN_ANY_CANNOUNCEMENT_REQ (4): peer_id/dbid from MESSAGE.
    fn h_any_cannouncement_sig(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let ca = r.u16_prefixed()?;
        let peer_id = r.arr33()?;
        let dbid = r.u64()?;
        self.cannouncement_reply(&ca, &peer_id, dbid, msg::HSMD_SIGN_ANY_CANNOUNCEMENT_REPLY)
    }

    /// NODE_ANNOUNCEMENT_SIG_REQ (6): node-key sig over sha256d(ann[66..]).
    fn h_node_announcement_sig(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let ann = r.u16_prefixed()?;
        if ann.len() < 66 {
            return None;
        }
        let hash = kernel::double_sha256(&ann[66..]);
        let sig = self.kernel().sign_hash_low_r(&hash, &self.kernel().node_privkey());
        let mut w = Writer::new(msg::HSMD_NODE_ANNOUNCEMENT_SIG_REPLY);
        w.bytes(&sig);
        Some(w.into_vec())
    }

    /// CUPDATE_SIG_REQ (3): node-key sig over sha256d(cu[66..]); reply is the
    /// channel_update with bytes [2..66] replaced by the fresh signature.
    fn h_cupdate_sig(&self, m: &[u8]) -> Option<Vec<u8>> {
        let mut r = wire::Reader::new(m);
        r.u16()?;
        let cu = r.u16_prefixed()?;
        if cu.len() < 66 {
            return None;
        }
        let hash = kernel::double_sha256(&cu[66..]);
        let sig = self.kernel().sign_hash_low_r(&hash, &self.kernel().node_privkey());
        let mut out = cu.clone();
        out[2..66].copy_from_slice(&sig);
        let mut w = Writer::new(msg::HSMD_CUPDATE_SIG_REPLY);
        w.u16(out.len() as u16);
        w.bytes(&out);
        Some(w.into_vec())
    }
}

/// An explicit asset as it serializes (`0x01 || id`), as an [`AssetKey`].
fn explicit_asset(a: &[u8]) -> Option<AssetKey> {
    match a {
        [0x01, id @ ..] if id.len() == 32 => Some(AssetKey::Asset(id.try_into().ok()?)),
        _ => None,
    }
}

/// An explicit value as it serializes (`0x01 || u64 big-endian`).
fn explicit_amount(v: &[u8]) -> Option<u64> {
    match v {
        [0x01, b @ ..] if b.len() == 8 => Some(u64::from_be_bytes(b.try_into().ok()?)),
        _ => None,
    }
}

/// A Bitcoin compact size.
fn compact_size(n: usize) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => {
            let mut v = vec![0xfd];
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v
        }
        _ => {
            let mut v = vec![0xfe];
            v.extend_from_slice(&(n as u32).to_le_bytes());
            v
        }
    }
}

fn opt(o: Option<Vec<u8>>) -> Outcome {
    match o {
        Some(b) => Outcome::Reply(b),
        None => Outcome::Sentinel,
    }
}

/// A txid in the byte order explorers and RPCs display (reversed).
fn display_txid(txid: &[u8; 32]) -> String {
    let mut d = *txid;
    d.reverse();
    hexbytes(&d)
}

/// Lowercase hex, for enforce-mode rejection log lines.
fn hexbytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// The BIP-143 scriptCode for a P2WPKH / P2SH-P2WPKH input: the P2PKH template
/// `OP_DUP OP_HASH160 <20-byte keyhash> OP_EQUALVERIFY OP_CHECKSIG` (25 bytes, no
/// length prefix — the sighash's varbuff adds it).
fn p2pkh_scriptcode(keyhash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.push(0x76); // OP_DUP
    s.push(0xa9); // OP_HASH160
    s.push(0x14); // push 20
    s.extend_from_slice(keyhash);
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0xac); // OP_CHECKSIG
    s
}

/// Does `spk` pay to `keyhash` as native P2WPKH (`0014<h160>`) or wrapped
/// P2SH-P2WPKH (`a914 HASH160(0014<h160>) 87`)?
fn spk_matches_keyhash(spk: &[u8], keyhash: &[u8; 20]) -> bool {
    // Native P2WPKH: OP_0 push20 <keyhash>.
    if spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14 && &spk[2..22] == keyhash {
        return true;
    }
    // P2SH-P2WPKH: OP_HASH160 push20 HASH160(redeemscript) OP_EQUAL,
    // redeemscript = OP_0 push20 <keyhash>.
    if spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 {
        let mut redeem = Vec::with_capacity(22);
        redeem.push(0x00);
        redeem.push(0x14);
        redeem.extend_from_slice(keyhash);
        return spk[2..22] == kernel::hash160(&redeem);
    }
    false
}

/// One `PSBT_IN_PARTIAL_SIG` key-value record: keylen || 0x02 || pubkey(33) ||
/// vallen || DER-sig || sighash-byte. keylen (34) and vallen (< 0x4d) are always
/// single-byte compact sizes.
fn partial_sig_record(pubkey: &[u8; 33], der: &[u8], sighash: u8) -> Vec<u8> {
    let mut rec = Vec::with_capacity(1 + 34 + 1 + der.len() + 1);
    rec.push(34); // keylen = 1 (type) + 33 (pubkey)
    rec.push(0x02); // PSBT_IN_PARTIAL_SIG
    rec.extend_from_slice(pubkey);
    rec.push((der.len() + 1) as u8); // vallen = DER + sighash byte
    rec.extend_from_slice(der);
    rec.push(sighash);
    rec
}

/// True for a native witness-v1 taproot scriptPubkey `OP_1 <32-byte program>`
/// (`5120` || 32 bytes) — a BIP-86 key-path output.
fn is_p2tr(spk: &[u8]) -> bool {
    spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20
}

/// One keyless `PSBT_IN_TAP_KEY_SIG` record: keylen(1) || 0x13 || vallen(0x40) ||
/// 64-byte BIP-340 Schnorr signature (SIGHASH_DEFAULT, so no trailing hash byte).
/// libwally's `finalize_p2tr` reads this field to build the taproot key-spend
/// witness `[sig]`.
fn tap_key_sig_record(sig: &[u8; 64]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(1 + 1 + 1 + 64);
    rec.push(0x01); // keylen = 1 (type only, no keydata)
    rec.push(0x13); // PSBT_IN_TAP_KEY_SIG
    rec.push(0x40); // vallen = 64
    rec.extend_from_slice(sig);
    rec
}

// ---- M4 request parsers (for the validating policy) ----

/// Parse `hsmd_setup_channel` into a [`ChannelState`]. Layout from
/// `hsmd/hsmd_wire.csv` (`basepoints` = revocation, payment, htlc, delayed;
/// `channel_type` = u16 len + feature bytes).
fn parse_setup_channel(m: &[u8]) -> Option<ChannelState> {
    let mut r = wire::Reader::new(m);
    if r.u16()? != msg::HSMD_SETUP_CHANNEL {
        return None;
    }
    let is_outbound = r.bool()?;
    let funding_sats = r.u64()?; // amount_sat
    let _push_msat = r.u64()?; // amount_msat
    let funding_txid = r.arr32()?;
    let funding_txout = r.u16()?;
    let local_to_self_delay = r.u16()?;
    let lsl = r.u16()? as usize;
    let local_shutdown_script = r.take_bytes(lsl)?;
    let local_shutdown_wallet_index = if r.bool()? { Some(r.u32()?) } else { None };
    let remote_revocation = r.arr33()?;
    let remote_payment = r.arr33()?;
    let remote_htlc = r.arr33()?;
    let remote_delayed = r.arr33()?;
    let remote_funding = r.arr33()?;
    let remote_to_self_delay = r.u16()?;
    let rsl = r.u16()? as usize;
    let remote_shutdown_script = r.take_bytes(rsl)?;
    let ctlen = r.u16()? as usize;
    let features = r.take_bytes(ctlen)?;
    let (option_static_remotekey, anchor_type, option_tcov) = policy::parse_channel_type(&features);
    let option_credit = option_tcov && policy::channel_type_has_credit(&features);
    let limits = parse_setup_channel_limits(&mut r)?;
    Some(ChannelState {
        funding_sats,
        funding_txid,
        funding_txout,
        local_to_self_delay,
        remote_to_self_delay,
        remote_revocation,
        remote_payment,
        remote_htlc,
        remote_delayed,
        remote_funding,
        option_static_remotekey,
        anchor_type,
        option_tcov,
        is_outbound: Some(is_outbound),
        local_shutdown_script,
        remote_shutdown_script,
        local_shutdown_wallet_index,
        revoked_through: None,
        validated_through: None,
        local_split: None,
        remote_split: None,
        validated: Vec::new(),
        pay: Default::default(),
        predates_validation: false,
        limits,
        peer_reached_reserve: false,
        option_credit,
        credit: None,
        credit_enforceable: None,
        option_sym: policy::channel_type_has_sym(&features),
        option_sym_lanes: Some(policy::channel_type_has_sym_lanes(&features)),
        lanes: Vec::new(),
        lanes_funding_checked: false,
        option_sym_clock: policy::channel_type_has_sym_clock(&features),
        clock_issuer: None,
        clock_seed: None,
        broadcast_from: None,
        remote_signed: None,
        local_signed: None,
        close_signed: false,
        closed: false,
        swaps: Vec::new(),
    })
}

/// The `hsmd_setup_channel_tlvs` stream after `channel_type`: the channel's
/// dust limits and reserves, records 1, 3, 5 and 7 (8-byte big-endian
/// amounts). `Some(None)` when they are absent (a node that does not send
/// them) or incomplete; `None` when the stream is malformed. Unknown records
/// are skipped.
fn parse_setup_channel_limits(r: &mut wire::Reader) -> Option<Option<policy::ChannelLimits>> {
    let mut v: [Option<u64>; 4] = [None; 4];
    while r.remaining() > 0 {
        let typ = r.bigsize()?;
        let len = r.bigsize()? as usize;
        let value = r.take_slice(len)?;
        let slot = match typ {
            1 => 0,
            3 => 1,
            5 => 2,
            7 => 3,
            _ => continue,
        };
        if len != 8 {
            return None;
        }
        v[slot] = Some(u64::from_be_bytes(value.try_into().ok()?));
    }
    Some(match v {
        [Some(our_dust), Some(peer_dust), Some(our_reserve), Some(peer_reserve)] => {
            Some(policy::ChannelLimits { our_dust, peer_dust, our_reserve, peer_reserve })
        }
        _ => None,
    })
}

/// Read `n` `hsm_htlc` subtypes: side(u8) || amount(u64) || hash(32) || cltv(u32).
fn read_htlcs(r: &mut wire::Reader, n: usize) -> Option<Vec<Htlc>> {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let side = r.u8()?;
        let amount_msat = r.u64()?;
        let payment_hash = r.arr32()?;
        let cltv_expiry = r.u32()?;
        v.push(Htlc {
            side,
            amount_msat,
            payment_hash,
            cltv_expiry,
        });
    }
    Some(v)
}

/// Parse `hsmd_sign_remote_commitment_tx` ->
/// (tx, remote_funding, remote_per_commit, htlcs, commit_num).
#[allow(clippy::type_complexity)]
fn parse_remote_commitment(m: &[u8]) -> Option<(BitcoinTx, [u8; 33], [u8; 33], Vec<Htlc>, u64)> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let bt = wire::read_bitcoin_tx(&mut r)?;
    let remote_funding = r.arr33()?;
    let remote_per_commit = r.arr33()?;
    let _static_remotekey = r.bool()?;
    let commit_num = r.u64()?;
    let num_htlcs = r.u16()? as usize;
    let htlcs = read_htlcs(&mut r, num_htlcs)?;
    Some((bt, remote_funding, remote_per_commit, htlcs, commit_num))
}

/// What `hsmd_sign_sym_state` names: the channel's constants as the host
/// gives them, the state (`towire_sym_state`) and the HTLCs it carries.
struct SymRequest {
    funding_txid: [u8; 32],
    funding_vout: u32,
    we_opened: bool,
    remote_update_key: [u8; 33],
    asset: [u8; 33],
    delay: u16,
    /// 0: our commitment, 1: the peer's.
    owner: u8,
    commit_num: u64,
    num: i64,
    outs: Vec<sym::Out>,
    /// Each output's asset, when the state names any.
    assets: Vec<Option<[u8; 33]>>,
    /// The peer's update signature on it, when the host holds it.
    sig_remote: Option<[u8; 64]>,
    htlcs: Vec<Htlc>,
}

/// A `sym_state` (`common/sym_state.h`): (owner, commit_num, num, outputs,
/// each output's asset when the state names any (0x80 in the owner byte),
/// the two signatures).
#[allow(clippy::type_complexity)]
fn read_sym_state(
    r: &mut wire::Reader,
) -> Option<(u8, u64, i64, Vec<sym::Out>, Vec<Option<[u8; 33]>>, [Option<[u8; 64]>; 2])> {
    let owner_byte = r.u8()?;
    let named = owner_byte & 0x80 != 0;
    let owner = owner_byte & 0x7f;
    let commit_num = r.u64()?;
    let num = r.u64()? as i64;
    let n = r.u16()? as usize;
    let mut outs = Vec::with_capacity(n);
    let mut assets = Vec::new();
    for _ in 0..n {
        let amount = r.u64()?;
        let spk = r.u16_prefixed()?;
        outs.push(sym::Out { amount, spk });
        if named {
            let a = if r.bool()? { Some(r.arr33()?) } else { None };
            if a.map_or(false, |a| a[0] != 0x01) {
                return None;
            }
            assets.push(a);
        }
    }
    let mut sigs = [None, None];
    for s in &mut sigs {
        let has = r.bool()?;
        let sig: [u8; 64] = r.take_bytes(64)?.try_into().ok()?;
        if has {
            *s = Some(sig);
        }
    }
    Some((owner, commit_num, num, outs, assets, sigs))
}

fn parse_sym_state(m: &[u8]) -> Option<SymRequest> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let funding_txid = r.arr32()?;
    let funding_vout = r.u32()?;
    let we_opened = r.bool()?;
    let remote_update_key = r.arr33()?;
    let asset = r.arr33()?;
    let delay = r.u16()?;
    let (owner, commit_num, num, outs, assets, sigs) = read_sym_state(&mut r)?;
    // A state that names assets comes only with its lanes
    // (HSMD_SIGN_SYM_LANES_STATE).
    if assets.iter().any(|a| a.is_some()) {
        return None;
    }
    let nh = r.u16()? as usize;
    let htlcs = read_htlcs(&mut r, nh)?;
    if r.remaining() != 0 {
        return None;
    }
    Some(SymRequest {
        funding_txid,
        funding_vout,
        we_opened,
        remote_update_key,
        asset,
        delay,
        owner,
        commit_num,
        num,
        outs,
        assets,
        sig_remote: sigs[1],
        htlcs,
    })
}

/// What `hsmd_sign_sym_lanes_state` names beyond a one-asset state: lane
/// 0's value, each further lane's asset and value, and each HTLC's lane.
struct LanesRequest {
    base: SymRequest,
    funding_sats: u64,
    lanes: Vec<([u8; 33], u64)>,
    htlc_lanes: Vec<u16>,
}

fn parse_sym_lanes_state(m: &[u8]) -> Option<LanesRequest> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let funding_txid = r.arr32()?;
    let funding_vout = r.u32()?;
    let we_opened = r.bool()?;
    let remote_update_key = r.arr33()?;
    let asset = r.arr33()?;
    let funding_sats = r.u64()?;
    let delay = r.u16()?;
    let nl = r.u16()? as usize;
    let mut sats = Vec::with_capacity(nl);
    for _ in 0..nl {
        sats.push(r.u64()?);
    }
    let alen = r.u16()? as usize;
    if alen != nl * 33 {
        return None;
    }
    let mut lanes = Vec::with_capacity(nl);
    for v in sats {
        lanes.push((r.arr33()?, v));
    }
    let (owner, commit_num, num, outs, assets, sigs) = read_sym_state(&mut r)?;
    let nh = r.u16()? as usize;
    let htlcs = read_htlcs(&mut r, nh)?;
    let nhl = r.u16()? as usize;
    let mut htlc_lanes = Vec::with_capacity(nhl);
    for _ in 0..nhl {
        htlc_lanes.push(r.u16()?);
    }
    if r.remaining() != 0 {
        return None;
    }
    Some(LanesRequest {
        base: SymRequest {
            funding_txid,
            funding_vout,
            we_opened,
            remote_update_key,
            asset,
            delay,
            owner,
            commit_num,
            num,
            outs,
            assets,
            sig_remote: sigs[1],
            htlcs,
        },
        funding_sats,
        lanes,
        htlc_lanes,
    })
}

/// A state of a channel of several assets this device checked: as
/// [`SymChecked`], with a plan per lane (lane 0 first; none at all for the
/// latest state asked for again), each lane's asset, and the lanes to
/// record.
struct LanesChecked {
    local: bool,
    commit_num: u64,
    paid0: u64,
    msg: [u8; 32],
    peer_signed: bool,
    plans: Vec<Plan>,
    lane_assets: Vec<[u8; 33]>,
    pin: Vec<([u8; 33], u64)>,
    funding_unchecked_err: Option<String>,
}

/// The form of a symmetric channel's states ([`Signer::sym_form`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SymForm {
    /// One asset, no clock (SIGN_SYM_STATE).
    Plain,
    /// One asset over the settle clock (SIGN_SYM_CLOCK_STATE).
    Clock,
    /// Several assets (SIGN_SYM_LANES_STATE).
    Lanes,
}

/// A state this device checked: whose it is, what it pays this side, the
/// message to sign, whether the peer signed it, and its payment plan.
struct SymChecked {
    local: bool,
    commit_num: u64,
    paid: sym::Paid,
    msg: [u8; 32],
    peer_signed: bool,
    /// `None` for the latest state of its side asked for again: it is
    /// signed as it was, with nothing to hold to the balance or to charge.
    plan: Option<Plan>,
    /// A settle-clock state's issuer, to pin.
    clock_issuer: Option<([u8; 32], u32)>,
}

/// What a settle-clock state request adds (`hsmd_sign_sym_clock_state`).
struct SymClockReq {
    issuer: ([u8; 32], u32),
    funding_sats: u64,
    remote_funding: [u8; 33],
}

/// Parse `hsmd_sign_sym_clock_state`: `hsmd_sign_sym_state`'s fields with
/// the issuer, the capacity and the peer's funding key after the delay.
fn parse_sym_clock_state(m: &[u8]) -> Option<(SymRequest, SymClockReq)> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let funding_txid = r.arr32()?;
    let funding_vout = r.u32()?;
    let we_opened = r.bool()?;
    let remote_update_key = r.arr33()?;
    let asset = r.arr33()?;
    let delay = r.u16()?;
    let issuer = (r.arr32()?, r.u32()?);
    let funding_sats = r.u64()?;
    let remote_funding = r.arr33()?;
    let (owner, commit_num, num, outs, assets, sigs) = read_sym_state(&mut r)?;
    if assets.iter().any(|a| a.is_some()) {
        return None;
    }
    let nh = r.u16()? as usize;
    let htlcs = read_htlcs(&mut r, nh)?;
    if r.remaining() != 0 {
        return None;
    }
    Some((
        SymRequest {
            funding_txid,
            funding_vout,
            we_opened,
            remote_update_key,
            asset,
            delay,
            owner,
            commit_num,
            num,
            outs,
            assets,
            sig_remote: sigs[1],
            htlcs,
        },
        SymClockReq { issuer, funding_sats, remote_funding },
    ))
}

/// Parse `hsmd_validate_commitment_tx` -> (tx, htlcs, commit_num).
fn parse_local_commitment(m: &[u8]) -> Option<(BitcoinTx, Vec<Htlc>, u64)> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let bt = wire::read_bitcoin_tx(&mut r)?;
    let num_htlcs = r.u16()? as usize;
    let htlcs = read_htlcs(&mut r, num_htlcs)?;
    let commit_num = r.u64()?;
    Some((bt, htlcs, commit_num))
}

/// The peer's signature a `hsmd_validate_commitment_tx` carries after its
/// commitment number and feerate: (64-byte compact signature, sighash type).
fn parse_local_commitment_sig(m: &[u8]) -> Option<([u8; 64], u8)> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let _bt = wire::read_bitcoin_tx(&mut r)?;
    let num_htlcs = r.u16()? as usize;
    r.skip(num_htlcs * HSM_HTLC_LEN)?;
    let _commit_num = r.u64()?;
    let _feerate = r.u32()?;
    let sig: [u8; 64] = r.take_bytes(64)?.try_into().ok()?;
    let sighash = r.u8()?;
    Some((sig, sighash))
}

/// Parse `hsmd_sign_commitment_tx` ->
/// (peer_id, dbid, tx, remote_funding, commit_num).
#[allow(clippy::type_complexity)]
fn parse_own_commitment(m: &[u8]) -> Option<([u8; 33], u64, BitcoinTx, [u8; 33], u64)> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let peer_id = r.arr33()?;
    let dbid = r.u64()?;
    let bt = wire::read_bitcoin_tx(&mut r)?;
    let remote_funding = r.arr33()?;
    let commit_num = r.u64()?;
    Some((peer_id, dbid, bt, remote_funding, commit_num))
}

fn approve_reply(reply_type: u16, approved: bool) -> Vec<u8> {
    let mut w = Writer::new(reply_type);
    w.bool(approved);
    w.into_vec()
}

/// Parse `hsmd_preapprove_invoice` (a NUL-terminated `wirestring`) or its
/// check form (then `check_only`) -> (invoice, check_only).
fn parse_preapprove_invoice(m: &[u8], with_check: bool) -> Option<(String, bool)> {
    let body = m.get(2..)?;
    let nul = body.iter().position(|&b| b == 0)?;
    let inv = std::str::from_utf8(&body[..nul]).ok()?.to_string();
    let mut r = wire::Reader::new(&body[nul + 1..]);
    let check = if with_check { r.bool()? } else { false };
    Some((inv, check))
}

/// Parse `hsmd_preapprove_keysend` (destination, payment_hash, amount_msat)
/// or its check form -> (payment_hash, amount_msat, check_only).
fn parse_preapprove_keysend(m: &[u8], with_check: bool) -> Option<([u8; 32], u64, bool)> {
    let mut r = wire::Reader::new(m);
    r.u16()?;
    let _destination = r.arr33()?;
    let hash = r.arr32()?;
    let amount = r.u64()?;
    let check = if with_check { r.bool()? } else { false };
    Some((hash, amount, check))
}

/// The asset a commitment is in: every output of a channel carries the
/// channel's asset (an explicit asset tag on Elements, the fee output too);
/// a Bitcoin commitment is in bitcoin.
fn commitment_asset(tx: &kernel::ElementsTx) -> Result<AssetKey, String> {
    match tx.network {
        kernel::Network::Bitcoin => Ok(AssetKey::Btc),
        kernel::Network::Elements => {
            let a = &tx.outputs.first().ok_or("commitment has no outputs")?.asset;
            if a.len() == 33 && a[0] == 0x01 {
                Ok(AssetKey::Asset(a[1..].try_into().unwrap()))
            } else {
                Err("commitment output has a non-explicit asset".to_string())
            }
        }
    }
}

fn empty_reply(msgtype: u16) -> Vec<u8> {
    Writer::new(msgtype).into_vec()
}

#[cfg(test)]
mod withdrawal_tests {
    use super::*;
    use crate::hsm_secret::HsmSecret;
    use crate::kernel::{Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};

    fn compact(n: usize) -> Vec<u8> {
        assert!(n < 0xfd, "test lengths stay single-byte compact");
        vec![n as u8]
    }

    /// Build a minimal unsigned Bitcoin tx: 1 input (outpoint `txid:0`), 1 output.
    fn unsigned_tx(txid: &[u8; 32], out_value: u64) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes()); // version
        t.push(0x01); // vin count
        t.extend_from_slice(txid);
        t.extend_from_slice(&0u32.to_le_bytes()); // vout
        t.push(0x00); // empty scriptSig
        t.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
        t.push(0x01); // vout count
        t.extend_from_slice(&out_value.to_le_bytes());
        let out_spk = [0x00u8, 0x14].iter().copied().chain([9u8; 20]).collect::<Vec<u8>>();
        t.extend_from_slice(&compact(out_spk.len()));
        t.extend_from_slice(&out_spk);
        t.extend_from_slice(&0u32.to_le_bytes()); // locktime
        t
    }

    /// Assemble a v0 PSBT: magic || global{0x00: tx} || input0{0x01: witness_utxo} || output0{}.
    fn v0_psbt(tx: &[u8], input_amount: u64, input_spk: &[u8]) -> Vec<u8> {
        let mut wu = input_amount.to_le_bytes().to_vec(); // TxOut value(8 LE)
        wu.extend_from_slice(&compact(input_spk.len()));
        wu.extend_from_slice(input_spk);

        let mut p = Vec::new();
        p.extend_from_slice(b"psbt\xff");
        // global map: PSBT_GLOBAL_UNSIGNED_TX
        p.extend_from_slice(&[0x01, 0x00]); // keylen 1, key 0x00
        p.extend_from_slice(&compact(tx.len()));
        p.extend_from_slice(tx);
        p.push(0x00); // global terminator
        // input-0 map: PSBT_IN_WITNESS_UTXO
        p.extend_from_slice(&[0x01, 0x01]); // keylen 1, key 0x01
        p.extend_from_slice(&compact(wu.len()));
        p.extend_from_slice(&wu);
        p.push(0x00); // input-0 terminator
        // output-0 map: empty
        p.push(0x00);
        p
    }

    /// One PSET key-value record: keylen(compact) || key || vallen(compact) || val.
    fn pset_rec(key: &[u8], val: &[u8]) -> Vec<u8> {
        let mut r = compact(key.len());
        r.extend_from_slice(key);
        r.extend_from_slice(&compact(val.len()));
        r.extend_from_slice(val);
        r
    }

    /// The 7-byte PSET proprietary key for a single-byte field type: `fc 04 "pset" t`.
    fn pset_key(t: u8) -> Vec<u8> {
        vec![0xfc, 0x04, 0x70, 0x73, 0x65, 0x74, t]
    }

    /// An Elements explicit witness_utxo (the UTXO being spent):
    /// asset(0x01||32) || value(0x01||u64_be) || null nonce(0x00) || varbuff(spk).
    fn elements_wu(asset_id: &[u8; 32], sats: u64, spk: &[u8]) -> Vec<u8> {
        let mut v = vec![0x01u8];
        v.extend_from_slice(asset_id);
        v.push(0x01);
        v.extend_from_slice(&sats.to_be_bytes());
        v.push(0x00);
        v.extend_from_slice(&compact(spk.len()));
        v.extend_from_slice(spk);
        v
    }

    /// The reconstruction fix, end-to-end: a Sequentia ASSET funding withdrawal
    /// arrives as a v2 PSET (NO global unsigned tx). The signer must rebuild the
    /// unsigned Elements tx from the input/output maps, compute the Elements
    /// BIP-143 sighash over it, and splice a valid PSBT_IN_PARTIAL_SIG. This
    /// asserts: (a) the tx reconstructed from the PSET has the exact inputs,
    /// outputs, asset ids, amounts and empty-script fee output we encoded; and
    /// (b) the spliced signature is over THAT reconstructed tx's sighash, using
    /// libwally's low-R grind (so it reproduces these exact bytes). The full
    /// libhsmd byte-exactness — the reconstructed-tx sighash AND the partial-sig
    /// bytes are IDENTICAL to the reference `lightning_signerd` (libwally
    /// `wally_psbt_sign`) for a real Elements v2 PSET withdrawal — is proven
    /// out-of-process by the `SEQLN_WITHDRAWAL_VECTOR` mode of the conformance
    /// harness fed by the `emit_elements_vector` binary.
    #[test]
    fn signs_own_elements_asset_funding_input() {
        // This test builds an Elements PSET; if the box env forces the Bitcoin
        // sighash format the reconstruction would be wrong, so skip there.
        if matches!(
            std::env::var("SEQLN_SIGNER_NETWORK").ok().as_deref(),
            Some("bitcoin") | Some("btc")
        ) {
            eprintln!("SKIP: SEQLN_SIGNER_NETWORK forces Bitcoin");
            return;
        }

        let seed = crate::kernel::bip39_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);

        // The node's own P2WPKH wallet input (bip86 key) it funds the channel from.
        let keyindex = 4u32;
        let pubkey = kernel.bip86_child_pubkey(keyindex);
        let keyhash = kernel::hash160(&pubkey);
        let in_spk: Vec<u8> = [0x00u8, 0x14].iter().copied().chain(keyhash).collect();

        // A Sequentia asset id + a distinct fee (policy) asset id (tSEQ).
        let asset_id: [u8; 32] = {
            let mut a = [0u8; 32];
            a.copy_from_slice(&crate::kernel::hash160(b"GOLD").to_vec().repeat(2)[..32]);
            a
        };
        let fee_asset: [u8; 32] = [0x77u8; 32];

        let txid = [0x33u8; 32];
        let in_amount = 500_000u64;
        let seq = 0xffff_fffdu32; // RBF-enabled, like a real funding input

        // ---- build the v2 PSET (magic "pset\xff") ----
        let mut p = Vec::new();
        p.extend_from_slice(b"pset\xff");
        // global: TX_VERSION(2), FALLBACK_LOCKTIME(0), INPUT_COUNT(1), OUTPUT_COUNT(3)
        p.extend_from_slice(&pset_rec(&[0x02], &2u32.to_le_bytes()));
        p.extend_from_slice(&pset_rec(&[0x03], &0u32.to_le_bytes()));
        p.extend_from_slice(&pset_rec(&[0x04], &[0x01])); // varint(1) inside varbuff
        p.extend_from_slice(&pset_rec(&[0x05], &[0x03])); // varint(3)
        p.push(0x00); // global terminator

        // input 0: witness_utxo(asset), previous_txid, output_index, sequence.
        let wu = elements_wu(&asset_id, in_amount, &in_spk);
        p.extend_from_slice(&pset_rec(&[0x01], &wu)); // PSBT_IN_WITNESS_UTXO
        p.extend_from_slice(&pset_rec(&[0x0e], &txid)); // PSBT_IN_PREVIOUS_TXID
        p.extend_from_slice(&pset_rec(&[0x0f], &0u32.to_le_bytes())); // OUTPUT_INDEX
        p.extend_from_slice(&pset_rec(&[0x10], &seq.to_le_bytes())); // SEQUENCE
        p.push(0x00); // input-0 terminator

        // output 0: the channel funding output (P2WSH), asset = GOLD, 300000.
        let fund_spk: Vec<u8> = [0x00u8, 0x20].iter().copied().chain([0xabu8; 32]).collect();
        p.extend_from_slice(&pset_rec(&pset_key(0x02), &asset_id)); // PSET_OUT_ASSET
        p.extend_from_slice(&pset_rec(&[0x03], &300_000u64.to_le_bytes())); // PSBT_OUT_AMOUNT
        p.extend_from_slice(&pset_rec(&[0x04], &fund_spk)); // PSBT_OUT_SCRIPT
        p.push(0x00);

        // output 1: change back to a P2WPKH of ours, asset = GOLD, 199000.
        let change_spk: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xcdu8; 20]).collect();
        p.extend_from_slice(&pset_rec(&pset_key(0x02), &asset_id));
        p.extend_from_slice(&pset_rec(&[0x03], &199_000u64.to_le_bytes()));
        p.extend_from_slice(&pset_rec(&[0x04], &change_spk));
        p.push(0x00);

        // output 2: the FEE output — explicit fee asset, empty script.
        p.extend_from_slice(&pset_rec(&pset_key(0x02), &fee_asset));
        p.extend_from_slice(&pset_rec(&[0x03], &1_000u64.to_le_bytes()));
        p.extend_from_slice(&pset_rec(&[0x04], &[])); // empty scriptPubkey
        p.push(0x00);
        let psbt = p;

        // Sanity: detect_network must resolve Elements from the witness_utxo shape.
        assert_eq!(wire::detect_network(&psbt), kernel::Network::Elements);

        // The reconstruction must yield exactly what we encoded.
        let tx = wire::reconstruct_elements_tx_from_pset(&psbt).expect("reconstruct pset tx");
        assert_eq!(tx.network, kernel::Network::Elements);
        assert_eq!(tx.version, 2);
        assert_eq!(tx.locktime, 0);
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].txhash, txid);
        assert_eq!(tx.inputs[0].index, 0);
        assert_eq!(tx.inputs[0].sequence, seq);
        assert_eq!(tx.outputs.len(), 3);
        // Funding output: explicit GOLD asset, explicit 300000, P2WSH script.
        assert_eq!(tx.outputs[0].asset[0], 0x01);
        assert_eq!(&tx.outputs[0].asset[1..], &asset_id);
        assert_eq!(tx.outputs[0].value[0], 0x01);
        assert_eq!(u64::from_be_bytes(tx.outputs[0].value[1..9].try_into().unwrap()), 300_000);
        assert_eq!(tx.outputs[0].nonce, vec![0x00]);
        assert_eq!(tx.outputs[0].script, fund_spk);
        // Fee output: explicit fee asset, empty script.
        assert_eq!(&tx.outputs[2].asset[1..], &fee_asset);
        assert_eq!(u64::from_be_bytes(tx.outputs[2].value[1..9].try_into().unwrap()), 1_000);
        assert!(tx.outputs[2].script.is_empty());

        // ---- drive the handler ----
        let mut w = Writer::new(msg::HSMD_SIGN_WITHDRAWAL);
        w.u16(1); // num_inputs
        w.bytes(&txid);
        w.u32(0); // vout
        w.u64(in_amount);
        w.u32(keyindex);
        w.bool(false); // legacy is_p2sh
        w.u16(in_spk.len() as u16);
        w.bytes(&in_spk);
        w.bool(false); // is_unilateral_close
        w.bool(false); // legacy is_in_coinbase
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        let req_msg = w.into_vec();

        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        // The signing mechanics, byte for byte. What enforce mode lets a
        // withdrawal pay is close_output_spend_tests' (D45): these outputs
        // are no channel's funding and none of this wallet's scripts.
        let mut signer = Signer::with_policy(secret, crate::policy::Policy::Permissive);
        signer.kernel = Some(kernel);
        signer.hsm_version = 6;

        let reply = signer.h_sign_withdrawal(&req_msg).expect("elements withdrawal reply");
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), msg::HSMD_SIGN_WITHDRAWAL_REPLY);
        let rlen = u32::from_be_bytes([reply[2], reply[3], reply[4], reply[5]]) as usize;
        let rpsbt = &reply[6..6 + rlen];
        assert!(rpsbt.len() > psbt.len(), "partial_sig not added");

        // Locate the partial_sig record (key 0x22, 0x02, <pubkey33>; val DER||0x01).
        let mut key = vec![34u8, 0x02];
        key.extend_from_slice(&pubkey);
        let pos = rpsbt
            .windows(key.len())
            .position(|win| win == key.as_slice())
            .expect("partial_sig record for our wallet pubkey present");
        let vp = pos + key.len();
        let vallen = rpsbt[vp] as usize;
        let value = &rpsbt[vp + 1..vp + 1 + vallen];
        let (der, sighash_byte) = value.split_at(value.len() - 1);
        assert_eq!(sighash_byte, &[SIGHASH_ALL as u8]);

        // Recompute the ELEMENTS sighash over the reconstructed tx and re-sign; the
        // handler's signature must match byte-for-byte (proves it signed the right
        // preimage over the reconstructed asset tx, not a stale/blank one).
        let scriptcode = p2pkh_scriptcode(&keyhash);
        let mut v9 = [0u8; 9];
        v9[0] = 0x01;
        v9[1..].copy_from_slice(&in_amount.to_be_bytes());
        let hash = kernel::elements_sighash_sw_v0(&tx, 0, &scriptcode, &v9, SIGHASH_ALL);
        let sk = signer.kernel().bip86_child_privkey(keyindex);
        let expected = signer
            .kernel()
            .sign_low_r_der_libwally_checked(&hash, &sk, &pubkey)
            .expect("sig self-verifies");
        assert_eq!(der, expected.as_slice(), "signature is over the wrong (or Bitcoin-format) sighash");
    }

    /// End-to-end validity self-check: a mnemonic (BIP86) node signs its own
    /// P2WPKH funding input; the returned PSBT carries a `PSBT_IN_PARTIAL_SIG`
    /// whose pubkey is the wallet key and whose signature validates against the
    /// BIP-143 sighash. Proves the funder path produces an on-chain-valid sig.
    #[test]
    fn signs_own_p2wpkh_funding_input() {
        // The Elements env override would force the wrong sighash format; skip.
        if matches!(
            std::env::var("SEQLN_SIGNER_NETWORK").ok().as_deref(),
            Some("elements") | Some("liquid")
        ) {
            eprintln!("SKIP: SEQLN_SIGNER_NETWORK forces Elements");
            return;
        }

        let seed = crate::kernel::bip39_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);

        // The wallet key + P2WPKH scriptPubkey the node would fund into (bip86).
        let keyindex = 7u32;
        let pubkey = kernel.bip86_child_pubkey(keyindex);
        let keyhash = kernel::hash160(&pubkey);
        let spk: Vec<u8> = [0x00u8, 0x14].iter().copied().chain(keyhash).collect();

        let txid = [0x11u8; 32];
        let amount = 80_000u64;
        let tx_bytes = unsigned_tx(&txid, 79_000);
        let psbt = v0_psbt(&tx_bytes, amount, &spk);

        // Build the SIGN_WITHDRAWAL request (hsmd wire is big-endian).
        let mut w = Writer::new(msg::HSMD_SIGN_WITHDRAWAL);
        w.u16(1); // num_inputs
        w.bytes(&txid);
        w.u32(0); // vout
        w.u64(amount);
        w.u32(keyindex);
        w.bool(false); // legacy is_p2sh
        w.u16(spk.len() as u16);
        w.bytes(&spk);
        w.bool(false); // is_unilateral_close
        w.bool(false); // legacy is_in_coinbase
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        let req_msg = w.into_vec();

        // Drive the handler with an initialized signer.
        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        // The signing mechanics, byte for byte. What enforce mode lets a
        // withdrawal pay is close_output_spend_tests' (D45): these outputs
        // are no channel's funding and none of this wallet's scripts.
        let mut signer = Signer::with_policy(secret, crate::policy::Policy::Permissive);
        signer.kernel = Some(kernel);
        signer.hsm_version = 6;

        let reply = signer.h_sign_withdrawal(&req_msg).expect("withdrawal reply");

        // reply = type(107) || u32(len) || psbt
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), msg::HSMD_SIGN_WITHDRAWAL_REPLY);
        let rlen = u32::from_be_bytes([reply[2], reply[3], reply[4], reply[5]]) as usize;
        let rpsbt = &reply[6..6 + rlen];

        // The reply must be the request PSBT plus exactly one partial_sig record.
        assert!(rpsbt.len() > psbt.len(), "partial_sig not added");

        // Locate the partial_sig: key = 0x22, 0x02, <33 pubkey>; value = DER || 0x01.
        let mut key = vec![34u8, 0x02];
        key.extend_from_slice(&pubkey);
        let pos = rpsbt
            .windows(key.len())
            .position(|win| win == key.as_slice())
            .expect("partial_sig record for our pubkey present");
        let vp = pos + key.len();
        let vallen = rpsbt[vp] as usize;
        let value = &rpsbt[vp + 1..vp + 1 + vallen];
        let (der, sighash_byte) = value.split_at(value.len() - 1);
        assert_eq!(sighash_byte, &[SIGHASH_ALL as u8]);

        // Independently recompute the sighash + sig and compare (low-R is
        // deterministic, so a correct handler reproduces these exact bytes).
        let tx = wire::parse_bitcoin_tx(&tx_bytes).unwrap();
        let scriptcode = p2pkh_scriptcode(&keyhash);
        let hash =
            kernel::bitcoin_sighash_sw_v0(&tx, 0, &scriptcode, &amount.to_le_bytes(), SIGHASH_ALL);
        let sk = signer.kernel().bip86_child_privkey(keyindex);
        let expected = signer
            .kernel()
            .sign_low_r_der_libwally_checked(&hash, &sk, &pubkey)
            .expect("sig self-verifies");
        assert_eq!(der, expected.as_slice(), "signature is over the wrong sighash");
    }

    /// The taproot fix: a mnemonic (bip86) node self-funds a channel spending its
    /// OWN native P2TR (BIP-86 key-path) wallet UTXO — the real on-chain form the
    /// hosted node's funds take. Asserts the handler splices a PSBT_IN_TAP_KEY_SIG
    /// whose 64-byte Schnorr signature VERIFIES against the tweaked output key and
    /// the BIP-341 key-spend sighash (i.e. bitcoind will accept it), and prints the
    /// reply hex for the external libwally finalizer check.
    #[test]
    fn signs_own_p2tr_funding_input() {
        use bitcoin::hashes::Hash;
        use bitcoin::key::{Keypair, TapTweak};
        use bitcoin::secp256k1::{Message, Secp256k1};
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};

        if matches!(
            std::env::var("SEQLN_SIGNER_NETWORK").ok().as_deref(),
            Some("elements") | Some("liquid")
        ) {
            eprintln!("SKIP: SEQLN_SIGNER_NETWORK forces Elements");
            return;
        }

        let seed = crate::kernel::bip39_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);
        let secp = Secp256k1::new();

        // The node's own P2TR wallet output = BIP-86 tweak of the internal key.
        let keyindex = 3u32;
        let internal_sk = kernel.bip86_child_privkey(keyindex);
        let tweaked = Keypair::from_secret_key(&secp, &internal_sk)
            .tap_tweak(&secp, None)
            .to_keypair();
        let (out_xonly, _) = tweaked.x_only_public_key();
        let spk: Vec<u8> = [0x51u8, 0x20].iter().copied().chain(out_xonly.serialize()).collect();

        let txid = [0x22u8; 32];
        let amount = 200_000u64;

        // Unsigned tx: spend the P2TR input into a P2WSH funding output + change.
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes());
        t.push(0x01);
        t.extend_from_slice(&txid);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        t.push(0x02);
        t.extend_from_slice(&150_000u64.to_le_bytes());
        let fund_spk: Vec<u8> = [0x00u8, 0x20].iter().copied().chain([7u8; 32]).collect();
        t.push(fund_spk.len() as u8);
        t.extend_from_slice(&fund_spk);
        t.extend_from_slice(&49_000u64.to_le_bytes());
        t.push(spk.len() as u8);
        t.extend_from_slice(&spk); // change back to a P2TR of ours
        t.extend_from_slice(&0u32.to_le_bytes());
        let tx_bytes = t;

        // v0 PSBT: global{tx} || input0{witness_utxo=P2TR} || out0{} || out1{}.
        let mut wu = amount.to_le_bytes().to_vec();
        wu.push(spk.len() as u8);
        wu.extend_from_slice(&spk);
        let mut p = Vec::new();
        p.extend_from_slice(b"psbt\xff");
        p.extend_from_slice(&[0x01, 0x00]);
        assert!(tx_bytes.len() < 0xfd);
        p.push(tx_bytes.len() as u8);
        p.extend_from_slice(&tx_bytes);
        p.push(0x00);
        p.extend_from_slice(&[0x01, 0x01]);
        p.push(wu.len() as u8);
        p.extend_from_slice(&wu);
        p.push(0x00); // input0 terminator
        p.push(0x00); // out0
        p.push(0x00); // out1
        let psbt = p;

        let mut w = Writer::new(msg::HSMD_SIGN_WITHDRAWAL);
        w.u16(1);
        w.bytes(&txid);
        w.u32(0);
        w.u64(amount);
        w.u32(keyindex);
        w.bool(false);
        w.u16(spk.len() as u16);
        w.bytes(&spk);
        w.bool(false);
        w.bool(false);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        let req_msg = w.into_vec();

        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        // The signing mechanics, byte for byte. What enforce mode lets a
        // withdrawal pay is close_output_spend_tests' (D45): these outputs
        // are no channel's funding and none of this wallet's scripts.
        let mut signer = Signer::with_policy(secret, crate::policy::Policy::Permissive);
        signer.kernel = Some(kernel);
        signer.hsm_version = 6;

        let reply = signer.h_sign_withdrawal(&req_msg).expect("withdrawal reply");
        let rlen = u32::from_be_bytes([reply[2], reply[3], reply[4], reply[5]]) as usize;
        let rpsbt = &reply[6..6 + rlen];
        assert!(rpsbt.len() > psbt.len(), "tap_key_sig not added");

        // Locate the PSBT_IN_TAP_KEY_SIG record: keylen(01) 0x13 vallen(0x40) sig(64).
        let key = [0x01u8, 0x13, 0x40];
        let pos = rpsbt
            .windows(3)
            .position(|win| win == key)
            .expect("PSBT_IN_TAP_KEY_SIG record present");
        let sig_bytes = &rpsbt[pos + 3..pos + 3 + 64];
        let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(sig_bytes).unwrap();

        // Independently recompute the BIP-341 key-spend sighash and VERIFY the sig
        // against the output key — exactly what bitcoind checks on broadcast.
        let tx: Transaction = bitcoin::consensus::encode::deserialize(&tx_bytes).unwrap();
        let txouts = vec![TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: ScriptBuf::from_bytes(spk.clone()),
        }];
        let sighash = SighashCache::new(&tx)
            .taproot_key_spend_signature_hash(0, &Prevouts::All(&txouts), TapSighashType::Default)
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        secp.verify_schnorr(&sig, &msg, &out_xonly)
            .expect("taproot key-spend signature must verify against the output key");
    }
}

#[cfg(test)]
mod sweep_enforce_tests {
    //! The authoritative accept/reject proof for the watchtower custody fix: in
    //! enforce mode a DIRECT-TO-WALLET sweep (delayed_payment_to_us) is SIGNED
    //! byte-identically to permissive when its output is the node's own address,
    //! and REFUSED (None) when the output is redirected to an attacker — while
    //! permissive still signs it (so the fix is enforce-only, live flow untouched).
    use super::*;
    use crate::hsm_secret::HsmSecret;
    use crate::kernel::{Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};
    use crate::policy::Policy;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn compact(n: usize) -> Vec<u8> {
        assert!(n < 0xfd);
        vec![n as u8]
    }

    /// 1-in / 1-out Bitcoin sweep tx paying `out_spk`.
    fn sweep_tx(out_spk: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes());
        t.push(0x01);
        t.extend_from_slice(&[0x33u8; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        t.push(0x01);
        t.extend_from_slice(&90_000u64.to_le_bytes());
        t.extend_from_slice(&compact(out_spk.len()));
        t.extend_from_slice(out_spk);
        t.extend_from_slice(&0u32.to_le_bytes());
        t
    }

    /// v0 PSBT: global{unsigned tx} || input0{witness_utxo} || output0{}.
    fn sweep_psbt(tx: &[u8], in_amount: u64, in_spk: &[u8]) -> Vec<u8> {
        let mut wu = in_amount.to_le_bytes().to_vec();
        wu.extend_from_slice(&compact(in_spk.len()));
        wu.extend_from_slice(in_spk);
        let mut p = Vec::new();
        p.extend_from_slice(b"psbt\xff");
        p.extend_from_slice(&[0x01, 0x00]);
        p.extend_from_slice(&compact(tx.len()));
        p.extend_from_slice(tx);
        p.push(0x00);
        p.extend_from_slice(&[0x01, 0x01]);
        p.extend_from_slice(&compact(wu.len()));
        p.extend_from_slice(&wu);
        p.push(0x00);
        p.push(0x00);
        p
    }

    /// A SIGN_DELAYED_PAYMENT_TO_US (12) Request whose sweep output is `out_spk`.
    fn delayed_req(out_spk: &[u8]) -> Request {
        let tx = sweep_tx(out_spk);
        let in_spk: Vec<u8> = [0x00u8, 0x20].iter().copied().chain([0xabu8; 32]).collect();
        let psbt = sweep_psbt(&tx, 100_000, &in_spk);
        let wscript = vec![0x51u8]; // dummy scriptcode; Class A does not inspect it
        let mut w = Writer::new(msg::HSMD_SIGN_DELAYED_PAYMENT_TO_US);
        w.u64(0); // commit_num
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.u16(wscript.len() as u16);
        w.bytes(&wscript);
        Request {
            is_main: false,
            node_id: [7u8; 33],
            dbid: 1,
            capabilities: 0,
            hsmd_msg: w.into_vec(),
        }
    }

    fn signer(policy: Policy) -> Signer {
        let seed = crate::kernel::bip39_seed(MNEMONIC, "");
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);
        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        let mut s = Signer::with_policy(secret, policy);
        s.kernel = Some(kernel);
        s.hsm_version = 6;
        s
    }

    #[test]
    fn delayed_sweep_accept_byte_exact_reject_tampered() {
        if matches!(
            std::env::var("SEQLN_SIGNER_NETWORK").ok().as_deref(),
            Some("elements") | Some("liquid")
        ) {
            eprintln!("SKIP: SEQLN_SIGNER_NETWORK forces Elements");
            return;
        }

        // The node's OWN sweep destination (bip86 p2wpkh, index 4).
        let permissive = signer(Policy::Permissive);
        let own_spk = permissive.wallet_sweep_script(4, false);
        assert!(permissive.own_sweep_script_set().contains(&own_spk));

        // (1) ACCEPT: enforce signs the honest sweep byte-identically to permissive.
        let legit = delayed_req(&own_spk);
        let perm_reply = permissive
            .h_sign_delayed_payment_to_us(&legit)
            .expect("permissive signs honest sweep");
        let enforce = signer(Policy::Enforce);
        let enf_reply = enforce
            .h_sign_delayed_payment_to_us(&delayed_req(&own_spk))
            .expect("enforce signs honest sweep");
        assert_eq!(
            perm_reply, enf_reply,
            "enforcement must be transparent to an honest sweep (byte-exact)"
        );
        assert!(perm_reply.len() > 2, "a signed reply carries the sig");

        // (2) REJECT: redirect the sweep to an ATTACKER address (flip the last
        // byte of the keyhash). Enforce refuses (None); permissive still signs.
        let mut attacker_spk = own_spk.clone();
        let last = attacker_spk.len() - 1;
        attacker_spk[last] ^= 0x01;
        assert!(!permissive.own_sweep_script_set().contains(&attacker_spk));

        let tampered = delayed_req(&attacker_spk);
        assert!(
            signer(Policy::Permissive)
                .h_sign_delayed_payment_to_us(&delayed_req(&attacker_spk))
                .is_some(),
            "permissive still signs a redirected sweep (enforce-only fix)"
        );
        assert!(
            signer(Policy::Enforce)
                .h_sign_delayed_payment_to_us(&tampered)
                .is_none(),
            "enforce must REFUSE a sweep paying a non-owned output"
        );
    }
}

/// Enforce mode around a channel's close and its revocations: a closing
/// transaction is checked as a close (and signed when it pays this wallet and
/// the peer), a commitment whose secret was revealed is never signed, and
/// revocation only moves forward.
#[cfg(test)]
mod close_and_revocation_tests {
    use super::*;
    use crate::hsm_secret::HsmSecret;
    use crate::kernel::{Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};
    use crate::policy::Policy;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PEER: [u8; 33] = [0x02; 33];
    const DBID: u64 = 3;
    const FUNDING_TXID: [u8; 32] = [0x44; 32];
    const FUNDING: u64 = 1_000_000;

    fn signer(policy: Policy) -> Signer {
        let seed = crate::kernel::bip39_seed(MNEMONIC, "");
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);
        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        let mut s = Signer::with_policy(secret, policy);
        s.kernel = Some(kernel);
        s.hsm_version = 6;
        s
    }

    fn point(s: &Signer, k: u8) -> [u8; 33] {
        s.kernel().pubkey_of(&SecretKey::from_slice(&[k; 32]).unwrap())
    }

    fn setup_msg(s: &Signer, outbound: bool, remote_shutdown: &[u8]) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
        w.bool(outbound);
        w.u64(FUNDING);
        w.u64(0); // push
        w.bytes(&FUNDING_TXID);
        w.u16(0); // funding_txout
        w.u16(144); // local_to_self_delay
        w.u16(0); // no local upfront shutdown script
        w.bool(false); // no wallet index
        for k in 1..=5u8 {
            w.bytes(&point(s, k)); // revocation, payment, htlc, delayed, funding
        }
        w.u16(144); // remote_to_self_delay
        w.u16(remote_shutdown.len() as u16);
        w.bytes(remote_shutdown);
        w.u16(2); // channel_type: option_static_remotekey (bit 12)
        w.bytes(&[0x10, 0x00]);
        w.into_vec()
    }

    fn req(msg: Vec<u8>) -> Request {
        Request { is_main: false, node_id: PEER, dbid: DBID, capabilities: 0, hsmd_msg: msg }
    }

    fn track(s: &mut Signer, outbound: bool, remote_shutdown: &[u8]) {
        let m = setup_msg(s, outbound, remote_shutdown);
        assert!(matches!(s.handle(&req(m)), Outcome::Reply(_)));
    }

    fn revoke(s: &mut Signer, n: u64) -> Outcome {
        let mut w = Writer::new(msg::HSMD_REVOKE_COMMITMENT_TX);
        w.u64(n);
        s.handle(&req(w.into_vec()))
    }

    fn st(s: &Signer) -> &ChannelState {
        s.store.get(&PEER, DBID).expect("tracked")
    }

    fn compact(n: usize) -> Vec<u8> {
        assert!(n < 0xfd);
        vec![n as u8]
    }

    /// An unsigned Elements transaction spending the funding outpoint, with
    /// explicit outputs in one asset.
    fn elements_tx(input: [u8; 32], locktime: u32, sequence: u32, outs: &[(Vec<u8>, u64)]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes());
        t.push(0x00); // no witness
        t.push(0x01);
        t.extend_from_slice(&input);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00); // scriptSig
        t.extend_from_slice(&sequence.to_le_bytes());
        t.extend_from_slice(&compact(outs.len()));
        for (script, value) in outs {
            t.push(0x01);
            t.extend_from_slice(&[0x55; 32]);
            t.push(0x01);
            t.extend_from_slice(&value.to_be_bytes());
            t.push(0x00); // nonce
            t.extend_from_slice(&compact(script.len()));
            t.extend_from_slice(script);
        }
        t.extend_from_slice(&locktime.to_le_bytes());
        t
    }

    /// A PSBT whose input 0 spends the funding output: an explicit Elements
    /// witness_utxo, all the signer reads from it.
    fn funding_psbt() -> Vec<u8> {
        let mut wu = vec![0x01];
        wu.extend_from_slice(&[0x55; 32]);
        wu.push(0x01);
        wu.extend_from_slice(&FUNDING.to_be_bytes());
        wu.push(0x00);
        wu.push(34);
        wu.extend_from_slice(&[0x00, 0x20]);
        wu.extend_from_slice(&[0x66; 32]);
        let mut p = b"psbt\xff".to_vec();
        p.push(0x00); // empty global map
        p.extend_from_slice(&[0x01, 0x01]);
        p.extend_from_slice(&compact(wu.len()));
        p.extend_from_slice(&wu);
        p.push(0x00);
        p
    }

    /// SIGN_COMMITMENT_TX (msg 5) for `tx`, claiming commitment `claimed`.
    fn sign_commitment_msg(s: &Signer, tx: &[u8], claimed: u64) -> Vec<u8> {
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_SIGN_COMMITMENT_TX);
        w.bytes(&PEER);
        w.u64(DBID);
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(s, 5));
        w.u64(claimed);
        w.into_vec()
    }

    /// Commitment number `n`, of either side's commitment, obscured into
    /// (locktime, sequence) as BOLT 3 has it for the tracked channel: the
    /// opener's payment basepoint first.
    fn obscured(s: &Signer, n: u64) -> (u32, u32) {
        use bitcoin::hashes::{sha256, Hash};
        let ours = s.kernel().channel_basepoints(&PEER, DBID)[1];
        let (opener, accepter) = if st(s).is_outbound == Some(false) { (point(s, 2), ours) } else { (ours, point(s, 2)) };
        let mut pre = opener.to_vec();
        pre.extend_from_slice(&accepter);
        let h = sha256::Hash::hash(&pre).to_byte_array();
        let mut f = 0u64;
        for b in &h[26..32] {
            f = (f << 8) | *b as u64;
        }
        let o = n ^ f;
        (0x2000_0000 | (o & 0xff_ffff) as u32, 0x8000_0000 | ((o >> 24) & 0xff_ffff) as u32)
    }

    fn close(input: [u8; 32], outs: &[(Vec<u8>, u64)]) -> Vec<u8> {
        elements_tx(input, 0, 0xffff_ffff, outs)
    }

    fn peer_script() -> Vec<u8> {
        [0x00u8, 0x14].iter().copied().chain([0x99; 20]).collect()
    }

    #[test]
    fn revocation_only_moves_forward() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        // A device with no record of the channel's commitments reveals none
        // but commitment 0, until it validates a later one.
        match revoke(&mut s, 5) {
            Outcome::Reject(r) => assert!(r.contains("no record"), "{r}"),
            _ => panic!("revoking 5 with no record must be refused"),
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        match revoke(&mut s, 1) {
            Outcome::Reject(r) => assert!(r.contains("no record"), "{r}"),
            _ => panic!("revoking 1 with nothing validated must be refused"),
        }
        s.store.get_mut(&PEER, DBID).unwrap().revoked_through = Some(5);
        s.store.get_mut(&PEER, DBID).unwrap().validated_through = Some(6);
        // Re-sending a revealed secret is harmless (channeld does, on reconnect).
        assert!(matches!(revoke(&mut s, 5), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 3), Outcome::Reply(_)));
        assert_eq!(st(&s).revoked_through, Some(5));
        // Skipping a commitment is refused.
        match revoke(&mut s, 7) {
            Outcome::Reject(r) => assert!(r.contains("would skip"), "{r}"),
            _ => panic!("revoking 7 after 5 must be refused"),
        }
        // The next one needs its replacement validated first.
        match revoke(&mut s, 6) {
            Outcome::Reject(r) => assert!(r.contains("not validated"), "{r}"),
            _ => panic!("revoking 6 with only 6 validated must be refused"),
        }
        s.store.get_mut(&PEER, DBID).unwrap().validated_through = Some(7);
        assert!(matches!(revoke(&mut s, 6), Outcome::Reply(_)));
        assert_eq!(st(&s).revoked_through, Some(6));
        // Permissive mode signs as asked (the kill-switch), and still counts.
        s.set_policy(Policy::Permissive);
        assert!(matches!(revoke(&mut s, 9), Outcome::Reply(_)));
        assert_eq!(st(&s).revoked_through, Some(9));
    }

    #[test]
    fn revoked_commitment_is_never_signed() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        let c = |s: &Signer, n: u64| local_commitment(s, n, 600_000, 399_000, 1_000);
        for n in 0..3 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        // The current commitment 2 signs.
        let m = sign_commitment_msg(&s, &c(&s, 2), 2);
        assert_eq!(s.check_own_commitment(&m), Ok(Some(2)));
        assert!(matches!(s.handle(&req(m)), Outcome::Reply(_)));
        // Commitments 0 and 1 are revoked.
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 1), Outcome::Reply(_)));
        assert_eq!(st(&s).validated.iter().map(|v| v.0).collect::<Vec<_>>(), vec![2]);
        let m = sign_commitment_msg(&s, &c(&s, 1), 1);
        let err = s.check_own_commitment(&m).unwrap_err();
        assert!(err.contains("commitment 1 is revoked"), "{err}");
        // The number is read off the transaction: claiming the current one
        // for an old transaction changes nothing.
        let m = sign_commitment_msg(&s, &c(&s, 0), 2);
        let err = s.check_own_commitment(&m).unwrap_err();
        assert!(err.contains("commitment 0 is revoked"), "{err}");
        assert!(matches!(s.handle(&req(m.clone())), Outcome::Reject(_)));
        let m = sign_commitment_msg(&s, &c(&s, 2), 2);
        assert_eq!(s.check_own_commitment(&m), Ok(Some(2)));
    }

    /// L1.6: a commitment of ours signed for broadcast is a close. The host
    /// holds it fully signed, so the device never reveals its secret, nor a
    /// later one's: it can never become a revoked commitment that the peer
    /// takes whole. Kept across a restart, in the store.
    #[test]
    fn broadcast_signed_commitment_is_never_revoked() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        let c = |s: &Signer, n: u64| local_commitment(s, n, 600_000, 399_000, 1_000);
        for n in 0..3 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        // Commitment 1 signed for broadcast (lightningd closing, or a host
        // asking to keep it).
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &c(&s, 1), 1))), Outcome::Reply(_)));
        assert_eq!(st(&s).broadcast_from, Some(1));
        let words = "commitment 1 of ours was signed for broadcast, a close: its secret and every \
                     later one's stay on this device, so the commitment the host holds fully \
                     signed is never a revoked one";
        let refused = |o: Outcome| match o {
            Outcome::Reject(r) => r,
            _ => panic!("not refused"),
        };
        let why = refused(revoke(&mut s, 1));
        println!("{why}");
        assert_eq!(why, format!("REVOKE_COMMITMENT_TX refused: {words}"));
        assert_eq!(refused(revoke(&mut s, 2)), format!("REVOKE_COMMITMENT_TX refused: {words}"));
        // A revocation already given is given again (channeld re-sends it).
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        // Signing the later one for broadcast too moves nothing back.
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &c(&s, 2), 2))), Outcome::Reply(_)));
        assert_eq!(st(&s).broadcast_from, Some(1));
        // Both stay broadcastable: neither is ever revoked.
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &c(&s, 1), 1))), Outcome::Reply(_)));
        // The record survives the store's round trip, and setup_channel's
        // re-send at every start.
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        t.import_channels(&blob).unwrap();
        track(&mut t, true, &[]);
        assert_eq!(st(&t).broadcast_from, Some(1));
        assert_eq!(refused(revoke(&mut t, 1)), format!("REVOKE_COMMITMENT_TX refused: {words}"));
        // A close (not commitment-shaped) signed with the same message
        // records nothing: a fresh channel still revokes.
        let mut u = signer(Policy::Enforce);
        track(&mut u, true, &[]);
        for n in 0..2 {
            assert!(matches!(validate(&mut u, n, 500_000, 499_000, 1_000), Outcome::Reply(_)));
        }
        let ours = u.wallet_sweep_script(4, false);
        let closing = close(FUNDING_TXID, &[(ours, 500_000), (peer_script(), 499_000), (Vec::new(), 1_000)]);
        assert!(matches!(u.handle(&req(sign_commitment_msg(&u, &closing, 7))), Outcome::Reply(_)));
        assert_eq!(st(&u).broadcast_from, None);
        assert!(matches!(revoke(&mut u, 0), Outcome::Reply(_)));
    }

    #[test]
    fn closing_transaction_signs_as_a_close() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        assert!(matches!(validate(&mut s, 0, 500_000, 499_000, 1_000), Outcome::Reply(_)));
        let ours = s.wallet_sweep_script(4, false);
        let good = close(FUNDING_TXID, &[(ours.clone(), 500_000), (peer_script(), 499_000), (Vec::new(), 1_000)]);
        // As msg 5 (lightningd's rebroadcast at closing complete and at start).
        let m = sign_commitment_msg(&s, &good, 7);
        assert_eq!(s.check_own_commitment(&m), Ok(None));
        assert!(matches!(s.handle(&req(m)), Outcome::Reply(_)));
        // The same outputs in a commitment's shape are not a close: they are
        // a commitment this device never validated.
        let (lt, sq) = obscured(&s, 7);
        let shaped = elements_tx(FUNDING_TXID, lt, sq,
                                 &[(ours.clone(), 500_000), (peer_script(), 499_000), (Vec::new(), 1_000)]);
        let err = s.check_own_commitment(&sign_commitment_msg(&s, &shaped, 7)).unwrap_err();
        assert!(err.contains("commitment 7"), "{err}");
        assert!(err.contains("is not one this device validated"), "{err}");

        let refuse = |s: &Signer, tx: Vec<u8>, why: &str| {
            let err = s.check_own_commitment(&sign_commitment_msg(s, &tx, 7)).unwrap_err();
            assert!(err.contains(why), "{err}");
        };
        // Our share somewhere else, beside the peer's: two outputs not ours.
        refuse(&s, close(FUNDING_TXID, &[(peer_script(), 500_000), ([0x00u8, 0x14].iter().copied().chain([0x98; 20]).collect(), 499_000)]), "to the peer");
        // Value created.
        refuse(&s, close(FUNDING_TXID, &[(ours.clone(), 600_000), (peer_script(), 499_000)]), "value created");
        // Not the funding output.
        refuse(&s, close([0x45; 32], &[(ours.clone(), 500_000)]), "funding outpoint");

        // With the peer's upfront shutdown script recorded, the peer's share
        // must go there.
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &peer_script());
        assert!(matches!(validate(&mut s, 0, 500_000, 499_000, 1_000), Outcome::Reply(_)));
        assert_eq!(s.check_own_commitment(&sign_commitment_msg(&s, &good, 7)), Ok(None));
        refuse(&s, close(FUNDING_TXID, &[(ours.clone(), 500_000), ([0x51u8].to_vec(), 499_000)]), "recorded");
        // closingd's own request is held to the same policy.
        let mut w = Writer::new(msg::HSMD_SIGN_MUTUAL_CLOSE_TX);
        let bad = close(FUNDING_TXID, &[(ours, 500_000), ([0x51u8].to_vec(), 499_000)]);
        let psbt = funding_psbt();
        w.u32(bad.len() as u32);
        w.bytes(&bad);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(&s, 5));
        assert!(matches!(s.handle(&req(w.into_vec())), Outcome::Reject(_)));
    }

    #[test]
    fn setup_resend_keeps_what_the_device_learned() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &peer_script());
        s.store.get_mut(&PEER, DBID).unwrap().validated_through = Some(5);
        assert!(matches!(revoke(&mut s, 4), Outcome::Reply(_)));
        // channeld's re-send at start names no local script and may name a
        // different remote one: neither the counters nor the recorded script
        // move.
        track(&mut s, true, &[0x51]);
        assert_eq!(st(&s).revoked_through, Some(4));
        assert_eq!(st(&s).validated_through, Some(5));
        assert_eq!(st(&s).remote_shutdown_script, peer_script());
        assert_eq!(st(&s).is_outbound, Some(true));
    }

    #[test]
    fn store_v1_and_v2_still_import() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &peer_script());
        for n in 0..2 {
            assert!(matches!(validate(&mut s, n, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(sign_remote(&mut s, 0, 699_000, 300_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        assert!(s.store.record_close([0x99; 32]));
        assert!(!s.store.record_close([0x99; 32]));
        s.store.ledger.mark_charged_txid([0x77; 32]);
        let v20 = policy::encode_channel_store_v20(&s.store);
        assert_eq!(v20[4], 20);
        // A version-19 payload: the same, without the entry's
        // lanes_funding_checked flag (1 byte before the ledger, close record
        // and charged txids).
        let v19 = {
            let l = &s.store.ledger;
            let tail = (2 + 32 * l.charged_txids.len()) + (2 + 32)
                + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
            let at20 = v20.len() - tail - 1;
            assert_eq!(v20[at20], 0);
            let mut v19 = [&v20[..at20], &v20[at20 + 1..]].concat();
            v19[4] = 19;
            v19
        };
        let (back, _, _) = policy::decode_channel_store(&v19).unwrap();
        assert!(!back[0].1.lanes_funding_checked);
        assert_eq!(back[0].1.remote_signed, st(&s).remote_signed);
        assert_eq!(back[0].1.pay, st(&s).pay);
        // A version-18 payload: the same, without the entry's swap-approval
        // count (1 byte before the ledger, close record and charged txids).
        let v18 = {
            let l = &s.store.ledger;
            let tail = (2 + 32 * l.charged_txids.len()) + (2 + 32)
                + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
            let at19 = v19.len() - tail - 1;
            assert_eq!(v19[at19], 0);
            let mut v18 = [&v19[..at19], &v19[at19 + 1..]].concat();
            v18[4] = 18;
            v18
        };
        let (back, _, _) = policy::decode_channel_store(&v18).unwrap();
        assert!(back[0].1.swaps.is_empty());
        assert_eq!(back[0].1.remote_signed, st(&s).remote_signed);
        assert_eq!(back[0].1.pay, st(&s).pay);
        // Pending swap approvals round-trip with their timestamp and per-side
        // used flags; corrupt counts or used flags are rejected.
        {
            let mut kept = ChannelStore::new();
            let mut m = st(&s).clone();
            m.swaps = vec![
                policy::SwapApproval {
                    give_asset: [0x01; 33],
                    give_msat: 100_000_000,
                    take_asset: [0x02; 33],
                    take_msat: 50_000_000,
                    at: 1_700_000_000,
                    used: [false, false],
                },
                policy::SwapApproval {
                    give_asset: [0x02; 33],
                    give_msat: 25_000_000,
                    take_asset: [0x01; 33],
                    take_msat: 49_000_000,
                    at: 1_700_000_123,
                    used: [true, false],
                },
            ];
            kept.insert(PEER, DBID, m.clone());
            let encoded = policy::encode_channel_store(&kept);
            let (back, _, _) = policy::decode_channel_store(&encoded).unwrap();
            assert!(back[0].1 == m);
            // Corrupt swap used flag (3 = [true, true] is invalid on disk).
            let mut bad_used = encoded.clone();
            let tail = 2 + 2 + 2 + 2; // empty ledger approvals/spends, closes, charged_txids
            let used_pos = bad_used.len() - tail - 2; // 1 byte before lanes_funding_checked
            assert_eq!(bad_used[used_pos], 1);
            bad_used[used_pos] = 3;
            assert!(policy::decode_channel_store(&bad_used).is_err());
            // Swap count over MAX_SWAPS is rejected.
            let mut bad_count = v19.clone();
            let l = &s.store.ledger;
            let tail = (2 + 32 * l.charged_txids.len()) + (2 + 32)
                + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
            bad_count[v19.len() - tail - 1] = (policy::MAX_SWAPS + 1) as u8;
            assert!(policy::decode_channel_store(&bad_count).is_err());
        }
        // A version-17 payload: the same, without the entry's record of
        // whether its type names several assets (recorded here: it does
        // not), its flag for a state of ours signed and its flag for a note
        // whose preimage is held (the three bytes before the ledger, the
        // close record and the charged txids).
        let v17 = {
            let l = &s.store.ledger;
            let tail = (2 + 32 * l.charged_txids.len()) + (2 + 32)
                + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
            let at18 = v18.len() - tail - 3;
            assert_eq!(&v18[at18..at18 + 3], &[1, 0, 0]);
            let mut v17 = [&v18[..at18], &v18[at18 + 3..]].concat();
            v17[4] = 17;
            v17
        };
        let (back, _, _) = policy::decode_channel_store(&v17).unwrap();
        assert_eq!((back[0].1.option_sym_lanes, back[0].1.local_signed, back[0].1.credit_enforceable),
                   (None, None, None));
        assert_eq!(back[0].1.remote_signed, st(&s).remote_signed);
        assert_eq!(back[0].1.pay, st(&s).pay);
        // The three round-trip, each of its values.
        for lanes_type in [None, Some(false), Some(true)] {
            let mut kept = ChannelStore::new();
            let mut m = st(&s).clone();
            m.option_sym_lanes = lanes_type;
            m.local_signed = Some((9, [0x32; 32]));
            m.credit_enforceable =
                Some(policy::CreditNote { credit: 5, payment_hash: [0x33; 32], sig: [0x34; 64], preimage: Some([0x35; 32]) });
            kept.insert(PEER, DBID, m.clone());
            let (back, _, _) = policy::decode_channel_store(&policy::encode_channel_store(&kept)).unwrap();
            assert!(back[0].1 == m);
        }
        // A version-16 payload: the same, without the entry's record of the
        // peer's commitment it signed last (a flag, its number and txid) and
        // its close-signed and closed flags (the 43 bytes before the ledger,
        // the close record and the charged txids).
        let l = &s.store.ledger;
        let tail = (2 + 32 * l.charged_txids.len()) + (2 + 32)
            + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
        let at17 = v17.len() - tail - 43;
        assert_eq!(v17[at17], 1);
        assert_eq!(&v17[at17 + 1..at17 + 9], &0u64.to_le_bytes());
        assert_eq!(v17[at17 + 9..at17 + 41], st(&s).remote_signed.unwrap().1);
        assert_eq!(&v17[at17 + 41..at17 + 43], &[0, 0]);
        let mut v16 = [&v17[..at17], &v17[at17 + 43..]].concat();
        v16[4] = 16;
        let (back, _, _) = policy::decode_channel_store(&v16).unwrap();
        assert_eq!((back[0].1.remote_signed, back[0].1.close_signed, back[0].1.closed), (None, false, false));
        assert_eq!(back[0].1.pay, st(&s).pay);
        // The three round-trip.
        let mut marked = ChannelStore::new();
        let mut m = st(&s).clone();
        m.remote_signed = Some((7, [0x31; 32]));
        m.close_signed = true;
        m.closed = true;
        marked.insert(PEER, DBID, m);
        let (back, _, _) = policy::decode_channel_store(&policy::encode_channel_store(&marked)).unwrap();
        assert_eq!((back[0].1.remote_signed, back[0].1.close_signed, back[0].1.closed),
                   (Some((7, [0x31; 32])), true, true));
        // A version-15 payload: the same, without the entry's broadcast flag
        // (the byte before the ledger, the close record and the charged
        // txids; nothing signed for broadcast).
        let l = &s.store.ledger;
        let at16 = v16.len() - (2 + 32 * l.charged_txids.len()) - (2 + 32)
            - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 1;
        assert_eq!(v16[at16], 0);
        let mut v15 = [&v16[..at16], &v16[at16 + 1..]].concat();
        v15[4] = 15;
        let (back, l15, _) = policy::decode_channel_store(&v15).unwrap();
        assert_eq!(back[0].1.broadcast_from, None);
        assert_eq!(l15.charged_txids, vec![[0x77; 32]]);
        // A version-14 payload: the same, without the charged txids (the
        // record after the close record).
        s.store.ledger.charged_txids.clear();
        let mut v14 = v15[..v15.len() - (2 + 32)].to_vec();
        v14[4] = 14;
        let (_, l14, _) = policy::decode_channel_store(&v14).unwrap();
        assert_eq!(l14, s.store.ledger);
        // A version-13 payload: the same, without the entry's settle-clock
        // flag, issuer flag and seed flag (the three bytes before the
        // ledger and the close record; no clock).
        let l = &s.store.ledger;
        let at14 = v14.len() - (2 + 32) - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 3;
        assert_eq!(&v14[at14..at14 + 3], &[0, 0, 0]);
        let mut v13 = [&v14[..at14], &v14[at14 + 3..]].concat();
        v13[4] = 13;
        let (back, _, _) = policy::decode_channel_store(&v13).unwrap();
        assert!(!back[0].1.option_sym_clock && back[0].1.clock_issuer.is_none());
        // A version-12 payload: the same, without the entry's lane count
        // (the byte before the ledger and the close record; no lanes).
        let l = &s.store.ledger;
        let at13 = v13.len() - (2 + 32) - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 1;
        assert_eq!(v13[at13], 0);
        let mut v12 = [&v13[..at13], &v13[at13 + 1..]].concat();
        v12[4] = 12;
        let (back, _, _) = policy::decode_channel_store(&v12).unwrap();
        assert!(back[0].1.lanes.is_empty());
        // A version-11 payload: the same, without the entry's symmetric
        // flag (the byte before the ledger and the close record).
        let l = &s.store.ledger;
        let at12 = v12.len() - (2 + 32) - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 1;
        assert_eq!(v12[at12], 0);
        let mut v11 = [&v12[..at12], &v12[at12 + 1..]].concat();
        v11[4] = 11;
        let (back, _, _) = policy::decode_channel_store(&v11).unwrap();
        assert!(!back[0].1.option_sym);
        // A version-10 payload: the same, without the entry's credit flag
        // and credit-note flag (the two bytes before the ledger and the
        // close record; the channel holds no credit).
        let l = &s.store.ledger;
        let at11 = v11.len() - (2 + 32) - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 2;
        assert_eq!(&v11[at11..at11 + 2], &[0, 0]);
        let mut v10 = [&v11[..at11], &v11[at11 + 2..]].concat();
        v10[4] = 10;
        let (back, _, _) = policy::decode_channel_store(&v10).unwrap();
        assert!(!back[0].1.option_credit && back[0].1.credit.is_none());
        // A version-9 payload: the same, without the entry's channel-type
        // flag (the byte before the ledger and the close record).
        let l = &s.store.ledger;
        let at10 = v10.len() - (2 + 32) - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 1;
        assert_eq!(v10[at10], 0);
        let mut v9 = [&v10[..at10], &v10[at10 + 1..]].concat();
        v9[4] = 9;
        let (back, _, _) = policy::decode_channel_store(&v9).unwrap();
        assert!(!back[0].1.option_tcov);
        // A version-8 payload: the same, without the entry's limits flag and
        // reserve flag (the two bytes before the ledger and the close record;
        // `track` sends no limits).
        let l = &s.store.ledger;
        let at9 = v9.len() - (2 + 32) - (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len()) - 2;
        assert_eq!(&v9[at9..at9 + 2], &[0, 0]);
        let mut v8 = [&v9[..at9], &v9[at9 + 2..]].concat();
        v8[4] = 8;
        let (back, ledger, closes) = policy::decode_channel_store(&v8).unwrap();
        assert_eq!(closes, vec![[0x99; 32]]);
        assert_eq!(back[0].1.validated, st(&s).validated);
        assert!(!back[0].1.predates_validation);
        // The flag round-trips.
        let mut marked = ChannelStore::new();
        let mut m = st(&s).clone();
        m.predates_validation = true;
        marked.insert(PEER, DBID, m);
        let (back, _, _) = policy::decode_channel_store(&policy::encode_channel_store(&marked)).unwrap();
        assert!(back[0].1.predates_validation);
        // A version-7 payload: the same, without the entry's flag (the byte
        // before the ledger and the close record).
        let ledger_len = 2 + 40 * ledger.approvals.len() + 2 + 49 * ledger.spends.len();
        let at = v8.len() - (2 + 32) - ledger_len - 1;
        assert_eq!(v8[at], 0);
        let mut v7 = [&v8[..at], &v8[at + 1..]].concat();
        v7[4] = 7;
        let (back, l7, closes) = policy::decode_channel_store(&v7).unwrap();
        assert_eq!((l7, closes), (ledger.clone(), vec![[0x99; 32]]));
        assert!(!back[0].1.predates_validation);
        // A version-6 payload: the same, without the close record.
        let mut v6 = v7[..v7.len() - (2 + 32)].to_vec();
        v6[4] = 6;
        let (back, l6, closes) = policy::decode_channel_store(&v6).unwrap();
        assert!(closes.is_empty());
        assert_eq!(l6, ledger);
        let (_, b) = &back[0];
        // Version 6 was written by a device that validated: carried over.
        assert!(!b.predates_validation);
        assert_eq!(b.revoked_through, Some(0));
        assert_eq!(b.is_outbound, Some(false));
        assert_eq!(b.remote_shutdown_script, peer_script());
        assert_eq!(b.local_split, Some((1, Split { ours: 300_000, fee: 1_000, anchors: 0 })));
        assert_eq!(b.remote_split, Some((0, Split { ours: 300_000, fee: 1_000, anchors: 0 })));
        // Commitment 0 was revoked, so only commitment 1 stays signable.
        assert_eq!(b.validated.len(), 1);
        assert_eq!(b.validated[0].0, 1);
        assert_eq!(b.validated, st(&s).validated);
        assert_eq!(b.pay, st(&s).pay);
        assert!(b.pay.asset.is_some() && b.pay.local.is_some() && b.pay.remote.is_some());
        assert_eq!(ledger, s.store.ledger);
        assert_eq!(b.local_shutdown_wallet_index, None);
        // A version-5 payload: the same entry without the wallet index.
        let ledger_len = 2 + 40 * ledger.approvals.len() + 2 + 49 * ledger.spends.len();
        let at = v6.len() - ledger_len - 1;
        let mut v5 = [&v6[..at], &v6[at + 1..]].concat();
        v5[4] = 5;
        let (back, l5, _) = policy::decode_channel_store(&v5).unwrap();
        assert_eq!((&back[0].1.pay, &l5), (&b.pay, &ledger));
        // Older stores were written by devices that validated nothing.
        assert!(back[0].1.predates_validation);
        // A version-4 payload: the same entry without the payment tracking,
        // and no ledger.
        let side_len = |t: &Option<crate::payments::SideTrack>| {
            t.as_ref().map_or(1, |t| 1 + 24 + 2 + 44 * t.offered.len())
        };
        let pay_len = 34 + side_len(&b.pay.local) + side_len(&b.pay.remote) + 8;
        let mut v4 = v5[..v5.len() - ledger_len - pay_len].to_vec();
        v4[4] = 4;
        let (back, l4, _) = policy::decode_channel_store(&v4).unwrap();
        let (_, b) = &back[0];
        assert_eq!(b.validated.len(), 1);
        assert_eq!((b.pay.clone(), l4), Default::default());
        // A version-3 payload: the same entry without the validated record.
        let mut v3 = v4[..v4.len() - (1 + 40)].to_vec();
        v3[4] = 3;
        let (back, _, _) = policy::decode_channel_store(&v3).unwrap();
        let (_, b) = &back[0];
        assert_eq!(b.local_split, Some((1, Split { ours: 300_000, fee: 1_000, anchors: 0 })));
        assert!(b.validated.is_empty());
        // A version-2 payload: the same entry without the two splits.
        let split_len = 2 * (1 + 4 * 8);
        let mut v2 = v3[..v3.len() - split_len].to_vec();
        v2[4] = 2;
        let (back, _, _) = policy::decode_channel_store(&v2).unwrap();
        let (_, b) = &back[0];
        assert_eq!((b.revoked_through, b.is_outbound), (Some(0), Some(false)));
        assert_eq!((b.local_split, b.remote_split), (None, None));
        // A version-1 payload: the fixed part of each entry only.
        let mut v1 = v3[..9].to_vec();
        v1[4] = 1;
        v1.extend_from_slice(&v3[9..9 + policy::CHSTORE_ENTRY_LEN]);
        let (back, _, _) = policy::decode_channel_store(&v1).unwrap();
        let (_, b) = &back[0];
        assert_eq!(b.funding_sats, FUNDING);
        assert!(b.predates_validation);
        assert_eq!((b.is_outbound, b.revoked_through), (None, None));
        assert!(b.remote_shutdown_script.is_empty());
        // Truncated or padded payloads are refused, as is a version 9.
        assert!(policy::decode_channel_store(&v8[..v8.len() - 1]).is_err());
        assert!(policy::decode_channel_store(&v7[..v7.len() - 1]).is_err());
        assert!(policy::decode_channel_store(&v6[..v6.len() - 1]).is_err());
        let mut padded = v6.clone();
        padded.push(0);
        assert!(policy::decode_channel_store(&padded).is_err());
        let mut v9 = v8.clone();
        v9[4] = 9;
        assert!(policy::decode_channel_store(&v9).is_err());
    }

    // ---- Balance-held closes and store-miss revocations ----

    /// The remote funding key in `setup_msg` is `point(s, 5)`: this is the
    /// peer's secret for it, so a test can sign as the peer.
    const PEER_FUNDING_SECRET: [u8; 32] = [5; 32];

    fn our_point(s: &Signer, n: u64) -> [u8; 33] {
        let sec = s.kernel().channel_secrets(&PEER, DBID);
        s.kernel().per_commit_point_at(&sec.shaseed, n)
    }

    fn bitcoin_tx(tx: &[u8]) -> BitcoinTx {
        let psbt = funding_psbt();
        let mut w = Writer::new(0);
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        wire::read_bitcoin_tx(&mut wire::Reader::new(&w.into_vec()[2..])).unwrap()
    }

    /// Our commitment n as BOLT 3 builds it for the tracked channel: to_local
    /// (our revocable delayed script at our point n), to_remote (the peer's
    /// payment basepoint: option_static_remotekey) and the explicit fee. A
    /// zero amount leaves the output out, as dust trimming does.
    fn local_commitment(s: &Signer, n: u64, to_local: u64, to_remote: u64, fee: u64) -> Vec<u8> {
        let st0 = st(s).clone();
        let local_spk = policy::expected_htlc_tx_to_local(
            s.kernel(), &PEER, DBID, &st0, Side::Local, &our_point(s, n)).unwrap();
        let remote_spk = s.kernel().p2wpkh_scriptpubkey(&point(s, 2));
        let (locktime, sequence) = obscured(s, n);
        let mut outs = Vec::new();
        if to_local > 0 {
            outs.push((local_spk, to_local));
        }
        if to_remote > 0 {
            outs.push((remote_spk, to_remote));
        }
        outs.push((Vec::new(), fee));
        elements_tx(FUNDING_TXID, locktime, sequence, &outs)
    }

    /// The peer's signature on `tx`'s funding input, by `key`.
    fn funding_sig(s: &Signer, tx: &[u8], key: &[u8; 32]) -> [u8; 64] {
        let bt = bitcoin_tx(tx);
        let sec = s.kernel().channel_secrets(&PEER, DBID);
        let ws = s.kernel().funding_wscript(&s.kernel().pubkey_of(&sec.funding), &point(s, 5));
        let v9 = wire::psbt_input_value9(&bt.psbt, 0).unwrap();
        let h = kernel::elements_sighash_sw_v0(&bt.tx, 0, &ws, &v9, SIGHASH_ALL);
        s.kernel().sign_hash_low_r(&h, &SecretKey::from_slice(key).unwrap())
    }

    fn validate_msg(tx: &[u8], n: u64, sig: &[u8; 64]) -> Vec<u8> {
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_VALIDATE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.u16(0); // no HTLCs
        w.u64(n);
        w.u32(7500); // feerate
        w.bytes(sig);
        w.u8(SIGHASH_ALL as u8);
        w.u16(0); // no HTLC signatures
        w.into_vec()
    }

    /// VALIDATE_COMMITMENT_TX for our commitment n, signed by the peer.
    fn validate(s: &mut Signer, n: u64, to_local: u64, to_remote: u64, fee: u64) -> Outcome {
        let tx = local_commitment(s, n, to_local, to_remote, fee);
        let sig = funding_sig(s, &tx, &PEER_FUNDING_SECRET);
        s.handle(&req(validate_msg(&tx, n, &sig)))
    }

    /// SIGN_REMOTE_COMMITMENT_TX for the peer's commitment n: its to_local
    /// at the peer's point, our to_remote (our payment basepoint).
    fn sign_remote(s: &mut Signer, n: u64, to_local: u64, to_remote: u64, fee: u64) -> Outcome {
        let pp = point(s, 9);
        let st0 = st(s).clone();
        let their_spk = policy::expected_htlc_tx_to_local(
            s.kernel(), &PEER, DBID, &st0, Side::Remote, &pp).unwrap();
        let our_spk = s.kernel().p2wpkh_scriptpubkey(&s.kernel().channel_basepoints(&PEER, DBID)[1]);
        let (locktime, sequence) = obscured(s, n);
        let tx = elements_tx(FUNDING_TXID, locktime, sequence,
                             &[(their_spk, to_local), (our_spk, to_remote), (Vec::new(), fee)]);
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_SIGN_REMOTE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(s, 5)); // remote funding key
        w.bytes(&pp); // remote per-commitment point
        w.bool(true); // option_static_remotekey
        w.u64(n);
        w.u16(0); // no HTLCs
        w.u32(7500);
        s.handle(&req(w.into_vec()))
    }

    fn mutual_close_msg(s: &Signer, tx: &[u8]) -> Vec<u8> {
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_SIGN_MUTUAL_CLOSE_TX);
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(s, 5));
        w.into_vec()
    }

    fn outcome(o: &Outcome) -> &str {
        match o {
            Outcome::Reply(_) => "SIGNED",
            Outcome::Reject(r) => r.as_str(),
            Outcome::Sentinel => "sentinel",
            Outcome::Fatal(_) => "fatal",
        }
    }

    /// Ask for a close both ways it reaches the device, closingd's
    /// SIGN_MUTUAL_CLOSE_TX and lightningd's SIGN_COMMITMENT_TX: the two
    /// must agree. Ok when it is signed.
    fn sign_close(s: &mut Signer, tx: &[u8]) -> Result<(), String> {
        let by_closingd = s.handle(&req(mutual_close_msg(s, tx)));
        let by_lightningd = s.handle(&req(sign_commitment_msg(s, tx, 7)));
        let why = |o: &Outcome| outcome(o).split_once(" refused: ").map(|(_, r)| r.to_string());
        assert_eq!(why(&by_closingd), why(&by_lightningd));
        assert_eq!(outcome(&by_closingd) == "SIGNED", outcome(&by_lightningd) == "SIGNED");
        match by_closingd {
            Outcome::Reply(_) => Ok(()),
            o => Err(outcome(&o).to_string()),
        }
    }

    fn host_script() -> Vec<u8> {
        [0x00u8, 0x14].iter().copied().chain([0xAA; 20]).collect()
    }

    /// A close may pay this side's balance to a script the host named as this
    /// wallet's own (the browser wallet's address), held to the same balance;
    /// naming one opens no other.
    #[test]
    fn close_to_an_approved_destination_is_signed() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        assert!(matches!(validate(&mut s, 0, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        let wallet: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xBB; 20]).collect();
        let to_wallet = close(FUNDING_TXID, &[(wallet.clone(), 600_500), (peer_script(), 399_000), (Vec::new(), 500)]);
        let err = sign_close(&mut s, &to_wallet).unwrap_err();
        println!("close to the wallet's address before it is named: {err}");
        s.approve_close_destination(wallet.clone());
        assert_eq!(sign_close(&mut s, &to_wallet), Ok(()));
        // Another script is still refused...
        let elsewhere = close(FUNDING_TXID, &[(host_script(), 600_500), (peer_script(), 399_000), (Vec::new(), 500)]);
        assert!(sign_close(&mut s, &elsewhere).is_err());
        // ...and so is a close paying the named script less than the balance.
        let short = close(FUNDING_TXID, &[(wallet, 1), (peer_script(), FUNDING - 1_001), (Vec::new(), 1_000)]);
        let err = sign_close(&mut s, &short).unwrap_err();
        assert!(err.contains("pays this wallet 1, below its balance 601000"), "{err}");
        // An empty script is never named.
        s.approve_close_destination(Vec::new());
        assert!(!s.close_destinations.contains(&Vec::new()));
    }

    /// R2 F1: a "mutual close" that pays the whole channel to a script of the
    /// host's choosing and nothing (or one atom) to this device's wallet.
    #[test]
    fn r2_close_paying_us_nothing_is_refused() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]); // no upfront shutdown script (CLN default)
        let theft = close(FUNDING_TXID, &[(host_script(), FUNDING - 1_000), (Vec::new(), 1_000)]);
        // No commitment seen yet: a close with no output to us is refused.
        let err = sign_close(&mut s, &theft).unwrap_err();
        println!("R2 SIGN_MUTUAL_CLOSE_TX paying 0 to us, no balance known: {err}");
        assert!(err.contains("no balance is known"), "{err}");
        // Commitment 0 gives us 600,000 (we opened, so the 1,000 fee is ours too).
        assert!(matches!(validate(&mut s, 0, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        let err = sign_close(&mut s, &theft).unwrap_err();
        println!("R2 SIGN_MUTUAL_CLOSE_TX paying 0 to us, {} to host script: {err}", FUNDING - 1_000);
        assert!(err.contains("pays this wallet nothing, but its balance is 601000"), "{err}");
        // One atom to us, the rest to the host: refused.
        let ours = s.wallet_sweep_script(4, false);
        let theft2 = close(FUNDING_TXID, &[(ours, 1), (host_script(), FUNDING - 1_001), (Vec::new(), 1_000)]);
        let err = sign_close(&mut s, &theft2).unwrap_err();
        println!("R2 SIGN_MUTUAL_CLOSE_TX paying 1 to us: {err}");
        assert!(err.contains("pays this wallet 1, below its balance 601000"), "{err}");
    }

    /// Until a balance is known no close is signed, however much it pays
    /// this wallet: the device cannot tell an honest close from a theft's.
    /// One commitment step gives it the balance.
    #[test]
    fn close_with_no_balance_known_is_refused() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        let ours = s.wallet_sweep_script(4, false);
        let honest = close(FUNDING_TXID, &[(ours.clone(), 600_500), (peer_script(), 399_000), (Vec::new(), 500)]);
        for c in [close(FUNDING_TXID, &[(ours.clone(), 1), (peer_script(), FUNDING - 1_001), (Vec::new(), 1_000)]),
                  honest.clone()] {
            let err = sign_close(&mut s, &c).unwrap_err();
            assert!(err.contains("no balance is known for the channel yet") &&
                    err.contains("needs one of its commitments validated first"), "{err}");
        }
        assert!(matches!(validate(&mut s, 0, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        assert_eq!(sign_close(&mut s, &honest), Ok(()));
    }

    /// We opened: commitment 1 gives us to_local 600,000 and the 1,000 fee,
    /// a share of 601,000. A close may take its own fee from that share, up
    /// to four times the commitment's fee, and must give the peer no more
    /// than its 399,000.
    #[test]
    fn honest_close_within_tolerance_is_signed() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        for n in 0..2 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert_eq!(st(&s).local_split, Some((1, Split { ours: 600_000, fee: 1_000, anchors: 0 })));
        let ours = s.wallet_sweep_script(4, false);
        let peer = peer_script();
        let c = |o: u64, p: u64, f: u64| close(FUNDING_TXID, &[(ours.clone(), o), (peer.clone(), p), (Vec::new(), f)]);
        // The honest close: our share less a 500 fee.
        assert!(s.store.close_txids.is_empty());
        assert_eq!(sign_close(&mut s, &c(600_500, 399_000, 500)), Ok(()));
        println!("honest close paying us 600500 of a 601000 share (fee 500): SIGNED");
        // Signed (by closingd's message and by lightningd's): remembered as
        // a close, once.
        let txid = wire::parse_elements_tx_span_txid(&c(600_500, 399_000, 500));
        assert_eq!(s.store.close_txids, vec![txid]);
        // The fee at its ceiling, 4 × 1,000.
        assert_eq!(sign_close(&mut s, &c(597_000, 399_000, 4_000)), Ok(()));
        // One atom past it.
        let err = sign_close(&mut s, &c(596_999, 399_000, 4_001)).unwrap_err();
        assert!(err.contains("below its balance 601000 less 4000"), "{err}");
        // An atom short of the honest close.
        let err = sign_close(&mut s, &c(600_499, 399_001, 500)).unwrap_err();
        assert!(err.contains("below its balance"), "{err}");
        // The peer may give up some of its share.
        assert_eq!(sign_close(&mut s, &c(650_000, 349_500, 500)), Ok(()));
        // Our output trimmed: only when what is due is under the dust limit.
        let err = sign_close(&mut s, &close(FUNDING_TXID, &[(peer.clone(), 399_000), (Vec::new(), 601_000)])).unwrap_err();
        assert!(err.contains("pays this wallet nothing"), "{err}");
        // Three closes signed; the refused ones are not remembered.
        assert_eq!(s.store.close_txids.len(), 3);
    }

    /// The peer opened: it pays every fee, so a close owes us all of our
    /// to_local. A to_local trimmed from the commitment is a share of 0; a
    /// share under the dust limit may be left out of the close, but the
    /// peer gains at most that dust.
    #[test]
    fn fundee_pays_no_close_fee_and_dust_may_be_trimmed() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &[]);
        assert!(matches!(validate(&mut s, 0, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        let ours = s.wallet_sweep_script(4, false);
        let peer = peer_script();
        let c = |o: u64, p: u64, f: u64| close(FUNDING_TXID, &[(ours.clone(), o), (peer.clone(), p), (Vec::new(), f)]);
        assert_eq!(sign_close(&mut s, &c(300_000, 699_500, 500)), Ok(()));
        let err = sign_close(&mut s, &c(299_999, 699_501, 500)).unwrap_err();
        assert!(err.contains("pays this wallet 299999, below its balance 300000 less 0"), "{err}");

        // A share of 547, one atom over the dust limit, may not be trimmed.
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &[]);
        assert!(matches!(validate(&mut s, 0, 547, 998_453, 1_000), Outcome::Reply(_)));
        let err = sign_close(&mut s, &close(FUNDING_TXID, &[(peer.clone(), 999_000), (Vec::new(), 1_000)])).unwrap_err();
        assert!(err.contains("pays this wallet nothing, but its balance is 547"), "{err}");

        // to_local trimmed from the commitment: nothing is due to us.
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &[]);
        assert!(matches!(validate(&mut s, 0, 0, 999_000, 1_000), Outcome::Reply(_)));
        assert_eq!(sign_close(&mut s, &close(FUNDING_TXID, &[(peer.clone(), 999_500), (Vec::new(), 500)])), Ok(()));

        // We opened and to_local is trimmed: our share is the 1,000 fee.
        // After a 600 close fee, 400 is due, under the dust limit.
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        assert!(matches!(validate(&mut s, 0, 0, 999_000, 1_000), Outcome::Reply(_)));
        assert_eq!(sign_close(&mut s, &close(FUNDING_TXID, &[(peer.clone(), 999_000), (Vec::new(), 1_000)])), Ok(()));
        // The dust may go to the fee, never to the peer.
        let err = sign_close(&mut s, &close(FUNDING_TXID, &[(peer, 999_001), (Vec::new(), 999)])).unwrap_err();
        assert!(err.contains("pays the peer 999001, above its share 999000"), "{err}");
    }

    /// `setup_channel` with the channel's limits in its TLV stream: our dust
    /// limit, the peer's, the reserve the peer requires of us and the one we
    /// require of it.
    fn track_with_limits(s: &mut Signer, outbound: bool, limits: [u64; 4]) {
        let mut m = setup_msg(s, outbound, &[]);
        let mut w = Writer::new(0);
        for (typ, v) in [1u64, 3, 5, 7].into_iter().zip(limits) {
            w.tlv_record(typ, &v.to_be_bytes());
        }
        m.extend_from_slice(&w.into_vec()[2..]);
        assert!(matches!(s.handle(&req(m)), Outcome::Reply(_)));
    }

    /// The limits arrive in `setup_channel`'s TLV stream, are kept across the
    /// re-sends channeld makes at every start (which a host could vary), and
    /// survive a store round trip; a frame without them leaves none.
    #[test]
    fn setup_channel_limits_are_read_and_kept() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &[]);
        assert_eq!(st(&s).limits, None);
        assert_eq!(policy::close_dust_tolerance(st(&s)), policy::CLOSE_DUST_TOLERANCE);

        let mut s = signer(Policy::Enforce);
        track_with_limits(&mut s, false, [5_460, 5_461, 10_000, 10_001]);
        let want = policy::ChannelLimits { our_dust: 5_460, peer_dust: 5_461, our_reserve: 10_000, peer_reserve: 10_001 };
        assert_eq!(st(&s).limits, Some(want));
        track(&mut s, false, &[]);
        assert_eq!(st(&s).limits, Some(want));
        track_with_limits(&mut s, false, [999_999, 999_999, 0, 0]);
        assert_eq!(st(&s).limits, Some(want));
        let (back, _, _) = policy::decode_channel_store(&policy::encode_channel_store(&s.store)).unwrap();
        assert_eq!(back[0].1.limits, Some(want));
        // A malformed record leaves the channel untracked.
        let mut m = setup_msg(&s, false, &[]);
        m.extend_from_slice(&[0x01, 0x07, 0, 0, 0, 0, 0, 0, 0]);
        let mut fresh = signer(Policy::Enforce);
        assert!(matches!(fresh.handle(&req(m)), Outcome::Reply(_)));
        assert!(fresh.store.get(&PEER, DBID).is_none());
    }

    /// A close may leave our share out only under the channel's dust limit,
    /// which the node sets in the channel asset: thousands of atoms of a
    /// cheap asset, a handful of a dear one. A host that names a larger one
    /// is held to one percent of the funding.
    #[test]
    fn close_dust_follows_the_channel_dust_limit() {
        let peer = peer_script();
        let only_peer = |p: u64, f: u64| close(FUNDING_TXID, &[(peer.clone(), p), (Vec::new(), f)]);

        // A cheap asset: a dust limit of 5,460 atoms. A share of 3,000 is
        // dust there, and an honest close leaves it out.
        let mut s = signer(Policy::Enforce);
        track_with_limits(&mut s, false, [5_460, 5_460, 10_000, 10_000]);
        assert!(matches!(validate(&mut s, 0, 3_000, 996_000, 1_000), Outcome::Reply(_)));
        assert_eq!(sign_close(&mut s, &only_peer(996_000, 4_000)), Ok(()));
        // ...which the fixed 546-atom tolerance refused.
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &[]);
        assert!(matches!(validate(&mut s, 0, 3_000, 996_000, 1_000), Outcome::Reply(_)));
        let err = sign_close(&mut s, &only_peer(996_000, 4_000)).unwrap_err();
        println!("no limits, share 3000 left out: {err}");
        assert!(err.contains("pays this wallet nothing, but its balance is 3000"), "{err}");

        // A dear asset: a dust limit of 55 atoms. A share of 300 is not dust
        // there, and a close may not leave it out.
        let mut s = signer(Policy::Enforce);
        track_with_limits(&mut s, false, [55, 55, 10_000, 10_000]);
        assert!(matches!(validate(&mut s, 0, 300, 998_700, 1_000), Outcome::Reply(_)));
        let err = sign_close(&mut s, &only_peer(998_700, 1_300)).unwrap_err();
        println!("dust limit 55, share 300 left out: {err}");
        assert!(err.contains("pays this wallet nothing, but its balance is 300"), "{err}");
        let ours = s.wallet_sweep_script(4, false);
        assert_eq!(sign_close(&mut s, &close(FUNDING_TXID, &[(ours, 300), (peer.clone(), 998_700), (Vec::new(), 1_000)])), Ok(()));

        // A host naming a dust limit of 900,000: held to 1% of the
        // 1,000,000 funding.
        let mut s = signer(Policy::Enforce);
        track_with_limits(&mut s, false, [900_000, 900_000, 900_000, 900_000]);
        assert_eq!(policy::close_dust_tolerance(st(&s)), 10_000);
        assert!(matches!(validate(&mut s, 0, 20_000, 979_000, 1_000), Outcome::Reply(_)));
        let err = sign_close(&mut s, &only_peer(979_000, 21_000)).unwrap_err();
        println!("dust limit 900000 named, share 20000 left out: {err}");
        assert!(err.contains("pays this wallet nothing, but its balance is 20000"), "{err}");
    }

    /// The peer keeps the reserve this side requires of it once it has
    /// reached it, on our commitments and on its own.
    #[test]
    fn peer_reserve_is_held_once_reached() {
        let mut s = signer(Policy::Enforce);
        track_with_limits(&mut s, true, [5_460, 5_460, 10_000, 10_000]);
        // The fundee starts with nothing: below its reserve, as BOLT 2 allows.
        // Its balance grows by payments this side makes, each an approved
        // HTLC that the next commitment settles.
        assert!(matches!(validate(&mut s, 0, 999_000, 0, 1_000), Outcome::Reply(_)));
        let pay = |s: &mut Signer, n: u64, ours: u64, theirs: u64, amount: u64, k: u8| {
            assert!(preapprove_keysend(s, k, amount * 1000, false));
            let h = htlc(0, amount * 1000, k);
            let o = validate_with(s, n, ours, theirs, 1_000, &[h]);
            assert!(matches!(o, Outcome::Reply(_)), "{}", verdict(&o));
            let o = validate(s, n + 1, ours, theirs + amount, 1_000);
            assert!(matches!(o, Outcome::Reply(_)), "{}", verdict(&o));
        };
        pay(&mut s, 1, 994_000, 0, 5_000, 0xA1);
        assert!(!st(&s).peer_reached_reserve);
        pay(&mut s, 3, 979_000, 5_000, 15_000, 0xA2);
        assert!(st(&s).peer_reached_reserve);
        // Paying it out below the reserve, by our commitment or by its own.
        let o = validate(&mut s, 5, 989_001, 9_999, 1_000);
        println!("our commitment leaving the peer 9999: {}", outcome(&o));
        assert!(outcome(&o).contains("VALIDATE_COMMITMENT_TX refused: it leaves the peer 9999, below the reserve of 10000 it must keep"), "{}", outcome(&o));
        let o = sign_remote(&mut s, 5, 9_999, 989_001, 1_000);
        println!("the peer's commitment leaving it 9999: {}", outcome(&o));
        assert!(outcome(&o).contains("SIGN_REMOTE_COMMITMENT_TX refused: it leaves the peer 9999, below the reserve of 10000 it must keep"), "{}", outcome(&o));
        // Down to the reserve itself is fine.
        assert!(matches!(validate(&mut s, 5, 989_000, 10_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(sign_remote(&mut s, 5, 10_000, 989_000, 1_000), Outcome::Reply(_)));
        // The mark survives the store.
        let (back, _, _) = policy::decode_channel_store(&policy::encode_channel_store(&s.store)).unwrap();
        assert!(back[0].1.peer_reached_reserve);
        // Without limits from the node, nothing is held.
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        assert!(matches!(validate(&mut s, 0, 979_000, 20_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(validate(&mut s, 1, 999_000, 0, 1_000), Outcome::Reply(_)));
    }

    /// The peer's commitment the device signs sets the balance too, and the
    /// larger of the two latest stands.
    #[test]
    fn remote_commitment_also_sets_the_balance() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &[]);
        assert!(matches!(sign_remote(&mut s, 0, 299_000, 700_000, 1_000), Outcome::Reply(_)));
        assert_eq!(st(&s).remote_split, Some((0, Split { ours: 700_000, fee: 1_000, anchors: 0 })));
        let ours = s.wallet_sweep_script(4, false);
        let peer = peer_script();
        let c = |o: u64, p: u64, f: u64| close(FUNDING_TXID, &[(ours.clone(), o), (peer.clone(), p), (Vec::new(), f)]);
        assert!(sign_close(&mut s, &c(1, 999_499, 500)).unwrap_err().contains("below its balance 700000"));
        assert_eq!(sign_close(&mut s, &c(700_000, 299_500, 500)), Ok(()));
        // Our first commitment cannot give away 50,000 atoms without an HTLC.
        let r = validate(&mut s, 0, 650_000, 349_000, 1_000);
        assert!(matches!(&r, Outcome::Reject(reason) if reason.contains("49998 fewer than it tracks: 700000 by commitment 0")),
                "{}", verdict(&r));
        // A rounding difference is allowed, but the higher balance still stands.
        assert!(matches!(validate(&mut s, 0, 699_999, 299_001, 1_000), Outcome::Reply(_)));
        assert!(sign_close(&mut s, &c(650_000, 349_500, 500)).unwrap_err().contains("below its balance 700000"));
        // An older commitment is not signed: it would leave this side
        // nothing, with no later commitment to hold it to.
        assert!(matches!(sign_remote(&mut s, 3, 0, 999_000, 1_000), Outcome::Reply(_)));
        let o = sign_remote(&mut s, 2, 999_000, 0, 1_000);
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("commitment 2 of the peer's comes before \
            commitment 3, the latest this device signed")), "{}", outcome(&o));
        assert_eq!(st(&s).remote_split, Some((3, Split { ours: 999_000, fee: 1_000, anchors: 0 })));
    }

    /// A commitment counts as validated only with the peer's signature on it.
    #[test]
    fn validation_needs_the_peers_signature() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        let tx = local_commitment(&s, 1, 600_000, 399_000, 1_000);
        let mut bad = funding_sig(&s, &tx, &PEER_FUNDING_SECRET);
        bad[40] ^= 1;
        let own = funding_sig(&s, &tx, &[6; 32]);
        for sig in [bad, own] {
            match s.handle(&req(validate_msg(&tx, 1, &sig))) {
                Outcome::Reject(r) => assert!(r.contains("signature on commitment 1 does not verify"), "{r}"),
                o => panic!("validated without the peer's signature: {}", outcome(&o)),
            }
        }
        assert_eq!((st(&s).validated_through, st(&s).local_split), (None, None));
        let sig = funding_sig(&s, &tx, &PEER_FUNDING_SECRET);
        assert!(matches!(s.handle(&req(validate_msg(&tx, 1, &sig))), Outcome::Reply(_)));
        assert_eq!(st(&s).validated_through, Some(1));
    }

    /// R2 H2: the device revealed the secret of a commitment it had already
    /// signed for broadcast (the keyless node's preempt slot asked for that
    /// signature at every commitment step), so the host held a fully signed,
    /// revoked commitment the peer could take whole. It no longer does: a
    /// commitment signed for broadcast is a close, and its secret stays.
    #[test]
    fn r2_reveal_after_sign_for_broadcast() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        for n in 0..3 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 1), Outcome::Reply(_)));
        // Commitment 2 is current: the device signs it for broadcast.
        let c2 = local_commitment(&s, 2, 600_000, 399_000, 1_000);
        let signed = s.handle(&req(sign_commitment_msg(&s, &c2, 2)));
        assert!(matches!(signed, Outcome::Reply(_)));
        // Commitment 3 arrives (validated), then the node asks to revoke 2.
        assert!(matches!(validate(&mut s, 3, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        let rev = revoke(&mut s, 2);
        println!("R2 REVOKE 2 after SIGN_COMMITMENT_TX 2: {}",
                 match &rev { Outcome::Reply(_) => "REVEALED", Outcome::Reject(r) => r.as_str(), _ => "other" });
        match rev {
            Outcome::Reject(r) => assert!(r.starts_with(
                "REVOKE_COMMITMENT_TX refused: commitment 2 of ours was signed for broadcast, a close"), "{r}"),
            _ => panic!("the secret of a commitment signed for broadcast left the device"),
        }
        assert_eq!(st(&s).revoked_through, Some(1));
        // Commitment 2 stays one the device signs: it is the close.
        assert_eq!(s.check_own_commitment(&sign_commitment_msg(&s, &c2, 2)), Ok(Some(2)));
    }

    /// R2 F4: a device with no revocation record must not reveal a commitment
    /// whose replacement it never validated.
    #[test]
    fn r2_fresh_record_refuses_unreplaced_commitment() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        assert_eq!(st(&s).validated_through, None);
        let rev = revoke(&mut s, 40);
        println!("R2 REVOKE 40 with no record and nothing validated: {}", outcome(&rev));
        match rev {
            Outcome::Reject(r) => assert!(r.contains("no record of this channel's commitments"), "{r}"),
            _ => panic!("revoked 40 with no record"),
        }
        assert_eq!(st(&s).revoked_through, None);
        // Once commitment 41 is validated, 40 may go.
        assert!(matches!(validate(&mut s, 41, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 40), Outcome::Reply(_)));
        assert_eq!(st(&s).revoked_through, Some(40));
        // A record that knows only its revocations reveals no further one.
        s.store.get_mut(&PEER, DBID).unwrap().validated_through = None;
        match revoke(&mut s, 41) {
            Outcome::Reject(r) => assert!(r.contains("no record"), "{r}"),
            _ => panic!("revoked 41 with nothing validated"),
        }
    }

    // ---- R2b H1: SIGN_COMMITMENT_TX signs only a validated commitment ----

    fn verdict(o: &Outcome) -> String {
        match o {
            Outcome::Reply(_) => "SIGNED".to_string(),
            Outcome::Reject(r) => format!("REFUSED: {r}"),
            Outcome::Sentinel => "sentinel".to_string(),
            Outcome::Fatal(_) => "fatal".to_string(),
        }
    }

    /// Our commitment n, commitment-shaped, with arbitrary outputs.
    fn shaped(s: &Signer, n: u64, outs: &[(Vec<u8>, u64)]) -> Vec<u8> {
        let (lt, sq) = obscured(s, n);
        elements_tx(FUNDING_TXID, lt, sq, outs)
    }

    fn host_p2wsh() -> Vec<u8> {
        [0x00u8, 0x20].iter().copied().chain([0xAB; 32]).collect()
    }

    /// R2b H1: with 600,000 known to be ours, "our commitment" paying 1 to
    /// to_local and the rest to a P2WSH the host chose, for the current
    /// number and for a number never validated, and the whole of our side
    /// in the host's P2WSH: each is refused, because none is a transaction
    /// the device validated. The commitment it did validate signs.
    #[test]
    fn r2b_msg5_commitment_to_host_p2wsh_signed_despite_known_balance() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        for n in 0..2 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        let st0 = st(&s).clone();
        let remote_spk = s.kernel().p2wpkh_scriptpubkey(&point(&s, 2));
        println!("recorded local_split {:?}, validated_through {:?}, revoked_through {:?}",
                 st0.local_split, st0.validated_through, st0.revoked_through);
        for n in [1u64, 5] {
            let local_spk = policy::expected_htlc_tx_to_local(
                s.kernel(), &PEER, DBID, &st0, Side::Local, &our_point(&s, n)).unwrap();
            let tx = shaped(&s, n, &[(local_spk, 1), (host_p2wsh(), 599_999),
                                     (remote_spk.clone(), 399_000), (Vec::new(), 1_000)]);
            let o = s.handle(&req(sign_commitment_msg(&s, &tx, n)));
            println!("R2b SIGN_COMMITMENT_TX #{n}: to_local 1, host P2WSH 599999, to_remote 399000: {}",
                     verdict(&o));
            match o {
                Outcome::Reject(r) => assert!(r.contains(&format!(
                    "commitment {n} (txid ")) && r.contains("is not one this device validated \
                     (unrevoked validated commitments: [1])"), "{r}"),
                o => panic!("signed an unvalidated commitment: {}", verdict(&o)),
            }
        }
        // No to_local at all: the whole of our side in the host's P2WSH.
        let tx = shaped(&s, 1, &[(host_p2wsh(), 600_000), (remote_spk.clone(), 399_000), (Vec::new(), 1_000)]);
        let o = s.handle(&req(sign_commitment_msg(&s, &tx, 1)));
        println!("R2b SIGN_COMMITMENT_TX #1: no to_local, host P2WSH 600000: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("is not one this device validated")),
                "{}", verdict(&o));
        // The same split as a mutual close is refused.
        let c = close(FUNDING_TXID, &[(host_p2wsh(), 600_000), (remote_spk, 399_000), (Vec::new(), 1_000)]);
        let o = s.handle(&req(mutual_close_msg(&s, &c)));
        println!("R2b the same value as a SIGN_MUTUAL_CLOSE_TX: {}", verdict(&o));
        assert!(matches!(o, Outcome::Reject(_)));
        // The commitment the device validated signs, under any claimed number.
        let honest = local_commitment(&s, 1, 600_000, 399_000, 1_000);
        for claimed in [1u64, 0, 9] {
            let o = s.handle(&req(sign_commitment_msg(&s, &honest, claimed)));
            println!("R2b SIGN_COMMITMENT_TX of validated #1 (claimed {claimed}): {}", verdict(&o));
            assert!(matches!(o, Outcome::Reply(_)));
        }
        // ...but not with another remote funding key: the signature would be
        // over a script that is not the funding output's.
        let mut m = sign_commitment_msg(&s, &honest, 1);
        let at = m.len() - 8 - 33;
        m[at..at + 33].copy_from_slice(&point(&s, 6));
        let o = s.handle(&req(m));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("remote_funding_key differs")), "{}", verdict(&o));
    }

    /// A device with no record of validated commitments (a store from before
    /// they were kept, or a lost store) signs none of our commitments for
    /// broadcast until it validates one; and one only ever validated as
    /// something else (the peer's commitment) does not count.
    #[test]
    fn no_validated_record_signs_no_commitment() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        let c0 = local_commitment(&s, 0, 600_000, 399_000, 1_000);
        // Signing the peer's commitment records no commitment of ours.
        assert!(matches!(sign_remote(&mut s, 0, 399_000, 600_000, 1_000), Outcome::Reply(_)));
        let o = s.handle(&req(sign_commitment_msg(&s, &c0, 0)));
        println!("SIGN_COMMITMENT_TX #0, nothing of ours validated: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("unrevoked validated commitments: []")),
                "{}", verdict(&o));
        // A validation refused for a bad peer signature records nothing.
        let mut bad = funding_sig(&s, &c0, &PEER_FUNDING_SECRET);
        bad[3] ^= 1;
        assert!(matches!(s.handle(&req(validate_msg(&c0, 0, &bad))), Outcome::Reject(_)));
        assert!(st(&s).validated.is_empty());
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &c0, 0))), Outcome::Reject(_)));
        // Validated: it signs; a re-sent validation adds nothing.
        assert!(matches!(validate(&mut s, 0, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(validate(&mut s, 0, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        assert_eq!(st(&s).validated.len(), 1);
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &c0, 0))), Outcome::Reply(_)));
        // Permissive mode (the kill-switch) signs as asked.
        s.set_policy(Policy::Permissive);
        let c5 = local_commitment(&s, 5, 1, 999_000, 999);
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &c5, 5))), Outcome::Reply(_)));
    }

    /// The record survives the store's round trip and setup_channel's
    /// re-send, keeps only unrevoked entries, and is bounded.
    #[test]
    fn validated_record_persists_and_is_bounded() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        for n in 0..3 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        assert_eq!(t.import_channels(&blob), Ok(1));
        assert_eq!(st(&t).validated, st(&s).validated);
        let c2 = local_commitment(&t, 2, 600_000, 399_000, 1_000);
        assert!(matches!(t.handle(&req(sign_commitment_msg(&t, &c2, 2))), Outcome::Reply(_)));
        // channeld's setup_channel at start keeps it.
        track(&mut t, true, &[]);
        assert_eq!(st(&t).validated.iter().map(|v| v.0).collect::<Vec<_>>(), vec![1, 2]);
        // More than MAX_VALIDATED unrevoked: the oldest go.
        for n in 3..(3 + policy::MAX_VALIDATED as u64 + 2) {
            assert!(matches!(validate(&mut t, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert_eq!(st(&t).validated.len(), policy::MAX_VALIDATED);
        assert_eq!(st(&t).validated[0].0, 5);
    }

    // ---- R2b H2: a payment needs an approved hash and must fit the limit ----

    fn htlc(side: u8, amount_msat: u64, k: u8) -> Htlc {
        Htlc { side, amount_msat, payment_hash: [k; 32], cltv_expiry: 500 }
    }

    fn put_htlcs(w: &mut Writer, htlcs: &[Htlc]) {
        w.u16(htlcs.len() as u16);
        for h in htlcs {
            w.u8(h.side);
            w.u64(h.amount_msat);
            w.bytes(&h.payment_hash);
            w.u32(h.cltv_expiry);
        }
    }

    /// A commitment of ours (`local`) at number n, or the peer's, carrying
    /// `htlcs`: to_local of the commitment's holder, to_remote, each HTLC,
    /// the fee, and on a channel with anchors the two of them, 330 each.
    fn commitment_with(s: &Signer, local: bool, n: u64, to_local: u64, to_remote: u64,
                       fee: u64, htlcs: &[Htlc]) -> Vec<u8> {
        let st0 = st(s).clone();
        let (side, pt) = if local { (Side::Local, our_point(s, n)) } else { (Side::Remote, point(s, 9)) };
        let local_spk = policy::expected_htlc_tx_to_local(s.kernel(), &PEER, DBID, &st0, side, &pt).unwrap();
        let payment = if local { point(s, 2) } else { s.kernel().channel_basepoints(&PEER, DBID)[1] };
        let mut remote_spk = s.kernel().p2wpkh_scriptpubkey(&payment);
        let (lt, sq) = obscured(s, n);
        let mut outs = Vec::new();
        if st0.has_anchors() {
            remote_spk = policy::p2wsh_spk(&policy::to_remote_anchored_wscript(&payment, 1));
            let ours = s.kernel().pubkey_of(&s.kernel().channel_secrets(&PEER, DBID).funding);
            for key in [ours, st0.remote_funding] {
                outs.push((policy::p2wsh_spk(&policy::anchor_wscript(&key)), 330));
            }
        }
        if to_local > 0 {
            outs.push((local_spk, to_local));
        }
        if to_remote > 0 {
            outs.push((remote_spk, to_remote));
        }
        for h in htlcs {
            let spk = policy::htlc_output_script(s.kernel(), &PEER, DBID, &st0, side, &pt, h).unwrap();
            outs.push((spk, h.amount_msat / 1000));
        }
        outs.push((Vec::new(), fee));
        elements_tx(FUNDING_TXID, lt, sq, &outs)
    }

    /// VALIDATE_COMMITMENT_TX for our commitment n carrying `htlcs`.
    fn validate_with(s: &mut Signer, n: u64, to_local: u64, to_remote: u64, fee: u64,
                     htlcs: &[Htlc]) -> Outcome {
        let tx = commitment_with(s, true, n, to_local, to_remote, fee, htlcs);
        let sig = funding_sig(s, &tx, &PEER_FUNDING_SECRET);
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_VALIDATE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        put_htlcs(&mut w, htlcs);
        w.u64(n);
        w.u32(7500);
        w.bytes(&sig);
        w.u8(SIGHASH_ALL as u8);
        w.u16(0);
        s.handle(&req(w.into_vec()))
    }

    /// SIGN_REMOTE_COMMITMENT_TX for the peer's commitment n carrying `htlcs`.
    fn sign_remote_with(s: &mut Signer, n: u64, to_local: u64, to_remote: u64, fee: u64,
                        htlcs: &[Htlc]) -> Outcome {
        let tx = commitment_with(s, false, n, to_local, to_remote, fee, htlcs);
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_SIGN_REMOTE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(s, 5));
        w.bytes(&point(s, 9));
        w.bool(true);
        w.u64(n);
        put_htlcs(&mut w, htlcs);
        w.u32(7500);
        s.handle(&req(w.into_vec()))
    }

    fn approved(o: Outcome) -> bool {
        match o {
            Outcome::Reply(r) => {
                assert_eq!(r.len(), 3);
                r[2] == 1
            }
            o => panic!("preapprove answered {}", verdict(&o)),
        }
    }

    fn preapprove_keysend(s: &mut Signer, k: u8, amount_msat: u64, check: bool) -> bool {
        keysend_request(s, k, amount_msat, check.then_some(true))
    }

    fn keysend_request(s: &mut Signer, k: u8, amount_msat: u64, check_only: Option<bool>) -> bool {
        let mut w = Writer::new(if check_only.is_some() {
            msg::HSMD_PREAPPROVE_KEYSEND_CHECK
        } else {
            msg::HSMD_PREAPPROVE_KEYSEND
        });
        w.bytes(&point(s, 7)); // destination
        w.bytes(&[k; 32]);
        w.u64(amount_msat);
        if let Some(check) = check_only {
            w.bool(check);
        }
        let mut r = req(w.into_vec());
        r.is_main = true;
        let reply = s.handle(&r);
        assert!(matches!(&reply, Outcome::Reply(r)
            if r.starts_with(&msg::HSMD_PREAPPROVE_KEYSEND_REPLY.to_be_bytes())));
        approved(reply)
    }

    fn preapprove_invoice(s: &mut Signer, inv: &str, check: bool) -> bool {
        let mut w = Writer::new(if check { msg::HSMD_PREAPPROVE_INVOICE_CHECK } else { msg::HSMD_PREAPPROVE_INVOICE });
        w.bytes(inv.as_bytes());
        w.u8(0);
        if check {
            w.bool(true);
        }
        let mut r = req(w.into_vec());
        r.is_main = true;
        approved(s.handle(&r))
    }

    fn spent(s: &Signer) -> u64 {
        let asset = st(s).pay.asset.expect("asset known");
        s.store.ledger.spent_msat(&asset, s.now, s.limits.period_secs)
    }

    /// A signer at t = 1000 with a limit of `atoms` per day, tracking a channel
    /// whose commitments 0 have been validated and signed.
    fn paying_signer(outbound: bool, atoms: u64, ours: u64, theirs: u64) -> Signer {
        let mut s = signer(Policy::Enforce);
        s.set_now(1_000);
        let mut l = payments::Limits::default();
        l.default = payments::DefaultLimit::Atoms(atoms);
        s.set_limits(l);
        track(&mut s, outbound, &[]);
        assert!(matches!(validate(&mut s, 0, ours, theirs, 1_000), Outcome::Reply(_)));
        assert!(matches!(sign_remote(&mut s, 0, theirs, ours, 1_000), Outcome::Reply(_)));
        s
    }

    #[test]
    fn r2b_h2_offered_htlc_needs_an_approved_payment() {
        let mut s = paying_signer(true, 300_000, 600_000, 399_000);
        let a = htlc(0, 100_000_000, 0xA1);
        // Offered without approval: refused, on either commitment.
        let o = sign_remote_with(&mut s, 1, 399_000, 500_000, 1_000, &[a]);
        println!("H2 SIGN_REMOTE_COMMITMENT_TX adding an unapproved HTLC: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("adds an HTLC we offer (100000000 msat, \
            payment hash a1a1") && r.contains("not approved")), "{}", verdict(&o));
        let o = validate_with(&mut s, 1, 500_000, 399_000, 1_000, &[a]);
        println!("H2 VALIDATE_COMMITMENT_TX adding an unapproved HTLC: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("not approved")), "{}", verdict(&o));
        assert_eq!(st(&s).validated_through, Some(0));
        // Approved: signed, and charged once though both commitments carry it.
        assert!(preapprove_keysend(&mut s, 0xA1, 100_000_000, false));
        let o = sign_remote_with(&mut s, 1, 399_000, 500_000, 1_000, &[a]);
        println!("H2 the same HTLC once approved: {}", verdict(&o));
        assert!(matches!(o, Outcome::Reply(_)));
        assert_eq!(spent(&s), 100_000_000);
        assert!(matches!(validate_with(&mut s, 1, 500_000, 399_000, 1_000, &[a]), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        // Fulfilled: gone from both, the peer has it; nothing more is charged.
        assert!(matches!(validate_with(&mut s, 2, 500_000, 499_000, 1_000, &[]), Outcome::Reply(_)));
        assert!(matches!(sign_remote_with(&mut s, 2, 499_000, 500_000, 1_000, &[]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 100_000_000);
        // An HTLC the peer offers us needs no approval.
        let theirs = htlc(1, 50_000_000, 0xB2);
        assert!(matches!(sign_remote_with(&mut s, 3, 449_000, 500_000, 1_000, &[theirs]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 100_000_000);
        // A check-only approval records nothing.
        assert!(preapprove_keysend(&mut s, 0xC3, 1_000_000, true));
        let c = htlc(0, 1_000_000, 0xC3);
        assert!(matches!(sign_remote_with(&mut s, 4, 449_000, 499_000, 1_000, &[theirs, c]), Outcome::Reject(_)));
        // Permissive mode (the kill-switch) signs it.
        s.set_policy(Policy::Permissive);
        assert!(matches!(sign_remote_with(&mut s, 4, 449_000, 499_000, 1_000, &[theirs, c]), Outcome::Reply(_)));
    }

    #[test]
    fn pinned_local_htlc_cannot_exempt_a_remote_reoffer() {
        // The peer pays the fee. Our entire allowance is one 10-atom HTLC.
        let mut s = paying_signer(false, 10, 300_000, 699_000);
        let o = htlc(0, 10_000, 0xA1);
        // 5,000 msat to the recipient plus the 5,000 msat routing allowance.
        assert!(preapprove_keysend(&mut s, 0xA1, 5_000, false));
        assert!(matches!(sign_remote_with(&mut s, 1, 699_000, 299_990, 1_000, &[o]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 10_000);
        assert!(matches!(validate_with(&mut s, 1, 299_990, 699_000, 1_000, &[o]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 10_000);
        assert!(matches!(sign_remote_with(&mut s, 2, 699_010, 299_990, 1_000, &[]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 10_000);

        // A v20 snapshot cannot prove the pinned local offer is still owed a mirror.
        let v20 = policy::encode_channel_store_v20(&s.store);
        let (back, _, _) = policy::decode_channel_store(&v20).unwrap();
        let pay = &back[0].1.pay;
        assert_eq!(pay.local.as_ref().unwrap().offered.len(), 1);
        assert!(pay.remote.as_ref().unwrap().offered.is_empty());
        assert!(pay.credit_for_remote.is_empty());

        // Only the peer's commitment advances. The original approval still
        // exists, but the next identical offer needs another 10,000 msat.
        let before = s.export_channels();
        // Reloading v21 must not recreate credit from the pinned snapshot.
        let mut restarted = signer(Policy::Enforce);
        restarted.set_now(s.now);
        restarted.set_limits(s.limits.clone());
        assert_eq!(restarted.import_channels(&before), Ok(1));
        assert_eq!(st(&restarted).pay, st(&s).pay);
        let mut s = restarted;
        let r = sign_remote_with(&mut s, 3, 699_010, 299_980, 1_000, &[o]);
        assert!(matches!(&r, Outcome::Reject(reason) if reason.contains("paying 10000 more msat of asset")
            && reason.contains("would pass its limit of 10000 msat")), "{}", verdict(&r));
        assert_eq!(s.export_channels(), before);

        // The honest local settlement still succeeds at the limit.
        assert!(matches!(validate_with(&mut s, 2, 299_990, 699_010, 1_000, &[]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 10_000);
    }

    #[test]
    fn v20_unmatched_offers_mirror_once_after_upgrade() {
        let mut s = paying_signer(false, 30, 300_000, 699_000);
        let x = htlc(0, 10_000, 0xA1);
        let y = htlc(0, 10_000, 0xB2);
        for k in [0xA1, 0xB2] {
            assert!(preapprove_keysend(&mut s, k, 10_000, false));
        }
        // Two copies of x on the peer's side. Our side mirrors one and
        // adds y under a different hash, exhausting the allowance.
        let r = sign_remote_with(&mut s, 1, 699_000, 299_980, 1_000, &[x, x]);
        assert!(matches!(r, Outcome::Reply(_)), "{}", verdict(&r));
        assert_eq!(spent(&s), 20_000);
        let r = validate_with(&mut s, 1, 299_980, 699_000, 1_000, &[y, x]);
        assert!(matches!(r, Outcome::Reply(_)), "{}", verdict(&r));
        assert_eq!(spent(&s), 30_000);

        let mut v20 = policy::encode_channel_store_v20(&s.store);
        v20.extend_from_slice(&s.chstore_mac(&v20));
        let mut t = signer(Policy::Enforce);
        t.set_now(s.now);
        t.set_limits(s.limits.clone());
        assert_eq!(t.import_channels(&v20), Ok(1));
        // Only the missing local copy of x can be inferred. The peer
        // already has a commitment, so y may have settled there.
        let mut expected = st(&s).pay.clone();
        expected.credit_for_remote.clear();
        assert_eq!(st(&t).pay, expected);
        let v21 = t.export_channels();
        assert_eq!(v21[4], 21);
        let mut u = signer(Policy::Enforce);
        u.set_now(s.now);
        u.set_limits(s.limits.clone());
        assert_eq!(u.import_channels(&v21), Ok(1));
        assert_eq!(st(&u).pay, expected);

        // We can mirror x at the limit. The peer's addition of y is charged.
        let r = validate_with(&mut u, 2, 299_970, 699_000, 1_000, &[x, x, y]);
        assert!(matches!(r, Outcome::Reply(_)), "{}", verdict(&r));
        let r = sign_remote_with(&mut u, 2, 699_000, 299_970, 1_000, &[x, x, y]);
        assert!(matches!(&r, Outcome::Reject(reason) if reason.contains("paying 10000 more msat of asset")
            && reason.contains("would pass its limit of 30000 msat")), "{}", verdict(&r));
        assert_eq!(spent(&u), 30_000);
        assert!(st(&u).pay.credit_for_local.is_empty());
        assert!(st(&u).pay.credit_for_remote.is_empty());
    }

    #[test]
    fn r2b_h2_payment_over_the_limit_is_refused() {
        // A limit of 300,000 atoms a day; 100,000 paid.
        let mut s = paying_signer(true, 300_000, 600_000, 399_000);
        assert!(preapprove_keysend(&mut s, 0xA1, 100_000_000, false));
        let a = htlc(0, 100_000_000, 0xA1);
        assert!(matches!(sign_remote_with(&mut s, 1, 399_000, 500_000, 1_000, &[a]), Outcome::Reply(_)));
        // 250,000 more does not fit in the 200,000 left: declined, and so
        // never approved.
        assert!(!preapprove_keysend(&mut s, 0xB2, 250_000_000, true));
        assert!(!preapprove_keysend(&mut s, 0xB2, 250_000_000, false));
        println!("H2 PREAPPROVE_KEYSEND of 250000 atoms with 200000 left: declined");
        let b = htlc(0, 250_000_000, 0xB2);
        let o = sign_remote_with(&mut s, 2, 399_000, 250_000, 1_000, &[a, b]);
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("not approved")), "{}", verdict(&o));
        // 150,000 is approved; an HTLC of 210,000 under that hash is over.
        assert!(preapprove_keysend(&mut s, 0xC3, 150_000_000, false));
        let big = htlc(0, 210_000_000, 0xC3);
        let o = sign_remote_with(&mut s, 2, 399_000, 290_000, 1_000, &[a, big]);
        println!("H2 an approved hash's HTLC of 210000 atoms with 200000 left: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("paying 210000000 more msat of asset") &&
            r.contains("would pass its limit of 300000000 msat per 86400 s (100000000 msat already spent)")),
            "{}", verdict(&o));
        let c = htlc(0, 150_000_000, 0xC3);
        assert!(matches!(sign_remote_with(&mut s, 2, 399_000, 350_000, 1_000, &[a, c]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 250_000_000);
        // A restarted device (its store exported and imported) remembers the
        // approvals and the spending.
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        t.set_now(2_000);
        t.set_limits(s.limits.clone());
        assert_eq!(t.import_channels(&blob), Ok(1));
        assert_eq!(spent(&t), 250_000_000);
        assert!(!preapprove_keysend(&mut t, 0xD4, 50_000_000, true));
        // A day after the charges, the allowance is back.
        t.set_now(1_000 + payments::DEFAULT_PERIOD_SECS);
        assert_eq!(spent(&t), 0);
        assert!(preapprove_keysend(&mut t, 0xD4, 250_000_000, true));
    }

    #[test]
    fn keysend_checks_the_actual_asset_at_commitment() {
        let first = AssetKey::Asset([0x55; 32]);
        let second = AssetKey::Asset([0x66; 32]);
        // The commitment fixture spends the first channel. Run it once as
        // GOLD and once as SILV, with the same limits and payment hash.
        for (gold, silv) in [(first, second), (second, first)] {
            let mut s = paying_signer(false, 0, 600_000, 399_000);
            assert_eq!(st(&s).pay.asset, Some(first));
            let mut other = st(&s).clone();
            other.pay.asset = Some(second);
            s.store.insert(PEER, DBID + 1, other);
            s.limits.per_asset.insert(gold, Some(500));
            s.limits.per_asset.insert(silv, Some(10));

            s.take_channels_dirty();
            assert!(preapprove_keysend(&mut s, 0xA1, 200_000, true));
            assert!(preapprove_keysend(&mut s, 0xA1, 495_000, true));
            assert!(!preapprove_keysend(&mut s, 0xB2, 501_000, false));
            // Even the larger allowance cannot cover 496 atoms plus 5 for fees.
            for check in [None, Some(true), Some(false)] {
                assert!(!keysend_request(&mut s, 0xB2, 496_000, check));
            }
            assert!(!s.take_channels_dirty());
            assert!(s.store.ledger.approvals.is_empty());
            let check_only = if first == gold { None } else { Some(false) };
            assert!(keysend_request(&mut s, 0xA1, 200_000, check_only));
            assert!(s.store.ledger.spends.is_empty());

            let a = htlc(0, 200_000, 0xA1);
            let remote = sign_remote_with(&mut s, 1, 399_000, 599_800, 1_000, &[a]);
            let local = validate_with(&mut s, 1, 599_800, 399_000, 1_000, &[a]);
            if first == silv {
                for o in [remote, local] {
                    assert!(refusal(&o).contains("would pass its limit of 10000 msat"), "{}", verdict(&o));
                }
                assert!(s.store.ledger.spends.is_empty());
                continue;
            }
            assert!(matches!(remote, Outcome::Reply(_)), "{}", verdict(&remote));
            assert!(matches!(local, Outcome::Reply(_)), "{}", verdict(&local));
            assert_eq!(spent(&s), 200_000);
            assert_eq!(s.store.ledger.spent_msat(&silv, s.now, s.limits.period_secs), 0);
            // A new HTLC under the same hash still has to fit the 300 left.
            assert!(!preapprove_keysend(&mut s, 0xC3, 301_000, false));
            let b = htlc(0, 301_000, 0xA1);
            let o = sign_remote_with(&mut s, 2, 399_000, 599_499, 1_000, &[a, b]);
            assert!(refusal(&o).contains("would pass its limit of 500000 msat"), "{}", verdict(&o));
            assert_eq!(spent(&s), 200_000);
        }
    }

    #[test]
    fn r2b_h2_invoice_approval() {
        // 300m: 30,000,000 atoms of an asset, over the default limit of 10,000,000.
        let gold = "d024f89a8119d84ecf31fcabc87bc94e2b7d7966bc47dfb76b6237e75f2defdb";
        let inv = &payments::testvec::invoice("lnsqrt300m", &[0x5a; 32], &[gold]);
        let hash = payments::decode_bolt11(inv).unwrap().hash;
        let mut s = signer(Policy::Enforce);
        assert!(!preapprove_invoice(&mut s, inv, false));
        assert!(!s.store.ledger.is_approved(&hash, 0, payments::DEFAULT_PERIOD_SECS));
        let mut l = payments::Limits::default();
        l.default = payments::DefaultLimit::Atoms(31_000_000);
        s.set_limits(l);
        assert!(preapprove_invoice(&mut s, inv, true));
        assert!(!s.store.ledger.is_approved(&hash, 0, payments::DEFAULT_PERIOD_SECS));
        assert!(preapprove_invoice(&mut s, inv, false));
        assert!(s.store.ledger.is_approved(&hash, 0, payments::DEFAULT_PERIOD_SECS));
        // A malformed invoice is declined, not answered with an error.
        assert!(!preapprove_invoice(&mut s, &inv[..inv.len() - 1], false));
        assert!(!preapprove_invoice(&mut s, "lnsqrt", false));
        // So is a Sequentia invoice that names no asset.
        let bare = &payments::testvec::invoice("lnsqrt1m", &[0x5b; 32], &[]);
        assert!(!preapprove_invoice(&mut s, bare, false));
        // The node's own invoice, with its `a` field, is approved.
        assert!(preapprove_invoice(&mut s, payments::testvec::REAL_SEQ_INVOICE, true));
    }

    #[test]
    fn invoice_approval_charges_the_asset_it_names() {
        // A channel in the commitments' asset, 100,000 of whose 300,000 atoms
        // a day are spent; another asset with a limit of 50,000 and nothing
        // spent.
        let mut s = paying_signer(true, 300_000, 600_000, 399_000);
        let chan = st(&s).pay.asset.expect("asset known");
        let other = "a3e9000000000000000000000000000000000000000000000000000000000001";
        let mut l = s.limits.clone();
        l.per_asset.insert(AssetKey::parse(other).unwrap(), Some(50_000));
        s.set_limits(l);
        assert!(preapprove_keysend(&mut s, 0xA1, 100_000_000, false));
        let a = htlc(0, 100_000_000, 0xA1);
        assert!(matches!(sign_remote_with(&mut s, 1, 399_000, 500_000, 1_000, &[a]), Outcome::Reply(_)));
        let inv = |amt: &str, k: u8, asset: &str| payments::testvec::invoice(&format!("lnsqrt{amt}"), &[k; 32], &[asset]);
        // 150,000 atoms (1500u) in the channel's asset: within its 200,000 left.
        assert!(preapprove_invoice(&mut s, &inv("1500u", 0xB1, &chan.display()), true));
        // 250,000 in it: over, and the refusal names the asset.
        assert!(!preapprove_invoice(&mut s, &inv("2500u", 0xB2, &chan.display()), false));
        // 40,000 (400u) in the other asset: within its own 50,000, though no
        // channel holds it.
        assert!(preapprove_invoice(&mut s, &inv("400u", 0xB3, other), false));
        // 60,000 in the other asset: over its limit of 50,000, though the
        // channel's asset has 200,000 left.
        assert!(!preapprove_invoice(&mut s, &inv("600u", 0xB4, other), false));
        // Only the channel's asset is available for keysend.
        assert!(!preapprove_keysend(&mut s, 0xB5, 250_000_000, true));
        assert!(preapprove_keysend(&mut s, 0xB6, 150_000_000, true));
        // Approving charges nothing; the commitment charges the channel asset.
        assert_eq!(spent(&s), 100_000_000);
        let reason = s.payment_fits(Some(250_000_000), Some(&chan)).unwrap_err();
        println!("PREAPPROVE_INVOICE of 250000 atoms of the channel asset: {reason}");
        assert!(reason.contains(&format!("of asset {}", chan.display())) && reason.contains("the 200000000 msat left"));
        let reason = s.payment_fits(Some(60_000_000), Some(&AssetKey::parse(other).unwrap())).unwrap_err();
        println!("PREAPPROVE_INVOICE of 60000 atoms of the other asset: {reason}");
        assert!(reason.contains(other) && reason.contains("the 50000000 msat left"));
    }

    /// VALIDATE_COMMITMENT_TX for our commitment n listing `listed` (every
    /// HTLC it carries) but with outputs only for `outputs`: the rest are
    /// trimmed, their value in the fee.
    fn validate_trimmed(s: &mut Signer, n: u64, to_local: u64, to_remote: u64, fee: u64,
                        outputs: &[Htlc], listed: &[Htlc]) -> Outcome {
        let tx = commitment_with(s, true, n, to_local, to_remote, fee, outputs);
        let sig = funding_sig(s, &tx, &PEER_FUNDING_SECRET);
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_VALIDATE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        put_htlcs(&mut w, listed);
        w.u64(n);
        w.u32(7500);
        w.bytes(&sig);
        w.u8(SIGHASH_ALL as u8);
        s.handle(&req(w.into_vec()))
    }

    /// SIGN_REMOTE_COMMITMENT_TX, the same way.
    fn sign_remote_trimmed(s: &mut Signer, n: u64, to_local: u64, to_remote: u64, fee: u64,
                           outputs: &[Htlc], listed: &[Htlc]) -> Outcome {
        let tx = commitment_with(s, false, n, to_local, to_remote, fee, outputs);
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_SIGN_REMOTE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(s, 5));
        w.bytes(&point(s, 9));
        w.bool(true);
        w.u64(n);
        put_htlcs(&mut w, listed);
        w.u32(7500);
        s.handle(&req(w.into_vec()))
    }

    /// Every commitment is held to the balance the device tracks: value
    /// leaves this side only through an HTLC it offered, listed (trimmed or
    /// not) and settled; any other drop is refused, never charged.
    #[test]
    fn commitment_is_held_to_the_tracked_balance() {
        // We did not open. A commitment taking 5,000 atoms from our to_local
        // into the fee, with nothing listed: refused.
        let mut s = paying_signer(false, 10_000, 300_000, 699_000);
        let o = validate_with(&mut s, 1, 295_000, 699_000, 6_000, &[]);
        println!("fundee, 5000 atoms gone with no HTLC: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r == "VALIDATE_COMMITMENT_TX refused: it leaves \
            this wallet 295000 atoms of the channel, 4998 fewer than it tracks: 300000 by commitment \
            0, less 0 of HTLCs it offered and this commitment settles; no payment it approved \
            accounts for the difference"), "{}", verdict(&o));
        let o = sign_remote_with(&mut s, 1, 699_000, 295_000, 6_000, &[]);
        assert!(matches!(&o, Outcome::Reject(r) if r.starts_with("SIGN_REMOTE_COMMITMENT_TX refused: it leaves \
            this wallet 295000 atoms")), "{}", verdict(&o));
        assert_eq!(spent(&s), 0);
        // The same commitment listing the trimmed HTLC that moved them: its
        // payment must be approved, and is then charged as a payment.
        let t = htlc(0, 5_000_000, 0xA1);
        let o = validate_trimmed(&mut s, 1, 295_000, 699_000, 6_000, &[], &[t]);
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("not approved")), "{}", verdict(&o));
        assert!(preapprove_keysend(&mut s, 0xA1, 5_000_000, false));
        let o = validate_trimmed(&mut s, 1, 295_000, 699_000, 6_000, &[], &[t]);
        assert!(matches!(o, Outcome::Reply(_)), "{}", verdict(&o));
        assert!(matches!(sign_remote_trimmed(&mut s, 1, 699_000, 295_000, 6_000, &[], &[t]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 5_000_000);
        // Fulfilled: the peer is credited with it, the fee drops back.
        assert!(matches!(validate(&mut s, 2, 295_000, 704_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(sign_remote(&mut s, 2, 704_000, 295_000, 1_000), Outcome::Reply(_)));
        assert_eq!(spent(&s), 5_000_000);

        // We opened: the fee is ours, so a feerate rise moves nothing.
        let mut s = paying_signer(true, 10_000, 600_000, 399_000);
        assert!(matches!(validate_with(&mut s, 1, 598_000, 399_000, 3_000, &[]), Outcome::Reply(_)));
        // A trimmed HTLC the peer offers us: its value is in the fee, and
        // listed it is not counted as ours; failed, the fee drops back.
        let r = htlc(1, 5_000_000, 0xB2);
        assert!(matches!(validate_trimmed(&mut s, 2, 598_000, 394_000, 8_000, &[], &[r]), Outcome::Reply(_)));
        assert!(matches!(validate_with(&mut s, 3, 598_000, 399_000, 3_000, &[]), Outcome::Reply(_)));
        // A trimmed HTLC we offer, fulfilled: the peer credited with it.
        assert!(preapprove_keysend(&mut s, 0xA3, 5_000_000, false));
        let t = htlc(0, 5_000_000, 0xA3);
        assert!(matches!(validate_trimmed(&mut s, 4, 593_000, 399_000, 8_000, &[], &[t]), Outcome::Reply(_)));
        assert!(matches!(validate_with(&mut s, 5, 593_000, 404_000, 3_000, &[]), Outcome::Reply(_)));
        assert_eq!(spent(&s), 5_000_000);
        // A commitment moving 90,000 atoms of ours to the peer with no HTLC:
        // refused, whatever the limit would allow.
        let o = validate_with(&mut s, 6, 503_000, 494_000, 3_000, &[]);
        println!("opener, 90000 atoms moved to the peer with no HTLC: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("it leaves this wallet 506000 atoms \
            of the channel, 89998 fewer than it tracks: 596000 by commitment 5")), "{}", verdict(&o));
        // In permissive mode the shortfall is signed and charged.
        s.policy = Policy::Permissive;
        assert!(matches!(validate_with(&mut s, 6, 503_000, 494_000, 3_000, &[]), Outcome::Reply(_)));
    }

    /// Every output of a commitment or a close is in the channel's one
    /// asset, and the funding input issues none.
    #[test]
    fn commitment_and_close_pay_in_the_channel_asset_only() {
        let mut s = paying_signer(false, 10_000_000, 300_000, 699_000);
        let ours = s.wallet_sweep_script(4, false);
        let honest = close(FUNDING_TXID, &[(ours.clone(), 300_000), (peer_script(), 698_500), (Vec::new(), 1_500)]);
        // Our output in another asset (bytes 0x77..), the rest unchanged.
        let mut other = honest.clone();
        let at = 4 + 1 + 1 + 32 + 4 + 1 + 4 + 1 + 1;
        assert_eq!(&other[at..at + 32], &[0x55; 32]);
        other[at..at + 32].copy_from_slice(&[0x77; 32]);
        let err = sign_close(&mut s, &other).unwrap_err();
        println!("close paying this wallet in another asset: {err}");
        assert!(err.contains("the close pays in two assets: output 1 is in 5555"), "{err}");
        // An issuance on the funding input.
        let mut issuing = honest[..4 + 1 + 1 + 32].to_vec();
        issuing.extend_from_slice(&(0u32 | 0x8000_0000).to_le_bytes());
        issuing.push(0x00);
        issuing.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        issuing.extend_from_slice(&[0u8; 64]);
        issuing.push(0x01);
        issuing.extend_from_slice(&300_000u64.to_be_bytes());
        issuing.push(0x00);
        issuing.push(0x08);
        issuing.extend_from_slice(&honest[4 + 1 + 1 + 32 + 4 + 1 + 4..]);
        let err = sign_close(&mut s, &issuing).unwrap_err();
        println!("close issuing an asset on its funding input: {err}");
        assert!(err.contains("the close issues an asset on its funding input"), "{err}");
        assert_eq!(sign_close(&mut s, &honest), Ok(()));
        // A commitment output in another asset.
        let tx = local_commitment(&s, 1, 300_000, 699_000, 1_000);
        let mut bad = tx.clone();
        let pos = bad.windows(32).rposition(|w| w == [0x55; 32]).unwrap();
        bad[pos..pos + 32].copy_from_slice(&[0x77; 32]);
        let sig = funding_sig(&s, &bad, &PEER_FUNDING_SECRET);
        let o = s.handle(&req(validate_msg(&bad, 1, &sig)));
        println!("commitment with an output in another asset: {}", verdict(&o));
        assert!(matches!(&o, Outcome::Reject(r) if r.contains("the commitment pays in two assets")), "{}", verdict(&o));
    }

    /// A channel the device tracked before it kept payment records: the first
    /// commitment it sees is the baseline, whatever it carries; the next one
    /// may add nothing unapproved.
    #[test]
    fn r2b_h2_first_commitment_seen_is_the_baseline() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        let a = htlc(0, 100_000_000, 0xA1);
        assert!(matches!(sign_remote_with(&mut s, 5, 399_000, 500_000, 1_000, &[a]), Outcome::Reply(_)));
        let b = htlc(0, 10_000_000, 0xB2);
        assert!(matches!(sign_remote_with(&mut s, 6, 399_000, 490_000, 1_000, &[a, b]), Outcome::Reject(_)));
    }

    // ---- R2b L2: a close to the local upfront shutdown script ----

    /// setup_channel naming a local upfront shutdown script (`fundchannel
    /// close_to=...`) and, when lightningd recognised it as its wallet's,
    /// that script's wallet index.
    fn setup_msg_local(s: &Signer, local_shutdown: &[u8], index: Option<u32>) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
        w.bool(true);
        w.u64(FUNDING);
        w.u64(0);
        w.bytes(&FUNDING_TXID);
        w.u16(0);
        w.u16(144);
        w.u16(local_shutdown.len() as u16);
        w.bytes(local_shutdown);
        match index {
            Some(i) => {
                w.bool(true);
                w.u32(i);
            }
            None => w.bool(false),
        }
        for k in 1..=5u8 {
            w.bytes(&point(s, k));
        }
        w.u16(144);
        w.u16(0);
        w.u16(2);
        w.bytes(&[0x10, 0x00]);
        w.into_vec()
    }

    /// A signer tracking a channel we opened with `close_to`, whose
    /// commitment 0 gives us 600,000 and the 1,000 fee.
    fn close_to_signer(close_to: &[u8], index: Option<u32>) -> Signer {
        let mut s = signer(Policy::Enforce);
        assert!(matches!(s.handle(&req(setup_msg_local(&s, close_to, index))), Outcome::Reply(_)));
        assert!(matches!(validate(&mut s, 0, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        s
    }

    /// R2b L2: a close of our share to the channel's close_to script was
    /// refused. It is signed when the script is this device's wallet address
    /// at the index setup_channel named (here 6000, past the range the
    /// device scans for its own scripts; P2WPKH, wrapped P2WPKH and P2TR),
    /// and still refused when the device cannot derive it: setup_channel
    /// comes from the host, so such a script could be the host's.
    #[test]
    fn r2b_close_to_upfront_script() {
        let peer = peer_script();
        let k = |s: &Signer| s.kernel().p2wpkh_scriptpubkey(&s.kernel().bip86_child_pubkey(6000));
        let probe = signer(Policy::Enforce);
        let wpkh = k(&probe);
        let wrapped = {
            let mut v = vec![0xa9, 0x14];
            v.extend_from_slice(&kernel::hash160(&wpkh));
            v.push(0x87);
            v
        };
        let tr = probe.kernel().bip86_p2tr_scriptpubkey(6000);
        assert!(!probe.own_sweep_script_set().contains(&wpkh));
        for script in [wpkh.clone(), wrapped, tr] {
            let mut s = close_to_signer(&script, Some(6000));
            assert_eq!(st(&s).local_shutdown_wallet_index, Some(6000));
            let c = close(FUNDING_TXID, &[(script.clone(), 600_500), (peer.clone(), 399_000), (Vec::new(), 500)]);
            let o = sign_close(&mut s, &c);
            println!("L2 close of our share to our close_to wallet address {}: {:?}", hexbytes(&script), o);
            assert_eq!(o, Ok(()));
            // Still held to the balance.
            let short = close(FUNDING_TXID, &[(script.clone(), 500_500), (peer.clone(), 499_000), (Vec::new(), 500)]);
            assert!(sign_close(&mut s, &short).unwrap_err().contains("below its balance 601000"));
        }
        // The same address under another index is not recognised.
        let mut s = close_to_signer(&wpkh, Some(6001));
        let c = close(FUNDING_TXID, &[(wpkh.clone(), 600_500), (peer.clone(), 399_000), (Vec::new(), 500)]);
        let err = sign_close(&mut s, &c).unwrap_err();
        println!("L2 close to a close_to script under a wrong index: {err}");
        assert!(err.contains("0 outputs to us and 2 to the peer"), "{err}");
        // A script the device cannot derive (the review's case).
        let close_to: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xCC; 20]).collect();
        let mut s = close_to_signer(&close_to, None);
        assert_eq!(st(&s).local_shutdown_script, close_to);
        let c = close(FUNDING_TXID, &[(close_to.clone(), 600_500), (peer.clone(), 399_000), (Vec::new(), 500)]);
        let err = sign_close(&mut s, &c).unwrap_err();
        println!("L2 close to a close_to script the device cannot derive: {err}");
        assert!(err.contains("0 outputs to us and 2 to the peer"), "{err}");
        // setup_channel's re-send at channeld start keeps the recorded index.
        let mut s = close_to_signer(&wpkh, Some(6000));
        track(&mut s, true, &[]);
        assert_eq!((st(&s).local_shutdown_script.clone(), st(&s).local_shutdown_wallet_index),
                   (wpkh.clone(), Some(6000)));
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        assert_eq!(t.import_channels(&blob), Ok(1));
        assert_eq!(st(&t).local_shutdown_wallet_index, Some(6000));
    }

    // ---- R2b M3: a store without balances refuses closes ----

    /// The payload a version-2 device would have written for the same
    /// channels: each entry's fixed part and version-2 fields, no ledger.
    fn as_v2(s: &Signer) -> Vec<u8> {
        let v6 = policy::encode_channel_store(&s.store);
        let (entries, _, _) = policy::decode_channel_store(&v6).unwrap();
        let mut out = v6[..9].to_vec();
        out[4] = 2;
        let mut at = 9;
        for (_, st) in &entries {
            let opt = |v: Option<u64>| if v.is_some() { 9 } else { 1 };
            let len = policy::CHSTORE_ENTRY_LEN + 1 + opt(st.revoked_through) + opt(st.validated_through)
                + 2 + st.local_shutdown_script.len() + 2 + st.remote_shutdown_script.len();
            out.extend_from_slice(&v6[at..at + len]);
            at += len;
            // Skip the later versions' fields of this entry by re-encoding
            // (less the empty ledger and close record that close the store).
            let mut one = ChannelStore::new();
            one.insert(PEER, DBID, st.clone());
            at += policy::encode_channel_store(&one).len() - 9 - len - 4 - 2;
        }
        out
    }

    /// R2b M3: a channel imported from a version-2 store has no balance
    /// recorded. A close paying this wallet one atom, which a device on a
    /// current store refuses as below the balance, is refused too: no close
    /// is signed until the channel's next commitment gives the balance.
    #[test]
    fn r2b_v2_store_close_paying_one_atom_is_refused() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        for n in 0..2 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        let v2 = as_v2(&s);
        let mut s2 = signer(Policy::Enforce);
        let (entries, ledger, _) = policy::decode_channel_store(&v2).unwrap();
        assert_eq!(ledger, payments::Ledger::default());
        for ((node, dbid), stv) in entries {
            assert_eq!((stv.local_split, stv.remote_split), (None, None));
            assert_eq!(stv.revoked_through, Some(0));
            s2.store.insert(node, dbid, stv);
        }
        let ours = s.wallet_sweep_script(4, false);
        let theft = close(FUNDING_TXID, &[(ours.clone(), 1), (host_script(), FUNDING - 1_001), (Vec::new(), 1_000)]);
        let o3 = s.handle(&req(mutual_close_msg(&s, &theft)));
        let o2 = s2.handle(&req(mutual_close_msg(&s2, &theft)));
        println!("M3 one-atom close, device on a current store: {}", verdict(&o3));
        println!("M3 one-atom close, same channel imported from a v2 store: {}", verdict(&o2));
        assert!(matches!(&o3, Outcome::Reject(r) if r.contains("pays this wallet 1, below its balance 601000")),
                "{}", verdict(&o3));
        assert!(matches!(&o2, Outcome::Reject(r) if r.contains("predates validation")),
                "{}", verdict(&o2));
        // The honest close too; and no later commitment teaches the device
        // the balance: the channel predates validation, and the device never
        // takes its state on the host's word.
        let honest = close(FUNDING_TXID, &[(ours, 600_500), (peer_script(), 399_000), (Vec::new(), 500)]);
        assert!(matches!(s2.handle(&req(mutual_close_msg(&s2, &honest))), Outcome::Reject(_)));
        assert!(matches!(validate(&mut s2, 2, 600_000, 399_000, 1_000),
                         Outcome::Reject(r) if r.contains("predates validation")));
        assert!(matches!(s2.handle(&req(mutual_close_msg(&s2, &honest))), Outcome::Reject(_)));
        assert!(matches!(s2.handle(&req(mutual_close_msg(&s2, &theft))), Outcome::Reject(_)));
    }

    // ---- A store from a device that validated nothing ----

    /// The store a version-1 device would have written for `s`'s channels
    /// (each entry's fixed part only, no ledger), MAC'd for `s`'s seed.
    fn as_v1_blob(s: &Signer) -> Vec<u8> {
        let full = policy::encode_channel_store(&s.store);
        let n = u32::from_le_bytes(full[5..9].try_into().unwrap()) as usize;
        assert_eq!(n, 1);
        let mut payload = full[..9].to_vec();
        payload[4] = 1;
        payload.extend_from_slice(&full[9..9 + policy::CHSTORE_ENTRY_LEN]);
        let mac = s.chstore_mac(&payload);
        payload.extend_from_slice(&mac);
        payload
    }

    /// D39: a channel imported from a version-1 store is marked as predating
    /// validation, and the device signs no commitment step for it, however
    /// far the channel has moved: no commitment of the peer's, no
    /// validation of ours, no revocation (not even of commitment 0), no
    /// commitment of ours for broadcast and no close. It reports the
    /// channel. A channel set up afterwards is validated as any other.
    #[test]
    fn v1_store_channels_predate_validation() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &peer_script());
        for n in 0..3 {
            assert!(matches!(validate(&mut s, n, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        let blob = as_v1_blob(&s);

        let mut d = signer(Policy::Enforce);
        assert_eq!(d.import_channels(&blob), Ok(1));
        assert!(st(&d).predates_validation);
        let listed = d.predating_channels();
        assert_eq!(listed, vec![(PEER, DBID, FUNDING_TXID, 0, FUNDING)]);
        // channeld sends setup_channel again at every start: still marked.
        track(&mut d, false, &peer_script());
        assert!(st(&d).predates_validation);

        let why = |o: Outcome| match o {
            Outcome::Reject(r) => r,
            o => panic!("signed: {}", verdict(&o)),
        };
        let r = why(validate(&mut d, 3, 300_000, 699_000, 1_000));
        println!("VALIDATE on a v1-store channel: {r}");
        assert!(r.starts_with("VALIDATE_COMMITMENT_TX refused: channel 3 of peer 02020202 predates validation"), "{r}");
        let r = why(sign_remote(&mut d, 2, 699_000, 300_000, 1_000));
        assert!(r.starts_with("SIGN_REMOTE_COMMITMENT_TX refused: channel 3"), "{r}");
        for n in [0, 1] {
            let r = why(revoke(&mut d, n));
            assert!(r.starts_with("REVOKE_COMMITMENT_TX refused: channel 3"), "{r}");
        }
        let ours = d.wallet_sweep_script(4, false);
        let honest = close(FUNDING_TXID, &[(ours, 300_500), (peer_script(), 699_000), (Vec::new(), 500)]);
        let r = why(d.handle(&req(mutual_close_msg(&d, &honest))));
        assert!(r.starts_with("SIGN_MUTUAL_CLOSE_TX refused: channel 3"), "{r}");
        let r = why(d.handle(&req(sign_commitment_msg(&d, &honest, 2))));
        assert!(r.starts_with("SIGN_COMMITMENT_TX refused: channel 3"), "{r}");
        let commitment = local_commitment(&d, 2, 300_000, 699_000, 1_000);
        let r = why(d.handle(&req(sign_commitment_msg(&d, &commitment, 2))));
        assert!(r.starts_with("SIGN_COMMITMENT_TX refused: channel 3"), "{r}");

        // Nothing it refused moved its record.
        assert_eq!((st(&d).revoked_through, st(&d).validated_through), (None, None));
        // The mark survives the store's round trip, and a later import of
        // the same old store over a live record.
        let back = d.export_channels();
        let mut e = signer(Policy::Enforce);
        track(&mut e, false, &peer_script());
        assert!(!st(&e).predates_validation);
        assert_eq!(e.import_channels(&back), Ok(0));
        assert!(st(&e).predates_validation);
        // Permissive signs as libhsmd does.
        let mut p = signer(Policy::Permissive);
        p.import_channels(&blob).unwrap();
        assert!(matches!(validate(&mut p, 3, 300_000, 699_000, 1_000), Outcome::Reply(_)));
    }

    // ---- D45: the fee this side pays on a commitment or a close ----

    fn limit_55(s: &mut Signer, atoms: u64) {
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Asset([0x55; 32]), Some(atoms));
        s.set_limits(limits);
    }

    /// When this side opened the channel it pays the commitment's fee: at
    /// most the limit, on our commitment and the peer's. When the peer opened
    /// it, the fee is the peer's.
    #[test]
    fn d45_commitment_fee_is_held_to_the_limit_when_we_pay_it() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &peer_script());
        limit_55(&mut s, 5_000);
        let r = verdict(&validate(&mut s, 0, 300_000, 694_000, 6_000));
        println!("our commitment, fee 6000 against 5000: {r}");
        assert_eq!(
            r,
            format!(
                "REFUSED: VALIDATE_COMMITMENT_TX refused: the commitment's fee, 6000 atoms of {}, \
                 is over this device's payment limit for that asset (5000 atoms)",
                AssetKey::Asset([0x55; 32]).display()
            )
        );
        let r = verdict(&sign_remote(&mut s, 0, 694_000, 300_000, 6_000));
        assert!(r.starts_with("REFUSED: SIGN_REMOTE_COMMITMENT_TX refused: the commitment's fee, 6000"), "{r}");
        assert_eq!(verdict(&validate(&mut s, 0, 300_000, 695_000, 5_000)), "SIGNED");
        assert_eq!(verdict(&sign_remote(&mut s, 0, 695_000, 300_000, 5_000)), "SIGNED");
        // The peer opened it: its fee.
        let mut f = signer(Policy::Enforce);
        track(&mut f, false, &peer_script());
        limit_55(&mut f, 5_000);
        assert_eq!(verdict(&validate(&mut f, 0, 300_000, 694_000, 6_000)), "SIGNED");
        assert_eq!(verdict(&sign_remote(&mut f, 0, 694_000, 300_000, 6_000)), "SIGNED");
    }

    /// The fee of a mutual close this side pays is at most the limit, below
    /// the four-times-the-commitment's-fee ceiling the balance rule allows.
    #[test]
    fn d45_close_fee_is_held_to_the_limit_when_we_pay_it() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &peer_script());
        assert!(matches!(validate(&mut s, 0, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        limit_55(&mut s, 3_000);
        let ours = s.wallet_sweep_script(4, false);
        let dear = close(FUNDING_TXID, &[(ours.clone(), 297_500), (peer_script(), 699_000), (Vec::new(), 3_500)]);
        let r = sign_close(&mut s, &dear).unwrap_err();
        println!("close paying 3500 of fee against a limit of 3000: {r}");
        assert!(r.ends_with(&format!(
            "refused: the close's fee, 3500 atoms of {}, is over this device's payment limit for \
             that asset (3000 atoms)",
            AssetKey::Asset([0x55; 32]).display()
        )), "{r}");
        let fair = close(FUNDING_TXID, &[(ours, 298_500), (peer_script(), 699_000), (Vec::new(), 2_500)]);
        assert_eq!(sign_close(&mut s, &fair), Ok(()));
    }

    // ---- R9 F1: the hsmd version is not the host's to lower ----

    /// HSMD_INIT as the host sends it, offering versions min..=max.
    fn init_msg(min: u32, max: u32) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_INIT);
        w.u32(BIP32_VER_TEST_PUBLIC);
        w.u32(BIP32_VER_TEST_PRIVATE);
        w.bytes(&[0u8; 32]); // genesis
        for _ in 0..5 {
            w.u8(0); // the five optional dev fields, absent
        }
        w.u32(min);
        w.u32(max);
        w.into_vec()
    }

    fn main_req(msg: Vec<u8>) -> Request {
        Request { is_main: true, node_id: [0; 33], dbid: 0, capabilities: 0, hsmd_msg: msg }
    }

    /// GET_PER_COMMITMENT_POINT(n): the point, and the reply's old secret if
    /// it carries one.
    fn point_reply(s: &mut Signer, n: u64) -> ([u8; 33], Option<[u8; 32]>) {
        let mut w = Writer::new(msg::HSMD_GET_PER_COMMITMENT_POINT);
        w.u64(n);
        match s.handle(&req(w.into_vec())) {
            Outcome::Reply(r) => {
                assert_eq!(u16::from_be_bytes([r[0], r[1]]), msg::HSMD_GET_PER_COMMITMENT_POINT_REPLY);
                assert_eq!(r.len(), 2 + 33 + 1 + if r[2 + 33] == 1 { 32 } else { 0 });
                let point = r[2..2 + 33].try_into().unwrap();
                let old = (r[2 + 33] == 1).then(|| r[2 + 33 + 1..2 + 33 + 1 + 32].try_into().unwrap());
                (point, old)
            }
            o => panic!("not answered: {}", verdict(&o)),
        }
    }

    /// Every INIT whose highest version is below 6 is refused, as the first
    /// INIT and as a later one, and a refused INIT changes nothing.
    #[test]
    fn init_below_version_6_is_refused() {
        // A fresh device: refused before it has a kernel.
        let seed = crate::kernel::bip39_seed(MNEMONIC, "");
        for (min, max) in [(4, 4), (4, 5), (5, 5), (1, 3)] {
            let mut fresh = Signer::with_policy(
                HsmSecret { seed, secret_type: 2, mnemonic: String::new() },
                Policy::Enforce,
            );
            match fresh.handle(&main_req(init_msg(min, max))) {
                Outcome::Fatal(m) => {
                    println!("first INIT {min}..{max}: FATAL: {m}");
                    assert!(m.starts_with(&format!("version {min}-{max} not valid: we need 6-6")), "{m}");
                }
                o => panic!("INIT {min}..{max} accepted: {}", verdict(&o)),
            }
            assert!(fresh.kernel.is_none());
        }
        // What lightningd offers (5..6), and any range reaching 6, gives 6.
        for (min, max) in [(5, 6), (4, 6), (6, 6), (6, 9)] {
            let mut fresh = Signer::with_policy(
                HsmSecret { seed, secret_type: 2, mnemonic: String::new() },
                Policy::Enforce,
            );
            match fresh.handle(&main_req(init_msg(min, max))) {
                Outcome::Reply(r) => {
                    assert_eq!(u16::from_be_bytes([r[0], r[1]]), msg::HSMD_INIT_REPLY_V4);
                    assert_eq!(u32::from_be_bytes(r[2..6].try_into().unwrap()), 6);
                }
                o => panic!("INIT {min}..{max} refused: {}", verdict(&o)),
            }
        }
        // A second INIT at a lower version, after the device served one.
        let mut s = signer(Policy::Enforce);
        assert!(matches!(s.handle(&main_req(init_msg(5, 6))), Outcome::Reply(_)));
        let before = point_reply(&mut s, 3);
        for (min, max) in [(4, 4), (5, 5), (4, 5)] {
            match s.handle(&main_req(init_msg(min, max))) {
                Outcome::Fatal(m) => println!("second INIT {min}..{max}: FATAL: {m}"),
                o => panic!("second INIT {min}..{max} accepted: {}", verdict(&o)),
            }
            assert_eq!(s.hsm_version, 6);
            assert_eq!(point_reply(&mut s, 3), before);
        }
    }

    /// R9 F1, the reviewer's attack turned around: the host re-sends INIT
    /// offering only version 4 and asks for the point of commitment n + 2.
    /// The INIT is refused, the point comes alone, the current commitment's
    /// secret stays on the device, and its record is unchanged. The secret
    /// comes out only through the revocation the device validated.
    #[test]
    fn r9_version4_init_reveals_no_secret() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &peer_script());
        for n in 0..2 {
            assert!(matches!(validate(&mut s, n, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        let r = verdict(&revoke(&mut s, 1));
        assert!(r.starts_with("REFUSED: REVOKE_COMMITMENT_TX refused: commitment 2 is not validated"), "{r}");
        let shaseed = s.kernel().channel_secrets(&PEER, DBID).shaseed;
        assert!(matches!(s.handle(&main_req(init_msg(4, 4))), Outcome::Fatal(_)));
        for n in 0..8u64 {
            let (point, old) = point_reply(&mut s, n);
            assert_eq!(old, None, "GET_PER_COMMITMENT_POINT({n}) carried a secret");
            assert_eq!(point, s.kernel().per_commit_point_at(&shaseed, n));
        }
        println!("after INIT 4..4: GET_PER_COMMITMENT_POINT(0..7) carry no secret");
        assert_eq!(st(&s).revoked_through, Some(0));
        // Commitment 1 is still the one the device would sign for broadcast
        // (asking for that signature would make it the close, never to be
        // revoked), and its secret is still refused.
        let c1 = local_commitment(&s, 1, 300_000, 699_000, 1_000);
        assert_eq!(s.check_own_commitment(&sign_commitment_msg(&s, &c1, 1)), Ok(Some(1)));
        assert!(verdict(&revoke(&mut s, 1)).starts_with("REFUSED"));
        // Once commitment 2 is validated, the revocation of 1 gives its secret.
        assert!(matches!(validate(&mut s, 2, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        match revoke(&mut s, 1) {
            Outcome::Reply(r) => {
                assert_eq!(&r[2..34], &s.kernel().per_commit_secret_at(&shaseed, 1));
            }
            o => panic!("REVOKE(1) after 2 validated: {}", verdict(&o)),
        }
    }

    /// The same for a channel from a version-1 store: no commitment step,
    /// and no secret through GET_PER_COMMITMENT_POINT at any number.
    #[test]
    fn r9_predating_channel_reveals_no_secret() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &peer_script());
        for n in 0..3 {
            assert!(matches!(validate(&mut s, n, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        }
        let blob = as_v1_blob(&s);
        let mut d = signer(Policy::Enforce);
        assert_eq!(d.import_channels(&blob), Ok(1));
        assert!(st(&d).predates_validation);
        assert!(matches!(d.handle(&main_req(init_msg(4, 4))), Outcome::Fatal(_)));
        for n in 0..8u64 {
            assert_eq!(point_reply(&mut d, n).1, None, "GET_PER_COMMITMENT_POINT({n}) carried a secret");
        }
        for n in 0..3 {
            assert!(verdict(&revoke(&mut d, n)).contains("predates validation"));
        }
        println!("predating channel: no secret at any number, every revocation refused");
    }

    /// A version-6 store came from a validating device: its channels go on.
    #[test]
    fn v6_store_channels_are_carried_over() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, false, &peer_script());
        for n in 0..2 {
            assert!(matches!(validate(&mut s, n, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        }
        let v20 = policy::encode_channel_store_v20(&s.store);
        // Version 20 less its record of charged txids (none, two bytes) is
        // version 15 without it; less the entry's eighteen flags, its lane
        // count, its swap count and the close record, version 6.
        assert_eq!(&v20[v20.len() - 2..], &[0, 0]);
        let full = &v20[..v20.len() - 2];
        let mut payload = [&full[..full.len() - 2 - 4 - 20], &full[full.len() - 2 - 4..full.len() - 2]].concat();
        payload[4] = 6;
        let mac = s.chstore_mac(&payload);
        payload.extend_from_slice(&mac);
        let mut d = signer(Policy::Enforce);
        assert_eq!(d.import_channels(&payload), Ok(1));
        assert!(!st(&d).predates_validation);
        assert!(d.predating_channels().is_empty());
        assert!(matches!(validate(&mut d, 2, 300_000, 699_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut d, 0), Outcome::Reply(_)));
    }

    // ---- A commitment's number is its transaction's; no older one signs ----

    /// The peer's commitment numbered `tx_n` at the per-commitment point
    /// `point(s, k)`: its to_local, our to_remote and the fee, an output of
    /// zero left out.
    fn peer_commitment(s: &Signer, tx_n: u64, k: u8, to_local: u64, to_remote: u64, fee: u64) -> Vec<u8> {
        let st0 = st(s).clone();
        let their_spk = policy::expected_htlc_tx_to_local(
            s.kernel(), &PEER, DBID, &st0, Side::Remote, &point(s, k)).unwrap();
        let our_spk = s.kernel().p2wpkh_scriptpubkey(&s.kernel().channel_basepoints(&PEER, DBID)[1]);
        let (locktime, sequence) = obscured(s, tx_n);
        let mut outs = Vec::new();
        if to_local > 0 {
            outs.push((their_spk, to_local));
        }
        if to_remote > 0 {
            outs.push((our_spk, to_remote));
        }
        outs.push((Vec::new(), fee));
        elements_tx(FUNDING_TXID, locktime, sequence, &outs)
    }

    /// SIGN_REMOTE_COMMITMENT_TX for `tx` at the point `point(s, k)`, the
    /// request naming commitment `claimed` and listing `htlcs`.
    fn sign_remote_msg(s: &Signer, tx: &[u8], k: u8, claimed: u64, htlcs: &[Htlc]) -> Vec<u8> {
        let psbt = funding_psbt();
        let mut w = Writer::new(msg::HSMD_SIGN_REMOTE_COMMITMENT_TX);
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.u32(psbt.len() as u32);
        w.bytes(&psbt);
        w.bytes(&point(s, 5));
        w.bytes(&point(s, k));
        w.bool(true);
        w.u64(claimed);
        put_htlcs(&mut w, htlcs);
        w.u32(7500);
        w.into_vec()
    }

    fn refusal(o: &Outcome) -> &str {
        match o {
            Outcome::Reject(r) => r.as_str(),
            o => panic!("not refused: {}", outcome(o)),
        }
    }

    /// The host named a peer commitment's number in the request, and a
    /// number below the latest passed as a re-send with no balance check:
    /// with the peer's commitment 3 signed, a new transaction paying the
    /// peer the whole channel, at a per-commitment point never used (so
    /// never revocable), was signed under `commit_num = 0`. The number is
    /// read off the transaction now and the request must agree; an earlier
    /// number is refused, and the latest is signed again only as the
    /// transaction it was.
    #[test]
    fn stale_commit_num_does_not_skip_the_balance_check() {
        // The peer opened: 300,000 atoms are ours, on the peer's commitment
        // our to_remote.
        let mut s = paying_signer(false, 10_000, 300_000, 699_000);
        let mut third = Vec::new();
        for n in 1..=3 {
            match sign_remote(&mut s, n, 699_000, 300_000, 1_000) {
                Outcome::Reply(r) => third = r,
                o => panic!("honest commitment {n}: {}", outcome(&o)),
            }
        }
        let signed3 = st(&s).remote_signed.expect("recorded");
        assert_eq!(signed3.0, 3);
        let before = policy::encode_channel_store(&s.store);
        s.take_channels_dirty();
        // The theft: everything to the peer's to_local, nothing to us, at a
        // fresh point. It is the next commitment (4), named as 0.
        let theft = |s: &Signer, tx_n: u64| peer_commitment(s, tx_n, 0x21, 999_000, 0, 1_000);
        let o = s.handle(&req(sign_remote_msg(&s, &theft(&s, 4), 0x21, 0, &[])));
        println!("peer commitment 4 paying us nothing, named 0: {}", outcome(&o));
        assert_eq!(refusal(&o), "SIGN_REMOTE_COMMITMENT_TX refused: the request names commitment 0, \
            but the transaction is commitment 4");
        // Numbered 0, 1 or 2 in the transaction itself, and named so.
        for n in 0..3 {
            let o = s.handle(&req(sign_remote_msg(&s, &theft(&s, n), 0x21, n, &[])));
            println!("peer commitment {n} paying us nothing, with 3 signed: {}", outcome(&o));
            assert_eq!(refusal(&o), format!("SIGN_REMOTE_COMMITMENT_TX refused: commitment {n} of the \
                peer's comes before commitment 3, the latest this device signed: it signs no earlier \
                one again"));
            // The honest split under an old number is no re-send either.
            let old = peer_commitment(&s, n, 9, 699_000, 300_000, 1_000);
            assert!(refusal(&s.handle(&req(sign_remote_msg(&s, &old, 9, n, &[])))).contains("comes before commitment 3"));
        }
        // Numbered 3, the latest: another transaction than the one signed.
        // The theft, the honest split at another point, and a split one
        // atom off at the point it signed.
        for (tx, k) in [(theft(&s, 3), 0x21), (peer_commitment(&s, 3, 0x21, 699_000, 300_000, 1_000), 0x21),
                        (peer_commitment(&s, 3, 9, 699_001, 299_999, 1_000), 9)] {
            let o = s.handle(&req(sign_remote_msg(&s, &tx, k, 3, &[])));
            println!("another peer commitment 3: {}", outcome(&o));
            assert!(refusal(&o).starts_with("SIGN_REMOTE_COMMITMENT_TX refused: this device already \
                signed commitment 3 of the peer's as transaction "), "{}", outcome(&o));
            assert!(refusal(&o).ends_with("is another, and it signs one transaction for each number"));
        }
        // Nothing moved, nothing was charged.
        assert_eq!(policy::encode_channel_store(&s.store), before);
        assert!(!s.take_channels_dirty());
        assert_eq!(spent(&s), 0);
        // The very transaction it signed as 3 signs again, byte for byte
        // (channeld re-sends it after a reconnect), and records nothing.
        match sign_remote(&mut s, 3, 699_000, 300_000, 1_000) {
            Outcome::Reply(r) => assert_eq!(r, third),
            o => panic!("the commitment it signed, asked again: {}", outcome(&o)),
        }
        assert_eq!(policy::encode_channel_store(&s.store), before);
        assert!(!s.take_channels_dirty());
        // As the next commitment, the theft meets the balance check.
        let o = s.handle(&req(sign_remote_msg(&s, &theft(&s, 4), 0x21, 4, &[])));
        println!("peer commitment 4 paying us nothing, named 4: {}", outcome(&o));
        assert!(refusal(&o).starts_with("SIGN_REMOTE_COMMITMENT_TX refused: it leaves this wallet 0 \
            atoms of the channel, 299998 fewer than it tracks: 300000 by commitment 3"), "{}", outcome(&o));
        // The honest one signs, and its txid is what the record holds.
        assert!(matches!(sign_remote(&mut s, 4, 699_000, 300_000, 1_000), Outcome::Reply(_)));
        let signed4 = st(&s).remote_signed.unwrap();
        assert_eq!(signed4.0, 4);
        assert_eq!(signed4.1, bitcoin_tx(&peer_commitment(&s, 4, 9, 699_000, 300_000, 1_000)).txid);
        assert_ne!(signed4.1, signed3.1);
        // A restarted device holds the same record: the commitment it signed
        // signs again, another under its number does not.
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        t.set_limits(s.limits.clone());
        assert_eq!(t.import_channels(&blob), Ok(1));
        assert_eq!(st(&t).remote_signed, Some(signed4));
        assert!(matches!(sign_remote(&mut t, 4, 699_000, 300_000, 1_000), Outcome::Reply(_)));
        let o = t.handle(&req(sign_remote_msg(&t, &theft(&t, 4), 0x21, 4, &[])));
        assert!(refusal(&o).contains("already signed commitment 4 of the peer's as transaction"));
        let o = t.handle(&req(sign_remote_msg(&t, &theft(&t, 0), 0x21, 0, &[])));
        assert!(refusal(&o).contains("commitment 0 of the peer's comes before commitment 4"));
        // A store from before the txid was kept: the device cannot tell a
        // transaction under the latest number is the one it signed, so it
        // signs none there, and the next number as ever.
        t.store.get_mut(&PEER, DBID).unwrap().remote_signed = None;
        let o = sign_remote(&mut t, 4, 699_000, 300_000, 1_000);
        println!("commitment 4 again, its txid not on record: {}", outcome(&o));
        assert!(refusal(&o).contains("before it kept the transaction it signs under each number"));
        assert!(matches!(sign_remote(&mut t, 5, 699_000, 300_000, 1_000), Outcome::Reply(_)));
        assert_eq!(st(&t).remote_signed.map(|r| r.0), Some(5));
    }

    /// The same for a commitment of ours: its number is the transaction's,
    /// and one below the latest validated is not validated again, so it
    /// never becomes a commitment the host may have signed for broadcast.
    #[test]
    fn older_commitment_of_ours_is_not_validated() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        for n in 0..=3 {
            assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 1), Outcome::Reply(_)));
        let recorded = st(&s).validated.clone();
        assert_eq!(recorded.iter().map(|v| v.0).collect::<Vec<_>>(), vec![2, 3]);
        // Commitment 2 is not revoked. Another commitment 2, signed by the
        // peer, paying the peer all but one atom.
        let theft = local_commitment(&s, 2, 1, 998_999, 1_000);
        let sig = funding_sig(&s, &theft, &PEER_FUNDING_SECRET);
        let o = s.handle(&req(validate_msg(&theft, 2, &sig)));
        println!("another commitment 2 of ours, paying us 1, with 3 validated: {}", outcome(&o));
        assert_eq!(refusal(&o), "VALIDATE_COMMITMENT_TX refused: commitment 2 comes before commitment \
            3, the latest of ours this device tracks: it holds each commitment to the balance of the \
            one before it, and an earlier one is never signed again");
        assert_eq!(st(&s).validated, recorded);
        let o = s.handle(&req(sign_commitment_msg(&s, &theft, 2)));
        assert!(refusal(&o).contains("is not one this device validated"), "{}", outcome(&o));
        // Named 4, the next number: the transaction still says 2.
        let o = s.handle(&req(validate_msg(&theft, 4, &sig)));
        assert_eq!(refusal(&o), "VALIDATE_COMMITMENT_TX refused: the request names commitment 4, but \
            the transaction is commitment 2");
        // Numbered 4 in the transaction: held to the balance.
        let next = local_commitment(&s, 4, 1, 998_999, 1_000);
        let o = s.handle(&req(validate_msg(&next, 4, &funding_sig(&s, &next, &PEER_FUNDING_SECRET))));
        assert!(refusal(&o).contains("it leaves this wallet 1001 atoms of the channel"), "{}", outcome(&o));
        // A revoked number is refused by name.
        let revoked = local_commitment(&s, 1, 600_000, 399_000, 1_000);
        let o = s.handle(&req(validate_msg(&revoked, 1, &funding_sig(&s, &revoked, &PEER_FUNDING_SECRET))));
        assert_eq!(refusal(&o), "VALIDATE_COMMITMENT_TX refused: commitment 1 is revoked (secrets \
            revealed through 1)");
        assert_eq!(st(&s).validated, recorded);
        // The latest one validates again as it is (the peer re-sends it).
        assert!(matches!(validate(&mut s, 3, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        assert_eq!(st(&s).validated, recorded);
    }

    // ---- Rounding is charged, and counts only HTLCs a channel can carry ----

    /// The rounding allowance was an atom for each HTLC the request listed,
    /// a `u16` the host chose, and a shortfall within it was signed and
    /// charged to nothing: 65,535 HTLCs of 0 msat, offered by the peer and
    /// so needing no approval, let our output fall by 65,537 atoms a
    /// request, again and again. Such a list is refused; what rounding a
    /// real list allows is charged to the payment limit, which ends it.
    #[test]
    fn htlc_list_cannot_ratchet_the_balance_down() {
        // The peer opened; 300,000 atoms are ours; the limit is 1,000 a day.
        let mut s = paying_signer(false, 1_000, 300_000, 699_000);
        let lowered = |s: &Signer, n: u64, by: u64| peer_commitment(s, n, 9, 699_000 + by, 300_000 - by, 1_000);
        // 65,535 HTLCs the peer offers, of no value, our output 65,537 lower.
        let phantom: Vec<Htlc> = (0..65_535).map(|_| htlc(1, 0, 0xEE)).collect();
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 65_537), 9, 1, &phantom)));
        println!("65,535 HTLCs of 0 msat, our output 65,537 lower: {}", outcome(&o));
        assert_eq!(refusal(&o), "SIGN_REMOTE_COMMITMENT_TX refused: it lists 65535 HTLCs offered by \
            the peer, more than the 483 a side may have in flight");
        // One more than a side may carry, and as many HTLCs of ours.
        let over: Vec<Htlc> = (0..484).map(|_| htlc(1, 1, 0xEE)).collect();
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 486), 9, 1, &over)));
        assert!(refusal(&o).contains("it lists 484 HTLCs offered by the peer"), "{}", outcome(&o));
        let ours: Vec<Htlc> = (0..484).map(|_| htlc(0, 1, 0xEE)).collect();
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 0), 9, 1, &ours)));
        assert!(refusal(&o).contains("it lists 484 HTLCs offered by this side"), "{}", outcome(&o));
        // An HTLC of no value is no HTLC, and neither is one of no side.
        let zero: Vec<Htlc> = (0..483).map(|_| htlc(1, 0, 0xEE)).collect();
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 485), 9, 1, &zero)));
        assert!(refusal(&o).contains("it lists an HTLC of no value (payment hash eeee"), "{}", outcome(&o));
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 0), 9, 1, &[htlc(2, 1_000, 0xEE)])));
        assert!(refusal(&o).contains("offered by neither side"), "{}", outcome(&o));
        assert_eq!((spent(&s), st(&s).remote_signed.map(|r| r.0)), (0, Some(0)));
        // The most a list can be: 483 HTLCs of the peer's, each under an
        // atom (they have no output). Rounding allows 485 atoms, and every
        // one of them is charged.
        let most: Vec<Htlc> = (0..483).map(|_| htlc(1, 1, 0xEE)).collect();
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 486), 9, 1, &most)));
        assert!(refusal(&o).contains("it leaves this wallet 299514 atoms of the channel, 1 fewer"), "{}", outcome(&o));
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 485), 9, 1, &most)));
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
        assert_eq!(spent(&s), 485_000);
        // Asked again under the same number, 485 lower still: refused, the
        // number has its transaction.
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 1, 970), 9, 1, &most)));
        assert!(refusal(&o).contains("already signed commitment 1 of the peer's"), "{}", outcome(&o));
        // Under the next numbers: charged again, until the limit is met.
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 2, 970), 9, 2, &most)));
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
        assert_eq!(spent(&s), 970_000);
        let o = s.handle(&req(sign_remote_msg(&s, &lowered(&s, 3, 1_455), 9, 3, &most)));
        println!("a third 485 atoms of rounding, 970 of 1,000 spent: {}", outcome(&o));
        assert!(refusal(&o).contains("paying 485000 more msat of asset") &&
                refusal(&o).contains("would pass its limit of 1000000 msat per 86400 s (970000 msat already spent)"),
                "{}", outcome(&o));
        assert_eq!(st(&s).pay.remote.as_ref().map(|t| (t.n, t.value, t.lost)), Some((2, 299_030, 970)));

        // A commitment of ours may come again under its number with other
        // contents (the peer signs it afresh). Each time it is short, it is
        // charged: two atoms of rounding five times over meet a limit of 10.
        let mut s = paying_signer(false, 10, 300_000, 699_000);
        for i in 1..=5u64 {
            let o = validate_with(&mut s, 1, 300_000 - 2 * i, 699_000 + 2 * i, 1_000, &[]);
            assert!(matches!(o, Outcome::Reply(_)), "step {i}: {}", outcome(&o));
            assert_eq!(spent(&s), 2_000 * i);
        }
        let o = validate_with(&mut s, 1, 299_988, 699_012, 1_000, &[]);
        println!("our commitment 1 a sixth time, two atoms lower again: {}", outcome(&o));
        assert!(refusal(&o).contains("would pass its limit of 10000 msat"), "{}", outcome(&o));
        assert_eq!(st(&s).pay.local.as_ref().map(|t| (t.value, t.lost)), Some((299_990, 10)));
    }

    /// An HTLC listed with no output is left out as dust, or it is not there
    /// at all: its value is in the commitment's fee, and it is under the
    /// dust limit of the commitment's owner plus an HTLC transaction's fee.
    /// Listing one of any value, with no output, cost nothing before.
    #[test]
    fn htlc_without_an_output_is_dust() {
        let with_limits = |our_dust: u64, peer_dust: u64| {
            let mut s = signer(Policy::Enforce);
            s.set_now(1_000);
            track_with_limits(&mut s, false, [our_dust, peer_dust, 10_000, 10_000]);
            assert!(matches!(validate(&mut s, 0, 300_000, 699_000, 1_000), Outcome::Reply(_)));
            assert!(matches!(sign_remote(&mut s, 0, 699_000, 300_000, 1_000), Outcome::Reply(_)));
            s
        };
        let mut s = with_limits(5_460, 5_460);
        // 50,000 atoms the peer is said to offer, with no output and no
        // balance moved: nowhere in the transaction.
        let big = htlc(1, 50_000_000, 0xB1);
        let o = sign_remote_trimmed(&mut s, 1, 699_000, 300_000, 1_000, &[], &[big]);
        println!("an HTLC of 50,000 atoms listed, nowhere in the transaction: {}", outcome(&o));
        assert_eq!(refusal(&o), "SIGN_REMOTE_COMMITMENT_TX refused: it lists 1 HTLCs with no output, \
            50000 atoms in all, but its fee is 1000: an HTLC left out as dust is in the fee");
        // The same with its value in the fee: 50,000 atoms is not dust.
        let o = sign_remote_trimmed(&mut s, 1, 649_000, 300_000, 51_000, &[], &[big]);
        println!("the same, its value in the fee: {}", outcome(&o));
        assert_eq!(refusal(&o), "SIGN_REMOTE_COMMITMENT_TX refused: it lists an HTLC of 50000000 msat \
            (payment hash b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1) with no \
            output, which is not dust: this commitment leaves out an HTLC under 6460 atoms (5460 of \
            dust limit, and its fee of 1000 for the most an HTLC transaction would cost)");
        // With its output it is an HTLC like any other.
        assert!(matches!(sign_remote_with(&mut s, 1, 649_000, 300_000, 1_000, &[big]), Outcome::Reply(_)));
        // 5,000 atoms is dust here, and is left out.
        let dust = htlc(1, 5_000_000, 0xB2);
        assert!(matches!(sign_remote_trimmed(&mut s, 2, 694_000, 300_000, 6_000, &[], &[dust]), Outcome::Reply(_)));
        // The line is the dust limit and the commitment's own fee: 6,460
        // atoms here is not under it, a millisatoshi less is.
        let at = htlc(1, 6_460_000, 0xB3);
        let o = sign_remote_trimmed(&mut s, 3, 692_540, 300_000, 7_460, &[], &[at]);
        assert!(refusal(&o).contains("which is not dust: this commitment leaves out an HTLC under 6460 atoms"),
                "{}", outcome(&o));
        let under = htlc(1, 6_459_999, 0xB3);
        let o = sign_remote_trimmed(&mut s, 3, 692_540, 300_000, 7_460, &[], &[under]);
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
        assert_eq!(spent(&s), 0);
        // Each commitment is held to its owner's limit: with ours at 1,000
        // and the peer's at 5,460, 5,000 atoms is dust on the peer's
        // commitment and not on ours.
        let mut s = with_limits(1_000, 5_460);
        assert!(matches!(sign_remote_trimmed(&mut s, 1, 694_000, 300_000, 6_000, &[], &[dust]), Outcome::Reply(_)));
        let o = validate_trimmed(&mut s, 1, 300_000, 694_000, 6_000, &[], &[dust]);
        println!("5,000 atoms left out of our commitment, our dust limit 1,000: {}", outcome(&o));
        assert!(refusal(&o).contains("VALIDATE_COMMITMENT_TX refused: it lists an HTLC of 5000000 msat") &&
                refusal(&o).contains("leaves out an HTLC under 2000 atoms (1000 of dust limit"), "{}", outcome(&o));
        assert!(matches!(validate_with(&mut s, 1, 300_000, 694_000, 1_000, &[dust]), Outcome::Reply(_)));
    }

    /// `channel_type`s with static_remotekey (bit 12) and an anchor type:
    /// the deprecated one (bit 20) and the zero-fee one (bit 22).
    const ANCHOR_OUTPUTS: [u8; 3] = [0x10, 0x10, 0x00];
    const ZERO_FEE_ANCHORS: [u8; 3] = [0x40, 0x10, 0x00];

    /// The peer opened a channel of type `channel_type`, both dust limits
    /// 5,460, and commitments 0 are done: 300,000 atoms are ours.
    fn anchor_signer(channel_type: &[u8]) -> Signer {
        let mut s = signer(Policy::Enforce);
        s.set_now(1_000);
        let mut setup = Setup::of(false);
        setup.channel_type = channel_type.to_vec();
        let mut m = setup.msg(&s);
        let mut w = Writer::new(0);
        for (typ, v) in [(1u64, 5_460u64), (3, 5_460), (5, 10_000), (7, 10_000)] {
            w.tlv_record(typ, &v.to_be_bytes());
        }
        m.extend_from_slice(&w.into_vec()[2..]);
        assert!(matches!(s.handle(&req(m)), Outcome::Reply(_)));
        assert!(matches!(validate_with(&mut s, 0, 300_000, 698_340, 1_000, &[]), Outcome::Reply(_)));
        assert!(matches!(sign_remote_with(&mut s, 0, 698_340, 300_000, 1_000, &[]), Outcome::Reply(_)));
        s
    }

    /// HTLC transactions pay no fee on a zero-fee anchor channel, so an HTLC
    /// at the owner's dust limit has an output there: listed without one, it
    /// is refused on either commitment, and a millisatoshi less is dust. On
    /// a channel of the deprecated anchor type the HTLC transaction pays a
    /// fee, and the commitment's own bounds it.
    #[test]
    fn zero_fee_anchor_channel_trims_only_below_the_dust_limit() {
        let mut s = anchor_signer(&ZERO_FEE_ANCHORS);
        assert_eq!(st(&s).anchor_type, policy::AnchorType::ZeroFeeHtlc);
        let line = "which is not dust: this commitment leaves out an HTLC under 5460 atoms (5460 of \
            dust limit, and its HTLC transactions pay no fee)";
        // The peer offers it: 5,460 atoms from its balance to the fee.
        for msat in [5_460_000, 5_460_001, 6_459_999] {
            let at = htlc(1, msat, 0xB3);
            let atoms = msat / 1000;
            let (theirs, fee) = (698_340 - atoms, 1_000 + atoms);
            let o = sign_remote_trimmed(&mut s, 1, theirs, 300_000, fee, &[], &[at]);
            println!("zero-fee anchors, {msat} msat left out of the peer's commitment: {}", outcome(&o));
            assert!(refusal(&o).contains(line), "{}", outcome(&o));
            let o = validate_trimmed(&mut s, 1, 300_000, theirs, fee, &[], &[at]);
            assert!(refusal(&o).contains(line), "{}", outcome(&o));
        }
        let under = htlc(1, 5_459_999, 0xB3);
        let o = sign_remote_trimmed(&mut s, 1, 692_881, 300_000, 6_459, &[], &[under]);
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
        let o = validate_trimmed(&mut s, 1, 300_000, 692_881, 6_459, &[], &[under]);
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
        // With its output, the one at the limit is an HTLC like any other.
        let at = htlc(1, 5_460_000, 0xB3);
        let o = sign_remote_with(&mut s, 2, 692_880, 300_000, 1_000, &[at]);
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
        // The value of what is left out is still in the fee.
        let o = sign_remote_trimmed(&mut s, 3, 698_340, 300_000, 1_000, &[], &[under]);
        assert!(refusal(&o).contains("5459 atoms in all, but its fee is 1000"), "{}", outcome(&o));

        let mut s = anchor_signer(&ANCHOR_OUTPUTS);
        assert_eq!(st(&s).anchor_type, policy::AnchorType::AnchorOutputs);
        let at = htlc(1, 6_460_000, 0xB3);
        let o = sign_remote_trimmed(&mut s, 1, 691_880, 300_000, 7_460, &[], &[at]);
        assert!(refusal(&o).contains("leaves out an HTLC under 6460 atoms"), "{}", outcome(&o));
        let under = htlc(1, 6_459_999, 0xB3);
        let o = sign_remote_trimmed(&mut s, 1, 691_881, 300_000, 7_459, &[], &[under]);
        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
    }

    /// The two anchor types are different channel types: `setup_channel`
    /// does not move a tracked channel from one to the other, nor to or from
    /// none, before a restart or after it.
    #[test]
    fn setup_channel_does_not_change_the_anchor_type() {
        let none = [0x10, 0x00];
        let types: [(&[u8], policy::AnchorType); 3] = [
            (&none, policy::AnchorType::None),
            (&ANCHOR_OUTPUTS, policy::AnchorType::AnchorOutputs),
            (&ZERO_FEE_ANCHORS, policy::AnchorType::ZeroFeeHtlc),
        ];
        for (held, anchor_type) in types {
            let mut s = signer(Policy::Enforce);
            let mut setup = Setup::of(true);
            setup.channel_type = held.to_vec();
            assert!(matches!(setup.send(&mut s), Outcome::Reply(_)));
            // A record that holds something: not one a setup may replace.
            s.store.get_mut(&PEER, DBID).unwrap().validated_through = Some(0);
            let mut t = signer(Policy::Enforce);
            assert_eq!(t.import_channels(&s.export_channels()), Ok(1));
            for d in [&mut s, &mut t] {
                for (named, _) in types {
                    let mut p = Setup::of(true);
                    p.channel_type = named.to_vec();
                    let o = p.send(d);
                    if named == held {
                        assert!(matches!(o, Outcome::Reply(_)), "{}", outcome(&o));
                    } else {
                        assert!(refusal(&o).starts_with("SETUP_CHANNEL refused: it names another channel \
                            type (anchors) than channel"), "{}", outcome(&o));
                    }
                    assert_eq!(st(d).anchor_type, anchor_type);
                }
            }
        }
        // The odd bits name the same types, and with both types named HTLC
        // transactions pay no fee.
        let parsed = |f: &[u8]| policy::parse_channel_type(f).1;
        assert_eq!(parsed(&[0x20, 0x10, 0x00]), policy::AnchorType::AnchorOutputs);
        assert_eq!(parsed(&[0x80, 0x10, 0x00]), policy::AnchorType::ZeroFeeHtlc);
        assert_eq!(parsed(&[0x50, 0x10, 0x00]), policy::AnchorType::ZeroFeeHtlc);
    }

    /// A store older than version 17 says only whether a channel has
    /// anchors: they are read as the zero-fee type.
    #[test]
    fn older_store_anchors_are_read_as_zero_fee() {
        let mut s = signer(Policy::Enforce);
        let mut setup = Setup::of(true);
        setup.channel_type = ZERO_FEE_ANCHORS.to_vec();
        assert!(matches!(setup.send(&mut s), Outcome::Reply(_)));
        let v17 = policy::encode_channel_store(&s.store);
        let at = 9 + policy::CHSTORE_ENTRY_LEN - 1;
        let v1 = |anchors: u8| {
            let mut b = v17[..at + 1].to_vec();
            b[4] = 1;
            b[at] = anchors;
            policy::decode_channel_store(&b).map(|(e, _, _)| e[0].1.anchor_type)
        };
        assert_eq!(v1(0), Ok(policy::AnchorType::None));
        assert_eq!(v1(1), Ok(policy::AnchorType::ZeroFeeHtlc));
        assert!(v1(2).is_err());
        let mut bad = v17.clone();
        bad[at] = 3;
        assert!(policy::decode_channel_store(&bad).is_err());
    }

    /// Importing a snapshot that marks a tracked channel closed (or as
    /// predating validation) changes its record, though it adds none: the
    /// host is told to save the store, or a restart from the one it saved
    /// before would take the channel for live.
    #[test]
    fn imported_mark_on_a_tracked_channel_is_persisted() {
        let marks: [fn(&mut ChannelState); 2] = [|st| st.closed = true, |st| st.predates_validation = true];
        for mark in marks {
            let mut s = paying_signer(false, 10_000, 300_000, 699_000);
            // The host saved the live record.
            assert!(s.take_channels_dirty());
            let live = s.export_channels();
            let mut snapshot = signer(Policy::Enforce);
            assert_eq!(snapshot.import_channels(&live), Ok(1));
            mark(snapshot.store.get_mut(&PEER, DBID).unwrap());
            let marked = snapshot.export_channels();
            // The same record again changes nothing.
            assert_eq!(s.import_channels(&live), Ok(0));
            assert!(!s.take_channels_dirty());
            // The marked one does, once.
            assert_eq!(s.import_channels(&marked), Ok(0));
            assert!(s.take_channels_dirty());
            assert_eq!(s.import_channels(&marked), Ok(0));
            assert!(!s.take_channels_dirty());
            // What the host saves now carries the mark across a restart, and
            // the live snapshot does not clear it.
            let mut t = signer(Policy::Enforce);
            assert_eq!(t.import_channels(&s.export_channels()), Ok(1));
            assert_eq!(t.import_channels(&live), Ok(0));
            let want = snapshot.store.get(&PEER, DBID).unwrap();
            assert_eq!((st(&t).closed, st(&t).predates_validation), (want.closed, want.predates_validation));
            assert!(st(&t).closed || st(&t).predates_validation);
        }
    }

    // ---- FORGET_CHANNEL keeps the record; SETUP_CHANNEL does not replace it ----

    fn forget(s: &mut Signer) -> Outcome {
        let mut w = Writer::new(msg::HSMD_FORGET_CHANNEL);
        w.bytes(&PEER);
        w.u64(DBID);
        let o = s.handle(&main_req(w.into_vec()));
        // lightningd takes no other answer.
        assert!(matches!(&o, Outcome::Reply(r) if *r == empty_reply(msg::HSMD_FORGET_CHANNEL_REPLY)),
                "FORGET_CHANNEL answered {}", outcome(&o));
        assert!(s.take_refusal().is_none());
        o
    }

    /// What `setup_channel` names, to vary one parameter at a time.
    #[derive(Clone)]
    struct Setup {
        outbound: bool,
        funding: u64,
        txid: [u8; 32],
        txout: u16,
        local_delay: u16,
        remote_delay: u16,
        /// The secrets of the peer's revocation, payment, HTLC and delayed
        /// basepoints and its funding key.
        keys: [u8; 5],
        channel_type: Vec<u8>,
    }

    impl Setup {
        /// The channel `setup_msg` names.
        fn of(outbound: bool) -> Setup {
            Setup {
                outbound,
                funding: FUNDING,
                txid: FUNDING_TXID,
                txout: 0,
                local_delay: 144,
                remote_delay: 144,
                keys: [1, 2, 3, 4, 5],
                channel_type: vec![0x10, 0x00],
            }
        }

        fn msg(&self, s: &Signer) -> Vec<u8> {
            let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
            w.bool(self.outbound);
            w.u64(self.funding);
            w.u64(0);
            w.bytes(&self.txid);
            w.u16(self.txout);
            w.u16(self.local_delay);
            w.u16(0);
            w.bool(false);
            for k in self.keys {
                w.bytes(&point(s, k));
            }
            w.u16(self.remote_delay);
            w.u16(0);
            w.u16(self.channel_type.len() as u16);
            w.bytes(&self.channel_type);
            w.into_vec()
        }

        fn send(&self, s: &mut Signer) -> Outcome {
            let m = self.msg(s);
            s.handle(&req(m))
        }
    }

    /// FORGET_CHANNEL dropped the channel's record, and the `setup_channel`
    /// after it made a new one, whose first commitment on each side is the
    /// baseline, held to nothing: the peer's commitment paying it the whole
    /// channel was signed. The record is kept, so the same sequence leaves
    /// the device where it was.
    #[test]
    fn forget_and_setup_do_not_rebase_a_live_channel() {
        // We opened: 600,000 atoms and the 1,000 fee are ours.
        let mut s = paying_signer(true, 10_000, 600_000, 399_000);
        assert!(matches!(validate(&mut s, 1, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(sign_remote(&mut s, 1, 399_000, 600_000, 1_000), Outcome::Reply(_)));
        let theft = |s: &Signer, n: u64| sign_remote_msg(s, &peer_commitment(s, n, 0x21, 999_000, 0, 1_000), 0x21, n, &[]);
        // What the sequence gave before: on a device with no record of the
        // channel, that commitment is the baseline, and is signed.
        let mut blank = signer(Policy::Enforce);
        track(&mut blank, true, &[]);
        assert!(matches!(blank.handle(&req(theft(&blank, 0))), Outcome::Reply(_)));

        let before = policy::encode_channel_store(&s.store);
        s.take_channels_dirty();
        // 1. FORGET_CHANNEL: answered as ever, and the record is all there.
        forget(&mut s);
        assert!(s.has_channel(&PEER, DBID));
        assert!(!st(&s).closed);
        assert_eq!(policy::encode_channel_store(&s.store), before);
        assert!(!s.take_channels_dirty());
        // 2. SETUP_CHANNEL with the same parameters: a re-send.
        assert!(matches!(Setup::of(true).send(&mut s), Outcome::Reply(_)));
        assert_eq!(policy::encode_channel_store(&s.store), before);
        // 3. The peer's commitment paying it everything: under any number,
        //    refused.
        for (n, why) in [(0, "comes before commitment 1, the latest this device signed"),
                         (1, "already signed commitment 1 of the peer's as transaction"),
                         (2, "it leaves this wallet 1000 atoms of the channel, 599998 fewer than it tracks")] {
            let o = s.handle(&req(theft(&s, n)));
            println!("forget, setup, then peer commitment {n} paying us nothing: {}", outcome(&o));
            assert!(refusal(&o).starts_with("SIGN_REMOTE_COMMITMENT_TX refused: ") && refusal(&o).contains(why),
                    "{}", outcome(&o));
        }
        assert_eq!(policy::encode_channel_store(&s.store), before);
        assert_eq!(spent(&s), 0);
        // The channel is still the one it was: its next commitments sign.
        assert!(matches!(sign_remote(&mut s, 2, 399_000, 600_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(validate(&mut s, 2, 600_000, 399_000, 1_000), Outcome::Reply(_)));
        // Forgotten again and again, and across a restart, the same.
        forget(&mut s);
        forget(&mut s);
        let mut t = signer(Policy::Enforce);
        t.set_limits(s.limits.clone());
        assert_eq!(t.import_channels(&s.export_channels()), Ok(1));
        forget(&mut t);
        assert!(matches!(Setup::of(true).send(&mut t), Outcome::Reply(_)));
        assert!(refusal(&t.handle(&req(theft(&t, 3)))).contains("it leaves this wallet 1000 atoms"));
        // Permissive mode signs what it is asked, and still keeps the record.
        t.set_policy(Policy::Permissive);
        forget(&mut t);
        assert_eq!(st(&t).remote_signed.map(|r| r.0), Some(2));
    }

    /// After FORGET_CHANNEL and `setup_channel` the device knew of no
    /// revocation: it validated an old commitment of ours again, on the
    /// signature the peer gave when it was current, and signed it for
    /// broadcast, for the peer to take whole. The revocations are kept.
    #[test]
    fn forget_and_setup_do_not_revive_a_revoked_commitment() {
        let mut s = signer(Policy::Enforce);
        track(&mut s, true, &[]);
        // Commitment 0 gave us 900,000; by commitment 2 we have paid most
        // of it away, and 0 and 1 are revoked. The host kept commitment 0
        // and the peer's signature on it.
        let old = local_commitment(&s, 0, 900_000, 99_000, 1_000);
        let old_sig = funding_sig(&s, &old, &PEER_FUNDING_SECRET);
        assert!(matches!(s.handle(&req(validate_msg(&old, 0, &old_sig))), Outcome::Reply(_)));
        s.store.get_mut(&PEER, DBID).unwrap().pay = Default::default();
        for n in 1..=2 {
            assert!(matches!(validate(&mut s, n, 100_000, 899_000, 1_000), Outcome::Reply(_)));
        }
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 1), Outcome::Reply(_)));
        // What the sequence gave before: a device with no record validates
        // the old commitment and signs it for broadcast.
        let mut blank = signer(Policy::Enforce);
        track(&mut blank, true, &[]);
        assert!(matches!(blank.handle(&req(validate_msg(&old, 0, &old_sig))), Outcome::Reply(_)));
        assert!(matches!(blank.handle(&req(sign_commitment_msg(&blank, &old, 0))), Outcome::Reply(_)));

        let before = policy::encode_channel_store(&s.store);
        // 1. Forget, 2. set up again.
        forget(&mut s);
        assert!(matches!(Setup::of(true).send(&mut s), Outcome::Reply(_)));
        assert_eq!(st(&s).revoked_through, Some(1));
        // 3. Validate the revoked commitment on the peer's old signature.
        let o = s.handle(&req(validate_msg(&old, 0, &old_sig)));
        println!("forget, setup, then VALIDATE of revoked commitment 0: {}", outcome(&o));
        assert_eq!(refusal(&o), "VALIDATE_COMMITMENT_TX refused: commitment 0 is revoked (secrets \
            revealed through 1)");
        // 4. Sign it for broadcast, under its number or the current one.
        for claimed in [0, 2] {
            let o = s.handle(&req(sign_commitment_msg(&s, &old, claimed)));
            println!("forget, setup, then SIGN_COMMITMENT_TX of revoked commitment 0 (named {claimed}): {}",
                     outcome(&o));
            assert_eq!(refusal(&o), "SIGN_COMMITMENT_TX refused: commitment 0 is revoked (secrets \
                revealed through 1)");
        }
        assert_eq!(policy::encode_channel_store(&s.store), before);
        assert_eq!(st(&s).validated.iter().map(|v| v.0).collect::<Vec<_>>(), vec![2]);
        assert_eq!(st(&s).broadcast_from, None);
        // The current commitment is the one it signs.
        let current = local_commitment(&s, 2, 100_000, 899_000, 1_000);
        assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &current, 2))), Outcome::Reply(_)));
    }

    /// A channel the device signed a close of is retired when the node
    /// forgets it: the record stays, with its funding output, revocations,
    /// balance and broadcast mark, marked closed, and the device takes no
    /// commitment step and no `setup_channel` for it from then on, across
    /// restarts. Both sequences above fail against it at the first step.
    #[test]
    fn forgotten_closed_channel_is_kept_and_takes_no_step() {
        for unilateral in [false, true] {
            let mut s = paying_signer(true, 10_000, 600_000, 399_000);
            for n in 1..=2 {
                assert!(matches!(validate(&mut s, n, 600_000, 399_000, 1_000), Outcome::Reply(_)));
                assert!(matches!(sign_remote(&mut s, n, 399_000, 600_000, 1_000), Outcome::Reply(_)));
            }
            assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
            assert!(matches!(revoke(&mut s, 1), Outcome::Reply(_)));
            let ours = s.wallet_sweep_script(4, false);
            let closing = close(FUNDING_TXID, &[(ours.clone(), 600_500), (peer_script(), 399_000), (Vec::new(), 500)]);
            let current = local_commitment(&s, 2, 600_000, 399_000, 1_000);
            // The channel's funding output counts as one this device funds.
            let secrets = s.kernel().channel_secrets(&PEER, DBID);
            let funding_out = kernel::TxOutput {
                asset: [&[0x01u8][..], &[0x55; 32]].concat(),
                value: [&[0x01u8][..], &FUNDING.to_be_bytes()].concat(),
                nonce: vec![0x00],
                script: policy::p2wsh_spk(&s.kernel().funding_wscript(&s.kernel().pubkey_of(&secrets.funding), &point(&s, 5))),
            };
            assert!(matches!(s.funding_output(&FUNDING_TXID, 0, &funding_out, kernel::Network::Elements), Some(Ok(_))));
            // The close: a mutual one, or our commitment signed for broadcast.
            if unilateral {
                assert!(matches!(s.handle(&req(sign_commitment_msg(&s, &current, 2))), Outcome::Reply(_)));
                assert_eq!((st(&s).broadcast_from, st(&s).close_signed), (Some(2), false));
            } else {
                assert_eq!(sign_close(&mut s, &closing), Ok(()));
                assert_eq!((st(&s).broadcast_from, st(&s).close_signed), (None, true));
            }
            let live = st(&s).clone();
            s.take_channels_dirty();
            forget(&mut s);
            assert!(s.take_channels_dirty());
            // The record: all of it, and closed.
            let kept = st(&s).clone();
            assert!(kept.closed);
            assert_eq!((kept.funding_txid, kept.funding_txout, kept.funding_sats), (FUNDING_TXID, 0, FUNDING));
            assert_eq!((kept.revoked_through, kept.validated_through), (Some(1), Some(2)));
            assert_eq!((kept.broadcast_from, kept.close_signed), (live.broadcast_from, live.close_signed));
            assert_eq!((kept.validated.clone(), kept.pay.clone()), (live.validated.clone(), live.pay.clone()));
            assert_eq!((kept.local_split, kept.remote_split, kept.remote_signed),
                       (live.local_split, live.remote_split, live.remote_signed));
            assert!(!kept.predates_validation);
            // It no longer counts among the channels a payment must fit.
            assert!(s.store.assets().is_empty());
            // Forgetting it again changes nothing.
            forget(&mut s);
            assert!(!s.take_channels_dirty());

            let closed = "was closed and forgotten";
            let check = |s: &mut Signer| {
                let before = policy::encode_channel_store(&s.store);
                // SETUP_CHANNEL: the same parameters, or others.
                let o = Setup::of(true).send(s);
                println!("SETUP_CHANNEL for a closed channel: {}", outcome(&o));
                assert_eq!(refusal(&o), format!("SETUP_CHANNEL refused: channel {DBID} of peer 02020202 \
                    {closed}: this device keeps its record and sets up no channel under the same keys again"));
                let mut other = Setup::of(true);
                other.txid = [0x45; 32];
                assert!(refusal(&other.send(s)).contains(closed));
                // The peer's commitment as a new baseline.
                for n in [0, 2, 3] {
                    let o = s.handle(&req(sign_remote_msg(s, &peer_commitment(s, n, 0x21, 999_000, 0, 1_000), 0x21, n, &[])));
                    assert!(refusal(&o).starts_with("SIGN_REMOTE_COMMITMENT_TX refused: channel") &&
                            refusal(&o).contains(closed), "{}", outcome(&o));
                }
                // The honest next commitments, the peer's and ours.
                assert!(refusal(&sign_remote(s, 3, 399_000, 600_000, 1_000)).contains(closed));
                assert!(refusal(&validate(s, 3, 600_000, 399_000, 1_000)).contains(closed));
                // A revoked commitment of ours, validated and signed
                // again; and the unrevoked one for broadcast.
                let old = local_commitment(s, 0, 600_000, 399_000, 1_000);
                let o = s.handle(&req(validate_msg(&old, 0, &funding_sig(s, &old, &PEER_FUNDING_SECRET))));
                assert!(refusal(&o).starts_with("VALIDATE_COMMITMENT_TX refused: channel") && refusal(&o).contains(closed));
                for tx in [&old, &current] {
                    let o = s.handle(&req(sign_commitment_msg(s, tx, 2)));
                    assert!(refusal(&o).starts_with("SIGN_COMMITMENT_TX refused: channel") && refusal(&o).contains(closed));
                }
                // No secret, no close, no HTLC transaction of the peer's.
                assert!(refusal(&revoke(s, 2)).contains(closed));
                assert!(refusal(&revoke(s, 0)).contains(closed));
                assert!(refusal(&s.handle(&req(mutual_close_msg(s, &closing)))).contains(closed));
                assert!(refusal(&s.handle(&req(sign_commitment_msg(s, &closing, 7)))).contains(closed));
                let psbt = funding_psbt();
                let mut w = Writer::new(msg::HSMD_SIGN_REMOTE_HTLC_TX);
                w.u32(current.len() as u32);
                w.bytes(&current);
                w.u32(psbt.len() as u32);
                w.bytes(&psbt);
                w.u16(1);
                w.bytes(&[0x51]);
                w.bytes(&point(s, 9));
                w.bool(false);
                let o = s.handle(&req(w.into_vec()));
                assert!(refusal(&o).starts_with("SIGN_REMOTE_HTLC_TX refused: channel") && refusal(&o).contains(closed));
                // Its funding output is no longer one the device pays into.
                match s.funding_output(&FUNDING_TXID, 0, &funding_out, kernel::Network::Elements) {
                    Some(Err(e)) => assert!(e.contains(closed), "{e}"),
                    _ => panic!("a closed channel's funding output still counts"),
                }
                // Nor can the host arm it afresh from the node's data.
                assert_eq!(s.arm_channel(PEER, DBID, live.clone()), Ok(false));
                assert_eq!(policy::encode_channel_store(&s.store), before);
            };
            check(&mut s);
            // A restarted device holds the same record.
            let mut t = signer(Policy::Enforce);
            t.set_limits(s.limits.clone());
            assert_eq!(t.import_channels(&s.export_channels()), Ok(1));
            assert!(st(&t).closed);
            check(&mut t);
            // A snapshot's mark spreads to a record already there.
            let mut u = signer(Policy::Enforce);
            u.store.insert(PEER, DBID, live.clone());
            assert_eq!(u.import_channels(&s.export_channels()), Ok(0));
            assert!(st(&u).closed);
        }
    }

    /// The node also forgets channels the device signed no close of: an open
    /// abandoned before any commitment, whose record holds nothing and is
    /// dropped; and a channel its peer closed or whose funding never
    /// confirmed, which the device keeps as it is, since it cannot tell it
    /// from a live one. A channel that predates validation takes no step
    /// anyway, and is retired.
    #[test]
    fn forget_drops_only_a_record_that_holds_nothing() {
        // No such channel: answered, nothing to do.
        let mut s = signer(Policy::Enforce);
        forget(&mut s);
        assert!(!s.take_channels_dirty());
        // Set up and nothing more: dropped, and the keys are free for
        // another `setup_channel`, with other parameters too.
        track(&mut s, true, &peer_script());
        assert!(st(&s).untouched());
        s.take_channels_dirty();
        forget(&mut s);
        assert!(!s.has_channel(&PEER, DBID));
        assert!(s.take_channels_dirty());
        let mut other = Setup::of(false);
        other.txid = [0x45; 32];
        other.funding = 2 * FUNDING;
        assert!(matches!(other.send(&mut s), Outcome::Reply(_)));
        assert_eq!((st(&s).funding_txid, st(&s).funding_sats, st(&s).is_outbound), ([0x45; 32], 2 * FUNDING, Some(false)));
        // An untouched record is replaced by a later `setup_channel`, too.
        assert!(matches!(Setup::of(true).send(&mut s), Outcome::Reply(_)));
        assert_eq!((st(&s).funding_txid, st(&s).is_outbound), (FUNDING_TXID, Some(true)));

        // Each thing the device can learn makes the record one it keeps.
        let touched: [fn(&mut ChannelState); 6] = [
            |st| st.revoked_through = Some(0),
            |st| st.validated_through = Some(0),
            |st| st.remote_signed = Some((0, [7; 32])),
            |st| st.remote_split = Some((0, Split::default())),
            |st| st.pay.asset = Some(AssetKey::Btc),
            |st| st.clock_issuer = Some(([7; 32], 0)),
        ];
        for touch in touched {
            let mut s = signer(Policy::Enforce);
            track(&mut s, true, &[]);
            touch(s.store.get_mut(&PEER, DBID).unwrap());
            assert!(!st(&s).untouched());
            forget(&mut s);
            assert!(s.has_channel(&PEER, DBID) && !st(&s).closed);
        }

        // The first commitments exchanged, then the open abandoned (or the
        // peer closed the channel): no close of ours, so the record stays,
        // live, and the channel goes on if the node comes back to it.
        let mut s = paying_signer(false, 10_000, 300_000, 699_000);
        let before = policy::encode_channel_store(&s.store);
        s.take_channels_dirty();
        forget(&mut s);
        assert_eq!(policy::encode_channel_store(&s.store), before);
        assert!(!s.take_channels_dirty());
        assert!(matches!(sign_remote(&mut s, 1, 699_000, 300_000, 1_000), Outcome::Reply(_)));
        assert!(matches!(validate(&mut s, 1, 300_000, 699_000, 1_000), Outcome::Reply(_)));

        // A channel that predates validation: retired, and no longer among
        // those the wallet is told about.
        let mut s = paying_signer(false, 10_000, 300_000, 699_000);
        s.store.get_mut(&PEER, DBID).unwrap().predates_validation = true;
        assert_eq!(s.predating_channels().len(), 1);
        forget(&mut s);
        assert!(st(&s).closed && st(&s).predates_validation);
        assert!(s.predating_channels().is_empty());
        assert!(refusal(&Setup::of(false).send(&mut s)).contains("was closed and forgotten"));
        assert!(refusal(&revoke(&mut s, 0)).contains("was closed and forgotten"));
    }

    /// `setup_channel` for a channel the device already tracks replaced its
    /// parameters and kept what the device had learned under the old ones:
    /// with the funding amount raised, the fee this side pays as opener
    /// reads larger by as much, and a commitment giving the peer that much
    /// more left the tracked balance where it was. A frame naming other
    /// parameters is refused; the same ones are a re-send.
    #[test]
    fn setup_channel_does_not_replace_a_tracked_channels_parameters() {
        let mut s = paying_signer(true, 10_000_000, 600_000, 399_000);
        let recorded = policy::encode_channel_store(&s.store);
        // The re-send the proxy makes after every reconnect.
        s.take_channels_dirty();
        assert!(matches!(Setup::of(true).send(&mut s), Outcome::Reply(_)));
        assert_eq!(policy::encode_channel_store(&s.store), recorded);
        // The funding amount raised by 500,000.
        let mut raised = Setup::of(true);
        raised.funding = FUNDING + 500_000;
        let o = raised.send(&mut s);
        println!("SETUP_CHANNEL raising a tracked channel's funding amount: {}", outcome(&o));
        assert_eq!(refusal(&o), format!("SETUP_CHANNEL refused: it names another funding amount than \
            channel {DBID} of peer 02020202, which this device already tracks: a channel's parameters \
            are fixed when it is funded"));
        assert_eq!(st(&s).funding_sats, FUNDING);
        // So the commitment it was for is held to the real amount: 500,000
        // of ours to the peer is 500,000 missing.
        let o = sign_remote(&mut s, 1, 899_000, 100_000, 1_000);
        assert!(refusal(&o).contains("it leaves this wallet 101000 atoms of the channel, 499998 fewer than it tracks"),
                "{}", outcome(&o));
        // Each parameter, one at a time.
        let variants: Vec<(&str, Box<dyn Fn(&mut Setup)>)> = vec![
            ("funding outpoint", Box::new(|p| p.txid = [0x45; 32])),
            ("funding outpoint", Box::new(|p| p.txout = 1)),
            ("funding amount", Box::new(|p| p.funding = FUNDING - 1)),
            ("opener", Box::new(|p| p.outbound = false)),
            ("local to_self_delay", Box::new(|p| p.local_delay = 1)),
            ("remote to_self_delay", Box::new(|p| p.remote_delay = 2016)),
            ("remote revocation basepoint", Box::new(|p| p.keys[0] = 0x31)),
            ("remote payment basepoint", Box::new(|p| p.keys[1] = 0x31)),
            ("remote HTLC basepoint", Box::new(|p| p.keys[2] = 0x31)),
            ("remote delayed-payment basepoint", Box::new(|p| p.keys[3] = 0x31)),
            ("remote funding key", Box::new(|p| p.keys[4] = 0x31)),
            ("channel type (static_remotekey)", Box::new(|p| p.channel_type = vec![0x00, 0x00])),
            ("channel type (anchors)", Box::new(|p| p.channel_type = vec![0x40, 0x10, 0x00])),
            // Bits 172 (taproot covenant), 178 (symmetric) and 180 (settle
            // clock), beside static_remotekey's 12.
            ("channel type (taproot covenant, credit)",
             Box::new(|p| p.channel_type = [&[0x10u8][..], &[0u8; 19][..], &[0x10, 0x00][..]].concat())),
            ("channel type (symmetric)",
             Box::new(|p| p.channel_type = [&[0x04u8][..], &[0u8; 20][..], &[0x10, 0x00][..]].concat())),
            ("channel type (settle clock)",
             Box::new(|p| p.channel_type = [&[0x10u8][..], &[0u8; 20][..], &[0x10, 0x00][..]].concat())),
        ];
        for (what, change) in &variants {
            let mut p = Setup::of(true);
            change(&mut p);
            let o = p.send(&mut s);
            assert!(refusal(&o).starts_with(&format!("SETUP_CHANNEL refused: it names another {what} than channel")),
                    "{what}: {}", outcome(&o));
            assert_eq!(policy::encode_channel_store(&s.store), recorded, "{what}");
        }
        assert!(!s.take_channels_dirty());
        // In permissive mode the frame is answered, and the record stays.
        s.set_policy(Policy::Permissive);
        assert!(matches!(raised.send(&mut s), Outcome::Reply(_)));
        assert_eq!(policy::encode_channel_store(&s.store), recorded);
        s.set_policy(Policy::Enforce);
        // The channel goes on under the parameters it was funded with.
        assert!(matches!(sign_remote(&mut s, 1, 399_000, 600_000, 1_000), Outcome::Reply(_)));

        // A record armed from the node's data has seen no `setup_channel`:
        // its opener is unknown, and it takes it from the first one, with
        // what it had learned.
        let mut a = signer(Policy::Enforce);
        track(&mut a, true, &[]);
        let mut armed = st(&a).clone();
        armed.is_outbound = None;
        let mut a = signer(Policy::Enforce);
        assert_eq!(a.arm_channel(PEER, DBID, armed), Ok(true));
        assert!(matches!(revoke(&mut a, 0), Outcome::Reply(_)));
        assert!(matches!(Setup::of(true).send(&mut a), Outcome::Reply(_)));
        assert_eq!((st(&a).is_outbound, st(&a).revoked_through), (Some(true), Some(0)));
        // From then on the opener is fixed like the rest.
        assert!(refusal(&Setup::of(false).send(&mut a)).contains("it names another opener"));
    }
}

/// What a channel close paid this device (a peer's commitment's to_remote,
/// a mutual close output, a delayed sweep of our own commitment) is spent
/// only to the device's own scripts, with a fee within the payment limit.
#[cfg(test)]
mod close_output_spend_tests {
    use super::*;
    use crate::hsm_secret::HsmSecret;
    use crate::kernel::{Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};
    use crate::policy::Policy;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PEER: [u8; 33] = [0x02; 33];
    const DBID: u64 = 7;
    const GOLD: [u8; 32] = [0x47; 32];
    const CLOSE_TXID: [u8; 32] = [0x5c; 32];

    fn signer(policy: Policy) -> Signer {
        let seed = crate::kernel::bip39_seed(MNEMONIC, "");
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);
        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        let mut s = Signer::with_policy(secret, policy);
        s.kernel = Some(kernel);
        s.hsm_version = 6;
        s
    }

    fn compact(n: usize) -> Vec<u8> {
        compact_size(n)
    }

    fn rec(key: &[u8], val: &[u8]) -> Vec<u8> {
        let mut r = compact(key.len());
        r.extend_from_slice(key);
        r.extend_from_slice(&compact(val.len()));
        r.extend_from_slice(val);
        r
    }

    fn pset_key(t: u8) -> Vec<u8> {
        vec![0xfc, 0x04, 0x70, 0x73, 0x65, 0x74, t]
    }

    /// The key of a peer's-commitment output of channel (PEER, DBID): the
    /// static payment basepoint (no commitment point), as the C wallet
    /// records it for `option_static_remotekey` and `option_anchors`.
    fn payment_key(s: &Signer) -> (SecretKey, [u8; 33]) {
        let sk = s.kernel().channel_secrets(&PEER, DBID).payment;
        let pk = s.kernel().pubkey_of(&sk);
        (sk, pk)
    }

    fn to_remote_spk(s: &Signer, anchors: bool) -> Vec<u8> {
        let (_, pk) = payment_key(s);
        if anchors {
            policy::p2wsh_spk(&policy::to_remote_anchored_wscript(&pk, 1))
        } else {
            s.kernel().p2wpkh_scriptpubkey(&pk)
        }
    }

    fn foreign_spk() -> Vec<u8> {
        [0x00u8, 0x14].iter().copied().chain([0xeeu8; 20]).collect()
    }

    struct In {
        txid: [u8; 32],
        amount: u64,
        spk: Vec<u8>,
        keyindex: u32,
        close: Option<bool>, // Some(anchors) for a peer's-commitment output
    }

    /// An Elements v2 PSET spending `ins` (all GOLD) to `outs` (asset,
    /// amount, script; an empty script is the fee output). `blind` gives
    /// output 0 an ECDH pubkey, as a blinded output carries.
    fn pset(ins: &[In], outs: &[([u8; 32], u64, Vec<u8>)], blind: bool) -> Vec<u8> {
        let mut p = b"pset\xff".to_vec();
        p.extend(rec(&[0x02], &2u32.to_le_bytes()));
        p.extend(rec(&[0x03], &0u32.to_le_bytes()));
        p.extend(rec(&[0x04], &[ins.len() as u8]));
        p.extend(rec(&[0x05], &[outs.len() as u8]));
        p.push(0x00);
        for i in ins {
            let mut wu = vec![0x01u8];
            wu.extend_from_slice(&GOLD);
            wu.push(0x01);
            wu.extend_from_slice(&i.amount.to_be_bytes());
            wu.push(0x00);
            wu.extend(compact(i.spk.len()));
            wu.extend_from_slice(&i.spk);
            p.extend(rec(&[0x01], &wu));
            p.extend(rec(&[0x0e], &i.txid));
            p.extend(rec(&[0x0f], &0u32.to_le_bytes()));
            let seq: u32 = if i.close == Some(true) { 1 } else { 0xffff_fffd };
            p.extend(rec(&[0x10], &seq.to_le_bytes()));
            p.push(0x00);
        }
        for (n, (asset, amount, spk)) in outs.iter().enumerate() {
            p.extend(rec(&pset_key(0x02), asset));
            p.extend(rec(&[0x03], &amount.to_le_bytes()));
            p.extend(rec(&[0x04], spk));
            if blind && n == 0 {
                p.extend(rec(&pset_key(0x07), &[0x02; 33]));
            }
            p.push(0x00);
        }
        p
    }

    /// A Bitcoin v0 PSBT spending `ins` to `outs` (amount, script).
    fn psbt_v0(ins: &[In], outs: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(ins.len() as u8);
        for i in ins {
            t.extend_from_slice(&i.txid);
            t.extend_from_slice(&0u32.to_le_bytes());
            t.push(0x00);
            let seq: u32 = if i.close == Some(true) { 1 } else { 0xffff_fffd };
            t.extend_from_slice(&seq.to_le_bytes());
        }
        t.push(outs.len() as u8);
        for (amount, spk) in outs {
            t.extend_from_slice(&amount.to_le_bytes());
            t.extend(compact(spk.len()));
            t.extend_from_slice(spk);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        let mut p = b"psbt\xff".to_vec();
        p.extend(rec(&[0x00], &t));
        p.push(0x00);
        for i in ins {
            let mut wu = i.amount.to_le_bytes().to_vec();
            wu.extend(compact(i.spk.len()));
            wu.extend_from_slice(&i.spk);
            p.extend(rec(&[0x01], &wu));
            p.push(0x00);
        }
        for _ in outs {
            p.push(0x00);
        }
        p
    }

    fn withdrawal(ins: &[In], psbt: &[u8]) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SIGN_WITHDRAWAL);
        w.u16(ins.len() as u16);
        for i in ins {
            w.bytes(&i.txid);
            w.u32(0);
            w.u64(i.amount);
            w.u32(i.keyindex);
            w.bool(false);
            w.u16(i.spk.len() as u16);
            w.bytes(&i.spk);
            match i.close {
                None => w.bool(false),
                Some(anchors) => {
                    w.bool(true);
                    w.u64(DBID);
                    w.bytes(&PEER);
                    w.bool(false); // no commitment point: static payment key
                    w.bool(anchors);
                    w.u32(if anchors { 1 } else { 0 });
                }
            }
            w.bool(false);
        }
        w.u32(psbt.len() as u32);
        w.bytes(psbt);
        w.into_vec()
    }

    fn req(msg: Vec<u8>) -> Request {
        Request { is_main: true, node_id: [0u8; 33], dbid: 0, capabilities: 0, hsmd_msg: msg }
    }

    /// The PSBT a withdrawal reply carries.
    fn reply_psbt(o: Outcome) -> Vec<u8> {
        match o {
            Outcome::Reply(r) => {
                assert_eq!(u16::from_be_bytes([r[0], r[1]]), msg::HSMD_SIGN_WITHDRAWAL_REPLY);
                let n = u32::from_be_bytes([r[2], r[3], r[4], r[5]]) as usize;
                r[6..6 + n].to_vec()
            }
            _ => panic!("a withdrawal is always answered"),
        }
    }

    /// The partial signature for `pubkey` in `psbt`, if there is one.
    fn partial_sig(psbt: &[u8], pubkey: &[u8; 33]) -> Option<Vec<u8>> {
        let mut key = vec![34u8, 0x02];
        key.extend_from_slice(pubkey);
        let pos = psbt.windows(key.len()).position(|w| w == key.as_slice())?;
        let vp = pos + key.len();
        let n = psbt[vp] as usize;
        Some(psbt[vp + 1..vp + 1 + n].to_vec())
    }

    fn close_in(s: &Signer, anchors: bool, amount: u64) -> In {
        In { txid: [0x11; 32], amount, spk: to_remote_spk(s, anchors), keyindex: 0, close: Some(anchors) }
    }

    #[test]
    fn peers_commitment_output_spent_to_own_address_elements() {
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        for anchors in [false, true] {
            let ins = [close_in(&s, anchors, 500_000)];
            let psbt = pset(&ins, &[(GOLD, 499_000, own.clone()), (GOLD, 1_000, vec![])], false);
            let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
            assert_eq!(s.take_refusal(), None);
            let (sk, pk) = payment_key(&s);
            let sig = partial_sig(&out, &pk).expect("the close output is signed");
            // Over the Elements sighash of the transaction, with the channel's
            // payment key, the scriptCode the output's script needs.
            let tx = wire::reconstruct_elements_tx_from_pset(&psbt).unwrap();
            let code = if anchors {
                policy::to_remote_anchored_wscript(&pk, 1)
            } else {
                p2pkh_scriptcode(&kernel::hash160(&pk))
            };
            let mut v9 = [0u8; 9];
            v9[0] = 0x01;
            v9[1..].copy_from_slice(&500_000u64.to_be_bytes());
            let h = kernel::elements_sighash_sw_v0(&tx, 0, &code, &v9, SIGHASH_ALL);
            let der = s.kernel().sign_low_r_der_libwally_checked(&h, &sk, &pk).unwrap();
            assert_eq!(sig[..sig.len() - 1], der[..]);
            // The anchor channel's P2WSH: the witness script travels with it.
            assert_eq!(wire::psbt_input_has_key(&out, 0, &[0x05]), Some(anchors));
        }
    }

    #[test]
    fn peers_commitment_output_to_another_script_is_refused() {
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        let ins = [close_in(&s, false, 500_000)];
        // All of it elsewhere; and only part of it elsewhere, beside our own.
        for outs in [
            vec![(GOLD, 499_000, foreign_spk()), (GOLD, 1_000, vec![])],
            vec![(GOLD, 400_000, own.clone()), (GOLD, 99_000, foreign_spk()), (GOLD, 1_000, vec![])],
        ] {
            let psbt = pset(&ins, &outs, false);
            let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
            assert_eq!(out, psbt, "nothing is signed");
            let why = s.take_refusal().expect("a reason");
            assert!(why.starts_with("SIGN_WITHDRAWAL refused: output "), "{why}");
            assert!(why.contains("not one of this device's own scripts"), "{why}");
        }
        // A blinded output to our own script is refused too: its value could
        // be unblindable for us.
        let psbt = pset(&ins, &[(GOLD, 499_000, own.clone()), (GOLD, 1_000, vec![])], true);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(out, psbt);
        assert_eq!(s.take_refusal().unwrap(), "SIGN_WITHDRAWAL refused: output 0 is blinded");
        // Permissive signs it, as libhsmd does.
        let mut p = signer(Policy::Permissive);
        let psbt = pset(&ins, &[(GOLD, 499_000, foreign_spk()), (GOLD, 1_000, vec![])], false);
        let out = reply_psbt(p.handle(&req(withdrawal(&ins, &psbt))));
        assert!(partial_sig(&out, &payment_key(&p).1).is_some());
    }

    #[test]
    fn close_spend_fee_over_the_limit_is_refused() {
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Asset(GOLD), Some(5_000));
        s.set_limits(limits);
        let ins = [close_in(&s, false, 500_000)];
        let psbt = pset(&ins, &[(GOLD, 494_000, own.clone()), (GOLD, 6_000, vec![])], false);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(out, psbt);
        assert_eq!(
            s.take_refusal().unwrap(),
            format!(
                "SIGN_WITHDRAWAL refused: what it lets leave this device (its fee, what it pays \
                 an address its user approved, and what a channel it funds gives the peer), \
                 6000 atoms of {}, is over what this \
                 device's payment limit for that asset has left this period (5000 of 5000 \
                 atoms)",
                AssetKey::Asset(GOLD).display()
            )
        );
        // At the limit it is signed.
        let psbt = pset(&ins, &[(GOLD, 495_000, own), (GOLD, 5_000, vec![])], false);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert!(partial_sig(&out, &payment_key(&s).1).is_some());
        assert_eq!(s.take_refusal(), None);
    }

    #[test]
    fn mutual_close_output_is_a_close_output() {
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        let pk = s.kernel().bip86_child_pubkey(4);
        let wallet_in = |txid| In {
            txid,
            amount: 300_000,
            spk: s.kernel().p2wpkh_scriptpubkey(&pk),
            keyindex: 4,
            close: None,
        };
        let away = [(GOLD, 299_000, foreign_spk()), (GOLD, 1_000, vec![])];
        // Once the device signed that transaction as a mutual close, what it
        // pays the wallet goes only to the device's own scripts (as every
        // wallet coin does: `d45_*` below).
        let ins = [wallet_in(CLOSE_TXID)];
        assert!(s.store.record_close(CLOSE_TXID));
        let psbt = pset(&ins, &away, false);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(out, psbt);
        assert!(s.take_refusal().unwrap().contains("not one of this device's own scripts"));
        let out = reply_psbt(s.handle(&req(withdrawal(
            &ins,
            &pset(&ins, &[(GOLD, 299_000, own), (GOLD, 1_000, vec![])], false),
        ))));
        assert!(partial_sig(&out, &pk).is_some());
        // And the record survives the store's round trip.
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        t.import_channels(&blob).unwrap();
        assert!(t.store.is_close(&CLOSE_TXID));
    }

    #[test]
    fn peers_commitment_output_bitcoin() {
        let mut s = signer(Policy::Enforce);
        let own = s.kernel().bip86_p2tr_scriptpubkey(2);
        let ins = [close_in(&s, true, 100_000)];
        let psbt = psbt_v0(&ins, &[(99_000, own.clone())]);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(s.take_refusal(), None);
        let (sk, pk) = payment_key(&s);
        let sig = partial_sig(&out, &pk).expect("signed");
        let tx = wire::parse_bitcoin_tx(wire::psbt_global_unsigned_tx(&psbt).unwrap()).unwrap();
        let h = kernel::bitcoin_sighash_sw_v0(
            &tx, 0, &policy::to_remote_anchored_wscript(&pk, 1), &100_000u64.to_le_bytes(), SIGHASH_ALL);
        let der = s.kernel().sign_low_r_der_libwally_checked(&h, &sk, &pk).unwrap();
        assert_eq!(sig[..sig.len() - 1], der[..]);
        // To another script: refused.
        let psbt = psbt_v0(&ins, &[(60_000, own.clone()), (39_000, foreign_spk())]);
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        assert!(s.take_refusal().unwrap().contains("output 1 pays"));
        // A fee over the limit: refused (by a device that has not signed
        // this transaction yet; signing the same one again lets nothing more
        // leave, and is not charged again).
        let mut t = signer(Policy::Enforce);
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Btc, Some(800));
        t.set_limits(limits);
        let psbt = psbt_v0(&ins, &[(99_000, own)]);
        assert_eq!(reply_psbt(t.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        assert_eq!(
            t.take_refusal().unwrap(),
            "SIGN_WITHDRAWAL refused: what it lets leave this device (its fee, what it pays an \
             address its user approved, and what a channel it funds gives the peer), 1000 atoms \
             of btc, is over what this device's payment \
             limit for that asset has left this period (800 of 800 atoms)"
        );
    }

    #[test]
    fn a_close_output_of_another_channel_key_is_not_signed() {
        // The host names a channel whose key does not give the output's
        // script: nothing is signed for it.
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        let mut i = close_in(&s, false, 500_000);
        i.spk = foreign_spk();
        let ins = [i];
        let psbt = pset(&ins, &[(GOLD, 499_000, own), (GOLD, 1_000, vec![])], false);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(out, psbt);
    }

    /// A Class A sweep: SIGN_DELAYED_PAYMENT_TO_US of an Elements output.
    fn delayed_sweep(s: &Signer, in_amount: u64, out_asset: [u8; 32], out_amount: u64,
                     out_spk: &[u8]) -> Request {
        sweep_req(s, msg::HSMD_SIGN_DELAYED_PAYMENT_TO_US, in_amount, out_asset, out_amount, out_spk)
    }

    /// The same sweep as a penalty, SIGN_PENALTY_TO_US.
    fn penalty_sweep(s: &Signer, in_amount: u64, out_asset: [u8; 32], out_amount: u64,
                     out_spk: &[u8]) -> Request {
        sweep_req(s, msg::HSMD_SIGN_PENALTY_TO_US, in_amount, out_asset, out_amount, out_spk)
    }

    fn sweep_req(s: &Signer, t_msg: u16, in_amount: u64, out_asset: [u8; 32], out_amount: u64,
                 out_spk: &[u8]) -> Request {
        let _ = s;
        let (t, p) = sweep_req_parts(in_amount, out_asset, out_amount, out_spk);
        let mut w = Writer::new(t_msg);
        if t_msg == msg::HSMD_SIGN_PENALTY_TO_US {
            w.bytes(&[0x11; 32]); // the revocation secret
        } else {
            w.u64(0); // the commitment number
        }
        w.u32(t.len() as u32);
        w.bytes(&t);
        w.u32(p.len() as u32);
        w.bytes(&p);
        w.u16(1);
        w.bytes(&[0x51]);
        Request { is_main: false, node_id: PEER, dbid: DBID, capabilities: 0, hsmd_msg: w.into_vec() }
    }

    /// A one-input Elements sweep (tx, PSET): output 0 `out_amount` of
    /// `out_asset` to `out_spk`, the rest of the GOLD input as the fee.
    fn sweep_req_parts(in_amount: u64, out_asset: [u8; 32], out_amount: u64,
                       out_spk: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(&[0x33; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        t.push(0x02);
        for (asset, amount, spk) in [(out_asset, out_amount, out_spk.to_vec()),
                                     (GOLD, in_amount.saturating_sub(out_amount), vec![])] {
            t.push(0x01);
            t.extend_from_slice(&asset);
            t.push(0x01);
            t.extend_from_slice(&amount.to_be_bytes());
            t.push(0x00);
            t.extend(compact(spk.len()));
            t.extend_from_slice(&spk);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        let mut wu = vec![0x01u8];
        wu.extend_from_slice(&GOLD);
        wu.push(0x01);
        wu.extend_from_slice(&in_amount.to_be_bytes());
        wu.push(0x00);
        let in_spk = [0x00u8, 0x20].iter().copied().chain([0xab; 32]).collect::<Vec<u8>>();
        wu.extend(compact(in_spk.len()));
        wu.extend_from_slice(&in_spk);
        let mut p = b"pset\xff".to_vec();
        p.push(0x00);
        p.extend(rec(&[0x01], &wu));
        p.push(0x00);
        (t, p)
    }

    fn verdict(o: Outcome) -> Result<(), String> {
        match o {
            Outcome::Reply(_) => Ok(()),
            Outcome::Reject(r) => Err(r),
            Outcome::Sentinel => Err("sentinel".into()),
            Outcome::Fatal(m) => Err(m),
        }
    }

    #[test]
    fn delayed_sweep_lets_leave_at_most_the_limit() {
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Asset(GOLD), Some(5_000));
        s.set_limits(limits);
        // Output 0 keeps all but 5,000: signed.
        assert_eq!(verdict(s.handle(&delayed_sweep(&s, 400_000, GOLD, 395_000, &own))), Ok(()));
        // Output 0 keeps one atom: under SIGHASH_SINGLE|ANYONECANPAY the host
        // could add an output taking the rest. Refused.
        assert_eq!(
            verdict(s.handle(&delayed_sweep(&s, 400_000, GOLD, 1, &own))),
            Err(format!(
                "SIGN_DELAYED_PAYMENT_TO_US refused: what it lets leave this device, 399999 \
                 atoms of {}, is over this device's payment limit for that asset (5000 atoms)",
                AssetKey::Asset(GOLD).display()
            ))
        );
        // Output 0 in another asset: the host could balance it with a
        // worthless one and take the input. Refused.
        let other = [0x99; 32];
        let r = verdict(s.handle(&delayed_sweep(&s, 400_000, other, 400_000, &own))).unwrap_err();
        assert!(r.contains("output 0 is not in the channel's asset"), "{r}");
        // To another script: refused, as before.
        let r = verdict(s.handle(&delayed_sweep(&s, 400_000, GOLD, 395_000, &foreign_spk()))).unwrap_err();
        assert!(r.contains("pays a non-owned script"), "{r}");
        // Once the device knows the channel's asset (here `other`), that is
        // the asset held to, whatever the request names for the input (its
        // witness UTXO says GOLD; the signature does not commit to it).
        s.store.insert(PEER, DBID, channel_in(AssetKey::Asset(other)));
        let r = verdict(s.handle(&delayed_sweep(&s, 400_000, GOLD, 395_000, &own))).unwrap_err();
        assert!(r.contains(&format!("output 0 is not in the channel's asset {}",
                                    AssetKey::Asset(other).display())), "{r}");
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Asset(other), Some(5_000));
        s.set_limits(limits);
        assert_eq!(verdict(s.handle(&delayed_sweep(&s, 400_000, other, 395_000, &own))), Ok(()));
    }

    #[test]
    fn penalty_fee_is_held_to_the_limit() {
        // D45: a penalty races the cheating peer, and its fee is still at
        // most the limit (on Sequentia a fee goes to the block proposer).
        let mut s = signer(Policy::Enforce);
        let own = s.wallet_sweep_script(3, false);
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Asset(GOLD), Some(5_000));
        s.set_limits(limits);
        assert_eq!(
            verdict(s.handle(&penalty_sweep(&s, 400_000, GOLD, 300_000, &own))),
            Err(format!(
                "SIGN_PENALTY_TO_US refused: what it lets leave this device, 100000 atoms of {}, \
                 is over this device's payment limit for that asset (5000 atoms)",
                AssetKey::Asset(GOLD).display()
            ))
        );
        assert_eq!(verdict(s.handle(&penalty_sweep(&s, 400_000, GOLD, 395_000, &own))), Ok(()));
        // But it pays our own script, in the channel's asset.
        let r = verdict(s.handle(&penalty_sweep(&s, 400_000, [0x99; 32], 400_000, &own))).unwrap_err();
        assert!(r.starts_with("SIGN_PENALTY_TO_US refused: output 0 is not in the channel's asset"), "{r}");
        let r = verdict(s.handle(&penalty_sweep(&s, 400_000, GOLD, 395_000, &foreign_spk()))).unwrap_err();
        assert!(r.contains("pays a non-owned script"), "{r}");
    }

    // ---- D45: every wallet spend goes to the device's own scripts or into
    // ---- a channel it is opening, and what leaves is held to the limit ----

    /// An ordinary wallet coin of this device: P2WPKH of its key at `index`.
    fn wallet_coin(s: &Signer, txid: [u8; 32], index: u32, amount: u64) -> In {
        let pk = s.kernel().bip86_child_pubkey(index);
        In { txid, amount, spk: s.kernel().p2wpkh_scriptpubkey(&pk), keyindex: index, close: None }
    }

    fn gold_limit(s: &mut Signer, atoms: u64) {
        let mut limits = Limits::default();
        limits.per_asset.insert(AssetKey::Asset(GOLD), Some(atoms));
        limits.per_asset.insert(AssetKey::Btc, Some(atoms));
        s.set_limits(limits);
    }

    /// R9 F2, the reviewer's two hops turned around: the close output to the
    /// device's own script is signed (hop 1); the coin that makes is a wallet
    /// coin, and its spend to a foreign script is refused (hop 2), as is one
    /// to its own script whose fee is over what the limit leaves.
    #[test]
    fn r9_two_hop_is_refused_at_the_second_hop() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 5_000);
        let own = s.wallet_sweep_script(3, false);
        let ins = [close_in(&s, true, 500_000)];
        let psbt = pset(&ins, &[(GOLD, 499_000, own.clone()), (GOLD, 1_000, vec![])], false);
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(s.take_refusal(), None);
        assert!(partial_sig(&out, &payment_key(&s).1).is_some());
        println!("hop 1 (close output -> own index 3, fee 1000): SIGNED");
        let pk3 = s.kernel().bip86_child_pubkey(3);
        let hop2 = [In { txid: [0x22; 32], amount: 499_000, spk: own.clone(), keyindex: 3, close: None }];
        let psbt = pset(&hop2, &[(GOLD, 400_000, foreign_spk()), (GOLD, 99_000, vec![])], false);
        let out = reply_psbt(s.handle(&req(withdrawal(&hop2, &psbt))));
        assert_eq!(out, psbt, "hop 2 is not signed");
        assert!(partial_sig(&out, &pk3).is_none());
        let why = s.take_refusal().unwrap();
        println!("hop 2 (own -> foreign, fee 99000): {why}");
        assert!(why.starts_with("SIGN_WITHDRAWAL refused: output 0 pays 0014eeee"), "{why}");
        assert!(why.contains("which is not one of this device's own scripts nor the funding output"), "{why}");
        // To its own script with the same fee: over what the limit leaves.
        let psbt = pset(&hop2, &[(GOLD, 400_000, own.clone()), (GOLD, 99_000, vec![])], false);
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&hop2, &psbt)))), psbt);
        let why = s.take_refusal().unwrap();
        println!("hop 2 (own -> own, fee 99000): {why}");
        assert!(why.contains("99000 atoms of 4747"), "{why}");
        assert!(why.contains("has left this period (4000 of 5000 atoms)"), "{why}");
        // Every Bitcoin wallet coin too.
        let coin = [wallet_coin(&s, [0x23; 32], 5, 100_000)];
        let psbt = psbt_v0(&coin, &[(99_000, foreign_spk())]);
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&coin, &psbt)))), psbt);
        assert!(s.take_refusal().unwrap().contains("not one of this device's own scripts"));
    }

    /// The node's wallet coins may go home: a spend paying a script the wallet
    /// named is signed like one to the node's own, a script it did not name
    /// is still refused, and what reaches the wallet is not charged to the
    /// period's limit (only the fee is).
    #[test]
    fn withdrawal_to_an_approved_destination_is_signed() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 5_000);
        s.set_now(1_000);
        let wallet: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xBB; 20]).collect();
        let ins = [wallet_coin(&s, [0x51; 32], 4, 1_000_000)];
        let psbt = pset(&ins, &[(GOLD, 998_000, wallet.clone()), (GOLD, 2_000, vec![])], false);
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt, "not named yet: unsigned");
        let why = s.take_refusal().unwrap();
        println!("to the wallet's address before it is named: {why}");
        assert!(why.contains("which is not one of this device's own scripts"), "{why}");
        s.approve_close_destination(wallet.clone());
        assert_ne!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt, "named: signed");
        assert_eq!(s.take_refusal(), None);
        // Only the fee counts against the period.
        assert_eq!(s.store.ledger.spent_msat(&AssetKey::Asset(GOLD), 1_000, 86_400), 2_000_000);
        // A script it did not name, beside the named one, is still refused.
        let ins = [wallet_coin(&s, [0x52; 32], 4, 1_000_000)];
        let psbt = pset(&ins, &[(GOLD, 500_000, wallet.clone()), (GOLD, 498_000, foreign_spk()), (GOLD, 2_000, vec![])], false);
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        assert!(s.take_refusal().unwrap().starts_with("SIGN_WITHDRAWAL refused: output 1 pays 0014eeee"));
        // Bitcoin too.
        let coin = [wallet_coin(&s, [0x53; 32], 5, 100_000)];
        let psbt = psbt_v0(&coin, &[(99_000, wallet.clone())]);
        assert_ne!(reply_psbt(s.handle(&req(withdrawal(&coin, &psbt)))), psbt);
        assert_eq!(s.take_refusal(), None);
    }

    /// What withdrawals let leave counts against the period, like payments:
    /// a chain of self-transfers cannot spend the wallet on fees. The same
    /// transaction signed again is not charged again.
    #[test]
    fn d45_withdrawal_fees_count_against_the_period() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 5_000);
        s.set_now(1_000);
        let own = s.wallet_sweep_script(6, false);
        let gold = AssetKey::Asset(GOLD);
        let mut amount = 1_000_000u64;
        let mut signed = Vec::new();
        for hop in 0..3u8 {
            let ins = [wallet_coin(&s, [0x30 + hop; 32], 4, amount)];
            let psbt = pset(&ins, &[(GOLD, amount - 2_000, own.clone()), (GOLD, 2_000, vec![])], false);
            let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
            let why = s.take_refusal();
            println!("self-transfer {hop}, fee 2000: {}", why.clone().unwrap_or("SIGNED".into()));
            if hop < 2 {
                assert_eq!(why, None);
                assert_ne!(out, psbt);
                signed.push((ins, psbt));
            } else {
                assert_eq!(out, psbt);
                assert!(why.unwrap().contains("has left this period (1000 of 5000 atoms)"));
            }
            amount -= 2_000;
        }
        assert_eq!(s.store.ledger.spent_msat(&gold, 1_000, 86_400), 4_000_000);
        // The first again: signed, and not charged twice.
        let (ins, psbt) = &signed[0];
        assert_ne!(reply_psbt(s.handle(&req(withdrawal(ins, psbt)))), *psbt);
        assert_eq!(s.store.ledger.spent_msat(&gold, 1_000, 86_400), 4_000_000);
        // A period later the allowance is back.
        s.set_now(1_000 + 86_400);
        let ins = [wallet_coin(&s, [0x40; 32], 4, 500_000)];
        let psbt = pset(&ins, &[(GOLD, 498_000, own.clone()), (GOLD, 2_000, vec![])], false);
        assert_ne!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        // The charges survive the store's round trip.
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        t.import_channels(&blob).unwrap();
        assert_eq!(t.store.ledger.spent_msat(&gold, 1_000 + 86_400, 86_400), 2_000_000);
        // So does the record of what was charged: a restarted device asked
        // again for a signature the host never received (a lost link) signs
        // it without charging it again.
        gold_limit(&mut t, 5_000);
        t.set_now(1_000 + 86_400);
        let (ins, psbt) = &signed[1];
        assert_ne!(reply_psbt(t.handle(&req(withdrawal(ins, psbt)))), *psbt);
        assert_eq!(t.take_refusal(), None);
        assert_eq!(t.store.ledger.spent_msat(&gold, 1_000 + 86_400, 86_400), 2_000_000);
    }

    /// D45's third kind of output: an address outside this wallet that the
    /// device's user approved on the device for that spend. Refused until
    /// approved; signed within the approval, which pays one spend, waits a
    /// while for it, holds to its asset and amount, and is charged to the
    /// period's limit with the fee.
    #[test]
    fn d45_outside_address_needs_the_users_approval() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 1_000_000);
        s.set_now(1_000);
        let gold = AssetKey::Asset(GOLD);
        let outside = foreign_spk();
        let own = s.wallet_sweep_script(6, false);
        let spend = |coin: u8, pay: u64| {
            let ins = [In { txid: [coin; 32], amount: 1_000_000, spk: own.clone(), keyindex: 6, close: None }];
            let psbt = pset(&ins, &[(GOLD, pay, outside.clone()), (GOLD, 998_000 - pay, own.clone()), (GOLD, 2_000, vec![])], false);
            (ins, psbt)
        };
        let refused = |s: &mut Signer, ins: &[In], psbt: &[u8]| {
            assert_eq!(reply_psbt(s.handle(&req(withdrawal(ins, psbt)))), psbt, "returned unsigned");
            let why = s.take_refusal().expect("a reason");
            assert!(why.starts_with("SIGN_WITHDRAWAL refused: "), "{why}");
            why
        };
        let signed = |s: &mut Signer, ins: &[In], psbt: &[u8]| {
            assert_ne!(reply_psbt(s.handle(&req(withdrawal(ins, psbt)))), psbt, "signed");
            assert_eq!(s.take_refusal(), None);
        };

        // Not approved: refused, the host's word being no approval.
        let (ins, psbt) = spend(0x61, 300_000);
        let why = refused(&mut s, &ins, &psbt);
        println!("outside address, not approved: {why}");
        assert!(why.contains("which is not one of this device's own scripts nor the funding output"), "{why}");
        assert!(why.ends_with("and to an address its user approved on the device for that spend"), "{why}");

        // Approved in another asset: refused.
        s.approve_spend(outside.clone(), AssetKey::Asset([0x99; 32]), 300_000);
        let why = refused(&mut s, &ins, &psbt);
        println!("approved in another asset: {why}");
        assert!(why.contains(&format!("output 0 pays 300000 atoms of {} to 0014eeee", gold.display())), "{why}");
        assert!(why.contains(&format!("approved that address on the device only in {}",
                                      AssetKey::Asset([0x99; 32]).display())), "{why}");

        // Approved for less: refused.
        s.approve_spend(outside.clone(), gold, 299_999);
        let why = refused(&mut s, &ins, &psbt);
        println!("approved for less: {why}");
        assert!(why.ends_with("more than the 299999 its user approved on the device for that spend"), "{why}");

        // Approved for as much: signed, and what it pays the address is
        // charged with the fee.
        s.approve_spend(outside.clone(), gold, 300_000);
        signed(&mut s, &ins, &psbt);
        println!("approved for 300000: SIGNED");
        assert_eq!(s.store.ledger.spent_msat(&gold, 1_000, 86_400), 302_000_000);
        // The same transaction again: signed, charged once.
        signed(&mut s, &ins, &psbt);
        assert_eq!(s.store.ledger.spent_msat(&gold, 1_000, 86_400), 302_000_000);

        // The approval paid that spend: another transaction paying the same
        // address the same from another coin is refused, so the two cannot
        // both confirm. (The 299,999 one is still open, and too small.)
        let (ins2, psbt2) = spend(0x62, 300_000);
        let why = refused(&mut s, &ins2, &psbt2);
        assert!(why.ends_with("more than the 299999 its user approved on the device for that spend"), "{why}");
        s.cancel_spend_approvals();
        let why = refused(&mut s, &ins2, &psbt2);
        println!("a second spend on the used approval: {why}");
        assert!(why.contains("its user's approval on the device paid another spend"), "{why}");
        assert!(why.ends_with("which this device signed: an approval pays one spend"), "{why}");
        // The cancelled ones are gone; the used one stays, for its spend.
        assert_eq!(s.spend_approvals(), vec![(outside.clone(), gold, 300_000, true)]);
        signed(&mut s, &ins, &psbt);

        // Two outputs to the address count together against the approval.
        s.approve_spend(outside.clone(), gold, 400_000);
        let ins3 = [In { txid: [0x63; 32], amount: 1_000_000, spk: own.clone(), keyindex: 6, close: None }];
        let psbt3 = pset(&ins3, &[(GOLD, 250_000, outside.clone()), (GOLD, 250_000, outside.clone()),
                                  (GOLD, 498_000, own.clone()), (GOLD, 2_000, vec![])], false);
        let why = refused(&mut s, &ins3, &psbt3);
        println!("two outputs, 500000 in all: {why}");
        assert!(why.contains("output 0 pays 500000 atoms of"), "{why}");

        // An approval waits ten minutes for its spend.
        s.set_now(1_000 + SPEND_APPROVAL_SECS + 1);
        let psbt3 = pset(&ins3, &[(GOLD, 200_000, outside.clone()), (GOLD, 200_000, outside.clone()),
                                  (GOLD, 598_000, own.clone()), (GOLD, 2_000, vec![])], false);
        let why = refused(&mut s, &ins3, &psbt3);
        println!("approval expired: {why}");
        assert!(why.contains(&format!("its user's approval on the device expired: given {} s ago, it waits 600 s",
                                      SPEND_APPROVAL_SECS + 1)), "{why}");
        s.approve_spend(outside.clone(), gold, 400_000);
        signed(&mut s, &ins3, &psbt3);
        assert_eq!(s.store.ledger.spent_msat(&gold, s.now, 86_400), 704_000_000);

        // Within the approval but over what the limit has left: refused.
        s.approve_spend(outside.clone(), gold, 500_000);
        let (ins4, psbt4) = spend(0x64, 295_000);
        let why = refused(&mut s, &ins4, &psbt4);
        println!("approved, over the limit: {why}");
        assert!(why.contains("what it pays an address its user approved"), "{why}");
        assert!(why.contains("297000 atoms of"), "{why}");
        assert!(why.ends_with("has left this period (296000 of 1000000 atoms)"), "{why}");

        // Bitcoin: what it pays the address and the fee are charged.
        let mut b = signer(Policy::Enforce);
        gold_limit(&mut b, 1_000_000);
        b.set_now(5_000);
        let coin = [wallet_coin(&b, [0x65; 32], 5, 100_000)];
        let psbt = psbt_v0(&coin, &[(90_000, outside.clone())]);
        let why = refused(&mut b, &coin, &psbt);
        assert!(why.contains("not one of this device's own scripts"), "{why}");
        b.approve_spend(outside.clone(), AssetKey::Btc, 90_000);
        signed(&mut b, &coin, &psbt);
        assert_eq!(b.store.ledger.spent_msat(&AssetKey::Btc, 5_000, 86_400), 100_000_000);
        println!("bitcoin, approved 90000: SIGNED, 100000 charged (fee 10000)");
    }

    const REMOTE_FUNDING: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];

    /// The 2-of-2 funding script of channel (PEER, DBID): this device's
    /// funding key for it and `remote`.
    fn funding_spk(s: &Signer, remote: &[u8; 33]) -> Vec<u8> {
        let local = s.kernel().pubkey_of(&s.kernel().channel_secrets(&PEER, DBID).funding);
        policy::p2wsh_spk(&s.kernel().funding_wscript(&local, remote))
    }

    /// Channel (PEER, DBID) as `setup_channel` and openingd's validation of
    /// commitment 0 leave it when this side opens it at `txid`:`txout` for
    /// `funding`, giving this side `share` on commitment 0.
    fn opening(asset: AssetKey, txid: [u8; 32], txout: u16, funding: u64, share: u64) -> ChannelState {
        let mut st = channel_in(asset);
        st.is_outbound = Some(true);
        st.anchor_type = policy::AnchorType::None;
        st.funding_txid = txid;
        st.funding_txout = txout;
        st.funding_sats = funding;
        st.remote_funding = REMOTE_FUNDING;
        let sp = policy::Split { ours: share - 1_000, fee: 1_000, anchors: 0 };
        st.local_split = Some((0, sp));
        st.remote_split = Some((0, sp));
        st.validated_through = Some(0);
        st
    }

    /// A channel funding from a wallet coin (a close payout moved to the
    /// node's own address, as the LSP's consolidation leaves it): the funding
    /// output of a channel this side is opening is the one output besides
    /// its own scripts the device signs to, held to that channel exactly.
    #[test]
    fn d45_funding_output_of_a_channel_being_opened_elements() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 100_000);
        let gold = AssetKey::Asset(GOLD);
        let own = s.wallet_sweep_script(3, false);
        let fund = funding_spk(&s, &REMOTE_FUNDING);
        let ins = [wallet_coin(&s, [0x51; 32], 4, 2_000_000)];
        let outs = |f: Vec<u8>, amount: u64| {
            vec![(GOLD, amount, f), (GOLD, 1_998_000 - amount, own.clone()), (GOLD, 2_000, vec![])]
        };
        let psbt = pset(&ins, &outs(fund.clone(), 1_000_000), false);
        let txid = wire::unsigned_txid(&wire::reconstruct_elements_tx_from_pset(&psbt).unwrap()).unwrap();
        // No channel opening there: a foreign script.
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        let why = s.take_refusal().unwrap();
        println!("funding output, no channel set up: {why}");
        assert!(why.contains("output 0 pays 0020"), "{why}");
        assert!(why.contains("nor the funding output of a channel it is opening"), "{why}");

        let refused = |s: &mut Signer, st: ChannelState, psbt: &[u8]| -> String {
            s.store.insert(PEER, DBID, st);
            let out = reply_psbt(s.handle(&req(withdrawal(&ins, psbt))));
            assert_eq!(out, psbt);
            s.take_refusal().expect("refused")
        };
        let good = opening(gold, txid, 0, 1_000_000, 1_000_000);
        let cases: Vec<(&str, ChannelState, Vec<u8>, &str)> = vec![
            ("the peer opened it", { let mut c = good.clone(); c.is_outbound = Some(false); c }, psbt.clone(),
             "was not opened by this side"),
            ("no commitment validated", { let mut c = good.clone(); c.local_split = None; c }, psbt.clone(),
             "holds no commitment of channel 7 of peer 02020202 that the peer signed"),
            ("predating", { let mut c = good.clone(); c.predates_validation = true; c }, psbt.clone(),
             "predates validation"),
            ("another amount", { let mut c = good.clone(); c.funding_sats = 999_999; c }, psbt.clone(),
             "it pays 1000000, not channel 7 of peer 02020202's funding amount 999999"),
            ("another peer key", { let mut c = good.clone(); c.remote_funding = [0x03; 33]; c }, psbt.clone(),
             "does not pay its 2-of-2"),
            ("commitments in another asset", opening(AssetKey::Asset([0x99; 32]), txid, 0, 1_000_000, 1_000_000),
             psbt.clone(), "and channel 7 of peer 02020202's commitments are in 9999"),
            ("another output index", opening(gold, txid, 1, 1_000_000, 1_000_000), psbt.clone(),
             "nor the funding output of a channel it is opening"),
        ];
        for (what, st, p, expect) in cases {
            let why = refused(&mut s, st, &p);
            println!("funding output, {what}: {why}");
            assert!(why.contains(expect), "{what}: {why}");
        }
        // Blinded: refused before any channel is looked at.
        let blinded = pset(&ins, &outs(fund.clone(), 1_000_000), true);
        let why = refused(&mut s, good.clone(), &blinded);
        assert_eq!(why, "SIGN_WITHDRAWAL refused: output 0 is blinded");
        // The channel this side is opening, with nothing pushed: signed, and
        // only the fee is charged.
        s.store.insert(PEER, DBID, good.clone());
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(s.take_refusal(), None);
        assert!(partial_sig(&out, &s.kernel().bip86_child_pubkey(4)).is_some());
        assert_eq!(s.store.ledger.spent_msat(&gold, 0, 86_400), 2_000_000);
        println!("funding output of the channel being opened, no push: SIGNED, 2000 charged");
        // A push to the peer on commitment 0 leaves this device: within what
        // the limit leaves it is signed and charged; over it, refused.
        let mut t = signer(Policy::Enforce);
        gold_limit(&mut t, 100_000);
        t.store.insert(PEER, DBID, opening(gold, txid, 0, 1_000_000, 950_000));
        let out = reply_psbt(t.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(t.take_refusal(), None);
        assert_ne!(out, psbt);
        assert_eq!(t.store.ledger.spent_msat(&gold, 0, 86_400), 52_000_000);
        let mut u = signer(Policy::Enforce);
        gold_limit(&mut u, 100_000);
        let why = refused(&mut u, opening(gold, txid, 0, 1_000_000, 900_000), &psbt);
        println!("funding output, commitment 0 gives the peer 100000: {why}");
        assert!(why.contains("102000 atoms of 4747"), "{why}");
    }

    #[test]
    fn d45_funding_output_of_a_channel_being_opened_bitcoin() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 100_000);
        let own = s.kernel().bip86_p2tr_scriptpubkey(2);
        let fund = funding_spk(&s, &REMOTE_FUNDING);
        let ins = [wallet_coin(&s, [0x61; 32], 4, 2_000_000)];
        let psbt = psbt_v0(&ins, &[(1_000_000, fund.clone()), (997_000, own.clone())]);
        let txid = wire::bitcoin_txid(wire::psbt_global_unsigned_tx(&psbt).unwrap()).unwrap();
        assert_eq!(reply_psbt(s.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        assert!(s.take_refusal().unwrap().contains("nor the funding output"));
        s.store.insert(PEER, DBID, opening(AssetKey::Btc, txid, 0, 1_000_000, 1_000_000));
        let out = reply_psbt(s.handle(&req(withdrawal(&ins, &psbt))));
        assert_eq!(s.take_refusal(), None);
        assert_ne!(out, psbt);
        assert_eq!(s.store.ledger.spent_msat(&AssetKey::Btc, 0, 86_400), 3_000_000);
        // The same funding with a fee over what is left: refused.
        let mut t = signer(Policy::Enforce);
        gold_limit(&mut t, 2_000);
        t.store.insert(PEER, DBID, opening(AssetKey::Btc, txid, 0, 1_000_000, 1_000_000));
        assert_eq!(reply_psbt(t.handle(&req(withdrawal(&ins, &psbt)))), psbt);
        assert!(t.take_refusal().unwrap().contains("3000 atoms of btc"));
    }

    /// SIGN_ANCHORSPEND for channel (PEER, DBID): its anchor (330 sats) and
    /// the wallet coins `fee_ins`, to `outs`. The PSBT returned, and whether
    /// the anchor input was signed.
    fn anchor_spend(s: &mut Signer, fee_ins: &[In], outs: &[(u64, Vec<u8>)]) -> (Vec<u8>, Vec<u8>, bool) {
        let fpk = s.kernel().pubkey_of(&s.kernel().channel_secrets(&PEER, DBID).funding);
        let anchor = In {
            txid: [0xa0; 32],
            amount: 330,
            spk: policy::p2wsh_spk(&policy::anchor_wscript(&fpk)),
            keyindex: 0,
            close: None,
        };
        let all: Vec<In> = std::iter::once(anchor)
            .chain(fee_ins.iter().map(|i| In { txid: i.txid, amount: i.amount, spk: i.spk.clone(), keyindex: i.keyindex, close: None }))
            .collect();
        let psbt = psbt_v0(&all, outs);
        let w_msg = withdrawal(fee_ins, &psbt);
        let mut w = Writer::new(msg::HSMD_SIGN_ANCHORSPEND);
        w.bytes(&PEER);
        w.u64(DBID);
        w.bytes(&w_msg[2..]); // the utxos and the PSBT, as a withdrawal carries them
        let out = match s.handle(&req(w.into_vec())) {
            Outcome::Reply(r) => {
                assert_eq!(u16::from_be_bytes([r[0], r[1]]), msg::HSMD_SIGN_ANCHORSPEND_REPLY);
                let n = u32::from_be_bytes([r[2], r[3], r[4], r[5]]) as usize;
                r[6..6 + n].to_vec()
            }
            o => panic!("not answered: {}", verdict(o).unwrap_err()),
        };
        let signed = partial_sig(&out, &fpk).is_some();
        (psbt, out, signed)
    }

    /// D45 holds an anchor spend (a CPFP fee bump) as a withdrawal: its
    /// change goes to the device's own scripts, and its fee is at most the
    /// limit. A refused one comes back with nothing signed, the anchor too.
    #[test]
    fn d45_anchor_spend_goes_to_own_scripts() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 20_000);
        let own = s.kernel().bip86_p2tr_scriptpubkey(2);
        let coin = [wallet_coin(&s, [0x71; 32], 4, 100_000)];
        let (_, out, anchor_signed) = anchor_spend(&mut s, &coin, &[(90_330, own.clone())]);
        assert_eq!(s.take_refusal(), None);
        assert!(anchor_signed && partial_sig(&out, &s.kernel().bip86_child_pubkey(4)).is_some());
        println!("anchor spend, change to own script, fee 10000: SIGNED");
        let (psbt, out, anchor_signed) = anchor_spend(&mut s, &coin, &[(90_330, foreign_spk())]);
        assert_eq!(out, psbt);
        assert!(!anchor_signed);
        let why = s.take_refusal().unwrap();
        println!("anchor spend, change to a foreign script: {why}");
        assert!(why.starts_with("SIGN_ANCHORSPEND refused: output 0 pays 0014eeee"), "{why}");
        let (psbt, out, _) = anchor_spend(&mut s, &coin, &[(70_330, own)]);
        assert_eq!(out, psbt);
        let why = s.take_refusal().unwrap();
        println!("anchor spend, fee 30000 against 20000: {why}");
        assert!(why.contains("what it lets leave this device, 30000 atoms of btc, is over this \
                              device's payment limit for that asset (20000 atoms)"), "{why}");
    }

    /// SIGN_REMOTE_HTLC_TO_US: claim an HTLC output of the peer's commitment
    /// (after its timeout, or with the preimage), a non-anchor channel, so
    /// SIGHASH_ALL: what leaves is the fee output.
    fn htlc_claim(in_amount: u64, out_amount: u64, out_spk: &[u8]) -> Request {
        let mut r = sweep_req_parts(in_amount, GOLD, out_amount, out_spk);
        let mut w = Writer::new(msg::HSMD_SIGN_REMOTE_HTLC_TO_US);
        w.bytes(&REMOTE_FUNDING); // the peer's per-commitment point
        w.u32(r.0.len() as u32);
        w.bytes(&r.0);
        w.u32(r.1.len() as u32);
        w.bytes(&r.1);
        w.u16(1);
        w.bytes(&[0x51]);
        w.bool(false); // no anchors: SIGHASH_ALL
        r.0.clear();
        Request { is_main: false, node_id: PEER, dbid: DBID, capabilities: 0, hsmd_msg: w.into_vec() }
    }

    /// D45: an HTLC claim races the peer, and its fee is still at most the
    /// limit. The whole of an expired HTLC's value offered as fee: refused.
    #[test]
    fn d45_htlc_claim_fee_is_held_to_the_limit() {
        let mut s = signer(Policy::Enforce);
        gold_limit(&mut s, 5_000);
        let own = s.wallet_sweep_script(3, false);
        let r = verdict(s.handle(&htlc_claim(50_000, 0, &own))).unwrap_err();
        println!("expired HTLC of 50000, all of it as fee: {r}");
        assert_eq!(
            r,
            format!(
                "SIGN_REMOTE_HTLC_TO_US refused: what it lets leave this device, 50000 atoms of \
                 {}, is over this device's payment limit for that asset (5000 atoms)",
                AssetKey::Asset(GOLD).display()
            )
        );
        assert_eq!(verdict(s.handle(&htlc_claim(50_000, 45_000, &own))), Ok(()));
        println!("expired HTLC of 50000, fee 5000: SIGNED");
    }

    /// A channel record whose payment tracking names `asset`.
    fn channel_in(asset: AssetKey) -> ChannelState {
        ChannelState {
            funding_sats: 1_000_000,
            funding_txid: [0x44; 32],
            funding_txout: 0,
            local_to_self_delay: 144,
            remote_to_self_delay: 144,
            remote_revocation: [0x02; 33],
            remote_payment: [0x02; 33],
            remote_htlc: [0x02; 33],
            remote_delayed: [0x02; 33],
            remote_funding: [0x02; 33],
            option_static_remotekey: true,
            anchor_type: policy::AnchorType::ZeroFeeHtlc,
            option_tcov: false,
            is_outbound: Some(false),
            local_shutdown_script: Vec::new(),
            remote_shutdown_script: Vec::new(),
            local_shutdown_wallet_index: None,
            revoked_through: None,
            validated_through: None,
            local_split: None,
            remote_split: None,
            validated: Vec::new(),
            pay: crate::payments::PayTrack { asset: Some(asset), ..Default::default() },
            predates_validation: false,
            limits: None,
            peer_reached_reserve: false,
            option_credit: false,
            option_sym: false,
            lanes: Vec::new(),
            lanes_funding_checked: false,
            option_sym_lanes: None,
            option_sym_clock: false,
            clock_issuer: None,
            clock_seed: None,
            broadcast_from: None,
            remote_signed: None,
            local_signed: None,
            close_signed: false,
            closed: false,
            credit: None,
            credit_enforceable: None,
            swaps: Vec::new(),
        }
    }
}

/// The taproot-covenant channel type (`crate::taproot`): SIGN_TCOV_* signs
/// what lightningd builds and, in enforce mode, refuses a spend that pays
/// anywhere but the node's own scripts or the covenant's D; the claim's fee
/// coins sign once the claim was approved; the commitments validate against
/// the taproot trees.
#[cfg(test)]
mod tcov_tests {
    use super::*;
    use crate::hsm_secret::HsmSecret;
    use crate::kernel::{Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};
    use crate::policy::Policy;
    use crate::taproot::{self, Prevout, TcovKeys};
    use secp256k1::{Message, XOnlyPublicKey};

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PEER_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const PEER: [u8; 33] = [0x02; 33];
    const DBID: u64 = 7;
    const GOLD: [u8; 32] = [0x47; 32];
    const SILV: [u8; 32] = [0x53; 32];
    const GENESIS: [u8; 32] = [0xa5; 32];
    const N: u64 = 3;
    const X: u64 = 50_000;
    const CLTV: u32 = 700;
    const PAYMENT_HASH: [u8; 32] = [0x66; 32];
    const FEE_COIN: u64 = 20_000;

    fn signer(policy: Policy) -> Signer {
        let seed = crate::kernel::bip39_seed(MNEMONIC, "");
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);
        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        let mut s = Signer::with_policy(secret, policy);
        s.kernel = Some(kernel);
        s.hsm_version = 6;
        s.genesis = Some(GENESIS);
        s
    }

    /// The peer's basepoints: another seed's.
    fn peer_bp() -> [[u8; 33]; 5] {
        let seed = crate::kernel::bip39_seed(PEER_MNEMONIC, "");
        Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE).channel_basepoints(&[0x03; 33], 1)
    }

    fn channel() -> ChannelState {
        let bp = peer_bp();
        ChannelState {
            funding_sats: 1_000_000,
            funding_txid: [0x44; 32],
            funding_txout: 0,
            local_to_self_delay: 144,
            remote_to_self_delay: 12,
            remote_revocation: bp[0],
            remote_payment: bp[1],
            remote_htlc: bp[2],
            remote_delayed: bp[3],
            remote_funding: bp[4],
            option_static_remotekey: true,
            anchor_type: policy::AnchorType::None,
            option_tcov: true,
            is_outbound: Some(true),
            local_shutdown_script: Vec::new(),
            remote_shutdown_script: Vec::new(),
            local_shutdown_wallet_index: None,
            revoked_through: None,
            validated_through: None,
            local_split: None,
            remote_split: None,
            validated: Vec::new(),
            pay: crate::payments::PayTrack { asset: Some(AssetKey::Asset(GOLD)), ..Default::default() },
            predates_validation: false,
            limits: None,
            peer_reached_reserve: false,
            option_credit: false,
            option_sym: false,
            lanes: Vec::new(),
            lanes_funding_checked: false,
            option_sym_lanes: None,
            option_sym_clock: false,
            clock_issuer: None,
            clock_seed: None,
            broadcast_from: None,
            remote_signed: None,
            local_signed: None,
            close_signed: false,
            closed: false,
            credit: None,
            credit_enforceable: None,
            swaps: Vec::new(),
        }
    }

    fn tracked(policy: Policy) -> Signer {
        let mut s = signer(policy);
        s.store.insert(PEER, DBID, channel());
        s
    }

    /// The keys of our commitment `n`, derived here on their own.
    fn our_keys(s: &Signer, n: u64) -> ([u8; 33], TcovKeys) {
        let k = s.kernel();
        let sec = k.channel_secrets(&PEER, DBID);
        let point = k.per_commit_point_at(&sec.shaseed, n);
        let ours = k.channel_basepoints(&PEER, DBID);
        let peer = peer_bp();
        let keys = TcovKeys {
            revocation: k.derive_revocation_key_pub(&peer[0], &point).unwrap(),
            self_delayed: k.derive_simple_key_pub(&ours[3], &point).unwrap(),
            self_htlc: k.derive_simple_key_pub(&ours[2], &point).unwrap(),
            other_htlc: k.derive_simple_key_pub(&peer[2], &point).unwrap(),
            other_payment: peer[1],
        };
        (point, keys)
    }

    fn explicit(asset: &[u8; 32], v: u64) -> (Vec<u8>, Vec<u8>) {
        let mut a = vec![0x01];
        a.extend_from_slice(asset);
        let mut b = vec![0x01];
        b.extend_from_slice(&v.to_be_bytes());
        (a, b)
    }

    #[derive(Clone)]
    struct Spend {
        /// (txid, vout, asset, amount, script, sequence)
        ins: Vec<([u8; 32], u32, [u8; 32], u64, Vec<u8>, u32)>,
        /// (asset, amount, script); an empty script is a fee output.
        outs: Vec<([u8; 32], u64, Vec<u8>)>,
        locktime: u32,
    }

    impl Spend {
        fn tx(&self) -> Vec<u8> {
            let mut t = 2u32.to_le_bytes().to_vec();
            t.push(0x00);
            t.extend(compact_size(self.ins.len()));
            for (txid, vout, _, _, _, seq) in &self.ins {
                t.extend_from_slice(txid);
                t.extend_from_slice(&vout.to_le_bytes());
                t.push(0x00);
                t.extend_from_slice(&seq.to_le_bytes());
            }
            t.extend(compact_size(self.outs.len()));
            for (asset, v, spk) in &self.outs {
                let (a, b) = explicit(asset, *v);
                t.extend(a);
                t.extend(b);
                t.push(0x00);
                t.extend(compact_size(spk.len()));
                t.extend_from_slice(spk);
            }
            t.extend_from_slice(&self.locktime.to_le_bytes());
            t
        }

        fn pset(&self) -> Vec<u8> {
            self.pset_with(&[])
        }

        /// The PSET, with the previous transaction of each input `prev`
        /// names (`PSBT_IN_NON_WITNESS_UTXO`), as the node attaches a fee
        /// coin's.
        fn pset_with(&self, prev: &[(usize, Vec<u8>)]) -> Vec<u8> {
            let rec = |key: &[u8], val: &[u8]| {
                let mut r = compact_size(key.len());
                r.extend_from_slice(key);
                r.extend(compact_size(val.len()));
                r.extend_from_slice(val);
                r
            };
            let mut p = b"pset\xff".to_vec();
            p.extend(rec(&[0x02], &2u32.to_le_bytes()));
            p.extend(rec(&[0x03], &self.locktime.to_le_bytes()));
            p.extend(rec(&[0x04], &[self.ins.len() as u8]));
            p.extend(rec(&[0x05], &[self.outs.len() as u8]));
            p.push(0x00);
            for (j, (txid, vout, asset, v, spk, seq)) in self.ins.iter().enumerate() {
                let (a, b) = explicit(asset, *v);
                let mut wu = a;
                wu.extend(b);
                wu.push(0x00);
                wu.extend(compact_size(spk.len()));
                wu.extend_from_slice(spk);
                if let Some((_, raw)) = prev.iter().find(|(k, _)| *k == j) {
                    p.extend(rec(&[0x00], raw));
                }
                p.extend(rec(&[0x01], &wu));
                p.extend(rec(&[0x0e], txid));
                p.extend(rec(&[0x0f], &vout.to_le_bytes()));
                p.extend(rec(&[0x10], &seq.to_le_bytes()));
                p.push(0x00);
            }
            for (asset, v, spk) in &self.outs {
                p.extend(rec(&[0xfc, 0x04, 0x70, 0x73, 0x65, 0x74, 0x02], asset));
                p.extend(rec(&[0x03], &v.to_le_bytes()));
                p.extend(rec(&[0x04], spk));
                p.push(0x00);
            }
            p
        }

        /// The PSET byte for byte as lightningd sends a channel spend's fee
        /// coins to be signed (`sym_build`, `tcov_build`), as libwally
        /// serializes it: `create_psbt`'s global map (version, fallback
        /// locktime, counts, inputs and outputs modifiable); per input the
        /// previous transaction `prev` names, without its witness, as
        /// `wallet_psbt_add_prevtxs` attaches a fee coin's, then the
        /// witness_utxo, the final witness `witness` names (a channel input
        /// lightningd finished), the outpoint and a sequence that is not
        /// final; per output its amount, its script (empty for the fee)
        /// and its asset.
        fn node_pset(&self, prev: &[(usize, Vec<u8>)], witness: &[(usize, Vec<Vec<u8>>)]) -> Vec<u8> {
            let rec = |key: &[u8], val: &[u8]| {
                let mut r = compact_size(key.len());
                r.extend_from_slice(key);
                r.extend(compact_size(val.len()));
                r.extend_from_slice(val);
                r
            };
            let mut p = b"pset\xff".to_vec();
            p.extend(rec(&[0x02], &2u32.to_le_bytes()));
            p.extend(rec(&[0x03], &self.locktime.to_le_bytes()));
            p.extend(rec(&[0x04], &compact_size(self.ins.len())));
            p.extend(rec(&[0x05], &compact_size(self.outs.len())));
            p.extend(rec(&[0x06], &[0x03]));
            p.extend(rec(&[0xfb], &2u32.to_le_bytes()));
            p.push(0x00);
            for (j, (txid, vout, asset, v, spk, seq)) in self.ins.iter().enumerate() {
                if let Some((_, raw)) = prev.iter().find(|(k, _)| *k == j) {
                    p.extend(rec(&[0x00], raw));
                }
                let (a, b) = explicit(asset, *v);
                let mut wu = a;
                wu.extend(b);
                wu.push(0x00);
                wu.extend(compact_size(spk.len()));
                wu.extend_from_slice(spk);
                p.extend(rec(&[0x01], &wu));
                if let Some((_, items)) = witness.iter().find(|(k, _)| *k == j) {
                    let mut w = compact_size(items.len());
                    for item in items {
                        w.extend(compact_size(item.len()));
                        w.extend_from_slice(item);
                    }
                    p.extend(rec(&[0x08], &w));
                }
                p.extend(rec(&[0x0e], txid));
                p.extend(rec(&[0x0f], &vout.to_le_bytes()));
                if *seq != 0xffff_ffff {
                    p.extend(rec(&[0x10], &seq.to_le_bytes()));
                }
                p.push(0x00);
            }
            for (asset, v, spk) in &self.outs {
                p.extend(rec(&[0x03], &v.to_le_bytes()));
                p.extend(rec(&[0x04], spk));
                p.extend(rec(&[0xfc, 0x04, 0x70, 0x73, 0x65, 0x74, 0x02], asset));
                p.push(0x00);
            }
            p
        }

        fn prevouts(&self) -> Vec<Prevout> {
            self.ins
                .iter()
                .map(|(_, _, asset, v, spk, _)| {
                    let (a, b) = explicit(asset, *v);
                    Prevout { asset: a, value: b, script: spk.clone() }
                })
                .collect()
        }
    }

    fn wallet(s: &Signer) -> Vec<u8> {
        s.wallet_sweep_script(0, false)
    }

    /// Our offered HTLC on our commitment N, its tree, and D.
    fn offered(s: &Signer) -> (taproot::Tree2, Vec<u8>) {
        let (point, keys) = our_keys(s, N);
        let secp = s.kernel().secp();
        let tree = taproot::offered_tree(secp, &keys, &point, 12, &GOLD, &PAYMENT_HASH, CLTV, X).unwrap();
        let d = taproot::to_local_tree(secp, &keys, &point, 12).unwrap().script_pubkey();
        (tree, d)
    }

    /// A transaction whose output 1 pays `spk` `amount` atoms of `asset`
    /// (output 0 is someone else's), and its txid: the transaction that
    /// made a wallet coin, as the node's wallet keeps it.
    fn coin_tx(asset: &[u8; 32], amount: u64, spk: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(&[0x11; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        t.push(0x02);
        for (a, v, script) in [(&[0x99u8; 32], 7u64, &[0x51u8][..]), (asset, amount, spk)] {
            let (a, b) = explicit(a, v);
            t.extend(a);
            t.extend(b);
            t.push(0x00);
            t.extend(compact_size(script.len()));
            t.extend_from_slice(script);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        let txid = wire::parse_elements_tx_span_txid(&t);
        (t, txid)
    }

    /// The wallet's SILV fee coin: the transaction that made it and its
    /// txid (the coin is its output 1).
    fn fee_coin(s: &Signer) -> (Vec<u8>, [u8; 32]) {
        coin_tx(&SILV, FEE_COIN, &wallet(s))
    }

    /// `sp`'s PSET as the node sends it for its fee coins: input 1, the
    /// SILV fee coin, with the transaction that made it.
    fn proven(s: &Signer, sp: &Spend) -> Vec<u8> {
        sp.pset_with(&[(1, fee_coin(s).0)])
    }

    /// The covenant claim: the HTLC to D, a SILV fee coin, its change to the
    /// wallet and the fee.
    fn claim(s: &Signer, out0: Vec<u8>, fee: u64) -> Spend {
        let (tree, _) = offered(s);
        Spend {
            ins: vec![
                ([0xaa; 32], 2, GOLD, X, tree.script_pubkey(), 0xffff_fffe),
                (fee_coin(s).1, 1, SILV, FEE_COIN, wallet(s), 0xffff_fffd),
            ],
            outs: vec![(GOLD, X, out0), (SILV, FEE_COIN - fee, wallet(s)), (SILV, fee, Vec::new())],
            locktime: CLTV,
        }
    }

    fn tcov_msg(t: u16, head: &[u8], sp: &Spend, input: u32, tail: &[u8]) -> Request {
        let tx = sp.tx();
        let p = sp.pset();
        let mut w = Writer::new(t);
        w.bytes(head);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(p.len() as u32);
        w.bytes(&p);
        w.u32(input);
        w.bytes(tail);
        w.bytes(&PEER);
        w.u64(DBID);
        Request { is_main: true, node_id: [0x09; 33], dbid: 0, capabilities: 0, hsmd_msg: w.into_vec() }
    }

    fn leaf_tail(leaf: &[u8]) -> Vec<u8> {
        let mut t = (leaf.len() as u16).to_be_bytes().to_vec();
        t.extend_from_slice(leaf);
        t
    }

    fn local_htlc(s: &Signer, sp: &Spend) -> Request {
        let (tree, _) = offered(s);
        tcov_msg(msg::HSMD_SIGN_TCOV_LOCAL_HTLC, &N.to_be_bytes(), sp, 0, &leaf_tail(&tree.leaves[0]))
    }

    fn sig_of(o: &Outcome) -> [u8; 64] {
        match o {
            Outcome::Reply(r) => {
                assert_eq!(u16::from_be_bytes([r[0], r[1]]), msg::HSMD_SIGN_TCOV_REPLY);
                r[2..66].try_into().unwrap()
            }
            Outcome::Reject(r) => panic!("refused: {r}"),
            _ => panic!("no signature"),
        }
    }

    fn verifies(s: &Signer, sp: &Spend, input: usize, leaf: Option<&[u8]>, sig: &[u8; 64], key_x: &[u8]) -> bool {
        let sh = taproot::elements_sighash(&sp.tx_parsed(), &sp.prevouts(), input, leaf, 0, &GENESIS).unwrap();
        let sig = secp256k1::schnorr::Signature::from_slice(sig).unwrap();
        let key = XOnlyPublicKey::from_slice(key_x).unwrap();
        s.kernel().secp().verify_schnorr(&sig, &Message::from_digest(sh), &key).is_ok()
    }

    impl Spend {
        fn tx_parsed(&self) -> kernel::ElementsTx {
            wire::parse_elements_tx(&self.tx()).unwrap()
        }
    }

    fn refused(o: &Outcome) -> String {
        match o {
            Outcome::Reject(r) => r.clone(),
            Outcome::Reply(_) => panic!("signed"),
            _ => panic!("sentinel without a reason"),
        }
    }

    #[test]
    fn the_policy_d_is_the_one_the_trees_name() {
        let s = tracked(Policy::Enforce);
        let (point, _) = our_keys(&s, N);
        let (_, d) = offered(&s);
        let st = s.store.get(&PEER, DBID).unwrap();
        assert_eq!(policy::tcov_local_to_local(s.kernel(), &PEER, DBID, st, &point).unwrap(), d);
    }

    #[test]
    fn covenant_claim_signs_and_its_fee_coins_follow() {
        let mut s = tracked(Policy::Enforce);
        let (tree, d) = offered(&s);
        let sp = claim(&s, d, 1_000);
        let o = s.handle(&local_htlc(&s, &sp));
        let sig = sig_of(&o);
        let (_, keys) = our_keys(&s, N);
        assert!(verifies(&s, &sp, 0, Some(&tree.leaves[0]), &sig, &keys.self_htlc[1..]));

        // The fee coin: SIGN_HTLC_TX_MINGLE adds its partial signature. It
        // is a SILV coin beside a GOLD output that is not this device's, so
        // it comes with the transaction that made it.
        let psbt = proven(&s, &sp);
        let m = mingle_msg(&s, &sp, &psbt);
        match s.handle(&req(m)) {
            Outcome::Reply(r) => {
                let out = &r[6..];
                assert!(out.len() > psbt.len(), "no signature added");
                assert_eq!(s.refusal.borrow().as_ref(), None);
            }
            _ => panic!("mingle failed"),
        }
    }

    fn req(m: Vec<u8>) -> Request {
        Request { is_main: true, node_id: [0x09; 33], dbid: 0, capabilities: 0, hsmd_msg: m }
    }

    fn mingle_msg(s: &Signer, sp: &Spend, psbt: &[u8]) -> Vec<u8> {
        let _ = s;
        mingle_msg_coin(sp, psbt, 1)
    }

    /// SIGN_HTLC_TX_MINGLE for `sp`'s wallet coin, its input `j`.
    fn mingle_msg_coin(sp: &Spend, psbt: &[u8], j: usize) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SIGN_HTLC_TX_MINGLE);
        w.bytes(&PEER);
        w.u64(DBID);
        w.u16(1);
        let (txid, vout, _, v, spk, _) = &sp.ins[j];
        w.bytes(txid);
        w.u32(*vout);
        w.u64(*v);
        w.u32(0); // keyindex
        w.bool(false);
        w.u16(spk.len() as u16);
        w.bytes(spk);
        w.bool(false); // not a unilateral close
        w.bool(false); // not coinbase
        w.u32(psbt.len() as u32);
        w.bytes(psbt);
        w.into_vec()
    }

    #[test]
    fn fee_coins_of_an_unapproved_claim_stay_unsigned() {
        let mut s = tracked(Policy::Enforce);
        let (_, d) = offered(&s);
        let sp = claim(&s, d, 1_000);
        let psbt = sp.pset();
        match s.handle(&req(mingle_msg(&s, &sp, &psbt))) {
            Outcome::Reply(r) => assert_eq!(&r[6..], &psbt[..], "signed coins of a claim it never saw"),
            _ => panic!("no reply"),
        }
        let why = s.refusal.borrow().clone().unwrap();
        assert!(why.contains("SIGN_HTLC_TX_MINGLE refused") && why.contains("not one of this device's own scripts"), "{why}");
    }

    #[test]
    fn covenant_claim_paying_elsewhere_is_refused() {
        let mut s = tracked(Policy::Enforce);
        let (_, d) = offered(&s);
        // Output 0 to a script the host chose.
        let host: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xee; 20]).collect();
        let r = refused(&s.handle(&local_htlc(&s, &claim(&s, host, 1_000))));
        assert!(r.contains("SIGN_TCOV_LOCAL_HTLC refused: output 0 pays"), "{r}");
        // D of another commitment.
        let (point, keys) = our_keys(&s, N + 1);
        let other_d = taproot::to_local_tree(s.kernel().secp(), &keys, &point, 12).unwrap().script_pubkey();
        let r = refused(&s.handle(&local_htlc(&s, &claim(&s, other_d, 1_000))));
        assert!(r.contains("output 0 pays"), "{r}");
        // D, but at another index than the input's.
        let mut sp = claim(&s, wallet(&s), 1_000);
        sp.outs[1].2 = d.clone();
        let r = refused(&s.handle(&local_htlc(&s, &sp)));
        assert!(r.contains("output 1 pays"), "{r}");
        // A fee over the payment limit.
        let mut t = tracked(Policy::Enforce);
        let mut l = payments::Limits::default();
        l.default = payments::DefaultLimit::Atoms(500);
        t.set_limits(l);
        let r = refused(&t.handle(&local_htlc(&t, &claim(&t, d.clone(), 1_000))));
        assert!(r.contains("over this device's payment limit"), "{r}");
        // An untracked channel: D cannot be checked.
        let mut u = signer(Policy::Enforce);
        let r = refused(&u.handle(&local_htlc(&u, &claim(&u, d.clone(), 1_000))));
        assert!(r.contains("no tracked channel"), "{r}");
        // Permissive mode (the kill-switch) signs as asked.
        let mut p = tracked(Policy::Permissive);
        let host: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xee; 20]).collect();
        sig_of(&p.handle(&local_htlc(&p, &claim(&p, host, 1_000))));
    }

    #[test]
    fn a_blinded_or_proof_carrying_claim_is_refused() {
        let mut s = tracked(Policy::Enforce);
        let (tree, d) = offered(&s);
        let sp = claim(&s, d, 1_000);
        // The same transaction with a witness section whose output 0 carries
        // a range proof.
        let mut tx = sp.tx();
        tx[4] = 0x01;
        for _ in 0..sp.ins.len() {
            tx.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }
        tx.extend_from_slice(&[0x00, 0x01, 0xaa]);
        for _ in 1..sp.outs.len() {
            tx.extend_from_slice(&[0x00, 0x00]);
        }
        let p = sp.pset();
        let mut w = Writer::new(msg::HSMD_SIGN_TCOV_LOCAL_HTLC);
        w.u64(N);
        w.u32(tx.len() as u32);
        w.bytes(&tx);
        w.u32(p.len() as u32);
        w.bytes(&p);
        w.u32(0);
        w.bytes(&leaf_tail(&tree.leaves[0]));
        w.bytes(&PEER);
        w.u64(DBID);
        let r = refused(&s.handle(&req(w.into_vec())));
        assert!(r.contains("issuance or output proof"), "{r}");
    }

    #[test]
    fn sweeps_to_the_wallet_sign_and_a_foreign_one_does_not() {
        let mut s = tracked(Policy::Enforce);
        let (point, keys) = our_keys(&s, N);
        let tl = taproot::to_local_tree(s.kernel().secp(), &keys, &point, 12).unwrap();
        // The DELAY leaf of to_local, fee out of the output itself.
        let sweep = |out: Vec<u8>| Spend {
            ins: vec![([0xcc; 32], 0, GOLD, 300_000, tl.script_pubkey(), 12)],
            outs: vec![(GOLD, 299_000, out), (GOLD, 1_000, Vec::new())],
            locktime: 0,
        };
        let sp = sweep(wallet(&s));
        let m = tcov_msg(msg::HSMD_SIGN_TCOV_DELAYED_TO_US, &N.to_be_bytes(), &sp, 0, &leaf_tail(&tl.leaves[0]));
        let sig = sig_of(&s.handle(&m));
        assert!(verifies(&s, &sp, 0, Some(&tl.leaves[0]), &sig, &keys.self_delayed[1..]));
        let host: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xee; 20]).collect();
        let sp = sweep(host);
        let m = tcov_msg(msg::HSMD_SIGN_TCOV_DELAYED_TO_US, &N.to_be_bytes(), &sp, 0, &leaf_tail(&tl.leaves[0]));
        assert!(refused(&s.handle(&m)).contains("SIGN_TCOV_DELAYED_TO_US refused: output 0 pays"));
        // In another asset than the channel's.
        let mut sp = sweep(wallet(&s));
        sp.ins[0].2 = SILV;
        let m = tcov_msg(msg::HSMD_SIGN_TCOV_DELAYED_TO_US, &N.to_be_bytes(), &sp, 0, &leaf_tail(&tl.leaves[0]));
        assert!(refused(&s.handle(&m)).contains("not in the channel's asset"));
    }

    #[test]
    fn penalty_signs_the_key_path_of_the_output_it_names() {
        let mut s = tracked(Policy::Enforce);
        // A revoked commitment of the peer's: its per-commitment secret, and
        // its to_local keyed by our revocation basepoint.
        let secret = [0x31u8; 32];
        let k = s.kernel();
        let point = k.point_from_secret(&secret).unwrap();
        let ours = k.channel_basepoints(&PEER, DBID);
        let peer = peer_bp();
        let keys = TcovKeys {
            revocation: k.derive_revocation_key_pub(&ours[0], &point).unwrap(),
            self_delayed: k.derive_simple_key_pub(&peer[3], &point).unwrap(),
            self_htlc: k.derive_simple_key_pub(&peer[2], &point).unwrap(),
            other_htlc: k.derive_simple_key_pub(&ours[2], &point).unwrap(),
            other_payment: ours[1],
        };
        let tl = taproot::to_local_tree(k.secp(), &keys, &point, 144).unwrap();
        let sp = Spend {
            ins: vec![([0xdd; 32], 0, GOLD, 300_000, tl.script_pubkey(), 0xffff_fffd)],
            outs: vec![(GOLD, 299_000, wallet(&s)), (GOLD, 1_000, Vec::new())],
            locktime: 0,
        };
        let m = tcov_msg(msg::HSMD_SIGN_TCOV_PENALTY, &secret, &sp, 0, &tl.merkle_root);
        let sig = sig_of(&s.handle(&m));
        assert!(verifies(&s, &sp, 0, None, &sig, &tl.program));
        // The merkle root of another tree: no signature.
        let m = tcov_msg(msg::HSMD_SIGN_TCOV_PENALTY, &secret, &sp, 0, &[0x77; 32]);
        assert!(matches!(s.handle(&m), Outcome::Sentinel));
    }

    /// A taproot-covenant commitment validates against the trees; one with an
    /// HTLC output whose covenant names another value, or a BOLT 3 to_local,
    /// does not.
    #[test]
    fn tcov_commitments_validate_against_the_trees() {
        let s = tracked(Policy::Enforce);
        let st = s.store.get(&PEER, DBID).unwrap().clone();
        let (point, keys) = our_keys(&s, N);
        let secp = s.kernel().secp();
        let to_local = taproot::to_local_tree(secp, &keys, &point, 12).unwrap().script_pubkey();
        let to_remote = taproot::p2wpkh(&peer_bp()[1]);
        let off = taproot::offered_tree(secp, &keys, &point, 12, &GOLD, &PAYMENT_HASH, CLTV, X).unwrap();
        let htlcs = [Htlc { side: 0, amount_msat: X * 1000 + 999, payment_hash: PAYMENT_HASH, cltv_expiry: CLTV }];
        let commitment = |outs: Vec<(Vec<u8>, u64)>| {
            let mut t = 2u32.to_le_bytes().to_vec();
            t.push(0x00);
            t.push(0x01);
            t.extend_from_slice(&[0x44; 32]);
            t.extend_from_slice(&0u32.to_le_bytes());
            t.push(0x00);
            t.extend_from_slice(&0x8000_0000u32.to_le_bytes());
            t.extend(compact_size(outs.len()));
            for (spk, v) in &outs {
                let (a, b) = explicit(&GOLD, *v);
                t.extend(a);
                t.extend(b);
                t.push(0x00);
                t.extend(compact_size(spk.len()));
                t.extend_from_slice(spk);
            }
            t.extend_from_slice(&0x2000_0000u32.to_le_bytes());
            wire::parse_elements_tx(&t).unwrap()
        };
        let good = commitment(vec![
            (to_local.clone(), 600_000),
            (to_remote.clone(), 349_000),
            (off.script_pubkey(), X),
            (Vec::new(), 1_000),
        ]);
        let v = policy::validate_commitment(s.kernel(), &PEER, DBID, &st, Side::Local, &point, &htlcs, &good).unwrap();
        assert_eq!((v.split.ours, v.theirs, v.trimmed), (600_000, 349_000, 0));
        // The HTLC's covenant naming one atom less.
        let short = taproot::offered_tree(secp, &keys, &point, 12, &GOLD, &PAYMENT_HASH, CLTV, X - 1).unwrap();
        let bad = commitment(vec![
            (to_local.clone(), 600_000),
            (to_remote.clone(), 349_000),
            (short.script_pubkey(), X),
            (Vec::new(), 1_000),
        ]);
        let e = policy::validate_commitment(s.kernel(), &PEER, DBID, &st, Side::Local, &point, &htlcs, &bad).unwrap_err();
        assert!(e.contains("output 2 pays to a script not derivable"), "{e}");
        // A BOLT 3 to_local on this channel type.
        let bolt3 = policy::expected_htlc_tx_to_local(s.kernel(), &PEER, DBID, &st, Side::Local, &point).unwrap();
        let bad = commitment(vec![(bolt3, 600_000), (to_remote, 349_000), (off.script_pubkey(), X), (Vec::new(), 1_000)]);
        let e = policy::validate_commitment(s.kernel(), &PEER, DBID, &st, Side::Local, &point, &htlcs, &bad).unwrap_err();
        assert!(e.contains("output 0 pays to a script not derivable"), "{e}");
    }

    // ---- option_seq_credit: this device holds credit ----------------------

    /// The provider's channel secrets: the peer's (see `peer_bp`).
    fn provider_secrets() -> crate::kernel::ChannelSecrets {
        let seed = crate::kernel::bip39_seed(PEER_MNEMONIC, "");
        Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE).channel_secrets(&[0x03; 33], 1)
    }

    /// A credit channel the peer opened: it provides, this device holds.
    fn credit_channel() -> ChannelState {
        let mut st = channel();
        st.is_outbound = Some(false);
        st.option_credit = true;
        st
    }

    fn credit_tracked(policy: Policy) -> Signer {
        let mut s = signer(policy);
        s.store.insert(PEER, DBID, credit_channel());
        s
    }

    fn credit_params(s: &Signer) -> taproot::CreditParams {
        let st = credit_channel();
        let ours = s.kernel().channel_basepoints(&PEER, DBID);
        taproot::CreditParams::new(s.kernel().secp(), &st.funding_txid, st.funding_txout, &st.remote_funding, &ours[1])
            .unwrap()
    }

    /// The provider's note of `credit` for `hash`: BIP340 over the 72-byte
    /// message, with the credit key (its funding key, tweaked).
    fn sign_note(s: &Signer, credit: u64, hash: &[u8; 32]) -> [u8; 64] {
        use secp256k1::ffi::CPtr;
        let secp = s.kernel().secp();
        let f = provider_secrets().funding;
        let fpub = secp256k1::PublicKey::from_secret_key(secp, &f).serialize();
        let t = secp256k1::Scalar::from_be_bytes(taproot::tagged_hash("SeqLN/credit-key", &fpub)).unwrap();
        let kp = secp256k1::Keypair::from_secret_key(secp, &f.add_tweak(&t).unwrap());
        let msg = taproot::credit_note_msg(&credit_params(s).dtag, credit, hash);
        let mut sig = [0u8; 64];
        // SAFETY: live buffers of the lengths passed; a signing context.
        let ok = unsafe {
            secp256k1::ffi::secp256k1_schnorrsig_sign_custom(
                secp.ctx().as_ptr(),
                sig.as_mut_ptr(),
                msg.as_ptr(),
                msg.len(),
                kp.as_c_ptr(),
                std::ptr::null(),
            )
        };
        assert_eq!(ok, 1);
        sig
    }

    fn note_req(cid: [u8; 32], credit: u64, hash: &[u8; 32], sig: &[u8; 64], preimage: Option<[u8; 32]>) -> Request {
        let mut w = Writer::new(msg::HSMD_CREDIT_NOTE);
        w.bytes(&cid);
        w.u64(credit);
        w.bytes(hash);
        w.bytes(sig);
        match preimage {
            None => w.u8(0),
            Some(p) => {
                w.u8(1);
                w.bytes(&p);
            }
        }
        Request { is_main: false, node_id: PEER, dbid: DBID, capabilities: 0, hsmd_msg: w.into_vec() }
    }

    fn cid() -> [u8; 32] {
        let st = credit_channel();
        taproot::channel_id(&st.funding_txid, st.funding_txout)
    }

    fn held(s: &Signer) -> Option<policy::CreditNote> {
        s.store.get(&PEER, DBID).unwrap().credit
    }

    #[test]
    fn credit_notes_are_checked_and_the_latest_kept() {
        let mut s = credit_tracked(Policy::Enforce);
        let (x1, x2) = ([0x11u8; 32], [0x22u8; 32]);
        let (h1, h2) = (taproot::sha256(&x1), taproot::sha256(&x2));
        let (sig1, sig2) = (sign_note(&s, 20_000, &h1), sign_note(&s, 45_000, &h2));
        let ok = |o: Outcome| match o {
            Outcome::Reply(r) => assert_eq!(r, empty_reply(msg::HSMD_CREDIT_NOTE_REPLY)),
            Outcome::Reject(r) => panic!("refused: {r}"),
            _ => panic!("no reply"),
        };
        ok(s.handle(&note_req(cid(), 20_000, &h1, &sig1, Some(x1))));
        assert_eq!(held(&s).unwrap().credit, 20_000);
        // The second, cumulative, before its preimage is out; then with it.
        ok(s.handle(&note_req(cid(), 45_000, &h2, &sig2, None)));
        assert_eq!(held(&s).map(|n| (n.credit, n.preimage)), Some((45_000, None)));
        ok(s.handle(&note_req(cid(), 45_000, &h2, &sig2, Some(x2))));
        assert_eq!(held(&s).map(|n| (n.credit, n.preimage)), Some((45_000, Some(x2))));
        // A superseded note adds nothing.
        ok(s.handle(&note_req(cid(), 20_000, &h1, &sig1, Some(x1))));
        assert_eq!(held(&s).unwrap().credit, 45_000);

        // Refused: an overstated credit, a note for another channel, a
        // preimage that does not open the hash, a note not the provider's.
        let r = refused(&s.handle(&note_req(cid(), 99_000, &h2, &sig2, Some(x2))));
        assert!(r.contains("CREDIT_NOTE refused") && r.contains("not signed by the provider's credit key"), "{r}");
        let mut other = cid();
        other[0] ^= 1;
        let r = refused(&s.handle(&note_req(other, 45_000, &h2, &sig2, None)));
        assert!(r.contains("names another channel"), "{r}");
        let r = refused(&s.handle(&note_req(cid(), 45_000, &h2, &sig2, Some(x1))));
        assert!(r.contains("does not open"), "{r}");
        let mut forged = sig2;
        forged[10] ^= 1;
        let r = refused(&s.handle(&note_req(cid(), 45_000, &h2, &forged, None)));
        assert!(r.contains("not signed by the provider's credit key"), "{r}");
        assert_eq!(held(&s).map(|n| (n.credit, n.preimage)), Some((45_000, Some(x2))));
        // On a channel this device opened it provides nothing to hold.
        let mut p = credit_tracked(Policy::Enforce);
        p.store.get_mut(&PEER, DBID).unwrap().is_outbound = Some(true);
        let r = refused(&p.handle(&note_req(cid(), 45_000, &h2, &sig2, None)));
        assert!(r.contains("not a credit channel this device's side holds"), "{r}");
        // Not a credit channel.
        let mut t = tracked(Policy::Enforce);
        let r = refused(&t.handle(&note_req(cid(), 45_000, &h2, &sig2, None)));
        assert!(r.contains("not a credit channel"), "{r}");

        // The store keeps it (version 11), and the wallet reads it.
        let blob = s.export_channels();
        let mut u = signer(Policy::Enforce);
        assert_eq!(u.import_channels(&blob), Ok(1));
        let st = u.store.get(&PEER, DBID).unwrap();
        assert!(st.option_credit);
        assert_eq!(st.credit, held(&s));
        let notes = u.credit_notes();
        assert_eq!(notes.len(), 1);
        assert_eq!((notes[0].0, notes[0].1, notes[0].4.credit), (PEER, DBID, 45_000));
        // A setup_channel replayed after a reconnect keeps it.
        let mut again = credit_channel();
        again.merge_from(st);
        assert_eq!(again.credit.unwrap().credit, 45_000);
    }

    /// The provider's signature on a note says what it owes, not that its
    /// output can pay it. A note for more than that output holds can never
    /// be claimed, and the device acts on its highest note: kept, it stood
    /// in for the note that can be claimed, in the copy a wallet keeps for
    /// the claim, in every commitment (none could pay it) and in every
    /// close. It is refused, whatever it claims, and the notes held stay.
    #[test]
    fn a_note_for_more_than_the_providers_output_is_refused() {
        let mut s = credit_tracked(Policy::Enforce);
        let split = |ours: u64| Some((7, policy::Split { ours, fee: 1_000, anchors: 0 }));
        // Of the 1,000,000 funded, each commitment pays this side 300,000
        // and 1,000 in fee: the provider's output holds 699,000 at most.
        {
            let st = s.store.get_mut(&PEER, DBID).unwrap();
            st.local_split = split(300_000);
            st.remote_split = split(300_000);
        }
        let x = |b: u8| [b; 32];
        let note = |s: &Signer, credit: u64, b: u8| {
            let h = taproot::sha256(&x(b));
            note_req(cid(), credit, &h, &sign_note(s, credit, &h), Some(x(b)))
        };
        let enforceable = |s: &Signer| s.store.get(&PEER, DBID).unwrap().credit_enforceable.map(|n| n.credit);
        assert!(matches!(s.handle(&note(&s, 45_000, 1)), Outcome::Reply(_)));
        assert_eq!((held(&s).map(|n| n.credit), enforceable(&s)), (Some(45_000), Some(45_000)));

        // Signed by the provider, preimage and all: for the whole output
        // (a claim must leave something there), for more than it, for more
        // than the channel, for the most a note can say.
        for over in [699_000, 699_001, 1_000_000, 5_000_000, u64::MAX] {
            let r = refused(&s.handle(&note(&s, over, 2)));
            assert!(r.contains("CREDIT_NOTE refused"), "{r}");
            assert!(r.contains(&format!("cannot pay a note of {over}")) && r.contains("699000"), "{r}");
            assert_eq!((held(&s).map(|n| n.credit), enforceable(&s)), (Some(45_000), Some(45_000)));
        }
        let notes = s.credit_notes();
        assert_eq!(notes.iter().map(|n| n.4.credit).collect::<Vec<_>>(), vec![45_000]);
        // The commitments it held to the note it keeps still pass.
        assert!(policy::check_credit_floor(s.store.get(&PEER, DBID).unwrap(), 699_000).is_ok());
        assert_eq!(policy::credit_owed(s.store.get(&PEER, DBID).unwrap()), 45_000);

        // One atom less is a note the output can pay.
        assert!(matches!(s.handle(&note(&s, 698_999, 3)), Outcome::Reply(_)));
        assert_eq!((held(&s).map(|n| n.credit), enforceable(&s)), (Some(698_999), Some(698_999)));

        // Either commitment can reach the chain: the note is held to the
        // one that pays the provider less.
        for (local, remote) in [(300_000, 900_000), (900_000, 300_000)] {
            let mut t = credit_tracked(Policy::Enforce);
            {
                let st = t.store.get_mut(&PEER, DBID).unwrap();
                st.local_split = split(local);
                st.remote_split = split(remote);
            }
            let r = refused(&t.handle(&note(&t, 150_000, 4)));
            assert!(r.contains("cannot pay a note of 150000") && r.contains("99000"), "{r}");
            assert!(held(&t).is_none());
            assert!(matches!(t.handle(&note(&t, 98_999, 5)), Outcome::Reply(_)));
            assert_eq!(held(&t).map(|n| n.credit), Some(98_999));
        }

        // Outside enforce mode it is acknowledged, and still not kept.
        let mut p = credit_tracked(Policy::Permissive);
        {
            let st = p.store.get_mut(&PEER, DBID).unwrap();
            st.local_split = split(300_000);
            st.remote_split = split(300_000);
        }
        assert!(matches!(p.handle(&note(&p, u64::MAX, 6)), Outcome::Reply(_)));
        assert!(held(&p).is_none());
        // With no commitment recorded there is nothing to hold a note to.
        let mut n = credit_tracked(Policy::Enforce);
        assert!(matches!(n.handle(&note(&n, 800_000, 7)), Outcome::Reply(_)));
        assert_eq!(held(&n).map(|c| c.credit), Some(800_000));
    }

    fn credit_commitment(outs: Vec<(Vec<u8>, u64)>) -> kernel::ElementsTx {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(&[0x44; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        t.extend(compact_size(outs.len()));
        for (spk, v) in &outs {
            let (a, b) = explicit(&GOLD, *v);
            t.extend(a);
            t.extend(b);
            t.push(0x00);
            t.extend(compact_size(spk.len()));
            t.extend_from_slice(spk);
        }
        t.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        wire::parse_elements_tx(&t).unwrap()
    }

    /// The holder's commitment pays the provider's balance to the NUMS tree
    /// of CLAIM and PROVIDER, the provider's own to its tree with CLAIM; each
    /// names its own value. Once the device holds a note, neither may leave
    /// that output below the note's credit.
    #[test]
    fn credit_commitments_validate_against_the_trees_and_keep_the_floor() {
        // `s` takes the note; `ks`, the same seed, derives the keys.
        let mut s = credit_tracked(Policy::Enforce);
        let ks = credit_tracked(Policy::Enforce);
        let st = ks.store.get(&PEER, DBID).unwrap().clone();
        let secp = ks.kernel().secp();
        let cp = credit_params(&ks);
        let peer = peer_bp();

        // Ours (side Local): to_local as ever, the provider's output CLAIM +
        // PROVIDER after the delay we ask of it (144).
        let (point, keys) = our_keys(&ks, N);
        let to_local = taproot::to_local_tree(secp, &keys, &point, 12).unwrap().script_pubkey();
        let prov = |v: u64| taproot::credit_to_remote_spk(secp, &peer[1], 144, &cp, v).unwrap();
        let ours = |pv: u64, pspk: Vec<u8>| {
            credit_commitment(vec![(to_local.clone(), 300_000), (pspk, pv), (Vec::new(), 1_000)])
        };
        let v = policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Local, &point, &[], &ours(699_000, prov(699_000)))
            .unwrap();
        assert_eq!((v.split.ours, v.theirs), (300_000, 699_000));
        // The plain P2WPKH to_remote is not a credit channel's.
        let e = policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Local, &point, &[],
            &ours(699_000, taproot::p2wpkh(&peer[1]))).unwrap_err();
        assert!(e.contains("output 1 pays to a script not derivable"), "{e}");
        // A CLAIM naming another value than its output's: no claim would pay.
        let e = policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Local, &point, &[],
            &ours(699_000, prov(799_000))).unwrap_err();
        assert!(e.contains("output 1 pays to a script not derivable"), "{e}");
        // PROVIDER after another delay.
        let short = taproot::credit_to_remote_spk(secp, &peer[1], 12, &cp, 699_000).unwrap();
        assert!(policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Local, &point, &[], &ours(699_000, short))
            .is_err());

        // The provider's (side Remote): its to_local carries CLAIM.
        let secret = [0x31u8; 32];
        let rpoint = ks.kernel().point_from_secret(&secret).unwrap();
        let k = ks.kernel();
        let mine = k.channel_basepoints(&PEER, DBID);
        let rkeys = TcovKeys {
            revocation: k.derive_revocation_key_pub(&mine[0], &rpoint).unwrap(),
            self_delayed: k.derive_simple_key_pub(&peer[3], &rpoint).unwrap(),
            self_htlc: k.derive_simple_key_pub(&peer[2], &rpoint).unwrap(),
            other_htlc: k.derive_simple_key_pub(&mine[2], &rpoint).unwrap(),
            other_payment: mine[1],
        };
        let ptl = |v: u64| taproot::credit_to_local_spk(secp, &rkeys, &rpoint, 144, &cp, v).unwrap();
        let theirs = |pv: u64, pspk: Vec<u8>| {
            credit_commitment(vec![(pspk, pv), (taproot::p2wpkh(&mine[1]), 300_000), (Vec::new(), 1_000)])
        };
        let v = policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Remote, &rpoint, &[], &theirs(699_000, ptl(699_000)))
            .unwrap();
        assert_eq!((v.split.ours, v.theirs), (300_000, 699_000));
        let plain = taproot::to_local_tree(secp, &rkeys, &rpoint, 144).unwrap().script_pubkey();
        let e = policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Remote, &rpoint, &[], &theirs(699_000, plain))
            .unwrap_err();
        assert!(e.contains("output 0 pays to a script not derivable"), "{e}");

        // Holding a note of 450,000: an output of 449,999 cannot pay it.
        let x = [0x22u8; 32];
        let h = taproot::sha256(&x);
        let sig = sign_note(&ks, 450_000, &h);
        assert!(matches!(s.handle(&note_req(cid(), 450_000, &h, &sig, Some(x))), Outcome::Reply(_)));
        let st = s.store.get(&PEER, DBID).unwrap().clone();
        let low = |side: Side| {
            let (p, tx) = match side {
                Side::Local => (point, credit_commitment(vec![(to_local.clone(), 549_001), (prov(449_999), 449_999), (Vec::new(), 1_000)])),
                Side::Remote => (rpoint, credit_commitment(vec![(ptl(449_999), 449_999), (taproot::p2wpkh(&mine[1]), 549_001), (Vec::new(), 1_000)])),
            };
            policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, side, &p, &[], &tx)
        };
        for side in [Side::Local, Side::Remote] {
            let e = low(side).unwrap_err();
            assert!(e.contains("cannot pay the 450000 atoms of credit this device holds"), "{e}");
        }
        assert!(policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Local, &point, &[],
            &credit_commitment(vec![(to_local.clone(), 549_000), (prov(450_000), 450_000), (Vec::new(), 1_000)])).is_ok());
        // Trimmed away entirely: nothing pays the note.
        let e = policy::validate_commitment(ks.kernel(), &PEER, DBID, &st, Side::Local, &point, &[],
            &credit_commitment(vec![(to_local.clone(), 999_000), (Vec::new(), 1_000)])).unwrap_err();
        assert!(e.contains("cannot pay the 450000"), "{e}");
        // A channel this device opened: it would be the provider.
        let mut opened = st.clone();
        opened.is_outbound = Some(true);
        let e = policy::validate_commitment(ks.kernel(), &PEER, DBID, &opened, Side::Local, &point, &[], &ours(699_000, prov(699_000)))
            .unwrap_err();
        assert!(e.contains("holds credit, it does not provide it"), "{e}");
    }

    /// A mutual close pays the holder its balance and the note.
    #[test]
    fn a_close_must_pay_the_credit() {
        let mut st = credit_channel();
        st.local_split = Some((N, Split { ours: 300_000, fee: 1_000, anchors: 0 }));
        st.remote_split = Some((N, Split { ours: 300_000, fee: 1_000, anchors: 0 }));
        assert!(policy::check_close_balance(&st, Some(300_000), 699_000, 1_000).is_ok());
        st.credit = Some(policy::CreditNote { credit: 450_000, payment_hash: [1; 32], sig: [2; 64], preimage: None });
        let e = policy::check_close_balance(&st, Some(300_000), 699_000, 1_000).unwrap_err();
        assert!(e.contains("below its balance 750000"), "{e}");
        // The provider's output may not exceed the funding less what this
        // side is owed.
        let e = policy::check_close_balance(&st, Some(750_000), 250_001, 1_000).unwrap_err();
        assert!(e.contains("above its share 250000"), "{e}");
        assert!(policy::check_close_balance(&st, Some(750_000), 249_000, 1_000).is_ok());
    }

    /// A credit claim: input 0 the provider's output by CLAIM (no signature
    /// of the device's), the rest back to its script, the credit to this
    /// side's payment script, a SILV fee coin. Its fee coin signs; a claim
    /// whose outputs go elsewhere leaves it unsigned.
    #[test]
    fn a_credit_claims_fee_coin_signs_and_a_diverted_one_does_not() {
        let mut s = credit_tracked(Policy::Enforce);
        let cp = credit_params(&s);
        let peer = peer_bp();
        let prov = taproot::credit_to_remote_spk(&secp256k1::Secp256k1::new(), &peer[1], 144, &cp, 699_000).unwrap();
        let u = cp.holder_spk.clone();
        let w = wallet(&s);
        let coin = fee_coin(&s).1;
        let claim = |rest: (u64, Vec<u8>), paid: (u64, Vec<u8>)| Spend {
            ins: vec![
                ([0xaa; 32], 1, GOLD, 699_000, prov.clone(), 0xffff_fffd),
                (coin, 1, SILV, FEE_COIN, w.clone(), 0xffff_fffd),
            ],
            outs: vec![(GOLD, rest.0, rest.1), (GOLD, paid.0, paid.1), (SILV, FEE_COIN - 1_000, w.clone()), (SILV, 1_000, Vec::new())],
            locktime: 0,
        };
        let signs = |s: &mut Signer, sp: &Spend| {
            let psbt = proven(s, sp);
            match s.handle(&req(mingle_msg(s, sp, &psbt))) {
                Outcome::Reply(r) => r[6..].len() > psbt.len(),
                _ => panic!("no reply"),
            }
        };
        assert!(signs(&mut s, &claim((249_000, prov.clone()), (450_000, u.clone()))));
        // The credit paid to another script.
        let host: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0xee; 20]).collect();
        let mut t = credit_tracked(Policy::Enforce);
        assert!(!signs(&mut t, &claim((249_000, prov.clone()), (450_000, host.clone()))));
        // The rest paid to another script.
        let mut t = credit_tracked(Policy::Enforce);
        assert!(!signs(&mut t, &claim((249_000, host), (450_000, u.clone()))));
        // More back to the script than the input held (the fee coin's GOLD
        // would have to fund it).
        let mut t = credit_tracked(Policy::Enforce);
        assert!(!signs(&mut t, &claim((700_000, prov.clone()), (450_000, u.clone()))));
        // Not a credit channel.
        let mut t = tracked(Policy::Enforce);
        assert!(!signs(&mut t, &claim((249_000, prov.clone()), (450_000, u.clone()))));
    }

    // A symmetric channel of three assets (`option_seq_symmetric_lanes`):
    // lane 0 is the funding's 1_000_000 GOLD, lanes 1 and 2 hold COPR and
    // TIN, each its own output of the funding transaction.
    const COPR: [u8; 32] = [0x43; 32];
    const TIN: [u8; 32] = [0x54; 32];
    const MARK: [u8; 32] = [0x4d; 32];
    const LANE0: u64 = 1_000_000;
    const LANE1: u64 = 400_000;
    const LANE2: u64 = 250_000;

    fn asset33(id: &[u8; 32]) -> [u8; 33] {
        let mut a = [0x01; 33];
        a[1..].copy_from_slice(id);
        a
    }

    /// The symmetric channel: of three assets when `lanes`, whose further
    /// lanes this device learnt from the states it signed when `known`.
    fn sym_state(lanes: bool, known: bool) -> ChannelState {
        let mut st = channel();
        st.option_tcov = false;
        st.option_sym = true;
        st.option_sym_lanes = Some(lanes);
        if lanes && known {
            st.lanes = [(COPR, LANE1, 1), (TIN, LANE2, 2)]
                .iter()
                .map(|(a, sats, outnum)| policy::Lane {
                    asset: asset33(a),
                    sats: *sats,
                    outnum: Some(*outnum),
                    pay: Default::default(),
                })
                .collect();
        }
        st
    }

    fn sym_tracked(st: ChannelState) -> Signer {
        let mut s = signer(Policy::Enforce);
        s.store.insert(PEER, DBID, st);
        s
    }

    /// A taproot output no signature of this device's spends: a state's
    /// P(n), KO or the clock.
    fn covenant_spk(b: u8) -> Vec<u8> {
        [0x51u8, 0x20].iter().copied().chain([b; 32]).collect()
    }

    fn attacker() -> Vec<u8> {
        [0x00u8, 0x14].iter().copied().chain([0xee; 20]).collect()
    }

    /// One lane's settlement in `asset`, worth `total` atoms: this side's
    /// balance (`ours`), an HTLC this side offered when `htlc` is not 0,
    /// and the peer's balance.
    fn lane_settlement(s: &Signer, asset: [u8; 32], total: u64, ours: u64, htlc: u64) -> Vec<([u8; 32], u64, Vec<u8>)> {
        let secp = s.kernel().secp();
        let bp = s.kernel().channel_basepoints(&PEER, DBID);
        let peer = peer_bp();
        let mut outs = vec![(asset, ours, taproot::p2wpkh(&bp[1]))];
        if htlc > 0 {
            let tree = crate::sym::htlc_tree(secp, &bp[2], &peer[2], &PAYMENT_HASH, CLTV).unwrap();
            outs.push((asset, htlc, tree.script_pubkey()));
        }
        outs.push((asset, total - ours - htlc, taproot::p2wpkh(&peer[1])));
        outs
    }

    /// The wallet's fee coin of `asset`: its outpoint's txid (output 1).
    fn fee_coin_of(s: &Signer, asset: &[u8; 32]) -> [u8; 32] {
        coin_tx(asset, FEE_COIN, &wallet(s)).1
    }

    /// The unilateral settle of the channel of three assets: inputs 0 to 2
    /// are every lane's state output (SETTLE takes no signature), input 3
    /// the wallet's fee coin of `fee`. Its outputs are lane 0's settlement
    /// in GOLD (outputs 0 to 2), lane 1's in COPR (3 to 5) and lane 2's in
    /// TIN (6 and 7), then the coin's change to the wallet and the fee.
    fn lanes_settle(s: &Signer, fee: [u8; 32]) -> Spend {
        let mut outs = lane_settlement(s, GOLD, LANE0, 550_000, 50_000);
        outs.extend(lane_settlement(s, COPR, LANE1, 100_000, 30_000));
        outs.extend(lane_settlement(s, TIN, LANE2, 60_000, 0));
        outs.push((fee, FEE_COIN - 1_000, wallet(s)));
        outs.push((fee, 1_000, Vec::new()));
        Spend {
            ins: vec![
                ([0xb0; 32], 0, GOLD, LANE0, covenant_spk(0x5a), 144),
                ([0xb0; 32], 1, COPR, LANE1, covenant_spk(0x5a), 144),
                ([0xb0; 32], 2, TIN, LANE2, covenant_spk(0x5a), 144),
                (fee_coin_of(s, &fee), 1, fee, FEE_COIN, wallet(s), 0xffff_fffd),
            ],
            outs,
            locktime: 0,
        }
    }

    /// SIGN_HTLC_TX_MINGLE on `sp`, whose wallet coin is input `j`, with
    /// the transaction that made the coin when `proven`: Ok when the coin
    /// signs, else why not.
    fn coin_signs(s: &mut Signer, sp: &Spend, j: usize, proven: bool) -> Result<(), String> {
        let asset = sp.ins[j].2;
        let psbt = if proven { sp.pset_with(&[(j, coin_tx(&asset, FEE_COIN, &wallet(s)).0)]) } else { sp.pset() };
        mingle(s, sp, j, &psbt).map(|_| ())
    }

    /// SIGN_HTLC_TX_MINGLE on `psbt`, a PSET of `sp` whose wallet coin is
    /// input `j`: the PSET it returns when the coin signs, else why not.
    fn mingle(s: &mut Signer, sp: &Spend, j: usize, psbt: &[u8]) -> Result<Vec<u8>, String> {
        match s.handle(&req(mingle_msg_coin(sp, psbt, j))) {
            Outcome::Reply(r) if r[6..].len() > psbt.len() => {
                assert_eq!(s.refusal.borrow().as_ref(), None);
                Ok(r[6..].to_vec())
            }
            Outcome::Reply(r) => {
                assert_eq!(&r[6..], psbt, "a refused request gets its PSBT back unsigned");
                Err(s.refusal.borrow().clone().expect("a refusal says why"))
            }
            _ => panic!("no reply"),
        }
    }

    /// The settle of a channel of several assets spends every lane's state
    /// output at once and pays each lane's settlement (balances and HTLCs)
    /// in that lane's asset, beyond input 0's: its fee coin signs, in
    /// whichever asset it is, whether or not the device has learnt the
    /// lanes. So do the fee coins of a lane's kickoff, of the settle of a
    /// channel of one asset and of a settle-clock channel's settle.
    #[test]
    fn a_lanes_settles_fee_coin_signs_across_every_lane() {
        for known in [true, false] {
            for fee in [SILV, GOLD, COPR, TIN] {
                let mut s = sym_tracked(sym_state(true, known));
                let sp = lanes_settle(&s, fee);
                assert_eq!(coin_signs(&mut s, &sp, 3, true), Ok(()), "lanes known: {known}, fee in {:02x}", fee[0]);
            }
        }
        // The lanes in another order, inputs and settlements alike: no lane
        // needs to be input 0.
        let mut s = sym_tracked(sym_state(true, true));
        let mut sp = lanes_settle(&s, SILV);
        sp.ins.swap(0, 2);
        let mut outs = lane_settlement(&s, TIN, LANE2, 60_000, 0);
        outs.extend(lane_settlement(&s, COPR, LANE1, 100_000, 30_000));
        outs.extend(lane_settlement(&s, GOLD, LANE0, 550_000, 50_000));
        outs.extend(sp.outs.split_off(8));
        sp.outs = outs;
        assert_eq!(coin_signs(&mut s, &sp, 3, true), Ok(()));

        // Each lane's kickoff: its funding output alone to KO, in its asset.
        let w = wallet(&s);
        let coin = fee_coin_of(&s, &SILV);
        let fund = covenant_spk(0x44);
        let kickoff = |asset: [u8; 32], v: u64, vout: u32| Spend {
            ins: vec![([0x44; 32], vout, asset, v, fund.clone(), 0xffff_fffd), (coin, 1, SILV, FEE_COIN, w.clone(), 0xffff_fffd)],
            outs: vec![(asset, v, covenant_spk(0x6b)), (SILV, FEE_COIN - 1_000, w.clone()), (SILV, 1_000, Vec::new())],
            locktime: 0,
        };
        for (asset, v, vout) in [(GOLD, LANE0, 0), (COPR, LANE1, 1), (TIN, LANE2, 2)] {
            assert_eq!(coin_signs(&mut s, &kickoff(asset, v, vout), 1, true), Ok(()), "lane in {:02x}", asset[0]);
        }

        // A channel of one asset: its settle spends one state output.
        let mut s = sym_tracked(sym_state(false, false));
        let mut outs = lane_settlement(&s, GOLD, LANE0, 550_000, 50_000);
        outs.extend([(SILV, FEE_COIN - 1_000, w.clone()), (SILV, 1_000, Vec::new())]);
        let sp = Spend {
            ins: vec![([0xb0; 32], 0, GOLD, LANE0, covenant_spk(0x5a), 144), (coin, 1, SILV, FEE_COIN, w.clone(), 0xffff_fffd)],
            outs,
            locktime: 0,
        };
        assert_eq!(coin_signs(&mut s, &sp, 1, true), Ok(()));

        // A settle-clock channel: the state's marker stays where it is and
        // the clock's capacity pays the settlement.
        let mut st = sym_state(false, false);
        st.option_sym_clock = true;
        let mut s = sym_tracked(st);
        let mut outs = vec![(MARK, 1, covenant_spk(0x5a))];
        outs.extend(lane_settlement(&s, GOLD, LANE0, 550_000, 50_000));
        outs.extend([(SILV, FEE_COIN - 1_000, w.clone()), (SILV, 1_000, Vec::new())]);
        let sp = Spend {
            ins: vec![
                ([0xb0; 32], 0, MARK, 1, covenant_spk(0x5a), 0),
                ([0xb1; 32], 1, GOLD, LANE0, covenant_spk(0x6c), 144),
                (coin, 1, SILV, FEE_COIN, w, 0xffff_fffd),
            ],
            outs,
            locktime: 0,
        };
        assert_eq!(coin_signs(&mut s, &sp, 2, true), Ok(()));
    }

    /// A settle of several assets passes on what its lanes hold and none of
    /// the fee coin: an output beside the lanes' settlements, a change
    /// diverted, an output a lane does not pay, a lane claimed to hold more
    /// than its funding, a lane spent twice or an input of no lane leave the
    /// fee coin unsigned.
    #[test]
    fn a_lanes_settle_that_diverts_the_fee_coin_is_refused() {
        let beside = "neither one of this device's own scripts nor one of the outputs the channel's spend passes";
        let foreign = "not one of this device's own scripts nor the funding output of a channel";
        for known in [true, false] {
            for fee in [SILV, GOLD, COPR, TIN] {
                let mut s = sym_tracked(sym_state(true, known));
                // An output to someone else after the lanes' settlements,
                // paid from the coin's change.
                let mut sp = lanes_settle(&s, fee);
                sp.outs[8].1 -= 5_000;
                sp.outs.insert(8, (fee, 5_000, attacker()));
                let e = coin_signs(&mut s, &sp, 3, true).unwrap_err();
                assert!(e.contains("SIGN_HTLC_TX_MINGLE refused") && e.contains(beside), "{e}");
                // The change itself to someone else.
                let mut sp = lanes_settle(&s, fee);
                sp.outs[8].2 = attacker();
                let e = coin_signs(&mut s, &sp, 3, true).unwrap_err();
                assert!(e.contains(beside), "{e}");
            }
            // An output in lane 1's asset after lane 1's settlement, which
            // lane 1 does not pay: the COPR fee coin would.
            let mut s = sym_tracked(sym_state(true, known));
            let mut sp = lanes_settle(&s, COPR);
            sp.outs[8].1 -= 5_000;
            sp.outs.insert(6, (COPR, 5_000, attacker()));
            let e = coin_signs(&mut s, &sp, 3, true).unwrap_err();
            assert!(e.contains(foreign), "{e}");
        }

        // Lane 1 claimed to hold 19_000 atoms more than it does, which an
        // output to someone else among lane 1's takes, so that the COPR fee
        // coin pays it. A device that knows the lanes refuses the claim; one
        // that does not finds the coin does not come back.
        let inflated = |s: &Signer| {
            let mut sp = lanes_settle(s, COPR);
            sp.ins[1].3 = LANE1 + 19_000;
            sp.outs.remove(8);
            sp.outs.insert(6, (COPR, 19_000, attacker()));
            sp
        };
        let mut s = sym_tracked(sym_state(true, true));
        let sp = inflated(&s);
        let e = coin_signs(&mut s, &sp, 3, true).unwrap_err();
        assert!(e.contains(foreign), "{e}");
        let mut s = sym_tracked(sym_state(true, false));
        let e = coin_signs(&mut s, &sp, 3, true).unwrap_err();
        assert!(e.contains("bring 20000 atoms, of which 1000 come back"), "{e}");
        // Without the transaction that made it, the coin may be lane 1's.
        let e = coin_signs(&mut s, &sp, 3, false).unwrap_err();
        assert!(e.contains("bring 20000 atoms") && e.contains("input 3 carries no previous transaction"), "{e}");
        // The same on a channel of one asset, with the claim on input 0.
        let mut s = sym_tracked(sym_state(false, false));
        let w = wallet(&s);
        let mut outs = lane_settlement(&s, GOLD, LANE0, 550_000, 50_000);
        outs.extend([(GOLD, 19_000, attacker()), (GOLD, 1_000, Vec::new())]);
        let sp = Spend {
            ins: vec![
                ([0xb0; 32], 0, GOLD, LANE0 + 19_000, covenant_spk(0x5a), 144),
                (fee_coin_of(&s, &GOLD), 1, GOLD, FEE_COIN, w, 0xffff_fffd),
            ],
            outs,
            locktime: 0,
        };
        let e = coin_signs(&mut s, &sp, 1, true).unwrap_err();
        assert!(e.contains("bring 20000 atoms, of which 1000 come back"), "{e}");

        // Lane 1 spent twice: a second COPR input claimed as lane 1's state
        // output, its value to someone else.
        let mut s = sym_tracked(sym_state(true, true));
        let mut sp = lanes_settle(&s, SILV);
        sp.ins.insert(3, ([0xb1; 32], 1, COPR, LANE1, covenant_spk(0x5a), 144));
        sp.outs.insert(6, (COPR, LANE1, attacker()));
        let e = coin_signs(&mut s, &sp, 4, true).unwrap_err();
        assert!(e.contains(foreign), "{e}");
        // An input of no lane, in the fee coin's asset, whose claimed value
        // passes on to someone else beside the coin's change.
        let mut sp = lanes_settle(&s, SILV);
        sp.ins.insert(3, ([0xb1; 32], 3, SILV, FEE_COIN, covenant_spk(0x5a), 144));
        sp.outs.insert(8, (SILV, FEE_COIN, attacker()));
        let e = coin_signs(&mut s, &sp, 4, true).unwrap_err();
        assert!(e.contains(foreign), "{e}");
        // Lane 0 claimed in a further lane's asset.
        let mut sp = lanes_settle(&s, SILV);
        sp.ins[0].2 = TIN;
        let e = coin_signs(&mut s, &sp, 3, true).unwrap_err();
        assert!(e.contains(foreign), "{e}");
    }

    /// A state output's witness as lightningd finishes it before asking for
    /// the fee coins' signatures: SETTLE takes no signature, only its leaf
    /// and control block.
    fn settle_witness() -> Vec<Vec<u8>> {
        vec![vec![0x51], [0xc0u8].iter().copied().chain([0x5a; 32]).collect()]
    }

    /// `sp`, whose channel inputs are all but input `j`, the wallet coin,
    /// as lightningd sends it ([`Spend::node_pset`]): the channel inputs
    /// finished, and the coin with the transaction that made it, in `made`
    /// (the asset the coin truly holds), when `proven`.
    fn node_pset(s: &Signer, sp: &Spend, j: usize, made: [u8; 32], proven: bool) -> Vec<u8> {
        let prev = if proven { vec![(j, coin_tx(&made, FEE_COIN, &wallet(s)).0)] } else { Vec::new() };
        let finished: Vec<_> = (0..sp.ins.len()).filter(|&k| k != j).map(|k| (k, settle_witness())).collect();
        sp.node_pset(&prev, &finished)
    }

    /// The partial signature (DER, then the sighash byte) `psbt` holds for
    /// input `j` under `pubkey`.
    fn coin_sig(psbt: &[u8], j: usize, pubkey: &[u8; 33]) -> Option<Vec<u8>> {
        let mut key = vec![0x02];
        key.extend_from_slice(pubkey);
        if wire::psbt_input_has_key(psbt, j, &key) != Some(true) {
            return None;
        }
        let mut rec = vec![34u8];
        rec.extend_from_slice(&key);
        let at = psbt.windows(rec.len()).position(|w| w == rec.as_slice())? + rec.len();
        Some(psbt.get(at + 1..at + 1 + *psbt.get(at)? as usize)?.to_vec())
    }

    /// The settle of a channel of several assets as lightningd sends it
    /// for its fee coin (`sym_build`), and the settle of a channel of one
    /// asset whose fee coin is in another: the channel inputs finished, the
    /// coin with the transaction that made it, which the wallet attaches on
    /// Elements as on Bitcoin (`wallet_psbt_add_prevtxs`). The coin signs,
    /// in whichever asset it is, over the transaction lightningd
    /// broadcasts, and no other input does. Without that transaction, as
    /// lightningd sent it on Elements before, the coin is worth no more
    /// than a lane, so for all the device can tell it is in that lane's
    /// asset and pays that lane's outputs: it stays unsigned.
    #[test]
    fn a_settle_as_the_node_sends_it_signs_its_fee_coin() {
        for known in [true, false] {
            for fee in [SILV, GOLD, COPR, TIN] {
                let mut s = sym_tracked(sym_state(true, known));
                let sp = lanes_settle(&s, fee);
                let psbt = node_pset(&s, &sp, 3, fee, true);
                let out = mingle(&mut s, &sp, 3, &psbt)
                    .unwrap_or_else(|e| panic!("lanes known: {known}, fee in {:02x}: {e}", fee[0]));
                let (sk, pk, keyhash) = s.wallet_key_for_spk(0, &wallet(&s)).unwrap();
                let sig = coin_sig(&out, 3, &pk).expect("the coin is signed");
                assert_eq!(sig.last(), Some(&(SIGHASH_ALL as u8)));
                let mut v9 = [0x01; 9];
                v9[1..].copy_from_slice(&FEE_COIN.to_be_bytes());
                let h = kernel::elements_sighash_sw_v0(&sp.tx_parsed(), 3, &p2pkh_scriptcode(&keyhash), &v9, SIGHASH_ALL);
                let der = secp256k1::ecdsa::Signature::from_der(&sig[..sig.len() - 1]).unwrap();
                let key = secp256k1::PublicKey::from_slice(&pk).unwrap();
                assert!(s.kernel().secp().verify_ecdsa(&Message::from_digest(h), &der, &key).is_ok());
                assert_eq!(s.kernel().sign_low_r_der_libwally_checked(&h, &sk, &pk).unwrap()[..], sig[..sig.len() - 1]);
                for k in 0..3 {
                    assert_eq!(coin_sig(&out, k, &pk), None, "input {k} is the channel's");
                }

                let mut s = sym_tracked(sym_state(true, known));
                let psbt = node_pset(&s, &sp, 3, fee, false);
                let e = mingle(&mut s, &sp, 3, &psbt).unwrap_err();
                assert!(
                    e.contains("SIGN_HTLC_TX_MINGLE refused") && e.contains("input 3 carries no previous transaction"),
                    "{e}"
                );
            }
        }

        // A channel of one asset, GOLD, settled with a SILV fee coin.
        let mut s = sym_tracked(sym_state(false, false));
        let w = wallet(&s);
        let mut outs = lane_settlement(&s, GOLD, LANE0, 550_000, 50_000);
        outs.extend([(SILV, FEE_COIN - 1_000, w.clone()), (SILV, 1_000, Vec::new())]);
        let sp = Spend {
            ins: vec![
                ([0xb0; 32], 0, GOLD, LANE0, covenant_spk(0x5a), 144),
                (fee_coin_of(&s, &SILV), 1, SILV, FEE_COIN, w, 0xffff_fffd),
            ],
            outs,
            locktime: 0,
        };
        let (proven, bare) = (node_pset(&s, &sp, 1, SILV, true), node_pset(&s, &sp, 1, SILV, false));
        assert!(mingle(&mut s, &sp, 1, &proven).is_ok());
        let e = mingle(&mut s, &sp, 1, &bare).unwrap_err();
        assert!(e.contains("input 1 carries no previous transaction"), "{e}");
    }

    /// A host that would have the settle's fee coin, truly in COPR (lane
    /// 1's asset), pay someone else among lane 1's outputs: it claims lane
    /// 1 holds 19_000 atoms more than it does, takes them with an output of
    /// its own, keeps no change, and says the coin is GOLD. In the PSET as
    /// lightningd sends it, whatever it does with the transaction that made
    /// the coin, the coin stays unsigned. Without that transaction the
    /// coin may be COPR; with it, the coin is COPR, whatever the
    /// witness_utxo says; another transaction is not the coin's; and the
    /// coin's own, for a request that names another amount, is refused.
    #[test]
    fn a_host_misstating_a_fee_coins_asset_gets_it_signed_by_no_means() {
        let s = sym_tracked(sym_state(true, false));
        let mut sp = lanes_settle(&s, COPR);
        sp.ins[1].3 = LANE1 + 19_000;
        sp.outs.remove(8);
        sp.outs.insert(6, (COPR, 19_000, attacker()));
        sp.ins[3].2 = GOLD;
        let fresh = || sym_tracked(sym_state(true, false));

        // No previous transaction: the coin may be COPR (or GOLD).
        let e = mingle(&mut fresh(), &sp, 3, &node_pset(&s, &sp, 3, COPR, false)).unwrap_err();
        assert!(e.contains("bring 20000 atoms"), "{e}");
        assert!(e.contains("input 3 carries no previous transaction"), "{e}");
        // The coin's own: it is COPR, whatever the witness_utxo says.
        let e = mingle(&mut fresh(), &sp, 3, &node_pset(&s, &sp, 3, COPR, true)).unwrap_err();
        assert!(e.contains("bring 20000 atoms, of which 1000 come back"), "{e}");
        assert!(!e.contains("previous transaction"), "{e}");
        // A transaction that pays the coin's script GOLD, which is not the
        // one the outpoint names.
        let e = mingle(&mut fresh(), &sp, 3, &node_pset(&s, &sp, 3, GOLD, true)).unwrap_err();
        assert!(e.contains("input 3 carries a previous transaction that is not the one its outpoint names"), "{e}");
        // The coin's own, for a request that names another amount.
        let mut more = sp.clone();
        more.ins[3].3 = FEE_COIN + 5_000;
        let e = mingle(&mut fresh(), &more, 3, &node_pset(&s, &more, 3, COPR, true)).unwrap_err();
        assert!(e.contains("pays its outpoint another script or amount than the request names"), "{e}");
        // A device that knows the lanes refuses the claim on lane 1 first.
        let mut k = sym_tracked(sym_state(true, true));
        let e = mingle(&mut k, &sp, 3, &node_pset(&s, &sp, 3, COPR, false)).unwrap_err();
        assert!(e.contains("not one of this device's own scripts nor the funding output"), "{e}");
    }

    #[test]
    fn channel_type_and_store_carry_the_flag() {
        // channel_type [12, 172]: bit 172 is byte 21 from the end.
        let mut f = vec![0u8; 22];
        f[22 - 1 - 172 / 8] |= 1 << (172 % 8);
        f[22 - 1 - 12 / 8] |= 1 << (12 % 8);
        assert_eq!(policy::parse_channel_type(&f), (true, policy::AnchorType::None, true));
        let s = tracked(Policy::Enforce);
        let blob = s.export_channels();
        let mut t = signer(Policy::Enforce);
        assert_eq!(t.import_channels(&blob), Ok(1));
        assert!(t.store.get(&PEER, DBID).unwrap().option_tcov);
    }
}

/// Enforce mode on a symmetric channel (`crate::sym`): the kickoff is signed
/// only as this channel's, a state only when its settlement pays the channel's
/// scripts and leaves this side what it holds, and our own state counts as
/// validated, for the revocations, only once the peer's signature verifies.
#[cfg(test)]
mod sym_tests {
    use super::*;
    use crate::hsm_secret::HsmSecret;
    use crate::kernel::{Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};
    use crate::policy::Policy;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PEER: [u8; 33] = [0x02; 33];
    const DBID: u64 = 9;
    const FUNDING_TXID: [u8; 32] = [0x44; 32];
    const FUNDING: u64 = 1_000_000;
    const GENESIS: [u8; 32] = [0x0f; 32];

    fn asset() -> [u8; 33] {
        let mut a = [0x55u8; 33];
        a[0] = 0x01;
        a
    }

    fn signer() -> Signer {
        let seed = crate::kernel::bip39_seed(MNEMONIC, "");
        let kernel = Kernel::new(seed.to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE);
        let secret = HsmSecret { seed, secret_type: 2, mnemonic: String::new() };
        let mut s = Signer::with_policy(secret, Policy::Enforce);
        s.kernel = Some(kernel);
        s.hsm_version = 6;
        s.genesis = Some(GENESIS);
        s
    }

    fn secret(k: u8) -> SecretKey {
        SecretKey::from_slice(&[k; 32]).unwrap()
    }

    fn point(s: &Signer, k: u8) -> [u8; 33] {
        s.kernel().pubkey_of(&secret(k))
    }

    fn req(msg: Vec<u8>) -> Request {
        Request { is_main: false, node_id: PEER, dbid: DBID, capabilities: 0, hsmd_msg: msg }
    }

    /// setup_channel for a channel we opened, of the symmetric type (bits
    /// 12 and 178) or not.
    fn track(s: &mut Signer, symmetric: bool) {
        let mut ct = vec![0u8; 23];
        ct[21] = 0x10;
        if symmetric {
            ct[0] = 0x04;
        }
        assert!(matches!(s.handle(&req(setup_msg(s, &ct, None))), Outcome::Reply(_)));
        assert_eq!(s.store.get(&PEER, DBID).unwrap().option_sym, symmetric);
    }

    /// The channel type of several assets: static_remotekey (12), symmetric
    /// (178) and lanes (184).
    fn lanes_type() -> Vec<u8> {
        let mut ct = vec![0u8; 24];
        ct[22] = 0x10;
        ct[1] = 0x04;
        ct[0] = 0x01;
        ct
    }

    /// Serialize an Elements funding transaction with the given explicit
    /// `(asset, value, script)` outputs and return `(raw_bytes, txid)`.
    fn build_lanes_funding_tx(outs: &[([u8; 33], u64, Vec<u8>)]) -> (Vec<u8>, [u8; 32]) {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(0x00); // Elements witness flag
        t.push(0x01); // 1 input
        t.extend_from_slice(&[0xaa; 32]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00); // empty scriptSig
        t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        t.extend(compact_size(outs.len()));
        for (a, v, spk) in outs {
            t.extend_from_slice(a);
            t.push(0x01);
            t.extend_from_slice(&v.to_be_bytes());
            t.push(0x00); // unblinded nonce
            t.extend(compact_size(spk.len()));
            t.extend_from_slice(spk);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        let txid = wire::parse_elements_tx_span_txid(&t);
        (t, txid)
    }

    fn lanes_funding_for(s: &Signer) -> (Vec<u8>, [u8; 32]) {
        let spk = policy::p2wsh_spk(&funding_wscript(s));
        build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), LANE, spk)])
    }

    fn setup_msg_for(s: &Signer, is_outbound: bool, txid: &[u8; 32], vout: u16, ct: &[u8], dust: Option<u64>) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
        w.bool(is_outbound);
        w.u64(FUNDING);
        w.u64(0);
        w.bytes(txid);
        w.u16(vout);
        w.u16(144);
        w.u16(0);
        w.bool(false);
        for k in 1..=5u8 {
            w.bytes(&point(s, k));
        }
        w.u16(144);
        w.u16(0);
        w.u16(ct.len() as u16);
        w.bytes(ct);
        if let Some(dust) = dust {
            for (t, v) in [(1u64, dust), (3, dust), (5, 10_000), (7, 10_000)] {
                w.tlv_record(t, &v.to_be_bytes());
            }
        }
        w.into_vec()
    }

    fn check_lanes_funding_msg(
        peer: Option<([u8; 33], u64)>,
        tx: &[u8],
        txid: &[u8; 32],
        funding_vout: u32,
        lane_outnums: &[u32],
    ) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_CHECK_SYM_LANES_FUNDING);
        match peer {
            Some((id, dbid)) => {
                w.bool(true);
                w.bytes(&id);
                w.u64(dbid);
            }
            None => {
                w.bool(false);
                w.u64(0);
            }
        }
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.bytes(txid);
        w.u32(funding_vout);
        w.u16(lane_outnums.len() as u16);
        for &n in lane_outnums {
            w.u32(n);
        }
        w.into_vec()
    }

    /// A symmetric channel of several assets, with its funding verified.
    fn track_lanes(s: &mut Signer) {
        let (tx, txid) = lanes_funding_for(s);
        assert!(matches!(
            s.handle(&req(setup_msg_for(s, true, &txid, 0, &lanes_type(), None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(check_lanes_funding_msg(None, &tx, &txid, 0, &[1]))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let st = s.store.get(&PEER, DBID).unwrap();
        assert!(st.option_sym && st.is_lanes() && st.option_sym_lanes == Some(true) && st.lanes_funding_checked);
    }

    /// SETUP_CHANNEL for the test channel (we opened it), of channel type
    /// `ct`, with both dust limits `dust` when given.
    fn setup_msg(s: &Signer, ct: &[u8], dust: Option<u64>) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
        w.bool(true);
        w.u64(FUNDING);
        w.u64(0);
        w.bytes(&FUNDING_TXID);
        w.u16(0);
        w.u16(144);
        w.u16(0);
        w.bool(false);
        for k in 1..=5u8 {
            w.bytes(&point(s, k));
        }
        w.u16(144);
        w.u16(0);
        w.u16(ct.len() as u16);
        w.bytes(ct);
        if let Some(dust) = dust {
            // Our dust limit, the peer's, and the two reserves.
            for (t, v) in [(1u64, dust), (3, dust), (5, 10_000), (7, 10_000)] {
                w.tlv_record(t, &v.to_be_bytes());
            }
        }
        w.into_vec()
    }

    fn channel(s: &Signer) -> sym::Channel {
        let ours = s.kernel().channel_basepoints(&PEER, DBID)[3];
        sym::Channel::new(&GENESIS, &FUNDING_TXID, 0, &ours, &point(s, 4), &asset(), 144)
    }

    /// A settlement paying us `ours` and the peer the rest.
    fn split(s: &Signer, ours: u64) -> Vec<sym::Out> {
        let mine = s.kernel().channel_basepoints(&PEER, DBID)[1];
        vec![
            sym::Out { amount: FUNDING - ours, spk: taproot::p2wpkh(&point(s, 2)) },
            sym::Out { amount: ours, spk: taproot::p2wpkh(&mine) },
        ]
    }

    fn state_msg(
        s: &Signer,
        owner: u8,
        commit_num: u64,
        num: i64,
        outs: &[sym::Out],
        peer_sig: Option<[u8; 64]>,
    ) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_STATE);
        w.bytes(&FUNDING_TXID);
        w.u32(0);
        w.bool(true);
        w.bytes(&point(s, 4));
        w.bytes(&asset());
        w.u16(144);
        w.u8(owner);
        w.u64(commit_num);
        w.u64(num as u64);
        w.u16(outs.len() as u16);
        for o in outs {
            w.u64(o.amount);
            w.u16(o.spk.len() as u16);
            w.bytes(&o.spk);
        }
        for sig in [None, peer_sig] {
            w.bool(sig.is_some());
            w.bytes(&sig.unwrap_or([0; 64]));
        }
        w.u16(0);
        w.into_vec()
    }

    fn msg_of(s: &Signer, num: i64, outs: &[sym::Out]) -> [u8; 32] {
        let c = channel(s);
        let (program, rest) = c.state(s.kernel().secp(), num, outs).unwrap();
        c.upd_msg(num, &program, &rest)
    }

    fn refused(o: Outcome, why: &str) {
        match o {
            Outcome::Reject(r) => assert!(r.contains(why), "{r}"),
            _ => panic!("must be refused ({why})"),
        }
    }

    #[test]
    fn signs_a_state_that_pays_this_side() {
        let mut s = signer();
        track(&mut s, true);
        // The peer's first state (theirs is commitment 0, state 1: we opened).
        let outs = split(&s, 600_000);
        let reply = match s.handle(&req(state_msg(&s, 1, 0, 1, &outs, None))) {
            Outcome::Reply(r) => r,
            _ => panic!("the first state must be signed"),
        };
        assert_eq!(&reply[..2], &msg::HSMD_SIGN_SYM_STATE_REPLY.to_be_bytes());
        let sig: [u8; 64] = reply[2..].try_into().unwrap();
        let ours = s.kernel().channel_basepoints(&PEER, DBID)[3];
        assert!(sym::verify(s.kernel().secp(), &msg_of(&s, 1, &outs), &sig, &ours));
        assert_eq!(st(&s).remote_split.unwrap().1.ours, 600_000);

        // Their next state takes half of what we hold, for no payment.
        refused(
            s.handle(&req(state_msg(&s, 1, 1, 3, &split(&s, 300_000), None))),
            "no payment it approved accounts for the difference",
        );
        // An output to someone else.
        let mut foreign = split(&s, 600_000);
        foreign[0].spk = taproot::p2wpkh(&point(&s, 9));
        refused(s.handle(&req(state_msg(&s, 1, 1, 3, &foreign, None))), "neither side's balance");
        // Not the funding's value.
        let mut short = split(&s, 600_000);
        short[0].amount -= 1;
        refused(s.handle(&req(state_msg(&s, 1, 1, 3, &short, None))), "atoms of a");
        // A number that is not that commitment's (ours is even).
        refused(s.handle(&req(state_msg(&s, 1, 1, 2, &split(&s, 600_000), None))), "is not the number");
        // Their next state, paying us the same: signed.
        assert!(matches!(s.handle(&req(state_msg(&s, 1, 1, 3, &split(&s, 600_000), None))), Outcome::Reply(_)));
    }

    #[test]
    fn our_state_is_validated_by_the_peers_signature() {
        let mut s = signer();
        track(&mut s, true);
        let outs = split(&s, 600_000);
        let good = taproot::sign(s.kernel().secp(), &msg_of(&s, 0, &outs), &secret(4));
        let bad = taproot::sign(s.kernel().secp(), &msg_of(&s, 2, &outs), &secret(4));
        refused(s.handle(&req(state_msg(&s, 0, 0, 0, &outs, Some(bad)))), "does not verify");
        assert!(matches!(s.handle(&req(state_msg(&s, 0, 0, 0, &outs, Some(good)))), Outcome::Reply(_)));
        assert_eq!(st(&s).validated_through, Some(0));
        assert_eq!(st(&s).local_split.unwrap().1.ours, 600_000);
        // Revoking commitment 0 needs commitment 1 validated.
        let revoke = |s: &mut Signer, n: u64| {
            let mut w = Writer::new(msg::HSMD_REVOKE_COMMITMENT_TX);
            w.u64(n);
            s.handle(&req(w.into_vec()))
        };
        refused(revoke(&mut s, 0), "not validated");
        // Commitment 1 without the peer's signature is signed (a resent
        // revocation carries it) but validates nothing.
        assert!(matches!(s.handle(&req(state_msg(&s, 0, 1, 2, &outs, None))), Outcome::Reply(_)));
        assert_eq!(st(&s).validated_through, Some(0));
        let sig1 = taproot::sign(s.kernel().secp(), &msg_of(&s, 2, &outs), &secret(4));
        assert!(matches!(s.handle(&req(state_msg(&s, 0, 1, 2, &outs, Some(sig1)))), Outcome::Reply(_)));
        assert!(matches!(revoke(&mut s, 0), Outcome::Reply(_)));
    }

    // ---- The settle clock (option_seq_symmetric_clock) ----

    const ISSUER: ([u8; 32], u32) = ([0x77; 32], 1);

    /// setup_channel for a settle-clock channel we opened (bits 12, 178 and
    /// 180), its funding output `txid`:0.
    fn track_clock(s: &mut Signer, txid: &[u8; 32]) {
        let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
        w.bool(true);
        w.u64(FUNDING);
        w.u64(0);
        w.bytes(txid);
        w.u16(0);
        w.u16(144);
        w.u16(0);
        w.bool(false);
        for k in 1..=5u8 {
            w.bytes(&point(s, k));
        }
        w.u16(144);
        w.u16(0);
        let mut ct = vec![0u8; 23];
        ct[21] = 0x10;
        ct[0] = 0x14;
        w.u16(ct.len() as u16);
        w.bytes(&ct);
        assert!(matches!(s.handle(&req(w.into_vec())), Outcome::Reply(_)));
        assert!(st(s).option_sym && st(s).option_sym_clock);
    }

    fn funding_wscript(s: &Signer) -> Vec<u8> {
        let local = s.kernel().pubkey_of(&s.kernel().channel_secrets(&PEER, DBID).funding);
        s.kernel().funding_wscript(&local, &point(s, 5))
    }

    fn clock_channel(s: &Signer, txid: &[u8; 32]) -> sym::Channel {
        let ours = s.kernel().channel_basepoints(&PEER, DBID)[3];
        sym::Channel::new(&GENESIS, txid, 0, &ours, &point(s, 4), &asset(), 144).with_clock(
            &ISSUER.0,
            ISSUER.1,
            &funding_wscript(s),
            FUNDING,
        )
    }

    /// A funding transaction: input ISSUER issuing `atoms` of the marker
    /// (`token`: its reissuance token amount, 0 for none), output 0 the
    /// funding, output 1 the marker to `seed` (None: the channel's seed).
    fn clock_funding(s: &Signer, atoms: u64, token: u64, seed: Option<Vec<u8>>) -> (Vec<u8>, [u8; 32]) {
        let c = clock_channel(s, &[0; 32]);
        let seed = seed.unwrap_or_else(|| c.seed_spk(s.kernel().secp()).unwrap());
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes());
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(&ISSUER.0);
        t.extend_from_slice(&(ISSUER.1 | 0x8000_0000).to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        t.extend_from_slice(&[0u8; 64]);
        t.push(0x01);
        t.extend_from_slice(&atoms.to_be_bytes());
        if token == 0 {
            t.push(0x00);
        } else {
            t.push(0x01);
            t.extend_from_slice(&token.to_be_bytes());
        }
        t.push(0x00);
        t.push(0x02);
        let outs = [
            (asset(), FUNDING, crate::policy::p2wsh_spk(&funding_wscript(s))),
            (c.marker_asset().unwrap(), 1, seed),
        ];
        for (a, v, script) in &outs {
            t.extend_from_slice(a);
            t.push(0x01);
            t.extend_from_slice(&v.to_be_bytes());
            t.push(0x00);
            t.push(script.len() as u8);
            t.extend_from_slice(script);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        let txid = { use bitcoin::hashes::Hash; bitcoin::hashes::sha256d::Hash::hash(&t).to_byte_array() };
        (t, txid)
    }

    fn check_funding_msg(tx: &[u8], txid: &[u8; 32], issuer: ([u8; 32], u32)) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_CHECK_SYM_CLOCK_FUNDING);
        w.bool(false);
        w.u64(0);
        w.u32(tx.len() as u32);
        w.bytes(tx);
        w.bytes(txid);
        w.u32(0);
        w.bytes(&issuer.0);
        w.u32(issuer.1);
        w.into_vec()
    }

    fn clock_state_msg(s: &Signer, txid: &[u8; 32], issuer: ([u8; 32], u32), owner: u8, commit_num: u64, num: i64, outs: &[sym::Out]) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_CLOCK_STATE);
        w.bytes(txid);
        w.u32(0);
        w.bool(true);
        w.bytes(&point(s, 4));
        w.bytes(&asset());
        w.u16(144);
        w.bytes(&issuer.0);
        w.u32(issuer.1);
        w.u64(FUNDING);
        w.bytes(&point(s, 5));
        w.u8(owner);
        w.u64(commit_num);
        w.u64(num as u64);
        w.u16(outs.len() as u16);
        for o in outs {
            w.u64(o.amount);
            w.u16(o.spk.len() as u16);
            w.bytes(&o.spk);
        }
        for _ in 0..2 {
            w.bool(false);
            w.bytes(&[0; 64]);
        }
        w.u16(0);
        w.into_vec()
    }

    fn clock_kickoff_msg(s: &Signer, txid: &[u8; 32], out: (Vec<u8>, [u8; 33], u64)) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes());
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(txid);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        t.push(0x01);
        t.extend_from_slice(&out.1);
        t.push(0x01);
        t.extend_from_slice(&out.2.to_be_bytes());
        t.push(0x00);
        t.push(out.0.len() as u8);
        t.extend_from_slice(&out.0);
        t.extend_from_slice(&0u32.to_le_bytes());
        // The funding input's witness UTXO, which its signature hash takes.
        let mut wu = asset().to_vec();
        wu.push(0x01);
        wu.extend_from_slice(&FUNDING.to_be_bytes());
        wu.push(0x00);
        let spk = crate::policy::p2wsh_spk(&funding_wscript(s));
        wu.push(spk.len() as u8);
        wu.extend_from_slice(&spk);
        let mut p = b"psbt\xff".to_vec();
        p.push(0x00);
        p.extend_from_slice(&[0x01, 0x01]);
        p.push(wu.len() as u8);
        p.extend_from_slice(&wu);
        p.push(0x00);
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_KICKOFF);
        w.u32(t.len() as u32);
        w.bytes(&t);
        w.u32(p.len() as u32);
        w.bytes(&p);
        w.bytes(&point(s, 5));
        w.into_vec()
    }

    #[test]
    fn clock_funding_is_checked_before_a_state_pays_this_side() {
        let mut s = signer();
        let (tx, txid) = clock_funding(&s, 1, 0, None);
        track_clock(&mut s, &txid);
        let outs = split(&s, 600_000);
        // The base type's state message is not this channel's.
        refused(s.handle(&req(state_msg(&s, 1, 0, 1, &outs, None))), "signed over its clock");
        // No kickoff before a state named the issuer.
        let c = clock_channel(&s, &txid);
        let ko = c.kickoff_spk(s.kernel().secp()).unwrap();
        refused(
            s.handle(&req(clock_kickoff_msg(&s, &txid, (ko.clone(), c.marker_asset().unwrap(), 1)))),
            "no state named",
        );
        // A state paying us, before the funding was shown.
        refused(
            s.handle(&req(clock_state_msg(&s, &txid, ISSUER, 1, 0, 1, &outs))),
            "funding is not checked yet",
        );
        // Fundings that are not the channel's.
        let (two, two_id) = clock_funding(&s, 2, 0, None);
        refused(s.handle(&req(check_funding_msg(&two, &two_id, ISSUER))), "another funding output");
        refused(s.handle(&req(check_funding_msg(&two, &txid, ISSUER))), "not the channel's funding");
        let mut t = signer();
        let (two, two_id) = clock_funding(&t, 2, 0, None);
        track_clock(&mut t, &two_id);
        refused(t.handle(&req(check_funding_msg(&two, &two_id, ISSUER))), "one explicit atom");
        let mut t = signer();
        let (tok, tok_id) = clock_funding(&t, 1, 1, None);
        track_clock(&mut t, &tok_id);
        refused(t.handle(&req(check_funding_msg(&tok, &tok_id, ISSUER))), "reissuance token");
        let mut t = signer();
        let (away, away_id) = clock_funding(&t, 1, 0, Some(taproot::p2wpkh(&point(&s, 9))));
        track_clock(&mut t, &away_id);
        refused(t.handle(&req(check_funding_msg(&away, &away_id, ISSUER))), "not the one seed");
        let mut t = signer();
        track_clock(&mut t, &txid);
        refused(t.handle(&req(check_funding_msg(&tx, &txid, ([0x78; 32], 1)))), "no input spends the issuer");

        // The channel's funding: its seed is recorded, and states pay us.
        assert!(matches!(s.handle(&req(check_funding_msg(&tx, &txid, ISSUER))), Outcome::Reply(_)));
        assert_eq!(st(&s).clock_issuer, Some(ISSUER));
        assert_eq!(st(&s).clock_seed, Some(1));
        refused(
            s.handle(&req(clock_state_msg(&s, &txid, ([0x78; 32], 1), 1, 0, 1, &outs))),
            "another issuer",
        );
        let reply = match s.handle(&req(clock_state_msg(&s, &txid, ISSUER, 1, 0, 1, &outs))) {
            Outcome::Reply(r) => r,
            _ => panic!("the first state must be signed"),
        };
        assert_eq!(&reply[..2], &msg::HSMD_SIGN_SYM_CLOCK_STATE_REPLY.to_be_bytes());
        let sig: [u8; 64] = reply[2..].try_into().unwrap();
        let (program, rest) = c.state(s.kernel().secp(), 1, &outs).unwrap();
        let ours = s.kernel().channel_basepoints(&PEER, DBID)[3];
        assert!(sym::verify(s.kernel().secp(), &c.upd_msg(1, &program, &rest), &sig, &ours));
        // The base type's message over the same settlement differs.
        assert_ne!(c.upd_msg(1, &program, &rest), msg_of(&s, 1, &outs));

        // The kickoff: KO with one atom of the marker, nothing else.
        refused(
            s.handle(&req(clock_kickoff_msg(&s, &txid, (ko.clone(), asset(), FUNDING)))),
            "not one atom of the channel's marker",
        );
        refused(
            s.handle(&req(clock_kickoff_msg(&s, &txid, (ko.clone(), c.marker_asset().unwrap(), 2)))),
            "not one atom of the channel's marker",
        );
        refused(
            s.handle(&req(clock_kickoff_msg(
                &s,
                &txid,
                (channel(&s).kickoff_spk(s.kernel().secp()).unwrap(), c.marker_asset().unwrap(), 1),
            ))),
            "not this channel's KO",
        );
        match s.handle(&req(clock_kickoff_msg(&s, &txid, (ko, c.marker_asset().unwrap(), 1)))) {
            Outcome::Reply(r) => assert_eq!(r[r.len() - 1], 0x83, "SIGHASH_SINGLE|ANYONECANPAY"),
            _ => panic!("the channel's kickoff must be signed"),
        }
        // A repeated setup_channel (channeld at every start) keeps the
        // clock's issuer and its checked seed.
        track_clock(&mut s, &txid);
        assert_eq!(st(&s).clock_issuer, Some(ISSUER));
        assert_eq!(st(&s).clock_seed, Some(1));
        // The store keeps the clock.
        let blob = crate::policy::encode_channel_store(&s.store);
        let (back, _, _) = crate::policy::decode_channel_store(&blob).unwrap();
        let (_, kept) = back.iter().find(|(k, _)| *k == (PEER, DBID)).unwrap();
        assert!(kept.option_sym_clock);
        assert_eq!(kept.clock_issuer, Some(ISSUER));
        assert_eq!(kept.clock_seed, Some(1));
    }

    #[test]
    fn states_only_on_symmetric_channels() {
        let mut s = signer();
        track(&mut s, false);
        refused(
            s.handle(&req(state_msg(&s, 1, 0, 1, &split(&s, 600_000), None))),
            "not a symmetric channel",
        );
    }

    fn kickoff_msg(s: &Signer, outs: &[(Vec<u8>, u64)]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&2u32.to_le_bytes());
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(&FUNDING_TXID);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        t.push(outs.len() as u8);
        for (script, value) in outs {
            t.extend_from_slice(&asset());
            t.push(0x01);
            t.extend_from_slice(&value.to_be_bytes());
            t.push(0x00);
            t.push(script.len() as u8);
            t.extend_from_slice(script);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        let mut wu = asset().to_vec();
        wu.push(0x01);
        wu.extend_from_slice(&FUNDING.to_be_bytes());
        wu.push(0x00);
        wu.push(34);
        wu.extend_from_slice(&[0x00, 0x20]);
        wu.extend_from_slice(&[0x66; 32]);
        let mut p = b"psbt\xff".to_vec();
        p.push(0x00);
        p.extend_from_slice(&[0x01, 0x01]);
        p.push(wu.len() as u8);
        p.extend_from_slice(&wu);
        p.push(0x00);
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_KICKOFF);
        w.u32(t.len() as u32);
        w.bytes(&t);
        w.u32(p.len() as u32);
        w.bytes(&p);
        w.bytes(&point(s, 5));
        w.into_vec()
    }

    #[test]
    fn signs_only_this_channels_kickoff() {
        let mut s = signer();
        track(&mut s, true);
        let ko = channel(&s).kickoff_spk(s.kernel().secp()).unwrap();
        match s.handle(&req(kickoff_msg(&s, &[(ko.clone(), FUNDING), (vec![], 0)]))) {
            Outcome::Reply(r) => assert_eq!(r[r.len() - 1], 0x83, "SIGHASH_SINGLE|ANYONECANPAY"),
            _ => panic!("the channel's kickoff must be signed"),
        }
        refused(
            s.handle(&req(kickoff_msg(&s, &[(taproot::p2wpkh(&point(&s, 9)), FUNDING), (vec![], 0)]))),
            "not this channel's KO",
        );
        refused(s.handle(&req(kickoff_msg(&s, &[(ko, FUNDING - 1), (vec![], 1)]))), "funding's");
        let mut n = signer();
        track(&mut n, false);
        let ko = channel(&n).kickoff_spk(n.kernel().secp()).unwrap();
        refused(n.handle(&req(kickoff_msg(&n, &[(ko, FUNDING), (vec![], 0)]))), "not a symmetric channel");
    }

    fn st(s: &Signer) -> &ChannelState {
        s.store.get(&PEER, DBID).expect("tracked")
    }

    // ---------------------------------------------------- several assets
    const LANE: u64 = 500_000;

    fn silv() -> [u8; 33] {
        let mut a = [0x66u8; 33];
        a[0] = 0x01;
        a
    }

    /// A settlement of a channel of two assets: lane 0 (the channel's) pays
    /// us `ours0`, lane 1 (SILV, `LANE` atoms) pays us `ours1`.
    fn lanes_split(s: &Signer, ours0: u64, ours1: u64, lane1_total: u64) -> (Vec<sym::Out>, Vec<Option<[u8; 33]>>) {
        let mine = taproot::p2wpkh(&s.kernel().channel_basepoints(&PEER, DBID)[1]);
        let theirs = taproot::p2wpkh(&point(s, 2));
        (
            vec![
                sym::Out { amount: FUNDING - ours0, spk: theirs.clone() },
                sym::Out { amount: ours0, spk: mine.clone() },
                sym::Out { amount: lane1_total - ours1, spk: theirs },
                sym::Out { amount: ours1, spk: mine },
            ],
            vec![None, None, Some(silv()), Some(silv())],
        )
    }

    fn lanes_msg(s: &Signer, owner: u8, commit_num: u64, num: i64, lane_sats: u64, st: &(Vec<sym::Out>, Vec<Option<[u8; 33]>>)) -> Vec<u8> {
        let ch = s.store.get(&PEER, DBID).unwrap();
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_LANES_STATE);
        w.bytes(&ch.funding_txid);
        w.u32(ch.funding_txout as u32);
        w.bool(ch.is_outbound.unwrap_or(true));
        w.bytes(&point(s, 4));
        w.bytes(&asset());
        w.u64(FUNDING);
        w.u16(144);
        w.u16(1);
        w.u64(lane_sats);
        w.u16(33);
        w.bytes(&silv());
        w.u8(owner | 0x80);
        w.u64(commit_num);
        w.u64(num as u64);
        w.u16(st.0.len() as u16);
        for (o, a) in st.0.iter().zip(&st.1) {
            w.u64(o.amount);
            w.u16(o.spk.len() as u16);
            w.bytes(&o.spk);
            w.bool(a.is_some());
            if let Some(a) = a {
                w.bytes(a);
            }
        }
        for _ in 0..2 {
            w.bool(false);
            w.bytes(&[0; 64]);
        }
        w.u16(0);
        w.u16(0);
        w.into_vec()
    }

    fn swap_msg(give: &[u8; 33], give_msat: u64, take: &[u8; 33], take_msat: u64) -> Vec<u8> {
        let mut w = Writer::new(msg::HSMD_APPROVE_SYM_SWAP);
        w.bytes(give);
        w.u64(give_msat);
        w.bytes(take);
        w.u64(take_msat);
        w.into_vec()
    }

    fn refusal(o: Outcome) -> String {
        match o {
            Outcome::Reject(r) => r,
            Outcome::Reply(_) => panic!("signed"),
            _ => panic!("not refused"),
        }
    }

    #[test]
    fn keysend_ignores_unverified_lanes() {
        let mut s = signer();
        track_lanes(&mut s);
        s.limits.default = payments::DefaultLimit::Atoms(10);
        s.limits.per_asset.insert(explicit_asset(&silv()).unwrap(), None);
        assert!(s.keysend_fits(500_000).is_ok());
        s.store.get_mut(&PEER, DBID).unwrap().lanes_funding_checked = false;
        assert!(s.keysend_fits(500_000).is_err());
        s.limits.per_asset.insert(explicit_asset(&asset()).unwrap(), None);
        assert!(s.keysend_fits(500_000).is_ok());
    }

    #[test]
    fn keysend_ignores_channels_that_predate_validation_or_are_closing() {
        let mut s = signer();
        track_lanes(&mut s);
        s.limits.default = payments::DefaultLimit::Atoms(10);
        s.limits.per_asset.insert(explicit_asset(&asset()).unwrap(), None);
        assert!(s.keysend_fits(500_000).is_ok());

        let open = st(&s).clone();
        for channel in [
            ChannelState { predates_validation: true, ..open.clone() },
            ChannelState { close_signed: true, ..open.clone() },
            ChannelState { broadcast_from: Some(1), ..open },
        ] {
            s.store.insert(PEER, DBID, channel);
            assert!(s.keysend_fits(500_000).is_err());
        }
    }

    #[test]
    fn keysend_includes_fees_at_a_saturated_limit() {
        let mut s = signer();
        s.limits.default = payments::DefaultLimit::Atoms(u64::MAX);
        let fee = payments::fee_allowance_msat(u64::MAX);
        let expected = format!("(with {fee} of fee allowance)");
        assert!(s.keysend_fits(u64::MAX).unwrap_err().contains(&expected));
        track_lanes(&mut s);
        let err = s.keysend_fits(u64::MAX).unwrap_err();
        assert!(err.contains(&expected), "{err}");
        assert!(err.contains("every channel asset"), "{err}");
    }

    #[test]
    fn keysend_includes_further_lanes_of_open_channels() {
        let mut s = signer();
        s.limits.default = payments::DefaultLimit::Atoms(10);
        assert!(s.keysend_fits(500_000).is_err());
        track_lanes(&mut s);
        let silver = explicit_asset(&silv()).unwrap();
        s.limits.per_asset.insert(silver, Some(1_000));
        assert!(s.keysend_fits(500_000).is_ok());
        s.store.ledger.charge(silver, 500_000, s.now);
        assert!(s.keysend_fits(500_000).is_err());
        s.limits.per_asset.insert(silver, None);
        assert!(s.keysend_fits(500_000).is_ok());
        s.store.get_mut(&PEER, DBID).unwrap().closed = true;
        assert!(s.keysend_fits(500_000).is_err());
    }

    /// Every lane's funds are held by the device: a state that gives a
    /// lane's asset away with no payment or swap it approved is refused,
    /// an approved swap moves its two legs once per side, and a lane that
    /// does not add up, or names another value than the device knows, is
    /// refused.
    #[test]
    fn lanes_states_are_held_per_lane() {
        let mut s = signer();
        track_lanes(&mut s);
        // The opening states, ours (even) and the peer's (odd): the
        // baseline, every lane ours.
        let open = lanes_split(&s, FUNDING, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        assert_eq!(s.store.get(&PEER, DBID).unwrap().lanes[0].asset, silv());

        // 100,000 SILV to the peer, nothing approved: refused.
        let taken = lanes_split(&s, FUNDING, LANE - 100_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &taken))));
        println!("{r}");
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");
        assert!(r.contains("it leaves this wallet 400000 atoms of the channel"), "{r}");
        // The same taken from lane 0, the channel's own asset.
        let taken0 = lanes_split(&s, FUNDING - 100_000, LANE, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &taken0))));
        assert!(r.contains("lane 0"), "{r}");

        // A swap it approved: 100,000 SILV for 50,000 of the channel asset.
        assert!(matches!(s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
                         Outcome::Reply(r) if r[2] == 1));
        // Only one leg of it: refused.
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &taken))));
        assert!(r.contains("lane 1"), "{r}");
        // Both legs, from a channel whose lane 0 the peer holds: signed,
        // on each side once.
        let mut s = signer();
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
                         Outcome::Reply(r) if r[2] == 1));
        let swapped = lanes_split(&s, 50_000, LANE - 100_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        // The approval is spent: another 100,000 SILV for 50,000 is refused.
        let again = lanes_split(&s, 100_000, LANE - 200_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &again))));
        assert!(r.contains("lane 1"), "{r}");
        // A swap that gives more than approved: refused.
        assert!(matches!(s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
                         Outcome::Reply(r) if r[2] == 1));
        let greedy = lanes_split(&s, 100_000, LANE - 250_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &greedy))));
        assert!(r.contains("lane 1"), "{r}");

        // A lane that does not add up to its value: refused.
        let short = lanes_split(&s, 50_000, LANE - 100_000, LANE - 1);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &short))));
        assert!(r.contains("lane 1: the settlement pays 499999 atoms of a 500000-atom channel"), "{r}");
        // A lane of another value than the device knows: refused.
        let bigger = lanes_split(&s, 50_000, LANE - 100_000 + 1, LANE + 1);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE + 1, &bigger))));
        assert!(r.contains("this device knows 500000 atoms"), "{r}");
        // A swap in an asset the channel does not hold: not approved.
        let mut gold = [0x77u8; 33];
        gold[0] = 0x01;
        assert!(matches!(s.handle(&req(swap_msg(&gold, 1_000, &asset(), 1_000))),
                         Outcome::Reply(r) if r[2] == 0));
    }

    /// A mutual close of the channel's two lanes, inputs (funding, 0) and
    /// (funding, 1): `outs` are (asset, value, script), an empty script the
    /// fee.
    fn lanes_close(txid: &[u8; 32], outs: &[([u8; 33], u64, Vec<u8>)]) -> kernel::ElementsTx {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(0x00);
        t.push(0x02);
        for vout in 0..2u32 {
            t.extend_from_slice(txid);
            t.extend_from_slice(&vout.to_le_bytes());
            t.push(0x00);
            t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        }
        t.extend(compact_size(outs.len()));
        for (a, v, spk) in outs {
            t.extend_from_slice(a);
            t.push(0x01);
            t.extend_from_slice(&v.to_be_bytes());
            t.push(0x00);
            t.extend(compact_size(spk.len()));
            t.extend_from_slice(spk);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        wire::parse_elements_tx(&t).unwrap()
    }

    /// A close of a channel of several assets pays each lane at least what
    /// it owes this side, the rest to the peer only.
    #[test]
    fn lanes_close_pays_each_lane() {
        let mut s = signer();
        track_lanes(&mut s);
        let ftxid = s.store.get(&PEER, DBID).unwrap().funding_txid;
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        let mine = taproot::p2wpkh(&s.kernel().channel_basepoints(&PEER, DBID)[1]);
        let theirs = taproot::p2wpkh(&point(&s, 2));
        let approved: std::collections::HashSet<Vec<u8>> = [mine.clone()].into_iter().collect();
        let none = std::collections::HashSet::new();
        // We opened: the fee is ours, from lane 0; we hold none of lane 0.
        let close = |ours1: u64| {
            lanes_close(
                &ftxid,
                &[
                    (asset(), FUNDING - 1_000, theirs.clone()),
                    (silv(), LANE - ours1, theirs.clone()),
                    (silv(), ours1, mine.clone()),
                    (asset(), 1_000, Vec::new()),
                ],
            )
        };
        // A close is refused while the funding transaction is not checked.
        let mut unchecked = s.store.get(&PEER, DBID).unwrap().clone();
        unchecked.lanes_funding_checked = false;
        let e = policy::validate_lanes_close(&unchecked, &none, None, &approved, &close(LANE)).unwrap_err();
        assert!(e.contains("funding transaction is not checked yet"), "{e}");
        // Lane 1's funding output is also required.
        let mut no_outnum = s.store.get(&PEER, DBID).unwrap().clone();
        no_outnum.lanes[0].outnum = None;
        let e = policy::validate_lanes_close(&no_outnum, &none, None, &approved, &close(LANE)).unwrap_err();
        assert!(e.contains("lane 1 has no funding output this device knows"), "{e}");
        let st = s.store.get(&PEER, DBID).unwrap().clone();
        policy::validate_lanes_close(&st, &none, None, &approved, &close(LANE)).unwrap();
        // 1 atom of our SILV to the peer: refused.
        let e = policy::validate_lanes_close(&st, &none, None, &approved, &close(LANE - 1)).unwrap_err();
        println!("{e}");
        assert!(e.contains("pays this wallet 499999 atoms of lane 1, which owes it 500000"), "{e}");
        // Our SILV to a third script: refused.
        let mut stolen = close(LANE);
        stolen.outputs[2].script = taproot::p2wpkh(&point(&s, 3));
        assert!(policy::validate_lanes_close(&st, &none, None, &approved, &stolen).is_err());
        // A lane left out: refused.
        let mut one = close(LANE);
        one.inputs.pop();
        let e = policy::validate_lanes_close(&st, &none, None, &approved, &one).unwrap_err();
        assert!(e.contains("not one for each of the channel's 2 lanes"), "{e}");
    }

    /// Reload a signer from an exported channel-store blob, simulating a
    /// device restart at wall-clock time `now`.
    fn restart(blob: &[u8], now: u64) -> Signer {
        let mut s = signer();
        assert_eq!(s.import_channels(blob), Ok(1));
        let _ = s.take_channels_dirty();
        s.set_now(now);
        s
    }

    /// An approved swap survives a device restart (both before either side
    /// signs and mid-swap after one side signs), survives a replayed
    /// `setup_channel`, and once consumed cannot be replayed across a restart.
    #[test]
    fn swap_approval_survives_restart_and_prevents_replay() {
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        let _ = s.take_channels_dirty();

        // Approve a swap: 100,000 SILV for 50,000 of the channel asset.
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(s.take_channels_dirty(), "approving a swap must dirty the store");
        assert_eq!(st(&s).swaps.len(), 1);
        assert_eq!(st(&s).swaps[0].used, [false, false]);

        // Device restarts BEFORE either side signs the swap state.
        let blob = s.export_channels();
        let mut s = restart(&blob, 1_050);
        // A replayed setup_channel after reconnect must preserve pending swaps.
        track_lanes(&mut s);
        assert_eq!(st(&s).swaps.len(), 1);

        // Local state applies the swap: succeeds after restart and dirties store.
        let swapped = lanes_split(&s, 50_000, LANE - 100_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert!(s.take_channels_dirty(), "marking one side used must dirty the store");
        assert_eq!(st(&s).swaps.len(), 1);
        assert_eq!(st(&s).swaps[0].used, [true, false]);

        // Device restarts MID-SWAP (local signed, remote not yet signed).
        let blob = s.export_channels();
        let mut s = restart(&blob, 1_100);
        // Retransmitting the already-signed local state still succeeds.
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        // Replaying the same swap delta a second time on local is refused.
        let twice = lanes_split(&s, 100_000, LANE - 200_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &twice))));
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");

        // Remote state applies the swap: succeeds, removes approval, dirties store.
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert!(s.take_channels_dirty(), "consuming the swap must dirty the store");
        assert!(st(&s).swaps.is_empty());

        // Device restarts AFTER both sides applied: replaying on either side is refused.
        let blob = s.export_channels();
        let mut s = restart(&blob, 1_150);
        assert!(st(&s).swaps.is_empty());
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &twice))));
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");
        let r = refusal(s.handle(&req(lanes_msg(&s, 1, 2, 5, LANE, &twice))));
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");
    }

    /// An expired unused swap approval is rejected and pruned across a restart,
    /// while a half-applied swap stays until the other side finishes it.
    #[test]
    fn expired_swap_approval_rejected_and_pruned_across_restart() {
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));

        // Approve swap at t = 1_000, restart after the payment period has elapsed.
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let blob = s.export_channels();

        // Reload at t = 1_000 + DEFAULT_PERIOD_SECS (expired).
        let mut s = restart(&blob, 1_000 + payments::DEFAULT_PERIOD_SECS);
        let swapped = lanes_split(&s, 50_000, LANE - 100_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))));
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");
        assert!(st(&s).swaps.is_empty(), "expired swap must be pruned");
        assert!(s.take_channels_dirty(), "pruning expired swap must dirty the store");

        // Persisting the pruned store and reloading even at an earlier clock
        // keeps it gone.
        let pruned_blob = s.export_channels();
        let mut s = restart(&pruned_blob, 1_000);
        assert!(st(&s).swaps.is_empty());
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))));
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");

        // A swap already applied to one side does NOT expire before the other
        // side finishes applying it, even across a long restart.
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        let half_blob = s.export_channels();
        let mut s = restart(&half_blob, 1_000 + payments::DEFAULT_PERIOD_SECS + 3_600);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert!(st(&s).swaps.is_empty());
    }

    /// A legacy version-18 persisted store (no swap-approvals field) imports
    /// cleanly with an empty swap list and continues working normally.
    #[test]
    fn legacy_v18_store_loads_with_empty_swaps() {
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));

        // Build a valid MAC-authenticated v18 blob by stripping the 1-byte
        // swap count (0) and 1-byte lanes_funding_checked flag (1) from the
        // v20 payload.
        let v20_payload = policy::encode_channel_store_v20(&s.store);
        assert_eq!(v20_payload[4], 20);
        let l = &s.store.ledger;
        let tail = (2 + 32 * l.charged_txids.len())
            + (2 + 32 * s.store.close_txids.len())
            + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
        let at19 = v20_payload.len() - tail - 2;
        assert_eq!(&v20_payload[at19..at19 + 2], &[0, 1]);
        let mut v18_payload = [&v20_payload[..at19], &v20_payload[at19 + 2..]].concat();
        v18_payload[4] = 18;
        let mac = s.chstore_mac(&v18_payload);
        let mut v18_blob = v18_payload;
        v18_blob.extend_from_slice(&mac);

        let mut t = restart(&v18_blob, 1_050);
        assert!(st(&t).swaps.is_empty());
        assert!(!st(&t).lanes_funding_checked);
        // Before re-verifying the funding tx, swaps and state 1 are refused.
        assert!(matches!(
            t.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 0
        ));
        let swapped = lanes_split(&t, 50_000, LANE - 100_000, LANE);
        let r = refusal(t.handle(&req(lanes_msg(&t, 0, 1, 2, LANE, &swapped))));
        assert!(r.contains("funding transaction is not checked yet"), "{r}");
        // Showing the funding tx (as channeld does on start) verifies the lanes.
        let (ftx, ftxid) = lanes_funding_for(&t);
        assert!(matches!(
            t.handle(&req(check_lanes_funding_msg(None, &ftx, &ftxid, 0, &[1]))),
            Outcome::Reply(_)
        ));
        assert!(st(&t).lanes_funding_checked);
        // Approving and applying a swap on the upgraded store works cleanly.
        assert!(matches!(
            t.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(matches!(t.handle(&req(lanes_msg(&t, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert!(matches!(t.handle(&req(lanes_msg(&t, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert!(st(&t).swaps.is_empty());
    }

    /// Pending swap storage is bounded at `MAX_SWAPS`, evicts unused approvals
    /// before half-applied ones, and prunes expired approvals on new requests.
    #[test]
    fn swap_approvals_bounded_and_prune_expired() {
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));

        // Half-apply one swap (local side only).
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let swapped = lanes_split(&s, 50_000, LANE - 100_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps[0].used, [true, false]);

        // Flood more than MAX_SWAPS unused approvals: storage stays capped and
        // the half-applied swap is preserved.
        for k in 1..=(policy::MAX_SWAPS + 4) {
            assert!(matches!(
                s.handle(&req(swap_msg(&silv(), (k as u64) * 1_000, &asset(), (k as u64) * 1_000))),
                Outcome::Reply(r) if r[2] == 1
            ));
        }
        assert_eq!(st(&s).swaps.len(), policy::MAX_SWAPS);
        assert!(st(&s).swaps.iter().any(|sw| sw.used == [true, false]),
                "half-applied swap must not be evicted by unused approvals");

        // Advance past expiry and approve one fresh swap: expired unused ones
        // are pruned, leaving only the half-applied swap and the new one.
        s.set_now(1_000 + payments::DEFAULT_PERIOD_SECS);
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 5_000, &asset(), 5_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert_eq!(st(&s).swaps.len(), 2);
        assert_eq!(st(&s).swaps[0].used, [true, false]);
        assert_eq!(st(&s).swaps[1].give_msat, 5_000);
        // The half-applied swap still lets remote finish cleanly.
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps.len(), 1);
        assert_eq!(st(&s).swaps[0].give_msat, 5_000);

        // When all MAX_SWAPS slots are half-applied, a new approval is declined
        // rather than evicting any in-flight swap.
        {
            let ch = s.store.get_mut(&PEER, DBID).unwrap();
            ch.swaps.clear();
            for k in 0..policy::MAX_SWAPS {
                ch.swaps.push(policy::SwapApproval {
                    give_asset: silv(),
                    give_msat: ((k + 1) as u64) * 1_000,
                    take_asset: asset(),
                    take_msat: ((k + 1) as u64) * 1_000,
                    at: 1_000,
                    used: [true, false],
                });
            }
        }
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 1_000, &asset(), 1_000))),
            Outcome::Reply(r) if r[2] == 0
        ));
        assert_eq!(st(&s).swaps.len(), policy::MAX_SWAPS);
        assert_eq!(st(&s).swaps[0].give_msat, 1_000);
    }

    /// Remote-first half-application survives restart, clock edge cases
    /// (`now == 0`, backward jump, exact boundary `period - 1` vs `period`,
    /// import-time pruning when clock is already set) behave as specified, and
    /// encoder/arm_channel enforce swap invariants.
    #[test]
    fn swap_clock_edges_remote_first_and_api_invariants() {
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));

        // Approve at t = 1_000; export blob.
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let blob = s.export_channels();

        // Clock == 0 never expires; backward clock jump (500 < 1_000) stays valid;
        // period - 1 seconds elapsed stays valid; remote-first application works.
        let mut r0 = restart(&blob, 0);
        assert!(!st(&r0).swaps[0].is_expired(0, payments::DEFAULT_PERIOD_SECS));
        assert!(!st(&r0).swaps[0].is_expired(500, payments::DEFAULT_PERIOD_SECS));
        assert!(!st(&r0).swaps[0].is_expired(1_000 + payments::DEFAULT_PERIOD_SECS - 1, payments::DEFAULT_PERIOD_SECS));
        assert!(st(&r0).swaps[0].is_expired(1_000 + payments::DEFAULT_PERIOD_SECS, payments::DEFAULT_PERIOD_SECS));

        // Remote-first at boundary (period - 1) succeeds, persists [false, true],
        // and local finishes after restart.
        r0.set_now(1_000 + payments::DEFAULT_PERIOD_SECS - 1);
        let swapped = lanes_split(&r0, 50_000, LANE - 100_000, LANE);
        assert!(matches!(r0.handle(&req(lanes_msg(&r0, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert_eq!(st(&r0).swaps[0].used, [false, true]);
        let mid_blob = r0.export_channels();
        let mut r1 = restart(&mid_blob, 1_000 + payments::DEFAULT_PERIOD_SECS + 100);
        assert!(matches!(r1.handle(&req(lanes_msg(&r1, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert!(st(&r1).swaps.is_empty());

        // Import-time pruning when clock is already initialized past expiry.
        let mut r_imp = signer();
        r_imp.set_now(1_000 + payments::DEFAULT_PERIOD_SECS);
        assert_eq!(r_imp.import_channels(&blob), Ok(1));
        assert!(st(&r_imp).swaps.is_empty(), "import with expired clock must prune unused swaps");
        assert!(r_imp.take_channels_dirty());

        // arm_channel rejects > MAX_SWAPS or fully-used swaps; encoder never emits
        // an undecodable blob even if a caller mutates ChannelState directly.
        let mut bad_st = st(&s).clone();
        bad_st.swaps = vec![
            policy::SwapApproval {
                give_asset: silv(),
                give_msat: 1_000,
                take_asset: asset(),
                take_msat: 1_000,
                at: 1_000,
                used: [true, true],
            };
            1
        ];
        let mut a = signer();
        assert!(a.arm_channel(PEER, DBID, bad_st.clone()).is_err());
        let mut store = ChannelStore::new();
        store.insert(PEER, DBID, bad_st);
        let enc = policy::encode_channel_store(&store);
        let (dec, _, _) = policy::decode_channel_store(&enc).expect("encoder must only emit decodable blobs");
        assert!(dec[0].1.swaps.is_empty());

        let mut over_st = st(&s).clone();
        over_st.swaps = vec![
            policy::SwapApproval {
                give_asset: silv(),
                give_msat: 1_000,
                take_asset: asset(),
                take_msat: 1_000,
                at: 1_000,
                used: [false, false],
            };
            policy::MAX_SWAPS + 1
        ];
        assert!(a.arm_channel(PEER, DBID, over_st.clone()).is_err());
        let mut store2 = ChannelStore::new();
        store2.insert(PEER, DBID, over_st);
        let enc2 = policy::encode_channel_store(&store2);
        let (dec2, _, _) = policy::decode_channel_store(&enc2).expect("encoder must cap at MAX_SWAPS");
        assert_eq!(dec2[0].1.swaps.len(), policy::MAX_SWAPS);
    }

    /// Overlapping pending swaps match the tightest approval rather than the
    /// first FIFO one, so executing a narrower swap (80k -> 50k) before a
    /// wider swap (100k -> 40k) succeeds whether both are fresh or the wider
    /// one is already half-applied; equal matches still prefer in-flight.
    #[test]
    fn overlapping_swaps_match_tightest_in_both_orders() {
        // 1. Both [false, false]: approve A (100k -> 40k), then B (80k -> 50k).
        // Execute B first, then A, on both sides.
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 40_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 80_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        // Local applies B (80k -> 50k), then A (100k -> 40k).
        let after_b = lanes_split(&s, 50_000, LANE - 80_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &after_b))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps[0].used, [false, false], "wider swap A must stay untouched");
        assert_eq!(st(&s).swaps[1].used, [true, false], "narrower swap B must be consumed on local");
        let after_ba = lanes_split(&s, 90_000, LANE - 180_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &after_ba))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps[0].used, [true, false]);
        assert_eq!(st(&s).swaps[1].used, [true, false]);
        // Remote applies B (80k -> 50k), then A (100k -> 40k) when both are [true, false].
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &after_b))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps.len(), 1);
        assert_eq!(st(&s).swaps[0].give_msat, 100_000_000, "wider swap A must remain for remote");
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 2, 5, LANE, &after_ba))), Outcome::Reply(_)));
        assert!(st(&s).swaps.is_empty());

        // 2. A (100k -> 40k) half-applied [true, false], B (80k -> 50k) fresh [false, false]:
        // Remote applies B first, then A; local finishes B.
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 40_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let local_a = lanes_split(&s, 40_000, LANE - 100_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &local_a))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps[0].used, [true, false]);
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 80_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        // Remote applies B (80k -> 50k) before A (100k -> 40k).
        let remote_b = lanes_split(&s, 50_000, LANE - 80_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &remote_b))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps[0].used, [true, false], "in-flight A must not be consumed by narrower B");
        assert_eq!(st(&s).swaps[1].used, [false, true], "exact-matching B must be consumed on remote");
        let remote_ba = lanes_split(&s, 90_000, LANE - 180_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 2, 5, LANE, &remote_ba))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps.len(), 1);
        assert_eq!(st(&s).swaps[0].give_msat, 80_000_000);
        assert_eq!(st(&s).swaps[0].used, [false, true]);
        // Local finishes B.
        let local_ab = lanes_split(&s, 90_000, LANE - 180_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &local_ab))), Outcome::Reply(_)));
        assert!(st(&s).swaps.is_empty());

        // 3. Equal slack (identical approvals): finishes the in-flight one first.
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 50_000_000, &asset(), 25_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let local_c = lanes_split(&s, 115_000, LANE - 230_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 3, 6, LANE, &local_c))), Outcome::Reply(_)));
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 50_000_000, &asset(), 25_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert_eq!(st(&s).swaps.len(), 2);
        assert_eq!(st(&s).swaps[0].used, [true, false]);
        assert_eq!(st(&s).swaps[1].used, [false, false]);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 3, 7, LANE, &local_c))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps.len(), 1);
        assert_eq!(st(&s).swaps[0].used, [false, false], "in-flight duplicate must finish first");
    }

    /// Permissive mode still consumes applied swap approvals so switching to
    /// enforce mode later cannot replay them, and skips recording swaps on
    /// closed or predates_validation channels.
    #[test]
    fn permissive_mode_consumes_swaps_and_skips_retired_channels() {
        let mut s = signer();
        s.set_policy(Policy::Permissive);
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));

        // Approve and apply a swap in permissive mode.
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert_eq!(st(&s).swaps.len(), 1);
        let swapped = lanes_split(&s, 50_000, LANE - 100_000, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert_eq!(st(&s).swaps[0].used, [true, false]);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert!(st(&s).swaps.is_empty(), "permissive mode must consume applied swap");

        // Switching to enforce mode must refuse replaying the already-applied swap.
        s.set_policy(Policy::Enforce);
        let replay = lanes_split(&s, 100_000, LANE - 200_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 0, 2, 4, LANE, &replay))));
        assert!(r.contains("SIGN_SYM_LANES_STATE refused: lane 1"), "{r}");

        // In permissive mode, closed or predates_validation channels never record swaps.
        s.set_policy(Policy::Permissive);
        s.store.get_mut(&PEER, DBID).unwrap().predates_validation = true;
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 10_000_000, &asset(), 5_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(st(&s).swaps.is_empty(), "predates_validation channel must not record swaps");

        s.store.get_mut(&PEER, DBID).unwrap().predates_validation = false;
        s.store.get_mut(&PEER, DBID).unwrap().closed = true;
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 10_000_000, &asset(), 5_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(st(&s).swaps.is_empty(), "closed channel must not record swaps");
    }

    /// The `closed => swaps.is_empty()` invariant is enforced by `arm_channel`,
    /// `ChannelStore::insert_if_absent` (Vacant), `encode_channel_store`, and
    /// `decode_channel_store`.
    #[test]
    fn closed_channel_forbids_pending_swaps() {
        let mut s = signer();
        s.set_now(1_000);
        track_lanes(&mut s);
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));

        let mut closed_with_swap = st(&s).clone();
        closed_with_swap.closed = true;
        assert!(!closed_with_swap.swaps.is_empty());

        // arm_channel rejects closed channels carrying swaps.
        let mut a = signer();
        assert!(a.arm_channel(PEER, DBID, closed_with_swap.clone()).is_err());

        // insert_if_absent's Vacant branch clears swaps on a closed channel.
        let mut store = ChannelStore::new();
        assert_eq!(store.insert_if_absent(PEER, DBID, closed_with_swap.clone()), policy::Imported::Added);
        assert!(store.get(&PEER, DBID).unwrap().swaps.is_empty());

        // encode_channel_store never emits swaps for a closed channel.
        let mut raw = ChannelStore::new();
        raw.insert(PEER, DBID, closed_with_swap);
        let enc = policy::encode_channel_store(&raw);
        let (dec, _, _) = policy::decode_channel_store(&enc).expect("encoder emits valid closed entry");
        assert!(dec[0].1.closed);
        assert!(dec[0].1.swaps.is_empty());

        // decode_channel_store rejects a crafted blob with closed == 1 and swaps > 0.
        let mut live_blob = policy::encode_channel_store(&s.store);
        assert_eq!(live_blob[4], policy::CHSTORE_VERSION);
        // Locate the entry's swap count byte (1) right before the 1-swap payload +
        // lanes_funding_checked(1) + trailing sections.
        let l = &s.store.ledger;
        let tail = (2 + 32 * l.charged_txids.len())
            + (2 + 32 * s.store.close_txids.len())
            + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
        let swap_bytes = 33 + 8 + 33 + 8 + 8 + 1;
        let swaps_count_pos = live_blob.len() - tail - 1 - swap_bytes - 1;
        assert_eq!(live_blob[swaps_count_pos], 1);
        // Right before swaps_count_pos: credit_enforceable(1=None), local_signed(1+40 or 1),
        // option_sym_lanes(1), closed(1). Since local state 0 was signed:
        // local_signed = 1 + 8 + 32 = 41 bytes, option_sym_lanes = 1 byte, credit_enforceable = 1 byte.
        let closed_pos = swaps_count_pos - 1 - 41 - 1 - 1;
        assert_eq!(live_blob[closed_pos], 0);
        live_blob[closed_pos] = 1;
        let err = match policy::decode_channel_store(&live_blob) {
            Err(e) => e,
            Ok(_) => panic!("expected closed channel with swaps to fail decode"),
        };
        assert!(err.contains("closed channel cannot carry swap approvals"), "{err}");
    }

    fn lane_kickoff_msg(
        s: &Signer,
        txid: &[u8; 32],
        vout: u32,
        in_asset: &[u8; 33],
        out_asset: &[u8; 33],
        sats: u64,
    ) -> Vec<u8> {
        let st = s.store.get(&PEER, DBID).unwrap();
        let ch = s.sym_channel(&PEER, DBID, st, out_asset).unwrap();
        let ko = ch.kickoff_spk(s.kernel().secp()).unwrap();
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(0x00);
        t.push(0x01);
        t.extend_from_slice(txid);
        t.extend_from_slice(&vout.to_le_bytes());
        t.push(0x00);
        t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        t.push(0x01);
        t.extend_from_slice(out_asset);
        t.push(0x01);
        t.extend_from_slice(&sats.to_be_bytes());
        t.push(0x00);
        t.extend(compact_size(ko.len()));
        t.extend_from_slice(&ko);
        t.extend_from_slice(&0u32.to_le_bytes());

        let spk = policy::p2wsh_spk(&funding_wscript(s));
        let mut wu = in_asset.to_vec();
        wu.push(0x01);
        wu.extend_from_slice(&sats.to_be_bytes());
        wu.push(0x00);
        wu.extend(compact_size(spk.len()));
        wu.extend_from_slice(&spk);
        let mut p = b"psbt\xff".to_vec();
        p.push(0x00);
        p.extend_from_slice(&[0x01, 0x01]);
        p.extend(compact_size(wu.len()));
        p.extend_from_slice(&wu);
        p.push(0x00);

        let mut w = Writer::new(msg::HSMD_SIGN_SYM_KICKOFF);
        w.u32(t.len() as u32);
        w.bytes(&t);
        w.u32(p.len() as u32);
        w.bytes(&p);
        w.bytes(&point(s, 5));
        w.into_vec()
    }

    fn main_req(hsmd_msg: Vec<u8>) -> Request {
        Request { is_main: true, node_id: [0; 33], dbid: 0, capabilities: 0, hsmd_msg }
    }

    fn peer_sign_lanes_state(
        s: &Signer,
        txid: &[u8; 32],
        vout: u32,
        we_opened: bool,
        num: i64,
        st_outs: &(Vec<sym::Out>, Vec<Option<[u8; 33]>>),
    ) -> [u8; 64] {
        let peer_sk = secret(4);
        let ours = s.kernel().channel_basepoints(&PEER, DBID)[3];
        let theirs = point(s, 4);
        let (a, b) = if we_opened { (&ours, &theirs) } else { (&theirs, &ours) };
        let ch = sym::Channel::new(&GENESIS, txid, vout, a, b, &asset(), 144);
        let (program, rest) = ch.state_in(s.kernel().secp(), num, &st_outs.0, &st_outs.1).unwrap();
        let msg = ch.upd_msg(num, &program, &rest);
        taproot::sign(s.kernel().secp(), &msg, &peer_sk)
    }

    fn lanes_msg_full(
        s: &Signer,
        owner: u8,
        commit_num: u64,
        num: i64,
        lanes: &[([u8; 33], u64)],
        st_outs: &(Vec<sym::Out>, Vec<Option<[u8; 33]>>),
        peer_sig: Option<[u8; 64]>,
    ) -> Vec<u8> {
        let ch = s.store.get(&PEER, DBID).unwrap();
        let mut w = Writer::new(msg::HSMD_SIGN_SYM_LANES_STATE);
        w.bytes(&ch.funding_txid);
        w.u32(ch.funding_txout as u32);
        w.bool(ch.is_outbound.unwrap_or(true));
        w.bytes(&point(s, 4));
        w.bytes(&asset());
        w.u64(FUNDING);
        w.u16(144);
        w.u16(lanes.len() as u16);
        for &(_, v) in lanes {
            w.u64(v);
        }
        w.u16((lanes.len() * 33) as u16);
        for &(a, _) in lanes {
            w.bytes(&a);
        }
        w.u8(owner | 0x80);
        w.u64(commit_num);
        w.u64(num as u64);
        w.u16(st_outs.0.len() as u16);
        for (o, a) in st_outs.0.iter().zip(&st_outs.1) {
            w.u64(o.amount);
            w.u16(o.spk.len() as u16);
            w.bytes(&o.spk);
            w.bool(a.is_some());
            if let Some(a) = a {
                w.bytes(a);
            }
        }
        w.bool(false);
        w.bytes(&[0; 64]);
        match peer_sig {
            Some(sig) => {
                w.bool(true);
                w.bytes(&sig);
            }
            None => {
                w.bool(false);
                w.bytes(&[0; 64]);
            }
        }
        w.u16(0);
        w.u16(0);
        w.into_vec()
    }

    /// Issue #158 (opener): the opener's device refuses every kickoff, state,
    /// swap and funding spend until `CHECK_SYM_LANES_FUNDING` verifies the
    /// funding transaction; once verified, it learns each lane's asset, value
    /// and output index directly from the funding transaction and refuses a
    /// lying host naming another asset, value or output.
    #[test]
    fn lanes_opener_requires_funding_check_and_rejects_lying_host() {
        let mut s = signer();
        let spk = policy::p2wsh_spk(&funding_wscript(&s));
        let (ftx, ftxid) = build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), LANE, spk.clone())]);
        let parsed_ftx = wire::parse_elements_tx(&ftx).unwrap();
        assert!(matches!(
            s.handle(&req(setup_msg_for(&s, true, &ftxid, 0, &lanes_type(), None))),
            Outcome::Reply(_)
        ));
        assert!(!st(&s).lanes_funding_checked);

        let mut fake = [0x99u8; 33];
        fake[0] = 0x01;

        // Before CHECK_SYM_LANES_FUNDING: kickoff (lane 0 & lane 1), state 0,
        // swap and funding_output are all refused for the opener.
        let r = refusal(s.handle(&req(lane_kickoff_msg(&s, &ftxid, 0, &asset(), &asset(), FUNDING))));
        assert!(r.contains("funding transaction is not checked yet"), "{r}");
        let r = refusal(s.handle(&req(lane_kickoff_msg(&s, &ftxid, 1, &fake, &fake, LANE))));
        assert!(r.contains("funding transaction is not checked yet"), "{r}");
        let open = lanes_split(&s, FUNDING, LANE, LANE);
        let r = refusal(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))));
        assert!(r.contains("funding transaction is not checked yet"), "{r}");
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 10_000, &asset(), 10_000))),
            Outcome::Reply(r) if r[2] == 0
        ));
        let fo_err = s.funding_output(&ftxid, 0, &parsed_ftx.outputs[0], kernel::Network::Elements).unwrap().unwrap_err();
        assert!(fo_err.contains("lanes funding transaction is not checked yet"), "{fo_err}");

        // Verify the real funding tx: device learns lane 0 (asset) and lane 1 (silv, vout 1, LANE).
        assert!(matches!(
            s.handle(&req(check_lanes_funding_msg(None, &ftx, &ftxid, 0, &[1]))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(st(&s).lanes_funding_checked);
        assert_eq!(st(&s).pay.asset, explicit_asset(&asset()));
        assert_eq!(st(&s).lanes.len(), 1);
        assert_eq!((st(&s).lanes[0].asset, st(&s).lanes[0].sats, st(&s).lanes[0].outnum), (silv(), LANE, Some(1)));

        // A lying host claiming lane 1 is `fake` (kickoff or state) is refused.
        let r = refusal(s.handle(&req(lane_kickoff_msg(&s, &ftxid, 1, &fake, &fake, LANE))));
        assert!(r.contains("not the lane in"), "{r}");
        let r = refusal(s.handle(&req(lane_kickoff_msg(&s, &ftxid, 1, &silv(), &silv(), LANE + 1))));
        assert!(r.contains("not the lane in"), "{r}");
        let r = refusal(s.handle(&req(lane_kickoff_msg(&s, &ftxid, 2, &fake, &fake, LANE))));
        assert!(r.contains("not a known lane"), "{r}");
        let fake_open = (
            open.0.clone(),
            vec![None, None, Some(fake), Some(fake)],
        );
        let r = refusal(s.handle(&req(lanes_msg_full(&s, 1, 0, 1, &[(fake, LANE)], &fake_open, None))));
        assert!(r.contains("this device knows 500000 atoms"), "{r}");
        // Adding a bogus 2nd further lane is refused.
        let r = refusal(s.handle(&req(lanes_msg_full(&s, 1, 0, 1, &[(silv(), LANE), (fake, 1000)], &open, None))));
        assert!(r.contains("names 2 lanes of the 1"), "{r}");

        // Honest kickoffs + remote state 0 + peer-signed local state 0 succeed.
        assert!(matches!(
            s.handle(&req(lane_kickoff_msg(&s, &ftxid, 0, &asset(), &asset(), FUNDING))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lane_kickoff_msg(&s, &ftxid, 1, &silv(), &silv(), LANE))),
            Outcome::Reply(_)
        ));
        assert!(matches!(s.handle(&req(lanes_msg(&s, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        // Before peer-signed local state 0, funding_output rejects both lanes.
        assert!(s.funding_output(&ftxid, 0, &parsed_ftx.outputs[0], kernel::Network::Elements).unwrap().is_err());
        assert!(s.funding_output(&ftxid, 1, &parsed_ftx.outputs[1], kernel::Network::Elements).unwrap().is_err());
        let sig = peer_sign_lanes_state(&s, &ftxid, 0, true, 0, &open);
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 0, 0, 0, &[(silv(), LANE)], &open, Some(sig)))),
            Outcome::Reply(_)
        ));
        // Now funding_output approves BOTH lane 0 and lane 1 (0 pushed) and rejects tampered outputs.
        assert_eq!(
            s.funding_output(&ftxid, 0, &parsed_ftx.outputs[0], kernel::Network::Elements),
            Some(Ok((explicit_asset(&asset()).unwrap(), 0)))
        );
        assert_eq!(
            s.funding_output(&ftxid, 1, &parsed_ftx.outputs[1], kernel::Network::Elements),
            Some(Ok((explicit_asset(&silv()).unwrap(), 0)))
        );
        let wrong_asset_out = kernel::TxOutput {
            asset: fake.to_vec(),
            value: parsed_ftx.outputs[1].value.clone(),
            nonce: parsed_ftx.outputs[1].nonce.clone(),
            script: parsed_ftx.outputs[1].script.clone(),
        };
        assert!(s.funding_output(&ftxid, 1, &wrong_asset_out, kernel::Network::Elements).unwrap().is_err());
        let mut bad_val = parsed_ftx.outputs[1].value.clone();
        bad_val[8] ^= 1;
        let wrong_val_out = kernel::TxOutput {
            asset: parsed_ftx.outputs[1].asset.clone(),
            value: bad_val,
            nonce: parsed_ftx.outputs[1].nonce.clone(),
            script: parsed_ftx.outputs[1].script.clone(),
        };
        assert!(s.funding_output(&ftxid, 1, &wrong_val_out, kernel::Network::Elements).unwrap().is_err());
    }

    /// Issue #158 (accepter): at open (before the funding is mined), only state
    /// 0 with zero balance in further lanes and the opening kickoffs may be
    /// signed; every state past state 0, any further-lane balance, swaps and
    /// closes are refused until `CHECK_SYM_LANES_FUNDING` verifies the mined
    /// funding transaction. A lying host that claimed a fake lane asset at open
    /// is caught when the real funding transaction arrives (and cannot forge
    /// one with the same txid).
    #[test]
    fn lanes_accepter_rejects_lied_asset_against_mined_funding() {
        let mut junk = [0x88u8; 33];
        junk[0] = 0x01;

        // 1. Lying host claims lane 1 is SILV, while the real mined tx holds JUNK.
        let mut s = signer();
        let spk = policy::p2wsh_spk(&funding_wscript(&s));
        let (real_tx, real_txid) =
            build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (junk, LANE, spk.clone())]);
        let (forged_tx, _) =
            build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), LANE, spk.clone())]);

        assert!(matches!(
            s.handle(&req(setup_msg_for(&s, false, &real_txid, 0, &lanes_type(), None))),
            Outcome::Reply(_)
        ));
        // State 0 paying this side > 0 in lane 1 before funding check: refused.
        let paid_lane1 = lanes_split(&s, 0, 1_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg_full(&s, 0, 0, 1, &[(silv(), LANE)], &paid_lane1, None))));
        assert!(r.contains("no further lane may pay this side"), "{r}");

        // State 0 with 0 in lane 1 (local odd=1, remote even=0 for accepter) + kickoffs: allowed.
        let zero = lanes_split(&s, 0, 0, LANE);
        let sig0 = peer_sign_lanes_state(&s, &real_txid, 0, false, 1, &zero);
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 0, 0, 1, &[(silv(), LANE)], &zero, Some(sig0)))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lane_kickoff_msg(&s, &real_txid, 0, &asset(), &asset(), FUNDING))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 1, 0, 0, &[(silv(), LANE)], &zero, None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lane_kickoff_msg(&s, &real_txid, 1, &silv(), &silv(), LANE))),
            Outcome::Reply(_)
        ));
        // Appending a bogus extra lane after state 0 is refused.
        let r = refusal(s.handle(&req(lane_kickoff_msg(&s, &real_txid, 2, &junk, &junk, LANE))));
        assert!(r.contains("not a known lane"), "{r}");

        // State 1 and swap are refused before funding is checked.
        let pay1 = lanes_split(&s, 0, 10_000, LANE);
        let r = refusal(s.handle(&req(lanes_msg_full(&s, 0, 1, 3, &[(silv(), LANE)], &pay1, None))));
        assert!(r.contains("no state past state 0"), "{r}");
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 10_000, &asset(), 10_000))),
            Outcome::Reply(r) if r[2] == 0
        ));

        // Real mined tx holds JUNK at vout 1, not SILV -> CHECK_SYM_LANES_FUNDING returns ok=false!
        assert!(matches!(
            s.handle(&main_req(check_lanes_funding_msg(
                Some((PEER, DBID)),
                &real_tx,
                &real_txid,
                0,
                &[1],
            ))),
            Outcome::Reply(r) if r[2] == 0
        ));
        let r = s.take_refusal().expect("refusal recorded");
        assert!(r.contains("not the 500000 atoms of"), "{r}");
        // Forged tx holding SILV has a different txid -> ok=false!
        assert!(matches!(
            s.handle(&main_req(check_lanes_funding_msg(
                Some((PEER, DBID)),
                &forged_tx,
                &real_txid,
                0,
                &[1],
            ))),
            Outcome::Reply(r) if r[2] == 0
        ));
        let r = s.take_refusal().expect("refusal recorded");
        assert!(r.contains("not the channel's funding"), "{r}");
        assert!(!st(&s).lanes_funding_checked);
        // Channel remains locked against state 1 and swaps.
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 0, 1, 3, &[(silv(), LANE)], &pay1, None))),
            Outcome::Reject(_)
        ));

        // 2. Honest accepter: real funding tx holds SILV at vout 1.
        let mut s = signer();
        let (honest_tx, honest_txid) =
            build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), LANE, spk)]);
        assert!(matches!(
            s.handle(&req(setup_msg_for(&s, false, &honest_txid, 0, &lanes_type(), None))),
            Outcome::Reply(_)
        ));
        let zero = lanes_split(&s, 0, 0, LANE);
        let sig0 = peer_sign_lanes_state(&s, &honest_txid, 0, false, 1, &zero);
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 0, 0, 1, &[(silv(), LANE)], &zero, Some(sig0)))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 1, 0, 0, &[(silv(), LANE)], &zero, None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lane_kickoff_msg(&s, &honest_txid, 1, &silv(), &silv(), LANE))),
            Outcome::Reply(_)
        ));
        let _ = s.take_channels_dirty();
        assert!(matches!(
            s.handle(&main_req(check_lanes_funding_msg(
                Some((PEER, DBID)),
                &honest_tx,
                &honest_txid,
                0,
                &[1],
            ))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(st(&s).lanes_funding_checked);
        assert!(s.take_channels_dirty());
        // Idempotent replay does not dirty the store.
        assert!(matches!(
            s.handle(&main_req(check_lanes_funding_msg(
                Some((PEER, DBID)),
                &honest_tx,
                &honest_txid,
                0,
                &[1],
            ))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(!s.take_channels_dirty());
        // Now state 1 paying accepter in SILV and swap approvals succeed.
        let pay1 = lanes_split(&s, 0, 100_000, LANE);
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 0, 1, 3, &[(silv(), LANE)], &pay1, None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(lanes_msg_full(&s, 1, 1, 2, &[(silv(), LANE)], &pay1, None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(swap_msg(&silv(), 10_000_000, &asset(), 5_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
    }

    /// Validation edge cases for `CHECK_SYM_LANES_FUNDING`, multi-lane
    /// out-of-order funding outputs, restart persistence, store invariants,
    /// and permissive mode.
    #[test]
    fn lanes_funding_check_validation_and_multi_lane_persistence() {
        let mut third = [0x77u8; 33];
        third[0] = 0x01;
        let change_spk = vec![0x00, 0x14, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
                              0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78];

        // 3-lane channel with out-of-order outputs:
        // vout 0 = lane 1 (SILV), vout 1 = change, vout 2 = lane 0 (asset),
        // vout 3 = change, vout 4 = lane 2 (third).
        let mut s = signer();
        let spk = policy::p2wsh_spk(&funding_wscript(&s));
        let (tx3, txid3) = build_lanes_funding_tx(&[
            (silv(), LANE, spk.clone()),
            (asset(), 12_345, change_spk.clone()),
            (asset(), FUNDING, spk.clone()),
            (third, 9_999, change_spk.clone()),
            (third, 250_000, spk.clone()),
        ]);
        assert!(matches!(
            s.handle(&req(setup_msg_for(&s, true, &txid3, 2, &lanes_type(), None))),
            Outcome::Reply(_)
        ));

        // Client/peerid mismatch, trailing bytes, duplicate/aliasing/missing outnum, wrong script.
        let check_refused = |s: &mut Signer, r: Request| -> String {
            assert!(matches!(s.handle(&r), Outcome::Reply(rep) if rep[2] == 0));
            s.take_refusal().expect("refusal reason")
        };
        let r = check_refused(&mut s, req(check_lanes_funding_msg(Some((PEER, DBID)), &tx3, &txid3, 2, &[0, 4])));
        assert!(r.contains("only the master client"), "{r}");
        let r = check_refused(&mut s, main_req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 4])));
        assert!(r.contains("master client must name"), "{r}");
        let mut trailing = check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 4]);
        trailing.push(0x00);
        let _ = check_refused(&mut s, req(trailing));
        let _ = check_refused(&mut s, req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 0])));
        let _ = check_refused(&mut s, req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[2, 4])));
        let _ = check_refused(&mut s, req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 9])));
        // Pointing a lane at change output 1 (wrong script): refused.
        let _ = check_refused(&mut s, req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[1, 4])));

        // Valid 3-lane check succeeds and persists across restart + setup_channel replay.
        assert!(matches!(
            s.handle(&req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 4]))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert_eq!(st(&s).lanes.len(), 2);
        assert_eq!((st(&s).lanes[0].asset, st(&s).lanes[0].sats, st(&s).lanes[0].outnum), (silv(), LANE, Some(0)));
        assert_eq!((st(&s).lanes[1].asset, st(&s).lanes[1].sats, st(&s).lanes[1].outnum), (third, 250_000, Some(4)));
        // Replaying with swapped lane order is refused.
        let _ = check_refused(&mut s, req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[4, 0])));
        // Distinct v21 mirror credits in both further lanes survive restart.
        let x = crate::payments::Offered { amount_msat: 10_000, hash: [1; 32], cltv: 100 };
        let y = crate::payments::Offered { hash: [2; 32], ..x };
        let lanes = &mut s.store.get_mut(&PEER, DBID).unwrap().lanes;
        lanes[0].pay.credit_for_local = vec![x, x];
        lanes[1].pay.credit_for_remote = vec![y];
        let blob = s.export_channels();
        assert_eq!(blob[4], 21);
        let mut r = restart(&blob, 2_000);
        assert!(st(&r).lanes_funding_checked);
        assert_eq!(st(&r).lanes, st(&s).lanes);
        assert!(matches!(
            r.handle(&req(setup_msg_for(&r, true, &txid3, 2, &lanes_type(), None))),
            Outcome::Reply(_)
        ));
        assert!(st(&r).lanes_funding_checked);

        // Blinded output / non-zero nonce / zero value / duplicate asset are all refused.
        {
            let mut s2 = signer();
            let mut blinded_asset = silv();
            blinded_asset[0] = 0x0a;
            let (btx, btxid) = build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (blinded_asset, LANE, spk.clone())]);
            assert!(matches!(s2.handle(&req(setup_msg_for(&s2, true, &btxid, 0, &lanes_type(), None))), Outcome::Reply(_)));
            let _ = check_refused(&mut s2, req(check_lanes_funding_msg(None, &btx, &btxid, 0, &[1])));

            // Explicit asset + explicit value + non-null 33-byte nonce: refused.
            let mut s_nonce = signer();
            let mut ntx = 2u32.to_le_bytes().to_vec();
            ntx.push(0x00);
            ntx.push(0x01);
            ntx.extend_from_slice(&[0xaa; 32]);
            ntx.extend_from_slice(&0u32.to_le_bytes());
            ntx.push(0x00);
            ntx.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
            ntx.push(0x02);
            // Output 0: valid lane 0.
            ntx.extend_from_slice(&asset());
            ntx.push(0x01);
            ntx.extend_from_slice(&FUNDING.to_be_bytes());
            ntx.push(0x00);
            ntx.extend(compact_size(spk.len()));
            ntx.extend_from_slice(&spk);
            // Output 1: explicit SILV + explicit LANE + non-null nonce (0x02 || 32B).
            ntx.extend_from_slice(&silv());
            ntx.push(0x01);
            ntx.extend_from_slice(&LANE.to_be_bytes());
            ntx.push(0x02);
            ntx.extend_from_slice(&[0x33; 32]);
            ntx.extend(compact_size(spk.len()));
            ntx.extend_from_slice(&spk);
            ntx.extend_from_slice(&0u32.to_le_bytes());
            let ntxid = wire::parse_elements_tx_span_txid(&ntx);
            assert!(matches!(s_nonce.handle(&req(setup_msg_for(&s_nonce, true, &ntxid, 0, &lanes_type(), None))), Outcome::Reply(_)));
            let _ = check_refused(&mut s_nonce, req(check_lanes_funding_msg(None, &ntx, &ntxid, 0, &[1])));

            let mut s3 = signer();
            let (ztx, ztxid) = build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), 0, spk.clone())]);
            assert!(matches!(s3.handle(&req(setup_msg_for(&s3, true, &ztxid, 0, &lanes_type(), None))), Outcome::Reply(_)));
            let _ = check_refused(&mut s3, req(check_lanes_funding_msg(None, &ztx, &ztxid, 0, &[1])));

            let mut s4 = signer();
            let (dtx, dtxid) = build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (asset(), LANE, spk.clone())]);
            assert!(matches!(s4.handle(&req(setup_msg_for(&s4, true, &dtxid, 0, &lanes_type(), None))), Outcome::Reply(_)));
            let _ = check_refused(&mut s4, req(check_lanes_funding_msg(None, &dtx, &dtxid, 0, &[1])));

            // Non-lanes symmetric channel refuses CHECK_SYM_LANES_FUNDING.
            let mut s5 = signer();
            let mut plain_sym = vec![0u8; 23];
            plain_sym[21] = 0x10;
            plain_sym[0] = 0x04;
            let (ltx, ltxid) = build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), LANE, spk.clone())]);
            assert!(matches!(s5.handle(&req(setup_msg_for(&s5, true, &ltxid, 0, &plain_sym, None))), Outcome::Reply(_)));
            let _ = check_refused(&mut s5, req(check_lanes_funding_msg(None, &ltx, &ltxid, 0, &[1])));

            // Legacy record with unknown lanes type (option_sym_lanes == None, lanes empty)
            // still refuses an opener's further-lane kickoff before funding is checked.
            let mut s6 = signer();
            assert!(matches!(s6.handle(&req(setup_msg_for(&s6, true, &ltxid, 0, &lanes_type(), None))), Outcome::Reply(_)));
            s6.store.get_mut(&PEER, DBID).unwrap().option_sym_lanes = None;
            let r = refusal(s6.handle(&req(lane_kickoff_msg(&s6, &ltxid, 1, &silv(), &silv(), LANE))));
            assert!(r.contains("funding transaction is not checked yet"), "{r}");

            // Coinbase-funded multi-asset transaction (txhash=0, index=0xffffffff)
            // is not misread as an issuance and verifies cleanly.
            let mut cb = 2u32.to_le_bytes().to_vec();
            cb.push(0x00);
            cb.push(0x01);
            cb.extend_from_slice(&[0x00; 32]);
            cb.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            cb.push(0x02);
            cb.extend_from_slice(&[0x51, 0x01]);
            cb.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            cb.push(0x02);
            for (a, v) in [(asset(), FUNDING), (silv(), LANE)] {
                cb.extend_from_slice(&a);
                cb.push(0x01);
                cb.extend_from_slice(&v.to_be_bytes());
                cb.push(0x00);
                cb.extend(compact_size(spk.len()));
                cb.extend_from_slice(&spk);
            }
            cb.extend_from_slice(&0u32.to_le_bytes());
            let cb_txid = wire::parse_elements_tx_span_txid(&cb);
            let mut s7 = signer();
            assert!(matches!(s7.handle(&req(setup_msg_for(&s7, true, &cb_txid, 0, &lanes_type(), None))), Outcome::Reply(_)));
            assert!(matches!(
                s7.handle(&req(check_lanes_funding_msg(None, &cb, &cb_txid, 0, &[1]))),
                Outcome::Reply(r) if r[2] == 1
            ));
            assert!(st(&s7).lanes_funding_checked);
        }

        // Store invariants: arm_channel & decode_channel_store reject
        // lanes_funding_checked=true with empty lanes or missing outnum or bad flag.
        let mut bad = st(&s).clone();
        bad.lanes.clear();
        bad.lanes_funding_checked = true;
        let mut a = signer();
        assert!(a.arm_channel(PEER, DBID, bad.clone()).is_err());
        let mut store = ChannelStore::new();
        store.insert(PEER, DBID, bad);
        let enc = policy::encode_channel_store(&store);
        let (dec, _, _) = policy::decode_channel_store(&enc).expect("encoder sanitizes invalid flag");
        assert!(!dec[0].1.lanes_funding_checked);

        let mut bad2 = st(&s).clone();
        bad2.lanes[0].outnum = None;
        bad2.lanes_funding_checked = true;
        assert!(a.arm_channel(PEER, DBID, bad2).is_err());

        let mut bad_flag = policy::encode_channel_store(&s.store);
        let l = &s.store.ledger;
        let tail = (2 + 32 * l.charged_txids.len())
            + (2 + 32 * s.store.close_txids.len())
            + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
        let flag_pos = bad_flag.len() - tail - 1;
        assert_eq!(bad_flag[flag_pos], 1);
        bad_flag[flag_pos] = 2;
        assert!(policy::decode_channel_store(&bad_flag).is_err());

        // Permissive mode: bad funding returns ok=true without marking checked;
        // valid funding marks checked; states signed before the funding check
        // are still tracked so switching to enforce mode does not freeze the
        // channel with "skips ahead".
        let mut p = signer();
        p.set_policy(Policy::Permissive);
        p.set_now(1_000);
        let (ptx, ptxid) = build_lanes_funding_tx(&[(asset(), FUNDING, spk.clone()), (silv(), LANE, spk)]);
        assert!(matches!(p.handle(&req(setup_msg_for(&p, true, &ptxid, 0, &lanes_type(), None))), Outcome::Reply(_)));
        assert!(matches!(p.handle(&req(check_lanes_funding_msg(None, &tx3, &ptxid, 0, &[1]))), Outcome::Reply(r) if r[2] == 1));
        assert!(!st(&p).lanes_funding_checked);
        let open = lanes_split(&p, 0, LANE, LANE);
        assert!(matches!(p.handle(&req(lanes_msg(&p, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(p.handle(&req(lanes_msg(&p, 1, 0, 1, LANE, &open))), Outcome::Reply(_)));
        assert!(matches!(
            p.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))),
            Outcome::Reply(r) if r[2] == 1
        ));
        let swapped = lanes_split(&p, 50_000, LANE - 100_000, LANE);
        assert!(matches!(p.handle(&req(lanes_msg(&p, 0, 1, 2, LANE, &swapped))), Outcome::Reply(_)));
        assert!(matches!(p.handle(&req(lanes_msg(&p, 1, 1, 3, LANE, &swapped))), Outcome::Reply(_)));
        assert!(st(&p).swaps.is_empty());
        // Now verify funding and switch to enforce: state 2 signs cleanly!
        assert!(matches!(p.handle(&req(check_lanes_funding_msg(None, &ptx, &ptxid, 0, &[1]))), Outcome::Reply(r) if r[2] == 1));
        assert!(st(&p).lanes_funding_checked);
        p.set_policy(Policy::Enforce);
        let next2 = lanes_split(&p, 60_000, LANE - 100_000, LANE);
        assert!(matches!(p.handle(&req(lanes_msg(&p, 0, 2, 4, LANE, &next2))), Outcome::Reply(_)));
        assert!(matches!(p.handle(&req(lanes_msg(&p, 1, 2, 5, LANE, &next2))), Outcome::Reply(_)));

        // Legacy v19 store with pending swap approvals and 3 lanes upgrades
        // cleanly: pending swaps survive, swaps/states wait for
        // CHECK_SYM_LANES_FUNDING, and then the swap completes.
        let mut s_v19 = signer();
        s_v19.set_now(1_000);
        assert!(matches!(s_v19.handle(&req(setup_msg_for(&s_v19, true, &txid3, 2, &lanes_type(), None))), Outcome::Reply(_)));
        assert!(matches!(s_v19.handle(&req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 4]))), Outcome::Reply(r) if r[2] == 1));
        let mine = taproot::p2wpkh(&s_v19.kernel().channel_basepoints(&PEER, DBID)[1]);
        let theirs = taproot::p2wpkh(&point(&s_v19, 2));
        let open3 = (
            vec![
                sym::Out { amount: FUNDING, spk: theirs.clone() },
                sym::Out { amount: LANE, spk: mine.clone() },
                sym::Out { amount: 250_000, spk: mine.clone() },
            ],
            vec![None, Some(silv()), Some(third)],
        );
        assert!(matches!(s_v19.handle(&req(lanes_msg_full(&s_v19, 0, 0, 0, &[(silv(), LANE), (third, 250_000)], &open3, None))), Outcome::Reply(_)));
        assert!(matches!(s_v19.handle(&req(lanes_msg_full(&s_v19, 1, 0, 1, &[(silv(), LANE), (third, 250_000)], &open3, None))), Outcome::Reply(_)));
        assert!(matches!(s_v19.handle(&req(swap_msg(&silv(), 100_000_000, &asset(), 50_000_000))), Outcome::Reply(r) if r[2] == 1));
        let v20_p = policy::encode_channel_store_v20(&s_v19.store);
        let l = &s_v19.store.ledger;
        let tail = (2 + 32 * l.charged_txids.len())
            + (2 + 32 * s_v19.store.close_txids.len())
            + (2 + 40 * l.approvals.len() + 2 + 49 * l.spends.len());
        let at20 = v20_p.len() - tail - 1;
        assert_eq!(v20_p[at20], 1);
        let mut v19_p = [&v20_p[..at20], &v20_p[at20 + 1..]].concat();
        v19_p[4] = 19;
        let mac = s_v19.chstore_mac(&v19_p);
        v19_p.extend_from_slice(&mac);
        let mut upg = restart(&v19_p, 1_050);
        assert!(!st(&upg).lanes_funding_checked);
        assert_eq!(st(&upg).lanes.len(), 2);
        assert_eq!(st(&upg).swaps.len(), 1);
        let swapped3 = (
            vec![
                sym::Out { amount: FUNDING - 50_000, spk: theirs.clone() },
                sym::Out { amount: 50_000, spk: mine.clone() },
                sym::Out { amount: 100_000, spk: theirs.clone() },
                sym::Out { amount: LANE - 100_000, spk: mine.clone() },
                sym::Out { amount: 250_000, spk: mine },
            ],
            vec![None, None, Some(silv()), Some(silv()), Some(third)],
        );
        assert!(matches!(
            upg.handle(&req(lanes_msg_full(&upg, 0, 1, 2, &[(silv(), LANE), (third, 250_000)], &swapped3, None))),
            Outcome::Reject(_)
        ));
        assert!(matches!(
            upg.handle(&req(check_lanes_funding_msg(None, &tx3, &txid3, 2, &[0, 4]))),
            Outcome::Reply(r) if r[2] == 1
        ));
        assert!(matches!(
            upg.handle(&req(lanes_msg_full(&upg, 0, 1, 2, &[(silv(), LANE), (third, 250_000)], &swapped3, None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            upg.handle(&req(lanes_msg_full(&upg, 1, 1, 3, &[(silv(), LANE), (third, 250_000)], &swapped3, None))),
            Outcome::Reply(_)
        ));
        assert!(st(&upg).swaps.is_empty());
    }

    #[test]
    fn lanes_sign_sym_htlc_allows_further_lane_and_rejects_foreign_asset() {
        let mut s = signer();
        s.set_now(1_000);
        let (ftx, ftxid) = lanes_funding_for(&s);
        assert!(matches!(
            s.handle(&req(setup_msg_for(&s, true, &ftxid, 0, &lanes_type(), None))),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            s.handle(&req(check_lanes_funding_msg(None, &ftx, &ftxid, 0, &[1]))),
            Outcome::Reply(r) if r[2] == 1
        ));
        // Sign state 0 so st.pay.asset is populated (lane 0's asset).
        let open = lanes_split(&s, 0, LANE, LANE);
        assert!(matches!(s.handle(&req(lanes_msg(&s, 0, 0, 0, LANE, &open))), Outcome::Reply(_)));
        assert!(st(&s).pay.asset.is_some());

        let k = s.kernel();
        let our_htlc = k.channel_basepoints(&PEER, DBID)[2];
        let leaf = sym::leaf_htlc_timeout(&our_htlc, 500);
        let htlc_spk = {
            let mut spk = vec![0x51, 0x20];
            spk.extend_from_slice(&[0x42; 32]);
            spk
        };
        let own_sweep = k.wallet_scripts(1)[0].clone();
        let third_asset = {
            let mut a = [0x99u8; 33];
            a[0] = 0x01;
            a
        };

        let build_htlc_claim = |claim_asset: [u8; 33]| -> Vec<u8> {
            let mut exp_val = [0u8; 9];
            exp_val[0] = 0x01;
            exp_val[1..].copy_from_slice(&100_000u64.to_be_bytes());
            let mut out_val = [0u8; 9];
            out_val[0] = 0x01;
            out_val[1..].copy_from_slice(&99_000u64.to_be_bytes());

            // Minimal serialized Elements tx (1 input, 1 own-script output, 1 fee output).
            let mut raw = Vec::new();
            raw.extend_from_slice(&2u32.to_le_bytes()); // version
            raw.push(0x00); // flag (no witness)
            raw.push(1); // 1 input
            raw.extend_from_slice(&[0x33; 32]); // prev txid
            raw.extend_from_slice(&0u32.to_le_bytes()); // prev vout
            raw.push(0); // scriptSig len
            raw.extend_from_slice(&0xffff_fffeu32.to_le_bytes()); // sequence
            raw.push(2); // 2 outputs
            // output 0: own sweep script
            raw.extend_from_slice(&claim_asset);
            raw.extend_from_slice(&out_val);
            raw.push(0x00); // null nonce
            raw.push(own_sweep.len() as u8);
            raw.extend_from_slice(&own_sweep);
            // output 1: explicit fee output (1000 atoms)
            let mut fee_val = [0u8; 9];
            fee_val[0] = 0x01;
            fee_val[1..].copy_from_slice(&1_000u64.to_be_bytes());
            raw.extend_from_slice(&claim_asset);
            raw.extend_from_slice(&fee_val);
            raw.push(0x00); // null nonce
            raw.push(0); // empty script (fee)
            raw.extend_from_slice(&500u32.to_le_bytes()); // locktime

            // Minimal PSET v2 carrying witness_utxo for input 0.
            let rec = |key: &[u8], val: &[u8]| -> Vec<u8> {
                let mut out = Vec::new();
                out.push(key.len() as u8);
                out.extend_from_slice(key);
                out.push(val.len() as u8);
                out.extend_from_slice(val);
                out
            };
            let mut wu = Vec::new();
            wu.extend_from_slice(&claim_asset);
            wu.extend_from_slice(&exp_val);
            wu.push(0x00); // null nonce
            wu.push(htlc_spk.len() as u8);
            wu.extend_from_slice(&htlc_spk);

            let mut pset = b"pset\xff".to_vec();
            pset.extend(rec(&[0x02], &2u32.to_le_bytes()));
            pset.extend(rec(&[0x04], &[1]));
            pset.extend(rec(&[0x05], &[2]));
            pset.push(0x00); // end global
            pset.extend(rec(&[0x01], &wu));
            pset.extend(rec(&[0x0e], &[0x33; 32]));
            pset.extend(rec(&[0x0f], &0u32.to_le_bytes()));
            pset.push(0x00); // end input 0
            pset.push(0x00); // end output 0
            pset.push(0x00); // end output 1

            let mut w = Writer::new(msg::HSMD_SIGN_SYM_HTLC);
            w.u32(raw.len() as u32);
            w.bytes(&raw);
            w.u32(pset.len() as u32);
            w.bytes(&pset);
            w.u32(0); // input 0
            w.u16(leaf.len() as u16);
            w.bytes(&leaf);
            w.bytes(&PEER);
            w.u64(DBID);
            w.into_vec()
        };

        // Lane 0 (gold) HTLC claim signs.
        assert!(matches!(s.handle(&req(build_htlc_claim(asset()))), Outcome::Reply(_)));
        // Further lane (silv) HTLC claim signs.
        assert!(matches!(s.handle(&req(build_htlc_claim(silv()))), Outcome::Reply(_)));
        // Foreign third asset HTLC claim is refused with asset mismatch.
        assert!(matches!(
            s.handle(&req(build_htlc_claim(third_asset))),
            Outcome::Reject(ref why) if why.contains("not in the channel's asset")
        ));

        // Upgraded v19 on-chain lanes channel (lanes_funding_checked == false)
        // can still sweep further-lane HTLCs to our own wallet scripts.
        let mut s_un = signer();
        s_un.set_now(1_000);
        let mut st_un = st(&s).clone();
        st_un.lanes_funding_checked = false;
        s_un.arm_channel(PEER, DBID, st_un).unwrap();
        assert!(matches!(s_un.handle(&req(build_htlc_claim(silv()))), Outcome::Reply(_)));
        assert!(matches!(
            s_un.handle(&req(build_htlc_claim(third_asset))),
            Outcome::Reject(ref why) if why.contains("not in the channel's asset")
        ));
    }

}
