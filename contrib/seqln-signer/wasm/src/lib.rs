//! WASM/browser binding for the SeqLN Tier-2 device signer.
//!
//! This crate adds NO crypto and NO I/O: it is a thin wasm-bindgen shim over the
//! `seqln-signer` library (kernel + wire + frame + dispatch + policy + noise),
//! which is already pure and compiles to `wasm32-unknown-unknown` untouched. The
//! shim exists only to hand JavaScript an ergonomic API:
//!
//!   * [`Signer`] — construct from an `hsm_secret` (the mnemonic format, exactly
//!     the on-disk bytes) and drive one framed hsmd request -> reply per call
//!     with [`Signer::process_frame`]. Byte-for-byte identical to the native
//!     `seqln-signer` serve loop, but with a `&[u8]` in / `Vec<u8>` out instead
//!     of a socket. This is what a browser page (or a Node harness) calls.
//!
//!   * [`NoiseSession`] — the BOLT-8 Noise_XK **initiator** the browser device
//!     plays when it connects OUT to a hosted `hsmd-proxy` running in responder
//!     (listen) mode. wasm has no RNG, so the caller injects the 32-byte
//!     ephemeral entropy (from `crypto.getRandomValues`).
//!
//! Everything is a pure function of its inputs, so the same wasm module runs in
//! a browser (WebSocket adapter) or in Node (TCP adapter) with no change.

use seqln_signer::dispatch::{Outcome, Signer as InnerSigner};
use seqln_signer::frame;
use seqln_signer::hsm_secret;
use seqln_signer::noise::{self, Initiator, Transport};
use seqln_signer::payments::{AssetKey, DefaultLimit};
use seqln_signer::policy::{AnchorType, ChannelState, Policy};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    /// The page's clock (ms since the epoch): payment approvals and charges
    /// expire against it.
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn date_now() -> f64;
}

/// A whole, non-negative number of atoms or seconds from JavaScript.
fn whole(v: f64, what: &str) -> Result<u64, JsError> {
    if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= 9_007_199_254_740_991.0 {
        Ok(v as u64)
    } else {
        Err(JsError::new(&format!("{what} must be a whole, non-negative number, got {v}")))
    }
}

fn arr32(b: &[u8], what: &str) -> Result<[u8; 32], JsError> {
    b.try_into()
        .map_err(|_| JsError::new(&format!("{what} must be 32 bytes, got {}", b.len())))
}
fn arr33(b: &[u8], what: &str) -> Result<[u8; 33], JsError> {
    b.try_into()
        .map_err(|_| JsError::new(&format!("{what} must be 33 bytes, got {}", b.len())))
}

/// The device signer. Holds the mnemonic-derived crypto kernel and per-channel
/// policy state, exactly like the native `dispatch::Signer`.
#[wasm_bindgen]
pub struct Signer {
    inner: InnerSigner,
    /// The reason the LAST request was refused, if it was. A policy refusal and an
    /// unimplemented message are the same zero-length sentinel on the wire, so without
    /// this the host cannot tell "I will not sign that, because X" from "I do not know
    /// that message" — and neither reaches any log.
    last_reject: Option<String>,
}

#[wasm_bindgen]
impl Signer {
    /// Construct from the raw `hsm_secret` bytes (mnemonic format:
    /// `32 zero bytes || mnemonic`, i.e. the exact on-disk file). Throws on a
    /// malformed / unsupported secret.
    #[wasm_bindgen(constructor)]
    pub fn new(hsm_secret_bytes: &[u8]) -> Result<Signer, JsError> {
        let secret = hsm_secret::parse(hsm_secret_bytes).map_err(|e| JsError::new(&e))?;
        Ok(Signer {
            inner: InnerSigner::new(secret),
            last_reject: None,
        })
    }

    /// Convenience: construct from just the mnemonic string (no passphrase),
    /// synthesizing the `32 zero bytes || mnemonic` on-disk form.
    #[wasm_bindgen(js_name = fromMnemonic)]
    pub fn from_mnemonic(mnemonic: &str) -> Result<Signer, JsError> {
        let mut bytes = vec![0u8; 32];
        bytes.extend_from_slice(mnemonic.as_bytes());
        Signer::new(&bytes)
    }

    /// Turn the M4 validating policy on (`enforce`) or off (`permissive`). The
    /// browser build has no env, so this is how a caller selects enforce mode.
    #[wasm_bindgen(js_name = setEnforce)]
    pub fn set_enforce(&mut self, enforce: bool) {
        let policy = if enforce { Policy::Enforce } else { Policy::Permissive };
        self.inner.set_policy(policy);
    }

    /// The node's OWN wallet sweep scriptPubKey for key `index`: p2wpkh of the
    /// bip86 key when `taproot` is false (the Elements sweep destination), or the
    /// bip86 taproot output when true (the Bitcoin sweep destination). Lets a JS
    /// harness synthesize a legit sweep output (and tamper it) for the enforce
    /// custody proof, without hard-coding key derivation in JS.
    #[wasm_bindgen(js_name = walletSweepScript)]
    pub fn wallet_sweep_script(&self, index: u32, taproot: bool) -> Vec<u8> {
        self.inner.wallet_sweep_script(index, taproot)
    }

    /// Drive ONE hsmd request -> reply. `frame_bytes` is a single signer-split
    /// frame (`signer_frame.h`: little-endian `u32 len | is_main | node_id? |
    /// dbid | capabilities | hsmd_msg`); the return is the single framed reply
    /// (`u32 len | hsmd_reply`, a zero-length body being the error sentinel) —
    /// byte-for-byte what the native serve loop writes back. Throws only on a
    /// libhsmd-fatal condition (which closes the transport natively).
    /// The reason the last request was refused, or answered without the
    /// signature it asked for (cleared by the next request).
    #[wasm_bindgen(js_name = lastReject, getter)]
    pub fn last_reject(&self) -> Option<String> {
        self.last_reject.clone()
    }

    /// Set the payment limit, in atoms per period, for one asset (`asset` a
    /// display-order asset id or `"btc"`) or, with `asset` undefined, the
    /// same number of atoms for every asset in place of the default in the
    /// reference unit. `atoms` undefined or null: no limit.
    #[wasm_bindgen(js_name = setPaymentLimit)]
    pub fn set_payment_limit(&mut self, asset: Option<String>, atoms: Option<f64>) -> Result<(), JsError> {
        let atoms = match atoms {
            Some(a) => Some(whole(a, "atoms")?),
            None => None,
        };
        let mut limits = self.inner.limits().clone();
        match asset {
            None => {
                limits.default = match atoms {
                    Some(a) => DefaultLimit::Atoms(a),
                    None => DefaultLimit::None,
                }
            }
            Some(a) => {
                limits.per_asset.insert(AssetKey::parse(&a).map_err(|e| JsError::new(&e))?, atoms);
            }
        }
        self.inner.set_limits(limits);
        Ok(())
    }

    /// Set the default payment limit, in reference atoms per period, that
    /// every asset without a limit of its own is held to at its rate
    /// (`setAssetRate`). `reference` undefined or null: no limit. The default
    /// is 1,000 reference units (10^11 reference atoms) a day.
    #[wasm_bindgen(js_name = setReferencePaymentLimit)]
    pub fn set_reference_payment_limit(&mut self, reference: Option<f64>) -> Result<(), JsError> {
        let mut limits = self.inner.limits().clone();
        limits.default = match reference {
            Some(r) => DefaultLimit::Reference(whole(r, "reference atoms")?),
            None => DefaultLimit::None,
        };
        self.inner.set_limits(limits);
        Ok(())
    }

    /// Give the rate the reference limit is converted at for one asset
    /// (`asset` a display-order asset id or `"btc"`), as the node's fee
    /// exchange rates give it: reference atoms per 10^8 atoms of the asset.
    /// `rate` undefined, null or 0 forgets it, and the asset is then held to
    /// 10,000,000 of its own atoms.
    #[wasm_bindgen(js_name = setAssetRate)]
    pub fn set_asset_rate(&mut self, asset: String, rate: Option<f64>) -> Result<(), JsError> {
        let key = AssetKey::parse(&asset).map_err(|e| JsError::new(&e))?;
        let mut limits = self.inner.limits().clone();
        match rate {
            Some(r) if r > 0.0 => {
                limits.rates.insert(key, whole(r, "rate")?);
            }
            _ => {
                limits.rates.remove(&key);
            }
        }
        self.inner.set_limits(limits);
        Ok(())
    }

    /// The payment limit for one asset (`asset` a display-order asset id or
    /// `"btc"`), in its atoms per period; undefined when it has none.
    #[wasm_bindgen(js_name = paymentLimit)]
    pub fn payment_limit(&self, asset: String) -> Result<Option<f64>, JsError> {
        let key = AssetKey::parse(&asset).map_err(|e| JsError::new(&e))?;
        Ok(self.inner.limits().limit_atoms(&key).map(|a| a as f64))
    }

    /// Set the period the payment limits apply over, in seconds (default a
    /// day).
    #[wasm_bindgen(js_name = setPaymentPeriod)]
    pub fn set_payment_period(&mut self, seconds: f64) -> Result<(), JsError> {
        let secs = whole(seconds, "seconds")?;
        if secs == 0 {
            return Err(JsError::new("the payment period must be at least a second"));
        }
        let mut limits = self.inner.limits().clone();
        limits.period_secs = secs;
        self.inner.set_limits(limits);
        Ok(())
    }

    /// Name a scriptPubKey of the wallet that holds this device's seed: a
    /// cooperative close may then pay this side's balance to it, held to the
    /// same balance as a close to the node's wallet. Only the page can name
    /// one, never the node; named again after every start.
    #[wasm_bindgen(js_name = approveCloseDestination)]
    pub fn approve_close_destination(&mut self, script: &[u8]) {
        self.inner.approve_close_destination(script.to_vec());
    }

    /// The user approved, on this page, one spend of the node's wallet
    /// coins paying `script` (an address outside this wallet) at most
    /// `atoms` of `asset` (`btc` or a display-order asset id). The node may
    /// then have that spend signed; what it pays there counts against the
    /// asset's payment limit with the fee. Call it only from the page's own
    /// confirmation, which the host cannot give: the host's word is never an
    /// approval. It pays one spend and waits ten minutes for it; not kept
    /// across a restart.
    #[wasm_bindgen(js_name = approveSpend)]
    pub fn approve_spend(&mut self, script: &[u8], asset: String, atoms: f64) -> Result<(), JsError> {
        let key = AssetKey::parse(&asset).map_err(|e| JsError::new(&e))?;
        let atoms = whole(atoms, "atoms")?;
        if script.is_empty() || atoms == 0 {
            return Err(JsError::new("an approval names a script and at least one atom"));
        }
        self.inner.set_now((date_now() / 1000.0) as u64);
        self.inner.approve_spend(script.to_vec(), key, atoms);
        Ok(())
    }

    /// Withdraw every approval of an outside address not yet used for a
    /// spend (the user cancelled the payment).
    #[wasm_bindgen(js_name = cancelSpendApprovals)]
    pub fn cancel_spend_approvals(&mut self) {
        self.inner.cancel_spend_approvals();
    }

    #[wasm_bindgen(js_name = processFrame)]
    pub fn process_frame(&mut self, frame_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.set_now((date_now() / 1000.0) as u64);
        let mut rd: &[u8] = frame_bytes;
        let req = match frame::read_request(&mut rd) {
            Ok(Some(r)) => r,
            Ok(None) => return Err(JsError::new("short/empty frame")),
            Err(e) => return Err(JsError::new(&format!("frame decode error: {e}"))),
        };
        self.last_reject = None;
        let reply: Vec<u8> = match self.inner.handle(&req) {
            // Answered, but not with what was asked for (a withdrawal the
            // device returns unsigned): keep the reason as for a refusal.
            Outcome::Reply(bytes) => {
                self.last_reject = self.inner.take_refusal();
                bytes
            }
            // Sentinel and (policy) Reject are both the zero-length wire sentinel.
            //
            // But the REASON must not die here. Outcome::Reject documents itself as
            // "the reason is logged so a theft attempt is visible" — and this build
            // dropped it on the floor, so a refusal reached the node as an anonymous
            // empty reply. The node then logs only "signerd rejected request", channeld
            // dies, and every payment on that channel fails with "First peer not ready"
            // with nothing anywhere saying WHY the signer said no.
            //
            // That is the whole security payoff of the signer split rendered mute: a
            // policy refusal and an unimplemented message look identical. Record it so
            // the host can surface it (last_reject) and log it.
            Outcome::Sentinel => {
                self.last_reject = Some("unimplemented or malformed request".to_string());
                Vec::new()
            }
            Outcome::Reject(reason) => {
                self.last_reject = Some(reason);
                Vec::new()
            }
            Outcome::Fatal(m) => return Err(JsError::new(&format!("fatal: {m}"))),
        };
        let mut out = Vec::with_capacity(4 + reply.len());
        frame::write_reply(&mut out, &reply).expect("write to Vec never fails");
        Ok(out)
    }

    // =====================================================================
    // Channel-store persistence + recovery (the host's restart contract).
    //
    // `setup_channel` is sent ONCE, at channel creation. A reloaded page (a
    // fresh wasm instance) has therefore lost every channel, enforce mode
    // refuses all their commitment signs, channeld dies at init, and the
    // channel funds are frozen — closing needs a signature too. The host
    // persists `exportChannels` whenever `takeChannelsDirty` says so and
    // feeds it back to `importChannels` on boot. The blob carries no secrets
    // and is authenticated by a seed-derived MAC, so a tampered or foreign
    // blob fails import instead of poisoning validation.
    // =====================================================================

    /// The persistable channel store (canonical payload + seed-keyed MAC).
    #[wasm_bindgen(js_name = exportChannels)]
    pub fn export_channels(&self) -> Vec<u8> {
        self.inner.export_channels()
    }

    /// Restore a persisted channel store. Live entries are never overwritten;
    /// returns how many were added. Throws on a bad MAC / malformed blob.
    #[wasm_bindgen(js_name = importChannels)]
    pub fn import_channels(&mut self, blob: &[u8]) -> Result<u32, JsError> {
        self.inner.set_now((date_now() / 1000.0) as u64);
        self.inner.import_channels(blob).map_err(|e| JsError::new(&e))
    }

    /// The store changed since last asked (take-and-clear) — the cue to
    /// persist `exportChannels`.
    #[wasm_bindgen(js_name = takeChannelsDirty)]
    pub fn take_channels_dirty(&mut self) -> bool {
        self.inner.take_channels_dirty()
    }

    /// The host could not persist the store it took: keep it marked as
    /// changed so later replies stay refused until a save succeeds.
    #[wasm_bindgen(js_name = markChannelsDirty)]
    pub fn mark_channels_dirty(&mut self) {
        self.inner.mark_channels_dirty()
    }

    /// The (peer node_id 33 bytes || dbid 8 bytes LE) of the most recent
    /// "no tracked channel" refusal, take-and-clear; null when none. The
    /// host's cue to fetch that channel off the node and `armChannel` it.
    #[wasm_bindgen(js_name = takeLastUntracked)]
    pub fn take_last_untracked(&mut self) -> Option<Vec<u8>> {
        self.inner.take_last_untracked().map(|(node_id, dbid)| {
            let mut v = Vec::with_capacity(41);
            v.extend_from_slice(&node_id);
            v.extend_from_slice(&dbid.to_le_bytes());
            v
        })
    }

    /// The channels that predate validation (they came from the store of a
    /// device that validated nothing, and this device signs no commitment
    /// step for them; their peer closes them), as JSON: an array of
    /// `{peerId, dbid, fundingTxid, fundingOutnum, fundingSats}`, the txid in
    /// display order, hex strings throughout. `[]` when there are none.
    #[wasm_bindgen(js_name = predatingChannels)]
    pub fn predating_channels(&self) -> String {
        let items: Vec<String> = self
            .inner
            .predating_channels()
            .into_iter()
            .map(|(node_id, dbid, txid, outnum, sats)| {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                let mut display = txid;
                display.reverse();
                format!(
                    "{{\"peerId\":\"{}\",\"dbid\":{},\"fundingTxid\":\"{}\",\"fundingOutnum\":{},\"fundingSats\":{}}}",
                    hex(&node_id),
                    dbid,
                    hex(&display),
                    outnum,
                    sats
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    /// The credit notes this device holds (`option_seq_credit`: what the
    /// provider of a credit channel owes this side, signed while the device
    /// was away), as JSON: an array of `{peerId, dbid, channelId,
    /// fundingTxid, fundingOutnum, credit, paymentHash, signature,
    /// preimage}`, one per channel, its latest note. `channelId` is BOLT 2's
    /// as lightningd prints it, `fundingTxid` in display order, `credit` in
    /// atoms of the channel's asset, `preimage` null until known; hex
    /// strings throughout. With its preimage a note is enforceable by
    /// anyone from either commitment. `[]` when there are none.
    #[wasm_bindgen(js_name = creditNotes)]
    pub fn credit_notes(&self) -> String {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let items: Vec<String> = self
            .inner
            .credit_notes()
            .into_iter()
            .map(|(node_id, dbid, txid, outnum, n)| {
                let cid = seqln_signer::taproot::channel_id(&txid, outnum);
                let mut display = txid;
                display.reverse();
                format!(
                    "{{\"peerId\":\"{}\",\"dbid\":{},\"channelId\":\"{}\",\"fundingTxid\":\"{}\",\"fundingOutnum\":{},\"credit\":{},\"paymentHash\":\"{}\",\"signature\":\"{}\",\"preimage\":{}}}",
                    hex(&node_id),
                    dbid,
                    hex(&cid),
                    hex(&display),
                    outnum,
                    n.credit,
                    hex(&n.payment_hash),
                    hex(&n.sig),
                    n.preimage.map_or("null".to_string(), |p| format!("\"{}\"", hex(&p)))
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    /// Is this (peer, dbid) tracked?
    #[wasm_bindgen(js_name = hasChannel)]
    pub fn has_channel(&self, node_id: &[u8], dbid: u64) -> Result<bool, JsError> {
        Ok(self.inner.has_channel(&arr33(node_id, "node_id")?, dbid))
    }

    /// One-time recovery: track a channel from parameters read off the NODE
    /// (`listpeerchannels`) after the persisted blob was lost — trust-
    /// equivalent to `setup_channel`, which also comes via the node. Refuses
    /// to overwrite a tracked channel (returns false). `funding_txid` is the
    /// DISPLAY-order 32 bytes (as RPC JSON shows it); reversed internally.
    /// `option_anchors` is `option_anchors_zero_fee_htlc_tx`: a channel of
    /// the deprecated anchor type is not armed this way.
    #[wasm_bindgen(js_name = armChannel)]
    #[allow(clippy::too_many_arguments)]
    pub fn arm_channel(
        &mut self,
        node_id: &[u8],
        dbid: u64,
        funding_sats: u64,
        funding_txid: &[u8],
        funding_txout: u16,
        local_to_self_delay: u16,
        remote_to_self_delay: u16,
        remote_revocation: &[u8],
        remote_payment: &[u8],
        remote_htlc: &[u8],
        remote_delayed: &[u8],
        remote_funding: &[u8],
        option_static_remotekey: bool,
        option_anchors: bool,
        option_tcov: bool,
        option_credit: bool,
    ) -> Result<bool, JsError> {
        let mut txid = arr32(funding_txid, "funding_txid")?;
        txid.reverse(); // display -> internal byte order (as setup_channel carries it)
        let st = ChannelState {
            funding_sats,
            funding_txid: txid,
            funding_txout,
            local_to_self_delay,
            remote_to_self_delay,
            remote_revocation: arr33(remote_revocation, "remote_revocation")?,
            remote_payment: arr33(remote_payment, "remote_payment")?,
            remote_htlc: arr33(remote_htlc, "remote_htlc")?,
            remote_delayed: arr33(remote_delayed, "remote_delayed")?,
            remote_funding: arr33(remote_funding, "remote_funding")?,
            option_static_remotekey,
            anchor_type: if option_anchors { AnchorType::ZeroFeeHtlc } else { AnchorType::None },
            option_tcov,
            // Not among the parameters a host reads off the node: learned
            // from the next setup_channel (ChannelState::merge_from).
            is_outbound: None,
            local_shutdown_script: Vec::new(),
            remote_shutdown_script: Vec::new(),
            local_shutdown_wallet_index: None,
            revoked_through: None,
            validated_through: None,
            local_split: None,
            remote_split: None,
            validated: Vec::new(),
            pay: Default::default(),
            predates_validation: false,
            limits: None,
            peer_reached_reserve: false,
            option_credit: option_tcov && option_credit,
            // The notes the node holds reach the device again from the
            // channel's next start (HSMD_CREDIT_NOTE).
            credit: None,
            credit_enforceable: None,
            // Learned from the next setup_channel, which names the channel
            // type (a symmetric channel's states are refused until then).
            option_sym: false,
            lanes: Vec::new(),
            lanes_funding_checked: false,
            option_sym_lanes: None,
            // So is the settle clock; its issuer and seed with the clock's
            // first state.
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
        self.inner
            .arm_channel(arr33(node_id, "node_id")?, dbid, st)
            .map_err(|e| JsError::new(&e))
    }
}

/// The BOLT-8 Noise_XK **initiator** session (the browser device role in the
/// hosted topology: it connects OUT to the proxy responder). Holds the handshake
/// state until Act Two, then the post-handshake transport cipher.
#[wasm_bindgen]
pub struct NoiseSession {
    initiator: Option<Initiator>,
    transport: Option<Transport>,
}

#[wasm_bindgen]
impl NoiseSession {
    /// Begin an initiator handshake toward a hosted proxy whose static pubkey is
    /// `host_static_pubkey` (33 bytes, pinned), using our device transport
    /// static privkey `device_static_privkey` (32 bytes) and a fresh 32-byte
    /// `ephemeral_entropy` the caller draws from `crypto.getRandomValues`.
    #[wasm_bindgen(js_name = newInitiator)]
    pub fn new_initiator(
        host_static_pubkey: &[u8],
        device_static_privkey: &[u8],
        ephemeral_entropy: &[u8],
    ) -> Result<NoiseSession, JsError> {
        let host = arr33(host_static_pubkey, "host_static_pubkey")?;
        let priv_ = arr32(device_static_privkey, "device_static_privkey")?;
        let eph = arr32(ephemeral_entropy, "ephemeral_entropy")?;
        let ini = Initiator::new(&priv_, &eph, host).map_err(|e| JsError::new(&e.0))?;
        Ok(NoiseSession {
            initiator: Some(ini),
            transport: None,
        })
    }

    /// Produce Act One (50 bytes) to send to the responder.
    #[wasm_bindgen(js_name = writeActOne)]
    pub fn write_act_one(&mut self) -> Result<Vec<u8>, JsError> {
        let ini = self
            .initiator
            .as_mut()
            .ok_or_else(|| JsError::new("act one after handshake complete"))?;
        Ok(ini.write_act_one().to_vec())
    }

    /// Consume Act Two (50 bytes) from the responder, returning Act Three (66
    /// bytes) and transitioning to the ready transport. After this call
    /// [`encrypt`]/[`decrypt_header`]/[`decrypt_body`] are live.
    #[wasm_bindgen(js_name = readActTwo)]
    pub fn read_act_two(&mut self, act2: &[u8]) -> Result<Vec<u8>, JsError> {
        let ini = self
            .initiator
            .take()
            .ok_or_else(|| JsError::new("act two before act one / already done"))?;
        let (act3, transport) = ini
            .read_act_two_write_act_three(act2)
            .map_err(|e| JsError::new(&e.0))?;
        self.transport = Some(transport);
        Ok(act3.to_vec())
    }

    /// True once the handshake has completed and the transport is live.
    #[wasm_bindgen(js_name = isReady)]
    pub fn is_ready(&self) -> bool {
        self.transport.is_some()
    }

    fn transport_mut(&mut self) -> Result<&mut Transport, JsError> {
        self.transport
            .as_mut()
            .ok_or_else(|| JsError::new("transport not ready (handshake incomplete)"))
    }

    /// Encrypt one plaintext message into a full BOLT-8 transport record
    /// (18-byte encrypted length header || encrypted body+MAC).
    pub fn encrypt(&mut self, msg: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self.transport_mut()?.encrypt(msg))
    }

    /// Decrypt an 18-byte length header, returning the body length that follows
    /// (so the caller knows how many bytes to read next off the socket).
    #[wasm_bindgen(js_name = decryptHeader)]
    pub fn decrypt_header(&mut self, hdr: &[u8]) -> Result<u32, JsError> {
        let h: [u8; noise::HDR_SIZE] = hdr
            .try_into()
            .map_err(|_| JsError::new("header must be 18 bytes"))?;
        self.transport_mut()?
            .decrypt_header(&h)
            .map(|l| l as u32)
            .map_err(|e| JsError::new(e.0))
    }

    /// Decrypt a body (`len + 16` bytes) into the plaintext message.
    #[wasm_bindgen(js_name = decryptBody)]
    pub fn decrypt_body(&mut self, body: &[u8]) -> Result<Vec<u8>, JsError> {
        self.transport_mut()?
            .decrypt_body(body)
            .map_err(|e| JsError::new(e.0))
    }
}

/// Derive the compressed static pubkey (33 bytes) for a transport static privkey
/// (32 bytes) — used to compute the device pubkey a hosted proxy must pin.
#[wasm_bindgen(js_name = devicePubkey)]
pub fn device_pubkey(static_privkey: &[u8]) -> Result<Vec<u8>, JsError> {
    let priv_ = arr32(static_privkey, "static_privkey")?;
    noise::static_pubkey(&priv_)
        .map(|p| p.to_vec())
        .map_err(|e| JsError::new(e.0))
}
