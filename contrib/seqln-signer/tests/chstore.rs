//! Channel-store persistence: the restart contract that keeps a signer from
//! orphaning its channels. `setup_channel` is only ever sent at channel
//! CREATION, so a restarted signer that lost its in-memory store refuses every
//! commitment sign (enforce mode) and channeld dies at init — the funds are
//! frozen, close included. The host therefore persists `export_channels` and
//! restores it with `import_channels` on boot; these tests pin that contract:
//! deterministic roundtrip, seed-keyed MAC refusal of tampered/foreign blobs,
//! and live-state-wins merge semantics.

use seqln_signer::dispatch::Signer;
use seqln_signer::hsm_secret;
use seqln_signer::policy::{AnchorType, ChannelState, Policy, Split, SwapApproval};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn secret_bytes(mnemonic: &str) -> Vec<u8> {
    let mut b = vec![0u8; 32]; // no-passphrase hash
    b.extend_from_slice(mnemonic.as_bytes());
    b
}

fn signer(mnemonic: &str) -> Signer {
    Signer::with_policy(
        hsm_secret::parse(&secret_bytes(mnemonic)).expect("parse hsm_secret"),
        Policy::Enforce,
    )
}

fn chan(seed: u8) -> ChannelState {
    ChannelState {
        funding_sats: 1_000_000 + seed as u64,
        funding_txid: [seed; 32],
        funding_txout: seed as u16,
        local_to_self_delay: 144,
        remote_to_self_delay: 288,
        remote_revocation: [seed.wrapping_add(1); 33],
        remote_payment: [seed.wrapping_add(2); 33],
        remote_htlc: [seed.wrapping_add(3); 33],
        remote_delayed: [seed.wrapping_add(4); 33],
        remote_funding: [seed.wrapping_add(5); 33],
        option_static_remotekey: true,
        anchor_type: match seed {
            10 => AnchorType::AnchorOutputs,
            20 => AnchorType::ZeroFeeHtlc,
            _ => AnchorType::None,
        },
        option_tcov: seed == 10,
        is_outbound: Some(seed % 3 == 0),
        local_shutdown_script: vec![0x00, 0x14, seed, seed],
        remote_shutdown_script: if seed % 2 == 0 { vec![0x51, seed] } else { Vec::new() },
        local_shutdown_wallet_index: None,
        revoked_through: if seed > 10 { Some(seed as u64 * 7) } else { None },
        validated_through: Some(seed as u64 * 7 + 1),
        local_split: if seed > 10 {
            Some((seed as u64 * 7 + 1, Split { ours: 500_000 + seed as u64, fee: 900, anchors: 0 }))
        } else {
            None
        },
        remote_split: Some((seed as u64 * 7, Split { ours: 400_000, fee: 800 + seed as u64, anchors: 660 })),
        validated: vec![(seed as u64 * 7 + 1, [seed.wrapping_add(9); 32])],
        pay: Default::default(),
        predates_validation: false,
        limits: None,
        peer_reached_reserve: false,
        option_credit: seed == 10,
        // A held note, its preimage known, rides the round trip too.
        credit: (seed == 10).then_some(seqln_signer::policy::CreditNote {
            credit: 45_000,
            payment_hash: [seed.wrapping_add(11); 32],
            sig: [seed.wrapping_add(12); 64],
            preimage: Some([seed.wrapping_add(13); 32]),
        }),
        // And the highest note whose preimage the device holds, kept apart.
        credit_enforceable: (seed == 10).then_some(seqln_signer::policy::CreditNote {
            credit: 30_000,
            payment_hash: [seed.wrapping_add(16); 32],
            sig: [seed.wrapping_add(17); 64],
            preimage: Some([seed.wrapping_add(18); 32]),
        }),
        // A symmetric channel's flag rides the round trip too, and the settle
        // clock's issuer and seed.
        option_sym: seed == 11,
        lanes: if seed == 20 {
            let mut a = [0x55u8; 33];
            a[0] = 0x01;
            vec![seqln_signer::policy::Lane {
                asset: a,
                sats: 250_000,
                outnum: Some(1),
                pay: Default::default(),
            }]
        } else {
            Vec::new()
        },
        lanes_funding_checked: seed == 20,
        // Whether the channel type names several assets: not recorded, no,
        // or yes.
        option_sym_lanes: match seed {
            11 => Some(false),
            20 => Some(true),
            _ => None,
        },
        option_sym_clock: seed == 11,
        clock_issuer: (seed == 11).then_some(([seed.wrapping_add(14); 32], 1)),
        clock_seed: (seed == 11).then_some(2),
        // And the commitment it signed for broadcast.
        broadcast_from: (seed == 11).then_some(seed as u64 * 7 + 1),
        // The peer's commitment it signed last, a close it signed, and the
        // mark of a channel closed and forgotten ride it too.
        remote_signed: (seed == 20).then_some((seed as u64 + 3, [seed.wrapping_add(15); 32])),
        // And the latest state of ours it signed on a symmetric channel.
        local_signed: (seed == 11).then_some((seed as u64 + 4, [seed.wrapping_add(19); 32])),
        close_signed: seed == 20,
        closed: seed == 20,
        swaps: if seed == 10 {
            vec![SwapApproval {
                give_asset: [seed; 33],
                give_msat: 100_000_000,
                take_asset: [seed.wrapping_add(1); 33],
                take_msat: 50_000_000,
                at: 1_700_000_000,
                used: [true, false],
            }]
        } else {
            Vec::new()
        },
    }
}

#[test]
fn roundtrip_restores_every_channel_byte_for_byte() {
    let mut a = signer(MNEMONIC);
    assert!(!a.take_channels_dirty(), "a fresh signer is not dirty");
    a.arm_channel([0x02; 33], 1, chan(10)).unwrap();
    a.arm_channel([0x03; 33], 7, chan(20)).unwrap();
    assert!(a.take_channels_dirty(), "arming dirties the store");
    assert!(!a.take_channels_dirty(), "dirty is take-and-clear");

    let blob = a.export_channels();

    let mut b = signer(MNEMONIC);
    assert!(!b.has_channel(&[0x02; 33], 1));
    let added = b.import_channels(&blob).expect("import own blob");
    assert_eq!(added, 2);
    assert!(b.has_channel(&[0x02; 33], 1));
    assert!(b.has_channel(&[0x03; 33], 7));
    // Deterministic encoding: a faithful restore re-exports the SAME blob.
    assert_eq!(b.export_channels(), blob);
}

#[test]
fn tampered_and_foreign_blobs_are_refused_whole() {
    let mut a = signer(MNEMONIC);
    a.arm_channel([0x02; 33], 1, chan(10)).unwrap();
    let blob = a.export_channels();

    // One flipped payload byte: MAC mismatch, nothing imported.
    let mut bad = blob.clone();
    bad[9] ^= 0x01;
    let mut b = signer(MNEMONIC);
    assert!(b.import_channels(&bad).is_err());
    assert!(!b.has_channel(&[0x02; 33], 1));

    // A blob from a DIFFERENT seed: refused (the MAC key is seed-derived).
    let mut c = signer(OTHER_MNEMONIC);
    assert!(c.import_channels(&blob).is_err());

    // Truncated garbage: refused.
    assert!(b.import_channels(&blob[..20]).is_err());
    assert!(b.import_channels(&[]).is_err());
}

#[test]
fn import_never_overwrites_live_state_and_arm_never_overwrites_tracked() {
    let mut a = signer(MNEMONIC);
    a.arm_channel([0x02; 33], 1, chan(10)).unwrap();
    a.arm_channel([0x03; 33], 7, chan(20)).unwrap();
    let blob = a.export_channels();

    // b already tracks (0x02,1) with DIFFERENT (live) state.
    let mut b = signer(MNEMONIC);
    b.arm_channel([0x02; 33], 1, chan(99)).unwrap();
    b.take_channels_dirty();
    let added = b.import_channels(&blob).expect("import");
    assert_eq!(added, 1, "only the missing channel is added");
    assert!(b.take_channels_dirty(), "a real addition re-dirties the store");
    // The live entry survived: b's export differs from a's blob (chan 99 != chan 10).
    assert_ne!(b.export_channels(), blob);

    // arm_channel refuses to replace a tracked channel (returns false).
    assert_eq!(b.arm_channel([0x02; 33], 1, chan(50)).unwrap(), false);
}

#[test]
fn empty_store_roundtrips() {
    let a = signer(MNEMONIC);
    let blob = a.export_channels();
    let mut b = signer(MNEMONIC);
    assert_eq!(b.import_channels(&blob).expect("import empty"), 0);
}
