//! The native signer binary keeps its channel store across a restart: the
//! revocation counters and the balance a close is held to survive the process.
//!
//! The test runs the real `seqln-signer` in fd mode (as the proxy does), on a
//! socketpair, in a scratch directory holding an `hsm_secret`. A first session
//! sets up a channel, validates commitments 0 and 1 (signed by the peer) and
//! revokes commitment 0. A second session, a new process in the same directory,
//! must then refuse to sign the revoked commitment 0 for broadcast and refuse a
//! close that pays this wallet one atom, while still signing an honest close. A
//! third session pointed at an empty store refuses the honest close (it knows
//! no balance) and signs commitment 0 once it has validated commitments 0 and
//! 1 itself: the second session's answers come from the persisted store.

use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::SecretKey;
use seqln_signer::frame;
use seqln_signer::kernel::{self, Kernel, BIP32_VER_TEST_PRIVATE, BIP32_VER_TEST_PUBLIC};
use seqln_signer::policy::{self, AnchorType, ChannelState, Side};
use seqln_signer::wire::{self, msg, Writer};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PEER: [u8; 33] = [0x02; 33];
const DBID: u64 = 3;
const FUNDING_TXID: [u8; 32] = [0x44; 32];
const FUNDING: u64 = 1_000_000;

struct Session {
    child: Child,
    stream: Option<UnixStream>,
}

impl Session {
    fn start(dir: &Path, store: Option<&Path>) -> Session {
        match Session::try_start(dir, store) {
            Ok(s) => s,
            Err(why) => panic!("the signer did not start: {why}"),
        }
    }

    /// Start the signer; `Err` with its exit status and what it said when it
    /// stops before answering INIT.
    fn try_start(dir: &Path, store: Option<&Path>) -> Result<Session, String> {
        let (parent, child_end) = UnixStream::pair().expect("socketpair");
        let child_fd = child_end.as_raw_fd();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_seqln-signer"));
        cmd.arg("3")
            .current_dir(dir)
            .env_remove("SEQLN_SIGNER_POLICY")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match store {
            Some(p) => cmd.env("SEQLN_SIGNER_STORE", p),
            None => cmd.env_remove("SEQLN_SIGNER_STORE"),
        };
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(child_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().expect("spawn seqln-signer");
        drop(child_end);
        let mut s = Session { child, stream: Some(parent) };
        let st = s.stream.as_mut().unwrap();
        frame::write_request(st, true, &PEER, DBID, u64::MAX, &init_msg()).expect("write INIT");
        match frame::read_reply(st) {
            Ok(Some(r)) if !r.is_empty() => Ok(s),
            _ => {
                drop(s.stream.take());
                let out = s.child.wait_with_output().expect("wait");
                Err(format!("{}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))
            }
        }
    }

    /// Send one request; the reply bytes (empty: refused).
    fn ask(&mut self, is_main: bool, m: &[u8]) -> Vec<u8> {
        let st = self.stream.as_mut().unwrap();
        frame::write_request(st, is_main, &PEER, DBID, u64::MAX, m).expect("write request");
        frame::read_reply(st).expect("read reply").expect("signer closed the link")
    }

    fn stop(mut self) {
        drop(self.stream.take());
        let status = self.child.wait().expect("wait");
        assert!(status.success(), "signer exited with {status}");
    }
}

fn init_msg() -> Vec<u8> {
    let mut w = Writer::new(msg::HSMD_INIT);
    w.u32(BIP32_VER_TEST_PUBLIC);
    w.u32(BIP32_VER_TEST_PRIVATE);
    w.bytes(&[0u8; 32]);
    for _ in 0..5 {
        w.bool(false);
    }
    w.u32(4);
    w.u32(6);
    w.into_vec()
}

fn kernel() -> Kernel {
    Kernel::new(kernel::bip39_seed(MNEMONIC, "").to_vec(), BIP32_VER_TEST_PUBLIC, BIP32_VER_TEST_PRIVATE)
}

fn point(k: &Kernel, n: u8) -> [u8; 33] {
    k.pubkey_of(&SecretKey::from_slice(&[n; 32]).unwrap())
}

/// The channel as `setup_msg` describes it: we opened it, the peer's
/// basepoints are the public keys of [1;32]..[5;32], option_static_remotekey.
fn channel(k: &Kernel) -> ChannelState {
    ChannelState {
        funding_sats: FUNDING,
        funding_txid: FUNDING_TXID,
        funding_txout: 0,
        local_to_self_delay: 144,
        remote_to_self_delay: 144,
        remote_revocation: point(k, 1),
        remote_payment: point(k, 2),
        remote_htlc: point(k, 3),
        remote_delayed: point(k, 4),
        remote_funding: point(k, 5),
        option_static_remotekey: true,
        anchor_type: AnchorType::None,
        option_tcov: false,
        is_outbound: Some(true),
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
        option_credit: false,
        credit: None,
        credit_enforceable: None,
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
        swaps: Vec::new(),
    }
}

fn setup_msg(k: &Kernel) -> Vec<u8> {
    let mut w = Writer::new(msg::HSMD_SETUP_CHANNEL);
    w.bool(true);
    w.u64(FUNDING);
    w.u64(0);
    w.bytes(&FUNDING_TXID);
    w.u16(0);
    w.u16(144);
    w.u16(0);
    w.bool(false);
    for n in 1..=5u8 {
        w.bytes(&point(k, n));
    }
    w.u16(144);
    w.u16(0);
    w.u16(2);
    w.bytes(&[0x10, 0x00]);
    w.into_vec()
}

fn elements_tx(locktime: u32, sequence: u32, outs: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&2u32.to_le_bytes());
    t.push(0x00);
    t.push(0x01);
    t.extend_from_slice(&FUNDING_TXID);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.push(0x00);
    t.extend_from_slice(&sequence.to_le_bytes());
    t.push(outs.len() as u8);
    for (script, value) in outs {
        t.push(0x01);
        t.extend_from_slice(&[0x55; 32]);
        t.push(0x01);
        t.extend_from_slice(&value.to_be_bytes());
        t.push(0x00);
        t.push(script.len() as u8);
        t.extend_from_slice(script);
    }
    t.extend_from_slice(&locktime.to_le_bytes());
    t
}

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
    p.push(0x00);
    p.extend_from_slice(&[0x01, 0x01]);
    p.push(wu.len() as u8);
    p.extend_from_slice(&wu);
    p.push(0x00);
    p
}

fn put_tx(w: &mut Writer, tx: &[u8]) {
    let psbt = funding_psbt();
    w.u32(tx.len() as u32);
    w.bytes(tx);
    w.u32(psbt.len() as u32);
    w.bytes(&psbt);
}

/// Commitment number `n` obscured into (locktime, sequence), opener first.
fn obscured(k: &Kernel, n: u64) -> (u32, u32) {
    let mut pre = k.channel_basepoints(&PEER, DBID)[1].to_vec();
    pre.extend_from_slice(&point(k, 2));
    let h = sha256::Hash::hash(&pre).to_byte_array();
    let f = h[26..32].iter().fold(0u64, |a, b| (a << 8) | *b as u64);
    let o = n ^ f;
    (0x2000_0000 | (o & 0xff_ffff) as u32, 0x8000_0000 | ((o >> 24) & 0xff_ffff) as u32)
}

/// Our commitment n: to_local 600,000, to_remote 399,000, fee 1,000.
fn commitment(k: &Kernel, n: u64) -> Vec<u8> {
    let sec = k.channel_secrets(&PEER, DBID);
    let pt = k.per_commit_point_at(&sec.shaseed, n);
    let local = policy::expected_htlc_tx_to_local(k, &PEER, DBID, &channel(k), Side::Local, &pt).unwrap();
    let remote = k.p2wpkh_scriptpubkey(&point(k, 2));
    let (locktime, sequence) = obscured(k, n);
    elements_tx(locktime, sequence, &[(local, 600_000), (remote, 399_000), (Vec::new(), 1_000)])
}

fn validate_msg(k: &Kernel, n: u64) -> Vec<u8> {
    let tx = commitment(k, n);
    let mut w = Writer::new(0);
    put_tx(&mut w, &tx);
    let bt = wire::read_bitcoin_tx(&mut wire::Reader::new(&w.into_vec()[2..])).unwrap();
    let sec = k.channel_secrets(&PEER, DBID);
    let ws = k.funding_wscript(&k.pubkey_of(&sec.funding), &point(k, 5));
    let v9 = wire::psbt_input_value9(&bt.psbt, 0).unwrap();
    let h = kernel::elements_sighash_sw_v0(&bt.tx, 0, &ws, &v9, 1);
    let sig = k.sign_hash_low_r(&h, &SecretKey::from_slice(&[5; 32]).unwrap());
    let mut w = Writer::new(msg::HSMD_VALIDATE_COMMITMENT_TX);
    put_tx(&mut w, &tx);
    w.u16(0);
    w.u64(n);
    w.u32(7500);
    w.bytes(&sig);
    w.u8(1);
    w.u16(0);
    w.into_vec()
}

fn revoke_msg(n: u64) -> Vec<u8> {
    let mut w = Writer::new(msg::HSMD_REVOKE_COMMITMENT_TX);
    w.u64(n);
    w.into_vec()
}

/// SIGN_COMMITMENT_TX (lightningd's, on its main connection) for `tx`.
fn sign_commitment_msg(k: &Kernel, tx: &[u8], claimed: u64) -> Vec<u8> {
    let mut w = Writer::new(msg::HSMD_SIGN_COMMITMENT_TX);
    w.bytes(&PEER);
    w.u64(DBID);
    put_tx(&mut w, tx);
    w.bytes(&point(k, 5));
    w.u64(claimed);
    w.into_vec()
}

fn mutual_close_msg(k: &Kernel, ours: u64, theirs: u64, fee: u64) -> Vec<u8> {
    let our_spk = k.p2wpkh_scriptpubkey(&k.bip86_child_pubkey(4));
    let peer_spk: Vec<u8> = [0x00u8, 0x14].iter().copied().chain([0x99; 20]).collect();
    let tx = elements_tx(0, 0xffff_ffff, &[(our_spk, ours), (peer_spk, theirs), (Vec::new(), fee)]);
    let mut w = Writer::new(msg::HSMD_SIGN_MUTUAL_CLOSE_TX);
    put_tx(&mut w, &tx);
    w.bytes(&point(k, 5));
    w.into_vec()
}

fn scratch_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("seqln-signer-store-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let mut secret = vec![0u8; 32];
    secret.extend_from_slice(MNEMONIC.as_bytes());
    std::fs::write(d.join("hsm_secret"), secret).unwrap();
    d
}

#[test]
fn restarted_native_signer_keeps_its_counters_and_balance() {
    let k = kernel();
    let dir = scratch_dir();

    // Session 1: open, validate 0 and 1, revoke 0.
    let mut s = Session::start(&dir, None);
    assert!(!s.ask(false, &setup_msg(&k)).is_empty());
    assert!(!s.ask(false, &validate_msg(&k, 0)).is_empty(), "validate 0 refused");
    assert!(!s.ask(false, &validate_msg(&k, 1)).is_empty(), "validate 1 refused");
    assert!(!s.ask(false, &revoke_msg(0)).is_empty(), "revoke 0 refused");
    s.stop();
    let file = dir.join("seqln-signer-channels");
    let blob = std::fs::read(&file).expect("the store file was written");
    println!("store file after session 1: {} bytes", blob.len());

    // Session 2: a new process in the same directory, no setup_channel.
    let mut s = Session::start(&dir, None);
    let old = s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 0), 0));
    println!("after restart, SIGN_COMMITMENT_TX of revoked commitment 0: {}",
             if old.is_empty() { "REFUSED" } else { "SIGNED" });
    assert!(old.is_empty(), "the restarted signer signed a revoked commitment");
    let theft = s.ask(false, &mutual_close_msg(&k, 1, 998_999, 1_000));
    println!("after restart, close paying this wallet 1 of 601000: {}",
             if theft.is_empty() { "REFUSED" } else { "SIGNED" });
    assert!(theft.is_empty(), "the restarted signer forgot the balance");
    assert!(s.ask(false, &revoke_msg(1)).is_empty(), "revoked 1 with 2 never validated");
    assert!(!s.ask(false, &revoke_msg(0)).is_empty(), "a repeated revocation must answer");
    assert!(!s.ask(false, &mutual_close_msg(&k, 600_500, 399_000, 500)).is_empty(),
            "the honest close was refused");
    assert!(!s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 1), 1)).is_empty(),
            "the current commitment was refused");
    s.stop();

    // Control: a signer with an empty store answers the same requests from
    // what it learns itself, so the second session's answers came from the
    // persisted store. With no balance it signs no close, the honest one
    // included, and no commitment of ours for broadcast; once it has
    // validated commitments 0 and 1, without revoking 0, it signs both.
    let fresh = scratch_dir();
    let mut s = Session::start(&fresh, None);
    assert!(!s.ask(false, &setup_msg(&k)).is_empty());
    assert!(s.ask(false, &mutual_close_msg(&k, 600_500, 399_000, 500)).is_empty(),
            "control: an honest close signed with no balance known");
    assert!(s.ask(false, &mutual_close_msg(&k, 1, 998_999, 1_000)).is_empty(),
            "control: the one-atom close signed with no balance known");
    assert!(s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 0), 0)).is_empty(),
            "control: commitment 0 signed with nothing validated");
    assert!(!s.ask(false, &validate_msg(&k, 0)).is_empty(), "control: validate 0 refused");
    assert!(!s.ask(false, &validate_msg(&k, 1)).is_empty(), "control: validate 1 refused");
    assert!(!s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 0), 0)).is_empty(),
            "control: commitment 0 refused once validated");
    assert!(!s.ask(false, &mutual_close_msg(&k, 600_500, 399_000, 500)).is_empty(),
            "control: the honest close refused once validated");
    println!("control, empty store: honest close and commitment 0 REFUSED until \
              validated, then SIGNED");
    s.stop();

    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&fresh).unwrap();
}

/// A restarted signer never runs without its store. Without it, a host
/// replaying the channel's old commitments, all signed by the peer, has it
/// validate commitment 0 again and sign it for broadcast although it was
/// revoked: the control above shows a fresh signer doing exactly that. So a
/// store that is missing (once the device has made one), fails its MAC, or
/// was written by a newer signer stops it before it answers anything, and
/// the store put back restores it.
#[test]
fn restarted_signer_never_starts_without_its_store() {
    let k = kernel();
    let dir = scratch_dir();
    let file = dir.join("seqln-signer-channels");

    let mut s = Session::start(&dir, None);
    assert!(!s.ask(false, &setup_msg(&k)).is_empty());
    assert!(!s.ask(false, &validate_msg(&k, 0)).is_empty(), "validate 0 refused");
    assert!(!s.ask(false, &validate_msg(&k, 1)).is_empty(), "validate 1 refused");
    assert!(!s.ask(false, &revoke_msg(0)).is_empty(), "revoke 0 refused");
    s.stop();
    let good = std::fs::read(&file).expect("the store file was written");

    // What a host can do with a signer that started without the store.
    let replay = |s: &mut Session| -> bool {
        s.ask(false, &setup_msg(&k));
        s.ask(false, &validate_msg(&k, 0));
        s.ask(false, &validate_msg(&k, 1));
        !s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 0), 0)).is_empty()
    };
    let mut cases: Vec<(&str, Option<Vec<u8>>)> = vec![("missing", None)];
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    cases.push(("its MAC broken", Some(flipped)));
    // Version 0xfe under a valid MAC: a store this signer cannot read.
    let mut newer = good[..good.len() - 32].to_vec();
    newer[4] = 0xfe;
    let mac = {
        use hmac::{Hmac, Mac};
        let key = kernel::hkdf_sha256(32, b"seqln-signer chstore mac v1",
                                      &kernel::bip39_seed(MNEMONIC, ""), b"");
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).unwrap();
        m.update(&newer);
        m.finalize().into_bytes()
    };
    newer.extend_from_slice(&mac);
    cases.push(("written by a newer signer", Some(newer)));
    let mut started = Vec::new();
    for (what, contents) in cases {
        match &contents {
            None => std::fs::remove_file(&file).unwrap(),
            Some(b) => std::fs::write(&file, b).unwrap(),
        }
        match Session::try_start(&dir, None) {
            Ok(mut s) => {
                let signed = replay(&mut s);
                s.stop();
                let line = format!("store {what}: the signer started, and the host's replay had it \
                                    {} revoked commitment 0", if signed { "SIGN" } else { "refuse" });
                println!("{line}");
                started.push(line);
            }
            Err(why) => {
                println!("store {what}: the signer refused to start ({why})");
                assert!(why.contains("refusing to start without it"), "{why}");
            }
        }
    }

    assert!(started.is_empty(), "{started:?}");

    // The store put back: the signer starts and refuses the replay.
    std::fs::write(&file, &good).unwrap();
    let mut s = Session::start(&dir, None);
    assert!(!replay(&mut s), "signed revoked commitment 0 with its store restored");
    println!("store restored: the signer starts and refuses revoked commitment 0");
    s.stop();

    std::fs::remove_dir_all(&dir).unwrap();
}

/// A failed store write refuses the request, and every request after it until
/// a write succeeds: the revocation channeld asks for again after the refusal
/// is not answered while the store on disk does not record it, so a restarted
/// signer never signs a commitment whose secret went out.
#[test]
fn store_write_failure_refuses_until_saved() {
    use std::os::unix::fs::PermissionsExt;
    let k = kernel();
    let dir = scratch_dir();
    let sub = dir.join("store-dir");
    std::fs::create_dir_all(&sub).unwrap();
    let store = sub.join("channels");

    let mut s = Session::start(&dir, Some(&store));
    assert!(!s.ask(false, &setup_msg(&k)).is_empty());
    assert!(!s.ask(false, &validate_msg(&k, 0)).is_empty(), "validate 0 refused");
    assert!(!s.ask(false, &validate_msg(&k, 1)).is_empty(), "validate 1 refused");
    let saved = std::fs::read(&store).expect("store written");

    // The store's directory stops accepting writes (and is made writable
    // again however the test ends, so its scratch directory can go).
    struct Writable<'a>(&'a Path);
    impl Drop for Writable<'_> {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    let _writable = Writable(&sub);
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();
    let first = s.ask(false, &revoke_msg(0));
    let second = s.ask(false, &revoke_msg(0));
    let other = s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 1), 1));
    println!("store unwritable: REVOKE 0 {}, re-sent {}, SIGN_COMMITMENT_TX 1 {}",
             if first.is_empty() { "REFUSED" } else { "REVEALED" },
             if second.is_empty() { "REFUSED" } else { "REVEALED" },
             if other.is_empty() { "REFUSED" } else { "SIGNED" });
    assert!(first.is_empty(), "revealed with the store unwritable");
    assert!(second.is_empty(), "the re-sent revocation was answered with the store unsaved");
    assert!(other.is_empty(), "answered another request with the store unsaved");
    assert_eq!(std::fs::read(&store).unwrap(), saved);

    // Writable again: the re-sent revocation is answered and recorded.
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!s.ask(false, &revoke_msg(0)).is_empty(), "refused once the store is writable");
    assert_ne!(std::fs::read(&store).unwrap(), saved);
    s.stop();

    // A restarted signer refuses the revoked commitment for broadcast.
    let mut s = Session::start(&dir, Some(&store));
    let sig = s.ask(true, &sign_commitment_msg(&k, &commitment(&k, 0), 0));
    println!("after restart, SIGN_COMMITMENT_TX of revoked commitment 0: {}",
             if sig.is_empty() { "REFUSED" } else { "SIGNED" });
    assert!(sig.is_empty());
    s.stop();

    std::fs::remove_dir_all(&dir).unwrap();
}
