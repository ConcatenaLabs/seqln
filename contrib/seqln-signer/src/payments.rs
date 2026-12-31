//! Payment approval and velocity limits (enforce mode; I/O-free, WASM-ready).
//!
//! A hosted node's device approves payments in two places:
//!
//!  * `PREAPPROVE_INVOICE` / `PREAPPROVE_KEYSEND`, which `pay` and `keysend`
//!    send before they offer an HTLC. The device records the payment hash as
//!    approved and answers no when the payment cannot fit in what the limit
//!    leaves for the period. An invoice names the asset it is paid in (its
//!    `a` field on a Sequentia network; bitcoin on a Bitcoin network), and
//!    the amount (with a routing-fee allowance) must fit in what that
//!    asset's limit leaves. A keysend request names no asset, so its amount
//!    including the fee allowance must fit in at least one channel asset's
//!    remaining allowance. Approval reserves no funds.
//!  * Every commitment the device signs or validates. An HTLC we offer that a
//!    commitment lists for the first time must carry an approved payment hash,
//!    and its amount is charged to the channel asset's allowance. A
//!    commitment that would take the asset over its limit is refused.
//!  * Every commitment is also held to the balance the device tracks for this
//!    side: what the latest commitment on the same side left it, less the
//!    HTLCs it offered that the new one settles. The request lists every HTLC
//!    the commitment carries, including those trimmed as dust (whose value is
//!    in the fee), so an honest step moves the balance only by HTLCs; one
//!    that leaves this side less is refused ([`BalanceCheck`]). Rounding to
//!    whole atoms may leave it an atom short per HTLC: that much is signed,
//!    and every atom of it is charged to the allowance, so no shortfall is
//!    ever free and repeating one runs into the limit. In permissive mode a
//!    larger shortfall is signed and recorded as lost too.
//!  * A commitment numbered below the latest the device tracks on its side
//!    is refused: there is nothing to hold it to, and the node never needs
//!    one signed or validated again.
//!
//! The limit is an amount per asset over a sliding period; Bitcoin is an
//! asset like any other. By default it is one value in the reference unit,
//! converted to each asset's atoms at the rate the wallet gives the device. An offered HTLC is charged when
//! it is first committed, whether the payment then succeeds or fails, so a
//! failed attempt still counts until the period has passed.

use std::collections::BTreeMap;

/// The asset an amount is in: an issued asset by its 32-byte id as a
/// transaction serializes it (the reverse of the display order), or Bitcoin
/// on a Bitcoin channel.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum AssetKey {
    Btc,
    Asset([u8; 32]),
}

impl AssetKey {
    /// 33 bytes: 0x00 and zeros for Bitcoin, 0x01 and the id for an asset.
    pub fn encode(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        if let AssetKey::Asset(id) = self {
            out[0] = 0x01;
            out[1..].copy_from_slice(id);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<AssetKey, String> {
        match b.first() {
            Some(0x00) if b.len() == 33 && b[1..].iter().all(|&x| x == 0) => Ok(AssetKey::Btc),
            Some(0x01) if b.len() == 33 => Ok(AssetKey::Asset(b[1..].try_into().unwrap())),
            _ => Err("bad asset key in channel-store blob".to_string()),
        }
    }

    /// `btc`, or the asset id in display order (as the node's RPC shows it).
    pub fn display(&self) -> String {
        match self {
            AssetKey::Btc => "btc".to_string(),
            AssetKey::Asset(id) => id.iter().rev().map(|b| format!("{b:02x}")).collect(),
        }
    }

    /// Parse `btc` or a display-order asset id.
    pub fn parse(s: &str) -> Result<AssetKey, String> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("btc") {
            return Ok(AssetKey::Btc);
        }
        if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("asset {s:?} is neither `btc` nor a 64-hex asset id"));
        }
        let mut id = [0u8; 32];
        for i in 0..32 {
            id[31 - i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        Ok(AssetKey::Asset(id))
    }
}

/// The default limit, in reference atoms per period: 1,000 units of the
/// reference unit a day. The reference unit is the one the node's fee
/// exchange rates are quoted in (the price feed's numeraire, the US dollar on
/// the testnet), so the default is the same value in every asset and
/// privileges none. A thousand a day covers what a phone pays over Lightning
/// on any day short of an exceptional one, and it bounds what a host that
/// turned against its user could have this device approve in a day. A wallet
/// sets its own limits in developer mode.
pub const DEFAULT_LIMIT_REFERENCE: u64 = 1_000 * 100_000_000;
/// The limit, in its own atoms per period, of an asset the wallet gave no
/// rate for: the device cannot value it, so it keeps a limit in the asset's
/// own atoms rather than none.
pub const UNRATED_LIMIT_ATOMS: u64 = 10_000_000;
/// The default period: a day.
pub const DEFAULT_PERIOD_SECS: u64 = 86_400;
/// At most this many approved payment hashes are kept (the oldest go).
pub const MAX_APPROVALS: usize = 256;
/// At most this many charges are kept; beyond it the two oldest merge into one
/// that expires with the later of them, which can only overstate what was spent.
pub const MAX_SPENDS: usize = 512;
/// At most this many charged transactions are remembered (the oldest go).
pub const MAX_CHARGED_TXIDS: usize = 256;

/// The allowance for routing fees on top of a payment's amount when checking
/// it against the limit at approval: `pay`'s default fee budget, half a
/// percent and at least 5,000 msat.
pub fn fee_allowance_msat(amount_msat: u64) -> u64 {
    (amount_msat / 200).max(5_000)
}

/// The limit of an asset that has none of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultLimit {
    /// A value in reference atoms, converted to each asset's atoms at its
    /// rate; an asset with no rate is held to [`UNRATED_LIMIT_ATOMS`].
    Reference(u64),
    /// The same number of atoms of every asset.
    Atoms(u64),
    /// No limit.
    None,
}

/// The configured limits: a default for every asset, overrides per asset
/// (`None` = no limit), the rates the default is converted at, and the
/// period they apply over.
#[derive(Clone, Debug, PartialEq)]
pub struct Limits {
    pub default: DefaultLimit,
    pub per_asset: BTreeMap<AssetKey, Option<u64>>,
    /// Each asset's rate as the node's fee exchange rates give it
    /// (`getfeeexchangerates`): reference atoms per 10^8 atoms of the asset,
    /// so that `atoms = reference atoms × 10^8 / rate`. The wallet supplies
    /// them; the host never does.
    pub rates: BTreeMap<AssetKey, u64>,
    pub period_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            default: DefaultLimit::Reference(DEFAULT_LIMIT_REFERENCE),
            per_asset: BTreeMap::new(),
            rates: BTreeMap::new(),
            period_secs: DEFAULT_PERIOD_SECS,
        }
    }
}

fn parse_atoms(v: &str) -> Result<Option<u64>, String> {
    let v = v.trim();
    if v.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    v.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("limit {v:?} is neither a number of atoms nor `none`"))
}

/// `reference` reference atoms in atoms of an asset whose rate is `rate`
/// (rounded down, at most `u64::MAX`).
pub fn reference_to_atoms(reference: u64, rate: u64) -> u64 {
    if rate == 0 {
        return u64::MAX;
    }
    let atoms = reference as u128 * 100_000_000u128 / rate as u128;
    atoms.min(u64::MAX as u128) as u64
}

impl Limits {
    /// The limit for `asset`, in its atoms; `None` when it has none.
    pub fn limit_atoms(&self, asset: &AssetKey) -> Option<u64> {
        if let Some(own) = self.per_asset.get(asset) {
            return *own;
        }
        match self.default {
            DefaultLimit::None => None,
            DefaultLimit::Atoms(a) => Some(a),
            DefaultLimit::Reference(r) => Some(match self.rates.get(asset) {
                Some(&rate) if rate > 0 => reference_to_atoms(r, rate),
                _ => UNRATED_LIMIT_ATOMS,
            }),
        }
    }

    /// The limit for `asset`, in msat; `None` when it has none.
    pub fn limit_msat(&self, asset: &AssetKey) -> Option<u64> {
        self.limit_atoms(asset).map(|a| a.saturating_mul(1000))
    }

    /// The limit for a payment that names no asset, while the device has no
    /// channel to say which asset it would be in: the default in atoms, or
    /// the limit of an asset it cannot value.
    pub fn unnamed_limit_atoms(&self) -> Option<u64> {
        match self.default {
            DefaultLimit::None => None,
            DefaultLimit::Atoms(a) => Some(a),
            DefaultLimit::Reference(_) => Some(UNRATED_LIMIT_ATOMS),
        }
    }

    /// Read `SEQLN_SIGNER_PAY_LIMIT_REFERENCE` (reference atoms per period,
    /// the default for every asset, converted at its rate), `SEQLN_SIGNER_RATES`
    /// (`<asset>=<rate>,...`), `SEQLN_SIGNER_PAY_LIMIT` (atoms per period for
    /// every asset, or `none`, in place of the reference default),
    /// `SEQLN_SIGNER_PAY_LIMITS` (`<asset>=<atoms|none>,...`) and
    /// `SEQLN_SIGNER_PAY_PERIOD` (seconds); each asset is `btc` or a
    /// display-order id. Unset variables keep the defaults; a malformed one is
    /// an error, so a typo never leaves the device without the limit it was
    /// meant to have.
    pub fn from_env() -> Result<Limits, String> {
        let mut l = Limits::default();
        if let Ok(v) = std::env::var("SEQLN_SIGNER_PAY_LIMIT_REFERENCE") {
            l.default = match parse_atoms(&v)? {
                Some(r) => DefaultLimit::Reference(r),
                None => DefaultLimit::None,
            };
        }
        if let Ok(v) = std::env::var("SEQLN_SIGNER_PAY_LIMIT") {
            l.default = match parse_atoms(&v)? {
                Some(a) => DefaultLimit::Atoms(a),
                None => DefaultLimit::None,
            };
        }
        if let Ok(v) = std::env::var("SEQLN_SIGNER_RATES") {
            for item in v.split(',').filter(|s| !s.trim().is_empty()) {
                let (a, n) = item
                    .split_once('=')
                    .ok_or_else(|| format!("SEQLN_SIGNER_RATES item {item:?} is not <asset>=<rate>"))?;
                let rate = n
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|&r| r > 0)
                    .ok_or_else(|| format!("SEQLN_SIGNER_RATES rate {n:?} is not a positive integer"))?;
                l.rates.insert(AssetKey::parse(a)?, rate);
            }
        }
        if let Ok(v) = std::env::var("SEQLN_SIGNER_PAY_LIMITS") {
            for item in v.split(',').filter(|s| !s.trim().is_empty()) {
                let (a, n) = item
                    .split_once('=')
                    .ok_or_else(|| format!("SEQLN_SIGNER_PAY_LIMITS item {item:?} is not <asset>=<atoms>"))?;
                l.per_asset.insert(AssetKey::parse(a)?, parse_atoms(n)?);
            }
        }
        if let Ok(v) = std::env::var("SEQLN_SIGNER_PAY_PERIOD") {
            l.period_secs = v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("SEQLN_SIGNER_PAY_PERIOD {v:?} is not a positive number of seconds"))?;
        }
        Ok(l)
    }
}

/// An amount charged to an asset's allowance, and when.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spend {
    pub asset: AssetKey,
    pub at: u64,
    pub msat: u64,
}

/// An approved payment hash, and when it was approved.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Approval {
    pub hash: [u8; 32],
    pub at: u64,
}

/// What the device has approved and charged, across every channel. Persisted
/// with the channel store, so a restart neither forgets an approval nor
/// refills an allowance.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Ledger {
    pub approvals: Vec<Approval>,
    pub spends: Vec<Spend>,
    /// The txids of the wallet transactions (withdrawals, channel fundings)
    /// whose losses were charged, oldest first, so a transaction signed again
    /// is charged once: after a lost link the host asks again for the
    /// signature it never received, often from a restarted device. Kept past
    /// the period, since signing the same transaction again spends nothing
    /// more.
    pub charged_txids: Vec<[u8; 32]>,
}

fn within(at: u64, now: u64, period: u64) -> bool {
    // A time ahead of the clock (the clock went back) still counts.
    now.saturating_sub(at) < period
}

impl Ledger {
    /// Drop approvals and charges older than the period.
    pub fn prune(&mut self, now: u64, period: u64) {
        self.approvals.retain(|a| within(a.at, now, period));
        self.spends.retain(|s| within(s.at, now, period));
    }

    pub fn spent_msat(&self, asset: &AssetKey, now: u64, period: u64) -> u64 {
        self.spends
            .iter()
            .filter(|s| s.asset == *asset && within(s.at, now, period))
            .fold(0u64, |t, s| t.saturating_add(s.msat))
    }

    /// What is left of `asset`'s allowance this period; `None` = unlimited.
    pub fn remaining_msat(&self, limits: &Limits, asset: &AssetKey, now: u64) -> Option<u64> {
        limits
            .limit_msat(asset)
            .map(|l| l.saturating_sub(self.spent_msat(asset, now, limits.period_secs)))
    }

    pub fn is_approved(&self, hash: &[u8; 32], now: u64, period: u64) -> bool {
        self.approvals.iter().any(|a| a.hash == *hash && within(a.at, now, period))
    }

    pub fn approve(&mut self, hash: [u8; 32], now: u64) {
        self.approvals.retain(|a| a.hash != hash);
        self.approvals.push(Approval { hash, at: now });
        while self.approvals.len() > MAX_APPROVALS {
            self.approvals.remove(0);
        }
    }

    /// Whether `msat` more of `asset` fits in its allowance this period.
    pub fn check_spend(&self, limits: &Limits, asset: &AssetKey, msat: u64, now: u64) -> Result<(), String> {
        if msat == 0 {
            return Ok(());
        }
        match limits.limit_msat(asset) {
            None => Ok(()),
            Some(limit) => {
                let spent = self.spent_msat(asset, now, limits.period_secs);
                if spent.saturating_add(msat) > limit {
                    Err(format!(
                        "paying {} more msat of asset {} would pass its limit of {} msat per \
                         {} s ({} msat already spent)",
                        msat,
                        asset.display(),
                        limit,
                        limits.period_secs,
                        spent
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub fn charge(&mut self, asset: AssetKey, msat: u64, now: u64) {
        if msat == 0 {
            return;
        }
        self.spends.push(Spend { asset, at: now, msat });
        self.spends.sort_by_key(|s| s.at);
        while self.spends.len() > MAX_SPENDS {
            // Fold the oldest charge into the next one of the same asset,
            // which expires later: the total is kept and can only outlast
            // what it was. (With no other charge of its asset, nothing is
            // dropped.)
            let first = self.spends[0];
            match self.spends[1..].iter().position(|s| s.asset == first.asset) {
                Some(p) => {
                    self.spends[p + 1].msat = self.spends[p + 1].msat.saturating_add(first.msat);
                    self.spends.remove(0);
                }
                None => break,
            }
        }
    }

    /// Whether the wallet transaction `txid` has been charged.
    pub fn is_charged_txid(&self, txid: &[u8; 32]) -> bool {
        self.charged_txids.contains(txid)
    }

    /// Record the wallet transaction `txid` as charged.
    pub fn mark_charged_txid(&mut self, txid: [u8; 32]) {
        if self.is_charged_txid(&txid) {
            return;
        }
        self.charged_txids.push(txid);
        while self.charged_txids.len() > MAX_CHARGED_TXIDS {
            self.charged_txids.remove(0);
        }
    }

    /// Fold in a persisted ledger (a blob import): keep every approval,
    /// every charge and every charged transaction either side knows of.
    pub fn merge_from(&mut self, other: &Ledger) {
        for t in &other.charged_txids {
            self.mark_charged_txid(*t);
        }
        for a in &other.approvals {
            match self.approvals.iter_mut().find(|x| x.hash == a.hash) {
                Some(x) => x.at = x.at.max(a.at),
                None => self.approvals.push(*a),
            }
        }
        for s in &other.spends {
            if !self.spends.contains(s) {
                self.spends.push(*s);
            }
        }
        self.approvals.sort_by_key(|a| a.at);
        while self.approvals.len() > MAX_APPROVALS {
            self.approvals.remove(0);
        }
    }
}

// ---------------------------------------------------------------------------
// Invoice strings (BOLT 11): the payment hash and amount of one.
// ---------------------------------------------------------------------------

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// The amount a BOLT 11 human-readable part states, in msat: `ln`, the
/// network's letters, then an optional amount (digits and a multiplier).
fn hrp_amount_msat(hrp: &str) -> Result<Option<u64>, String> {
    let rest = hrp.strip_prefix("ln").ok_or("invoice prefix is not `ln`")?;
    let start = match rest.find(|c: char| c.is_ascii_digit()) {
        Some(i) => i,
        None => return Ok(None),
    };
    let amt = &rest[start..];
    let (digits, mult) = match amt.chars().last() {
        Some(c) if "munp".contains(c) => (&amt[..amt.len() - 1], Some(c)),
        _ => (amt, None),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("invoice amount {amt:?} is malformed"));
    }
    let n: u128 = digits.parse().map_err(|_| format!("invoice amount {amt:?} is malformed"))?;
    // msat per unit of the multiplier; a whole unit is 10^11 msat.
    let msat = match mult {
        None => n * 100_000_000_000,
        Some('m') => n * 100_000_000,
        Some('u') => n * 100_000,
        Some('n') => n * 100,
        Some('p') => {
            if n % 10 != 0 {
                return Err(format!("invoice amount {amt:?} is not a whole msat"));
            }
            n / 10
        }
        _ => unreachable!(),
    };
    u64::try_from(msat).map(Some).map_err(|_| format!("invoice amount {amt:?} is too large"))
}

/// The network a BOLT 11 human-readable part names: the letters between `ln`
/// and the amount.
fn hrp_network(hrp: &str) -> &str {
    let rest = hrp.strip_prefix("ln").unwrap_or(hrp);
    match rest.find(|c: char| c.is_ascii_digit()) {
        Some(i) => &rest[..i],
        None => rest,
    }
}

/// The invoice prefixes of the Sequentia networks (mainnet, testnet,
/// regtest), on which an invoice must name its asset in its `a` field.
pub const SEQUENTIA_HRPS: [&str; 3] = ["sqt", "tsqt", "sqrt"];
/// The invoice prefixes of the Bitcoin networks, on which an invoice is paid
/// in bitcoin.
pub const BITCOIN_HRPS: [&str; 4] = ["bc", "tb", "bcrt", "tbs"];

/// What approval reads from an invoice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Invoice {
    pub hash: [u8; 32],
    /// The amount it states, in msat (`None` for an invoice without one).
    pub amount_msat: Option<u64>,
    /// The asset it is paid in: the `a` field's on a Sequentia network,
    /// bitcoin on a Bitcoin network, `None` on any other network.
    pub asset: Option<AssetKey>,
}

/// Pack 5-bit words into bytes, big-endian, dropping the padding bits.
fn words_to_bytes(words: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::with_capacity(words.len() * 5 / 8);
    for &w in words {
        acc = (acc << 5) | w as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Decode a BOLT 11 invoice far enough for approval: its payment hash, the
/// amount it states (msat) and the asset it is paid in, checking the bech32
/// checksum. The signature is not checked: approval binds the hash, whoever
/// made the invoice. On a Sequentia network an invoice without an `a` field,
/// or with one of the wrong length, is refused, as the node refuses it:
/// no asset is implied by its absence. Where a field appears twice, the
/// first counts, as for the node.
pub fn decode_bolt11(invoice: &str) -> Result<Invoice, String> {
    let s = invoice.trim().to_ascii_lowercase();
    let s = s.strip_prefix("lightning:").unwrap_or(&s);
    let sep = s.rfind('1').ok_or("invoice has no bech32 separator")?;
    let (hrp, data) = (&s[..sep], &s[sep + 1..]);
    if hrp.is_empty() || data.len() < 7 + 104 + 6 {
        return Err("invoice is too short".to_string());
    }
    let words: Vec<u8> = data
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<Vec<u8>>>()
        .ok_or("invoice has a character outside bech32")?;
    let mut chk: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    chk.push(0);
    chk.extend(hrp.bytes().map(|c| c & 31));
    chk.extend_from_slice(&words);
    if polymod(&chk) != 1 {
        return Err("invoice checksum does not verify".to_string());
    }
    let amount_msat = hrp_amount_msat(hrp)?;
    let net = hrp_network(hrp);
    let sequentia = SEQUENTIA_HRPS.contains(&net);
    // timestamp (7 words), tagged fields, signature (104 words), checksum (6).
    let fields = &words[7..words.len() - 104 - 6];
    let (mut hash, mut asset) = (None, None);
    let mut i = 0;
    while i + 3 <= fields.len() {
        let tag = fields[i];
        let len = fields[i + 1] as usize * 32 + fields[i + 2] as usize;
        let body = fields.get(i + 3..i + 3 + len).ok_or("invoice field runs past its end")?;
        // `p` (1): the payment hash, 52 words.
        if tag == 1 && len == 52 && hash.is_none() {
            hash = Some(<[u8; 32]>::try_from(&words_to_bytes(body)[..32]).unwrap());
        }
        // `a` (29): the asset id in display order, 52 words; read only on a
        // Sequentia network, where its length is checked as the node checks it.
        if tag == 29 && sequentia && asset.is_none() {
            if len != 52 {
                return Err(format!("a: expected 52 characters, got {len}"));
            }
            let display = words_to_bytes(body);
            let mut id = [0u8; 32];
            for k in 0..32 {
                id[k] = display[31 - k];
            }
            asset = Some(AssetKey::Asset(id));
        }
        i += 3 + len;
    }
    let hash = hash.ok_or("invoice carries no payment hash")?;
    let asset = if sequentia {
        Some(asset.ok_or_else(|| {
            format!("a: missing: an invoice on a Sequentia network (ln{net}) must name the asset it is paid in")
        })?)
    } else if BITCOIN_HRPS.contains(&net) {
        Some(AssetKey::Btc)
    } else {
        None
    };
    Ok(Invoice { hash, amount_msat, asset })
}

// ---------------------------------------------------------------------------
// What a channel's commitments pay away.
// ---------------------------------------------------------------------------

/// An HTLC we offered, as a commitment request lists it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Offered {
    pub amount_msat: u64,
    pub hash: [u8; 32],
    pub cltv: u32,
}

/// The latest commitment on one side of a channel, as far as payments go.
#[derive(Clone, PartialEq, Debug)]
pub struct SideTrack {
    /// Its commitment number.
    pub n: u64,
    /// What it leaves this side, in atoms: our main output and the HTLCs we
    /// offered, plus the fee and anchors when we opened the channel (those
    /// are ours too, and are paid by us).
    pub value: u64,
    /// The HTLCs we offered that it lists.
    pub offered: Vec<Offered>,
    /// The value, in atoms, that has left this side over this chain of
    /// commitments without a listed HTLC to account for it.
    pub lost: u64,
}

/// Per-channel payment tracking: the channel's asset, the latest commitment
/// on each side, and how much of the unlisted loss has been charged.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct PayTrack {
    pub asset: Option<AssetKey>,
    pub local: Option<SideTrack>,
    pub remote: Option<SideTrack>,
    /// The larger of the two sides' `lost`, as already charged.
    pub charged_lost: u64,
    /// Sorted, single-use mirrors for our commitment, granted by the peer's.
    pub credit_for_local: Vec<Offered>,
    /// Sorted, single-use mirrors for the peer's commitment, granted by ours.
    pub credit_for_remote: Vec<Offered>,
}

/// At most this many offered HTLCs are kept per side (BOLT 2 caps a side at
/// 483 in flight).
pub const MAX_OFFERED: usize = 966;

/// The most HTLCs one side may have in flight (BOLT 2: `max_accepted_htlcs`
/// is at most 483). `setup_channel` does not carry the number the two nodes
/// negotiated, so the device holds a commitment to this ceiling: at most
/// this many HTLCs offered by each side. A request listing more is refused
/// before anything it lists counts for rounding.
pub const MAX_HTLCS_PER_SIDE: usize = 483;

/// Match ascending queries against a sorted multiset, consuming one copy
/// per match. Smaller entries can no longer match any subsequent query.
fn take_match(set: &mut &[Offered], x: &Offered) -> bool {
    while let Some((head, tail)) = set.split_first() {
        if head > x {
            break;
        }
        *set = tail;
        if head == x {
            return true;
        }
    }
    false
}

/// Sorted multiset difference, keeping only excess copies from `a`.
pub(crate) fn minus(a: &[Offered], mut b: &[Offered]) -> Vec<Offered> {
    a.iter().copied().filter(|x| !take_match(&mut b, x)).collect()
}

/// Sorted multiset intersection, keeping the smaller multiplicity.
fn intersect(a: &[Offered], mut b: &[Offered]) -> Vec<Offered> {
    a.iter().copied().filter(|x| take_match(&mut b, x)).collect()
}

/// Sum multiplicities up to the credit bound. Dropping a credit can only
/// cause an extra charge when the other side eventually mirrors the offer.
fn merge_sorted(mut a: &[Offered], mut b: &[Offered]) -> Vec<Offered> {
    let len = (a.len() + b.len()).min(MAX_OFFERED);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        if b.is_empty() || (!a.is_empty() && a[0] <= b[0]) {
            out.push(a[0]);
            a = &a[1..];
        } else {
            out.push(b[0]);
            b = &b[1..];
        }
    }
    out
}

/// What a commitment means for payments, before it is signed: the HTLCs it
/// newly offers (each must carry an approved hash), the amount to charge, and
/// the channel's tracking once it is signed.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    pub asset: AssetKey,
    pub new_offered: Vec<Offered>,
    pub charge_msat: u64,
    pub track: PayTrack,
    /// The balance check against the latest commitment on this side, or
    /// the other side if this is our first. Only the channel baseline has none.
    pub balance: Option<BalanceCheck>,
}

/// What a commitment leaves this side, against what the device tracks for
/// it: the value the reference commitment left it, less the
/// HTLCs it offered that the new one no longer carries (settled to the peer
/// at most). A commitment that leaves less moves this side's value with no
/// payment it approved to account for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceCheck {
    /// The number of the commitment it is held to, and the value that left.
    pub prev_n: u64,
    pub prev_value: u64,
    /// The HTLCs we offered that the new commitment no longer carries.
    pub removed_atoms: u64,
    /// What the new commitment leaves this side.
    pub value: u64,
    /// The atoms it is short by, beyond rounding (0: it matches).
    pub short: u64,
    /// Every atom it is short by, rounding included: all of it is charged
    /// to the asset's allowance once the commitment is signed.
    pub gap: u64,
}

impl BalanceCheck {
    /// The refusal, in the device's words, when the commitment is short.
    pub fn refusal(&self) -> Option<String> {
        (self.short > 0).then(|| {
            format!(
                "it leaves this wallet {} atoms of the channel, {} fewer than it tracks: \
                 {} by commitment {}, less {} of HTLCs it offered and this commitment \
                 settles; no payment it approved accounts for the difference",
                self.value,
                self.short,
                self.prev_value,
                self.prev_n,
                self.removed_atoms
            )
        })
    }
}

/// The first state the device signs on a side of a symmetric channel is
/// numbered below this: the range of a BOLT commitment number, which a
/// node's counter never leaves. Every later state is the next number
/// ([`PayTrack::state_step`]), so no side comes near the last number a
/// state can carry (2^61), where it would have no successor and nothing
/// could replace it on chain.
pub const FIRST_STATE_CEILING: u64 = 1 << 48;

/// Where a symmetric state's commitment number stands against the latest
/// state the device tracks on its side.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StateStep {
    /// The first state on its side: the baseline.
    First,
    /// The number after the latest: the channel's next step, held to the
    /// balance.
    Next,
    /// The latest number again: signed only as the very state it was.
    Again,
}

impl PayTrack {
    /// Where state `n` of `local` (ours) or the peer's side stands. On
    /// chain a state is replaced by any state of a higher number and by no
    /// other, so the numbers the device signs on a side go up one at a time:
    ///
    ///  * a number below the latest is refused: the state would be one the
    ///    latest already replaces, and nothing holds it to the balance;
    ///  * a number more than one above the latest is refused: a state
    ///    signed far ahead outranks every state the channel signs after it,
    ///    and the peer could settle it whatever those pay;
    ///  * the first state on a side is below [`FIRST_STATE_CEILING`].
    pub fn state_step(&self, local: bool, n: u64) -> Result<StateStep, String> {
        let whose = if local { "ours" } else { "the peer's" };
        match if local { &self.local } else { &self.remote } {
            None if n < FIRST_STATE_CEILING => Ok(StateStep::First),
            None => Err(format!(
                "state {n} would be the first of {whose} this device signs, and a first state is \
                 numbered below {FIRST_STATE_CEILING}: later states could not outrank one numbered \
                 that far ahead"
            )),
            Some(t) if n == t.n => Ok(StateStep::Again),
            Some(t) if t.n.checked_add(1) == Some(n) => Ok(StateStep::Next),
            Some(t) if n < t.n => Err(format!(
                "state {n} comes before state {}, the latest of {whose} this device signed: it \
                 signs no earlier state again",
                t.n
            )),
            Some(t) => Err(format!(
                "state {n} skips ahead of state {}, the latest of {whose} this device signed: \
                 it signs the next state, {}, and no other, since a state numbered ahead would \
                 outrank every state signed after it",
                t.n,
                t.n.saturating_add(1)
            )),
        }
    }

    /// Whether the latest state tracked on a side leaves this side exactly
    /// `value` atoms and lists exactly the HTLCs `offered` of ours.
    pub fn side_is(&self, local: bool, value: u64, offered: &[Offered]) -> bool {
        let mut offered = offered.to_vec();
        offered.sort();
        offered.truncate(MAX_OFFERED);
        match if local { &self.local } else { &self.remote } {
            Some(t) => t.value == value && t.offered == offered,
            None => false,
        }
    }

    /// Plan a commitment of `local` (ours) or the peer's side, number `n`,
    /// that leaves this side `value` atoms and lists our offered HTLCs
    /// `offered`. With no record of either side (a channel this device has
    /// tracked only since before it kept one), the commitment is the
    /// baseline: what it carries is taken as already approved and charged.
    ///
    /// `listed` is the number of HTLCs the commitment carries, offered and
    /// received, trimmed or not: each moves a value rounded down to whole
    /// atoms, which the balance check allows for. The allowance is no free
    /// pass: whatever the commitment is short by, within rounding or beyond
    /// it, is added to the side's `lost` and charged.
    ///
    /// A commitment numbered below the latest on its side is an error: the
    /// device has no commitment to hold it to, so it would pass with any
    /// balance, and no honest node asks for one again (a commitment is
    /// re-sent under its own number, never an earlier one).
    pub fn plan(
        &self,
        local: bool,
        n: u64,
        asset: AssetKey,
        value: u64,
        mut offered: Vec<Offered>,
        listed: usize,
    ) -> Result<Plan, String> {
        offered.sort();
        offered.truncate(MAX_OFFERED);
        let (this, other) = if local { (&self.local, &self.remote) } else { (&self.remote, &self.local) };
        if let Some(t) = this {
            if n < t.n {
                return Err(format!(
                    "commitment {n} comes before commitment {}, the latest of {} this device \
                     tracks: it holds each commitment to the balance of the one before it, and \
                     an earlier one is never signed again",
                    t.n,
                    if local { "ours" } else { "the peer's" }
                ));
            }
        }
        let mut track = self.clone();
        track.asset = Some(asset);
        let (my_credit, other_credit) = if local {
            (&mut track.credit_for_local, &mut track.credit_for_remote)
        } else {
            (&mut track.credit_for_remote, &mut track.credit_for_local)
        };
        // A pinned commitment must never serve as reusable proof of payment.
        // Each baseline or charged copy grants at most one mirror on the
        // opposite side. A mirror itself grants no credit in return.
        let new_offered = if this.is_none() && other.is_none() {
            my_credit.clear();
            *other_credit = offered.clone();
            Vec::new()
        } else {
            if let (None, Some(o)) = (this, other) {
                // A delayed first commitment cannot mirror an offer the
                // other side has already removed.
                *my_credit = intersect(my_credit, &o.offered);
            }
            let added = minus(&offered, this.as_ref().map_or(&[][..], |t| &t.offered));
            let mirrored = intersect(&added, my_credit);
            *my_credit = minus(my_credit, &mirrored);
            let new_offered = minus(&added, &mirrored);
            *other_credit = merge_sorted(other_credit, &new_offered);
            new_offered
        };
        let new_msat = new_offered.iter().fold(0u64, |t, h| t.saturating_add(h.amount_msat));
        let (lost, balance) = match this.as_ref().or(other.as_ref()) {
            None => (0, None),
            Some(t) => {
                let drop = t.value.saturating_sub(value);
                let removed = if this.is_some() {
                    minus(&t.offered, &offered)
                } else {
                    // The remaining live credits may have settled before
                    // this side's first commitment (RCVD_REMOVE_COMMIT).
                    std::mem::take(my_credit)
                };
                // Rounding each amount down to whole atoms moves a value by
                // at most an atom per HTLC the two commitments carry, and an
                // atom for each side's main output.
                let listed = listed.min(2 * MAX_HTLCS_PER_SIDE) as u64;
                let tolerance = 2 + listed + t.offered.len() as u64 + removed.len() as u64;
                let removed_atoms = if this.is_none() && drop <= tolerance {
                    // Rounding alone does not consume pending mirrors.
                    *my_credit = removed;
                    0
                } else {
                    removed.iter().fold(0u64, |s, h| s.saturating_add(h.amount_msat / 1000))
                };
                let gap = drop.saturating_sub(removed_atoms);
                (
                    t.lost.saturating_add(gap),
                    Some(BalanceCheck {
                        prev_n: t.n,
                        prev_value: t.value,
                        removed_atoms,
                        value,
                        short: gap.saturating_sub(tolerance),
                        gap,
                    }),
                )
            }
        };
        let side = SideTrack { n, value, offered, lost };
        let other_lost = other.as_ref().map_or(0, |t| t.lost);
        let max_lost = lost.max(other_lost);
        let lost_charge = max_lost.saturating_sub(self.charged_lost);
        track.charged_lost = self.charged_lost.max(max_lost);
        if local {
            track.local = Some(side);
        } else {
            track.remote = Some(side);
        }
        Ok(Plan {
            asset,
            new_offered,
            charge_msat: new_msat.saturating_add(lost_charge.saturating_mul(1000)),
            track,
            balance,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_seqln_invoice() {
        // A sequentia-regtest invoice for 300m (0.3 units) made before
        // invoices named their asset: on a Sequentia network it is refused
        // now, as the node refuses it. Its checksum and hash still read.
        let inv = "lnsqrt300m1p4vqc54sp55mylrq4dfn3cjs7zxjg0urxrpxxnzxhkdx7rdwefsf2m57elkk9qpp5z63d3a3qx6qs73qvuth2pvmz9khh3jy6um87fy9hueuxse8mlw8sdq9da6hgxqyjw5qcqz959qxpqysgqhk7a8uc3wl6vu0mgxc4d59q0y3qkfjpxqe3t06w5ks5caha8xsp8rrt3fqvj7favpmpge79amfserdywnsy8g3jkqe43a7jjx7wj6esq387l4s";
        let e = decode_bolt11(inv).unwrap_err();
        assert!(e.contains("a: missing"), "{e}");
        // A flipped character fails the checksum.
        let mut bad = inv.to_string();
        bad.replace_range(40..41, if &inv[40..41] == "q" { "p" } else { "q" });
        assert!(decode_bolt11(&bad).unwrap_err().contains("checksum"));
        assert!(decode_bolt11("lnsqrt1qqqq").is_err());
        // An invoice the node made with its asset (REAL_SEQ_INVOICE): hash,
        // amount and asset, the asset as the node displays it.
        let i = decode_bolt11(testvec::REAL_SEQ_INVOICE).unwrap();
        let hex: String = i.hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, testvec::REAL_SEQ_HASH);
        assert_eq!(i.amount_msat, Some(testvec::REAL_SEQ_MSAT));
        assert_eq!(i.asset.unwrap().display(), testvec::REAL_SEQ_ASSET);
    }

    #[test]
    fn the_a_field() {
        let gold = "d024f89a35ac14d4c1c7fd2e3e3f4d0b6aa0e5bbcbc1e0d3a6b1f7e0a5c4d3e2";
        let silv = "a3e9000000000000000000000000000000000000000000000000000000000001";
        let h = [0x11u8; 32];
        // On each Sequentia network the asset is read, in display order.
        for net in SEQUENTIA_HRPS {
            let inv = testvec::invoice(&format!("ln{net}2500u"), &h, &[gold]);
            let d = decode_bolt11(&inv).unwrap();
            assert_eq!(d.asset.unwrap().display(), gold);
            assert_eq!(d.amount_msat, Some(250_000_000));
            assert_eq!(d.hash, h);
        }
        // The first `a` counts.
        let inv = testvec::invoice("lnsqrt1m", &h, &[silv, gold]);
        assert_eq!(decode_bolt11(&inv).unwrap().asset.unwrap().display(), silv);
        // None, or one of the wrong length: refused.
        let e = decode_bolt11(&testvec::invoice("lntsqt1m", &h, &[])).unwrap_err();
        assert!(e.contains("a: missing") && e.contains("lntsqt"), "{e}");
        let e = decode_bolt11(&testvec::invoice_raw("lnsqrt1m", &h, &[(29, vec![3u8; 31])])).unwrap_err();
        assert!(e.contains("a: expected 52 characters, got 50"), "{e}");
        // On Bitcoin an invoice is paid in bitcoin; `a` is an unknown field.
        assert_eq!(decode_bolt11(&testvec::invoice("lnbcrt1m", &h, &[])).unwrap().asset, Some(AssetKey::Btc));
        assert_eq!(decode_bolt11(&testvec::invoice("lntb1m", &h, &[gold])).unwrap().asset, Some(AssetKey::Btc));
        assert_eq!(decode_bolt11(&testvec::invoice_raw("lnbcrt1m", &h, &[(29, vec![3u8; 31])])).unwrap().asset,
                   Some(AssetKey::Btc));
        // Another network: no asset is read.
        assert_eq!(decode_bolt11(&testvec::invoice("lnex1m", &h, &[gold])).unwrap().asset, None);
    }

    #[test]
    fn hrp_amounts() {
        assert_eq!(hrp_amount_msat("lnsqrt").unwrap(), None);
        assert_eq!(hrp_amount_msat("lnbcrt2500u").unwrap(), Some(250_000_000));
        assert_eq!(hrp_amount_msat("lntb1").unwrap(), Some(100_000_000_000));
        assert_eq!(hrp_amount_msat("lnbc10p").unwrap(), Some(1));
        assert!(hrp_amount_msat("lnbc15p").is_err());
        assert!(hrp_amount_msat("bc10").is_err());
    }

    #[test]
    fn asset_keys_round_trip() {
        let a = AssetKey::parse(&"ab".repeat(31).chars().chain("01".chars()).collect::<String>()).unwrap();
        assert_eq!(AssetKey::decode(&a.encode()).unwrap(), a);
        assert_eq!(AssetKey::decode(&AssetKey::Btc.encode()).unwrap(), AssetKey::Btc);
        assert!(a.display().ends_with("01"));
        assert!(AssetKey::parse("xyz").is_err());
    }

    fn h(n: u8, amount_msat: u64) -> Offered {
        Offered { amount_msat, hash: [n; 32], cltv: 100 }
    }

    #[test]
    fn ledger_window_and_limits() {
        let mut limits = Limits::default();
        let gold = AssetKey::Asset([7; 32]);
        limits.per_asset.insert(AssetKey::Btc, None);
        let mut l = Ledger::default();
        assert_eq!(l.remaining_msat(&limits, &gold, 0), Some(UNRATED_LIMIT_ATOMS * 1000));
        l.charge(gold, 9_000_000_000, 10);
        assert!(l.check_spend(&limits, &gold, 1_000_000_000, 20).is_ok());
        let e = l.check_spend(&limits, &gold, 1_000_000_001, 20).unwrap_err();
        assert!(e.contains("would pass its limit"), "{e}");
        assert!(l.check_spend(&limits, &AssetKey::Btc, u64::MAX, 20).is_ok());
        // A period later the charge has expired.
        assert!(l.check_spend(&limits, &gold, 10_000_000_000, 10 + DEFAULT_PERIOD_SECS).is_ok());
        // Approvals expire with the period too.
        l.approve([1; 32], 5);
        assert!(l.is_approved(&[1; 32], 5 + DEFAULT_PERIOD_SECS - 1, DEFAULT_PERIOD_SECS));
        assert!(!l.is_approved(&[1; 32], 5 + DEFAULT_PERIOD_SECS, DEFAULT_PERIOD_SECS));
        // Merging keeps the total and never shrinks it.
        for i in 0..(MAX_SPENDS as u64 + 10) {
            l.charge(gold, 1, 100 + i);
        }
        assert!(l.spends.len() <= MAX_SPENDS);
        assert_eq!(l.spent_msat(&gold, 700, DEFAULT_PERIOD_SECS), 9_000_000_000 + MAX_SPENDS as u64 + 10);
    }

    /// The default is one value in the reference unit: each asset's limit is
    /// that value at the asset's rate, so a dollar-priced asset and Bitcoin
    /// get the same worth of allowance, and an asset without a rate keeps
    /// the atom limit. An asset's own limit, or a default set in atoms,
    /// comes first.
    #[test]
    fn default_limit_is_a_reference_value() {
        // Rates as getfeeexchangerates gives them: reference atoms per 10^8
        // atoms. USDX (8 decimals) at 1 reference unit; Bitcoin at 60,000;
        // the Sequence token at 0.05.
        let usdx = AssetKey::Asset([1; 32]);
        let seq = AssetKey::Asset([2; 32]);
        let unrated = AssetKey::Asset([3; 32]);
        let mut limits = Limits::default();
        assert_eq!(limits.default, DefaultLimit::Reference(DEFAULT_LIMIT_REFERENCE));
        limits.rates.insert(usdx, 100_000_000);
        limits.rates.insert(AssetKey::Btc, 6_000_000_000_000);
        limits.rates.insert(seq, 5_000_000);
        assert_eq!(limits.limit_atoms(&usdx), Some(1_000 * 100_000_000));
        assert_eq!(limits.limit_atoms(&AssetKey::Btc), Some(1_666_666));
        assert_eq!(limits.limit_atoms(&seq), Some(20_000 * 100_000_000));
        assert_eq!(limits.limit_atoms(&unrated), Some(UNRATED_LIMIT_ATOMS));
        // 5 USDX, with the routing-fee allowance, fits a day's allowance;
        // under the old default of 10,000,000 atoms it did not.
        let five = 5 * 100_000_000 * 1000u64;
        let need = five + fee_allowance_msat(five);
        let l = Ledger::default();
        assert!(need <= l.remaining_msat(&limits, &usdx, 0).unwrap());
        assert!(l.check_spend(&limits, &usdx, need, 0).is_ok());
        assert!(need > UNRATED_LIMIT_ATOMS * 1000);
        // A whole day's worth, and not an atom more.
        assert!(l.check_spend(&limits, &usdx, 1_000 * 100_000_000 * 1000, 0).is_ok());
        assert!(l.check_spend(&limits, &usdx, 1_000 * 100_000_000 * 1000 + 1, 0).is_err());
        // An asset's own limit wins; a default in atoms replaces the
        // reference one; no default means no limit.
        limits.per_asset.insert(usdx, Some(7));
        assert_eq!(limits.limit_atoms(&usdx), Some(7));
        limits.default = DefaultLimit::Atoms(42);
        assert_eq!(limits.limit_atoms(&seq), Some(42));
        assert_eq!(limits.unnamed_limit_atoms(), Some(42));
        limits.default = DefaultLimit::None;
        assert_eq!(limits.limit_atoms(&seq), None);
        // A rate so small the conversion overflows is held at u64::MAX.
        assert_eq!(reference_to_atoms(u64::MAX, 1), u64::MAX);
        // A rate of zero values nothing: the asset is held as unrated.
        limits.default = DefaultLimit::Reference(DEFAULT_LIMIT_REFERENCE);
        limits.rates.insert(unrated, 0);
        assert_eq!(limits.limit_atoms(&unrated), Some(UNRATED_LIMIT_ATOMS));
    }

    #[test]
    fn pinned_commitment_cannot_exempt_a_reoffer() {
        let a = AssetKey::Btc;
        let o = h(1, 10_000);
        for first in [false, true] {
            let t = PayTrack::default().plan(first, 0, a, 100, vec![], 0).unwrap().track;
            let t = t.plan(!first, 0, a, 100, vec![], 0).unwrap().track;
            let offer = t.plan(first, 1, a, 100, vec![o], 1).unwrap();
            assert_eq!(offer.charge_msat, 10_000);
            let mirror = offer.track.plan(!first, 1, a, 100, vec![o], 1).unwrap();
            assert_eq!(mirror.charge_msat, 0);
            let settle = mirror.track.plan(first, 2, a, 90, vec![], 0).unwrap();
            assert_eq!(settle.charge_msat, 0);
            let again = settle.track.plan(first, 3, a, 90, vec![o], 1).unwrap();
            assert_eq!(again.charge_msat, 10_000);
            assert_eq!(again.new_offered, [o]);
            let settled = settle.track.plan(!first, 2, a, 90, vec![], 0).unwrap();
            assert_eq!(settled.charge_msat, 0);
        }
    }

    #[test]
    fn baseline_grants_one_mirror_and_only_for_an_exact_match() {
        let a = AssetKey::Btc;
        let o = h(1, 10_000);
        let baseline = PayTrack::default().plan(false, 0, a, 100, vec![o], 1).unwrap();
        assert_eq!(baseline.charge_msat, 0);
        let t = baseline.track;
        assert_eq!(t.credit_for_local, [o]);
        assert!(t.credit_for_remote.is_empty());
        let mirror = t.plan(true, 0, a, 100, vec![o], 1).unwrap();
        assert_eq!(mirror.charge_msat, 0);
        assert!(mirror.track.credit_for_local.is_empty());
        assert!(mirror.track.credit_for_remote.is_empty());
        let settled = mirror.track.plan(false, 1, a, 90, vec![], 0).unwrap();
        assert_eq!(settled.track.plan(false, 2, a, 90, vec![o], 1).unwrap().charge_msat, 10_000);

        // A first commitment can also include additions of its own.
        for extra in [h(2, 10_000), h(1, 10_001), Offered { cltv: 101, ..o }] {
            let p = t.plan(true, 0, a, 100, vec![extra, o], 2).unwrap();
            assert_eq!(p.new_offered, [extra]);
            assert_eq!(p.charge_msat, extra.amount_msat);
            assert!(p.track.credit_for_local.is_empty());
            assert_eq!(p.track.credit_for_remote, [extra]);
        }
    }

    #[test]
    fn delayed_first_commitment_cannot_mirror_a_settled_offer() {
        let a = AssetKey::Btc;
        let o = h(1, 10_000);
        let t = PayTrack::default().plan(false, 0, a, 100, vec![], 0).unwrap().track;
        let offer = t.plan(false, 1, a, 100, vec![o], 1).unwrap();
        assert_eq!(offer.charge_msat, 10_000);
        let settle = offer.track.plan(false, 2, a, 90, vec![], 0).unwrap();
        assert_eq!(settle.charge_msat, 0);
        let delayed = settle.track.plan(true, 1, a, 90, vec![o], 1).unwrap();
        assert_eq!(delayed.new_offered, [o]);
        assert_eq!(delayed.charge_msat, 10_000);
        assert!(delayed.track.credit_for_local.is_empty());
        assert_eq!(delayed.track.credit_for_remote, [o]);
    }

    #[test]
    fn delayed_first_commitment_is_held_to_the_other_balance() {
        let a = AssetKey::Btc;
        let t = PayTrack::default().plan(true, 0, a, 999_000, vec![], 0).unwrap().track;
        let drain = t.plan(false, 0, a, 0, vec![], 0).unwrap();
        let b = drain.balance.unwrap();
        assert_eq!((b.prev_value, b.gap, b.short), (999_000, 999_000, 998_998));
        assert!(b.refusal().is_some());
    }

    #[test]
    fn delayed_first_commitment_recovers_rcvd_remove_commit() {
        let a = AssetKey::Btc;
        let o = h(1, 10_000);
        let t = PayTrack::default().plan(false, 0, a, 100, vec![], 0).unwrap().track;
        let t = t.plan(false, 1, a, 100, vec![o], 1).unwrap().track;
        assert_eq!(t.credit_for_local, [o]);
        let settled = t.plan(true, 1, a, 90, vec![], 0).unwrap();
        let b = settled.balance.unwrap();
        assert_eq!((b.removed_atoms, b.short, settled.charge_msat), (10, 0, 0));
        assert!(settled.track.credit_for_local.is_empty());
    }

    #[test]
    fn duplicate_mirrors_consume_one_credit_each_and_resends_consume_none() {
        let a = AssetKey::Btc;
        let o = h(1, 10_000);
        let t = PayTrack::default().plan(false, 0, a, 100, vec![], 0).unwrap().track;
        let p = t.plan(false, 1, a, 100, vec![o, o], 2).unwrap();
        assert_eq!(p.charge_msat, 20_000);
        assert_eq!(p.track.credit_for_local, [o, o]);
        let p = p.track.plan(true, 1, a, 100, vec![o], 1).unwrap();
        assert_eq!(p.charge_msat, 0);
        assert_eq!(p.track.credit_for_local, [o]);
        for (local, offered) in [(true, vec![o]), (false, vec![o, o])] {
            let retry = p.track.plan(local, 1, a, 100, offered.clone(), offered.len()).unwrap();
            assert_eq!(retry.charge_msat, 0);
            assert_eq!(retry.track, p.track);
        }
        let p = p.track.plan(true, 2, a, 100, vec![o, o], 2).unwrap();
        assert_eq!(p.charge_msat, 0);
        assert!(p.track.credit_for_local.is_empty());
        assert!(p.track.credit_for_remote.is_empty());
    }

    #[test]
    fn unmirrored_reoffers_accumulate_only_bounded_opposite_credit() {
        let a = AssetKey::Btc;
        let o = h(1, 10_000);
        let extra = h(2, 10_000);
        let t = PayTrack::default().plan(false, 0, a, 100, vec![], 0).unwrap().track;
        let mut t = t.plan(false, 1, a, 100, vec![o], 1).unwrap().track;
        t = t.plan(false, 2, a, 90, vec![], 0).unwrap().track;
        let p = t.plan(false, 3, a, 90, vec![o], 1).unwrap();
        assert_eq!(p.charge_msat, 10_000);
        assert_eq!(p.track.credit_for_local, [o, o]);
        let mut t = p.track;
        t.credit_for_local.resize(MAX_OFFERED, o);
        let p = t.plan(false, 4, a, 90, vec![o, extra], 2).unwrap();
        assert_eq!(p.charge_msat, 10_000);
        assert_eq!(p.track.credit_for_local, vec![o; MAX_OFFERED]);
        // The extra credit did not fit. Its mirror is charged in full.
        let p = p.track.plan(true, 1, a, 90, vec![extra], 1).unwrap();
        assert_eq!(p.new_offered, [extra]);
        assert_eq!(p.charge_msat, 10_000);
    }

    #[test]
    fn plan_charges_new_htlcs_once_and_unlisted_loss() {
        let a = AssetKey::Asset([7; 32]);
        let t = PayTrack::default();
        // Commitment 0, ours, as the baseline.
        let p = t.plan(true, 0, a, 600_000, vec![], 0).unwrap();
        assert_eq!((p.new_offered.len(), p.charge_msat), (0, 0));
        let t = p.track;
        let p = t.plan(false, 0, a, 600_000, vec![], 0).unwrap();
        let t = p.track;
        // We offer 100,000 atoms: on the peer's commitment first, then ours.
        let p = t.plan(false, 1, a, 600_000, vec![h(1, 100_000_000)], 0).unwrap();
        assert_eq!((p.new_offered.len(), p.charge_msat), (1, 100_000_000));
        let t = p.track;
        let p = t.plan(true, 1, a, 600_000, vec![h(1, 100_000_000)], 0).unwrap();
        assert_eq!((p.new_offered.len(), p.charge_msat), (0, 0));
        let t = p.track;
        // It is fulfilled: gone from both, our value down by it; no charge.
        let p = t.plan(true, 2, a, 500_000, vec![], 0).unwrap();
        assert_eq!(p.charge_msat, 0);
        let t = p.track;
        let p = t.plan(false, 2, a, 500_000, vec![], 0).unwrap();
        assert_eq!(p.charge_msat, 0);
        let t = p.track;
        // 5,000 atoms leave with no listed HTLC (a trimmed one): every atom
        // of it is charged, once, though both sides show it.
        let p = t.plan(true, 3, a, 495_000, vec![], 0).unwrap();
        assert_eq!(p.charge_msat, 5_000 * 1000);
        let b = p.balance.unwrap();
        assert_eq!((b.prev_n, b.prev_value, b.removed_atoms, b.value, b.short, b.gap),
                   (2, 500_000, 0, 495_000, 4_998, 5_000));
        assert!(b.refusal().unwrap().starts_with("it leaves this wallet 495000 atoms of the channel, 4998 fewer"));
        let t = p.track;
        let p = t.plan(false, 3, a, 495_000, vec![], 0).unwrap();
        assert_eq!(p.charge_msat, 0);
        let t = p.track;
        // An HTLC offered again after it resolved is a new one.
        let p = t.plan(false, 4, a, 495_000, vec![h(1, 100_000_000)], 0).unwrap();
        assert_eq!(p.new_offered.len(), 1);
    }

    /// A commitment numbered below the latest on its side has nothing to be
    /// held to. It passed unchecked as a re-send, whatever it left this
    /// side: with the peer's commitment 4 tracked at 495,000 atoms, one
    /// numbered 2 that leaves this side a single atom was planned with no
    /// balance check and no charge. It is refused, on either side, and so is
    /// every number below the latest; the latest itself and the next one are
    /// held to the tracked balance.
    #[test]
    fn older_commitment_is_refused_not_passed_unchecked() {
        let a = AssetKey::Asset([7; 32]);
        let mut t = PayTrack::default();
        for n in 0..=4 {
            t = t.plan(true, n, a, 495_000, vec![], 0).unwrap().track;
            t = t.plan(false, n, a, 495_000, vec![], 0).unwrap().track;
        }
        for local in [false, true] {
            for n in 0..4 {
                // The whole balance gone, and the honest split alike.
                for value in [1, 495_000] {
                    let e = t.plan(local, n, a, value, vec![], 0).unwrap_err();
                    assert!(e.contains(&format!("commitment {n} comes before commitment 4")), "{e}");
                    assert!(e.contains(if local { "of ours" } else { "of the peer's" }), "{e}");
                }
            }
            // The same number and the next are held to the balance.
            for n in [4, 5] {
                let p = t.plan(local, n, a, 1, vec![], 0).unwrap();
                let b = p.balance.expect("held to the tracked balance");
                assert_eq!((b.prev_n, b.prev_value, b.gap), (4, 495_000, 494_999));
                assert!(b.refusal().is_some());
                assert!(t.plan(local, n, a, 495_000, vec![], 0).unwrap().balance.unwrap().refusal().is_none());
            }
        }
    }

    /// A symmetric state's number goes up one at a time on its side. A
    /// number far ahead (the last one a state can carry, 2^61 - 1) was taken
    /// as the next step whenever the split was honest, and every state
    /// signed after it was then numbered lower: nothing could replace it on
    /// chain. It is refused, as a first state and as a later one; so is any
    /// earlier number; the latest number is told apart from the next.
    #[test]
    fn state_numbers_step_by_one() {
        let a = AssetKey::Asset([7; 32]);
        let last = (1u64 << 61) - 1;
        let fresh = PayTrack::default();
        for local in [false, true] {
            assert_eq!(fresh.state_step(local, 0), Ok(StateStep::First));
            // A channel tracked from mid-life starts where it stands.
            assert_eq!(fresh.state_step(local, 41_000), Ok(StateStep::First));
            assert_eq!(fresh.state_step(local, FIRST_STATE_CEILING - 1), Ok(StateStep::First));
            for n in [FIRST_STATE_CEILING, last, u64::MAX] {
                let e = fresh.state_step(local, n).unwrap_err();
                assert!(e.contains("a first state is numbered below"), "{e}");
            }
        }
        let mut t = PayTrack::default();
        for n in 0..=4 {
            t = t.plan(true, n, a, 495_000, vec![], 0).unwrap().track;
            t = t.plan(false, n, a, 495_000, vec![], 0).unwrap().track;
        }
        for local in [false, true] {
            let whose = if local { "of ours" } else { "of the peer's" };
            assert_eq!(t.state_step(local, 4), Ok(StateStep::Again));
            assert_eq!(t.state_step(local, 5), Ok(StateStep::Next));
            for n in [6, 7, 1 << 20, FIRST_STATE_CEILING, last, u64::MAX] {
                let e = t.state_step(local, n).unwrap_err();
                assert!(e.contains(&format!("state {n} skips ahead of state 4")) && e.contains(whose), "{e}");
                assert!(e.contains("it signs the next state, 5, and no other"), "{e}");
            }
            for n in 0..4 {
                let e = t.state_step(local, n).unwrap_err();
                assert!(e.contains(&format!("state {n} comes before state 4")) && e.contains(whose), "{e}");
            }
        }
        // One side's number says nothing of the other's.
        let one = PayTrack::default().plan(false, 9, a, 1, vec![], 0).unwrap().track;
        assert_eq!(one.state_step(false, 10), Ok(StateStep::Next));
        assert_eq!(one.state_step(true, 0), Ok(StateStep::First));
        // The last number of all has no next.
        let end = PayTrack::default().plan(false, u64::MAX, a, 1, vec![], 0).unwrap().track;
        assert_eq!(end.state_step(false, u64::MAX), Ok(StateStep::Again));
        assert!(end.state_step(false, 0).is_err());
    }

    /// What the latest state on a side left, compared whole.
    #[test]
    fn side_is_compares_value_and_offered() {
        let a = AssetKey::Asset([7; 32]);
        let t = PayTrack::default()
            .plan(false, 3, a, 600_000, vec![h(2, 5_000), h(1, 7_000)], 2)
            .unwrap()
            .track;
        assert!(t.side_is(false, 600_000, &[h(1, 7_000), h(2, 5_000)]));
        assert!(t.side_is(false, 600_000, &[h(2, 5_000), h(1, 7_000)]));
        assert!(!t.side_is(false, 599_999, &[h(1, 7_000), h(2, 5_000)]));
        assert!(!t.side_is(false, 600_000, &[h(1, 7_000)]));
        assert!(!t.side_is(false, 600_000, &[h(1, 7_000), h(2, 5_001)]));
        assert!(!t.side_is(true, 600_000, &[h(1, 7_000), h(2, 5_000)]));
    }

    /// A shortfall within the rounding allowance was signed and charged to
    /// nothing, and the lower value became what the next commitment was held
    /// to: asked again and again, each request took the allowance once more.
    /// Every atom a commitment is short by is charged now, so the same walk
    /// meets the payment limit; and the allowance counts at most the HTLCs a
    /// channel can carry, whatever number the request states.
    #[test]
    fn every_shortfall_is_charged_so_rounding_cannot_ratchet() {
        let a = AssetKey::Asset([7; 32]);
        let mut limits = Limits::default();
        limits.per_asset.insert(a, Some(1_000));
        let mut ledger = Ledger::default();
        let mut t = PayTrack::default();
        t = t.plan(true, 0, a, 600_000, vec![], 0).unwrap().track;
        t = t.plan(false, 0, a, 600_000, vec![], 0).unwrap().track;
        // With nothing listed the allowance is two atoms. Two atoms short:
        // signed, and both charged.
        let p = t.plan(false, 1, a, 599_998, vec![], 0).unwrap();
        let b = p.balance.unwrap();
        assert_eq!((b.short, b.gap), (0, 2));
        assert!(b.refusal().is_none());
        assert_eq!(p.charge_msat, 2_000);
        // Three short is over the allowance: refused.
        let over = t.plan(false, 1, a, 599_997, vec![], 0).unwrap();
        assert_eq!(over.balance.unwrap().short, 1);
        assert!(over.balance.unwrap().refusal().is_some());
        // The walk: each step two atoms lower. All of it reaches the ledger,
        // and the limit of 1,000 atoms stops it after 500 steps.
        let (mut n, mut value, mut steps) = (1u64, 600_000u64, 0u64);
        loop {
            let p = t.plan(false, n, a, value - 2, vec![], 0).unwrap();
            assert!(p.balance.unwrap().refusal().is_none());
            if ledger.check_spend(&limits, &a, p.charge_msat, 0).is_err() {
                break;
            }
            ledger.charge(a, p.charge_msat, 0);
            t = p.track;
            n += 1;
            value -= 2;
            steps += 1;
            assert!(steps <= 500, "the walk never met the limit");
        }
        assert_eq!(steps, 500);
        assert_eq!(600_000 - value, 1_000);
        assert_eq!(ledger.spent_msat(&a, 0, DEFAULT_PERIOD_SECS), 1_000 * 1000);
        assert_eq!(t.remote.as_ref().unwrap().lost, 1_000);
        // The loss shows on our commitment too, and is charged once.
        let p = t.plan(true, 1, a, value, vec![], 0).unwrap();
        assert_eq!((p.balance.unwrap().gap, p.charge_msat), (1_000, 0));
        // A request stating 65,535 HTLCs: the allowance counts no more than
        // a channel can carry, 483 from each side.
        let t0 = PayTrack::default().plan(false, 0, a, 600_000, vec![], 0).unwrap().track;
        let most = 2 + 2 * MAX_HTLCS_PER_SIDE as u64;
        let p = t0.plan(false, 1, a, 600_000 - most, vec![], 65_535).unwrap();
        assert_eq!((p.balance.unwrap().short, p.charge_msat), (0, most * 1000));
        let p = t0.plan(false, 1, a, 600_000 - 65_537, vec![], 65_535).unwrap();
        assert_eq!(p.balance.unwrap().short, 65_537 - most);
        assert!(p.balance.unwrap().refusal().is_some());
    }
}

/// Invoices for tests: bech32-encoded with zero signatures (approval does
/// not check the signature), and one the node made.
#[cfg(test)]
pub mod testvec {
    use super::{polymod, CHARSET};

    /// A sequentia-regtest invoice the node made, naming its asset.
    pub const REAL_SEQ_INVOICE: &str = "lnsqrt2500u1p4vw55msp5ff8xy2dtczxuhsjctsn57f7f496jkz434hkp9jkq89rgem6zwnxspp53xx98drfa537svcqkhhhtl8tee729wsn20z86s32mmml9mdtgz3qdq2wejkxar0wgap56qj03x5pr8vyane3lj4us77ffc4h67txh3raldmtvgm7whedaldsxqyjw5qcqz959qxpqysgqhe48tu4zx3q0c0v0wfj23zndyyhw5m09npxgjs3v7etjm0kh3lhrxmj4ny0hkhsrw5xcd2jf76dacmfsshqykdcvyy4y37klh3x023cp8756dq";
    pub const REAL_SEQ_HASH: &str = "898c53b469ed23e83300b5ef75fcebce7ca2ba1353c47d422adef7f2edab40a2";
    pub const REAL_SEQ_ASSET: &str = "d024f89a8119d84ecf31fcabc87bc94e2b7d7966bc47dfb76b6237e75f2defdb";
    pub const REAL_SEQ_MSAT: u64 = 250000000;

    fn to_words(bytes: &[u8]) -> Vec<u8> {
        let mut acc: u32 = 0;
        let mut bits = 0;
        let mut out = Vec::new();
        for &b in bytes {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(((acc >> bits) & 31) as u8);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(((acc << (5 - bits)) & 31) as u8);
        }
        out
    }

    /// An invoice with the payment hash and the given raw fields (tag, bytes).
    pub fn invoice_raw(hrp: &str, hash: &[u8; 32], extra: &[(u8, Vec<u8>)]) -> String {
        let mut w: Vec<u8> = vec![0; 7];
        let mut push = |tag: u8, bytes: &[u8]| {
            let d = to_words(bytes);
            w.push(tag);
            w.push((d.len() / 32) as u8);
            w.push((d.len() % 32) as u8);
            w.extend(d);
        };
        push(1, hash);
        for (t, b) in extra {
            push(*t, b);
        }
        w.extend(std::iter::repeat(0).take(104));
        let mut chk: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
        chk.push(0);
        chk.extend(hrp.bytes().map(|c| c & 31));
        chk.extend_from_slice(&w);
        chk.extend([0u8; 6]);
        let pm = polymod(&chk) ^ 1;
        for i in 0..6 {
            w.push(((pm >> (5 * (5 - i))) & 31) as u8);
        }
        let data: String = w.iter().map(|&x| CHARSET[x as usize] as char).collect();
        format!("{hrp}1{data}")
    }

    /// An invoice naming each asset given (display-order hex) in an `a` field.
    pub fn invoice(hrp: &str, hash: &[u8; 32], assets: &[&str]) -> String {
        let fields: Vec<(u8, Vec<u8>)> = assets
            .iter()
            .map(|a| (29u8, (0..32).map(|i| u8::from_str_radix(&a[2 * i..2 * i + 2], 16).unwrap()).collect()))
            .collect();
        invoice_raw(hrp, hash, &fields)
    }
}
