# seqln-signer: the SeqLN device signer

A Rust reimplementation of Core Lightning's signer (the crypto kernel of `libhsmd` plus the hsmd
wire subset a running node exercises), built so that a **thin wallet can hold the keys while a
host runs the node**. The device (native binary, or a browser via the WASM build) holds the
`hsm_secret` mnemonic and serves signing requests; the hosted `lightningd` never sees a key, and
in enforce mode the device refuses to sign theft-shaped transactions.

This is one half of SeqLN's signer split; the other half lives in the node tree:

```
lightningd --subdaemon=hsmd:/path/to/lightning_hsmd_proxy
    |
    v
hsmd-proxy  (hsmd/hsmd_proxy.c: all fd multiplexing, NO secret)
    |  framed requests (hsmd/signer_frame.h; u32-LE length prefix)
    v
the signer, one of:
  a) lightning_signerd        (hsmd/signerd.c, C, links real libhsmd: the reference/oracle)
  b) seqln-signer, fd mode    (this crate, local fork+socketpair, drop-in for signerd)
  c) seqln-signer, TCP mode   (this crate, remote device, BOLT-8 Noise_XK secured)
  d) browser WASM signer      (wasm/, over a WebSocket relay, same Noise_XK)
```

The proxy is selected with CLN's stock `--subdaemon=hsmd:PATH` option, so the node build is
otherwise unchanged; `SEQLN_SIGNERD` overrides which signer binary the proxy fork/execs in local
mode. Either way the `hsm_secret` (mnemonic format) is loaded from the signer's working
directory.

## Verified properties

- **Byte-exact against libhsmd.** The `conformance` harness drives the reference
  `lightning_signerd` (the oracle) and `seqln-signer` with the same `hsm_secret` and the same
  framed requests, and compares reply bytes exactly; `wasm/test/conformance.mjs` repeats the
  comparison for the WASM build against captured oracle replies. The `shadow` binary is a
  `signerd` drop-in that byte-compares live channel traffic and captures a replay corpus.
- **Validating signer (enforce mode, the default).** Before signing a commitment the device
  reconstructs every legitimate output script from the channel keys and the request's
  per-commitment point (`src/policy.rs`), and refuses if any output pays elsewhere or value is
  created. `tests/tamper.rs` proves a redirected-output commitment is rejected in enforce mode
  and signed in permissive mode (i.e. the policy, not a parse error, blocks it).
  `SEQLN_SIGNER_POLICY=permissive` (or `enforce=false` in the WASM build) is the kill-switch:
  sign any well-formed request, as libhsmd's stub validator does.
- **Fail-closed remote transport.** The TCP modes run BOLT-8 Noise_XK (`src/noise.rs`, pure state
  machine, WASM-ready): encryption, integrity, and mutual authentication against pinned static
  keys. Listen mode refuses to start without its own private key and the pinned peer key; an
  unauthenticated connector is served zero frames. There is no raw-TCP fallback.
- **Seed never leaves the device.** The host holds no key material, so losing or rebuilding the
  hosted node does not endanger funds; recovery uses the device's mnemonic with CLN's standard
  recovery flow.

## Scope

Implements hsmd wire version 6 and the message subset a running SeqLN node exercises:
derivation (BIP39/32/86, basepoints, per-commitment points, shachain), ECDH, commitment and HTLC
signing, withdrawal/funding signing for both Elements/Sequentia (explicit, unblinded outputs) and
Bitcoin (BIP-143 segwit v0 and BIP-86 taproot key-path wallet inputs), the spends of
taproot-covenant channels (Elements taproot script and key paths), and BOLT11 invoice
signing. Messages outside the subset return an error sentinel rather than a wrong answer.

What enforce mode checks:

- **Commitments**, ours and the peer's: every output is one the channel's keys produce, every
  output is in the channel's one asset, and the funding input issues no asset (with an issuance
  there, a commitment or a close could pay this side in a fresh, worthless asset while the
  channel's own value went to the peer). A
  commitment of ours counts as validated only when the peer's signature on it verifies against
  the channel's remote funding key. From the latest of our commitments it validated, and the
  latest of the peer's it signed, the device records this side's balance: its own output, plus
  the fee and anchors when this side opened the channel.
- **The balance split of every commitment**, ours and the peer's: the device holds each
  commitment to the balance it tracks for this side, against the latest commitment on the same
  side. This side's value there is its main output, the HTLCs it offered, and, when it opened
  the channel, the fee and anchors less the HTLCs trimmed as dust (whose value is in the fee).
  channeld lists every HTLC a commitment carries, trimmed ones included, so between two honest
  commitments that value moves only with HTLCs: it falls by the HTLCs this side offered that the
  new commitment settles, and by nothing else; a fee change moves none of it. A commitment that
  leaves this side less, beyond an atom of rounding per HTLC, is refused ("it leaves this wallet
  … atoms of the channel, … fewer than it tracks"), whatever the payment limit would allow. What
  rounding does let through is charged to the payment limit, every atom of it, so a shortfall is
  never free and a host repeating one meets the limit. In
  permissive mode the shortfall is signed and charged to the limit instead. The list of HTLCs is
  the host's word, and each entry counts for an atom of rounding, so it is held to what a channel
  can carry: at most 483 HTLCs offered by each side (BOLT 2's ceiling; `setup_channel` does not
  carry the number the two nodes negotiated), none of zero value, and one listed with no output
  must be dust there: together such HTLCs are at most the commitment's fee, where their value is,
  and each is under the dust limit of the commitment's owner plus the most an HTLC transaction's
  fee can be. That is nothing on a channel with zero-fee HTLC transactions
  (`option_anchors_zero_fee_htlc_tx`), where every HTLC at or above the dust limit has an output;
  on any other, the deprecated `option_anchor_outputs` included, it is what is left of the
  commitment's fee (its own base fee, which is never below an HTLC transaction's at the same
  feerate, so the host's word for a feerate is not needed). A channel whose limits the node did
  not send is held to the first of those two only. When this side opened the channel, and
  so pays the commitment's fee, that fee is at most the payment limit of the channel's asset: a
  host that also ran the peer could otherwise raise the feerate (`update_fee`, which the opener
  sends) until our balance was the fee, and on Sequentia a fee goes to the block proposer.
- **The number of every commitment**, ours and the peer's: it is read off the transaction (BOLT 3
  obscures it into the locktime and sequence), and the request must name the same one ("the
  request names commitment … but the transaction is commitment …"). Taken from the request, a new
  commitment could be passed under an old number. A commitment numbered below the latest on its
  side is refused: nothing would hold it to the balance, and a node never needs one again. The
  latest of the peer's commitments is signed again only as the very transaction the device signed
  under that number (channeld re-sends a commitment its peer did not acknowledge, byte for byte;
  the store keeps its txid from version 17), with nothing checked or recorded anew: a second
  transaction under a number the peer holds a signature for could never be revoked. A commitment
  of ours may come again under its number with other contents, held to the balance like any other,
  and one numbered at or below the highest the device revoked is refused. A channel whose latest
  peer commitment was signed by a device from before version 17 has no txid on record: that
  commitment is not signed again, and the next one is. So when a node must re-send that
  commitment (its peer never acknowledged it), or builds with other contents a commitment the
  device already signed (after a crash between the device's signature and the node's own record
  of it), the device refuses and the channel steps no further: it is closed unilaterally, on the
  commitment of ours the device validated.
- **Broadcasting a commitment of ours** (`SIGN_COMMITMENT_TX`, the signature that lets the host
  put it on chain): the device signs only a transaction whose txid is one of our commitments it
  validated and has not revoked. That request carries no HTLC list, so the device could not
  rebuild a commitment it had not already validated; lightningd never needs one, because what it
  signs is the commitment channeld last had validated. A device with no such record (a store
  from before commitments were recorded, or a lost store) signs none of our commitments for
  broadcast until the channel's next commitment step. A commitment signed for broadcast is a
  close: the device records the lowest it signed so (store version 16) and never reveals that
  commitment's secret, nor a later one's ("REVOKE_COMMITMENT_TX refused: commitment n of ours was
  signed for broadcast, a close"), so a commitment the host holds fully signed is never a revoked
  one, and the channel steps no further. lightningd asks for this signature only when it drops a
  channel to chain; the watchtower store keeps no commitment of ours
  (`doc/seqln-design/seqln-device-broadcast-signature.md`).
- **Mutual closes** (closingd's request, and the closing transaction lightningd signs again with
  the commitment message when a close completes and whenever it starts with a channel closing):
  one input, the funding output, issuing no asset; every output in one asset, the channel's; at
  most one output to this device's own wallet and at most one
  to the peer, which must be the peer's upfront shutdown script when the channel named one; no
  value created. A close paying our share anywhere but our own wallet is refused, and so is one
  whose fee, when this side opened the channel and pays it, is over the payment limit. The local
  upfront shutdown script (`fundchannel close_to=`) counts as our wallet only when it is one of
  this device's wallet addresses at the key index `setup_channel` gives for it, because the host
  supplies that script: a channel opened with `close_to` an address outside this wallet cannot be
  closed mutually. The page that holds the device's seed can name a script of its own on-chain wallet
  (`approveCloseDestination` in the WASM build and the SDK; never from a frame, and not
  persisted), and a close paying our share there counts as paying our wallet: that is how a
  wallet closes a channel straight to its own address. The output to our wallet must be at least the recorded balance (the larger of the
  two commitments' figures), less the close fee when this side opened the channel. That fee is
  counted only up to four times the commitment's fee and anchors: a close paying more (`close`
  with a `feerange` far above the channel's feerate, say) is refused, lightningd keeps running,
  and `close` falls back to a unilateral close after its `unilateraltimeout`: lightningd takes the
  peer's signed close as the transaction to broadcast only once the device agrees to sign it, so
  the commitment is still there (`test_keyless_node_refused_close_falls_back_to_unilateral`). Our
  output may be
  left out only when what is due is under the channel's dust limit, and the peer's output may not
  exceed the funding less our balance. The node sets a channel's dust limit in its asset, at what
  546 reference atoms are worth there, and names both sides' limits in `setup_channel`; the device
  takes the larger, held to one percent of the funding (a host naming a larger one could otherwise
  have a close burn our share as fee). From a node that names none, the limit is 546 atoms. While no balance is recorded, every close is refused,
  however much it pays this wallet: the device cannot tell an honest close from one paying it a
  single atom.
- **Reserve**: once a commitment the device validated or signed has paid the peer at least the
  reserve this side requires of it (`setup_channel` names it), the device refuses any commitment,
  ours or the peer's, whose output to the peer is below it: the reserve is what a peer that
  broadcasts a revoked commitment loses at least, and a host that also runs the peer could otherwise
  drain it, as channeld would not. The peer's output is net of the commitment fee when the peer
  opened the channel, as BOLT 2 asks.
- **Revocations**: a commitment's secret leaves the device only through its revocation. The
  device speaks hsmd version 6 alone and refuses an INIT whose highest version is below it, the
  first INIT and any later one (lightningd offers 5 to 6): below version 6 a commitment point
  comes with the secret of the commitment two before it, which a host that lowered the version
  could read for a commitment the device has not revoked. The device reveals the secret of our
  commitment n only when n is the next to
  revoke (or already revealed: channeld re-sends a revocation after a reconnect) and commitment
  n + 1 has been validated; and it never signs a commitment of ours numbered at or below the
  highest it revealed. The number is read off the transaction's obscured locktime and sequence,
  not taken from the request. A device with no record of the channel's commitments (a channel
  armed from the node's own data after the store was lost) reveals only commitment 0 until it has
  validated a later commitment.
- **A channel's record is kept, and its parameters are fixed**: the record is what tells a
  revoked commitment from the current one and holds every commitment to the balance, so the
  device never drops it on the host's word. On `FORGET_CHANNEL` (lightningd sends it whenever it
  deletes a channel) it drops only a record that holds nothing, an open abandoned before any
  commitment. A channel it signed a close of (a mutual close, or a commitment of ours for
  broadcast), or one that predates validation, is retired: the record stays, marked closed, and
  the device takes no further commitment step for it (no commitment of either side, no HTLC
  transaction of the peer's, no revocation, no close, no funding output) and no `setup_channel`
  ("channel … was closed and forgotten"). Any other channel is live as far as the device knows,
  as the node also forgets a channel its peer closed or whose funding never confirmed, and its
  record stays as it is: a host that has a live channel forgotten and set up again finds the
  device where it was. The reply is libhsmd's in every case, because lightningd stops on any
  other; declining shows only in what the device keeps. What a close paid this wallet is spent as
  before (those signatures need no record). `setup_channel` for a channel the device has
  learned something about is a re-send when it names the same parameters (the proxy replays it
  after every reconnect) and is refused when it names another funding output or amount, opener,
  delay, key or channel type ("it names another … than channel …, which this device already
  tracks"); only a record that holds nothing is replaced. A node rebuilt from an empty database
  numbers its channels from the start again, and so asks for keys the device already holds a
  record under: restore the node's database, or start the device afresh as the store's section
  below describes.
- **Channels from a device that validated nothing**: every channel in a store older than version
  6 (the version the first validating device wrote) predates validation. The device does not know
  such a channel's state before it, and does not take the host's word for it: it signs no
  commitment step for the channel, neither side's commitment, no revocation (not even of
  commitment 0) and no close, so the channel moves no more. Its peer closes it, and the device
  signs the spends of what that close pays this node (the "Withdrawals" rule below). The mark is
  kept in the store and never cleared. The native signer logs each such channel when it loads its
  store; the WASM build reports them (`predatingChannels()`, and the SDK's `predatingChannels()`
  and `onPredating`) so the wallet can tell the user the channel is not carried over.
- **Credit** (`option_seq_credit`, the SeqLN fork doc's section 5d): on a credit channel the
  peer opened, the peer is the provider and this side holds credit. The device never provides:
  on a credit channel it opened it signs no commitment. When the node tells it of a note
  (`HSMD_CREDIT_NOTE`), it checks the note names this channel (BOLT 2's id from the funding
  outpoint), carries the signature of the channel's credit key (the provider's funding key,
  tweaked), and, when a preimage comes with it, that the preimage opens the note's payment hash.
  It also holds the note to what can pay it: CLAIM takes a note's credit out of the provider's
  output and leaves the rest there, so a note for as much as that output holds, or more, can
  never be claimed, and kept as the highest it would stand in for the notes that can. The credit
  must be less than the provider's output can hold (the funding less this side's output, the fee
  and the anchors) on each commitment the device has recorded, ours and the peer's. In enforce
  mode it refuses a note that fails any of these. It keeps the latest (the highest credit, its
  preimage once known) in its store. It validates the channel's commitments against the credit
  trees: the provider's output on our commitment is the tree of CLAIM and PROVIDER under no key
  path, its `to_local` on its own commitment has CLAIM beside DELAY and REVOKE, and each CLAIM
  names its own output's value. It refuses a commitment, ours or the peer's, whose provider output
  cannot pay the note it holds (a host that also ran the provider could otherwise move the
  provider's balance below the credit and take it back by dropping that commitment), and a mutual
  close that does not pay this side its balance and the note. A claim of the note needs no
  signature of the device's; it signs the claim's fee coins when the claim keeps the rest under
  the provider's script, at most the value it came with, and pays the credit to this side's
  payment script. The WASM build gives the wallet the notes it holds (`creditNotes()`, and the
  SDK's `creditNotes()` and `onCredit`), with the preimage, so the wallet keeps what a claim
  needs.
- **Sweeps, penalties and HTLC transactions**: they pay only the node's own outputs, and a sweep
  of a channel's commitment output pays it in the channel's asset (the one the device recorded
  from the channel's commitments; for a channel it never validated a commitment of, the one the
  request names). These are signed `SIGHASH_SINGLE|ANYONECANPAY` (a watchtower attaches its own
  fee input), which commits to the swept input and output 0 only: whatever the input carries
  beyond output 0, a host could take with an output it adds. So the sweep of our own commitment's
  `to_local` once its delay is over, a penalty and an HTLC claim are each signed only when what the
  signature lets leave the node's outputs (that difference, or under `SIGHASH_ALL` the fee) is
  within the payment limit of the channel's asset, and so is our own HTLC transaction. A penalty
  and an HTLC claim race the peer, and their fee is held to the limit all the same: on Sequentia a
  fee goes to the block proposer, so an unbounded one would move the value rather than burn it.
  Each output is spent once, so the bound is per transaction, not against what payments left of
  the period. lightningd has the `to_local` sweep signed as soon as the commitment confirms and
  cannot start without it, and channeld has the watchtower's penalty set pre-signed at every
  commitment step: a device whose limit is below such a fee refuses it, and the node, or the
  channel at that step, stops until the limit is raised. A limit set for a day's spending is far
  above such a fee at ordinary feerates.
- **Taproot-covenant channels** (`option_seq_taproot_covenant`; `src/taproot.rs`, the scripts in
  `common/tcov_scripts.h`): the device rebuilds the type's trees from the channel keys to validate
  its commitments (a taproot `to_local`, a P2WPKH `to_remote`, and one tree per HTLC whose
  covenant names the HTLC's value and the channel's asset), and signs its spends (`SIGN_TCOV_*`,
  messages 61 to 64) with the Elements taproot signature hash, which commits to every input and
  every output. Such a spend may pay only the device's own wallet scripts, or, through a covenant
  leaf (`SIGN_TCOV_LOCAL_HTLC`), the D of our commitment that the leaf names, at the input's own
  index; every output unblinded with no proof, the input in the channel's asset, and each fee
  output within the payment limit of its asset. A covenant claim's fee coins
  (`SIGN_HTLC_TX_MINGLE`) are held to the withdrawal rule below, with D allowed only in a claim
  the device approved since it started; a claim it refuses comes back unsigned and lightningd
  builds it again.
- **Symmetric channels** (`option_seq_symmetric`; `src/sym.rs`, the scripts in
  `common/sym_scripts.h`): nothing on such a channel is punished, so the device signs three
  things. The kickoff (`SIGN_SYM_KICKOFF`, 69), once, `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY`, only
  when it spends the channel's funding output alone into this channel's KO, rebuilt here from the
  chain's genesis, the funding outpoint and both update keys, in the funding's asset and for its
  whole value. Each state (`SIGN_SYM_STATE`, 70), by its update key, over the message the device
  builds itself from the state's settlement, once every settlement output is this side's balance,
  the peer's, or the output of one HTLC the state carries, the outputs add up to the funding, the
  state's number is its commitment's, and what it leaves this side (its balance and the HTLCs it
  offered) is held to the payments it approved as a commitment's split is; a state of ours counts
  as validated, for the revocations and for a mutual close, once the peer's update signature on it
  verifies. And a settlement HTLC's claim (`SIGN_SYM_HTLC`, 71), only by the SUCCESS leaf of an
  HTLC it received or the TIMEOUT leaf of one it offered, to its own scripts as a covenant claim.
  The fee coins of the kickoff, an update or a settle (`SIGN_HTLC_TX_MINGLE`) pay only the fee and
  their change: the outputs before them carry exactly the value of the channel output they spend,
  in its asset.
- **The settle clock** (`option_seq_symmetric_clock`): the funding issues one atom of a fresh
  asset, the marker, into a seed; KO and every state output hold that atom, and a clock created at
  the kickoff holds the capacity (`common/sym_scripts.h`). The device keeps the funding input that
  issued the marker from the first state that names it (`SIGN_SYM_CLOCK_STATE`, 72) and refuses a
  request naming another. It signs no state that pays this side until it has been shown the
  funding (`CHECK_SYM_CLOCK_FUNDING`, 73) and found there one explicit atom of the marker, no
  token, in exactly one output, the channel's seed, beside the funding output. It signs the
  kickoff only over KO holding one atom of that marker, and refuses `SIGN_SYM_STATE` on such a
  channel. Its signature hash covers an input's issuance, Sequentia's denomination byte included,
  so it signs a wallet input that issues the marker.
- **Channels of several assets** (`option_seq_symmetric_lanes`): a further lane is another output
  of the funding transaction in its own asset. The device verifies lane 0 and every further lane
  directly against the funding transaction (`CHECK_SYM_LANES_FUNDING`, 74), checking that the
  transaction hashes to `funding_txid` and that each lane's output pays the channel's 2-of-2
  explicitly and unblinded in its distinct asset and value. The opener's device requires that check
  before signing any kickoff, state, swap, close or funding spend; the accepter's device allows
  only the opening kickoffs and state 0 (paying this side nothing in any further lane) before the
  funding transaction is shown, and refuses every state past state 0, any further-lane balance for
  this side, any swap and any close until `CHECK_SYM_LANES_FUNDING` confirms the lanes against the
  funding transaction (the host must support message 74 before an enforcing device is used on
  existing multi-asset channels). Once checked, the lanes are fixed and any later request naming
  other lanes is refused. A lane's kickoff (69) is signed as lane 0's, in the lane's asset for its
  whole value.
  Each state (`SIGN_SYM_LANES_STATE`, 75) is held lane by lane
  as a one-asset state is: every lane's outputs are this side's balance, the peer's or one HTLC of
  that lane, adding up to the lane's value, and what the state leaves this side in each lane is
  held to the payments it approved in that lane's asset. A lane that falls with no payment of ours
  to account for it is refused, unless it is the leg this side gives of a swap the device approved
  (`APPROVE_SYM_SWAP`, 76) and the same state pays it the other leg. A swap is approved only
  between two of the channel's assets, with what it gives within that asset's payment allowance,
  and it applies once to each side's states; pending swap approvals are persisted in the channel
  store until both sides apply them or, if neither has, until the payment period passes. A mutual close
  (`SIGN_MUTUAL_CLOSE_LANES_TX`, 77, and `SIGN_COMMITMENT_TX` when lightningd broadcasts it) spends
  exactly every lane's funding output. Lane 0 is held as a plain close, and each further lane must
  pay this side at least the balance its latest states left it, pay the rest only to the peer,
  and add up to the lane's value.
- **Withdrawals** (every spend of the node's wallet: `withdraw`, `signpsbt`, a channel funding, an
  anchor fee bump): every output but the fee pays one of the device's own wallet scripts (P2WPKH or
  BIP-86 P2TR of its wallet keys at indices below 5,000) or a script the wallet holding the
  device's seed named as its own (`approveCloseDestination`, `SEQLN_SIGNER_CLOSE_TO`), unblinded,
  or is the funding output of a channel this side is opening, or, in a withdrawal, pays an address
  the device's user approved on the device for that spend. So the node's coins outside its
  channels can go home to that wallet's address, or to an address the user names. A spend to any
  other address is refused: the host's word is not the wallet's, and nothing in a frame can name a
  script or give an approval. An approval names the script, the asset and the most it may receive;
  the spend's outputs to that script in that asset may add up to no more. It pays one spend: the
  first transaction the device signs with it is the only one it signs with it again, so two
  transactions on different coins cannot both pay the address. It waits ten minutes for its spend,
  and is not kept across a restart. In a browser the page's own confirmation gives it
  (`approveSpend(script, asset, atoms)`, `cancelSpendApprovals()`, the same in the SDK), never a
  message from the node or the LSP; the native signer takes it from the file
  `seqln-signer-approvals` in its working directory (or `SEQLN_SIGNER_APPROVALS`), one line per
  approval, `<scriptPubKey hex> <asset> <atoms>`, the asset `btc` or a display-order asset id,
  each line taken once. A spend refused for its approval says which: "more than the … its user
  approved", "approved that address on the device only in …", "its user's approval on the device
  expired", "paid another spend, …, which this device signed". A funding output counts
  only at the outpoint `setup_channel` named for a channel this side opened, paying exactly that
  channel's 2-of-2 (the device's funding key for it and the peer's), unblinded, its whole funding
  amount in the asset of its commitments, and only once the device holds a commitment of ours for
  it that the peer signed (openingd validates commitment 0 before the funding is signed), so the
  coins can always come back by a unilateral close. The txid is the one the unsigned transaction
  gives, so a funding from a P2SH-wrapped input, whose txid its scriptSig changes, is refused.
  What leaves the device is the fee (on Sequentia the explicit fee outputs, which the signature
  commits to with every other output; on Bitcoin what the inputs the device signs carry beyond the
  outputs), what it pays an address the user approved, and what the channel's first commitments
  give the peer (a `push_msat`). For a
  withdrawal it counts against what the payment limit has left for the period, as a payment does,
  and is charged once signed: wallet coins come back to the wallet, so a bound per transaction
  would let a host spend the wallet on fees through a chain of transfers to itself. The store
  keeps the txids it charged, so a transaction signed again (a host asking once more, after a lost
  link, for a signature it never received) is charged once, across restarts too. An anchor fee
  bump spends its anchor once, so its fee is held to the limit itself. A spend that breaks the
  rule is returned unsigned: the node cannot finalize it (`withdraw` and `sendpsbt` fail with "not
  finalizeable"), sends nothing and keeps running, and the device logs why (native: its log; WASM:
  `lastReject` and the SDK's `onReject`). This covers what a channel close paid the node: the
  output a peer's commitment pays it, which the wallet holds with its channel noted and the device
  signs with that channel's payment key, and what a mutual close this device signed pays it (the
  device keeps the txids of the closes it signs).
- **Payments** (`src/payments.rs`): `pay` and `keysend` ask the device to approve each payment
  (`PREAPPROVE_INVOICE`, `PREAPPROVE_KEYSEND`) before offering an HTLC. The device approves the
  payment hash when the amount, with a routing-fee allowance (half a percent, at least 5,000
  msat), fits in what the payment limit leaves for the period. An invoice names the asset it is
  paid in (its `a` field on a Sequentia network, where an invoice without one is declined;
  bitcoin on a Bitcoin network), and the amount must fit in that asset's limit. A keysend
  request names no asset, so the amount plus the fee allowance must fit in at least one asset
  held by an open channel or one of its lanes. Approval reserves no funds. When a commitment
  on either side first lists an HTLC we offer, the device checks the payment hash for approval
  and charges the HTLC's actual amount to the channel or lane's asset. This also covers HTLCs
  trimmed as dust, which the request lists although they have no output. A commitment that
  would take the asset over its limit is refused. A payment sent without approval (`sendpay`, `sendonion` or
  `xpay` on their own) is therefore refused at the commitment: channeld stops, lightningd fails
  the HTLC back, and the channel is idle until the peer reconnects. Call `preapproveinvoice` or
  `preapprovekeysend` first.

The payment limit is an amount of each asset over a sliding period, a day by default. By default
it is one value in the reference unit, 1,000 reference units a day, held in each asset at that
asset's rate: the rate the node's fee exchange rates give it (`getfeeexchangerates`, reference
atoms per 10^8 atoms of the asset), so the limit is worth the same in every asset and privileges
none. The reference unit is the price feed's numeraire (the US dollar on the testnet), so a
thousand a day covers everyday Lightning spending and bounds what a host could have the device
approve in a day. The wallet gives the device the rates; the host never does. An asset the wallet
gives no rate for (the device cannot value it) is held to 10,000,000 of its own atoms. A limit
set for one asset, in its own atoms, comes first, and a default set in atoms replaces the
reference default for every asset. What withdrawals let leave (their fees) counts against the
limit too. Native: `SEQLN_SIGNER_PAY_LIMIT_REFERENCE` (reference atoms, or `none`),
`SEQLN_SIGNER_RATES` (`<asset>=<rate>,...`), `SEQLN_SIGNER_PAY_LIMIT` (atoms of every asset, or
`none`), `SEQLN_SIGNER_PAY_LIMITS` (`<asset>=<atoms|none>,...`), each asset `btc` or a
display-order asset id, and `SEQLN_SIGNER_PAY_PERIOD` (seconds); the signer refuses to start on a
malformed value. WASM: `setReferencePaymentLimit(referenceAtoms)`, `setAssetRate(asset, rate)`,
`setPaymentLimit(asset, atoms)`, `setPaymentPeriod(seconds)` and `paymentLimit(asset)`, or the
SDK's `paymentLimits` option (`reference`, `rates`, `default`, `assets`, `period`). option. An HTLC is charged when it is first committed, so an attempt that then fails still counts
until the period has passed. A channel the device tracked before it kept payment records takes
its first commitment as the baseline, whatever HTLCs it carries, and so does the first commitment
the device sees on each side of a channel.

Not checked: whether an HTLC paid to this side was settled. The device never sees a preimage, so
a commitment that drops an HTLC the peer offered us, without crediting it, looks to it like a
failed payment. Nor whether the host still holds a commitment that an older device signed for
broadcast at every step, for a watchtower slot that no longer exists: such a commitment was
revoked a step later, and a host that also runs the channel's peer can broadcast it for the peer
to take whole, until the channel closes.

The channel store (each channel's parameters, dust limits and reserves, revocation counters,
recorded balance, whether the peer has reached its reserve, the unrevoked commitments it validated,
the number and txid of the peer's commitment it signed last, its payment tracking, its pending swap
approvals, whether it predates validation, whether the device signed a close of it and whether it
is closed and forgotten, which anchor type it has, and the latest credit note it holds, the
approvals and charges against the payment limits, and the txids of the mutual closes the device
signed) carries no secret and is authenticated by a MAC keyed from the seed. The native signer keeps it in
`seqln-signer-channels` in its working directory (or the path in `SEQLN_SIGNER_STORE`): it
loads the file at start and rewrites it durably (temporary file, sync, rename) after every
request that changed it, before the reply leaves. If the file cannot be written it refuses the
request, and every request after it until a write succeeds, so channeld asking again for what
was refused gets no answer the store does not record. It never runs without the store: a store
it cannot read, whose MAC fails, or that a newer signer wrote stops it at start, and so does a
missing one once the device has made one (it leaves `seqln-signer-store-made` beside
`hsm_secret` when it does). A signer started without its store would take the host's word for
every channel: a host could replay a channel's old commitments, all signed by the peer, and have
it validate and sign for broadcast one it revoked long ago. A device that has never made a store
creates it, empty, at its first start. Restore a lost store from a backup; removing the marker
starts the device afresh, with every existing channel's revocations forgotten. The WASM build
hands the same blob to the wallet's `channelStore` to keep.

A channel armed from the node's own data after the store was lost has no balance and no validated
commitments: it can neither close mutually nor be closed unilaterally by the device until its
next commitment step (a payment either way, or an `update_fee`, which the opener sends when its
feerate changes). A channel that predates validation never gets that step: its peer closes it.
A channel already closing (`CLOSINGD_COMPLETE` or `AWAITING_UNILATERAL`) when the device has no
record of its closing transaction stays closing: lightningd signs that transaction again at every
start, the device refuses it, and lightningd logs the refusal and sends nothing. The channel
closes when the peer's transaction confirms, and onchaind resolves it from the chain as it does
any channel.

## Layout

| Path | What |
| --- | --- |
| `src/kernel.rs` | I/O-free crypto kernel (BIP39/32/86, HKDF, shachain, ECDH, tx sighash/sign). WASM-ready. |
| `src/wire.rs` | Big-endian hsmd wire codec for the subset. |
| `src/frame.rs` | Little-endian signer-split transport framing (`hsmd/signer_frame.h`). |
| `src/noise.rs` | BOLT-8 Noise_XK transport state machine (no sockets). |
| `src/policy.rs` | Enforce-mode commitment validation. |
| `src/taproot.rs` | The taproot-covenant channel type's leaves and trees, the credit channel's CLAIM leaf, trees and note check, and the Elements taproot signature hash and BIP340 signing (tested against `common/test/tcov_vectors.h` and `common/test/credit_vectors.h`). |
| `src/sym.rs` | The symmetric channel type's leaves, trees, update message and settlement check, and the settle clock's (tested against `common/test/sym_vectors.h` and `sym_m_vectors.h`). |
| `src/payments.rs` | Payment approval, the per-asset payment limits and their accounting, BOLT 11 decoding. |
| `src/dispatch.rs` | Request -> reply dispatch; channel-state tracking for the policy. |
| `src/hsm_secret.rs` | On-disk mnemonic `hsm_secret` parsing. |
| `src/bin/seqln-signer.rs` | The device signer binary (fd / `--listen` / `--connect` modes, `--genkey`). |
| `src/bin/conformance.rs` | Byte-exact conformance harness vs the libhsmd oracle. |
| `src/bin/shadow.rs` | Live shadow comparator + corpus capture. |
| `src/bin/ecdh_latency.rs` | ECDH hot-path latency probe (in-process vs transport round-trip). |
| `src/bin/emit_elements_vector.rs` | Emits an Elements v2 PSET `sign_withdrawal` vector for the conformance harness's `SEQLN_WITHDRAWAL_VECTOR` mode. |
| `tests/tamper.rs` | Enforce-mode theft-rejection test (skips without a captured corpus). |
| `tests/chstore.rs` | Channel-store persistence contract (`export_channels`/`import_channels` round-trip, MAC refusal, merge semantics). The store carries each channel's opener, upfront shutdown scripts (and the local one's wallet index), dust limits and reserves, revocation counters, recorded balance, unrevoked validated commitments, the peer's commitment signed last, pending swap approvals and the closed mark, and imports an older store without them. |
| `tests/native_store.rs` | The native binary keeps its store across a restart: a new process refuses a revoked commitment and a close below the recorded balance, which a signer with an empty store signs (the commitment once it has validated it itself). It refuses to start with its store missing, failing its MAC or written by a newer signer, and starts again once the store is back. With the store unwritable it refuses every request, a re-sent revocation included, until a write succeeds. |
| `wasm/` | `wasm-bindgen` build of the same library for browsers/Node, plus SDK, relay, tests, demo page. |
| `wasm/test/version_floor.mjs` | The WASM build refuses an INIT below version 6, first or later, and returns no secret with a commitment point. |
| `wasm/test/enforce.mjs` | WASM enforce-mode proof: corpus replay byte-exact, tampered commitment refused. |
| `wasm/test/ws_device.mjs` | The browser-shaped device path over a real WebSocket, driven by the wallet SDK. |
| `wasm/test/device_serve.mjs` | The WASM build as a drop-in for `seqln-signer --connect` (same files and environment), so the node's keyless tests run on it with `SEQLN_DEVICE=wasm`. |
| `wasm/test/reconnect_stress.sh` | Isolated regtest harness: N device disconnect/reconnect cycles and a relay restart without wedging the hosted node. |

## Build and test

Standalone crate (kept out of the seqln root workspace):

```bash
cd contrib/seqln-signer
cargo build --release           # target/release/seqln-signer, conformance, shadow, ecdh_latency
cargo test                      # unit tests + tamper.rs (skips if no captured corpus present)
```

Conformance against the reference signer (build the node first so
`lightningd/lightning_signerd` exists; see the top-level README):

```bash
./target/release/conformance /path/to/seqln/lightningd/lightning_signerd \
                             ./target/release/seqln-signer
```

## Running the split

Local (signer on the same machine, trusted socketpair; useful to validate the seam):

```bash
SEQLN_SIGNERD=/path/to/seqln-signer \
lightningd --network=sequentia-testnet \
  --subdaemon=hsmd:/path/to/seqln/lightningd/lightning_hsmd_proxy ...
```

Remote device (keys on the device, node on the host). Generate and pin transport static keys
out-of-band first (`seqln-signer --genkey` prints a keypair):

- Device listens, host connects out:
  device `seqln-signer --listen <host:port>` with `SEQLN_SIGNER_PRIVKEY[_FILE]` +
  `SEQLN_HOST_PEER_PUBKEY`; host proxy with `SEQLN_SIGNER_ADDR=<host:port>` +
  `SEQLN_HOST_PRIVKEY[_FILE]` + `SEQLN_SIGNER_PEER_PUBKEY`.
- Device connects out (browser topology; also `seqln-signer --connect` for native testing):
  host proxy with `SEQLN_SIGNER_LISTEN=<bind:port>` (reconnect-tolerant), same key pinning.

Other environment knobs: `SEQLN_SIGNER_POLICY=enforce|permissive` (default enforce), the payment
limits `SEQLN_SIGNER_PAY_LIMIT_REFERENCE`, `SEQLN_SIGNER_RATES`, `SEQLN_SIGNER_PAY_LIMIT`,
`SEQLN_SIGNER_PAY_LIMITS` and `SEQLN_SIGNER_PAY_PERIOD` (see
"Scope"), `SEQLN_SIGNER_CLOSE_TO` (hex scriptPubKeys of the operator's own wallet, comma-separated,
that a cooperative close may pay this side's balance to, and a spend of the node's wallet may pay:
the native form of `approveCloseDestination`),
`SEQLN_SIGNER_TRACE` (per-request trace logging), `SEQLN_SIGNER_STORE` (the channel store's path,
default `seqln-signer-channels` in the working directory), `SEQLN_SIGNER_CONNECT` (the env form of
`--connect`), and `SEQLN_SIGNER_NETWORK=bitcoin|elements`, which selects the sighash family when one
binary serves both a Bitcoin and a Sequentia node (unset: sniffed from the request's witness UTXO,
defaulting to Elements; `src/wire.rs`). On the proxy side: `SEQLN_SIGNER_HS_TIMEOUT_MS` (Noise
handshake timeout, `hsmd/signer_noise.c`) and
`SEQLN_SIGNER_TCP_{USER_TIMEOUT_MS,KEEPIDLE_S,KEEPINTVL_S,KEEPCNT}` (TCP
keepalive; `hsmd/hsmd_proxy.c`). `SEQLN_HSM_SECRET` is read only by the conformance harness.

In LISTEN mode, `SEQLN_SIGNER_OP_TIMEOUT_MS` sets the timeout for each request and each
priming replay. The default is 120000 ms. The proxy raises positive values below 5000 ms
to 5000 ms and falls back to the default for invalid values. After a live request times out,
the proxy drops the device and doubles the timeout for that request on reconnect, up to
120000 ms. Longer configured timeouts stay unchanged. A reply resets the timeout. Keep the
default for WASM devices whose first commitment can take more than 10 seconds.

## Browser / WASM

`wasm/` wraps the same library with `wasm-bindgen`: `Signer` (feed one framed request, get the
reply, byte-identical to native) and `NoiseSession` (the Noise_XK initiator; the page injects
entropy from `crypto.getRandomValues`). Because a browser cannot open TCP,
`wasm/relay/seqln-ws-relay.mjs` is a dumb, keyless WebSocket-to-TCP byte pipe in front of the
proxy's listen socket; Noise runs end-to-end browser-to-proxy, so the relay never sees plaintext
and holds no key. `wasm/sdk/seqln-signer-sdk.js` is the wallet-facing class (mnemonic in, live
non-custodial signer out; no npm dependencies), and `wasm/web/` is a minimal demo page.

```bash
cd contrib/seqln-signer/wasm
./build.sh nodejs pkg        # for the node test scripts
./build.sh web web/pkg       # for the SDK / demo page, and the package a wallet vendors
node test/conformance.mjs <corpus.bin> <hsm_secret> <oracle_replies.bin>
node test/device_link.mjs <host:port> <hsm_secret> <host_pub_hex> <device_priv_hex> [--enforce]
```

`build.sh` builds the same bytes from the same commit on any machine, so whoever serves the WASM
signer can show it is this source: rustc comes from `wasm/rust-toolchain.toml` (rustup installs
it), wasm-bindgen from `wasm/Cargo.lock`, and there is no wasm-opt pass. rustc names each crate's
symbols with a hash of its absolute path, so the script copies the crate's files to one fixed
directory (`/tmp/seqln-signer-wasm-build`) and builds there, with every other machine path
remapped out; it prints the package's sha256. secp256k1's C code is compiled by the machine's
clang, so a different clang major version changes those functions. A package built some other
way can still be compared section by section: the code and data sections are the compiler's
output, and the `name` section differs with the build path alone.

## Status

Testnet software, like everything Sequentia. The split, the Noise transport, enforce-mode theft
rejection, and browser-driven signing have all been exercised end-to-end against a hosted SeqLN
node, but the code is young: treat it as a working proof of the architecture, not a hardened
production signer (see the deferred validations under "Scope").
