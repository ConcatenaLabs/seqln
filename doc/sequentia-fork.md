# SeqLN: Sequentia changes vs upstream Core Lightning

This document lists precisely what the SeqLN fork changes relative to upstream Core Lightning
(base: CLN v26.06.2), at file/subsystem level, and the known hazards. The front door is the
top-level [README.md](../README.md); the design spec is
[seqln-design/seqln-core-lightning-fork-spec.md](seqln-design/seqln-core-lightning-fork-spec.md),
alongside the rest of this fork's design documents in
[seqln-design/](seqln-design/README.md).

Branches: `sequentia-stable` is the only maintained branch (deployed; all of the below; PRs
target it). `sequentia` is an older, diverged line kept for history; do not build from it.
Everything here is testnet software.

## 1. Networks (`bitcoin/chainparams.c`, `bitcoin/chainparams.h`)

Three Elements-family network entries are added, plus four fields on `struct chainparams`:
`has_anchor_header`, which gates every Sequentia-specific code path;
`pos_finality_height`, the first block height where `CBlockHeader` serializes `proof.pos_witness`
after `proof.solution` (`265500` on `sequentia-testnet`, `0` elsewhere);
`has_tapscript_introspection`, which marks a chain whose tapscript has Elements' introspection
opcodes as one this fork's covenant channel types are offered on, and gates the
taproot-covenant channel type (section 5b); and
`coinbase_maturity`, the block depth a coinbase output must reach before spending (`1000` on
`sequentia-testnet` and `sequentia`, holding wall-clock maturity equal to Bitcoin at 60-second
blocks; `100` on `sequentia-regtest`, Bitcoin, and Liquid), read by `utxo_is_immature()`
(`common/utxo.c`). Covenant channel types key on `has_tapscript_introspection` and never on
`is_elements`, which the Liquid entries share; they leave the flag unset, since this fork does
not develop against Liquid:

| network_name | onchain HRP | lightning HRP | bip70 (chain) | is_elements | has_anchor_header | pos_finality_height | has_tapscript_introspection | coinbase_maturity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sequentia-testnet` (live) | `tb` | `tsqt` | `test` | yes | yes | `265500` | yes | `1000` |
| `sequentia-regtest` (local tests) | `bcrt` | `sqrt` | `sequentia-regtest` | yes | yes | `0` | yes | `100` |
| `sequentia` (placeholder) | `bc` | `sqt` | `sequentia` | yes | yes | `0` | yes | `1000` |

- The on-chain HRP is shared with Bitcoin (`tb`/`bc`) by design: Sequentia is transparent by
  default and its unblinded addresses are byte-identical to Bitcoin's bech32 format, so a
  dual-chain wallet uses one `tb1` address on both chains. The Lightning HRP is the one distinct
  wire identifier; invoices read `lntsqt...` on testnet.
- `bip70_name` must equal the node's `getblockchaininfo.chain`, which the live testnet reports as
  `test`. The collision with Bitcoin testnet3's bip70 name is benign: network selection is by the
  unique `network_name` and the wire protocol disambiguates by `chain_hash`.
- `genesis_blockhash` (stored in internal, reversed-display byte order) is the live testnet
  genesis of the 2026-07-05 re-genesis, display
  `ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e`.
- `fee_asset_tag` is `0x01` (explicit prefix) + the policy-asset id in internal byte order,
  matching CLN's L-BTC convention. The testnet policy asset (the Sequence token, tSEQ; display id
  from the node's `dumpassetlabels` entry for "bitcoin") is
  `c8eccacf0953e1931cd31e434d8319101cc36e6c38b0e2104d8687552fae3e40`. Display order here breaks
  wallet detection: `wally_tx_output_get_amount()` returns assets in internal order and
  `amount_asset_is_main()` does a straight memcmp.
- `sequentia-regtest` is the local custom chain the pytest harness starts (section 10): a
  `sequentiad -chain=sequentia-regtest` node anchored to a Bitcoin Core regtest parent, sharing
  the parent's `bcrt` prefix as the testnet shares `tb`. A custom chain's genesis and policy asset
  follow from its arguments, so the entry carries the values the harness's arguments produce, and
  the harness refuses to start a node that reports different ones.
- The `sequentia` mainnet entry is an explicit placeholder (all-zero genesis, NULL
  `fee_asset_tag`); there is no Sequentia mainnet. It must be filled before any use.
- `cli` is `sequentia-cli` with `cli_args` `-chain=test`: the `bcli` backend drives a Sequentia
  Core node (`sequentiad`) through its CLI, exactly like the Liquid entries drive Elements. Pass
  `--bitcoin-cli=/path/to/sequentia-cli` when it is not on PATH (Fulmen stages it under the name
  `elements-cli` for historical reasons and passes the explicit path). `rpc_port` is the node's
  own RPC port: 18776 on chain `test`, 7332 on `sequentia` (18332 is the port the node uses to
  reach its Bitcoin parent). `bcli` never reads `rpc_port`, so with `--bitcoin-datadir` the CLI
  finds the right port and cookie on its own.

## 2. Anchored block header (`bitcoin/block.c`, `bitcoin/block.h`)

Sequentia inserts a Bitcoin anchor into every block header. The full serialization is:

```
version(4) prev(32) merkle(32) time(4) block_height(4)
anchor_height(4) anchor_hash(32)            <- Sequentia anchor
CProof(challenge + solution)                <- signed blocks, no bits/nonce
pos_witness(CompactSize(0|114) + bytes)     <- from pos_finality_height onward, not hashed
```

The block hash is double-SHA256 over `version .. challenge` (anchor fields included, proof
solution and `pos_witness` excluded, as CLN already handles the Elements legacy proof), reversed
for display.
`bitcoin_block_from_hex()` parses `anchor_height` (le32) + `anchor_hash` between `block_height`
and the proof, gated on `chainparams->has_anchor_header`, retains `anchor_height` in
`struct bitcoin_block_hdr` for the burial gate (section 3), and consumes `pos_witness`
(canonical CompactSize `0` for round 0 or `114` for later rounds) after `proof.solution` when
`chainparams->pos_finality_height` is non-zero and `block_height >= pos_finality_height`.
Verified byte-for-byte against live pre- and post-finality testnet blocks by
`bitcoin/test/run-sequentia_block_from_hex.c`, `tests/sequentia/verify_block_parse.py`,
`tests/sequentia/validate_live_blocks.py`, and end-to-end through the real `lightningd` + `bcli`
path.

## 3. Anchor-aware safety layer

The confirmation policy applies to chains with `has_anchor_header`:

- **Certified-frontier confirmations** (`plugins/bcli.c`, `getchaininfo` and
  `getrawblockbyheight`): the frontier bounds `blockcount`. The raw `headercount` lets
  CLN wait on restart when the wallet is ahead of the frontier but within the headers.
  For a header with explicit finality, `posfinal` and `chain_operational` must be true,
  `unresolvedconflict` must be false, the block's `anchorstatus` must be `standing`,
  and its `anchordepth` must be an integer of at least 1.
  A block read checks that verdict directly, including during rescans. Earlier heights use
  `poscertified` and can inherit a descendant's certificate. The walk covers the tip and
  up to 144 predecessors. If none qualifies, only a scan of entirely legacy headers can
  report the raw tip with a warning. An explicit or unreadable header in such a scan
  holds the frontier at zero. During an all-legacy stall, reads of legacy blocks reuse
  the fallback height while the tip hash matches. If the frontier retreats, CLN stops
  advancing until finality recovers. Only a later block with a different parent
  triggers reorganisation handling.
- **`minimum_depth` = 1 and wall-clock timelocks** (`lightningd/options.c`): funding
  requires one confirmation in this chain view. Timelocks are sized in wall-clock
  at Sequentia's 60-second block spacing (the consensus minimum since the testnet's 93,800 fork),
  each at least its Bitcoin-mainnet wall-clock equivalent: `locktime_blocks` (to_self_delay) 1440
  (~1 day), `cltv_expiry_delta` 270 (~4.3h), `cltv_final` 180 (~2.9h), `max_htlc_cltv` 20160
  (~2 weeks). These are defaults; operators and per-open flags can still override. `pay`,
  `keysend`, `crossassetpay` and askrene's `getroutes` default `maxdelay`, the longest a payer
  lets its payment be locked, to the same 20160 (`chainparams_max_htlc_cltv()`; `getroutes`
  also takes it as its limit), so a payer accepts an invoice
  with a final lock time of several thousand blocks, such as an Arca receive invoice's; a
  Bitcoin payer keeps BOLT #4's 2016.
- **The sweep of a node's own delayed output** (`lightningd/onchain_control.c`
  `handle_onchaind_spend_to_us()`): onchaind prices it toward a deadline at most 300 blocks ahead,
  set when the output first appears. A `to_self_delay` of 1440 puts that deadline long before the
  output can be spent, so the sweep would bid the feerate for the next block from its first
  attempt. When the deadline falls within 12 blocks of the block the output can first be mined in,
  the window is measured from that block instead: the first attempt, once the delay has run, is at
  the floor, and the feerate rises from there as the deadline nears. Bitcoin's default delay of
  144 blocks leaves the deadline where it was.
- **Two-stage SCID / anchor-burial announcement gate** (`lightningd/chaintopology.c`
  `topo_anchor_buried()`, `lightningd/channel_gossip.c` `has_announce_depth()`): a certified block
  can still fall to tail truncation until its Bitcoin anchor is buried, and a
  `channel_announcement` short-channel-id (height:txindex:output) must never be invalidated. So a
  channel is *usable* at certified depth 1 but *announced* only once the funding block's anchor is
  buried by `SEQUENTIA_ANCHOR_BURY_DEPTH` (2) Bitcoin-anchor blocks. The funding anchor is
  re-derived from the in-memory chain (no backend-protocol change, no DB migration) with a bounded
  walk that exploits the monotonicity of `anchor_height`.
- **`rescan` defaults to `-1`** (`lightningd/options.c`): upstream pins the in-memory chain root
  only `rescan` blocks below the tip and calls `fatal()` when a reorg walks past it. A Bitcoin
  reorg unwinds roughly ten Sequentia blocks per Bitcoin block, so on Sequentia networks the
  default is `-1`, which `chaintopology.c` reads as an absolute start height of 1: the root sits
  just above genesis and no anchor-driven reorg can reach it. The cost is a full rescan on every
  restart; `--rescan` overrides.
- `lightningd/watch.c`: output-spend logging tolerates non-policy assets.

## 4. Fees: open fee market, no on-chain estimation

Sequentia has an open fee market (fees payable in any asset the block producers accept, no
privileged fee asset), so a node returns no `estimatesmartfee`-style feerate:

- `plugins/bcli.c`: Sequentia networks use bcli's existing fixed-feerate path (as regtest does),
  because without any estimate `unknown_feerates()` rejects every channel open. Operators can
  still `--force-feerates`. Fee-rate units are always the chosen fee asset's own units per vByte.
- `plugins/bcli.c` `getfeeexchangerates`: a thin passthrough of the Sequentia node's
  `getfeeexchangerates` RPC, exposing the producer's any-asset fee whitelist (for each accepted
  asset a rate R: one atom of it is worth R / `EXCHANGE_RATE_SCALE` (1e8) reference atoms). A
  plain `bitcoind` backend yields an empty whitelist rather than an error.
- `lightningd/bitcoind.c`, `lightningd/chaintopology.{c,h}`, `common/amount.{c,h}`: plumb and
  cache those exchange rates (`EXCHANGE_RATE_SCALE`, per-asset rate lookup), read once before any
  channel starts and refreshed on the feerate poll. Only an elements chain asks for them: on
  Bitcoin a backend plugin need not register `getfeeexchangerates`, as upstream's does not. The policy asset, the Sequence token, is one
  asset among equals: `bcli` resolves the node's labels (its "bitcoin" among them) to hex ids, so
  it arrives at the rate its node gives it, and a node that does not list it does not accept it
  for fees. On Liquid the policy asset stays at par.
- `wallet/reservation.c` `asset_tx_fee()`: the on-chain fee of a wallet transaction is converted
  from the reference fee into atoms of the funding asset preserving fee *value*:
  `asset_fee_atoms = ceil(reference_fee_atoms * 1e8 / rate)`, the Sequence token included.
- `common/amount.c` `amount_tx_fee()`: on a Sequentia network every fee is rounded up rather than
  down, so a positive feerate never yields a fee of 0 atoms (which consensus refuses) and a fee is
  always worth at least its feerate times the weight. An atom of a valuable asset can be worth
  thousands of reference atoms, so the relay floor can be 1 atom per kw. Both sides of a channel
  size its commitment and HTLC transactions with this, and onchaind also matches HTLC signatures
  made by a build that rounded down.
- Channel transactions pay their fee in the channel asset, so every feerate a channel uses is
  stated in that asset's atoms per kw, converted the same way (`feerate_in_asset()`,
  `channel_asset_feerate()`): the commitment feerate the opener proposes at open and in
  `update_fee`, the limits each side judges the other's feerate by, the mutual-close feerates and
  the onchaind sweep fees. HTLC transactions take the commitment feerate, so they follow. A rate
  change moves an open channel's feerates as a new estimate would. No peer-wire change:
  `update_fee` carries a number in the channel asset's atoms, and each side values it at its own
  rate:
  - the opener proposes at least one and a half times its relay floor
    (`commitment_feerate_floor()`), so a peer that values the asset up to a third lower still
    sees the feerate clear its own floor;
  - the receiver's limits are its relay floor and `feerate_max()` (ten times its highest
    estimate), each converted at its own rate (`peer_commitment_feerate_min()`; `openingd_init`
    carries the node's rates for an open). An `update_fee` outside them is refused with a warning,
    and lightningd refreshes its rates at once: each node takes rates from its own feed, so the
    receiver may be judging by a rate older than the opener's. It keeps refusing (and
    disconnecting) while its rate for the channel asset is unchanged, and fails the channel,
    saying why, only when a refusal persists after that rate has changed, or for more than five
    minutes, longer than a lagging feed takes to catch up (`channel_update_fee_refused()`);
  - a fundee with no rate for the channel asset refuses a channel in it, and in an open channel
    holds the opener to the last limits its rate gave, or, with none since it started, to the
    current feerate; with no rate to judge by, it never fails the channel over a feerate.
- The cap on HTLCs trimmed to dust in flight (`--max-dust-htlc-exposure-msat`) is a reference
  amount like the fee settings, so lightningd values it at the node's rate for the channel asset
  (`channel_dust_cap()` in `lightningd/channel_control.c`) and channeld receives it at start and
  with every feerate update (`channeld_feerates`). When a repriced asset would still take the
  HTLCs in flight over the cap at the new feerate, the opener does not send the `update_fee` with
  that commitment but commits what is pending, as BOLT 2 allows, and sends it with a later one
  once the dust has cleared, instead of disconnecting at every reestablish
  (`channeld/channeld.c` `send_commit()`). Bitcoin channels keep upstream's behaviour.
- A channel's dust limit and the node's minimum channel capacity (`--min-capacity-sat`) are
  reference amounts too: a count of atoms would be dust in a cheap asset and a large sum in a dear
  one. openingd sets the channel's `dust_limit_satoshis` at what the reference dust limit (546) is
  worth in the channel asset at the node's rate, rounded up as the node rounds its own relay dust
  threshold, and judges the capacity the same way (`value_limits_in_asset()` in
  `openingd/openingd.c`; lightningd stores the dust limit openingd negotiated). HTLCs are therefore
  trimmed at the same value in every asset, and the channel reserve, 1% of the funding and at least
  the dust limit, is worth the same in every asset too. Both are fixed at funding, as BOLT 2 fixes
  the dust limit: a later change of rate leaves an open channel's dust limit and reserve where they
  were, and a node without a rate for the asset opens no channel in it. A fundee whose dust limit is
  above the reserve the opener asks of it (BOLT 2 forbids that) lowers it to that reserve when the
  reserve is worth at least four fifths of it, the margin by which the reference dust limit stands
  above the node's relay dust threshold for a channel output, and refuses the channel otherwise.
- `hsmd_setup_channel` carries the channel's dust limits and reserves to a validating signer in a
  TLV stream (`hsmd/hsmd_wire.csv`; a signer that predates it ignores it, and a node that predates
  it sends none). The device signer holds a mutual close's dust and the peer's reserve to them
  (`contrib/seqln-signer/README.md`).

## 5. Asset-aware channels

A channel is denominated in exactly one asset (`channel_asset`, a 33-byte version+tag id; the
policy asset by default). File-level map of the threading:

- `common/amount.{c,h}`: `amount_asset_is(amount, asset_id)`, the asset-aware primitive;
  `amount_asset_is_main()` is now defined in terms of it.
- `bitcoin/tx.{c,h}`, `bitcoin/psbt.{c,h}`, `bitcoin/tx_parts.c`: a per-tx `output_asset`
  (`bitcoin_tx_set_output_asset()`, `wally_tx_output_asset()`), issued-asset PSBT outputs and
  witness-UTXOs (`psbt_insert_output_asset()`, `psbt_input_set_wit_utxo_asset()`), and relaxed
  policy-asset assertions on the paths asset channels traverse.
- `wire/peer_wire.csv`: `open_channel_tlvs.asset_id` (TLV type 3, SeqLN-local until standardized)
  carries the channel asset in the v1 open.
- `openingd/openingd.c` + `openingd/openingd_wire.csv`, `lightningd/opening_control.c`,
  `lightningd/opening_common.h`: single-funder open in an issued asset (funder and fundee sides).
- `common/initial_channel.{c,h}`, `common/initial_commit_tx.{c,h}`, `channeld/commit_tx.{c,h}`,
  `common/htlc_tx.{c,h}`, `channeld/full_channel.c`, `channeld/channeld.c` +
  `channeld/channeld_wire.csv`: commitment transactions and HTLC transactions denominated in the
  channel asset.
- `common/close_tx.{c,h}`, `closingd/closingd.c` + `closingd/closingd_wire.csv`,
  `lightningd/closing_control.c`: the mutual-close transaction in the channel asset (both outputs
  and the fee), and the closing fee read from the outputs in that asset.
- `lightningd/channel.{c,h}`, `lightningd/channel_control.c`, `lightningd/peer_control.c`,
  `wallet/wallet.{c,h}`, `wallet/migrations.c`: `channel_asset` on the channel state, persisted
  across restarts (DB migration), surfaced in `listpeerchannels` as `channel_asset` (32-byte
  display hex) for every channel, the policy asset's included, as `listfunds` names each
  channel's and output's `asset`: no asset is the one a missing value stands for.
- `wallet/wallet.c`, `wallet/reservation.c`, `wallet/walletrpc.c`: the on-chain wallet records
  UTXOs of any issued asset (the output a peer's commitment pays this node, which onchaind hands
  to the wallet, in the channel's asset), selects coins per-asset, funds single-asset
  transactions (change and fee in the funding asset, fee sized per section 4), and `listfunds`
  shows `asset` on every Sequentia UTXO, including policy-asset UTXOs (amounts are that
  asset's atoms). Only Sequentia selects coins per asset. A Bitcoin node selects from all
  its UTXOs, as upstream does.
- `fundpsbt`, `utxopsbt`, `addpsbtoutput`, `txprepare` and `withdraw` (`wallet/reservation.c`,
  `plugins/txprepare.c`) take the `asset` being moved (32-byte display-hex id) and pay the fee in
  it, at the node's rate for it. Without it they move the asset of their inputs: `utxopsbt`
  the one asset its `utxos` hold (coins of two assets are refused), `fundpsbt` and the commands
  built on it the policy asset. `migrate_fill_close_output_asset` (`wallet/db.c`) gives a close
  output recorded without an asset its channel's.
- `plugins/spender/fundchannel.c`, `plugins/spender/multifundchannel.{c,h}`: the `asset` parameter
  (32-byte display-hex id); all channels in one funding tx must share one asset.
- `onchaind/onchaind.c` + `onchaind/onchaind_wire.csv`, `lightningd/onchain_control.c`:
  force-close resolution uses the channel asset. Sequentia channels use `static_remotekey`
  without anchors (`lightningd/options.c`). Anchor CPFP (`lightningd/anchorspend.c`) and
  fee-bumping of zero-fee HTLC transactions apply only on Bitcoin.

## 5b. Taproot-covenant channels (`option_seq_taproot_covenant`)

A channel type for chains whose tapscript has Elements' introspection opcodes
(`has_tapscript_introspection`, section 1). Its commitments spend the same 2-of-2 P2WSH funding
output as every other type, so opening and funding are unchanged, and pay taproot outputs. Each
HTLC output claims itself: the leaf that lets its holder take it requires the claim's output at
the same index to carry the HTLC's whole value, in the channel's asset, to the holder's own
delayed output. The holder needs no signature from the peer for that, so `commitment_signed`
carries no HTLC signatures, there are no second-stage HTLC transactions, and every claim
attaches its fee from another input when it is made, in any asset the node accepts for fees.

**Enabling it.** Start both peers with `--taproot-covenant-channels` (lightningd-config(5)). The
node then offers feature bit 172/173 and prefers the channel type `[12, 172]`
(`option_static_remotekey` with this type) whenever its peer offers it too; `fundchannel
channel_type=[12,172]` asks for it explicitly, and a peer that does not offer it gets an
ordinary channel. `listpeerchannels` names it `seq_taproot_covenant/even`. The option offers
nothing on a chain without the flag (the Liquid entries included) and nothing when the signer cannot sign the
type's spends: lightningd withdraws the feature unless hsmd lists the four messages below among
its capabilities.

**Scripts** (`common/tcov_scripts.{c,h}`, `bitcoin/tapscript.{c,h}`). On the commitment held by
one side ("self", the peer "other"), every taproot output has self's revocation key as its
internal key and two leaves, and every key in a leaf is in the script, x-only:

| Output | Leaf 0 | Leaf 1 |
| --- | --- | --- |
| `to_local`, and D | DELAY: `<self delayed key> CHECKSIGVERIFY <to_self_delay> CSV` | REVOKE: `<per-commitment point> <G> ROT ECMULSCALARVERIFY KEEP(S)` |
| HTLC self offered | TIMEOUT: `<self htlc key> CHECKSIGVERIFY <cltv_expiry> CLTV DROP COV(A,X,D)` | SUCCESS: `SIZE 32 EQUALVERIFY HASH160 <RIPEMD160(payment_hash)> EQUALVERIFY <other htlc key> CHECKSIG` |
| HTLC self received | SUCCESS: the same hash lock, then `<self htlc key> CHECKSIGVERIFY COV(A,X,D)` | TIMEOUT: `<other htlc key> CHECKSIGVERIFY <cltv_expiry> CLTV` |

- `to_remote` is the P2WPKH of other's payment basepoint, as under `option_static_remotekey`.
- `COV(A,X,D)`: the output at this input's index carries the explicit asset A (the channel's), an
  explicit value of at least X (the HTLC output's own value) and pays the witness v1 program D,
  the `to_local` of the same commitment. The output a claim creates is therefore spendable
  only as `to_local` is: by self after the delay, or by other once self has revoked the
  commitment.
- `KEEP(S)`: the output at this input's index carries this input's explicit asset, at least its
  explicit value, and pays S, other's `to_remote` script. REVOKE needs no signature, only the
  per-commitment secret that other learns when self revokes the commitment, so anyone holding
  that secret can return a revoked `to_local`, and every D of that commitment, whole to other.
- Leaves use the Elements leaf version 0xc4 and the `TapLeaf/elements`, `TapBranch/elements` and
  `TapTweak/elements` tags; signatures use the Elements taproot signature hash, which commits to
  the chain's genesis hash and to every input's asset and value (section 9).
- Locks are block heights and block counts, as BOLT 2 and 4 give them. Fees, trimming and output
  order are those of an `option_static_remotekey` channel without anchors: a P2TR output weighs
  what a P2WSH one does, so both sides compute the same commitment fee.

**A force-close on the chain.** The commitment has the funding output as its one input and pays,
in the channel's asset, a taproot `to_local`, a P2WPKH `to_remote`, one taproot output per HTLC
above the dust limit, and the explicit fee output. onchaind (`onchaind/onchaind.c`) resolves each
output by asking lightningd for a spend (`onchaind_spend_tcov`), and lightningd
(`lightningd/onchain_control.c`) builds it, has hsmd sign it, and rebuilds it at each block at the
feerate its deadline needs, replacing the one in the mempool when the new fee is higher:

- An HTLC the closing side offered, once its CLTV has passed, and one it received, once it has
  the preimage: a claim whose input 0 is the HTLC output, spent by its covenant leaf (witness:
  the preimage for a success, the signature, the leaf, the control block), whose output 0 is D
  with the HTLC's whole value, and whose fee comes from the node's wallet coins: in the
  channel's asset if the node accepts it for fees and holds enough of it, otherwise in the
  accepted asset whose coins are worth most to it, with change back to the wallet. With one fee
  coin such a claim is about 380 vB. After the closing side's delay it sweeps D to its wallet
  with the DELAY leaf.
- `to_local`: swept to the wallet by the DELAY leaf after the delay.
- The other side takes an HTLC on that commitment with the SUCCESS leaf of one the closer
  offered (with the preimage) or the TIMEOUT leaf of one the closer received (after its CLTV),
  paying its own wallet; that claim takes its fee from the output when the node accepts the
  channel's asset for fees, and from a wallet coin otherwise.
- A revoked commitment: the victim's onchaind spends its `to_local` and HTLC outputs, and any
  D the cheater's claims create, by the key path, signed with the revocation key. When a tower got there first
  with REVOKE, onchaind adds the output it paid the victim to the wallet.
- No coin in an accepted asset covers a claim's fee: lightningd logs it and tries again.
- The output a spend is for is spent on chain, by that spend or another: lightningd stops
  rebuilding it and releases its fee coins. onchaind hears of a spend after lightningd does, so a
  node back from being away can be asked to spend an output the peer already took, in the
  commitment's own block, say. lightningd remembers the outputs it saw spent with no spend of its
  own under way and builds no spend of one, so a spend that can never be mined holds no fee coin.
- A witness may end in a BIP341 annex (an item starting 0x50 after at least one other). The
  chain accepts it and relay policy does not, so only a block producer mines one. A spender signs
  over its annex, and anybody can append one to a witness that holds no signature over the spend
  (a credit claim, a REVOKE, a symmetric update or settle). onchaind reads every taproot witness
  past it (`tap_witness_items()` in `bitcoin/tapscript.h`): the preimage of the peer's SUCCESS
  claim, and its own spends, which it still recognises with an annex appended.

**Signers.** hsmd signs the spends with four messages (`hsmd/hsmd_wire.csv`):
`hsmd_sign_tcov_delayed_to_us` (DELAY), `hsmd_sign_tcov_local_htlc` (a covenant leaf),
`hsmd_sign_tcov_remote_htlc_to_us` (the other side's HTLC leaf) and `hsmd_sign_tcov_penalty`
(the key path), each answered by `hsmd_sign_tcov_reply` with a BIP340 signature. lightningd sends
the whole transaction and every input's previous output, since the signature commits to all of
them, and signs the fee coins with `hsmd_sign_htlc_tx_mingle`. The device signer
(`contrib/seqln-signer`) computes the same signature hash itself, validates the type's
commitments against these trees before signing them, and, in enforce mode, signs a spend only
when every output pays one of its own scripts, or, for a covenant leaf, D at the input's index,
with the fee within its payment limit; it signs a claim's fee coins once it has approved the
claim.

**Watchtower** (section 7b). At each revocation channeld stores, instead of a signed justice
transaction, a template of kind `WT_TMPL_TCOV_REVOKE` (`common/presign_templates.h`): the
REVOKE leaf's witness (the revoked secret, the leaf, its control block) and the output S it
pays. It needs no signature, so the device signs nothing for the tower on this type. `speculad`
finds the revoked commitment's `to_local` and every D (the same script) with `scantxoutset`
once the commitment confirms, and spends each to S with its fee input, as it does for the other
templates.

Files: `bitcoin/chainparams.{c,h}`, `bitcoin/tapscript.{c,h}`, `common/tcov_scripts.{c,h}`,
`common/tcov_commit_tx.{c,h}`, `common/features.{c,h}`, `common/channel_type.{c,h}`,
`common/initial_channel.c`, `channeld/tcov_channel.{c,h}`, `channeld/full_channel.c`,
`channeld/channeld.c`, `hsmd/hsmd_wire.csv`, `hsmd/libhsmd.c`, `lightningd/options.c`,
`lightningd/hsm_control.c`, `lightningd/channel.c`, `lightningd/onchain_control.c`,
`lightningd/onchain_presign.c`, `onchaind/onchaind.c`, `onchaind/onchaind_wire.csv`,
`speculad/speculad.c`. Tests: `common/test/run-tcov_scripts.c` (the trees, control blocks,
signature hashes and signatures against vectors from the Sequentia node's test framework) and
`tests/sequentia/test_taproot_covenant.py` (section 10).

## 5c. Point-locked HTLCs (`option_seq_point_locks`)

On a taproot-covenant channel (section 5b) an HTLC can be locked to a point L rather than to a
hash: its SUCCESS leaf opens with the 32-byte scalar t where t*G equals L, checked by
`OP_ECMULSCALARVERIFY`, where a hash-locked one takes a preimage. Nothing else about the
channel changes: commitments are signed as before and there are no adaptor signatures. A
payment locked this way is decorrelated: every hop sees a different point, unrelated to the
payee's invoice. Point locks are for payments that never leave Sequentia. A payment between
SeqLN and Bitcoin Lightning, and a cross-chain swap, stay hash-locked end to end under one
hash, because no hop can derive a point from a hash a Bitcoin payee chose.

**Enabling it.** Start the node with `--point-locks` beside `--taproot-covenant-channels`
(lightningd-config(5)). It then offers feature bit 174/175 in `init`, its node announcement
and its invoices, and every invoice carries, in the field `t`, the payment point T = p*G of
its preimage p (`decode` shows it as `payment_point`). lightningd withdraws the feature when
`hsmd` does not list `hsmd_tcov_htlc_locks`: the device signer (`contrib/seqln-signer`) does
not, so a keyless node takes no point locks and its payments stay hash-locked.

**The leaves** (`common/tcov_scripts.h`). The hash lock of the SUCCESS leaf,
`SIZE 32 EQUALVERIFY HASH160 <RIPEMD160(payment_hash)> EQUALVERIFY` (27 bytes), becomes the
point lock `<L> <G> ROT ECMULSCALARVERIFY` (70 bytes; L compressed, its parity included).
The rest of each tree is unchanged: the offered HTLC's SUCCESS leaf is
`<L> <G> ROT ECMULSCALARVERIFY <other htlc key> CHECKSIG` (104 bytes), the received HTLC's
is the point lock, `<self htlc key> CHECKSIGVERIFY` and `COV(A,X,D)`.

**On the wire.** A point-locked `update_add_htlc` carries the TLV `seq_point_lock` (type
174174, the 33-byte point), and its `payment_hash` is the point's x coordinate, so every
place that keys an HTLC on its hash keeps working; `update_fulfill_htlc` carries the scalar
where it would carry the preimage. channeld refuses the TLV on a channel that is not of the
taproot-covenant type or from a peer it did not offer point locks to, and a fulfil whose
scalar does not open the point. The onion payload of each hop carries `seq_point_tweak`
(174174, 32 bytes), and the payee's also `seq_point_payment_hash` (174176): the invoice's
payment hash. Each hop's onion layer commits, as its associated data, to the payment_hash
that hop sees.

**A payment.** The payer picks a scalar c and locks the first HTLC to L0 = T + c*G (`pay`
does this; `sendonion` takes `lock_point`, and `createonion` an `assocdata` per hop). Each
forwarding hop is told d in its onion and offers the next HTLC locked to L + d*G; the payee
is told r = c + the sum of the d's and the invoice's payment hash, and opens its HTLC with
p + r. Going back, each hop takes its d off the scalar it learns, so the payer receives
p + c and keeps p: the invoice's preimage, the proof of payment. `pay` locks a payment to the
point when the invoice has one and offers the feature, the paying node offers it too and has a
channel of the taproot-covenant type, and a route exists whose every node announces the
feature; it then routes only through such nodes, leaves only by one of its own taproot-covenant
channels (it reads their types from `listpeerchannels`), and sends in one part. Gossip does not
say a channel's type, so a channel further along may still be of an older type: a node that
announces point locks fails a point-locked HTLC it would forward on such a channel with
`required_channel_feature_missing` ("Attempt to send a point-locked HTLC on a channel that takes
none"), and `pay` then routes point locks around that channel without disabling it ("Channel
<scid>/<dir> took no point lock"), trying the invoice's other route hints first. When no route
is left whose every node and channel takes point locks, and no point-locked attempt is still
out (each one that went out has failed back, so nothing is locked to the point and an HTLC
under the hash cannot pay the payee twice), it pays by the invoice's hash over any route
(logging "Paying by hash lock, not point lock"). So a payment from a node with no
taproot-covenant channel never sends a point-locked HTLC, and one whose older channel lies
further along sends one attempt that fails back before the hash-locked one.

**State.** `channel_htlcs` holds each HTLC's `lock_point`, and for an incoming one
`point_add`: what the node adds to the scalar it learns to open that HTLC (the payee's r,
or minus a forwarder's d), so a restart in the middle of a payment loses nothing.
`listpeerchannels` shows an HTLC's `lock_point`; the `htlc_accepted` hook shows it and, for
the payee, `invoice_payment_hash`, and a plugin that resolves such an HTLC may give the
invoice's preimage or the scalar itself.

**On the chain.** onchaind (`onchaind/onchaind.c`) builds a point-locked HTLC's tree from the
lock in its HTLC stub, claims it with the scalar exactly as it claims a hash-locked one with
the preimage, and reads the scalar out of the peer's SUCCESS witness, checking it opens the
point, for lightningd to settle the HTLC it was forwarded from.

**Signers.** channeld sends `hsmd_tcov_htlc_locks` (the payment hashes and points of a
commitment's point-locked HTLCs) before `hsmd_validate_commitment_tx` and
`hsmd_sign_remote_commitment_tx`, for a signer that rebuilds commitments; libhsmd, which
does not, acknowledges it.

Files: `common/point_lock.{c,h}`, `common/tcov_scripts.{c,h}`, `common/tcov_commit_tx.{c,h}`,
`common/bolt11.{c,h}`, `common/sphinx.{c,h}`, `common/htlc_wire.{c,h}`,
`wire/peer_wire.csv`, `wire/onion_wire.csv`, `channeld/channeld.c`,
`channeld/full_channel.c`, `channeld/tcov_channel.c`, `hsmd/hsmd_wire.csv`,
`hsmd/libhsmd.c`, `lightningd/peer_htlcs.c`, `lightningd/pay.c`, `lightningd/invoice.c`,
`lightningd/hsm_control.c`, `lightningd/options.c`, `wallet/wallet.c`,
`wallet/migrations.c`, `onchaind/onchaind.c`, `plugins/libplugin-pay.c`, `plugins/pay.c`.
Tests: `tests/sequentia/test_point_locks.py` (section 10).

## 5d. Provider-signed credit (`option_seq_credit`)

A hosted user's channel moves only when the user's device signs, so while the device is away
the user cannot be paid over it. A credit channel lets the side that opened it, the
**provider**, credit the other side, the **holder**, without a channel update: the provider
signs a **credit note**, "the holder is owed c atoms of the channel's asset in all",
conditional on the preimage of the payment the note was issued for. Credit is cumulative: each
note states the whole amount owed, so the latest supersedes every earlier one. The holder
claims it on chain from either commitment, or the channel's mutual close pays it.

**What a note binds the provider to.** Once a note and its payment's preimage are out,
the provider cannot take that credit back:

- every commitment of the channel, the provider's and the holder's, pays the provider's
  balance to a script whose CLAIM leaf pays the holder what the latest note still owes, out of
  that output, with no signature from the holder and none from the provider beyond the note.
  Anyone holding the note and the preimage can make the claim; it pays only the holder's
  static payment script;
- the provider's balance cannot drop below the latest note: the holder's channeld, and the
  holder's device signer, refuse a commitment whose provider output could not pay it, an HTLC
  or a fee change included, and the provider's own node refuses to offer an HTLC that would;
- a mutual close pays the holder its balance and the latest note, out of the provider's side.
  A close that leaves the note out is not signed by the holder, its node or its device.

**What a note is worth.** The provider's signature says what it owes, not that it can pay.
CLAIM takes a note's credit out of the provider's output and leaves the rest there, so no
transaction pays a note for as much as that output holds, or more. A note is therefore held to
the provider's output wherever it counts, and one that cannot be paid never takes the place of
one that can:

- the holder's node refuses a note, when it arrives and when its preimage does, whose credit is
  more than the provider's balance can pay: the provider's side less the reserve, its HTLCs in
  flight, the commitment's fee and the dust limit, the figure the provider itself issues
  against;
- channeld keeps a note as the floor, and tells the signer of it, only if the provider's output
  of each side's commitment, as it stands and with the changes under way, pays more than the
  note; otherwise lightningd hands it the next note below;
- a mutual close pays the highest note the provider's side can pay;
- onchaind holds every note the node can enforce and claims with the highest that the output
  on chain can pay, leaving the rest above the dust limit when one does.

What the provider can still do: before a note reaches the holder, the holder has the provider's
word only, because the payment was made to the provider. The provider decides whether and when
to issue a note, and the holder sees a payment it expected go uncredited. The provider can close
the channel at any time; the credit is then paid by the close or claimed from the commitment.
After a claim, what remains of the provider's output is the provider's after its delay, counted
again from the claim. Credit is never folded into the holder's channel balance: it stays a
separate claim on the provider's output until the channel closes.

**Enabling it.** Start both nodes with `--credit-channels` beside
`--taproot-covenant-channels` (lightningd-config(5)). They offer feature bit 176/177; the
channel type is `[12, 172, 176]` (`seq_credit/even` in `channel_type.names`). A node opens such
a channel, as provider, only when its `hsmd` lists `hsmd_sign_credit_note` and
`hsmd_sign_tcov_payment_to_us`: libhsmd does, the device signer does not, so a keyless node never
provides. It accepts one, as holder, only when its `hsmd` lists `hsmd_credit_note`: libhsmd and
the device signer both do.

**The scripts** (`common/credit_scripts.h`). The CLAIM leaf (172 bytes) takes the witness
`<sig> <c> <x>`:

    SIZE 32 EQUALVERIFY SHA256 OVER <Dtag> SWAP CAT SWAP CAT ROT SWAP <Pc> CHECKSIGFROMSTACKVERIFY
    <B> PUSHCURRENTINPUTINDEX INSPECTINPUTVALUE 1 EQUALVERIFY SUB64 VERIFY        (paid = B - input)
    2DUP GREATERTHAN64 VERIFY OVER SWAP SUB64 VERIFY                              (c > paid; c - paid)
    output i+1: that value, the holder's program U, this input's asset
    <B> SWAP SUB64 VERIFY; output i: B - c, this input's own script and asset

The note is a BIP340 signature by the credit key Pc over the 72 bytes
`Dtag || c (8 bytes, little-endian) || SHA256(x)`. Dtag = tagged_hash("SeqLN/credit",
channel_id), BOLT 2's channel id from the funding outpoint, binds a note to its channel; Pc is the
provider's funding key plus tagged_hash("SeqLN/credit-key", funding key)*G, a key that signs
nothing but notes. B is the output's value in its commitment, so paid is what earlier claims on
that output took; U is P2WPKH of the holder's payment basepoint.

| Output | Internal key | Leaves |
| --- | --- | --- |
| The provider's `to_local` on its own commitment | revocation key | CLAIM at depth 1; DELAY and REVOKE (section 5b) at depth 2 |
| The provider's output on the holder's commitment | BIP341's NUMS point (no key path) | CLAIM; PROVIDER: `<provider payment key> CHECKSIGVERIFY <holder's to_self_delay> CSV` |

D, the output the provider's own HTLC claims pay, keeps the two-leaf `to_local` tree: a smaller
output under the CLAIM script would let one note pay a second time.

**Notes on the wire.** The provider sends each note to the holder in the custom peer message
48033 (odd, so a peer that does not know it ignores it): `[channel_id][u64 credit]
[sha256 payment_hash][64 signature][u8 has_preimage][32 preimage]`, again whenever the channel
reconnects. The holder's node checks the note against the channel's credit key, the preimage
against its hash and the credit against what the provider's balance can pay, keeps it
(`credit_notes` table, one note for each credit, whole: a note saved with no preimage becomes
the one that brings a preimage), and hands its latest to channeld, which tells the signer
(`hsmd_credit_note`, with the preimage) before it signs anything more on the channel, and
every note it can enforce to onchaind.

**Commands.** `issuecredit id amount_msat payment_hash [preimage] [channel_id]` (provider):
add `amount_msat` to the credit of the channel with peer `id`, sign the cumulative note and
send it; refused when the provider's spendable balance less its dust limit cannot pay the new
total. `addcreditnote id credit payment_hash signature [preimage] [channel_id]` (holder):
keep a note received another way, refused unless the channel's credit key signed it and the
provider's balance can pay it.
`listcreditnotes [id]`: every note of every credit channel, each with `peer_id`,
`channel_id`, `role` (`provider` or `holder`), `credit`, `payment_hash`, `signature` and,
once known, `preimage`. The plugin `contrib/credit-seq` issues notes from paid invoices:
`creditinvoice id amount_msat` makes an invoice of the provider whose payment credits peer `id`,
and its `invoice_payment` hook calls `issuecredit` before accepting the payment, refusing the
payment when no note can be issued.

**On the chain.** When a commitment of the channel confirms, the holder's onchaind claims the
highest of its notes that the provider's output can pay, by CLAIM, with a fee coin from its wallet in any asset
the node accepts, and watches what remains for a later note; the provider's onchaind sweeps
what remains after its delay. A claim on the holder's commitment with a fee coin in another
asset is 464 vB.

**Mutual close.** closingd's close pays the holder the latest note out of the provider's side
(lightningd logs "Closing pays the holder ... of credit"). Each side computes the close from
the latest note it holds that the provider's side can pay; if they disagree, neither signature checks and the channel goes to
chain, where the holder claims its note.

**Signers.** libhsmd signs notes with the credit key (`hsmd_sign_credit_note`), the
provider's PROVIDER leaf spends (`hsmd_sign_tcov_payment_to_us`), and acknowledges
`hsmd_credit_note`. The device signer (`contrib/seqln-signer`) holds credit: it checks each
note it is told of (the channel's id, the credit key's signature, the preimage, and that the
credit is less than the provider's output can hold on the commitments it has recorded), keeps the
latest with its preimage in its channel store, validates the channel's commitments against
the credit trees, refuses a commitment whose provider output cannot pay that note and a close
that does not pay it, and signs a credit claim's fee coins. Its WASM build and SDK give a wallet
the notes it holds (`creditNotes()`, and the SDK's `onCredit` when a new one arrives), with
everything a claim needs.

Files: `common/credit_scripts.{c,h}`, `bitcoin/tapscript.{c,h}`, `common/tcov_commit_tx.{c,h}`,
`common/initial_channel.{c,h}`, `common/features.{c,h}`, `channeld/channeld.c`,
`channeld/full_channel.c`, `closingd` (via `lightningd/closing_control.c`),
`lightningd/credit.{c,h}`, `lightningd/peer_htlcs.c`, `lightningd/onchain_control.c`,
`lightningd/opening_control.c`, `lightningd/hsm_control.c`, `lightningd/options.c`,
`onchaind/onchaind.c`, `hsmd/hsmd_wire.csv`, `hsmd/libhsmd.c`, `hsmd/hsmd_proxy.c`,
`wallet/wallet.c`, `wallet/migrations.c`, `contrib/credit-seq/`, `contrib/seqln-signer/`.
Tests: `tests/sequentia/test_credit.py`, `common/test/run-credit_scripts.c` and the signer's
`cargo test` (section 10).

## 5e. Symmetric channels (`option_seq_symmetric`)

A channel type in which an old state is replaced by a newer one rather than punished, so a
node keeps only the latest states and a stale state costs its publisher only fees. Offered on
chains with `has_tapscript_introspection` (section 1), like the taproot-covenant type, and kept
out of the other types' code paths: their commitments, signatures and on-chain resolution are
unchanged.

**Enabling it.** Start both peers with `--symmetric-channels` (lightningd-config(5)). The node
then offers feature bit 178/179 and prefers the channel type `[12, 178]` whenever its peer
offers it too (a credit provider's channel to a credit holder stays a credit channel);
`fundchannel channel_type=[12,178]` asks for it explicitly. `listpeerchannels` names it
`seq_symmetric/even`. lightningd withdraws the feature unless hsmd lists the three messages
below among its capabilities.

**Transactions** (`common/sym_scripts.h`, which carries every script). The funding output is
the usual 2-of-2 P2WSH, so opening, gossip and the mutual close are those of every other type.
A unilateral close takes three transactions, and each pays its fee from an input attached when
it is broadcast, in any asset the node accepts:

- the **kickoff** spends the funding output into KO, a taproot output with one leaf, UPD(-1).
  Both funding keys sign it once, at open, `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY`, so anyone can
  add a fee input and its change, and it is the same transaction whatever the state. Those
  signatures bind the funding input to the output at the same index, KO, at whatever index;
- an **update** spends KO, or the output of any older state k, by UPD(k), into the output of
  state n > k, of the same value and asset;
- the **settle** spends state n's output by SETTLE(n) once the shared delay has passed; its
  first outputs are the settlement: each side's balance to P2WPKH of its payment basepoint and
  each HTLC to a taproot output with a SUCCESS leaf (preimage and the receiver's key) and a
  TIMEOUT leaf (the offerer's key after the expiry). Keys are basepoints, untweaked: there is
  no revocation.

A state output is `tr(H, {UPD(n), R(n)})` with H the NUMS point, where R(n) is the SETTLE leaf,
or a branch over SETTLE and a Simplicity leaf: the state output is a mixed tree, so another
leaf can join it without changing UPD, its signatures or the watcher. UPD(k) takes two BIP340
signatures through `OP_CHECKSIGFROMSTACK` over `SHA256(tag || n || P || R)`: the new state
number (8 bytes, in the witness), the program P of the output at the input's own index, and R,
which the witness publishes. The tag folds in the chain's genesis hash and the funding
outpoint, so a signature replays neither to another chain nor to another channel whose keys
are the same. One signature from each side therefore covers the update and, through P, the
settlement; it spends any older state output of the channel whatever its txid, and leaves
every other input and output free for the fee. SETTLE needs no signature: it hashes the asset,
value and script hash of each of its outputs and compares the digest. The settlement's values
add up to the state output's value. An HTLC below the dust limit (the larger of the two
sides') stays with the side that offered it, a balance below it goes to the other side, what
msat rounding leaves goes to the opener, and the outputs are sorted so that both sides build
the same list. Every key in a leaf is a 32-byte script constant.

**States and signatures.** Each commitment is a state: commitment i of the opener is state 2i,
of the accepter 2i + 1, so each side's own states only ever grow. Each side's update key is its
delayed payment basepoint, which this type uses for nothing else. On the wire, in TLV 48041
(`wire/peer_wire.csv`):

- `funding_created` and `funding_signed` carry the kickoff signature in `signature` and the
  sender's update signature on the receiver's first state in `sym_sig`;
- `commitment_signed` carries the kickoff signature again, no HTLC signatures, and the
  sender's update signature on the receiver's new state;
- `revoke_and_ack` carries the sender's update signature on its own state that replaces the
  one it revokes. Whoever revokes a state thus hands the other a newer one whole, so a node
  cheated with any state it saw revoked always holds one numbered above it.

lightningd keeps three states of each channel (`lightningd/symmetric.h`, table `channel_sym`):
its own latest and the peer's latest, each with both signatures, and the peer's newest, which
it signed and the peer has not countersigned yet: the peer can broadcast that one, so its
settlement is kept. The shared delay is the larger of the two `to_self_delay`s: a node asks
`--symmetric-delay` (72 blocks on the Sequentia networks) and refuses a peer that asks more.

**On chain.** A unilateral close broadcasts the kickoff with a fee coin. onchaind
(`handle_symmetric_close`) then publishes over KO the best state the node holds whole, and over
any older state that reaches the chain, whoever published it; once a state the node knows has
stood for the delay, it publishes its settlement. lightningd builds each of these with a fee coin
in the channel's asset if the node accepts it for fees and holds enough, else in the accepted
asset whose coins are worth most to it, rebuilds it each block at a rising fee until its input
is spent, and releases the coins of a spend that lost to another. The settlement's own balance
output goes to the wallet; an HTLC the node offered is taken back by its TIMEOUT leaf after its
expiry, one it received by its SUCCESS leaf once the preimage is known, and the preimage of one
the peer claims is passed upstream. The update and the settle need no key, so a node that keeps
the watchtower store has `speculad` replace a stale state and settle while it is down (section
7b).

**Delays.** Every output waits for the settlement, HTLCs included, and a peer that withheld its
last acknowledgement can publish the state it holds just before the delay runs out, restarting
it once. So an HTLC on a symmetric channel must outlive twice the shared delay and 12 blocks
more: lightningd refuses to offer or accept one that would not, and goes on chain that long
before an HTLC expires (`sym_htlc_margin()`). Forwarding over a symmetric channel therefore
needs that doubled delay inside the route's lock times. With the settle clock (below) the delay
runs once, from the kickoff, whatever is published when, so the margin is one delay and 12
blocks.

**Signers.** hsmd signs the type with three messages (`hsmd/hsmd_wire.csv`):
`hsmd_sign_sym_kickoff` (the funding key, `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY`, answered by
`hsmd_sign_tx_reply`), `hsmd_sign_sym_state` (the update key over a state's message, with the
state's settlement and every HTLC it carries, so a signer that holds a balance can check what
the state pays it) and `hsmd_sign_sym_htlc` (the HTLC basepoint over a settlement HTLC's
claim). The fee coins of every stage are signed with `hsmd_sign_htlc_tx_mingle`. The device
signer (`contrib/seqln-signer`, its README) signs the kickoff only as this channel's: the
funding output alone, into KO rebuilt from the chain, the funding outpoint and both update keys,
for the funding's value and asset. It builds each state's message itself from the state's
settlement, and signs only when every settlement output is a side's balance or the output of an
HTLC the state carries, the outputs add up to the funding, and what the state leaves it is held to
the payments it approved; it counts a state of its own as validated, for the revocations and for a
mutual close, once the peer's update signature on it verifies. It claims a settlement HTLC only
by its own leaf, to its own scripts, and signs a stage's fee coins when the outputs before them
carry exactly the value of the channel output they spend.

**Several assets in one channel.** A settlement output may name its own asset
(`struct sym_state_out.asset`; NULL is the channel's), and SETTLE hashes each output's asset, so
one state can settle several assets, each funded by its own output. A state that names no asset
encodes exactly as before; one that names one sets 0x80 in its owner byte and follows each output
with whether it names one and the 33 bytes (`common/sym_state.h`). hsmd signs such a state only
through `hsmd_sign_sym_lanes_state`, which lists the channel's lanes, each asset and its funding
value, and refuses a state that pays any lane other than its whole value or pays an asset outside
them; `hsmd_sign_sym_state` refuses a state that names an asset.

**The settle clock's scripts** (`sym_channel_set_clock`, for `option_seq_symmetric_clock`, bits
180/181). They move the shared delay off the state output, so a late update no longer restarts
it. The funding transaction issues one atom of a fresh asset, the marker, whose id derives from
the issuing input (`sym_marker_id`), into a seed output beside the usual 2-of-2 funding output.

- The seed is `tr(H, {KICK, RETIRE})`. KICK needs no signature: the input before it must be the
  funding output (its program and the capacity in the channel asset), and the output at its own
  index the clock, carrying the capacity. RETIRE takes both update keys, so a mutual close can
  take the marker.
- The kickoff spends the funding output at index j and the seed at j+1, into KO holding the
  marker at j and the clock at j+1.
- **The pairing is crossed.** The funding keys sign `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY` over
  output j, KO with the marker, so the funding output cannot be spent without the one marker
  atom, and KICK binds the clock, so the clock is born at kickoff. Signing the funding over the
  clock instead would let either party move the funds into the clock alone, early, and once it
  matured kick off, update to a stale state and settle, all in one block.
- UPD gains `<500000001> OP_CHECKLOCKTIMEVERIFY OP_DROP`, so every update's lock time is a time
  at or past that floor, and the state number stays in the witness.
- SETTLE takes no signature and no delay: the marker stays where it is (the output at its own
  index keeps its script, asset and value), and outputs 1 to m are the settlement.
- The clock, `tr(H, CLOCK)`, waits the delay, needs lock time 0, and needs the marker in the input
  before it. No update can spend it, and it pays only beside the marker, whose one lock-time-0
  path is SETTLE.

The vectors are `common/test/sym_m_vectors.h`, made with the Sequentia node's test framework from
builders spent on a Sequentia chain.

**The settle clock's funding.** The opener names the funding input that issues the marker in
`open_channel` (TLV `sym_issuer`, 48045), so the accepter knows the marker its kickoff signature
commits to. The scripts cannot see the issuance, and a spare atom would take the clock, so both
sides check that the funding issues one explicit atom with a null token count and pays it to the
seed (`sym_clock_check_funding`). The opener's `fundchannel_complete` refuses a funding that does
not. The accepter, which puts nothing into the channel, checks the funding once it is mined and
forgets the channel before it locks in if it does not, so a settle-clock channel is never
zero-conf and waits at least one block. `fundchannel_start` takes the issuer as `sym_issuer` and
answers with the seed's script and the marker; **multifundchannel** gives each settle-clock
channel an input of the funding of its own. The channel keeps its issuer and its seed's output
(`lightningd/sym_clock.h`, table `channel_sym_clock`). The clock is offered with
`--dev-symmetric-clock`.

**The settle clock on chain.** Each state is signed over the clock's leaves, through
`hsmd_sign_sym_clock_state` (72), which rebuilds the clock and the seed from the issuer, the
capacity and the peer's funding key. A unilateral close broadcasts the kickoff with the seed
beside the funding, the seed spent by its KICK leaf, paying KO the marker's one atom and the
clock the capacity. onchaind publishes its best state over KO or over an older one, holding the
marker, at the lock time floor; once the delay has passed since the kickoff it settles whichever
state is on chain, if it knows its settlement: the state output and the clock in, the clock's
sequence the delay and the lock time 0, the marker back to the state's script at output 0 and
the settlement after it. A mutual close leaves the seed and its marker atom where they are.
`speculad` watches a settle-clock channel from its store record (section 7b).

A signer that holds a balance must know the funding issued exactly one marker atom into the
seed before a state pays it, so it is shown the funding transaction through
`hsmd_check_sym_clock_funding` (73): the opener's openingd shows it right after
`hsmd_setup_channel`, and lightningd shows the accepter's once it is mined. On a settle-clock
channel openingd has the first state signed before the kickoff, so the signer knows the issuer,
and so the marker, that KO must hold. lightningd offers the clock only to a signer that has both
messages. The device signer keeps the issuer from the first state that names it and refuses
another; signs no state that pays this side before it has checked the funding; signs the
kickoff only over KO with one atom of that marker; and refuses `hsmd_sign_sym_state` on such a
channel. Its signature hash covers an issuance, Sequentia's denomination byte included, so it
signs a funding whose input issues the marker.

**Developers.** `dev-sym-snapshot id` freezes the best state a node holds; its next unilateral
close then publishes that one as though it held nothing newer, which is how the tests make a
stale state.

Files: `common/sym_scripts.{c,h}`, `common/sym_state.{c,h}`, `common/sym_channel.{c,h}`,
`channeld/sym_channeld.{c,h}`, `lightningd/symmetric.{c,h}`, `lightningd/sym_clock.{c,h}`,
and the symmetric branches of
`openingd/openingd.c`, `channeld/channeld.c`, `channeld/full_channel.c`,
`common/initial_channel.c`, `onchaind/onchaind.c`, `lightningd/onchain_control.c`,
`lightningd/opening_control.c`, `lightningd/peer_htlcs.c`, `lightningd/peer_control.c`,
`hsmd/libhsmd.c` and `wallet/wallet.c`. Tests: `common/test/run-sym_scripts.c` checks the
scripts, trees, messages, signatures and the kickoff's signature hash against vectors from the
Sequentia node's test framework, whose builders were spent on a Sequentia chain with each
negative case (an older update over a newer one, a settle before its delay, a settlement moved
by one atom, a 33-byte key) forced into a block, and every way a settle-clock funding can be
wrong; `tests/sequentia/test_symmetric.py` and `test_symmetric_clock.py` (section 10).

## 5f. Factory channels (`option_seq_symmetric_factory`)

One funding output, the factory output F, opens a symmetric channel (section 5e) between a hub
and each of its members. Each member's channel is used while the others are offline, and one
member exits without the others.

**Enabling it.** `--symmetric-channels` offers feature bit 182/183 beside 178/179, and lightningd
withdraws both unless hsmd signs the symmetric type. The hub runs
`multifundchannel destinations=[...] factory=true`, every destination naming the same `asset`
and its `amount`: it opens every destination as a slot of one factory, destination i in slot i,
funds F alone, and opens all of them or none. The channel type is `[12, 178, 182]`
(`seq_symmetric_factory/even` beside `seq_symmetric/even`), never announced. Underneath,
`fundchannel_start` takes `factory_nonce`, `factory_slot` and `factory_size` and answers with
the slot's KO as its `scriptpubkey`, and `fundchannel_complete` finds F in the PSBT, built from
every slot of that nonce started on this node, in the channel's asset and for the factory's
whole value.

**Transactions** (`common/sym_factory.h`, which carries every script). F is `tr(H, SPLIT)`, H the
NUMS point: no key path and no signature. SPLIT fixes outputs 0 .. N-1 as `(asset, c_j, KO_j)`,
slot by slot, by SETTLE's streaming hash with no delay; any other input and any later output
pays the fee, in any asset the publisher's node accepts. KO_j is slot j's channel's KO,
`tr(H, UPD(-1))`, as a plain symmetric channel's kickoff pays it, so from KO_j on a factory
channel closes exactly as section 5e describes: an update into the best state, its settlement
after the shared delay.

**The channel's id.** A factory channel's KO is fixed before F exists, so its tag cannot name a
funding outpoint. It names the channel's id in the factory instead, `(nonce, slot)`: the hub's
32-byte nonce in the place of a txid and the slot in the place of an output index. The node keeps
that id as the channel's `funding`, so the channel id, the tag, `hsmd_sign_sym_state` and the
device's `setup_channel` are those of a plain channel with that outpoint. Each channel's update
keys are its own, so no two channels share both a tag and a pair of keys; a member also refuses a
nonce that is the funding txid of a channel it has. `listpeerchannels` shows the factory under
`seq_factory`: the nonce, the slot, the factory's size, F's outpoint, and the channel's KO once
the factory has split.

**On the wire.** `funding_created` carries the factory in TLV 48043 `sym_factory` (nonce, slot,
asset, F's outpoint, and each slot's KO program and amount), and its `funding_txid` and
`funding_output_index` are the channel's id. The member checks that its slot holds its own KO and
its channel's amount, that the factory is in the channel's asset with at least two slots, none
empty, and that the channel is not announced. There is no kickoff, so the `signature` fields of
`funding_created`, `funding_signed` and `commitment_signed` are zero and nobody checks them.

**On chain.** A channel's output is F until the split and its KO after it
(`lightningd/sym_factory.h`). The node watches F once, whichever of its channels in the factory
holds the watch, and when F is spent, by anyone, every one of those channels takes its KO as its
output and goes on: a channel's update signatures name no outpoint, so nothing is re-signed. A
KO has no clock: a channel anchored on it stays open until someone publishes a state over it.
Its short channel id is F's block and transaction with `0x8000 + slot` as the output number,
which no real output can have, so a hub's channels never share one.

The keyless watcher (section 7b) guards a factory channel as a plain one: its record carries the
factory, and it walks from the factory output, through the split, to the channel's KO.

A unilateral close (`close` on a factory channel is always unilateral: there is no 2-of-2 to close
together) publishes the split with a fee coin if F is unspent, then, once the split is mined, the
best state over the channel's KO; when the KO is spent, onchaind takes the channel from the update
it finds there, replacing an older state or settling the latest, as in section 5e. Each of these
spends is built and fee-bumped as the symmetric type's are, and none starts for an output the node
has seen spent.

**What it gives up.** The cooperative close: a factory channel always closes by split, update and
settle. A member offline when the factory is created cannot be given a slot: its first states are
signed before F is funded.

Files: `common/sym_factory.{c,h}`, `lightningd/sym_factory.{c,h}`, and the factory branches of
`openingd/openingd.c`, `channeld/channeld.c`, `onchaind/onchaind.c` (`onchaind_sym_anchor`),
`lightningd/opening_control.c`, `lightningd/peer_control.c`, `lightningd/closing_control.c`,
`lightningd/onchain_control.c`, `plugins/spender/multifundchannel.c` and `wallet/wallet.c`
(table `channel_sym_factory`). Tests: `common/test/run-sym_factory.c` checks SPLIT, F, its
witness, a slot's tag and KO against vectors from the builders that were spent on a Sequentia
chain with each negative case (a split moving value between slots, paying a slot elsewhere,
reordered, short, taking its fee from a slot; one member's channel signatures over another's KO;
the same keys in another slot or another factory) forced into a block;
`tests/sequentia/test_sym_factory.py` (section 10).

## 5g. Channels of several assets (`option_seq_symmetric_lanes`)

A symmetric channel (section 5e) that holds several assets, one lane each. A payment in any of
them crosses the channel in its own lane, and a swap of one asset for another between the two
peers is one channel update: one state both sides sign, in which both lanes' balances have moved.
It is applied whole or not at all, on chain as off it.

**Enabling it.** `--symmetric-channels` offers feature bit 184/185 beside 178/179, and
lightningd withdraws it unless hsmd signs `hsmd_sign_sym_lanes_state` (message 75). The opener
runs `fundchannel id amount asset=<own> lanes=[{"asset": ..., "amount": ...}, ...]`: the channel's
own asset and amount are lane 0, and each item another lane, at most eight. The channel type is
`[12, 178, 184]` (`seq_symmetric_lanes/even` beside `seq_symmetric/even`), never announced, and
every lane is the opener's at first. Underneath, `fundchannel_start` takes the same `lanes`, and
`fundchannel_complete` finds one output to the funding script in each lane's asset, each other
lane's for its amount, explicitly. `multifundchannel` funds a channel of several assets alone:
each lane from coins of its own asset, with change, paying no fee, and the channel's own asset
paying the fee for the whole transaction.

**Transactions** (`common/sym_lanes.h`). Every lane is an output of the one funding transaction,
to the same 2-of-2 script. Each lane's kickoff moves its funding output to KO at the same index,
the same program for every lane, signed `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY` by both funding
keys over that pair alone; that sighash does not commit to the input's index, so each lane's
kickoff is published on its own, with a fee coin. Every lane's state output is the same program
`P(n)`, whose `SETTLE(n)` fixes the whole settlement: lane 0's outputs, then lane 1's, and so
on, each in its lane's asset. One update signature per side covers every lane, so no lane's
balance moves without both; each lane's output moves to `P(n)` by `UPD` on its own. One settle
spends every lane's state output, each with the same witness: each asset's outputs balance only
against its own lane's input, so no lane settles alone. The tag is the plain channel's, over
lane 0's funding outpoint.

**HTLCs.** An HTLC names its lane in `update_add_htlc`'s TLV 48044 `seq_lane` (absent: lane 0),
its amount is in that lane's asset, and it settles in it. `sendpay` and `sendonion` take `asset`,
which picks the first hop's lane; `pay` passes the invoice's asset, and counts a direct channel
holding the asset in any lane. A forward takes the incoming HTLC's asset into the next channel's
lane of that asset, and refuses a channel without one. An invoice in an asset is payable over a
channel holding it in any lane. A lane other than lane 0 carries no reserve and pays no fee; the
channel's own lane keeps both. Every lane is held to the channel's other limits: its HTLCs
count against `max_accepted_htlcs` with every other lane's, and the value in flight
(`max_htlc_value_in_flight_msat`) and the dust in flight (`--max-dust-htlc-exposure-msat`) are
capped in each lane, in that lane's atoms, as in lane 0.

**Swaps.** `symswap id give_asset give_msat take_asset take_msat [expiry_blocks]` asks the peer
for a swap: we give `give_msat` of one lane's asset and take `take_msat` of another's. The request
is saved before it goes, in the custom message 48045 (refusals 48047), and expires after
`expiry_blocks` (default 6) and a grace of three. The peer's `sym_swap` hook decides
(`{"result": "accept"}`, `"refuse"` with a `reason`, or `"continue"` to the next plugin); with no
plugin a node refuses every swap. A peer that takes it sends the swap in its next
`commitment_signed`, TLV 48046 `seq_swap`, and the requester's channeld takes it only as asked,
while the request stands. From there it moves with the HTLCs through each commitment, both legs
at once in a side's balances once that side has committed it, and each side checks, before it
sends or takes one, that both legs are affordable beyond everything pending. `listpeerchannels`
shows every lane under `seq_lanes` (its asset, funding outpoint, total and our balance) and a swap
in flight under `seq_swap`.

**On chain.** A unilateral close kicks off every lane, each with a fee coin; onchaind tracks each
lane's KO and state outputs, replaces an older state on any lane by the best one it holds, and
once every lane's output is at the same state, settles them in one transaction with each input's
asset. A lane kicked off apart, by anyone, takes the channel to chain; lightningd keeps every such
spend and hands it to onchaind whenever onchaind starts. An HTLC of another lane is claimed in its
lane's asset.

**Mutual close.** `close` with the peer there closes every lane in one transaction
(`common/close_tx.h`, `create_close_tx_lanes`): input 0 is lane 0's funding output and each further
input another lane's, in lane order, all to the same 2-of-2. Lane 0 pays as any close does, the fee
the rest of lane 0 in the channel's own asset, taken from the opener's share; each further lane then
pays each side its whole balance in its own asset, the lower (amount, script) first, the opener
taking what rounding to whole atoms leaves. An output in an asset other than the fee's is never
dust, so no lane's value is left to the fee. `closing_signed` carries the signature of input 0 as
usual and, in TLV 48049 `seq_lane_sigs`, one for each further input in order; closingd checks each
against the close the first is for and keeps that close with every further input's witness complete,
so lightningd completes input 0 at broadcast as for any close. Once it is mined, its spend of the
other lanes' funding outputs is the close's, not a lane kicked off: nothing is kicked off, and
onchaind takes it as a mutual close (each side's script matched once per asset).

**Signer.** `hsmd_sign_sym_lanes_state` names the channel's lanes, each asset and funding value,
and each HTLC's lane, and signs a state only if each lane's outputs add up to that lane's whole
value and no output is in an asset outside the lanes; `hsmd_sign_sym_state` refuses a state that
names an asset. Before channeld asks for a swap or takes one, it sends the signer
`hsmd_approve_sym_swap` (what this side gives and takes, each asset and amount), and refuses the
swap if the signer does. `hsmd_sign_mutual_close_lanes_tx` signs every input of the mutual close
with the funding key, and `hsmd_sign_commitment_tx` takes a close of several inputs, signing input
0. lightningd offers the type only to a signer that has all three. The device signer holds every
lane to the payments and swaps it approved (`contrib/seqln-signer/README.md`).

Files: `common/sym_lanes.{c,h}`, `lightningd/sym_lanes.{c,h}`, and the lanes branches of
`channeld/full_channel.c` (a balance per lane per view, the swap as a pending change),
`channeld/channeld.c`, `openingd/openingd.c`, `onchaind/onchaind.c` (`onchaind_sym_anchor`'s
lanes, `onchaind_spend_sym_lanes`), `lightningd/symmetric.c` (`sym_spend_start_lanes`: a spend
of several inputs), `lightningd/opening_control.c`, `lightningd/peer_htlcs.c`,
`lightningd/pay.c`, `lightningd/invoice.c`, `lightningd/routehint.c`,
`lightningd/onchain_control.c`, `lightningd/watchtower_store.c`,
`plugins/spender/multifundchannel.c`, `plugins/libplugin-pay.c`, `bitcoin/psbt.c` (fees are
balanced in the fee asset alone), `common/close_tx.c` and `closingd/closingd.c` (the mutual
close), and `wallet/wallet.c` (table `channel_sym_lanes`, column
`channel_htlcs.sym_lane`). Tests: `common/test/run-sym_lanes.c` checks a settlement over two
lanes against vectors from the builders that were spent on a Sequentia chain with each negative
case (an update moving one lane without the other side's signature, a swap applied to one lane
alone, lanes crossed, assets exchanged, one lane settled alone) forced into a block;
`tests/sequentia/test_sym_lanes.py` (section 10).

## 6. Asset-aware gossip, routing, payments

- How route finding learns a channel's asset. The channel announcement and the channel update are
  BOLT 7's messages unchanged, with no asset field: a node learns the asset of an announced
  channel from its funding output on chain, which it already reads to check the announcement. An
  asset field in gossip would add nothing a node could trust without that same check, and would
  make Sequentia's gossip differ from Bitcoin's on the wire. Files:
  - `gossipd/gossipd.c`, `gossipd/gossmap_manage.{c,h}`, `gossipd/gossipd_wire.csv`,
    `lightningd/gossip_control.c`: `gossipd_get_txout_reply` carries the funding output's asset,
    and the asset is written to the gossip store.
  - `common/gossip_store_wire.csv`: `gossip_store_channel_asset` (4108) records it, immediately
    after the channel's amount record.
  - `common/gossmap.{c,h}`: `gossmap_chan_get_asset()` reads it back. For this node's own
    channels, announced or not, `gossmods_from_listpeerchannels()`
    (`common/gossmods_listpeerchannels.c`) records each one's asset from `listpeerchannels` in
    the local modifications (`gossmap_local_setasset()`), so an unannounced first hop carries its
    asset too.
  - `listchannels` shows each channel's `asset`.
- `plugins/topology.c`: `getroute` routes in one asset. It is the one in `asset=`, else the asset
  of this node's channels when they all hold one; a node with channels in several assets, or a
  route from another node (`fromid`), must name it.
- `plugins/pay.c`, `plugins/libplugin-pay.{c,h}`: `pay` routes in the asset the invoice names: a
  BOLT11 invoice in its `a` field, a BOLT12 invoice in its `offer_asset` field (both described
  below). `asset=` may repeat it, and a different one is refused ("The invoice is to be paid in
  asset X, not Y"); neither `asset=` nor the asset of this node's channels ever stands in for an
  invoice that names none. A payment in an asset this node has no open
  channel in (`CHANNELD_NORMAL` or `CHANNELD_AWAITING_SPLICE`) is refused before any HTLC is
  offered, with `PAY_INSUFFICIENT_FUNDS` and a message naming the asset and every channel looked
  at (`payment_asset_unsendable()`). A channel in the asset whose peer is offline, or whose
  balance is still settling, is left to the payment's own attempts, which never use a channel
  in another asset.
  - `payment_route_check()`, the single choke point for every routing variant, MPP splits
    included, skips any channel in another asset.
  - The direct-channel shortcut (`directpay`) uses only a channel to the payee in the payment's
    asset.
  - A routehint through a channel the gossip records in another asset is dropped.
  - On Sequentia networks xpay does not take over `pay` (`plugins/xpay/xpay.c`): xpay, askrene
    and renepay route over channels of any asset.
- `plugins/keysend.c`: `keysend ... asset=<id>` pays in that asset, else in the asset of this
  node's channels when they all hold one; a node with channels in several assets must name it.
  The payment routes only over channels in the asset, so no route mixes assets, and an asset this
  node cannot send is refused before any HTLC is offered, as for `pay`. The final CLTV delta it
  asks of the payee is 420 blocks, the margin over Sequentia's 180-block default that upstream's
  42 keeps over Bitcoin's 18; a Sequentia payee refuses 42 as expiring too soon. Upstream
  deprecates `keysend` for xpay's `xkeysend`, which knows no asset; here it is not deprecated.
- `lightningd/peer_htlcs.c` `best_channel()`: a forwarding node may move an HTLC to another
  channel with the same peer, but only one in the same asset.
- `lightningd/pay.c`: an all-zero first hop ("any channel to this peer") in `sendpay`, and a first
  hop by node in `injectpaymentonion`, are refused when the peer's channels hold several assets.
- `lightningd/peer_htlcs.c` `forward_htlc()`: the backstop. A node refuses to forward an HTLC
  across an asset boundary (incoming and outgoing `channel_asset` must match), failing with
  `unknown_next_peer`, so a hand-crafted or buggy cross-asset route can never swap one asset for
  another at par. A conversion at a quoted rate is the plugin `contrib/crossasset-seq`, which
  takes a quoted HTLC on the `htlc_accepted` hook before it reaches this check and sends the next
  hop itself; without the plugin the check refuses the same route.
- `lightningd/htlc_end.c` `new_htlc_out()`: a payment whose first hop carries less than it
  delivers is what a payment converted across assets on the way looks like (the two amounts are
  in different assets). The payer records no routing fee for it; upstream treats the negative
  fee as a corrupt HTLC and aborts the daemon, from the payer's own `sendpay` or `sendonion`.
- `common/bolt11.{c,h}`, `common/bolt11_json.c`, `lightningd/invoice.c`, `lightningd/routehint.c`,
  `wallet/invoices.c` (column `invoices.asset`): an invoice names the asset it is paid in, in the
  BOLT11 field `a` described below, and the payee records it. `invoice ... asset=<id>` sets it;
  without `asset=` it is the asset of this node's channels when they all hold one, and a node
  with channels in several assets, or none, refuses until the caller names one. An invoice in an
  asset the node holds no channel in (an opening one counts) is refused unless
  `allow_unfunded=true`, since nothing could pay it. Route hints name only channels in the
  invoice's asset. `createinvoice` records the asset the invoice names (a BOLT11 invoice's `a`
  field, a BOLT12 invoice's `offer_asset`), and the backfilled invoice of an incoming keysend
  names the asset the HTLC arrived in. `invoice_check_payment()` holds every payment to it. On a
  Sequentia network it refuses an HTLC arriving on a channel in any other asset
  (`incorrect_or_unknown_payment_details`, logged as "paid in asset X, invoice wants Y"), an HTLC
  whose asset it is not told, and any payment to an invoice recorded with no asset ("names no
  asset, so it cannot be paid"), whatever made the invoice: nothing in an HTLC names an asset, so
  an invoice without one would be settled at par in whatever the payer chose. A payment to the
  node's own invoice arrives on no channel and is in the invoice's asset
  (`invoice_selfpay_asset()`). On any other chain an invoice that names no asset takes any, as it
  did. `decode`, `listinvoices`, `createinvoice`, `sendinvoice` and the `wait*invoice` results show
  the asset.
- `wire/bolt12_wire.csv` (kept by `wire/extracted_bolt12_90_sequentia.patch`),
  `common/bolt12.{c,h}`, `plugins/offers*.c`, `plugins/fetchinvoice.c`, `plugins/pay.c`,
  `lightningd/invoice.c`: BOLT12 offers, invoice requests and invoices name the asset too, in the
  field `offer_asset` described below. `offer ... asset=<id>` and `invoicerequest ... asset=<id>`
  set it; without `asset=` it is the asset of this node's channels when they all hold one, and a
  node with channels in several assets, or none, refuses until the caller names one, as `invoice`
  does. The offer's id covers the field, so an invoice request cannot ask for the same offer in
  another asset. The invoice copies it from the invoice request, `createinvoice` records it,
  `fetchinvoice` refuses an invoice whose field is not the offer's, and `pay` takes the payment's
  asset from it. The blinded path of an invoice goes only through a peer whose channel to this
  node holds the asset. An invoice sent for an invoice request this node published
  (`sendinvoice` at the other end) is paid with `pay`, not xpay, on a Sequentia network. An offer
  or invoice made before the field existed names no asset: an invoice request for such an offer
  is answered with an error instead of an invoice, and such an invoice, if still unpaid in the
  database, is never paid (a BOLT12 invoice expires within two hours unless it says otherwise).
- `lightningd/htlc_set.c`: the parts of one payment must arrive in one asset; a part in another
  asset than the first is refused (`incorrect_or_unknown_payment_details`, logged as "in asset X,
  the payment set is in asset Y"), so an invoice that names no asset never adds one asset's atoms
  to another's.
- `lightningd/peer_htlcs.c`, `lightningd/invoice.c`, `lightningd/notification.c`,
  `lightningd/forwards.c` (column `forwards.asset`, `migrate_fill_forwards_asset` in
  `wallet/db.c`): the
  `htlc_accepted` hook (`htlc.asset`), the `invoice_payment` hook (`payment.asset`),
  `listforwards` (`asset`), and the
  `forward_event` and `invoice_payment` notifications (`asset`) name the asset the
  HTLC arrived in, as a 32-byte display id, the Sequence token's included; the amounts are in
  thousandths of that asset's atoms. The fields appear on Sequentia networks only. The schemas in
  `doc/schemas/`, `doc/schemas/hook/` and `doc/schemas/notification/` describe them, and the typed bindings
  msggen generates from the schemas (`cln-rpc`, `cln-grpc`, `pyln-grpc-proto`) carry them, as
  they carry the fork's request fields (`asset` on `pay`, `invoice`, `fundchannel`, `withdraw` and
  the rest, `lock_point` on `sendonion`). Every field the fork adds to a schema takes an
  `"added"` annotation, or msggen, and with it CI's Check source, stops.

Invoices: standard BOLT11 with the network's Lightning HRP (`tsqt` on the testnet, so invoices
read `lntsqt...`) and one more tagged field, which carries the asset:

- `a` (29): `data_length` 52. The 32-byte id of the asset the invoice is to be paid in, in the
  order its hex is displayed (the order RPC results and explorers print it; the reverse of its
  serialization in a transaction). Like every field it is covered by the invoice's signature.
- On a Sequentia network a reader requires it: an invoice without `a` fails to decode ("a:
  missing: an invoice on <network> must name the asset it is paid in"), whatever it is for. The
  Sequence token is one asset among equals, so no asset is implied by the field's absence, and
  an invoice for the token names it like any other. A field of another length also fails the
  invoice ("a: expected 52 characters"), as BOLT 11 requires for its fixed-length fields.
- On any other chain `a` is an unknown field, which BOLT 11 readers skip, so a Bitcoin or
  Liquid invoice means what it always did.
- An invoice for another network is not valid where either network is a Sequentia one: `decode`
  shows its fields with `valid: false` and `warning_network` naming both networks ("the invoice
  is for regtest (lnbcrt), and this node runs sequentia-regtest (lnsqrt)"), and `pay` refuses
  it. Between two Bitcoin networks `decode` reads an invoice as upstream does.

BOLT12 offers, invoice requests and invoices carry the asset in one more TLV field:

- `offer_asset` (type 1000048029, 32 bytes): the id of the asset the invoice is to be paid in, in
  the order its hex is displayed, as `a` carries it. The type is odd and in the offer's
  experimental range (1000000000 to 1999999999), clear of the recurrence draft's 1000000024 to
  1000000029. BOLT 12 has an invoice request copy every field of its offer and an invoice every
  field of its invoice request, unknown ones included, so the offer's field arrives in the
  invoice, where the invoice's signature, over the Merkle root of all its fields, covers it. An
  invoice request made without an offer sets the field itself: the asset its maker will pay in.
- On a Sequentia network a reader requires it of all three: one without it fails to decode
  ("offer_asset: missing: on <network> it must name the asset to be paid in"), and so does one
  whose field is not 32 bytes ("offer_asset: expected 32 bytes"). The network is the node's own;
  for `decode`, which reads any network's, it is the one the offer's `offer_chains` or the
  request's `invreq_chain` names. As with `a`, no asset is implied by the field's absence.
- On any other chain the field is not written and not asked for, and one that is present is
  carried unread like any unknown odd field, so a Bitcoin or Liquid offer, invoice request or
  invoice is byte for byte what it was.

Invoice amounts are numeric msat fields read as thousandths of the asset's atoms.

## 7. Signer split (hsmd proxy + out-of-process signer)

The stock `hsmd` holds the seed inside the node process. SeqLN splits it so the keys can live on
a user device while a host runs the node:

- `hsmd/hsmd_proxy.c` (built as `lightningd/lightning_hsmd_proxy`): a modified copy of
  `hsmd/hsmd.c` that keeps all fd multiplexing and capability checks but holds **no secret**; it
  answers public-key derivation checks (`CHECK_PUBKEY`, `CHECK_BIP86_PUBKEY`) locally from the
  public base keys returned in `INIT_REPLY_V4` (verifying public derivation consistency without
  traversing the remote device link, and holding reconnecting devices to the same wallet base
  keys), and forwards every secret-bearing request as a framed `{client_ctx, hsmd_msg}` to a
  separate signer process and relays the reply. `lightningd` avoids blocking on `ld->hsm_fd` for
  public-key derivation checks when running with `hsmd_proxy` and sends user-initiated RPC
  signing, BOLT11 invoice, secret-derivation, and payment-preapproval requests (`signpsbt`,
  `signmessagewithkey`, `signmessage`, `makesecret`, `invoice`, `signinvoice`, `createinvoice`
  BOLT11, `preapproveinvoice`, `preapprovekeysend`) over a dedicated asynchronous master
  connection (`ld->hsm_async`, `hsm_req()` in `lightningd/hsm_control.c`), so non-HSM RPCs and
  address derivation continue answering while the device signs (provided no synchronous
  `ld->hsm_fd` request is queued behind it in `hsmd_proxy`). Selected with CLN's stock option
  `--subdaemon=hsmd:/path/to/lightning_hsmd_proxy`.
- `hsmd/signerd.c` (built as `lightningd/lightning_signerd`): the reference signer, linking the
  real libhsmd; by default the proxy fork/execs it locally over a socketpair (override the binary
  with `SEQLN_SIGNERD`).
- `hsmd/signer_frame.h`: the little-endian framed transport between proxy and signer.
- `hsmd/signer_noise.{c,h}`: a BOLT-8 Noise_XK secure transport for a *remote* signer link
  (encryption, integrity, mutual static-key authentication, fail-closed). The proxy either
  connects out (`SEQLN_SIGNER_ADDR`) or listens for a connecting device
  (`SEQLN_SIGNER_LISTEN`, reconnect-tolerant, used by browser devices), keyed by
  `SEQLN_HOST_PRIVKEY[_FILE]` + `SEQLN_SIGNER_PEER_PUBKEY`.
- `hsmd/Makefile`: build wiring for the two daemons.
- `contrib/seqln-signer/`: the Rust device signer (native + WASM) that replaces `signerd` on the
  device side. It keeps a per-channel store (revocation counters, the balance its latest
  commitments give this side, the commitments of ours it validated) on the device, holds each
  close and revocation to it, and signs a commitment of ours for broadcast only when it is one it
  validated and has not revoked. It approves payments (`preapproveinvoice`, `preapprovekeysend`,
  which `pay` and `keysend` call) within a per-asset limit (an invoice against the asset its `a`
  field names, a keysend against every asset it has channels in), refuses a commitment that adds an
  HTLC this node offers for a payment it did not approve, and refuses one that leaves this side
  less than the balance it tracks: value leaves this side only through an HTLC it offered and
  the next commitment settles. For that, channeld lists every HTLC a commitment carries in the
  signing request (`collect_htlcs`, `channeld/channeld.c`), those trimmed as dust included,
  whose value is in the fee. Every output of a commitment or a close must be in the channel's one
  asset, with no issuance on the funding input. The native signer never runs without its store:
  one it cannot restore, or a missing one once it has made one, stops it at start. See
  [its README](../contrib/seqln-signer/README.md).
- A device that refuses a request on lightningd's own connection is dropped and the request is
  sent again when a device reconnects (a device that was missing state is re-primed then); a
  request refused three times ends the node, with the request named in its log, rather than
  holding the node unanswering.
- The one exception is the signature of the node's own closing transaction. lightningd asks
  for it (`SIGN_COMMITMENT_TX`, for its commitment and for a mutual close alike) when a channel
  closes, and again at every start for each channel in `CLOSINGD_COMPLETE` or
  `AWAITING_UNILATERAL`. A device whose store does not record that transaction (a store an
  older device wrote, or a lost one) refuses it. The proxy then answers
  `hsmd_sign_commitment_tx_refused` (`hsmd/hsmd_wire.csv`, `hsmd/hsmd_proxy.c`), and lightningd
  (`lightningd/peer_control.c`) logs the refusal with the channel and the transaction, sends
  nothing, and goes on starting. The channel stays in its state; once its funding is spent,
  onchaind resolves it from the chain. A `close` waiting on that transaction fails with the
  refusal (`lightningd/closing_control.c`). A node with its own keys is never refused, and signs
  and sends the transaction as before.
- For the same reason a keyless node takes the peer's signed closing transaction as the one to
  broadcast only once its device agrees to sign it (`device_signs_close` in
  `lightningd/peer_control.c`, called from `peer_received_closing_signature` in
  `lightningd/closing_control.c`): lightningd asks the device for that signature as each proposal
  arrives. A device refuses a close that pays this side's balance anywhere but its own scripts or
  one its wallet named, or at a fee over its limit; the commitment then stays the transaction to
  broadcast, and `close` falls back to it after its `unilateraltimeout` instead of leaving the
  channel in `AWAITING_UNILATERAL` with nothing it can broadcast. A node with its own keys is not
  asked.
- The device speaks hsmd version 6 only and refuses an INIT whose highest version is below
  it, at any time (lightningd offers 5 to 6). Below version 6 a commitment point comes with the
  secret of the commitment two before it, so a host that lowered the version could read the
  secret of a commitment the device has not revoked; at 6 a secret leaves the device only
  through a revocation it validated.
- A device moved onto a store older than version 6 (written by a device that validated
  nothing) marks every channel in it as predating validation and signs no commitment step for
  it: no commitment of either side, no revocation, no close. The channel moves no more and its
  peer closes it (the cutover closes them from the hubs). The device reports these channels to the
  wallet (`predatingChannels`).
- A keyless node's device signs a spend of the node's wallet (a withdrawal, a channel funding,
  an anchor fee bump on Bitcoin, and what a channel close paid it) only when every output but the fee
  pays one of its own wallet scripts or is the funding output of a channel this side is opening, with
  the fee, and anything the channel's first commitment gives the peer, within its payment limit
  for the asset (the signer README, "Withdrawals"). A spend to any other address waits for a way
  to approve an address on the device. A withdrawal it declines comes back unsigned, so the node
  cannot finalize it and sends nothing. The fee of every other transaction it signs that this
  side pays (a commitment or a close of a channel it opened, a sweep, a penalty, an HTLC claim) is
  at most that limit.

- The device signs the spends of a taproot-covenant channel's outputs (section 5b) with the
  Elements taproot signature hash, which it computes itself, and validates that type's
  commitments against its trees. In enforce mode a spend may pay only the device's own scripts,
  or, through a covenant leaf, the D the covenant names, with its fee within the payment limit;
  the claim's fee coins (`hsmd_sign_htlc_tx_mingle`) are held to the withdrawal rule, D allowed
  once the device has approved the claim.

## 7b. Specula keyless watchtower

Built on the signer split: the device pre-signs the transactions a watchtower would need, so a
host can defend the channel while the device is offline, without ever holding a key.

- `channeld/watchtower.{c,h}`, `common/penalty_base.{c,h}`, `common/presign_templates.{c,h}`: at
  every commitment advance channeld has the signer pre-sign the justice (penalty) set for the
  newly revoked commitment: one transaction for the peer's `to_local` output, one for each
  non-dust HTLC output, and one for the output of the peer's second-stage transaction for each
  of those HTLCs (its HTLC-timeout or HTLC-success, which the peer can race the HTLC justice
  with), all in the channel asset. Channels here have no anchors, so that second-stage
  transaction is fixed by the signature we gave the peer for the commitment: channeld records
  its txid and output value in the penalty base when it signs (`penalty_htlcs.stage2_txid`,
  `stage2_amount`), and the justice binds its output before the peer could broadcast it. A
  commitment that carries HTLC outputs but no `to_local` (a peer with no balance of its own)
  gets a justice set too. The templates are
  `SIGHASH_SINGLE|ANYONECANPAY`, so output 0 carries the swept value and a fee input can be
  attached later without the device.
- The penalty transaction channeld builds for each revoked commitment and hands to lightningd
  for the `commitment_revocation` hook (`penalty_tx_create`, upstream) is in the channel asset
  too.
- `lightningd/onchain_presign.{c,h}`: the same for the honest force-close sweeps (delayed
  `to_local`, offered-HTLC timeout) at every advance, the HTLC-success sweep at fulfil, and the
  sweeps of our HTLC outputs on the peer's commitment.
- `lightningd/watchtower_store.{c,h}`: the fsync-durable, secret-free on-disk store they are
  written to (format documented in the header): one file of fixed size per revoked commitment
  (its size set by the HTLCs that commitment carried) and one state file per channel. Penalty
  channels need one device signature per revoked state, so a channel's store grows with every
  state it revokes for as long as it is open; lightningd removes the channel's directory when it
  forgets the closed channel. `wallet/migrations.c` adds the `penalty_htlcs` table. The store
  holds no commitment of ours: the device signs one for broadcast only to close and never revokes
  a commitment it signed so (`doc/seqln-design/seqln-device-broadcast-signature.md`), so the tower
  defends a channel with the penalty set and the sweeps alone. `--watchtower-store=auto|on|off`
  (default `auto`: kept only when hsmd is a signer proxy).
- `speculad/speculad.c` (built as `speculad/speculad`, `speculad/Makefile`): a standalone daemon,
  not a plugin and not spawned by `lightningd`, that loads the store, watches each channel's
  funding output through the node's CLI, and on a revoked commitment confirming broadcasts its
  justice set as one transaction, every blob whose input is in the confirmed UTXO set: the
  revoked commitment's outputs until they are spent, and the output of the peer's second-stage
  transaction once that has confirmed. It never loads a secret. It pays the fee from a box-owned
  node wallet (`--fee-wallet`): it appends one fee input and its change, and pays the fee in that
  coin's asset at the node's exchange rate for it (`getfeeexchangerates`; `--fee-base-perkw` and
  `--fee-max-perkw` are in reference atoms), raising it by replacement each round until the
  justice confirms. The fee coin is chosen as a wallet chooses the fee coin of an exit: in the
  channel's asset when the node accepts that for fees and the wallet holds it; otherwise in the
  accepted asset whose largest coin covers the most fees (its value over the fee of a kilo-vbyte
  in it), with no asset preferred for what it is. The swept outputs stay in the channel asset, so
  a justice transaction may carry two assets. The tower logs the asset and amount of each fee it
  pays and why it is not the channel asset; a tower holding no coin in an accepted asset says so
  once and tries again every round. A round costs a few CLI calls
  per channel; the stored revoked commitments are polled only once a channel's funding output is
  spent. It needs the node to run with `txindex=1`.

On a taproot-covenant channel (section 5b) the tower's template for a revoked commitment is the
REVOKE leaf's witness, which needs no signature; `speculad` finds that commitment's `to_local`
and every claim output of it by their script and returns each to the victim.

On a symmetric channel (section 5e) nothing is punished, so the store holds one record per
channel, `sym`, rewritten before channeld goes on whenever the best state the node holds whole,
or the peer's newest, changes: the channel's constants and those two states, with their update
signatures. `speculad` follows the spends from the funding output through the blocks, the kickoff
to KO and each update to its state output. Over the state output that stands it publishes an
update into the stored best state when that is newer; once the stored state, or the peer's
newest, stands and the delay has passed, it publishes its settlement. Each pays its fee from the
fee wallet as a justice transaction does and is raised by replacement at each new block until
its input is spent. Any older state output is rebuilt from the number and R its update
published, so the record does not grow with the states. A reorg below what it scanned restarts
the walk from the funding output. The settlement's HTLC outputs are left to the node, whose key
claims them. A factory channel's record (section 5f) also carries its factory, and the walk
starts from the factory output: the split that spends it pays the channel's KO at the output
numbered as its slot, and from there the walk is a plain channel's. A channel of several
assets' record (section 5g) also carries its other lanes: the tower walks from each lane's
funding output and replaces a stale state on each in that lane's asset, and leaves the settle,
which spends every lane at once, to the node. A settle-clock channel's record (section 5e) also
carries the issuer of its marker and both funding keys: the tower rebuilds the marker and the
clock, notes the clock beside KO when it follows the kickoff, replaces an older state holding the
marker at the lock time floor, and settles with the clock as input 1 once the delay since the
kickoff has passed.

The Specula design note is not yet published in this repository; the header comment of
`speculad/speculad.c` is the fullest description of the model.

## 8. Plugins and daemons affected (summary)

| Component | Change |
| --- | --- |
| `plugins/bcli.c` | Certified-frontier clamp, fixed feerates on Sequentia, `getfeeexchangerates` passthrough |
| `plugins/pay.c`, `plugins/libplugin-pay.{c,h}` | The invoice's asset, per-asset route filter, refusal of an asset this node cannot send |
| `plugins/topology.c` | `getroute` in one asset, `listchannels` `asset` |
| `plugins/spender/*` | `fundchannel`/`multifundchannel` `asset` parameter, single-asset funding txs |
| `channeld`, `openingd`, `closingd`, `onchaind` | Channel asset threading (section 5) |
| `gossipd` | On-chain asset learning + gossip store records (section 6) |
| `hsmd` | Proxy/signer split (section 7); stock in-process `hsmd` is unchanged and remains the default |
| `channeld`, `lightningd/onchain_presign.c`, `speculad` | Specula watchtower: pre-signed justice/sweep sets and their offline broadcaster (section 7b) |
| `lightningd/plugin.c` | Startup fix: skip the `plugins_config` wait loop when every plugin is already `INIT_COMPLETE` (a hang reachable with a minimal plugin set, not Sequentia-specific) |
| `contrib/holdinvoice-seq/` | New plugin: hold-invoice primitive for pure-Lightning swaps |
| `contrib/crossasset-seq/` | New plugin: quoted cross-asset forwarding (signed quotes, one forward per quote, settle or fail both HTLCs together) |
| `contrib/seqln-signer/` | New crate: Rust device signer (native + WASM) |
| `channeld`, `onchaind`, `lightningd/onchain_control.c`, `hsmd`, `speculad` | Taproot-covenant channel type: taproot commitments, covenant HTLC claims with the fee attached at claim time, keyless tower template (section 5b) |
| `channeld`, `onchaind`, `lightningd/peer_htlcs.c`, `plugins/pay.c` | Point-locked HTLCs: the lock in the SUCCESS leaves, forwarding with a per-hop tweak, the payee's invoice point, `pay`'s choice of lock (section 5c) |
| `channeld`, `closingd`, `onchaind`, `lightningd/credit.c`, `hsmd`, `contrib/credit-seq/`, `contrib/seqln-signer/` | Provider-signed credit: the CLAIM leaf on the provider's balance output, notes issued and held, the floor, the close and the claim (section 5d) |
| `openingd`, `channeld`, `onchaind`, `lightningd/symmetric.c`, `hsmd` | Symmetric channels: the kickoff, update signatures per state, the replacement of older states and the settlement on chain, each with a fee coin (section 5e) |
| `openingd`, `onchaind`, `lightningd/sym_factory.c`, `plugins/spender/multifundchannel.c` | Factory channels: one output for many symmetric channels, the split, each channel moving on to its own output (section 5f) |
| `openingd`, `channeld`, `onchaind`, `lightningd/sym_lanes.c`, `lightningd/peer_htlcs.c`, `plugins/spender/multifundchannel.c`, `plugins/libplugin-pay.c`, `speculad` | Channels of several assets: a lane per asset, HTLCs in their lane's asset, a swap as one update, every lane settled at once (section 5g) |

## 9. libwally dependency

`.gitmodules` pins `external/libwally-core` to
https://github.com/ConcatenaLabs/libwally-core, branch
`sequentia-issuance-denomination`, which carries two patches over upstream libwally:

- **The issuance denomination byte.** Sequentia extends the Elements `CAssetIssuance`
  serialization with a 1-byte `nDenomination` (asset decimal precision) after `nInflationKeys`.
  Stock libwally under-reads every issuance input by one byte, so `wally_tx_from_bytes` fails on
  any issuance transaction and a node syncing an issuance block crashes. The patch (libwally
  `src/transaction.c`) consumes and preserves the byte so issuance transactions round-trip
  byte-exact; non-issuance inputs are untouched.
- **The Elements leaf version in signature hashes.** A script-path signature hash commits to
  the hash of the leaf being spent, which Elements chains compute with leaf version 0xc4. Stock
  libwally hashes it with Bitcoin's 0xc0 even for an Elements transaction, so every script-path
  signature it makes there fails on the chain. The patch (libwally `src/tx_io.c`) uses 0xc4 on
  Elements. SeqLN's taproot scripts (`common/tcov_scripts.h`) are spent by script path, and
  `common/test/run-tcov_scripts` fails against an unpatched libwally.

Build with `git submodule update --init --recursive` (or clone with `--recurse-submodules`); no
manual patching is needed. A build tree from before the submodule moved keeps its old library,
since `make` rebuilds libwally only when its headers change: run `make external-clean` once
before `make`. To advance `external/libwally-core` yourself, check out the new commit and run
`git add external/libwally-core` before building: `make` runs `tools/refresh-submodules.sh`, which
deletes any submodule that is not at the commit recorded in the index and checks the indexed commit
out again, discarding unstaged moves or edits inside the submodule.

## 10. Tests

`tests/sequentia/test_*.py` run SeqLN on a local Sequentia chain through the upstream pytest
harness. With `TEST_NETWORK=sequentia-regtest`, the harness's `bitcoind` fixture is a
`SequentiaD` (`contrib/pyln-testing/pyln/testing/utils.py`): `sequentiad` on the custom chain
`sequentia-regtest`, with anchored headers validated against a Bitcoin Core regtest node
(`bitcoind.parent`), a three-member proof-of-stake committee that certifies every block it
produces, transparent addresses by default, no block subsidy, and a fee whitelist holding only
the policy asset at par until a test lists more. `generate_block` mines one parent block before
each Sequentia block (pass `advance_parent=False` to hold the parent still);
`generate_uncertified_block` produces a block below quorum once `mine_parent(spacing=600)` has
opened the escaping stall. The tests in `tests/sequentia/` set `SEQUENTIA_NATIVE`
(`tests/sequentia/conftest.py`), so their Lightning nodes run the network's own timelock and
`rescan` defaults and the harness names nothing on their behalf.

The upstream tests in `tests/` run on the same chain (CI runs them there as well as on Bitcoin
regtest). For them the harness keeps what they were written against: the suite's short test
timelocks (`cltv-delta`, `cltv-final`, `watchtime-blocks`) and its one-block `rescan`, which are
far from Bitcoin's own defaults too; the policy asset as the fee asset of `sendtoaddress` and `sendmany`, the asset being
sent, since every Sequentia transaction names its fee asset; and `--dev-invoice-asset` set to the
policy asset, so that an invoice naming no asset, which no channel decides, is in that asset and
is made even with no channel in it, as upstream makes any invoice (a node otherwise refuses it:
no asset is assumed). `devtools/bolt11-cli encode` takes the asset as `a=<id>`. A test that cannot apply to Sequentia says why in its skip (no P2TR
or v1+ shutdown scripts on an elements chain; a coinbase cannot be mined to a node's address on a
staked chain; Bitcoin-specific fee figures), and one that meets a known SeqLN defect there is an
expected failure (`strict`) naming its issue.
The tests cover an asset channel opened, paid over and mutually closed, the anchor-burial gate,
the certified-frontier clamp, a Bitcoin reorg unwinding Sequentia blocks under a running node,
the network defaults, the output a peer's commitment pays this node listed and spent in the
channel's asset (`test_close_output_asset.py`), and moved by `withdraw`, `txprepare` and
`utxopsbt` in that asset at a rate other than par, and given its asset by the upgrade of a
database that recorded it without one (`test_asset_withdraw.py`), a keyless node spending each kind of close
output only to its own address and within its device's payment limit
(`test_close_output_spend.py`, on Bitcoin regtest too, with the redirected spend forced into a
block there; `SEQLN_DEVICE=wasm` runs the keyless tests on the browser build), a keyless node
whose device moves what a close paid it to the node's own address and funds a channel from it,
and refuses that coin's spend to any other address (`test_withdrawal_rule.py`, on Bitcoin
regtest too, with the redirected spend and the redirected funding forced into a block there), a
keyless node
started on a version-1 store, whose device signs no step of the channels in it while the hub
closes them, moves what the closes paid it to its own address, and pays both ways over a channel
opened afterwards (`test_predating_store.py`), a breach of an asset channel with a pending HTLC
answered by `speculad` while the victim is offline, also once the node has delisted the channel's
asset, with the fee paid from another asset the tower holds, and one the cheater races with its
HTLC-success or HTLC-timeout transaction, whose output the tower takes (`test_watchtower.py`), a keyless node, as
either side of a channel, closing it and restarting with it closing, closing cooperatively to an address
of its wallet outside the node that the device was given, and falling back to a unilateral close
when the device refuses the address (`test_keyless_close.py`), a
keyless node whose device approves an invoice against the limit of the asset it names, paying
in one asset while another's limit is spent (`test_keyless_invoice_asset.py`), a
keyless node paying and receiving payments trimmed as dust with nothing refused, and one whose
host misstates its balance in its own database, which has its device refuse the next commitment,
and which closes unilaterally on the balance the device tracked
(`test_keyless_balance.py`), a
keyless node whose device, moved onto an older store, refuses its closing transaction, at start
in each closing state and after `close` times out, and one with an HTLC on chain
(`test_keyless_start.py`, which runs on Bitcoin regtest too, with `TEST_NETWORK=regtest`), a
keyless node whose device takes seconds to answer `SIGN_WITHDRAWAL`, `SIGN_INVOICE`,
`PREAPPROVE_INVOICE_CHECK`, and `DERIVE_SECRET`, keeping `getinfo` and `listfunds` immediate while
signing is in flight, answering `newaddr` and `listaddresses` locally in the proxy without device
traffic, and handling concurrent `signpsbt`/`invoice` requests and disconnected RPC clients cleanly
(`test_keyless_async_hsm.py`, on Bitcoin regtest too), the
fees of channels in assets of any value and between peers that value an asset differently
(`test_fee_market.py`), a channel in the Sequence token naming its asset in
`listpeerchannels` like any other, and a hold in it (`test_channel_asset.py`),
the asset plugins see on an HTLC, with `holdinvoice-seq` holding only the asset it was
registered in, across a restart, and accepted only once the parts it holds reach its amount,
a part short of it failed back with `mpp_timeout` at the hold's timeout (`test_hold_asset.py`), and the asset an invoice names in its
`a` field: under its signature, required on decode, refused at creation without a channel in it,
and the only asset its route hints are in (`test_invoice_asset.py`; `common/test/run-bolt11.c`
covers the field's encoding and its meaning on Bitcoin), the asset a BOLT12 offer names: carried
into the invoice under its signature and recorded by the payee, asked of the caller when the
node's channels do not decide it, an invoice paid over a channel in another asset refused by the
payee, an invoice recorded with no asset never paid, and an invoice request naming the asset
its maker pays in (`test_bolt12_asset.py`; `common/test/run-bolt12_asset.c` covers the field's
encoding, the decoders' rule on a Sequentia chain and on every other, and the signature over it;
`lightningd/test/run-invoice-check_payment.c` covers what a payment's asset is held to on each
kind of chain), an invoice for another network decoded
`valid: false` with both networks named, on Bitcoin regtest too (`test_decode_network.py`), and
route finding in that asset: a payer
with channels in two assets paying each invoice in its own, to a direct peer as well as over two
hops, `getroute` in one asset, an unannounced first hop, and an invoice in an asset the payer
cannot send refused with no HTLC offered anywhere, and a route whose first hop carries less than
it delivers sent by the payer and refused at the asset boundary by the next hop
(`test_asset_routing.py`), and a multi-part
payment split over two channels in its asset beside a larger one in another, a payment beyond what
the payer can spend in the asset failing with every part it offered in that asset, and keysend in
an asset, one hop and two, refused when the payer must name the asset or no route in it exists
(`test_asset_mpp_keysend.py`), and a payment converted through one quoting node: both HTLCs
settled on one preimage with the three nodes' books equal to the quote, an HTLC one atom off the
quote, a quote past its expiry and a quote used twice refused with nothing sent on, a payee that
fails the payment failing both HTLCs, the cap on open forwards per asset, the Sequence token as
one leg like any other, a restart of the quoting node mid-forward, lightningd refusing the
same route without the plugin, and a payment locked for 5,000 blocks paid under
`crossassetpay`'s default `maxdelay` (`test_crossasset_forward.py`), and a payer's default
`maxdelay`, the network's own cap: an invoice with a final lock time of 5,000 blocks paid by
a default `pay`, and returned by `getroute` and askrene's `getroutes`, on Sequentia and
refused on Bitcoin regtest (`test_pay_maxdelay.py`, on Bitcoin regtest too), and a channel in the
Sequence token or in an issued asset funded by one transaction from a wallet outside the node:
`fundchannel_complete` given it blinded and unsigned, its txid unchanged by the signatures the
wallet adds after the peer has signed the first commitment, and the channel paid over and closed
to the node, which held nothing; with `fundchannel_complete` accepting a funding output worth less
than the channel, which the funder must therefore check itself (`test_external_funding.py`), and
the taproot-covenant channel type (section 5b): chosen only when both peers offer it, paid over
both ways, an HTLC in flight at a force-close claimed by its covenant past its CLTV with the fee
from a coin in another asset and claimed with its preimage, the peer's claims on the closer's
commitment by either leaf, a revoked commitment punished by the victim and, while the victim is
offline, by `speculad`, a node back from being away that builds no claim of an HTLC output the
peer took in the commitment's own block, and a keyless node whose device signs the commitments, the claim and its
fee coin, and the sweeps, refusing nothing (`test_taproot_covenant.py`), and point-locked HTLCs
(section 5c): a payment over two hops whose every HTLC is locked to its own point, none of them
the invoice's point or hash, settled after the forwarder restarts mid-payment, with a
hash-locked payment beside it to a payee that takes no point locks; a point invoice paid by its
hash through a hop that takes none; a point invoice paid by its hash, by `pay` and by `xpay`,
over a channel of an older type between two nodes that both take point locks, with nothing
point-locked sent; a point-locked payment that takes the dearer route over taproot-covenant
channels rather than the cheaper one whose first channel is older; a route whose second channel
is older, refused there and paid by hash over the same channels; and a point-locked HTLC claimed
on chain with its scalar,
which the forwarder reads from the witness to settle the payment upstream
(`test_point_locks.py`), and the provider-signed credit (section 5d): two invoices of the
provider paid for the holder, a cumulative note for each, a forged note refused, the provider's
node refusing to pay its balance below the note, the holder's commitment dropped and the latest
note claimed from it with the fee in another asset, the rest swept by the provider after its
delay; a mutual close paying the holder the note; a provider that forgets its notes, whose close
without them the holder will not sign, and whose own commitment the holder claims from; the same
provider's HTLC below the note refused by the holder's channeld; and a keyless holder whose device
is stopped while it is paid twice, then returns, learns the latest note and signs the claim's fee
coin, refusing nothing (`test_credit.py`), and the symmetric channel type (section 5e): chosen
only when both peers offer it, paid over both ways; a unilateral close while the peer is away
whose kickoff, update and settlement each take their fee from a coin in another asset, and pay
each side its balance; a stale state, published and mined by a peer that kept it while the
other was away, replaced by the latest one when that side returns within the delay, and the
latest split settled; HTLCs in flight claimed from the settlement by their SUCCESS leaf with the
preimage, and by their TIMEOUT leaf after the expiry; a mutual close; and, with the victim
offline, `speculad` holding only its store replacing the stale state by the latest and settling
it after the delay, each with a fee coin from its own wallet in another asset; and a keyless
node whose device signs the kickoff, every state, the revocations, the funding and each stage's
fee coins of a unilateral close, and, holding an HTLC it received, its claim by the SUCCESS leaf,
refusing nothing (`test_symmetric.py`), and its settle clock: a funding whose issuer input
issues one atom of the marker, no token, into the seed, which the accepter checks once mined
before the channel opens and is paid both ways, and a funding issuing two atoms, which the
accepter refuses, forgetting the channel before it locks in; on chain, a unilateral close by the
kickoff with the seed, an update holding the marker at the lock time floor and the settle with
the clock once the delay since the kickoff has passed; a stale state replaced by the latest
before the clock runs out; an HTLC that must outlive one delay and 12 blocks, and one claimed
from a clock settle's settlement by its SUCCESS leaf (`test_symmetric_clock.py`), and
factory channels (section 5f): one output opening
four channels, two of them paid both ways while the other two members are offline, one member's
unilateral exit (the split, its state over its KO, the settlement, each with a fee coin in
another asset) while the other three channels stay open on their KOs and are paid again, the
offline members included once they return; the hub's stale state over a member's KO, mined while
that member is away, replaced by the member's latest when it returns; and a split mined in a
block whose Bitcoin anchor is reorganised away, mined again, and the exit carried on from it;
and, with the member offline, `speculad` holding only its store walking from the factory output
to its KO, replacing the hub's stale state there by the latest and settling it, each with a fee
coin from its own wallet (`test_sym_factory.py`); and channels of several assets (section 5g):
a channel of GOLD and SILV, a payment in each and back, a swap of one for the other as one
update that the peer's `sym_swap` plugin took, one it refused and one with no plugin to take it,
and the balances kept over a restart; a unilateral close kicking off each lane, putting the
latest state over each and settling both in one transaction; and, with the payee offline, the
payer's stale state over both lanes, which `speculad` holding only the payee's store replaces on
each lane in its own asset, before the payee, back online, settles both
(`test_sym_lanes.py`). They need `sequentiad`, `sequentia-cli`
and a Bitcoin Core `bitcoind` on `PATH`, and the keyless tests need the device signer built
(`cargo build --release` in `contrib/seqln-signer`, or `SEQLN_SIGNER=/path/to/seqln-signer`).
The test plugins run under the `python3` on `PATH`, which needs the `pyln` packages, so the
`uv` environment's `bin` goes first:

```sh
PATH=$PWD/.venv/bin:/path/to/bitcoin/bin:/path/to/Sequentia/src:$PATH TEST_NETWORK=sequentia-regtest \
  python3 -m pytest tests/sequentia/
```

Live-chain scripts:

- `tests/sequentia/validate_live_blocks.py`: reimplements the anchored-header parse
  byte-for-byte and checks recomputed block hashes across a sample of live blocks.
- `tests/sequentia/verify_block_parse.py`: single-block parser regression.
- `tests/sequentia/verify_certified_frontier.py`: mirrors the bcli frontier walk (healthy chain,
  walk mechanics, synthetic uncertified suffix).
- `tests/sequentia/verify_anchor_burial.py`: checks the bounded burial walk against a brute-force
  oracle over real anchor heights plus boundary cases.

These four point at any reachable Sequentia node via `ELEMCLI` (path to `sequentia-cli`, the
default) and `SEQ_RPC_{HOST,PORT,USER,PASS}` environment variables; no host or credential is
baked into the repo.

Signer tests: `cargo test` in `contrib/seqln-signer/` and `cargo check` in
`contrib/seqln-signer/wasm/` for the browser build (CI runs both in `check-compiled-source`), plus
the byte-exact conformance harness and WASM test scripts (see that README).

There is no `bitcoin/test/run-*.c` unit test for the anchored header; the Python scripts are the
regression.

### Development checks and coupled files

- **Static and unit checks**: run `make check-source` and `make check-units` before merging to
  `sequentia-stable`; CI runs both.
- **Wire format patches**: adding a wire field requires updating both its CSV (`wire/peer_wire.csv`
  or `wire/onion_wire.csv`) and its extraction patch (`wire/extracted_peer_90_sequentia.patch` or
  `wire/extracted_onion_90_sequentia.patch`). `make check-wire-format` (part of `check-source`,
  using the BOLT repository at `BOLTDIR`) rebuilds the CSVs from the BOLTs and the
  `wire/extracted_*.patch` files in name order and fails on any difference. Keep wire encodings
  backward-compatible so existing and updated daemons interoperate.
- **Unit-test mocks**: changing a wire message or a mock requires regenerating its stubs with
  `make update-mocks/<test>.c`.
- **Coupled tests**: changing the device store version also requires updating
  `tests/sequentia/test_keyless_start.py`; adding a database migration requires updating the
  rollback list in `tests/sequentia/test_asset_withdraw.py`; changing `listpeerchannels` or other
  SQL-backed RPC schemas requires updating `tests/test_plugin.py` (`test_sql`).

## Known hazards and limitations

Each verified present in the code as of 2026-07-08:

1. **Dual-funded (v2) opens and splicing are not asset-aware.** `amount_asset_to_sat()` still
   asserts the policy asset (`common/amount.c`), and the interactive-tx path calls it on arbitrary
   PSBT outputs (`common/interactivetx.c`, `openingd/dualopend.c`), so a non-policy output there
   aborts the daemon. Asset channels must use the ordinary single-funder `fundchannel`.
2. **Payment paths other than `pay` and `keysend` are asset-blind.** xpay, askrene and renepay
   know no asset, and read none from an invoice, BOLT11 or BOLT12: a payment they send in another
   asset is refused by the payee. Use `pay`, which pays in the asset the invoice names, or `keysend asset=`. A plugin that settles
   HTLCs itself must check the `asset` the `htlc_accepted` hook names, as
   `contrib/holdinvoice-seq` and `contrib/crossasset-seq` do.
3. **Mainnet chainparams are placeholders.** All-zero genesis, NULL fee asset; the `sequentia`
   network entry must not be used.
4. **Committee-stall fail-open.** If every header in the search is legacy and none
   is certified, bcli reports the raw tip with a warning. Operators should monitor for it.
5. **Penalty across an induced anchor reorg is untested.** Open, payment and mutual close of an
   issued-asset channel, and a breach of one answered by `speculad`, run in `tests/sequentia/`,
   and force-close resolution has been exercised on the testnet, but no test covers a penalty
   across a Bitcoin-anchor tail truncation.
6. **`speculad` needs a fee coin in an asset the node accepts.** Its fee wallet must hold at
   least one P2WPKH coin in an accepted asset, large enough for the fee of every output of one
   breach; while it holds none, a breach goes unanswered (the tower logs it and retries each
   round), and the cheater's delayed outputs become spendable after the channel's delay.
7. **Policy-asset asserts abort `lightningd` on asset channels.** Reading an output amount with a
   policy-asset-asserting helper (such as `amount_asset_to_sat()`) on an asset-denominated channel
   triggers `SIGABRT` in `lightningd` on both sides as soon as a commitment is negotiated. Read
   output amounts asset-agnostically.
8. **Subdaemon version mismatches put `lightningd` in a restart loop.** A node's `lightningd` and
   all of its subdaemons must come from the exact same build. Each subdaemon reports its version
   string, and on a mismatch `lightningd` logs `"version ... : restarting"` (`lightningd/subd.c`)
   and re-execs itself.
9. **A subdaemon crashing at init leaves an unowned channel.** `listpeerchannels` still reports
   `CHANNELD_NORMAL` and a connected peer, but the `owner` field is missing and payment attempts
   fail with `"unowned"` or `"First peer not ready"`. Check `owner` first when a channel stops
   working after a restart.
10. **`fundchannel_complete` does not verify funding amounts on Sequentia.** Elements/Sequentia
    PSBTs do not give `fundchannel_complete` a value to check the funding output against, so it
    accepts a 2-of-2 output worth less than the channel whose commitments cannot spend it. Callers
    supplying an externally built funding transaction must verify the output's amount and asset
    first (`tests/sequentia/test_external_funding.py`).
11. **`contrib/crossasset-seq` must stay loaded while a forward is open.** `forward_htlc()`
    refuses cross-asset forwards as a deliberate backstop; unloading `contrib/crossasset-seq` while
    it holds an open forward causes `lightningd` to fail the incoming HTLC back while the outgoing
    HTLC remains in flight.
