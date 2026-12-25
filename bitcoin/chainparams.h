#ifndef LIGHTNING_BITCOIN_CHAINPARAMS_H
#define LIGHTNING_BITCOIN_CHAINPARAMS_H

#include "config.h"
#include <bitcoin/block.h>
#include <common/amount.h>
#include <common/bip32.h>

#define ELEMENTS_ASSET_LEN 33

struct chainparams {
	const char *network_name;
	/* Unfortunately starting with signet, we now have diverging
	 * conventions for the "BIP173" Human Readable Part (HRP).
	 * On onchain signet, the HRP is `tb` , but on Lightning
	 * signet the HRP is `tbs`.
	 */
	const char *onchain_hrp;
	const char *lightning_hrp;
	/*'bip70_name' is corresponding to the 'chain' field of
	 * the API 'getblockchaininfo' */
	const char *bip70_name;
	const struct bitcoin_blkid genesis_blockhash;
	const int rpc_port;
	/**
	 * BOLT 1:
	 *
	 * The default TCP port depends on the network used. The most common networks are:
	 *
	 * - Bitcoin mainet with port number 9735 or the corresponding hexadecimal `0x2607`;
	 * - Bitcoin testnet with port number 19735 (`0x4D17`);
	 * - Bitcoin signet with port number 39735 (`0x9B37`).
	 */
	const int ln_port;
	const char *cli;
	const char *cli_args;
	/* The min numeric version of cli supported */
	const u64 cli_min_supported_version;
	const struct amount_sat dust_limit;
	const struct amount_sat max_funding;
	const struct amount_msat max_payment;
	/* Total coins in network */
	const struct amount_sat max_supply;
	const u32 when_lightning_became_cool;
	const u8 p2pkh_version;
	const u8 p2sh_version;

	/* Whether this is a test network or not */
	const bool testnet;

	/* Version codes for BIP32 extended keys in libwally-core*/
	const struct bip32_key_version bip32_key_version;
	const bool is_elements;
	const u8 *fee_asset_tag;
	/* SEQUENTIA: the block header carries a Bitcoin anchor (u32 height +
	 * 32-byte hash) inserted after block_height, committed under
	 * SER_GETHASH.  The block parser must pull+hash those 36 bytes. */
	const bool has_anchor_header;
	/* SEQUENTIA: first block height at which CBlockHeader serializes
	 * proof.pos_witness (CompactSize 0 or 114 bytes) immediately after
	 * proof.solution, excluded from SER_GETHASH.  0 disables. */
	const u32 pos_finality_height;
	/* SEQUENTIA: the chain's tapscript has the Elements introspection
	 * opcodes (OP_INSPECTOUTPUT*, OP_PUSHCURRENTINPUTINDEX, the 64-bit
	 * arithmetic and OP_ECMULSCALARVERIFY), and this fork's channel types
	 * built on them are offered here.  Set on the Sequentia networks.  It
	 * is not implied by is_elements: the Liquid entries leave it unset, as
	 * this fork does not develop against Liquid. */
	const bool has_tapscript_introspection;
	/* Blocks a coinbase output must mature before it can be spent (100 on
	 * Bitcoin, Liquid, and sequentia-regtest; 1000 on sequentia-testnet
	 * and sequentia, matching consensus.coinbase_maturity). */
	const u32 coinbase_maturity;
};

/**
 * chainparams_for_network - Look up blockchain parameters by its name
 */
const struct chainparams *chainparams_for_network(const char *network_name);

/**
 * chainparams_by_bip173 - Helper to get a network by its bip173 name
 *
 * This lets us decode BOLT11 addresses.
 */
const struct chainparams *chainparams_by_lightning_hrp(const char *lightning_hrp);

/**
 * chainparams_by_chainhash - Helper to get a network by its genesis blockhash
 */
const struct chainparams *chainparams_by_chainhash(const struct bitcoin_blkid *chain_hash);

/**
 * chainparams_get_network_names - Produce a comma-separated list of network names
 */
const char *chainparams_get_network_names(const tal_t *ctx);

/**
 * chainparams_get_ln_port - Return the lightning network default port by
 * network if the chainparams is initialized, otherwise 9735 as mock port
 */
int chainparams_get_ln_port(const struct chainparams *params);

/**
 * chainparams_max_htlc_cltv - The most blocks an HTLC may be locked for on
 * this network: lightningd's `max_htlc_cltv`, and the default `maxdelay`
 * a payer allows its payment.  BOLT #4's 2016 blocks are two weeks of
 * Bitcoin's ten-minute blocks; a Sequentia network keeps the two weeks at
 * its one-minute blocks, 20160.  With no params (a plugin before init), 2016.
 */
u32 chainparams_max_htlc_cltv(const struct chainparams *params);
#endif /* LIGHTNING_BITCOIN_CHAINPARAMS_H */
