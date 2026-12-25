#include "config.h"
#include <assert.h>
#include <bitcoin/chainparams.h>
#include <ccan/array_size/array_size.h>
#include <ccan/tal/str/str.h>

/* Version codes for BIP32 extended keys in libwally-core.
 * Stolen from wally_bip32.h in libwally-core*/
#define BIP32_VER_MAIN_PUBLIC  0x0488B21E
#define BIP32_VER_MAIN_PRIVATE 0x0488ADE4
#define BIP32_VER_TEST_PUBLIC  0x043587CF
#define BIP32_VER_TEST_PRIVATE 0x04358394
#define BIP32_VER_SIGT_PUBLIC  0x043587CF
#define BIP32_VER_SIGT_PRIVATE 0x04358394

static u8 liquid_fee_asset[] = {
    0x01, 0x6d, 0x52, 0x1c, 0x38, 0xec, 0x1e, 0xa1, 0x57, 0x34, 0xae,
    0x22, 0xb7, 0xc4, 0x60, 0x64, 0x41, 0x28, 0x29, 0xc0, 0xd0, 0x57,
    0x9f, 0x0a, 0x71, 0x3d, 0x1c, 0x04, 0xed, 0xe9, 0x79, 0x02, 0x6f,
};

static u8 liquid_regtest_fee_asset[] = {
    0x01, 0x5c, 0xe7, 0xb9, 0x63, 0xd3, 0x7f, 0x8f, 0x2d, 0x51, 0xca,
    0xfb, 0xba, 0x92, 0x8a, 0xaa, 0x9e, 0x22, 0x0b, 0x8b, 0xbc, 0x66,
    0x05, 0x71, 0x49, 0x9c, 0x03, 0x62, 0x8a, 0x38, 0x51, 0xb8, 0xce,
};

/* SEQUENTIA testnet policy (Sequence-token) asset: 0x01 explicit prefix
 * followed by the asset id in INTERNAL (reversed-display) byte order, matching
 * CLN's L-BTC convention (liquid_fee_asset above is likewise the reverse of the
 * displayed L-BTC id).  wally_tx_output_get_amount() returns the asset in this
 * internal order, and amount_asset_is_main() memcmp's it against fee_asset_tag;
 * using display order here made every policy-asset output invisible to the
 * wallet.  Display id (dumpassetlabels "bitcoin") =
 * c8eccacf...2fae3e40; reversed below. */
static u8 sequentia_testnet_fee_asset[] = {
    0x01, 0x40, 0x3e, 0xae, 0x2f, 0x55, 0x87, 0x86, 0x4d, 0x10, 0xe2,
    0xb0, 0x38, 0x6c, 0x6e, 0xc3, 0x1c, 0x10, 0x19, 0x83, 0x4d, 0x43,
    0x1e, 0xd3, 0x1c, 0x93, 0xe1, 0x53, 0x09, 0xcf, 0xca, 0xec, 0xc8,
};

/* SEQUENTIA regtest policy asset, same convention as above.  A custom chain
 * derives its policy asset from its own arguments, so this is the asset of
 * the chain the test harness starts (SequentiaD in
 * contrib/pyln-testing/pyln/testing/utils.py); the harness refuses to run if
 * the node reports a different one.  Display id
 * 4d1b177ce67c24263c8a8f756b4e3525ec16fa5dd225e333c1d2d3d3ffe5e57f. */
static u8 sequentia_regtest_fee_asset[] = {
    0x01, 0x7f, 0xe5, 0xe5, 0xff, 0xd3, 0xd3, 0xd2, 0xc1, 0x33, 0xe3,
    0x25, 0xd2, 0x5d, 0xfa, 0x16, 0xec, 0x25, 0x35, 0x4e, 0x6b, 0x75,
    0x8f, 0x8a, 0x3c, 0x26, 0x24, 0x7c, 0xe6, 0x7c, 0x17, 0x1b, 0x4d,
};

const struct chainparams networks[] = {
    {.network_name = "bitcoin",
     .onchain_hrp = "bc",
     .lightning_hrp = "bc",
     .bip70_name = "main",
     .genesis_blockhash = {{{.u.u8 = {0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3,
				      0x72, 0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63,
				      0xf7, 0x4f, 0x93, 0x1e, 0x83, 0x65, 0xe1,
				      0x5a, 0x08, 0x9c, 0x68, 0xd6, 0x19, 0x00,
				      0x00, 0x00, 0x00, 0x00}}}},
     .rpc_port = 8332,
     .ln_port = 9735,
     .cli = "bitcoin-cli",
     .cli_args = NULL,
     .cli_min_supported_version = 150000,
     .dust_limit = { 546 },
     /* BOLT #2:
      *
      * The sending node:
      *...
      *   - MUST set `funding_satoshis` to less than 2^24 satoshi.
      */
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     /* "Lightning Charge Powers Developers & Blockstream Store" */
     .when_lightning_became_cool = 504500,
     .p2pkh_version = 0,
     .p2sh_version = 5,
     .testnet = false,
     .fee_asset_tag = NULL,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_MAIN_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_MAIN_PRIVATE},
     .is_elements = false,
     .coinbase_maturity = 100},
    {.network_name = "regtest",
     .onchain_hrp = "bcrt",
     .lightning_hrp = "bcrt",
     .bip70_name = "regtest",
     .genesis_blockhash = {{{.u.u8 = {0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b,
				      0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb,
				      0x5b, 0xbf, 0x28, 0xc3, 0x4f, 0x3a, 0x5e,
				      0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c,
				      0xf1, 0x88, 0x91, 0x0f}}}},
     .rpc_port = 18443,
     .ln_port = 19846,
     .cli = "bitcoin-cli",
     .cli_args = "-regtest",
     .cli_min_supported_version = 150000,
     .dust_limit = { 546 },
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 111,
     .p2sh_version = 196,
     .testnet = true,
     .fee_asset_tag = NULL,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_TEST_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_TEST_PRIVATE},
     .is_elements = false,
     .coinbase_maturity = 100},
    {.network_name = "signet",
     .onchain_hrp = "tb",
     .lightning_hrp = "tbs",
     .bip70_name = "signet",
     // 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6
     .genesis_blockhash = {{{.u.u8 = {0xf6, 0x1e, 0xee, 0x3b, 0x63, 0xa3, 0x80,
				      0xa4, 0x77, 0xa0, 0x63, 0xaf, 0x32, 0xb2,
				      0xbb, 0xc9, 0x7c, 0x9f, 0xf9, 0xf0, 0x1f,
				      0x2c, 0x42, 0x25, 0xe9, 0x73, 0x98, 0x81,
				      0x08, 0x00, 0x00, 0x00}}}},
     .rpc_port = 38332,
     .ln_port = 39735,
     .cli = "bitcoin-cli",
     .cli_args = "-signet",
     .cli_min_supported_version = 150000,
     .dust_limit = { 546 },
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 111,
     .p2sh_version = 196,
     .testnet = true,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_SIGT_PUBLIC, .bip32_privkey_version = BIP32_VER_SIGT_PRIVATE},
     .is_elements = false,
     .coinbase_maturity = 100,
    },
    {.network_name = "testnet",
     .onchain_hrp = "tb",
     .lightning_hrp = "tb",
     .bip70_name = "test",
     .genesis_blockhash = {{{.u.u8 = {0x43, 0x49, 0x7f, 0xd7, 0xf8, 0x26, 0x95,
				      0x71, 0x08, 0xf4, 0xa3, 0x0f, 0xd9, 0xce,
				      0xc3, 0xae, 0xba, 0x79, 0x97, 0x20, 0x84,
				      0xe9, 0x0e, 0xad, 0x01, 0xea, 0x33, 0x09,
				      0x00, 0x00, 0x00, 0x00}}}},
     .rpc_port = 18332,
     .ln_port = 19735,
     .cli = "bitcoin-cli",
     .cli_args = "-testnet",
     .cli_min_supported_version = 150000,
     .dust_limit = { 546 },
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .p2pkh_version = 111,
     .p2sh_version = 196,
     .testnet = true,
     .fee_asset_tag = NULL,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_TEST_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_TEST_PRIVATE},
     .is_elements = false,
     .coinbase_maturity = 100},
    {.network_name = "testnet4",
     .onchain_hrp = "tb",
     .lightning_hrp = "tb",
     .bip70_name = "testnet4",
     // 00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043
     .genesis_blockhash = {{{.u.u8 = {0x43, 0xf0, 0x8b, 0xda, 0xb0, 0x50, 0xe3,
				      0x5b, 0x56, 0x7c, 0x86, 0x4b, 0x91, 0xf4,
				      0x7f, 0x50, 0xae, 0x72, 0x5a, 0xe2, 0xde,
				      0x53, 0xbc, 0xfb, 0xba, 0xf2, 0x84, 0xda,
				      0x00, 0x00, 0x00, 0x00}}}},
     .rpc_port = 48332,
     .ln_port = 49735,
     .cli = "bitcoin-cli",
     .cli_args = "-testnet4",
     .cli_min_supported_version = 150000,
     .dust_limit = { 546 },
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .p2pkh_version = 111,
     .p2sh_version = 196,
     .testnet = true,
     .fee_asset_tag = NULL,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_TEST_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_TEST_PRIVATE},
     .is_elements = false,
     .coinbase_maturity = 100},
    {.network_name = "liquid-regtest",
     .onchain_hrp = "ert",
     .lightning_hrp = "ert",
     .bip70_name = "liquid-regtest",
     .genesis_blockhash = {{{.u.u8 = {0x9f, 0x87, 0xeb, 0x58, 0x0b, 0x9e, 0x5f,
				      0x11, 0xdc, 0x21, 0x1e, 0x9f, 0xb6, 0x6a,
				      0xbb, 0x36, 0x99, 0x99, 0x90, 0x44, 0xf8,
				      0xfe, 0x14, 0x68, 0x01, 0x16, 0x23, 0x93,
				      0x36, 0x42, 0x86, 0xc6}}}},
     .rpc_port = 19332,
     .ln_port = 20735,
     .cli = "elements-cli",
     .cli_args = "-chain=liquid-regtest",
     .dust_limit = {546},
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 91,
     .p2sh_version = 75,
     .testnet = true,
     .fee_asset_tag = liquid_regtest_fee_asset,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_TEST_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_TEST_PRIVATE},
     .is_elements = true,
     .coinbase_maturity = 100},
    {.network_name = "liquid",
     .onchain_hrp = "ex",
     .lightning_hrp = "ex",
     .bip70_name = "liquidv1",
     .genesis_blockhash = {{{.u.u8 = {0x14, 0x66, 0x27, 0x58, 0x36, 0x22, 0x0d,
				      0xb2, 0x94, 0x4c, 0xa0, 0x59, 0xa3, 0xa1,
				      0x0e, 0xf6, 0xfd, 0x2e, 0xa6, 0x84, 0xb0,
				      0x68, 0x8d, 0x2c, 0x37, 0x92, 0x96, 0x88,
				      0x8a, 0x20, 0x60, 0x03}}}},
     .rpc_port = 7041,
     .ln_port = 9735,
     .cli = "elements-cli",
     .cli_args = "-chain=liquidv1",
     .dust_limit = {546},
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 57,
     .p2sh_version = 39,
     .testnet = false,
     .fee_asset_tag = liquid_fee_asset,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_MAIN_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_MAIN_PRIVATE},
     .is_elements = true,
     .coinbase_maturity = 100},
    /* SEQUENTIA testnet (the live network).  Elements-family, transparent by
     * default; onchain HRP shared with Bitcoin testnet (`tb`), distinct
     * lightning HRP `tsqt` (invoices `lntsqt...`).  bip70_name "test" matches
     * the node's getblockchaininfo.chain; selection is by the unique
     * network_name, so the "test" collision with Bitcoin testnet3 is benign.
     * genesis_blockhash is the live testnet genesis in internal byte order
     * (display ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e,
     * re-genesis 2026-07-05 with the finality-split-fix consensus rules).
     * rpc_port is the node's own RPC port on chain `test` (18776; the node's
     * 18332 is the port it uses to reach its Bitcoin parent); override with
     * --bitcoin-rpcport as needed. */
    {.network_name = "sequentia-testnet",
     .onchain_hrp = "tb",
     .lightning_hrp = "tsqt",
     .bip70_name = "test",
     .genesis_blockhash = {{{.u.u8 = {0x2e, 0xa9, 0x4e, 0xfc, 0x86, 0x20, 0x34, 0x38, 0xf7, 0x03, 0x71, 0x8e, 0xb7, 0xb4, 0x0b, 0x11, 0xe1, 0xd8, 0x05, 0xce, 0x31, 0xfd, 0x00, 0x44, 0xd9, 0x2b, 0x7a, 0xc8, 0x54, 0x1d, 0xd1, 0xdd}}}},
     .rpc_port = 18776,
     .ln_port = 19836,
     .cli = "sequentia-cli",
     .cli_args = "-chain=test",
     .dust_limit = {546},
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 111,
     .p2sh_version = 196,
     .testnet = true,
     .fee_asset_tag = sequentia_testnet_fee_asset,
     .has_anchor_header = true,
     .pos_finality_height = 265500,
     .has_tapscript_introspection = true,
     .coinbase_maturity = 1000,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_TEST_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_TEST_PRIVATE},
     .is_elements = true},
    /* SEQUENTIA regtest: a local custom chain (`sequentiad
     * -chain=sequentia-regtest`) whose headers carry Bitcoin anchors, run
     * beside a Bitcoin Core regtest node as its parent chain.  It exists for
     * the test harness (TEST_NETWORK=sequentia-regtest), which starts the
     * node with the arguments this entry assumes: on-chain HRP `bcrt` (shared
     * with the Bitcoin regtest parent, as `tb` is on the testnet), base58
     * versions 111/196, and the genesis and policy asset those arguments
     * produce.  The lightning HRP `sqrt` gives invoices `lnsqrt...`. */
    {.network_name = "sequentia-regtest",
     .onchain_hrp = "bcrt",
     .lightning_hrp = "sqrt",
     .bip70_name = "sequentia-regtest",
     /* display 48471cda14077e1e1a530e3ae6e90a1cd8b1ae4fa2d2ee326687f2e479972505 */
     .genesis_blockhash = {{{.u.u8 = {0x05, 0x25, 0x97, 0x79, 0xe4, 0xf2, 0x87, 0x66, 0x32, 0xee, 0xd2, 0xa2, 0x4f, 0xae, 0xb1, 0xd8, 0x1c, 0x0a, 0xe9, 0xe6, 0x3a, 0x0e, 0x53, 0x1a, 0x1e, 0x7e, 0x07, 0x14, 0xda, 0x1c, 0x47, 0x48}}}},
     .rpc_port = 18884,
     .ln_port = 19946,
     .cli = "sequentia-cli",
     .cli_args = "-chain=sequentia-regtest",
     .dust_limit = {546},
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 111,
     .p2sh_version = 196,
     .testnet = true,
     .fee_asset_tag = sequentia_regtest_fee_asset,
     .has_anchor_header = true,
     .has_tapscript_introspection = true,
     .coinbase_maturity = 100,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_TEST_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_TEST_PRIVATE},
     .is_elements = true},
    /* SEQUENTIA mainnet.  TODO: fill genesis_blockhash and fee_asset_tag once
     * mainnet launches / the re-genesis fixes real values; onchain HRP `bc`,
     * lightning HRP `sqt` (invoices `lnsqt...`).  Placeholder genesis is
     * all-zero and MUST be replaced before use. */
    {.network_name = "sequentia",
     .onchain_hrp = "bc",
     .lightning_hrp = "sqt",
     .bip70_name = "sequentia",
     .genesis_blockhash = {{{.u.u8 = {0}}}},
     .rpc_port = 7332,
     .ln_port = 9836,
     .cli = "sequentia-cli",
     .cli_args = "-chain=sequentia",
     .dust_limit = {546},
     .max_funding = AMOUNT_SAT_INIT((1 << 24) - 1),
     .max_payment = AMOUNT_MSAT_INIT(0xFFFFFFFFULL),
     .max_supply = AMOUNT_SAT_INIT(2100000000000000),
     .when_lightning_became_cool = 1,
     .p2pkh_version = 0,
     .p2sh_version = 5,
     .testnet = false,
     .fee_asset_tag = NULL, /* TODO: mainnet policy asset */
     .has_anchor_header = true,
     .has_tapscript_introspection = true,
     .coinbase_maturity = 1000,
     .bip32_key_version = {.bip32_pubkey_version = BIP32_VER_MAIN_PUBLIC,
			   .bip32_privkey_version = BIP32_VER_MAIN_PRIVATE},
     .is_elements = true},
};

const struct chainparams *chainparams_for_network(const char *network_name)
{
	for (size_t i = 0; i < ARRAY_SIZE(networks); i++) {
		if (streq(network_name, networks[i].network_name)) {
			return &networks[i];
		}
	}
	return NULL;
}

const struct chainparams *chainparams_by_chainhash(const struct bitcoin_blkid *chain_hash)
{
	for (size_t i = 0; i < ARRAY_SIZE(networks); i++) {
		if (bitcoin_blkid_eq(chain_hash, &networks[i].genesis_blockhash)) {
			return &networks[i];
		}
	}
	return NULL;
}

const struct chainparams *chainparams_by_lightning_hrp(const char *lightning_hrp)
{
	for (size_t i = 0; i < ARRAY_SIZE(networks); i++) {
		if (streq(lightning_hrp, networks[i].lightning_hrp)) {
			return &networks[i];
		}
	}
	return NULL;
}

u32 chainparams_max_htlc_cltv(const struct chainparams *params)
{
	/* BOLT #4:
	 * ## `max_htlc_cltv` Selection
	 *
	 * This ... value is defined as 2016 blocks, based on historical value
	 * deployed by Lightning implementations.
	 */
	/* A plugin evaluates its commands' parameter defaults to describe
	 * them (getmanifest) before init tells it its network: that pass
	 * uses no value, so it gets BOLT #4's. */
	if (!params)
		return 2016;
	return params->has_anchor_header ? 20160 : 2016;
}

const char *chainparams_get_network_names(const tal_t *ctx)
{
    char *networks_string = tal_strdup(ctx, networks[0].network_name);
    for (size_t i = 1; i < ARRAY_SIZE(networks); ++i)
        tal_append_fmt(&networks_string, ", %s", networks[i].network_name);
    return networks_string;
}

int chainparams_get_ln_port(const struct chainparams *params)
{
	assert(params);
	return params->ln_port;
}
