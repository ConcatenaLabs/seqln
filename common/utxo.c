#include "config.h"
#include <common/utxo.h>

size_t utxo_spend_weight(const struct utxo *utxo, size_t min_witness_weight)
{
	size_t witness_weight;
	bool p2sh = (utxo->utxotype == UTXO_P2SH_P2WPKH);

	witness_weight = bitcoin_tx_input_witness_weight(utxo->utxotype);

	/* If the min is less than what we'd use for a 'normal' tx,
	 * we return the value with the greater added/calculated */
	if (witness_weight < min_witness_weight)
		return bitcoin_tx_input_weight(p2sh,
					       min_witness_weight);

	return bitcoin_tx_input_weight(p2sh, witness_weight);
}

u32 utxo_is_immature(const struct chainparams *chainparams,
		     const struct utxo *utxo,
		     u32 blockheight)
{
	assert(chainparams);
	assert(chainparams->coinbase_maturity > 0);

	if (utxo->is_in_coinbase) {
		u64 mature_height;

		/* A block rollback can clear confirmation_height via
		 * ON DELETE SET NULL while preserving is_in_coinbase; treat
		 * an unconfirmed coinbase output as unspendable. */
		if (!utxo->blockheight)
			return UINT32_MAX;

		/* Consensus accepts a spend in block
		 * *utxo->blockheight + coinbase_maturity, so a spend can enter
		 * the mempool once the tip reaches
		 * *utxo->blockheight + coinbase_maturity - 1. */
		mature_height = (u64)*utxo->blockheight
				+ chainparams->coinbase_maturity - 1;
		if (blockheight < mature_height) {
			u64 remaining = mature_height - blockheight;
			return remaining > UINT32_MAX ? UINT32_MAX : (u32)remaining;
		}
		return 0;
	} else {
		/* Non-coinbase outputs are always mature. */
		return 0;
	}
}

const char *utxotype_to_str(enum utxotype utxotype)
{
	switch (utxotype) {
	case UTXO_P2SH_P2WPKH:
		return "p2sh_p2wpkh";
	case UTXO_P2WPKH:
		return "p2wpkh";
	case UTXO_P2WSH_FROM_CLOSE:
		return "p2wsh_from_close";
	case UTXO_P2TR:
		return "p2tr";
	}
	abort();
}
