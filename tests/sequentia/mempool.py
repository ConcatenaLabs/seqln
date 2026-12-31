"""Transaction lookups for Sequentia tests."""
from bitcoin.rpc import InvalidAddressOrKeyError
from utils import wait_for


def decoded_transactions(bitcoind, txids, *, confirmed=False):
    for txid in txids:
        try:
            tx = bitcoind.rpc.getrawtransaction(txid, 1)
        except InvalidAddressOrKeyError as e:
            # A mempool transaction may have been replaced since getrawmempool.
            if confirmed or e.error.get('code') != -5:
                raise
            continue
        yield tx


def spender_of(bitcoind, txid, n, txids, *, confirmed=False):
    """Return the spender and input index, matching any output if n is None."""
    for tx in decoded_transactions(bitcoind, txids, confirmed=confirmed):
        for i, vin in enumerate(tx['vin']):
            if vin.get('txid') == txid and (n is None or vin.get('vout') == n):
                return tx, i
    return None, None


def wait_mempool_spender(bitcoind, txid, n=None):
    """Return the transaction from the successful poll."""
    spender = None

    def found():
        nonlocal spender
        spender, _ = spender_of(bitcoind, txid, n, bitcoind.rpc.getrawmempool())
        return spender is not None

    wait_for(found)
    return spender
