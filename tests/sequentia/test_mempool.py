"""Mempool snapshot races, without starting nodes."""
from bitcoin.rpc import InvalidAddressOrKeyError, JSONRPCError
from mempool import spender_of, wait_mempool_spender
from unittest.mock import Mock, call

import pytest


def missing_tx():
    # python-bitcoinlib selects the exception subclass from the RPC code.
    error = JSONRPCError({'code': -5, 'message': 'No such mempool or blockchain transaction'})
    assert isinstance(error, InvalidAddressOrKeyError)
    return error


def test_spender_of_skips_vanished_tx():
    bitcoind = Mock()
    spender = {'vin': [{'txid': 'parent', 'vout': 0}, {'txid': 'parent', 'vout': 1}]}
    bitcoind.rpc.getrawtransaction.side_effect = [missing_tx(), spender]

    assert spender_of(bitcoind, 'parent', 1, ['gone', 'live']) == (spender, 1)
    assert bitcoind.rpc.getrawtransaction.call_args_list == [call('gone', 1), call('live', 1)]


def test_wait_mempool_spender_finds_replacement_on_next_poll():
    bitcoind = Mock()
    spender = {'vin': [{'txid': 'parent', 'vout': 1}]}
    bitcoind.rpc.getrawmempool.side_effect = [['gone'], ['replacement']]
    bitcoind.rpc.getrawtransaction.side_effect = [missing_tx(), spender]

    assert wait_mempool_spender(bitcoind, 'parent') == spender
    assert bitcoind.rpc.getrawtransaction.call_args_list == [call('gone', 1), call('replacement', 1)]


def test_spender_of_raises_other_rpc_code():
    bitcoind = Mock()
    error = missing_tx()
    error.error['code'] = -8
    bitcoind.rpc.getrawtransaction.side_effect = error
    with pytest.raises(InvalidAddressOrKeyError) as exc:
        spender_of(bitcoind, 'parent', 1, ['bad'])
    assert exc.value is error


def test_spender_of_raises_unrelated_error():
    bitcoind = Mock()
    bitcoind.rpc.getrawtransaction.side_effect = ConnectionError('disconnected')
    with pytest.raises(ConnectionError, match='disconnected'):
        spender_of(bitcoind, 'parent', 1, ['bad'])


def test_spender_of_raises_for_missing_confirmed_tx():
    bitcoind = Mock()
    bitcoind.rpc.getrawtransaction.side_effect = missing_tx()
    with pytest.raises(InvalidAddressOrKeyError):
        spender_of(bitcoind, 'parent', 1, ['mined'], confirmed=True)
