from unittest.mock import Mock, call

import pytest
from bitcoin.rpc import JSONRPCError
from pyln.testing.utils import SequentiaD


@pytest.fixture
def node():
    node = SequentiaD.__new__(SequentiaD)
    node.reserved_rpcport = None
    node.STAKERS = [('a', None), ('b', None)]
    node.advance_parent = True
    node.rpc = Mock()
    node.mine_parent = node.rpc.mine_parent
    node.rpc.generateposblock.return_value = {'hash': 'block'}
    node.rpc.getblock.return_value = {'tx': ['coinbase']}
    return node


def test_hold_back_late_transactions(node):
    low = {'fees': {'ancestor': 0.000001}, 'ancestorsize': 100}
    node.rpc.getrawmempool.side_effect = [
        {'first': low}, ['first', 'second'], ['first', 'second', 'third'],
    ]
    node.rpc.generateposblock.side_effect = [
        JSONRPCError({'code': -1, 'message': 'ineligible leader'}),
        {'hash': 'block'},
    ]

    assert node.generate_block(1, needfeerate=1000) == ['block']
    assert node.rpc.mock_calls[:9] == [
        call.getrawmempool(True),
        call.prioritisetransaction('first', None, -10**8),
        call.mine_parent(1),
        call.getrawmempool(),
        call.prioritisetransaction('second', None, -10**8),
        call.generateposblock('a', ['b']),
        call.getrawmempool(),
        call.prioritisetransaction('third', None, -10**8),
        call.generateposblock('b', ['a']),
    ]
    assert node.rpc.prioritisetransaction.call_count == 6
    for txid in ('first', 'second', 'third'):
        node.rpc.prioritisetransaction.assert_any_call(txid, None, 10**8)


def test_transaction_arrives_during_generateposblock(node):
    node.rpc.getrawmempool.side_effect = [{}, ['first'], ['first', 'late']]
    node.rpc.generateposblock.side_effect = [{'hash': 'busy'}, {'hash': 'empty'}]
    node.rpc.getblock.side_effect = [{'tx': ['coinbase', 'late']}, {'tx': ['coinbase']}]
    node.rpc.getbestblockhash.return_value = 'busy'

    assert node.generate_block(needfeerate=1000) == ['empty']
    assert node.rpc.mock_calls[:-2] == [
        call.getrawmempool(True),
        call.mine_parent(1),
        call.getrawmempool(),
        call.prioritisetransaction('first', None, -10**8),
        call.generateposblock('a', ['b']),
        call.getblock('busy'),
        call.getbestblockhash(),
        call.invalidateblock('busy'),
        call.prioritisetransaction('late', None, -10**8),
        call.getrawmempool(),
        call.generateposblock('a', ['b']),
        call.getblock('empty'),
    ]
    for txid in ('first', 'late'):
        node.rpc.prioritisetransaction.assert_any_call(txid, None, 10**8)


def test_mined_transaction_loses_its_priority_delta(node):
    node.rpc.getrawmempool.side_effect = [{}, ['held'], ['held']]
    node.rpc.generateposblock.side_effect = [{'hash': 'busy'}, {'hash': 'empty'}]
    node.rpc.getblock.side_effect = [{'tx': ['coinbase', 'held']}, {'tx': ['coinbase']}]
    node.rpc.getbestblockhash.return_value = 'busy'

    assert node.generate_block(needfeerate=1000) == ['empty']
    # Connecting the first block cleared the first hold. Only undo the second.
    assert node.rpc.prioritisetransaction.call_args_list == [
        call('held', None, -10**8),
        call('held', None, -10**8),
        call('held', None, 10**8),
    ]


def test_empty_block_retry_limit(node):
    blocks = ['one', 'two', 'three']
    node.rpc.getrawmempool.side_effect = [{}, ['first'], ['first', 'a'], ['first', 'a', 'b']]
    node.rpc.generateposblock.side_effect = [{'hash': block} for block in blocks]
    node.rpc.getblock.side_effect = [{'tx': ['coinbase', txid]} for txid in ('a', 'b', 'c')]
    node.rpc.getbestblockhash.side_effect = blocks

    with pytest.raises(RuntimeError, match="Expected empty block three.*'c'"):
        node.generate_block(needfeerate=1000, advance_parent=False)
    node.mine_parent.assert_not_called()
    assert node.rpc.invalidateblock.call_args_list == [call(block) for block in blocks]
    assert node.rpc.prioritisetransaction.call_count == 8
    for txid in ('first', 'a', 'b', 'c'):
        node.rpc.prioritisetransaction.assert_any_call(txid, None, -10**8)
        node.rpc.prioritisetransaction.assert_any_call(txid, None, 10**8)


def test_do_not_invalidate_non_tip(node):
    node.rpc.getrawmempool.side_effect = [{}, ['first']]
    node.rpc.getblock.return_value = {'tx': ['coinbase', 'late']}
    node.rpc.getbestblockhash.return_value = 'other'

    with pytest.raises(RuntimeError, match='non-tip block.*late'):
        node.generate_block(needfeerate=1000)
    node.rpc.invalidateblock.assert_not_called()
    assert node.rpc.prioritisetransaction.call_args_list == [
        call('first', None, -10**8), call('first', None, 10**8),
    ]


def test_mine_all_at_threshold(node):
    node.rpc.getrawmempool.return_value = {
        'low': {'fees': {'ancestor': 0.000001}, 'ancestorsize': 100},
        'enough': {'fees': {'ancestor': 0.000004}, 'ancestorsize': 100},
    }
    assert node.generate_block(needfeerate=1000) == ['block']
    assert node.rpc.mock_calls == [
        call.getrawmempool(True), call.mine_parent(1), call.generateposblock('a', ['b']),
    ]


def test_generate_without_needfeerate(node):
    node.rpc.generateposblock.side_effect = [{'hash': 'one'}, {'hash': 'two'}]
    assert node.generate_block(2) == ['one', 'two']
    assert node.rpc.mock_calls == [
        call.mine_parent(1), call.generateposblock('a', ['b']),
        call.mine_parent(1), call.generateposblock('a', ['b']),
    ]
