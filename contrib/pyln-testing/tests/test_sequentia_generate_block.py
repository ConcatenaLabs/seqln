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


@pytest.mark.parametrize('mined', ['late', 'unseen'])
def test_unexpected_transaction_in_empty_block(node, mined):
    node.rpc.getrawmempool.side_effect = [{}, ['late']]
    node.rpc.getblock.return_value = {'tx': ['coinbase', mined]}

    with pytest.raises(RuntimeError, match=f'block.*{mined}'):
        node.generate_block(needfeerate=1000, advance_parent=False)
    node.mine_parent.assert_not_called()
    assert node.rpc.prioritisetransaction.call_args_list == [
        call('late', None, -10**8), call('late', None, 10**8),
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
