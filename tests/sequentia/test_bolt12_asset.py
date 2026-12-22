"""The asset in BOLT12 offers and invoices on a Sequentia network.

An offer names the asset its invoices are paid in, in the field
`offer_asset` (TLV type 1000048029: the 32-byte asset id in the order its
hex is displayed).  An invoice request copies the offer's fields and an
invoice the invoice request's, so the field reaches the invoice under its
signature, and the payee records it.  Nothing in an HTLC names an asset: an
invoice is paid only over a channel in the asset it names, and one that
names none is not paid at all.  Run with TEST_NETWORK=sequentia-regtest
(README.md, "Testing").
"""
from fixtures import *  # noqa: F401,F403
from pyln.client import RpcError
from pyln.proto.bech32 import CHARSET
from utils import TEST_NETWORK, only_one, wait_for

import pytest

pytestmark = pytest.mark.skipif(TEST_NETWORK != 'sequentia-regtest',
                                reason='needs TEST_NETWORK=sequentia-regtest')

PAR = 10**8
OFFER_ASSET = 1000048029


def fund(bitcoind, node, asset, atoms):
    addr = node.rpc.newaddr('bech32')['bech32']
    return bitcoind.send(addr, atoms, asset)


def open_channel(bitcoind, src, dst, asset, atoms=PAR):
    """src funds a channel to dst in asset and waits for it to be usable."""
    bitcoind.generate_block(1, wait_for_mempool=fund(bitcoind, src, asset, 10 * atoms))
    wait_for(lambda: any(o['status'] == 'confirmed' and o.get('asset') == asset
                         for o in src.rpc.listfunds()['outputs']))
    src.rpc.connect(dst.info['id'], 'localhost', dst.port)
    res = src.rpc.call('fundchannel', {'id': dst.info['id'], 'amount': atoms,
                                       'asset': asset})
    bitcoind.generate_block(1, wait_for_mempool=res['txid'])
    for n, peer in ((src, dst), (dst, src)):
        wait_for(lambda: any(c['state'] == 'CHANNELD_NORMAL'
                             and c.get('channel_asset') == asset
                             for c in n.rpc.listpeerchannels(peer.info['id'])['channels']))


def bigsize(data, off):
    first = data[off]
    if first < 0xfd:
        return first, off + 1
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}[first]
    return int.from_bytes(data[off + 1:off + 1 + size], 'big'), off + 1 + size


def to_bigsize(val):
    if val < 0xfd:
        return bytes([val])
    for first, size in ((0xfd, 2), (0xfe, 4), (0xff, 8)):
        if val < 1 << (8 * size):
            return bytes([first]) + val.to_bytes(size, 'big')


def tlvs(bolt12):
    """A BOLT12 string's prefix and its fields, as (type, value) pairs."""
    hrp, data = bolt12.split('1', 1)
    bits = ''.join(format(CHARSET.find(c), '05b') for c in data)
    raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) // 8 * 8, 8))
    fields, off = [], 0
    while off < len(raw):
        t, off = bigsize(raw, off)
        ln, off = bigsize(raw, off)
        fields.append((t, raw[off:off + ln]))
        off += ln
    return hrp, fields


def untlvs(hrp, fields):
    """The BOLT12 string of these fields: nothing is signed afresh."""
    raw = b''.join(to_bigsize(t) + to_bigsize(len(v)) + v for t, v in fields)
    bits = ''.join(format(b, '08b') for b in raw)
    bits += '0' * (-len(bits) % 5)
    return hrp + '1' + ''.join(CHARSET[int(bits[i:i + 5], 2)]
                               for i in range(0, len(bits), 5))


def with_asset(bolt12, asset):
    """bolt12 naming another asset (a hex id), or with asset None, none."""
    hrp, fields = tlvs(bolt12)
    assert [t for t, _ in fields].count(OFFER_ASSET) == 1
    return untlvs(hrp, [(t, bytes.fromhex(asset) if t == OFFER_ASSET else v)
                        for t, v in fields
                        if t != OFFER_ASSET or asset is not None])


def test_offer_and_invoice_carry_asset(node_factory, bitcoind):
    """The asset an offer names reaches the invoice under its signature,
    the payee records it, and `pay` pays in it and in nothing else."""
    gold = bitcoind.issue_asset(1000)
    silv = bitcoind.issue_asset(1000)
    bitcoind.set_fee_rates({bitcoind.POLICY_ASSET: PAR, gold: PAR, silv: PAR})
    l1, l2 = node_factory.get_nodes(2)
    open_channel(bitcoind, l1, l2, gold)

    # With none named, the asset of a node whose channels hold one.
    offer = l2.rpc.offer(123_000, 'one gold thing')
    dec = l1.rpc.decode(offer['bolt12'])
    assert dec['valid'] is True
    assert dec['offer_asset'] == gold
    assert 'unknown_offer_tlvs' not in dec

    # The field: the last one, an odd type in the offer's experimental
    # range, holding the asset id as it is displayed.
    hrp, fields = tlvs(offer['bolt12'])
    assert hrp == 'lno'
    assert fields[-1] == (OFFER_ASSET, bytes.fromhex(gold))
    assert OFFER_ASSET % 2 == 1 and 10**9 <= OFFER_ASSET < 2 * 10**9

    # The same goods in another asset are another offer.
    assert (l1.rpc.decode(with_asset(offer['bolt12'], silv))['offer_id']
            != offer['offer_id'])

    inv = l1.rpc.fetchinvoice(offer['bolt12'])['invoice']
    idec = l1.rpc.decode(inv)
    assert idec['valid'] is True
    assert idec['offer_asset'] == gold
    assert idec['offer_id'] == offer['offer_id']
    assert (OFFER_ASSET, bytes.fromhex(gold)) in tlvs(inv)[1]

    # The payee recorded it, with the offer it is for.
    recorded = only_one(l2.rpc.listinvoices(payment_hash=idec['invoice_payment_hash'])['invoices'])
    assert recorded['asset'] == gold
    assert recorded['local_offer_id'] == offer['offer_id']
    assert recorded['status'] == 'unpaid'

    # The asset is under the invoice's signature: the same invoice naming
    # silver is not l2's, and one naming nothing is no invoice here.
    with pytest.raises(RpcError, match=r'Invalid signature'):
        l1.rpc.decode(with_asset(inv, silv))
    with pytest.raises(RpcError, match=r'Invalid bolt12: Invalid signature'):
        l1.rpc.call('pay', {'bolt11': with_asset(inv, silv)})
    with pytest.raises(RpcError, match=r'offer_asset: missing: on sequentia-regtest'
                                       r' it must name the asset to be paid in'):
        l1.rpc.decode(with_asset(inv, None))
    for asset in (gold, silv):
        with pytest.raises(RpcError, match=r'Invalid bolt12: offer_asset: missing'):
            l1.rpc.call('pay', {'bolt11': with_asset(inv, None), 'asset': asset})

    # `asset=` may repeat the invoice's asset, never contradict it.
    with pytest.raises(RpcError, match=r'The invoice is to be paid in asset {}, not {}'
                       .format(gold, silv)):
        l1.rpc.call('pay', {'bolt11': inv, 'asset': silv})
    assert l1.rpc.listsendpays()['payments'] == []

    l1.rpc.call('pay', {'bolt11': inv, 'asset': gold})
    paid = only_one(l2.rpc.listinvoices(payment_hash=idec['invoice_payment_hash'])['invoices'])
    assert paid['status'] == 'paid'
    assert paid['asset'] == gold
    assert paid['amount_received_msat'] == 123_000

    # An offer that names no asset is not one a Sequentia node answers.
    bare = with_asset(offer['bolt12'], None)
    with pytest.raises(RpcError, match=r'offer_asset: missing'):
        l1.rpc.decode(bare)
    with pytest.raises(RpcError, match=r'offer_asset: missing'):
        l1.rpc.fetchinvoice(bare)
    # Nor one whose field is not an asset id.
    hrp, fields = tlvs(offer['bolt12'])
    short = untlvs(hrp, [(t, v[:31] if t == OFFER_ASSET else v) for t, v in fields])
    with pytest.raises(RpcError, match=r'offer_asset: expected 32 bytes, got 31'):
        l1.rpc.fetchinvoice(short)


def test_offer_asset_default_and_refusal(node_factory, bitcoind):
    """`offer` and `invoicerequest` name the asset of a node whose channels
    hold one; a node with channels in several assets, or none, is asked
    which, as for `invoice`."""
    gold = bitcoind.issue_asset(1000)
    silv = bitcoind.issue_asset(1000)
    bitcoind.set_fee_rates({bitcoind.POLICY_ASSET: PAR, gold: PAR, silv: PAR})
    l1, l2, l3 = node_factory.get_nodes(3)

    # No channel at all: no asset is assumed, the Sequence token included.
    with pytest.raises(RpcError, match=r'no channel that can receive: name the asset'
                                       r' this offer is paid in with asset='):
        l2.rpc.offer(1000, 'none')
    with pytest.raises(RpcError, match=r'no channel that can receive: name the asset'
                                       r' this invoice request is paid in with asset='):
        l2.rpc.invoicerequest(1000, 'none')
    assert l2.rpc.listoffers()['offers'] == []
    with pytest.raises(RpcError, match=r'expected a 32-byte hex asset id'):
        l2.rpc.call('offer', {'amount': 1000, 'description': 'bad', 'asset': gold[:62]})
    named = l2.rpc.call('offer', {'amount': 1000, 'description': 'named', 'asset': silv})
    assert l1.rpc.decode(named['bolt12'])['offer_asset'] == silv

    # One asset: that one, for both.
    open_channel(bitcoind, l1, l2, gold)
    assert l1.rpc.decode(l2.rpc.offer(1000, 'one')['bolt12'])['offer_asset'] == gold
    invreq = l2.rpc.invoicerequest(1000, 'one')['bolt12']
    assert l1.rpc.decode(invreq)['offer_asset'] == gold

    # Two: the caller names it.
    open_channel(bitcoind, l3, l2, silv)
    with pytest.raises(RpcError, match=r'several assets: name the asset this offer'):
        l2.rpc.offer(1000, 'two')
    with pytest.raises(RpcError, match=r'several assets: name the asset this invoice request'):
        l2.rpc.invoicerequest(1000, 'two')
    for asset in (gold, silv):
        offer = l2.rpc.call('offer', {'amount': 1000, 'description': 'two ' + asset,
                                      'asset': asset})
        assert l1.rpc.decode(offer['bolt12'])['offer_asset'] == asset
        invreq = l2.rpc.call('invoicerequest', {'amount': 1000,
                                                'description': 'two ' + asset,
                                                'asset': asset})
        assert l1.rpc.decode(invreq['bolt12'])['offer_asset'] == asset


def test_bolt12_invoice_refuses_other_asset(node_factory, bitcoind):
    """A merchant prices an offer in gold.  A payer whose only channel to it
    holds silver cannot settle the invoice at par in silver: `pay` will not
    send it, and an HTLC that arrives in silver anyway is refused."""
    gold = bitcoind.issue_asset(1000)
    silv = bitcoind.issue_asset(1000)
    bitcoind.set_fee_rates({bitcoind.POLICY_ASSET: PAR, gold: PAR, silv: PAR})
    l1, l2, l3 = node_factory.get_nodes(3)
    open_channel(bitcoind, l1, l2, silv)
    open_channel(bitcoind, l3, l2, gold)

    offer = l2.rpc.call('offer', {'amount': 50_000_000, 'description': 'dear',
                                  'asset': gold})
    inv = l1.rpc.fetchinvoice(offer['bolt12'])['invoice']
    idec = l1.rpc.decode(inv)
    assert idec['offer_asset'] == gold
    payment_hash = idec['invoice_payment_hash']

    def status():
        return only_one(l2.rpc.listinvoices(payment_hash=payment_hash)['invoices'])['status']

    # `pay` reads the asset from the invoice: no silver leaves for it.
    with pytest.raises(RpcError, match=r'cannot send asset {}'.format(gold)):
        l1.rpc.pay(inv)
    with pytest.raises(RpcError, match=r'The invoice is to be paid in asset {}, not {}'
                       .format(gold, silv)):
        l1.rpc.call('pay', {'bolt11': inv, 'asset': silv})
    assert l1.rpc.listsendpays()['payments'] == []

    # xpay routes over channels of any asset, so the amount arrives in
    # silver: the payee refuses it, and the invoice stays unpaid.
    with pytest.raises(RpcError):
        l1.rpc.call('xpay', {'invstring': inv})
    l2.daemon.wait_for_log(r'payment failed: {} paid in asset {}, invoice wants {}'
                           .format(payment_hash, silv, gold))
    assert status() == 'unpaid'
    assert only_one(l2.rpc.listinvoices(payment_hash=payment_hash)['invoices'])['asset'] == gold
    assert all(c['to_us_msat'] == 0 for c in l2.rpc.listpeerchannels()['channels'])

    # In gold it is paid.
    inv3 = l3.rpc.fetchinvoice(offer['bolt12'])['invoice']
    hash3 = l3.rpc.decode(inv3)['invoice_payment_hash']
    l3.rpc.pay(inv3)
    paid = only_one(l2.rpc.listinvoices(payment_hash=hash3)['invoices'])
    assert paid['status'] == 'paid' and paid['asset'] == gold
    assert status() == 'unpaid'


def test_bolt12_invoice_without_asset_is_unpayable(node_factory, bitcoind):
    """An invoice recorded with no asset, as a BOLT12 invoice once was, is
    payable in nothing: a payment in the very asset its offer names is
    refused rather than taken on the payer's word."""
    gold = bitcoind.issue_asset(1000)
    bitcoind.set_fee_rates({bitcoind.POLICY_ASSET: PAR, gold: PAR})
    l1, l2 = node_factory.get_nodes(2, opts={'may_reconnect': True})
    open_channel(bitcoind, l1, l2, gold)

    offer = l2.rpc.offer(77_000, 'old')
    inv = l1.rpc.fetchinvoice(offer['bolt12'])['invoice']
    payment_hash = l1.rpc.decode(inv)['invoice_payment_hash']
    assert only_one(l2.rpc.listinvoices(payment_hash=payment_hash)['invoices'])['asset'] == gold

    l2.stop()
    l2.db_manip("UPDATE invoices SET asset = NULL")
    l2.start()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)
    wait_for(lambda: only_one(l1.rpc.listpeerchannels(l2.info['id'])['channels'])['peer_connected'])
    recorded = only_one(l2.rpc.listinvoices(payment_hash=payment_hash)['invoices'])
    assert 'asset' not in recorded and recorded['status'] == 'unpaid'

    with pytest.raises(RpcError):
        l1.rpc.pay(inv)
    l2.daemon.wait_for_log(r'payment failed: Invoice {} names no asset, so it cannot'
                           r' be paid on sequentia-regtest'.format(payment_hash))
    assert only_one(l2.rpc.listinvoices(payment_hash=payment_hash)['invoices'])['status'] == 'unpaid'

    # A fresh invoice for the same offer names its asset, and is paid.
    inv2 = l1.rpc.fetchinvoice(offer['bolt12'], payer_note='again')['invoice']
    hash2 = l1.rpc.decode(inv2)['invoice_payment_hash']
    assert hash2 != payment_hash
    l1.rpc.pay(inv2)
    paid = only_one(l2.rpc.listinvoices(payment_hash=hash2)['invoices'])
    assert paid['status'] == 'paid' and paid['asset'] == gold


def test_invoicerequest_names_asset(node_factory, bitcoind):
    """An invoice request made without an offer names the asset its maker
    will pay in.  The invoice sent for it names the same one, the payee
    records it, and the request's maker pays it in that asset."""
    gold = bitcoind.issue_asset(1000)
    bitcoind.set_fee_rates({bitcoind.POLICY_ASSET: PAR, gold: PAR})
    l1, l2 = node_factory.get_nodes(2)
    open_channel(bitcoind, l1, l2, gold)

    invreq = l1.rpc.invoicerequest(amount=45_000, description='refund')
    assert l2.rpc.decode(invreq['bolt12'])['offer_asset'] == gold

    # One that names none is refused before any invoice is made for it.
    with pytest.raises(RpcError, match=r'offer_asset: missing'):
        l2.rpc.sendinvoice(invreq=with_asset(invreq['bolt12'], None), label='bare')
    assert l2.rpc.listinvoices()['invoices'] == []

    out = l2.rpc.sendinvoice(invreq=invreq['bolt12'], label='refund')
    assert out['status'] == 'paid'
    assert out['asset'] == gold
    assert out['amount_received_msat'] == 45_000
    assert l2.rpc.decode(out['bolt12'])['offer_asset'] == gold
    assert only_one(l2.rpc.listinvoices('refund')['invoices'])['asset'] == gold
