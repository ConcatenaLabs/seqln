"""A keyless node stays responsive while its device signs RPC requests.

A keyless node sends RPC signing, invoice, preapproval, and secret-derivation
requests over `lightningd`'s asynchronous master HSM connection
(`ld->hsm_async`), and `lightning_hsmd_proxy` answers public-key sanity checks
(`CHECK_PUBKEY`, `CHECK_BIP86_PUBKEY`) locally from the public base keys cached
at `INIT`.

Run with TEST_NETWORK=sequentia-regtest or TEST_NETWORK=regtest.
"""
from concurrent.futures import ThreadPoolExecutor
from fixtures import *  # noqa: F401,F403
from pyln.client import RpcError
from pyln.client.lightning import UnixSocket
from utils import TEST_NETWORK, wait_for

import json
import os
import pytest
import select
import socket
import threading
import time

import test_keyless_close as kc
import test_keyless_start as ks

pytestmark = pytest.mark.skipif(
    TEST_NETWORK not in ('sequentia-regtest', 'regtest'),
    reason='needs TEST_NETWORK=sequentia-regtest or regtest',
)
WASM_PKG = os.path.join(
    os.path.dirname(kc.WASM_DEVICE), '..', 'pkg', 'seqln_signer_wasm.js'
)
needs_device = pytest.mark.skipif(
    not os.path.exists(kc.SIGNER)
    or (kc.DEVICE == 'wasm' and not os.path.exists(WASM_PKG)),
    reason='needs seqln-signer binary (and wasm pkg for SEQLN_DEVICE=wasm)',
)

SEQ = TEST_NETWORK == 'sequentia-regtest'


class DelayingRelay(object):
    """A local TCP relay between the device signer and `hsmd_proxy` that can
    inject an artificial WAN/approval delay on post-handshake requests."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_sock.bind(('127.0.0.1', 0))
        self.listen_sock.listen(8)
        self.port = self.listen_sock.getsockname()[1]
        self.delay_sec = 0.0
        self.in_flight = threading.Event()
        self.stopping = False
        self._conns = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self.stopping = True
        try:
            self.listen_sock.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for s in conns:
            try:
                s.close()
            except OSError:
                pass
        self._thread.join(timeout=5)

    def _accept_loop(self):
        while not self.stopping:
            try:
                r, _, _ = select.select([self.listen_sock], [], [], 0.2)
            except (OSError, ValueError):
                break
            if not r:
                continue
            try:
                dev_sock, _ = self.listen_sock.accept()
            except OSError:
                break
            proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                proxy_sock.connect(('127.0.0.1', self.target_port))
            except OSError:
                dev_sock.close()
                proxy_sock.close()
                continue
            dev_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            proxy_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self._lock:
                self._conns.extend([dev_sock, proxy_sock])
            threading.Thread(
                target=self._pump,
                args=(dev_sock, proxy_sock, False),
                daemon=True,
            ).start()
            threading.Thread(
                target=self._pump,
                args=(proxy_sock, dev_sock, True),
                daemon=True,
            ).start()

    def _pump(self, src, dst, is_request_dir):
        try:
            while not self.stopping:
                data = src.recv(65536)
                if not data:
                    break
                if is_request_dir:
                    delay = self.delay_sec
                    if delay > 0:
                        self.in_flight.set()
                        time.sleep(delay)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass


def keyless_node_with_relay(node_factory, directory, proxy_bin=kc.PROXY):
    """Start a keyless node whose device connects through `DelayingRelay`."""
    proxy_port = kc.free_port()
    relay = DelayingRelay(proxy_port)
    relay.start()
    host_priv, host_pub = kc.genkey()
    dev_priv, dev_pub = kc.genkey()
    device = kc.Device(directory, relay.port, dev_priv, host_pub, trace=True)
    device.start()
    options = {'subdaemon': 'hsmd:' + proxy_bin}
    node = node_factory.get_node(start=False, may_fail=True, options=options)
    op_timeout = '120000' if kc.DEVICE == 'wasm' else '30000'
    node.daemon.env.update({
        'SEQLN_SIGNER_LISTEN': '127.0.0.1:{}'.format(proxy_port),
        'SEQLN_HOST_PRIVKEY': host_priv,
        'SEQLN_SIGNER_PEER_PUBKEY': dev_pub,
        'SEQLN_SIGNER_OP_TIMEOUT_MS': op_timeout,
    })
    node.start()
    return relay, device, node


def make_invoice(node, amount_msat, label, desc, asset):
    if SEQ:
        return node.rpc.call(
            'invoice',
            {
                'amount_msat': amount_msat,
                'label': label,
                'description': desc,
                'asset': asset,
                'allow_unfunded': True,
            },
        )
    return node.rpc.invoice(amount_msat, label, desc)


@needs_device
def test_keyless_async_hsm_responsiveness(node_factory, bitcoind, directory):
    """While the remote device takes seconds to sign a withdrawal or invoice,
    `lightningd` continues answering `getinfo` and `listfunds` immediately,
    `newaddr`/`listaddresses` do not traverse the remote link, concurrent
    signing RPCs complete cleanly, and an abrupt RPC client disconnect while a
    signature is in flight does not desynchronize the HSM queue."""
    asset = bitcoind.POLICY_ASSET if SEQ else None
    if SEQ:
        bitcoind.set_fee_rates({bitcoind.POLICY_ASSET: kc.PAR})

    relay, device, node = keyless_node_with_relay(node_factory, directory)
    try:
        # Fund 3 UTXOs so concurrent PSBT signing tests have distinct coins.
        for _ in range(3):
            ks.fund(bitcoind, node, 5_000_000, asset)

        # 1. Local CHECK_PUBKEY (28) and CHECK_BIP86_PUBKEY (56) in hsmd_proxy:
        #    even with a 3.5s device link delay, newaddr and listaddresses must
        #    return immediately without sending type 28 or 56 to the device.
        chk32_before = device.requests(28)
        chk86_before = device.requests(56)
        relay.delay_sec = 3.5
        t0 = time.monotonic()
        own_dest = node.rpc.newaddr('bech32')['bech32']
        if not SEQ:
            _ = node.rpc.newaddr('p2tr')['p2tr']
        addrs = node.rpc.listaddresses()['addresses']
        addr_elapsed = time.monotonic() - t0
        relay.delay_sec = 0.0
        assert len(addrs) >= 4
        assert addr_elapsed < 0.5, (
            f'newaddr/listaddresses blocked for {addr_elapsed:.3f}s'
        )
        assert device.requests(28) == chk32_before
        assert device.requests(56) == chk86_before

        # 2. Slow SIGN_WITHDRAWAL (7): reproduce #193 directly via `withdraw`.
        sign_w_before = device.requests(7)
        relay.in_flight.clear()
        relay.delay_sec = 3.5

        with ThreadPoolExecutor(max_workers=8) as pool:
            fut_withdraw = pool.submit(node.rpc.withdraw, own_dest, 1_000_000)
            assert relay.in_flight.wait(timeout=10), (
                'SIGN_WITHDRAWAL never reached link'
            )

            t0 = time.monotonic()
            info = node.rpc.getinfo()
            dt_info = time.monotonic() - t0

            t0 = time.monotonic()
            funds = node.rpc.listfunds()
            dt_funds = time.monotonic() - t0

            # Also verify newaddr and listaddresses while SIGN_WITHDRAWAL is
            # actively occupying hsmd_proxy's remote device round-trip.
            t0 = time.monotonic()
            mid_addr = node.rpc.newaddr('bech32')['bech32']
            mid_addrs = node.rpc.listaddresses()['addresses']
            dt_addr_inflight = time.monotonic() - t0

            assert info['id'] == node.info['id']
            assert len(funds['outputs']) >= 3
            assert mid_addr
            assert len(mid_addrs) >= 5
            assert dt_info < 0.5, (
                f'getinfo blocked for {dt_info:.3f}s during withdraw'
            )
            assert dt_funds < 0.5, (
                f'listfunds blocked for {dt_funds:.3f}s during withdraw'
            )
            assert dt_addr_inflight < 0.5, (
                f'newaddr/listaddresses blocked for {dt_addr_inflight:.3f}s '
                f'while SIGN_WITHDRAWAL was in flight'
            )
            assert not fut_withdraw.done(), (
                'withdraw finished before delay elapsed'
            )

            wres = fut_withdraw.result(timeout=30)
            relay.delay_sec = 0.0

        assert 'txid' in wres
        bitcoind.generate_block(1, wait_for_mempool=wres['txid'])
        wait_for(
            lambda: any(
                o['txid'] == wres['txid'] and o['status'] == 'confirmed'
                for o in node.rpc.listfunds()['outputs']
            )
        )
        assert device.requests(7) == sign_w_before + 1

        # 3. Slow SIGN_INVOICE (8), PREAPPROVE_INVOICE_CHECK (51),
        #    DERIVE_SECRET (27), concurrent signpsbt + invoice calls, and
        #    duplicate-label race safety.
        dest1 = node.rpc.newaddr('bech32')['bech32']
        dest2 = node.rpc.newaddr('bech32')['bech32']
        prep1 = node.rpc.txprepare([{dest1: '400000sat'}])
        prep2 = node.rpc.txprepare([{dest2: '450000sat'}])

        sample_inv = make_invoice(
            node, 15_000, 'preapprove-target', 'preapprove', asset
        )

        relay.in_flight.clear()
        relay.delay_sec = 1.5
        with ThreadPoolExecutor(max_workers=8) as pool:
            f_s1 = pool.submit(node.rpc.signpsbt, prep1['psbt'])
            f_s2 = pool.submit(node.rpc.signpsbt, prep2['psbt'])
            f_i1 = pool.submit(
                make_invoice, node, 11_000, 'conc-inv-1', 'd1', asset
            )
            f_i2 = pool.submit(
                make_invoice, node, 22_000, 'conc-inv-2', 'd2', asset
            )
            f_dup1 = pool.submit(
                make_invoice, node, 33_000, 'conc-dup', 'dup1', asset
            )
            f_dup2 = pool.submit(
                make_invoice, node, 44_000, 'conc-dup', 'dup2', asset
            )
            f_pre = pool.submit(
                node.rpc.preapproveinvoice, sample_inv['bolt11']
            )
            f_pks = pool.submit(
                node.rpc.call,
                'preapprovekeysend',
                {
                    'destination': node.info['id'],
                    'payment_hash': '42' * 32,
                    'amount_msat': 10_000,
                },
            )
            f_sinv = pool.submit(
                node.rpc.signinvoice, sample_inv['bolt11']
            )
            f_sec = pool.submit(
                node.rpc.makesecret, string='concurrent-secret'
            )

            assert relay.in_flight.wait(timeout=10)
            tracked = (f_s1, f_s2, f_i1, f_i2, f_pre, f_pks, f_sinv, f_sec)
            while not all(f.done() for f in tracked):
                t0 = time.monotonic()
                _ = node.rpc.getinfo()
                dt_conc = time.monotonic() - t0
                assert dt_conc < 0.5, (
                    f'getinfo blocked for {dt_conc:.3f}s under concurrent ops'
                )
                time.sleep(0.15)

            s1 = f_s1.result(timeout=60)['signed_psbt']
            s2 = f_s2.result(timeout=60)['signed_psbt']
            i1 = f_i1.result(timeout=60)
            i2 = f_i2.result(timeout=60)
            f_pre.result(timeout=60)
            f_pks.result(timeout=60)
            sinv = f_sinv.result(timeout=60)
            sec = f_sec.result(timeout=60)

            dup_ok = 0
            dup_err = 0
            for f in (f_dup1, f_dup2):
                try:
                    f.result(timeout=60)
                    dup_ok += 1
                except RpcError as err:
                    # INVOICE_LABEL_ALREADY_EXISTS == 900
                    assert err.error['code'] == 900
                    dup_err += 1
            relay.delay_sec = 0.0

        assert dup_ok == 1 and dup_err == 1
        assert i1['bolt11'] != i2['bolt11']
        assert sinv['bolt11'] == sample_inv['bolt11']
        assert len(sec['secret']) == 64

        sent1 = node.rpc.sendpsbt(s1)
        sent2 = node.rpc.sendpsbt(s2)
        bitcoind.generate_block(
            1, wait_for_mempool=[sent1['txid'], sent2['txid']]
        )

        # 4. Abrupt JSON-RPC client disconnect while `signpsbt` is in flight:
        #    must discard reply cleanly without crashing or desyncing FIFO.
        wait_for(
            lambda: sum(
                1 for o in node.rpc.listfunds()['outputs']
                if o['status'] == 'confirmed' and not o['reserved']
            ) >= 1
        )
        dest3 = node.rpc.newaddr('bech32')['bech32']
        prep3 = node.rpc.txprepare([{dest3: '300000sat'}])

        relay.in_flight.clear()
        relay.delay_sec = 2.0
        raw_sock = UnixSocket(node.rpc.socket_path)
        req_msg = json.dumps({
            'jsonrpc': '2.0',
            'id': 'disconnect-test-1',
            'method': 'signpsbt',
            'params': {'psbt': prep3['psbt']},
        }).encode('utf-8') + b'\n\n'
        raw_sock.sock.sendall(req_msg)
        assert relay.in_flight.wait(timeout=10)
        # Disconnect client socket before device reply returns.
        raw_sock.close()

        t0 = time.monotonic()
        assert node.rpc.getinfo()['id'] == node.info['id']
        assert time.monotonic() - t0 < 0.5

        # Wait for the delayed in-flight request to finish draining, then check
        # subsequent async HSM commands receive their own matching replies.
        relay.delay_sec = 0.0
        sec_after = node.rpc.makesecret(string='after-disconnect')
        assert len(sec_after['secret']) == 64
        assert sec_after['secret'] != sec['secret']
        signed3 = node.rpc.signpsbt(prep3['psbt'])['signed_psbt']
        sent3 = node.rpc.sendpsbt(signed3)
        bitcoind.generate_block(1, wait_for_mempool=sent3['txid'])

        # 5. Unreserving inputs while `signpsbt` is in flight must reject the
        #    signing completion cleanly instead of returning a stale PSBT —
        #    even if another caller immediately re-reserves the same UTXO
        #    before the first signature returns (ABA reservation race).
        wait_for(
            lambda: sum(
                1 for o in node.rpc.listfunds()['outputs']
                if o['status'] == 'confirmed' and not o['reserved']
            ) >= 1
        )
        dest4 = node.rpc.newaddr('bech32')['bech32']
        prep4 = node.rpc.txprepare([{dest4: '250000sat'}])
        relay.in_flight.clear()
        relay.delay_sec = 2.0
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_unres = pool.submit(node.rpc.signpsbt, prep4['psbt'])
            assert relay.in_flight.wait(timeout=10)
            node.rpc.txdiscard(prep4['txid'])
            with pytest.raises(RpcError, match='no longer reserved'):
                f_unres.result(timeout=30)
            relay.delay_sec = 0.0

        free_utxos = [
            o for o in node.rpc.listfunds()['outputs']
            if o['status'] == 'confirmed' and not o['reserved']
        ]
        assert free_utxos
        aba_utxo = f"{free_utxos[0]['txid']}:{free_utxos[0]['output']}"
        dest_a = node.rpc.newaddr('bech32')['bech32']
        dest_b = node.rpc.newaddr('bech32')['bech32']
        prep_a = node.rpc.txprepare(
            [{dest_a: '200000sat'}], utxos=[aba_utxo]
        )
        relay.in_flight.clear()
        relay.delay_sec = 2.5
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_aba = pool.submit(node.rpc.signpsbt, prep_a['psbt'])
            assert relay.in_flight.wait(timeout=10)
            node.rpc.txdiscard(prep_a['txid'])
            prep_b = node.rpc.txprepare(
                [{dest_b: '210000sat'}], utxos=[aba_utxo]
            )
            with pytest.raises(RpcError, match='no longer reserved'):
                f_aba.result(timeout=30)
            relay.delay_sec = 0.0
        signed_b = node.rpc.signpsbt(prep_b['psbt'])['signed_psbt']
        sent_b = node.rpc.sendpsbt(signed_b)
        bitcoind.generate_block(1, wait_for_mempool=sent_b['txid'])

        # 6. Concurrent `createinvoice` calls with distinct labels and the same
        #    preimage: one succeeds and the second fails cleanly with code 901;
        #    retrying with the winning label+preimage returns code 900 + data.
        fresh_pre = '53' * 32
        inv_args = {
            'amount_msat': 25_000,
            'label': 'seed-for-createinv',
            'description': 'dup-rhash-check',
            'preimage': fresh_pre,
        }
        if SEQ:
            inv_args.update({'asset': asset, 'allow_unfunded': True})
        inv_for_pre = node.rpc.call('invoice', inv_args)['bolt11']
        node.rpc.delinvoice('seed-for-createinv', 'unpaid')

        relay.delay_sec = 1.0
        with ThreadPoolExecutor(max_workers=4) as pool:
            fc1 = pool.submit(
                node.rpc.createinvoice, inv_for_pre, 'ci-lbl-1', fresh_pre
            )
            fc2 = pool.submit(
                node.rpc.createinvoice, inv_for_pre, 'ci-lbl-2', fresh_pre
            )
            ci_ok = 0
            ci_err = 0
            won_label = None
            for lbl, f in (('ci-lbl-1', fc1), ('ci-lbl-2', fc2)):
                try:
                    f.result(timeout=30)
                    ci_ok += 1
                    won_label = lbl
                except RpcError as err:
                    # INVOICE_PREIMAGE_ALREADY_EXISTS == 901
                    assert err.error['code'] == 901
                    ci_err += 1
            relay.delay_sec = 0.0
        assert ci_ok == 1 and ci_err == 1 and won_label is not None

        with pytest.raises(RpcError) as retry_exc:
            node.rpc.createinvoice(inv_for_pre, won_label, fresh_pre)
        assert retry_exc.value.error['code'] == 900
        assert retry_exc.value.error.get('data', {}).get('label') == won_label
    finally:
        device.stop()
        relay.stop()

    # 7. Also exercise `signmessage` and `signmessagewithkey` over `hsm_req()`
    #    (served by `hsmd_proxy` + `lightning_signerd`, which links `libhsmd`).
    snode = node_factory.get_node(options={'subdaemon': 'hsmd:' + kc.PROXY})
    saddr = snode.rpc.newaddr('bech32')['bech32']
    with ThreadPoolExecutor(max_workers=4) as pool:
        fsm = pool.submit(snode.rpc.signmessage, 'async-node-msg')
        fswk = pool.submit(
            snode.rpc.call,
            'signmessagewithkey',
            {'message': 'async-wallet-msg', 'address': saddr},
        )
        sm = fsm.result(timeout=15)
        swk = fswk.result(timeout=15)
    chk = snode.rpc.checkmessage(
        'async-node-msg', sm['zbase'], snode.info['id']
    )
    assert chk['verified'] and chk['pubkey'] == snode.info['id']
    assert swk['address'] == saddr and len(swk['signature']) == 130

    # 8. Exercise `hsmd_proxy`'s wire-level `handle_local_check_pubkey` and
    #    `handle_local_check_bip86_pubkey` directly (via a binary path not
    #    ending in `hsmd_proxy`), then stop `lightningd` while a delayed
    #    `hsm_req` is in flight (`destroy_hsm_req_disabler` +
    #    `hsm_async_shutdown`).
    alias_dir = os.path.join(directory, 'alias_dev')
    os.makedirs(alias_dir, exist_ok=True)
    proxy_alias = os.path.join(alias_dir, 'custom_hsmd_bin')
    os.symlink(kc.PROXY, proxy_alias)
    relay2, device2, node2 = keyless_node_with_relay(
        node_factory, alias_dir, proxy_bin=proxy_alias
    )
    try:
        c32_0 = device2.requests(28)
        c86_0 = device2.requests(56)
        relay2.delay_sec = 3.5
        t0 = time.monotonic()
        _ = node2.rpc.newaddr('bech32')['bech32']
        if not SEQ:
            _ = node2.rpc.newaddr('p2tr')['p2tr']
        _ = node2.rpc.listaddresses()['addresses']
        dt_alias = time.monotonic() - t0
        relay2.delay_sec = 0.0
        assert dt_alias < 0.5, (
            f'wire CHECK_[BIP86_]PUBKEY blocked for {dt_alias:.3f}s'
        )
        assert device2.requests(28) == c32_0
        assert device2.requests(56) == c86_0
        assert node2.rpc.call('dev-memleak')['leaks'] == []

        relay2.in_flight.clear()
        relay2.delay_sec = 3.0
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_inflight = pool.submit(
                node2.rpc.makesecret, string='stop-while-in-flight'
            )
            assert relay2.in_flight.wait(timeout=10)
            assert node2.stop(timeout=20) == 0
            with pytest.raises(Exception):
                f_inflight.result(timeout=10)
    finally:
        device2.stop()
        relay2.stop()
