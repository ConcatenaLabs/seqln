import errno
import socket
import sys
from unittest.mock import Mock

import pytest
from pyln.testing import utils
from pyln.testing.utils import NodeFactory


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux SO_REUSEADDR semantics')
def test_port_reserved_across_restart(monkeypatch):
    monkeypatch.setenv('CLN_TEST_NAME', 'test_port_reserved_across_restart')
    factory = NodeFactory(None, 'test_port_reserved_across_restart', None, None,
                          None, None, None, None)
    try:
        # Stand in for the temporary reservation so it can expire immediately.
        with socket.socket() as temporary:
            temporary.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            temporary.bind(('127.0.0.1', 0))
            addr = temporary.getsockname()
            monkeypatch.setattr(factory, 'get_unused_port', lambda: addr[1])
            assert factory.get_reusable_port() == addr[1]

        for _ in range(2):
            with socket.socket() as other, pytest.raises(OSError) as exc:
                other.bind(addr)
            assert exc.value.errno == errno.EADDRINUSE

            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(addr)
                listener.listen()
    finally:
        factory.killall([])

    # Check release without racing another worker to rebind the port.
    assert factory.reserved_sockets[0].fileno() == -1


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux SO_REUSEADDR semantics')
def test_get_node_reserves_ports(monkeypatch, tmp_path):
    monkeypatch.setenv('CLN_TEST_NAME', 'test_get_node_reserves_ports')
    monkeypatch.setattr(utils, 'VALGRIND', True)  # Skip RPC leak checks.
    node_cls = Mock()
    factory = NodeFactory(None, 'test_get_node_reserves_ports', None, None,
                          str(tmp_path), Mock(), node_cls, None)
    get_reusable_port = Mock(wraps=factory.get_reusable_port)
    monkeypatch.setattr(factory, 'get_reusable_port', get_reusable_port)
    try:
        factory.get_node(start=False)
        kwargs = node_cls.call_args.kwargs
        ports = [kwargs['port'], kwargs['grpc_port']]

        assert get_reusable_port.call_count == 2
        assert factory.reserved_ports == ports
        assert [s.getsockname() for s in factory.reserved_sockets] == [
            ('127.0.0.1', port) for port in ports]
        assert utils.unused_port_set.issuperset(ports)

        # A node which fails during construction must not leak its ports.
        node_cls.side_effect = RuntimeError('construction failed')
        with pytest.raises(RuntimeError, match='construction failed'):
            factory.get_node(start=False)
        ports = list(factory.reserved_ports)
        assert len(set(ports)) == 4
        assert len(factory.reserved_sockets) == 4
    finally:
        factory.killall([True])

    assert all(s.fileno() == -1 for s in factory.reserved_sockets)
    assert utils.unused_port_set.isdisjoint(ports)
