import errno
import socket
import sys

import pytest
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
