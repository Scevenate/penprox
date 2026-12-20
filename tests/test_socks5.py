import pytest

from penprox import Connection, SOCKS5Node

from .lib import Chain

SOCKS5_NO_AUTH = bytes([5, 0])
SOCKS5_SUCCEEDED = bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
SOCKS5_COMMAND_UNSUPPORTED = bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])


@pytest.mark.asyncio
async def test_socks5_round_trip():
    """A SOCKS5 client/server pair relays a downward session."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(SOCKS5Node(("proxy.test", 1080)), SOCKS5Node())
    chain.start()
    chain.put_source(connection, "SYN")
    chain.put_source(connection, b"123123123")
    try:
        syn = await chain.get_sink()
        data = await chain.get_sink()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "irrelevant.gov"
        assert data.payload == b"123123123"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_socks5_server_domain_connect():
    """The server performs no-auth CONNECT and opens a downstream session."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(SOCKS5Node())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, bytes([5, 1, 0]))
        assert (await chain.get_source()).payload == SOCKS5_NO_AUTH
        host = b"example.com"
        chain.put_source(connection, bytes([5, 1, 0, 3, len(host)]) + host + b"\x01\xbb")
        syn = await chain.get_sink()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "example.com"
        assert syn.connection.port == 443
        assert (await chain.get_source()).payload == SOCKS5_SUCCEEDED
        chain.put_source(connection, b"payload")
        assert (await chain.get_sink()).payload == b"payload"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_socks5_server_ipv4_connect():
    """IPv4 address requests are translated into the session host."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(SOCKS5Node())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, bytes([5, 1, 0]))
        await chain.get_source()
        chain.put_source(connection, bytes([5, 1, 0, 1, 127, 0, 0, 1, 0, 80]))
        syn = await chain.get_sink()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "127.0.0.1"
        assert syn.connection.port == 80
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_socks5_command_unsupported():
    """A non-CONNECT command is answered with a 0x07 reply and a FIN."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(SOCKS5Node())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, bytes([5, 1, 0]))
        await chain.get_source()
        chain.put_source(connection, bytes([5, 2, 0, 1, 127, 0, 0, 1, 0, 53]))  # BIND
        assert (await chain.get_source()).payload == SOCKS5_COMMAND_UNSUPPORTED
        assert (await chain.get_source()).payload == "FIN"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_socks5_bad_version():
    """A malformed greeting is dropped with a FIN."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(SOCKS5Node())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, bytes([4, 1, 0]))
        assert (await chain.get_source()).payload == "FIN"
    finally:
        chain.stop()
