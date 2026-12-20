import pytest

from penprox import Connection, HTTPNode

from .lib import Chain

HTTP_ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
HTTP_METHOD_NOT_ALLOWED = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n"
HTTP_BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\n\r\n"


@pytest.mark.asyncio
async def test_http_connect_round_trip():
    """An HTTP CONNECT client/server pair relays a downward session."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(HTTPNode(("proxy.test", 8080)), HTTPNode())
    chain.start()
    chain.put_source(connection, "SYN")
    chain.put_source(connection, b"123123123")
    try:
        syn = await chain.get_sink()
        data = await chain.get_sink()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "irrelevant.gov"
        assert syn.connection.port == 53
        assert data.payload == b"123123123"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_http_connect_server_domain():
    """The server unwraps a raw CONNECT request into a downstream session."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(HTTPNode())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        syn = await chain.get_sink()
        reply = await chain.get_source()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "example.com"
        assert syn.connection.port == 443
        assert reply.payload == HTTP_ESTABLISHED
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_http_connect_server_ipv6():
    """Bracketed IPv6 authorities are parsed faithfully."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(HTTPNode())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")
        syn = await chain.get_sink()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "::1"
        assert syn.connection.port == 443
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_http_data_after_connect():
    """Bytes sent behind the CONNECT request reach the downstream session."""
    connection = Connection("example.com", "TCP", 443)
    chain = Chain(HTTPNode())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        assert (await chain.get_sink()).payload == "SYN"
        assert (await chain.get_source()).payload == HTTP_ESTABLISHED
        chain.put_source(connection, b"payload")
        assert (await chain.get_sink()).payload == b"payload"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_http_method_not_allowed():
    """A non-CONNECT method is rejected with 405 and a FIN."""
    connection = Connection("irrelevant.gov", "TCP", 80)
    chain = Chain(HTTPNode())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert (await chain.get_source()).payload == HTTP_METHOD_NOT_ALLOWED
        assert (await chain.get_source()).payload == "FIN"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_http_bad_request():
    """A request with a malformed authority is rejected with 400 and a FIN."""
    connection = Connection("irrelevant.gov", "TCP", 80)
    chain = Chain(HTTPNode())
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        chain.put_source(connection, b"CONNECT nonsense HTTP/1.1\r\nHost: x\r\n\r\n")
        assert (await chain.get_source()).payload == HTTP_BAD_REQUEST
        assert (await chain.get_source()).payload == "FIN"
    finally:
        chain.stop()
