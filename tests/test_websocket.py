import pytest

from penprox import Connection, WebSocketNode

from .lib import Chain


@pytest.mark.asyncio
async def test_websocket_round_trip():
    """A pathless client/server pair negotiates and relays a session."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(WebSocketNode(False), WebSocketNode(True))
    chain.start()
    chain.put_source(connection, "SYN")
    chain.put_source(connection, b"123123123")
    try:
        syn = await chain.get_sink()
        data = await chain.get_sink()
        assert syn.payload == "SYN"
        assert data.payload == b"123123123"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_websocket_static_path():
    """A matching static path upgrades and relays data."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(WebSocketNode(False, "/chat"), WebSocketNode(True, "/chat"))
    chain.start()
    chain.put_source(connection, "SYN")
    chain.put_source(connection, b"hello")
    try:
        assert (await chain.get_sink()).payload == "SYN"
        assert (await chain.get_sink()).payload == b"hello"
    finally:
        chain.stop()


@pytest.mark.asyncio
async def test_websocket_wrong_path():
    """A path mismatch is rejected with 404 and the client tears the session down."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(WebSocketNode(False, "/client"), WebSocketNode(True, "/server"))
    chain.start()
    try:
        chain.put_source(connection, "SYN")
        assert (await chain.get_source()).payload == "FIN"
    finally:
        chain.stop()
