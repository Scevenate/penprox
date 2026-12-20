import pytest

from penprox import Connection, PPPNode

from .lib import Chain


@pytest.mark.asyncio
async def test_ppp_round_trip():
    """A PPP client packs a session onto a tunnel the server unpacks."""
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain = Chain(PPPNode(("tunnel.test", 9000)), PPPNode())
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
async def test_ppp_multiplex():
    """Two sessions share one tunnel and stay demultiplexed."""
    first = Connection("first.test", "TCP", 1)
    second = Connection("second.test", "TCP", 2)
    chain = Chain(PPPNode(("tunnel.test", 9000)), PPPNode())
    chain.start()
    try:
        chain.put_source(first, "SYN")
        chain.put_source(second, "SYN")
        chain.put_source(first, b"first")
        chain.put_source(second, b"second")
        packets = [await chain.get_sink() for _ in range(4)]
        assert sum(packet.payload == "SYN" for packet in packets) == 2
        data = {
            str(packet.connection.host): packet.payload
            for packet in packets
            if isinstance(packet.payload, bytes)
        }
        assert data == {"first.test": b"first", "second.test": b"second"}
    finally:
        chain.stop()
