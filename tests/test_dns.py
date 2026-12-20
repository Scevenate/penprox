from ipaddress import IPv4Address

import pytest

from penprox import Connection, DNSNode

from .lib import Chain


@pytest.mark.asyncio
async def test_dns_middleware_passthrough_resolved():
    """An already-resolved (IP) connection is not blocked by the middleware."""
    connection = Connection(IPv4Address("10.1.2.3"), "TCP", 443)
    chain = Chain(DNSNode(IPv4Address("127.0.0.1")))
    chain.start()
    chain.put_source(connection, "SYN")
    chain.put_source(connection, b"123123123")
    try:
        syn = await chain.get_sink()
        data = await chain.get_sink()
        assert syn.payload == "SYN"
        assert str(syn.connection.host) == "10.1.2.3"
        assert data.payload == b"123123123"
    finally:
        chain.stop()
