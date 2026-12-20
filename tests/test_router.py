import asyncio
from ipaddress import IPv4Address
from threading import Thread

import pytest

from penprox import Connection, NullNode, Packet, RouterNode, RoutingTable


def _downward(connection, payload) -> Packet:
    packet = Packet(connection, payload)
    packet.type = "Downward"
    return packet


async def _recv(end) -> Packet:
    packet = await asyncio.wait_for(end.get(), 5.0)
    assert packet is not None, "edge closed before a packet arrived"
    return packet


def test_routing_table_longest_prefix():
    """The RoutingTable picks the most specific matching route."""
    table = RoutingTable(frozenset({
        (IPv4Address("0.0.0.0"), 0, 9),
        (IPv4Address("10.0.0.0"), 8, 0),
        (IPv4Address("10.1.0.0"), 16, 1),
    }))
    assert table.route(IPv4Address("10.1.2.3")) == 1
    assert table.route(IPv4Address("10.2.3.4")) == 0
    assert table.route(IPv4Address("192.168.1.1")) == 9

    table.remove((IPv4Address("10.1.0.0"), 16, 1))
    assert table.route(IPv4Address("10.1.2.3")) == 0


@pytest.mark.asyncio
async def test_router_routes_by_destination():
    """A RouterNode dispatches sessions to the routed downstream."""
    source = NullNode(0, 1)
    router = RouterNode(2, frozenset({
        (IPv4Address("10.0.0.0"), 8, 0),
        (IPv4Address("192.168.0.0"), 16, 1),
    }))
    sink0 = NullNode(1, 0)
    sink1 = NullNode(1, 0)
    graph = source >> router
    _ = router.downstreams[0] - sink0.upstreams[0]
    _ = router.downstreams[1] - sink1.upstreams[0]
    thread = Thread(target=graph.spawn, daemon=True)
    thread.start()

    source_end = source.downstreams[0]
    first = Connection(IPv4Address("10.1.2.3"), "TCP", 80)
    second = Connection(IPv4Address("192.168.1.1"), "TCP", 80)
    unknown = Connection(IPv4Address("8.8.8.8"), "TCP", 80)
    domain = Connection("example.com", "TCP", 80)
    try:
        source_end.put_nowait(_downward(first, "SYN"))
        assert (await _recv(sink0.upstreams[0])).payload == "SYN"

        source_end.put_nowait(_downward(second, "SYN"))
        assert (await _recv(sink1.upstreams[0])).payload == "SYN"

        # Data follows the index chosen by its SYN.
        source_end.put_nowait(_downward(first, b"payload"))
        assert (await _recv(sink0.upstreams[0])).payload == b"payload"

        # No route: the session is rejected with a FIN.
        source_end.put_nowait(_downward(unknown, "SYN"))
        assert (await _recv(source_end)).payload == "FIN"

        # The router only routes resolved IP hosts.
        source_end.put_nowait(_downward(domain, "SYN"))
        assert (await _recv(source_end)).payload == "FIN"
    finally:
        graph.signal("SIGTERM")
        thread.join(timeout=5)
