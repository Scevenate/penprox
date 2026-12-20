import asyncio
from threading import Thread

from penprox import Connection, NullNode, Packet

DEFAULT_TIMEOUT = 5.0


class Chain:
    """
    A running `NullNode -> ... -> NullNode` linked list graph with two injectable ends.
    """
    def __init__(self, *middleware) -> None:
        source = NullNode(0, 1)
        sink = NullNode(1, 0)
        graph = source
        for node in middleware:
            graph = graph >> node
        graph = graph >> sink
        self.graph = graph
        self.source = source
        self.sink = sink
        self._thread = Thread(target=graph.spawn, daemon=True)

    def start(self) -> None:
        """
        Spawn the chain on a new thread
        """
        self._thread.start()

    async def get_sink(self) -> Packet:
        return await self._recv(self.sink.upstreams[0])

    async def get_source(self) -> Packet:
        return await self._recv(self.source.downstreams[0])

    def put_source(self, connection: Connection, payload) -> None:
        packet = Packet(connection, payload)
        packet.type = "Downward"
        self.source.downstreams[0].put_nowait(packet)

    def put_sink(self, connection: Connection, payload) -> None:
        packet = Packet(connection, payload)
        packet.type = "Downward"
        self.source.upstreams[0].put_nowait(packet)

    @staticmethod
    async def _recv(end) -> Packet:
        packet = await asyncio.wait_for(end.get(), DEFAULT_TIMEOUT)
        assert packet is not None, "edge closed before a packet arrived"
        return packet

    def stop(self) -> None:
        self.graph.signal("SIGTERM")
        self._thread.join(timeout=DEFAULT_TIMEOUT)
