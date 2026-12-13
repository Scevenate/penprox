from sys import stdout
from threading import Thread

from penprox import *

set_logger(stdout, LogLevel.DEBUG)

QUERY = "Why sharks can't eat antimatter"

def echo(
    obj: Signal | Packet,
    index: int,
    upstreams: tuple[NodeUpstreamEnd, ...],
    downstreams: tuple[NodeDownstreamEnd, ...],
) -> Signal | bool:
    if isinstance(obj, str):
        return True
    if isinstance(obj.payload, str):
        return False
    print(obj.payload.decode())
    return False

pnode = PythonNode(echo, 0, 1)

graph = pnode >> TLSNode() >> DNSNode() >> SocketNode()

thread = Thread(target=graph.spawn)

thread.start()


conn = Connection("www.google.com", "TCP", 443)

packet_syn = Packet(conn, "SYN")

packet_syn.type = "Downward"

packet_data = Packet(conn, f"GET /?q={QUERY} HTTP/1.1\r\nHost: www.google.com\r\nContent-Type: text/html\r\n\r\n".encode())

packet_data.type = "Downward"

pnode.downstreams[0].put_nowait(packet_syn)
pnode.downstreams[0].put_nowait(packet_data)

thread.join()
