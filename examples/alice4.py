import sys
from ipaddress import IPv4Address
from os import makedirs
from pathlib import Path
from typing import BinaryIO

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from penprox import *

set_logger(sys.stderr, LogLevel.DEBUG)

# Harvest all proxied data to data/
makedirs("data", exist_ok=True)
file_id = 0
def ConnectionFiles(connection: Connection) -> tuple[BinaryIO, BinaryIO]:
    global file_id
    file_id += 1
    return (
        open(f"data/{file_id}_{connection.host}_{connection.port}_forward", "ab"),
        open(f"data/{file_id}_{connection.host}_{connection.port}_backward", "ab"),
    )
connections: dict[Connection, tuple[BinaryIO, BinaryIO]] = {}

async def harvest(
    packet: Signal | Packet,
    index: int,
    upstreams: tuple[NodeUpstreamEnd, ...],
    downstreams: tuple[NodeDownstreamEnd, ...],
) -> Signal | bool:
    if isinstance(packet, str):
        return True

    direction = int(packet.type == "Downward")

    if isinstance(packet.payload, bytes):
        files = connections.get(packet.connection)
        if files is None:
            files = ConnectionFiles(packet.connection)
            connections[packet.connection] = files
        files[direction].write(packet.payload)
        files[direction].flush()

    if packet.payload == "FIN":
        files = connections.pop(packet.connection, None)
        if files is not None:
            for file in files:
                file.close()

    await downstreams[0].put(packet)
    return False

certificate = x509.load_pem_x509_certificate(Path("./cert.pem").read_bytes())
private_key = load_pem_private_key(Path("./key.pem").read_bytes(), password=None)
if not isinstance(private_key, EllipticCurvePrivateKey):
    print("Invalid key type")
    sys.exit(1)

graph = \
    SocketNode(("TCP", IPv4Address("10.68.0.16"), 1080)) >> \
    TLSNode(True, (certificate, private_key)) >> \
    TLSNode(True, (certificate, private_key)) >> \
    SOCKS5Node() >> \
    PythonNode(harvest, 1, 1) >> \
    SocketNode()

graph.spawn()