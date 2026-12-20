import sys
from pathlib import Path
from threading import Thread
from typing import cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509 import load_pem_x509_certificate

from penprox import *

set_logger(sys.stderr, LogLevel.DEBUG)

with open(Path(__file__).parent / "pki" / "ca.crt", "rb") as f:
    ca_crt = load_pem_x509_certificate(f.read())

with open(Path(__file__).parent / "pki" / "server.crt", "rb") as f:
    server_crt = load_pem_x509_certificate(f.read())

with open(Path(__file__).parent / "pki" / "server.pem", "rb") as f:
    server_pem = load_pem_private_key(f.read(), password=None)

with open(Path(__file__).parent / "pki" / "client.crt", "rb") as f:
    client_crt = load_pem_x509_certificate(f.read())

with open(Path(__file__).parent / "pki" / "client.pem", "rb") as f:
    client_pem = load_pem_private_key(f.read(), password=None)

@pytest.mark.asyncio
async def test_tlsca():
    sender = NullNode(0, 1)
    client = TLSNode(False, (client_crt, cast(EllipticCurvePrivateKey, client_pem)), ca_crt, static_server_san="device.test.example.com")
    server = TLSNode(True, (server_crt, cast(EllipticCurvePrivateKey, server_pem)), ca_crt)
    receiver = NullNode(1, 0)
    graph = sender >> client >> server >> receiver
    sender = sender.downstreams[0]
    receiver = receiver.upstreams[0]
    thread = Thread(target=graph.spawn)
    connection = Connection("irrelevant.gov", "TCP", 53)
    packet_syn = Packet(connection, "SYN")
    packet_data = Packet(connection, b"123123123")
    packet_syn.type = "Downward"
    packet_data.type = "Downward"
    thread.start()
    sender.put_nowait(packet_syn)
    sender.put_nowait(packet_data)
    obj1 = await receiver.get()
    obj2 = await receiver.get()
    try:
        assert obj1.payload == "SYN"
        assert obj2.payload == b"123123123"
    finally:
        graph.signal("SIGTERM")

@pytest.mark.asyncio
async def test_tlsca_wrong_san():
    sender = NullNode(0, 1)
    client = TLSNode(False, (client_crt, cast(EllipticCurvePrivateKey, client_pem)), ca_crt, static_server_san="test.example.com") # <- wrong SAN
    server = TLSNode(True, (server_crt, cast(EllipticCurvePrivateKey, server_pem)), ca_crt)
    receiver = NullNode(1, 0)
    graph = sender >> client >> server >> receiver
    end = sender.downstreams[0]
    thread = Thread(target=graph.spawn)
    connection = Connection("irrelevant.gov", "TCP", 53)
    packet_syn = Packet(connection, "SYN")
    packet_syn.type = "Downward"
    thread.start()
    end.put_nowait(packet_syn)
    obj = await end.get()
    try:
        assert obj.payload == "FIN"
    finally:
        graph.signal("SIGTERM")
