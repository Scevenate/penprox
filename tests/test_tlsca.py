import sys
from pathlib import Path
from typing import cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509 import load_pem_x509_certificate

from penprox import *

from .lib import Chain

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
    chain = Chain(
        TLSNode(False, (client_crt, cast(EllipticCurvePrivateKey, client_pem)), ca_crt, static_server_san="device.test.example.com"),
        TLSNode(True, (server_crt, cast(EllipticCurvePrivateKey, server_pem)), ca_crt)
    )
    chain.start()
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain.put_source(connection, "SYN")
    chain.put_source(connection, b"123123123")
    obj1 = await chain.get_sink()
    obj2 = await chain.get_sink()
    try:
        assert obj1.payload == "SYN"
        assert obj2.payload == b"123123123"
    finally:
        chain.stop()

@pytest.mark.asyncio
async def test_tlsca_wrong_san():
    chain = Chain(
        TLSNode(False, (client_crt, cast(EllipticCurvePrivateKey, client_pem)), ca_crt, static_server_san="test.example.com"),
        TLSNode(True, (server_crt, cast(EllipticCurvePrivateKey, server_pem)), ca_crt)
    )
    chain.start()
    connection = Connection("irrelevant.gov", "TCP", 53)
    chain.put_source(connection, "SYN")
    obj = await chain.get_source()
    try:
        assert obj.payload == "FIN"
    finally:
        chain.stop()
