# Penprox
[![PyPI Version](https://img.shields.io/pypi/v/penprox)](https://pypi.org/project/penprox/)
[![Crates.io Version](https://img.shields.io/crates/v/penprox)](https://crates.io/crates/penprox)

> [!NOTE]
> This project is still in beta phase. I haven't wrote a comprehensive documentation for it yet but the core interface is quite stable.

Penprox is a library for prototyping network applications. You draw a graph in python, and it compiles to a multithreaded native pipeline so it's expected to be quite fast.

## Example

Alice wants a SOCKS5 server. So she has one:

```python
from penprox import *

graph = \
    # This is where packets come in
    SocketNode(("TCP", IPv4Address("10.68.0.16"), 1080)) >> \
    # This is the server. If you supply an server address argument
    # it becomes a client, similar to how the two TCPNode works here.
    SOCKS5Node() >> \
    # 1.1.1.1 Resolve middleware. this is a very flexible node and please
    # refer to docs to see what crazy stuff it can do...
    DNSNode() >> \
    # This is the packet exit
    SocketNode()

# Hand over current thread to run tokio
# (Detaches GIL + block until graph return,
# For our graph it's run forever)
graph.spawn()
```

Alice thinks it's not safe. So Alice adds a TLS layer to her server:

```python
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from penprox import *

certificate = x509.load_pem_x509_certificate(Path("./cert.pem").read_bytes())
private_key = load_pem_private_key(Path("./key.pem").read_bytes(), password=None)

graph = \
    SocketNode(("TCP", IPv4Address("10.68.0.16"), 1080)) >> \
    # If you don't give the key material it's a TLS client
    TLSNode((certificate, private_key)) >> \
    SOCKS5Node() >> \
    DNSNode() >> \
    SocketNode()

graph.spawn()
```

Alice still feels a little insecure. What if the attacker breaks TLS? Alice decided to operate a TLS-in-TLS server to improve security (*for plot purpose*):

```python
from penprox import *

graph = \
    SocketNode(("TCP", IPv4Address("10.68.0.16"), 1080)) >> \
    TLSNode((certificate, private_key)) >> \
    TLSNode((certificate, private_key)) >> \
    SOCKS5Node() >> \
    DNSNode() >> \
    SocketNode()

graph.spawn()
```

That feels much better. Now Bob also wants to use Alice's SOCKS5 server. But Alice is *very interested* in what Bob is browsing. But penprox doesn't provide a node for harvesting data. So Alice can build one herself:

```python
from ipaddress import IPv4Address

from penprox import *

id = 0

# This handler is simplified for readability, see more examples for full handling
#
# It runs a asyncio runtime for you (Process global worker)
# You don't pay for that if you just do sync function
async def harvest(
    obj: Signal | Packet,
    index: int,
    upstreams: list[NodeUpstreamEnd],
    downstreams: list[NodeDownstreamEnd],
) -> Signal | bool:
    packet: Packet = obj
    if packet.payload == "SYN" or packet.payload == "FIN":
        return False # Return 0, continue listening

    with open(f"{id}_{packet.type}_{packet.connection.host}", "wb") as f:
        f.write(packet.payload)

    # Let packet flow through, as if nothing happened...
    match packet.type:
        case "Downward":
            await downstreams[0].put(packet)
        case "Upward":
            await upstreams[0].put(packet)

    return False

graph = \
    SocketNode(("TCP", IPv4Address("10.68.0.16"), 1080)) >> \
    TLSNode((certificate, private_key)) >> \
    TLSNode((certificate, private_key)) >> \
    SOCKS5Node() >> \
    DNSNode() >> \
    PythonNode(harvest, 1, 1) >> \ 
    SocketNode()

graph.spawn()
```
