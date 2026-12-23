# Penprox
[![PyPI Version](https://img.shields.io/pypi/v/penprox)](https://pypi.org/project/penprox/)
[![Crates.io Version](https://img.shields.io/crates/v/penprox)](https://crates.io/crates/penprox)

Penprox is a library for scripting network applications. It does three things:
1. Expose a **python API** that builds custom network application declaratively;
2. Implement a **tokio runtime** that runs the custom application;
3. Various **integration** and **injection** tools for extensions of the application.

## Example: SOCKS5-to-HTTP proxy translation

One of the simplest hello-world examples of what penprox can do is a proxy adapter. Suppose we want to build an adapter from SOCKS5 to HTTP.

This adapter can be built with **one line**. More specifically, the following script listens to port 1080 and traslates incoming SOCKS5 traffic to HTTP connect requests to `proxy.example.com`:

```python
from ipaddress import IPv4Address

from penprox import *

(
    SocketNode(("TCP", IPv4Address("0.0.0.0"), 1080)) >>
    SOCKS5Node() >>
    HTTPNode((IPv4Address("proxy.example.com"), 80)) >>
    DNSNode() >> 
    SocketNode()
).spawn()
```

Taking a closer look at the graph:

```python
# A graph consists connected nodes.
#
# In most use cases, this is a simple chain, for which can be
# easily constructed with the connect-and-merge operator `>>`.
graph = (
    # Upstream inbound node
    SocketNode(("TCP", IPv4Address("0.0.0.0"), 1080)) >>
    # SOCKS5 server node
    #
    # This node unwraps the inbound network connection into raw proxied session data.
    SOCKS5Node() >>
    # HTTP proxy client node
    #
    # This node reads raw session data and re-proxies the data in a HTTP proxy request.
    #
    # (Suppose the downstream HTTP server is at 127.0.0.1:80)
    HTTPNode((IPv4Address("proxy.example.com"), 80)) >>
    # Short-lived runtime record lookup for proxy.example.com
    #
    # This preserves proxy destination domain info as it's already encapsulated in the proxy stream
    DNSNode() >> 
    # Downstream outbound consumer
    SocketNode()
)
```

And run the graph, which takes over the current thread:

```python
# Detach GIL, build and run tokio
graph.spawn()

# In another thread, you can stop the application (return from `spawn()`) with:
# graph.signal("SIGTERM")
```

The application is now up.

#### Adding TLS

Suppose now we want the server to run socks5s and https. We hold the SOCKS5 server's TLS certificate and private key, while the http connects to the downstream `proxy.example.com` TLS server:

```python
from ipaddress import IPv4Address

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509 import load_pem_x509_certificate

from penprox import *

with open("cert.pem", "rb") as f:
    cert = load_pem_x509_certificate(f.read())

with open("priv.pem", "rb") as f:
    key: EllipticCurvePrivateKey = load_pem_private_key(f.read(), password=None) # pyright: ignore[reportAssignmentType]

graph = (
    SocketNode(("TCP", IPv4Address(""), 1080)) >>
    # TLS server
    TLSNode(is_server=True, identity=(cert, key)) >>
    SOCKS5Node() >>
    HTTPNode((IPv4Address("proxy.example.com"), 80)) >>
    # TLS client
    TLSNode() >>
    # DNS need to be after TLS for SAN validation
    DNSNode() >>
    SocketNode()
)

graph.spawn()
```

#### Adding MITM

Supppose our proxy server is now deployed in the room. Now we want to make sure that nobody is using it to access Bob's pizza's website (after somebody ordered 20 12-inch pepperoni pizzas last time). We'll deploy two strategies for this:
1. Reset proxy connections to Bob's pizza;
2. DPI for TLS clienthello and reset connections with Bob's pizza's SNI.

Sadly there are no pre-built nodes for such custom functionality. Fairly enough, for people using penprox, their use cases are usually pretty unusual that it would be impossible to cover all of them with standard pre-builts. Fortunately, it is very easy to integrate custom logic into a penprox application:

```python
# Omitting standard setups for readability.

# Suppose we'll the following library function:
def is_bobs_pizza_clienthello(bytes) -> bool:
    ...

# Define a custom python callback
#
# This callback function is invoked whenever a packet / signal arrives
# at our node
async def guard(
    # The received object
    obj: Packet | Signal,
    # Index of received edge (always 0 for our transparent middleware)
    index: int,
    upstreams: NodeUpstreamInterface,
    downstreams: NodeDownstreamInterface
) -> bool | Signal:

    if not isinstance(obj, Packet):
        return False # Return 0, continue listening
    
    # Let through upward traffic (remote destination server back to user)
    if obj.type == "Upward":
        # await on backpressure
        await upstreams[0].put(obj)
    else:
        # Reset proxy connections to the domain
        if obj.connection.host == "bobs-pizza.example.com":
            rst = Packet(obj.connection, "FIN")
            rst.type = "Upward"
            upstreams[0].put_nowait(rst)
        # Reset violating TLS clienthellos
        #
        # Control flags have string payload, and data stream are in bytes.
        elif isinstance(obj.payload, bytes) and \
            is_bobs_pizzas_clienthello(obj.payload):
            rst = Packet(obj.connection, "FIN")
            rst.type = "Upward"
            upstreams[0].put_nowait(rst)
        # Otherwise pass
        else:
            downstreams[0].put_nowait(obj)

    return False
    
graph = (
    SocketNode(("TCP", IPv4Address(""), 1080)) >>
    TLSNode(is_server=True, identity=(cert, key)) >>
    SOCKS5Node() >>
    # Inject our function as a middleware (1 upstream & 1 downstream)
    PythonNode(guard, 1, 1) >>
    HTTPNode((IPv4Address("proxy.example.com"), 80)) >>
    TLSNode() >>
    DNSNode() >>
    SocketNode()
)

graph.spawn()
```

## Example: TUN-based proxy routing over merchant websockets

Alice works at Bob's pizza. Bob's pizza has an internal recipe FTP server at `10.60.0.8/16`. Alice wants to access the FTP server from outside the network, but Bob haven't added a VPN yet.

Luckily, our friend Charlie, being very kind, is willing host a HTTP service for us. Alice will use her old laptop at `10.60.0.22/16` to run the service, listening on `http://127.0.0.1:8080`, and `charlied` will forward it to the public endpoint `https://alice.charlie.example.com`.

Alice wants to access the FTP server from outside Bob's pizza over `alice.charlie.example.com`. Alice will use a proxy-over-wss construction to stream proxied data over the HTTPS endpoint. Because Alice's FTP client doesn't support SOCKS5 or whatever proxying, this proxy must be transparent, meaning we'll register a TUN device as if Alice is in the network. Also, the endpoint is publicly available, and she doesn't want Charlie to MITM all her traffic, so we'll use a inner mTLS layer to secure it.

In other words, we will build Proxy-over-mTLS-over-websocket server, wrapping an an additional outmost TLS layer for connecting to Charlie's server over the public internet on the client side.

If you're building this from scratch, good luck. However with penprox, this is still **one line**. Suppose the following PKI is set up:

```text
+-- Alice CA (offline) --+
|  Alice CA private key  |
+------------------------+

+-- Alice's old laptop --+      +-- Alice's mobile --+
|   Alice CA root cert   |      | Alice CA root cert |
|                        |      |                    |
|   Device private key   |      | Device private key |
|                        |      |                    |
|   Device certificate   |      | Device certificate |
|(`old.alice.example.com`|      |      (Any SAN,     |
|      ,TLS server)      |      |     TLS client)    |
+------------------------+      +--------------------+
```

On Alice's old laptop, the proxy server graph:

```python
(
    SocketNode(("TCP", IPv4Address("127.0.0.1"), 8080)) >>
    WebSocketNode(is_server=True) >>
    # These certificate / keys are types from
    # the popular cryptography python package
    TLSNode(
        is_server=True,
        identity=(old_cert, old_key),
        trusted=ca_cert
    ) >>
    PPPNode() >>
    DNSNode() >>
    SocketNode()
).spawn()
```

On Alice's mobile, the proxy client graph:

```python
(
    TUNNode(
        ipv4=(IPv4Address("10.70.255.250"), 16),
        name="penprox0"
    ) >>
    # PPP (Penprox Packing Protocol) is penprox's native 
    # multiplexing proxy protocol
    #
    # You may use other proxy protocols like SOCKS5,
    # but native is more efficient
    PPPNode(("alice.charlie.example.com", 443)) >>
    TLSNode(
        identity=(mobile_cert, mobile_key),
        trusted=ca_cert,
        static_server_san="old.alice.example.com"
    ) >>
    WebSocketNode() >>
    TLSNode() >>
    DNSNode() >>
    SocketNode()
).spawn()
```

With this client-server setup, Alice can access the intranet `10.60.0.0/16` from her mobile device transparently and securely. Although we claimed a random address `10.70.255.250`, this is avoidable by binding the TUN to another subnet and setting routing table rules with penprox's `RoutingTable` tools. For simplicity, this is often fine.

Alice will need to remotely lookup an intranet service if it's accessed by domain, due to the resolved nature of TUN. Alternatively, Alice may still use a SOCKS5 proxy entry point and only resolve `DNSNode` on the server side, which will allow Alice to open a proxied web browser to access intranet domain services. This is also an alternative to the TUN solution.
