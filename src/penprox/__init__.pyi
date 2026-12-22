"""
Network application scripting library

[Github](https://github.com/Scevenate/penprox)
"""

from collections.abc import Awaitable, Callable, Iterable
from enum import Enum, auto
from ipaddress import IPv4Address, IPv6Address
from os import PathLike
from typing import Literal, TextIO

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

PACKET_DATA_SIZE: int

class LogLevel(Enum):
    """
    Logging verbosity level.
    """
    TRACE = auto()
    DEBUG = auto()
    INFO = auto()
    WARN = auto()
    ERROR = auto()

def set_logger(
        dest: TextIO | str | PathLike[str],
        level: LogLevel = LogLevel.INFO
    ) -> None:
    """
    Install the global logger.

    `dest` may be `sys.stdout`, `sys.stderr`, or a file path.
    Can only be set once per process.
    """

def debug(message: str) -> None:
    """
    Log a `DEBUG` level message to the penprox logger.
    """
def info(message: str) -> None:
    """
    Log an `INFO` level message to the penprox logger.
    """
def warn(message: str) -> None:
    """
    Log a `WARN` level message to the penprox logger.
    """
def error(message: str) -> None:
    """
    Log an `ERROR` level message to the penprox logger.
    """

type Host = str | IPv4Address | IPv6Address

type Transport = Literal["TCP", "UDP"]

class Connection:
    """
    A conceptual, immutable connection.

    If the connection has a domain host, the host might be resolved into an ip.
    """
    host: Host
    transport: Transport
    port: int
    def __init__(
        self,
        host: Host,
        transport: Transport,
        port: int
    ): ...
    def resolve(self, ip: IPv4Address | IPv6Address):
        """
        Idempotently resolve the connection host into an IP.

        Fails silently if the connection domain is already resolved.
        """

type PacketType = Literal["Detached", "Upward", "Downward"]

type Payload = Literal["SYN", "FIN"] | bytes

class Packet:
    """
    Packet, bound to a connection, carrying a flag or data.

    Packets are always created `detached`. 
    Each packet may only hold a data payload up to `PACKET_DATA_SIZE` bytes.

    Type is virtually a trivial marker, except that:
    1. An attached packet has an immutable connection.
    2. An attached data packet needs a connection-direction buffer slot.
    """
    type: PacketType
    connection: Connection
    payload: Payload
    def __init__(self, connection: Connection, payload: Payload): ...
    @staticmethod
    def create_chunks(connection: Connection, payload: bytes) -> list[Packet]:
        """
        Create detached data packets from large `bytes`.
        Chunks bytes into a list of packets.
        """
    def is_attached_data(self) -> bool:
        """
        Shortcut for peeking if packet carries a buffer count
        """
    async def set_type(self, type: PacketType):
        """
        Async version of the type setter, additionally handles the case when
        attaching a data packet.

        When one thread is awaiting this action, accessing the packet from another
        thread will raise.
        """
    async def set_payload(self, payload: Payload):
        """
        Async version of the payload setter, additionally handles the case when
        putting data into an attached flag packet.

        When one thread is awaiting this action, accessing the packet from another
        thread will raise.
        """


type Signal = Literal["SIGTERM", "SIGUSR1", "SIGUSR2"]

class NodeUpstreamEnd:
    """
    A pluggable upstream slot on the node for connecting edges.
    """
    def connected(self) -> bool:
        """
        `True` iff the end is connected.
        """
    def get_nowait(self) -> Packet | None:
        """
        Get a packet from edge downstream.

        `None` if no packet arrived.
        """
    async def get(self) -> Packet:
        """
        Get a packet from edge downstream.
        """
    def put_nowait(self, packet: Packet) -> None:
        """
        Put a packet into the edge the node end is connected to,
        leaving the argument a detached copy.

        Raises exception if the end is disconnected, full, closed, 
        or putting non-upward data packet while connection is full (back pressured).
        """
    async def put(self, packet: Packet) -> None:
        """
        Put a packet into the edge the node end is connected to,
        leaving the argument a detached copy.

        Raises exception if the end is disconnected closed.
        """
    def __sub__(self, other: NodeDownstreamEnd) -> None:
        """
        Connect the two node ends. (overwrites)
        """

class NodeDownstreamEnd:
    """
    A pluggable downstream slot on the node for connecting edges.
    """
    def connected(self) -> bool:
        """
        `True` iff the end is connected.
        """
    def get_nowait(self) -> Packet | None:
        """
        Get a packet from edge upstream.

        `None` if no packet arrived.
        """
    async def get(self) -> Packet:
        """
        Get a packet from edge upstream.
        """
    def put_nowait(self, packet: Packet) -> None:
        """
        Put a packet into the edge the node end is connected to,
        leaving the argument a detached copy.

        Raises exception if the end is disconnected, full, closed, 
        or putting non-upward data packet while connection is full (back pressured).
        """
    async def put(self, packet: Packet) -> None:
        """
        Put a packet into the edge the node end is connected to,
        leaving the argument a detached copy.

        Raises exception if the end is disconnected closed.
        """
    def __sub__(self, other: NodeUpstreamEnd) -> None:
        """
        Connect the two node ends. (overwrites)
        """

class NodeUpstreamInterface:
    """
    An upstream interface of a node, conceptually an immutable list of `NodeUpstreamEnd`s.
    """
    def __getitem__(self, index: int) -> NodeUpstreamEnd:
        ...
    def __len__(self) -> int:
        ...
    def __sub__(self, other: NodeDownstreamInterface) -> None:
        """
        Connects disconnected upstream slots to disconnected downstream slots in order,
        until either side is full.

        Does not overwrite existing connections.
        """

class NodeDownstreamInterface:
    """
    An downstream interface of a node, conceptually an immutable list of `NodeDownstreamEnd`s.
    """
    def __getitem__(self, index: int) -> NodeDownstreamEnd:
        ...
    def __len__(self) -> int:
        ...
    def __sub__(self, other: NodeUpstreamInterface) -> None:
        """
        Connects disconnected downstream slots to disconnected upstream slots in order,
        until either side is full.

        Does not overwrite existing connections.
        """

class Node:
    """
    An async runtime service managed by the graph.

    All properties of this object gets a copied list.
    """
    upstreams: NodeUpstreamInterface
    downstreams: NodeDownstreamInterface
    def signal(self, signal: Signal):
        """
        Signal the node.
        """
    def spawn(self) -> Signal | None:
        """
        Hand over thread, spawn runtime and run blocked.
        """
    def __rshift__(self, other: Node) -> Node:
        """
        Connect self downstreams to other upstreams, then merge.
        """
    def __lshift__(self, other: Node) -> Node:
        """
        Connect self upstreams to other downstreams, then merge.
        """
    def __add__(self, other: Node) -> Node:
        """
        Construct a graph of the two nodes,
        or put a node into a graph,
        or merge the two graphs.
        """
    def __sub__(self, other: Node):
        """
        Connect self downstream interface to other upstream interface.
        """

def GraphNode() -> Node:
    """
    Graph, a special node. Runtime node service manager.

    Nodes in a graph is ordered in a list. The upstream / downstream interface
    of this node is a flattened list of ends of its nodes (thus mutable).
    """

def NullNode(upstreams: int, downstreams: int) -> Node:
    """
    A node that participates the graph but simply quits at runtime.

    This node exposes its ends, and allows the user to intercept traffic in scripting style. 
    """

def SocketNode(
        mode: 
            Literal["V4", "V6", "V4V6", "V6V4"] | 
            tuple[
                Transport,
                IPv4Address | IPv6Address,
                int
            ] = "V4V6"
    ) -> Node:
    """
    Node that binds system sockets.

    When supplied with mode "v4", "v6", "V4V6" / "V6V4" (identical),
    the node serves outgoing upstream TCP & UDP connections,
    has one upstream edge and serves as an exit.
    This mode argument decides UDP porting binding behaviour, usually unused.

    When supplied with mode (transport, ip, port) tuple, the node binds the port
    and listens for incoming TCP / UDP connections. It has one downstream.
    """

def TUNNode(
        ipv4: tuple[IPv4Address, int] | None = None,
        ipv6: tuple[IPv6Address, int] | None = None,
        name: str | None = None,
        mtu: int = PACKET_DATA_SIZE
    ) -> Node:
    """
    **Creating a virtual TUN device requires elevated privileges.**

    Node that creates a TUN device, listens to it, and dispatches packets with
    a private network stack. Has one downstream.
    
    `ipv4`, `ipv6` are CIDR. TUN device accepts a `name` and `MTU`.

    The TUN will be automatically destroyed when the process exits.
    """

type PythonNodeCallback = Callable[
    [Signal | Packet, int, NodeUpstreamInterface, NodeDownstreamInterface],
    bool | Signal | Awaitable[bool | Signal]
]

def PythonNode(
        callback: PythonNodeCallback,
        upstreams: int,
        downstreams: int
    ) -> Node:
    """
    Node containing a python callback. The callback will be invoked when a signal
    or packet arrives. Both sync and asyncio functions are supported.

    `PythonNodeCallback` function argument types:
    - `object`: The arrived packet | signal.
    - `index`: The upstream / downstream index of the arrived packet.
    - `upstreams`: A list of this node's upstream ends.
    - `downstreams`: A list of this node's downstream ends.

    The ends are provided as a context shortcut to put packets in them.

    `PythonNodeCallback` function return types:
    - If it returns a signal, the node quits and returns the signal.
    - If it returns `True`, the node returns silently.
    - If it returns `False`, the node continues listening.

    This `True` / `False` behaviour is analogous to `return 1` and `return 0`.

    This node cannot catch `SIGTERM`.
    """

def DNSNode(
        resolver: Host | None = None,
        middleware: bool = True,
        size: int = 5000,
        ttl: float = 300,
        *args,
        mode: Literal["V4", "V6", "V4V6", "V6V4"] = "V4",
        port: int = 53
    ) -> Node:
    """
    Node for DNS. Intercepts & blocks new connections with unresolved domain,
    releasing after resolution.

    Uses system DNS NS when no resolver is explicitly given.
    
    When `middleware` is true, the node runs in middleware mode. The node
    will have one upstream and one downstream, acts purely as a middleware
    that resolves DNS locally.
    
    When `middleware` is false, the node runs in explicit mode. The node
    will have one upstream and two downstreams, in which the additional
    downstream is for DNS traffic.
    
    When operating with `V4` / `V6` address mode, DNSNode only tries to resolve
    into the given address family. `V4V6` / `V6V4` are treated the same here.
    
    User may specify the size and TTL of the node-local DNS cache.
    """

type PrivateKey = (
    rsa.RSAPrivateKey
    | ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
)

def TLSNode(
        is_server: bool = False,
        identity: tuple[x509.Certificate | Iterable[x509.Certificate], PrivateKey] | None = None,
        trusted: x509.Certificate | Iterable[x509.Certificate] | None = None,
        static_server_san: str | None = None
    ) -> Node:
    """
    TLS node, a client / server middleware. `is_server` or client.

    In a client:
    - `identity` is an optional argument that gives the node capability to
    establish mTLS connections.
    - `trusted`, when given, replaces the built-in regular list of root certs.
    - `static_server_san` verifies the server's SAN against the expected identity
    instead of its network location.

    In a server:
    - `identity` is required.
    - `trusted`, when given, allows and enforces mTLS connections against
    the given list of root certs.
    - `static_server_san` unused.
    """

def SOCKS5Node(server: tuple[Host, int] | None = None) -> Node:
    """
    SOCKS5 node. Only supports `CONNECT`; Does not support authentication, 
    does not bother DNS. Has one upstream & one downstream (wrapper middleware).

    When provided `(host, port)`, the node runs a client that wraps upstream connections
    into downstream socks5 requests.

    Otherwise, the node runs a server that unwraps upstream socks5 requests.
    """

def HTTPNode(server: tuple[Host, int] | None = None) -> Node:
    """
    HTTP `CONNECT` proxy node. Only supports `CONNECT`. Does not bother DNS.
    Has one upstream & one downstream. (wrapper middleware)

    When provided `(host, port)`, the node runs a client that wraps upstream connections
    into downstream http connect requests.

    Otherwise, the node runs a server that unwraps upstream http connect requests.
    """

def WebSocketNode(is_server: bool = False, path: str | None = None) -> Node:
    """
    WebSocket middleware node. `is_server` or client. This node is purely a wrapper
    and is not aware of proxy semantics. 
    
    When no path is given, the server accepts whatever paths and the client sends 
    a random `/<uuid4>` path per request. This is recommended to prevent poisoned cache.
    """

type Route = tuple[IPv4Address | IPv6Address, int, int]

class RoutingTable:
    """
    A LPM routing table.

    Each route is a `(address, prefix, index)` tuple, from CIDR to `uint`.
    """
    def __init__(self, routes: frozenset[Route]): ...
    def insert(self, route: Route) -> None:
        """
        Insert a route.
        """
    def remove(self, route: Route) -> None:
        """
        Remove every route sharing the network of `route`.
        """
    def route(self, ip: IPv4Address | IPv6Address) -> int | None:
        """
        Routes ip to a downstream index. Returns `None` if none matches.
        """
    async def announce(self, tun_node: Node) -> None:
        """
        **Installing system routes requires elevated privileges.**

        Announce system routes for every IP range in this table to a `TUNNode`.

        The provided node must be a `TUNNode` that is currently not running.

        The rules will be automatically removed when the TUN is destroyed.
        """

def RouterNode(
        downstreams: int,
        routes: frozenset[Route] | RoutingTable
    ) -> Node:
    """
    Node that routes upstream connections to downstreams.

    Upstream connections are routed to downstreams by the LPM routing table.

    If you supply a `frozenset`, the node will build an internal routing table.
    Because this table is not accessible outside, its behaviour is static and
    more efficient.

    If you supply a `RoutingTable`, you may keep the reference and change routes
    at runtime. **This requires lock acquisition at runtime for every routing query**.

    Each route is a `(address, prefix, index)` tuple, from CIDR to downstream index.
    """

def PPPNode(server: tuple[Host, int] | None = None) -> Node:
    """
    Penprox Packing Protocol node. This protocol serialize / deserializes 
    the graph packets into a simple format for tunneling.

    When provided `(host, port)`, the node is in client mode and packs one upstream
    into one downstream.

    When provided `None`, the node is in server mode and unpacks one upstream to
    one downstream.
    """
