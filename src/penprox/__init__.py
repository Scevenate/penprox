from .crate.penprox import * # noqa: I001




from collections.abc import Awaitable, Callable
from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from .crate.penprox import Packet, NodeDownstreamEnd, NodeUpstreamEnd


type Host = str | IPv4Address | IPv6Address

type Transport = Literal["TCP", "UDP"]

type Signal = Literal["SIGTERM", "SIGUSR1", "SIGUSR2"]

type PacketType = Literal["Detached", "Upward", "Downward"]

type Payload = Literal["SYN", "FIN"] | bytes

type PythonNodeCallback = Callable[
    [Signal | Packet, int, list[NodeUpstreamEnd], list[NodeDownstreamEnd]],
    bool | Signal | Awaitable[bool | Signal]
]
