## Unreleased

Added `RoutingTable.announce` / `deannounce` to route announced CIDRs through a network interface.

## v1.0.0

A major version bump indicates a destructive API change than a development milestone, although that is the case for this specific version. Happy 1.0 release!

Added change log.

Enlarged software MTU.

Added python `cryptography` dependency and related interfaces for better typing and ecosystem integration.

Added the PPP protocol and corresponding `PPPNode`.

Added `TLSNode` with custom certs and mutual TLS. Changed the interface.

Added `TUNNode` and `RouterNode`. Provided routing structures and system routing API though `RoutingTable`.

Added `HTTPNode`.

Added python constructors for `Packet` and `get_nowait` & `get` for edge ends.

Added some sdk functionalities.

Fixed `DNSNode` using predictable query ID and not resolving `localhost` / ip strings, and added an option to use system DNS NS.

Merged (downstream) `TCPNode` & `UDPNode` into `SocketNode`.

Simplified python type identifier `PacketPayload` to `Payload`.

Changed python callback arg to fix mismatch problem and supply some context object to avoid overwhelming injections.
