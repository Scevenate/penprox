## v1.2.1

Rewrote async runtime handling:
- Fixed asyncio runtime cannot run reactor-basedd tokio futures.
- Optimized `PythonNode` async handling and removed `pyo3-async-runtimes` dependency.
- Now graphs share a global tokio runtime.

Exposed tracing logger to python.

## v1.2.0

Adopted BSD3 license. New releases will be licensed under the new license.

All older versions are dual-relicensed under BSD3. Note that this is a one-time licensing and does not necessarily mean future licensing changes will also back-license on old releases. 

Added periodical websocket PING PONG heartbeats and timeouts. This is does not change existing interface and both behaviour are compliant.

Added `NullNode`, a node that does nothing.

Changed `PythonNode` callback to accept native interfaces than tuples.

Fixed loading python `cryptography` certificates raises import errors.

## v1.1.1

Added the system routing table functionality back.

## v1.1.0

Added pathless mode to `WebSocketNode`; Fixed http path not escaped.

Added static SAN mode for `TLSNode`.

## v1.0.1

Removed system routing table related functionalities for clarity and compatibility.

## v1.0.0

Added change log.

Enlarged software MTU.

Added python `cryptography` dependency and related interfaces for better typing and ecosystem integration.

Added the PPP protocol and corresponding `PPPNode`. 

Added `HTTPNode` and `WebSocketNode`.

Added `TUNNode` and `RouterNode`. Provided routing structures and system routing API though `RoutingTable`.

Added `TLSNode` with custom certs and mutual TLS, and fixed a deadlock problem. Changed the interface.

Added python constructors for `Packet` and `get_nowait` & `get` for edge ends.

Added some sdk functionalities.

Fixed `DNSNode` using predictable query ID and not resolving `localhost` / ip strings, and added an option to use system DNS NS.

Merged (downstream) `TCPNode` & `UDPNode` into `SocketNode`.

Simplified python type identifier `PacketPayload` to `Payload`.

Changed python callback arg to fix mismatch problem and supply some context object to avoid spamming dependency injections.
