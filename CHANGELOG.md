## v1.0.0

A major version bump indicates a destructive API change than a development milestone, although that is the case for this specific version. Happy 1.0 release!

Added change log.

Enlarged software MTU.

Merged (downstream) `TCPNode` & `UDPNode` into `SocketNode`.

Added python `cryptography` dependency and related interfaces for better typing and ecosystem integration.

Added `TLSNode` with custom certs and `MTLSNode`.

Added `TUNNode` and `RouterNode`.

Added python constructors for `Packet` and `get_nowait` & `get` for edge ends.

Simplified python type identifier `PacketPayload` to `Payload`.

Changed python callback arg to fix mismatch problem and supply some context object to avoid overwhelming injections.
