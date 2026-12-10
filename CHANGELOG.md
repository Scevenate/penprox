## v1.0.0

A major version bump indicates a destructive API change than a development milestone, although that is the case for this specific version. Happy 1.0 release!

Added change log.

Merged `TCPNode` & `UDPNode` into `SocketNode`. Added `TUNNode` and `RouterNode`.

Enlarged software MTU.

Added python constructors for `Packet` and `get_nowait` & `get` for edge ends.

Simplified python type identifier `PacketPayload` to `Payload`.

Changed python callback arg to fix mismatch problem and supply some context object to avoid overwhelming injections.
