## v1.0.0

Added change log.

Merged `TCPNode` & `UDPNode` into `SocketNode`.

Added python constructor for `Packet`.

Simplified python type identifier `PacketPayload` to `Payload`.

Changed python callback arg to fix mismatch problem and supply some context object to avoid overwhelming injections.
