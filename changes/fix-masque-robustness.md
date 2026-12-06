Fixed

- MASQUE (HTTP/3) tunnels now wait for QUIC datagram buffer space instead of silently dropping the oldest queued packet when the buffer fills, so upload pressure no longer piles up in kernel socket buffers. The wait is raced against tunnel shutdown, so closing a tunnel never parks the shuttle.
- A dead node now closes the connections riding it instead of leaving them to time out: health-check death closes every tracked TCP/UDP connection on that node, so clients re-dial through a live node at once. MASQUE flows also fail fast the moment their tunnel's carrier dies, even before the node is judged dead.
- A MASQUE (HTTP/3) tunnel no longer silently drops full-size IP packets while QUIC path MTU discovery converges: oversized packets are fragmented to the path's current datagram budget and reassembled by the far end, instead of being dropped as too large.
- Concurrent dials through one MASQUE node no longer queue behind a single tunnel build: the first dial claims the build and the rest join it, and dials for other paths build in parallel.
- A MASQUE (HTTP/3) tunnel now runs BBR congestion control instead of quinn's Cubic default, matching Hysteria2: model-based pacing holds up on lossy cellular paths where Cubic's loss-driven backoff stalls the tunnel.
- Closing a connection while it is still dialling now interrupts the dial at once instead of waiting for the handshake (or its retry) to finish, and the close reports Closed rather than Failed.
- A TCP connection is now visible to the panel (and closable) from the moment dialling starts, not only after the dial succeeds: the tracker row is registered before the dial race and filled in with the winning node once the dial lands, so closing a dialling connection interrupts it at once.
