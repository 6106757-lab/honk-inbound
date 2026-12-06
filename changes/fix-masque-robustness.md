Fixed

- MASQUE (HTTP/3) tunnels now wait for QUIC datagram buffer space instead of silently dropping the oldest queued packet when the buffer fills, so upload pressure no longer piles up in kernel socket buffers. The wait is raced against tunnel shutdown, so closing a tunnel never parks the shuttle.
- A dead node now closes the connections riding it instead of leaving them to time out: health-check death closes every tracked TCP/UDP connection on that node, so clients re-dial through a live node at once. MASQUE flows also fail fast the moment their tunnel's carrier dies, even before the node is judged dead.
