Fixed

- MASQUE (HTTP/3) tunnels now wait for QUIC datagram buffer space instead of silently dropping the oldest queued packet when the buffer fills, so upload pressure no longer piles up in kernel socket buffers. The wait is raced against tunnel shutdown, so closing a tunnel never parks the shuttle.
