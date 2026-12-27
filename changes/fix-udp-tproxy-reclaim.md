Fixed

- Idle UDP flows are reclaimed by deadline: a userspace expiry queue fed by conn-state creation events retires one-shot flows (including kernel direct-offload QUIC flows) without waiting for a later packet or the janitor sweep.
- Pure kernel direct-offload UDP cache entries expire after 20 s and are rebuilt in place on the next packet.
- TPROXY accepted sockets share one client liveness policy with mixed listeners (60 s idle, 10 s x 3 keepalive, 120 s TCP_USER_TIMEOUT).
