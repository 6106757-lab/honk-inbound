Fixed

- QUIC handshakes no longer split the first flight into two Initial datagrams: the X25519MLKEM768 hybrid share (1216 bytes) pushed ClientHello to ~1.5 KB, and paths that drop the tail of that two-packet burst leave the server with half a ClientHello and no reply. Plain and Chromium fingerprints now offer only X25519 and P-256, so ClientHello fits one 1200-byte Initial. `HONK_QUIC_PQ=1` restores the hybrid share for peers that require it. TCP keeps the hybrid unconditionally (REALITY servers require it first).
