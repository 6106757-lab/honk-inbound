Fixed

- Clash accepts `disable-mtu-discovery: true` on TUIC and Juicity nodes, fixing the Hysteria2-only import error. The QUIC path MTU discovery toggle moved into the shared `QuicOptions`, so all three protocols honor the same setting in sing-box subscriptions, client records, and share links.
