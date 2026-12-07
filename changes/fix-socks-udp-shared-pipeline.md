Internal

- UDP reply delivery is now sink-based: the endpoint driver and the shared-source reply path take a reply sink that is either the ordinary anyfrom reply socket or a SOCKS5 ASSOCIATE relay socket with SOCKS5 datagram wrapping.
- A SOCKS5 flow carries its relay socket on the UDP lease, so reply delivery skips anyfrom socket creation entirely.
