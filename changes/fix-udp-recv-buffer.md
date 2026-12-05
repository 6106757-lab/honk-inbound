Fixed

- Every core UDP socket now requests 8 MiB receive/send buffers like the QUIC sockets already did, instead of sitting at the 208 KiB kernel default and dropping datagrams under load (RcvbufErrors). A failed buffer request is now logged once instead of silently ignored.
- The MASQUE tunnel relay socket (`udp_via_tun`) requests the same 8 MiB buffers: it carries user traffic at line rate and was the last UDP socket still at the 208 KiB default, dropping datagrams under load on the gateway.
