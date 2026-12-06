//! MASQUE connect-ip carrier over HTTP/3 (Cloudflare WARP / Zero Trust).
//!
//! WARP does **not** implement RFC 9484 verbatim. The differences that matter
//! here are all dictated by the deployed endpoints and mirrored by `usque` and
//! mihomo:
//!
//! * the extended CONNECT uses `:protocol = cf-connect-ip`, not the standard
//!   `connect-ip` (the latter is answered with 400), and goes to
//!   `https://cloudflareaccess.com/` rather than a well-known MASQUE path;
//! * the TLS handshake skips PKI: the SNI is a decoy, the device authenticates
//!   with a self-signed client certificate, and the edge is authenticated by
//!   pinning its public key;
//! * the edge sends neither ADDRESS_ASSIGN nor ROUTE_ADVERTISEMENT — waiting
//!   for one stalls forever, so the tunnel addresses come from the node's
//!   `ip` / `ipv6` settings;
//! * IP packets ride in QUIC DATAGRAM frames as
//!   `varint(Quarter Stream ID) || varint(Context ID = 0) || IP packet`.
//!   There is no DATAGRAM capsule here; that framing is the HTTP/2 carrier's.
//!
//! A WARP QUIC DATAGRAM's leading `0x00` is the Context ID, while an HTTP/2
//! DATAGRAM capsule's leading `0x00` is the capsule type. They are unrelated.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use boring::pkey::PKey;
use bytes::{Bytes, BytesMut};
use h3::client::SendRequest;
use h3::ext::Protocol;
use h3_quinn::Connection as H3QuinnConnection;
use honk_config::node::Node;
use quinn::{ClientConfig, TransportConfig, VarInt};

use crate::quic::boring::{BoringQuicClientConfig, BoringQuicOptions};

use super::capsule::{put_varint, read_varint};
use super::device::{TunnelBackend, TunnelDevice};
use super::tunnel::{LivenessGuard, MasqueTunnel};
use super::warp::{self, DEFAULT_SNI};

/// Authority of the WARP CONNECT-IP request. The edge answers on its Access
/// host regardless of which anycast address handled the QUIC connection.
const CONNECT_AUTHORITY: &str = "cloudflareaccess.com";

/// WARP's private extended CONNECT protocol identifier.
const WARP_PROTOCOL: Protocol = Protocol::CF_CONNECT_IP;

/// ALPN wire format for a single `h3` protocol.
const ALPN_H3_WIRE: &[u8] = b"\x02h3";

/// UDP payload size advertised to the edge. WARP endpoints carry 1280-byte IP
/// packets plus QUIC/H3 overhead, so quinn's conservative 1252 default would
/// cap path MTU growth below the tunnel MTU and could not carry a whole TUN
/// packet. Real edges also answer handshakes with flights above the textbook
/// 1280 bytes (1425 observed from Cloudflare), so the cap is 1452, quinn's
/// path-MTU-discovery upper bound. A detour re-frames each datagram inside the front node's stream
/// transport, but that framing does not enlarge the UDP datagram itself (TCP
/// segments the stream), so the same cap applies on both paths.
/// Alias of the shared fronted cap, so every QUIC-over-detour path
/// (Hysteria2, TUIC, Juicity, MASQUE h3) is guaranteed to agree.
const MAX_UDP_PAYLOAD_SIZE: u16 = crate::quic::FRONTED_UDP_PAYLOAD_SIZE;

/// DATAGRAM receive buffer. quinn advertises this as
/// `max_datagram_frame_size`, capped at `u16::MAX`.
const DATAGRAM_BUFFER_SIZE: usize = 1024 * 1024;

/// QUIC DATAGRAM context ID reserved for IP payloads (RFC 9484 section 5).
const IP_CONTEXT_ID: u64 = 0;

/// The CONNECT stream is the connection's first client-initiated bidirectional
/// stream: HTTP/3 control and QPACK streams are unidirectional, so its stream
/// ID is 0 and the Quarter Stream ID (`stream_id / 4`) is also 0.
const CONNECT_FLOW_ID: u64 = 0;

/// One IP packet at a time, from the tunnel device toward the endpoint.
/// [`TunnelDevice`] is the production source; tests substitute a source
/// that never blocks, so the shuttle's consumption rate is observable.
trait PacketSource: Send {
    async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize>;
}

impl PacketSource for TunnelDevice {
    async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        TunnelDevice::recv_packet(self, buffer).await
    }
}

/// Shuttle IP packets from the tunnel device to the MASQUE endpoint, one
/// QUIC DATAGRAM each. Returns when the tunnel shuts down, the device
/// closes, or the datagram transport fails.
async fn shuttle_tun_to_h3(
    mut source: impl PacketSource,
    conn: quinn::Connection,
    mut shutdown_signal: tokio::sync::watch::Receiver<bool>,
    label: String,
    mtu: u32,
) {
    let mut packet = vec![0u8; mtu as usize];
    let mut packets = 0usize;
    loop {
        let outcome = {
            let read = source.recv_packet(&mut packet);
            tokio::pin!(read);
            tokio::select! {
                result = &mut read => result,
                _ = shutdown_signal.changed() => break,
            }
        };
        match outcome {
            Ok(0) => break,
            Ok(length) => {
                packets += 1;
                if packets == 1 {
                    tracing::debug!("masque: first packet to {label}: {length} bytes (h3)");
                }
                let datagram = encode_ip_datagram(&packet[..length]);
                // `send_datagram` drops the oldest queued datagram when the
                // send buffer fills, so a fast tunnel kept producing while
                // the path could not drain, and the backlog landed in kernel
                // socket buffers. Waiting stalls the TUN reader until the
                // path drains; racing the wait against shutdown keeps
                // tunnel close from parking here.
                let send = conn.send_datagram_wait(datagram);
                tokio::pin!(send);
                let sent = tokio::select! {
                    result = &mut send => Some(result),
                    _ = shutdown_signal.changed() => None,
                };
                let Some(sent) = sent else { break };
                match sent {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::TooLarge) => {
                        // One IP packet does not fit the current path MTU.
                        // A real link drops that packet and keeps going;
                        // the old unconditional `break` killed every
                        // fronted tunnel on its first large packet.
                        static SEND_DROPS: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        let drops = SEND_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                        if drops <= 3 || drops.is_multiple_of(1000) {
                            tracing::warn!(drops, "masque h3 dropped an oversized IP datagram");
                        }
                        continue;
                    }
                    Err(error) => {
                        // UnsupportedByPeer / Disabled / ConnectionLost
                        // mean no IP packet can ever be carried again.
                        tracing::warn!(
                            %error,
                            "masque h3 datagram transport failed; stopping tunnel"
                        );
                        break;
                    }
                }
            }
            Err(error) => {
                tracing::debug!("masque packet device read failed: {error}");
                break;
            }
        }
    }
}

/// Open a WARP connect-ip tunnel over HTTP/3.
///
/// `endpoints` are already resolved by the caller, in answer order; the QUIC
/// connection is raced across them. On a detour, QUIC rides the framed UDP
/// transport the front node hands back, adapted into a quinn endpoint;
/// without one it binds a socket of its own as before.
#[allow(clippy::too_many_arguments)]
pub async fn open_h3(
    node: &Node,
    endpoints: &[SocketAddr],
    connect_timeout: Duration,
    mtu: u32,
    tun_name: &str,
    preferred: &[IpAddr],
    slot: usize,
    backend: TunnelBackend,
    detour: Option<&crate::proxy::detour::DetourPath>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<MasqueTunnel> {
    let config = node
        .masque()
        .ok_or_else(|| anyhow::anyhow!("masque node {} has no masque config", node.name))?;

    // WARP never assigns addresses, so a node without `ip` / `ipv6` cannot
    // build a usable tunnel. Failing here is better than a tunnel that comes
    // up with no source address and drops every packet.
    if preferred.is_empty() {
        anyhow::bail!(
            "masque node {}: HTTP/3 WARP endpoints do not send ADDRESS_ASSIGN; \
             configure `ip` or `ipv6`",
            node.name
        );
    }

    let (alive, shutdown, shutdown_signal) = MasqueTunnel::liveness();
    let tun_label = tun_name.to_string();

    let sni = config
        .tls
        .sni
        .clone()
        .unwrap_or_else(|| DEFAULT_SNI.to_string());
    let (established, endpoint) =
        race_quic_connection(node, endpoints, &sni, connect_timeout, detour, ctx).await?;
    let connection = established.connection;
    let quinn_endpoint = established.endpoint;
    let packet_endpoint = established.packet;
    tracing::debug!("masque: QUIC to {endpoint} established (sni {sni}) on {tun_name}");

    // WARP's edge does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL, so the
    // client has to enable both settings itself and not gate on the peer's.
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true);
    builder.enable_datagram(true);
    let (mut driver, mut sender): (_, SendRequest<h3_quinn::OpenStreams, Bytes>) = builder
        .build(H3QuinnConnection::new(connection.clone()))
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "masque node {}: HTTP/3 handshake failed: {error}",
                node.name
            )
        })?;

    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{CONNECT_AUTHORITY}/"))
        .header("capsule-protocol", "?1")
        .header("user-agent", "")
        .body(())?;
    // h3 reads the `:protocol` pseudo-header from the request's extensions.
    request.extensions_mut().insert(WARP_PROTOCOL);
    let mut request_stream = sender.send_request(request).await.map_err(|error| {
        anyhow::anyhow!(
            "masque node {}: CONNECT-IP request failed: {error}",
            node.name
        )
    })?;
    let response = request_stream.recv_response().await.map_err(|error| {
        anyhow::anyhow!(
            "masque node {}: CONNECT-IP response failed: {error}",
            node.name
        )
    })?;
    let status = response.status();
    tracing::debug!("masque: connect-ip on {tun_name} answered {status} over h3");
    if !status.is_success() {
        anyhow::bail!(
            "masque node {}: endpoint rejected cf-connect-ip with status {status}",
            node.name
        );
    }

    let device = TunnelDevice::create(backend, tun_name, preferred, mtu, slot)?;

    // TUN -> endpoint. Each IP packet becomes one QUIC DATAGRAM.
    let upstream_tun = device.clone();
    let upstream_conn = connection.clone();
    let upstream_alive = LivenessGuard::new(Arc::clone(&alive));
    let upstream_shutdown = shutdown.clone();
    let upstream_signal = shutdown_signal.clone();
    let upstream_label = tun_label.clone();
    tokio::spawn(async move {
        let _alive = upstream_alive;
        shuttle_tun_to_h3(
            upstream_tun,
            upstream_conn,
            upstream_signal,
            upstream_label,
            mtu,
        )
        .await;
        let _ = upstream_shutdown.send(true);
    });

    // Endpoint -> TUN. QUIC DATAGRAMs arrive whole, so unlike the HTTP/2
    // carrier there is no stream buffer and no flow control to release.
    let downstream_tun = device.clone();
    let downstream_conn = connection.clone();
    let downstream_alive = LivenessGuard::new(Arc::clone(&alive));
    let downstream_shutdown = shutdown.clone();
    let mut downstream_signal = shutdown_signal.clone();
    let downstream_label = tun_label.clone();
    tokio::spawn(async move {
        let _alive = downstream_alive;
        let mut packets = 0usize;
        loop {
            let next = downstream_conn.read_datagram();
            tokio::pin!(next);
            let datagram = tokio::select! {
                result = &mut next => result,
                _ = downstream_signal.changed() => break,
            };
            let datagram = match datagram {
                Ok(datagram) => datagram,
                Err(error) => {
                    tracing::debug!("masque h3 datagram read failed: {error}");
                    break;
                }
            };
            let Some(packet) = decode_ip_datagram(datagram) else {
                continue;
            };
            packets += 1;
            if packets == 1 {
                tracing::debug!(
                    "masque: first packet from {downstream_label}: {} bytes (h3)",
                    packet.len()
                );
            }
            if let Err(error) = downstream_tun.send_packet(&packet).await {
                tracing::debug!("masque packet device write failed: {error}");
                let _ = downstream_shutdown.send(true);
                return;
            }
        }
        let _ = downstream_shutdown.send(true);
    });

    // The HTTP/3 driver, the QUIC endpoint, the request handle and the CONNECT
    // stream all have to outlive the tunnel: dropping the endpoint closes the
    // connection, and dropping the CONNECT stream resets the tunnel. Park them
    // in one task that also runs the driver to completion.
    let park_alive = Arc::clone(&alive);
    let park_shutdown = shutdown.clone();
    let mut park_signal = shutdown_signal.clone();
    tokio::spawn(async move {
        let _endpoint = quinn_endpoint;
        // Dropping the packet endpoint stops the adapter workers that move
        // QUIC datagrams through the detour; it has to outlive the tunnel.
        let _packet_endpoint = packet_endpoint;
        let _sender = sender;
        let _request_stream = request_stream;
        let driver_closed = async {
            let error = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            tracing::debug!("masque h3 connection closed: {error}");
        };
        tokio::select! {
            _ = driver_closed => {}
            _ = park_signal.changed() => {}
        }
        park_alive.store(false, Ordering::Relaxed);
        let _ = park_shutdown.send(true);
    });

    Ok(MasqueTunnel::new(
        device,
        preferred.to_vec(),
        alive,
        shutdown,
    ))
}

/// Assemble the QUIC TLS config WARP expects: ALPN `h3`, the device client
/// certificate, and a public-key pin instead of PKI verification.
/// A QUIC connection to one WARP endpoint, plus the endpoint owners that
/// must outlive the tunnel built on it: dropping the quinn endpoint closes
/// the connection, and dropping the packet endpoint stops the adapter
/// workers that move datagrams through the detour.
struct EstablishedQuic {
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    packet: Option<Arc<crate::quic::PacketTransportEndpoint>>,
}

/// Establish the QUIC connection to the first of `endpoints` that answers,
/// racing them the way a direct dial races resolved addresses. The handshake
/// is the raced step: the TUN device and the h3 CONNECT are built once, on
/// the winner, so a losing attempt can never create a second device under
/// the same tunnel name.
async fn race_quic_connection(
    node: &Node,
    endpoints: &[SocketAddr],
    sni: &str,
    connect_timeout: Duration,
    detour: Option<&crate::proxy::detour::DetourPath>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<(EstablishedQuic, SocketAddr)> {
    // Resolve the front once for the whole race: a group front selected per
    // attempt would burn one round-robin turn per address tried, and the
    // attempts could ride different fronts.
    let carrier = match detour {
        Some(path) => {
            let first = endpoints.first().copied().ok_or_else(|| {
                anyhow::anyhow!("masque node {}: no resolved address to dial", node.name)
            })?;
            Some(
                path.resolve_udp_carrier(first)
                    .map_err(|error| path.wrap_setup_error(error, ctx.hop))?,
            )
        }
        None => None,
    };
    let ctx = *ctx;
    crate::address_race::race_resolved_addrs(endpoints, |endpoint| async move {
        let established =
            quic_connection_to(node, endpoint, sni, connect_timeout, detour, carrier, &ctx).await?;
        Ok((established, endpoint))
    })
    .await
    .ok_or_else(|| anyhow::anyhow!("masque node {}: no resolved address to dial", node.name))?
}

/// One QUIC handshake to one endpoint: the transport (a detour's framed UDP
/// transport, or a socket of our own), adapted into a quinn endpoint, then
/// the handshake itself with the same timeout a direct QUIC dial uses.
///
/// `carrier` is the front `race_quic_connection` resolved for this dial,
/// present exactly when `detour` is: the handshake reuses it instead of
/// selecting a group front again per attempted address.
async fn quic_connection_to(
    node: &Node,
    endpoint: SocketAddr,
    sni: &str,
    connect_timeout: Duration,
    detour: Option<&crate::proxy::detour::DetourPath>,
    carrier: Option<uuid::Uuid>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<EstablishedQuic> {
    let client = build_client_config(node, detour.is_some())?;
    // A detour cannot give us a real UDP socket, but it can give us a framed
    // UDP transport pinned to the WARP endpoint.
    // `packet_transport_endpoint_with_mtu` adapts that into a quinn
    // `AsyncUdpSocket`, so the QUIC handshake below is the same on both paths.
    let (quinn_endpoint, packet_endpoint) = match (detour, carrier) {
        (Some(path), Some(carrier)) => {
            let transport = path
                .connect_udp_via(carrier, endpoint, Some(node.host()), connect_timeout, ctx)
                .await
                .map_err(|error| {
                    let context = format!(
                        "masque node {}: {}: {error}",
                        node.name,
                        crate::proxy::detour::udp_carry_context(endpoint)
                    );
                    error.context(context)
                })?;
            let packet = Arc::new(
                crate::quic::packet_transport_endpoint_with_mtu(
                    transport,
                    endpoint,
                    MAX_UDP_PAYLOAD_SIZE,
                )
                .map_err(|error| {
                    anyhow::anyhow!(
                        "masque node {}: {}: {error}",
                        node.name,
                        crate::proxy::detour::quic_endpoint_context(endpoint)
                    )
                })?,
            );
            (packet.endpoint().clone(), Some(packet))
        }
        (None, None) => (
            crate::quic::client_endpoint_with_mtu(endpoint.is_ipv6(), MAX_UDP_PAYLOAD_SIZE)?,
            None,
        ),
        _ => unreachable!(
            "race_quic_connection resolves the carrier exactly when a detour is present"
        ),
    };
    let connecting = quinn_endpoint
        .connect_with(client, endpoint, sni)
        .map_err(|error| {
            anyhow::anyhow!("masque node {}: QUIC connect failed: {error}", node.name)
        })?;
    // quinn only ever reports a generic timeout / endpoint stopping here, but
    // the adapter workers know the datagram-level cause (send queue closed,
    // transport rejection, receive error). Surface it while the packet
    // endpoint is still alive, otherwise every fronted failure looks alike.
    match tokio::time::timeout(connect_timeout, connecting).await {
        Ok(Ok(connection)) => Ok(EstablishedQuic {
            connection,
            endpoint: quinn_endpoint,
            packet: packet_endpoint,
        }),
        Ok(Err(error)) => {
            let cause = packet_endpoint
                .as_ref()
                .and_then(|packet| packet.terminal_error())
                .map(|cause| format!("; transport error: {cause}"))
                .unwrap_or_default();
            anyhow::bail!(
                "masque node {}: QUIC handshake to {endpoint} failed: {error}{cause}",
                node.name
            );
        }
        Err(_) => {
            let cause = packet_endpoint
                .as_ref()
                .and_then(|packet| packet.terminal_error())
                .map(|cause| format!("; transport error: {cause}"))
                .unwrap_or_default();
            anyhow::bail!(
                "masque node {}: QUIC handshake to {endpoint} timed out after {connect_timeout:?}{cause}",
                node.name
            );
        }
    }
}

fn build_client_config(node: &Node, fronted: bool) -> anyhow::Result<ClientConfig> {
    let config = node
        .masque()
        .ok_or_else(|| anyhow::anyhow!("masque node {} has no masque config", node.name))?;
    let private_key = config.private_key.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "masque node {} has no private-key; WARP authenticates the device with a \
             client certificate",
            node.name
        )
    })?;
    let device = PKey::private_key_from_der(&warp::decode_base64(private_key, "private-key")?)?;
    let certificate = warp::self_signed(&device)?;
    let pinned = match config.endpoint_public_key.as_deref() {
        Some(key) => Some(PKey::public_key_from_der(&warp::decode_base64(
            key,
            "public-key",
        )?)?),
        None => {
            tracing::warn!(
                "masque node {}: no public-key, so the QUIC endpoint is not pinned",
                node.name
            );
            None
        }
    };

    let crypto = BoringQuicClientConfig::new(BoringQuicOptions {
        alpn_wire: ALPN_H3_WIRE.to_vec(),
        // With a pin, the custom verify callback replaces PKI. Without one the
        // SNI is still a decoy, so certificate verification has to be skipped.
        skip_cert_verify: pinned.is_none(),
        fingerprint: crate::tls::TlsFingerprint::Plain,
        ech_config_list: None,
        pin_sha256: None,
        client_certificate: Some(certificate),
        client_private_key: Some(device),
        endpoint_public_key: pinned,
        // A pinned endpoint must never resume: a PSK would skip the pin.
        ticket_key: None,
    })?;
    let mut client = ClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_SIZE));
    transport.max_concurrent_uni_streams(VarInt::from_u32(3));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    if fronted {
        // A detour carries whole UDP datagrams inside the front node's stream
        // transport (TCP segments the stream, so 1452-byte datagrams arrive
        // intact), but quinn cannot run path MTU discovery through an
        // abstract socket: it stays at the 1200-byte initial MTU and rejects
        // every 1280-byte TUN IP packet as "datagram too large". That killed
        // the tunnel right after CONNECT-IP answered 200 OK. Pin the send MTU
        // to the same cap the endpoint advertises instead of probing for it.
        transport.initial_mtu(MAX_UDP_PAYLOAD_SIZE);
        transport.mtu_discovery_config(None);
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

/// Wrap an IP packet in an HTTP/3 DATAGRAM payload:
/// `varint(Quarter Stream ID) || varint(Context ID = 0) || IP packet`.
fn encode_ip_datagram(packet: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(packet.len() + 4);
    put_varint(&mut buf, CONNECT_FLOW_ID);
    put_varint(&mut buf, IP_CONTEXT_ID);
    buf.extend_from_slice(packet);
    buf.freeze()
}

/// Unwrap one HTTP/3 DATAGRAM, checking both identifiers before handing the
/// remaining bytes to the TUN device. Datagrams for another flow or context
/// are dropped, not treated as IP packets.
fn decode_ip_datagram(datagram: Bytes) -> Option<Bytes> {
    let mut cursor: &[u8] = &datagram;
    let flow_id = read_varint(&mut cursor)?;
    if flow_id != CONNECT_FLOW_ID {
        tracing::trace!("masque h3: dropping datagram for flow {flow_id}");
        return None;
    }
    let context_id = read_varint(&mut cursor)?;
    if context_id != IP_CONTEXT_ID {
        tracing::trace!("masque h3: dropping datagram for context {context_id}");
        return None;
    }
    if cursor.is_empty() {
        return None;
    }
    // quinn already hands us a refcounted buffer. Slice the two IDs off the
    // front instead of copying the whole IP packet a second time on the
    // downstream path of every datagram.
    let header_len = datagram.len() - cursor.len();
    Some(datagram.slice(header_len..))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_datagram_round_trips_with_both_ids() {
        let packet: Vec<u8> = b"\x45\x00\x00\x14test-payload".to_vec();
        let encoded = encode_ip_datagram(&packet);
        // flow id 0, context id 0, then the packet verbatim.
        assert_eq!(&encoded[..2], b"\x00\x00");
        assert_eq!(
            decode_ip_datagram(encoded.clone()).unwrap().as_ref(),
            packet.as_slice()
        );
    }

    #[test]
    fn datagram_without_capsule_wrapper() {
        // The HTTP/2 carrier wraps packets in a DATAGRAM capsule. HTTP/3 must
        // not: there is no type/length header, only the two IDs.
        let packet = b"\x45\x00\x00\x14";
        let encoded = encode_ip_datagram(packet);
        assert_eq!(&encoded[..], b"\x00\x00\x45\x00\x00\x14");
    }

    #[test]
    fn foreign_flow_or_context_is_dropped() {
        let mut wrong_flow = BytesMut::new();
        put_varint(&mut wrong_flow, 1);
        put_varint(&mut wrong_flow, 0);
        wrong_flow.extend_from_slice(b"\x45\x00");
        assert!(decode_ip_datagram(wrong_flow.freeze()).is_none());

        let mut wrong_context = BytesMut::new();
        put_varint(&mut wrong_context, 0);
        put_varint(&mut wrong_context, 7);
        wrong_context.extend_from_slice(b"\x45\x00");
        assert!(decode_ip_datagram(wrong_context.freeze()).is_none());
    }

    #[test]
    fn truncated_datagrams_are_dropped() {
        assert!(decode_ip_datagram(Bytes::from_static(b"")).is_none());
        assert!(decode_ip_datagram(Bytes::from_static(b"\x00")).is_none());
        assert!(decode_ip_datagram(Bytes::from_static(b"\x00\x00")).is_none());
    }

    #[test]
    fn warps_protocol_value_is_cf_connect_ip() {
        assert_eq!(WARP_PROTOCOL.as_str(), "cf-connect-ip");
        assert_ne!(WARP_PROTOCOL.as_str(), "connect-ip");
    }

    /// Congestion controller that never grows its window: a two-MTU window,
    /// so at most one packet is in flight and the datagram send buffer drains
    /// one packet per round trip, parking `send_datagram_wait` once the buffer
    /// fills. Two MTUs is the floor: quinn blocks a packet when `in_flight +
    /// segment >= window`, so a one-MTU window cannot send even the first
    /// packet and the handshake deadlocks.
    struct FrozenWindow;

    impl quinn::congestion::Controller for FrozenWindow {
        fn on_congestion_event(
            &mut self,
            _now: std::time::Instant,
            _sent: std::time::Instant,
            _is_persistent_congestion: bool,
            _lost_bytes: u64,
        ) {
        }
        fn on_mtu_update(&mut self, _new_mtu: u16) {}
        fn window(&self) -> u64 {
            2400
        }
        fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
            Box::new(Self)
        }
        fn initial_window(&self) -> u64 {
            2400
        }
        fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
            self
        }
    }

    struct FrozenWindowFactory;

    impl quinn::congestion::ControllerFactory for FrozenWindowFactory {
        fn build(
            self: Arc<Self>,
            _now: std::time::Instant,
            _current_mtu: u16,
        ) -> Box<dyn quinn::congestion::Controller> {
            Box::new(FrozenWindow)
        }
    }

    /// Packet source that yields the same IP packet on every read and counts
    /// reads, so the test can observe how fast the shuttle consumes packets.
    struct CountingPacketSource {
        packets: Arc<std::sync::atomic::AtomicUsize>,
        packet: Vec<u8>,
    }

    impl PacketSource for CountingPacketSource {
        async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.packets.fetch_add(1, Ordering::Relaxed);
            let length = self.packet.len().min(buffer.len());
            buffer[..length].copy_from_slice(&self.packet[..length]);
            Ok(length)
        }
    }

    /// One in-memory UDP datagram: payload plus the sender's address, so the
    /// receiving endpoint can route its reply.
    struct MemDatagram {
        src: SocketAddr,
        payload: Vec<u8>,
    }

    /// A quinn `AsyncUdpSocket` backed by tokio channels instead of the
    /// kernel: the sandbox forbids UDP sockets outright, and the fixed
    /// delivery delay makes the round trip — and therefore the datagram
    /// drain rate — deterministic.
    #[derive(Debug)]
    struct MemUdpSocket {
        addr: SocketAddr,
        inbound: std::sync::Mutex<tokio::sync::mpsc::Receiver<MemDatagram>>,
        peer: tokio::sync::mpsc::Sender<MemDatagram>,
        delay: Duration,
        inflight: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// `try_send` never reports `WouldBlock` — delivery is deferred to a
    /// spawned task — so the writability poller can always answer ready.
    #[derive(Debug)]
    struct AlwaysWritable;

    impl quinn::UdpPoller for AlwaysWritable {
        fn poll_writable(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl quinn::AsyncUdpSocket for MemUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(AlwaysWritable)
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            // Bound the deferred deliveries: an unthrottled sender must not
            // turn the test into an unbounded queue of spawned tasks. UDP
            // may drop.
            if self
                .inflight
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                >= 8192
            {
                self.inflight
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            let datagram = MemDatagram {
                src: self.addr,
                payload: transmit.contents.to_vec(),
            };
            let peer = self.peer.clone();
            let delay = self.delay;
            let inflight = Arc::clone(&self.inflight);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = peer.try_send(datagram);
                inflight.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context<'_>,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::task::Poll<io::Result<usize>> {
            let mut inbound = self.inbound.lock().unwrap();
            match inbound.poll_recv(cx) {
                std::task::Poll::Ready(Some(datagram)) => {
                    let len = datagram.payload.len().min(bufs[0].len());
                    bufs[0][..len].copy_from_slice(&datagram.payload[..len]);
                    meta[0] = quinn::udp::RecvMeta {
                        addr: datagram.src,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    std::task::Poll::Ready(Ok(1))
                }
                // The peer is gone; park instead of spinning on empty reads.
                std::task::Poll::Ready(None) => std::task::Poll::Pending,
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.addr)
        }
    }

    fn mem_socket_pair(delay: Duration) -> (Arc<MemUdpSocket>, Arc<MemUdpSocket>) {
        let (client_tx, client_rx) = tokio::sync::mpsc::channel::<MemDatagram>(1024);
        let (server_tx, server_rx) = tokio::sync::mpsc::channel::<MemDatagram>(1024);
        let client_addr: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let client = Arc::new(MemUdpSocket {
            addr: client_addr,
            inbound: std::sync::Mutex::new(client_rx),
            peer: server_tx,
            delay,
            inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let server = Arc::new(MemUdpSocket {
            addr: server_addr,
            inbound: std::sync::Mutex::new(server_rx),
            peer: client_tx,
            delay,
            inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        (client, server)
    }

    /// A QUIC pair over in-memory sockets whose client can only keep one
    /// packet in flight: the server accepts and then never reads datagrams,
    /// and the 5ms one-way link delay makes the client's send buffer drain
    /// at one packet per ~10ms round trip.
    async fn throttled_quic_pair() -> (quinn::Endpoint, quinn::Endpoint, quinn::Connection) {
        let (client_socket, server_socket) = mem_socket_pair(Duration::from_millis(5));
        let (server_config, cert) =
            crate::quic::testutil::server_config_with_cert(&[b"h3"], true).unwrap();
        let server = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        let acceptor = server.clone();
        tokio::spawn(async move {
            // Accept one connection and hold it open without reading
            // datagrams; the endpoint is dropped when the test ends.
            if let Some(incoming) = acceptor.accept().await
                && let Ok(conn) = incoming.await
            {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                drop(conn);
            }
        });
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(tokio_rustls::rustls::pki_types::CertificateDer::from(cert))
            .unwrap();
        let mut rustls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        rustls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(FrozenWindowFactory));
        client_config.transport_config(Arc::new(transport));
        let mut client = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            client_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        client.set_default_client_config(client_config);
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect(server_addr, "localhost").unwrap(),
        )
        .await
        .expect("in-memory QUIC handshake timed out")
        .unwrap();
        (server, client, conn)
    }

    // Multi-threaded: without the fix the shuttle never yields, so on a
    // current-thread runtime it would starve the test's own timers.
    #[tokio::test(flavor = "multi_thread")]
    async fn shuttle_stalls_when_datagram_buffer_fills() {
        let (_server, _client, conn) = throttled_quic_pair().await;
        let (shutdown, signal) = tokio::sync::watch::channel(false);
        let packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let source = CountingPacketSource {
            packets: Arc::clone(&packets),
            packet: vec![0x45u8; 1000],
        };
        let shuttle = tokio::spawn(shuttle_tun_to_h3(
            source,
            conn,
            signal,
            "test".to_string(),
            1500,
        ));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let consumed = packets.load(Ordering::Relaxed);
        let _ = shutdown.send(true);
        tokio::time::timeout(Duration::from_secs(5), shuttle)
            .await
            .expect("shuttle did not stop after shutdown")
            .unwrap();
        // Calibrated: with backpressure the shuttle consumes ~1,100 packets
        // in 500ms (one 1 MiB send buffer plus one packet per ~10ms round
        // trip); without it, ~180,000. 10,000 sits an order of magnitude
        // from both.
        assert!(
            consumed < 10_000,
            "shuttle consumed {consumed} packets in 500ms with a one-packet window; backpressure is not stalling it"
        );
    }

    // Multi-threaded: without the fix the shuttle never yields, so on a
    // current-thread runtime it would starve the test's own timers.
    #[tokio::test(flavor = "multi_thread")]
    async fn shuttle_send_wait_is_interrupted_by_shutdown() {
        let (_server, _client, conn) = throttled_quic_pair().await;
        let (shutdown, signal) = tokio::sync::watch::channel(false);
        let packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let source = CountingPacketSource {
            packets: Arc::clone(&packets),
            packet: vec![0x45u8; 1000],
        };
        let shuttle = tokio::spawn(shuttle_tun_to_h3(
            source,
            conn,
            signal,
            "test".to_string(),
            1500,
        ));
        // Let the send buffer fill so the shuttle parks inside
        // `send_datagram_wait` before closing the tunnel.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = shutdown.send(true);
        tokio::time::timeout(Duration::from_secs(5), shuttle)
            .await
            .expect("shuttle did not stop after shutdown while blocked in send_datagram_wait")
            .unwrap();
    }
}
