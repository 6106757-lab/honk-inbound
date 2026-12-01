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
//!
//! # Carrier lifetime
//!
//! Everything whose `Drop` would tear the tunnel down — the quinn endpoint,
//! the detour adapter, the `SendRequest`, the CONNECT stream and the HTTP/3
//! connection driver — is owned by **one** task. That task polls the driver,
//! both packet shuttles and the CONNECT stream concurrently; the first one to
//! finish ends the carrier and releases every handle together. There is no
//! second place that can mark the tunnel dead, and no task that can be left
//! behind holding a stale connection.
//!
//! The driver starts being polled *during* the CONNECT handshake, not after
//! it: `poll_control` is what accepts the peer's control/QPACK streams and
//! reads its SETTINGS, and a handshake that races a parked driver is a
//! scheduling-dependent handshake.
//!
//! # Flow control
//!
//! The upstream shuttle uses `send_datagram_wait`, which blocks for datagram
//! buffer space instead of letting quinn discard the oldest queued packet.
//! Back pressure therefore reaches the packet device (and from there the
//! kernel's TCP stack), which is where congestion control belongs. A slow
//! link can no longer silently lose the SYN/ACK-sized packets at the head of
//! the queue — the failure mode that used to present as an unexplained dial
//! timeout that extra logging happened to mask.
//!
//! The tunnel MTU is negotiated against `max_datagram_size()` before the
//! packet device is created, so a full IP packet always fits one QUIC
//! DATAGRAM. The path MTU is pinned to the WARP cap on every route and path
//! MTU discovery is disabled: a connect-ip packet device has a *static* MTU,
//! so a QUIC path whose MTU grows and shrinks underneath it just produces
//! windows in which whole IP packets are rejected. quinn's default 1200-byte
//! start plus a probe loop that needs several RTTs (and backs off for a minute
//! after a black hole) is what made slow links time out while fast links
//! worked: on a fast link discovery finishes before the first full packet.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use boring::pkey::PKey;
use bytes::{Bytes, BytesMut};
use h3::client::SendRequest;
use h3::ext::Protocol;
use h3_quinn::Connection as H3QuinnConnection;
use honk_config::node::Node;
use quinn::{ClientConfig, SendDatagramError, TransportConfig, VarInt};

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

/// UDP payload size used by every QUIC-over-WARP path. WARP endpoints carry
/// 1280-byte IP packets plus QUIC/H3 overhead, and real edges answer the
/// handshake with flights above the textbook 1280 bytes (1425 observed from
/// Cloudflare). A detour re-frames each datagram inside the front node's
/// stream transport, but TCP segments that stream rather than enlarging the
/// UDP datagram, so the same cap applies on both paths.
const MAX_UDP_PAYLOAD_SIZE: u16 = crate::quic::FRONTED_UDP_PAYLOAD_SIZE;

/// Bytes prepended to every IP packet: `varint(flow 0) || varint(context 0)`.
/// Both values are zero, so each encodes as a single byte.
const DATAGRAM_PREFIX_LEN: usize = 2;

/// QUIC DATAGRAM receive buffer. quinn derives the advertised
/// `max_datagram_frame_size` from this.
const DATAGRAM_RECV_BUFFER_SIZE: usize = 1024 * 1024;

/// QUIC DATAGRAM send buffer. Deliberately much smaller than quinn's 1 MiB
/// default: a large queue on a slow link only builds seconds of standing
/// latency before back pressure reaches the packet device. This bound keeps
/// that latency bounded while still absorbing a burst of full-size packets.
const DATAGRAM_SEND_BUFFER_SIZE: usize = 128 * 1024;

/// IPv6 requires a link MTU of at least 1280. A DATAGRAM that cannot carry
/// that cannot back a connect-ip tunnel at all.
const MIN_IP_MTU: usize = 1280;

/// QUIC DATAGRAM context ID reserved for IP payloads (RFC 9484 section 5).
const IP_CONTEXT_ID: u64 = 0;

/// The CONNECT stream is the connection's first client-initiated bidirectional
/// stream: HTTP/3 control and QPACK streams are unidirectional, so its stream
/// ID is 0 and the Quarter Stream ID (`stream_id / 4`) is also 0.
const CONNECT_FLOW_ID: u64 = 0;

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

    // The handshake and the connection driver are polled together. Polling the
    // driver is what accepts the peer's control/QPACK streams and reads its
    // SETTINGS; parking it until after CONNECT made the handshake depend on
    // tokio's scheduling. A CONNECT that never answers must also be bounded,
    // or it holds the node's tunnel mutex forever.
    // The pinned futures borrow `sender` and `driver`; keeping them inside
    // their own block ends those borrows before both handles move into the
    // owner task. `tokio::pin!` shadows the value with a Pin to a hidden
    // stack slot, so merely dropping the Pin is not enough.
    let connect_outcome = {
        let sender_ref = &mut sender;
        let connect = async move {
            let mut stream = sender_ref.send_request(request).await.map_err(|error| {
                anyhow::anyhow!(
                    "masque node {}: CONNECT-IP request failed: {error}",
                    node.name
                )
            })?;
            let response = stream.recv_response().await.map_err(|error| {
                anyhow::anyhow!(
                    "masque node {}: CONNECT-IP response failed: {error}",
                    node.name
                )
            })?;
            Ok::<_, anyhow::Error>((stream, response.status()))
        };
        tokio::pin!(connect);
        let driver_poll = std::future::poll_fn(|cx| driver.poll_close(cx));
        tokio::pin!(driver_poll);

        tokio::time::timeout(connect_timeout, async {
            tokio::select! {
                result = &mut connect => result,
                error = &mut driver_poll => Err(anyhow::anyhow!(
                    "masque node {}: HTTP/3 connection closed during CONNECT: {error:?}",
                    node.name
                )),
            }
        })
        .await
    };
    let (request_stream, status) = connect_outcome.map_err(|_| {
        anyhow::anyhow!(
            "masque node {}: CONNECT-IP over HTTP/3 timed out after {connect_timeout:?}",
            node.name
        )
    })??;
    tracing::debug!("masque: connect-ip on {tun_name} answered {status} over h3");
    if !status.is_success() {
        anyhow::bail!(
            "masque node {}: endpoint rejected cf-connect-ip with status {status}",
            node.name
        );
    }

    // A DATAGRAM that cannot hold one full IP packet is not a slower tunnel;
    // it is a tunnel that loses every large packet. Refuse to build one rather
    // than letting the shuttles fail silently later.
    let capacity = connection.max_datagram_size().ok_or_else(|| {
        anyhow::anyhow!(
            "masque node {}: WARP endpoint did not enable QUIC DATAGRAMs",
            node.name
        )
    })?;
    let effective_mtu = negotiated_mtu(mtu, capacity).ok_or_else(|| {
        anyhow::anyhow!(
            "masque node {}: QUIC DATAGRAM capacity of {capacity} bytes cannot carry \
             an IPv6 MTU of {MIN_IP_MTU} bytes (configured {mtu}, prefix \
             {DATAGRAM_PREFIX_LEN}); check the path MTU or lower the tunnel mtu",
            node.name
        )
    })?;
    tracing::debug!(
        "masque: {tun_name} uses MTU {effective_mtu} (configured {mtu}, \
         DATAGRAM capacity {capacity})"
    );

    let device = TunnelDevice::create(backend, tun_name, preferred, effective_mtu, slot)?;

    // One owner for every handle whose drop would tear the carrier down. The
    // first branch to finish ends the tunnel; the rest are cancelled with it.
    let owner_alive = Arc::clone(&alive);
    let mut owner_signal = shutdown_signal;
    let owner_device = device.clone();
    let owner_conn = connection.clone();
    let owner_label = tun_name.to_string();
    tokio::spawn(async move {
        let _guard = LivenessGuard::new(owner_alive);
        let _endpoint = quinn_endpoint;
        let _packet_endpoint = packet_endpoint;
        let _sender = sender;
        let mut request_stream = request_stream;
        let mut driver = driver;

        let upstream = upstream_loop(&owner_device, &owner_conn, effective_mtu, &owner_label);
        let downstream = downstream_loop(&owner_device, &owner_conn, &owner_label);
        let driver_closed = driver.wait_idle();
        let connect_drained = async {
            // Draining the CONNECT stream releases HTTP/3 flow control and
            // notices a stream reset. An EOF is *not* a tunnel teardown:
            // WARP carries IP packets in QUIC DATAGRAMs, a channel independent
            // of this stream, and an edge may FIN its send half after the 200.
            // Only a reset/error ends the carrier; after EOF we simply keep
            // the handle alive and let QUIC closure or shutdown decide.
            loop {
                match request_stream.recv_data().await {
                    Ok(Some(_)) => continue,
                    Err(_) => break,
                    Ok(None) => std::future::pending::<()>().await,
                }
            }
        };
        let quic_closed = owner_conn.closed();
        tokio::pin!(
            upstream,
            downstream,
            driver_closed,
            connect_drained,
            quic_closed
        );

        tokio::select! {
            _ = &mut upstream => tracing::debug!("masque h3 upstream on {owner_label} ended"),
            _ = &mut downstream => tracing::debug!("masque h3 downstream on {owner_label} ended"),
            error = &mut driver_closed => {
                tracing::debug!("masque h3 driver on {owner_label} closed: {error:?}");
            }
            _ = &mut connect_drained => {
                tracing::debug!("masque h3 CONNECT stream on {owner_label} ended");
            }
            error = &mut quic_closed => {
                tracing::debug!("masque h3 QUIC connection on {owner_label} closed: {error:?}");
            }
            _ = owner_signal.changed() => {
                tracing::debug!("masque h3 carrier on {owner_label} shut down");
            }
        }
        // Dropping this task (including via the LivenessGuard) is the single
        // teardown path: every parked handle is released here, and the guard
        // clears `alive`. No second task needs a shutdown broadcast.
    });

    Ok(MasqueTunnel::new(
        device,
        preferred.to_vec(),
        alive,
        shutdown,
    ))
}

/// The largest IP MTU that fits the QUIC DATAGRAM capacity after the two
/// identifier bytes, capped by the configured MTU. `None` means the path
/// cannot carry an IPv6-minimum packet and the tunnel must not be built.
fn negotiated_mtu(configured: u32, capacity: usize) -> Option<u32> {
    let usable = (configured as usize).min(capacity.saturating_sub(DATAGRAM_PREFIX_LEN));
    (usable >= MIN_IP_MTU).then_some(usable as u32)
}

/// TUN -> endpoint. Each IP packet becomes one QUIC DATAGRAM, submitted with
/// back pressure so a slow link slows the packet device instead of discarding
/// the packets queued ahead of it.
async fn upstream_loop(
    device: &TunnelDevice,
    connection: &quinn::Connection,
    mtu: u32,
    label: &str,
) {
    let mut packet = vec![0u8; mtu as usize];
    loop {
        let length = match device.recv_packet(&mut packet).await {
            Ok(0) => return,
            Ok(length) => length,
            Err(error) => {
                tracing::debug!("masque h3 packet read on {label} failed: {error}");
                return;
            }
        };
        let datagram = encode_ip_datagram(&packet[..length]);
        if let Err(error) = send_datagram(connection, datagram).await {
            tracing::warn!("masque h3 upstream on {label} stopped: {error}");
            return;
        }
    }
}

/// Submit one DATAGRAM, waiting for buffer space rather than letting quinn
/// drop older packets. Every failure is terminal and reported: a carrier that
/// keeps losing full packets is worse than one that is torn down and rebuilt.
/// Path MTU discovery is disabled, so a `TooLarge` cannot recover on its own.
async fn send_datagram(connection: &quinn::Connection, datagram: Bytes) -> anyhow::Result<()> {
    match connection.send_datagram_wait(datagram).await {
        Ok(()) => Ok(()),
        Err(SendDatagramError::TooLarge) => anyhow::bail!(
            "QUIC DATAGRAM cannot carry a full IP packet; \
             the negotiated tunnel MTU no longer fits the path"
        ),
        Err(error) => anyhow::bail!("QUIC DATAGRAM transport failed: {error}"),
    }
}

/// Endpoint -> TUN. QUIC DATAGRAMs arrive whole, so unlike the HTTP/2
/// carrier there is no stream buffer and no flow control to release.
async fn downstream_loop(device: &TunnelDevice, connection: &quinn::Connection, label: &str) {
    loop {
        let datagram = match connection.read_datagram().await {
            Ok(datagram) => datagram,
            Err(error) => {
                tracing::debug!("masque h3 datagram read on {label} failed: {error}");
                return;
            }
        };
        let Some(packet) = decode_ip_datagram(datagram) else {
            continue;
        };
        if let Err(error) = device.send_packet(&packet).await {
            tracing::debug!("masque h3 packet write on {label} failed: {error}");
            return;
        }
    }
}

/// A QUIC connection to one WARP endpoint, plus the endpoint owners that
/// must outlive the tunnel built on it: dropping the quinn endpoint closes the
/// connection, and dropping the packet endpoint stops the adapter workers
/// that move datagrams through the detour.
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
    let client = build_client_config(node)?;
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

/// Assemble the QUIC TLS config WARP expects: ALPN `h3`, the device client
/// certificate, and a public-key pin instead of PKI verification.
///
/// The path MTU is pinned to [`MAX_UDP_PAYLOAD_SIZE`] on every route, direct
/// and fronted alike, and path MTU discovery is disabled. connect-ip carries
/// whole 1280-byte IP packets in single DATAGRAMs; with quinn's 1200-byte
/// default the path only becomes usable after a probe loop that needs several
/// RTTs and backs off for a minute after a black hole. That is why a fast
/// link worked while a slow one timed out, and why the old code had to pin
/// the MTU on fronted tunnels only. A detour additionally cannot run path MTU
/// discovery through its abstract socket.
fn build_client_config(node: &Node) -> anyhow::Result<ClientConfig> {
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
    transport.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER_SIZE));
    transport.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER_SIZE);
    transport.max_concurrent_uni_streams(VarInt::from_u32(3));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    // WARP endpoints answer handshakes with flights above 1280 bytes, so the
    // cap is known to be usable on the paths we dial. A detour additionally
    // cannot run path MTU discovery through its abstract socket.
    transport.initial_mtu(MAX_UDP_PAYLOAD_SIZE);
    transport.mtu_discovery_config(None);
    client.transport_config(Arc::new(transport));
    Ok(client)
}

/// Wrap an IP packet in an HTTP/3 DATAGRAM payload:
/// `varint(Quarter Stream ID) || varint(Context ID = 0) || IP packet`.
fn encode_ip_datagram(packet: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(packet.len() + DATAGRAM_PREFIX_LEN);
    put_varint(&mut buf, CONNECT_FLOW_ID);
    put_varint(&mut buf, IP_CONTEXT_ID);
    buf.extend_from_slice(packet);
    let encoded = buf.freeze();
    debug_assert_eq!(encoded.len() - packet.len(), DATAGRAM_PREFIX_LEN);
    encoded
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

    #[test]
    fn mtu_is_capped_by_datagram_capacity() {
        assert_eq!(negotiated_mtu(1280, 1400), Some(1280));
        assert_eq!(negotiated_mtu(1400, 1300), Some(1298));
        // One byte short of carrying an IPv6-minimum packet.
        assert_eq!(negotiated_mtu(1280, 1281), None);
        assert_eq!(negotiated_mtu(1280, 1200), None);
        assert_eq!(negotiated_mtu(1280, 0), None);
    }

    #[test]
    fn negotiated_mtu_fits_one_datagram() {
        let capacity = 1400usize;
        let mtu = negotiated_mtu(1280, capacity).unwrap() as usize;
        assert!(mtu + DATAGRAM_PREFIX_LEN <= capacity);
        // A full-size packet really does encode within that capacity.
        assert_eq!(encode_ip_datagram(&vec![0u8; mtu]).len(), mtu + DATAGRAM_PREFIX_LEN);
    }

    #[test]
    fn send_buffer_absorbs_a_burst_without_building_latency() {
        assert!(DATAGRAM_SEND_BUFFER_SIZE > MIN_IP_MTU + DATAGRAM_PREFIX_LEN);
        assert!(DATAGRAM_SEND_BUFFER_SIZE < DATAGRAM_RECV_BUFFER_SIZE);
        assert_eq!(MAX_UDP_PAYLOAD_SIZE, crate::quic::FRONTED_UDP_PAYLOAD_SIZE);
    }
}
