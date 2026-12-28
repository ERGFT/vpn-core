// SPDX-License-Identifier: GPL-3.0-or-later
//! Hysteria 2 QUIC policy, socket rotation and packet wrapping.
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::hysteria2::PortRange;
use crate::hysteria2_obfs::{salamander_unwrap, salamander_wrap};
use crate::transport::quic::{client_config_inner, direct_endpoint, PlainSocket};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::RootCertStore;

/// Build a QUIC client config for Hysteria 2 with Quinn's BBR controller.
///
/// Hysteria uses BBR by default when no per-direction Brutal bandwidth is
/// configured. Keep the default for the repository's other QUIC users intact.
pub(crate) fn hysteria2_client_config(
    roots: Option<RootCertStore>,
    alpn: Vec<Vec<u8>>,
) -> Result<quinn::ClientConfig> {
    client_config_inner(
        roots,
        alpn,
        Some(Arc::new(quinn::congestion::BbrConfig::default())),
    )
}

/// A socket generation stays fixed to one local source port. The endpoint
/// receives an explicit Quinn rebind for each hop, allowing Quinn to validate
/// the new path while it still polls the previous socket.
#[derive(Debug)]
struct HopSocketState {
    ports: Vec<PortRange>,
    active: Arc<PlainSocket>,
    active_port: u16,
    peer: Option<SocketAddr>,
}

#[derive(Debug)]
pub(crate) struct PortHopState {
    state: Mutex<HopSocketState>,
}

pub(crate) fn random_hysteria2_port(ports: &[PortRange]) -> Result<u16> {
    let total: u64 = ports
        .iter()
        .map(|range| u64::from(range.last) - u64::from(range.first) + 1)
        .sum();
    if total == 0 {
        return Err(Error::Config("Hysteria 2: список портов пуст".into()));
    }
    let mut index = rand::random::<u64>() % total;
    for range in ports {
        let width = u64::from(range.last) - u64::from(range.first) + 1;
        if index < width {
            return Ok(range.first + index as u16);
        }
        index -= width;
    }
    Err(Error::Config("Hysteria 2: не удалось выбрать порт".into()))
}

impl PortHopState {
    fn bind_socket(ipv6: bool) -> Result<Arc<PlainSocket>> {
        let bind = if ipv6 {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let sock = crate::net_protect::udp_bind(bind)?.into_std()?;
        sock.set_nonblocking(true)?;
        Ok(Arc::new(PlainSocket(tokio::net::UdpSocket::from_std(
            sock,
        )?)))
    }

    fn new(ports: Vec<PortRange>, initial_port: u16, ipv6: bool) -> Result<Arc<Self>> {
        if ports.is_empty()
            || !ports
                .iter()
                .any(|range| (range.first..=range.last).contains(&initial_port))
        {
            return Err(Error::Config(
                "Hysteria 2: начальный порт отсутствует в списке port hopping".into(),
            ));
        }
        Ok(Arc::new(Self {
            state: Mutex::new(HopSocketState {
                ports,
                active: Self::bind_socket(ipv6)?,
                active_port: initial_port,
                peer: None,
            }),
        }))
    }

    fn next_port(ports: &[PortRange], current: u16) -> u16 {
        let total: u64 = ports
            .iter()
            .map(|range| u64::from(range.last) - u64::from(range.first) + 1)
            .sum();
        if total <= 1 {
            return current;
        }
        let current_occurrences: u64 = ports
            .iter()
            .filter(|range| (range.first..=range.last).contains(&current))
            .count() as u64;
        let alternatives = total - current_occurrences;
        if alternatives == 0 {
            return current;
        }
        let mut index = rand::random::<u64>() % alternatives;
        for range in ports {
            let lower = u64::from(range.last) - u64::from(range.first) + 1;
            if (range.first..=range.last).contains(&current) {
                let before_current = u64::from(current - range.first);
                if index < before_current {
                    return range.first + index as u16;
                }
                index -= before_current;
                let after_current = u64::from(range.last - current);
                if index < after_current {
                    return current + 1 + index as u16;
                }
                index -= after_current;
            } else if index < lower {
                return range.first + index as u16;
            } else {
                index -= lower;
            }
        }
        current
    }

    fn rotate(&self, ipv6: bool) -> Result<(u16, Arc<PlainSocket>)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .ports
            .iter()
            .map(|range| u32::from(range.last) - u32::from(range.first) + 1)
            .sum::<u32>()
            <= 1
        {
            return Ok((state.active_port, Arc::clone(&state.active)));
        }
        let next = Self::next_port(&state.ports, state.active_port);
        let socket = Self::bind_socket(ipv6)?;
        state.active = Arc::clone(&socket);
        state.active_port = next;
        Ok((next, socket))
    }

    fn current_socket(self: &Arc<Self>) -> Arc<PortHopSocket> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::new(PortHopSocket {
            state: Arc::clone(self),
            socket: Arc::clone(&state.active),
            port: state.active_port,
        })
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        endpoint: quinn::Endpoint,
        interval: Duration,
        ipv6: bool,
        salamander_key: Option<Vec<u8>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let ports_len: u64 = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ports
            .iter()
            .map(|range| u64::from(range.last) - u64::from(range.first) + 1)
            .sum();
        if ports_len <= 1 {
            return None;
        }
        let state = Arc::clone(self);
        Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                match state.rotate(ipv6) {
                    Ok((port, socket)) => {
                        let hopping: Arc<dyn AsyncUdpSocket> = Arc::new(PortHopSocket {
                            state: Arc::clone(&state),
                            socket,
                            port,
                        });
                        let replacement: Arc<dyn AsyncUdpSocket> = match salamander_key.as_deref() {
                            Some(key) => SalamanderSocket::new(hopping, key),
                            None => hopping,
                        };
                        match endpoint.rebind_abstract(replacement) {
                            Ok(()) => tracing::debug!(
                                port,
                                "Hysteria 2 UDP socket rebound after port hop"
                            ),
                            Err(error) => {
                                tracing::warn!(%error, port, "Hysteria 2 UDP socket rebind failed")
                            }
                        }
                    }
                    Err(error) => tracing::warn!(%error, "Hysteria 2 UDP socket rotation failed"),
                }
            }
        }))
    }
}

#[derive(Debug)]
struct PortHopSocket {
    state: Arc<PortHopState>,
    socket: Arc<PlainSocket>,
    port: u16,
}

impl AsyncUdpSocket for PortHopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PortHopPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut state = self
            .state
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.peer.is_none() {
            state.peer = Some(transmit.destination);
        }
        let mut destination = transmit.destination;
        destination.set_port(self.port);
        let send_one =
            |contents: &[u8]| self.socket.0.try_send_to(contents, destination).map(|_| ());
        match transmit.segment_size {
            Some(segment_size) if segment_size < transmit.contents.len() => {
                if segment_size == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "QUIC provided a zero-sized UDP segment",
                    ));
                }
                for packet in transmit.contents.chunks(segment_size) {
                    send_one(packet)?;
                }
                Ok(())
            }
            _ => send_one(transmit.contents),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let peer = {
            let state = self
                .state
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.peer
        };
        let buffer = bufs.first_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC receive buffer is missing",
            )
        });
        let buffer = match buffer {
            Ok(buffer) => buffer,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let metadata = meta.first_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC receive metadata is missing",
            )
        });
        let metadata = match metadata {
            Ok(metadata) => metadata,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let mut read_buf = tokio::io::ReadBuf::new(buffer);
        match self.socket.0.poll_recv_from(cx, &mut read_buf) {
            Poll::Ready(Ok(addr)) => {
                let len = read_buf.filled().len();
                let peer_addr = peer.filter(|peer| peer.ip() == addr.ip()).unwrap_or(addr);
                *metadata = RecvMeta {
                    // Port hopping changes the UDP destination, but it is
                    // still the same QUIC peer. Reporting the server's
                    // observed source port here would make Quinn interpret
                    // every hop as remote path migration and reject an
                    // otherwise valid response from the official server.
                    addr: peer_addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[derive(Debug)]
struct PortHopPoller {
    socket: Arc<PortHopSocket>,
}

impl UdpPoller for PortHopPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket.socket.0.poll_send_ready(cx)
    }
}

/// Create a Hysteria endpoint using a random initial remote port and a fresh
/// local UDP socket per hop; optional Salamander framing wraps each datagram.
pub(crate) fn hysteria2_endpoint(
    ipv6: bool,
    ports: Vec<PortRange>,
    initial_port: u16,
    salamander_key: Option<&[u8]>,
) -> Result<(quinn::Endpoint, Option<Arc<PortHopState>>)> {
    if !ports
        .iter()
        .any(|range| range.first != initial_port || range.last != initial_port)
    {
        let endpoint = match salamander_key {
            Some(key) => salamander_endpoint(ipv6, key)?,
            None => direct_endpoint(ipv6)?,
        };
        return Ok((endpoint, None));
    }
    let state = PortHopState::new(ports, initial_port, ipv6)?;
    let hopping: Arc<dyn AsyncUdpSocket> = state.current_socket();
    let socket: Arc<dyn AsyncUdpSocket> = match salamander_key {
        Some(key) => SalamanderSocket::new(hopping, key),
        None => hopping,
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((endpoint, Some(state)))
}
/// QUIC socket wrapper that applies the Hysteria 2 Salamander packet format.
pub(crate) struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    key: Arc<[u8]>,
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket")
            .field("inner", &self.inner)
            .field("key", &crate::redact::Redacted)
            .finish()
    }
}

impl SalamanderSocket {
    fn new(inner: Arc<dyn AsyncUdpSocket>, key: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            inner,
            key: Arc::from(key),
        })
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let send_one = |payload: &[u8]| {
            let frame = salamander_wrap(&self.key, payload);
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &frame,
                segment_size: None,
                src_ip: transmit.src_ip,
            })
        };
        match transmit.segment_size {
            Some(segment_size) if segment_size < transmit.contents.len() => {
                if segment_size == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "QUIC provided a zero-sized UDP segment",
                    ));
                }
                for packet in transmit.contents.chunks(segment_size) {
                    send_one(packet)?;
                }
                Ok(())
            }
            _ => send_one(transmit.contents),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let received = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
            if received == 0 {
                return Poll::Ready(Ok(0));
            }
            let meta = meta.first_mut().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "QUIC did not provide receive metadata",
                )
            })?;
            let packet = bufs.first_mut().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "QUIC did not provide a receive buffer",
                )
            })?;
            let packet = packet.get_mut(..meta.len).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UDP datagram length exceeds its receive buffer",
                )
            })?;
            match salamander_unwrap(&self.key, packet) {
                Ok(len) => {
                    meta.len = len;
                    meta.stride = len;
                    return Poll::Ready(Ok(1));
                }
                // Salamander has no authentication tag. QUIC rejects packets
                // produced with the wrong key; malformed short frames are dropped.
                Err(_) => continue,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }
}

/// QUIC endpoint that wraps each UDP packet in Hysteria 2 Salamander framing.
pub(crate) fn salamander_endpoint(ipv6: bool, key: &[u8]) -> Result<quinn::Endpoint> {
    let bind = if ipv6 {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let sock = crate::net_protect::udp_bind(bind)?.into_std()?;
    sock.set_nonblocking(true)?;
    let sock = tokio::net::UdpSocket::from_std(sock)?;
    let socket = SalamanderSocket::new(Arc::new(PlainSocket(sock)), key);
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?)
}
#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::RootCertStore;

    use super::{
        hysteria2_client_config, random_hysteria2_port, PortHopSocket, PortHopState, RecvMeta,
    };
    use crate::hysteria2::PortRange;
    use crate::transport::quic::client_config;

    #[tokio::test]
    async fn hysteria2_uses_bbr_and_other_quic_clients_keep_cubic() {
        use rcgen::{CertificateParams, KeyPair};

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec!["quic-test.local".into()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let certificate = CertificateDer::from(cert.der().to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], private_key)
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let hysteria_config =
            hysteria2_client_config(Some(roots.clone()), vec![b"h3".to_vec()]).unwrap();
        let regular_config = client_config(Some(roots), vec![b"h3".to_vec()]).unwrap();
        let server_addr = server.local_addr().unwrap();

        async fn connect(
            server: &quinn::Endpoint,
            server_addr: std::net::SocketAddr,
            config: quinn::ClientConfig,
        ) -> quinn::Connection {
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(config);
            let connecting = endpoint.connect(server_addr, "quic-test.local").unwrap();
            let accepting = async { server.accept().await.unwrap().await.unwrap() };
            let (client, _server) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(connecting, accepting)
            })
            .await
            .unwrap();
            client.unwrap()
        }

        let hysteria_connection = connect(&server, server_addr, hysteria_config).await;
        assert!(
            hysteria_connection
                .congestion_state()
                .into_any()
                .is::<quinn::congestion::Bbr>(),
            "Hysteria 2 must select Quinn BBR"
        );
        hysteria_connection.close(0u32.into(), b"test complete");

        let regular_connection = connect(&server, server_addr, regular_config).await;
        assert!(
            regular_connection
                .congestion_state()
                .into_any()
                .is::<quinn::congestion::Cubic>(),
            "existing QUIC users must keep Quinn's default Cubic controller"
        );
        regular_connection.close(0u32.into(), b"test complete");
        server.close(0u32.into(), b"test complete");
    }

    #[test]
    fn initial_hysteria2_port_is_chosen_from_configured_ranges() {
        let ports = [
            PortRange {
                first: 443,
                last: 445,
            },
            PortRange {
                first: 8443,
                last: 8443,
            },
        ];
        for _ in 0..100 {
            let port = random_hysteria2_port(&ports).unwrap();
            assert!(ports
                .iter()
                .any(|range| (range.first..=range.last).contains(&port)));
        }
        assert!(random_hysteria2_port(&[]).is_err());
    }

    #[test]
    fn port_hop_never_repeats_the_current_port_when_alternatives_exist() {
        let ports = [
            PortRange {
                first: 443,
                last: 445,
            },
            PortRange {
                first: 8443,
                last: 8443,
            },
        ];
        for current in [443, 444, 445, 8443] {
            for _ in 0..100 {
                let next = PortHopState::next_port(&ports, current);
                assert_ne!(next, current);
                assert!(ports
                    .iter()
                    .any(|range| (range.first..=range.last).contains(&next)));
            }
        }
        let overlapping = [
            PortRange {
                first: 443,
                last: 444,
            },
            PortRange {
                first: 444,
                last: 445,
            },
        ];
        for _ in 0..100 {
            assert_ne!(PortHopState::next_port(&overlapping, 444), 444);
        }
    }

    #[tokio::test]
    async fn hop_uses_a_fresh_socket_and_receives_from_the_previous_socket() {
        use std::io::IoSliceMut;
        use std::task::Poll;

        use quinn::udp::Transmit;
        use quinn::AsyncUdpSocket;

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        assert_ne!(peer_addr.port(), u16::MAX);
        let state = PortHopState::new(
            vec![PortRange {
                first: peer_addr.port(),
                last: peer_addr.port() + 1,
            }],
            peer_addr.port(),
            false,
        )
        .unwrap();
        let old_local_addr = state
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .local_addr()
            .unwrap();
        let old_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, old_local_addr.port()));
        let socket = state.current_socket();
        assert_eq!(socket.local_addr().unwrap(), old_local_addr);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match socket.try_send(&Transmit {
                    destination: peer_addr,
                    ecn: None,
                    contents: b"initial packet",
                    segment_size: None,
                    src_ip: None,
                }) {
                    Ok(()) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::task::yield_now().await;
                    }
                    Err(error) => panic!("initial UDP send failed: {error}"),
                }
            }
        })
        .await
        .unwrap();
        let mut peer_buffer = [0; 32];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut peer_buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&peer_buffer[..len], b"initial packet");

        state.rotate(false).unwrap();
        let new_addr = state
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .local_addr()
            .unwrap();
        assert_ne!(old_addr.port(), new_addr.port());
        assert_eq!(socket.local_addr().unwrap().port(), old_addr.port());
        assert_ne!(
            state.current_socket().local_addr().unwrap().port(),
            old_addr.port()
        );

        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(b"late packet", old_addr).await.unwrap();

        let mut buffer = [0u8; 64];
        let (received, packet_len, metadata_addr) = {
            let mut bufs = [IoSliceMut::new(&mut buffer)];
            let mut meta = [RecvMeta {
                addr: "127.0.0.1:0".parse().unwrap(),
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            }];
            let received = tokio::time::timeout(Duration::from_secs(2), async {
                std::future::poll_fn(|cx| match socket.poll_recv(cx, &mut bufs, &mut meta) {
                    Poll::Ready(result) => Poll::Ready(result),
                    Poll::Pending => Poll::Pending,
                })
                .await
            })
            .await
            .unwrap()
            .unwrap();
            (received, meta[0].len, meta[0].addr)
        };
        assert_eq!(received, 1);
        assert_eq!(&buffer[..packet_len], b"late packet");
        assert_eq!(metadata_addr, peer_addr);
    }

    #[tokio::test]
    async fn hop_sends_to_the_new_remote_port() {
        use quinn::udp::Transmit;
        use quinn::AsyncUdpSocket;

        let (first, second) = (20_000..60_000)
            .find_map(|port| {
                let first = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
                let second = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port + 1)).ok()?;
                Some((first, second))
            })
            .expect("two consecutive localhost UDP ports should be available");
        first.set_nonblocking(true).unwrap();
        second.set_nonblocking(true).unwrap();
        let first = tokio::net::UdpSocket::from_std(first).unwrap();
        let second = tokio::net::UdpSocket::from_std(second).unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let ports = vec![PortRange {
            first: first_addr.port(),
            last: second_addr.port(),
        }];
        let state = PortHopState::new(ports, first_addr.port(), false).unwrap();
        let socket = state.current_socket();
        let mut poller = Arc::clone(&socket).create_io_poller();

        tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .unwrap()
        .unwrap();

        socket
            .try_send(&Transmit {
                destination: first_addr,
                ecn: None,
                contents: b"before hop",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let mut buffer = [0u8; 32];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), first.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..len], b"before hop");

        let (selected, local_socket) = state.rotate(false).unwrap();
        assert_eq!(selected, second_addr.port());
        let new_socket = Arc::new(PortHopSocket {
            state: Arc::clone(&state),
            socket: local_socket,
            port: selected,
        });
        let mut new_poller = Arc::clone(&new_socket).create_io_poller();
        tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| new_poller.as_mut().poll_writable(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        new_socket
            .try_send(&Transmit {
                destination: first_addr,
                ecn: None,
                contents: b"after hop",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), second.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..len], b"after hop");
    }

    #[tokio::test]
    async fn port_hop_state_can_bind_ipv6_sockets() {
        let state = PortHopState::new(
            vec![PortRange {
                first: 443,
                last: 444,
            }],
            443,
            true,
        )
        .unwrap();
        let first_addr = state
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .0
            .local_addr()
            .unwrap();
        assert!(first_addr.is_ipv6());

        state.rotate(true).unwrap();
        let second_addr = state
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .0
            .local_addr()
            .unwrap();
        assert!(second_addr.is_ipv6());
        assert_ne!(first_addr.port(), second_addr.port());
    }
}
