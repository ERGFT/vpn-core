// SPDX-License-Identifier: GPL-3.0-or-later
//! TUIC v5, QUIC stream relay mode. A UDP association owns one connection.
use super::{
    outbound::{Outbound, OutboundCapabilities},
    vless_out::DIAL_TIMEOUT,
    Metadata,
};
use crate::{
    transport::{quic, tcp_tls},
    Error, Result,
};
use futures_util::future::BoxFuture;
use quinn::{Connection, Endpoint};
use reality_net::{Address, AsyncStream, Packet, UdpSession};
use std::{
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{io::AsyncReadExt, sync::Mutex};
use zeroize::Zeroizing;

pub struct TuicOutbound {
    tag: String,
    host: String,
    port: u16,
    sni: String,
    id: uuid::Uuid,
    password: Zeroizing<Vec<u8>>,
    roots: Option<rustls::RootCertStore>,
    changes: tokio::sync::watch::Sender<()>,
    tcp: Mutex<Option<Arc<Session>>>,
    generation: std::sync::atomic::AtomicU64,
}

struct Session {
    _endpoint: Endpoint,
    conn: Connection,
    generation: u64,
    heartbeat: tokio::task::JoinHandle<()>,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.heartbeat.abort();
        self.conn.close(0u32.into(), b"shutdown");
    }
}
fn protocol(e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("TUIC: {e}"))
}

impl TuicOutbound {
    pub fn from_link(tag: impl Into<String>, link: &str) -> Result<Self> {
        let invalid = || Error::Config("TUIC v5: invalid URI or unsupported option".into());
        let url = url::Url::parse(link).map_err(|_| invalid())?;
        if url.scheme() != "tuic" || !matches!(url.path(), "" | "/") {
            return Err(invalid());
        }
        let host = url
            .host_str()
            .ok_or_else(invalid)?
            .trim_matches(['[', ']'])
            .to_owned();
        let port = url.port().filter(|p| *p > 0).ok_or_else(invalid)?;
        let id = uuid::Uuid::parse_str(url.username()).map_err(|_| invalid())?;
        let raw = url
            .password()
            .filter(|p| !p.is_empty())
            .ok_or_else(invalid)?;
        let password =
            Zeroizing::new(percent_encoding::percent_decode_str(raw).collect::<Vec<_>>());
        if password.len() > 255 {
            return Err(invalid());
        }
        let mut sni = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "sni" if !v.is_empty() && sni.is_none() => sni = Some(v.into_owned()),
                "alpn" if v == "h3" => {}
                "udp_relay_mode" if v == "quic" => {}
                _ => return Err(invalid()),
            }
        }
        let sni = sni.unwrap_or_else(|| host.clone());
        rustls_pki_types::ServerName::try_from(sni.as_str()).map_err(|_| invalid())?;
        Ok(Self {
            tag: tag.into(),
            host,
            port,
            sni,
            id,
            password,
            roots: None,
            changes: tokio::sync::watch::channel(()).0,
            tcp: Mutex::new(None),
            generation: Default::default(),
        })
    }
    pub fn with_roots(mut self, roots: rustls::RootCertStore) -> Self {
        self.roots = Some(roots);
        self
    }
    async fn dial(&self) -> Result<Arc<Session>> {
        let mut changes = self.changes.subscribe();
        let heartbeat_changes = changes.clone();
        // Cancel resolution, handshake or authentication before a stale dial
        // can hold the TCP cache lock until the normal dial timeout.
        tokio::select! {
            biased;
            _ = changes.changed() => Err(protocol("network changed")),
            result = self.dial_on_path(heartbeat_changes) => result,
        }
    }

    async fn dial_on_path(
        &self,
        mut changes: tokio::sync::watch::Receiver<()>,
    ) -> Result<Arc<Session>> {
        let generation = self.generation.load(Ordering::Acquire);
        let config = quic::client_config(self.roots.clone(), vec![b"h3".to_vec()])?;
        let mut last = protocol("no server address");
        for addr in tcp_tls::resolve_server(&self.host, self.port).await? {
            let endpoint = quic::direct_endpoint(addr.is_ipv6())?;
            let connecting = endpoint
                .connect_with(config.clone(), addr, &self.sni)
                .map_err(protocol)?;
            let conn = match connecting.await {
                Ok(c) => c,
                Err(e) => {
                    last = protocol(e);
                    continue;
                }
            };
            let mut auth = Zeroizing::new([0u8; 50]);
            auth[..2].copy_from_slice(&[5, 0]);
            auth[2..18].copy_from_slice(self.id.as_bytes());
            conn.export_keying_material(&mut auth[18..], self.id.as_bytes(), &self.password)
                .map_err(|_| protocol("TLS exporter failed"))?;
            let mut send = conn.open_uni().await.map_err(protocol)?;
            send.write_all(&auth[..]).await.map_err(protocol)?;
            send.finish().map_err(protocol)?;
            if self.generation.load(Ordering::Acquire) != generation {
                return Err(protocol("network changed"));
            }
            let c = conn.clone();
            let heartbeat = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _=changes.changed()=>{c.close(0u32.into(),b"network changed");break}
                        _=c.closed()=>break,
                        _=tokio::time::sleep(Duration::from_secs(10))=>{}
                    }
                    if c.send_datagram(bytes::Bytes::from_static(&[5, 4])).is_err() {
                        break;
                    }
                }
            });
            return Ok(Arc::new(Session {
                _endpoint: endpoint,
                conn,
                generation,
                heartbeat,
            }));
        }
        Err(last)
    }
}

fn encode(buf: &mut Vec<u8>, addr: &Address, port: u16) -> Result<()> {
    match addr {
        Address::Domain(d) if (1..=255).contains(&d.len()) => {
            buf.extend([0, d.len() as u8]);
            buf.extend(d.as_bytes())
        }
        Address::Ipv4(v) => {
            buf.push(1);
            buf.extend(v.octets())
        }
        Address::Ipv6(v) => {
            buf.push(2);
            buf.extend(v.octets())
        }
        _ => return Err(protocol("invalid domain")),
    }
    buf.extend(port.to_be_bytes());
    Ok(())
}

impl Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn clash_type(&self) -> &'static str {
        "TUIC"
    }
    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::TCP_UDP_TERMINAL
    }
    fn server(&self) -> Option<(String, u16)> {
        Some((self.host.clone(), self.port))
    }
    fn network_changed(&self) {
        self.changes.send_replace(());
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut cache) = self.tcp.try_lock() {
            cache.take();
        }
    }
    fn connect<'a>(&'a self, meta: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move {
            tokio::time::timeout(DIAL_TIMEOUT, async {
                let mut req = vec![5, 1];
                encode(&mut req, &meta.target, meta.port)?;
                let session = {
                    let mut cache = self.tcp.lock().await;
                    match cache.as_ref() {
                        Some(s)
                            if s.conn.close_reason().is_none()
                                && s.generation == self.generation.load(Ordering::Acquire) =>
                        {
                            s.clone()
                        }
                        _ => {
                            let s = self.dial().await?;
                            *cache = Some(s.clone());
                            s
                        }
                    }
                };
                let (mut send, recv) = session.conn.open_bi().await.map_err(protocol)?;
                send.write_all(&req).await.map_err(protocol)?;
                Ok(Box::new(tokio::io::join(recv, send)) as Box<dyn AsyncStream>)
            })
            .await
            .map_err(|_| protocol("TCP dial timed out"))?
        })
    }
    fn udp<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>> {
        Box::pin(async move {
            let session = tokio::time::timeout(DIAL_TIMEOUT, self.dial())
                .await
                .map_err(|_| protocol("UDP dial timed out"))??;
            Ok(Arc::new(Association {
                session,
                id: rand::random(),
                next: AtomicU16::new(0),
            }) as Arc<dyn UdpSession>)
        })
    }
}
struct Association {
    session: Arc<Session>,
    id: u16,
    next: AtomicU16,
}
impl UdpSession for Association {
    fn send(&self, dst: Address, port: u16, data: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let len = u16::try_from(data.len()).map_err(|_| protocol("UDP packet too large"))?;
            let mut req = vec![5, 2];
            req.extend(self.id.to_be_bytes());
            req.extend(self.next.fetch_add(1, Ordering::Relaxed).to_be_bytes());
            req.extend([1, 0]);
            req.extend(len.to_be_bytes());
            encode(&mut req, &dst, port)?;
            let mut stream = self.session.conn.open_uni().await.map_err(protocol)?;
            stream.write_all(&req).await.map_err(protocol)?;
            stream.write_all(&data).await.map_err(protocol)?;
            stream.finish().map_err(protocol)
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<Option<Packet>>> {
        Box::pin(async move {
            let mut stream = self.session.conn.accept_uni().await.map_err(protocol)?;
            tokio::time::timeout(DIAL_TIMEOUT, async {
                let mut header = [0; 10];
                AsyncReadExt::read_exact(&mut stream, &mut header).await?;
                if header[..2] != [5, 2]
                    || header[2..4] != self.id.to_be_bytes()
                    || header[6..8] != [1, 0]
                {
                    return Err(protocol("invalid UDP header or unsupported fragmentation"));
                }
                let addr = match stream.read_u8().await? {
                    0 => {
                        let n = stream.read_u8().await?;
                        let mut buf = vec![0; n.into()];
                        AsyncReadExt::read_exact(&mut stream, &mut buf).await?;
                        Address::Domain(String::from_utf8(buf).map_err(protocol)?)
                    }
                    1 => Address::Ipv4(stream.read_u32().await?.into()),
                    2 => Address::Ipv6(stream.read_u128().await?.into()),
                    _ => return Err(protocol("invalid address type")),
                };
                let port = stream.read_u16().await?;
                let mut data = vec![0; u16::from_be_bytes([header[8], header[9]]).into()];
                AsyncReadExt::read_exact(&mut stream, &mut data).await?;
                Ok(Some((addr, port, data)))
            })
            .await
            .map_err(|_| protocol("UDP packet timed out"))?
        })
    }
}
