// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 9298 CONNECT-UDP over HTTP/3, using the default URI template.
use super::{
    outbound::{Outbound, OutboundCapabilities, UDP_IDLE},
    vless_out::DIAL_TIMEOUT,
    Metadata,
};
use crate::{
    transport::{quic, tcp_tls},
    Error, Result,
};
use futures_util::future::BoxFuture;
use masque::{Client, Target};
use reality_net::{Address, AsyncStream, Packet, UdpSession};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{mpsc, watch, Mutex};

pub struct MasqueOutbound {
    tag: String,
    host: String,
    port: u16,
    authority: http::uri::Authority,
    roots: Option<rustls::RootCertStore>,
    changes: watch::Sender<()>,
}
fn protocol(e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("MASQUE: {e}"))
}
impl MasqueOutbound {
    pub fn from_link(tag: impl Into<String>, link: &str) -> Result<Self> {
        let invalid = || Error::Config("MASQUE: expected masque://host[:port]".into());
        let url = url::Url::parse(link).map_err(|_| invalid())?;
        if url.scheme() != "masque"
            || url.password().is_some()
            || !url.username().is_empty()
            || url.query().is_some()
            || !matches!(url.path(), "" | "/")
            || url.port() == Some(0)
        {
            return Err(invalid());
        }
        let host = url.host_str().ok_or_else(invalid)?;
        let port = url.port().unwrap_or(443);
        let authority = format!("{host}:{port}").parse().map_err(|_| invalid())?;
        Ok(Self {
            tag: tag.into(),
            host: host.trim_matches(['[', ']']).into(),
            port,
            authority,
            roots: None,
            changes: watch::channel(()).0,
        })
    }
    pub fn with_roots(mut self, roots: rustls::RootCertStore) -> Self {
        self.roots = Some(roots);
        self
    }
    async fn association(&self) -> Result<Arc<dyn UdpSession>> {
        let mut changes = self.changes.subscribe();
        let config = quic::client_config(self.roots.clone(), vec![b"h3".to_vec()])?;
        let mut last = protocol("no address");
        for addr in tcp_tls::resolve_server(&self.host, self.port).await? {
            let mut endpoint = quic::direct_endpoint(addr.is_ipv6())?;
            endpoint.set_default_client_config(config.clone());
            let client = match Client::connect(&endpoint, addr, self.authority.clone(), true).await
            {
                Ok(client) => Arc::new(client),
                Err(e) => {
                    last = protocol(e);
                    continue;
                }
            };
            let (replies, rx) = mpsc::channel(64);
            let session = Association {
                _endpoint: endpoint,
                client: client.clone(),
                flows: Mutex::new(HashMap::new()),
                replies: replies.clone(),
                rx: Mutex::new(rx),
            };
            tokio::spawn(async move {
                tokio::select! {
                    _=changes.changed()=>{},
                    _=replies.closed()=>{},
                    _=client.closed()=>{},
                }
                client.close();
            });
            return Ok(Arc::new(session));
        }
        Err(last)
    }
}
impl Outbound for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn clash_type(&self) -> &'static str {
        "MASQUE"
    }
    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities {
            tcp: Some(false),
            udp: Some(true),
            tcp_detour: Some(false),
        }
    }
    fn server(&self) -> Option<(String, u16)> {
        Some((self.host.clone(), self.port))
    }
    fn network_changed(&self) {
        self.changes.send_replace(());
    }
    fn connect<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>> {
        Box::pin(async { Err(protocol("CONNECT-UDP does not carry TCP")) })
    }
    fn udp<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>> {
        Box::pin(async move {
            tokio::time::timeout(DIAL_TIMEOUT, self.association())
                .await
                .map_err(|_| protocol("dial timed out"))?
        })
    }
}

type Dest = (Address, u16);
struct Association {
    _endpoint: quinn::Endpoint,
    client: Arc<Client>,
    flows: Mutex<HashMap<Dest, mpsc::Sender<Vec<u8>>>>,
    replies: mpsc::Sender<Packet>,
    rx: Mutex<mpsc::Receiver<Packet>>,
}

impl UdpSession for Association {
    fn send(&self, dst: Address, port: u16, data: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let key = (dst, port);
            let mut flows = self.flows.lock().await;
            flows.retain(|_, tx| !tx.is_closed());
            if let Some(tx) = flows.get(&key) {
                let _ = tx.try_send(data);
                return Ok(());
            }
            if flows.len() >= 32 {
                return Ok(());
            }
            let target = Target::new(key.0.to_string(), port).map_err(protocol)?;
            let tunnel = tokio::time::timeout(DIAL_TIMEOUT, self.client.open_tunnel(&target))
                .await
                .map_err(|_| protocol("CONNECT-UDP timed out"))?
                .map_err(protocol)?;
            let (mut send, mut recv) = tunnel.split();
            send.send(&data).await.map_err(protocol)?;
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
            flows.insert(key.clone(), tx);
            let replies = self.replies.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _=replies.closed()=>break,
                        _=tokio::time::sleep(UDP_IDLE)=>break,
                        packet=rx.recv()=>{
                            let Some(packet)=packet else{break};
                            if send.send(&packet).await.is_err(){break}
                        }
                        response=recv.recv()=>{
                            let Ok(Some(bytes))=response else{break};
                            let _=replies.try_send((key.0.clone(),port,bytes.to_vec()));
                        }
                    }
                }
            });
            Ok(())
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<Option<Packet>>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            tokio::select! {
                packet=rx.recv()=>Ok(packet),
                _=self.client.closed()=>Ok(None),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    #[tokio::test]
    async fn connect_udp_loopback() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let server_config = masque::server_config(
            vec![cert.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        )
        .unwrap();
        let server =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let outbound =
            MasqueOutbound::from_link("udp", &format!("masque://{}", server.local_addr().unwrap()))
                .unwrap()
                .with_roots(roots);
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = echo.local_addr().unwrap();
        let proxy = masque::proxy::Proxy::new([dest], true).unwrap();
        let task = tokio::spawn(async move { proxy.serve(&server).await });
        let addr = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST);
        let meta = Metadata {
            inbound: "test".into(),
            source: dest,
            network: super::super::Network::Tcp,
            target: addr.clone(),
            port: dest.port(),
            sniffed: None,
            inbound_type: "socks",
            user_id: None,
            rule: None,
        };
        assert!(outbound.connect(&meta).await.is_err());
        tokio::time::timeout(Duration::from_secs(8), async {
            let session = outbound.association().await.unwrap();
            session
                .send(addr.clone(), dest.port(), b"hello".to_vec())
                .await
                .unwrap();
            let mut buf = [0; 32];
            let (len, src) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..len], src).await.unwrap();
            assert_eq!(
                session.recv().await.unwrap(),
                Some((addr, dest.port(), b"hello".to_vec()))
            );
            outbound.network_changed();
            assert!(session.recv().await.unwrap().is_none());
        })
        .await
        .unwrap();
        task.abort();
    }
}
