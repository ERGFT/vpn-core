// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::transport::{self, config::TransportConfig, scope, tcp_tls, xhttp};
use rustls::{crypto::aws_lc_rs, HandshakeKind, RootCertStore, ServerConfig};
use tokio::sync::mpsc;

fn pair() -> Value {
    let mut v = config();
    let mut other = v["tunnels"][0].clone();
    other["tag"] = json!("media");
    v["tunnels"].as_array_mut().unwrap().push(other);
    v["route"]["rules"] = json!([{"user_id":42,"tunnel":"media"}]);
    v
}

async fn generations(d: &Dispatcher) -> [Arc<Generation>; 2] {
    let s = d.acquire().0;
    let mut m = meta(443);
    m.user_id = Some(1);
    let a = s.bind(m.clone()).await.unwrap();
    m.user_id = Some(42);
    let b = s.bind(m).await.unwrap();
    assert!(!Arc::ptr_eq(&a.exit, &b.exit));
    assert!(!Arc::ptr_eq(&a.transport, &b.transport));
    [a.transport, b.transport]
}

fn tls() -> (RootCertStore, ServerConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut provider = aws_lc_rs::default_provider();
    // Force a retry on cold clients to observe the key exchange hint.
    provider.kx_groups = vec![aws_lc_rs::kx_group::SECP256R1];
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        )
        .unwrap();
    (roots, server)
}

async fn handshake(
    client: Arc<rustls::ClientConfig>,
    server: &tokio_rustls::TlsAcceptor,
) -> HandshakeKind {
    let (a, b) = tokio::io::duplex(65536);
    let (kind, ()) = tokio::join!(
        async {
            let mut stream = tokio_rustls::TlsConnector::from(client)
                .connect("localhost".try_into().unwrap(), a)
                .await
                .unwrap();
            // Read past the post-handshake tickets.
            stream.read_u8().await.unwrap();
            stream.get_ref().1.handshake_kind().unwrap()
        },
        async {
            let mut stream = server.accept(b).await.unwrap();
            stream.write_u8(1).await.unwrap();
            stream.flush().await.unwrap();
        }
    );
    kind
}

#[tokio::test]
async fn tls_tickets_and_group_hints_stay_with_the_client() {
    let d = Dispatcher::new(&parse(&pair())).unwrap();
    let [a, b] = generations(&d).await;
    let (roots, server) = tls();
    let server = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let client = |g: Arc<Generation>| {
        let roots = roots.clone();
        async move {
            Arc::new(
                g.run(async { transport::test_tls_client(roots) })
                    .await
                    .unwrap(),
            )
        }
    };
    let first = client(a).await;
    assert_eq!(
        handshake(first.clone(), &server).await,
        HandshakeKind::FullWithHelloRetryRequest
    );
    assert_eq!(handshake(first, &server).await, HandshakeKind::Resumed);
    assert_eq!(
        handshake(client(b).await, &server).await,
        HandshakeKind::FullWithHelloRetryRequest
    );
}

async fn pooled(h3: bool) {
    let d = Dispatcher::new(&parse(&pair())).unwrap();
    let [a, b] = generations(&d).await;
    let (roots, mut server) = tls();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let port = if h3 {
        server.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server)).unwrap();
        let ep = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let port = ep.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let conn = incoming.await.unwrap();
                tx.send(conn.remote_address()).unwrap();
                tokio::spawn(async move {
                    let mut h = h3::server::Connection::<_, bytes::Bytes>::new(
                        h3_quinn::Connection::new(conn),
                    )
                    .await
                    .unwrap();
                    let _ = h.accept().await;
                });
            }
        });
        port
    } else {
        server.alpn_protocols = vec![b"h2".to_vec()];
        let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((sock, peer)) = listener.accept().await {
                let tls = accept.accept(sock).await.unwrap();
                tx.send(peer).unwrap();
                tokio::spawn(async move {
                    let mut h = h2::server::handshake(tls).await.unwrap();
                    let _ = h.accept().await;
                });
            }
        });
        port
    };
    let proto = if h3 { "h3" } else { "h2" };
    let vless=crate::vless::VlessConfig::parse(&format!("vless://11111111-1111-1111-1111-111111111111@127.0.0.1:{port}?type=xhttp&security=tls&sni=localhost&alpn={proto}")).unwrap();
    let mut cfg = TransportConfig::from(&vless);
    cfg.ca_roots = Some(Arc::new(roots));
    a.run(xhttp::probe_pool(&cfg, h3)).await.unwrap();
    let first = rx.recv().await.unwrap();
    a.run(xhttp::probe_pool(&cfg, h3)).await.unwrap();
    b.run(xhttp::probe_pool(&cfg, h3)).await.unwrap();
    assert_ne!(first, rx.recv().await.unwrap());
    b.run(xhttp::probe_pool(&cfg, h3)).await.unwrap();
    assert!(rx.try_recv().is_err());
    let prefix = if h3 { "xhttp3" } else { "xhttp" };
    assert_eq!(
        transport::h2pool::connections(&format!("{prefix}|{}", cfg.pool_key())),
        0
    );
    d.network_changed();
    assert!(a.run(xhttp::probe_pool(&cfg, h3)).await.is_err());
    generations(&d).await[0]
        .run(xhttp::probe_pool(&cfg, h3))
        .await
        .unwrap();
    rx.recv().await.unwrap();
}

#[tokio::test]
async fn http2_pool_is_private() {
    timeout(Duration::from_secs(8), pooled(false))
        .await
        .unwrap();
}
#[tokio::test]
async fn http3_quic_pool_is_private() {
    timeout(Duration::from_secs(8), pooled(true)).await.unwrap();
}

#[tokio::test]
async fn udp_sessions_do_not_mix_replies() {
    let d = Dispatcher::new(&parse(&pair())).unwrap();
    let peer = socket().await;
    let mut m = meta(peer.local_addr().unwrap().port());
    m.network = Network::Udp;
    let client = |id, byte| {
        let mut m = m.clone();
        m.user_id = Some(id);
        d.udp(m, move |udp| {
            Box::pin(async move {
                udp.send(vec![byte]).await?;
                assert_eq!(udp.recv().await?.unwrap().2, [byte]);
                Ok(())
            })
        })
    };
    let server = async {
        let mut buf = [0; 1];
        let (_, first) = peer.recv_from(&mut buf).await.unwrap();
        let data = buf;
        let (_, second) = peer.recv_from(&mut buf).await.unwrap();
        assert_ne!(first, second);
        peer.send_to(&buf, second).await.unwrap();
        peer.send_to(&data, first).await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        let (a, b, ()) = tokio::join!(client(1, 1), client(42, 2), server);
        a.unwrap();
        b.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn background_dials_keep_private_bootstrap_and_retire_on_reload() {
    let boot = socket().await;
    let mut v = pair();
    v["dns"]["servers"][1] =
        json!({"tag":"boot","address":boot.local_addr().unwrap().to_string(),"detour":"work"});
    v["dns"]["bootstrap"] = json!("boot");
    let d = Dispatcher::new(&parse(&v)).unwrap();
    let [a, b] = generations(&d).await;
    let old = d.acquire().0;
    let weak = Arc::downgrade(old.dns.tunnel("work").unwrap());
    for (g, last) in [(&a, 1), (&b, 2)] {
        let resolve = g.run(async {
            let (tx, rx) = oneshot::channel();
            scope::spawn(async move {
                let _ = tx.send(tcp_tls::resolve_server("proxy.example", 443).await);
            });
            rx.await.unwrap()
        });
        let server = async {
            for _ in 0..2 {
                answer(&boot, &[[192, 0, 2, last]]).await;
            }
        };
        let (ips, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(resolve, server)
        })
        .await
        .unwrap();
        assert_eq!(
            ips.unwrap()[0].ip(),
            std::net::IpAddr::from([192, 0, 2, last])
        );
    }
    let task = a
        .run(async { Ok(scope::spawn(std::future::pending())) })
        .await
        .unwrap();
    v["dns"]["cache_capacity"] = json!(16);
    d.reload(&parse(&v)).unwrap();
    assert!(!Arc::ptr_eq(&a, &generations(&d).await[0]));
    assert!(a.run(async { Ok(()) }).await.is_ok());
    drop(old);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(weak.upgrade().is_none());
    assert!(a.run(async { Ok(()) }).await.is_err());
}

#[tokio::test]
async fn repeated_publication_releases_replaced_contexts_only() {
    let mut v = pair();
    let tracker = crate::app::stats::Tracker::new();
    let mut current = Dispatcher::prepare(&parse(&v), None, tracker.clone()).unwrap();
    let stable = Arc::downgrade(current.acquire().0.dns.tunnel("media").unwrap());
    for i in 0..16 {
        let pinned = current.acquire().0;
        let old = Arc::downgrade(pinned.dns.tunnel("work").unwrap());
        v["tunnels"][0]["dns"] = json!(if i % 2 == 0 { "routing" } else { "local" });
        current = Dispatcher::prepare(&parse(&v), Some(&current), tracker.clone()).unwrap();
        assert!(old.upgrade().is_some());
        drop(pinned);
        assert!(old.upgrade().is_none());
        assert!(Arc::ptr_eq(
            &stable.upgrade().unwrap(),
            current.acquire().0.dns.tunnel("media").unwrap()
        ));
    }
    drop(current);
    assert!(stable.upgrade().is_none());
}
