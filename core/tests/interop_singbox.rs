// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(any(feature = "tuic", feature = "anytls"))]
use reality_core::app::{outbound::Outbound, Metadata, Network};
use reality_net::Address;
use std::{
    process::{Child, Command},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

struct Server(Child, std::path::PathBuf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}

#[cfg(feature = "tuic")]
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn tuic_v5_echo() {
    echo("tuic", None).await
}
#[cfg(feature = "anytls")]
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn anytls_echo() {
    echo("anytls", None).await
}

#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn strict_hybrid_singbox_echo() {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    #[cfg(feature = "tuic")]
    echo("tuic", None).await;
    #[cfg(feature = "anytls")]
    echo("anytls", None).await;
}

#[path = "support/impaired_link.rs"]
mod impaired_link;
use impaired_link::Scenario;

#[cfg(feature = "tuic")]
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn strict_hybrid_tuic_recovers_after_packet_loss_and_outage() {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    echo("tuic", Some(Scenario::Short)).await;
}

#[cfg(feature = "tuic")]
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn strict_hybrid_tuic_recovers_after_five_second_outage() {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    echo("tuic", Some(Scenario::Long)).await;
}

#[cfg(feature = "tuic")]
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn strict_hybrid_tuic_redials_on_demand_after_minute_outage() {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    echo("tuic", Some(Scenario::Expire)).await;
}

#[cfg(feature = "tuic")]
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn strict_hybrid_tuic_reconnects_on_network_change() {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    echo("tuic", Some(Scenario::Handover)).await;
}

async fn echo(kind: &str, impaired: Option<Scenario>) {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = if kind == "tuic" {
        server.local_addr().unwrap().port()
    } else {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let id = uuid::Uuid::new_v4();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut config = serde_json::json!({"inbounds":[{"type":"tuic","listen":"127.0.0.1","listen_port":port,
        "users":[{"uuid":id.to_string(),"password":"test@secret"}],
        "tls":{"enabled":true,"alpn":["h3"],"certificate":cert.cert.pem(),"key":cert.key_pair.serialize_pem()}}]});
    if kind == "anytls" {
        config["inbounds"][0] = serde_json::json!({"type":"anytls","listen":"127.0.0.1","listen_port":port,"users":[{"name":"test","password":"test@secret"}],"tls":{"enabled":true,"certificate":cert.cert.pem(),"key":cert.key_pair.serialize_pem()}});
    }
    let path = std::env::temp_dir().join(format!("sb-{id}.json"));
    std::fs::write(&path, config.to_string()).unwrap();
    drop(server);
    let mut command = Command::new(std::env::var_os("SING_BOX_BIN").unwrap());
    // The pinned 1.12.8 build can default to classical-only negotiation.
    // Opt in on the peer only for the positive strict-mode cases.
    if reality_core::transport::hybrid_required() {
        command.env("GODEBUG", "tlsmlkem=1");
    }
    let mut server = Server(
        command.arg("run").arg("-c").arg(&path).spawn().unwrap(),
        path,
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(server.0.try_wait().unwrap().is_none());
    let link = if impaired.is_some() {
        Some(impaired_link::Link::start(port).await)
    } else {
        None
    };
    let port = link.as_ref().map_or(port, |link| link.port);
    let outbound: Box<dyn Outbound> = match kind {
        #[cfg(feature = "tuic")]
        "tuic" => Box::new(
            reality_core::app::tuic_out::TuicOutbound::from_link(
                "test",
                &format!(
                    "tuic://{id}:test%40secret@127.0.0.1:{port}?sni=localhost&udp_relay_mode=quic"
                ),
            )
            .unwrap()
            .with_roots(roots),
        ),
        #[cfg(feature = "anytls")]
        "anytls" => Box::new(
            reality_core::app::anytls_out::AnytlsOutbound::from_link(
                "test",
                &format!("anytls://test%40secret@127.0.0.1:{port}?sni=localhost"),
            )
            .unwrap()
            .with_roots(roots),
        ),
        _ => unreachable!(),
    };
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let mut meta = Metadata {
        inbound: "test".into(),
        source: "127.0.0.1:1".parse().unwrap(),
        network: Network::Tcp,
        target: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: tcp.local_addr().unwrap().port(),
        sniffed: None,
        inbound_type: "socks",
        user_id: None,
        rule: None,
    };
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = socket.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    tokio::spawn(async move {
        let mut buf = [0; 1536];
        let (n, a) = udp.recv_from(&mut buf).await.unwrap();
        udp.send_to(&buf[..n], a).await.unwrap();
    });
    tokio::time::timeout(
        Duration::from_secs(match impaired {
            None => 12,
            Some(Scenario::Handover) => 47 + 25 * Scenario::Handover.fresh_streams() as u64,
            Some(_) => 90,
        }),
        async {
            let mut stream = outbound.connect(&meta).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream.flush().await.unwrap();
            let mut echo = [0; 5];
            stream.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"hello");
            if let (Some(link), Some(scenario)) = (&link, impaired) {
                if scenario != Scenario::Handover {
                    link.assert_recovery(&mut stream, scenario).await;
                }
                for round in 0..scenario.fresh_streams() {
                    if scenario == Scenario::Handover {
                        link.change_network(&mut stream, || outbound.network_changed())
                            .await;
                    }
                    let start = std::time::Instant::now();
                    tokio::time::timeout(Duration::from_secs(12), async {
                        stream = outbound.connect(&meta).await.unwrap();
                        stream.write_all(&round.to_be_bytes()).await.unwrap();
                        stream.flush().await.unwrap();
                        let mut reply = [0; std::mem::size_of::<usize>()];
                        stream.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, round.to_be_bytes());
                    })
                    .await
                    .expect("fresh path must work");
                    println!("fresh_echo_ms={}", start.elapsed().as_millis());
                    if scenario == Scenario::Handover {
                        impaired_link::exercise_stream(&mut stream, round).await;
                    }
                }
                return;
            }
            if kind == "anytls" {
                assert_eq!(outbound.capabilities().udp, Some(false));
                return;
            }
            meta.network = Network::Udp;
            meta.port = udp_port;
            let association = outbound.udp(&meta).await.unwrap();
            association
                .send(meta.target.clone(), udp_port, b"udp".to_vec())
                .await
                .unwrap();
            assert_eq!(
                association.recv().await.unwrap(),
                Some((meta.target, udp_port, b"udp".to_vec()))
            );
        },
    )
    .await
    .unwrap()
}
