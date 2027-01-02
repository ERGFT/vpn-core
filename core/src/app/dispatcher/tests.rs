// SPDX-License-Identifier: GPL-3.0-or-later
mod isolation;
use super::*;
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{rdata::A, RData, Record},
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::oneshot,
    time::{timeout, Duration},
};

fn config() -> Value {
    json!({
        "inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[{"type":"direct","tag":"work"}],
        "dns":{"strategy":"ipv4_only","servers":[
            {"tag":"local","address":"127.0.0.1:53","detour":"work"},
            {"tag":"routing","address":"127.0.0.1:53","detour":"work"}
        ]},
        "tunnels":[{"tag":"work","outbound":"work","dns":"local","resolve":"local"}],
        "route":{"final_tunnel":"work"}
    })
}
fn parse(v: &Value) -> Config {
    Config::parse(&v.to_string()).unwrap()
}
fn meta(port: u16) -> Metadata {
    Metadata {
        inbound: "in".into(),
        inbound_type: "socks",
        source: "127.0.0.1:1000".parse().unwrap(),
        target: Address::Ipv4([127, 0, 0, 1].into()),
        network: Network::Tcp,
        port,
        user_id: None,
        sniffed: None,
        rule: None,
    }
}
async fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}
async fn answer(server: &UdpSocket, ips: &[[u8; 4]]) {
    let mut buf = [0; 2048];
    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
    let q = Message::from_vec(&buf[..len]).unwrap();
    let mut response = crate::app::dns::reply(
        &q,
        if ips.is_empty() {
            ResponseCode::ServFail
        } else {
            ResponseCode::NoError
        },
    );
    if q.queries[0].query_type() == hickory_proto::rr::RecordType::A {
        for ip in ips {
            response.add_answer(Record::from_rdata(
                q.queries[0].name().clone(),
                60,
                RData::A(A((*ip).into())),
            ));
        }
    }
    server
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

async fn routed() -> (Dispatcher, UdpSocket, UdpSocket) {
    let routing = socket().await;
    let local = socket().await;
    let mut v = config();
    v["dns"]["servers"][0]["address"] = json!(local.local_addr().unwrap().to_string());
    v["dns"]["servers"][1]["address"] = json!(routing.local_addr().unwrap().to_string());
    v["route"] = json!({"resolver":"routing","domain_strategy":"ip_if_non_match","final_tunnel":"work","rules":[
        {"ip_cidr":"192.0.2.1/32","tunnel":"work"},
        {"ip_cidr":"127.0.0.2/32","action":"reject"},
        {"ip_cidr":"127.0.0.3/32","outbound":"work"},
        {"ip_cidr":"127.0.0.1/32","tunnel":"work"}
    ]});
    (Dispatcher::new(&parse(&v)).unwrap(), routing, local)
}

#[tokio::test]
async fn filters_by_action_not_rule_number_before_tcp_connect() {
    let (d, routing, local) = routed().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut m = meta(listener.local_addr().unwrap().port());
    m.target = Address::Domain("site.example".into());
    let client = d.tcp(m, |s| {
        Box::pin(async move {
            s.write_all(b"ok").await?;
            Ok(())
        })
    });
    let server = async {
        answer(&routing, &[[192, 0, 2, 1]]).await;
        // The next snapshot denies this destination and uses different DNS.
        // The already-started flow must finish both passes on the original.
        let mut v = config();
        v["route"]["rules"] = json!([{"domain":"site.example","action":"reject"}]);
        d.reload(&parse(&v)).unwrap();
        let mut next = meta(443);
        next.target = Address::Domain("site.example".into());
        assert!(d.acquire().0.bind(next).await.is_err());
        answer(&local, &[[127, 0, 0, 2], [127, 0, 0, 3], [127, 0, 0, 1]]).await;
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 2];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ok");
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn second_pass_final_and_resolver_failure_never_reroute() {
    for ips in [vec![[127, 0, 0, 2], [127, 0, 0, 3]], vec![]] {
        let (d, routing, local) = routed().await;
        let mut m = meta(443);
        m.target = Address::Domain("site.example".into());
        let snapshot = d.acquire().0;
        let (result, (), ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                snapshot.bind(m),
                answer(&routing, &[[192, 0, 2, 9]]),
                answer(&local, &ips)
            )
        })
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(routing.try_recv(&mut [0; 512]).is_err());
    }
}

#[tokio::test]
async fn remote_keeps_domain_and_does_not_query_tunnel_dns() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boot = socket().await;
    let mut v = config();
    v["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"direct","tag":"plain"}));
    v["outbounds"][0] = json!({"type":"http","tag":"work","server":"proxy.example","server_port":proxy.local_addr().unwrap().port()});
    v["dns"]["servers"][0]["address"] = json!("tcp://127.0.0.1:9");
    v["dns"]["servers"][1] =
        json!({"tag":"boot","address":boot.local_addr().unwrap().to_string(),"detour":"plain"});
    v["dns"]["bootstrap"] = json!("boot");
    v["tunnels"][0]["resolve"] = json!("remote");
    let d = Dispatcher::new(&parse(&v)).unwrap();
    let mut m = meta(443);
    m.target = Address::Domain("site.example".into());
    let client = d.tcp(m.clone(), |_| Box::pin(async { Ok(()) }));
    let server = async {
        for _ in 0..2 {
            answer(&boot, &[[127, 0, 0, 1]]).await;
        }
        let (mut peer, _) = proxy.accept().await.unwrap();
        let mut req = vec![];
        while !req.ends_with(b"\r\n\r\n") {
            req.push(peer.read_u8().await.unwrap());
        }
        assert!(req.starts_with(b"CONNECT site.example:443 HTTP/1.1\r\n"));
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    result.unwrap();
    // A prior successful dial must not enable stale or system DNS fallback.
    v["dns"].as_object_mut().unwrap().remove("bootstrap");
    d.reload(&parse(&v)).unwrap();
    let err = d.tcp(m, |_| Box::pin(async { Ok(()) })).await.unwrap_err();
    assert!(err.to_string().contains("dns.bootstrap"), "{err}");
}

#[tokio::test]
async fn reload_is_atomic_and_rules_only_keep_context() {
    let mut v = config();
    let d = Dispatcher::new(&parse(&v)).unwrap();
    let old = d.acquire().0;
    v["route"]["rules"] = json!([{"domain_regex":"(","outbound":"work"}]);
    assert!(d.reload(&parse(&v)).is_err());
    assert!(Arc::ptr_eq(&old, &d.acquire().0));
    v["route"]["rules"] = json!([{"port":443,"action":"reject"}]);
    assert_eq!(d.reload(&parse(&v)).unwrap(), 2);
    let next = d.acquire().0;
    assert!(Arc::ptr_eq(
        old.dns.tunnel("work").unwrap(),
        next.dns.tunnel("work").unwrap()
    ));
    assert!(old.bind(meta(443)).await.is_ok());
    assert!(next.bind(meta(443)).await.is_err());
    v["dns"]["cache_capacity"] = json!(16);
    d.reload(&parse(&v)).unwrap();
    assert!(!Arc::ptr_eq(
        next.dns.tunnel("work").unwrap(),
        d.acquire().0.dns.tunnel("work").unwrap()
    ));
    v["inbounds"][0] = json!({"type":"tun","tag":"in"});
    v["dns"]["servers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}));
    assert!(d.reload(&parse(&v)).is_err());
    assert_eq!(d.acquire().0.generation, 3);
}

#[tokio::test]
async fn tcp_survives_reload_until_revoked_and_snapshot_is_released() {
    let d = Dispatcher::new(&parse(&config())).unwrap();
    let old = Arc::downgrade(&d.acquire().0);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (sent, received) = oneshot::channel();
    let client = d.tcp(meta(listener.local_addr().unwrap().port()), |s| {
        Box::pin(async move {
            let b = s.read_u8().await?;
            sent.send(b).unwrap();
            s.read_u8().await?;
            Ok(())
        })
    });
    let control = async {
        let (mut peer, _) = listener.accept().await.unwrap();
        d.reload(&parse(&config())).unwrap();
        peer.write_u8(42).await.unwrap();
        assert_eq!(received.await.unwrap(), 42);
        assert!(old.upgrade().is_some());
        d.close_retired();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(client, control)
    })
    .await
    .unwrap();
    assert!(result.unwrap_err().to_string().contains("revoked"));
    assert!(old.upgrade().is_none());
    assert!(!d.acquire().0.stop.is_cancelled());
}

#[tokio::test]
async fn network_change_ends_udp_and_clears_live_generations() {
    let (d, _, local) = routed().await;
    let old = d.acquire().0;
    let peer = socket().await;
    let mut m = meta(peer.local_addr().unwrap().port());
    m.network = Network::Udp;
    let client = d.udp(m, |udp| {
        Box::pin(async move {
            udp.send(vec![42]).await?;
            udp.recv().await?;
            Ok(())
        })
    });
    let control = async {
        let mut buf = [0; 1];
        peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf, [42]);
        let (r, ()) = tokio::join!(
            old.dns
                .resolve("cache.example", ResolveScope::Tunnel("work")),
            answer(&local, &[[192, 0, 2, 1]])
        );
        assert_eq!(r.unwrap()[0].to_string(), "192.0.2.1");
        d.reload(&parse(&config())).unwrap();
        d.network_changed();
        let (r, ()) = tokio::join!(
            old.dns
                .resolve("cache.example", ResolveScope::Tunnel("work")),
            answer(&local, &[[192, 0, 2, 2]])
        );
        assert_eq!(r.unwrap()[0].to_string(), "192.0.2.2");
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(client, control)
    })
    .await
    .unwrap();
    assert!(result.unwrap_err().to_string().contains("network changed"));
}

#[test]
fn same_path_secret_ca_and_detour_edits_replace_context() {
    fn ca() -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        rcgen::CertificateParams::new(vec!["test-ca.local".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem()
    }
    let dir = std::env::temp_dir().join(format!(
        "dispatcher-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let password = dir.join("proxy.pass");
    let cert = dir.join("ca.pem");
    std::fs::write(&password, "fixture-a").unwrap();
    std::fs::write(&cert, ca()).unwrap();
    let mut v = config();
    v["outbounds"] = json!([
        {"type":"http","tag":"work","server":"127.0.0.1","server_port":8080,"detour":"hop"},
        {"type":"http","tag":"hop","server":"127.0.0.1","server_port":8081,"username":"fixture","password_file":password,"ca_file":cert,"tls":{"enabled":true}}
    ]);
    v["dns"]["servers"] = json!([{"tag":"local","address":"tcp://127.0.0.1:9","detour":"work"}]);
    let d = Dispatcher::new(&parse(&v)).unwrap();
    let context = || d.acquire().0.dns.tunnel("work").unwrap().clone();
    let mut prior = context();
    for change in 0..3 {
        match change {
            0 => std::fs::write(&password, "fixture-b").unwrap(),
            1 => std::fs::write(&cert, ca()).unwrap(),
            _ => v["outbounds"][1]["server_port"] = json!(8082),
        }
        d.reload(&parse(&v)).unwrap();
        let current = context();
        assert!(!Arc::ptr_eq(&prior, &current));
        prior = current;
    }
    std::fs::remove_file(password).unwrap();
    assert!(d.reload(&parse(&v)).is_err());
    assert!(Arc::ptr_eq(&prior, &context()));
    std::fs::remove_file(cert).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
