// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(feature = "multi-tunnel")]

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
use reality_core::app::{
    config::Config,
    dns::{
        reply,
        ResolveScope::{self, Bootstrap, Routing, Tunnel},
        ScopedDns,
    },
    outbound::DirectOutbound,
};
use serde_json::json;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

const NAME: &str = "same.example";
const WORK: ResolveScope<'static> = Tunnel("Work");
const MEDIA: ResolveScope<'static> = Tunnel("work");

fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}

fn config(socket: &UdpSocket) -> Config {
    Config::parse(&json!({
        "outbounds":[{"type":"direct","tag":"direct"}],
        "dns":{
            "strategy":"ipv4_only",
            "servers":[{"tag":"shared","address":socket.local_addr().unwrap().to_string(),"detour":"direct"}],
            "bootstrap":"shared"
        },
        "tunnels":[
            {"tag":"Work","dns":"shared","outbound":"direct","resolve":"local"},
            {"tag":"work","dns":"shared","outbound":"direct","resolve":"local"}
        ],
        "route":{"resolver":"shared","final_tunnel":"Work"}
    }).to_string()).unwrap()
}

fn build(cfg: &Config) -> ScopedDns {
    ScopedDns::build(cfg, |_, tag| {
        assert_eq!(tag, "direct");
        Some(Arc::new(DirectOutbound::new(tag)))
    })
    .unwrap()
}

// A controlled upstream. Synchronize on the actual datagram, never a sleep.
async fn answer(socket: &UdpSocket, value: Option<u8>, received: impl FnOnce()) {
    let mut buf = [0; 2048];
    let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
    let query = Message::from_vec(&buf[..len]).unwrap();
    let question = &query.queries[0];
    assert_eq!(
        question.name().to_ascii().to_ascii_lowercase(),
        "same.example."
    );
    received();
    let mut response = reply(
        &query,
        if value.is_some() {
            ResponseCode::NoError
        } else {
            ResponseCode::ServFail
        },
    );
    if let (Some(n), RecordType::A) = (value, question.query_type()) {
        response.add_answer(Record::from_rdata(
            question.name().clone(),
            60,
            RData::A(A::new(192, 0, 2, n)),
        ));
    }
    socket
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

async fn miss(dns: &ScopedDns, socket: &UdpSocket, scope: ResolveScope<'_>, value: u8) {
    // Bootstrap queries both families, independent of the application strategy.
    let serve = async {
        answer(socket, Some(value), || {}).await;
        if scope == Bootstrap {
            answer(socket, Some(value), || {}).await;
        }
    };
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(dns.resolve(NAME, scope), serve)
    })
    .await
    .expect("expected a fresh upstream query");
    assert_eq!(result.unwrap(), [ip(value)]);
}

async fn hit(dns: &ScopedDns, scope: ResolveScope<'_>, value: u8) {
    let result = timeout(Duration::from_secs(2), dns.resolve("SAME.example.", scope))
        .await
        .expect("expected a cached answer");
    assert_eq!(result.unwrap(), [ip(value)]);
}

#[tokio::test]
async fn each_tunnel_uses_its_configured_server_even_when_default_differs() {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config(&a);
    let policy = cfg.dns.as_mut().unwrap();
    let mut other = policy.servers[0].clone();
    other.tag = "second".into();
    other.address = b.local_addr().unwrap().to_string();
    policy.servers.push(other);
    policy.final_ = Some("second".into());
    cfg.route.tunnels[1].dns_server = "second".into();
    let dns = build(&cfg);
    tokio::join!(miss(&dns, &a, WORK, 1), miss(&dns, &b, MEDIA, 2));
    hit(&dns, WORK, 1).await;
    hit(&dns, MEDIA, 2).await;
}

#[tokio::test]
async fn same_server_and_name_keep_four_independent_answers() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = build(&config(&socket));
    let scopes = [(WORK, 1), (MEDIA, 2), (Routing, 3), (Bootstrap, 4)];
    for (scope, value) in scopes {
        miss(&dns, &socket, scope, value).await;
    }
    for (scope, value) in scopes {
        hit(&dns, scope, value).await;
    }
    dns.network_changed();
    for (scope, value) in scopes {
        miss(&dns, &socket, scope, value + 10).await;
    }
}

#[tokio::test]
async fn old_snapshot_can_finish_without_poisoning_new_cache() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cfg = config(&socket);
    let old = build(&cfg);
    let new = build(&cfg);
    let retained = old.tunnel("Work").unwrap().clone();
    drop(old);
    // Hold the old reply until the replacement has cached its own answer.
    let upstream = async {
        let mut buf = [0; 2048];
        let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
        let query = Message::from_vec(&buf[..len]).unwrap();
        miss(&new, &socket, WORK, 2).await;
        let mut response = reply(&query, ResponseCode::NoError);
        response.add_answer(Record::from_rdata(
            query.queries[0].name().clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        socket
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(retained.resolve(NAME), upstream)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), [ip(1)]);
    hit(&new, WORK, 2).await;
}

#[tokio::test]
async fn network_change_rejects_an_in_flight_answer() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = build(&config(&socket));
    let (result, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(
            dns.resolve(NAME, WORK),
            answer(&socket, Some(1), || dns.network_changed())
        )
    })
    .await
    .unwrap();
    assert!(result.is_err());
    miss(&dns, &socket, WORK, 2).await;
    hit(&dns, WORK, 2).await;
}

#[tokio::test]
async fn direct_dns_hostname_cannot_escape_to_the_system_resolver() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config(&socket);
    cfg.dns.as_mut().unwrap().bootstrap = None;
    for scheme in ["https", "tls", "quic"] {
        cfg.dns.as_mut().unwrap().servers[0].address = format!("{scheme}://dns.example");
        let Err(error) = ScopedDns::build(&cfg, |_, tag| Some(Arc::new(DirectOutbound::new(tag))))
        else {
            panic!("direct DNS hostname accepted without scoped bootstrap");
        };
        assert!(
            error
                .to_string()
                .contains("shared: scoped direct DNS requires an IP upstream"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn unavailable_scope_or_failed_server_never_uses_another_cache() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config(&socket);
    cfg.route.resolver = None;
    cfg.dns.as_mut().unwrap().bootstrap = None;
    let dns = build(&cfg);
    miss(&dns, &socket, WORK, 1).await;
    for scope in [Bootstrap, Routing, Tunnel("absent")] {
        assert!(dns.resolve(NAME, scope).await.is_err());
    }
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(dns.resolve(NAME, MEDIA), answer(&socket, None, || {}))
    })
    .await
    .unwrap();
    assert!(result.is_err());
    hit(&dns, WORK, 1).await;
}
