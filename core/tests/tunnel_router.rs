// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(feature = "multi-tunnel")]

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record};
use reality_core::app::{
    config::Config,
    dns::{fakeip::FakeIp, reply, ScopedDns},
    outbound::DirectOutbound,
    router::{Action, BlockReason, Decision, DecisionRouter, Pass},
    Metadata, Network,
};
use reality_core::vless::Address;
use serde_json::{json, Value};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

fn meta() -> Metadata {
    Metadata {
        inbound: "in".into(),
        inbound_type: "socks",
        source: "127.0.0.1:1234".parse().unwrap(),
        network: Network::Tcp,
        target: Address::Domain("site.example".into()),
        port: 443,
        user_id: None,
        sniffed: None,
        rule: None,
    }
}

struct Fixture {
    router: DecisionRouter,
    dns: ScopedDns,
    routing: UdpSocket,
    tunnel: UdpSocket,
}

impl Fixture {
    async fn new(route: Value) -> Self {
        Self::configured(route, false).await
    }

    async fn configured(mut route: Value, fake: bool) -> Self {
        let routing = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tunnel = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        route["resolver"] = json!("routing");
        route["domain_strategy"] = json!("ip_if_non_match");
        let mut document = json!({
            "inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"work"},{"type":"block","tag":"deny"}],
            "tunnels":[{"tag":"work","outbound":"work","dns":"private","resolve":"local"}],
            "dns":{"strategy":"ipv4_only","servers":[
                {"tag":"private","address":tunnel.local_addr().unwrap().to_string(),"detour":"work"},
                {"tag":"routing","address":routing.local_addr().unwrap().to_string(),"detour":"work"}
            ]},
            "route":route
        });
        if fake {
            document["dns"]["servers"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}));
        }
        let cfg = Config::parse(&document.to_string()).unwrap();
        let dns =
            ScopedDns::build(&cfg, |_, tag| Some(Arc::new(DirectOutbound::new(tag)))).unwrap();
        Self {
            router: DecisionRouter::build(&cfg).unwrap(),
            dns,
            routing,
            tunnel,
        }
    }

    async fn first(&self, m: &mut Metadata) -> Decision {
        let decision = timeout(
            Duration::from_secs(2),
            self.router.decide(m, &self.dns, None),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(decision.pass, Pass::First);
        assert!(self.routing.try_recv(&mut [0; 512]).is_err());
        assert!(self.tunnel.try_recv(&mut [0; 512]).is_err());
        decision
    }

    async fn second(&self, m: &mut Metadata, ips: &[u8]) -> Decision {
        let upstream = async {
            let mut buf = [0; 2048];
            let (len, peer) = self.routing.recv_from(&mut buf).await.unwrap();
            let query = Message::from_vec(&buf[..len]).unwrap();
            let name = query.queries[0].name();
            assert_eq!(name.to_ascii(), "site.example.");
            let mut response = reply(
                &query,
                if ips.is_empty() {
                    ResponseCode::ServFail
                } else {
                    ResponseCode::NoError
                },
            );
            for n in ips {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    60,
                    RData::A(A::new(192, 0, 2, *n)),
                ));
            }
            self.routing
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        };
        let (decision, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(self.router.decide(m, &self.dns, None), upstream)
        })
        .await
        .unwrap();
        let d = decision.unwrap();
        assert_eq!(d.pass, Pass::Second);
        assert_eq!(m.target, Address::Domain("site.example".into()));
        assert!(self.tunnel.try_recv(&mut [0; 512]).is_err());
        d
    }
}

#[tokio::test]
async fn first_pass_domain_wins_before_earlier_ip_and_later_uid() {
    let f = Fixture::new(json!({"rules":[
        {"ip_cidr":"192.0.2.0/24","action":"reject"},
        {"domain_suffix":"example","port":443,"inbound":"in","tunnel":"work"},
        {"user_id":42,"outbound":"work"}
    ]}))
    .await;
    let d = f.first(&mut meta()).await;
    assert_eq!(d.action, Action::Tunnel("work".into()));
    assert_eq!(d.rule, Some(2));
    assert_eq!(d.matched_ip, None);
}

#[tokio::test]
async fn owner_is_required_only_for_otherwise_matching_rules() {
    let f =
        Fixture::new(json!({"rules":[{"user_id":[42],"port":443,"tunnel":"work"}],"final":"work"}))
            .await;
    let mut m = meta();
    assert_eq!(
        f.first(&mut m).await.action,
        Action::Block(BlockReason::OwnerUnavailable)
    );
    m.port = 80;
    let direct = f.first(&mut m).await;
    assert_eq!(direct.rule, None);
    assert_eq!(direct.action, Action::Outbound("work".into()));
    m.port = 443;
    m.user_id = Some(42);
    let tunnel = f.first(&mut m).await;
    assert_eq!(tunnel.action, Action::Tunnel("work".into()));
    assert_ne!(tunnel.action, direct.action);
    m.user_id = Some(43);
    assert_eq!(f.first(&mut m).await, direct);
}

#[tokio::test]
async fn defaults_and_literal_ips_skip_resolution() {
    for (route, action) in [
        (json!({}), Action::Outbound("work".into())),
        (
            json!({"final_tunnel":"work"}),
            Action::Tunnel("work".into()),
        ),
        (
            json!({"final":"deny"}),
            Action::Block(BlockReason::Rejected),
        ),
    ] {
        let d = Fixture::new(route).await.first(&mut meta()).await;
        assert_eq!(d.action, action);
        assert_eq!(d.rule, None);
    }
    let f = Fixture::new(json!({"rules":[{"ip_cidr":"192.0.2.0/24","action":"reject"}]})).await;
    let mut m = meta();
    m.target = Address::Ipv4([192, 0, 2, 1].into());
    let d = f.first(&mut m).await;
    assert_eq!(d.action, Action::Block(BlockReason::Rejected));
    assert_eq!(d.matched_ip, Some(IpAddr::from([192, 0, 2, 1])));
    m.target = Address::Domain("198.51.100.1".into());
    assert_eq!(f.first(&mut m).await.rule, None);
}

#[tokio::test]
async fn second_pass_checks_all_addresses_before_default_and_preserves_rule_order() {
    let f = Fixture::new(json!({"rules":[
        {"ip_cidr":"192.0.2.2/32","tunnel":"work"},
        {"ip_cidr":"192.0.2.2/31","action":"reject"}
    ],"final":"work"}))
    .await;
    let mut m = meta();
    let d = f.second(&mut m, &[1, 2, 3]).await;
    assert_eq!(d.action, Action::Tunnel("work".into()));
    assert_eq!(d.rule, Some(1));
    assert_eq!(d.matched_ip, Some(IpAddr::from([192, 0, 2, 2])));
    assert_eq!(f.router.evaluate(&m, [192, 0, 2, 2].into()), d);
    assert_eq!(
        f.router.evaluate(&m, [192, 0, 2, 3].into()).action,
        Action::Block(BlockReason::Rejected)
    );
    assert_eq!(
        f.router.evaluate(&m, [192, 0, 2, 1].into()).action,
        Action::Outbound("work".into())
    );
}

#[tokio::test]
async fn second_pass_uid_and_final_are_distinct_from_failed_dns() {
    let route = json!({"rules":[{"ip_cidr":"192.0.2.2/32","user_id":42,"outbound":"work"}],"final_tunnel":"work"});
    let f = Fixture::new(route.clone()).await;
    let d = f.second(&mut meta(), &[2]).await;
    assert_eq!(d.action, Action::Block(BlockReason::OwnerUnavailable));
    let f = Fixture::new(route.clone()).await;
    let d = f.second(&mut meta(), &[1]).await;
    assert_eq!(d.action, Action::Tunnel("work".into()));
    assert_eq!((d.rule, d.matched_ip), (None, None));
    let f = Fixture::new(route).await;
    let d = f.second(&mut meta(), &[]).await;
    assert_eq!(d.action, Action::Block(BlockReason::ResolverUnavailable));
    assert_eq!((d.rule, d.matched_ip), (None, None));
}

#[tokio::test]
async fn fake_ip_is_restored_before_first_pass_and_unknown_mapping_fails() {
    let f = Fixture::configured(
        json!({"rules":[{"domain":"site.example","tunnel":"work"}]}),
        true,
    )
    .await;
    let fake = FakeIp::new("198.18.0.0/15".parse().unwrap(), None, None).unwrap();
    let mut m = meta();
    m.target = Address::Ipv4([198, 18, 0, 20].into());
    assert!(f.router.decide(&mut m, &f.dns, None).await.is_err());
    assert!(f.router.decide(&mut m, &f.dns, Some(&fake)).await.is_err());
    m.target = Address::Domain(fake.ipv4_for("site.example").to_string());
    let d = f.router.decide(&mut m, &f.dns, Some(&fake)).await.unwrap();
    assert_eq!(d.action, Action::Tunnel("work".into()));
    assert_eq!(m.target, meta().target);
}

#[test]
fn legacy_router_never_silently_ignores_final_tunnel() {
    use reality_core::app::{router::Router, rules::GeoFiles};
    let cfg = Config::parse(
        &json!({
            "inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "dns":{"servers":[{"tag":"dns","address":"192.0.2.1","detour":"direct"}]},
            "tunnels":[{"tag":"work","outbound":"direct","dns":"dns","resolve":"local"}],
            "route":{"final_tunnel":"work"}
        })
        .to_string(),
    )
    .unwrap();
    let result = Router::new(
        vec![Arc::new(DirectOutbound::new("direct"))],
        &cfg.route,
        &["in".into()],
        &GeoFiles::default(),
    );
    assert!(result.is_err());
}
