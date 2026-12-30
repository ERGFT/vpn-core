// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(any(feature = "hysteria2", feature = "tuic"))]
use reality_core::app::{outbound::Outbound, Metadata, Network};
use reality_net::Address;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

async fn check_cancel(build: impl FnOnce(u16) -> Box<dyn Outbound>) {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let outbound = build(sink.local_addr().unwrap().port());
    let meta = Metadata {
        inbound: "test".into(),
        source: "127.0.0.1:1".parse().unwrap(),
        network: Network::Tcp,
        target: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: 443,
        sniffed: None,
        inbound_type: "socks",
        user_id: None,
        rule: None,
    };
    let mut dial = outbound.connect(&meta);
    let mut buf = [0; 2048];
    tokio::select! {
        _ = &mut dial => panic!("dial ended before handshake"),
        packet = timeout(Duration::from_secs(5), sink.recv_from(&mut buf)) => {
            assert!(packet.unwrap().unwrap().0 > 0);
        }
    }
    let started = std::time::Instant::now();
    outbound.network_changed();
    let result = timeout(Duration::from_secs(2), dial).await.unwrap();
    println!("cancel_us={}", started.elapsed().as_micros());
    assert!(
        matches!(result, Err(reality_core::Error::Protocol(reason)) if reason.contains("network changed"))
    );
}

#[cfg(feature = "hysteria2")]
#[tokio::test]
async fn hysteria_cancels_stalled_dial_on_network_change() {
    check_cancel(|port| {
        let config = reality_core::hysteria2::Hysteria2Config::parse(&format!(
            "hy2://password@127.0.0.1:{port}?sni=localhost"
        ))
        .unwrap();
        Box::new(reality_core::app::hysteria2_out::Hysteria2Outbound::new(
            "test", config,
        ))
    })
    .await;
}

#[cfg(feature = "tuic")]
#[tokio::test]
async fn tuic_cancels_stalled_dial_on_network_change() {
    check_cancel(|port| {
        let id = uuid::Uuid::new_v4();
        Box::new(
            reality_core::app::tuic_out::TuicOutbound::from_link(
                "test",
                &format!("tuic://{id}:password@127.0.0.1:{port}?sni=localhost"),
            )
            .unwrap(),
        )
    })
    .await;
}
