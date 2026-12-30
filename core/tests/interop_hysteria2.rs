// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end Hysteria 2 interoperability against the pinned official server.
//!
//! Run with `scripts/interop_hysteria2.sh`; the ignored test uses a local
//! SOCKS inbound and the production Hysteria outbound/factory.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use reality_core::app::config::Config;
use reality_core::app::{App, Running};

const TIMEOUT: Duration = Duration::from_secs(12);

fn required(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is required; run scripts/interop_hysteria2.sh"))
}

async fn start_app(ports: &str) -> Running {
    let ca_file = serde_json::to_string(&required("HYSTERIA2_CA_FILE")).unwrap();
    let json = format!(
        r#"{{
          "require_hybrid_tls": {strict},
          "inbounds": [{{"type":"socks","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [{{"type":"hysteria2","tag":"hy2",
            "link":"hysteria2://interop-password@127.0.0.1:{ports}?sni=localhost",
            "ca_file":{ca_file}}}],
          "route": {{"final":"hy2"}}
        }}"#,
        strict = reality_core::transport::hybrid_required()
    );
    let config = Config::parse(&json).unwrap_or_else(|error| panic!("config: {error}\n{json}"));
    App::build(&config)
        .expect("build production app with Hysteria 2 outbound")
        .start()
        .await
        .expect("start app")
}

async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    addr
}

async fn udp_echo_v4() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_535];
        while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
            let reply = if size == 4096 {
                if buffer[..size].iter().all(|byte| *byte == 0x5a) {
                    &b"validated full 4096-byte payload"[..]
                } else {
                    &b"invalid large UDP payload"[..]
                }
            } else {
                &buffer[..size]
            };
            let _ = socket.send_to(reply, peer).await;
        }
    });
    addr
}

async fn udp_echo_v6() -> SocketAddr {
    let socket = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
        .await
        .expect("Linux interop runner must provide IPv6 loopback");
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_535];
        while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    addr
}

async fn socks_request(stream: &mut TcpStream, command: u8, bind: SocketAddr) -> (u8, SocketAddr) {
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);

    let SocketAddr::V4(bind) = bind else {
        panic!("SOCKS5 client endpoint is expected to be IPv4 loopback")
    };
    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&bind.ip().octets());
    request.extend_from_slice(&bind.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();

    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    let addr = SocketAddrV4::new(
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    );
    (reply[1], addr.into())
}

fn socks_udp_frame(destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 0, 0];
    match destination {
        SocketAddr::V4(addr) => {
            frame.push(1);
            frame.extend_from_slice(&addr.ip().octets());
            frame.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            frame.push(4);
            frame.extend_from_slice(&addr.ip().octets());
            frame.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}

fn assert_socks_udp_reply(frame: &[u8], destination: SocketAddr, payload: &[u8]) {
    let (header, expected_len) = match destination {
        SocketAddr::V4(_) => (10, 10 + payload.len()),
        SocketAddr::V6(_) => (22, 22 + payload.len()),
    };
    assert!(frame.len() >= header, "short SOCKS UDP response");
    assert_eq!(&frame[0..3], &[0, 0, 0], "reserved and FRAG fields");
    match destination {
        SocketAddr::V4(addr) => {
            assert_eq!(frame[3], 1);
            assert_eq!(&frame[4..8], &addr.ip().octets());
            assert_eq!(u16::from_be_bytes([frame[8], frame[9]]), addr.port());
        }
        SocketAddr::V6(addr) => {
            assert_eq!(frame[3], 4);
            assert_eq!(&frame[4..20], &addr.ip().octets());
            assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), addr.port());
        }
    }
    assert_eq!(frame.len(), expected_len);
    assert_eq!(&frame[header..], payload);
}

async fn udp_round_trip(
    socket: &UdpSocket,
    relay: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    expected_reply: &[u8],
) {
    let frame = socks_udp_frame(destination, payload);
    socket.send_to(&frame, relay).await.unwrap();
    let mut response = vec![0; 65_535];
    let (size, _) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut response))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "Hysteria UDP echo timed out for {destination} ({} bytes)",
                payload.len()
            )
        })
        .unwrap();
    assert_socks_udp_reply(&response[..size], destination, expected_reply);
}

#[tokio::test]
#[ignore = "requires the pinned official Hysteria 2 server; run scripts/interop_hysteria2.sh"]
async fn official_server_tcp_and_udp_ipv4_ipv6_large_and_multiple_destinations() {
    official_echo(false).await;
}

#[tokio::test]
#[ignore = "requires the pinned official Hysteria 2 server"]
async fn strict_hybrid_hysteria2_echo() {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    official_echo(true).await;
}

async fn official_echo(strict: bool) {
    assert_eq!(reality_core::transport::hybrid_required(), strict);
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();

    let tcp_target = tcp_echo().await;
    let udp_v4 = udp_echo_v4().await;
    let udp_v6 = udp_echo_v6().await;
    let app = start_app(&required("HYSTERIA2_PORTS")).await;

    // A fresh outbound TCP relay must reach a real destination through the
    // production factory and SOCKS inbound.
    let mut tcp = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, _) = socks_request(&mut tcp, 1, tcp_target).await;
    assert_eq!(reply, 0, "Hysteria TCP CONNECT must succeed");
    let message = b"hysteria2 official TCP interoperability";
    tcp.write_all(message).await.unwrap();
    let mut echoed = vec![0; message.len()];
    tokio::time::timeout(TIMEOUT, tcp.read_exact(&mut echoed))
        .await
        .expect("Hysteria TCP echo timed out")
        .unwrap();
    assert_eq!(&echoed, message);

    // One SOCKS UDP association is deliberately used for both address
    // families, then for the maximum payload accepted by this implementation.
    let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut control = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, relay) = socks_request(&mut control, 3, client_udp.local_addr().unwrap()).await;
    assert_eq!(reply, 0, "SOCKS UDP ASSOCIATE must succeed");
    let small = b"IPv4 destination";
    udp_round_trip(&client_udp, relay, udp_v4, small, small).await;
    let small = b"IPv6 destination";
    udp_round_trip(&client_udp, relay, udp_v6, small, small).await;
    let large = vec![0x5a; 4096];
    // The official server's UDP response buffer is 4096 bytes including its
    // UDPMessage header, so confirm the full request at the echo target and
    // return a short acknowledgement rather than echoing an oversized frame.
    udp_round_trip(
        &client_udp,
        relay,
        udp_v4,
        &large,
        b"validated full 4096-byte payload",
    )
    .await;
    drop(control);

    // Port hopping and network changes are covered by the longer default run.
    if strict {
        return;
    }

    // The production outbound starts hopping 30 seconds after authentication.
    // Keep the existing QUIC connection active while crossing the hop; an
    // idle QUIC connection could otherwise expire at the same time. The echo
    // on this established relay also proves that the stream survives the hop.
    for _ in 0..=31 {
        tcp.write_all(b".").await.unwrap();
        let mut heartbeat = [0; 1];
        tokio::time::timeout(TIMEOUT, tcp.read_exact(&mut heartbeat))
            .await
            .expect("Hysteria TCP heartbeat timed out during port hopping")
            .unwrap();
        assert_eq!(heartbeat, [b'.']);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // Verify that new TCP and UDP relays also work over the hopped QUIC
    // connection and the server's configured port range.
    let mut hopped_tcp = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, _) = socks_request(&mut hopped_tcp, 1, tcp_target).await;
    assert_eq!(reply, 0, "TCP CONNECT must survive a Hysteria port hop");
    let hopped_message = b"hysteria2 TCP after port hop";
    hopped_tcp.write_all(hopped_message).await.unwrap();
    let mut hopped_echo = vec![0; hopped_message.len()];
    tokio::time::timeout(TIMEOUT, hopped_tcp.read_exact(&mut hopped_echo))
        .await
        .expect("Hysteria TCP echo timed out after port hop")
        .unwrap();
    assert_eq!(&hopped_echo, hopped_message);

    let hopped_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut hopped_control = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, hopped_relay) =
        socks_request(&mut hopped_control, 3, hopped_udp.local_addr().unwrap()).await;
    assert_eq!(
        reply, 0,
        "UDP ASSOCIATE must work after a Hysteria port hop"
    );
    let hopped_payload = b"hysteria2 UDP after port hop";
    udp_round_trip(
        &hopped_udp,
        hopped_relay,
        udp_v4,
        hopped_payload,
        hopped_payload,
    )
    .await;
    drop(hopped_control);
    drop(hopped_tcp);

    // A host-reported network transition must close existing relays and let
    // the same outbound establish a new authenticated QUIC connection.
    assert!(
        app.network_changed() > 0,
        "active TCP relay should be closed"
    );
    let mut old_response = [0; 1];
    assert_eq!(
        tokio::time::timeout(TIMEOUT, tcp.read(&mut old_response))
            .await
            .expect("old TCP relay did not close")
            .expect("old TCP relay read failed"),
        0
    );

    let mut recovered = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, _) = socks_request(&mut recovered, 1, tcp_target).await;
    assert_eq!(reply, 0, "TCP CONNECT must recover after network change");
    recovered
        .write_all(b"hysteria2 recovered TCP")
        .await
        .unwrap();
    let mut recovered_echo = vec![0; b"hysteria2 recovered TCP".len()];
    tokio::time::timeout(TIMEOUT, recovered.read_exact(&mut recovered_echo))
        .await
        .expect("recovered Hysteria TCP echo timed out")
        .unwrap();
    assert_eq!(&recovered_echo, b"hysteria2 recovered TCP");

    let recovered_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut recovered_control = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, recovered_relay) = socks_request(
        &mut recovered_control,
        3,
        recovered_udp.local_addr().unwrap(),
    )
    .await;
    assert_eq!(
        reply, 0,
        "SOCKS UDP ASSOCIATE must recover after network change"
    );
    let recovered_payload = b"hysteria2 recovered UDP";
    udp_round_trip(
        &recovered_udp,
        recovered_relay,
        udp_v4,
        recovered_payload,
        recovered_payload,
    )
    .await;
}

#[path = "support/impaired_link.rs"]
mod impaired_link;
use impaired_link::Scenario;

#[tokio::test]
#[ignore = "requires the pinned official Hysteria 2 server"]
async fn strict_hybrid_recovers_after_packet_loss_and_outage() {
    exercise_link(Scenario::Short).await;
}

#[tokio::test]
#[ignore = "requires the pinned official Hysteria 2 server"]
async fn strict_hybrid_recovers_after_five_second_outage() {
    exercise_link(Scenario::Long).await;
}

#[tokio::test]
#[ignore = "requires the pinned official Hysteria 2 server"]
async fn strict_hybrid_redials_on_demand_after_minute_outage() {
    exercise_link(Scenario::Expire).await;
}

#[tokio::test]
#[ignore = "requires the pinned official Hysteria 2 server"]
async fn strict_hybrid_reconnects_on_network_change() {
    exercise_link(Scenario::Handover).await;
}

async fn exercise_link(scenario: Scenario) {
    let _guard =
        reality_core::transport::bind_hybrid_runtime(&tokio::runtime::Handle::current()).unwrap();
    let port: u16 = required("HYSTERIA2_PORTS")
        .split(',')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let link = impaired_link::Link::start(port).await;
    let target = tcp_echo().await;
    let app = start_app(&link.port.to_string()).await;
    let mut tcp = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    tokio::time::timeout(TIMEOUT, async {
        assert_eq!(socks_request(&mut tcp, 1, target).await.0, 0);
        tcp.write_all(b"ready").await.unwrap();
        let mut echo = [0; 5];
        tcp.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ready");
    })
    .await
    .expect("initial loss must be recoverable");
    if scenario != Scenario::Handover {
        link.assert_recovery(&mut tcp, scenario).await;
    }
    for round in 0..scenario.fresh_streams() {
        if scenario == Scenario::Handover {
            link.change_network(&mut tcp, || assert!(app.network_changed() > 0))
                .await;
        }
        let start = std::time::Instant::now();
        tokio::time::timeout(TIMEOUT, async {
            tcp = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
            assert_eq!(socks_request(&mut tcp, 1, target).await.0, 0);
            tcp.write_all(&round.to_be_bytes()).await.unwrap();
            let mut reply = [0; std::mem::size_of::<usize>()];
            tcp.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, round.to_be_bytes());
        })
        .await
        .expect("fresh path must work");
        println!("fresh_echo_ms={}", start.elapsed().as_millis());
        if scenario == Scenario::Handover {
            impaired_link::exercise_stream(&mut tcp, round).await;
        }
    }
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut control = TcpStream::connect(app.listen_addrs[0]).await.unwrap();
    let (reply, relay) = socks_request(&mut control, 3, udp.local_addr().unwrap()).await;
    assert_eq!(reply, 0);
    udp_round_trip(&udp, relay, udp_echo_v4().await, b"restored", b"restored").await;
}
