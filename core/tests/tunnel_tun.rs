// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(feature = "multi-tunnel")]
use hickory_proto::{
    op::Message,
    rr::{rdata::A, Name, RData, Record, RecordType},
};
use reality_core::{
    app::{config::Config, dns::reply, App},
    connection_owner,
};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, UdpSocket},
    time::{timeout, Duration},
};

fn config() -> Value {
    json!({
        "inbounds":[{"type":"tun","tag":"tun","interface_name":"mt0","auto_route":false}],
        "outbounds":[{"type":"direct","tag":"one"},{"type":"direct","tag":"two"}],
        "dns":{"strategy":"ipv4_only","final":"fake","servers":[
            {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"},
            {"tag":"a","address":"127.0.0.1:10053","detour":"one"},
            {"tag":"b","address":"127.0.0.1:10054","detour":"two"}
        ]},
        "tunnels":[
            {"tag":"work","outbound":"one","dns":"a","resolve":"local"},
            {"tag":"media","outbound":"two","dns":"b","resolve":"local"}
        ],
        "route":{"rules":[
            {"protocol":"dns","action":"hijack-dns"},
            {"user_id":10001,"tunnel":"work"},
            {"user_id":10002,"tunnel":"media"}
        ],"final_tunnel":"work"}
    })
}
fn parse(v: &Value) -> Config {
    Config::parse(&v.to_string()).unwrap()
}

#[test]
fn only_tun_with_dns_interception_can_start() {
    let mut v = config();
    App::build(&parse(&v)).unwrap();
    v["inbounds"][0]["dns_hijack"] = json!(false);
    assert!(App::build(&parse(&v))
        .err()
        .unwrap()
        .to_string()
        .contains("hijack"));
    v["inbounds"][0]["dns_hijack"] = json!(true);
    v["inbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"socks","tag":"other","listen":"127.0.0.1","listen_port":0}));
    assert!(App::build(&parse(&v))
        .err()
        .unwrap()
        .to_string()
        .contains("single TUN"));
}

async fn fake(tcp: bool) -> Ipv4Addr {
    let mut q = Message::query();
    q.add_query(hickory_proto::op::Query::query(
        Name::from_ascii("same.example.").unwrap(),
        RecordType::A,
    ));
    let bytes = q.to_vec().unwrap();
    let dst = "192.0.2.53:53";
    let mut buf = vec![0; 2048];
    let len = if tcp {
        let mut s = tokio::net::TcpStream::connect(dst).await.unwrap();
        s.write_u16(bytes.len() as u16).await.unwrap();
        s.write_all(&bytes).await.unwrap();
        let n = s.read_u16().await.unwrap() as usize;
        s.read_exact(&mut buf[..n]).await.unwrap();
        n
    } else {
        let s = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        s.connect(dst).await.unwrap();
        s.send(&bytes).await.unwrap();
        s.recv(&mut buf).await.unwrap()
    };
    let answer = Message::from_vec(&buf[..len]).unwrap();
    let RData::A(ip) = &answer.answers[0].data else {
        panic!("missing A answer")
    };
    assert_eq!(ip.0.octets()[0], 198);
    ip.0
}

async fn fixture(id: u8) -> UdpSocket {
    let ip = Ipv4Addr::new(10, 77, 0, id);
    let tcp = TcpListener::bind((ip, 8080)).await.unwrap();
    let udp = UdpSocket::bind((ip, 8080)).await.unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let byte = stream.read_u8().await.unwrap();
            stream.write_all(&[id, byte]).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    tokio::spawn(async move {
        let mut buf = [0; 32];
        loop {
            let (_, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&[id, buf[0]], peer).await.unwrap();
        }
    });
    UdpSocket::bind(("127.0.0.1", 10052 + u16::from(id)))
        .await
        .unwrap()
}

async fn respond(server: &UdpSocket, id: Option<u8>) {
    let mut buf = [0; 2048];
    let (n, peer) = server.recv_from(&mut buf).await.unwrap();
    let q = Message::from_vec(&buf[..n]).unwrap();
    let name = q.queries[0].name();
    assert_eq!(name.to_string(), "same.example.");
    assert_eq!(q.queries[0].query_type(), RecordType::A);
    use hickory_proto::op::ResponseCode;
    let mut r = reply(
        &q,
        if id.is_some() {
            ResponseCode::NoError
        } else {
            ResponseCode::ServFail
        },
    );
    if let Some(id) = id {
        r.add_answer(Record::from_rdata(
            name.clone(),
            120,
            RData::A(A(Ipv4Addr::new(10, 77, 0, id))),
        ));
    }
    server.send_to(&r.to_vec().unwrap(), peer).await.unwrap();
}

async fn answer(server: &UdpSocket, id: u8) {
    respond(server, Some(id)).await
}

async fn refused(ip: Ipv4Addr, port: u16) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from(([0, 0, 0, 0], port))).unwrap();
    // The local TCP handshake terminates at the TUN stack. The downstream
    // connection must close without a single byte from either echo server.
    let mut stream = socket.connect(SocketAddr::from((ip, 8080))).await.unwrap();
    let result = async {
        stream.write_all(&[77]).await?;
        stream.read(&mut [0; 1]).await
    }
    .await;
    match result {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected a closed flow, got {other:?}"),
    }
}

async fn flow(ip: Ipv4Addr, id: u8, tcp: bool, port: u16) {
    let src = SocketAddr::from(([0, 0, 0, 0], port));
    let dst = SocketAddr::from((ip, 8080));
    let mut buf = [0; 8];
    if tcp {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(src).unwrap();
        let started = std::time::Instant::now();
        let mut stream = socket.connect(dst).await.unwrap();
        stream.write_all(&[77]).await.unwrap();
        stream.read_exact(&mut buf[..2]).await.unwrap();
        if (22000..=23015).contains(&port) {
            println!(
                "TCP connect through first reply: {} us",
                started.elapsed().as_micros()
            );
        }
    } else {
        let socket = UdpSocket::bind(src).await.unwrap();
        socket.connect(dst).await.unwrap();
        socket.send(&[77]).await.unwrap();
        assert_eq!(socket.recv(&mut buf).await.unwrap(), 2);
    }
    assert_eq!(&buf[..2], &[id, 77]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run only through scripts/tunnel_tun.sh inside a fresh Linux network namespace"]
async fn two_owners_one_tun() {
    assert_eq!(std::env::var("VPN_CORE_TEST_NETNS").as_deref(), Ok("1"));
    timeout(Duration::from_secs(25), async {
        let a = fixture(1).await;
        let b = fixture(2).await;
        let mut v = config();
        connection_owner::set_callback(Some(std::sync::Arc::new(|_, src, dst| {
            if dst.port() != 8080 || !dst.ip().to_string().starts_with("198.18.") {
                return None;
            }
            match src.port() {
                21001 | 21003 | 21005 | 21007 | 22000..=22015 => Some(10001),
                21002 | 21004 | 21006 | 21008 | 23000..=23015 => Some(10002),
                _ => None,
            }
        })));
        let running = App::build(&parse(&v)).unwrap().start().await.unwrap();
        for net in ["198.18.0.0/15", "192.0.2.53/32"] {
            assert!(std::process::Command::new("ip")
                .args(["route", "add", net, "dev", "mt0"])
                .status()
                .unwrap()
                .success());
        }
        let ip = fake(false).await;
        assert_eq!(ip, fake(true).await);
        let empty = |s: &UdpSocket| {
            assert_eq!(
                s.try_recv(&mut [0; 512]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            )
        };
        empty(&a);
        empty(&b);
        tokio::join!(
            flow(ip, 1, true, 21001),
            flow(ip, 2, true, 21002),
            answer(&a, 1),
            answer(&b, 2)
        );
        tokio::join!(flow(ip, 1, false, 21001), flow(ip, 2, false, 21002));
        let active = running.tracker().connections();
        for tag in ["one", "two"] {
            assert!(active
                .iter()
                .any(|c| c.network == "udp" && c.outbound == tag));
        }
        empty(&a);
        empty(&b);
        // Keep both UDP associations open while new TCP connections race
        // rule-only reloads. Changing the fallback must never affect owners.
        let mut held = Vec::new();
        for port in [21001, 21002] {
            let socket = UdpSocket::bind(("0.0.0.0", port)).await.unwrap();
            socket.connect((ip, 8080)).await.unwrap();
            held.push(socket);
        }
        let start = std::time::Instant::now();
        for n in 0..16u16 {
            v["route"]["final_tunnel"] = json!(if n % 2 == 0 { "media" } else { "work" });
            let load = async {
                for (idx, s) in held.iter().enumerate() {
                    s.send(&[n as u8]).await.unwrap();
                    let mut buf = [0; 8];
                    assert_eq!(s.recv(&mut buf).await.unwrap(), 2);
                    assert_eq!(&buf[..2], &[idx as u8 + 1, n as u8]);
                }
            };
            let (reload, (), (), ()) = tokio::join!(
                async {
                    tokio::task::yield_now().await;
                    running.reload(parse(&v)).await
                },
                flow(ip, 1, true, 22000 + n),
                flow(ip, 2, true, 23000 + n),
                load
            );
            reload.unwrap();
        }
        println!(
            "16 reloads, 32 TCP and 32 UDP exchanges in {:?}",
            start.elapsed()
        );
        drop(held);
        // The last TCP dials may have entered the snapshot published by the
        // final concurrent reload. Retire that snapshot too before checking
        // that close_retired_tunnels drains every tracked test flow.
        v["route"]["rules"][1]["tunnel"] = json!("media");
        running.reload(parse(&v)).await.unwrap();
        let drain = std::time::Instant::now();
        running.close_retired_tunnels();
        timeout(Duration::from_secs(3), async {
            while !running.tracker().connections().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "retired flows did not drain: {:?}",
                running.tracker().connections()
            )
        });
        println!("tracked flows drained in {:?}", drain.elapsed());
        flow(ip, 2, true, 21003).await;
        empty(&a);
        empty(&b);
        running.network_changed();
        tokio::join!(flow(ip, 2, false, 21004), answer(&b, 2));
        empty(&a);
        // The healthy tunnel has a warm record for exactly the same name.
        // Neither resolver failure nor a refused proxy may borrow it.
        v["route"]["rules"][1]["tunnel"] = json!("work");
        running.reload(parse(&v)).await.unwrap();
        tokio::join!(
            refused(ip, 21005),
            respond(&a, None),
            flow(ip, 2, true, 21006)
        );
        empty(&a);
        empty(&b);
        v["outbounds"][0] =
            json!({"type":"http","tag":"one","server":"127.0.0.1","server_port":19099});
        v["dns"]["servers"][1]["address"] = json!("tcp://127.0.0.1:10053");
        v["tunnels"][0]["resolve"] = json!("remote");
        running.reload(parse(&v)).await.unwrap();
        tokio::join!(refused(ip, 21007), flow(ip, 2, true, 21008));
        empty(&a);
        empty(&b);
        connection_owner::set_callback(None);
    })
    .await
    .expect("TUN traffic timed out");
}
