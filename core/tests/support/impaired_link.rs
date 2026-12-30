// SPDX-License-Identifier: GPL-3.0-or-later
//! One-client loopback UDP link for testing recovery of an existing QUIC stream.
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

#[derive(Default)]
struct Recovery {
    restored: OnceLock<Instant>,
    client: OnceLock<Instant>,
    server: OnceLock<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Short,
    Long,
    Expire,
    Handover,
}

impl Scenario {
    pub fn fresh_streams(self) -> usize {
        match self {
            Self::Short | Self::Long => 0,
            Self::Expire => 1,
            Self::Handover => soak_rounds().unwrap_or(4),
        }
    }
}

// Opt-in sustained exercise. CI keeps the short sequence by default.
fn soak_rounds() -> Option<usize> {
    std::env::var("VPN_CORE_SOAK_ROUNDS").ok().map(|value| {
        let n = value.parse::<usize>().expect("invalid soak round count");
        assert!((4..=1800).contains(&n));
        n
    })
}

pub async fn exercise_stream<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, round: usize) {
    if soak_rounds().is_none() {
        return;
    }
    let mut payload = vec![0u8; 16384];
    let mut echo = vec![0; payload.len()];
    let start = Instant::now();
    let mut blocks = 0u64;
    tokio::time::timeout(Duration::from_secs(10), async {
        while start.elapsed() < Duration::from_secs(1) {
            payload[..8].copy_from_slice(&(round as u64).to_be_bytes());
            payload[8..16].copy_from_slice(&blocks.to_be_bytes());
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            stream.read_exact(&mut echo).await.unwrap();
            assert!(
                echo == payload,
                "wrong echo at round {round} block {blocks}"
            );
            blocks += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("stalled soak stream");
    assert!(blocks > 0);
    let metrics = tokio::runtime::Handle::current().metrics();
    println!(
        "soak_round={round} blocks={blocks} tasks={}",
        metrics.num_alive_tasks()
    );
    if Some(round + 1) == soak_rounds() {
        // Leave the final stream alive while retired QUIC endpoints drain.
        tokio::time::sleep(Duration::from_secs(35)).await;
        println!("idle_tasks={}", metrics.num_alive_tasks());
    }
}

pub struct Link {
    pub port: u16,
    offline: Arc<AtomicBool>,
    drops: Arc<AtomicUsize>,
    handover: Arc<AtomicBool>,
    expired: Arc<AtomicBool>,
    recovery: Arc<Recovery>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Link {
    pub async fn start(port: u16) -> Self {
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_port = socket.local_addr().unwrap().port();
        let offline = Arc::new(AtomicBool::new(false));
        let drops = Arc::new(AtomicUsize::new(0));
        let blocked = offline.clone();
        let lost = drops.clone();
        let handover = Arc::new(AtomicBool::new(false));
        let expired = Arc::new(AtomicBool::new(false));
        let replace_client = expired.clone();
        let switch = handover.clone();
        let recovery = Arc::new(Recovery::default());
        let timing = recovery.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            let mut client = None;
            let mut ip = Ipv4Addr::LOCALHOST;
            let mut forwarded = 0usize;
            let mut pending = None;
            loop {
                let (n, from) = match pending.take() {
                    Some(packet) => packet,
                    None => socket.recv_from(&mut buf).await.unwrap(),
                };
                if switch.load(Ordering::SeqCst) {
                    // Retire both sides of the previous path. Keep the client-facing listener.
                    if from == server || client == Some(from) {
                        continue;
                    }
                    // Alternate loopback addresses without touching host interfaces.
                    switch.store(false, Ordering::SeqCst);
                    client = Some(from);
                    ip = if ip == Ipv4Addr::LOCALHOST {
                        Ipv4Addr::new(127, 0, 0, 2)
                    } else {
                        Ipv4Addr::LOCALHOST
                    };
                    let next = UdpSocket::bind((ip, 0)).await.unwrap();
                    assert_eq!(next.local_addr().unwrap().ip(), ip);
                    next.connect(server).await.unwrap();
                    next.send(&buf[..n]).await.unwrap();
                    let mut reply = vec![0; 65535];
                    loop {
                        tokio::select! {
                            packet = socket.recv_from(&mut buf) => {
                                let (len, origin) = packet.unwrap();
                                if switch.load(Ordering::SeqCst) {
                                    // Wait for the first packet of the new path. A packet
                                    // from the old path can still be queued here.
                                    if origin != from && origin != server {
                                        pending = Some((len, origin));
                                        break;
                                    }
                                } else if origin == from {
                                    next.send(&buf[..len]).await.unwrap();
                                }
                            }
                            packet = next.recv(&mut reply) => {
                                if !switch.load(Ordering::SeqCst) {
                                    socket.send_to(&reply[..packet.unwrap()], from).await.unwrap();
                                }
                            }
                        }
                    }
                    continue;
                }
                let to = if from == server {
                    let Some(addr) = client else { continue };
                    addr
                } else {
                    if client.is_none() {
                        client = Some(from);
                        // Force retransmission of the initial client datagram.
                        lost.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    // Allow one new client socket after idle expiry, retaining
                    // the original server-facing socket and route.
                    if replace_client.swap(false, Ordering::SeqCst) {
                        client = Some(from);
                    } else if client != Some(from) {
                        continue;
                    }
                    server
                };
                // Record arrival before adding relay delay. No packet contents are stored.
                if timing.restored.get().is_some() {
                    let first = if from == server {
                        &timing.server
                    } else {
                        &timing.client
                    };
                    first.get_or_init(Instant::now);
                }
                // A serial link adds queueing as well as variable propagation time.
                let delay = [5, 15, 10][forwarded % 3];
                if !blocked.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if blocked.load(Ordering::SeqCst) {
                    lost.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                socket.send_to(&buf[..n], to).await.unwrap();
                forwarded += 1;
            }
        });

        Self {
            port: proxy_port,
            offline,
            drops,
            handover,
            expired,
            recovery,
            task,
        }
    }

    pub async fn change_network<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        notify: impl FnOnce(),
    ) {
        self.handover.store(true, Ordering::SeqCst);
        notify();
        let mut buf = [0];
        let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
        assert!(
            matches!(result, Ok(Ok(0) | Err(_))),
            "old stream survived handover"
        );
    }

    pub async fn assert_recovery<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        tcp: &mut S,
        scenario: Scenario,
    ) {
        assert_eq!(self.drops.load(Ordering::SeqCst), 1);

        self.offline.store(true, Ordering::SeqCst);
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        tcp.write_all(&payload).await.unwrap();
        tcp.flush().await.unwrap();
        let mut echo = vec![0; payload.len()];
        let started = tokio::time::Instant::now();
        if scenario == Scenario::Expire {
            let result = tokio::time::timeout(Duration::from_secs(60), tcp.read(&mut echo)).await;
            assert!(
                matches!(result, Ok(Ok(0) | Err(_))),
                "stale stream must close"
            );
            let elapsed = started.elapsed();
            println!("stream_closed_ms={}", elapsed.as_millis());
            assert!(elapsed >= Duration::from_secs(5));
            assert!(self.drops.load(Ordering::SeqCst) > 1);
            tokio::time::sleep_until(started + Duration::from_secs(60)).await;
            self.expired.store(true, Ordering::SeqCst);
            self.offline.store(false, Ordering::SeqCst);
            return;
        }
        let outage = if scenario == Scenario::Long {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(350)
        };
        assert!(
            tokio::time::timeout(outage, tcp.read(&mut echo))
                .await
                .is_err(),
            "no response or EOF expected during blackout"
        );
        let during = self.drops.load(Ordering::SeqCst) - 1;
        assert!(during > 0, "outage must discard actual traffic");
        let restored = *self.recovery.restored.get_or_init(Instant::now);
        self.offline.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(12), tcp.read_exact(&mut echo))
            .await
            .expect("existing stream failed to recover")
            .unwrap();
        let total = restored.elapsed();
        assert_eq!(echo, payload);
        let arrival =
            |stamp: &OnceLock<Instant>| stamp.get().map(|t| t.duration_since(restored).as_millis());
        println!(
            "outage_ms={} first_client_ms={:?} first_server_ms={:?}",
            outage.as_millis(),
            arrival(&self.recovery.client),
            arrival(&self.recovery.server)
        );
        println!("blackout_drops={during} recovery_ms={}", total.as_millis());
    }
}
