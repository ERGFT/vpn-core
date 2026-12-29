// SPDX-License-Identifier: GPL-3.0-or-later
//! Run against interop/hybrid-peer only. No public network or system roots.
use reality_core::transport::{bind_hybrid_runtime, quic, tcp_tls};
use rustls::{pki_types::CertificateDer, RootCertStore};
use std::{
    error::Error,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

async fn exchange(
    addr: SocketAddr,
    roots: RootCertStore,
    udp: bool,
) -> Result<([u8; 5], Duration)> {
    let elapsed;
    let mut msg = [0; 5];
    if udp {
        let endpoint = quic::direct_endpoint(false)?;
        let start = Instant::now();
        let cfg = quic::client_config(Some(roots), vec![b"hybrid-probe".to_vec()])?;
        let conn = endpoint.connect_with(cfg, addr, "localhost")?.await?;
        elapsed = start.elapsed();
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&[42]).await?;
        recv.read_exact(&mut msg).await?;
        send.write_all(&[1]).await?;
        send.finish()?;
        conn.close(0u32.into(), b"");
    } else {
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let start = Instant::now();
        let mut tls = tcp_tls::tls_over(tcp, "localhost", Some(roots), vec![]).await?;
        elapsed = start.elapsed();
        tls.write_all(&[42]).await?;
        tls.read_exact(&mut msg).await?;
        tls.write_all(&[1]).await?;
        tls.shutdown().await?;
    }
    Ok((msg, elapsed))
}

// Optional Linux/Android process metrics. A missing counter stays missing.
fn cpu_ticks() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    Some(fields.next()?.parse::<u64>().ok()? + fields.next()?.parse::<u64>().ok()?)
}

fn memory(label: &str) -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix(label))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

async fn bench(addr: SocketAddr, roots: &RootCertStore, udp: bool, group: u16) -> Result<()> {
    let mut samples = Vec::with_capacity(200);
    let mut cpu = None;
    let mut rss = None;
    for i in 0..220 {
        if i == 20 {
            rss = memory("VmRSS:");
            cpu = cpu_ticks();
        }
        let (msg, elapsed) =
            tokio::time::timeout(Duration::from_secs(8), exchange(addr, roots.clone(), udp))
                .await??;
        if msg[..3] != [42, 3, 4] || u16::from_be_bytes([msg[3], msg[4]]) != group {
            return Err("unexpected echo, TLS version or group".into());
        }
        if i >= 20 {
            samples.push(elapsed.as_nanos());
        }
    }
    let used = cpu_ticks()
        .zip(cpu)
        .and_then(|(end, start)| end.checked_sub(start));
    let metric = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_default();
    println!("cpu_ticks,rss_before_kib,rss_after_kib,peak_rss_kib");
    println!(
        "{},{},{},{}",
        metric(used),
        metric(rss),
        metric(memory("VmRSS:")),
        metric(memory("VmHWM:"))
    );
    println!("handshake_ns");
    for ns in samples {
        println!("{ns}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !args.is_empty()
        && (args.len() != 4
            || args[0] != "--bench"
            || !matches!(args[1].as_str(), "classic" | "mixed")
            || !matches!(args[2].as_str(), "tls" | "quic")
            || !matches!(args[3].as_str(), "default" | "strict")
            || (args[1] == "classic" && args[3] == "strict"))
    {
        return Err(
            "expected --bench <classic|mixed> <tls|quic> <default|strict> with compatible peer"
                .into(),
        );
    }
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read("server.der")?))?;
    let peers = std::fs::read_to_string("endpoints")?;
    let mut lines = peers.lines();
    for name in ["hybrid", "classic", "mixed", "tls12"] {
        let (label, target) = lines
            .next()
            .and_then(|s| s.split_once(' '))
            .ok_or("missing endpoint")?;
        let addr: SocketAddr = target.parse()?;
        if label != name || !addr.ip().is_loopback() {
            return Err("unexpected endpoint".into());
        }
        for udp in [false, true] {
            if udp && name == "tls12" {
                continue;
            }
            let protocol = if udp { "quic" } else { "tls" };
            for strict in [false, true] {
                if !args.is_empty()
                    && (name != args[1] || protocol != args[2] || strict != (args[3] == "strict"))
                {
                    continue;
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let _guard = if strict {
                    Some(bind_hybrid_runtime(rt.handle()).ok_or("registration failed")?)
                } else {
                    None
                };
                if !args.is_empty() {
                    let group = if name == "mixed" { 4588 } else { 29 };
                    return rt.block_on(bench(addr, &roots, udp, group));
                }
                let result = rt.block_on(async {
                    tokio::time::timeout(Duration::from_secs(8), exchange(addr, roots.clone(), udp))
                        .await
                })?;
                let classical = matches!(name, "classic" | "tls12");
                if strict && classical {
                    let Err(err) = result else {
                        return Err("classical peer accepted in strict mode".into());
                    };
                    // A timeout, certificate failure or closed port must never pass.
                    let expected = if name == "tls12" {
                        rustls::AlertDescription::ProtocolVersion
                    } else {
                        rustls::AlertDescription::HandshakeFailure
                    };
                    let rejected = if udp {
                        matches!(err.downcast_ref::<quinn::ConnectionError>(),
                            Some(quinn::ConnectionError::ConnectionClosed(close))
                                if u64::from(close.error_code) == 0x100 + u64::from(u8::from(expected)))
                    } else {
                        matches!(err.downcast_ref::<reality_core::Error>(),
                            Some(reality_core::Error::Io(io)) if matches!(
                                io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
                                Some(rustls::Error::AlertReceived(alert)) if *alert == expected))
                    };
                    if !rejected {
                        return Err(err);
                    }
                    println!("{name} {protocol} strict={strict} rejected: {err}");
                } else {
                    let (msg, _) = result?;
                    let version = u16::from_be_bytes([msg[1], msg[2]]);
                    let group = u16::from_be_bytes([msg[3], msg[4]]);
                    assert_eq!(msg[0], 42);
                    assert_eq!(version, if name == "tls12" { 0x0303 } else { 0x0304 });
                    assert_eq!(group, if classical { 29 } else { 4588 });
                    println!(
                        "{name} {protocol} strict={strict} version={version:04x} group={group}"
                    );
                }
            }
        }
    }
    Ok(())
}
