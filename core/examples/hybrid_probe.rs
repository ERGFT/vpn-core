// SPDX-License-Identifier: GPL-3.0-or-later
//! Run against interop/hybrid-peer only. No public network or system roots.
use reality_core::transport::{bind_hybrid_runtime, quic, tcp_tls};
use rustls::{pki_types::CertificateDer, RootCertStore};
use std::{error::Error, net::SocketAddr, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

async fn exchange(addr: SocketAddr, roots: RootCertStore, udp: bool) -> Result<[u8; 5]> {
    let mut msg = [0; 5];
    if udp {
        let endpoint = quic::direct_endpoint(false)?;
        let cfg = quic::client_config(Some(roots), vec![b"hybrid-probe".to_vec()])?;
        let conn = endpoint.connect_with(cfg, addr, "localhost")?.await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&[42]).await?;
        recv.read_exact(&mut msg).await?;
        send.write_all(&[1]).await?;
        send.finish()?;
        conn.close(0u32.into(), b"");
    } else {
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let mut tls = tcp_tls::tls_over(tcp, "localhost", Some(roots), vec![]).await?;
        tls.write_all(&[42]).await?;
        tls.read_exact(&mut msg).await?;
        tls.write_all(&[1]).await?;
        tls.shutdown().await?;
    }
    Ok(msg)
}

fn main() -> Result<()> {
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
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let _guard = if strict {
                    Some(bind_hybrid_runtime(rt.handle()).ok_or("registration failed")?)
                } else {
                    None
                };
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
                    let msg = result?;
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
