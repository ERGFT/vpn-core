// SPDX-License-Identifier: GPL-3.0-or-later
use crate::app::dns::{self, Dns, DnsSlot};
use std::sync::Arc;
use tokio::sync::Mutex;

use super::{Outbound, OutboundCapabilities, UDP_IDLE};
use crate::app::Metadata;
use crate::error::{Error, Result};
use futures_util::future::BoxFuture;
use reality_net::{Address, AsyncStream, Packet, UdpSession};

/// Перехват DNS: TCP-соединения и UDP-датаграммы к этому выходу — DNS-
/// запросы, на них отвечает DNS-модуль (правило `hijack-dns`
/// или `"port": [53]` → выход `dns`).
pub struct DnsOutbound {
    tag: String,
    dns: DnsSlot,
}

impl DnsOutbound {
    pub fn new(tag: impl Into<String>, dns: DnsSlot) -> Self {
        DnsOutbound {
            tag: tag.into(),
            dns,
        }
    }

    fn get(&self) -> Result<Arc<Dns>> {
        self.dns
            .get()
            .cloned()
            .ok_or_else(|| Error::Protocol("dns: модуль DNS не настроен".into()))
    }
}

/// Сколько DNS-запросов одна UDP-сессия обрабатывает одновременно.
const DNS_OUT_CONCURRENCY: usize = 64;

impl Outbound for DnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn clash_type(&self) -> &'static str {
        "DNS"
    }

    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::TCP_UDP_TERMINAL
    }

    fn is_dns(&self) -> bool {
        true
    }

    fn connect<'a>(&'a self, _meta: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move {
            let dns = self.get()?;
            // DNS поверх TCP: запросы с длиной впереди, ответы так же.
            let (ours, theirs) = tokio::io::duplex(128 * 1024);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut s = ours;
                loop {
                    let mut len = [0u8; 2];
                    let read = tokio::time::timeout(UDP_IDLE, s.read_exact(&mut len)).await;
                    if !matches!(read, Ok(Ok(_))) {
                        break;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                    if s.read_exact(&mut q).await.is_err() {
                        break;
                    }
                    let Some(a) = dns::answer_bytes(&dns, &q, true).await else {
                        break;
                    };
                    let mut out = (a.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&a);
                    if s.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(theirs) as Box<dyn AsyncStream>)
        })
    }

    fn udp<'a>(&'a self, _meta: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>> {
        Box::pin(async move {
            let (tx, rx) = tokio::sync::mpsc::channel(DNS_OUT_CONCURRENCY);
            Ok(Arc::new(DnsUdp {
                dns: self.get()?,
                tx,
                rx: Mutex::new(rx),
                slots: Arc::new(tokio::sync::Semaphore::new(DNS_OUT_CONCURRENCY)),
            }) as Arc<dyn UdpSession>)
        })
    }
}

struct DnsUdp {
    dns: Arc<Dns>,
    tx: tokio::sync::mpsc::Sender<Packet>,
    rx: Mutex<tokio::sync::mpsc::Receiver<Packet>>,
    slots: Arc<tokio::sync::Semaphore>,
}

impl UdpSession for DnsUdp {
    fn send(&self, dst: Address, port: u16, data: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            // Слишком много запросов сразу — лишние теряются, как в UDP.
            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                return Ok(());
            };
            let (dns, tx) = (self.dns.clone(), self.tx.clone());
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(a) = dns::answer_bytes(&dns, &data, true).await {
                    // Ответ — «от» того адреса, куда спрашивали.
                    let _ = tx.send((dst, port, a)).await;
                }
            });
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Option<Packet>>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            match tokio::time::timeout(UDP_IDLE, rx.recv()).await {
                Ok(p) => Ok(p),
                Err(_) => Ok(None),
            }
        })
    }
}
