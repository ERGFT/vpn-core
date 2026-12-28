// SPDX-License-Identifier: GPL-3.0-or-later
//! Protocol-independent destination, stream and datagram contracts.

use std::net::{Ipv4Addr, Ipv6Addr};

use futures_util::future::BoxFuture;
use reality_errors::Result;
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Address::Ipv4(a) => write!(f, "{a}"),
            Address::Domain(d) => write!(f, "{d}"),
            Address::Ipv6(a) => write!(f, "{a}"),
        }
    }
}

/// Любой поток, который возвращают транспорты (TCP/TLS/REALITY, Vision,
/// WebSocket, gRPC), — чтобы вызывающему коду не знать конкретный тип.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Датаграмма: адрес, порт, данные.
pub type Packet = (Address, u16, Vec<u8>);

/// UDP-сессия выхода: датаграммы к любым назначениям и ответы от них.
/// Одна сессия — одна UDP-ассоциация приложения.
pub trait UdpSession: Send + Sync {
    /// Отправить датаграмму. Переполнение очереди — не ошибка (UDP может
    /// терять пакеты); ошибка — сессия больше не работает.
    fn send(&self, dst: Address, port: u16, data: Vec<u8>) -> BoxFuture<'_, Result<()>>;
    /// Следующий ответ: источник и данные. `Ok(None)` — сессия закрыта
    /// (ошибка на стороне сервера или долгое молчание).
    fn recv(&self) -> BoxFuture<'_, Result<Option<Packet>>>;
}
