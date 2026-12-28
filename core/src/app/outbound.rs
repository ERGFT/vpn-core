// SPDX-License-Identifier: GPL-3.0-or-later
//! Выходы: куда уходит соединение, выбранное маршрутизатором.
//!
//! - `vless` — VLESS-сервер (`super::vless_out`);
//! - `direct` — напрямую, без сервера;
//! - `block` — сразу отказать;
//! - `dns` — ответить самому (перехват DNS-запросов, см. `super::dns`).
//!
//! Каждый выход умеет TCP (`connect`) и UDP (`udp` → [`UdpSession`]).

mod block;
mod direct;
mod dns;

pub use block::BlockOutbound;
pub use direct::DirectOutbound;
pub(super) use direct::ResolverSlot;
pub use dns::DnsOutbound;

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use super::{Metadata, Network};
use crate::error::Result;
use futures_util::future::BoxFuture;
use reality_net::{Address, AsyncStream};

/// Lazy reference used to connect an outbound through another outbound.
pub(crate) type OutboundSlot = Arc<OnceLock<Arc<dyn Outbound>>>;

/// Data-plane capabilities of a connection-oriented outbound.
///
/// This contract describes TCP/UDP forwarding and whether the outbound can
/// carry the TCP connection used to reach another proxy. Packet-mode VPNs
/// need a separate interface; they are not represented by these flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboundCapabilities {
    /// `None` means the implementation has not declared this capability.
    pub tcp: Option<bool>,
    pub udp: Option<bool>,
    pub tcp_detour: Option<bool>,
}

impl OutboundCapabilities {
    pub const UNKNOWN: Self = Self {
        tcp: None,
        udp: None,
        tcp_detour: None,
    };

    pub const TCP: Self = Self {
        tcp: Some(true),
        udp: Some(false),
        tcp_detour: Some(true),
    };

    pub const TCP_UDP: Self = Self {
        tcp: Some(true),
        udp: Some(true),
        tcp_detour: Some(true),
    };

    pub const TCP_UDP_TERMINAL: Self = Self {
        tcp: Some(true),
        udp: Some(true),
        tcp_detour: Some(false),
    };

    /// Aggregate a conditional group: supported when at least one member
    /// supports the mode, unsupported only when every member says no.
    pub fn any_member(values: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
        let mut saw_unknown = false;
        let mut saw_member = false;
        for value in values {
            saw_member = true;
            match value {
                Some(true) => return Some(true),
                Some(false) => {}
                None => saw_unknown = true,
            }
        }
        if !saw_member || saw_unknown {
            None
        } else {
            Some(false)
        }
    }
}

/// Metadata for the TCP connection an outbound opens to its own proxy server.
pub(crate) fn detour_metadata(server: &str, port: u16, parent: &Metadata) -> Metadata {
    let target = match server.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Address::Ipv4(ip),
        Ok(IpAddr::V6(ip)) => Address::Ipv6(ip),
        Err(_) => Address::Domain(server.to_string()),
    };
    Metadata {
        inbound: parent.inbound.clone(),
        source: parent.source,
        user_id: parent.user_id,
        network: Network::Tcp,
        target,
        port,
        sniffed: None,
        inbound_type: parent.inbound_type,
        rule: None,
    }
}

pub use reality_net::{Packet, UdpSession};

pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    /// Тип выхода, как его называет Clash API: `Direct`, `Reject`, `VLESS`…
    fn clash_type(&self) -> &'static str;
    /// Actual forwarding modes implemented by this outbound. The default is
    /// conservative for downstream implementations which do not report them.
    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::UNKNOWN
    }
    /// Notify this outbound that the host observed a network transition.
    /// Implementations with pooled, network-bound transports should discard
    /// them so the next request establishes a fresh connection.
    fn network_changed(&self) {}
    /// TCP-соединение с `meta.target:meta.port`.
    fn connect<'a>(&'a self, meta: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>>;
    /// UDP-сессия для ассоциации, которую открыл `meta.source`.
    fn udp<'a>(&'a self, meta: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>>;
    /// Выход `dns` (перехват DNS) — через него нельзя ходить к DNS-серверам.
    fn is_dns(&self) -> bool {
        false
    }
    /// Адрес сервера выхода (VLESS, Trojan или SOCKS5), чтобы разрешить его до включения TUN.
    fn server(&self) -> Option<(String, u16)> {
        None
    }
    /// Группа серверов (selector/urltest/fallback).
    fn as_group(&self) -> Option<&super::group::Group> {
        None
    }
}

/// UDP-сессия закрывается после стольких секунд без пакетов.
pub const UDP_IDLE: Duration = Duration::from_secs(120);

#[cfg(test)]
mod tests {
    use super::OutboundCapabilities;

    #[test]
    fn group_capability_aggregation_preserves_unknowns() {
        assert_eq!(
            OutboundCapabilities::any_member([Some(false), Some(true)]),
            Some(true)
        );
        assert_eq!(
            OutboundCapabilities::any_member([Some(false), Some(false)]),
            Some(false)
        );
        assert_eq!(OutboundCapabilities::any_member([Some(false), None]), None);
        assert_eq!(OutboundCapabilities::any_member([]), None);
    }
}
