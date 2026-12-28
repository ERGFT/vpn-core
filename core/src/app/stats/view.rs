// SPDX-License-Identifier: GPL-3.0-or-later
//! Stable connection snapshots shared by events, the API and Clash.
use super::{rfc3339, ConnInfo, Network};
#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnView {
    pub id: u64,
    pub inbound: String,
    pub network: &'static str,
    pub target: String,
    pub port: u16,
    pub outbound: String,
    pub member: Option<String>,
    pub start: u64,
    pub up: u64,
    pub down: u64,
    /// Правило, выбравшее выход (`None` — `route.final`).
    pub rule: Option<String>,
    /// Имя, найденное sniffing'ом.
    pub sniffed: Option<String>,
}

impl ConnInfo {
    pub fn view(&self) -> ConnView {
        ConnView {
            id: self.id,
            inbound: self.inbound.to_string(),
            network: match self.network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            },
            target: self.target.clone(),
            port: self.port,
            outbound: self.outbound.clone(),
            member: self.member.clone(),
            start: self.start,
            up: self.up(),
            down: self.down(),
            rule: self.rule.as_deref().map(str::to_string),
            sniffed: self.sniffed.clone(),
        }
    }

    /// Соединение в формате Clash API.
    pub fn clash(&self) -> serde_json::Value {
        self.view()
            .clash(self.source, self.inbound_type, self.start_ms)
    }
}

impl ConnView {
    fn clash(
        self,
        source: std::net::SocketAddr,
        inbound_type: &str,
        start_ms: u64,
    ) -> serde_json::Value {
        let target_ip = self.target.parse::<std::net::IpAddr>().is_ok();
        let host = if target_ip {
            self.sniffed.unwrap_or_default()
        } else {
            self.target.clone()
        };
        // Цепочка — от последнего выхода к первому, как у Clash.
        let mut chains = Vec::new();
        if let Some(m) = self.member {
            chains.push(m);
        }
        chains.push(self.outbound);
        serde_json::json!({
            "id": self.id.to_string(),
            "metadata": {
                "network": self.network,
                "type": format!("{}/{}", inbound_type, self.inbound),
                "sourceIP": source.ip().to_canonical().to_string(),
                "sourcePort": source.port().to_string(),
                "destinationIP": if target_ip { self.target.as_str() } else { "" },
                "destinationPort": self.port.to_string(),
                "host": host,
                "dnsMode": "normal",
                "processPath": "",
            },
            "upload": self.up,
            "download": self.down,
            "start": rfc3339(start_ms),
            "chains": chains,
            "rule": self.rule.as_deref().unwrap_or("final"),
            "rulePayload": "",
        })
    }
}
