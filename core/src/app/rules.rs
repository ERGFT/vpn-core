// SPDX-License-Identifier: GPL-3.0-or-later
//! Правила маршрутизации: условия и их быстрая проверка.
//!
//! Условия одного правила (как у sing-box):
//! `(домен ИЛИ адрес) И порт И сеть И вход`. Внутри группы — «или»:
//! `"domain_suffix": ["ru", "su"]` значит «.ru или .su», а
//! `"geosite": ["category-ru"]` вместе с `"geoip": ["ru"]` — «российский
//! сайт или российский адрес». Незаданная группа не проверяется.
//!
//! Правила перебираются по порядку, срабатывает первое подошедшее.

use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use std::sync::Arc;

use serde::Deserialize;

use super::access::IpNet;
pub use super::matchers::{
    normalize_domain, DomainLists, DomainSet, GeoFiles, IpSet, PRIVATE_NETS,
};
use super::outbound::Outbound;
use super::{Metadata, Network};
use crate::error::{Error, Result};
use reality_net::Address;

/// Порт или диапазон: `443`, `"443"`, `"1000-2000"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    Num(u16),
    Str(String),
}

impl PortSpec {
    fn range(&self) -> Result<RangeInclusive<u16>> {
        match self {
            PortSpec::Num(n) => Ok(*n..=*n),
            PortSpec::Str(s) => {
                let bad = || Error::Config(format!("порт «{s}»: ожидается 443 или 1000-2000"));
                let (a, b) = s.split_once('-').unwrap_or((s, s));
                let a: u16 = a.trim().parse().map_err(|_| bad())?;
                let b: u16 = b.trim().parse().map_err(|_| bad())?;
                if a > b {
                    return Err(bad());
                }
                Ok(a..=b)
            }
        }
    }
}

/// Правило в файле настроек (`route.rules`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// Домен целиком: `example.com` (без поддоменов).
    #[serde(default)]
    pub domain: Vec<String>,
    /// Домен и его поддомены: `example.com`; с точкой впереди
    /// (`.example.com`) — только поддомены.
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    /// Подстрока в домене.
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    /// Регулярное выражение для домена.
    #[serde(default)]
    pub domain_regex: Vec<String>,
    /// Категории из geosite.dat: `category-ads-all`, `google@cn`.
    #[serde(default)]
    pub geosite: Vec<String>,
    /// tag наборов из `route.rule_set` (sing-box `.srs`/`.json`):
    /// их домены и адреса добавляются к условиям правила.
    #[serde(default)]
    pub rule_set: Vec<String>,
    /// Адреса и подсети назначения.
    #[serde(default)]
    pub ip_cidr: Vec<IpNet>,
    /// Локальные адреса: 10/8, 192.168/16, 127/8, fc00::/7 и т.п.
    #[serde(default)]
    pub ip_is_private: bool,
    /// Страны из geoip.dat: `ru`, `private`.
    #[serde(default)]
    pub geoip: Vec<String>,
    #[serde(default)]
    pub port: Vec<PortSpec>,
    pub network: Option<Network>,
    /// tag входов, к которым относится правило.
    #[serde(default)]
    pub inbound: Vec<String>,
    /// UID владельцев соединений (Android/Linux), группа «или».
    #[serde(default)]
    pub user_id: Vec<u32>,
    /// Инверсия всего предиката; неизвестный UID не считается «другим приложением».
    #[serde(default)]
    pub invert: bool,
    /// Куда: tag выхода.
    pub outbound: String,
    /// Alternative to outbound in the experimental sing-box configuration.
    #[cfg(feature = "multi-tunnel")]
    #[serde(skip)]
    pub tunnel: Option<String>,
    /// Описание правила для API (`GET /rules`, поле `rule` у соединений);
    /// задаётся до раскрытия наборов правил, чтобы в нём были их tag, а не
    /// тысячи доменов.
    #[serde(skip)]
    pub label: Option<String>,
}

/// Правило строкой, как у sing-box: `domain_suffix=ru su geoip=ru port=443`.
/// Длинные списки сокращаются: `domain=a.com b.com c.com …(+97)`.
pub fn describe(c: &RuleConfig) -> String {
    fn list<T: std::fmt::Display>(out: &mut Vec<String>, name: &str, v: &[T]) {
        if v.is_empty() {
            return;
        }
        let mut s = format!("{name}=");
        for (i, x) in v.iter().take(3).enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&x.to_string());
        }
        if v.len() > 3 {
            s.push_str(&format!(" …(+{})", v.len() - 3));
        }
        out.push(s);
    }
    let mut out = Vec::new();
    list(&mut out, "domain", &c.domain);
    list(&mut out, "domain_suffix", &c.domain_suffix);
    list(&mut out, "domain_keyword", &c.domain_keyword);
    list(&mut out, "domain_regex", &c.domain_regex);
    list(&mut out, "geosite", &c.geosite);
    list(&mut out, "rule_set", &c.rule_set);
    list(&mut out, "ip_cidr", &c.ip_cidr);
    if c.ip_is_private {
        out.push("ip_is_private=true".into());
    }
    list(&mut out, "geoip", &c.geoip);
    let ports: Vec<String> = c
        .port
        .iter()
        .map(|p| match p {
            PortSpec::Num(n) => n.to_string(),
            PortSpec::Str(s) => s.clone(),
        })
        .collect();
    list(&mut out, "port", &ports);
    if let Some(n) = c.network {
        out.push(format!(
            "network={}",
            match n {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            }
        ));
    }
    list(&mut out, "inbound", &c.inbound);
    list(&mut out, "user_id", &c.user_id);
    if c.invert {
        out.push("invert=true".into());
    }
    out.join(" ")
}

pub struct Rule<T = Arc<dyn Outbound>> {
    pub index: usize,
    /// Описание для API (см. [`describe`]).
    pub label: Arc<str>,
    domains: DomainSet,
    ips: IpSet,
    has_dest: bool,
    ports: Vec<RangeInclusive<u16>>,
    network: Option<Network>,
    inbounds: Vec<String>,
    user_ids: HashSet<u32>,
    invert: bool,
    pub outbound: T,
}

/// Адрес назначения как IP, если это IP (в том числе IP, записанный
/// строкой в поле домена).
pub(super) fn target_ip(a: &Address) -> Option<IpAddr> {
    match a {
        Address::Ipv4(v4) => Some(IpAddr::V4(*v4)),
        Address::Ipv6(v6) => Some(IpAddr::V6(*v6)),
        Address::Domain(d) => d.trim_matches(|c| c == '[' || c == ']').parse().ok(),
    }
}

impl<T> Rule<T> {
    /// Есть ли в правиле условия по IP.
    pub fn has_ip(&self) -> bool {
        !self.ips.is_empty()
    }

    /// Нужен ли UID для принятия решения этим правилом.
    pub fn missing_owner(&self, meta: &Metadata) -> bool {
        !self.user_ids.is_empty() && meta.user_id.is_none() && self.matches_traffic(meta)
    }

    pub fn needs_owner(&self) -> bool {
        !self.user_ids.is_empty()
    }

    pub fn matches(&self, meta: &Metadata) -> bool {
        if self.missing_owner(meta) {
            return false;
        }
        let hit = self.matches_traffic(meta)
            && (self.user_ids.is_empty()
                || meta.user_id.is_some_and(|uid| self.user_ids.contains(&uid)));
        hit != self.invert
    }

    fn matches_traffic(&self, meta: &Metadata) -> bool {
        if let Some(n) = self.network {
            if n != meta.network {
                return false;
            }
        }
        if !self.inbounds.is_empty() && !self.inbounds.iter().any(|t| **t == *meta.inbound) {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|r| r.contains(&meta.port)) {
            return false;
        }
        if self.has_dest {
            let ip = target_ip(&meta.target);
            let domain_hit = !self.domains.is_empty()
                && (matches!(&meta.target, Address::Domain(d) if ip.is_none() && self.domains.matches(d))
                    || meta
                        .sniffed
                        .as_deref()
                        .is_some_and(|d| self.domains.matches(d)));
            let ip_hit = !self.ips.is_empty() && ip.is_some_and(|ip| self.ips.contains(ip));
            if !domain_hit && !ip_hit {
                return false;
            }
        }
        true
    }
}

pub fn compile(
    index: usize,
    c: &RuleConfig,
    outbound: Arc<dyn Outbound>,
    geo: &GeoFiles,
) -> Result<Rule> {
    compile_with(index, c, outbound, geo)
}

// Compile identical traffic predicates for live outbounds and typed actions.
pub(super) fn compile_with<T>(
    index: usize,
    c: &RuleConfig,
    outbound: T,
    geo: &GeoFiles,
) -> Result<Rule<T>> {
    let n = index + 1;
    let domains = DomainSet::build(
        &DomainLists {
            domain: &c.domain,
            domain_suffix: &c.domain_suffix,
            domain_keyword: &c.domain_keyword,
            domain_regex: &c.domain_regex,
            geosite: &c.geosite,
        },
        geo,
    )
    .map_err(|e| Error::Config(format!("правило {n}: {e}")))?;

    let mut nets: Vec<IpNet> = c.ip_cidr.clone();
    if c.ip_is_private {
        nets.extend(
            PRIVATE_NETS
                .iter()
                .map(|s| crate::app::access::const_net(s)),
        );
    }
    for code in &c.geoip {
        nets.extend_from_slice(geo.ip(code));
    }
    let ips = IpSet::from_nets(nets);

    let has_dest = !c.domain.is_empty()
        || !c.domain_suffix.is_empty()
        || !c.domain_keyword.is_empty()
        || !c.domain_regex.is_empty()
        || !c.geosite.is_empty()
        || !c.ip_cidr.is_empty()
        || c.ip_is_private
        || !c.geoip.is_empty();
    let ports = c
        .port
        .iter()
        .map(PortSpec::range)
        .collect::<Result<Vec<_>>>()
        .map_err(|e| Error::Config(format!("правило {n}: {e}")))?;
    if !has_dest
        && ports.is_empty()
        && c.network.is_none()
        && c.inbound.is_empty()
        && c.user_id.is_empty()
    {
        return Err(Error::Config(format!(
            "правило {n} без условий подошло бы ко всему — для этого есть route.final"
        )));
    }
    Ok(Rule {
        index,
        label: c.label.clone().unwrap_or_else(|| describe(c)).into(),
        domains,
        ips,
        has_dest,
        ports,
        network: c.network,
        inbounds: c.inbound.clone(),
        user_ids: c.user_id.iter().copied().collect(),
        invert: c.invert,
        outbound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(
            PortSpec::Str("1000-2000".into()).range().unwrap(),
            1000..=2000
        );
        assert_eq!(PortSpec::Num(443).range().unwrap(), 443..=443);
        assert!(PortSpec::Str("2000-1000".into()).range().is_err());
        assert!(PortSpec::Str("http".into()).range().is_err());
    }
}
