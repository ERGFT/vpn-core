// SPDX-License-Identifier: GPL-3.0-or-later
//! DNS configuration and ordered selection without transport or detour ownership.
use crate::app::matchers::{DomainSet, IpNet};
use serde::Deserialize;
use std::path::PathBuf;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsServerConfig {
    pub tag: String,
    /// `1.1.1.1`, `udp://…`, `tcp://…`, `tls://…`, `https://…/dns-query`,
    /// `local` (системный), `fakeip`.
    pub address: String,
    /// Через какой выход ходить к серверу (по умолчанию — `route.final`,
    /// обычно сервер VLESS: так запросы не видны в локальной сети).
    pub detour: Option<String>,
    /// Свои корневые сертификаты для tls:// и https://.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleConfig {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub domain_regex: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    /// tag наборов из `route.rule_set` (берутся только домены).
    #[serde(default)]
    pub rule_set: Vec<String>,
    /// tag сервера.
    pub server: String,
    /// Переопределение общей стратегии только для этого правила.
    #[serde(default)]
    pub strategy: Option<Strategy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpConfig {
    pub inet4_range: Option<IpNet>,
    /// IPv6-диапазон; `"none"` не поддерживается — просто уберите
    /// AAAA стратегией `ipv4_only`.
    pub inet6_range: Option<IpNet>,
    /// Файл, где таблица fake-IP живёт между перезапусками.
    pub cache_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// Сервер по умолчанию; не задан — первый.
    #[serde(rename = "final")]
    pub final_: Option<String>,
    /// Явный сервер для имён транспорта при внешнем TUN; расширение vpn-core.
    pub bootstrap: Option<String>,
    pub fakeip: Option<FakeIpConfig>,
    #[serde(default)]
    pub strategy: Strategy,
    /// Сколько ответов держать в кеше (по умолчанию 4096; 0 — без кеша).
    pub cache_size: Option<usize>,
}

pub(super) struct Policy {
    pub rules: Vec<(DomainSet, usize, Option<Strategy>)>,
    pub final_: usize,
    pub strategy: Strategy,
    pub fake: Vec<bool>,
}

impl Policy {
    pub fn select(&self, name: &str, allow_fake: bool) -> (usize, Strategy) {
        for (set, index, strategy) in &self.rules {
            if set.matches(name) && (allow_fake || !self.fake[*index]) {
                return (*index, strategy.unwrap_or(self.strategy));
            }
        }
        let index = if allow_fake || !self.fake[self.final_] {
            self.final_
        } else {
            #[allow(clippy::expect_used, reason = "Dns::build requires a real upstream")]
            self.fake
                .iter()
                .position(|fake| !fake)
                .expect("validated DNS policy")
        };
        (index, self.strategy)
    }
}
