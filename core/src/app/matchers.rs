// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain and address matching independent of outbound selection.
use super::geo::{self, SiteEntry};
use crate::error::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
/// Адрес или подсеть: `192.168.1.10`, `192.168.1.0/24`, `fd00::/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl std::str::FromStr for IpNet {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .trim()
            .parse()
            .map_err(|_| format!("«{s}» — не IP-адрес и не подсеть"))?;
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|&n| n <= max)
                .ok_or_else(|| format!("«{s}»: длина префикса должна быть 0..={max}"))?,
            None => max,
        };
        Ok(IpNet { addr, prefix })
    }
}

impl<'de> serde::Deserialize<'de> for IpNet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl IpNet {
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(IpNet { addr, prefix })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// Домен для сравнения: нижний регистр, без точки в конце.
pub fn normalize_domain(d: &str) -> String {
    d.trim_end_matches('.').to_ascii_lowercase()
}

/// Набор доменных условий.
#[derive(Default)]
pub struct DomainSet {
    full: HashSet<String>,
    /// Домен и поддомены.
    suffix: HashSet<String>,
    /// Только поддомены.
    sub_only: HashSet<String>,
    keywords: Vec<String>,
    regex: Vec<String>,
    regex_set: Option<regex::RegexSet>,
}

impl DomainSet {
    pub fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.suffix.is_empty()
            && self.sub_only.is_empty()
            && self.keywords.is_empty()
            && self.regex_set.is_none()
    }

    fn add_suffix(&mut self, s: &str) {
        let s = normalize_domain(s);
        match s.strip_prefix('.') {
            Some(sub) if !sub.is_empty() => {
                self.sub_only.insert(sub.to_string());
            }
            Some(_) => {}
            None if !s.is_empty() => {
                self.suffix.insert(s);
            }
            None => {}
        }
    }

    fn finish(&mut self) -> Result<()> {
        if !self.regex.is_empty() {
            let set = regex::RegexSetBuilder::new(&self.regex)
                .case_insensitive(true)
                .size_limit(64 << 20)
                .build()
                .map_err(|e| Error::Config(format!("domain_regex: {e}")))?;
            self.regex_set = Some(set);
        }
        Ok(())
    }

    pub fn matches(&self, domain: &str) -> bool {
        let d = normalize_domain(domain);
        if self.full.contains(&d) || self.suffix.contains(&d) {
            return true;
        }
        // Родительские домены: a.b.example.com → b.example.com → example.com → com.
        let mut rest = d.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if self.suffix.contains(parent) || self.sub_only.contains(parent) {
                return true;
            }
            rest = parent;
        }
        if self.keywords.iter().any(|k| d.contains(k.as_str())) {
            return true;
        }
        self.regex_set.as_ref().is_some_and(|r| r.is_match(&d))
    }
}

/// Доменные условия из настроек (правила маршрутизации и DNS).
pub struct DomainLists<'a> {
    pub domain: &'a [String],
    pub domain_suffix: &'a [String],
    pub domain_keyword: &'a [String],
    pub domain_regex: &'a [String],
    pub geosite: &'a [String],
}

impl DomainSet {
    /// Собрать набор из списков и категорий geosite.
    pub fn build(l: &DomainLists<'_>, geo: &GeoFiles) -> Result<Self> {
        let mut domains = DomainSet::default();
        for d in l.domain {
            domains.full.insert(normalize_domain(d));
        }
        for d in l.domain_suffix {
            domains.add_suffix(d);
        }
        for k in l.domain_keyword {
            domains.keywords.push(k.to_ascii_lowercase());
        }
        for r in l.domain_regex {
            regex::Regex::new(r).map_err(|e| Error::Config(format!("domain_regex «{r}»: {e}")))?;
            domains.regex.push(r.clone());
        }
        for code in l.geosite {
            for e in geo.site(code) {
                match e {
                    SiteEntry::Full(d) => {
                        domains.full.insert(d.clone());
                    }
                    SiteEntry::Suffix(d) => domains.add_suffix(d),
                    SiteEntry::Keyword(k) => domains.keywords.push(k.clone()),
                    // Выражения из базы пишутся под Go (RE2); если какое-то
                    // не разбирается здесь — пропускаем его, а не всю категорию.
                    SiteEntry::Regex(r) => match regex::Regex::new(r) {
                        Ok(_) => domains.regex.push(r.clone()),
                        Err(_) => tracing::debug!(regex = %r, "geosite: выражение пропущено"),
                    },
                }
            }
        }
        domains.keywords.sort();
        domains.keywords.dedup();
        domains.finish()?;
        Ok(domains)
    }
}

/// Набор подсетей: отсортированные непересекающиеся диапазоны, поиск —
/// двоичный (в geoip у страны бывают тысячи подсетей).
#[derive(Default)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Ord + Copy>(mut v: Vec<(T, T)>, next: impl Fn(T) -> Option<T>) -> Vec<(T, T)> {
    v.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        if let Some(last) = out.last_mut() {
            // Пересекаются или идут встык.
            if a <= last.1 || next(last.1) == Some(a) {
                if b > last.1 {
                    last.1 = b;
                }
                continue;
            }
        }
        out.push((a, b));
    }
    out
}

fn find<T: Ord + Copy>(v: &[(T, T)], x: T) -> bool {
    let i = v.partition_point(|&(a, _)| a <= x);
    i > 0 && x <= v[i - 1].1
}

impl IpSet {
    pub fn from_nets(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for n in nets {
            match n.addr() {
                IpAddr::V4(a) => {
                    let mask = u32::MAX.checked_shl(32 - n.prefix() as u32).unwrap_or(0);
                    let start = u32::from(a) & mask;
                    v4.push((start, start | !mask));
                }
                IpAddr::V6(a) => {
                    let mask = u128::MAX.checked_shl(128 - n.prefix() as u32).unwrap_or(0);
                    let start = u128::from(a) & mask;
                    v6.push((start, start | !mask));
                }
            }
        }
        IpSet {
            v4: merge(v4, |x: u32| x.checked_add(1)),
            v6: merge(v6, |x: u128| x.checked_add(1)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(a) => find(&self.v4, u32::from(a)),
            IpAddr::V6(a) => find(&self.v6, u128::from(a)),
        }
    }
}

/// Частные и служебные адреса (`ip_is_private`).
pub const PRIVATE_NETS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Откуда брать базы geosite/geoip и что уже прочитано (одна база на
/// все правила).
#[derive(Default)]
pub struct GeoFiles {
    pub geosite: PathBuf,
    pub geoip: PathBuf,
    sites: HashMap<String, Vec<SiteEntry>>,
    ips: HashMap<String, Vec<IpNet>>,
}

impl GeoFiles {
    /// Прочитать из баз нужные категории (geosite и geoip).
    pub fn load(
        mut site_codes: Vec<String>,
        mut ip_codes: Vec<String>,
        geosite: &Path,
        geoip: &Path,
    ) -> Result<Self> {
        site_codes.sort();
        site_codes.dedup();
        ip_codes.sort();
        ip_codes.dedup();
        let sites = if site_codes.is_empty() {
            HashMap::new()
        } else {
            geo::load_sites(geosite, &site_codes)?
        };
        let ips = if ip_codes.is_empty() {
            HashMap::new()
        } else {
            geo::load_ips(geoip, &ip_codes)?
        };
        Ok(GeoFiles {
            geosite: geosite.into(),
            geoip: geoip.into(),
            sites,
            ips,
        })
    }

    fn site(&self, code: &str) -> &[SiteEntry] {
        let key = code.to_ascii_lowercase();
        self.sites.get(&key).map(Vec::as_slice).unwrap_or(&[])
    }

    pub(super) fn ip(&self, code: &str) -> &[IpNet] {
        self.ips
            .get(&code.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_set_semantics() {
        let mut s = DomainSet::default();
        s.full.insert("exact.com".into());
        s.add_suffix("Example.COM");
        s.add_suffix(".sub.org");
        s.keywords.push("ads".into());
        s.regex.push(r"^cdn\d+\.".into());
        s.finish().unwrap();

        assert!(s.matches("exact.com"));
        assert!(!s.matches("www.exact.com"), "domain — без поддоменов");
        assert!(s.matches("example.com"));
        assert!(s.matches("a.b.EXAMPLE.com."));
        assert!(!s.matches("notexample.com"), "суффикс — по границе метки");
        assert!(!s.matches("sub.org"), ".sub.org — только поддомены");
        assert!(s.matches("x.sub.org"));
        assert!(s.matches("myads.net"));
        assert!(s.matches("cdn42.host.io"));
        assert!(!s.matches("cdn.host.io"));
    }

    #[test]
    fn ip_set_ranges() {
        let s = IpSet::from_nets(
            [
                "10.0.0.0/8",
                "10.1.0.0/16",
                "11.0.0.0/8",
                "192.168.1.7",
                "2001:db8::/32",
            ]
            .iter()
            .map(|n| n.parse().unwrap()),
        );
        assert_eq!(s.v4.len(), 2, "пересекающиеся и смежные подсети сливаются");
        for ip in [
            "10.0.0.0",
            "10.255.255.255",
            "11.2.3.4",
            "192.168.1.7",
            "2001:db8::1",
            "::ffff:10.1.2.3",
        ] {
            assert!(s.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["9.255.255.255", "12.0.0.0", "192.168.1.8", "2001:db9::1"] {
            assert!(!s.contains(ip.parse().unwrap()), "{ip}");
        }
        let all = IpSet::from_nets(["0.0.0.0/0".parse().unwrap()]);
        assert!(all.contains("255.255.255.255".parse().unwrap()));
    }
}
