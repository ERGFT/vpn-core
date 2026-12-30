// SPDX-License-Identifier: GPL-3.0-or-later
//! Configuration only. No tunnel is dispatched until isolation is implemented.
use super::{
    obj::Obj, Config, DomainStrategy, InboundKind, OutboundConfig, OutboundKind, RouteConfig,
};
use crate::app::{
    dns::upstream::{parse_address, Kind},
    stats::Mode,
};
use crate::error::{Error, Result};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolve {
    Remote,
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub id: String,
    pub outbound: String,
    pub dns_server: String,
    pub resolve: Resolve,
}

pub(super) fn parse(root: &Obj<'_>) -> Result<Vec<Tunnel>> {
    let objects = root.objs("tunnels")?;
    if objects.is_empty() {
        return Err(root.err("tunnels", "expected at least one tunnel"));
    }
    objects
        .into_iter()
        .map(|o| {
            let id = o.req_str("tag")?;
            let resolve = match o.str("resolve")?.as_deref() {
                Some("remote") => Resolve::Remote,
                Some("local") => Resolve::Local,
                _ => return Err(o.err("resolve", format!("{id}: expected local or remote"))),
            };
            let tunnel = Tunnel {
                outbound: o
                    .req_str("outbound")
                    .map_err(|_| o.err("outbound", format!("{id}: expected outbound tag")))?,
                dns_server: o
                    .req_str("dns")
                    .map_err(|_| o.err("dns", format!("{id}: expected DNS tag")))?,
                id,
                resolve,
            };
            o.finish()?;
            Ok(tunnel)
        })
        .collect()
}

impl RouteConfig {
    pub(crate) fn uses_tunnels(&self) -> bool {
        !self.tunnels.is_empty()
            || self.final_tunnel.is_some()
            || self.resolver.is_some()
            || self.rules.iter().any(|r| r.tunnel.is_some())
    }

    // Repeat after loading external rule sets, which may introduce IP conditions.
    pub(crate) fn check_inverted_ip(&self) -> Result<()> {
        for rule in &self.rules {
            if rule.invert
                && (rule.ip_is_private || !rule.ip_cidr.is_empty() || !rule.geoip.is_empty())
            {
                let tag = rule.tunnel.as_ref().unwrap_or(&rule.outbound);
                return Err(Error::Config(format!(
                    "{tag}: invert with IP conditions is unsupported"
                )));
            }
        }
        Ok(())
    }
}

fn index<'a, T>(
    kind: &str,
    entries: &'a [T],
    tag: impl Fn(&T) -> &str,
) -> Result<HashMap<&'a str, &'a T>> {
    let mut map = HashMap::new();
    for entry in entries {
        let key = tag(entry);
        if key.trim().is_empty() || map.insert(key, entry).is_some() {
            return Err(Error::Config(format!(
                "{key}: empty or duplicate {kind} tag"
            )));
        }
    }
    Ok(map)
}

fn lookup<'a, T>(map: &HashMap<&str, &'a T>, kind: &str, tag: &str) -> Result<&'a T> {
    map.get(tag)
        .copied()
        .ok_or_else(|| Error::Config(format!("{tag}: unknown {kind}")))
}

fn validate_path(t: &Tunnel, outputs: &HashMap<&str, &OutboundConfig>) -> Result<()> {
    let mut seen = HashSet::new();
    let mut next = Some(t.outbound.as_str());
    while let Some(tag) = next {
        let out = lookup(outputs, "outbound", tag)?;
        if !seen.insert(tag) {
            return Err(Error::Config(format!("{}: detour cycle at {tag}", t.id)));
        }
        let kind = out.kind();
        if kind.is_group() || matches!(kind, OutboundKind::Block | OutboundKind::Dns) {
            return Err(Error::Config(format!(
                "{}: prohibited tunnel outbound {tag}",
                t.id
            )));
        }
        if tag == t.outbound && kind == OutboundKind::Direct && t.resolve != Resolve::Local {
            return Err(Error::Config(format!(
                "{}: direct requires local resolve",
                t.id
            )));
        }
        next = out.detour();
    }
    Ok(())
}

pub(super) fn validate(cfg: &Config) -> Result<()> {
    let route = &cfg.route;
    if !route.uses_tunnels() {
        return Ok(());
    }
    if let (Some(_), Some(tag)) = (&route.final_, &route.final_tunnel) {
        return Err(Error::Config(format!(
            "{tag}: final conflicts with final_tunnel"
        )));
    }
    let tunnels = index("tunnel", &route.tunnels, |t| &t.id)?;
    let outputs = index("outbound", &cfg.outbounds, |o| &o.tag)?;
    for tag in route
        .final_tunnel
        .iter()
        .chain(route.rules.iter().filter_map(|r| r.tunnel.as_ref()))
    {
        lookup(&tunnels, "tunnel", tag)?;
    }
    for tag in route.final_.iter().chain(
        route
            .rules
            .iter()
            .filter(|r| r.tunnel.is_none())
            .map(|r| &r.outbound),
    ) {
        lookup(&outputs, "outbound", tag)?;
    }
    for out in &cfg.outbounds {
        if let Some(tag) = out.detour() {
            lookup(&outputs, "outbound", tag)?;
        }
        if let Some((members, _)) = out.group_members() {
            for tag in members {
                lookup(&outputs, "outbound", tag)?;
            }
        }
        if let Some(tag) = out.group_default() {
            lookup(&outputs, "outbound", tag)?;
        }
    }
    if tunnels.is_empty() {
        return Err(Error::Config("route.resolver requires tunnels".into()));
    }
    let dns = cfg.dns.as_ref().ok_or_else(|| {
        Error::Config(format!(
            "{}: missing DNS configuration",
            route.tunnels[0].id
        ))
    })?;
    let mut servers = HashMap::new();
    for server in &dns.servers {
        let tag = server.tag.as_str();
        let detour = server
            .detour
            .as_deref()
            .map(|name| lookup(&outputs, "outbound", name))
            .transpose()?;
        let (kind, host, _) = parse_address(&server.address)
            .map_err(|_| Error::Config(format!("{tag}: invalid DNS address")))?;
        if dns.bootstrap.as_deref() == Some(tag)
            && (kind != Kind::Udp
                || matches!(host, crate::vless::Address::Domain(_))
                || !detour.is_some_and(|o| o.kind() == OutboundKind::Direct))
        {
            return Err(Error::Config(format!(
                "{tag}: dns.bootstrap requires UDP, an IP address and an explicit direct detour"
            )));
        }
        if tag.trim().is_empty()
            || servers
                .insert(tag, (kind, server.detour.as_deref()))
                .is_some()
        {
            return Err(Error::Config(format!("{tag}: empty or duplicate DNS tag")));
        }
    }
    let server_for = |tag: &str| {
        servers
            .get(tag)
            .ok_or_else(|| Error::Config(format!("{tag}: unknown DNS")))
    };
    for tag in dns
        .final_
        .iter()
        .chain(&dns.bootstrap)
        .chain(dns.rules.iter().map(|r| &r.server))
    {
        server_for(tag)?;
    }
    if let Some(tag) = &route.resolver {
        let (kind, _) = server_for(tag)?;
        if matches!(kind, Kind::FakeIp) {
            return Err(Error::Config(format!(
                "{tag}: route.resolver cannot use fakeip"
            )));
        }
    } else if route.domain_strategy == DomainStrategy::IpIfNonMatch {
        return Err(Error::Config(
            "ip_if_non_match requires route.resolver".into(),
        ));
    }
    for t in &route.tunnels {
        validate_path(t, &outputs)?;
        let (kind, detour) = server_for(&t.dns_server)?;
        if matches!(kind, Kind::FakeIp | Kind::Local) || *detour != Some(t.outbound.as_str()) {
            return Err(Error::Config(format!(
                "{}: DNS {} must support detour and use {}",
                t.id, t.dns_server, t.outbound
            )));
        }
    }
    route.check_inverted_ip()?;
    if let Some(tun) = cfg
        .inbounds
        .iter()
        .find(|i| i.kind == InboundKind::Tun)
        .filter(|_| {
            !servers
                .values()
                .any(|(kind, _)| matches!(kind, Kind::FakeIp))
        })
    {
        return Err(Error::Config(format!(
            "{}: TUN with tunnels requires fakeip",
            tun.tag.as_deref().unwrap_or("tun")
        )));
    }
    if matches!(
        cfg.api.as_ref().and_then(|a| a.default_mode),
        Some(Mode::Global | Mode::Direct)
    ) {
        return Err(Error::Config("tunnels require Clash rule mode".into()));
    }
    Ok(())
}
