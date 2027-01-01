// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::app::{
    build_direct, check_outbound_detours,
    composition::{load_geo, prepare_route},
    config::{validate_tunnels, InboundKind, OutboundConfig, OutboundKind, Tunnel},
    dns::{DnsConfig, DnsServerConfig, DnsSlot, Strategy},
    inbound_tags,
    outbound::{BlockOutbound, DnsOutbound, OutboundSlot},
    outbound_factory,
};
use sha2::{Digest, Sha256};
use std::io::Read;

// Typed equality includes inline credentials. Debug output redacts them and
// cannot be used as an identity. File inputs are compared by content as well.
#[derive(PartialEq)]
pub(super) struct Dependencies {
    tunnel: Tunnel,
    chain: Vec<OutboundConfig>,
    server: DnsServerConfig,
    bootstrap: Option<DnsServerConfig>,
    strategy: Strategy,
    capacity: Option<usize>,
    files: Vec<[u8; 32]>,
}

fn chain(cfg: &Config, tag: &str) -> Result<Vec<OutboundConfig>> {
    let mut result = Vec::new();
    let mut next = Some(tag);
    while let Some(name) = next {
        let out = cfg
            .outbounds
            .iter()
            .find(|o| o.tag == name)
            .ok_or_else(|| Error::Config(format!("{name}: missing outbound")))?;
        result.push(out.clone());
        next = out.detour();
    }
    Ok(result)
}

fn dependencies(cfg: &Config, dns: &DnsConfig, t: &Tunnel) -> Result<Dependencies> {
    let find = |tag: &str| {
        dns.servers
            .iter()
            .find(|s| s.tag == tag)
            .cloned()
            .ok_or_else(|| Error::Config(format!("{tag}: missing server")))
    };
    let server = find(&t.dns_server)?;
    let bootstrap = dns.bootstrap.as_deref().map(find).transpose()?;
    let mut chain_out = chain(cfg, &t.outbound)?;
    if let Some(tag) = bootstrap.as_ref().and_then(|b| b.detour.as_deref()) {
        chain_out.extend(chain(cfg, tag)?);
    }
    let mut files = Vec::new();
    for path in chain_out
        .iter()
        .flat_map(OutboundConfig::referenced_paths)
        .chain(server.ca_file.iter())
        .chain(bootstrap.iter().filter_map(|s| s.ca_file.as_ref()))
    {
        let mut digest = Sha256::new();
        std::fs::File::open(path)
            .and_then(|mut f| {
                let mut buf = [0; 8192];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break Ok(());
                    }
                    digest.update(&buf[..n]);
                }
            })
            .map_err(|_| Error::Config(format!("{}: cannot read a tunnel dependency", t.id)))?;
        files.push(digest.finalize().into());
    }
    Ok(Dependencies {
        tunnel: t.clone(),
        chain: chain_out,
        server,
        bootstrap,
        strategy: dns.strategy,
        capacity: dns.cache_size,
        files,
    })
}

// Build from the last hop up. A tunnel never borrows a same-tag application
// outbound or another tunnel's DNS detour.
fn exit(cfg: &Config, tag: &str, slot: &DnsSlot) -> Result<Arc<dyn Outbound>> {
    let mut next: Option<Arc<dyn Outbound>> = None;
    for o in chain(cfg, tag)?.iter().rev() {
        let mut slots = HashMap::new();
        if let Some(child) = next.take() {
            let slot: OutboundSlot = Arc::new(std::sync::OnceLock::from(child));
            slots.insert(o.tag.clone(), slot);
        }
        let current: Arc<dyn Outbound> = match o.kind() {
            OutboundKind::Direct => Arc::new(build_direct(o, None)?),
            OutboundKind::Block => Arc::new(BlockOutbound::new(o.tag.clone())),
            OutboundKind::Dns => Arc::new(DnsOutbound::new(o.tag.clone(), slot.clone())),
            kind if kind.is_group() => {
                return Err(Error::Config(format!(
                    "{tag}: group binding unavailable in staged dispatcher"
                )))
            }
            _ => outbound_factory::build_proxy(o, &slots)?,
        };
        next = Some(current);
    }
    next.ok_or_else(|| Error::Config(format!("{tag}: empty outbound chain")))
}

impl Snapshot {
    pub(super) fn build(cfg: &Config, prev: Option<&Self>) -> Result<Self> {
        validate_tunnels(cfg)?;
        check_outbound_detours(&cfg.outbounds)?;
        if cfg.route.tunnels.is_empty() {
            return Err(Error::Config("missing tunnels".into()));
        }
        let tags = inbound_tags(cfg)?;
        let tun = cfg
            .inbounds
            .iter()
            .zip(&tags)
            .find(|(i, _)| i.kind == InboundKind::Tun)
            .map(|(i, t)| format!("{t}|{i:?}"));
        if prev.is_some_and(|p| p.tun != tun || p.hybrid != cfg.require_hybrid_tls) {
            return Err(Error::Config(
                "changing TUN or hybrid TLS requires restart".into(),
            ));
        }
        let (route, dns) = prepare_route(cfg)?;
        route.check_inverted_ip()?;
        let dns = dns.ok_or_else(|| Error::Config("missing DNS".into()))?;
        let geo = load_geo(&route, Some(&dns))?;
        let router = DecisionRouter::compile(cfg, &route, &tags, &geo)?;
        let mut keys = HashMap::new();
        for t in &route.tunnels {
            keys.insert(t.id.clone(), dependencies(cfg, &dns, t)?);
        }
        let slot = DnsSlot::default();
        let mut outputs = HashMap::new();
        for o in &cfg.outbounds {
            outputs.insert(o.tag.clone(), exit(cfg, &o.tag, &slot)?);
        }
        let default = route
            .final_
            .as_deref()
            .or_else(|| cfg.outbounds.first().map(|o| o.tag.as_str()))
            .unwrap_or_default();
        let application = Arc::new(Dns::build(
            &dns,
            &|tag| outputs.get(tag).cloned(),
            default,
            &geo,
            prev.map(|p| p.application.as_ref()),
        )?);
        let _ = slot.set(application.clone());
        let reuse = |id: &str| {
            prev.filter(|p| p.keys.get(id) == keys.get(id))
                .and_then(|p| p.dns.tunnel(id).ok().cloned())
        };
        let mut fresh = HashMap::new();
        for t in &route.tunnels {
            if reuse(&t.id).is_none() {
                fresh.insert(t.id.clone(), exit(cfg, &t.outbound, &slot)?);
            }
        }
        let scoped = ScopedDns::build_reusing(
            cfg,
            |scope, name| match scope {
                ResolveScope::Tunnel(id) => fresh.get(id).cloned(),
                _ => outputs.get(name).cloned(),
            },
            reuse,
        )?;
        // Reject a concurrent edit instead of recording a key for another
        // version of a file than the one the factory just consumed.
        for t in &route.tunnels {
            if keys.get(&t.id) != Some(&dependencies(cfg, &dns, t)?) {
                return Err(Error::Config(format!(
                    "{}: tunnel inputs changed during reload",
                    t.id
                )));
            }
        }
        let direct = cfg
            .outbounds
            .iter()
            .filter(|o| o.kind() == OutboundKind::Direct)
            .map(|o| o.tag.clone())
            .collect();
        Ok(Self {
            generation: prev.map_or(1, |p| p.generation + 1),
            router,
            application,
            dns: Arc::new(scoped),
            outputs,
            keys,
            direct,
            tun,
            hybrid: cfg.require_hybrid_tls,
            stop: CancellationToken::new(),
        })
    }
}
