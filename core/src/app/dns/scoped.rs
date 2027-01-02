// SPDX-License-Identifier: GPL-3.0-or-later
//! DNS state for a single routing snapshot. The application DNS policy and
//! shared fake-IP table stay outside these dedicated, real-address resolvers.
use super::{Dns, DnsConfig, GeoFiles, Outbound};
use crate::app::config::{validate_tunnels, Config, Tunnel};
use crate::error::{Error, Result};
use crate::transport::scope::TransportScope;
use std::{collections::HashMap, net::IpAddr, sync::Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveScope<'a> {
    Routing,
    Tunnel(&'a str),
    Bootstrap,
}

/// An immutable binding and its private resolver. Even tunnels using the same
/// upstream tag and outbound must never share cached answers or DNS clients.
pub struct TunnelContext {
    tunnel: Tunnel,
    dns: Dns,
    pub(crate) outbound: Arc<dyn Outbound>,
    pub(crate) transport: TransportScope,
}

impl TunnelContext {
    pub fn tunnel(&self) -> &Tunnel {
        &self.tunnel
    }

    pub async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>> {
        self.transport
            .current()
            .run(Box::pin(self.dns.lookup(name)))
            .await
    }
}

pub struct ScopedDns {
    tunnels: HashMap<String, Arc<TunnelContext>>,
    routing: Option<Dns>,
    bootstrap: Option<Arc<Dns>>,
    pub(crate) control: TransportScope,
}

impl ScopedDns {
    /// Build fresh state before publication. The caller supplies an outbound
    /// for the requested scope, including when tags are shared across scopes.
    pub fn build(
        cfg: &Config,
        outbound: impl Fn(ResolveScope<'_>, &str) -> Option<Arc<dyn Outbound>>,
    ) -> Result<Self> {
        Self::build_reusing(cfg, outbound, |_| None)
    }

    pub(crate) fn build_reusing(
        cfg: &Config,
        outbound: impl Fn(ResolveScope<'_>, &str) -> Option<Arc<dyn Outbound>>,
        reuse: impl Fn(&str) -> Option<Arc<TunnelContext>>,
    ) -> Result<Self> {
        validate_tunnels(cfg)?;
        let route = &cfg.route;
        if route.tunnels.is_empty() {
            return Err(Error::Config("scoped DNS requires tunnels".into()));
        }
        let dns = cfg
            .dns
            .as_ref()
            .ok_or_else(|| Error::Config("missing DNS configuration".into()))?;
        let default_detour = route
            .final_
            .as_deref()
            .or_else(|| cfg.outbounds.first().map(|o| o.tag.as_str()))
            .unwrap_or_default();
        let geo = GeoFiles::default();
        // Keep only the selected server. No DNS rules, fake-IP answers or
        // alternative servers can redirect a scoped lookup. Each Dns owns its
        // own generation-checked cache, so scope is implicit in its identity.
        let build = |scope: ResolveScope<'_>, tag: &str| {
            let server = dns
                .servers
                .iter()
                .find(|s| s.tag == tag)
                .ok_or_else(|| Error::Config(format!("{tag}: unknown DNS server")))?;
            let config = DnsConfig {
                servers: vec![server.clone()],
                rules: Vec::new(),
                final_: None,
                bootstrap: (scope == ResolveScope::Bootstrap).then(|| tag.to_owned()),
                fakeip: None,
                strategy: dns.strategy,
                cache_size: dns.cache_size,
            };
            let tag_out = server.detour.as_deref().unwrap_or(default_detour);
            let bound = outbound(scope, tag_out);
            let resolver = Dns::build(&config, &|_| bound.clone(), default_detour, &geo, None)?;
            // DNS_INTERNAL bypasses DirectOutbound's resolver to prevent a
            // cycle. Until scoped bootstrap is wired into the dial path this
            // would resolve the upstream hostname through the OS outside TUN.
            if resolver.servers.iter().any(|s| s.needs_direct_bootstrap()) {
                return Err(Error::Config(format!(
                    "{tag}: scoped direct DNS requires an IP upstream"
                )));
            }
            Ok::<_, Error>((resolver, bound))
        };
        // Each scope owns its bootstrap cache and its upstream UDP client.
        // In particular, identical bootstrap tags do not merge tunnels.
        let bootstrap = || {
            dns.bootstrap
                .as_deref()
                .map(|tag| build(ResolveScope::Bootstrap, tag))
                .transpose()
                .map(|pair| pair.map(|(d, _)| Arc::new(d)))
        };
        let mut tunnels = HashMap::new();
        for tunnel in &route.tunnels {
            if let Some(context) = reuse(&tunnel.id) {
                tunnels.insert(tunnel.id.clone(), context);
                continue;
            }
            let scope = ResolveScope::Tunnel(&tunnel.id);
            let (resolver, exit) = build(scope, &tunnel.dns_server)?;
            let exit = exit
                .ok_or_else(|| Error::Config(format!("{}: missing tunnel outbound", tunnel.id)))?;
            tunnels.insert(
                tunnel.id.clone(),
                Arc::new(TunnelContext {
                    tunnel: tunnel.clone(),
                    dns: resolver,
                    outbound: exit,
                    transport: TransportScope::new(bootstrap()?),
                }),
            );
        }
        let bootstrap = bootstrap()?;
        Ok(Self {
            tunnels,
            routing: route
                .resolver
                .as_deref()
                .map(|tag| build(ResolveScope::Routing, tag))
                .transpose()?
                .map(|(dns, _)| dns),
            control: TransportScope::new(bootstrap.clone()),
            bootstrap,
        })
    }

    pub fn tunnel(&self, id: &str) -> Result<&Arc<TunnelContext>> {
        self.tunnels
            .get(id)
            .ok_or_else(|| Error::Config(format!("{id}: unknown tunnel")))
    }

    pub async fn resolve(&self, name: &str, scope: ResolveScope<'_>) -> Result<Vec<IpAddr>> {
        // A DNS lookup contains both address-family futures. Keep those
        // buffers out of every enclosing decision, dial and relay future.
        match scope {
            ResolveScope::Tunnel(id) => self.tunnel(id)?.resolve(name).await,
            ResolveScope::Routing => {
                let dns = self
                    .routing
                    .as_ref()
                    .ok_or_else(|| Error::Config("route.resolver is required".into()))?;
                self.control.current().run(Box::pin(dns.lookup(name))).await
            }
            ResolveScope::Bootstrap => {
                let dns = self
                    .bootstrap
                    .as_ref()
                    .ok_or_else(|| Error::Config("dns.bootstrap is required".into()))?;
                Box::pin(dns.lookup_server_host(name)).await
            }
        }
    }

    /// Invalidate every resolver in this snapshot, including in-flight queries.
    pub fn network_changed(&self) {
        for context in self.tunnels.values() {
            context.transport.network_changed();
            context.dns.network_changed();
            context.outbound.network_changed();
        }
        self.control.network_changed();
        if let Some(resolver) = &self.routing {
            resolver.network_changed();
        }
    }
}
