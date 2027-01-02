// SPDX-License-Identifier: GPL-3.0-or-later
//! Select a route without dialing it. The caller owns the snapshot and
//! supplies its scoped resolver and shared fake-IP table for one decision.
use super::{prepare_target, rules, DomainStrategy, Metadata, Rule};
use crate::app::{
    composition::{load_geo, prepare_route},
    config::{validate_tunnels, Config, OutboundKind},
    dns::{fakeip::FakeIp, ResolveScope, ScopedDns},
    inbound_tags,
};
use crate::error::{Error, Result};
use reality_net::Address;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    Rejected,
    OwnerUnavailable,
    ResolverUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Tunnel(Arc<str>),
    Outbound(Arc<str>),
    Block(BlockReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    First,
    Second,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    /// One-based rule number. Defaults and resolver failures have no rule.
    pub rule: Option<usize>,
    pub pass: Pass,
    /// The routing address that matched a rule, never a dial instruction.
    pub matched_ip: Option<IpAddr>,
}

pub struct DecisionRouter {
    rules: Vec<Rule<Action>>,
    fallback: Action,
    resolve_unmatched: bool,
    requires_fakeip: bool,
}

fn ip_address(ip: IpAddr) -> Address {
    match ip {
        IpAddr::V4(v) => Address::Ipv4(v),
        IpAddr::V6(v) => Address::Ipv6(v),
    }
}

impl DecisionRouter {
    pub(crate) fn needs_owner(&self) -> bool {
        self.rules.iter().any(Rule::needs_owner)
    }

    pub fn build(cfg: &Config) -> Result<Self> {
        validate_tunnels(cfg)?;
        if cfg.route.tunnels.is_empty() {
            return Err(Error::Config("decision router requires tunnels".into()));
        }
        let tags = inbound_tags(cfg)?;
        let (route, dns) = prepare_route(cfg)?;
        route.check_inverted_ip()?;
        let geo = load_geo(&route, dns.as_ref())?;
        Self::compile(cfg, &route, &tags, &geo)
    }

    pub(crate) fn compile(
        cfg: &Config,
        route: &crate::app::config::RouteConfig,
        tags: &[String],
        geo: &rules::GeoFiles,
    ) -> Result<Self> {
        let dns = cfg.dns.as_ref();
        let outbound = |tag: &str| -> Result<Action> {
            let out = cfg
                .outbounds
                .iter()
                .find(|o| o.tag == tag)
                .ok_or_else(|| Error::Config(format!("{tag}: unknown outbound")))?;
            Ok(if out.kind() == OutboundKind::Block {
                Action::Block(BlockReason::Rejected)
            } else {
                Action::Outbound(tag.into())
            })
        };
        let fallback = if let Some(id) = &route.final_tunnel {
            Action::Tunnel(id.as_str().into())
        } else {
            let tag = route
                .final_
                .as_deref()
                .or_else(|| cfg.outbounds.first().map(|o| o.tag.as_str()))
                .ok_or_else(|| Error::Config("missing default outbound".into()))?;
            outbound(tag)?
        };
        let mut rules = Vec::with_capacity(route.rules.len());
        for (i, rule) in route.rules.iter().enumerate() {
            if let Some(tag) = rule.inbound.iter().find(|t| !tags.contains(t)) {
                return Err(Error::Config(format!(
                    "rule {}: unknown inbound {tag}",
                    i + 1
                )));
            }
            let action = match &rule.tunnel {
                Some(id) => Action::Tunnel(id.as_str().into()),
                None => outbound(&rule.outbound)?,
            };
            rules.push(rules::compile_with(i, rule, action, geo)?);
        }
        let resolve_unmatched =
            route.domain_strategy == DomainStrategy::IpIfNonMatch && rules.iter().any(Rule::has_ip);
        Ok(Self {
            rules,
            fallback,
            resolve_unmatched,
            requires_fakeip: dns
                .is_some_and(|d| d.servers.iter().any(|s| s.address.trim() == "fakeip")),
        })
    }

    fn first_match(&self, meta: &Metadata, pass: Pass) -> Option<Decision> {
        for rule in &self.rules {
            let action = if rule.missing_owner(meta) {
                Action::Block(BlockReason::OwnerUnavailable)
            } else if rule.matches(meta) {
                rule.outbound.clone()
            } else {
                continue;
            };
            return Some(Decision {
                action,
                rule: Some(rule.index + 1),
                pass,
                matched_ip: rules::target_ip(&meta.target),
            });
        }
        None
    }

    fn default_decision(&self, pass: Pass) -> Decision {
        Decision {
            action: self.fallback.clone(),
            rule: None,
            pass,
            matched_ip: None,
        }
    }

    fn match_ip(&self, meta: &Metadata, ip: IpAddr) -> Option<Decision> {
        let mut candidate = meta.clone();
        candidate.target = ip_address(ip);
        self.first_match(&candidate, Pass::Second)
    }

    /// Pure evaluation for a single candidate. No DNS, connection or retry.
    pub fn evaluate(&self, meta: &Metadata, ip: IpAddr) -> Decision {
        self.match_ip(meta, ip)
            .unwrap_or_else(|| self.default_decision(Pass::Second))
    }

    /// Resolve only after the entire first pass misses. A DNS failure is a
    /// terminal block. A successful lookup may still select the default.
    pub async fn decide(
        &self,
        meta: &mut Metadata,
        dns: &ScopedDns,
        fakeip: Option<&FakeIp>,
    ) -> Result<Decision> {
        // Never treat a synthetic IP as a real destination, including when
        // the input protocol supplied an IP literal as a domain string.
        if let Some(ip) = rules::target_ip(&meta.target) {
            if self.requires_fakeip && fakeip.is_none() {
                return Err(Error::Protocol("shared fake-IP table unavailable".into()));
            }
            meta.target = ip_address(ip);
        }
        prepare_target(meta, fakeip)?;
        if let Some(hit) = self.first_match(meta, Pass::First) {
            return Ok(hit);
        }
        if !self.resolve_unmatched || rules::target_ip(&meta.target).is_some() {
            return Ok(self.default_decision(Pass::First));
        }
        let Address::Domain(name) = &meta.target else {
            return Ok(self.default_decision(Pass::First));
        };
        let ips = match dns.resolve(name, ResolveScope::Routing).await {
            Ok(ips) if !ips.is_empty() => ips,
            _ => {
                return Ok(Decision {
                    action: Action::Block(BlockReason::ResolverUnavailable),
                    rule: None,
                    pass: Pass::Second,
                    matched_ip: None,
                })
            }
        };
        // Preserve address order. Do not select final on the first miss.
        for ip in ips {
            if let Some(hit) = self.match_ip(meta, ip) {
                return Ok(hit);
            }
        }
        Ok(self.default_decision(Pass::Second))
    }
}
