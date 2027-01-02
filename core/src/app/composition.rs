// SPDX-License-Identifier: GPL-3.0-or-later
//! Assemble a routing generation before starting listeners or publishing a reload.

use std::sync::Arc;

use super::config::{self, Config, OutboundKind};
use super::dns::{Dns, DnsSlot};
use super::group::Group;
use super::outbound::{self, BlockOutbound, DirectOutbound, DnsOutbound, Outbound};
use super::router::Router;
use super::stats::Tracker;
use super::subscription::{self, Subscription};
use super::{
    build_direct, check_group_cycles, check_outbound_detours, group_settings, http_client,
    outbound_factory, rules, ruleset, secret, server_from_link, valid_sub_tag, Core, GLOBAL,
};
use crate::error::{Error, Result};

/// Адреса серверов выходов, которые нужно разрешить до установки маршрутов TUN.
fn router_pinned_servers(
    router: &Router,
    outs: &[config::OutboundConfig],
) -> Vec<Option<(String, u16)>> {
    outs.iter()
        .map(|o| match o.kind() {
            OutboundKind::Vless
            | OutboundKind::Trojan
            | OutboundKind::Hysteria2
            | OutboundKind::Masque
            | OutboundKind::Anytls
            | OutboundKind::Tuic
            | OutboundKind::Vmess
            | OutboundKind::Shadowsocks
            | OutboundKind::Socks5
            | OutboundKind::HttpConnect => router.get(&o.tag).and_then(|b| b.server()),
            _ => None,
        })
        .collect()
}

/// Наборы правил, которые включаются одной строкой (`route.presets`).
/// Идут после своих правил — своими можно переопределить любой пресет.
fn preset_rules(cfg: &Config) -> Result<Vec<config::RuleConfig>> {
    let find = |kind: OutboundKind, preset: &str| {
        cfg.outbounds
            .iter()
            .find(|o| o.kind() == kind)
            .map(|o| o.tag.clone())
            .ok_or_else(|| {
                Error::Config(format!(
                    "route.presets: «{preset}» нужен выход {}",
                    match kind {
                        OutboundKind::Block => "block",
                        _ => "direct",
                    }
                ))
            })
    };
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut out = Vec::new();
    for p in &cfg.route.presets {
        let rule = match p.as_str() {
            "block-ads" => config::RuleConfig {
                geosite: s(&["category-ads-all"]),
                outbound: find(OutboundKind::Block, p)?,
                ..Default::default()
            },
            "private-direct" => config::RuleConfig {
                ip_is_private: true,
                domain_suffix: s(&["local", "lan", "localhost", "home.arpa"]),
                outbound: find(OutboundKind::Direct, p)?,
                ..Default::default()
            },
            "ru-direct" => config::RuleConfig {
                domain_suffix: s(&["ru", "su", "xn--p1ai", "xn--d1acj3b"]),
                geosite: s(&["category-ru"]),
                geoip: s(&["ru"]),
                outbound: find(OutboundKind::Direct, p)?,
                ..Default::default()
            },
            "cn-direct" => config::RuleConfig {
                domain_suffix: s(&["cn"]),
                geosite: s(&["cn"]),
                geoip: s(&["cn"]),
                outbound: find(OutboundKind::Direct, p)?,
                ..Default::default()
            },
            "ir-direct" => config::RuleConfig {
                domain_suffix: s(&["ir"]),
                geosite: s(&["category-ir"]),
                geoip: s(&["ir"]),
                outbound: find(OutboundKind::Direct, p)?,
                ..Default::default()
            },
            other => {
                return Err(Error::Config(format!(
                    "route.presets: «{other}» — есть block-ads, private-direct, ru-direct, cn-direct, ir-direct"
                )))
            }
        };
        out.push(rule);
    }
    Ok(out)
}

pub(super) fn prepare_route(
    cfg: &Config,
) -> Result<(config::RouteConfig, Option<super::dns::DnsConfig>)> {
    let mut route = cfg.route.clone();
    route.rules.extend(preset_rules(cfg)?);
    for r in &mut route.rules {
        r.label = Some(rules::describe(r));
    }
    let mut dns_cfg = cfg.dns.clone();
    ruleset::expand(&mut route, dns_cfg.as_mut())?;
    Ok((route, dns_cfg))
}

pub(super) fn load_geo(
    route: &config::RouteConfig,
    cfg_dns: Option<&super::dns::DnsConfig>,
) -> Result<rules::GeoFiles> {
    let mut site_codes: Vec<String> = route.rules.iter().flat_map(|r| r.geosite.clone()).collect();
    if let Some(d) = cfg_dns {
        site_codes.extend(d.rules.iter().flat_map(|r| r.geosite.clone()));
    }
    rules::GeoFiles::load(
        site_codes,
        route.rules.iter().flat_map(|r| r.geoip.clone()).collect(),
        route
            .geosite_file
            .as_deref()
            .unwrap_or(std::path::Path::new("geosite.dat")),
        route
            .geoip_file
            .as_deref()
            .unwrap_or(std::path::Path::new("geoip.dat")),
    )
}

/// Выходы, группы, подписки, DNS и маршрутизатор.
#[allow(
    clippy::expect_used,
    reason = "инвариант: настройки выбираются по тому же типу выхода"
)]
pub(super) fn build_core(
    cfg: &Config,
    tags: &[String],
    tracker: Arc<Tracker>,
    previous: Option<&Router>,
) -> Result<(Router, Core)> {
    check_group_cycles(&cfg.outbounds)?;
    check_outbound_detours(&cfg.outbounds)?;
    #[cfg(feature = "multi-tunnel")]
    {
        let old = previous.and_then(|r| r.dispatcher.as_ref());
        if previous.is_some() && old.is_some() != cfg.route.uses_tunnels() {
            return Err(Error::Config(
                "changing multi-tunnel mode requires restart".into(),
            ));
        }
        if cfg.route.uses_tunnels() {
            if cfg.inbounds.len() != 1 || cfg.inbounds[0].kind != config::InboundKind::Tun {
                // Keep expanded rule-set diagnostics available to config validators.
                prepare_route(cfg)?.0.check_inverted_ip()?;
                return Err(Error::Config(
                    "multi-tunnel requires a single TUN inbound".into(),
                ));
            }
            if cfg.inbounds[0].dns_hijack != Some(true) {
                return Err(Error::Config("multi-tunnel requires TUN DNS hijack".into()));
            }
            if !cfg.subscriptions.is_empty() {
                return Err(Error::Config(
                    "multi-tunnel does not support subscription groups".into(),
                ));
            }
            let dispatcher = super::dispatcher::Dispatcher::prepare(cfg, old, tracker.clone())?;
            let dns = dispatcher.application();
            // The generic router must never forward a tunnel flow on its own.
            let mut router = Router::new(
                vec![Arc::new(BlockOutbound::new("tunnel-only"))],
                &Default::default(),
                tags,
                &Default::default(),
            )?;
            router.set_dns(dns.clone());
            router.set_tracker(tracker);
            router.dispatcher = Some(dispatcher);
            return Ok((
                router,
                Core {
                    dns: Some(dns),
                    outbounds: Vec::new(),
                    pinned_hosts: Vec::new(),
                    groups: Vec::new(),
                    subs: Vec::new(),
                },
            ));
        }
    }
    let prev_dns = previous.and_then(Router::dns);
    let (route, dns_cfg) = prepare_route(cfg)?;
    let cfg_dns = dns_cfg.as_ref();

    // Выходы `direct` и `dns` получают DNS-модуль позже: он сам ходит
    // к серверам через выходы.
    let resolver_slot = outbound::ResolverSlot::default();
    let dns_slot: DnsSlot = Arc::new(std::sync::OnceLock::new());
    // Группа GLOBAL — как у Clash: выход режима global (выбирается через
    // API); создаётся, если в настройках нет своего выхода с таким tag.
    let global_cfg = config::OutboundConfig::global_selector();
    let mut outbounds: Vec<Arc<dyn Outbound>> = Vec::new();
    let mut groups: Vec<(&config::OutboundConfig, Arc<Group>)> = Vec::new();
    let detour_slots: std::collections::HashMap<String, outbound::OutboundSlot> = cfg
        .outbounds
        .iter()
        .filter(|o| o.detour().is_some())
        .map(|o| (o.tag.clone(), Arc::new(std::sync::OnceLock::new())))
        .collect();
    for o in &cfg.outbounds {
        let built: Arc<dyn Outbound> = match o.kind() {
            OutboundKind::Vless
            | OutboundKind::Trojan
            | OutboundKind::Hysteria2
            | OutboundKind::Masque
            | OutboundKind::Anytls
            | OutboundKind::Tuic
            | OutboundKind::Vmess
            | OutboundKind::Shadowsocks
            | OutboundKind::Socks5
            | OutboundKind::HttpConnect => outbound_factory::build_proxy(o, &detour_slots)?,
            OutboundKind::Direct => Arc::new(build_direct(
                o,
                cfg.dns.is_some().then(|| resolver_slot.clone()),
            )?),
            OutboundKind::Block => Arc::new(BlockOutbound::new(o.tag.clone())),
            OutboundKind::Dns => {
                if cfg.dns.is_none() {
                    return Err(Error::Config(if o.tag.starts_with("__") {
                        "правило hijack-dns требует раздела dns".to_string()
                    } else {
                        format!("выход {} (dns) требует раздела dns", o.tag)
                    }));
                }
                Arc::new(DnsOutbound::new(o.tag.clone(), dns_slot.clone()))
            }
            OutboundKind::Selector | OutboundKind::Urltest | OutboundKind::Fallback => {
                let g = Group::new(
                    o.tag.clone(),
                    group_settings(o)?,
                    o.group_default().map(str::to_owned),
                    tracker.clone(),
                );
                groups.push((o, g.clone()));
                g
            }
        };
        outbounds.push(built);
    }
    // Участники групп — когда все выходы собраны.
    let find_out = |t: &str| outbounds.iter().find(|o| o.tag() == t).cloned();
    for (o, g) in &groups {
        let mut members = Vec::new();
        let Some((outbound_members, subscription_members)) = o.group_members() else {
            unreachable!("groups contain typed group settings")
        };
        for t in outbound_members {
            let m = find_out(t)
                .ok_or_else(|| Error::Config(format!("группа {}: нет выхода «{t}»", o.tag)))?;
            members.push(m);
        }
        for s in subscription_members {
            if !cfg.subscriptions.iter().any(|c| &c.tag == s) {
                return Err(Error::Config(format!(
                    "группа {}: нет подписки «{s}» (раздел subscriptions)",
                    o.tag
                )));
            }
        }
        if let Some(d) = o.group_default() {
            let from_sub = subscription_members
                .iter()
                .any(|s| d.starts_with(&format!("{s}/")));
            if !outbound_members.iter().any(|member| member == d) && !from_sub {
                return Err(Error::Config(format!(
                    "группа {}: default = «{d}» — не участник группы",
                    o.tag
                )));
            }
        }
        g.set_fixed(members);
    }
    for o in &cfg.outbounds {
        let Some(detour_tag) = o.detour() else {
            continue;
        };
        let target = find_out(detour_tag).ok_or_else(|| {
            Error::Config(format!(
                "выход {}: detour указывает на отсутствующий outbound «{detour_tag}»",
                o.tag
            ))
        })?;
        let slot = detour_slots.get(&o.tag).ok_or_else(|| {
            Error::Config(format!("выход {}: внутренний слот detour не найден", o.tag))
        })?;
        slot.set(target)
            .map_err(|_| Error::Config(format!("выход {}: detour уже инициализирован", o.tag)))?;
    }
    // Подписки.
    let mut subs = Vec::new();
    for (n, sc) in cfg.subscriptions.iter().enumerate() {
        let t = &sc.tag;
        if !valid_sub_tag(t) {
            return Err(Error::Config(format!(
                "подписка «{t}»: tag — латиница, цифры, «-», «_», «.»"
            )));
        }
        if cfg.subscriptions[..n].iter().any(|c| &c.tag == t)
            || cfg.outbounds.iter().any(|o| &o.tag == t)
        {
            return Err(Error::Config(format!("подписка «{t}»: такой tag уже есть")));
        }
        let url = secret(&sc.url, &sc.url_file, &format!("подписка {t}"))?
            .ok_or_else(|| Error::Config(format!("подписка {t}: нужен url или url_file")))?;
        let members: Vec<std::sync::Weak<Group>> = groups
            .iter()
            .filter(|(o, _)| {
                o.group_members()
                    .is_some_and(|(_, subscriptions)| subscriptions.iter().any(|item| item == t))
            })
            .map(|(_, g)| Arc::downgrade(g))
            .collect();
        if members.is_empty() {
            return Err(Error::Config(format!(
                "подписка {t} не входит ни в одну группу: добавьте \"subscriptions\": [\"{t}\"] \
                 в selector, urltest или fallback"
            )));
        }
        let detour = match &sc.detour {
            Some(d) => Some(find_out(d).ok_or_else(|| {
                Error::Config(format!("подписка {t}: нет выхода «{d}» (detour)"))
            })?),
            None => None,
        };
        let factory: Arc<subscription::ServerFactory> = Arc::new(server_from_link);
        let direct: Arc<dyn Outbound> =
            Arc::new(DirectOutbound::new(http_client::INTERNAL.to_string()));
        let sub = Arc::new(Subscription::new(
            sc.clone(),
            url,
            members,
            detour,
            direct,
            factory,
            tracker.events.clone(),
        )?);
        let loaded = sub.load_cache().is_some();
        subs.push((sub, loaded));
    }
    let mut global_members: Vec<Arc<dyn Outbound>> = Vec::new();
    if !outbounds.iter().any(|o| o.tag() == GLOBAL) {
        global_members = outbounds
            .iter()
            .filter(|o| !o.tag().starts_with("__") && !o.is_dns())
            .cloned()
            .collect();
    }
    if !global_members.is_empty() {
        let members = global_members;
        let default = route
            .final_
            .clone()
            .filter(|t| members.iter().any(|m| m.tag() == t));
        let g = Group::new(
            GLOBAL.to_string(),
            group_settings(&global_cfg)?,
            default,
            tracker.clone(),
        );
        g.set_fixed(members);
        outbounds.push(g.clone());
        groups.push((&global_cfg, g));
    }

    let groups: Vec<Arc<Group>> = groups.into_iter().map(|(_, g)| g).collect();

    let geo = load_geo(&route, cfg_dns)?;
    let dns = match cfg_dns {
        Some(dc) => {
            let default_detour = route
                .final_
                .clone()
                .or_else(|| cfg.outbounds.first().map(|o| o.tag.clone()))
                .unwrap_or_default();
            let find = |t: &str| outbounds.iter().find(|o| o.tag() == t).cloned();
            let d = Arc::new(Dns::build(
                dc,
                &find,
                &default_detour,
                &geo,
                prev_dns.map(|d| &**d),
            )?);
            let _ = resolver_slot.set(Arc::downgrade(&d));
            let _ = dns_slot.set(d.clone());
            Some(d)
        }
        None => None,
    };
    if route.domain_strategy == config::DomainStrategy::IpIfNonMatch && dns.is_none() {
        return Err(Error::Config(
            "route.domain_strategy ip_if_non_match требует раздела dns: \
             иначе имена сайтов уходили бы системному DNS мимо туннеля"
                .into(),
        ));
    }
    let global = outbounds.iter().find(|o| o.tag() == GLOBAL).cloned();
    let direct = cfg
        .outbounds
        .iter()
        .find(|o| o.kind() == OutboundKind::Direct)
        .and_then(|o| outbounds.iter().find(|x| x.tag() == o.tag))
        .cloned()
        .unwrap_or_else(|| Arc::new(DirectOutbound::new("direct".to_string())));
    let controller_outbounds = outbounds.clone();
    let mut router = Router::new(outbounds, &route, tags, &geo)?;
    router.set_modes(global, direct);
    if let Some(d) = &dns {
        router.set_dns(d.clone());
    }
    router.set_tracker(tracker);
    let mut pinned_hosts: Vec<(String, u16)> = router_pinned_servers(&router, &cfg.outbounds)
        .into_iter()
        .flatten()
        .collect();
    if let Some(d) = &dns {
        pinned_hosts.extend(d.server_hosts());
    }
    Ok((
        router,
        Core {
            dns,
            outbounds: controller_outbounds,
            pinned_hosts,
            groups,
            subs,
        },
    ))
}
