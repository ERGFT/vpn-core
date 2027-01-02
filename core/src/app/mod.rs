// SPDX-License-Identifier: GPL-3.0-or-later
//! Приложение-клиент: входы → маршрутизатор → выходы (как у Xray и
//! sing-box). Собирается из файла настроек ([`config::Config`]) или из
//! ключей командной строки.
//!
//! - `proxy_in`, `http_in` — входы SOCKS5, HTTP и mixed (оба на одном
//!   порту); `sniff` — домен по первым байтам (TLS SNI, HTTP Host);
//! - `router`, `rules`, `geo` — выбор выхода по правилам (домены, адреса,
//!   базы geosite/geoip, порт, сеть, вход);
//! - `outbound` — общие выходы `direct`, `block` и `socks`;
//! - `vless_out` — выход `vless` (сервер);
//! - `access` — кто может пользоваться входом (адреса, подбор пароля);
//! - `dns`, `dns_in` — свой DNS (DoH/DoT/UDP/TCP, кеш, fake-IP) и вход
//!   DNS-сервера;
//! - `tun` — вход TUN: системные маршруты могут направлять трафик в интерфейс,
//!   а ядро обрабатывает TCP/UDP и отбрасывает неподдерживаемые IP-пакеты;
//! - `group` — группы серверов (selector, urltest, fallback);
//! - `subscription` — серверы с панели по подписке;
//! - `http_client` — HTTP-запросы через выход (проверки, подписки).

pub mod access;
#[cfg(feature = "anytls")]
pub mod anytls_out;
pub mod api;
mod clash;
mod composition;
pub mod config;
#[cfg(feature = "multi-tunnel")]
mod dispatcher;
pub mod dns;
pub mod dns_in;
pub mod events;
pub mod geo;
pub mod group;
pub mod http_client;
pub mod http_connect_out;
pub mod http_in;
#[cfg(feature = "hysteria2")]
pub mod hysteria2_out;
#[cfg(feature = "masque")]
pub mod masque_out;
mod matchers;
pub mod outbound;
mod outbound_factory;
pub mod proxy_in;
pub mod router;
pub mod rules;
pub mod ruleset;
#[cfg(feature = "shadowsocks")]
pub mod shadowsocks_out;
pub mod sniff;
pub mod sniff_quic;
pub mod socks_out;
pub mod stats;
pub mod subscription;
pub mod trojan_out;
#[cfg(feature = "tuic")]
pub mod tuic_out;
pub mod tun;
pub mod vless_out;
#[cfg(feature = "vmess")]
pub mod vmess_out;

// A protocol-shaped fixture for exercising the outbound extension boundary.
// This module is absent from non-test builds.
#[cfg(test)]
mod protocol_architecture_test;

use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::FutureExt;

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::error::{Error, Result};
use crate::socks5::Credentials;
use crate::vless::{Security, VlessConfig};
use composition::build_core;
use config::{Config, InboundKind, OutboundKind};
use dns::Dns;
use dns_in::DnsInbound;
use group::{Group, GroupSettings, Strategy};
use outbound::{DirectOutbound, Outbound};
use proxy_in::ProxyInbound;
use reality_net::Address;
use router::RouterHandle;
use stats::Tracker;
use subscription::Subscription;
use vless_out::VlessOutbound;

/// Отменяет уже запущенные задачи, если `App::start` вернул ошибку:
/// `AbortHandle` при `Drop` задачу не останавливает, и без этого
/// недособранное ядро (FFI, повторный запуск) оставляло бы слушателей и
/// TUN-стек работать.
struct AbortOnDrop(Vec<AbortHandle>);

impl AbortOnDrop {
    fn watch(&mut self, h: &AbortHandle) {
        self.0.push(h.clone());
    }

    fn stop(&mut self) {
        for handle in self.0.drain(..) {
            handle.abort();
        }
    }

    fn disarm(&mut self) {
        self.0.clear();
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Служебная группа режима global (как в Clash API).
pub const GLOBAL: &str = "GLOBAL";

/// Минимальная длина пароля входа, если он открыт в сеть.
pub const MIN_LAN_PASSWORD: usize = 12;

pub use reality_net::Network;

/// Что известно о соединении, когда выбирается выход.
#[derive(Debug, Clone)]
pub struct Metadata {
    /// tag входа.
    pub inbound: Arc<str>,
    /// Кто подключился (приложение).
    pub source: SocketAddr,
    /// UID из доверенного callback приложения; SOCKS/HTTP-входы его не задают.
    pub user_id: Option<u32>,
    pub network: Network,
    pub target: Address,
    pub port: u16,
    /// Домен, распознанный по первым байтам (SNI, Host), — для правил,
    /// когда приложение прислало IP.
    pub sniffed: Option<String>,
    /// Вид входа (`mixed`, `tun`, …) — для API.
    pub inbound_type: &'static str,
    /// Какое правило выбрало выход (описание; `None` — `route.final`).
    /// Заполняет маршрутизатор.
    pub rule: Option<Arc<str>>,
}

enum InboundSvc {
    Proxy(Arc<ProxyInbound>),
    Dns(Arc<DnsInbound>),
    Tun(Arc<tun::TunInbound>),
}

struct BuiltInbound {
    /// У TUN адреса нет.
    listen: Option<SocketAddr>,
    tag: Arc<str>,
    kind: InboundKind,
    svc: InboundSvc,
    /// Настройки входа строкой: при перечитывании настроек вход
    /// перезапускается, только если они изменились.
    key: String,
}

/// Всё, что пересобирается при перечитывании настроек (кроме самого
/// маршрутизатора — он отдаётся отдельно).
struct Core {
    dns: Option<Arc<Dns>>,
    /// All configured outbound roots, used for lifecycle notifications.
    outbounds: Vec<Arc<dyn Outbound>>,
    /// Имена серверов (VLESS, DNS), которые надо разрешить до включения
    /// маршрутов TUN.
    pinned_hosts: Vec<(String, u16)>,
    groups: Vec<Arc<Group>>,
    /// Подписки и есть ли уже список серверов.
    subs: Vec<(Arc<Subscription>, bool)>,
}

/// Собранное приложение, готовое к запуску.
pub struct App {
    require_hybrid_tls: bool,
    inbounds: Vec<BuiltInbound>,
    core: Core,
    routers: Arc<RouterHandle>,
    tracker: Arc<Tracker>,
    /// Настройки API и токен.
    api: Option<(api::ApiConfig, String)>,
}

/// Запущенный вход.
struct Live {
    key: String,
    tag: Arc<str>,
    kind: InboundKind,
    addr: Option<SocketAddr>,
    sockets: Option<ListenerSockets>,
    tasks: AbortOnDrop,
}

struct State {
    dns: Option<Arc<Dns>>,
    /// Проверки групп и обновление подписок.
    core_tasks: AbortOnDrop,
    inbounds: Vec<Live>,
}

/// Управление запущенным приложением: перечитать настройки, группы,
/// подписки (им пользуется API).
pub struct Controller {
    require_hybrid_tls: bool,
    routers: Arc<RouterHandle>,
    tracker: Arc<Tracker>,
    // The API listener is created once and survives configuration reloads.
    startup_api: Option<api::ApiConfig>,
    state: std::sync::Mutex<State>,
    outbounds: std::sync::RwLock<Vec<Arc<dyn Outbound>>>,
    groups: std::sync::RwLock<Vec<Arc<Group>>>,
    subs: std::sync::RwLock<Vec<Arc<Subscription>>>,
    config_path: std::sync::RwLock<Option<std::path::PathBuf>>,
    /// Перечитывания — по одному.
    reload_lock: tokio::sync::Mutex<()>,
    stopped: std::sync::Mutex<bool>,
    errors: mpsc::UnboundedSender<Error>,
}

/// Запущенное приложение: фактические адреса входов и задачи.
pub struct Running {
    pub listen_addrs: Vec<SocketAddr>,
    /// Входы: tag, вид и фактический адрес.
    pub inbounds: Vec<(Arc<str>, InboundKind, SocketAddr)>,
    /// Адрес API (если включено).
    pub api_addr: Option<SocketAddr>,
    ctl: Arc<Controller>,
    errors: mpsc::UnboundedReceiver<Error>,
    terminal_error: Option<Error>,
    api_task: Option<AbortHandle>,
    _sessions: tokio_util::sync::DropGuard,
    /// Маршруты TUN: держатся ради `Drop` — снимаются при уничтожении.
    #[allow(dead_code)]
    routes: Vec<tun::route::RouteGuard>,
    /// Задан резолвер для режима TUN — снять при остановке.
    _tun_resolver: TunResolverGuard,
}

impl Running {
    /// Неблокирующий опрос терминальной ошибки. Полученная ошибка хранится
    /// до уничтожения запущенного приложения и доступна повторно.
    pub fn terminal_error(&mut self) -> Option<&Error> {
        if self.terminal_error.is_none() {
            self.terminal_error = match self.errors.try_recv() {
                Ok(error) => Some(error),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    Some(Error::Protocol("канал ошибок ядра закрыт".into()))
                }
                Err(mpsc::error::TryRecvError::Empty) => None,
            };
        }
        self.terminal_error.as_ref()
    }

    /// Неблокирующая проверка терминальной ошибки; false остаётся до перезапуска.
    pub fn is_alive(&mut self) -> bool {
        self.terminal_error().is_none()
    }

    /// Ждать, пока какой-нибудь вход не завершится с ошибкой.
    pub async fn wait(mut self) -> Result<()> {
        if let Some(error) = self.terminal_error.take() {
            return Err(error);
        }
        match self.errors.recv().await {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// DNS-модуль (если настроен).
    pub fn dns(&self) -> Option<Arc<Dns>> {
        self.ctl.routers.get().dns().cloned()
    }

    /// Группа серверов по tag.
    pub fn group(&self, tag: &str) -> Option<Arc<Group>> {
        self.ctl.group(tag)
    }

    /// Учёт соединений и трафика.
    pub fn tracker(&self) -> &Arc<Tracker> {
        &self.ctl.tracker
    }

    pub fn controller(&self) -> Arc<Controller> {
        self.ctl.clone()
    }

    /// Revoke flows still using previously published tunnel snapshots.
    #[cfg(feature = "multi-tunnel")]
    pub fn close_retired_tunnels(&self) {
        if let Some(dispatch) = &self.ctl.routers.get().dispatcher {
            dispatch.close_retired();
        }
    }

    /// Apply a network-change signal explicitly supplied by the host.
    /// Returns the number of tracked streams whose cancellation was requested.
    pub fn network_changed(&self) -> usize {
        self.ctl.network_changed()
    }

    /// Откуда перечитывать настройки (`reload_from_file`, API, SIGHUP).
    pub fn set_config_path(&self, p: std::path::PathBuf) {
        *self
            .ctl
            .config_path
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(p);
    }

    /// Применить новые настройки без разрыва открытых соединений.
    /// Возвращает замечания (что вступит в силу только после перезапуска).
    pub async fn reload(&self, cfg: Config) -> Result<Vec<String>> {
        self.ctl.reload(cfg).await
    }

    /// Текущие адреса входов (после перечитывания могли измениться).
    pub fn inbound_addrs(&self) -> Vec<(Arc<str>, InboundKind, Option<SocketAddr>)> {
        self.ctl
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .inbounds
            .iter()
            .map(|l| (l.tag.clone(), l.kind, l.addr))
            .collect()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // Сначала отменить активные соединения и остановить входы, потом
        // снять маршруты (поле routes уничтожится после этого метода).
        *self
            .ctl
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.ctl.tracker.close_all();
        if let Some(a) = &self.api_task {
            a.abort();
        }
        let mut st = self
            .ctl
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for l in &mut st.inbounds {
            l.sockets.take();
            l.tasks.stop();
        }
        st.core_tasks.stop();
        // Таблица fake-IP переживает перезапуск.
        if let Some(d) = &st.dns {
            d.save();
        }
    }
}

#[derive(Default)]
struct TunResolverGuard(bool);
impl Drop for TunResolverGuard {
    fn drop(&mut self) {
        if self.0 {
            crate::transport::tcp_tls::set_tun_resolver(None);
        }
    }
}

/// Запустить задачу; её ошибка — в канал ошибок приложения.
fn spawn_task<F>(errors: &mpsc::UnboundedSender<Error>, f: F) -> AbortHandle
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let tx = errors.clone();
    tokio::spawn(async move {
        let result = std::panic::AssertUnwindSafe(f).catch_unwind().await;
        let result = result.unwrap_or_else(|_| Err(Error::Protocol("core task panicked".into())));
        if let Err(e) = result {
            let _ = tx.send(e);
        }
    })
    .abort_handle()
}

fn secret(
    inline: &Option<String>,
    file: &Option<std::path::PathBuf>,
    what: &str,
) -> Result<Option<String>> {
    match (inline, file) {
        (Some(_), Some(_)) => Err(Error::Config(format!(
            "{what}: задано и значение, и файл — оставьте одно"
        ))),
        (Some(s), None) => Ok(Some(s.trim().to_string())),
        (None, Some(p)) => Ok(Some(config::read_secret_file(p)?)),
        (None, None) => Ok(None),
    }
}

/// Выход Trojan из ссылки (из настроек или из подписки).
fn trojan_from_link(
    tag: &str,
    link: &str,
    allow_insecure: bool,
    ca_roots: Option<Arc<rustls::RootCertStore>>,
    quiet: bool,
    fragment: Option<Arc<crate::transport::fragment::Fragment>>,
) -> Result<trojan_out::TrojanOutbound> {
    let mut t = crate::trojan::TrojanConfig::parse(link)?;
    t.transport.validate()?;
    if t.transport.security == Security::Reality {
        t.transport.reality_params()?;
    }
    if t.transport.security == Security::None && !allow_insecure {
        return Err(Error::Config(format!(
            "выход {tag}: trojan с security=none — пароль и весь трафик идут открытым \
             текстом; если это осознанно, разрешите явно (\"allow_insecure\": true у выхода)"
        )));
    }
    if let (Some(w), false) = (
        crate::fingerprint::Browser::from_fp(t.transport.fingerprint.as_deref()).1,
        quiet,
    ) {
        tracing::warn!(outbound = %tag, "{w}");
    }
    t.transport.ca_roots = ca_roots;
    t.transport.fragment = fragment;
    if quiet {
        tracing::debug!(outbound = %tag, host = %t.transport.host, "сервер подписки (trojan)");
    } else {
        tracing::info!(
            outbound = %tag,
            host = %t.transport.host,
            port = t.transport.port,
            security = ?t.transport.security,
            network = ?t.transport.network,
            "сервер trojan загружен"
        );
    }
    Ok(trojan_out::TrojanOutbound::new(tag, t))
}

/// Выход VLESS из ссылки (из настроек или из подписки). `quiet` — не
/// писать в журнал о каждом сервере (подписка).
fn vless_from_link(
    tag: &str,
    link: &str,
    xudp: bool,
    allow_insecure: bool,
    ca_roots: Option<Arc<rustls::RootCertStore>>,
    quiet: bool,
    fragment: Option<Arc<crate::transport::fragment::Fragment>>,
) -> Result<VlessOutbound> {
    let mut cfg = VlessConfig::parse(link)?;
    // Сразу при старте, а не на каждом соединении: неподходящая ссылка
    // не должна выглядеть как «прокси работает, но сайты не открываются».
    cfg.validate()?;
    if cfg.security == Security::Reality {
        cfg.reality_params()?;
    }
    if cfg.security == Security::None {
        if !allow_insecure {
            return Err(Error::Config(format!(
                "выход {tag}: в ссылке security=none — соединение с сервером не шифруется. \
                 Любой в той же Wi-Fi сети (или по пути до сервера) увидит ваш UUID и весь \
                 трафик и сможет пользоваться вашим сервером. Если это осознанно, разрешите \
                 явно (--allow-insecure или allow_insecure = true)"
            )));
        }
        if !quiet {
            tracing::warn!(outbound = %tag, "security=none: соединение с сервером НЕ шифруется");
        }
    }
    if let (Some(w), false) = (
        crate::fingerprint::Browser::from_fp(cfg.fingerprint.as_deref()).1,
        quiet,
    ) {
        tracing::warn!(outbound = %tag, "{w}");
    }
    cfg.ca_roots = ca_roots;
    cfg.fragment = fragment;
    if quiet {
        tracing::debug!(outbound = %tag, host = %cfg.host, port = cfg.port, "сервер подписки");
    } else {
        tracing::info!(
            outbound = %tag,
            host = %cfg.host,
            port = cfg.port,
            sni = %cfg.effective_sni(),
            security = ?cfg.security,
            network = ?cfg.network,
            flow = ?cfg.flow,
            fp = cfg.browser.name(),
            "сервер загружен"
        );
    }
    Ok(VlessOutbound::new(tag.to_string(), cfg, xudp))
}

fn build_fragment(
    tag: &str,
    fragment: Option<&crate::transport::fragment::FragmentConfig>,
) -> Result<Option<Arc<crate::transport::fragment::Fragment>>> {
    fragment
        .map(|f| {
            f.build()
                .map(Arc::new)
                .map_err(|e| Error::Config(format!("выход {tag}: {e}")))
        })
        .transpose()
}

#[allow(
    clippy::expect_used,
    reason = "инвариант: вызывается только для выхода типа direct"
)]
fn build_direct(
    o: &config::OutboundConfig,
    dns: Option<outbound::ResolverSlot>,
) -> Result<DirectOutbound> {
    let cfg = o.direct().expect("direct settings match outbound kind");
    let mut d = match dns {
        Some(slot) => DirectOutbound::with_resolver(o.tag.clone(), slot),
        None => DirectOutbound::new(o.tag.clone()),
    };
    d = d.with_fragment(build_fragment(&o.tag, cfg.fragment.as_ref())?);
    let noises = cfg
        .noises
        .iter()
        .map(|n| n.build())
        .collect::<Result<Vec<_>>>()
        .map_err(|e| Error::Config(format!("выход {}: {e}", o.tag)))?;
    Ok(d.with_noises(noises))
}

/// Адрес проверки групп по умолчанию.
pub const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";

fn group_settings(o: &config::OutboundConfig) -> Result<GroupSettings> {
    let (strategy, url, interval, tolerance) = match &o.settings {
        config::OutboundSettings::Selector(_) => (Strategy::Selector, None, None, None),
        config::OutboundSettings::Urltest(g) => {
            (Strategy::UrlTest, g.url.as_deref(), g.interval, g.tolerance)
        }
        config::OutboundSettings::Fallback(g) => {
            (Strategy::Fallback, g.url.as_deref(), g.interval, None)
        }
        _ => unreachable!("только группы"),
    };
    let url = http_client::Url::parse(url.unwrap_or(DEFAULT_PROBE_URL))
        .map_err(|e| Error::Config(format!("выход {}: {e}", o.tag)))?;
    let interval = interval.unwrap_or(180);
    if interval < 10 {
        return Err(Error::Config(format!(
            "выход {}: interval меньше 10 секунд — слишком частые проверки заметны",
            o.tag
        )));
    }
    Ok(GroupSettings {
        strategy,
        url,
        interval: std::time::Duration::from_secs(interval),
        tolerance: std::time::Duration::from_millis(tolerance.unwrap_or(50)),
        timeout: std::time::Duration::from_secs(5),
    })
}

/// Группа не должна входить сама в себя (прямо или через другие группы).
fn check_group_cycles(outs: &[config::OutboundConfig]) -> Result<()> {
    use std::collections::HashMap;
    let groups: HashMap<&str, &config::OutboundConfig> = outs
        .iter()
        .filter(|o| o.kind().is_group())
        .map(|o| (o.tag.as_str(), o))
        .collect();
    // 0 — не посещена, 1 — в пути, 2 — проверена.
    fn visit<'a>(
        t: &'a str,
        groups: &HashMap<&'a str, &'a config::OutboundConfig>,
        state: &mut HashMap<&'a str, u8>,
        path: &mut Vec<&'a str>,
    ) -> Result<()> {
        match state.get(t) {
            Some(2) => return Ok(()),
            Some(1) => {
                path.push(t);
                return Err(Error::Config(format!(
                    "группы входят друг в друга по кругу: {}",
                    path.join(" → ")
                )));
            }
            _ => {}
        }
        state.insert(t, 1);
        path.push(t);
        let Some((members, _)) = groups[t].group_members() else {
            unreachable!("group kind has group settings")
        };
        for m in members {
            if groups.contains_key(m.as_str()) {
                visit(m, groups, state, path)?;
            }
        }
        path.pop();
        state.insert(t, 2);
        Ok(())
    }
    let mut state = HashMap::new();
    let mut tags: Vec<&str> = groups.keys().copied().collect();
    tags.sort();
    for t in tags {
        visit(t, &groups, &mut state, &mut Vec::new())?;
    }
    Ok(())
}

/// Validate proxy detours and reject static cycles before creating live outbound references.
fn check_outbound_detours(outs: &[config::OutboundConfig]) -> Result<()> {
    use std::collections::HashMap;

    let by_tag: HashMap<&str, &config::OutboundConfig> =
        outs.iter().map(|o| (o.tag.as_str(), o)).collect();
    for o in outs {
        let Some(detour) = o.detour() else {
            continue;
        };
        let target = by_tag.get(detour).ok_or_else(|| {
            Error::Config(format!(
                "выход {}: detour указывает на отсутствующий outbound «{detour}»",
                o.tag
            ))
        })?;
        if target.kind().is_group()
            || matches!(target.kind(), OutboundKind::Block | OutboundKind::Dns)
        {
            return Err(Error::Config(format!(
                "выход {}: detour должен указывать на TCP outbound, а не «{detour}»",
                o.tag
            )));
        }
    }

    fn visit<'a>(
        tag: &'a str,
        by_tag: &HashMap<&'a str, &'a config::OutboundConfig>,
        state: &mut HashMap<&'a str, u8>,
        path: &mut Vec<&'a str>,
    ) -> Result<()> {
        match state.get(tag) {
            Some(2) => return Ok(()),
            Some(1) => {
                path.push(tag);
                return Err(Error::Config(format!(
                    "циклическая цепочка outbound detour: {}",
                    path.join(" → ")
                )));
            }
            _ => {}
        }
        state.insert(tag, 1);
        path.push(tag);
        if let Some(next) = by_tag[tag].detour() {
            visit(next, by_tag, state, path)?;
        }
        path.pop();
        state.insert(tag, 2);
        Ok(())
    }

    let mut state = HashMap::new();
    let mut tags: Vec<&str> = outs
        .iter()
        .filter(|o| o.detour().is_some())
        .map(|o| o.tag.as_str())
        .collect();
    tags.sort_unstable();
    for tag in tags {
        visit(tag, &by_tag, &mut state, &mut Vec::new())?;
    }
    Ok(())
}

fn valid_sub_tag(t: &str) -> bool {
    !t.is_empty()
        && !t.starts_with('.')
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

fn inbound_tag(i: &config::InboundConfig, n: usize) -> String {
    i.tag.clone().unwrap_or_else(|| {
        let base = match i.kind {
            InboundKind::Socks => "socks",
            InboundKind::Http => "http",
            InboundKind::Mixed => "mixed",
            InboundKind::Dns => "dns",
            InboundKind::Tun => "tun",
        };
        if n == 0 {
            base.to_string()
        } else {
            format!("{base}-{n}")
        }
    })
}

fn build_dns_inbound(
    i: &config::InboundConfig,
    tag: &str,
    has_dns: bool,
    routers: &Arc<RouterHandle>,
) -> Result<Arc<DnsInbound>> {
    if !has_dns {
        return Err(Error::Config(format!(
            "вход {tag}: DNS-серверу нужен раздел dns"
        )));
    }
    if i.auth.is_some() || i.auth_file.is_some() || i.sniff || i.sniff_override_destination {
        return Err(Error::Config(format!(
            "вход {tag}: у DNS-входа не бывает пароля и sniffing"
        )));
    }
    let listen = i.listen_addr()?;
    if !proxy_in::is_loopback_listen(&listen) && i.allow_ip.is_empty() {
        return Err(Error::Config(format!(
            "вход {tag}: DNS-сервер, открытый в сеть ({listen}), без allow_ip — «открытый \
             резолвер»: им пользуются для DDoS-атак; перечислите свои устройства в allow_ip"
        )));
    }
    Ok(Arc::new(DnsInbound {
        tag: tag.into(),
        allow_ip: i.allow_ip.clone(),
        routers: routers.clone(),
        max_conns: i.max_conns.unwrap_or(512),
    }))
}

fn build_proxy_inbound(
    i: &config::InboundConfig,
    tag: &str,
    auth: Option<String>,
) -> Result<Arc<ProxyInbound>> {
    let auth = match auth {
        Some(a) => Some(Credentials::parse(&a).ok_or_else(|| {
            Error::Config(format!("вход {tag}: пароль ожидается в виде логин:пароль"))
        })?),
        None => None,
    };
    let listen = i.listen_addr()?;
    if !proxy_in::is_loopback_listen(&listen) {
        let Some(creds) = &auth else {
            return Err(Error::Config(format!(
                "вход {tag}: {listen} открывает прокси для всей сети без пароля; задайте логин:пароль"
            )));
        };
        if creds.password.len() < MIN_LAN_PASSWORD {
            return Err(Error::Config(format!(
                "вход {tag}: пароль короче {MIN_LAN_PASSWORD} символов, а прокси открыт в сеть — \
                 его подберут; задайте пароль длиннее"
            )));
        }
        tracing::warn!(
            "прокси открыт в сеть: SOCKS5 и HTTP-прокси не шифруют ни пароль, ни адреса сайтов, ни данные \
             между устройством и этим компьютером — в общей Wi-Fi их видят соседи. Пускайте \
             только свои устройства (allow_ip), в чужих сетях не открывайте"
        );
        if i.allow_ip.is_empty() {
            tracing::warn!("allow_ip не задан: пароль могут пробовать с любого адреса в сети");
        }
    }
    if i.sniff_override_destination && !i.sniff {
        return Err(Error::Config(format!(
            "вход {tag}: sniff_override_destination работает только вместе с sniff (правило {{\"action\": \"sniff\"}})"
        )));
    }
    Ok(Arc::new(ProxyInbound {
        tag: tag.into(),
        kind: i.kind,
        auth,
        allow_ip: i.allow_ip.clone(),
        max_conns: i.max_conns.unwrap_or(512),
        sniff: i.sniff,
        sniff_override: i.sniff_override_destination,
    }))
}

fn core_manages_tun_routes(auto_route: bool, external_fd: bool) -> bool {
    auto_route && !external_fd
}

fn core_uses_tun_resolver(auto_route: bool, external_fd: bool, dns_present: bool) -> bool {
    // Внешний TUN не должен возвращаться к системному DNS даже без раздела dns.
    external_fd || (auto_route && dns_present)
}

#[cfg(test)]
mod external_tun_route_tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    #[test]
    fn system_tun_descriptor_keeps_routes_under_system_control() {
        assert!(!super::core_manages_tun_routes(true, true));
        assert!(super::core_manages_tun_routes(true, false));
        assert!(!super::core_manages_tun_routes(false, false));
    }

    /// Ключ входа должен меняться вместе с паролем: иначе reload не
    /// перезапустит вход и старый пароль продолжит работать.
    #[test]
    fn auth_fingerprint_changes_with_password() {
        assert_ne!(
            super::auth_fingerprint(Some("user:old-password")),
            super::auth_fingerprint(Some("user:new-password"))
        );
        assert_eq!(super::auth_fingerprint(None), "none");
    }

    #[test]
    fn external_tun_never_enables_system_dns_fallback() {
        for auto_route in [false, true] {
            for dns_present in [false, true] {
                assert!(super::core_uses_tun_resolver(auto_route, true, dns_present));
                assert_eq!(
                    super::core_uses_tun_resolver(auto_route, false, dns_present),
                    auto_route && dns_present
                );
            }
        }
    }

    #[tokio::test]
    async fn network_change_cancels_tracked_connections_without_stopping_inbounds() {
        let cfg = super::Config::parse(
            r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":0}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let mut running = super::App::build(&cfg).unwrap().start().await.unwrap();
        let metadata = super::Metadata {
            inbound: Arc::from("test"),
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 12345)),
            user_id: None,
            network: super::Network::Tcp,
            target: crate::vless::Address::Ipv4(Ipv4Addr::new(203, 0, 113, 1)),
            port: 443,
            sniffed: None,
            inbound_type: "mixed",
            rule: None,
        };
        let guard = running.tracker().open(&metadata, "direct", None);
        let cancelled = guard.info.cancelled();

        assert_eq!(running.network_changed(), 1);
        tokio::time::timeout(std::time::Duration::from_secs(1), cancelled)
            .await
            .expect("tracked stream cancellation was not signalled");
        assert_eq!(running.inbound_addrs().len(), 1);
        assert!(running.is_alive());
    }

    #[test]
    fn external_tun_rejects_system_dns_without_managing_routes() {
        let mut cfg = super::Config::parse(
            r#"{"inbounds":[{"type":"tun","tag":"tun"}],
                "outbounds":[{"type":"direct","tag":"direct"}],
                "dns":{"servers":[{"type":"local","tag":"local"}]}}"#,
        )
        .unwrap();
        cfg.inbounds[0].tun_fd = Some(123);
        assert!(!cfg.inbounds[0].wants_auto_route());
        assert!(super::App::build(&cfg).is_err());
    }

    #[tokio::test]
    async fn health_failure_is_sticky() {
        let cfg = super::Config::parse(
            r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":0}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let mut running = super::App::build(&cfg).unwrap().start().await.unwrap();
        assert!(running.is_alive());
        running
            .ctl
            .errors
            .send(super::Error::Protocol("test failure".into()))
            .unwrap();
        assert!(!running.is_alive());
        assert_eq!(
            running.terminal_error().unwrap().to_string(),
            "test failure"
        );
        assert!(!running.is_alive());
        assert_eq!(
            running.terminal_error().unwrap().to_string(),
            "test failure"
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), running.wait())
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().to_string(), "test failure");
    }

    #[tokio::test]
    async fn task_errors_and_panics_reach_health_channel() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        super::spawn_task(&tx, async {
            Err(super::Error::Protocol("test failure".into()))
        });
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(error.to_string(), "test failure");
        super::spawn_task(&tx, async { panic!("test panic") });
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(error.to_string(), "core task panicked");
    }
}

#[cfg(test)]
mod outbound_detour_tests {
    use super::*;

    #[test]
    #[cfg(feature = "hysteria2")]
    fn subscription_factory_builds_hysteria2_outbound() {
        let outbound = server_from_link(
            "sub/node",
            "hy2://secret@example.com:443#node",
            subscription::ServerOpts {
                xudp: true,
                allow_insecure: false,
                mux: None,
                fragment: None,
            },
        )
        .unwrap();
        assert_eq!(outbound.tag(), "sub/node");
        assert_eq!(outbound.clash_type(), "Hysteria2");
        assert_eq!(outbound.server(), Some(("example.com".into(), 443)));
    }

    #[test]
    fn detour_chains_may_mix_http_and_socks_with_a_vless_first_hop() {
        let config = Config::parse(
            r#"{"outbounds":[
                {"type":"vless","tag":"entry","link":"vless://00000000-0000-0000-0000-000000000001@entry.example:443?security=none&encryption=none","allow_insecure":true},
                {"type":"socks","tag":"middle","server":"middle.example","server_port":1080,"network":"tcp","detour":"entry"},
                {"type":"http","tag":"exit","server":"exit.example","server_port":8080,"detour":"middle"}
            ]}"#,
        )
        .unwrap();
        check_outbound_detours(&config.outbounds).unwrap();
    }

    #[test]
    fn detour_cycles_missing_tags_and_groups_are_rejected() {
        let cycle = Config::parse(
            r#"{"outbounds":[
                {"type":"socks","tag":"a","server":"a.example","server_port":1080,"network":"tcp","detour":"b"},
                {"type":"http","tag":"b","server":"b.example","server_port":8080,"detour":"a"}
            ]}"#,
        )
        .unwrap();
        assert!(check_outbound_detours(&cycle.outbounds)
            .unwrap_err()
            .to_string()
            .contains("циклическая цепочка"));

        let missing = Config::parse(
            r#"{"outbounds":[{"type":"http","tag":"proxy","server":"proxy.example","server_port":8080,"detour":"missing"}]}"#,
        )
        .unwrap();
        assert!(check_outbound_detours(&missing.outbounds)
            .unwrap_err()
            .to_string()
            .contains("отсутствующий outbound"));

        let group = Config::parse(
            r#"{"outbounds":[
                {"type":"selector","tag":"group","outbounds":["base"]},
                {"type":"direct","tag":"base"},
                {"type":"socks","tag":"proxy","server":"proxy.example","server_port":1080,"network":"tcp","detour":"group"}
            ]}"#,
        )
        .unwrap();
        assert!(check_outbound_detours(&group.outbounds)
            .unwrap_err()
            .to_string()
            .contains("должен указывать на TCP outbound"));
    }
}

fn build_tun_inbound(
    i: &config::InboundConfig,
    tag: &str,
    dns: Option<&Arc<Dns>>,
) -> Result<Arc<tun::TunInbound>> {
    let settings = tun::settings(i)?;
    if settings.dns_hijack && dns.is_none() {
        return Err(Error::Config(format!(
            "вход {tag}: TUN перехватывает DNS (правило hijack-dns), а раздела dns нет; \
             добавьте раздел dns или уберите правило"
        )));
    }
    if (settings.auto_route || settings.fd.is_some()) && dns.is_some_and(|d| d.has_local()) {
        return Err(Error::Config(format!(
            "вход {tag}: DNS-сервер address = \"local\" (системный) вместе с TUN — петля: \
             системный DNS сам идёт через TUN; укажите сервер адресом"
        )));
    }
    Ok(Arc::new(tun::TunInbound {
        tag: tag.into(),
        settings,
    }))
}

/// Проверить входы и вернуть их tag.
fn inbound_tags(cfg: &Config) -> Result<Vec<String>> {
    if cfg.inbounds.is_empty() {
        return Err(Error::Config("не задан ни один вход (inbounds)".into()));
    }
    for i in &cfg.inbounds {
        i.check_fields()?;
    }
    if cfg
        .inbounds
        .iter()
        .filter(|i| i.kind == InboundKind::Tun)
        .count()
        > 1
    {
        return Err(Error::Config("вход tun может быть только один".into()));
    }
    let mut tags: Vec<String> = Vec::new();
    for (n, i) in cfg.inbounds.iter().enumerate() {
        let t = inbound_tag(i, n);
        if tags.contains(&t) {
            return Err(Error::Config(format!(
                "два входа с одинаковым tag = \"{t}\""
            )));
        }
        tags.push(t);
    }
    Ok(tags)
}

/// Сервер подписки из ссылки.
fn server_from_link(
    tag: &str,
    link: &str,
    o: subscription::ServerOpts,
) -> Result<Arc<dyn Outbound>> {
    #[cfg(feature = "masque")]
    if link.starts_with("masque://") {
        if o.allow_insecure || o.mux.is_some() || o.fragment.is_some() {
            return Err(Error::Config(
                "MASQUE: allow_insecure, mux and fragment are unsupported".into(),
            ));
        }
        let outbound = masque_out::MasqueOutbound::from_link(tag, link)?;
        return Ok(Arc::new(outbound));
    }
    #[cfg(feature = "anytls")]
    if link.starts_with("anytls://") {
        if o.allow_insecure || o.mux.is_some() || o.fragment.is_some() {
            return Err(Error::Config(
                "AnyTLS: allow_insecure, mux and fragment are unsupported".into(),
            ));
        }
        let outbound = anytls_out::AnytlsOutbound::from_link(tag, link)?;
        return Ok(Arc::new(outbound));
    }
    #[cfg(feature = "tuic")]
    if link.starts_with("tuic://") {
        if o.allow_insecure || o.mux.is_some() || o.fragment.is_some() {
            return Err(Error::Config(
                "TUIC v5: allow_insecure, mux and fragment are unsupported".into(),
            ));
        }
        let outbound = tuic_out::TuicOutbound::from_link(tag, link)?;
        return Ok(Arc::new(outbound));
    }
    #[cfg(feature = "vmess")]
    if link.starts_with("vmess://") {
        if o.allow_insecure || o.mux.is_some() || o.fragment.is_some() {
            return Err(Error::Config(
                "VMess: allow_insecure, mux and fragment are unsupported".into(),
            ));
        }
        let outbound = vmess_out::VmessOutbound::from_link(tag, link)?;
        return Ok(Arc::new(outbound));
    }
    let scheme = link.split_once("://").map(|(scheme, _)| scheme);
    if scheme
        .is_some_and(|scheme| matches!(scheme.to_ascii_lowercase().as_str(), "hysteria2" | "hy2"))
    {
        #[cfg(not(feature = "hysteria2"))]
        return Err(Error::Config(
            "protocol disabled at build time: hysteria2".into(),
        ));
        #[cfg(feature = "hysteria2")]
        {
            if o.allow_insecure || o.mux.is_some() || o.fragment.is_some() {
                return Err(Error::Config(format!(
                "подписка {tag}: allow_insecure, mux и fragment не поддерживаются для Hysteria 2"
            )));
            }
            let config = crate::hysteria2::Hysteria2Config::parse(link)?;
            crate::hysteria2_transport::validate_supported_options(&config)?;
            return Ok(Arc::new(hysteria2_out::Hysteria2Outbound::new(tag, config)));
        }
    }
    if link.starts_with("trojan://") {
        return Ok(Arc::new(trojan_from_link(
            tag,
            link,
            o.allow_insecure,
            None,
            true,
            o.fragment.clone(),
        )?));
    }
    if link.starts_with("ss://") {
        #[cfg(not(feature = "shadowsocks"))]
        return Err(Error::Config(
            "protocol disabled at build time: shadowsocks".into(),
        ));
        #[cfg(feature = "shadowsocks")]
        {
            if o.allow_insecure || o.mux.is_some() || o.fragment.is_some() {
                return Err(Error::Config(format!(
                    "подписка {tag}: allow_insecure, mux и fragment не применимы к Shadowsocks"
                )));
            }
            return Ok(Arc::new(shadowsocks_out::ShadowsocksOutbound::from_link(
                tag, link,
            )?));
        }
    }
    let mut v = vless_from_link(
        tag,
        link,
        o.xudp,
        o.allow_insecure,
        None,
        true,
        o.fragment.clone(),
    )?;
    if let Some(n) = o.mux {
        // С Vision mux не бывает — такие серверы без него.
        if !v.config().flow.is_vision() {
            v = v.with_mux(n)?;
        }
    }
    Ok(Arc::new(v) as Arc<dyn Outbound>)
}

fn build_inbounds(
    cfg: &Config,
    tags: &[String],
    dns: Option<&Arc<Dns>>,
    routers: &Arc<RouterHandle>,
) -> Result<Vec<BuiltInbound>> {
    let mut inbounds = Vec::new();
    for (i, tag) in cfg.inbounds.iter().zip(tags) {
        let (svc, auth_key) = match i.kind {
            InboundKind::Dns => (
                InboundSvc::Dns(build_dns_inbound(i, tag, dns.is_some(), routers)?),
                String::new(),
            ),
            InboundKind::Tun => (
                InboundSvc::Tun(build_tun_inbound(i, tag, dns)?),
                String::new(),
            ),
            _ => {
                // Пароль разрешаем здесь, чтобы попасть в ключ входа:
                // `Debug` скрывает `auth`, а содержимое `auth_file` не
                // видно вовсе, и без отпечатка смена пароля при reload не
                // перезапускала бы вход — старый пароль продолжал бы
                // работать.
                let auth = secret(&i.auth, &i.auth_file, &format!("вход {tag}"))?;
                let fp = auth_fingerprint(auth.as_deref());
                (InboundSvc::Proxy(build_proxy_inbound(i, tag, auth)?), fp)
            }
        };
        inbounds.push(BuiltInbound {
            listen: i.listen,
            tag: tag.as_str().into(),
            kind: i.kind,
            svc,
            key: format!("{tag}|{i:?}|{auth_key}"),
        });
    }
    Ok(inbounds)
}

/// Отпечаток разрешённых учётных данных входа (не сам пароль): по нему
/// `reload` понимает, что вход надо перезапустить.
fn auth_fingerprint(auth: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    match auth {
        Some(a) => {
            let mut h = Sha256::new();
            h.update(a.as_bytes());
            hex::encode(h.finalize())
        }
        None => "none".into(),
    }
}

#[derive(Clone)]
struct ListenerSockets {
    tcp: Arc<TcpListener>,
    udp: Option<Arc<UdpSocket>>,
}

struct PreparedListener {
    inbound: BuiltInbound,
    addr: SocketAddr,
    sockets: ListenerSockets,
}

async fn bind_listener(
    i: BuiltInbound,
    reuse: Option<ListenerSockets>,
) -> Result<PreparedListener> {
    let bind_err =
        |a: SocketAddr, e: std::io::Error| Error::Config(format!("не удалось слушать {a}: {e}"));
    let listen = i
        .listen
        .ok_or_else(|| Error::Config("missing listener address".into()))?;
    let mut reusable = reuse;
    // A TCP port assigned by the OS may already be reserved for UDP.
    // Only a fresh port-zero request permits choosing another port.
    let mut retries = if listen.port() == 0 && reusable.is_none() {
        31
    } else {
        0
    };
    let (tcp, udp, addr) = loop {
        let (tcp, existing_udp) = match reusable.take() {
            Some(s) => (s.tcp, s.udp),
            None => (
                Arc::new(
                    TcpListener::bind(listen)
                        .await
                        .map_err(|e| bind_err(listen, e))?,
                ),
                None,
            ),
        };
        let addr = tcp.local_addr()?;
        if i.kind != InboundKind::Dns {
            break (tcp, None, addr);
        }
        if let Some(socket) = existing_udp {
            break (tcp, Some(socket), addr);
        }
        match UdpSocket::bind(addr).await {
            Ok(socket) => break (tcp, Some(Arc::new(socket)), addr),
            Err(e)
                if retries > 0
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ) =>
            {
                retries -= 1;
            }
            Err(e) => return Err(bind_err(addr, e)),
        }
    };
    Ok(PreparedListener {
        inbound: i,
        addr,
        sockets: ListenerSockets { tcp, udp },
    })
}

fn start_listener(
    prepared: PreparedListener,
    routers: &Arc<RouterHandle>,
    errors: &mpsc::UnboundedSender<Error>,
) -> Live {
    let PreparedListener {
        inbound: i,
        addr,
        sockets,
    } = prepared;
    let mut tasks = Vec::new();
    match i.svc {
        InboundSvc::Proxy(p) => {
            tracing::info!(
                inbound = %p.tag,
                proto = p.proto_name(),
                addr = %addr,
                auth = p.auth.is_some(),
                sniff = p.sniff,
                "прокси слушает"
            );
            tasks.push(spawn_task(
                errors,
                p.serve_shared(sockets.tcp.clone(), routers.clone()),
            ));
        }
        InboundSvc::Dns(d) => {
            // UDP — на тот же порт, что и TCP (важно при порте 0).
            let Some(udp) = sockets.udp.clone() else {
                unreachable!("DNS sockets are prepared together")
            };
            tracing::info!(inbound = %d.tag, addr = %addr, "DNS слушает (UDP и TCP)");
            tasks.push(spawn_task(
                errors,
                d.clone().serve_shared_tcp(sockets.tcp.clone()),
            ));
            tasks.push(spawn_task(errors, d.serve_shared_udp(udp)));
        }
        InboundSvc::Tun(_) => unreachable!("TUN запускается отдельно"),
    }
    Live {
        key: i.key,
        tag: i.tag,
        kind: i.kind,
        addr: Some(addr),
        sockets: Some(sockets),
        tasks: AbortOnDrop(tasks),
    }
}

/// Проверки групп, обновление подписок, сохранение fake-IP.
fn spawn_core(
    dns: Option<&Arc<Dns>>,
    groups: &[Arc<Group>],
    subs: Vec<(Arc<Subscription>, bool)>,
    errors: &mpsc::UnboundedSender<Error>,
) -> AbortOnDrop {
    let mut v = Vec::new();
    if let Some(handle) = dns.and_then(Dns::persistence_task) {
        v.push(handle);
    }
    for g in groups {
        v.push(spawn_task(errors, Group::check_loop(Arc::downgrade(g))));
    }
    for (sub, loaded) in subs {
        v.push(spawn_task(errors, sub.run(loaded)));
    }
    AbortOnDrop(v)
}

impl App {
    /// Собрать приложение из настроек, проверив всё, что можно проверить
    /// до запуска.
    pub fn build(cfg: &Config) -> Result<Self> {
        let tags = inbound_tags(cfg)?;
        let tracker = Tracker::new();
        let (router, core) = build_core(cfg, &tags, tracker.clone(), None)?;
        let routers = RouterHandle::new(router);
        let inbounds = build_inbounds(cfg, &tags, core.dns.as_ref(), &routers)?;
        let api = match &cfg.api {
            Some(a) => {
                let token = secret(&a.token, &a.token_file, "api")?.ok_or_else(|| {
                    Error::Config("api: нужен token или token_file (не короче 16 символов)".into())
                })?;
                if token.len() < api::MIN_TOKEN {
                    return Err(Error::Config(format!(
                        "api: токен короче {} символов",
                        api::MIN_TOKEN
                    )));
                }
                if !a.listen.ip().is_loopback() && a.allow_ip.is_empty() {
                    return Err(Error::Config(format!(
                        "api: {} открывает управление клиентом в сеть — перечислите свои устройства в allow_ip",
                        a.listen
                    )));
                }
                if let Some(d) = &a.external_ui {
                    if !d.is_dir() {
                        return Err(Error::Config(format!(
                            "api: external_ui {} — нет такой папки (положите туда файлы \
                             панели: yacd, metacubexd, zashboard)",
                            d.display()
                        )));
                    }
                }
                Some((a.clone(), token))
            }
            None => None,
        };
        Ok(App {
            require_hybrid_tls: cfg.require_hybrid_tls,
            inbounds,
            core,
            routers,
            tracker,
            api,
        })
    }

    /// Открыть все входы и начать принимать соединения.
    pub async fn start(self) -> Result<Running> {
        crate::transport::tcp_tls::ensure_crypto_provider();
        if self.require_hybrid_tls && !crate::transport::hybrid_required() {
            return Err(Error::Config(
                "require_hybrid_tls needs a dedicated hybrid runtime".into(),
            ));
        }
        let App {
            require_hybrid_tls,
            inbounds: built,
            core,
            routers,
            tracker,
            api,
        } = self;
        let Core {
            dns,
            outbounds,
            pinned_hosts,
            groups,
            mut subs,
        } = core;
        let sessions = routers.session_guard();
        let (errors_tx, errors_rx) = mpsc::unbounded_channel();
        let mut listen_addrs = Vec::new();
        let mut inbounds = Vec::new();
        let mut live = Vec::new();
        let mut routes = Vec::new();
        let mut tun_resolver = TunResolverGuard::default();
        let mut cleanup = AbortOnDrop(Vec::new());
        for i in built {
            if let InboundSvc::Tun(t) = &i.svc {
                // Владение auto_route — до создания интерфейса: второй
                // экземпляр не тронет ни адаптер, ни маршруты первого.
                let lock =
                    if core_manages_tun_routes(t.settings.auto_route, t.settings.fd.is_some()) {
                        Some(
                            tun::route::HostLock::acquire()
                                .map_err(|e| Error::Config(format!("tun: {e}")))?,
                        )
                    } else {
                        None
                    };
                let dev = t.create_device()?;
                tracing::info!(inbound = %t.tag, interface = %dev.name, "TUN создан");
                let (dev_name, dev_index, dev_v6) = (dev.name.clone(), dev.if_index, dev.has_v6);
                // Стек TUN — сразу, до маршрутов: DNS-сервер интерфейса
                // (адрес в подсети TUN) уже назначен, и системные запросы к
                // нему должны получать ответ, а не таймаут, пока грузятся
                // подписки и ставятся маршруты (иначе Windows запоминает
                // неудачу, а с kill switch обойти её ей нечем).
                let task = spawn_task(&errors_tx, t.clone().serve(dev, routers.clone()));
                cleanup.watch(&task);
                if let Some(lock) = lock {
                    // Пока системный DNS ещё работает напрямую: загрузить
                    // подписки без сохранённого списка и узнать адреса
                    // всех серверов.
                    for (sub, loaded) in &mut subs {
                        if !*loaded {
                            match sub.update(true).await {
                                Ok(_) => *loaded = true,
                                Err(e) => {
                                    tracing::warn!(subscription = %sub.cfg.tag, error = %e, "подписка: не загрузилась до включения TUN")
                                }
                            }
                        }
                    }
                    let mut hosts = pinned_hosts.clone();
                    for g in &groups {
                        hosts.extend(g.members().iter().filter_map(|m| m.out.server()));
                    }
                    hosts.sort();
                    hosts.dedup();
                    pre_resolve(hosts).await;
                    let guard = tun::route::setup(
                        lock,
                        &dev_name,
                        dev_index,
                        dev_v6,
                        &t.settings.route_exclude,
                        t.settings.strict_route,
                    );
                    if guard.is_err() {
                        task.abort();
                    }
                    routes.push(guard?);
                }
                // У внешнего системного TUN маршруты уже стоят до запуска
                // ядра, но имена серверов всё равно разрешает DNS ядра — когда
                // его рабочая часть TUN запущена.
                if core_uses_tun_resolver(
                    t.settings.auto_route,
                    t.settings.fd.is_some(),
                    dns.is_some(),
                ) {
                    let r = Arc::downgrade(&routers);
                    let external_fd = t.settings.fd.is_some();
                    crate::transport::tcp_tls::set_tun_resolver(Some(Arc::new(
                        move |host: String| {
                            let r = r.clone();
                            Box::pin(async move {
                                let d = r
                                    .upgrade()
                                    .and_then(|r| r.get().dns().cloned())
                                    .ok_or_else(|| {
                                        Error::Protocol(if external_fd {
                                            "внешний TUN: для имён транспорта требуется dns.bootstrap".into()
                                        } else {
                                            "DNS остановлен".into()
                                        })
                                    })?;
                                if external_fd {
                                    d.lookup_server_host(&host).await
                                } else {
                                    d.lookup(&host).await
                                }
                            })
                                as futures_util::future::BoxFuture<'static, _>
                        },
                    )));
                    tun_resolver.0 = true;
                }
                inbounds.push((i.tag.clone(), i.kind, SocketAddr::from(([0, 0, 0, 0], 0))));
                live.push(Live {
                    key: i.key,
                    tag: i.tag,
                    kind: i.kind,
                    addr: None,
                    sockets: None,
                    tasks: AbortOnDrop(vec![task]),
                });
                continue;
            }
            let l = start_listener(bind_listener(i, None).await?, &routers, &errors_tx);

            #[allow(
                clippy::expect_used,
                reason = "инвариант: у сетевого входа адрес есть всегда"
            )]
            let addr = l.addr.expect("у входа есть адрес");
            listen_addrs.push(addr);
            inbounds.push((l.tag.clone(), l.kind, addr));
            live.push(l);
        }
        let core_tasks = spawn_core(dns.as_ref(), &groups, subs.clone(), &errors_tx);

        let ctl = Arc::new(Controller {
            require_hybrid_tls,
            routers,
            tracker: tracker.clone(),
            startup_api: api.as_ref().map(|(cfg, _)| cfg.clone()),
            state: std::sync::Mutex::new(State {
                dns,
                core_tasks,
                inbounds: live,
            }),
            outbounds: std::sync::RwLock::new(outbounds),
            groups: std::sync::RwLock::new(groups),
            subs: std::sync::RwLock::new(subs.into_iter().map(|(s, _)| s).collect()),
            config_path: std::sync::RwLock::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
            stopped: std::sync::Mutex::new(false),
            errors: errors_tx.clone(),
        });
        let (api_addr, api_task) = match api {
            Some((cfg, token)) => {
                if let Some(m) = cfg.default_mode {
                    tracker.set_mode(m);
                }
                let l = TcpListener::bind(cfg.listen).await.map_err(|e| {
                    Error::Config(format!("api: не удалось слушать {}: {e}", cfg.listen))
                })?;
                let addr = l.local_addr()?;
                let a = api::Api::new(&cfg, token, tracker, ctl.clone())?;
                tracing::info!(addr = %addr, "API слушает");
                let task = spawn_task(&errors_tx, a.serve(l));
                cleanup.watch(&task);
                (Some(addr), Some(task))
            }
            None => (None, None),
        };
        cleanup.disarm();
        Ok(Running {
            listen_addrs,
            inbounds,
            api_addr,
            ctl,
            errors: errors_rx,
            terminal_error: None,
            api_task,
            _sessions: sessions,
            routes,
            _tun_resolver: tun_resolver,
        })
    }
}

struct ReloadPlan {
    router: router::Router,
    core: Core,
    keys: Vec<String>,
    listeners: Vec<PreparedListener>,
    notes: Vec<String>,
}

impl Controller {
    /// Invalidate network-dependent caches and close streams bound to the
    /// previous network. The core does not observe operating-system network
    /// changes itself; an embedding host must call this after such a change.
    /// Returns the number of tracked streams whose cancellation was requested.
    pub fn network_changed(&self) -> usize {
        crate::transport::tcp_tls::network_changed();
        crate::transport::h2pool::network_changed();
        #[cfg(feature = "multi-tunnel")]
        if let Some(dispatch) = &self.routers.get().dispatcher {
            dispatch.network_changed();
        }
        let dns = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dns
            .clone();
        if let Some(dns) = dns {
            dns.network_changed();
        }
        let roots = self
            .outbounds
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        group::notify_network_change(roots);
        let closed = self.tracker.close_all();
        tracing::info!(connections = closed, "network change signal applied");
        closed
    }

    pub fn group(&self, tag: &str) -> Option<Arc<Group>> {
        self.groups
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|g| g.tag() == tag)
            .cloned()
    }

    /// Перечитать файл настроек, заданный `Running::set_config_path`.
    pub async fn reload_from_file(&self) -> Result<Vec<String>> {
        let path = self
            .config_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                Error::Config("настройки заданы не файлом — перечитывать нечего".into())
            })?;
        let cfg = Config::load(&path)?;
        self.reload(cfg).await
    }

    /// Текущий файл настроек: путь и текст.
    pub fn config_text(&self) -> Result<(std::path::PathBuf, String)> {
        let path = self
            .config_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                Error::Config("настройки заданы ключами, а не файлом — показывать нечего".into())
            })?;
        let text = std::fs::read_to_string(&path)
            .map_err(|e| Error::Config(format!("не удалось прочитать {}: {e}", path.display())))?;
        Ok((path, text))
    }

    /// Новые настройки текстом (sing-box или Xray): проверить, применить
    /// без разрыва соединений и, если `save`, записать в файл настроек
    /// (прежний — в `.bak`). `check_only` — только проверить. Файлы в
    /// таких настройках — только из папки настроек. Ошибка — ничего не
    /// меняется.
    pub async fn apply_text(&self, text: &str, check_only: bool, save: bool) -> Result<Applied> {
        let path = self
            .config_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                Error::Config(
                    "настройки заданы ключами, а не файлом — менять их через API нельзя".into(),
                )
            })?;
        Config::parse(text)?.check_paths_confined()?;
        let base = path.parent().unwrap_or(std::path::Path::new("."));
        let mut cfg = Config::parse_at(text, base)?;
        // После подстановки путей по умолчанию (кеш подписки — по тегу) и
        // с разрешением символических ссылок.
        cfg.check_paths_inside(base)?;
        if check_only {
            App::build(&cfg)?;
            return Ok(Applied::default());
        }
        let notes = self.reload(cfg).await?;
        let mut applied = Applied {
            applied: true,
            saved: false,
            notes,
        };
        if save {
            match save_config(&path, text) {
                Ok(()) => applied.saved = true,
                Err(e) => applied.notes.push(format!(
                    "настройки применены, но не сохранены в {}: {e}",
                    path.display()
                )),
            }
        }
        Ok(applied)
    }

    /// Применить новые настройки: новые выходы, правила, DNS, группы и
    /// подписки — сразу для новых соединений; открытые соединения живут
    /// со старыми. Входы перезапускаются, только если их настройки
    /// изменились. Ошибка в настройках — ничего не меняется.
    pub async fn reload(&self, new: Config) -> Result<Vec<String>> {
        let _one = self.reload_lock.lock().await;
        let plan = self.prepare_reload(new).await?;
        // Drop and publication must not race, even with a retained API handle.
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *stopped {
            return Err(Error::Config("controller stopped".into()));
        }
        Ok(self.publish_reload(plan))
    }

    async fn prepare_reload(&self, new: Config) -> Result<ReloadPlan> {
        if new.require_hybrid_tls != self.require_hybrid_tls {
            return Err(Error::Config(
                "changing require_hybrid_tls requires a restart".into(),
            ));
        }
        if self.require_hybrid_tls && !crate::transport::hybrid_required() {
            return Err(Error::Config(
                "reload requires the original hybrid runtime".into(),
            ));
        }
        let tags = inbound_tags(&new)?;
        let old_dns = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.dns.clone()
        };
        if let Some(d) = &old_dns {
            d.save();
        }
        let previous = self.routers.get();
        let (router, core) = build_core(&new, &tags, self.tracker.clone(), Some(&previous))?;
        let built = build_inbounds(&new, &tags, core.dns.as_ref(), &self.routers)?;
        let mut notes = Vec::new();
        if new.api != self.startup_api {
            notes.push("api: изменения вступят в силу после перезапуска".to_string());
        }

        let keys: Vec<_> = built.iter().map(|b| b.key.clone()).collect();
        let pending = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let old_tun = st
                .inbounds
                .iter()
                .find(|l| l.kind == InboundKind::Tun)
                .map(|l| &l.key);
            let new_tun = built
                .iter()
                .find(|b| b.kind == InboundKind::Tun)
                .map(|b| &b.key);
            if old_tun != new_tun {
                notes.push("tun: изменения входа TUN вступят в силу после перезапуска".into());
            }
            // Take each old socket at most once. Duplicate listeners must still fail to bind.
            let mut reusable: std::collections::HashMap<_, _> = st
                .inbounds
                .iter()
                .filter(|l| !keys.contains(&l.key))
                .filter_map(|l| Some((l.addr?, l.sockets.clone()?)))
                .collect();
            built
                .into_iter()
                .filter(|b| {
                    b.kind != InboundKind::Tun && !st.inbounds.iter().any(|l| l.key == b.key)
                })
                .map(|b| {
                    let reuse = b.listen.and_then(|addr| reusable.remove(&addr));
                    (b, reuse)
                })
                .collect::<Vec<_>>()
        };
        let mut listeners = Vec::new();
        for (b, reuse) in pending {
            listeners.push(bind_listener(b, reuse).await?);
        }
        Ok(ReloadPlan {
            router,
            core,
            keys,
            listeners,
            notes,
        })
    }

    fn publish_reload(&self, plan: ReloadPlan) -> Vec<String> {
        let ReloadPlan {
            router,
            core,
            keys,
            listeners,
            notes,
        } = plan;
        let Core {
            dns,
            outbounds,
            pinned_hosts,
            groups,
            subs,
        } = core;
        // Выбор в группах (в том числе GLOBAL) переживает перечитывание.
        for (old, new) in self
            .groups
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .flat_map(|o| {
                groups
                    .iter()
                    .filter(move |n| n.tag() == o.tag())
                    .map(move |n| (o, n))
            })
        {
            if let Some(t) = old.chosen() {
                new.restore(&t);
            }
        }
        // Subscription members can have delay records without a top-level outbound.
        {
            let members: Vec<_> = groups.iter().flat_map(|group| group.members()).collect();
            let tags = outbounds
                .iter()
                .map(|out| out.tag())
                .chain(members.iter().map(|member| member.tag()))
                .collect();
            self.tracker.retain_outbounds(&tags);
        }
        let core_tasks = spawn_core(dns.as_ref(), &groups, subs.clone(), &self.errors);
        *self
            .groups
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = groups.clone();
        *self
            .outbounds
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = outbounds;
        self.routers.set(Arc::new(router));
        *self
            .subs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            subs.into_iter().map(|(s, _)| s).collect();

        // Входы: остановить исчезнувшие и изменившиеся, открыть новые.
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.core_tasks = core_tasks;
            st.dns = dns;
            st.inbounds
                .retain(|l| l.kind == InboundKind::Tun || keys.contains(&l.key));
            st.inbounds.extend(
                listeners
                    .into_iter()
                    .map(|l| start_listener(l, &self.routers, &self.errors)),
            );
        }
        if crate::net_protect::tun_active() {
            // С TUN адреса новых серверов — заранее, в фоне.
            let mut hosts = pinned_hosts;
            for g in &groups {
                hosts.extend(g.members().iter().filter_map(|m| m.out.server()));
            }
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .core_tasks
                .0
                .push(tokio::spawn(pre_resolve(hosts)).abort_handle());
        }
        tracing::info!(notes = notes.len(), "настройки перечитаны");
        self.tracker.events.emit(|| events::Event::Reload {
            notes: notes.clone(),
        });
        notes
    }
}

impl api::Control for Controller {
    fn groups(&self) -> serde_json::Value {
        let groups = self
            .groups
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let list: Vec<serde_json::Value> = groups
            .iter()
            .map(|g| {
                serde_json::json!({
                    "tag": g.tag(),
                    "type": match g.strategy() {
                        Strategy::Selector => "selector",
                        Strategy::UrlTest => "urltest",
                        Strategy::Fallback => "fallback",
                    },
                    "current": g.current(),
                    "members": g.members().iter().map(|m| serde_json::json!({
                        "tag": m.tag(),
                        "delay_ms": m.delay().map(|d| d.as_millis() as u64),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({ "groups": list })
    }

    fn select(&self, group: &str, member: &str) -> Result<()> {
        let g = self
            .group(group)
            .ok_or_else(|| Error::Config(format!("нет группы «{group}»")))?;
        if g.strategy() != Strategy::Selector {
            return Err(Error::Config(format!(
                "группа {group} выбирает сама (urltest/fallback) — вручную только selector"
            )));
        }
        g.select(member)
    }

    fn check(&self, group: &str) -> futures_util::future::BoxFuture<'_, Result<()>> {
        let g = self.group(group);
        let name = group.to_string();
        Box::pin(async move {
            let g = g.ok_or_else(|| Error::Config(format!("нет группы «{name}»")))?;
            g.check_all().await;
            Ok(())
        })
    }

    fn update_subscription(&self, tag: &str) -> futures_util::future::BoxFuture<'_, Result<usize>> {
        let s = self
            .subs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|s| s.cfg.tag == tag)
            .cloned();
        let name = tag.to_string();
        Box::pin(async move {
            let s = s.ok_or_else(|| Error::Config(format!("нет подписки «{name}»")))?;
            s.update(false).await
        })
    }

    fn reload(&self) -> futures_util::future::BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(self.reload_from_file())
    }

    fn proxies(&self) -> serde_json::Value {
        self.clash_proxies()
    }

    fn clash_groups(&self) -> serde_json::Value {
        Controller::clash_groups(self)
    }

    fn delay<'a>(
        &'a self,
        name: &'a str,
        url: &'a str,
        timeout: std::time::Duration,
    ) -> futures_util::future::BoxFuture<'a, Result<Option<u64>>> {
        Box::pin(self.clash_delay(name, url, timeout))
    }

    fn group_delay<'a>(
        &'a self,
        name: &'a str,
        url: &'a str,
        timeout: std::time::Duration,
    ) -> futures_util::future::BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(self.clash_group_delay(name, url, timeout))
    }

    fn rules(&self) -> serde_json::Value {
        self.clash_rules()
    }

    fn configs(&self) -> serde_json::Value {
        self.clash_configs()
    }

    fn providers(&self) -> serde_json::Value {
        self.clash_providers()
    }

    fn provider_check<'a>(
        &'a self,
        name: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<()>> {
        Box::pin(self.clash_provider_check(name))
    }

    fn dns_query<'a>(
        &'a self,
        name: &'a str,
        qtype: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(self.clash_dns_query(name, qtype))
    }

    fn config_text(&self) -> Result<(std::path::PathBuf, String)> {
        Controller::config_text(self)
    }

    fn apply<'a>(
        &'a self,
        text: &'a str,
        check: bool,
        save: bool,
    ) -> futures_util::future::BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let a = self.apply_text(text, check, save).await?;
            Ok(serde_json::to_value(a).unwrap_or_default())
        })
    }
}

/// Итог [`Controller::apply_text`].
#[derive(Debug, Default, serde::Serialize)]
pub struct Applied {
    pub applied: bool,
    pub saved: bool,
    /// Что вступит в силу только после перезапуска и прочие замечания.
    pub notes: Vec<String>,
}

/// Записать файл настроек атомарно: сначала во временный рядом, потом
/// переименовать; прежний остаётся в `<файл>.bak`. Права (Unix) — как
/// у прежнего файла.
fn save_config(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use crate::fsutil::{existing_mode_or_private, write_atomic};
    let mode = existing_mode_or_private(path);
    if let Ok(old) = std::fs::read(path) {
        // Копия прежнего файла — тоже через write_atomic, с его правами:
        // fs::copy пошёл бы по подложенному симлинку `.bak`.
        let mut bak = path.as_os_str().to_owned();
        bak.push(".bak");
        let _ = write_atomic(std::path::Path::new(&bak), &old, mode);
    }
    write_atomic(path, text.as_bytes(), mode)
}

/// Узнать адреса серверов заранее (по 16 одновременно).
async fn pre_resolve(hosts: Vec<(String, u16)>) {
    use futures_util::StreamExt;
    futures_util::stream::iter(hosts)
        .for_each_concurrent(16, |(h, p)| async move {
            if let Err(e) = crate::transport::tcp_tls::resolve_server(&h, p).await {
                tracing::warn!(host = %h, error = %e, "tun: имя сервера не разрешилось заранее");
            }
        })
        .await;
}
