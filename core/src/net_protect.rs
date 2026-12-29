// SPDX-License-Identifier: GPL-3.0-or-later
//! Защита собственных сокетов клиента от петли через TUN.
//!
//! Когда TUN перехватывает весь трафик компьютера, соединения самого
//! клиента (к VLESS-серверу, выход `direct`, DNS-серверы) тоже попали бы в
//! TUN — и снова в клиент. Поэтому каждый исходящий сокет помечается:
//! - Linux: метка `SO_MARK`; правило `ip rule fwmark … lookup main`
//!   отправляет такие пакеты мимо таблицы с TUN;
//! - Windows: `IP_UNICAST_IF` — сокет привязан к физическому интерфейсу.
//!
//! - Android (`VpnService`) — обратный вызов приложения ([`set_callback`]):
//!   оно «защищает» сокет системным вызовом `VpnService.protect(fd)`.
//! - Другие host-интеграции могут задать callback, но на iOS полный VPN/TUN
//!   сценарий не подтверждён; C ABI не адаптирует `NEPacketTunnelFlow`.
//!
//! Без TUN защита не включена и сокеты создаются как обычно.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::sync::{LazyLock, OnceLock};

use tokio::net::{TcpSocket, UdpSocket};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protect {
    /// Метка `SO_MARK` (Linux).
    Mark(u32),
    /// Индексы физического интерфейса для IPv4 и IPv6 (Windows).
    Interface { v4: u32, v6: Option<u32> },
}

/// Обратный вызов защиты: получает дескриптор (Unix) или сокет (Windows);
/// `false` — защитить не удалось.
pub type ProtectFn = dyn Fn(i64) -> bool + Send + Sync;

static PROTECT: RwLock<Option<Protect>> = RwLock::new(None);
static PROTECT_FN: RwLock<Option<Arc<ProtectFn>>> = RwLock::new(None);
struct Callbacks {
    protect: Option<Arc<ProtectFn>>,
    owner: Option<Arc<crate::connection_owner::OwnerFn>>,
}

static LOCAL: LazyLock<reality_transport::runtime::RuntimeLocal<OnceLock<Callbacks>>> =
    LazyLock::new(Default::default);

/// Bind callbacks before starting the client. A missing callback explicitly
/// disables that hook, even when a legacy process callback is installed.
pub fn bind_callbacks(
    handle: &tokio::runtime::Handle,
    protect: Option<Arc<ProtectFn>>,
    owner: Option<Arc<crate::connection_owner::OwnerFn>>,
) -> Option<impl Send + Sync + 'static> {
    let binding = LOCAL.bind(handle)?;
    let _entered = handle.enter();
    LOCAL.current().set(Callbacks { protect, owner }).ok()?;
    Some(binding)
}

pub(crate) fn owner_override() -> Option<Option<Arc<crate::connection_owner::OwnerFn>>> {
    LOCAL.current().get().map(|local| local.owner.clone())
}

fn callback() -> Option<Arc<ProtectFn>> {
    if let Some(local) = LOCAL.current().get() {
        return local.protect.clone();
    }
    PROTECT_FN
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Включить (или выключить — `None`) защиту для всех новых сокетов.
pub fn set(p: Option<Protect>) {
    *PROTECT
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = p;
}

/// Защищать новые сокеты обратным вызовом приложения (Android
/// `VpnService.protect`); `None` — перестать.
pub fn set_callback(f: Option<Arc<ProtectFn>>) {
    *PROTECT_FN
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = f;
}

pub fn current() -> Option<Protect> {
    *PROTECT
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Работает ли TUN с перехватом маршрутов (тогда системный DNS тоже идёт
/// через клиент — см. `transport::tcp_tls::resolve_server`).
pub fn tun_active() -> bool {
    current().is_some() || callback().is_some()
}

fn apply(sock: socket2::SockRef<'_>, v6: bool) -> io::Result<()> {
    if let Some(f) = callback() {
        #[cfg(unix)]
        let raw = std::os::fd::AsRawFd::as_raw_fd(&*sock) as i64;
        #[cfg(windows)]
        let raw = std::os::windows::io::AsRawSocket::as_raw_socket(&*sock) as i64;
        if !f(raw) {
            return Err(io::Error::other("приложение не защитило сокет (protect)"));
        }
    }
    match current() {
        None => Ok(()),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(Protect::Mark(m)) => sock.set_mark(m),
        #[cfg(windows)]
        Some(Protect::Interface { v4, v6: idx6 }) => windows::unicast_if(&sock, v6, v4, idx6),
        #[allow(unreachable_patterns)]
        Some(p) => {
            let _ = (sock, v6);
            Err(io::Error::other(format!(
                "защита сокета {p:?} на этой платформе не поддерживается"
            )))
        }
    }
}

/// TCP-сокет для исходящего соединения к `addr`.
pub fn tcp_socket(addr: &SocketAddr) -> io::Result<TcpSocket> {
    let s = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    apply(socket2::SockRef::from(&s), addr.is_ipv6())?;
    Ok(s)
}

/// UDP-сокет на `bind` (обычно `0.0.0.0:0` или `[::]:0`).
pub fn udp_bind(bind: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if bind.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if bind.is_ipv6() {
        // Только IPv6: IPv4 обслуживает отдельный сокет.
        s.set_only_v6(true)?;
    }
    apply(socket2::SockRef::from(&s), bind.is_ipv6())?;
    s.set_nonblocking(true)?;
    s.bind(&bind.into())?;
    UdpSocket::from_std(s.into())
}

#[cfg(windows)]
mod windows;
