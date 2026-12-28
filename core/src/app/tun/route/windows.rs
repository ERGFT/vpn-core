// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows routes, interface detection and WFP setup.
use super::{args, net_protect, run, Error, HostLock, IpNet, Result, RouteGuard};
pub(super) fn setup(
    lock: HostLock,
    ifname: &str,
    if_index: Option<u32>,
    v6: bool,
    exclude: &[IpNet],
    strict: bool,
) -> Result<RouteGuard> {
    use std::net::IpAddr;
    let idx = if_index.ok_or_else(|| Error::Config("tun: не известен номер интерфейса".into()))?;
    let phys4 = winapi::best_interface(IpAddr::from([1, 1, 1, 1])).ok_or_else(|| {
        Error::Config("tun: не найден физический интерфейс с выходом в интернет".into())
    })?;
    let phys6 = winapi::best_interface(IpAddr::from([
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111u16,
    ]));
    net_protect::set(Some(net_protect::Protect::Interface {
        v4: phys4,
        v6: phys6,
    }));
    // Без IPv6 у физического интерфейса IPv6 в TUN не направляется: иначе
    // система считала бы IPv6 рабочим, программы шли бы на AAAA-адреса, а
    // выход `direct` их никуда не донёс бы. Без маршрута программа сразу
    // получает «сеть недоступна» и переходит на IPv4.
    let v6 = v6 && phys6.is_some();
    if !v6 {
        tracing::info!("tun: у компьютера нет IPv6 — IPv6 в TUN не направляется");
    }
    let mut prefixes = vec![("ipv4", "0.0.0.0/1"), ("ipv4", "128.0.0.0/1")];
    if v6 {
        prefixes.push(("ipv6", "::/1"));
        prefixes.push(("ipv6", "8000::/1"));
    }
    let mut down = Vec::new();
    let mut up = Vec::new();
    for (fam, p) in &prefixes {
        up.push(args(&format!(
            "netsh interface {fam} add route prefix={p} interface={idx} metric=1 store=active"
        )));
        down.push(args(&format!(
            "netsh interface {fam} delete route prefix={p} interface={idx} store=active"
        )));
    }
    // Исключения — через шлюз физического интерфейса.
    if let Some(gw) = winapi::gateway_v4(phys4) {
        for n in exclude.iter().filter(|n| n.addr().is_ipv4()) {
            let p = format!("{}/{}", n.addr(), n.prefix());
            up.push(args(&format!(
                "netsh interface ipv4 add route prefix={p} interface={phys4} nexthop={gw} store=active"
            )));
            down.push(args(&format!(
                "netsh interface ipv4 delete route prefix={p} interface={phys4} nexthop={gw} store=active"
            )));
        }
    } else if !exclude.is_empty() {
        tracing::warn!("tun: шлюз не найден — route_exclude не применён");
    }
    if exclude.iter().any(|n| n.addr().is_ipv6()) {
        tracing::warn!("tun: route_exclude для IPv6 на Windows пока не поддерживается");
    }
    let mut guard = RouteGuard {
        down,
        _lock: lock,
        wfp: false,
    };
    for cmd in &up {
        run(cmd, false)?;
    }
    if strict {
        crate::app::tun::wfp::enable(idx, exclude)?;
        guard.wfp = true;
    }
    // Кеш DNS-клиента Windows мог запомнить неудачи, пока интерфейс
    // поднимался; теперь все запросы идут через TUN — начать с чистого.
    let _ = run(&args("ipconfig /flushdns"), true);
    tracing::info!(interface = ifname, "tun: весь трафик направлен в TUN");
    Ok(guard)
}

mod winapi {
    use std::net::{IpAddr, Ipv4Addr};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterfaceEx, GetBestRoute, MIB_IPFORWARDROW,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    /// Интерфейс, через который система пошла бы к `ip`.
    pub fn best_interface(ip: IpAddr) -> Option<u32> {
        let mut idx = 0u32;
        // SAFETY: структура адреса нужного размера, idx — место для ответа.
        let r = unsafe {
            match ip {
                IpAddr::V4(v4) => {
                    let mut sa: SOCKADDR_IN = std::mem::zeroed();
                    sa.sin_family = AF_INET;
                    sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
                    GetBestInterfaceEx(&sa as *const _ as *const SOCKADDR, &mut idx)
                }
                IpAddr::V6(v6) => {
                    let mut sa: SOCKADDR_IN6 = std::mem::zeroed();
                    sa.sin6_family = AF_INET6;
                    sa.sin6_addr.u.Byte = v6.octets();
                    GetBestInterfaceEx(&sa as *const _ as *const SOCKADDR, &mut idx)
                }
            }
        };
        (r == 0).then_some(idx)
    }

    /// Шлюз по умолчанию интерфейса `idx` (IPv4).
    pub fn gateway_v4(idx: u32) -> Option<Ipv4Addr> {
        let mut row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
        let dst = u32::from_ne_bytes([1, 1, 1, 1]);
        // SAFETY: row — место для ответа.
        let r = unsafe { GetBestRoute(dst, 0, &mut row) };
        if r != 0 || row.dwForwardIfIndex != idx {
            return None;
        }
        let gw = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
        (!gw.is_unspecified()).then_some(gw)
    }
}
