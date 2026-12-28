// SPDX-License-Identifier: GPL-3.0-or-later

use std::io;
use std::os::windows::io::AsRawSocket;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
};

pub(super) fn unicast_if(
    sock: &socket2::SockRef<'_>,
    is_v6: bool,
    v4: u32,
    v6: Option<u32>,
) -> io::Result<()> {
    let raw = sock.as_raw_socket() as SOCKET;
    let (level, opt, val) = if is_v6 {
        match v6 {
            // Для IPv6 индекс — в обычном порядке байт.
            Some(i) => (IPPROTO_IPV6, IPV6_UNICAST_IF, i),
            // У компьютера нет выхода в IPv6: сокет без привязки ушёл
            // бы по маршруту через TUN обратно в клиент — петля,
            // съедающая все соединения. Лучше сразу «сеть недоступна».
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    "нет IPv6 мимо TUN (у физического интерфейса нет IPv6)",
                ))
            }
        }
    } else {
        // Для IPv4 — в сетевом порядке байт (так требует Windows).
        (IPPROTO_IP, IP_UNICAST_IF, v4.to_be())
    };
    // SAFETY: значение — u32, длина передаётся явно.
    let r = unsafe {
        setsockopt(
            raw,
            level,
            opt,
            (&val as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
