// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-supplied TUN handles and owner lookup on the original flow tuple.
use super::{Error, Network, Result, SocketAddr, TunDevice, TunInbound};

pub(super) fn owner(
    required: bool,
    network: Network,
    src: SocketAddr,
    dst: SocketAddr,
) -> Option<u32> {
    if required {
        crate::connection_owner::resolve(network, src, dst)
    } else {
        None
    }
}

impl TunInbound {
    pub(super) fn host_device(&self, fd: i32) -> Result<TunDevice> {
        #[cfg(unix)]
        if let Some(owner) = &self.settings.fd_owner {
            use std::os::fd::IntoRawFd;
            let duplicate = owner.try_clone().map_err(|e| {
                Error::Config(format!(
                    "tun: не удалось дублировать системный дескриптор: {e}"
                ))
            })?;
            return self.device_from_fd(duplicate.into_raw_fd());
        }
        self.device_from_fd(fd)
    }
    /// Устройство из готового дескриптора (режим библиотеки).
    #[cfg(unix)]
    fn device_from_fd(&self, fd: i32) -> Result<TunDevice> {
        // SAFETY: дескриптор передан владельцем (приложение отдало его
        // ядру) и дальше закрывается только устройством.
        let dev = unsafe { tun_rs::AsyncDevice::from_fd(fd) }
            .map_err(|e| Error::Config(format!("tun: дескриптор {fd}: {e}")))?;
        tracing::info!(fd, "tun: устройство из готового дескриптора");
        Ok(TunDevice {
            name: self.settings.name.clone(),
            has_v6: self.settings.inet6.is_some(),
            if_index: None,
            dev,
        })
    }

    #[cfg(not(unix))]
    fn device_from_fd(&self, _fd: i32) -> Result<TunDevice> {
        Err(Error::Config(
            "tun: готовый дескриптор — только на Unix (Android, iOS, Linux)".into(),
        ))
    }
}
