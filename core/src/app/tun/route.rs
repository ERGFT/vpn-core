// SPDX-License-Identifier: GPL-3.0-or-later
//! `auto_route`: направить трафик компьютера в TUN и вернуть как было.
//!
//! Linux (как у sing-box): своя таблица маршрутов с маршрутом по
//! умолчанию через TUN и два правила —
//! `fwmark 0x7e2 → main` (соединения самого клиента, помеченные
//! [`crate::net_protect`], идут обычным путём) и `всё остальное → таблица
//! TUN`. Подсети из `route_exclude` — правила `to … lookup main`. Если
//! клиент убит, интерфейс исчезает вместе со своими маршрутами, таблица
//! пустеет, и трафик снова идёт по main: сеть не «зависает». С
//! `strict_route` (kill switch) после таблицы TUN стоит запрет
//! `unreachable`: убитый клиент оставляет сеть закрытой (кроме
//! `route_exclude`), пока его не запустят снова или не выполнят
//! `reality-client --tun-cleanup`.
//!
//! Свои правила и маршруты помечены протоколом [`PROTO`] (`protocol` у
//! `ip rule`, `proto` у `ip route`), и снимается только помеченное: чужие
//! правила на тех же приоритетах и чужие маршруты в той же таблице не
//! трогаются ни при запуске, ни при выходе, ни в `--tun-cleanup`. Если
//! приоритеты или таблица уже заняты чужими записями, `auto_route` не
//! включается — с ошибкой, где перечислено, что занято.
//!
//! Windows: маршруты `0.0.0.0/1` и `128.0.0.0/1` (и `::/1`, `8000::/1`)
//! через TUN — они точнее маршрута по умолчанию; соединения клиента
//! привязаны к физическому интерфейсу (`IP_UNICAST_IF`). Маршруты живут,
//! пока жив интерфейс. `strict_route` (kill switch) — стойкие фильтры WFP
//! ([`super::wfp`]): убитый клиент так же оставляет сеть закрытой до
//! нового запуска или `--tun-cleanup`.
//!
//! Таблица, приоритеты правил и фильтры WFP у всех экземпляров общие,
//! поэтому `auto_route` на компьютере (Linux — в сетевом пространстве)
//! может держать только один процесс: [`HostLock`]. Второй не запустится,
//! а `--tun-cleanup` не тронет маршруты работающего экземпляра.

use crate::app::access::IpNet;
use crate::error::{Error, Result};
use crate::net_protect;

/// Метка сокетов клиента и номер таблицы маршрутов (Linux).
pub const MARK: u32 = 0x7e2;
pub const TABLE: u32 = 2022;
#[cfg(target_os = "linux")]
mod linux;

/// Пока жив — трафик идёт в TUN; при уничтожении маршруты снимаются.
pub struct RouteGuard {
    down: Vec<Vec<String>>,
    /// Владение `auto_route`; снимается после маршрутов (поля
    /// уничтожаются после `Drop::drop`).
    _lock: HostLock,
    /// Включён kill switch WFP (Windows).
    #[cfg(windows)]
    wfp: bool,
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.wfp {
            if let Err(e) = super::wfp::disable() {
                tracing::warn!(error = %e, "tun: kill switch не снят — reality-client --tun-cleanup");
            }
        }
        for cmd in &self.down {
            let _ = run(cmd, true);
        }
        net_protect::set(None);
        tracing::info!("tun: маршруты возвращены");
    }
}

/// Один владелец `auto_route` на компьютер. Держится, пока жив процесс:
/// после аварии ОС снимает её сама, поэтому занятая блокировка всегда
/// означает работающий экземпляр, а свободная — что маршруты и фильтры,
/// если остались, никому не принадлежат.
///
/// Linux — абстрактный сокет Unix: он живёт в сетевом пространстве, как и
/// сами маршруты, и не зависит от прав на файлы (служба с
/// `ProtectSystem=strict`). Windows — файл `auto_route.lock`, открытый без
/// общего доступа, в защищённом каталоге ([`set_lock_dir`]).
pub struct HostLock {
    #[cfg(target_os = "linux")]
    _sock: std::os::unix::net::UnixListener,
    #[cfg(windows)]
    _file: std::fs::File,
}

#[cfg(windows)]
static LOCK_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Каталог для файла блокировки `auto_route` на Windows: запись в него —
/// только SYSTEM и администраторам (у клиента — `%ProgramData%\RealityClient`
/// с таким DACL). Задаётся приложением до запуска ядра, один раз; без него
/// `auto_route` на Windows не запускается. На других системах не нужен.
pub fn set_lock_dir(dir: std::path::PathBuf) {
    #[cfg(windows)]
    {
        let _ = LOCK_DIR.set(dir);
    }
    #[cfg(not(windows))]
    let _ = dir;
}

impl HostLock {
    pub fn acquire() -> std::result::Result<HostLock, String> {
        const BUSY: &str = "auto_route уже держит другой запущенный экземпляр reality-client";
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr, UnixListener};
            let addr = SocketAddr::from_abstract_name(b"reality-client/auto_route")
                .map_err(|e| e.to_string())?;
            match UnixListener::bind_addr(&addr) {
                Ok(s) => Ok(HostLock { _sock: s }),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(BUSY.into()),
                Err(e) => Err(format!("блокировка auto_route: {e}")),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // ERROR_SHARING_VIOLATION: файл открыт другим процессом.
            const SHARING_VIOLATION: i32 = 32;
            // Только в каталоге, куда пишут лишь SYSTEM и администраторы:
            // в общем %ProgramData% любой пользователь открыл бы файл
            // раньше службы и не дал бы ей запуститься.
            let Some(dir) = LOCK_DIR.get() else {
                return Err("не задан защищённый каталог для блокировки (set_lock_dir)".into());
            };
            let path = dir.join("auto_route.lock");
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&path)
            {
                Ok(f) => Ok(HostLock { _file: f }),
                Err(e) if e.raw_os_error() == Some(SHARING_VIOLATION) => Err(BUSY.into()),
                Err(e) => Err(format!("блокировка auto_route ({}): {e}", path.display())),
            }
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            Ok(HostLock {})
        }
    }
}

/// Абсолютный путь к системной утилите: служба работает от root/SYSTEM,
/// и поиск по `PATH` дал бы выполнить подложенную программу.
fn tool_path(name: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        std::path::Path::new(&root)
            .join("System32")
            .join(format!("{name}.exe"))
    }
    #[cfg(not(windows))]
    {
        for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
            let p = std::path::Path::new(dir).join(name);
            if p.exists() {
                return p;
            }
        }
        std::path::PathBuf::from(name) // последний шанс — как раньше
    }
}

fn run(cmd: &[String], quiet: bool) -> Result<()> {
    let out = std::process::Command::new(tool_path(&cmd[0]))
        .args(&cmd[1..])
        .output()
        .map_err(|e| Error::Config(format!("tun: не удалось запустить {}: {e}", cmd[0])))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !quiet {
            return Err(Error::Config(format!(
                "tun: команда «{}» не удалась: {msg}",
                cmd.join(" ")
            )));
        }
    }
    Ok(())
}

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// Включить маршруты. `lock` — владение `auto_route` ([`HostLock`]),
/// `ifname` — имя TUN, `if_index` — его номер (нужен на Windows).
pub fn setup(
    lock: HostLock,
    ifname: &str,
    if_index: Option<u32>,
    v6: bool,
    exclude: &[IpNet],
    strict: bool,
) -> Result<RouteGuard> {
    #[cfg(target_os = "linux")]
    {
        let _ = if_index;
        linux::setup(lock, ifname, v6, exclude, strict)
    }
    #[cfg(windows)]
    {
        windows::setup(lock, ifname, if_index, v6, exclude, strict)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (lock, ifname, if_index, v6, exclude, strict);
        Err(Error::Config(
            "tun: auto_route есть только для Linux и Windows".into(),
        ))
    }
}

/// Снять то, что осталось после аварийного завершения: на Linux — правила
/// и таблицу TUN (в том числе блокировку `strict_route`), на Windows —
/// kill switch WFP (маршруты там исчезают вместе с интерфейсом).
pub fn cleanup() -> Result<()> {
    // Живой экземпляр держит блокировку: его маршруты — не остатки.
    let _lock = HostLock::acquire()
        .map_err(|e| Error::Config(format!("--tun-cleanup: {e}; сначала остановите его")))?;
    #[cfg(target_os = "linux")]
    {
        // Только помеченное PROTO: чужие правила и маршруты остаются.
        for cmd in linux::linux_down() {
            let _ = run(&cmd, true);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        super::wfp::disable()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(Error::Config(
            "--tun-cleanup нужен только на Linux и Windows".into(),
        ))
    }
}

#[cfg(windows)]
mod windows;
