// SPDX-License-Identifier: GPL-3.0-or-later
//! Ядро как библиотека: C ABI для приложений Android, iOS и десктопа.
//! Android `VpnService` может передать системный TUN-дескриптор. iOS
//! `NEPacketTunnelFlow` таким дескриптором не является; адаптера packet-flow
//! API в C ABI нет. Заголовок — `ffi/include/reality.h`, описание —
//! `docs/LIBRARY.md`.
//!
//! Всё, что умеет API по HTTP, доступно вызовом [`rc_request`] — те же
//! пути и ответы (Clash API и свои). Вызов обращается к API напрямую, минуя
//! HTTP-сервер и проверку его токена; маршрут может инициировать сетевые
//! операции. События и журнал —
//! обратными вызовами. Android host передаёт TUN-дескриптор и «защищает»
//! сокеты ядра (`VpnService.protect`) через [`rc_set_protect`]. На iOS
//! packet-flow адаптер не предоставляется; см. `docs/LIBRARY.md`.
//!
//! Строки — UTF-8 с нулём в конце. Строки, которые возвращает библиотека,
//! освобождаются [`rc_free_string`]. Только функции с явным `catch_unwind`
//! преобразуют panic в документированный fallback только при сборке с
//! `panic = "unwind"`; это не гарантия восстановления во всех экспортированных
//! функциях. Некорректные указатели не могут быть проверены безопасно.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, Once};
use std::time::Duration;

use reality_core::app::api::Api;
use reality_core::app::config::{Config, InboundKind};
use reality_core::app::{events, App, Running};
use tokio::sync::broadcast::error::RecvError;

#[cfg(unix)]
type FfiTunFd = Arc<OwnedFd>;
#[cfg(not(unix))]
type FfiTunFd = i32;

/// Ещё одна ссылка на владельца дескриптора: на Unix это `Arc`, на остальных
/// системах — просто число (`Copy`), поэтому `clone_on_copy` здесь ожидаем.
#[allow(clippy::clone_on_copy)]
fn tun_fd_handle(fd: &Option<FfiTunFd>) -> Option<FfiTunFd> {
    fd.clone()
}

/// Запущенное ядро.
pub struct RcCore {
    rt: Option<tokio::runtime::Runtime>,
    _runtime_state: Box<dyn Send + Sync>,
    running: Option<Running>,
    api: Arc<Api>,
    /// Папка для относительных путей в настройках.
    base: PathBuf,
    /// Дескриптор TUN, если его дало приложение.
    tun_fd: Option<FfiTunFd>,
    events: Mutex<Option<CallbackTask>>,
    logs: Mutex<Option<CallbackTask>>,
}

struct CallbackState {
    closed: bool,
    active: usize,
}

/// Prevent callbacks from starting after unsubscribe/stop and wait for any
/// callback already running on a worker thread to return.
struct CallbackGate {
    state: Mutex<CallbackState>,
    quiescent: Condvar,
}

impl CallbackGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(CallbackState {
                closed: false,
                active: 0,
            }),
            quiescent: Condvar::new(),
        }
    }

    fn enter(&self) -> Option<CallbackLease<'_>> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return None;
        }
        state.active += 1;
        Some(CallbackLease { gate: self })
    }

    fn close(&self) {
        self.state.lock().unwrap().closed = true;
    }

    fn wait_quiescent(&self) {
        let mut state = self.state.lock().unwrap();
        while state.active != 0 {
            state = self.quiescent.wait(state).unwrap();
        }
    }

    fn close_and_wait(&self) {
        self.close();
        self.wait_quiescent();
    }

    fn leave(&self) {
        let mut state = self.state.lock().unwrap();
        state.active -= 1;
        if state.active == 0 {
            self.quiescent.notify_all();
        }
    }
}

struct CallbackLease<'a> {
    gate: &'a CallbackGate,
}

impl Drop for CallbackLease<'_> {
    fn drop(&mut self) {
        self.gate.leave();
    }
}

struct CallbackTask {
    task: tokio::task::JoinHandle<()>,
    gate: Arc<CallbackGate>,
}

impl CallbackTask {
    fn stop(self) {
        self.gate.close_and_wait();
        self.task.abort();
    }
}

static PROTECT_GATE: Mutex<Option<Arc<CallbackGate>>> = Mutex::new(None);
static CONNECTION_OWNER_GATE: Mutex<Option<Arc<CallbackGate>>> = Mutex::new(None);

fn stop_callback_task(slot: &Mutex<Option<CallbackTask>>) {
    let task = slot.lock().unwrap().take();
    if let Some(task) = task {
        task.stop();
    }
}

/// Обратный вызов с JSON-строкой (событие или строка журнала).
pub type RcCallback = Option<unsafe extern "C" fn(json: *const c_char, user: *mut c_void)>;

/// Стабильные значения [`rc_last_error_code`]. Не перенумеровывать;
/// новые категории добавлять только с новыми значениями.
pub const RC_ERROR_NONE: c_int = 0;
pub const RC_ERROR_INVALID_HANDLE: c_int = -1;
pub const RC_ERROR_CONFIGURATION: c_int = 1;
pub const RC_ERROR_IO: c_int = 2;
pub const RC_ERROR_BLOCKED: c_int = 3;
pub const RC_ERROR_PROTOCOL: c_int = 4;
pub const RC_ERROR_TLS: c_int = 5;
pub const RC_ERROR_DNS: c_int = 6;
pub const RC_ERROR_AUTHENTICATION: c_int = 7;
pub const RC_ERROR_INTERNAL: c_int = 255;

/// Защитить сокет ядра от TUN (Android: `VpnService.protect(fd)`);
/// вернуть 1 — защищён, 0 — нет.
pub type RcProtect = Option<unsafe extern "C" fn(fd: i64, user: *mut c_void) -> c_int>;

/// Владелец исходного TUN-потока: TCP=6/UDP=17, числовые SocketAddr.
/// Возвращает UID или -1, если ОС не установила владельца.
pub type RcConnectionOwner = Option<
    unsafe extern "C" fn(
        protocol: c_int,
        source: *const c_char,
        destination: *const c_char,
        user: *mut c_void,
    ) -> i64,
>;

/// Указатель приложения, который ядро только передаёт обратно.
#[derive(Clone, Copy)]
struct User(*mut c_void);
// SAFETY: ядро указатель не разыменовывает; потокобезопасность того, на
// что он указывает, — обещание приложения (описано в reality.h).
unsafe impl Send for User {}
unsafe impl Sync for User {}

impl User {
    /// Через метод, чтобы замыкание захватывало `User` целиком (а не
    /// поле-указатель, который не `Send`).
    fn ptr(self) -> *mut c_void {
        self.0
    }
}

fn set_error(error: *mut *mut c_char, msg: &str) {
    if !error.is_null() {
        let s = CString::new(msg.replace('\0', " ")).unwrap_or_default();
        // SAFETY: приложение передало место под указатель.
        unsafe { *error = s.into_raw() };
    }
}

/// Тело ошибки, как у API: `{"message": "…"}`.
fn message(msg: &str) -> Vec<u8> {
    serde_json::json!({ "message": msg })
        .to_string()
        .into_bytes()
}

fn to_c(s: &str) -> *mut c_char {
    CString::new(s.replace('\0', " "))
        .unwrap_or_default()
        .into_raw()
}

/// Строка C → &str; NULL — `None`.
unsafe fn arg<'a>(p: *const c_char) -> Result<Option<&'a str>, String> {
    if p.is_null() {
        return Ok(None);
    }
    // SAFETY: приложение передаёт строку с нулём в конце.
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map(Some)
        .map_err(|_| "строка не в UTF-8".to_string())
}

/// Журнал ядра — один раз на процесс (`RUST_LOG`, по умолчанию `info`),
/// с отдачей в [`rc_set_log_callback`]. Если приложение уже поставило
/// свой подписчик `tracing`, остаётся его.
fn init_logging() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            tracing_subscriber::EnvFilter::new("info,netstack_smoltcp=error,smoltcp=error")
        });
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(events::LogLayer)
            .try_init();
    });
}

/// Версия ядра (статическая строка, освобождать не нужно).
#[no_mangle]
pub extern "C" fn rc_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Проверить настройки без запуска входов и передачи дескриптора TUN.
/// Возвращает 1 при успехе, 0 при ошибке; текст с секретами не возвращается.
/// Это предварительная проверка, а не гарантия успешного rc_start.
///
/// # Safety
/// Строки — UTF-8 с нулём в конце. config не NULL; base_dir может быть NULL.
#[no_mangle]
pub unsafe extern "C" fn rc_validate(config: *const c_char, base_dir: *const c_char) -> c_int {
    catch_unwind(|| {
        let Some(text) = (unsafe { arg(config) }).ok().flatten() else {
            return 0;
        };
        let Ok(dir) = (unsafe { arg(base_dir) }) else {
            return 0;
        };
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(_) => return 0,
        };
        rt.block_on(async {
            let Ok(cfg) = parse_config(text, std::path::Path::new(dir.unwrap_or(".")), None) else {
                return 0;
            };
            c_int::from(App::build(&cfg).is_ok())
        })
    })
    .unwrap_or(0)
}

fn parse_config(
    text: &str,
    base: &std::path::Path,
    tun_fd: Option<FfiTunFd>,
) -> Result<Config, String> {
    #[cfg(unix)]
    let raw_fd = tun_fd.as_ref().map(|fd| {
        use std::os::fd::AsRawFd;
        fd.as_raw_fd()
    });
    #[cfg(not(unix))]
    let raw_fd = tun_fd;
    let mut cfg = Config::parse_at(text, base).map_err(|e| e.to_string())?;
    if let Some(fd) = raw_fd {
        let tun = cfg
            .inbounds
            .iter_mut()
            .find(|i| i.kind == InboundKind::Tun)
            .ok_or("дескриптор TUN передан, но в настройках нет входа tun")?;
        tun.tun_fd = Some(fd);
        #[cfg(unix)]
        {
            tun.tun_fd_owner = tun_fd.clone();
        }
    }
    Ok(cfg)
}

/// Запустить ядро.
///
/// - `config` — настройки текстом (JSON sing-box или Xray-core);
/// - `base_dir` — папка для относительных путей в них (NULL — текущая);
/// - `tun_fd` — дескриптор TUN от системы на Unix или -1 (тогда вход tun,
///   если он есть, создаёт интерфейс сам — нужны права); другие отрицательные
///   значения отклоняются, а на не-Unix системах принимается только -1;
/// - `error` — сюда при ошибке пишется её текст (освободить
///   [`rc_free_string`]), может быть NULL.
///
/// Возвращает ядро или NULL при ошибке.
///
/// # Safety
/// Строки — с нулём в конце; `error` — NULL или место под указатель.
#[no_mangle]
pub unsafe extern "C" fn rc_start(
    config: *const c_char,
    base_dir: *const c_char,
    tun_fd: c_int,
    error: *mut *mut c_char,
) -> *mut RcCore {
    // SAFETY: identical input and ownership contract.
    unsafe { start_impl(config, base_dir, tun_fd, error, None) }
}

struct InstanceHooks {
    protect: RcProtect,
    owner: RcConnectionOwner,
    user: *mut c_void,
}

struct HookGates([Option<Arc<CallbackGate>>; 2]);

impl Drop for HookGates {
    fn drop(&mut self) {
        for gate in self.0.iter().flatten() {
            gate.close_and_wait();
        }
    }
}

/// Start with private callbacks instead of process defaults, including during startup.
///
/// # Safety
/// Same ownership rules as rc_start. Both hooks must be thread-safe and return
/// promptly without re-entering the handle. Keep callbacks and user valid until
/// rc_stop returns, or until this call returns on startup failure.
#[no_mangle]
pub unsafe extern "C" fn rc_start_isolated(
    config: *const c_char,
    base_dir: *const c_char,
    tun_fd: c_int,
    protect: RcProtect,
    owner: RcConnectionOwner,
    user: *mut c_void,
    error: *mut *mut c_char,
) -> *mut RcCore {
    // SAFETY: the caller accepts the same contract plus the callback lifetimes.
    unsafe {
        start_impl(
            config,
            base_dir,
            tun_fd,
            error,
            Some(InstanceHooks {
                protect,
                owner,
                user,
            }),
        )
    }
}

unsafe fn start_impl(
    config: *const c_char,
    base_dir: *const c_char,
    tun_fd: c_int,
    error: *mut *mut c_char,
    hooks: Option<InstanceHooks>,
) -> *mut RcCore {
    if tun_fd < -1 {
        set_error(
            error,
            "tun_fd должен быть -1 или неотрицательным дескриптором",
        );
        return std::ptr::null_mut();
    }
    #[cfg(not(unix))]
    if tun_fd >= 0 {
        set_error(
            error,
            "готовый дескриптор TUN поддерживается только на Unix",
        );
        return std::ptr::null_mut();
    }
    // Владение переходит сразу: охранник закроет дескриптор на любом пути ошибки.
    #[cfg(unix)]
    let fd = (tun_fd >= 0).then(|| Arc::new(unsafe { OwnedFd::from_raw_fd(tun_fd) }));
    #[cfg(not(unix))]
    let fd = (tun_fd >= 0).then_some(tun_fd);
    let r = catch_unwind(AssertUnwindSafe(|| -> Result<RcCore, String> {
        init_logging();
        // SAFETY: обещание вызывающего (см. выше).
        let text = unsafe { arg(config) }?.ok_or("config — NULL")?;
        let base = PathBuf::from(unsafe { arg(base_dir) }?.unwrap_or("."));
        let cfg = parse_config(text, &base, tun_fd_handle(&fd))?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("reality-core")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let transport: Box<dyn Send + Sync> = if cfg.require_hybrid_tls {
            Box::new(
                reality_core::transport::bind_hybrid_runtime(rt.handle())
                    .ok_or("hybrid runtime already registered")?,
            )
        } else {
            Box::new(
                reality_core::transport::bind_runtime(rt.handle())
                    .ok_or("transport runtime already registered")?,
            )
        };
        let logs = events::bind_logs(rt.handle()).ok_or("log runtime already registered")?;
        let hooks = if let Some(hooks) = hooks {
            let (protect, p) = protect_hook(hooks.protect, hooks.user);
            let (owner, o) = connection_owner_hook(hooks.owner, hooks.user);
            let gates = HookGates([p, o]);
            let binding = reality_core::net_protect::bind_callbacks(rt.handle(), protect, owner)
                .ok_or("callback runtime already registered")?;
            Some((gates, binding))
        } else {
            None
        };
        let running = rt
            .block_on(async { App::build(&cfg)?.start().await })
            .map_err(|e| e.to_string())?;
        let api = Api::embedded(running.tracker().clone(), running.controller());
        Ok(RcCore {
            rt: Some(rt),
            _runtime_state: Box::new((hooks, transport, logs)),
            running: Some(running),
            api,
            base,
            tun_fd: fd,
            events: Mutex::new(None),
            logs: Mutex::new(None),
        })
    }));
    match r {
        Ok(Ok(core)) => Box::into_raw(Box::new(core)),
        Ok(Err(e)) => {
            set_error(error, &e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error(error, "внутренняя ошибка ядра (паника)");
            std::ptr::null_mut()
        }
    }
}

/// Неблокирующая проверка ошибки ядра; false остаётся до перезапуска.
/// Для NULL — 0. Вызовы с одним handle нужно сериализовать.
///
/// # Safety
/// `core` — живой handle из rc_start, с исключительным доступом на время вызова.
#[no_mangle]
pub unsafe extern "C" fn rc_is_alive(core: *mut RcCore) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(core) = (unsafe { core.as_mut() }) else {
            return 0;
        };
        c_int::from(core.running.as_mut().is_some_and(Running::is_alive))
    }))
    .unwrap_or(0)
}

fn error_code(error: &reality_core::Error) -> c_int {
    use reality_core::Error;
    match error {
        Error::InvalidUri(_) | Error::Config(_) | Error::Uuid(_) => RC_ERROR_CONFIGURATION,
        Error::Io(_) => RC_ERROR_IO,
        Error::Blocked => RC_ERROR_BLOCKED,
        Error::Tls(_) => RC_ERROR_TLS,
        Error::InvalidDnsName(_) => RC_ERROR_DNS,
        Error::Socks5AuthFailed => RC_ERROR_AUTHENTICATION,
        Error::UnsupportedAddressType(_)
        | Error::UnsupportedSocksVersion(_)
        | Error::UnsupportedSocksCommand(_)
        | Error::Socks5(_)
        | Error::Protocol(_) => RC_ERROR_PROTOCOL,
    }
}

/// Короткие статические сообщения: Display исходной ошибки может содержать
/// адреса, теги настроек и другие значения, которые не должны утекать в UI.
fn safe_error_message(error: &reality_core::Error) -> &'static str {
    use reality_core::Error;
    match error {
        Error::InvalidUri(_) | Error::Config(_) | Error::Uuid(_) => {
            "Configuration or startup error"
        }
        Error::Io(_) => "I/O error",
        Error::Blocked => "Connection blocked by routing policy",
        Error::Tls(_) => "TLS error",
        Error::InvalidDnsName(_) => "DNS name error",
        Error::Socks5AuthFailed => "Authentication failed",
        Error::UnsupportedAddressType(_)
        | Error::UnsupportedSocksVersion(_)
        | Error::UnsupportedSocksCommand(_)
        | Error::Socks5(_)
        | Error::Protocol(_) => "Network protocol or connection error",
    }
}

/// Возвращает стабильный код терминальной ошибки ядра: 0 — ошибки пока нет,
/// отрицательное значение — неверный handle, положительное — категория.
/// Сам текст подробной ошибки не раскрывается — см. [`rc_last_error_message`].
/// Ошибка опрашивается без ожидания и сохраняется для повторного чтения.
///
/// # Safety
/// `core` — живой handle из [`rc_start`]; вызовы с одним handle нужно
/// сериализовать. После [`rc_stop`] использовать handle нельзя.
#[no_mangle]
pub unsafe extern "C" fn rc_last_error_code(core: *mut RcCore) -> c_int {
    if core.is_null() {
        return RC_ERROR_INVALID_HANDLE;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees a live handle and serializes its operations.
        let Some(running) = (unsafe { &mut *core }).running.as_mut() else {
            return RC_ERROR_INVALID_HANDLE;
        };
        running
            .terminal_error()
            .map(error_code)
            .unwrap_or(RC_ERROR_NONE)
    }))
    .unwrap_or(RC_ERROR_INTERNAL)
}

/// Возвращает безопасное краткое описание последней терминальной ошибки.
/// Строка всегда принадлежит вызывающему и освобождается через
/// [`rc_free_string`]. При отсутствии ошибки возвращается пустая строка;
/// для NULL/неверного handle — `"Invalid core handle"`. Детали, содержащие
/// адреса, ссылки или значения конфигурации, намеренно не выдаются.
///
/// # Safety
/// `core` — живой handle из [`rc_start`]; вызовы с одним handle нужно
/// сериализовать. После [`rc_stop`] использовать handle нельзя.
#[no_mangle]
pub unsafe extern "C" fn rc_last_error_message(core: *mut RcCore) -> *mut c_char {
    if core.is_null() {
        return to_c("Invalid core handle");
    }
    let message = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees a live handle and serializes its operations.
        let Some(running) = (unsafe { &mut *core }).running.as_mut() else {
            return "Invalid core handle";
        };
        running
            .terminal_error()
            .map(safe_error_message)
            .unwrap_or("")
    }))
    .unwrap_or("Internal core error");
    to_c(message)
}

/// Остановить ядро и освободить его: входы закрываются; ядро снимает только
/// маршруты, которые само установило для TUN с `auto_route`. Для TUN с
/// дескриптором от системы маршрутами и kill switch управляет host-приложение.
/// Ожидает завершения уже выполняющихся event/log callbacks и запрещает новые
/// вызовы. Не вызывать для этого handle из самого callback. `core` после этого
/// недействителен. NULL — ничего.
///
/// # Safety
/// `core` — из [`rc_start`], остановлен ещё не был.
#[no_mangle]
pub unsafe extern "C" fn rc_stop(core: *mut RcCore) {
    if core.is_null() {
        return;
    }
    // SAFETY: указатель из rc_start, владение возвращается сюда.
    let mut core = unsafe { Box::from_raw(core) };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        for h in [&core.events, &core.logs] {
            stop_callback_task(h);
        }
        if let Some(rt) = core.rt.take() {
            {
                let _enter = rt.enter();
                drop(core.running.take());
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }));
}

/// Notify the core that the host operating system changed networks.
///
/// The core does not monitor platform connectivity itself. The host should
/// call this after a default-route, Wi-Fi/cellular, or VPN-underlay change.
/// Cached DNS/server addresses are invalidated and tracked TCP/UDP sessions
/// are cancelled; listeners and configuration stay in place. Returns 0 on
/// success, -1 for a null handle or an internal panic.
///
/// # Safety
/// `core` must be a live handle from [`rc_start`]. Calls on one handle must
/// be serialized with other FFI operations, including [`rc_stop`].
#[no_mangle]
pub unsafe extern "C" fn rc_network_changed(core: *mut RcCore) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees a live handle.
        let Some(core) = (unsafe { core.as_ref() }) else {
            return -1;
        };
        let Some(running) = core.running.as_ref() else {
            return -1;
        };
        // This call originates on the host thread, outside Tokio.
        let Some(rt) = core.rt.as_ref() else {
            return -1;
        };
        let _entered = rt.enter();
        running.network_changed();
        0
    }))
    .unwrap_or(-1)
}

/// Запрос к API ядра — те же пути и ответы, что по HTTP (Clash API и
/// свои: `GET /proxies`, `PUT /proxies/{группа}`, `PATCH /configs`,
/// `GET /connections`…). Вызов обращается к API напрямую, минуя HTTP-сервер и
/// проверку его токена; маршрут может инициировать сетевые операции. `body` —
/// NULL или JSON.
/// В `status` (если не NULL) пишется код ответа HTTP. Возвращает тело
/// ответа (JSON; пустая строка у 204) — освободить [`rc_free_string`].
///
/// # Safety
/// `core` — из [`rc_start`]; строки — с нулём в конце; `status` — NULL
/// или место под число.
#[no_mangle]
pub unsafe extern "C" fn rc_request(
    core: *mut RcCore,
    method: *const c_char,
    path: *const c_char,
    body: *const c_char,
    status: *mut c_int,
) -> *mut c_char {
    let r = catch_unwind(AssertUnwindSafe(|| -> (u16, Vec<u8>) {
        // SAFETY: обещание вызывающего.
        let Some(core) = (unsafe { core.as_ref() }) else {
            return (400, message("core — NULL"));
        };
        let (Ok(Some(method)), Ok(Some(path)), Ok(body)) =
            (unsafe { arg(method) }, unsafe { arg(path) }, unsafe {
                arg(body)
            })
        else {
            return (400, message("method и path обязательны, строки в UTF-8"));
        };
        let Some(rt) = &core.rt else {
            return (503, message("ядро остановлено"));
        };
        rt.block_on(core.api.local(method, path, body.unwrap_or("").as_bytes()))
    }));
    let (code, body) = r.unwrap_or_else(|_| (500, message("паника")));
    if !status.is_null() {
        // SAFETY: обещание вызывающего.
        unsafe { *status = c_int::from(code) };
    }
    to_c(&String::from_utf8_lossy(&body))
}

/// Применить новые настройки текстом без разрыва соединений (как
/// перечитывание). Возвращает JSON `{"notes": […]}` — что вступит в силу
/// только после перезапуска — или NULL при ошибке (текст — в `error`);
/// при ошибке работают прежние настройки.
///
/// # Safety
/// Как у [`rc_request`]; `error` — NULL или место под указатель.
#[no_mangle]
pub unsafe extern "C" fn rc_reload(
    core: *mut RcCore,
    config: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    let r = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        // SAFETY: обещание вызывающего.
        let core = unsafe { core.as_ref() }.ok_or("core — NULL")?;
        let text = unsafe { arg(config) }?.ok_or("config — NULL")?;
        // Тот же дескриптор TUN: вход TUN на ходу не меняется.
        let cfg = parse_config(text, &core.base, tun_fd_handle(&core.tun_fd))?;
        let (Some(rt), Some(running)) = (&core.rt, &core.running) else {
            return Err("ядро остановлено".into());
        };
        let notes = rt
            .block_on(running.reload(cfg))
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "notes": notes }).to_string())
    }));
    match r {
        Ok(Ok(s)) => to_c(&s),
        Ok(Err(e)) => {
            set_error(error, &e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error(error, "внутренняя ошибка ядра (паника)");
            std::ptr::null_mut()
        }
    }
}

/// Получать события ядра (те же, что поток `GET /events`: открытие и
/// закрытие соединений, переключение групп, подписки, перечитывание,
/// смена режима) — JSON-строкой в `cb` из фонового потока ядра.
/// `cb` = NULL — перестать. Строка действительна только во время вызова.
///
/// Замена или снятие callback ждёт текущий вызов; после возврата прежние `cb`
/// и `user` можно освободить. Callback не должен вызывать функции для того же
/// handle.
///
/// # Safety
/// `core` — из [`rc_start`]; `cb` и `user` живы, пока подписка активна.
#[no_mangle]
pub unsafe extern "C" fn rc_set_event_callback(
    core: *mut RcCore,
    cb: RcCallback,
    user: *mut c_void,
) -> c_int {
    // SAFETY: обещание вызывающего.
    let Some(core) = (unsafe { core.as_ref() }) else {
        return -1;
    };
    let (Some(rt), Some(running)) = (&core.rt, &core.running) else {
        return -1;
    };
    let mut slot = core.events.lock().unwrap();
    if let Some(t) = slot.take() {
        t.stop();
    }
    let Some(cb) = cb else {
        return 0;
    };
    let user = User(user);
    let gate = Arc::new(CallbackGate::new());
    let task_gate = gate.clone();
    // Подписка — сразу, до возврата: события после вызова не теряются.
    let mut l = running.tracker().events.subscribe();
    let task = rt.spawn(async move {
        loop {
            let json = match l.rx.recv().await {
                Ok(e) => serde_json::to_string(&*e).unwrap_or_default(),
                Err(RecvError::Lagged(n)) => {
                    serde_json::json!({ "type": "lagged", "skipped": n }).to_string()
                }
                Err(RecvError::Closed) => return,
            };
            call(cb, &json, user, &task_gate);
        }
    });
    *slot = Some(CallbackTask { task, gate });
    0
}

/// Получать журнал ядра не подробнее `level` (`debug`, `info`, `warning`,
/// `error`) — JSON `{"type": "info", "payload": "…"}` в `cb` из фонового
/// потока. `cb` = NULL — перестать.
///
/// Замена или снятие callback ждёт текущий вызов; после возврата прежние `cb`
/// и `user` можно освободить. Callback не должен вызывать функции для того же
/// handle.
///
/// # Safety
/// Как у [`rc_set_event_callback`]; `level` — NULL (`info`) или строка.
#[no_mangle]
pub unsafe extern "C" fn rc_set_log_callback(
    core: *mut RcCore,
    level: *const c_char,
    cb: RcCallback,
    user: *mut c_void,
) -> c_int {
    // SAFETY: обещание вызывающего.
    let Some(core) = (unsafe { core.as_ref() }) else {
        return -1;
    };
    let Some(rt) = &core.rt else {
        return -1;
    };
    let level = match unsafe { arg(level) } {
        Ok(l) => l.unwrap_or("info"),
        Err(_) => return -1,
    };
    let Some(min) = events::level_rank(level) else {
        return -1;
    };
    let mut slot = core.logs.lock().unwrap();
    if let Some(t) = slot.take() {
        t.stop();
    }
    let Some(cb) = cb else {
        return 0;
    };
    let user = User(user);
    let gate = Arc::new(CallbackGate::new());
    let task_gate = gate.clone();
    let mut l = {
        let _entered = rt.enter();
        events::subscribe_logs()
    };
    let task = rt.spawn(async move {
        loop {
            match l.rx.recv().await {
                Ok(line) if events::level_rank(line.level) >= Some(min) => {
                    let json = serde_json::to_string(&*line).unwrap_or_default();
                    call(cb, &json, user, &task_gate);
                }
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            }
        }
    });
    *slot = Some(CallbackTask { task, gate });
    0
}

fn call(
    cb: unsafe extern "C" fn(*const c_char, *mut c_void),
    json: &str,
    user: User,
    gate: &CallbackGate,
) {
    let Some(_lease) = gate.enter() else {
        return;
    };
    let Ok(s) = CString::new(json) else {
        return;
    };
    // SAFETY: обещание приложения из rc_set_*_callback.
    unsafe { cb(s.as_ptr(), user.ptr()) };
}

fn protect_hook(
    cb: RcProtect,
    user: *mut c_void,
) -> (
    Option<Arc<reality_core::net_protect::ProtectFn>>,
    Option<Arc<CallbackGate>>,
) {
    match cb {
        Some(cb) => {
            let user = User(user);
            let gate = Arc::new(CallbackGate::new());
            let callback_gate = gate.clone();
            let f = Arc::new(move |fd: i64| {
                let Some(_lease) = callback_gate.enter() else {
                    return false;
                };
                // SAFETY: обещание вызывающего (см. выше).
                unsafe { cb(fd, user.ptr()) != 0 }
            }) as Arc<reality_core::net_protect::ProtectFn>;
            (Some(f), Some(gate))
        }
        None => (None, None),
    }
}

/// Защищать каждый новый сокет ядра обратным вызовом (Android:
/// `VpnService.protect(fd)`), чтобы его трафик шёл мимо TUN. Вызывать до
/// [`rc_start`]; действует на весь процесс. `cb` = NULL — перестать. Замена
/// или снятие ждут уже выполняющийся вызов; после возврата прежние `cb` и
/// `user` можно освободить. Callback должен быстро вернуться и не вызывать
/// `rc_set_protect` повторно из самого себя.
///
/// # Safety
/// `cb` и `user` — живы, пока защита активна; `cb` вызывается из разных
/// потоков ядра.
#[no_mangle]
pub unsafe extern "C" fn rc_set_protect(cb: RcProtect, user: *mut c_void) {
    let (f, next_gate) = protect_hook(cb, user);
    let mut slot = PROTECT_GATE.lock().unwrap();
    let previous = slot.take();
    reality_core::net_protect::set_callback(f);
    *slot = next_gate;
    drop(slot);
    if let Some(previous) = previous {
        previous.close_and_wait();
    }
}

fn connection_owner_hook(
    cb: RcConnectionOwner,
    user: *mut c_void,
) -> (
    Option<Arc<reality_core::connection_owner::OwnerFn>>,
    Option<Arc<CallbackGate>>,
) {
    match cb {
        Some(cb) => {
            let user = User(user);
            let gate = Arc::new(CallbackGate::new());
            let callback_gate = gate.clone();
            let resolver = Arc::new(
                move |network, source: std::net::SocketAddr, destination: std::net::SocketAddr| {
                    let _lease = callback_gate.enter()?;
                    let protocol = match network {
                        reality_core::app::Network::Tcp => 6,
                        reality_core::app::Network::Udp => 17,
                    };
                    let source = CString::new(source.to_string()).ok()?;
                    let destination = CString::new(destination.to_string()).ok()?;
                    // SAFETY: время жизни и потокобезопасность гарантирует приложение.
                    let uid =
                        unsafe { cb(protocol, source.as_ptr(), destination.as_ptr(), user.ptr()) };
                    u32::try_from(uid).ok()
                },
            ) as Arc<reality_core::connection_owner::OwnerFn>;
            (Some(resolver), Some(gate))
        }
        None => (None, None),
    }
}

/// Установить доверенный resolver UID для новых TUN-потоков.
/// Вызывать до запуска; можно снять или заменить после начала работы.
/// Замена/снятие ждут уже выполняющиеся вызовы, затем позволяют освободить
/// старые `cb` и `user`. Callback не должен повторно вызывать эту функцию.
///
/// # Safety
/// `cb` и `user` живут, пока resolver активен.
/// Callback потокобезопасен, не блокирует и не переносит исключения через C ABI.
#[no_mangle]
pub unsafe extern "C" fn rc_set_connection_owner(cb: RcConnectionOwner, user: *mut c_void) {
    let (resolver, next_gate) = connection_owner_hook(cb, user);
    let mut slot = CONNECTION_OWNER_GATE.lock().unwrap();
    let previous = slot.take();
    reality_core::connection_owner::set_callback(resolver);
    *slot = next_gate;
    drop(slot);
    if let Some(previous) = previous {
        previous.close_and_wait();
    }
}

#[cfg(test)]
mod connection_owner_tests {
    use super::*;
    use reality_core::{app::Network, connection_owner};

    unsafe extern "C" fn owner(
        protocol: c_int,
        source: *const c_char,
        destination: *const c_char,
        user: *mut c_void,
    ) -> i64 {
        // SAFETY: строки предоставлены rc_set_connection_owner на время вызова.
        let source = unsafe { CStr::from_ptr(source) }.to_bytes();
        let destination = unsafe { CStr::from_ptr(destination) }.to_bytes();
        if protocol != 17 || source != b"[fd00::2]:32100" || destination != b"[fd00::3]:443" {
            return -1;
        }
        match user as usize {
            1 => 10001,
            2 => i64::MAX,
            3 => 0,
            _ => -1,
        }
    }

    #[test]
    fn isolated_hooks_follow_the_handle_and_survive_peer_stop() {
        use reality_core::net_protect;
        unsafe extern "C" fn protect(_: i64, user: *mut c_void) -> c_int {
            i32::from(user as usize == 1)
        }
        let config = CString::new(r#"{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let start = |id: usize| {
            // SAFETY: user is an integer token, never dereferenced.
            let handle = unsafe {
                rc_start_isolated(
                    config.as_ptr(),
                    std::ptr::null(),
                    -1,
                    Some(protect),
                    Some(owner),
                    id as *mut c_void,
                    std::ptr::null_mut(),
                )
            };
            assert!(!handle.is_null());
            handle
        };
        let check = |handle: *mut RcCore, expected, allowed| {
            // SAFETY: this test serializes calls on live handles.
            let rt = unsafe { &*handle }.rt.as_ref().unwrap();
            rt.block_on(async {
                assert_eq!(
                    connection_owner::resolve(
                        Network::Udp,
                        "[fd00::2]:32100".parse().unwrap(),
                        "[fd00::3]:443".parse().unwrap()
                    ),
                    expected
                );
                assert_eq!(
                    net_protect::udp_bind("127.0.0.1:0".parse().unwrap()).is_ok(),
                    allowed
                );
            });
        };
        let a = start(1);
        let b = start(3);
        check(a, Some(10001), true);
        check(b, Some(0), false);
        // SAFETY: each handle is stopped exactly once.
        unsafe { rc_stop(a) };
        check(b, Some(0), false);
        // SAFETY: b is still live.
        unsafe { rc_stop(b) };
    }

    #[test]
    fn ffi_owner_tuple_lifetime_uid_range_and_unset() {
        let source = "[fd00::2]:32100".parse().unwrap();
        let destination = "[fd00::3]:443".parse().unwrap();
        for (user, expected) in [(0, None), (1, Some(10001)), (2, None), (3, Some(0))] {
            // SAFETY: статический callback не разыменовывает тестовый указатель.
            unsafe { rc_set_connection_owner(Some(owner), user as *mut c_void) };
            assert_eq!(
                connection_owner::resolve(Network::Udp, source, destination),
                expected
            );
        }
        // SAFETY: ядер и конкурентных callback в этом тесте нет.
        unsafe { rc_set_connection_owner(None, std::ptr::null_mut()) };
        assert_eq!(
            connection_owner::resolve(Network::Tcp, source, destination),
            None
        );
    }
}

/// Windows: каталог для файла блокировки `auto_route` — запись в него
/// только у SYSTEM и администраторов. Без него вход TUN с `auto_route` на
/// Windows не запускается (с готовым дескриптором TUN не нужен). Вызывать
/// до [`rc_start`], один раз; на других системах ничего не делает.
/// 0 — успех, -1 — `dir` NULL или не UTF-8.
///
/// # Safety
/// `dir` — NULL или строка с нулём в конце.
#[no_mangle]
pub unsafe extern "C" fn rc_set_lock_dir(dir: *const c_char) -> c_int {
    if dir.is_null() {
        return -1;
    }
    // SAFETY: обещание вызывающего (см. выше).
    match unsafe { CStr::from_ptr(dir) }.to_str() {
        Ok(d) => {
            reality_core::app::tun::route::set_lock_dir(PathBuf::from(d));
            0
        }
        Err(_) => -1,
    }
}

/// Освободить строку, которую вернула библиотека. NULL — ничего.
///
/// # Safety
/// `s` — из этой библиотеки и ещё не освобождена.
#[no_mangle]
pub unsafe extern "C" fn rc_free_string(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: строка создана CString::into_raw в этой библиотеке.
        drop(unsafe { CString::from_raw(s) });
    }
}

#[cfg(test)]
mod health_tests {
    use std::ffi::CString;

    #[test]
    fn sdk_runtime_isolates_pools_on_host_network_change_and_stop() {
        use reality_core::transport::h2pool::{self, Limits};
        use std::{future::Future, pin::Pin, ptr};

        #[derive(Clone)]
        struct Sender(u8);
        impl h2pool::Sender for Sender {
            fn ready(self) -> Pin<Box<dyn Future<Output = Result<Self, String>> + Send>> {
                Box::pin(async move { Ok(self) })
            }
        }
        let cfg = CString::new(r#"{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let start = || {
            // SAFETY: cfg lives through the call and no external fd is supplied.
            let core = unsafe { super::rc_start(cfg.as_ptr(), ptr::null(), -1, ptr::null_mut()) };
            assert!(!core.is_null());
            core
        };
        let a = start();
        let b = start();
        let pooled = |core: *mut super::RcCore, id| {
            // SAFETY: this test serializes calls on both live handles.
            let rt = unsafe { &*core }.rt.as_ref().unwrap();
            rt.block_on(async move {
                tokio::spawn(async move {
                    h2pool::acquire("same-key", &Limits::UNLIMITED, move || {
                        Box::pin(
                            async move { Ok((Sender(id), Box::pin(std::future::pending()) as _)) },
                        )
                    })
                    .await
                    .unwrap()
                    .sender()
                    .0
                })
                .await
                .unwrap()
            })
        };
        assert_eq!(pooled(a, 1), 1);
        assert_eq!(pooled(b, 2), 2);
        // SAFETY: both handles are live and used sequentially until stopped.
        unsafe {
            assert_eq!(super::rc_network_changed(a), 0);
            assert_eq!(pooled(a, 3), 3);
            assert_eq!(pooled(b, 4), 2);
            super::rc_stop(a);
            assert_eq!(pooled(b, 5), 2);
            super::rc_stop(b);
        }
    }

    #[test]
    fn hybrid_config_cannot_be_downgraded_by_reload() {
        use std::ptr::{null, null_mut};
        let cfg = |required: bool| {
            CString::new(
                serde_json::json!({
                    "require_hybrid_tls": required,
                    "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":0}],
                    "outbounds":[{"type":"direct","tag":"direct"}]
                })
                .to_string(),
            )
            .unwrap()
        };
        let strict = cfg(true);
        // SAFETY: strings live through each call and the handle is serialized.
        unsafe {
            let core = super::rc_start(strict.as_ptr(), null(), -1, null_mut());
            assert!(!core.is_null());
            let rt = (&*core).rt.as_ref().unwrap();
            assert!(rt.block_on(async { reality_core::transport::hybrid_required() }));
            let mut err = null_mut();
            assert!(super::rc_reload(core, cfg(false).as_ptr(), &mut err).is_null());
            assert!(!err.is_null());
            super::rc_free_string(err);
            let notes = super::rc_reload(core, strict.as_ptr(), null_mut());
            assert!(!notes.is_null());
            super::rc_free_string(notes);
            assert!(rt.block_on(async { reality_core::transport::hybrid_required() }));
            super::rc_stop(core);
        }
    }

    #[test]
    fn null_handle_is_not_alive() {
        assert_eq!(unsafe { super::rc_is_alive(std::ptr::null_mut()) }, 0);
        assert_eq!(
            unsafe { super::rc_last_error_code(std::ptr::null_mut()) },
            super::RC_ERROR_INVALID_HANDLE
        );
        let message = unsafe { super::rc_last_error_message(std::ptr::null_mut()) };
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(message) }
                .to_str()
                .unwrap(),
            "Invalid core handle"
        );
        unsafe { super::rc_free_string(message) };
    }

    #[test]
    fn terminal_error_mapping_is_stable_and_redacted() {
        use reality_core::Error;

        let protocol = Error::Protocol("uuid=secret server=secret.example".into());
        assert_eq!(super::error_code(&protocol), super::RC_ERROR_PROTOCOL);
        assert_eq!(
            super::safe_error_message(&protocol),
            "Network protocol or connection error"
        );

        let config = Error::Config("token=secret-value".into());
        assert_eq!(super::error_code(&config), super::RC_ERROR_CONFIGURATION);
        assert_eq!(
            super::safe_error_message(&config),
            "Configuration or startup error"
        );
        assert_eq!(
            super::error_code(&Error::InvalidUri("uuid=secret".into())),
            super::RC_ERROR_CONFIGURATION
        );
        assert_eq!(
            super::error_code(&Error::Uuid(
                uuid::Uuid::parse_str("not-a-uuid").unwrap_err()
            )),
            super::RC_ERROR_CONFIGURATION
        );

        let io = Error::Io(std::io::Error::other("127.0.0.1:1234"));
        assert_eq!(super::error_code(&io), super::RC_ERROR_IO);
        assert_eq!(super::safe_error_message(&io), "I/O error");

        assert_eq!(super::error_code(&Error::Blocked), super::RC_ERROR_BLOCKED);
        assert_eq!(
            super::error_code(&Error::Socks5AuthFailed),
            super::RC_ERROR_AUTHENTICATION
        );
        assert_eq!(
            super::error_code(&Error::Tls(rustls::Error::General("secret".into()))),
            super::RC_ERROR_TLS
        );
        let invalid_dns =
            rustls_pki_types::ServerName::try_from("bad..name".to_owned()).unwrap_err();
        assert_eq!(
            super::error_code(&Error::InvalidDnsName(invalid_dns)),
            super::RC_ERROR_DNS
        );
        assert_eq!(
            super::safe_error_message(&Error::InvalidDnsName(
                rustls_pki_types::ServerName::try_from("bad..name".to_owned()).unwrap_err()
            )),
            "DNS name error"
        );
        assert_eq!(
            super::error_code(&Error::UnsupportedAddressType(9)),
            super::RC_ERROR_PROTOCOL
        );
        assert_eq!(
            super::error_code(&Error::UnsupportedSocksVersion(4)),
            super::RC_ERROR_PROTOCOL
        );
        assert_eq!(
            super::error_code(&Error::UnsupportedSocksCommand(9)),
            super::RC_ERROR_PROTOCOL
        );
        assert_eq!(
            super::error_code(&Error::Socks5("secret".into())),
            super::RC_ERROR_PROTOCOL
        );
        assert_eq!(
            super::safe_error_message(&Error::Tls(rustls::Error::General("secret".into()))),
            "TLS error"
        );
    }

    #[test]
    fn validation_rejects_invalid_input_without_returning_config_values() {
        assert_eq!(
            unsafe { super::rc_validate(std::ptr::null(), std::ptr::null()) },
            0
        );
        let invalid = CString::new("{not-json-secret}").unwrap();
        assert_eq!(
            unsafe { super::rc_validate(invalid.as_ptr(), std::ptr::null()) },
            0
        );
        let invalid_utf8 = [0xffu8, 0];
        assert_eq!(
            unsafe { super::rc_validate(invalid_utf8.as_ptr().cast(), std::ptr::null()) },
            0
        );
    }

    #[test]
    fn validation_does_not_open_listener_and_health_accepts_live_handle() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let preflight = CString::new(serde_json::json!({
            "inbounds": [{"type":"mixed", "listen":"127.0.0.1", "listen_port":occupied.local_addr().unwrap().port()}],
            "outbounds": [{"type":"direct", "tag":"direct"}]
        }).to_string()).unwrap();
        assert_eq!(
            unsafe { super::rc_validate(preflight.as_ptr(), std::ptr::null()) },
            1
        );
        let config = CString::new(r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        assert_eq!(
            unsafe { super::rc_validate(config.as_ptr(), std::ptr::null()) },
            1
        );
        let core =
            unsafe { super::rc_start(config.as_ptr(), std::ptr::null(), -1, std::ptr::null_mut()) };
        assert!(!core.is_null());
        assert_eq!(unsafe { super::rc_is_alive(core) }, 1);
        assert_eq!(
            unsafe { super::rc_last_error_code(core) },
            super::RC_ERROR_NONE
        );
        let message = unsafe { super::rc_last_error_message(core) };
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(message) }.to_bytes(), b"");
        unsafe { super::rc_free_string(message) };
        unsafe { super::rc_stop(core) };
    }
}

#[cfg(test)]
mod callback_gate_tests {
    use super::CallbackGate;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn closing_gate_waits_for_running_callback_and_rejects_new_calls() {
        let gate = Arc::new(CallbackGate::new());
        let active = gate.enter().expect("gate should initially be open");
        gate.close();
        assert!(gate.enter().is_none(), "closed gate must reject callbacks");

        let (done_tx, done_rx) = mpsc::channel();
        let waiter = Arc::clone(&gate);
        let thread = std::thread::spawn(move || {
            waiter.wait_quiescent();
            done_tx.send(()).unwrap();
        });

        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(active);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("close must return after the callback exits");
        thread.join().unwrap();
        assert!(gate.enter().is_none());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tun_fd_ownership_tests {
    use super::rc_start;
    use std::{ffi::CString, fs::File, os::fd::AsRawFd, path::PathBuf};

    #[test]
    fn rc_start_closes_system_tun_fd_when_config_parse_fails() {
        const F_DUPFD_CLOEXEC: std::ffi::c_int = 1030;
        unsafe extern "C" {
            fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
        }

        let source = File::open("/dev/null").unwrap();
        // Allocate well above normal test descriptors so another parallel test
        // is unlikely to reuse this number before the assertion below.
        let fd = unsafe { fcntl(source.as_raw_fd(), F_DUPFD_CLOEXEC, 10_000) };
        assert!(fd >= 0, "could not allocate an isolated test descriptor");
        drop(source);
        let config = CString::new("{invalid json").unwrap();
        let base = CString::new(".").unwrap();
        let mut error = std::ptr::null_mut();
        let core = unsafe { rc_start(config.as_ptr(), base.as_ptr(), fd, &mut error) };
        assert!(core.is_null());
        assert!(!error.is_null());
        let open = PathBuf::from(format!("/proc/self/fd/{fd}")).exists();
        assert!(
            !open,
            "rc_start leaked the TUN descriptor on a parse failure"
        );
        unsafe { super::rc_free_string(error) };
    }
}
