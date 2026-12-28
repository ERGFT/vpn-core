// SPDX-License-Identifier: GPL-3.0-or-later
//! XHTTP configuration, validation and request settings.
use crate::error::{Error, Result};
use crate::fingerprint::Browser;
use crate::transport::browser_headers::{headers as browser_headers, Variant};
use crate::transport::{h2pool, NetworkType, Security, TransportConfig};
use rand::RngExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    PacketUp,
    StreamUp,
    StreamOne,
}

/// Диапазон `from..=to` (как `Int32Range` у Xray: число или строка "a-b").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    pub(super) const fn fixed(v: u32) -> Self {
        Range { from: v, to: v }
    }

    pub fn rand(&self) -> u32 {
        if self.from >= self.to {
            self.from
        } else {
            rand::rng().random_range(self.from..=self.to)
        }
    }

    fn parse(key: &str, v: &serde_json::Value) -> Result<Self> {
        let bad = || {
            Error::InvalidUri(format!(
                "xhttp extra: {key} должен быть числом или строкой \"от-до\", а не {v}"
            ))
        };
        let (a, b) = match v {
            serde_json::Value::Number(n) => {
                let x = n.as_u64().ok_or_else(bad)?;
                (x, x)
            }
            serde_json::Value::String(s) => {
                let s = s.trim();
                match s.split_once('-') {
                    Some((a, b)) => (
                        a.trim().parse::<u64>().map_err(|_| bad())?,
                        b.trim().parse::<u64>().map_err(|_| bad())?,
                    ),
                    None => {
                        let x = s.parse::<u64>().map_err(|_| bad())?;
                        (x, x)
                    }
                }
            }
            _ => return Err(bad()),
        };
        let (a, b) = (a.min(u32::MAX as u64) as u32, b.min(u32::MAX as u64) as u32);
        Ok(Range {
            from: a.min(b),
            to: a.max(b),
        })
    }
}

/// Всё, что нужно для построения запросов xhttp, — разобрано из ссылки
/// один раз.
#[derive(Debug, Clone)]
pub struct XhttpSettings {
    pub mode: Mode,
    /// HTTP/1.1 (иначе h2 или h3).
    pub http11: bool,
    /// HTTP/3 поверх QUIC (`alpn=h3`, только `security=tls`).
    pub h3: bool,
    /// `https` в `Referer` и в URI запросов h2.
    pub https: bool,
    /// Заголовок `Host` / `:authority` (без порта — как у Xray).
    pub host: String,
    /// Путь с ведущим и завершающим `/`.
    pub path: String,
    /// Query из `path=` (без `?`), может быть пустым.
    pub query: String,
    /// Заголовки запроса без `Referer`/`Content-Type`/`Content-Length`.
    pub headers: Vec<(String, String)>,
    pub padding: Range,
    pub no_grpc_header: bool,
    pub max_post: Range,
    pub min_interval_ms: Range,
    pub method: String,
    /// Переиспользование HTTP/2-соединений (`xmux`).
    pub xmux: h2pool::Limits,
    /// Отдельная конфигурация потока скачивания (`downloadSettings`).
    pub(super) download: Option<Box<DownloadSettings>>,
}

#[derive(Debug, Clone)]
pub(super) struct DownloadSettings {
    pub(super) cfg: TransportConfig,
    pub(super) http: XhttpSettings,
}

impl DownloadSettings {
    fn parse(
        cfg: &TransportConfig,
        upload: &XhttpSettings,
        value: &serde_json::Value,
    ) -> Result<Self> {
        let invalid =
            |message: String| Error::InvalidUri(format!("xhttp: downloadSettings: {message}"));
        let fields = value
            .as_object()
            .ok_or_else(|| invalid("ожидался JSON-объект".into()))?;
        for key in fields.keys() {
            if !matches!(
                key.as_str(),
                "address"
                    | "port"
                    | "network"
                    | "security"
                    | "tlsSettings"
                    | "realitySettings"
                    | "xhttpSettings"
                    | "sockopt"
            ) {
                return Err(invalid(format!("поле {key} пока не поддерживается")));
            }
        }
        if fields.get("sockopt").is_some_and(|v| !v.is_null()) {
            let empty = fields
                .get("sockopt")
                .and_then(serde_json::Value::as_object)
                .is_some_and(serde_json::Map::is_empty);
            if !empty {
                return Err(invalid(
                    "sockopt пока не поддерживается; уберите его или оставьте пустым".into(),
                ));
            }
        }

        let network = fields
            .get("network")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("network должен быть равен \"xhttp\"".into()))?;
        if network != "xhttp" {
            return Err(invalid(format!(
                "network={network} не поддерживается (пока только xhttp)"
            )));
        }
        let address = fields
            .get("address")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.host)
            .to_string();
        if !crate::http1::request_part_ok(&address) {
            return Err(invalid(
                "address содержит управляющие символы или пробелы".into(),
            ));
        }
        let port = match fields.get("port") {
            None | Some(serde_json::Value::Null) => cfg.port,
            Some(v) => v
                .as_u64()
                .filter(|n| (1..=u16::MAX as u64).contains(n))
                .map(|n| n as u16)
                .ok_or_else(|| invalid("port должен быть числом от 1 до 65535".into()))?,
        };
        let security = match fields.get("security").and_then(serde_json::Value::as_str) {
            Some("none") => Security::None,
            Some("tls") => Security::Tls,
            Some("reality") => Security::Reality,
            Some(other) => {
                return Err(invalid(format!(
                    "security={other} не поддерживается (none, tls или reality)"
                )))
            }
            None => return Err(invalid("укажите security: none, tls или reality".into())),
        };

        let mut download_cfg = cfg.clone();
        download_cfg.host = address;
        download_cfg.port = port;
        download_cfg.security = security;
        download_cfg.network = NetworkType::Xhttp;
        download_cfg
            .raw_params
            .insert("type".into(), "xhttp".into());
        download_cfg.raw_params.insert(
            "security".into(),
            match security {
                Security::None => "none",
                Security::Tls => "tls",
                Security::Reality => "reality",
            }
            .into(),
        );

        let tls_settings = fields.get("tlsSettings");
        let reality_settings = fields.get("realitySettings");
        match security {
            Security::None => {
                if tls_settings.is_some_and(|v| !v.is_null())
                    || reality_settings.is_some_and(|v| !v.is_null())
                {
                    return Err(invalid(
                        "tlsSettings/realitySettings нельзя задавать с security=none".into(),
                    ));
                }
                download_cfg.sni = None;
                download_cfg.raw_params.remove("sni");
                download_cfg.raw_params.remove("alpn");
            }
            Security::Tls => {
                if reality_settings.is_some_and(|v| !v.is_null()) {
                    return Err(invalid(
                        "realitySettings нельзя задавать с security=tls".into(),
                    ));
                }
                let mut alpn = None;
                if let Some(v) = tls_settings.filter(|v| !v.is_null()) {
                    let m = v
                        .as_object()
                        .ok_or_else(|| invalid("tlsSettings должен быть объектом".into()))?;
                    for key in m.keys() {
                        if !matches!(key.as_str(), "serverName" | "alpn") {
                            return Err(invalid(format!(
                                "tlsSettings.{key} пока не поддерживается"
                            )));
                        }
                    }
                    if let Some(v) = m.get("serverName") {
                        let name = v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                            invalid("tlsSettings.serverName должен быть непустой строкой".into())
                        })?;
                        download_cfg.sni = Some(name.to_string());
                        download_cfg
                            .raw_params
                            .insert("sni".into(), name.to_string());
                    } else {
                        download_cfg.sni = None;
                        download_cfg.raw_params.remove("sni");
                    }
                    if let Some(v) = m.get("alpn") {
                        let values = v.as_array().ok_or_else(|| {
                            invalid("tlsSettings.alpn должен быть массивом строк".into())
                        })?;
                        let values: Vec<String> = values
                            .iter()
                            .map(|x| {
                                x.as_str()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                                    .ok_or_else(|| {
                                        invalid(
                                            "tlsSettings.alpn должен быть массивом непустых строк"
                                                .into(),
                                        )
                                    })
                            })
                            .collect::<Result<_>>()?;
                        if values.is_empty()
                            || values
                                .iter()
                                .any(|x| !matches!(x.as_str(), "h2" | "http/1.1" | "h3"))
                        {
                            return Err(invalid(
                                "tlsSettings.alpn поддерживает только h2, http/1.1 и h3".into(),
                            ));
                        }
                        if values.iter().any(|x| x == "h3") && values.len() != 1 {
                            return Err(invalid(
                                "tlsSettings.alpn=h3 должен быть единственным значением".into(),
                            ));
                        }
                        alpn = Some(values);
                    }
                } else {
                    download_cfg.sni = None;
                    download_cfg.raw_params.remove("sni");
                }
                if let Some(values) = alpn {
                    download_cfg
                        .raw_params
                        .insert("alpn".into(), values.join(","));
                } else {
                    download_cfg.raw_params.remove("alpn");
                }
            }
            Security::Reality => {
                if tls_settings.is_some_and(|v| !v.is_null()) {
                    return Err(invalid(
                        "tlsSettings нельзя задавать с security=reality".into(),
                    ));
                }
                let m = reality_settings
                    .and_then(serde_json::Value::as_object)
                    .ok_or_else(|| invalid("realitySettings должен быть объектом".into()))?;
                for key in m.keys() {
                    if !matches!(key.as_str(), "serverName" | "publicKey" | "shortId") {
                        return Err(invalid(format!(
                            "realitySettings.{key} пока не поддерживается"
                        )));
                    }
                }
                let name = m
                    .get("serverName")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid("realitySettings.serverName обязателен".into()))?;
                let public_key = m
                    .get("publicKey")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid("realitySettings.publicKey обязателен".into()))?;
                let short_id = m
                    .get("shortId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if short_id.len() > 16
                    || short_id.len() % 2 != 0
                    || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(invalid(
                        "realitySettings.shortId должен быть hex-строкой до 16 символов".into(),
                    ));
                }
                download_cfg.sni = Some(name.to_string());
                download_cfg
                    .raw_params
                    .insert("sni".into(), name.to_string());
                download_cfg
                    .raw_params
                    .insert("pbk".into(), public_key.to_string());
                download_cfg
                    .raw_params
                    .insert("sid".into(), short_id.to_string());
                download_cfg.reality_params()?;
                download_cfg.raw_params.remove("alpn");
            }
        }

        let xhttp = fields
            .get("xhttpSettings")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| invalid("xhttpSettings должен быть объектом".into()))?;
        for key in xhttp.keys() {
            if !matches!(key.as_str(), "host" | "path") {
                return Err(invalid(format!(
                    "xhttpSettings.{key} пока не поддерживается"
                )));
            }
        }
        let path = xhttp
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(cfg.path());
        let normalize_path = |v: &str| {
            let (p, q) = v.split_once('?').unwrap_or((v, ""));
            let mut p = if p.starts_with('/') {
                p.to_string()
            } else {
                format!("/{p}")
            };
            if !p.ends_with('/') {
                p.push('/');
            }
            (p, q.to_string())
        };
        let (path, query) = normalize_path(path);
        let (upload_path, upload_query) = normalize_path(cfg.path());
        if path != upload_path || query != upload_query {
            return Err(invalid(
                "xhttpSettings.path должен совпадать с path основного канала".into(),
            ));
        }
        let host = xhttp
            .get("host")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if security == Security::None {
                    download_cfg.host.clone()
                } else {
                    download_cfg.effective_sni().to_string()
                }
            });
        if !crate::http1::request_part_ok(&host) {
            return Err(invalid(
                "xhttpSettings.host содержит управляющие символы или пробелы".into(),
            ));
        }
        let alpn = download_cfg.alpn();
        let http11 = match security {
            Security::None => true,
            Security::Reality => false,
            Security::Tls => {
                matches!(alpn.as_deref(), Some([one]) if one.as_slice() == b"http/1.1")
            }
        };
        let h3 = matches!(alpn.as_deref(), Some([one]) if one.as_slice() == b"h3");
        if h3 && security != Security::Tls {
            return Err(invalid("HTTP/3 требует security=tls".into()));
        }
        let mut http = upload.clone();
        http.host = host;
        http.path = path;
        http.query = query;
        http.https = security != Security::None;
        http.http11 = http11;
        http.h3 = h3;
        http.download = None;
        Ok(Self {
            cfg: download_cfg,
            http,
        })
    }
}

/// `xmux` по умолчанию — как у Xray, когда в настройках его нет.
pub const XMUX_DEFAULT: h2pool::Limits = h2pool::Limits {
    max_concurrency: Range { from: 16, to: 32 },
    max_connections: 0,
    max_reuse: Range { from: 0, to: 0 },
    max_requests: Range { from: 600, to: 900 },
    max_age_secs: Range {
        from: 1800,
        to: 3000,
    },
};

fn parse_xmux(v: &serde_json::Value) -> Result<h2pool::Limits> {
    let m = match v {
        serde_json::Value::Null => return Ok(XMUX_DEFAULT),
        serde_json::Value::Object(m) => m,
        _ => {
            return Err(Error::InvalidUri(
                "xhttp extra: xmux должен быть объектом".into(),
            ))
        }
    };
    let zero = Range { from: 0, to: 0 };
    let mut l = h2pool::Limits {
        max_concurrency: zero,
        max_connections: 0,
        max_reuse: zero,
        max_requests: zero,
        max_age_secs: zero,
    };
    let mut any = false;
    for (k, v) in m {
        let r = Range::parse(k, v)?;
        any |= r.to != 0;
        match k.as_str() {
            "maxConcurrency" => l.max_concurrency = r,
            "maxConnections" => l.max_connections = r.rand(),
            "cMaxReuseTimes" => l.max_reuse = r,
            "hMaxRequestTimes" => l.max_requests = r,
            "hMaxReusableSecs" => l.max_age_secs = r,
            "hKeepAlivePeriod" => {}
            other => {
                tracing::warn!(key = %other, "xhttp extra: xmux: неизвестный параметр, пропущен")
            }
        }
    }
    if !any {
        return Ok(XMUX_DEFAULT);
    }
    if l.max_concurrency.to != 0 && l.max_connections != 0 {
        return Err(Error::InvalidUri(
            "xhttp extra: xmux: maxConnections и maxConcurrency вместе не задаются (как у Xray)"
                .into(),
        ));
    }
    Ok(l)
}

impl XhttpSettings {
    pub fn from_config(cfg: &TransportConfig) -> Result<Self> {
        let extra: serde_json::Map<String, serde_json::Value> = match cfg.raw_params.get("extra") {
            Some(s) if !s.trim().is_empty() => match serde_json::from_str(s) {
                Ok(serde_json::Value::Object(m)) => m,
                Ok(_) => {
                    return Err(Error::InvalidUri(
                        "xhttp: extra= должен быть JSON-объектом".into(),
                    ))
                }
                Err(e) => {
                    return Err(Error::InvalidUri(format!(
                        "xhttp: extra= не разбирается как JSON: {e}"
                    )))
                }
            },
            _ => serde_json::Map::new(),
        };

        let mut padding = Range {
            from: 100,
            to: 1000,
        };
        let mut no_grpc_header = false;
        let mut max_post = Range::fixed(1_000_000);
        let mut min_interval_ms = Range::fixed(30);
        let mut method = "POST".to_string();
        let mut user_headers: Vec<(String, String)> = Vec::new();
        let mut has_download_settings = false;
        let mut xmux = XMUX_DEFAULT;

        for (k, v) in &extra {
            let non_default_str = |allowed: &[&str]| -> bool {
                match v.as_str() {
                    Some(s) => !allowed.contains(&s),
                    None => !v.is_null(),
                }
            };
            match k.as_str() {
                "headers" => {
                    let m = v.as_object().ok_or_else(|| {
                        Error::InvalidUri("xhttp extra: headers должен быть объектом".into())
                    })?;
                    for (hk, hv) in m {
                        if hk.eq_ignore_ascii_case("host") {
                            return Err(Error::InvalidUri(
                                "xhttp extra: headers не может содержать host (задайте host=)"
                                    .into(),
                            ));
                        }
                        let hv = hv.as_str().ok_or_else(|| {
                            Error::InvalidUri(format!(
                                "xhttp extra: значение заголовка {hk} должно быть строкой"
                            ))
                        })?;
                        user_headers.push((canonical_header(hk), hv.to_string()));
                    }
                }
                "xPaddingBytes" => {
                    let r = Range::parse(k, v)?;
                    if r.to != 0 {
                        if r.from == 0 {
                            return Err(Error::InvalidUri(
                                "xhttp extra: xPaddingBytes нельзя отключить".into(),
                            ));
                        }
                        padding = r;
                    }
                }
                "noGRPCHeader" => no_grpc_header = v.as_bool().unwrap_or(false),
                "scMaxEachPostBytes" => {
                    let r = Range::parse(k, v)?;
                    if r.to != 0 {
                        if r.from == 0 {
                            return Err(Error::InvalidUri(
                                "xhttp extra: scMaxEachPostBytes должен быть больше 0".into(),
                            ));
                        }
                        max_post = r;
                    }
                }
                "scMinPostsIntervalMs" => {
                    let r = Range::parse(k, v)?;
                    if r.to != 0 {
                        min_interval_ms = r;
                    }
                }
                "uplinkHTTPMethod" => {
                    let m = v.as_str().unwrap_or("").trim().to_ascii_uppercase();
                    if m == "GET" {
                        return Err(Error::InvalidUri(
                            "xhttp: uplinkHTTPMethod=GET (данные в заголовках/cookie) не поддерживается"
                                .into(),
                        ));
                    }
                    if !m.is_empty() {
                        method = m;
                    }
                }
                "xPaddingObfsMode" => {
                    if v.as_bool().unwrap_or(false) {
                        return Err(Error::InvalidUri(
                            "xhttp: xPaddingObfsMode не поддерживается".into(),
                        ));
                    }
                }
                "sessionIDPlacement" | "seqPlacement" => {
                    if non_default_str(&["", "path"]) {
                        return Err(Error::InvalidUri(format!(
                            "xhttp: {k}={v} не поддерживается (только path)"
                        )));
                    }
                }
                "uplinkDataPlacement" => {
                    if non_default_str(&["", "auto", "body"]) {
                        return Err(Error::InvalidUri(format!(
                            "xhttp: uplinkDataPlacement={v} не поддерживается (только body)"
                        )));
                    }
                }
                "downloadSettings" => has_download_settings = !v.is_null(),
                "xmux" => xmux = parse_xmux(v)?,
                // Серверные или не влияющие на формат настройки, а также
                // то, что Xray берёт не из extra (host/path/mode).
                "noSSEHeader"
                | "scMaxBufferedPosts"
                | "scStreamUpServerSecs"
                | "serverMaxHeaderBytes"
                | "host"
                | "path"
                | "mode"
                | "xPaddingKey"
                | "xPaddingHeader"
                | "xPaddingPlacement"
                | "xPaddingMethod"
                | "sessionIDKey"
                | "seqKey"
                | "uplinkDataKey"
                | "uplinkChunkSize"
                | "sessionIDTable"
                | "sessionIDLength" => {
                    tracing::debug!(key = %k, "xhttp extra: параметр не влияет на этого клиента");
                }
                other => {
                    tracing::warn!(key = %other, "xhttp extra: неизвестный параметр, пропущен")
                }
            }
        }
        let https = cfg.security != Security::None;
        let alpn = cfg.alpn();
        let wants_h3 = alpn
            .as_deref()
            .is_some_and(|a| matches!(a, [one] if one.as_slice() == b"h3"));
        if wants_h3 && cfg.security != Security::Tls {
            return Err(Error::InvalidUri(
                "xhttp: HTTP/3 (alpn=h3) — только с security=tls (REALITY работает поверх TCP)"
                    .into(),
            ));
        }
        let h3 = wants_h3;
        let http11 = match cfg.security {
            Security::None => true,
            Security::Reality => false,
            Security::Tls => {
                matches!(alpn.as_deref(), Some([one]) if one.as_slice() == b"http/1.1")
            }
        };

        let mode = match cfg.raw_params.get("mode").map(|s| s.as_str()).unwrap_or("") {
            "" | "auto" => {
                if cfg.security == Security::Reality && !has_download_settings {
                    Mode::StreamOne
                } else if cfg.security == Security::Reality {
                    Mode::StreamUp
                } else {
                    Mode::PacketUp
                }
            }
            "packet-up" => Mode::PacketUp,
            "stream-up" => Mode::StreamUp,
            "stream-one" => Mode::StreamOne,
            other => {
                return Err(Error::InvalidUri(format!(
                    "xhttp: mode={other} неизвестен (auto, packet-up, stream-up, stream-one)"
                )))
            }
        };
        if http11 && mode != Mode::PacketUp {
            return Err(Error::InvalidUri(format!(
                "xhttp: режим {mode:?} через HTTP/1.1 не поддерживается — используйте \
                 mode=packet-up или h2 (security=tls без alpn=http/1.1, либо reality)"
            )));
        }
        if has_download_settings && mode == Mode::StreamOne {
            return Err(Error::InvalidUri(
                "xhttp: mode=stream-one не совместим с downloadSettings; используйте stream-up или packet-up".into(),
            ));
        }

        // Host: host= > SNI (для tls/reality) > адрес сервера.
        let host = match cfg.raw_params.get("host") {
            Some(h) if !h.is_empty() => h.clone(),
            _ if cfg.security != Security::None => cfg.effective_sni().to_string(),
            _ => cfg.host.clone(),
        };

        let raw_path = cfg.path();
        let (p, q) = raw_path.split_once('?').unwrap_or((raw_path, ""));
        let mut path = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        if !path.ends_with('/') {
            path.push('/');
        }

        // Заголовки: пользовательские; если User-Agent не задан (или
        // задан как "chrome") — поверх заголовки Chrome, как у Xray
        // (`TryDefaultHeadersWith(header, "fetch")`).
        let ua = user_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.clone());
        // User-Agent не задан — заголовки браузера из fp=; «chrome»,
        // «firefox», «safari» — заголовки этого браузера.
        let browser = match ua.as_deref() {
            None => Some(cfg.browser),
            Some("chrome") => Some(Browser::Chrome),
            Some("firefox") => Some(Browser::Firefox),
            Some("safari") => Some(Browser::Safari),
            Some(_) => None,
        };
        let headers = if let Some(b) = browser {
            let defaults = browser_headers(b, Variant::Fetch);
            let mut h: Vec<(String, String)> = user_headers
                .into_iter()
                .filter(|(k, _)| !defaults.iter().any(|(c, _)| c.eq_ignore_ascii_case(k)))
                .collect();
            h.extend(defaults.into_iter().map(|(k, v)| (k.to_string(), v)));
            h
        } else {
            user_headers
        };

        // HTTP/1.1-запрос собирается `format!`: перевод строки в
        // host/path/query (после percent-decoding) или в значении
        // пользовательского заголовка добавил бы в запрос свои строки.
        if !crate::http1::request_part_ok(&host)
            || !crate::http1::request_part_ok(&path)
            || !crate::http1::request_part_ok(q)
        {
            return Err(Error::InvalidUri(
                "xhttp: host/path содержит управляющие символы или пробелы".into(),
            ));
        }
        for (k, v) in &headers {
            if !crate::http1::header_value_ok(k) || !crate::http1::header_value_ok(v) {
                return Err(Error::InvalidUri(format!(
                    "xhttp: заголовок «{k}» содержит управляющие символы"
                )));
            }
        }

        let mut settings = XhttpSettings {
            mode,
            http11,
            h3,
            https,
            host,
            path,
            query: q.to_string(),
            headers,
            padding,
            no_grpc_header,
            max_post,
            min_interval_ms,
            method,
            xmux,
            download: None,
        };
        if let Some(download) = extra.get("downloadSettings").filter(|v| !v.is_null()) {
            settings.download = Some(Box::new(DownloadSettings::parse(cfg, &settings, download)?));
        }
        Ok(settings)
    }

    /// Путь запроса: базовый путь, затем session и seq (если есть), затем
    /// query из `path=`.
    pub fn url_path(&self, session: Option<&str>, seq: Option<u64>) -> String {
        let mut p = self.path.clone();
        if let Some(s) = session {
            p.push_str(s);
            if let Some(n) = seq {
                p.push('/');
                p.push_str(&n.to_string());
            }
        }
        if !self.query.is_empty() {
            p.push('?');
            p.push_str(&self.query);
        }
        p
    }

    /// `Referer: <scheme>://<host><path>?x_padding=XXX…` — так Xray прячет
    /// padding; сервер проверяет длину.
    pub fn referer(&self) -> String {
        format!(
            "{}://{}{}?x_padding={}",
            if self.https { "https" } else { "http" },
            self.host,
            self.path,
            "X".repeat(self.padding.rand() as usize)
        )
    }

    /// Заголовки конкретного запроса. `stream_body` — потоковый POST
    /// (stream-up/one): к нему `Content-Type: application/grpc`.
    pub fn request_headers(&self, stream_body: bool) -> Vec<(String, String)> {
        let mut h = self.headers.clone();
        h.push(("Referer".into(), self.referer()));
        if stream_body && !self.no_grpc_header {
            h.push(("Content-Type".into(), "application/grpc".into()));
        }
        h
    }

    pub(super) fn authority_uri(&self, path: &str) -> String {
        format!(
            "{}://{}{}",
            if self.https { "https" } else { "http" },
            self.host,
            path
        )
    }
}

/// `x-foo-bar` → `X-Foo-Bar`, как `http.Header.Add` в Go.
fn canonical_header(k: &str) -> String {
    let mut out = String::with_capacity(k.len());
    let mut upper = true;
    for c in k.chars() {
        if upper {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
        upper = c == '-';
    }
    out
}
