// SPDX-License-Identifier: GPL-3.0-or-later
//! reality_core — ядро клиента VLESS(+REALITY).
//!
//! Что где (подробно — README.md и PLAN.md в корне репозитория):
//!   `vless`       — разбор vless://-ссылки, протокол VLESS (TCP и UDP),
//!                   XTLS Vision (`vless::vision`)
//!   `transport`   — общая TransportConfig, TCP (+TLS или REALITY),
//!                   WebSocket, gRPC; `raw` — сокет с выдачей по одному
//!                   TLS-рекорду для Vision
//!   `reality`     — REALITY: SessionId, проверка сертификата (HMAC и
//!                   ML-DSA-65), хук в ClientHello патченного rustls
//!   `fingerprint` — ClientHello как у Chrome 133, разбор, JA3/JA4
//!   `trojan`      — протокол Trojan (поверх тех же транспортов)
//!   `hysteria2`   — URI, TCP и UDP через QUIC, интеграция экспериментальная
//!   `shadowsocks_protocol` — общий код классического AEAD и SIP022
//!   `socks5`      — локальный SOCKS5: CONNECT, UDP ASSOCIATE, логин/пароль
//!   `relay`       — двусторонний релей, один буфер на направление
//!   `app`         — клиент целиком: входы (SOCKS5/HTTP/DNS/TUN) →
//!                   маршрутизатор → выходы, свой DNS, файл настроек
//!   `net_protect` — метка исходящих сокетов, чтобы они шли мимо TUN
//!
//! Домен назначения может передаваться прокси. Где выполняется разрешение,
//! зависит от правил маршрутизации, выхода и настроек DNS. Имена серверов
//! транспорта и DNS-запросы приложений могут использовать разные резолверы.

// unwrap/expect в продуктовом коде — только с обоснованием (#[allow] с
// reason): новые не появляются незаметно. Блокировки — через
// unwrap_or_else(PoisonError::into_inner): паника в одной задаче не
// отравляет общие данные для остальных.
#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

pub mod app;
pub mod connection_owner;
pub mod error;
pub mod fingerprint;
pub mod fsutil;
pub mod hostname;
pub mod http1;
#[cfg(feature = "hysteria2")]
pub mod hysteria2;
#[cfg(feature = "hysteria2")]
pub(crate) mod hysteria2_obfs;
#[cfg(feature = "hysteria2")]
mod hysteria2_socket;
#[allow(
    dead_code,
    reason = "Hysteria transport is implemented in stages before production factory wiring"
)]
#[cfg(feature = "hysteria2")]
pub(crate) mod hysteria2_transport;
#[allow(
    dead_code,
    reason = "Hysteria UDP relay is implemented before production factory wiring"
)]
#[cfg(feature = "hysteria2")]
pub(crate) mod hysteria2_udp;
pub mod net_protect;
#[cfg(feature = "openvpn")]
pub mod openvpn;
pub mod reality;
pub mod redact;
pub mod relay;
#[cfg(feature = "shadowsocks")]
pub(crate) mod shadowsocks_protocol;
pub mod socks5;
pub mod transport;
pub mod trojan;
pub mod vless;
#[cfg(feature = "vmess")]
pub mod vmess;
#[cfg(feature = "wireguard")]
pub mod wireguard;

pub use error::{Error, Result};

#[cfg(not(feature = "shadowsocks"))]
mod shadowsocks_protocol {
    pub(crate) fn uri_from_fields(_: &str, _: u16, _: &str, _: &str) -> crate::Result<String> {
        Err(crate::Error::Config(
            "protocol disabled at build time: shadowsocks".into(),
        ))
    }
}
