// SPDX-License-Identifier: GPL-3.0-or-later
pub mod browser_headers;
pub mod browser_mimic;
pub mod config;
pub use reality_transport::fragment;
pub mod grpc;
pub use reality_transport::h2pool;
pub mod httpupgrade;
pub mod noise;
pub mod quic;
pub(crate) mod scope;
pub use reality_transport::raw;
pub mod tcp_tls;
mod tls_policy;
#[cfg(all(test, feature = "multi-tunnel"))]
pub(crate) fn test_tls_client(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    Ok(tls_policy::builder()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}
pub use tls_policy::{bind_hybrid_runtime, hybrid_required};
pub mod ws;
pub mod xhttp;
mod xhttp_settings;

pub use tcp_tls::{
    connect_and_handshake, connect_tls, connect_tls_capturing_client_hello, connect_tls_with_alpn,
    connect_tls_with_roots, CapturingTlsStream, SecureStream, TcpVlessStream, TlsBoxedStream,
};

pub use crate::vless::dial::{dial, dial_config};

use crate::error::Result;

pub use config::{NetworkType, RealityParams, Security, TransportConfig};

/// Bind private HTTP pools and server addresses before starting a dedicated
/// runtime's first client. Keep the guard alive through shutdown. A second
/// registration for the same runtime is rejected.
pub fn bind_runtime(handle: &tokio::runtime::Handle) -> Option<impl Send + Sync + 'static> {
    Some((
        h2pool::bind_runtime(handle)?,
        tcp_tls::bind_runtime(handle)?,
    ))
}

pub use reality_net::AsyncStream;

/// Поднять транспорт из ссылки (TLS/REALITY и ws, grpc, httpupgrade,
/// xhttp) без заголовка VLESS — для других протоколов поверх тех же
/// транспортов (Trojan).
pub async fn open(cfg: &TransportConfig) -> Result<Box<dyn AsyncStream>> {
    Ok(match cfg.network {
        NetworkType::Tcp => {
            Box::new(tcp_tls::connect_tls_by_security(cfg, tcp_tls::default_alpn(cfg)).await?)
        }
        NetworkType::Ws => Box::new(ws::connect_ws(cfg).await?),
        NetworkType::Grpc => Box::new(grpc::connect_grpc(cfg).await?),
        NetworkType::HttpUpgrade => Box::new(httpupgrade::connect_httpupgrade(cfg).await?),
        NetworkType::Xhttp => Box::new(xhttp::connect_xhttp(cfg).await?),
    })
}
