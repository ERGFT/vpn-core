// SPDX-License-Identifier: GPL-3.0-or-later
//! Immutable for the lifetime of a dedicated runtime and its private pools.
use std::sync::{Arc, LazyLock, OnceLock};

use reality_transport::runtime::RuntimeLocal;
use rustls::{crypto::aws_lc_rs, NamedGroup, ProtocolVersion};

use crate::error::{Error, Result};

static REQUIRED: LazyLock<RuntimeLocal<OnceLock<()>>> = LazyLock::new(Default::default);

/// Register a fresh, dedicated runtime before creating any clients. This
/// includes bind_runtime's isolated pools. Keep the guard through shutdown.
/// Only transports using this crate's TLS and QUIC builders are covered.
pub fn bind_hybrid_runtime(handle: &tokio::runtime::Handle) -> Option<impl Send + Sync + 'static> {
    let pools = super::bind_runtime(handle)?;
    let policy = REQUIRED.bind(handle)?;
    let _entered = handle.enter();
    REQUIRED.current().set(()).ok()?;
    Some((pools, policy))
}

/// True inside a runtime registered with [bind_hybrid_runtime].
pub fn hybrid_required() -> bool {
    REQUIRED.current().get().is_some()
}

pub(super) fn provider() -> rustls::crypto::CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    if hybrid_required() {
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    }
    provider
}

pub(super) fn builder() -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>>
{
    rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Protocol(format!("TLS 1.3: {e}")))
}

pub(super) fn check(session: &rustls::ClientConnection) -> Result<()> {
    let group = session.negotiated_key_exchange_group().map(|g| g.name());
    let version = session.protocol_version();
    tracing::debug!(?version, ?group, "negotiated TLS key exchange");
    if hybrid_required()
        && (version != Some(ProtocolVersion::TLSv1_3) || group != Some(NamedGroup::X25519MLKEM768))
    {
        return Err(Error::Protocol("TLS requires X25519MLKEM768".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{quic, tcp_tls};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    async fn handshake(hybrid_server: bool) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut server = aws_lc_rs::default_provider();
        server.kx_groups = vec![if hybrid_server {
            aws_lc_rs::kx_group::X25519MLKEM768
        } else {
            aws_lc_rs::kx_group::X25519
        }];
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(server))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let expected = hybrid_server || !hybrid_required();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server.clone()));
        let (a, b) = tokio::io::duplex(65536);
        let (client, _) = tokio::join!(
            tcp_tls::dns_tls_over(a, "localhost", Some(roots.clone()), vec![]),
            acceptor.accept(b)
        );
        assert_eq!(client.is_ok(), expected);
        if let Ok(stream) = client {
            let group = stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name();
            assert_eq!(
                group,
                if hybrid_server {
                    NamedGroup::X25519MLKEM768
                } else {
                    NamedGroup::X25519
                }
            );
        }

        server.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server)).unwrap();
        let listener = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let cfg = quic::client_config(Some(roots), vec![b"h3".to_vec()]).unwrap();
        let connect = endpoint
            .connect_with(cfg, listener.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client, _) = tokio::join!(connect, async { listener.accept().await.unwrap().await });
        assert_eq!(client.is_ok(), expected);
    }

    #[test]
    fn hybrid_policy_is_private_and_enforced_for_tls_and_quic() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let strict = runtime();
        let compatible = runtime();
        let _guard = bind_hybrid_runtime(strict.handle()).unwrap();
        for (rt, required) in [(&strict, true), (&compatible, false)] {
            rt.block_on(async {
                assert_eq!(hybrid_required(), required);
                for hybrid in [true, false] {
                    tokio::time::timeout(std::time::Duration::from_secs(10), handshake(hybrid))
                        .await
                        .unwrap();
                }
            });
        }
    }
}
