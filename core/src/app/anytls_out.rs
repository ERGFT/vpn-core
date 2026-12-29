// SPDX-License-Identifier: GPL-3.0-or-later
//! One AnyTLS session per TCP connection. No shared server-controlled state.
use super::{
    outbound::{Outbound, OutboundCapabilities},
    vless_out::DIAL_TIMEOUT,
    Metadata,
};
use crate::{
    transport::{tcp_tls, TransportConfig},
    Error, Result,
};
use anytls::{PaddingFactory, Session, StreamIo};
use bytes::Bytes;
use futures_util::{
    future::BoxFuture,
    stream::{self, BoxStream},
    StreamExt,
};
use reality_net::{AsyncStream, UdpSession};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::RwLock,
};

pub struct AnytlsOutbound {
    tag: String,
    config: TransportConfig,
    password: zeroize::Zeroizing<String>,
}
impl AnytlsOutbound {
    pub fn from_link(tag: impl Into<String>, link: &str) -> Result<Self> {
        let invalid = || Error::Config("AnyTLS: invalid URI or unsupported option".into());
        let mut url = url::Url::parse(link).map_err(|_| invalid())?;
        if url.scheme() != "anytls"
            || url.password().is_some()
            || url.username().is_empty()
            || !matches!(url.path(), "" | "/")
            || url.port() == Some(0)
        {
            return Err(invalid());
        }
        let password = zeroize::Zeroizing::new(
            percent_encoding::percent_decode_str(url.username())
                .decode_utf8()
                .map_err(|_| invalid())?
                .into_owned(),
        );
        url.set_username("").map_err(|_| invalid())?;
        if url.port().is_none() {
            url.set_port(Some(443)).map_err(|_| invalid())?;
        }
        let mut seen = false;
        for (k, v) in url.query_pairs() {
            if k != "sni" || seen || v.is_empty() {
                return Err(invalid());
            }
            seen = true;
        }
        url.query_pairs_mut().append_pair("security", "tls");
        let config = TransportConfig::from_url(&url)?;
        Ok(Self {
            tag: tag.into(),
            config,
            password,
        })
    }
    pub fn with_roots(mut self, roots: rustls::RootCertStore) -> Self {
        self.config.ca_roots = Some(Arc::new(roots));
        self
    }
    async fn open(&self, meta: &Metadata) -> Result<Box<dyn AsyncStream>> {
        if matches!(&meta.target,reality_net::Address::Domain(s) if s.is_empty() || s.len()>255) {
            return Err(Error::Protocol("AnyTLS: invalid target".into()));
        }
        let mut tls = tcp_tls::connect_tls(&self.config).await?;
        let padding = PaddingFactory::new(anytls::DEFAULT_SCHEME)
            .ok_or_else(|| Error::Protocol("AnyTLS: invalid default settings".into()))?;
        // sing-box consumes the authentication prefix from the first TLS read.
        // Buffer the library's separate digest, length and payload writes.
        let mut auth = zeroize::Zeroizing::new(Vec::new());
        anytls::write_auth(&mut *auth, &self.password, &padding).await?;
        tls.write_all(&auth).await?;
        tls.flush().await?;
        let guard = Guard(Session::new_client(
            1,
            Box::new(tls),
            Arc::new(RwLock::new(padding)),
            1,
            anytls::DEFAULT_MAX_SESSION_AGE,
        ));
        guard.0.run().await?;
        let mut writer = StreamIo::new(guard.0.open_stream().await?);
        let mut address = bytes::BytesMut::new();
        crate::trojan::encode_addr(&mut address, &meta.target, meta.port);
        writer.write_all(&address).await?;
        writer.flush().await?;
        // Own the read buffer across Pending. A caller may retry the same read
        // with a smaller buffer, including after a cancelled select branch.
        let chunks = stream::try_unfold(writer.stream(), |s| async move {
            let mut buf = vec![0; 16384];
            let n = s.read(&mut buf).await?;
            buf.truncate(n);
            Ok::<_, io::Error>((n > 0).then_some((Bytes::from(buf), s)))
        })
        .fuse()
        .boxed();
        Ok(Box::new(Relay {
            writer,
            chunks,
            input: Bytes::new(),
            _guard: guard,
        }))
    }
}

struct Guard(Arc<Session>);
impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let session = self.0.clone();
            runtime.spawn(async move {
                let _ = session.shutdown().await;
            });
        }
    }
}

struct Relay {
    writer: StreamIo,
    chunks: BoxStream<'static, io::Result<Bytes>>,
    input: Bytes,
    _guard: Guard,
}
impl AsyncRead for Relay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.input.is_empty() {
            let Some(frame) = ready!(self.chunks.poll_next_unpin(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.input = frame?;
        }
        let n = buf.remaining().min(self.input.len());
        buf.put_slice(&self.input.split_to(n));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Relay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, &buf[..buf.len().min(16384)])
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}
impl Outbound for AnytlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn clash_type(&self) -> &'static str {
        "AnyTLS"
    }
    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::TCP
    }
    fn server(&self) -> Option<(String, u16)> {
        Some((self.config.host.clone(), self.config.port))
    }
    fn connect<'a>(&'a self, meta: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move {
            tokio::time::timeout(DIAL_TIMEOUT, self.open(meta))
                .await
                .map_err(|_| Error::Protocol("AnyTLS: dial timed out".into()))?
        })
    }
    fn udp<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>> {
        Box::pin(async {
            Err(Error::Protocol(
                "AnyTLS: UDP over TCP is unsupported".into(),
            ))
        })
    }
}
