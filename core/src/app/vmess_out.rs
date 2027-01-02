// SPDX-License-Identifier: GPL-3.0-or-later
//! Modern VMess AEAD. One stream per TCP connection or UDP destination.
use super::{
    outbound::{Outbound, OutboundCapabilities, Packet, UdpSession, UDP_IDLE},
    vless_out::DIAL_TIMEOUT,
    Metadata,
};
use crate::{
    error::{Error, Result},
    transport::{self, AsyncStream},
    vmess::{
        aead,
        body::{BodyChunkCodec, BodyCipher, MAX_CHUNK_PLAINTEXT},
        header::{self, Command, Security},
        response, Cipher, VmessConfig,
    },
};
use bytes::{Buf, Bytes};
use futures_util::{
    future::BoxFuture,
    stream::{self, BoxStream},
    StreamExt,
};
use reality_net::Address;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};

pub struct VmessOutbound {
    tag: String,
    cfg: Arc<VmessConfig>,
}
impl VmessOutbound {
    pub fn from_link(tag: impl Into<String>, link: &str) -> Result<Self> {
        Ok(Self {
            tag: tag.into(),
            cfg: Arc::new(VmessConfig::parse(link)?),
        })
    }
}

type Frames = BoxStream<'static, Result<Vec<u8>>>;
struct Reader {
    wire: tokio::io::ReadHalf<Box<dyn AsyncStream>>,
    keys: Option<aead::SessionKeys>,
    codec: BodyChunkCodec,
}

impl Reader {
    async fn next(mut self) -> Result<Option<(Vec<u8>, Self)>> {
        if let Some(keys) = self.keys.take() {
            let mut field = vec![0; 18];
            self.wire.read_exact(&mut field).await?;
            let len = aead::response_header_wire_len(&keys, &field)?;
            field.resize(len, 0);
            self.wire.read_exact(&mut field[18..]).await?;
            let (plain, _) = aead::open_response_header(&keys, &field)?;
            let (header, used) = response::decode_response_header(&plain, keys.response_header)?;
            if used != plain.len() || header.command.is_some() {
                return Err(Error::Protocol("VMess: unsupported response header".into()));
            }
        }
        let n = usize::from(self.wire.read_u16().await?);
        if !(16..=MAX_CHUNK_PLAINTEXT + 16).contains(&n) {
            return Err(Error::Protocol("VMess: invalid frame length".into()));
        }
        let mut frame = vec![0; n + 2];
        frame[..2].copy_from_slice(&(n as u16).to_be_bytes());
        self.wire.read_exact(&mut frame[2..]).await?;
        let (data, _) = self.codec.open_chunk(&frame)?;
        Ok((!data.is_empty()).then_some((data, self)))
    }
}

struct Tunnel {
    frames: Frames,
    wire: tokio::io::WriteHalf<Box<dyn AsyncStream>>,
    codec: BodyChunkCodec,
    output: Bytes,
    input: Bytes,
    closing: bool,
}

impl Tunnel {
    async fn open(cfg: &VmessConfig, dst: &Address, port: u16, command: Command) -> Result<Self> {
        tokio::time::timeout(DIAL_TIMEOUT, async {
            let mut wire = transport::open(&cfg.transport).await?;
            let (security, cipher) = match cfg.cipher {
                Cipher::Auto | Cipher::Aes128Gcm => (Security::Aes128Gcm, BodyCipher::Aes128Gcm),
                Cipher::Chacha20Poly1305 => {
                    (Security::Chacha20Poly1305, BodyCipher::Chacha20Poly1305)
                }
            };
            let address = match dst {
                Address::Ipv4(v) => header::Address::Ipv4(*v),
                Address::Ipv6(v) => header::Address::Ipv6(*v),
                Address::Domain(v) => header::Address::Domain(v.clone()),
            };
            let keys = aead::session_keys(rand::random(), rand::random(), rand::random());
            let request = header::RequestHeader {
                request_body_iv: keys.request_body_iv,
                request_body_key: keys.request_body_key,
                response_header: keys.response_header,
                options: 1,
                security,
                command,
                destination: Some((address, port)),
                padding: Vec::new(),
            };
            let key = zeroize::Zeroizing::new(aead::command_key(&cfg.id));
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Protocol("VMess: invalid system time".into()))?;
            let auth = aead::create_auth_id(&key, now.as_secs(), rand::random());
            let plain = zeroize::Zeroizing::new(header::encode_request_header(&request)?);
            wire.write_all(&aead::seal_header(&key, &auth, &rand::random(), &plain)?)
                .await?;
            wire.flush().await?;
            let (rx, tx) = tokio::io::split(wire);
            let codec =
                BodyChunkCodec::new(cipher, keys.request_body_key, keys.request_body_iv, None);
            let reader = Reader {
                wire: rx,
                codec: BodyChunkCodec::new(
                    cipher,
                    keys.response_body_key,
                    keys.response_body_iv,
                    None,
                ),
                keys: Some(keys),
            };
            Ok(Self {
                frames: stream::try_unfold(reader, Reader::next).fuse().boxed(),
                wire: tx,
                codec,
                output: Bytes::new(),
                input: Bytes::new(),
                closing: false,
            })
        })
        .await
        .map_err(|_| Error::Protocol("VMess: dial timed out".into()))?
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.output.is_empty() {
            let n = ready!(Pin::new(&mut self.wire).poll_write(cx, &self.output))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.drain(cx))?;
        let n = buf.len().min(MAX_CHUNK_PLAINTEXT);
        self.output = self
            .codec
            .seal_chunk(&buf[..n])
            .map_err(io::Error::other)?
            .into();
        // Forward immediately when possible. Keep any unwritten tail until
        // the next write, flush, read or shutdown.
        if let Poll::Ready(result) = self.drain(cx) {
            result?
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.wire).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            ready!(self.drain(cx))?;
            self.output = self.codec.seal_chunk(&[]).map_err(io::Error::other)?.into();
            self.closing = true;
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut self.wire).poll_shutdown(cx)
    }
}
impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.output.is_empty() {
            if let Poll::Ready(result) = self.drain(cx) {
                result?
            }
        }
        if self.input.is_empty() {
            let Some(frame) = ready!(self.frames.poll_next_unpin(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.input = frame.map_err(io::Error::other)?.into();
        }
        let n = self.input.len().min(buf.remaining());
        buf.put_slice(&self.input.split_to(n));
        Poll::Ready(Ok(()))
    }
}

// The VMess UDP request header binds one destination for its entire life.
// Keep a bounded set of independent flows per application association.
type Dest = (Address, u16);
struct Udp {
    cfg: Arc<VmessConfig>,
    flows: Mutex<std::collections::HashMap<Dest, mpsc::Sender<Vec<u8>>>>,
    replies: mpsc::Sender<Packet>,
    rx: Mutex<mpsc::Receiver<Packet>>,
}

impl UdpSession for Udp {
    fn send(&self, dst: Address, port: u16, data: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if data.is_empty() || data.len() > MAX_CHUNK_PLAINTEXT {
                return Err(Error::Protocol("VMess: invalid UDP payload size".into()));
            }
            let mut flows = self.flows.lock().await;
            flows.retain(|_, tx| !tx.is_closed());
            let key = (dst, port);
            if let Some(tx) = flows.get(&key) {
                let _ = tx.try_send(data);
                return Ok(());
            }
            if flows.len() >= 32 {
                return Ok(());
            }
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
            flows.insert(key.clone(), tx);
            let cfg = self.cfg.clone();
            let replies = self.replies.clone();
            crate::transport::scope::spawn(async move {
                let (addr, port) = key;
                let flow = async {
                    let mut tunnel = Tunnel::open(&cfg, &addr, port, Command::Udp).await?;
                    tunnel.write_all(&data).await?;
                    tunnel.flush().await?;
                    loop {
                        tokio::select! {
                            packet=rx.recv()=>{
                                let Some(bytes)=packet else{break};
                                tunnel.write_all(&bytes).await?;
                                tunnel.flush().await?;
                            }
                            response=tunnel.frames.next()=>{
                                let Some(bytes)=response else{break};
                                let _=replies.try_send((addr.clone(),port,bytes?));
                            }
                            _=tokio::time::sleep(UDP_IDLE)=>break,
                        }
                    }
                    Ok::<_, Error>(())
                };
                tokio::select! {
                    _=replies.closed()=>{},
                    result=flow=>if let Err(error)=result{tracing::debug!(%error,"VMess UDP flow closed")},
                }
            });
            Ok(())
        })
    }
    fn recv(&self) -> BoxFuture<'_, Result<Option<Packet>>> {
        Box::pin(async move { Ok(self.rx.lock().await.recv().await) })
    }
}
impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn clash_type(&self) -> &'static str {
        "VMess"
    }
    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::TCP_UDP
    }
    fn server(&self) -> Option<(String, u16)> {
        Some((self.cfg.transport.host.clone(), self.cfg.transport.port))
    }
    fn connect<'a>(&'a self, meta: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move {
            Ok(
                Box::new(Tunnel::open(&self.cfg, &meta.target, meta.port, Command::Tcp).await?)
                    as Box<dyn AsyncStream>,
            )
        })
    }
    fn udp<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>> {
        Box::pin(async move {
            let (replies, rx) = mpsc::channel(64);
            Ok(Arc::new(Udp {
                cfg: self.cfg.clone(),
                flows: Mutex::new(Default::default()),
                replies,
                rx: Mutex::new(rx),
            }) as Arc<dyn UdpSession>)
        })
    }
}
