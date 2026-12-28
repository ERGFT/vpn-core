// SPDX-License-Identifier: GPL-3.0-or-later
//! VLESS request setup over established transport channels.
use super::{protocol::encode_request_with_flow, vision::VisionStream, Flow, VlessConfig};
use super::{vless_connect, Address, Command, VlessStream};
use crate::error::{Error, Result};
use crate::transport::grpc::{connect_grpc, GrpcStream};
use crate::transport::httpupgrade::{connect_httpupgrade, HttpUpgradeVlessStream};
use crate::transport::ws::{connect_ws, WsVlessStream};
use crate::transport::xhttp::{connect_xhttp, XhttpStream};
use crate::transport::TransportConfig;
use crate::transport::{
    tcp_tls::{connect_secure, default_alpn, SecureStream},
    AsyncStream, NetworkType, Security,
};
use uuid::Uuid;

/// Полное открытие соединения Этапа 4 (WS): TCP -> TLS -> WS upgrade ->
/// заголовок запроса VLESS (ответ снимается
/// лениво, см. `vless_connect`).
pub async fn connect_and_handshake_ws(
    cfg: &TransportConfig,
    id: &Uuid,
    target: Address,
    target_port: u16,
) -> Result<VlessStream<WsVlessStream>> {
    connect_command_ws_config(cfg, id, Command::Tcp, target, target_port).await
}

/// Как [`connect_and_handshake_ws`], но с явной командой VLESS (TCP/UDP).
pub async fn connect_command_ws_config(
    cfg: &TransportConfig,
    id: &Uuid,
    command: Command,
    target: Address,
    target_port: u16,
) -> Result<VlessStream<WsVlessStream>> {
    let stream = connect_ws(cfg).await?;
    vless_connect(stream, id, command, &target, target_port).await
}

/// Полное открытие соединения Этапа 4 (gRPC): TCP -> TLS(ALPN h2) ->
/// gRPC-поток -> заголовок запроса VLESS (ответ снимается
/// лениво, см. `vless_connect`).
pub async fn connect_and_handshake_grpc(
    cfg: &TransportConfig,
    id: &Uuid,
    target: Address,
    target_port: u16,
) -> Result<VlessStream<GrpcStream>> {
    connect_command_grpc_config(cfg, id, Command::Tcp, target, target_port).await
}

/// Как [`connect_and_handshake_grpc`], но с явной командой VLESS (TCP/UDP).
pub async fn connect_command_grpc_config(
    cfg: &TransportConfig,
    id: &Uuid,
    command: Command,
    target: Address,
    target_port: u16,
) -> Result<VlessStream<GrpcStream>> {
    let stream = connect_grpc(cfg).await?;
    vless_connect(stream, id, command, &target, target_port).await
}

/// Полное открытие соединения: транспорт + заголовок VLESS.
pub async fn connect_command_httpupgrade_config(
    cfg: &TransportConfig,
    id: &Uuid,
    command: Command,
    target: Address,
    target_port: u16,
) -> Result<VlessStream<HttpUpgradeVlessStream>> {
    let stream = connect_httpupgrade(cfg).await?;
    vless_connect(stream, id, command, &target, target_port).await
}

/// Полное открытие соединения: транспорт + заголовок VLESS.
pub async fn connect_command_xhttp_config(
    cfg: &TransportConfig,
    id: &Uuid,
    command: Command,
    target: Address,
    target_port: u16,
) -> Result<VlessStream<XhttpStream>> {
    let stream = connect_xhttp(cfg).await?;
    vless_connect(stream, id, command, &target, target_port).await
}

/// Поток VLESS поверх TCP-транспорта: обычный или с XTLS Vision.
pub enum TcpVlessStream {
    Plain(VlessStream<SecureStream>),
    Vision(Box<VisionStream>),
}

impl std::fmt::Debug for TcpVlessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TcpVlessStream::Plain(_) => f.write_str("TcpVlessStream::Plain"),
            TcpVlessStream::Vision(_) => f.write_str("TcpVlessStream::Vision"),
        }
    }
}

macro_rules! delegate_vless {
    ($self:ident, $s:ident => $e:expr) => {
        match $self.get_mut() {
            TcpVlessStream::Plain($s) => {
                let $s = std::pin::Pin::new($s);
                $e
            }
            TcpVlessStream::Vision($s) => {
                let $s = std::pin::Pin::new(&mut **$s);
                $e
            }
        }
    };
}

impl tokio::io::AsyncRead for TcpVlessStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        delegate_vless!(self, s => s.poll_read(cx, buf))
    }
}

impl tokio::io::AsyncWrite for TcpVlessStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        delegate_vless!(self, s => s.poll_write(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        delegate_vless!(self, s => s.poll_flush(cx))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        delegate_vless!(self, s => s.poll_shutdown(cx))
    }
}

/// Полное открытие соединения поверх TCP-транспорта: TCP -> (TLS или
/// REALITY, по `cfg.security`) -> заголовок запроса VLESS. Заголовок
/// ответа сервера снимается лениво, при первом чтении (см.
/// `vless_connect` — почему ждать его заранее нельзя).
///
/// С `flow=xtls-rprx-vision` (только TCP-команда, только поверх TLS 1.3
/// или REALITY) возвращается [`VisionStream`]: заголовок уходит вместе с
/// первыми данными приложения, первые пакеты дополняются padding'ом, а
/// после рукопожатия внутреннего TLS обе стороны переходят на прямую
/// передачу без внешнего шифрования (см. `vless::vision`).
pub async fn connect_and_handshake(
    cfg: &TransportConfig,
    id: &Uuid,
    target: Address,
    target_port: u16,
) -> Result<TcpVlessStream> {
    connect_command_config(cfg, id, Flow::None, Command::Tcp, target, target_port).await
}

/// Как [`connect_and_handshake`], но с явной командой VLESS (TCP или UDP).
/// UDP идёт без Vision: сервер Xray принимает UDP-запрос с пустым flow и
/// от Vision-аккаунта (Vision UDP не поддерживает, `inbound.go`).
pub async fn connect_command_config(
    cfg: &TransportConfig,
    id: &Uuid,
    flow: Flow,
    command: Command,
    target: Address,
    target_port: u16,
) -> Result<TcpVlessStream> {
    // Vision — для TCP и для XUDP (команда Mux): так делает клиент Xray;
    // команду UDP с flow Vision сервер отвергает, её шлём без flow.
    let vision = flow.is_vision() && matches!(command, Command::Tcp | Command::Mux);
    if vision && cfg.security == Security::None {
        return Err(Error::InvalidUri(
            "flow=xtls-rprx-vision работает только поверх security=tls или reality".into(),
        ));
    }
    let stream = connect_secure(cfg, default_alpn(cfg), vision).await?;
    if vision {
        let SecureStream::Tls(tls) = stream else {
            unreachable!("Vision без TLS отсечён выше");
        };
        if tls.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(Error::Protocol(
                "XTLS Vision требует внешний TLS 1.3, сервер согласовал более старую версию".into(),
            ));
        }
        let header = encode_request_with_flow(id, command, &target, target_port, flow);
        return Ok(TcpVlessStream::Vision(Box::new(VisionStream::new(
            *tls, id, header,
        ))));
    }
    let s = vless_connect(stream, id, command, &target, target_port).await?;
    Ok(TcpVlessStream::Plain(s))
}

/// Открыть VLESS-сессию с командой `command` (TCP или UDP) до
/// `target:port` через транспорт из ссылки (`type=`).
pub async fn dial(
    cfg: &VlessConfig,
    id: &Uuid,
    command: Command,
    target: Address,
    port: u16,
) -> Result<Box<dyn AsyncStream>> {
    cfg.ensure_flow_supported()?;
    dial_config(
        &TransportConfig::from(cfg),
        id,
        cfg.flow,
        command,
        target,
        port,
    )
    .await
}

/// Открыть VLESS-сессию, используя общий транспортный конфиг и отдельно
/// переданные VLESS credentials/flow.
pub async fn dial_config(
    cfg: &TransportConfig,
    id: &Uuid,
    flow: Flow,
    command: Command,
    target: Address,
    port: u16,
) -> Result<Box<dyn AsyncStream>> {
    if flow.is_vision() && cfg.network != NetworkType::Tcp {
        return Err(Error::InvalidUri(format!(
            "flow=xtls-rprx-vision работает только с type=tcp, а в конфигурации type={:?}",
            cfg.network
        )));
    }
    if flow.is_vision() && cfg.security == Security::None {
        return Err(Error::InvalidUri(
            "flow=xtls-rprx-vision требует security=tls или security=reality".into(),
        ));
    }
    Ok(match cfg.network {
        NetworkType::Tcp => {
            Box::new(connect_command_config(cfg, id, flow, command, target, port).await?)
        }
        NetworkType::Ws => {
            Box::new(connect_command_ws_config(cfg, id, command, target, port).await?)
        }
        NetworkType::Grpc => {
            Box::new(connect_command_grpc_config(cfg, id, command, target, port).await?)
        }
        NetworkType::HttpUpgrade => {
            Box::new(connect_command_httpupgrade_config(cfg, id, command, target, port).await?)
        }
        NetworkType::Xhttp => {
            Box::new(connect_command_xhttp_config(cfg, id, command, target, port).await?)
        }
    })
}
