// SPDX-License-Identifier: GPL-3.0-or-later
//! VLESS request setup over established transport channels.
use super::{vless_connect, Address, Command, VlessStream};
use crate::error::Result;
use crate::transport::grpc::{connect_grpc, GrpcStream};
use crate::transport::httpupgrade::{connect_httpupgrade, HttpUpgradeVlessStream};
use crate::transport::ws::{connect_ws, WsVlessStream};
use crate::transport::xhttp::{connect_xhttp, XhttpStream};
use crate::transport::TransportConfig;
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
