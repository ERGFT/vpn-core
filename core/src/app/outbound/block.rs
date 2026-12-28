// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::Arc;

use super::{Outbound, OutboundCapabilities, UDP_IDLE};
use crate::app::Metadata;
use crate::error::{Error, Result};
use futures_util::future::BoxFuture;
use reality_net::{Address, AsyncStream, Packet, UdpSession};

/// Сразу отказать (реклама, трекеры, запрещённые назначения).
pub struct BlockOutbound {
    tag: String,
}

impl BlockOutbound {
    pub fn new(tag: impl Into<String>) -> Self {
        BlockOutbound { tag: tag.into() }
    }
}

impl Outbound for BlockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn clash_type(&self) -> &'static str {
        "Reject"
    }

    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::TCP_UDP_TERMINAL
    }

    fn connect<'a>(&'a self, _meta: &'a Metadata) -> BoxFuture<'a, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move { Err(Error::Blocked) })
    }

    fn udp<'a>(&'a self, _meta: &'a Metadata) -> BoxFuture<'a, Result<Arc<dyn UdpSession>>> {
        Box::pin(async move { Ok(Arc::new(BlockUdp) as Arc<dyn UdpSession>) })
    }
}

struct BlockUdp;

impl UdpSession for BlockUdp {
    fn send(&self, _dst: Address, _port: u16, _data: Vec<u8>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Option<Packet>>> {
        Box::pin(async {
            tokio::time::sleep(UDP_IDLE).await;
            Ok(None)
        })
    }
}
