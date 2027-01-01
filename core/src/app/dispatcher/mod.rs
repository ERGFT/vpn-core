// SPDX-License-Identifier: GPL-3.0-or-later
//! Internal data path. App startup remains gated until transport and TUN
//! integration. A flow holds one snapshot from lookup through relay teardown.
mod snapshot;
#[cfg(test)]
mod tests;

use super::{
    config::{Config, Resolve},
    dns::{Dns, ResolveScope, ScopedDns},
    outbound::{Outbound, Packet, UdpSession},
    router::{Action, DecisionRouter, Pass},
    Metadata, Network,
};
use crate::{
    error::{Error, Result},
    transport::tcp_tls::{HostResolver, BOOTSTRAP},
};
use futures_util::future::BoxFuture;
use reality_net::{Address, AsyncStream};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, RwLock, Weak},
};
use tokio_util::sync::CancellationToken;

struct Snapshot {
    generation: u64,
    router: DecisionRouter,
    dns: Arc<ScopedDns>,
    application: Arc<Dns>,
    outputs: HashMap<String, Arc<dyn Outbound>>,
    direct: HashSet<String>,
    keys: HashMap<String, snapshot::Dependencies>,
    tun: Option<String>,
    hybrid: bool,
    stop: CancellationToken,
}

struct Binding {
    meta: Metadata,
    exit: Arc<dyn Outbound>,
}

impl Snapshot {
    async fn bind(&self, mut meta: Metadata) -> Result<Binding> {
        let decision = self
            .router
            .decide(&mut meta, &self.dns, self.application.fakeip())
            .await?;
        let (exit, resolve) = match &decision.action {
            Action::Block(reason) => {
                return Err(Error::Protocol(format!("route blocked: {reason:?}")))
            }
            Action::Tunnel(id) => {
                let context = self.dns.tunnel(id)?;
                (
                    context.outbound.clone(),
                    context.tunnel().resolve == Resolve::Local,
                )
            }
            Action::Outbound(tag) => {
                let exit = self
                    .outputs
                    .get(tag.as_ref())
                    .cloned()
                    .ok_or_else(|| Error::Config("missing selected outbound".into()))?;
                (exit, self.direct.contains(tag.as_ref()))
            }
        };
        if let (true, Address::Domain(name)) = (resolve, &meta.target) {
            let candidates = match &decision.action {
                Action::Tunnel(id) => self.dns.resolve(name, ResolveScope::Tunnel(id)).await?,
                Action::Outbound(_) => Box::pin(self.application.lookup(name)).await?,
                Action::Block(_) => unreachable!(),
            };
            // Only filter addresses; an alternative action is never followed.
            let ip = candidates
                .into_iter()
                .find(|ip| {
                    decision.pass == Pass::First
                        || self.router.evaluate(&meta, *ip).action == decision.action
                })
                .ok_or_else(|| {
                    Error::Protocol("no destination IP satisfies the selected action".into())
                })?;
            meta.target = match ip {
                std::net::IpAddr::V4(v) => Address::Ipv4(v),
                std::net::IpAddr::V6(v) => Address::Ipv6(v),
            };
        }
        meta.rule = decision.rule.map(|n| format!("rule {n}").into());
        Ok(Binding { meta, exit })
    }

    fn bootstrap(&self) -> Arc<HostResolver> {
        let dns = self.dns.clone();
        Arc::new(move |name| {
            let dns = dns.clone();
            Box::pin(async move { dns.resolve(&name, ResolveScope::Bootstrap).await })
        })
    }

    fn network_changed(&self) {
        self.application.network_changed();
        self.dns.network_changed();
        for out in self.outputs.values() {
            out.network_changed();
        }
    }
}

struct State {
    current: Arc<Snapshot>,
    retired: Vec<Weak<Snapshot>>,
    network: CancellationToken,
}

pub(super) struct Dispatcher {
    state: RwLock<State>,
    writer: Mutex<()>,
}

impl Dispatcher {
    pub(super) fn new(cfg: &Config) -> Result<Self> {
        let current = Arc::new(Snapshot::build(cfg, None)?);
        Ok(Self {
            state: RwLock::new(State {
                current,
                retired: Vec::new(),
                network: CancellationToken::new(),
            }),
            writer: Mutex::new(()),
        })
    }

    fn acquire(&self) -> (Arc<Snapshot>, CancellationToken) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.current.clone(), state.network.clone())
    }

    // Only writers serialize. A slow file read never holds the publication lock.
    pub(super) fn reload(&self, cfg: &Config) -> Result<u64> {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old = self.acquire().0;
        let next = Arc::new(Snapshot::build(cfg, Some(&old))?);
        let generation = next.generation;
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.retired.retain(|w| w.strong_count() > 0);
        state.retired.push(Arc::downgrade(&old));
        state.current = next;
        Ok(generation)
    }

    pub(super) fn close_retired(&self) {
        let retired: Vec<_> = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for old in retired {
            old.stop.cancel();
        }
    }

    pub(super) fn network_changed(&self) {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.network.cancel();
        state.current.network_changed();
        for old in state.retired.iter().filter_map(Weak::upgrade) {
            old.network_changed();
        }
        state.network = CancellationToken::new();
    }

    // Borrowing the stream prevents it from escaping the cancellation boundary.
    pub(super) async fn tcp<T>(
        &self,
        meta: Metadata,
        relay: impl for<'a> FnOnce(&'a mut dyn AsyncStream) -> BoxFuture<'a, Result<T>>,
    ) -> Result<T> {
        if meta.network != Network::Tcp {
            return Err(Error::Protocol("expected TCP".into()));
        }
        let (snapshot, network) = self.acquire();
        let flow = async {
            let mut stream = BOOTSTRAP
                .scope(snapshot.bootstrap(), async {
                    let binding = snapshot.bind(meta).await?;
                    binding.exit.connect(&binding.meta).await
                })
                .await?;
            relay(stream.as_mut()).await
        };
        run(&snapshot.stop, &network, flow).await
    }

    pub(super) async fn udp<T>(
        &self,
        meta: Metadata,
        relay: impl for<'a> FnOnce(&'a BoundUdp) -> BoxFuture<'a, Result<T>>,
    ) -> Result<T> {
        if meta.network != Network::Udp {
            return Err(Error::Protocol("expected UDP".into()));
        }
        let (snapshot, network) = self.acquire();
        let flow = async {
            let udp = BOOTSTRAP
                .scope(snapshot.bootstrap(), async {
                    let binding = snapshot.bind(meta).await?;
                    let session = binding.exit.udp(&binding.meta).await?;
                    Ok::<_, Error>(BoundUdp {
                        session,
                        target: binding.meta.target,
                        port: binding.meta.port,
                        bootstrap: snapshot.bootstrap(),
                    })
                })
                .await?;
            relay(&udp).await
        };
        run(&snapshot.stop, &network, flow).await
    }
}

async fn run<T>(
    stop: &CancellationToken,
    network: &CancellationToken,
    flow: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        _=stop.cancelled()=>Err(Error::Protocol("snapshot revoked".into())),
        _=network.cancelled()=>Err(Error::Protocol("network changed".into())),
        result=flow=>result,
    }
}

/// One resolved destination per association. The relay cannot replace it.
pub(super) struct BoundUdp {
    session: Arc<dyn UdpSession>,
    target: Address,
    port: u16,
    bootstrap: Arc<HostResolver>,
}

impl BoundUdp {
    pub(super) async fn send(&self, data: Vec<u8>) -> Result<()> {
        BOOTSTRAP
            .scope(
                self.bootstrap.clone(),
                self.session.send(self.target.clone(), self.port, data),
            )
            .await
    }
    pub(super) async fn recv(&self) -> Result<Option<Packet>> {
        BOOTSTRAP
            .scope(self.bootstrap.clone(), self.session.recv())
            .await
    }
}
