// SPDX-License-Identifier: GPL-3.0-or-later
//! One snapshot per flow, from route selection through relay teardown.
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
    transport::scope::Generation,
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
    transport: Arc<Generation>,
}

impl Snapshot {
    #[cfg(test)]
    async fn bind(&self, meta: Metadata) -> Result<Binding> {
        self.bind_flow(meta, false).await
    }

    async fn bind_flow(&self, mut meta: Metadata, override_destination: bool) -> Result<Binding> {
        let decision = self
            .router
            .decide(&mut meta, &self.dns, self.application.fakeip())
            .await?;
        let (exit, resolve, transport) = match &decision.action {
            Action::Block(reason) => {
                return Err(Error::Protocol(format!("route blocked: {reason:?}")))
            }
            Action::Tunnel(id) => {
                let context = self.dns.tunnel(id)?;
                (
                    context.outbound.clone(),
                    context.tunnel().resolve == Resolve::Local,
                    context.transport.current(),
                )
            }
            Action::Outbound(tag) => {
                let exit = self
                    .outputs
                    .get(tag.as_ref())
                    .cloned()
                    .ok_or_else(|| Error::Config("missing selected outbound".into()))?;
                (
                    exit,
                    self.direct.contains(tag.as_ref()),
                    self.dns.control.current(),
                )
            }
        };
        // Preserve the route decision and any recovered fake-IP name.
        if override_destination && !matches!(meta.target, Address::Domain(_)) {
            if let Some(name) = &meta.sniffed {
                meta.target = Address::Domain(name.clone());
            }
        }
        if let (true, Address::Domain(name)) = (resolve, &meta.target) {
            let candidates = match &decision.action {
                Action::Tunnel(id) => self.dns.resolve(name, ResolveScope::Tunnel(id)).await?,
                Action::Outbound(_) => {
                    transport
                        .run(Box::pin(self.application.lookup(name)))
                        .await?
                }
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
        Ok(Binding {
            meta,
            exit,
            transport,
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

#[derive(Clone)]
struct State {
    current: Arc<Snapshot>,
    retired: Vec<Weak<Snapshot>>,
    network: CancellationToken,
}

pub(super) struct Dispatcher {
    tracker: Arc<super::stats::Tracker>,
    override_destination: bool,
    state: RwLock<State>,
    writer: Mutex<()>,
}

impl Dispatcher {
    #[cfg(test)]
    fn new(cfg: &Config) -> Result<Self> {
        Self::prepare(cfg, None, super::stats::Tracker::new())
    }

    // Stage reload separately. RouterHandle publishes the complete router
    // only after listener preparation has also succeeded.
    pub(super) fn prepare(
        cfg: &Config,
        previous: Option<&Self>,
        tracker: Arc<super::stats::Tracker>,
    ) -> Result<Self> {
        let override_destination = cfg
            .inbounds
            .first()
            .is_some_and(|i| i.sniff_override_destination);
        if let Some(old) = previous {
            let mut state = old
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            state.network = CancellationToken::new();
            let next = Self {
                tracker,
                override_destination,
                state: RwLock::new(state),
                writer: Mutex::new(()),
            };
            next.reload(cfg)?;
            return Ok(next);
        }
        let current = Arc::new(Snapshot::build(cfg, None)?);
        Ok(Self {
            tracker,
            override_destination,
            state: RwLock::new(State {
                current,
                retired: Vec::new(),
                network: CancellationToken::new(),
            }),
            writer: Mutex::new(()),
        })
    }

    pub(super) fn application(&self) -> Arc<Dns> {
        self.acquire().0.application.clone()
    }
    pub(super) fn needs_owner(&self) -> bool {
        self.acquire().0.router.needs_owner()
    }

    pub(super) async fn answer(&self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        let (snapshot, network) = self.acquire();
        let control = snapshot.dns.control.current();
        run(
            &snapshot.stop,
            &network,
            control.run(Box::pin(async {
                Ok(super::dns::answer_bytes(&snapshot.application, packet, true).await)
            })),
        )
        .await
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
            old.stop.cancel();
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
            let binding = snapshot.bind_flow(meta, self.override_destination).await?;
            let stream = binding
                .transport
                .run(async { binding.exit.connect(&binding.meta).await })
                .await?;
            let guard = self.tracker.open(&binding.meta, binding.exit.tag(), None);
            let info = guard.info.clone();
            let mut stream = super::stats::Counted::new(stream, guard);
            tokio::select! {
                result=relay(&mut stream)=>result,
                _=info.cancelled()=>Err(Error::Blocked),
            }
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
            let binding = snapshot.bind_flow(meta, self.override_destination).await?;
            let session = binding
                .transport
                .run(async { binding.exit.udp(&binding.meta).await })
                .await?;
            let guard = self.tracker.open(&binding.meta, binding.exit.tag(), None);
            let info = guard.info.clone();
            let udp = BoundUdp {
                guard,
                session,
                target: binding.meta.target,
                port: binding.meta.port,
                transport: binding.transport,
            };
            tokio::select! {
                result=relay(&udp)=>result,
                _=info.cancelled()=>Err(Error::Blocked),
            }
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
        _=network.cancelled()=>Err(Error::Protocol("network changed".into())),
        _=stop.cancelled()=>Err(Error::Protocol("snapshot revoked".into())),
        result=flow=>result,
    }
}

/// One resolved destination per association. The relay cannot replace it.
pub(super) struct BoundUdp {
    guard: super::stats::ConnGuard,
    session: Arc<dyn UdpSession>,
    target: Address,
    port: u16,
    transport: Arc<Generation>,
}

impl BoundUdp {
    pub(super) async fn send(&self, data: Vec<u8>) -> Result<()> {
        self.guard.add_up(data.len() as u64);
        self.transport
            .run(async {
                self.session
                    .send(self.target.clone(), self.port, data)
                    .await
            })
            .await
    }
    pub(super) async fn recv(&self) -> Result<Option<Packet>> {
        let packet = self
            .transport
            .run(async { self.session.recv().await })
            .await?;
        if let Some((_, _, data)) = &packet {
            self.guard.add_down(data.len() as u64);
        }
        Ok(packet)
    }
}
