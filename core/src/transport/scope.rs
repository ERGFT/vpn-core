// SPDX-License-Identifier: GPL-3.0-or-later
//! Propagate the selected transport generation across nested dials and
//! background UDP/XHTTP work. Unscoped callers keep runtime-local defaults.
#[cfg(not(feature = "multi-tunnel"))]
pub(crate) use {super::h2pool::acquire, tokio::spawn};

#[cfg(feature = "multi-tunnel")]
pub(crate) use scoped::*;

#[cfg(feature = "multi-tunnel")]
mod scoped {
    use crate::app::dns::Dns;
    use crate::error::{Error, Result};
    use crate::transport::{
        h2pool,
        tcp_tls::{HostResolver, BOOTSTRAP},
    };
    use futures_util::future::BoxFuture;
    use std::{
        future::Future,
        sync::{Arc, RwLock, Weak},
    };
    use tokio_util::sync::CancellationToken;

    tokio::task_local! {
        static ACTIVE: Weak<Generation>;
    }

    /// The owner lives in a tunnel context or in the snapshot's control path.
    /// No background task holds the owner or the snapshot alive.
    pub(crate) struct TransportScope {
        bootstrap: Option<Arc<Dns>>,
        current: RwLock<Arc<Generation>>,
    }

    pub(crate) struct Generation {
        pools: h2pool::PoolSet,
        stop: CancellationToken,
        resolver: Arc<HostResolver>,
    }

    impl Generation {
        fn new(bootstrap: &Option<Arc<Dns>>) -> Arc<Self> {
            let weak = bootstrap.as_ref().map(Arc::downgrade);
            let resolver: Arc<HostResolver> = Arc::new(move |name| {
                let dns = weak.as_ref().and_then(Weak::upgrade);
                Box::pin(async move {
                    let dns =
                        dns.ok_or_else(|| Error::Config("dns.bootstrap is required".into()))?;
                    Box::pin(dns.lookup_server_host(&name)).await
                })
            });
            Arc::new(Self {
                pools: Default::default(),
                stop: CancellationToken::new(),
                resolver,
            })
        }

        pub(crate) async fn run<T>(
            self: &Arc<Self>,
            future: impl Future<Output = Result<T>>,
        ) -> Result<T> {
            let scoped = ACTIVE.scope(
                Arc::downgrade(self),
                BOOTSTRAP.scope(self.resolver.clone(), future),
            );
            tokio::select! {
                biased;
                _=self.stop.cancelled()=>Err(Error::Protocol("transport generation retired".into())),
                result=scoped=>result,
            }
        }
    }

    impl TransportScope {
        pub(crate) fn new(bootstrap: Option<Arc<Dns>>) -> Self {
            let current = RwLock::new(Generation::new(&bootstrap));
            Self { bootstrap, current }
        }
        pub(crate) fn current(&self) -> Arc<Generation> {
            self.current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
        pub(crate) fn network_changed(&self) {
            let mut active = self
                .current
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.stop.cancel();
            if let Some(dns) = &self.bootstrap {
                dns.network_changed();
            }
            *active = Generation::new(&self.bootstrap);
        }
    }

    impl Drop for TransportScope {
        fn drop(&mut self) {
            self.current
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .stop
                .cancel();
        }
    }

    pub(crate) fn spawn(
        future: impl Future<Output = ()> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let Ok(active) = ACTIVE.try_with(Weak::clone) else {
            return tokio::spawn(future);
        };
        tokio::spawn(async move {
            let Some(generation) = active.upgrade() else {
                return;
            };
            let stop = generation.stop.clone();
            let resolver = generation.resolver.clone();
            drop(generation);
            let scoped = ACTIVE.scope(active, BOOTSTRAP.scope(resolver, future));
            tokio::select! {biased; _=stop.cancelled()=>{}, _=scoped=>{}}
        })
    }

    pub(crate) async fn acquire<S, F>(
        key: &str,
        limits: &h2pool::Limits,
        connect: F,
    ) -> Result<h2pool::Lease<S>>
    where
        S: h2pool::Sender,
        F: Fn() -> BoxFuture<'static, Result<h2pool::Connected<S>>>,
    {
        let Ok(active) = ACTIVE.try_with(Weak::clone) else {
            return h2pool::acquire(key, limits, connect).await;
        };
        let generation = active
            .upgrade()
            .ok_or_else(|| Error::Protocol("transport generation retired".into()))?;
        h2pool::acquire_in(&generation.pools, key, limits, || {
            let stop = generation.stop.clone();
            let opening = connect();
            Box::pin(async move {
                let (sender, driver) = opening.await?;
                let driver: BoxFuture<'static, ()> = Box::pin(async move {
                    let _ = stop.run_until_cancelled(driver).await;
                });
                Ok((sender, driver))
            })
        })
        .await
    }
}
