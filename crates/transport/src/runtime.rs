// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional per-runtime storage for embedders with one Tokio runtime per instance.
//! Unregistered callers keep the shared Rust API defaults.
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::runtime::{Handle, Id};

pub struct RuntimeLocal<T> {
    shared: Arc<T>,
    entries: RwLock<HashMap<Id, Arc<T>>>,
}

impl<T: Default> Default for RuntimeLocal<T> {
    fn default() -> Self {
        Self {
            shared: Arc::default(),
            entries: RwLock::default(),
        }
    }
}

impl<T: Default + 'static> RuntimeLocal<T> {
    pub fn current(&self) -> Arc<T> {
        if let Ok(handle) = Handle::try_current() {
            let entries = self
                .entries
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(value) = entries.get(&handle.id()) {
                return value.clone();
            }
        }
        self.shared.clone()
    }

    /// Register before starting tasks. Keep the guard until shutdown.
    pub fn bind(&'static self, handle: &Handle) -> Option<Binding<T>> {
        let id = handle.id();
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let std::collections::hash_map::Entry::Vacant(slot) = entries.entry(id) {
            slot.insert(Arc::default());
            Some(Binding { owner: self, id })
        } else {
            None
        }
    }
}

#[must_use]
pub struct Binding<T: 'static> {
    owner: &'static RuntimeLocal<T>,
    id: Id,
}

impl<T> Drop for Binding<T> {
    fn drop(&mut self) {
        // Release transports outside the registry lock.
        let retired = self
            .owner
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
        drop(retired);
    }
}
