// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared transport primitives independent of protocol and application policy.
#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

use rand::RngExt;
pub mod fragment;
pub mod h2pool;
pub mod raw;
pub mod runtime;

/// Диапазон `from..=to` (как `Int32Range` у Xray: число или строка "a-b").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    pub const fn fixed(v: u32) -> Self {
        Range { from: v, to: v }
    }

    pub fn rand(&self) -> u32 {
        if self.from >= self.to {
            self.from
        } else {
            rand::rng().random_range(self.from..=self.to)
        }
    }
}
