// SPDX-License-Identifier: GPL-3.0-or-later
//! Update timing, jitter and backoff for a subscription.
use super::Subscription;
use crate::error::Result;
use std::{sync::Arc, time::Duration};

impl Subscription {
    /// Есть ли сохранённый список моложе интервала обновления.
    fn cache_fresh(&self) -> bool {
        self.cfg
            .cache_file
            .as_ref()
            .and_then(|f| std::fs::metadata(f).ok())
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < self.interval())
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(self.cfg.update_interval.unwrap_or(12 * 3600).max(60))
    }

    /// Обновлять по расписанию. `loaded` — список уже есть (из сохранённого
    /// или загружен при запуске); первое обновление — сразу, если списка
    /// нет или он старше интервала.
    pub async fn run(self: Arc<Self>, loaded: bool) -> Result<()> {
        let interval = self.interval();
        let mut first = !loaded;
        let mut wait = if loaded && self.cache_fresh() {
            interval.mul_f64(rand::random::<f64>() * 0.2 + 0.9)
        } else {
            Duration::from_secs(1)
        };
        loop {
            tokio::time::sleep(wait).await;
            match self.update(first).await {
                Ok(_) => {
                    first = false;
                    wait = interval.mul_f64(rand::random::<f64>() * 0.2 + 0.9);
                }
                Err(e) => {
                    tracing::warn!(subscription = %self.cfg.tag, error = %e, "подписка: обновить не удалось");
                    // Повтор раньше: через минуту, пока списка нет, иначе
                    // через 5 минут (но не реже интервала).
                    wait = if first {
                        Duration::from_secs(60)
                    } else {
                        Duration::from_secs(300).min(interval)
                    };
                }
            }
        }
    }
}
