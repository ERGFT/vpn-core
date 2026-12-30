// SPDX-License-Identifier: GPL-3.0-or-later
//! Dispatch JSON input to the strict format parsers. Outbound settings
//! are validated by RawOutboundConfig::finish before runtime construction.
use super::{obj, singbox, xray, Config};
use crate::error::{Error, Result};

impl Config {
    /// Разобрать текст настроек: формат sing-box или Xray-core
    /// определяется по содержимому.
    pub fn parse(text: &str) -> Result<Self> {
        let json = obj::strip_jsonc(text.trim_start_matches('\u{feff}'));
        if !json.trim_start().starts_with('{') {
            return Err(Error::Config(
                "ожидался JSON в формате sing-box или Xray-core (свой формат TOML больше не \
                 поддерживается — пример: examples/sing-box.json, examples/xray.json)"
                    .into(),
            ));
        }
        let v: serde_json::Value =
            serde_json::from_str(&json).map_err(|e| Error::Config(format!("JSON: {e}")))?;
        let root = obj::Obj::new("", &v)?;
        let format = detect(&v);
        if v.get("tunnels").is_some() {
            if format != Format::SingBox {
                return Err(root.err("tunnels", "Xray does not support tunnels"));
            }
            if !cfg!(feature = "multi-tunnel") {
                return Err(root.err("tunnels", "requires the multi-tunnel feature"));
            }
            if !root.has("tunnels") {
                return Err(root.err("tunnels", "expected a non-empty array"));
            }
        }
        let cfg = match format {
            Format::SingBox => singbox::parse(&root)?,
            Format::Xray => xray::parse(&root)?,
        };
        root.ignore(&["subscriptions", "experimental"]);
        root.finish()?;
        Ok(cfg)
    }

    /// Формат текста настроек: `sing-box` или `xray`.
    pub fn format_name(text: &str) -> &'static str {
        let json = obj::strip_jsonc(text.trim_start_matches('\u{feff}'));
        match serde_json::from_str::<serde_json::Value>(&json).map(|v| detect(&v)) {
            Ok(Format::Xray) => "xray",
            _ => "sing-box",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    SingBox,
    Xray,
}

/// sing-box или Xray: у Xray входы и выходы с `protocol`, разделы
/// `routing`/`fakedns`/`observatory`; у sing-box — `type`, `route`.
fn detect(v: &serde_json::Value) -> Format {
    let has = |k: &str| v.get(k).is_some();
    let entries_have = |k: &str| {
        ["inbounds", "outbounds"].iter().any(|list| {
            v.get(list)
                .and_then(|l| l.as_array())
                .is_some_and(|a| a.iter().any(|e| e.get(k).is_some()))
        })
    };
    if entries_have("protocol")
        || has("routing")
        || has("fakedns")
        || has("observatory")
        || has("burstObservatory")
        || has("policy")
    {
        Format::Xray
    } else {
        Format::SingBox
    }
}
