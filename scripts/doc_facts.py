#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Render narrowly typed facts. Stop if the source shape or unit changes."""
from functools import lru_cache
import json
import tomllib
from math import prod
import re

from doc_inventory import ROOT


@lru_cache(maxsize=None)
def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


def number(path, field, unit):
    literal = r"([0-9_]+(?: *\* *[0-9_]+)*)"
    if field == "interval_jitter":
        if source(path).count("interval.mul_f64(rand::random::<f64>() * 0.2 + 0.9)") != 2:
            raise ValueError(f"{path}: review subscription jitter")
        return 10
    if field.startswith("@"):
        pattern = re.escape(field[1:]) + r"\(" + literal + r"\)"
    else:
        prefix = rf"^ *(?:pub )?const {re.escape(field)}: "
        if unit in ("secs", "millis"):
            pattern = prefix + rf"Duration = Duration::from_{unit}\(" + literal + r"\);"
        else:
            pattern = prefix + r"(?:u32|u64|usize) = " + literal + ";"
    values = re.findall(pattern, source(path), re.M)
    if not values or len(set(values)) != 1:
        raise ValueError(f"{path}: review binding {field} ({unit})")
    return prod(int(x) for x in values[0].split("*"))


def limits(en):
    lines = ["| What | Value | Source |" if en else "| Что | Значение | Источник |",
             "|---|---|---|"]
    for row in json.loads(source("docs/limits.json")):
        values, paths = [], []
        for path, key, unit, divisor in row["bindings"]:
            if path not in paths:
                paths.append(path)
            raw = number(path, key, unit)
            if (raw * 1000) % divisor:
                raise ValueError(f"{path}: choose a finer unit for {key}")
            value = f"{raw / divisor:.3f}".rstrip("0").rstrip(".")
            values.append(value if en else value.replace(".", ","))
        label, template = row["en" if en else "ru"]
        links = ", ".join(f"[`{p.removeprefix('core/src/').removeprefix('app/')}`](../{p})" for p in paths)
        lines.append(f"| {label} | {template.format(*values)} | {links} |")
    return "\n".join(lines)


def build_matrix(en):
    """Report the actual package defaults and forwarding flags for independent builds."""
    packages = ("core", "bin/client", "ffi")
    manifests = [tomllib.loads(source(f"{p}/Cargo.toml")) for p in packages]
    features = [m["features"] for m in manifests]
    for m in manifests[1:]:
        dep = m["dependencies"]["reality-core"]
        if dep.get("default-features", True) or dep.get("features"):
            raise ValueError(f"{m['package']['name']} enables implicit core features")
    rows = ["| Cargo feature | reality-core | reality-client | reality-ffi |",
            "|---|---|---|---|"]
    for flag in sorted(set(features[0]) - {"default"}):
        cells = []
        for i, flags in enumerate(features):
            if i and f"reality-core/{flag}" not in flags.get(flag, []):
                cells.append("—")
            elif flag in flags["default"]:
                cells.append("default" if en else "по умолчанию")
            else:
                cells.append("opt-in" if en else "по выбору")
        rows.append(f"| `{flag}` | " + " | ".join(cells) + " |")
    intro = ("Build each package separately. A dash means that the package does not expose "
             "a matching Cargo flag. See [build examples](FEATURES.en.md).") if en else (
             "Собирайте каждый пакет отдельно. Прочерк означает, что пакет не предоставляет "
             "одноимённый флаг Cargo. См. [примеры сборки](FEATURES.md).")
    return "\n".join([intro, "", *rows])


def outbounds(en):
    path = "core/src/app/outbound_factory.rs"
    kinds = re.findall(r"^ +OutboundKind::(\w+) =>", source(path).split("fn build_proxy(")[1]
                       .split("\n}")[0], re.M)
    labels = {"Vless": "VLESS", "Masque": "MASQUE CONNECT-UDP", "Anytls": "AnyTLS", "Tuic": "TUIC v5", "Vmess": "VMess", "Trojan": "Trojan", "Socks5": "SOCKS5",
              "Shadowsocks": "Shadowsocks", "HttpConnect": "HTTP CONNECT",
              "Hysteria2": "Hysteria 2"}
    if not kinds or len(kinds) != len(set(kinds)):
        raise ValueError("Check build_proxy match arms")
    names = ", ".join(labels[k] for k in kinds)
    if en:
        return (f"The [proxy factory](../{path}) can build the following outbounds when enabled — {names}. "
                "See [features](FEATURES.en.md) for experimental status and tested combinations.")
    return (f"[Фабрика](../{path}) с учётом флагов сборки создаёт выходы для {names}. "
            "Экспериментальные возможности и проверенные сочетания указаны в [матрице](FEATURES.md).")
