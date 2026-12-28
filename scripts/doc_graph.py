#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build Cargo edges from metadata and render the curated runtime graph."""
import json
from pathlib import Path
import re
import subprocess

from doc_inventory import ROOT


def command(*args):
    return subprocess.check_output(args, cwd=ROOT).decode()


def graphs():
    data = json.loads((ROOT / "docs/components.json").read_text(encoding="utf-8"))
    nodes, rows = data["nodes"], data["rows"]
    ids = {n["id"] for n in nodes}
    files = set(command("git", "ls-files", "-z").split("\0"))
    paths = files | {p.as_posix() for f in files for p in Path(f).parents}
    if len(ids) != len(nodes) or "router" not in ids or len(rows) != 6:
        raise ValueError("Check component IDs, the initial selection and six map rows")
    for n in nodes:
        if (not re.fullmatch("[a-z0-9_-]+", n["id"]) or set(n["to"]) - ids
                or n["row"] not in range(len(rows)) or not n["paths"]
                or set(n["paths"]) - paths or len(n["label"]) != 2 or len(n["desc"]) != 2):
            raise ValueError(f"Invalid component or stale link: {n['id']}")
    packages = json.loads(command("cargo", "metadata", "--locked", "--offline",
                                  "--format-version", "1", "--no-deps"))["packages"]
    crates = {p["name"]: p for p in packages}
    names = {name: f"pkg{i}" for i, name in enumerate(sorted(crates))}
    lines = ["```mermaid", "flowchart TD"]
    sources = []
    summary = []
    for name, key in names.items():
        p = crates[name]
        base = Path(p["manifest_path"]).resolve().parent.relative_to(ROOT).as_posix()
        deps = sorted({d["name"] for d in p["dependencies"] if d.get("path") and d["name"] in names})
        lines.append(f'    {key}["{name}"]')
        lines.extend(f"    {key} --> {names[d]}" for d in deps)
        sources.extend(f for f in files if f.startswith(base + "/src/") and f.endswith(".rs"))
        summary.append(f"| [`{name}`](../{base}/Cargo.toml) | {', '.join(deps) or '—'} |")
    lines.append("```")
    data["sources"] = sorted(set(sources))
    return data, lines, summary


def markdown(data, graph, en):
    lines = graph.copy()
    for i, row in enumerate(data["rows"]):
        lines.extend(["", "## " + row[en], "",
                      "| Component | Purpose | Sources |" if en else
                      "| Компонент | Назначение | Исходники |", "|---|---|---|"])
        for n in data["nodes"]:
            if n["row"] == i:
                links = " · ".join(f"[`{p}`](../{p})" for p in n["paths"])
                lines.append(f"| {n['label'][en]} | {n['desc'][en]} | {links} |")
    return "\n".join(lines)


def html(text, data):
    start, end = "// generated:components", "// /generated:components"
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) >= text.index(end):
        raise ValueError("Check map markers")
    records = [start]
    for key in ["rows", "nodes", "sources"]:
        value = json.dumps(data[key], ensure_ascii=False, indent=1).replace("<", "\\u003c")
        records.append(f"const {key}={value};")
    return text.split(start)[0] + "\n".join([*records, end]) + text.split(end)[1]
