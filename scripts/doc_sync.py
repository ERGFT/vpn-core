#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate marked regions only. Without --write, report stale files."""
import argparse
import json
import re
import sys
import tomllib

from doc_inventory import ROOT
import doc_graph
import doc_facts


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def region(text, key, value):
    start, end = f"<!-- generated:{key} -->", f"<!-- /generated:{key} -->"
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) >= text.index(end):
        raise ValueError(f"Expected exactly one marked region for {key}")
    return text.split(start)[0] + start + "\n" + value + "\n" + end + text.split(end)[1]


def cli_options():
    """Only explicit #[arg(long, ...)] fields in the current Clap derive form."""
    args = read("bin/client/src/main.rs").split("struct Args {", 1)[1].split("\n}", 1)[0]
    fields = re.findall(r"#\[arg\((.*?)\)\]\s+(\w+):\s*([^,\n]+),", args, re.S)
    if not fields or len(fields) != args.count("#[arg("):
        raise ValueError("Update the Clap extractor for new field syntax")
    for attrs, name, kind in fields:
        if re.search(r"\bhide\s*=\s*true", attrs):
            continue
        if not re.search(r"\blong\s*(?:,|$)", attrs):
            raise ValueError(f"Unsupported option declaration for {name}")
        default = re.search(r'\bdefault_value(?:_t)?\s*=\s*"?([^",\s]+)', attrs)
        env = re.search(r'\benv\s*=\s*"([^"]+)"', attrs)
        yield ("--" + name.replace("_", "-"), kind,
               default[1] if default else "—", env[1] if env else "—")


def references(en):
    header = ("Option | Rust type | Explicit default | Environment" if en else
              "Ключ | Тип Rust | Явное значение по умолчанию | Переменная окружения")
    lines = ["| " + header + " |", "|---|---|---|---|"]
    for row in cli_options():
        lines.append("| " + " | ".join(x if x == "—" else f"`{x}`" for x in row) + " |")
    yield "CLI", "options", "\n".join(lines)

    abi = json.loads(read("ffi/abi-baseline.json"))
    version = tomllib.loads(read("Cargo.toml"))["workspace"]["package"]["version"]
    lines = [f"Cargo workspace · `{version}`", "", "```c", *abi["typedefs"], ""]
    for name, members in abi["enums"].items():
        lines.append(f"enum {name} {{")
        lines.extend(f"    {k} = {v}," for k, v in members.items())
        lines.append("};")
    lines.extend(["", *abi["functions"].values(), "```"])
    workflow = read(".github/workflows/release.yml")
    pairs = re.findall(r"^ +platform: ([\w-]+)\n +target: ([\w-]+)$", workflow, re.M)
    if not pairs or len(pairs) != len(re.findall(r"^ +platform:", workflow, re.M)):
        raise ValueError("Check the SDK build matrix format")
    lines.extend(["", "| SDK | Rust target |", "|---|---|"])
    lines.extend(f"| `{platform}` | `{target}` |" for platform, target in pairs)
    lines.extend(["", "Build targets only. Device coverage is documented in [TESTING](TESTING.en.md)."
                  if en else "Цели сборки. Проверки на устройствах описаны в [TESTING](TESTING.md)."])
    yield "LIBRARY", "abi", "\n".join(lines)


def outputs():
    data, lines, summary = doc_graph.graphs()
    page = "docs/project-map.html"
    yield page, doc_graph.html(read(page), data)
    for en, suffix in enumerate(["", ".en"]):
        header = "| Package | Local dependencies |" if en else "| Пакет | Локальные зависимости |"
        sections = [*references(en),
                    ("ARCHITECTURE", "workspace", "\n".join([header, "|---|---|", *summary])),
                    ("PROJECT_MAP", "map", doc_graph.markdown(data, lines, en))]
        for topic, key, value in sections:
            name = f"docs/{topic}{suffix}.md"
            text = region(read(name), key, value)
            if topic == "ARCHITECTURE":
                text = region(text, "limits", doc_facts.limits(en))
                text = region(text, "outbounds", doc_facts.outbounds(en) + "\n\n" + doc_facts.build_matrix(en))
            yield name, text


def sync(write=False):
    stale = []
    for name, value in outputs():
        if read(name) != value:
            stale.append(name)
            if write:
                (ROOT / name).write_text(value, encoding="utf-8", newline="\n")
    if stale:
        print("Updated" if write else "Run python scripts/doc_sync.py --write for", *stale)
    return 0 if write or not stale else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    sys.exit(sync(parser.parse_args().write))
