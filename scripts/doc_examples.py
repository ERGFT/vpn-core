#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate snippets as data. Never execute commands from Markdown."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from doc_inventory import ROOT, inventory
from doc_sync import cli_options, read


def parse(text, comments):
    if comments:
        # Keep quoted URLs and escaped quotes intact.
        text = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*', lambda m:
                      "" if m[0].startswith("//") else m[0], text)
        text = re.sub(r'"(?:\\.|[^"\\])*"|,(?=\s*[\]}])', lambda m:
                      "" if m[0] == "," else m[0], text)
    if re.match(r'^\s*"[^"]+"\s*:', text):
        text = "{" + text + "}"
    return json.loads(text)


def snippets(path):
    for match in re.finditer(r"^```(jsonc?)\s*\n(.*?)^```\s*$", read(path), re.M | re.S):
        try:
            yield parse(match[2], match[1] == "jsonc")
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc


def check(binary=None):
    options = {row[0] for row in cli_options()} | {"--help", "--version"}
    count = commands = 0
    for kind, primary, en in inventory():
        if kind != "current":
            continue
        for path in filter(None, [primary, en]):
            count += len(list(snippets(path)))
            for line in re.findall(r"^reality-client(?:\.exe)?[ \t]+(.*)$", read(path), re.M):
                unknown = set(re.findall(r"(?<!\S)--[\w-]+", line.split("#")[0])) - options
                if unknown:
                    raise ValueError(f"{path}: unknown CLI options {unknown}")
                commands += 1
    for path in sorted((ROOT / "examples").glob("*.json")):
        parse(path.read_text(encoding="utf-8"), True)
    print(f"Checked syntax of {count} JSON/JSONC snippets and flags on {commands} CLI lines")
    if binary:
        help_text = subprocess.check_output([binary, "--help"]).decode()
        public = set(re.findall(r"^\s*(?:-\w, )?(--[\w-]+)", help_text, re.M))
        if public != options:
            raise ValueError(f"Clap and reference differ: {public ^ options}")
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            for guide in ["docs/CONFIG.md", "docs/CONFIG.en.md"]:
                sample = read(guide).split("<!-- validate:client -->\n```json\n")[1].split("```")[0]
                config.write_text(sample, encoding="utf-8")
                subprocess.run([binary, "--config", str(config), "--check"], check=True, timeout=30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    check(parser.parse_args().binary)
