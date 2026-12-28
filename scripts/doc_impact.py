#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Report documentation affected by a change, including deleted paths."""
import argparse
from fnmatch import fnmatchcase
import json
from pathlib import Path
import re
import subprocess

from doc_inventory import ROOT, inventory


def changed(base):
    return subprocess.check_output(
        ["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"],
        cwd=ROOT,
    ).decode().rstrip("\0").split("\0")


def impact(paths):
    rules = json.loads((ROOT / "docs/doc-map.json").read_text(encoding="utf-8"))
    pairs = {p: en for kind, p, en in inventory() if kind == "current" and en}
    arch = "docs/ARCHITECTURE.md"
    result = {}
    for pattern, (sections, topics) in rules.items():
        targets = {arch, *(f"docs/{topic}.md" for topic in topics)}
        for path in targets:
            if path not in pairs:
                raise ValueError(f"{pattern}: missing current pair for {path}")
        for path in (arch, pairs[arch]):
            titles = (ROOT / path).read_text(encoding="utf-8")
            for n in sections:
                if len(re.findall(rf"^## {n}\. ", titles, re.M)) != 1:
                    raise ValueError(f"{pattern}: missing or ambiguous {path} section {n}")
        for source in paths:
            if fnmatchcase(source, pattern):
                item = result.setdefault(source, {"sections": set(), "guides": set()})
                item["sections"].update(sections)
                item["guides"].update(targets | {pairs[p] for p in targets})
    for source in paths:
        if source.endswith(".rs") and not source.startswith("vendor/") and source not in result:
            result[source] = {"unmapped": [source]}
    return {p: {k: sorted(v) for k, v in data.items()} for p, data in sorted(result.items())}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="Base commit, including removals and renames")
    parser.add_argument("paths", nargs="*")
    args = parser.parse_args()
    paths = changed(args.base) if args.base else args.paths
    print(json.dumps(impact(paths), ensure_ascii=False, indent=2))
