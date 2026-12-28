#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare structural invariants, not natural-language meaning."""
import re
import subprocess

from doc_inventory import ROOT, inventory
from doc_examples import snippets
from doc_sync import read


def structure(path):
    text = read(path)
    return {
        "heading levels": re.findall(r"^#+ ", text, re.M),
        "code fences": re.findall(r"^```\S*", text, re.M),
        "table rows": len(re.findall(r"^\|.*\|$", text, re.M)),
        "generated sections": re.findall(r"^<!-- /?generated:.*$", text, re.M),
        "CLI flags": set(re.findall(r"(?<!\w)--[a-z][a-z-]+", text)),
        "ABI names": set(re.findall(r"\brc_\w+", text)),
        "JSON values": list(snippets(path)),
    }


def check():
    errors = []
    count = 0
    tracked = set(subprocess.check_output(
        ["git", "ls-files", "-z", "*.md", ":!vendor/"], cwd=ROOT
    ).decode().split("\0"))
    for name in sorted(tracked):
        if name.endswith(".en.md") and name[:-6] + ".md" not in tracked:
            errors.append(f"{name}: missing Russian original")
    for kind, primary, en in inventory():
        if not en and (primary.startswith("docs/") or primary in {"README.md", "PLAN.md"}):
            errors.append(f"{primary}: missing English guide")
        if kind == "history" or not en:
            continue
        count += 1
        ru, translated = structure(primary), structure(en)
        for key in ru:
            if ru[key] != translated[key]:
                errors.append(f"{primary} vs {en}: check {key}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Structural parity: {count} current guide pairs")


if __name__ == "__main__":
    check()
