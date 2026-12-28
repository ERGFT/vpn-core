#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Classify tracked documents without treating historical reports as live manuals."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
HISTORY = {"PLAN", "DOC_AUDIT", "MIGRATION_REVIEW", "PROTOCOL_ARCHITECTURE_AUDIT",
           "stage5-crypto-review-and-interop"}


def inventory():
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "*.md", ":!vendor/"], cwd=ROOT
    ).decode().strip("\0").split("\0")
    for path in sorted(files):
        if path.endswith(".en.md"):
            continue
        name = Path(path).stem
        history = (name in HISTORY or name.endswith("_IMPLEMENTATION_PLAN")
                   or path.startswith("docs/reviews/"))
        translation = path[:-3] + ".en.md"
        yield ("history" if history else "current", path,
               translation if translation in files else "")


if __name__ == "__main__":
    for record in inventory():
        print(*record, sep="\t")
