#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check newly introduced objects and PR text without logging user input."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

UUID = rb"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
LINK = re.compile(
    rb"(?<![\w.])(?:claude\.ai/code/)?session_([a-z0-9]{20,64})(?![\w-])"
    rb"|(?<![\w.])(?:claude\.ai|chatgpt\.com|chat\.openai\.com)/share/(" + UUID + rb")"
    rb"|(?<![\w.])chat\.openai\.com/share/([a-z0-9]{20,64})(?![\w-])",
    re.I,
)


def contains_link(data):
    for match in LINK.finditer(data):
        value = match[match.lastindex].lower().replace(b"-", b"")
        if len(set(value)) > 1 and value not in {
            b"0123456789abcdef0123456789abcdef",
            b"12345678123412341234123456789abc",
        }:
            return True
    return False


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def audit(event):
    pr = event.get("pull_request")
    if event.get("deleted"):
        return
    if pr:
        head, base = pr["head"]["sha"], pr["base"]["sha"]
        fields = [pr["title"], pr.get("body"), pr["head"]["ref"]]
    else:
        head, base = event["after"], event["before"]
        fields = [event["ref"]]
    if not all(re.fullmatch("[0-9a-f]{40}", sha) for sha in (head, base)):
        raise ValueError()
    metadata = ["\n".join(filter(None, fields)).encode()]
    if git("cat-file", "-t", head).strip() == b"tag":
        metadata.append(git("cat-file", "tag", head))
    # A new ref has no previous tip. Exclude the default branch's history.
    if base == "0" * 40:
        base = "refs/remotes/origin/" + event["repository"]["default_branch"]
    elif subprocess.run(["git", "cat-file", "-e", base], capture_output=True).returncode:
        # Force pushes can leave the old tip unreachable.
        git("fetch", "--no-tags", "origin", base)
    objects = git("rev-list", "--objects", head, "^" + base).splitlines()
    for entry in objects:
        oid, _, path = entry.partition(b" ")
        if contains_link(path):
            raise ValueError()
        kind = git("cat-file", "-t", oid).strip()
        if kind == b"commit":
            metadata.append(git("cat-file", "commit", oid))
        elif kind == b"blob" and contains_link(git("cat-file", "blob", oid)):
            raise ValueError()
    data = b"\n".join(metadata)
    if contains_link(data):
        raise ValueError()
    subprocess.run(
        ["gitleaks", "stdin", "--redact", "--no-banner"],
        input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
    )


if __name__ == "__main__":
    try:
        audit(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()))
    except Exception:
        sys.exit("Privacy check failed. Review new files, commit metadata and PR text locally.")
