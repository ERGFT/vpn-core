#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Propose generated regions only, using the trusted default-branch workflow.

Never check out the proposed tree or run a command from a pull request.
Only the Git index is updated. No pushing to the source branch or main.
"""
import json
import os
from pathlib import Path
import re
import subprocess

REGIONS = {"CLI": ("options",), "LIBRARY": ("abi",),
           "PROJECT_MAP": ("map",), "ARCHITECTURE": ("workspace", "outbounds", "limits")}
ALLOWED = {f"docs/{topic}{lang}.md": keys for topic, keys in REGIONS.items()
           for lang in ("", ".en")}
ALLOWED["docs/project-map.html"] = ("components",)


def run(*args, data=None):
    return subprocess.check_output(args, input=data).decode("utf-8").strip()


def outside(path, text):
    for key in ALLOWED[path]:
        left, right = f"<!-- generated:{key} -->", f"<!-- /generated:{key} -->"
        if path.endswith(".html"):
            left, right = "// generated:components", "// /generated:components"
        if text.count(left) != 1 or text.count(right) != 1 or text.index(left) >= text.index(right):
            raise ValueError(f"{path}: invalid markers")
        text = text.split(left)[0] + left + right + text.split(right)[1]
    return text


def apply_patch(sha, patch):
    if not 0 < len(patch) <= 2_000_000:
        raise ValueError("Invalid patch size")
    run("git", "read-tree", sha)
    run("git", "apply", "--cached", "--whitespace=error", "-", data=patch)
    paths = run("git", "diff", "--cached", "--no-renames", "--name-only", "-z", sha)
    for path in paths.rstrip("\0").split("\0"):
        if path not in ALLOWED:
            raise ValueError("Unexpected path in documentation patch")
        if not run("git", "ls-files", "-s", "--", path).startswith("100644 "):
            raise ValueError("Unexpected mode")
        before = subprocess.check_output(["git", "show", f"{sha}:{path}"]).decode()
        after = subprocess.check_output(["git", "show", f":{path}"]).decode()
        if outside(path, before) != outside(path, after):
            raise ValueError(f"{path}: patch outside generated regions")
    return run("git", "write-tree")


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    job = event["workflow_run"]
    repo = os.environ["GITHUB_REPOSITORY"]
    sha, base = job["head_sha"], job["head_branch"]
    if job["head_repository"]["full_name"] != repo or not re.fullmatch("[0-9a-f]{40}", sha):
        return
    if not base or base.startswith(("automation/docs-", "-")):
        return
    run("git", "check-ref-format", "--branch", base)
    if job["event"] == "pull_request":
        parents = json.loads(run("gh", "pr", "list", "--repo", repo, "--state", "open",
                                 "--head", base, "--json", "headRefOid,isCrossRepository"))
        if not any(not p["isCrossRepository"] and p["headRefOid"] == sha for p in parents):
            return
    elif job["event"] not in ("schedule", "push", "workflow_dispatch") or base != "main":
        return
    branch = f"automation/docs-{sha}"
    ref = f"refs/heads/{base}"
    run("git", "fetch", "--no-tags", "--depth=1", "origin", ref)
    if run("git", "rev-parse", "FETCH_HEAD") != sha:
        print("Source advanced. Ignore this run.")
        return
    path = Path(os.environ["PATCH_DIR"]) / "documentation.patch"
    if path.is_symlink() or not path.is_file():
        raise ValueError("No regular patch file")
    tree = apply_patch(sha, path.read_bytes())
    existing = run("gh", "pr", "list", "--repo", repo, "--head", branch,
                   "--state", "all", "--json", "number")
    if json.loads(existing):
        print("Already proposed for this revision.")
        return
    run("git", "config", "user.name", "github-actions[bot]")
    run("git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    commit = run("git", "commit-tree", tree, "-p", sha, "-m", "docs: synchronize generated references")
    run("gh", "auth", "setup-git")
    run("git", "push", "origin", f"{commit}:refs/heads/{branch}")
    print(run("gh", "pr", "create", "--repo", repo, "--base", base, "--head", branch,
              "--title", f"docs: update generated sections for {sha[:12]}",
              "--body", f"Source revision: {sha}. Review the generated diff. "
              "Approve workflow execution if GitHub requires it. Merge only after all checks pass."))


if __name__ == "__main__":
    main()
