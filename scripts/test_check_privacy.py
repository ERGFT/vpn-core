#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise ignore rules with synthetic paths, never local file contents."""
from contextlib import chdir
from pathlib import Path
import subprocess
import tempfile
import unittest

from check_privacy import audit_paths, check_private_paths, git


ROOT = Path(__file__).resolve().parents[1]
PRIVATE = (
    "AGENTS.md", "core/AGENTS.md", "ffi/AGENTS.override.md", "docs/CLAUDE.md",
    "lib/CODEX.md", ".cursor/rules/local.mdc", "app/.cursorrules",
    ".claude/projects/demo/memory/MEMORY.md", "core/.codex/sessions/a.jsonl",
    "tools/.agents/notes.md", ".agent-memory/cache.json", "Claude outputs/a.md",
    "private-specs/plan.md", ".private/archive.zip", "docs/notes.local.md",
    "chat-exports/demo.html", "sub/chat.html", "sub/conversations.json",
    "chatgpt-export-01.zip", "claude-export.zip", "tmp/example.local.zip",
    "logs/app.log.1", "logs/app.log.gz", "crash.mdmp", "crash.dmp",
    "core/app.hprof", "config.json", "client.json", "test/config.local.yaml",
    "tmp/.env", "test/.env.production", "tmp/id_ed25519", "auth.txt",
    "identity.private.pem", "secret.key", "test.local.ovpn",
)
PUBLIC = (
    ".env.example", "examples/.env.sample", "docs/.env.template",
    "examples/sing-box.json", "examples/xray.json", "examples/config.json",
    "examples/reality-client.service", "core/tests/fixtures/config.json",
    "tests/fixtures/public.pem", "docs/PLAN.md", "docs/MEMORY.md",
    ".github/workflows/privacy.yml", "docs/archive.zip", ".cargo/config.toml",
    "fuzz/Cargo.lock", "core/tests/log_privacy.rs", "ffi/abi-baseline.json",
)


class PrivacyPaths(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(ROOT))
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q", "--template=", str(tmp)], check=True)
        for path in git("ls-files", "-z", "--", ".gitignore", ":(glob)**/.gitignore").split(b"\0"):
            if path:
                src = Path(path.decode())
                (tmp / src).parent.mkdir(parents=True, exist_ok=True)
                (tmp / src).write_bytes(src.read_bytes())
        self.enterContext(chdir(tmp))
        git("config", "core.excludesFile", str(tmp / "empty-excludes"))
        git("config", "user.name", "Fixture")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "commit.gpgSign", "false")

    def test_ignore_rules_and_policy(self):
        paths = PRIVATE + PUBLIC + ("fuzz/corpus/item", "vendor/smoltcp-window-patch/a.pcap")
        data = b"".join(p.encode() + b"\0" for p in paths)
        result = subprocess.check_output(
            ["git", "check-ignore", "-v", "--no-index", "--non-matching", "-z", "--stdin"],
            input=data,
        ).decode().split("\0")
        self.assertEqual(len(result), 4 * len(paths) + 1)
        for offset in range(0, len(result) - 1, 4):
            source, _, pattern, path = result[offset:offset + 4]
            with self.subTest(path=path):
                ignored = bool(pattern) and not pattern.startswith("!")
                self.assertEqual(ignored, path not in PUBLIC)
                if path in PRIVATE:
                    self.assertEqual(source, ".gitignore")
        check_private_paths(b"".join(p.encode() + b"\0" for p in PUBLIC))
        for path in ("app/agents.md", "docs/.codex/history.jsonl", ".env.prod"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                check_private_paths(path.encode() + b"\0")

    def test_forced_add_and_removed_intermediate_path(self):
        Path("public.md").write_text("fixture")
        git("add", "public.md")
        git("commit", "-qm", "base")
        base = git("rev-parse", "HEAD").decode().strip()
        Path("AGENTS.md").write_text("fixture")
        git("add", "-f", "AGENTS.md")
        with self.assertRaises(ValueError):
            audit_paths(base, base)
        git("commit", "-qm", "same blob under a private name")
        git("rm", "-q", "AGENTS.md")
        git("commit", "-qm", "remove")
        audit_paths("HEAD", "HEAD")
        with self.assertRaises(ValueError):
            audit_paths("HEAD", base)

    def test_nested_exception_cannot_bypass_policy(self):
        Path("app").mkdir()
        Path("app/.gitignore").write_text("!.env\n")
        Path("app/.env").write_text("fixture")
        git("add", "app/.env")
        with self.assertRaises(ValueError):
            check_private_paths(git("ls-files", "-z"))


if __name__ == "__main__":
    unittest.main()
