#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Probe the actual CLI and C ABI from a single Cargo output directory."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("mode", choices=["on", "off"])
    parser.add_argument("--only", choices=["cli", "sdk"])
    args = parser.parse_args()
    directory = args.directory.resolve()
    windows = sys.platform == "win32"
    cli = directory / ("reality-client.exe" if windows else "reality-client")
    library = {"win32": "reality.dll", "darwin": "libreality.dylib"}.get(
        sys.platform, "libreality.so"
    )
    root = Path(__file__).resolve().parents[1]
    version = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if args.only != "sdk":
        output = subprocess.check_output([str(cli), "--version"], timeout=20)
        if output.splitlines()[0] != f"reality-client {version}".encode():
            raise SystemExit("CLI version differs from the workspace")
    if args.only != "cli":
        sdk = ctypes.CDLL(str(directory / library))
        sdk.rc_version.argtypes = []
        sdk.rc_version.restype = ctypes.c_char_p
        if sdk.rc_version() != version.encode():
            raise SystemExit("SDK version differs from the workspace")
        validate = sdk.rc_validate
        validate.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        validate.restype = ctypes.c_int
    legacy = {
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 0}],
        "outbounds": [{"type": "direct", "tag": "plain"}],
        "route": {"final": "plain"},
    }
    tunnels = {
        "inbounds": [{"type": "tun", "tag": "tun", "dns_hijack": True}],
        "outbounds": legacy["outbounds"],
        "dns": {"final": "fake", "servers": [
            {"type": "fakeip", "tag": "fake"},
            {"tag": "local", "address": "192.0.2.1:53", "detour": "plain"},
        ]},
        "tunnels": [
            {"tag": tag, "outbound": "plain", "dns": "local", "resolve": "local"}
            for tag in ("one", "two")
        ],
        "route": {"rules": [{"user_id": 42, "tunnel": "one"}], "final_tunnel": "two"},
    }
    invalid = dict(tunnels, route={"final_tunnel": "missing"})
    examples = root / "examples"
    if args.only == "sdk" and args.mode == "on":
        examples = directory.parent / "examples"
    enabled = args.mode == "on"
    cases = [("legacy", legacy, True), ("two tunnels", tunnels, enabled),
             ("unknown tunnel", invalid, False)]
    for name in ("local", "remote"):
        example = examples / f"multi-tunnel-{name}.json"
        cases.append((name, json.loads(example.read_text(encoding="utf-8")), enabled))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "probe.json"
        for label, config, expected in cases:
            data = json.dumps(config).encode()
            path.write_bytes(data)
            if args.only != "sdk":
                result = subprocess.run(
                    [str(cli), "--check", "--config", str(path)],
                    capture_output=True, timeout=20, check=False,
                )
                if result.returncode not in (0, 1) or (result.returncode == 0) != expected:
                    raise SystemExit(f"{label}: unexpected CLI exit {result.returncode}")
            if args.only != "cli" and validate(data, None) != int(expected):
                raise SystemExit(f"{label}: unexpected rc_validate result")
            print(f"multi-tunnel {args.mode}, {label}: {args.only or 'CLI and SDK'} OK")


if __name__ == "__main__":
    main()
