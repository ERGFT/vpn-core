#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the optional Go/Rust loopback compatibility matrix."""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix="vpn-core-hybrid-") as directory:
        work = Path(directory)
        suffix = ".exe" if os.name == "nt" else ""
        peer = work / ("peer" + suffix)
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer, "."],
                       cwd=ROOT / "interop/hybrid-peer", check=True)
        cargo = ["cargo", "build", "--locked", "--release", "-p", "reality-core",
                 "--example", "hybrid_probe", "--message-format=json-render-diagnostics"]
        result = subprocess.run(cargo, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
        probe, = [obj["executable"] for obj in map(json.loads, result.stdout.splitlines())
                  if obj.get("executable") and obj["target"]["name"] == "hybrid_probe"]
        endpoints = work / "endpoints"
        with endpoints.open("wb") as out:
            server = subprocess.Popen([peer, "server.der"], cwd=work, stdout=out)
        try:
            deadline = time.monotonic() + 10
            while endpoints.read_bytes().count(b"\n") < 4:
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("loopback peer failed to start")
                time.sleep(0.05)
            subprocess.run([probe], cwd=work, timeout=150, check=True)
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
