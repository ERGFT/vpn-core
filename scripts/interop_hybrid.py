#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the optional Go/Rust loopback compatibility matrix."""
from pathlib import Path
import argparse
import json
import statistics
import os
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


CASES = (
    "mixed-tls-default", "classic-quic-default", "mixed-tls-strict",
    "mixed-quic-default", "classic-tls-default", "mixed-quic-strict",
)


def summary(folder, hz):
    print("case p50_ms p95_ms round_min_p50 round_max_p50 cpu_ms rss_kib peak_kib")
    for case in sorted(CASES):
        times, cpu, rss, peak, medians = [], [], [], [], []
        for run in range(len(CASES)):
            lines = (folder / f"{case}-{run}.csv").read_text().splitlines()
            if len(lines) != 203 or lines[2] != "handshake_ns":
                raise ValueError(f"Incomplete benchmark {case} {run}")
            ticks, _, after, high = lines[1].split(",")
            if ticks and hz:
                cpu.append(1000 * int(ticks) / hz / 200)
            if after:
                rss.append(int(after))
            if high:
                peak.append(int(high))
            values = [int(ns) / 1e6 for ns in lines[3:]]
            times.extend(values)
            medians.append(statistics.median(values))
        latency = (statistics.median(times), sorted(times)[len(times)*95//100-1],
                   min(medians), max(medians))
        print(case, *(round(x, 3) for x in latency),
              round(statistics.mean(cpu), 3) if len(cpu) == len(CASES) else "-",
              statistics.median(rss) if len(rss) == len(CASES) else "-",
              max(peak) if len(peak) == len(CASES) else "-")


def benchmark(probe, work, folder):
    folder.mkdir()
    for run in range(len(CASES)):
        for case in CASES[run:] + CASES[:run]:
            with (folder / f"{case}-{run}.csv").open("xb") as out:
                subprocess.run([probe, "--bench", *case.split("-")], cwd=work,
                               stdout=out, check=True, timeout=180)
    hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else None
    summary(folder, hz)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", type=Path, help="write measurements into a NEW directory")
    args = parser.parse_args()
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
            if args.bench is not None:
                benchmark(probe, work, args.bench)
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
