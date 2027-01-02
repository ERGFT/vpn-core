#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the isolated Linux fixture with a live packet monitor. Never save payloads."""
from collections import Counter, defaultdict
import resource
import socket
import struct
import subprocess
import sys


def main():
    dns = Counter()
    connects = defaultdict(set)
    requests = set()
    # Cooked packets start at the IP header on both loopback and TUN.
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as capture:
        capture.settimeout(0.1)
        with subprocess.Popen([sys.argv[1], "--ignored", "--exact", "two_owners_one_tun",
                               "--nocapture"]) as child:
            while True:
                try:
                    data, (interface, protocol, direction, *_) = capture.recvfrom(128)
                except socket.timeout:
                    if child.poll() is not None:
                        break
                    continue
                if direction != socket.PACKET_OUTGOING:
                    continue
                if protocol == 0x86DD:
                    if data[6] in (6, 17):
                        raise SystemExit("unexpected IPv6 transport traffic")
                    continue
                if protocol != 0x0800 or data[9] not in (6, 17):
                    continue
                transport = data[9]
                offset = (data[0] & 15) * 4
                src, dst = struct.unpack_from("!HH", data, offset)
                address = socket.inet_ntoa(data[16:20])
                if interface == "mt0":
                    if dst == 53:
                        requests.add(transport)
                    elif dst != 8080 or not address.startswith("198.18."):
                        raise SystemExit("unexpected TUN destination")
                    continue
                if interface != "lo" or dst == 53:
                    raise SystemExit("traffic escaped the fixture")
                if dst in (10053, 10054) and transport == 17 and address == "127.0.0.1":
                    dns[dst] += 1
                elif dst in (19099, 8080) and transport == 6:
                    if data[offset + 13] & 2:
                        connects[address, dst].add(src)
                elif dst == 8080 and transport == 17 and address in ("10.77.0.1", "10.77.0.2"):
                    continue
                elif src not in (8080, 10053, 10054, 19099):
                    raise SystemExit("unexpected loopback destination")
            if child.returncode:
                raise SystemExit(child.returncode)
        # SOL_PACKET / PACKET_STATISTICS. An incomplete capture cannot pass.
        _, drops = struct.unpack("II", capture.getsockopt(263, 6, 8))
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(f"Linux test process peak RSS {usage.ru_maxrss} KiB, "
          f"user CPU {usage.ru_utime:.4f}s, system CPU {usage.ru_stime:.4f}s")
    counts = {k: len(v) for k, v in connects.items()}
    print(f"DNS transports={requests}, upstream queries={dns}, TCP opens={counts}, drops={drops}")
    if drops or requests != {6, 17} or dns != {10053: 2, 10054: 2}:
        raise SystemExit("incomplete capture or unexpected DNS traffic")
    # 16 per exit under load, two initial connections, one redirected on
    # reload and two successful controls during failures. No fallback opens.
    if counts != {("10.77.0.1", 8080): 17, ("10.77.0.2", 8080): 20,
                  ("127.0.0.1", 19099): 1}:
        raise SystemExit("missing or unexpected outbound connection")


if __name__ == "__main__":
    main()
