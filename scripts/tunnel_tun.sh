#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build unprivileged. Only the test binary and network setup need a namespace.
set -euo pipefail
binary="$(cargo test --locked -p reality-core --features multi-tunnel --test tunnel_tun \
    --no-run --message-format=json | python3 -c '
import json, sys
paths = [m["executable"] for line in sys.stdin if (m := json.loads(line)).get("executable")
         and m["target"]["name"] == "tunnel_tun"]
assert len(paths) == 1
print(paths[0])')"
sudo unshare --net bash -eu -o pipefail -c '
    ip link set lo up
    ip addr add 10.77.0.1/32 dev lo
    ip addr add 10.77.0.2/32 dev lo
    ip link add sink0 type dummy
    ip addr add 192.0.2.1/32 dev sink0
    ip link set sink0 up
    ip route add default dev sink0
    # Account for any port-53 traffic outside mt0. Test upstreams use high ports.
    iptables -N DNS_BYPASS
    iptables -A DNS_BYPASS -j REJECT
    for proto in udp tcp; do
        iptables -A OUTPUT ! -o mt0 -p "$proto" --dport 53 -j DNS_BYPASS
    done
    VPN_CORE_TEST_NETNS=1 timeout 40s python3 scripts/tunnel_capture.py "$1"
    iptables -nvxL DNS_BYPASS
    iptables -nvxL DNS_BYPASS | grep -Eq "^[[:space:]]*0[[:space:]]+0[[:space:]]+REJECT"
' bash "$binary"
