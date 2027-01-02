# TUN — the computer's TCP and UDP traffic

[Русский](TUN.md) | **English**

[Multiple tunnels](MULTI_TUNNEL.en.md) — experimental, opt-in. Use a single TUN with DNS interception and fake-IP. The guide includes two configurations checked by the CLI and SDK.

See the [project map](PROJECT_MAP.en.md) for the packet path and sources. When supplying `tun_fd`, the host creates the interface and manages routes. Restart to change TUN inbound settings.

The `tun` inbound routes IP traffic through a virtual interface; the core
forwards TCP and UDP connections. Set it in the [config file](CONFIG.en.md),
usually together with [DNS](DNS.en.md).

The `tun` inbound creates a virtual network interface and, with `auto_route`,
redirects system routes into it. Programs do not need separate proxy settings,
but the core handles only TCP and UDP:

The following JSONC fragment is partial, not a complete config file: it shows
TUN fields and related rules. For complete configuration examples, see the
[config guide](CONFIG.en.md).

```jsonc
"inbounds": [
  { "type": "tun", "tag": "tun",
    "address": ["172.19.0.1/30"],               // default, plus fdfe:dcba:9876::1/126
    "auto_route": true,                         // route system TCP/UDP traffic through TUN (default)
    "strict_route": true,                       // kill switch
    "route_exclude_address": ["192.168.0.0/16"] }
],
"route": {
  "rules": [
    { "action": "sniff" },                       // domain from SNI/Host and from QUIC (HTTP/3)
    { "protocol": "dns", "action": "hijack-dns" } // DNS to port 53 of any address — dns section
  ]
}
```

In Xray — the `"protocol": "tun"` inbound (`settings.name`, `settings.MTU`);
DNS is hijacked by an `inboundTag` rule → a `dns` outbound.

- `sniff` in TUN also finds the domain of QUIC: the ClientHello is assembled
  from the first Initial packets (their keys are derived from the plaintext
  Connection ID), so domain rules work for HTTP/3 too. Non-QUIC — no delay;
  QUIC waits for the second packet for at most 300 ms.
- Requires administrator (Windows) or root (Linux) rights. On Windows,
  `wintun.dll` (from [wintun.net](https://www.wintun.net/), amd64) must be
  next to `reality-client.exe`.
- `auto_route` routes system traffic into TUN; the core handles only TCP and
  UDP there. The client's own connections (to the server, `direct`, DNS)
  bypass TUN: on Linux they are marked
  (`SO_MARK`), on Windows they are bound to the physical interface. There is
  no loop, and `direct` rules work as usual. If the computer has no IPv6,
  IPv6 is not routed into TUN.
- With a `hijack-dns` rule, DNS queries to port 53 of any address are
  answered by the `dns` section (without it — a config error). Fake-IP works
  fully with TUN: the program gets a 198.18.x.x address, and the client
  connects by name through the server.
- Exiting the client (Ctrl+C, closing the window) restores the routes. If
  the client is killed, the interface disappears together with its routes —
  the network works directly again. With `strict_route` — the opposite:
  the network stays closed (kill switch) until the client is started again
  or `reality-client --tun-cleanup` is run. On Linux, networks excluded
  with `route_exclude_address` remain reachable after a crash; the
  `unreachable` rule blocks other routes. While the client is running, its
  marked connections bypass TUN. On Windows, exclusion routes support IPv4
  only: an IPv6 `route_exclude_address` entry does not bypass TUN and triggers
  a warning. WFP allows IPv4 destinations in `route_exclude_address`. It also
  allows DHCP when IPv4 is routed, and NDP (ICMPv6), DHCPv6, and link-local
  when IPv6 is routed. Persistent WFP filters
  (which survive a reboot) block other connections; the Windows service
  restarts itself after a crash. The system DNS is closed too: the server
  name resolves on restart
  if the server address is an IP or the `dns` section has a server by IP
  with `"detour": "direct"`. On Windows, for the first few seconds after
  the kill switch turns on, the system is still "identifying" the TUN
  interface and its DNS queries may fail; after a few seconds names
  resolve through the tunnel.
- `auto_route` is held by one instance per computer (on Linux — per
  network namespace): the routing table, rules and WFP filters are shared.
  A second instance with `auto_route` will not start. The current runtime
  error is in Russian and means “auto_route is already held by another
  running reality-client instance.” `--tun-cleanup` touches nothing while
  one is running and exits with an error.
- On Linux the client uses rule priorities 9000–9002 and routing table
  2022 and marks its entries with protocol 202 (`ip rule … proto 202`).
  It removes only marked entries — on exit, on the next start after
  `kill -9` and in `--tun-cleanup`. If those priorities or that table
  already hold someone else's rules or routes (another VPN, a network
  manager), `auto_route` is not enabled: the error lists the occupied
  entries, and they are left unchanged. Linux 4.17 or newer is required
  (rule marks).
- A system DNS server (`"type": "local"`) together with TUN is a config
  error: system DNS itself goes through TUN (a loop).
- Limitations: the TUN stack drops ICMP (including ping), broadcast, and
  multicast packets. The Windows kill switch separately lets NDP (ICMPv6)
  pass over the physical interface through WFP. On Windows,
  `route_exclude_address` supports IPv4 only; with the local network excluded,
  Windows may query the router's DNS directly.
