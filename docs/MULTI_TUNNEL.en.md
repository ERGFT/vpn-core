# Multiple tunnels through one TUN

[Русский](MULTI_TUNNEL.md) | **English**

Experimental feature. One system TUN interface receives TCP and UDP traffic. The core selects a logical tunnel with its own outbound and DNS for each flow. Two tunnels can use the same server and may share a public exit IP.

## Choose a build

The v0.4.0 plan includes separate CLI and SDK builds with the `-multi-tunnel` suffix before the file extension. Check for `"multi_tunnel": true` in the SDK's `manifest.json`. Extract the variants into separate directories because the libraries inside have identical names. Standard builds reject the `tunnels` field. Configurations without it retain ordinary routing.

Build from the repository root and check both examples without creating an interface.

```sh
cargo build --locked --release -p reality-client --features multi-tunnel
cargo build --locked --release -p reality-ffi --features multi-tunnel
target/release/reality-client --check --config examples/multi-tunnel-remote.json
target/release/reality-client --check --config examples/multi-tunnel-local.json
```

Expect exit code 0 from `--check` and a return value of 1 from `rc_validate` in the C ABI. Both build the configuration without testing server reachability, TUN permissions or system routes.

## Two examples

Both files disable `auto_route`. For live traffic, configure host routes or enable `auto_route` on a supported system. Route both DNS and application traffic into TUN. Replace the sample addresses, names and credentials. If you manage routes remotely, preserve a management connection first.

- [Remote resolution](../examples/multi-tunnel-remote.json). The first rule sends `corp.example` and its subdomains through `work`. For other destinations UID 10001 selects `media` and other known UIDs use `work`. Supply your VLESS and Hysteria 2 servers, UUID, password, TLS names and bootstrap address. This example needs the default `hysteria2` feature.
- [Local resolution](../examples/multi-tunnel-local.json). Two tunnels use the same `direct` outbound with different DNS servers. This teaching example provides no traffic encryption. `media.example` selects `media` immediately. For other names the `routing` resolver supplies addresses for the `192.0.2.0/24` rule. The `work` tunnel accepts only addresses that yield the same decision after local resolution. Other destinations are blocked. Replace all three DNS addresses and the test subnet.

For UID routing, the host supplies the owner of the original address and port tuple through `rc_start_isolated` or registers `rc_set_connection_owner` before `rc_start`. Android requires API 29+ and an application callback. Apps sharing a UID cannot be distinguished. Windows has no built-in application owner lookup. A flow is blocked if a rule needs an unknown UID. For a CLI without a callback, use domain or IP rules.

## Configure routing

Use sing-box format. Configure one `tun` inbound with `hijack-dns` or `dns_hijack: true` and a fake-IP server. Xray format, extra inbounds, groups and subscriptions are unsupported in this configuration. Use Clash `rule` mode.

| Field | Requirement |
|---|---|
| `tunnels[].tag` | Unique tunnel name. An `outbound` with the same tag remains a different action. |
| `outbound` | Concrete exit. The `detour` chain cannot contain groups, `block` or `dns`. |
| `dns` | Real DNS server whose `detour` matches the tunnel outbound. |
| `resolve` | `local` uses the tunnel resolver. `remote` sends the name to the proxy. Use `local` for `direct`. |
| `route.rules[]` | Choose `tunnel` or `outbound`. For the default choose `final_tunnel` or `final`. |

1. The core restores the name from fake-IP. Unknown addresses in the synthetic range are blocked. The first pass checks rules in order without DNS. A domain rule can win over an earlier IP rule.
2. If the name did not match and IP conditions exist, `ip_if_non_match` triggers a second pass through the required `route.resolver`. This server sees second-pass names. IP conditions cannot use `invert`, including conditions introduced by rule sets.
3. After a second-pass decision with local resolution, the core evaluates actual addresses against the same rules. Action kind and tag must match. The rule number may differ. If no address qualifies the connection is blocked. With `remote` the destination IP is unknown, so this guarantee is unavailable.

## DNS and isolation limits

- When fake-IP is selected, A and AAAA receive synthetic addresses subject to the address family strategy. HTTPS and SVCB receive empty answers. TXT, MX and SRV follow global DNS policy, including the first real server when no rule applies. Server order matters.
- An app's own DoH travels as an ordinary connection. It can bypass the tunnel resolver. Without fake-IP, site recognition depends on a visible name such as SNI.
- For server names, configure `dns.bootstrap` with a literal IP, UDP and an explicit `direct` detour. The local network can see the server name. Required DNS or proxy failures end the connection without retrying via system DNS, another tunnel or a fallback exit.
- The fake-IP table is shared. Tunnels have separate DNS and server address caches, HTTP/2 and HTTP/3 pools, QUIC connections and UDP sessions. TLS sessions and group hints remain with their client.

## Reload and verification

A new configuration is published as a whole after validation. Rule-only edits preserve tunnel contexts. Active flows can finish on the old snapshot. Rust callers can revoke retired flows with `Running::close_retired_tunnels`. The host signals network changes with `rc_network_changed`. Changing the TUN inbound or switching modes on a running instance requires a restart.

Linux CI exercises two synthetic UIDs, TCP and UDP, DNS and proxy failures, packet capture, network change and 16 reloads under load. Run `bash scripts/tunnel_tun.sh` from the repository on Linux with permission to create a network namespace and TUN. These checks do not establish physical phone compatibility or leak prevention under arbitrary host routing.
