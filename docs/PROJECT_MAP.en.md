# Project map

[Русский](PROJECT_MAP.md) · [English](PROJECT_MAP.en.md)

[Open the interactive map](https://ergft.github.io/vpn-core/#en). For offline use, double-click `open-map.cmd` on Windows or open [project-map.html](project-map.html) from a local checkout in a browser. GitHub displays the HTML source. Source links require internet access.

## Connection path

Solid arrows follow a request. Dashed arrows show conditional paths or lookups. DNS listeners and intercepted port 53 traffic use the core DNS service. DNS has a separate outbound selection.

```mermaid
flowchart TB
    P["SOCKS5 · HTTP · mixed"] --> R{"Router"}
    T["TUN"] --> R
    T -. "UID" .-> H["Host"]
    T -. "53" .-> D["DNS · FakeIP"]
    DI["DNS UDP / TCP"] --> D
    R -.-> M["Domain · IP · Geo · UID"]
    R -. "IP / FakeIP" .-> D
    R --> O["Outbound"]
    R --> G["Selector · URLTest · Fallback"] --> O
    D -. "detour" .-> O
    O --> B["Direct · Block · DNS"]
    O --> F["SOCKS5 · HTTP CONNECT"]
    O --> V["VLESS · Vision / Trojan"] --> C["TCP · WS · gRPC · HTTPUpgrade · XHTTP"]
    O --> SS["Shadowsocks"]
    O --> HY["Hysteria 2"] --> Q["QUIC"]
    C -. "HTTP/3" .-> Q
    C -.-> TLS["TLS · REALITY"]
```

## Control and lifecycle

```mermaid
flowchart LR
    CLI["CLI"] --> A["App"]
    SDK["C ABI"] --> A
    C["Config"] --> A
    A --> L["Running"]
    L --> K["Controller"]
    API["API · Clash"] --> K
    K --> P["prepare_reload"] --> U["publish_reload"] --> R["RouterHandle"]
    K --> G["Groups"]
    S["Subscriptions"] --> G
    R --> T["Tracker"] --> E["Events"] --> API
```

A failed preparation keeps the old rules active. A successful reload routes new connections through the new configuration. Established TCP connections keep their existing outbound.

## Cargo dependencies

Arrows point from a consumer to a local dependency. External packages are omitted.

<!-- generated:map -->
```mermaid
flowchart TD
    pkg0["bench"]
    pkg0 --> pkg3
    pkg1["fpcheck"]
    pkg1 --> pkg3
    pkg2["reality-client"]
    pkg2 --> pkg3
    pkg3["reality-core"]
    pkg3 --> pkg4
    pkg3 --> pkg6
    pkg3 --> pkg7
    pkg3 --> pkg8
    pkg4["reality-errors"]
    pkg5["reality-ffi"]
    pkg5 --> pkg3
    pkg6["reality-net"]
    pkg6 --> pkg4
    pkg7["reality-relay"]
    pkg7 --> pkg4
    pkg8["reality-transport"]
    pkg8 --> pkg4
```

## Entry points and control

| Component | Purpose | Sources |
|---|---|---|
| CLI | Client and service startup | [`bin/client/src/main.rs`](../bin/client/src/main.rs) |
| SDK · C ABI | Embedded lifecycle and host callbacks | [`ffi/src/lib.rs`](../ffi/src/lib.rs) · [`ffi/include/reality.h`](../ffi/include/reality.h) |
| Config | Parse configuration files and links | [`core/src/app/config/mod.rs`](../core/src/app/config/mod.rs) · [`core/src/app/config/link.rs`](../core/src/app/config/link.rs) |
| Subscriptions | Import, cache and schedule updates | [`core/src/app/subscription.rs`](../core/src/app/subscription.rs) · [`core/src/app/subscription/formats.rs`](../core/src/app/subscription/formats.rs) · [`core/src/app/subscription/schedule.rs`](../core/src/app/subscription/schedule.rs) |
| Control | Local API and supported Clash operations | [`core/src/app/api.rs`](../core/src/app/api.rs) · [`core/src/app/clash.rs`](../core/src/app/clash.rs) |

## Ingress

| Component | Purpose | Sources |
|---|---|---|
| App · Controller | Build, start, reload and stop | [`core/src/app/mod.rs`](../core/src/app/mod.rs) · [`core/src/app/composition.rs`](../core/src/app/composition.rs) · [`core/src/app/outbound_factory.rs`](../core/src/app/outbound_factory.rs) |
| SOCKS5 · HTTP | Accept clients and handle mixed mode | [`core/src/app/proxy_in.rs`](../core/src/app/proxy_in.rs) · [`core/src/app/http_in.rs`](../core/src/app/http_in.rs) · [`core/src/socks5`](../core/src/socks5) |
| TUN | TCP and UDP from the virtual interface | [`core/src/app/tun/mod.rs`](../core/src/app/tun/mod.rs) · [`core/src/app/tun/udp.rs`](../core/src/app/tun/udp.rs) |
| OS and host | Descriptor, UID, socket protection and routes | [`core/src/app/tun/host.rs`](../core/src/app/tun/host.rs) · [`core/src/connection_owner.rs`](../core/src/connection_owner.rs) · [`core/src/net_protect.rs`](../core/src/net_protect.rs) · [`core/src/app/tun/route/linux.rs`](../core/src/app/tun/route/linux.rs) · [`core/src/app/tun/route/windows.rs`](../core/src/app/tun/route/windows.rs) · [`core/src/app/tun/wfp.rs`](../core/src/app/tun/wfp.rs) |
| Sniffing | Destination name from initial packets | [`core/src/app/sniff.rs`](../core/src/app/sniff.rs) · [`core/src/app/sniff_quic.rs`](../core/src/app/sniff_quic.rs) |

## Routing and state

| Component | Purpose | Sources |
|---|---|---|
| Router | First matching rule or default outbound | [`core/src/app/router.rs`](../core/src/app/router.rs) · [`core/src/app/rules.rs`](../core/src/app/rules.rs) |
| Matchers | Domains, IPs, geo data and rule sets | [`core/src/app/matchers.rs`](../core/src/app/matchers.rs) · [`core/src/app/geo.rs`](../core/src/app/geo.rs) · [`core/src/app/ruleset.rs`](../core/src/app/ruleset.rs) |
| DNS · FakeIP | Server selection, response cache, bootstrap and detour | [`core/src/app/dns_in.rs`](../core/src/app/dns_in.rs) · [`core/src/app/dns/mod.rs`](../core/src/app/dns/mod.rs) · [`core/src/app/dns/policy.rs`](../core/src/app/dns/policy.rs) · [`core/src/app/dns/cache.rs`](../core/src/app/dns/cache.rs) · [`core/src/app/dns/fakeip.rs`](../core/src/app/dns/fakeip.rs) · [`core/src/app/dns/upstream.rs`](../core/src/app/dns/upstream.rs) |
| Groups | Select a member and measure latency | [`core/src/app/group.rs`](../core/src/app/group.rs) · [`core/src/app/http_client.rs`](../core/src/app/http_client.rs) |
| Tracker and events | Counters, snapshots and notifications | [`core/src/app/stats.rs`](../core/src/app/stats.rs) · [`core/src/app/stats/view.rs`](../core/src/app/stats/view.rs) · [`core/src/app/events.rs`](../core/src/app/events.rs) |

## Outbounds and protocols

| Component | Purpose | Sources |
|---|---|---|
| Outbounds | Direct, block, DNS and proxy outbounds | [`core/src/app/outbound.rs`](../core/src/app/outbound.rs) · [`core/src/app/outbound`](../core/src/app/outbound) · [`core/src/app/socks_out.rs`](../core/src/app/socks_out.rs) · [`core/src/app/http_connect_out.rs`](../core/src/app/http_connect_out.rs) |
| VLESS · Vision | Commands, Vision, multiplexing and XUDP | [`core/src/app/vless_out.rs`](../core/src/app/vless_out.rs) · [`core/src/vless/dial.rs`](../core/src/vless/dial.rs) · [`core/src/vless/protocol.rs`](../core/src/vless/protocol.rs) · [`core/src/vless/vision.rs`](../core/src/vless/vision.rs) · [`core/src/vless/mux.rs`](../core/src/vless/mux.rs) · [`core/src/vless/xudp.rs`](../core/src/vless/xudp.rs) |
| Trojan | Protocol over a shared channel | [`core/src/app/trojan_out.rs`](../core/src/app/trojan_out.rs) · [`core/src/trojan.rs`](../core/src/trojan.rs) |
| Shadowsocks | Classic AEAD and SIP022 | [`core/src/app/shadowsocks_out.rs`](../core/src/app/shadowsocks_out.rs) · [`core/src/shadowsocks_protocol.rs`](../core/src/shadowsocks_protocol.rs) |
| Hysteria 2 | Shared QUIC session and UDP relay | [`core/src/app/hysteria2_out.rs`](../core/src/app/hysteria2_out.rs) · [`core/src/hysteria2_transport.rs`](../core/src/hysteria2_transport.rs) · [`core/src/hysteria2_socket.rs`](../core/src/hysteria2_socket.rs) · [`core/src/hysteria2_udp.rs`](../core/src/hysteria2_udp.rs) |

## Networking

| Component | Purpose | Sources |
|---|---|---|
| Channels | TCP, WebSocket, gRPC, HTTPUpgrade and XHTTP | [`core/src/transport/mod.rs`](../core/src/transport/mod.rs) · [`core/src/transport/config.rs`](../core/src/transport/config.rs) · [`core/src/transport/ws.rs`](../core/src/transport/ws.rs) · [`core/src/transport/grpc.rs`](../core/src/transport/grpc.rs) · [`core/src/transport/httpupgrade.rs`](../core/src/transport/httpupgrade.rs) · [`core/src/transport/xhttp.rs`](../core/src/transport/xhttp.rs) · [`core/src/transport/xhttp_settings.rs`](../core/src/transport/xhttp_settings.rs) |
| TLS · REALITY | Dialing, client profile and server verification | [`core/src/transport/tcp_tls.rs`](../core/src/transport/tcp_tls.rs) · [`core/src/reality`](../core/src/reality) · [`core/src/fingerprint`](../core/src/fingerprint) · [`vendor/rustls-reality-patch`](../vendor/rustls-reality-patch) |
| QUIC | UDP adapters for HTTP/3, DoQ and Hysteria 2 | [`core/src/transport/quic.rs`](../core/src/transport/quic.rs) |
| reality-transport | Pools, record boundaries and fragmentation | [`crates/transport/src/h2pool.rs`](../crates/transport/src/h2pool.rs) · [`crates/transport/src/raw.rs`](../crates/transport/src/raw.rs) · [`crates/transport/src/fragment.rs`](../crates/transport/src/fragment.rs) |
| Shared crates | Network contracts, errors and relay | [`crates/net/src/lib.rs`](../crates/net/src/lib.rs) · [`crates/errors/src/lib.rs`](../crates/errors/src/lib.rs) · [`crates/relay/src/lib.rs`](../crates/relay/src/lib.rs) |

## Engineering and delivery

| Component | Purpose | Sources |
|---|---|---|
| Checks | Integration and interoperability | [`core/tests`](../core/tests) · [`scripts/interop_xray.sh`](../scripts/interop_xray.sh) · [`scripts/interop_hysteria2.sh`](../scripts/interop_hysteria2.sh) · [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |
| Experimental | VMess outside runtime routing and ClientHello analysis | [`core/src/vmess.rs`](../core/src/vmess.rs) · [`core/src/vmess`](../core/src/vmess) · [`bin/fpcheck`](../bin/fpcheck) |
| Benchmarks | Measurements and fuzzing | [`bench`](../bench) · [`fuzz`](../fuzz) · [`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml) |
| SDK and release | Package, check C ABI and publish | [`scripts/package_ffi_sdk.py`](../scripts/package_ffi_sdk.py) · [`scripts/check_ffi_abi.py`](../scripts/check_ffi_abi.py) · [`scripts/test_ffi_sdk_consumer.py`](../scripts/test_ffi_sdk_consumer.py) · [`.github/workflows/release.yml`](../.github/workflows/release.yml) |
| Dependencies | Workspace and local patches | [`Cargo.toml`](../Cargo.toml) · [`Cargo.lock`](../Cargo.lock) · [`vendor/smoltcp-window-patch`](../vendor/smoltcp-window-patch) |
<!-- /generated:map -->

[Architecture](ARCHITECTURE.en.md) · [Repository](REPOSITORY.en.md) · [Documentation](README.en.md)
