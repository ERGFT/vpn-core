# Features and limitations

[Русский](FEATURES.md) | **English**

[Multiple tunnels](MULTI_TUNNEL.en.md) — experimental, opt-in. Use a single TUN with DNS interception and fake-IP. The guide includes two configurations checked by the CLI and SDK.

The full list of `vpn-core` engine and SDK/C ABI capabilities, plus the separate `reality-client` CLI, and how each capability was tested. Short version — [README](../README.en.md#features-and-status).

Use the [project map](PROJECT_MAP.en.md) to locate an implementation. The `0.3.0` CLI and SDK downloads use default features. Build the relevant package from source to enable `tuic`, `anytls` or `masque`. [`require_hybrid_tls`](CONFIG.en.md) is off by default.

## Selecting protocols at build time

Build one package at a time. Cargo combines features across selected packages.
The default build includes `shadowsocks`, `hysteria2` and the experimental `vmess` library.
To keep only Shadowsocks from this list, use the following command.

```sh
cargo build --locked --release -p reality-ffi --no-default-features --features shadowsocks
```

Use `reality-client` for the CLI or `reality-core` for Rust. Omit `--features shadowsocks` to remove all three. VLESS, Trojan, HTTP CONNECT, SOCKS5 and shared QUIC remain. Disabled outbounds cannot be used. VMess is an experimental AEAD outbound. Set `type` to `vmess` and provide a base64 JSON `vmess://` URI in `link` or `link_file`. URI subscriptions are supported. Each UDP association supports up to 32 destinations and datagrams of 1–16368 bytes. Structured VMess server imports and V2Ray interoperability remain unverified.

### TUIC v5

Use `cargo build -p reality-ffi --locked --no-default-features --features tuic` to opt in. Set `type` to `tuic` with `link` or `link_file`. URI lists are also supported. Use `tuic://UUID:PASSWORD@host:443?sni=example.org&alpn=h3&udp_relay_mode=quic` with a percent-encoded password. Certificate verification is mandatory. TCP streams share one QUIC connection. Each UDP association has its own connection and sends one packet per unidirectional stream. Native datagrams, TUIC fragmentation and 0-RTT are unsupported. The loopback check runs against sing-box.

### AnyTLS

Build with `cargo build -p reality-ffi --locked --no-default-features --features anytls`. The `anytls` outbound accepts `link`, `link_file` and URI subscriptions. Use `anytls://PASSWORD@host:443?sni=example.org` with a percent-encoded password. TLS verification is mandatory. This experimental client opens one session per TCP connection. UDP and session reuse are unsupported.

### MASQUE CONNECT-UDP

Build with `cargo build -p reality-ffi --locked --no-default-features --features masque`. The experimental `masque` outbound accepts `masque://host:443` via `link`, `link_file` and URI lists. It uses HTTP/3 with certificate verification, the default RFC 9298 path and HTTP Datagrams. Route only UDP to this outbound. TCP returns an error. CONNECT-IP and proxy authentication are unsupported. Each association accepts up to 32 targets. Loopback testing uses the same library for both endpoints.

### WireGuard for Rust applications

Build with `cargo build --locked -p reality-core --no-default-features --features wireguard`.
Use [Peer::connect](../core/src/wireguard.rs) with a fixed numeric endpoint, local private key, peer public key, optional preshared key and keepalive interval in seconds, and a nonempty list of allowed networks. Pass bounded Tokio channels to `Peer::run`. The app supplies raw IP packets and receives packets from allowed sources. It owns interface configuration, DNS, MTU and routes. Close a channel or cancel the future to stop. Recreate the peer when the network changes.

This experimental single-peer interface is off by default. It has no CLI, C ABI or JSON outbound. The local test uses two `nordisk-boringtun 0.8.0` peers. A separate sing-box 1.12.8 endpoint returned an IPv4 UDP echo in the Android x86_64 emulator.

### OpenVPN 3

Enable the Rust module with `cargo build --locked -p reality-core --no-default-features --features openvpn`. Building requires CMake, C++ and libclang. For Android, set the NDK, `ANDROID_PLATFORM` and system include paths for bindgen. Default builds exclude the native library.

Implement [Platform](../core/src/openvpn.rs) for socket protection, L3 setup from server options, packet delivery and events. Pass a self-contained `.ovpn` to `Session::prepare` and supply `credentials` if required. Run blocking `connect` on a worker thread and keep a clone for `send`, `network_changed` and `stop`. The app owns addresses, DNS and routes. This experimental interface is Rust only. CI covers profile evaluation and the disconnected state. An Android x86_64 emulator connected over loopback TCP to OpenVPN 2.7.10 with a null device. The server recorded a data frame. Return IP traffic and system TUN remain unverified.

## Features

Statuses:

- **ready** — works and is covered by tests (where stated — against real Xray-core);
- **experimental** — works, but has little testing or the result depends on the network;
- **not supported** — unavailable in the current version or stated scenario.
  This status does not describe project plans;
- **partially verified** — a specific part of the platform integration is checked, but not a full client or VPN scenario;
- **not tested on this platform** — the code exists but has not been properly tested on this OS.

| Feature | Status | How it was tested |
|---|---|---|
| `security=none` / `tls` / `reality` | ready | all three tested against real Xray-core |
| Transport `type=tcp` (a.k.a. `raw`) | ready | interop with Xray-core |
| Transports `type=ws` (`path=`, `host=`), `type=grpc` (`serviceName=`, "gun" mode), `type=httpupgrade` | ready | tested against real Xray-core; request HTTP headers match Chrome (as Xray does) |
| Transport `type=xhttp` (SplitHTTP): modes `packet-up`, `stream-up`, `stream-one`, HTTP/2, HTTP/1.1 and HTTP/3 (`alpn=h3`, QUIC), `extra=` | ready | HTTP/1.1 and h2 modes are tested against Xray-core with TLS and REALITY; all three HTTP/3 modes are tested with TLS. HTTP/3 requires `security=tls`; REALITY runs over TCP |
| XHTTP `downloadSettings`: separate download direction | ready | separate address/port and HTTP sessions are tested against Xray; HTTP/3 and `downloadSettings` are tested together with TLS; HTTP/3 over REALITY is unsupported |
| Dual-stack TCP dialer (Happy Eyeballs) | ready | IPv4/IPv6 candidates are interleaved; paused-clock tests cover fast fallback, immediate retry after failure, and attempt limits |
| `flow=xtls-rprx-vision` (XTLS Vision) | ready | padding, inner TLS detection, direct copy in both directions; tested against Xray-core. As in Xray — only `type=tcp` with `tls`/`reality` |
| REALITY: X25519MLKEM768, ShortId, `minClientVer`/`maxClientVer`, HMAC certificate | ready | the hybrid group is offered, but classical X25519 is also accepted, so post-quantum TLS is not guaranteed; no third-party crypto review |
| REALITY: ML-DSA-65 (`pqv=`) | ready | tested against Xray-core, including rejection of a wrong key; no test covers `pqv=` when TLS negotiates through HelloRetryRequest (HRR) |
| Chrome 133 TLS fingerprint | ready | REALITY — exact match, including JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`; plain TLS — without legacy cipher suites and ALPS (see below) |
| `fp=firefox` (Firefox 148), `safari`/`ios` (Safari 26.3), `edge`/`android` (same as Chrome), `random`, `randomized` | ready | cipher suites, extensions in browser order, groups, key shares (real P-256 for Firefox), signature algorithms, certificate compression (zlib, brotli, zstd — with decompression), GREASE — checked against utls; ws/httpupgrade/xhttp HTTP headers of the same browser; tested against an Xray REALITY server (tcp, Vision, xhttp, gRPC) |
| UDP (SOCKS5 UDP ASSOCIATE) over XUDP — like the Xray client: all destinations in one stream, Full Cone NAT | ready | including with Vision (the only way an Xray Vision account accepts UDP); `--no-xudp` — one stream per destination |
| SOCKS5 username/password (`--auth`) | ready | smoke test of the binary against Xray-core |
| Config file (`--config`) with the supported subset of **sing-box or Xray-core** (JSON, detected automatically): multiple inbounds and outbounds | ready | fields the parser marks unsupported fail with the key path; selected source-specific metadata is explicitly ignored — see [CONFIG](CONFIG.en.md) |
| Server groups `selector`, `urltest`, `fallback` (HTTP health checks, failover to the next one); subscriptions: base64/plain text/sing-box JSON/Clash YAML, on-disk cache | ready | tested with an HTTPS panel and an Xray server |
| SOCKS5, HTTP proxy (CONNECT and plain requests) and `mixed` inbounds — both on one port | ready | smoke test: SOCKS5 and HTTP CONNECT on one port |
| sing-box SOCKS5 (`type: socks`, `network: tcp`) and HTTP CONNECT (`type: http`) outbounds, including TCP `detour` chains | ready | tests cover chained traffic, cycle detection, fail-closed behavior, cancellation, Basic auth, and TLS validation; UDP and Xray config are not supported |
| Routing: domain (exact, suffix, keyword, regex), IP/subnet, private addresses, port, network, inbound, `geosite.dat`/`geoip.dat` databases (v2fly), sing-box rule sets (`.srs` and `.json`) | ready | `.srs` parsing checked against `sing-box rule-set decompile` on real SagerNet and MetaCubeX sets; only domains and addresses in rule sets |
| Sniffing: domain from TLS SNI and HTTP Host when the app sent an IP; in TUN — also from QUIC (HTTP/3, v1 and v2) | ready | QUIC tested on RFC 9001/9369 vectors and real Chromium packets (ClientHello split across two packets, shuffled CRYPTO frames) |
| Windows system proxy (`--system-proxy`) | not tested on this platform | tested under Wine |
| Autostart: Windows service (`--service-install`, config in a locked-down ProgramData folder), start at logon (`--autostart-install`), systemd on Linux | ready | service — on real Windows (CI: install, ProgramData folder permissions, stop and start, removal); autostart at logon — under Wine |
| TUN — routes system traffic through the core: TCP and UDP, own TCP/IP stack, `auto_route`, DNS hijacking, fake-IP, `route_exclude`, `strict_route` kill switch; ICMP (including ping), broadcast, and multicast are not supported | ready with protocol limits | Linux — isolated netns against Xray: TCP, UDP, DNS, fake-IP; five 32 MiB full-duplex runs over local veth — about 200 MiB/s; packet-loss resilience was not tested. Windows (Wintun) — on real Windows (CI: service, `auto_route`, HTTPS through TUN, kill switch: process killed — network closed) |
| Own DNS: UDP, TCP, DoT, DoH, DNS over QUIC (`quic://`) and system servers; server selection by domain and geosite; cache; DNS server inbound; DNS hijacking (`hijack-dns`); fake-IP; `domain_strategy`: `ip_if_non_match` | ready | DoH/DoT/DoQ tested on own servers, UDP DNS and DoQ — through Xray (XUDP) |
| Mux.Cool for TCP (`"mux": 8` on an outbound or subscription; not together with Vision) | ready | tested against Xray-core |
| Shared HTTP/2 connections: gRPC — all streams in one connection (as in Xray), xhttp — `xmux` (Xray defaults: 16–32 sessions per connection; for both HTTP/2 and HTTP/3) | ready | tested against Xray-core (connection count) |
| Anti-DPI: ClientHello fragmentation (`fragment`: TLS records and/or TCP segments with delays) on `vless` and `direct`, noise before UDP (`noises`) on `direct` | experimental | fragmentation tested against an Xray REALITY server (including 1–3 byte records and Vision); off by default |
| Local API: the listed Clash API subset (127.0.0.1 + token) plus core-specific extensions; outbounds and groups, server selection, latency tests, connections and closing them, rules, subscriptions, rule/global/direct modes, DNS queries; event, traffic, memory and log streams (WebSocket); web dashboard from a folder (`external_ui`); config reload without dropping connections (API, SIGHUP); rule presets | ready | responses for the listed subset checked against sing-box 1.12; metacubexd and yacd tested in a browser; full compatibility with every API route and dashboard is not claimed |
| `trojan` outbound (`trojan://` link, TLS or REALITY, all VLESS transports, TCP and UDP); Trojan servers in subscriptions | ready | tested against Xray-core (tcp, ws, REALITY, UDP) |
| Classic Shadowsocks AEAD (`ss://`, sing-box, Xray, and Clash YAML): TCP and native UDP; `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` | implemented; Xray interop and CI passed in PR #204 | uses the official Rust crate; Xray covers TCP/UDP echo. Stream ciphers are rejected; SIP003 plugins, UDP-over-TCP, `network` restrictions, and `detour` are explicitly unsupported |
| Shadowsocks SIP022 / Shadowsocks 2022 | implemented; PR #206 merged, CI and Xray interop passed | AES-128/256-GCM, PSK validation, TCP/UDP replay/session handling; full CI and 28 Xray interop tests passed on head `2c0d14e`. SIP003 plugins, UDP-over-TCP, `network`, and `detour` are unsupported. See the [Shadowsocks plan](SHADOWSOCKS_IMPLEMENTATION_PLAN.en.md) |
| Hysteria 2 outbound | experimental; official port-hopping interoperability with a continuous TCP heartbeat and TCP/UDP relays passed in the Linux job of CI #833 | PR #213 rebinds the Quinn endpoint when the local UDP socket changes; Windows tests passed on retry after one `WSAEACCES` socket bind failure. This loopback check does not prove a real interface switch, production readiness, or loss/reordering |
| Hysteria 2 URIs (`hysteria2://`, `hy2://`) and supported sing-box/subscription import | parsing and outbound construction implemented; runtime interoperability passed for a URI in the main config | secrets are redacted; unsupported sing-box options are rejected explicitly; a local `ca_file` is available only from the main config because URI and subscription records cannot store a file path; runtime cases are listed in the [Hysteria 2 plan](HYSTERIA2_IMPLEMENTATION_PLAN.en.md) |
| Transport `kcp` | not supported | not supported (see below why); `quic`/`h2` have been removed from Xray-core itself — the error suggests `xhttp` |
| Linux | ready | builds and tested |
| Windows | ready | CI on real Windows: all tests, the `.exe` build, the service and TUN with real traffic; smoke test against Xray-core — under Wine ([`docs/WINDOWS.en.md`](WINDOWS.en.md)) |
| Library mode (C ABI): Android, iOS, desktop — [LIBRARY.en.md](LIBRARY.en.md) | experimental | the release workflow runs C/C++ SDK consumers on Linux, Windows, and macOS; Android/iOS consumers are cross-linked; no VPN app has been run on a device; there is no iOS `NEPacketTunnelFlow` adapter |
| ICMP (ping) through TUN | not supported | — |
| macOS | partially verified | the release workflow builds and runs the SDK C/C++ consumer on macOS arm64; `reality-client` and a full VPN/TUN scenario have not been tested on macOS |

There has been no third-party crypto review of the REALITY implementation
(details — `PLAN.en.md`, Stage 5).

## Known gaps

- Mux.Cool — only without Vision (the Xray server drops Vision streams with
  TCP inside); connection half-close is not carried over Mux.Cool (as in
  Xray). UDP goes over XUDP in a separate stream.
- `kcp` (mKCP — a custom reliable protocol over UDP, ~2.5k lines in Xray) is
  not implemented: a rare transport that is easy for DPI to spot.
- xhttp `downloadSettings`: a separate XHTTP download channel is supported.
  Accepted fields are `address`, `port`, `network=xhttp`,
  `security=none|tls|reality`, `tlsSettings.serverName`/`alpn`,
  `realitySettings.serverName`/`publicKey`/`shortId`, and
  `xhttpSettings.host`/`path`. The path must match the upload channel;
  `stream-one` is rejected when directions are split. Other nested settings
  currently return an error. HTTP/1.1 connections are not reused across
  sessions (h2 and h3 use `xmux`). The ClientHello inside QUIC
  (HTTP/3, DoQ) is rustls's, not Chrome's (Xray uses quic-go, also not
  Chrome); `fp=` has no effect on QUIC.
- Plain TLS (`security=tls`) differs from Chrome in two ways, deliberately:
  the 6 legacy cipher suites are not offered (a server falling back to
  TLS 1.2 could pick one) and neither is ALPS (if a BoringSSL-based CDN
  negotiates it, the client must answer, and rustls cannot). With REALITY the
  match is exact.
- On real Windows (CI) the tests, the service and TUN are checked; the system proxy, autostart at logon and Xray-core interop — only under Wine so far.
- No independent third-party cryptographic review of REALITY has been done.
  Release notes state this limitation; the expert checklist and questions are
  in `docs/stage5-crypto-review-and-interop.en.md`.
