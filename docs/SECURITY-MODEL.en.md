# Security model

[Русский](SECURITY-MODEL.md) | **English**

Which security properties the client provides, the conditions under which they hold, and the remaining threats. How to report a vulnerability — [SECURITY.md](../SECURITY.md).

**Sharing boundaries.** HTTP pools account for the contents of custom trust stores. An empty custom store differs from the built-in roots. A network change retires old pools. Each C SDK handle has its own server-address cache and HTTP/2 and HTTP/3 pools. Unregistered Rust runtimes share the default caches. Legacy `rc_start` uses process callbacks. Use `rc_start_isolated` for private socket protection and UID lookup.

## Security

The history and scope of the internal review are documented in [PLAN.en.md, “Security audit (2026-09-26)”](../PLAN.en.md#security-audit-2026-09-26).

- **Who receives the UUID depends on `security`:**
  - `reality` — only a server that passed REALITY verification. VLESS data
    is sent after a full handshake with verification (certificate HMAC,
    ML-DSA-65 with `pqv=`); the core passes the connection to VLESS only
    after the hook reports `is_verified()`. If a certificate is not a valid
    REALITY certificate but passes ordinary TLS validation, the connection
    may be completed only for the background site mimic (see below): it is
    not handed to the app and the UUID is not sent over it. Errors from the
    REALITY check itself — for example, an invalid or missing ML-DSA-65
    signature when `pqv=` is set — abort the handshake without this
    fallback. A degenerate `pbk=` is rejected.
  - `tls` — whoever presents a valid certificate for the `sni=` name (by
    the built-in root set or `--ca`): the same protection as HTTPS, the
    UUID goes to anyone holding a valid certificate for that name.
  - `none` — in plain text: the UUID and traffic are visible to anyone on
    the path to the server. The CLI requires `--allow-insecure`; in a
    sing-box config, set the core extension `allow_insecure: true` on the
    VLESS/Trojan outbound (see the [configuration guide](CONFIG.en.md)). The
    C ABI receives config from the host app, not CLI arguments (see the
    [SDK guide](LIBRARY.en.md)).
- **If a real site responds instead of the REALITY server:** after validating
  its certificate as ordinary TLS, the client starts one background `GET /`
  request with the selected browser profile's headers. The client returns the
  REALITY error immediately without waiting for that request; the background
  request can fail or time out. No VLESS header or UUID is sent over that
  connection. This is a simplified mimic: it makes one request and does not
  open a full browser. The Chrome profile is used when `fp=` is absent;
  supported `fp=` values select other profiles.
- **DNS for proxied traffic:** when the selected outbound is VLESS or Trojan,
  and the app passes the site name (SOCKS5 with a hostname, HTTP proxy, TUN
  with fake-IP), the core passes the name to the server, which resolves it;
  the local DNS does not see that name. The `direct` outbound uses local
  resolution as described below. Visible to the local network may be:
  - the VLESS server's own name;
  - names the app resolved itself before connecting (for example, a
    browser with SOCKS5 without "Proxy DNS when using SOCKS v5");
  - names resolved for the `direct` outbound: when a `dns` section is
    configured, its selected DNS server resolves them; otherwise the system
    resolver does. A server without an explicit `detour` uses `route.final`,
    or the first outbound if `route.final` is unset (usually VLESS). With
    `detour: direct`, the local network sees the DNS
    server address; it sees query contents only for unencrypted UDP/TCP DNS.
    DoT, DoH, and DoQ encrypt DNS queries. `type: local` delegates resolution
    to the system resolver, whose visibility depends on OS settings;
  - names resolved by `domain_strategy: ip_if_non_match` for IP rules —
    through the selected DNS server and its `detour`. The local network sees
    the name when the query uses unencrypted DNS directly.
- **The local SOCKS5/HTTP proxy limits wait times:** 10 s for the greeting and
  an idle timeout of 300 s (or 30 s if one side has already closed). Each
  SOCKS/HTTP inbound allows up to 512 connections by default. A DNS inbound
  allows up to 512 TCP connections (`max_conns`), while UDP queries have a
  separate fixed limit of 256 concurrent handlers; excess UDP packets are
  dropped. Each TUN inbound has up to 4,096 slots by default for TCP
  connections and UDP flows. The limits controlled by `max_conns` are set
  per inbound.
- **Some parsers limit input sizes, but this does not guarantee crash or DoS
  protection.** After reading the 5-byte header, the gRPC decoder rejects a
  message whose declared size exceeds 4 MiB without waiting for the complete
  message to be buffered; the
  `rejects_oversized_message_before_buffering_it` test covers this behavior.
  WebSocket configures 1 MiB frame and message limits in its parser.
  For XHTTP, the HTTP/2 client sets a 256 KiB header-list limit; this does not
  limit body size. These values describe specific settings and do not prove
  that all HTTP paths are safe or free of input-handling bugs.
- **A UDP association is used only by its owner** (IP and port), not by any
  process on the same machine.

### Hybrid TLS key exchange

Rust embedders can call `reality_core::transport::bind_hybrid_runtime` instead of `bind_runtime` on a fresh dedicated Tokio runtime, before building any clients. Check registration and hold the guard through shutdown. It creates private transport pools. The default still allows classical peers.

In the strict runtime, the core TLS and QUIC builders require TLS 1.3 with X25519MLKEM768. Ordinary TLS uses the standard rustls profile. TCP TLS streams (including REALITY) are checked before being returned. Debug logging reports the negotiated TLS version and group, without keys. QUIC restricts the provider to the hybrid group. The policy covers encrypted DNS using these builders. It does not change peer authentication, prevent selection of a different outbound, upgrade plaintext or cover separate TLS implementations. Direct users of raw client configurations must verify negotiation themselves.

Run `python scripts/interop_hybrid.py` with Go 1.26+, Python 3 and the project Rust toolchain for an independent loopback check. The temporary Go TLS and quic-go peer reports its selected TLS version and group after an application byte. The probe checks both modes with hybrid-only, X25519-only and mixed TLS 1.3 peers, plus a TLS 1.2 TCP peer. QUIC uses a private test ALPN, without HTTP/3. Only a temporary localhost certificate is trusted. The test is opt-in and does not modify production dependencies.

#### Protocol interoperability

The Linux interop suite exercises strict hybrid mode against Xray-core (REALITY TCP and all three XHTTP HTTP/3 modes), sing-box (TUIC v5 TCP/UDP and AnyTLS TCP) and the official Hysteria 2 server (TCP, IPv4/IPv6 UDP and a 4096-byte request). These tests use local echo targets. Run the existing interop scripts with their pinned peers or use the full Linux CI job. The Rust cases are ignored in ordinary workspace tests.

The strict sing-box fixture sets `GODEBUG=tlsmlkem=1` on its child server only. On Windows the pinned 1.12.8 build rejected strict TUIC with TLS alert 40 before this opt-in. The default tests keep the server defaults. On Windows with a single-port Hysteria 2 v2.13.0 server, IPv4 UDP worked but the following IPv6 reply on the same association timed out in both modes. Keep this platform case open independently of Linux results.

#### Simulated outage

The ignored `recovers_after_packet_loss` cases in `interop_hysteria2` and `interop_singbox` use a local UDP relay for a single strict-mode QUIC client. The relay discards the first client packet, serially delays forwarded packets by 5, 15 and 10 ms in rotation, then drops both directions for 350 ms during a 4096-byte transfer. The tests require actual packet drops, no early response or EOF and an exact echo on the original stream after restoration. Hysteria 2 also checks a fresh IPv4 UDP request after recovery. Run through the Linux interop suite. No host routing changes are needed for the relay.

In ten alternating Windows x86_64 release runs per protocol, all streams recovered. Median time from restoration to the complete echo was 382.5 ms for Hysteria 2 (265–872 ms) and 319.5 ms for TUIC v5 (294–947 ms). These times exclude the outage. Queueing and local scheduling affect them. This does not model changing IP addresses, long outages or delivery guarantees for UDP.

A separate test keeps the stream alive through five seconds of packet loss. During a minute offline the old stream expires. A new request checks on-demand redial without a restart. The relay records first packet arrival in each direction separately from the full echo.

The embedding application must call `network_changed()` when the network changes. The core cancels pending dials on the old path. The application decides whether to retry a request. In `reconnects_on_network_change` the relay alternates the server-visible address between `127.0.0.1` and `127.0.0.2` four times. OS detection of physical interface changes is outside this test.

For a sustained run set `VPN_CORE_SOAK_ROUNDS=300` in the Linux interop environment (range 4–1800). Each round checks 16 KiB echoes for about one second. The test holds the final stream open for another 35 seconds. Use `--nocapture` to see live Tokio task counts, including the test harness. Monitor process memory and socket counts separately.

#### Loopback measurements

Run `python scripts/interop_hybrid.py --bench NEW_DIRECTORY` for raw samples and a summary. Android 16 x86_64 emulator, release build of core d972155, Go 1.26.12 and quic-go v0.67.0 on the same emulator. Each of six rounds rotates the order of six cases. Each case uses a fresh process, 20 warmups and 200 measured connections without session tickets. Both mixed modes negotiated X25519MLKEM768. The X25519-only server used the default client.

| Case | p50 ms | p95 ms | CPU ms | RSS KiB | Peak KiB |
|---|---:|---:|---:|---:|---:|
| TLS · X25519 | 0.739 | 1.123 | 0.492 | 6924 | 7168 |
| TLS · mixed | 0.846 | 1.278 | 0.533 | 6976 | 7040 |
| TLS · mixed + strict | 0.761 | 1.183 | 0.458 | 7040 | 7168 |
| QUIC · X25519 | 1.072 | 1.853 | 1.083 | 11648 | 11800 |
| QUIC · mixed | 1.269 | 2.583 | 1.150 | 11390 | 11644 |
| QUIC · mixed + strict | 1.205 | 2.311 | 1.108 | 11518 | 11772 |

Times include client configuration through handshake completion, excluding TCP connect, UDP endpoint setup and echo. CPU measures the entire client exchange including setup and echo (mean per connection from process ticks, 100 Hz). RSS is the median final client RSS, peak is the highest process high-water mark including warmup. Missing process metrics show as a dash.

On this emulator strict mode showed no extra median latency on the mixed server. The strict TCP profile differs from the default, so this is not an isolated algorithm comparison. QUIC round medians overlapped (1.129–1.472 ms default, 1.111–1.249 ms strict). Do not extrapolate to physical devices, throughput, packet loss or WAN latency.

The table records the initial Android session. An interrupted Windows run exposed a TCP reset during teardown. The Go fixture now waits for the TLS client to close. Both platforms then passed the 14 checks and repeated the same 7,200 timed exchanges per platform. The following p50 / p95 values in ms come from those complete repeats. Windows uses a native x86_64 build. Host load and emulator startup vary, so compare modes within each run only.

| Platform | TLS mixed | TLS mixed strict | QUIC mixed | QUIC mixed strict |
|---|---:|---:|---:|---:|
| Android emulator | 1.697 / 6.058 | 1.554 / 6.181 | 3.605 / 8.550 | 3.101 / 7.553 |
| Windows | 0.904 / 1.236 | 0.788 / 1.077 | 1.230 / 1.966 | 1.177 / 1.766 |

## If an attacker is on the same Wi-Fi network

What they **cannot** do (with `security=reality` or `tls`):

- read or tamper with traffic to the server or learn the UUID — even if they
  intercept the connection (DNS spoofing, a rogue access point): without the
  server's key they fail REALITY verification, without a trusted certificate —
  TLS verification; the handshake is aborted before the UUID is sent;
- connect to the proxy: by default it listens on `127.0.0.1` only.

What they **can** do, and how it is mitigated:

| What | Protection |
|---|---|
| A link with `security=none`: the UUID and traffic are visible to everyone on the network, anyone can use the server | the CLI requires `--allow-insecure`; for sing-box/SDK config, see [`allow_insecure`](CONFIG.en.md) and the [SDK contract](LIBRARY.en.md) |
| The proxy is open to the network (`--listen 0.0.0.0`): password guessing | password of at least 12 UTF-8 bytes; after 5 wrong attempts an address is blocked for 60 seconds, and later blocks double up to 1 hour. IPv6 attempts are tracked by `/64` subnet; successful authentication clears the failure history. `--allow-ip` further restricts clients |
| The control API is reachable from the network: a token holder can change settings and control the client; `GET /config` exposes UUIDs and passwords | keep the API on loopback. Network access requires a token of at least 16 bytes and `allow_ip`; `Host` and browser `Origin` are checked. `allow_query_token` accepts `?token=` only for WebSocket requests; enable it only if a client needs it, because a URL containing the token may end up in proxy logs or browser history. Dashboard files and `GET /` are available without a token, but do not grant access to protected API routes |
| The proxy is open to the network: SOCKS5 and HTTP proxy do **not encrypt the client-to-proxy connection** — the password and destination names are visible on shared Wi-Fi; unencrypted application traffic is visible too. HTTPS protects its contents with TLS | that is how these protocols work, the client cannot fix it; it warns at startup. Open the proxy to the network only at home, for your own devices, with `--allow-ip` |
| The proxy is open to the network and there is a rule with the `direct` outbound: a device on the network acts "on behalf of" this computer — including on networks it cannot reach itself (work VPN, Docker, WSL) | for non-loopback clients, `direct` blocks loopback and unspecified addresses, as well as IPv4/IPv6 link-local addresses (including `169.254.169.254`); a local client may reach its own host. This restriction is not a general SSRF protection. Otherwise, let only your own devices use the proxy (password, `--allow-ip`) and do not route subnets they do not need to `direct` |
| Sees the server IP, the `sni=` name in ClientHello, and traffic volume and timing | A VPN does not hide this metadata. REALITY uses a ClientHello with the selected browser profile and `sni=`, but it does not hide the IP or the full traffic pattern, or turn the connection into a full browser session |
| DNS queries on the local network are visible and can be spoofed (plain DNS is not encrypted) | the `dns` section with DoH/DoT through the server and a DNS inbound (`direct` + a `hijack-dns` rule) as the system DNS; UDP answers are checked (ID, question, server address) |
| Apps without proxy settings bypass the local SOCKS/HTTP inbound when no TUN is configured | configure the app or turn on `--system-proxy` (Windows; not all apps honour the system proxy). To route system TCP/UDP, configure a TUN inbound with `auto_route`; the core does not carry ICMP/ping through it (see the [TUN guide](TUN.en.md)). In a browser configured for SOCKS5, turn on "Proxy DNS when using SOCKS v5"; otherwise site names are resolved through the local network's DNS. An HTTP proxy sends the destination name to the proxy |
