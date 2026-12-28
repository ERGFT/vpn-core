# Hysteria 2 Integration Plan

**Status:** Stages 1–2 are complete (PRs #187 and #188); Stages 3–5 and substages 6.1–6.3 are merged (PRs #189, #190, #192, #193, #196, and #197/#198). Stage 7 outbound integration was merged in PR #199. PR #201 added custom CA support and retained the HTTP/3 sender (`1dd433b`); PR #202 synchronized the bilingual interoperability record (`4b410d8`). PR #212 forwarded the host network-change signal to Hysteria 2, reset the shared QUIC session, and verified loopback TCP/UDP recovery against the official server; it was merged into `main` as `5b3d258`. On its final head, required CI passed 8/8, all 17 PR checks completed (16 successful, one publish job skipped), and release builds plus the benchmark completed successfully. Limited Windows interoperability with the official v2.13.0 server also passed TCP/UDP echo using a custom CA; without that CA the certificate was rejected (`UnknownIssuer`), and an incorrect password/SNI were rejected (HTTP 404 plus SOCKS5 REP=1, and QUIC TLS handshake failure, respectively). Real interface handover, packet loss/reordering, and production readiness remain unverified, so Hysteria 2 remains experimental.
**Code snapshot:** `main` after PR #212 (`5b3d258`).
The current follow-up forwards the host network-change signal to Hysteria 2,
drops its shared QUIC session, and extends loopback interoperability to check
TCP/UDP recovery after the signal. A real operating-system interface transition
and production readiness remain unverified.
**Scope:** client proxy outbound in the existing core only.

**After modularization.** The [Hysteria 2 adapter](../core/src/hysteria2_socket.rs) owns BBR selection, port hopping and Salamander. Shared sockets live in [QUIC](../core/src/transport/quic.rs). The integration history follows.

## Architectural decision

Hysteria 2 is a QUIC protocol with TCP streams and UDP datagrams. It fits the current `Outbound` contract: `connect()` opens a TCP destination stream and `udp()` returns a `UdpSession` association. A dedicated `Hysteria2Outbound` should own a shared QUIC endpoint/connection and its HTTP/3 control/auth state. Do not create another router or a dynamic registry.

`core/src/transport/quic.rs` already builds QUIC with `quinn`, creates protected UDP sockets through `net_protect`, supports QUIC over `UdpSession`, and bounds internal queues. `core/src/transport/xhttp.rs` already has an HTTP/3 client using `h3` + `h3-quinn`. These modules provide code examples and infrastructure, but they are not a ready Hysteria transport: Hysteria needs its own ALPN/auth headers, stream messages, UDP framing/fragmentation, congestion/rate settings, and port-hopping behavior.

Keep outbound construction in `app/outbound_factory.rs`; typed configuration and strict combination checks belong in `app/config/outbound.rs`. Add explicit parsing for applicable `hysteria2://` links, subscriptions, and supported sing-box input. Do not invent Xray Hysteria support where that outbound type does not exist.

## Protocol requirements and first complete implementation boundary

The official [Hysteria 2 protocol](https://v2.hysteria.network/docs/developers/Protocol/) specifies these required mechanisms:

- HTTP/3 `POST /auth`, `Hysteria-Auth`, and `Hysteria-CC-RX`; authentication succeeds only with status `233`. Any other result must close the connection and return an error.
- A new QUIC bidirectional stream for each TCP destination, with TCPRequest/TCPResponse validation before exposing the stream to callers.
- UDP over QUIC unreliable datagrams, with a unique session ID per UDP association, packet IDs, and protocol fragmentation/reassembly. Loss of any fragment discards the whole datagram.
- RX-rate negotiation from the auth response; `0` and `auto` have distinct meanings. Local bandwidth limits and server negotiation must not be conflated or silently ignored.
- Optional Salamander wraps QUIC packets with salted BLAKE2b-256 obfuscation. Generate a salt per packet and discard invalid packets. For reference compatibility, the PSK must be at least 4 UTF-8 bytes.

Settings should follow the current [official client configuration](https://v2.hysteria.network/docs/advanced/Full-Client-Config/): server/port and SNI, certificate verification, custom CA, fingerprint pinning, mTLS, ECH, Salamander, port hopping, bandwidth, and congestion controller. Verify the supported fields and limitations against current URI and sing-box formats during implementation. If an option is unsupported in the first release, reject it clearly; never accept and ignore it.

Out of scope for `vpn-core`: Hysteria's local SOCKS/HTTP listeners, server-side forwarding, NAT hole punching/Realms, Hysteria's own system TUN interface, and server-side `mimic`/XDP mode. UDP routing and TUN belong to the shared core and must work through its existing session model.

## Small PR sequence

1. **Model and URI parsing.** Typed `Hysteria2Config`, secret redaction, strict validation of `hysteria2://`/`hy2://`, SNI/TLS, Salamander/Gecko, and multi-port addresses. This layer does not create a working connection and must not be presented as outbound support.
2. **Input formats (state after PR #188).** At that stage, applicable URIs and sing-box subscription records were parsed but skipped when applying subscriptions, with a separate count; production config and the factory did not yet include Hysteria 2. The current integration is described below.
3. **QUIC and authentication.** Shared endpoint/connection owner, ALPN, TLS validation (insecure disabled by default), HTTP/3 auth, status 233, rate negotiation, timeouts, and task cancellation. Do not change existing DNS/XHTTP `quinn`/`h3` behavior.
4. **TCP relay and shutdown.** Each TCP dial opens a dedicated bidirectional QUIC stream on the shared authenticated connection. Send QUIC-varint `0x401`, the length and `host:port` destination, and random padding; strictly parse bounded TCPResponse status/message/padding and expose the stream only after status 0. Verify concurrent streams, half-close, resets, cancellation, and timeouts. Do not add the outbound to the production factory before its separate integration stage.
5. **UDP relay.** Datagram codec, per-association IDs, packet-ID wrap handling, bounded-memory fragmentation/reassembly, queues, and idle cleanup. Never retain unbounded state based on server traffic.
6. **Transport options, split into substages.** 6.1 Salamander on the QUIC socket, accounting for its 8-byte overhead in UDP datagram limits. 6.2 Select and wire BBR for directions without a fixed bandwidth; apply a numeric server RX limit only together with a local bandwidth setting. Do not claim Brutal until pacing and loss compensation are implemented and tested: Quinn 0.11.12 exposes `Controller`/`ControllerFactory`, but `pacing_rate` is a metric, not a pacer-control interface. Full rate negotiation first needs a local bandwidth field in outbound config and a pacing backend; the current URI does not carry this setting. 6.3 Port hopping with correct DNS/IPv4/IPv6 and network-change handling. Gecko needs a separate assessment: it is officially experimental and should be implemented separately with bounds and interoperability.
7. **Integration and compatibility.** Wire the outbound factory, groups/router, accounting, reload, subscription formats, and C ABI; verify shutdown and network changes; update Russian and English docs and the feature matrix together. Focused tests and reference interoperability are required before claiming support is ready.

Each PR should remain small, carry focused tests, and update both languages. Do not combine separate steps into a claim of a completed protocol without the full verification set.

## Completion checks

Full Hysteria 2 status requires codec/config tests plus interop with a pinned version of the official Go client/server. Verify:

- valid/invalid password, certificate, SNI, CA, and fingerprint;
- TCP echo, concurrent streams, remote close, timeout, and core shutdown;
- IPv4/IPv6 UDP echo, multiple destinations per association, large datagrams, fragment loss/reordering, queue overflow, and session cleanup;
- configured and negotiated rates, and BBR/Reno/Brutal only for controllers actually implemented;
- Salamander with correct/incorrect passwords, port hopping, host-reported network changes, and reconnection; a real interface transition needs a separate system/device-level run;
- single link and subscription import, groups/failover, and configuration reload;
- regular CI: fmt, clippy, workspace tests, coverage, Linux interop/TUN, Windows, Android/iOS builds, MSRV, audit, and secrets; preserve Rust/C ABI compatibility.

## Current progress

PR #187 added the typed model and strict URI parser and was merged into `main` as [`aa8dab6`](https://github.com/ERGFT/vpn-core/commit/aa8dab644b19cd5e3641d53e62408c705e6c6b5a); all 8 CI groups passed. PR #188 added URI-subscription parsing and conservative sing-box conversion, updated the RU/EN documentation, and was merged as [`e43066b`](https://github.com/ERGFT/vpn-core/commit/e43066ba4fac86d21796e57a4237f9d28f4adafa) after GitHub checks completed (16 successful, one skipped). At that point, entries could be parsed and validated, but subscriptions skipped them with a separate count; production sing-box config did not create a working outbound.

Stage 3 is implemented and merged in PR #189: one QUIC endpoint/connection owner, HTTP/3 `POST /auth`, strict acceptance of status 233, and parsing of `Hysteria-UDP`/`Hysteria-CC-RX`. System certificate roots are used; unsupported insecure TLS, pinning, and ECH are rejected.

Stage 4 is implemented and merged in PR #190: TCPRequest with QUIC-varint ID `0x401`, bounded TCPResponse parsing, timeouts, and a bidirectional stream per destination. The code is not wired into `Outbound` or the production factory.

Stage 5 is implemented and merged in PR #192. It adds UDPMessage framing, QUIC unreliable datagrams, monotonically increasing Session IDs per QUIC connection, wrapping Packet IDs, fragmentation using `max_datagram_size`, reordered-fragment reassembly, and bounded state: at most 128 incomplete packets, 256 KiB of reassembly data, and a 5-second TTL. Each UDP association has a queue of up to 256 replies and a 120-second idle timeout; payloads are limited to 4096 bytes. Reference server/client interoperability remains outstanding. TCP and UDP are not available through the production outbound.

Stage 6.1 is implemented and merged in PR #193: a dedicated QUIC UDP socket adds a random 8-byte salt and a BLAKE2b-256(`key || salt`) XOR mask to every packet. UDPMessage framing reduces the available datagram budget by 8 bytes. PSKs shorter than 4 UTF-8 bytes are rejected to match the reference implementation; short and salt-only frames are discarded. The implementation uses Tokio UDP without GSO/ECN. Salamander is obfuscation, not authenticated encryption; QUIC discards packets produced with the wrong key. On head `32ef01a`, CI #757 passed 8/8 jobs and Release #124 passed 7/7 jobs; one separate publish check was skipped. Reference interoperability has not run. The production factory remains unwired.

Stage 6.2 was implemented and merged in PR #196: Hysteria uses a dedicated Quinn BBR controller while existing DNS/XHTTP QUIC clients retain Cubic. CI #759 passed all 8 jobs. Quinn marks BBR experimental. The auth response still parses `auto`, `0`, and a numeric RX limit, but the numeric limit is not applied because the project has no local Hysteria bandwidth setting. Exact Brutal is also not implementable through this Quinn pacing API and must not be claimed as supported.

Stage 6.3 was implemented and merged in PR #197: the initial server port is selected randomly from the configured ranges, and periodic hopping starts 30 seconds after successful authentication. PR #197 replaced the protected UDP socket and kept the previous one available for inbound packets for 2 seconds; CI #761 passed all 8 jobs for head `37620742be9e1d9f9f83c5bdb22f810c6ebeeb0b`. The official v2.13.0 check in PR #213 reached the hop. CI #823 showed that the adapter reported the changed server source port to Quinn as a new QUIC peer address; peer-address normalization alone did not prevent the heartbeat timeout in CI #828 on head `395dd36`. The fix gives each local UDP socket generation its own adapter and calls `Endpoint::rebind_abstract`, so Quinn receives its `Rebind` event and validates the new local path; Quinn's endpoint retains the old adapter until traffic arrives on the new path. The Linux job in CI #833 confirmed official interoperability: the TCP heartbeat continued across the port hop, and fresh TCP/UDP relays passed after the switch (1/1 test). Windows tests passed on retry after one `WSAEACCES` local-socket bind failure. The focused local Rust check could not start because MSVC `link.exe` is missing. Real interface changes and recovery from a real network failure remain separate unverified cases.

Stage 7 adds `Hysteria2Outbound` with a lazy shared QUIC connection for TCP/UDP and reconnect after a closed connection. The factory accepts sing-box outbounds and `link`/`link_file`; URI subscriptions build outbounds that can join groups. The integration was merged in PR #199. PR #201 added custom CA support and retained the HTTP/3 `SendRequest` for the Hysteria connection lifetime; it was merged into `main` as `1dd433b`. The PR checks completed with 16 successes and one skipped publish job; the benchmark workflow also passed. On Windows on 2026-11-08, the client used a custom CA and SNI `localhost` to connect to the official Hysteria v2.13.0 Go server; TCP and UDP echo both passed. The same server certificate was rejected without the custom CA (`UnknownIssuer`), the server rejected an incorrect password (HTTP 404, SOCKS5 REP=1), and an incorrect SNI caused the QUIC TLS handshake to fail (error 80). The first TCP/UDP run exposed premature H3/QUIC closure after authentication because the last `SendRequest` was dropped; retaining the sender in PR #201 fixed it. This remains limited loopback interoperability, not a production-readiness proof. Branch `codex/hysteria2-udp-session-regressions` adds unit regressions for interleaved fragmented IPv4/IPv6 destinations in one UDP association and a full session queue that must not block another session. These tests validate codec and queue behavior but do not replace reference-server interoperability. Reference interop for IPv6, large UDP packets, and multiple destinations, along with network failures, reload/shutdown, handover, and recovery, still needs validation; Hysteria 2 remains experimental.

A reproducible `scripts/interop_hysteria2.sh` scenario has been added for the official `app/v2.13.0` server, pinned by the SHA-256 published in the upstream release. Its ignored integration test exercises the SOCKS inbound and production outbound factory: TCP echo, IPv4/IPv6 UDP destinations within one association, and delivery of a 4096-byte payload. For the maximum payload, the echo target validates every byte and returns a short acknowledgement because the official server's UDPMessage buffer limits the reply size including its header. The script creates a temporary CA and a server certificate signed by it, starts the server, and removes temporary files. CI run #812 on commit `0da78f8` passed all 8 jobs; its Linux log confirms `PASS` for interoperability with the official Hysteria server, including the 4096-byte payload. This suite does not cover loss/reordering, network failure, reload/shutdown, port hopping, interface changes, or recovery; Hysteria 2 remains experimental.

The PR #212 scenario calls `Running::network_changed()`, verifies that the old TCP relay closes, and verifies fresh TCP/UDP echo after the signal. CI run #819 passed all 8 jobs; its Linux job reran official-server interoperability with the network-change signal and TCP/UDP recovery. PR #212 was merged as `5b3d258` after all checks on its final head completed. The new scenario uses the official server on two adjacent ports and keeps an active TCP echo heartbeat during the default 30-second hop interval, then checks new TCP/UDP relays over the same QUIC session. The first CI run exposed an idle timeout; CI #823 reached the hop and exposed a remote endpoint change. Peer-address normalization did not prevent the heartbeat timeout in CI #828. The fix calls `Endpoint::rebind_abstract` for each new local UDP socket and uses a separate adapter per socket generation so Quinn can validate the local path and retain the previous socket through its normal rebind handling. CI #833 confirmed the official port-hop interoperability on Linux. The script requires Linux x86_64 and root or passwordless `sudo` because the official server installs temporary firewall redirects for its port range. The scenario covers host-signaled loopback recovery, not an operating-system interface transition; loss/reordering, real network failure, and reload/shutdown remain unverified.

An external Android phone is not needed for parser/codec development or local interop. It will help with the final device-level Android VPN/TUN run, Wi-Fi↔cellular handover, and wake-from-sleep recovery; an Android cross-build alone does not prove that behavior.

## Sources

- [Hysteria 2 URI scheme](https://v2.hysteria.network/docs/developers/URI-Scheme/)
- [Hysteria 2 protocol specification](https://v2.hysteria.network/docs/developers/Protocol/)
- [Hysteria 2 full client configuration](https://v2.hysteria.network/docs/advanced/Full-Client-Config/)
- [Hysteria Brutal reference implementation](https://github.com/HyNetworks/hysteria/blob/core/v2.13.0/core/internal/congestion/brutal/brutal.go)
- [Hysteria 2 changelog](https://v2.hysteria.network/docs/Changelog/)
- [sing-box Hysteria2 outbound](https://sing-box.sagernet.org/configuration/outbound/hysteria2/)
- [Quinn 0.11.12 congestion control API](https://docs.rs/quinn/0.11.12/quinn/congestion/index.html)
