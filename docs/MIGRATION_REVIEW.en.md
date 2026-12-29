# Post-migration review

[Русский](MIGRATION_REVIEW.md) · [English](MIGRATION_REVIEW.en.md)

Baseline — [v0.2.0, 74bf2d4](https://github.com/ERGFT/vpn-core/commit/74bf2d46cf59fe9693a637a21b1bdbf0ae90629b). The fixes below follow that tag. Check the commit, SDK version and [changelog](../CHANGELOG.md) before attributing them to a build.

## Scope

We traced ownership from the CLI and C ABI entry points through shutdown, focusing on state that outlives individual requests. We compared cancellation with Tracker registration, cache keys with name equality, and network changes with pool lifetimes. The review also covered workspace dependencies, public imports and source links. This was a boundary and scenario review, not a line-by-line certification.

## Confirmed discrepancies

| Area | Possible effect | Change |
|---|---|---|
| Shutdown | A pending SOCKS greeting could outlive the core before registration in Tracker. API client tasks could also outlive their accept loop. | [#268](https://github.com/ERGFT/vpn-core/pull/268) ties sessions to the core lifetime while preserving them across router changes. The API accept loop owns its clients. |
| DNS | The cache folded both the domain and server tag to lowercase despite exact tag matching during selection. | [#269](https://github.com/ERGFT/vpn-core/pull/269) isolates the tag from name normalization. The FakeIP storage format stays unchanged. |
| HTTP pool | The key used a trust store memory address. A pool could outlive the configuration and a new allocation could reuse that address. | [#270](https://github.com/ERGFT/vpn-core/pull/270) includes trust anchor contents and name constraints. It distinguishes built-in roots from an empty custom store. |
| Background refresh | Cancellation could leave a server name marked busy. Subscription rotation left empty pools in the registry. | [#272](https://github.com/ERGFT/vpn-core/pull/272) releases reservations when tasks drop and removes inactive pools as the registry grows. |

## Verification

```sh
cargo tree --locked -p reality-core --depth 1
cargo check --locked -p reality-transport --lib
cargo test --locked -p reality-core --test app_api --test app_dns
python scripts/check_ffi_abi.py
python scripts/check_doc_links.py
```

In [app_api](../core/tests/app_api.rs), check rejection of a busy port, survival of an existing TCP stream and client shutdown before the destination is sent. Check bootstrap isolation in [DNS](../core/src/app/dns/mod.rs). Compare the keys for equal and distinct trust stores in [TransportConfig](../core/src/transport/config.rs).

## Remaining boundaries

- The host reports network changes. Real Wi-Fi and cellular transitions, OS permissions and routes need device checks.
- Each C SDK handle has its own server-address cache and HTTP/2 and HTTP/3 pools. Unregistered Rust runtimes share the default caches. Legacy `rc_start` uses process callbacks. Use `rc_start_isolated` for private socket protection and UID lookup.
- Binding occurs before publication and cannot prove upstream reachability. TUN and API changes require a restart.
- Build and compatibility checks do not measure speed improvements or substitute for an independent security audit.

[Project map](PROJECT_MAP.en.md) · [Testing](TESTING.en.md) · [Releasing](RELEASING.en.md)
