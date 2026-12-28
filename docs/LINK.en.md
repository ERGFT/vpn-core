# vless:// link parameters

[Русский](LINK.md) | **English**

`TransportConfig` parses shared connection settings. XHTTP also validates `extra`, the mode and `downloadSettings`. Parsing a link does not establish server reachability. See the [connection path](PROJECT_MAP.en.md).

Which parameters of a `vless://…` link the client understands. The link is usually issued by the server panel (3x-ui, Marzban, Remnawave); you don't need to edit it by hand.

| Parameter | Value |
|---|---|
| `security` | `none`, `tls`, `reality`; anything else is an error |
| `type` | `tcp`/`raw` (default), `ws`, `grpc`, `httpupgrade`, `xhttp` (`splithttp`); anything else is an error |
| `sni` | server name for TLS/REALITY (defaults to host) |
| `pbk`, `sid` | REALITY public key and ShortId |
| `pqv` | the REALITY server's ML-DSA-65 key (optional) |
| `flow` | empty or `xtls-rprx-vision` (`-udp443` too); anything else is an error |
| `path`, `host` | path and Host header for ws, httpupgrade, xhttp (`?ed=` in the path is dropped) |
| `mode` | for xhttp: `auto` (default: REALITY — `stream-one`, otherwise `packet-up`; with `downloadSettings` and REALITY — `stream-up`), `packet-up`, `stream-up`, `stream-one` (`stream-one` cannot split directions) |
| `extra` | for xhttp: JSON as in Xray — `headers`, `xPaddingBytes`, `noGRPCHeader`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `uplinkHTTPMethod`; `downloadSettings` supports a separate address/port and XHTTP connection; see the [feature matrix](FEATURES.en.md). Known incompatible settings are rejected; unknown keys are logged as warnings and ignored |

Minimal split-download example (the full JSON is the value of `extra=`):

```json
{
  "downloadSettings": {
    "address": "download.example.com",
    "port": 443,
    "network": "xhttp",
    "security": "tls",
    "tlsSettings": { "serverName": "download.example.com", "alpn": ["h2"] },
    "xhttpSettings": { "host": "download.example.com", "path": "/xhttp" }
  }
}
```

The path must match `path=` on the main channel. Only the documented nested
fields are supported in `downloadSettings`; `stream-one` and unknown fields
there are rejected. Other unknown `extra` keys are ignored with a log warning,
so they do not enable features the client has not implemented.

Additional parameters:

| Parameter | Value |
|---|---|
| `serviceName` | gRPC service name |
| `alpn` | comma-separated ALPN list; default `h2,http/1.1` (like Chrome), `http/1.1` for ws and httpupgrade, always `h2` for gRPC; for xhttp `alpn=http/1.1` turns on HTTP/1.1, `alpn=h3` — HTTP/3 over QUIC (`security=tls` only) |
| `encryption` | `none` only |
| `headerType` | `none` only |
| `fp` | `chrome` (default; `none` is an alias), `firefox`, `safari`, `ios` (= Safari 26), `edge`, `android` (= Chrome), `random` (one browser per run), `randomized`/`randomizednoalpn` (random profile per outbound); anything else (`360`, `qq`) — Chrome and a warning |

`randomizednoalpn` is an accepted compatibility alias for `randomized`. It
does not disable ALPN; use the separate `alpn` parameter to configure ALPN.
