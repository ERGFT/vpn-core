# API, web dashboards and config reload

[Русский](API.md) | **English**

The core's local API implements the Clash API subset listed below, plus its own extensions. It is not fully compatible with every Clash, sing-box, mihomo, or Xray endpoint and schema. Enable it in the [config file](CONFIG.en.md).

An embedding application can call the same ordinary routes through
`rc_request` (see the [SDK guide](LIBRARY.en.md)). This is an in-process call:
it does not start an HTTP server and requires no Bearer token. API streams are
unavailable through `rc_request`; the SDK guide describes their limits and
callbacks.

[metacubexd](https://github.com/MetaCubeX/metacubexd) and
[yacd](https://github.com/haishanh/yacd) were manually tested in a browser
against the real core for groups, server selection, latency tests, connections,
rules, logs, and mode. This does not verify other dashboards; zashboard, for
example, is not claimed as tested here.

```json
"experimental": {
  "clash_api": {
    "external_controller": "127.0.0.1:9090",
    "secret_file": "api-token.txt",
    "external_ui": "ui",
    "default_mode": "rule"
  }
},
"route": { "presets": ["block-ads", "private-direct", "ru-direct"] }
```

This is a partial config fragment, not a complete JSON file. Add the shown fields
to the corresponding sections of your configuration.

- `secret` — the token right in the config, `secret_file` (extension) — in
  a separate file; at least 16 UTF-8 bytes. Use an ASCII token to make its
  length unambiguous.
- `external_ui` — a folder with dashboard files (e.g. metacubexd's unpacked
  `compressed-dist.tgz`); it opens at `http://127.0.0.1:9090/ui/`. The client
  does not download dashboards itself (`external_ui_download_url` is an
  error): put the files into the folder.
- `access_control_allow_origin` — dashboard sites allowed to call the API
  from a browser (`["https://metacubex.github.io"]` or `["*"]`); your own
  dashboard from `external_ui` is always allowed.
  `access_control_allow_private_network: true` — needed by Chrome for a
  dashboard hosted on the internet.
- `allow_query_token` (extension) — accept the token in a WebSocket URL
  (`?token=`), the way dashboards send it. By default only when the API
  listens on 127.0.0.1: a URL with the token ends up in proxy logs and
  browser history. An API on the network used from a browser dashboard
  needs `"allow_query_token": true`.
- `default_mode` — the mode at startup: `rule` (by rules), `global`
  (everything through the outbound selected in the `GLOBAL` group) or
  `direct` (everything direct). DNS hijacking works in every mode. The
  `GLOBAL` group (all outbounds, `route.final` by default) is created
  automatically, as in Clash.

Below are example requests to the supported Clash-style API routes:

```sh
T="Authorization: Bearer $(cat api-token.txt)"
curl -H "$T" http://127.0.0.1:9090/proxies                         # outbounds and groups
curl -H "$T" -X PUT -d '{"name":"my-panel/Finland"}' http://127.0.0.1:9090/proxies/proxy
curl -H "$T" "http://127.0.0.1:9090/proxies/proxy/delay?url=https://www.gstatic.com/generate_204&timeout=5000"
curl -H "$T" -X PATCH -d '{"mode":"global"}' http://127.0.0.1:9090/configs
curl -H "$T" http://127.0.0.1:9090/connections
curl -H "$T" -X DELETE http://127.0.0.1:9090/connections/42
curl -H "$T" "http://127.0.0.1:9090/dns/query?name=example.com&type=A"
```

| Request | What it does |
|---|---|
| `GET /` | greeting without a token; browsers are redirected to `/ui/` when a dashboard is configured |
| `GET /version` | core version and Clash client compatibility flags (`premium`, `meta`) |
| `GET /configs`, `PATCH /configs` | inbound ports and the mode; change the mode (`mode`; ports and the rest — only in the config file) |
| `PUT /configs` | reread the config file; with `payload` — apply a new config (without writing the file, as in Clash) |
| `GET /proxies[/{name}]`, `PUT /proxies/{group}` | outbounds, groups (`now`, `all`), subscription servers; select a selector member |
| `GET /group[/{name}]` | groups in Clash format, or one group |
| `GET /proxies/{name}/delay`, `GET /group/{name}/delay` | test the latency of an outbound or of all group members |
| `GET /connections`, `DELETE /connections[/{id}]` | open connections (outbound, chain, rule, traffic); close |
| `GET /rules` | rules in order and `route.final` |
| `GET /providers/proxies[/{name}]`, `PUT …/{name}`, `GET …/{name}/healthcheck` | subscriptions: servers, update, check |
| `GET /providers/rules` | empty rule-provider map (`{"providers": {}}`) |
| `GET /dns/query?name=&type=` | ask the client's DNS |

`GET /proxies/{name}/delay` and `GET /group/{name}/delay` require the `url`
parameter. `timeout` is in milliseconds, defaults to 5000, and is capped at
30000. An invalid `timeout` or missing `url` returns `400`. An unknown outbound or group returns `404`. A single outbound returns a `delay` field in milliseconds; if it does
not respond before the timeout, the API returns `504`. A group response
contains only the members that responded.

For `GET /dns/query`, `name` is required and `type` is optional; it defaults
to `A`. A missing `name` or a DNS query error returns `400`.

Own requests (not in the Clash API): `GET /stats` (traffic per outbound),
`GET /groups`, `PUT /groups/{tag}`, `POST /groups/{tag}/check`,
`POST /subscriptions/{tag}/update`, `POST /reload` (with notes in the
response).

After a successful reload, `/stats` drops counters for retired outbounds
without active connections. Overall traffic totals are preserved.

**Changing the config via the API** — the client does not have to write the
file and restart the core itself:

```sh
curl -H "$T" http://127.0.0.1:9090/config               # {"path", "format", "text"}
curl -H "$T" -X PUT --data-binary @new.json "http://127.0.0.1:9090/config?check=1"   # validate only
curl -H "$T" -X PUT --data-binary @new.json http://127.0.0.1:9090/config             # apply and save
```

- The `PUT /config` body is a complete config using the supported subset of
  sing-box or Xray (the format is detected automatically). It is validated,
  applied without dropping connections (like a reload) and written to the config file atomically,
  the previous one kept as `<file>.bak`; `?save=0` applies without writing.
  An error is a 400 and nothing changes. Response:
  `{"applied", "saved", "notes"}` (`notes` — what takes effect only after a
  restart, e.g. the API address or the TUN inbound).
- Files in such a config (`link_file`, `rule_set`, databases,
  certificates…) must come from the config folder, as a relative path
  without `..` and not through a symlink leading outside (the file's real
  location is checked): otherwise anyone with the token could make the
  client (the Windows service — as SYSTEM) read any file on the computer.
- `GET /config` returns the whole file — including UUIDs and passwords, like
  the rest of the API: the token gives full control of the client.
- Works only if the client was started with a config file (`--config`).

Streams — the client learns about changes immediately, without polling. The
response does not end until the client closes the connection: one JSON
object per line or, with `Upgrade: websocket`, one WebSocket frame per
object.

```sh
curl -N -H "$T" http://127.0.0.1:9090/events            # events
curl -N -H "$T" http://127.0.0.1:9090/traffic           # speed every second
curl -N -H "$T" "http://127.0.0.1:9090/logs?level=warning"
```

| Stream | What it sends |
|---|---|
| `/events` | own events: `connection_open` (fields as in `/connections`), `connection_close` (traffic totals, duration), `group_switch` (a group changed its member: by itself or manually), `group_check` (delays after a check), `subscription_update` (server count or error), `reload`, `mode_change`; `lagged` — the client was too slow and some events were skipped (re-read `/connections`) |
| `/traffic` | every second: `up`, `down` — bytes per second, `upTotal`, `downTotal` — totals |
| `/memory` | every second: `inuse` — memory of the entire process in bytes (RSS on Android and Linux, working set on Windows, `0` if unavailable). `oslimit` is always `0` |
| `/logs?level=info` | the log: `{"type": "warning", "payload": "…"}`; `level` — `debug`, `info`, `warning`, `error`; never more detailed than what is logged (`RUST_LOG`) |
| `/connections` (WebSocket only) | every `interval` ms (1000 by default) — the same as `GET /connections` |

`inuse` is the process RSS on Linux and the process working set on Windows.
On other platforms, or if the measurement fails, its value is `0`. `oslimit`
does not currently report an operating-system limit; it is always `0`.

While nobody listens to a stream, events are not even assembled. Up to 16
streams at a time.

- API requests require a bearer token. A browser WebSocket may pass it as
  `?token=` when `allow_query_token` is enabled. CORS preflight `OPTIONS`
  requests skip the token but still check `Host` and the allowed `Origin`.
  Five wrong tokens from an address (IPv6 — from a /64) block that address for
  one minute; repeated blocks grow to one hour. A valid token resets the failure
  count. Loopback addresses (`127.0.0.1`, `::1`) are never blocked. Apart from
  preflight, only dashboard files and the `GET /` greeting are served without a
  token, as in Clash. `Host` must be the API address to prevent DNS rebinding.
  Browser requests are accepted only from your own dashboard and sites in
  `access_control_allow_origin`. Listening on anything but 127.0.0.1 requires
  `allow_ip`. Site addresses in `/connections` are browsing history, so they
  are only in the API, not in the log.
- Reload (`PUT /configs`, `POST /reload`, on Linux also `kill -HUP`): if the
  file is invalid or a new listener cannot bind, the previous config stays active. New outbounds,
  rules, DNS, groups and subscriptions apply immediately to new
  connections, open ones keep the old ones; group selections and the mode
  are kept. Inbounds are restarted only if their settings changed; the TUN
  inbound and the API — after a program restart. Every successful `/reload` returns a warning in
  `notes` while API settings differ from startup. Restoring the original API
  settings clears the warning. The fake-IP table is reused when its settings are unchanged.
- Presets (after your own rules, so your rules can override them):
  `block-ads` (geosite `category-ads-all` → the first `block`),
  `private-direct` (private addresses, `.local`, `.lan` → the first
  `direct`), `ru-direct`, `cn-direct`, `ir-direct` (country domains,
  geosite, geoip → `direct`).
