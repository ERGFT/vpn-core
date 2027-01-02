# v0.4.0 compatibility contracts

[Русский](COMPATIBILITY.md) · **English**

Use [release v0.4.0](https://github.com/ERGFT/vpn-core/releases/tag/v0.4.0) and [source 289ca06](https://github.com/ERGFT/vpn-core/tree/289ca0635e1f57ae80d01bce076db3087ddac366) as the upgrade and rollback baseline. New names in the table are migration proposals. Use the first column with the published version.

## Ownership and support window

The component in the second column owns the check. Keep legacy public interfaces until at least an explicit decision at v1.0.0. Existing services, locks and data must survive rollback. Verify redirects separately when changing addresses.

| In v0.4.0 | Component | Target | Migration check |
|---|---|---|---|
| `ERGFT/vpn-core`, `VPN Core`, `vpn-core` | GitHub · docs | `ERGFT/Yggavel-Core`, `Yggavel Core` | Compare repository ID and SHA, clone and fetch via both addresses |
| `ergft.github.io/vpn-core/`, `open-map.cmd`, `docs/project-map.html` | Pages · docs | `ergft.github.io/Yggavel-Core/` | Check deployed and offline maps and both language links |
| `README.md`, `README.en.md`, `docs/*.md`, `docs/*.en.md` | Docs | `README.ru.md`, `README.md`, `docs/ru/`, `docs/en/` | Check old entry points and anchors, repeat generation and verify links in the extracted SDK |
| `reality-core` (`core/`), `reality_core` | Rust | `yggavel-core`, `yggavel_core` | Keep the original path. Test path and Git dependencies, type identity across imports and feature unification without a second runtime |
| `reality-{net,errors,relay,transport}`, `reality-fuzz` | Rust · fuzz | `yggavel-*` | Check direct consumers, both lockfiles, no-default builds and the standalone fuzz workspace |
| `reality-client`, `reality-client.exe` | CLI | `yggavel-cli` → `yggavel` | Compare old configs, flags, exit codes and machine output through both commands |
| `REALITY_SERVER`, `REALITY_SOCKS_AUTH` | CLI | `YGGAVEL_SERVER`, `YGGAVEL_SOCKS_AUTH` | Files via `--server-file` and `--auth-file` override the environment. Test empty, equal and conflicting values without printing secrets |
| `RealityClient`, `Reality Client`, `%ProgramData%\RealityClient`, `config.json`, `reality-client.log` | Windows | `Yggavel Core` | Retain the installed service ID, path and permissions. Upgrade and roll back without a second service |
| `reality-client.service`, `/usr/local/bin/reality-client`, `/etc/reality-client/config.json` | Linux | `yggavel` | Test the existing unit, SIGHUP reload and `--tun-cleanup` |
| `reality-tun`, `reality-client/auto_route`, `auto_route.lock`, WFP | TUN | Retain | Run both clients together. The second must not claim the same routes. Check cleanup after a crash |
| `reality-ffi`, `reality.h`, `rc_*`, `RcCore`, `RC_ERROR_*` | C ABI | `yggavel-ffi`, `yggavel.h`, `yggavel_*` | Test old binaries, both headers, exports, callbacks and exactly one release through the owning API |
| `reality.dll`, `reality.dll.lib`, `reality.lib`, `libreality.*` | SDK | `yggavel.dll`, `yggavel.dll.lib`, `yggavel.lib`, `libyggavel.*` | Load both names in either order in one process without duplicating the runtime. Check instance isolation |
| `vpn-core::vpn-core`, `vpn-core::shared`, `vpn-core::static`, `vpn-core.pc`, `-lreality` | SDK | `yggavel-core`, `-lyggavel` | Test `find_package(vpn-core CONFIG)`, pkg-config, dynamic loading and relinking old objects |
| `vpn-core-sdk-*`, `reality-client-*`, `reality-ffi.sbom.cdx.json`, `reality-client.sbom.cdx.json` | Release | `yggavel-core-sdk-*`, `yggavel` | Check legacy download URLs, contents, SHA-256 and provenance for both profiles |
| `.github/workflows/`, `actions/workflows/`, `badge.svg`, `shields.io` | CI · docs | `ERGFT/Yggavel-Core` | Check path filters, check names, badges, publication permissions, Pages and generators. Preserve external `uses:` references and their SHAs |
| `VPN_CORE_*`, `REALITY_GO_SERVER`, `REALITY_SHA` | SDK · CI | Retain | Distinguish CMake and test inputs and the external revision pin from client settings. Check external builds and interop |

## Published inventory

Both profiles cover the same platforms. Replace `{suffix}` with an empty string for standard builds or `-multi-tunnel` for experimental builds. Extract each SDK into a separate directory.

- `reality-client-linux-x86_64{suffix}`
- `reality-client-windows-x86_64{suffix}.exe`
- `vpn-core-sdk-{platform}{suffix}.zip`

Each of the 14 downloads has a `.sha256` sidecar. Two CycloneDX SBOMs, `LICENSE` and `THIRD-PARTY-LICENSES.html` bring the v0.4.0 total to 32. Verify provenance with `gh attestation verify FILE -R ERGFT/vpn-core --source-ref refs/tags/v0.4.0 --source-digest 289ca0635e1f57ae80d01bce076db3087ddac366`.

| Platform | Files in `vpn-core-sdk/lib/` |
|---|---|
| `android-arm64-v8a` | `libreality.a`, `libreality.so` |
| `ios-arm64` | `libreality.a` |
| `linux-x86_64` | `libreality.a`, `libreality.so`, `pkgconfig/vpn-core.pc` |
| `macos-arm64` | `libreality.a`, `libreality.dylib`, `pkgconfig/vpn-core.pc` |
| `windows-x86_64` | `reality.dll`, `reality.dll.lib`, `reality.lib`, `windows.0.53.0.lib` |

Under `vpn-core-sdk/`, check `manifest.json` (version, release_tag, platform, multi_tunnel, files), `include/reality.h`, `examples/minimal.c`, `cmake/vpn-core/`, `LICENSE`, `README.md` and `docs/`. Only experimental SDKs include both MULTI_TUNNEL guides and the `multi-tunnel-local.json` and `multi-tunnel-remote.json` examples.

## How to verify compatibility

1. Validate `examples/` with `--config` and `--check`. Place the [GeoSite and GeoIP databases](docs/CONFIG.en.md) beside `sing-box.json` and `xray.json`. Standard builds must reject the multi-tunnel examples and experimental builds must accept them. Config validation does not establish a VPN connection.

2. Compare 17 functions, 4 typedefs and 10 `rc_error_code` values against the [ABI baseline](https://github.com/ERGFT/vpn-core/blob/v0.4.0/ffi/abi-baseline.json). Compile `minimal.c` with the old header. Run the same executable with the new dynamic library and again with the original. For static libraries, relink the saved object file.

3. Inspect loader metadata for both profiles. In v0.4.0 the Linux and Android libraries have no `DT_SONAME`. On macOS `LC_ID_DYLIB` contains an absolute build-host path. The [consumer test](https://github.com/ERGFT/vpn-core/blob/v0.4.0/scripts/test_ffi_sdk_consumer.py) sets `DYLD_LIBRARY_PATH`. Test relocation by running the app from a different directory without this variable.

## Names to preserve

Preserve the REALITY protocol, `security=reality`, `reality-opts`, `RealityClientHook`, third-party packages, patches and their licenses. Verify them through protocol interoperability tests and comparison with the original source. Retain original names and links in history, past releases, tags and provenance records. These exceptions do not expire.
