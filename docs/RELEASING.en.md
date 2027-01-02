# Preparing a release

[Русский](RELEASING.md) | **English**

## Planned v0.4.0 artifacts

Build two profiles for each target. Keep the existing standard names and add `-multi-tunnel` before the extension for [experimental builds](MULTI_TUNNEL.en.md). Both use the default protocols. Only the experimental profile enables the additional Cargo feature.

- Expect four CLI binaries across Windows and Linux x86_64 and ten SDK archives across Windows/Linux x86_64, macOS/iOS arm64 and Android arm64-v8a. Verify every checksum before extracting variants into separate directories.
- For example, compare `reality-client-windows-x86_64.exe` with `reality-client-windows-x86_64-multi-tunnel.exe` and `vpn-core-sdk-linux-x86_64.zip` with `vpn-core-sdk-linux-x86_64-multi-tunnel.zip`. Match the SDK manifest field `multi_tunnel` to the filename.
- Check the CLI and extracted desktop SDK with both example files. Each standard build must reject them and each experimental build must accept them. Mobile builds require separate device tests. A successful PR build does not publish a release.

Publish a stable tag only after checking the builds and artifacts.

Compare the commit SHA for CI, the manual build and the tag. If `main` advances before publication, rerun preflight on its new head. The tag workflow rebuilds the files. Investigate checksum differences per artifact.

## Preflight build without publishing

1. Merge the planned PRs and wait for green CI on `main`.
2. In GitHub, open **Actions → Release → Run workflow**. Select the `main`
   branch and enter the exact new tag `vX.Y.Z`. The `v0.1.0` tag is already
   published; the workflow form currently defaults to it, so replace that value.
3. Confirm that the workflow built the Linux/Windows CLI and SDKs for Linux,
   Windows, macOS, Android, and iOS. A manual run creates no release and does
   not write to git.
4. Download every job artifact. Verify SHA-256, inspect each SDK archive's
   header, libraries, examples, docs, and license, and inspect the SBOM.
   SDK jobs also compile and run minimal C consumers where supported by the
   runner, and check mobile headers/libraries.
5. Record the source `main` commit SHA used by the run. Do not change `main`
   before publishing. If it changes, run preflight again.

## Publish

Create a new, unused `vX.Y.Z` tag and push it at the exact commit SHA checked
by preflight. Never move or reuse a published tag. The tag workflow rebuilds
and attaches the files, checksums, licenses, and CycloneDX SBOM to the release.
GitHub separately publishes a build provenance attestation for the files; this
is a verifiable GitHub record, not a separate downloadable asset. Compare the
published asset names and SHA-256 with the preflight artifacts. Verify a
downloaded file with `gh attestation verify <file> --repo ERGFT/vpn-core`;
see the [official GitHub CLI manual](https://cli.github.com/manual/gh_attestation_verify)
for details.

Android/iOS artifacts are cross-compiled and linked; this does not confirm
execution on physical devices. REALITY has not received an external
cryptographic audit; see the [internal report](reviews/2026-11-04-reality-internal-review.en.md).
