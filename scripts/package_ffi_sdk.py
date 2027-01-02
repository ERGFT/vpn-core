# SPDX-License-Identifier: GPL-3.0-or-later
"""Package a platform's C ABI library and integration files for a release."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from ffi_sdk_metadata import generate_metadata


ROOT = Path(__file__).resolve().parents[1]
DOCS = (
    "LIBRARY.md",
    "LIBRARY.en.md",
    "API.md",
    "API.en.md",
    "APPLICATION_ROUTING.md",
    "APPLICATION_ROUTING.en.md",
)
TARGETS = {
    "linux-x86_64": "x86_64-unknown-linux-gnu",
    "windows-x86_64": "x86_64-pc-windows-msvc",
    "macos-arm64": "aarch64-apple-darwin",
    "android-arm64-v8a": "aarch64-linux-android",
    "ios-arm64": "aarch64-apple-ios",
}
MINIMUM_OS = {"ios-arm64": "13.0"}
ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
WINDOWS_IMPORT_LIBRARY = re.compile(r"windows(?:\.\d+){3}\.lib", re.IGNORECASE)


def library_kind(name: str) -> str:
    if name.endswith(".dll.lib"):
        return "import"
    if name.endswith((".so", ".dylib", ".dll")):
        return "shared"
    if name.endswith((".a", ".lib")):
        return "static"
    raise ValueError(f"unrecognized library artifact: {name}")


def manifest_file_record(stage: Path, path: Path) -> dict[str, object]:
    relative = path.relative_to(stage).as_posix()
    data = path.read_bytes()
    record: dict[str, object] = {
        "path": relative,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    # pkg-config metadata lives under lib/pkgconfig and is not a linkable
    # library artifact; only direct children of lib/ receive a kind field.
    if path.parent == stage / "lib":
        record["kind"] = library_kind(path.name)
    return record


def tool_version(command: str) -> str:
    return subprocess.run(
        [command, "--version"], check=True, capture_output=True, text=True
    ).stdout.strip().splitlines()[0]


def parse_native_static_libs(text: str) -> list[str]:
    """Extract rustc's machine-searchable native-static-libs diagnostic."""
    # rustc colors the final diagnostic token on some targets, which otherwise
    # leaves an escape sequence attached to a linker argument (for example -lc).
    text = ANSI_ESCAPE.sub("", text)
    marker = "native-static-libs:"
    lines = [line.split(marker, 1)[1].strip() for line in text.splitlines() if marker in line]
    if len(lines) != 1:
        raise ValueError(f"expected exactly one {marker} diagnostic, found {len(lines)}")
    return shlex.split(lines[0])


def resolve_windows_native_libraries(arguments: list[str], cargo_home: Path) -> list[Path]:
    """Find generated Windows API import libraries required by a static SDK."""
    registry = cargo_home / "registry" / "src"
    package_roots = list(registry.glob("*/windows_x86_64_msvc-*/lib"))
    libraries: list[Path] = []
    for name in dict.fromkeys(
        argument for argument in arguments if WINDOWS_IMPORT_LIBRARY.fullmatch(argument)
    ):
        matches = [root / name for root in package_roots if (root / name).is_file()]
        if not matches:
            raise ValueError(f"cannot find Cargo-provided Windows import library: {name}")
        # Multiple registry indexes can contain the same locked package. Their
        # artifacts have the same path and contents; any matching copy works.
        libraries.append(matches[0])
    return libraries


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--multi-tunnel", action="store_true")
    parser.add_argument("--platform", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--native-static-libs", type=Path, required=True,
                        help="stderr captured from rustc --print=native-static-libs")
    parser.add_argument(
        "--library", action="append", type=Path, required=True,
        help="shared/static library or import library to include; repeat as needed",
    )
    args = parser.parse_args()

    if args.platform not in TARGETS:
        parser.error(f"unsupported platform: {args.platform}")
    if TARGETS[args.platform] != args.target:
        parser.error(f"target for {args.platform} must be {TARGETS[args.platform]}")
    try:
        native_static_libs = parse_native_static_libs(
            args.native_static_libs.read_text(encoding="utf-8", errors="replace")
        )
    except (OSError, ValueError) as error:
        parser.error(f"cannot read native static link arguments: {error}")

    libraries = list(args.library)
    if args.platform == "windows-x86_64":
        cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        try:
            libraries.extend(resolve_windows_native_libraries(native_static_libs, cargo_home))
        except ValueError as error:
            parser.error(str(error))

    for path in libraries:
        if not path.is_file():
            parser.error(f"library does not exist: {path}")

    suffix = "-multi-tunnel" if args.multi_tunnel else ""
    archive = args.output / f"vpn-core-sdk-{args.platform}{suffix}.zip"
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vpn-core-sdk-") as temporary:
        stage = Path(temporary)
        (stage / "include").mkdir()
        (stage / "lib").mkdir()
        (stage / "examples").mkdir()
        (stage / "docs").mkdir()

        shutil.copy2(ROOT / "ffi/include/reality.h", stage / "include/reality.h")
        shutil.copy2(ROOT / "ffi/examples/minimal.c", stage / "examples/minimal.c")
        if args.multi_tunnel:
            for name in ("MULTI_TUNNEL.md", "MULTI_TUNNEL.en.md"):
                shutil.copy2(ROOT / "docs" / name, stage / "docs" / name)
            for name in ("multi-tunnel-local.json", "multi-tunnel-remote.json"):
                shutil.copy2(ROOT / "examples" / name, stage / "examples" / name)
        for name in DOCS:
            shutil.copy2(ROOT / "docs" / name, stage / "docs" / name)
        shutil.copy2(ROOT / "LICENSE", stage / "LICENSE")
        for library in libraries:
            shutil.copy2(library, stage / "lib" / library.name)

        generate_metadata(stage, args.platform, args.version.removeprefix("v"), native_static_libs)

        (stage / "README.md").write_text(
            f"# vpn-core C ABI SDK {args.version}\n\n"
            f"Build profile: {'experimental multi-tunnel' if args.multi_tunnel else 'standard'}. "
            f"Platform: `{args.platform}`. See `manifest.json` for the target, "
            "toolchain, minimum OS information, and per-file SHA-256 values. "
            "This package contains the compiled "
            "vpn-core library, its C ABI header, a minimal C integration "
            "example, and the API/integration guides in `docs/`.\n\n"
            "CMake metadata is in `cmake/vpn-core/`; pkg-config metadata, where "
            "supported, is in `lib/pkgconfig/vpn-core.pc`. Both use paths "
            "relative to the extracted SDK directory.\n\n"
            "Start with `docs/LIBRARY.md` or `docs/LIBRARY.en.md`. The API can "
            "be called directly through `rc_request`; event and log streams "
            "are available through callbacks. Android and iOS VPN host APIs "
            "remain the responsibility of the embedding application.\n\n"
            "License: GPL-3.0-or-later. Read `LICENSE` and the release's "
            "third-party license notices before distributing an application "
            "that embeds this library.\n",
            encoding="utf-8",
        )

        files = []
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                files.append(manifest_file_record(stage, path))

        manifest = {
            "schema_version": 1,
            "multi_tunnel": args.multi_tunnel,
            "project": "vpn-core",
            "version": args.version.removeprefix("v"),
            "release_tag": args.version if args.version.startswith("v") else f"v{args.version}",
            "platform": args.platform,
            "target": args.target,
            "minimum_os": MINIMUM_OS.get(args.platform),
            "minimum_os_note": (
                "Project minimum is not declared; verify against the target toolchain."
                if args.platform not in MINIMUM_OS
                else "Configured by IPHONEOS_DEPLOYMENT_TARGET in the release workflow."
            ),
            "toolchain": {
                "rustc": tool_version("rustc"),
                "cargo": tool_version("cargo"),
                "build_host": platform.system(),
            },
            "static_link": {
                "source": "rustc --print=native-static-libs",
                "arguments": native_static_libs,
            },
            "files": files,
        }
        (stage / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(stage.rglob("*")):
                if path.is_file():
                    zf.write(path, Path("vpn-core-sdk") / path.relative_to(stage))

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + ".sha256").write_text(
        f"{digest}  {archive.name}\n", encoding="ascii"
    )


if __name__ == "__main__":
    main()
