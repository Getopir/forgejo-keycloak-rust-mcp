#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create and verify source-bound production release artifacts.

The manifest binds one binary set to the exact Git commit and tree, the locked
dependency file, the release profile, the build target and the required CI
checks. A verifier rejects a wrong revision, platform, size, digest or artifact
name instead of trusting the file name or the directory it arrived in.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

SCHEMA = "forgejo-keycloak-rust-mcp-release/1"
PRODUCT = "forgejo-keycloak-rust-mcp"
MAX_ARTIFACT_BYTES = 1 << 30
NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


class ReleaseArtifactError(Exception):
    """A manifest or artifact failed verification."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_name(name: str) -> str:
    if not NAME_PATTERN.fullmatch(name) or name in {".", ".."}:
        raise ReleaseArtifactError(f"unsafe artifact name: {name!r}")
    return name


def require_hex(value: str, length: int, label: str) -> str:
    pattern = HEX40 if length == 40 else HEX64
    if not pattern.fullmatch(value):
        raise ReleaseArtifactError(f"{label} must be {length} lowercase hexadecimal characters")
    return value


def require_regular_file(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ReleaseArtifactError(f"{label} must not be a symbolic link: {path}")
    if not path.is_file():
        raise ReleaseArtifactError(f"{label} is not a regular file: {path}")


def parse_check(raw: str) -> dict[str, str]:
    """Parse NAME=STATUS or NAME=STATUS:DETAIL without permitting empty fields."""
    name, separator, rest = raw.partition("=")
    if not separator or not name or not rest:
        raise ReleaseArtifactError(f"--check must be NAME=STATUS[:DETAIL], got {raw!r}")
    status, _, detail = rest.partition(":")
    if status != "success":
        raise ReleaseArtifactError(
            f"required check {name!r} did not succeed (status {status!r}); refusing to publish"
        )
    check = {"name": name, "status": status}
    if detail:
        check["detail"] = detail
    return check


def build_manifest(
    *,
    version: str,
    commit: str,
    tree: str,
    profile: str,
    target: str,
    platform: str,
    arch: str,
    rustc: str,
    cargo_lock: Path,
    checks: list[dict[str, str]],
    binaries: list[Path],
) -> dict[str, Any]:
    if not VERSION.fullmatch(version):
        raise ReleaseArtifactError(f"version must be MAJOR.MINOR.PATCH, got {version!r}")
    require_hex(commit, 40, "commit")
    require_hex(tree, 40, "tree")
    require_regular_file(cargo_lock, "Cargo.lock")
    if not checks:
        raise ReleaseArtifactError("at least one required check must be recorded")
    if not binaries:
        raise ReleaseArtifactError("at least one binary is required")

    artifacts: list[dict[str, Any]] = []
    seen: set[str] = set()
    for binary in binaries:
        require_regular_file(binary, "artifact")
        name = canonical_name(binary.name)
        if name in seen:
            raise ReleaseArtifactError(f"duplicate artifact name: {name}")
        seen.add(name)
        size = binary.stat().st_size
        if size <= 0 or size > MAX_ARTIFACT_BYTES:
            raise ReleaseArtifactError(f"artifact {name} has an unsupported size: {size}")
        artifacts.append(
            {
                "name": name,
                "size": size,
                "sha256": sha256_file(binary),
                "mode": "0755" if os.access(binary, os.X_OK) else "0644",
            }
        )
    artifacts.sort(key=lambda artifact: artifact["name"])

    return {
        "schema": SCHEMA,
        "product": PRODUCT,
        "version": version,
        "source": {
            "commit": commit,
            "tree": tree,
            "clean": True,
            "cargo_lock_sha256": sha256_file(cargo_lock),
        },
        "build": {
            "profile": profile,
            "target": target,
            "platform": platform,
            "arch": arch,
            "rustc": rustc,
        },
        "checks": checks,
        "artifacts": artifacts,
    }


def validate_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ReleaseArtifactError("manifest must be a JSON object")
    if set(manifest) != {
        "schema",
        "product",
        "version",
        "source",
        "build",
        "checks",
        "artifacts",
    }:
        raise ReleaseArtifactError("manifest has unexpected or missing top-level fields")
    if manifest["schema"] != SCHEMA:
        raise ReleaseArtifactError(f"unsupported manifest schema: {manifest['schema']!r}")
    if manifest["product"] != PRODUCT:
        raise ReleaseArtifactError(f"unexpected product: {manifest['product']!r}")
    if not isinstance(manifest["version"], str) or not VERSION.fullmatch(manifest["version"]):
        raise ReleaseArtifactError("manifest version is not MAJOR.MINOR.PATCH")
    source = manifest["source"]
    if not isinstance(source, dict) or set(source) != {
        "commit",
        "tree",
        "clean",
        "cargo_lock_sha256",
    }:
        raise ReleaseArtifactError("manifest source block is malformed")
    require_hex(source["commit"], 40, "source.commit")
    require_hex(source["tree"], 40, "source.tree")
    if source["clean"] is not True:
        raise ReleaseArtifactError("manifest source must be marked clean")
    require_hex(source["cargo_lock_sha256"], 64, "source.cargo_lock_sha256")

    build = manifest["build"]
    if not isinstance(build, dict) or set(build) != {
        "profile",
        "target",
        "platform",
        "arch",
        "rustc",
    }:
        raise ReleaseArtifactError("manifest build block is malformed")
    if build["profile"] != "release":
        raise ReleaseArtifactError("manifest build profile must be release")
    for key in ("target", "platform", "arch", "rustc"):
        if not isinstance(build[key], str) or not build[key].strip():
            raise ReleaseArtifactError(f"manifest build.{key} is empty")

    checks = manifest["checks"]
    if not isinstance(checks, list) or not checks:
        raise ReleaseArtifactError("manifest must record at least one required check")
    for check in checks:
        if not isinstance(check, dict) or check.get("status") != "success":
            raise ReleaseArtifactError("every recorded required check must have succeeded")
        if not isinstance(check.get("name"), str) or not check["name"]:
            raise ReleaseArtifactError("recorded check has no name")

    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        raise ReleaseArtifactError("manifest must record at least one artifact")
    seen: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != {
            "name",
            "size",
            "sha256",
            "mode",
        }:
            raise ReleaseArtifactError("manifest artifact entry is malformed")
        name = canonical_name(artifact["name"])
        if name in seen:
            raise ReleaseArtifactError(f"duplicate artifact name: {name}")
        seen.add(name)
        size = artifact["size"]
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise ReleaseArtifactError(f"artifact {name} has an invalid size")
        require_hex(artifact["sha256"], 64, f"artifact {name} sha256")
        if artifact["mode"] not in {"0755", "0644"}:
            raise ReleaseArtifactError(f"artifact {name} has an unsupported mode")
    return manifest


def verify_manifest(
    manifest_path: Path,
    directory: Path,
    *,
    expectations: dict[str, str] | None = None,
    sums_path: Path | None = None,
) -> dict[str, Any]:
    require_regular_file(manifest_path, "manifest")
    directory = directory.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest = validate_manifest(manifest)

    if expectations:
        available = {
            "product": manifest["product"],
            "version": manifest["version"],
            "commit": manifest["source"]["commit"],
            "tree": manifest["source"]["tree"],
            "profile": manifest["build"]["profile"],
            "target": manifest["build"]["target"],
            "platform": manifest["build"]["platform"],
            "arch": manifest["build"]["arch"],
        }
        for key, expected in expectations.items():
            if key not in available:
                raise ReleaseArtifactError(f"unknown expectation: {key}")
            if available[key] != expected:
                raise ReleaseArtifactError(
                    f"{key} mismatch: manifest has {available[key]!r}, expected {expected!r}"
                )

    expected_names = {artifact["name"] for artifact in manifest["artifacts"]}
    for artifact in manifest["artifacts"]:
        path = directory / artifact["name"]
        require_regular_file(path, f"artifact {artifact['name']}")
        actual_size = path.stat().st_size
        if actual_size != artifact["size"]:
            raise ReleaseArtifactError(
                f"size mismatch for {artifact['name']}: manifest {artifact['size']}, file {actual_size}"
            )
        actual_sha256 = sha256_file(path)
        if actual_sha256 != artifact["sha256"]:
            raise ReleaseArtifactError(
                f"sha256 mismatch for {artifact['name']}: manifest {artifact['sha256']}, file {actual_sha256}"
            )
        expected_mode = 0o755 if artifact["mode"] == "0755" else 0o644
        actual_mode = path.stat().st_mode & 0o777
        if actual_mode != expected_mode:
            raise ReleaseArtifactError(
                f"mode mismatch for {artifact['name']}: manifest {oct(expected_mode)}, file {oct(actual_mode)}"
            )

    if sums_path is not None:
        if not sums_path.is_file() or sums_path.is_symlink():
            raise ReleaseArtifactError("SHA256SUMS must be a regular file")
        entries: dict[str, str] = {}
        for line in sums_path.read_text(encoding="ascii").splitlines():
            digest, separator, name = line.partition("  ")
            if not separator:
                raise ReleaseArtifactError(f"malformed SHA256SUMS line: {line!r}")
            canonical_name(name)
            entries[name] = require_hex(digest, 64, "SHA256SUMS digest")
        if set(entries) != expected_names:
            raise ReleaseArtifactError("SHA256SUMS does not list exactly the manifest artifacts")
        for artifact in manifest["artifacts"]:
            if entries[artifact["name"]] != artifact["sha256"]:
                raise ReleaseArtifactError(
                    f"SHA256SUMS disagrees with the manifest for {artifact['name']}"
                )

    return manifest


def write_manifest(
    output: Path, manifest: dict[str, Any], binaries: list[Path]
) -> tuple[Path, Path]:
    output = output.resolve()
    if output.exists():
        if not output.is_dir():
            raise ReleaseArtifactError(f"output is not a directory: {output}")
        if any(output.iterdir()):
            raise ReleaseArtifactError(f"output directory must be empty: {output}")
    else:
        output.mkdir(parents=True)
    for binary in binaries:
        destination = output / binary.name
        shutil.copyfile(binary, destination)
        destination.chmod(0o755 if os.access(binary, os.X_OK) else 0o644)
    # Recompute sizes and digests from the staged copies so the manifest
    # describes the bytes that will actually be published.
    for artifact in manifest["artifacts"]:
        staged = output / artifact["name"]
        artifact["size"] = staged.stat().st_size
        artifact["sha256"] = sha256_file(staged)
    manifest_path = output / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    sums_path = output / "SHA256SUMS"
    lines = [
        f"{artifact['sha256']}  {artifact['name']}"
        for artifact in sorted(manifest["artifacts"], key=lambda item: item["name"])
    ]
    sums_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    return manifest_path, sums_path


def command_create(args: argparse.Namespace) -> int:
    binaries = [Path(value) for value in args.binary]
    checks = [parse_check(value) for value in args.check]
    manifest = build_manifest(
        version=args.version,
        commit=args.commit,
        tree=args.tree,
        profile=args.profile,
        target=args.target,
        platform=args.platform,
        arch=args.arch,
        rustc=args.rustc,
        cargo_lock=Path(args.cargo_lock),
        checks=checks,
        binaries=binaries,
    )
    manifest_path, sums_path = write_manifest(Path(args.output), manifest, binaries)
    verify_manifest(manifest_path, manifest_path.parent, sums_path=sums_path)
    print(f"created {manifest_path} and {sums_path}")
    for artifact in manifest["artifacts"]:
        print(f"{artifact['sha256']}  {artifact['name']}  {artifact['size']}")
    return 0


def command_verify(args: argparse.Namespace) -> int:
    expectations: dict[str, str] = {}
    for raw in args.expect:
        key, separator, value = raw.partition("=")
        if not separator or not key or not value:
            raise ReleaseArtifactError(f"--expect must be KEY=VALUE, got {raw!r}")
        expectations[key] = value
    manifest = verify_manifest(
        Path(args.manifest),
        Path(args.directory),
        expectations=expectations,
        sums_path=Path(args.sums) if args.sums else None,
    )
    summary = {
        "version": manifest["version"],
        "commit": manifest["source"]["commit"],
        "tree": manifest["source"]["tree"],
        "target": manifest["build"]["target"],
        "artifacts": [artifact["name"] for artifact in manifest["artifacts"]],
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("create", help="stage binaries and write a manifest")
    create.add_argument("--output", required=True)
    create.add_argument("--binary", action="append", required=True)
    create.add_argument("--version", required=True)
    create.add_argument("--commit", required=True)
    create.add_argument("--tree", required=True)
    create.add_argument("--cargo-lock", default="Cargo.lock")
    create.add_argument("--profile", default="release")
    create.add_argument("--target", default="x86_64-unknown-linux-gnu")
    create.add_argument("--platform", default="linux")
    create.add_argument("--arch", default="x86_64")
    create.add_argument("--rustc", required=True)
    create.add_argument(
        "--check",
        action="append",
        required=True,
        help="NAME=STATUS[:DETAIL]; every recorded check must be success",
    )
    create.set_defaults(handler=command_create)

    verify = subparsers.add_parser("verify", help="verify a manifest against staged bytes")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--directory", required=True)
    verify.add_argument("--sums")
    verify.add_argument(
        "--expect",
        action="append",
        default=[],
        help="KEY=VALUE for product, version, commit, tree, profile, target, platform or arch",
    )
    verify.set_defaults(handler=command_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ReleaseArtifactError, OSError, json.JSONDecodeError) as error:
        print(f"release artifact error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
