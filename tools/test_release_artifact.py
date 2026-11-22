#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Negative and positive regression tests for source-bound release artifacts."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import release_artifact as artifacts

COMMIT = "a" * 40
TREE = "b" * 40


class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.binaries = []
        for name in ("forgejo-keycloak-rust-mcpd", "forgejo-mcpctl"):
            path = self.root / name
            path.write_bytes(b"production-binary-" + name.encode())
            path.chmod(0o755)
            self.binaries.append(path)
        self.cargo_lock = self.root / "Cargo.lock"
        self.cargo_lock.write_text("# locked dependencies\n", encoding="utf-8")
        self.output = self.root / "dist"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def manifest(self, **overrides):
        manifest = artifacts.build_manifest(
            version="4.14.0",
            commit=COMMIT,
            tree=TREE,
            profile="release",
            target="x86_64-unknown-linux-gnu",
            platform="linux",
            arch="x86_64",
            rustc="rustc 1.95.0",
            cargo_lock=self.cargo_lock,
            checks=[{"name": "ci", "status": "success"}],
            binaries=self.binaries,
        )
        manifest.update(overrides)
        return manifest

    def create(self) -> tuple[Path, Path]:
        return artifacts.write_manifest(self.output, self.manifest(), self.binaries)

    def verify(self, **kwargs):
        manifest_path = self.output / "manifest.json"
        return artifacts.verify_manifest(
            manifest_path, self.output, sums_path=self.output / "SHA256SUMS", **kwargs
        )

    def test_a_clean_release_verifies_with_exact_source_bindings(self):
        manifest_path, sums_path = self.create()
        manifest = self.verify(
            expectations={
                "commit": COMMIT,
                "tree": TREE,
                "version": "4.14.0",
                "platform": "linux",
                "target": "x86_64-unknown-linux-gnu",
            }
        )
        self.assertEqual(manifest["source"]["commit"], COMMIT)
        self.assertEqual(manifest["source"]["tree"], TREE)
        self.assertTrue(manifest_path.is_file())
        self.assertTrue(sums_path.is_file())
        self.assertEqual(
            {artifact["name"] for artifact in manifest["artifacts"]},
            {"forgejo-keycloak-rust-mcpd", "forgejo-mcpctl"},
        )

    def test_a_wrong_revision_is_rejected(self):
        self.create()
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "commit mismatch"):
            self.verify(expectations={"commit": "c" * 40})
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "tree mismatch"):
            self.verify(expectations={"tree": "d" * 40})

    def test_a_wrong_platform_is_rejected(self):
        self.create()
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "platform mismatch"):
            self.verify(expectations={"platform": "darwin"})
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "arch mismatch"):
            self.verify(expectations={"arch": "aarch64"})
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "target mismatch"):
            self.verify(expectations={"target": "aarch64-unknown-linux-gnu"})

    def test_tampered_bytes_and_size_are_rejected(self):
        self.create()
        target = self.output / "forgejo-keycloak-rust-mcpd"
        original = target.read_bytes()
        target.write_bytes(original + b"tamper")
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "size mismatch"):
            self.verify()

        self.tearDown()
        self.setUp()
        self.create()
        target = self.output / "forgejo-keycloak-rust-mcpd"
        original = bytearray(target.read_bytes())
        original[0] ^= 0xFF
        target.write_bytes(bytes(original))
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "sha256 mismatch"):
            self.verify()

    def test_a_missing_or_symlinked_artifact_is_rejected(self):
        self.create()
        (self.output / "forgejo-mcpctl").unlink()
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "not a regular file"):
            self.verify()

        self.tearDown()
        self.setUp()
        self.create()
        victim = self.output / "forgejo-mcpctl"
        victim.unlink()
        victim.symlink_to(self.binaries[1])
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "symbolic link"):
            self.verify()

    def test_a_wrong_mode_is_rejected(self):
        self.create()
        (self.output / "forgejo-mcpctl").chmod(0o644)
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "mode mismatch"):
            self.verify()

    def test_unsafe_or_duplicate_names_are_rejected(self):
        manifest = self.manifest()
        manifest["artifacts"][0]["name"] = "../escape"
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "unsafe artifact name"):
            artifacts.validate_manifest(manifest)

        manifest = self.manifest()
        manifest["artifacts"][1]["name"] = manifest["artifacts"][0]["name"]
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "duplicate artifact name"):
            artifacts.validate_manifest(manifest)

    def test_an_unknown_or_missing_manifest_field_is_rejected(self):
        manifest = self.manifest()
        manifest["unsigned_claim"] = True
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "top-level"):
            artifacts.validate_manifest(manifest)

        manifest = self.manifest()
        del manifest["checks"]
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "top-level"):
            artifacts.validate_manifest(manifest)

    def test_a_non_successful_required_check_is_refused(self):
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "did not succeed"):
            artifacts.parse_check("ci=failure")
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "NAME=STATUS"):
            artifacts.parse_check("ci")
        self.assertEqual(
            artifacts.parse_check("ci=success:run-19032"),
            {"name": "ci", "status": "success", "detail": "run-19032"},
        )

    def test_dirty_or_unlocked_metadata_is_refused(self):
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "commit must be"):
            artifacts.build_manifest(
                version="4.14.0",
                commit="not-a-commit",
                tree=TREE,
                profile="release",
                target="x86_64-unknown-linux-gnu",
                platform="linux",
                arch="x86_64",
                rustc="rustc 1.95.0",
                cargo_lock=self.cargo_lock,
                checks=[{"name": "ci", "status": "success"}],
                binaries=self.binaries,
            )
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "at least one required check"):
            artifacts.build_manifest(
                version="4.14.0",
                commit=COMMIT,
                tree=TREE,
                profile="release",
                target="x86_64-unknown-linux-gnu",
                platform="linux",
                arch="x86_64",
                rustc="rustc 1.95.0",
                cargo_lock=self.cargo_lock,
                checks=[],
                binaries=self.binaries,
            )

    def test_sums_must_match_the_manifest_exactly(self):
        _, sums_path = self.create()
        sums_path.write_text("0" * 64 + "  forgejo-mcpctl\n", encoding="ascii")
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "does not list exactly"):
            self.verify()

    def test_the_cli_refuses_a_failed_required_check(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = artifacts.main(
                [
                    "create",
                    "--output",
                    str(self.output),
                    "--binary",
                    str(self.binaries[0]),
                    "--version",
                    "4.14.0",
                    "--commit",
                    COMMIT,
                    "--tree",
                    TREE,
                    "--rustc",
                    "rustc 1.95.0",
                    "--check",
                    "ci=failure",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("did not succeed", stderr.getvalue())
        self.assertFalse(self.output.exists())

    def test_the_cli_creates_and_verifies_a_manifest(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = artifacts.main(
                [
                    "create",
                    "--output",
                    str(self.output),
                    "--binary",
                    str(self.binaries[0]),
                    "--version",
                    "4.14.0",
                    "--commit",
                    COMMIT,
                    "--tree",
                    TREE,
                    "--rustc",
                    "rustc 1.95.0",
                    "--check",
                    "ci=success",
                ]
            )
        self.assertEqual(code, 0, stdout.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            code = artifacts.main(
                [
                    "verify",
                    "--manifest",
                    str(self.output / "manifest.json"),
                    "--directory",
                    str(self.output),
                    "--sums",
                    str(self.output / "SHA256SUMS"),
                    "--expect",
                    f"commit={COMMIT}",
                ]
            )
        self.assertEqual(code, 0)

    def test_output_directory_must_be_empty(self):
        self.output.mkdir()
        (self.output / "stale").write_text("old bytes", encoding="utf-8")
        with self.assertRaisesRegex(artifacts.ReleaseArtifactError, "must be empty"):
            self.create()


if __name__ == "__main__":
    unittest.main(verbosity=2)
