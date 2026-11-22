#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for host-supervised release activation and receipts."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import host_release_update as updater
import release_artifact as artifacts

COMMIT = "a" * 40
TREE = "b" * 40
OLD_COMMIT = "c" * 40


class HealthHandler(BaseHTTPRequestHandler):
    state: dict = {}

    def do_GET(self):  # noqa: N802 - http.server API
        if self.path != "/health":
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(HealthHandler.state).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence test server logs
        return


class HostReleaseUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.binary = self.root / "forgejo-keycloak-rust-mcpd"
        self.binary.write_bytes(b"new-production-binary")
        self.binary.chmod(0o755)
        self.cargo_lock = self.root / "Cargo.lock"
        self.cargo_lock.write_text("# locked\n", encoding="utf-8")
        self.dist = self.root / "dist"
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
            binaries=[self.binary],
        )
        artifacts.write_manifest(self.dist, manifest, [self.binary])
        self.release_root = self.root / "release-root"
        self.target_binary = self.root / "bin" / "forgejo-keycloak-rust-mcpd"
        self.target_binary.parent.mkdir(parents=True)
        self.target_binary.write_bytes(b"old-production-binary")
        self.target_binary.chmod(0o755)
        self.systemctl = self.root / "systemctl"
        self.systemctl.write_text(
            "#!/bin/sh\n"
            "state_file=\"$FAKE_SYSTEMCTL_STATE\"\n"
            "case \"$1\" in\n"
            "  show) cat \"$state_file\" ;;\n"
            "  stop) printf 'ActiveState=inactive\\nMainPID=0\\n' > \"$state_file\" ;;\n"
            "  start) printf 'ActiveState=active\\nMainPID=4242\\n' > \"$state_file\" ;;\n"
            "  *) exit 9 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        self.systemctl.chmod(0o755)
        self.state_file = self.root / "service-state"
        self.state_file.write_text("ActiveState=active\nMainPID=4242\n", encoding="utf-8")
        os.environ["FAKE_SYSTEMCTL_STATE"] = str(self.state_file)
        HealthHandler.state = {
            "service": "forgejo-mcpd",
            "status": "ok",
            "version": "4.13.0",
            "build_commit": OLD_COMMIT,
            "build_tree": "d" * 40,
            "operation_receipts": "configured",
            "shutdown_drain_timeout_seconds": 75,
        }
        self.health = ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
        self.health_url = f"http://127.0.0.1:{self.health.server_port}/health"
        self.thread = threading.Thread(target=self.health.serve_forever, daemon=True)
        self.thread.start()
        self.receipt_dir = self.root / "operation-receipts"
        self.receipt_dir.mkdir()
        (self.receipt_dir / "store.lock").write_text("", encoding="utf-8")

    def tearDown(self) -> None:
        self.health.shutdown()
        self.health.server_close()
        os.environ.pop("FAKE_SYSTEMCTL_STATE", None)
        self.temporary.cleanup()

    def run_main(self, arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = updater.main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def stage(self):
        code, stdout, stderr = self.run_main(
            [
                "stage",
                "--artifact-dir",
                str(self.dist),
                "--release-root",
                str(self.release_root),
                "--expect-commit",
                COMMIT,
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )
        self.assertEqual(code, 0, stderr)
        return json.loads(stdout)

    def test_stage_binds_the_exact_commit_and_is_idempotent(self):
        receipt = self.stage()
        self.assertEqual(receipt["kind"], "staged")
        self.assertEqual(receipt["version"], "4.14.0")
        self.assertEqual(receipt["manifest"]["source"]["commit"], COMMIT)
        identifier = receipt["release_id"]
        staged = self.release_root / "releases" / identifier
        self.assertTrue((staged / "manifest.json").is_file())
        self.assertTrue((staged / "staging-receipt.json").is_file())
        second = self.stage()
        self.assertEqual(second["release_id"], identifier)

        code, _, stderr = self.run_main(
            [
                "stage",
                "--artifact-dir",
                str(self.dist),
                "--release-root",
                str(self.release_root),
                "--expect-commit",
                OLD_COMMIT,
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("commit mismatch", stderr)

    def test_ambiguous_operation_receipts_require_explicit_acknowledgement(self):
        self.stage()
        identifier = updater.release_id("4.14.0", COMMIT)
        (self.receipt_dir / "dispatched.json").write_text(
            json.dumps({"operation_id": "op-1", "status": "dispatched"}), encoding="utf-8"
        )
        (self.receipt_dir / "succeeded.json").write_text(
            json.dumps({"operation_id": "op-2", "status": "succeeded"}), encoding="utf-8"
        )
        base = [
            "activate",
            "--release-root",
            str(self.release_root),
            "--release-id",
            identifier,
            "--binary-target",
            str(self.target_binary),
            "--service",
            "forgejo-keycloak-rust-mcpd.service",
            "--systemctl",
            str(self.systemctl),
            "--health-url",
            self.health_url,
            "--operation-receipt-dir",
            str(self.receipt_dir),
            "--preserve",
            str(self.root / "preserve-me"),
            "--actor",
            "test-coordinator",
        ]
        code, _, stderr = self.run_main(base)
        self.assertEqual(code, 1)
        self.assertIn("ambiguous operation receipts", stderr)

        code, stdout, stderr = self.run_main(base + ["--acknowledge-ambiguous-receipts"])
        self.assertEqual(code, 0, stderr)
        plan = json.loads(stdout)
        self.assertEqual(plan["status"], "planned")
        self.assertEqual(plan["operation_receipts"]["ambiguous"], 1)
        self.assertFalse((self.release_root / "active.json").exists())

    def test_apply_replaces_the_binary_and_records_a_durable_activation_receipt(self):
        self.stage()
        identifier = updater.release_id("4.14.0", COMMIT)
        HealthHandler.state = {
            "service": "forgejo-mcpd",
            "status": "ok",
            "version": "4.14.0",
            "build_commit": COMMIT,
            "build_tree": TREE,
            "operation_receipts": "configured",
            "shutdown_drain_timeout_seconds": 75,
        }
        preserved = self.root / "forgejo-mcpd.env"
        preserved.write_text("FORGEJO_MCPD_OPERATION_RECEIPT_DIR=/var/lib/receipts\n")
        before = preserved.stat().st_mtime_ns
        code, stdout, stderr = self.run_main(
            [
                "activate",
                "--release-root",
                str(self.release_root),
                "--release-id",
                identifier,
                "--binary-target",
                str(self.target_binary),
                "--service",
                "forgejo-keycloak-rust-mcpd.service",
                "--systemctl",
                str(self.systemctl),
                "--health-url",
                self.health_url,
                "--operation-receipt-dir",
                str(self.receipt_dir),
                "--preserve",
                str(preserved),
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )
        self.assertEqual(code, 0, stderr)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "active")
        self.assertEqual(receipt["health"]["build_commit"], COMMIT)
        self.assertEqual(
            self.target_binary.read_bytes(), (self.dist / "forgejo-keycloak-rust-mcpd").read_bytes()
        )
        self.assertEqual(self.target_binary.stat().st_mode & 0o777, 0o755)
        active = json.loads((self.release_root / "active.json").read_text())
        self.assertEqual(active["release_id"], identifier)
        self.assertEqual(active["source_commit"], COMMIT)
        self.assertEqual(preserved.stat().st_mtime_ns, before)
        self.assertEqual(receipt["plan"]["preserved"][str(preserved)]["exists"], True)
        receipts = list((self.release_root / "receipts").glob("*-activation-*.json"))
        self.assertEqual(len(receipts), 1)

    def test_a_failed_start_rolls_back_the_previous_binary(self):
        self.stage()
        identifier = updater.release_id("4.14.0", COMMIT)
        old_bytes = self.target_binary.read_bytes()
        code, stdout, stderr = self.run_main(
            [
                "activate",
                "--release-root",
                str(self.release_root),
                "--release-id",
                identifier,
                "--binary-target",
                str(self.target_binary),
                "--service",
                "forgejo-keycloak-rust-mcpd.service",
                "--systemctl",
                str(self.systemctl),
                "--health-url",
                self.health_url,
                "--start-timeout",
                "0.3",
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "rolled_back")
        self.assertEqual(self.target_binary.read_bytes(), old_bytes)
        self.assertIn("expected", stderr)

    def test_reconcile_reports_drift_without_touching_the_service(self):
        self.stage()
        identifier = updater.release_id("4.14.0", COMMIT)
        HealthHandler.state = {
            "service": "forgejo-mcpd",
            "status": "ok",
            "version": "4.14.0",
            "build_commit": OLD_COMMIT,
            "build_tree": "d" * 40,
            "operation_receipts": "configured",
            "shutdown_drain_timeout_seconds": 75,
        }
        code, stdout, stderr = self.run_main(
            [
                "reconcile",
                "--release-root",
                str(self.release_root),
                "--release-id",
                identifier,
                "--binary-target",
                str(self.target_binary),
                "--health-url",
                self.health_url,
                "--operation-receipt-dir",
                str(self.receipt_dir),
                "--actor",
                "test-coordinator",
            ]
        )
        self.assertEqual(code, 2, stderr)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["kind"], "reconciliation")
        self.assertIn("binary_digest", receipt["drift"])
        self.assertIn("health_commit", receipt["drift"])
        self.assertEqual(receipt["status"], "attention")


if __name__ == "__main__":
    unittest.main(verbosity=2)
