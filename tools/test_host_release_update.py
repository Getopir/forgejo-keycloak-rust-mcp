#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for host-supervised release activation and receipts."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import host_release_update as updater
import release_artifact as artifacts

COMMIT = "a" * 40
TREE = "b" * 40
OLD_COMMIT = "c" * 40


class HealthHandler(BaseHTTPRequestHandler):
    state: dict = {}
    state_file: Path | None = None
    digest_file: Path | None = None
    identity: dict[str, dict] = {}

    def current_health(self) -> dict:
        if HealthHandler.state_file is None:
            return HealthHandler.state
        values: dict[str, str] = {}
        for line in HealthHandler.state_file.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            values[key] = value
        digest = ""
        if HealthHandler.digest_file and HealthHandler.digest_file.is_file():
            digest = HealthHandler.digest_file.read_text(encoding="utf-8").strip()
        identity = HealthHandler.identity.get(digest, {})
        return {
            "service": "forgejo-mcpd",
            "status": "ok" if values.get("ActiveState") == "active" else "draining",
            "version": identity.get("version", "unknown"),
            "build_commit": identity.get("commit", "0" * 40),
            "build_tree": identity.get("tree", "0" * 40),
            "operation_receipts": "configured",
            "shutdown_drain_timeout_seconds": 75,
        }

    def do_GET(self):  # noqa: N802 - http.server API
        if self.path != "/health":
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(self.current_health()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence test server logs
        return


class FsyncRecorder:
    """Record actual fsync targets by resolving /proc/self/fd and optionally fail."""

    def __init__(self, original, fail=None):
        self.original = original
        self.fail = fail
        self.events: list[tuple[str, str]] = []

    def __call__(self, descriptor):
        try:
            path = os.readlink(f"/proc/self/fd/{descriptor}")
        except OSError:
            path = ""
        self.events.append(("fsync", path))
        if self.fail is not None and self.fail(path):
            raise OSError(5, "injected fsync failure")
        return self.original(descriptor)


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
            "digest_file=\"$FAKE_SYSTEMCTL_DIGEST\"\n"
            "pid_file=\"$FAKE_SYSTEMCTL_PID\"\n"
            "log_file=\"$FAKE_SYSTEMCTL_LOG\"\n"
            "case \"$1\" in\n"
            "  show) cat \"$state_file\" ;;\n"
            "  stop) printf 'ActiveState=inactive\\nMainPID=0\\n' > \"$state_file\"\n"
            "        : > \"$digest_file\"\n"
            "        echo stop >> \"$log_file\" ;;\n"
            "  start) pid=$(( $(cat \"$pid_file\" 2>/dev/null || echo 4200) + 1 ))\n"
            "         echo \"$pid\" > \"$pid_file\"\n"
            "         printf 'ActiveState=active\\nMainPID=%s\\n' \"$pid\" > \"$state_file\"\n"
            "         sha256sum \"$FAKE_TARGET_BINARY\" | cut -d' ' -f1 > \"$digest_file\"\n"
            "         echo start >> \"$log_file\" ;;\n"
            "  *) exit 9 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        self.systemctl.chmod(0o755)
        self.state_file = self.root / "service-state"
        self.state_file.write_text("ActiveState=active\nMainPID=4200\n", encoding="utf-8")
        self.digest_file = self.root / "active-digest"
        self.pid_file = self.root / "active-pid"
        self.call_log = self.root / "systemctl.log"
        self.pid_file.write_text("4200", encoding="utf-8")
        self.digest_file.write_text(
            updater.sha256_file(self.target_binary), encoding="utf-8"
        )
        os.environ["FAKE_SYSTEMCTL_STATE"] = str(self.state_file)
        os.environ["FAKE_SYSTEMCTL_DIGEST"] = str(self.digest_file)
        os.environ["FAKE_SYSTEMCTL_PID"] = str(self.pid_file)
        os.environ["FAKE_SYSTEMCTL_LOG"] = str(self.call_log)
        os.environ["FAKE_TARGET_BINARY"] = str(self.target_binary)
        HealthHandler.state_file = None
        HealthHandler.digest_file = None
        HealthHandler.identity = {}
        updater._PUBLISHED_DIRECTORIES.clear()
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
        for name in (
            "FAKE_SYSTEMCTL_STATE",
            "FAKE_SYSTEMCTL_DIGEST",
            "FAKE_SYSTEMCTL_PID",
            "FAKE_SYSTEMCTL_LOG",
            "FAKE_TARGET_BINARY",
        ):
            os.environ.pop(name, None)
        HealthHandler.state_file = None
        HealthHandler.digest_file = None
        HealthHandler.identity = {}
        updater._PUBLISHED_DIRECTORIES.clear()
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

    def activate(self, *extra, start_timeout="60"):
        identifier = updater.release_id("4.14.0", COMMIT)
        return self.run_main(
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
                start_timeout,
                *extra,
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )

    def dynamic_health(self, new_commit: str) -> None:
        new_digest = updater.sha256_file(self.dist / "forgejo-keycloak-rust-mcpd")
        old_digest = updater.sha256_file(self.target_binary)
        HealthHandler.state_file = self.state_file
        HealthHandler.digest_file = self.digest_file
        HealthHandler.identity = {
            new_digest: {
                "commit": new_commit,
                "tree": "f" * 40,
                "version": "4.14.0",
            },
            old_digest: {
                "commit": OLD_COMMIT,
                "tree": "d" * 40,
                "version": "4.13.0",
            },
        }

    def test_stage_rejects_wrong_host_platform_before_side_effects(self):
        wrong = self.root / "dist-wrong-platform"
        manifest = artifacts.build_manifest(
            version="4.14.0",
            commit=COMMIT,
            tree=TREE,
            profile="release",
            target="aarch64-apple-darwin",
            platform="darwin",
            arch="aarch64",
            rustc="rustc 1.95.0",
            cargo_lock=self.cargo_lock,
            checks=[{"name": "ci", "status": "success"}],
            binaries=[self.binary],
        )
        artifacts.write_manifest(wrong, manifest, [self.binary])
        self.assertFalse(self.release_root.exists())
        code, _, stderr = self.run_main(
            [
                "stage",
                "--artifact-dir",
                str(wrong),
                "--release-root",
                str(self.release_root),
                "--expect-commit",
                COMMIT,
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("platform mismatch", stderr)
        self.assertFalse(
            self.release_root.exists(),
            "wrong-platform staging must not create host release state",
        )

    def test_stage_rejects_wrong_host_architecture_before_side_effects(self):
        wrong = self.root / "dist-wrong-arch"
        manifest = artifacts.build_manifest(
            version="4.14.0",
            commit=COMMIT,
            tree=TREE,
            profile="release",
            target="aarch64-unknown-linux-gnu",
            platform="linux",
            arch="aarch64",
            rustc="rustc 1.95.0",
            cargo_lock=self.cargo_lock,
            checks=[{"name": "ci", "status": "success"}],
            binaries=[self.binary],
        )
        artifacts.write_manifest(wrong, manifest, [self.binary])
        code, _, stderr = self.run_main(
            [
                "stage",
                "--artifact-dir",
                str(wrong),
                "--release-root",
                str(self.release_root),
                "--expect-commit",
                COMMIT,
                "--actor",
                "test-coordinator",
                "--apply",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("arch mismatch", stderr)
        self.assertFalse(self.release_root.exists())

    def test_a_post_stop_state_failure_triggers_verified_rollback(self):
        self.stage()
        self.dynamic_health(COMMIT)
        original_wait = updater.wait_for_state
        calls = {"count": 0}

        def fail_first_wait(*arguments, **keywords):
            calls["count"] += 1
            if calls["count"] == 1:
                raise OSError("service manager state unavailable")
            return original_wait(*arguments, **keywords)

        with mock.patch("host_release_update.wait_for_state", side_effect=fail_first_wait):
            code, stdout, _ = self.activate()
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["error_class"], "OSError")
        self.assertEqual(receipt["status"], "rolled_back")
        self.assertEqual(receipt["recovery_stage"], "verified-previous")
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")

    def test_stage_dry_run_does_not_rewrite_an_existing_staging_receipt(self):
        self.stage()
        identifier = updater.release_id("4.14.0", COMMIT)
        receipt_path = self.release_root / "releases" / identifier / "staging-receipt.json"
        before = receipt_path.read_bytes()
        before_stat = receipt_path.stat()
        code, _, stderr = self.run_main(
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
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(receipt_path.read_bytes(), before)
        after_stat = receipt_path.stat()
        self.assertEqual(after_stat.st_ino, before_stat.st_ino)
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)

    def test_rollback_stops_the_failed_daemon_and_verifies_the_previous_process(self):
        self.stage()
        self.dynamic_health("e" * 40)
        code, stdout, stderr = self.activate(start_timeout="0.3")
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "rolled_back")
        self.assertEqual(receipt["recovery_stage"], "verified-previous")
        self.assertEqual(receipt["rolled_back_health"]["build_commit"], OLD_COMMIT)
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")
        calls = self.call_log.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(calls.count("stop"), 2, calls)
        self.assertGreaterEqual(calls.count("start"), 2, calls)
        self.assertIn("expected", stderr)

    def test_a_post_stop_copy_failure_still_records_intent_and_recovers(self):
        self.stage()
        self.dynamic_health(COMMIT)
        identifier = updater.release_id("4.14.0", COMMIT)
        release_dir = self.release_root / "releases" / identifier
        original_copyfile = updater.shutil.copyfile

        def fail_staged_install(source, destination, **kwargs):
            source_path = Path(source)
            if source_path.parent == release_dir:
                raise OSError(28, "No space left on device")
            return original_copyfile(source, destination, **kwargs)

        with mock.patch(
            "host_release_update.shutil.copyfile", side_effect=fail_staged_install
        ):
            code, stdout, stderr = self.activate()
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["error_class"], "OSError")
        self.assertEqual(receipt["status"], "rolled_back")
        self.assertEqual(receipt["phase"], "rolled_back")
        self.assertTrue(receipt["operation_id"])
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")
        receipt_path = next(
            (self.release_root / "receipts").glob("*-activation-*.json")
        )
        persisted = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["operation_id"], receipt["operation_id"])
        self.assertEqual(persisted["status"], "rolled_back")

    def test_a_stop_timeout_records_unknown_without_rollback(self):
        self.stage()
        self.dynamic_health(COMMIT)
        original_systemctl = updater.systemctl

        def timeout_on_stop(executable, *arguments):
            if arguments and arguments[0] == "stop":
                raise subprocess.TimeoutExpired("systemctl", 120)
            return original_systemctl(executable, *arguments)

        with mock.patch("host_release_update.systemctl", side_effect=timeout_on_stop):
            code, stdout, _ = self.activate()
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "unknown")
        self.assertEqual(receipt["phase"], "stopping")
        self.assertEqual(receipt["recovery_stage"], "stop-requested-state-unproven")
        self.assertEqual(receipt["stop"]["observed_state"], "active")
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")
        self.assertNotIn("rolled_back", receipt["status"])

    def test_nonzero_stop_after_quiescence_recovers_the_verified_previous_release(self):
        self.stage()
        self.dynamic_health(COMMIT)
        original_systemctl = updater.systemctl
        stops = {"count": 0}

        def stop_nonzero_after_effects(executable, *arguments):
            result = original_systemctl(executable, *arguments)
            if arguments and arguments[0] == "stop":
                stops["count"] += 1
                if stops["count"] == 1:
                    return subprocess.CompletedProcess(
                        result.args, 1, result.stdout, "stop job failed"
                    )
            return result

        with mock.patch(
            "host_release_update.systemctl", side_effect=stop_nonzero_after_effects
        ):
            code, stdout, _ = self.activate()
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "rolled_back")
        self.assertEqual(receipt["recovery_stage"], "verified-previous")
        self.assertTrue(receipt["stop"]["quiesced"])
        self.assertEqual(receipt["stop"]["observed_state"], "inactive")
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")
        self.assertGreaterEqual(stops["count"], 2)

    def test_nonzero_stop_without_quiescence_records_unknown_without_retry(self):
        self.stage()
        self.dynamic_health(COMMIT)
        original_systemctl = updater.systemctl
        stops = {"count": 0}

        def stop_fails_without_effect(executable, *arguments):
            if arguments and arguments[0] == "stop":
                stops["count"] += 1
                return subprocess.CompletedProcess(
                    [executable, *arguments], 1, "", "stop job failed"
                )
            return original_systemctl(executable, *arguments)

        with mock.patch(
            "host_release_update.systemctl", side_effect=stop_fails_without_effect
        ):
            code, stdout, _ = self.activate()
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "unknown")
        self.assertEqual(receipt["phase"], "stopping")
        self.assertEqual(receipt["recovery_stage"], "stop-requested-state-unproven")
        self.assertFalse(receipt["stop"]["quiesced"])
        self.assertEqual(receipt["stop"]["observed_state"], "active")
        self.assertEqual(stops["count"], 1, "uncertain stop must not be retried")
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")

    def test_active_pointer_failure_preserves_healthy_daemon_and_returns_nonzero(self):
        self.stage()
        self.dynamic_health(COMMIT)
        identifier = updater.release_id("4.14.0", COMMIT)
        new_bytes = (self.dist / "forgejo-keycloak-rust-mcpd").read_bytes()
        original_write = updater.atomic_write_json

        def fail_active_pointer(path, payload):
            target = Path(path)
            if target.name == "active.json" and target.parent == self.release_root:
                raise OSError(28, "active pointer write failed")
            return original_write(path, payload)

        with mock.patch(
            "host_release_update.atomic_write_json", side_effect=fail_active_pointer
        ):
            code, stdout, stderr = self.activate()
        self.assertEqual(code, 1)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["status"], "active")
        self.assertEqual(receipt["active_pointer_published"], False)
        self.assertEqual(receipt["incomplete_publication"], "active-pointer")
        self.assertIn("active pointer write failed", receipt["active_pointer_publish_error"])
        self.assertEqual(self.target_binary.read_bytes(), new_bytes)
        self.assertFalse((self.release_root / "active.json").exists())
        self.assertIn("active_pointer_publish_error", stderr)
        action_path = next(
            (self.release_root / "receipts").glob("*-pointer-reconciliation-*.json")
        )
        action = json.loads(action_path.read_text(encoding="utf-8"))
        self.assertEqual(action["kind"], "active-pointer-reconciliation")
        self.assertEqual(action["status"], "pending")
        self.assertEqual(action["release_id"], identifier)
        self.assertEqual(receipt["pointer_reconciliation_receipt"], str(action_path))

    def run_with_fsync_recorder(self, fail=None):
        original = os.fsync
        recorder = FsyncRecorder(original, fail)
        original_systemctl = updater.systemctl

        def recording_systemctl(executable, *arguments):
            if arguments and arguments[0] == "stop":
                recorder.events.append(("stop", ""))
            return original_systemctl(executable, *arguments)

        return recorder, original_systemctl, recording_systemctl

    def assert_backup_fsync_failure_prevents_stop(self, predicate):
        self.stage()
        self.dynamic_health(COMMIT)
        recorder, _, recording_systemctl = self.run_with_fsync_recorder(predicate)
        with mock.patch("host_release_update.os.fsync", side_effect=recorder), mock.patch(
            "host_release_update.systemctl", side_effect=recording_systemctl
        ):
            code, stdout, stderr = self.activate()
        self.assertEqual(code, 1)
        calls = (
            self.call_log.read_text(encoding="utf-8").splitlines()
            if self.call_log.exists()
            else []
        )
        self.assertNotIn("stop", calls)
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")
        self.assertIn("fsync", stderr.lower())
        self.assertTrue(recorder.events)

    def test_previous_backup_file_and_directories_are_fsynced_before_first_stop(self):
        self.stage()
        self.dynamic_health(COMMIT)
        recorder, _, recording_systemctl = self.run_with_fsync_recorder()
        with mock.patch("host_release_update.os.fsync", side_effect=recorder), mock.patch(
            "host_release_update.systemctl", side_effect=recording_systemctl
        ):
            code, _, stderr = self.activate()
        self.assertEqual(code, 0, stderr)
        stop_index = next(
            index for index, event in enumerate(recorder.events) if event == ("stop", "")
        )
        before_stop = {path for kind, path in recorder.events[:stop_index] if kind == "fsync"}
        backup_file = next(
            (self.release_root / "previous").glob("*/forgejo-keycloak-rust-mcpd")
        )
        backup_dir = backup_file.parent
        for required in (
            str(backup_file),
            str(backup_dir),
            str(backup_dir.parent),
            str(self.release_root),
        ):
            self.assertIn(required, before_stop)

    def test_backup_file_fsync_failure_prevents_stop(self):
        self.assert_backup_fsync_failure_prevents_stop(
            lambda path: path.endswith("/forgejo-keycloak-rust-mcpd")
            and "/previous/" in path
        )

    def test_backup_directory_fsync_failure_prevents_stop(self):
        self.assert_backup_fsync_failure_prevents_stop(
            lambda path: Path(path).parent.name == "previous"
        )

    def test_backup_ancestor_fsync_failure_prevents_stop(self):
        self.assert_backup_fsync_failure_prevents_stop(
            lambda path: Path(path) == self.release_root
        )

    def test_durable_mkdir_fail_then_retry_publishes_the_previously_failed_parent(self):
        updater._PUBLISHED_DIRECTORIES.clear()
        parent = self.root / "retry-tree"
        target = parent / "new"
        original = os.fsync
        failing = FsyncRecorder(
            original, lambda path: Path(path) == parent and target.exists()
        )
        with mock.patch("host_release_update.os.fsync", side_effect=failing):
            with self.assertRaises(OSError):
                updater.durable_mkdir(target)
        self.assertTrue(target.is_dir(), "the failed call created the directory")

        succeeded = FsyncRecorder(original)
        with mock.patch("host_release_update.os.fsync", side_effect=succeeded):
            updater.durable_mkdir(target / "nested")

        paths = [path for kind, path in succeeded.events if kind == "fsync"]
        self.assertIn(str(parent), paths, "retry must fsync the previously failed containing parent")
        self.assertIn(str(target), paths)
        self.assertIn(str(target / "nested"), paths)
        self.assertLess(paths.index(str(parent)), paths.index(str(target / "nested")))

    def test_durable_mkdir_qualifies_preexisting_intermediate_entries(self):
        updater._PUBLISHED_DIRECTORIES.clear()
        intermediate = self.root / "preexisting" / "child"
        intermediate.mkdir(parents=True)
        original = os.fsync
        recorder = FsyncRecorder(original)
        with mock.patch("host_release_update.os.fsync", side_effect=recorder):
            updater.durable_mkdir(intermediate)
        paths = [path for kind, path in recorder.events if kind == "fsync"]
        self.assertIn(str(self.root / "preexisting"), paths)
        self.assertIn(str(intermediate), paths)

    def test_fresh_nested_release_root_directories_are_fsynced(self):
        self.release_root = self.root / "fresh" / "nested" / "release-root"
        original = os.fsync
        recorder = FsyncRecorder(original)
        with mock.patch("host_release_update.os.fsync", side_effect=recorder):
            code, _, stderr = self.run_main(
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
        recorded = {path for kind, path in recorder.events if kind == "fsync"}
        for required in (
            self.root,
            self.root / "fresh",
            self.root / "fresh" / "nested",
            self.release_root,
            self.release_root / "releases",
        ):
            self.assertIn(str(required), recorded)
        self.assertTrue(
            (self.release_root / "releases" / updater.release_id("4.14.0", COMMIT) / "staging-receipt.json").is_file()
        )

    def assert_fallback_failure_prevents_stop(self, fallback_predicate):
        self.stage()
        self.dynamic_health(COMMIT)
        original_write = updater.atomic_write_json

        def fail_receipt_write(path, payload):
            if "receipts" in Path(path).parts:
                raise OSError(28, "receipt store read-only")
            return original_write(path, payload)

        recorder, _, recording_systemctl = self.run_with_fsync_recorder(fallback_predicate)
        with mock.patch(
            "host_release_update.atomic_write_json", side_effect=fail_receipt_write
        ), mock.patch("host_release_update.os.fsync", side_effect=recorder), mock.patch(
            "host_release_update.systemctl", side_effect=recording_systemctl
        ):
            code, _, stderr = self.activate()
        self.assertEqual(code, 1)
        self.assertIn("fallback_write_failed", stderr)
        calls = (
            self.call_log.read_text(encoding="utf-8").splitlines()
            if self.call_log.exists()
            else []
        )
        self.assertNotIn("stop", calls)
        self.assertEqual(self.target_binary.read_bytes(), b"old-production-binary")

    def test_fallback_file_fsync_failure_is_reported_without_durability_claim(self):
        self.assert_fallback_failure_prevents_stop(
            lambda path: path.endswith("/activation-fallback.jsonl")
        )

    def test_fallback_directory_fsync_failure_is_reported_without_durability_claim(self):
        self.assert_fallback_failure_prevents_stop(
            lambda path: Path(path) == self.release_root / "receipts"
        )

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
