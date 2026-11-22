#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Host-supervised staging, activation and reconciliation of gateway releases.

This tool is run by the separate host coordinator, never by the service and
never by the gateway writer. It stages a manifest-verified release under a
versioned directory, records a durable staging receipt, stops the service,
atomically replaces the binary, starts the service, waits for a health receipt
that binds the running build, and records the activation or rollback outcome.

It deliberately does not edit configuration, environment files, the principal
map, Forgejo PAT references, approval/PR queue stores or operation receipts.
Those paths are recorded by existence and digest only.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import release_artifact  # noqa: E402

SCHEMA = "forgejo-keycloak-rust-mcp-host-update/1"
RECEIPT_SCHEMA = "forgejo-keycloak-rust-mcp-host-update-receipt/1"
RELEASE_ID = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{12}$")
DEFAULT_BINARY = "forgejo-keycloak-rust-mcpd"


class UpdateError(Exception):
    """The host update could not proceed safely."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise UpdateError(f"cannot read {path}: {error}") from error
    if not isinstance(value, dict):
        raise UpdateError(f"{path} must contain a JSON object")
    return value


def release_id(version: str, commit: str) -> str:
    return f"{version}-{commit[:12]}"


def release_directory(root: Path, identifier: str) -> Path:
    if not RELEASE_ID.fullmatch(identifier):
        raise UpdateError(f"invalid release id: {identifier!r}")
    return root / "releases" / identifier


def verify_staged_release(path: Path, expected_commit: str | None) -> dict[str, Any]:
    manifest_path = path / "manifest.json"
    expectations = {"commit": expected_commit} if expected_commit else None
    manifest = release_artifact.verify_manifest(
        manifest_path,
        path,
        expectations=expectations,
        sums_path=path / "SHA256SUMS",
    )
    return manifest


def preserved_path_receipt(paths: list[str]) -> dict[str, Any]:
    """Record preserved configuration/state without reading secret contents."""
    recorded: dict[str, Any] = {}
    for raw in paths:
        path = Path(raw)
        entry: dict[str, Any] = {"path": str(path), "exists": path.exists()}
        if path.is_file() and not path.is_symlink():
            entry["sha256"] = sha256_file(path)
        elif path.is_dir():
            entry["kind"] = "directory"
        elif path.is_symlink():
            entry["kind"] = "symlink"
        recorded[str(path)] = entry
    return recorded


def scan_operation_receipts(directory: str | None) -> dict[str, Any]:
    """Report ambiguous operation receipts without modifying or releasing one."""
    if not directory:
        return {"configured": False, "ambiguous": 0, "receipts": []}
    root = Path(directory)
    result: dict[str, Any] = {
        "configured": True,
        "directory": str(root),
        "exists": root.is_dir(),
        "ambiguous": 0,
        "receipts": [],
    }
    if not root.is_dir():
        return result
    ambiguous = []
    for entry in sorted(root.glob("*.json")):
        try:
            record = read_json(entry)
        except UpdateError:
            ambiguous.append({"file": entry.name, "status": "unreadable"})
            continue
        status = record.get("status")
        if status in {"recorded", "dispatched", "unknown"}:
            ambiguous.append(
                {
                    "file": entry.name,
                    "operation_id": record.get("operation_id"),
                    "status": status,
                }
            )
    result["ambiguous"] = len(ambiguous)
    result["receipts"] = ambiguous
    return result


def fetch_health(url: str, timeout: float = 2.0) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            payload = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    return payload if isinstance(payload, dict) else None


def systemctl(executable: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [executable, *arguments],
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )


def service_state(executable: str, service: str) -> tuple[str, str | None]:
    result = systemctl(executable, "show", "-p", "ActiveState", "-p", "MainPID", service)
    if result.returncode != 0:
        raise UpdateError(f"systemctl show failed for {service}: {result.stderr.strip()}")
    state = "unknown"
    main_pid = None
    for line in result.stdout.splitlines():
        key, _, value = line.partition("=")
        if key == "ActiveState":
            state = value
        elif key == "MainPID" and value not in {"", "0"}:
            main_pid = value
    return state, main_pid


def wait_for_state(
    executable: str,
    service: str,
    wanted: set[str],
    timeout_seconds: float,
) -> str:
    deadline = time.monotonic() + timeout_seconds
    while True:
        state, _ = service_state(executable, service)
        if state in wanted:
            return state
        if time.monotonic() >= deadline:
            raise UpdateError(
                f"service {service} did not reach {sorted(wanted)} within {timeout_seconds}s; observed {state}"
            )
        time.sleep(0.2)


def wait_for_health(url: str, commit: str | None, timeout_seconds: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        health = fetch_health(url)
        if health is not None:
            last = health
            if health.get("status") != "ok":
                time.sleep(0.2)
                continue
            if commit and health.get("build_commit") != commit:
                raise UpdateError(
                    f"running build reports commit {health.get('build_commit')!r}, expected {commit!r}; "
                    "a source build without the embedded build commit is not a release artifact"
                )
            return health
        time.sleep(0.2)
    raise UpdateError(f"health endpoint {url} did not report a ready build: {last!r}")


def staging_receipt(
    manifest: dict[str, Any],
    *,
    release_id_value: str,
    host_id: str,
    actor: str,
    source: str,
) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "kind": "staged",
        "release_id": release_id_value,
        "host_id": host_id,
        "actor": actor,
        "created_at": utc_now(),
        "source": source,
        "product": manifest["product"],
        "version": manifest["version"],
        "manifest": manifest,
        "artifacts": {
            artifact["name"]: {
                "sha256": artifact["sha256"],
                "size": artifact["size"],
            }
            for artifact in manifest["artifacts"]
        },
    }


def command_stage(args: argparse.Namespace) -> int:
    artifact_dir = Path(args.artifact_dir).resolve()
    expectations = {"commit": args.expect_commit}
    if args.expect_tree:
        expectations["tree"] = args.expect_tree
    manifest = release_artifact.verify_manifest(
        artifact_dir / "manifest.json",
        artifact_dir,
        expectations=expectations,
        sums_path=artifact_dir / "SHA256SUMS",
    )
    identifier = release_id(manifest["version"], manifest["source"]["commit"])
    root = Path(args.release_root).resolve()
    target = release_directory(root, identifier)
    host_id = args.host_id or socket.gethostname()
    receipt = staging_receipt(
        manifest,
        release_id_value=identifier,
        host_id=host_id,
        actor=args.actor,
        source=str(artifact_dir),
    )

    if target.exists():
        installed = verify_staged_release(target, manifest["source"]["commit"])
        if installed["artifacts"] != manifest["artifacts"]:
            raise UpdateError(f"existing staged release differs from the manifest: {target}")
        atomic_write_json(target / "staging-receipt.json", receipt)
        print(json.dumps(receipt, sort_keys=True))
        return 0

    if not args.apply:
        receipt["dry_run"] = True
        print(json.dumps(receipt, sort_keys=True))
        return 0

    root.mkdir(parents=True, exist_ok=True)
    (root / "releases").mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
    try:
        for artifact in manifest["artifacts"]:
            shutil.copyfile(artifact_dir / artifact["name"], temporary / artifact["name"])
            (temporary / artifact["name"]).chmod(
                0o755 if artifact["mode"] == "0755" else 0o644
            )
        shutil.copyfile(artifact_dir / "manifest.json", temporary / "manifest.json")
        shutil.copyfile(artifact_dir / "SHA256SUMS", temporary / "SHA256SUMS")
        atomic_write_json(temporary / "staging-receipt.json", receipt)
        verify_staged_release(temporary, manifest["source"]["commit"])
        for entry in temporary.iterdir():
            with entry.open("rb") as handle:
                os.fsync(handle.fileno())
        os.replace(temporary, target)
        directory = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)

    print(json.dumps(receipt, sort_keys=True))
    return 0


def ensure_lock(root: Path) -> Any:
    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / ".update.lock"
    handle = lock_path.open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        handle.close()
        raise UpdateError(f"another host update holds {lock_path}") from error
    return handle


def plan_activation(
    args: argparse.Namespace,
    manifest: dict[str, Any],
    identifier: str,
    target: Path,
) -> dict[str, Any]:
    binary = target / args.binary_name
    if not binary.is_file():
        raise UpdateError(f"staged release has no {args.binary_name}: {target}")
    digest = sha256_file(binary)
    expected = next(
        (
            artifact["sha256"]
            for artifact in manifest["artifacts"]
            if artifact["name"] == args.binary_name
        ),
        None,
    )
    if expected is None or expected != digest:
        raise UpdateError("staged binary digest does not match the manifest")
    current_state, main_pid = service_state(args.systemctl, args.service)
    current_digest = (
        sha256_file(Path(args.binary_target))
        if Path(args.binary_target).is_file()
        else None
    )
    health = fetch_health(args.health_url) if args.health_url else None
    receipts = scan_operation_receipts(args.operation_receipt_dir)
    return {
        "release_id": identifier,
        "source_commit": manifest["source"]["commit"],
        "source_tree": manifest["source"]["tree"],
        "staged_binary": str(binary),
        "staged_binary_sha256": digest,
        "binary_target": args.binary_target,
        "current_binary_sha256": current_digest,
        "service_state": current_state,
        "service_main_pid": main_pid,
        "health": health,
        "operation_receipts": receipts,
        "preserved": preserved_path_receipt(args.preserve),
        "already_active": bool(
            current_digest == digest
            and health
            and health.get("build_commit") == manifest["source"]["commit"]
        ),
    }


def command_activate(args: argparse.Namespace) -> int:
    root = Path(args.release_root).resolve()
    target = release_directory(root, args.release_id)
    manifest = verify_staged_release(target, None)
    plan = plan_activation(args, manifest, args.release_id, target)
    if plan["operation_receipts"]["ambiguous"] and not args.acknowledge_ambiguous_receipts:
        raise UpdateError(
            "ambiguous operation receipts exist; inspect them and pass "
            "--acknowledge-ambiguous-receipts only after an independent decision"
        )
    if plan["already_active"]:
        plan["status"] = "already_active"
        if args.apply:
            atomic_write_json(
                root / "receipts" / f"{args.release_id}-activation-{time.time_ns()}.json",
                {
                    "schema": RECEIPT_SCHEMA,
                    "kind": "activation",
                    "status": "already_active",
                    "created_at": utc_now(),
                    "host_id": args.host_id or socket.gethostname(),
                    "actor": args.actor,
                    "plan": plan,
                },
            )
        print(json.dumps(plan, sort_keys=True))
        return 0
    if not args.apply:
        plan["status"] = "planned"
        print(json.dumps(plan, sort_keys=True))
        return 0

    lock = ensure_lock(root)
    service_stopped = False
    previous_copy: Path | None = None
    try:
        receipt: dict[str, Any] = {
            "schema": RECEIPT_SCHEMA,
            "kind": "activation",
            "release_id": args.release_id,
            "host_id": args.host_id or socket.gethostname(),
            "actor": args.actor,
            "created_at": utc_now(),
            "plan": plan,
        }
        binary_target = Path(args.binary_target)
        if binary_target.is_file():
            previous_dir = root / "previous" / f"{time.time_ns()}-{sha256_file(binary_target)[:12]}"
            previous_dir.mkdir(parents=True, exist_ok=False)
            previous_copy = previous_dir / binary_target.name
            shutil.copy2(binary_target, previous_copy)
            receipt["previous_binary"] = {
                "path": str(previous_copy),
                "sha256": sha256_file(previous_copy),
            }

        stopped = systemctl(args.systemctl, "stop", args.service)
        if stopped.returncode != 0:
            receipt["status"] = "stop_failed"
            receipt["detail"] = stopped.stderr.strip()
            atomic_write_json(root / "receipts" / f"{args.release_id}-activation-{time.time_ns()}.json", receipt)
            raise UpdateError(f"systemctl stop failed: {stopped.stderr.strip()}")
        wait_for_state(args.systemctl, args.service, {"inactive", "failed"}, args.stop_timeout)
        service_stopped = True

        temporary = binary_target.with_name(f".{binary_target.name}.{uuid.uuid4().hex}.new")
        shutil.copyfile(target / args.binary_name, temporary)
        temporary.chmod(0o755)
        with temporary.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(temporary, binary_target)
        directory = os.open(binary_target.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        installed_digest = sha256_file(binary_target)
        if installed_digest != plan["staged_binary_sha256"]:
            raise UpdateError("installed binary digest does not match the staged manifest")

        started = systemctl(args.systemctl, "start", args.service)
        if started.returncode != 0:
            receipt["status"] = "start_failed"
            receipt["detail"] = started.stderr.strip()
            raise UpdateError(f"systemctl start failed: {started.stderr.strip()}")
        health = wait_for_health(
            args.health_url, plan["source_commit"], args.start_timeout
        )
        if health.get("operation_receipts") == "disabled" and not args.allow_disabled_receipts:
            raise UpdateError(
                "the running gateway reports operation receipts disabled; configure "
                "FORGEJO_MCPD_OPERATION_RECEIPT_DIR before serving receipt-bearing work"
            )
        receipt.update(
            {
                "status": "active",
                "active_binary_sha256": installed_digest,
                "health": health,
                "completed_at": utc_now(),
            }
        )
        atomic_write_json(
            root / "receipts" / f"{args.release_id}-activation-{time.time_ns()}.json",
            receipt,
        )
        atomic_write_json(
            root / "active.json",
            {
                "schema": SCHEMA,
                "release_id": args.release_id,
                "source_commit": plan["source_commit"],
                "source_tree": plan["source_tree"],
                "binary_sha256": installed_digest,
                "health": health,
                "activated_at": utc_now(),
            },
        )
        print(json.dumps(receipt, sort_keys=True))
        return 0
    except UpdateError as error:
        # A failed start is not silently left running; roll back if we have a
        # copied previous binary and the service is not healthy.
        receipt_path = root / "receipts" / f"{args.release_id}-activation-{time.time_ns()}.json"
        if service_stopped and previous_copy and previous_copy.is_file():
            try:
                temporary = Path(args.binary_target).with_name(
                    f".{Path(args.binary_target).name}.{uuid.uuid4().hex}.rollback"
                )
                shutil.copyfile(previous_copy, temporary)
                temporary.chmod(0o755)
                os.replace(temporary, args.binary_target)
                systemctl(args.systemctl, "start", args.service)
                receipt["status"] = "rolled_back"
                receipt["detail"] = str(error)
                receipt["rolled_back_at"] = utc_now()
                receipt["rolled_back_sha256"] = sha256_file(Path(args.binary_target))
            except OSError as rollback_error:
                receipt["status"] = "rollback_failed"
                receipt["detail"] = f"{error}; rollback also failed: {rollback_error}"
        else:
            receipt["status"] = "activation_failed"
            receipt["detail"] = str(error)
        atomic_write_json(receipt_path, receipt)
        print(json.dumps(receipt, sort_keys=True))
        raise
    finally:
        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        lock.close()


def command_reconcile(args: argparse.Namespace) -> int:
    root = Path(args.release_root).resolve()
    active_path = root / "active.json"
    active = read_json(active_path) if active_path.is_file() else None
    identifier = args.release_id or (active or {}).get("release_id")
    if not identifier:
        raise UpdateError("no release id was supplied and no active receipt exists")
    target = release_directory(root, identifier)
    manifest = verify_staged_release(target, None)
    health = fetch_health(args.health_url) if args.health_url else None
    binary = Path(args.binary_target)
    installed_digest = sha256_file(binary) if binary.is_file() else None
    expected_digest = next(
        (
            artifact["sha256"]
            for artifact in manifest["artifacts"]
            if artifact["name"] == args.binary_name
        ),
        None,
    )
    receipts = scan_operation_receipts(args.operation_receipt_dir)
    drift = []
    if installed_digest != expected_digest:
        drift.append("binary_digest")
    if health is None:
        drift.append("health_unavailable")
    else:
        if health.get("build_commit") != manifest["source"]["commit"]:
            drift.append("health_commit")
        if health.get("operation_receipts") != "configured":
            drift.append("operation_receipts")
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "kind": "reconciliation",
        "release_id": identifier,
        "host_id": args.host_id or socket.gethostname(),
        "actor": args.actor,
        "created_at": utc_now(),
        "manifest_commit": manifest["source"]["commit"],
        "manifest_tree": manifest["source"]["tree"],
        "installed_binary_sha256": installed_digest,
        "expected_binary_sha256": expected_digest,
        "health": health,
        "operation_receipts": receipts,
        "drift": drift,
        "status": "in_sync" if not drift and not receipts["ambiguous"] else "attention",
    }
    atomic_write_json(
        root / "receipts" / f"{identifier}-reconcile-{time.time_ns()}.json", receipt
    )
    print(json.dumps(receipt, sort_keys=True))
    return 0 if not drift else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    stage = subparsers.add_parser("stage", help="verify and stage a release")
    stage.add_argument("--artifact-dir", required=True)
    stage.add_argument("--release-root", required=True)
    stage.add_argument("--expect-commit", required=True)
    stage.add_argument("--expect-tree")
    stage.add_argument("--host-id")
    stage.add_argument("--actor", required=True)
    stage.add_argument("--apply", action="store_true")
    stage.set_defaults(handler=command_stage)

    activate = subparsers.add_parser("activate", help="stop, replace and start")
    activate.add_argument("--release-root", required=True)
    activate.add_argument("--release-id", required=True)
    activate.add_argument("--binary-name", default=DEFAULT_BINARY)
    activate.add_argument("--binary-target", required=True)
    activate.add_argument("--service", required=True)
    activate.add_argument("--systemctl", default="systemctl")
    activate.add_argument("--health-url", required=True)
    activate.add_argument("--stop-timeout", type=float, default=90.0)
    activate.add_argument("--start-timeout", type=float, default=60.0)
    activate.add_argument("--operation-receipt-dir")
    activate.add_argument("--preserve", action="append", default=[])
    activate.add_argument("--host-id")
    activate.add_argument("--actor", required=True)
    activate.add_argument("--apply", action="store_true")
    activate.add_argument("--acknowledge-ambiguous-receipts", action="store_true")
    activate.add_argument("--allow-disabled-receipts", action="store_true")
    activate.set_defaults(handler=command_activate)

    reconcile = subparsers.add_parser("reconcile", help="record the active digest and drift")
    reconcile.add_argument("--release-root", required=True)
    reconcile.add_argument("--release-id")
    reconcile.add_argument("--binary-name", default=DEFAULT_BINARY)
    reconcile.add_argument("--binary-target", required=True)
    reconcile.add_argument("--health-url")
    reconcile.add_argument("--operation-receipt-dir")
    reconcile.add_argument("--host-id")
    reconcile.add_argument("--actor", required=True)
    reconcile.set_defaults(handler=command_reconcile)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (UpdateError, release_artifact.ReleaseArtifactError, OSError) as error:
        print(f"host update error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
