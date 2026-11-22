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
import platform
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
HOST_TARGETS = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
}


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


def fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def fsync_file(path: Path) -> None:
    with path.open("rb") as handle:
        os.fsync(handle.fileno())


_PUBLISHED_DIRECTORIES: set[Path] = set()


def _chain_from_topmost_existing(path: Path) -> list[Path]:
    topmost = path
    while not topmost.exists() and topmost != topmost.parent:
        topmost = topmost.parent
    chain: list[Path] = []
    current = path
    while True:
        chain.append(current)
        if current == topmost:
            break
        current = current.parent
    chain.reverse()
    return chain


def durable_mkdir(path: Path) -> None:
    """Create a directory chain and publish every entry in it.

    Existing intermediates are re-qualified rather than skipped. This matters
    after a previous call created a directory but failed to fsync its parent:
    a later retry must finish the missed containing-parent barrier before it
    can report success. The process-local cache only avoids repeating a barrier
    that already completed successfully in this process.
    """
    path = Path(path)
    for directory in _chain_from_topmost_existing(path):
        if not directory.exists():
            try:
                directory.mkdir()
            except FileExistsError:
                # A concurrent creator made the name visible; publish it now.
                pass
        if directory in _PUBLISHED_DIRECTORIES:
            continue
        if directory.parent != directory:
            fsync_directory(directory.parent)
        fsync_directory(directory)
        _PUBLISHED_DIRECTORIES.add(directory)


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    durable_mkdir(path.parent)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    fsync_directory(path.parent)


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


def host_expectations() -> dict[str, str]:
    """Return the one validated source target this host may activate."""
    system = platform.system().lower()
    if system != "linux":
        raise UpdateError(f"unsupported host platform: {system!r}; only Linux is supported")
    machine = platform.machine().lower()
    arch = {
        "x86_64": "x86_64",
        "amd64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "aarch64",
    }.get(machine)
    if arch is None:
        raise UpdateError(f"unsupported host architecture: {machine!r}")
    target = HOST_TARGETS[arch]
    return {"platform": "linux", "arch": arch, "target": target}


def verify_staged_release(
    path: Path,
    expected_commit: str | None,
    expectations: dict[str, str] | None = None,
) -> dict[str, Any]:
    manifest_path = path / "manifest.json"
    combined = dict(expectations or {})
    if expected_commit:
        combined["commit"] = expected_commit
    manifest = release_artifact.verify_manifest(
        manifest_path,
        path,
        expectations=combined or None,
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
    host = host_expectations()
    expectations = {"commit": args.expect_commit, **host}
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
        installed = verify_staged_release(
            target, manifest["source"]["commit"], host
        )
        if installed["artifacts"] != manifest["artifacts"]:
            raise UpdateError(f"existing staged release differs from the manifest: {target}")
        if args.apply:
            atomic_write_json(target / "staging-receipt.json", receipt)
        else:
            receipt["dry_run"] = True
        print(json.dumps(receipt, sort_keys=True))
        return 0

    if not args.apply:
        receipt["dry_run"] = True
        print(json.dumps(receipt, sort_keys=True))
        return 0

    durable_mkdir(root)
    durable_mkdir(root / "releases")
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
        verify_staged_release(temporary, manifest["source"]["commit"], host)
        for entry in temporary.iterdir():
            with entry.open("rb") as handle:
                os.fsync(handle.fileno())
        os.replace(temporary, target)
        # Rename publishes the target entry in releases/ and removes the
        # source entry from root/; both parent directories need a barrier.
        fsync_directory(target.parent)
        fsync_directory(root)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)

    print(json.dumps(receipt, sort_keys=True))
    return 0


def ensure_lock(root: Path) -> Any:
    durable_mkdir(root)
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


def activation_receipt_path(root: Path, identifier: str, operation_id: str) -> Path:
    return root / "receipts" / f"{identifier}-activation-{operation_id}.json"


def write_activation_fallback(path: Path, record: dict[str, Any]) -> bool:
    """Append one independent fallback line and fsync its file and directory."""
    fallback = path.parent / "activation-fallback.jsonl"
    try:
        durable_mkdir(fallback.parent)
        with fallback.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(fallback.parent)
        return True
    except OSError as error:
        print(
            json.dumps(
                {
                    "fallback_write_failed": str(error),
                    "operation_id": record.get("operation_id"),
                    "phase": record.get("phase"),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return False


def persist_activation_phase(
    path: Path,
    receipt: dict[str, Any],
    phase: str,
    *,
    status: str | None = None,
) -> bool:
    """Persist one consequential phase, with an independent fallback on failure."""
    receipt["phase"] = phase
    receipt["updated_at"] = utc_now()
    if status is not None:
        receipt["status"] = status
    try:
        atomic_write_json(path, receipt)
        return True
    except OSError as error:
        record = {
            "operation_id": receipt.get("operation_id"),
            "release_id": receipt.get("release_id"),
            "phase": phase,
            "status": receipt.get("status"),
            "error": str(error),
            "created_at": utc_now(),
        }
        write_activation_fallback(path, record)
        print(json.dumps({"receipt_write_failed": record}, sort_keys=True), file=sys.stderr)
        return False


def health_matches_previous(health: dict[str, Any] | None, previous: dict[str, Any] | None) -> bool:
    if not health or not previous or health.get("status") != "ok":
        return False
    if previous.get("build_commit") is not None:
        return health.get("build_commit") == previous["build_commit"]
    # A legacy build may not embed build_commit/build_tree. Match the identity
    # it did expose and refuse a replacement build that suddenly adds one.
    if health.get("build_commit") is not None:
        return False
    return (
        health.get("service") == previous.get("service")
        and health.get("version") == previous.get("version")
    )


def wait_for_previous_health(
    url: str, previous: dict[str, Any], timeout_seconds: float
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        health = fetch_health(url)
        if health is not None:
            last = health
            if health_matches_previous(health, previous):
                return health
        time.sleep(0.2)
    raise UpdateError(
        f"rollback health did not match the verified previous identity: {last!r}"
    )


def rollback_to_previous(
    args: argparse.Namespace,
    root: Path,
    receipt_path: Path,
    receipt: dict[str, Any],
    previous_copy: Path | None,
    previous_digest: str | None,
    previous_health: dict[str, Any] | None,
    failed_main_pid: str | None,
    cause: Exception,
) -> str:
    """Quiesce the failed replacement, restore, and verify the previous process."""
    receipt["failure"] = {"class": type(cause).__name__, "detail": str(cause)}
    if (
        previous_copy is None
        or not previous_copy.is_file()
        or not previous_digest
        or not previous_health
    ):
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "previous-baseline-missing"
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"

    # The failed new daemon may still be active even when systemctl start
    # returned; stop it under the same finite policy before restoring bytes.
    if failed_main_pid is None:
        try:
            _, failed_main_pid = service_state(args.systemctl, args.service)
        except (UpdateError, OSError, subprocess.SubprocessError):
            failed_main_pid = None
    persist_activation_phase(
        receipt_path, receipt, "rollback_stopping", status="rollback_pending"
    )
    try:
        stopped = systemctl(args.systemctl, "stop", args.service)
    except (OSError, subprocess.SubprocessError) as error:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "stop-unproved-new-daemon-possibly-active"
        receipt["rollback_detail"] = str(error)
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"
    if stopped.returncode != 0:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "stop-failed-new-daemon-still-active"
        receipt["rollback_detail"] = stopped.stderr.strip()
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"
    try:
        wait_for_state(
            args.systemctl, args.service, {"inactive", "failed"}, args.stop_timeout
        )
    except (UpdateError, OSError, subprocess.SubprocessError) as error:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "new-daemon-stop-unproved"
        receipt["rollback_detail"] = str(error)
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"

    persist_activation_phase(receipt_path, receipt, "rollback_installing")
    binary_target = Path(args.binary_target)
    try:
        temporary = binary_target.with_name(
            f".{binary_target.name}.{uuid.uuid4().hex}.rollback"
        )
        shutil.copyfile(previous_copy, temporary)
        temporary.chmod(0o755)
        with temporary.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(temporary, binary_target)
        directory = os.open(binary_target.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        restored_digest = sha256_file(binary_target)
        if restored_digest != previous_digest:
            raise UpdateError("restored binary digest does not match the verified previous binary")
    except (OSError, UpdateError) as error:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "restore-failed"
        receipt["rollback_detail"] = str(error)
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"

    persist_activation_phase(receipt_path, receipt, "rollback_starting")
    try:
        started = systemctl(args.systemctl, "start", args.service)
    except (OSError, subprocess.SubprocessError) as error:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "previous-start-unproved"
        receipt["rollback_detail"] = str(error)
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"
    if started.returncode != 0:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "previous-start-failed"
        receipt["rollback_detail"] = started.stderr.strip()
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"
    try:
        health = wait_for_previous_health(
            args.health_url, previous_health, args.start_timeout
        )
        state, main_pid = service_state(args.systemctl, args.service)
        if state != "active":
            raise UpdateError(f"rollback service state is {state!r}, not active")
        if failed_main_pid is not None and main_pid == failed_main_pid:
            raise UpdateError(
                "rollback active PID is still the failed replacement process"
            )
    except (UpdateError, OSError, subprocess.SubprocessError) as error:
        receipt["status"] = "rollback_failed"
        receipt["recovery_stage"] = "previous-identity-unproved"
        receipt["rollback_detail"] = str(error)
        persist_activation_phase(receipt_path, receipt, "rollback_failed")
        return "rollback_failed"

    receipt.update(
        {
            "status": "rolled_back",
            "recovery_stage": "verified-previous",
            "rolled_back_sha256": restored_digest,
            "rolled_back_health": health,
            "active_main_pid": main_pid,
            "rolled_back_at": utc_now(),
        }
    )
    persist_activation_phase(receipt_path, receipt, "rolled_back")
    return "rolled_back"


def command_activate(args: argparse.Namespace) -> int:
    root = Path(args.release_root).resolve()
    target = release_directory(root, args.release_id)
    host = host_expectations()
    manifest = verify_staged_release(target, None, host)
    plan = plan_activation(args, manifest, args.release_id, target)
    if plan["operation_receipts"]["ambiguous"] and not args.acknowledge_ambiguous_receipts:
        raise UpdateError(
            "ambiguous operation receipts exist; inspect them and pass "
            "--acknowledge-ambiguous-receipts only after an independent decision"
        )
    if plan["already_active"]:
        plan["status"] = "already_active"
        if args.apply:
            identifier = uuid.uuid4().hex
            atomic_write_json(
                activation_receipt_path(root, args.release_id, identifier),
                {
                    "schema": RECEIPT_SCHEMA,
                    "kind": "activation",
                    "status": "already_active",
                    "phase": "verified-already-active",
                    "operation_id": identifier,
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
    if not plan["health"] or plan["health"].get("status") != "ok":
        raise UpdateError(
            "pre-activation health is not ready; refusing an update without a "
            "verifiable rollback baseline"
        )

    lock = ensure_lock(root)
    operation_id = uuid.uuid4().hex
    receipt_path = activation_receipt_path(root, args.release_id, operation_id)
    binary_target = Path(args.binary_target)
    previous_copy: Path | None = None
    previous_digest: str | None = plan["current_binary_sha256"]
    previous_health: dict[str, Any] | None = plan["health"]
    service_stopped = False
    failed_main_pid: str | None = None
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "kind": "activation",
        "status": "prepared",
        "phase": "prepared",
        "operation_id": operation_id,
        "release_id": args.release_id,
        "host_id": args.host_id or socket.gethostname(),
        "actor": args.actor,
        "created_at": utc_now(),
        "updated_at": utc_now(),
        "plan": plan,
    }
    try:
        # Re-read the live baseline under the host lock. The plan may be a few
        # seconds old; an intervening restart or binary swap must not make a
        # stale digest the rollback target.
        live_digest = (
            sha256_file(binary_target) if binary_target.is_file() else None
        )
        if live_digest != previous_digest:
            raise UpdateError(
                "the live binary changed after planning; re-run activate against the current state"
            )
        live_health = fetch_health(args.health_url) if args.health_url else None
        if live_health is None or live_health.get("status") != "ok":
            raise UpdateError(
                "the live gateway health is unavailable after planning; refusing an update without a current baseline"
            )
        previous_digest = live_digest
        previous_health = live_health
        receipt["baseline_health"] = live_health

        # A verified backup is part of the durable intent. It is a filesystem
        # copy only; no service or live binary changes yet.
        if binary_target.is_file():
            previous_dir = root / "previous" / f"{time.time_ns()}-{(previous_digest or 'none')[:12]}"
            durable_mkdir(previous_dir)
            previous_copy = previous_dir / binary_target.name
            shutil.copy2(binary_target, previous_copy)
            fsync_file(previous_copy)
            fsync_directory(previous_dir)
            fsync_directory(previous_dir.parent)
            fsync_directory(root)
            copied_digest = sha256_file(previous_copy)
            if previous_digest is not None and copied_digest != previous_digest:
                raise UpdateError("backup copy does not match the current binary digest")
            previous_digest = copied_digest
            receipt["previous_binary"] = {
                "path": str(previous_copy),
                "sha256": copied_digest,
            }
        elif previous_digest is not None:
            raise UpdateError("current binary digest exists but the binary is missing")

        # Persist operation identity, intended revision, verified backup and
        # phase before the first service/binary mutation.
        if not persist_activation_phase(receipt_path, receipt, "prepared"):
            raise UpdateError(
                "activation intent could not be persisted; no service change was made"
            )

        persist_activation_phase(receipt_path, receipt, "stopping")
        stop_error: str | None = None
        try:
            stopped = systemctl(args.systemctl, "stop", args.service)
        except (OSError, subprocess.SubprocessError) as error:
            stop_error = f"{type(error).__name__}: {error}"
        else:
            if stopped.returncode != 0:
                stop_error = (
                    f"systemctl stop returned {stopped.returncode}: "
                    f"{stopped.stderr.strip()}"
                )
        if stop_error is not None:
            # A stop request is consequential even when the command exits
            # nonzero or raises. Inspect the actual unit state before deciding
            # whether recovery is possible; never blindly retry the stop.
            observed_state: str | None = None
            observed_pid: str | None = None
            try:
                observed_state, observed_pid = service_state(
                    args.systemctl, args.service
                )
            except (UpdateError, OSError, subprocess.SubprocessError):
                pass
            receipt["stop"] = {
                "requested": True,
                "error": stop_error,
                "observed_state": observed_state,
                "observed_main_pid": observed_pid,
            }
            if observed_state in {"inactive", "failed"}:
                service_stopped = True
                receipt["stop"]["quiesced"] = True
                persist_activation_phase(receipt_path, receipt, "stopped")
                raise UpdateError(
                    f"systemctl stop reported failure after the unit quiesced: {stop_error}"
                )
            receipt["stop"]["quiesced"] = False
            receipt["status"] = "unknown"
            receipt["recovery_stage"] = "stop-requested-state-unproven"
            persist_activation_phase(receipt_path, receipt, "stopping")
            raise UpdateError(
                f"systemctl stop result is uncertain ({stop_error}); "
                f"observed state {observed_state!r}"
            )
        # The stop request succeeded; even if the subsequent state wait fails,
        # recovery must treat the service as possibly stopped.
        service_stopped = True
        wait_for_state(
            args.systemctl, args.service, {"inactive", "failed"}, args.stop_timeout
        )
        persist_activation_phase(receipt_path, receipt, "stopped")

        persist_activation_phase(receipt_path, receipt, "installing")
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
        persist_activation_phase(receipt_path, receipt, "installed")

        persist_activation_phase(receipt_path, receipt, "starting")
        started = systemctl(args.systemctl, "start", args.service)
        if started.returncode != 0:
            raise UpdateError(f"systemctl start failed: {started.stderr.strip()}")
        try:
            _, failed_main_pid = service_state(args.systemctl, args.service)
        except (UpdateError, OSError, subprocess.SubprocessError):
            failed_main_pid = None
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
        persisted = persist_activation_phase(receipt_path, receipt, "active")
        pointer = {
            "schema": SCHEMA,
            "release_id": args.release_id,
            "source_commit": plan["source_commit"],
            "source_tree": plan["source_tree"],
            "binary_sha256": installed_digest,
            "health": health,
            "activated_at": utc_now(),
        }
        pointer_published = False
        try:
            atomic_write_json(root / "active.json", pointer)
            pointer_published = True
        except OSError as error:
            # The daemon is healthy and must not be rolled back for a metadata
            # failure. Record an owned, durable pointer-reconciliation action
            # and return non-success until the pointer is verified.
            receipt["active_pointer_publish_error"] = str(error)
            receipt["active_pointer_published"] = False
            receipt["incomplete_publication"] = "active-pointer"
            print(
                json.dumps(
                    {
                        "active_pointer_publish_error": str(error),
                        "operation_id": operation_id,
                        "phase": "active",
                    },
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
            action_path = (
                root
                / "receipts"
                / f"{args.release_id}-pointer-reconciliation-{operation_id}.json"
            )
            action = {
                "schema": RECEIPT_SCHEMA,
                "kind": "active-pointer-reconciliation",
                "status": "pending",
                "operation_id": operation_id,
                "release_id": args.release_id,
                "required_action": "atomically publish and verify active.json for this release",
                "active_pointer_path": str(root / "active.json"),
                "pointer": pointer,
                "created_at": utc_now(),
                "host_id": args.host_id or socket.gethostname(),
                "actor": args.actor,
            }
            try:
                atomic_write_json(action_path, action)
                receipt["pointer_reconciliation_receipt"] = str(action_path)
            except OSError as action_error:
                receipt["pointer_reconciliation_publish_error"] = str(action_error)
                print(
                    json.dumps(
                        {
                            "active_pointer_publish_error": str(error),
                            "pointer_reconciliation_publish_error": str(action_error),
                            "operation_id": operation_id,
                        },
                        sort_keys=True,
                    ),
                    file=sys.stderr,
                )
            persisted = persist_activation_phase(receipt_path, receipt, "active") and persisted
        else:
            receipt["active_pointer_published"] = True
            persisted = persist_activation_phase(receipt_path, receipt, "active") and persisted
        print(json.dumps(receipt, sort_keys=True))
        if not pointer_published:
            return 1
        return 0 if persisted else 1
    except Exception as error:
        receipt["error"] = str(error)
        receipt["error_class"] = type(error).__name__
        if isinstance(error, subprocess.TimeoutExpired):
            receipt["status"] = "unknown"
            receipt["recovery_stage"] = "subprocess-timeout-unreconciled"
            persist_activation_phase(receipt_path, receipt, receipt.get("phase", "unknown"))
        elif receipt.get("status") == "unknown" and receipt.get("recovery_stage"):
            persist_activation_phase(receipt_path, receipt, receipt.get("phase", "unknown"))
        elif service_stopped and previous_copy is not None:
            rollback_to_previous(
                args,
                root,
                receipt_path,
                receipt,
                previous_copy,
                previous_digest,
                previous_health,
                failed_main_pid,
                error,
            )
        elif service_stopped:
            receipt["status"] = "rollback_failed"
            receipt["recovery_stage"] = "no-previous-binary-service-stopped"
            persist_activation_phase(receipt_path, receipt, receipt.get("phase", "failed"))
        else:
            receipt["status"] = "activation_failed"
            receipt["recovery_stage"] = "before-service-mutation"
            persist_activation_phase(receipt_path, receipt, receipt.get("phase", "failed"))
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
    manifest = verify_staged_release(target, None, host_expectations())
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
    except (
        UpdateError,
        release_artifact.ReleaseArtifactError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        print(f"host update error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
