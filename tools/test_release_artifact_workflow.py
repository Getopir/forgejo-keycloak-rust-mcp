#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Focused regression for the production release-artifact workflow prerequisites.

The internal builder starts from a bare Rust container. The release-artifact job
must install the Node/CA/checkout runtime and run the pinned internal-CA
bootstrap before the first JavaScript checkout action. This test validates the
actual workflow text and proves that a missing Node install or missing/reordered
CA preparation fails.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".forgejo/workflows/ci.yml"
JOB = "release-artifact"
CHECKOUT = "actions/checkout@v4"
UPLOAD_ACTION = (
    "https://forgejo.lan/Rawholding/Punch/.forgejo/actions/upload-artifact"
    "@0441a3eddb0571b096a347c033b5ffb4f1bde2b2"
)
CA_FINGERPRINT = (
    "sha256 Fingerprint=CB:A6:94:A4:AB:BA:22:8A:31:EA:F5:1E:B2:20:CF:DD:"
    "AC:69:30:BF:D5:40:43:B7:18:34:50:F0:21:5F:44:96"
)
REQUIRED_PACKAGES = (
    "curl",
    "git",
    "nodejs",
    "openssl",
    "python3",
)
CA_MARKERS = (
    "openssl s_client",
    CA_FINGERPRINT,
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "GITHUB_ENV",
)


class WorkflowError(AssertionError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise WorkflowError(message)


def job_span(lines: list[str], name: str) -> tuple[int, int]:
    header = f"  {name}:"
    start = next((index for index, line in enumerate(lines) if line == header), None)
    require(start is not None, f"missing job {name}")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if (
            line.startswith("  ")
            and not line.startswith("    ")
            and line.strip()
            and not line.lstrip().startswith("#")
        ):
            end = index
            break
    return start, end


def step_blocks(block: list[str]) -> list[str]:
    steps: list[str] = []
    current: list[str] = []
    for line in block:
        if line.startswith("      - "):
            if current:
                steps.append("\n".join(current))
            current = [line]
        elif current:
            current.append(line)
    if current:
        steps.append("\n".join(current))
    return steps


def step_index(steps: list[str], needle: str) -> int:
    return next((index for index, step in enumerate(steps) if needle in step), -1)


def find_step(steps: list[str], needle: str) -> int:
    index = step_index(steps, needle)
    require(index >= 0, f"missing workflow step containing {needle!r}")
    return index


def validate_release_artifact_workflow(text: str) -> list[str]:
    lines = text.splitlines()
    start, end = job_span(lines, JOB)
    job_header = "\n".join(lines[start:end]).split("    steps:", 1)[0]
    require("refs/heads/main" not in job_header,
            "the real artifact producer must run before pull-request merge")
    steps = step_blocks(lines[start:end])
    require(steps, "release-artifact job has no steps")

    checkout = find_step(steps, CHECKOUT)
    install = find_step(steps, "apt-get install")
    require(
        install < checkout,
        "checkout runtime must be installed before the first JavaScript checkout action",
    )
    install_step = steps[install]
    require("ca-certificates" not in install_step,
            "the runner system trust store is read-only; use the existing CA bundle")
    require(not any("update-ca-certificates" in step for step in steps),
            "the runner system trust store is read-only; use a private CA bundle")
    for package in REQUIRED_PACKAGES:
        require(
            re.search(rf"(?<![A-Za-z0-9_-]){re.escape(package)}(?![A-Za-z0-9_-])", install_step)
            is not None,
            f"checkout runtime install is missing {package}",
        )
    require(
        "nodejs" in install_step,
        "checkout runtime install is missing nodejs; actions/checkout requires node",
    )

    ca_step = next(
        (
            step
            for step in steps
            if "openssl s_client" in step and "GIT_SSL_CAINFO" in step
        ),
        None,
    )
    require(ca_step is not None, "missing pinned internal-CA bootstrap step")
    ca_index = steps.index(ca_step)
    require(
        ca_index < checkout,
        "internal-CA bootstrap must run before the first JavaScript checkout action",
    )
    for marker in CA_MARKERS:
        require(
            marker in ca_step,
            f"pinned internal-CA bootstrap is missing {marker}",
        )
    require("test -s /etc/ssl/certs/ca-certificates.crt" in ca_step,
            "the existing system CA bundle must be verified before private trust setup")

    identity = find_step(steps, 'test -z "$(git status --porcelain)"')
    build = find_step(steps, "cargo build")
    require(
        identity < build,
        "source identity must be bound before the production build",
    )
    build_step = steps[build]
    require(
        "--target x86_64-unknown-linux-gnu" in build_step,
        "production build must target the reviewed Linux platform",
    )
    require(
        "--bin forgejo-keycloak-rust-mcpd" in build_step
        and "--bin forgejo-mcpctl" in build_step,
        "production build must produce both reviewed binaries",
    )
    require(
        "cargo build --locked --release" in build_step,
        "production build must use locked release dependencies",
    )

    manifest = find_step(steps, "release_artifact.py create")
    manifest_step = steps[manifest]
    for marker in (
        "release_artifact.py verify",
        "--commit \"$SOURCE_COMMIT\"",
        "--tree \"$SOURCE_TREE\"",
        "--check ",
        "--sums dist/SHA256SUMS",
    ):
        require(marker in manifest_step, f"manifest step is missing {marker}")
    require("/actions/runs/${{ forgejo.run_number }}" in manifest_step,
            "manifest run URL must use the canonical run number, not the API run id")
    upload_index = find_step(steps, "name: Publish the binary artifact and manifest")
    require(
        manifest < upload_index,
        "manifest creation must precede artifact upload",
    )
    upload = steps[upload_index]
    require(any(line.strip() == f"uses: {UPLOAD_ACTION}" for line in upload.splitlines()),
            "the Forgejo-compatible SHA-pinned artifact action is required")
    require("path: dist/" in upload, "artifact upload must publish dist/")
    require("if-no-files-found: error" in upload, "artifact upload must fail on missing files")
    return steps


def move_after(steps: list[str], moving: int, anchor: int) -> list[str]:
    reordered = list(steps)
    value = reordered.pop(moving)
    anchor_after_pop = reordered.index(steps[anchor])
    reordered.insert(anchor_after_pop + 1, value)
    return reordered


def replace_job_steps(text: str, name: str, steps: list[str]) -> str:
    lines = text.splitlines()
    start, end = job_span(lines, name)
    block = lines[start:end]
    first = next(index for index, line in enumerate(block) if line.startswith("      - "))
    rebuilt = block[:first]
    for step in steps:
        rebuilt.extend(step.splitlines())
    return "\n".join(lines[:start] + rebuilt + lines[end:])


def remove_step(text: str, name: str, needle: str) -> str:
    lines = text.splitlines()
    start, end = job_span(lines, name)
    steps = step_blocks(lines[start:end])
    index = find_step(steps, needle)
    return replace_job_steps(text, name, steps[:index] + steps[index + 1 :])


class ReleaseArtifactWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_the_shipped_release_artifact_job_satisfies_checkout_and_ca_order(self):
        steps = validate_release_artifact_workflow(self.text)
        self.assertGreaterEqual(len(steps), 6)

    def test_missing_nodejs_install_fails(self):
        lines = self.text.splitlines()
        start, end = job_span(lines, JOB)
        steps = step_blocks(lines[start:end])
        install = find_step(steps, "apt-get install")
        steps[install] = steps[install].replace(" git nodejs openssl", " git openssl")
        broken = replace_job_steps(self.text, JOB, steps)
        with self.assertRaisesRegex(WorkflowError, "nodejs"):
            validate_release_artifact_workflow(broken)

    def test_system_ca_package_upgrade_is_refused(self):
        lines = self.text.splitlines()
        start, end = job_span(lines, JOB)
        steps = step_blocks(lines[start:end])
        install = find_step(steps, "apt-get install")
        steps[install] = steps[install].replace("curl git nodejs", "ca-certificates curl git nodejs")
        with self.assertRaisesRegex(WorkflowError, "trust store is read-only"):
            validate_release_artifact_workflow(replace_job_steps(self.text, JOB, steps))

    def test_main_only_producer_cannot_qualify_a_pull_request(self):
        lines = self.text.splitlines()
        start, end = job_span(lines, JOB)
        header = next(i for i in range(start, end) if lines[i].startswith("    if:"))
        lines[header] = "    if: ${{ forgejo.ref == 'refs/heads/main' }}"
        with self.assertRaisesRegex(WorkflowError, "before pull-request merge"):
            validate_release_artifact_workflow("\n".join(lines))

    def test_missing_ca_bootstrap_fails(self):
        broken = remove_step(self.text, JOB, "openssl s_client")
        with self.assertRaisesRegex(WorkflowError, "CA bootstrap"):
            validate_release_artifact_workflow(broken)

    def test_ca_bootstrap_after_checkout_fails(self):
        lines = self.text.splitlines()
        start, end = job_span(lines, JOB)
        steps = step_blocks(lines[start:end])
        checkout = find_step(steps, CHECKOUT)
        ca = find_step(steps, "openssl s_client")
        broken = replace_job_steps(self.text, JOB, move_after(steps, ca, checkout))
        with self.assertRaisesRegex(WorkflowError, "before the first JavaScript checkout"):
            validate_release_artifact_workflow(broken)

    def test_checkout_before_runtime_install_fails(self):
        lines = self.text.splitlines()
        start, end = job_span(lines, JOB)
        steps = step_blocks(lines[start:end])
        checkout = find_step(steps, CHECKOUT)
        install = find_step(steps, "apt-get install")
        broken = replace_job_steps(self.text, JOB, move_after(steps, install, checkout))
        with self.assertRaisesRegex(WorkflowError, "installed before"):
            validate_release_artifact_workflow(broken)

    def test_unlocked_build_fails(self):
        broken = self.text.replace("cargo build --locked --release", "cargo build --release", 1)
        with self.assertRaisesRegex(WorkflowError, "locked release"):
            validate_release_artifact_workflow(broken)

    def test_api_run_id_is_not_a_canonical_run_url(self):
        broken = self.text.replace("forgejo.run_number", "forgejo.run_id")
        with self.assertRaisesRegex(WorkflowError, "canonical run number"):
            validate_release_artifact_workflow(broken)

    def test_missing_artifact_upload_fails(self):
        broken = remove_step(self.text, JOB, UPLOAD_ACTION)
        with self.assertRaisesRegex(WorkflowError, "missing workflow step"):
            validate_release_artifact_workflow(broken)

    def test_github_only_artifact_action_is_refused(self):
        broken = self.text.replace(UPLOAD_ACTION, "actions/upload-artifact@v4", 1)
        with self.assertRaisesRegex(WorkflowError, "Forgejo-compatible SHA-pinned"):
            validate_release_artifact_workflow(broken)

    def test_mutable_artifact_action_reference_is_refused(self):
        broken = self.text.replace(UPLOAD_ACTION, UPLOAD_ACTION.rsplit("@", 1)[0] + "@main", 1)
        with self.assertRaisesRegex(WorkflowError, "Forgejo-compatible SHA-pinned"):
            validate_release_artifact_workflow(broken)


if __name__ == "__main__":
    unittest.main(verbosity=2)
