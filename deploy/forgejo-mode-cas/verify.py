#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 GetOPIR contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify pinned source preparation and reject an unreviewed upstream input."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shlex
import shutil
import subprocess
import sys
import tempfile
import tarfile

from prepare import patch_sources


def copied_adapter_inputs(dockerfile: str) -> list[str]:
    """Read explicit flat adapter COPY sources from the first Docker build stage."""
    sources = []
    stages = 0
    for line in dockerfile.splitlines():
        words = shlex.split(line, comments=True)
        if not words:
            continue
        if words[0].upper() == "FROM":
            stages += 1
            if stages > 1:
                break
        if words[0].upper() != "COPY":
            continue
        if len(words) < 3 or words[-1] != "/adapter/":
            raise ValueError("adapter packaging fixture requires explicit COPY to /adapter/")
        for name in words[1:-1]:
            path = PurePosixPath(name)
            if path.name != name or name in {".", ".."} or any(c in name for c in "*?[]"):
                raise ValueError("adapter packaging fixture requires flat named COPY inputs")
            if name in sources:
                raise ValueError("duplicate adapter COPY source")
            sources.append(name)
    return sources


def packaged_prepare(archive: Path, workspace: Path, dockerfile: str) -> tuple[subprocess.CompletedProcess, Path]:
    """Stage only declared Docker inputs and execute their actual preparation CLI."""
    adapter = workspace / "adapter"
    adapter.mkdir(parents=True)
    lock = json.loads(Path(__file__).with_name("source.lock.json").read_text())
    archive_name = f"forgejo-v{lock['version']}.tar.gz"
    sources = copied_adapter_inputs(dockerfile)
    if archive_name not in sources:
        raise ValueError("Docker COPY does not supply the pinned source archive")
    for name in sources:
        source = archive if name == archive_name else Path(__file__).with_name(name)
        shutil.copyfile(source, adapter / name)
    destination = workspace / "source"
    result = subprocess.run(
        [sys.executable, "-B", str(adapter / "prepare.py"), "--archive", str(adapter / archive_name),
         "--destination", str(destination)],
        cwd=workspace, capture_output=True, text=True, timeout=180,
    )
    return result, destination


def verify_docker_packaging(archive: Path, workspace: Path) -> dict:
    """Require full CLI preparation from COPY inputs and reject the missing-test predecessor."""
    dockerfile = Path(__file__).with_name("Dockerfile").read_text()
    fixture = "cleanup_artifact_retention_test.go"
    legacy = dockerfile.replace(f" {fixture}", "", 1)
    if legacy == dockerfile:
        raise RuntimeError("Docker adapter inputs omit the artifact retention regression test")
    negative, _ = packaged_prepare(archive, workspace / "missing-input", legacy)
    if negative.returncode == 0 or "FileNotFoundError" not in negative.stderr or fixture not in negative.stderr:
        raise RuntimeError("missing Docker COPY input did not fail actual prepare CLI with FileNotFoundError")
    positive, destination = packaged_prepare(archive, workspace / "complete-inputs", dockerfile)
    if positive.returncode != 0:
        raise RuntimeError("actual prepare CLI failed with the declared Docker COPY inputs")
    copied = destination / "forgejo/services/actions" / fixture
    if copied.read_bytes() != Path(__file__).with_name(fixture).read_bytes():
        raise RuntimeError("prepared artifact retention regression fixture differs from its Docker input")
    receipt = json.loads(positive.stdout)
    receipt["docker_packaging"] = {
        "copied_inputs": copied_adapter_inputs(dockerfile),
        "complete_prepare_cli_exit": positive.returncode,
        "missing_input": fixture,
        "missing_input_cli_exit": negative.returncode,
        "missing_input_error": "FileNotFoundError",
    }
    return receipt


def verify(archive: Path) -> dict:
    """Prepare approved source and verify rejection precedes any source writes."""
    lock = json.loads(Path(__file__).with_name("source.lock.json").read_text())
    with tempfile.TemporaryDirectory(prefix="forgejo-cas-source-") as directory:
        receipt = verify_docker_packaging(archive, Path(directory) / "docker-packaging")
        unreviewed = Path(directory) / "unreviewed"
        unreviewed.mkdir()
        with tarfile.open(archive) as source:
            source.extractall(unreviewed, filter="data")
        root = unreviewed / "forgejo"
        changed = next(reversed(lock["files"]))
        (root / changed).write_bytes((root / changed).read_bytes() + b"\n")
        before = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                  for name in lock["files"]}
        try:
            patch_sources(root, lock)
        except ValueError:
            pass
        else:
            raise RuntimeError("unreviewed source was accepted")
        after = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                 for name in lock["files"]}
        if before != after:
            raise RuntimeError("source rejection modified input files")
        receipt["unreviewed_source_rejected_without_writes"] = True
        return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.archive), sort_keys=True))
