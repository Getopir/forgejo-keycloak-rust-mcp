#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 GetOPIR contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify pinned source preparation and reject an unreviewed upstream input."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import tarfile

from prepare import patch_sources, prepare


def verify(archive: Path) -> dict:
    """Prepare approved source and verify rejection precedes any source writes."""
    lock = json.loads(Path(__file__).with_name("source.lock.json").read_text())
    with tempfile.TemporaryDirectory(prefix="forgejo-cas-source-") as directory:
        destination = Path(directory) / "prepared"
        receipt = prepare(archive, destination, lock)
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
