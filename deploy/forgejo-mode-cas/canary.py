#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 GetOPIR contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Acceptance probe for an explicitly isolated loopback Forgejo fixture only."""
import argparse
import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit, quote
import uuid

MAX_BODY = 2 * 1024 * 1024


class Failure(Exception):
    pass


def require(value, code):
    if not value:
        raise Failure(code)


def endpoint(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1"), "isolated_loopback_http_required")
    require(parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment
            and parsed.path in ("", "/"), "bare_loopback_origin_required")
    try:
        port = parsed.port
    except ValueError:
        raise Failure("explicit_valid_port_required") from None
    require(port is not None and 1 <= port <= 65535, "explicit_valid_port_required")
    return parsed.hostname, port


def credentials(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= 16384, "invalid_credentials_file")
        if os.name != "nt":
            require(metadata.st_mode & 0o077 == 0, "credentials_file_must_be_private")
        data = json.loads(stream.read(16385))
    require(set(data) == {"username", "password"}, "credentials_fields_required")
    require(all(isinstance(data[key], str) and data[key] for key in data), "credentials_values_required")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", data["username"]), "fixture_username_invalid")
    return data


class Client:
    def __init__(self, base, identity):
        self.host, self.port = endpoint(base)
        self.auth = "Basic " + base64.b64encode((identity["username"] + ":" + identity["password"]).encode()).decode()
        self.until = time.monotonic() + 180

    def request(self, method, path, payload=None, cleanup=False):
        remaining = 10 if cleanup else min(10, self.until - time.monotonic())
        require(remaining > 0, "canary_deadline_exceeded")
        connection = http.client.HTTPConnection(self.host, self.port, timeout=remaining)
        timer = None
        try:
            connection.connect()
            owned_socket = connection.sock

            def abort():
                try:
                    owned_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                connection.close()

            timer = threading.Timer(remaining, abort)
            timer.daemon = True
            timer.start()
            body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
            require(body is None or len(body) <= MAX_BODY, "fixture_request_budget_exceeded")
            connection.request(method, path, body, {"Authorization": self.auth, "Content-Type": "application/json", "Connection": "close"})
            response = connection.getresponse()
            capability = response.getheader("X-Forgejo-Diffpatch-CAS") == "commit-sha-v1"
            data = bytearray()
            while True:
                chunk = response.read1(min(65536, MAX_BODY + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= MAX_BODY, "fixture_response_budget_exceeded")
            try:
                decoded = json.loads(data) if data else None
            except (ValueError, UnicodeError):
                if response.status >= 400:
                    decoded = None
                else:
                    raise Failure("invalid_fixture_json") from None
            return response.status, decoded, capability
        except Failure:
            raise
        except Exception:
            raise Failure("bounded_fixture_http_failure") from None
        finally:
            if timer is not None:
                timer.cancel()
                timer.join(timeout=1)
            connection.close()


def oid(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def sha(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value), "invalid_fixture_oid")
    return value


class LocalGit:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        self.git("init", "--quiet", "--object-format=sha1")
        info = self.directory / ".git" / "info"
        info.mkdir(exist_ok=True)
        (info / "attributes").write_text("* -diff -text -filter\n", encoding="ascii")
        self.git("commit", "--quiet", "--allow-empty", "-m", "fixture base")

    def git(self, *args, data=None):
        command = ["git", "-c", "core.autocrlf=false", "-c", "core.hooksPath=" + str(self.directory / "no-hooks"),
                   "-c", "commit.gpgSign=false", "-c", "user.name=CAS Fixture", "-c", "user.email=cas-fixture@example.invalid", *args]
        try:
            result = subprocess.run(command, input=data, cwd=self.directory, env=self.env, capture_output=True, timeout=15)
        except Exception:
            raise Failure("bounded_local_git_failure") from None
        require(result.returncode == 0, "local_git_fixture_failed")
        return result.stdout

    def patch(self, changes):
        self.git("read-tree", "HEAD")
        for path, (mode, data) in changes.items():
            require(re.fullmatch(r"canary-[a-z0-9-]+", path), "fixture_path_invalid")
            blob = self.git("hash-object", "-w", "--stdin", data=data).decode().strip()
            self.git("update-index", "--add", "--cacheinfo", mode + "," + blob + "," + path)
        patch = self.git("diff", "--cached", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "HEAD", "--")
        require(patch and len(patch) <= MAX_BODY // 2, "fixture_patch_budget_exceeded")
        return patch.decode("ascii")

    def commit(self):
        self.git("commit", "--quiet", "-m", "fixture checkpoint")


class Probe:
    def __init__(self, client, owner, repository):
        self.client = client
        self.repository = "/api/v1/repos/" + quote(owner, safe="") + "/" + repository

    def head(self, branch="main"):
        status, data, _ = self.client.request("GET", self.repository + "/branches/" + quote(branch, safe=""))
        require(status == 200, "branch_read_failed")
        return sha(data["commit"]["id"])

    def entries(self, selector):
        found = {}
        resolved = None
        total = None
        for page in range(1, 17):
            target = resolved or selector
            status, data, _ = self.client.request("GET", self.repository + "/git/trees/" + sha(target) + "?page=" + str(page) + "&per_page=100")
            require(status == 200 and data.get("page") == page and isinstance(data.get("truncated"), bool), "tree_page_failed")
            actual = sha(data["sha"])
            require(resolved is None or resolved == actual, "tree_identity_changed")
            resolved = actual
            count = data.get("total_count")
            require(isinstance(count, int) and 0 <= count <= 256 and (total is None or total == count), "tree_total_invalid")
            total = count
            items = data.get("tree") or []
            require(isinstance(items, list), "tree_entries_invalid")
            for entry in items:
                path = entry["path"]
                require(isinstance(path, str) and "/" not in path and path not in found, "tree_entry_duplicate")
                found[path] = entry
            require(len(found) <= total, "tree_count_invalid")
            if len(found) == total:
                return resolved, found
            require(items and data["truncated"], "tree_inventory_incomplete")
        raise Failure("tree_page_budget_exceeded")

    def apply(self, base, patch, message, branch="main", new_branch=None):
        body = {"branch": branch, "sha": sha(base), "message": message, "content": patch, "signoff": False}
        if new_branch is not None:
            body["new_branch"] = new_branch
        return self.client.request("POST", self.repository + "/diffpatch-cas", body)

    def verify(self, commit, parent, changes, message):
        status, data, _ = self.client.request("GET", self.repository + "/git/commits/" + sha(commit) + "?stat=false&verification=false&files=true")
        require(status == 200 and data["sha"] == commit, "commit_readback_failed")
        require([row["sha"] for row in data["parents"]] == [parent], "commit_parent_mismatch")
        require(data["commit"]["message"].strip() == message, "commit_message_mismatch")
        if sorted(row["filename"] for row in data["files"]) != sorted(changes):
            raise Failure("changed_paths_mismatch:" + json.dumps({"expected": sorted(changes), "actual": data["files"]}, sort_keys=True)[:1600])
        tree, inventory = self.entries(data["commit"]["tree"]["sha"])
        ordered = sorted(inventory.items(), key=lambda item: (item[0] + ("/" if item[1]["type"] == "tree" else "")).encode())
        encoded = b"".join(entry["mode"].lstrip("0").encode() + b" " + path.encode() + b"\0" + bytes.fromhex(sha(entry["sha"]))
                           for path, entry in ordered)
        computed_tree = hashlib.sha1(b"tree " + str(len(encoded)).encode() + b"\0" + encoded).hexdigest()
        require(tree == computed_tree, "root_tree_oid_mismatch")
        for path, (mode, expected) in changes.items():
            entry = inventory.get(path, {})
            require(entry.get("mode") == mode and entry.get("sha") == oid(expected), "mode_or_blob_mismatch")
            status, blob, _ = self.client.request("GET", self.repository + "/git/blobs/" + oid(expected))
            require(status == 200 and blob.get("encoding") == "base64", "blob_read_failed")
            actual = base64.b64decode("".join(blob["content"].split()), validate=True)
            require(actual == expected, "blob_bytes_mismatch")
        return tree, inventory


def commit_response(response):
    status, data, _ = response
    require(200 <= status < 300, "cas_commit_refused_" + str(status))
    return sha(data["commit"]["sha"])


def race(probe, git, base, new_branch=None):
    variants = [{"canary-race-" + label: ("100644", ("winner " + label + "\r\n  ").encode())} for label in ("a", "b")]
    if new_branch:
        variants = [{path.replace("race", "newrace"): value for path, value in item.items()} for item in variants]
    patches = [git.patch(item) for item in variants]
    messages = ["CAS fixture race " + uuid.uuid4().hex for _ in variants]
    barrier = threading.Barrier(3, timeout=10)

    def attempt(index):
        barrier.wait()
        return probe.apply(base, patches[index], messages[index], new_branch=new_branch)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
        pending = [workers.submit(attempt, index) for index in range(2)]
        barrier.wait()
        replies = [item.result(timeout=15) for item in pending]
    winners = [i for i, reply in enumerate(replies) if 200 <= reply[0] < 300]
    require(len(winners) == 1, "race_requires_exactly_one_commit")
    winner = winners[0]
    require(replies[1 - winner][0] in (409, 422), "race_loser_not_precondition_refused")
    commit = commit_response(replies[winner])
    require(probe.head(new_branch or "main") == commit, "race_head_overwritten")
    tree, inventory = probe.verify(commit, base, variants[winner], messages[winner])
    require(next(iter(variants[1 - winner])) not in inventory, "loser_content_was_written")
    if new_branch:
        require(probe.head() == base, "new_branch_race_changed_source_branch")
    else:
        git.patch(variants[winner])
        git.commit()
    return {"commit": commit, "tree": tree, "statuses": [reply[0] for reply in replies]}


def atomic_result(path, result):
    destination = Path(path).absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    require(not destination.is_symlink(), "result_must_not_be_symlink")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, prefix=".cas-result-", delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(result, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--credentials-json", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--expect-unpatched", action="store_true")
    args = parser.parse_args()
    result = {"fixture_only": True, "passed": False, "control": args.expect_unpatched, "checks": {}}
    client = None
    repository_path = None
    try:
        endpoint(args.base_url)
        identity = credentials(args.credentials_json)
        client = Client(args.base_url, identity)
        status, version, supported = client.request("GET", "/api/v1/version")
        require(status == 200, "version_read_failed")
        require(supported != args.expect_unpatched, "unexpected_cas_capability")
        result["version"] = str(version.get("version", ""))[:64]
        result["checks"]["online_capability"] = supported
        name = "cas-canary-" + uuid.uuid4().hex[:16]
        candidate_path = "/api/v1/repos/" + quote(identity["username"], safe="") + "/" + name
        result["fixture_repository_candidate"] = candidate_path
        status, created, _ = client.request("POST", "/api/v1/user/repos", {"name": name, "private": True, "auto_init": True, "default_branch": "main"})
        require(status == 201 and created.get("name") == name
                and created.get("owner", {}).get("login", "").casefold() == identity["username"].casefold(), "private_fixture_creation_failed")
        repository_path = candidate_path
        require(created.get("private") is True, "fixture_repository_not_private")
        probe = Probe(client, identity["username"], name)
        with tempfile.TemporaryDirectory(prefix="forgejo-cas-git-") as directory:
            git = LocalGit(directory)
            initial = probe.head()
            first = {"canary-executable": ("100755", b"#!/bin/sh\nprintf 'fixture'\n"),
                     "canary-binary": ("100644", b"\0\xff\r\nspaces  \r\nend"),
                     "canary-link": ("120000", b"canary-binary")}
            patch = git.patch(first)
            require("GIT binary patch" in patch, "maintained_git_binary_patch_required")
            if args.expect_unpatched:
                status, _, _ = probe.apply(initial, patch, "CAS fixture unpatched control")
                require(status == 404 and probe.head() == initial, "unpatched_route_mutated_or_did_not_refuse")
                _, inventory = probe.entries(initial)
                require(not any(path in inventory for path in first), "unpatched_control_wrote_fixture_paths")
                result["checks"]["unpatched_route_cannot_mutate"] = True
            else:
                message = "CAS fixture binary modes"
                commit = commit_response(probe.apply(initial, patch, message))
                require(probe.head() == commit, "initial_mode_head_mismatch")
                tree, _ = probe.verify(commit, initial, first, message)
                git.commit()
                result["checks"]["binary_executable_symlink"] = {"commit": commit, "tree": tree}
                second = {"canary-executable": ("100644", first["canary-executable"][1]), "canary-link": ("100644", b"converted regular\r\nspaces  \n")}
                message = "CAS fixture chmod and type replacement"
                next_commit = commit_response(probe.apply(commit, git.patch(second), message))
                require(probe.head() == next_commit, "type_change_head_mismatch")
                tree, _ = probe.verify(next_commit, commit, second, message)
                git.commit()
                result["checks"]["mode_only_and_type_change"] = {"commit": next_commit, "tree": tree}
                stale = {"canary-stale": ("100644", b"must never be written")}
                status, _, _ = probe.apply(initial, git.patch(stale), "CAS fixture stale refusal")
                require(status == 422 and probe.head() == next_commit, "stale_sha_not_refused_without_mutation")
                _, inventory = probe.entries(next_commit)
                require("canary-stale" not in inventory, "stale_request_wrote_content")
                result["checks"]["stale_sha_refused"] = True
                result["checks"]["existing_branch_race"] = race(probe, git, next_commit)
                result["checks"]["new_branch_race"] = race(probe, git, probe.head(), "canary-new-" + uuid.uuid4().hex[:12])
            result["passed"] = True
    except Failure as error:
        result["failure"] = str(error)
    except Exception as error:
        result["failure"] = "fixture_error_" + type(error).__name__
    finally:
        if client is not None and repository_path is not None:
            try:
                status, _, _ = client.request("DELETE", repository_path, cleanup=True)
                result["cleanup_complete"] = status in (204, 404)
            except Exception:
                result["cleanup_complete"] = False
            if not result["cleanup_complete"]:
                result["passed"] = False
                result["failure"] = "private_fixture_cleanup_failed"
        atomic_result(args.result, result)
    print(json.dumps({"passed": result["passed"], "result": str(Path(args.result).absolute())}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
