#!/usr/bin/env python3
"""Check artifact finalization routing independently from the MCP gateway."""
import re
import json
import unittest
from pathlib import Path

CONFIG = Path(__file__).resolve().parents[1] / "deploy/nginx/forgejo-mcp-locations.conf"
ARTIFACT_PATH = "/twirp/github.actions.results.api.v1.ArtifactService/FinalizeArtifact"


def finalize_directives(text):
    """Read the flat exact location; nginx validates complete configuration syntax."""
    text = re.sub(r"#.*", "", text)
    matches = re.findall(r"location\s+=\s+" + re.escape(ARTIFACT_PATH) + r"\s*\{([^{}]*)\}", text)
    if len(matches) != 1:
        raise ValueError("One exact artifact-finalization location is required")
    directives = [line.strip() for line in matches[0].split(";") if line.strip()]
    required = {
        "proxy_pass http://127.0.0.1:3000",
        "proxy_read_timeout 900s",
        "proxy_send_timeout 900s",
        "proxy_set_header Host $host",
        "proxy_set_header X-Real-IP $remote_addr",
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for",
        "proxy_set_header X-Forwarded-Proto https",
    }
    if any(directives.count(value) != 1 for value in required):
        raise ValueError("Artifact finalization requires the Forgejo upstream, transfer timeouts and forwarded headers")


class ArtifactFinalizeRouteTest(unittest.TestCase):
    def test_deployment_routes_finalization_to_forgejo(self):
        finalize_directives(CONFIG.read_text(encoding="utf-8"))

    def test_routing_regressions_are_rejected(self):
        text = CONFIG.read_text(encoding="utf-8")
        cases = [
            text.replace(ARTIFACT_PATH, "/unrelated"),
            text.replace("location = " + ARTIFACT_PATH, "location /twirp/"),
            text + text,
            text.replace("proxy_pass http://127.0.0.1:3000;", "proxy_pass http://127.0.0.1:7080;"),
            text.replace("proxy_read_timeout 900s;", "proxy_read_timeout 60s;"),
            text.replace("proxy_send_timeout 900s;", "proxy_send_timeout 60s;"),
        ]
        for header in ["Host $host", "X-Real-IP $remote_addr", "X-Forwarded-For $proxy_add_x_forwarded_for", "X-Forwarded-Proto https"]:
            cases.append(text.replace("proxy_set_header " + header + ";", ""))
        for index, candidate in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(ValueError):
                finalize_directives(candidate)


class PublicSourceCacheRouteTest(unittest.TestCase):
    def test_cache_exposes_only_the_pinned_public_archive(self):
        root = CONFIG.parents[2]
        lock = json.loads((root / "deploy/forgejo-mode-cas/source.lock.json").read_text())
        name = "forgejo-v" + lock["version"] + "-" + lock["sha256"] + ".tar.gz"
        text = (root / "deploy/nginx/forgejo-source-cache.conf").read_text()
        routes = re.findall(r"location\s+=\s+(\S+)\s*\{", text)
        self.assertEqual(routes, ["/punch-source-cache/" + name])
        self.assertIn("alias /var/lib/punch-upstream-source-cache/" + name + ";", text)
        self.assertIn("limit_except GET { deny all; }", text)
        self.assertNotIn("autoindex", text)
        self.assertNotIn("auth_request off", text)


if __name__ == "__main__":
    unittest.main()
