#!/usr/bin/env python3
"""Guard the scheduled dependency-update workflow against silent credential and trust expiry."""
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".forgejo/workflows/dependency-updates.yml"
INTERMEDIATE_FINGERPRINT = (
    "sha256 Fingerprint=CB:A6:94:A4:AB:BA:22:8A:31:EA:F5:1E:B2:20:CF:DD:AC:69:30:"
    "BF:D5:40:43:B7:18:34:50:F0:21:5F:44:96"
)


class DependencyUpdatesWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_uses_ephemeral_actions_token(self):
        self.assertIn("RENOVATE_TOKEN: ${{ forgejo.token }}", self.text)
        self.assertNotIn("secrets.RENOVATE_TOKEN", self.text)
        self.assertIn('RENOVATE_IGNORE_PR_AUTHOR: "true"', self.text)

    def test_derives_current_forgejo_trust(self):
        self.assertIn("openssl s_client -showcerts -connect forgejo.lan:443", self.text)
        self.assertIn(INTERMEDIATE_FINGERPRINT, self.text)
        self.assertNotIn("INTERNAL_ROOT_CA_PEM", self.text)
        self.assertIn("NODE_EXTRA_CA_CERTS=${bundle}", self.text)
        self.assertIn("GIT_SSL_CAINFO=${bundle}", self.text)

    def test_checks_the_credential_before_renovate(self):
        self.assertIn("Verify Renovate API credential", self.text)
        self.assertIn("${RENOVATE_ENDPOINT}/user", self.text)
        self.assertIn('test "${status}" = "200"', self.text)

    def test_stays_scheduled_and_dispatchable(self):
        self.assertIn("schedule:", self.text)
        self.assertIn('cron: "17 3 * * 1"', self.text)
        self.assertIn("workflow_dispatch:", self.text)


if __name__ == "__main__":
    unittest.main()
