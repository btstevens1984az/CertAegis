"""Core CertAegis quality checks."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Isolate data directory before importing application modules that read config.
_TMP = tempfile.TemporaryDirectory()
os.environ["CERTAEGIS_DATA_DIR"] = _TMP.name
os.environ["CERTAEGIS_LAB_MODE"] = "true"

from certaegis.crypto import ari_window, hash_password, issue_lab_certificate, verify_password  # noqa: E402
from certaegis.db import init_db  # noqa: E402
from certaegis.inventory import dashboard_stats, deploy_certificate, issue_certificate, list_certificates, renew_certificate  # noqa: E402
from certaegis.rbac import has_permission, roles_from_ad_groups  # noqa: E402
from certaegis.scheduler import due_for_renewal  # noqa: E402


class CertAegisCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        Path(_TMP.name).mkdir(parents=True, exist_ok=True)
        init_db()

    def test_password_hash_roundtrip(self) -> None:
        stored = hash_password("correct-horse")
        self.assertTrue(verify_password("correct-horse", stored))
        self.assertFalse(verify_password("wrong", stored))

    def test_ad_group_gate_denies_without_access_group(self) -> None:
        roles = roles_from_ad_groups(["CN=Domain Users,CN=Users,DC=corp,DC=local"], "CERTAEGIS-Users")
        self.assertEqual(roles, [])

    def test_ad_group_maps_pki_admin(self) -> None:
        roles = roles_from_ad_groups(
            [
                "CN=CERTAEGIS-Users,OU=Groups,DC=corp,DC=local",
                "CN=CERTAEGIS-PKIAdmins,OU=Groups,DC=corp,DC=local",
            ],
            "CERTAEGIS-Users",
        )
        self.assertIn("pki_admin", roles)
        self.assertTrue(has_permission(roles, "certs.renew"))
        self.assertFalse(has_permission(["viewer"], "certs.renew"))

    def test_lab_issue_renew_deploy(self) -> None:
        issued = issue_lab_certificate("app.lab.local", ["app.lab.local", "www.lab.local"], days=20)
        self.assertIn("BEGIN CERTIFICATE", issued["certificate_pem"])
        cert = issue_certificate(
            {"common_name": "app.lab.local", "sans": ["app.lab.local"], "team": "Web", "days": 12},
            "tester",
        )
        self.assertEqual(cert["common_name"], "app.lab.local")
        renewed = renew_certificate(cert["id"], "tester")
        self.assertGreaterEqual(renewed["days_left"], 80)
        results = deploy_certificate(cert["id"], "tester")
        self.assertIsInstance(results, list)
        stats = dashboard_stats()
        self.assertGreaterEqual(stats["total"], 1)
        self.assertTrue(list_certificates())

    def test_ari_window_and_due_logic(self) -> None:
        now = datetime.now(timezone.utc)
        window = ari_window(now - timedelta(days=60), now + timedelta(days=30), now=now)
        self.assertIn("suggested_start", window)
        self.assertTrue(due_for_renewal({"auto_renew": 1, "status": "active", "days_left": 10}))
        self.assertFalse(due_for_renewal({"auto_renew": 0, "status": "active", "days_left": 3}))


if __name__ == "__main__":
    unittest.main()
