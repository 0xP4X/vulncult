"""API-key endpoints used by the vulncult CLI and the MCP server."""
from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase

from scanner.models import ApiKey, ComplianceProgramme, Organization
from scanner.regulatory.testing import TEST_FRAMEWORK_ID, registered
from scanner.services import save_run
from scanner.test_ledger import report
from scanner.tests import subscribe

User = get_user_model()


class ApiV1CliTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("dev@acme.test", "dev@acme.test", "p" * 16)
        subscribe(self.user)
        _, self.token = ApiKey.issue(self.user)
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {self.token}"}

    def get(self, path):
        return self.client.get(f"/api/v1/{path}", **self.auth)

    def test_run_list_carries_grade(self):
        save_run(report("run-a", tls="pass"), owner=self.user)
        row = self.get("runs").json()["runs"][0]
        self.assertIn(row["grade"], {"A", "B", "C", "D", "F"})
        self.assertIsInstance(row["score"], int)

    def test_run_detail_carries_posture_and_ledger(self):
        save_run(report("run-a"), owner=self.user)
        data = self.get("runs/run-a").json()
        self.assertIn("grade", data["summary"]["posture"])
        self.assertEqual(data["ledger"]["seq"], 1)

    def test_receipt_is_returned_for_own_run_only(self):
        save_run(report("run-a"), owner=self.user)
        other = User.objects.create_user("o@x.test", "o@x.test", "q" * 16)
        save_run(report("run-b"), owner=other)
        data = self.get("runs/run-a/receipt").json()
        self.assertEqual(data["receipt"]["format"], "vulncult-receipt/v1")
        self.assertEqual(self.get("runs/run-b/receipt").status_code, 404)

    def test_share_creates_public_proof_link(self):
        save_run(report("run-a"), owner=self.user)
        response = self.client.post("/api/v1/runs/run-a/share", data="{}", content_type="application/json", **self.auth)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIn("/verify/", response.json()["entry"]["verify_url"])

    def test_compliance_without_programme_is_404(self):
        self.assertEqual(self.get("compliance").status_code, 404)

    def test_compliance_matrix_for_keys_organization(self):
        org = Organization.objects.get(owner=self.user)
        ComplianceProgramme.objects.create(
            organization=org, framework=TEST_FRAMEWORK_ID, catalogue_version="1.0", tier=2, institution_type="bank"
        )
        with registered():
            data = self.get("compliance").json()
        self.assertEqual(data["tier"], 2)
        self.assertIn("summary", data)

    def test_compliance_on_retired_framework_is_404(self):
        org = Organization.objects.get(owner=self.user)
        ComplianceProgramme.objects.create(
            organization=org, framework="retired-framework", catalogue_version="1", tier=2, institution_type="bank"
        )
        self.assertEqual(self.get("compliance").status_code, 404)

    def test_requires_key(self):
        self.assertEqual(self.client.get("/api/v1/compliance").status_code, 401)


class ExposureApiTests(TestCase):
    """Which of my sites run a version a CVE affects (latest inventory scan per site)."""

    def setUp(self):
        from scanner.test_vulns_alerts import seed_catalogue
        seed_catalogue()
        self.user = User.objects.create_user("ops@acme.test", "ops@acme.test", "p" * 16)
        subscribe(self.user)
        _, token = ApiKey.issue(self.user)
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {token}"}

    def run_for(self, owner, host, server, **kw):
        from scanner.test_vulns_alerts import saved_run
        return saved_run(owner=owner, host=host, server=server, **kw)

    def test_lists_only_own_sites_on_affected_versions(self):
        mine = self.run_for(self.user, "a.acme.test", "Apache/2.4.49")
        self.run_for(self.user, "b.acme.test", "Apache/2.4.58")
        self.run_for(self.user, "c.acme.test", "Apache/2.4.50", days_ago=3)
        self.run_for(self.user, "c.acme.test", "Apache/2.4.60")  # latest scan is patched
        other = User.objects.create_user("x@other.test", "x@other.test", "q" * 16)
        self.run_for(other, "other.test", "Apache/2.4.49")
        response = self.client.get("/api/v1/advisories/CVE-2021-41773/exposure", **self.auth)
        self.assertEqual(response.status_code, 200, response.content)
        data = response.json()
        self.assertEqual(data["cve_id"], "CVE-2021-41773")
        self.assertEqual(len(data["sites"]), 1)
        site = data["sites"][0]
        self.assertEqual(site["hostname"], "a.acme.test")
        self.assertEqual(site["run_id"], mine.id)
        self.assertEqual((site["product"], site["version"], site["fixed_version"]),
                         ("apache_httpd", "2.4.49", "2.4.51"))
        self.assertEqual(site["confidence"], "high")
        self.assertTrue(site["scanned_at"])
        self.assertIn("X-RateLimit-Limit", response)

    def test_requires_full_report_entitlement(self):
        from unittest import mock
        with mock.patch("scanner.api_v1.has_full_report", return_value=False):
            response = self.client.get("/api/v1/advisories/CVE-2021-41773/exposure", **self.auth)
        self.assertEqual(response.status_code, 402)

    def test_unknown_cve_is_404(self):
        self.assertEqual(self.client.get("/api/v1/advisories/CVE-1999-0001/exposure", **self.auth).status_code, 404)

    def test_requires_key(self):
        self.assertEqual(self.client.get("/api/v1/advisories/CVE-2021-41773/exposure").status_code, 401)

    def test_advisory_detail_has_my_sites_for_entitled_user(self):
        self.run_for(self.user, "a.acme.test", "Apache/2.4.49")
        self.client.force_login(self.user)
        data = self.client.get("/api/advisories/CVE-2021-41773").json()
        self.assertEqual([s["hostname"] for s in data["my_sites"]], ["a.acme.test"])

    def test_advisory_detail_omits_my_sites_for_free_and_anonymous(self):
        self.assertNotIn("my_sites", self.client.get("/api/advisories/CVE-2021-41773").json())
        free = User.objects.create_user("free@x.test", "free@x.test", "f" * 16)
        self.run_for(free, "f.test", "Apache/2.4.49")
        self.client.force_login(free)
        self.assertNotIn("my_sites", self.client.get("/api/advisories/CVE-2021-41773").json())
