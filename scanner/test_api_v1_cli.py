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
