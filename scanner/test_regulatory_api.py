"""Compliance programme API: roles, org scoping, validation and auditing."""
from __future__ import annotations

import json
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase

from scanner.domain_verification import VerificationResult
from scanner.models import (
    AuditLog,
    ComplianceProgramme,
    Organization,
    OrganizationMembership,
    ProgrammeAsset,
    RegisterEntry,
    ScanSchedule,
)
from scanner.regulatory.testing import MONITORING, TEST_FRAMEWORK, TEST_FRAMEWORK_ID, TestFrameworkMixin
from scanner.tests import subscribe

User = get_user_model()


class RegulatoryApiTests(TestFrameworkMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.owner = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        subscribe(self.owner)
        self.org = Organization.objects.get(owner=self.owner)

    def member(self, email, role):
        user = User.objects.create_user(email, email, "y" * 16)
        OrganizationMembership.objects.create(organization=self.org, user=user, role=role, status="active")
        return user

    def call(self, user, method, path, body=None):
        client = self.client_class()
        client.force_login(user)
        kwargs = {"content_type": "application/json"}
        if body is not None:
            kwargs["data"] = json.dumps(body)
        return getattr(client, method)(f"/api/compliance/{path}", **kwargs), client

    def create_programme(self, tier=2):
        response, _ = self.call(self.owner, "post", "programme", {"framework": TEST_FRAMEWORK_ID, "tier": tier, "institution_type": "bank"})
        self.assertEqual(response.status_code, 201, response.content)
        return ComplianceProgramme.objects.get(organization=self.org)

    def test_requires_sign_in(self):
        self.assertEqual(self.client.get("/api/compliance/programme").status_code, 401)

    def test_frameworks_listed(self):
        response, _ = self.call(self.owner, "get", "frameworks")
        fw = response.json()["frameworks"][0]
        self.assertEqual(fw["id"], TEST_FRAMEWORK_ID)
        self.assertEqual(sorted(fw["tiers"]), ["1", "2", "3", "4", "5"])

    def test_owner_creates_programme_and_reads_matrix(self):
        response, _ = self.call(self.owner, "get", "programme")
        self.assertIsNone(response.json()["programme"])
        self.create_programme()
        matrix, _ = self.call(self.owner, "get", "matrix")
        self.assertEqual(len(matrix.json()["rows"]), len(TEST_FRAMEWORK.requirements))

    def test_invalid_tier_rejected(self):
        response, _ = self.call(self.owner, "post", "programme", {"framework": TEST_FRAMEWORK_ID, "tier": 9, "institution_type": "bank"})
        self.assertEqual(response.status_code, 400)

    def test_free_plan_cannot_create(self):
        free = User.objects.create_user("free@x.test", "free@x.test", "z" * 16)
        response, _ = self.call(free, "post", "programme", {"framework": TEST_FRAMEWORK_ID, "tier": 2, "institution_type": "bank"})
        self.assertIn(response.status_code, (402, 403))

    def test_member_cannot_change_tier_but_can_edit_register(self):
        self.create_programme()
        member = self.member("m@bank.test", "member")
        response, _ = self.call(member, "patch", "programme", {"tier": 1})
        self.assertEqual(response.status_code, 403)
        response, _ = self.call(member, "patch", f"register/{MONITORING}", {"status": "implemented", "notes": "SIEM live"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(RegisterEntry.objects.get(ref=MONITORING).status, "implemented")

    def test_viewer_read_only(self):
        self.create_programme()
        viewer = self.member("v@bank.test", "viewer")
        self.assertEqual(self.call(viewer, "get", "matrix")[0].status_code, 200)
        self.assertEqual(self.call(viewer, "patch", f"register/{MONITORING}", {"status": "implemented"})[0].status_code, 403)

    def test_unknown_ref_and_bad_status_rejected(self):
        self.create_programme()
        self.assertEqual(self.call(self.owner, "patch", "register/999", {"status": "implemented"})[0].status_code, 400)
        self.assertEqual(self.call(self.owner, "patch", f"register/{MONITORING}", {"status": "done"})[0].status_code, 400)

    def test_programme_scoped_to_current_org(self):
        self.create_programme()
        other_owner = User.objects.create_user("o@other.test", "o@other.test", "q" * 16)
        other = Organization.objects.create(name="Other", slug="other", owner=other_owner)
        OrganizationMembership.objects.create(organization=other, user=self.owner, role="member", status="active")
        _, client = self.call(self.owner, "get", "programme")
        client.post(f"/api/organizations/{other.id}/switch", data="{}", content_type="application/json")
        self.assertIsNone(client.get("/api/compliance/programme").json()["programme"])

    def test_asset_add_verify_and_remove(self):
        programme = self.create_programme()
        response, client = self.call(self.owner, "post", "assets", {"target": "https://bank.test"})
        self.assertEqual(response.status_code, 201, response.content)
        link_id = response.json()["asset"]["id"]
        self.assertIn("dns", response.json()["asset"]["instructions"])
        with mock.patch("scanner.domain_verification.verify", return_value=VerificationResult(True, "dns", "ok")):
            verified = client.post(f"/api/compliance/assets/{link_id}/verify", data="{}", content_type="application/json")
        self.assertTrue(verified.json()["result"]["ok"])
        self.assertEqual(ScanSchedule.objects.count(), 1)
        self.assertEqual(client.delete(f"/api/compliance/assets/{link_id}").status_code, 200)
        self.assertFalse(ProgrammeAsset.objects.filter(programme=programme).exists())
        self.assertEqual(ScanSchedule.objects.count(), 0)

    def test_failed_verification_creates_no_schedule(self):
        self.create_programme()
        response, client = self.call(self.owner, "post", "assets", {"target": "https://bank.test"})
        link_id = response.json()["asset"]["id"]
        with mock.patch("scanner.domain_verification.verify", return_value=VerificationResult(False, "file", "nope")):
            client.post(f"/api/compliance/assets/{link_id}/verify", data="{}", content_type="application/json")
        self.assertEqual(ScanSchedule.objects.count(), 0)

    def test_mutations_are_audited(self):
        self.create_programme()
        self.call(self.owner, "patch", "programme", {"tier": 1})
        self.call(self.owner, "patch", f"register/{MONITORING}", {"status": "in_progress"})
        self.assertGreaterEqual(AuditLog.objects.filter(action=AuditLog.Action.SETTING_CHANGED).count(), 3)

    # Review fixes ---------------------------------------------------------
    def add_verified_asset(self):
        self.create_programme()
        response, client = self.call(self.owner, "post", "assets", {"target": "https://bank.test"})
        link_id = response.json()["asset"]["id"]
        with mock.patch("scanner.domain_verification.verify", return_value=VerificationResult(True, "dns", "ok")):
            client.post(f"/api/compliance/assets/{link_id}/verify", data="{}", content_type="application/json")
        return link_id, client

    def test_failed_manual_recheck_pauses_schedule(self):
        link_id, client = self.add_verified_asset()
        with mock.patch("scanner.domain_verification.verify", return_value=VerificationResult(False, "file", "gone")):
            client.post(f"/api/compliance/assets/{link_id}/verify", data="{}", content_type="application/json")
        self.assertEqual(ScanSchedule.objects.get().status, "paused")

    def test_transient_manual_recheck_keeps_schedule(self):
        link_id, client = self.add_verified_asset()
        flaky = VerificationResult(False, "file", "timeout", transient=True)
        with mock.patch("scanner.domain_verification.verify", return_value=flaky):
            client.post(f"/api/compliance/assets/{link_id}/verify", data="{}", content_type="application/json")
        self.assertEqual(ScanSchedule.objects.get().status, "active")

    def test_programme_asset_cannot_be_deleted_from_personal_assets(self):
        link_id, client = self.add_verified_asset()
        asset_id = ProgrammeAsset.objects.get(pk=link_id).asset_id
        response = client.post(f"/api/account/assets/{asset_id}/delete", data="{}", content_type="application/json")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertEqual(ScanSchedule.objects.count(), 1)

    def test_mutation_for_another_organization_is_rejected(self):
        programme = self.create_programme()
        _, client = self.call(self.owner, "get", "programme")
        stale = client.patch(
            f"/api/compliance/register/{MONITORING}", data='{"status": "implemented"}', content_type="application/json",
            HTTP_X_VULNCULT_ORG=str(programme.organization_id + 999),
        )
        self.assertEqual(stale.status_code, 409)
        self.assertFalse(RegisterEntry.objects.exists())
        ok = client.patch(
            f"/api/compliance/register/{MONITORING}", data='{"status": "implemented"}', content_type="application/json",
            HTTP_X_VULNCULT_ORG=str(programme.organization_id),
        )
        self.assertEqual(ok.status_code, 200)

    def test_programme_response_names_its_organization(self):
        programme = self.create_programme()
        response, _ = self.call(self.owner, "get", "programme")
        self.assertEqual(response.json()["organization_id"], programme.organization_id)

    def test_bad_owner_id_is_400_and_creates_nothing(self):
        self.create_programme()
        response, _ = self.call(self.owner, "patch", f"register/{MONITORING}", {"owner_id": "abc"})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(RegisterEntry.objects.exists())

    def test_boolean_tier_rejected(self):
        self.create_programme()
        response, _ = self.call(self.owner, "patch", "programme", {"tier": True})
        self.assertEqual(response.status_code, 400)


class NoFrameworksApiTests(TestCase):
    """With no frameworks registered the feature is inert, never broken."""

    def setUp(self):
        self.owner = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        subscribe(self.owner)
        self.org = Organization.objects.get(owner=self.owner)
        self.client.force_login(self.owner)

    def post_programme(self, body):
        return self.client.post("/api/compliance/programme", data=json.dumps(body), content_type="application/json")

    def retired_programme(self):
        return ComplianceProgramme.objects.create(
            organization=self.org, framework="retired-framework", catalogue_version="1", tier=2, institution_type="bank"
        )

    def test_frameworks_list_is_empty(self):
        self.assertEqual(self.client.get("/api/compliance/frameworks").json(), {"frameworks": []})

    def test_create_without_framework_is_rejected(self):
        response = self.post_programme({"tier": 2, "institution_type": "bank"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "This framework is not available.")
        self.assertFalse(ComplianceProgramme.objects.exists())

    def test_create_with_unknown_framework_is_rejected(self):
        response = self.post_programme({"framework": "retired-framework", "tier": 2, "institution_type": "bank"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "This framework is not available.")

    def test_programme_on_retired_framework_reads_as_none(self):
        self.retired_programme()
        response = self.client.get("/api/compliance/programme")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["programme"])
        self.assertEqual(self.client.get("/api/compliance/matrix").status_code, 404)
        self.assertEqual(self.client.get("/api/compliance/assets").status_code, 404)
        patch = self.client.patch("/api/compliance/register/1", data='{"status": "implemented"}', content_type="application/json")
        self.assertEqual(patch.status_code, 404)
        settings = self.client.patch("/api/compliance/programme", data='{"tier": 1}', content_type="application/json")
        self.assertEqual(settings.status_code, 404)
        self.assertFalse(RegisterEntry.objects.exists())

    def test_create_when_retired_programme_exists_is_a_conflict_not_a_crash(self):
        self.retired_programme()
        with mock.patch.dict("scanner.regulatory.catalogue.FRAMEWORKS", {TEST_FRAMEWORK_ID: TEST_FRAMEWORK}):
            response = self.post_programme({"framework": TEST_FRAMEWORK_ID, "tier": 2, "institution_type": "bank"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(ComplianceProgramme.objects.count(), 1)
