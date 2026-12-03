"""Coverage matrix: honest status from verified-asset evidence plus the register."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone as dt_timezone

from django.contrib.auth import get_user_model
from django.test import TestCase

from scanner.models import (
    Asset,
    ComplianceProgramme,
    Organization,
    OrganizationMembership,
    ProgrammeAsset,
    RegisterEntry,
    Run,
)
from scanner.regulatory.coverage import coverage_matrix, evidence_runs
from scanner.regulatory.testing import (
    CONFIGURATION, MONITORING, PENTEST, SCANNING, TEST_FRAMEWORK, TEST_FRAMEWORK_ID, WEB_TESTING, WEBSITE,
    TestFrameworkMixin,
)
from verifier import PROFILES

FULL = tuple(PROFILES["full"])

User = get_user_model()
AS_OF = date(2026, 12, 3)


class CoverageTests(TestFrameworkMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.owner = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        self.org = Organization.objects.create(name="Bank", slug="bank", owner=self.owner)
        OrganizationMembership.objects.create(organization=self.org, user=self.owner, role="owner", status="active")
        self.programme = ComplianceProgramme.objects.create(
            organization=self.org, framework=TEST_FRAMEWORK_ID, catalogue_version="1.0", tier=1, institution_type="bank"
        )
        self.asset = self.add_asset("bank.test", verified=True)
        self.n = 0

    def add_asset(self, host, *, verified):
        asset = Asset.objects.create(
            owner=self.owner, hostname=host, target=f"https://{host}",
            verified_at=datetime(2026, 1, 1, tzinfo=dt_timezone.utc) if verified else None,
        )
        ProgrammeAsset.objects.create(programme=self.programme, asset=asset)
        return asset

    def make_run(self, *, days_ago, host="bank.test", owner=None, profile="full", modules=FULL, checks=None):
        self.n += 1
        created = datetime(2026, 12, 3, 9, tzinfo=dt_timezone.utc) - timedelta(days=days_ago)
        return Run.objects.create(
            id=f"run-{self.n}", owner=owner or self.owner, target=f"https://{host}", created_at=created,
            profile=profile, modules=list(modules),
            report={"id": f"run-{self.n}", "checks": checks if checks is not None else [{"id": "tls", "status": "pass", "severity": "info"}]},
        )

    def row(self, ref, matrix=None):
        matrix = matrix or coverage_matrix(self.programme, as_of=AS_OF)
        return next(r for r in matrix["rows"] if r["ref"] == ref)

    def test_current_due_soon_overdue(self):
        self.make_run(days_ago=5)
        self.assertEqual(self.row(SCANNING)["automated_status"], "current")
        Run.objects.all().delete()
        self.make_run(days_ago=25)
        self.assertEqual(self.row(SCANNING)["automated_status"], "due_soon")
        Run.objects.all().delete()
        self.make_run(days_ago=40)
        self.assertEqual(self.row(SCANNING)["automated_status"], "overdue")

    def test_next_due_is_last_evidence_plus_interval(self):
        self.make_run(days_ago=5)
        row = self.row(SCANNING)
        self.assertEqual(row["next_due"], date(2026, 11, 28) + timedelta(days=30))
        self.assertEqual(row["last_evidence_run_id"], "run-1")

    def test_no_evidence_when_no_runs(self):
        self.assertEqual(self.row(SCANNING)["automated_status"], "no_evidence")

    def test_not_scheduled_when_frequency_pending(self):
        self.programme.tier = 3
        self.programme.save()
        self.make_run(days_ago=5)
        row = self.row(SCANNING)
        self.assertEqual(row["automated_status"], "not_scheduled")
        self.assertTrue(row["frequency_pending"])
        self.assertIsNone(row["frequency_days"])

    def test_module_mapping(self):
        self.make_run(days_ago=5, profile="web", modules=("tls", "headers"))
        self.assertEqual(self.row(SCANNING)["automated_status"], "no_evidence")  # not a full profile
        self.assertEqual(self.row(CONFIGURATION)["automated_status"], "current")      # tls + headers map to the configuration review

    def test_unverified_asset_runs_are_ignored(self):
        self.add_asset("shadow.test", verified=False)
        self.make_run(days_ago=5, host="shadow.test")
        self.assertEqual(self.row(SCANNING)["automated_status"], "no_evidence")

    def test_runs_by_non_members_are_ignored(self):
        stranger = User.objects.create_user("x@else.test", "x@else.test", "y" * 16)
        self.make_run(days_ago=5, owner=stranger)
        self.assertEqual(evidence_runs(self.programme), [])

    def test_incomplete_runs_do_not_count(self):
        self.make_run(days_ago=5, checks=[{"id": "access_control", "status": "unknown", "severity": "info"}])
        self.assertEqual(self.row(SCANNING)["automated_status"], "no_evidence")

    def test_register_status_shown_for_programme_rows(self):
        RegisterEntry.objects.create(programme=self.programme, ref=MONITORING, status="implemented", approved_on=date(2026, 11, 1))
        row = self.row(MONITORING)
        self.assertEqual(row["register_status"], "implemented")
        self.assertIsNone(row["automated_status"])
        self.assertEqual(row["approved_on"], date(2026, 11, 1))

    def test_tier_change_changes_due_dates(self):
        self.make_run(days_ago=5)
        tier1 = self.row(SCANNING)["next_due"]
        self.programme.tier = 4
        self.programme.save()
        self.assertEqual(self.row(SCANNING)["next_due"] - tier1, timedelta(days=182 - 30))

    def test_summary_counts_and_order(self):
        self.make_run(days_ago=5)
        matrix = coverage_matrix(self.programme, as_of=AS_OF)
        total = len(TEST_FRAMEWORK.requirements)
        self.assertEqual(len(matrix["rows"]), total)
        self.assertEqual([r["ref"] for r in matrix["rows"]], ["1", "2", "3", "10", "11", "12", "13", "14"])  # numeric order
        self.assertEqual(matrix["summary"]["total"], total)
        self.assertGreaterEqual(matrix["summary"]["current"], 1)
        self.assertEqual(matrix["summary"]["register"]["not_started"], total)
        self.assertEqual(matrix["framework"]["id"], TEST_FRAMEWORK_ID)
        self.assertEqual(matrix["tier"], 1)

    # Review fixes ---------------------------------------------------------
    def test_free_profile_run_is_not_web_testing_evidence(self):
        self.make_run(days_ago=5, profile="free", modules=("headers", "cookies"))
        self.assertEqual(self.row(WEB_TESTING)["automated_status"], "no_evidence")
        self.assertEqual(self.row(WEBSITE)["automated_status"], "no_evidence")

    def test_single_module_run_is_not_pentest_or_full_scan_evidence(self):
        self.make_run(days_ago=5, profile="full", modules=("web_vulns",))
        self.assertEqual(self.row(PENTEST)["automated_status"], "no_evidence")
        self.assertEqual(self.row(SCANNING)["automated_status"], "no_evidence")

    def test_run_with_no_checks_is_not_evidence(self):
        self.make_run(days_ago=5, checks=[])
        self.assertEqual(self.row(SCANNING)["automated_status"], "no_evidence")

    def test_older_complete_run_still_counts_after_weak_new_one(self):
        self.make_run(days_ago=20)
        self.make_run(days_ago=1, profile="free", modules=("headers",))
        self.assertEqual(self.row(SCANNING)["last_evidence_run_id"], "run-1")

    def test_matrix_query_count_is_bounded(self):
        for i in range(30):
            self.make_run(days_ago=i + 1, host="unrelated.test")
        self.make_run(days_ago=2)
        for i in range(5):
            self.make_run(days_ago=3 + i)  # older runs of the same host
        from unittest import mock
        from scanner.regulatory import coverage

        with mock.patch.object(coverage, "assess", wraps=coverage.assess) as graded:
            coverage_matrix(self.programme, as_of=AS_OF)
        self.assertEqual(graded.call_count, 1)  # stops at the newest qualifying run; skips other hosts
