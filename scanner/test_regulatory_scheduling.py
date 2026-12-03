"""Monthly scans for verified programme assets, re-verified before each run."""
from __future__ import annotations

from datetime import datetime, timezone as dt_timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase

from scanner.domain_verification import VerificationResult
from scanner.models import AssessmentJob, Asset, ComplianceProgramme, Organization, ProgrammeAsset, ScanSchedule
from scanner.regulatory.scheduling import ensure_schedule, remove_schedule
from scanner.scheduler import create_schedule, execute_schedule

User = get_user_model()


class SchedulingTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        org = Organization.objects.create(name="Bank", slug="bank", owner=self.owner)
        programme = ComplianceProgramme.objects.create(organization=org, catalogue_version="2026.03", tier=2, institution_type="bank")
        self.asset = Asset.objects.create(
            owner=self.owner, hostname="bank.test", target="https://bank.test",
            verified_at=datetime(2026, 1, 1, tzinfo=dt_timezone.utc),
        )
        self.link = ProgrammeAsset.objects.create(programme=programme, asset=self.asset)

    def test_ensure_schedule_is_idempotent(self):
        first = ensure_schedule(self.link, actor=self.owner)
        second = ensure_schedule(self.link, actor=self.owner)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(ScanSchedule.objects.count(), 1)
        self.assertEqual((first.frequency, first.profile, first.target), ("monthly", "full", "https://bank.test"))
        self.link.refresh_from_db()
        self.assertEqual(self.link.schedule_id, first.pk)

    def test_ensure_schedule_reactivates_paused(self):
        schedule = ensure_schedule(self.link, actor=self.owner)
        ScanSchedule.objects.filter(pk=schedule.pk).update(status="paused")
        self.assertEqual(ensure_schedule(self.link, actor=self.owner).status, "active")

    def test_remove_schedule(self):
        ensure_schedule(self.link, actor=self.owner)
        remove_schedule(self.link)
        self.assertEqual(ScanSchedule.objects.count(), 0)

    @mock.patch("scanner.scheduler.start_assessment")
    def test_reverify_failure_pauses_schedule(self, start):
        schedule = ensure_schedule(self.link, actor=self.owner)
        with mock.patch("scanner.domain_verification.verify", return_value=VerificationResult(False, "file", "File not found")):
            self.assertIsNone(execute_schedule(schedule))
        schedule.refresh_from_db()
        self.assertEqual(schedule.status, "paused")
        self.assertIn("Domain verification failed", schedule.last_error)
        self.assertFalse(AssessmentJob.objects.exists())
        start.assert_not_called()

    @mock.patch("scanner.scheduler.start_assessment")
    def test_reverify_success_runs(self, start):
        schedule = ensure_schedule(self.link, actor=self.owner)
        with mock.patch("scanner.domain_verification.verify", return_value=VerificationResult(True, "dns", "ok")):
            job = execute_schedule(schedule)
        self.assertIsNotNone(job)
        start.assert_called_once()

    @mock.patch("scanner.scheduler.start_assessment")
    def test_non_programme_schedules_unchanged(self, start):
        schedule = create_schedule(self.owner, "https://other.test", frequency="weekly")
        with mock.patch("scanner.domain_verification.verify") as verify:
            self.assertIsNotNone(execute_schedule(schedule))
        verify.assert_not_called()
