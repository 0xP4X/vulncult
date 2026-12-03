"""Catalogue, sync and alert models for CVE intelligence."""
from datetime import date

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase
from django.utils import timezone

from scanner.models import (
    Advisory,
    AffectedRange,
    CatalogueSync,
    DailyTaskRun,
    ExposureAlert,
    WebhookSubscription,
)


class CatalogueModelTests(TestCase):
    def setUp(self):
        self.advisory = Advisory.objects.create(cve_id="CVE-2099-1000", title="Test advisory")

    def test_affected_range_unique(self):
        fields = dict(
            advisory=self.advisory,
            product_key="nginx",
            version_start="1.0.0",
            version_end="1.25.4",
            source="nvd",
        )
        AffectedRange.objects.create(**fields)
        # Same bounds from another source, or with a different inclusivity, are distinct rows.
        AffectedRange.objects.create(**{**fields, "source": "osv"})
        AffectedRange.objects.create(**{**fields, "end_inclusive": True})
        self.assertEqual(self.advisory.ranges.count(), 3)
        with self.assertRaises(IntegrityError), transaction.atomic():
            AffectedRange.objects.create(**fields)

    def test_affected_range_defaults(self):
        row = AffectedRange.objects.create(advisory=self.advisory, product_key="php", source="osv")
        self.assertTrue(row.start_inclusive)
        self.assertFalse(row.end_inclusive)
        self.assertEqual((row.version_start, row.version_end, row.fixed_version), ("", "", ""))

    def test_exposure_alert_unique_per_owner_host_cve(self):
        owner = get_user_model().objects.create_user(username="owner", email="owner@example.com")
        ExposureAlert.objects.create(
            owner=owner, hostname="example.com", advisory=self.advisory, reason="kev"
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            ExposureAlert.objects.create(
                owner=owner, hostname="example.com", advisory=self.advisory, reason="epss"
            )

    def test_daily_task_run_claims_once_per_day(self):
        DailyTaskRun.objects.create(name="catalogue_sync", day=date(2026, 12, 3))
        DailyTaskRun.objects.create(name="catalogue_sync", day=date(2026, 12, 4))
        with self.assertRaises(IntegrityError), transaction.atomic():
            DailyTaskRun.objects.create(name="catalogue_sync", day=date(2026, 12, 3))

    def test_latest_ok_returns_newest_successful_sync(self):
        self.assertIsNone(CatalogueSync.latest_ok())
        now = timezone.now()
        older = CatalogueSync.objects.create(
            started_at=now - timezone.timedelta(days=2), status=CatalogueSync.Status.OK
        )
        CatalogueSync.objects.create(
            started_at=now - timezone.timedelta(days=1), status=CatalogueSync.Status.FAILED
        )
        CatalogueSync.objects.create(started_at=now, status=CatalogueSync.Status.RUNNING)
        self.assertEqual(CatalogueSync.latest_ok(), older)

    def test_vulnerability_alert_event_type(self):
        self.assertEqual(WebhookSubscription.EventType.VULNERABILITY_ALERT, "vulnerability_alert")

    def test_with_checks_counts_only_linked_advisories(self):
        Advisory.objects.create(cve_id="CVE-2099-1001", title="Linked", check_id="x")
        Advisory.objects.create(cve_id="CVE-2099-1002", title="Unlinked", check_id="")
        response = self.client.get("/api/advisories")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["stats"]["with_checks"], 1)
