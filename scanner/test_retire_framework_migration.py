"""Migration 0042: schedules of programmes on a retired framework are paused; no rows are deleted."""
from __future__ import annotations

import importlib
from datetime import datetime, timezone as dt_timezone

from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import TestCase

from scanner.models import Asset, ComplianceProgramme, Organization, ProgrammeAsset, RegisterEntry
from scanner.regulatory.testing import TEST_FRAMEWORK_ID
from scanner.scheduler import create_schedule

migration = importlib.import_module("scanner.migrations.0042_retire_regional_framework")
User = get_user_model()


class RetireFrameworkMigrationTests(TestCase):
    def programme_with_schedule(self, slug, framework):
        owner = User.objects.create_user(f"{slug}@x.test", f"{slug}@x.test", "x" * 16)
        org = Organization.objects.create(name=slug.title(), slug=slug, owner=owner)
        programme = ComplianceProgramme.objects.create(
            organization=org, framework=framework, catalogue_version="1", tier=2, institution_type="bank"
        )
        RegisterEntry.objects.create(programme=programme, ref="1", status="implemented")
        asset = Asset.objects.create(
            owner=owner, hostname=f"{slug}.test", target=f"https://{slug}.test",
            verified_at=datetime(2026, 1, 1, tzinfo=dt_timezone.utc),
        )
        schedule = create_schedule(owner, f"https://{slug}.test", frequency="monthly", profile="full")
        ProgrammeAsset.objects.create(programme=programme, asset=asset, schedule=schedule)
        return schedule

    def test_retired_programme_schedules_are_paused_and_nothing_is_deleted(self):
        retired = self.programme_with_schedule("old", migration.RETIRED_FRAMEWORK_IDS[0])
        kept = self.programme_with_schedule("new", TEST_FRAMEWORK_ID)
        unrelated = create_schedule(User.objects.get(email="new@x.test"), "https://other.test", frequency="weekly")

        migration.pause_retired_schedules(apps, None)

        retired.refresh_from_db()
        kept.refresh_from_db()
        unrelated.refresh_from_db()
        self.assertEqual(retired.status, "paused")
        self.assertEqual(retired.last_error, "Compliance framework retired.")
        self.assertEqual(kept.status, "active")
        self.assertEqual(unrelated.status, "active")
        self.assertEqual(ComplianceProgramme.objects.count(), 2)
        self.assertEqual(ProgrammeAsset.objects.count(), 2)
        self.assertEqual(RegisterEntry.objects.count(), 2)

    def test_retired_ids_are_opaque_strings(self):
        self.assertTrue(migration.RETIRED_FRAMEWORK_IDS)
        self.assertTrue(all(isinstance(i, str) for i in migration.RETIRED_FRAMEWORK_IDS))
