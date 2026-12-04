"""A long but healthy catalogue sync is never treated as interrupted."""
from __future__ import annotations

from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from scanner import daily
from scanner.models import CatalogueSync
from scanner.vulns import sync as sync_module


class HeartbeatRecoveryTests(TestCase):
    def setUp(self):
        daily._recovered = False

    def row(self, *, started_hours_ago, beat_minutes_ago=None):
        now = timezone.now()
        return CatalogueSync.objects.create(
            status=CatalogueSync.Status.RUNNING,
            started_at=now - timedelta(hours=started_hours_ago),
            heartbeat_at=None if beat_minutes_ago is None else now - timedelta(minutes=beat_minutes_ago),
        )

    def test_long_running_sync_with_recent_heartbeat_is_left_alone(self):
        live = self.row(started_hours_ago=6, beat_minutes_ago=1)
        daily.recover_interrupted(now=timezone.now(), day=timezone.now().date())
        live.refresh_from_db()
        self.assertEqual(live.status, CatalogueSync.Status.RUNNING)

    def test_sync_whose_heartbeat_stopped_is_failed(self):
        dead = self.row(started_hours_ago=1, beat_minutes_ago=30)
        daily.recover_interrupted(now=timezone.now(), day=timezone.now().date())
        dead.refresh_from_db()
        self.assertEqual(dead.status, CatalogueSync.Status.FAILED)

    def test_old_row_without_any_heartbeat_is_failed(self):
        dead = self.row(started_hours_ago=1)
        daily.recover_interrupted(now=timezone.now(), day=timezone.now().date())
        dead.refresh_from_db()
        self.assertEqual(dead.status, CatalogueSync.Status.FAILED)

    def test_sync_catalogue_beats_while_running(self):
        def slow_kev(fetch):
            row = CatalogueSync.objects.get(status=CatalogueSync.Status.RUNNING)
            self.assertIsNotNone(row.heartbeat_at)
            return 0

        orig = sync_module.sync_kev
        sync_module.sync_kev = slow_kev
        try:
            sync_module.sync_catalogue(fetch=lambda *a, **k: {}, sources=["kev"], heartbeat_interval=0.05)
        finally:
            sync_module.sync_kev = orig
