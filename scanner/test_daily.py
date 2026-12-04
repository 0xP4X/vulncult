"""Daily task wiring: catalogue sync then exposure alerts, once per UTC day."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from scanner import daily
from scanner.models import CatalogueSync, DailyTaskRun, ScanSchedule

DAY = datetime(2026, 12, 3, 4, 0, tzinfo=dt_timezone.utc)


def finished_sync(status="ok", changed=(), **fields):
    row = CatalogueSync.objects.create(
        status=status, finished_at=timezone.now(), counts=fields.get("counts", {"kev": 1}),
        errors=fields.get("errors", {}),
    )
    row.changed = set(changed)
    return row


class RunDailyTasksTests(TestCase):
    def setUp(self):
        daily._recovered = False
        patcher = mock.patch("scanner.daily.sync_catalogue", side_effect=lambda **kw: finished_sync())
        self.sync = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch("scanner.daily.evaluate_alerts", return_value=0)
        self.alerts = patcher.start()
        self.addCleanup(patcher.stop)

    def test_runs_once_per_day(self):
        self.assertTrue(daily.run_daily_tasks(now=DAY, background=False))
        self.assertFalse(daily.run_daily_tasks(now=DAY + timedelta(hours=5), background=False))
        self.sync.assert_called_once()
        self.assertEqual(DailyTaskRun.objects.filter(name="vuln_catalogue").count(), 1)

    def test_next_day_runs_again(self):
        self.assertTrue(daily.run_daily_tasks(now=DAY, background=False))
        self.assertTrue(daily.run_daily_tasks(now=DAY + timedelta(days=1), background=False))
        self.assertEqual(self.sync.call_count, 2)
        self.assertEqual(
            sorted(DailyTaskRun.objects.values_list("day", flat=True)),
            [DAY.date(), (DAY + timedelta(days=1)).date()],
        )

    def test_day_is_utc(self):
        late_evening_west = datetime(2026, 12, 3, 23, 30, tzinfo=dt_timezone(timedelta(hours=-5)))
        daily.run_daily_tasks(now=late_evening_west, background=False)
        self.assertEqual(DailyTaskRun.objects.get().day, datetime(2026, 12, 4).date())

    def test_sync_exception_is_contained(self):
        def crash(**kwargs):
            kwargs["on_start"](CatalogueSync.objects.create(status=CatalogueSync.Status.RUNNING))
            raise RuntimeError("boom")

        self.sync.side_effect = crash
        with self.assertLogs("scanner.daily", "ERROR"):
            self.assertTrue(daily.run_daily_tasks(now=DAY, background=False))
        self.assertFalse(CatalogueSync.objects.filter(status="running").exists())
        row = CatalogueSync.objects.get()
        self.assertEqual(row.status, "failed")
        self.assertIsNotNone(row.finished_at)
        self.assertIn("RuntimeError: boom", str(row.errors))
        self.alerts.assert_not_called()

    def test_in_process_failure_fails_only_its_own_row(self):
        manual = CatalogueSync.objects.create(status=CatalogueSync.Status.RUNNING)  # a manual sync running

        def crash(**kwargs):
            kwargs["on_start"](CatalogueSync.objects.create(status=CatalogueSync.Status.RUNNING))
            raise RuntimeError("boom")

        self.sync.side_effect = crash
        with self.assertLogs("scanner.daily", "ERROR"):
            daily.run_daily_tasks(now=DAY, background=False)
        manual.refresh_from_db()
        self.assertEqual(manual.status, "running")
        self.assertEqual(CatalogueSync.objects.filter(status="failed").count(), 1)

    def test_claim_failure_never_raises(self):
        with mock.patch.object(DailyTaskRun.objects, "get_or_create", side_effect=RuntimeError("db down")):
            with self.assertLogs("scanner.daily", "ERROR"):
                self.assertFalse(daily.run_daily_tasks(now=DAY, background=False))
        self.sync.assert_not_called()

    def test_alert_exception_is_contained(self):
        finished_sync()  # an earlier successful sync
        self.sync.side_effect = lambda **kw: finished_sync(changed={"CVE-2026-0001"})
        self.alerts.side_effect = RuntimeError("smtp")
        with self.assertLogs("scanner.daily", "ERROR"):
            self.assertTrue(daily.run_daily_tasks(now=DAY, background=False))

    def test_first_ever_sync_skips_alerts(self):
        self.sync.side_effect = lambda **kw: finished_sync(changed={"CVE-2026-0001"})
        with self.assertLogs("scanner.daily", "INFO") as logs:
            daily.run_daily_tasks(now=DAY, background=False)
        self.alerts.assert_not_called()
        self.assertIn("first catalogue sync", "\n".join(logs.output))

    def test_later_sync_alerts_on_changed_cves(self):
        CatalogueSync.objects.create(status="partial", finished_at=timezone.now() - timedelta(days=1))
        self.sync.side_effect = lambda **kw: finished_sync(changed={"CVE-2026-0001", "CVE-2026-0002"})
        daily.run_daily_tasks(now=DAY, background=False)
        self.alerts.assert_called_once_with({"CVE-2026-0001", "CVE-2026-0002"})

    def test_failed_sync_does_not_alert(self):
        finished_sync()
        self.sync.side_effect = lambda **kw: finished_sync(status="failed", changed={"CVE-2026-0001"})
        daily.run_daily_tasks(now=DAY, background=False)
        self.alerts.assert_not_called()

    def test_nvd_is_incremental_from_the_last_good_nvd_sync(self):
        earlier = CatalogueSync.objects.create(
            status="ok", finished_at=timezone.now(), counts={"nvd": 3}, errors={}
        )
        daily.run_daily_tasks(now=DAY, background=False)  # a Thursday
        self.assertEqual(self.sync.call_args.kwargs["since"], earlier.started_at)

    def test_sunday_is_a_full_nvd_sync(self):
        CatalogueSync.objects.create(status="ok", finished_at=timezone.now(), counts={"nvd": 3}, errors={})
        sunday = datetime(2026, 12, 6, 4, 0, tzinfo=dt_timezone.utc)
        daily.run_daily_tasks(now=sunday, background=False)
        self.assertIsNone(self.sync.call_args.kwargs["since"])


class RestartRecoveryTests(TestCase):
    """A worker killed mid-sync (every deploy) must not lose the day or leave rows running."""

    def setUp(self):
        daily._recovered = False
        patcher = mock.patch("scanner.daily.sync_catalogue", side_effect=lambda **kw: finished_sync())
        self.sync = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch("scanner.daily.evaluate_alerts", return_value=0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = timezone.now()
        self.day = self.now.astimezone(dt_timezone.utc).date()

    def _killed_run(self, age):
        DailyTaskRun.objects.create(name="vuln_catalogue", day=self.day)
        row = CatalogueSync.objects.create(status="running")
        CatalogueSync.objects.filter(pk=row.pk).update(started_at=self.now - age)
        DailyTaskRun.objects.filter(day=self.day).update(created_at=self.now - age - timedelta(seconds=1))
        return row

    def test_stale_running_row_is_failed_and_the_day_runs_again(self):
        row = self._killed_run(timedelta(hours=4))
        with self.assertLogs("scanner.daily", "WARNING"):
            self.assertTrue(daily.run_daily_tasks(now=self.now, background=False))
        row.refresh_from_db()
        self.assertEqual(row.status, "failed")
        self.assertIsNotNone(row.finished_at)
        self.assertEqual(row.errors["daily"], "interrupted (worker restarted)")
        self.sync.assert_called_once()
        self.assertEqual(DailyTaskRun.objects.filter(day=self.day).count(), 1)

    def test_fresh_running_row_is_left_alone(self):
        # Running for an hour but still beating: alive, however long it takes.
        row = self._killed_run(timedelta(hours=1))
        CatalogueSync.objects.filter(pk=row.pk).update(heartbeat_at=self.now - timedelta(minutes=1))
        self.assertFalse(daily.run_daily_tasks(now=self.now, background=False))
        row.refresh_from_db()
        self.assertEqual(row.status, "running")
        self.sync.assert_not_called()

    def test_fresh_row_goes_stale_later_and_the_day_still_runs(self):
        row = self._killed_run(timedelta(hours=1))
        CatalogueSync.objects.filter(pk=row.pk).update(heartbeat_at=self.now - timedelta(minutes=1))
        self.assertFalse(daily.run_daily_tasks(now=self.now, background=False))
        later = self.now + timedelta(minutes=16)  # heartbeat silent for 15+ minutes
        with self.assertLogs("scanner.daily", "WARNING"):
            self.assertTrue(daily.run_daily_tasks(now=later, background=False))
        row.refresh_from_db()
        self.assertEqual(row.status, "failed")
        self.sync.assert_called_once()

    def test_claim_without_any_sync_row_is_released_on_restart(self):
        DailyTaskRun.objects.create(name="vuln_catalogue", day=self.day)
        DailyTaskRun.objects.filter(day=self.day).update(created_at=self.now - timedelta(minutes=5))
        with self.assertLogs("scanner.daily", "WARNING"):
            self.assertTrue(daily.run_daily_tasks(now=self.now, background=False))
        self.sync.assert_called_once()

    def test_finished_day_is_not_rerun_after_restart(self):
        DailyTaskRun.objects.create(name="vuln_catalogue", day=self.day)
        DailyTaskRun.objects.filter(day=self.day).update(created_at=self.now - timedelta(hours=1))
        CatalogueSync.objects.create(status="ok", finished_at=self.now)
        self.assertFalse(daily.run_daily_tasks(now=self.now, background=False))
        self.sync.assert_not_called()


class BackgroundRunTests(TestCase):
    def test_background_run_keeps_one_in_flight_and_releases(self):
        started, release = threading.Event(), threading.Event()

        def slow_work(*args):
            started.set()
            release.wait(5)

        with mock.patch("scanner.daily._catalogue_and_alerts", side_effect=slow_work):
            self.assertTrue(daily.run_daily_tasks(now=DAY))
            self.assertTrue(started.wait(5))
            # Still running: the next day is not claimed, so it can run later.
            self.assertFalse(daily.run_daily_tasks(now=DAY + timedelta(days=1)))
            self.assertEqual(DailyTaskRun.objects.count(), 1)
            release.set()
            daily._worker.join(5)
            self.assertFalse(daily._worker.is_alive())
            self.assertTrue(daily.run_daily_tasks(now=DAY + timedelta(days=1)))
            daily._worker.join(5)

    def test_thread_manages_its_own_connections(self):
        with mock.patch("scanner.daily._catalogue_and_alerts"), \
                mock.patch("scanner.daily.close_old_connections") as old, \
                mock.patch("scanner.daily.connections") as conns:
            daily.run_daily_tasks(now=DAY)
            daily._worker.join(5)
        old.assert_called_once()
        conns.close_all.assert_called_once()


class CircuitBreakerTests(TestCase):
    def _always_failing(self, calls):
        def fetch(url, options):
            calls.append(url)
            raise ConnectionError("network unreachable")

        return fetch

    def test_nvd_stops_after_ten_consecutive_product_failures(self):
        from scanner.vulns.nvd_source import sync_nvd

        calls = []
        result = sync_nvd(self._always_failing(calls), None, 0)
        self.assertEqual(len(calls), 10)
        self.assertIn("stopped after 10 consecutive failures", result.problems)
        self.assertTrue(result.error().startswith("stopped after 10 consecutive failures"), result.error())

    def test_osv_stops_after_ten_consecutive_product_failures(self):
        from scanner.vulns.osv_source import sync_osv

        calls = []
        count, problems = sync_osv(self._always_failing(calls))
        self.assertEqual(len(calls), 10)
        self.assertEqual(count, 0)
        self.assertEqual(problems[0], "stopped after 10 consecutive failures")

    def test_a_success_resets_the_counter(self):
        from scanner.vulns.osv_source import sync_osv

        calls = []

        def fetch(url, options):
            calls.append(url)
            if len(calls) % 9 == 0:
                return {"vulns": []}
            raise ConnectionError("flaky")

        _, problems = sync_osv(fetch)
        self.assertNotIn("stopped after 10 consecutive failures", problems)
        self.assertGreater(len(calls), 10)

    def test_breaker_marks_the_sync_partial(self):
        from scanner.vulns.kev import KEV_URL
        from scanner.vulns.sync import sync_catalogue

        def fetch(url, options):
            if url == KEV_URL:
                return {"vulnerabilities": []}
            raise ConnectionError("down")

        sync = sync_catalogue(fetch=fetch, sources=["osv", "kev"])
        self.assertEqual(sync.status, "partial")
        self.assertIn("stopped after 10 consecutive failures", sync.errors["osv"])


class HealthTests(TestCase):
    def test_health_reports_catalogue_age(self):
        body = self.client.get("/api/health").json()
        self.assertEqual(body["catalogue"], {"synced_at": None, "stale": True})

        old = CatalogueSync.objects.create(status="ok", finished_at=timezone.now() - timedelta(days=4))
        body = self.client.get("/api/health").json()
        self.assertEqual(body["catalogue"]["synced_at"], old.finished_at.isoformat(timespec="seconds"))
        self.assertTrue(body["catalogue"]["stale"])

        CatalogueSync.objects.create(status="partial", finished_at=timezone.now() - timedelta(hours=2))
        CatalogueSync.objects.create(status="failed", finished_at=timezone.now())
        body = self.client.get("/api/health").json()
        self.assertFalse(body["catalogue"]["stale"])

    def test_health_survives_a_database_error(self):
        from django.db import DatabaseError

        with mock.patch.object(CatalogueSync, "latest_ok", side_effect=DatabaseError("gone")):
            with self.assertLogs("scanner.views", "ERROR"):
                response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["catalogue"], {"synced_at": None, "stale": True})

    def test_health_is_one_query(self):
        self.client.get("/api/health")  # warm up anything lazy
        with self.assertNumQueries(1):
            self.client.get("/api/health")


class AdminDashboardTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create_superuser("ops@vulncult.test", "ops@vulncult.test", "x" * 16)
        self.client.force_login(user)

    def test_dashboard_shows_last_sync_and_schedule_poll(self):
        CatalogueSync.objects.create(
            status="partial", finished_at=timezone.now(), counts={"nvd": 12, "kev": 3},
            errors={"osv": "stopped after 10 consecutive failures"},
        )
        owner = get_user_model().objects.create_user("c@example.test", "c@example.test", "y" * 16)
        ScanSchedule.objects.create(
            owner=owner, target="https://example.test", frequency="daily",
            next_run_at=timezone.now() + timedelta(hours=3), last_run_at=timezone.now() - timedelta(hours=21),
        )
        response = self.client.get(reverse("admin:index"))
        self.assertEqual(response.status_code, 200)
        worker = response.context["worker"]
        self.assertEqual(worker["sync"].status, "partial")
        self.assertIsNotNone(worker["last_schedule_run"])
        self.assertIsNotNone(worker["next_schedule_due"])
        self.assertContains(response, "Catalogue sync")
        self.assertContains(response, "stopped after 10 consecutive failures")
        self.assertContains(response, "nvd")

    def test_dashboard_without_any_sync(self):
        response = self.client.get(reverse("admin:index"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "No catalogue sync yet")
